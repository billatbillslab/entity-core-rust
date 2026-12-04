//! system/tree handler: get, put, snapshot, diff, merge, extract.
//!
//! Per spec §6.3: the tree handler manages entity storage through
//! the content store (Hash → Entity) and location index (Path → Hash).
//!
//! Operations:
//! - `get`: retrieve an entity by path (or listing for prefix)
//! - `put`: store/remove an entity at a path
//! - `snapshot`: capture all bindings under a prefix (returns trie root)
//! - `diff`: compare two snapshots
//! - `merge`: apply source snapshot bindings into the live tree
//! - `extract`: build an envelope with snapshot + referenced entities

pub mod root_tracker;
pub mod trie;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use entity_entity::{Entity, EntityError, Envelope, TYPE_DELETION_MARKER};
use entity_handler::{
    Handler, HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST, STATUS_CONFLICT,
    STATUS_FORBIDDEN, STATUS_MULTI_STATUS, STATUS_NOT_FOUND, STATUS_NOT_SUPPORTED,
};
use entity_hash::{Hash, HashError as EntityHashError};
use entity_store::{
    CasError, CascadeResult, ContentStore, ExecutionContext, LocationEntry, WriteOutcome,
    WritePipeline,
};
use thiserror::Error;

/// A merged `source_envelope`: its root's hash, and what it carried
/// (companion DRAFT 12 item 34's keepers read the latter).
type IngestedEnvelope = (Hash, BTreeMap<Hash, Entity>);

/// The tree handler implementing get, put, snapshot, diff, merge, extract.
pub struct TreeHandler {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn WritePipeline>,
    local_peer_id: String,
    qualified_pattern: String,
    /// The roots this peer's tracker computed: the snapshot fast path answers
    /// a bound root only if it is one (G-24a-2). `None` trusts the binding.
    own_roots: Option<Arc<root_tracker::OwnRoots>>,
}

/// Runs a keeper's [`entity_store::PreBindRelease`]s when dropped — once the
/// write that kept them has committed or been refused, on every exit.
struct ReleaseOnDrop(Vec<entity_store::PreBindRelease>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        for release in self.0.drain(..) {
            release();
        }
    }
}

impl TreeHandler {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn WritePipeline>,
        local_peer_id: String,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/tree", local_peer_id);
        Self {
            content_store,
            location_index,
            local_peer_id,
            qualified_pattern,
            own_roots: None,
        }
    }

    /// Answer a tracked root only when this peer's tracker computed it.
    pub fn with_own_roots(mut self, own: Arc<root_tracker::OwnRoots>) -> Self {
        self.own_roots = Some(own);
        self
    }

    /// Build an ExecutionContext from a HandlerContext (SYSTEM-COMPOSITION §1.4).
    fn build_execution_context(&self, ctx: &HandlerContext) -> ExecutionContext {
        // Record bare handler pattern (e.g., "system/tree") not absolute
        // (e.g., "/{peerID}/system/tree") — matches manifest and interop convention (W7).
        let bare_pattern = entity_entity::EntityUri::strip_peer_prefix(&ctx.pattern);
        ExecutionContext {
            // Immutable through cascade
            chain_id: ctx.bounds.as_ref().and_then(|b| b.chain_id.clone()),
            parent_chain_id: ctx.bounds.as_ref().and_then(|b| b.parent_chain_id.clone()),
            author: ctx.author,
            caller_capability: ctx.capability_hash,
            request_id: Some(ctx.request_id.clone()),
            // Per-write fields (tree handler is caller-authorized: capability = caller's)
            capability: ctx.capability_hash,
            handler_grant: ctx.handler_grant_hash,
            handler_pattern: Some(bare_pattern.to_string()),
            operation: Some(ctx.operation.clone()),
            // Managed by emit pathway (initial: depth 0)
            cascade_depth: 0,
            // Extension-contributed (set by clock hook)
            clock: None,
            // ⛔ binding-admission §16.1: a consumer that turns this binding
            // into bytes later (the LOCAL-FILES reverse write) judges THIS
            // writer, resolved now.
            writer: Some(entity_store::WriterAuthority::new(
                entity_handler::WriterSnapshot::of(ctx, &self.local_peer_id),
            )),
        }
    }

    /// Handler-level path authorization (§6.3 `check_path_permission`) for the
    /// path this handler is **about to touch**. `Ok(())` when allowed;
    /// `Err(403 capability_denied)` when not.
    ///
    /// ⛔ **`base_permission` is the MAPPED permission, never the extension
    /// operation name — `EXTENSION-TREE` §11 does the mapping and says whose job
    /// it is.** `map_operation` there is closed: `get`/`snapshot`/`extract` →
    /// **`get`**, `put`/`merge` → **`put`**, `diff`/`create`/`destroy` → no
    /// path-level check at all. The section states the division in as many words
    /// — *"this mapping is performed by the handler, not by `check_permission` or
    /// `check_path_permission` — those functions receive the already-mapped
    /// permission name."*
    ///
    /// This function passed `ctx.operation` through unmapped at
    /// `handle_snapshot` and `handle_extract`, which is a fail-OPEN and the
    /// direction is not obvious. The dispatch check asks the grant's
    /// `operations` about the **literal** name (`"extract"`), as §11 item 1
    /// requires; the path check must then ask about **`get`**. Feed it
    /// `"extract"` and a grant of `{operations: {include: ["*"], exclude:
    /// ["get"]}}` sails through both: the dispatch check because the exclude
    /// does not name `extract`, and the path check because it was asked the
    /// wrong question — and what leaves `handle_extract` is an envelope of every
    /// bound entity under the prefix. `snapshot` is the same shape with a trie
    /// root instead of the entities. Both seats that map (go's `checkPathPerm`
    /// is called with a literal `"get"`/`"put"` at all seven of its sites, py's
    /// `check_caller_permission("get", …)`) were already conformant here.
    ///
    /// The enforcement point is the *parameter name*: there is no `operation` in
    /// this signature to fill from `ctx.operation`, and each caller names the
    /// §11 row it is applying. A mapping function taking the extension name
    /// would need a `_ =>` arm, and either answer to that arm is a defect
    /// waiting for the next operation.
    ///
    /// **This is not a secondary check `[MUST]` (§5.2, §6.3, §6.7 — 0.8.2.20.)**
    /// The *"defense-in-depth when `resource` is present"* characterization was
    /// withdrawn at seven sites in the corpus, because its premise — that the
    /// dispatch-level check handles the primary resource check — is false in
    /// every case where the subject is derived **after** dispatch, and this
    /// handler is where all four of those cases live:
    ///
    /// 1. **`resource` absent.** §3.2 runs no dispatch-level resource check at
    ///    all, so this is the SOLE resource enforcement. `handle_get` falls back
    ///    to `pattern + suffix` and `handle_snapshot`/`handle_extract` to
    ///    `params.prefix` — paths no capability check had ever seen.
    /// 2. **A path resolved at handler time** — `merge` turning a snapshot into
    ///    individual writes under `params.target_prefix`.
    /// 3. **A listing expanded per entry** (`CP-12a`'s wider class): the
    ///    authorizer evaluated a prefix *string* and the handler enumerates a
    ///    *set*, so a grant `{include:[app/*], exclude:[app/secret]}` authorizes
    ///    `get` on `/{p}/app/` — the exclude does not match the prefix string —
    ///    and the listing then hands back `secret`. See `handle_listing_filtered`.
    /// 4. **`F68`/`CP-12a`** — the dispatch-level check made vacuous by a caller
    ///    exclude covering the caller's own target.
    ///
    /// §6.7 is **act-neutral**: reads or writes. It used to be scoped to writes;
    /// the measured harm was a `get`, and disclosure is the same defect with the
    /// same cause and a different verb.
    ///
    /// **Two frames (PR-8).** `path` is a request path and canonicalizes against
    /// the local peer; the cap's `resources` patterns canonicalize against the
    /// cap's own granter, resolved here from `ctx.included`. §6.3's pseudocode
    /// passes one peer id and predates PR-8; taking it literally would let a
    /// foreign-granted bare `*` reach our namespace, and that matters most
    /// precisely in case 1, where nothing ran the right frame first.
    ///
    /// ⚠ **No caller capability means no check, and that is a decision.** A
    /// `None` `caller_capability` is a dispatch the peer itself originated
    /// (`DispatchCeiling::PeerRoot`, the SDK entry points) — §6.8's *"peer-level
    /// writes: the peer is operating as the tree owner"*. It is NOT an absent
    /// credential on a caller's request: wire dispatch cannot reach a handler
    /// without a verified capability, and a handler's sub-dispatch inherits its
    /// caller's. So the `None` arm is the peer-root arm, and the thing that
    /// makes that safe is that `PeerRoot` is constructed in exactly three places
    /// (`grep -rn 'DispatchCeiling::PeerRoot'`), each of which says which side of
    /// the §1.4 provenance test it falls on.
    // A §3.3/§6.3 refusal is a RESPONSE, not a transport error — see
    // `entity_handler::require_single_resource_path`.
    #[allow(clippy::result_large_err)]
    fn authorize_path(
        &self,
        ctx: &HandlerContext,
        base_permission: &str,
        path: &str,
    ) -> Result<(), HandlerResult> {
        // ⛔ **§6.8 row 3 first: a PEER-ROOT dispatch takes no check at
        // all.** *"The peer acting as tree owner … the capability is
        // informational, and checking it would make the handler-level check
        // stricter than the dispatch-level one for the same dispatch"* —
        // `check_permission`'s resource dimension already short-circuits on
        // `DispatchCeiling::PeerRoot`. This is the ONLY early return left, and
        // it keys on `ctx.peer_root` rather than on `!ctx.is_external`, which
        // is the whole of the `RZ-2` fix at this site: `is_external` is one bit
        // over three dispatch kinds and `!is_external` was answering *"tree
        // owner, skip it"* for in-process sub-dispatches too, so a
        // `resource`-free sub-dispatch read any path with no authority tested
        // anywhere.
        if ctx.peer_root {
            return Ok(());
        }

        // ⛔ **Every access the TREE handler makes is caller-serving, so this
        // site is statically §6.8 ROW 1 — and the discriminator is the
        // PRINCIPAL, not the door.** §6.8 keys row 1 on *"whether the access
        // serves a live caller's request"*, and names `ctx.is_external`,
        // who initiated the chain, and who derived the path as **not** the
        // test. The tree handler has no autonomous work of its own: `get`,
        // `put`, every listing entry, every merge expansion and every snapshot
        // binding exists because someone asked for it, and the result reaches
        // them. So the only question left here is *whose* authority the access
        // exercises, and that is answered by whether a principal armed it:
        //
        // - **A principal is present** → row 1. `check_caller_path`: the
        //   principal's capability AND the serve bound, both MUST pass
        //   (0.8.3.1, ceiling 0.8.3.2). The principal is the verified caller
        //   capability on a wire dispatch, or a standing one a principal armed
        //   — a continuation's `dispatch_capability`, an installation grant.
        // - **No principal** → the access serves nobody: a deputy is using the
        //   tree as its mechanism for work of its own, which is **row 2**, *"the
        //   executing handler's own grant, and only that."* The real bound on
        //   that deputy is §5.2's resource dimension at the sub-dispatch seam,
        //   which is where a deputy's reach is supposed to be checked — this row
        //   is the floor under it, not a substitute for it.
        //
        // ⚠ **Row 2 here is WEAK and that is the spec's answer, not a gap we
        // are papering over.** `ctx.handler_grant` at this site is the *tree
        // handler's* grant, which is `/*/*` by construction because the tree
        // handler's job is to touch any path — so row 2 passes nearly always.
        // §6.8 is explicit that a deputy's own-behalf access is authorized by
        // *its* grant, and the deputy's grant is not in this context; it is the
        // `DispatchCeiling` one frame up. Stated here rather than left to be
        // rediscovered, and routed.
        //
        // **This is not a shared-helper classification.** Every caller of this
        // function is a tree operation and every one of them is caller-serving;
        // the row is decided here *because this is the tree handler*, not
        // because a helper applied a rule. `entity-core-go`'s gate caught the
        // other shape — a blanket ceiling inside a generic path-check helper
        // broke `registry:pin-bindings`, a caller-ENTITLEMENT gate rather than a
        // path access. The three sites of that shape in this tree
        // (`extensions/content`'s ingest namespace gate, `extensions/registry`'s
        // resolver entitlement check, `core/peer/src/http_live/scope.rs`) are
        // deliberately NOT routed through here.
        let refusal = if ctx.principal_capability.is_some() {
            ctx.check_caller_path(base_permission, path, &ctx.pattern, &self.local_peer_id)
        } else {
            ctx.check_own_behalf_path(base_permission, path, &ctx.pattern, &self.local_peer_id)
        };
        let Err(refusal) = refusal else {
            return Ok(());
        };
        tracing::warn!(
            request_id = %ctx.request_id,
            operation = %ctx.operation,
            base_permission = %base_permission,
            path = %path,
            // The operator IS allowed to know which half refused; only the
            // caller is not.
            refusal = ?refusal,
            principal = ctx.principal_capability.is_some(),
            "tree: handler-level path check denied (§6.3 / §6.8)"
        );
        Err(HandlerResult::error(
            STATUS_FORBIDDEN,
            entity_handler::error_entity(
                "capability_denied",
                // One code for every variant: §6.8 gives the principal half and
                // the ceiling half the same refusal, because telling a caller
                // WHICH of the two refused leaks the handler's declared reach.
                &format!("{}: {}", refusal.message(), path),
            ),
        ))
    }

    /// [`Self::authorize_path`] as a boolean, for the per-entry listing filter
    /// and the per-path merge loop, where a denial is a *skip* or an abort
    /// rather than a response. `base_permission` carries the same §11
    /// obligation as there.
    fn path_allowed(&self, ctx: &HandlerContext, base_permission: &str, path: &str) -> bool {
        self.authorize_path(ctx, base_permission, path).is_ok()
    }

    /// Does [`Self::path_allowed`] *decide* anything on this dispatch, or is it
    /// the identity function?
    ///
    /// ⛔ **This exists so a fast path and the filter it skips cannot
    /// disagree**, and it tracks `authorize_path`'s early returns by
    /// construction rather than by re-spelling them. Any caller that *bypasses*
    /// an optimization in order to run the filter has to bypass it on exactly
    /// that condition: bypass on a narrower one and the filter is skipped
    /// through the optimization (the shape this predicate was extracted for — a
    /// snapshot's tracked-root short-circuit returning a root over unfiltered
    /// bindings); bypass on a wider one and every peer-root dispatch pays an
    /// O(N) rebuild to run a filter that cannot remove anything.
    ///
    /// `snapshot_under_a_scoped_cap_does_not_take_the_tracked_root_fast_path`
    /// is the row that fails if the two drift apart.
    ///
    /// ⚠ **Rewritten TWICE now, both times in step with a change to
    /// `authorize_path`'s early returns, and that is the pattern this function
    /// exists to make visible.**
    ///
    /// 1. `&& caller_capability.is_some()` came out when `0.8.3.17` landed: an
    ///    external dispatch with no caller capability used to be ALLOWED, so
    ///    the filter decided nothing; under `0.8.3.17` that input **denies**,
    ///    and a predicate still reporting *inactive* would route it through the
    ///    fast path and hand back the unfiltered listing the deny was supposed
    ///    to withhold.
    /// 2. `ctx.is_external` came out when the row-1 unit landed (`0.8.3.1`).
    ///    `authorize_path` now runs on an in-process sub-dispatch too — row 1
    ///    when a principal armed it, row 2 otherwise — so `is_external` named a
    ///    strictly smaller set than *"the filter decides something"*, and the
    ///    gap between them is the listing fast path serving unfiltered entries
    ///    to a deputy. The ONE remaining early return is `ctx.peer_root`, so
    ///    that is the ONE condition here.
    ///
    /// **The cost is real and is the right side to err on:** a peer-root
    /// dispatch still skips (nothing to decide), while every sub-dispatch now
    /// pays the rebuild. Both conditions were identical for the whole time
    /// `authorize_path` early-returned on `!is_external`, which is exactly when
    /// a duplicated condition is invisible.
    fn cap_filter_active(ctx: &HandlerContext) -> bool {
        !ctx.peer_root
    }

    /// Look up a tracked trie root for `qualified_prefix` (e.g.
    /// `/{peer}/project/`). The binding at `system/tree/root/{bare_prefix}`
    /// points directly at the trie root node's content hash
    /// (EXTENSION-TREE §3.4.1, direct-binding reading).
    ///
    /// A read that waits and fails: `Err` is *could not say*, never *no root*.
    async fn lookup_tracked_root(
        &self,
        qualified_prefix: &str,
    ) -> entity_store::IndexResult<Option<Hash>> {
        // The tracker's own key (H-5 rule 3): the absolute prefix, so a root is
        // found for a foreign or universal prefix too, and the universal `/{local}/`
        // no longer reads `system/tree/root/` (a trailing `/` nobody writes).
        let path = root_tracker::root_storage_path(qualified_prefix, &self.local_peer_id);
        let bound = self.location_index.lookup(&path).await?;
        // ⛔ A binding the tracker did not write is not this peer's root: the
        // fast path falls through to the rebuild (G-24a-2).
        Ok(match &self.own_roots {
            Some(own) => own.own(&path, bound),
            None => bound,
        })
    }

    /// Get an entity by path, through reads that may wait and fail: `Ok(None)` when the
    /// path is unbound or its body is not held, `Err` when either read failed
    /// (never answered as unbound).
    pub async fn load(&self, path: &str) -> entity_store::LoadResult {
        let Some(hash) = self.location_index.lookup(path).await? else {
            return Ok(None);
        };
        self.content_store.load(&hash).await
    }

    /// Get an entity by hash, through a read that may wait and fail.
    pub async fn load_by_hash(&self, hash: &Hash) -> entity_store::LoadResult {
        self.content_store.load(hash).await
    }

    /// ⭐ **Put an entity at a path and wait until the write is kept** — L0,
    /// awaitable (store DRAFT 2 §5.1, §5.3; K-55). The content is stored, the
    /// binding runs every Phase-1 consumer through its awaited form, and the
    /// write scope commits; then it answers what happened:
    /// [`WriteOutcome::Committed`], [`WriteOutcome::Halted`] (`207`, the
    /// binding stays), or `Err(TreeError::Refused)` when nothing landed.
    ///
    /// ⚠ **Inside a dispatch it joins that dispatch's write scope**, which
    /// commits before the dispatch answers; outside one it commits here, so a
    /// deferred store (IndexedDB) has kept the write before this returns.
    pub async fn put_async(
        &self,
        path: &str,
        entity: Entity,
    ) -> Result<(Hash, WriteOutcome), TreeError> {
        let (written, commit) = entity_store::scope::run(async {
            let hash = self
                .content_store
                .put(entity)
                .map_err(|e| TreeError::refused_by_store(&e, "the entity was not stored"))?;
            let cascade = self
                .location_index
                .set_async(path, hash, ExecutionContext::default())
                .await;
            let outcome =
                WriteOutcome::of(cascade).map_err(|c| TreeError::refused_before_write(&c))?;
            Ok::<_, TreeError>((hash, outcome))
        })
        .await;
        let written = written?;
        commit.map_err(|e| TreeError::refused_by_store(&e, "the write was not kept"))?;
        Ok(written)
    }

    /// ⭐ **Unbind a path and wait until the write is kept**: [`Self::put_async`]
    /// for a removal. `None` when nothing was bound (nothing to keep, and
    /// [`WriteOutcome::Committed`]). The removed binding's hash, never its
    /// body: a caller that needs the body loads it.
    pub async fn remove_async(
        &self,
        path: &str,
    ) -> Result<(Option<Hash>, WriteOutcome), TreeError> {
        let (written, commit) = entity_store::scope::run(async {
            let (removed, cascade) = self
                .location_index
                .remove_async(path, ExecutionContext::default())
                .await;
            let outcome =
                WriteOutcome::of(cascade).map_err(|c| TreeError::refused_before_write(&c))?;
            Ok::<_, TreeError>((removed, outcome))
        })
        .await;
        let written = written?;
        commit.map_err(|e| TreeError::refused_by_store(&e, "the removal was not kept"))?;
        Ok(written)
    }

    /// Handle a listing request for the given prefix: entries grouped by
    /// immediate child name, a single-level listing, with §6.3's **per-entry**
    /// filter applied.
    ///
    /// > *"When the tree handler returns a listing, each entry MUST be
    /// > individually checked against the request's capability using
    /// > `check_path_permission`. Entries for which `check_path_permission`
    /// > returns DENY MUST be omitted. The listing's `count` field MUST reflect
    /// > the filtered entry count, not the source tree's total count."* (§6.3)
    ///
    /// ⛔ **This is the wider class `CP-12a` names and its own fix does not
    /// reach.** An authorization check evaluates the target it was *given*; a
    /// listing handler acts on the set that target *derives*. Measured at this
    /// line: a grant `{include:[app/*], exclude:[app/secret]}` **authorizes**
    /// `system/tree:get` on `/{p}/app/` — the exclude does not match the prefix
    /// *string*, so §5.2's concrete arm compares one path and passes — and the
    /// unfiltered listing then returned `secret` and its hash. The child's own
    /// path is correctly refused, which is precisely what made the leak
    /// invisible: the direct read is denied and the enumeration is not.
    /// `effective_targets` removes nothing here, because the arity is one and
    /// the caller supplied no exclude at all.
    ///
    /// The filter is per **immediate child**, on the child's own absolute path,
    /// because that is what the listing discloses: a name, and a content hash.
    ///
    /// ⛔ The listing is read through `scan_all`: an index that could not be
    /// read to the end is `500 storage_error`, never a shorter listing
    /// (store DRAFT 2 §5.4).
    async fn handle_listing_filtered(
        &self,
        ctx: &HandlerContext,
        prefix: &str,
        page: &GetParams,
    ) -> Result<HandlerResult, HandlerError> {
        let entries = match entity_store::scan_all(self.location_index.as_ref(), prefix).await {
            Ok(entries) => entries,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    &format!("listing {prefix}"),
                ))
            }
        };
        self.listing_of(prefix, entries, ctx, page)
    }

    fn listing_of(
        &self,
        prefix: &str,
        entries: Vec<LocationEntry>,
        ctx: &HandlerContext,
        page: &GetParams,
    ) -> Result<HandlerResult, HandlerError> {
        // Group by immediate child name (matching Go handler.go:192-227)
        struct ChildInfo {
            hash: Option<Hash>,
            has_children: bool,
        }
        let mut children: BTreeMap<String, ChildInfo> = BTreeMap::new();

        for entry in &entries {
            let rel = entry.path.strip_prefix(prefix).unwrap_or(&entry.path);
            if rel.is_empty() {
                continue;
            }
            if let Some(slash_idx) = rel.find('/') {
                // Nested path → parent directory has children
                let name = &rel[..slash_idx];
                children
                    .entry(name.to_string())
                    .or_insert(ChildInfo {
                        hash: None,
                        has_children: false,
                    })
                    .has_children = true;
            } else {
                // Direct child
                let info = children.entry(rel.to_string()).or_insert(ChildInfo {
                    hash: None,
                    has_children: false,
                });
                info.hash = Some(entry.hash);
            }
        }

        // V7 §1.2a + §6.3 / v7.72 §9.5a CORE-TREE-DELETE-1: a path whose direct
        // binding is a `system/deletion-marker` is suppressed from listings.
        // A marker-bound leaf with no nested children drops entirely; one that
        // still has nested descendants stays as a directory-only entry (its
        // leaf binding is hidden, its children remain visible). Resolving the
        // bound entity and comparing its type is format-agnostic — it works
        // regardless of the peer's home content_hash_format (v7.70).
        for info in children.values_mut() {
            if let Some(h) = info.hash {
                // The header, not the body: a listing would otherwise clone
                // every bound body to read one type string.
                if self
                    .content_store
                    .header(&h)
                    .is_some_and(|hd| hd.entity_type == TYPE_DELETION_MARKER)
                {
                    info.hash = None;
                }
            }
        }
        children.retain(|_name, info| info.hash.is_some() || info.has_children);

        // §6.3's per-entry filter. Applied AFTER the deletion-marker
        // suppression and BEFORE `count`, so the count is the filtered count as
        // the MUST requires.
        children
            .retain(|name, _info| self.path_allowed(ctx, "get", &format!("{}{}", prefix, name)));

        let count = children.len();

        // §6.3: `offset` and `limit` page the FILTERED set, ordered by segment
        // (the `BTreeMap`); `count` stays the filtered total. ⛔ **`limit: 0`
        // returns no entries** (`-41-A` Z6 DRAFT 5) — it was never read, and
        // neither was `offset`.
        let entry_pairs: Vec<(entity_ecf::Value, entity_ecf::Value)> = children
            .iter()
            .skip(usize::try_from(page.offset).unwrap_or(usize::MAX))
            .take(
                page.limit
                    .map_or(usize::MAX, |l| usize::try_from(l).unwrap_or(usize::MAX)),
            )
            .map(|(name, info)| {
                let hash_val = match info.hash {
                    Some(h) => entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
                    None => entity_ecf::Value::Null,
                };
                let entry_map = entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("has_children"),
                        entity_ecf::bool_val(info.has_children),
                    ),
                    (entity_ecf::text("hash"), hash_val),
                ]);
                (entity_ecf::text(name), entry_map)
            })
            .collect();

        let listing_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("count"), entity_ecf::integer(count as i64)),
            (
                entity_ecf::text("entries"),
                entity_ecf::Value::Map(entry_pairs),
            ),
            (
                entity_ecf::text("offset"),
                entity_ecf::integer(i64::try_from(page.offset).unwrap_or(i64::MAX)),
            ),
            (entity_ecf::text("path"), entity_ecf::text(prefix)),
        ]));

        let listing_entity = Entity::new(entity_types::TYPE_TREE_LISTING, listing_data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult::ok(listing_entity))
    }
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

/// `system/tree/get-request`'s three read members (§3.9). `tree_id` has no
/// defined value (`-41-A` Z6 DRAFT 5) and is not read.
struct GetParams {
    /// `mode: "hash"`; absent and `"entity"` are the entity.
    hash_mode: bool,
    limit: Option<u64>,
    offset: u64,
}

/// ⛔ **A present member is judged by its definition, never read as the
/// absent default** (`-41-A` Z6, §1.3): `mode` outside `"entity" | "hash"`,
/// `""` included, and a `limit`/`offset` that is not a `primitive/uint`, are
/// `400 invalid_params`. Null is absent (§1.3). No params at all is the
/// all-defaults request.
/// `Err` is the `400 invalid_params` message.
fn get_params(ctx: &HandlerContext) -> Result<GetParams, String> {
    let refuse = |msg: String| Err(msg);
    let mut page = GetParams {
        hash_mode: false,
        limit: None,
        offset: 0,
    };
    if ctx.params.data.is_empty() {
        return Ok(page);
    }
    let Some(value) = decode_params(ctx) else {
        return refuse("get-request params do not decode".into());
    };
    let map = match &value {
        ciborium::Value::Map(m) => m.as_slice(),
        // Null is absent (§1.3): the all-defaults request.
        ciborium::Value::Null => return Ok(page),
        _ => return refuse("get-request params are not a map".into()),
    };
    let uint = |key: &str| -> Result<Option<u64>, String> {
        match cbor_map_get(map, key) {
            None | Some(ciborium::Value::Null) => Ok(None),
            Some(v) => v
                .as_integer()
                .and_then(|i| u64::try_from(i).ok())
                .map(Some)
                .ok_or_else(|| format!("get-request `{key}` is not a primitive/uint")),
        }
    };
    match cbor_map_get(map, "mode") {
        None | Some(ciborium::Value::Null) => {}
        Some(v) => match v.as_text() {
            Some("entity") => {}
            Some("hash") => page.hash_mode = true,
            other => {
                return refuse(format!(
                    "get-request mode {other:?} is not \"entity\" or \"hash\" (-41-A Z6: a \
                     present value is never the default)"
                ))
            }
        },
    }
    page.limit = match uint("limit") {
        Ok(l) => l,
        Err(m) => return refuse(m),
    };
    page.offset = match uint("offset") {
        Ok(o) => o.unwrap_or(0),
        Err(m) => return refuse(m),
    };
    Ok(page)
}

/// Decode params data from ctx.params (pre-extracted by dispatch layer).
fn decode_params(ctx: &HandlerContext) -> Option<ciborium::Value> {
    ciborium::from_reader(ctx.params.data.as_slice()).ok()
}

/// Get a string field from a CBOR map value.
/// Get a value by key from a CBOR map.
fn cbor_map_get<'a>(
    map: &'a [(ciborium::Value, ciborium::Value)],
    key: &str,
) -> Option<&'a ciborium::Value> {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
}

fn map_get_text(map: &[(ciborium::Value, ciborium::Value)], key: &str) -> Option<String> {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .and_then(|(_, v)| v.as_text().map(|s| s.to_string()))
}

/// Get a bool field from a CBOR map value.
fn map_get_bool(map: &[(ciborium::Value, ciborium::Value)], key: &str) -> Option<bool> {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .and_then(|(_, v)| v.as_bool())
}

/// Get a bytes field from a CBOR map value.
fn map_get_bytes<'a>(map: &'a [(ciborium::Value, ciborium::Value)], key: &str) -> Option<&'a [u8]> {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .and_then(|(_, v)| v.as_bytes())
        .map(|v| v.as_slice())
}

/// Get an array field from a CBOR map value.
fn map_get_array<'a>(
    map: &'a [(ciborium::Value, ciborium::Value)],
    key: &str,
) -> Option<&'a [ciborium::Value]> {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .and_then(|(_, v)| v.as_array())
        .map(|a| a.as_slice())
}

/// Validate that a non-empty prefix ends with "/".
fn validate_prefix(prefix: &str) -> bool {
    prefix.is_empty() || prefix.ends_with('/')
}

/// An `extract.paths[]` entry is a **relative** path under the request's
/// `prefix` (EXTENSION-TREE v4.9 §6.1). `Err(message)` is `400 invalid_path`
/// for the whole request.
///
/// The four malformed shapes v4.9 names, and why each is here rather than
/// somewhere upstream:
///
/// - a **control character** — `\x01` is the vector's own probe value
///   (`CORE-PARAMS-PATH-TOTAL-1`), and §1.4 forbids it in any tree path;
/// - an **empty segment** (`//`) and the reserved **`./` / `../`** prefixes —
///   [`EntityUri::validate_path_input`], the same predicate the resource-target
///   channel gets at admission, applied to the channel that never had one;
/// - a **leading `/`** — an entry is relative to `prefix`, so an absolute entry
///   is not "a path somewhere else", it is a caller that has misread the
///   parameter, and concatenating it would produce `…prefix//peer/x`;
/// - an **empty** entry, which concatenates to the prefix itself.
///
/// Deliberately NOT [`EntityUri::validate_absolute_path`]: an entry is relative
/// and its first segment is a binding name, not a peer id. The absolute form is
/// checked where it is built — the per-entry authorization filter below runs on
/// `prefix + entry`.
fn validate_extract_subpath(entry: &str) -> Result<(), String> {
    if entry.is_empty() {
        return Err("extract paths[] entry is empty".into());
    }
    if entry.starts_with('/') {
        return Err(format!(
            "extract paths[] entry is relative to `prefix`, not absolute: {:?}",
            entry
        ));
    }
    // ⛔ **C0 AND DEL, NOT `char::is_control`** (post-`0.8.3.29` D-16). The
    // Unicode `Cc` category includes C1 (U+0080–U+009F), which D-16 rules
    // **admitted** — *"in UTF-8 it is two bytes, both ≥ 0x80, and is never a
    // single byte a byte-oriented consumer acts on."* Refusing it here refused
    // a path the cohort stores, which is the replication break at the seam
    // that D-16's one-set argument exists to prevent.
    if let Some(b) = entity_entity::first_control_byte(entry) {
        return Err(format!(
            "extract paths[] entry contains a control character (0x{:02X})",
            b
        ));
    }
    entity_entity::EntityUri::validate_path_input(entry)
        .map_err(|e| format!("extract paths[] entry is not a valid relative path: {}", e))
}

/// A tree path is about to be **written** or **read** at the store boundary —
/// `Err(message)` is `400 invalid_path` (§5.4, 0.8.2.21).
///
/// > *"Every path that reaches the location index, the content store, or the
/// > tree is validated at that boundary — whatever carried it. A resource
/// > target, a URI suffix, a `params` field, an entry of a caller-supplied
/// > array, or a path the handler built by concatenation are all the same kind
/// > of input at the point of use."*
///
/// This is the check `merge` never had: its write paths are
/// `params.target_prefix` concatenated with the source snapshot's binding
/// names, and **no resource target is read at all**, so nothing upstream —
/// neither `connection.rs`'s admission nor `check_resource_scope` — has ever
/// seen them. A control character in `target_prefix` was written into the
/// location index verbatim.
fn validate_tree_boundary_path(path: &str) -> Result<(), String> {
    // ⚠ **The control-character test is now INSIDE `validate_absolute_path`**
    // (D-16 / F163 gave §1.4's rules one site, `path_rules_hold`), so this
    // function is the absolute-path check and nothing more. The separate
    // `char::is_control` scan that used to lead it took C1 with it and refused
    // `a\u{85}b`, which D-16 admits.
    entity_entity::EntityUri::validate_absolute_path(path)
}

/// Remap a path from source_prefix to target_prefix.
/// Build a system/protocol/error entity.
fn error_entity(code: &str, message: &str) -> Result<Entity, HandlerError> {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("code"), entity_ecf::text(code)),
        (entity_ecf::text("message"), entity_ecf::text(message)),
    ]));
    Entity::new(entity_types::TYPE_ERROR, data).map_err(|e| HandlerError::Internal(e.to_string()))
}

/// Build a HandlerResult with an error status.
/// Core §3.3: `507` Insufficient storage, default code `storage_full`.
const STATUS_INSUFFICIENT_STORAGE: u32 = 507;

fn error_result(status: u32, code: &str, message: &str) -> Result<HandlerResult, HandlerError> {
    Ok(HandlerResult::error(status, error_entity(code, message)?))
}

/// [`error_entity`] carrying further members of `system/protocol/error`.
fn error_entity_with(
    code: &str,
    message: &str,
    extra: Vec<(entity_ecf::Value, entity_ecf::Value)>,
) -> Result<Entity, HandlerError> {
    let mut fields = vec![
        (entity_ecf::text("code"), entity_ecf::text(code)),
        (entity_ecf::text("message"), entity_ecf::text(message)),
    ];
    fields.extend(extra);
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    Entity::new(entity_types::TYPE_ERROR, data).map_err(|e| HandlerError::Internal(e.to_string()))
}

/// ⛔ **`502 incomplete_walk`** (EXTENSION-TREE §3.8 R1, R3; Appendix A): a node
/// or a leaf value the operation needed did not resolve. It carries
/// `missing_hash` and `declared_by` (the cut point), and its message is a
/// function of those two and `op` alone — so a node held for someone else and
/// a node not held answer byte-identically (core -L L2).
fn incomplete_walk_result(
    op: &str,
    w: &trie::IncompleteWalk,
) -> Result<HandlerResult, HandlerError> {
    let entity = error_entity_with(
        "incomplete_walk",
        &format!(
            "{op}: {} declared by {} did not resolve",
            w.missing_hash, w.declared_by
        ),
        vec![
            (
                entity_ecf::text("missing_hash"),
                entity_ecf::Value::Bytes(w.missing_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("declared_by"),
                entity_ecf::Value::Bytes(w.declared_by.to_bytes().to_vec()),
            ),
        ],
    )?;
    Ok(HandlerResult::error(
        entity_handler::STATUS_BAD_GATEWAY,
        entity,
    ))
}

/// ⛔ **Does core -L judge this dispatch?** (`PROPOSAL-POST-0.8.3.33-L` §3,
/// *"A hash the request names is authority to nothing"*.) Exactly when a
/// principal's authority is exercised — §6.8 row 1. A peer-root dispatch (row
/// 3) and a deputy's own-behalf access (row 2) are the peer's own act, which
/// the rule does not judge; they read what the peer holds.
fn admission_applies(ctx: &HandlerContext) -> bool {
    !ctx.peer_root && ctx.principal_capability.is_some()
}

/// An entity the operation **supplied** (-L §3 arm 1): carried in `map`, under
/// the hash the peer computes. A mis-stamped or mis-keyed entry supplies
/// nothing.
fn supplied_in<'a, M>(map: &'a M, h: &Hash) -> Option<&'a Entity>
where
    M: SuppliedMap,
{
    map.lookup(h)
        .filter(|e| e.content_hash == *h && e.validate().is_ok())
}

/// The two map shapes an operation's carried entities arrive in.
trait SuppliedMap {
    fn lookup(&self, h: &Hash) -> Option<&Entity>;
}
impl SuppliedMap for HashMap<Hash, Entity> {
    fn lookup(&self, h: &Hash) -> Option<&Entity> {
        self.get(h)
    }
}
impl SuppliedMap for BTreeMap<Hash, Entity> {
    fn lookup(&self, h: &Hash) -> Option<&Entity> {
        self.get(h)
    }
}

/// What a snapshot entity names: a trie root, or (legacy) its bindings flat.
#[derive(Clone)]
enum SnapshotShape {
    Root(Hash),
    Flat(BTreeMap<String, Hash>),
}

fn snapshot_shape(data: &[u8]) -> Option<SnapshotShape> {
    let value = ciborium::from_reader::<ciborium::Value, _>(data).ok()?;
    let map = value.as_map()?;
    if let Some((_, root_val)) = map.iter().find(|(k, _)| k.as_text() == Some("root")) {
        if let Some(root) = root_val.as_bytes().and_then(|b| Hash::from_bytes(b).ok()) {
            return Some(SnapshotShape::Root(root));
        }
    }
    decode_flat_snapshot_bindings(map).map(SnapshotShape::Flat)
}

/// Every binding of a snapshot, through `read` (§3.8 R1): the root's miss is
/// declared by the snapshot entity that named it.
fn walk_snapshot(
    read: trie::NodeReader<'_>,
    shape: &SnapshotShape,
    snapshot_hash: Hash,
) -> Result<BTreeMap<String, Hash>, Box<trie::IncompleteWalk>> {
    match shape {
        SnapshotShape::Root(root) => trie::collect_all_bindings_through(read, *root, snapshot_hash),
        SnapshotShape::Flat(b) => Ok(b.clone()),
    }
}

/// The trie a principal reads NOW at a prefix (A-67 DRAFT 3 Amendment 1
/// §13.1): every binding under it the caller may `get`, re-rooted, built in
/// memory. Its nodes are the *readable* node set of -L Amendment 3 item 5, and
/// its snapshot is the one `tree:snapshot` of the prefix answers this caller.
/// Building it persists nothing: an admission question never writes.
struct CallerTrie {
    snapshot_hash: Hash,
    shape: SnapshotShape,
    nodes: HashMap<Hash, Entity>,
}

/// A prefix the request names, read as an anchor at most once per operation.
///
/// `as_anchor`: a snapshot anchor (`diff.prefix`, `merge.source_prefix`) must
/// be non-empty, a prefix, and one the caller may `get` under — else it admits
/// nothing. A merge's TARGET trie (G-20d-5: the placement prefix of
/// EXTENSION-TREE §5.2) asks no prefix-level check: every binding in it
/// already passed the caller's `get`.
struct Anchor {
    prefix: Option<String>,
    as_anchor: bool,
    loaded: Option<Option<CallerTrie>>,
}

impl Anchor {
    fn snapshot(prefix: Option<String>) -> Self {
        Self {
            prefix,
            as_anchor: true,
            loaded: None,
        }
    }
    fn target(prefix: Option<String>) -> Self {
        Self {
            prefix,
            as_anchor: false,
            loaded: None,
        }
    }
    /// Named, and not yet read.
    fn pending(&self) -> bool {
        self.prefix.is_some() && self.loaded.is_none()
    }
    fn trie(&self) -> Option<&CallerTrie> {
        self.loaded.as_ref().and_then(|t| t.as_ref())
    }
    fn node(&self, h: &Hash) -> Option<&Entity> {
        self.trie().and_then(|t| t.nodes.get(h))
    }
}

/// ⛔ K-41: a body this peer holds and cannot produce — a read that failed, or
/// bytes that do not re-hash — is core §3.3's `500 storage_error` (*"a
/// content-store or tree bind/read failed"*), never a miss.
fn storage_error(hash: &Hash, e: &entity_store::StoreError) -> Result<HandlerResult, HandlerError> {
    error_result(
        entity_handler::STATUS_INTERNAL_ERROR,
        "storage_error",
        &format!("{hash} is held and could not be read: {e}"),
    )
}

/// First illegal control byte in a tree path, if any (§1.4 /
/// `CORE-TREE-PATH-FLEX-1`).
///
/// ⚠ **A thin alias, deliberately kept for the name at the call site.** The
/// rule itself moved to [`entity_entity::first_control_byte`] when D-16 gave
/// §1.4's path rules one site (F163). This was already C0+DEL and already
/// matched go's `ValidatePathChars` — it was the one of this tree's four
/// control-character tests that was *right*, which is exactly why the three
/// written as `char::is_control` beside it read as consistent with it.
fn first_illegal_path_byte(path: &str) -> Option<u8> {
    entity_entity::first_control_byte(path)
}

// (Tree snapshot read removed — PROPOSAL-REVERT-TREE-SNAPSHOT-READ.
// Trie traversal logic will move to the transaction handler.
// Snapshot reads are handled by domain handlers (transaction, revision)
// that have prefix context for correct capability checking.)

fn build_partial_result(cr: CascadeResult) -> HandlerResult {
    use entity_ecf::{bool_val, text, Value};
    // ⛔ **A pre-write rejection is NOT a partial success, and 207 was the
    // wrong class for it** (C-1). `207 Multi-Status` says *the binding
    // committed and some consumer did not finish*; `binding_committed: false`
    // says *nothing happened*. The §3.2 depth bound is the live instance: it
    // refuses before the write and used to answer `207` with a nested `500`,
    // so a caller reading the status saw a partial write that never occurred.
    //
    // The halt carries its own status and code (`CascadeHalt::error_code` /
    // `error_message`), and a rejection answers with **those**. Only the
    // `rejected()` constructor sets `binding_committed: false`, so the two
    // arms cannot drift: a consumer halt after a committed write still gets
    // the 207 below.
    if !cr.binding_committed {
        if let Some(halt) = cr.consumers_halted.first().or(cr.consumers_errored.first()) {
            let message = format!(
                "write refused by {} at cascade depth {}",
                halt.consumer_name, cr.cascade_depth
            );
            let detail = format!("{message}: {}", halt.error_message);
            let entity = error_entity(&halt.wire_code, &detail)
                .unwrap_or_else(|_| error_entity("internal_error", &detail).unwrap());
            return HandlerResult::error(halt.error_code, entity);
        }
    }
    // ⛔ **K7: an ERRORED consumer is a halt on the wire too.** §2.7A has one
    // list, *"consumer(s) that returned non-200"*; `is_error` is our
    // bookkeeping. Built from `consumers_halted` alone, a store failure in a
    // consumer (ROLE's sweep, K-46) answered `207` with an empty
    // `consumers_halted` — partial, and naming nobody.
    let halted_entries: Vec<Value> = cr
        .consumers_halted
        .iter()
        .chain(cr.consumers_errored.iter())
        .map(|h| {
            Value::Map(vec![
                (text("name"), text(&h.consumer_name)),
                (
                    text("error"),
                    Value::Map(vec![
                        (text("code"), text(&h.wire_code)),
                        (text("status"), Value::Integer(h.error_code.into())),
                    ]),
                ),
            ])
        })
        .collect();
    let data = entity_ecf::to_ecf(&Value::Map(vec![
        (text("binding_committed"), bool_val(cr.binding_committed)),
        (
            text("cascade_depth"),
            Value::Integer(cr.cascade_depth.into()),
        ),
        (
            text("consumers_completed"),
            Value::Array(cr.consumers_completed.iter().map(text).collect()),
        ),
        (text("consumers_halted"), Value::Array(halted_entries)),
        (
            text("consumers_skipped"),
            Value::Array(cr.consumers_skipped.iter().map(text).collect()),
        ),
    ]));
    let entity = Entity::new(entity_types::TYPE_TREE_PARTIAL_RESULT, data)
        .expect("partial-result entity construction cannot fail");
    HandlerResult::error(STATUS_MULTI_STATUS, entity)
}

/// Why a submitted `put` entity failed admission. Two *different* wire codes,
/// which is the whole reason this is an enum and not a `String`.
///
/// `EXTENSION-TREE` Appendix A **v4.5** tabulates them as separate rows and
/// says so in the row text: an unsupported format code is *"**Not** the
/// `invalid_request` row — the value is a structurally valid hash and the peer
/// simply cannot verify it."* Collapsing the two costs a caller the branch that
/// distinguishes *"your submission is malformed, fix it"* from *"your hash is
/// fine and this peer cannot speak your algorithm, try a peer that can"* — and
/// answering `invalid_request` for the second is a **wrong-but-legal** code,
/// the class `AGENTS.md` records as the expensive half: it reads as conformant
/// at every seat and no token census can see it.
enum PutAdmission {
    /// 400 `invalid_request` — the value is not a `core/entity` at all.
    NotAnEntity(String),
    /// 400 `unsupported_content_hash_format` — a well-formed `system/hash`
    /// naming a format code this build cannot verify. `ENTITY-CORE-PROTOCOL`
    /// §4.7 row 5 is the authority; `EXTENSION-TREE` Appendix A restates it on
    /// `put` because `put` is one of that code's ingest surfaces.
    UnsupportedContentHashFormat(String),
}

/// Decode an inline entity from CBOR `{type, data, content_hash}` — the
/// **structural** step of `ENTITY-CORE-PROTOCOL` §6.3's two-step `put`
/// admission ladder (0.8.2.11).
///
/// **All three keys are required.** `put-request.entity` is typed `core/entity`
/// (§3.9), and `ENTITY-NATIVE-TYPE-SYSTEM` §8.1 declares its three fields with
/// no `optional` marker on any of them. The value is an entity only when it is
/// a **map** carrying a **non-empty text-string `type`**, a **present `data`**
/// (any CBOR value — `primitive/any` is unconstrained, so `null` is a legal
/// payload and must not be confused with absence), and a **well-formed
/// `system/hash` `content_hash`** whose total byte length matches its format
/// code (§1.2). Failing any clause, it is not an entity and `put` refuses it
/// `400 invalid_request`.
///
/// **`put` is a receipt path, and this function is where that is enforced.**
/// Until 0.8.2.11 the `None` arm here called `Entity::new`, which *computes* a
/// hash — so a two-key `{type, data}` submission was accepted `200` and the
/// peer authored an address the submitter never chose. That is an authorship
/// the protocol assigns to the submitter (§1.8 item 1), and the SDK is where it
/// belongs: `SDK-OPERATIONS` §3.2's `put(path, type, data) → hash` cannot
/// return a hash it did not compute. The defect was invisible in-tree because
/// our own SDK stripped the field this decoder then restored — a compensating
/// pair inside one tree, perfect on its own round-trip and wrong the moment a
/// strict peer was on the other end, which is exactly how core-go measured it.
///
/// **The authored `content_hash` is preserved, never re-derived** (V7 §1.8 /
/// v7.69 §4.5a). A reference belongs to whoever authored it and carries
/// *their* `content_hash_format`; a peer holding it MUST use it verbatim and
/// MUST NOT re-derive it under its own home format
/// (SPECIFICATION-FORMAT §8.4.6 calls this disposition *hold-and-fetch*).
/// Rebuilding via `Entity::new` discarded the field and recomputed under the
/// local default, so a SHA-384-authored entity `put` to a SHA-256-home peer
/// came back at a different address than it was published to — and every
/// reference anyone else held to it stopped resolving. It was invisible while
/// one format shipped, because then the re-derived hash and the authored one
/// are the same bytes.
///
/// Trusting the caller's hash is not a forgery vector: the put path calls
/// `Entity::validate` immediately after — §6.3 step **2** — which recomputes
/// under the claimed hash's OWN algorithm and rejects any mismatch. A caller
/// can choose the format its entity is addressed under, which is exactly the
/// authoring right §4.5a gives it, but cannot claim a hash its bytes do not
/// produce.
fn decode_entity_from_cbor(raw: &[u8]) -> Result<Entity, PutAdmission> {
    use PutAdmission::{NotAnEntity, UnsupportedContentHashFormat};

    let value: ciborium::Value =
        ciborium::from_reader(raw).map_err(|e| NotAnEntity(format!("cbor decode: {}", e)))?;
    let map = value
        .as_map()
        .ok_or_else(|| NotAnEntity("entity must be a CBOR map".to_string()))?;

    let mut entity_type = None;
    let mut entity_data = None;
    let mut authored_hash = None;

    for (k, v) in map {
        match k.as_text() {
            // Present-but-not-text and present-but-empty are both refusals,
            // and neither may fall through to "absent": §8.1's `type` is
            // `primitive/string` and Appendix A names *"absent / empty / not a
            // text string"* as three spellings of one structural failure.
            Some("type") => {
                let s = v.as_text().ok_or_else(|| {
                    NotAnEntity("'type' is present but is not a text string".to_string())
                })?;
                if s.is_empty() {
                    return Err(NotAnEntity("'type' is present but empty".to_string()));
                }
                entity_type = Some(s.to_string());
            }
            Some("data") => {
                // data is raw CBOR — re-encode it. Any value is legal here,
                // `null` included: `data` is `primitive/any`, so presence is
                // the whole test and absence is the only failure.
                let mut buf = Vec::new();
                ciborium::into_writer(v, &mut buf)
                    .map_err(|e| NotAnEntity(format!("re-encode data: {}", e)))?;
                entity_data = Some(buf);
            }
            Some("content_hash") => {
                // A present-but-wrong-typed `content_hash` (null, a text
                // string, a map) previously fell through this `if let` and
                // left `authored_hash` at `None` — i.e. it took the authoring
                // arm, indistinguishable from absence. It is a refusal.
                let bytes = v.as_bytes().ok_or_else(|| {
                    NotAnEntity("'content_hash' is present but is not a byte string".to_string())
                })?;
                authored_hash = Some(Hash::from_bytes(bytes).map_err(|e| match e {
                    // A code this build does not implement — including the
                    // §5.3 `0xFF` reservation — is the §4.7 row 5 case: the
                    // hash is well-formed, we just cannot verify it.
                    EntityHashError::UnsupportedAlgorithm(_)
                    | EntityHashError::ReservedFormat(_) => {
                        UnsupportedContentHashFormat(format!("content_hash: {e}"))
                    }
                    // A length that does not match the format code, or a
                    // malformed leading varint, is a structural fault in the
                    // submitted value — Appendix A's `invalid_request` row
                    // names it verbatim.
                    _ => NotAnEntity(format!("content_hash: {e}")),
                })?);
            }
            _ => {}
        }
    }

    let entity_type = entity_type.ok_or_else(|| NotAnEntity("missing 'type' field".to_string()))?;
    let data = entity_data.ok_or_else(|| NotAnEntity("missing 'data' field".to_string()))?;
    let content_hash = authored_hash.ok_or_else(|| {
        NotAnEntity(
            "missing 'content_hash' field — `put` is a receipt path and does not author \
             a hash on the submitter's behalf (ENTITY-CORE-PROTOCOL §6.3; the SDK's \
             construction step is SDK-OPERATIONS §3.2)"
                .to_string(),
        )
    })?;

    Ok(Entity {
        entity_type,
        data,
        content_hash,
    })
}

/// B-5: a hash a caller names as a snapshot resolves to a `system/tree/snapshot`,
/// or the operation refuses it, `400 invalid_params` — it is never decoded as
/// one by the shape of its data.
fn not_a_snapshot(which: &str, entity: &Entity) -> Option<Result<HandlerResult, HandlerError>> {
    (entity.entity_type != entity_types::TYPE_TREE_SNAPSHOT).then(|| {
        error_result(
            STATUS_BAD_REQUEST,
            "invalid_params",
            &format!(
                "{which} is a {:?}, not a {:?}",
                entity.entity_type,
                entity_types::TYPE_TREE_SNAPSHOT
            ),
        )
    })
}

// `decode_snapshot_bindings_with_store` is gone: a snapshot's walk is
// `walk_snapshot` over a reader the CALLER chooses (`snapshot_shape` decodes
// the `{root}` / legacy `{prefix, root}` / legacy flat `{prefix, bindings}`
// forms), because under a principal the reader is what the operation ADMITS,
// never the store (core -L L3). ⛔ A snapshot is still whole or refused (K-58),
// and a node not resolved is now `502 incomplete_walk` (§3.8 R1), not `400`.

/// The legacy flat format `{prefix, bindings}`.
fn decode_flat_snapshot_bindings(
    map: &[(ciborium::Value, ciborium::Value)],
) -> Option<BTreeMap<String, Hash>> {
    // Fall back to legacy flat format: {prefix, bindings}
    let bindings_entry = map.iter().find(|(k, _)| k.as_text() == Some("bindings"));
    if let Some((_, bindings_val)) = bindings_entry {
        if let Some(bindings_map) = bindings_val.as_map() {
            let mut result = BTreeMap::new();
            for (k, v) in bindings_map {
                let path = k.as_text()?;
                let hash_bytes = v.as_bytes()?;
                let hash = Hash::from_bytes(hash_bytes).ok()?;
                result.insert(path.to_string(), hash);
            }
            return Some(result);
        }
    }

    None
}

// build_snapshot_entity removed — snapshots now use trie-based {root} format (I3 amendment).

// ---------------------------------------------------------------------------
// Handler trait implementation
// ---------------------------------------------------------------------------

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for TreeHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "get" => self.handle_get(ctx).await,
            "put" => self.handle_put(ctx).await,
            "snapshot" => self.handle_snapshot(ctx).await,
            "diff" => self.handle_diff(ctx).await,
            "merge" => self.handle_merge(ctx).await,
            "extract" => self.handle_extract(ctx).await,
            // Advertised but unbuilt. Same code SLOT as the fall-through
            // below and therefore the same spelling: §3.3's 501 row says the
            // unit of conformance is the slot, never a token, so "we know this
            // verb and have not written it" and "we do not know this verb" are
            // one row (0.8.2.7). `not_implemented` is named non-conformant at
            // §9.1. The distinction survives in the MESSAGE, which is where a
            // human-readable difference belongs.
            "create" | "destroy" => error_result(
                STATUS_NOT_SUPPORTED,
                "unsupported_operation",
                &format!("{} is not yet implemented", ctx.operation),
            ),
            _ => error_result(
                STATUS_NOT_SUPPORTED,
                "unsupported_operation",
                &format!("unknown operation: {}", ctx.operation),
            ),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "tree"
    }

    fn operations(&self) -> &[&str] {
        &[
            "get", "put", "snapshot", "diff", "merge", "extract", "create", "destroy",
        ]
    }

    /// ⛔ **A SERVE BOUND, AND AN EMPTY OWN GRANT — keystone's trap, named by
    /// two seats** (revision 14's S-15; keystone `-10-12-b` §2, go `-10-12-a`
    /// §2.3).
    ///
    /// > *"Two builders first wrote the tree's `/*/*` as its **own** grant.
    /// > That re-creates the whole-store grant under a declared name, and both
    /// > were corrected before commit. **go: the same trap exists in
    /// > `entity-core-go`. The tree needs a serve bound, not authority.**"*
    ///
    /// ⛔ **BUT THE OWN GRANT CANNOT BE EMPTY HERE, AND THAT IS A REAL
    /// DIFFERENCE FROM GO AND KEYSTONE — measured, not reasoned.** With it
    /// empty, `default_handler_grant_ceiling_reaches_a_foreign_namespace_path`
    /// goes red: a deputy sub-dispatching `system/tree:put` with **no
    /// principal** is §6.8 **row 2**, and row 2's authority is
    /// `ctx.handler_grant` — *this handler's* grant. Empty ⇒ every deputy's
    /// tree access refuses.
    ///
    /// ⚠ **keystone's and go's tables say `empty`, and they are right for
    /// their seats**: go's `-10-12-a` §2.3 states *"go's compiled built-ins
    /// write the tree directly. Their own grant is not consulted for those
    /// writes."* A seat whose deputies reach the tree **through a
    /// sub-dispatch** consults it, so the same declaration is not portable.
    /// This is what go's §4.2 is asking arch — *"say whether a compiled
    /// built-in's own writes must be within its declared grant"* — and the two
    /// architectures answer differently today.
    ///
    /// ⭐ **`handlers` is `system/tree` ALONE, and that is what keeps this from
    /// being the trap.** keystone's warning is about a `/*/*` own grant **on
    /// all handlers**, which would let the tree sub-dispatch anywhere — the
    /// whole-store grant under a declared name. The tree sub-dispatches
    /// *nothing*, so narrowing `handlers` to its own pattern grants no reach at
    /// all while still satisfying row 2. The real bound on the deputy is §5.2's
    /// resource dimension at the sub-dispatch seam one frame up, which is where
    /// a deputy's reach is supposed to be checked; this is the floor under it,
    /// not a substitute.
    ///
    /// Every operation in the list above, because each takes a caller-named
    /// path; the frame is this handler's own pattern (`ctx.pattern`), which is
    /// what `authorize_path` passes.
    fn internal_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(entity_capability::serve_bound_scope(
            &["system/tree"],
            &[
                "get", "put", "snapshot", "diff", "merge", "extract", "create", "destroy",
            ],
        ))
    }

    fn max_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(entity_capability::serve_bound_scope(
            &["system/tree"],
            &[
                "get", "put", "snapshot", "diff", "merge", "extract", "create", "destroy",
            ],
        ))
    }
}

// ---------------------------------------------------------------------------
// Operation implementations
// ---------------------------------------------------------------------------

impl TreeHandler {
    async fn handle_get(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // ⛔ **`system/tree/get-request` is READ** (`-41-A` Z6 DRAFT 5; go
        // `-30-n` R-30n-1). This handler took its path from the resource and
        // never decoded its params, so `mode`, `limit` and `offset` were all
        // ignored: `mode: ""` answered `200`, `limit: 0` every entry.
        let page = match get_params(ctx) {
            Ok(p) => p,
            Err(msg) => return error_result(STATUS_BAD_REQUEST, "invalid_params", &msg),
        };
        // §5.2's subject rule (0.8.2.20): the subject is `effective_targets[0]`,
        // never `resource.targets[0]`.
        //
        // `single_effective_target` and not `require_single_resource_path`,
        // deliberately: `get` does **not** require a resource — EXTENSION-TREE
        // §4.10's own operation row is its specification and reads *"Path ending
        // with `/` **or empty**: listing"*, which is the omitted-resource case —
        // and a `tree:get` subject MAY be a prefix, so §3.3's "a
        // resource-requiring operation takes a concrete path" clause does not
        // bind here either. The arity arm does: two targets is
        // `ambiguous_resource`, which this function once answered by silently
        // using the first.
        //
        // ⛔ **The two empties are NOT the same request `[MUST]` (§3.3 +
        // EXTENSION-TREE §4.10, 0.8.2.24), and that is the whole of N6.** This
        // arm read a single `None` and fell through to the URI-suffix form for
        // both of them, so `targets:[qA] exclude:[qA]` — a request for **one**
        // path, which the caller then excluded — was answered with a **listing
        // of the tree**. §5.2's subject rule forbids a handler widening the set;
        // the unqualified "empty effective list IS the absent case" sentence
        // licensed exactly that widening through the front door, and `get`'s own
        // "empty → listing" grammar is what made it land somewhere expensive.
        // The absent case still gets the listing — that half was always right,
        // and refusing it would break every legitimate root listing.
        let target_path = match entity_handler::single_effective_target(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "system/tree:get",
        ) {
            Err(e) => return Ok(e),
            Ok(entity_handler::ResourceSubject::One(p)) => p,
            Ok(entity_handler::ResourceSubject::SelfExcluded) => {
                return Ok(entity_handler::self_excluded_refusal("system/tree:get"))
            }
            // ⛔ **GENUINELY ABSENT AND NO SUFFIX: THE SUBJECT IS THE EMPTY
            // TARGET, WHICH IS THE ROOT `[MUST]`** (§6.3 item 2, `0.8.3.29`
            // D-10). *"When `resource` is absent, the path checked is the
            // subject the request ranges over — for a listing, its prefix
            // (§3.3, BROAD-RESULT), which for the empty target is the root —
            // and it is checked by row 1's algorithm (`check_caller_path`)."*
            //
            // ⛔ **This was `ctx.pattern.clone()`, i.e. `/{peer}/system/tree`,
            // and the two are not the same request.** go's row states the rule
            // as an equivalence — *"it answers what `targets: [\"\"]`
            // answers"* — and under the old subject it did not: `targets:
            // [""]` canonicalizes to `/{peer}/` and lists the root, while the
            // absent case read whatever entity is bound at the handler's own
            // pattern. One of those is a listing and the other is an entity
            // read.
            //
            // ⚠ **Our own N6 row was papering over it**, which is worth
            // recording: `the_two_empties_split_on_every_resource_optional_tree_op`
            // asserts *"get: the absent case is §4.10's root listing"* and
            // reaches it by setting `ctx.suffix = "/"` — so it measured
            // `pattern + "/"`, a listing of the handler's OWN subtree, and
            // called it the root. A fixture that supplies the very thing the
            // rule is about cannot see the rule.
            //
            // ⚠ **§6.3's guarantee rests on this**: *"a grant that covers the
            // root as a named target covers it absent, so omitting `resource`
            // is never answered more widely, or less visibly, than naming the
            // prefix would be."* With the pattern as the subject the omission
            // was answered **differently** — checked against a path inside
            // `system/`, which an operator grant may well cover while the root
            // is not.
            Ok(entity_handler::ResourceSubject::Absent) if ctx.suffix.is_empty() => {
                format!("/{}/", self.local_peer_id)
            }
            Ok(entity_handler::ResourceSubject::Absent) => {
                format!("{}{}", ctx.pattern, ctx.suffix)
            }
        };

        // §6.3 / §6.7 (act-neutral, 0.8.2.20) — authorize the path we are about
        // to READ. For the suffix form above this is the only resource check
        // that runs anywhere.
        if let Err(e) = self.authorize_path(ctx, "get", &target_path) {
            return Ok(e);
        }

        // Trailing slash or empty path → listing
        if target_path.is_empty() || target_path.ends_with('/') {
            tracing::debug!(path = %target_path, "tree get: listing");
            return self.handle_listing_filtered(ctx, &target_path, &page).await;
        }

        // `load`, not `get`: the body may be a large one the store keeps on
        // disk, which a synchronous read answers with `None`.
        // ⛔ The binding too: an index read that failed is not *unbound*.
        let bound = match self.location_index.lookup(&target_path).await {
            Ok(bound) => bound,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    &format!("the index could not be read at {target_path}"),
                ))
            }
        };
        let loaded = match bound {
            Some(hash) => match self.content_store.load(&hash).await {
                Ok(loaded) => loaded,
                // ⛔ K-41: bound, held, and unreadable is not unbound.
                Err(e) => return storage_error(&hash, &e),
            },
            None => None,
        };
        match loaded {
            // `mode: "hash"` answers the pointer, not the body (§1.7's FETCH
            // example). ⚠ **The result's shape is ours to pick and is logged**
            // (`docs/SPEC-AMBIGUITIES.md`, *tree `get` `mode: "hash"`*): a
            // `system/hash` is a 33-byte bstr wherever it appears, so the
            // entity's `data` is that bstr — not go's `{content_hash}` map nor
            // py's `{hash}`.
            Some(entity) if page.hash_mode => {
                let data = entity_ecf::to_ecf(&entity_ecf::Value::Bytes(
                    entity.content_hash.to_bytes().to_vec(),
                ));
                let pointer = Entity::new(entity_types::TYPE_HASH, data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult::ok(pointer))
            }
            Some(entity) => {
                tracing::debug!(
                    path = %target_path,
                    entity_type = %entity.entity_type,
                    hash = %entity.content_hash,
                    "tree get: found"
                );
                Ok(HandlerResult::ok(entity))
            }
            None => {
                tracing::debug!(path = %target_path, "tree get: not found");
                error_result(
                    STATUS_NOT_FOUND,
                    "not_found",
                    &format!("path not found: {}", target_path),
                )
            }
        }
    }

    async fn handle_put(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // §3.3 + §5.2's subject rule (0.8.2.20). `targets.first()` here was the
        // WRITE half of `F68`/`CP-12a` and the most expensive instance of it:
        // `targets:[P] exclude:[P]` reaches `ALLOW` with the resource dimension
        // having checked nothing, and this function then bound `P`.
        let path = match entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "system/tree:put (the bind path)",
        ) {
            Ok(p) => p,
            Err(e) => return Ok(e),
        };

        // §6.3 / §6.7 — authorize the path we are about to WRITE.
        if let Err(e) = self.authorize_path(ctx, "put", &path) {
            return Ok(e);
        }

        // V7 §1.4 / v7.72 §9.5a CORE-TREE-PATH-FLEX-1: reject control bytes in
        // the bind path before any binding. The resource-target path bypasses
        // URI canonicalization (which already rejects leading-slash / ./ / ../
        // / empty segments), so this is the surface where a NUL would slip
        // through to a binding.
        if let Some(bad) = first_illegal_path_byte(&path) {
            return error_result(
                STATUS_BAD_REQUEST,
                "invalid_path",
                &format!("path contains illegal control byte {bad:#04x} (V7 §1.4)"),
            );
        }

        let params = decode_params(ctx);

        // Check if entity field is present
        let entity_value = params.as_ref().and_then(|p| {
            let map = p.as_map()?;
            map.iter()
                .find(|(k, _)| k.as_text() == Some("entity"))
                .map(|(_, v)| v)
        });

        // Decode optional expected_hash (ENTITY-CORE-PROTOCOL §3.9).
        let expected_hash = match params.as_ref().and_then(|p| {
            let map = p.as_map()?;
            map.iter()
                .find(|(k, _)| k.as_text() == Some("expected_hash"))
                .map(|(_, v)| v)
        }) {
            None => None,
            // ⛔ **`-41-A` Z2/Z3: a PRESENT null is CAS-create, never
            // absent.** Reading it as absent made it an unconditional put,
            // and the normative mirror recipe sends exactly this on every
            // created event (a `select` whose source misses yields null):
            // the lost update the CAS exists to prevent (go's Z-c, FAIL
            // here). The key's presence is the condition.
            Some(v) if v.is_null() => Some(Hash::zero()),
            Some(v) => match v.as_bytes() {
                // Z2: malformed → `400 invalid_params` (`params.data` is
                // the handler's to judge); a format this peer does not run
                // → the named `400`. Malformed wins (`Hash::from_bytes`).
                Some(bytes) => match Hash::from_bytes(bytes) {
                    Ok(h) => Some(h),
                    Err(
                        e @ (entity_hash::HashError::UnsupportedAlgorithm(_)
                        | entity_hash::HashError::ReservedFormat(_)),
                    ) => {
                        return error_result(
                            STATUS_BAD_REQUEST,
                            "unsupported_content_hash_format",
                            &format!("expected_hash: {e}"),
                        );
                    }
                    Err(e) => {
                        return error_result(
                            STATUS_BAD_REQUEST,
                            "invalid_params",
                            &format!("expected_hash: {e}"),
                        );
                    }
                },
                None => {
                    return error_result(
                        STATUS_BAD_REQUEST,
                        "invalid_params",
                        "expected_hash must be bytes",
                    );
                }
            },
        };

        let is_remove = match entity_value {
            None => true,
            Some(v) if v.is_null() => true,
            Some(v) if v.as_bytes().is_some_and(|b| b.is_empty()) => true,
            _ => false,
        };

        if is_remove {
            tracing::debug!(path = %path, "tree put: removing binding");
            let emit_ctx = self.build_execution_context(ctx);
            // ⛔ **A removal answers for the binding it names** (post-`0.8.3.30`
            // D §2 item 2, F191): zero `expected_hash` is "expect absent", so
            // it never removes anything — `409` on a bound path and **`404
            // not_found`** on an unbound one. It was `200 {removed: false}`,
            // a success for an operation that did nothing.
            //
            // ⚠ The path check (`authorize_path`, above) runs BEFORE this
            // precondition, as go's does. D's text orders the precondition
            // first, which lets a caller that may not write P learn whether P
            // is bound (`409` against `403`); go asked arch to rule it (go
            // `-26-c` §1) and every D row passes under either order.
            if let Some(expected) = expected_hash {
                if expected.is_zero() {
                    let bound = match self.location_index.lookup(&path).await {
                        Ok(bound) => bound,
                        Err(e) => {
                            return Ok(entity_handler::store_refusal_result(
                                &e,
                                &format!("the binding at {path} could not be read"),
                            ))
                        }
                    };
                    match bound {
                        None => {
                            return error_result(
                                STATUS_NOT_FOUND,
                                "not_found",
                                &format!("removal of {}: no binding at the path", path),
                            );
                        }
                        // ⛔ The bound hash is NOT named (G-20c-1 item 2, A-67):
                        // a put-only caller may not read it. A caller with `get`
                        // asks `tree:get` for it.
                        Some(_) => {
                            return error_result(
                                STATUS_CONFLICT,
                                "hash_mismatch",
                                &format!(
                                    "expected_hash zero (expect absent) but binding present at {}",
                                    path
                                ),
                            );
                        }
                    }
                }
            }
            let outcome: Result<(Option<Hash>, CascadeResult), CasError> = match expected_hash {
                Some(expected) => self
                    .location_index
                    .compare_and_remove_async(&path, expected, emit_ctx)
                    .await
                    .map(|(h, c)| (Some(h), c)),
                None => Ok(self.location_index.remove_async(&path, emit_ctx).await),
            };

            match outcome {
                // ⛔ **A REFUSED remove is answered before the not-found arm**
                // (S-7). The reservation's guard returns `(None, rejected)`,
                // and `Ok((None, _))` below means *"nothing was bound"* — so
                // without this arm a refused marker delete answered `404
                // not_found` about an entry that is, in fact, bound and that
                // the peer is refusing to unbind. Measured by
                // `entity-core-go`'s `security.revocation_marker_delete_refused`
                // as a WARN: *"marker delete refused and the token stays
                // revoked, but answered 404; S-7 names 403
                // permission_denied."*
                //
                // ⚠ **The behaviour was already right and only the code was
                // wrong, which is the expensive half** — the token stayed
                // revoked, so every security property held and the only thing
                // broken was what a peer branches on.
                Ok((None, cascade)) if !cascade.binding_committed => {
                    Ok(build_partial_result(cascade))
                }
                Ok((Some(old_hash), cascade)) => {
                    tracing::debug!(path = %path, old_hash = %old_hash, "tree put: binding removed");
                    if !cascade.is_complete() {
                        return Ok(build_partial_result(cascade));
                    }
                    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                        entity_ecf::text("removed"),
                        entity_ecf::bool_val(true),
                    )]));
                    let result = Entity::new(entity_types::TYPE_TREE_PUT_RESULT, data)
                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                    Ok(HandlerResult::ok(result))
                }
                Ok((None, _)) => {
                    tracing::debug!(path = %path, "tree put: path not bound for removal");
                    error_result(
                        STATUS_NOT_FOUND,
                        "not_found",
                        &format!("path not bound: {}", path),
                    )
                }
                Err(CasError::NotFound) => error_result(
                    STATUS_CONFLICT,
                    "hash_mismatch",
                    &format!("no binding at {} for expected_hash", path),
                ),
                // ⛔ The bound hash is not named: see the zero arm above.
                Err(CasError::Mismatch(_)) => error_result(
                    STATUS_CONFLICT,
                    "hash_mismatch",
                    &format!("expected_hash mismatch at {}", path),
                ),
                // The pre-write refusal the unconditional remove answers.
                Err(CasError::Refused(cascade)) => Ok(build_partial_result(*cascade)),
            }
        } else {
            // Store entity
            let entity_bytes = entity_value.unwrap();

            // Re-encode the CBOR value to bytes for decode_entity_from_cbor
            let mut raw = Vec::new();
            ciborium::into_writer(entity_bytes, &mut raw)
                .map_err(|e| HandlerError::Internal(format!("encode entity bytes: {}", e)))?;

            // EXTENSION-TREE Appendix A `put` rows (v4.4 tabulated; v4.5 stated
            // the predicate and added the format row), over ENTITY-CORE-PROTOCOL
            // §6.3's two-step admission ladder.
            //
            // STEP 1 — structure. `decode_entity_from_cbor` asks *is this a
            // `core/entity`*: a map, non-empty text `type`, present `data`,
            // well-formed `content_hash`. Two codes come back out of it, and
            // they are different rows: `invalid_request` is §3.3's generic
            // structurally-invalid case, while `unsupported_content_hash_format`
            // (§4.7 row 5) says the hash is *fine* and this build cannot verify
            // its algorithm. Appendix A v4.5 says explicitly that the second is
            // "**Not** the `invalid_request` row".
            //
            // STEP 2 — hash, below. `hash_mismatch` says *this entity is not what
            // it claims to be* (EXTENSION-CONTENT §923's code for the same
            // failure). It is reached only if step 1 passed, and that ordering is
            // a data dependency rather than a convention: step 2's inputs are
            // exactly what step 1 establishes. A submission that is BOTH
            // malformed and mis-hashed is step 1's, and it is the only input that
            // discriminates the ladder — which is why §9.1's conformance row
            // names it. Pinned by `put_admission_is_structure_then_hash`.
            //
            // None of these is the 409 `hash_mismatch` further down: that one is
            // nobody's defect and is retryable.
            //
            // These are `error_result` (completed dispatch), not `Err(..)`: the
            // dispatcher maps every `HandlerError::InvalidParams` to the single
            // slot `400 invalid_params` (`connection::handler_error_slot`), which
            // cannot express a per-operation code from a spec code set.
            let entity = match decode_entity_from_cbor(&raw) {
                Ok(e) => e,
                Err(PutAdmission::NotAnEntity(msg)) => {
                    return error_result(
                        STATUS_BAD_REQUEST,
                        "invalid_request",
                        &format!("submitted entity is not a core/entity: {}", msg),
                    );
                }
                Err(PutAdmission::UnsupportedContentHashFormat(msg)) => {
                    return error_result(
                        STATUS_BAD_REQUEST,
                        "unsupported_content_hash_format",
                        &format!("cannot verify the submitted content hash: {}", msg),
                    );
                }
            };

            // Validate hash — §6.3 step 2. `Entity::validate` recomputes under the
            // entity's own claimed format and can only report `HashMismatch` on
            // this path: step 1 already refused an unsupported format code at
            // `Hash::from_bytes`, and since 0.8.2.11 there is no arm that reaches
            // here without a carried hash. The non-mismatch arm is therefore
            // unreachable by construction today and is kept because it is a
            // *different row*, not a fallback; it goes live the moment
            // `digest_len_for_format` and `Hash::compute_format` stop agreeing on
            // the supported set. That containment is pinned by
            // `validate_on_the_put_path_can_only_fail_with_hash_mismatch`.
            if let Err(e) = entity.validate() {
                let (code, what) = match e {
                    EntityError::HashMismatch { .. } => (
                        "hash_mismatch",
                        "content hash does not match the entity it addresses",
                    ),
                    _ => ("invalid_request", "entity is structurally invalid"),
                };
                return error_result(STATUS_BAD_REQUEST, code, &format!("{}: {}", what, e));
            }

            // §3.4.1a / REVISION 3.17 DRAFT 3 H-5 rule 4: a tracking-config is
            // configured HERE, so its prefix is refused here when it does not end
            // with `/` — `/{p}` and `/{p}/` would track one subtree twice. The
            // tracker used to drop such a config silently, after a 200.
            if entity.entity_type == root_tracker::TYPE_TRACKING_CONFIG
                && path.starts_with(&format!(
                    "/{}/system/tree/tracking-config/",
                    self.local_peer_id
                ))
            {
                match root_tracker::tracking_config_prefix(&entity) {
                    Some(p) if root_tracker::valid_tracking_prefix(&p) => {}
                    other => {
                        return error_result(
                            STATUS_BAD_REQUEST,
                            "invalid_params",
                            &format!(
                                "tracking-config prefix {:?} must end with \"/\" \
                                 (EXTENSION-TREE §3.4.1a)",
                                other.unwrap_or_default()
                            ),
                        );
                    }
                }
            }

            // ⛔ **No write rule at an invariant signature pointer** (post-`0.8.3.30`
            // C §2 items 1, 6). A write under `system/signature/` is governed by
            // capability like any other path; S-10's arm here (D-17, `400
            // signature_path_conflict`, *"a verified binding is never displaced"*)
            // is withdrawn with the permanence it defended. A reader verifies what
            // it reads at a pointer (`entity_handler::pointer_signature_verifies`).

            // Store and bind. ⛔ A store that refuses the write is core §3.3's
            // more specific code, never a bare `500 internal_error`: full is
            // `507 storage_full` (a store with a bound on bytes waiting for the
            // disk refuses past it, nothing written), any other store failure
            // `500 storage_error` (*"a content-store or tree bind/read failed"*).
            let stored_hash = match self.content_store.put(entity.clone()) {
                Ok(h) => h,
                Err(entity_store::StoreError::Full(why)) => {
                    return error_result(STATUS_INSUFFICIENT_STORAGE, "storage_full", &why)
                }
                Err(e) => {
                    return error_result(
                        entity_handler::STATUS_INTERNAL_ERROR,
                        "storage_error",
                        &format!("the entity was not stored: {e}"),
                    )
                }
            };
            let emit_ctx = self.build_execution_context(ctx);

            // ⛔ **The put keeper, ruled *keep*** (arch `ROUTING-2026-11-06-a`
            // §3: A-G-05j-2 = A-K45-4 = A-R38-3; repair set §7.3). A `put`
            // arrival runs the keepers (companion items 34 and 42) BEFORE
            // phase 1, exactly as a merge does: the same bytes with the same
            // carriage were kept by merge and refused by `put`, which is the
            // seam R-5 exists to close. *Who* is the entitled signers, which
            // the caller does not choose; *what* is signatures over the one
            // statement this write binds — so `binds` is that hash alone. On
            // every road: set, CAS-create and CAS-swap.
            let put_binds: HashSet<Hash> = [stored_hash].into_iter().collect();
            // A guard: a refused CAS returns early, and the windows end then too.
            let releases = ReleaseOnDrop(
                self.location_index
                    .keep_before_bind_async(&path, stored_hash, &ctx.included, &put_binds)
                    .await,
            );

            let cascade = if let Some(expected) = expected_hash {
                // V7 §3.9 v7.50: zero expected_hash means CAS-create — succeed
                // only if the path is currently unbound; non-zero retains the
                // existing compare-and-swap semantics.
                let cas_result = if expected.is_zero() {
                    self.location_index
                        .compare_and_create_async(&path, stored_hash, emit_ctx)
                        .await
                } else {
                    self.location_index
                        .compare_and_swap_async(&path, expected, stored_hash, emit_ctx)
                        .await
                };
                match cas_result {
                    Ok(c) => c,
                    Err(CasError::NotFound) => {
                        return error_result(
                            STATUS_CONFLICT,
                            "hash_mismatch",
                            &format!("no binding at {} for expected_hash", path),
                        );
                    }
                    // ⛔ The bound hash is not named (G-20c-1 item 2, A-67): a
                    // put-only caller may not read it.
                    Err(CasError::Mismatch(_)) => {
                        return error_result(
                            STATUS_CONFLICT,
                            "hash_mismatch",
                            &format!("expected_hash mismatch at {}", path),
                        );
                    }
                    // ⛔ One refusal, one code: the pre-write refusal the
                    // write without `expected_hash` answers (not a `409`).
                    Err(CasError::Refused(cascade)) => {
                        return Ok(build_partial_result(*cascade));
                    }
                }
            } else {
                self.location_index
                    .set_async(&path, stored_hash, emit_ctx)
                    .await
            };

            // Bound: the keepers' retention windows end.
            drop(releases);
            if !cascade.is_complete() {
                return Ok(build_partial_result(cascade));
            }

            tracing::debug!(
                path = %path,
                entity_type = %entity.entity_type,
                hash = %stored_hash,
                "tree put: stored"
            );

            // ⛔ **A `put` is an ARRIVAL too** (IDENTITY §6.3, *"regardless of
            // source"*; identity repair set §7.3, R-5). Only a merge ran the
            // arrival passes, so a cert written by `put` stayed bound
            // unjudged — a bypass of the road that is judged. Its one binding
            // is judged as a one-binding write, after it commits.
            self.location_index
                .merge_committed_async(&[(path.clone(), stored_hash)])
                .await;

            // ⛔ **Carrying persists nothing — no exception** (post-`0.8.3.30` C
            // §2 item 3). S-10 rev 9 bound the verified signatures `included`
            // carried over the entity this put binds; that wrote in the SIGNER's
            // namespace, for any signer the caller could mint a key for, outside
            // every bound keyed to the caller's grant. A party that needs a
            // signature later keeps it through `system/signature:keep`.

            let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("content_hash"),
                entity_ecf::Value::Bytes(stored_hash.to_bytes().to_vec()),
            )]));
            let result = Entity::new(entity_types::TYPE_TREE_PUT_RESULT, data)
                .map_err(|e| HandlerError::Internal(e.to_string()))?;
            Ok(HandlerResult::ok(result))
        }
    }

    async fn handle_snapshot(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let params = decode_params(ctx);

        // V7 §3.2: prefer resource_target (dispatch-layer auth covers it).
        // Sanctioned fallback to params.prefix carries a handler-side auth
        // obligation — see the explicit check below.
        // §5.2's subject rule (0.8.2.20) — the effective set. `single_effective_target`
        // rather than `require_single_resource_path` because a snapshot prefix is
        // a prefix, and because the empty case has a legitimate `params.prefix`
        // fallback below.
        //
        // §3.3's two empties (0.8.2.24), same rule as `handle_get`: the
        // `params.prefix` fallback IS this operation's absent-case behaviour, so
        // a caller who named a target and excluded it must not be handed it.
        // Routed as wider than N6's own worklist, which names `get` only — the
        // normative sentence is §3.3's and it binds *"an operation that does NOT
        // require"* a resource, which is the whole of this file's optional-
        // resource set.
        let prefix = match entity_handler::single_effective_target(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "system/tree:snapshot",
        ) {
            Err(e) => return Ok(e),
            Ok(entity_handler::ResourceSubject::One(p)) => p,
            Ok(entity_handler::ResourceSubject::SelfExcluded) => {
                return Ok(entity_handler::self_excluded_refusal(
                    "system/tree:snapshot",
                ))
            }
            Ok(entity_handler::ResourceSubject::Absent) => params
                .as_ref()
                .and_then(|p| {
                    let map = p.as_map()?;
                    map_get_text(map, "prefix")
                })
                .unwrap_or_default(),
        };

        if !validate_prefix(&prefix) {
            return error_result(
                STATUS_BAD_REQUEST,
                "invalid_prefix",
                "non-empty prefix must end with '/'",
            );
        }

        // §6.3 / §6.7 — UNCONDITIONALLY, not only on the `params.prefix` arm.
        //
        // This check used to be gated on `from_params`, under a comment reading
        // *"when the path came from params the dispatch-layer capability check
        // did not see this path"* — true, and an incomplete statement of when
        // the two layers disagree. `F68`/`CP-12a` is the case where the path
        // came from `resource_target` and the dispatch-layer check **still** did
        // not see it, because the caller excluded its own target; 0.8.2.20
        // withdraws the secondary-check characterization for exactly that
        // reason. The `from_params` distinction is gone rather than widened:
        // there is no path into this function on which the handler-level check
        // is redundant.
        // `"get"`, not `"snapshot"` — EXTENSION-TREE §11's `map_operation` row.
        // See `authorize_path` for why the unmapped name is a fail-open.
        if let Err(e) = self.authorize_path(ctx, "get", &prefix) {
            return Ok(e);
        }

        // ⛔ **A snapshot is a COMMITMENT, and §11's `diff` exemption is a claim
        // about this function.** (V7 §6.3, EXTENSION-TREE §11 — the row go drove
        // against us at `exclude_matrix.snapshot_diff_no_leak`, 2026-09-12.)
        //
        // The prefix check above authorizes the prefix *string*; what leaves
        // here is a trie root committing to the *set* underneath it — `CP-12a`'s
        // wider class again, one surface past the listing and extract filters.
        // What makes it worse than either is the second half: §11 exempts `diff`
        // from path checks, and that exemption is sound **only** while a
        // snapshot cannot commit to bindings the caller may not see. Compose the
        // two and the excluded key and its content hash fall out of
        // `diff(empty, scoped).added` — through the one operation the spec says
        // needs no authority. Measured against us: `secret` present in `added`
        // under a cap whose `resources.exclude` names it, with the direct
        // `get` on that same path correctly `403`.
        //
        // **A path-check EXEMPTION is a claim about the exempt operation's
        // upstream PRODUCER.** `diff` reads two roots and authorizes neither, so
        // the authority that governs its output was spent when the root was
        // minted. Nothing about `handle_diff` is wrong; the entire fix is here.
        //
        // Filtering *before* `build_trie` is re-rooting, not redaction: the root
        // is the canonical trie over what the caller may see, so it is internally
        // complete, verifiable, and diffable — as opposed to handing back the
        // full root and filtering the diff, which would leave the excluded hash
        // reachable to anyone who walks the root's nodes directly.
        let cap_scoped = Self::cap_filter_active(ctx);

        // Fast path: EXTENSION-TREE §3.4 — if an incremental trie root is
        // being maintained for this prefix, return it directly.
        //
        // ⚠ **Bypassed under a scoped cap, and that is the load-bearing half of
        // the fix.** The tracked root is maintained by `RootTrackerEngine` over
        // *every* binding under the prefix — it is a peer-level artifact with no
        // caller in scope when it is built. A filter added only to the rebuild
        // branch below would therefore be skipped whenever a root happened to be
        // tracked for the prefix: same request, same cap, and the leak present or
        // absent depending on whether a `system/tree/root/{prefix}` binding
        // exists. That is the worst available failure mode, because the surviving
        // test would pass on an untracked fixture.
        if !cap_scoped {
            // ⛔ A tracked root the index could not read is `500`, never a
            // rebuild: the two answers commit to the same set only while the
            // read succeeds, and *could not say* is not *not tracked*.
            let tracked = match self.lookup_tracked_root(&prefix).await {
                Ok(tracked) => tracked,
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        &format!("tracked root for {prefix}"),
                    ))
                }
            };
            if let Some(tracked) = tracked {
                tracing::debug!(prefix = %prefix, root = %tracked, "tree snapshot: tracked root");
                let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                    entity_ecf::text("root"),
                    entity_ecf::Value::Bytes(tracked.to_bytes().to_vec()),
                )]));
                let snapshot = Entity::new(entity_types::TYPE_TREE_SNAPSHOT, data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                return Ok(HandlerResult::ok(snapshot));
            }
        }

        // Collect all bindings under prefix, per-binding filtered against the
        // caller capability exactly as `handle_extract` and the listing are.
        // `"get"` per EXTENSION-TREE §11's `map_operation` row — see
        // `authorize_path` for why the unmapped name is a fail-open — and the
        // filter runs on the entry's own ABSOLUTE path, which is the frame
        // `check_path_permission` canonicalizes in.
        // ⛔ A listing that failed partway is an error (store DRAFT 2 §5.4),
        // never a trie over the part that was read.
        let entries = match entity_store::scan_all(self.location_index.as_ref(), &prefix).await {
            Ok(entries) => entries,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    &format!("snapshot of {prefix}"),
                ))
            }
        };
        let mut bindings = BTreeMap::new();
        for entry in &entries {
            if cap_scoped && !self.path_allowed(ctx, "get", &entry.path) {
                continue;
            }
            let rel = entry.path.strip_prefix(&prefix).unwrap_or(&entry.path);
            bindings.insert(rel.to_string(), entry.hash);
        }

        tracing::debug!(prefix = %prefix, bindings = bindings.len(), "tree snapshot: building trie");

        // Build content-addressed trie per EXTENSION-TREE v3.2 §3.3
        let root_hash = trie::build_trie(self.content_store.as_ref(), &bindings)
            .map_err(|e| HandlerError::Internal(format!("trie build: {}", e)))?;

        tracing::debug!(prefix = %prefix, root = %root_hash, bindings = bindings.len(), "tree snapshot: built");

        // Return {root} per spec (I3 amendment: prefix removed from snapshot)
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("root"),
            entity_ecf::Value::Bytes(root_hash.to_bytes().to_vec()),
        )]));
        let snapshot = Entity::new(entity_types::TYPE_TREE_SNAPSHOT, data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult::ok(snapshot))
    }

    /// A snapshot named by `diff`/`merge`: the content store first, then the
    /// request's `included`. ⛔ K-41: a snapshot held and unreadable is `Err`
    /// (`500 storage_error`), never `404 snapshot_not_found`.
    async fn load_snapshot(
        &self,
        ctx: &HandlerContext,
        hash: &Hash,
    ) -> Result<Option<Entity>, entity_store::StoreError> {
        Ok(match self.content_store.load(hash).await? {
            Some(e) => Some(e),
            None => ctx.included.get(hash).cloned(),
        })
    }

    /// Read `anchor` once (see [`Anchor`]): `Err` is a refusal to answer
    /// verbatim (the listing failed), never *admits nothing*.
    async fn load_anchor(
        &self,
        ctx: &HandlerContext,
        anchor: &mut Anchor,
    ) -> Result<(), HandlerResult> {
        if !anchor.pending() {
            return Ok(());
        }
        let prefix = anchor.prefix.clone().unwrap_or_default();
        if anchor.as_anchor
            && (prefix.is_empty()
                || !validate_prefix(&prefix)
                || !self.path_allowed(ctx, "get", &prefix))
        {
            anchor.loaded = Some(None);
            return Ok(());
        }
        let entries = entity_store::scan_all(self.location_index.as_ref(), &prefix)
            .await
            .map_err(|e| {
                entity_handler::store_refusal_result(&e, &format!("the trie at {prefix}"))
            })?;
        let mut bindings = BTreeMap::new();
        for entry in &entries {
            if !self.path_allowed(ctx, "get", &entry.path) {
                continue;
            }
            let rel = entry.path.strip_prefix(&prefix).unwrap_or(&entry.path);
            bindings.insert(rel.to_string(), entry.hash);
        }
        let built = trie::build_trie_edit(&bindings).map_err(|e| {
            HandlerResult::error(
                entity_handler::STATUS_INTERNAL_ERROR,
                entity_handler::error_entity("internal_error", &format!("trie build: {e}")),
            )
        })?;
        let snap_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("root"),
            entity_ecf::Value::Bytes(built.root.to_bytes().to_vec()),
        )]));
        let snapshot = Entity::new(entity_types::TYPE_TREE_SNAPSHOT, snap_data).map_err(|e| {
            HandlerResult::error(
                entity_handler::STATUS_INTERNAL_ERROR,
                entity_handler::error_entity("internal_error", &e.to_string()),
            )
        })?;
        anchor.loaded = Some(Some(CallerTrie {
            snapshot_hash: snapshot.content_hash,
            shape: SnapshotShape::Root(built.root),
            nodes: built
                .nodes
                .into_iter()
                .map(|n| (n.content_hash, n))
                .collect(),
        }));
        Ok(())
    }

    /// `diff` under a principal (A-67 DRAFT 3 Amendment 1 §13.1, core -L
    /// L1–L3 and Amendment 3 item 5). Each snapshot is admitted by
    /// **supplied** — its entity carried in this request — or as the
    /// **current** snapshot of `prefix`, which the caller may `get` under.
    /// Nothing else, and never the store: a snapshot held and not admitted is
    /// `404 snapshot_not_found` with the bytes a snapshot not held gets. Every
    /// node the walk reads is admitted like a leaf — carried, or a node of the
    /// trie the caller reads at `prefix` — so a node that is neither misses
    /// at the same step a node not held does: `502 incomplete_walk` (§3.8 R1).
    #[allow(clippy::type_complexity)]
    async fn diff_admitted(
        &self,
        ctx: &HandlerContext,
        prefix: Option<String>,
        base: Hash,
        target: Hash,
    ) -> Result<Result<(BTreeMap<String, Hash>, BTreeMap<String, Hash>), HandlerResult>, HandlerError>
    {
        let mut anchor = Anchor::snapshot(prefix);
        let mut shapes = Vec::with_capacity(2);
        for (which, named) in [("base", base), ("target", target)] {
            let shape = if let Some(e) = supplied_in(&ctx.included, &named) {
                if let Some(refusal) = not_a_snapshot(which, e) {
                    return refusal.map(Err);
                }
                snapshot_shape(&e.data).ok_or_else(|| {
                    HandlerError::InvalidParams(format!(
                        "failed to decode {which} snapshot bindings"
                    ))
                })?
            } else {
                if let Err(refusal) = self.load_anchor(ctx, &mut anchor).await {
                    return Ok(Err(refusal));
                }
                match anchor.trie() {
                    Some(t) if t.snapshot_hash == named => t.shape.clone(),
                    _ => {
                        return error_result(
                            STATUS_NOT_FOUND,
                            "snapshot_not_found",
                            &format!("{which} snapshot not found"),
                        )
                        .map(Err)
                    }
                }
            };
            shapes.push((named, shape));
        }
        loop {
            let walked = {
                let read = |h: &Hash| {
                    supplied_in(&ctx.included, h)
                        .or_else(|| anchor.node(h))
                        .cloned()
                };
                shapes
                    .iter()
                    .map(|(named, shape)| walk_snapshot(&read, shape, *named))
                    .collect::<Result<Vec<_>, _>>()
            };
            match walked {
                Ok(mut pair) => {
                    let target = pair.pop().unwrap_or_default();
                    let base = pair.pop().unwrap_or_default();
                    return Ok(Ok((base, target)));
                }
                // A node not carried may be one of the anchor's: read it once.
                Err(_) if anchor.pending() => {
                    if let Err(refusal) = self.load_anchor(ctx, &mut anchor).await {
                        return Ok(Err(refusal));
                    }
                }
                Err(w) => return incomplete_walk_result("diff", &w).map(Err),
            }
        }
    }

    async fn handle_diff(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let params = decode_params(ctx)
            .ok_or_else(|| HandlerError::InvalidParams("params required for diff".into()))?;
        let params_map = params
            .as_map()
            .ok_or_else(|| HandlerError::InvalidParams("params must be a map".into()))?;

        let base_bytes = map_get_bytes(params_map, "base")
            .ok_or_else(|| HandlerError::InvalidParams("base hash required".into()))?;
        let target_bytes = map_get_bytes(params_map, "target")
            .ok_or_else(|| HandlerError::InvalidParams("target hash required".into()))?;

        let base_hash =
            Hash::from_bytes(base_bytes).map_err(|e| HandlerError::InvalidParams(e.to_string()))?;
        let target_hash = Hash::from_bytes(target_bytes)
            .map_err(|e| HandlerError::InvalidParams(e.to_string()))?;

        // ⛔ **`prefix` is the anchor, and the only road to a snapshot the
        // caller did not supply** (A-67 DRAFT 3 §12.3; Amendment 1 §13.1, which
        // replaces it). §4.2's *"no path-level authorization"* and §11's `diff`
        // row are withdrawn as exemptions: a snapshot is `{root}`, so anyone who
        // knows a root can build one, and a diff from the empty trie lists
        // every path and hash under it (`tree_diff_leaked_root`).
        let prefix = map_get_text(params_map, "prefix")
            .filter(|p| !p.is_empty())
            .map(|raw| entity_entity::EntityUri::qualify_path(&raw, &self.local_peer_id));

        let (base_bindings, target_bindings) = if admission_applies(ctx) {
            match self
                .diff_admitted(ctx, prefix, base_hash, target_hash)
                .await?
            {
                Ok(pair) => pair,
                Err(refusal) => return Ok(refusal),
            }
        } else {
            // The peer's own act (§6.8 rows 2 and 3): what it holds, then what
            // the request carried.
            let mut walked = Vec::with_capacity(2);
            for (which, named) in [("base", base_hash), ("target", target_hash)] {
                let entity = match self.load_snapshot(ctx, &named).await {
                    Err(e) => return storage_error(&named, &e),
                    Ok(Some(e)) => e,
                    Ok(None) => {
                        return error_result(
                            STATUS_NOT_FOUND,
                            "snapshot_not_found",
                            &format!("{which} snapshot not found"),
                        )
                    }
                };
                if let Some(refusal) = not_a_snapshot(which, &entity) {
                    return refusal;
                }
                let shape = snapshot_shape(&entity.data).ok_or_else(|| {
                    HandlerError::InvalidParams(format!(
                        "failed to decode {which} snapshot bindings"
                    ))
                })?;
                walked.push((named, shape));
            }
            let read = entity_store::load_for_sync_walk(
                self.content_store.as_ref(),
                &ctx.included,
                |read| {
                    walked
                        .iter()
                        .map(|(named, shape)| walk_snapshot(read, shape, *named))
                        .collect::<Result<Vec<_>, _>>()
                },
            )
            .await;
            match read {
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "diff: a trie node",
                    ))
                }
                // §3.8 R1: a node the walk needed and could not resolve.
                Ok(Err(w)) => return incomplete_walk_result("diff", &w),
                Ok(Ok(mut pair)) => {
                    let target = pair.pop().unwrap_or_default();
                    let base = pair.pop().unwrap_or_default();
                    (base, target)
                }
            }
        };

        // Compare
        let mut added: BTreeMap<String, Hash> = BTreeMap::new();
        let mut removed: BTreeMap<String, Hash> = BTreeMap::new();
        let mut changed: BTreeMap<String, (Hash, Hash)> = BTreeMap::new();
        let mut unchanged: u64 = 0;

        // Check target for added/changed
        for (path, target_h) in &target_bindings {
            match base_bindings.get(path) {
                None => {
                    added.insert(path.clone(), *target_h);
                }
                Some(base_h) if base_h != target_h => {
                    changed.insert(path.clone(), (*base_h, *target_h));
                }
                Some(_) => {
                    unchanged += 1;
                }
            }
        }
        // Check base for removed
        for (path, base_h) in &base_bindings {
            if !target_bindings.contains_key(path) {
                removed.insert(path.clone(), *base_h);
            }
        }

        // Build diff entity
        let added_pairs: Vec<(entity_ecf::Value, entity_ecf::Value)> = added
            .iter()
            .map(|(p, h)| {
                (
                    entity_ecf::text(p),
                    entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
                )
            })
            .collect();

        let changed_pairs: Vec<(entity_ecf::Value, entity_ecf::Value)> = changed
            .iter()
            .map(|(p, (bh, th))| {
                (
                    entity_ecf::text(p),
                    entity_ecf::Value::Map(vec![
                        (
                            entity_ecf::text("base_hash"),
                            entity_ecf::Value::Bytes(bh.to_bytes().to_vec()),
                        ),
                        (
                            entity_ecf::text("target_hash"),
                            entity_ecf::Value::Bytes(th.to_bytes().to_vec()),
                        ),
                    ]),
                )
            })
            .collect();

        let removed_pairs: Vec<(entity_ecf::Value, entity_ecf::Value)> = removed
            .iter()
            .map(|(p, h)| {
                (
                    entity_ecf::text(p),
                    entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
                )
            })
            .collect();

        let diff_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("added"),
                entity_ecf::Value::Map(added_pairs),
            ),
            (
                entity_ecf::text("base"),
                entity_ecf::Value::Bytes(base_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("changed"),
                entity_ecf::Value::Map(changed_pairs),
            ),
            (
                entity_ecf::text("removed"),
                entity_ecf::Value::Map(removed_pairs),
            ),
            (
                entity_ecf::text("target"),
                entity_ecf::Value::Bytes(target_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("unchanged"),
                entity_ecf::integer(unchanged as i64),
            ),
        ]));

        let diff_entity = Entity::new(entity_types::TYPE_TREE_DIFF, diff_data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult::ok(diff_entity))
    }

    /// Ingest `params.source_envelope` (EXTENSION-TREE §5.2) into the content
    /// store and return the root snapshot's hash.
    ///
    /// ⛔ **Read from `ctx.params.data` as a RAW BYTE SLICE, never from the
    /// decoded params `Value`.** `params.data` is the entity's on-wire CBOR
    /// (`decode_entity` captures it as a slice for exactly this reason), and an
    /// envelope's entities are entities: §5.4 forbids a decode+re-encode of
    /// `data`, so the only conformant way to reach them is to keep the bytes.
    /// The previous implementation walked the decoded `ciborium::Value` and
    /// rebuilt each entity with `ciborium::into_writer` — which normalizes
    /// non-minimal integer and length encodings and folds indefinite-length
    /// items to definite. For an ECF-canonical entity that is the identity, so
    /// every fixture in this tree and every cross-impl vector passed; for an
    /// entity authored anywhere else the rebuilt bytes hash to a **different**
    /// address, the entity landed at a hash the source trie does not name, and
    /// the merge reported `200 applied:N` over bindings that resolve to
    /// nothing. Silent partial data loss with a success report.
    ///
    /// ⚠ The far more damaging case is a re-addressed **trie node**:
    /// `trie::collect_bindings_into` skips a `Link` it cannot load, so one lost
    /// node drops an entire subtree from the merge — still `200`, still a
    /// plausible `applied` count.
    ///
    /// Routing this through [`entity_wire::decode_envelope`] also closes a
    /// second gap, and it is the one our own charter predicts: `source_envelope`
    /// is **an envelope built from received bytes at a site that is not
    /// `decode_envelope`**, so §3.1's key-binds-value check — the guard against
    /// filing an entity under a hash it does not hash to — never ran on it.
    /// It runs now, and a mis-keyed entry is `400 hash_mismatch` rather than a
    /// silent re-address.
    ///
    /// Returns `Ok(Ok((root, included)))` on success — `included` is what the
    /// sync CARRIED, which item 34's keepers keep from before each binding —
    /// and `Ok(Err(response))` for a coded refusal the caller should return
    /// verbatim.
    fn ingest_source_envelope(
        &self,
        ctx: &HandlerContext,
    ) -> Result<Result<IngestedEnvelope, HandlerResult>, HandlerError> {
        let raw = entity_wire::cbor_map_field_raw(&ctx.params.data, "source_envelope").ok_or_else(
            || {
                HandlerError::InvalidParams(
                    "source_envelope is not addressable in the params CBOR".into(),
                )
            },
        )?;

        // Unwrap the `{type, data}` entity wrapper the continuation inject mode
        // and both SDK producers use — by raw slice, so the envelope inside it
        // is still its own on-wire bytes. A bare envelope (no `type`) is
        // accepted as-is, which is the other shape §5.2 admits.
        //
        // ⛔ **A typed decode refuses an entity of another type** (cut B B-5,
        // workbench-go `-11-06-e`). The wrapper is an envelope or it is not
        // one: a continuation step with no `on_error` forwards an ERROR result
        // here (CONTINUATION §3.4), and unwrapped by shape it decoded as an
        // envelope with no `root` and answered `400 … not a decodable
        // envelope` — the upstream refusal's own code lost. It is named now.
        let envelope_bytes = match (
            entity_wire::cbor_map_field_raw(raw, "type"),
            entity_wire::cbor_map_field_raw(raw, "data"),
        ) {
            (Some(ty), Some(data)) => {
                let ty: Option<String> = ciborium::from_reader::<ciborium::Value, _>(ty)
                    .ok()
                    .and_then(|v| v.as_text().map(String::from));
                if ty.as_deref() != Some(entity_types::TYPE_ENVELOPE) {
                    let ty = ty.unwrap_or_default();
                    let mut msg = format!(
                        "source_envelope is a {ty:?}, not a {:?}",
                        entity_types::TYPE_ENVELOPE
                    );
                    if ty == entity_types::TYPE_ERROR {
                        let upstream = ciborium::from_reader::<ciborium::Value, _>(data).ok();
                        let field = |k: &str| {
                            upstream.as_ref().and_then(|v| {
                                v.as_map()?
                                    .iter()
                                    .find(|(kk, _)| kk.as_text() == Some(k))
                                    .and_then(|(_, v)| v.as_text().map(String::from))
                            })
                        };
                        if let Some(code) = field("code") {
                            msg.push_str(&format!(
                                " — the upstream step answered {code}: {}",
                                field("message").unwrap_or_default()
                            ));
                        }
                    }
                    return Ok(Err(error_result(
                        STATUS_BAD_REQUEST,
                        "invalid_params",
                        &msg,
                    )?));
                }
                data
            }
            _ => raw,
        };

        // ⛔ **`decode_content_envelope`, not `decode_envelope`** — this
        // envelope is **content**, carried inside a `params` field, and it never
        // crossed a frame boundary. §3.1's closed wrapper (F121, carried-request
        // DRAFT 7) governs a *frame's* wrapper only; arch ruled this case by
        // name: *"an open-type value inside `data`, a `system/envelope`
        // included, stays open"* (§12d). Routing this through the closed decoder
        // to pick up one more check would refuse a merge the spec admits — the
        // over-enforcement direction of the same ruling.
        //
        // Everything else the closed decoder does still runs here: the
        // whole-frame canonical pass and §3.1's key-binds-value refusal below.
        let envelope = match entity_wire::decode_content_envelope(envelope_bytes) {
            Ok(e) => e,
            Err(entity_wire::WireError::IncludedKeyMismatch { key, actual }) => {
                // §3.1 / §5.2a — the same disposition `decode_envelope` earns at
                // the connection boundary, answered here because this envelope
                // arrived inside a params field and never crossed that boundary.
                return Ok(Err(error_result(
                    STATUS_BAD_REQUEST,
                    "hash_mismatch",
                    &format!(
                        "source_envelope.included entry keyed {key} holds an entity that \
                         hashes to {actual}"
                    ),
                )?));
            }
            Err(e) => {
                return Ok(Err(error_result(
                    STATUS_BAD_REQUEST,
                    "invalid_params",
                    &format!("source_envelope is not a decodable envelope: {e}"),
                )?));
            }
        };

        // B-5: what is merged is a snapshot. A root of another type was stored
        // and then decoded as a snapshot by data shape.
        if envelope.root.entity_type != entity_types::TYPE_TREE_SNAPSHOT {
            return Ok(Err(error_result(
                STATUS_BAD_REQUEST,
                "invalid_params",
                &format!(
                    "source_envelope root is a {:?}, not a {:?}",
                    envelope.root.entity_type,
                    entity_types::TYPE_TREE_SNAPSHOT
                ),
            )?));
        }

        // §1.8 item 1 on every entity before it enters the store: `content_hash`
        // rides the wire and is caller-controlled, so a self-inconsistent entity
        // is refused rather than silently re-stamped. `decode_envelope` has
        // already bound each included KEY to its entity; this is the other half.
        for entity in envelope.included.values() {
            if let Err(e) = entity.validate() {
                return Ok(Err(error_result(
                    STATUS_BAD_REQUEST,
                    "hash_mismatch",
                    &format!("source_envelope carries a self-inconsistent entity: {e}"),
                )?));
            }
            self.content_store
                .put(entity.clone())
                .map_err(|e| HandlerError::Internal(format!("store included entity: {e}")))?;
        }

        // The root is validated the same way. `decode_envelope` admits a
        // mis-stamped root by design (it has no key to bind it against), so the
        // check belongs here — and it must happen before the `put`, because
        // `ContentStore::put` keys by the stamped field.
        if let Err(e) = envelope.root.validate() {
            return Ok(Err(error_result(
                STATUS_BAD_REQUEST,
                "hash_mismatch",
                &format!("source_envelope root is self-inconsistent: {e}"),
            )?));
        }
        let root_hash = self
            .content_store
            .put(envelope.root)
            .map_err(|e| HandlerError::Internal(format!("store root entity: {e}")))?;
        Ok(Ok((root_hash, envelope.included)))
    }

    async fn handle_merge(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let params = decode_params(ctx)
            .ok_or_else(|| HandlerError::InvalidParams("params required for merge".into()))?;
        let params_map = params
            .as_map()
            .ok_or_else(|| HandlerError::InvalidParams("params must be a map".into()))?;

        // Resolve source snapshot hash: either from `source` (direct hash) or
        // from `source_envelope` (inline envelope entity from continuation chains).
        // source_envelope accepts the extract result directly — the merge handler
        // ingests the envelope's entities and uses the root snapshot as source.
        let source_hash = if let Some(source_bytes) = map_get_bytes(params_map, "source") {
            let h = Hash::from_bytes(source_bytes)
                .map_err(|e| HandlerError::InvalidParams(e.to_string()))?;
            // Skip zero hashes — fall through to source_envelope if present.
            if h.is_zero() {
                None
            } else {
                Some(h)
            }
        } else {
            None
        };
        // ⛔ **What the sync CARRIED: the request's `included` and the source
        // envelope's** (companion DRAFT 12 item 34; item 22). Each binding
        // below is written carrying it, so the extensions' keepers keep a
        // synced statement's entitled signatures BEFORE it is reachable.
        // Bound first, a reader saw the statement and not its signature —
        // and nothing ever kept it, so a synced cert or quorum update never
        // verified at the receiving side with nothing carried.
        let mut carried: HashMap<Hash, Entity> = ctx.included.clone();
        // What the source envelope SUPPLIED (-L §3 arm 1), apart from the
        // request's own `included`: its entries and its root.
        let mut env_supplied: BTreeMap<Hash, Entity> = BTreeMap::new();
        let from_envelope = source_hash.is_none();
        let source_hash = if let Some(h) = source_hash {
            h
        } else if cbor_map_get(params_map, "source_envelope").is_some() {
            match self.ingest_source_envelope(ctx)? {
                Ok((h, envelope_included)) => {
                    carried.extend(envelope_included.clone());
                    env_supplied = envelope_included;
                    h
                }
                Err(refusal) => return Ok(refusal),
            }
        } else {
            return Err(HandlerError::InvalidParams(
                "source snapshot hash or source_envelope required".into(),
            ));
        };

        let strategy =
            map_get_text(params_map, "strategy").unwrap_or_else(|| "no-overwrite".to_string());

        // Validate strategy
        match strategy.as_str() {
            "no-overwrite" | "source-wins" | "target-wins" => {}
            _ => {
                return error_result(
                    STATUS_BAD_REQUEST,
                    "invalid_params",
                    &format!("invalid merge strategy: {}", strategy),
                );
            }
        }

        let source_prefix = map_get_text(params_map, "source_prefix").unwrap_or_default();
        let target_prefix = map_get_text(params_map, "target_prefix").unwrap_or_default();
        let dry_run = map_get_bool(params_map, "dry_run").unwrap_or(false);

        // Extract peer-id namespace from the handler pattern (e.g., "/{peer_id}/system/tree").
        // The pattern is absolute — first segment after "/" is the peer_id.
        // Only qualifies bare prefixes when the namespace is actually a peer ID,
        // not when running in tests with unqualified patterns like "system/tree".
        let pattern_path = ctx.pattern.strip_prefix('/').unwrap_or(&ctx.pattern);
        let namespace = pattern_path.split('/').next().unwrap_or("");
        let namespace_is_peer_id = entity_entity::EntityUri::is_peer_id(namespace);

        // I3 amendment: prefix removed from snapshot entity.
        // Use source_prefix/target_prefix from merge params to compute target path.
        // Qualify bare prefixes with the local peer namespace when the handler is
        // registered under a peer-id-qualified pattern. Bare paths from continuation
        // params need the peer ID prefix that Go's NamespacedIndex would normally provide.
        let qualify = |p: &str| -> String {
            if p.is_empty() || !namespace_is_peer_id {
                return p.to_string();
            }
            // Already absolute or URI — pass through
            if p.starts_with('/') || p.starts_with("entity://") {
                return p.to_string();
            }
            format!("/{}/{}", namespace, p)
        };

        let apply_prefix = if !target_prefix.is_empty() {
            qualify(&target_prefix)
        } else if !source_prefix.is_empty() {
            qualify(&source_prefix)
        } else {
            // EXTENSION-TREE §5.2: "When neither [source_prefix nor
            // target_prefix] is provided, bindings use relative paths as-is."
            // As-is is PEER-RELATIVE: each path is qualified to this peer's
            // namespace (`target_of`, below), as go's namespaced index does.
            // A merge with no prefix cannot recover the snapshot's original
            // prefix, so an extract of `src/` lands at `/{peer}/a`, not at
            // `/{peer}/src/a`.
            String::new()
        };

        // ⛔ **A hash the request names admits nothing by itself** (core -L
        // L1–L3; A-67 DRAFT 3 §1, Amendment 1 §13.1, Amendment 2 §14.1). Under
        // a principal:
        // - `source` by hash is admitted only if SUPPLIED (carried in this
        //   request's `included`) or as the CURRENT snapshot of
        //   `source_prefix`, which the caller may `get` under. Otherwise `404
        //   snapshot_not_found`, the bytes a snapshot not held gets. The store
        //   is never asked: holding is not admission (L3).
        // - every trie node the walk reads is SUPPLIED (the request's or the
        //   envelope's `included`), a node of the admitted source anchor, or a
        //   node of the trie the caller reads at the PLACEMENT prefix of §5.2
        //   (G-20d-5: `target_prefix`, then `source_prefix`, then
        //   peer-relative). A node that is neither is `502 incomplete_walk`,
        //   the answer a node not held gets (Amendment 3 item 5).
        // - each LEAF is admitted below, after the `put` pre-pass.
        let admit = admission_applies(ctx);
        let mut source_anchor =
            Anchor::snapshot((!source_prefix.is_empty()).then(|| qualify(&source_prefix)));
        let mut via_source_anchor = false;
        let source_shape = if admit && !from_envelope {
            if let Some(e) = supplied_in(&ctx.included, &source_hash) {
                if let Some(refusal) = not_a_snapshot("source", e) {
                    return refusal;
                }
                snapshot_shape(&e.data).ok_or_else(|| {
                    HandlerError::InvalidParams("failed to decode source snapshot".into())
                })?
            } else {
                if let Err(refusal) = self.load_anchor(ctx, &mut source_anchor).await {
                    return Ok(refusal);
                }
                match source_anchor.trie() {
                    Some(t) if t.snapshot_hash == source_hash => {
                        via_source_anchor = true;
                        t.shape.clone()
                    }
                    _ => {
                        return error_result(
                            STATUS_NOT_FOUND,
                            "snapshot_not_found",
                            "source snapshot not found",
                        )
                    }
                }
            }
        } else {
            // The peer's own act, or a source the envelope supplied (and the
            // ingest above stored): the store, then the request.
            let source_entity = match self.load_snapshot(ctx, &source_hash).await {
                Err(e) => return storage_error(&source_hash, &e),
                Ok(Some(e)) => e,
                Ok(None) => {
                    return error_result(
                        STATUS_NOT_FOUND,
                        "snapshot_not_found",
                        "source snapshot not found",
                    )
                }
            };
            if let Some(refusal) = not_a_snapshot("source", &source_entity) {
                return refusal;
            }
            snapshot_shape(&source_entity.data).ok_or_else(|| {
                HandlerError::InvalidParams("failed to decode source snapshot".into())
            })?
        };

        let source_bindings = if admit {
            let placement = if !apply_prefix.is_empty() {
                apply_prefix.clone()
            } else if namespace_is_peer_id {
                format!("/{namespace}/")
            } else {
                String::new()
            };
            let mut target_trie = Anchor::target(Some(placement));
            loop {
                let walked = {
                    let read = |h: &Hash| {
                        supplied_in(&ctx.included, h)
                            .or_else(|| supplied_in(&env_supplied, h))
                            .or_else(|| source_anchor.node(h))
                            .or_else(|| target_trie.node(h))
                            .cloned()
                    };
                    walk_snapshot(&read, &source_shape, source_hash)
                };
                match walked {
                    Ok(bindings) => break bindings,
                    // Nodes an envelope omits as unchanged are the target's.
                    Err(_) if target_trie.pending() => {
                        if let Err(refusal) = self.load_anchor(ctx, &mut target_trie).await {
                            return Ok(refusal);
                        }
                    }
                    Err(w) => return incomplete_walk_result("merge", &w),
                }
            }
        } else {
            match entity_store::load_for_sync_walk(
                self.content_store.as_ref(),
                &ctx.included,
                |read| walk_snapshot(read, &source_shape, source_hash),
            )
            .await
            {
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "source snapshot: a trie node",
                    ))
                }
                // §3.8 R1: a node the walk needed and could not resolve.
                Ok(Err(w)) => return incomplete_walk_result("merge", &w),
                Ok(Ok(bindings)) => bindings,
            }
        };

        // EXTENSION-TREE §11 + §12.1 — **authorize every path before applying
        // any write, and fail the whole merge on the first denial.**
        //
        // > *"Merge requires `put` authorization on every path it writes. The
        // > handler MUST verify authorization before applying any writes."*
        //
        // This function carried **zero** authorization symbols. It reads no
        // resource target at all: the write prefix comes from
        // `params.target_prefix`, so the dispatch-level check never saw a single
        // one of these paths — §6.3 case 2, *a path resolved at handler time*,
        // and the most complete form of it in the tree, because one
        // caller-supplied string expands into N writes. `handle_snapshot` one
        // function up has carried a documented confused-deputy check for its own
        // `params` fallback since the proposal that introduced it; the two arms
        // beside it (`merge`, `extract`) were never swept, which is the
        // *sibling arms* miss our charter already names. `entity-core-go`
        // implements all three (`core/tree/operations.go`, per-path inside the
        // merge loop) and is the reference.
        //
        // Checked in a PRE-PASS rather than inside the apply loop, because
        // §12.1's MUST is atomicity: a denial on binding 40 of 50 must leave
        // zero writes, not 39. `dry_run` is checked too — a dry run discloses
        // which paths would conflict, which is the §6.7 read half.
        // ⛔ **No prefix: a relative path is PEER-RELATIVE** (EXTENSION-TREE
        // §5.2, *"bindings use relative paths as-is"*; core §3.2's
        // peer-relative paths, which go's namespaced index qualifies). This
        // wrote the bare relative key, which the boundary check below refuses
        // `400 invalid_path`, so no prefix-less merge could succeed at a peer
        // serving a peer-id namespace — go's DRAFT 13 keeper row was the first
        // to send one (`quorum_keeper_selects_from_what_the_merge_binds`,
        // `fixture: tree:merge answered 400 "invalid_path"`, at this commit's
        // parent too). One function names every target, so the authorization
        // pre-pass, the bind set and the loop cannot disagree.
        let target_of = |rel_path: &str| -> String {
            if apply_prefix.is_empty() {
                qualify(rel_path)
            } else {
                format!("{}{}", apply_prefix, rel_path)
            }
        };
        let merge_targets: Vec<String> = source_bindings
            .keys()
            .map(|rel_path| target_of(rel_path))
            .collect();
        // ⛔ **Path validation is a property of the BOUNDARY, not of the
        // channel** (§5.4 — 0.8.2.21). These write paths are built by
        // concatenation from `params.target_prefix` — a channel no
        // resource-target pre-validator sees, and `merge` reads no resource
        // target at all — so this function IS the admission step for them.
        // Before the authorization pre-pass, because a malformed path is not a
        // permission question: `403` on garbage tells the caller to go get a
        // capability for a path that cannot exist.
        //
        // In the same pre-pass as the §11/§12.1 authorization sweep, and for
        // the same reason: a refusal on binding 40 of 50 must leave zero
        // writes, not 39.
        //
        // ⚠ Bare `apply_prefix` — the `namespace_is_peer_id` false arm, which
        // only the unqualified-pattern unit fixtures take — yields a relative
        // target that `validate_absolute_path` correctly refuses. The check is
        // therefore scoped to the qualified case, which is every path a peer
        // actually serves; see `namespace_is_peer_id`.
        if namespace_is_peer_id {
            for target_path in &merge_targets {
                if let Err(msg) = validate_tree_boundary_path(target_path) {
                    return error_result(
                        STATUS_BAD_REQUEST,
                        "invalid_path",
                        &format!("merge target path is not a valid tree path: {}", msg),
                    );
                }
            }
        }
        for target_path in &merge_targets {
            if let Err(e) = self.authorize_path(ctx, "put", target_path) {
                tracing::warn!(
                    request_id = %ctx.request_id,
                    path = %target_path,
                    bindings = merge_targets.len(),
                    "tree merge: refused before any write (§11 / §12.1 atomic 403)"
                );
                return Ok(e);
            }
        }

        // ⛔ **Each LEAF is admitted before anything binds** (A-67 DRAFT 3 §1,
        // `source_envelope` row; go's `tree_merge_unsupplied_leaf`): only if
        // SUPPLIED (its entity carried, under the hash the peer computes),
        // already bound at its target, or READABLE — bound at `source_prefix` +
        // its relative path, which the caller may `get`. A trie naming a hash
        // the caller was never given and cannot read would otherwise bind it
        // where the caller CAN read it. `403 capability_denied`, atomic:
        // decided from the caller's request and the index alone, never from
        // whether the store holds the hash, so it confirms nothing.
        if admit && !via_source_anchor {
            let readable_root = (!source_prefix.is_empty()).then(|| qualify(&source_prefix));
            for (rel_path, leaf) in &source_bindings {
                if supplied_in(&ctx.included, leaf).is_some()
                    || supplied_in(&env_supplied, leaf).is_some()
                {
                    continue;
                }
                let target_path = target_of(rel_path);
                let lookup =
                    |p: String| async move { self.location_index.lookup(&p).await.map(|h| (p, h)) };
                let (_, at_target) = match lookup(target_path.clone()).await {
                    Ok(found) => found,
                    Err(e) => {
                        return Ok(entity_handler::store_refusal_result(
                            &e,
                            &format!("merge: the binding at {target_path} could not be read"),
                        ))
                    }
                };
                if at_target == Some(*leaf) {
                    continue;
                }
                if let Some(root) = &readable_root {
                    let source_path = format!("{root}{rel_path}");
                    match lookup(source_path).await {
                        Ok((p, Some(bound)))
                            if bound == *leaf && self.path_allowed(ctx, "get", &p) =>
                        {
                            continue
                        }
                        Ok(_) => {}
                        Err(e) => {
                            return Ok(entity_handler::store_refusal_result(
                                &e,
                                "merge: a source binding could not be read",
                            ))
                        }
                    }
                }
                tracing::warn!(
                    request_id = %ctx.request_id,
                    path = %target_path,
                    "tree merge: a leaf neither supplied nor readable (-L L1); refused before any write"
                );
                return error_result(
                    STATUS_FORBIDDEN,
                    "capability_denied",
                    &format!("merge: the leaf for {target_path} was neither supplied nor readable"),
                );
            }
        }

        let mut applied: u64 = 0;
        let mut skipped: u64 = 0;
        let mut conflicts: BTreeMap<String, (Hash, Hash, String)> = BTreeMap::new();
        let merge_emit_ctx = self.build_execution_context(ctx);
        // What this merge bound, in bind order — the arrival passes' input.
        let mut bound: Vec<(String, Hash)> = Vec::new();

        // ⛔ **What this merge BINDS, decided before it binds anything**
        // (companion DRAFT 13 item 42). The keepers select from bound state
        // and from this set — never from `carried`, which is in the content
        // store before any binding, so presence there is *carried*. A merge
        // that carries a quorum or a predecessor and does not bind it gives a
        // keeper nothing to select by; one that binds it does, in either
        // order. The arms mirror the loop below: an unbound path, or a
        // differing binding under `source-wins`.
        //
        // ⛔ A target whose binding cannot be read refuses the merge here,
        // before anything binds (§6.7.6 item 3): read as unbound, it would be
        // overwritten under `no-overwrite`.
        let mut binds: HashSet<Hash> = HashSet::new();
        if !dry_run {
            for (rel_path, source_h) in &source_bindings {
                let target_path = target_of(rel_path);
                let existing = match self.location_index.lookup(&target_path).await {
                    Ok(existing) => existing,
                    Err(e) => {
                        return Ok(entity_handler::store_refusal_result(
                            &e,
                            &format!("merge: the binding at {target_path} could not be read"),
                        ))
                    }
                };
                let rebinds = match existing {
                    None => true,
                    Some(existing_h) => {
                        existing_h != *source_h && strategy.as_str() == "source-wins"
                    }
                };
                if rebinds {
                    binds.insert(*source_h);
                }
            }
        }

        for (rel_path, source_h) in &source_bindings {
            let target_path = target_of(rel_path);

            let existing = match self.location_index.lookup(&target_path).await {
                Ok(existing) => existing,
                Err(e) => {
                    // What already bound stays bound and is judged; the rest
                    // is not attempted, and the merge answers the failure.
                    if !bound.is_empty() {
                        self.location_index.merge_committed_async(&bound).await;
                    }
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        &format!("merge: the binding at {target_path} could not be read"),
                    ));
                }
            };

            match existing {
                None => {
                    if !dry_run {
                        let _cascade = self
                            .location_index
                            .set_carrying_async(
                                &target_path,
                                *source_h,
                                merge_emit_ctx.clone(),
                                &carried,
                                &binds,
                            )
                            .await;
                        bound.push((target_path.clone(), *source_h));
                    }
                    applied += 1;
                }
                Some(existing_h) if existing_h == *source_h => {
                    skipped += 1;
                }
                Some(existing_h) => {
                    match strategy.as_str() {
                        "source-wins" => {
                            if !dry_run {
                                let _cascade = self
                                    .location_index
                                    .set_carrying_async(
                                        &target_path,
                                        *source_h,
                                        merge_emit_ctx.clone(),
                                        &carried,
                                        &binds,
                                    )
                                    .await;
                                bound.push((target_path.clone(), *source_h));
                            }
                            conflicts.insert(
                                target_path,
                                (existing_h, *source_h, "used-incoming".to_string()),
                            );
                            applied += 1;
                        }
                        "target-wins" => {
                            conflicts.insert(
                                target_path,
                                (existing_h, *source_h, "kept-existing".to_string()),
                            );
                            skipped += 1;
                        }
                        _ => {
                            // no-overwrite
                            conflicts.insert(
                                target_path,
                                (existing_h, *source_h, "unresolved".to_string()),
                            );
                            skipped += 1;
                        }
                    }
                }
            }
        }

        // ⛔ **The arrival passes run over the whole merge, once, after its last
        // binding** (`entity_store::PostMergeHook`; IDENTITY §6.3). This loop
        // binds in path order, so a pass judging each binding as it landed
        // would judge a cert before the quorum it names was reachable.
        if !bound.is_empty() {
            self.location_index.merge_committed_async(&bound).await;
        }

        // Build merge result
        // ⛔ **A conflict's `existing_hash` is an answer about a hash, so it
        // goes only to a caller that may `get` the target** (A-67 DRAFT 3 §3,
        // the TREE §5.1/§5.4 row; go's `tree_merge_conflict_names_existing`).
        // A put-only caller — and a `dry_run` writes nothing — gets
        // `incoming_hash` and `resolution` only: one value, one encoding, so
        // the member is ABSENT, never null or zero.
        let conflict_pairs: Vec<(entity_ecf::Value, entity_ecf::Value)> = conflicts
            .iter()
            .map(|(path, (existing_h, incoming_h, resolution))| {
                let mut fields = vec![
                    (
                        entity_ecf::text("incoming_hash"),
                        entity_ecf::Value::Bytes(incoming_h.to_bytes().to_vec()),
                    ),
                    (entity_ecf::text("resolution"), entity_ecf::text(resolution)),
                ];
                if !admit || self.path_allowed(ctx, "get", path) {
                    fields.push((
                        entity_ecf::text("existing_hash"),
                        entity_ecf::Value::Bytes(existing_h.to_bytes().to_vec()),
                    ));
                }
                (entity_ecf::text(path), entity_ecf::Value::Map(fields))
            })
            .collect();

        let result_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("applied"),
                entity_ecf::integer(applied as i64),
            ),
            (
                entity_ecf::text("conflicts"),
                entity_ecf::Value::Map(conflict_pairs),
            ),
            (
                entity_ecf::text("skipped"),
                entity_ecf::integer(skipped as i64),
            ),
            (entity_ecf::text("strategy"), entity_ecf::text(&strategy)),
        ]));

        let result_entity = Entity::new(entity_types::TYPE_TREE_MERGE_RESULT, result_data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult::ok(result_entity))
    }

    async fn handle_extract(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let params = decode_params(ctx);

        // Prefix from resource_target (priority) or params. The protocol
        // layer (`core/peer/src/connection.rs`) qualifies resource-target
        // paths via `EntityUri::qualify_path` before they arrive here, so
        // the resource-target branch is already absolute. The `params.prefix`
        // fallback comes through *un-qualified* — we absolutize it here so
        // that bare prefixes (e.g. `foo/`) resolve against the LI's absolute
        // bindings.
        // §5.2's subject rule (0.8.2.20) — the effective set, and §3.3's two
        // empties (0.8.2.24) exactly as `handle_snapshot` above. `extract`
        // returns an ENVELOPE OF EVERY BOUND ENTITY under the prefix, so serving
        // the `params.prefix` fallback to a self-excluded request is the widest
        // instance of the class in this file.
        let prefix = match entity_handler::single_effective_target(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "system/tree:extract",
        ) {
            Err(e) => return Ok(e),
            Ok(entity_handler::ResourceSubject::One(p)) => p,
            Ok(entity_handler::ResourceSubject::SelfExcluded) => {
                return Ok(entity_handler::self_excluded_refusal("system/tree:extract"))
            }
            Ok(entity_handler::ResourceSubject::Absent) => params
                .as_ref()
                .and_then(|p| {
                    let map = p.as_map()?;
                    map_get_text(map, "prefix").map(|raw| {
                        entity_entity::EntityUri::qualify_path(&raw, &self.local_peer_id)
                    })
                })
                .unwrap_or_default(),
        };

        if !validate_prefix(&prefix) {
            return error_result(
                STATUS_BAD_REQUEST,
                "invalid_prefix",
                "non-empty prefix must end with '/'",
            );
        }

        // §6.3 / §6.7 — `extract` takes `params.prefix` with the same fallback
        // `handle_snapshot` documents an auth obligation for, and performed
        // none. It is a READ that returns an envelope of every binding under
        // the prefix, so §6.7's act-neutral reading (0.8.2.20) is the whole
        // point: the harm is disclosure.
        // `"get"`, not `"extract"` — EXTENSION-TREE §11's `map_operation` row,
        // and the site where the unmapped name cost the most: what this function
        // returns is the bound entities themselves.
        if let Err(e) = self.authorize_path(ctx, "get", &prefix) {
            return Ok(e);
        }

        // Optional paths filter
        let paths_filter: Option<Vec<String>> = params.as_ref().and_then(|p| {
            let map = p.as_map()?;
            let arr = map_get_array(map, "paths")?;
            let paths: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_text().map(String::from))
                .collect();
            if paths.is_empty() {
                None
            } else {
                Some(paths)
            }
        });

        // ⛔ **Validate EVERY entry before reading ANY** (EXTENSION-TREE v4.9
        // §6.1/§6.2, ENTITY-CORE-PROTOCOL §5.4 — 0.8.2.21).
        //
        // `paths[]` is a caller-controlled array that reaches a tree-path
        // boundary through `params` — a channel the resource-target
        // pre-validator in `connection.rs` never sees. That asymmetry is the
        // whole of `CORE-PARAMS-PATH-TOTAL-1`: a peer that pre-validates only
        // the resource target answers `200` (or, in one sibling, crashed the
        // connection task) where a peer validating at the boundary answers
        // `400`.
        //
        // The disposition is `400 invalid_path` for the WHOLE request, no
        // partial result — and the deciding argument is the one this function's
        // own filter already makes. A well-formed path that binds nothing is
        // *absent* and is silently omitted, because that is what the filter is
        // FOR. So the question was never reject-vs-omit; it was whether
        // **malformed** and **absent** get the same answer. They must not: a
        // caller asking for ten paths and getting seven cannot tell garbage
        // from a missing binding, and *"fix your path"* is a different
        // instruction from *"that binding does not exist"*.
        //
        // Before reading any, not per-entry inside the loop, so the answer does
        // not depend on array order — and the sweep is `validate_path_input`
        // (the reserved dot prefixes, empty segments) plus the control-character
        // and absolute-path rules that make an entry not a *relative* path.
        if let Some(ref paths) = paths_filter {
            for rel_path in paths {
                if let Err(msg) = validate_extract_subpath(rel_path) {
                    return error_result(STATUS_BAD_REQUEST, "invalid_path", &msg);
                }
            }
        }

        // Collect bindings.
        //
        // §6.3's per-entry rule applies here for the same reason it applies to
        // a listing: the authorizer evaluated the prefix *string*, and what
        // leaves this function is the expanded *set* — with the bound entities
        // themselves in the envelope, so the disclosure is strictly wider than a
        // listing's name+hash. A per-entry filter rather than a refusal, matching
        // §6.3's listing MUST and `extensions/query`'s post-filter, which is the
        // in-tree model for an enumerating consumer.
        let mut bindings: BTreeMap<String, Hash> = if let Some(ref paths) = paths_filter {
            // Look up specific paths
            let mut map = BTreeMap::new();
            for rel_path in paths {
                let full_path = format!("{}{}", prefix, rel_path);
                // ⛔ A binding the index could not read is `500`, never left
                // out of the extract as if unbound.
                match self.location_index.lookup(&full_path).await {
                    Ok(Some(hash)) => {
                        map.insert(rel_path.clone(), hash);
                    }
                    Ok(None) => {}
                    Err(e) => {
                        return Ok(entity_handler::store_refusal_result(
                            &e,
                            &format!("extract at {full_path}"),
                        ))
                    }
                }
            }
            map
        } else {
            // List all under prefix — to the end, or `500` (§5.4).
            let entries = match entity_store::scan_all(self.location_index.as_ref(), &prefix).await
            {
                Ok(entries) => entries,
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        &format!("extract of {prefix}"),
                    ))
                }
            };
            entries
                .iter()
                .map(|e| {
                    let rel = e.path.strip_prefix(&prefix).unwrap_or(&e.path);
                    (rel.to_string(), e.hash)
                })
                .collect()
        };
        // `"get"` per §11, as at the prefix check above — and it is the same
        // base permission the listing filter uses, which is what §8.2's
        // *"entries the capability grants `get` access to"* and §6.3's
        // `filter_listing` both name. go filters extract entries with a literal
        // `"get"` at `operations.go:436`/`:457`; this row was `"extract"` here.
        bindings.retain(|rel_path, _| {
            self.path_allowed(ctx, "get", &format!("{}{}", prefix, rel_path))
        });

        // Build trie and snapshot entity as root. The build reads nothing: its
        // nodes are the ones it made, stored here and carried below.
        let built = trie::build_trie_edit(&bindings)
            .map_err(|e| HandlerError::Internal(format!("trie build: {}", e)))?;
        let root_hash = built.root;
        for node in &built.nodes {
            self.content_store
                .put(node.clone())
                .map_err(|e| HandlerError::Internal(format!("trie build: {}", e)))?;
        }
        let snap_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("root"),
            entity_ecf::Value::Bytes(root_hash.to_bytes().to_vec()),
        )]));
        let snapshot = Entity::new(entity_types::TYPE_TREE_SNAPSHOT, snap_data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        // ⛔ **Every entity here is spliced by its RAW `data` bytes** — built
        // through `entity_entity::Envelope` + `entity_wire::encode_envelope`,
        // never by decoding `data` into a `Value` and letting `to_ecf` write
        // it back (ENTITY-CORE-PROTOCOL §5.4 byte fidelity; §3.1's *"keyed by
        // its own content hash"*, normative in the SENDER direction since
        // 0.8.2.23).
        //
        // What this used to be — `raw_cbor_value(&entity.data)` into an
        // `entity_ecf::Value::Map` — is a decode+re-encode, and `to_ecf`
        // normalizes non-minimal integer and length encodings, folds
        // indefinite-length items to definite, sorts map keys, and **drops
        // tags** (`encode_value`'s `Value::Tag(_, inner)` arm). For every
        // entity our own codec authored those are all no-ops, which is
        // precisely why no in-tree test and no cross-impl vector could see it:
        // the transform is the identity on every value the fixture set can
        // produce. For an entity authored anywhere else, the re-encoded bytes
        // hash to something else — so this map's KEY (the true hash, taken
        // from the store) stopped addressing its own VALUE, and the receiver
        // stored the entity at a hash the trie does not name. Measured end to
        // end at `merge_from_an_envelope_preserves_entity_bytes`.
        //
        // go is immune by construction here: `entity.Entity.Data` is
        // `cbor.RawMessage`, so its encoder splices. This is the rust-shaped
        // half of the same rule.
        // `include`, not `included.insert` — it keys by the RECOMPUTED content
        // hash (§3.1, 0.8.2.23), which is what makes the map content-addressed
        // rather than stamp-addressed. With raw `data` now surviving the trip,
        // the two agree for every honestly-built entity and disagree exactly
        // where the receiver should refuse.
        let mut envelope = Envelope::new(snapshot.clone());
        // The snapshot rides in `included` as well as in `root` — the
        // receiver's `ContentStore::put` round-trip wants it addressable.
        envelope.include(snapshot.clone());

        // ⛔ **A bound leaf this peer does not hold is `502 incomplete_walk`,
        // never left out** (G-20d-8; A-67 DRAFT 3 Amendment 2 §14.1, the TREE
        // §6.2 row: *"R1 reaches a leaf value exactly when the operation's
        // result carries or depends on its bytes: extract's `included` …"*).
        // §6.2's *"`included` contains what is locally available … Receivers
        // can request missing entities separately"* is removed: it contradicted
        // §6.2's own MUST that walking the returned root never reaches an
        // entity outside `included`. This was `Ok(None) => {}` — a correct,
        // complete-looking, shorter envelope that verifies (§3.8's whole
        // defect). `declared_by` is the bucket node that binds it (R3). Read
        // before anything is assembled, so the refusal is the whole answer.
        let mut leaves: Vec<Entity> = Vec::with_capacity(bindings.len());
        for (rel_path, hash) in &bindings {
            match self.content_store.load(hash).await {
                Ok(Some(entity)) => leaves.push(entity),
                Ok(None) => {
                    let declared_by = trie::bucket_node_declaring(&built.nodes, rel_path, hash)
                        .unwrap_or(root_hash);
                    return incomplete_walk_result(
                        "extract",
                        &trie::IncompleteWalk {
                            missing_hash: *hash,
                            declared_by,
                        },
                    );
                }
                Err(e) => return storage_error(hash, &e),
            }
        }

        // All trie node entities (per TREE §6.2 — MUST include all reachable
        // nodes): every one the build made, which is every one the root reaches.
        for node in built.nodes {
            // Skip binding hashes (data entities are added below) and the snapshot itself
            let h = node.content_hash;
            if bindings.values().any(|bh| *bh == h) || h == snapshot.content_hash {
                continue;
            }
            envelope.include(node);
        }

        // Data entities referenced by bindings, every one held (above).
        for entity in leaves {
            envelope.include(entity);
        }

        let envelope_data = entity_wire::encode_envelope(&envelope);

        // EXTENSION-TREE §6 + PROPOSAL-CONTINUATION-TRANSFORM-AND-ENVELOPE-AMENDMENTS S3:
        // extract returns `system/envelope` (data bundle), NOT
        // `system/protocol/envelope` (a distinct protocol-message type).
        let envelope_entity = Entity::new(entity_types::TYPE_ENVELOPE, envelope_data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult::ok(envelope_entity))
    }
}

// `raw_cbor_value` — *"parse raw CBOR bytes back into a ciborium::Value for
// embedding in ECF output"* — is deliberately gone rather than left unused.
// It was the one helper in this file whose whole purpose was to carry an
// entity's `data` across a decode+re-encode, which §5.4 forbids; `extract`
// and `merge` were its only callers and both splice raw bytes now. A helper
// that exists is a helper the next inline-an-entity site will reach for.

#[derive(Debug, Error)]
pub enum TreeError {
    #[error("store error: {0}")]
    StoreError(String),
    /// ⛔ **The write did not land** (store DRAFT 2 §5.3), with the pair a
    /// dispatched write would answer: `500 storage_error` / `507 storage_full`
    /// from the store or its commit, or a pre-write refusal's own (`409
    /// cascade_depth_exceeded`, `400 invalid_path`). Nothing was bound; the
    /// content may remain, unbound (§6.7.6 item 1).
    #[error("{code} ({status}): {message}")]
    Refused {
        status: u32,
        code: String,
        message: String,
    },
}

impl TreeError {
    fn refused_by_store(e: &entity_store::StoreError, what: &str) -> Self {
        let (status, code) = entity_handler::store_refusal(e);
        Self::Refused {
            status,
            code: code.to_string(),
            message: format!("{what}: {e}"),
        }
    }

    fn refused_before_write(cascade: &CascadeResult) -> Self {
        match cascade
            .consumers_halted
            .first()
            .or(cascade.consumers_errored.first())
        {
            Some(halt) => Self::Refused {
                status: halt.error_code,
                code: halt.wire_code.clone(),
                message: halt.error_message.clone(),
            },
            None => Self::Refused {
                status: entity_handler::STATUS_INTERNAL_ERROR,
                code: "storage_error".to_string(),
                message: "the write was refused and named no reason".to_string(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    // Rows write and read through the toolkit's awaited forms; some still read
    // or bind the index directly with its synchronous storage primitives
    // (`get`, `set`, …), which step 5 keeps.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_capability::ResourceTarget;
    use entity_handler::STATUS_OK;
    use entity_store::LocationIndex;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

    fn test_peer_id() -> String {
        entity_crypto::Keypair::from_seed([42u8; 32])
            .peer_id()
            .to_string()
    }

    /// Qualify a bare test path to the shape the WIRE produces.
    ///
    /// Every test in this module used to bind and address bare paths
    /// (`docs/readme`). Since 0.8.2.20 the handler draws its subject from
    /// `effective_targets`, which **canonicalizes** (§5.2) — so a bare target
    /// arrives as `/{peer}/docs/readme`, which is also the only shape
    /// `validate_absolute_path` accepts and the only shape `connection.rs`
    /// ever hands a handler. The bare form was modelling a tree state this
    /// peer cannot produce; `qp` makes the fixtures match the wire.
    fn qp(path: &str) -> String {
        format!("/{}/{}", test_peer_id(), path)
    }

    fn make_tree() -> TreeHandler {
        TreeHandler::new(
            Arc::new(MemoryContentStore::new()),
            Arc::new(entity_store::Unhooked::new(Arc::new(
                MemoryLocationIndex::new(),
            ))),
            test_peer_id(),
        )
    }

    fn make_entity(type_str: &str, data_str: &str) -> Entity {
        let data = entity_ecf::to_ecf(&entity_ecf::text(data_str));
        Entity::new(type_str, data).unwrap()
    }

    /// Build a HandlerContext for testing tree operations.
    fn make_handler_context(
        operation: &str,
        params_value: Option<entity_ecf::Value>,
        resource_targets: Option<Vec<String>>,
    ) -> HandlerContext {
        // Build params entity from the data value
        let params_data_val = params_value.unwrap_or(entity_ecf::Value::Null);
        let params_data_bytes = entity_ecf::to_ecf(&params_data_val);
        let params_type = format!("system/tree/{}-params", operation);
        let params = Entity::new(&params_type, params_data_bytes).unwrap();

        // Build EXECUTE entity (still needed for ctx.execute)
        let execute_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("operation"), entity_ecf::text(operation)),
            (
                entity_ecf::text("request_id"),
                entity_ecf::text("test-req-1"),
            ),
            (entity_ecf::text("uri"), entity_ecf::text("system/tree")),
        ]));
        let execute = Entity::new(entity_types::TYPE_EXECUTE, execute_data).unwrap();

        let resource_target = resource_targets.map(|targets| ResourceTarget {
            targets,
            exclude: vec![],
        });

        HandlerContext {
            handler_grant: None,
            caller_capability: None,
            // §6.8 row 3: a bare fixture is the PEER invoking the handler
            // directly — no caller, no capability, the peer acting as tree
            // owner — and that row takes no Level-2 check. This is what
            // `authorize_path`'s old `!is_external` early return gave these
            // fixtures implicitly; naming it keeps them measuring the same
            // thing. A fixture that wants row 1 calls `arm_as_wire_caller`.
            principal_capability: None,
            serve_bound: None,
            peer_root: true,
            execute,
            params,
            // The QUALIFIED pattern, as `connection.rs` sets it. The bare form
            // made `handle_merge`'s `namespace_is_peer_id` test false, so bare
            // merge prefixes were never qualified and the fixtures were
            // exercising an unqualified write path production cannot reach.
            pattern: qp("system/tree"),
            suffix: String::new(),
            resource_target,
            author: None,
            session_peer_id: None,
            request_id: "test-req-1".to_string(),
            operation: operation.to_string(),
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
    }

    /// Arm a test context the way `connection.rs` arms an inbound wire
    /// EXECUTE — **all five fields together**.
    ///
    /// ⛔ **A fixture that sets `caller_capability` alone is measuring a
    /// context production cannot produce**, and under the row-1 unit it would
    /// measure the wrong row: `caller_capability` is attribution, and §6.8 row
    /// 1 reads `principal_capability` and `serve_bound`. The dispatcher sets
    /// them as a group; so does this.
    ///
    /// The serve bound here is the own-grant default (`/*/*`) because the tree
    /// handler declares no `max_scope` — so the ceiling admits everything and
    /// the rows below measure the PRINCIPAL half, which is what they are for.
    /// A fixture measuring the ceiling half passes a narrower bound.
    fn arm_as_wire_caller(ctx: &mut HandlerContext, cap: entity_capability::CapabilityToken) {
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

    fn decode_cbor(data: &[u8]) -> ciborium::Value {
        ciborium::from_reader(data).unwrap()
    }

    fn cbor_map_get<'a>(
        map: &'a [(ciborium::Value, ciborium::Value)],
        key: &str,
    ) -> &'a ciborium::Value {
        &map.iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .unwrap_or_else(|| panic!("key '{}' not found", key))
            .1
    }

    // -----------------------------------------------------------------------
    // Direct API tests (existing)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_put_get() {
        let tree = make_tree();
        let entity = make_entity("test/type", "hello");
        let hash = tree
            .put_async(&qp("test/path"), entity.clone())
            .await
            .unwrap()
            .0;
        let got = tree.load(&qp("test/path")).await.unwrap().unwrap();
        assert_eq!(got.content_hash, entity.content_hash);
        assert_eq!(got.content_hash, hash);
    }

    #[tokio::test]
    async fn test_get_missing() {
        let tree = make_tree();
        assert!(tree.load(&qp("nonexistent")).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_get_by_hash() {
        let tree = make_tree();
        let entity = make_entity("test/type", "hello");
        let hash = tree.put_async(&qp("test/path"), entity).await.unwrap().0;
        assert!(tree.load_by_hash(&hash).await.unwrap().is_some());
        assert!(tree.load_by_hash(&Hash::zero()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_has() {
        let tree = make_tree();
        assert!(!tree.location_index.probe(&qp("test/path")).await.unwrap());
        tree.put_async(&qp("test/path"), make_entity("test", "data"))
            .await
            .unwrap();
        assert!(tree.location_index.probe(&qp("test/path")).await.unwrap());
    }

    #[tokio::test]
    async fn test_remove() {
        let tree = make_tree();
        let entity = make_entity("test/type", "hello");
        tree.put_async(&qp("test/path"), entity.clone())
            .await
            .unwrap();
        let (removed, _) = tree.remove_async(&qp("test/path")).await.unwrap();
        assert!(removed.is_some());
        assert_eq!(removed.unwrap(), entity.content_hash);
        assert!(!tree.location_index.probe(&qp("test/path")).await.unwrap());
    }

    #[tokio::test]
    async fn test_remove_missing() {
        let tree = make_tree();
        assert!(tree
            .remove_async(&qp("nonexistent"))
            .await
            .unwrap()
            .0
            .is_none());
    }

    #[tokio::test]
    async fn test_list() {
        let tree = make_tree();
        tree.put_async(&qp("system/handler/a"), make_entity("test", "a"))
            .await
            .unwrap();
        tree.put_async(&qp("system/handler/b"), make_entity("test", "b"))
            .await
            .unwrap();
        tree.put_async(&qp("system/tree"), make_entity("test", "c"))
            .await
            .unwrap();

        let entries = entity_store::scan_all(tree.location_index.as_ref(), &qp("system/handler/"))
            .await
            .unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].path, qp("system/handler/a"));
        assert_eq!(entries[1].path, qp("system/handler/b"));
    }

    #[tokio::test]
    async fn test_put_overwrite() {
        let tree = make_tree();
        let e1 = make_entity("test", "first");
        let e2 = make_entity("test", "second");
        tree.put_async(&qp("path"), e1).await.unwrap();
        tree.put_async(&qp("path"), e2.clone()).await.unwrap();
        let got = tree.load(&qp("path")).await.unwrap().unwrap();
        assert_eq!(got.content_hash, e2.content_hash);
    }

    #[test]
    fn test_handler_pattern() {
        let tree = make_tree();
        assert_eq!(tree.pattern(), format!("/{}/system/tree", test_peer_id()));
        assert_eq!(tree.name(), "tree");
        assert_eq!(
            tree.operations(),
            &["get", "put", "snapshot", "diff", "merge", "extract", "create", "destroy"]
        );
    }

    // -----------------------------------------------------------------------
    // Listing tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_listing_basic() {
        let tree = make_tree();
        tree.put_async(&qp("local/files/a.txt"), make_entity("test", "a"))
            .await
            .unwrap();
        tree.put_async(&qp("local/files/b.txt"), make_entity("test", "b"))
            .await
            .unwrap();

        let ctx = make_handler_context("get", None, Some(vec![qp("local/files/")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, 200);
        assert_eq!(result.result.entity_type, entity_types::TYPE_TREE_LISTING);

        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();
        let count = cbor_map_get(map, "count").as_integer().unwrap();
        assert_eq!(i128::from(count), 2);
    }

    #[tokio::test]
    async fn test_listing_groups_children() {
        let tree = make_tree();
        tree.put_async(&qp("dir/a"), make_entity("test", "a"))
            .await
            .unwrap();
        tree.put_async(&qp("dir/sub/b"), make_entity("test", "b"))
            .await
            .unwrap();
        tree.put_async(&qp("dir/sub/c"), make_entity("test", "c"))
            .await
            .unwrap();

        let ctx = make_handler_context("get", None, Some(vec![qp("dir/")]));
        let result = tree.handle(&ctx).await.unwrap();
        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();

        let count = cbor_map_get(map, "count").as_integer().unwrap();
        assert_eq!(i128::from(count), 2);

        let entries = cbor_map_get(map, "entries").as_map().unwrap();

        let a_entry = cbor_map_get(entries, "a").as_map().unwrap();
        let a_hash = cbor_map_get(a_entry, "hash");
        assert!(a_hash.as_bytes().is_some(), "direct child should have hash");

        let sub_entry = cbor_map_get(entries, "sub").as_map().unwrap();
        let sub_hash = cbor_map_get(sub_entry, "hash");
        assert!(sub_hash.is_null(), "directory should have null hash");
        let sub_children = cbor_map_get(sub_entry, "has_children");
        assert_eq!(sub_children.as_bool(), Some(true));
    }

    #[tokio::test]
    async fn test_listing_empty_prefix() {
        let tree = make_tree();
        let ctx = make_handler_context("get", None, Some(vec![qp("nonexistent/")]));
        let result = tree.handle(&ctx).await.unwrap();
        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();
        let count = cbor_map_get(map, "count").as_integer().unwrap();
        assert_eq!(i128::from(count), 0);
    }

    // -----------------------------------------------------------------------
    // Handler dispatch tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_handler_get_entity() {
        let tree = make_tree();
        let entity = make_entity("test/type", "hello");
        tree.put_async(&qp("docs/readme"), entity.clone())
            .await
            .unwrap();

        let ctx = make_handler_context("get", None, Some(vec![qp("docs/readme")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(result.result.content_hash, entity.content_hash);
    }

    #[tokio::test]
    async fn test_handler_get_not_found() {
        let tree = make_tree();
        let ctx = make_handler_context("get", None, Some(vec![qp("missing/path")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_FOUND);
    }

    #[tokio::test]
    async fn test_handler_get_listing() {
        let tree = make_tree();
        tree.put_async(&qp("docs/a"), make_entity("test", "a"))
            .await
            .unwrap();
        let ctx = make_handler_context("get", None, Some(vec![qp("docs/")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(result.result.entity_type, entity_types::TYPE_TREE_LISTING);
    }

    #[tokio::test]
    async fn test_handler_unknown_operation() {
        let tree = make_tree();
        let ctx = make_handler_context("frobnicate", None, None);
        let result = tree.handle(&ctx).await.unwrap();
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

    // -----------------------------------------------------------------------
    // PUT operation tests
    // -----------------------------------------------------------------------

    /// ⛔ **D-16 AT A TREE WRITE: C0 AND DEL ARE REFUSED, C1 AND SPACE BIND
    /// `[MUST]`** (post-`0.8.3.29` D-16 ruling 4 — *"`CORE-TREE-PATH-FLEX-1`
    /// gains: refuse `a\x01b` and `a\x7fb` (`400 invalid_path`) at admission
    /// and at a tree write; accept `ab` and `a b`"*).
    ///
    /// ⚠ **The admitted half is the half this tree failed, and it failed
    /// SILENTLY in the direction a refusal row cannot see.** `path_is_storable`
    /// and two tree guards tested `char::is_control` — Rust's Unicode `Cc`
    /// category — which includes C1 (U+0080–U+009F). So `a\u{85}b` was refused
    /// here and stored at go and py: **a path one peer binds that another will
    /// not**, which is precisely the replication break at the seam that D-16's
    /// *"the path set must be one set"* argument exists to prevent. Every
    /// control-character row we had asserted a refusal, and a refusal row is
    /// green when the rule is too wide.
    ///
    /// Mutation-verified: restoring `char::is_control` in
    /// `entity_entity::path_rules_hold` reddens the two admitted rows and
    /// leaves the two refused rows green.
    #[tokio::test]
    async fn a_tree_write_refuses_c0_and_del_and_binds_c1_and_space() {
        let put_at = |segment: &str| {
            let inner = make_entity("test/doc", "d");
            let inner_data_val: ciborium::Value =
                ciborium::from_reader(inner.data.as_slice()).unwrap();
            let params = entity_ecf::Value::Map(vec![(
                entity_ecf::text("entity"),
                entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("content_hash"),
                        entity_ecf::Value::Bytes(inner.content_hash.to_bytes()),
                    ),
                    (entity_ecf::text("data"), inner_data_val),
                    (
                        entity_ecf::text("type"),
                        entity_ecf::text(&inner.entity_type),
                    ),
                ]),
            )]);
            let path = qp(&format!("docs/a{segment}b"));
            make_handler_context("put", Some(params), Some(vec![path]))
        };

        // REFUSED — §1.4's control characters, each paired below.
        for (probe, what) in [
            ("\u{01}", "U+0001"),
            ("\u{7f}", "U+007F DEL"),
            ("\u{1f}", "U+001F, the top of C0"),
        ] {
            let tree = make_tree();
            let result = tree.handle(&put_at(probe)).await.unwrap();
            assert_eq!(
                result.status, STATUS_BAD_REQUEST,
                "D-16 ({what}): a control character is refused at the tree write"
            );
            let (code, _) = entity_handler::decode_error_entity(&result.result)
                .expect("400 carries a system/protocol/error");
            assert_eq!(
                code.as_deref(),
                Some("invalid_path"),
                "assert the PAIR — a row reading only the status cannot see a wrong code"
            );
        }

        // ADMITTED — and the binding must actually land, not merely avoid a
        // `400`. A handler that answered `200` and bound nothing would pass a
        // status-only pairing.
        for (probe, what) in [
            ("\u{85}", "U+0085 NEL — C1, two UTF-8 bytes both >= 0x80"),
            ("\u{9f}", "U+009F — the other end of C1"),
            (" ", "SPACE — a naming character"),
        ] {
            let tree = make_tree();
            let result = tree.handle(&put_at(probe)).await.unwrap();
            assert_eq!(
                result.status, STATUS_OK,
                "D-16 ({what}): NOT a control character — refusing it makes a path go and \
                 py bind unbindable here, and the subtree stops replicating at the seam"
            );
            assert!(
                tree.load(&qp(&format!("docs/a{probe}b")))
                    .await
                    .unwrap()
                    .is_some(),
                "{what}: the binding landed — `200` with nothing bound is the quiet \
                 version of the same refusal"
            );
        }
    }

    /// ⛔ **No write rule at an invariant signature pointer** (post-`0.8.3.30`
    /// C §2 items 1 and 6; C §6 *"No write rule"*). D-17's `400
    /// signature_path_conflict`, the held slot and *"a verified binding is
    /// never displaced"* are withdrawn: a write under `system/signature/` is
    /// governed by capability like any other path, and a reader verifies what
    /// it reads there (`entity_handler::pointer_signature_verifies`).
    ///
    /// Each input below was refused under D-17 — a signature over another
    /// target, a signature by another key, junk, a non-signature entity, and a
    /// write over a verified occupant. Each is now `200` and lands **as
    /// given**. ⚠ The pair is the measurement: the control is a caller whose
    /// capability does not cover the pointer, which must still be `403` — a
    /// put that admitted everything would pass the first half alone.
    #[tokio::test]
    async fn c_a_write_at_a_signature_pointer_is_governed_by_capability_alone() {
        use entity_types::SignatureData;
        let kp = entity_crypto::Keypair::from_seed([42u8; 32]);
        let signer = kp.peer_entity().unwrap().content_hash;
        let stranger = entity_crypto::Keypair::from_seed([77u8; 32]);
        let t = Hash::compute("test/doc", b"the entity being signed");
        let t_prime = Hash::compute("test/doc", b"a DIFFERENT entity");
        let slot = qp(&format!("system/signature/{}", t.to_hex()));
        let sig = |kp: &entity_crypto::Keypair, target: Hash| {
            SignatureData {
                target,
                signer,
                signature: kp.sign(&target.to_bytes()).to_vec(),
            }
            .to_entity()
            .unwrap()
        };
        let params_for = |e: &Entity| {
            let data: ciborium::Value = ciborium::from_reader(e.data.as_slice()).unwrap();
            entity_ecf::Value::Map(vec![(
                entity_ecf::text("entity"),
                entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("content_hash"),
                        entity_ecf::Value::Bytes(e.content_hash.to_bytes()),
                    ),
                    (entity_ecf::text("data"), data),
                    (entity_ecf::text("type"), entity_ecf::text(&e.entity_type)),
                ]),
            )])
        };
        let tree = make_tree();
        let inputs = [
            ("the genuine signature", sig(&kp, t)),
            ("a signature over another target", sig(&kp, t_prime)),
            ("a signature by another key", sig(&stranger, t)),
            (
                "junk",
                SignatureData {
                    target: t,
                    signer,
                    signature: vec![0x5a; 64],
                }
                .to_entity()
                .unwrap(),
            ),
            (
                "an entity that is not a signature",
                Entity::new("test/other", entity_ecf::to_ecf(&entity_ecf::text("x"))).unwrap(),
            ),
            // Last: displaces whatever verified occupant the first row left.
            ("the genuine signature again", sig(&kp, t)),
        ];
        for (label, e) in &inputs {
            let ctx = make_handler_context("put", Some(params_for(e)), Some(vec![slot.clone()]));
            let r = tree.handle(&ctx).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "{label}: no write rule, so 200");
            assert_eq!(
                tree.load(&slot).await.unwrap().map(|b| b.content_hash),
                Some(e.content_hash),
                "{label}: lands as given — nothing is relocated, nothing is permanent"
            );
        }

        // Control: a caller whose capability does not cover the pointer.
        use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
        let cap = CapabilityToken {
            minted_under: None,
            grants: vec![GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/tree".into()]),
                resources: PathScope::new(vec![qp("app/*")]),
                operations: IdScope::new(vec!["put".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: Granter::Single(Hash::zero()),
            grantee: Hash::zero(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let mut ctx = make_handler_context(
            "put",
            Some(params_for(&sig(&kp, t))),
            Some(vec![slot.clone()]),
        );
        arm_as_wire_caller(&mut ctx, cap);
        assert_eq!(tree.handle(&ctx).await.unwrap().status, STATUS_FORBIDDEN);
    }

    /// ⛔ **Carrying persists nothing — no exception** (post-`0.8.3.30` C §2
    /// item 3; C §6 *"Carrying persists nothing"*). A `tree:put` carrying N
    /// verifying signatures over the put entity, each by a fresh key, is
    /// `200` and stores no signature and no identity from `included`. S-10 rev
    /// 9 bound them — in each SIGNER's namespace, for any signer the caller
    /// could mint a key for.
    #[tokio::test]
    async fn c_a_put_carrying_verifying_signatures_over_its_entity_stores_none_of_them() {
        use entity_types::SignatureData;
        let tree = make_tree();
        let e = Entity::new("test/doc", entity_ecf::to_ecf(&entity_ecf::text("body"))).unwrap();
        let data: ciborium::Value = ciborium::from_reader(e.data.as_slice()).unwrap();
        let params = entity_ecf::Value::Map(vec![(
            entity_ecf::text("entity"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("content_hash"),
                    entity_ecf::Value::Bytes(e.content_hash.to_bytes()),
                ),
                (entity_ecf::text("data"), data),
                (entity_ecf::text("type"), entity_ecf::text(&e.entity_type)),
            ]),
        )]);
        let mut ctx = make_handler_context("put", Some(params), Some(vec![qp("app/doc")]));
        let mut pointers = Vec::new();
        for seed in 1..=3u8 {
            let kp = entity_crypto::Keypair::from_seed([seed; 32]);
            let id = kp.peer_entity().unwrap();
            let sig = SignatureData {
                target: e.content_hash,
                signer: id.content_hash,
                signature: kp.sign(&e.content_hash.to_bytes()).to_vec(),
            }
            .to_entity()
            .unwrap();
            pointers.push((
                entity_hash::invariant_signature_path(kp.peer_id().as_str(), &e.content_hash),
                sig.content_hash,
                id.content_hash,
            ));
            ctx.included.insert(sig.content_hash, sig);
            ctx.included.insert(id.content_hash, id);
        }
        assert_eq!(tree.handle(&ctx).await.unwrap().status, STATUS_OK);
        for (path, sig_hash, id_hash) in pointers {
            assert!(
                tree.location_index.get(&path).is_none(),
                "nothing bound at {path}"
            );
            assert!(
                !tree.content_store.has(&sig_hash),
                "the signature is not stored"
            );
            assert!(
                !tree.content_store.has(&id_hash),
                "the identity is not stored"
            );
        }
    }

    /// `TREE-PREFIX-SLASH` (H-5 rule 4, §3.4.1a): a tracking-config is
    /// configured by `tree:put`, so a prefix without a trailing `/` is refused
    /// there — `400 invalid_params`, nothing bound. Control: the same config
    /// with the slash binds. The tracker used to drop it silently after a 200.
    #[tokio::test]
    async fn a_tracking_config_put_refuses_a_prefix_without_a_trailing_slash() {
        let tree = make_tree();
        let put = |prefix: &str| {
            let inner = root_tracker::tracking_config_entity(prefix, true).unwrap();
            let data: ciborium::Value = ciborium::from_reader(inner.data.as_slice()).unwrap();
            entity_ecf::Value::Map(vec![(
                entity_ecf::text("entity"),
                entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("content_hash"),
                        entity_ecf::Value::Bytes(inner.content_hash.to_bytes()),
                    ),
                    (entity_ecf::text("data"), data),
                    (
                        entity_ecf::text("type"),
                        entity_ecf::text(&inner.entity_type),
                    ),
                ]),
            )])
        };
        let path = qp("system/tree/tracking-config/slash");

        let ctx = make_handler_context("put", Some(put("project")), Some(vec![path.clone()]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST);
        let err = decode_cbor(&result.result.data);
        assert_eq!(
            cbor_map_get(err.as_map().unwrap(), "code").as_text(),
            Some("invalid_params")
        );
        assert!(
            !tree.location_index.probe(&path).await.unwrap(),
            "a refused config binds nothing"
        );

        let ctx = make_handler_context("put", Some(put("project/")), Some(vec![path.clone()]));
        assert_eq!(tree.handle(&ctx).await.unwrap().status, STATUS_OK);
        assert!(tree.location_index.probe(&path).await.unwrap());
    }

    #[tokio::test]
    async fn test_handler_put_store_entity() {
        let tree = make_tree();

        // Build an inline entity in params
        let inner = make_entity("test/doc", "my document");
        let inner_data_val: ciborium::Value = ciborium::from_reader(inner.data.as_slice()).unwrap();

        let params = entity_ecf::Value::Map(vec![(
            entity_ecf::text("entity"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("content_hash"),
                    entity_ecf::Value::Bytes(inner.content_hash.to_bytes()),
                ),
                (entity_ecf::text("data"), inner_data_val),
                (
                    entity_ecf::text("type"),
                    entity_ecf::text(&inner.entity_type),
                ),
            ]),
        )]);

        let ctx = make_handler_context("put", Some(params), Some(vec![qp("docs/readme")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(
            result.result.entity_type,
            entity_types::TYPE_TREE_PUT_RESULT
        );

        // Verify entity was stored
        let stored = tree.load(&qp("docs/readme")).await.unwrap().unwrap();
        assert_eq!(stored.content_hash, inner.content_hash);

        // Verify response contains content_hash
        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();
        let hash_bytes = cbor_map_get(map, "content_hash").as_bytes().unwrap();
        let returned_hash = Hash::from_bytes(hash_bytes).unwrap();
        assert_eq!(returned_hash, inner.content_hash);
    }

    #[tokio::test]
    async fn test_handler_put_remove_binding() {
        let tree = make_tree();
        tree.put_async(&qp("docs/readme"), make_entity("test", "data"))
            .await
            .unwrap();

        // Put with null entity → remove
        let params =
            entity_ecf::Value::Map(vec![(entity_ecf::text("entity"), entity_ecf::Value::Null)]);

        let ctx = make_handler_context("put", Some(params), Some(vec![qp("docs/readme")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();
        assert_eq!(cbor_map_get(map, "removed").as_bool(), Some(true));

        // Verify binding is gone
        assert!(!tree.location_index.probe(&qp("docs/readme")).await.unwrap());
    }

    #[tokio::test]
    async fn test_handler_put_remove_not_found() {
        let tree = make_tree();

        let params =
            entity_ecf::Value::Map(vec![(entity_ecf::text("entity"), entity_ecf::Value::Null)]);

        let ctx = make_handler_context("put", Some(params), Some(vec![qp("missing/path")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_FOUND);
    }

    /// §3.3 (0.8.2.20): `put` with no resource is the ABSENT case and answers
    /// **400 `path_required`** as a value, not a transport-level `Err`. The old
    /// shape was `Err(HandlerError::InvalidParams)`, which collapses the two
    /// §3.3 inputs into one generic refusal — the thing §3.3 names
    /// non-conformant — and gives the caller no code to branch on.
    #[tokio::test]
    async fn test_handler_put_missing_path() {
        let tree = make_tree();
        let ctx = make_handler_context("put", None, None);
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST);
        assert_eq!(error_code(&result), "path_required");
    }

    /// Decode the `code` field of a `system/protocol/error` result.
    ///
    /// Reads the decoded **key**, never a substring of the body: a code is
    /// `(status, field, spelling)` and a byte scan measures only the spelling.
    fn error_code(result: &HandlerResult) -> String {
        let v = decode_cbor(&result.result.data);
        let map = v.as_map().expect("error body is a map");
        cbor_map_get(map, "code")
            .as_text()
            .unwrap_or_default()
            .to_string()
    }

    /// [`error_code`] made **total**, for a row that collects rather than
    /// asserts. `error_code` panics on a non-error body, and a collecting row's
    /// whole job is to survive the answer it did not expect and report it — a
    /// mutation that turns a 400 into a 200 would otherwise die inside the
    /// helper and name no row at all (measured: it did, on the first run of
    /// `the_two_empties_split_on_every_resource_optional_tree_op`).
    fn describe_outcome(result: &HandlerResult) -> String {
        if result.result.entity_type != entity_types::TYPE_ERROR {
            return format!("(non-error body: {})", result.result.entity_type);
        }
        error_code(result)
    }

    // -----------------------------------------------------------------------
    // PUT expected_hash / CAS tests (ENTITY-CORE-PROTOCOL §3.9)
    // -----------------------------------------------------------------------

    /// Build `put` params for a CAS test: optional inline entity + optional expected_hash.
    fn put_params_with_expected(
        entity: Option<&Entity>,
        expected: Option<Hash>,
    ) -> entity_ecf::Value {
        let mut fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = Vec::new();
        if let Some(e) = entity {
            let inner_data_val: ciborium::Value = ciborium::from_reader(e.data.as_slice()).unwrap();
            // All three keys — §6.3 step 1 admits the value as a `core/entity`
            // before anything else looks at it, so a two-key fixture never
            // reaches the CAS behaviour these callers exist to exercise.
            fields.push((
                entity_ecf::text("entity"),
                entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("content_hash"),
                        entity_ecf::Value::Bytes(e.content_hash.to_bytes()),
                    ),
                    (entity_ecf::text("data"), inner_data_val),
                    (entity_ecf::text("type"), entity_ecf::text(&e.entity_type)),
                ]),
            ));
        } else {
            fields.push((entity_ecf::text("entity"), entity_ecf::Value::Null));
        }
        if let Some(h) = expected {
            fields.push((
                entity_ecf::text("expected_hash"),
                entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
            ));
        }
        entity_ecf::Value::Map(fields)
    }

    #[tokio::test]
    async fn test_handler_put_cas_match_succeeds() {
        let tree = make_tree();
        let e1 = make_entity("test", "v1");
        let h1 = tree.put_async(&qp("cas/path"), e1.clone()).await.unwrap().0;

        let e2 = make_entity("test", "v2");
        let params = put_params_with_expected(Some(&e2), Some(h1));
        let ctx = make_handler_context("put", Some(params), Some(vec![qp("cas/path")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(
            tree.load(&qp("cas/path"))
                .await
                .unwrap()
                .unwrap()
                .content_hash,
            e2.content_hash
        );
    }

    /// EXTENSION-TREE v4.4 Appendix A — all three `put` rows in one place, so
    /// the two `hash_mismatch` rows sit beside the `invalid_request` row they
    /// are most likely to be collapsed into.
    ///
    /// Mutation witnesses, each run and confirmed RED **at the row it is
    /// scoped to** — the two 400 rows take different code paths, so a mutation
    /// of one says nothing about the other:
    ///
    /// - decode site → `"hash_mismatch"` (the wholesale flip the routed
    ///   worklist would have produced) reddens **row 1** at the
    ///   `invalid_request` assertion.
    /// - validate site → `"invalid_request"` (the collapse in the other
    ///   direction) reddens **row 2**.
    /// - restoring the pre-v4.4 `HandlerError::InvalidParams("invalid_entity:
    ///   …")` at both sites reddens **row 1** at the `.unwrap()`, because the
    ///   handler goes back to a propagated `Err`.
    ///
    /// One mutation deliberately does **not** bite and is recorded so nobody
    /// re-derives it as a defect: collapsing only the *validate* branch's
    /// `match` to a bare `"hash_mismatch"` leaves all three rows green. That is
    /// correct — the non-mismatch arm is unreachable by construction, which is
    /// what `validate_on_the_put_path_can_only_fail_with_hash_mismatch` exists
    /// to keep true. It is not evidence that this test is toothless; the first
    /// two mutations are.
    #[tokio::test]
    async fn put_error_codes_are_the_three_appendix_a_rows() {
        // Row 1 — the submitted entity does not decode: 400 invalid_request.
        // `entity` is present and is not a map, so `decode_entity_from_cbor`
        // fails at `as_map` rather than at any hash check.
        {
            let tree = make_tree();
            let params = entity_ecf::Value::Map(vec![(
                entity_ecf::text("entity"),
                entity_ecf::text("not a map"),
            )]);
            let ctx = make_handler_context("put", Some(params), Some(vec![qp("bad/decode")]));
            let result = tree.handle(&ctx).await.unwrap();
            assert_eq!(result.status, STATUS_BAD_REQUEST);
            let val = decode_cbor(&result.result.data);
            let map = val.as_map().unwrap();
            assert_eq!(
                cbor_map_get(map, "code").as_text(),
                Some("invalid_request"),
                "a non-decoding entity is the generic structurally-invalid case"
            );
            assert!(!tree.location_index.probe(&qp("bad/decode")).await.unwrap());
        }

        // Row 2 — the entity is well-formed and its content hash addresses
        // something else: 400 hash_mismatch. This is the row that carries the
        // information; it is what a caller branches on.
        {
            let tree = make_tree();
            let e = make_entity("test", "the real payload");
            let wrong = Hash::compute(
                "test",
                &entity_ecf::to_ecf(&entity_ecf::text("something else")),
            );
            assert_ne!(wrong, e.content_hash);
            let inner: ciborium::Value = ciborium::from_reader(e.data.as_slice()).unwrap();
            let params = entity_ecf::Value::Map(vec![(
                entity_ecf::text("entity"),
                entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("content_hash"),
                        entity_ecf::Value::Bytes(wrong.to_bytes().to_vec()),
                    ),
                    (entity_ecf::text("data"), inner),
                    (entity_ecf::text("type"), entity_ecf::text(&e.entity_type)),
                ]),
            )]);
            let ctx = make_handler_context("put", Some(params), Some(vec![qp("bad/hash")]));
            let result = tree.handle(&ctx).await.unwrap();
            assert_eq!(
                result.status,
                STATUS_BAD_REQUEST,
                "a tampered content hash is a defect in the submission (400), not a lost race (409)"
            );
            let val = decode_cbor(&result.result.data);
            let map = val.as_map().unwrap();
            assert_eq!(cbor_map_get(map, "code").as_text(), Some("hash_mismatch"));
            assert!(!tree.location_index.probe(&qp("bad/hash")).await.unwrap());
        }

        // Row 3 — the CAS race. Same token, different status, different
        // failure: nobody's defect and retryable. Covered in full by
        // `test_handler_put_cas_mismatch_returns_409`; asserted here only so
        // the pair is visible as a pair.
        {
            let tree = make_tree();
            tree.put_async(&qp("cas/pair"), make_entity("test", "v1"))
                .await
                .unwrap();
            let wrong = Hash::compute("test", &entity_ecf::to_ecf(&entity_ecf::text("stale")));
            let params = put_params_with_expected(Some(&make_entity("test", "v2")), Some(wrong));
            let ctx = make_handler_context("put", Some(params), Some(vec![qp("cas/pair")]));
            let result = tree.handle(&ctx).await.unwrap();
            assert_eq!(result.status, STATUS_CONFLICT);
            let val = decode_cbor(&result.result.data);
            let map = val.as_map().unwrap();
            assert_eq!(cbor_map_get(map, "code").as_text(), Some("hash_mismatch"));
        }

        // Row 4 — rows 2 and 3 at once (post-`0.8.3.30` D DRAFT 3 item 2:
        // *"the path check (§5.4), then, for a write, `put` admission …, then
        // the `expected_hash` precondition"*; F200's *admission first* reading
        // is withdrawn, so row 5 below pins the other half): a tampered entity
        // with a STALE `expected_hash` is `400`, not `409` — admission runs
        // before the precondition. A row failing one step passes under every
        // ordering, so this is the one that pins it.
        {
            let tree = make_tree();
            tree.put_async(&qp("cas/tampered"), make_entity("test", "v1"))
                .await
                .unwrap();
            let e = make_entity("test", "v2");
            let wrong = Hash::compute("test", &entity_ecf::to_ecf(&entity_ecf::text("other")));
            let stale = Hash::compute("test", &entity_ecf::to_ecf(&entity_ecf::text("stale")));
            let inner: ciborium::Value = ciborium::from_reader(e.data.as_slice()).unwrap();
            let params = entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("entity"),
                    entity_ecf::Value::Map(vec![
                        (
                            entity_ecf::text("content_hash"),
                            entity_ecf::Value::Bytes(wrong.to_bytes().to_vec()),
                        ),
                        (entity_ecf::text("data"), inner),
                        (entity_ecf::text("type"), entity_ecf::text(&e.entity_type)),
                    ]),
                ),
                (
                    entity_ecf::text("expected_hash"),
                    entity_ecf::Value::Bytes(stale.to_bytes().to_vec()),
                ),
            ]);
            let ctx = make_handler_context("put", Some(params), Some(vec![qp("cas/tampered")]));
            let result = tree.handle(&ctx).await.unwrap();
            assert_eq!(
                result.status, STATUS_BAD_REQUEST,
                "admission before the precondition"
            );
            let val = decode_cbor(&result.result.data);
            let map = val.as_map().unwrap();
            assert_eq!(cbor_map_get(map, "code").as_text(), Some("hash_mismatch"));
        }

        // Row 5 — the path check before admission (D DRAFT 3 item 2 and its
        // §4 row; go `-11-03-c` §4: in-process by necessity, since no stock
        // peer narrows `system/tree`'s serve bound below a dispatch grant). A
        // caller the path check refuses sends a TAMPERED entity → `403`
        // whatever it sent. **Control:** a caller that may write P sends the
        // same → `400 hash_mismatch`. This failed at go (`46467aa`), which had
        // followed F200 and admitted first.
        {
            use entity_capability::{GrantEntry, Granter, IdScope, PathScope};
            let tampered = || {
                let e = make_entity("test", "v1");
                let wrong = Hash::compute("test", &entity_ecf::to_ecf(&entity_ecf::text("x")));
                let inner: ciborium::Value = ciborium::from_reader(e.data.as_slice()).unwrap();
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("entity"),
                    entity_ecf::Value::Map(vec![
                        (
                            entity_ecf::text("content_hash"),
                            entity_ecf::Value::Bytes(wrong.to_bytes().to_vec()),
                        ),
                        (entity_ecf::text("data"), inner),
                        (entity_ecf::text("type"), entity_ecf::text(&e.entity_type)),
                    ]),
                )])
            };
            let tree = make_tree();
            // A granter the path check can resolve (from the envelope): this
            // peer's own identity.
            let owner = entity_crypto::Keypair::from_seed([42u8; 32])
                .peer_entity()
                .unwrap();
            let owner_hash = owner.content_hash;
            let writer_of = |resource: &str| entity_capability::CapabilityToken {
                minted_under: None,
                grants: vec![GrantEntry {
                    readable: true,
                    handlers: PathScope::new(vec!["system/tree".into()]),
                    resources: PathScope::new(vec![qp(resource)]),
                    operations: IdScope::new(vec!["put".into()]),
                    peers: None,
                    constraints: None,
                    allowances: None,
                }],
                granter: Granter::Single(owner_hash),
                grantee: Hash::zero(),
                parent: None,
                created_at: 0,
                expires_at: None,
                not_before: None,
                delegation_caveats: None,
                nonce: None,
            };
            let answer = |resource: &str| {
                let mut ctx =
                    make_handler_context("put", Some(tampered()), Some(vec![qp("order/p")]));
                arm_as_wire_caller(&mut ctx, writer_of(resource));
                ctx.included.insert(owner_hash, owner.clone());
                ctx
            };
            let refused = tree.handle(&answer("elsewhere/*")).await.unwrap();
            assert_eq!(
                refused.status, STATUS_FORBIDDEN,
                "the path check before admission: a caller that may not write P gets 403 \
                 whatever entity it sent"
            );
            let control = tree.handle(&answer("order/*")).await.unwrap();
            assert_eq!(control.status, STATUS_BAD_REQUEST, "control: may write P");
            let val = decode_cbor(&control.result.data);
            assert_eq!(
                cbor_map_get(val.as_map().unwrap(), "code").as_text(),
                Some("hash_mismatch")
            );
        }
    }

    /// `ENTITY-CORE-PROTOCOL` §6.3 step 1 in full — the **predicate**, not the
    /// one clause that was routed. `EXTENSION-TREE` Appendix A v4.5 spells it
    /// out: the value is not an entity when it is *"not a map, or `type` is
    /// absent / empty / not a text string, or `data` is absent, or
    /// `content_hash` is absent or its length does not match its format code"*.
    /// core-go's routing named only absent `content_hash`, because that is the
    /// clause their check drove; the sentence binds all of them, so the
    /// boundary is the clause list and not the pointer (`AGENTS.md`: a routed
    /// pointer is a starting point, not the boundary).
    ///
    /// Two clauses were already right here before this change and are asserted
    /// rather than "fixed": a non-map, and a `data` that is absent. Two were
    /// not: an **empty** `type` was accepted, and a **non-text** `type` reached
    /// the right code by accident — it fell through `as_text()` into the
    /// *"missing 'type'"* arm, so the wire answer was correct while the reason
    /// was wrong and one refactor away from silently becoming an empty type.
    ///
    /// `data: null` is deliberately in the PASS column: `data` is
    /// `primitive/any`, so §6.3 asks only that it be **present**. Reading
    /// absent and null as one fact here would refuse a legal payload.
    #[tokio::test]
    async fn put_admission_predicate_is_every_clause_of_the_entity_shape() {
        let good = make_entity("test/type", "payload");
        let good_data: ciborium::Value = ciborium::from_reader(good.data.as_slice()).unwrap();
        let ch = || {
            (
                entity_ecf::text("content_hash"),
                entity_ecf::Value::Bytes(good.content_hash.to_bytes()),
            )
        };

        // Each row: (label, the `entity` value, refused?)
        let rows: Vec<(&str, entity_ecf::Value, bool)> = vec![
            ("not a map", entity_ecf::text("not a map"), true),
            (
                "type absent",
                entity_ecf::Value::Map(vec![ch(), (entity_ecf::text("data"), good_data.clone())]),
                true,
            ),
            (
                "type empty",
                entity_ecf::Value::Map(vec![
                    ch(),
                    (entity_ecf::text("data"), good_data.clone()),
                    (entity_ecf::text("type"), entity_ecf::text("")),
                ]),
                true,
            ),
            (
                "type not a text string",
                entity_ecf::Value::Map(vec![
                    ch(),
                    (entity_ecf::text("data"), good_data.clone()),
                    (entity_ecf::text("type"), entity_ecf::integer(7)),
                ]),
                true,
            ),
            (
                "data absent",
                entity_ecf::Value::Map(vec![
                    ch(),
                    (entity_ecf::text("type"), entity_ecf::text("test/type")),
                ]),
                true,
            ),
            (
                "content_hash absent",
                entity_ecf::Value::Map(vec![
                    (entity_ecf::text("data"), good_data.clone()),
                    (entity_ecf::text("type"), entity_ecf::text("test/type")),
                ]),
                true,
            ),
            (
                "content_hash mis-sized for its format code",
                entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("content_hash"),
                        // format 0x00 (SHA-256) declares 32 digest bytes; 8 is
                        // a length that does not match the code it names.
                        entity_ecf::Value::Bytes(vec![0x00; 9]),
                    ),
                    (entity_ecf::text("data"), good_data.clone()),
                    (entity_ecf::text("type"), entity_ecf::text("test/type")),
                ]),
                true,
            ),
            // --- the control: the same shape, complete, is admitted. Without
            // it every row above is satisfied by a `put` that refuses
            // everything, which is the one-edit-away wrong fix.
            (
                "all three fields present and well-formed",
                entity_ecf::Value::Map(vec![
                    ch(),
                    (entity_ecf::text("data"), good_data.clone()),
                    (entity_ecf::text("type"), entity_ecf::text("test/type")),
                ]),
                false,
            ),
        ];

        for (label, entity_val, refused) in rows {
            let tree = make_tree();
            let params = entity_ecf::Value::Map(vec![(entity_ecf::text("entity"), entity_val)]);
            let ctx = make_handler_context("put", Some(params), Some(vec![qp("p/x")]));
            let result = tree.handle(&ctx).await.unwrap();
            if refused {
                assert_eq!(
                    result.status, STATUS_BAD_REQUEST,
                    "clause `{label}` must be refused"
                );
                let val = decode_cbor(&result.result.data);
                assert_eq!(
                    cbor_map_get(val.as_map().unwrap(), "code").as_text(),
                    Some("invalid_request"),
                    "clause `{label}` is the structural row"
                );
                assert!(
                    !tree.location_index.probe(&qp("p/x")).await.unwrap(),
                    "clause `{label}` stored something"
                );
            } else {
                assert_eq!(result.status, STATUS_OK, "row `{label}` must be admitted");
                assert!(
                    tree.location_index.probe(&qp("p/x")).await.unwrap(),
                    "row `{label}` must bind"
                );
            }
        }

        // `data: null` is PRESENT, and presence is the whole test.
        let null_body =
            Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::Value::Null)).unwrap();
        let tree = make_tree();
        let params = entity_ecf::Value::Map(vec![(
            entity_ecf::text("entity"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("content_hash"),
                    entity_ecf::Value::Bytes(null_body.content_hash.to_bytes()),
                ),
                (entity_ecf::text("data"), entity_ecf::Value::Null),
                (entity_ecf::text("type"), entity_ecf::text("test/type")),
            ]),
        )]);
        let ctx = make_handler_context("put", Some(params), Some(vec![qp("p/null")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_OK,
            "`data` is primitive/any — null is a legal payload, not an absence"
        );
    }

    /// `EXTENSION-TREE` Appendix A **v4.5**'s fourth `put` row, and it is a
    /// **wrong-but-legal code** we were shipping until now: a `content_hash`
    /// that is a well-formed `system/hash` naming a format code this build
    /// cannot verify is `400 unsupported_content_hash_format`
    /// (`ENTITY-CORE-PROTOCOL` §4.7 row 5), **not** `invalid_request`. The row
    /// says so in its own text — *"Not the `invalid_request` row — the value is
    /// a structurally valid hash and the peer simply cannot verify it."*
    ///
    /// This clause was **not** in core-go's relay section for us; it was item 3
    /// of go's own worklist, because go is where the row was noticed. The row
    /// binds every seat that ingests a `put`, so it is ours too — the sweep
    /// found it, not the routing.
    ///
    /// It is the expensive kind of defect precisely because the old answer was
    /// *legal*: `invalid_request` is a real §3.3 400 code, so no token census
    /// anywhere can see the mistake. Only a caller trying to decide *"re-encode
    /// my submission"* versus *"find a peer that speaks SHA-512"* pays for it.
    ///
    /// Mutation verified: routing `UnsupportedAlgorithm` / `ReservedFormat`
    /// back into `PutAdmission::NotAnEntity` reddens both rows below at the
    /// `code` assertion, and leaves
    /// `put_admission_predicate_is_every_clause_of_the_entity_shape` green —
    /// which is why this needs its own rows rather than one more clause there.
    #[tokio::test]
    async fn put_unsupported_content_hash_format_is_its_own_row_not_invalid_request() {
        // 0x02 is unallocated; 0xFF is the v7.67 §5.3 reservation, encoded as
        // the two-byte varint [0xFF, 0x01]. Both are "well-formed hash, format
        // this peer cannot verify" and both take the §4.7 row 5 exit.
        let mut reserved = vec![0xFF, 0x01];
        reserved.extend_from_slice(&[0u8; 32]);
        let unallocated = {
            let mut v = vec![0x02];
            v.extend_from_slice(&[0u8; 32]);
            v
        };

        for (label, wire) in [
            ("unallocated 0x02", unallocated),
            ("reserved 0xFF", reserved),
        ] {
            let tree = make_tree();
            let good = make_entity("test/type", "payload");
            let inner: ciborium::Value = ciborium::from_reader(good.data.as_slice()).unwrap();
            let params = entity_ecf::Value::Map(vec![(
                entity_ecf::text("entity"),
                entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("content_hash"),
                        entity_ecf::Value::Bytes(wire),
                    ),
                    (entity_ecf::text("data"), inner),
                    (entity_ecf::text("type"), entity_ecf::text("test/type")),
                ]),
            )]);
            let ctx = make_handler_context("put", Some(params), Some(vec![qp("fmt/x")]));
            let result = tree.handle(&ctx).await.unwrap();
            assert_eq!(result.status, STATUS_BAD_REQUEST, "{label}");
            let val = decode_cbor(&result.result.data);
            assert_eq!(
                cbor_map_get(val.as_map().unwrap(), "code").as_text(),
                Some("unsupported_content_hash_format"),
                "{label}: a well-formed hash we cannot verify is §4.7 row 5, \
                 not the structural row"
            );
            assert!(!tree.location_index.probe(&qp("fmt/x")).await.unwrap());
        }
    }

    /// §6.3's ordering, and the **only input that can measure it**: a
    /// submission carrying *both* faults at once. Each single-fault row reaches
    /// its own branch under either ordering, so no vector carrying one fault
    /// discriminates — 0.8.2.11 says this in the spec text and §9.1's
    /// conformance row names the both-faults input for exactly that reason.
    ///
    /// Structure strictly precedes hash, and the ordering is a data dependency
    /// rather than a convention: step 2 compares against `content_hash({type,
    /// data})`, which are precisely the fields step 1 establishes exist.
    ///
    /// Mutation verified: deleting the empty-`type` clause from
    /// `decode_entity_from_cbor` lets this input pass step 1, so step 2 speaks
    /// instead and the row reddens with **`Some("hash_mismatch")` vs
    /// `Some("invalid_request")`** — the ladder running backwards, which is
    /// exactly what the assertion message names. (It also reddens the
    /// `type empty` row of `put_admission_predicate_is_every_clause_of_the_
    /// entity_shape`; that neighbour going red is expected and is not what
    /// this row is measuring.)
    #[tokio::test]
    async fn put_admission_is_structure_then_hash() {
        let tree = make_tree();
        // Both faults: `type` is empty (structural), AND the carried hash
        // addresses something else entirely (hash fault).
        let other = make_entity("test/type", "a different payload");
        let good = make_entity("test/type", "payload");
        let inner: ciborium::Value = ciborium::from_reader(good.data.as_slice()).unwrap();
        let params = entity_ecf::Value::Map(vec![(
            entity_ecf::text("entity"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("content_hash"),
                    entity_ecf::Value::Bytes(other.content_hash.to_bytes()),
                ),
                (entity_ecf::text("data"), inner),
                (entity_ecf::text("type"), entity_ecf::text("")),
            ]),
        )]);
        let ctx = make_handler_context("put", Some(params), Some(vec![qp("both/faults")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST);
        let val = decode_cbor(&result.result.data);
        assert_eq!(
            cbor_map_get(val.as_map().unwrap(), "code").as_text(),
            Some("invalid_request"),
            "a submission that is both malformed and mis-hashed is the STRUCTURAL row; \
             answering hash_mismatch means the ladder is running backwards"
        );
        assert!(!tree.location_index.probe(&qp("both/faults")).await.unwrap());
    }

    /// The containment that makes the `put` validate branch's non-mismatch arm
    /// unreachable, asserted rather than assumed. `decode_entity_from_cbor`
    /// admits a `content_hash` only through `Hash::from_bytes`, which refuses
    /// any format `digest_len_for_format` does not know; `Entity::validate`
    /// then recomputes through `Hash::compute_format`. While those two agree on
    /// the supported set, the only reachable failure is `HashMismatch`. If a
    /// format is ever added to one and not the other this goes red, and the
    /// `invalid_request` arm in `handle_put` becomes live code rather than a
    /// documented dead row.
    #[test]
    fn validate_on_the_put_path_can_only_fail_with_hash_mismatch() {
        for format_code in 0u8..=u8::MAX {
            let known_to_decoder = entity_hash::digest_len_for_format(format_code).is_some();
            let known_to_hasher = Hash::compute_format("test", b"\x60", format_code).is_ok();
            assert_eq!(
                known_to_decoder, known_to_hasher,
                "format {:#04x} is known to one of the two hash tables and not the other; \
                 the put validate branch's non-mismatch arm is now reachable",
                format_code
            );
        }
    }

    /// G-20c-1 item 2 (A-67): a CAS `409` never names the bound hash — not in
    /// the message text and not as bytes anywhere in the answer.
    fn assert_names_no_bound_hash(result: &HandlerResult, bound: Hash) {
        let data = &result.result.data;
        let raw = bound.to_bytes();
        assert!(
            !data.windows(raw.len()).any(|w| w == raw.as_slice()),
            "the 409 carries the bound hash's bytes"
        );
        let text = String::from_utf8_lossy(data);
        assert!(
            !text.contains(&bound.to_string()),
            "the 409 names the bound hash: {text}"
        );
    }

    #[tokio::test]
    async fn test_handler_put_cas_mismatch_returns_409() {
        let tree = make_tree();
        let e1 = make_entity("test", "v1");
        let bound = tree.put_async(&qp("cas/path"), e1).await.unwrap().0;

        let wrong = Hash::compute("test", &entity_ecf::to_ecf(&entity_ecf::text("wrong")));
        let e2 = make_entity("test", "v2");
        let params = put_params_with_expected(Some(&e2), Some(wrong));
        let ctx = make_handler_context("put", Some(params), Some(vec![qp("cas/path")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_CONFLICT);
        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();
        assert_eq!(cbor_map_get(map, "code").as_text(), Some("hash_mismatch"));
        assert_names_no_bound_hash(&result, bound);
    }

    #[tokio::test]
    async fn test_handler_put_cas_missing_binding_returns_409() {
        let tree = make_tree();
        let expected = Hash::compute("test", &entity_ecf::to_ecf(&entity_ecf::text("x")));
        let e = make_entity("test", "new");
        let params = put_params_with_expected(Some(&e), Some(expected));
        let ctx = make_handler_context("put", Some(params), Some(vec![qp("cas/missing")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_CONFLICT);
        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();
        assert_eq!(cbor_map_get(map, "code").as_text(), Some("hash_mismatch"));
        assert!(!tree.location_index.probe(&qp("cas/missing")).await.unwrap());
    }

    #[tokio::test]
    async fn test_handler_put_cas_absent_is_unconditional() {
        // Backward compat: no expected_hash → unconditional put.
        let tree = make_tree();
        let e1 = make_entity("test", "v1");
        tree.put_async(&qp("cas/path"), e1).await.unwrap();

        let e2 = make_entity("test", "v2");
        let params = put_params_with_expected(Some(&e2), None);
        let ctx = make_handler_context("put", Some(params), Some(vec![qp("cas/path")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(
            tree.load(&qp("cas/path"))
                .await
                .unwrap()
                .unwrap()
                .content_hash,
            e2.content_hash
        );
    }

    #[tokio::test]
    async fn test_handler_put_cas_remove_match_succeeds() {
        let tree = make_tree();
        let e1 = make_entity("test", "v1");
        let h1 = tree.put_async(&qp("cas/path"), e1).await.unwrap().0;

        let params = put_params_with_expected(None, Some(h1));
        let ctx = make_handler_context("put", Some(params), Some(vec![qp("cas/path")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert!(!tree.location_index.probe(&qp("cas/path")).await.unwrap());
    }

    #[tokio::test]
    async fn test_handler_put_cas_remove_mismatch_returns_409() {
        let tree = make_tree();
        let e1 = make_entity("test", "v1");
        let bound = tree.put_async(&qp("cas/path"), e1).await.unwrap().0;

        let wrong = Hash::compute("test", &entity_ecf::to_ecf(&entity_ecf::text("wrong")));
        let params = put_params_with_expected(None, Some(wrong));
        let ctx = make_handler_context("put", Some(params), Some(vec![qp("cas/path")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_CONFLICT);
        assert_names_no_bound_hash(&result, bound);
        // Binding still present
        assert!(tree.location_index.probe(&qp("cas/path")).await.unwrap());
    }

    #[tokio::test]
    async fn test_handler_put_cas_create_zero_hash_unbound_succeeds() {
        // V7 §3.9 v7.50: expected_hash = zero on an unbound path → CAS-create
        // succeeds and binds the entity.
        let tree = make_tree();
        let e = make_entity("test", "first");
        let params = put_params_with_expected(Some(&e), Some(Hash::zero()));
        let ctx = make_handler_context("put", Some(params), Some(vec![qp("cas/fresh")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(
            tree.load(&qp("cas/fresh"))
                .await
                .unwrap()
                .unwrap()
                .content_hash,
            e.content_hash
        );
    }

    #[tokio::test]
    async fn test_handler_put_cas_create_zero_hash_bound_returns_409() {
        // V7 §3.9 v7.50: expected_hash = zero on a bound path → 409
        // hash_mismatch (the create precondition is "path is unbound").
        let tree = make_tree();
        let e1 = make_entity("test", "first");
        let h1 = tree
            .put_async(&qp("cas/taken"), e1.clone())
            .await
            .unwrap()
            .0;

        let e2 = make_entity("test", "second");
        let params = put_params_with_expected(Some(&e2), Some(Hash::zero()));
        let ctx = make_handler_context("put", Some(params), Some(vec![qp("cas/taken")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_CONFLICT);
        assert_names_no_bound_hash(&result, h1);
        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();
        assert_eq!(cbor_map_get(map, "code").as_text(), Some("hash_mismatch"));
        // Binding unchanged.
        assert_eq!(
            tree.load(&qp("cas/taken"))
                .await
                .unwrap()
                .unwrap()
                .content_hash,
            h1
        );
    }

    /// ⛔ **`-41-A` Z-c and Z-d: a PRESENT `expected_hash` is always a
    /// condition.** Null is CAS-create: `409 hash_mismatch` at a bound path,
    /// the binding unchanged — this answered `200` and moved the binding (the
    /// lost update the mirror recipe's created event sends). Z-d: the other
    /// zero spellings do not decode, `400 invalid_params` each (malformed wins,
    /// `h'00'` included), binding unchanged; a format this peer does not run is
    /// the named `400`. **Control:** null at an UNBOUND path creates.
    #[tokio::test]
    async fn z_c_a_present_null_expected_hash_is_cas_create_never_an_overwrite() {
        let tree = make_tree();
        let e1 = make_entity("test", "v1");
        let h1 = tree.put_async(&qp("cas/z"), e1).await.unwrap().0;
        let e2 = make_entity("test", "v2");
        let with_raw = |entity: &Entity, raw: entity_ecf::Value| {
            let mut v = put_params_with_expected(Some(entity), None);
            if let entity_ecf::Value::Map(m) = &mut v {
                m.push((entity_ecf::text("expected_hash"), raw));
            }
            v
        };
        let code = |r: &HandlerResult| {
            let val = decode_cbor(&r.result.data);
            cbor_map_get(val.as_map().unwrap(), "code")
                .as_text()
                .map(str::to_string)
        };

        let ctx = make_handler_context(
            "put",
            Some(with_raw(&e2, entity_ecf::Value::Null)),
            Some(vec![qp("cas/z")]),
        );
        let r = tree.handle(&ctx).await.unwrap();
        assert_eq!(
            (r.status, code(&r).as_deref()),
            (STATUS_CONFLICT, Some("hash_mismatch")),
            "Z-c: null is CAS-create, never absent"
        );
        assert_eq!(
            tree.load(&qp("cas/z")).await.unwrap().unwrap().content_hash,
            h1,
            "Z-c: the binding is unchanged"
        );

        let mut short = vec![0u8];
        short.extend([0u8; 31]);
        for (label, bytes, want) in [
            ("h''", vec![], "invalid_params"),
            ("h'00'", vec![0u8], "invalid_params"),
            ("0x00 ‖ 0x00×31", short, "invalid_params"),
            ("h'02' (a code with no digest)", vec![2u8], "invalid_params"),
            (
                "0x02 ‖ 32 bytes (unrun)",
                [vec![2u8], vec![0u8; 32]].concat(),
                "unsupported_content_hash_format",
            ),
        ] {
            let ctx = make_handler_context(
                "put",
                Some(with_raw(&e2, entity_ecf::Value::Bytes(bytes))),
                Some(vec![qp("cas/z")]),
            );
            let r = tree.handle(&ctx).await.unwrap();
            assert_eq!(
                (r.status, code(&r).as_deref()),
                (STATUS_BAD_REQUEST, Some(want)),
                "Z-d {label}"
            );
            assert_eq!(
                tree.load(&qp("cas/z")).await.unwrap().unwrap().content_hash,
                h1,
                "Z-d {label}: binding unchanged"
            );
        }

        let ctx = make_handler_context(
            "put",
            Some(with_raw(&e2, entity_ecf::Value::Null)),
            Some(vec![qp("cas/z-fresh")]),
        );
        let r = tree.handle(&ctx).await.unwrap();
        assert_eq!(
            r.status, STATUS_OK,
            "CONTROL: null at an unbound path creates"
        );
    }

    #[tokio::test]
    async fn test_handler_put_cas_create_remove_zero_hash_unbound_is_404_not_found() {
        // post-`0.8.3.30` D §2 item 2 (F191): the zero hash never removes
        // anything — on an unbound path the removal answers `404 not_found`
        // and changes nothing. It was `200 {removed: false}`, which this row
        // asserted only as `STATUS_OK` and never read the flag of.
        let tree = make_tree();
        let params = put_params_with_expected(None, Some(Hash::zero()));
        let ctx = make_handler_context("put", Some(params), Some(vec![qp("cas/never")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_FOUND);
        let val = decode_cbor(&result.result.data);
        assert_eq!(
            cbor_map_get(val.as_map().unwrap(), "code").as_text(),
            Some("not_found")
        );
        assert!(!tree.location_index.probe(&qp("cas/never")).await.unwrap());
    }

    /// D §4 *"The path check first"*: a removal by a caller that may not
    /// write the path answers `403` whether or not the path is bound, under
    /// every `expected_hash` spelling — so it learns nothing about a tree it
    /// may not write. ⚠ Two steps fail on the unbound zero-hash input (path
    /// and binding), so the row discriminates the order: `404` there means
    /// the binding test ran first.
    #[tokio::test]
    async fn a_removal_the_caller_may_not_write_is_403_bound_or_not_under_any_precondition() {
        use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
        let tree = make_tree();
        let peer = test_peer_id();
        let bound = qp("locked/bound");
        let e = Entity::new("test/x", entity_ecf::to_ecf(&entity_ecf::text("v"))).unwrap();
        tree.put_async(&bound, e.clone()).await.unwrap();
        let cap = CapabilityToken {
            minted_under: None,
            grants: vec![GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/tree".into()]),
                resources: PathScope::new(vec![format!("/{}/open/*", peer)]),
                operations: IdScope::new(vec!["put".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: Granter::Single(Hash::zero()),
            grantee: Hash::zero(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        for path in [bound.clone(), qp("locked/unbound")] {
            for expected in [None, Some(Hash::zero()), Some(e.content_hash)] {
                let params = put_params_with_expected(None, expected);
                let mut ctx = make_handler_context("put", Some(params), Some(vec![path.clone()]));
                arm_as_wire_caller(&mut ctx, cap.clone());
                let result = tree.handle(&ctx).await.unwrap();
                assert_eq!(
                    result.status, STATUS_FORBIDDEN,
                    "removal of {path} with expected_hash {expected:?} by a caller that may not write it"
                );
            }
        }
        assert_eq!(
            tree.load(&bound).await.unwrap().unwrap().content_hash,
            e.content_hash
        );
    }

    #[tokio::test]
    async fn test_handler_put_cas_create_remove_zero_hash_bound_returns_409() {
        // V7 §3.9 v7.50: remove with expected_hash = zero on a bound path
        // → 409 (you expected absent but the path has a binding).
        let tree = make_tree();
        let e1 = make_entity("test", "v1");
        let bound = tree.put_async(&qp("cas/exists"), e1).await.unwrap().0;

        let params = put_params_with_expected(None, Some(Hash::zero()));
        let ctx = make_handler_context("put", Some(params), Some(vec![qp("cas/exists")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_CONFLICT);
        assert_names_no_bound_hash(&result, bound);
        // Binding still present.
        assert!(tree.location_index.probe(&qp("cas/exists")).await.unwrap());
    }

    // -----------------------------------------------------------------------
    // SNAPSHOT operation tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_handler_snapshot_uses_tracked_root_when_present() {
        // Seed a tracked root binding directly (no wrapper entity) —
        // handle_snapshot must return it verbatim (EXTENSION-TREE §3.4.1).
        let tree = make_tree();
        let pid = test_peer_id();

        let fake_root = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("fake-root")));
        tree.location_index
            .set(&format!("/{pid}/system/tree/root/{pid}/project"), fake_root);
        // Also seed real bindings — the fast path should still win.
        tree.put_async(&format!("/{}/project/a", pid), make_entity("t", "a"))
            .await
            .unwrap();

        let ctx = make_handler_context("snapshot", None, Some(vec![format!("/{}/project/", pid)]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();
        let root_bytes = cbor_map_get(map, "root").as_bytes().unwrap();
        let got_root = Hash::from_bytes(root_bytes).unwrap();
        assert_eq!(
            got_root, fake_root,
            "snapshot fast path must return the tracked root"
        );
    }

    #[tokio::test]
    async fn test_handler_snapshot_empty_tree() {
        let tree = make_tree();
        let ctx = make_handler_context("snapshot", None, Some(vec![qp("docs/")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(result.result.entity_type, entity_types::TYPE_TREE_SNAPSHOT);

        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();
        let root_bytes = cbor_map_get(map, "root").as_bytes().unwrap();
        assert_eq!(root_bytes.len(), 33, "root should be a 33-byte hash");
        let root_hash = Hash::from_bytes(root_bytes).unwrap();
        let bindings = trie::collect_all_bindings_async(tree.content_store.as_ref(), root_hash)
            .await
            .unwrap();
        assert!(bindings.is_empty());
    }

    #[tokio::test]
    async fn test_handler_snapshot_populated() {
        let tree = make_tree();
        let e1 = make_entity("test", "alpha");
        let e2 = make_entity("test", "beta");
        tree.put_async(&qp("docs/a"), e1.clone()).await.unwrap();
        tree.put_async(&qp("docs/b"), e2.clone()).await.unwrap();
        tree.put_async(&qp("other/c"), make_entity("test", "gamma"))
            .await
            .unwrap();

        let ctx = make_handler_context("snapshot", None, Some(vec![qp("docs/")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();
        let root_bytes = cbor_map_get(map, "root").as_bytes().unwrap();
        assert_eq!(root_bytes.len(), 33, "root should be a 33-byte hash");
        let root_hash = Hash::from_bytes(root_bytes).unwrap();
        let bindings = trie::collect_all_bindings_async(tree.content_store.as_ref(), root_hash)
            .await
            .unwrap();
        assert_eq!(bindings.len(), 2);

        // Verify relative paths
        let a_hash = bindings.get("a").expect("binding 'a' should exist");
        assert_eq!(*a_hash, e1.content_hash);
    }

    #[tokio::test]
    async fn test_handler_snapshot_invalid_prefix() {
        let tree = make_tree();
        let ctx = make_handler_context("snapshot", None, Some(vec![qp("docs")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST);
    }

    /// V7 §3.2 confused-deputy regression — PROPOSAL-CROSS-IMPL-STANDARDIZATION-
    /// CATCHUP §3. When tree:snapshot reads its prefix from params (not
    /// resource_target), the dispatch-layer auth check did not see that path,
    /// so the handler MUST perform its own check. Without the fix, a caller
    /// authorized for one prefix could snapshot a different one.
    #[tokio::test]
    async fn test_handler_snapshot_params_prefix_auth_checked() {
        use entity_capability::{
            check_permission, CapabilityToken, GrantEntry, Granter, IdScope, PathScope,
            ResourceTarget,
        };

        let tree = make_tree();
        let peer = test_peer_id();

        // Build a cap granting snapshot on `/peer/system/tree` ONLY for the
        // `docs/` prefix.
        let allowed_prefix = format!("/{}/docs/", peer);
        let attempted_prefix = format!("/{}/secret/", peer);
        let grant = GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec![allowed_prefix.clone()]),
            operations: IdScope::new(vec!["snapshot".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        };
        let cap = CapabilityToken {
            minted_under: None,
            grants: vec![grant],
            granter: Granter::Single(Hash::zero()),
            grantee: Hash::zero(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };

        // Sanity: dispatch-layer check would PASS for allowed, FAIL for
        // attempted (proves the cap shape is correct).
        let allowed_target = ResourceTarget {
            targets: vec![allowed_prefix.clone()],
            exclude: vec![],
        };
        let attempted_target = ResourceTarget {
            targets: vec![attempted_prefix.clone()],
            exclude: vec![],
        };
        let pattern = format!("/{}/system/tree", peer);
        assert!(check_permission(
            "snapshot",
            &pattern,
            &peer,
            Some(&allowed_target),
            &cap,
            &peer
        ));
        assert!(!check_permission(
            "snapshot",
            &pattern,
            &peer,
            Some(&attempted_target),
            &cap,
            &peer
        ));

        // Build a context: NO resource_target, params carries the attempted
        // prefix. Without the §3.2 handler-side check this would silently
        // return a snapshot of `/peer/secret/`.
        let params_val = entity_ecf::Value::Map(vec![(
            entity_ecf::text("prefix"),
            entity_ecf::text(&attempted_prefix),
        )]);
        let mut ctx = make_handler_context("snapshot", Some(params_val.clone()), None);
        // The fixture declares the dispatch EXTERNAL and arms §6.8 row 1's
        // two authorities together — see `arm_as_wire_caller`. It was
        // implicitly external all along (the scenario is *"a caller authorized
        // for one prefix"*); nothing said so, and the check it drives used to
        // run on every dispatch.
        arm_as_wire_caller(&mut ctx, cap.clone());

        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_FORBIDDEN,
            "snapshot with params.prefix MUST be auth-checked when not in resource_target"
        );
    }

    /// The narrowing that landed with §6.3's handler-level check, pinned so it
    /// is visible rather than rediscovered as a defect.
    ///
    /// The same request on an **internal** dispatch is NOT refused. That is a
    /// reduction against the previous `from_params` check, which ran on every
    /// dispatch, and it is deliberate: for an in-process dispatch
    /// `caller_capability` is the *propagated* original caller's token —
    /// attribution, per `make_execute_fn`'s own comment — not the authority
    /// §5.2 checked, which is the dispatcher's `DispatchCeiling`. Measured
    /// consequence of the old reading: `follow(Continuation)`'s standing leg
    /// reached `tree:put` carrying the inbox deliver token four hops later.
    ///
    /// What this row does NOT say is that the internal case is safe. It is
    /// bounded by the dispatcher's ceiling at §5.2 and, where that dispatch
    /// carries no `resource`, by nothing — the gap named at `authorize_path`
    /// and routed. Flip this assertion when the ceiling grant reaches the
    /// handler context.
    #[tokio::test]
    async fn snapshot_params_prefix_is_not_checked_on_an_internal_dispatch() {
        let tree = make_tree();
        let peer = test_peer_id();
        let attempted_prefix = format!("/{}/secret/", peer);
        let cap = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec![format!("/{}/system/tree", peer)]),
                resources: entity_capability::PathScope::new(vec![format!("/{}/allowed/*", peer)]),
                operations: entity_capability::IdScope::new(vec!["snapshot".into()]),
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
        let params_val = entity_ecf::Value::Map(vec![(
            entity_ecf::text("prefix"),
            entity_ecf::text(&attempted_prefix),
        )]);
        let mut ctx = make_handler_context("snapshot", Some(params_val), None);
        ctx.caller_capability = Some(cap);
        ctx.is_external = false;

        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
    }

    // -----------------------------------------------------------------------
    // §6.3 / §6.7 handler-level path authorization (0.8.2.20)
    //
    // `CORE-RESOURCE-EFFECTIVE-1`'s six arms are driven CROSS-IMPL against a
    // live peer by core-go's `resource_effective` oracle (6P/0F, mutation
    // M3-verified: disabling both the boundary narrowing and the handler
    // selection reddens `case_d_witness` 5P/1F). The rows below are the ones
    // that oracle does NOT reach — the wider class `CP-12a` names and its own
    // fix does not touch, where the authorizer evaluated a path STRING and the
    // handler acts on the SET that string derives.
    // -----------------------------------------------------------------------

    /// A capability granting `app/*` with `app/secret` excluded, for `tree:get`.
    fn prefix_cap_excluding_secret(peer: &str) -> entity_capability::CapabilityToken {
        entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec![format!("/{}/system/tree", peer)]),
                resources: entity_capability::PathScope::with_exclude(
                    vec![format!("/{}/app/*", peer)],
                    vec![format!("/{}/app/secret", peer)],
                ),
                operations: entity_capability::IdScope::new(vec![
                    "get".into(),
                    "put".into(),
                    "extract".into(),
                ]),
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
        }
    }

    /// The local peer's own `system/peer` identity entity and its hash.
    ///
    /// Needed because `authorize_path` resolves the cap's PR-8 granter frame
    /// from `ctx.included` and **fails closed** when it cannot — and a fixture
    /// whose granter is `Hash::zero()` with an empty `included` map is exactly
    /// that case. On the wire this never arises: §5.2's `check_permission` has
    /// already resolved the same granter out of `envelope.included` and refused
    /// the dispatch if it could not, so an unresolvable granter cannot reach a
    /// handler. The fixture has to carry what the wire carries.
    fn test_peer_entity() -> (Hash, Entity) {
        let kp = entity_crypto::Keypair::from_seed([42u8; 32]);
        let ent = entity_crypto::peer_entity_from_components(&kp.public_key_bytes())
            .expect("peer entity");
        (ent.content_hash, ent)
    }

    fn external_ctx(
        operation: &str,
        params: Option<entity_ecf::Value>,
        targets: Option<Vec<String>>,
        cap: entity_capability::CapabilityToken,
    ) -> HandlerContext {
        let mut ctx = make_handler_context(operation, params, targets);
        let (granter_hash, granter_entity) = test_peer_entity();
        let mut cap = cap;
        cap.granter = entity_capability::Granter::Single(granter_hash);
        ctx.included.insert(granter_hash, granter_entity);
        // Every row here is a wire caller, which is what `CP-12a` measured —
        // so arm row 1's principal and ceiling the way the dispatcher does.
        arm_as_wire_caller(&mut ctx, cap);
        ctx
    }

    /// ⛔ **D-10 — A `get` WITH NO `resource` IS CHECKED ON ITS PREFIX, THE
    /// ROOT, AND IT ANSWERS WHAT `targets: [""]` ANSWERS `[MUST]`** (§6.3 item
    /// 2, `0.8.3.29`).
    ///
    /// ⭐ **Stated as an EQUIVALENCE, which is `entity-core-go`'s framing of the
    /// row and a better instrument than either half alone:** *"it answers what
    /// `targets: [\"\"]` answers: under a child narrowed to one subtree both are
    /// 403 capability_denied, never a 200 listing; under the session grant both
    /// are 200, the same listing."* Two rows asserting *absent is refused* and
    /// *the empty target is refused* pass against an implementation where the
    /// two are refused for **different subjects** — which is exactly what this
    /// seat had.
    ///
    /// ⚠ **What it measured here: the absent case was checked against
    /// `/{peer}/system/tree`, the handler's own pattern**, while `targets:
    /// [""]` canonicalizes to `/{peer}/` and lists the root. One is an entity
    /// read inside `system/`, the other is a root listing, and §6.3's guarantee
    /// — *"a grant that covers the root as a named target covers it absent, so
    /// omitting `resource` is never answered more widely, or less visibly, than
    /// naming the prefix would be"* — was false in the direction that matters: a
    /// grant covering `system/tree` and not the root admitted the omission.
    ///
    /// ⚠ **Both arms are driven, because the refusal arm alone is satisfied by
    /// a handler that refuses everything** and the admit arm alone by one that
    /// admits everything.
    #[tokio::test]
    async fn d10_an_absent_resource_answers_what_the_empty_target_answers() {
        let peer = test_peer_id();

        // --- The admit arm: a grant over the whole namespace.
        let wide = || entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec![format!("/{}/system/tree", peer)]),
                resources: entity_capability::PathScope::new(vec![format!("/{}/*", peer)]),
                operations: entity_capability::IdScope::new(vec!["get".into()]),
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

        let tree = make_tree();
        tree.put_async(&qp("app/a"), make_entity("t", "a"))
            .await
            .unwrap();

        let absent = tree
            .handle(&external_ctx("get", None, None, wide()))
            .await
            .unwrap();
        let empty_target = tree
            .handle(&external_ctx(
                "get",
                None,
                Some(vec![String::new()]),
                wide(),
            ))
            .await
            .unwrap();
        assert_eq!(
            (absent.status, &absent.result.entity_type),
            (empty_target.status, &empty_target.result.entity_type),
            "D-10: the absent case answers what the empty target answers. absent={} {}, \
             empty-target={} {}",
            absent.status,
            describe_outcome(&absent),
            empty_target.status,
            describe_outcome(&empty_target)
        );
        assert_eq!(
            absent.result.entity_type,
            entity_types::TYPE_TREE_LISTING,
            "and that answer is §4.10's ROOT listing — the subject is the empty target"
        );
        assert_eq!(
            absent.result.data, empty_target.result.data,
            "the same listing, byte for byte: a different prefix would list different \
             entries and still be a 200"
        );

        // --- The refusal arm: a child narrowed to one subtree, which the root
        // is outside. Both must be `403 capability_denied` — *never* a 200
        // listing, which is what the old subject bought whenever a grant
        // covered `system/tree` and not the root.
        let narrowed = || entity_capability::CapabilityToken {
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec![format!("/{}/system/tree", peer)]),
                resources: entity_capability::PathScope::new(vec![format!("/{}/app/only/*", peer)]),
                operations: entity_capability::IdScope::new(vec!["get".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            ..wide()
        };
        for (label, targets) in [
            ("absent", None),
            ("empty-target", Some(vec![String::new()])),
        ] {
            let out = tree
                .handle(&external_ctx("get", None, targets, narrowed()))
                .await
                .unwrap();
            assert_eq!(
                out.status,
                403,
                "{label}: the root is outside this child's resources, got {} {}",
                out.status,
                describe_outcome(&out)
            );
            assert_eq!(
                error_code(&out),
                "capability_denied",
                "{label}: §6.3 item 2 pins the code"
            );
        }
    }

    /// ⛔ **`CP-12a`'s wider class, measured at this line and fixed here.**
    ///
    /// The grant authorizes `app/*` and excludes `app/secret`. `tree:get` on the
    /// PARENT PREFIX `/{p}/app/` is authorized by §5.2 — the exclude does not
    /// match the prefix *string*, so the concrete arm compares one path and
    /// passes — and the unfiltered listing then returned `secret` AND ITS
    /// CONTENT HASH. `effective_targets` removes nothing: the arity is one and
    /// the caller supplied no exclude at all, so `CP-12a`'s own fix does not
    /// reach this.
    ///
    /// The NEGATIVE CONTROL is the non-obvious half and it is why the leak read
    /// as a working guard: the child's own path is still refused. A reader
    /// checking `get /{p}/app/secret` sees a correct 403 and concludes the
    /// dimension binds.
    #[tokio::test]
    async fn a_listing_omits_a_child_the_callers_grant_excludes() {
        let tree = make_tree();
        let peer = test_peer_id();
        tree.put_async(&qp("app/public"), make_entity("t", "public"))
            .await
            .unwrap();
        tree.put_async(&qp("app/secret"), make_entity("t", "secret"))
            .await
            .unwrap();
        let cap = prefix_cap_excluding_secret(&peer);

        let ctx = external_ctx("get", None, Some(vec![qp("app/")]), cap.clone());
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_OK,
            "the prefix read itself is authorized"
        );

        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();
        let entries = cbor_map_get(map, "entries").as_map().unwrap();
        let names: Vec<&str> = entries.iter().filter_map(|(k, _)| k.as_text()).collect();
        assert!(names.contains(&"public"), "the in-grant child is listed");
        assert!(
            !names.contains(&"secret"),
            "§6.3: an entry whose path the caller's grant excludes MUST be omitted \
             — it was returned with its content hash"
        );
        // §6.3: "`count` MUST reflect the filtered entry count."
        let count = cbor_map_get(map, "count").as_integer().unwrap();
        assert_eq!(
            i128::from(count),
            1,
            "count is the FILTERED count, not the source total"
        );

        // NEGATIVE CONTROL — the direct read of the same child is refused, which
        // is what made the enumeration leak invisible from either side.
        let direct = external_ctx("get", None, Some(vec![qp("app/secret")]), cap.clone());
        assert_eq!(
            tree.handle(&direct).await.unwrap().status,
            STATUS_FORBIDDEN,
            "the child's OWN path must still be refused — this row passing is \
             exactly what let the listing leak read as a working guard"
        );
        // CONTROL — an in-grant direct read still works, so the 403 above is
        // attributable to the exclude and not to a deny-everything peer.
        let allowed = external_ctx("get", None, Some(vec![qp("app/public")]), cap);
        assert_eq!(tree.handle(&allowed).await.unwrap().status, STATUS_OK);
    }

    /// ⛔ **§6.8 row 1's CEILING at this access site: a path the caller's
    /// capability covers and the handler's SERVE BOUND does not `[MUST]`**
    /// (0.8.3.1, ceiling 0.8.3.2).
    ///
    /// This is the half that cannot be measured by any row above, because
    /// every one of them runs under the own-grant default (`/*/*`) where the
    /// ceiling admits everything and the principal decides alone. **A peer
    /// that omits the ceiling passes every single `CP-12a` row in this file**
    /// — they were all written before the ceiling existed and they are all
    /// still correct. That is the point: *whenever an outcome is reachable
    /// from more than one source of authority, a check set that never makes
    /// the sources disagree measures their union.*
    ///
    /// §6.3: *"A handler whose caller-serving reach exceeds its own grant MUST
    /// declare `max_scope`"* — the converse of which is that a declared
    /// `max_scope` narrower than the caller's capability binds, and the
    /// refusal is the caller's `capability_denied` with **no indication that
    /// it was the bound rather than the caller's own scope** (telling them
    /// would leak the handler's declared reach).
    ///
    /// Mutation RUN: drop the second `grants_admit_path` call in
    /// `check_caller_path`. This row reddens and `a_listing_omits_a_child_…`,
    /// `an_extract_omits_a_binding_…` and the whole `CP-12a` set stay green —
    /// **disjoint**, which is what makes this row worth its existence.
    #[tokio::test]
    async fn a_serve_bound_narrower_than_the_caller_refuses_the_path_the_caller_covers() {
        let tree = make_tree();
        let peer = test_peer_id();
        tree.put_async(&qp("app/public"), make_entity("t", "public"))
            .await
            .unwrap();
        tree.put_async(&qp("other/doc"), make_entity("t", "doc"))
            .await
            .unwrap();

        // A caller granted everything under this peer — the principal half
        // passes on both paths below.
        let wide = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
                resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
                operations: entity_capability::IdScope::new(vec!["get".into()]),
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

        // ... and a handler that declared `max_scope: app/*`. The bound is a
        // BOUND: it is not signed, it has no granter, and it confers nothing —
        // it only ever intersects.
        let declared = vec![entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
            resources: entity_capability::PathScope::new(vec![format!("/{}/app/*", peer)]),
            operations: entity_capability::IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }];

        let bounded = |path: &str| {
            let mut ctx = external_ctx("get", None, Some(vec![path.to_string()]), wide.clone());
            ctx.serve_bound = Some(entity_capability::ServeBound::for_handler(
                Some(declared.clone()),
                ctx.handler_grant.as_ref().unwrap(),
            ));
            ctx
        };

        assert_eq!(
            tree.handle(&bounded(&qp("other/doc")))
                .await
                .unwrap()
                .status,
            STATUS_FORBIDDEN,
            "the caller's capability covers the `other/doc` path and the serve \
             bound does not — *Both MUST pass*. A peer that checks only the caller's \
             capability answers 200 here, and nothing else in this file can see it"
        );
        assert_eq!(
            tree.handle(&bounded(&qp("app/public")))
                .await
                .unwrap()
                .status,
            STATUS_OK,
            "CONTROL: inside the bound, the same caller is served. Without this \
             the row above is satisfied by a ceiling that refuses everything, \
             which is the failure mode of an undecodable `max_scope`"
        );

        // CONTROL — and the ceiling is not doing the principal's job either:
        // the same narrow bound with a caller who covers NOTHING still refuses
        // inside the bound. Row 3 of the conjunction, at this site.
        let mut narrow_caller = bounded(&qp("app/public"));
        let mut nothing = wide.clone();
        nothing.grants = vec![];
        narrow_caller.principal_capability = Some(nothing);
        assert_eq!(
            tree.handle(&narrow_caller).await.unwrap().status,
            STATUS_FORBIDDEN,
            "CONTROL: a ceiling that covers the path does not authorize a \
             principal that does not — §6.8's forbidden substitution"
        );
    }

    /// §6.7 is ACT-NEUTRAL (0.8.2.20): `extract` is a read that returns every
    /// binding under a prefix *with the entities themselves*, so it is a strictly
    /// wider disclosure than a listing's name+hash. Same per-entry filter.
    #[tokio::test]
    async fn an_extract_omits_a_binding_the_callers_grant_excludes() {
        let tree = make_tree();
        let peer = test_peer_id();
        tree.put_async(&qp("app/public"), make_entity("t", "public"))
            .await
            .unwrap();
        tree.put_async(&qp("app/secret"), make_entity("t", "secret"))
            .await
            .unwrap();
        let cap = prefix_cap_excluding_secret(&peer);

        let ctx = external_ctx("extract", None, Some(vec![qp("app/")]), cap);
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        // The excluded entity's bytes must not appear anywhere in the envelope.
        let secret_hash = make_entity("t", "secret").content_hash;
        let public_hash = make_entity("t", "public").content_hash;
        let body = &result.result.data;
        assert!(
            !contains_subslice(body, &secret_hash.to_bytes()),
            "§6.3/§6.7: extract disclosed the excluded binding's entity"
        );
        assert!(
            contains_subslice(body, &public_hash.to_bytes()),
            "CONTROL: the in-grant binding IS in the envelope — without this the \
             row above passes against an extract that returns nothing"
        );
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    /// Decode a `system/tree/snapshot` result and walk its trie root back into
    /// the binding set it commits to.
    ///
    /// ⚠ The assertion has to be made on the WALKED SET, not on the response
    /// bytes. A snapshot response is `{root: <33 bytes>}` and nothing else — the
    /// excluded key and its content hash are not *in* it under either
    /// implementation, so `contains_subslice` over the body (which is what the
    /// extract row two functions up can legitimately use) is green against the
    /// leak. That is the whole reason this class needed a cross-impl drive
    /// composing two operations to surface: the disclosure is one dereference
    /// away from the response, and an assertion that stops at the response
    /// cannot see it.
    /// Carry `snapshot`, every trie node it reaches and (when `leaves`) every
    /// leaf entity in `ctx.included` — what a caller SUPPLIES (core -L §3 arm
    /// 1). Read from the tree's store, where the owner's snapshot put them.
    async fn carry_snapshot(
        tree: &TreeHandler,
        ctx: &mut HandlerContext,
        snapshot: &Entity,
        leaves: bool,
    ) {
        let val = decode_cbor(&snapshot.data);
        let map = val.as_map().expect("snapshot is a map");
        let root = Hash::from_bytes(cbor_map_get(map, "root").as_bytes().unwrap()).unwrap();
        let all = trie::collect_trie_entities_except_async(
            tree.content_store.as_ref(),
            root,
            &HashSet::new(),
        )
        .await
        .unwrap();
        for (h, e) in all {
            let is_node = e.entity_type == entity_types::TYPE_TREE_SNAPSHOT_NODE;
            if is_node || leaves {
                ctx.included.insert(h, e);
            }
        }
        ctx.included.insert(snapshot.content_hash, snapshot.clone());
    }

    async fn snapshot_bindings(
        tree: &TreeHandler,
        result: &HandlerResult,
    ) -> BTreeMap<String, Hash> {
        let val = decode_cbor(&result.result.data);
        let map = val.as_map().expect("snapshot result is a map");
        let root_bytes = cbor_map_get(map, "root").as_bytes().expect("root is bstr");
        let root = Hash::from_bytes(root_bytes).expect("root hash");
        trie::collect_all_bindings_async(tree.content_store.as_ref(), root)
            .await
            .expect("the snapshot is whole")
    }

    /// ⛔ **The composed leak: `snapshot` under an excluding cap + the §11
    /// `diff` exemption.** (V7 §6.3, EXTENSION-TREE §11 — core-go's
    /// `exclude_matrix.snapshot_diff_no_leak`, which scored us `1F` at
    /// `74e2afb` and is the cohort's only scored FAIL that round.)
    ///
    /// `snapshot` is the third member of the enumerating-consumer family
    /// (`listing`, `extract`, `snapshot`) and was the one left unfiltered. It
    /// reads worse than the other two on the wire because the disclosure is
    /// **deferred**: the response is a single 33-byte root and discloses
    /// nothing by itself, so the caller spends it at `diff`, which §11 exempts
    /// from path checks entirely. `diff(empty_baseline, scoped_snapshot).added`
    /// then hands back `secret` **and its content hash** — with no
    /// authorization run anywhere in the composition, because `snapshot`
    /// authorized the prefix string and `diff` is exempt by construction.
    ///
    /// **A path-check EXEMPTION is a claim about the exempt operation's
    /// upstream producer.** §11 is not wrong and `handle_diff` needs no change;
    /// the exemption's premise — that a root cannot commit to what the caller
    /// may not see — is what this function has to make true.
    ///
    /// **Mutation-verified (M1, run):** dropping the
    /// `cap_scoped && !path_allowed(…)` `continue` from the collection loop puts
    /// `secret` back in the walked set — RED here and on
    /// `snapshot_under_a_scoped_cap_does_not_take_the_tracked_root_fast_path`,
    /// with `a_listing_omits_…` and `an_extract_omits_…` green, which is what
    /// says the three filters are three call sites and not one. The `public`
    /// assertion is the control that separates *"filters correctly"* from
    /// *"returns an empty trie"*, and the direct-`get` 403 is the one that
    /// separates it from *"denies this caller everything"*.
    #[tokio::test]
    async fn a_snapshot_root_omits_a_binding_the_callers_grant_excludes() {
        let tree = make_tree();
        let peer = test_peer_id();
        tree.put_async(&qp("app/public"), make_entity("t", "public"))
            .await
            .unwrap();
        tree.put_async(&qp("app/secret"), make_entity("t", "secret"))
            .await
            .unwrap();
        let cap = prefix_cap_excluding_secret(&peer);

        let ctx = external_ctx("snapshot", None, Some(vec![qp("app/")]), cap.clone());
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_OK,
            "the prefix snapshot is authorized"
        );

        let committed = snapshot_bindings(&tree, &result).await;
        assert!(
            !committed.contains_key("secret"),
            "§6.3: the snapshot committed to a binding the caller's grant excludes \
             — `diff` against an empty snapshot returns the key and its content \
             hash through the §11 path-check exemption (committed: {:?})",
            committed.keys().collect::<Vec<_>>()
        );
        // CONTROL — without this the row above passes against a snapshot that
        // commits to nothing at all, which is the other way to be "secure".
        assert_eq!(
            committed.get("public"),
            Some(&make_entity("t", "public").content_hash),
            "CONTROL: the in-grant binding IS committed, at its real hash"
        );

        // CONTROL — the same caller reading the excluded child directly is still
        // refused. This row passing is what made the leak read as a working
        // guard: the direct read is denied and the commitment is not.
        let direct = external_ctx("get", None, Some(vec![qp("app/secret")]), cap);
        assert_eq!(tree.handle(&direct).await.unwrap().status, STATUS_FORBIDDEN);
    }

    /// ⛔ **The filter has to survive the O(1) fast path, and that is a separate
    /// claim from "the filter exists".**
    ///
    /// `handle_snapshot` short-circuits on a tracked trie root
    /// (EXTENSION-TREE §3.4) when `RootTrackerEngine` maintains one for the
    /// prefix. That root is a **peer-level** artifact built over every binding,
    /// with no caller in scope at the time it is built — so a filter placed only
    /// on the rebuild branch is skipped whenever a root happens to be tracked.
    /// The failure mode that makes this worth its own row: the same request
    /// under the same cap leaks or does not leak depending on whether a
    /// `system/tree/root/{prefix}` binding exists, and the row above — which
    /// builds no tracker — would stay green through it.
    ///
    /// Row 1 drives the fast-path-armed tree under a scoped cap and asserts the
    /// answer is the FILTERED root, not the tracked one. Row 2 is the control
    /// that keeps the bypass honest in the other direction: cap-free, the
    /// tracked root is still returned verbatim, so "bypass under a scoped cap"
    /// cannot be satisfied by deleting the fast path.
    ///
    /// **Mutation-verified, both run, and the disjointness is the result worth
    /// recording:**
    ///
    /// | mutation | this row | `a_snapshot_root_omits_…` | pre-existing `…uses_tracked_root_…` |
    /// |---|---|---|---|
    /// | M2 — `if !cap_scoped` → `if true` (fast path not bypassed) | **RED** | green | green |
    /// | M3 — `if !cap_scoped` → `if false` (fast path deleted) | **RED** | green | **RED** |
    ///
    /// M2 is the one that earns this row its existence: the plain filter row
    /// **cannot see** the fast-path skip, because it builds no tracker, so
    /// without this fixture a peer that filters the rebuild branch and
    /// short-circuits past it is green on every row in the file. M3 reddening
    /// the §3.4 row as well is the fast path's own pin, and it reddens *here*
    /// through the sentinel rather than through a root comparison.
    #[tokio::test]
    async fn snapshot_under_a_scoped_cap_does_not_take_the_tracked_root_fast_path() {
        let tree = make_tree();
        let peer = test_peer_id();
        tree.put_async(&qp("app/public"), make_entity("t", "public"))
            .await
            .unwrap();
        tree.put_async(&qp("app/secret"), make_entity("t", "secret"))
            .await
            .unwrap();

        // Arm the fast path as `RootTrackerEngine` does — the UNFILTERED root
        // over the prefix, bound at `system/tree/root/{bare_prefix}` — plus one
        // SENTINEL key that exists only inside the tracked root and has no
        // binding in the location index.
        //
        // ⚠ The sentinel is what makes row 2 a control at all, and the first
        // draft of this fixture did without it and was a **tautology**: a
        // tracked root built as the canonical trie over exactly the indexed
        // bindings is *equal to* what the rebuild branch produces, so `== root`
        // is satisfied whether the fast path fired or not. Measured — deleting
        // the fast path outright left that version GREEN and reddened only the
        // pre-existing `test_handler_snapshot_uses_tracked_root_when_present`,
        // which uses a fabricated root for this same reason. A root no rebuild
        // can produce is the only thing that observes which branch ran.
        let mut all = BTreeMap::new();
        all.insert(
            "public".to_string(),
            tree.location_index.get(&qp("app/public")).unwrap(),
        );
        all.insert(
            "secret".to_string(),
            tree.location_index.get(&qp("app/secret")).unwrap(),
        );
        all.insert(
            "tracked-sentinel".to_string(),
            make_entity("t", "sentinel").content_hash,
        );
        let tracked_root = trie::build_trie(tree.content_store.as_ref(), &all).unwrap();
        tree.location_index.set(
            &qp(&format!("system/tree/root/{}/app", test_peer_id())),
            tracked_root,
        );
        // The fixture is only meaningful if the fast path would actually fire.
        assert_eq!(
            tree.lookup_tracked_root(&qp("app/")).await.unwrap(),
            Some(tracked_root),
            "fixture: the tracked root must be reachable, or row 1 passes vacuously"
        );

        // Row 1 — scoped cap: the tracked root is bypassed and the answer is the
        // re-rooted, filtered trie.
        let cap = prefix_cap_excluding_secret(&peer);
        let ctx = external_ctx("snapshot", None, Some(vec![qp("app/")]), cap);
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        let committed = snapshot_bindings(&tree, &result).await;
        assert!(
            !committed.contains_key("tracked-sentinel"),
            "the tracked-root fast path FIRED under a scoped cap — it returns a \
             root over bindings nothing filtered (committed: {:?})",
            committed.keys().collect::<Vec<_>>()
        );
        assert!(
            !committed.contains_key("secret"),
            "the excluded binding is committed to — the filter on the rebuild \
             branch was skipped through the fast path"
        );
        assert!(committed.contains_key("public"), "CONTROL: still re-rooted");

        // Row 2 — CONTROL, cap-free (a peer-root dispatch): the O(1) fast path
        // is still taken, so the bypass is scoped to the case that needs it and
        // not a deletion of §3.4.
        let internal = make_handler_context("snapshot", None, Some(vec![qp("app/")]));
        // Stated rather than implied by an absent line: this fixture's claim is
        // that the dispatch is the kind on which the filter decides nothing.
        assert!(!TreeHandler::cap_filter_active(&internal));
        let result = tree.handle(&internal).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        let val = decode_cbor(&result.result.data);
        let root_bytes = cbor_map_get(val.as_map().unwrap(), "root")
            .as_bytes()
            .unwrap();
        assert_eq!(
            Hash::from_bytes(root_bytes).unwrap(),
            tracked_root,
            "CONTROL: cap-free, EXTENSION-TREE §3.4's tracked root is returned \
             verbatim — the bypass must not have deleted the fast path"
        );
        assert!(
            snapshot_bindings(&tree, &result)
                .await
                .contains_key("tracked-sentinel"),
            "CONTROL: and the answer is the TRACKED root specifically — the \
             sentinel has no binding in the index, so no rebuild can mint it"
        );
    }

    /// ⛔ **`EXTENSION-TREE` §11: the path-level check is asked about the MAPPED
    /// base permission (`get`), never about the extension operation name.**
    ///
    /// The discriminating grant is the one where the two disagree:
    /// `operations: {include: ["*"], exclude: ["get"]}`. The **dispatch** check
    /// asks about the literal name and allows — `extract` is not `get`, which is
    /// §11 item 1 working as written. The **path** check must then ask about
    /// `get` and refuse. Handed `"extract"` instead it agreed with the dispatch
    /// check, so §6.3 answered a question nobody asked and `handle_extract`
    /// returned an envelope of every bound entity under the prefix. `snapshot`
    /// is the same row with a trie root in place of the entities.
    ///
    /// Note which way a mis-mapping fails and why no green suite could see it:
    /// every ordinary cap lists `get` alongside `extract` (§11's own example
    /// does), and for those two the mapped and unmapped questions have the same
    /// answer. Only a cap that grants the operation while withholding the base
    /// permission separates them.
    ///
    /// **Mutation-verified**, both directions, both sites: restoring
    /// `authorize_path(ctx, "extract", …)` / `(ctx, "snapshot", …)` turns rows 1
    /// and 2 from `403` to `200` — RED — and leaves the control green, because
    /// the control's cap satisfies both readings. The control is the half that
    /// matters here: "asks about `get`" and "denies everything" are one edit
    /// apart, and only the control tells them apart.
    #[tokio::test]
    async fn extract_and_snapshot_authorize_the_mapped_get_not_the_operation_name() {
        let peer = test_peer_id();
        let grant_without_get =
            |ops: entity_capability::IdScope| entity_capability::CapabilityToken {
                minted_under: None,
                grants: vec![entity_capability::GrantEntry {
                    readable: true,
                    handlers: entity_capability::PathScope::new(vec![format!(
                        "/{}/system/tree",
                        peer
                    )]),
                    resources: entity_capability::PathScope::new(vec![format!("/{}/app/*", peer)]),
                    operations: ops,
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

        // The cap that separates the two readings: every operation EXCEPT the
        // base permission the §11 table maps `extract`/`snapshot` onto.
        let all_but_get = entity_capability::IdScope::with_exclude(
            vec!["*".to_string()],
            vec!["get".to_string()],
        );

        // Row 1 — extract.
        let tree = make_tree();
        tree.put_async(&qp("app/public"), make_entity("t", "public"))
            .await
            .unwrap();
        let ctx = external_ctx(
            "extract",
            None,
            Some(vec![qp("app/")]),
            grant_without_get(all_but_get.clone()),
        );
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_FORBIDDEN,
            "§11 map_operation: extract → get, and this grant excludes get"
        );

        // Row 2 — snapshot, same grant, same mapping row.
        let ctx = external_ctx(
            "snapshot",
            None,
            Some(vec![qp("app/")]),
            grant_without_get(all_but_get),
        );
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_FORBIDDEN,
            "§11 map_operation: snapshot → get, and this grant excludes get"
        );

        // CONTROL — the ordinary shape §11's own example grant uses. Both
        // readings allow it, so a "deny extract outright" mutation reddens here
        // and nowhere else.
        let ctx = external_ctx(
            "extract",
            None,
            Some(vec![qp("app/")]),
            grant_without_get(entity_capability::IdScope::new(vec![
                "get".to_string(),
                "snapshot".to_string(),
                "extract".to_string(),
            ])),
        );
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_OK,
            "CONTROL: a cap listing get alongside extract still extracts"
        );
        let public_hash = make_entity("t", "public").content_hash;
        assert!(
            contains_subslice(&result.result.data, &public_hash.to_bytes()),
            "CONTROL: the in-grant binding IS in the envelope"
        );
    }

    /// The §11 mapping binds the **per-entry** extract filter as well as the
    /// prefix check, and that site needs its own row — *"the feature is mapped"*
    /// and *"this call site is mapped"* are different claims, and a mutation
    /// only measures the second.
    ///
    /// The shape that separates them is two grants whose dimensions cross, which
    /// is also §5.2's *all dimensions from ONE grant entry* rule:
    ///
    /// | grant | resources | operations |
    /// |---|---|---|
    /// | G1 | `/{p}/app/` — the prefix string, EXACT | `get` |
    /// | G2 | `/{p}/app/*` — the children | `extract`, no `get` |
    ///
    /// The prefix check (`get` on `/{p}/app/`) is satisfied by G1, so the
    /// request is not refused and the filter is actually reached. Each child
    /// then needs `get` on `/{p}/app/{name}`, which G1's exact include does not
    /// cover and G2's operations do not grant — so nothing is extractable.
    /// Ask the filter about `"extract"` instead and G2 answers yes, and the
    /// envelope ships the entity.
    ///
    /// **Mutation-verified:** `path_allowed(ctx, "extract", …)` on the
    /// `bindings.retain` line turns the first assertion RED (the entity appears)
    /// while the prefix-level rows above stay green.
    #[tokio::test]
    async fn the_per_entry_extract_filter_asks_about_get_too() {
        let tree = make_tree();
        let peer = test_peer_id();
        tree.put_async(&qp("app/public"), make_entity("t", "public"))
            .await
            .unwrap();
        let cap = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![
                entity_capability::GrantEntry {
                    readable: true,
                    handlers: entity_capability::PathScope::new(vec![format!(
                        "/{}/system/tree",
                        peer
                    )]),
                    resources: entity_capability::PathScope::new(vec![format!("/{}/app/", peer)]),
                    operations: entity_capability::IdScope::new(vec!["get".into()]),
                    peers: None,
                    constraints: None,
                    allowances: None,
                },
                entity_capability::GrantEntry {
                    readable: true,
                    handlers: entity_capability::PathScope::new(vec![format!(
                        "/{}/system/tree",
                        peer
                    )]),
                    resources: entity_capability::PathScope::new(vec![format!("/{}/app/*", peer)]),
                    operations: entity_capability::IdScope::new(vec!["extract".into()]),
                    peers: None,
                    constraints: None,
                    allowances: None,
                },
            ],
            granter: entity_capability::Granter::Single(Hash::zero()),
            grantee: Hash::zero(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };

        let ctx = external_ctx("extract", None, Some(vec![qp("app/")]), cap);
        let result = tree.handle(&ctx).await.unwrap();
        // Reached the filter, not refused at the prefix — that is what G1 is for.
        assert_eq!(result.status, STATUS_OK);
        let public_hash = make_entity("t", "public").content_hash;
        assert!(
            !contains_subslice(&result.result.data, &public_hash.to_bytes()),
            "§11: the per-entry filter asks about `get`, which no single grant \
             here answers for a child path"
        );
    }

    /// `EXTENSION-TREE` §11 + §12.1: *"Merge requires `put` authorization on
    /// every path it writes. The handler MUST verify authorization before
    /// applying any writes."* — and §12.1 makes the failure ATOMIC.
    ///
    /// `handle_merge` carried zero authorization symbols: it reads no resource
    /// target at all, its write prefix comes from `params.target_prefix`, so the
    /// dispatch-level check never saw a single one of these paths.
    #[tokio::test]
    async fn a_merge_touching_one_forbidden_path_writes_nothing_at_all() {
        let tree = make_tree();
        let peer = test_peer_id();
        // Source: two bindings, which will land at app/public and app/secret.
        tree.put_async(&qp("src/public"), make_entity("t", "p"))
            .await
            .unwrap();
        tree.put_async(&qp("src/secret"), make_entity("t", "s"))
            .await
            .unwrap();
        let snap_ctx = make_handler_context("snapshot", None, Some(vec![qp("src/")]));
        let snap = tree.handle(&snap_ctx).await.unwrap();
        let snap_hash = tree.content_store.put(snap.result.clone()).unwrap();

        let params = entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("source"),
                entity_ecf::Value::Bytes(snap_hash.to_bytes().to_vec()),
            ),
            (entity_ecf::text("source_prefix"), entity_ecf::text("src/")),
            (entity_ecf::text("target_prefix"), entity_ecf::text("app/")),
        ]);
        let mut ctx = external_ctx(
            "merge",
            Some(params),
            None,
            prefix_cap_excluding_secret(&peer),
        );
        // ⛔ RE-TAKEN under core -L: the caller holds nothing at `src/`, so a
        // source named by hash alone is `404 snapshot_not_found` before §11 is
        // reached. This row measures §11, so the caller SUPPLIES the snapshot,
        // its nodes and its leaves.
        carry_snapshot(&tree, &mut ctx, &snap.result, true).await;
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_FORBIDDEN,
            "§11: merge MUST verify authorization before applying any writes"
        );
        // §12.1 ATOMIC — the AUTHORIZED sibling must not have landed either.
        // This is the assertion a per-path check inside the apply loop fails:
        // it would write `app/public`, then refuse at `app/secret`, and report a
        // 403 over a half-applied tree.
        assert!(
            !tree.location_index.probe(&qp("app/public")).await.unwrap(),
            "§12.1: a refused merge is atomic — the in-grant sibling must not be written"
        );
        assert!(!tree.location_index.probe(&qp("app/secret")).await.unwrap());
    }

    /// CONTROL for the row above: the same merge with every target in grant
    /// applies. Without this, refusing every merge scores identically.
    #[tokio::test]
    async fn a_fully_in_grant_merge_still_applies() {
        let tree = make_tree();
        let peer = test_peer_id();
        tree.put_async(&qp("src/public"), make_entity("t", "p"))
            .await
            .unwrap();
        let snap_ctx = make_handler_context("snapshot", None, Some(vec![qp("src/")]));
        let snap = tree.handle(&snap_ctx).await.unwrap();
        let snap_hash = tree.content_store.put(snap.result.clone()).unwrap();

        let params = entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("source"),
                entity_ecf::Value::Bytes(snap_hash.to_bytes().to_vec()),
            ),
            (entity_ecf::text("source_prefix"), entity_ecf::text("src/")),
            (entity_ecf::text("target_prefix"), entity_ecf::text("app/")),
        ]);
        let mut ctx = external_ctx(
            "merge",
            Some(params),
            None,
            prefix_cap_excluding_secret(&peer),
        );
        // RE-TAKEN with the row above: the source is supplied (core -L).
        carry_snapshot(&tree, &mut ctx, &snap.result, true).await;
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert!(tree.location_index.probe(&qp("app/public")).await.unwrap());
    }

    /// §5.2's subject rule at the `put` half — the WRITE form of `F68`/`CP-12a`,
    /// and the most expensive instance of it.
    ///
    /// `targets:[P] exclude:[P]` makes the dispatch-level resource check vacuous
    /// (it skips the target, correctly — a caller that excludes a target is not
    /// asking for it), and `handle_put` used to bind `targets[0]` anyway. The
    /// effective list is empty, which §3.3 says IS the absent case.
    #[tokio::test]
    async fn a_self_excluded_put_target_is_the_absent_case_and_binds_nothing() {
        let tree = make_tree();
        let peer = test_peer_id();
        let body = make_entity("t", "payload");
        let params = put_params_with_expected(Some(&body), None);
        let mut ctx = external_ctx(
            "put",
            Some(params),
            Some(vec![qp("app/secret")]),
            prefix_cap_excluding_secret(&peer),
        );
        // The boundary narrowing is what a wire request gets; here the handler's
        // own `effective_targets` call is the one under test, so the raw target
        // plus its self-exclusion is passed through deliberately.
        if let Some(rt) = ctx.resource_target.as_mut() {
            rt.exclude = vec![qp("app/secret")];
        }
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST);
        assert_eq!(error_code(&result), "path_required");
        assert!(
            !tree.location_index.probe(&qp("app/secret")).await.unwrap(),
            "nothing may be bound at a path the authorizer never evaluated"
        );
    }

    /// ⛔ **N6 — THE TWO EMPTIES ARE NOT THE SAME REQUEST `[MUST]`** (§3.3 +
    /// `EXTENSION-TREE` §4.10, 0.8.2.24), across all three of this handler's
    /// resource-optional operations.
    ///
    /// The row above pins the **resource-REQUIRING** half (`put`), where §3.3's
    /// *"an empty effective list IS the absent case"* is untouched and both
    /// empties answer `path_required`. This is the other half, and it is where
    /// that same sentence, read unqualified, did damage: `get` does not require
    /// a resource, its absent case is a **listing**, and so
    /// `targets:[qA] exclude:[qA]` — a request for exactly one path, which the
    /// caller then excluded — was answered with **a listing of the tree**. The
    /// caller named a target; the exclusion removed it; answering the wider
    /// thing is §5.2's subject rule (*a handler MUST NOT widen the set*) reached
    /// through the front door.
    ///
    /// **Rows collected, not asserted inline**, because they fail in opposite
    /// directions: the refusal rows fail if the split is missing, and the
    /// control rows fail if the split swallowed the absent case too. An inline
    /// first row short-circuits and reports nothing about the second.
    ///
    /// **Mutations RUN, and which rows reddened is the record — all three at
    /// the one derivation point in `entity_handler::single_effective_target`,
    /// because that is the site the rule lives at and mutating a caller would
    /// make a per-site claim this test does not support:**
    /// - **restore the collapse** (`SelfExcluded` → the absent arm) → the three
    ///   refusal rows redden as `200`: `get` → `system/tree/listing`,
    ///   `snapshot` → `system/tree/snapshot`, `extract` → `system/envelope`.
    ///   The three controls stay **green**, and that green is the point — an
    ///   implementation that refuses *every* empty scores identically to a
    ///   correct one on the refusal rows alone, and the root listing is not an
    ///   edge case, it is how a peer is browsed.
    /// - **invert it** (`Absent` → refuse) → the three controls redden with
    ///   `400 path_required` and the three refusal rows stay green — disjoint
    ///   from the first, which is what separates *split the empties* from
    ///   *refuse more*. It additionally reddens
    ///   `a_resource_naming_no_targets_is_the_absent_case` and the untouched
    ///   neighbour `test_handler_snapshot_full_tree`, which is worth recording:
    ///   the absent case is load-bearing well beyond the rows written for it.
    /// - **key `SelfExcluded` on `resource_target.is_some()`** instead of on the
    ///   raw target list → **nothing in THIS row reddens.** That is not a
    ///   toothless test, it is the wrong observer: the state only differs for a
    ///   resource present with `targets: []`, which no fixture here builds. The
    ///   row that observes it is
    ///   `a_resource_naming_no_targets_is_the_absent_case`, which reddens alone.
    ///   Recorded here so the next reader does not re-derive this greenness as a
    ///   defect.
    #[tokio::test]
    async fn the_two_empties_split_on_every_resource_optional_tree_op() {
        let peer = test_peer_id();
        let mut failures: Vec<String> = Vec::new();

        for op in ["get", "snapshot", "extract"] {
            // --- the discriminator: a resource that NAMED a target and excluded it
            let tree = make_tree();
            tree.put_async(&qp("app/a"), make_entity("t", "a"))
                .await
                .unwrap();
            tree.put_async(&qp("app/b"), make_entity("t", "b"))
                .await
                .unwrap();
            let mut ctx = make_handler_context(op, None, Some(vec![qp("app/a")]));
            if let Some(rt) = ctx.resource_target.as_mut() {
                rt.exclude = vec![qp("app/a")];
            }
            // The suffix is what makes `get`'s pre-fix answer the DISCLOSURE
            // rather than a miss, and the fixture has to carry it or the row
            // measures something milder than the defect. Without it the
            // collapsed form fell through to `pattern` — a point read at
            // `/{p}/system/tree` — and answered `404 not_found`, which reddens
            // the row and understates it by a lot. With it the fall-through is
            // `/{p}/system/tree/`, §4.10's listing arm, and the mutation shows
            // the actual harm: a request for ONE excluded path answered with an
            // enumeration. (Measured both ways; this is the first run's finding.)
            ctx.suffix = "/".to_string();
            let result = tree.handle(&ctx).await.unwrap();
            // `error_code` panics on a non-error body, and the whole point of
            // the mutation is that this row comes back a 200 — so the row must
            // report the answer it got, not die inside a helper on the way.
            let code = describe_outcome(&result);
            if result.status != STATUS_BAD_REQUEST || code != "path_required" {
                failures.push(format!(
                    "{op}: a self-excluded resource must be 400 path_required, got {} {code}",
                    result.status,
                ));
            }

            // --- the control: a GENUINELY absent resource still takes the
            // operation's own absent-case behaviour. `get` falls through to the
            // URI-suffix form — `entity://{p}/system/tree/`, §4.10's
            // "path ending with `/` → listing"; `snapshot`/`extract` fall back
            // to `params.prefix`, absent here, so they cover the whole tree.
            // All three answer 200.
            let mut ctx = make_handler_context(op, None, None);
            ctx.suffix = "/".to_string();
            let result = tree.handle(&ctx).await.unwrap();
            if result.status != STATUS_OK {
                failures.push(format!(
                    "{op}: an ABSENT resource must still take the absent-case behaviour, got {} {}",
                    result.status,
                    describe_outcome(&result)
                ));
            }
        }

        // `get`'s absent case specifically, because it is the one the collapse
        // turned into a disclosure: assert it is the LISTING, not merely a 200.
        let tree = make_tree();
        tree.put_async(&qp("app/a"), make_entity("t", "a"))
            .await
            .unwrap();
        let mut listing_ctx = make_handler_context("get", None, None);
        listing_ctx.suffix = "/".to_string();
        let listing = tree.handle(&listing_ctx).await.unwrap();
        if listing.result.entity_type != entity_types::TYPE_TREE_LISTING {
            failures.push(format!(
                "get: the absent case is §4.10's root listing, got {}",
                listing.result.entity_type
            ));
        }

        let _ = peer;
        assert!(
            failures.is_empty(),
            "N6 rows failed:\n{}",
            failures.join("\n")
        );
    }

    /// The third state the wire cannot carry, pinned so the choice is measured
    /// rather than inherited from a decoder.
    ///
    /// `SelfExcluded` is keyed on the **raw target list**, not on
    /// `resource_target.is_some()`. A `resource` present with `targets: []`
    /// named nothing, so it is the ABSENT case — the same already-ratified rule
    /// that makes an optional array's absent and empty one fact.
    /// `connection::extract_resource_target` enforces that at the wire boundary
    /// by returning `None` for an empty target list, so this state is
    /// unreachable from outside; it IS reachable in-process, and keying on the
    /// list rather than on the `Option` is what makes the two seams agree
    /// instead of one depending on the other's choice.
    ///
    /// **Mutation RUN:** key on `resource_target.is_some()` → this row reddens
    /// (400 `path_required` where a 200 listing is owed) and every row of
    /// `the_two_empties_split_on_every_resource_optional_tree_op` stays green.
    #[tokio::test]
    async fn a_resource_naming_no_targets_is_the_absent_case() {
        let tree = make_tree();
        tree.put_async(&qp("app/a"), make_entity("t", "a"))
            .await
            .unwrap();
        let mut ctx = make_handler_context("get", None, Some(vec![]));
        ctx.suffix = "/".to_string();
        // `make_handler_context` builds `Some(rt)` from `Some(vec![])`, which is
        // exactly the shape under test: present, naming nothing.
        assert!(
            ctx.resource_target.is_some(),
            "fixture must carry a PRESENT resource, or this row measures nothing"
        );
        if let Some(rt) = ctx.resource_target.as_mut() {
            rt.exclude = vec![qp("app/a")];
        }
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_OK,
            "a resource naming no targets is the absent case, not a self-exclusion"
        );
        assert_eq!(result.result.entity_type, entity_types::TYPE_TREE_LISTING);
    }

    /// §3.3's arity arm on `get`, which this handler answered by silently using
    /// the first of two targets.
    #[tokio::test]
    async fn two_effective_get_targets_are_ambiguous_resource() {
        let tree = make_tree();
        tree.put_async(&qp("app/a"), make_entity("t", "a"))
            .await
            .unwrap();
        tree.put_async(&qp("app/b"), make_entity("t", "b"))
            .await
            .unwrap();
        let ctx = make_handler_context("get", None, Some(vec![qp("app/a"), qp("app/b")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST);
        assert_eq!(error_code(&result), "ambiguous_resource");
    }

    #[tokio::test]
    async fn test_handler_snapshot_determinism() {
        let tree = make_tree();
        tree.put_async(&qp("data/x"), make_entity("test", "x"))
            .await
            .unwrap();
        tree.put_async(&qp("data/y"), make_entity("test", "y"))
            .await
            .unwrap();

        let ctx1 = make_handler_context("snapshot", None, Some(vec![qp("data/")]));
        let r1 = tree.handle(&ctx1).await.unwrap();

        let ctx2 = make_handler_context("snapshot", None, Some(vec![qp("data/")]));
        let r2 = tree.handle(&ctx2).await.unwrap();

        assert_eq!(r1.result.content_hash, r2.result.content_hash);
    }

    #[tokio::test]
    async fn test_handler_snapshot_full_tree() {
        let tree = make_tree();
        tree.put_async(&qp("a"), make_entity("test", "a"))
            .await
            .unwrap();
        tree.put_async(&qp("b"), make_entity("test", "b"))
            .await
            .unwrap();

        // Empty prefix = full tree
        let params =
            entity_ecf::Value::Map(vec![(entity_ecf::text("prefix"), entity_ecf::text(""))]);
        let ctx = make_handler_context("snapshot", Some(params), None);
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();
        let root_bytes = cbor_map_get(map, "root").as_bytes().unwrap();
        assert_eq!(root_bytes.len(), 33, "root should be a 33-byte hash");
        let root_hash = Hash::from_bytes(root_bytes).unwrap();
        let bindings = trie::collect_all_bindings_async(tree.content_store.as_ref(), root_hash)
            .await
            .unwrap();
        assert_eq!(bindings.len(), 2);
    }

    // -----------------------------------------------------------------------
    // DIFF operation tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_handler_diff_added_removed_changed() {
        let tree = make_tree();

        // Create base snapshot: a, b, c
        tree.put_async(&qp("data/a"), make_entity("test", "a1"))
            .await
            .unwrap();
        tree.put_async(&qp("data/b"), make_entity("test", "b1"))
            .await
            .unwrap();
        tree.put_async(&qp("data/c"), make_entity("test", "c1"))
            .await
            .unwrap();

        let snap1_ctx = make_handler_context("snapshot", None, Some(vec![qp("data/")]));
        let snap1 = tree.handle(&snap1_ctx).await.unwrap();
        // Store snapshot in content store
        let snap1_hash = tree.content_store.put(snap1.result.clone()).unwrap();

        // Modify tree: remove b, change c, add d
        tree.remove_async(&qp("data/b")).await.unwrap();
        tree.put_async(&qp("data/c"), make_entity("test", "c2"))
            .await
            .unwrap();
        tree.put_async(&qp("data/d"), make_entity("test", "d1"))
            .await
            .unwrap();

        let snap2_ctx = make_handler_context("snapshot", None, Some(vec![qp("data/")]));
        let snap2 = tree.handle(&snap2_ctx).await.unwrap();
        let snap2_hash = tree.content_store.put(snap2.result.clone()).unwrap();

        // Diff
        let params = entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("base"),
                entity_ecf::Value::Bytes(snap1_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("target"),
                entity_ecf::Value::Bytes(snap2_hash.to_bytes().to_vec()),
            ),
        ]);
        let diff_ctx = make_handler_context("diff", Some(params), None);
        let diff_result = tree.handle(&diff_ctx).await.unwrap();
        assert_eq!(diff_result.status, STATUS_OK);
        assert_eq!(diff_result.result.entity_type, entity_types::TYPE_TREE_DIFF);

        let val = decode_cbor(&diff_result.result.data);
        let map = val.as_map().unwrap();

        let added = cbor_map_get(map, "added").as_map().unwrap();
        assert_eq!(added.len(), 1); // d
        assert!(added.iter().any(|(k, _)| k.as_text() == Some("d")));

        let removed = cbor_map_get(map, "removed").as_map().unwrap();
        assert_eq!(removed.len(), 1); // b
        assert!(removed.iter().any(|(k, _)| k.as_text() == Some("b")));

        let changed = cbor_map_get(map, "changed").as_map().unwrap();
        assert_eq!(changed.len(), 1); // c
        assert!(changed.iter().any(|(k, _)| k.as_text() == Some("c")));

        let unchanged = cbor_map_get(map, "unchanged").as_integer().unwrap();
        assert_eq!(i128::from(unchanged), 1); // a
    }

    #[tokio::test]
    async fn test_handler_diff_snapshot_not_found() {
        let tree = make_tree();
        let fake_hash = Hash::compute("fake", &[1, 2, 3]);
        let params = entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("base"),
                entity_ecf::Value::Bytes(fake_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("target"),
                entity_ecf::Value::Bytes(fake_hash.to_bytes().to_vec()),
            ),
        ]);
        let ctx = make_handler_context("diff", Some(params), None);
        let result = tree.handle(&ctx).await;
        let result = result.unwrap();
        assert_eq!(result.status, STATUS_NOT_FOUND);
    }

    /// ⛔ K-41: **a snapshot that is held and unreadable is `(500,
    /// storage_error)`**, never `(404, snapshot_not_found)` — which tells the
    /// caller this peer does not hold a snapshot it holds.
    #[tokio::test]
    async fn test_handler_diff_an_unreadable_snapshot_is_a_storage_error_not_not_found() {
        let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let tree = TreeHandler::new(
            store.clone(),
            Arc::new(entity_store::Unhooked::new(Arc::new(
                MemoryLocationIndex::new(),
            ))),
            test_peer_id(),
        );
        tree.put_async(&qp("data/a"), make_entity("test", "a1"))
            .await
            .unwrap();
        let snap_ctx = make_handler_context("snapshot", None, Some(vec![qp("data/")]));
        let snap = tree.handle(&snap_ctx).await.unwrap();
        let snap_hash = tree.content_store.put(snap.result.clone()).unwrap();
        let diff = |h: Hash| {
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("base"),
                    entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("target"),
                    entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
                ),
            ])
        };
        let control = tree
            .handle(&make_handler_context("diff", Some(diff(snap_hash)), None))
            .await
            .unwrap();
        assert_eq!(control.status, STATUS_OK, "control: the snapshot reads");

        store.make_unreadable(snap_hash);
        let result = tree
            .handle(&make_handler_context("diff", Some(diff(snap_hash)), None))
            .await
            .unwrap();
        let code = entity_handler::decode_error_entity(&result.result).and_then(|(c, _)| c);
        assert_eq!(
            (result.status, code.as_deref()),
            (500, Some("storage_error")),
            "a held snapshot this peer could not read was answered as not held"
        );
    }

    /// ⛔ **K-58: a snapshot whose interior TRIE NODE cannot be read is refused,
    /// never diffed over the part that read.** The skipping walk dropped the
    /// node's whole subtree and `diff` answered `200` over it. Unreadable is the
    /// store's pair; not held is the walk's incompleteness (`502
    /// incomplete_walk`, §3.8 R1).
    #[tokio::test]
    async fn a_snapshot_with_an_unreadable_interior_trie_node_is_refused_not_partial() {
        async fn snapshot_over_a_split_trie() -> (
            TreeHandler,
            Arc<entity_store::testing::ColdBodiesStore>,
            Hash,
            Hash,
        ) {
            let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
            let tree = TreeHandler::new(
                store.clone(),
                Arc::new(entity_store::Unhooked::new(Arc::new(
                    MemoryLocationIndex::new(),
                ))),
                test_peer_id(),
            );
            for i in 0..48 {
                tree.put_async(
                    &qp(&format!("data/{i}")),
                    make_entity("test", &format!("v{i}")),
                )
                .await
                .unwrap();
            }
            let snap = tree
                .handle(&make_handler_context(
                    "snapshot",
                    None,
                    Some(vec![qp("data/")]),
                ))
                .await
                .unwrap();
            let snap_hash = tree.content_store.put(snap.result.clone()).unwrap();
            let root: ciborium::Value = ciborium::from_reader(snap.result.data.as_slice()).unwrap();
            let root = root
                .as_map()
                .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("root")))
                .and_then(|(_, v)| v.as_bytes())
                .map(|b| Hash::from_bytes(b).unwrap())
                .expect("a trie snapshot names its root");
            let interior = trie::load_trie_node_async(store.as_ref(), root)
                .await
                .unwrap()
                .unwrap()
                .data
                .iter()
                .find_map(|e| match e {
                    trie::Entry::Link(h) => Some(*h),
                    trie::Entry::Bucket(_) => None,
                })
                .expect("48 bindings in buckets of 3 split into sub-nodes");
            (tree, store, snap_hash, interior)
        }
        fn diff(h: Hash) -> entity_ecf::Value {
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("base"),
                    entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("target"),
                    entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
                ),
            ])
        }
        async fn diff_pair(tree: &TreeHandler, snap: Hash) -> (u32, Option<String>) {
            match tree
                .handle(&make_handler_context("diff", Some(diff(snap)), None))
                .await
            {
                Ok(r) => (
                    r.status,
                    entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c),
                ),
                // The dispatcher answers this `400 invalid_params`.
                Err(HandlerError::InvalidParams(_)) => (400, Some("invalid_params".to_string())),
                Err(e) => panic!("{e}"),
            }
        }

        let (tree, store, snap, interior) = snapshot_over_a_split_trie().await;
        assert_eq!(
            diff_pair(&tree, snap).await.0,
            STATUS_OK,
            "control: the whole trie reads"
        );
        store.make_unreadable(interior);
        assert_eq!(
            diff_pair(&tree, snap).await,
            (500, Some("storage_error".to_string()))
        );

        // ⛔ RE-TAKEN (EXTENSION-TREE §3.8 R1, Appendix A): a node not held is
        // `502 incomplete_walk`, the origin failing to produce what its own
        // root declares. This row asserted `400 invalid_params` — a caller's
        // defect — which no text defines for the case.
        let (tree, store, snap, interior) = snapshot_over_a_split_trie().await;
        store.remove(&interior);
        assert_eq!(
            diff_pair(&tree, snap).await,
            (502, Some("incomplete_walk".to_string())),
            "not held: the walk is incomplete (§3.8 R1)"
        );
    }

    // -----------------------------------------------------------------------
    // MERGE operation tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_handler_merge_new_paths() {
        let tree = make_tree();

        // Create source snapshot with entries
        tree.put_async(&qp("src/a"), make_entity("test", "a"))
            .await
            .unwrap();
        tree.put_async(&qp("src/b"), make_entity("test", "b"))
            .await
            .unwrap();

        let snap_ctx = make_handler_context("snapshot", None, Some(vec![qp("src/")]));
        let snap = tree.handle(&snap_ctx).await.unwrap();
        let snap_hash = tree.content_store.put(snap.result).unwrap();

        // Merge into empty target (no prefix remap)
        let params = entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("source"),
                entity_ecf::Value::Bytes(snap_hash.to_bytes().to_vec()),
            ),
            (entity_ecf::text("source_prefix"), entity_ecf::text("src/")),
            (entity_ecf::text("target_prefix"), entity_ecf::text("dest/")),
        ]);

        let ctx = make_handler_context("merge", Some(params), None);
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();

        let applied = cbor_map_get(map, "applied").as_integer().unwrap();
        assert_eq!(i128::from(applied), 2);

        let skipped = cbor_map_get(map, "skipped").as_integer().unwrap();
        assert_eq!(i128::from(skipped), 0);

        // Verify paths were written
        assert!(tree.location_index.probe(&qp("dest/a")).await.unwrap());
        assert!(tree.location_index.probe(&qp("dest/b")).await.unwrap());
    }

    #[tokio::test]
    async fn test_handler_merge_no_overwrite_conflict() {
        let tree = make_tree();

        // Pre-existing entry
        tree.put_async(&qp("data/x"), make_entity("test", "existing"))
            .await
            .unwrap();

        // Source snapshot with conflicting entry
        tree.put_async(&qp("snap/x"), make_entity("test", "incoming"))
            .await
            .unwrap();
        let snap_ctx = make_handler_context("snapshot", None, Some(vec![qp("snap/")]));
        let snap = tree.handle(&snap_ctx).await.unwrap();
        let snap_hash = tree.content_store.put(snap.result).unwrap();

        let params = entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("source"),
                entity_ecf::Value::Bytes(snap_hash.to_bytes().to_vec()),
            ),
            (entity_ecf::text("source_prefix"), entity_ecf::text("snap/")),
            (entity_ecf::text("target_prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("strategy"),
                entity_ecf::text("no-overwrite"),
            ),
        ]);

        let ctx = make_handler_context("merge", Some(params), None);
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();

        let conflicts = cbor_map_get(map, "conflicts").as_map().unwrap();
        assert_eq!(conflicts.len(), 1);

        // Existing value should not be overwritten
        let existing = tree.load(&qp("data/x")).await.unwrap().unwrap();
        assert_eq!(existing, make_entity("test", "existing"));
    }

    #[tokio::test]
    async fn test_handler_merge_source_wins() {
        let tree = make_tree();
        let existing = make_entity("test", "existing");
        let incoming = make_entity("test", "incoming");
        tree.put_async(&qp("data/x"), existing).await.unwrap();

        tree.put_async(&qp("snap/x"), incoming.clone())
            .await
            .unwrap();
        let snap_ctx = make_handler_context("snapshot", None, Some(vec![qp("snap/")]));
        let snap = tree.handle(&snap_ctx).await.unwrap();
        let snap_hash = tree.content_store.put(snap.result).unwrap();

        let params = entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("source"),
                entity_ecf::Value::Bytes(snap_hash.to_bytes().to_vec()),
            ),
            (entity_ecf::text("source_prefix"), entity_ecf::text("snap/")),
            (entity_ecf::text("target_prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("strategy"),
                entity_ecf::text("source-wins"),
            ),
        ]);

        let ctx = make_handler_context("merge", Some(params), None);
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();

        let applied = cbor_map_get(map, "applied").as_integer().unwrap();
        assert_eq!(i128::from(applied), 1);

        // Source should win
        let stored = tree.load(&qp("data/x")).await.unwrap().unwrap();
        assert_eq!(stored.content_hash, incoming.content_hash);

        let conflicts = cbor_map_get(map, "conflicts").as_map().unwrap();
        assert_eq!(conflicts.len(), 1);
        // The conflict key is the qualified target path, as the merge writes it.
        let conflict = cbor_map_get(conflicts, &qp("data/x")).as_map().unwrap();
        let resolution = cbor_map_get(conflict, "resolution").as_text().unwrap();
        assert_eq!(resolution, "used-incoming");
    }

    #[tokio::test]
    async fn test_handler_merge_target_wins() {
        let tree = make_tree();
        let existing = make_entity("test", "existing");
        tree.put_async(&qp("data/x"), existing.clone())
            .await
            .unwrap();

        tree.put_async(&qp("snap/x"), make_entity("test", "incoming"))
            .await
            .unwrap();
        let snap_ctx = make_handler_context("snapshot", None, Some(vec![qp("snap/")]));
        let snap = tree.handle(&snap_ctx).await.unwrap();
        let snap_hash = tree.content_store.put(snap.result).unwrap();

        let params = entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("source"),
                entity_ecf::Value::Bytes(snap_hash.to_bytes().to_vec()),
            ),
            (entity_ecf::text("source_prefix"), entity_ecf::text("snap/")),
            (entity_ecf::text("target_prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("strategy"),
                entity_ecf::text("target-wins"),
            ),
        ]);

        let ctx = make_handler_context("merge", Some(params), None);
        let result = tree.handle(&ctx).await.unwrap();

        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();

        let skipped = cbor_map_get(map, "skipped").as_integer().unwrap();
        assert_eq!(i128::from(skipped), 1);

        // Existing should remain
        let stored = tree.load(&qp("data/x")).await.unwrap().unwrap();
        assert_eq!(stored.content_hash, existing.content_hash);
    }

    #[tokio::test]
    async fn test_handler_merge_dry_run() {
        let tree = make_tree();

        tree.put_async(&qp("src/a"), make_entity("test", "a"))
            .await
            .unwrap();
        let snap_ctx = make_handler_context("snapshot", None, Some(vec![qp("src/")]));
        let snap = tree.handle(&snap_ctx).await.unwrap();
        let snap_hash = tree.content_store.put(snap.result).unwrap();

        let params = entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("source"),
                entity_ecf::Value::Bytes(snap_hash.to_bytes().to_vec()),
            ),
            (entity_ecf::text("source_prefix"), entity_ecf::text("src/")),
            (entity_ecf::text("target_prefix"), entity_ecf::text("dest/")),
            (entity_ecf::text("dry_run"), entity_ecf::bool_val(true)),
        ]);

        let ctx = make_handler_context("merge", Some(params), None);
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();

        let applied = cbor_map_get(map, "applied").as_integer().unwrap();
        assert_eq!(i128::from(applied), 1);

        // But no actual write
        assert!(!tree.location_index.probe(&qp("dest/a")).await.unwrap());
    }

    // -----------------------------------------------------------------------
    // §5.4 byte fidelity across extract → merge
    // -----------------------------------------------------------------------

    /// An entity whose `data` is **canonical ECF that our own round trip still
    /// loses**: `{"v": undefined}` — CBOR simple value 23, `0xF7`. It is
    /// self-consistent — `content_hash` is computed over these exact bytes —
    /// so §1.8 item-1 validation passes and `ContentStore::put` keys it at the
    /// recomputed hash, which for this entity is the same one.
    ///
    /// ⛔ **This fixture is the whole test.** The transform under scrutiny —
    /// decode `data` into a `Value`, write it back with `to_ecf` /
    /// `ciborium::into_writer` — is the **identity** on every value our own
    /// codec authors, so a fixture built the usual way (`make_entity`, which
    /// goes through `to_ecf`) passes under both the broken and the fixed
    /// implementation and measures nothing. Same rule as
    /// `set_resolver_config_stores_the_submitted_bytes…`, one level down: there
    /// the fixture needed a **field** the codec cannot emit, here it needs
    /// **bytes** it cannot emit.
    ///
    /// ⛔ **It used to be `{"v": 1}` with the `1` written non-minimally
    /// (`0x18 0x01`), and `0.8.3.23` retired that choice.** §1.11 refuses a
    /// non-canonical frame at the admission boundary now, so the old fixture
    /// cannot reach `handle_merge` at all — the row went red with `400`
    /// (`non_canonical_ecf`) instead of measuring byte fidelity. This is
    /// arch's §3.2 correction (`ROUTING-2026-10-02-a`), which found the same
    /// defect in `entity-core-go`'s `merge_noncanonical_byte_fidelity`: the
    /// check's purpose is sound, its fixture was not.
    ///
    /// ⛔ **And `0.8.3.24` retired `undefined` too, which leaves this row with
    /// NO teeth-bearing fixture — deliberately, and the reason is structural.**
    /// `0xF7` was chosen by measurement as the one value that was admissible
    /// *and* lossy (ciborium decodes it; `to_ecf` writes back `0xF6`). ECF 1.11
    /// now refuses `undefined` and every unassigned simple value at the
    /// boundary, so like the non-minimal `1` before it, this fixture can no
    /// longer reach `handle_merge` — the row would go red with `400
    /// non_canonical_ecf` instead of measuring anything. arch predicted exactly
    /// this (*"`undefined` stops being a teeth-bearing fidelity fixture and
    /// becomes a refusal vector — your `.23`-era fidelity checks need another
    /// candidate"*), and the honest answer is that **there is no other
    /// candidate.**
    ///
    /// ⚠ **Re-measured, not assumed.** Every remaining candidate — float16
    /// `1.0` / `-0.0` / `NaN` / `Infinity`, a float64 past f32 range, a `u64`
    /// past `i64::MAX`, a large negative, `null`, `true`, an empty bstr, a
    /// nested empty map, correctly-ordered mixed-major-type keys — is **the
    /// identity** through decode → `to_ecf`. The ones that are still lossy
    /// (`undefined`, a non-shortest float32, out-of-order mixed-major keys) are
    /// all **inadmissible** now.
    ///
    /// ⭐ **That emptiness is a property of the boundary, not a gap.** Canonical
    /// ECF is a *unique* encoding, so a canonical encoder is the identity on
    /// every canonical input — which is precisely what §10.3's
    /// *re-encode-and-compare* detection rests on. Strict §1.11 admission
    /// therefore subsumes what this fixture used to catch: for admissible bytes
    /// a decode+re-encode **cannot** change them, so the M1/M2 mutations below
    /// are no longer reachable defects rather than undetected ones.
    ///
    /// ⛔ **The coverage that moved needs a control saying when it moves back,
    /// and `entity_wire`'s `an_admissible_frame_is_a_fixed_point_of_our_encoder`
    /// is it.** If a codec bump or an ECF revision ever makes some admissible
    /// value lossy again, the invariant becomes violable again with no fixture
    /// here to catch it — that gate fires and names this comment. Without it,
    /// "no fixture is possible" silently decays into "nobody checked."
    ///
    /// So the fixture is now canonical, and the row proves the merge **path**
    /// carries bytes and bindings correctly. It is retained rather than deleted
    /// because the path assertions (the binding names the source hash, the
    /// target resolves, the hash is the source's) still hold teeth that the
    /// shape-only `test_handler_extract_*` rows do not.
    fn canonical_fidelity_entity() -> Entity {
        // A float16 `1.0`: canonical ECF (shortest form preserving the value,
        // ECF §4.1 Rule 4), admissible, and a value `make_entity` would not
        // otherwise author — so the row still exercises a `data` shape the
        // happy path does not produce.
        Entity::new("test/noncanon", vec![0xa1, 0x61, 0x76, 0xf9, 0x3c, 0x00]).unwrap()
    }

    /// Wrap an extract result as `source_envelope` and build merge params —
    /// **splicing the envelope's raw bytes**, the way both SDK producers
    /// (`follow::bootstrap_merge_params`, `reconcile::build_tree_merge_params`)
    /// and the continuation's `result_field` injection now do.
    fn merge_params_raw(envelope: &Entity, source_prefix: &str, target_prefix: &str) -> Vec<u8> {
        let wrapper = entity_wire::cbor_map_set_raw(
            &entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("type"),
                entity_ecf::text(&envelope.entity_type),
            )])),
            "data",
            &envelope.data,
        )
        .unwrap();
        entity_wire::cbor_map_set_raw(
            &entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("source_prefix"),
                    entity_ecf::text(source_prefix),
                ),
                (
                    entity_ecf::text("target_prefix"),
                    entity_ecf::text(target_prefix),
                ),
            ])),
            "source_envelope",
            &wrapper,
        )
        .unwrap()
    }

    /// A `HandlerContext` whose `params.data` is exactly the bytes given — no
    /// `to_ecf` pass, so a deliberately non-canonical byte sequence reaches the
    /// handler the way the wire delivers it. `make_handler_context` cannot be
    /// used for these rows: it re-encodes the params `Value`, which is itself
    /// one of the transforms under test.
    fn make_handler_context_raw_params(operation: &str, params_data: Vec<u8>) -> HandlerContext {
        let mut ctx = make_handler_context(operation, None, None);
        ctx.params =
            Entity::new(&format!("system/tree/{}-params", operation), params_data).unwrap();
        ctx
    }

    /// Put an entity, `extract` it, `merge` the envelope into a peer that has
    /// **never seen it**, and check the merged path resolves to content.
    ///
    /// Both halves of that sentence are load-bearing and each is, on its own,
    /// enough to make the row blind — which is why core-go's
    /// `roundtrip_verify_entity` scored us PASS through the whole defect:
    ///
    /// 1. **Its fixture is ECF-canonical** (`ecf.Encode` in `put_entity`), so
    ///    the re-encode is the identity.
    /// 2. **Its round trip is same-peer** — `system/validate/tree-ops/` to
    ///    `…/tree-ops-mirror/` on one peer — so the target already holds every
    ///    entity from the original `put`, and the binding resolves whether or
    ///    not the envelope ingest did anything at all.
    ///
    /// Measured here: driving the same fixture into a target that **shares**
    /// the source's store passed against the pre-fix code, i.e. fixing only (1)
    /// would not have reddened it. Both axes have to move.
    ///
    /// **Mutations RUN** (not predicted — the first prediction about which row
    /// each would redden was wrong once already):
    /// - *M1, re-encode on the receive side* (`ingest_source_envelope` rebuilds
    ///   `data` through `ciborium::into_writer`): **this row reddens**,
    ///   `a_miskeyed_source_envelope_is_refused…` stays **green** — M1 is
    ///   downstream of the key check and cannot reach it.
    /// - *M2, re-encode on the emit side* (`handle_extract` re-encodes each
    ///   entity and keys it by the store hash, the literal pre-fix code):
    ///   **this row reddens**. Note what stays green — all three pre-existing
    ///   `test_handler_extract_*` rows — which is the finding, not a detail:
    ///   the extract suite asserts the envelope's *shape*, and the shape is
    ///   identical under both implementations.
    /// - *M5, drop §3.1's key-binds-value refusal in `decode_envelope`*: this
    ///   row stays **green** (M2 is not active, so the keys are honest) and
    ///   only `a_miskeyed_source_envelope_is_refused…` reddens. The two rows
    ///   are **disjoint discriminators**: one measures the bytes, the other
    ///   measures the addressing, and neither can stand in for the other.
    ///
    /// The canonical row in the loop is the control. It passes under every
    /// mutation above, which is the point: it is what a reader would have
    /// written, and it is why this shipped.
    #[tokio::test]
    async fn merge_from_an_envelope_preserves_entity_bytes() {
        for (label, ent) in [
            ("float16 data", canonical_fidelity_entity()),
            ("canonical control", make_entity("test/canon", "a")),
        ] {
            let source = make_tree();
            let true_hash = source.put_async(&qp("src/a"), ent.clone()).await.unwrap().0;
            assert_eq!(
                true_hash, ent.content_hash,
                "{label}: fixture is self-consistent"
            );

            let ex = source
                .handle(&make_handler_context(
                    "extract",
                    None,
                    Some(vec![qp("src/")]),
                ))
                .await
                .unwrap();
            assert_eq!(ex.status, STATUS_OK, "{label}: extract");

            // A peer that has never seen this entity.
            let target = make_tree();
            let res = target
                .handle(&make_handler_context_raw_params(
                    "merge",
                    merge_params_raw(&ex.result, "src/", "dest/"),
                ))
                .await
                .unwrap();
            assert_eq!(res.status, STATUS_OK, "{label}: merge status");

            assert_eq!(
                target.location_index.get(&qp("dest/a")),
                Some(true_hash),
                "{label}: the binding names the source hash"
            );
            let got = target
                .load(&qp("dest/a"))
                .await
                .unwrap()
                .unwrap_or_else(|| panic!("{label}: merged path resolves to content"));
            assert_eq!(got.content_hash, true_hash, "{label}: same entity");
            assert_eq!(
                got.data, ent.data,
                "{label}: §5.4 — the bytes crossed the merge unchanged"
            );
        }
    }

    /// ⛔ **`tree:merge` binds CARRYING what the sync carried** (companion
    /// DRAFT 12 item 34): the request's `included` and the source envelope's
    /// both reach the dispatcher's keepers, before each binding commits. A
    /// keeper row that calls `set_carrying_async` itself cannot
    /// witness this call site — `merge` could bind with `set_async`
    /// and every keeper row would stay green — so this one drives `merge`.
    /// ⛔ And the keeper is told what the merge BINDS (DRAFT 13 item 42): the
    /// envelope's entity, which it binds, and not the request's marker, which
    /// it only carries.
    #[tokio::test]
    async fn merge_binds_carrying_the_envelope_and_the_request() {
        #[allow(clippy::type_complexity)]
        struct Probe {
            seen: Arc<std::sync::Mutex<Vec<(String, bool, bool, bool)>>>,
            marker: Hash,
            index: Arc<dyn LocationIndex>,
        }
        impl entity_store::PreBindHook for Probe {
            fn name(&self) -> &str {
                "probe"
            }
            fn before_bind_async<'a>(
                &'a self,
                path: &'a str,
                hash: Hash,
                carried: &'a HashMap<Hash, Entity>,
                binds: &'a HashSet<Hash>,
            ) -> entity_store::PipelineFuture<'a, Option<entity_store::PreBindRelease>>
            {
                Box::pin(std::future::ready({
                    self.seen.lock().unwrap().push((
                        path.to_string(),
                        carried.contains_key(&hash) && carried.contains_key(&self.marker),
                        self.index.get(path).is_none(),
                        binds.contains(&hash) && !binds.contains(&self.marker),
                    ));
                    None
                }))
            }
        }
        let ent = make_entity("test/synced", "a");
        let source = make_tree();
        source.put_async(&qp("src/a"), ent.clone()).await.unwrap();
        let ex = source
            .handle(&make_handler_context(
                "extract",
                None,
                Some(vec![qp("src/")]),
            ))
            .await
            .unwrap();
        assert_eq!(ex.status, STATUS_OK);

        let inner: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner.clone(),
            Arc::new(|_| {}),
        ));
        let marker = make_entity("test/carried-by-the-request", "sig");
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        notifying.register_pre_bind_hook(Arc::new(Probe {
            seen: seen.clone(),
            marker: marker.content_hash,
            index: inner,
        }));
        let target = TreeHandler::new(
            Arc::new(MemoryContentStore::new()),
            notifying,
            test_peer_id(),
        );
        let mut ctx =
            make_handler_context_raw_params("merge", merge_params_raw(&ex.result, "src/", "dest/"));
        ctx.included.insert(marker.content_hash, marker);
        let res = target.handle(&ctx).await.unwrap();
        assert_eq!(res.status, STATUS_OK);
        assert_eq!(
            *seen.lock().unwrap(),
            [(qp("dest/a"), true, true, true)],
            "one keeper call, before the bind, carrying the envelope's entity and the request's, \
             told it binds the first and not the second"
        );
    }

    /// ⛔ **K7: a consumer that ERRORED after the commit is a `207` that NAMES
    /// it** (§2.7A). The errored arm (`is_error: true`, a store failure inside
    /// a consumer) was answered `207` with an empty `consumers_halted`, since
    /// the body was built from the halted list alone. Driven through a real
    /// `put`, so the row sees the call site, not only `build_partial_result`.
    #[tokio::test]
    async fn a_consumer_that_errored_after_the_commit_is_a_207_naming_it() {
        struct Errors;
        impl entity_store::SyncTreeHook for Errors {
            fn on_tree_change_async<'a>(
                &'a self,
                _event: &'a entity_store::TreeChangeEvent,
                _ctx: &'a mut entity_store::ExecutionContext,
            ) -> entity_store::PipelineFuture<'a, Result<(), entity_store::CascadeHalt>>
            {
                Box::pin(std::future::ready({
                    Err(entity_store::CascadeHalt {
                        consumer_name: "probe/errors".into(),
                        error_code: 500,
                        wire_code: "storage_error".into(),
                        error_message: "the body could not be read".into(),
                        is_error: true,
                    })
                }))
            }
            fn name(&self) -> &str {
                "probe/errors"
            }
            fn handler_pattern(&self) -> &str {
                ""
            }
        }
        let inner: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner.clone(),
            Arc::new(|_| {}),
        ));
        notifying.register_hook(Arc::new(Errors));
        let tree = TreeHandler::new(
            Arc::new(MemoryContentStore::new()),
            notifying,
            test_peer_id(),
        );
        let doc = make_entity("test/doc", "d");
        let doc_data: ciborium::Value = ciborium::from_reader(doc.data.as_slice()).unwrap();
        let params = entity_ecf::Value::Map(vec![(
            entity_ecf::text("entity"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("content_hash"),
                    entity_ecf::Value::Bytes(doc.content_hash.to_bytes()),
                ),
                (entity_ecf::text("data"), doc_data),
                (entity_ecf::text("type"), entity_ecf::text(&doc.entity_type)),
            ]),
        )]);
        let path = qp("docs/a");
        let res = tree
            .handle(&make_handler_context(
                "put",
                Some(params),
                Some(vec![path.clone()]),
            ))
            .await
            .unwrap();
        assert_eq!(
            res.status, STATUS_MULTI_STATUS,
            "the binding landed and a consumer did not finish"
        );
        assert_eq!(
            inner.get(&path),
            Some(doc.content_hash),
            "207 means the binding stays"
        );
        let body: ciborium::Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
        let halted = body
            .as_map()
            .and_then(|m| {
                m.iter()
                    .find(|(k, _)| k.as_text() == Some("consumers_halted"))
            })
            .and_then(|(_, v)| v.as_array().cloned())
            .unwrap_or_default();
        assert_eq!(
            halted.len(),
            1,
            "the errored consumer is named, not dropped: {body:?}"
        );
        let entry = format!("{:?}", halted[0]);
        assert!(
            entry.contains("probe/errors") && entry.contains("storage_error"),
            "named with its code: {entry}"
        );
    }

    /// ⛔ **The arrival passes run ONCE per merge, after its LAST binding**
    /// (`entity_store::PostMergeHook`; IDENTITY §6.3). A probe records each
    /// call's `applied` and whether every path in it was already bound when
    /// it ran: one call, both paths, both bound. A per-binding pass would have
    /// judged `dest/a` before `dest/b` — the cert before its quorum. **And a
    /// dry run binds nothing and fires nothing.**
    #[tokio::test]
    async fn a_merge_runs_its_arrival_passes_once_after_every_binding() {
        #[allow(clippy::type_complexity)]
        struct Probe {
            seen: Arc<std::sync::Mutex<Vec<(Vec<String>, bool)>>>,
            index: Arc<dyn LocationIndex>,
        }
        impl entity_store::PostMergeHook for Probe {
            fn name(&self) -> &str {
                "probe"
            }
            fn after_merge_async<'a>(
                &'a self,
                applied: &'a [(String, Hash)],
            ) -> entity_store::PipelineFuture<'a, ()> {
                self.seen.lock().unwrap().push((
                    applied.iter().map(|(p, _)| p.clone()).collect(),
                    applied.iter().all(|(p, h)| self.index.get(p) == Some(*h)),
                ));
                Box::pin(std::future::ready(()))
            }
        }
        let source = make_tree();
        source
            .put_async(&qp("src/a"), make_entity("test", "a"))
            .await
            .unwrap();
        source
            .put_async(&qp("src/b"), make_entity("test", "b"))
            .await
            .unwrap();
        let ex = source
            .handle(&make_handler_context(
                "extract",
                None,
                Some(vec![qp("src/")]),
            ))
            .await
            .unwrap();
        assert_eq!(ex.status, STATUS_OK);

        let inner: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner.clone(),
            Arc::new(|_| {}),
        ));
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        notifying.register_post_merge_hook(Arc::new(Probe {
            seen: seen.clone(),
            index: inner,
        }));
        let target = TreeHandler::new(
            Arc::new(MemoryContentStore::new()),
            notifying,
            test_peer_id(),
        );
        let dry = entity_wire::cbor_map_set_raw(
            &merge_params_raw(&ex.result, "src/", "dest/"),
            "dry_run",
            &entity_ecf::to_ecf(&entity_ecf::bool_val(true)),
        )
        .unwrap();
        let res = target
            .handle(&make_handler_context_raw_params("merge", dry))
            .await
            .unwrap();
        assert_eq!(res.status, STATUS_OK);
        assert!(seen.lock().unwrap().is_empty(), "a dry run fires nothing");

        let res = target
            .handle(&make_handler_context_raw_params(
                "merge",
                merge_params_raw(&ex.result, "src/", "dest/"),
            ))
            .await
            .unwrap();
        assert_eq!(res.status, STATUS_OK);
        assert_eq!(
            *seen.lock().unwrap(),
            [(vec![qp("dest/a"), qp("dest/b")], true)],
            "one call, after the merge's last binding, naming every path it bound"
        );
    }

    /// ⛔ **The put keeper, ruled *keep*** (arch `ROUTING-2026-11-06-a` §3,
    /// A-R38-3): a `tree:put` runs the dispatcher's keepers BEFORE it binds,
    /// carrying the request's `included`, told it binds exactly the entity it
    /// puts — on all three roads (set, CAS-create, CAS-swap) — and releases
    /// on a refused CAS too. This drives `put`, not the store, because a row
    /// that calls `keep_before_bind` itself cannot see `put` skip it, which
    /// is what it did until this cut ("a put keeps nothing").
    #[tokio::test]
    async fn a_put_runs_the_keepers_before_it_binds_on_every_road() {
        #[allow(clippy::type_complexity)]
        struct Probe {
            seen: Arc<std::sync::Mutex<Vec<(String, bool, bool, bool)>>>,
            released: Arc<std::sync::atomic::AtomicUsize>,
            marker: Hash,
            index: Arc<dyn LocationIndex>,
        }
        impl entity_store::PreBindHook for Probe {
            fn name(&self) -> &str {
                "probe"
            }
            fn before_bind_async<'a>(
                &'a self,
                path: &'a str,
                hash: Hash,
                carried: &'a HashMap<Hash, Entity>,
                binds: &'a HashSet<Hash>,
            ) -> entity_store::PipelineFuture<'a, Option<entity_store::PreBindRelease>>
            {
                let answer: Option<entity_store::PreBindRelease> = {
                    self.seen.lock().unwrap().push((
                        path.to_string(),
                        carried.contains_key(&self.marker),
                        self.index.get(path) != Some(hash),
                        binds.len() == 1 && binds.contains(&hash),
                    ));
                    let released = self.released.clone();
                    Some(Box::new(move || {
                        released.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }))
                };
                Box::pin(std::future::ready(answer))
            }
        }
        let inner: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner.clone(),
            Arc::new(|_| {}),
        ));
        let marker = make_entity("test/carried-signature", "sig");
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let released = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        notifying.register_pre_bind_hook(Arc::new(Probe {
            seen: seen.clone(),
            released: released.clone(),
            marker: marker.content_hash,
            index: inner,
        }));
        let tree = TreeHandler::new(
            Arc::new(MemoryContentStore::new()),
            notifying,
            test_peer_id(),
        );
        let put = |ent: &Entity, expected: Option<Hash>| {
            let mut ctx = make_handler_context(
                "put",
                Some(put_params_with_expected(Some(ent), expected)),
                Some(vec![qp("in/a")]),
            );
            ctx.included.insert(marker.content_hash, marker.clone());
            ctx
        };
        let a = make_entity("test/doc", "a");
        let b = make_entity("test/doc", "b");
        let c = make_entity("test/doc", "c");
        // CAS-create, then CAS-swap, then a plain set.
        assert_eq!(
            tree.handle(&put(&a, Some(Hash::zero())))
                .await
                .unwrap()
                .status,
            STATUS_OK
        );
        assert_eq!(
            tree.handle(&put(&b, Some(a.content_hash)))
                .await
                .unwrap()
                .status,
            STATUS_OK
        );
        assert_eq!(tree.handle(&put(&c, None)).await.unwrap().status, STATUS_OK);
        // A refused CAS still kept first, and still releases.
        let refused = tree.handle(&put(&a, Some(a.content_hash))).await.unwrap();
        assert_eq!(refused.status, STATUS_CONFLICT);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![(qp("in/a"), true, true, true); 4],
            "one keeper call per put, before it binds, carrying the request's `included`, \
             told it binds the put entity and nothing else"
        );
        assert_eq!(
            released.load(std::sync::atomic::Ordering::SeqCst),
            4,
            "every window ends — the refused CAS's included"
        );
    }

    /// ⛔ **A `put` is an arrival too** (IDENTITY §6.3 *"regardless of
    /// source"*; identity repair set §7.3, R-5). A binding `put` runs the
    /// arrival passes once, naming its one path, after it is bound; a removal
    /// binds nothing and fires nothing. Only a merge fired them, so a cert
    /// written by `put` stayed bound unjudged.
    #[tokio::test]
    async fn a_put_that_binds_runs_its_arrival_passes_once() {
        #[allow(clippy::type_complexity)]
        struct Probe {
            seen: Arc<std::sync::Mutex<Vec<(Vec<String>, bool)>>>,
            index: Arc<dyn LocationIndex>,
        }
        impl entity_store::PostMergeHook for Probe {
            fn name(&self) -> &str {
                "probe"
            }
            fn after_merge_async<'a>(
                &'a self,
                applied: &'a [(String, Hash)],
            ) -> entity_store::PipelineFuture<'a, ()> {
                self.seen.lock().unwrap().push((
                    applied.iter().map(|(p, _)| p.clone()).collect(),
                    applied.iter().all(|(p, h)| self.index.get(p) == Some(*h)),
                ));
                Box::pin(std::future::ready(()))
            }
        }
        let inner: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner.clone(),
            Arc::new(|_| {}),
        ));
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        notifying.register_post_merge_hook(Arc::new(Probe {
            seen: seen.clone(),
            index: inner,
        }));
        let tree = TreeHandler::new(
            Arc::new(MemoryContentStore::new()),
            notifying,
            test_peer_id(),
        );
        let ent = make_entity("test/doc", "arrives by put");
        let data: ciborium::Value = ciborium::from_reader(ent.data.as_slice()).unwrap();
        let params = entity_ecf::Value::Map(vec![(
            entity_ecf::text("entity"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("content_hash"),
                    entity_ecf::Value::Bytes(ent.content_hash.to_bytes()),
                ),
                (entity_ecf::text("data"), data),
                (entity_ecf::text("type"), entity_ecf::text(&ent.entity_type)),
            ]),
        )]);
        let res = tree
            .handle(&make_handler_context(
                "put",
                Some(params),
                Some(vec![qp("in/a")]),
            ))
            .await
            .unwrap();
        assert_eq!(res.status, STATUS_OK);
        assert_eq!(
            *seen.lock().unwrap(),
            [(vec![qp("in/a")], true)],
            "one call, after the put bound, naming its path"
        );
        let res = tree
            .handle(&make_handler_context(
                "put",
                Some(entity_ecf::Value::Map(vec![])),
                Some(vec![qp("in/a")]),
            ))
            .await
            .unwrap();
        assert_eq!(res.status, STATUS_OK);
        assert_eq!(seen.lock().unwrap().len(), 1, "a removal fires nothing");
    }

    /// ⛔ **A merge with no prefix binds its relative paths PEER-RELATIVE**
    /// (EXTENSION-TREE §5.2). It wrote the bare relative key, which the
    /// boundary check refused `400 invalid_path`, so no prefix-less merge
    /// succeeded at a peer serving a peer-id namespace (go's DRAFT 13 keeper
    /// row, `fixture: tree:merge answered 400 "invalid_path"`).
    #[tokio::test]
    async fn a_merge_with_no_prefix_binds_its_relative_paths_in_this_peers_namespace() {
        let ent = make_entity("test/synced", "rel");
        let source = make_tree();
        source.put_async(&qp("src/a"), ent.clone()).await.unwrap();
        let ex = source
            .handle(&make_handler_context(
                "extract",
                None,
                Some(vec![qp("src/")]),
            ))
            .await
            .unwrap();
        assert_eq!(ex.status, STATUS_OK);
        let target = make_tree();
        let res = target
            .handle(&make_handler_context_raw_params(
                "merge",
                merge_params_raw(&ex.result, "", ""),
            ))
            .await
            .unwrap();
        assert_eq!(
            res.status, STATUS_OK,
            "a prefix-less merge is not an invalid path"
        );
        assert_eq!(
            target.location_index.get(&qp("a")),
            Some(ent.content_hash),
            "the relative path bound in this peer's namespace"
        );
    }

    /// The other half of routing `source_envelope` through
    /// [`entity_wire::decode_envelope`]: §3.1's key-binds-value check now runs
    /// on it. It never did before, because `source_envelope` is **an envelope
    /// built from received bytes at a site that is not `decode_envelope`** —
    /// the exact gap our charter's *"enforce it at the constructor"* entry
    /// predicts, one params field away from the constructor that enforces it.
    #[tokio::test]
    async fn a_miskeyed_source_envelope_is_refused_not_silently_re_addressed() {
        let source = make_tree();
        let ent = make_entity("test/canon", "a");
        source.put_async(&qp("src/a"), ent.clone()).await.unwrap();
        let ex = source
            .handle(&make_handler_context(
                "extract",
                None,
                Some(vec![qp("src/")]),
            ))
            .await
            .unwrap();

        // Re-key one included entry under a hash it does not hash to, leaving
        // the entity itself untouched and self-consistent — `validate()` alone
        // cannot see this, which is why the KEY check has to be its own.
        let env_val = decode_cbor(&ex.result.data);
        let mut env_map = env_val.as_map().unwrap().clone();
        let wrong = Hash::compute("test/canon", b"\x61z");
        for (k, v) in env_map.iter_mut() {
            if k.as_text() == Some("included") {
                let mut inc = v.as_map().unwrap().clone();
                let bad = entity_ecf::Value::Bytes(wrong.to_bytes().to_vec());
                let last = inc.len() - 1;
                inc[last].0 = bad;
                *v = entity_ecf::Value::Map(inc);
            }
        }
        let forged = Entity::new(
            &ex.result.entity_type,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(env_map)),
        )
        .unwrap();

        let target = make_tree();
        let res = target
            .handle(&make_handler_context_raw_params(
                "merge",
                merge_params_raw(&forged, "src/", "dest/"),
            ))
            .await
            .unwrap();
        assert_eq!(res.status, STATUS_BAD_REQUEST);
        let (code, _) = entity_handler::decode_error_entity(&res.result).unwrap();
        assert_eq!(code.as_deref(), Some("hash_mismatch"));
        assert!(
            !target.location_index.probe(&qp("dest/a")).await.unwrap(),
            "a refused envelope writes nothing"
        );
    }

    /// ⛔ **B-5: a typed decode refuses an entity of another type.** A
    /// continuation step with no `on_error` forwards an upstream ERROR as the
    /// merge's `source_envelope` (CONTINUATION §3.4). Unwrapped by shape it
    /// failed as `… not a decodable envelope` and the upstream code was lost;
    /// it is now refused as what it is, naming that code. And an envelope whose
    /// root is not a snapshot is refused rather than decoded as one. Control:
    /// the extract envelope itself merges.
    #[tokio::test]
    async fn a_merge_refuses_a_source_envelope_of_another_type_and_names_the_upstream_code() {
        let source = make_tree();
        source
            .put_async(&qp("src/a"), make_entity("test/canon", "a"))
            .await
            .unwrap();
        let ex = source
            .handle(&make_handler_context(
                "extract",
                None,
                Some(vec![qp("src/")]),
            ))
            .await
            .unwrap();
        let target = make_tree();
        let merge = |env: &Entity| {
            make_handler_context_raw_params("merge", merge_params_raw(env, "src/", "dest/"))
        };

        let upstream = Entity::new(
            entity_types::TYPE_ERROR,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("code"),
                    entity_ecf::text("capability_denied"),
                ),
                (
                    entity_ecf::text("message"),
                    entity_ecf::text("refused upstream"),
                ),
            ])),
        )
        .unwrap();
        let res = target.handle(&merge(&upstream)).await.unwrap();
        let (code, msg) = entity_handler::decode_error_entity(&res.result).unwrap();
        assert_eq!(
            (res.status, code.as_deref()),
            (STATUS_BAD_REQUEST, Some("invalid_params"))
        );
        assert!(
            msg.as_deref()
                .is_some_and(|m| m.contains("capability_denied")),
            "the upstream refusal is named, not masked: {msg:?}"
        );

        // An envelope rooted at something that is not a snapshot.
        let mut env_map = decode_cbor(&ex.result.data).as_map().unwrap().clone();
        let leaf = make_entity("test/canon", "not-a-snapshot");
        for (k, v) in env_map.iter_mut() {
            if k.as_text() == Some("root") {
                *v = entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("content_hash"),
                        entity_ecf::Value::Bytes(leaf.content_hash.to_bytes().to_vec()),
                    ),
                    (
                        entity_ecf::text("data"),
                        ciborium::from_reader(leaf.data.as_slice()).unwrap(),
                    ),
                    (
                        entity_ecf::text("type"),
                        entity_ecf::text(&leaf.entity_type),
                    ),
                ]);
            }
        }
        let wrong_root = Entity::new(
            &ex.result.entity_type,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(env_map)),
        )
        .unwrap();
        let res = target.handle(&merge(&wrong_root)).await.unwrap();
        let (code, _) = entity_handler::decode_error_entity(&res.result).unwrap();
        assert_eq!(
            (res.status, code.as_deref()),
            (STATUS_BAD_REQUEST, Some("invalid_params"))
        );
        assert!(
            !target.location_index.probe(&qp("dest/a")).await.unwrap(),
            "a refused envelope writes nothing"
        );

        let res = target.handle(&merge(&ex.result)).await.unwrap();
        assert_eq!(
            res.status, STATUS_OK,
            "control: the extract envelope merges"
        );
        assert!(target.location_index.probe(&qp("dest/a")).await.unwrap());
    }

    // -----------------------------------------------------------------------
    // EXTRACT operation tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_handler_extract_full_subtree() {
        let tree = make_tree();
        let e1 = make_entity("test", "alpha");
        let e2 = make_entity("test", "beta");
        tree.put_async(&qp("data/a"), e1).await.unwrap();
        tree.put_async(&qp("data/b"), e2).await.unwrap();

        let ctx = make_handler_context("extract", None, Some(vec![qp("data/")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(result.result.entity_type, entity_types::TYPE_ENVELOPE);

        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();

        // Root should be a snapshot
        let root = cbor_map_get(map, "root").as_map().unwrap();
        let root_type = cbor_map_get(root, "type").as_text().unwrap();
        assert_eq!(root_type, entity_types::TYPE_TREE_SNAPSHOT);

        // Included should have the snapshot + trie nodes + 2 data entities
        // (snapshot + root trie node + 2 leaf trie nodes + 2 data entities = 6,
        // or fewer if trie compresses paths)
        let included = cbor_map_get(map, "included").as_map().unwrap();
        assert!(
            included.len() >= 3,
            "expected at least 3 included entities, got {}",
            included.len()
        );
    }

    #[tokio::test]
    async fn test_handler_extract_with_paths_filter() {
        let tree = make_tree();
        tree.put_async(&qp("data/a"), make_entity("test", "alpha"))
            .await
            .unwrap();
        tree.put_async(&qp("data/b"), make_entity("test", "beta"))
            .await
            .unwrap();
        tree.put_async(&qp("data/c"), make_entity("test", "gamma"))
            .await
            .unwrap();

        let params = entity_ecf::Value::Map(vec![(
            entity_ecf::text("paths"),
            entity_ecf::array(vec![entity_ecf::text("a"), entity_ecf::text("c")]),
        )]);

        let ctx = make_handler_context("extract", Some(params), Some(vec![qp("data/")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let val = decode_cbor(&result.result.data);
        let map = val.as_map().unwrap();

        // Root snapshot should have only 2 bindings (a, c)
        let root = cbor_map_get(map, "root").as_map().unwrap();
        let root_data_val = cbor_map_get(root, "data");
        let mut root_data_bytes = Vec::new();
        ciborium::into_writer(root_data_val, &mut root_data_bytes).unwrap();
        let root_data: ciborium::Value = ciborium::from_reader(root_data_bytes.as_slice()).unwrap();
        let root_map = root_data.as_map().unwrap();
        let trie_root_bytes = cbor_map_get(root_map, "root").as_bytes().unwrap();
        let trie_root_hash = Hash::from_bytes(trie_root_bytes).unwrap();
        let bindings =
            trie::collect_all_bindings_async(tree.content_store.as_ref(), trie_root_hash)
                .await
                .unwrap();
        assert_eq!(bindings.len(), 2);
    }

    /// ⛔ **`CORE-PARAMS-PATH-TOTAL-1` (§5.4 — 0.8.2.21) and EXTENSION-TREE v4.9
    /// §6.1 in one row: a malformed `paths[]` entry is `400 invalid_path` for
    /// the whole request, and an ABSENT well-formed one is silently omitted.**
    ///
    /// The two are different inputs with different remedies and collapsing them
    /// is the defect: a caller asking for ten paths and getting seven cannot
    /// tell garbage from a missing binding. *"Fix your path"* is a different
    /// instruction from *"that binding does not exist"*, and the code is what
    /// selects the remedy.
    ///
    /// **This cannot be a false pass** — that is the vector's own claim and it
    /// is why the absent row below is mandatory. `paths[]` reaches a tree-path
    /// boundary through `params`, a channel `connection.rs`'s resource-target
    /// pre-validator never sees, so a peer that validates only the resource
    /// target answers `200` with a short result (ours did) or crashes the
    /// connection task (one sibling's did). Only a peer validating at the
    /// boundary answers `400`.
    ///
    /// Mutation-verified: deleting the `validate_extract_subpath` pre-pass in
    /// `handle_extract` reddens every malformed row here and leaves the two
    /// well-formed rows green.
    #[tokio::test]
    async fn a_malformed_extract_subpath_is_400_and_an_absent_one_is_omitted() {
        let tree = make_tree();
        tree.put_async(&qp("data/a"), make_entity("test", "alpha"))
            .await
            .unwrap();

        let drive = |paths: Vec<&str>| {
            let params = entity_ecf::Value::Map(vec![(
                entity_ecf::text("paths"),
                entity_ecf::array(paths.iter().map(|p| entity_ecf::text(*p)).collect()),
            )]);
            make_handler_context("extract", Some(params), Some(vec![qp("data/")]))
        };

        // The vector's own probe value, and the other three shapes v4.9 names.
        for bad in ["\u{1}x", "a//b", "./a", "../a", "/a", ""] {
            let result = tree.handle(&drive(vec![bad])).await.unwrap();
            assert_eq!(
                result.status, STATUS_BAD_REQUEST,
                "a malformed paths[] entry {bad:?} is 400, not a short 200"
            );
            let (code, _) = entity_handler::decode_error_entity(&result.result)
                .expect("400 carries a system/protocol/error");
            assert_eq!(
                code.as_deref(),
                Some("invalid_path"),
                "the code is what selects the remedy — read the decoded `code` \
                 key, never a substring of the body"
            );
        }

        // BEFORE reading any: one good entry beside one malformed entry is
        // still 400 for the whole request, and the answer does not depend on
        // array order.
        for pair in [vec!["a", "\u{1}x"], vec!["\u{1}x", "a"]] {
            let result = tree.handle(&drive(pair.clone())).await.unwrap();
            assert_eq!(
                result.status, STATUS_BAD_REQUEST,
                "no partial result, in either array order: {pair:?}"
            );
        }

        // CONTROL 1 — a well-formed entry that BINDS NOTHING is absent, and
        // absent is silently omitted. This is what the filter is FOR, and
        // without this row the rows above are satisfied by a handler that
        // refuses every `paths` filter.
        let result = tree.handle(&drive(vec!["a", "nonexistent"])).await.unwrap();
        assert_eq!(
            result.status, STATUS_OK,
            "a well-formed path that binds nothing is ABSENT, not malformed"
        );

        // CONTROL 2 — the ordinary filtered extract still works.
        let result = tree.handle(&drive(vec!["a"])).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
    }

    /// ⛔ **The other half of `CORE-PARAMS-PATH-TOTAL-1`: `:merge`'s
    /// `target_prefix`, which is the sharper one, because `merge` reads NO
    /// resource target at all.**
    ///
    /// Nothing upstream has ever seen these paths — not `connection.rs`'s
    /// admission, not `check_resource_scope` — so a control character in
    /// `target_prefix` was concatenated with every binding name in the source
    /// snapshot and written into the location index verbatim. The boundary is
    /// where it has to be caught, *"whatever carried it"*.
    ///
    /// Before the §11/§12.1 authorization pre-pass, deliberately: `403` on a
    /// path that cannot exist tells the caller to go get a capability for it.
    #[tokio::test]
    async fn a_malformed_merge_target_prefix_is_400_and_writes_nothing() {
        let source = make_tree();
        source
            .put_async(&qp("src/a"), make_entity("test", "alpha"))
            .await
            .unwrap();
        let snap = source
            .handle(&make_handler_context(
                "snapshot",
                None,
                Some(vec![qp("src/")]),
            ))
            .await
            .unwrap();
        let snapshot_hash = source.content_store.put(snap.result).unwrap();

        let drive = |target_prefix: &str| {
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("source"),
                    entity_ecf::Value::Bytes(snapshot_hash.to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("target_prefix"),
                    entity_ecf::text(target_prefix),
                ),
            ])
        };

        let result = source
            .handle(&make_handler_context(
                "merge",
                Some(drive("\u{1}evil/")),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST);
        let (code, _) = entity_handler::decode_error_entity(&result.result).unwrap();
        assert_eq!(code.as_deref(), Some("invalid_path"));
        assert!(
            source
                .location_index
                .list(&format!("/{}/", test_peer_id()))
                .iter()
                .all(|e| !e.path.contains('\u{1}')),
            "§12.1 is atomic: a refused merge leaves ZERO writes, not some"
        );

        // CONTROL — the same merge at a well-formed target prefix applies.
        let result = source
            .handle(&make_handler_context("merge", Some(drive("dest/")), None))
            .await
            .unwrap();
        assert_eq!(
            result.status, STATUS_OK,
            "without this row the refusal above is a handler that refuses every merge"
        );
    }

    #[tokio::test]
    async fn test_handler_extract_invalid_prefix() {
        let tree = make_tree();
        let ctx = make_handler_context("extract", None, Some(vec![qp("data")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST);
    }

    // -----------------------------------------------------------------------
    // Round-trip: snapshot → diff → merge → extract
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_round_trip() {
        let tree = make_tree();

        // Set up initial data
        tree.put_async(&qp("app/config"), make_entity("test", "config-v1"))
            .await
            .unwrap();
        tree.put_async(&qp("app/data"), make_entity("test", "data-v1"))
            .await
            .unwrap();

        // Snapshot before
        let snap1_ctx = make_handler_context("snapshot", None, Some(vec![qp("app/")]));
        let snap1 = tree.handle(&snap1_ctx).await.unwrap();
        let snap1_hash = tree.content_store.put(snap1.result).unwrap();

        // Modify
        tree.put_async(&qp("app/data"), make_entity("test", "data-v2"))
            .await
            .unwrap();
        tree.put_async(&qp("app/new"), make_entity("test", "new-entry"))
            .await
            .unwrap();

        // Snapshot after
        let snap2_ctx = make_handler_context("snapshot", None, Some(vec![qp("app/")]));
        let snap2 = tree.handle(&snap2_ctx).await.unwrap();
        let snap2_hash = tree.content_store.put(snap2.result).unwrap();

        // Diff should show 1 changed (data), 1 added (new), 1 unchanged (config)
        let diff_params = entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("base"),
                entity_ecf::Value::Bytes(snap1_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("target"),
                entity_ecf::Value::Bytes(snap2_hash.to_bytes().to_vec()),
            ),
        ]);
        let diff_ctx = make_handler_context("diff", Some(diff_params), None);
        let diff = tree.handle(&diff_ctx).await.unwrap();
        assert_eq!(diff.status, STATUS_OK);

        let val = decode_cbor(&diff.result.data);
        let map = val.as_map().unwrap();
        let added = cbor_map_get(map, "added").as_map().unwrap();
        let changed = cbor_map_get(map, "changed").as_map().unwrap();
        let unchanged = cbor_map_get(map, "unchanged").as_integer().unwrap();
        assert_eq!(added.len(), 1);
        assert_eq!(changed.len(), 1);
        assert_eq!(i128::from(unchanged), 1);

        // Extract subtree
        let extract_ctx = make_handler_context("extract", None, Some(vec![qp("app/")]));
        let extract = tree.handle(&extract_ctx).await.unwrap();
        assert_eq!(extract.status, STATUS_OK);
        assert_eq!(extract.result.entity_type, entity_types::TYPE_ENVELOPE);
    }

    /// V7 §1.8 / v7.69 §4.5a — a `put` of an entity authored under a
    /// **foreign** `content_hash_format` MUST store and serve it at the
    /// address its author gave it, not re-derive it under the peer's home
    /// format. SPECIFICATION-FORMAT §8.4.6 calls this *hold-and-fetch*: the
    /// reference travelled here, so it is used verbatim.
    ///
    /// The test peer's home format is SHA-256; the entity is authored under
    /// SHA-384. Before this was fixed the put path rebuilt the entity from
    /// `{type, data}` alone and recomputed the hash, so the entity came back
    /// at a 33-byte SHA-256 address after being published at a 49-byte
    /// SHA-384 one — and every reference held to it elsewhere stopped
    /// resolving. Invisible while a single format ships, because then the
    /// re-derived hash and the authored one are the same bytes.
    #[tokio::test]
    async fn test_handler_put_preserves_a_foreign_format_content_hash() {
        let tree = make_tree();
        let data = entity_ecf::to_ecf(&entity_ecf::text("authored elsewhere"));
        let foreign =
            Entity::new_with_format("test/type", data, entity_hash::HASH_ALGORITHM_SHA384).unwrap();
        assert_eq!(
            foreign.content_hash.algorithm,
            entity_hash::HASH_ALGORITHM_SHA384
        );
        assert_eq!(foreign.content_hash.to_bytes().len(), 49);

        let inner_data_val: ciborium::Value =
            ciborium::from_reader(foreign.data.as_slice()).unwrap();
        let params = entity_ecf::Value::Map(vec![(
            entity_ecf::text("entity"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("content_hash"),
                    entity_ecf::Value::Bytes(foreign.content_hash.to_bytes().to_vec()),
                ),
                (entity_ecf::text("data"), inner_data_val),
                (
                    entity_ecf::text("type"),
                    entity_ecf::text(&foreign.entity_type),
                ),
            ]),
        )]);
        let ctx = make_handler_context("put", Some(params), Some(vec![qp("foreign/fmt")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let got = tree.load(&qp("foreign/fmt")).await.unwrap().expect("bound");
        assert_eq!(
            got.content_hash, foreign.content_hash,
            "the peer re-derived a reference it did not author"
        );
        assert_eq!(
            got.content_hash.algorithm,
            entity_hash::HASH_ALGORITHM_SHA384
        );
        // And what it serves still verifies against the hash it serves it at.
        got.validate().expect("served entity must validate");
    }

    /// The other half, **inverted at 0.8.2.11 — and this test previously
    /// asserted the defect.** It read
    /// `test_handler_put_without_content_hash_authors_under_home_format` and
    /// said *"preserving a supplied hash must not turn the field into a
    /// requirement"*, asserting `STATUS_OK` for a two-key submission. §8.1
    /// declares `core/entity`'s three fields with no `optional` marker and
    /// `ENTITY-CORE-PROTOCOL` §6.3 now states the ladder outright: `put` is a
    /// **receipt** path and MUST NOT author a hash on the submitter's behalf.
    /// The field always was a requirement; the old test was written from the
    /// `content_hash?` spelling `ENTITY-NATIVE-TYPE-SYSTEM` §2.8 carried until
    /// 0.8.2.11 corrected it.
    ///
    /// **Because this rewrites what a test asserts rather than whether it
    /// passes, it witnesses nothing on its own** (`AGENTS.md`: a test edited in
    /// the same commit as the behaviour is not an independent witness). The two
    /// things that do witness it are both outside this file:
    ///   - the **untouched** control one function up,
    ///     `test_handler_put_preserves_foreign_content_hash_format`, which
    ///     drives a three-key SHA-384 submission and must stay green — it fails
    ///     if this change made `put` refuse carried hashes rather than absent
    ///     ones, which is the one-edit-away way to "fix" this wrong;
    ///   - the cross-impl drive, `validate-peer -category tree_operations`,
    ///     row `put_absent_content_hash_400_invalid_request`, which scored us
    ///     **FAIL — 200** at `06404cb` and is the measurement that found this.
    #[tokio::test]
    async fn put_without_content_hash_is_refused_and_never_authored() {
        let tree = make_tree();
        let entity = make_entity("test/type", "authored here");
        let inner: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
        let params = entity_ecf::Value::Map(vec![(
            entity_ecf::text("entity"),
            entity_ecf::Value::Map(vec![
                (entity_ecf::text("data"), inner),
                (entity_ecf::text("type"), entity_ecf::text("test/type")),
            ]),
        )]);
        let ctx = make_handler_context("put", Some(params), Some(vec![qp("local/fmt")]));
        let result = tree.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_BAD_REQUEST,
            "a two-key submission is not a core/entity; put must refuse it"
        );
        let val = decode_cbor(&result.result.data);
        assert_eq!(
            cbor_map_get(val.as_map().unwrap(), "code").as_text(),
            Some("invalid_request"),
            "absence of a required field is the structural row, not hash_mismatch"
        );
        // The half that makes it a *receipt* claim rather than a status claim:
        // nothing was stored and nothing was bound, so no address the
        // submitter did not choose came into existence.
        assert!(
            !tree.location_index.probe(&qp("local/fmt")).await.unwrap(),
            "the peer authored a hash the submitter did not provide"
        );
    }

    /// A `content_hash` that is *present but not a byte string* — `null`, a
    /// text string, a map — is the same structural refusal as absence, and it
    /// is the input the routed worklist did not name. It matters because the
    /// pre-0.8.2.11 decoder read it through `if let Some(bytes) = v.as_bytes()`
    /// and simply **fell through**, leaving the authored-hash slot empty: a
    /// mis-typed field took the authoring arm, indistinguishable from a field
    /// that was never sent.
    ///
    /// **Mutation, stated as measured rather than as expected — the first
    /// version of this comment was wrong and the run is what corrected it.**
    /// Removing the `else` *alone* leaves both rows below **green**: the
    /// `ok_or_else` at the end of `decode_entity_from_cbor` catches the empty
    /// slot and answers the same `invalid_request`, so the two spellings are
    /// behaviourally equivalent on the wire today. The mutation that reddens
    /// these rows is the **combination** — remove the `else` *and* restore the
    /// authoring arm — because it takes both for a mis-typed field to reach a
    /// peer-authored hash. So the `else` is defence in depth, not the load-
    /// bearing check, and the honest reading of these rows is that they pin the
    /// *wire answer* for a shape core-go's routing did not name, while
    /// `put_without_content_hash_is_refused_and_never_authored` is the row that
    /// discriminates the authoring arm on its own (verified: authoring arm
    /// alone reddens that row and
    /// `put_admission_predicate_is_every_clause_of_the_entity_shape`, and
    /// leaves these two green).
    #[tokio::test]
    async fn put_content_hash_present_but_not_a_bstr_is_refused_not_authored() {
        for (label, bad) in [
            ("null", entity_ecf::Value::Null),
            ("text", entity_ecf::text("not a hash")),
        ] {
            let tree = make_tree();
            let entity = make_entity("test/type", "payload");
            let inner: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
            let params = entity_ecf::Value::Map(vec![(
                entity_ecf::text("entity"),
                entity_ecf::Value::Map(vec![
                    (entity_ecf::text("content_hash"), bad),
                    (entity_ecf::text("data"), inner),
                    (entity_ecf::text("type"), entity_ecf::text("test/type")),
                ]),
            )]);
            let ctx = make_handler_context("put", Some(params), Some(vec![qp("bad/ch")]));
            let result = tree.handle(&ctx).await.unwrap();
            assert_eq!(
                result.status, STATUS_BAD_REQUEST,
                "content_hash as {label} is not a system/hash"
            );
            let val = decode_cbor(&result.result.data);
            assert_eq!(
                cbor_map_get(val.as_map().unwrap(), "code").as_text(),
                Some("invalid_request"),
                "content_hash as {label} is the structural row"
            );
            assert!(
                !tree.location_index.probe(&qp("bad/ch")).await.unwrap(),
                "nothing may be stored for {label}"
            );
        }
    }

    /// Preserving the authored hash is not a forgery vector: `validate` runs
    /// on the put path and recomputes under the CLAIMED hash's own algorithm,
    /// so a caller may choose the format its entity is addressed under — the
    /// authoring right §4.5a gives it — but cannot claim a hash its bytes do
    /// not produce.
    #[tokio::test]
    async fn test_handler_put_rejects_a_claimed_hash_that_does_not_verify() {
        let tree = make_tree();
        let data = entity_ecf::to_ecf(&entity_ecf::text("real bytes"));
        let lie = Entity::new_with_format(
            "test/type",
            entity_ecf::to_ecf(&entity_ecf::text("other")),
            entity_hash::HASH_ALGORITHM_SHA384,
        )
        .unwrap();

        let inner_data_val: ciborium::Value = ciborium::from_reader(data.as_slice()).unwrap();
        let params = entity_ecf::Value::Map(vec![(
            entity_ecf::text("entity"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("content_hash"),
                    entity_ecf::Value::Bytes(lie.content_hash.to_bytes().to_vec()),
                ),
                (entity_ecf::text("data"), inner_data_val),
                (entity_ecf::text("type"), entity_ecf::text("test/type")),
            ]),
        )]);
        let ctx = make_handler_context("put", Some(params), Some(vec![qp("forged/fmt")]));
        let result = tree.handle(&ctx).await;
        assert!(
            result.is_err() || result.as_ref().unwrap().status >= 400,
            "a content_hash that does not match the bytes must be refused"
        );
        assert!(
            tree.load(&qp("forged/fmt")).await.unwrap().is_none(),
            "nothing may be bound"
        );
    }

    // -- Step 4: the write path can wait (PLAN-2026-11-18-a) ------------------

    /// The `put` params for `doc`, as the dispatcher hands them over.
    fn put_params_for(doc: &Entity) -> entity_ecf::Value {
        let doc_data: ciborium::Value = ciborium::from_reader(doc.data.as_slice()).unwrap();
        entity_ecf::Value::Map(vec![(
            entity_ecf::text("entity"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("content_hash"),
                    entity_ecf::Value::Bytes(doc.content_hash.to_bytes()),
                ),
                (entity_ecf::text("data"), doc_data),
                (entity_ecf::text("type"), entity_ecf::text(&doc.entity_type)),
            ]),
        )])
    }

    type Ran = Arc<std::sync::Mutex<Vec<&'static str>>>;

    /// A consumer of all three kinds whose forms yield once before they act, as
    /// a consumer awaiting a disk read does.
    struct OnlyAwaited(Ran);

    impl entity_store::SyncTreeHook for OnlyAwaited {
        fn on_tree_change_async<'a>(
            &'a self,
            _event: &'a entity_store::TreeChangeEvent,
            _ctx: &'a mut entity_store::ExecutionContext,
        ) -> entity_store::PipelineFuture<'a, Result<(), entity_store::CascadeHalt>> {
            Box::pin(async move {
                tokio::task::yield_now().await;
                self.0.lock().unwrap().push("consumer");
                Ok(())
            })
        }
        fn name(&self) -> &str {
            "probe/awaited"
        }
        fn handler_pattern(&self) -> &str {
            ""
        }
    }

    impl entity_store::PreBindHook for OnlyAwaited {
        fn name(&self) -> &str {
            "probe/awaited"
        }
        fn before_bind_async<'a>(
            &'a self,
            _path: &'a str,
            _hash: Hash,
            _carried: &'a HashMap<Hash, Entity>,
            _binds: &'a HashSet<Hash>,
        ) -> entity_store::PipelineFuture<'a, Option<entity_store::PreBindRelease>> {
            Box::pin(async move {
                tokio::task::yield_now().await;
                self.0.lock().unwrap().push("keeper");
                None
            })
        }
    }

    impl entity_store::PostMergeHook for OnlyAwaited {
        fn name(&self) -> &str {
            "probe/awaited"
        }
        fn after_merge_async<'a>(
            &'a self,
            _applied: &'a [(String, Hash)],
        ) -> entity_store::PipelineFuture<'a, ()> {
            Box::pin(async move {
                tokio::task::yield_now().await;
                self.0.lock().unwrap().push("arrival");
            })
        }
    }

    fn tree_with(
        inner: Arc<dyn LocationIndex>,
        content: Arc<dyn ContentStore>,
    ) -> (TreeHandler, Arc<entity_store::NotifyingLocationIndex>) {
        let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner,
            Arc::new(|_| {}),
        ));
        (
            TreeHandler::new(content, notifying.clone(), test_peer_id()),
            notifying,
        )
    }

    /// ⛔ **One refusal, one code**: a `put` with `expected_hash` refused
    /// before the write answers the pair the `put` without it answers, `409
    /// cascade_depth_exceeded`. It answered `409 hash_mismatch` — the same
    /// status, so only the PAIR sees it. Driven by a chain already at the
    /// cross-peer bound.
    #[tokio::test]
    async fn a_put_with_expected_hash_refused_before_the_write_answers_the_refusals_pair() {
        let (tree, notifying) = tree_with(
            Arc::new(MemoryLocationIndex::new()),
            Arc::new(MemoryContentStore::new()),
        );
        let e1 = make_entity("test", "v1");
        let h1 = tree.put_async(&qp("cas/deep"), e1).await.unwrap().0;
        // Each write on a chain adds one to its depth: spend the bound.
        for n in 0..entity_store::CASCADE_DEPTH_LIMIT {
            let cr = notifying
                .set_async(
                    &qp(&format!("cas/spent/{n}")),
                    h1,
                    ExecutionContext {
                        chain_id: Some("spent-chain".into()),
                        ..ExecutionContext::default()
                    },
                )
                .await;
            assert!(
                cr.binding_committed,
                "control: write {n} on the chain is under the bound"
            );
        }
        let on_chain = |params| {
            let mut ctx = make_handler_context("put", Some(params), Some(vec![qp("cas/deep")]));
            ctx.bounds = Some(entity_handler::Bounds {
                chain_id: Some("spent-chain".into()),
                ..Default::default()
            });
            ctx
        };
        let pair = |r: &HandlerResult| {
            (
                r.status,
                entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c),
            )
        };
        let e2 = make_entity("test", "v2");
        let unconditional = tree
            .handle(&on_chain(put_params_with_expected(Some(&e2), None)))
            .await
            .unwrap();
        let expected = (
            409,
            Some(entity_store::CODE_CASCADE_DEPTH_EXCEEDED.to_string()),
        );
        assert_eq!(
            pair(&unconditional),
            expected,
            "control: the unconditional put's refusal"
        );
        for (form, entity) in [("put", Some(&e2)), ("remove", None)] {
            let cas = tree
                .handle(&on_chain(put_params_with_expected(entity, Some(h1))))
                .await
                .unwrap();
            assert_eq!(
                pair(&cas),
                expected,
                "{form} with expected_hash: not the refusal's pair"
            );
        }
        assert_eq!(
            tree.load(&qp("cas/deep"))
                .await
                .unwrap()
                .unwrap()
                .content_hash,
            h1,
            "a refused put wrote"
        );
    }

    /// ⛔ **A dispatched `put` runs every Phase-1 kind through its awaited
    /// form**, in order: keeper, consumer, arrival pass. Driven through the
    /// handler, so the row witnesses the call sites; a pipeline row calling
    /// `set_async` itself stays green if `put` binds through the synchronous
    /// write.
    #[tokio::test]
    async fn a_dispatched_put_runs_its_keepers_consumers_and_arrival_passes_awaited() {
        let (tree, notifying) = tree_with(
            Arc::new(MemoryLocationIndex::new()),
            Arc::new(MemoryContentStore::new()),
        );
        let ran: Ran = Arc::default();
        let probe = Arc::new(OnlyAwaited(ran.clone()));
        notifying.register_hook(probe.clone());
        notifying.register_pre_bind_hook(probe.clone());
        notifying.register_post_merge_hook(probe);
        let doc = make_entity("test/doc", "d");
        let carried = make_entity("test/carried", "c");
        let mut ctx =
            make_handler_context("put", Some(put_params_for(&doc)), Some(vec![qp("docs/a")]));
        ctx.included.insert(carried.content_hash, carried);
        let res = tree.handle(&ctx).await.unwrap();
        assert_eq!(res.status, STATUS_OK);
        assert_eq!(*ran.lock().unwrap(), ["keeper", "consumer", "arrival"]);
    }

    /// ⛔ **A merge over a target whose binding cannot be read refuses before it
    /// binds anything** (§6.7.6 item 3). Read as unbound, the target would be
    /// overwritten under `no-overwrite`, the default.
    #[tokio::test]
    async fn a_merge_over_an_unreadable_target_refuses_before_it_binds() {
        // Two targets, the SECOND unreadable: only a refusal made before any
        // write leaves the first unbound.
        let source = make_tree();
        source
            .put_async(&qp("src/a"), make_entity("test/synced", "a"))
            .await
            .unwrap();
        source
            .put_async(&qp("src/b"), make_entity("test/synced", "b"))
            .await
            .unwrap();
        let ex = source
            .handle(&make_handler_context(
                "extract",
                None,
                Some(vec![qp("src/")]),
            ))
            .await
            .unwrap();
        assert_eq!(ex.status, STATUS_OK);

        let inner = Arc::new(entity_store::testing::UnreadableUnder::new(qp("dest/b")));
        let (target, _) = tree_with(inner.clone(), Arc::new(MemoryContentStore::new()));
        let res = target
            .handle(&make_handler_context_raw_params(
                "merge",
                merge_params_raw(&ex.result, "src/", "dest/"),
            ))
            .await
            .unwrap();
        assert_eq!(
            (res.status, error_code(&res)),
            (
                entity_handler::STATUS_INTERNAL_ERROR,
                "storage_error".to_string()
            )
        );
        assert!(
            inner.get(&qp("dest/a")).is_none(),
            "nothing bound, not even the readable target before it"
        );
    }

    /// ⛔ **A `put` with `expected_hash: zero` over an unreadable binding is
    /// `500 storage_error`**, never the `404 not_found` an unbound path answers.
    #[tokio::test]
    async fn a_removal_expecting_absence_over_an_unreadable_binding_is_a_storage_error() {
        let inner = Arc::new(entity_store::testing::UnreadableUnder::new(qp("docs/")));
        let (tree, _) = tree_with(inner, Arc::new(MemoryContentStore::new()));
        let params = entity_ecf::Value::Map(vec![
            (entity_ecf::text("entity"), entity_ecf::Value::Null),
            (
                entity_ecf::text("expected_hash"),
                entity_ecf::Value::Bytes(Hash::zero().to_bytes()),
            ),
        ]);
        let res = tree
            .handle(&make_handler_context(
                "put",
                Some(params),
                Some(vec![qp("docs/a")]),
            ))
            .await
            .unwrap();
        assert_eq!(
            (res.status, error_code(&res)),
            (
                entity_handler::STATUS_INTERNAL_ERROR,
                "storage_error".to_string()
            )
        );
    }

    struct Halts;

    impl entity_store::SyncTreeHook for Halts {
        fn on_tree_change_async<'a>(
            &'a self,
            _event: &'a entity_store::TreeChangeEvent,
            _ctx: &'a mut entity_store::ExecutionContext,
        ) -> entity_store::PipelineFuture<'a, Result<(), entity_store::CascadeHalt>> {
            Box::pin(std::future::ready({
                Err(entity_store::CascadeHalt {
                    consumer_name: "probe/halts".into(),
                    error_code: 500,
                    wire_code: "storage_error".into(),
                    error_message: "the body could not be read".into(),
                    is_error: true,
                })
            }))
        }
        fn name(&self) -> &str {
            "probe/halts"
        }
        fn handler_pattern(&self) -> &str {
            ""
        }
    }

    /// ⛔ **An awaited L0 put says what happened, three ways apart** (store
    /// DRAFT 2 §5.1, §5.3): committed; committed with a halt, naming the
    /// consumer, the binding kept; refused, with the pair a dispatched write
    /// answers. The synchronous put answers `Ok(hash)` for the first two.
    #[tokio::test]
    async fn an_awaited_l0_put_reports_committed_halted_and_refused_apart() {
        let doc = make_entity("test/doc", "d");

        let (tree, _) = tree_with(
            Arc::new(MemoryLocationIndex::new()),
            Arc::new(MemoryContentStore::new()),
        );
        let (hash, outcome) = tree.put_async(&qp("docs/a"), doc.clone()).await.unwrap();
        assert_eq!(hash, doc.content_hash);
        assert!(outcome.is_committed());

        let (tree, notifying) = tree_with(
            Arc::new(MemoryLocationIndex::new()),
            Arc::new(MemoryContentStore::new()),
        );
        notifying.register_hook(Arc::new(Halts));
        let (_, outcome) = tree.put_async(&qp("docs/a"), doc.clone()).await.unwrap();
        match outcome {
            WriteOutcome::Halted(cascade) => {
                let halt = &cascade.consumers_errored[0];
                assert_eq!(
                    (
                        halt.consumer_name.as_str(),
                        halt.error_code,
                        halt.wire_code.as_str()
                    ),
                    ("probe/halts", 500, "storage_error")
                );
            }
            WriteOutcome::Committed => panic!("a halt reported as a full commit"),
        }
        assert_eq!(
            tree.location_index.get(&qp("docs/a")),
            Some(doc.content_hash),
            "a halt never reverses a binding"
        );

        let full = Arc::new(entity_store::testing::ColdBodiesStore::new());
        full.set_full(true);
        let (tree, _) = tree_with(Arc::new(MemoryLocationIndex::new()), full);
        match tree.put_async(&qp("docs/a"), doc.clone()).await {
            Err(TreeError::Refused { status, code, .. }) => {
                assert_eq!((status, code.as_str()), (507, "storage_full"))
            }
            other => panic!("a full store refuses: {other:?}"),
        }
        assert!(tree.location_index.get(&qp("docs/a")).is_none());
    }

    /// ⛔ **A commit the store refuses is a refused write**, not a success
    /// (§6.7.6 item 1): an awaited L0 put on a store that defers its writes and
    /// then cannot keep them answers the commit's `507`, though the put itself
    /// and the bind both returned.
    #[tokio::test]
    async fn an_awaited_l0_put_whose_commit_is_refused_answers_the_refusal() {
        let store = entity_store::testing::RefusesCommit::new();
        let (tree, _) = tree_with(Arc::new(MemoryLocationIndex::new()), store.clone());
        let res = tree
            .put_async(&qp("docs/a"), make_entity("test/doc", "d"))
            .await;
        assert_eq!(store.commits(), 1, "the write's scope committed once");
        match res {
            Err(TreeError::Refused { status, code, .. }) => {
                assert_eq!((status, code.as_str()), (507, "storage_full"))
            }
            other => panic!("a refused commit is a refused write: {other:?}"),
        }
    }
    /// The `(status, code)` a dispatched tree operation answers (`code` empty
    /// on a success).
    async fn answer_of(
        tree: &TreeHandler,
        operation: &str,
        params: Option<entity_ecf::Value>,
        target: String,
    ) -> (u32, String) {
        let res = tree
            .handle(&make_handler_context(operation, params, Some(vec![target])))
            .await
            .unwrap();
        let code = if res.status == STATUS_OK {
            String::new()
        } else {
            error_code(&res)
        };
        (res.status, code)
    }

    /// ⛔ **A listing whose read fails PARTWAY is `500 storage_error`, never a
    /// shorter `200`** (-K DRAFT 2 §11.1, §8's listing row). The index answers
    /// the first page and refuses the second, so a handler that kept the
    /// entries it had read answers `200` with one child. The control is the
    /// same index holding one entry: one page, no second read, `200`.
    #[tokio::test]
    async fn a_listing_whose_read_fails_partway_is_a_storage_error_not_a_shorter_listing() {
        for (entries, want) in [
            (1, (STATUS_OK, String::new())),
            (
                2,
                (
                    entity_handler::STATUS_INTERNAL_ERROR,
                    "storage_error".to_string(),
                ),
            ),
        ] {
            let inner = Arc::new(entity_store::testing::FailsPartway::new());
            let content = Arc::new(MemoryContentStore::new());
            for name in ["a", "b"].iter().take(entries) {
                let h = content.put(make_entity("test/doc", name)).unwrap();
                inner.set(&qp(&format!("docs/{name}")), h);
            }
            let (tree, _) = tree_with(inner, content);
            for (arm, operation) in [
                ("get, a listing", "get"),
                ("snapshot", "snapshot"),
                ("extract, the prefix", "extract"),
            ] {
                assert_eq!(
                    answer_of(&tree, operation, None, qp("docs/")).await,
                    want,
                    "{arm} over {entries} entries"
                );
            }
        }
    }

    /// ⛔ Step 4 (A-17f-3): **every read a dispatched `get`, `snapshot` and
    /// `extract` makes of the index waits and fails, and a failure is `500
    /// storage_error`**, never the absence the synchronous read answered: a
    /// `404` for a bound path, a shorter listing, a trie over the part read,
    /// an extract missing a binding (store DRAFT 2 §5.4, §6.7.6). Each arm has
    /// a control on a readable prefix of the same index, so a handler that
    /// refuses everything does not pass.
    #[tokio::test]
    async fn every_index_read_a_tree_read_makes_waits_and_fails_as_a_storage_error() {
        let refused = (
            entity_handler::STATUS_INTERNAL_ERROR,
            "storage_error".to_string(),
        );
        let ok = (STATUS_OK, String::new());
        let inner = Arc::new(entity_store::testing::UnreadableUnder::new(qp("docs/")));
        let content = Arc::new(MemoryContentStore::new());
        for dir in ["docs", "pub"] {
            let h = content.put(make_entity("test/doc", dir)).unwrap();
            inner.set(&qp(&format!("{dir}/a")), h);
        }
        let (tree, _) = tree_with(inner, content);
        let paths = || {
            Some(entity_ecf::Value::Map(vec![(
                entity_ecf::text("paths"),
                entity_ecf::array(vec![entity_ecf::text("a")]),
            )]))
        };
        for (arm, operation, params, target) in [
            ("get, an entity", "get", None, "a"),
            ("get, a listing", "get", None, ""),
            ("snapshot", "snapshot", None, ""),
            ("extract, the prefix", "extract", None, ""),
            ("extract, named paths", "extract", paths(), ""),
        ] {
            assert_eq!(
                answer_of(
                    &tree,
                    operation,
                    params.clone(),
                    qp(&format!("pub/{target}"))
                )
                .await,
                ok,
                "control: {arm} over a readable prefix"
            );
            assert_eq!(
                answer_of(&tree, operation, params, qp(&format!("docs/{target}"))).await,
                refused,
                "{arm}: an index read that failed was answered as absence"
            );
        }

        // The snapshot's fast path: a tracked root the index cannot read is
        // `500`, never a rebuild that commits to the same set by luck.
        let inner = Arc::new(entity_store::testing::UnreadableUnder::new(qp(
            "system/tree/root",
        )));
        let (tree, _) = tree_with(inner, Arc::new(MemoryContentStore::new()));
        assert_eq!(
            answer_of(&tree, "snapshot", None, qp("pub/")).await,
            refused,
            "snapshot: a tracked root that could not be read was answered as untracked"
        );
    }

    /// ⛔ **core -L (A HASH THE CALLER NAMES IS AUTHORITY TO NOTHING), the TREE
    /// half of its first pass, and G-20d-8.** Texts:
    /// `PROPOSAL-POST-0.8.3.33-L-…` (Amendments 1–5) and A-67 DRAFT 3 with
    /// Amendments 1 and 2 (§1, §3, §12.3, §13.1, §14.1); EXTENSION-TREE §3.8.
    ///
    /// The rig is A-67 §7's: principal C holds tree rights on `/{P}/c/*` only,
    /// and the peer binds X (bytes C never received) at `/{P}/other/x`.
    /// **Every refusal is checked byte-identical against the same request at
    /// a peer that does not hold the hash** (L2) — the same request at a
    /// second peer, so the comparison is between *held, not admitted* and *not
    /// held*, and nothing else differs. Every row drives `handle`.
    mod l_admission {
        use super::*;

        fn c_cap(ops: &[&str]) -> entity_capability::CapabilityToken {
            let peer = test_peer_id();
            entity_capability::CapabilityToken {
                minted_under: None,
                grants: vec![entity_capability::GrantEntry {
                    readable: true,
                    handlers: entity_capability::PathScope::new(vec![format!(
                        "/{peer}/system/tree"
                    )]),
                    resources: entity_capability::PathScope::new(vec![format!("/{peer}/c/*")]),
                    operations: entity_capability::IdScope::new(
                        ops.iter().map(|o| o.to_string()).collect(),
                    ),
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
            }
        }

        /// Arm `ctx` as C's wire request, as `external_ctx` does.
        fn arm(mut ctx: HandlerContext, cap: entity_capability::CapabilityToken) -> HandlerContext {
            let (granter_hash, granter_entity) = test_peer_entity();
            let mut cap = cap;
            cap.granter = entity_capability::Granter::Single(granter_hash);
            ctx.included.insert(granter_hash, granter_entity);
            arm_as_wire_caller(&mut ctx, cap);
            ctx
        }

        fn pair(r: &HandlerResult) -> (u32, Option<String>) {
            (
                r.status,
                entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c),
            )
        }

        /// The answer, as bytes: status and the result entity's address.
        fn answer(r: &HandlerResult) -> (u32, Hash) {
            (r.status, r.result.content_hash)
        }

        fn error_hash(r: &HandlerResult, field: &str) -> Option<Hash> {
            let v = decode_cbor(&r.result.data);
            let m = v.as_map()?;
            m.iter()
                .find(|(k, _)| k.as_text() == Some(field))
                .and_then(|(_, v)| v.as_bytes())
                .map(|b| Hash::from_bytes(b).unwrap())
        }

        fn snapshot_of(root: Hash) -> Entity {
            Entity::new(
                entity_types::TYPE_TREE_SNAPSHOT,
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                    entity_ecf::text("root"),
                    entity_ecf::Value::Bytes(root.to_bytes().to_vec()),
                )])),
            )
            .unwrap()
        }

        /// A trie built client-side, never stored: its snapshot and nodes.
        fn client_trie(bindings: &BTreeMap<String, Hash>) -> (Entity, trie::TrieEdit) {
            let built = trie::build_trie_edit(bindings).unwrap();
            (snapshot_of(built.root), built)
        }

        /// `merge` params carrying `envelope` as `source_envelope`, raw.
        fn merge_env_params(envelope: &Entity, extra: Vec<(&str, entity_ecf::Value)>) -> Vec<u8> {
            let wrapper = entity_wire::cbor_map_set_raw(
                &entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                    entity_ecf::text("type"),
                    entity_ecf::text(&envelope.entity_type),
                )])),
                "data",
                &envelope.data,
            )
            .unwrap();
            entity_wire::cbor_map_set_raw(
                &entity_ecf::to_ecf(&entity_ecf::Value::Map(
                    extra
                        .into_iter()
                        .map(|(k, v)| (entity_ecf::text(k), v))
                        .collect(),
                )),
                "source_envelope",
                &wrapper,
            )
            .unwrap()
        }

        fn envelope_of(snapshot: &Entity, carried: impl IntoIterator<Item = Entity>) -> Entity {
            let mut env = Envelope::new(snapshot.clone());
            env.include(snapshot.clone());
            for e in carried {
                env.include(e);
            }
            Entity::new(
                entity_types::TYPE_ENVELOPE,
                entity_wire::encode_envelope(&env),
            )
            .unwrap()
        }

        fn merge_ctx(params: Vec<u8>, cap: entity_capability::CapabilityToken) -> HandlerContext {
            arm(make_handler_context_raw_params("merge", params), cap)
        }

        /// A tree whose peer binds X at `other/x` — bytes C never received.
        async fn rig() -> (TreeHandler, Entity) {
            let tree = make_tree();
            let x = make_entity("secret", "the private note");
            tree.put_async(&qp("other/x"), x.clone()).await.unwrap();
            (tree, x)
        }

        fn text(s: &str) -> entity_ecf::Value {
            entity_ecf::text(s)
        }

        // --- merge: each leaf -------------------------------------------------

        /// **`tree_merge_unsupplied_leaf`** (A-67 §1's `source_envelope` row;
        /// §7 *"merge, envelope: trie `{x: H(X)}` without X → `403`; nothing
        /// bound. With X included: `200`"*). The pair is `(403,
        /// capability_denied)` and byte-identical at a peer not holding X.
        #[tokio::test]
        async fn a_merged_leaf_is_admitted_only_if_supplied_bound_at_its_target_or_readable() {
            let (tree, x) = rig().await;
            let cap = c_cap(&["get", "put", "merge"]);
            let (snap, built) =
                client_trie(&BTreeMap::from([("stolen".to_string(), x.content_hash)]));
            let params = |with_x: bool| {
                let mut carried = built.nodes.clone();
                if with_x {
                    carried.push(x.clone());
                }
                merge_env_params(
                    &envelope_of(&snap, carried),
                    vec![
                        ("target_prefix", text("c/")),
                        ("strategy", text("source-wins")),
                    ],
                )
            };

            let refused = tree
                .handle(&merge_ctx(params(false), cap.clone()))
                .await
                .unwrap();
            assert_eq!(
                pair(&refused),
                (STATUS_FORBIDDEN, Some("capability_denied".into())),
                "a leaf neither supplied nor readable must not be bound"
            );
            assert!(
                !tree.location_index.probe(&qp("c/stolen")).await.unwrap(),
                "atomic: nothing bound"
            );
            let elsewhere = make_tree();
            let not_held = elsewhere
                .handle(&merge_ctx(params(false), cap.clone()))
                .await
                .unwrap();
            assert_eq!(
                answer(&refused),
                answer(&not_held),
                "L2: held-not-admitted answers byte-identically to not held"
            );

            // Control: supplied, it binds.
            let ok = tree
                .handle(&merge_ctx(params(true), cap.clone()))
                .await
                .unwrap();
            assert_eq!(ok.status, STATUS_OK, "control: a supplied leaf is admitted");
            assert_eq!(
                tree.location_index.get(&qp("c/stolen")),
                Some(x.content_hash)
            );

            // Readable: bound at `source_prefix` + rel, which C may `get`.
            let y = make_entity("mine", "y");
            tree.put_async(&qp("c/src/y"), y.clone()).await.unwrap();
            let (ysnap, ybuilt) = client_trie(&BTreeMap::from([("y".to_string(), y.content_hash)]));
            let readable = merge_env_params(
                &envelope_of(&ysnap, ybuilt.nodes.clone()),
                vec![
                    ("source_prefix", text("c/src/")),
                    ("target_prefix", text("c/dst/")),
                ],
            );
            let r = tree
                .handle(&merge_ctx(readable, cap.clone()))
                .await
                .unwrap();
            assert_eq!(
                r.status, STATUS_OK,
                "a leaf readable at source_prefix is admitted"
            );
            assert_eq!(
                tree.location_index.get(&qp("c/dst/y")),
                Some(y.content_hash)
            );

            // …and `source_prefix` naming a place C may not read admits nothing.
            let (xsnap, xbuilt) = client_trie(&BTreeMap::from([("x".to_string(), x.content_hash)]));
            let unreadable = merge_env_params(
                &envelope_of(&xsnap, xbuilt.nodes.clone()),
                vec![
                    ("source_prefix", text("other/")),
                    ("target_prefix", text("c/dst/")),
                ],
            );
            assert_eq!(
                pair(&tree.handle(&merge_ctx(unreadable, cap)).await.unwrap()),
                (STATUS_FORBIDDEN, Some("capability_denied".into())),
            );
            assert!(!tree.location_index.probe(&qp("c/dst/x")).await.unwrap());
        }

        // --- merge: `source` by hash ------------------------------------------

        /// A-67 §1's `source` row, as Amendment 1 §13.1 narrows it: *"the
        /// snapshot is admitted … `source_prefix`'s current snapshot, or
        /// supplied"*, else `404 snapshot_not_found`, identical for one not
        /// held (§7: *"a held snapshot naming H(X); then one not held"*).
        #[tokio::test]
        async fn a_merge_source_by_hash_is_admitted_only_as_supplied_or_the_current_anchor() {
            let (tree, _x) = rig().await;
            let cap = c_cap(&["get", "put", "merge", "snapshot"]);
            // The owner's snapshot of `other/`: held here, and naming H(X).
            let owner = tree
                .handle(&make_handler_context(
                    "snapshot",
                    None,
                    Some(vec![qp("other/")]),
                ))
                .await
                .unwrap();
            let held = tree.content_store.put(owner.result.clone()).unwrap();
            let by_source = |h: Hash, extra: Vec<(&str, &str)>| {
                let mut m = vec![(
                    entity_ecf::text("source"),
                    entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
                )];
                for (k, v) in extra {
                    m.push((entity_ecf::text(k), entity_ecf::text(v)));
                }
                entity_ecf::Value::Map(m)
            };
            for extra in [
                vec![("target_prefix", "c/")],
                vec![("source_prefix", "other/"), ("target_prefix", "c/")],
            ] {
                let ctx = external_ctx(
                    "merge",
                    Some(by_source(held, extra.clone())),
                    None,
                    cap.clone(),
                );
                let refused = tree.handle(&ctx).await.unwrap();
                assert_eq!(
                    pair(&refused),
                    (STATUS_NOT_FOUND, Some("snapshot_not_found".into())),
                    "a held snapshot the caller did not supply and cannot read ({extra:?})"
                );
                let not_held = make_tree().handle(&ctx).await.unwrap();
                assert_eq!(answer(&refused), answer(&not_held), "L2 ({extra:?})");
            }
            assert!(!tree.location_index.probe(&qp("c/x")).await.unwrap());

            // Control: C's own current snapshot of `c/src/`, anchored there.
            tree.put_async(&qp("c/src/y"), make_entity("mine", "y"))
                .await
                .unwrap();
            let mine = tree
                .handle(&external_ctx(
                    "snapshot",
                    None,
                    Some(vec![qp("c/src/")]),
                    cap.clone(),
                ))
                .await
                .unwrap();
            assert_eq!(mine.status, STATUS_OK);
            let current = mine.result.content_hash;
            let anchored = external_ctx(
                "merge",
                Some(by_source(
                    current,
                    vec![("source_prefix", "c/src/"), ("target_prefix", "c/dst/")],
                )),
                None,
                cap.clone(),
            );
            assert_eq!(tree.handle(&anchored).await.unwrap().status, STATUS_OK);
            assert!(tree.location_index.probe(&qp("c/dst/y")).await.unwrap());
            // No anchor named: supplied only.
            let unanchored = external_ctx(
                "merge",
                Some(by_source(current, vec![("target_prefix", "c/dst2/")])),
                None,
                cap.clone(),
            );
            assert_eq!(
                pair(&tree.handle(&unanchored).await.unwrap()),
                (STATUS_NOT_FOUND, Some("snapshot_not_found".into()))
            );
            // A non-current state of the anchor is not admitted (§13.1).
            tree.put_async(&qp("c/src/z"), make_entity("mine", "z"))
                .await
                .unwrap();
            assert_eq!(
                pair(&tree.handle(&anchored).await.unwrap()),
                (STATUS_NOT_FOUND, Some("snapshot_not_found".into())),
                "an earlier snapshot of the anchor is not its current one"
            );
        }

        // --- merge: interior nodes --------------------------------------------

        /// Core -L Amendment 3 item 5, A-67 §13.1 *"an interior node held for
        /// another principal and not supplied, against one not held: identical
        /// answers"* — `502 incomplete_walk` naming the node and its parent.
        #[tokio::test]
        async fn a_merge_interior_node_not_supplied_answers_as_not_held() {
            let cap = c_cap(&["get", "put", "merge"]);
            let leaves: Vec<Entity> = (0..120)
                .map(|i| make_entity("leaf", &format!("v{i}")))
                .collect();
            let bindings: BTreeMap<String, Hash> = leaves
                .iter()
                .enumerate()
                .map(|(i, e)| (format!("k{i:03}"), e.content_hash))
                .collect();
            let (snap, built) = client_trie(&bindings);
            let root_node = trie::SnapshotNodeData::from_cbor(
                &built
                    .nodes
                    .iter()
                    .find(|n| n.content_hash == built.root)
                    .unwrap()
                    .data,
            )
            .unwrap();
            let withheld = root_node
                .data
                .iter()
                .find_map(|e| match e {
                    trie::Entry::Link(h) => Some(*h),
                    trie::Entry::Bucket(_) => None,
                })
                .expect("120 bindings split");
            let params = |all: bool| {
                let carried: Vec<Entity> = built
                    .nodes
                    .iter()
                    .filter(|n| all || n.content_hash != withheld)
                    .cloned()
                    .chain(leaves.iter().cloned())
                    .collect();
                merge_env_params(
                    &envelope_of(&snap, carried),
                    vec![("target_prefix", text("c/"))],
                )
            };

            let holds = make_tree();
            holds
                .content_store
                .put(
                    built
                        .nodes
                        .iter()
                        .find(|n| n.content_hash == withheld)
                        .unwrap()
                        .clone(),
                )
                .unwrap();
            let held = holds
                .handle(&merge_ctx(params(false), cap.clone()))
                .await
                .unwrap();
            let not_held = make_tree()
                .handle(&merge_ctx(params(false), cap.clone()))
                .await
                .unwrap();
            assert_eq!(pair(&held), (502, Some("incomplete_walk".into())));
            assert_eq!(error_hash(&held, "missing_hash"), Some(withheld));
            assert_eq!(
                error_hash(&held, "declared_by"),
                Some(built.root),
                "R3: the cut point"
            );
            assert_eq!(answer(&held), answer(&not_held), "L2: one answer for both");
            assert!(!holds.location_index.probe(&qp("c/k000")).await.unwrap());
            // Control: every node carried.
            assert_eq!(
                holds
                    .handle(&merge_ctx(params(true), cap.clone()))
                    .await
                    .unwrap()
                    .status,
                STATUS_OK
            );

            // ⭐ Nodes an envelope omits as unchanged are the TARGET's (A-67
            // §13.1; G-20d-5: the placement prefix of §5.2, the trie as the
            // caller reads it there). Re-merging what is already at `c/`,
            // carrying nothing but the snapshot, is admitted — and the same
            // envelope placed where C reads nothing is not.
            let same =
                merge_env_params(&envelope_of(&snap, []), vec![("target_prefix", text("c/"))]);
            let r = holds.handle(&merge_ctx(same, cap.clone())).await.unwrap();
            assert_eq!(
                r.status,
                STATUS_OK,
                "omitted nodes of the target: {:?}",
                pair(&r)
            );
            let elsewhere = merge_env_params(
                &envelope_of(&snap, []),
                vec![("target_prefix", text("c/new/"))],
            );
            assert_eq!(
                pair(&holds.handle(&merge_ctx(elsewhere, cap)).await.unwrap()),
                (502, Some("incomplete_walk".into()))
            );
        }

        // --- merge: a conflict's `existing_hash` --------------------------------

        /// **`tree_merge_conflict_names_existing`** (A-67 §3, the TREE §5.1/§5.4
        /// row): a put-only caller's conflict carries `incoming_hash` and
        /// `resolution` only, under `dry_run` too.
        #[tokio::test]
        async fn a_conflicts_existing_hash_goes_only_to_a_caller_that_may_get_the_target() {
            let tree = make_tree();
            let cur = make_entity("current", "the bound one");
            tree.put_async(&qp("c/slot"), cur.clone()).await.unwrap();
            let incoming = make_entity("incoming", "theirs");
            let (snap, built) = client_trie(&BTreeMap::from([(
                "slot".to_string(),
                incoming.content_hash,
            )]));
            let mut carried = built.nodes.clone();
            carried.push(incoming.clone());
            let params = merge_env_params(
                &envelope_of(&snap, carried),
                vec![
                    ("target_prefix", text("c/")),
                    ("dry_run", entity_ecf::Value::Bool(true)),
                ],
            );
            let conflict = |r: &HandlerResult| -> Vec<String> {
                let v = decode_cbor(&r.result.data);
                let c = cbor_map_get(v.as_map().unwrap(), "conflicts").clone();
                let entry = c.as_map().unwrap()[0].1.clone();
                let mut keys: Vec<String> = entry
                    .as_map()
                    .unwrap()
                    .iter()
                    .map(|(k, _)| k.as_text().unwrap().to_string())
                    .collect();
                keys.sort();
                keys
            };

            let put_only = tree
                .handle(&merge_ctx(params.clone(), c_cap(&["put", "merge"])))
                .await
                .unwrap();
            assert_eq!(put_only.status, STATUS_OK);
            assert_eq!(conflict(&put_only), vec!["incoming_hash", "resolution"]);
            assert!(
                !contains_subslice(&put_only.result.data, &cur.content_hash.to_bytes()),
                "the put-only caller learned the bound hash"
            );
            // Control: a caller that may `get` the target is told.
            let reader = tree
                .handle(&merge_ctx(params, c_cap(&["get", "put", "merge"])))
                .await
                .unwrap();
            assert_eq!(
                conflict(&reader),
                vec!["existing_hash", "incoming_hash", "resolution"]
            );
            assert!(contains_subslice(
                &reader.result.data,
                &cur.content_hash.to_bytes()
            ));
        }

        // --- diff -------------------------------------------------------------

        fn diff_params(base: Hash, target: Hash, prefix: Option<&str>) -> entity_ecf::Value {
            let mut m = vec![
                (
                    entity_ecf::text("base"),
                    entity_ecf::Value::Bytes(base.to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("target"),
                    entity_ecf::Value::Bytes(target.to_bytes().to_vec()),
                ),
            ];
            if let Some(p) = prefix {
                m.push((entity_ecf::text("prefix"), entity_ecf::text(p)));
            }
            entity_ecf::Value::Map(m)
        }

        fn diff_added(r: &HandlerResult) -> BTreeMap<String, Hash> {
            let v = decode_cbor(&r.result.data);
            let added = cbor_map_get(v.as_map().unwrap(), "added").clone();
            added
                .as_map()
                .unwrap()
                .iter()
                .map(|(k, v)| {
                    (
                        k.as_text().unwrap().to_string(),
                        Hash::from_bytes(v.as_bytes().unwrap()).unwrap(),
                    )
                })
                .collect()
        }

        /// **`tree_diff_leaked_root`** (A-67 §12.3 / §13.1, the TREE §4.2 row):
        /// a caller that rebuilds a snapshot from a leaked root and carries
        /// only the two snapshot entities lists nothing — the walk reads what
        /// the request supplied, never the store.
        #[tokio::test]
        async fn a_diff_of_a_rebuilt_snapshot_lists_nothing_the_caller_did_not_supply() {
            let (tree, x) = rig().await;
            let owner = tree
                .handle(&make_handler_context(
                    "snapshot",
                    None,
                    Some(vec![qp("other/")]),
                ))
                .await
                .unwrap();
            let private = owner.result.clone();
            let (empty, empty_built) = client_trie(&BTreeMap::new());
            let mut ctx = external_ctx(
                "diff",
                Some(diff_params(empty.content_hash, private.content_hash, None)),
                None,
                c_cap(&["get", "diff"]),
            );
            // The baseline is carried WHOLE (snapshot and node), so the only
            // thing standing between C and the listing is the private trie's
            // admission — without it, the row passes on the baseline's miss.
            ctx.included.insert(empty.content_hash, empty.clone());
            for n in empty_built.nodes {
                ctx.included.insert(n.content_hash, n);
            }
            ctx.included.insert(private.content_hash, private.clone());
            let r = tree.handle(&ctx).await.unwrap();
            assert!(
                !contains_subslice(&r.result.data, &x.content_hash.to_bytes()),
                "the diff listed the private binding"
            );
            assert_eq!(pair(&r), (502, Some("incomplete_walk".into())));
            assert_eq!(
                answer(&r),
                answer(&make_tree().handle(&ctx).await.unwrap()),
                "L2"
            );
        }

        /// A-67 §13.1 / §12.5: with `prefix`, a snapshot not supplied is
        /// admitted only as that prefix's CURRENT snapshot, for a caller that
        /// may `get` under it; an earlier one, another prefix's, and any
        /// snapshot with no prefix named are `404 snapshot_not_found`,
        /// identical to one not held.
        #[tokio::test]
        async fn a_diff_admits_an_unsupplied_snapshot_only_as_the_prefixs_current_one() {
            let (tree, _x) = rig().await;
            let cap = c_cap(&["get", "diff", "snapshot"]);
            let snap_ctx = || external_ctx("snapshot", None, Some(vec![qp("c/")]), cap.clone());
            tree.put_async(&qp("c/a"), make_entity("mine", "a"))
                .await
                .unwrap();
            let earlier = tree.handle(&snap_ctx()).await.unwrap().result.content_hash;
            tree.put_async(&qp("c/b"), make_entity("mine", "b"))
                .await
                .unwrap();
            let current = tree.handle(&snap_ctx()).await.unwrap().result.content_hash;
            let other = tree
                .handle(&make_handler_context(
                    "snapshot",
                    None,
                    Some(vec![qp("other/")]),
                ))
                .await
                .unwrap()
                .result;
            tree.content_store.put(other.clone()).unwrap();

            let drive = |base: Hash, target: Hash, prefix: Option<&str>| {
                external_ctx(
                    "diff",
                    Some(diff_params(base, target, prefix)),
                    None,
                    cap.clone(),
                )
            };
            let ok = tree
                .handle(&drive(current, current, Some("c/")))
                .await
                .unwrap();
            assert_eq!(
                ok.status, STATUS_OK,
                "control: the current snapshot is admitted"
            );
            for (what, ctx) in [
                ("an earlier snapshot", drive(earlier, current, Some("c/"))),
                (
                    "another prefix's",
                    drive(other.content_hash, current, Some("c/")),
                ),
                ("no prefix named", drive(current, current, None)),
                (
                    "a prefix C may not read",
                    drive(other.content_hash, other.content_hash, Some("other/")),
                ),
            ] {
                let r = tree.handle(&ctx).await.unwrap();
                assert_eq!(
                    pair(&r),
                    (STATUS_NOT_FOUND, Some("snapshot_not_found".into())),
                    "{what}"
                );
                assert_eq!(
                    answer(&r),
                    answer(&make_tree().handle(&ctx).await.unwrap()),
                    "L2: {what}"
                );
            }
        }

        /// **`diff_walk_control` / `diff_walk_withheld_incomplete`** (EXTENSION-
        /// TREE §3.8 R1/R3; TREE-WALK-CONTROL-1, -WITHHELD-1, -PARENT-1): a
        /// fully supplied trie of 120 bindings diffs to 120 added; with one
        /// interior node withheld, `502 incomplete_walk` naming it and the root
        /// that declared it — whether or not this peer holds the node.
        #[tokio::test]
        async fn a_diff_walk_is_whole_or_502_naming_the_node_and_its_parent() {
            let cap = c_cap(&["diff"]);
            let bindings: BTreeMap<String, Hash> = (0..120)
                .map(|i| {
                    (
                        format!("k{i:03}"),
                        make_entity("walk", &format!("w{i}")).content_hash,
                    )
                })
                .collect();
            let (target, built) = client_trie(&bindings);
            let (empty, empty_built) = client_trie(&BTreeMap::new());
            let withheld = trie::SnapshotNodeData::from_cbor(
                &built
                    .nodes
                    .iter()
                    .find(|n| n.content_hash == built.root)
                    .unwrap()
                    .data,
            )
            .unwrap()
            .data
            .iter()
            .find_map(|e| match e {
                trie::Entry::Link(h) => Some(*h),
                trie::Entry::Bucket(_) => None,
            })
            .unwrap();
            let ctx_for = |all: bool| {
                let mut ctx = external_ctx(
                    "diff",
                    Some(diff_params(empty.content_hash, target.content_hash, None)),
                    None,
                    cap.clone(),
                );
                for n in built.nodes.iter().chain(empty_built.nodes.iter()) {
                    if all || n.content_hash != withheld {
                        ctx.included.insert(n.content_hash, n.clone());
                    }
                }
                ctx.included.insert(empty.content_hash, empty.clone());
                ctx.included.insert(target.content_hash, target.clone());
                ctx
            };

            let tree = make_tree();
            let control = tree.handle(&ctx_for(true)).await.unwrap();
            assert_eq!(control.status, STATUS_OK, "control: {:?}", pair(&control));
            assert_eq!(diff_added(&control).len(), 120);

            let r = tree.handle(&ctx_for(false)).await.unwrap();
            assert_eq!(pair(&r), (502, Some("incomplete_walk".into())));
            assert_eq!(error_hash(&r, "missing_hash"), Some(withheld));
            assert_eq!(error_hash(&r, "declared_by"), Some(built.root));
            // Held here for someone else: the same answer, byte for byte.
            tree.content_store
                .put(
                    built
                        .nodes
                        .iter()
                        .find(|n| n.content_hash == withheld)
                        .unwrap()
                        .clone(),
                )
                .unwrap();
            assert_eq!(
                answer(&tree.handle(&ctx_for(false)).await.unwrap()),
                answer(&r)
            );
        }

        // --- extract (G-20d-8) ------------------------------------------------

        /// **G-20d-8** (A-67 Amendment 2 §14.1, the TREE §6.2 row): an extract
        /// that cannot resolve a bound leaf is `502 incomplete_walk` with
        /// `declared_by` the bucket node — never an envelope that omits it.
        /// Driven on the peer's own road and a caller's.
        #[tokio::test]
        async fn an_extract_whose_leaf_is_not_held_is_502_naming_its_bucket_node() {
            let tree = make_tree();
            let a = make_entity("mine", "a");
            let b = make_entity("mine", "b — bound, its body not held");
            tree.put_async(&qp("c/a"), a.clone()).await.unwrap();
            tree.location_index.set(&qp("c/b"), b.content_hash);
            let expected_root = trie::build_trie_edit(&BTreeMap::from([
                ("a".to_string(), a.content_hash),
                ("b".to_string(), b.content_hash),
            ]))
            .unwrap()
            .root;
            for ctx in [
                make_handler_context("extract", None, Some(vec![qp("c/")])),
                external_ctx(
                    "extract",
                    None,
                    Some(vec![qp("c/")]),
                    c_cap(&["get", "extract"]),
                ),
            ] {
                let r = tree.handle(&ctx).await.unwrap();
                assert_eq!(pair(&r), (502, Some("incomplete_walk".into())));
                assert_eq!(error_hash(&r, "missing_hash"), Some(b.content_hash));
                assert_eq!(error_hash(&r, "declared_by"), Some(expected_root), "R3");
            }
            // Control: held, the envelope carries both.
            tree.content_store.put(b.clone()).unwrap();
            let r = tree
                .handle(&make_handler_context("extract", None, Some(vec![qp("c/")])))
                .await
                .unwrap();
            assert_eq!(r.status, STATUS_OK);
            assert!(contains_subslice(&r.result.data, &b.data));
        }
    }
}

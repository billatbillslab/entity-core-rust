//! ⛔ **What this peer HOLDS** (post-`0.8.3.30` C §2 item 3c; companion DRAFT 8
//! items 6 and 20).
//!
//! > *"A target is held while it is bound at a path in the peer's tree, or
//! > retained as an effect a specification declares … Content in the content
//! > store for no declared reason is not held."*
//!
//! Two sources and no third. **Content-store presence is never one**: when
//! content is collected is implementation-defined (§6.3), so a `keep` that read
//! it would answer `200` at a peer that had not collected and `404` at one that
//! had — the split C DRAFT 6 removed.
//!
//! A **retention** is recorded under the effect that declares it — an effect
//! name such as `compute/install:/{p}/system/compute/x` — and **every effect
//! names the event that ends it** (companion item 6): the handler that retains
//! calls [`Retentions::release`] at that event. A hash two effects retain stays
//! held until both end (*"two keepers, one signature"*).
//!
//! A **stored authority** bound at a path (COMPUTE's installation,
//! SUBSCRIPTION's subscription, CONTINUATION's continuation) retains under a
//! generation per `(path, authority)` ([`Retentions::begin_bound`]), because
//! its event is that the authority **is no longer bound** however that happens
//! (companion DRAFT 9 item 6): its own operation, a plain `tree:put` removal,
//! or a replacement — ended at the committed write by [`RetentionEndHook`].
//!
//! ⚠ **In memory.** A retention does not survive a restart. That moves only a
//! *lifetime* — nothing this peer stores is collected because a retention
//! lapsed, and a kept signature already at its pointer is not removed — so the
//! one observable difference is that a `keep` arriving after a restart for a
//! target held only by retention answers `404 target_not_held`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use entity_entity::Entity;
use entity_hash::Hash;

use crate::{
    CascadeHalt, ContentStore, ExecutionContext, LocationIndex, StoreError, SyncTreeHook,
    TreeChangeEvent,
};

/// Names the stored authority an entity binds — `None` for an entity that
/// binds none (see [`Retentions::register_authority`]).
pub type AuthorityReader = Arc<dyn Fn(&Entity) -> Option<String> + Send + Sync>;

/// The declared retentions of one peer, keyed by effect.
#[derive(Default)]
pub struct Retentions {
    inner: RwLock<Inner>,
    /// Per kind (deduplicated by name), the reader that says which authority
    /// an entity of that kind binds.
    readers: RwLock<HashMap<String, AuthorityReader>>,
}

#[derive(Default)]
struct Inner {
    by_effect: HashMap<String, Retained>,
    /// Canonical binding path -> the bound-authority generations retained
    /// under it ([`Retentions::begin_bound`]).
    bound_at: HashMap<String, HashSet<String>>,
    /// Generations begun and not yet settled by their own `bound`, `settle`
    /// or `abandon`. ⛔ **One hold, continuous across the bind** (E-14, arch
    /// `ROUTING-2026-11-07-b` Q3): another write's settle at the path never
    /// ends one of these — the operation's retention holds the target until
    /// its own bind commits or its own exit releases it.
    pending: HashSet<String>,
}

#[derive(Default)]
struct Retained {
    hashes: HashSet<Hash>,
    /// Unix ms after which the effect has ended by itself — a minted
    /// capability retained *"until the capability expires"* (NETWORK §6.6).
    until_ms: Option<u64>,
    /// The binding path of the authority this effect serves, for a
    /// bound-authority generation.
    bound_path: Option<String>,
}

fn now_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The effect of one stored authority bound at `path`: one **generation**
/// per authority, so a replacement at the same path is a different effect.
pub fn bound_effect(path: &str, authority: &str) -> String {
    format!("bound:{path}#{authority}")
}

impl Retentions {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Retain `hash` under `effect`. Adding to an effect that already exists
    /// extends it.
    pub fn retain(&self, effect: &str, hash: Hash) {
        self.inner
            .write()
            .unwrap()
            .by_effect
            .entry(effect.to_string())
            .or_default()
            .hashes
            .insert(hash);
    }

    /// Retain `hash` under an effect **whose end is a time**: it stops
    /// retaining at `until_ms` (Unix ms) with no release call. `None` is
    /// [`Self::retain`]. Expired effects are pruned on the next write.
    pub fn retain_until(&self, effect: &str, hash: Hash, until_ms: Option<u64>) {
        let now = now_ms();
        let mut inner = self.inner.write().unwrap();
        inner
            .by_effect
            .retain(|_, r| r.until_ms.is_none_or(|t| t > now));
        let entry = inner.by_effect.entry(effect.to_string()).or_default();
        entry.hashes.insert(hash);
        entry.until_ms = until_ms;
    }

    /// End `effect`: every hash it retained stops being retained **by it**.
    pub fn release(&self, effect: &str) {
        let mut inner = self.inner.write().unwrap();
        inner.pending.remove(effect);
        if let Some(r) = inner.by_effect.remove(effect) {
            if let Some(path) = r.bound_path {
                if let Some(set) = inner.bound_at.get_mut(&path) {
                    set.remove(effect);
                    if set.is_empty() {
                        inner.bound_at.remove(&path);
                    }
                }
            }
        }
    }

    /// Is `hash` retained by any effect?
    pub fn retains(&self, hash: &Hash) -> bool {
        let now = now_ms();
        self.inner
            .read()
            .unwrap()
            .by_effect
            .values()
            .any(|r| r.until_ms.is_none_or(|t| t > now) && r.hashes.contains(hash))
    }

    /// Is `effect` live?
    pub fn has_effect(&self, effect: &str) -> bool {
        self.inner.read().unwrap().by_effect.contains_key(effect)
    }

    // -- Stored authority bound at a path (companion DRAFT 9/10 item 6) ------

    /// Say which authority an entity of one kind binds. `kind` deduplicates:
    /// registering the same kind twice keeps one reader. The reader is what
    /// lets a write no keeper made — a plain `tree:put` — end a retention:
    /// the commit observer ([`RetentionEndHook`]) asks it of the entity the
    /// path now binds.
    pub fn register_authority(&self, kind: &str, reader: AuthorityReader) {
        self.readers
            .write()
            .unwrap()
            .insert(kind.to_string(), reader);
    }

    /// The authority `entity` binds, by the registered readers.
    pub fn authority_of(&self, entity: &Entity) -> Option<String> {
        self.readers
            .read()
            .unwrap()
            .values()
            .find_map(|r| r(entity))
    }

    /// ⛔ **Begin the retention generation of `authority`, ABOUT TO BE bound
    /// at `path`** — retain, keep, bind, release (companion DRAFT 9 item 6).
    /// Retain and keep under [`BoundRetention::effect`], then bind, then call
    /// [`BoundRetention::bound`]; on any path that does not bind, call
    /// [`BoundRetention::abandon`]. `path` is the canonical `/{peer_id}/…`
    /// form a tree event carries.
    pub fn begin_bound(&self, path: &str, authority: &str) -> BoundRetention<'_> {
        let effect = bound_effect(path, authority);
        let mut inner = self.inner.write().unwrap();
        inner
            .by_effect
            .entry(effect.clone())
            .or_default()
            .bound_path = Some(path.to_string());
        inner
            .bound_at
            .entry(path.to_string())
            .or_default()
            .insert(effect.clone());
        inner.pending.insert(effect.clone());
        BoundRetention {
            retentions: self,
            path: path.to_string(),
            effect,
        }
    }

    /// Does any bound-authority generation retain under `path`?
    pub fn has_bound_at(&self, path: &str) -> bool {
        self.inner.read().unwrap().bound_at.contains_key(path)
    }

    /// End every generation at `path` **except** `keep` — the decision at a
    /// committed write. A removal, or a replacement by an entity that binds
    /// no authority, passes `None` and ends them all. A target the surviving
    /// generation also retains stays held: *held* is any effect, per target.
    pub fn release_bound_except(&self, path: &str, keep: Option<&str>) {
        let ended: Vec<String> = {
            let inner = self.inner.read().unwrap();
            match inner.bound_at.get(path) {
                Some(set) => set
                    .iter()
                    .filter(|e| Some(e.as_str()) != keep && !inner.pending.contains(*e))
                    .cloned()
                    .collect(),
                None => return,
            }
        };
        for effect in ended {
            self.release(&effect);
        }
    }

    /// End every generation at `path` — the authority's own ending operation
    /// (uninstall, unsubscribe, abandon), after it unbinds.
    pub fn release_bound_at(&self, path: &str) {
        self.release_bound_except(path, None);
    }

    /// Move every generation at `from` to `to`, unchanged but for the path —
    /// a stored authority whose binding moves without changing (a policy
    /// entry canonicalized from its Base58 key to its hex key, CAPABILITY
    /// §6.9a.1). Call it BEFORE the writes that move the binding, so neither
    /// commit ends what moved.
    pub fn move_bound(&self, from: &str, to: &str) {
        if from == to {
            return;
        }
        let mut inner = self.inner.write().unwrap();
        let Some(effects) = inner.bound_at.remove(from) else {
            return;
        };
        let prefix = bound_effect(from, "");
        for effect in effects {
            let Some(mut retained) = inner.by_effect.remove(&effect) else {
                continue;
            };
            let authority = effect.strip_prefix(&prefix).unwrap_or(&effect);
            let moved = bound_effect(to, authority);
            retained.bound_path = Some(to.to_string());
            let entry = inner.by_effect.entry(moved.clone()).or_default();
            entry.hashes.extend(retained.hashes);
            entry.until_ms = retained.until_ms;
            entry.bound_path = retained.bound_path;
            inner
                .bound_at
                .entry(to.to_string())
                .or_default()
                .insert(moved);
        }
    }

    /// Settle `path` against what it binds NOW: the generation naming the
    /// bound entity's authority survives, every other ends.
    pub fn settle_bound(&self, path: &str, now_bound: Option<&Entity>) {
        if !self.has_bound_at(path) {
            return;
        }
        let keep = now_bound
            .and_then(|e| self.authority_of(e))
            .map(|a| bound_effect(path, &a));
        self.release_bound_except(path, keep.as_deref());
    }
}

/// One generation of a stored authority's retention, begun BEFORE the binding
/// that stores the authority ([`Retentions::begin_bound`]).
#[must_use = "a generation is settled by `bound` or `abandon`"]
pub struct BoundRetention<'a> {
    retentions: &'a Retentions,
    path: String,
    effect: String,
}

impl BoundRetention<'_> {
    /// The effect to retain and keep under.
    pub fn effect(&self) -> &str {
        &self.effect
    }

    /// The write that binds this authority has COMMITTED: every other
    /// generation at the path ends. **The release follows the write** — a
    /// replaced authority holds what it held until here.
    pub fn bound(self) {
        self.retentions
            .inner
            .write()
            .unwrap()
            .pending
            .remove(&self.effect);
        self.retentions
            .release_bound_except(&self.path, Some(&self.effect));
    }

    /// Settle by what the path binds NOW: [`Self::bound`] when it binds this
    /// generation's authority, else the generation ends. ⛔ **An exit without
    /// the bind releases** (E-14): a write the index refused (an invalid path,
    /// the cascade bound) returns no error to a caller of `set`, so calling
    /// `bound()` after it left the generation holding with nothing bound.
    pub fn settle(self, location_index: &dyn LocationIndex, content_store: &dyn ContentStore) {
        if self.binds_this(location_index, content_store) {
            self.bound();
        } else {
            self.retentions.release(&self.effect);
        }
    }

    // step 5 deletes: `settle` / `abandon` are synchronous `pub` and their
    // callers are other crates' handlers (identity, compute, handler-ops,
    // capability); `settle_loaded` / `abandon_loaded` are the waiting forms.
    #[allow(clippy::disallowed_methods)]
    fn binds_this(
        &self,
        location_index: &dyn LocationIndex,
        content_store: &dyn ContentStore,
    ) -> bool {
        location_index
            .get(&self.path)
            .and_then(|h| content_store.get(&h))
            .and_then(|e| self.retentions.authority_of(&e))
            .is_some_and(|a| bound_effect(&self.path, &a) == self.effect)
    }

    /// [`Self::binds_this`] as reads that may wait and fail: `Err` when the
    /// binding or the bound body could not be read, never *does not bind*.
    async fn binds_this_loaded(
        &self,
        location_index: &dyn LocationIndex,
        content_store: &dyn ContentStore,
    ) -> Result<bool, StoreError> {
        let Some(h) = location_index.lookup(&self.path).await? else {
            return Ok(false);
        };
        let Some(e) = content_store.load(&h).await? else {
            return Ok(false);
        };
        Ok(self
            .retentions
            .authority_of(&e)
            .is_some_and(|a| bound_effect(&self.path, &a) == self.effect))
    }

    /// [`Self::settle`] through reads that may wait and fail. ⛔ **A failed
    /// read ends nothing**: on `Err` this generation stays held and no other
    /// generation at the path is released — a retention left held is storage
    /// kept until the path's own end event, where a release on a failed read
    /// could drop a signature the path still binds. The caller answers the
    /// `Err` (`500 storage_error`).
    pub async fn settle_loaded(
        self,
        location_index: &dyn LocationIndex,
        content_store: &dyn ContentStore,
    ) -> Result<(), StoreError> {
        if self
            .binds_this_loaded(location_index, content_store)
            .await?
        {
            self.bound();
        } else {
            self.retentions.release(&self.effect);
        }
        Ok(())
    }

    /// [`Self::abandon`] through reads that may wait and fail. On `Err` the
    /// generation stays held, as [`Self::settle_loaded`] says why.
    pub async fn abandon_loaded(
        self,
        location_index: &dyn LocationIndex,
        content_store: &dyn ContentStore,
    ) -> Result<(), StoreError> {
        if self
            .binds_this_loaded(location_index, content_store)
            .await?
        {
            self.retentions
                .inner
                .write()
                .unwrap()
                .pending
                .remove(&self.effect);
        } else {
            self.retentions.release(&self.effect);
        }
        Ok(())
    }

    /// The binding did not happen. This generation ends — unless the path
    /// already binds this same authority (a re-install that failed after
    /// extending its own generation leaves it holding what it held).
    pub fn abandon(self, location_index: &dyn LocationIndex, content_store: &dyn ContentStore) {
        if self.binds_this(location_index, content_store) {
            self.retentions
                .inner
                .write()
                .unwrap()
                .pending
                .remove(&self.effect);
        } else {
            self.retentions.release(&self.effect);
        }
    }
}

/// ⛔ **A retention ends when its authority is no longer bound, however that
/// happens** (companion DRAFT 9 item 6): the commit observer that ends a
/// stored authority's generations at a write its keeper did not make — a
/// plain `tree:put` removal, or a replacement by anything. It runs on the
/// COMMITTED change (a [`SyncTreeHook`] fires after the inner write), so a
/// write that never happens releases nothing.
///
/// A rebinding that changes only the authority's STATE (a frozen subgraph, a
/// decremented `remaining_executions`) binds the same authority, so its
/// generation survives (companion DRAFT 10 item 6) — decided by the
/// registered reader, never by the bound entity's hash.
pub struct RetentionEndHook {
    retentions: Arc<Retentions>,
    content_store: Arc<dyn ContentStore>,
    pattern: String,
}

impl RetentionEndHook {
    /// The observer for one peer's retention set.
    pub fn new(
        retentions: Arc<Retentions>,
        content_store: Arc<dyn ContentStore>,
        local_peer_id: &str,
    ) -> Self {
        Self {
            retentions,
            content_store,
            pattern: format!("/{local_peer_id}/system/signature"),
        }
    }
}

impl RetentionEndHook {
    /// The one decision both forms make, over what the path binds NOW (read
    /// by the caller): the generation naming the bound authority survives,
    /// every other ends.
    fn settle(&self, path: &str, now_bound: Option<&Entity>) {
        self.retentions.settle_bound(path, now_bound);
    }

    /// ⛔ **A body that could not be read ends nothing** (§6.7.6): ending a
    /// generation on a failed read could drop a signature the path still
    /// binds. The binding stays; the cascade reports `500 storage_error`.
    fn unreadable(&self, path: &str, error: &StoreError) -> CascadeHalt {
        tracing::error!(path = %path, error = %error, "retention end: the bound body could not be read; nothing released");
        CascadeHalt {
            consumer_name: self.name().to_string(),
            error_code: 500,
            wire_code: "storage_error".to_string(),
            error_message: format!("the entity bound at {path} could not be read: {error}"),
            is_error: true,
        }
    }
}

impl SyncTreeHook for RetentionEndHook {
    // step 5 deletes: the synchronous form, for the synchronous write road.
    // ⚠ Fails OPEN on that road: an unreadable bound body reads as nothing
    // bound and every generation at the path ends. The awaited form halts.
    #[allow(clippy::disallowed_methods)]
    fn on_tree_change(
        &self,
        event: &TreeChangeEvent,
        _ctx: &mut ExecutionContext,
    ) -> Result<(), CascadeHalt> {
        // One hash-map probe per write; nothing else on the hot path.
        if !self.retentions.has_bound_at(&event.path) {
            return Ok(());
        }
        let now = event.new_hash.and_then(|h| self.content_store.get(&h));
        self.settle(&event.path, now.as_ref());
        Ok(())
    }

    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        _ctx: &'a mut ExecutionContext,
    ) -> crate::PipelineFuture<'a, Result<(), CascadeHalt>> {
        Box::pin(async move {
            if !self.retentions.has_bound_at(&event.path) {
                return Ok(());
            }
            let now = match event.new_hash {
                Some(h) => match self.content_store.load(&h).await {
                    Ok(now) => now,
                    Err(e) => return Err(self.unreadable(&event.path, &e)),
                },
                None => None,
            };
            self.settle(&event.path, now.as_ref());
            Ok(())
        })
    }

    fn name(&self) -> &str {
        "signature/retention-end"
    }

    fn handler_pattern(&self) -> &str {
        &self.pattern
    }
}

/// The effect name for a retention declared by `kind` and keyed by the binding
/// path of the authority that declares it.
pub fn effect_at(kind: &str, binding_path: &str) -> String {
    format!("{kind}:{binding_path}")
}

/// Is `hash` bound at some path in this peer's tree?
///
/// A scan: `keep` is the one reader and it is not a hot path. ⚠ The listing
/// prefix is `""` — every key starts with it — so nothing a store keeps under
/// an unusual root is skipped.
// step 5 deletes: a synchronous `pub` helper other crates' sync callers use;
// `is_bound_anywhere_async` is the waiting form.
#[allow(clippy::disallowed_methods)]
pub fn is_bound_anywhere(location_index: &dyn LocationIndex, hash: &Hash) -> bool {
    location_index.list("").iter().any(|e| e.hash == *hash)
}

/// C §2 item 3c's *held*: bound at a path, or retained by a declared effect.
// step 5 deletes: the synchronous form of *held*, over `is_bound_anywhere` (K-63).
#[allow(clippy::disallowed_methods)]
pub fn is_held(location_index: &dyn LocationIndex, retentions: &Retentions, hash: &Hash) -> bool {
    retentions.retains(hash) || is_bound_anywhere(location_index, hash)
}

/// [`is_bound_anywhere`] through the waiting scan: `Err` when the index could
/// not be read to the end — **never *unreferenced*** (§6.7.6 items 2, 3).
pub async fn is_bound_anywhere_async(
    location_index: &dyn LocationIndex,
    hash: &Hash,
) -> crate::IndexResult<bool> {
    let mut after: Option<String> = None;
    loop {
        let page = location_index
            .scan("", after.as_deref(), crate::SCAN_PAGE)
            .await?;
        if page.entries.iter().any(|e| e.hash == *hash) {
            return Ok(true);
        }
        match page.next {
            Some(next) => after = Some(next),
            None => return Ok(false),
        }
    }
}

/// [`is_held`] through the waiting scan: `Err` is *could not say*, never *not
/// held*. A retention answers without reading.
pub async fn is_held_async(
    location_index: &dyn LocationIndex,
    retentions: &Retentions,
    hash: &Hash,
) -> crate::IndexResult<bool> {
    if retentions.retains(hash) {
        return Ok(true);
    }
    is_bound_anywhere_async(location_index, hash).await
}

#[cfg(test)]
mod tests {
    // Rows build fixtures with the synchronous writes until step 5 deletes them
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::MemoryLocationIndex;

    fn h(s: &str) -> Hash {
        Hash::compute("test", s.as_bytes())
    }

    fn authority_by_data(e: &Entity) -> Option<String> {
        (e.entity_type == "test/authority")
            .then(|| String::from_utf8_lossy(&e.data[..1]).into_owned())
    }

    fn authority(tag: &str, state: &str) -> Entity {
        Entity::new("test/authority", format!("{tag}{state}").into_bytes()).unwrap()
    }

    /// The generation decision, per path, at a committed write: a removal
    /// ends all, a replacement ends the replaced one, a state-only rebinding
    /// ends none — and a target the survivor also retains stays held.
    #[test]
    fn a_generation_ends_when_its_authority_is_no_longer_bound() {
        let r = Retentions::new();
        r.register_authority("t", Arc::new(authority_by_data));
        let p = "/12D3KooWExampleExampleExampleExampleExampleExa/x";
        let g1 = r.begin_bound(p, "a");
        r.retain(g1.effect(), h("L"));
        r.retain(g1.effect(), h("P"));
        g1.bound();
        // A state-only rebinding: the same authority, another hash.
        r.settle_bound(p, Some(&authority("a", "frozen")));
        assert!(
            r.retains(&h("L")),
            "a rebinding that keeps its chain releases nothing"
        );
        // A replacement whose chain still holds P, not L.
        let g2 = r.begin_bound(p, "b");
        r.retain(g2.effect(), h("P"));
        assert!(
            r.retains(&h("L")),
            "the release follows the write, never precedes it"
        );
        r.settle_bound(p, Some(&authority("b", "")));
        g2.bound();
        assert!(
            !r.retains(&h("L")),
            "the replaced authority's target is released"
        );
        assert!(
            r.retains(&h("P")),
            "a target the replacing authority retains stays held"
        );
        // A plain removal.
        r.settle_bound(p, None);
        assert!(!r.retains(&h("P")));
        assert!(!r.has_bound_at(p));
    }

    /// A binding that MOVES unchanged (CAPABILITY §6.9a.1's Base58 → hex
    /// canonicalization) takes its generation with it: the write at the new
    /// key, then the removal at the old one, end nothing — and a later removal
    /// at the new key ends it there (C DRAFT 10 item 3c).
    #[test]
    fn a_moved_binding_keeps_its_generation() {
        let r = Retentions::new();
        r.register_authority("t", Arc::new(authority_by_data));
        let from = "/12D3KooWExampleExampleExampleExampleExampleExa/policy/b58";
        let to = "/12D3KooWExampleExampleExampleExampleExampleExa/policy/hex";
        let g = r.begin_bound(from, "a");
        r.retain(g.effect(), h("L"));
        g.bound();
        r.move_bound(from, to);
        r.settle_bound(to, Some(&authority("a", "")));
        r.settle_bound(from, None);
        assert!(r.retains(&h("L")), "the move ended nothing");
        assert!(!r.has_bound_at(from) && r.has_bound_at(to));
        r.settle_bound(to, None);
        assert!(!r.retains(&h("L")), "a removal at the new key ends it");
    }

    /// ⛔ **E-14: one hold, continuous across the bind** (arch
    /// `ROUTING-2026-11-07-b` Q3). A write that lands at the path between
    /// `begin_bound` and our bind settled the path against ITS authority and
    /// released our pending generation, so our install then bound with
    /// nothing held. A pending generation ends only by its own settle.
    #[test]
    fn a_pending_generation_survives_another_writes_settle() {
        let li = MemoryLocationIndex::new();
        let cs = crate::MemoryContentStore::new();
        let r = Retentions::new();
        r.register_authority("t", Arc::new(authority_by_data));
        let p = "/12D3KooWExampleExampleExampleExampleExampleExa/x";
        let g = r.begin_bound(p, "a");
        r.retain(g.effect(), h("L"));

        li.set(p, cs.put(authority("b", "")).unwrap());
        r.settle_bound(p, Some(&authority("b", "")));
        assert!(
            r.retains(&h("L")),
            "no gap: the pending hold survives the other write"
        );

        li.set(p, cs.put(authority("a", "")).unwrap());
        r.settle_bound(p, Some(&authority("a", "")));
        g.settle(&li, &cs);
        assert!(
            r.retains(&h("L")),
            "bound: the authority's reliance holds it"
        );
        r.settle_bound(p, None);
        assert!(!r.retains(&h("L")), "and any removal ends it");
    }

    /// ⛔ **E-14: an exit without the bind releases** — including the exit a
    /// caller of `set` cannot see: the index refused the write (invalid path,
    /// cascade bound) and returned nothing. `settle` reads what the path binds.
    #[test]
    fn a_refused_bind_settles_as_an_exit() {
        let li = MemoryLocationIndex::new();
        let cs = crate::MemoryContentStore::new();
        let r = Retentions::new();
        r.register_authority("t", Arc::new(authority_by_data));
        let p = "/12D3KooWExampleExampleExampleExampleExampleExa/x";
        let g = r.begin_bound(p, "a");
        r.retain(g.effect(), h("M"));
        g.settle(&li, &cs); // nothing was bound at `p`
        assert!(!r.retains(&h("M")), "no leak: nothing bound, nothing held");
        assert!(!r.has_bound_at(p));
    }

    /// Poll a ready future once: the stores these rows build never wait.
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

    /// ⛔ K-41: **a bound authority that is held and unreadable ends nothing.**
    /// Read as absent, `settle` saw *does not bind this* and RELEASED the
    /// generation — dropping what a bound authority still relies on.
    /// `settle_loaded` answers `Err` and the generation stays held.
    #[test]
    fn an_unreadable_binding_settles_nothing_rather_than_releasing() {
        let li = MemoryLocationIndex::new();
        let cs = crate::testing::ColdBodiesStore::new();
        let r = Retentions::new();
        r.register_authority("t", Arc::new(authority_by_data));
        let p = "/12D3KooWExampleExampleExampleExampleExampleExa/x";
        let a = cs.put(authority("a", "")).unwrap();
        li.set(p, a);

        // Control: readable, the generation binds and holds.
        let g = r.begin_bound(p, "a");
        r.retain(g.effect(), h("C"));
        now(g.settle_loaded(&li, &cs)).expect("control: the binding reads");
        assert!(r.retains(&h("C")), "control: bound, it holds");

        cs.make_unreadable(a);
        let g = r.begin_bound(p, "a");
        r.retain(g.effect(), h("L"));
        assert!(
            now(g.settle_loaded(&li, &cs)).is_err(),
            "a binding that could not be read settled as if it were absent"
        );
        assert!(
            r.retains(&h("L")),
            "a failed read released a generation its authority still relies on"
        );
    }

    /// ⛔ Step 4: **the commit observer's awaited form ends nothing on a body
    /// it could not read.** Driven through a real awaited write on a
    /// `NotifyingLocationIndex`, which is the road that reaches the hook. The
    /// synchronous form read the replacement as *nothing bound* and ended every
    /// generation at the path; the awaited form halts `500 storage_error`, the
    /// binding stays, and the replaced authority holds what it held.
    #[test]
    fn the_retention_end_observer_halts_on_an_unreadable_replacement_and_releases_nothing() {
        use crate::WritePipeline;
        let peer = "testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let cs = Arc::new(crate::testing::ColdBodiesStore::new());
        let r = Arc::new(Retentions::new());
        r.register_authority("t", Arc::new(authority_by_data));
        let li = crate::NotifyingLocationIndex::new(
            Arc::new(MemoryLocationIndex::new()),
            Arc::new(|_| {}),
        );
        li.register_hook(Arc::new(RetentionEndHook::new(r.clone(), cs.clone(), peer)));
        let bind = |p: &str, tag: &str, state: &str, held: &str| {
            let hash = cs.put(authority(tag, state)).unwrap();
            let g = r.begin_bound(p, tag);
            r.retain(g.effect(), h(held));
            let res = now(li.set_async(p, hash, ExecutionContext::default()));
            assert!(res.binding_committed);
            g.bound();
        };

        // Control: a readable replacement by another authority ends the
        // replaced generation, and the cascade completes.
        let p1 = format!("/{peer}/one");
        bind(&p1, "a", "1", "L1");
        let c = cs.put(authority("c", "1")).unwrap();
        let res = now(li.set_async(&p1, c, ExecutionContext::default()));
        assert!(
            res.consumers_errored.is_empty(),
            "control: a readable body halts nothing"
        );
        assert!(
            !r.retains(&h("L1")),
            "control: the replaced authority's generation ends"
        );

        // The same replacement, its body unreadable.
        let p2 = format!("/{peer}/two");
        bind(&p2, "a", "2", "L2");
        let d = cs.put(authority("d", "2")).unwrap();
        cs.make_unreadable(d);
        let res = now(li.set_async(&p2, d, ExecutionContext::default()));
        assert!(res.binding_committed, "a halt never reverses a binding");
        let halt = res
            .consumers_errored
            .first()
            .expect("an unreadable bound body was settled as if nothing were bound");
        assert_eq!(
            (halt.error_code, halt.wire_code.as_str()),
            (500, "storage_error")
        );
        assert!(
            r.retains(&h("L2")),
            "a failed read released a generation the path may still rely on"
        );
    }

    #[test]
    fn a_replacement_that_does_not_bind_releases_nothing() {
        let li = MemoryLocationIndex::new();
        let cs = crate::MemoryContentStore::new();
        let r = Retentions::new();
        r.register_authority("t", Arc::new(authority_by_data));
        let p = "/12D3KooWExampleExampleExampleExampleExampleExa/x";
        let a = cs.put(authority("a", "")).unwrap();
        li.set(p, a);
        let g1 = r.begin_bound(p, "a");
        r.retain(g1.effect(), h("L"));
        g1.bound();
        let g2 = r.begin_bound(p, "b");
        r.retain(g2.effect(), h("M"));
        g2.abandon(&li, &cs);
        assert!(
            r.retains(&h("L")),
            "a failed replacing write leaves the bound authority holding what it held"
        );
        assert!(!r.retains(&h("M")), "and its own generation ends");
        // A failed re-install of the SAME authority keeps the generation.
        let g3 = r.begin_bound(p, "a");
        g3.abandon(&li, &cs);
        assert!(r.retains(&h("L")));
    }

    #[test]
    fn two_keepers_one_hash_stays_held_until_both_end() {
        let r = Retentions::new();
        r.retain("compute:/a", h("x"));
        r.retain("subscription:/b", h("x"));
        r.release("compute:/a");
        assert!(r.retains(&h("x")), "the subscription still retains it");
        r.release("subscription:/b");
        assert!(!r.retains(&h("x")));
    }

    #[test]
    fn a_retention_whose_end_is_a_time_ends_by_itself() {
        let r = Retentions::new();
        r.retain_until("mint:a", h("x"), Some(1));
        assert!(!r.retains(&h("x")), "expired in 1970");
        r.retain_until("mint:b", h("y"), Some(u64::MAX));
        assert!(r.retains(&h("y")));
    }

    #[test]
    fn held_is_a_binding_or_a_retention_never_neither() {
        let li = MemoryLocationIndex::new();
        let r = Retentions::new();
        assert!(!now(is_held_async(&li, &r, &h("t"))).unwrap());
        li.set("/12D3KooWExampleExampleExampleExampleExampleExa/p", h("t"));
        assert!(now(is_held_async(&li, &r, &h("t"))).unwrap());
        li.remove("/12D3KooWExampleExampleExampleExampleExampleExa/p");
        assert!(
            !now(is_held_async(&li, &r, &h("t"))).unwrap(),
            "unbound and retained by nothing"
        );
        r.retain("e", h("t"));
        assert!(now(is_held_async(&li, &r, &h("t"))).unwrap());
    }
}

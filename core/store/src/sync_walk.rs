//! A synchronous walk over a store that may wait.
//!
//! The chain walks (`entity_protocol::collect_authority_chain`,
//! `check_creator_authority`, the compute expression walker) resolve each hash
//! through a synchronous callback. A store whose reads may wait cannot answer
//! one from inside it. [`load_for_sync_walk`] runs such a walk over what it has
//! — the carried entities, what it has loaded, and what the store answers
//! without waiting — notes every hash the walk asked for that would have
//! waited, reads those with [`ContentStore::load`], and runs the walk again
//! until it misses nothing.
//!
//! ⭐ **One rule, one statement.** This was three copies — subscription's
//! `walk_with_loads`, continuation's and compute's `load_for_sync_walk` — and a
//! fix to one was a fix to one (PLAN-2026-11-18-a step 4).

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use entity_entity::Entity;
use entity_hash::Hash;

use crate::{ContentStore, LocationEntry, LocationIndex, StoreError};

/// What a synchronous computation run under [`read_ahead`] reads through: the
/// carried entities, then what has been read, then **the store, if it can
/// answer now** ([`ContentStore::load_now`], an index read polled once). Only
/// a read that would wait is noted, so the next pass has it. `Sync`, so it
/// fits a callback that must be `Send + Sync` (`entity_protocol`'s pointer
/// and issuance lookups).
///
/// ⛔ **A read the store can answer now answers inside the pass** (K-66). Each
/// pass runs the whole computation, so a pass per dependency level costs
/// depth × the computation — ~27× on compute over a memory store, where every
/// read answers at once. Only a read that waits (a cold body in a browser
/// store) costs a pass.
pub struct ReadAhead<'c> {
    carried: &'c HashMap<Hash, Entity>,
    store: &'c dyn ContentStore,
    index: &'c dyn LocationIndex,
    bodies: Mutex<HashMap<Hash, Entity>>,
    paths: Mutex<HashMap<String, Option<Hash>>>,
    listings: Mutex<HashMap<String, Vec<LocationEntry>>>,
    missed_bodies: Mutex<Vec<Hash>>,
    missed_paths: Mutex<Vec<String>>,
    missed_listings: Mutex<Vec<String>>,
    tried: Mutex<HashSet<Hash>>,
}

impl ReadAhead<'_> {
    /// A body: carried, else read, else the store's answer now, else `None`
    /// (and noted, if not tried).
    pub fn entity(&self, h: &Hash) -> Option<Entity> {
        if let Some(e) = self.carried.get(h) {
            return Some(e.clone());
        }
        if let Some(e) = lock(&self.bodies).get(h) {
            return Some(e.clone());
        }
        if lock(&self.tried).contains(h) {
            return None;
        }
        // ⚠ A failed read is noted, not answered: the awaited read between
        // passes reads it again and is `read_ahead`'s `Err` — one road for
        // every failure.
        if let Some(Ok(held)) = self.store.load_now(h) {
            lock(&self.tried).insert(*h);
            if let Some(e) = &held {
                lock(&self.bodies).insert(*h, e.clone());
            }
            return held;
        }
        lock(&self.missed_bodies).push(*h);
        None
    }

    /// An index binding: looked up, else the index's answer now, else `None`
    /// (and noted, if not looked up).
    pub fn locate(&self, path: &str) -> Option<Hash> {
        if let Some(bound) = lock(&self.paths).get(path) {
            return *bound;
        }
        if let Some(Ok(bound)) = now(self.index.lookup(path)) {
            lock(&self.paths).insert(path.to_string(), bound);
            return bound;
        }
        lock(&self.missed_paths).push(path.to_string());
        None
    }

    /// Every binding under `prefix`, in path order: listed, else the index's
    /// listing now, else empty (and noted, if not listed). Listed with
    /// [`crate::scan_all`], so ⛔ **a listing that fails is [`read_ahead`]'s
    /// `Err`**, never an empty one.
    pub fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        if let Some(entries) = lock(&self.listings).get(prefix) {
            return entries.clone();
        }
        if let Some(Ok(entries)) = now(Box::pin(crate::scan_all(self.index, prefix))) {
            lock(&self.listings).insert(prefix.to_string(), entries.clone());
            return entries;
        }
        lock(&self.missed_listings).push(prefix.to_string());
        Vec::new()
    }

    /// Whether this pass has asked for a body or a binding it could not read
    /// without waiting — so [`read_ahead`] will run it again, and what it
    /// computed from here on may not be what the last pass computes. ⛔ **A
    /// computation with a side effect makes none in such a pass** (compute's
    /// dispatch): a pass that has read everything it asked for so far is the
    /// last pass's prefix.
    pub fn incomplete(&self) -> bool {
        !lock(&self.missed_bodies).is_empty()
            || !lock(&self.missed_paths).is_empty()
            || !lock(&self.missed_listings).is_empty()
    }

    /// [`Self::entity`] as the resolver shape the chain walks take.
    pub fn resolver(&self) -> impl Fn(&Hash) -> Option<Entity> + Send + Sync + '_ {
        move |h| self.entity(h)
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// `read`, polled once: its answer if it did not wait. One that would is
/// dropped; the awaited read between passes reads it.
fn now<F: std::future::Future + Unpin>(mut read: F) -> Option<F::Output> {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match std::pin::Pin::new(&mut read).poll(&mut cx) {
        std::task::Poll::Ready(answer) => Some(answer),
        std::task::Poll::Pending => None,
    }
}

/// Run `compute` — synchronous, and **free of side effects**, since it runs
/// once per pass — over a [`ReadAhead`] of `carried`, `store` and `index`.
///
/// A read the store answers at once answers inside the pass. Each pass notes
/// every body, binding and listing it asked for that would have waited; they
/// are read with [`ContentStore::load`], [`LocationIndex::lookup`] and
/// [`crate::scan_all`], and the computation runs again, until a pass misses
/// nothing. **On a store that never waits that is one pass.** Each hash, path
/// and prefix is read at most once. The answer is the one `compute` gives
/// over `carried`-then-the-store on a healthy store.
///
/// ⛔ **A read that fails is `Err`**, never a body or a binding the computation
/// could not reach (K-41, §6.7.6): a computation's own *unreachable* verdicts
/// are refusals of a different cause. Not held / not bound is `None` to it.
pub async fn read_ahead<R>(
    store: &dyn ContentStore,
    index: &dyn LocationIndex,
    carried: &HashMap<Hash, Entity>,
    compute: impl Fn(&ReadAhead<'_>) -> R,
) -> Result<R, StoreError> {
    let ra = ReadAhead {
        carried,
        store,
        index,
        bodies: Mutex::new(HashMap::new()),
        paths: Mutex::new(HashMap::new()),
        listings: Mutex::new(HashMap::new()),
        missed_bodies: Mutex::new(Vec::new()),
        missed_paths: Mutex::new(Vec::new()),
        missed_listings: Mutex::new(Vec::new()),
        tried: Mutex::new(HashSet::new()),
    };
    loop {
        let result = compute(&ra);
        let bodies = std::mem::take(&mut *lock(&ra.missed_bodies));
        let paths = std::mem::take(&mut *lock(&ra.missed_paths));
        let listings = std::mem::take(&mut *lock(&ra.missed_listings));
        if bodies.is_empty() && paths.is_empty() && listings.is_empty() {
            return Ok(result);
        }
        for h in bodies {
            if !lock(&ra.tried).insert(h) {
                continue;
            }
            if let Some(e) = store.load(&h).await? {
                lock(&ra.bodies).insert(h, e);
            }
        }
        for p in paths {
            if lock(&ra.paths).contains_key(&p) {
                continue;
            }
            let bound = index.lookup(&p).await?;
            lock(&ra.paths).insert(p, bound);
        }
        for prefix in listings {
            if lock(&ra.listings).contains_key(&prefix) {
                continue;
            }
            let entries = crate::scan_all(index, &prefix).await?;
            lock(&ra.listings).insert(prefix, entries);
        }
    }
}

/// [`read_ahead`] for a walk whose only reads are bodies, through a resolver
/// (`entity_protocol::collect_authority_chain`, `check_creator_authority`, the
/// compute expression walker). The same rule; no index read is made.
pub async fn load_for_sync_walk<R>(
    store: &dyn ContentStore,
    carried: &HashMap<Hash, Entity>,
    walk: impl Fn(&dyn Fn(&Hash) -> Option<Entity>) -> R,
) -> Result<R, StoreError> {
    read_ahead(store, &crate::MemoryLocationIndex::new(), carried, |ra| {
        walk(&|h: &Hash| ra.entity(h))
    })
    .await
}

#[cfg(all(test, not(target_arch = "wasm32")))]
// Fixtures bind through `LocationIndex::set`, which step 5 keeps.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::testing::ColdBodiesStore;

    fn link(n: u8, next: Option<Hash>) -> Entity {
        let data = match next {
            Some(h) => h.to_bytes().to_vec(),
            None => vec![n],
        };
        Entity::new("test/link", data).unwrap()
    }

    /// Walks `a → b → c` by following each body's 33 bytes as the next hash,
    /// returning every hash reached.
    type Resolve<'a> = &'a dyn Fn(&Hash) -> Option<Entity>;

    fn follow(start: Hash) -> impl Fn(Resolve<'_>) -> Vec<Hash> {
        move |resolve| {
            let mut seen = vec![];
            let mut at = start;
            while let Some(e) = resolve(&at) {
                seen.push(at);
                match Hash::from_bytes(&e.data) {
                    Ok(next) => at = next,
                    Err(_) => break,
                }
            }
            seen
        }
    }

    fn chain(store: &ColdBodiesStore) -> (Entity, Entity, Entity) {
        let c = link(3, None);
        let b = link(2, Some(c.content_hash));
        let a = link(1, Some(b.content_hash));
        for e in [&a, &b, &c] {
            store.put(e.clone()).unwrap();
        }
        (a, b, c)
    }

    #[test]
    fn a_walk_reaches_through_the_store_one_load_at_a_time() {
        let store = ColdBodiesStore::new();
        let (a, b, c) = chain(&store);
        let carried = HashMap::from([(a.content_hash, a.clone())]);
        let out = futures::executor::block_on(load_for_sync_walk(
            &store,
            &carried,
            follow(a.content_hash),
        ))
        .unwrap();
        assert_eq!(out, vec![a.content_hash, b.content_hash, c.content_hash]);
    }

    /// ⛔ A link the store holds and cannot read is `Err`, never the walk
    /// cut short at it.
    #[test]
    fn an_unreadable_link_is_an_error_not_a_shorter_walk() {
        let store = ColdBodiesStore::new();
        let (a, b, _) = chain(&store);
        store.make_unreadable(b.content_hash);
        let out = futures::executor::block_on(load_for_sync_walk(
            &store,
            &HashMap::new(),
            follow(a.content_hash),
        ));
        assert!(out.is_err(), "an unreadable link read as the end: {out:?}");
    }

    /// Not held is `None` to the walk: the walk ends there, `Ok`.
    #[test]
    fn a_link_not_held_ends_the_walk() {
        let store = ColdBodiesStore::new();
        let c = link(3, None);
        let b = link(2, Some(c.content_hash));
        store.put(b.clone()).unwrap(); // c is never stored
        let out = futures::executor::block_on(load_for_sync_walk(
            &store,
            &HashMap::new(),
            follow(b.content_hash),
        ))
        .unwrap();
        assert_eq!(out, vec![b.content_hash]);
    }

    /// ⛔ The index half: a binding the computation asked for is looked up
    /// through the waiting read, and a lookup that fails is `Err`, never
    /// *unbound*.
    #[test]
    fn read_ahead_looks_up_what_it_was_asked_and_an_unreadable_index_is_an_error() {
        let store = ColdBodiesStore::new();
        let (a, b, _) = chain(&store);
        let index = crate::MemoryLocationIndex::new();
        index.set("/p/head", a.content_hash);
        // Follow the head binding, then the chain.
        let compute = |ra: &ReadAhead<'_>| {
            let mut seen = vec![];
            let mut at = ra.locate("/p/head");
            while let Some(h) = at {
                let Some(e) = ra.entity(&h) else { break };
                seen.push(h);
                at = Hash::from_bytes(&e.data).ok();
            }
            seen
        };
        let out = futures::executor::block_on(read_ahead(&store, &index, &HashMap::new(), compute))
            .unwrap();
        assert_eq!(out.len(), 3);
        assert_eq!(out[1], b.content_hash);

        let failing = crate::testing::UnreadableUnder::new("/p/");
        failing.set("/p/head", a.content_hash);
        let out =
            futures::executor::block_on(read_ahead(&store, &failing, &HashMap::new(), compute));
        assert!(
            out.is_err(),
            "an unreadable binding read as unbound: {out:?}"
        );
    }

    /// ⛔ The listing half (step 5 (d2)): a prefix the computation listed is
    /// read through `scan_all`, and a listing that fails is `Err`, never an
    /// empty listing.
    #[test]
    fn read_ahead_lists_what_it_was_asked_and_an_unreadable_listing_is_an_error() {
        let store = ColdBodiesStore::new();
        let (a, b, _) = chain(&store);
        let compute = |ra: &ReadAhead<'_>| {
            ra.list("/p/")
                .into_iter()
                .filter_map(|e| ra.entity(&e.hash).map(|_| e.path))
                .collect::<Vec<_>>()
        };
        let index = crate::MemoryLocationIndex::new();
        index.set("/p/a", a.content_hash);
        index.set("/p/b", b.content_hash);
        index.set("/q/x", a.content_hash);
        let out = futures::executor::block_on(read_ahead(&store, &index, &HashMap::new(), compute))
            .unwrap();
        assert_eq!(out, vec!["/p/a".to_string(), "/p/b".to_string()]);

        let failing = crate::testing::UnreadableUnder::new("/p/");
        failing.set("/p/a", a.content_hash);
        let out =
            futures::executor::block_on(read_ahead(&store, &failing, &HashMap::new(), compute));
        assert!(out.is_err(), "an unreadable listing read as empty: {out:?}");
    }

    /// `incomplete` is true from a pass's first miss, and a pass that asks
    /// for nothing new — the last — is never incomplete.
    #[test]
    fn a_pass_is_incomplete_from_its_first_miss_and_the_last_pass_never_is() {
        let store = ColdBodiesStore::new();
        let (a, b, _) = chain(&store);
        store.make_cold(a.content_hash);
        store.set_loads_wait_once(true);
        let index = crate::MemoryLocationIndex::new();
        let passes = Mutex::new(Vec::new());
        futures::executor::block_on(read_ahead(&store, &index, &HashMap::new(), |ra| {
            let before = ra.incomplete();
            let got = ra.entity(&a.content_hash).is_some() && ra.entity(&b.content_hash).is_some();
            lock(&passes).push((before, ra.incomplete(), got));
        }))
        .unwrap();
        let passes = passes.into_inner().unwrap();
        assert_eq!(passes.first(), Some(&(false, true, false)), "{passes:?}");
        assert_eq!(passes.last(), Some(&(false, false, true)), "{passes:?}");
    }

    /// A chain of `n` links, each body naming the next, every body put.
    fn long_chain(store: &dyn ContentStore, n: u8) -> Vec<Hash> {
        let mut next = None;
        let mut hashes = vec![];
        for i in (0..n).rev() {
            let e = link(i, next);
            next = Some(e.content_hash);
            hashes.push(store.put(e).unwrap());
        }
        hashes.reverse();
        hashes
    }

    /// Runs `follow` from `start` under `read_ahead`, counting its passes.
    fn passes_to_follow(
        store: &dyn ContentStore,
        index: &dyn LocationIndex,
        start: Hash,
    ) -> (Vec<Hash>, usize) {
        let passes = Mutex::new(0usize);
        let out = futures::executor::block_on(read_ahead(store, index, &HashMap::new(), |ra| {
            *lock(&passes) += 1;
            follow(start)(&|h: &Hash| ra.entity(h))
        }))
        .unwrap();
        (out, passes.into_inner().unwrap())
    }

    /// ⛔ K-66: **on a store that never waits, a dependent chain is ONE pass**,
    /// not one per link. Each pass runs the whole computation, so a pass per
    /// level made compute ~27× slower over a memory store. A count, not a
    /// time: `n` links, one pass, through the body reads and the binding.
    #[test]
    fn a_dependent_chain_over_a_store_that_never_waits_is_one_pass() {
        let store = crate::MemoryContentStore::new();
        let chain = long_chain(&store, 40);
        let index = crate::MemoryLocationIndex::new();
        let (out, passes) = passes_to_follow(&store, &index, chain[0]);
        assert_eq!(out, chain, "control: the walk reached every link");
        assert_eq!(passes, 1, "a read the store answered at once cost a pass");

        // The index half: a binding and a listing the index answers at once.
        index.set("/p/head", chain[0]);
        let passes = Mutex::new(0usize);
        let out = futures::executor::block_on(read_ahead(&store, &index, &HashMap::new(), |ra| {
            *lock(&passes) += 1;
            let listed = ra.list("/p/").len();
            let head = ra.locate("/p/head").expect("bound");
            (listed, follow(head)(&|h: &Hash| ra.entity(h)).len())
        }))
        .unwrap();
        assert_eq!(out, (1, 40));
        assert_eq!(passes.into_inner().unwrap(), 1, "an index read cost a pass");
    }

    /// ⛔ **Only a read that waits costs a pass, and it is read once**: a
    /// chain whose every third body is cold and waits takes one pass per cold
    /// link plus the last, and each cold body is loaded once — the in-pass
    /// read starts no read of its own (`ContentStore::load_now`).
    #[test]
    fn only_a_read_that_waits_costs_a_pass_and_it_is_read_once() {
        let store = ColdBodiesStore::new();
        let chain = long_chain(&store, 30);
        let cold: Vec<Hash> = chain.iter().copied().step_by(3).collect();
        for h in &cold {
            store.make_cold(*h);
        }
        store.set_loads_wait_once(true);
        let (out, passes) = passes_to_follow(&store, &crate::MemoryLocationIndex::new(), chain[0]);
        assert_eq!(out, chain);
        assert_eq!(
            passes,
            cold.len() + 1,
            "passes are the waiting reads, plus the last"
        );
        assert_eq!(
            store.loads(),
            cold.len(),
            "a waiting body was read more than once"
        );
        assert_eq!(store.waited(), cold.len());
    }

    /// ⛔ A body the store answers at once and **cannot read** is still `Err`,
    /// through the awaited read: the in-pass read never answers a failure as
    /// absence.
    #[test]
    fn a_body_that_fails_at_once_is_an_error_not_an_absence() {
        let store = ColdBodiesStore::new();
        let chain = long_chain(&store, 5);
        store.make_unreadable(chain[3]);
        let out = futures::executor::block_on(load_for_sync_walk(
            &store,
            &HashMap::new(),
            follow(chain[0]),
        ));
        assert!(out.is_err(), "an unreadable link read as the end: {out:?}");
    }

    /// The reader is `Sync`: it can stand behind a `Send + Sync` callback.
    #[test]
    fn the_reader_fits_a_send_sync_callback() {
        fn needs(_: &(dyn Fn(&Hash) -> Option<Entity> + Send + Sync)) {}
        let store = ColdBodiesStore::new();
        let (a, _, _) = chain(&store);
        let index = crate::MemoryLocationIndex::new();
        let got = futures::executor::block_on(read_ahead(&store, &index, &HashMap::new(), |ra| {
            let f = ra.resolver();
            needs(&f);
            f(&a.content_hash).is_some()
        }))
        .unwrap();
        assert!(got);
    }
}

//! A synchronous walk over a store that may wait.
//!
//! The chain walks (`entity_protocol::collect_authority_chain`,
//! `check_creator_authority`, the compute expression walker) resolve each hash
//! through a synchronous callback. A store whose reads may wait cannot answer
//! one from inside it. [`load_for_sync_walk`] runs such a walk over what it has
//! — the carried entities, then what it has loaded — notes every hash the walk
//! asked for and did not get, reads those with [`ContentStore::load`], and runs
//! the walk again until it asks for nothing it has not already tried.
//!
//! ⭐ **One rule, one statement.** This was three copies — subscription's
//! `walk_with_loads`, continuation's and compute's `load_for_sync_walk` — and a
//! fix to one was a fix to one (PLAN-2026-11-18-a step 4).

use std::collections::{HashMap, HashSet};

use entity_entity::Entity;
use entity_hash::Hash;

use crate::{ContentStore, StoreError};

/// Run `walk` — a walk whose resolver is synchronous — over `carried` and what
/// `store` holds, with the store read through `load`.
///
/// The walk is run, every hash it asked for and did not get is loaded, and it
/// is run again until it asks for nothing new: the answer the walk gives over
/// `carried`-then-`get` on a healthy store, **each hash read at most once**.
/// `carried` is consulted before the store, as the walks consult `included`.
///
/// ⛔ **A read that fails is `Err`**, never a link, a sub-expression or an
/// entity the walk could not reach (K-41): the walks' own *unreachable*
/// verdicts are refusals of a different cause. Not held is `None` to the walk,
/// as before.
pub async fn load_for_sync_walk<R>(
    store: &dyn ContentStore,
    carried: &HashMap<Hash, Entity>,
    walk: impl Fn(&dyn Fn(&Hash) -> Option<Entity>) -> R,
) -> Result<R, StoreError> {
    let mut loaded: HashMap<Hash, Entity> = HashMap::new();
    let mut tried: HashSet<Hash> = HashSet::new();
    loop {
        let missed = std::sync::Mutex::new(Vec::<Hash>::new());
        let result = {
            let resolve = |h: &Hash| -> Option<Entity> {
                if let Some(e) = carried.get(h).or_else(|| loaded.get(h)) {
                    return Some(e.clone());
                }
                if !tried.contains(h) {
                    missed.lock().unwrap_or_else(|e| e.into_inner()).push(*h);
                }
                None
            };
            walk(&resolve)
        };
        let missed = missed.into_inner().unwrap_or_else(|e| e.into_inner());
        if missed.is_empty() {
            return Ok(result);
        }
        for h in missed {
            if !tried.insert(h) {
                continue;
            }
            if let Some(e) = store.load(&h).await? {
                loaded.insert(h, e);
            }
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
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
}

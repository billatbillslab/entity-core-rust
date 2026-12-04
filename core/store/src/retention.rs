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
//! ⚠ **In memory.** A retention does not survive a restart. That moves only a
//! *lifetime* — nothing this peer stores is collected because a retention
//! lapsed, and a kept signature already at its pointer is not removed — so the
//! one observable difference is that a `keep` arriving after a restart for a
//! target held only by retention answers `404 target_not_held`.

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

use entity_hash::Hash;

use crate::LocationIndex;

/// The declared retentions of one peer, keyed by effect.
#[derive(Default)]
pub struct Retentions {
    by_effect: RwLock<HashMap<String, Retained>>,
}

#[derive(Default)]
struct Retained {
    hashes: HashSet<Hash>,
    /// Unix ms after which the effect has ended by itself — a minted
    /// capability retained *"until the capability expires"* (NETWORK §6.6).
    until_ms: Option<u64>,
}

fn now_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl Retentions {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Retain `hash` under `effect`. Adding to an effect that already exists
    /// extends it: a re-install never releases first, so a failed write cannot
    /// leave a bound authority holding nothing.
    pub fn retain(&self, effect: &str, hash: Hash) {
        self.by_effect
            .write()
            .unwrap()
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
        let mut map = self.by_effect.write().unwrap();
        map.retain(|_, r| r.until_ms.is_none_or(|t| t > now));
        let entry = map.entry(effect.to_string()).or_default();
        entry.hashes.insert(hash);
        entry.until_ms = until_ms;
    }

    /// End `effect`: every hash it retained stops being retained **by it**.
    pub fn release(&self, effect: &str) {
        self.by_effect.write().unwrap().remove(effect);
    }

    /// Is `hash` retained by any effect?
    pub fn retains(&self, hash: &Hash) -> bool {
        let now = now_ms();
        self.by_effect
            .read()
            .unwrap()
            .values()
            .any(|r| r.until_ms.is_none_or(|t| t > now) && r.hashes.contains(hash))
    }

    /// Is `effect` live?
    pub fn has_effect(&self, effect: &str) -> bool {
        self.by_effect.read().unwrap().contains_key(effect)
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
pub fn is_bound_anywhere(location_index: &dyn LocationIndex, hash: &Hash) -> bool {
    location_index.list("").iter().any(|e| e.hash == *hash)
}

/// C §2 item 3c's *held*: bound at a path, or retained by a declared effect.
pub fn is_held(location_index: &dyn LocationIndex, retentions: &Retentions, hash: &Hash) -> bool {
    retentions.retains(hash) || is_bound_anywhere(location_index, hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryLocationIndex;

    fn h(s: &str) -> Hash {
        Hash::compute("test", s.as_bytes())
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
        assert!(!is_held(&li, &r, &h("t")));
        li.set("/12D3KooWExampleExampleExampleExampleExampleExa/p", h("t"));
        assert!(is_held(&li, &r, &h("t")));
        li.remove("/12D3KooWExampleExampleExampleExampleExampleExa/p");
        assert!(
            !is_held(&li, &r, &h("t")),
            "unbound and retained by nothing"
        );
        r.retain("e", h("t"));
        assert!(is_held(&li, &r, &h("t")));
    }
}

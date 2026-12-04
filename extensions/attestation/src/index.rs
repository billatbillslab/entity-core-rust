//! In-memory indexes for `system/attestation` entities
//! (EXTENSION-ATTESTATION v1.0 §5.7, §9.1).
//!
//! The MUST-indexed fields per §9.1: `attesting`, `attested`,
//! `properties.kind`, `supersedes`. The index satisfies invariants I1–I5.
//!
//! The index stores decoded `AttestationData` keyed by attestation
//! content_hash. Lookups by indexed field return content_hashes; callers
//! pull entities back via `get(hash)`.
//!
//! **Population.** Two entry points:
//! - `AttestationHandler` calls `insert` after a local `:create`/`:supersede`/
//!   `:revoke` op writes the entity (Phase 2).
//! - A SyncTreeHook adapter (Phase 6) calls `insert` for cross-peer arrivals.
//!
//! No persistence — the index is rebuilt at peer start by scanning
//! `system/attestation` entities under all `LocationIndex` paths (Phase 6
//! wiring; not implemented in Phase 2).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::RwLock;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, LocationEntry, LocationIndex, StoreError};
use entity_types::TYPE_ATTESTATION;

use crate::data::AttestationData;

/// In-memory attestation index. Thread-safe; cheap to clone (Arc the index).
pub struct AttestationIndex {
    inner: RwLock<IndexInner>,
    /// Item 26's registered verifiers — ATTESTATION's per-peer state lives
    /// here, so every `AttestationCtx` reaches them (`verifiers.rs`).
    verifiers: crate::verifiers::AttestingVerifierRegistry,
}

struct IndexInner {
    /// Decoded attestations keyed by content_hash.
    by_hash: HashMap<Hash, AttestationData>,
    /// `attesting → set of attestation hashes` (§9.1 MUST).
    by_attesting: BTreeMap<Hash, BTreeSet<Hash>>,
    /// `attested → set of attestation hashes` (§9.1 MUST).
    by_attested: BTreeMap<Hash, BTreeSet<Hash>>,
    /// `properties.kind → set of attestation hashes` (§9.1 MUST + §I5: only
    /// attestations with a `kind` key are indexed here).
    by_kind: BTreeMap<String, BTreeSet<Hash>>,
    /// `supersedes → set of attestation hashes` (§9.1 MUST). Only attestations
    /// whose `supersedes` field is `Some` are indexed.
    by_supersedes: BTreeMap<Hash, BTreeSet<Hash>>,
}

impl Default for AttestationIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl AttestationIndex {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(IndexInner {
                by_hash: HashMap::new(),
                by_attesting: BTreeMap::new(),
                by_attested: BTreeMap::new(),
                by_kind: BTreeMap::new(),
                by_supersedes: BTreeMap::new(),
            }),
            verifiers: Default::default(),
        }
    }

    /// The attesting verifiers registered for this peer (item 26).
    pub fn attesting_verifiers(&self) -> &crate::verifiers::AttestingVerifierRegistry {
        &self.verifiers
    }

    /// Insert an attestation. Idempotent: re-inserting the same hash is a no-op.
    /// Atomic per I2 — caller should only call after the entity is durable.
    pub fn insert(&self, hash: Hash, att: AttestationData) {
        let mut inner = self.inner.write().expect("attestation index poisoned");
        if inner.by_hash.contains_key(&hash) {
            return;
        }
        inner
            .by_attesting
            .entry(att.attesting)
            .or_default()
            .insert(hash);
        inner
            .by_attested
            .entry(att.attested)
            .or_default()
            .insert(hash);
        if let Some(kind) = att.kind() {
            inner
                .by_kind
                .entry(kind.to_string())
                .or_default()
                .insert(hash);
        }
        if let Some(prev) = att.supersedes {
            inner.by_supersedes.entry(prev).or_default().insert(hash);
        }
        inner.by_hash.insert(hash, att);
    }

    /// Remove an attestation from all indexes. Used by tests / future
    /// reorg flows; the spec's index invariants do NOT require removal on
    /// revocation (§I4 — revoked entities stay indexed; consumers filter
    /// via `is_attestation_live`).
    pub fn remove(&self, hash: &Hash) {
        let mut inner = self.inner.write().expect("attestation index poisoned");
        let Some(att) = inner.by_hash.remove(hash) else {
            return;
        };
        if let Some(set) = inner.by_attesting.get_mut(&att.attesting) {
            set.remove(hash);
            if set.is_empty() {
                inner.by_attesting.remove(&att.attesting);
            }
        }
        if let Some(set) = inner.by_attested.get_mut(&att.attested) {
            set.remove(hash);
            if set.is_empty() {
                inner.by_attested.remove(&att.attested);
            }
        }
        if let Some(kind) = att.kind() {
            if let Some(set) = inner.by_kind.get_mut(kind) {
                set.remove(hash);
                if set.is_empty() {
                    let key = kind.to_string();
                    inner.by_kind.remove(&key);
                }
            }
        }
        if let Some(prev) = att.supersedes {
            if let Some(set) = inner.by_supersedes.get_mut(&prev) {
                set.remove(hash);
                if set.is_empty() {
                    inner.by_supersedes.remove(&prev);
                }
            }
        }
    }

    /// Return the decoded attestation for `hash`, if known.
    pub fn get(&self, hash: &Hash) -> Option<AttestationData> {
        self.inner
            .read()
            .expect("attestation index poisoned")
            .by_hash
            .get(hash)
            .cloned()
    }

    /// Return all attestation hashes whose `attested` field equals `hash`
    /// (§5.4 backing index). Order: BTreeSet iteration (deterministic).
    pub fn lookup_by_attested(&self, hash: &Hash) -> Vec<Hash> {
        self.lookup(&self.inner.read().unwrap().by_attested, hash)
    }

    /// Return all attestation hashes whose `attesting` field equals `hash`
    /// (§5.5 backing index).
    pub fn lookup_by_attesting(&self, hash: &Hash) -> Vec<Hash> {
        self.lookup(&self.inner.read().unwrap().by_attesting, hash)
    }

    /// Return all attestation hashes whose `supersedes` field equals
    /// `predecessor` (§5.6a backing index).
    pub fn lookup_by_supersedes(&self, predecessor: &Hash) -> Vec<Hash> {
        self.lookup(&self.inner.read().unwrap().by_supersedes, predecessor)
    }

    /// Return all attestation hashes whose `properties.kind` equals `kind`
    /// (§5.6b backing index).
    pub fn lookup_by_kind(&self, kind: &str) -> Vec<Hash> {
        let inner = self.inner.read().unwrap();
        inner
            .by_kind
            .get(kind)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default()
    }

    fn lookup(&self, map: &BTreeMap<Hash, BTreeSet<Hash>>, key: &Hash) -> Vec<Hash> {
        map.get(key)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Total number of indexed attestations.
    pub fn len(&self) -> usize {
        self.inner.read().unwrap().by_hash.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// ⛔ **The rebuild, refusing what it could not read** (EXTENSION-
    /// ATTESTATION §5.7; core §6.7.6 item 3). An attestation this peer holds
    /// and cannot read is not *no attestation*: skipped, an unreadable
    /// supersede or revocation left its target looking live for the whole
    /// run. So the rebuild indexes every attestation it CAN read and then
    /// answers `Err` naming the rest — **the boot fails**, rather than serve
    /// answers a continuously-running peer would not give. (*Hold the target
    /// as not live* is not available: the target of an attestation that
    /// cannot be read is exactly what is unknown.) A hash the store does not
    /// hold is absent, not unreadable, and is skipped as before.
    ///
    /// The synchronous form, for a synchronous builder: *held and
    /// unreadable* is `has` without a `get`. [`Self::load_async`] is the
    /// form that waits.
    ///
    /// Through reads that wait and fail: the listing is
    /// `scan_all` (a listing that fails refuses the boot) and each body is
    /// `load`. **The boot's caller answers `Err` by not starting.**
    pub async fn load_async(
        &self,
        content_store: &dyn ContentStore,
        location_index: &dyn LocationIndex,
        local_peer_id: &str,
    ) -> Result<usize, StoreError> {
        let prefix = attestation_prefix(local_peer_id);
        let mut rebuild = Rebuild::default();
        for entry in entity_store::scan_all(location_index, &prefix).await? {
            let body = content_store.load(&entry.hash).await;
            rebuild.admit(self, &entry, body);
        }
        rebuild.finish(local_peer_id)
    }
}

fn attestation_prefix(local_peer_id: &str) -> String {
    format!("/{}/system/attestation/", local_peer_id)
}

/// One rebuild's tally: the decision for each entry, for both forms.
#[derive(Default)]
struct Rebuild {
    loaded: usize,
    first: Option<StoreError>,
    unread: Vec<String>,
}

impl Rebuild {
    fn admit(
        &mut self,
        index: &AttestationIndex,
        entry: &LocationEntry,
        body: Result<Option<Entity>, StoreError>,
    ) {
        let entity = match body {
            Ok(Some(e)) => e,
            Ok(None) => return,
            Err(e) => {
                self.unread
                    .push(format!("{} ({}): {e}", entry.path, entry.hash));
                self.first.get_or_insert(e);
                return;
            }
        };
        if entity.entity_type != TYPE_ATTESTATION {
            return;
        }
        let Ok(att) = AttestationData::from_entity(&entity) else {
            return;
        };
        index.insert(entry.hash, att);
        self.loaded += 1;
    }

    fn finish(self, local_peer_id: &str) -> Result<usize, StoreError> {
        let Some(first) = self.first else {
            tracing::debug!(
                local_peer_id,
                loaded = self.loaded,
                "AttestationIndex rebuilt from tree"
            );
            return Ok(self.loaded);
        };
        let message = format!(
            "the attestation index could not be rebuilt: {} bound attestation(s) could not be read: {}",
            self.unread.len(),
            self.unread.join("; ")
        );
        Err(match first {
            StoreError::Full(_) => StoreError::Full(message),
            StoreError::Internal(_) => StoreError::Internal(message),
        })
    }
}

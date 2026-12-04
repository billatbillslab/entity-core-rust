//! In-memory secondary indexes for the query extension.
//!
//! Three indexes (spec §2):
//! - Type index: type_name → set of {path, hash}
//! - Reverse hash index: referenced_hash → set of {source_path, source_type, field_name}
//! - Path link index: referenced_path → set of {source_path, source_type, field_name}

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::scope::{self, ScopeId};
use entity_types::TypeRegistry;

use crate::pending::{Delta, IndexRows};

// ---------------------------------------------------------------------------
// Index entry types
// ---------------------------------------------------------------------------

/// Entry in the type index.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypeIndexEntry {
    pub path: String,
    pub hash: Hash,
}

/// Entry in the reverse hash / path link indexes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RefEntry {
    pub source_path: String,
    pub source_type: String,
    pub field_name: String,
}

// ---------------------------------------------------------------------------
// QueryIndexStore trait
// ---------------------------------------------------------------------------

/// Abstraction over query index storage. Implementations may use in-memory
/// data structures (`QueryIndexes`) or a persistent backend
/// (`SqliteQueryIndexes`).
///
/// ⛔ **Inside a write scope, a write here is derived state and commits with
/// the scope's bindings or not at all** (G-20c-2 F-1): both implementations
/// hold it for the scope, read it back to that scope, and apply it only once
/// the scope's writes are kept.
pub trait QueryIndexStore: Send + Sync {
    /// Add index entries for an entity bound at the given path.
    fn add_entries_for_entity(&self, path: &str, entity: &Entity);
    /// Remove all index entries for an entity at the given path.
    fn remove_entries_for_path(&self, path: &str);
    /// Query the type index. Supports exact match and glob (`*`, `prefix/*`).
    fn query_type_index(&self, type_filter: &str) -> Vec<TypeIndexEntry>;
    /// Query the reverse hash index.
    fn query_reverse_index(&self, hash: &Hash) -> Vec<RefEntry>;
    /// Query the path link index.
    fn query_path_link_index(&self, path: &str) -> Vec<RefEntry>;
    /// Clear all indexes, scopes' pending writes included.
    fn clear(&self);
    /// ⛔ **Whether these indexes survive a restart with the bindings they
    /// describe** (G-20c-2 F-2). An index that does not starts EMPTY over a
    /// store that persisted, so the peer rebuilds it at boot
    /// ([`crate::indexing::rebuild`]) — or `find` answers nothing written
    /// before the reload. `false` unless an implementation says otherwise:
    /// a needless rebuild costs a boot scan, a missing one every query.
    fn is_persistent(&self) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------
// MemoryIndexes — the committed rows, in memory
// ---------------------------------------------------------------------------

/// The committed index rows, in memory: what [`QueryIndexes`] holds once a
/// scope's writes are kept.
pub(crate) struct MemoryIndexes {
    /// type_name → set of {path, hash}
    type_index: RwLock<BTreeMap<String, BTreeSet<TypeIndexEntry>>>,
    /// referenced_hash → set of referrers
    reverse_hash_index: RwLock<HashMap<Hash, BTreeSet<RefEntry>>>,
    /// referenced_path → set of referrers
    path_link_index: RwLock<BTreeMap<String, BTreeSet<RefEntry>>>,

    // Caches for efficient removal — avoids content store re-lookup on update/delete
    /// path → entity_type
    path_type_cache: RwLock<BTreeMap<String, String>>,
    /// path → [(referenced_hash, field_name)]
    path_hash_refs_cache: RwLock<BTreeMap<String, Vec<(Hash, String)>>>,
    /// path → [(referenced_path, field_name)]
    path_link_refs_cache: RwLock<BTreeMap<String, Vec<(String, String)>>>,
}

impl MemoryIndexes {
    fn new() -> Self {
        Self {
            type_index: RwLock::new(BTreeMap::new()),
            reverse_hash_index: RwLock::new(HashMap::new()),
            path_link_index: RwLock::new(BTreeMap::new()),
            path_type_cache: RwLock::new(BTreeMap::new()),
            path_hash_refs_cache: RwLock::new(BTreeMap::new()),
            path_link_refs_cache: RwLock::new(BTreeMap::new()),
        }
    }

    fn add_rows(&self, path: &str, rows: &IndexRows) {
        let entity_type = &rows.entity_type;

        // Type index
        {
            let mut idx = self.type_index.write().unwrap();
            idx.entry(entity_type.clone())
                .or_default()
                .insert(TypeIndexEntry {
                    path: path.to_string(),
                    hash: rows.hash,
                });
        }

        // Cache type for removal
        self.path_type_cache
            .write()
            .unwrap()
            .insert(path.to_string(), entity_type.clone());

        // Reverse hash index — scan CBOR for hash references
        if !rows.hash_refs.is_empty() {
            let mut idx = self.reverse_hash_index.write().unwrap();
            for (ref_hash, field_name) in &rows.hash_refs {
                idx.entry(*ref_hash).or_default().insert(RefEntry {
                    source_path: path.to_string(),
                    source_type: entity_type.clone(),
                    field_name: field_name.clone(),
                });
            }
        }
        self.path_hash_refs_cache
            .write()
            .unwrap()
            .insert(path.to_string(), rows.hash_refs.clone());

        // Path link index — type-aware walking
        if !rows.path_refs.is_empty() {
            let mut idx = self.path_link_index.write().unwrap();
            for (ref_path, field_name) in &rows.path_refs {
                idx.entry(ref_path.clone()).or_default().insert(RefEntry {
                    source_path: path.to_string(),
                    source_type: entity_type.clone(),
                    field_name: field_name.clone(),
                });
            }
        }
        self.path_link_refs_cache
            .write()
            .unwrap()
            .insert(path.to_string(), rows.path_refs.clone());
    }

    fn remove_path(&self, path: &str) {
        // Remove from type index using cached type
        if let Some(entity_type) = self.path_type_cache.write().unwrap().remove(path) {
            let mut idx = self.type_index.write().unwrap();
            if let Some(entries) = idx.get_mut(&entity_type) {
                entries.retain(|e| e.path != path);
                if entries.is_empty() {
                    idx.remove(&entity_type);
                }
            }
        }

        // Remove from reverse hash index using cached refs
        if let Some(hash_refs) = self.path_hash_refs_cache.write().unwrap().remove(path) {
            let mut idx = self.reverse_hash_index.write().unwrap();
            for (ref_hash, _) in &hash_refs {
                if let Some(entries) = idx.get_mut(ref_hash) {
                    entries.retain(|e| e.source_path != path);
                    if entries.is_empty() {
                        idx.remove(ref_hash);
                    }
                }
            }
        }

        // Remove from path link index using cached refs
        if let Some(link_refs) = self.path_link_refs_cache.write().unwrap().remove(path) {
            let mut idx = self.path_link_index.write().unwrap();
            for (ref_path, _) in &link_refs {
                if let Some(entries) = idx.get_mut(ref_path) {
                    entries.retain(|e| e.source_path != path);
                    if entries.is_empty() {
                        idx.remove(ref_path);
                    }
                }
            }
        }
    }

    fn query_type_index(&self, type_filter: &str) -> Vec<TypeIndexEntry> {
        let idx = self.type_index.read().unwrap();

        if type_filter == "*" {
            // Match all types
            return idx.values().flat_map(|s| s.iter().cloned()).collect();
        }

        if let Some(prefix) = type_filter.strip_suffix("/*") {
            // Prefix glob
            let prefix_with_slash = format!("{}/", prefix);
            return idx
                .range(prefix_with_slash.clone()..)
                .take_while(|(k, _)| k.starts_with(&prefix_with_slash))
                .flat_map(|(_, entries)| entries.iter().cloned())
                .collect();
        }

        // Exact match
        idx.get(type_filter)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn query_reverse_index(&self, hash: &Hash) -> Vec<RefEntry> {
        self.reverse_hash_index
            .read()
            .unwrap()
            .get(hash)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn query_path_link_index(&self, path: &str) -> Vec<RefEntry> {
        self.path_link_index
            .read()
            .unwrap()
            .get(path)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn clear(&self) {
        self.type_index.write().unwrap().clear();
        self.reverse_hash_index.write().unwrap().clear();
        self.path_link_index.write().unwrap().clear();
        self.path_type_cache.write().unwrap().clear();
        self.path_hash_refs_cache.write().unwrap().clear();
        self.path_link_refs_cache.write().unwrap().clear();
    }
}

// ---------------------------------------------------------------------------
// QueryIndexes — in-memory implementation
// ---------------------------------------------------------------------------

/// In-memory secondary indexes maintained synchronously with tree writes.
///
/// ⛔ **A write inside a scope whose store defers its commit (IndexedDB, OPFS,
/// SQLite) is held for the scope and applied when its writes are kept**
/// (`scope::after_commit`), and dropped if the commit is refused — never left
/// describing a binding that did not land (G-20c-2 F-2's second half, F-1's
/// shape in memory). Over a store that commits inline, it is applied at once.
/// ⚠ **Empty at every boot**: [`QueryIndexStore::is_persistent`] is `false`,
/// so a peer rebuilds it from the bindings ([`crate::indexing::rebuild`]).
pub struct QueryIndexes {
    shared: Arc<Scoped>,
}

struct Scoped {
    base: MemoryIndexes,
    deltas: Mutex<HashMap<ScopeId, Delta>>,
    /// Type registry for path link index (type-aware walking)
    type_registry: TypeRegistry,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Default for QueryIndexes {
    fn default() -> Self {
        Self::new()
    }
}

impl QueryIndexes {
    pub fn new() -> Self {
        let type_registry = TypeRegistry::new();
        entity_types::register_core_types(&type_registry);
        Self {
            shared: Arc::new(Scoped {
                base: MemoryIndexes::new(),
                deltas: Mutex::new(HashMap::new()),
                type_registry,
            }),
        }
    }

    /// Apply `f` now outside a scope, or hold it for the scope being polled.
    fn write(&self, f: impl FnOnce(&mut Delta)) {
        let Some(id) = scope::current() else {
            let mut once = Delta::default();
            f(&mut once);
            self.shared.apply(once);
            return;
        };
        let first = {
            let mut deltas = lock(&self.shared.deltas);
            let first = !deltas.contains_key(&id);
            f(deltas.entry(id).or_default());
            first
        };
        if first {
            // Runs at the commit with a deferred store enlisted, else at once;
            // dropped unrun when the commit is refused, which drops the delta.
            let flush = Flush {
                shared: self.shared.clone(),
                id,
            };
            scope::after_commit(Box::new(move || flush.run()));
        }
    }

    /// The scope being polled's delta laid over `committed`.
    fn seen<T>(&self, committed: T, overlay: impl FnOnce(&Delta, T) -> T) -> T {
        let Some(id) = scope::current() else {
            return committed;
        };
        match lock(&self.shared.deltas).get(&id) {
            Some(delta) => overlay(delta, committed),
            None => committed,
        }
    }
}

impl Scoped {
    fn apply(&self, delta: Delta) {
        for (path, change) in &delta.changes {
            if change.cleared {
                self.base.remove_path(path);
            }
            for rows in &change.added {
                self.base.add_rows(path, rows);
            }
        }
    }
}

/// A scope's held writes: applied by [`Flush::run`] once its writes are kept;
/// dropped unrun (the commit refused, the scope cancelled), it drops them.
struct Flush {
    shared: Arc<Scoped>,
    id: ScopeId,
}

impl Flush {
    fn run(self) {
        let delta = lock(&self.shared.deltas).remove(&self.id);
        if let Some(delta) = delta {
            self.shared.apply(delta);
        }
    }
}

impl Drop for Flush {
    fn drop(&mut self) {
        lock(&self.shared.deltas).remove(&self.id);
    }
}

impl QueryIndexStore for QueryIndexes {
    fn add_entries_for_entity(&self, path: &str, entity: &Entity) {
        let rows = IndexRows::of(entity, &self.shared.type_registry);
        self.write(|d| d.add(path, rows));
    }

    fn remove_entries_for_path(&self, path: &str) {
        self.write(|d| d.remove(path));
    }

    fn query_type_index(&self, type_filter: &str) -> Vec<TypeIndexEntry> {
        let committed = self.shared.base.query_type_index(type_filter);
        self.seen(committed, |d, c| d.overlay_types(c, type_filter))
    }

    fn query_reverse_index(&self, hash: &Hash) -> Vec<RefEntry> {
        let committed = self.shared.base.query_reverse_index(hash);
        self.seen(committed, |d, c| {
            d.overlay_refs(c, |rows| {
                rows.hash_refs
                    .iter()
                    .filter(|(h, _)| h == hash)
                    .map(|(_, f)| f.clone())
                    .collect()
            })
        })
    }

    fn query_path_link_index(&self, path: &str) -> Vec<RefEntry> {
        let committed = self.shared.base.query_path_link_index(path);
        self.seen(committed, |d, c| {
            d.overlay_refs(c, |rows| {
                rows.path_refs
                    .iter()
                    .filter(|(p, _)| p == path)
                    .map(|(_, f)| f.clone())
                    .collect()
            })
        })
    }

    fn clear(&self) {
        lock(&self.shared.deltas).clear();
        self.shared.base.clear();
    }
}

#[cfg(test)]
mod tests {
    // Rows build fixtures with the synchronous writes until step 5 deletes them.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_entity::Entity;
    use entity_hash::Hash;

    fn make_entity(type_str: &str, data: entity_ecf::Value) -> Entity {
        Entity::new(type_str, entity_ecf::to_ecf(&data)).unwrap()
    }

    #[test]
    fn test_type_index_add_query() {
        let indexes = QueryIndexes::new();
        let e1 = make_entity(
            "app/user",
            entity_ecf::cbor_map! { "name" => entity_ecf::text("alice") },
        );
        let e2 = make_entity(
            "app/user",
            entity_ecf::cbor_map! { "name" => entity_ecf::text("bob") },
        );
        let e3 = make_entity(
            "app/order",
            entity_ecf::cbor_map! { "id" => entity_ecf::text("o1") },
        );

        indexes.add_entries_for_entity("users/alice", &e1);
        indexes.add_entries_for_entity("users/bob", &e2);
        indexes.add_entries_for_entity("orders/o1", &e3);

        let users = indexes.query_type_index("app/user");
        assert_eq!(users.len(), 2);

        let orders = indexes.query_type_index("app/order");
        assert_eq!(orders.len(), 1);

        let all_app = indexes.query_type_index("app/*");
        assert_eq!(all_app.len(), 3);

        let all = indexes.query_type_index("*");
        assert_eq!(all.len(), 3);

        let none = indexes.query_type_index("other/type");
        assert!(none.is_empty());
    }

    #[test]
    fn test_type_index_remove() {
        let indexes = QueryIndexes::new();
        let entity = make_entity(
            "app/user",
            entity_ecf::cbor_map! { "name" => entity_ecf::text("alice") },
        );
        indexes.add_entries_for_entity("users/alice", &entity);
        assert_eq!(indexes.query_type_index("app/user").len(), 1);

        indexes.remove_entries_for_path("users/alice");
        assert!(indexes.query_type_index("app/user").is_empty());
    }

    #[test]
    fn test_reverse_hash_index() {
        let indexes = QueryIndexes::new();
        let target_hash = Hash::compute("target", b"some data");
        let entity = make_entity(
            "app/reference",
            entity_ecf::cbor_map! {
                "target" => entity_ecf::Value::Bytes(target_hash.to_bytes().to_vec())
            },
        );
        indexes.add_entries_for_entity("refs/r1", &entity);

        let refs = indexes.query_reverse_index(&target_hash);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].source_path, "refs/r1");
        assert_eq!(refs[0].source_type, "app/reference");
        assert_eq!(refs[0].field_name, "target");
    }

    #[test]
    fn test_reverse_hash_index_remove() {
        let indexes = QueryIndexes::new();
        let target = Hash::compute("target", b"data");
        let entity = make_entity(
            "app/ref",
            entity_ecf::cbor_map! {
                "ref" => entity_ecf::Value::Bytes(target.to_bytes().to_vec())
            },
        );
        indexes.add_entries_for_entity("refs/r1", &entity);
        assert_eq!(indexes.query_reverse_index(&target).len(), 1);

        indexes.remove_entries_for_path("refs/r1");
        assert!(indexes.query_reverse_index(&target).is_empty());
    }

    #[test]
    fn test_update_entity_at_path() {
        let indexes = QueryIndexes::new();
        let e1 = make_entity(
            "app/user",
            entity_ecf::cbor_map! { "name" => entity_ecf::text("alice") },
        );
        let e2 = make_entity(
            "app/order",
            entity_ecf::cbor_map! { "id" => entity_ecf::text("o1") },
        );

        indexes.add_entries_for_entity("path/x", &e1);
        assert_eq!(indexes.query_type_index("app/user").len(), 1);

        // Simulate update: remove old, add new
        indexes.remove_entries_for_path("path/x");
        indexes.add_entries_for_entity("path/x", &e2);
        assert!(indexes.query_type_index("app/user").is_empty());
        assert_eq!(indexes.query_type_index("app/order").len(), 1);
    }

    #[test]
    fn test_clear() {
        let indexes = QueryIndexes::new();
        let entity = make_entity(
            "app/user",
            entity_ecf::cbor_map! { "name" => entity_ecf::text("a") },
        );
        indexes.add_entries_for_entity("users/a", &entity);
        assert_eq!(indexes.query_type_index("*").len(), 1);

        indexes.clear();
        assert!(indexes.query_type_index("*").is_empty());
    }
}

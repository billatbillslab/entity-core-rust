//! What a write scope did to the query indexes, held until its writes are kept
//! (G-20c-2 F-1, F-2; store DRAFT 3 §7.2 *nothing applied stays applied*).
//!
//! ⛔ **The indexes are derived from the bindings, so they commit with them or
//! not at all.** [`QueryIndexHook`](crate::QueryIndexHook) runs in Phase 1,
//! before the scope that bound the path commits. Written straight into the
//! index, a refused commit left rows describing a binding that never landed.
//! So a scope's index writes are a [`Delta`]: read back by that scope (laid over
//! the committed rows), seen by nobody else, and applied when the scope's
//! writes are kept — or dropped with them.

use std::collections::{BTreeMap, HashSet};

use entity_entity::Entity;
use entity_hash::Hash;
use entity_types::TypeRegistry;

use crate::index::{RefEntry, TypeIndexEntry};
use crate::walker;

/// What one entity bound at a path contributes to the three indexes.
#[derive(Debug, Clone)]
pub(crate) struct IndexRows {
    pub(crate) entity_type: String,
    pub(crate) hash: Hash,
    /// `(referenced hash, field name)`.
    pub(crate) hash_refs: Vec<(Hash, String)>,
    /// `(referenced path, field name)`.
    pub(crate) path_refs: Vec<(String, String)>,
}

impl IndexRows {
    /// The one statement of what an entity is indexed under.
    pub(crate) fn of(entity: &Entity, registry: &TypeRegistry) -> Self {
        Self {
            entity_type: entity.entity_type.clone(),
            hash: entity.content_hash,
            hash_refs: walker::extract_hash_refs(&entity.data),
            path_refs: walker::extract_path_refs(&entity.data, &entity.entity_type, registry),
        }
    }
}

/// A type filter as every index answers it: `*`, a literal case-sensitive
/// `prefix/*`, or an exact type.
pub(crate) fn type_matches(filter: &str, entity_type: &str) -> bool {
    if filter == "*" {
        return true;
    }
    match filter.strip_suffix("/*") {
        Some(prefix) => entity_type
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/')),
        None => entity_type == filter,
    }
}

/// One path's change in a scope.
#[derive(Debug, Default)]
pub(crate) struct PathChange {
    /// The committed rows for the path go.
    pub(crate) cleared: bool,
    /// Rows added since (after the clear, if any).
    pub(crate) added: Vec<IndexRows>,
}

/// One scope's index writes, not yet kept.
#[derive(Debug, Default)]
pub(crate) struct Delta {
    pub(crate) changes: BTreeMap<String, PathChange>,
}

impl Delta {
    pub(crate) fn remove(&mut self, path: &str) {
        let change = self.changes.entry(path.to_string()).or_default();
        change.cleared = true;
        change.added.clear();
    }

    pub(crate) fn add(&mut self, path: &str, rows: IndexRows) {
        self.changes
            .entry(path.to_string())
            .or_default()
            .added
            .push(rows);
    }

    fn hides(&self, path: &str) -> bool {
        self.changes.get(path).is_some_and(|c| c.cleared)
    }

    /// The type-index answer this scope sees: the committed rows without the
    /// paths it cleared, and the rows it added.
    pub(crate) fn overlay_types(
        &self,
        mut committed: Vec<TypeIndexEntry>,
        filter: &str,
    ) -> Vec<TypeIndexEntry> {
        committed.retain(|e| !self.hides(&e.path));
        let mut seen: HashSet<TypeIndexEntry> = committed.iter().cloned().collect();
        for (path, change) in &self.changes {
            for rows in &change.added {
                if type_matches(filter, &rows.entity_type) {
                    let entry = TypeIndexEntry {
                        path: path.clone(),
                        hash: rows.hash,
                    };
                    if seen.insert(entry.clone()) {
                        committed.push(entry);
                    }
                }
            }
        }
        committed
    }

    /// A reference-index answer this scope sees; `refs` picks the field names
    /// under which `rows` refers to what was asked about.
    pub(crate) fn overlay_refs(
        &self,
        mut committed: Vec<RefEntry>,
        refs: impl Fn(&IndexRows) -> Vec<String>,
    ) -> Vec<RefEntry> {
        committed.retain(|e| !self.hides(&e.source_path));
        let mut seen: HashSet<RefEntry> = committed.iter().cloned().collect();
        for (path, change) in &self.changes {
            for rows in &change.added {
                for field_name in refs(rows) {
                    let entry = RefEntry {
                        source_path: path.clone(),
                        source_type: rows.entity_type.clone(),
                        field_name,
                    };
                    if seen.insert(entry.clone()) {
                        committed.push(entry);
                    }
                }
            }
        }
        committed
    }
}

#[cfg(test)]
mod tests {
    use super::type_matches;

    #[test]
    fn a_type_filter_matches_as_the_indexes_answer_it() {
        assert!(type_matches("*", "a/b"));
        assert!(type_matches("a/*", "a/b"));
        assert!(type_matches("a/*", "a/b/c"));
        assert!(!type_matches("a/*", "ab/c"));
        assert!(!type_matches("a/*", "A/b"));
        assert!(!type_matches("a/*", "a"));
        assert!(type_matches("a/b", "a/b"));
        assert!(!type_matches("a/b", "a/b/c"));
    }
}

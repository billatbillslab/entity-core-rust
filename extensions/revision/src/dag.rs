//! Revision DAG — history traversal, common ancestor finding, relationship detection.
//!
//! Pure functions on ContentStore — no mutation, highly testable.
//! Implements EXTENSION-REVISION v2.1 §3.
//!
//! ⛔ **Every walk reads through `load` and answers `Err` when a version this
//! peer holds cannot be read** (PLAN-2026-11-18-a step 3, K-41). Skipping one
//! changes the answer: a shorter history, a different merge base, *diverged*
//! where the truth is *behind*, an oscillation not seen. A version that is not
//! held is skipped, as before.

use std::collections::{HashMap, HashSet, VecDeque};

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, StoreError};

// ---------------------------------------------------------------------------
// Revision entry data (structural version entry)
// ---------------------------------------------------------------------------

/// Entity type for revision entries.
pub const TYPE_REVISION_ENTRY: &str = "system/revision/entry";

/// Decoded revision entry data (EXTENSION-REVISION §2.1).
///
/// Structural only: root trie hash + sorted parent hashes.
/// No metadata (author, timestamp, message removed per PROPOSAL-STRUCTURAL-VERSION-ENTRIES).
#[derive(Debug, Clone)]
pub struct RevisionEntryData {
    pub root: Hash,
    pub parents: Vec<Hash>,
}

/// Decode a revision entry entity's CBOR data.
///
/// ⛔ **Only a `system/revision/entry` is one** (cut B B-5: a typed decode
/// refuses an entity of another type). Every head, branch, tag and parent hash
/// is resolved through here; decoded by shape, any entity with a `root` and a
/// `parents` field was read as a version.
pub fn decode_revision_entry(entity: &Entity) -> Option<RevisionEntryData> {
    if entity.entity_type != TYPE_REVISION_ENTRY {
        return None;
    }
    let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    let map = val.as_map()?;

    let mut root = None;
    let mut parents = None;

    for (k, v) in map {
        match k.as_text()? {
            "root" => {
                if let ciborium::Value::Bytes(b) = v {
                    root = Hash::from_bytes(b).ok();
                }
            }
            "parents" => {
                if let ciborium::Value::Array(arr) = v {
                    let mut p = Vec::new();
                    for item in arr {
                        if let ciborium::Value::Bytes(b) = item {
                            if let Ok(h) = Hash::from_bytes(b) {
                                p.push(h);
                            }
                        }
                    }
                    parents = Some(p);
                }
            }
            _ => {}
        }
    }

    Some(RevisionEntryData {
        root: root?,
        parents: parents?,
    })
}

/// Build a revision entry entity from RevisionEntryData.
/// ECF-encodes with sorted keys. Parents MUST already be sorted.
pub fn build_revision_entry(data: &RevisionEntryData) -> Result<Entity, String> {
    // ECF key ordering: "parents" (7 chars) > "root" (4 chars), so "root" first.
    let fields = vec![
        (
            entity_ecf::text("parents"),
            entity_ecf::Value::Array(
                data.parents
                    .iter()
                    .map(|h| entity_ecf::Value::Bytes(h.to_bytes().to_vec()))
                    .collect(),
            ),
        ),
        (
            entity_ecf::text("root"),
            entity_ecf::Value::Bytes(data.root.to_bytes().to_vec()),
        ),
    ];

    // Keys are already in ECF order: "root" (4) before "parents" (7)
    // Wait — that's wrong. We need length-first: "root" (4) < "parents" (7) in ECF.
    // But the vec above has "parents" first. Let's sort properly.
    let mut sorted_fields = fields;
    sorted_fields.sort_by(|(a, _), (b, _)| {
        let a_text = if let entity_ecf::Value::Text(s) = a {
            s.as_str()
        } else {
            ""
        };
        let b_text = if let entity_ecf::Value::Text(s) = b {
            s.as_str()
        } else {
            ""
        };
        a_text
            .len()
            .cmp(&b_text.len())
            .then_with(|| a_text.cmp(b_text))
    });

    let ecf_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(sorted_fields));
    Entity::new(TYPE_REVISION_ENTRY, ecf_data).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// DAG traversal (spec §3.2)
// ---------------------------------------------------------------------------

/// Walk version history from `head` via BFS, returning up to `limit` version hashes.
///
/// If `stop_at` is provided, the walk stops when that hash is encountered (exclusive —
/// the stop_at version itself is NOT included in the result).
pub async fn walk_history(
    store: &dyn ContentStore,
    head: Hash,
    limit: usize,
    stop_at: Option<Hash>,
) -> Result<Vec<Hash>, StoreError> {
    let mut result = Vec::new();
    let mut queue = VecDeque::new();
    let mut visited = HashSet::new();

    queue.push_back(head);

    while let Some(current) = queue.pop_front() {
        if result.len() >= limit {
            break;
        }
        if !visited.insert(current) {
            continue;
        }
        if stop_at == Some(current) {
            break;
        }

        let entity = match store.load(&current).await? {
            Some(e) => e,
            None => continue,
        };
        let entry = match decode_revision_entry(&entity) {
            Some(v) => v,
            None => continue,
        };

        result.push(current);

        for parent in &entry.parents {
            if !visited.contains(parent) {
                queue.push_back(*parent);
            }
        }
    }

    Ok(result)
}

// ---------------------------------------------------------------------------
// Common ancestor (spec §3.3)
// ---------------------------------------------------------------------------

/// Find the lowest common ancestor of two versions via alternating BFS.
pub async fn find_common_ancestor(
    store: &dyn ContentStore,
    a: Hash,
    b: Hash,
) -> Result<Option<Hash>, StoreError> {
    let mut ancestors_a: HashMap<Hash, usize> = HashMap::new();
    let mut ancestors_b: HashMap<Hash, usize> = HashMap::new();

    let mut queue_a: VecDeque<(Hash, usize)> = VecDeque::new();
    let mut queue_b: VecDeque<(Hash, usize)> = VecDeque::new();

    queue_a.push_back((a, 0));
    queue_b.push_back((b, 0));

    while !queue_a.is_empty() || !queue_b.is_empty() {
        // Expand A
        if let Some((current, depth)) = queue_a.pop_front() {
            if ancestors_b.contains_key(&current) {
                return Ok(Some(current));
            }
            if let std::collections::hash_map::Entry::Vacant(e) = ancestors_a.entry(current) {
                e.insert(depth);
                if let Some(entity) = store.load(&current).await? {
                    if let Some(entry) = decode_revision_entry(&entity) {
                        for parent in &entry.parents {
                            queue_a.push_back((*parent, depth + 1));
                        }
                    }
                }
            }
        }

        // Expand B
        if let Some((current, depth)) = queue_b.pop_front() {
            if ancestors_a.contains_key(&current) {
                return Ok(Some(current));
            }
            if let std::collections::hash_map::Entry::Vacant(e) = ancestors_b.entry(current) {
                e.insert(depth);
                if let Some(entity) = store.load(&current).await? {
                    if let Some(entry) = decode_revision_entry(&entity) {
                        for parent in &entry.parents {
                            queue_b.push_back((*parent, depth + 1));
                        }
                    }
                }
            }
        }
    }

    Ok(None)
}

// ---------------------------------------------------------------------------
// Ancestor check (spec §3.4)
// ---------------------------------------------------------------------------

/// Check if `potential_ancestor` is an ancestor of `descendant` via BFS.
pub async fn is_ancestor(
    store: &dyn ContentStore,
    potential_ancestor: Hash,
    descendant: Hash,
) -> Result<bool, StoreError> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(descendant);

    while let Some(current) = queue.pop_front() {
        if current == potential_ancestor {
            return Ok(true);
        }
        if !visited.insert(current) {
            continue;
        }
        if let Some(entity) = store.load(&current).await? {
            if let Some(entry) = decode_revision_entry(&entity) {
                for parent in &entry.parents {
                    queue.push_back(*parent);
                }
            }
        }
    }

    Ok(false)
}

// ---------------------------------------------------------------------------
// Relationship detection (spec §3.4)
// ---------------------------------------------------------------------------

/// Relationship between local and remote heads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relationship {
    InSync,
    Behind,
    Ahead,
    Diverged,
}

impl Relationship {
    pub fn as_str(&self) -> &'static str {
        match self {
            Relationship::InSync => "in_sync",
            Relationship::Behind => "behind",
            Relationship::Ahead => "ahead",
            Relationship::Diverged => "diverged",
        }
    }
}

/// Check the relationship between local and remote heads.
pub async fn check_relationship(
    store: &dyn ContentStore,
    local: Hash,
    remote: Hash,
) -> Result<Relationship, StoreError> {
    if local == remote {
        return Ok(Relationship::InSync);
    }
    if is_ancestor(store, local, remote).await? {
        return Ok(Relationship::Behind);
    }
    if is_ancestor(store, remote, local).await? {
        return Ok(Relationship::Ahead);
    }
    Ok(Relationship::Diverged)
}

// ---------------------------------------------------------------------------
// Oscillation detection (EXTENSION-REVISION §4.4.4)
// ---------------------------------------------------------------------------

/// Detect oscillation: check whether the proposed version's **full identity**
/// — `{root, sorted_parents}` — appeared in recent ancestry of `head`, up to
/// `depth_limit` versions back. Returns true if oscillation detected.
///
/// The comparison is the full identity, not the root alone, per §4.4.4
/// version-transcription invariant (3) (v3.2, A.3): *"implementations MUST
/// compare the candidate's full identity — `{root, sorted_parents}` — against
/// recent ancestors, not just the root hash."* Same root with different
/// parents is a legitimate cross-link version — the two peers reached the
/// same content state by different lineage — and treating it as oscillation
/// aborts the merge and leaves both heads stuck at divergent terminals.
///
/// The root-only comparison in §4.4.4's `detect_oscillation` pseudocode is
/// narrower than the invariant it sits beside; the normative MUST governs.
/// Logged as SPEC-AMBIGUITIES R-OSC-1.
pub async fn detect_oscillation(
    store: &dyn ContentStore,
    proposed_root: Hash,
    proposed_parents: &[Hash],
    head: Hash,
    depth_limit: usize,
) -> Result<bool, StoreError> {
    let mut proposed = proposed_parents.to_vec();
    entity_tree::trie::sorted_parents(&mut proposed);

    let versions = walk_history(store, head, depth_limit, None).await?;
    for version_hash in &versions {
        if let Some(entity) = store.load(version_hash).await? {
            if let Some(entry) = decode_revision_entry(&entity) {
                if entry.root != proposed_root {
                    continue;
                }
                let mut ancestor_parents = entry.parents.clone();
                entity_tree::trie::sorted_parents(&mut ancestor_parents);
                if ancestor_parents == proposed {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    // Test code keeps `ContentStore::get` until step 5 deletes it (PLAN-2026-11-18-a step 3).
    #![allow(clippy::disallowed_methods)]

    /// The walks wait now (PLAN-2026-11-18-a step 3); a test drives one to
    /// completion and expects no failed read.
    fn run<T>(f: impl std::future::Future<Output = Result<T, entity_store::StoreError>>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
            .expect("no read fails here")
    }

    /// B-5: an entity of another type with a version's shape is not a version.
    #[test]
    fn only_a_revision_entry_decodes_as_one() {
        let data = RevisionEntryData {
            root: Hash::compute("t", b"root"),
            parents: vec![],
        };
        let entry = build_revision_entry(&data).unwrap();
        assert!(decode_revision_entry(&entry).is_some(), "control");
        let lookalike = Entity::new("app/not-a-version", entry.data.clone()).unwrap();
        assert!(decode_revision_entry(&lookalike).is_none());
    }
    use super::*;
    use entity_store::MemoryContentStore;
    use entity_tree::trie;
    use std::collections::BTreeMap;

    fn make_store() -> MemoryContentStore {
        MemoryContentStore::new()
    }

    /// Create a revision entry with the given trie root and parents.
    fn make_revision_entry(store: &dyn ContentStore, root: Hash, parents: Vec<Hash>) -> Hash {
        let mut sorted = parents;
        trie::sorted_parents(&mut sorted);
        let entry = RevisionEntryData {
            root,
            parents: sorted,
        };
        let entity = build_revision_entry(&entry).unwrap();
        store.put(entity).unwrap()
    }

    /// Counter for generating unique versions.
    use std::sync::atomic::{AtomicU32, Ordering};
    static VERSION_COUNTER: AtomicU32 = AtomicU32::new(0);

    /// Create a revision entry with a unique trie root (different binding each time).
    fn make_version(store: &dyn ContentStore, parents: Vec<Hash>) -> Hash {
        let n = VERSION_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut bindings = BTreeMap::new();
        // Use a unique key so each version gets a distinct trie root
        bindings.insert(format!("__unique_{}", n), Hash::zero());
        let root = trie::build_trie(store, &bindings).unwrap();
        make_revision_entry(store, root, parents)
    }

    #[test]
    fn test_revision_entry_roundtrip() {
        let store = make_store();
        let root = trie::build_trie(&store, &BTreeMap::new()).unwrap();

        let entry = RevisionEntryData {
            root,
            parents: vec![],
        };
        let entity = build_revision_entry(&entry).unwrap();
        let decoded = decode_revision_entry(&entity).unwrap();

        assert_eq!(decoded.root, root);
        assert!(decoded.parents.is_empty());
    }

    #[test]
    fn test_revision_entry_with_parents() {
        let store = make_store();
        let root = trie::build_trie(&store, &BTreeMap::new()).unwrap();
        let parent1 = make_version(&store, vec![]);
        let parent2 = make_version(&store, vec![]);

        let mut parents = vec![parent2, parent1];
        trie::sorted_parents(&mut parents);

        let entry = RevisionEntryData {
            root,
            parents: parents.clone(),
        };
        let entity = build_revision_entry(&entry).unwrap();
        let decoded = decode_revision_entry(&entity).unwrap();

        assert_eq!(decoded.parents, parents);
    }

    #[test]
    fn test_walk_history_linear() {
        let store = make_store();
        let v1 = make_version(&store, vec![]);
        let v2 = make_version(&store, vec![v1]);
        let v3 = make_version(&store, vec![v2]);

        let history = run(walk_history(&store, v3, 10, None));
        assert_eq!(history.len(), 3);
        assert_eq!(history[0], v3);
        assert_eq!(history[1], v2);
        assert_eq!(history[2], v1);
    }

    #[test]
    fn test_walk_history_with_limit() {
        let store = make_store();
        let v1 = make_version(&store, vec![]);
        let v2 = make_version(&store, vec![v1]);
        let v3 = make_version(&store, vec![v2]);

        let history = run(walk_history(&store, v3, 2, None));
        assert_eq!(history.len(), 2);
    }

    #[test]
    fn test_walk_history_diamond() {
        let store = make_store();
        let root = make_version(&store, vec![]);
        let left = make_version(&store, vec![root]);
        let right = make_version(&store, vec![root]);
        let merge = make_version(&store, vec![left, right]);

        let history = run(walk_history(&store, merge, 10, None));
        assert_eq!(history.len(), 4);
    }

    #[test]
    fn test_walk_history_stop_at() {
        let store = make_store();
        let v1 = make_version(&store, vec![]);
        let v2 = make_version(&store, vec![v1]);
        let v3 = make_version(&store, vec![v2]);

        // Stop at v1 — should return only v3 and v2
        let history = run(walk_history(&store, v3, 10, Some(v1)));
        assert_eq!(history.len(), 2);
        assert_eq!(history[0], v3);
        assert_eq!(history[1], v2);
    }

    #[test]
    fn test_find_common_ancestor_linear() {
        let store = make_store();
        let v1 = make_version(&store, vec![]);
        let v2 = make_version(&store, vec![v1]);
        let v3 = make_version(&store, vec![v2]);

        let ancestor = run(find_common_ancestor(&store, v2, v3));
        assert_eq!(ancestor, Some(v2));
    }

    #[test]
    fn test_find_common_ancestor_diverged() {
        let store = make_store();
        let root = make_version(&store, vec![]);
        let left = make_version(&store, vec![root]);
        let right = make_version(&store, vec![root]);

        let ancestor = run(find_common_ancestor(&store, left, right));
        assert_eq!(ancestor, Some(root));
    }

    #[test]
    fn test_find_common_ancestor_none() {
        let store = make_store();
        let a = make_version(&store, vec![]);
        let b = make_version(&store, vec![]);

        let ancestor = run(find_common_ancestor(&store, a, b));
        assert_eq!(ancestor, None);
    }

    #[test]
    fn test_is_ancestor() {
        let store = make_store();
        let v1 = make_version(&store, vec![]);
        let v2 = make_version(&store, vec![v1]);
        let v3 = make_version(&store, vec![v2]);

        assert!(run(is_ancestor(&store, v1, v3)));
        assert!(run(is_ancestor(&store, v2, v3)));
        assert!(!run(is_ancestor(&store, v3, v1)));
    }

    #[test]
    fn test_check_relationship_all_cases() {
        let store = make_store();
        let root = make_version(&store, vec![]);
        let left = make_version(&store, vec![root]);
        let right = make_version(&store, vec![root]);

        assert_eq!(
            run(check_relationship(&store, root, root)),
            Relationship::InSync
        );
        assert_eq!(
            run(check_relationship(&store, root, left)),
            Relationship::Behind
        );
        assert_eq!(
            run(check_relationship(&store, left, root)),
            Relationship::Ahead
        );
        assert_eq!(
            run(check_relationship(&store, left, right)),
            Relationship::Diverged
        );
    }

    #[test]
    fn test_detect_oscillation() {
        let store = make_store();
        let mut bindings = BTreeMap::new();
        bindings.insert("a".to_string(), Hash::zero());
        let root_a = trie::build_trie(&store, &bindings).unwrap();

        let v1 = make_revision_entry(&store, root_a, vec![]);

        // v2 has different root
        let mut bindings2 = BTreeMap::new();
        bindings2.insert("b".to_string(), Hash::zero());
        let root_b = trie::build_trie(&store, &bindings2).unwrap();
        let v2 = make_revision_entry(&store, root_b, vec![v1]);

        // Re-proposing v1's full identity — same root AND same parents — is
        // the cycle the check exists to stop.
        assert!(run(detect_oscillation(&store, root_a, &[], v2, 4)));
        // Proposing a novel root should not
        let mut bindings3 = BTreeMap::new();
        bindings3.insert("c".to_string(), Hash::zero());
        let root_c = trie::build_trie(&store, &bindings3).unwrap();
        assert!(!run(detect_oscillation(&store, root_c, &[], v2, 4)));
    }

    /// §4.4.4 version-transcription invariant (3): same root, different
    /// parents is a legitimate cross-link version and MUST NOT be treated as
    /// oscillation. Root-only comparison fails this test — which is how a
    /// conflict-only merge (every conflicted path keeps local, so the merged
    /// root equals the local head's root) was aborted as a false cycle.
    #[test]
    fn test_cross_link_same_root_different_parents_is_not_oscillation() {
        let store = make_store();
        let mut bindings = BTreeMap::new();
        bindings.insert("a".to_string(), Hash::zero());
        let root_a = trie::build_trie(&store, &bindings).unwrap();

        let base = make_revision_entry(&store, root_a, vec![]);
        let local = make_revision_entry(&store, root_a, vec![base]);
        let remote = make_revision_entry(&store, root_a, vec![base]);

        // The merge candidate keeps the local content — same root as every
        // version in ancestry — but its parents are {local, remote}, a
        // lineage no ancestor has. Committing it is what converges the DAG.
        let mut merge_parents = vec![local, remote];
        trie::sorted_parents(&mut merge_parents);
        assert!(!run(detect_oscillation(
            &store,
            root_a,
            &merge_parents,
            local,
            8
        )));

        // The same root re-proposed under the local head's OWN parent set is
        // still a cycle, and still caught.
        assert!(run(detect_oscillation(&store, root_a, &[base], local, 8)));
    }
}

//! ⛔ **§5.4's storable-path guard, driven across every backend `[MUST]`.**
//!
//! ⚠ **S-7's grow-only reservation was the other half of this file and it is
//! DELETED** — revision 12 withdrew the reservation, and revision 14's S-7 is
//! explicit that *"raw `tree:put` there is allowed as everywhere, and unbinding
//! a marker restores what it revoked."* The replacement is a sentence in §6.2
//! (A-52), not a mechanism, so there is nothing left here to drive. The six
//! reservation rows that were below are gone with it; what they proved is now
//! false by design.
//!
//! ⚠ **`every_backend_refuses_a_malformed_storage_key` did not exist when this
//! file was written, and that is why the file exists.** `core/store`'s
//! `path_is_storable` doc had named it since `0.8.2.21`, in these words: *"A
//! new backend that does not delegate owes this call — the enumeration is
//! `grep -rn 'impl LocationIndex for'`, and
//! `every_backend_refuses_a_malformed_storage_key` is where it is checked."*
//! There was no such test. **A doc comment that cites a gate by name reads
//! exactly like a gate**, and this one had been read that way for six weeks —
//! `AGENTS.md`'s *"a discipline with no enforcement point is theater"*, in its
//! most deceptive form, because the citation is what stops the next reader from
//! looking.
//!
//! ⭐ **That lesson is the reason this survives the reservation's deletion**:
//! the §5.4 sweep is a property of the *index boundary* that each backend must
//! enforce for itself, and the enumeration of backends is the thing that goes
//! stale.
// Rows build fixtures with the synchronous writes until step 5 deletes them
#![allow(clippy::disallowed_methods)]

use entity_hash::Hash;
use entity_store::{path_is_storable, LocationIndex, MemoryLocationIndex};
use std::sync::Arc;

fn h(tag: &str) -> Hash {
    Hash::compute("test", tag.as_bytes())
}

/// Every backend that holds its own map. `Opfs` and `Idb` delegate their `set`
/// to a `MemoryLocationIndex` and are wasm32-only, so guarding `Memory` covers
/// three; `Sqlite` is the second home.
fn backends() -> Vec<(&'static str, Arc<dyn LocationIndex>)> {
    #[cfg_attr(not(feature = "sqlite"), allow(unused_mut))]
    let mut out: Vec<(&'static str, Arc<dyn LocationIndex>)> =
        vec![("memory", Arc::new(MemoryLocationIndex::new()))];
    #[cfg(feature = "sqlite")]
    {
        // The store keeps the connection alive, so it is leaked into the test
        // rather than dropped at the end of this function.
        let store = Box::leak(Box::new(
            entity_store::sqlite::SqliteStore::open_in_memory().expect("in-memory sqlite"),
        ));
        out.push(("sqlite", Arc::new(store.location_index())));
    }
    out
}

// ---------------------------------------------------------------------------
// §5.4 — the storable-path guard the doc comment has been promising
// ---------------------------------------------------------------------------

#[test]
fn every_backend_refuses_a_malformed_storage_key() {
    // The shapes §1.4 forbids at every layer, per `path_is_storable`'s doc.
    let malformed = [
        ("empty", ""),
        ("never-match sentinel", entity_entity::NEVER_MATCH),
        ("empty segment", "/peer-x//system/tree"),
        ("control byte", "/peer-x/system/\u{0}tree"),
        ("dot segment", "/peer-x/./system"),
        ("dotdot segment", "/peer-x/../system"),
    ];
    let hash = h("v");

    for (name, index) in backends() {
        // Control first: a well-formed path binds, so a backend that refuses
        // everything cannot pass this test by refusing everything.
        index.set("/peer-x/system/tree/ok", hash);
        assert_eq!(
            index.get("/peer-x/system/tree/ok"),
            Some(hash),
            "{name}: control — a well-formed key MUST bind"
        );

        for (shape, path) in malformed {
            assert!(
                !path_is_storable(path),
                "{shape}: the predicate itself must refuse this"
            );
            index.set(path, hash);
            assert!(
                index.get(path).is_none(),
                "{name} bound a malformed storage key ({shape}: {path:?}). §5.4: *a path \
                 that canonicalizes to NEVER_MATCH MUST NOT be stored, used as a storage \
                 key, or resolved against the tree* — and this layer is the one that makes \
                 it safe when a call site forgets to tell the caller."
            );
        }
    }
}

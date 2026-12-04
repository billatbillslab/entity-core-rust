//! Shared test functions for ContentStore and LocationIndex implementations.
//!
//! Each function takes a trait object so the same test logic runs against
//! Memory, SQLite, and any future backend.

// The index rows drive the index's synchronous storage primitives (`get`, `set`,
// `list`, …), which step 5 keeps; the content rows read through `load`.
#![allow(clippy::disallowed_methods)]

use crate::{CasError, ContentStore, Header, LoadFuture, LoadResult, LocationIndex};
use entity_entity::Entity;
use entity_hash::Hash;

pub fn make_entity(type_str: &str, data_str: &str) -> Entity {
    let data = entity_ecf::to_ecf(&entity_ecf::text(data_str));
    Entity::new(type_str, data).unwrap()
}

/// A body over every store's large-body line, so a store with one answers it
/// from its cold path.
pub fn make_large_entity() -> Entity {
    Entity::new("test/large", vec![7; 100 * 1024]).unwrap()
}

/// Drives a `load` whose future is ready on its first poll — a store that
/// answers from memory or from a synchronous medium. Panics if it is not.
pub fn ready_now(f: LoadFuture<'_>) -> LoadResult {
    let mut f = f;
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(r) => r,
        std::task::Poll::Pending => panic!("this store's load was expected to be ready at once"),
    }
}

// --- ContentStore tests ---

pub fn test_content_store_put_get(cs: &dyn ContentStore) {
    let entity = make_entity("test/type", "hello");
    let hash = cs.put(entity.clone()).unwrap();
    let retrieved = ready_now(cs.load(&hash)).unwrap().unwrap();
    assert_eq!(retrieved.content_hash, entity.content_hash);
    assert_eq!(retrieved.entity_type, "test/type");
}

pub fn test_content_store_has(cs: &dyn ContentStore) {
    let entity = make_entity("test/type", "hello");
    let hash = entity.content_hash;
    assert!(!cs.has(&hash));
    cs.put(entity).unwrap();
    assert!(cs.has(&hash));
}

pub fn test_content_store_remove(cs: &dyn ContentStore) {
    let entity = make_entity("test/type", "hello");
    let hash = entity.content_hash;
    cs.put(entity).unwrap();
    assert!(cs.remove(&hash));
    assert!(!cs.has(&hash));
    assert!(!cs.remove(&hash));
}

pub fn test_content_store_len(cs: &dyn ContentStore) {
    assert_eq!(cs.len(), 0);
    assert!(cs.is_empty());
    cs.put(make_entity("test/a", "aaa")).unwrap();
    cs.put(make_entity("test/b", "bbb")).unwrap();
    assert_eq!(cs.len(), 2);
    assert!(!cs.is_empty());
}

pub fn test_content_store_get_missing(cs: &dyn ContentStore) {
    assert!(ready_now(cs.load(&Hash::zero())).unwrap().is_none());
}

pub fn test_content_store_put_overwrite(cs: &dyn ContentStore) {
    let entity = make_entity("test/type", "hello");
    cs.put(entity.clone()).unwrap();
    cs.put(entity.clone()).unwrap();
    assert_eq!(cs.len(), 1);
}

pub fn test_content_store_multiple_entities(cs: &dyn ContentStore) {
    let e1 = make_entity("test/a", "alpha");
    let e2 = make_entity("test/b", "beta");
    let e3 = make_entity("test/c", "gamma");
    let h1 = cs.put(e1).unwrap();
    let h2 = cs.put(e2).unwrap();
    let h3 = cs.put(e3).unwrap();
    assert_eq!(cs.len(), 3);
    assert!(ready_now(cs.load(&h1)).unwrap().is_some());
    assert!(ready_now(cs.load(&h2)).unwrap().is_some());
    assert!(ready_now(cs.load(&h3)).unwrap().is_some());
}

// --- LocationIndex tests ---

pub fn test_location_index_set_get(li: &dyn LocationIndex) {
    let hash = Hash::compute("test", &entity_ecf::to_ecf(&entity_ecf::text("x")));
    li.set("system/tree", hash);
    assert_eq!(li.get("system/tree"), Some(hash));
}

pub fn test_location_index_has(li: &dyn LocationIndex) {
    assert!(!li.has("system/tree"));
    let hash = Hash::compute("test", &entity_ecf::to_ecf(&entity_ecf::text("x")));
    li.set("system/tree", hash);
    assert!(li.has("system/tree"));
}

pub fn test_location_index_remove(li: &dyn LocationIndex) {
    let hash = Hash::compute("test", &entity_ecf::to_ecf(&entity_ecf::text("x")));
    li.set("system/tree", hash);
    let removed = li.remove("system/tree");
    assert_eq!(removed, Some(hash));
    assert!(!li.has("system/tree"));
    assert!(li.remove("system/tree").is_none());
}

pub fn test_location_index_get_missing(li: &dyn LocationIndex) {
    assert!(li.get("nonexistent").is_none());
}

pub fn test_location_index_overwrite(li: &dyn LocationIndex) {
    let h1 = Hash::compute("test", &entity_ecf::to_ecf(&entity_ecf::text("one")));
    let h2 = Hash::compute("test", &entity_ecf::to_ecf(&entity_ecf::text("two")));
    li.set("path", h1);
    li.set("path", h2);
    assert_eq!(li.get("path"), Some(h2));
}

pub fn test_location_index_list_prefix(li: &dyn LocationIndex) {
    let h1 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("1")));
    let h2 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("2")));
    let h3 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("3")));
    li.set("system/handler/a", h1);
    li.set("system/handler/b", h2);
    li.set("system/tree", h3);

    let entries = li.list("system/handler/");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].path, "system/handler/a");
    assert_eq!(entries[1].path, "system/handler/b");
}

pub fn test_location_index_list_all(li: &dyn LocationIndex) {
    let h1 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("1")));
    let h2 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("2")));
    li.set("a/path", h1);
    li.set("b/path", h2);

    let entries = li.list("");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].path, "a/path");
    assert_eq!(entries[1].path, "b/path");
}

// Called by the sqlite backend's rows only.
#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
pub fn test_location_index_list_empty(li: &dyn LocationIndex) {
    let entries = li.list("system/");
    assert!(entries.is_empty());
}

// Called by the sqlite backend's rows only.
#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
pub fn test_location_index_list_no_match(li: &dyn LocationIndex) {
    let hash = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("x")));
    li.set("other/path", hash);
    let entries = li.list("system/");
    assert!(entries.is_empty());
}

pub fn test_location_index_len_prefix(li: &dyn LocationIndex) {
    assert_eq!(li.len_prefix(""), 0);
    assert_eq!(li.len_prefix("system/"), 0);

    let h1 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("1")));
    let h2 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("2")));
    let h3 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("3")));
    li.set("system/handler/a", h1);
    li.set("system/handler/b", h2);
    li.set("other/path", h3);

    // Empty prefix counts everything.
    assert_eq!(li.len_prefix(""), 3);
    // Non-empty prefix counts only matches.
    assert_eq!(li.len_prefix("system/handler/"), 2);
    assert_eq!(li.len_prefix("system/"), 2);
    assert_eq!(li.len_prefix("other/"), 1);
    // Non-matching prefix returns 0.
    assert_eq!(li.len_prefix("nope/"), 0);

    // Remove updates the count.
    li.remove("system/handler/a");
    assert_eq!(li.len_prefix(""), 2);
    assert_eq!(li.len_prefix("system/handler/"), 1);
}

/// ⛔ A range bound computed by BYTE is invalid UTF-8 after a continuation
/// byte: SQLite's `list` and `len_prefix` panicked on `"x/¿"` (`C2 BF` →
/// `C2 C0`) with the connection lock held. Every prefix shape at a character
/// boundary: an answer equal to a filter over the whole index, and the index
/// still readable afterwards (a poisoned lock fails the trailing `get`).
pub fn test_location_index_prefix_at_character_boundaries(li: &dyn LocationIndex) {
    let h = |s: &str| Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text(s)));
    let paths = [
        "x/\u{bf}",
        "x/\u{bf}a",
        "x/\u{c0}",
        "x/\u{80}",
        "x/\u{7ff}z",
        "x/\u{800}",
        "x/\u{d7ff}q",
        "x/\u{e000}",
        "x/\u{ffff}",
        "x/\u{10000}",
        "x/\u{10ffff}r",
        "x/~",
        "y/",
    ];
    for p in paths {
        li.set(p, h(p));
    }
    let prefixes = [
        "x/\u{bf}",
        "x/\u{7f}",
        "x/\u{7ff}",
        "x/\u{d7ff}",
        "x/\u{ffff}",
        "x/\u{10ffff}",
        "x/",
        "x/~",
    ];
    for prefix in prefixes {
        let mut want: Vec<&str> = paths
            .iter()
            .copied()
            .filter(|p| p.starts_with(prefix))
            .collect();
        want.sort();
        let got: Vec<String> = li.list(prefix).into_iter().map(|e| e.path).collect();
        assert_eq!(got, want, "list({prefix:?})");
        assert_eq!(li.len_prefix(prefix), want.len(), "len_prefix({prefix:?})");
    }
    assert_eq!(li.get("y/"), Some(h("y/")), "the index is still readable");
}

/// Drive an index future that is ready on first poll (every in-memory and
/// SQLite form is). A form that is not is a different test.
fn ready<T>(f: crate::IndexFuture<'_, T>) -> crate::IndexResult<T> {
    let mut f = f;
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => {
            panic!("an index read this suite drives did not answer at once")
        }
    }
}

/// A-17f-3: `scan` pages reassemble to exactly `list`, at every page size, and
/// `lookup`/`probe` answer what `get`/`has` answer.
pub fn test_location_index_waiting_reads_agree_with_the_sync_reads(li: &dyn LocationIndex) {
    let h = |s: &str| Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text(s)));
    for p in [
        "a/1", "a/2", "a/3", "a/30", "a/4", "ab/1", "b/1", "a/\u{bf}",
    ] {
        li.set(p, h(p));
    }
    assert_eq!(ready(li.lookup("a/2")).unwrap(), Some(h("a/2")));
    assert_eq!(ready(li.lookup("a/9")).unwrap(), None);
    assert!(ready(li.probe("a/3")).unwrap());
    assert!(!ready(li.probe("a/")).unwrap());
    for prefix in ["a/", "", "ab/", "zz/", "a/\u{bf}"] {
        let want = li.list(prefix);
        for limit in 1..=want.len() + 1 {
            let mut got = Vec::new();
            let mut after: Option<String> = None;
            let mut pages = 0;
            loop {
                let page = ready(li.scan(prefix, after.as_deref(), limit)).unwrap();
                assert!(page.entries.len() <= limit, "a page over its limit");
                pages += 1;
                got.extend(page.entries);
                match page.next {
                    Some(n) => after = Some(n),
                    None => break,
                }
                assert!(pages <= want.len() + 1, "the cursor does not advance");
            }
            assert_eq!(got, want, "scan({prefix:?}) at limit {limit}");
        }
    }
    // A cursor below the prefix starts at the prefix; one past it ends the scan.
    let all_a: Vec<_> = li.list("a/");
    assert_eq!(ready(li.scan("a/", Some("0"), 100)).unwrap().entries, all_a);
    assert_eq!(
        ready(li.scan("a/", Some("a/\u{10ffff}"), 100)).unwrap(),
        crate::ScanPage::default()
    );
}

// --- LocationIndex CAS tests (ENTITY-CORE-PROTOCOL §3.9) ---

pub fn test_cas_swap_match_succeeds(li: &dyn LocationIndex) {
    let h1 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("v1")));
    let h2 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("v2")));
    li.set("cas/path", h1);
    assert_eq!(li.compare_and_swap("cas/path", h1, h2), Ok(()));
    assert_eq!(li.get("cas/path"), Some(h2));
}

pub fn test_cas_swap_mismatch_returns_actual(li: &dyn LocationIndex) {
    let h1 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("v1")));
    let h2 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("v2")));
    let h3 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("v3")));
    li.set("cas/path", h1);
    assert_eq!(
        li.compare_and_swap("cas/path", h2, h3),
        Err(CasError::Mismatch(h1))
    );
    // Binding unchanged after failed CAS
    assert_eq!(li.get("cas/path"), Some(h1));
}

pub fn test_cas_swap_missing_returns_not_found(li: &dyn LocationIndex) {
    let h1 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("v1")));
    let h2 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("v2")));
    assert_eq!(
        li.compare_and_swap("cas/missing", h1, h2),
        Err(CasError::NotFound)
    );
}

pub fn test_cas_remove_match_succeeds(li: &dyn LocationIndex) {
    let h1 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("v1")));
    li.set("cas/path", h1);
    assert_eq!(li.compare_and_remove("cas/path", h1), Ok(h1));
    assert!(li.get("cas/path").is_none());
}

pub fn test_cas_remove_mismatch_returns_actual(li: &dyn LocationIndex) {
    let h1 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("v1")));
    let h2 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("v2")));
    li.set("cas/path", h1);
    assert_eq!(
        li.compare_and_remove("cas/path", h2),
        Err(CasError::Mismatch(h1))
    );
    assert_eq!(li.get("cas/path"), Some(h1));
}

pub fn test_cas_remove_missing_returns_not_found(li: &dyn LocationIndex) {
    let h1 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("v1")));
    assert_eq!(
        li.compare_and_remove("cas/missing", h1),
        Err(CasError::NotFound)
    );
}

// --- The read contract (K-45): `load` answers every held body, `header` answers
// without one. Run on every implementation, each with its own executor. ---

/// `load` answers exactly what was put, small or large, and `Ok(None)` for what
/// is not held — never `Err` for absence.
pub fn test_content_store_load_answers_what_was_put(
    cs: &dyn ContentStore,
    drive: &dyn Fn(LoadFuture<'_>) -> LoadResult,
) {
    let small = make_entity("test/type", "small");
    let large = make_large_entity();
    let hs = cs.put(small.clone()).unwrap();
    let hl = cs.put(large.clone()).unwrap();
    assert_eq!(drive(cs.load(&hs)).unwrap(), Some(small));
    assert_eq!(drive(cs.load(&hl)).unwrap(), Some(large));
    let missing = make_entity("test/type", "never-put").content_hash;
    assert_eq!(drive(cs.load(&missing)).unwrap(), None);
}

/// `header` is the body's type and size, for every held body, and `None` for
/// what is not held.
pub fn test_content_store_header_answers_for_every_held_body(cs: &dyn ContentStore) {
    let small = make_entity("test/type", "small");
    let large = make_large_entity();
    let hs = cs.put(small.clone()).unwrap();
    let hl = cs.put(large.clone()).unwrap();
    assert_eq!(cs.header(&hs), Some(Header::of(&small)));
    assert_eq!(cs.header(&hl), Some(Header::of(&large)));
    let missing = make_entity("test/type", "never-put").content_hash;
    assert_eq!(cs.header(&missing), None);
}

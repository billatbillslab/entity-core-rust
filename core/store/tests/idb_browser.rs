//! Real-browser tests for the IndexedDB backend (`wasm-idb-persist`).
//!
//! These CANNOT run on native or in a non-browser WASM context — they need a
//! live IndexedDB. Run with a browser-driving harness, e.g.:
//!
//! ```text
//! wasm-pack test --headless --firefox \
//!     core/store --features wasm-idb-persist --test idb_browser
//! ```
//!
//! (or `--chrome`). Native `cargo test` skips this file entirely — the
//! `#![cfg(...)]` gate compiles it to nothing off-target.
//!
//! Covers the three properties the egui Engine-Proof Gate blocks on:
//! 1. round-trip / survives-reopen,
//! 2. crash-window (only the unflushed writes are lost),
//! 3. checkpoint durability (a checkpointed write survives an immediate reopen,
//!    no debounce elapsed),
//!
//! plus CAS-against-mirror correctness and burst coalescing.

#![cfg(all(
    target_arch = "wasm32",
    feature = "wasm-idb-persist",
    feature = "testing"
))]

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::idb::IdbStore;
use entity_store::{ContentStore, LocationIndex};
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

// Distinct DB name per test so runs don't contaminate each other. (IndexedDB
// persists across a test session.)
fn db_name(test: &str) -> String {
    format!("entity-idb-test-{test}")
}

fn entity(label: &str) -> Entity {
    Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text(label))).unwrap()
}

const PEER: &str = "testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn path(suffix: &str) -> String {
    format!("/{PEER}/{suffix}")
}

/// 1. Round-trip / survives-reopen: write a spread → checkpoint → drop →
///    reopen the same DB → the mirror replays and every read matches.
#[wasm_bindgen_test]
async fn round_trip_survives_reopen() {
    let name = db_name("round-trip");
    // Fresh start: delete any residue from a prior run by writing a known set.
    let store = IdbStore::open(&name).await.expect("open");
    let cp = store.checkpoint();
    let (cs, li) = store.into_parts();

    let mut hashes = Vec::new();
    for i in 0..16 {
        let e = entity(&format!("entity-{i}"));
        let h = cs.put(e).unwrap();
        li.set(&path(&format!("e/{i}")), h);
        hashes.push(h);
    }
    cp.checkpoint().await.expect("checkpoint");

    // Drop the runtime stores; reopen a fresh handle on the same DB.
    drop(cs);
    drop(li);
    drop(cp);

    let store2 = IdbStore::open(&name).await.expect("reopen");
    let (cs2, li2) = store2.into_parts();
    for (i, h) in hashes.iter().enumerate() {
        let got = cs2.get(h).expect("entity replayed");
        assert_eq!(
            got.data,
            entity(&format!("entity-{i}")).data,
            "entity {i} byte-identical after reopen"
        );
        assert_eq!(
            li2.get(&path(&format!("e/{i}"))),
            Some(*h),
            "location {i} replayed"
        );
    }
}

/// 2. Crash-window: enqueue writes, do NOT checkpoint, and read durable state
///    through a second connection BEFORE the debounce fires → the unflushed
///    writes are the only thing missing, nothing is corrupted. This proves the
///    loss boundary is exactly the unflushed window (an abrupt page kill stops
///    all JS, so the debounce timer never fires — the same state a second
///    connection observes here).
#[wasm_bindgen_test]
async fn crash_window_loses_only_unflushed() {
    let name = db_name("crash-window");

    // Phase 1: a durable, checkpointed baseline.
    let store = IdbStore::open(&name).await.expect("open");
    let cp = store.checkpoint();
    let (cs, li) = store.into_parts();
    let durable = cs.put(entity("durable")).unwrap();
    li.set(&path("durable"), durable);
    cp.checkpoint().await.expect("checkpoint baseline");

    // Phase 2: enqueue more writes but DO NOT checkpoint and DO NOT await the
    // debounce. These are the "in the unflushed window" writes.
    let volatile = cs.put(entity("volatile")).unwrap();
    li.set(&path("volatile"), volatile);
    assert!(
        cp.health().pending_count > 0,
        "writes are pending, not durable"
    );

    // Observe durable state via a second connection, immediately (no 250ms wait).
    let store2 = IdbStore::open(&name).await.expect("reopen");
    let (cs2, li2) = store2.into_parts();
    assert!(cs2.has(&durable), "checkpointed entity survived");
    assert_eq!(
        li2.get(&path("durable")),
        Some(durable),
        "checkpointed binding survived"
    );
    assert!(!cs2.has(&volatile), "unflushed entity is the only loss");
    assert_eq!(
        li2.get(&path("volatile")),
        None,
        "unflushed binding is the only loss"
    );
}

/// 3. Checkpoint durability: put → checkpoint().await → immediate reopen (no
///    debounce elapsed) → the write IS present. This is the property
///    delete-correctness rides on: identity-op durability does not depend on the
///    debounce timer.
#[wasm_bindgen_test]
async fn checkpoint_makes_write_durable_without_debounce() {
    let name = db_name("checkpoint");
    let store = IdbStore::open(&name).await.expect("open");
    let cp = store.checkpoint();
    let (cs, li) = store.into_parts();

    let h = cs.put(entity("identity-op")).unwrap();
    li.set(&path("identity"), h);
    cp.checkpoint().await.expect("checkpoint");
    assert_eq!(
        cp.health().pending_count,
        0,
        "nothing pending after checkpoint"
    );

    // Immediate reopen — far less than the 250ms debounce.
    let store2 = IdbStore::open(&name).await.expect("reopen");
    let (cs2, li2) = store2.into_parts();
    assert!(
        cs2.has(&h),
        "checkpointed write durable without waiting for debounce"
    );
    assert_eq!(li2.get(&path("identity")), Some(h));
}

/// Delete durability (the BUG-A shape): a checkpointed delete must NOT come back
/// on reopen.
#[wasm_bindgen_test]
async fn checkpointed_delete_stays_deleted() {
    let name = db_name("delete");
    let store = IdbStore::open(&name).await.expect("open");
    let cp = store.checkpoint();
    let (cs, li) = store.into_parts();

    let h = cs.put(entity("doomed")).unwrap();
    li.set(&path("doomed"), h);
    cp.checkpoint().await.expect("checkpoint create");

    // Delete + checkpoint (the delete-peer discipline).
    assert!(cs.remove(&h));
    assert_eq!(li.remove(&path("doomed")), Some(h));
    cp.checkpoint().await.expect("checkpoint delete");

    let store2 = IdbStore::open(&name).await.expect("reopen");
    let (cs2, li2) = store2.into_parts();
    assert!(!cs2.has(&h), "deleted entity does not resurrect");
    assert_eq!(
        li2.get(&path("doomed")),
        None,
        "deleted binding does not resurrect"
    );
}

/// CAS resolves against the sync mirror and the resulting binding is durable.
#[wasm_bindgen_test]
async fn cas_against_mirror_then_durable() {
    let name = db_name("cas");
    let store = IdbStore::open(&name).await.expect("open");
    let cp = store.checkpoint();
    let (cs, li) = store.into_parts();

    let h1 = cs.put(entity("v1")).unwrap();
    let h2 = cs.put(entity("v2")).unwrap();
    let p = path("cas");

    // create
    li.compare_and_create(&p, h1).expect("create on empty");
    assert!(
        li.compare_and_create(&p, h2).is_err(),
        "create on occupied fails"
    );
    // swap with wrong expected
    assert!(
        li.compare_and_swap(&p, h2, h1).is_err(),
        "swap mismatch fails"
    );
    // swap with right expected
    li.compare_and_swap(&p, h1, h2).expect("swap match");
    cp.checkpoint().await.expect("checkpoint");

    let store2 = IdbStore::open(&name).await.expect("reopen");
    let (_cs2, li2) = store2.into_parts();
    assert_eq!(li2.get(&p), Some(h2), "final CAS value durable");
}

/// Burst coalescing: many same-key writes collapse to the final value. Observed
/// property: after a burst + checkpoint, the reopened store has exactly one
/// entry for the path and it holds the last write (last-write-wins).
#[wasm_bindgen_test]
async fn burst_coalesces_to_last_write() {
    let name = db_name("coalesce");
    let store = IdbStore::open(&name).await.expect("open");
    let cp = store.checkpoint();
    let (cs, li) = store.into_parts();

    let p = path("hot");
    let mut last = Hash::zero();
    for i in 0..50 {
        let h = cs.put(entity(&format!("rev-{i}"))).unwrap();
        li.set(&p, h);
        last = h;
    }
    cp.checkpoint().await.expect("checkpoint");

    let store2 = IdbStore::open(&name).await.expect("reopen");
    let (_cs2, li2) = store2.into_parts();
    assert_eq!(li2.get(&p), Some(last), "coalesced to last write");
    assert_eq!(
        li2.len_prefix(&path("hot")),
        1,
        "exactly one binding for the hot path"
    );
}

// ---------------------------------------------------------------------------
// Large bodies on disk (`DESIGN-2026-11-15-b`; B-153 P2c-2)
// ---------------------------------------------------------------------------

use entity_store::idb::{testing, IdbOptions};

/// A body well over the 64 KiB line, distinct per `fill`.
fn large(fill: u8) -> Entity {
    Entity::new(
        "test/large",
        entity_ecf::to_ecf(&entity_ecf::bytes(vec![fill; 100 * 1024])),
    )
    .unwrap()
}

async fn open_with(name: &str, cache_bytes: u64, line: usize) -> IdbStore {
    IdbStore::open_with(
        name,
        IdbOptions {
            large_body_bytes: line,
            cache_bytes,
        },
    )
    .await
    .expect("open")
}

const LINE: usize = entity_store::LARGE_BODY_BYTES;
const MIB: u64 = 1024 * 1024;

/// After a reopen a large body is held and NOT in memory: `has`/`header`
/// answer, a sync `get` is counted (and `None` with nothing cached), `load`
/// reads it from disk, and the next `load` is a cache hit.
#[wasm_bindgen_test]
async fn a_large_body_is_held_on_disk_and_loaded() {
    let name = db_name("large-held");
    let (s, l) = (entity("small-one"), large(1));
    {
        let store = open_with(&name, 32 * MIB, LINE).await;
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        cs.put(s.clone()).unwrap();
        cs.put(l.clone()).unwrap();
        cp.checkpoint().await.expect("checkpoint");
    }

    let store = open_with(&name, 32 * MIB, LINE).await;
    let report = store.boot_report();
    assert_eq!(
        (report.headers_read, report.headers_built),
        (2, 0),
        "{report:?}"
    );
    let cp = store.checkpoint();
    let (cs, _li) = store.into_parts();

    let h = cp.health();
    assert_eq!(h.held_large_count, 1);
    assert_eq!(
        h.resident_large_bytes, 0,
        "no large body in memory after a boot"
    );
    assert!(cs.has(&l.content_hash));
    assert_eq!(
        cs.header(&l.content_hash).unwrap().size,
        l.data.len() as u64
    );
    assert_eq!(
        cs.get(&s.content_hash).unwrap().data,
        s.data,
        "small: always resident"
    );

    assert!(
        cs.get(&l.content_hash).is_none(),
        "a cold large body is not served sync"
    );
    let h = cp.health();
    assert_eq!((h.sync_large_gets, h.cold_misses), (1, 1));

    assert_eq!(cs.load(&l.content_hash).await.unwrap().data, l.data);
    assert_eq!(cp.health().disk_reads, 1);
    assert_eq!(cs.load(&l.content_hash).await.unwrap().data, l.data);
    let h = cp.health();
    assert_eq!(
        (h.disk_reads, h.cache_hits),
        (1, 1),
        "the second load is cached"
    );

    // Served from the cache now, and STILL counted: the gate must not depend
    // on what the cache happened to hold.
    assert!(cs.get(&l.content_hash).is_some());
    let h = cp.health();
    assert_eq!((h.sync_large_gets, h.cold_misses), (2, 1));
}

/// Until its write is on disk, a large body is the only copy: `get` answers it
/// and nothing is counted. After the checkpoint it leaves memory (cache 0).
#[wasm_bindgen_test]
async fn a_queued_large_body_is_served_until_it_is_on_disk() {
    let name = db_name("large-queued");
    let store = open_with(&name, 0, LINE).await;
    let cp = store.checkpoint();
    let (cs, _li) = store.into_parts();
    let l = large(2);
    cs.put(l.clone()).unwrap();
    assert!(
        cs.get(&l.content_hash).is_some(),
        "queued: the only copy, served"
    );
    assert_eq!(cp.health().sync_large_gets, 0);
    assert!(cp.health().resident_large_bytes > 0);

    cp.checkpoint().await.expect("checkpoint");
    assert_eq!(
        cp.health().resident_large_bytes,
        0,
        "on disk: out of memory"
    );
    assert!(cs.get(&l.content_hash).is_none());
    assert_eq!(cp.health().sync_large_gets, 1);
    assert_eq!(cs.load(&l.content_hash).await.unwrap().data, l.data);
}

/// The cutover: a profile with no header index (written before it existed) is
/// indexed once, at the next boot, and not again.
#[wasm_bindgen_test]
async fn an_existing_profile_is_indexed_once() {
    let name = db_name("cutover");
    let (s, l) = (entity("small-cut"), large(3));
    {
        let store = open_with(&name, 32 * MIB, LINE).await;
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        cs.put(s.clone()).unwrap();
        cs.put(l.clone()).unwrap();
        cp.checkpoint().await.expect("checkpoint");
    }
    testing::clear_index(&name).await.expect("clear index");

    let store = open_with(&name, 32 * MIB, LINE).await;
    let report = store.boot_report();
    assert_eq!(
        (report.headers_read, report.headers_built),
        (0, 2),
        "{report:?}"
    );
    let (cs, _li) = store.into_parts();
    assert_eq!(cs.get(&s.content_hash).unwrap().data, s.data);
    assert_eq!(cs.load(&l.content_hash).await.unwrap().data, l.data);

    let report = open_with(&name, 32 * MIB, LINE).await.boot_report();
    assert_eq!(
        (report.headers_read, report.headers_built),
        (2, 0),
        "{report:?}"
    );
}

/// A rollback window: an older build added one entity and removed another in
/// `entities` alone. The next boot indexes the first and drops the second.
#[wasm_bindgen_test]
async fn writes_by_a_build_without_the_index_are_reconciled() {
    let name = db_name("rollback-window");
    let (gone, kept, added) = (entity("small-gone"), large(4), large(5));
    {
        let store = open_with(&name, 32 * MIB, LINE).await;
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        cs.put(gone.clone()).unwrap();
        cs.put(kept.clone()).unwrap();
        cp.checkpoint().await.expect("checkpoint");
    }
    testing::put_entity_without_index(&name, &added)
        .await
        .expect("old put");
    testing::delete_entity_without_index(&name, &gone.content_hash)
        .await
        .expect("old delete");

    let store = open_with(&name, 32 * MIB, LINE).await;
    let report = store.boot_report();
    assert_eq!(
        (
            report.headers_read,
            report.headers_built,
            report.orphans_removed
        ),
        (1, 1, 1),
        "{report:?}"
    );
    let (cs, _li) = store.into_parts();
    assert!(
        !cs.has(&gone.content_hash),
        "removed by the old build: gone"
    );
    assert!(cs.has(&added.content_hash), "added by the old build: held");
    assert_eq!(cs.load(&added.content_hash).await.unwrap().data, added.data);
    assert_eq!(cs.len(), 2);
}

/// A removed large body is removed from disk and from the index.
#[wasm_bindgen_test]
async fn a_removed_large_body_stays_removed() {
    let name = db_name("large-removed");
    let l = large(6);
    {
        let store = open_with(&name, 32 * MIB, LINE).await;
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        cs.put(l.clone()).unwrap();
        cp.checkpoint().await.expect("checkpoint");
        assert!(cs.remove(&l.content_hash));
        assert!(!cs.has(&l.content_hash));
        cp.checkpoint().await.expect("checkpoint");
    }
    let store = open_with(&name, 32 * MIB, LINE).await;
    let report = store.boot_report();
    assert_eq!(
        (report.headers_read, report.orphans_removed),
        (0, 0),
        "{report:?}"
    );
    let (cs, _li) = store.into_parts();
    assert!(!cs.has(&l.content_hash));
    assert!(cs.load(&l.content_hash).await.is_none());
}

/// The cache holds no more than its bound, evicting the least recently used.
#[wasm_bindgen_test]
async fn the_cache_is_bounded() {
    let name = db_name("cache-bound");
    let limit = 150 * 1024;
    let store = open_with(&name, limit, LINE).await;
    let cp = store.checkpoint();
    let (cs, _li) = store.into_parts();
    let (a, b) = (large(7), large(8));
    cs.put(a.clone()).unwrap();
    cs.put(b.clone()).unwrap();
    cp.checkpoint().await.expect("checkpoint");
    let h = cp.health();
    assert!(h.cache_bytes <= limit, "{h:?}");
    assert!(
        h.cache_evictions >= 1,
        "two 100 KiB bodies cannot share 150 KiB: {h:?}"
    );

    assert_eq!(cs.load(&a.content_hash).await.unwrap().data, a.data);
    assert_eq!(cs.load(&b.content_hash).await.unwrap().data, b.data);
    let h = cp.health();
    assert!(h.cache_bytes <= limit, "{h:?}");
    assert!(h.resident_large_bytes <= limit, "{h:?}");
}

/// The line is configuration and can move between boots: a body indexed as
/// large is rebuilt as small (resident, inline) when the line rises over it.
#[wasm_bindgen_test]
async fn moving_the_line_rebuilds_what_it_moved_over() {
    let name = db_name("line-moved");
    let l = large(9);
    {
        let store = open_with(&name, 32 * MIB, LINE).await;
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        cs.put(l.clone()).unwrap();
        cp.checkpoint().await.expect("checkpoint");
    }
    let store = open_with(&name, 32 * MIB, 4 * LINE).await;
    let report = store.boot_report();
    assert_eq!(
        (report.headers_read, report.headers_built),
        (0, 1),
        "{report:?}"
    );
    let cp = store.checkpoint();
    let (cs, _li) = store.into_parts();
    assert_eq!(
        cs.get(&l.content_hash).unwrap().data,
        l.data,
        "small now: resident"
    );
    assert_eq!(cp.health().sync_large_gets, 0);
}

// ---------------------------------------------------------------------------
// The index is derived: it never fails a boot, never holds up a save
// (AUDIT of P2c-2, 2026-11-15)
// ---------------------------------------------------------------------------

/// Index writes fail while this lives; dropped (a test ending, or panicking), they
/// stop failing, so one red test cannot poison the next.
struct IndexWritesFail;

impl IndexWritesFail {
    fn on() -> Self {
        testing::fail_index_writes(true);
        Self
    }
}

impl Drop for IndexWritesFail {
    fn drop(&mut self) {
        testing::fail_index_writes(false);
    }
}

/// ⛔ A full disk on the cutover — the first boot of an existing profile writes a
/// header for every entity — must not fail the open. It did, and a failed open
/// boots the profile EMPTY and unsaved; on every boot after, too. Now what was
/// read is used, the index is not written this session, the session still saves,
/// and the next boot builds what did not land.
#[wasm_bindgen_test]
async fn a_failing_index_write_at_boot_does_not_fail_the_open() {
    let name = db_name("index-write-fails-at-boot");
    let (s, l) = (entity("cutover-small"), large(7));
    testing::put_entity_without_index(&name, &s).await.unwrap();
    testing::put_entity_without_index(&name, &l).await.unwrap();
    let after = entity("written-after-the-failed-cutover");
    {
        let fail = IndexWritesFail::on();
        let store = IdbStore::open_with(
            &name,
            IdbOptions {
                large_body_bytes: LINE,
                cache_bytes: 0,
            },
        )
        .await
        .expect("a failing index write must not fail the open");
        drop(fail);
        let report = store.boot_report();
        assert!(report.index_stopped, "{report:?}");
        assert!(!report.index_unavailable, "{report:?}");
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        let h = cp.health();
        assert!(h.index_stopped);
        assert_eq!(h.held_large_count, 1, "the large body stays on disk");
        assert_eq!(cs.get(&s.content_hash).unwrap().data, s.data);
        assert_eq!(cs.load(&l.content_hash).await.unwrap().data, l.data);
        cs.put(after.clone()).unwrap();
        cp.checkpoint().await.expect("the session still saves");
        assert_eq!(
            cp.health().index_pending,
            0,
            "nothing is queued for an index not written"
        );
    }
    let store = open_with(&name, 0, LINE).await;
    let report = store.boot_report();
    assert!(!report.index_stopped, "{report:?}");
    assert_eq!(
        report.headers_built, 3,
        "the next boot builds what did not land: {report:?}"
    );
    let (cs, _li) = store.into_parts();
    assert!(cs.has(&after.content_hash));
    assert_eq!(cs.load(&l.content_hash).await.unwrap().data, l.data);
}

/// An index that opens and cannot be read (here: no `headers` store) is the
/// fallback, every body in memory as before the index existed — never a failed
/// open.
#[wasm_bindgen_test]
async fn an_unreadable_index_falls_back_to_memory() {
    let name = db_name("index-unreadable");
    let (s, l) = (entity("fallback-small"), large(8));
    {
        let store = open_with(&name, 0, LINE).await;
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        cs.put(s.clone()).unwrap();
        cs.put(l.clone()).unwrap();
        cp.checkpoint().await.expect("checkpoint");
    }
    testing::break_index(&name).await.expect("break the index");
    let store = IdbStore::open_with(
        &name,
        IdbOptions {
            large_body_bytes: LINE,
            cache_bytes: 0,
        },
    )
    .await
    .expect("an unreadable index must not fail the open");
    assert!(store.boot_report().index_unavailable);
    let cp = store.checkpoint();
    let (cs, _li) = store.into_parts();
    assert!(cp.health().index_unavailable);
    assert_eq!(
        cs.get(&l.content_hash).unwrap().data,
        l.data,
        "resident, as before the index"
    );
    assert_eq!(cs.get(&s.content_hash).unwrap().data, s.data);
}

/// ⛔ An index that keeps failing mid-session (a dead connection, a full disk) is
/// given up for the session: entity writes keep landing at once, and nothing
/// accumulates. It used to keep every record written since — small bodies inline,
/// a second copy — retried for ever.
#[wasm_bindgen_test]
async fn a_failing_index_mid_session_is_given_up_and_never_holds_up_saving() {
    let name = db_name("index-fails-mid-session");
    let written: Vec<Entity> = (0..10)
        .map(|i| entity(&format!("mid-session-{i}")))
        .collect();
    {
        let store = open_with(&name, 0, LINE).await;
        let cp = store.checkpoint();
        let (cs, li) = store.into_parts();
        let _fail = IndexWritesFail::on();
        for (i, e) in written.iter().enumerate() {
            let h = cs.put(e.clone()).unwrap();
            li.set(&path(&format!("mid/{i}")), h);
            let t0 = js_sys::Date::now();
            cp.checkpoint()
                .await
                .expect("entity writes land while the index fails");
            let took = js_sys::Date::now() - t0;
            assert!(
                took < 2000.0,
                "checkpoint {i} waited {took} ms behind the index"
            );
        }
        let h = cp.health();
        assert!(h.index_stopped, "{h:?}");
        assert_eq!(h.index_pending, 0, "{h:?}");
        assert_eq!(h.index_pending_bytes, 0, "{h:?}");
        assert!(
            !h.index_unavailable,
            "large bodies are still on disk, not all resident"
        );
    }
    let store = open_with(&name, 0, LINE).await;
    assert_eq!(store.boot_report().headers_built, 10);
    let (cs, li) = store.into_parts();
    for (i, e) in written.iter().enumerate() {
        assert!(cs.has(&e.content_hash));
        assert_eq!(li.get(&path(&format!("mid/{i}"))), Some(e.content_hash));
    }
}

/// ⛔ A large body the store holds and cannot find on disk is counted, and
/// forgotten, so `has` stops claiming it and a fetch repairs it. It used to be
/// `None` from `load` for ever while `has` said held, and a re-put was a no-op.
#[wasm_bindgen_test]
async fn a_large_body_missing_from_disk_is_counted_forgotten_and_repaired_by_a_put() {
    let name = db_name("large-missing");
    let l = large(9);
    let store = open_with(&name, 0, LINE).await;
    let cp = store.checkpoint();
    let (cs, _li) = store.into_parts();
    cs.put(l.clone()).unwrap();
    cp.checkpoint().await.expect("checkpoint");
    testing::delete_entity_without_index(&name, &l.content_hash)
        .await
        .unwrap();
    assert!(cs.load(&l.content_hash).await.is_none());
    assert_eq!(cp.health().disk_read_errors, 1);
    assert!(
        !cs.has(&l.content_hash),
        "a body that is not on disk is not held"
    );
    cs.put(l.clone()).unwrap();
    cp.checkpoint().await.expect("checkpoint");
    assert_eq!(
        cs.load(&l.content_hash).await.unwrap().data,
        l.data,
        "the put repaired it"
    );
}

/// An unchanged write queues nothing: a re-put of a held small body, a same-hash
/// location set, a same-hash CAS. The kernel re-seeds ~750 such values at every
/// boot, and each was a queued write.
#[wasm_bindgen_test]
async fn an_unchanged_write_is_not_queued() {
    let name = db_name("unchanged-write");
    let (s, t) = (entity("unchanged"), entity("changed"));
    let store = open_with(&name, 0, LINE).await;
    let cp = store.checkpoint();
    let (cs, li) = store.into_parts();
    cs.put(s.clone()).unwrap();
    cs.put(t.clone()).unwrap();
    li.set(&path("same"), s.content_hash);
    cp.checkpoint().await.expect("checkpoint");
    cs.put(s.clone()).unwrap();
    li.set(&path("same"), s.content_hash);
    li.compare_and_swap(&path("same"), s.content_hash, s.content_hash)
        .unwrap();
    assert_eq!(
        cp.health().pending_count,
        0,
        "an unchanged write was queued"
    );
    li.set(&path("same"), t.content_hash);
    assert_eq!(
        cp.health().pending_count,
        1,
        "a changed write must be queued"
    );
    cp.checkpoint().await.expect("checkpoint");
}

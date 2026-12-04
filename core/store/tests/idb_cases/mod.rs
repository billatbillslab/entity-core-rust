//! Real-browser tests for the IndexedDB backend (`wasm-idb-persist`) — the
//! cases, run in TWO scopes: on a page (`idb_browser.rs`) and in a dedicated
//! worker (`idb_worker_browser.rs`), because the Worker arm is to run this same
//! store (`entity-browser-rust` `DESIGN-2026-11-16-b` §3). Each entry point
//! sets its scope with `wasm_bindgen_test_configure!`, which may appear once per
//! test binary — hence the split.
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
        let got = cs2.load(h).await.unwrap().expect("entity replayed");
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

/// 2. Crash-window: a write the page has not waited for is seen by a second
///    connection **whole or not at all** — its entity and its binding together
///    — and the checkpointed baseline always survives.
///
///    ⚠ Until `DESIGN-2026-11-16-b` §12 step 1 this case held a 250 ms debounce
///    open and asserted the write was MISSING. The debounce is gone (group
///    commit: the write is the next transaction, at the next microtask), so
///    which of the two a reopen sees is a race, and the property worth pinning
///    is the atomicity. The real loss boundary — a killed process mid-commit —
///    is gate 9, which a page cannot test from inside itself.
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

    // Phase 2: enqueue more writes and do NOT wait for them.
    let volatile = cs.put(entity("volatile")).unwrap();
    li.set(&path("volatile"), volatile);
    assert!(
        cp.health().pending_count > 0,
        "queued, not yet on disk, at the moment of the write"
    );

    // Observe durable state via a second connection, at once.
    let store2 = IdbStore::open(&name).await.expect("reopen");
    let (cs2, li2) = store2.into_parts();
    assert!(cs2.has(&durable), "checkpointed entity survived");
    assert_eq!(
        li2.get(&path("durable")),
        Some(durable),
        "checkpointed binding survived"
    );
    assert_eq!(
        cs2.has(&volatile),
        li2.get(&path("volatile")) == Some(volatile),
        "the unwaited write is whole or absent — never an entity without its binding"
    );
}

/// Gate 8's engine half (`DESIGN-2026-11-16-b` §7, §11 R5): the transaction
/// that carries a write is `durability: "strict"`, so its `complete` — what
/// `checkpoint` and `durable_through` resolve on — means flushed to disk.
#[wasm_bindgen_test]
async fn every_batch_is_committed_strict() {
    let name = db_name("strict");
    let store = IdbStore::open(&name).await.expect("open");
    let cp = store.checkpoint();
    let (cs, li) = store.into_parts();
    let h = cs.put(entity("strict")).unwrap();
    li.set(&path("strict"), h);
    cp.checkpoint().await.expect("checkpoint");
    assert_eq!(
        entity_store::idb::testing::last_batch_durability().as_deref(),
        Some("strict")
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
// Every body on disk, one bounded cache (`DESIGN-2026-11-15-b`; B-153 P2c-2;
// step 5 (e): no size line)
// ---------------------------------------------------------------------------

use entity_store::idb::{testing, IdbOptions};

/// A 100 KiB body, distinct per `fill`: over the line the build before step
/// 5 (e) had, so a fixture of what that build wrote holds it without an
/// inline copy.
fn large(fill: u8) -> Entity {
    Entity::new(
        "test/large",
        entity_ecf::to_ecf(&entity_ecf::bytes(vec![fill; 100 * 1024])),
    )
    .unwrap()
}

async fn open_with(name: &str, cache_bytes: u64) -> IdbStore {
    IdbStore::open_with(
        name,
        IdbOptions {
            cache_bytes,
            unsaved_limit_bytes: None,
        },
    )
    .await
    .expect("open")
}

/// The line the build before step 5 (e) wrote inline bodies under: what its
/// profiles carry, for the fixtures that write one. No build has it since.
const EARLIER_LINE: usize = 64 * 1024;
const MIB: u64 = 1024 * 1024;

/// ⛔ Step 5 (e): after a reopen **no body is in memory, small or large**:
/// `has`/`header` answer from the index, `load` reads each from disk, and the
/// next `load` is a cache hit. A small one was resident from boot, for good,
/// under the 64 KiB line.
#[wasm_bindgen_test]
async fn every_body_is_held_on_disk_and_loaded() {
    let name = db_name("large-held");
    let (s, l) = (entity("small-one"), large(1));
    {
        let store = open_with(&name, 32 * MIB).await;
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        cs.put(s.clone()).unwrap();
        cs.put(l.clone()).unwrap();
        cp.checkpoint().await.expect("checkpoint");
    }

    let store = open_with(&name, 32 * MIB).await;
    let report = store.boot_report();
    assert_eq!(
        (report.headers_read, report.headers_built),
        (2, 0),
        "{report:?}"
    );
    let cp = store.checkpoint();
    let (cs, _li) = store.into_parts();

    let h = cp.health();
    assert_eq!(h.held_count, 2);
    assert_eq!(h.resident_bytes, 0, "no body in memory after a boot: {h:?}");
    assert!(cs.has(&s.content_hash) && cs.has(&l.content_hash));
    assert_eq!(
        cs.header(&l.content_hash).unwrap().size,
        l.data.len() as u64
    );
    assert_eq!(
        cs.header(&s.content_hash).unwrap().size,
        s.data.len() as u64
    );
    assert_eq!(cp.health().disk_reads, 0, "a header is not a read");
    assert_eq!(
        cs.load(&s.content_hash).await.unwrap().unwrap().data,
        s.data
    );
    assert_eq!(
        cp.health().disk_reads,
        1,
        "the small body was resident from boot"
    );

    assert_eq!(
        cs.load(&l.content_hash).await.unwrap().unwrap().data,
        l.data
    );
    assert_eq!(cp.health().disk_reads, 2);
    assert_eq!(
        cs.load(&l.content_hash).await.unwrap().unwrap().data,
        l.data
    );
    assert_eq!(
        cs.load(&s.content_hash).await.unwrap().unwrap().data,
        s.data
    );
    let h = cp.health();
    assert_eq!(
        (h.disk_reads, h.cache_hits),
        (2, 2),
        "the second loads are cached"
    );
}

/// ⛔ K-69: **a body read through `load_uncached` after a reopen is not
/// resident afterwards**, under a cache that would hold it. The query rebuild
/// reads every body that way at boot; through `load` a reload kept them all
/// (browser-rust: a ~3.5 MB file, resident 6 157 → 3 534 761). `load` is the
/// control: the same body, the same store, kept.
#[wasm_bindgen_test]
async fn a_read_that_keeps_nothing_leaves_a_reopened_store_cold() {
    let name = format!("{}-{}", db_name("uncached-read"), js_sys::Math::random());
    let l = large(9);
    {
        let store = open_with(&name, 32 * MIB).await;
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        cs.put(l.clone()).unwrap();
        cp.checkpoint().await.expect("checkpoint");
    }
    let store = open_with(&name, 32 * MIB).await;
    let cp = store.checkpoint();
    let (cs, _li) = store.into_parts();
    assert_eq!(cp.health().resident_bytes, 0, "a boot reads no body");
    assert_eq!(
        cs.load_uncached(&l.content_hash)
            .await
            .unwrap()
            .unwrap()
            .data,
        l.data
    );
    let h = cp.health();
    assert_eq!(h.disk_reads, 1);
    assert_eq!(h.resident_bytes, 0, "the read kept the body: {h:?}");
    assert_eq!(
        cs.load_uncached(&l.content_hash)
            .await
            .unwrap()
            .unwrap()
            .data,
        l.data
    );
    assert_eq!(cp.health().disk_reads, 2, "nothing was kept");
    assert_eq!(
        cs.load(&l.content_hash).await.unwrap().unwrap().data,
        l.data
    );
    assert!(
        cp.health().resident_bytes >= l.data.len() as u64,
        "control: `load` keeps it"
    );
}

/// Until its write is on disk, a body is the only copy, served from memory.
/// After the checkpoint it leaves memory (cache 0) and `load` reads it — the
/// small one as the large one.
#[wasm_bindgen_test]
async fn a_queued_body_is_served_until_it_is_on_disk() {
    let name = db_name("large-queued");
    let store = open_with(&name, 0).await;
    let cp = store.checkpoint();
    let (cs, _li) = store.into_parts();
    let l = large(2);
    cs.put(l.clone()).unwrap();
    assert!(
        matches!(cs.load(&l.content_hash).await, Ok(Some(_))),
        "queued: the only copy, served"
    );
    assert!(cp.health().resident_bytes > 0);
    // Pending once: the queued body is the write (it is encoded into the
    // transaction when the batch is written, never held encoded beside it),
    // plus its header record — type and size, no body.
    let pending = cp.health().pending_bytes;
    let body = l.data.len() as u64;
    assert!(
        (body..body + 64).contains(&pending),
        "{pending} pending for a {body}-byte body: a second copy?"
    );

    let s = entity("queued-small");
    cs.put(s.clone()).unwrap();
    assert_eq!(
        cs.load(&s.content_hash).await.unwrap().unwrap().data,
        s.data,
        "queued: the only copy, served"
    );

    cp.checkpoint().await.expect("checkpoint");
    assert_eq!(cp.health().pending_bytes, 0);
    assert_eq!(cp.health().resident_bytes, 0, "on disk: out of memory");
    assert_eq!(
        cs.load(&l.content_hash).await.unwrap().unwrap().data,
        l.data
    );
    assert_eq!(
        cs.load(&s.content_hash).await.unwrap().unwrap().data,
        s.data
    );
    assert_eq!(cp.health().disk_reads, 2, "both read back from disk");
}

/// Every header gone (damage): the next boot rebuilds them once, and not again.
#[wasm_bindgen_test]
async fn an_existing_profile_is_indexed_once() {
    let name = db_name("cutover");
    let (s, l) = (entity("small-cut"), large(3));
    {
        let store = open_with(&name, 32 * MIB).await;
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        cs.put(s.clone()).unwrap();
        cs.put(l.clone()).unwrap();
        cp.checkpoint().await.expect("checkpoint");
    }
    testing::clear_index(&name).await.expect("clear index");

    let store = open_with(&name, 32 * MIB).await;
    let report = store.boot_report();
    assert_eq!(
        (report.headers_read, report.headers_built),
        (0, 2),
        "{report:?}"
    );
    let (cs, _li) = store.into_parts();
    assert_eq!(
        cs.load(&s.content_hash).await.unwrap().unwrap().data,
        s.data
    );
    assert_eq!(
        cs.load(&l.content_hash).await.unwrap().unwrap().data,
        l.data
    );

    let report = open_with(&name, 32 * MIB).await.boot_report();
    assert_eq!(
        (report.headers_read, report.headers_built),
        (2, 0),
        "{report:?}"
    );
}

/// Damage in `entities` alone — one entity added without its header, another
/// removed with its header left. The next boot builds the first and drops the second.
#[wasm_bindgen_test]
async fn writes_by_a_build_without_the_index_are_reconciled() {
    let name = db_name("rollback-window");
    let (gone, kept, added) = (entity("small-gone"), large(4), large(5));
    {
        let store = open_with(&name, 32 * MIB).await;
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

    let store = open_with(&name, 32 * MIB).await;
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
    assert_eq!(
        cs.load(&added.content_hash).await.unwrap().unwrap().data,
        added.data
    );
    assert_eq!(cs.len(), 2);
}

/// A removed body is removed from disk and from the index.
#[wasm_bindgen_test]
async fn a_removed_large_body_stays_removed() {
    let name = db_name("large-removed");
    let l = large(6);
    {
        let store = open_with(&name, 32 * MIB).await;
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        cs.put(l.clone()).unwrap();
        cp.checkpoint().await.expect("checkpoint");
        assert!(cs.remove(&l.content_hash));
        assert!(!cs.has(&l.content_hash));
        cp.checkpoint().await.expect("checkpoint");
    }
    let store = open_with(&name, 32 * MIB).await;
    let report = store.boot_report();
    assert_eq!(
        (report.headers_read, report.orphans_removed),
        (0, 0),
        "{report:?}"
    );
    let (cs, _li) = store.into_parts();
    assert!(!cs.has(&l.content_hash));
    assert!(cs.load(&l.content_hash).await.unwrap().is_none());
}

/// The cache holds no more than its bound, evicting the least recently used —
/// the one bound on bodies in memory once they are on disk.
#[wasm_bindgen_test]
async fn the_cache_is_bounded() {
    let name = db_name("cache-bound");
    let limit = 150 * 1024;
    let store = open_with(&name, limit).await;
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

    assert_eq!(
        cs.load(&a.content_hash).await.unwrap().unwrap().data,
        a.data
    );
    assert_eq!(
        cs.load(&b.content_hash).await.unwrap().unwrap().data,
        b.data
    );
    let h = cp.health();
    assert!(h.cache_bytes <= limit, "{h:?}");
    assert!(h.resident_bytes <= limit, "{h:?}");
}

/// Gate 5 on the real engine: with a bound on bytes not yet on disk, a put
/// past it is refused `Full` (never dropped, never held), an async writer waits
/// for `room` and is answered by the commit, and what was admitted lands.
#[wasm_bindgen_test]
async fn the_unsaved_bound_refuses_past_it_and_room_waits_for_the_disk() {
    let name = db_name("unsaved-bound");
    let limit = 250 * 1024;
    let store = IdbStore::open_with(
        &name,
        IdbOptions {
            cache_bytes: 0,
            unsaved_limit_bytes: Some(limit),
        },
    )
    .await
    .expect("open");
    let cp = store.checkpoint();
    let (cs, _li) = store.into_parts();
    // No yield between them: the drain cannot run, so the queue only grows.
    let (mut admitted, mut refused) = (Vec::new(), Vec::new());
    for fill in 0..5u8 {
        let e = large(fill);
        match cs.put(e.clone()) {
            Ok(_) => admitted.push(e),
            Err(entity_store::StoreError::Full(_)) => refused.push(e),
            Err(e) => panic!("{e}"),
        }
        assert!(cp.health().unsaved_bytes <= limit, "{:?}", cp.health());
    }
    assert_eq!(
        admitted.len(),
        2,
        "two 100 KiB bodies fit 250 KiB, a third does not"
    );
    assert_eq!(cp.health().unsaved_refused, 3);
    for e in &refused {
        assert!(!cs.has(&e.content_hash), "refused is not held");
    }
    cp.room().await.expect("the disk takes them: room");
    assert!(cp.health().unsaved_bytes <= limit / 2, "{:?}", cp.health());
    cp.checkpoint().await.expect("checkpoint");
    for e in &admitted {
        assert_eq!(
            cs.load(&e.content_hash).await.unwrap().unwrap().data,
            e.data
        );
    }
    cs.put(refused[0].clone())
        .expect("room again: a retry writes it");
}

/// ⛔ **On-disk compatibility** (step 5 (e)): a profile as the build before
/// wrote it — every small body's header record carrying the body INLINE —
/// opens with every header read and none rebuilt, and every body reads back,
/// **from `entities`, never from the inline copy**: a byte flipped in one is
/// not what `load` answers, and the record is not rewritten (no migration).
#[wasm_bindgen_test]
async fn a_profile_written_with_inline_headers_opens_and_every_body_reads_back() {
    let name = db_name("inline-headers-profile");
    let small: Vec<Entity> = (0..3).map(|i| entity(&format!("inline-{i}"))).collect();
    let l = large(9);
    let all: Vec<Entity> = small.iter().chain([&l]).cloned().collect();
    {
        let store = open_with(&name, 32 * MIB).await;
        let cp = store.checkpoint();
        let (cs, li) = store.into_parts();
        for (i, e) in all.iter().enumerate() {
            cs.put(e.clone()).unwrap();
            li.set(&path(&format!("inline/{i}")), e.content_hash);
        }
        cp.checkpoint().await.expect("checkpoint");
    }
    for e in &all {
        assert_eq!(
            testing::raw_header(&name, &e.content_hash).await.unwrap(),
            Some(testing::earlier_header_record(e, 0)),
            "this build writes no inline body"
        );
        testing::write_inline_header(&name, e, EARLIER_LINE)
            .await
            .unwrap();
    }
    testing::flip_header_byte(&name, &small[0].content_hash)
        .await
        .unwrap();
    let rewritten = testing::raw_header(&name, &small[1].content_hash)
        .await
        .unwrap();
    assert_eq!(
        rewritten,
        Some(testing::earlier_header_record(&small[1], EARLIER_LINE)),
        "fixture: the record carries the body inline"
    );

    let store = open_with(&name, 0).await;
    let report = store.boot_report();
    assert_eq!(
        (
            report.headers_read,
            report.headers_built,
            report.orphans_removed
        ),
        (4, 0, 0),
        "every earlier record is usable as it is: {report:?}"
    );
    let cp = store.checkpoint();
    let (cs, li) = store.into_parts();
    assert_eq!(cp.health().resident_bytes, 0, "no inline body was kept");
    for (i, e) in all.iter().enumerate() {
        assert_eq!(li.get(&path(&format!("inline/{i}"))), Some(e.content_hash));
        assert_eq!(
            cs.header(&e.content_hash),
            Some(entity_store::Header::of(e))
        );
        assert_eq!(
            cs.load(&e.content_hash).await.unwrap().as_ref(),
            Some(e),
            "body {i} reads back whole"
        );
    }
    assert_eq!(
        cp.health().disk_reads,
        all.len() as u64,
        "every body was read from `entities`, none from its inline copy"
    );
    assert_eq!(
        testing::raw_header(&name, &small[1].content_hash)
            .await
            .unwrap(),
        rewritten,
        "nothing migrated the record"
    );
}

// ---------------------------------------------------------------------------
// The index is derived: it never fails a boot, never holds up a save
// (AUDIT of P2c-2, 2026-11-15)
// ---------------------------------------------------------------------------

/// Boot repair writes fail while this lives; dropped (a test ending, or
/// panicking), they stop failing, so one red test cannot poison the next.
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

/// ⛔ A full disk while the boot repairs headers must not fail the open — a
/// failed open boots the profile EMPTY and unsaved. What was read is used, the
/// session still saves, and the next boot repairs what did not land.
#[wasm_bindgen_test]
async fn a_failing_repair_write_at_boot_does_not_fail_the_open() {
    let name = db_name("repair-write-fails-at-boot");
    let (s, l) = (entity("repair-small"), large(7));
    testing::put_entity_without_index(&name, &s).await.unwrap();
    testing::put_entity_without_index(&name, &l).await.unwrap();
    let after = entity("written-after-the-failed-repair");
    {
        let fail = IndexWritesFail::on();
        let store = IdbStore::open_with(
            &name,
            IdbOptions {
                cache_bytes: 0,
                unsaved_limit_bytes: None,
            },
        )
        .await
        .expect("a failing repair write must not fail the open");
        drop(fail);
        let report = store.boot_report();
        assert!(report.repair_failed, "{report:?}");
        assert!(!report.index_unavailable, "{report:?}");
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        assert_eq!(
            (cp.health().held_count, cp.health().resident_bytes),
            (2, 0),
            "both bodies stay on disk"
        );
        assert_eq!(
            cs.load(&s.content_hash).await.unwrap().unwrap().data,
            s.data
        );
        assert_eq!(
            cs.load(&l.content_hash).await.unwrap().unwrap().data,
            l.data
        );
        cs.put(after.clone()).unwrap();
        cp.checkpoint().await.expect("the session still saves");
    }
    let store = open_with(&name, 0).await;
    let report = store.boot_report();
    assert!(!report.repair_failed, "{report:?}");
    assert_eq!(
        (report.headers_read, report.headers_built),
        (1, 2),
        "the written one has its header; the next boot builds the two that did not land: {report:?}"
    );
    let (cs, _li) = store.into_parts();
    assert!(cs.has(&after.content_hash));
    assert_eq!(
        cs.load(&l.content_hash).await.unwrap().unwrap().data,
        l.data
    );
}

/// The headers' read fails while this lives.
struct HeadersReadFails;

impl HeadersReadFails {
    fn on() -> Self {
        testing::fail_headers_read(true);
        Self
    }
}

impl Drop for HeadersReadFails {
    fn drop(&mut self) {
        testing::fail_headers_read(false);
    }
}

/// ⛔ `B-153` H4: a boot that cannot read the headers still keeps the bodies
/// on disk — every entity read a batch at a time, held as a header only — and
/// still writes a header with every entity, so the next boot reads them all.
/// It used to `getAll` every body into memory.
#[wasm_bindgen_test]
async fn a_boot_that_cannot_read_the_headers_keeps_large_bodies_on_disk() {
    let name = db_name("headers-unreadable");
    let (s, l) = (entity("no-headers-small"), large(10));
    {
        let store = open_with(&name, 0).await;
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        cs.put(s.clone()).unwrap();
        cs.put(l.clone()).unwrap();
        cp.checkpoint().await.expect("checkpoint");
    }
    let after = entity("written-without-reading-the-headers");
    {
        let fail = HeadersReadFails::on();
        let store = open_with(&name, 0).await;
        drop(fail);
        assert!(store.boot_report().index_unavailable);
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        let h = cp.health();
        assert!(h.index_unavailable, "{h:?}");
        assert_eq!(h.held_count, 2, "{h:?}");
        assert_eq!(h.resident_bytes, 0, "a body was read into memory: {h:?}");
        assert_eq!(
            cs.load(&l.content_hash).await.unwrap().unwrap().data,
            l.data
        );
        assert_eq!(
            cs.load(&s.content_hash).await.unwrap().unwrap().data,
            s.data
        );
        cs.put(after.clone()).unwrap();
        cp.checkpoint().await.expect("the session still saves");
    }
    let report = open_with(&name, 0).await.boot_report();
    assert!(!report.index_unavailable, "{report:?}");
    assert_eq!(
        (report.headers_read, report.headers_built),
        (3, 0),
        "every header, the one written meanwhile included: {report:?}"
    );
}

/// Gate 11's store half (`entity-browser-rust` `DESIGN-2026-11-16-b` §4): a
/// profile exactly as a version 1 build left it — two databases, and one
/// small and one large entity its index never recorded — opens as ONE
/// database at version 2, carries the v1 headers across instead of re-reading
/// every body, deletes the v1 database, and every file and location reads back.
#[wasm_bindgen_test]
async fn a_v1_profile_upgrades_to_one_database_and_everything_reads_back() {
    use entity_store::idb::{index_db_name, stored_version, IDB_VERSION};
    let name = db_name("v1-upgrade");
    let indexed: Vec<Entity> = vec![entity("v1-a"), entity("v1-b"), large(20), large(21)];
    let unindexed = vec![entity("v1-unindexed"), large(22)];
    let all: Vec<Entity> = indexed.iter().chain(&unindexed).cloned().collect();
    let locations: Vec<(String, Hash)> = all
        .iter()
        .enumerate()
        .map(|(i, e)| (path(&format!("v1/{i}")), e.content_hash))
        .collect();
    testing::write_v1_profile(&name, &all, &indexed, &locations, EARLIER_LINE)
        .await
        .expect("a v1 profile");
    assert_eq!(stored_version(&name).await.unwrap(), Some(1));

    let store = open_with(&name, 0).await;
    let report = store.boot_report();
    assert_eq!(report.carried_from_v1, 4, "{report:?}");
    assert_eq!(
        (
            report.headers_read,
            report.headers_built,
            report.orphans_removed
        ),
        (4, 2, 0),
        "carried, not rebuilt — only what v1 lacked is read: {report:?}"
    );
    let cp = store.checkpoint();
    let (cs, li) = store.into_parts();
    assert_eq!(
        (cp.health().held_count, cp.health().resident_bytes),
        (6, 0),
        "every v1 body on disk, the inline ones too"
    );
    for (e, (p, h)) in all.iter().zip(&locations) {
        assert_eq!(li.get(p), Some(*h));
        assert_eq!(
            cs.load(&e.content_hash).await.unwrap().unwrap().data,
            e.data
        );
    }
    assert_eq!(stored_version(&name).await.unwrap(), Some(IDB_VERSION));
    assert_eq!(
        stored_version(&index_db_name(&name)).await.unwrap(),
        None,
        "the v1 header database is gone"
    );
    drop((cs, li, cp));

    let report = open_with(&name, 0).await.boot_report();
    assert_eq!(
        (
            report.headers_read,
            report.headers_built,
            report.carried_from_v1
        ),
        (6, 0, 0),
        "{report:?}"
    );
}

/// ⛔ W-B4: the carry writes the v1 headers inside the upgrade, and a quota
/// abort of it aborts the whole upgrade — which, retried the same way, failed
/// EVERY boot, and a failed open boots the profile empty. The headers are
/// derived: the upgrade goes ahead without them and the boot rebuilds them.
#[wasm_bindgen_test]
async fn an_upgrade_that_cannot_carry_the_v1_headers_upgrades_without_them() {
    use entity_store::idb::{stored_version, IDB_VERSION};
    let name = db_name("v1-upgrade-no-carry");
    let all: Vec<Entity> = vec![entity("nc-a"), large(30), entity("nc-b")];
    let locations: Vec<(String, Hash)> = all
        .iter()
        .enumerate()
        .map(|(i, e)| (path(&format!("nc/{i}")), e.content_hash))
        .collect();
    testing::write_v1_profile(&name, &all, &all, &locations, EARLIER_LINE)
        .await
        .expect("a v1 profile");
    // Reset before anything can panic: a wasm panic does not unwind, so a
    // guard's Drop would never run and the hook would fail the next test.
    testing::abort_upgrade_carry(true);
    let opened = IdbStore::open_with(
        &name,
        IdbOptions {
            cache_bytes: 0,
            unsaved_limit_bytes: None,
        },
    )
    .await;
    testing::abort_upgrade_carry(false);
    let store = opened.expect("open");
    let report = store.boot_report();
    assert_eq!(report.carried_from_v1, 0, "{report:?}");
    assert_eq!(report.headers_built, all.len(), "rebuilt: {report:?}");
    let (cs, li) = store.into_parts();
    for (e, (p, h)) in all.iter().zip(&locations) {
        assert_eq!(li.get(p), Some(*h));
        assert_eq!(
            cs.load(&e.content_hash).await.unwrap().unwrap().data,
            e.data
        );
    }
    assert_eq!(stored_version(&name).await.unwrap(), Some(IDB_VERSION));
}

/// The live heap, counted at the allocator: what is allocated now, and the most
/// it has been since [`reset_peak`]. The heap's SIZE cannot answer this — it
/// only grows, and a step that fits in space an earlier step freed shows +0
/// (the first cut of the 200 MiB gate passed with its bound set to zero).
mod live_heap {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    static IN_USE: AtomicUsize = AtomicUsize::new(0);
    static PEAK: AtomicUsize = AtomicUsize::new(0);

    struct Counting;

    fn grew(by: usize) {
        let now = IN_USE.fetch_add(by, Relaxed) + by;
        PEAK.fetch_max(now, Relaxed);
    }

    // SAFETY: every call is forwarded to `System` unchanged; only counts are kept.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let p = unsafe { System.alloc(layout) };
            if !p.is_null() {
                grew(layout.size());
            }
            p
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            let p = unsafe { System.alloc_zeroed(layout) };
            if !p.is_null() {
                grew(layout.size());
            }
            p
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) };
            IN_USE.fetch_sub(layout.size(), Relaxed);
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let p = unsafe { System.realloc(ptr, layout, new_size) };
            if !p.is_null() {
                IN_USE.fetch_sub(layout.size(), Relaxed);
                grew(new_size);
            }
            p
        }
    }

    #[global_allocator]
    static COUNTING: Counting = Counting;

    pub fn in_use() -> u64 {
        IN_USE.load(Relaxed) as u64
    }

    /// Start a new high-water mark from what is allocated now.
    pub fn reset_peak() {
        PEAK.store(IN_USE.load(Relaxed), Relaxed);
    }

    pub fn peak() -> u64 {
        PEAK.load(Relaxed) as u64
    }
}

/// Gate 11's bounded-memory run (`entity-browser-rust` `DESIGN-2026-11-16-b`
/// §7): a v1 profile with **200 MiB** of large bodies — 90 its index recorded,
/// 10 it did not — upgrades to one database, and every file reads back, with
/// the LIVE heap's peak above where it started bounded by a figure that does
/// not scale with the profile (counted at the allocator, [`live_heap`]). The
/// fixture is written 20 MiB at a time, so it never holds the profile either.
///
/// Measured (Firefox, page and worker): upgrade +37 KiB, read-back +6 MiB (one
/// body, its decode, the expected copy). Red with the upgrade copying each
/// scanned body into wasm (+2 MiB) and with the read-back keeping them (+204
/// MiB). ⚠ The wasm heap only — what IndexedDB hands back lives in the JS heap
/// until it is copied in, and this does not count it.
#[wasm_bindgen_test]
async fn a_200_mib_v1_profile_upgrades_with_bounded_memory_and_every_file_reads_back() {
    use entity_store::idb::{index_db_name, stored_version, IDB_VERSION};
    const BODY: usize = 2 * 1024 * 1024;
    const FILES: usize = 100;
    const UNINDEXED_FROM: usize = 90;
    const BATCH: usize = 10;
    // The upgrade holds headers and keys, never a body.
    const UPGRADE_BOUND: u64 = MIB;
    // One file at a time: its body, its decode and the expected copy.
    const READ_BOUND: u64 = 8 * MIB;
    let name = db_name("v1-upgrade-200mib");
    let body = |i: usize| {
        let mut b = vec![(i % 251) as u8; BODY];
        b[..8].copy_from_slice(&(i as u64).to_le_bytes());
        Entity::new("test/large", entity_ecf::to_ecf(&entity_ecf::bytes(b))).unwrap()
    };
    let mut hashes = Vec::with_capacity(FILES);
    for start in (0..FILES).step_by(BATCH) {
        let batch: Vec<Entity> = (start..start + BATCH).map(body).collect();
        let indexed: Vec<Entity> = batch
            .iter()
            .enumerate()
            .filter(|(j, _)| start + j < UNINDEXED_FROM)
            .map(|(_, e)| e.clone())
            .collect();
        let locations: Vec<(String, Hash)> = batch
            .iter()
            .enumerate()
            .map(|(j, e)| (path(&format!("v1-200/{}", start + j)), e.content_hash))
            .collect();
        testing::write_v1_profile(&name, &batch, &indexed, &locations, EARLIER_LINE)
            .await
            .expect("a v1 batch");
        hashes.extend(batch.iter().map(|e| e.content_hash));
    }
    assert_eq!(stored_version(&name).await.unwrap(), Some(1));

    let start = live_heap::in_use();
    live_heap::reset_peak();
    let store = open_with(&name, 0).await;
    let upgrade_peak = live_heap::peak() - start;
    let report = store.boot_report();
    assert_eq!(report.carried_from_v1, UNINDEXED_FROM, "{report:?}");
    assert_eq!(report.headers_built, FILES - UNINDEXED_FROM, "{report:?}");
    let cp = store.checkpoint();
    let (cs, li) = store.into_parts();
    let h = cp.health();
    assert_eq!(h.held_count, FILES, "{h:?}");
    assert_eq!(
        h.resident_bytes, 0,
        "no body in memory after the upgrade: {h:?}"
    );
    let read_start = live_heap::in_use();
    live_heap::reset_peak();
    for (i, hash) in hashes.iter().enumerate() {
        assert_eq!(li.get(&path(&format!("v1-200/{i}"))), Some(*hash));
        let e = cs.load(hash).await.unwrap().expect("every file reads back");
        assert_eq!(e.content_hash, *hash);
        assert_eq!(e.data, body(i).data, "file {i} reads back whole");
    }
    let read_peak = live_heap::peak() - read_start;
    let summary = format!(
        "gate 11 (200 MiB): live heap {} KiB at the start; upgrade peak +{} KiB; read-back peak +{} KiB",
        start / 1024,
        upgrade_peak / 1024,
        read_peak / 1024
    );
    wasm_bindgen_test::console_log!("{summary}");
    assert!(
        upgrade_peak <= UPGRADE_BOUND,
        "{summary} (upgrade bound {} MiB)",
        UPGRADE_BOUND / MIB
    );
    assert!(
        read_peak <= READ_BOUND,
        "{summary} (read-back bound {} MiB)",
        READ_BOUND / MIB
    );
    assert_eq!(stored_version(&name).await.unwrap(), Some(IDB_VERSION));
    assert_eq!(stored_version(&index_db_name(&name)).await.unwrap(), None);
}

/// §8 q3: an upgrade is exclusive. A tab of the old build holding the v1
/// database open closes on `versionchange` and the upgrade goes through —
/// it does not wait for ever.
#[wasm_bindgen_test]
async fn an_old_tab_holding_the_v1_database_steps_aside_for_the_upgrade() {
    let name = db_name("v1-held-by-another-tab");
    let e = entity("held");
    testing::write_v1_profile(
        &name,
        std::slice::from_ref(&e),
        std::slice::from_ref(&e),
        &[],
        EARLIER_LINE,
    )
    .await
    .expect("a v1 profile");
    let held = testing::hold_v1_connection(&name).await.expect("old tab");
    let store = open_with(&name, 0).await;
    let (cs, _li) = store.into_parts();
    assert_eq!(
        cs.load(&e.content_hash).await.unwrap().unwrap().data,
        e.data
    );
    drop(held);
}

/// Gate 4's inline half (§11 R2), re-taken for step 5 (e): a flipped byte in
/// an inline copy an earlier build wrote is never served under its hash — the
/// copy is not read at all; the body comes from `entities`, re-hashed.
#[wasm_bindgen_test]
async fn an_inline_copy_that_does_not_rehash_is_never_served() {
    let name = db_name("inline-flipped");
    let s = entity("inline-flipped-small");
    {
        let store = open_with(&name, 0).await;
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        cs.put(s.clone()).unwrap();
        cp.checkpoint().await.expect("checkpoint");
    }
    testing::write_inline_header(&name, &s, EARLIER_LINE)
        .await
        .expect("an earlier build's record");
    testing::flip_header_byte(&name, &s.content_hash)
        .await
        .expect("flip");
    let store = open_with(&name, 0).await;
    let report = store.boot_report();
    assert_eq!(
        (report.headers_read, report.headers_built),
        (1, 0),
        "{report:?}"
    );
    let cp = store.checkpoint();
    let (cs, _li) = store.into_parts();
    assert_eq!(
        cs.load(&s.content_hash).await.unwrap().unwrap().data,
        s.data,
        "the true bytes"
    );
    assert_eq!(cp.health().disk_reads, 1, "read from `entities`");
}

/// ⛔ A large body the store holds and cannot find on disk is counted, and
/// forgotten, so `has` stops claiming it and a fetch repairs it. It used to be
/// `None` from `load` for ever while `has` said held, and a re-put was a no-op.
#[wasm_bindgen_test]
async fn a_large_body_missing_from_disk_is_counted_forgotten_and_repaired_by_a_put() {
    let name = db_name("large-missing");
    let l = large(9);
    let store = open_with(&name, 0).await;
    let cp = store.checkpoint();
    let (cs, _li) = store.into_parts();
    cs.put(l.clone()).unwrap();
    cp.checkpoint().await.expect("checkpoint");
    testing::delete_entity_without_index(&name, &l.content_hash)
        .await
        .unwrap();
    assert!(cs.load(&l.content_hash).await.unwrap().is_none());
    assert_eq!(cp.health().disk_read_errors, 1);
    assert!(
        !cs.has(&l.content_hash),
        "a body that is not on disk is not held"
    );
    cs.put(l.clone()).unwrap();
    cp.checkpoint().await.expect("checkpoint");
    assert_eq!(
        cs.load(&l.content_hash).await.unwrap().unwrap().data,
        l.data,
        "the put repaired it"
    );
}

/// A record that does not DECODE at boot is quarantined, not skipped (audit
/// (h) low): skipped, it was in no index, so `remove` could not delete it and
/// a fetch could not replace it. Kept, never served, `remove` deletes it.
#[wasm_bindgen_test]
async fn a_record_that_does_not_decode_is_quarantined_and_remove_deletes_it() {
    let name = db_name("undecodable");
    let s = entity("undecodable-small");
    {
        let store = open_with(&name, 0).await;
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        cs.put(s.clone()).unwrap();
        cp.checkpoint().await.expect("checkpoint");
    }
    testing::truncate_entity(&name, &s.content_hash)
        .await
        .unwrap();
    testing::clear_index(&name).await.unwrap(); // read from `entities` at boot

    let store = open_with(&name, 0).await;
    let cp = store.checkpoint();
    let (cs, _li) = store.into_parts();
    assert!(!cs.has(&s.content_hash), "not claimed");
    assert!(cs.load(&s.content_hash).await.is_err(), "Err, not absence");
    assert_eq!(cp.health().quarantined, 1);
    assert!(
        testing::raw_entity(&name, &s.content_hash)
            .await
            .unwrap()
            .is_some(),
        "kept"
    );

    assert!(
        cs.remove(&s.content_hash),
        "a quarantined record is removable"
    );
    cp.checkpoint().await.expect("checkpoint");
    assert_eq!(cp.health().quarantined, 0);
    assert!(
        testing::raw_entity(&name, &s.content_hash)
            .await
            .unwrap()
            .is_none(),
        "remove deleted it from disk"
    );
}

/// Gate 4 on the real engine (`DESIGN-2026-11-16-b` §1): a body whose bytes on
/// disk do not re-hash is quarantined — `load` is `Err`, the bytes stay, `has`
/// is false — and a `put` of the true bytes repairs it. Since step 5 (e) a
/// small one is judged the same way, when it is read: a boot reads no body.
#[wasm_bindgen_test]
async fn bytes_that_do_not_rehash_are_quarantined_not_deleted_and_a_put_repairs_them() {
    let name = db_name("quarantine");
    let (s, l) = (entity("quarantined-small"), large(30));
    {
        let store = open_with(&name, 0).await;
        let cp = store.checkpoint();
        let (cs, _li) = store.into_parts();
        cs.put(s.clone()).unwrap();
        cs.put(l.clone()).unwrap();
        cp.checkpoint().await.expect("checkpoint");
    }
    testing::flip_entity_byte(&name, &l.content_hash)
        .await
        .unwrap();
    testing::flip_entity_byte(&name, &s.content_hash)
        .await
        .unwrap();
    testing::clear_index(&name).await.unwrap(); // the small one is read from `entities`
    let bad_large = testing::raw_entity(&name, &l.content_hash).await.unwrap();

    let store = open_with(&name, 0).await;
    let cp = store.checkpoint();
    let (cs, _li) = store.into_parts();
    for e in [&s, &l] {
        assert!(cs.has(&e.content_hash), "not judged until it is read");
        assert!(cs.load(&e.content_hash).await.is_err(), "Err, not absence");
        assert!(!cs.has(&e.content_hash), "quarantined: not claimed");
    }
    assert_eq!(cp.health().quarantined, 2);
    assert_eq!(
        testing::raw_entity(&name, &l.content_hash).await.unwrap(),
        bad_large,
        "the bytes are kept"
    );
    assert!(testing::raw_entity(&name, &s.content_hash)
        .await
        .unwrap()
        .is_some());

    cs.put(s.clone()).unwrap();
    cs.put(l.clone()).unwrap();
    cp.checkpoint().await.expect("checkpoint");
    assert_eq!(cp.health().quarantined, 0);
    assert_eq!(
        cs.load(&l.content_hash).await.unwrap().unwrap().data,
        l.data
    );
    drop((cs, cp));
    let (cs, _li) = open_with(&name, 0).await.into_parts();
    assert_eq!(
        cs.load(&s.content_hash).await.unwrap().unwrap().data,
        s.data,
        "repaired on disk"
    );
    assert_eq!(
        cs.load(&l.content_hash).await.unwrap().unwrap().data,
        l.data
    );
}

/// An unchanged write queues nothing: a re-put of a held small body, a same-hash
/// location set, a same-hash CAS. The kernel re-seeds ~750 such values at every
/// boot, and each was a queued write.
#[wasm_bindgen_test]
async fn an_unchanged_write_is_not_queued() {
    let name = db_name("unchanged-write");
    let (s, t) = (entity("unchanged"), entity("changed"));
    let store = open_with(&name, 0).await;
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

/// ⭐ Step 6 on IndexedDB: `health().index_bytes` is the index — each
/// header's hash, size and type, each binding's path and hash — and a boot
/// that reads the same headers and bindings reports the same number.
#[wasm_bindgen_test]
async fn the_index_bytes_are_the_headers_and_bindings_and_a_boot_reports_the_same() {
    let name = db_name("index-bytes");
    let (a, b) = (entity("indexed-a"), large(41));
    let header = |e: &Entity| 33 + 8 + e.entity_type.len() as u64;
    let want = header(&a) + header(&b) + path("a").len() as u64 + 33;
    {
        let store = open_with(&name, 0).await;
        let cp = store.checkpoint();
        let (cs, li) = store.into_parts();
        cs.put(a.clone()).unwrap();
        cs.put(b.clone()).unwrap();
        li.set(&path("a"), a.content_hash);
        cp.checkpoint().await.expect("checkpoint");
        assert_eq!(cp.health().index_bytes, want);
    }
    let store = open_with(&name, 0).await;
    assert_eq!(
        store.checkpoint().health().index_bytes,
        want,
        "the boot's index"
    );
}

/// A database no other case has used: the suite's cases each assume an empty store.
fn fresh_name() -> String {
    thread_local! {
        static NEXT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }
    let n = NEXT.with(|c| {
        c.set(c.get() + 1);
        c.get()
    });
    db_name(&format!("suite-{}-{n}", js_sys::Date::now() as u64))
}

/// ⛔ **The contract suite on IndexedDB** (`PLAN-2026-11-18-a` §0, step 5
/// (e)): every case of `entity_store::test_suite`'s closed lists, each on a
/// fresh database — with nothing cached, so a kept body's every read is
/// IndexedDB's, and with the default cache. A backend is done when it passes
/// this; until step 5 (e) only Memory and SQLite ran it.
#[wasm_bindgen_test]
async fn the_shared_suite_runs_on_indexeddb() {
    for cache in [0, 32 * MIB] {
        entity_store::test_suite::run_content_cases(|| async move {
            open_with(&fresh_name(), cache).await.into_parts().0
        })
        .await;
        entity_store::test_suite::run_index_cases(|| async move {
            open_with(&fresh_name(), cache).await.into_parts().1
        })
        .await;
    }
}

/// Open `name` at `version` with the raw factory — what a NEWER build's store
/// does to a profile — and close it.
async fn open_raw_at(name: &str, version: u32) {
    use wasm_bindgen::JsCast;
    let factory: web_sys::IdbFactory = js_sys::Reflect::get(&js_sys::global(), &"indexedDB".into())
        .expect("indexedDB")
        .unchecked_into();
    let req = factory.open_with_u32(name, version).expect("open");
    let (r, d) = (req.clone(), req.clone());
    let done = js_sys::Promise::new(&mut |resolve, reject| {
        r.set_onsuccess(Some(&resolve));
        d.set_onerror(Some(&reject));
    });
    wasm_bindgen_futures::JsFuture::from(done)
        .await
        .expect("raw open");
    let db: web_sys::IdbDatabase = req.result().expect("result").unchecked_into();
    db.close();
}

/// Gate 12's store half (`entity-browser-rust` `DESIGN-2026-11-16-b` §4):
/// `stored_version` tells a build that a profile is NEWER than it reads —
/// before anything opens it — and changes nothing: a missing database stays
/// missing, a newer one stays at its version.
#[wasm_bindgen_test]
async fn stored_version_reads_without_creating_or_upgrading() {
    use entity_store::idb::{stored_version, IDB_VERSION};
    let missing = db_name("version-missing");
    assert_eq!(stored_version(&missing).await.expect("probe"), None);
    assert_eq!(
        stored_version(&missing).await.expect("probe"),
        None,
        "the probe created nothing"
    );

    let ours = db_name("version-ours");
    drop(IdbStore::open(&ours).await.expect("open"));
    assert_eq!(
        stored_version(&ours).await.expect("probe"),
        Some(IDB_VERSION)
    );

    let newer = db_name("version-newer");
    open_raw_at(&newer, IDB_VERSION + 1).await;
    assert_eq!(
        stored_version(&newer).await.expect("probe"),
        Some(IDB_VERSION + 1)
    );
    assert!(
        IdbStore::open(&newer).await.is_err(),
        "this build cannot open it — VersionError"
    );
    assert_eq!(
        stored_version(&newer).await.expect("probe"),
        Some(IDB_VERSION + 1),
        "and nothing moved it"
    );
}

//! Real-browser tests for the OPFS backend (`wasm-persist`), the Worker arm's store.
//!
//! `FileSystemSyncAccessHandle` exists only in a dedicated worker, so this file runs
//! in one (`run_in_dedicated_worker`); `idb_browser.rs` runs on a page. `make
//! test-browser` runs both. Native `cargo test` compiles this file to nothing.
//!
//! "Reopen" is a restart: a second `OpfsStore::open` of the same root replays the
//! journal from disk, as the next boot does. Since step 5 (e) the store is
//! write-behind on the shared core, so a block that writes and then lets the
//! store go [`close`]s it: saved (`checkpoint`), then dropped, which releases
//! the journals for the reopen.

// Test code reads the index with its synchronous reads, which step 5 keeps.
#![allow(clippy::disallowed_methods)]
#![cfg(all(target_arch = "wasm32", feature = "wasm-persist", feature = "testing"))]

use entity_entity::Entity;
use entity_store::opfs::{OpfsContentStore, OpfsLocationIndex, OpfsOptions, OpfsStore};
use entity_store::{ContentStore, LocationIndex};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::*;
use web_sys::{
    FileSystemDirectoryHandle, FileSystemFileHandle, FileSystemGetDirectoryOptions,
    FileSystemGetFileOptions, FileSystemReadWriteOptions, FileSystemSyncAccessHandle,
};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

const PEER: &str = "testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// What a test's "large" body is built over: small, so it is cheap. No store
/// has a line (step 5 (e)); the 64 KiB one the build before had is
/// [`EARLIER_LINE`].
const LINE: usize = 1024;

/// The line under which the build before step 5 (e) kept a body in memory:
/// a fixture of what that build wrote holds bodies on both sides of it.
const EARLIER_LINE: usize = 64 * 1024;

fn path(suffix: &str) -> String {
    format!("/{PEER}/{suffix}")
}

fn entity(label: &str) -> Entity {
    Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text(label))).unwrap()
}

/// An entity whose body is `len` bytes longer than [`entity`]'s.
fn large(label: &str, len: usize) -> Entity {
    let mut text = label.to_string();
    text.push_str(&"x".repeat(len));
    entity(&text)
}

/// A store root unique to one test, so a run never reads another test's journal.
fn root(test: &str) -> String {
    format!("entity-opfs-test/{test}-{}", js_sys::Date::now() as u64)
}

/// Open `root` with nothing cached: every read of a saved body goes to the
/// journal, so a row sees the medium's answer.
async fn open(root: &str) -> (OpfsContentStore, OpfsLocationIndex) {
    open_cached(root, 0).await
}

async fn open_cached(root: &str, cache_bytes: u64) -> (OpfsContentStore, OpfsLocationIndex) {
    OpfsStore::open_with(
        root,
        OpfsOptions {
            cache_bytes,
            unsaved_limit_bytes: None,
        },
    )
    .await
    .expect("open")
    .into_parts()
}

/// Wait for everything written to be on disk.
async fn saved(cs: &OpfsContentStore) {
    cs.checkpoint().checkpoint().await.expect("saved");
}

/// Save, then let the store go: its journals are released for the reopen.
async fn close(cs: OpfsContentStore, li: OpfsLocationIndex) {
    saved(&cs).await;
    drop((cs, li));
}

// --- raw file access, to plant what a crash or another build leaves behind ---

async fn dir(root: &str) -> FileSystemDirectoryHandle {
    let global = js_sys::global();
    let navigator = js_sys::Reflect::get(&global, &"navigator".into()).unwrap();
    let storage: web_sys::StorageManager = js_sys::Reflect::get(&navigator, &"storage".into())
        .unwrap()
        .unchecked_into();
    let mut current: FileSystemDirectoryHandle = JsFuture::from(storage.get_directory())
        .await
        .unwrap()
        .unchecked_into();
    for c in root.split('/').filter(|s| !s.is_empty()) {
        let opts = FileSystemGetDirectoryOptions::new();
        opts.set_create(true);
        current = JsFuture::from(current.get_directory_handle_with_options(c, &opts))
            .await
            .unwrap()
            .unchecked_into();
    }
    current
}

/// Run `f` over a sync handle to `file` under `root`, then close it.
async fn raw<R>(root: &str, file: &str, f: impl FnOnce(&FileSystemSyncAccessHandle) -> R) -> R {
    let d = dir(root).await;
    let opts = FileSystemGetFileOptions::new();
    opts.set_create(true);
    let fh: FileSystemFileHandle = JsFuture::from(d.get_file_handle_with_options(file, &opts))
        .await
        .unwrap()
        .unchecked_into();
    let h: FileSystemSyncAccessHandle = JsFuture::from(fh.create_sync_access_handle())
        .await
        .unwrap_or_else(|e| panic!("{root}/{file} is still locked: {e:?}"))
        .unchecked_into();
    let out = f(&h);
    h.flush().unwrap();
    h.close();
    out
}

fn append(h: &FileSystemSyncAccessHandle, bytes: &[u8]) {
    let opts = FileSystemReadWriteOptions::new();
    opts.set_at(h.get_size().unwrap());
    let n = h.write_with_u8_array_and_options(bytes, &opts).unwrap();
    assert_eq!(n as usize, bytes.len());
}

/// A version-1 put record, as `encode_entity_record` frames it.
fn put_record(e: &Entity) -> Vec<u8> {
    let hash = e.content_hash.to_bytes();
    let ty = e.entity_type.as_bytes();
    let len = hash.len() + 2 + ty.len() + e.data.len();
    let mut out = vec![1u8];
    out.extend_from_slice(&(len as u32).to_be_bytes());
    out.extend_from_slice(&hash);
    out.extend_from_slice(&(ty.len() as u16).to_be_bytes());
    out.extend_from_slice(ty);
    out.extend_from_slice(&e.data);
    out
}

async fn file_size(root: &str, file: &str) -> u64 {
    raw(root, file, |h| h.get_size().unwrap() as u64).await
}

fn wasm_memory_bytes() -> f64 {
    let mem: js_sys::WebAssembly::Memory = wasm_bindgen::memory().unchecked_into();
    let buf: js_sys::ArrayBuffer = mem.buffer().unchecked_into();
    buf.byte_length() as f64
}

// --- tests ---

/// Round trip, and a reopen in the same worker sees what the first open wrote.
/// ⛔ Red without `Drop for JournalHandle`: the first open's lock outlived it, and
/// the reopen failed `NoModificationAllowedError`.
#[wasm_bindgen_test]
async fn round_trip_survives_reopen() {
    let root = root("round-trip");
    let e = entity("hello");
    {
        let (cs, li) = open(&root).await;
        let h = cs.put(e.clone()).expect("put");
        li.set(&path("a"), h);
        close(cs, li).await;
    }
    let (cs, li) = open(&root).await;
    let h = li.get(&path("a")).expect("location survives");
    assert_eq!(
        cs.load(&h).await.unwrap().expect("body survives").data,
        e.data
    );
}

/// ⛔ Step 5 (e): every body is held on disk and not in memory, small or
/// large, before and after a restart — in memory only while it is queued for
/// write — and every way of asking about it answers. A small body was
/// resident for good under the 64 KiB line.
#[wasm_bindgen_test]
async fn every_body_is_on_disk_not_in_memory() {
    let root = root("every-body");
    let small = entity("small");
    let big = large("big", 4 * LINE);
    let (sh, bh);
    {
        let (cs, li) = open(&root).await;
        sh = cs.put(small.clone()).unwrap();
        bh = cs.put(big.clone()).unwrap();
        let queued = (small.data.len() + big.data.len()) as u64;
        assert_eq!(
            cs.health().store.resident_bytes,
            queued,
            "queued: the only copy"
        );
        saved(&cs).await;
        let h = cs.health().store;
        assert_eq!((h.held_count, h.held_bytes), (2, queued));
        assert_eq!(h.resident_bytes, 0, "on disk: no body in memory: {h:?}");
        assert_eq!(
            cs.load(&sh).await.unwrap().unwrap().data,
            small.data,
            "read back before a restart"
        );
        assert_eq!(
            cs.health().store.disk_reads,
            1,
            "the small body was resident"
        );
        close(cs, li).await;
    }
    let (cs, _li) = open(&root).await;
    let h = cs.health().store;
    assert_eq!(h.held_count, 2, "replay indexes both");
    assert_eq!(h.resident_bytes, 0, "replay loaded a body: {h:?}");
    assert!(cs.has(&bh) && cs.has(&sh));
    assert_eq!(cs.len(), 2);
    let header = cs.header(&bh).unwrap();
    assert_eq!(header.entity_type, "test/type");
    assert_eq!(header.size, big.data.len() as u64);
    assert_eq!(cs.header(&sh).unwrap().size, small.data.len() as u64);
    assert_eq!(
        cs.health().store.disk_reads,
        0,
        "header and has never read a body"
    );
    let got = cs.load(&bh).await.unwrap().unwrap();
    assert_eq!(got.data, big.data);
    assert_eq!(got.content_hash, bh);
    assert_eq!(cs.load(&bh).await.unwrap().unwrap().data, big.data);
    assert_eq!(cs.load(&sh).await.unwrap().unwrap().data, small.data);
    let h = cs.health().store;
    assert_eq!(
        h.disk_reads, 3,
        "nothing cached: every read is the journal's"
    );
    assert_eq!(h.disk_read_errors, 0);
}

/// ⛔ K-69 on OPFS (the Worker arm's store): **a body read through
/// `load_uncached` after a restart is not resident afterwards**, under a cache
/// that would hold it. The query rebuild reads every body that way at boot;
/// through `load` a reload kept them all. `load` is the control.
#[wasm_bindgen_test]
async fn a_read_that_keeps_nothing_leaves_a_restarted_store_cold() {
    let root = root("uncached-read");
    let big = large("uncached", 256 * LINE);
    let bh;
    {
        let (cs, li) = open_cached(&root, 32 * 1024 * 1024).await;
        bh = cs.put(big.clone()).unwrap();
        close(cs, li).await;
    }
    let (cs, _li) = open_cached(&root, 32 * 1024 * 1024).await;
    assert_eq!(
        cs.health().store.resident_bytes,
        0,
        "a restart reads no body"
    );
    assert_eq!(cs.load_uncached(&bh).await.unwrap().unwrap().data, big.data);
    let h = cs.health().store;
    assert_eq!(h.disk_reads, 1);
    assert_eq!(h.resident_bytes, 0, "the read kept the body: {h:?}");
    assert_eq!(cs.load_uncached(&bh).await.unwrap().unwrap().data, big.data);
    assert_eq!(cs.health().store.disk_reads, 2, "nothing was kept");
    assert_eq!(cs.load(&bh).await.unwrap().unwrap().data, big.data);
    assert!(
        cs.health().store.resident_bytes >= big.data.len() as u64,
        "control: `load` keeps it"
    );
}

/// §2, *short of memory*, on OPFS: the cache is the one bound on bodies once
/// they are on disk. What it evicts is read again with the same answer.
#[wasm_bindgen_test]
async fn the_cache_is_bounded_and_an_evicted_body_reads_back_the_same() {
    let root = root("cache-bound");
    let limit = 3 * LINE as u64;
    let (cs, _li) = open_cached(&root, limit).await;
    let all: Vec<Entity> = (0..4)
        .map(|i| large(&format!("cached-{i}"), 2 * LINE))
        .collect();
    for e in &all {
        cs.put(e.clone()).unwrap();
    }
    saved(&cs).await;
    for round in 0..2 {
        for e in &all {
            let got = cs.load(&e.content_hash).await.unwrap();
            assert_eq!(got.as_ref(), Some(e), "round {round}");
            let h = cs.health().store;
            assert!(h.cache_bytes <= limit && h.resident_bytes <= limit, "{h:?}");
        }
    }
    let h = cs.health().store;
    assert!(h.cache_evictions > 0, "{h:?}");
    assert!(
        h.disk_reads > all.len() as u64,
        "evicted bodies were read again: {h:?}"
    );
}

/// ⛔ Boot does not read the journal into memory. 48 MiB in one record is planted
/// straight into the file in 1 MiB pieces (so this test never holds it); opening
/// the store must grow wasm memory by far less. Red under the old `read_all`
/// replay, which allocated the whole file.
#[wasm_bindgen_test]
async fn boot_reads_headers_not_bodies() {
    let root = root("boot-memory");
    const MIB: usize = 1024 * 1024;
    const BODY: usize = 48 * MIB;
    let ty = b"test/type";
    // The record's REAL hash, fed a piece at a time (this test never holds the
    // body): replay validates the LAST record of a journal, where a crash lands.
    let piece = vec![b'x'; MIB];
    let mut hasher =
        entity_hash::ContentHasher::new("test/type", entity_hash::HASH_ALGORITHM_SHA256).unwrap();
    for _ in 0..BODY / MIB {
        hasher.update(&piece);
    }
    let hash = hasher.finish().to_bytes().to_vec();
    raw(&root, "entities.log", |h| {
        let payload_len = hash.len() + 2 + ty.len() + BODY;
        let mut head = vec![1u8];
        head.extend_from_slice(&(payload_len as u32).to_be_bytes());
        head.extend_from_slice(&hash);
        head.extend_from_slice(&(ty.len() as u16).to_be_bytes());
        head.extend_from_slice(ty);
        append(h, &head);
        for _ in 0..BODY / MIB {
            append(h, &piece);
        }
    })
    .await;
    let before = wasm_memory_bytes();
    let (cs, _li) = open(&root).await;
    let grown = wasm_memory_bytes() - before;
    let h = cs.health().store;
    assert_eq!(h.held_count, 1);
    assert_eq!(h.held_bytes, BODY as u64);
    assert!(
        grown < (8 * MIB) as f64,
        "opening a 48 MiB journal grew wasm memory by {:.1} MiB",
        grown / MIB as f64
    );
}

/// A put of a held hash writes nothing, small or large, before or after a restart.
/// (The kernel re-seeds every core type at every boot; the journal grew each time.)
#[wasm_bindgen_test]
async fn a_held_hash_is_not_written_again() {
    let root = root("idempotent-put");
    let small = entity("again");
    let big = large("again-big", 2 * LINE);
    {
        let (cs, li) = open(&root).await;
        cs.put(small.clone()).unwrap();
        cs.put(big.clone()).unwrap();
        saved(&cs).await;
        let size = cs.health().journal_bytes;
        cs.put(small.clone()).unwrap();
        cs.put(big.clone()).unwrap();
        saved(&cs).await;
        assert_eq!(cs.health().journal_bytes, size, "a re-put appended");
        close(cs, li).await;
    }
    let size = file_size(&root, "entities.log").await;
    {
        let (cs, li) = open(&root).await;
        cs.put(small.clone()).unwrap();
        cs.put(big.clone()).unwrap();
        close(cs, li).await;
    }
    assert_eq!(
        file_size(&root, "entities.log").await,
        size,
        "a re-put after a restart appended"
    );
}

/// A same-hash location set writes nothing; a changed one does.
#[wasm_bindgen_test]
async fn a_same_hash_location_set_is_not_written_again() {
    let root = root("idempotent-set");
    let (a, b) = (entity("a"), entity("b"));
    {
        let (cs, li) = open(&root).await;
        let ha = cs.put(a.clone()).unwrap();
        cs.put(b.clone()).unwrap();
        li.set(&path("p"), ha);
        close(cs, li).await;
    }
    let size = file_size(&root, "locations.log").await;
    {
        let (cs, li) = open(&root).await;
        li.set(&path("p"), a.content_hash);
        li.compare_and_swap(&path("p"), a.content_hash, a.content_hash)
            .unwrap();
        close(cs, li).await;
    }
    assert_eq!(
        file_size(&root, "locations.log").await,
        size,
        "an unchanged set appended"
    );
    {
        let (cs, li) = open(&root).await;
        li.set(&path("p"), b.content_hash);
        close(cs, li).await;
    }
    assert!(
        file_size(&root, "locations.log").await > size,
        "a changed set must append"
    );
    let (_cs, li) = open(&root).await;
    assert_eq!(li.get(&path("p")), Some(b.content_hash));
}

/// ⛔ A remove survives a restart (it used to edit memory only, and the body was
/// back at the next boot), for a small and a large body; a put after the remove
/// brings it back, in journal order.
#[wasm_bindgen_test]
async fn a_remove_survives_a_restart_and_a_later_put_wins() {
    let root = root("remove");
    let small = entity("gone");
    let big = large("gone-big", 3 * LINE);
    let keep = entity("kept");
    {
        let (cs, li) = open(&root).await;
        cs.put(small.clone()).unwrap();
        cs.put(big.clone()).unwrap();
        cs.put(keep.clone()).unwrap();
        saved(&cs).await;
        assert!(cs.remove(&small.content_hash));
        assert!(cs.remove(&big.content_hash));
        assert!(
            !cs.remove(&big.content_hash),
            "a second remove removes nothing"
        );
        saved(&cs).await;
        let h = cs.health().store;
        assert_eq!((h.held_count, h.held_bytes), (1, keep.data.len() as u64));
        close(cs, li).await;
    }
    {
        let (cs, li) = open(&root).await;
        assert!(
            !cs.has(&small.content_hash),
            "a removed small body came back"
        );
        assert!(!cs.has(&big.content_hash), "a removed large body came back");
        assert!(!matches!(cs.load(&big.content_hash).await, Ok(Some(_))));
        assert!(cs.has(&keep.content_hash));
        assert_eq!(cs.len(), 1);
        cs.put(big.clone()).unwrap();
        close(cs, li).await;
    }
    let (cs, _li) = open(&root).await;
    assert_eq!(
        cs.load(&big.content_hash).await.unwrap().unwrap().data,
        big.data,
        "the put after the remove wins"
    );
    assert!(!cs.has(&small.content_hash));
}

/// What a crash or a newer build leaves: a record of an unknown version is
/// skipped and the records after it still read; a torn tail is cut off, and the
/// next write lands where it was.
#[wasm_bindgen_test]
async fn an_unknown_record_is_skipped_and_a_torn_tail_is_cut() {
    let root = root("torn");
    let (a, b, c) = (
        entity("first"),
        entity("after-unknown"),
        entity("after-torn"),
    );
    {
        let (cs, li) = open(&root).await;
        cs.put(a.clone()).unwrap();
        close(cs, li).await;
    }
    // What a newer build leaves: a record this build does not know, then a put
    // record it does. The put after it must not be lost.
    raw(&root, "entities.log", |h| {
        append(h, &[9, 0, 0, 0, 3, 1, 2, 3]);
        append(h, &put_record(&b));
    })
    .await;
    let clean = {
        let (cs, li) = open(&root).await;
        assert_eq!(
            cs.load(&b.content_hash).await.unwrap().map(|e| e.data),
            Some(b.data.clone())
        );
        let clean = cs.health().journal_bytes;
        close(cs, li).await;
        clean
    };
    // A frame that promises 100 bytes and carries 2: a write the crash cut short.
    raw(&root, "entities.log", |h| {
        append(h, &[1, 0, 0, 0, 100, 0, 0])
    })
    .await;
    {
        let (cs, li) = open(&root).await;
        assert!(cs.has(&a.content_hash));
        assert!(
            cs.has(&b.content_hash),
            "a record after an unknown version was lost"
        );
        cs.put(c.clone()).unwrap();
        close(cs, li).await;
    }
    let (cs, _li) = open(&root).await;
    assert!(
        cs.has(&c.content_hash),
        "the write after a torn tail was lost"
    );
    assert!(cs.health().journal_bytes > clean);
}

/// ⛔ W-B1, through the store the worker installs: a crash leaves the last
/// record whole with its body zeroed. The next session writes after it; the
/// boot after that must not serve the zeroed body under the real hash (it was
/// believed on its boundary once it was no longer last), and the true re-put is
/// what it holds.
#[wasm_bindgen_test]
async fn a_last_record_whose_body_did_not_land_is_never_served_after_a_later_write() {
    let root = root("tail-validate");
    let (a, victim, later) = (
        entity("before-the-crash"),
        entity("victim-whose-body-never-landed"),
        entity("next-session"),
    );
    {
        let (cs, li) = open(&root).await;
        cs.put(a.clone()).unwrap();
        cs.put(victim.clone()).unwrap();
        close(cs, li).await;
    }
    let size = file_size(&root, "entities.log").await;
    raw(&root, "entities.log", |h| write_at(h, size - 8, &[0u8; 8])).await;
    {
        let (cs, li) = open(&root).await;
        assert!(!cs.has(&victim.content_hash), "a zeroed body is not held");
        cs.put(later.clone()).unwrap();
        cs.put(victim.clone()).unwrap();
        close(cs, li).await;
    }
    let (cs, _li) = open(&root).await;
    assert!(cs.has(&a.content_hash) && cs.has(&later.content_hash));
    assert_eq!(
        cs.load(&victim.content_hash).await.unwrap().map(|e| e.data),
        Some(victim.data.clone()),
        "the zeroed body was served under the real hash"
    );
}

/// ⛔ W-B6, re-taken for step 5 (e): a body is re-hashed when read, small or
/// large. Bytes that do not hash to their key are quarantined — never served,
/// not claimed, `load` is `Err` (it was `Ok(None)`, *not held*) — and a put of
/// the true bytes replaces them, at the next boot too (a later put of a held
/// hash wins the replay). A small one used to be judged at boot, by a replay
/// that hashed every small body; a boot reads no body now.
#[wasm_bindgen_test]
async fn a_body_that_does_not_rehash_is_quarantined_and_a_put_repairs_it() {
    for (label, victim) in [
        ("large", large("big", 4 * LINE)),
        ("small", entity("small-victim-body")),
    ] {
        let root = root(&format!("rehash-{label}"));
        let after = entity("after-the-victim");
        let end_of_victim = {
            let (cs, li) = open(&root).await;
            cs.put(victim.clone()).unwrap();
            saved(&cs).await;
            let end = cs.health().journal_bytes;
            // Not the last record: the last whole one is validated at boot (W-B1).
            cs.put(after.clone()).unwrap();
            close(cs, li).await;
            end
        };
        raw(&root, "entities.log", |h| {
            write_at(h, end_of_victim - 2, b"!!")
        })
        .await;
        {
            let (cs, li) = open(&root).await;
            assert!(
                cs.has(&victim.content_hash),
                "{label}: not judged until read"
            );
            let err = cs
                .load(&victim.content_hash)
                .await
                .expect_err("held and unreadable is Err");
            assert!(err.to_string().contains("do not match"), "{label}: {err}");
            assert!(
                !cs.has(&victim.content_hash),
                "{label}: a quarantined body is not claimed"
            );
            assert!(cs.has(&after.content_hash));
            assert_eq!(cs.health().store.quarantined, 1);
            cs.put(victim.clone()).unwrap();
            saved(&cs).await;
            assert_eq!(
                cs.load(&victim.content_hash).await.unwrap().map(|e| e.data),
                Some(victim.data.clone())
            );
            assert_eq!(cs.health().store.quarantined, 0);
            close(cs, li).await;
        }
        let (cs, _li) = open(&root).await;
        assert_eq!(
            cs.load(&victim.content_hash).await.unwrap().map(|e| e.data),
            Some(victim.data.clone()),
            "{label}: the repair did not stick: the next boot held the damaged copy again"
        );
    }
}

/// W-B6, re-taken: a full disk refuses a dispatched write's commit
/// `StoreError::Full` — nothing of it lands — and holds an unscoped one in
/// memory, *not saved*, until the disk takes it: nothing is lost.
#[wasm_bindgen_test]
async fn a_full_disk_is_storage_full_and_loses_nothing() {
    let root = root("full");
    let (cs, li) = open(&root).await;
    let (scoped, unscoped) = (entity("refused-in-a-scope"), entity("held-until-room"));
    entity_store::opfs::testing::fail_appends(true);
    let (_, commit) = entity_store::scope::run(async {
        cs.put(scoped.clone()).unwrap();
    })
    .await;
    cs.put(unscoped.clone()).unwrap();
    let cp = cs.checkpoint();
    let save = cp.checkpoint().await;
    entity_store::opfs::testing::fail_appends(false);
    assert!(
        matches!(commit, Err(entity_store::StoreError::Full(_))),
        "{commit:?}"
    );
    assert!(
        !cs.has(&scoped.content_hash),
        "a refused commit landed nothing"
    );
    let err = save.expect_err("not saved while the disk refuses");
    assert!(err.to_string().contains("QuotaExceededError"), "{err}");
    assert!(cs.health().store.quota_exceeded);
    cp.eventually_durable_through(cp.seq())
        .await
        .expect("saved once the disk takes it");
    // A checkpoint handle holds the journals open too.
    drop(cp);
    close(cs, li).await;
    let (cs, _li) = open(&root).await;
    assert!(cs.has(&unscoped.content_hash), "a held write was lost");
    assert!(!cs.has(&scoped.content_hash));
}

/// ⛔ W-B6, re-taken: a batch whose flush failed is UNDONE — its record is not
/// in the file (a write reported failed whose record was in the file took
/// effect at the next boot). It is retried, and lands once the flush works.
#[wasm_bindgen_test]
async fn a_batch_whose_flush_failed_is_undone_and_lands_on_the_retry() {
    let root = root("flush-undo");
    let kept = entity("kept-after-a-failed-flush");
    {
        let (cs, li) = open(&root).await;
        cs.put(kept.clone()).unwrap();
        saved(&cs).await;
        let size = cs.health().journal_bytes;
        entity_store::opfs::testing::fail_flushes(true);
        assert!(cs.remove(&kept.content_hash));
        let cp = cs.checkpoint();
        let save = cp.checkpoint().await;
        entity_store::opfs::testing::fail_flushes(false);
        assert!(save.is_err(), "the remove is not saved");
        assert_eq!(cs.health().journal_bytes, size, "the batch was undone");
        cp.eventually_durable_through(cp.seq())
            .await
            .expect("the retry lands");
        assert!(cs.health().journal_bytes > size);
        close(cs, li).await;
    }
    let (cs, _li) = open(&root).await;
    assert!(!cs.has(&kept.content_hash), "the retried remove was lost");
}

/// ⛔ A batch is atomic against a failure across BOTH journals: one that fails
/// partway — its entity record appended and flushed, its binding's append
/// refused — is cut back in `entities.log` too, and lands whole on the retry.
#[wasm_bindgen_test]
async fn a_batch_that_fails_partway_is_undone_in_both_journals() {
    let root = root("batch-undo");
    let e = entity("bound-in-one-batch");
    {
        let (cs, li) = open(&root).await;
        saved(&cs).await;
        let entities = cs.health().journal_bytes;
        // Appends: the put's head, its body, then the binding — the third fails.
        entity_store::opfs::testing::fail_nth_append(3);
        let h = cs.put(e.clone()).unwrap();
        li.set(&path("bound"), h);
        let cp = cs.checkpoint();
        let save = cp.checkpoint().await;
        entity_store::opfs::testing::fail_nth_append(0);
        assert!(save.is_err(), "the batch is not saved");
        assert_eq!(
            cs.health().journal_bytes,
            entities,
            "the entity record of a failed batch stayed in entities.log"
        );
        cp.eventually_durable_through(cp.seq())
            .await
            .expect("the retry lands");
        close(cs, li).await;
    }
    let (cs, li) = open(&root).await;
    assert_eq!(li.get(&path("bound")), Some(e.content_hash));
    assert_eq!(cs.load(&e.content_hash).await.unwrap().as_ref(), Some(&e));
}

/// Overwrite `bytes` at `at` in `file`.
fn write_at(h: &FileSystemSyncAccessHandle, at: u64, bytes: &[u8]) {
    let opts = FileSystemReadWriteOptions::new();
    opts.set_at(at as f64);
    let n = h.write_with_u8_array_and_options(bytes, &opts).unwrap();
    assert_eq!(n as usize, bytes.len());
}

/// ⛔ `B-153` H1: one damaged length in the middle of either journal loses that
/// record and nothing after it, and the file is not truncated. It used to be
/// treated as a torn tail: the file was cut there and every record after it — a
/// large body and a small one, a binding — was gone for good.
#[wasm_bindgen_test]
async fn a_damaged_record_mid_journal_loses_nothing_after_it() {
    let root = root("damaged-mid");
    let (a, b, c, big) = (
        entity("before-damage"),
        entity("damaged"),
        entity("after-damage"),
        large("after-damage-big", 3 * LINE),
    );
    {
        let (cs, li) = open(&root).await;
        cs.put(a.clone()).unwrap();
        li.set(&path("a"), a.content_hash);
        close(cs, li).await;
    }
    // Where the second record of each journal starts.
    let entities_at = file_size(&root, "entities.log").await;
    let locations_at = file_size(&root, "locations.log").await;
    {
        let (cs, li) = open(&root).await;
        cs.put(b.clone()).unwrap();
        li.set(&path("b"), b.content_hash);
        cs.put(big.clone()).unwrap();
        cs.put(c.clone()).unwrap();
        li.set(&path("c"), c.content_hash);
        close(cs, li).await;
    }
    let entities_size = file_size(&root, "entities.log").await;
    let locations_size = file_size(&root, "locations.log").await;
    // A length prefix over the record limit, in the record after the first.
    let absurd = 0xFFFF_FFF0u32.to_be_bytes();
    raw(&root, "entities.log", |h| {
        write_at(h, entities_at + 1, &absurd)
    })
    .await;
    raw(&root, "locations.log", |h| {
        write_at(h, locations_at + 1, &absurd)
    })
    .await;

    let (cs, li) = open(&root).await;
    assert!(cs.has(&a.content_hash));
    assert!(
        cs.has(&c.content_hash),
        "a record after the damage was lost"
    );
    assert!(
        cs.has(&big.content_hash),
        "a large record after the damage was lost"
    );
    assert_eq!(
        cs.load(&big.content_hash).await.unwrap().unwrap().data,
        big.data
    );
    assert!(
        !cs.has(&b.content_hash),
        "the damaged record cannot be read"
    );
    assert_eq!(li.get(&path("a")), Some(a.content_hash));
    assert_eq!(
        li.get(&path("c")),
        Some(c.content_hash),
        "a binding after the damage was lost"
    );
    let damage = cs.health().journal_damage;
    assert_eq!(damage.damaged_regions, 1, "{damage:?}");
    assert_eq!(
        damage.torn_tail_bytes, 0,
        "damage is not a torn tail: {damage:?}"
    );
    assert_eq!(li.journal_damage().damaged_regions, 1);
    drop((cs, li));
    assert_eq!(
        file_size(&root, "entities.log").await,
        entities_size,
        "damage mid-journal must not truncate it"
    );
    assert_eq!(file_size(&root, "locations.log").await, locations_size);
}

/// No build writes a version-0 record, so zeros to the end of a journal are a
/// torn tail and are cut; the next write lands where they began.
#[wasm_bindgen_test]
async fn a_zero_filled_tail_is_cut() {
    let root = root("zero-tail");
    let (a, b) = (entity("before-zeros"), entity("after-zeros"));
    {
        let (cs, li) = open(&root).await;
        cs.put(a.clone()).unwrap();
        close(cs, li).await;
    }
    let clean = file_size(&root, "entities.log").await;
    raw(&root, "entities.log", |h| append(h, &vec![0u8; 4096])).await;
    {
        let (cs, li) = open(&root).await;
        let damage = cs.health().journal_damage;
        assert_eq!(damage.torn_tail_bytes, 4096, "{damage:?}");
        assert_eq!(damage.damaged_regions, 0, "{damage:?}");
        assert_eq!(cs.health().journal_bytes, clean, "the zeros were cut");
        cs.put(b.clone()).unwrap();
        close(cs, li).await;
    }
    let (cs, _li) = open(&root).await;
    assert!(cs.has(&a.content_hash) && cs.has(&b.content_hash));
    assert_eq!(cs.health().journal_damage, Default::default());
}

/// ⛔ `B-153` H2: a put whose record would be over the journal's record limit
/// is refused — an `Err`, nothing queued, nothing written, nothing held. It
/// used to be written whole, and the next boot's replay rejected its frame.
/// Refused at the put (`Backend::refuse`): queued, its batch would fail every
/// retry.
#[wasm_bindgen_test]
async fn a_record_over_the_limit_is_refused_and_nothing_is_written() {
    let root = root("over-limit");
    let small = entity("beside-the-refused-one");
    let (cs, li) = open(&root).await;
    cs.put(small.clone()).unwrap();
    saved(&cs).await;
    let before = cs.health().journal_bytes;
    // Over 256 MiB of body. Built without hashing it (the store does not check),
    // so the test costs one allocation.
    let huge = Entity {
        entity_type: "test/huge".into(),
        data: vec![0u8; 256 * 1024 * 1024 + 1],
        content_hash: entity("stand-in-for-huge").content_hash,
    };
    let hash = huge.content_hash;
    assert!(
        cs.put(huge).is_err(),
        "a record over the limit was accepted"
    );
    let h = cs.health();
    assert_eq!(h.store.records_refused, 1);
    assert_eq!(h.store.pending_count, 0, "a refused record was queued");
    saved(&cs).await;
    assert_eq!(
        cs.health().journal_bytes,
        before,
        "a refused record was written"
    );
    assert!(!cs.has(&hash));
    close(cs, li).await;
    let (cs, _li) = open(&root).await;
    assert!(cs.has(&small.content_hash));
    assert_eq!(cs.health().journal_damage, Default::default());
}

/// ⛔ `B-153` M4, re-taken for the write-behind core: a remove whose record
/// does not reach the journal is not SAVED, and says so (`checkpoint` is `Err`)
/// — it used to say *removed* and come back at the next boot, a deleted file
/// reappearing. It stays queued, and lands once the journal takes it.
#[wasm_bindgen_test]
async fn a_remove_that_did_not_reach_the_journal_is_not_saved_until_it_does() {
    let root = root("remove-not-durable");
    let (s, l) = (entity("removed-small"), large("removed-large", 2 * LINE));
    {
        let (cs, li) = open(&root).await;
        cs.put(s.clone()).unwrap();
        cs.put(l.clone()).unwrap();
        saved(&cs).await;
        let size = cs.health().journal_bytes;
        entity_store::opfs::testing::fail_appends(true);
        assert!(cs.remove(&s.content_hash) && cs.remove(&l.content_hash));
        let cp = cs.checkpoint();
        let save = cp.checkpoint().await;
        entity_store::opfs::testing::fail_appends(false);
        assert!(save.is_err(), "a remove that is not durable reported saved");
        assert_eq!(
            cs.health().journal_bytes,
            size,
            "nothing reached the journal"
        );
        assert!(cs.health().store.consecutive_failures > 0);
        cp.eventually_durable_through(cp.seq())
            .await
            .expect("lands once the journal takes it");
        close(cs, li).await;
    }
    let (cs, _li) = open(&root).await;
    assert!(!cs.has(&s.content_hash) && !cs.has(&l.content_hash));
}

/// A location record, framed by hand as the build before step 5 (e) wrote it.
fn location_record(op: u8, path: &str, hash: Option<&entity_hash::Hash>) -> Vec<u8> {
    let mut payload = vec![op];
    payload.extend_from_slice(&(path.len() as u16).to_be_bytes());
    payload.extend_from_slice(path.as_bytes());
    if let Some(h) = hash {
        payload.extend_from_slice(&h.to_bytes());
    }
    let mut out = vec![1u8];
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend(payload);
    out
}

/// An entity remove record (version 2), framed by hand.
fn remove_record(hash: &entity_hash::Hash) -> Vec<u8> {
    let h = hash.to_bytes();
    let mut out = vec![2u8];
    out.extend_from_slice(&(h.len() as u32).to_be_bytes());
    out.extend_from_slice(&h);
    out
}

/// ⛔ **On-disk compatibility** (step 5 (e)): a profile exactly as the build
/// before wrote it — both journals framed by hand from the documented format,
/// not by this build's encoder: small bodies (which that build kept in memory)
/// and one over its 64 KiB line, a remove, a re-put, a re-bind and an unbind —
/// opens with no damage, holds what it held, and every body and binding reads
/// back byte for byte. Then this build appends to it, and the next boot reads
/// both builds' records.
#[wasm_bindgen_test]
async fn a_profile_written_before_step_5_e_opens_and_every_record_reads_back() {
    let root = root("earlier-profile");
    let small: Vec<Entity> = (0..3).map(|i| entity(&format!("earlier-{i}"))).collect();
    let big = large("earlier-big", EARLIER_LINE + 1);
    let gone = entity("earlier-removed");
    let again = entity("earlier-removed-then-put");
    raw(&root, "entities.log", |h| {
        for e in small.iter().chain([&big, &gone, &again]) {
            append(h, &put_record(e));
        }
        append(h, &remove_record(&gone.content_hash));
        append(h, &remove_record(&again.content_hash));
        append(h, &put_record(&again));
    })
    .await;
    raw(&root, "locations.log", |h| {
        append(
            h,
            &location_record(0, &path("s0"), Some(&small[0].content_hash)),
        );
        append(
            h,
            &location_record(0, &path("big"), Some(&small[1].content_hash)),
        );
        append(
            h,
            &location_record(0, &path("big"), Some(&big.content_hash)),
        );
        append(
            h,
            &location_record(0, &path("gone"), Some(&gone.content_hash)),
        );
        append(h, &location_record(1, &path("gone"), None));
    })
    .await;

    let held: Vec<&Entity> = small.iter().chain([&big, &again]).collect();
    let later = entity("written-by-this-build");
    {
        let (cs, li) = open(&root).await;
        assert_eq!(cs.health().journal_damage, Default::default());
        assert_eq!(li.journal_damage(), Default::default());
        assert_eq!(cs.len(), held.len());
        assert!(!cs.has(&gone.content_hash), "a removed entity came back");
        for e in &held {
            assert_eq!(
                cs.header(&e.content_hash),
                Some(entity_store::Header::of(e))
            );
            assert_eq!(cs.load(&e.content_hash).await.unwrap().as_ref(), Some(*e));
        }
        assert_eq!(li.get(&path("s0")), Some(small[0].content_hash));
        assert_eq!(
            li.get(&path("big")),
            Some(big.content_hash),
            "the later bind wins"
        );
        assert_eq!(li.get(&path("gone")), None, "the unbind holds");
        cs.put(later.clone()).unwrap();
        li.set(&path("later"), later.content_hash);
        li.remove(&path("s0"));
        close(cs, li).await;
    }
    let (cs, li) = open(&root).await;
    assert_eq!(cs.health().journal_damage, Default::default());
    for e in held.iter().copied().chain([&later]) {
        assert_eq!(cs.load(&e.content_hash).await.unwrap().as_ref(), Some(e));
    }
    assert_eq!(li.get(&path("later")), Some(later.content_hash));
    assert_eq!(li.get(&path("s0")), None);
    assert_eq!(li.get(&path("big")), Some(big.content_hash));
}

/// ⛔ **The contract suite on OPFS** (`PLAN-2026-11-18-a` §0, step 5 (e)):
/// every case of `entity_store::test_suite`'s closed lists, each on a fresh
/// root — with nothing cached, so a kept body's every read is the journal's,
/// and with the default cache. Until step 5 (e) only Memory and SQLite ran it.
#[wasm_bindgen_test]
async fn the_shared_suite_runs_on_opfs() {
    thread_local! {
        static NEXT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }
    let fresh = || {
        NEXT.with(|c| {
            c.set(c.get() + 1);
            root(&format!("suite-{}", c.get()))
        })
    };
    for cache in [0, entity_store::opfs::DEFAULT_CACHE_BYTES] {
        entity_store::test_suite::run_content_cases(|| {
            let root = fresh();
            async move { open_cached(&root, cache).await.0 }
        })
        .await;
        entity_store::test_suite::run_index_cases(|| {
            let root = fresh();
            async move { open_cached(&root, cache).await.1 }
        })
        .await;
    }
}

/// ⭐ Step 6 on OPFS: `health().store.index_bytes` is the index — each
/// header's hash, size and type, each binding's path and hash — and the
/// journal's offsets beside it (a hash and 8 bytes per held body); a boot that
/// replays the same journals reports the same number.
#[wasm_bindgen_test]
async fn the_index_bytes_count_the_offsets_too_and_a_boot_reports_the_same() {
    let root = root("index-bytes");
    let (a, b) = (entity("indexed-a"), large("indexed-b", 2 * LINE));
    let header = |e: &Entity| 33 + 8 + e.entity_type.len() as u64;
    let want = header(&a) + header(&b) + 2 * (33 + 8) + path("a").len() as u64 + 33;
    {
        let (cs, li) = open(&root).await;
        cs.put(a.clone()).unwrap();
        cs.put(b.clone()).unwrap();
        li.set(&path("a"), a.content_hash);
        saved(&cs).await;
        assert_eq!(cs.health().store.index_bytes, want);
        close(cs, li).await;
    }
    let (cs, _li) = open(&root).await;
    assert_eq!(cs.health().store.index_bytes, want, "the boot's index");
}

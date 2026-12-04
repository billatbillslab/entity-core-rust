//! Real-browser tests for the OPFS backend (`wasm-persist`), the Worker arm's store.
//!
//! `FileSystemSyncAccessHandle` exists only in a dedicated worker, so this file runs
//! in one (`run_in_dedicated_worker`); `idb_browser.rs` runs on a page. `make
//! test-browser` runs both. Native `cargo test` compiles this file to nothing.
//!
//! "Reopen" is a restart: a second `OpfsStore::open` of the same root replays the
//! journal from disk, as the next boot does.

// Test code reads the index with its synchronous reads, which step 5 keeps.
#![allow(clippy::disallowed_methods)]
#![cfg(all(target_arch = "wasm32", feature = "wasm-persist", feature = "testing"))]

use entity_entity::Entity;
use entity_store::opfs::{OpfsOptions, OpfsStore};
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

/// The line these tests open with: small enough that a test's "large" body is cheap.
const LINE: usize = 1024;

fn path(suffix: &str) -> String {
    format!("/{PEER}/{suffix}")
}

fn entity(label: &str) -> Entity {
    Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text(label))).unwrap()
}

/// An entity whose body is over [`LINE`].
fn large(label: &str, len: usize) -> Entity {
    let mut text = label.to_string();
    text.push_str(&"x".repeat(len));
    entity(&text)
}

/// A store root unique to one test, so a run never reads another test's journal.
fn root(test: &str) -> String {
    format!("entity-opfs-test/{test}-{}", js_sys::Date::now() as u64)
}

async fn open(
    root: &str,
) -> (
    entity_store::opfs::OpfsContentStore,
    entity_store::opfs::OpfsLocationIndex,
) {
    OpfsStore::open_with(
        root,
        OpfsOptions {
            large_body_bytes: LINE,
        },
    )
    .await
    .expect("open")
    .into_parts()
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
    }
    let (cs, li) = open(&root).await;
    let h = li.get(&path("a")).expect("location survives");
    assert_eq!(
        cs.load(&h).await.unwrap().expect("body survives").data,
        e.data
    );
}

/// A large body is held on disk, not in memory, before and after a restart, and
/// every way of asking about it answers.
#[wasm_bindgen_test]
async fn a_large_body_is_on_disk_not_in_memory() {
    let root = root("large");
    let small = entity("small");
    let big = large("big", 4 * LINE);
    let (sh, bh);
    {
        let (cs, _li) = open(&root).await;
        sh = cs.put(small.clone()).unwrap();
        bh = cs.put(big.clone()).unwrap();
        let h = cs.health();
        assert_eq!(h.held_large_count, 1);
        assert_eq!(h.held_large_bytes, big.data.len() as u64);
        assert_eq!(
            h.resident_bytes,
            small.data.len() as u64,
            "only the small body is in memory"
        );
        assert_eq!(
            cs.load(&bh).await.unwrap().unwrap().data,
            big.data,
            "read back before a restart"
        );
    }
    let (cs, _li) = open(&root).await;
    let h = cs.health();
    assert_eq!(h.held_large_count, 1, "replay indexes the large body");
    assert_eq!(
        h.resident_bytes,
        small.data.len() as u64,
        "replay did not load the large body"
    );
    assert_eq!(h.disk_reads, 0);
    assert!(cs.has(&bh));
    assert_eq!(cs.len(), 2);
    let header = cs.header(&bh).unwrap();
    assert_eq!(header.entity_type, "test/type");
    assert_eq!(header.size, big.data.len() as u64);
    assert_eq!(h.disk_reads, 0, "header and has never read a body");
    let got = cs.load(&bh).await.unwrap().unwrap();
    assert_eq!(got.data, big.data);
    assert_eq!(got.content_hash, bh);
    assert_eq!(cs.load(&bh).await.unwrap().unwrap().data, big.data);
    assert_eq!(cs.load(&sh).await.unwrap().unwrap().data, small.data);
    let h = cs.health();
    assert_eq!(h.disk_reads, 2);
    assert_eq!(h.disk_read_errors, 0);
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
    let h = cs.health();
    assert_eq!(h.held_large_count, 1);
    assert_eq!(h.held_large_bytes, BODY as u64);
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
        let (cs, _li) = open(&root).await;
        cs.put(small.clone()).unwrap();
        cs.put(big.clone()).unwrap();
        let size = cs.health().journal_bytes;
        cs.put(small.clone()).unwrap();
        cs.put(big.clone()).unwrap();
        assert_eq!(cs.health().journal_bytes, size, "a re-put appended");
    }
    let size = file_size(&root, "entities.log").await;
    {
        let (cs, _li) = open(&root).await;
        cs.put(small.clone()).unwrap();
        cs.put(big.clone()).unwrap();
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
    }
    let size = file_size(&root, "locations.log").await;
    {
        let (_cs, li) = open(&root).await;
        li.set(&path("p"), a.content_hash);
        li.compare_and_swap(&path("p"), a.content_hash, a.content_hash)
            .unwrap();
    }
    assert_eq!(
        file_size(&root, "locations.log").await,
        size,
        "an unchanged set appended"
    );
    {
        let (_cs, li) = open(&root).await;
        li.set(&path("p"), b.content_hash);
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
        let (cs, _li) = open(&root).await;
        cs.put(small.clone()).unwrap();
        cs.put(big.clone()).unwrap();
        cs.put(keep.clone()).unwrap();
        assert!(cs.remove(&small.content_hash));
        assert!(cs.remove(&big.content_hash));
        assert!(
            !cs.remove(&big.content_hash),
            "a second remove removes nothing"
        );
        assert_eq!(cs.health().held_large_count, 0);
        assert_eq!(cs.health().held_large_bytes, 0);
        assert_eq!(cs.health().resident_bytes, keep.data.len() as u64);
    }
    {
        let (cs, _li) = open(&root).await;
        assert!(
            !cs.has(&small.content_hash),
            "a removed small body came back"
        );
        assert!(!cs.has(&big.content_hash), "a removed large body came back");
        assert!(!matches!(cs.load(&big.content_hash).await, Ok(Some(_))));
        assert!(cs.has(&keep.content_hash));
        assert_eq!(cs.len(), 1);
        assert_eq!(cs.health().resident_bytes, keep.data.len() as u64);
        cs.put(big.clone()).unwrap();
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
        let (cs, _li) = open(&root).await;
        cs.put(a.clone()).unwrap();
    }
    // What a newer build leaves: a record this build does not know, then a put
    // record it does. The put after it must not be lost.
    raw(&root, "entities.log", |h| {
        append(h, &[9, 0, 0, 0, 3, 1, 2, 3]);
        append(h, &put_record(&b));
    })
    .await;
    let clean = {
        let (cs, _li) = open(&root).await;
        assert_eq!(
            cs.load(&b.content_hash).await.unwrap().map(|e| e.data),
            Some(b.data.clone())
        );
        cs.health().journal_bytes
    };
    // A frame that promises 100 bytes and carries 2: a write the crash cut short.
    raw(&root, "entities.log", |h| {
        append(h, &[1, 0, 0, 0, 100, 0, 0])
    })
    .await;
    {
        let (cs, _li) = open(&root).await;
        assert!(cs.has(&a.content_hash));
        assert!(
            cs.has(&b.content_hash),
            "a record after an unknown version was lost"
        );
        cs.put(c.clone()).unwrap();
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
        let (cs, _li) = open(&root).await;
        cs.put(a.clone()).unwrap();
        cs.put(victim.clone()).unwrap();
    }
    let size = file_size(&root, "entities.log").await;
    raw(&root, "entities.log", |h| write_at(h, size - 8, &[0u8; 8])).await;
    {
        let (cs, _li) = open(&root).await;
        assert!(!cs.has(&victim.content_hash), "a zeroed body is not held");
        cs.put(later.clone()).unwrap();
        cs.put(victim.clone()).unwrap();
    }
    let (cs, _li) = open(&root).await;
    assert!(cs.has(&a.content_hash) && cs.has(&later.content_hash));
    assert_eq!(
        cs.load(&victim.content_hash).await.unwrap().map(|e| e.data),
        Some(victim.data.clone()),
        "the zeroed body was served under the real hash"
    );
}

/// ⛔ W-B6: a large body is re-hashed when read. Bytes that do not hash to
/// their key are quarantined — never served, not claimed, `load` is `Err` (it
/// was `Ok(None)`, *not held*) — and a put of the true bytes replaces them,
/// at the next boot too (a later put of a held large hash wins the replay).
#[wasm_bindgen_test]
async fn a_large_body_that_does_not_rehash_is_quarantined_and_a_put_repairs_it() {
    let root = root("rehash-large");
    let (big, after) = (large("big", 4 * LINE), entity("after-the-big-one"));
    let end_of_big = {
        let (cs, _li) = open(&root).await;
        cs.put(big.clone()).unwrap();
        let end = cs.health().journal_bytes;
        // Not the last record: the last whole one is validated at boot (W-B1).
        cs.put(after.clone()).unwrap();
        end
    };
    raw(&root, "entities.log", |h| {
        write_at(h, end_of_big - 100, b"rot")
    })
    .await;
    {
        let (cs, _li) = open(&root).await;
        assert!(
            !matches!(cs.load(&big.content_hash).await, Ok(Some(_))),
            "damaged bytes were served"
        );
        let err = cs
            .load(&big.content_hash)
            .await
            .expect_err("held and unreadable is Err");
        assert!(err.to_string().contains("do not match"), "{err}");
        assert!(
            !cs.has(&big.content_hash),
            "a quarantined body is not claimed"
        );
        assert_eq!(cs.health().quarantined, 1);
        cs.put(big.clone()).unwrap();
        assert_eq!(
            cs.load(&big.content_hash).await.unwrap().map(|e| e.data),
            Some(big.data.clone())
        );
        assert_eq!(cs.health().quarantined, 0);
    }
    let (cs, _li) = open(&root).await;
    assert_eq!(
        cs.load(&big.content_hash).await.unwrap().map(|e| e.data),
        Some(big.data.clone()),
        "the repair did not stick: the next boot held the damaged copy again"
    );
}

/// W-B6: replay hashes every small body it reads. One that does not hash to
/// its key is not held — so the true bytes are written, not deduplicated away.
#[wasm_bindgen_test]
async fn a_small_body_that_does_not_hash_is_not_held_after_a_boot() {
    let root = root("rehash-small");
    let (victim, after) = (entity("small-victim-body"), entity("after-it"));
    let at = {
        let (cs, _li) = open(&root).await;
        let at = cs.health().journal_bytes;
        cs.put(victim.clone()).unwrap();
        cs.put(after.clone()).unwrap();
        at
    };
    let end_of_victim = at + put_record(&victim).len() as u64;
    raw(&root, "entities.log", |h| {
        write_at(h, end_of_victim - 2, b"!!")
    })
    .await;
    {
        let (cs, _li) = open(&root).await;
        assert!(
            !cs.has(&victim.content_hash),
            "a body that is not its hash was held"
        );
        assert!(cs.has(&after.content_hash));
        assert_eq!(cs.health().journal_damage.bodies_not_matching, 1);
        cs.put(victim.clone()).unwrap();
    }
    let (cs, _li) = open(&root).await;
    assert_eq!(
        cs.load(&victim.content_hash).await.unwrap().map(|e| e.data),
        Some(victim.data.clone())
    );
}

/// W-B6: a full disk is `StoreError::Full`, as on the IndexedDB arm.
#[wasm_bindgen_test]
async fn a_full_disk_is_storage_full() {
    let root = root("full");
    let (cs, _li) = open(&root).await;
    entity_store::opfs::testing::fail_appends(true);
    let put = cs.put(entity("refused"));
    entity_store::opfs::testing::fail_appends(false);
    assert!(
        matches!(put, Err(entity_store::StoreError::Full(_))),
        "{put:?}"
    );
}

/// ⛔ W-B6: a remove whose write landed and whose flush failed answered
/// `false` — the entity kept — while its record was in the file, so it vanished
/// at the next boot. A write that does not flush is undone.
#[wasm_bindgen_test]
async fn a_remove_whose_flush_failed_is_undone_and_the_entity_is_still_there_after_a_boot() {
    let root = root("flush-undo");
    let kept = entity("kept-after-a-failed-flush");
    {
        let (cs, _li) = open(&root).await;
        cs.put(kept.clone()).unwrap();
        let size = cs.health().journal_bytes;
        entity_store::opfs::testing::fail_flushes(true);
        let removed = cs.remove(&kept.content_hash);
        entity_store::opfs::testing::fail_flushes(false);
        assert!(!removed, "the remove failed");
        assert!(cs.has(&kept.content_hash));
        assert_eq!(cs.health().journal_bytes, size, "the write was undone");
    }
    let (cs, _li) = open(&root).await;
    assert!(
        cs.has(&kept.content_hash),
        "a remove reported as failed took effect at the next boot"
    );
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
        let (cs, _li) = open(&root).await;
        cs.put(a.clone()).unwrap();
    }
    let clean = file_size(&root, "entities.log").await;
    raw(&root, "entities.log", |h| append(h, &vec![0u8; 4096])).await;
    {
        let (cs, _li) = open(&root).await;
        let damage = cs.health().journal_damage;
        assert_eq!(damage.torn_tail_bytes, 4096, "{damage:?}");
        assert_eq!(damage.damaged_regions, 0, "{damage:?}");
        assert_eq!(cs.health().journal_bytes, clean, "the zeros were cut");
        cs.put(b.clone()).unwrap();
    }
    let (cs, _li) = open(&root).await;
    assert!(cs.has(&a.content_hash) && cs.has(&b.content_hash));
    assert_eq!(cs.health().journal_damage, Default::default());
}

/// ⛔ `B-153` H2: a put whose record would be over the journal's record limit
/// is refused — an `Err`, nothing written, nothing held. It used to be written
/// whole, and the next boot's replay rejected its frame.
#[wasm_bindgen_test]
async fn a_record_over_the_limit_is_refused_and_nothing_is_written() {
    let root = root("over-limit");
    let small = entity("beside-the-refused-one");
    let (cs, li) = open(&root).await;
    cs.put(small.clone()).unwrap();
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
    assert_eq!(h.records_refused, 1);
    assert_eq!(h.journal_bytes, before, "a refused record was written");
    assert!(!cs.has(&hash));
    drop((cs, li));
    let (cs, _li) = open(&root).await;
    assert!(cs.has(&small.content_hash));
    assert_eq!(cs.health().journal_damage, Default::default());
}

/// ⛔ `B-153` M4: a remove whose record does not reach the journal removes
/// nothing and says so. It used to report `true` and drop the entity from memory,
/// and the entity was back at the next boot — a deleted file reappearing.
#[wasm_bindgen_test]
async fn a_remove_that_did_not_reach_the_journal_removes_nothing() {
    let root = root("remove-not-durable");
    let (s, l) = (entity("kept-small"), large("kept-large", 2 * LINE));
    let (cs, li) = open(&root).await;
    cs.put(s.clone()).unwrap();
    cs.put(l.clone()).unwrap();
    entity_store::opfs::testing::fail_appends(true);
    let removed = (cs.remove(&s.content_hash), cs.remove(&l.content_hash));
    entity_store::opfs::testing::fail_appends(false);
    assert_eq!(
        removed,
        (false, false),
        "a remove that is not durable reported success"
    );
    assert!(cs.has(&s.content_hash) && cs.has(&l.content_hash));
    assert_eq!(
        cs.load(&l.content_hash).await.unwrap().unwrap().data,
        l.data
    );
    assert_eq!(cs.health().remove_write_failures, 2);
    assert!(
        cs.remove(&s.content_hash),
        "a remove that lands still removes"
    );
    drop((cs, li));
    let (cs, _li) = open(&root).await;
    assert!(!cs.has(&s.content_hash));
    assert!(cs.has(&l.content_hash));
}

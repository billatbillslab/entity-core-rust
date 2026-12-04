//! OPFS-backed ContentStore and LocationIndex for WASM workers.
//!
//! Feature-gated behind `wasm-persist`. Mirrors `persist.rs` structurally:
//! append-only journals on disk, in-memory `BTreeMap` mirrors for reads,
//! replay on open. The I/O layer is OPFS `FileSystemSyncAccessHandle`
//! instead of `std::fs::File`.
//!
//! # Why journal + memory mirror — for SMALL bodies
//!
//! - Phase 0c measured 4,800 reads/frame at peak — per-read OPFS I/O is
//!   unacceptable. Those reads are of small entities, and small bodies (at
//!   or under [`OpfsOptions::large_body_bytes`], 64 KiB by default) are read
//!   from memory.
//! - ⛔ **A large body is not in memory** (`B-153`: the tab held every byte
//!   ever stored). The store keeps its header and offset; `get` reads it from
//!   the journal with a positioned synchronous read, so a worker has no cold
//!   miss and no reader has to change. Boot replays headers only, through a
//!   bounded window, and never reads a large body.
//! - SyncAccessHandle's strongest operation is sync append + flush; that
//!   matches the journal pattern exactly.
//! - Single-writer per file is enforced by OPFS (a second
//!   `createSyncAccessHandle` on the same file throws). Single-threaded
//!   WASM workers satisfy this trivially.
//!
//! # Record framing
//!
//! Each record is `[version:u8] [length:u32 big-endian] [payload]`. The
//! version byte is forward-compat: if we ever change the payload schema,
//! bump version. Older records replay against their version; newer
//! records ignored or upgraded at compaction. Length-prefix makes torn-
//! write recovery cheap — on replay, if remaining bytes < `length`, the
//! file is truncated at the record's start.
//!
//! Custom binary, NOT CBOR. CBOR framing adds parse cost for zero benefit
//! when the writer controls both sides of the wire.
//!
//! ## entities.log payload (record version 1)
//! ```text
//! [hash: wire form]               // format varint + digest; width follows the
//!                                // format byte (33 under SHA-256, 49 under
//!                                // SHA-384) — never a constant, §8.4.5
//! [entity_type_len: u16 BE]
//! [entity_type: utf-8 bytes]
//! [data: remaining bytes]        // CBOR-encoded entity body
//! ```
//!
//! ## entities.log remove record (record version 2)
//! ```text
//! [hash: wire form]
//! ```
//!
//! Entities are immutable in content-addressed storage, so a `put` of a held
//! hash writes nothing. `OpfsContentStore::remove` appends a remove record, so
//! a removed entity stays removed after a restart; its bytes stay in the file
//! until compaction (not built: `B-153` P4). A build from before remove records
//! skips version 2 as unknown, so after a rollback a removed entity reads as
//! held again — which is what a remove meant in that build.
//!
//! ## locations.log payload (record version 1)
//! ```text
//! [op: u8]                       // 0 = set, 1 = remove
//! [path_len: u16 BE]
//! [path: utf-8 bytes]
//! [hash: wire form]               // only when op == 0; width follows the
//!                                // format byte, never a constant (§8.4.5)
//! ```
//!
//! Locations are mutable — `locations.log` accumulates set/remove
//! records. Compaction (deferred to v1.x) rewrites as a clean snapshot
//! when journal size > 2× live data.
//!
//! # Send / Sync
//!
//! `JsValue` is `!Send + !Sync`. WASM single-threaded execution makes
//! cross-thread access impossible, so we `unsafe impl Send + Sync` to
//! satisfy the `ContentStore + Send + Sync` and `LocationIndex + Send + Sync`
//! trait bounds. See SAFETY notes on each impl.
//!
//! # Testing
//!
//! `tests/opfs_browser.rs`, in a dedicated worker (the only scope with sync
//! access handles), through `make test-browser`.

#![cfg(all(target_arch = "wasm32", feature = "wasm-persist"))]

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use entity_entity::Entity;
use entity_hash::Hash;
use thiserror::Error;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    FileSystemFileHandle, FileSystemGetDirectoryOptions, FileSystemGetFileOptions,
    FileSystemReadWriteOptions, FileSystemSyncAccessHandle,
};

use crate::{
    CasError, ContentStore, Header, LocationEntry, LocationIndex, MemoryContentStore,
    MemoryLocationIndex, StoreError, LARGE_BODY_BYTES,
};

// ---------------------------------------------------------------------------
// Record format constants
// ---------------------------------------------------------------------------

/// Current record version. Bumped on payload schema changes. In
/// `entities.log` it is the PUT record; removes have their own version so a
/// build from before them skips them rather than misreading them.
const RECORD_VERSION: u8 = 1;

/// `entities.log` remove record: `[hash: wire form]`. Only this build and later
/// write or read it; an older build skips it (unknown version), which is the
/// only rollback-safe choice, since version 1 is the put every build reads.
const RECORD_VERSION_ENTITY_REMOVE: u8 = 2;

/// The replay's read window. Boot holds this plus the small bodies.
const REPLAY_WINDOW: usize = 1024 * 1024;

/// Location op codes.
const LOC_OP_SET: u8 = 0;
const LOC_OP_REMOVE: u8 = 1;

/// Maximum reasonable record length. Protects replay against absurd values
/// from corrupted length prefixes (e.g., reading random bytes interpreted as
/// a u32). 256 MB ceiling — well above any plausible single entity.
const MAX_RECORD_LEN: u32 = 256 * 1024 * 1024;

const FILENAME_ENTITIES: &str = "entities.log";
const FILENAME_LOCATIONS: &str = "locations.log";

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum OpfsError {
    #[error("OPFS unavailable: {0}")]
    Unavailable(String),
    #[error("OPFS I/O: {0}")]
    Io(String),
    #[error("journal decode: {0}")]
    Decode(String),
}

// ---------------------------------------------------------------------------
// Directory resolution
// ---------------------------------------------------------------------------

/// Resolve `root` to a `FileSystemDirectoryHandle`, walking slash-separated
/// path components and creating any that don't exist. Empty/`"/"`/`"."`
/// returns the OPFS root directly.
async fn resolve_directory(root: &str) -> Result<web_sys::FileSystemDirectoryHandle, OpfsError> {
    // navigator.storage.getDirectory() works on both window + worker scopes;
    // we deliberately go through js_sys::global to avoid taking a hard
    // dep on a particular scope type.
    let global = js_sys::global();
    let navigator = js_sys::Reflect::get(&global, &"navigator".into())
        .map_err(|e| OpfsError::Unavailable(format!("no navigator: {e:?}")))?;
    let storage = js_sys::Reflect::get(&navigator, &"storage".into())
        .map_err(|e| OpfsError::Unavailable(format!("no navigator.storage: {e:?}")))?;
    let get_dir_fn = js_sys::Reflect::get(&storage, &"getDirectory".into())
        .map_err(|e| OpfsError::Unavailable(format!("no storage.getDirectory: {e:?}")))?;
    let get_dir_fn: js_sys::Function = get_dir_fn
        .dyn_into()
        .map_err(|_| OpfsError::Unavailable("storage.getDirectory not a function".into()))?;
    let dir_promise = get_dir_fn
        .call0(&storage)
        .map_err(|e| OpfsError::Unavailable(format!("getDirectory call failed: {e:?}")))?;
    let dir_js = JsFuture::from(js_sys::Promise::from(dir_promise))
        .await
        .map_err(|e| OpfsError::Unavailable(format!("getDirectory: {e:?}")))?;
    let mut current: web_sys::FileSystemDirectoryHandle = dir_js
        .dyn_into()
        .map_err(|_| OpfsError::Unavailable("getDirectory returned non-directory".into()))?;

    for component in root.split('/').filter(|s| !s.is_empty() && *s != ".") {
        let opts = FileSystemGetDirectoryOptions::new();
        opts.set_create(true);
        let child_promise = current.get_directory_handle_with_options(component, &opts);
        let child_js = JsFuture::from(child_promise)
            .await
            .map_err(|e| OpfsError::Io(format!("get_directory_handle({component}): {e:?}")))?;
        current = child_js
            .dyn_into()
            .map_err(|_| OpfsError::Io("getDirectoryHandle returned non-directory".into()))?;
    }
    Ok(current)
}

// ---------------------------------------------------------------------------
// JournalHandle — sync write+flush wrapper around a SyncAccessHandle
// ---------------------------------------------------------------------------

/// Wraps `FileSystemSyncAccessHandle` with an append-cursor and basic
/// read/write/flush helpers. Single-writer per file is enforced by OPFS.
struct JournalHandle {
    handle: FileSystemSyncAccessHandle,
    /// Append cursor — bytes from end of file at construction, advanced by
    /// every write. Tracked manually so we don't hit the handle for size
    /// on every write.
    size: u64,
}

impl JournalHandle {
    /// Async OPFS open. Acquires (or creates) the file inside `dir` and
    /// obtains the exclusive sync access handle. Caller owns the handle
    /// for its lifetime; drop closes it.
    async fn open_in(
        dir: &web_sys::FileSystemDirectoryHandle,
        filename: &str,
    ) -> Result<Self, OpfsError> {
        let opts = FileSystemGetFileOptions::new();
        opts.set_create(true);
        let file_promise = dir.get_file_handle_with_options(filename, &opts);
        let file_js = JsFuture::from(file_promise)
            .await
            .map_err(|e| OpfsError::Io(format!("get_file_handle({filename}): {e:?}")))?;
        let file_handle: FileSystemFileHandle = file_js
            .dyn_into()
            .map_err(|_| OpfsError::Io("getFileHandle returned non-file".into()))?;

        let sah_promise = file_handle.create_sync_access_handle();
        let sah_js = JsFuture::from(sah_promise)
            .await
            .map_err(|e| OpfsError::Io(format!("createSyncAccessHandle: {e:?}")))?;
        let handle: FileSystemSyncAccessHandle = sah_js
            .dyn_into()
            .map_err(|_| OpfsError::Io("createSyncAccessHandle returned wrong type".into()))?;

        let size = handle
            .get_size()
            .map_err(|e| OpfsError::Io(format!("getSize: {e:?}")))? as u64;
        Ok(Self { handle, size })
    }

    /// Read the entire file into a Vec<u8>. Used at open time for replay.
    fn read_all(&self) -> Result<Vec<u8>, OpfsError> {
        if self.size == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; self.size as usize];
        let opts = FileSystemReadWriteOptions::new();
        opts.set_at(0.0);
        self.handle
            .read_with_u8_array_and_options(&mut buf, &opts)
            .map_err(|e| OpfsError::Io(format!("read: {e:?}")))?;
        Ok(buf)
    }

    /// Append `bytes` at the current cursor and flush. Updates `self.size`.
    fn append_and_flush(&mut self, bytes: &[u8]) -> Result<(), OpfsError> {
        let opts = FileSystemReadWriteOptions::new();
        opts.set_at(self.size as f64);
        let written = self
            .handle
            .write_with_u8_array_and_options(bytes, &opts)
            .map_err(|e| OpfsError::Io(format!("write: {e:?}")))? as u64;
        if written != bytes.len() as u64 {
            return Err(OpfsError::Io(format!(
                "short write: requested {} got {}",
                bytes.len(),
                written
            )));
        }
        self.size += written;
        self.handle
            .flush()
            .map_err(|e| OpfsError::Io(format!("flush: {e:?}")))?;
        Ok(())
    }

    /// Fill `buf` from `at`, or fail: a short read is an error, never a
    /// shorter body.
    fn read_exact_at(&self, at: u64, buf: &mut [u8]) -> Result<(), OpfsError> {
        let opts = FileSystemReadWriteOptions::new();
        opts.set_at(at as f64);
        let read =
            self.handle
                .read_with_u8_array_and_options(buf, &opts)
                .map_err(|e| OpfsError::Io(format!("read at {at}: {e:?}")))? as usize;
        if read != buf.len() {
            return Err(OpfsError::Io(format!(
                "short read at {at}: wanted {} got {read}",
                buf.len()
            )));
        }
        Ok(())
    }

    /// Truncate the file to `new_size`. Used to drop a torn record at the
    /// end of the journal during replay.
    fn truncate(&mut self, new_size: u64) -> Result<(), OpfsError> {
        self.handle
            .truncate_with_f64(new_size as f64)
            .map_err(|e| OpfsError::Io(format!("truncate: {e:?}")))?;
        self.size = new_size;
        self.handle
            .flush()
            .map_err(|e| OpfsError::Io(format!("flush after truncate: {e:?}")))?;
        Ok(())
    }
}

/// Release the file. OPFS locks a file for its sync access handle's lifetime,
/// and dropping the JS object does not end that lifetime: without this a
/// second open of the same store in the same worker failed with
/// `NoModificationAllowedError` until the worker died.
impl Drop for JournalHandle {
    fn drop(&mut self) {
        self.handle.close();
    }
}

// ---------------------------------------------------------------------------
// OpfsStore — factory holding both handles
// ---------------------------------------------------------------------------

/// How an [`OpfsStore`] is opened.
#[derive(Debug, Clone)]
pub struct OpfsOptions {
    /// A body over this many bytes is not held in memory: it is read from the
    /// journal when asked for. Defaults to [`LARGE_BODY_BYTES`], as on IndexedDB.
    pub large_body_bytes: usize,
}

impl Default for OpfsOptions {
    fn default() -> Self {
        Self {
            large_body_bytes: LARGE_BODY_BYTES,
        }
    }
}

/// Factory that opens both OPFS journal files and exposes the two backing
/// stores. Mirrors `SqliteStore`'s shape.
pub struct OpfsStore {
    content_store: OpfsContentStore,
    location_index: OpfsLocationIndex,
}

impl OpfsStore {
    /// Open (or create) the entity store under the OPFS subdirectory `root`.
    ///
    /// `root` is a slash-separated path under the OPFS root. Empty string
    /// uses the OPFS root directly (single-instance case). Intermediate
    /// directories are created if they don't exist.
    ///
    /// Acquires exclusive `SyncAccessHandle`s for both journal files and
    /// replays them into in-memory mirrors. Async because OPFS handle
    /// acquisition uses Promises; per-op reads/writes after open are sync.
    ///
    /// Multiple `OpfsStore` instances in the same origin must use distinct
    /// `root` paths — `createSyncAccessHandle` is exclusive per file, so two
    /// stores rooted at the same directory will collide on `entities.log`.
    pub async fn open(root: &str) -> Result<Self, OpfsError> {
        Self::open_with(root, OpfsOptions::default()).await
    }

    /// [`Self::open`] with options (tests set a low large-body line).
    pub async fn open_with(root: &str, options: OpfsOptions) -> Result<Self, OpfsError> {
        let dir = resolve_directory(root).await?;
        let entities_handle = JournalHandle::open_in(&dir, FILENAME_ENTITIES).await?;
        let locations_handle = JournalHandle::open_in(&dir, FILENAME_LOCATIONS).await?;

        let content_store = OpfsContentStore::new(entities_handle, options.large_body_bytes)?;
        let location_index = OpfsLocationIndex::new(locations_handle)?;

        Ok(Self {
            content_store,
            location_index,
        })
    }

    pub fn content_store(self) -> OpfsContentStore {
        self.content_store
    }

    pub fn location_index(self) -> OpfsLocationIndex {
        self.location_index
    }

    /// Consume into both pieces. Most callers want this — the factory only
    /// exists to coordinate the async open.
    pub fn into_parts(self) -> (OpfsContentStore, OpfsLocationIndex) {
        (self.content_store, self.location_index)
    }
}

// ---------------------------------------------------------------------------
// OpfsContentStore
// ---------------------------------------------------------------------------

/// Where a large body sits in `entities.log`, and what it is. The body itself
/// is not in memory; `get` reads it from `at`.
struct LargeEntry {
    header: Header,
    /// File offset of the body's first byte.
    at: u64,
}

struct ContentInner {
    journal: JournalHandle,
    large: HashMap<Hash, LargeEntry>,
    /// Bytes of the small bodies held in memory (`entity.data`).
    resident_bytes: u64,
    held_large_bytes: u64,
    disk_reads: u64,
    disk_read_errors: u64,
}

/// What [`OpfsContentStore`] holds, and where. The Worker arm's half of the
/// idb store's `FlushHealth` memory fields.
#[derive(Debug, Clone, Default)]
pub struct OpfsHealth {
    /// Bytes of entity bodies held in memory: the small ones, every one of them.
    pub resident_bytes: u64,
    /// Large entities held, and their bytes: on disk, not in memory.
    pub held_large_count: usize,
    pub held_large_bytes: u64,
    /// Reads of a large body from the journal (each `get` of one is a read).
    pub disk_reads: u64,
    /// Of those, the ones that failed: a body the store says it holds and could
    /// not read. Should be 0; anything else is a damaged journal.
    pub disk_read_errors: u64,
    /// Size of `entities.log`, including what has been removed (nothing
    /// compacts it yet).
    pub journal_bytes: u64,
}

pub struct OpfsContentStore {
    small: MemoryContentStore,
    inner: Mutex<ContentInner>,
    large_body_bytes: usize,
}

// SAFETY: WASM is single-threaded. The `JsValue` inside `FileSystemSyncAccessHandle`
// is `!Send + !Sync` to prevent cross-thread access in mixed-target code,
// but on wasm32-unknown-unknown there is no other thread. The `Mutex` is
// kept for the trait Send + Sync bound and the API contract (no aliased
// mutable access); on the single thread, lock contention is impossible.
unsafe impl Send for OpfsContentStore {}
unsafe impl Sync for OpfsContentStore {}

impl OpfsContentStore {
    fn new(mut journal: JournalHandle, large_body_bytes: usize) -> Result<Self, OpfsError> {
        let small = MemoryContentStore::new();
        let mut large = HashMap::new();
        let mut resident_bytes = 0u64;
        let good_end = replay_entities(
            &journal,
            &small,
            &mut large,
            &mut resident_bytes,
            large_body_bytes,
        )?;
        if good_end < journal.size {
            // Torn record at the tail — truncate.
            tracing::warn!(
                journal_size = journal.size,
                good_end,
                "entities.log torn at tail, truncating"
            );
            journal.truncate(good_end)?;
        }
        let held_large_bytes = large.values().map(|e: &LargeEntry| e.header.size).sum();
        Ok(Self {
            small,
            inner: Mutex::new(ContentInner {
                journal,
                large,
                resident_bytes,
                held_large_bytes,
                disk_reads: 0,
                disk_read_errors: 0,
            }),
            large_body_bytes,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ContentInner> {
        // Single-threaded: a poisoned lock means a panic mid-operation, and the
        // maps are still consistent with the journal (each op mutates them
        // only after its append succeeded).
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn health(&self) -> OpfsHealth {
        let inner = self.lock();
        OpfsHealth {
            resident_bytes: inner.resident_bytes,
            held_large_count: inner.large.len(),
            held_large_bytes: inner.held_large_bytes,
            disk_reads: inner.disk_reads,
            disk_read_errors: inner.disk_read_errors,
            journal_bytes: inner.journal.size,
        }
    }
}

impl ContentStore for OpfsContentStore {
    fn put(&self, entity: Entity) -> Result<Hash, StoreError> {
        let hash = entity.content_hash;
        if self.has(&hash) {
            // Content-addressed: the same hash is the same bytes, already in the
            // journal. Writing it again would only grow the file (the kernel
            // re-seeds every core type at every boot).
            return Ok(hash);
        }
        let record = encode_entity_record(&hash, &entity);
        let mut inner = self.lock();
        let record_start = inner.journal.size;
        // The maps move only once the bytes are on disk, so a failed append
        // leaves nothing in memory that the next boot would not find.
        inner
            .journal
            .append_and_flush(&record)
            .map_err(|e| StoreError::Internal(format!("opfs entities.log: {e}")))?;
        let size = entity.data.len() as u64;
        if entity.data.len() > self.large_body_bytes {
            let at = record_start + (record.len() - entity.data.len()) as u64;
            inner.held_large_bytes += size;
            inner.large.insert(
                hash,
                LargeEntry {
                    header: Header::of(&entity),
                    at,
                },
            );
        } else {
            inner.resident_bytes += size;
            drop(inner);
            self.small.put(entity)?;
        }
        Ok(hash)
    }

    /// A small body from memory; a large one read from the journal, synchronously
    /// (OPFS reads are synchronous in a worker, so there is no cold miss here).
    fn get(&self, hash: &Hash) -> Option<Entity> {
        if let Some(e) = self.small.get(hash) {
            return Some(e);
        }
        let mut inner = self.lock();
        let (at, header) = {
            let entry = inner.large.get(hash)?;
            (entry.at, entry.header.clone())
        };
        let mut data = vec![0u8; header.size as usize];
        match inner.journal.read_exact_at(at, &mut data) {
            Ok(()) => {
                inner.disk_reads += 1;
                Some(Entity {
                    entity_type: header.entity_type,
                    data,
                    content_hash: *hash,
                })
            }
            Err(e) => {
                inner.disk_reads += 1;
                inner.disk_read_errors += 1;
                tracing::error!(
                    hash = %hash,
                    at,
                    size = header.size,
                    error = %e,
                    "opfs: a large body this store holds could not be read from entities.log"
                );
                None
            }
        }
    }

    fn has(&self, hash: &Hash) -> bool {
        self.small.has(hash) || self.lock().large.contains_key(hash)
    }

    fn header(&self, hash: &Hash) -> Option<Header> {
        self.small
            .header(hash)
            .or_else(|| self.lock().large.get(hash).map(|e| e.header.clone()))
    }

    /// Removes the entity and appends a remove record, so it stays removed after
    /// a restart. The bytes stay in `entities.log` until it is compacted (P4).
    fn remove(&self, hash: &Hash) -> bool {
        let mut inner = self.lock();
        let size = if let Some(h) = self.small.header(hash) {
            h.size
        } else if let Some(e) = inner.large.get(hash) {
            e.header.size
        } else {
            return false;
        };
        if let Err(e) = inner.journal.append_and_flush(&encode_entity_remove(hash)) {
            // Removed from memory but not from disk: it is back at the next boot,
            // which is what every remove did before remove records existed.
            tracing::error!(hash = %hash, error = %e, "opfs entities.log: remove record not written");
        }
        if self.small.remove(hash) {
            inner.resident_bytes -= size;
        } else if inner.large.remove(hash).is_some() {
            inner.held_large_bytes -= size;
        }
        true
    }

    fn len(&self) -> usize {
        self.small.len() + self.lock().large.len()
    }
}

// ---------------------------------------------------------------------------
// OpfsLocationIndex
// ---------------------------------------------------------------------------

pub struct OpfsLocationIndex {
    memory: MemoryLocationIndex,
    journal: Mutex<RefCell<JournalHandle>>,
    /// Paths whose last journal write failed, so memory is ahead of disk. A
    /// same-hash `set` of one of these is written, not skipped: it is the retry.
    unsynced: Mutex<HashSet<String>>,
}

// SAFETY: see OpfsContentStore.
unsafe impl Send for OpfsLocationIndex {}
unsafe impl Sync for OpfsLocationIndex {}

impl OpfsLocationIndex {
    fn new(mut journal: JournalHandle) -> Result<Self, OpfsError> {
        let memory = MemoryLocationIndex::new();
        let bytes = journal.read_all()?;
        let good_end = replay_locations(&bytes, &memory)?;
        if good_end < bytes.len() as u64 {
            tracing::warn!(
                journal_size = bytes.len(),
                good_end,
                "locations.log torn at tail, truncating"
            );
            journal.truncate(good_end)?;
        }
        Ok(Self {
            memory,
            journal: Mutex::new(RefCell::new(journal)),
            unsynced: Mutex::new(HashSet::new()),
        })
    }

    /// The path is bound to `hash` in memory and on disk, so a set of it is a
    /// no-op. (The kernel re-binds every core type at every boot.)
    fn already_set(&self, path: &str, hash: &Hash) -> bool {
        self.memory.get(path).as_ref() == Some(hash)
            && !self
                .unsynced
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains(path)
    }

    /// Record whether a journal write for `path` reached the disk.
    fn note_journal(&self, op: &str, path: &str, result: Result<(), OpfsError>) {
        let mut unsynced = self.unsynced.lock().unwrap_or_else(|p| p.into_inner());
        match result {
            Ok(()) => {
                unsynced.remove(path);
            }
            Err(e) => {
                unsynced.insert(path.to_string());
                log_swallowed_journal_failure(op, path, &e);
            }
        }
    }

    fn append_set(&self, path: &str, hash: &Hash) -> Result<(), OpfsError> {
        let bytes = encode_location_set(path, hash);
        let guard = self
            .journal
            .lock()
            .map_err(|e| OpfsError::Io(format!("locations.log poisoned: {e}")))?;
        let result = guard.borrow_mut().append_and_flush(&bytes);
        result
    }

    fn append_remove(&self, path: &str) -> Result<(), OpfsError> {
        let bytes = encode_location_remove(path);
        let guard = self
            .journal
            .lock()
            .map_err(|e| OpfsError::Io(format!("locations.log poisoned: {e}")))?;
        let result = guard.borrow_mut().append_and_flush(&bytes);
        result
    }
}

/// Record a swallowed durable `locations.log` write failure.
///
/// The `LocationIndex` trait's `set`/`remove` return `()`/`Option` and
/// `compare_and_swap`/`compare_and_remove` return `CasError` (closed enum,
/// spec-pinned to 409 `hash_mismatch` — no I/O variant). None of them can
/// surface a durable-store write failure as the spec-compliant error
/// *response* the protocol expects (cf. `ContentStore::put` → `StoreError`).
/// So the only thing this layer can do is log loudly and continue with the
/// in-memory mirror ahead of the journal — the binding is lost on restart.
/// This is a known Rust-side trait-shape gap, not a chosen policy: see
/// `docs/SPEC-AMBIGUITIES.md` "OPFS LocationIndex durable-write failure is
/// unreportable". A spec-compliant fix needs a fallible `LocationIndex`
/// write signature (cross-cutting, cross-impl — Go/Python share the trait).
fn log_swallowed_journal_failure(op: &str, path: &str, e: &OpfsError) {
    tracing::error!(
        op,
        path = %path,
        error = %e,
        "opfs locations.log durable write failed; in-memory index is now \
         ahead of the journal — this binding will be lost on restart \
         (LocationIndex write trait cannot return this error; see \
         docs/SPEC-AMBIGUITIES.md)"
    );
}

impl LocationIndex for OpfsLocationIndex {
    fn set(&self, path: &str, hash: Hash) {
        if self.already_set(path, &hash) {
            return;
        }
        self.memory.set(path, hash);
        self.note_journal("set", path, self.append_set(path, &hash));
    }

    fn get(&self, path: &str) -> Option<Hash> {
        self.memory.get(path)
    }

    fn has(&self, path: &str) -> bool {
        self.memory.has(path)
    }

    fn remove(&self, path: &str) -> Option<Hash> {
        let removed = self.memory.remove(path);
        if removed.is_some() {
            self.note_journal("remove", path, self.append_remove(path));
        }
        removed
    }

    fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        self.memory.list(prefix)
    }

    fn len_prefix(&self, prefix: &str) -> usize {
        self.memory.len_prefix(prefix)
    }

    fn compare_and_swap(&self, path: &str, expected: Hash, new_hash: Hash) -> Result<(), CasError> {
        // Memory CAS first — single-threaded worker means no race window
        // between check and journal append.
        let unchanged = expected == new_hash && self.already_set(path, &new_hash);
        self.memory.compare_and_swap(path, expected, new_hash)?;
        if !unchanged {
            self.note_journal("compare_and_swap", path, self.append_set(path, &new_hash));
        }
        Ok(())
    }

    fn compare_and_remove(&self, path: &str, expected: Hash) -> Result<Hash, CasError> {
        let removed = self.memory.compare_and_remove(path, expected)?;
        self.note_journal("compare_and_remove", path, self.append_remove(path));
        Ok(removed)
    }

    fn compare_and_create(&self, path: &str, new_hash: Hash) -> Result<(), CasError> {
        // V7 §3.9 v7.50 CAS-create. Single-threaded worker model — memory
        // check serializes the create decision; journal append mirrors.
        self.memory.compare_and_create(path, new_hash)?;
        self.note_journal("compare_and_create", path, self.append_set(path, &new_hash));
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Record encoding
// ---------------------------------------------------------------------------

/// Wrap a payload with the outer frame: `[version][length: u32 BE][payload]`.
fn frame_record(payload: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(RECORD_VERSION);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

fn encode_entity_record(hash: &Hash, entity: &Entity) -> Vec<u8> {
    let hash_bytes = hash.to_bytes();
    let type_bytes = entity.entity_type.as_bytes();
    let mut payload =
        Vec::with_capacity(hash_bytes.len() + 2 + type_bytes.len() + entity.data.len());
    payload.extend_from_slice(&hash_bytes);
    payload.extend_from_slice(&(type_bytes.len() as u16).to_be_bytes());
    payload.extend_from_slice(type_bytes);
    payload.extend_from_slice(&entity.data);
    frame_record(payload)
}

fn encode_entity_remove(hash: &Hash) -> Vec<u8> {
    let payload = hash.to_bytes().to_vec();
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(RECORD_VERSION_ENTITY_REMOVE);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

fn decode_entity_remove(payload: &[u8]) -> Result<Hash, OpfsError> {
    let hash_len = head_hash_len(payload)?;
    if payload.len() != hash_len {
        return Err(OpfsError::Decode(
            "entity remove record: wrong length".into(),
        ));
    }
    Hash::from_bytes(payload).map_err(|e| OpfsError::Decode(format!("hash: {e}")))
}

fn encode_location_set(path: &str, hash: &Hash) -> Vec<u8> {
    let path_bytes = path.as_bytes();
    let hash_bytes = hash.to_bytes();
    let mut payload = Vec::with_capacity(1 + 2 + path_bytes.len() + hash_bytes.len());
    payload.push(LOC_OP_SET);
    payload.extend_from_slice(&(path_bytes.len() as u16).to_be_bytes());
    payload.extend_from_slice(path_bytes);
    payload.extend_from_slice(&hash_bytes);
    frame_record(payload)
}

fn encode_location_remove(path: &str) -> Vec<u8> {
    let path_bytes = path.as_bytes();
    let mut payload = Vec::with_capacity(1 + 2 + path_bytes.len());
    payload.push(LOC_OP_REMOVE);
    payload.extend_from_slice(&(path_bytes.len() as u16).to_be_bytes());
    payload.extend_from_slice(path_bytes);
    frame_record(payload)
}

// ---------------------------------------------------------------------------
// Replay
// ---------------------------------------------------------------------------

/// Walk `entities.log`, building the small-body mirror and the large-body
/// index. Returns the byte offset of the first torn / corrupt record (or the
/// file's size if the journal is clean). Callers truncate the file to it.
///
/// ⛔ **Never reads a large body.** The file is read through a bounded window
/// ([`ChunkReader`]); a large record's header is read and its body skipped, so
/// what a boot holds is the small bodies plus one window, whatever the
/// journal's size (`B-153`). It used to read the whole file into one buffer.
///
/// Record versions: 1 = entity put, 2 = entity remove. A build from before
/// remove records skips version 2 as an unknown version, so a rollback reads a
/// removed entity as held — what every remove meant before.
fn replay_entities(
    journal: &JournalHandle,
    small: &MemoryContentStore,
    large: &mut HashMap<Hash, LargeEntry>,
    resident_bytes: &mut u64,
    large_body_bytes: usize,
) -> Result<u64, OpfsError> {
    let size = journal.size;
    let mut reader = ChunkReader::new(journal);
    let mut cursor = 0u64;
    while cursor < size {
        let record_start = cursor;
        if size - cursor < 5 {
            return Ok(record_start);
        }
        let frame = reader.bytes(cursor, 5)?;
        let version = frame[0];
        let length = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
        if length > MAX_RECORD_LEN {
            tracing::warn!(
                at = record_start,
                length,
                "entities.log frame invalid, truncating"
            );
            return Ok(record_start);
        }
        let payload_start = cursor + 5;
        let payload_end = payload_start + length as u64;
        if payload_end > size {
            // Truncated payload at the tail.
            return Ok(record_start);
        }
        let result = match version {
            RECORD_VERSION => replay_entity_put(
                &mut reader,
                payload_start,
                length as usize,
                small,
                large,
                resident_bytes,
                large_body_bytes,
            ),
            RECORD_VERSION_ENTITY_REMOVE => reader
                .bytes(payload_start, length as usize)
                .and_then(decode_entity_remove)
                .map(|hash| {
                    if let Some(h) = small.header(&hash) {
                        small.remove(&hash);
                        *resident_bytes -= h.size;
                    } else {
                        large.remove(&hash);
                    }
                }),
            _ => {
                // Unknown version — skip (forward-compat).
                tracing::warn!(version, "entities.log unknown record version, skipping");
                Ok(())
            }
        };
        if let Err(e) = result {
            tracing::warn!(at = record_start, error = %e, "entities.log record decode failed, skipping");
        }
        cursor = payload_end;
    }
    Ok(size)
}

/// One put record. The prefix (hash, type) is always read; the body only if it
/// is small.
fn replay_entity_put(
    reader: &mut ChunkReader<'_>,
    payload_start: u64,
    length: usize,
    small: &MemoryContentStore,
    large: &mut HashMap<Hash, LargeEntry>,
    resident_bytes: &mut u64,
    large_body_bytes: usize,
) -> Result<(), OpfsError> {
    // The hash's width follows its own format byte (§8.4.5).
    let first = reader.bytes(payload_start, length.min(1))?;
    let hash_len = head_hash_len(first)?;
    if length < hash_len + 2 {
        return Err(OpfsError::Decode("entity payload too short".into()));
    }
    let head = reader.bytes(payload_start, hash_len + 2)?;
    let hash =
        Hash::from_bytes(&head[..hash_len]).map_err(|e| OpfsError::Decode(format!("hash: {e}")))?;
    let type_len = u16::from_be_bytes([head[hash_len], head[hash_len + 1]]) as usize;
    let body_offset = hash_len + 2 + type_len;
    if body_offset > length {
        return Err(OpfsError::Decode("entity_type truncated".into()));
    }
    let data_len = length - body_offset;
    if data_len > large_body_bytes {
        let type_bytes = reader.bytes(payload_start + (hash_len + 2) as u64, type_len)?;
        let entity_type = std::str::from_utf8(type_bytes)
            .map_err(|e| OpfsError::Decode(format!("entity_type utf-8: {e}")))?
            .to_string();
        if small.has(&hash) || large.contains_key(&hash) {
            return Ok(());
        }
        large.insert(
            hash,
            LargeEntry {
                header: Header {
                    entity_type,
                    size: data_len as u64,
                },
                at: payload_start + body_offset as u64,
            },
        );
        return Ok(());
    }
    let payload = reader.bytes(payload_start, length)?;
    let entity_type = std::str::from_utf8(&payload[hash_len + 2..body_offset])
        .map_err(|e| OpfsError::Decode(format!("entity_type utf-8: {e}")))?
        .to_string();
    if small.has(&hash) || large.contains_key(&hash) {
        return Ok(());
    }
    *resident_bytes += data_len as u64;
    let _ = small.put(Entity {
        entity_type,
        data: payload[body_offset..].to_vec(),
        content_hash: hash,
    });
    Ok(())
}

/// Sequential reads of a journal through one reused buffer of at least
/// [`REPLAY_WINDOW`] bytes. A request outside the buffer refills it from the
/// requested offset, so skipping a large body costs nothing.
struct ChunkReader<'a> {
    journal: &'a JournalHandle,
    buf: Vec<u8>,
    start: u64,
}

impl<'a> ChunkReader<'a> {
    fn new(journal: &'a JournalHandle) -> Self {
        Self {
            journal,
            buf: Vec::new(),
            start: 0,
        }
    }

    /// `len` bytes at `at`. The caller has checked `at + len` is within the file.
    fn bytes(&mut self, at: u64, len: usize) -> Result<&[u8], OpfsError> {
        let end = at + len as u64;
        if at < self.start || end > self.start + self.buf.len() as u64 {
            let available = (self.journal.size - at) as usize;
            let want = len.max(REPLAY_WINDOW).min(available);
            if want < len {
                return Err(OpfsError::Decode("read past the end of the journal".into()));
            }
            self.buf.resize(want, 0);
            self.journal.read_exact_at(at, &mut self.buf)?;
            self.start = at;
        }
        let off = (at - self.start) as usize;
        Ok(&self.buf[off..off + len])
    }
}

fn replay_locations(bytes: &[u8], memory: &MemoryLocationIndex) -> Result<u64, OpfsError> {
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        let record_start = cursor;
        let (version, length, payload_start) = match read_frame(bytes, cursor) {
            FrameResult::Ok {
                version,
                length,
                payload_start,
            } => (version, length, payload_start),
            FrameResult::Torn => return Ok(record_start as u64),
            FrameResult::Invalid(msg) => {
                tracing::warn!(at = record_start, reason = %msg, "locations.log frame invalid, truncating");
                return Ok(record_start as u64);
            }
        };
        let payload_end = payload_start + length;
        if payload_end > bytes.len() {
            return Ok(record_start as u64);
        }
        let payload = &bytes[payload_start..payload_end];

        if version != RECORD_VERSION {
            tracing::warn!(version, "locations.log unknown record version, skipping");
        } else if let Err(e) = apply_location_record(payload, memory) {
            tracing::warn!(at = record_start, error = %e, "locations.log record decode failed, skipping");
        }
        cursor = payload_end;
    }
    Ok(bytes.len() as u64)
}

enum FrameResult {
    Ok {
        version: u8,
        length: usize,
        payload_start: usize,
    },
    /// Frame header itself is truncated (< 5 bytes remaining).
    Torn,
    /// Frame header is present but corrupt (length absurdly large, etc.).
    Invalid(String),
}

fn read_frame(bytes: &[u8], cursor: usize) -> FrameResult {
    if bytes.len() - cursor < 5 {
        return FrameResult::Torn;
    }
    let version = bytes[cursor];
    let length = u32::from_be_bytes([
        bytes[cursor + 1],
        bytes[cursor + 2],
        bytes[cursor + 3],
        bytes[cursor + 4],
    ]);
    if length > MAX_RECORD_LEN {
        return FrameResult::Invalid(format!("record length {length} exceeds max"));
    }
    FrameResult::Ok {
        version,
        length: length as usize,
        payload_start: cursor + 5,
    }
}

/// Wire length of the hash at the head of `payload`, read from its own leading
/// format byte.
///
/// **Never assume a width** (`SPECIFICATION-FORMAT` §8.4.5): the writer emits
/// `Hash::to_bytes`, which is 33 bytes under ECFv1-SHA-256 (`0x00`) and 49
/// under ECFv1-SHA-384 (`0x01`). A fixed 33 here framed every subsequent field
/// from the wrong offset the moment a peer's home format was not SHA-256 — a
/// write-shape/read-shape asymmetry inside one file, silent while one algorithm
/// ships. Single-byte format codes only, as everywhere else in this tree: no
/// multi-byte LEB128 code is allocated (v7.67 §5.4).
fn head_hash_len(payload: &[u8]) -> Result<usize, OpfsError> {
    let code = *payload
        .first()
        .ok_or_else(|| OpfsError::Decode("payload carries no hash".into()))?;
    entity_hash::digest_len_for_format(code)
        .map(|digest| 1 + digest)
        .ok_or_else(|| OpfsError::Decode(format!("unsupported content_hash_format {code:#04x}")))
}

fn apply_location_record(payload: &[u8], memory: &MemoryLocationIndex) -> Result<(), OpfsError> {
    if payload.is_empty() {
        return Err(OpfsError::Decode("location payload empty".into()));
    }
    let op = payload[0];
    if payload.len() < 3 {
        return Err(OpfsError::Decode("location payload truncated".into()));
    }
    let path_len = u16::from_be_bytes([payload[1], payload[2]]) as usize;
    let path_start = 3;
    let path_end = path_start + path_len;
    if path_end > payload.len() {
        return Err(OpfsError::Decode("location path truncated".into()));
    }
    let path = std::str::from_utf8(&payload[path_start..path_end])
        .map_err(|e| OpfsError::Decode(format!("path utf-8: {e}")))?;
    match op {
        LOC_OP_SET => {
            let hash_start = path_end;
            // Width follows the hash's own format byte, never a constant (§8.4.5).
            let hash_end = hash_start + head_hash_len(&payload[hash_start..])?;
            if hash_end > payload.len() {
                return Err(OpfsError::Decode("location hash truncated".into()));
            }
            let hash = Hash::from_bytes(&payload[hash_start..hash_end])
                .map_err(|e| OpfsError::Decode(format!("hash: {e}")))?;
            memory.set(path, hash);
            Ok(())
        }
        LOC_OP_REMOVE => {
            memory.remove(path);
            Ok(())
        }
        other => Err(OpfsError::Decode(format!("unknown location op: {other}"))),
    }
}

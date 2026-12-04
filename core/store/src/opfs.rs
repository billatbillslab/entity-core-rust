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
//! records ignored or upgraded at compaction. The format and the replay live
//! in `journal.rs`, which runs natively under `make test` too.
//!
//! ⛔ **Only a torn TAIL is truncated** (`B-153` H1): a final record that runs
//! past the end of the file, or zeros to the end. Any other frame that is not a
//! record is damage — replay resyncs to the next record that validates (a put
//! whose body hashes to its key) and **truncates nothing**, so one damaged
//! length no longer deletes every record after it. Counted in
//! [`OpfsHealth::journal_damage`]. ⛔ And a writer refuses a record over the
//! record limit rather than framing one replay would reject (H2).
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

pub use crate::journal::JournalDamage;
use crate::journal::{
    encode_entity_record, encode_entity_remove, encode_location_remove, encode_location_set,
    hashes_to, replay_entities, replay_locations, EntityMirror, JournalError, JournalSource,
    LargeEntry,
};
use crate::js_error::js_failure;
use crate::{
    CasError, ContentStore, Header, LoadFuture, LocationEntry, LocationIndex, MemoryContentStore,
    MemoryLocationIndex, StoreError, LARGE_BODY_BYTES,
};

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

impl From<JournalError> for OpfsError {
    fn from(e: JournalError) -> Self {
        match e {
            JournalError::Io(m) => OpfsError::Io(m),
            other => OpfsError::Decode(other.to_string()),
        }
    }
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
        .map_err(|e| OpfsError::Unavailable(format!("no navigator: {}", js_failure(&e))))?;
    let storage = js_sys::Reflect::get(&navigator, &"storage".into())
        .map_err(|e| OpfsError::Unavailable(format!("no navigator.storage: {}", js_failure(&e))))?;
    let get_dir_fn = js_sys::Reflect::get(&storage, &"getDirectory".into()).map_err(|e| {
        OpfsError::Unavailable(format!("no storage.getDirectory: {}", js_failure(&e)))
    })?;
    let get_dir_fn: js_sys::Function = get_dir_fn
        .dyn_into()
        .map_err(|_| OpfsError::Unavailable("storage.getDirectory not a function".into()))?;
    let dir_promise = get_dir_fn.call0(&storage).map_err(|e| {
        OpfsError::Unavailable(format!("getDirectory call failed: {}", js_failure(&e)))
    })?;
    let dir_js = JsFuture::from(js_sys::Promise::from(dir_promise))
        .await
        .map_err(|e| OpfsError::Unavailable(format!("getDirectory: {}", js_failure(&e))))?;
    let mut current: web_sys::FileSystemDirectoryHandle = dir_js
        .dyn_into()
        .map_err(|_| OpfsError::Unavailable("getDirectory returned non-directory".into()))?;

    for component in root.split('/').filter(|s| !s.is_empty() && *s != ".") {
        let opts = FileSystemGetDirectoryOptions::new();
        opts.set_create(true);
        let child_promise = current.get_directory_handle_with_options(component, &opts);
        let child_js = JsFuture::from(child_promise).await.map_err(|e| {
            OpfsError::Io(format!(
                "get_directory_handle({component}): {}",
                js_failure(&e)
            ))
        })?;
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

/// A test's injected flush failure (`testing::fail_flushes`); never in a build.
fn flush_fault() -> Result<(), OpfsError> {
    #[cfg(feature = "testing")]
    testing::flush_fault()?;
    Ok(())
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
        let file_js = JsFuture::from(file_promise).await.map_err(|e| {
            OpfsError::Io(format!("get_file_handle({filename}): {}", js_failure(&e)))
        })?;
        let file_handle: FileSystemFileHandle = file_js
            .dyn_into()
            .map_err(|_| OpfsError::Io("getFileHandle returned non-file".into()))?;

        let sah_promise = file_handle.create_sync_access_handle();
        let sah_js = JsFuture::from(sah_promise)
            .await
            .map_err(|e| OpfsError::Io(format!("createSyncAccessHandle: {}", js_failure(&e))))?;
        let handle: FileSystemSyncAccessHandle = sah_js
            .dyn_into()
            .map_err(|_| OpfsError::Io("createSyncAccessHandle returned wrong type".into()))?;

        let size = handle
            .get_size()
            .map_err(|e| OpfsError::Io(format!("getSize: {}", js_failure(&e))))?
            as u64;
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
            .map_err(|e| OpfsError::Io(format!("read: {}", js_failure(&e))))?;
        Ok(buf)
    }

    /// Append `bytes` at the current cursor and flush. Updates `self.size`.
    fn append_and_flush(&mut self, bytes: &[u8]) -> Result<(), OpfsError> {
        #[cfg(feature = "testing")]
        testing::append_fault()?;
        let opts = FileSystemReadWriteOptions::new();
        opts.set_at(self.size as f64);
        let written = self
            .handle
            .write_with_u8_array_and_options(bytes, &opts)
            .map_err(|e| OpfsError::Io(format!("write: {}", js_failure(&e))))?
            as u64;
        if written != bytes.len() as u64 {
            return Err(OpfsError::Io(format!(
                "short write: requested {} got {}",
                bytes.len(),
                written
            )));
        }
        let before = self.size;
        self.size += written;
        // ⛔ A write that did not flush is UNDONE, so a caller that is told it
        // failed is told the truth (W-B6): a remove answered `false` whose
        // record was in the file made the entity vanish at the next boot.
        let flushed = flush_fault().and_then(|()| {
            self.handle
                .flush()
                .map_err(|e| OpfsError::Io(format!("flush: {}", js_failure(&e))))
        });
        if let Err(e) = flushed {
            return match self.truncate(before) {
                Ok(()) => Err(OpfsError::Io(format!("{e} (the write was undone)"))),
                Err(undo) => Err(OpfsError::Io(format!(
                    "{e}, and the write could not be undone ({undo}): it may be found at the next boot"
                ))),
            };
        }
        Ok(())
    }

    /// Fill `buf` from `at`, or fail: a short read is an error, never a
    /// shorter body.
    fn read_exact_at(&self, at: u64, buf: &mut [u8]) -> Result<(), OpfsError> {
        let opts = FileSystemReadWriteOptions::new();
        opts.set_at(at as f64);
        let read = self
            .handle
            .read_with_u8_array_and_options(buf, &opts)
            .map_err(|e| OpfsError::Io(format!("read at {at}: {}", js_failure(&e))))?
            as usize;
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
            .map_err(|e| OpfsError::Io(format!("truncate: {}", js_failure(&e))))?;
        self.size = new_size;
        self.handle
            .flush()
            .map_err(|e| OpfsError::Io(format!("flush after truncate: {}", js_failure(&e))))?;
        Ok(())
    }
}

impl JournalSource for JournalHandle {
    fn source_size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, at: u64, buf: &mut [u8]) -> Result<(), JournalError> {
        self.read_exact_at(at, buf)
            .map_err(|e| JournalError::Io(e.to_string()))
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

struct ContentInner {
    journal: JournalHandle,
    large: HashMap<Hash, LargeEntry>,
    /// Bytes of the small bodies held in memory (`entity.data`).
    resident_bytes: u64,
    held_large_bytes: u64,
    disk_reads: u64,
    disk_read_errors: u64,
    damage: JournalDamage,
    records_refused: u64,
    remove_write_failures: u64,
    /// Large bodies a read found not to hash to their key: never served, not
    /// claimed by `has`, removable, and replaced by a put of the true bytes.
    quarantined: HashSet<Hash>,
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
    /// What this open's replay of `entities.log` found wrong with it. Damage is
    /// stepped over and kept, never truncated (`B-153` H1). **Should be all 0
    /// but `torn_tail_bytes`.**
    pub journal_damage: JournalDamage,
    /// Puts refused because the record would be over the journal's record limit
    /// (`B-153` H2): an `Err` to the caller, nothing written. Should be 0.
    pub records_refused: u64,
    /// Removes whose remove record could not be written: the entity is kept and
    /// the remove reported `false` (`B-153` M4). Should be 0.
    pub remove_write_failures: u64,
    /// Large bodies quarantined because their bytes did not re-hash on a read
    /// (W-B6). Should be 0.
    pub quarantined: usize,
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
        let end = replay_entities(
            &journal,
            &mut EntityMirror {
                small: &small,
                large: &mut large,
                resident_bytes: &mut resident_bytes,
                large_body_bytes,
                bodies_not_matching: 0,
            },
        )?;
        // ⛔ Only a torn TAIL is cut (`journal.rs`); damage is kept in the file.
        if let Some(at) = end.truncate_to {
            journal.truncate(at)?;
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
                damage: end.damage,
                records_refused: 0,
                remove_write_failures: 0,
                quarantined: HashSet::new(),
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
            journal_damage: inner.damage.clone(),
            records_refused: inner.records_refused,
            remove_write_failures: inner.remove_write_failures,
            quarantined: inner.quarantined.len(),
        }
    }

    /// A held large body, read from the journal and re-hashed. `Ok(None)`: not
    /// held. **`Err`: held, and could not be produced** — a read that failed, or
    /// bytes that do not hash to the key, which are quarantined, never deleted
    /// (W-B6; the IndexedDB store's `read_large`).
    fn read_large(&self, hash: &Hash) -> Result<Option<Entity>, StoreError> {
        let mut inner = self.lock();
        if inner.quarantined.contains(hash) {
            return Err(not_its_hash(hash));
        }
        let Some(entry) = inner.large.get(hash) else {
            return Ok(None);
        };
        let (at, header) = (entry.at, entry.header.clone());
        let mut data = vec![0u8; header.size as usize];
        inner.disk_reads += 1;
        if let Err(e) = inner.journal.read_exact_at(at, &mut data) {
            inner.disk_read_errors += 1;
            tracing::error!(
                hash = %hash,
                at,
                size = header.size,
                error = %e,
                "opfs: a large body this store holds could not be read from entities.log"
            );
            return Err(StoreError::Internal(format!(
                "storage_error: {hash} could not be read from entities.log: {e}"
            )));
        }
        if !hashes_to(&header.entity_type, &data, hash) {
            inner.large.remove(hash);
            inner.held_large_bytes -= header.size;
            inner.quarantined.insert(*hash);
            tracing::error!(
                hash = %hash,
                at,
                "opfs: a large body does not hash to its key — quarantined, not deleted; a put of the true bytes replaces it"
            );
            return Err(not_its_hash(hash));
        }
        Ok(Some(Entity {
            entity_type: header.entity_type,
            data,
            content_hash: *hash,
        }))
    }
}

fn not_its_hash(hash: &Hash) -> StoreError {
    StoreError::Internal(format!(
        "storage_error: the stored bytes of {hash} do not match its hash (quarantined; fetching it again replaces them)"
    ))
}

/// A journal write that failed, as the store reports it: a full disk is
/// [`StoreError::Full`] (nothing was written), anything else `Internal`.
fn write_error(what: &str, e: impl std::fmt::Display) -> StoreError {
    let message = format!("{what}: {e}");
    if crate::flush_policy::is_quota_error(&message) {
        StoreError::Full(message)
    } else {
        StoreError::Internal(message)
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
        // ⛔ A record replay would reject is refused, never written (`B-153` H2):
        // over the record limit it was framed with a wrapped length and lost at
        // the next boot.
        let record = match encode_entity_record(&hash, &entity) {
            Ok(r) => r,
            Err(e) => {
                self.lock().records_refused += 1;
                tracing::error!(hash = %hash, size = entity.data.len(), error = %e, "opfs entities.log: put refused");
                return Err(StoreError::Internal(format!("opfs entities.log: {e}")));
            }
        };
        let mut inner = self.lock();
        let record_start = inner.journal.size;
        // The maps move only once the bytes are on disk, so a failed append
        // leaves nothing in memory that the next boot would not find.
        inner
            .journal
            .append_and_flush(&record)
            .map_err(|e| write_error("opfs entities.log", e))?;
        // The true bytes of a quarantined body: the record just written is the
        // one the next boot holds (a later put of a held large hash wins).
        inner.quarantined.remove(&hash);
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
    /// (OPFS reads are synchronous in a worker, so there is no cold miss here),
    /// and re-hashed. A large body that cannot be produced is `None` here and
    /// `Err` from [`load`](ContentStore::load).
    // step 5 deletes: this store's own synchronous `get`; its in-memory tier
    // is a `MemoryContentStore`, whose `get` is a map read.
    #[allow(clippy::disallowed_methods)]
    fn get(&self, hash: &Hash) -> Option<Entity> {
        if let Some(e) = self.small.get(hash) {
            return Some(e);
        }
        self.read_large(hash).ok().flatten()
    }

    /// ⛔ `Err` is held-and-unreadable, never absence (W-B6): the default
    /// (`Ok(get)`) answered a failed read as *not held*.
    // step 5: the in-memory tier is a `MemoryContentStore`, whose `get` is a
    // map read that neither waits nor fails; a body off memory is read below.
    #[allow(clippy::disallowed_methods)]
    fn load<'a>(&'a self, hash: &'a Hash) -> LoadFuture<'a> {
        let result = match self.small.get(hash) {
            Some(e) => Ok(Some(e)),
            None => self.read_large(hash),
        };
        Box::pin(std::future::ready(result))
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
    ///
    /// ⛔ **A remove whose record did not land removes nothing** (`B-153` M4):
    /// the entity stays, in memory as on disk, the remove returns `false`, and it
    /// is counted (`remove_write_failures`). It used to leave memory and return
    /// `true`, and the entity came back at the next boot — a deleted file
    /// reappearing.
    fn remove(&self, hash: &Hash) -> bool {
        let mut inner = self.lock();
        let size = if let Some(h) = self.small.header(hash) {
            h.size
        } else if let Some(e) = inner.large.get(hash) {
            e.header.size
        } else if inner.quarantined.contains(hash) {
            0
        } else {
            return false;
        };
        if let Err(e) = inner.journal.append_and_flush(&encode_entity_remove(hash)) {
            inner.remove_write_failures += 1;
            tracing::error!(hash = %hash, error = %e, "opfs entities.log: remove record not written; the entity is kept");
            return false;
        }
        if self.small.remove(hash) {
            inner.resident_bytes -= size;
        } else if inner.large.remove(hash).is_some() {
            inner.held_large_bytes -= size;
        } else {
            inner.quarantined.remove(hash);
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
    damage: JournalDamage,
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
        let end = replay_locations(bytes.as_slice(), &memory)?;
        drop(bytes);
        // ⛔ Only a torn TAIL is cut (`journal.rs`); damage is kept in the file.
        if let Some(at) = end.truncate_to {
            journal.truncate(at)?;
        }
        Ok(Self {
            memory,
            damage: end.damage,
            journal: Mutex::new(RefCell::new(journal)),
            unsynced: Mutex::new(HashSet::new()),
        })
    }

    /// What this open's replay of `locations.log` found wrong with it (`B-153`
    /// H1). Damage is stepped over and kept, never truncated.
    pub fn journal_damage(&self) -> JournalDamage {
        self.damage.clone()
    }

    /// The path is bound to `hash` in memory and on disk, so a set of it is a
    /// no-op. (The kernel re-binds every core type at every boot.)
    // the storage layer: implements and forwards the synchronous index (step 4's lock is for its consumers)
    #[allow(clippy::disallowed_methods)]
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
        let bytes = encode_location_set(path, hash)?;
        let guard = self
            .journal
            .lock()
            .map_err(|e| OpfsError::Io(format!("locations.log poisoned: {e}")))?;
        let result = guard.borrow_mut().append_and_flush(&bytes);
        result
    }

    fn append_remove(&self, path: &str) -> Result<(), OpfsError> {
        let bytes = encode_location_remove(path)?;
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

// the storage layer: implements and forwards the synchronous index (step 4's lock is for its consumers)
#[allow(clippy::disallowed_methods)]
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

    fn lookup<'a>(&'a self, path: &'a str) -> crate::IndexFuture<'a, Option<Hash>> {
        self.memory.lookup(path)
    }

    fn probe<'a>(&'a self, path: &'a str) -> crate::IndexFuture<'a, bool> {
        self.memory.probe(path)
    }

    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> crate::IndexFuture<'a, crate::ScanPage> {
        self.memory.scan(prefix, after, limit)
    }
}

/// Faults a browser test plants in the journals. Never in a shipped build.
#[cfg(feature = "testing")]
pub mod testing {
    use super::OpfsError;

    thread_local! {
        static FAIL_APPENDS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static FAIL_FLUSHES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Make every journal flush fail AFTER its write landed, until set back.
    pub fn fail_flushes(on: bool) {
        FAIL_FLUSHES.with(|f| f.set(on));
    }

    pub(super) fn flush_fault() -> Result<(), OpfsError> {
        if FAIL_FLUSHES.with(|f| f.get()) {
            return Err(OpfsError::Io(
                "flush: UnknownError: injected by a test".into(),
            ));
        }
        Ok(())
    }

    /// Make every journal append fail (a full disk, a lost handle) until set
    /// back. Reads are untouched.
    pub fn fail_appends(on: bool) {
        FAIL_APPENDS.with(|f| f.set(on));
    }

    pub(super) fn append_fault() -> Result<(), OpfsError> {
        if FAIL_APPENDS.with(|f| f.get()) {
            return Err(OpfsError::Io(
                "QuotaExceededError: injected by a test".into(),
            ));
        }
        Ok(())
    }
}

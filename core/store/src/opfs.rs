//! OPFS-backed ContentStore and LocationIndex for WASM workers.
//!
//! Feature-gated behind `wasm-persist`. **A medium beneath the shared
//! write-behind core** ([`write_behind`](crate::write_behind)), as IndexedDB is
//! (`PLAN-2026-11-18-a` step 5 (e)): the core holds the index, the queue, the
//! one bounded body cache and every counter; this file holds two append-only
//! journals and where each body sits in them. The I/O layer is OPFS
//! `FileSystemSyncAccessHandle`.
//!
//! # What is in memory
//!
//! The index — every entity's header and its body's offset, every location —
//! and no body but what the core queues for write or its cache keeps. A `load`
//! of any other body is one positioned synchronous read of `entities.log`,
//! re-hashed by the core. Boot replays headers only, through a bounded window,
//! and reads no body. Until step 5 (e) this store kept every body of 64 KiB or
//! less in memory (`OpfsOptions::large_body_bytes`), beside a cache and
//! counters of its own; there is one cache now, and no line.
//!
//! # Writes
//!
//! Write-behind, as on IndexedDB: a write lands in memory, is queued, and the
//! core commits what is queued as one batch ([`write_behind::Backend`]). **A
//! write is saved once [`WriteBehind::durable_through`] says so** — a dispatched
//! write before it answers (its scope's commit), any other one when the batch
//! holding it lands (`checkpoint`, `entity_store::scope::commit_now`).
//!
//! ⛔ **A batch is atomic against a failure, and prefix-safe against a crash.**
//! Its records are appended as three runs, each flushed before the next —
//! entity puts, then location records, then entity removes — and any failure
//! truncates both journals back to where the batch began, so the core retries
//! it whole. A crash between two runs leaves a prefix: bodies without the
//! bindings that name them (harmless: content-addressed), or a remove not yet
//! written (the entity is still held at the next boot). Never a binding to a
//! body that is not there. One file per log is the existing format; a commit
//! marker across both would be a format change, and is not made.
//!
//! - Single-writer per file is enforced by OPFS (a second
//!   `createSyncAccessHandle` on the same file throws). Single-threaded
//!   WASM workers satisfy this trivially.
//!
//! # Record framing (unchanged: every profile written before reads as it is)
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
//! record limit rather than framing one replay would reject (H2): the core asks
//! before it queues the put (`Backend::refuse`).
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
//! hash writes nothing. A remove appends a remove record, so a removed entity
//! stays removed after a restart; its bytes stay in the file until compaction
//! (not built: `B-153` P4). A build from before remove records skips version 2
//! as unknown, so after a rollback a removed entity reads as held again —
//! which is what a remove meant in that build.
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
use std::collections::HashMap;
use std::rc::Rc;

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
    encode_entity_record_head, encode_entity_remove, encode_location_remove, encode_location_set,
    replay_entities, replay_locations, BodyAt, EntityMirror, JournalError, JournalSource,
};
use crate::js_error::js_failure;
use crate::write_behind::{
    store_parts, BatchView, Bodies, DiskBody, IdbContentStore, IdbError, IdbLocationIndex,
    LocalFuture, Op, WasmExec,
};
pub use crate::write_behind::{FlushHealth, WriteBehind, DEFAULT_CACHE_BYTES};
use crate::{
    CasError, ContentStore, Header, LoadFuture, LoadResult, LocationEntry, LocationIndex,
    MemoryLocationIndex, StoreError,
};

/// The checkpoint handle of an OPFS store: the shared core's, as on IndexedDB.
pub type OpfsCheckpoint = WriteBehind;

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

    /// Append `bytes` at the current cursor, unflushed. Updates `self.size`.
    /// A batch appends its records, then [`Self::flush`]es once; a failure
    /// anywhere is undone by the caller's truncate to where the batch began.
    fn append(&mut self, bytes: &[u8]) -> Result<(), OpfsError> {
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
        self.size += written;
        Ok(())
    }

    /// Make what was appended durable. ⛔ A batch whose flush failed is UNDONE
    /// by its caller (W-B6: a write reported failed whose record was in the
    /// file took effect at the next boot).
    fn flush(&mut self) -> Result<(), OpfsError> {
        flush_fault()?;
        self.handle
            .flush()
            .map_err(|e| OpfsError::Io(format!("flush: {}", js_failure(&e))))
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
// OpfsStore — factory holding both halves over one core
// ---------------------------------------------------------------------------

/// How an [`OpfsStore`] is opened: the shared core's two bounds, as
/// IndexedDB's [`IdbOptions`](crate::idb) has them. There is no size line.
#[derive(Debug, Clone)]
pub struct OpfsOptions {
    /// The body cache's bound, in bytes of `data`: what of the bodies on disk
    /// stays in memory, of any size. 0 caches nothing.
    pub cache_bytes: u64,
    /// The bound on bytes held in memory waiting for the disk
    /// ([`WriteBehind::set_unsaved_limit`]). `None`, the default: unbounded.
    pub unsaved_limit_bytes: Option<u64>,
}

impl Default for OpfsOptions {
    fn default() -> Self {
        Self {
            cache_bytes: DEFAULT_CACHE_BYTES,
            unsaved_limit_bytes: None,
        }
    }
}

/// Factory that opens both OPFS journal files, replays them, and exposes the
/// two stores over the shared core plus its checkpoint handle. Mirrors
/// `IdbStore`'s shape.
pub struct OpfsStore {
    content_store: OpfsContentStore,
    location_index: OpfsLocationIndex,
    checkpoint: OpfsCheckpoint,
}

impl OpfsStore {
    /// Open (or create) the entity store under the OPFS subdirectory `root`.
    ///
    /// `root` is a slash-separated path under the OPFS root. Empty string
    /// uses the OPFS root directly (single-instance case). Intermediate
    /// directories are created if they don't exist.
    ///
    /// Acquires exclusive `SyncAccessHandle`s for both journal files and
    /// replays them into the index. Async because OPFS handle acquisition uses
    /// Promises; reads and writes after open are sync.
    ///
    /// Multiple `OpfsStore` instances in the same origin must use distinct
    /// `root` paths — `createSyncAccessHandle` is exclusive per file, so two
    /// stores rooted at the same directory will collide on `entities.log`.
    /// ⚠ The files are released when the store, every checkpoint handle and
    /// every drain it spawned are gone: checkpoint, and drop the handles,
    /// before reopening the same root in one worker.
    pub async fn open(root: &str) -> Result<Self, OpfsError> {
        Self::open_with(root, OpfsOptions::default()).await
    }

    /// [`Self::open`] with options.
    pub async fn open_with(root: &str, options: OpfsOptions) -> Result<Self, OpfsError> {
        let dir = resolve_directory(root).await?;
        let mut entities = JournalHandle::open_in(&dir, FILENAME_ENTITIES).await?;
        let mut locations = JournalHandle::open_in(&dir, FILENAME_LOCATIONS).await?;

        let mut found: HashMap<Hash, BodyAt> = HashMap::new();
        let end = replay_entities(&entities, &mut EntityMirror { bodies: &mut found })?;
        // ⛔ Only a torn TAIL is cut (`journal.rs`); damage is kept in the file.
        if let Some(at) = end.truncate_to {
            entities.truncate(at)?;
        }
        let entity_damage = end.damage;

        let memory = MemoryLocationIndex::new();
        let bytes = locations.read_all()?;
        let end = replay_locations(bytes.as_slice(), &memory)?;
        drop(bytes);
        if let Some(at) = end.truncate_to {
            locations.truncate(at)?;
        }
        let location_damage = end.damage;

        // The index is the core's, the offsets the medium's.
        let mut bodies = Bodies::new(options.cache_bytes);
        let mut offsets = HashMap::with_capacity(found.len());
        for (hash, BodyAt { header, at }) in found {
            bodies.hold(hash, header);
            offsets.insert(hash, at);
        }
        tracing::info!(
            held = bodies.headers.len(),
            held_bytes = bodies.held_bytes,
            ?entity_damage,
            ?location_damage,
            "opfs open"
        );
        let backend = Rc::new(OpfsBackend {
            journals: RefCell::new(Journals {
                entities,
                locations,
                offsets,
            }),
        });
        let checkpoint = WriteBehind::new(backend.clone(), Rc::new(WasmExec), bodies);
        checkpoint.set_unsaved_limit(options.unsaved_limit_bytes);
        let (content, index) = store_parts(checkpoint.clone(), memory);
        Ok(Self {
            content_store: OpfsContentStore {
                inner: content,
                backend,
                damage: entity_damage,
            },
            location_index: OpfsLocationIndex {
                inner: index,
                damage: location_damage,
            },
            checkpoint,
        })
    }

    /// The shared checkpoint handle. Grab this **before** `into_parts()`.
    pub fn checkpoint(&self) -> OpfsCheckpoint {
        self.checkpoint.clone()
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
// The medium: two journals and where each body sits
// ---------------------------------------------------------------------------

struct Journals {
    entities: JournalHandle,
    locations: JournalHandle,
    /// Where each held body's first byte is in `entities.log`: the medium's
    /// half of the index (the header is the core's).
    offsets: HashMap<Hash, u64>,
}

/// The OPFS journals as the shared core's [`Backend`](crate::write_behind::Backend).
pub(crate) struct OpfsBackend {
    journals: RefCell<Journals>,
}

/// A journal failure as the core reports it: the cause, which names a full
/// disk (`QuotaExceededError`) when it was one, so a scope's commit is `507`.
fn medium_error(e: OpfsError) -> IdbError {
    IdbError::Io(format!("opfs: {e}"))
}

/// Append `batch` to the journals: puts, then locations, then removes, each run
/// flushed before the next (module doc). `placed` and `removed` collect what
/// the offsets gain and lose once the whole batch has landed.
fn append_batch(
    j: &mut Journals,
    batch: &BatchView<'_>,
    placed: &mut Vec<(Hash, u64)>,
    removed: &mut Vec<Hash>,
) -> Result<(), OpfsError> {
    for (key, op) in batch.entities {
        let Op::PutBody = op else { continue };
        let Some(entity) = Hash::from_bytes(key).ok().and_then(|h| batch.body(&h)) else {
            // Forgotten since it was queued, and a forget queues its delete
            // over this put; so this is not reached. Never a record without
            // its body.
            tracing::warn!("opfs flush: a queued body is gone; not written");
            continue;
        };
        let head = match encode_entity_record_head(&entity.content_hash, entity) {
            Ok(head) => head,
            // `Backend::refuse` turned it away before it was queued.
            Err(e) => {
                tracing::error!(hash = %entity.content_hash, error = %e, "opfs flush: a queued body has no record; not written");
                continue;
            }
        };
        j.entities.append(&head)?;
        placed.push((entity.content_hash, j.entities.size));
        j.entities.append(&entity.data)?;
    }
    if !placed.is_empty() {
        j.entities.flush()?;
    }

    let mut bound = false;
    for (path, op) in batch.locations {
        let record = match op {
            Op::Put(hash) => Hash::from_bytes(hash)
                .map_err(|e| JournalError::Decode(format!("hash: {e}")))
                .and_then(|h| encode_location_set(path, &h)),
            Op::Delete => encode_location_remove(path),
            Op::PutBody => continue,
        };
        match record {
            Ok(record) => {
                j.locations.append(&record)?;
                bound = true;
            }
            // A path over the journal's u16: the binding stands in memory and
            // is not journaled. Failing the batch would fail every retry.
            Err(e) => {
                tracing::error!(%path, error = %e, "opfs flush: a binding cannot be journaled — it is lost at the next boot");
            }
        }
    }
    if bound {
        j.locations.flush()?;
    }

    // The entity's header record is derived from its put record at replay:
    // `batch.headers` has nothing to add here.
    for (key, op) in batch.entities {
        if !matches!(op, Op::Delete) {
            continue;
        }
        let Ok(hash) = Hash::from_bytes(key) else {
            continue;
        };
        j.entities.append(&encode_entity_remove(&hash))?;
        removed.push(hash);
    }
    if !removed.is_empty() {
        j.entities.flush()?;
    }
    Ok(())
}

impl crate::write_behind::Backend for OpfsBackend {
    /// Written whole, synchronously, before this returns: the commit it hands
    /// back is ready. On a failure both journals are cut back to where the
    /// batch began — nothing of it is on disk — and the core retries it.
    fn begin_batch(
        &self,
        batch: &BatchView<'_>,
    ) -> Result<LocalFuture<Result<(), IdbError>>, IdbError> {
        let mut j = self.journals.borrow_mut();
        let (entities_at, locations_at) = (j.entities.size, j.locations.size);
        let (mut placed, mut removed) = (Vec::new(), Vec::new());
        if let Err(e) = append_batch(&mut j, batch, &mut placed, &mut removed) {
            let undone = j
                .entities
                .truncate(entities_at)
                .and_then(|()| j.locations.truncate(locations_at));
            return Err(medium_error(match undone {
                Ok(()) => OpfsError::Io(format!("{e} (the batch was undone)")),
                Err(undo) => OpfsError::Io(format!(
                    "{e}, and the batch could not be undone ({undo}): part of it may be found at the next boot"
                )),
            }));
        }
        for (hash, at) in placed {
            j.offsets.insert(hash, at);
        }
        for hash in removed {
            j.offsets.remove(&hash);
        }
        Ok(Box::pin(std::future::ready(Ok(()))))
    }

    /// One positioned synchronous read: ready at once. Re-hashed by the core.
    fn read(&self, hash: &Hash, header: &Header) -> LocalFuture<Result<DiskBody, IdbError>> {
        let j = self.journals.borrow();
        let result = match j.offsets.get(hash) {
            None => Ok(DiskBody::Absent),
            Some(&at) => {
                let mut data = vec![0u8; header.size as usize];
                match j.entities.read_exact_at(at, &mut data) {
                    Ok(()) => Ok(DiskBody::Found(Entity {
                        entity_type: header.entity_type.clone(),
                        data,
                        content_hash: *hash,
                    })),
                    Err(e) => Err(medium_error(OpfsError::Io(format!(
                        "{hash} could not be read from entities.log at {at}: {e}"
                    )))),
                }
            }
        };
        Box::pin(std::future::ready(result))
    }

    /// ⛔ `B-153` H2: a record replay would reject is refused, never written —
    /// over the record limit it was framed with a wrapped length and lost at
    /// the next boot.
    /// Each held body's offset, under its hash.
    fn index_bytes(&self) -> u64 {
        self.journals.borrow().offsets.len() as u64 * (crate::HASH_WIRE_BYTES + 8)
    }

    fn refuse(&self, entity: &Entity) -> Option<String> {
        encode_entity_record_head(&entity.content_hash, entity)
            .err()
            .map(|e| format!("opfs entities.log: {e}"))
    }
}

// ---------------------------------------------------------------------------
// OpfsContentStore / OpfsLocationIndex — the core's two halves, and the journals' figures
// ---------------------------------------------------------------------------

/// What an OPFS store holds and how its journals are: the shared core's
/// [`FlushHealth`], field for field what the IndexedDB store reports, and the
/// journals' own.
#[derive(Debug, Clone, Default)]
pub struct OpfsHealth {
    /// The core's figures: what is held, cached, queued, read, refused.
    pub store: FlushHealth,
    /// Size of `entities.log`, including what has been removed (nothing
    /// compacts it yet).
    pub journal_bytes: u64,
    /// What this open's replay of `entities.log` found wrong with it. Damage is
    /// stepped over and kept, never truncated (`B-153` H1). **Should be all 0
    /// but `torn_tail_bytes`.**
    pub journal_damage: JournalDamage,
}

/// `ContentStore` over the shared core, its bodies in `entities.log`.
pub struct OpfsContentStore {
    inner: IdbContentStore,
    backend: Rc<OpfsBackend>,
    damage: JournalDamage,
}

// SAFETY: WASM is single-threaded. The `JsValue` inside `FileSystemSyncAccessHandle`
// is `!Send + !Sync` to prevent cross-thread access in mixed-target code, but on
// wasm32-unknown-unknown there is no other thread. As for `IdbContentStore`.
unsafe impl Send for OpfsContentStore {}
unsafe impl Sync for OpfsContentStore {}

impl OpfsContentStore {
    pub fn health(&self) -> OpfsHealth {
        OpfsHealth {
            store: self.inner.flusher.health(),
            journal_bytes: self.backend.journals.borrow().entities.size,
            journal_damage: self.damage.clone(),
        }
    }

    /// The shared checkpoint handle, as [`OpfsStore::checkpoint`].
    pub fn checkpoint(&self) -> OpfsCheckpoint {
        self.inner.flusher.clone()
    }
}

impl ContentStore for OpfsContentStore {
    fn put(&self, entity: Entity) -> Result<Hash, StoreError> {
        self.inner.put(entity)
    }

    fn has(&self, hash: &Hash) -> bool {
        self.inner.has(hash)
    }

    fn header(&self, hash: &Hash) -> Option<Header> {
        self.inner.header(hash)
    }

    fn load<'a>(&'a self, hash: &'a Hash) -> LoadFuture<'a> {
        self.inner.load(hash)
    }

    fn load_now(&self, hash: &Hash) -> Option<LoadResult> {
        self.inner.load_now(hash)
    }

    fn load_uncached<'a>(&'a self, hash: &'a Hash) -> LoadFuture<'a> {
        self.inner.load_uncached(hash)
    }

    fn remove(&self, hash: &Hash) -> bool {
        self.inner.remove(hash)
    }

    fn len(&self) -> usize {
        self.inner.len()
    }
}

/// `LocationIndex` over the shared core, its bindings in `locations.log`.
pub struct OpfsLocationIndex {
    inner: IdbLocationIndex,
    damage: JournalDamage,
}

// SAFETY: see OpfsContentStore.
unsafe impl Send for OpfsLocationIndex {}
unsafe impl Sync for OpfsLocationIndex {}

impl OpfsLocationIndex {
    /// What this open's replay of `locations.log` found wrong with it (`B-153`
    /// H1). Damage is stepped over and kept, never truncated.
    pub fn journal_damage(&self) -> JournalDamage {
        self.damage.clone()
    }
}

// the storage layer: implements and forwards the synchronous index (step 4's lock is for its consumers)
#[allow(clippy::disallowed_methods)]
impl LocationIndex for OpfsLocationIndex {
    fn set(&self, path: &str, hash: Hash) {
        self.inner.set(path, hash)
    }

    fn get(&self, path: &str) -> Option<Hash> {
        self.inner.get(path)
    }

    fn has(&self, path: &str) -> bool {
        self.inner.has(path)
    }

    fn remove(&self, path: &str) -> Option<Hash> {
        self.inner.remove(path)
    }

    fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        self.inner.list(prefix)
    }

    fn len_prefix(&self, prefix: &str) -> usize {
        self.inner.len_prefix(prefix)
    }

    fn compare_and_swap(&self, path: &str, expected: Hash, new_hash: Hash) -> Result<(), CasError> {
        self.inner.compare_and_swap(path, expected, new_hash)
    }

    fn compare_and_remove(&self, path: &str, expected: Hash) -> Result<Hash, CasError> {
        self.inner.compare_and_remove(path, expected)
    }

    fn compare_and_create(&self, path: &str, new_hash: Hash) -> Result<(), CasError> {
        self.inner.compare_and_create(path, new_hash)
    }

    fn lookup<'a>(&'a self, path: &'a str) -> crate::IndexFuture<'a, Option<Hash>> {
        self.inner.lookup(path)
    }

    fn probe<'a>(&'a self, path: &'a str) -> crate::IndexFuture<'a, bool> {
        self.inner.probe(path)
    }

    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> crate::IndexFuture<'a, crate::ScanPage> {
        self.inner.scan(prefix, after, limit)
    }
}

/// Faults a browser test plants in the journals. Never in a shipped build.
#[cfg(feature = "testing")]
pub mod testing {
    use super::OpfsError;

    thread_local! {
        static FAIL_APPENDS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static FAIL_FLUSHES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static FAIL_APPEND_AT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    /// Make the `n`th journal append from now fail, once (`n` ≥ 1; 0 is off):
    /// a batch that fails partway, after another journal has already taken
    /// its run.
    pub fn fail_nth_append(n: u32) {
        FAIL_APPEND_AT.with(|f| f.set(n));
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
        let nth = FAIL_APPEND_AT.with(|f| {
            let n = f.get();
            if n > 0 {
                f.set(n - 1);
            }
            n == 1
        });
        if nth || FAIL_APPENDS.with(|f| f.get()) {
            return Err(OpfsError::Io(
                "QuotaExceededError: injected by a test".into(),
            ));
        }
        Ok(())
    }
}

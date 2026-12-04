//! The store's write-behind core, apart from the database it writes to.
//!
//! `DESIGN-2026-11-16-b` §12 step 0: the queue, the sequence numbers, the
//! checkpoint waiters, the drain pump and its retries, the index of what is
//! held and the one bounded body cache are ordinary Rust over two small traits
//! — [`Backend`] (where a batch goes, and where a cold body is read from) and
//! [`Exec`] (how a drain is spawned and a delay is waited out). Two media
//! implement [`Backend`] — IndexedDB in `idb`, the OPFS journals in `opfs`
//! (step 5 (e)) — and a fault-injecting fake implements both traits under
//! test, so every step of a workload can fail natively (the design's gate 1,
//! SQLite's method) instead of only in a browser.
//!
//! ⛔ **No behaviour lives in a backend.** A backend issues what it is given in
//! one atomic transaction, reports the commit, and reads one body. Coalescing,
//! ordering, retry, give-up and every counter stay here, so the fake tests the
//! code a browser runs.
//!
//! ⛔ **No size or type line** (`PLAN-2026-11-18-a` step 5 (e), §2 *short of
//! memory*). Every body is held the same way: its header in the index, its
//! bytes on the medium, in memory only while queued for write (the only copy)
//! or while the bounded cache keeps it. A body the cache evicts is read again,
//! re-hashed, with the same answer. There was a 64 KiB line under which bodies
//! stayed resident, so that a synchronous `get` could answer them; `get` is
//! deleted, and with it every reason for the line.

#![cfg(any(
    all(
        target_arch = "wasm32",
        any(feature = "wasm-idb-persist", feature = "wasm-persist")
    ),
    test
))]
// Natively this module is compiled only for its own tests, which do not call
// the surface `idb.rs` and `opfs.rs` re-export.
#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;

use entity_entity::Entity;
use entity_hash::Hash;
use futures_channel::oneshot;
use thiserror::Error;

use crate::scope::{self, CommitFuture, Deferred, ScopeId};
use crate::{
    CasError, ContentStore, Header, LoadFuture, LoadResult, LocationEntry, LocationIndex,
    MemoryLocationIndex, StoreError,
};

// ⛔ No debounce (`DESIGN-2026-11-16-b` §1b, §12 step 1). It was 250 ms of
// acknowledged-but-not-on-disk on every write. Group commit replaces it: one
// transaction in flight, and what is queued meanwhile — a synchronous burst
// included, since a kick runs only once the caller yields — is the next one.
// The retry delay after a failed flush backs off: `crate::flush_policy::retry_delay_ms`.

/// A future the flusher awaits: single-threaded, so not `Send`.
pub(crate) type LocalFuture<T> = Pin<Box<dyn Future<Output = T>>>;

/// One batch, as the backend is handed it. [`Self::body`] resolves an
/// [`Op::PutBody`]: the queued entity, encoded by the backend straight into
/// its own buffer.
pub(crate) struct BatchView<'a> {
    pub entities: &'a BTreeMap<Vec<u8>, Op>,
    pub locations: &'a BTreeMap<String, Op>,
    /// Each entity's header record, keyed as `entities` is: a header is on disk
    /// iff its entity is, because they commit together (`DESIGN-2026-11-16-b` §2).
    /// A medium that derives the header from the entity's own record (the OPFS
    /// journal) has nothing to write for it.
    #[cfg_attr(not(any(test, feature = "wasm-idb-persist")), allow(dead_code))]
    pub headers: &'a BTreeMap<Vec<u8>, Op>,
    pub queued: &'a BTreeMap<Hash, Entity>,
    /// The scopes this batch commits. A body one of them put is read from its
    /// writes where they are, never copied into `queued` for the batch: that
    /// was a second whole copy until the commit (K-51).
    pub(crate) scoped: &'a [Committing],
}

impl BatchView<'_> {
    /// The body an [`Op::PutBody`] for `hash` writes.
    pub(crate) fn body(&self, hash: &Hash) -> Option<&Entity> {
        self.queued.get(hash).or_else(|| {
            self.scoped
                .iter()
                .rev()
                .find_map(|c| c.pending.entities.get(hash).and_then(Option::as_ref))
        })
    }
}

/// Where the write-behind core's batches go. Every method is called with the
/// store's state borrowed, and **issues synchronously**: what it returns is
/// awaited after that borrow is released.
pub(crate) trait Backend {
    /// Issue every op of `batch` in ONE atomic transaction over entities,
    /// locations and headers, and return its commit. An error here means
    /// nothing was issued, or what was has been aborted.
    fn begin_batch(
        &self,
        batch: &BatchView<'_>,
    ) -> Result<LocalFuture<Result<(), IdbError>>, IdbError>;
    /// Read one body: `header` is the index's for it (a medium that stores a
    /// body without its type, as the OPFS journal's offset does, reads it there).
    fn read(&self, hash: &Hash, header: &Header) -> LocalFuture<Result<DiskBody, IdbError>>;
    /// Why this medium cannot hold `entity` at all, if it cannot — a record
    /// over the OPFS journal's limit (`B-153` H2). Asked before a put is
    /// queued: a batch that could never be written would fail every retry,
    /// and every write queued behind it.
    fn refuse(&self, _entity: &Entity) -> Option<String> {
        None
    }
    /// The bytes of the medium's own half of the index, if it keeps one in
    /// memory (OPFS: each body's offset in its journal).
    fn index_bytes(&self) -> u64 {
        0
    }
}

/// How the write-behind core runs: a spawned drain, and a delay.
pub(crate) trait Exec {
    fn spawn(&self, f: LocalFuture<()>);
    fn sleep(&self, ms: u32) -> LocalFuture<()>;
}

/// `spawn_local` and gloo's global `setTimeout`: a window or a worker. What
/// both browser media run on.
#[cfg(target_arch = "wasm32")]
pub(crate) struct WasmExec;

#[cfg(target_arch = "wasm32")]
impl Exec for WasmExec {
    fn spawn(&self, f: LocalFuture<()>) {
        wasm_bindgen_futures::spawn_local(f);
    }

    fn sleep(&self, ms: u32) -> LocalFuture<()> {
        Box::pin(gloo_timers::future::TimeoutFuture::new(ms))
    }
}

/// `load`'s future. On wasm `LoadFuture` is not `Send` and this is a box.
#[cfg(target_arch = "wasm32")]
pub(crate) fn load_future<'a>(f: impl Future<Output = LoadResult> + 'a) -> LoadFuture<'a> {
    Box::pin(f)
}

/// Natively this module exists only under `cfg(test)`, driven by a
/// single-threaded pool, and the native `LoadFuture` must be `Send`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn load_future<'a>(f: impl Future<Output = LoadResult> + 'a) -> LoadFuture<'a> {
    struct AssertSend<F>(Pin<Box<F>>);
    // SAFETY: test-only (the module's cfg), polled on one thread by `LocalPool`;
    // the same argument as `WriteBehind`'s `unsafe impl Send` on wasm.
    unsafe impl<F> Send for AssertSend<F> {}
    impl<F: Future> Future for AssertSend<F> {
        type Output = F::Output;
        fn poll(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Self::Output> {
            self.0.as_mut().poll(cx)
        }
    }
    // A `'a` future is fine: `AssertSend` borrows nothing beyond what `f` does.
    let boxed: Pin<Box<dyn Future<Output = LoadResult> + 'a>> = Box::pin(f);
    Box::pin(AssertSend(Box::pin(boxed)))
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum IdbError {
    #[error("IndexedDB unavailable: {0}")]
    Unavailable(String),
    #[error("IndexedDB I/O: {0}")]
    Io(String),
    #[error("record decode: {0}")]
    Decode(String),
}

#[cfg(any(test, feature = "wasm-idb-persist"))]
pub(crate) fn io(e: impl std::fmt::Debug) -> IdbError {
    IdbError::Io(format!("{e:?}"))
}

// ---------------------------------------------------------------------------
// Flush health (for the app's durability-honesty surface, §3.3)
// ---------------------------------------------------------------------------

/// A cheap snapshot of the flusher's state, so the app can honestly show
/// "durable / N pending / degraded" instead of silently lying.
#[derive(Debug, Clone, Default)]
pub struct FlushHealth {
    /// Records enqueued but not yet committed to IDB.
    pub pending_count: usize,
    /// Highest enqueue-sequence durably committed.
    pub last_flushed_seq: u64,
    /// The most recent flush error, if the flusher is currently degraded.
    /// Cleared on the next successful flush. Leads with the `DOMException`
    /// name when the browser gave one (`"QuotaExceededError: …"`).
    pub last_error: Option<String>,
    /// Bytes waiting in the queue (encoded entity bodies + location hashes).
    /// On a full disk this is what grows: the person's writes, held in memory.
    pub pending_bytes: u64,
    /// Failed flushes in a row; 0 once one succeeds. Drives the retry backoff.
    pub consecutive_failures: u32,
    /// The last failure was the storage quota (`flush_policy::is_quota_error`).
    pub quota_exceeded: bool,
    /// Bytes of entity bodies this store holds in memory: the ones queued for
    /// write (the only copy until it is on disk) and the cache. **Every other
    /// body is on disk only** (step 5 (e): there is no size line under which a
    /// body stays resident).
    pub resident_bytes: u64,
    /// Entities held, and their bytes: on disk, and in memory only as far as
    /// the queue and the cache hold them. (They were `held_large_*`, the ones
    /// over the size line, until step 5 (e) made that every entity.)
    pub held_count: usize,
    pub held_bytes: u64,
    /// The body cache: bytes, bound, and how it is doing. The one bound on
    /// bodies in memory once they are on disk.
    pub cache_bytes: u64,
    pub cache_limit_bytes: u64,
    pub cache_hits: u64,
    pub cache_evictions: u64,
    /// `load`s that went to the medium: a body neither queued nor cached.
    pub disk_reads: u64,
    /// The headers could not be read at this boot, so every entity was read a
    /// batch at a time instead, as a header only (`B-153` H4); headers are
    /// still written with every entity, and the next boot reads them again.
    pub index_unavailable: bool,
    /// `load`s that found a held body missing, unreadable or corrupt on disk.
    /// Should be 0. A missing one is forgotten; a corrupt one is quarantined
    /// (`quarantined`); a failed read is tried again next time.
    pub disk_read_errors: u64,
    /// Bodies whose bytes on disk do not re-hash to their key. **Kept, never
    /// deleted** — the bytes may be the only copy — and no longer claimed
    /// (`has` is false), so fetching the entity again replaces them; a `load`
    /// of one is `Err`, not absence (`DESIGN-2026-11-16-b` §1). Should be 0.
    pub quarantined: usize,
    /// Bytes in memory not yet on disk: the queue, the batch in flight, and
    /// what write scopes hold.
    pub unsaved_bytes: u64,
    /// Of those, what open and committing write scopes hold: counted against
    /// the bound, and a scoped put past it is refused like any other (K-51).
    pub scoped_bytes: u64,
    /// The bound on them, when one is set (`WriteBehind::set_unsaved_limit`).
    pub unsaved_limit_bytes: Option<u64>,
    /// Puts refused at the bound (`storage_full`). Each was an error to its
    /// writer, never a silent drop.
    pub unsaved_refused: u64,
    /// Puts refused because the medium cannot hold the entity at all (OPFS: a
    /// record over the journal's limit, `B-153` H2): an `Err` to the caller,
    /// nothing queued. Should be 0.
    pub records_refused: u64,
    /// ⭐ **The bytes the index holds in memory**: every held entity's header
    /// (its 33-byte hash, its 8-byte size and its type), every binding (its
    /// path and 33-byte hash), and what the medium keeps beside them (OPFS:
    /// each body's 8-byte offset under its hash). What is held, not what the
    /// maps cost the allocator around it. With [`Self::resident_bytes`] (bounded
    /// by the cache) and [`Self::unsaved_bytes`] (bounded by its limit), the
    /// third of a browser store's memory — the one that grows with the profile
    /// and has no bound but this number (`PLAN-2026-11-18-a` step 6, §2 *a very
    /// large tree*).
    pub index_bytes: u64,
}

/// `entities` value: `[type_len:u16 BE][type utf-8][data]`. The key *is* the
/// 33-byte content hash, so the hash is not repeated in the value. A shipped
/// build encodes straight into the medium's buffer (`entity_value_prefix`);
/// this whole copy is for the fixtures.
#[cfg(any(test, feature = "testing"))]
pub(crate) fn encode_entity_value(entity: &Entity) -> Vec<u8> {
    let mut v = entity_value_prefix(entity, entity.data.len());
    v.extend_from_slice(&entity.data);
    v
}

/// `[type_len:u16 BE][type utf-8]`, with room for `body` more bytes.
#[cfg(any(test, feature = "wasm-idb-persist"))]
pub(crate) fn entity_value_prefix(entity: &Entity, body: usize) -> Vec<u8> {
    let type_bytes = entity.entity_type.as_bytes();
    let mut v = Vec::with_capacity(2 + type_bytes.len() + body);
    v.extend_from_slice(&(type_bytes.len() as u16).to_be_bytes());
    v.extend_from_slice(type_bytes);
    v
}

/// The inverse of [`encode_entity_value`], keyed by the hash it was stored under.
#[cfg(any(test, feature = "wasm-idb-persist"))]
pub(crate) fn decode_entity(key: &[u8], value: &[u8]) -> Result<Entity, IdbError> {
    let content_hash = Hash::from_bytes(key).map_err(|e| IdbError::Decode(format!("hash: {e}")))?;
    if value.len() < 2 {
        return Err(IdbError::Decode("entity value too short".into()));
    }
    let type_len = u16::from_be_bytes([value[0], value[1]]) as usize;
    let body_start = 2;
    let body_end = body_start + type_len;
    if body_end > value.len() {
        return Err(IdbError::Decode("entity_type truncated".into()));
    }
    let entity_type = std::str::from_utf8(&value[body_start..body_end])
        .map_err(|e| IdbError::Decode(format!("entity_type utf-8: {e}")))?
        .to_string();
    let data = value[body_end..].to_vec();
    Ok(Entity {
        entity_type,
        data,
        content_hash,
    })
}

/// `headers` value, version 1 (the same record the v1 `-index` database held):
/// `[ver=1:u8][flags:u8][size:u64 BE][type_len:u16 BE][type][body if INLINE]`.
/// `size` is `data.len()`. An unknown version is rebuilt from the entity, never
/// trusted.
///
/// ⛔ **This build writes no `FLAG_INLINE` record** (step 5 (e)): the inline
/// copy existed so a boot could make small bodies resident, and none is. It
/// still READS one — every profile written before carries them — and takes its
/// header, never its body (`idb::reconcile`). A build from before that reads
/// a record of a small entity with no inline body rebuilds it from `entities`
/// at its next boot, as it does any record stale for its line.
pub(crate) const INDEX_RECORD_V1: u8 = 1;
pub(crate) const FLAG_INLINE: u8 = 1;

/// What this build writes for `entity`: its header, never an inline body.
pub(crate) fn encode_index_record(entity: &Entity) -> Vec<u8> {
    encode_index_header(&Header::of(entity), None)
}

/// An index record from a header, `body` inline when given. Only the fixtures
/// that write what an earlier build left pass a body.
pub(crate) fn encode_index_header(header: &Header, body: Option<&[u8]>) -> Vec<u8> {
    let type_bytes = header.entity_type.as_bytes();
    let inline = body.is_some();
    let body = body.unwrap_or(&[]);
    let mut v = Vec::with_capacity(12 + type_bytes.len() + body.len());
    v.push(INDEX_RECORD_V1);
    v.push(if inline { FLAG_INLINE } else { 0 });
    v.extend_from_slice(&header.size.to_be_bytes());
    v.extend_from_slice(&(type_bytes.len() as u16).to_be_bytes());
    v.extend_from_slice(type_bytes);
    v.extend_from_slice(body);
    v
}

// ---------------------------------------------------------------------------
// Bodies — on disk, read on demand, one bounded cache
// ---------------------------------------------------------------------------

/// The body cache's default bound (`DESIGN-2026-11-15-b` §4, a starting value):
/// what of the bodies on disk stays in memory, of every size.
pub const DEFAULT_CACHE_BYTES: u64 = 32 * 1024 * 1024;

/// A byte-bounded least-recently-used cache of bodies.
pub(crate) struct ByteLru {
    pub(crate) limit: u64,
    pub(crate) bytes: u64,
    pub(crate) tick: u64,
    pub(crate) entries: BTreeMap<Hash, (Entity, u64)>,
    pub(crate) order: BTreeMap<u64, Hash>,
    pub(crate) evictions: u64,
}

impl ByteLru {
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            limit,
            bytes: 0,
            tick: 0,
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
            evictions: 0,
        }
    }

    pub(crate) fn get(&mut self, hash: &Hash) -> Option<Entity> {
        let (entity, at) = self.entries.get_mut(hash)?;
        self.order.remove(at);
        self.tick += 1;
        *at = self.tick;
        self.order.insert(self.tick, *hash);
        Some(entity.clone())
    }

    /// Keep `entity`, evicting the least recently used until it fits. A body
    /// larger than the whole bound is not kept at all.
    pub(crate) fn insert(&mut self, entity: Entity) {
        let size = entity.data.len() as u64;
        let hash = entity.content_hash;
        if size > self.limit || self.get(&hash).is_some() {
            return;
        }
        while self.bytes + size > self.limit {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            if let Some((gone, _)) = self.entries.remove(&oldest) {
                self.bytes -= gone.data.len() as u64;
                self.evictions += 1;
            }
        }
        self.tick += 1;
        self.order.insert(self.tick, hash);
        self.entries.insert(hash, (entity, self.tick));
        self.bytes += size;
    }

    pub(crate) fn remove(&mut self, hash: &Hash) {
        if let Some((gone, at)) = self.entries.remove(hash) {
            self.order.remove(&at);
            self.bytes -= gone.data.len() as u64;
        }
    }
}

/// What one entry of the header index holds: its hash, its size and its type.
pub(crate) fn header_bytes(header: &Header) -> u64 {
    HASH_BYTES + 8 + header.entity_type.len() as u64
}

/// Everything the store knows about the bodies it holds: the index of their
/// headers, the ones queued for write, and the one bounded cache. In `Inner`,
/// because the flush that makes a queued body durable is what lets it leave
/// memory.
pub(crate) struct Bodies {
    /// The header of every held entity: the index, and what `has`, `header`
    /// and `len` answer from without reading a body.
    pub(crate) headers: BTreeMap<Hash, Header>,
    pub(crate) held_bytes: u64,
    /// What `headers` holds, in bytes ([`header_bytes`]): kept as headers
    /// come and go, so `health()` costs nothing to ask.
    pub(crate) header_bytes: u64,
    /// Written, not yet durable: **the only copy**, so it stays until flushed.
    pub(crate) queued: BTreeMap<Hash, Entity>,
    pub(crate) queued_bytes: u64,
    pub(crate) cache: ByteLru,
    pub(crate) cache_hits: u64,
    pub(crate) disk_reads: u64,
    pub(crate) disk_read_errors: u64,
    /// Held entities whose stored bytes do not re-hash: not claimed, not
    /// served, not deleted, until a `put` of the true bytes replaces them.
    pub(crate) quarantined: BTreeSet<Hash>,
}

impl Bodies {
    pub(crate) fn new(cache_bytes: u64) -> Self {
        Self {
            headers: BTreeMap::new(),
            held_bytes: 0,
            header_bytes: 0,
            queued: BTreeMap::new(),
            queued_bytes: 0,
            cache: ByteLru::new(cache_bytes),
            cache_hits: 0,
            disk_reads: 0,
            disk_read_errors: 0,
            quarantined: BTreeSet::new(),
        }
    }

    /// `hash`'s stored bytes do not re-hash: stop claiming it. Its header goes,
    /// its bytes stay on disk.
    pub(crate) fn quarantine(&mut self, hash: Hash) {
        if let Some(header) = self.headers.remove(&hash) {
            self.held_bytes -= header.size;
            self.header_bytes -= header_bytes(&header);
        }
        self.cache.remove(&hash);
        self.quarantined.insert(hash);
    }

    pub(crate) fn hold(&mut self, hash: Hash, header: Header) {
        self.held_bytes += header.size;
        self.header_bytes += header_bytes(&header);
        if let Some(old) = self.headers.insert(hash, header) {
            self.held_bytes -= old.size;
            self.header_bytes -= header_bytes(&old);
        }
    }

    /// Keep `entity` queued for write: the only copy until its batch commits.
    pub(crate) fn queue(&mut self, entity: Entity) {
        self.queued_bytes += entity.data.len() as u64;
        if let Some(old) = self.queued.insert(entity.content_hash, entity) {
            self.queued_bytes -= old.data.len() as u64;
        }
    }

    /// Forget `hash` entirely. True if it was held.
    pub(crate) fn forget(&mut self, hash: &Hash) -> bool {
        let Some(header) = self.headers.remove(hash) else {
            return false;
        };
        self.held_bytes -= header.size;
        self.header_bytes -= header_bytes(&header);
        if let Some(e) = self.queued.remove(hash) {
            self.queued_bytes -= e.data.len() as u64;
        }
        self.cache.remove(hash);
        true
    }

    /// The flush that held `hash`'s body is on disk: it leaves the queue for
    /// the cache, which may evict it, or another, at once.
    pub(crate) fn flushed(&mut self, hash: &Hash) {
        if let Some(e) = self.queued.remove(hash) {
            self.queued_bytes -= e.data.len() as u64;
            self.cache.insert(e);
        }
    }

    pub(crate) fn in_memory_bytes(&self) -> u64 {
        self.queued_bytes + self.cache.bytes
    }
}

// ---------------------------------------------------------------------------
// WriteBehind — the batched async drainer + checkpoint, shared by both stores
// ---------------------------------------------------------------------------

/// A pending mutation for a single key: either a put (with the encoded value)
/// or a delete. Coalesced last-write-wins per key.
pub(crate) enum Op {
    /// A location's or a header's put: its encoded value.
    Put(Vec<u8>),
    /// An entity's put. Its bytes are the entity in `Bodies::queued` (or in the
    /// scope that wrote it), encoded straight into the transaction's buffer
    /// when the batch is written: an encoded copy beside the queued one was a
    /// second whole copy of every body until its flush (`B-153` P3, *encode
    /// once*).
    PutBody,
    Delete,
}

/// A write scope's writes to this store, held until it commits
/// (`crate::scope`). `None` is a delete. Seen by that scope alone.
#[derive(Default)]
pub(crate) struct Pending {
    pub(crate) entities: BTreeMap<Hash, Option<Entity>>,
    pub(crate) locations: BTreeMap<String, Option<Hash>>,
    /// The bytes these writes hold in memory, counted in the unsaved bytes and
    /// against their bound (K-51).
    bytes: u64,
    /// ⛔ The `seq` of the newest unscoped write this scope relied on without
    /// writing it, before it was on disk (W-B2): a body it found held (the
    /// peer's wrapper asks `has` and does not put a duplicate), or a binding it
    /// set to the value already there. Its commit waits for that, and for
    /// nothing else in the queue (K-49). 0: none.
    relies_on: u64,
}

/// What one pending entry costs in memory, beyond its key's own bytes.
const HASH_BYTES: u64 = crate::HASH_WIRE_BYTES;

impl Pending {
    fn is_empty(&self) -> bool {
        self.entities.is_empty() && self.locations.is_empty()
    }

    fn entity_bytes(op: &Option<Entity>) -> u64 {
        HASH_BYTES + op.as_ref().map_or(0, |e| e.data.len() as u64)
    }

    /// Put (`Some`) or remove `hash` in this scope.
    fn set_entity(&mut self, hash: Hash, op: Option<Entity>) {
        self.bytes += Self::entity_bytes(&op);
        if let Some(old) = self.entities.insert(hash, op) {
            self.bytes = self.bytes.saturating_sub(Self::entity_bytes(&old));
        }
    }

    /// Forget this scope's write of `hash`.
    fn unset_entity(&mut self, hash: &Hash) {
        if let Some(old) = self.entities.remove(hash) {
            self.bytes = self.bytes.saturating_sub(Self::entity_bytes(&old));
        }
    }

    /// Bind (`Some`) or unbind `path` in this scope.
    fn set_location(&mut self, path: &str, hash: Option<Hash>) {
        if self.locations.insert(path.to_string(), hash).is_none() {
            self.bytes += path.len() as u64 + HASH_BYTES;
        }
    }

    /// Forget this scope's write of `path`.
    fn unset_location(&mut self, path: &str) {
        if self.locations.remove(path).is_some() {
            self.bytes = self.bytes.saturating_sub(path.len() as u64 + HASH_BYTES);
        }
    }
}

/// A scope's commit, waiting for the batch that carries it.
pub(crate) struct Committing {
    pending: Pending,
    /// The queue's `seq` when the scope committed: an unscoped write to the
    /// same path stamped after it is the later write (K-50).
    seq: u64,
    tx: oneshot::Sender<Result<(), String>>,
}

/// What a batch's scoped writes displaced in the queue's maps, so a failed
/// batch can give the queue back exactly what it had.
#[derive(Default)]
struct Shadow {
    entities: Vec<(Vec<u8>, Option<Op>)>,
    locations: Vec<(String, Option<Op>)>,
    headers: Vec<(Vec<u8>, Option<Op>)>,
}

/// Interior state behind a single `RefCell`. Single-threaded WASM means all
/// access is uncontended; borrows are never held across an `.await`.
pub(crate) struct Inner {
    /// Where the batches go: IndexedDB in a shipped build, a fault-injecting
    /// fake under test (`DESIGN-2026-11-16-b` §12 step 0).
    pub(crate) backend: Rc<dyn Backend>,
    /// How the flusher spawns its drain and waits out a retry's back-off.
    pub(crate) exec: Rc<dyn Exec>,
    /// The headers could not be read at boot (`FlushHealth::index_unavailable`).
    pub(crate) index_unavailable: bool,
    /// Coalesced dirty header records, keyed by hash bytes: one per queued
    /// entity op, taken and committed with it.
    pub(crate) headers: BTreeMap<Vec<u8>, Op>,
    /// What is held: the headers, the queued bodies, the cache, the counters.
    pub(crate) bodies: Bodies,
    /// Coalesced dirty entities, keyed by hash bytes.
    pub(crate) entities: BTreeMap<Vec<u8>, Op>,
    /// Coalesced dirty locations, keyed by path.
    pub(crate) locations: BTreeMap<String, Op>,
    /// The `seq` of the newest unscoped write to each path, until a batch
    /// covers it. ⛔ **Later wins** (K-50): a scope that committed before an
    /// unscoped write to the same path must not lay its older value over it,
    /// on disk or in memory.
    pub(crate) location_seq: HashMap<String, u64>,
    /// Monotonically increasing enqueue counter — the checkpoint target axis.
    pub(crate) seq: u64,
    /// Highest `seq` durably committed.
    pub(crate) flushed_seq: u64,
    /// True while the drain pump is running (serializes drains).
    pub(crate) draining: bool,
    /// A kicked drain is spawned and has not started: a burst spawns one task.
    pub(crate) kick_pending: bool,
    /// A backed-off retry is scheduled after a failed batch. **No kick cuts it
    /// short** — not a write, not a waiter — or a full disk becomes one failed
    /// commit per write.
    pub(crate) retry_pending: bool,
    /// Most recent flush error (cleared on the next success).
    pub(crate) last_error: Option<String>,
    /// Who is waiting for which `seq` to be on disk.
    pub(crate) waiters: Vec<Waiter>,
    /// Failed flushes in a row (0 after a success).
    pub(crate) consecutive_failures: u32,
    /// A failure since the last success was the storage quota. Sticky until a
    /// flush succeeds, because the retries after one fail differently: measured
    /// 2026-11-15 (Firefox, a real quota), the attempt after a quota abort throws
    /// `InvalidStateError` (*"a database that did not allow mutations"*) and the
    /// one after that reaches the quota again, on the same connection. Reading
    /// only the last error turned *the disk is full* into *saving failed* every
    /// other retry. (A reopen-on-failure was built and REMOVED the same day: with
    /// it neutered, `make save-full-probe` still recovered.)
    pub(crate) quota_seen: bool,
    /// The bound on bytes not yet on disk ([`WriteBehind::set_unsaved_limit`]).
    /// `None`, the default: no bound — memory grows while a disk refuses.
    pub(crate) unsaved_limit: Option<u64>,
    /// Bytes of the batch being committed that are no longer in the queue: the
    /// headers and locations it took, and its bodies. Still in memory until it
    /// commits (a body stays in `bodies.queued` until then).
    pub(crate) in_flight_bytes: u64,
    /// Of those, the bodies': counted in `bodies.queued_bytes` too, so the
    /// queue's own bytes ([`Self::pending_bytes`]) leave them out.
    pub(crate) in_flight_body_bytes: u64,
    /// Asynchronous writers waiting for the unsaved bytes to fall under half the bound.
    pub(crate) room_waiters: Vec<oneshot::Sender<Result<(), String>>>,
    /// Puts refused because they would have taken the unsaved bytes past the bound.
    pub(crate) unsaved_refused: u64,
    /// Puts the medium refused outright ([`Backend::refuse`]).
    pub(crate) records_refused: u64,
    /// ⛔ **Each open write scope's writes, seen by it alone** (`crate::scope`).
    pub(crate) scoped: HashMap<ScopeId, Pending>,
    /// Scopes whose commit is waiting for the next batch: group commit.
    pub(crate) committing: Vec<Committing>,
    /// The bindings the batch in flight carries for scopes. Not visible yet,
    /// but a CAS racing them must see them (`reserved_elsewhere`).
    pub(crate) in_flight_locations: BTreeMap<String, Option<Hash>>,
    /// The queue's entity keys in the batch in flight: held, not on disk yet.
    /// A scope that relies on one waits for it (W-B2, K-49).
    pub(crate) in_flight_entities: BTreeSet<Vec<u8>>,
    /// Bytes of scopes taken for a batch and not yet answered (K-51).
    pub(crate) in_flight_scoped_bytes: u64,
    /// The memory a committed scope's bindings are applied to: the location
    /// index's map ([`store_parts`]). Its bodies go to `bodies`.
    pub(crate) mirror: Option<Rc<MemoryLocationIndex>>,
}

/// The bytes the encoded records in a queue (or a batch taken from it) hold.
/// A body's bytes are in `Bodies::queued`, counted there.
fn queued_bytes(
    entities: &BTreeMap<Vec<u8>, Op>,
    locations: &BTreeMap<String, Op>,
    headers: &BTreeMap<Vec<u8>, Op>,
) -> u64 {
    let op = |o: &Op| match o {
        Op::Put(v) => v.len() as u64,
        Op::PutBody | Op::Delete => 0,
    };
    entities.values().map(op).sum::<u64>()
        + locations.values().map(op).sum::<u64>()
        + headers.values().map(op).sum::<u64>()
}

/// One caller waiting for `target` to be on disk. Resolved Ok once
/// `flushed_seq >= target`; a [`WriteBehind::durable_through`] waiter is also
/// failed by the batch that covered it failing, and an
/// [`WriteBehind::eventually_durable_through`] waiter is not.
pub(crate) struct Waiter {
    target: u64,
    through_failures: bool,
    tx: oneshot::Sender<Result<(), String>>,
}

impl Inner {
    /// A write that changed nothing — a `put` of a held hash, a `set` to the
    /// hash already there — while something is not yet on disk: it moves `seq`,
    /// so a caller that awaits `durable_through(seq())` waits for the commit
    /// that holds those bytes, which may be another caller's, in flight
    /// (`DESIGN-2026-11-16-b` §11 R1). When everything is on disk it moves
    /// nothing, and the wait is free.
    fn touch(&mut self) {
        if self.flushed_seq < self.seq {
            self.seq += 1;
        }
    }

    /// The queue's bytes: its records, and the bodies not in the batch in flight.
    fn pending_bytes(&self) -> u64 {
        queued_bytes(&self.entities, &self.locations, &self.headers)
            + self
                .bodies
                .queued_bytes
                .saturating_sub(self.in_flight_body_bytes)
    }

    /// What is in memory and not yet on disk: the queue, the batch in flight,
    /// and what write scopes hold. The quantity [`WriteBehind::set_unsaved_limit`] bounds.
    fn unsaved_bytes(&self) -> u64 {
        self.pending_bytes() + self.in_flight_bytes + self.scoped_bytes()
    }

    /// What open, committing and in-flight write scopes hold (K-51).
    fn scoped_bytes(&self) -> u64 {
        self.scoped.values().map(|p| p.bytes).sum::<u64>()
            + self.committing.iter().map(|c| c.pending.bytes).sum::<u64>()
            + self.in_flight_scoped_bytes
    }

    /// Held, but only by the unscoped queue: not on disk yet.
    fn unflushed(&self, key: &[u8]) -> bool {
        self.entities.contains_key(key) || self.in_flight_entities.contains(key)
    }

    /// A batch failed with `msg`. True when the cause is new.
    fn note_failure(&mut self, msg: &str) -> bool {
        let cause_changed = self.last_error.as_deref() != Some(msg);
        self.last_error = Some(msg.to_string());
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.quota_seen |= crate::flush_policy::is_quota_error(msg);
        cause_changed
    }

    /// A batch committed, and nothing is held behind a back-off.
    fn note_recovered(&mut self) {
        if self.consecutive_failures > 0 {
            tracing::info!(
                after_failures = self.consecutive_failures,
                "idb flush: recovered — the queued writes are on disk"
            );
        }
        self.last_error = None;
        self.consecutive_failures = 0;
        self.quota_seen = false;
    }

    /// Whether a put of `bytes` more may be queued. With nothing unsaved it may,
    /// whatever its size — otherwise a body bigger than the bound could never be
    /// written — so the bound holds to within one write.
    fn admits(&self, bytes: u64) -> bool {
        match self.unsaved_limit {
            None => true,
            Some(limit) => {
                let unsaved = self.unsaved_bytes();
                unsaved == 0 || unsaved.saturating_add(bytes) <= limit
            }
        }
    }

    /// An asynchronous writer may go ahead: the unsaved bytes are at most half
    /// the bound, so the writes it makes next are admitted ([`Self::admits`])
    /// unless they are as big as the other half.
    fn has_room(&self) -> bool {
        self.unsaved_limit
            .is_none_or(|limit| self.unsaved_bytes() <= limit / 2)
    }

    /// Answer the room waiters: Ok once there is room, Err with `failure`.
    fn resolve_room(&mut self, failure: Option<&str>) {
        if self.room_waiters.is_empty() || (failure.is_none() && !self.has_room()) {
            return;
        }
        for tx in self.room_waiters.drain(..) {
            let _ = tx.send(failure.map_or(Ok(()), |e| Err(e.to_string())));
        }
    }

    /// Why a write is refused at the bound.
    fn full_message(&self) -> String {
        let limit = self.unsaved_limit.unwrap_or(0);
        let why = self
            .last_error
            .as_deref()
            .map(|e| format!(" — the disk refused: {e}"))
            .unwrap_or_default();
        format!(
            "storage_full: {} bytes are waiting for the disk, at the {limit}-byte bound{why}",
            self.unsaved_bytes()
        )
    }

    fn pending_count(&self) -> usize {
        self.entities.len() + self.locations.len()
    }

    /// Resolve every waiter whose target is now durable.
    fn resolve_durable(&mut self) {
        let flushed = self.flushed_seq;
        let mut i = 0;
        while i < self.waiters.len() {
            if self.waiters[i].target <= flushed {
                let _ = self.waiters.swap_remove(i).tx.send(Ok(()));
            } else {
                i += 1;
            }
        }
    }

    /// Fail every waiter whose records were in a batch that just errored, so a
    /// checkpoint surfaces the failure promptly instead of hanging. (Background
    /// retry still re-attempts the records for eventual write-behind durability.)
    fn fail_covered(&mut self, covered_seq: u64, err: &str) {
        let mut i = 0;
        while i < self.waiters.len() {
            let w = &self.waiters[i];
            if w.target <= covered_seq && !w.through_failures {
                let _ = self.waiters.swap_remove(i).tx.send(Err(err.to_string()));
            } else {
                i += 1;
            }
        }
    }
}

/// The shared, cloneable write-behind flusher + checkpoint handle.
///
/// Cloning is a cheap `Rc` bump; every clone drives the same queue. Both
/// `IdbContentStore` and `IdbLocationIndex` hold a clone, and the peer builder
/// retains one to surface `checkpoint()` to the SDK/app.
#[derive(Clone)]
pub struct WriteBehind(pub(crate) Rc<RefCell<Inner>>);

// Re-exported public alias: the checkpoint *handle* callers reach for. Same
// type as `WriteBehind`; the alias names its role at the SDK/app boundary.
#[cfg(any(test, feature = "wasm-idb-persist"))]
pub type IdbCheckpoint = WriteBehind;

// SAFETY: WASM is single-threaded. `Rc`/`RefCell`/`JsValue` are `!Send + !Sync`
// to prevent cross-thread access in mixed-target code, but on
// wasm32-unknown-unknown there is no other thread. Mirrors `opfs.rs`.
unsafe impl Send for WriteBehind {}
unsafe impl Sync for WriteBehind {}

impl WriteBehind {
    pub(crate) fn new(backend: Rc<dyn Backend>, exec: Rc<dyn Exec>, bodies: Bodies) -> Self {
        Self(Rc::new(RefCell::new(Inner {
            backend,
            exec,
            index_unavailable: false,
            headers: BTreeMap::new(),
            bodies,
            entities: BTreeMap::new(),
            locations: BTreeMap::new(),
            location_seq: HashMap::new(),
            seq: 0,
            flushed_seq: 0,
            draining: false,
            kick_pending: false,
            retry_pending: false,
            last_error: None,
            waiters: Vec::new(),
            consecutive_failures: 0,
            quota_seen: false,
            unsaved_limit: None,
            in_flight_bytes: 0,
            in_flight_body_bytes: 0,
            room_waiters: Vec::new(),
            unsaved_refused: 0,
            records_refused: 0,
            scoped: HashMap::new(),
            committing: Vec::new(),
            in_flight_locations: BTreeMap::new(),
            in_flight_entities: BTreeSet::new(),
            in_flight_scoped_bytes: 0,
            mirror: None,
        })))
    }

    /// ⭐ Bound the bytes held in memory waiting for the disk (`DESIGN-2026-11-16-b`
    /// §1, back-pressure; gate 5). `None` — the default — bounds nothing.
    ///
    /// With a bound, a synchronous put that would take the unsaved bytes past
    /// it is **refused** ([`StoreError::Full`]), never dropped; an asynchronous
    /// writer awaits [`room`](Self::room) first and is held until the disk has
    /// taken half of them. A browser does not say how much memory the machine
    /// has, so the value is the person's or the deployer's, not ours.
    pub fn set_unsaved_limit(&self, limit: Option<u64>) {
        let mut inner = self.0.borrow_mut();
        inner.unsaved_limit = limit;
        inner.resolve_room(None);
    }

    /// ⭐ Resolve when an asynchronous writer may go ahead: at once with no
    /// bound, or with the unsaved bytes at most half of it; otherwise when the
    /// disk has taken enough of them. **Err, not a hang**, while the disk is
    /// refusing (a failed batch's retry is backed off, or one fails while this
    /// waits): the write is refused `storage_full`, and nothing was queued.
    pub async fn room(&self) -> Result<(), IdbError> {
        let rx = {
            let mut inner = self.0.borrow_mut();
            if inner.has_room() {
                return Ok(());
            }
            if inner.retry_pending {
                return Err(IdbError::Io(inner.full_message()));
            }
            let (tx, rx) = oneshot::channel();
            inner.room_waiters.push(tx);
            rx
        };
        self.kick_drain();
        match rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(IdbError::Io(e)),
            Err(_canceled) => Err(IdbError::Io(
                "the store went away while a write waited for room".into(),
            )),
        }
    }

    /// A cheap snapshot of flush health for the durability-honesty surface.
    pub fn health(&self) -> FlushHealth {
        let inner = self.0.borrow();
        FlushHealth {
            pending_count: inner.pending_count(),
            last_flushed_seq: inner.flushed_seq,
            last_error: inner.last_error.clone(),
            pending_bytes: inner.pending_bytes(),
            consecutive_failures: inner.consecutive_failures,
            quota_exceeded: inner.quota_seen,
            resident_bytes: inner.bodies.in_memory_bytes(),
            held_count: inner.bodies.headers.len(),
            held_bytes: inner.bodies.held_bytes,
            cache_bytes: inner.bodies.cache.bytes,
            cache_limit_bytes: inner.bodies.cache.limit,
            cache_hits: inner.bodies.cache_hits,
            cache_evictions: inner.bodies.cache.evictions,
            disk_reads: inner.bodies.disk_reads,
            index_unavailable: inner.index_unavailable,
            disk_read_errors: inner.bodies.disk_read_errors,
            quarantined: inner.bodies.quarantined.len(),
            unsaved_bytes: inner.unsaved_bytes(),
            scoped_bytes: inner.scoped_bytes(),
            unsaved_limit_bytes: inner.unsaved_limit,
            unsaved_refused: inner.unsaved_refused,
            records_refused: inner.records_refused,
            index_bytes: inner.bodies.header_bytes
                + inner.mirror.as_ref().map_or(0, |m| m.index_bytes())
                + inner.backend.index_bytes(),
        }
    }

    /// The sequence number of the newest write queued. A caller that has just
    /// written takes this and awaits [`durable_through`](Self::durable_through)
    /// it — **always, never skipped because it did not move**: a `put` of a
    /// hash already queued moves nothing and is not on disk either
    /// (`DESIGN-2026-11-16-b` §11 R1). Waiting for it is the correct cost.
    pub fn seq(&self) -> u64 {
        self.0.borrow().seq
    }

    /// ★ Resolve once every write up to `target` is on disk — the commit that
    /// holds it has completed, `durability: "strict"` (§11 R5). **This is what
    /// "saved" waits for** (`DESIGN-2026-11-16-b` §1b).
    ///
    /// Err when the batch that held it failed, and **at once** while a failed
    /// batch's retry is backed off: the writes are still queued and retried,
    /// so the honest answer is *not saved yet*, and asking again must not
    /// hurry a disk that just refused. To learn when it does land, await
    /// [`eventually_durable_through`](Self::eventually_durable_through).
    pub async fn durable_through(&self, target: u64) -> Result<(), IdbError> {
        self.wait_for(target, false).await
    }

    /// Resolve once every write up to `target` is on disk, however many
    /// attempts that takes — never Err for a failed attempt. What a surface
    /// that said *not saved yet* awaits to say *saved* (§11 R3).
    pub async fn eventually_durable_through(&self, target: u64) -> Result<(), IdbError> {
        self.wait_for(target, true).await
    }

    /// [`durable_through`](Self::durable_through) everything queued so far.
    /// What identity and destructive ops (create-peer, **delete-peer**, config
    /// commit) await before acknowledging.
    pub async fn checkpoint(&self) -> Result<(), IdbError> {
        let target = self.seq();
        self.durable_through(target).await
    }

    async fn wait_for(&self, target: u64, through_failures: bool) -> Result<(), IdbError> {
        let rx = {
            let mut inner = self.0.borrow_mut();
            // Nothing past what was ever queued can be waited for.
            let target = target.min(inner.seq);
            if inner.flushed_seq >= target {
                return Ok(());
            }
            if inner.retry_pending && !through_failures {
                let why = inner.last_error.clone();
                return Err(IdbError::Io(
                    why.unwrap_or_else(|| "not on disk yet".into()),
                ));
            }
            let (tx, rx) = oneshot::channel();
            inner.waiters.push(Waiter {
                target,
                through_failures,
                tx,
            });
            rx
        };
        self.kick_drain();
        match rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(IdbError::Io(e)),
            Err(_canceled) => Err(IdbError::Io(
                "the store went away before the write was on disk".into(),
            )),
        }
    }

    // --- enqueue side (called from the sync trait impls) ---

    /// `record` is the entity's header record; its body is in `Bodies::queued`.
    fn enqueue_entity_put(&self, key: Vec<u8>, record: Vec<u8>) {
        {
            let mut inner = self.0.borrow_mut();
            inner.seq += 1;
            inner.headers.insert(key.clone(), Op::Put(record));
            inner.entities.insert(key, Op::PutBody);
        }
        self.kick_drain();
    }

    fn enqueue_entity_delete(&self, key: Vec<u8>) {
        {
            let mut inner = self.0.borrow_mut();
            inner.seq += 1;
            inner.headers.insert(key.clone(), Op::Delete);
            inner.entities.insert(key, Op::Delete);
        }
        self.kick_drain();
    }

    fn enqueue_location_put(&self, path: String, hash_bytes: Vec<u8>) {
        {
            let mut inner = self.0.borrow_mut();
            inner.seq += 1;
            let seq = inner.seq;
            inner.location_seq.insert(path.clone(), seq);
            inner.locations.insert(path, Op::Put(hash_bytes));
        }
        self.kick_drain();
    }

    fn enqueue_location_delete(&self, path: String) {
        {
            let mut inner = self.0.borrow_mut();
            inner.seq += 1;
            let seq = inner.seq;
            inner.location_seq.insert(path.clone(), seq);
            inner.locations.insert(path, Op::Delete);
        }
        self.kick_drain();
    }

    /// Start a drain once the caller yields — unless one is about to start, or
    /// a failed batch's retry is backed off and no scope is waiting to commit
    /// (the retry drains the queue when it runs). A running pump picks this
    /// write up when its commit completes.
    fn kick_drain(&self) {
        {
            let mut inner = self.0.borrow_mut();
            if inner.kick_pending || (inner.retry_pending && inner.committing.is_empty()) {
                return;
            }
            inner.kick_pending = true;
        }
        let me = self.clone();
        self.spawn(async move {
            me.0.borrow_mut().kick_pending = false;
            me.drain_pump().await;
        });
    }

    /// The backed-off retry after a failed batch.
    fn schedule_retry(&self, delay: u32) {
        self.0.borrow_mut().retry_pending = true;
        let me = self.clone();
        self.spawn(async move {
            me.sleep(delay).await;
            me.0.borrow_mut().retry_pending = false;
            me.drain_pump().await;
        });
    }

    /// The single drain pump. Serialized by the `draining` flag so concurrent
    /// kicks (writes, a waiter, a retry) collapse into one runner that
    /// loops until the queue is empty, picking up writes enqueued mid-flush.
    /// **Never panics** — a failed transaction restores the dirty entries,
    /// records degraded health, fails covered checkpoint waiters, and schedules
    /// a retry. It must never unwind into the caller or the frame loop.
    ///
    /// ⛔ **The queue's failure is not a scope's** (K-49). While the queue's
    /// retry is backed off, scopes commit in batches of their own; a merged
    /// batch that fails gives the queue back its records and tries its scopes
    /// again without them ([`Self::commit_scopes`]).
    async fn drain_pump(&self) {
        {
            let mut inner = self.0.borrow_mut();
            if inner.draining {
                return; // another pump is already running; it will see our work
            }
            // ⛔ Nor the queue while a failed batch's retry is backed off: the
            // retry clears the flag before it drains. A kick spawned before the
            // failure and polled after it would otherwise cut the back-off short
            // and start a second retry chain (W-B10). Scopes still commit.
            if inner.retry_pending && inner.committing.is_empty() {
                return;
            }
            inner.draining = true;
        }

        loop {
            // Snapshot a batch (take the dirty maps; record the seq it covers),
            // or, with the queue empty or backed off, only the scopes.
            let batch = {
                let mut inner = self.0.borrow_mut();
                let queue_empty = inner.entities.is_empty() && inner.locations.is_empty();
                let queue_held = queue_empty || inner.retry_pending;
                if queue_held && inner.committing.is_empty() {
                    if !inner.retry_pending {
                        // Nothing to write, and nothing in flight (this is the
                        // pump): everything up to `seq` is on disk — a `touch`
                        // included, whose bytes rode an earlier batch.
                        inner.flushed_seq = inner.seq;
                        inner.resolve_durable();
                        inner.resolve_room(None);
                    }
                    inner.draining = false;
                    return;
                }
                let scoped = std::mem::take(&mut inner.committing);
                inner.in_flight_scoped_bytes += scoped.iter().map(|c| c.pending.bytes).sum::<u64>();
                if queue_held {
                    Err(scoped)
                } else {
                    let entities = std::mem::take(&mut inner.entities);
                    let locations = std::mem::take(&mut inner.locations);
                    let headers = std::mem::take(&mut inner.headers);
                    let covered = inner.seq;
                    // Its bodies leave the queue's bytes for the batch's.
                    let bodies = &inner.bodies.queued;
                    let body_bytes: u64 = entities
                        .iter()
                        .filter(|(_, op)| matches!(op, Op::PutBody))
                        .filter_map(|(k, _)| Hash::from_bytes(k).ok())
                        .filter_map(|h| bodies.get(&h).map(|e| e.data.len() as u64))
                        .sum();
                    inner.in_flight_body_bytes = body_bytes;
                    inner.in_flight_bytes =
                        queued_bytes(&entities, &locations, &headers) + body_bytes;
                    inner.in_flight_entities = entities.keys().cloned().collect();
                    inner.in_flight_locations = in_flight_locations(&scoped);
                    Ok((entities, locations, headers, covered, scoped))
                }
            };
            let (mut entities, mut locations, mut headers, covered, scoped) = match batch {
                Err(scoped) => {
                    self.commit_scopes(scoped).await;
                    continue;
                }
                Ok(batch) => batch,
            };
            // The scopes' writes ride this batch after the queue's: later wins.
            let shadow = {
                let inner = self.0.borrow();
                merge_scoped(
                    &inner.location_seq,
                    &scoped,
                    &mut entities,
                    &mut locations,
                    &mut headers,
                )
            };

            let result = self
                .write_batch(&entities, &locations, &headers, &scoped)
                .await;
            {
                let mut inner = self.0.borrow_mut();
                inner.in_flight_locations.clear();
                inner.in_flight_entities.clear();
            }
            match result {
                Ok(()) => {
                    self.apply_committed(scoped);
                    {
                        let mut inner = self.0.borrow_mut();
                        // Every scope still to commit stamps a `seq` past these.
                        inner.location_seq.retain(|_, s| *s > covered);
                        // A body written in this batch is on disk now, and may
                        // leave memory — unless it was written AGAIN during the
                        // transaction, which queued it again: then it waits for that.
                        for (key, op) in &entities {
                            if matches!(op, Op::PutBody) && !inner.entities.contains_key(key) {
                                if let Ok(hash) = Hash::from_bytes(key) {
                                    inner.bodies.flushed(&hash);
                                }
                            }
                        }
                        inner.in_flight_bytes = 0;
                        inner.in_flight_body_bytes = 0;
                        inner.flushed_seq = inner.flushed_seq.max(covered);
                        inner.note_recovered();
                        inner.resolve_durable();
                        inner.resolve_room(None);
                    }
                    // Loop again to flush anything enqueued during the txn.
                }
                Err(e) => {
                    let msg = e.to_string();
                    let delay = {
                        let mut inner = self.0.borrow_mut();
                        // The scopes' writes leave the queue's records exactly
                        // as they were, and are tried below without them.
                        unmerge_scoped(shadow, &mut entities, &mut locations, &mut headers);
                        // Restore taken records, but never clobber a newer write that
                        // landed for the same key during the failed transaction.
                        inner.in_flight_bytes = 0;
                        inner.in_flight_body_bytes = 0;
                        restore(&mut inner.entities, entities);
                        restore(&mut inner.locations, locations);
                        restore(&mut inner.headers, headers);
                        // A new cause is news; the same one again is an echo.
                        let cause_changed = inner.note_failure(&msg);
                        // Every waiter so far, not only the batch's: what was queued
                        // during it is behind the same back-off, and a waiter that
                        // arrives now is answered at once (`wait_for`). One answer.
                        let _ = covered;
                        let all = inner.seq;
                        inner.fail_covered(all, &msg);
                        let full = inner.full_message();
                        inner.resolve_room(Some(&full));
                        // Schedule a retry; the records are still queued. Backed off,
                        // because a full disk does not empty in 500 ms, and said out
                        // loud the first time, whenever the cause changes, and every
                        // tenth, so the log shows it without a line per retry.
                        let failures = inner.consecutive_failures;
                        let delay = crate::flush_policy::retry_delay_ms(failures);
                        if failures == 1 || cause_changed || failures.is_multiple_of(10) {
                            tracing::error!(
                                error = %msg,
                                failures,
                                pending = inner.pending_count(),
                                pending_bytes = inner.pending_bytes(),
                                quota = inner.quota_seen,
                                retry_ms = delay,
                                "idb flush FAILED — the writes are held in memory and will be retried"
                            );
                        }
                        delay
                    };
                    self.schedule_retry(delay);
                    // ⛔ K-49: a scope in this batch is not refused for the
                    // queue's records. It is tried again on its own.
                    self.commit_scopes(scoped).await;
                }
            }
        }
    }

    /// ⛔ Commit `scoped` in a batch of their own, never with the queue (K-49).
    /// When a batch of several fails, each is tried again alone, in commit
    /// order, so one scope's refusal is its own and not every scope's.
    async fn commit_scopes(&self, scoped: Vec<Committing>) {
        if scoped.is_empty() {
            return;
        }
        let several = scoped.len() > 1;
        let msg = match self.write_scopes(&scoped).await {
            Ok(()) => return self.scopes_landed(scoped),
            Err(msg) if !several => msg,
            Err(_) => {
                let mut rest: std::collections::VecDeque<Committing> = scoped.into();
                while let Some(c) = rest.pop_front() {
                    let one = vec![c];
                    // The ones not yet tried still reserve their paths.
                    let reserve = in_flight_locations(rest.make_contiguous());
                    match self.write_scopes_reserving(&one, reserve).await {
                        Ok(()) => self.scopes_landed(one),
                        Err(msg) => self.scopes_refused(one, &msg),
                    }
                }
                return;
            }
        };
        self.scopes_refused(scoped, &msg);
    }

    /// One batch holding `scoped`'s writes and nothing else.
    async fn write_scopes(&self, scoped: &[Committing]) -> Result<(), String> {
        self.write_scopes_reserving(scoped, BTreeMap::new()).await
    }

    /// [`Self::write_scopes`], while `reserved` — scopes waiting their turn —
    /// is also visible to a racing CAS.
    async fn write_scopes_reserving(
        &self,
        scoped: &[Committing],
        mut reserved: BTreeMap<String, Option<Hash>>,
    ) -> Result<(), String> {
        let (mut entities, mut locations, mut headers) = Default::default();
        {
            let mut inner = self.0.borrow_mut();
            reserved.extend(in_flight_locations(scoped));
            inner.in_flight_locations = reserved;
            let inner = &*inner;
            merge_scoped(
                &inner.location_seq,
                scoped,
                &mut entities,
                &mut locations,
                &mut headers,
            );
        }
        let result = self
            .write_batch(&entities, &locations, &headers, scoped)
            .await;
        let mut inner = self.0.borrow_mut();
        inner.in_flight_locations.clear();
        result.map_err(|e| {
            let msg = e.to_string();
            inner.note_failure(&msg);
            tracing::warn!(error = %msg, "idb: a scope's commit failed; nothing it wrote landed");
            msg
        })
    }

    /// `scoped`'s batch committed. Written ahead of the queue, each scope is the
    /// later write to its keys: what the queue still holds under them must not
    /// land after it (K-49), unless an unscoped write stamped after the scope's
    /// commit is the later one (K-50).
    fn scopes_landed(&self, scoped: Vec<Committing>) {
        {
            let mut inner = self.0.borrow_mut();
            for c in &scoped {
                for (hash, op) in &c.pending.entities {
                    let key = hash.to_bytes().to_vec();
                    if inner.entities.remove(&key).is_some() {
                        inner.headers.remove(&key);
                        if op.is_some() {
                            inner.bodies.flushed(hash);
                        }
                    }
                }
                for path in c.pending.locations.keys() {
                    if inner.location_seq.get(path).is_none_or(|s| *s <= c.seq) {
                        inner.locations.remove(path);
                        inner.location_seq.remove(path);
                    }
                }
            }
        }
        self.apply_committed(scoped);
        let mut inner = self.0.borrow_mut();
        if !inner.retry_pending {
            inner.note_recovered();
        }
        inner.resolve_room(None);
    }

    /// `scoped`'s batch failed: nothing they wrote landed, and nothing
    /// retries it behind their backs.
    fn scopes_refused(&self, scoped: Vec<Committing>, msg: &str) {
        let mut inner = self.0.borrow_mut();
        for c in scoped {
            inner.in_flight_scoped_bytes =
                inner.in_flight_scoped_bytes.saturating_sub(c.pending.bytes);
            let _ = c.tx.send(Err(msg.to_string()));
        }
        inner.resolve_room(None);
    }

    /// One batch, atomic across entities, locations and headers: issued while the store's
    /// borrow is held (a body is encoded straight from the queue or the scope
    /// that holds it, never copied out), then awaited without it.
    async fn write_batch(
        &self,
        entities: &BTreeMap<Vec<u8>, Op>,
        locations: &BTreeMap<String, Op>,
        headers: &BTreeMap<Vec<u8>, Op>,
        scoped: &[Committing],
    ) -> Result<(), IdbError> {
        let commit = {
            let inner = self.0.borrow();
            inner.backend.begin_batch(&BatchView {
                entities,
                locations,
                headers,
                queued: &inner.bodies.queued,
                scoped,
            })?
        };
        commit.await
    }

    /// Run `f` on the flusher's executor.
    fn spawn(&self, f: impl Future<Output = ()> + 'static) {
        let exec = self.0.borrow().exec.clone();
        exec.spawn(Box::pin(f));
    }

    /// Wait `ms` on the flusher's executor's clock.
    fn sleep(&self, ms: u32) -> LocalFuture<()> {
        self.0.borrow().exec.sleep(ms)
    }
}

// ---------------------------------------------------------------------------
// The write scope (`crate::scope`, `PLAN-2026-11-17-b` §1)
// ---------------------------------------------------------------------------

/// The bindings `scoped` would write: reserved against a racing CAS while they
/// wait for, or ride, a batch (`reserved_elsewhere`).
fn in_flight_locations(scoped: &[Committing]) -> BTreeMap<String, Option<Hash>> {
    scoped
        .iter()
        .flat_map(|c| c.pending.locations.iter().map(|(k, v)| (k.clone(), *v)))
        .collect()
}

/// Put the scopes' writes into a batch's maps, in commit order, recording what
/// each displaced so [`unmerge_scoped`] can undo it. A body stays in the
/// scope's writes; the backend reads it there ([`BatchView::body`]).
fn merge_scoped(
    location_seq: &HashMap<String, u64>,
    scoped: &[Committing],
    entities: &mut BTreeMap<Vec<u8>, Op>,
    locations: &mut BTreeMap<String, Op>,
    headers: &mut BTreeMap<Vec<u8>, Op>,
) -> Shadow {
    let mut shadow = Shadow::default();
    for c in scoped {
        for (hash, op) in &c.pending.entities {
            let key = hash.to_bytes().to_vec();
            let (entity_op, header_op) = match op {
                Some(e) => (Op::PutBody, Op::Put(encode_index_record(e))),
                None => (Op::Delete, Op::Delete),
            };
            shadow
                .entities
                .push((key.clone(), entities.insert(key.clone(), entity_op)));
            shadow
                .headers
                .push((key.clone(), headers.insert(key, header_op)));
        }
        for (path, hash) in &c.pending.locations {
            // An unscoped write to this path after the scope committed is in
            // this batch: it is the later write, and stays.
            if locations.contains_key(path) && location_seq.get(path).is_some_and(|s| *s > c.seq) {
                continue;
            }
            let op = match hash {
                Some(h) => Op::Put(h.to_bytes().to_vec()),
                None => Op::Delete,
            };
            shadow
                .locations
                .push((path.clone(), locations.insert(path.clone(), op)));
        }
    }
    shadow
}

/// Undo [`merge_scoped`], newest first, so the queue's maps hold exactly what
/// they held before the batch.
fn unmerge_scoped(
    shadow: Shadow,
    entities: &mut BTreeMap<Vec<u8>, Op>,
    locations: &mut BTreeMap<String, Op>,
    headers: &mut BTreeMap<Vec<u8>, Op>,
) {
    fn undo<K: Ord>(m: &mut BTreeMap<K, Op>, log: Vec<(K, Option<Op>)>) {
        for (k, old) in log.into_iter().rev() {
            match old {
                Some(op) => {
                    m.insert(k, op);
                }
                None => {
                    m.remove(&k);
                }
            }
        }
    }
    undo(entities, shadow.entities);
    undo(headers, shadow.headers);
    undo(locations, shadow.locations);
}

impl WriteBehind {
    /// The batch holding these scopes committed: their writes become visible,
    /// in commit order, and each commit is answered.
    // the storage layer: implements and forwards the synchronous index (step 4's lock is for its consumers)
    #[allow(clippy::disallowed_methods)]
    fn apply_committed(&self, scoped: Vec<Committing>) {
        if scoped.is_empty() {
            return;
        }
        let Some(memory) = self.0.borrow().mirror.clone() else {
            return self.scopes_refused(scoped, "the store has no memory to apply to");
        };
        for c in scoped {
            {
                let mut inner = self.0.borrow_mut();
                inner.in_flight_scoped_bytes =
                    inner.in_flight_scoped_bytes.saturating_sub(c.pending.bytes);
            }
            for (hash, op) in c.pending.entities {
                let mut inner = self.0.borrow_mut();
                match op {
                    Some(e) => {
                        // On disk now: held, and the scope's copy is the
                        // cache's — the only one in memory, if it keeps it.
                        inner.bodies.quarantined.remove(&hash);
                        inner.bodies.hold(hash, Header::of(&e));
                        inner.bodies.cache.insert(e);
                    }
                    None => {
                        inner.bodies.forget(&hash);
                    }
                }
            }
            for (path, hash) in c.pending.locations {
                // Memory already holds a later unscoped write to this path.
                if self
                    .0
                    .borrow()
                    .location_seq
                    .get(&path)
                    .is_some_and(|s| *s > c.seq)
                {
                    continue;
                }
                match hash {
                    Some(h) => memory.set(&path, h),
                    None => {
                        memory.remove(&path);
                    }
                }
            }
            let _ = c.tx.send(Ok(()));
        }
    }

    /// The scope being polled's pending writes, made if absent, after
    /// enlisting `deferred` with it. `None` outside a scope.
    fn with_scope<R>(
        &self,
        deferred: &Arc<dyn Deferred>,
        f: impl FnOnce(&mut Pending) -> R,
    ) -> Option<R> {
        let id = scope::current()?;
        scope::enlist(deferred);
        let mut inner = self.0.borrow_mut();
        Some(f(inner.scoped.entry(id).or_default()))
    }

    /// Read the scope being polled's pending writes, if it has any.
    fn peek_scope<R>(&self, f: impl FnOnce(&Pending) -> Option<R>) -> Option<R> {
        let id = scope::current()?;
        let inner = self.0.borrow();
        inner.scoped.get(&id).and_then(f)
    }

    /// What ANOTHER open or committing scope holds pending at `path`: a CAS
    /// there answers as if that scope had committed first. `Some(None)`: a
    /// pending delete.
    fn reserved_elsewhere(&self, path: &str) -> Option<Option<Hash>> {
        let me = scope::current();
        let inner = self.0.borrow();
        inner
            .scoped
            .iter()
            .filter(|(id, _)| Some(**id) != me)
            .map(|(_, p)| p)
            .chain(inner.committing.iter().map(|c| &c.pending))
            .find_map(|p| p.locations.get(path).copied())
            .or_else(|| inner.in_flight_locations.get(path).copied())
    }
}

/// A store's error from a commit's message: the quota is `Full` (`507`).
fn commit_error(msg: String) -> StoreError {
    if crate::flush_policy::is_quota_error(&msg) {
        StoreError::Full(format!("storage_full: {msg}"))
    } else {
        StoreError::Internal(format!("the commit failed; nothing landed: {msg}"))
    }
}

impl Deferred for WriteBehind {
    fn commit(&self, scope: ScopeId) -> CommitFuture {
        let (rx, relies_on) = {
            let mut inner = self.0.borrow_mut();
            let Some(pending) = inner.scoped.remove(&scope) else {
                return Box::pin(std::future::ready(Ok(())));
            };
            let relies_on = pending.relies_on;
            if pending.is_empty() {
                (None, relies_on)
            } else {
                // ⛔ K-49: not refused while the QUEUE's retry is backed off.
                // R-5 lets a store refuse; refusing a scope for another
                // writer's records is the K-49 defect. It commits alone.
                let (tx, rx) = oneshot::channel();
                let seq = inner.seq;
                inner.committing.push(Committing { pending, seq, tx });
                (Some(rx), relies_on)
            }
        };
        if rx.is_none() && relies_on == 0 {
            return Box::pin(std::future::ready(Ok(())));
        }
        if rx.is_some() {
            self.kick_drain();
        }
        let me = self.clone();
        Box::pin(SendOnWasm(Box::pin(async move {
            if let Some(rx) = rx {
                match rx.await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(commit_error(e)),
                    Err(_) => {
                        return Err(StoreError::Internal(
                            "the store went away before the commit".into(),
                        ))
                    }
                }
            }
            // ⛔ What the scope relied on and did not write — a held body, or a
            // binding set to the value already there, unflushed — is kept too
            // before it answers (W-B2). Only that: not the whole queue (K-49).
            if relies_on > 0 {
                me.durable_through(relies_on)
                    .await
                    .map_err(|e| commit_error(e.to_string()))?;
            }
            Ok(())
        })))
    }

    fn discard(&self, scope: ScopeId) {
        let mut inner = self.0.borrow_mut();
        inner.scoped.remove(&scope);
        inner.resolve_room(None);
    }

    fn checkpoint(&self) -> CommitFuture {
        let me = self.clone();
        let target = me.seq();
        let wait = SendOnWasm(Box::pin(async move {
            me.durable_through(target)
                .await
                .map_err(|e| commit_error(e.to_string()))
        }));
        Box::pin(wait)
    }
}

/// A single-threaded future handed out where a `Send` one is named. The store
/// is `Rc`-based and runs on one thread (wasm32, and this module's native
/// tests); see `WriteBehind`'s `Send`.
struct SendOnWasm<F>(Pin<Box<F>>);

// SAFETY: as for `WriteBehind` — there is no other thread.
unsafe impl<F> Send for SendOnWasm<F> {}

impl<F: Future> Future for SendOnWasm<F> {
    type Output = F::Output;
    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<F::Output> {
        self.0.as_mut().poll(cx)
    }
}

/// The two halves of a store over one flusher, the index's memory shared with
/// the flusher so a committed scope's bindings land in it.
pub(crate) fn store_parts(
    flusher: WriteBehind,
    memory: MemoryLocationIndex,
) -> (IdbContentStore, IdbLocationIndex) {
    let memory = Rc::new(memory);
    flusher.0.borrow_mut().mirror = Some(memory.clone());
    let deferred: Arc<dyn Deferred> = Arc::new(flusher.clone());
    scope::register(&deferred);
    (
        IdbContentStore {
            flusher: flusher.clone(),
            deferred: deferred.clone(),
        },
        IdbLocationIndex {
            memory,
            flusher,
            deferred,
        },
    )
}

/// Re-insert `taken` records that failed to flush, without overwriting a newer
/// write for the same key that arrived during the failed transaction.
pub(crate) fn restore<K: Ord>(current: &mut BTreeMap<K, Op>, taken: BTreeMap<K, Op>) {
    for (k, op) in taken {
        current.entry(k).or_insert(op);
    }
}

/// What one read of `entities` found. `Err` is the read failing (the database
/// is unreachable); `Absent` and `Corrupt` are what is on disk.
pub(crate) enum DiskBody {
    Found(Entity),
    Absent,
    /// A record that does not decode (IndexedDB's value format; the journal
    /// stores a body at an offset, with nothing to decode).
    #[cfg_attr(not(any(test, feature = "wasm-idb-persist")), allow(dead_code))]
    Corrupt(IdbError),
}

// ---------------------------------------------------------------------------
// IdbContentStore
// ---------------------------------------------------------------------------

/// `ContentStore` whose index (every header) is in memory, whose bodies are on
/// the medium and read on demand (`load`) through one bounded cache, and whose
/// writes are queued for the shared write-behind flusher.
pub struct IdbContentStore {
    /// The flusher, which also holds the bodies' state (`Inner::bodies`).
    pub(crate) flusher: WriteBehind,
    /// The flusher as a scope's participant ([`store_parts`]).
    pub(crate) deferred: Arc<dyn Deferred>,
}

// SAFETY: see `WriteBehind` — single-threaded WASM.
unsafe impl Send for IdbContentStore {}
unsafe impl Sync for IdbContentStore {}

impl IdbContentStore {
    /// `load`'s one road: memory first, else one read from the medium, which
    /// the cache keeps only when `retain` says so.
    fn read<'a>(&'a self, hash: &'a Hash, retain: Retain) -> LoadFuture<'a> {
        if let Some(now) = self.load_now(hash) {
            return Box::pin(std::future::ready(now));
        }
        let read = {
            let mut inner = self.flusher.0.borrow_mut();
            let bodies = &mut inner.bodies;
            bodies.disk_reads += 1;
            let header = bodies.headers[hash].clone();
            inner.backend.read(hash, &header)
        };
        let flusher = self.flusher.clone();
        load_future(read_cold(read, *hash, flusher, retain))
    }

    /// Held in COMMITTED state: what every scope but a writing one sees.
    fn held_committed(&self, hash: &Hash) -> bool {
        self.flusher.0.borrow().bodies.headers.contains_key(hash)
    }

    /// A held body only the unscoped queue holds, not on disk yet: the `seq`
    /// a commit relying on it waits for. Any write still queued or in flight is
    /// in the next batch to commit, so the queue's newest `seq` is that batch's.
    fn relied_on(&self, hash: &Hash) -> Option<u64> {
        let inner = self.flusher.0.borrow();
        inner
            .unflushed(hash.to_bytes().as_slice())
            .then_some(inner.seq)
    }

    /// The scope being polled's own write of `hash`: `Some(Some(e))` put,
    /// `Some(None)` removed, `None` it has not touched it.
    fn scoped(&self, hash: &Hash) -> Option<Option<Entity>> {
        self.flusher.peek_scope(|p| p.entities.get(hash).cloned())
    }
}

impl ContentStore for IdbContentStore {
    fn put(&self, entity: Entity) -> Result<Hash, StoreError> {
        let hash = entity.content_hash;
        // ⛔ What the medium cannot hold is refused here, before anything is
        // queued: queued, its batch would fail every retry (`B-153` H2).
        if !self.held_committed(&hash) {
            let mut inner = self.flusher.0.borrow_mut();
            if let Some(why) = inner.backend.refuse(&entity) {
                inner.records_refused += 1;
                tracing::error!(%hash, size = entity.data.len(), %why, "store: put refused by the medium");
                return Err(StoreError::Internal(why));
            }
        }
        // ⛔ In a scope a write is pending, kept when the scope commits and
        // seen by nobody else before (`crate::scope`).
        if scope::current().is_some() {
            let held = self.held_committed(&hash);
            if matches!(self.scoped(&hash), Some(Some(_))) {
                return Ok(hash);
            }
            if !held {
                // K-51: a scope's bytes are held in memory too, under the bound.
                let mut inner = self.flusher.0.borrow_mut();
                if !inner.admits(HASH_BYTES + entity.data.len() as u64) {
                    inner.unsaved_refused += 1;
                    let why = inner.full_message();
                    if inner.unsaved_refused == 1 || inner.unsaved_refused.is_multiple_of(100) {
                        tracing::warn!(refused = inner.unsaved_refused, "{why}");
                    }
                    return Err(StoreError::Full(why));
                }
            }
            let relied = held.then(|| self.relied_on(&hash)).flatten();
            self.flusher.with_scope(&self.deferred, |p| {
                if held {
                    // Cancels this scope's own remove, if it made one.
                    p.unset_entity(&hash);
                    if let Some(seq) = relied {
                        p.relies_on = p.relies_on.max(seq);
                    }
                } else {
                    p.set_entity(hash, Some(entity));
                }
            });
            return Ok(hash);
        }
        scope::note_unscoped_write();
        {
            let mut inner = self.flusher.0.borrow_mut();
            if inner.bodies.headers.contains_key(&hash) {
                // Content-addressed: the same hash is the same bytes, already
                // queued or on disk. (The kernel re-seeds every core type at
                // every boot: ~750 identical writes queued per load.) Nothing
                // to write — but it may not be on disk yet (§11 R1).
                inner.touch();
                return Ok(hash);
            }
        }
        let record = encode_index_record(&entity);
        {
            let mut inner = self.flusher.0.borrow_mut();
            // The bound (gate 5): refused, never dropped, and refused before
            // anything changes — a refused put leaves the store as it was.
            let bytes = record.len() as u64 + entity.data.len() as u64;
            if !inner.admits(bytes) {
                inner.unsaved_refused += 1;
                let why = inner.full_message();
                if inner.unsaved_refused == 1 || inner.unsaved_refused.is_multiple_of(100) {
                    tracing::warn!(refused = inner.unsaved_refused, "{why}");
                }
                return Err(StoreError::Full(why));
            }
            // The true bytes of a quarantined entity: written over the bad ones
            // (`EXTENSION-CONTENT` §6.6 — a verified copy replaces them).
            inner.bodies.quarantined.remove(&hash);
            inner.bodies.hold(hash, Header::of(&entity));
            inner.bodies.queue(entity);
        }
        self.flusher.enqueue_entity_put(hash.to_bytes(), record);
        Ok(hash)
    }

    fn has(&self, hash: &Hash) -> bool {
        if let Some(mine) = self.scoped(hash) {
            return mine.is_some();
        }
        let held = self.held_committed(hash);
        // ⛔ W-B2: the peer's wrapper skips the put of a body this answers
        // `true` for. In a scope, a `true` that only the unscoped queue makes
        // is relied on: the commit is kept only once that body is (K-49: and
        // only once that, never the whole queue).
        if held && scope::current().is_some() {
            if let Some(seq) = self.relied_on(hash) {
                self.flusher.with_scope(&self.deferred, |p| {
                    p.relies_on = p.relies_on.max(seq);
                });
            }
        }
        held
    }

    fn header(&self, hash: &Hash) -> Option<Header> {
        if let Some(mine) = self.scoped(hash) {
            return mine.as_ref().map(Header::of);
        }
        self.flusher.0.borrow().bodies.headers.get(hash).cloned()
    }

    /// Queued (the only copy), cached, or read from the medium and re-hashed:
    /// **the same answer from each** (§2, *short of memory*).
    fn load<'a>(&'a self, hash: &'a Hash) -> LoadFuture<'a> {
        self.read(hash, Retain::Cache)
    }

    /// `load`, and a body read from the medium **does not enter the cache**
    /// (K-69): the boot rebuild reads every body once, and a cached read left
    /// every body under the cache's bound resident after a reload.
    fn load_uncached<'a>(&'a self, hash: &'a Hash) -> LoadFuture<'a> {
        self.read(hash, Retain::Nothing)
    }

    /// Every answer `load` gives from memory, and `None` for a body only the
    /// medium holds: ⛔ **never a read started here**, or a pass that cannot
    /// wait for it would issue it and the next pass issue it again.
    fn load_now(&self, hash: &Hash) -> Option<LoadResult> {
        if let Some(mine) = self.scoped(hash) {
            return Some(Ok(mine));
        }
        let mut inner = self.flusher.0.borrow_mut();
        let bodies = &mut inner.bodies;
        if bodies.quarantined.contains(hash) {
            return Some(Err(quarantined(hash)));
        }
        if !bodies.headers.contains_key(hash) {
            return Some(Ok(None));
        }
        if let Some(e) = bodies.queued.get(hash) {
            return Some(Ok(Some(e.clone())));
        }
        if let Some(e) = bodies.cache.get(hash) {
            bodies.cache_hits += 1;
            return Some(Ok(Some(e)));
        }
        None
    }

    fn remove(&self, hash: &Hash) -> bool {
        if scope::current().is_some() {
            let held = self.held_committed(hash);
            // Not `has`: a remove supersedes the body, it does not rely on it.
            let existed = self.scoped(hash).map_or(held, |mine| mine.is_some());
            self.flusher.with_scope(&self.deferred, |p| {
                if held {
                    p.set_entity(*hash, None);
                } else {
                    p.unset_entity(hash);
                }
            });
            return existed;
        }
        let existed = {
            let mut inner = self.flusher.0.borrow_mut();
            // A quarantined entity is not claimed, but its bytes are on disk, and
            // a remove is the one thing that may delete them.
            inner.bodies.forget(hash) || inner.bodies.quarantined.remove(hash)
        };
        if existed {
            scope::note_unscoped_write();
            self.flusher.enqueue_entity_delete(hash.to_bytes());
        }
        existed
    }

    fn len(&self) -> usize {
        self.flusher.0.borrow().bodies.headers.len()
    }
}

/// What a `load` of a quarantined entity answers.
fn quarantined(hash: &Hash) -> StoreError {
    StoreError::Internal(format!(
        "storage_error: the stored bytes of {hash} do not match its hash (quarantined; fetching it again replaces them)"
    ))
}

pub(crate) use crate::rehashes;

/// Whether a body read from the medium enters the cache (K-69).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Retain {
    /// `load`: the tab holds what it reads, up to the cache's bound.
    Cache,
    /// `load_uncached`: a read that will not be repeated keeps nothing.
    Nothing,
}

/// The cold half of `load`: one read from the medium, **re-hashed**, into the
/// cache if the entity is still held when it lands and `retain` says so.
/// Everything else — the verification, quarantine, the counted error — is the
/// same either way.
///
/// ⛔ A body this store says it holds and cannot produce is COUNTED
/// (`disk_read_errors`) and answered `Err` — never `None`, which says *not
/// held*. Bytes that do not re-hash, or do not decode, are **quarantined, not
/// deleted** (§1: they may be the only copy, D24(a)); `has` stops claiming the
/// entity, so fetching it again replaces them. A header with no body on disk
/// is forgotten (there are no bytes to keep). A read that failed is neither:
/// the body may be fine, and the next `load` tries again.
pub(crate) async fn read_cold(
    read: LocalFuture<Result<DiskBody, IdbError>>,
    hash: Hash,
    flusher: WriteBehind,
    retain: Retain,
) -> LoadResult {
    let read = read.await;
    let mut inner = flusher.0.borrow_mut();
    // Written again while this read was in flight: the queued copy is the answer
    // (and is not ours to cache or to judge).
    if let Some(e) = inner.bodies.queued.get(&hash) {
        return Ok(Some(e.clone()));
    }
    let held = inner.bodies.headers.contains_key(&hash);
    match read {
        Ok(DiskBody::Found(entity)) if rehashes(&entity) => {
            if held && retain == Retain::Cache {
                inner.bodies.cache.insert(entity.clone());
            }
            Ok(Some(entity))
        }
        Ok(_) | Err(_) if !held => Ok(None), // removed while the read was in flight
        Ok(body @ (DiskBody::Found(_) | DiskBody::Corrupt(_))) => {
            inner.bodies.disk_read_errors += 1;
            let why = match body {
                DiskBody::Corrupt(e) => e.to_string(),
                _ => "they do not re-hash to its key".into(),
            };
            tracing::error!(%hash, %why, "store: a body's bytes on disk are not it — quarantined: kept, not served, replaced by a fetch");
            inner.bodies.quarantine(hash);
            Err(quarantined(&hash))
        }
        Ok(DiskBody::Absent) => {
            inner.bodies.disk_read_errors += 1;
            tracing::error!(%hash, "store: an entity has a header and no body on disk — forgotten, so fetching it again repairs it");
            inner.bodies.forget(&hash);
            drop(inner);
            flusher.enqueue_entity_delete(hash.to_bytes());
            Ok(None)
        }
        Err(e) => {
            inner.bodies.disk_read_errors += 1;
            tracing::error!(%hash, error = %e, "store: reading a body failed");
            Err(StoreError::Internal(format!("storage_error: {e}")))
        }
    }
}

// ---------------------------------------------------------------------------
// IdbLocationIndex
// ---------------------------------------------------------------------------

/// `LocationIndex` whose reads hit the sync mirror and whose writes update the
/// mirror then enqueue to the shared write-behind flusher. CAS resolves against
/// the sync mirror — single-threaded WASM makes the in-memory check-and-set
/// atomic — then the resulting change is enqueued.
pub struct IdbLocationIndex {
    pub(crate) memory: Rc<MemoryLocationIndex>,
    pub(crate) flusher: WriteBehind,
    /// The flusher as a scope's participant ([`store_parts`]).
    pub(crate) deferred: Arc<dyn Deferred>,
}

// SAFETY: see `WriteBehind` — single-threaded WASM.
unsafe impl Send for IdbLocationIndex {}
unsafe impl Sync for IdbLocationIndex {}

// the storage layer: implements and forwards the synchronous index (step 4's lock is for its consumers)
#[allow(clippy::disallowed_methods)]
impl IdbLocationIndex {
    /// The scope being polled's own binding of `path`: `Some(None)` removed.
    fn scoped(&self, path: &str) -> Option<Option<Hash>> {
        self.flusher.peek_scope(|p| p.locations.get(path).copied())
    }

    /// Bind (`Some`) or unbind `path` in the scope being polled.
    fn scoped_write(&self, path: &str, hash: Option<Hash>) {
        let committed = self.memory.get(path);
        // The value already there may be an unscoped write not yet on disk.
        let unflushed = self.flusher.0.borrow().location_seq.get(path).copied();
        self.flusher.with_scope(&self.deferred, |p| {
            if hash == committed {
                p.unset_location(path);
                if let Some(seq) = unflushed {
                    p.relies_on = p.relies_on.max(seq);
                }
            } else {
                p.set_location(path, hash);
            }
        });
    }

    /// What a CAS at `path` compares against: this scope's own write, else
    /// another scope's pending one (as if it had committed first), else memory.
    fn cas_view(&self, path: &str) -> Option<Hash> {
        if let Some(mine) = self.scoped(path) {
            return mine;
        }
        if let Some(theirs) = self.flusher.reserved_elsewhere(path) {
            return theirs;
        }
        self.memory.get(path)
    }
}

// the storage layer: implements and forwards the synchronous index (step 4's lock is for its consumers)
#[allow(clippy::disallowed_methods)]
impl LocationIndex for IdbLocationIndex {
    /// A same-hash set writes nothing: memory is what is on disk or queued for
    /// it (a failed flush keeps its records queued), so it is already there.
    fn set(&self, path: &str, hash: Hash) {
        if scope::current().is_some() {
            self.scoped_write(path, Some(hash));
            return;
        }
        scope::note_unscoped_write();
        if self.memory.get(path) == Some(hash) {
            self.flusher.0.borrow_mut().touch();
            return;
        }
        self.memory.set(path, hash);
        self.flusher
            .enqueue_location_put(path.to_string(), hash.to_bytes().to_vec());
    }

    fn get(&self, path: &str) -> Option<Hash> {
        if let Some(mine) = self.scoped(path) {
            return mine;
        }
        self.memory.get(path)
    }

    fn has(&self, path: &str) -> bool {
        self.get(path).is_some()
    }

    fn remove(&self, path: &str) -> Option<Hash> {
        if scope::current().is_some() {
            let current = self.get(path);
            if current.is_some() {
                self.scoped_write(path, None);
            }
            return current;
        }
        let removed = self.memory.remove(path);
        if removed.is_some() {
            scope::note_unscoped_write();
            self.flusher.enqueue_location_delete(path.to_string());
        }
        removed
    }

    fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        let mine: Vec<(String, Option<Hash>)> = self
            .flusher
            .peek_scope(|p| {
                let v: Vec<_> = p
                    .locations
                    .iter()
                    .filter(|(k, _)| k.starts_with(prefix))
                    .map(|(k, v)| (k.clone(), *v))
                    .collect();
                (!v.is_empty()).then_some(v)
            })
            .unwrap_or_default();
        let committed = self.memory.list(prefix);
        if mine.is_empty() {
            return committed;
        }
        let mut view: BTreeMap<String, Hash> =
            committed.into_iter().map(|e| (e.path, e.hash)).collect();
        for (path, hash) in mine {
            match hash {
                Some(h) => {
                    view.insert(path, h);
                }
                None => {
                    view.remove(&path);
                }
            }
        }
        view.into_iter()
            .map(|(path, hash)| LocationEntry { path, hash })
            .collect()
    }

    fn len_prefix(&self, prefix: &str) -> usize {
        if self
            .flusher
            .peek_scope(|p| {
                p.locations
                    .keys()
                    .any(|k| k.starts_with(prefix))
                    .then_some(())
            })
            .is_some()
        {
            return self.list(prefix).len();
        }
        self.memory.len_prefix(prefix)
    }

    fn compare_and_swap(&self, path: &str, expected: Hash, new_hash: Hash) -> Result<(), CasError> {
        if scope::current().is_some() {
            match self.cas_view(path) {
                None => return Err(CasError::NotFound),
                Some(h) if h != expected => return Err(CasError::Mismatch(h)),
                Some(_) => {}
            }
            self.scoped_write(path, Some(new_hash));
            return Ok(());
        }
        scope::note_unscoped_write();
        self.memory.compare_and_swap(path, expected, new_hash)?;
        if expected != new_hash {
            self.flusher
                .enqueue_location_put(path.to_string(), new_hash.to_bytes().to_vec());
        } else {
            // Changed nothing — but the binding may not be on disk yet (§11 R1).
            self.flusher.0.borrow_mut().touch();
        }
        Ok(())
    }

    fn compare_and_remove(&self, path: &str, expected: Hash) -> Result<Hash, CasError> {
        if scope::current().is_some() {
            match self.cas_view(path) {
                None => return Err(CasError::NotFound),
                Some(h) if h != expected => return Err(CasError::Mismatch(h)),
                Some(h) => {
                    self.scoped_write(path, None);
                    return Ok(h);
                }
            }
        }
        scope::note_unscoped_write();
        let removed = self.memory.compare_and_remove(path, expected)?;
        self.flusher.enqueue_location_delete(path.to_string());
        Ok(removed)
    }

    fn compare_and_create(&self, path: &str, new_hash: Hash) -> Result<(), CasError> {
        if scope::current().is_some() {
            if let Some(h) = self.cas_view(path) {
                return Err(CasError::Mismatch(h));
            }
            self.scoped_write(path, Some(new_hash));
            return Ok(());
        }
        scope::note_unscoped_write();
        self.memory.compare_and_create(path, new_hash)?;
        self.flusher
            .enqueue_location_put(path.to_string(), new_hash.to_bytes().to_vec());
        Ok(())
    }

    // ⚠ Through this index's own reads, not `memory`'s: the open write scope
    // overlays the map, and a waiting read answers what `get` answers.
    fn lookup<'a>(&'a self, path: &'a str) -> crate::IndexFuture<'a, Option<Hash>> {
        crate::index_ready(Ok(self.get(path)))
    }

    fn probe<'a>(&'a self, path: &'a str) -> crate::IndexFuture<'a, bool> {
        crate::index_ready(Ok(self.has(path)))
    }

    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> crate::IndexFuture<'a, crate::ScanPage> {
        crate::index_ready(Ok(crate::page_of(self.list(prefix), after, limit)))
    }
}

// ---------------------------------------------------------------------------
// The fault-injecting fake, and the core's native tests
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod fake {
    // Rows build fixtures with the synchronous writes until step 5 deletes them
    #![allow(clippy::disallowed_methods)]
    //! A [`Backend`] that keeps "disk" in memory, commits a batch only when its
    //! commit future runs, and fails exactly the steps it is told to. The base
    //! of the design's gate 1 (`DESIGN-2026-11-16-b` §7).

    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, VecDeque};
    use std::rc::Rc;

    use futures::executor::{LocalPool, LocalSpawner};
    use futures::task::LocalSpawnExt;

    use super::*;

    /// What the fake does to the next batch it is handed.
    #[derive(Debug, Clone)]
    pub enum Fault {
        /// Issuing throws (nothing is applied), as a request that throws
        /// synchronously does.
        Issue(String),
        /// The transaction aborts: issued, never applied.
        Abort(String),
    }

    /// The fake's disk: what has COMMITTED, and nothing else.
    #[derive(Default, Debug, Clone, PartialEq, Eq)]
    pub struct Disk {
        pub entities: BTreeMap<Vec<u8>, Vec<u8>>,
        pub locations: BTreeMap<String, Vec<u8>>,
        pub headers: BTreeMap<Vec<u8>, Vec<u8>>,
    }

    #[derive(Default)]
    pub struct FakeBackend {
        pub disk: Rc<RefCell<Disk>>,
        pub batch_faults: RefCell<VecDeque<Option<Fault>>>,
        pub batches_begun: Cell<usize>,
        pub batches_committed: Rc<Cell<usize>>,
        pub reads: Cell<usize>,
        /// When set, the next batch's commit waits for this before it lands:
        /// a transaction in flight, held open for the test to look at.
        pub stall: RefCell<Option<oneshot::Receiver<()>>>,
    }

    type Owned = Vec<(u8, Vec<u8>, Option<Vec<u8>>)>;

    fn owned_ops(out: &mut Owned, tag: u8, key: Vec<u8>, op: &Op, body: Option<&Entity>) {
        match op {
            Op::Put(v) => out.push((tag, key, Some(v.clone()))),
            Op::PutBody => {
                if let Some(e) = body {
                    out.push((tag, key, Some(encode_entity_value(e))));
                }
            }
            Op::Delete => out.push((tag, key, None)),
        }
    }

    fn commit(
        disk: Rc<RefCell<Disk>>,
        committed: Rc<Cell<usize>>,
        ops: Owned,
        fault: Option<Fault>,
        stall: Option<oneshot::Receiver<()>>,
    ) -> LocalFuture<Result<(), IdbError>> {
        Box::pin(async move {
            if let Some(stall) = stall {
                let _ = stall.await;
            }
            if let Some(Fault::Abort(why)) = fault {
                return Err(IdbError::Io(why));
            }
            let mut d = disk.borrow_mut();
            for (tag, key, value) in ops {
                match tag {
                    0 => apply(&mut d.entities, key, value),
                    1 => apply(&mut d.locations, String::from_utf8(key).unwrap(), value),
                    _ => apply(&mut d.headers, key, value),
                }
            }
            committed.set(committed.get() + 1);
            Ok(())
        })
    }

    fn apply<K: Ord>(m: &mut BTreeMap<K, Vec<u8>>, k: K, v: Option<Vec<u8>>) {
        match v {
            Some(v) => {
                m.insert(k, v);
            }
            None => {
                m.remove(&k);
            }
        }
    }

    impl Backend for FakeBackend {
        fn begin_batch(
            &self,
            batch: &BatchView<'_>,
        ) -> Result<LocalFuture<Result<(), IdbError>>, IdbError> {
            self.batches_begun.set(self.batches_begun.get() + 1);
            let fault = self.batch_faults.borrow_mut().pop_front().flatten();
            if let Some(Fault::Issue(why)) = &fault {
                return Err(IdbError::Io(why.clone()));
            }
            let mut ops = Owned::new();
            for (k, op) in batch.entities {
                let body = Hash::from_bytes(k).ok().and_then(|h| batch.body(&h));
                owned_ops(&mut ops, 0, k.clone(), op, body);
            }
            for (p, op) in batch.locations {
                owned_ops(&mut ops, 1, p.as_bytes().to_vec(), op, None);
            }
            for (k, op) in batch.headers {
                owned_ops(&mut ops, 2, k.clone(), op, None);
            }
            Ok(commit(
                self.disk.clone(),
                self.batches_committed.clone(),
                ops,
                fault,
                self.stall.borrow_mut().take(),
            ))
        }

        fn read(&self, hash: &Hash, _header: &Header) -> LocalFuture<Result<DiskBody, IdbError>> {
            self.reads.set(self.reads.get() + 1);
            let key = hash.to_bytes();
            let value = self.disk.borrow().entities.get(key.as_slice()).cloned();
            Box::pin(async move {
                Ok(match value {
                    None => DiskBody::Absent,
                    Some(v) => match decode_entity(&key, &v) {
                        Ok(e) => DiskBody::Found(e),
                        Err(e) => DiskBody::Corrupt(e),
                    },
                })
            })
        }
    }

    /// A fresh store over an empty fake medium, its drains spawned on
    /// `spawner`: for a driver that runs many stores on one pool.
    pub fn store_on(
        spawner: LocalSpawner,
        cache_bytes: u64,
    ) -> (IdbContentStore, IdbLocationIndex) {
        let exec = Rc::new(TestExec {
            spawner,
            sleeps: RefCell::new(Vec::new()),
            armed: RefCell::new(Vec::new()),
        });
        let flusher = WriteBehind::new(
            Rc::new(FakeBackend::default()),
            exec,
            Bodies::new(cache_bytes),
        );
        store_parts(flusher, MemoryLocationIndex::new())
    }

    /// Spawns on a `LocalPool`; a delay is a manual clock — recorded, and
    /// pending until the test fires it ([`Rig::fire_timers`]), so a test can
    /// look at the state between a failure and its retry.
    pub struct TestExec {
        pub spawner: LocalSpawner,
        pub sleeps: RefCell<Vec<u32>>,
        pub armed: RefCell<Vec<oneshot::Sender<()>>>,
    }

    impl Exec for TestExec {
        fn spawn(&self, f: LocalFuture<()>) {
            self.spawner.spawn_local(f).expect("spawn on the test pool");
        }

        fn sleep(&self, ms: u32) -> LocalFuture<()> {
            self.sleeps.borrow_mut().push(ms);
            let (tx, rx) = oneshot::channel();
            self.armed.borrow_mut().push(tx);
            Box::pin(async move {
                let _ = rx.await;
            })
        }
    }

    /// A store over `backend`, booted from what its disk holds — every
    /// entity's header, every location — as a reopen does.
    pub struct Rig {
        pub pool: LocalPool,
        pub backend: Rc<FakeBackend>,
        pub exec: Rc<TestExec>,
        pub content: std::sync::Arc<IdbContentStore>,
        pub locations: std::sync::Arc<IdbLocationIndex>,
        pub flusher: WriteBehind,
    }

    impl Rig {
        pub fn open(backend: Rc<FakeBackend>, cache_bytes: u64) -> Self {
            let pool = LocalPool::new();
            let exec = Rc::new(TestExec {
                spawner: pool.spawner(),
                sleeps: RefCell::new(Vec::new()),
                armed: RefCell::new(Vec::new()),
            });
            let memory = MemoryLocationIndex::new();
            let mut bodies = Bodies::new(cache_bytes);
            {
                let disk = backend.disk.borrow();
                for (k, v) in &disk.entities {
                    let e = decode_entity(k, v).expect("the fake holds what it was given");
                    bodies.hold(e.content_hash, Header::of(&e));
                }
                for (p, h) in &disk.locations {
                    memory.set(p, Hash::from_bytes(h).unwrap());
                }
            }
            let flusher = WriteBehind::new(backend.clone(), exec.clone(), bodies);
            let (content, locations) = store_parts(flusher.clone(), memory);
            Self {
                pool,
                content: std::sync::Arc::new(content),
                locations: std::sync::Arc::new(locations),
                flusher,
                backend,
                exec,
            }
        }

        /// Fire every armed timer, then run what that wakes.
        pub fn fire_timers(&mut self) -> bool {
            let armed: Vec<_> = self.exec.armed.borrow_mut().drain(..).collect();
            let fired = !armed.is_empty();
            for tx in armed {
                let _ = tx.send(());
            }
            self.pool.run_until_stalled();
            fired
        }

        /// Run, firing timers, until nothing is armed and nothing can run.
        pub fn settle(&mut self) {
            self.pool.run_until_stalled();
            while self.fire_timers() {}
        }

        pub fn durable(&mut self, target: u64) -> Result<(), IdbError> {
            let f = self.flusher.durable_through(target);
            self.pool.run_until(f)
        }

        pub fn checkpoint(&mut self) -> Result<(), IdbError> {
            let f = self.flusher.checkpoint();
            self.pool.run_until(f)
        }

        pub fn reopen(self) -> Self {
            let cache = self.flusher.0.borrow().bodies.cache.limit;
            Rig::open(self.backend.clone(), cache)
        }
    }
}

#[cfg(test)]
mod tests {
    // Rows build fixtures with the synchronous writes until step 5 deletes them
    #![allow(clippy::disallowed_methods)]
    use std::rc::Rc;

    use super::fake::{FakeBackend, Fault, Rig};
    use super::*;

    fn small(n: u8) -> Entity {
        Entity::new("test/small", vec![n; 8]).unwrap()
    }

    fn big(n: u8) -> Entity {
        Entity::new("test/large", vec![n; 4096]).unwrap()
    }

    fn rig() -> Rig {
        Rig::open(Rc::new(FakeBackend::default()), 1 << 20)
    }

    // --- The shared read contract, on the core (K-54 (d)) ---

    /// ⭐ Step 6: `health().index_bytes` is what the index holds — each
    /// header's hash, size and type, each binding's path and hash — kept
    /// exactly as entities and bindings come and go, and a reopen that builds
    /// the same index reports the same number.
    #[test]
    fn the_index_bytes_are_every_header_and_binding_and_a_reopen_counts_the_same() {
        let mut r = rig();
        let header = |e: &Entity| 33 + 8 + e.entity_type.len() as u64;
        let binding = |p: &str| p.len() as u64 + 33;
        assert_eq!(r.flusher.health().index_bytes, 0);
        let (a, b) = (small(1), big(2));
        r.content.put(a.clone()).unwrap();
        r.content.put(b.clone()).unwrap();
        r.locations.set("/p/a", a.content_hash);
        r.locations.set("/p/bb", b.content_hash);
        r.locations.set("/p/a", b.content_hash); // a re-bind holds no more
        let all = header(&a) + header(&b) + binding("/p/a") + binding("/p/bb");
        assert_eq!(r.flusher.health().index_bytes, all);
        r.checkpoint().unwrap();
        assert_eq!(
            r.flusher.health().index_bytes,
            all,
            "a body leaving memory is not the index"
        );
        let r = r.reopen();
        assert_eq!(r.flusher.health().index_bytes, all, "the boot's index");
        assert!(r.content.remove(&a.content_hash));
        r.locations.remove("/p/bb");
        assert_eq!(r.flusher.health().index_bytes, header(&b) + binding("/p/a"));
    }

    /// The whole suite on the core, over its fake medium — with nothing
    /// cached, so every read of a kept body is the medium's, and with a cache —
    /// each case on a fresh store whose drains run on the pool that drives it.
    #[test]
    fn the_whole_suite_runs_on_the_core() {
        for cache in [0, 1 << 20] {
            let mut pool = futures::executor::LocalPool::new();
            let spawner = pool.spawner();
            pool.run_until(crate::test_suite::run_content_cases(|| {
                let store = fake::store_on(spawner.clone(), cache).0;
                async move { store }
            }));
            pool.run_until(crate::test_suite::run_index_cases(|| {
                let index = fake::store_on(spawner.clone(), cache).1;
                async move { index }
            }));
        }
    }

    #[test]
    fn a_put_and_its_location_commit_in_one_batch() {
        let mut r = rig();
        let h = r.content.put(small(1)).unwrap();
        r.locations.set("/p/a", h);
        r.checkpoint().unwrap();
        assert_eq!(r.backend.batches_committed.get(), 1);
        let d = r.backend.disk.borrow();
        assert!(d.entities.contains_key(h.to_bytes().as_slice()));
        assert_eq!(
            d.locations.get("/p/a").map(Vec::as_slice),
            Some(h.to_bytes().as_slice())
        );
        assert!(
            d.headers.contains_key(h.to_bytes().as_slice()),
            "the header commits with its entity"
        );
    }

    #[test]
    fn a_synchronous_burst_is_one_commit_and_waits_for_no_timer() {
        let mut r = rig();
        for n in 0..5 {
            let h = r.content.put(small(n)).unwrap();
            r.locations.set(&format!("/p/{n}"), h);
        }
        r.settle();
        assert_eq!(
            r.backend.batches_committed.get(),
            1,
            "five writes, one transaction"
        );
        assert!(
            r.exec.sleeps.borrow().is_empty(),
            "no debounce: group commit"
        );
    }

    #[test]
    fn nothing_is_on_disk_before_its_commit() {
        let mut r = rig();
        let h = r.content.put(small(1)).unwrap();
        assert!(r.backend.disk.borrow().entities.is_empty());
        assert!(r.content.has(&h), "memory answers at once");
        r.settle();
        assert!(!r.backend.disk.borrow().entities.is_empty());
    }

    #[test]
    fn an_aborted_commit_fails_its_checkpoint_keeps_the_writes_and_retries() {
        let mut r = rig();
        r.backend
            .batch_faults
            .borrow_mut()
            .push_back(Some(Fault::Abort("QuotaExceededError: full".into())));
        let h = r.content.put(small(1)).unwrap();
        let err = r.checkpoint().unwrap_err();
        assert!(err.to_string().contains("QuotaExceededError"));
        let health = r.flusher.health();
        assert!(health.quota_exceeded);
        assert_eq!(health.consecutive_failures, 1);
        // The retry runs (backed off), and lands.
        r.settle();
        assert!(r
            .backend
            .disk
            .borrow()
            .entities
            .contains_key(h.to_bytes().as_slice()));
        assert_eq!(r.flusher.health().consecutive_failures, 0);
        assert!(r
            .exec
            .sleeps
            .borrow()
            .contains(&crate::flush_policy::retry_delay_ms(1)));
    }

    #[test]
    fn a_batch_that_throws_while_issuing_applies_nothing() {
        let mut r = rig();
        r.backend
            .batch_faults
            .borrow_mut()
            .push_back(Some(Fault::Issue("InvalidStateError: x".into())));
        let a = r.content.put(small(1)).unwrap();
        r.locations.set("/p/a", a);
        assert!(r.checkpoint().is_err());
        assert_eq!(
            *r.backend.disk.borrow(),
            Default::default(),
            "all or nothing"
        );
        r.settle();
        assert!(r.backend.disk.borrow().locations.contains_key("/p/a"));
    }

    /// ⛔ Step 5 (e), §2 *short of memory*: **no size line**. A body of any
    /// size is in memory only while it is queued (the only copy); once on disk
    /// a 0-byte cache keeps none of it, and a `load` reads it back from the
    /// medium with exactly the answer it gave from memory. An 8-byte body
    /// stayed resident for good under the 64 KiB line, whatever the bound.
    #[test]
    fn a_body_of_any_size_leaves_memory_once_on_disk_and_is_read_back_the_same() {
        for (e, size) in [(small(7), 8), (big(7), 4096)] {
            let backend = Rc::new(FakeBackend::default());
            let mut r = Rig::open(backend, 0);
            let h = r.content.put(e.clone()).unwrap();
            assert_eq!(
                r.flusher.health().resident_bytes,
                size,
                "queued: the only copy"
            );
            let warm = r.pool.run_until(r.content.load(&h)).unwrap();
            assert_eq!(r.backend.reads.get(), 0, "queued: answered from memory");
            r.checkpoint().unwrap();
            assert_eq!(
                r.flusher.health().resident_bytes,
                0,
                "a {size}-byte body stayed in memory on disk, past a 0-byte cache"
            );
            let cold = r.pool.run_until(r.content.load(&h)).unwrap();
            assert_eq!(r.backend.reads.get(), 1, "read back from the medium");
            assert_eq!(cold, warm, "a cold read answers what a warm one did");
            assert_eq!(cold, Some(e));
        }
    }

    /// §2, *short of memory*: the cache is the one bound on bodies once they
    /// are on disk, for bodies of every size. One it evicts is read again with
    /// the same answer, and the bound holds throughout.
    #[test]
    fn an_evicted_body_of_any_size_is_reloaded_with_the_same_answer() {
        let backend = Rc::new(FakeBackend::default());
        let mut r = Rig::open(backend, 20);
        let all: Vec<Entity> = (0..4).map(small).collect();
        for e in &all {
            r.content.put(e.clone()).unwrap();
        }
        r.checkpoint().unwrap();
        for round in 0..3 {
            for e in &all {
                let got = r.pool.run_until(r.content.load(&e.content_hash)).unwrap();
                assert_eq!(got.as_ref(), Some(e), "round {round}");
                let h = r.flusher.health();
                assert!(h.cache_bytes <= 20, "over the bound: {h:?}");
            }
        }
        let h = r.flusher.health();
        assert!(h.cache_evictions > 0, "two 8-byte bodies fit: {h:?}");
        assert_eq!(h.disk_reads, r.backend.reads.get() as u64);
        assert!(h.disk_reads > 4, "evicted bodies were read again: {h:?}");
    }

    /// ⛔ K-66: **`load_now` answers what memory holds and starts no read.** A
    /// cached body answers; a body only the medium holds is `None` with no
    /// disk read issued, so a read-ahead pass that cannot wait for it does not
    /// read it twice. The awaited `load` then reads it once.
    #[test]
    fn load_now_answers_from_memory_and_never_starts_a_read() {
        let backend = Rc::new(FakeBackend::default());
        let mut r = Rig::open(backend, 0);
        let e = small(7);
        let h = r.content.put(e.clone()).unwrap();
        assert_eq!(
            r.content.load_now(&h).unwrap().unwrap(),
            Some(e.clone()),
            "queued"
        );
        r.checkpoint().unwrap();
        assert!(
            r.content.load_now(&h).is_none(),
            "a cold body answered at once"
        );
        assert_eq!(r.backend.reads.get(), 0, "load_now started a read");
        assert_eq!(r.flusher.health().disk_reads, 0);
        let absent = small(8).content_hash;
        assert_eq!(
            r.content.load_now(&absent).unwrap().unwrap(),
            None,
            "not held"
        );
        let got = r.pool.run_until(r.content.load(&h)).unwrap();
        assert_eq!(got, Some(e));
        assert_eq!(r.backend.reads.get(), 1, "the awaited load read it once");
    }

    /// ⛔ K-69: **a body read through `load_uncached` leaves memory as it
    /// found it.** The boot's query rebuild reads every body once; through
    /// `load`, each entered the cache (`read_cold`), and a reload left a
    /// ~3.5 MB file resident (browser-rust `a_large_file_comes_back_from_disk_
    /// after_a_reload`). Under the default 32 MiB bound, as a browser peer
    /// runs. The control is the same store's `load`, which does keep it: what
    /// separates the two is the cache, nothing else.
    ///
    /// Mutation: `Retain::Nothing` → `Retain::Cache` in `load_uncached` — red
    /// at "the read kept the body".
    #[test]
    fn a_body_read_without_caching_leaves_memory_as_it_found_it() {
        let mut r = Rig::open(Rc::new(FakeBackend::default()), DEFAULT_CACHE_BYTES);
        let e = Entity::new("test/large", vec![9u8; 1 << 20]).unwrap();
        let h = r.content.put(e.clone()).unwrap();
        r.locations.set("/p/file", h);
        r.checkpoint().unwrap();
        let mut r = r.reopen();
        assert_eq!(r.flusher.health().resident_bytes, 0, "a boot reads no body");

        let got = r.pool.run_until(r.content.load_uncached(&h)).unwrap();
        assert_eq!(got, Some(e.clone()), "the same answer as `load`");
        assert_eq!(r.backend.reads.get(), 1, "read from the medium");
        assert_eq!(
            r.flusher.health().resident_bytes,
            0,
            "the read kept the body: {:?}",
            r.flusher.health()
        );
        let again = r.pool.run_until(r.content.load_uncached(&h)).unwrap();
        assert_eq!(again, Some(e.clone()));
        assert_eq!(r.backend.reads.get(), 2, "nothing was kept to answer from");

        // The control: `load` keeps it, and then `load_uncached` answers from
        // memory without a read — it changes nothing already resident.
        r.pool.run_until(r.content.load(&h)).unwrap();
        assert_eq!(r.flusher.health().resident_bytes, 1 << 20, "control");
        let warm = r.pool.run_until(r.content.load_uncached(&h)).unwrap();
        assert_eq!(warm, Some(e));
        assert_eq!(r.backend.reads.get(), 3, "answered from the cache");
        assert_eq!(r.flusher.health().resident_bytes, 1 << 20);
    }

    /// K-69: the read that keeps nothing judges what it reads as `load` does —
    /// bytes that do not re-hash are quarantined and answered `Err`, never
    /// `None`; a rebuild over it fails the boot rather than indexing less.
    #[test]
    fn a_read_without_caching_quarantines_bytes_that_do_not_rehash() {
        let mut r = Rig::open(Rc::new(FakeBackend::default()), DEFAULT_CACHE_BYTES);
        let (a, b) = (big(1), big(2));
        let h = r.content.put(a).unwrap();
        r.checkpoint().unwrap();
        let mut r = r.reopen();
        {
            let mut disk = r.backend.disk.borrow_mut();
            let key = h.to_bytes();
            let other = encode_entity_value(&b);
            disk.entities.insert(key.to_vec(), other);
        }
        let got = r.pool.run_until(r.content.load_uncached(&h));
        assert!(got.is_err(), "not a body, and not absence: {got:?}");
        assert!(!r.content.has(&h), "quarantined");
        assert_eq!(r.flusher.health().disk_read_errors, 1);
    }

    #[test]
    fn a_reopen_finds_what_was_committed_and_not_what_was_queued() {
        let mut r = rig();
        let a = r.content.put(small(1)).unwrap();
        r.locations.set("/p/a", a);
        r.checkpoint().unwrap();
        let b = r.content.put(small(2)).unwrap();
        r.locations.set("/p/b", b);
        // No drain runs: the page died with `b` queued.
        let r = r.reopen();
        assert_eq!(r.locations.get("/p/a"), Some(a));
        assert_eq!(r.locations.get("/p/b"), None);
        assert!(!r.content.has(&b));
    }

    /// `DESIGN-2026-11-16-b` §2: a header is on disk iff its entity is. They
    /// used to commit in two transactions on two databases, so a crash between
    /// them left one without the other (the whole H4 class).
    #[test]
    fn a_header_and_its_entity_commit_together_or_not_at_all() {
        let mut r = rig();
        r.backend
            .batch_faults
            .borrow_mut()
            .push_back(abort("UnknownError: x"));
        let h = r.content.put(big(3)).unwrap();
        assert!(r.checkpoint().is_err());
        assert_eq!(*r.backend.disk.borrow(), Default::default(), "neither");
        r.settle();
        let d = r.backend.disk.borrow();
        assert!(d.entities.contains_key(h.to_bytes().as_slice()));
        assert!(d.headers.contains_key(h.to_bytes().as_slice()), "both");
        assert_eq!(r.backend.batches_committed.get(), 1, "in one commit");
        drop(d);
        assert!(r.content.remove(&h));
        r.checkpoint().unwrap();
        let d = r.backend.disk.borrow();
        assert!(
            d.entities.is_empty() && d.headers.is_empty(),
            "a remove takes both"
        );
    }

    /// `DESIGN-2026-11-16-b` §11 R1: a write that changed nothing moves `seq`
    /// while anything is pending, so "did this dispatch write?" is a sound
    /// question — and moves nothing once everything is on disk.
    #[test]
    fn r1_a_put_of_a_queued_hash_moves_seq_only_while_something_is_pending() {
        let mut r = rig();
        let e = small(1);
        r.content.put(e.clone()).unwrap();
        let before = r.flusher.seq();
        r.content.put(e.clone()).unwrap();
        assert!(
            r.flusher.seq() > before,
            "pending: the second writer has a seq to wait on"
        );
        let h = e.content_hash;
        r.locations.set("/p/a", h);
        let before = r.flusher.seq();
        r.locations.set("/p/a", h);
        assert!(r.flusher.seq() > before, "a same-hash set too");
        r.checkpoint().unwrap();
        let settled = r.flusher.seq();
        r.content.put(e).unwrap();
        r.locations.set("/p/a", h);
        assert_eq!(r.flusher.seq(), settled, "all on disk: nothing to wait for");
        assert!(r.durable(settled).is_ok());
    }

    fn abort(why: &str) -> Option<Fault> {
        Some(Fault::Abort(why.into()))
    }

    #[test]
    fn durable_through_resolves_only_once_the_commit_holding_it_completed() {
        let mut r = rig();
        let h = r.content.put(small(1)).unwrap();
        let n = r.flusher.seq();
        assert_eq!(n, 1);
        let flusher = r.flusher.clone();
        let mut wait = Box::pin(async move { flusher.durable_through(n).await });
        let waker = futures::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(
            wait.as_mut().poll(&mut cx).is_pending(),
            "queued is not saved"
        );
        assert!(r.backend.disk.borrow().entities.is_empty());
        r.pool.run_until_stalled();
        assert!(wait.as_mut().poll(&mut cx).is_ready());
        assert!(r
            .backend
            .disk
            .borrow()
            .entities
            .contains_key(h.to_bytes().as_slice()));
    }

    /// §11 R1 at the store's surface: the second writer of a queued hash waits
    /// on the first writer's commit, and hears its failure.
    #[test]
    fn r1_a_dedup_write_is_not_saved_until_the_commit_that_holds_it() {
        let mut r = rig();
        r.backend
            .batch_faults
            .borrow_mut()
            .push_back(abort("UnknownError: x"));
        let e = small(1);
        r.content.put(e.clone()).unwrap();
        // A second caller writes the same bytes: nothing is queued for it.
        r.content.put(e).unwrap();
        let n = r.flusher.seq();
        assert!(r.durable(n).is_err(), "never Ok before a commit holds it");
    }

    /// ⛔ W-B2, re-taken for K-49: a SCOPED put through the peer's wrapper of a
    /// body the unscoped queue holds unflushed writes nothing (the wrapper sees
    /// it held), so the commit relies on that body and is not kept until it
    /// is. **The scope makes no write of its own**: such a scope committed
    /// nothing and was answered kept at once, the body not on disk. (The row
    /// this replaces gave the scope a write so it had a commit to make, and
    /// could not see that.) A scope that relies on nothing is not held by the
    /// queue at all: `scope_tests::a_scope_commits_while_the_queues_retry_is_backed_off`.
    #[test]
    fn a_scoped_dedup_of_an_unflushed_body_is_not_kept_until_that_body_is() {
        let mut r = rig();
        r.backend
            .batch_faults
            .borrow_mut()
            .push_back(abort("UnknownError: x"));
        let store = std::sync::Arc::new(crate::NotifyingContentStore::new(
            r.content.clone(),
            std::sync::Arc::new(|_| {}),
        ));
        let e = small(1);
        store.put(e.clone()).unwrap(); // unscoped: queued, its first batch fails
        r.pool.run_until_stalled();
        let res = r.pool.run_until(scope::run(async {
            store.put(e.clone()).unwrap();
        }));
        assert!(
            res.1.is_err(),
            "the scope relied on a body not yet on disk and was answered as kept"
        );
        // Once the body is on disk, the same dedup is kept.
        r.settle();
        let res = r.pool.run_until(scope::run(async {
            store.put(e).unwrap();
        }));
        assert!(res.1.is_ok(), "{:?}", res.1);
    }

    /// W-B2's location half: a compare-and-swap to the hash already bound changes
    /// nothing, and the binding may not be on disk yet.
    #[test]
    fn a_no_op_compare_and_swap_waits_for_the_commit_that_holds_the_binding() {
        let mut r = rig();
        r.backend
            .batch_faults
            .borrow_mut()
            .push_back(abort("UnknownError: x"));
        let h = r.content.put(small(1)).unwrap();
        r.locations.set("/p/a", h);
        let from = r.flusher.seq();
        r.locations.compare_and_swap("/p/a", h, h).unwrap();
        let to = r.flusher.seq();
        assert!(
            to > from,
            "a no-op CAS did not move seq: the barrier would say saved"
        );
        assert!(r.durable(to).is_err());
    }

    /// W-B10: a drain that starts while a retry is backed off — a kick spawned
    /// before the batch failed, polled after — does not begin a batch.
    #[test]
    fn a_stale_kick_does_not_cut_a_backed_off_retry_short() {
        let mut r = rig();
        r.backend
            .batch_faults
            .borrow_mut()
            .push_back(abort("UnknownError: x"));
        r.content.put(small(1)).unwrap();
        r.pool.run_until_stalled();
        assert!(
            r.flusher.0.borrow().retry_pending,
            "the batch failed and backed off"
        );
        let begun = r.backend.batches_begun.get();
        let stale = r.flusher.clone();
        futures::task::LocalSpawnExt::spawn_local(&r.pool.spawner(), async move {
            stale.drain_pump().await
        })
        .unwrap();
        r.pool.run_until_stalled();
        assert_eq!(
            r.backend.batches_begun.get(),
            begun,
            "a stale kick cut the back-off short"
        );
        r.fire_timers();
        assert_eq!(
            r.backend.batches_begun.get(),
            begun + 1,
            "the retry still runs"
        );
    }

    #[test]
    fn a_backed_off_retry_is_not_cut_short_by_writes_or_waiters() {
        let mut r = rig();
        r.backend
            .batch_faults
            .borrow_mut()
            .push_back(abort("QuotaExceededError: full"));
        r.content.put(small(1)).unwrap();
        assert!(r.checkpoint().is_err());
        let begun = r.backend.batches_begun.get();
        for n in 2..12 {
            r.content.put(small(n)).unwrap();
            r.pool.run_until_stalled(); // let any drain the write kicked run
            let s = r.flusher.seq();
            let err = r.durable(s).unwrap_err();
            assert!(err.to_string().contains("QuotaExceededError"), "{err}");
        }
        assert_eq!(
            r.backend.batches_begun.get(),
            begun,
            "a full disk is not hit per write"
        );
        r.fire_timers();
        assert_eq!(
            r.backend.batches_begun.get(),
            begun + 1,
            "the retry takes everything"
        );
        assert_eq!(r.backend.disk.borrow().entities.len(), 11);
    }

    /// §11 R3: what a surface that said *not saved yet* awaits to say *saved*.
    #[test]
    fn r3_eventually_durable_resolves_when_the_retry_lands() {
        let mut r = rig();
        r.backend
            .batch_faults
            .borrow_mut()
            .push_back(abort("UnknownError: x"));
        r.backend
            .batch_faults
            .borrow_mut()
            .push_back(abort("UnknownError: x"));
        r.content.put(small(1)).unwrap();
        let n = r.flusher.seq();
        assert!(r.durable(n).is_err());
        let flusher = r.flusher.clone();
        let mut f = Box::pin(async move { flusher.eventually_durable_through(n).await });
        let waker = futures::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(f.as_mut().poll(&mut cx).is_pending());
        r.fire_timers(); // the second attempt fails too: still not an Err
        assert!(f.as_mut().poll(&mut cx).is_pending());
        r.fire_timers(); // the third lands
        assert!(matches!(
            f.as_mut().poll(&mut cx),
            std::task::Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn a_waiter_past_everything_queued_is_not_left_hanging() {
        let mut r = rig();
        r.content.put(small(1)).unwrap();
        assert!(r.durable(u64::MAX).is_ok());
    }

    /// Gate 4 (`DESIGN-2026-11-16-b` §1, §7): a large body whose bytes on disk
    /// do not re-hash is QUARANTINED — `load` is `Err`, not absence; the bytes
    /// stay; `has` stops claiming it, so a fetch's `put` writes the true bytes
    /// over them. It used to be forgotten and DELETED, which loses a body only
    /// we hold (D24(a)).
    #[test]
    fn gate4_a_large_body_that_does_not_rehash_is_quarantined_not_deleted() {
        let backend = Rc::new(FakeBackend::default());
        let mut r = Rig::open(backend.clone(), 0);
        let e = big(9);
        let h = r.content.put(e.clone()).unwrap();
        r.checkpoint().unwrap();
        let key = h.to_bytes().to_vec();
        if let Some(b) = backend
            .disk
            .borrow_mut()
            .entities
            .get_mut(&key)
            .and_then(|v| v.last_mut())
        {
            *b ^= 1;
        }
        let bad = backend.disk.borrow().entities.get(&key).cloned();

        let err = r.pool.run_until(r.content.load(&h)).unwrap_err();
        assert!(err.to_string().contains("storage_error"), "{err}");
        let health = r.flusher.health();
        assert_eq!((health.quarantined, health.disk_read_errors), (1, 1));
        assert!(
            !r.content.has(&h),
            "not claimed, so a fetch is not deduplicated away"
        );
        assert!(r.content.header(&h).is_none());
        assert!(
            r.pool.run_until(r.content.load(&h)).is_err(),
            "still not served"
        );
        r.settle();
        assert_eq!(
            backend.disk.borrow().entities.get(&key).cloned(),
            bad,
            "kept: nothing deleted the bytes"
        );

        r.content.put(e.clone()).unwrap();
        r.checkpoint().unwrap();
        assert_eq!(r.flusher.health().quarantined, 0);
        let got = r.pool.run_until(r.content.load(&h)).unwrap().unwrap();
        assert_eq!(got.data, e.data, "the true bytes replaced them");
    }

    /// A header whose body is not on disk at all is forgotten (no bytes to
    /// keep) and answered `Ok(None)`: absent is absent.
    #[test]
    fn a_large_header_with_no_body_on_disk_is_absent_not_an_error() {
        let backend = Rc::new(FakeBackend::default());
        let mut r = Rig::open(backend.clone(), 0);
        let h = r.content.put(big(4)).unwrap();
        r.checkpoint().unwrap();
        backend
            .disk
            .borrow_mut()
            .entities
            .remove(h.to_bytes().as_slice());
        assert!(r.pool.run_until(r.content.load(&h)).unwrap().is_none());
        assert_eq!(r.flusher.health().quarantined, 0);
        assert!(!r.content.has(&h));
    }

    /// Every location on `disk` names an entity on `disk`, every entity
    /// re-hashes to its key, and the headers are exactly the entities' keys.
    fn assert_integrity(disk: &fake::Disk) {
        assert!(
            disk.headers.keys().eq(disk.entities.keys()),
            "a header without its entity, or an entity without its header"
        );
        for (path, h) in &disk.locations {
            assert!(
                disk.entities.contains_key(h),
                "{path} names a missing entity"
            );
        }
        for (k, v) in &disk.entities {
            let e = decode_entity(k, v).unwrap();
            let again = Entity::new(&e.entity_type, e.data.clone()).unwrap();
            assert_eq!(
                again.content_hash, e.content_hash,
                "a body that does not re-hash"
            );
        }
    }

    /// Gate 1 (`DESIGN-2026-11-16-b` §7), first cut: a workload of small and
    /// large puts with their locations, each awaited as a save is; a fault —
    /// a throw while issuing, or an abort — at batch N for every N; then the
    /// page dies (no drain) and the store reopens. Every write that was
    /// acknowledged is there, and the disk is whole.
    #[test]
    fn gate1_a_fault_at_any_batch_loses_nothing_that_was_acknowledged() {
        const OPS: u8 = 8;
        for fault_at in 1..=(OPS as usize + 2) {
            for issue in [true, false] {
                let backend = Rc::new(FakeBackend::default());
                {
                    let mut plan = backend.batch_faults.borrow_mut();
                    for _ in 1..fault_at {
                        plan.push_back(None);
                    }
                    plan.push_back(Some(if issue {
                        Fault::Issue("InvalidStateError: x".into())
                    } else {
                        Fault::Abort("UnknownError: x".into())
                    }));
                }
                let mut r = Rig::open(backend, 0);
                let mut acked = Vec::new();
                for i in 0..OPS {
                    let e = if i % 3 == 2 { big(i) } else { small(i) };
                    let h = r.content.put(e).unwrap();
                    let path = format!("/p/{i}");
                    r.locations.set(&path, h);
                    let n = r.flusher.seq();
                    if r.durable(n).is_ok() {
                        acked.push((path, h));
                    }
                    if i == OPS / 2 {
                        r.fire_timers(); // a retry may land mid-workload
                    }
                }
                if fault_at <= OPS as usize {
                    assert!(acked.len() < OPS as usize, "fault {fault_at} never bit");
                }
                let r = r.reopen();
                let disk = r.backend.disk.borrow().clone();
                assert_integrity(&disk);
                for (path, h) in &acked {
                    assert_eq!(
                        r.locations.get(path),
                        Some(*h),
                        "fault {fault_at}: lost {path}"
                    );
                    assert!(r.content.has(h));
                }
            }
        }
    }
}

/// Gate 5 — back-pressure (`DESIGN-2026-11-16-b` §7): with a bound, memory
/// waiting for the disk stays under it while the disk refuses, a write past it
/// is refused or waits, and none is dropped. Without one, nothing changes.
#[cfg(test)]
mod unsaved_bound_tests {
    // Rows build fixtures with the synchronous writes until step 5 deletes them
    #![allow(clippy::disallowed_methods)]
    use std::cell::RefCell;
    use std::rc::Rc;

    use futures::task::LocalSpawnExt;

    use super::fake::{FakeBackend, Fault, Rig};
    use super::*;

    /// 4 KiB of `data`: large at the rig's 1 KiB line.
    fn big(n: u8) -> Entity {
        Entity::new("test/large", vec![n; 4096]).unwrap()
    }

    fn refusing_disk(batches: usize) -> Rc<FakeBackend> {
        let backend = Rc::new(FakeBackend::default());
        for _ in 0..batches {
            backend
                .batch_faults
                .borrow_mut()
                .push_back(Some(Fault::Abort("QuotaExceededError: full".into())));
        }
        backend
    }

    /// `room()` run on the rig's pool, its answer kept — so a waiter that is
    /// never answered shows as `None` instead of hanging the test.
    fn spawn_room(r: &Rig) -> Rc<RefCell<Option<Result<(), IdbError>>>> {
        let out = Rc::new(RefCell::new(None));
        let (flusher, slot) = (r.flusher.clone(), out.clone());
        r.pool
            .spawner()
            .spawn_local(async move {
                *slot.borrow_mut() = Some(flusher.room().await);
            })
            .unwrap();
        out
    }

    const LIMIT: u64 = 16 * 1024;

    #[test]
    fn with_no_bound_a_refusing_disk_holds_every_write_in_memory() {
        let mut r = Rig::open(refusing_disk(100), 0);
        for n in 0..20 {
            r.content.put(big(n)).expect("no bound: nothing is refused");
            r.pool.run_until_stalled();
        }
        let health = r.flusher.health();
        assert!(health.unsaved_bytes > 20 * 4096, "{}", health.unsaved_bytes);
        assert_eq!(health.unsaved_limit_bytes, None);
        assert_eq!(health.unsaved_refused, 0);
    }

    #[test]
    fn a_refusing_disk_holds_memory_under_the_bound_and_refuses_the_rest() {
        let mut r = Rig::open(refusing_disk(100), 0);
        r.flusher.set_unsaved_limit(Some(LIMIT));
        let (mut admitted, mut refused) = (Vec::new(), Vec::new());
        for n in 0..20 {
            match r.content.put(big(n)) {
                Ok(h) => admitted.push(h),
                Err(StoreError::Full(why)) => {
                    assert!(why.starts_with("storage_full"), "{why}");
                    refused.push(big(n).content_hash);
                }
                Err(e) => panic!("{e}"),
            }
            // The drain runs between writes, and fails: a disk that refuses.
            r.pool.run_until_stalled();
            assert!(
                r.flusher.health().unsaved_bytes <= LIMIT,
                "over the bound at put {n}: {}",
                r.flusher.health().unsaved_bytes
            );
        }
        assert!(!admitted.is_empty() && !refused.is_empty());
        assert_eq!(r.flusher.health().unsaved_refused, refused.len() as u64);
        // Refused is not held: nothing claims it, so a writer that retries writes it.
        for h in &refused {
            assert!(!r.content.has(h));
        }
        // The disk takes it again: everything admitted lands, and none was dropped.
        r.backend.batch_faults.borrow_mut().clear();
        r.settle();
        for h in &admitted {
            assert!(r
                .backend
                .disk
                .borrow()
                .entities
                .contains_key(h.to_bytes().as_slice()));
        }
        assert_eq!(r.flusher.health().unsaved_bytes, 0);
        r.content.put(big(200)).expect("room again");
    }

    #[test]
    fn a_body_bigger_than_the_bound_is_written_when_nothing_else_waits() {
        let mut r = Rig::open(Rc::new(FakeBackend::default()), 0);
        r.flusher.set_unsaved_limit(Some(1024));
        let h = r
            .content
            .put(big(1))
            .expect("nothing unsaved: admitted whatever its size");
        assert!(matches!(r.content.put(big(2)), Err(StoreError::Full(_))));
        r.checkpoint().unwrap();
        assert!(r
            .backend
            .disk
            .borrow()
            .entities
            .contains_key(h.to_bytes().as_slice()));
        r.content.put(big(2)).expect("on disk: room again");
    }

    #[test]
    fn an_async_writer_waits_for_room_and_goes_once_the_disk_takes_it() {
        let mut r = Rig::open(Rc::new(FakeBackend::default()), 0);
        r.flusher.set_unsaved_limit(Some(LIMIT));
        let (release, stall) = oneshot::channel();
        *r.backend.stall.borrow_mut() = Some(stall);
        for n in 0..3 {
            r.content.put(big(n)).unwrap();
        }
        assert!(r.flusher.health().unsaved_bytes > LIMIT / 2);
        let answer = spawn_room(&r);
        r.pool.run_until_stalled();
        assert!(
            answer.borrow().is_none(),
            "over half the bound, commit open: it waits"
        );
        release.send(()).unwrap();
        r.pool.run_until_stalled();
        assert!(matches!(*answer.borrow(), Some(Ok(()))));
        assert!(
            r.backend.batches_committed.get() >= 1,
            "answered by a commit"
        );
        assert!(r.flusher.health().unsaved_bytes <= LIMIT / 2);
    }

    #[test]
    fn an_async_writer_is_refused_not_hung_while_the_disk_refuses() {
        let mut r = Rig::open(refusing_disk(100), 0);
        r.flusher.set_unsaved_limit(Some(LIMIT));
        let (release, stall) = oneshot::channel();
        *r.backend.stall.borrow_mut() = Some(stall);
        for n in 0..3 {
            r.content.put(big(n)).unwrap();
        }
        // Waiting when the batch fails: answered with the failure.
        let waiting = spawn_room(&r);
        r.pool.run_until_stalled();
        assert!(waiting.borrow().is_none(), "the commit is open: it waits");
        release.send(()).unwrap();
        r.pool.run_until_stalled();
        match &*waiting.borrow() {
            Some(Err(e)) => assert!(e.to_string().contains("storage_full"), "{e}"),
            other => panic!("a waiter is answered when the disk refuses: {other:?}"),
        }
        // Arriving while the retry is backed off: answered at once.
        let late = spawn_room(&r);
        r.pool.run_until_stalled();
        assert!(matches!(*late.borrow(), Some(Err(_))));
    }

    #[test]
    fn the_batch_in_flight_counts_until_it_commits() {
        let mut r = Rig::open(Rc::new(FakeBackend::default()), 0);
        r.flusher.set_unsaved_limit(Some(LIMIT));
        let (release, stall) = oneshot::channel();
        *r.backend.stall.borrow_mut() = Some(stall);
        let small = Entity::new("test/small", vec![9; 512]).unwrap();
        r.content.put(small).unwrap();
        let queued = r.flusher.health().unsaved_bytes;
        // The drain takes the batch out of the queue; its commit is held open.
        r.pool.run_until_stalled();
        assert_eq!(r.flusher.health().pending_bytes, 0, "out of the queue");
        assert_eq!(r.flusher.health().unsaved_bytes, queued, "still in memory");
        release.send(()).unwrap();
        r.pool.run_until_stalled();
        assert_eq!(r.flusher.health().unsaved_bytes, 0);
    }
}

/// ⛔ **The write scope on the IndexedDB store** (`PLAN-2026-11-17-b` §1): a
/// scope's writes are seen by it alone until the batch holding them commits,
/// and a failed batch lands none of them.
#[cfg(test)]
mod scope_tests {
    // The rows drive the index's synchronous storage primitives (`set`, `get`,
    // `list`, …), which step 5 keeps.
    #![allow(clippy::disallowed_methods)]
    use std::cell::RefCell;
    use std::rc::Rc;

    use futures::task::LocalSpawnExt;

    use super::fake::{FakeBackend, Fault, Rig};
    use super::*;

    fn small(n: u8) -> Entity {
        Entity::new("test/small", vec![n; 8]).unwrap()
    }

    fn big(n: u8) -> Entity {
        Entity::new("test/large", vec![n; 4096]).unwrap()
    }

    fn rig() -> Rig {
        Rig::open(Rc::new(FakeBackend::default()), 1 << 20)
    }

    type Slot = Rc<RefCell<Option<Result<(), StoreError>>>>;

    /// Spawn a scope that puts `e`, and record its commit's answer.
    fn spawn_put(r: &Rig, e: Entity) -> Slot {
        let slot: Slot = Rc::default();
        let (c, out) = (r.content.clone(), slot.clone());
        r.pool
            .spawner()
            .spawn_local(async move {
                let (_, res) = scope::run(async {
                    c.put(e).unwrap();
                })
                .await;
                *out.borrow_mut() = Some(res);
            })
            .unwrap();
        slot
    }

    #[test]
    fn a_scoped_write_is_seen_by_nobody_else_until_its_commit_lands() {
        let mut r = rig();
        let (release, stall) = futures_channel::oneshot::channel();
        *r.backend.stall.borrow_mut() = Some(stall);
        let e = small(1);
        let h = e.content_hash;
        let slot = spawn_put(&r, e);
        r.pool.run_until_stalled();
        assert!(slot.borrow().is_none(), "the commit is in flight");
        assert!(
            !r.content.has(&h),
            "outside the scope, nothing before the commit"
        );
        assert!(r.backend.disk.borrow().entities.is_empty());
        release.send(()).unwrap();
        r.pool.run_until_stalled();
        assert!(matches!(*slot.borrow(), Some(Ok(()))));
        assert!(r.content.has(&h), "visible once kept");
        assert!(r
            .backend
            .disk
            .borrow()
            .entities
            .contains_key(h.to_bytes().as_slice()));
        assert_eq!(scope::current(), None);
    }

    #[test]
    fn a_scope_reads_its_own_writes_through_every_read() {
        let mut r = rig();
        let e = small(2);
        let h = e.content_hash;
        let content = r.content.clone();
        let locations = &r.locations;
        let (seen, res) = r.pool.run_until(scope::run(async {
            content.put(e).unwrap();
            locations.set("/p/a", h);
            locations.set("/p/b", h);
            locations.remove("/p/b");
            (
                content.load(&h).await.unwrap().is_some(),
                content.header(&h).is_some(),
                locations.get("/p/a"),
                locations.list("/p/").len(),
                locations.len_prefix("/p/"),
            )
        }));
        assert!(res.is_ok());
        assert_eq!(seen, (true, true, Some(h), 1, 1));
        assert_eq!(r.locations.get("/p/a"), Some(h), "and it is committed");
        assert_eq!(r.locations.get("/p/b"), None);
    }

    #[test]
    fn a_failed_commit_lands_nothing_and_is_not_retried() {
        let mut r = rig();
        r.backend
            .batch_faults
            .borrow_mut()
            .push_back(Some(Fault::Abort("disk said no".into())));
        let e = small(3);
        let h = e.content_hash;
        let slot = spawn_put(&r, e);
        r.settle();
        assert!(
            matches!(*slot.borrow(), Some(Err(StoreError::Internal(_)))),
            "a refused commit is the scope's answer"
        );
        assert!(!r.content.has(&h), "nothing it wrote is visible");
        assert!(r.backend.disk.borrow().entities.is_empty());
        assert_eq!(
            r.backend.batches_begun.get(),
            1,
            "and nothing retries it behind its back"
        );
    }

    #[test]
    fn a_quota_refusal_is_full() {
        let mut r = rig();
        r.backend
            .batch_faults
            .borrow_mut()
            .push_back(Some(Fault::Abort("QuotaExceededError".into())));
        let slot = spawn_put(&r, small(4));
        r.settle();
        assert!(
            matches!(*slot.borrow(), Some(Err(StoreError::Full(_)))),
            "507, not 500"
        );
    }

    #[test]
    fn scopes_that_commit_together_share_one_batch() {
        let mut r = rig();
        let a = spawn_put(&r, small(5));
        let b = spawn_put(&r, small(6));
        r.settle();
        assert!(matches!(*a.borrow(), Some(Ok(()))));
        assert!(matches!(*b.borrow(), Some(Ok(()))));
        assert_eq!(r.backend.batches_committed.get(), 1, "group commit");
    }

    #[test]
    fn a_cas_on_another_scopes_pending_path_answers_as_if_it_had_committed() {
        let mut r = rig();
        let old = Hash::compute("t", b"old");
        let theirs = Hash::compute("t", b"theirs");
        r.locations.set("/p/x", old);
        r.settle();
        // Another scope's write to /p/x, its batch held in flight.
        let (release, stall) = futures_channel::oneshot::channel();
        *r.backend.stall.borrow_mut() = Some(stall);
        let flusher = r.flusher.clone();
        let deferred = r.locations.deferred.clone();
        r.pool
            .spawner()
            .spawn_local(async move {
                let _ = scope::run(async {
                    flusher.with_scope(&deferred, |p| {
                        p.locations.insert("/p/x".into(), Some(theirs));
                    });
                })
                .await;
            })
            .unwrap();
        r.pool.run_until_stalled();
        assert_eq!(
            r.locations.get("/p/x"),
            Some(old),
            "theirs is not visible yet"
        );
        let locations = &r.locations;
        let (cas, res) = r.pool.run_until(scope::run(async {
            locations.compare_and_swap("/p/x", old, Hash::compute("t", b"mine"))
        }));
        assert_eq!(
            cas,
            Err(CasError::Mismatch(theirs)),
            "a CAS racing a write in flight answers as if it had landed, never a double write"
        );
        assert!(res.is_ok());
        release.send(()).unwrap();
        r.settle();
        assert_eq!(r.locations.get("/p/x"), Some(theirs));
    }

    #[test]
    fn a_large_body_committed_by_a_scope_is_held_on_disk_and_leaves_memory() {
        let mut r = rig();
        let e = big(7);
        let h = e.content_hash;
        let slot = spawn_put(&r, e);
        r.settle();
        assert!(matches!(*slot.borrow(), Some(Ok(()))));
        assert!(r.content.has(&h));
        assert_eq!(r.content.header(&h).map(|x| x.size), Some(4096));
        assert!(r
            .backend
            .disk
            .borrow()
            .entities
            .contains_key(h.to_bytes().as_slice()));
        assert_eq!(
            r.flusher.0.borrow().bodies.queued_bytes,
            0,
            "not held in the queue once on disk"
        );
    }

    #[test]
    fn an_unscoped_write_is_counted() {
        let r = rig();
        let before = scope::unscoped_writes_on_this_thread();
        r.content.put(small(8)).unwrap();
        assert_eq!(scope::unscoped_writes_on_this_thread(), before + 1);
    }

    /// K-50 (a): a remove is a write. Uncounted, a zero gate on the counter
    /// passes over every unscoped delete. (Counted on this thread: the global
    /// counter moves under every test running beside this one.)
    #[test]
    fn an_unscoped_remove_is_counted_on_both_stores() {
        let r = rig();
        let h = r.content.put(small(8)).unwrap();
        r.locations.set("/p/counted", h);
        let before = scope::unscoped_writes_on_this_thread();
        assert!(r.content.remove(&h));
        assert_eq!(
            scope::unscoped_writes_on_this_thread(),
            before + 1,
            "the content store's remove"
        );
        assert!(r.locations.remove("/p/counted").is_some());
        assert_eq!(
            scope::unscoped_writes_on_this_thread(),
            before + 2,
            "the location index's remove"
        );
    }

    /// ⛔ K-50 (c): **later wins.** A scope commits `/p/x -> a` while a batch
    /// is in flight; an unscoped write then sets `/p/x -> b`. The next batch
    /// carries both, and the scope's older value must not land over `b`, on
    /// disk or in memory.
    #[test]
    fn an_unscoped_write_after_a_scopes_commit_is_not_overwritten_by_it() {
        let mut r = rig();
        let (release, stall) = futures_channel::oneshot::channel();
        *r.backend.stall.borrow_mut() = Some(stall);
        r.content.put(small(9)).unwrap();
        r.pool.run_until_stalled(); // a batch in flight, held
        let (a, b) = (small(1).content_hash, small(2).content_hash);
        let slot: Slot = Rc::default();
        let (l, out) = (r.locations.clone(), slot.clone());
        r.pool
            .spawner()
            .spawn_local(async move {
                let (_, res) = scope::run(async { LocationIndex::set(&*l, "/p/x", a) }).await;
                *out.borrow_mut() = Some(res);
            })
            .unwrap();
        r.pool.run_until_stalled();
        assert!(slot.borrow().is_none(), "the scope waits for its batch");
        r.locations.set("/p/x", b);
        release.send(()).unwrap();
        r.settle();
        assert!(matches!(*slot.borrow(), Some(Ok(()))));
        assert_eq!(
            r.backend
                .disk
                .borrow()
                .locations
                .get("/p/x")
                .map(Vec::as_slice),
            Some(b.to_bytes().as_slice()),
            "on disk, the later write"
        );
        assert_eq!(
            r.locations.get("/p/x"),
            Some(b),
            "in memory, the later write"
        );
    }

    fn fail(why: &str) -> Option<Fault> {
        Some(Fault::Abort(why.into()))
    }

    fn on_disk(r: &Rig, path: &str) -> Option<Hash> {
        r.backend
            .disk
            .borrow()
            .locations
            .get(path)
            .map(|v| Hash::from_bytes(v).unwrap())
    }

    /// Spawn a scope that binds `path` to `hash`, and record its commit's answer.
    fn spawn_set(r: &Rig, path: &'static str, hash: Hash) -> Slot {
        let slot: Slot = Rc::default();
        let (l, out) = (r.locations.clone(), slot.clone());
        r.pool
            .spawner()
            .spawn_local(async move {
                let (_, res) = scope::run(async { LocationIndex::set(&*l, path, hash) }).await;
                *out.borrow_mut() = Some(res);
            })
            .unwrap();
        slot
    }

    /// An unscoped write to `path` whose batch the disk refuses: the queue is
    /// left backed off, holding it.
    fn stuck_unscoped_write(r: &mut Rig, path: &str, hash: Hash) {
        r.backend
            .batch_faults
            .borrow_mut()
            .push_back(fail("UnknownError: stuck"));
        r.locations.set(path, hash);
        r.pool.run_until_stalled();
        assert!(
            r.flusher.0.borrow().retry_pending,
            "the queue is backed off"
        );
    }

    /// ⛔ K-49: a stuck unscoped write does not refuse a scope's commit. It was
    /// refused at once for the whole back-off (up to 30 s), so one L0 write on
    /// a full quota made every dispatch `507`.
    #[test]
    fn a_scope_commits_while_the_queues_retry_is_backed_off() {
        let mut r = rig();
        let (stuck, mine) = (small(1).content_hash, small(2).content_hash);
        stuck_unscoped_write(&mut r, "/p/stuck", stuck);
        let slot = spawn_set(&r, "/p/mine", mine);
        r.pool.run_until_stalled();
        assert!(
            matches!(*slot.borrow(), Some(Ok(()))),
            "refused for another writer's record: {:?}",
            slot.borrow()
        );
        assert_eq!(on_disk(&r, "/p/mine"), Some(mine), "and it is on disk");
        assert_eq!(on_disk(&r, "/p/stuck"), None, "the queue's write is not");
        assert!(
            r.flusher.0.borrow().retry_pending,
            "whose retry is untouched"
        );
    }

    /// ⛔ K-49: a batch that carries the queue and a scope, and fails, gives the
    /// queue back its records and commits the scope without them.
    #[test]
    fn a_merged_batch_that_fails_commits_its_scopes_again_alone() {
        let mut r = rig();
        let (release, stall) = futures_channel::oneshot::channel();
        *r.backend.stall.borrow_mut() = Some(stall);
        {
            let mut faults = r.backend.batch_faults.borrow_mut();
            faults.push_back(None); // the first unscoped batch, held in flight
            faults.push_back(fail("UnknownError: the queue's")); // queue + scope
            faults.push_back(None); // the scope, alone
        }
        r.locations.set("/p/first", small(1).content_hash);
        r.pool.run_until_stalled();
        // Behind the batch in flight: an unscoped write, and a scope's commit.
        r.locations.set("/p/queued", small(2).content_hash);
        let mine = small(3).content_hash;
        let slot = spawn_set(&r, "/p/mine", mine);
        r.pool.run_until_stalled();
        assert!(slot.borrow().is_none(), "waiting for the next batch");
        release.send(()).unwrap();
        r.pool.run_until_stalled();
        assert_eq!(
            r.backend.batches_begun.get(),
            3,
            "the merged batch, then the scope alone"
        );
        assert!(
            matches!(*slot.borrow(), Some(Ok(()))),
            "the queue's failure was the scope's answer: {:?}",
            slot.borrow()
        );
        assert_eq!(on_disk(&r, "/p/mine"), Some(mine));
        assert_eq!(on_disk(&r, "/p/queued"), None);
        assert!(r.flusher.0.borrow().retry_pending);
    }

    /// ⛔ K-49: scopes that shared a failed batch are tried one by one, so one
    /// scope's refusal is its own.
    #[test]
    fn one_scopes_refusal_is_not_every_scope_in_its_batch() {
        let mut r = rig();
        {
            let mut faults = r.backend.batch_faults.borrow_mut();
            faults.push_back(fail("QuotaExceededError: together"));
            faults.push_back(fail("QuotaExceededError: a alone"));
            faults.push_back(None); // b alone
        }
        let (a, b) = (small(5), small(6));
        let (ha, hb) = (a.content_hash, b.content_hash);
        let sa = spawn_put(&r, a);
        let sb = spawn_put(&r, b);
        r.settle();
        assert!(matches!(*sa.borrow(), Some(Err(StoreError::Full(_)))));
        assert!(
            matches!(*sb.borrow(), Some(Ok(()))),
            "refused for another scope's bytes: {:?}",
            sb.borrow()
        );
        assert!(!r.content.has(&ha));
        assert!(r.content.has(&hb));
        let disk = r.backend.disk.borrow();
        assert!(!disk.entities.contains_key(ha.to_bytes().as_slice()));
        assert!(disk.entities.contains_key(hb.to_bytes().as_slice()));
    }

    /// ⛔ K-49's ordering: a scope that commits ahead of a stuck queue is the
    /// later write. When the queue's retry lands, its older value at the same
    /// path must not land over the scope's, on disk or in memory.
    #[test]
    fn a_queued_write_does_not_land_over_a_scope_that_committed_ahead_of_it() {
        let mut r = rig();
        let (older, newer) = (small(1).content_hash, small(2).content_hash);
        stuck_unscoped_write(&mut r, "/p/x", older);
        let slot = spawn_set(&r, "/p/x", newer);
        r.pool.run_until_stalled();
        assert!(matches!(*slot.borrow(), Some(Ok(()))));
        r.settle(); // the queue's retry runs, and succeeds
        assert!(!r.flusher.0.borrow().retry_pending);
        assert_eq!(on_disk(&r, "/p/x"), Some(newer), "on disk, the scope's");
        assert_eq!(
            r.locations.get("/p/x"),
            Some(newer),
            "in memory, the scope's"
        );
    }

    /// The same for an entity: a scope's remove committed ahead of a stuck
    /// unscoped put of it is not undone by the put's retry.
    #[test]
    fn a_queued_put_does_not_resurrect_what_a_scope_removed_ahead_of_it() {
        let mut r = rig();
        r.backend
            .batch_faults
            .borrow_mut()
            .push_back(fail("UnknownError: stuck"));
        let e = small(4);
        let h = e.content_hash;
        r.content.put(e).unwrap();
        r.pool.run_until_stalled();
        assert!(r.flusher.0.borrow().retry_pending);
        let content = r.content.clone();
        let (_, res) = r.pool.run_until(scope::run(async {
            assert!(content.remove(&h));
        }));
        assert!(res.is_ok(), "{res:?}");
        r.settle();
        assert!(!r.content.has(&h));
        assert!(
            !r.backend
                .disk
                .borrow()
                .entities
                .contains_key(h.to_bytes().as_slice()),
            "the queue's older put landed after the scope's remove"
        );
        let r = r.reopen();
        assert!(!r.content.has(&h), "and a reload does not bring it back");
    }

    /// W-B2's location half on the scope: a binding set to the value already
    /// there, while that value is an unscoped write not yet on disk, relied on
    /// it. Not kept until it is — and that is all the commit waits for.
    #[test]
    fn a_scopes_no_op_binding_waits_for_the_unscoped_write_it_relied_on() {
        let mut r = rig();
        let h = small(1).content_hash;
        stuck_unscoped_write(&mut r, "/p/a", h);
        let locations = r.locations.clone();
        let (cas, res) = r.pool.run_until(scope::run(async {
            locations.compare_and_swap("/p/a", h, h)
        }));
        assert_eq!(cas, Ok(()));
        assert!(
            res.is_err(),
            "answered as kept while the binding it relied on is not on disk"
        );
        // With the binding on disk, the same no-op is kept at once.
        r.settle();
        let (_, res) = r.pool.run_until(scope::run(async {
            locations.compare_and_swap("/p/a", h, h)
        }));
        assert!(res.is_ok(), "{res:?}");
    }

    /// ⛔ K-56, witnessed at the store: a record written OUTSIDE any scope and
    /// still queued is not waited for by a scope that never reads it — which is
    /// K-49, correct here. So a token minted unscoped and then sent from a
    /// scope (`commit_now`, then the frame) leaves before its record is kept:
    /// the fix belongs at the mint, never in this commit.
    #[test]
    fn a_scope_that_never_reads_an_unscoped_record_answers_kept_before_it_is() {
        let mut r = rig();
        let token = small(1);
        let path = "/p/system/capability/issued/t";
        // The mint, unscoped: the body and its record, the batch refused.
        r.backend
            .batch_faults
            .borrow_mut()
            .push_back(fail("UnknownError: stuck"));
        r.content.put(token.clone()).unwrap();
        r.locations.set(path, token.content_hash);
        r.pool.run_until_stalled();
        assert!(r.flusher.0.borrow().retry_pending, "the record is queued");
        // The send: a scope with a write of its own, then `commit_now`, as
        // `dispatch_raw` does before the frame. It touches neither.
        let locations = r.locations.clone();
        let ((), res) = r.pool.run_until(scope::run(async {
            locations.set("/p/request/state", small(2).content_hash);
            scope::commit_now().await.unwrap();
        }));
        assert!(res.is_ok(), "{res:?}");
        assert_eq!(
            on_disk(&r, path),
            None,
            "K-56: the scope answered kept, and its frame would have left, with \
             the record the token needs still queued"
        );
    }

    /// ⛔ K-51: what a scope holds is counted in `health()` and against the
    /// bound, refused at it, and released when the scope commits or is dropped.
    #[test]
    fn a_scopes_bytes_are_counted_bounded_and_released() {
        let mut r = rig();
        r.flusher.set_unsaved_limit(Some(200));
        let flusher = r.flusher.clone();
        let content = r.content.clone();
        let (seen, res) = r.pool.run_until(scope::run(async {
            content.put(small(1)).unwrap();
            let one = flusher.health();
            let refused = content.put(Entity::new("test/small", vec![9; 300]).unwrap());
            (one, refused)
        }));
        assert!(res.is_ok());
        let (one, refused) = seen;
        assert_eq!(
            one.scoped_bytes,
            HASH_BYTES + 8,
            "the scope's put is counted"
        );
        assert_eq!(one.unsaved_bytes, HASH_BYTES + 8, "as unsaved");
        assert!(
            matches!(refused, Err(StoreError::Full(_))),
            "a scoped put past the bound is refused: {refused:?}"
        );
        let after = r.flusher.health();
        assert_eq!(after.scoped_bytes, 0, "released by the commit");
        assert_eq!(after.unsaved_refused, 1);

        // A scope dropped before it commits releases what it held.
        let content = r.content.clone();
        let mut open = Box::pin(scope::run(async move {
            content.put(small(2)).unwrap();
            futures::future::pending::<()>().await;
        }));
        r.pool.run_until(async {
            assert!(futures::poll!(&mut open).is_pending());
        });
        assert_eq!(r.flusher.health().scoped_bytes, HASH_BYTES + 8);
        drop(open);
        assert_eq!(
            r.flusher.health().scoped_bytes,
            0,
            "released by the discard"
        );
    }

    /// K-51: a large body a scope commits is not copied for its batch: it is
    /// read where the scope holds it, and on disk byte for byte.
    #[test]
    fn a_scopes_large_body_is_not_copied_into_the_queue_for_its_batch() {
        let mut r = rig();
        let (release, stall) = futures_channel::oneshot::channel();
        *r.backend.stall.borrow_mut() = Some(stall);
        let e = big(8);
        let (h, bytes) = (e.content_hash, encode_entity_value(&e));
        let slot = spawn_put(&r, e);
        r.pool.run_until_stalled();
        assert_eq!(
            r.flusher.0.borrow().bodies.queued_bytes,
            0,
            "a second whole copy of the body while its batch is in flight"
        );
        release.send(()).unwrap();
        r.settle();
        assert!(matches!(*slot.borrow(), Some(Ok(()))));
        assert_eq!(
            r.backend
                .disk
                .borrow()
                .entities
                .get(h.to_bytes().as_slice()),
            Some(&bytes)
        );
    }
}

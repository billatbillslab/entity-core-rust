//! The store's write-behind core, apart from the database it writes to.
//!
//! `DESIGN-2026-11-16-b` §12 step 0: the queue, the sequence numbers, the
//! checkpoint waiters, the drain pump and its retries, and the large-body
//! bookkeeping are ordinary Rust over two small traits — [`Backend`] (where a
//! batch goes, and where a cold body is read from) and [`Exec`] (how a drain is
//! spawned and a delay is waited out). IndexedDB implements them in
//! [`idb`](crate::idb); a fault-injecting fake implements them under test, so
//! every step of a workload can fail natively (the design's gate 1, SQLite's
//! method) instead of only in a browser.
//!
//! ⛔ **No behaviour lives in a backend.** A backend issues what it is given in
//! one atomic transaction, reports the commit, and reads one body. Coalescing,
//! ordering, retry, give-up and every counter stay here, so the fake tests the
//! code a browser runs.

#![cfg(any(all(target_arch = "wasm32", feature = "wasm-idb-persist"), test))]
// Natively this module is compiled only for its own tests, which do not call
// the surface `idb.rs` re-exports.
#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

use entity_entity::Entity;
use entity_hash::Hash;
use futures_channel::oneshot;
use thiserror::Error;

use crate::{
    CasError, ContentStore, Header, LoadFuture, LoadResult, LocationEntry, LocationIndex,
    MemoryContentStore, MemoryLocationIndex, StoreError, LARGE_BODY_BYTES,
};

// ⛔ No debounce (`DESIGN-2026-11-16-b` §1b, §12 step 1). It was 250 ms of
// acknowledged-but-not-on-disk on every write. Group commit replaces it: one
// transaction in flight, and what is queued meanwhile — a synchronous burst
// included, since a kick runs only once the caller yields — is the next one.
// The retry delay after a failed flush backs off: `crate::flush_policy::retry_delay_ms`.

/// A future the flusher awaits: single-threaded, so not `Send`.
pub(crate) type LocalFuture<T> = Pin<Box<dyn Future<Output = T>>>;

/// One batch, as the backend is handed it. `large` resolves an
/// [`Op::PutLarge`]: the queued entity, encoded by the backend straight into
/// its own buffer.
pub(crate) struct BatchView<'a> {
    pub entities: &'a BTreeMap<Vec<u8>, Op>,
    pub locations: &'a BTreeMap<String, Op>,
    /// Each entity's header record, keyed as `entities` is: a header is on disk
    /// iff its entity is, because they commit together (`DESIGN-2026-11-16-b` §2).
    pub headers: &'a BTreeMap<Vec<u8>, Op>,
    pub large: &'a BTreeMap<Hash, Entity>,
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
    /// Read one body.
    fn read(&self, hash: &Hash) -> LocalFuture<Result<DiskBody, IdbError>>;
}

/// How the write-behind core runs: a spawned drain, and a delay.
pub(crate) trait Exec {
    fn spawn(&self, f: LocalFuture<()>);
    fn sleep(&self, ms: u32) -> LocalFuture<()>;
}

/// What [`set_sync_large_get_hook`] installs.
type SyncLargeGetHook = Box<dyn Fn(&Header)>;

thread_local! {
    static SYNC_LARGE_GET: RefCell<Option<SyncLargeGetHook>> = const { RefCell::new(None) };
}

/// Called at once, with the entity's header, on every synchronous `get` of a
/// large body that is counted in `FlushHealth::sync_large_gets` — so a gate can
/// see the read itself, not a poll of a counter that a page load resets.
pub fn set_sync_large_get_hook(hook: impl Fn(&Header) + 'static) {
    SYNC_LARGE_GET.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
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
    /// Bytes of entity bodies this store holds in memory: small bodies, large
    /// ones still queued for write, and the cold-body cache.
    pub resident_bytes: u64,
    /// Of those, the bytes in large bodies (queued + cached). Before the store
    /// kept large bodies on disk this was every one of them (`B-153`), and it was
    /// again whenever the header index was unavailable (until H4).
    pub resident_large_bytes: u64,
    /// Large entities held, and their bytes: what is on disk and NOT in memory,
    /// apart from what the cache and the queue hold.
    pub held_large_count: usize,
    pub held_large_bytes: u64,
    /// The cold-body cache: bytes, bound, and how it is doing.
    pub cache_bytes: u64,
    pub cache_limit_bytes: u64,
    pub cache_hits: u64,
    pub cache_evictions: u64,
    /// `load`s of a large body that went to IndexedDB.
    pub disk_reads: u64,
    /// ⛔ Synchronous `get`s of a large body that was not queued for write — a
    /// reader that should `load`. **A gate asserts 0**: counted whether or not
    /// the cache happened to answer, so the count does not depend on the cache.
    pub sync_large_gets: u64,
    /// Of those, the ones answered `None` (not in the cache either).
    pub cold_misses: u64,
    /// The headers could not be read at this boot, so every entity was read a
    /// batch at a time instead. Large bodies are still kept on disk (`B-153`
    /// H4); headers are still written with every entity, and the next boot
    /// reads them again.
    pub index_unavailable: bool,
    /// `load`s of a large body that found it missing, unreadable or corrupt on
    /// disk. Should be 0. A missing one is forgotten; a corrupt one is
    /// quarantined (`quarantined`); a failed read is tried again next time.
    pub disk_read_errors: u64,
    /// Bodies whose bytes on disk do not re-hash to their key. **Kept, never
    /// deleted** — the bytes may be the only copy — and no longer claimed
    /// (`has` is false), so fetching the entity again replaces them; a `load`
    /// of one is `Err`, not absence (`DESIGN-2026-11-16-b` §1). Should be 0.
    pub quarantined: usize,
    /// Bytes in memory not yet on disk: the queue and the batch in flight.
    pub unsaved_bytes: u64,
    /// The bound on them, when one is set (`WriteBehind::set_unsaved_limit`).
    pub unsaved_limit_bytes: Option<u64>,
    /// Puts refused at the bound (`storage_full`). Each was an error to its
    /// writer, never a silent drop.
    pub unsaved_refused: u64,
}

/// `entities` value: `[type_len:u16 BE][type utf-8][data]`. The key *is* the
/// 33-byte content hash, so the hash is not repeated in the value.
pub(crate) fn encode_entity_value(entity: &Entity) -> Vec<u8> {
    let mut v = entity_value_prefix(entity, entity.data.len());
    v.extend_from_slice(&entity.data);
    v
}

/// `[type_len:u16 BE][type utf-8]`, with room for `body` more bytes.
pub(crate) fn entity_value_prefix(entity: &Entity, body: usize) -> Vec<u8> {
    let type_bytes = entity.entity_type.as_bytes();
    let mut v = Vec::with_capacity(2 + type_bytes.len() + body);
    v.extend_from_slice(&(type_bytes.len() as u16).to_be_bytes());
    v.extend_from_slice(type_bytes);
    v
}

/// The inverse of [`encode_entity_value`], keyed by the hash it was stored under.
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
/// `size` is `data.len()`; `FLAG_INLINE` says the body follows, which it does
/// exactly when the entity is small, so a boot reads no small body from
/// `entities`. An unknown version is rebuilt from the entity, never trusted.
pub(crate) const INDEX_RECORD_V1: u8 = 1;
pub(crate) const FLAG_INLINE: u8 = 1;

pub(crate) fn encode_index_record(entity: &Entity, inline: bool) -> Vec<u8> {
    let header = Header::of(entity);
    encode_index_header(&header, inline.then_some(entity.data.as_slice()))
}

/// [`encode_index_record`] from a header, for a large entity whose body was
/// never read into memory.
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
// Large bodies — on disk, read on demand, a bounded cache
// ---------------------------------------------------------------------------

/// A byte-bounded least-recently-used cache of large bodies.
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

/// Everything the store knows about its large bodies. In `Inner`, because the
/// flush that makes a queued body durable is what lets it leave memory.
pub(crate) struct LargeBodies {
    /// Above this many bytes of `data` an entity is large — with or without the
    /// header index (`B-153` H4).
    pub(crate) line: usize,
    /// The header of every held large entity.
    pub(crate) headers: BTreeMap<Hash, Header>,
    pub(crate) held_bytes: u64,
    /// Written, not yet durable: **the only copy**, so it stays until flushed.
    pub(crate) queued: BTreeMap<Hash, Entity>,
    pub(crate) queued_bytes: u64,
    pub(crate) cache: ByteLru,
    pub(crate) cache_hits: u64,
    pub(crate) disk_reads: u64,
    pub(crate) sync_large_gets: u64,
    pub(crate) cold_misses: u64,
    pub(crate) disk_read_errors: u64,
    /// Held entities whose stored bytes do not re-hash: not claimed, not
    /// served, not deleted, until a `put` of the true bytes replaces them.
    pub(crate) quarantined: BTreeSet<Hash>,
}

impl LargeBodies {
    pub(crate) fn new(line: usize, cache_bytes: u64) -> Self {
        Self {
            line,
            headers: BTreeMap::new(),
            held_bytes: 0,
            queued: BTreeMap::new(),
            queued_bytes: 0,
            cache: ByteLru::new(cache_bytes),
            cache_hits: 0,
            disk_reads: 0,
            sync_large_gets: 0,
            cold_misses: 0,
            disk_read_errors: 0,
            quarantined: BTreeSet::new(),
        }
    }

    pub(crate) fn is_large(&self, data_len: usize) -> bool {
        data_len > self.line
    }

    /// `hash`'s stored bytes do not re-hash: stop claiming it. Its header goes
    /// (a large one), its bytes stay on disk.
    pub(crate) fn quarantine(&mut self, hash: Hash) {
        if let Some(header) = self.headers.remove(&hash) {
            self.held_bytes -= header.size;
        }
        self.cache.remove(&hash);
        self.quarantined.insert(hash);
    }

    pub(crate) fn hold(&mut self, hash: Hash, header: Header) {
        self.held_bytes += header.size;
        if let Some(old) = self.headers.insert(hash, header) {
            self.held_bytes -= old.size;
        }
    }

    /// Forget `hash` entirely. True if it was held.
    pub(crate) fn forget(&mut self, hash: &Hash) -> bool {
        let Some(header) = self.headers.remove(hash) else {
            return false;
        };
        self.held_bytes -= header.size;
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
    Put(Vec<u8>),
    /// A large body's put. Its bytes are the entity in `LargeBodies::queued`,
    /// encoded straight into the transaction's buffer when the batch is written:
    /// an encoded copy beside the queued one was a second whole copy of every
    /// large body until its flush (`B-153` P3, *encode once*).
    PutLarge,
    Delete,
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
    /// Large bodies: headers, the queued ones, the cache, the counters.
    pub(crate) large: LargeBodies,
    /// Coalesced dirty entities, keyed by hash bytes.
    pub(crate) entities: BTreeMap<Vec<u8>, Op>,
    /// Coalesced dirty locations, keyed by path.
    pub(crate) locations: BTreeMap<String, Op>,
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
    /// Bytes of SMALL entity bodies held in memory (large ones: `large`). Kept
    /// here because this is the one handle the app already holds
    /// (`idb_checkpoint`).
    pub(crate) resident_bytes: u64,
    /// Of those, in bodies over [`LARGE_BODY_BYTES`]. 0 since `B-153` H4: no
    /// boot keeps a large body resident any more, with or without the index.
    pub(crate) resident_large_bytes: u64,
    /// The bound on bytes not yet on disk ([`WriteBehind::set_unsaved_limit`]).
    /// `None`, the default: no bound — memory grows while a disk refuses.
    pub(crate) unsaved_limit: Option<u64>,
    /// Bytes of the batch being committed that are no longer in the queue: the
    /// small bodies, headers and locations it took. Still in memory until it
    /// commits (a large body stays in `large.queued` until then, and is counted there).
    pub(crate) in_flight_bytes: u64,
    /// Asynchronous writers waiting for the unsaved bytes to fall under half the bound.
    pub(crate) room_waiters: Vec<oneshot::Sender<Result<(), String>>>,
    /// Puts refused because they would have taken the unsaved bytes past the bound.
    pub(crate) unsaved_refused: u64,
}

/// The bytes the encoded records in a queue (or a batch taken from it) hold.
/// A large body's bytes are in `LargeBodies::queued`, counted there.
fn queued_bytes(
    entities: &BTreeMap<Vec<u8>, Op>,
    locations: &BTreeMap<String, Op>,
    headers: &BTreeMap<Vec<u8>, Op>,
) -> u64 {
    let op = |o: &Op| match o {
        Op::Put(v) => v.len() as u64,
        Op::PutLarge | Op::Delete => 0,
    };
    entities.values().map(op).sum::<u64>()
        + locations.values().map(op).sum::<u64>()
        + headers.values().map(op).sum::<u64>()
}

// ---------------------------------------------------------------------------
// Refusals, by the work that made them
// ---------------------------------------------------------------------------

thread_local! {
    /// The [`Refusals`] of the future being polled, if it is in scope.
    static SCOPE: RefCell<Option<Rc<std::cell::Cell<u64>>>> = const { RefCell::new(None) };
}

/// The puts refused at the bound **while one future was being polled**
/// ([`refusals_of`]) — that future's own, not the store's (W-B3). The store-wide
/// [`FlushHealth::unsaved_refused`] counts every caller's: compared across an
/// await, it charges one dispatch with a concurrent one's refusal.
///
/// Exact on the single thread a store runs on: a put runs synchronously inside
/// some future's `poll`, and it is charged to the innermost scope being polled.
/// ⚠ A task the work *spawns* is polled outside the scope, and its refusals are
/// not charged to it.
#[derive(Clone, Default, Debug)]
pub struct Refusals(Rc<std::cell::Cell<u64>>);

impl Refusals {
    /// Puts refused while the scoped future was polled.
    pub fn count(&self) -> u64 {
        self.0.get()
    }

    fn charge() {
        SCOPE.with(|s| {
            if let Some(c) = &*s.borrow() {
                c.set(c.get() + 1);
            }
        });
    }
}

/// `fut`, with the [`Refusals`] it makes while polled.
pub fn refusals_of<F: Future>(fut: F) -> (InScope<F>, Refusals) {
    let refusals = Refusals::default();
    (
        InScope {
            fut: Box::pin(fut),
            refusals: refusals.clone(),
        },
        refusals,
    )
}

/// A future whose polls run in its [`Refusals`] scope ([`refusals_of`]).
pub struct InScope<F> {
    fut: Pin<Box<F>>,
    refusals: Refusals,
}

impl<F: Future> Future for InScope<F> {
    type Output = F::Output;

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<F::Output> {
        let mine = self.refusals.0.clone();
        let outer = SCOPE.with(|s| s.replace(Some(mine)));
        let polled = self.fut.as_mut().poll(cx);
        SCOPE.with(|s| *s.borrow_mut() = outer);
        polled
    }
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

    fn pending_bytes(&self) -> u64 {
        queued_bytes(&self.entities, &self.locations, &self.headers) + self.large.queued_bytes
    }

    /// What is in memory and not yet on disk: the queue and the batch in flight.
    /// The quantity [`WriteBehind::set_unsaved_limit`] bounds.
    fn unsaved_bytes(&self) -> u64 {
        self.pending_bytes() + self.in_flight_bytes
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
pub type IdbCheckpoint = WriteBehind;

// SAFETY: WASM is single-threaded. `Rc`/`RefCell`/`JsValue` are `!Send + !Sync`
// to prevent cross-thread access in mixed-target code, but on
// wasm32-unknown-unknown there is no other thread. Mirrors `opfs.rs`.
unsafe impl Send for WriteBehind {}
unsafe impl Sync for WriteBehind {}

impl WriteBehind {
    pub(crate) fn new(backend: Rc<dyn Backend>, exec: Rc<dyn Exec>, large: LargeBodies) -> Self {
        Self(Rc::new(RefCell::new(Inner {
            backend,
            exec,
            index_unavailable: false,
            headers: BTreeMap::new(),
            large,
            entities: BTreeMap::new(),
            locations: BTreeMap::new(),
            seq: 0,
            flushed_seq: 0,
            draining: false,
            kick_pending: false,
            retry_pending: false,
            last_error: None,
            waiters: Vec::new(),
            consecutive_failures: 0,
            quota_seen: false,
            resident_bytes: 0,
            resident_large_bytes: 0,
            unsaved_limit: None,
            in_flight_bytes: 0,
            room_waiters: Vec::new(),
            unsaved_refused: 0,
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
            resident_bytes: inner.resident_bytes + inner.large.in_memory_bytes(),
            resident_large_bytes: inner.resident_large_bytes + inner.large.in_memory_bytes(),
            held_large_count: inner.large.headers.len(),
            held_large_bytes: inner.large.held_bytes,
            cache_bytes: inner.large.cache.bytes,
            cache_limit_bytes: inner.large.cache.limit,
            cache_hits: inner.large.cache_hits,
            cache_evictions: inner.large.cache.evictions,
            disk_reads: inner.large.disk_reads,
            sync_large_gets: inner.large.sync_large_gets,
            cold_misses: inner.large.cold_misses,
            index_unavailable: inner.index_unavailable,
            disk_read_errors: inner.large.disk_read_errors,
            quarantined: inner.large.quarantined.len(),
            unsaved_bytes: inner.unsaved_bytes(),
            unsaved_limit_bytes: inner.unsaved_limit,
            unsaved_refused: inner.unsaved_refused,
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

    /// The content mirror gained (`added`) or lost a body of `size` bytes.
    fn note_resident(&self, size: usize, added: bool) {
        let mut inner = self.0.borrow_mut();
        let delta = if added { size as i64 } else { -(size as i64) };
        inner.resident_bytes = inner.resident_bytes.saturating_add_signed(delta);
        if size > LARGE_BODY_BYTES {
            inner.resident_large_bytes = inner.resident_large_bytes.saturating_add_signed(delta);
        }
    }

    // --- enqueue side (called from the sync trait impls) ---

    /// `record` is the entity's header record. `op` is [`Op::Put`] or [`Op::PutLarge`].
    fn enqueue_entity_put(&self, key: Vec<u8>, op: Op, record: Vec<u8>) {
        {
            let mut inner = self.0.borrow_mut();
            inner.seq += 1;
            inner.headers.insert(key.clone(), Op::Put(record));
            inner.entities.insert(key, op);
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
            inner.locations.insert(path, Op::Put(hash_bytes));
        }
        self.kick_drain();
    }

    fn enqueue_location_delete(&self, path: String) {
        {
            let mut inner = self.0.borrow_mut();
            inner.seq += 1;
            inner.locations.insert(path, Op::Delete);
        }
        self.kick_drain();
    }

    /// Start a drain once the caller yields — unless one is about to start, or
    /// a failed batch's retry is backed off (it drains everything when it
    /// runs). A running pump picks this write up when its commit completes.
    fn kick_drain(&self) {
        {
            let mut inner = self.0.borrow_mut();
            if inner.kick_pending || inner.retry_pending {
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
    async fn drain_pump(&self) {
        {
            let mut inner = self.0.borrow_mut();
            if inner.draining {
                return; // another pump is already running; it will see our work
            }
            // ⛔ Nor while a failed batch's retry is backed off: the retry clears
            // the flag before it drains. A kick spawned before the failure and
            // polled after it would otherwise cut the back-off short and start
            // a second retry chain — held today only by executor order (W-B10).
            if inner.retry_pending {
                return;
            }
            inner.draining = true;
        }

        loop {
            // Snapshot a batch (take the dirty maps; record the seq it covers).
            let (entities, locations, headers, covered) = {
                let mut inner = self.0.borrow_mut();
                if inner.entities.is_empty() && inner.locations.is_empty() {
                    // Nothing to write, and nothing in flight (this is the pump):
                    // everything up to `seq` is on disk — a `touch` included,
                    // whose bytes rode an earlier batch. Resolve and stop.
                    inner.flushed_seq = inner.seq;
                    inner.resolve_durable();
                    inner.resolve_room(None);
                    inner.draining = false;
                    return;
                }
                let entities = std::mem::take(&mut inner.entities);
                let locations = std::mem::take(&mut inner.locations);
                let headers = std::mem::take(&mut inner.headers);
                let covered = inner.seq;
                inner.in_flight_bytes = queued_bytes(&entities, &locations, &headers);
                (entities, locations, headers, covered)
            };

            match self.write_batch(&entities, &locations, &headers).await {
                Ok(()) => {
                    {
                        let mut inner = self.0.borrow_mut();
                        // A large body written in this batch is on disk now, and may
                        // leave memory — unless it was written AGAIN during the
                        // transaction, which queued it again: then it waits for that.
                        for (key, op) in &entities {
                            if matches!(op, Op::Put(_) | Op::PutLarge)
                                && !inner.entities.contains_key(key)
                            {
                                if let Ok(hash) = Hash::from_bytes(key) {
                                    inner.large.flushed(&hash);
                                }
                            }
                        }
                        inner.in_flight_bytes = 0;
                        inner.flushed_seq = inner.flushed_seq.max(covered);
                        if inner.consecutive_failures > 0 {
                            tracing::info!(
                                after_failures = inner.consecutive_failures,
                                "idb flush: recovered — the queued writes are on disk"
                            );
                        }
                        inner.last_error = None;
                        inner.consecutive_failures = 0;
                        inner.quota_seen = false;
                    }
                    {
                        let mut inner = self.0.borrow_mut();
                        inner.resolve_durable();
                        inner.resolve_room(None);
                    }
                    // Loop again to flush anything enqueued during the txn.
                }
                Err(e) => {
                    let msg = e.to_string();
                    let mut inner = self.0.borrow_mut();
                    // Restore taken records, but never clobber a newer write that
                    // landed for the same key during the failed transaction.
                    inner.in_flight_bytes = 0;
                    restore(&mut inner.entities, entities);
                    restore(&mut inner.locations, locations);
                    restore(&mut inner.headers, headers);
                    // A new cause is news; the same one again is an echo.
                    let cause_changed = inner.last_error.as_deref() != Some(msg.as_str());
                    inner.last_error = Some(msg.clone());
                    inner.consecutive_failures = inner.consecutive_failures.saturating_add(1);
                    inner.quota_seen |= crate::flush_policy::is_quota_error(&msg);
                    // Every waiter so far, not only the batch's: what was queued
                    // during it is behind the same back-off, and a waiter that
                    // arrives now is answered at once (`wait_for`). One answer.
                    let _ = covered;
                    let all = inner.seq;
                    inner.fail_covered(all, &msg);
                    let full = inner.full_message();
                    inner.resolve_room(Some(&full));
                    inner.draining = false;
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
                    drop(inner);
                    self.schedule_retry(delay);
                    return;
                }
            }
        }
    }

    /// One batch, atomic across entities, locations and headers: issued while the store's
    /// borrow is held (a large body is encoded straight from the queue, never
    /// copied out of it), then awaited without it.
    async fn write_batch(
        &self,
        entities: &BTreeMap<Vec<u8>, Op>,
        locations: &BTreeMap<String, Op>,
        headers: &BTreeMap<Vec<u8>, Op>,
    ) -> Result<(), IdbError> {
        let commit = {
            let inner = self.0.borrow();
            inner.backend.begin_batch(&BatchView {
                entities,
                locations,
                headers,
                large: &inner.large.queued,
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
    Corrupt(IdbError),
}

// ---------------------------------------------------------------------------
// IdbContentStore
// ---------------------------------------------------------------------------

/// `ContentStore` whose small bodies are resident, whose large bodies are read
/// on demand (`load`), and whose writes go to memory then the shared
/// write-behind flusher.
pub struct IdbContentStore {
    /// Small bodies, every one: a synchronous `get` of one is always answered.
    pub(crate) small: MemoryContentStore,
    /// The flusher, which also holds the large bodies' state (`Inner::large`).
    pub(crate) flusher: WriteBehind,
}

// SAFETY: see `WriteBehind` — single-threaded WASM.
unsafe impl Send for IdbContentStore {}
unsafe impl Sync for IdbContentStore {}

/// Say a cold miss out loud, but not once per frame: the first ten, then every
/// hundredth. The entity type names who asked.
pub(crate) fn log_sync_large_get(n: u64, header: &Header, answered: bool) {
    if n <= 10 || n.is_multiple_of(100) {
        tracing::warn!(
            count = n,
            entity_type = %header.entity_type,
            size = header.size,
            answered_from_cache = answered,
            "idb: a synchronous get of a large body — this reader should `load` it"
        );
    }
}

impl ContentStore for IdbContentStore {
    fn put(&self, entity: Entity) -> Result<Hash, StoreError> {
        let hash = entity.content_hash;
        let key = hash.to_bytes();
        let large = {
            let mut inner = self.flusher.0.borrow_mut();
            let large = inner.large.is_large(entity.data.len());
            let held = if large {
                inner.large.headers.contains_key(&hash)
            } else {
                self.small.has(&hash)
            };
            if held {
                // Content-addressed: the same hash is the same bytes, already
                // queued or on disk. (The kernel re-seeds every core type at
                // every boot: ~750 identical writes queued per load.) Nothing
                // to write — but it may not be on disk yet (§11 R1).
                inner.touch();
                return Ok(hash);
            }
            large
        };
        let record = encode_index_record(&entity, !large);
        let value = (!large).then(|| encode_entity_value(&entity));
        {
            let mut inner = self.flusher.0.borrow_mut();
            // The bound (gate 5): refused, never dropped, and refused before
            // anything changes — a refused put leaves the store as it was.
            let bytes =
                record.len() as u64 + value.as_ref().map_or(entity.data.len(), Vec::len) as u64;
            if !inner.admits(bytes) {
                inner.unsaved_refused += 1;
                Refusals::charge();
                let why = inner.full_message();
                if inner.unsaved_refused == 1 || inner.unsaved_refused.is_multiple_of(100) {
                    tracing::warn!(refused = inner.unsaved_refused, "{why}");
                }
                return Err(StoreError::Full(why));
            }
            // The true bytes of a quarantined entity: written over the bad ones
            // (`EXTENSION-CONTENT` §6.6 — a verified copy replaces them).
            inner.large.quarantined.remove(&hash);
            if large {
                inner.large.hold(hash, Header::of(&entity));
            }
        }
        let op = match value {
            None => {
                let mut inner = self.flusher.0.borrow_mut();
                inner.large.queued_bytes += entity.data.len() as u64;
                inner.large.queued.insert(hash, entity);
                Op::PutLarge
            }
            Some(value) => {
                let before = self.small.len();
                self.small.put(entity)?;
                if self.small.len() > before {
                    self.flusher.note_resident(value.len(), true);
                }
                Op::Put(value)
            }
        };
        self.flusher.enqueue_entity_put(key, op, record);
        Ok(hash)
    }

    fn get(&self, hash: &Hash) -> Option<Entity> {
        if let Some(e) = self.small.get(hash) {
            return Some(e);
        }
        let mut inner = self.flusher.0.borrow_mut();
        let large = &mut inner.large;
        let header = large.headers.get(hash)?.clone();
        if let Some(e) = large.queued.get(hash) {
            return Some(e.clone());
        }
        large.sync_large_gets += 1;
        let n = large.sync_large_gets;
        let cached = large.cache.get(hash);
        if cached.is_none() {
            large.cold_misses += 1;
        }
        log_sync_large_get(n, &header, cached.is_some());
        drop(inner);
        SYNC_LARGE_GET.with(|h| {
            if let Some(hook) = h.borrow().as_ref() {
                hook(&header);
            }
        });
        cached
    }

    fn has(&self, hash: &Hash) -> bool {
        self.small.has(hash) || self.flusher.0.borrow().large.headers.contains_key(hash)
    }

    fn header(&self, hash: &Hash) -> Option<Header> {
        self.small
            .header(hash)
            .or_else(|| self.flusher.0.borrow().large.headers.get(hash).cloned())
    }

    fn load<'a>(&'a self, hash: &'a Hash) -> LoadFuture<'a> {
        if let Some(e) = self.small.get(hash) {
            return Box::pin(std::future::ready(Ok(Some(e))));
        }
        let read = {
            let mut inner = self.flusher.0.borrow_mut();
            let large = &mut inner.large;
            if large.quarantined.contains(hash) {
                return Box::pin(std::future::ready(Err(quarantined(hash))));
            }
            if !large.headers.contains_key(hash) {
                return Box::pin(std::future::ready(Ok(None)));
            }
            if let Some(e) = large.queued.get(hash) {
                return Box::pin(std::future::ready(Ok(Some(e.clone()))));
            }
            if let Some(e) = large.cache.get(hash) {
                large.cache_hits += 1;
                return Box::pin(std::future::ready(Ok(Some(e))));
            }
            large.disk_reads += 1;
            inner.backend.read(hash)
        };
        let flusher = self.flusher.clone();
        load_future(read_large(read, *hash, flusher))
    }

    /// A wrapper answered a put of a held hash without calling `put`: the
    /// same as `put`'s own held branch (§11 R1, W-B2).
    fn held_put(&self, _hash: &Hash) {
        self.flusher.0.borrow_mut().touch();
    }

    fn remove(&self, hash: &Hash) -> bool {
        let size = self.small.body_len(hash);
        let existed = if self.small.remove(hash) {
            if let Some(n) = size {
                self.flusher.note_resident(n, false);
            }
            true
        } else {
            let mut inner = self.flusher.0.borrow_mut();
            // A quarantined entity is not claimed, but its bytes are on disk, and
            // a remove is the one thing that may delete them.
            inner.large.forget(hash) || inner.large.quarantined.remove(hash)
        };
        if existed {
            self.flusher.enqueue_entity_delete(hash.to_bytes());
        }
        existed
    }

    fn len(&self) -> usize {
        self.small.len() + self.flusher.0.borrow().large.headers.len()
    }
}

/// What a `load` of a quarantined entity answers.
fn quarantined(hash: &Hash) -> StoreError {
    StoreError::Internal(format!(
        "storage_error: the stored bytes of {hash} do not match its hash (quarantined; fetching it again replaces them)"
    ))
}

/// `entity` re-hashes to its key (`DESIGN-2026-11-16-b` §1: content addressing
/// is the checksum).
pub(crate) fn rehashes(entity: &Entity) -> bool {
    Hash::compute_format(
        &entity.entity_type,
        &entity.data,
        entity.content_hash.format_code(),
    )
    .is_ok_and(|h| h == entity.content_hash)
}

/// The cold half of `load`: one read from `entities`, **re-hashed**, into the
/// cache if the entity is still held when it lands.
///
/// ⛔ A body this store says it holds and cannot produce is COUNTED
/// (`disk_read_errors`) and answered `Err` — never `None`, which says *not
/// held*. Bytes that do not re-hash, or do not decode, are **quarantined, not
/// deleted** (§1: they may be the only copy, D24(a)); `has` stops claiming the
/// entity, so fetching it again replaces them. A header with no body on disk
/// is forgotten (there are no bytes to keep). A read that failed is neither:
/// the body may be fine, and the next `load` tries again.
pub(crate) async fn read_large(
    read: LocalFuture<Result<DiskBody, IdbError>>,
    hash: Hash,
    flusher: WriteBehind,
) -> LoadResult {
    let read = read.await;
    let mut inner = flusher.0.borrow_mut();
    // Written again while this read was in flight: the queued copy is the answer
    // (and is not ours to cache or to judge).
    if let Some(e) = inner.large.queued.get(&hash) {
        return Ok(Some(e.clone()));
    }
    let held = inner.large.headers.contains_key(&hash);
    match read {
        Ok(DiskBody::Found(entity)) if rehashes(&entity) => {
            if held {
                inner.large.cache.insert(entity.clone());
            }
            Ok(Some(entity))
        }
        Ok(_) | Err(_) if !held => Ok(None), // removed while the read was in flight
        Ok(body @ (DiskBody::Found(_) | DiskBody::Corrupt(_))) => {
            inner.large.disk_read_errors += 1;
            let why = match body {
                DiskBody::Corrupt(e) => e.to_string(),
                _ => "they do not re-hash to its key".into(),
            };
            tracing::error!(%hash, %why, "idb: a large body's bytes on disk are not it — quarantined: kept, not served, replaced by a fetch");
            inner.large.quarantine(hash);
            Err(quarantined(&hash))
        }
        Ok(DiskBody::Absent) => {
            inner.large.disk_read_errors += 1;
            tracing::error!(%hash, "idb: a large entity has a header and no body on disk — forgotten, so fetching it again repairs it");
            inner.large.forget(&hash);
            drop(inner);
            flusher.enqueue_entity_delete(hash.to_bytes());
            Ok(None)
        }
        Err(e) => {
            inner.large.disk_read_errors += 1;
            tracing::error!(%hash, error = %e, "idb: reading a large body failed");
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
    pub(crate) memory: MemoryLocationIndex,
    pub(crate) flusher: WriteBehind,
}

// SAFETY: see `WriteBehind` — single-threaded WASM.
unsafe impl Send for IdbLocationIndex {}
unsafe impl Sync for IdbLocationIndex {}

impl LocationIndex for IdbLocationIndex {
    /// A same-hash set writes nothing: memory is what is on disk or queued for
    /// it (a failed flush keeps its records queued), so it is already there.
    fn set(&self, path: &str, hash: Hash) {
        if self.memory.get(path) == Some(hash) {
            self.flusher.0.borrow_mut().touch();
            return;
        }
        self.memory.set(path, hash);
        self.flusher
            .enqueue_location_put(path.to_string(), hash.to_bytes().to_vec());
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
            self.flusher.enqueue_location_delete(path.to_string());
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
        let removed = self.memory.compare_and_remove(path, expected)?;
        self.flusher.enqueue_location_delete(path.to_string());
        Ok(removed)
    }

    fn compare_and_create(&self, path: &str, new_hash: Hash) -> Result<(), CasError> {
        self.memory.compare_and_create(path, new_hash)?;
        self.flusher
            .enqueue_location_put(path.to_string(), new_hash.to_bytes().to_vec());
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The fault-injecting fake, and the core's native tests
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod fake {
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

    fn owned_ops(out: &mut Owned, tag: u8, key: Vec<u8>, op: &Op, large: Option<&Entity>) {
        match op {
            Op::Put(v) => out.push((tag, key, Some(v.clone()))),
            Op::PutLarge => {
                if let Some(e) = large {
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
                let large = Hash::from_bytes(k).ok().and_then(|h| batch.large.get(&h));
                owned_ops(&mut ops, 0, k.clone(), op, large);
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

        fn read(&self, hash: &Hash) -> LocalFuture<Result<DiskBody, IdbError>> {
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

    /// A store over `backend`, booted from what its disk holds — every entity
    /// small or large by `line`, every location — as a reopen does.
    pub struct Rig {
        pub pool: LocalPool,
        pub backend: Rc<FakeBackend>,
        pub exec: Rc<TestExec>,
        pub content: std::sync::Arc<IdbContentStore>,
        pub locations: IdbLocationIndex,
        pub flusher: WriteBehind,
    }

    impl Rig {
        pub fn open(backend: Rc<FakeBackend>, line: usize, cache_bytes: u64) -> Self {
            let pool = LocalPool::new();
            let exec = Rc::new(TestExec {
                spawner: pool.spawner(),
                sleeps: RefCell::new(Vec::new()),
                armed: RefCell::new(Vec::new()),
            });
            let small = MemoryContentStore::new();
            let memory = MemoryLocationIndex::new();
            let mut large = LargeBodies::new(line, cache_bytes);
            {
                let disk = backend.disk.borrow();
                for (k, v) in &disk.entities {
                    let e = decode_entity(k, v).expect("the fake holds what it was given");
                    if large.is_large(e.data.len()) {
                        large.hold(e.content_hash, Header::of(&e));
                    } else {
                        small.put(e).unwrap();
                    }
                }
                for (p, h) in &disk.locations {
                    memory.set(p, Hash::from_bytes(h).unwrap());
                }
            }
            let flusher = WriteBehind::new(backend.clone(), exec.clone(), large);
            Self {
                pool,
                content: std::sync::Arc::new(IdbContentStore {
                    small,
                    flusher: flusher.clone(),
                }),
                locations: IdbLocationIndex {
                    memory,
                    flusher: flusher.clone(),
                },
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
            let line = self.flusher.0.borrow().large.line;
            let cache = self.flusher.0.borrow().large.cache.limit;
            Rig::open(self.backend.clone(), line, cache)
        }
    }
}

#[cfg(test)]
mod tests {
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
        Rig::open(Rc::new(FakeBackend::default()), 1024, 1 << 20)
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

    #[test]
    fn a_large_body_leaves_memory_once_on_disk_and_is_read_back() {
        let backend = Rc::new(FakeBackend::default());
        let mut r = Rig::open(backend, 1024, 0);
        let h = r.content.put(big(7)).unwrap();
        assert_eq!(
            r.flusher.health().resident_large_bytes,
            4096,
            "queued: the only copy"
        );
        r.checkpoint().unwrap();
        assert_eq!(
            r.flusher.health().resident_large_bytes,
            0,
            "a 0-byte cache keeps nothing"
        );
        let got = r.pool.run_until(r.content.load(&h)).unwrap().unwrap();
        assert_eq!(got.data, vec![7; 4096]);
        assert_eq!(r.backend.reads.get(), 1);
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

    /// ⛔ W-B2: R1 through the wrapper the peer installs. `NotifyingContentStore`
    /// answers a held hash from `has()` and never called `put`, so `touch` never
    /// ran: `seq` stood still, and the SDK's barrier reads an unmoved `seq` as
    /// *this dispatch wrote nothing* — saved, while the first copy's commit was
    /// failing. The row above drives `IdbContentStore` directly and cannot see it.
    #[test]
    fn a_dedup_put_through_the_peers_wrapper_waits_for_the_commit_that_holds_it() {
        let mut r = rig();
        r.backend
            .batch_faults
            .borrow_mut()
            .push_back(abort("UnknownError: x"));
        let store =
            crate::NotifyingContentStore::new(r.content.clone(), std::sync::Arc::new(|_| {}));
        let e = small(1);
        store.put(e.clone()).unwrap();
        let from = r.flusher.seq();
        store.put(e).unwrap();
        let to = r.flusher.seq();
        assert!(
            to > from,
            "a dedup put through the wrapper did not move seq: the barrier would say saved"
        );
        assert!(r.durable(to).is_err(), "never Ok before a commit holds it");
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
        let mut r = Rig::open(backend.clone(), 1024, 0);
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
        let mut r = Rig::open(backend.clone(), 1024, 0);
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
                let mut r = Rig::open(backend, 1024, 0);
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

    /// ⛔ W-B3: a refusal is charged to the work that made it. Two dispatches
    /// interleave on one executor; only one puts, and is refused. The SDK used
    /// to compare the store-wide count across each dispatch's await, which
    /// charged the other one too — and relabelled its own 500 as 507.
    #[test]
    fn a_refusal_is_charged_to_the_future_that_made_it_not_to_one_polled_beside_it() {
        let mut r = Rig::open(refusing_disk(100), 1024, 0);
        r.flusher.set_unsaved_limit(Some(LIMIT));
        let mut n = 0;
        while r.content.put(big(n)).is_ok() {
            r.pool.run_until_stalled();
            n += 1;
        }
        let before = r.flusher.health().unsaved_refused;
        let (gate_tx, gate_rx) = oneshot::channel::<()>();
        let (reader, reader_refused) = refusals_of(async move {
            let _ = gate_rx.await; // across the other's refusal
        });
        let content = r.content.clone();
        let (writer, writer_refused) = refusals_of(async move {
            assert!(matches!(content.put(big(200)), Err(StoreError::Full(_))));
            let _ = gate_tx.send(());
        });
        let spawner = r.pool.spawner();
        spawner.spawn_local(reader).unwrap();
        spawner.spawn_local(writer).unwrap();
        r.pool.run_until_stalled();
        assert_eq!(r.flusher.health().unsaved_refused, before + 1);
        assert_eq!(writer_refused.count(), 1, "the writer's own refusal");
        assert_eq!(
            reader_refused.count(),
            0,
            "a refusal made beside a dispatch was charged to it"
        );
    }

    #[test]
    fn with_no_bound_a_refusing_disk_holds_every_write_in_memory() {
        let mut r = Rig::open(refusing_disk(100), 1024, 0);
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
        let mut r = Rig::open(refusing_disk(100), 1024, 0);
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
        let mut r = Rig::open(Rc::new(FakeBackend::default()), 1024, 0);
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
        let mut r = Rig::open(Rc::new(FakeBackend::default()), 1024, 0);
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
        let mut r = Rig::open(refusing_disk(100), 1024, 0);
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
        let mut r = Rig::open(Rc::new(FakeBackend::default()), 1024, 0);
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

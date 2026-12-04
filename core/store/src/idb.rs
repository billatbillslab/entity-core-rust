//! IndexedDB-backed ContentStore and LocationIndex for WASM (main thread
//! or worker).
//!
//! Feature-gated behind `wasm-idb-persist`. Every read the sync traits make is
//! answered from memory, and the durable copy is IndexedDB, written behind:
//!
//! - OPFS ([`opfs`](crate::opfs)) flushes **synchronously** inside `put()`.
//! - IndexedDB on the main thread is **async-only** — you cannot block on it.
//!   So writes are **write-behind**: `put()` updates memory and *enqueues* the
//!   record; a background drain ([`WriteBehind`]) batches dirty records into
//!   one IDB transaction on a short debounce.
//!
//! # What is in memory — `DESIGN-2026-11-15-b`
//!
//! **A body over the large-body line ([`LARGE_BODY_BYTES`] by default) is not
//! kept in memory.** Its header (type and size) is; the body is read from
//! IndexedDB by [`ContentStore::load`], into a byte-bounded cache. A
//! synchronous `get` of a large body is answered while it is still queued for
//! write (it is the only copy, so it stays until it is on disk) and otherwise
//! **counted** as a `sync_large_gets` — served from the cache when it happens to
//! be there, and a `cold_misses` (`None`) when not. Gates assert the first is 0,
//! because whether the second fires depends on the cache, and a gate must not.
//! Everything else stays resident: small bodies, every header, every location.
//!
//! # Storage shape
//!
//! Database `{name}` (version 1, **unchanged byte for byte**, so a build from
//! before the header index opens it and finds everything — a rollback is safe):
//! - `entities` — key = 33-byte hash, value = `[type_len:u16 BE][type][data]`.
//! - `locations` — key = path string, value = 33-byte hash.
//!
//! Database [`index_db_name`]`(name)` (version 1), **derived** from the first:
//! - `headers` — key = hash, value = [`encode_index_record`]: type, size, and
//!   the body itself when it is small. Boot reads this instead of `entities`.
//!
//! The header index is a derived index, so it lives where it can be rebuilt,
//! not where it must commit atomically with what it derives from. What needs
//! atomicity — an entity and its location binding — still commits in one
//! transaction on `{name}`. **At every boot the index is reconciled against a
//! keys-only scan of `entities`**: a missing header is rebuilt from its body
//! (the one-time cutover for an existing profile is this, for every entity,
//! one small batch at a time), and a header whose entity is gone is dropped.
//! That one rule covers the first boot, an interrupted first boot, a crash
//! between the two transactions, and writes made by an older build.
//!
//! # Atomicity
//!
//! A single [`WriteBehind`] is shared by both stores, and each drain opens one
//! readwrite transaction spanning `entities` and `locations`, so a tree write
//! that touches an entity and its binding commits atomically, and a single
//! `checkpoint()` awaits durability of both. The header index is written after,
//! in its own transaction; its failure is retried and does not fail a checkpoint.
//!
//! # Send / Sync
//!
//! `JsValue` (and the `Rc`/`RefCell` interior state) is `!Send + !Sync`. WASM
//! single-threaded execution makes cross-thread access impossible, so we
//! `unsafe impl Send + Sync` to satisfy the trait bounds, exactly as OPFS does.

#![cfg(all(target_arch = "wasm32", feature = "wasm-idb-persist"))]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::rc::Rc;

use entity_entity::Entity;
use entity_hash::Hash;
use futures_channel::oneshot;
use gloo_timers::future::TimeoutFuture;
use thiserror::Error;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::spawn_local;
use web_sys::{
    IdbDatabase, IdbFactory, IdbObjectStore, IdbOpenDbRequest, IdbRequest, IdbTransaction,
    IdbTransactionMode,
};

use crate::{
    CasError, ContentStore, Header, LoadFuture, LocationEntry, LocationIndex, MemoryContentStore,
    MemoryLocationIndex, StoreError,
};

// ---------------------------------------------------------------------------
// Tunables
// ---------------------------------------------------------------------------

/// Object store holding entities (key = hash bytes).
const STORE_ENTITIES: &str = "entities";
/// Object store holding location bindings (key = path string).
const STORE_LOCATIONS: &str = "locations";
/// Object store holding the header index (key = hash bytes), in its own database.
const STORE_HEADERS: &str = "headers";

/// Debounce before an incidental (non-checkpoint) write is drained, in ms.
/// A burst of writes inside this window collapses into one transaction.
const DEBOUNCE_MS: u32 = 250;
// The retry delay after a failed flush backs off: `crate::flush_policy::retry_delay_ms`.

/// Bodies read per transaction while rebuilding missing headers at boot. The
/// memory a step costs is this many bodies, at most 2 MiB each for a chunk.
const REBUILD_BATCH: usize = 16;

/// Failed header-index writes in a row after which this session stops writing
/// the index. The index is derived: the next boot rebuilds whatever it lacks, so
/// giving up costs that boot some reads. Not giving up held every record written
/// since, in memory, retried for ever, and delayed the entity writes behind it.
const INDEX_GIVE_UP: u32 = 8;

/// How long boot waits for the header index to open before going on without it
/// (an open can queue behind another tab's `deleteDatabase`). Without the index
/// the store works as it did before it had one.
const INDEX_OPEN_TIMEOUT_MS: u32 = 10_000;

/// The cold-body cache's default bound (`DESIGN-2026-11-15-b` §4, a starting value).
pub const DEFAULT_CACHE_BYTES: u64 = 32 * 1024 * 1024;

/// The database that holds `name`'s header index. Deleting a store deletes both.
pub fn index_db_name(name: &str) -> String {
    format!("{name}-index")
}

/// How a store opened by [`IdbStore::open`] keeps bodies. Starting values, and
/// configuration until measurements settle them (the operator, 2026-11-15).
#[derive(Debug, Clone)]
pub struct IdbOptions {
    /// A body whose `data` is longer than this is kept on disk, not in memory.
    pub large_body_bytes: usize,
    /// The cold-body cache's bound, in bytes of `data`. 0 caches nothing.
    pub cache_bytes: u64,
}

impl Default for IdbOptions {
    fn default() -> Self {
        Self {
            large_body_bytes: LARGE_BODY_BYTES,
            cache_bytes: DEFAULT_CACHE_BYTES,
        }
    }
}

/// What [`set_index_progress_hook`] installs.
type ProgressHook = Box<dyn Fn(usize, usize)>;
/// What [`set_sync_large_get_hook`] installs.
type SyncLargeGetHook = Box<dyn Fn(&Header)>;

thread_local! {
    static DEFAULT_OPTIONS: RefCell<IdbOptions> = RefCell::new(IdbOptions::default());
    static INDEX_PROGRESS: RefCell<Option<ProgressHook>> = const { RefCell::new(None) };
    static SYNC_LARGE_GET: RefCell<Option<SyncLargeGetHook>> = const { RefCell::new(None) };
}

/// Called at once, with the entity's header, on every synchronous `get` of a
/// large body that is counted in `FlushHealth::sync_large_gets` — so a gate can
/// see the read itself, not a poll of a counter that a page load resets.
pub fn set_sync_large_get_hook(hook: impl Fn(&Header) + 'static) {
    SYNC_LARGE_GET.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
}

/// Set the options every later [`IdbStore::open`] uses. The app calls this
/// once at boot, before any peer is built, so the builders need not carry it.
pub fn set_default_options(options: IdbOptions) {
    DEFAULT_OPTIONS.with(|o| *o.borrow_mut() = options);
}

/// The options [`IdbStore::open`] uses now.
pub fn default_options() -> IdbOptions {
    DEFAULT_OPTIONS.with(|o| o.borrow().clone())
}

/// Called with `(done, total)` while a boot rebuilds missing headers — the
/// one-time cutover of an existing profile, which can take a while and must
/// say so. Not called when nothing is missing.
pub fn set_index_progress_hook(hook: impl Fn(usize, usize) + 'static) {
    INDEX_PROGRESS.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
}

fn report_index_progress(done: usize, total: usize) {
    INDEX_PROGRESS.with(|h| {
        if let Some(hook) = h.borrow().as_ref() {
            hook(done, total);
        }
    });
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

fn io(e: impl std::fmt::Debug) -> IdbError {
    IdbError::Io(format!("{e:?}"))
}

/// A browser failure as `"<Name>: <message>"`: the `DOMException`'s own name is
/// what a person, and `flush_policy::is_quota_error`, can act on. Never the
/// `Debug` of a `JsValue`, which carries the whole JS stack — 4 KB of it once
/// went into a banner (`B-153`).
fn js_failure(e: &JsValue) -> String {
    if let Some(d) = e.dyn_ref::<web_sys::DomException>() {
        return format!("{}: {}", d.name(), d.message());
    }
    if let Some(err) = e.dyn_ref::<js_sys::Error>() {
        return format!(
            "{}: {}",
            String::from(err.name()),
            String::from(err.message())
        );
    }
    e.as_string().unwrap_or_else(|| format!("{e:?}"))
}

fn js_io(e: JsValue) -> IdbError {
    IdbError::Io(js_failure(&e))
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
    /// kept large bodies on disk this was every one of them (`B-153`).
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
    /// Header-index writes not yet on disk (they ride behind the entity writes),
    /// and their bytes (a small body's record carries the body).
    pub index_pending: usize,
    pub index_pending_bytes: u64,
    /// The header index could not be opened or read, so this store keeps every
    /// body in memory, as before it had one. Correct, and unbounded.
    pub index_unavailable: bool,
    /// The header index stopped being written this session (it kept failing).
    /// Nothing is lost: large bodies are still on disk and read on demand, and
    /// the next boot rebuilds the index from the entities.
    pub index_stopped: bool,
    /// `load`s of a large body that found it missing, unreadable or corrupt on
    /// disk. Should be 0. A missing or corrupt one is forgotten, so fetching it
    /// again repairs it.
    pub disk_read_errors: u64,
}

pub use crate::LARGE_BODY_BYTES;

// ---------------------------------------------------------------------------
// Promise / event bridging helpers
// ---------------------------------------------------------------------------

/// Resolve `indexedDB` off the global scope (works on both window and worker
/// scopes — IndexedDB is exposed on both), avoiding a hard dep on either scope
/// type. Mirrors `opfs::resolve_directory`'s reflection approach.
fn get_factory() -> Result<IdbFactory, IdbError> {
    let global = js_sys::global();
    let idb = js_sys::Reflect::get(&global, &"indexedDB".into())
        .map_err(|e| IdbError::Unavailable(format!("no indexedDB: {e:?}")))?;
    if idb.is_undefined() || idb.is_null() {
        return Err(IdbError::Unavailable("indexedDB is null/undefined".into()));
    }
    idb.dyn_into::<IdbFactory>()
        .map_err(|_| IdbError::Unavailable("indexedDB is not an IDBFactory".into()))
}

/// A request's two handlers, owned by the future that awaits it, and taken off
/// the request when it drops — on every path out, including the future being
/// dropped mid-await. (`Closure::once_into_js` leaked the one of the two that
/// never fired, per request: harmless at boot, a leak per read once cold
/// bodies are read on demand — `AP95`'s other half.)
struct RequestWatch {
    req: IdbRequest,
    rx: oneshot::Receiver<Result<JsValue, String>>,
    _closures: [Closure<dyn FnMut(web_sys::Event)>; 2],
}

impl Drop for RequestWatch {
    fn drop(&mut self) {
        self.req.set_onsuccess(None);
        self.req.set_onerror(None);
    }
}

/// Attach to `req` NOW and return what to await. ⚠ Attach every request of a
/// transaction before awaiting any of them: an `async fn` attaches only when
/// first polled, and a request that completes before its handler is attached
/// never settles.
fn watch_request(req: &IdbRequest) -> RequestWatch {
    let (tx, rx) = oneshot::channel::<Result<JsValue, String>>();
    let tx = Rc::new(RefCell::new(Some(tx)));
    let (tx_ok, req_ok) = (tx.clone(), req.clone());
    let onsuccess = Closure::<dyn FnMut(web_sys::Event)>::new(move |_e: web_sys::Event| {
        if let Some(tx) = tx_ok.borrow_mut().take() {
            let _ = tx.send(Ok(req_ok.result().unwrap_or(JsValue::UNDEFINED)));
        }
    });
    let (tx_err, req_err) = (tx, req.clone());
    let onerror = Closure::<dyn FnMut(web_sys::Event)>::new(move |_e: web_sys::Event| {
        if let Some(tx) = tx_err.borrow_mut().take() {
            let why = match req_err.error() {
                Ok(Some(d)) => format!("{}: {}", d.name(), d.message()),
                _ => "IDBRequest error".to_string(),
            };
            let _ = tx.send(Err(why));
        }
    });
    req.set_onsuccess(Some(onsuccess.as_ref().unchecked_ref()));
    req.set_onerror(Some(onerror.as_ref().unchecked_ref()));
    RequestWatch {
        req: req.clone(),
        rx,
        _closures: [onsuccess, onerror],
    }
}

impl RequestWatch {
    async fn wait(mut self) -> Result<JsValue, IdbError> {
        let outcome = (&mut self.rx).await;
        drop(self);
        match outcome {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(why)) => Err(IdbError::Io(why)),
            Err(_canceled) => Err(IdbError::Io(
                "IDBRequest ended without success or error".into(),
            )),
        }
    }
}

/// Await one request's `success` (its `result`) or `error`.
async fn await_request(req: &IdbRequest) -> Result<JsValue, IdbError> {
    watch_request(req).wait().await
}

/// `"QuotaExceededError: <message> (<what>)"` when the transaction carries an
/// error, else `what` alone.
fn txn_failure(what: &str, txn: &IdbTransaction) -> String {
    match txn.error() {
        Some(e) => format!("{}: {} ({what})", e.name(), e.message()),
        None => what.to_string(),
    }
}

/// The three handlers of one transaction, owned by the call that awaits it.
/// Dropping it takes them off the transaction FIRST, on every path out —
/// including this future being dropped mid-await — so a late event can never
/// call a freed closure.
struct TxnHandlers {
    txn: IdbTransaction,
    _closures: [Closure<dyn FnMut(web_sys::Event)>; 3],
}

impl Drop for TxnHandlers {
    fn drop(&mut self) {
        self.txn.set_oncomplete(None);
        self.txn.set_onerror(None);
        self.txn.set_onabort(None);
    }
}

/// Await an `IDBTransaction`'s `complete` (Ok) or `abort` (Err). A transaction
/// is durable once `complete` fires.
async fn await_txn(txn: &IdbTransaction) -> Result<(), IdbError> {
    // ⛔⛔ **Not `Closure::once_into_js` for `error`** (`B-153`, measured
    // 2026-11-15 under a real quota). Every failed REQUEST's `error` event
    // bubbles to the transaction, so a flush of 85 puts that hits the quota
    // calls the transaction's `onerror` dozens of times. A once-closure invoked
    // again throws *"closure invoked recursively or after being dropped"*, and
    // the double destroy that follows corrupted wasm-bindgen's closure table and
    // then the heap: the next `malloc` trapped *index out of bounds* and the
    // instance died with ~15 000 traps.
    //
    // So, as the spec has it: `error` may fire any number of times and only
    // RECORDS the first cause (it is on the request then — the transaction's
    // own `error` is set only when it aborts); the transaction ends in exactly
    // one of `complete` or `abort`, and only those two settle. The closures
    // belong to this call and are taken off the transaction before they drop,
    // so nothing is left for a late event to call, and nothing leaks (the
    // once-closures leaked the two of three that never fired, per flush).
    let (tx, rx) = oneshot::channel::<Result<(), String>>();
    let tx = Rc::new(RefCell::new(Some(tx)));
    let cause: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));

    let tx_ok = tx.clone();
    let oncomplete = Closure::<dyn FnMut(web_sys::Event)>::new(move |_e: web_sys::Event| {
        if let Some(tx) = tx_ok.borrow_mut().take() {
            let _ = tx.send(Ok(()));
        }
    });
    let cause_err = cause.clone();
    let onerror = Closure::<dyn FnMut(web_sys::Event)>::new(move |e: web_sys::Event| {
        let mut first = cause_err.borrow_mut();
        if first.is_none() {
            *first = e
                .target()
                .and_then(|t| t.dyn_into::<IdbRequest>().ok())
                .and_then(|r| r.error().ok().flatten())
                .map(|d| format!("{}: {}", d.name(), d.message()));
        }
    });
    let (tx_abort, cause_abort, txn_abort) = (tx.clone(), cause.clone(), txn.clone());
    let onabort = Closure::<dyn FnMut(web_sys::Event)>::new(move |_e: web_sys::Event| {
        if let Some(tx) = tx_abort.borrow_mut().take() {
            let why = cause_abort
                .borrow()
                .clone()
                .unwrap_or_else(|| txn_failure("IDBTransaction abort", &txn_abort));
            let _ = tx.send(Err(why));
        }
    });
    txn.set_oncomplete(Some(oncomplete.as_ref().unchecked_ref()));
    txn.set_onerror(Some(onerror.as_ref().unchecked_ref()));
    txn.set_onabort(Some(onabort.as_ref().unchecked_ref()));
    let handlers = TxnHandlers {
        txn: txn.clone(),
        _closures: [oncomplete, onerror, onabort],
    };

    let outcome = rx.await;
    drop(handlers);
    match outcome {
        Ok(Ok(())) => Ok(()),
        Ok(Err(why)) => Err(IdbError::Io(why)),
        Err(_canceled) => Err(IdbError::Io(
            "IDBTransaction ended without complete or abort".into(),
        )),
    }
}

/// Open (or create) the database `name` at version 1 and ensure each of
/// `stores` exists. Async because IDB `open` is request-based.
///
/// ⛔ **Both databases stay at version 1.** A version bump would make a build
/// from before it — a rollback slot, `?build=` — fail its open with
/// `VersionError` and boot the profile as empty and unsaved. New object stores
/// go in a new database instead (`index_db_name`).
async fn open_db(name: &str, stores: &'static [&'static str]) -> Result<IdbDatabase, IdbError> {
    let factory = get_factory()?;
    let req: IdbOpenDbRequest = factory.open_with_u32(name, 1).map_err(io)?;

    // `upgradeneeded` fires on a fresh database. Owned and taken off the request
    // after the open settles, so a never-fired handler is freed, not leaked.
    let req_upg = req.clone();
    let onupgrade = Closure::<dyn FnMut(web_sys::Event)>::new(move |_e: web_sys::Event| {
        if let Ok(result) = req_upg.result() {
            if let Ok(db) = result.dyn_into::<IdbDatabase>() {
                let names = db.object_store_names();
                for store in stores {
                    if !names.contains(store) {
                        // A failure here is non-fatal: the open still succeeds,
                        // and the first transaction on the store reports it.
                        let _ = db.create_object_store(store);
                    }
                }
            }
        }
    });
    req.set_onupgradeneeded(Some(onupgrade.as_ref().unchecked_ref()));
    let result = await_request(&req).await;
    req.set_onupgradeneeded(None);
    drop(onupgrade);
    let db: IdbDatabase = result?
        .dyn_into()
        .map_err(|_| IdbError::Io("open did not yield an IDBDatabase".into()))?;

    // versionchange guard (multi-tab deadlock prevention). If another tab
    // opens this database at a HIGHER version, the browser fires `versionchange`
    // on our open connection, and keeping it open BLOCKS that tab's upgrade
    // indefinitely (Chromium #242115). Nothing here bumps the version (above),
    // so this is for a future schema; closing is the cheap, correct guard. One
    // per connection, alive as long as it is: `once_into_js` is the right shape.
    let db_for_close = db.clone();
    let onversionchange = Closure::once_into_js(move |_e: web_sys::IdbVersionChangeEvent| {
        tracing::warn!(
            "IDB versionchange — another tab is upgrading the schema; closing this \
             connection so its upgrade can proceed (avoids a cross-tab deadlock)"
        );
        db_for_close.close();
    });
    db.set_onversionchange(Some(onversionchange.unchecked_ref()));

    Ok(db)
}

// ---------------------------------------------------------------------------
// Record value encoding (object-store-as-KV)
// ---------------------------------------------------------------------------

/// `entities` value: `[type_len:u16 BE][type utf-8][data]`. The key *is* the
/// 33-byte content hash, so the hash is not repeated in the value.
fn encode_entity_value(entity: &Entity) -> Vec<u8> {
    let type_bytes = entity.entity_type.as_bytes();
    let mut v = Vec::with_capacity(2 + type_bytes.len() + entity.data.len());
    v.extend_from_slice(&(type_bytes.len() as u16).to_be_bytes());
    v.extend_from_slice(type_bytes);
    v.extend_from_slice(&entity.data);
    v
}

fn decode_entity(key: &[u8], value: &[u8]) -> Result<Entity, IdbError> {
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

/// Header-index value, version 1:
/// `[ver=1:u8][flags:u8][size:u64 BE][type_len:u16 BE][type][body if INLINE]`.
/// `size` is `data.len()`; `FLAG_INLINE` says the body follows, which it does
/// exactly when the entity is small, so a boot reads no small body from
/// `entities`. An unknown version is rebuilt from the entity, never trusted.
const INDEX_RECORD_V1: u8 = 1;
const FLAG_INLINE: u8 = 1;

fn encode_index_record(entity: &Entity, inline: bool) -> Vec<u8> {
    let type_bytes = entity.entity_type.as_bytes();
    let body = if inline { entity.data.as_slice() } else { &[] };
    let mut v = Vec::with_capacity(12 + type_bytes.len() + body.len());
    v.push(INDEX_RECORD_V1);
    v.push(if inline { FLAG_INLINE } else { 0 });
    v.extend_from_slice(&(entity.data.len() as u64).to_be_bytes());
    v.extend_from_slice(&(type_bytes.len() as u16).to_be_bytes());
    v.extend_from_slice(type_bytes);
    v.extend_from_slice(body);
    v
}

/// A decoded header-index record: the header, and the body when it was inline.
struct IndexRecord {
    header: Header,
    body: Option<Vec<u8>>,
}

fn decode_index_record(value: &[u8]) -> Result<IndexRecord, IdbError> {
    let short = || IdbError::Decode("index record truncated".into());
    if value.first() != Some(&INDEX_RECORD_V1) {
        return Err(IdbError::Decode(format!(
            "index record version {:?}",
            value.first()
        )));
    }
    let flags = *value.get(1).ok_or_else(short)?;
    let size = u64::from_be_bytes(value.get(2..10).ok_or_else(short)?.try_into().unwrap());
    let type_len =
        u16::from_be_bytes(value.get(10..12).ok_or_else(short)?.try_into().unwrap()) as usize;
    let type_end = 12 + type_len;
    let entity_type = std::str::from_utf8(value.get(12..type_end).ok_or_else(short)?)
        .map_err(|e| IdbError::Decode(format!("index entity_type utf-8: {e}")))?
        .to_string();
    let body = if flags & FLAG_INLINE != 0 {
        let body = value[type_end..].to_vec();
        if body.len() as u64 != size {
            return Err(IdbError::Decode("index inline body length".into()));
        }
        Some(body)
    } else {
        None
    };
    Ok(IndexRecord {
        header: Header { entity_type, size },
        body,
    })
}

// ---------------------------------------------------------------------------
// Large bodies — on disk, read on demand, a bounded cache
// ---------------------------------------------------------------------------

/// A byte-bounded least-recently-used cache of large bodies.
struct ByteLru {
    limit: u64,
    bytes: u64,
    tick: u64,
    entries: BTreeMap<Hash, (Entity, u64)>,
    order: BTreeMap<u64, Hash>,
    evictions: u64,
}

impl ByteLru {
    fn new(limit: u64) -> Self {
        Self {
            limit,
            bytes: 0,
            tick: 0,
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
            evictions: 0,
        }
    }

    fn get(&mut self, hash: &Hash) -> Option<Entity> {
        let (entity, at) = self.entries.get_mut(hash)?;
        self.order.remove(at);
        self.tick += 1;
        *at = self.tick;
        self.order.insert(self.tick, *hash);
        Some(entity.clone())
    }

    /// Keep `entity`, evicting the least recently used until it fits. A body
    /// larger than the whole bound is not kept at all.
    fn insert(&mut self, entity: Entity) {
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

    fn remove(&mut self, hash: &Hash) {
        if let Some((gone, at)) = self.entries.remove(hash) {
            self.order.remove(&at);
            self.bytes -= gone.data.len() as u64;
        }
    }
}

/// Everything the store knows about its large bodies. In `Inner`, because the
/// flush that makes a queued body durable is what lets it leave memory.
struct LargeBodies {
    /// Above this many bytes of `data` an entity is large. `usize::MAX` when the
    /// header index is unavailable: then nothing is large and all is resident.
    line: usize,
    /// The header of every held large entity.
    headers: BTreeMap<Hash, Header>,
    held_bytes: u64,
    /// Written, not yet durable: **the only copy**, so it stays until flushed.
    queued: BTreeMap<Hash, Entity>,
    queued_bytes: u64,
    cache: ByteLru,
    cache_hits: u64,
    disk_reads: u64,
    sync_large_gets: u64,
    cold_misses: u64,
    disk_read_errors: u64,
}

impl LargeBodies {
    fn new(line: usize, cache_bytes: u64) -> Self {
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
        }
    }

    fn is_large(&self, data_len: usize) -> bool {
        data_len > self.line
    }

    fn hold(&mut self, hash: Hash, header: Header) {
        self.held_bytes += header.size;
        if let Some(old) = self.headers.insert(hash, header) {
            self.held_bytes -= old.size;
        }
    }

    /// Forget `hash` entirely. True if it was held.
    fn forget(&mut self, hash: &Hash) -> bool {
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
    fn flushed(&mut self, hash: &Hash) {
        if let Some(e) = self.queued.remove(hash) {
            self.queued_bytes -= e.data.len() as u64;
            self.cache.insert(e);
        }
    }

    fn in_memory_bytes(&self) -> u64 {
        self.queued_bytes + self.cache.bytes
    }
}

// ---------------------------------------------------------------------------
// WriteBehind — the batched async drainer + checkpoint, shared by both stores
// ---------------------------------------------------------------------------

/// A pending mutation for a single key: either a put (with the encoded value)
/// or a delete. Coalesced last-write-wins per key.
enum Op {
    Put(Vec<u8>),
    Delete,
}

/// Interior state behind a single `RefCell`. Single-threaded WASM means all
/// access is uncontended; borrows are never held across an `.await`.
struct Inner {
    db: IdbDatabase,
    /// The header-index database; `None` when it could not be opened, and then
    /// nothing is large (`LargeBodies::line`) and nothing is indexed.
    index_db: Option<IdbDatabase>,
    /// Coalesced dirty header-index records, keyed by hash bytes. Written after
    /// the batch they describe, in their own transaction.
    index: BTreeMap<Vec<u8>, Op>,
    /// Failed header-index writes in a row (0 after a success).
    index_failures: u32,
    /// The index stopped being written this session (`INDEX_GIVE_UP`, or its
    /// writes failed at boot). `index_db` is `None` then, and the line is not.
    index_stopped: bool,
    /// Large bodies: headers, the queued ones, the cache, the counters.
    large: LargeBodies,
    /// Coalesced dirty entities, keyed by hash bytes.
    entities: BTreeMap<Vec<u8>, Op>,
    /// Coalesced dirty locations, keyed by path.
    locations: BTreeMap<String, Op>,
    /// Monotonically increasing enqueue counter — the checkpoint target axis.
    seq: u64,
    /// Highest `seq` durably committed.
    flushed_seq: u64,
    /// True while the drain pump is running (serializes drains).
    draining: bool,
    /// True while a debounce timer is pending (avoid scheduling duplicates).
    debounce_pending: bool,
    /// Most recent flush error (cleared on the next success).
    last_error: Option<String>,
    /// Checkpoint waiters: `(target_seq, sender)`. Resolved Ok when
    /// `flushed_seq >= target_seq`, or Err if the covering flush failed.
    waiters: Vec<(u64, oneshot::Sender<Result<(), String>>)>,
    /// Failed flushes in a row (0 after a success).
    consecutive_failures: u32,
    /// A failure since the last success was the storage quota. Sticky until a
    /// flush succeeds, because the retries after one fail differently: measured
    /// 2026-11-15 (Firefox, a real quota), the attempt after a quota abort throws
    /// `InvalidStateError` (*"a database that did not allow mutations"*) and the
    /// one after that reaches the quota again, on the same connection. Reading
    /// only the last error turned *the disk is full* into *saving failed* every
    /// other retry. (A reopen-on-failure was built and REMOVED the same day: with
    /// it neutered, `make save-full-probe` still recovered.)
    quota_seen: bool,
    /// Bytes of SMALL entity bodies held in memory (large ones: `large`). Kept
    /// here because this is the one handle the app already holds
    /// (`idb_checkpoint`).
    resident_bytes: u64,
    /// Of those, in bodies over [`LARGE_BODY_BYTES`] — nonzero only when the
    /// header index is unavailable and every body is resident.
    resident_large_bytes: u64,
}

impl Inner {
    fn pending_bytes(&self) -> u64 {
        let op = |o: &Op| match o {
            Op::Put(v) => v.len() as u64,
            Op::Delete => 0,
        };
        self.entities.values().map(op).sum::<u64>() + self.locations.values().map(op).sum::<u64>()
    }

    fn pending_count(&self) -> usize {
        self.entities.len() + self.locations.len()
    }

    /// Resolve every waiter whose target is now durable.
    fn resolve_durable(&mut self) {
        let flushed = self.flushed_seq;
        let mut i = 0;
        while i < self.waiters.len() {
            if self.waiters[i].0 <= flushed {
                let (_, tx) = self.waiters.swap_remove(i);
                let _ = tx.send(Ok(()));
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
            if self.waiters[i].0 <= covered_seq {
                let (_, tx) = self.waiters.swap_remove(i);
                let _ = tx.send(Err(err.to_string()));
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
pub struct WriteBehind(Rc<RefCell<Inner>>);

// Re-exported public alias: the checkpoint *handle* callers reach for. Same
// type as `WriteBehind`; the alias names its role at the SDK/app boundary.
pub type IdbCheckpoint = WriteBehind;

// SAFETY: WASM is single-threaded. `Rc`/`RefCell`/`JsValue` are `!Send + !Sync`
// to prevent cross-thread access in mixed-target code, but on
// wasm32-unknown-unknown there is no other thread. Mirrors `opfs.rs`.
unsafe impl Send for WriteBehind {}
unsafe impl Sync for WriteBehind {}

impl WriteBehind {
    fn new(db: IdbDatabase, index_db: Option<IdbDatabase>, large: LargeBodies) -> Self {
        Self(Rc::new(RefCell::new(Inner {
            db,
            index_db,
            index: BTreeMap::new(),
            index_failures: 0,
            index_stopped: false,
            large,
            entities: BTreeMap::new(),
            locations: BTreeMap::new(),
            seq: 0,
            flushed_seq: 0,
            draining: false,
            debounce_pending: false,
            last_error: None,
            waiters: Vec::new(),
            consecutive_failures: 0,
            quota_seen: false,
            resident_bytes: 0,
            resident_large_bytes: 0,
        })))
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
            index_pending: inner.index.len(),
            index_pending_bytes: inner
                .index
                .values()
                .map(|o| match o {
                    Op::Put(v) => v.len() as u64,
                    Op::Delete => 0,
                })
                .sum(),
            index_unavailable: inner.large.line == usize::MAX,
            index_stopped: inner.index_stopped,
            disk_read_errors: inner.large.disk_read_errors,
        }
    }

    /// ★ Await durability of every write enqueued before this call.
    ///
    /// Forces an immediate drain (bypassing the debounce) and resolves only once
    /// the covering IDB transaction has committed. This is what identity /
    /// destructive ops (create-peer, **delete-peer**, config commit) call before
    /// acknowledging — so delete durability does not depend on the debounce
    /// timer. Returns the flush error if the covering transaction failed.
    pub async fn checkpoint(&self) -> Result<(), IdbError> {
        let rx = {
            let mut inner = self.0.borrow_mut();
            // Fast path: everything already durable.
            if inner.pending_count() == 0 && inner.seq == inner.flushed_seq {
                return Ok(());
            }
            let target = inner.seq;
            let (tx, rx) = oneshot::channel();
            inner.waiters.push((target, tx));
            rx
        };
        // Kick an immediate drain (no debounce wait).
        self.kick_drain();
        match rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(IdbError::Io(e)),
            Err(_canceled) => Err(IdbError::Io("checkpoint dropped before flush".into())),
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

    /// `record` is the header-index value; it is dropped when there is no index.
    fn enqueue_entity_put(&self, key: Vec<u8>, value: Vec<u8>, record: Vec<u8>) {
        {
            let mut inner = self.0.borrow_mut();
            inner.seq += 1;
            if inner.index_db.is_some() {
                inner.index.insert(key.clone(), Op::Put(record));
            }
            inner.entities.insert(key, Op::Put(value));
        }
        self.schedule_debounced();
    }

    fn enqueue_entity_delete(&self, key: Vec<u8>) {
        {
            let mut inner = self.0.borrow_mut();
            inner.seq += 1;
            if inner.index_db.is_some() {
                inner.index.insert(key.clone(), Op::Delete);
            }
            inner.entities.insert(key, Op::Delete);
        }
        self.schedule_debounced();
    }

    fn enqueue_location_put(&self, path: String, hash_bytes: Vec<u8>) {
        {
            let mut inner = self.0.borrow_mut();
            inner.seq += 1;
            inner.locations.insert(path, Op::Put(hash_bytes));
        }
        self.schedule_debounced();
    }

    fn enqueue_location_delete(&self, path: String) {
        {
            let mut inner = self.0.borrow_mut();
            inner.seq += 1;
            inner.locations.insert(path, Op::Delete);
        }
        self.schedule_debounced();
    }

    /// Schedule a debounced drain if no timer is already pending.
    fn schedule_debounced(&self) {
        {
            let mut inner = self.0.borrow_mut();
            if inner.debounce_pending {
                return;
            }
            inner.debounce_pending = true;
        }
        let me = self.clone();
        spawn_local(async move {
            TimeoutFuture::new(DEBOUNCE_MS).await;
            me.0.borrow_mut().debounce_pending = false;
            me.drain_pump().await;
        });
    }

    /// Kick an immediate (non-debounced) drain.
    fn kick_drain(&self) {
        let me = self.clone();
        spawn_local(async move {
            me.drain_pump().await;
        });
    }

    /// The single drain pump. Serialized by the `draining` flag so concurrent
    /// kicks (a debounce timer + a checkpoint) collapse into one runner that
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
            inner.draining = true;
        }

        loop {
            // Snapshot a batch (take the dirty maps; record the seq it covers).
            let (entities, locations, index, covered) = {
                let mut inner = self.0.borrow_mut();
                if inner.entities.is_empty() && inner.locations.is_empty() && inner.index.is_empty()
                {
                    // Nothing to write — resolve any already-durable waiters and stop.
                    inner.resolve_durable();
                    inner.draining = false;
                    return;
                }
                let entities = std::mem::take(&mut inner.entities);
                let locations = std::mem::take(&mut inner.locations);
                let index = std::mem::take(&mut inner.index);
                let covered = inner.seq;
                (entities, locations, index, covered)
            };

            match self.write_batch(&entities, &locations).await {
                Ok(()) => {
                    {
                        let mut inner = self.0.borrow_mut();
                        // A large body written in this batch is on disk now, and may
                        // leave memory — unless it was written AGAIN during the
                        // transaction, which queued it again: then it waits for that.
                        for (key, op) in &entities {
                            if matches!(op, Op::Put(_)) && !inner.entities.contains_key(key) {
                                if let Ok(hash) = Hash::from_bytes(key) {
                                    inner.large.flushed(&hash);
                                }
                            }
                        }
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
                    // The header index, after what it describes. Its failure is
                    // retried here and repaired at the next boot regardless, so
                    // it fails no checkpoint — but a checkpoint resolves only
                    // after it has been TRIED, so *checkpointed* means everything
                    // this store wrote, and a write made after the checkpoint
                    // resolves is debounced, not swept into this pump's next loop.
                    if !index.is_empty() {
                        if let Err(e) = self.write_index(&index).await {
                            let mut inner = self.0.borrow_mut();
                            inner.index_failures = inner.index_failures.saturating_add(1);
                            let failures = inner.index_failures;
                            if failures >= INDEX_GIVE_UP {
                                tracing::error!(
                                    error = %e,
                                    failures,
                                    "idb header index: stopped writing it this session — the \
                                     entities are on disk and large bodies are still read from \
                                     there; the next boot rebuilds the index"
                                );
                                inner.index_db = None;
                                inner.index.clear();
                                inner.index_stopped = true;
                            } else {
                                restore(&mut inner.index, index);
                                if failures == 1 {
                                    tracing::warn!(
                                        error = %e,
                                        "idb header index write failed — the entities are on \
                                         disk; the index is retried, and rebuilt at boot if it \
                                         never lands"
                                    );
                                }
                            }
                            inner.resolve_durable();
                            // ⛔ Entity writes do not wait for the index: if any
                            // arrived meanwhile, loop now (the index is retried with
                            // them). Only when the index alone is left is it backed off.
                            if !inner.entities.is_empty()
                                || !inner.locations.is_empty()
                                || inner.index.is_empty()
                            {
                                continue;
                            }
                            let delay = crate::flush_policy::retry_delay_ms(failures);
                            inner.draining = false;
                            drop(inner);
                            let me = self.clone();
                            spawn_local(async move {
                                TimeoutFuture::new(delay).await;
                                me.drain_pump().await;
                            });
                            return;
                        }
                        self.0.borrow_mut().index_failures = 0;
                    }
                    self.0.borrow_mut().resolve_durable();
                    // Loop again to flush anything enqueued during the txn.
                }
                Err(e) => {
                    let msg = e.to_string();
                    let mut inner = self.0.borrow_mut();
                    // Restore taken records, but never clobber a newer write that
                    // landed for the same key during the failed transaction.
                    restore(&mut inner.entities, entities);
                    restore(&mut inner.locations, locations);
                    restore(&mut inner.index, index);
                    // A new cause is news; the same one again is an echo.
                    let cause_changed = inner.last_error.as_deref() != Some(msg.as_str());
                    inner.last_error = Some(msg.clone());
                    inner.consecutive_failures = inner.consecutive_failures.saturating_add(1);
                    inner.quota_seen |= crate::flush_policy::is_quota_error(&msg);
                    inner.fail_covered(covered, &msg);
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
                    let me = self.clone();
                    spawn_local(async move {
                        TimeoutFuture::new(delay).await;
                        me.drain_pump().await;
                    });
                    return;
                }
            }
        }
    }

    /// Open one readwrite transaction spanning both stores, apply every op, and
    /// await the transaction's `complete`. Atomic across entities + locations.
    async fn write_batch(
        &self,
        entities: &BTreeMap<Vec<u8>, Op>,
        locations: &BTreeMap<String, Op>,
    ) -> Result<(), IdbError> {
        // Clone the db handle out so we don't hold the RefCell borrow across .await.
        let db = self.0.borrow().db.clone();

        let store_names = js_sys::Array::of2(&STORE_ENTITIES.into(), &STORE_LOCATIONS.into());
        let txn = db
            .transaction_with_str_sequence_and_mode(&store_names, IdbTransactionMode::Readwrite)
            .map_err(js_io)?;
        // ⚠ A request can throw SYNCHRONOUSLY partway through (measured: the
        // attempt after a quota abort throws `InvalidStateError`). Returning
        // then would leave the requests already issued to auto-commit — a
        // partial batch, against this function's atomicity. Abort first.
        let issue = || -> Result<(), IdbError> {
            let es: IdbObjectStore = txn.object_store(STORE_ENTITIES).map_err(js_io)?;
            let ls: IdbObjectStore = txn.object_store(STORE_LOCATIONS).map_err(js_io)?;

            for (key, op) in entities {
                let key_js: JsValue = js_sys::Uint8Array::from(key.as_slice()).into();
                match op {
                    Op::Put(value) => {
                        let val_js: JsValue = js_sys::Uint8Array::from(value.as_slice()).into();
                        es.put_with_key(&val_js, &key_js).map_err(js_io)?;
                    }
                    Op::Delete => {
                        es.delete(&key_js).map_err(js_io)?;
                    }
                }
            }
            for (path, op) in locations {
                let key_js = JsValue::from_str(path);
                match op {
                    Op::Put(value) => {
                        let val_js: JsValue = js_sys::Uint8Array::from(value.as_slice()).into();
                        ls.put_with_key(&val_js, &key_js).map_err(js_io)?;
                    }
                    Op::Delete => {
                        ls.delete(&key_js).map_err(js_io)?;
                    }
                }
            }

            Ok(())
        };
        if let Err(e) = issue() {
            let _ = txn.abort();
            return Err(e);
        }

        await_txn(&txn).await
    }

    /// One readwrite transaction on the header index, every op, awaited.
    async fn write_index(&self, index: &BTreeMap<Vec<u8>, Op>) -> Result<(), IdbError> {
        let Some(db) = self.0.borrow().index_db.clone() else {
            return Ok(());
        };
        #[cfg(feature = "testing")]
        testing::index_write_fault()?;
        let txn = db
            .transaction_with_str_and_mode(STORE_HEADERS, IdbTransactionMode::Readwrite)
            .map_err(js_io)?;
        let issue = || -> Result<(), IdbError> {
            let hs: IdbObjectStore = txn.object_store(STORE_HEADERS).map_err(js_io)?;
            for (key, op) in index {
                let key_js: JsValue = js_sys::Uint8Array::from(key.as_slice()).into();
                match op {
                    Op::Put(value) => {
                        let val_js: JsValue = js_sys::Uint8Array::from(value.as_slice()).into();
                        hs.put_with_key(&val_js, &key_js).map_err(js_io)?;
                    }
                    Op::Delete => {
                        hs.delete(&key_js).map_err(js_io)?;
                    }
                }
            }
            Ok(())
        };
        if let Err(e) = issue() {
            let _ = txn.abort();
            return Err(e);
        }
        await_txn(&txn).await
    }
}

/// Re-insert `taken` records that failed to flush, without overwriting a newer
/// write for the same key that arrived during the failed transaction.
fn restore<K: Ord>(current: &mut BTreeMap<K, Op>, taken: BTreeMap<K, Op>) {
    for (k, op) in taken {
        current.entry(k).or_insert(op);
    }
}

// ---------------------------------------------------------------------------
// IdbStore — factory holding both stores + the shared flusher
// ---------------------------------------------------------------------------

/// What one boot found and did to the header index. Logged, and kept for the
/// tests that pin the reconcile.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootReport {
    /// Header records read and kept.
    pub headers_read: usize,
    /// Entities with no usable header, whose header was rebuilt from the body:
    /// every entity on the first boot of an existing profile.
    pub headers_built: usize,
    /// Headers whose entity was gone (removed by a build without the index, or
    /// a crash between the two writes), dropped.
    pub orphans_removed: usize,
    /// The index could not be opened or read: every body was read into memory
    /// instead.
    pub index_unavailable: bool,
    /// The index was read, but writing it failed (a full disk on the cutover):
    /// what was read is used, and the index is not written this session.
    pub index_stopped: bool,
}

/// Factory that opens the IDB databases, replays them into memory, and exposes
/// the two backing stores plus the shared checkpoint handle. Mirrors
/// `OpfsStore`'s shape so it drops into the existing builder seam.
pub struct IdbStore {
    content_store: IdbContentStore,
    location_index: IdbLocationIndex,
    checkpoint: IdbCheckpoint,
    report: BootReport,
}

impl IdbStore {
    /// [`open_with`](Self::open_with) the options set by [`set_default_options`].
    pub async fn open(name: &str) -> Result<Self, IdbError> {
        Self::open_with(name, default_options()).await
    }

    /// Open the IDB database `name` and its header index, reconcile the index
    /// against the entities, and return the sync-facing stores. Async because
    /// IDB `open` + the initial scan are request-based — exactly like
    /// `OpfsStore::open(root).await`.
    ///
    /// Multiple `IdbStore` instances in one origin SHOULD use distinct database
    /// `name`s; concurrent writers to the same database race (last-writer-wins)
    /// and should be gated by the app's single-writer lock (the same Web Lock
    /// that gates the OPFS worker).
    pub async fn open_with(name: &str, options: IdbOptions) -> Result<Self, IdbError> {
        let db = open_db(name, &[STORE_ENTITIES, STORE_LOCATIONS]).await?;
        let index_open = with_timeout(
            open_db(&index_db_name(name), &[STORE_HEADERS]),
            INDEX_OPEN_TIMEOUT_MS,
        )
        .await
        .unwrap_or_else(|| Err(IdbError::Io("timed out".into())));
        let mut index_db = match index_open {
            Ok(d) => Some(d),
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "idb: the header index would not open — every body is kept in memory \
                     this session, as before the index existed"
                );
                None
            }
        };

        // ⛔ The index is DERIVED: nothing about it may fail the open, because a
        // failed open boots the profile empty and unsaved. A failure READING it
        // falls back to every body in memory, as before it existed; a failure
        // WRITING it (a full disk on the cutover) keeps what was read and stops
        // writing it this session (`reconcile`).
        let mut small = MemoryContentStore::new();
        let location_memory = MemoryLocationIndex::new();
        let mut report = BootReport::default();
        let mut index_stopped = false;
        let mut reconciled = None;
        if let Some(index) = &index_db {
            let mut large = LargeBodies::new(options.large_body_bytes, options.cache_bytes);
            match reconcile(&db, index, &small, &mut large, &mut report).await {
                Ok((resident, writes_failed)) => {
                    index_stopped = writes_failed;
                    reconciled = Some((large, resident));
                }
                Err(e) => tracing::error!(
                    error = %e,
                    "idb: the header index could not be read — every body is kept in memory \
                     this session, as before the index existed"
                ),
            }
        }
        let (large, resident) = match reconciled {
            Some(r) => r,
            None => {
                index_db = None;
                small = MemoryContentStore::new();
                report = BootReport {
                    index_unavailable: true,
                    ..BootReport::default()
                };
                let large = LargeBodies::new(usize::MAX, options.cache_bytes);
                (large, replay_all_entities(&db, &small).await?)
            }
        };
        report.index_stopped = index_stopped;
        if index_stopped {
            index_db = None;
        }
        replay_locations(&db, &location_memory).await?;
        tracing::info!(
            ?report,
            small = small.len(),
            large = large.headers.len(),
            large_bytes = large.held_bytes,
            "idb open"
        );

        let checkpoint = WriteBehind::new(db, index_db, large);
        {
            let mut inner = checkpoint.0.borrow_mut();
            inner.index_stopped = index_stopped;
            inner.resident_bytes = resident.0;
            inner.resident_large_bytes = resident.1;
        }
        let content_store = IdbContentStore {
            small,
            flusher: checkpoint.clone(),
        };
        let location_index = IdbLocationIndex {
            memory: location_memory,
            flusher: checkpoint.clone(),
        };

        Ok(Self {
            content_store,
            location_index,
            checkpoint,
            report,
        })
    }

    /// The shared checkpoint handle. Grab this **before** `into_parts()` (which
    /// consumes `self`); the peer builder retains it to surface `checkpoint()`.
    pub fn checkpoint(&self) -> IdbCheckpoint {
        self.checkpoint.clone()
    }

    /// What this open found and did to the header index.
    pub fn boot_report(&self) -> BootReport {
        self.report.clone()
    }

    /// Consume into the two sync stores. The factory only exists to coordinate
    /// the async open + replay.
    pub fn into_parts(self) -> (IdbContentStore, IdbLocationIndex) {
        (self.content_store, self.location_index)
    }
}

/// The bytes a resident body counts for: `2 + type + data`, the stored value.
fn stored_len(entity: &Entity) -> u64 {
    (2 + entity.entity_type.len() + entity.data.len()) as u64
}

/// Read the header index, check it against the keys of `entities`, rebuild
/// what is missing and drop what is orphaned. Small bodies come back resident
/// (inline in their header); large ones as a header only. Returns the resident
/// bytes `(all, large)`. **Reads no large body except to rebuild its header.**
async fn reconcile(
    db: &IdbDatabase,
    index: &IdbDatabase,
    small: &MemoryContentStore,
    large: &mut LargeBodies,
    report: &mut BootReport,
) -> Result<((u64, u64), bool), IdbError> {
    let mut resident = 0u64;
    // A failed index WRITE is not a failed boot: what was read stays correct in
    // memory, and the next boot redoes what did not land. After one, stop trying.
    let mut writes_failed = false;

    // The keys `entities` holds: the ground truth. Keys only — 33 bytes each.
    let txn = db.transaction_with_str(STORE_ENTITIES).map_err(io)?;
    let es = txn.object_store(STORE_ENTITIES).map_err(io)?;
    let keys = js_sys::Array::from(&await_request(&es.get_all_keys().map_err(io)?).await?);
    let mut unindexed: BTreeSet<Vec<u8>> = (0..keys.length())
        .map(|i| js_sys::Uint8Array::new(&keys.get(i)).to_vec())
        .collect();

    // The index, both requests attached before either is awaited.
    let txn = index.transaction_with_str(STORE_HEADERS).map_err(io)?;
    let hs = txn.object_store(STORE_HEADERS).map_err(io)?;
    let keys_watch = watch_request(&hs.get_all_keys().map_err(io)?);
    let values_watch = watch_request(&hs.get_all().map_err(io)?);
    let ikeys = js_sys::Array::from(&keys_watch.wait().await?);
    let ivalues = js_sys::Array::from(&values_watch.wait().await?);

    let mut orphans: Vec<Vec<u8>> = Vec::new();
    for i in 0..ikeys.length() {
        let key = js_sys::Uint8Array::new(&ikeys.get(i)).to_vec();
        if !unindexed.remove(&key) {
            orphans.push(key);
            continue;
        }
        let record = decode_index_record(&js_sys::Uint8Array::new(&ivalues.get(i)).to_vec());
        let Ok(hash) = Hash::from_bytes(&key) else {
            orphans.push(key);
            continue;
        };
        match record {
            // A record is usable when it carries its body exactly when the
            // entity is small under THIS line — the line is configuration and
            // can move between boots.
            Ok(IndexRecord { header, body })
                if body.is_some() != large.is_large(header.size as usize) =>
            {
                match body {
                    Some(data) => {
                        let entity = Entity {
                            entity_type: header.entity_type,
                            data,
                            content_hash: hash,
                        };
                        resident += stored_len(&entity);
                        let _ = small.put(entity);
                    }
                    None => large.hold(hash, header),
                }
                report.headers_read += 1;
            }
            // Stale for this line, undecodable, or a version we do not know:
            // rebuilt from the entity, never trusted.
            _ => {
                unindexed.insert(key);
            }
        }
    }

    if !orphans.is_empty() {
        let ops = orphans.iter().map(|k| (k.as_slice(), None));
        note_boot_index_write(&mut writes_failed, write_index_ops(index, ops).await);
        report.orphans_removed = orphans.len();
    }

    // Rebuild every missing header from its body, a batch at a time, so the
    // memory a step costs is REBUILD_BATCH bodies however large the profile.
    let missing: Vec<Vec<u8>> = unindexed.into_iter().collect();
    let total = missing.len();
    if total > 0 {
        tracing::info!(total, "idb: building the header index");
        report_index_progress(0, total);
    }
    for (n, batch) in missing.chunks(REBUILD_BATCH).enumerate() {
        let txn = db.transaction_with_str(STORE_ENTITIES).map_err(io)?;
        let es = txn.object_store(STORE_ENTITIES).map_err(io)?;
        let mut watches = Vec::with_capacity(batch.len());
        for key in batch {
            let key_js: JsValue = js_sys::Uint8Array::from(key.as_slice()).into();
            watches.push(watch_request(&es.get(&key_js).map_err(io)?));
        }
        let mut records: Vec<(&[u8], Option<Vec<u8>>)> = Vec::with_capacity(batch.len());
        for (key, watch) in batch.iter().zip(watches) {
            let value = watch.wait().await?;
            if value.is_undefined() {
                continue; // removed since the key scan: nothing to index
            }
            let entity = match decode_entity(key, &js_sys::Uint8Array::new(&value).to_vec()) {
                Ok(e) => e,
                Err(e) => {
                    tracing::warn!(error = %e, "idb entities record decode failed, skipping");
                    continue;
                }
            };
            let inline = !large.is_large(entity.data.len());
            if !writes_failed {
                records.push((key.as_slice(), Some(encode_index_record(&entity, inline))));
            }
            if inline {
                resident += stored_len(&entity);
                let _ = small.put(entity);
            } else {
                large.hold(entity.content_hash, Header::of(&entity));
            }
            report.headers_built += 1;
        }
        if !records.is_empty() {
            let result = write_index_ops(index, records.into_iter()).await;
            note_boot_index_write(&mut writes_failed, result);
        }
        report_index_progress(((n + 1) * REBUILD_BATCH).min(total), total);
    }

    Ok(((resident, 0), writes_failed))
}

/// A failed index WRITE at boot is not a failed boot: what was read stays correct
/// in memory, and the next boot redoes what did not land. After one, stop trying.
fn note_boot_index_write(failed: &mut bool, result: Result<(), IdbError>) {
    if let Err(e) = result {
        if !*failed {
            tracing::error!(
                error = %e,
                "idb: writing the header index failed at boot — going on without writing \
                 it this session; the next boot rebuilds it"
            );
        }
        *failed = true;
    }
}

/// `fut`, or `None` if `ms` pass first. (Dropping an IDB open mid-flight frees its
/// handlers — `RequestWatch` — and leaves the connection to the GC.)
async fn with_timeout<T>(fut: impl Future<Output = T>, ms: u32) -> Option<T> {
    let mut fut = Box::pin(fut);
    let mut timer = TimeoutFuture::new(ms);
    std::future::poll_fn(move |cx| {
        if let std::task::Poll::Ready(v) = fut.as_mut().poll(cx) {
            return std::task::Poll::Ready(Some(v));
        }
        if std::pin::Pin::new(&mut timer).poll(cx).is_ready() {
            return std::task::Poll::Ready(None);
        }
        std::task::Poll::Pending
    })
    .await
}

/// One readwrite transaction on the header index: `Some(value)` puts, `None` deletes.
async fn write_index_ops<'k>(
    index: &IdbDatabase,
    ops: impl Iterator<Item = (&'k [u8], Option<Vec<u8>>)>,
) -> Result<(), IdbError> {
    #[cfg(feature = "testing")]
    testing::index_write_fault()?;
    let txn = index
        .transaction_with_str_and_mode(STORE_HEADERS, IdbTransactionMode::Readwrite)
        .map_err(js_io)?;
    let hs = txn.object_store(STORE_HEADERS).map_err(js_io)?;
    for (key, value) in ops {
        let key_js: JsValue = js_sys::Uint8Array::from(key).into();
        let issued = match value {
            Some(v) => hs.put_with_key(&js_sys::Uint8Array::from(v.as_slice()).into(), &key_js),
            None => hs.delete(&key_js),
        };
        if let Err(e) = issued {
            let _ = txn.abort();
            return Err(js_io(e));
        }
    }
    await_txn(&txn).await
}

/// Every body into memory, as the store did before the header index: the
/// fallback when the index will not open. Returns resident bytes `(all, large)`.
async fn replay_all_entities(
    db: &IdbDatabase,
    content: &MemoryContentStore,
) -> Result<(u64, u64), IdbError> {
    let (mut resident, mut large) = (0u64, 0u64);
    let txn = db.transaction_with_str(STORE_ENTITIES).map_err(io)?;
    let es = txn.object_store(STORE_ENTITIES).map_err(io)?;
    let keys_watch = watch_request(&es.get_all_keys().map_err(io)?);
    let values_watch = watch_request(&es.get_all().map_err(io)?);
    let keys = js_sys::Array::from(&keys_watch.wait().await?);
    let values = js_sys::Array::from(&values_watch.wait().await?);
    for i in 0..keys.length() {
        let key = js_sys::Uint8Array::new(&keys.get(i)).to_vec();
        let value = js_sys::Uint8Array::new(&values.get(i)).to_vec();
        match decode_entity(&key, &value) {
            Ok(entity) => {
                resident += value.len() as u64;
                if value.len() > LARGE_BODY_BYTES {
                    large += value.len() as u64;
                }
                let _ = content.put(entity);
            }
            Err(e) => {
                tracing::warn!(error = %e, "idb entities record decode failed, skipping");
            }
        }
    }
    Ok((resident, large))
}

/// Every location binding into memory (`getAll` + `getAllKeys`; 33 bytes each).
async fn replay_locations(
    db: &IdbDatabase,
    locations: &MemoryLocationIndex,
) -> Result<(), IdbError> {
    let txn = db.transaction_with_str(STORE_LOCATIONS).map_err(io)?;
    let ls = txn.object_store(STORE_LOCATIONS).map_err(io)?;
    let keys_watch = watch_request(&ls.get_all_keys().map_err(io)?);
    let values_watch = watch_request(&ls.get_all().map_err(io)?);
    let keys = js_sys::Array::from(&keys_watch.wait().await?);
    let values = js_sys::Array::from(&values_watch.wait().await?);
    for i in 0..keys.length() {
        let path = match keys.get(i).as_string() {
            Some(p) => p,
            None => {
                tracing::warn!("idb locations key is not a string, skipping");
                continue;
            }
        };
        let hash_bytes = js_sys::Uint8Array::new(&values.get(i)).to_vec();
        match Hash::from_bytes(&hash_bytes) {
            Ok(hash) => locations.set(&path, hash),
            Err(e) => tracing::warn!(error = %e, path = %path, "idb location hash decode failed"),
        }
    }
    Ok(())
}

/// What one read of `entities` found. `Err` is the read failing (the database
/// is unreachable); `Absent` and `Corrupt` are what is on disk.
enum DiskBody {
    Found(Entity),
    Absent,
    Corrupt(IdbError),
}

/// One large body from `entities`.
async fn read_entity(db: &IdbDatabase, hash: &Hash) -> Result<DiskBody, IdbError> {
    let key = hash.to_bytes();
    let txn = db.transaction_with_str(STORE_ENTITIES).map_err(js_io)?;
    let es = txn.object_store(STORE_ENTITIES).map_err(js_io)?;
    let key_js: JsValue = js_sys::Uint8Array::from(key.as_slice()).into();
    let value = await_request(&es.get(&key_js).map_err(js_io)?).await?;
    if value.is_undefined() {
        return Ok(DiskBody::Absent);
    }
    Ok(
        match decode_entity(&key, &js_sys::Uint8Array::new(&value).to_vec()) {
            Ok(e) => DiskBody::Found(e),
            Err(e) => DiskBody::Corrupt(e),
        },
    )
}

// ---------------------------------------------------------------------------
// IdbContentStore
// ---------------------------------------------------------------------------

/// `ContentStore` whose small bodies are resident, whose large bodies are read
/// on demand (`load`), and whose writes go to memory then the shared
/// write-behind flusher.
pub struct IdbContentStore {
    /// Small bodies, every one: a synchronous `get` of one is always answered.
    small: MemoryContentStore,
    /// The flusher, which also holds the large bodies' state (`Inner::large`).
    flusher: WriteBehind,
}

// SAFETY: see `WriteBehind` — single-threaded WASM.
unsafe impl Send for IdbContentStore {}
unsafe impl Sync for IdbContentStore {}

/// Say a cold miss out loud, but not once per frame: the first ten, then every
/// hundredth. The entity type names who asked.
fn log_sync_large_get(n: u64, header: &Header, answered: bool) {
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
        let (large, indexed) = {
            let mut inner = self.flusher.0.borrow_mut();
            let indexed = inner.index_db.is_some();
            if !inner.large.is_large(entity.data.len()) {
                if self.small.has(&hash) {
                    // Content-addressed: the same hash is the same bytes, already
                    // queued or on disk. (The kernel re-seeds every core type at
                    // every boot: ~750 identical writes queued per load.)
                    return Ok(hash);
                }
                (false, indexed)
            } else if inner.large.headers.contains_key(&hash) {
                // Content-addressed: the same hash is the same bytes, already
                // queued or already on disk. Nothing to write.
                return Ok(hash);
            } else {
                inner.large.hold(hash, Header::of(&entity));
                (true, indexed)
            }
        };
        let value = encode_entity_value(&entity);
        let record = if indexed {
            encode_index_record(&entity, !large)
        } else {
            Vec::new()
        };
        if large {
            let mut inner = self.flusher.0.borrow_mut();
            inner.large.queued_bytes += entity.data.len() as u64;
            inner.large.queued.insert(hash, entity);
        } else {
            let before = self.small.len();
            self.small.put(entity)?;
            if self.small.len() > before {
                self.flusher.note_resident(value.len(), true);
            }
        }
        self.flusher.enqueue_entity_put(key, value, record);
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
            return Box::pin(std::future::ready(Some(e)));
        }
        let db = {
            let mut inner = self.flusher.0.borrow_mut();
            let large = &mut inner.large;
            if !large.headers.contains_key(hash) {
                return Box::pin(std::future::ready(None));
            }
            if let Some(e) = large.queued.get(hash) {
                return Box::pin(std::future::ready(Some(e.clone())));
            }
            if let Some(e) = large.cache.get(hash) {
                large.cache_hits += 1;
                return Box::pin(std::future::ready(Some(e)));
            }
            large.disk_reads += 1;
            inner.db.clone()
        };
        let flusher = self.flusher.clone();
        Box::pin(read_large(db, *hash, flusher))
    }

    fn remove(&self, hash: &Hash) -> bool {
        let size = self.small.body_len(hash);
        let existed = if self.small.remove(hash) {
            if let Some(n) = size {
                self.flusher.note_resident(n, false);
            }
            true
        } else {
            self.flusher.0.borrow_mut().large.forget(hash)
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

/// The cold half of `load`: one read from `entities`, into the cache if the
/// entity is still held when it lands.
///
/// ⛔ A body this store says it holds and cannot produce is COUNTED
/// (`disk_read_errors`), never only logged. One that is missing or corrupt on
/// disk is also forgotten — header and disk record — so `has` stops claiming it
/// and fetching it again repairs it (a `put` of a held hash writes nothing). A
/// read that failed is not forgotten: the body may be fine, and the next `load`
/// tries again.
async fn read_large(db: IdbDatabase, hash: Hash, flusher: WriteBehind) -> Option<Entity> {
    let read = read_entity(&db, &hash).await;
    let mut inner = flusher.0.borrow_mut();
    // Written again while this read was in flight: the queued copy is the answer
    // (and is not ours to cache or to forget).
    if let Some(e) = inner.large.queued.get(&hash) {
        return Some(e.clone());
    }
    match read {
        Ok(DiskBody::Found(entity)) => {
            if inner.large.headers.contains_key(&hash) {
                inner.large.cache.insert(entity.clone());
            }
            Some(entity)
        }
        Ok(lost) => {
            if !inner.large.headers.contains_key(&hash) {
                return None; // removed while the read was in flight
            }
            inner.large.disk_read_errors += 1;
            match &lost {
                DiskBody::Corrupt(e) => {
                    tracing::error!(%hash, error = %e, "idb: a large body is corrupt on disk — forgotten, so fetching it again repairs it")
                }
                _ => {
                    tracing::error!(%hash, "idb: a large entity has a header and no body on disk — forgotten, so fetching it again repairs it")
                }
            }
            inner.large.forget(&hash);
            drop(inner);
            flusher.enqueue_entity_delete(hash.to_bytes());
            None
        }
        Err(e) => {
            inner.large.disk_read_errors += 1;
            tracing::error!(%hash, error = %e, "idb: reading a large body failed");
            None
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
    memory: MemoryLocationIndex,
    flusher: WriteBehind,
}

// SAFETY: see `WriteBehind` — single-threaded WASM.
unsafe impl Send for IdbLocationIndex {}
unsafe impl Sync for IdbLocationIndex {}

impl LocationIndex for IdbLocationIndex {
    /// A same-hash set writes nothing: memory is what is on disk or queued for
    /// it (a failed flush keeps its records queued), so it is already there.
    fn set(&self, path: &str, hash: Hash) {
        if self.memory.get(path) == Some(hash) {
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

/// What a build from before the header index does to a profile — write and
/// delete in `entities` alone — and a profile that has never been indexed. For
/// the browser tests that pin the reconcile; never in a shipped build.
#[cfg(feature = "testing")]
pub mod testing {
    use super::*;

    thread_local! {
        static FAIL_INDEX_WRITES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Make every header-index write fail (a full disk, a dead connection) until
    /// set back. Entity writes are untouched.
    pub fn fail_index_writes(on: bool) {
        FAIL_INDEX_WRITES.with(|f| f.set(on));
    }

    pub(super) fn index_write_fault() -> Result<(), IdbError> {
        if FAIL_INDEX_WRITES.with(|f| f.get()) {
            return Err(IdbError::Io(
                "QuotaExceededError: injected by a test".into(),
            ));
        }
        Ok(())
    }

    /// An index database that opens and has no `headers` store, so every read
    /// of it fails (`NotFoundError`).
    pub async fn break_index(name: &str) -> Result<(), IdbError> {
        let req = get_factory()?
            .delete_database(&index_db_name(name))
            .map_err(js_io)?;
        await_request(&req).await?;
        open_db(&index_db_name(name), &[]).await?.close();
        Ok(())
    }

    async fn on_entities(
        name: &str,
        op: impl FnOnce(&IdbObjectStore) -> Result<IdbRequest, JsValue>,
    ) -> Result<(), IdbError> {
        let db = open_db(name, &[STORE_ENTITIES, STORE_LOCATIONS]).await?;
        let txn = db
            .transaction_with_str_and_mode(STORE_ENTITIES, IdbTransactionMode::Readwrite)
            .map_err(js_io)?;
        op(&txn.object_store(STORE_ENTITIES).map_err(js_io)?).map_err(js_io)?;
        let done = await_txn(&txn).await;
        db.close();
        done
    }

    /// An older build's `put`: the entity, and no header.
    pub async fn put_entity_without_index(name: &str, entity: &Entity) -> Result<(), IdbError> {
        let key: JsValue =
            js_sys::Uint8Array::from(entity.content_hash.to_bytes().as_slice()).into();
        let value: JsValue =
            js_sys::Uint8Array::from(encode_entity_value(entity).as_slice()).into();
        on_entities(name, |es| es.put_with_key(&value, &key)).await
    }

    /// An older build's `remove`: the entity goes, its header stays.
    pub async fn delete_entity_without_index(name: &str, hash: &Hash) -> Result<(), IdbError> {
        let key: JsValue = js_sys::Uint8Array::from(hash.to_bytes().as_slice()).into();
        on_entities(name, |es| es.delete(&key)).await
    }

    /// A profile written before the index existed: every header gone.
    pub async fn clear_index(name: &str) -> Result<(), IdbError> {
        let db = open_db(&index_db_name(name), &[STORE_HEADERS]).await?;
        let txn = db
            .transaction_with_str_and_mode(STORE_HEADERS, IdbTransactionMode::Readwrite)
            .map_err(js_io)?;
        txn.object_store(STORE_HEADERS)
            .map_err(js_io)?
            .clear()
            .map_err(js_io)?;
        let done = await_txn(&txn).await;
        db.close();
        done
    }
}

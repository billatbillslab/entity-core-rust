//! IndexedDB-backed ContentStore and LocationIndex for WASM (main thread
//! or worker).
//!
//! Feature-gated behind `wasm-idb-persist`. Every read the sync traits make is
//! answered from memory, and the durable copy is IndexedDB, written behind:
//!
//! - OPFS ([`opfs`](crate::opfs)) flushes **synchronously** inside `put()`.
//! - IndexedDB on the main thread is **async-only** — you cannot block on it.
//!   So writes are **write-behind**: `put()` updates memory and *enqueues* the
//!   record; a drain ([`WriteBehind`]) commits what is queued in one IDB
//!   transaction, `durability: "strict"`, and what is queued meanwhile is the
//!   next one (group commit). **Nothing is "saved" until
//!   [`WriteBehind::durable_through`] says so** (`DESIGN-2026-11-16-b` §1b).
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
//! # Storage shape — version 2 (`DESIGN-2026-11-16-b` §2)
//!
//! One database, `{name}`, at [`IDB_VERSION`]:
//! - `entities` — key = 33-byte hash, value = `[type_len:u16 BE][type][data]`.
//! - `locations` — key = path string, value = 33-byte hash.
//! - `headers` — key = hash, value = [`encode_index_record`]: type, size, and
//!   the body itself when it is small. Boot reads this instead of `entities`.
//!
//! **Every batch is one transaction over all three**, so a header is on disk
//! iff its entity is. Version 1 kept `headers` in a second database
//! ([`index_db_name`]) written in a second transaction, and a crash between
//! the two left one without the other (`B-153` H4). The upgrade carries the
//! v1 records across — read **before** the upgrade opens, because an upgrade
//! transaction cannot await another database (§4, measured §8 q3: 0.2–0.6 s
//! where a scan of every entity is 1.1–40.6 s) — then deletes the v1 database.
//!
//! **At every boot the headers are checked against a keys-only scan of
//! `entities`**: a missing or unusable header is rebuilt from its body, an
//! orphan is dropped, and a small body's inline copy that does not re-hash to
//! its key is never served — its header is rebuilt from `entities` (§11 R2,
//! §8 q8: ~45 ms per 20 MiB). That covers the entities a v1 profile had no
//! header record for, and damage.
//!
//! ⛔ A build that reads only version 1 cannot open this (`VersionError`). The
//! build before this one asks [`stored_version`] first and refuses visibly
//! (`entity-browser-rust` `DESIGN-2026-11-16-b` §12 step 5).
//!
//! # Atomicity
//!
//! A single [`WriteBehind`] is shared by both stores, and each drain opens one
//! readwrite transaction spanning `entities`, `locations` and `headers`, so a
//! tree write that touches an entity and its binding commits atomically, and a
//! single `checkpoint()` awaits durability of all of it.
//!
//! # Send / Sync
//!
//! `JsValue` (and the `Rc`/`RefCell` interior state) is `!Send + !Sync`. WASM
//! single-threaded execution makes cross-thread access impossible, so we
//! `unsafe impl Send + Sync` to satisfy the trait bounds, exactly as OPFS does.

#![cfg(all(target_arch = "wasm32", feature = "wasm-idb-persist"))]

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::future::Future;
use std::rc::Rc;

use entity_entity::Entity;
use entity_hash::Hash;
use futures_channel::oneshot;
use gloo_timers::future::TimeoutFuture;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::spawn_local;
use web_sys::{
    IdbDatabase, IdbFactory, IdbObjectStore, IdbOpenDbRequest, IdbRequest, IdbTransaction,
    IdbTransactionMode,
};

use crate::{ContentStore, Header, LocationIndex, MemoryContentStore, MemoryLocationIndex};

use crate::write_behind::{
    decode_entity, encode_index_header, encode_index_record, entity_value_prefix, io, rehashes,
    BatchView, DiskBody, LargeBodies, LocalFuture, Op, FLAG_INLINE, INDEX_RECORD_V1,
};
pub use crate::write_behind::{
    refusals_of, set_sync_large_get_hook, FlushHealth, IdbCheckpoint, IdbContentStore, IdbError,
    IdbLocationIndex, InScope, Refusals, WriteBehind,
};

// ---------------------------------------------------------------------------
// Tunables
// ---------------------------------------------------------------------------

/// Object store holding entities (key = hash bytes).
const STORE_ENTITIES: &str = "entities";
/// Object store holding location bindings (key = path string).
const STORE_LOCATIONS: &str = "locations";
/// Object store holding each entity's header (key = hash bytes).
const STORE_HEADERS: &str = "headers";
/// Every store of a version-2 database.
const STORES: [&str; 3] = [STORE_ENTITIES, STORE_LOCATIONS, STORE_HEADERS];

/// Bodies read per transaction while rebuilding missing headers at boot. The
/// memory a step costs is this many bodies, at most 2 MiB each for a chunk.
const REBUILD_BATCH: usize = 16;

/// How long an upgrade waits for the v1 header database to be deleted. A tab of
/// an older build that holds it open blocks the delete; it then happens when
/// that tab closes, and nothing reads the database meanwhile.
const V1_INDEX_DELETE_WAIT_MS: u32 = 2_000;

/// The cold-body cache's default bound (`DESIGN-2026-11-15-b` §4, a starting value).
pub const DEFAULT_CACHE_BYTES: u64 = 32 * 1024 * 1024;

/// The **version 1** database that held `name`'s headers. Version 2 reads it
/// once, in the upgrade, and deletes it; a profile deleted by name should
/// delete it too, in case an upgrade's delete was still blocked.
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
    /// The bound on bytes held in memory waiting for the disk
    /// ([`WriteBehind::set_unsaved_limit`]). `None`, the default: unbounded.
    pub unsaved_limit_bytes: Option<u64>,
}

impl Default for IdbOptions {
    fn default() -> Self {
        Self {
            large_body_bytes: LARGE_BODY_BYTES,
            cache_bytes: DEFAULT_CACHE_BYTES,
            unsaved_limit_bytes: None,
        }
    }
}

/// What [`set_index_progress_hook`] installs.
type ProgressHook = Box<dyn Fn(usize, usize)>;

thread_local! {
    static DEFAULT_OPTIONS: RefCell<IdbOptions> = RefCell::new(IdbOptions::default());
    static INDEX_PROGRESS: RefCell<Option<ProgressHook>> = const { RefCell::new(None) };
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

/// Called with `(done, total)` while a boot rebuilds missing headers — for a
/// v1 profile, the entities its header database had no record for — which can
/// take a while and must say so. Not called when nothing is missing.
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

use crate::js_error::js_failure;

fn js_io(e: JsValue) -> IdbError {
    IdbError::Io(js_failure(&e))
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
///
/// ⛔ **The handlers are attached when this is CALLED, not when it is first
/// polled** — so a commit handed through `Backend::begin_batch` cannot miss its
/// `complete` however late it is awaited (`memory/peers-arms-and-storage`).
fn await_txn(txn: &IdbTransaction) -> impl Future<Output = Result<(), IdbError>> + 'static {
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
        let this = e
            .target()
            .and_then(|t| t.dyn_into::<IdbRequest>().ok())
            .and_then(|r| r.error().ok().flatten())
            .map(|d| format!("{}: {}", d.name(), d.message()));
        // The first real cause: an `AbortError` is what the abort itself fires
        // at every pending request, and gives way to one that names why.
        *first = crate::flush_policy::abort_cause(first.take(), this);
    });
    let (tx_abort, cause_abort, txn_abort) = (tx.clone(), cause.clone(), txn.clone());
    let onabort = Closure::<dyn FnMut(web_sys::Event)>::new(move |_e: web_sys::Event| {
        if let Some(tx) = tx_abort.borrow_mut().take() {
            let own = txn_abort
                .error()
                .map(|e| format!("{}: {} (IDBTransaction abort)", e.name(), e.message()));
            let why = crate::flush_policy::abort_cause(cause_abort.borrow().clone(), own)
                .unwrap_or_else(|| "IDBTransaction abort".to_string());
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

    async move {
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
}

/// The IndexedDB version this build reads and writes: **2**, one database
/// (module doc). A database at a higher version was written by a newer build;
/// opening it fails with `VersionError` — ask [`stored_version`] first and
/// refuse visibly rather than boot empty (`entity-browser-rust`
/// `DESIGN-2026-11-16-b` §4, gate 12).
pub const IDB_VERSION: u32 = 2;

/// One stored record as JS values: `(key, value)`.
type Records = Vec<(JsValue, JsValue)>;

/// Open `name` **without** a version, so an existing database is never
/// upgraded and a missing one is not created (its creation is aborted, and an
/// aborted creation leaves nothing behind). `None` when there is no such
/// database.
async fn open_existing(name: &str) -> Result<Option<IdbDatabase>, IdbError> {
    let factory = get_factory()?;
    let req: IdbOpenDbRequest = factory.open(name).map_err(io)?;
    let created = Rc::new(std::cell::Cell::new(false));
    let (req_upg, created_upg) = (req.clone(), created.clone());
    let onupgrade = Closure::<dyn FnMut(web_sys::Event)>::new(move |_e: web_sys::Event| {
        created_upg.set(true);
        if let Some(txn) = req_upg.transaction() {
            let _ = txn.abort();
        }
    });
    req.set_onupgradeneeded(Some(onupgrade.as_ref().unchecked_ref()));
    let result = await_request(&req).await;
    req.set_onupgradeneeded(None);
    drop(onupgrade);
    if created.get() {
        return Ok(None);
    }
    let db: IdbDatabase = result?
        .dyn_into()
        .map_err(|_| IdbError::Io("open did not yield an IDBDatabase".into()))?;
    Ok(Some(db))
}

/// The version the database `name` is stored at, **changing nothing**:
/// `None` when there is no such database.
pub async fn stored_version(name: &str) -> Result<Option<u32>, IdbError> {
    Ok(open_existing(name).await?.map(|db| {
        let version = db.version() as u32;
        db.close();
        version
    }))
}

/// Every record of a v1 profile's header database, read before the upgrade
/// opens (§4). Empty when it is missing or has no `headers` store. ⚠ Held in
/// memory whole — inline small bodies included, ~20 MiB for a 20 000-entity
/// profile (§8 q3); batch it if a profile is ever much larger.
async fn read_v1_headers(name: &str) -> Result<Records, IdbError> {
    let Some(db) = open_existing(&index_db_name(name)).await? else {
        return Ok(Vec::new());
    };
    let read = async {
        if !db.object_store_names().contains(STORE_HEADERS) {
            return Ok(Vec::new());
        }
        let txn = db.transaction_with_str(STORE_HEADERS).map_err(js_io)?;
        let hs = txn.object_store(STORE_HEADERS).map_err(js_io)?;
        let keys_watch = watch_request(&hs.get_all_keys().map_err(js_io)?);
        let values_watch = watch_request(&hs.get_all().map_err(js_io)?);
        let keys = js_sys::Array::from(&keys_watch.wait().await?);
        let values = js_sys::Array::from(&values_watch.wait().await?);
        Ok((0..keys.length())
            .map(|i| (keys.get(i), values.get(i)))
            .collect())
    };
    let records = read.await;
    db.close();
    records
}

/// Open (or create) `name` at `version` and ensure each of `stores` exists;
/// on an upgrade from version 1, `carried` is written into `headers` inside
/// the upgrade transaction. Returns the version it was stored at before (0
/// for a new database).
async fn open_at(
    name: &str,
    version: u32,
    stores: &'static [&'static str],
    carried: Records,
) -> Result<(IdbDatabase, u32), IdbError> {
    let factory = get_factory()?;
    let req: IdbOpenDbRequest = factory.open_with_u32(name, version).map_err(io)?;

    // `upgradeneeded` fires on a new database and on an upgrade. Owned and taken
    // off the request after the open settles, so a never-fired handler is freed.
    let old_version = Rc::new(std::cell::Cell::new(version));
    let carried = RefCell::new(Some(carried));
    let (req_upg, old_upg) = (req.clone(), old_version.clone());
    let onupgrade = Closure::<dyn FnMut(web_sys::IdbVersionChangeEvent)>::new(
        move |e: web_sys::IdbVersionChangeEvent| {
            old_upg.set(e.old_version() as u32);
            let Ok(db) = req_upg.result().and_then(|r| r.dyn_into::<IdbDatabase>()) else {
                return;
            };
            let names = db.object_store_names();
            for store in stores {
                if !names.contains(store) {
                    // A failure here is non-fatal: the open still succeeds,
                    // and the first transaction on the store reports it.
                    let _ = db.create_object_store(store);
                }
            }
            // ⛔ The carried headers are derived: one that fails to write is
            // rebuilt by the boot's check, so nothing here may abort the upgrade.
            let records = carried.borrow_mut().take().unwrap_or_default();
            if records.is_empty() {
                return;
            }
            if let Some(hs) = req_upg
                .transaction()
                .and_then(|t| t.object_store(STORE_HEADERS).ok())
            {
                for (key, value) in &records {
                    let _ = hs.put_with_key(value, key);
                }
            }
            // What a quota abort of the carry does: the whole upgrade aborts.
            #[cfg(feature = "testing")]
            if testing::upgrade_carry_fault() {
                if let Some(t) = req_upg.transaction() {
                    let _ = t.abort();
                }
            }
        },
    );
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
    // indefinitely (Chromium #242115; §8 q3). One per connection, alive as long
    // as it is: `once_into_js` is the right shape.
    let db_for_close = db.clone();
    let onversionchange = Closure::once_into_js(move |_e: web_sys::IdbVersionChangeEvent| {
        tracing::warn!(
            "IDB versionchange — another tab is upgrading the schema; closing this \
             connection so its upgrade can proceed (avoids a cross-tab deadlock)"
        );
        db_for_close.close();
    });
    db.set_onversionchange(Some(onversionchange.unchecked_ref()));

    Ok((db, old_version.get()))
}

/// Open `name` at [`IDB_VERSION`], upgrading a version-1 profile (module doc).
/// Returns the database and how many v1 header records it carried.
async fn open_db(name: &str) -> Result<(IdbDatabase, usize), IdbError> {
    // Only a v1 profile has headers to carry; asking changes nothing (§4).
    let carried = match stored_version(name).await {
        Ok(Some(1)) => read_v1_headers(name).await.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "idb: the v1 headers could not be read — rebuilding them from the entities");
            Vec::new()
        }),
        _ => Vec::new(),
    };
    let count = carried.len();
    // ⛔ The carry writes the v1 headers inside the upgrade, so for a moment
    // they are on disk twice; a disk that held them once can refuse the
    // upgrade (a quota abort undoes it all, and leaves v1 as it was). They are
    // derived — the boot's check rebuilds what is missing — so the upgrade is
    // tried again carrying nothing, rather than failing every boot (W-B4).
    let (db, was, count) = match open_at(name, IDB_VERSION, &STORES, carried).await {
        Ok((db, was)) => (db, was, count),
        Err(e) if count > 0 => {
            tracing::warn!(error = %e, carried = count, "idb: the upgrade could not carry the v1 headers — upgrading without them; the boot rebuilds them");
            let (db, was) = open_at(name, IDB_VERSION, &STORES, Vec::new()).await?;
            (db, was, 0)
        }
        Err(e) => return Err(e),
    };
    if was == 1 {
        tracing::info!(
            carried = count,
            "idb: upgraded a version 1 profile to one database"
        );
        let delete = async {
            let req = get_factory()?
                .delete_database(&index_db_name(name))
                .map_err(js_io)?;
            await_request(&req).await
        };
        match with_timeout(delete, V1_INDEX_DELETE_WAIT_MS).await {
            Some(Ok(_)) => {}
            Some(Err(e)) => tracing::warn!(error = %e, "idb: the v1 header database was not deleted"),
            None => tracing::warn!("idb: deleting the v1 header database is blocked by another tab; it goes when that tab closes"),
        }
    }
    Ok((db, if was == 1 { count } else { 0 }))
}

// ---------------------------------------------------------------------------
// Record value encoding (object-store-as-KV)
// ---------------------------------------------------------------------------

/// [`encode_entity_value`](crate::write_behind::encode_entity_value), written straight into a JS buffer: the body is
/// copied once, out of wasm memory, with no encoded copy inside it.
fn entity_value_js(entity: &Entity) -> js_sys::Uint8Array {
    let prefix = entity_value_prefix(entity, 0);
    let total = (prefix.len() + entity.data.len()) as u32;
    let out = js_sys::Uint8Array::new_with_length(total);
    out.subarray(0, prefix.len() as u32).copy_from(&prefix);
    out.subarray(prefix.len() as u32, total)
        .copy_from(&entity.data);
    out
}

/// An `entities` value as boot needs it: the whole entity when it is small, the
/// header only when it is large — **read from the JS value without copying the
/// body into wasm memory** (`B-153` H4). The value is still in the JS heap, for
/// the batch that read it.
enum Scanned {
    Small(Entity),
    Large(Hash, Header),
}

fn scan_entity_value(
    key: &[u8],
    value: &js_sys::Uint8Array,
    large: &LargeBodies,
) -> Result<Scanned, IdbError> {
    let total = value.length() as usize;
    if total < 2 {
        return Err(IdbError::Decode("entity value too short".into()));
    }
    let head = value.subarray(0, 2).to_vec();
    let type_len = u16::from_be_bytes([head[0], head[1]]) as usize;
    let body_start = 2 + type_len;
    if body_start > total {
        return Err(IdbError::Decode("entity_type truncated".into()));
    }
    if !large.is_large(total - body_start) {
        return decode_entity(key, &value.to_vec()).map(Scanned::Small);
    }
    let hash = Hash::from_bytes(key).map_err(|e| IdbError::Decode(format!("hash: {e}")))?;
    let entity_type = String::from_utf8(value.subarray(2, body_start as u32).to_vec())
        .map_err(|e| IdbError::Decode(format!("entity_type utf-8: {e}")))?;
    Ok(Scanned::Large(
        hash,
        Header {
            entity_type,
            size: (total - body_start) as u64,
        },
    ))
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
// IdbStore — factory holding both stores + the shared flusher
// ---------------------------------------------------------------------------

/// What one boot found and did to the headers. Logged, and kept for the tests
/// that pin the check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootReport {
    /// Header records read and kept.
    pub headers_read: usize,
    /// Entities with no usable header, whose header was rebuilt from the body:
    /// in a v1 profile, the ones its header database had no record for.
    pub headers_built: usize,
    /// Headers whose entity was gone, dropped.
    pub orphans_removed: usize,
    /// Small bodies whose inline copy did not re-hash to its key: never
    /// served, and the header rebuilt from `entities` (§11 R2). Should be 0.
    pub inline_mismatches: usize,
    /// v1 header records carried into `headers` by this boot's upgrade.
    pub carried_from_v1: usize,
    /// The headers could not be read, so every entity was read a batch at a
    /// time instead: small bodies kept, large ones as a header only (`B-153` H4).
    pub index_unavailable: bool,
    /// Writing a repaired header failed at boot (a full disk): what was read is
    /// used, and the next boot repairs it again.
    pub repair_failed: bool,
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

    /// Open the IDB database `name` (upgrading a v1 profile), check its headers
    /// against its entities, and return the sync-facing stores. Async because
    /// IDB `open` + the initial scan are request-based — exactly like
    /// `OpfsStore::open(root).await`.
    ///
    /// Multiple `IdbStore` instances in one origin SHOULD use distinct database
    /// `name`s; concurrent writers to the same database race (last-writer-wins)
    /// and should be gated by the app's single-writer lock (the same Web Lock
    /// that gates the OPFS worker).
    pub async fn open_with(name: &str, options: IdbOptions) -> Result<Self, IdbError> {
        let (db, carried) = open_db(name).await?;

        // ⛔ Headers are DERIVED: nothing about them may fail the open, because a
        // failed open boots the profile empty and unsaved. A failure READING them
        // reads every entity a batch at a time instead; a failure WRITING a
        // repair (a full disk) keeps what was read (`reconcile`).
        let mut small = MemoryContentStore::new();
        let location_memory = MemoryLocationIndex::new();
        let mut report = BootReport::default();
        let mut large = LargeBodies::new(options.large_body_bytes, options.cache_bytes);
        let resident = match reconcile(&db, &small, &mut large, &mut report).await {
            Ok(resident) => resident,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "idb: the headers could not be read — every entity is read at boot, a \
                     batch at a time; large bodies stay on disk"
                );
                small = MemoryContentStore::new();
                large = LargeBodies::new(options.large_body_bytes, options.cache_bytes);
                report = BootReport {
                    index_unavailable: true,
                    ..BootReport::default()
                };
                replay_all_entities(&db, &small, &mut large).await?
            }
        };
        report.carried_from_v1 = carried;
        replay_locations(&db, &location_memory).await?;
        tracing::info!(
            ?report,
            small = small.len(),
            large = large.headers.len(),
            large_bytes = large.held_bytes,
            "idb open"
        );

        let index_unavailable = report.index_unavailable;
        let backend = Rc::new(IdbBackend { db });
        let checkpoint = WriteBehind::new(backend, Rc::new(WasmExec), large);
        checkpoint.set_unsaved_limit(options.unsaved_limit_bytes);
        {
            let mut inner = checkpoint.0.borrow_mut();
            inner.index_unavailable = index_unavailable;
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

    /// What this open found and did to the headers.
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

/// Read the headers, check them against the keys of `entities`, rebuild what
/// is missing and drop what is orphaned. Small bodies come back resident
/// (inline in their header, **re-hashed first**); large ones as a header only.
/// Returns the resident bytes `(all, large)`. **Reads no large body except to
/// rebuild its header.**
async fn reconcile(
    db: &IdbDatabase,
    small: &MemoryContentStore,
    large: &mut LargeBodies,
    report: &mut BootReport,
) -> Result<(u64, u64), IdbError> {
    #[cfg(feature = "testing")]
    testing::headers_read_fault()?;
    let mut resident = 0u64;
    // A failed repair WRITE is not a failed boot: what was read stays correct in
    // memory, and the next boot redoes what did not land. After one, stop trying.
    let mut writes_failed = false;

    // The keys `entities` holds, and every header — one transaction, so they
    // agree. Keys only from `entities`: 33 bytes each.
    let txn = db
        .transaction_with_str_sequence(&js_sys::Array::of2(
            &STORE_ENTITIES.into(),
            &STORE_HEADERS.into(),
        ))
        .map_err(io)?;
    let es = txn.object_store(STORE_ENTITIES).map_err(io)?;
    let hs = txn.object_store(STORE_HEADERS).map_err(io)?;
    let ekeys_watch = watch_request(&es.get_all_keys().map_err(io)?);
    let keys_watch = watch_request(&hs.get_all_keys().map_err(io)?);
    let values_watch = watch_request(&hs.get_all().map_err(io)?);
    let keys = js_sys::Array::from(&ekeys_watch.wait().await?);
    let ikeys = js_sys::Array::from(&keys_watch.wait().await?);
    let ivalues = js_sys::Array::from(&values_watch.wait().await?);
    let mut unindexed: BTreeSet<Vec<u8>> = (0..keys.length())
        .map(|i| js_sys::Uint8Array::new(&keys.get(i)).to_vec())
        .collect();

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
                        // ⛔ The inline copy is a second copy of the body: one
                        // that does not re-hash is never served (§11 R2).
                        let again =
                            Hash::compute_format(&header.entity_type, &data, hash.format_code());
                        if again.ok() != Some(hash) {
                            tracing::error!(%hash, "idb: a small body's inline copy does not match its hash — rebuilding its header from the entity");
                            report.inline_mismatches += 1;
                            unindexed.insert(key);
                            continue;
                        }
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
        note_boot_index_write(&mut writes_failed, write_index_ops(db, ops).await);
        report.orphans_removed = orphans.len();
    }

    // Rebuild every missing header from its body, a batch at a time.
    let missing: Vec<Vec<u8>> = unindexed.into_iter().collect();
    if !missing.is_empty() {
        tracing::info!(total = missing.len(), "idb: building missing headers");
    }
    let built = scan_entities(db, &missing, small, large, true, &mut writes_failed).await?;
    resident += built.resident;
    report.headers_built += built.read;
    report.repair_failed = writes_failed;

    Ok((resident, 0))
}

/// What [`scan_entities`] read.
struct Scan {
    /// Entities read (each one indexed, when there is an index to write).
    read: usize,
    /// Bytes of the small bodies it kept resident.
    resident: u64,
}

/// Read the entities at `keys` a batch at a time: small bodies into `small`,
/// large ones held as a header only — **never copied into wasm memory** — and,
/// when `write_headers`, a header record for each written to `headers`.
///
/// The memory a step costs is [`REBUILD_BATCH`] values in the JS heap, however
/// large the profile. Shared by the header rebuild and by the boot that has no
/// index at all (`B-153` H4), which used to `getAll` every body into memory.
async fn scan_entities(
    db: &IdbDatabase,
    keys: &[Vec<u8>],
    small: &MemoryContentStore,
    large: &mut LargeBodies,
    write_headers: bool,
    writes_failed: &mut bool,
) -> Result<Scan, IdbError> {
    let total = keys.len();
    let mut scan = Scan {
        read: 0,
        resident: 0,
    };
    // Progress is the header rebuild's: the fallback read reports none.
    let progress = |done: usize| {
        if write_headers && total > 0 {
            report_index_progress(done, total);
        }
    };
    progress(0);
    for (n, batch) in keys.chunks(REBUILD_BATCH).enumerate() {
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
            let scanned = match scan_entity_value(key, &js_sys::Uint8Array::new(&value), large) {
                Ok(e) => e,
                // ⛔ A record that does not decode is quarantined like one that
                // does not re-hash (§1): kept, never served, and — the reason
                // it is not skipped — `remove` deletes it and a fetch replaces
                // it. Skipped, it was unreachable by both. Only a key that is
                // not a hash at all has nothing to be quarantined under.
                Err(e) => match Hash::from_bytes(key) {
                    Ok(hash) => {
                        tracing::error!(%hash, error = %e, "idb: an entities record does not decode — quarantined");
                        large.quarantine(hash);
                        continue;
                    }
                    Err(_) => {
                        tracing::warn!(error = %e, "idb entities record with a non-hash key does not decode, skipping");
                        continue;
                    }
                },
            };
            let indexing = write_headers && !*writes_failed;
            match scanned {
                // ⛔ Bytes that do not re-hash are never served, and never
                // deleted: quarantined, so a fetch replaces them (§1).
                Scanned::Small(entity) if !rehashes(&entity) => {
                    tracing::error!(hash = %entity.content_hash, "idb: a small body's bytes on disk do not match its hash — quarantined");
                    large.quarantine(entity.content_hash);
                    continue;
                }
                Scanned::Small(entity) => {
                    if indexing {
                        records.push((key.as_slice(), Some(encode_index_record(&entity, true))));
                    }
                    scan.resident += stored_len(&entity);
                    let _ = small.put(entity);
                }
                Scanned::Large(hash, header) => {
                    if indexing {
                        records.push((key.as_slice(), Some(encode_index_header(&header, None))));
                    }
                    large.hold(hash, header);
                }
            }
            scan.read += 1;
        }
        if write_headers && !records.is_empty() {
            let result = write_index_ops(db, records.into_iter()).await;
            note_boot_index_write(writes_failed, result);
        }
        progress(((n + 1) * REBUILD_BATCH).min(total));
    }
    Ok(scan)
}

/// A failed header WRITE at boot is not a failed boot: what was read stays correct
/// in memory, and the next boot redoes what did not land. After one, stop trying.
fn note_boot_index_write(failed: &mut bool, result: Result<(), IdbError>) {
    if let Err(e) = result {
        if !*failed {
            tracing::error!(
                error = %e,
                "idb: writing a repaired header failed at boot — going on with what was \
                 read; the next boot repairs it again"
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

/// One readwrite transaction on `headers`: `Some(value)` puts, `None` deletes.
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

/// The boot that could not read the headers: every key, then every entity a batch at a
/// time — small bodies resident, large ones as a header only. Returns resident
/// bytes `(all, large)`; the second is 0, since no large body is kept.
///
/// ⛔ **Never `getAll` the entities** (`B-153` H4): this used to read every body
/// into memory at once, on every boot, because nothing rebuilt the index after
/// it — once a profile can exceed memory, an unbootable one.
async fn replay_all_entities(
    db: &IdbDatabase,
    small: &MemoryContentStore,
    large: &mut LargeBodies,
) -> Result<(u64, u64), IdbError> {
    let txn = db.transaction_with_str(STORE_ENTITIES).map_err(io)?;
    let es = txn.object_store(STORE_ENTITIES).map_err(io)?;
    let keys = js_sys::Array::from(&await_request(&es.get_all_keys().map_err(io)?).await?);
    let keys: Vec<Vec<u8>> = (0..keys.length())
        .map(|i| js_sys::Uint8Array::new(&keys.get(i)).to_vec())
        .collect();
    let scan = scan_entities(db, &keys, small, large, false, &mut false).await?;
    Ok((scan.resident, 0))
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

#[wasm_bindgen::prelude::wasm_bindgen]
extern "C" {
    /// `IDBDatabase`, for the one call web-sys does not give us without the
    /// build-wide `--cfg web_sys_unstable_apis`: `transaction(names, mode,
    /// options)` (`DESIGN-2026-11-16-b` §11).
    #[wasm_bindgen(js_name = IDBDatabase)]
    type DatabaseWithOptions;

    #[wasm_bindgen(method, catch, js_name = transaction)]
    fn transaction_with_options(
        this: &DatabaseWithOptions,
        store_names: &JsValue,
        mode: &str,
        options: &JsValue,
    ) -> Result<IdbTransaction, JsValue>;
}

/// `{ durability: "strict" }`: `complete` fires only once the engine has
/// flushed the transaction to disk. **Every batch carries it** (§11 R5: a
/// relaxed batch can resolve a waiter that arrived after it was issued). An
/// engine that does not know the member ignores it, as a dictionary must.
fn strict_options() -> JsValue {
    let o = js_sys::Object::new();
    let _ = js_sys::Reflect::set(&o, &"durability".into(), &"strict".into());
    o.into()
}

/// IndexedDB as the write-behind core's [`Backend`](crate::write_behind::Backend).
struct IdbBackend {
    db: IdbDatabase,
}

/// `spawn_local` and gloo's global `setTimeout`: a window or a worker.
struct WasmExec;

impl crate::write_behind::Exec for WasmExec {
    fn spawn(&self, f: LocalFuture<()>) {
        spawn_local(f);
    }

    fn sleep(&self, ms: u32) -> LocalFuture<()> {
        Box::pin(TimeoutFuture::new(ms))
    }
}

/// One op's key and value as JS, for `put_with_key` / `delete`.
fn issue_op(
    store: &IdbObjectStore,
    key_js: &JsValue,
    op: &Op,
    large: impl FnOnce() -> Option<js_sys::Uint8Array>,
) -> Result<(), IdbError> {
    match op {
        Op::Put(value) => {
            let val_js: JsValue = js_sys::Uint8Array::from(value.as_slice()).into();
            store.put_with_key(&val_js, key_js).map_err(js_io)?;
        }
        Op::PutLarge => match large() {
            Some(value) => {
                store.put_with_key(&value, key_js).map_err(js_io)?;
            }
            // Forgotten since it was queued, and a forget queues its delete over
            // this put; so this is not reached. Never write a record without its
            // body.
            None => tracing::warn!("idb flush: a queued large body is gone; not written"),
        },
        Op::Delete => {
            store.delete(key_js).map_err(js_io)?;
        }
    }
    Ok(())
}

impl crate::write_behind::Backend for IdbBackend {
    fn begin_batch(
        &self,
        batch: &BatchView<'_>,
    ) -> Result<LocalFuture<Result<(), IdbError>>, IdbError> {
        let store_names = js_sys::Array::of3(
            &STORE_ENTITIES.into(),
            &STORE_LOCATIONS.into(),
            &STORE_HEADERS.into(),
        );
        let txn = self
            .db
            .unchecked_ref::<DatabaseWithOptions>()
            .transaction_with_options(&store_names, "readwrite", &strict_options())
            .map_err(js_io)?;
        // ⚠ A request can throw SYNCHRONOUSLY partway through (measured: the
        // attempt after a quota abort throws `InvalidStateError`). Returning
        // then would leave the requests already issued to auto-commit — a
        // partial batch, against this function's atomicity. Abort first.
        let issue = || -> Result<(), IdbError> {
            let es: IdbObjectStore = txn.object_store(STORE_ENTITIES).map_err(js_io)?;
            let ls: IdbObjectStore = txn.object_store(STORE_LOCATIONS).map_err(js_io)?;
            let hs: IdbObjectStore = txn.object_store(STORE_HEADERS).map_err(js_io)?;
            for (key, op) in batch.entities {
                let key_js: JsValue = js_sys::Uint8Array::from(key.as_slice()).into();
                issue_op(&es, &key_js, op, || {
                    Hash::from_bytes(key)
                        .ok()
                        .and_then(|h| batch.large.get(&h))
                        .map(entity_value_js)
                })?;
            }
            for (path, op) in batch.locations {
                // Only entities are put large.
                issue_op(&ls, &JsValue::from_str(path), op, || None)?;
            }
            for (key, op) in batch.headers {
                let key_js: JsValue = js_sys::Uint8Array::from(key.as_slice()).into();
                issue_op(&hs, &key_js, op, || None)?;
            }
            Ok(())
        };
        if let Err(e) = issue() {
            let _ = txn.abort();
            return Err(e);
        }
        #[cfg(feature = "testing")]
        testing::note_batch_durability(&txn);
        Ok(Box::pin(await_txn(&txn)))
    }

    fn read(&self, hash: &Hash) -> LocalFuture<Result<DiskBody, IdbError>> {
        let (db, hash) = (self.db.clone(), *hash);
        Box::pin(async move { read_entity(&db, &hash).await })
    }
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

/// Damage, a version 1 profile, and faults — for the browser tests that pin
/// the boot's check and the upgrade; never in a shipped build.
#[cfg(feature = "testing")]
pub mod testing {
    use super::*;

    thread_local! {
        static FAIL_INDEX_WRITES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static FAIL_HEADERS_READ: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static ABORT_UPGRADE_CARRY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static LAST_BATCH_DURABILITY: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    /// Make every boot repair write to `headers` fail (a full disk) until set
    /// back. Batches are untouched.
    pub fn fail_index_writes(on: bool) {
        FAIL_INDEX_WRITES.with(|f| f.set(on));
    }

    /// Make the boot's read of the headers fail until set back.
    pub fn fail_headers_read(on: bool) {
        FAIL_HEADERS_READ.with(|f| f.set(on));
    }

    /// Make an upgrade that carries v1 headers abort, as a quota abort of the
    /// carry does, until set back. An upgrade carrying nothing is untouched.
    pub fn abort_upgrade_carry(on: bool) {
        ABORT_UPGRADE_CARRY.with(|f| f.set(on));
    }

    pub(super) fn upgrade_carry_fault() -> bool {
        ABORT_UPGRADE_CARRY.with(|f| f.get())
    }

    pub(super) fn headers_read_fault() -> Result<(), IdbError> {
        if FAIL_HEADERS_READ.with(|f| f.get()) {
            return Err(IdbError::Io("UnknownError: injected by a test".into()));
        }
        Ok(())
    }

    pub(super) fn index_write_fault() -> Result<(), IdbError> {
        if FAIL_INDEX_WRITES.with(|f| f.get()) {
            return Err(IdbError::Io(
                "QuotaExceededError: injected by a test".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn note_batch_durability(txn: &IdbTransaction) {
        let d = js_sys::Reflect::get(txn, &"durability".into())
            .ok()
            .and_then(|v| v.as_string());
        LAST_BATCH_DURABILITY.with(|l| *l.borrow_mut() = d);
    }

    /// What the engine says the last entity batch's transaction will do on
    /// commit (`IDBTransaction.durability`): `"strict"` under
    /// `DESIGN-2026-11-16-b` §11 R5. `None` from an engine without the
    /// attribute — which then also ignored the option.
    pub fn last_batch_durability() -> Option<String> {
        LAST_BATCH_DURABILITY.with(|l| l.borrow().clone())
    }

    fn key_js(hash: &Hash) -> JsValue {
        js_sys::Uint8Array::from(hash.to_bytes().as_slice()).into()
    }

    async fn on_store(
        name: &str,
        store: &str,
        op: impl FnOnce(&IdbObjectStore) -> Result<(), JsValue>,
    ) -> Result<(), IdbError> {
        let (db, _) = open_db(name).await?;
        let txn = db
            .transaction_with_str_and_mode(store, IdbTransactionMode::Readwrite)
            .map_err(js_io)?;
        op(&txn.object_store(store).map_err(js_io)?).map_err(js_io)?;
        let done = await_txn(&txn).await;
        db.close();
        done
    }

    /// Damage: the entity, and no header.
    pub async fn put_entity_without_index(name: &str, entity: &Entity) -> Result<(), IdbError> {
        let value: JsValue =
            js_sys::Uint8Array::from(crate::write_behind::encode_entity_value(entity).as_slice())
                .into();
        let key = key_js(&entity.content_hash);
        on_store(name, STORE_ENTITIES, |es| {
            es.put_with_key(&value, &key).map(drop)
        })
        .await
    }

    /// Damage: the entity goes, its header stays.
    pub async fn delete_entity_without_index(name: &str, hash: &Hash) -> Result<(), IdbError> {
        let key = key_js(hash);
        on_store(name, STORE_ENTITIES, |es| es.delete(&key).map(drop)).await
    }

    /// Damage: every header gone.
    pub async fn clear_index(name: &str) -> Result<(), IdbError> {
        on_store(name, STORE_HEADERS, |hs| hs.clear().map(drop)).await
    }

    /// Damage: flip the last byte of `hash`'s header record — for a small body,
    /// a byte of its inline copy.
    pub async fn flip_header_byte(name: &str, hash: &Hash) -> Result<(), IdbError> {
        let (db, _) = open_db(name).await?;
        let txn = db
            .transaction_with_str_and_mode(STORE_HEADERS, IdbTransactionMode::Readwrite)
            .map_err(js_io)?;
        let hs = txn.object_store(STORE_HEADERS).map_err(js_io)?;
        let key = key_js(hash);
        let value = await_request(&hs.get(&key).map_err(js_io)?).await?;
        let mut bytes = js_sys::Uint8Array::new(&value).to_vec();
        if let Some(last) = bytes.last_mut() {
            *last ^= 0x01;
        }
        hs.put_with_key(&js_sys::Uint8Array::from(bytes.as_slice()).into(), &key)
            .map_err(js_io)?;
        let done = await_txn(&txn).await;
        db.close();
        done
    }

    /// Damage: flip the last byte of `hash`'s stored body in `entities`.
    pub async fn flip_entity_byte(name: &str, hash: &Hash) -> Result<(), IdbError> {
        let (db, _) = open_db(name).await?;
        let txn = db
            .transaction_with_str_and_mode(STORE_ENTITIES, IdbTransactionMode::Readwrite)
            .map_err(js_io)?;
        let es = txn.object_store(STORE_ENTITIES).map_err(js_io)?;
        let key = key_js(hash);
        let value = await_request(&es.get(&key).map_err(js_io)?).await?;
        let mut bytes = js_sys::Uint8Array::new(&value).to_vec();
        if let Some(last) = bytes.last_mut() {
            *last ^= 0x01;
        }
        es.put_with_key(&js_sys::Uint8Array::from(bytes.as_slice()).into(), &key)
            .map_err(js_io)?;
        let done = await_txn(&txn).await;
        db.close();
        done
    }

    /// Replace `hash`'s record in `entities` with one byte — a record no
    /// decoder accepts (*too short*), as a torn or foreign write would leave.
    pub async fn truncate_entity(name: &str, hash: &Hash) -> Result<(), IdbError> {
        let (db, _) = open_db(name).await?;
        let txn = db
            .transaction_with_str_and_mode(STORE_ENTITIES, IdbTransactionMode::Readwrite)
            .map_err(js_io)?;
        let es = txn.object_store(STORE_ENTITIES).map_err(js_io)?;
        es.put_with_key(
            &js_sys::Uint8Array::from([0u8].as_slice()).into(),
            &key_js(hash),
        )
        .map_err(js_io)?;
        let done = await_txn(&txn).await;
        db.close();
        done
    }

    /// The bytes `entities` holds for `hash`, read raw: what is on disk.
    pub async fn raw_entity(name: &str, hash: &Hash) -> Result<Option<Vec<u8>>, IdbError> {
        let (db, _) = open_db(name).await?;
        let txn = db.transaction_with_str(STORE_ENTITIES).map_err(js_io)?;
        let es = txn.object_store(STORE_ENTITIES).map_err(js_io)?;
        let value = await_request(&es.get(&key_js(hash)).map_err(js_io)?).await?;
        db.close();
        Ok((!value.is_undefined()).then(|| js_sys::Uint8Array::new(&value).to_vec()))
    }

    /// A connection a version 1 build holds open — another tab of the old build
    /// — with the same `versionchange` guard every build since has had.
    pub async fn hold_v1_connection(name: &str) -> Result<IdbDatabase, IdbError> {
        Ok(
            open_at(name, 1, &[STORE_ENTITIES, STORE_LOCATIONS], Vec::new())
                .await?
                .0,
        )
    }

    /// A profile exactly as a version 1 build left it: `{name}` at version 1
    /// with `entities` and `locations`, and `{name}-index` at version 1 with a
    /// header for each of `indexed` (small bodies inline under `line`). An
    /// entity in `entities` and not in `indexed` is one the v1 index lacked.
    pub async fn write_v1_profile(
        name: &str,
        entities: &[Entity],
        indexed: &[Entity],
        locations: &[(String, Hash)],
        line: usize,
    ) -> Result<(), IdbError> {
        let (db, _) = open_at(name, 1, &[STORE_ENTITIES, STORE_LOCATIONS], Vec::new()).await?;
        let txn = db
            .transaction_with_str_sequence_and_mode(
                &js_sys::Array::of2(&STORE_ENTITIES.into(), &STORE_LOCATIONS.into()),
                IdbTransactionMode::Readwrite,
            )
            .map_err(js_io)?;
        let es = txn.object_store(STORE_ENTITIES).map_err(js_io)?;
        let ls = txn.object_store(STORE_LOCATIONS).map_err(js_io)?;
        for e in entities {
            es.put_with_key(&entity_value_js(e).into(), &key_js(&e.content_hash))
                .map_err(js_io)?;
        }
        for (path, hash) in locations {
            ls.put_with_key(&key_js(hash), &JsValue::from_str(path))
                .map_err(js_io)?;
        }
        await_txn(&txn).await?;
        db.close();

        let (index, _) = open_at(&index_db_name(name), 1, &[STORE_HEADERS], Vec::new()).await?;
        let txn = index
            .transaction_with_str_and_mode(STORE_HEADERS, IdbTransactionMode::Readwrite)
            .map_err(js_io)?;
        let hs = txn.object_store(STORE_HEADERS).map_err(js_io)?;
        for e in indexed {
            let record = encode_index_record(e, e.data.len() <= line);
            hs.put_with_key(
                &js_sys::Uint8Array::from(record.as_slice()).into(),
                &key_js(&e.content_hash),
            )
            .map_err(js_io)?;
        }
        await_txn(&txn).await?;
        index.close();
        Ok(())
    }
}

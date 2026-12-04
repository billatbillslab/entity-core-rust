//! SQLite-backed ContentStore and LocationIndex implementations.
//!
//! Feature-gated behind `sqlite`. Provides durable persistence with
//! WAL mode for concurrent read access.
//!
//! ⛔ **A write scope is ONE transaction** ([`crate::scope`]): inside a scope,
//! the content store's and the index's writes are pending in one core shared by
//! both, read back by that scope and seen by nobody else, and kept together in
//! one SQLite transaction when the scope commits. A statement that fails rolls
//! all of them back and refuses the commit (`507` for a full disk, else `500`),
//! so **nothing the dispatch wrote lands and no announcement of it is made**. A
//! write outside any scope is kept when it returns, as before.
//!
//! ⛔ **No `.expect` with the connection locked.** A failed read in a form with
//! no error channel stops the caller (it panics), but only after the lock is
//! released, and the lock never poisons: the store stays usable for every other
//! caller. The forms that can say `Err` (`load`, `lookup`, `probe`, `scan`,
//! `put`, the commit) say it.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use rusqlite::{params, Connection, OptionalExtension};

use entity_entity::Entity;
use entity_hash::Hash;

use crate::scope::{self, CommitFuture, Deferred, ScopeId};
use crate::{
    rehashes, CasError, ContentStore, Header, LoadFuture, LoadResult, LocationEntry, LocationIndex,
    StoreError,
};

// ---------------------------------------------------------------------------
// SqliteStore — factory holding a shared connection
// ---------------------------------------------------------------------------

/// Factory that opens a SQLite database and produces both `ContentStore` and
/// `LocationIndex` implementations sharing the same connection. A clone is the
/// same database, the same connection and the same pending scopes.
#[derive(Clone)]
pub struct SqliteStore {
    core: Arc<Core>,
}

impl SqliteStore {
    /// Open (or create) a SQLite database at the given path.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let conn = Connection::open(path)
            .map_err(|e| StoreError::Internal(format!("sqlite open: {e}")))?;
        Self::init(conn)
    }

    /// Create an in-memory SQLite database (useful for tests).
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| StoreError::Internal(format!("sqlite open_in_memory: {e}")))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS entities (
                 hash        BLOB PRIMARY KEY,
                 entity_type TEXT NOT NULL,
                 data        BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS locations (
                 path TEXT PRIMARY KEY,
                 hash BLOB NOT NULL
             );",
        )
        .map_err(|e| StoreError::Internal(format!("sqlite init: {e}")))?;
        let conn = Arc::new(Mutex::new(conn));
        Ok(Self {
            core: Arc::new_cyclic(|me| Core {
                conn,
                scoped: Mutex::new(HashMap::new()),
                derived: Mutex::new(Vec::new()),
                me: me.clone(),
            }),
        })
    }

    /// Get a clone of the shared database connection.
    ///
    /// Extensions (e.g., query indexes) can use this to create additional
    /// tables in the same database, sharing the connection. ⚠ What is written
    /// through it is outside every write scope: kept at once, and not undone
    /// when a scope's commit fails. **State derived from a binding written in
    /// a scope goes through [`Self::attach`] instead** (G-20c-2 F-1).
    pub fn connection(&self) -> Arc<Mutex<Connection>> {
        self.core.conn.clone()
    }

    /// ⛔ **Derived state commits with the binding or not at all** (store
    /// DRAFT 3 §7.2; G-20c-2 F-1). `derived` holds what a scope wrote to its
    /// tables pending; this store writes it **inside the scope's one
    /// transaction**, after the bodies and bindings, so a refused commit
    /// leaves none of it. Held weakly: dropping `derived` detaches it.
    pub fn attach(&self, derived: Weak<dyn SqliteDerived>) {
        let mut all = lock(&self.core.derived);
        all.retain(|d| d.strong_count() > 0);
        all.push(derived);
    }

    /// Enlist this store in the scope being polled, and name it: what a
    /// [`SqliteDerived`] keys its pending writes by. `None` outside a scope,
    /// where a write is kept when it returns.
    pub fn enlist(&self) -> Option<ScopeId> {
        let id = scope::current()?;
        let me: Arc<dyn Deferred> = self.core.clone();
        scope::enlist(&me);
        Some(id)
    }

    /// Get a `SqliteContentStore` sharing this database connection.
    pub fn content_store(&self) -> SqliteContentStore {
        SqliteContentStore {
            core: self.core.clone(),
        }
    }

    /// Get a `SqliteLocationIndex` sharing this database connection.
    pub fn location_index(&self) -> SqliteLocationIndex {
        SqliteLocationIndex {
            core: self.core.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// The core both stores share: the connection, and each open scope's writes
// ---------------------------------------------------------------------------

/// One open scope's writes, not yet kept.
#[derive(Default)]
struct Pending {
    /// `Some` put, `None` removed.
    entities: HashMap<Hash, Option<Entity>>,
    /// `Some` bound, `None` unbound.
    locations: BTreeMap<String, Option<Hash>>,
    /// What a compare-and-swap in this scope compared against at a path it had
    /// not written: **re-checked inside the commit**, so a binding changed in
    /// between refuses the commit rather than being overwritten.
    assumed: BTreeMap<String, Option<Hash>>,
}

struct Core {
    conn: Arc<Mutex<Connection>>,
    scoped: Mutex<HashMap<ScopeId, Pending>>,
    /// Tables derived from the bindings, written in each scope's transaction.
    derived: Mutex<Vec<Weak<dyn SqliteDerived>>>,
    me: Weak<Core>,
}

/// Tables an extension derives from the bindings (the query indexes), kept in
/// the same transaction as the scope that wrote them ([`SqliteStore::attach`]).
pub trait SqliteDerived: Send + Sync {
    /// Write what `scope` holds pending, inside its commit's transaction. An
    /// `Err` refuses the whole commit: nothing the scope wrote lands.
    fn apply(&self, scope: ScopeId, tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<()>;
    /// `scope` ended (kept, refused or discarded): drop what it held.
    fn forget(&self, scope: ScopeId);
}

/// A lock that never poisons: a caller that panicked holding it left SQLite's
/// own state consistent (a transaction it held rolled back on drop).
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// ⛔ **A read that failed in a form with no error channel stops the caller.**
/// Called only once the connection lock is released, so the store stays usable.
fn fail_stop(what: &str, e: impl std::fmt::Display) -> ! {
    panic!("sqlite {what} failed ({e}); a store read with no error channel is fail-stop")
}

impl Core {
    fn conn(&self) -> MutexGuard<'_, Connection> {
        lock(&self.conn)
    }

    /// The scope being polled's pending writes, with this store enlisted in it.
    fn with_scope<R>(&self, f: impl FnOnce(&mut Pending) -> R) -> Option<R> {
        let id = scope::current()?;
        if let Some(me) = self.me.upgrade() {
            let me: Arc<dyn Deferred> = me;
            scope::enlist(&me);
        }
        let mut scoped = lock(&self.scoped);
        Some(f(scoped.entry(id).or_default()))
    }

    /// Read the scope being polled's pending writes, if it has any.
    fn peek_scope<R>(&self, f: impl FnOnce(&Pending) -> Option<R>) -> Option<R> {
        let id = scope::current()?;
        lock(&self.scoped).get(&id).and_then(f)
    }
}

impl Deferred for Core {
    /// One transaction: what a compare-and-swap relied on is re-checked, then
    /// every body and binding is written, then it commits. Any failure rolls
    /// all of it back.
    fn commit(&self, scope: ScopeId) -> CommitFuture {
        // The scope lock is held throughout, so a compare-and-swap in another
        // scope sees these writes either pending or kept, never neither.
        let mut scoped = lock(&self.scoped);
        let pending = scoped.remove(&scope);
        let derived = self.derived();
        let result = if pending.is_none() && derived.is_empty() {
            Ok(())
        } else {
            apply(
                &mut self.conn(),
                &pending.unwrap_or_default(),
                scope,
                &derived,
            )
        };
        for d in &derived {
            d.forget(scope);
        }
        drop(scoped);
        Box::pin(std::future::ready(result))
    }

    fn discard(&self, scope: ScopeId) {
        lock(&self.scoped).remove(&scope);
        for d in self.derived() {
            d.forget(scope);
        }
    }
}

impl Core {
    fn derived(&self) -> Vec<Arc<dyn SqliteDerived>> {
        lock(&self.derived)
            .iter()
            .filter_map(Weak::upgrade)
            .collect()
    }
}

fn apply(
    conn: &mut Connection,
    p: &Pending,
    scope: ScopeId,
    derived: &[Arc<dyn SqliteDerived>],
) -> Result<(), StoreError> {
    let tx = conn.transaction().map_err(commit_error)?;
    for (path, assumed) in &p.assumed {
        let now = binding_in(&tx, path)?;
        if now != *assumed {
            return Err(StoreError::Internal(format!(
                "storage_error: the commit failed; nothing landed: the binding at {path:?} a \
                 compare-and-swap relied on changed before it was kept"
            )));
        }
    }
    for (hash, entity) in &p.entities {
        let key = hash.to_bytes();
        match entity {
            Some(e) => tx.execute(
                "INSERT OR REPLACE INTO entities (hash, entity_type, data) VALUES (?1, ?2, ?3)",
                params![key.as_slice(), e.entity_type, e.data],
            ),
            None => tx.execute(
                "DELETE FROM entities WHERE hash = ?1",
                params![key.as_slice()],
            ),
        }
        .map_err(commit_error)?;
    }
    for (path, hash) in &p.locations {
        match hash {
            Some(h) => tx.execute(
                "INSERT OR REPLACE INTO locations (path, hash) VALUES (?1, ?2)",
                params![path, h.to_bytes().as_slice()],
            ),
            None => tx.execute("DELETE FROM locations WHERE path = ?1", params![path]),
        }
        .map_err(commit_error)?;
    }
    for d in derived {
        d.apply(scope, &tx).map_err(commit_error)?;
    }
    tx.commit().map_err(commit_error)
}

/// A commit's error: a full disk is `Full` (`507`), anything else `Internal`.
fn commit_error(e: rusqlite::Error) -> StoreError {
    let full = matches!(e.sqlite_error_code(), Some(rusqlite::ErrorCode::DiskFull));
    let msg = format!("the commit failed; nothing landed: sqlite: {e}");
    if full {
        StoreError::Full(format!("storage_full: {msg}"))
    } else {
        StoreError::Internal(format!("storage_error: {msg}"))
    }
}

/// The committed binding at `path`, as a read that can fail.
fn binding_in(conn: &Connection, path: &str) -> crate::IndexResult<Option<Hash>> {
    conn.query_row(
        "SELECT hash FROM locations WHERE path = ?1",
        params![path],
        |row| row.get::<_, Vec<u8>>(0),
    )
    .optional()
    .map_err(|e| index_read_error("read", e))?
    .map(|bytes| decode_binding(path, &bytes))
    .transpose()
}

/// Every committed binding under `prefix`, in path order, as a read that can
/// fail.
fn bindings_under(conn: &Connection, prefix: &str) -> crate::IndexResult<Vec<LocationEntry>> {
    let upper = prefix_upper_bound(prefix);
    let mut stmt = conn
        .prepare(
            "SELECT path, hash FROM locations WHERE path >= ?1 AND (?2 IS NULL OR path < ?2) \
             ORDER BY path",
        )
        .map_err(|e| index_read_error("list", e))?;
    let rows = stmt
        .query_map(params![prefix, upper], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .map_err(|e| index_read_error("list", e))?;
    let mut entries = Vec::new();
    for row in rows {
        let (path, bytes) = row.map_err(|e| index_read_error("list", e))?;
        let hash = decode_binding(&path, &bytes)?;
        entries.push(LocationEntry { path, hash });
    }
    Ok(entries)
}

/// `committed` with the scope's pending bindings under the prefix laid over it.
fn overlay(committed: Vec<LocationEntry>, mine: Vec<(String, Option<Hash>)>) -> Vec<LocationEntry> {
    if mine.is_empty() {
        return committed;
    }
    let mut view: BTreeMap<String, Hash> =
        committed.into_iter().map(|e| (e.path, e.hash)).collect();
    for (path, hash) in mine {
        match hash {
            Some(h) => view.insert(path, h),
            None => view.remove(&path),
        };
    }
    view.into_iter()
        .map(|(path, hash)| LocationEntry { path, hash })
        .collect()
}

// ---------------------------------------------------------------------------
// SqliteContentStore
// ---------------------------------------------------------------------------

/// Content-addressed entity store backed by SQLite.
pub struct SqliteContentStore {
    core: Arc<Core>,
}

impl SqliteContentStore {
    /// The scope being polled's own write of `hash`: `Some(Some(e))` put,
    /// `Some(None)` removed, `None` it has not touched it.
    fn scoped(&self, hash: &Hash) -> Option<Option<Entity>> {
        self.core.peek_scope(|p| p.entities.get(hash).cloned())
    }

    fn committed_has(&self, hash: &Hash) -> bool {
        let found = {
            let conn = self.core.conn();
            conn.query_row(
                "SELECT 1 FROM entities WHERE hash = ?1",
                params![hash.to_bytes().as_slice()],
                |_| Ok(()),
            )
            .optional()
        };
        found.unwrap_or_else(|e| fail_stop("has", e)).is_some()
    }
}

impl ContentStore for SqliteContentStore {
    fn put(&self, entity: Entity) -> Result<Hash, StoreError> {
        let hash = entity.content_hash;
        let mut entity = Some(entity);
        if self
            .core
            .with_scope(|p| {
                p.entities.insert(hash, entity.take());
            })
            .is_some()
        {
            return Ok(hash);
        }
        let entity = entity.expect("not taken outside a scope");
        let conn = self.core.conn();
        conn.execute(
            "INSERT OR REPLACE INTO entities (hash, entity_type, data) VALUES (?1, ?2, ?3)",
            params![hash.to_bytes().as_slice(), entity.entity_type, entity.data],
        )
        .map_err(|e| StoreError::Internal(format!("sqlite put: {e}")))?;
        Ok(hash)
    }

    fn has(&self, hash: &Hash) -> bool {
        match self.scoped(hash) {
            Some(mine) => mine.is_some(),
            None => self.committed_has(hash),
        }
    }

    fn remove(&self, hash: &Hash) -> bool {
        if scope::current().is_some() {
            let existed = self.has(hash);
            self.core.with_scope(|p| p.entities.insert(*hash, None));
            return existed;
        }
        let removed = {
            let conn = self.core.conn();
            conn.execute(
                "DELETE FROM entities WHERE hash = ?1",
                params![hash.to_bytes().as_slice()],
            )
        };
        removed.unwrap_or_else(|e| fail_stop("remove", e)) > 0
    }

    fn len(&self) -> usize {
        let counted = {
            let conn = self.core.conn();
            conn.query_row("SELECT COUNT(*) FROM entities", [], |row| {
                row.get::<_, i64>(0)
            })
        };
        let committed = counted.unwrap_or_else(|e| fail_stop("len", e));
        let mine: Vec<(Hash, bool)> = self
            .core
            .peek_scope(|p| Some(p.entities.iter().map(|(h, e)| (*h, e.is_some())).collect()))
            .unwrap_or_default();
        let delta: i64 = mine
            .into_iter()
            .map(|(h, put)| match (put, self.committed_has(&h)) {
                (true, false) => 1,
                (false, true) => -1,
                _ => 0,
            })
            .sum();
        (committed + delta).max(0) as usize
    }

    /// From the row's columns, never its body: `length()` of a blob is read
    /// from the record header, so a large body is not paged in to answer it.
    fn header(&self, hash: &Hash) -> Option<Header> {
        if let Some(mine) = self.scoped(hash) {
            return mine.as_ref().map(Header::of);
        }
        let read = {
            let conn = self.core.conn();
            conn.query_row(
                "SELECT entity_type, length(data) FROM entities WHERE hash = ?1",
                params![hash.to_bytes().as_slice()],
                |row| {
                    Ok(Header {
                        entity_type: row.get(0)?,
                        size: row.get::<_, i64>(1)? as u64,
                    })
                },
            )
            .optional()
        };
        read.unwrap_or_else(|e| fail_stop("header", e))
    }

    /// **A failed read is `Err`, never a panic and never absence**, and bytes
    /// that do not re-hash to their key are `Err` too ([`LoadResult`]).
    fn load<'a>(&'a self, hash: &'a Hash) -> LoadFuture<'a> {
        Box::pin(std::future::ready(self.read_body(hash)))
    }

    /// A query on the connection: it never waits.
    fn load_now(&self, hash: &Hash) -> Option<LoadResult> {
        Some(self.read_body(hash))
    }

    /// A query keeps nothing because of a read: `load`.
    fn load_uncached<'a>(&'a self, hash: &'a Hash) -> LoadFuture<'a> {
        self.load(hash)
    }
}

impl SqliteContentStore {
    fn read_body(&self, hash: &Hash) -> LoadResult {
        if let Some(mine) = self.scoped(hash) {
            return Ok(mine);
        }
        let hash_bytes = hash.to_bytes();
        let row = {
            let conn = self.core.conn();
            conn.query_row(
                "SELECT entity_type, data FROM entities WHERE hash = ?1",
                params![hash_bytes.as_slice()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
        }
        .map_err(|e| StoreError::Internal(format!("storage_error: sqlite read of {hash}: {e}")))?;
        let Some((entity_type, data)) = row else {
            return Ok(None);
        };
        let entity = Entity {
            entity_type,
            data,
            content_hash: *hash,
        };
        if !rehashes(&entity) {
            return Err(StoreError::Internal(format!(
                "storage_error: the stored bytes of {hash} do not match its hash"
            )));
        }
        Ok(Some(entity))
    }
}

// ---------------------------------------------------------------------------
// SqliteLocationIndex
// ---------------------------------------------------------------------------

/// Path → hash index backed by SQLite.
pub struct SqliteLocationIndex {
    core: Arc<Core>,
}

/// ⛔ **A binding row whose hash does not decode stops the caller** — the
/// synchronous reads' half of *index reads are fail-stop* (PLAN-2026-11-18-a
/// §0). `get` answered it `None` and `list` dropped the row, so every
/// synchronous index read left under step 4's allow — a revocation view's
/// `locate`, role's `is_excluded`, identity's cap effects — read a corrupt
/// marker or exclusion as ABSENT and failed open (browser-rust K-60). The
/// waiting reads (`lookup`, `scan`) answer it `Err`; a synchronous read has
/// no error channel, so it does not answer.
fn fail_stop_read<T>(read: crate::IndexResult<T>) -> T {
    read.unwrap_or_else(|e| fail_stop("location index read", e))
}

impl SqliteLocationIndex {
    /// The scope being polled's own write at `path`: `Some(Some(h))` bound,
    /// `Some(None)` unbound, `None` it has not touched it.
    fn scoped(&self, path: &str) -> Option<Option<Hash>> {
        self.core.peek_scope(|p| p.locations.get(path).copied())
    }

    /// The scope's pending bindings under `prefix`.
    fn scoped_under(&self, prefix: &str) -> Vec<(String, Option<Hash>)> {
        self.core
            .peek_scope(|p| {
                let v: Vec<_> = p
                    .locations
                    .range(prefix.to_string()..)
                    .take_while(|(k, _)| k.starts_with(prefix))
                    .map(|(k, v)| (k.clone(), *v))
                    .collect();
                (!v.is_empty()).then_some(v)
            })
            .unwrap_or_default()
    }

    fn read_binding(&self, path: &str) -> crate::IndexResult<Option<Hash>> {
        if let Some(mine) = self.scoped(path) {
            return Ok(mine);
        }
        binding_in(&self.core.conn(), path)
    }

    fn read_all(&self, prefix: &str) -> crate::IndexResult<Vec<LocationEntry>> {
        let committed = bindings_under(&self.core.conn(), prefix)?;
        Ok(overlay(committed, self.scoped_under(prefix)))
    }

    /// ⛔ **A compare-and-swap inside a scope**, decided under the scope lock
    /// against the scope's own pending write, else another open scope's (as if
    /// it committed first, so two scopes cannot both win one path), else the
    /// committed binding. `decide` answers the write to make, or the refusal.
    /// What it compared against, if not its own write, is re-checked when the
    /// scope commits.
    fn cas_scoped<R>(
        &self,
        id: ScopeId,
        path: &str,
        decide: impl FnOnce(Option<Hash>) -> Result<(Option<Hash>, R), CasError>,
    ) -> Result<R, CasError> {
        if let Some(me) = self.core.me.upgrade() {
            let me: Arc<dyn Deferred> = me;
            scope::enlist(&me);
        }
        let mut scoped = lock(&self.core.scoped);
        let own = scoped.get(&id).and_then(|p| p.locations.get(path).copied());
        let elsewhere = || {
            scoped
                .iter()
                .filter(|(other, _)| **other != id)
                .find_map(|(_, p)| p.locations.get(path).copied())
        };
        let (view, assumed) = match own {
            Some(v) => (v, None),
            None => match elsewhere() {
                Some(v) => (v, Some(v)),
                None => match binding_in(&self.core.conn(), path) {
                    Ok(v) => (v, Some(v)),
                    Err(e) => {
                        drop(scoped);
                        fail_stop("compare-and-swap read", e)
                    }
                },
            },
        };
        let (write, out) = decide(view)?;
        let pending = scoped.entry(id).or_default();
        if let Some(assumed) = assumed {
            pending.assumed.entry(path.to_string()).or_insert(assumed);
        }
        pending.locations.insert(path.to_string(), write);
        Ok(out)
    }

    /// An unscoped compare-and-swap: `sql` and, when it changed no row, the
    /// binding it found, under one lock. `Ok(())` when it changed one.
    fn cas_unscoped(
        &self,
        what: &str,
        path: &str,
        sql: &str,
        args: &[&dyn rusqlite::ToSql],
    ) -> Result<(), CasError> {
        let found = {
            let conn = self.core.conn();
            conn.execute(sql, args)
                .map_err(|e| index_read_error(what, e))
                .and_then(|changed| match changed {
                    1 => Ok(None),
                    _ => binding_in(&conn, path).map(Some),
                })
        };
        match fail_stop_read(found) {
            None => Ok(()),
            Some(None) => Err(CasError::NotFound),
            Some(Some(actual)) => Err(CasError::Mismatch(actual)),
        }
    }
}

impl LocationIndex for SqliteLocationIndex {
    fn set(&self, path: &str, hash: Hash) {
        // §5.4 (0.8.2.21) — the boundary guard. The second of the two call
        // sites; the other is `MemoryLocationIndex`, which Opfs and Idb
        // delegate to. See `crate::path_is_storable`.
        if !crate::path_is_storable(path) {
            tracing::warn!(
                path = %path.escape_debug(),
                "sqlite location index: refused a write at a malformed path (§5.4)"
            );
            return;
        }
        // ⛔ In a scope a write is pending: one that cannot be kept refuses
        // the scope's commit, so it is never answered as a write that landed.
        if self
            .core
            .with_scope(|p| p.locations.insert(path.to_string(), Some(hash)))
            .is_some()
        {
            return;
        }
        // Outside a scope `set` has no error channel and nobody to answer: the
        // precedent `OpfsLocationIndex` follows, logged at `error`.
        let written = {
            let conn = self.core.conn();
            conn.execute(
                "INSERT OR REPLACE INTO locations (path, hash) VALUES (?1, ?2)",
                params![path, hash.to_bytes().as_slice()],
            )
        };
        if let Err(e) = written {
            tracing::error!(path = %path.escape_debug(), error = %e, "sqlite location set failed");
        }
    }

    fn get(&self, path: &str) -> Option<Hash> {
        fail_stop_read(self.read_binding(path))
    }

    fn has(&self, path: &str) -> bool {
        fail_stop_read(self.read_binding(path)).is_some()
    }

    fn remove(&self, path: &str) -> Option<Hash> {
        if scope::current().is_some() {
            let previous = fail_stop_read(self.read_binding(path));
            self.core
                .with_scope(|p| p.locations.insert(path.to_string(), None));
            return previous;
        }
        let removed = {
            let conn = self.core.conn();
            binding_in(&conn, path).and_then(|previous| {
                if previous.is_some() {
                    conn.execute("DELETE FROM locations WHERE path = ?1", params![path])
                        .map_err(|e| index_read_error("remove", e))?;
                }
                Ok(previous)
            })
        };
        fail_stop_read(removed)
    }

    fn compare_and_swap(&self, path: &str, expected: Hash, new_hash: Hash) -> Result<(), CasError> {
        if let Some(id) = scope::current() {
            return self.cas_scoped(id, path, |view| match view {
                None => Err(CasError::NotFound),
                Some(h) if h != expected => Err(CasError::Mismatch(h)),
                Some(_) => Ok((Some(new_hash), ())),
            });
        }
        self.cas_unscoped(
            "compare-and-swap",
            path,
            "UPDATE locations SET hash = ?1 WHERE path = ?2 AND hash = ?3",
            &[
                &new_hash.to_bytes().as_slice(),
                &path,
                &expected.to_bytes().as_slice(),
            ],
        )
    }

    fn compare_and_remove(&self, path: &str, expected: Hash) -> Result<Hash, CasError> {
        if let Some(id) = scope::current() {
            return self.cas_scoped(id, path, |view| match view {
                None => Err(CasError::NotFound),
                Some(h) if h != expected => Err(CasError::Mismatch(h)),
                Some(h) => Ok((None, h)),
            });
        }
        self.cas_unscoped(
            "compare-and-remove",
            path,
            "DELETE FROM locations WHERE path = ?1 AND hash = ?2",
            &[&path, &expected.to_bytes().as_slice()],
        )
        .map(|()| expected)
    }

    fn compare_and_create(&self, path: &str, new_hash: Hash) -> Result<(), CasError> {
        // V7 §3.9 v7.50: CAS-create — succeed only if the path is unbound.
        if let Some(id) = scope::current() {
            return self.cas_scoped(id, path, |view| match view {
                Some(h) => Err(CasError::Mismatch(h)),
                None => Ok((Some(new_hash), ())),
            });
        }
        // Atomic via SQLite's INSERT OR IGNORE: insert succeeds iff no row at
        // this path; row count == 1 means we created; == 0 means someone
        // already had a binding (look it up to report Mismatch).
        self.cas_unscoped(
            "compare-and-create",
            path,
            "INSERT OR IGNORE INTO locations (path, hash) VALUES (?1, ?2)",
            &[&path, &new_hash.to_bytes().as_slice()],
        )
    }

    fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        fail_stop_read(self.read_all(prefix))
    }

    /// ⛔ **A failed read or an undecodable record is `Err`** — the sync
    /// `get` stops on both.
    fn lookup<'a>(&'a self, path: &'a str) -> crate::IndexFuture<'a, Option<Hash>> {
        crate::index_ready(self.read_binding(path))
    }

    fn probe<'a>(&'a self, path: &'a str) -> crate::IndexFuture<'a, bool> {
        crate::index_ready(self.read_binding(path).map(|h| h.is_some()))
    }

    /// One `LIMIT`ed range query per page: never more than `limit + 1` rows
    /// read, whatever the prefix holds — unless the scope being polled has
    /// bindings pending under the prefix, when the page is cut from the whole
    /// view it sees.
    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> crate::IndexFuture<'a, crate::ScanPage> {
        if !self.scoped_under(prefix).is_empty() {
            return crate::index_ready(
                self.read_all(prefix)
                    .map(|all| crate::page_of(all, after, limit)),
            );
        }
        crate::index_ready(self.read_page(prefix, after, limit))
    }

    fn len_prefix(&self, prefix: &str) -> usize {
        if !self.scoped_under(prefix).is_empty() {
            return fail_stop_read(self.read_all(prefix)).len();
        }
        let upper = prefix_upper_bound(prefix);
        let counted = {
            let conn = self.core.conn();
            conn.query_row(
                "SELECT COUNT(*) FROM locations WHERE path >= ?1 AND (?2 IS NULL OR path < ?2)",
                params![prefix, upper],
                |row| row.get::<_, i64>(0),
            )
        };
        counted.unwrap_or_else(|e| fail_stop("location count", e)) as usize
    }
}

fn index_read_error(what: &str, e: impl std::fmt::Display) -> StoreError {
    StoreError::Internal(format!("storage_error: sqlite index {what}: {e}"))
}

fn decode_binding(path: &str, bytes: &[u8]) -> Result<Hash, StoreError> {
    Hash::from_bytes(bytes)
        .map_err(|e| index_read_error(&format!("record at {path:?} does not decode"), e))
}

impl SqliteLocationIndex {
    fn read_page(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> crate::IndexResult<crate::ScanPage> {
        // The range starts after the cursor when it is inside the prefix.
        let start = match after {
            Some(a) if a >= prefix => a,
            _ => prefix,
        };
        let exclusive = matches!(after, Some(a) if a >= prefix);
        let upper = prefix_upper_bound(prefix);
        let lower = if exclusive { "path > ?1" } else { "path >= ?1" };
        let sql = match upper {
            Some(_) => format!("SELECT path, hash FROM locations WHERE {lower} AND path < ?2 ORDER BY path LIMIT ?3"),
            None => format!("SELECT path, hash FROM locations WHERE {lower} AND ?2 IS NULL ORDER BY path LIMIT ?3"),
        };
        let fetch = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        let conn = self.core.conn();
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| index_read_error("scan", e))?;
        let rows = stmt
            .query_map(params![start, upper, fetch], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|e| index_read_error("scan", e))?;
        let mut entries = Vec::new();
        for row in rows {
            let (path, bytes) = row.map_err(|e| index_read_error("scan", e))?;
            let hash = decode_binding(&path, &bytes)?;
            entries.push(LocationEntry { path, hash });
        }
        Ok(crate::page_of(entries, after, limit))
    }
}

/// The least string above every string that starts with `prefix`, or `None`
/// when none exists (every character is `char::MAX`). SQLite's `BINARY`
/// collation is byte order, and UTF-8 preserves code-point order, so the
/// half-open range `[prefix, upper)` is exactly the paths under `prefix`.
///
/// ⛔ **Incremented by CHARACTER, never by byte.** The byte form produced
/// invalid UTF-8 for any prefix ending in a continuation byte `0xBF` (`¿` is
/// `C2 BF` → `C2 C0`), and its `String::from_utf8(..).expect(..)` panicked
/// with the connection lock held, poisoning it for every later read. A store
/// boundary MUST NOT assert (§5.4). Row:
/// `a_prefix_ending_in_a_continuation_byte_lists_and_counts_without_panicking`.
fn prefix_upper_bound(prefix: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while let Some(last) = chars.pop() {
        let next = match last as u32 {
            0xD7FF => Some('\u{E000}'),
            n => char::from_u32(n + 1),
        };
        if let Some(c) = next {
            chars.push(c);
            return Some(chars.into_iter().collect());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    // The index rows drive the index's synchronous storage primitives, which
    // step 5 keeps; the content rows read through `load`.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::test_suite;

    fn test_store() -> SqliteStore {
        SqliteStore::open_in_memory().unwrap()
    }

    fn make_entity(type_str: &str, data_str: &str) -> Entity {
        let data = entity_ecf::to_ecf(&entity_ecf::text(data_str));
        Entity::new(type_str, data).unwrap()
    }

    // --- ContentStore tests (via shared suite) ---

    #[test]
    fn test_content_store_put_get() {
        futures::executor::block_on(test_suite::test_content_store_put_get(
            &test_store().content_store(),
        ));
    }
    #[test]
    fn test_content_store_load_answers_what_was_put() {
        futures::executor::block_on(test_suite::test_content_store_load_answers_what_was_put(
            &test_store().content_store(),
        ));
    }

    /// The closed lists, as a browser store runs them: every case on a fresh
    /// in-memory database.
    #[test]
    fn the_whole_suite_runs_on_sqlite() {
        futures::executor::block_on(test_suite::run_content_cases(|| async {
            test_store().content_store()
        }));
        futures::executor::block_on(test_suite::run_index_cases(|| async {
            test_store().location_index()
        }));
    }
    #[test]
    fn test_content_store_header_answers_for_every_held_body() {
        futures::executor::block_on(
            test_suite::test_content_store_header_answers_for_every_held_body(
                &test_store().content_store(),
            ),
        );
    }

    // --- The read contract's failure half, on SQLite's own medium (K-54 (c)) ---

    #[test]
    fn a_failed_read_is_err_never_a_panic() {
        let store = test_store();
        let cs = store.content_store();
        let h = cs.put(make_entity("test/type", "held")).unwrap();
        store
            .connection()
            .lock()
            .unwrap()
            .execute_batch("DROP TABLE entities")
            .unwrap();
        assert!(
            test_suite::ready_now(cs.load(&h)).is_err(),
            "a read the medium failed is Err, not absence and not a panic"
        );
    }

    #[test]
    fn bytes_that_do_not_rehash_are_err_while_the_index_still_answers() {
        let store = test_store();
        let cs = store.content_store();
        let h = cs.put(make_entity("test/type", "held")).unwrap();
        store
            .connection()
            .lock()
            .unwrap()
            .execute(
                "UPDATE entities SET data = zeroblob(5) WHERE hash = ?1",
                params![h.to_bytes().as_slice()],
            )
            .unwrap();
        assert!(cs.has(&h));
        assert_eq!(
            cs.header(&h),
            Some(Header {
                entity_type: "test/type".into(),
                size: 5
            }),
            "header answers from the row's columns, without reading the body"
        );
        assert!(
            test_suite::ready_now(cs.load(&h)).is_err(),
            "bytes that do not re-hash to their key are never the entity"
        );
    }

    #[test]
    fn an_answered_write_survives_a_reopen() {
        let path = std::env::temp_dir().join(format!(
            "entity-store-sqlite-reopen-{}-{:?}.db",
            std::process::id(),
            std::time::SystemTime::now()
        ));
        let small = make_entity("test/type", "small");
        let large = test_suite::make_large_entity();
        {
            let store = SqliteStore::open(&path).unwrap();
            store.content_store().put(small.clone()).unwrap();
            store.content_store().put(large.clone()).unwrap();
            store.location_index().set("/p/a", small.content_hash);
        }
        let store = SqliteStore::open(&path).unwrap();
        let cs = store.content_store();
        assert_eq!(
            test_suite::ready_now(cs.load(&small.content_hash)).unwrap(),
            Some(small.clone())
        );
        assert_eq!(
            test_suite::ready_now(cs.load(&large.content_hash)).unwrap(),
            Some(large)
        );
        assert_eq!(store.location_index().get("/p/a"), Some(small.content_hash));
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
    #[test]
    fn test_content_store_has() {
        futures::executor::block_on(test_suite::test_content_store_has(
            &test_store().content_store(),
        ));
    }
    #[test]
    fn test_content_store_remove() {
        futures::executor::block_on(test_suite::test_content_store_remove(
            &test_store().content_store(),
        ));
    }
    #[test]
    fn test_content_store_len() {
        futures::executor::block_on(test_suite::test_content_store_len(
            &test_store().content_store(),
        ));
    }
    #[test]
    fn test_content_store_get_missing() {
        futures::executor::block_on(test_suite::test_content_store_get_missing(
            &test_store().content_store(),
        ));
    }
    #[test]
    fn test_content_store_put_overwrite() {
        futures::executor::block_on(test_suite::test_content_store_put_overwrite(
            &test_store().content_store(),
        ));
    }
    #[test]
    fn test_content_store_multiple_entities() {
        futures::executor::block_on(test_suite::test_content_store_multiple_entities(
            &test_store().content_store(),
        ));
    }

    // --- SQLite-specific ContentStore tests ---

    #[test]
    fn test_content_store_data_fidelity() {
        let store = test_store();
        let cs = store.content_store();
        let entity = make_entity("test/binary", "some data with special chars");
        let hash = cs.put(entity.clone()).unwrap();
        let retrieved = test_suite::ready_now(cs.load(&hash)).unwrap().unwrap();
        assert_eq!(retrieved.data, entity.data);
        assert_eq!(retrieved.entity_type, entity.entity_type);
    }

    // --- LocationIndex tests (via shared suite) ---

    #[test]
    fn test_location_index_set_get() {
        test_suite::test_location_index_set_get(&test_store().location_index());
    }
    #[test]
    fn test_location_index_has() {
        test_suite::test_location_index_has(&test_store().location_index());
    }
    #[test]
    fn test_location_index_remove() {
        test_suite::test_location_index_remove(&test_store().location_index());
    }
    #[test]
    fn test_location_index_get_missing() {
        test_suite::test_location_index_get_missing(&test_store().location_index());
    }
    #[test]
    fn test_location_index_overwrite() {
        test_suite::test_location_index_overwrite(&test_store().location_index());
    }
    #[test]
    fn test_location_index_list_prefix() {
        test_suite::test_location_index_list_prefix(&test_store().location_index());
    }
    #[test]
    fn test_location_index_list_all() {
        test_suite::test_location_index_list_all(&test_store().location_index());
    }
    #[test]
    fn test_location_index_list_empty() {
        test_suite::test_location_index_list_empty(&test_store().location_index());
    }

    #[test]
    fn test_location_index_list_no_match() {
        test_suite::test_location_index_list_no_match(&test_store().location_index());
    }

    #[test]
    fn test_location_index_len_prefix() {
        test_suite::test_location_index_len_prefix(&test_store().location_index());
    }

    /// ⛔ A record that does not decode is `Err` on every waiting read; the
    /// sync `get` answered it as unbound (absence for an error), which is why
    /// the waiting forms do not go through it.
    #[test]
    fn an_undecodable_index_record_is_an_error_or_a_stop_never_an_unbound_path() {
        fn now<T>(mut f: crate::IndexFuture<'_, T>) -> crate::IndexResult<T> {
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match f.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(v) => v,
                std::task::Poll::Pending => panic!("sqlite answers at once"),
            }
        }
        let store = test_store();
        let li = store.location_index();
        store
            .connection()
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO locations (path, hash) VALUES (?1, ?2)",
                params!["a/bad", &[0u8, 1, 2][..]],
            )
            .unwrap();
        // ⛔ The sync read does not answer it as unbound (K-60): it stops,
        // and leaves the connection usable for the reads that can say `Err`.
        let sync_get = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| li.get("a/bad")));
        assert!(
            sync_get.is_err(),
            "an undecodable binding is fail-stop, never unbound"
        );
        let sync_list = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| li.list("a/")));
        assert!(sync_list.is_err(), "and a listing never drops it");
        assert!(now(li.lookup("a/bad")).is_err());
        assert!(now(li.probe("a/bad")).is_err());
        assert!(now(li.scan("a/", None, 10)).is_err());
    }

    #[test]
    fn the_waiting_index_reads_agree_with_the_sync_reads() {
        test_suite::test_location_index_waiting_reads_agree_with_the_sync_reads(
            &test_store().location_index(),
        );
    }

    #[test]
    fn a_prefix_ending_in_a_continuation_byte_lists_and_counts_without_panicking() {
        test_suite::test_location_index_prefix_at_character_boundaries(
            &test_store().location_index(),
        );
    }

    // --- CAS tests (sqlite) ---

    #[test]
    fn test_cas_swap_match_succeeds() {
        test_suite::test_cas_swap_match_succeeds(&test_store().location_index());
    }
    #[test]
    fn test_cas_swap_mismatch_returns_actual() {
        test_suite::test_cas_swap_mismatch_returns_actual(&test_store().location_index());
    }
    #[test]
    fn test_cas_swap_missing_returns_not_found() {
        test_suite::test_cas_swap_missing_returns_not_found(&test_store().location_index());
    }
    #[test]
    fn test_cas_remove_match_succeeds() {
        test_suite::test_cas_remove_match_succeeds(&test_store().location_index());
    }
    #[test]
    fn test_cas_remove_mismatch_returns_actual() {
        test_suite::test_cas_remove_mismatch_returns_actual(&test_store().location_index());
    }
    #[test]
    fn test_cas_remove_missing_returns_not_found() {
        test_suite::test_cas_remove_missing_returns_not_found(&test_store().location_index());
    }

    // --- Persistence tests ---

    #[test]
    fn test_persistence_round_trip() {
        let dir = std::env::temp_dir().join(format!("entity_sqlite_test_{}", std::process::id()));
        let db_path = dir.join("test.db");
        std::fs::create_dir_all(&dir).unwrap();

        // Write data
        {
            let store = SqliteStore::open(&db_path).unwrap();
            let cs = store.content_store();
            let li = store.location_index();

            let e1 = make_entity("test/a", "alpha");
            let h1 = cs.put(e1).unwrap();
            li.set("path/a", h1);

            let e2 = make_entity("test/b", "beta");
            let h2 = cs.put(e2).unwrap();
            li.set("path/b", h2);
        }
        // Connection dropped — data should be on disk

        // Reopen and verify
        {
            let store = SqliteStore::open(&db_path).unwrap();
            let cs = store.content_store();
            let li = store.location_index();

            assert_eq!(cs.len(), 2);
            let h_a = li.get("path/a").unwrap();
            let entity_a = test_suite::ready_now(cs.load(&h_a)).unwrap().unwrap();
            assert_eq!(entity_a.entity_type, "test/a");

            let h_b = li.get("path/b").unwrap();
            let entity_b = test_suite::ready_now(cs.load(&h_b)).unwrap().unwrap();
            assert_eq!(entity_b.entity_type, "test/b");

            let entries = li.list("path/");
            assert_eq!(entries.len(), 2);
        }

        // Cleanup
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- A write scope is one transaction ---

    /// Pends once, waking its task: a scope parked between its write and
    /// its commit, so a row can look from outside it.
    struct YieldOnce(bool);
    impl std::future::Future for YieldOnce {
        type Output = ();
        fn poll(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<()> {
            if self.0 {
                return std::task::Poll::Ready(());
            }
            self.0 = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    }

    fn poll_once<F: std::future::Future + ?Sized>(
        f: std::pin::Pin<&mut F>,
    ) -> std::task::Poll<F::Output> {
        f.poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    }

    /// ⛔ **A scope's writes are its own until it commits**: read back inside
    /// it (body, header, binding, listing, count), seen by nobody outside, and
    /// all visible once it commits.
    #[test]
    fn a_scoped_write_is_seen_by_its_scope_and_by_nobody_else_until_it_commits() {
        let store = test_store();
        let (cs, li) = (store.content_store(), store.location_index());
        let e = make_entity("test/type", "scoped");
        let h = e.content_hash;
        let mut run = Box::pin(crate::scope::run(async {
            cs.put(e.clone()).unwrap();
            li.set("/p/a", h);
            assert!(
                cs.has(&h) && cs.header(&h).is_some(),
                "the scope reads its body"
            );
            assert_eq!(test_suite::ready_now(cs.load(&h)).unwrap(), Some(e.clone()));
            assert_eq!(li.get("/p/a"), Some(h), "the scope reads its binding");
            assert_eq!(li.list("/p/").len(), 1);
            assert_eq!((cs.len(), li.len_prefix("/p/")), (1, 1));
            YieldOnce(false).await;
        }));
        assert!(poll_once(run.as_mut()).is_pending());
        assert!(!cs.has(&h), "a pending body was seen outside its scope");
        assert_eq!(
            li.get("/p/a"),
            None,
            "a pending binding was seen outside its scope"
        );
        assert!(li.list("/p/").is_empty());
        assert_eq!((cs.len(), li.len_prefix("/p/")), (0, 0));
        let std::task::Poll::Ready(((), committed)) = poll_once(run.as_mut()) else {
            panic!("the scope did not finish");
        };
        committed.expect("committed");
        assert!(cs.has(&h));
        assert_eq!(li.get("/p/a"), Some(h));
    }

    /// ⛔ **A statement that fails at the commit lands NOTHING the scope wrote
    /// and refuses the commit**: the body and the other binding written before
    /// it roll back with it. Then the store is still usable.
    #[test]
    fn a_commit_that_fails_lands_nothing_the_scope_wrote() {
        let store = test_store();
        let (cs, li) = (store.content_store(), store.location_index());
        store
            .connection()
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER refuse BEFORE INSERT ON locations WHEN NEW.path = '/p/refused' \
                 BEGIN SELECT RAISE(ABORT, 'refused by a test'); END;",
            )
            .unwrap();
        let e = make_entity("test/type", "never kept");
        let h = e.content_hash;
        let ((), committed) = futures::executor::block_on(crate::scope::run(async {
            cs.put(e.clone()).unwrap();
            li.set("/p/a", h);
            li.set("/p/refused", h);
        }));
        let err = committed.expect_err("a failed statement was answered as kept");
        assert!(err.to_string().contains("nothing landed"), "{err}");
        assert!(!cs.has(&h), "the body landed from a refused commit");
        assert_eq!(
            li.get("/p/a"),
            None,
            "a binding landed from a refused commit"
        );
        assert_eq!(li.get("/p/refused"), None);
        // Usable after: an unscoped write and a scoped one both land.
        cs.put(e.clone()).unwrap();
        let ((), again) = futures::executor::block_on(crate::scope::run(async {
            li.set("/p/a", h);
        }));
        again.unwrap();
        assert_eq!(li.get("/p/a"), Some(h));
    }

    /// ⛔ **Two open scopes cannot both win one compare-and-swap**: the second
    /// compares against the first's pending write. And a scope whose CAS
    /// relied on a binding that changed before it committed is refused,
    /// never kept over the change.
    #[test]
    fn a_compare_and_swap_in_a_scope_is_never_a_lost_update() {
        let store = test_store();
        let li = store.location_index();
        let [x, y, z, w] = ["x", "y", "z", "w"].map(|d| make_entity("test/type", d).content_hash);
        li.set("/p/a", x);
        let mut first = Box::pin(crate::scope::run(async {
            li.compare_and_swap("/p/a", x, y).unwrap();
            YieldOnce(false).await;
        }));
        assert!(poll_once(first.as_mut()).is_pending());
        let ((), _) = futures::executor::block_on(crate::scope::run(async {
            assert_eq!(
                li.compare_and_swap("/p/a", x, z),
                Err(CasError::Mismatch(y)),
                "two scopes both won one path"
            );
        }));
        let std::task::Poll::Ready(((), kept)) = poll_once(first.as_mut()) else {
            panic!("the scope did not finish");
        };
        kept.unwrap();
        assert_eq!(li.get("/p/a"), Some(y));

        let mut overtaken = Box::pin(crate::scope::run(async {
            li.compare_and_swap("/p/a", y, z).unwrap();
            YieldOnce(false).await;
        }));
        assert!(poll_once(overtaken.as_mut()).is_pending());
        li.set("/p/a", w); // unscoped, kept at once
        let std::task::Poll::Ready(((), refused)) = poll_once(overtaken.as_mut()) else {
            panic!("the scope did not finish");
        };
        assert!(
            refused.is_err(),
            "a CAS was kept over a binding that changed under it"
        );
        assert_eq!(li.get("/p/a"), Some(w));
    }

    /// ⛔ **A read that fails with no error channel stops its caller and leaves
    /// the store usable**: it panics after the connection lock is released,
    /// and the lock never poisons. `has` used to `.expect` holding it, and
    /// every later operation on the peer panicked on the poisoned lock.
    #[test]
    fn a_failed_sync_read_leaves_the_store_usable() {
        let store = test_store();
        let cs = store.content_store();
        let e = make_entity("test/type", "held");
        store
            .connection()
            .lock()
            .unwrap()
            .execute_batch("ALTER TABLE entities RENAME TO gone")
            .unwrap();
        let stopped =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cs.has(&e.content_hash)));
        assert!(stopped.is_err(), "a failed read answered as absent");
        store
            .connection()
            .lock()
            .expect("the connection lock was poisoned")
            .execute_batch("ALTER TABLE gone RENAME TO entities")
            .unwrap();
        cs.put(e.clone()).unwrap();
        assert!(
            cs.has(&e.content_hash),
            "the store was not usable after the failed read"
        );
    }

    // --- Shared connection test ---

    #[test]
    fn test_shared_connection() {
        let store = test_store();
        let cs = store.content_store();
        let li = store.location_index();

        // Write via content store, read via location index (same db)
        let entity = make_entity("test/shared", "data");
        let hash = cs.put(entity).unwrap();
        li.set("shared/path", hash);

        // Both see the data
        assert!(cs.has(&hash));
        assert_eq!(li.get("shared/path"), Some(hash));
    }
}

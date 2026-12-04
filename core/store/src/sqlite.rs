//! SQLite-backed ContentStore and LocationIndex implementations.
//!
//! Feature-gated behind `sqlite`. Provides durable persistence with
//! WAL mode for concurrent read access.

use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, OptionalExtension};

use entity_entity::Entity;
use entity_hash::Hash;

use crate::{
    rehashes, CasError, ContentStore, Header, LoadFuture, LoadResult, LocationEntry, LocationIndex,
    StoreError,
};

// ---------------------------------------------------------------------------
// SqliteStore — factory holding a shared connection
// ---------------------------------------------------------------------------

/// Factory that opens a SQLite database and produces both `ContentStore` and
/// `LocationIndex` implementations sharing the same connection.
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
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
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Get a clone of the shared database connection.
    ///
    /// Extensions (e.g., query indexes) can use this to create additional
    /// tables in the same database, sharing the connection.
    pub fn connection(&self) -> Arc<Mutex<Connection>> {
        self.conn.clone()
    }

    /// Get a `SqliteContentStore` sharing this database connection.
    pub fn content_store(&self) -> SqliteContentStore {
        SqliteContentStore {
            conn: self.conn.clone(),
        }
    }

    /// Get a `SqliteLocationIndex` sharing this database connection.
    pub fn location_index(&self) -> SqliteLocationIndex {
        SqliteLocationIndex {
            conn: self.conn.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// SqliteContentStore
// ---------------------------------------------------------------------------

/// Content-addressed entity store backed by SQLite.
pub struct SqliteContentStore {
    conn: Arc<Mutex<Connection>>,
}

impl ContentStore for SqliteContentStore {
    fn put(&self, entity: Entity) -> Result<Hash, StoreError> {
        let hash_bytes = entity.content_hash.to_bytes();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO entities (hash, entity_type, data) VALUES (?1, ?2, ?3)",
            params![hash_bytes.as_slice(), entity.entity_type, entity.data],
        )
        .map_err(|e| StoreError::Internal(format!("sqlite put: {e}")))?;
        Ok(entity.content_hash)
    }

    /// ⚠ No error channel: a failed read panics here, as it always has. A caller
    /// that can await reads through [`ContentStore::load`], where it is `Err`.
    fn get(&self, hash: &Hash) -> Option<Entity> {
        self.read_body(hash)
            .unwrap_or_else(|e| panic!("sqlite get failed: {e}"))
    }

    fn has(&self, hash: &Hash) -> bool {
        let hash_bytes = hash.to_bytes();
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT 1 FROM entities WHERE hash = ?1",
            params![hash_bytes.as_slice()],
            |_| Ok(()),
        )
        .optional()
        .expect("sqlite has query failed")
        .is_some()
    }

    fn remove(&self, hash: &Hash) -> bool {
        let hash_bytes = hash.to_bytes();
        let conn = self.conn.lock().unwrap();
        let count = conn
            .execute(
                "DELETE FROM entities WHERE hash = ?1",
                params![hash_bytes.as_slice()],
            )
            .expect("sqlite remove failed");
        count > 0
    }

    fn len(&self) -> usize {
        let conn = self.conn.lock().unwrap();
        conn.query_row("SELECT COUNT(*) FROM entities", [], |row| {
            row.get::<_, i64>(0)
        })
        .expect("sqlite len failed") as usize
    }

    /// From the row's columns, never its body: `length()` of a blob is read
    /// from the record header, so a large body is not paged in to answer it.
    fn header(&self, hash: &Hash) -> Option<Header> {
        let hash_bytes = hash.to_bytes();
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT entity_type, length(data) FROM entities WHERE hash = ?1",
            params![hash_bytes.as_slice()],
            |row| {
                Ok(Header {
                    entity_type: row.get(0)?,
                    size: row.get::<_, i64>(1)? as u64,
                })
            },
        )
        .optional()
        .expect("sqlite header query failed")
    }

    /// **A failed read is `Err`, never a panic and never absence**, and bytes
    /// that do not re-hash to their key are `Err` too ([`LoadResult`]).
    fn load<'a>(&'a self, hash: &'a Hash) -> LoadFuture<'a> {
        Box::pin(std::future::ready(self.read_body(hash)))
    }
}

impl SqliteContentStore {
    fn read_body(&self, hash: &Hash) -> LoadResult {
        let hash_bytes = hash.to_bytes();
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT entity_type, data FROM entities WHERE hash = ?1",
                params![hash_bytes.as_slice()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
            .map_err(|e| {
                StoreError::Internal(format!("storage_error: sqlite read of {hash}: {e}"))
            })?;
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
    conn: Arc<Mutex<Connection>>,
}

/// ⛔ **A binding row whose hash does not decode stops the process** — the
/// synchronous reads' half of *index reads are fail-stop* (PLAN-2026-11-18-a
/// §0). `get` answered it `None` and `list` dropped the row, so every
/// synchronous index read left under step 4's allow — a revocation view's
/// `locate`, role's `is_excluded`, identity's cap effects — read a corrupt
/// marker or exclusion as ABSENT and failed open (browser-rust K-60). The
/// waiting reads (`lookup`, `scan`) answer it `Err`; a synchronous read has
/// no error channel, so it does not answer.
fn fail_stop_hash(path: &str, bytes: &[u8]) -> Hash {
    Hash::from_bytes(bytes).unwrap_or_else(|e| {
        panic!("sqlite location index: the binding at {path} holds an undecodable hash ({e}); a corrupt index is fail-stop")
    })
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
        let hash_bytes = hash.to_bytes();
        let conn = self.conn.lock().unwrap();
        // ⛔ Was `.expect("sqlite location set failed")`. A store boundary MUST
        // NOT assert (§5.4, 0.8.2.21): this is on the tree-write path that every
        // inbound EXECUTE can reach, so a disk-full or locked-database error was
        // a panic in the dispatch task. `set` has no error channel — the same
        // shape `OpfsLocationIndex` already answers with
        // `log_swallowed_journal_failure`, and this follows that precedent
        // rather than inventing a second one.
        if let Err(e) = conn.execute(
            "INSERT OR REPLACE INTO locations (path, hash) VALUES (?1, ?2)",
            params![path, hash_bytes.as_slice()],
        ) {
            tracing::error!(path = %path.escape_debug(), error = %e, "sqlite location set failed");
        }
    }

    fn get(&self, path: &str) -> Option<Hash> {
        let bytes = {
            let conn = self.conn.lock().unwrap();
            conn.query_row(
                "SELECT hash FROM locations WHERE path = ?1",
                params![path],
                |row| {
                    let bytes: Vec<u8> = row.get(0)?;
                    Ok(bytes)
                },
            )
            .optional()
            .expect("sqlite location get query failed")
        };
        // Decoded once the lock is released (a fail-stop panic must not poison it).
        bytes.map(|bytes| fail_stop_hash(path, &bytes))
    }

    fn has(&self, path: &str) -> bool {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT 1 FROM locations WHERE path = ?1",
            params![path],
            |_| Ok(()),
        )
        .optional()
        .expect("sqlite location has query failed")
        .is_some()
    }

    fn remove(&self, path: &str) -> Option<Hash> {
        let conn = self.conn.lock().unwrap();
        // Get the hash before deleting
        let hash = conn
            .query_row(
                "SELECT hash FROM locations WHERE path = ?1",
                params![path],
                |row| {
                    let bytes: Vec<u8> = row.get(0)?;
                    Ok(bytes)
                },
            )
            .optional()
            .expect("sqlite location remove select failed");

        if let Some(hash_bytes) = hash {
            conn.execute("DELETE FROM locations WHERE path = ?1", params![path])
                .expect("sqlite location remove delete failed");
            drop(conn);
            Some(fail_stop_hash(path, &hash_bytes))
        } else {
            None
        }
    }

    fn compare_and_swap(&self, path: &str, expected: Hash, new_hash: Hash) -> Result<(), CasError> {
        let expected_bytes = expected.to_bytes();
        let new_bytes = new_hash.to_bytes();
        let conn = self.conn.lock().unwrap();
        let updated = conn
            .execute(
                "UPDATE locations SET hash = ?1 WHERE path = ?2 AND hash = ?3",
                params![new_bytes.as_slice(), path, expected_bytes.as_slice()],
            )
            .expect("sqlite CAS swap failed");
        if updated == 1 {
            return Ok(());
        }
        match conn
            .query_row(
                "SELECT hash FROM locations WHERE path = ?1",
                params![path],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .expect("sqlite CAS swap lookup failed")
        {
            None => Err(CasError::NotFound),
            Some(bytes) => {
                let actual =
                    Hash::from_bytes(&bytes).expect("corrupted hash bytes in locations table");
                Err(CasError::Mismatch(actual))
            }
        }
    }

    fn compare_and_remove(&self, path: &str, expected: Hash) -> Result<Hash, CasError> {
        let expected_bytes = expected.to_bytes();
        let conn = self.conn.lock().unwrap();
        let removed = conn
            .execute(
                "DELETE FROM locations WHERE path = ?1 AND hash = ?2",
                params![path, expected_bytes.as_slice()],
            )
            .expect("sqlite CAS remove failed");
        if removed == 1 {
            return Ok(expected);
        }
        match conn
            .query_row(
                "SELECT hash FROM locations WHERE path = ?1",
                params![path],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .expect("sqlite CAS remove lookup failed")
        {
            None => Err(CasError::NotFound),
            Some(bytes) => {
                let actual =
                    Hash::from_bytes(&bytes).expect("corrupted hash bytes in locations table");
                Err(CasError::Mismatch(actual))
            }
        }
    }

    fn compare_and_create(&self, path: &str, new_hash: Hash) -> Result<(), CasError> {
        // V7 §3.9 v7.50: CAS-create — succeed only if the path is unbound.
        // Atomic via SQLite's INSERT OR IGNORE: insert succeeds iff no row at
        // this path; row count == 1 means we created; == 0 means someone
        // already had a binding (look it up to report Mismatch).
        let new_bytes = new_hash.to_bytes();
        let conn = self.conn.lock().unwrap();
        let inserted = conn
            .execute(
                "INSERT OR IGNORE INTO locations (path, hash) VALUES (?1, ?2)",
                params![path, new_bytes.as_slice()],
            )
            .expect("sqlite CAS create failed");
        if inserted == 1 {
            return Ok(());
        }
        match conn
            .query_row(
                "SELECT hash FROM locations WHERE path = ?1",
                params![path],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .expect("sqlite CAS create lookup failed")
        {
            None => {
                // Insert failed with zero rows but no row present — shouldn't
                // happen under SQLite's serializable model; treat as a benign
                // race (caller retries).
                Err(CasError::NotFound)
            }
            Some(bytes) => {
                let actual =
                    Hash::from_bytes(&bytes).expect("corrupted hash bytes in locations table");
                Err(CasError::Mismatch(actual))
            }
        }
    }

    fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        let read = |stmt: &mut rusqlite::Statement<'_>, args: &[&dyn rusqlite::ToSql]| {
            stmt.query_map(args, |row| {
                let path: String = row.get(0)?;
                let hash_bytes: Vec<u8> = row.get(1)?;
                Ok((path, hash_bytes))
            })
            .expect("sqlite list query failed")
            .map(|r| r.expect("sqlite list row read failed"))
            .collect::<Vec<(String, Vec<u8>)>>()
        };
        let rows = {
            let conn = self.conn.lock().unwrap();
            if prefix.is_empty() {
                // List all entries
                let mut stmt = conn
                    .prepare("SELECT path, hash FROM locations ORDER BY path")
                    .expect("sqlite list prepare failed");
                read(&mut stmt, &[])
            } else {
                match prefix_upper_bound(prefix) {
                    // Every character is `char::MAX`: nothing sorts above the range.
                    None => {
                        let mut stmt = conn
                            .prepare(
                                "SELECT path, hash FROM locations WHERE path >= ?1 ORDER BY path",
                            )
                            .expect("sqlite list prepare failed");
                        read(&mut stmt, &[&prefix])
                    }
                    Some(upper_str) => {
                        let mut stmt = conn
                            .prepare(
                                "SELECT path, hash FROM locations WHERE path >= ?1 AND path < ?2 ORDER BY path",
                            )
                            .expect("sqlite list prepare failed");
                        read(&mut stmt, &[&prefix, &upper_str])
                    }
                }
            }
        };
        // Decoded once the connection lock is released: a fail-stop panic must
        // not poison it.
        rows.into_iter()
            .map(|(path, bytes)| {
                let hash = fail_stop_hash(&path, &bytes);
                LocationEntry { path, hash }
            })
            .collect()
    }

    /// ⛔ **A failed read or an undecodable record is `Err`** — the sync
    /// `get` answers the second as unbound and panics on the first.
    fn lookup<'a>(&'a self, path: &'a str) -> crate::IndexFuture<'a, Option<Hash>> {
        crate::index_ready(self.read_binding(path))
    }

    fn probe<'a>(&'a self, path: &'a str) -> crate::IndexFuture<'a, bool> {
        crate::index_ready(self.read_binding(path).map(|h| h.is_some()))
    }

    /// One `LIMIT`ed range query per page: never more than `limit + 1` rows
    /// read, whatever the prefix holds.
    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> crate::IndexFuture<'a, crate::ScanPage> {
        crate::index_ready(self.read_page(prefix, after, limit))
    }

    fn len_prefix(&self, prefix: &str) -> usize {
        let conn = self.conn.lock().unwrap();

        if prefix.is_empty() {
            return conn
                .query_row("SELECT COUNT(*) FROM locations", [], |row| {
                    row.get::<_, i64>(0)
                })
                .map(|n| n as usize)
                .unwrap_or(0);
        }

        let upper = prefix_upper_bound(prefix);
        let Some(upper_str) = upper else {
            return conn
                .query_row(
                    "SELECT COUNT(*) FROM locations WHERE path >= ?1",
                    params![prefix],
                    |row| row.get::<_, i64>(0),
                )
                .map(|n| n as usize)
                .unwrap_or(0);
        };
        conn.query_row(
            "SELECT COUNT(*) FROM locations WHERE path >= ?1 AND path < ?2",
            params![prefix, upper_str],
            |row| row.get::<_, i64>(0),
        )
        .map(|n| n as usize)
        .unwrap_or(0)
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
    fn read_binding(&self, path: &str) -> crate::IndexResult<Option<Hash>> {
        let conn = self.conn.lock().unwrap();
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
        let conn = self.conn.lock().unwrap();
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
        test_suite::test_content_store_put_get(&test_store().content_store());
    }
    #[test]
    fn test_content_store_load_answers_what_was_put() {
        test_suite::test_content_store_load_answers_what_was_put(
            &test_store().content_store(),
            &test_suite::ready_now,
        );
    }
    #[test]
    fn test_content_store_header_answers_for_every_held_body() {
        test_suite::test_content_store_header_answers_for_every_held_body(
            &test_store().content_store(),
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
        test_suite::test_content_store_has(&test_store().content_store());
    }
    #[test]
    fn test_content_store_remove() {
        test_suite::test_content_store_remove(&test_store().content_store());
    }
    #[test]
    fn test_content_store_len() {
        test_suite::test_content_store_len(&test_store().content_store());
    }
    #[test]
    fn test_content_store_get_missing() {
        test_suite::test_content_store_get_missing(&test_store().content_store());
    }
    #[test]
    fn test_content_store_put_overwrite() {
        test_suite::test_content_store_put_overwrite(&test_store().content_store());
    }
    #[test]
    fn test_content_store_multiple_entities() {
        test_suite::test_content_store_multiple_entities(&test_store().content_store());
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
        li.conn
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

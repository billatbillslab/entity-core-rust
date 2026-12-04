//! SQLite-backed query indexes.
//!
//! Stores type, reverse hash, and path link indexes in SQL tables
//! within the same database as content/locations. No rebuild needed
//! on restart — indexes are persistent.
//!
//! ⛔ **Derived state commits with the binding or not at all** (G-20c-2 F-1;
//! store DRAFT 3 §7.2). Inside a write scope these rows are held for the scope
//! (a `Delta`), read back by it, and written **inside the scope's one SQLite
//! transaction** ([`SqliteStore::attach`]) — never straight to the connection
//! in Phase 1, where a refused commit left query rows for a binding that never
//! landed. Outside a scope a write is kept when it returns, as the store's own
//! unscoped writes are, and a failure is logged at `error` (the precedent
//! `SqliteLocationIndex::set` follows): no `.expect` with the connection
//! locked.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use rusqlite::{params, Connection};

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::scope::{self, ScopeId};
use entity_store::sqlite::{SqliteDerived, SqliteStore};
use entity_store::StoreError;
use entity_types::TypeRegistry;

use crate::index::{QueryIndexStore, RefEntry, TypeIndexEntry};
use crate::pending::{Delta, IndexRows};

/// Query indexes stored in SQLite tables.
///
/// Shares the same database connection as `SqliteContentStore` and
/// `SqliteLocationIndex`, and the same write scopes: created over the
/// [`SqliteStore`] they index.
pub struct SqliteQueryIndexes {
    shared: Arc<Shared>,
}

struct Shared {
    store: SqliteStore,
    conn: Arc<Mutex<Connection>>,
    type_registry: TypeRegistry,
    deltas: Mutex<HashMap<ScopeId, Delta>>,
}

/// A lock that never poisons, as the store's own: a reader that stopped
/// (fail-stop, below) did so with the lock released.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// ⛔ **A failed read in a form with no error channel stops the caller**, as
/// `SqliteLocationIndex::get` does — never a row dropped, which answers fewer
/// matches as if they were absent. Called with the lock released.
fn fail_stop(what: &str, e: impl std::fmt::Display) -> ! {
    panic!("sqlite query index {what} failed ({e}); a read with no error channel is fail-stop")
}

impl SqliteQueryIndexes {
    /// Create query index tables in `store`'s database, attached to its write
    /// scopes.
    pub fn new(store: &SqliteStore) -> Result<Self, StoreError> {
        let conn = store.connection();
        {
            let db = lock(&conn);
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS query_type_index (
                     entity_type TEXT NOT NULL,
                     path        TEXT NOT NULL,
                     hash        BLOB NOT NULL,
                     PRIMARY KEY (path)
                 );
                 CREATE INDEX IF NOT EXISTS idx_query_type ON query_type_index(entity_type);

                 CREATE TABLE IF NOT EXISTS query_reverse_hash (
                     ref_hash    BLOB NOT NULL,
                     source_path TEXT NOT NULL,
                     source_type TEXT NOT NULL,
                     field_name  TEXT NOT NULL,
                     PRIMARY KEY (ref_hash, source_path, field_name)
                 );
                 CREATE INDEX IF NOT EXISTS idx_ref_hash ON query_reverse_hash(ref_hash);

                 CREATE TABLE IF NOT EXISTS query_path_link (
                     ref_path    TEXT NOT NULL,
                     source_path TEXT NOT NULL,
                     source_type TEXT NOT NULL,
                     field_name  TEXT NOT NULL,
                     PRIMARY KEY (ref_path, source_path, field_name)
                 );
                 CREATE INDEX IF NOT EXISTS idx_ref_path ON query_path_link(ref_path);",
            )
            .map_err(|e| StoreError::Internal(format!("query index init: {e}")))?;
        }

        let type_registry = TypeRegistry::new();
        entity_types::register_core_types(&type_registry);

        let shared = Arc::new(Shared {
            store: store.clone(),
            conn,
            type_registry,
            deltas: Mutex::new(HashMap::new()),
        });
        let derived: std::sync::Weak<dyn SqliteDerived> = Arc::downgrade(&shared) as _;
        store.attach(derived);
        Ok(Self { shared })
    }

    /// Hold `f` for the scope being polled, or apply it in its own
    /// transaction now.
    fn write(&self, what: &str, path: &str, f: impl FnOnce(&mut Delta)) {
        if let Some(id) = self.shared.store.enlist() {
            f(lock(&self.shared.deltas).entry(id).or_default());
            return;
        }
        let mut once = Delta::default();
        f(&mut once);
        let written = {
            let mut conn = lock(&self.shared.conn);
            conn.transaction().and_then(|tx| {
                write_delta(&tx, &once)?;
                tx.commit()
            })
        };
        if let Err(e) = written {
            tracing::error!(path = %path.escape_debug(), error = %e, "sqlite query index {what} failed");
        }
    }

    /// The scope being polled's delta laid over `committed`.
    fn seen<T>(&self, committed: T, overlay: impl FnOnce(&Delta, T) -> T) -> T {
        let Some(id) = scope::current() else {
            return committed;
        };
        match lock(&self.shared.deltas).get(&id) {
            Some(delta) => overlay(delta, committed),
            None => committed,
        }
    }

    fn read<T>(&self, what: &str, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> T {
        let read = f(&lock(&self.shared.conn));
        read.unwrap_or_else(|e| fail_stop(what, e))
    }
}

impl SqliteDerived for Shared {
    fn apply(&self, scope: ScopeId, tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
        match lock(&self.deltas).get(&scope) {
            Some(delta) => write_delta(tx, delta),
            None => Ok(()),
        }
    }

    fn forget(&self, scope: ScopeId) {
        lock(&self.deltas).remove(&scope);
    }
}

/// Every row change `delta` holds, on `conn` (a transaction).
fn write_delta(conn: &Connection, delta: &Delta) -> rusqlite::Result<()> {
    for (path, change) in &delta.changes {
        if change.cleared {
            conn.execute(
                "DELETE FROM query_type_index WHERE path = ?1",
                params![path],
            )?;
            conn.execute(
                "DELETE FROM query_reverse_hash WHERE source_path = ?1",
                params![path],
            )?;
            conn.execute(
                "DELETE FROM query_path_link WHERE source_path = ?1",
                params![path],
            )?;
        }
        for rows in &change.added {
            conn.execute(
                "INSERT OR REPLACE INTO query_type_index (entity_type, path, hash) VALUES (?1, ?2, ?3)",
                params![rows.entity_type, path, rows.hash.to_bytes().as_slice()],
            )?;
            for (ref_hash, field_name) in &rows.hash_refs {
                conn.execute(
                    "INSERT OR REPLACE INTO query_reverse_hash (ref_hash, source_path, source_type, field_name) VALUES (?1, ?2, ?3, ?4)",
                    params![ref_hash.to_bytes().as_slice(), path, rows.entity_type, field_name],
                )?;
            }
            for (ref_path, field_name) in &rows.path_refs {
                conn.execute(
                    "INSERT OR REPLACE INTO query_path_link (ref_path, source_path, source_type, field_name) VALUES (?1, ?2, ?3, ?4)",
                    params![ref_path, path, rows.entity_type, field_name],
                )?;
            }
        }
    }
    Ok(())
}

/// `(path, hash)` rows of a type-index select; an undecodable hash is `Err`.
fn type_rows(
    conn: &Connection,
    sql: &str,
    args: impl rusqlite::Params,
) -> rusqlite::Result<Vec<TypeIndexEntry>> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(args, |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (path, hash_bytes) = row?;
        let hash = Hash::from_bytes(&hash_bytes).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                1,
                rusqlite::types::Type::Blob,
                format!("the hash indexed at {path:?}: {e}").into(),
            )
        })?;
        out.push(TypeIndexEntry { path, hash });
    }
    Ok(out)
}

/// The rows of a reference-index select.
fn ref_rows(
    conn: &Connection,
    sql: &str,
    args: impl rusqlite::Params,
) -> rusqlite::Result<Vec<RefEntry>> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(args, |row| {
        Ok(RefEntry {
            source_path: row.get(0)?,
            source_type: row.get(1)?,
            field_name: row.get(2)?,
        })
    })?;
    rows.collect()
}

impl QueryIndexStore for SqliteQueryIndexes {
    fn add_entries_for_entity(&self, path: &str, entity: &Entity) {
        let rows = IndexRows::of(entity, &self.shared.type_registry);
        self.write("insert", path, |d| d.add(path, rows));
    }

    fn remove_entries_for_path(&self, path: &str) {
        self.write("delete", path, |d| d.remove(path));
    }

    fn query_type_index(&self, type_filter: &str) -> Vec<TypeIndexEntry> {
        let committed = self.read("type index select", |conn| {
            if type_filter == "*" {
                return type_rows(
                    conn,
                    "SELECT path, hash FROM query_type_index ORDER BY path",
                    [],
                );
            }
            if let Some(prefix) = type_filter.strip_suffix("/*") {
                // ⛔ A literal, case-sensitive prefix, as `QueryIndexes` answers
                // it — never `LIKE`, which reads `_`/`%` in the prefix as
                // wildcards and ignores ASCII case. `substr`/`length` count
                // characters on both sides, so the comparison is exact. Row:
                // `a_type_glob_is_a_literal_case_sensitive_prefix_as_in_memory`.
                let prefix_with_slash = format!("{prefix}/");
                return type_rows(
                    conn,
                    "SELECT path, hash FROM query_type_index \
                     WHERE substr(entity_type, 1, length(?1)) = ?1 ORDER BY path",
                    params![prefix_with_slash],
                );
            }
            type_rows(
                conn,
                "SELECT path, hash FROM query_type_index WHERE entity_type = ?1 ORDER BY path",
                params![type_filter],
            )
        });
        self.seen(committed, |d, c| d.overlay_types(c, type_filter))
    }

    fn query_reverse_index(&self, hash: &Hash) -> Vec<RefEntry> {
        let hash_bytes = hash.to_bytes();
        let committed = self.read("reverse hash select", |conn| {
            ref_rows(
                conn,
                "SELECT source_path, source_type, field_name FROM query_reverse_hash WHERE ref_hash = ?1",
                params![hash_bytes.as_slice()],
            )
        });
        self.seen(committed, |d, c| {
            d.overlay_refs(c, |rows| {
                rows.hash_refs
                    .iter()
                    .filter(|(h, _)| h == hash)
                    .map(|(_, f)| f.clone())
                    .collect()
            })
        })
    }

    fn query_path_link_index(&self, path: &str) -> Vec<RefEntry> {
        let committed = self.read("path link select", |conn| {
            ref_rows(
                conn,
                "SELECT source_path, source_type, field_name FROM query_path_link WHERE ref_path = ?1",
                params![path],
            )
        });
        self.seen(committed, |d, c| {
            d.overlay_refs(c, |rows| {
                rows.path_refs
                    .iter()
                    .filter(|(p, _)| p == path)
                    .map(|(_, f)| f.clone())
                    .collect()
            })
        })
    }

    fn clear(&self) {
        lock(&self.shared.deltas).clear();
        let cleared = {
            let conn = lock(&self.shared.conn);
            conn.execute_batch(
                "DELETE FROM query_type_index; DELETE FROM query_reverse_hash; \
                 DELETE FROM query_path_link;",
            )
        };
        if let Err(e) = cleared {
            tracing::error!(error = %e, "sqlite query index clear failed");
        }
    }

    /// The rows live in the same database as the bindings, in the same
    /// transactions: they survive a restart with them.
    fn is_persistent(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entity_entity::Entity;
    use entity_store::sqlite::SqliteStore;

    fn make_entity(type_str: &str, data: entity_ecf::Value) -> Entity {
        Entity::new(type_str, entity_ecf::to_ecf(&data)).unwrap()
    }

    fn test_indexes() -> SqliteQueryIndexes {
        let store = SqliteStore::open_in_memory().unwrap();
        SqliteQueryIndexes::new(&store).unwrap()
    }

    /// ⛔ A type glob is a case-sensitive PREFIX, as `QueryIndexes` answers
    /// it. `LIKE` made `_` and `%` in the prefix wildcards and ignored ASCII
    /// case, so `my_app/*` matched `myXapp/…` and `MY_APP/…` here and nowhere
    /// else.
    #[test]
    fn a_type_glob_is_a_literal_case_sensitive_prefix_as_in_memory() {
        let sqlite = test_indexes();
        let memory = crate::QueryIndexes::new();
        let types = [
            "my_app/t",
            "myXapp/t",
            "MY_APP/t",
            "my%app/t",
            "my_app/u/v",
            "my_ap/t",
        ];
        for (i, t) in types.iter().enumerate() {
            let e = make_entity(
                t,
                entity_ecf::cbor_map! { "i" => entity_ecf::text(i.to_string()) },
            );
            sqlite.add_entries_for_entity(&format!("p/{i}"), &e);
            memory.add_entries_for_entity(&format!("p/{i}"), &e);
        }
        for filter in [
            "my_app/*", "my%app/*", "MY_APP/*", "my_a/*", "*", "my_app/t",
        ] {
            let paths = |v: Vec<TypeIndexEntry>| {
                let mut p: Vec<String> = v.into_iter().map(|e| e.path).collect();
                p.sort();
                p
            };
            assert_eq!(
                paths(sqlite.query_type_index(filter)),
                paths(memory.query_type_index(filter)),
                "type filter {filter:?}"
            );
        }
    }

    #[test]
    fn test_type_index_add_query() {
        let idx = test_indexes();
        let e1 = make_entity(
            "app/user",
            entity_ecf::cbor_map! { "name" => entity_ecf::text("alice") },
        );
        let e2 = make_entity(
            "app/user",
            entity_ecf::cbor_map! { "name" => entity_ecf::text("bob") },
        );
        let e3 = make_entity(
            "app/order",
            entity_ecf::cbor_map! { "id" => entity_ecf::text("o1") },
        );

        idx.add_entries_for_entity("users/alice", &e1);
        idx.add_entries_for_entity("users/bob", &e2);
        idx.add_entries_for_entity("orders/o1", &e3);

        assert_eq!(idx.query_type_index("app/user").len(), 2);
        assert_eq!(idx.query_type_index("app/order").len(), 1);
        assert_eq!(idx.query_type_index("app/*").len(), 3);
        assert_eq!(idx.query_type_index("*").len(), 3);
        assert!(idx.query_type_index("other/type").is_empty());
    }

    #[test]
    fn test_type_index_remove() {
        let idx = test_indexes();
        let entity = make_entity(
            "app/user",
            entity_ecf::cbor_map! { "name" => entity_ecf::text("alice") },
        );
        idx.add_entries_for_entity("users/alice", &entity);
        assert_eq!(idx.query_type_index("app/user").len(), 1);

        idx.remove_entries_for_path("users/alice");
        assert!(idx.query_type_index("app/user").is_empty());
    }

    #[test]
    fn test_reverse_hash_index() {
        let idx = test_indexes();
        let target_hash = Hash::compute("target", b"some data");
        let entity = make_entity(
            "app/reference",
            entity_ecf::cbor_map! {
                "target" => entity_ecf::Value::Bytes(target_hash.to_bytes().to_vec())
            },
        );
        idx.add_entries_for_entity("refs/r1", &entity);

        let refs = idx.query_reverse_index(&target_hash);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].source_path, "refs/r1");
        assert_eq!(refs[0].source_type, "app/reference");
        assert_eq!(refs[0].field_name, "target");
    }

    #[test]
    fn test_reverse_hash_index_remove() {
        let idx = test_indexes();
        let target = Hash::compute("target", b"data");
        let entity = make_entity(
            "app/ref",
            entity_ecf::cbor_map! {
                "ref" => entity_ecf::Value::Bytes(target.to_bytes().to_vec())
            },
        );
        idx.add_entries_for_entity("refs/r1", &entity);
        assert_eq!(idx.query_reverse_index(&target).len(), 1);

        idx.remove_entries_for_path("refs/r1");
        assert!(idx.query_reverse_index(&target).is_empty());
    }

    #[test]
    fn test_update_entity_at_path() {
        let idx = test_indexes();
        let e1 = make_entity(
            "app/user",
            entity_ecf::cbor_map! { "name" => entity_ecf::text("alice") },
        );
        let e2 = make_entity(
            "app/order",
            entity_ecf::cbor_map! { "id" => entity_ecf::text("o1") },
        );

        idx.add_entries_for_entity("path/x", &e1);
        assert_eq!(idx.query_type_index("app/user").len(), 1);

        // Simulate update: remove old, add new
        idx.remove_entries_for_path("path/x");
        idx.add_entries_for_entity("path/x", &e2);
        assert!(idx.query_type_index("app/user").is_empty());
        assert_eq!(idx.query_type_index("app/order").len(), 1);
    }

    #[test]
    fn test_clear() {
        let idx = test_indexes();
        let entity = make_entity(
            "app/user",
            entity_ecf::cbor_map! { "name" => entity_ecf::text("a") },
        );
        idx.add_entries_for_entity("users/a", &entity);
        assert_eq!(idx.query_type_index("*").len(), 1);

        idx.clear();
        assert!(idx.query_type_index("*").is_empty());
    }

    #[test]
    fn test_persistence() {
        // Use a file-backed SQLite to verify indexes survive reconnection
        let dir = std::env::temp_dir().join(format!("entity_query_sqlite_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");

        {
            let store = SqliteStore::open(&db_path).unwrap();
            let idx = SqliteQueryIndexes::new(&store).unwrap();
            let entity = make_entity(
                "app/user",
                entity_ecf::cbor_map! { "name" => entity_ecf::text("alice") },
            );
            idx.add_entries_for_entity("users/alice", &entity);
        }

        // Reopen — indexes should persist
        {
            let store = SqliteStore::open(&db_path).unwrap();
            let idx = SqliteQueryIndexes::new(&store).unwrap();
            let results = idx.query_type_index("app/user");
            assert_eq!(results.len(), 1);
            assert_eq!(results[0].path, "users/alice");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- G-20c-2 F-1: the rows commit with the binding, or not at all ---

    /// Pends once, waking its task: a scope parked between its write and its
    /// commit, so a row can look from outside it.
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

    const PEER: &str = "testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const A: &str = "/testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/a";
    const B: &str = "/testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/b";
    const REFUSED: &str = "/testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/refused";

    fn indexed_sqlite() -> (
        SqliteStore,
        Arc<SqliteQueryIndexes>,
        Arc<entity_store::NotifyingLocationIndex>,
    ) {
        use entity_store::LocationIndex;
        let store = SqliteStore::open_in_memory().unwrap();
        let indexes = Arc::new(SqliteQueryIndexes::new(&store).unwrap());
        let pipeline = Arc::new(entity_store::NotifyingLocationIndex::new(
            Arc::new(store.location_index()) as Arc<dyn LocationIndex>,
            Arc::new(|_| {}),
        ));
        pipeline.register_hook(Arc::new(crate::QueryIndexHook::new(
            Arc::new(store.content_store()),
            indexes.clone(),
            PEER,
        )));
        (store, indexes, pipeline)
    }

    fn paths(idx: &SqliteQueryIndexes, filter: &str) -> Vec<String> {
        idx.query_type_index(filter)
            .into_iter()
            .map(|e| e.path)
            .collect()
    }

    /// ⛔ **A commit SQLite refuses leaves no query rows for the binding it
    /// refused** (G-20c-2 F-1). The indexer ran in Phase 1 and wrote straight
    /// to the connection, outside the scope's transaction, so the rows stayed.
    ///
    /// **Mutation:** in `SqliteQueryIndexes::write`, take the unscoped branch
    /// always (`if let Some(id) = self.shared.store.enlist()` →
    /// `if let Some(id) = None::<ScopeId>`). The rows for `/p/a` stay, red.
    #[tokio::test]
    async fn a_refused_commit_leaves_no_query_rows_for_the_binding_it_refused() {
        use entity_store::{ContentStore, ExecutionContext, LocationIndex, WritePipeline};
        let (store, indexes, pipeline) = indexed_sqlite();
        let (cs, li) = (store.content_store(), store.location_index());
        store
            .connection()
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER refuse BEFORE INSERT ON locations WHEN NEW.path = '/testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/refused' \
                 BEGIN SELECT RAISE(ABORT, 'refused by a test'); END;",
            )
            .unwrap();
        let ((), committed) = entity_store::scope::run(async {
            let h = cs
                .put(make_entity("app/user", entity_ecf::text("a")))
                .unwrap();
            pipeline.set_async(A, h, ExecutionContext::default()).await;
            pipeline
                .set_async(REFUSED, h, ExecutionContext::default())
                .await;
            assert_eq!(
                paths(&indexes, "app/user"),
                vec![A.to_string(), REFUSED.to_string()],
                "the scope does not read its own rows back"
            );
        })
        .await;
        assert!(committed.is_err(), "control: the commit was refused");
        assert_eq!(
            li.lookup(A).await.unwrap(),
            None,
            "control: no binding landed"
        );
        assert!(
            paths(&indexes, "*").is_empty(),
            "a refused commit left query rows for a binding that never landed"
        );

        // Usable after, and a kept scope keeps its rows.
        let ((), kept) = entity_store::scope::run(async {
            let h = cs
                .put(make_entity("app/user", entity_ecf::text("b")))
                .unwrap();
            pipeline.set_async(B, h, ExecutionContext::default()).await;
        })
        .await;
        kept.unwrap();
        assert_eq!(paths(&indexes, "app/user"), vec![B.to_string()]);
    }

    /// A scope's rows are its own until it commits: nobody outside it sees
    /// them, as with its bindings, and they all land when it commits.
    #[test]
    fn a_scopes_query_rows_are_seen_by_nobody_else_until_it_commits() {
        use entity_store::{ContentStore, ExecutionContext, WritePipeline};
        let (store, indexes, pipeline) = indexed_sqlite();
        let cs = store.content_store();
        let mut run = Box::pin(entity_store::scope::run(async {
            let h = cs
                .put(make_entity("app/user", entity_ecf::text("a")))
                .unwrap();
            pipeline.set_async(A, h, ExecutionContext::default()).await;
            YieldOnce(false).await;
        }));
        assert!(poll_once(run.as_mut()).is_pending());
        assert!(
            paths(&indexes, "*").is_empty(),
            "a pending query row was seen outside its scope"
        );
        let std::task::Poll::Ready(((), committed)) = poll_once(run.as_mut()) else {
            panic!("the scope did not finish");
        };
        committed.unwrap();
        assert_eq!(paths(&indexes, "app/user"), vec![A.to_string()]);
    }
}

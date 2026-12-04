//! ⛔ **On SQLite a dispatch is one transaction**: a `tree:put` whose commit
//! the database refuses is answered `500 storage_error`, binds nothing, stores
//! nothing, and announces nothing. Before, each write was kept as it was made,
//! and a binding that failed was logged and answered as kept.

// The rows read the binding back through `LocationIndex::get`, which step 5 keeps.
#![allow(clippy::disallowed_methods)]
#![cfg(feature = "sqlite")]

use entity_capability::ResourceTarget;
use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_peer::{Peer, PeerBuilder};

fn peer_over(db: &std::path::Path) -> Peer {
    PeerBuilder::new()
        .keypair(Keypair::from_seed([0x5a; 32]))
        .sqlite(db)
        .expect("sqlite open")
        .build()
        .expect("peer build")
}

/// A local `system/tree:put` of `body` at `path`, through the dispatch: the
/// status and the code.
async fn put(peer: &Peer, path: &str, body: &str) -> (Entity, u32, Option<String>) {
    let entity = Entity::new("test/s3", entity_ecf::to_ecf(&entity_ecf::text(body))).unwrap();
    let params = Entity::new(
        "system/tree/put-request",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("entity"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("content_hash"),
                    entity_ecf::Value::Bytes(entity.content_hash.to_bytes()),
                ),
                (entity_ecf::text("data"), entity_ecf::text(body)),
                (entity_ecf::text("type"), entity_ecf::text("test/s3")),
            ]),
        )])),
    )
    .unwrap();
    let r = peer
        .execute_with_options(
            "system/tree",
            "put",
            params,
            entity_handler::ExecuteOptions {
                resource: Some(ResourceTarget {
                    targets: vec![path.to_string()],
                    exclude: vec![],
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let code = entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c);
    (entity, r.status, code)
}

#[tokio::test]
async fn a_tree_put_whose_commit_is_refused_binds_nothing_stores_nothing_and_announces_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("peer.sqlite");
    // The fault, in the file the peer opens: the database refuses one path.
    entity_store::sqlite::SqliteStore::open(&db)
        .unwrap()
        .connection()
        .lock()
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER refuse BEFORE INSERT ON locations WHEN NEW.path LIKE '%/app/refused' \
             BEGIN SELECT RAISE(ABORT, 'refused by a test'); END;",
        )
        .unwrap();
    let peer = peer_over(&db);
    let pid = peer.peer_id().to_string();
    let mut events = peer.subscribe_events();

    let ok_path = format!("/{pid}/app/kept");
    let (kept, status, _) = put(&peer, &ok_path, "kept").await;
    assert_eq!(status, 200, "control: a put the database takes");
    assert_eq!(peer.location_index().get(&ok_path), Some(kept.content_hash));
    assert!(
        events.try_recv().is_ok(),
        "control: a kept write is announced"
    );
    while events.try_recv().is_ok() {}

    let refused_path = format!("/{pid}/app/refused");
    let (refused, status, code) = put(&peer, &refused_path, "never kept").await;
    assert_eq!(
        (status, code.as_deref()),
        (500, Some("storage_error")),
        "a write the database refused was answered as kept"
    );
    assert_eq!(
        peer.location_index().get(&refused_path),
        None,
        "a refused write is bound"
    );
    assert!(
        !peer.content_store().has(&refused.content_hash),
        "the body of a refused write landed: the dispatch was not one transaction"
    );
    assert!(
        events.try_recv().is_err(),
        "a write that never landed was announced"
    );

    // The store is still usable.
    let (_, status, _) = put(&peer, &format!("/{pid}/app/after"), "after").await;
    assert_eq!(status, 200, "the store was unusable after a refused commit");
}

//! ⛔ **A revision write is its CALLER's write, so a pulled file record
//! reaches a mounted disk** (binding-admission Amendment 4 §16.1; REVISION
//! §9.5; arch `ROUTING-2026-11-28-a-…` A-28a-5, `-28-i` §4).
//!
//! The LOCAL-FILES reverse write admits a file's bytes *"for the principal
//! whose tree write placed the binding"*, read off the write's
//! `ExecutionContext::writer`. Every working-tree write revision makes —
//! `pull`'s fast-forward and merge, `checkout`, `revert`, `resolve` — wrote
//! with no writer, so the reverse write admitted nothing and a folder pulled
//! into a mount never reached its directory.
//!
//! The road is the real one: a remote `RevisionHandler` commits a file record;
//! the local peer already holds its bytes in `system/content` (what the byte
//! leg leaves); the local `pull` — routed to the remote through `execute_fn` —
//! binds the record through a notifying pipeline whose broadcast feeds
//! `start_reverse_write` over a real mount.
//!
//! Mutation: `working_tree_ctx` returns `ExecutionContext::default()` (no
//! writer) → the file never appears.

#![cfg(all(feature = "revision", feature = "local-files"))]
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::time::Duration;

use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult};
use entity_hash::Hash;
use entity_local_files::{start_reverse_write, FileData, LocalFilesHandler, RootConfigData};
use entity_revision::RevisionHandler;
use entity_store::{
    ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex, NotifyingLocationIndex,
    TreeChangeEvent,
};
use tokio::sync::broadcast;

const BYTES: &[u8] = b"the bytes a folder member pulled";

fn hex(h: &Hash) -> String {
    h.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// The owner acting (§6.8 row 3), as the peer dispatching for itself does.
fn owner_ctx(pid: &str, operation: &str, params: Entity) -> HandlerContext {
    let qualified = format!("/{pid}/system/revision");
    let execute = Entity::new(
        "system/protocol/execute",
        entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "handler" => entity_ecf::text(&qualified),
            "operation" => entity_ecf::text(operation)
        }),
    )
    .unwrap();
    HandlerContext::builder(execute, params)
        .pattern(qualified)
        .operation(operation.to_string())
        .request_id(format!("r-{operation}"))
        .peer_root(true)
        .build()
}

fn params(fields: Vec<(&str, entity_ecf::Value)>) -> Entity {
    let mut fields: Vec<_> = fields
        .into_iter()
        .map(|(k, v)| (entity_ecf::text(k), v))
        .collect();
    fields.push((entity_ecf::text("prefix"), entity_ecf::text("files/f1/")));
    Entity::new(
        "system/revision/params",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
    )
    .unwrap()
}

async fn ok(r: Result<HandlerResult, entity_handler::HandlerError>, what: &str) {
    let r = r.unwrap();
    assert_eq!(
        r.status,
        200,
        "{what}: {:?}",
        ciborium::from_reader::<ciborium::Value, _>(r.result.data.as_slice())
    );
}

#[tokio::test]
async fn a_pulled_file_record_reaches_a_mounted_disk() {
    let pid = entity_crypto::Keypair::from_seed([0x5a; 32])
        .peer_id()
        .to_string();

    // The bytes, and the file record naming them.
    let scratch: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let blob = entity_content::create_blob_fastcdc(&scratch, BYTES, 64 * 1024).unwrap();
    let blob_entity = scratch.load(&blob).await.unwrap().unwrap();
    let (_, chunks) = entity_content::blob_entity_chunk_hashes(&blob_entity).unwrap();
    let mut bytes = vec![blob_entity];
    for c in chunks {
        bytes.push(scratch.load(&c).await.unwrap().unwrap());
    }
    let record = FileData {
        path: "a.txt".into(),
        size: BYTES.len() as u64,
        modified_at: None,
        content: blob,
        media_type: None,
        written: false,
    }
    .to_entity()
    .unwrap();

    // The remote: the record committed under `files/f1/`.
    let rs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let rl: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let h = rs.put(record.clone()).unwrap();
    rl.set(&format!("/{pid}/files/f1/a.txt"), h);
    let remote = Arc::new(RevisionHandler::new(
        rs,
        entity_store::Unhooked::over(rl),
        pid.clone(),
    ));
    ok(
        remote
            .handle(&owner_ctx(&pid, "commit", params(vec![])))
            .await,
        "the remote's commit",
    )
    .await;

    // The local peer: a mount over `files/f1/`, fed by the pipeline's events.
    let ls: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let inner: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let (tx, rx) = broadcast::channel::<TreeChangeEvent>(256);
    let pipeline = Arc::new(NotifyingLocationIndex::new(
        inner.clone(),
        Arc::new(move |e| {
            let _ = tx.send(e);
        }),
    ));
    let tmp = tempfile::tempdir().unwrap();
    let files = Arc::new(
        LocalFilesHandler::new(pid.clone(), ls.clone(), pipeline.clone())
            .with_pipeline(pipeline.clone()),
    );
    files
        .add_root_async(
            "f1",
            RootConfigData {
                prefix: "files/f1/".into(),
                filesystem_root: tmp.path().to_string_lossy().to_string(),
                ..Default::default()
            },
        )
        .await
        .expect("add_root");
    start_reverse_write(files.clone(), rx);

    // The byte leg has run: the bytes are held and bound in `system/content`.
    for e in &bytes {
        let h = ls.put(e.clone()).unwrap();
        inner.set(&format!("/{pid}/system/content/{}", hex(&h)), h);
    }

    // `pull` merges into a head (`400 no_head` otherwise), as a member that
    // joined has one: a record of its own, committed.
    let own = ls
        .put(Entity::new("app/files/folder", b"\xa0".to_vec()).unwrap())
        .unwrap();
    inner.set(&format!("/{pid}/files/f1/.folder"), own);
    let local = RevisionHandler::new(ls, pipeline.clone(), pid.clone());
    ok(
        local
            .handle(&owner_ctx(&pid, "commit", params(vec![])))
            .await,
        "the local commit",
    )
    .await;
    let route_to = remote.clone();
    let route_pid = pid.clone();
    let execute_fn: entity_handler::ExecuteFn = Arc::new(move |_h, op, params, _o| {
        let remote = route_to.clone();
        let pid = route_pid.clone();
        Box::pin(async move { remote.handle(&owner_ctx(&pid, &op, params)).await })
    });
    let mut pull = owner_ctx(
        &pid,
        "pull",
        params(vec![("remote", entity_ecf::text("remote-peer-id"))]),
    );
    pull.execute_fn = Some(execute_fn);
    ok(local.handle(&pull).await, "the pull").await;
    assert_eq!(
        inner.get(&format!("/{pid}/files/f1/a.txt")),
        Some(record.content_hash),
        "control: the pull bound the record"
    );

    let on_disk = tmp.path().join("a.txt");
    let mut landed = None;
    for _ in 0..60 {
        if let Ok(b) = std::fs::read(&on_disk) {
            landed = Some(b);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        landed.as_deref(),
        Some(BYTES),
        "§16.1: the pulled record's bytes never reached the mount — the pull's \
         working-tree write named no writer"
    );
}

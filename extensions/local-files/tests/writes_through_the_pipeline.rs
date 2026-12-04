//! Step 4 (PLAN-2026-11-18-a): the handler's writes go through the awaited
//! pipeline, and its startup reads wait and fail. Driven through the real
//! entry points: a dispatch, `add_root_async`, `load_async`.

// Rows plant and read fixtures through the index's synchronous primitives
// (`LocationIndex::{get, set, list, ...}`), which step 5 keeps.
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_ecf::ValueExt;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult};
use entity_local_files::{LocalFilesHandler, RootConfigData};
use entity_store::{
    ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex, NotifyingLocationIndex,
};

const TEST_PEER: &str = "2KE7KzyoN21YiJyRe2ys7KidHQ4AEo3kjHpvEtHr3LgZsT";

fn piped(
    inner: Arc<dyn LocationIndex>,
    cs: Arc<dyn ContentStore>,
) -> (LocalFilesHandler, Arc<NotifyingLocationIndex>) {
    let pipeline = Arc::new(NotifyingLocationIndex::new(inner, Arc::new(|_| {})));
    let h = LocalFilesHandler::new(TEST_PEER.to_string(), cs, pipeline.clone())
        .with_pipeline(pipeline.clone());
    (h, pipeline)
}

fn root_cfg(dir: &std::path::Path) -> RootConfigData {
    RootConfigData {
        prefix: "local/files/shared/".into(),
        filesystem_root: dir.to_string_lossy().to_string(),
        ..Default::default()
    }
}

fn read_ctx(resource: &str) -> HandlerContext {
    let execute = Entity::new(
        "system/protocol/execute",
        entity_ecf::to_ecf(&Value::Map(vec![])),
    )
    .unwrap();
    let params = Entity::new("local/files/empty", entity_ecf::to_ecf(&Value::Map(vec![]))).unwrap();
    HandlerContext::builder(execute, params)
        .operation("read")
        .pattern(format!("/{TEST_PEER}/local/files"))
        .resource_target(ResourceTarget {
            targets: vec![resource.to_string()],
            exclude: vec![],
        })
        .build()
}

fn pair(r: &HandlerResult) -> (u32, Option<String>) {
    let v: Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    (
        r.status,
        v.get("code").and_then(|c| c.as_text()).map(str::to_string),
    )
}

/// ⛔ **A read whose file-entity binding does not land is not a file
/// result.** The index under the root cannot be read, so the pipeline refuses
/// the bind: `(500, storage_error)`, where the synchronous `set` answered
/// `200` for a path nothing was bound at.
///
/// **Mutation:** in `TreeWrites::bind`, answer `Ok(())` for a cascade that
/// did not commit; the read answers `200` and this goes red.
#[tokio::test]
async fn a_read_whose_binding_is_refused_answers_500_storage_error() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.txt"), b"hello").unwrap();
    let (h, _) = piped(
        Arc::new(entity_store::testing::UnreadableUnder::new(format!(
            "/{TEST_PEER}/local/files/shared/"
        ))),
        Arc::new(MemoryContentStore::new()),
    );
    h.add_root_async("shared", root_cfg(tmp.path()))
        .await
        .expect("the config binds outside the unreadable root");
    let res = h
        .handle(&read_ctx("local/files/shared/a.txt"))
        .await
        .unwrap();
    assert_eq!(pair(&res), (500, Some("storage_error".to_string())));
}

/// A read through the pipeline binds the file entity where `tree:get` reads.
#[tokio::test]
async fn a_read_through_the_pipeline_binds_the_file_entity() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.txt"), b"hello").unwrap();
    let (h, pipeline) = piped(
        Arc::new(MemoryLocationIndex::new()),
        Arc::new(MemoryContentStore::new()),
    );
    h.add_root_async("shared", root_cfg(tmp.path()))
        .await
        .unwrap();
    let res = h
        .handle(&read_ctx("local/files/shared/a.txt"))
        .await
        .unwrap();
    assert_eq!(res.status, 200, "{:?}", pair(&res));
    assert!(pipeline
        .lookup(&format!("/{TEST_PEER}/local/files/shared/a.txt"))
        .await
        .unwrap()
        .is_some());
}

/// ⛔ **A root whose config binding does not land is not served.** The
/// in-memory roots must not name a config the tree does not hold: a restart
/// would not serve it, so this session must not either.
///
/// **Mutation:** drop the roots restore in `add_root_async`; the read then
/// finds the root (it answers the bind refusal of the unreadable root
/// instead of `404 no_root_mapping`) and this goes red.
#[tokio::test]
async fn a_root_whose_config_binding_is_refused_is_not_added() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.txt"), b"hello").unwrap();
    let (h, _) = piped(
        Arc::new(entity_store::testing::UnreadableUnder::new(format!(
            "/{TEST_PEER}/"
        ))),
        Arc::new(MemoryContentStore::new()),
    );
    assert!(h
        .add_root_async("shared", root_cfg(tmp.path()))
        .await
        .is_err());
    let res = h
        .handle(&read_ctx("local/files/shared/a.txt"))
        .await
        .unwrap();
    assert_eq!(pair(&res), (404, Some("no_root_mapping".to_string())));
}

/// ⛔ **A root config that cannot be read is a startup error, not a root
/// silently not served** (`load_async`). The synchronous `load` skips it.
///
/// **Mutation:** in `load_async`, answer a failed `load` as an absent body
/// (`.unwrap_or(None)`); it returns `Ok(0)` and this goes red.
#[tokio::test]
async fn an_unreadable_root_config_fails_load_async() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let index = Arc::new(MemoryLocationIndex::new());
    let first = LocalFilesHandler::new(TEST_PEER.to_string(), store.clone(), index.clone());
    first
        .add_root_async("shared", root_cfg(tmp.path()))
        .await
        .unwrap();

    let readable = LocalFilesHandler::new(TEST_PEER.to_string(), store.clone(), index.clone());
    assert_eq!(readable.load_async().await.unwrap(), 1, "control: it loads");

    let config = index.list(&format!("/{TEST_PEER}/system/config/local/files/"));
    assert_eq!(config.len(), 1);
    store.make_unreadable(config[0].hash);
    let unreadable = LocalFilesHandler::new(TEST_PEER.to_string(), store, index);
    assert!(
        unreadable.load_async().await.is_err(),
        "an unreadable root config was skipped as if absent"
    );
}

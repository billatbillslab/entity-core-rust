//! Gate 8's SDK half (`DESIGN-2026-11-16-b` §7, §1b): **a dispatched write
//! answers only once it is on disk.** A peer over IndexedDB, a `put` and a
//! `remove` through `PeerContext`, and — at the moment each resolves — nothing
//! of theirs is still queued. Since the store round, what holds it is the
//! dispatch's write scope (`entity_store::scope`): red with the IndexedDB
//! store's scoped branch bypassed in `set`/`put` (measured 2026-11-17), which
//! answers from memory with the commit still to come.
//!
//! ⚠ A second `IdbStore::open` of the same database is NOT a witness of this:
//! IndexedDB orders its read after the pending flush, so it passed under the
//! same mutation. Measured and withdrawn.

#![cfg(all(target_arch = "wasm32", feature = "wasm-idb-persist"))]

use entity_entity::Entity;
use entity_sdk::PeerContextBuilder;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

fn entity(label: &str) -> Entity {
    Entity::new("test/barrier", entity_ecf::to_ecf(&entity_ecf::text(label))).unwrap()
}

#[wasm_bindgen_test]
async fn a_dispatched_put_and_remove_answer_only_once_on_disk() {
    let name = format!("sdk-barrier-{}", js_sys::Math::random());
    let ctx = PeerContextBuilder::new()
        .generate_keypair()
        .idb(name)
        .build_async()
        .await
        .expect("a peer over IndexedDB");
    let store = ctx.idb_checkpoint().expect("built over IndexedDB").clone();
    // Whatever the build itself wrote, on disk first, so what follows is ours.
    store.checkpoint().await.expect("the build's writes");

    let path = format!("/{}/test/barrier", ctx.peer_id());
    ctx.put(path.clone(), entity("saved")).await.expect("put");
    let h = store.health();
    assert_eq!(
        h.pending_count, 0,
        "put answered with its write still queued"
    );
    assert!(
        h.last_flushed_seq >= store.seq(),
        "put answered before its commit"
    );

    assert!(ctx.remove(&path).await.expect("remove"));
    let h = store.health();
    assert_eq!(
        h.pending_count, 0,
        "remove answered with its write still queued"
    );
    assert!(
        h.last_flushed_seq >= store.seq(),
        "remove answered before its commit"
    );

    // A dispatch that wrote nothing waits for nothing, and still answers.
    assert!(ctx.get(&path).await.expect("get").is_none());
}

/// ⛔ **Boot is one write scope** (`PLAN-2026-11-18-a` step 1): a peer built
/// over IndexedDB writes its identity, seed policy, owner cap and trie root,
/// and **none of it outside a scope**. Exact, on this thread: the browser
/// test is single-threaded, and the global counter is not (K-50). Then the
/// boot is on disk when the build returns, with nothing left queued.
#[wasm_bindgen_test]
async fn a_boot_over_indexeddb_writes_nothing_outside_a_scope() {
    let name = format!("sdk-boot-scope-{}", js_sys::Math::random());
    let before = entity_store::scope::unscoped_writes_on_this_thread();
    let ctx = PeerContextBuilder::new()
        .generate_keypair()
        .idb(name)
        .build_async()
        .await
        .expect("a peer over IndexedDB");
    assert_eq!(
        entity_store::scope::unscoped_writes_on_this_thread() - before,
        0,
        "the boot wrote outside any scope"
    );
    let store = ctx.idb_checkpoint().expect("built over IndexedDB");
    let h = store.health();
    assert_eq!(
        h.pending_count, 0,
        "the build returned with its boot still queued"
    );
    assert!(
        h.last_flushed_seq >= store.seq(),
        "the build returned before its boot was kept"
    );
}

/// A rollback writes the restored value, so it answers once that is on disk
/// too: it dispatches through `make_execute_fn`, whose scope commits first.
#[wasm_bindgen_test]
async fn a_history_rollback_answers_only_once_on_disk() {
    let name = format!("sdk-barrier-rollback-{}", js_sys::Math::random());
    let ctx = PeerContextBuilder::new()
        .generate_keypair()
        .idb(name)
        .build_async()
        .await
        .expect("a peer over IndexedDB");
    let store = ctx.idb_checkpoint().expect("built over IndexedDB").clone();
    let pid = ctx.peer_id().to_string();
    let config = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("enabled"), entity_ecf::bool_val(true)),
        (
            entity_ecf::text("pattern"),
            entity_ecf::text(&format!("/{pid}/test/*")),
        ),
    ]));
    ctx.put(
        format!("/{pid}/system/history/config/test-cfg"),
        Entity::new("system/history/config", config).unwrap(),
    )
    .await
    .expect("history config");
    store.checkpoint().await.expect("the build's writes");

    let path = format!("/{pid}/test/rollback");
    let v1 = entity("v1");
    let v1_hash = v1.content_hash;
    ctx.put(path.clone(), v1).await.expect("put v1");
    ctx.put(path.clone(), entity("v2")).await.expect("put v2");

    ctx.history_rollback(path.clone(), v1_hash)
        .await
        .expect("rollback");
    let h = store.health();
    assert_eq!(
        h.pending_count, 0,
        "rollback answered with its write still queued"
    );
    assert!(
        h.last_flushed_seq >= store.seq(),
        "rollback answered before its commit"
    );
    let back = ctx
        .get(&path)
        .await
        .expect("get")
        .expect("the path holds a value");
    assert_eq!(back.content_hash, v1_hash, "the rollback restored v1");
}

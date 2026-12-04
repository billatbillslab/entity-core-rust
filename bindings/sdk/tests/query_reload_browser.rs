//! ⛔ **A query after a reload answers what it answered before** — over a real
//! IndexedDB, reopened (arch `ANALYSIS-2026-11-19-f` F-2, routed as G-20c-2).
//! The query index on the browser stores is in memory; the bindings and
//! bodies are on disk. Before the fix the index started empty at every boot,
//! so `count` answered 0 over the same three bindings. The build now rebuilds
//! it from the bindings (`entity_query::rebuild`), and a body it cannot read
//! fails the build.
//!
//! The native analogue (stores that outlive the peer) is
//! `core/peer/tests/a_query_after_a_reload_answers_what_it_answered_before.rs`,
//! and its mutation is this row's: drop the rebuild in `build_async`.

#![cfg(all(
    target_arch = "wasm32",
    feature = "wasm-idb-persist",
    feature = "query"
))]

use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_sdk::{PeerContext, PeerContextBuilder};
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

const SEED: [u8; 32] = [0x71; 32];

async fn boot(name: &str) -> PeerContext {
    PeerContextBuilder::new()
        .keypair(Keypair::from_seed(SEED))
        .idb(name.to_string())
        .build_async()
        .await
        .expect("a peer over IndexedDB")
}

async fn count_notes(ctx: &PeerContext) -> u64 {
    let expr = Entity::new(
        "system/query/expression",
        entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/reload/note")
        }),
    )
    .unwrap();
    ctx.count(expr).await.expect("count")
}

#[wasm_bindgen_test]
async fn a_query_after_an_indexeddb_reload_answers_what_it_answered_before() {
    let name = format!("sdk-query-reload-{}", js_sys::Math::random());
    let before = {
        let ctx = boot(&name).await;
        for i in 0..3 {
            let e = Entity::new(
                "app/reload/note",
                entity_ecf::to_ecf(&entity_ecf::text(format!("note {i}"))),
            )
            .unwrap();
            ctx.put(format!("/{}/app/reload/{i}", ctx.peer_id()), e)
                .await
                .expect("put");
        }
        let store = ctx.idb_checkpoint().expect("built over IndexedDB").clone();
        store.checkpoint().await.expect("the writes are on disk");
        let before = count_notes(&ctx).await;
        assert_eq!(before, 3, "control: the first boot indexes its writes");
        before
    };

    let reloaded = boot(&name).await;
    assert_eq!(
        count_notes(&reloaded).await,
        before,
        "after a reload, the query index answered differently over the same bindings"
    );
}

/// ⛔ **K-69: a reload does not keep the bodies its rebuild read.** The boot's
/// query rebuild (`entity_query::rebuild`) reads every bound body once; through
/// the caching `load` each entered the store's cache, so after a reload a
/// ~3.5 MB file was resident in full (browser-rust
/// `a_large_file_comes_back_from_disk_after_a_reload`, resident 6 157 →
/// 3 534 761). It reads through `load_uncached`. The file stays on disk and
/// the query still finds it.
///
/// **Mutation:** `load_uncached` → `load` in `rebuild` — red at "resident".
#[wasm_bindgen_test]
async fn a_reload_does_not_keep_the_bodies_its_rebuild_read() {
    const BODY: usize = 2 * 1024 * 1024;
    let name = format!("sdk-query-reload-cold-{}", js_sys::Math::random());
    let file_type = "app/reload/file";
    {
        let ctx = boot(&name).await;
        // A CBOR bstr: `put` decodes `data`, so raw bytes are refused before
        // anything is stored.
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Bytes(vec![0x5a; BODY]));
        let e = Entity::new(file_type, data).unwrap();
        ctx.put(format!("/{}/app/reload/file", ctx.peer_id()), e)
            .await
            .expect("put");
        let store = ctx.idb_checkpoint().expect("built over IndexedDB").clone();
        store.checkpoint().await.expect("the write is on disk");
    }

    let reloaded = boot(&name).await;
    let h = reloaded.idb_checkpoint().expect("over IndexedDB").health();
    assert!(
        h.held_bytes >= BODY as u64,
        "control: the file is held: {h:?}"
    );
    assert!(
        h.resident_bytes < (BODY / 4) as u64,
        "after a reload the rebuild's reads stayed resident: {h:?}"
    );
    let expr = Entity::new(
        "system/query/expression",
        entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text(file_type)
        }),
    )
    .unwrap();
    assert_eq!(
        reloaded.count(expr).await.expect("count"),
        1,
        "the rebuilt index finds the file"
    );
}

//! ⛔ **A query after a reload answers what it answered before** (arch
//! `ANALYSIS-2026-11-19-f` F-2, routed as G-20c-2). Over IndexedDB or OPFS the
//! bindings and bodies survive a reload and the query index — in memory, the
//! default — did not: it started empty at every boot, so `find`/`count` saw
//! nothing written before the reload. Folded §6.7.4.1: the index is current
//! before it answers.
//!
//! The reload, natively: a peer over a content store and location index that
//! OUTLIVE it (what a persisted medium is to the next boot), dropped, and a
//! fresh peer built over the same two with the same keypair. Its query index
//! is a new, empty `QueryIndexes`; the build owes it the bindings. The browser
//! half (a real IndexedDB reopened) is `bindings/sdk/tests/query_reload_browser.rs`.

// The rows bind through `LocationIndex::set`, which step 5 keeps.
#![allow(clippy::disallowed_methods)]
#![cfg(all(not(target_arch = "wasm32"), feature = "query"))]

use std::sync::Arc;

use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_peer::{Peer, PeerBuilder};
use entity_store::testing::ColdBodiesStore;
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};

const SEED: [u8; 32] = [0x6f; 32];

async fn boot(content: Arc<dyn ContentStore>, index: Arc<dyn LocationIndex>) -> Peer {
    PeerBuilder::new()
        .keypair(Keypair::from_seed(SEED))
        .content_store(content)
        .location_index(index)
        .build_async()
        .await
        .expect("peer build")
}

/// `count` of `type_filter`, through the peer's real `system/query` dispatch.
async fn count(peer: &Peer, type_filter: &str) -> Vec<u8> {
    let expr = Entity::new(
        "system/query/expression",
        entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text(type_filter)
        }),
    )
    .unwrap();
    let answered = peer
        .execute("system/query", "count", expr)
        .await
        .expect("count dispatched");
    assert_eq!(answered.status, 200, "count refused");
    answered.result.data
}

fn uint(n: i64) -> Vec<u8> {
    entity_ecf::to_ecf(&entity_ecf::integer(n))
}

/// **Mutation:** in `PeerBuilder::build_async`, drop the rebuild
/// (`if !query_indexes.is_persistent()` → `if false`). The reloaded peer
/// counts 0 and this goes red.
#[tokio::test]
async fn a_query_after_a_reload_answers_what_it_answered_before() {
    let content: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());

    let before = {
        let peer = boot(content.clone(), index.clone()).await;
        let pid = peer.peer_id().to_string();
        for i in 0..3 {
            let e = Entity::new(
                "app/reload/note",
                entity_ecf::to_ecf(&entity_ecf::text(format!("note {i}"))),
            )
            .unwrap();
            let h = peer.content_store().put(e).unwrap();
            peer.location_index()
                .set(&format!("/{pid}/app/reload/{i}"), h);
        }
        let before = count(&peer, "app/reload/note").await;
        assert_eq!(
            before,
            uint(3),
            "control: the first boot indexes its writes"
        );
        before
    };

    let reloaded = boot(content, index).await;
    assert_eq!(
        count(&reloaded, "app/reload/note").await,
        before,
        "after the reload, the query index answered differently over the same bindings"
    );
}

/// ⛔ **A rebuild that cannot read a body fails the boot** — never a peer
/// whose index answers the unread entity as absent.
///
/// **Mutation:** in `entity_query::rebuild`, skip a body that fails. The boot
/// then succeeds and this goes red.
#[tokio::test]
async fn a_reload_over_a_body_that_cannot_be_read_fails_the_boot() {
    let cold = Arc::new(ColdBodiesStore::new());
    let content: Arc<dyn ContentStore> = cold.clone();
    let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let broken = {
        let peer = boot(content.clone(), index.clone()).await;
        let pid = peer.peer_id().to_string();
        let e = Entity::new(
            "app/reload/note",
            entity_ecf::to_ecf(&entity_ecf::text("unreadable at the next boot")),
        )
        .unwrap();
        let h = peer.content_store().put(e).unwrap();
        peer.location_index()
            .set(&format!("/{pid}/app/reload/broken"), h);
        h
    };
    // Control: the same backing boots while the body reads.
    drop(boot(content.clone(), index.clone()).await);

    cold.make_unreadable(broken);
    let rebooted = PeerBuilder::new()
        .keypair(Keypair::from_seed(SEED))
        .content_store(content)
        .location_index(index)
        .build_async()
        .await;
    let err = match rebooted {
        Ok(_) => panic!("a boot over an unreadable body built a peer"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("query index rebuild"), "{err}");
}

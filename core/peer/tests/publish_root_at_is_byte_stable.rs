//! **A published root regenerates byte-identically when the caller names the
//! instant** (`K-3`, found by `entity-browser-rust`).
//!
//! `publish_root` stamps `published_at` from the clock, so two runs of one
//! fixture under one key gave two heads over the same `root_hash`, and a
//! committed corpus moved on every regeneration. `publish_root_with_prefix_at`
//! takes the instant; this pins that it is the only input that was moving.

use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_peer::PeerBuilder;

const AT: u64 = 1_790_000_000_000;

async fn head_of(published_at: Option<u64>) -> (entity_hash::Hash, u64) {
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x03; 32]))
        .build()
        .expect("peer builds");
    let root = Entity::new(
        "primitive/string",
        entity_ecf::to_ecf(&entity_ecf::text("k-3")),
    )
    .expect("entity")
    .content_hash;
    let prefix = format!("/{}/", peer.peer_id());
    let head = match published_at {
        Some(at) => {
            peer.publish_root_with_prefix_at_async(root, prefix, at)
                .await
        }
        None => peer.publish_root_with_prefix_async(root, prefix).await,
    }
    .expect("publish");
    let entity = peer
        .shared()
        .content_store
        .load(&head)
        .await
        .unwrap()
        .expect("head is stored");
    let data = entity_types::PublishedRootData::from_entity(&entity).expect("decodes");
    (head, data.published_at)
}

#[tokio::test]
async fn two_peers_from_one_seed_publish_one_head_at_one_instant() {
    let (a, a_at) = head_of(Some(AT)).await;
    let (b, _) = head_of(Some(AT)).await;
    assert_eq!(a_at, AT, "the instant supplied is the instant signed");
    assert_eq!(a, b, "same key, same root, same instant ⇒ same head");

    // Control: the instant is load-bearing, so a different one moves the head —
    // else the equality above could hold because the field is ignored.
    let (c, _) = head_of(Some(AT + 1)).await;
    assert_ne!(a, c, "published_at is part of the signed root");
}

#[tokio::test]
async fn publish_without_an_instant_still_reads_the_clock() {
    let (_, at) = head_of(None).await;
    assert!(
        at > AT,
        "publish_root_with_prefix stamps now, not a fixed value"
    );
}

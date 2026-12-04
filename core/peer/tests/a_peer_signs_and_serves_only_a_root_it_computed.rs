//! ⛔ **A peer signs, serves under closure, or builds on as its own root only a
//! root it computed** (arch `-24-c` G-24a-2; go's finding, `-24-a` §1.4).
//!
//! `system/tree/root/{P}` and `system/peer/published-root` are tree paths, and
//! whoever holds `put` over them may bind there. Before:
//! - the publisher signed whatever the tracked-root path bound, so a forged
//!   trie node naming a hash this peer holds was signed and, under
//!   `--serve-closure-root`, every hash it named was served unauthenticated;
//! - the tracker took the forged node as the base of its next root, so the
//!   forged entry rode into every later root, signed each time;
//! - closure serving took any head bound at `system/peer/published-root`,
//!   signed or not.

#![allow(clippy::disallowed_methods)]
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;

use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::http_live::{ClosureScope, ScopePredicate};
use entity_peer::{published_root, PeerBuilder, PeerShared};

async fn put(peer: &entity_peer::Peer, path: &str, tag: &str) -> Hash {
    peer.tree()
        .put_async(
            path,
            Entity::new("test/g", tag.as_bytes().to_vec()).unwrap(),
        )
        .await
        .unwrap()
        .0
}

async fn head(shared: &PeerShared) -> (Hash, entity_types::PublishedRootData) {
    let h = shared
        .location_index
        .get(&published_root::published_root_head_path(
            shared.peer_id.as_str(),
        ))
        .expect("a head is bound");
    let e = shared.content_store.load(&h).await.unwrap().unwrap();
    (h, entity_types::PublishedRootData::from_entity(&e).unwrap())
}

#[tokio::test]
async fn a_forged_tracked_root_is_never_signed_built_on_or_served() {
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x9a; 32]))
        .with_published_root("/")
        .build()
        .unwrap();
    let shared = peer.shared();
    let pid = shared.peer_id.to_string();
    put(&peer, &format!("/{pid}/app/public"), "public").await;
    head(&shared).await; // the first head is published

    // A hash this peer holds and never put under the tracked prefix.
    let secret = shared
        .content_store
        .put(Entity::new("test/g", b"the secret".to_vec()).unwrap())
        .unwrap();
    let forged = entity_tree::trie::build_trie(
        shared.content_store.as_ref(),
        &[("app/secret".to_string(), secret)].into_iter().collect(),
    )
    .unwrap();
    let root_path = entity_tree::root_tracker::root_storage_path("/", &pid);
    // A `put`-holder's write at the tracked-root path, through the pipeline.
    let forged_entity = shared.content_store.load(&forged).await.unwrap().unwrap();
    peer.tree()
        .put_async(&root_path, forged_entity)
        .await
        .unwrap();

    let (_, after) = head(&shared).await;
    assert_ne!(
        after.root_hash, forged,
        "the publisher signed a root it did not compute"
    );
    let repaired = shared.location_index.get(&root_path);
    assert_ne!(repaired, Some(forged), "the forged binding was repaired");
    // ⚠ The repair is a full rebuild, which reads the publisher's own head and
    // signature bindings (an incremental update skips them as feedback), so it
    // can differ from the root before: what is signed is that root, ours.
    assert_eq!(
        Some(after.root_hash),
        repaired,
        "the head signs the repaired root"
    );

    // The next write builds on this peer's own root, not on the forged node.
    put(&peer, &format!("/{pid}/app/more"), "more").await;
    let (_, next) = head(&shared).await;
    assert_ne!(next.root_hash, after.root_hash, "the next write publishes");
    let closure = entity_tree::trie::collect_node_closure_async(
        shared.content_store.as_ref(),
        next.root_hash,
    )
    .await
    .unwrap();
    assert!(
        !closure.contains(&secret),
        "the forged entry rode into the next signed root"
    );
    let scope = ClosureScope::new();
    assert!(
        !scope.in_scope(&secret, &shared).await.unwrap(),
        "closure serving reached the secret"
    );
    assert!(
        scope.in_scope(&next.root_hash, &shared).await.unwrap(),
        "control: the signed root's closure is served"
    );
}

/// A head bound at `system/peer/published-root` that this peer did not sign
/// opens no closure, and the next publication does not chain from it.
#[tokio::test]
async fn a_head_this_peer_did_not_sign_is_not_served_or_chained_from() {
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x9b; 32]))
        .with_published_root("app/")
        .build()
        .unwrap();
    let shared: Arc<PeerShared> = peer.shared();
    let pid = shared.peer_id.to_string();
    put(&peer, &format!("/{pid}/app/public"), "public").await;
    let (_, honest) = head(&shared).await;

    let secret = shared
        .content_store
        .put(Entity::new("test/g", b"the secret".to_vec()).unwrap())
        .unwrap();
    // ⚠ A trie NODE naming the secret, so a closure walk would reach it: a
    // `root_hash` that is the secret itself is no node, and the walk reaches
    // nothing under either rule (measured: the row passed with the check off).
    let node = entity_tree::trie::build_trie(
        shared.content_store.as_ref(),
        &[("app/secret".to_string(), secret)].into_iter().collect(),
    )
    .unwrap();
    let forged_head = entity_types::PublishedRootData {
        peer_id: pid.clone(),
        root_hash: node,
        prefix: honest.prefix.clone(),
        seq: honest.seq + 100,
        published_at: honest.published_at,
        predecessor: None,
    }
    .to_entity()
    .unwrap();
    let forged_hash = forged_head.content_hash;
    // ⚠ Tracking `app/`, not `/`: under the universal prefix a write at the
    // head path moves the tracked root, and the publisher replaces the forged
    // head in the same cascade — the closure check would never meet it
    // (measured: the row passed with the check off).
    let stored = shared.content_store.put(forged_head).unwrap();
    shared
        .location_index
        .set(&published_root::published_root_head_path(&pid), stored);

    let scope = ClosureScope::new();
    assert!(
        !scope.in_scope(&secret, &shared).await.unwrap(),
        "an unsigned head opened a closure"
    );

    put(&peer, &format!("/{pid}/app/more"), "more").await;
    let (h, next) = head(&shared).await;
    assert_ne!(h, forged_hash, "a new head was published");
    assert_ne!(
        next.predecessor,
        Some(forged_hash),
        "the next head chained from one this peer did not sign"
    );
    assert!(next.seq < honest.seq + 100, "the forged seq was taken");
    assert!(
        scope.in_scope(&next.root_hash, &shared).await.unwrap(),
        "control: the signed head's closure is served"
    );
}

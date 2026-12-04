//! ⛔ **A boot rebuild that cannot read a record fails the start** (step 4,
//! PLAN-2026-11-18-a's two boot sites that failed OPEN). The subscription
//! routing index skipped an unreadable subscription, whose notifications then
//! dropped in silence; the attestation index skipped an unreadable attestation,
//! whose target then looked live. Driven through `PeerBuilder::build`, the real
//! entry point: a row on the loaders alone stays green if `build` calls the
//! skipping form.
#![cfg(all(
    not(target_arch = "wasm32"),
    feature = "subscription",
    feature = "attestation"
))]
#![allow(clippy::disallowed_methods)] // fixtures bind synchronously until step 5

use std::sync::Arc;

use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_peer::{Peer, PeerBuilder, PeerError};
use entity_store::testing::ColdBodiesStore;
use entity_store::{ContentStore, LocationIndex, MemoryLocationIndex};

fn boot(cs: &Arc<ColdBodiesStore>, li: &Arc<MemoryLocationIndex>) -> Result<Peer, PeerError> {
    PeerBuilder::new()
        .keypair(Keypair::from_seed([71u8; 32]))
        .content_store(cs.clone())
        .location_index(li.clone())
        .build()
}

/// Bind a small record under `subtree`, then make its body held and unreadable.
fn unreadable_record_under(subtree: &str) -> String {
    let cs = Arc::new(ColdBodiesStore::new());
    let li = Arc::new(MemoryLocationIndex::new());
    let pid = boot(&cs, &li)
        .expect("a clean store boots")
        .peer_id()
        .to_string();
    let record = Entity::new(
        "test/record",
        entity_ecf::to_ecf(&entity_ecf::text(subtree)),
    )
    .unwrap();
    let hash = cs.put(record).unwrap();
    li.set(&format!("/{pid}/{subtree}/x"), hash);
    assert!(boot(&cs, &li).is_ok(), "a readable record boots");
    cs.make_unreadable(hash);
    match boot(&cs, &li) {
        Ok(_) => panic!("a boot over an unreadable record under {subtree} started"),
        Err(e) => e.to_string(),
    }
}

#[tokio::test]
async fn a_boot_over_an_unreadable_subscription_fails_the_start() {
    let e = unreadable_record_under("system/subscription");
    assert!(e.contains("system/subscription/x"), "names the record: {e}");
}

#[tokio::test]
async fn a_boot_over_an_unreadable_attestation_fails_the_start() {
    unreadable_record_under("system/attestation");
}

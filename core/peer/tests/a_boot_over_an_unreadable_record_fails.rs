//! ⛔ **A boot rebuild that cannot read a record fails the start** (step 4,
//! PLAN-2026-11-18-a's two boot sites that failed OPEN). The subscription
//! routing index skipped an unreadable subscription, whose notifications then
//! dropped in silence; the attestation index skipped an unreadable attestation,
//! whose target then looked live. Driven through `PeerBuilder::build`, the real
//! entry point: a row on the loaders alone stays green if `build` calls the
//! skipping form.
//!
//! Step 5 (b): `build` is `build_async` polled once, and the boot loads that
//! still skipped an unreadable record fail the start too: the root tracker's
//! tracking configs, compute's process index, local-files' root configs, and a
//! handler grant's install-once re-record. A store that would wait is refused
//! by `build`, never built over a read it did not finish.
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

#[tokio::test]
async fn a_boot_over_an_unreadable_tracking_config_fails_the_start() {
    let e = unreadable_record_under("system/tree/tracking-config");
    assert!(e.contains("could not be read"), "says why: {e}");
}

#[cfg(feature = "compute")]
#[tokio::test]
async fn a_boot_over_an_unreadable_compute_process_fails_the_start() {
    unreadable_record_under("system/compute/processes");
}

#[cfg(feature = "local-files")]
#[tokio::test]
async fn a_boot_over_an_unreadable_local_files_root_config_fails_the_start() {
    unreadable_record_under("system/config/local/files");
}

/// The install-once probe found a grant bound; its body is held and cannot be
/// read. Skipped, it was not re-recorded, and root trust refused it with
/// nothing said (-K §5.5).
#[tokio::test]
async fn a_boot_over_an_unreadable_handler_grant_fails_the_start() {
    let cs = Arc::new(ColdBodiesStore::new());
    let li = Arc::new(MemoryLocationIndex::new());
    let pid = boot(&cs, &li)
        .expect("a clean store boots")
        .peer_id()
        .to_string();
    let grant = li
        .get(&format!("/{pid}/system/capability/grants/system/tree"))
        .expect("the tree handler's grant is bound");
    assert!(boot(&cs, &li).is_ok(), "a readable grant boots");
    cs.make_unreadable(grant);
    let e = boot(&cs, &li)
        .err()
        .expect("a boot over an unreadable grant started");
    assert!(
        e.to_string().contains(&grant.to_string()),
        "names the grant: {e}"
    );
}

/// ⛔ `build` is `build_async` polled once. A boot read that waits (a cold body
/// on IndexedDB) is refused by `build`, naming the awaited form, and
/// `build_async` waits for it and builds.
#[tokio::test]
async fn build_refuses_a_store_that_would_wait_and_build_async_waits() {
    let cs = Arc::new(ColdBodiesStore::new());
    let li = Arc::new(MemoryLocationIndex::new());
    let pid = boot(&cs, &li)
        .expect("a clean store boots")
        .peer_id()
        .to_string();
    let record = Entity::new("test/record", entity_ecf::to_ecf(&entity_ecf::text("w"))).unwrap();
    let hash = cs.put(record).unwrap();
    li.set(&format!("/{pid}/system/tree/tracking-config/w"), hash);
    cs.make_cold(hash);
    cs.set_loads_wait_once(true);

    let e = boot(&cs, &li)
        .err()
        .expect("a boot over a read that waits was built");
    assert!(
        e.to_string().contains("build_async"),
        "names the awaited form: {e}"
    );

    let waited = cs.waited();
    PeerBuilder::new()
        .keypair(Keypair::from_seed([71u8; 32]))
        .content_store(cs.clone())
        .location_index(li.clone())
        .build_async()
        .await
        .expect("build_async waits for the read and builds");
    assert!(cs.waited() > waited, "and the read did wait");
}

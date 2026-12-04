//! ⛔ **A dial and a renew are each one write scope** (`PLAN-2026-11-18-a`
//! step 1). `remote::connect_and_pool` and `remote::renew_held_grant` are what
//! the app's `connect_to` / `renew`, the worker host and a spawned remote
//! `deliver_to` call, none of them inside a dispatch. Unscoped, the held grant,
//! the session entity, the connection state and the liveness status were each
//! visible before they were kept on a deferred store.
//!
//! Driven through those two entry points from outside any scope, as the app
//! does, against a dialer whose index records the scope of every binding
//! (`entity_store::testing::ScopeProbe`). Each must write something, and
//! nothing outside a scope.

use std::sync::Arc;

use entity_peer::{remote, server, transport, PeerBuilder};

#[tokio::test]
async fn a_dial_and_a_renew_bind_only_inside_a_write_scope() {
    use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
    let registry = MemoryTransportRegistry::new();

    let responder = PeerBuilder::new()
        .identity_keypair(entity_crypto::IdentityKeypair::Ed25519(
            entity_crypto::Keypair::from_seed([0xC1u8; 32]),
        ))
        .build()
        .expect("responder builds");
    let responder_pid = responder.peer_id().to_string();
    let responder_shared = responder.shared();
    responder.start_engines(&responder_shared);
    let listener = MemoryListener::bind(responder_pid.clone(), registry.clone()).unwrap();
    let served = tokio::spawn(async move {
        let _ = server::run(listener, responder_shared).await;
    });

    let probe = Arc::new(entity_store::testing::ScopeProbe::new());
    let dialer = PeerBuilder::new()
        .identity_keypair(entity_crypto::IdentityKeypair::Ed25519(
            entity_crypto::Keypair::from_seed([0xC2u8; 32]),
        ))
        .location_index(probe.clone())
        .connector(Arc::new(MemoryConnector::new(registry.clone())))
        .build()
        .expect("dialer builds");
    let shared = dialer.shared();

    let before = probe.writes().len();
    remote::connect_and_pool(&shared, &format!("memory://{responder_pid}"))
        .await
        .expect("the dial establishes");
    let dial = probe.writes().split_off(before);
    assert!(!dial.is_empty(), "control: a dial binds its held session");
    assert!(
        dial.iter().all(|(_, s)| s.is_some()),
        "a dial bound outside any scope: {dial:?}"
    );

    let before = probe.writes().len();
    remote::renew_held_grant(&shared, &responder_pid)
        .await
        .expect("the renew is answered");
    let renew = probe.writes().split_off(before);
    assert!(!renew.is_empty(), "control: a renew rebinds its held grant");
    assert!(
        renew.iter().all(|(_, s)| s.is_some()),
        "a renew bound outside any scope: {renew:?}"
    );

    served.abort();
}

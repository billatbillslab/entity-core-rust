//! ⛔ **A peer's write pipeline and its location index are ONE object** (K-54 (b)).
//!
//! `PeerShared::location_index` is what readers and plain writers hold, and
//! `PeerShared::pipeline` is what an attributed write takes. Both are the
//! dispatcher (`NotifyingLocationIndex`). If they were ever two objects, an
//! attributed write and a plain one would run different hooks, and every hook
//! row would stay green, because each drives one road.

use std::sync::Arc;

use entity_peer::PeerBuilder;

fn same<A: ?Sized, B: ?Sized>(a: &Arc<A>, b: &Arc<B>) -> bool {
    std::ptr::eq(Arc::as_ptr(a) as *const (), Arc::as_ptr(b) as *const ())
}

#[test]
fn a_peers_pipeline_and_its_index_are_one_object() {
    let peer = PeerBuilder::new()
        .identity_keypair(entity_crypto::IdentityKeypair::Ed25519(
            entity_crypto::Keypair::from_seed([0xC1u8; 32]),
        ))
        .build()
        .expect("peer builds");
    assert!(
        same(peer.location_index(), peer.pipeline()),
        "the peer's pipeline is not its index: an attributed write and a plain one \
         would run different hooks"
    );
    let shared = peer.shared();
    assert!(
        same(&shared.location_index, &shared.pipeline),
        "a `PeerShared` snapshot split the two"
    );
}

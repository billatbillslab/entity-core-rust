//! ⛔ **K-76: no session survives the process that held it, so no liveness
//! record says one did** (`entity-browser-rust`
//! `ROUTING-2026-11-30-c-entity-core-rust-K-76-A-PEER-STAYS-CONNECTED-IN-ITS-STATUS-RECORD-ACROSS-A-RESTART`).
//!
//! A killed host runs no close, so its `system/peer/status` records stayed
//! `connected` and its `system/connection` records stayed `active` across every
//! start: browser-rust measured 10 of 12 `connected`, ~19 days stale. The rows
//! plant what a killed process leaves, start a peer over the same store, and
//! read what the start left.
//!
//! **Mutation:** delete the `sweep_liveness_at_boot` call in
//! `PeerBuilder::build_async`; every row but the control goes red.

// The rows plant and read through `LocationIndex::{set, get}`, which step 5 keeps.
#![allow(clippy::disallowed_methods)]
#![cfg(feature = "sqlite")]

use std::path::Path;

use entity_crypto::Keypair;
use entity_hash::Hash;
use entity_peer::connection_state::{ConnectionData, CONNECTION_STATUS_ACTIVE};
use entity_peer::peer_status::{
    PeerStatusData, PEER_STATUS_CONNECTED, PEER_STATUS_DISCONNECTED,
    PEER_STATUS_REASON_KEEPALIVE_MISS, PEER_STATUS_SUSPECT,
};
use entity_peer::{Peer, PeerBuilder};

const SEED: [u8; 32] = [0x76; 32];

fn build_peer(db: &Path) -> Peer {
    PeerBuilder::new()
        .keypair(Keypair::from_seed(SEED))
        .sqlite(db)
        .expect("sqlite open")
        .build()
        .expect("peer build")
}

fn status_path(pid: &str, remote: &Hash) -> String {
    format!("/{pid}/{}", PeerStatusData::relative_path(remote))
}

async fn read_status(peer: &Peer, path: &str) -> PeerStatusData {
    let h = peer.location_index().get(path).expect("status bound");
    let e = peer
        .content_store()
        .load(&h)
        .await
        .unwrap()
        .expect("status body");
    PeerStatusData::from_entity(&e).expect("status decodes")
}

#[tokio::test]
async fn a_restart_leaves_no_live_session_in_any_liveness_record() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("peer.sqlite");

    let was_connected = Hash::compute("t", b"was-connected");
    let was_suspect = Hash::compute("t", b"was-suspect");
    let was_disconnected = Hash::compute("t", b"was-disconnected");
    let suspect_since = 1_700_000_000_000_u64;
    let before_crash = 1_700_000_500_000_u64;

    // What a killed process leaves behind.
    let (pid, conn_path, disconnected_hash) = {
        let peer = build_peer(&db);
        let pid = peer.peer_id().to_string();
        let (cs, li) = (peer.content_store(), peer.location_index());

        let conn_path = format!("/{pid}/{}", ConnectionData::relative_path(&was_connected));
        let conn = ConnectionData {
            peer_id: "remote-connected".into(),
            transport: "tcp".into(),
            address: "tcp://10.0.0.7:4040".into(),
            status: CONNECTION_STATUS_ACTIVE.into(),
            established_at: 1_699_000_000_000,
            parameters: None,
        };
        li.set(&conn_path, cs.put(conn.to_entity()).unwrap());

        let mut connected = PeerStatusData::bare("remote-connected", PEER_STATUS_CONNECTED);
        connected.connection = Some(conn_path.clone());
        connected.connected_at = Some(1_699_000_000_000);
        connected.last_seen = Some(before_crash);
        li.set(
            &status_path(&pid, &was_connected),
            cs.put(connected.to_entity()).unwrap(),
        );

        let mut suspect = PeerStatusData::bare("remote-suspect", PEER_STATUS_SUSPECT);
        suspect.failing_since = Some(suspect_since);
        li.set(
            &status_path(&pid, &was_suspect),
            cs.put(suspect.to_entity()).unwrap(),
        );

        let mut disconnected =
            PeerStatusData::bare("remote-disconnected", PEER_STATUS_DISCONNECTED);
        disconnected.reason = Some(PEER_STATUS_REASON_KEEPALIVE_MISS.into());
        disconnected.failing_since = Some(suspect_since);
        let disconnected_hash = cs.put(disconnected.to_entity()).unwrap();
        li.set(&status_path(&pid, &was_disconnected), disconnected_hash);
        (pid, conn_path, disconnected_hash)
    };

    let started_at = entity_capability::wall_clock_ms();
    let peer = build_peer(&db);
    assert_eq!(
        peer.peer_id().to_string(),
        pid,
        "control: the same peer restarted"
    );

    // §3.13 (0.8.3.27): no `system/connection` entry at boot.
    assert!(
        peer.location_index().get(&conn_path).is_none(),
        "a session record outlived the process that held its session"
    );

    // `connected` → `disconnected`: no `connection`, an episode opened at the
    // start, the pre-crash evidence kept, no reason coined.
    let s = read_status(&peer, &status_path(&pid, &was_connected)).await;
    assert_eq!(
        s.status, PEER_STATUS_DISCONNECTED,
        "a `connected` survived the restart"
    );
    assert_eq!(
        s.connection, None,
        "`connection` names a session that is not live"
    );
    assert!(
        s.failing_since.is_some_and(|f| f >= started_at),
        "the failure episode opens no earlier than the start that observed it: {:?}",
        s.failing_since
    );
    assert_eq!(s.last_seen, Some(before_crash));
    assert_eq!(
        s.reason, None,
        "§2.11 has no restart reason, and none is coined"
    );

    // `suspect` → `disconnected`, its episode KEPT (§2.2.1's restart resume).
    let s = read_status(&peer, &status_path(&pid, &was_suspect)).await;
    assert_eq!(
        s.status, PEER_STATUS_DISCONNECTED,
        "a `suspect` survived the restart"
    );
    assert_eq!(
        s.failing_since,
        Some(suspect_since),
        "the open episode was re-stamped"
    );

    // Control: a record that claimed no live session is not touched.
    assert_eq!(
        peer.location_index()
            .get(&status_path(&pid, &was_disconnected)),
        Some(disconnected_hash),
        "a `disconnected` record was rewritten"
    );
}

//! post-`0.8.3.30` D §2 item 1 / §4 (F195) at the in-process sub-dispatch
//! seam: **an `entity://` authority that is not a peer_id is refused, `400
//! invalid_path`, before local-versus-outbound is decided, and nothing is
//! dispatched.**
//!
//! Before D, `make_execute_fn` asked `is_remote_uri` first. That reads any
//! non-empty authority as a remote peer, so `entity://notapeer/…` went down the
//! outbound branch and failed as an internal error (`599` here: `Err`), and
//! `entity:///…` — empty authority — fell through to the local branch, which
//! strips the authority, and **was dispatched as local**. The rows drive the
//! real entry point (R-1's lesson) and assert the `(400, invalid_path)` pair
//! plus the `D:` mark only this site writes, so a refusal from elsewhere
//! cannot stand in for it.

#![cfg(not(target_arch = "wasm32"))]

use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_peer::PeerBuilder;

async fn sub_dispatch(uri_for: impl Fn(&str) -> String) -> (u32, Option<String>, String) {
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x5d; 32]))
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let execute_fn = entity_peer::connection::make_execute_fn(
        peer.shared(),
        None,
        std::collections::HashMap::new(),
        None,
        None,
        entity_peer::connection::DispatchCeiling::PeerRoot,
    );
    let params = Entity::new(
        "primitive/any",
        entity_ecf::to_ecf(&entity_ecf::Value::Null),
    )
    .unwrap();
    match execute_fn(uri_for(&pid), "get".into(), params, Default::default()).await {
        Ok(r) => {
            let v: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
            let field = |k: &str| {
                v.as_map().and_then(|m| {
                    m.iter()
                        .find(|(mk, _)| mk.as_text() == Some(k))
                        .and_then(|(_, mv)| mv.as_text().map(str::to_string))
                })
            };
            (
                r.status,
                field("code"),
                field("message").unwrap_or_default(),
            )
        }
        Err(e) => (599, None, e.to_string()),
    }
}

#[tokio::test]
async fn a_sub_dispatch_at_an_authority_that_is_no_peer_is_400_invalid_path() {
    for (label, uri) in [
        (
            "malformed authority",
            (|_: &str| "entity://notapeer/system/tree".to_string()) as fn(&str) -> String,
        ),
        ("empty authority", |_: &str| {
            "entity:///system/tree".to_string()
        }),
        ("one character past a peer_id", |p: &str| {
            format!("entity://{p}x/system/tree")
        }),
    ] {
        let (status, code, message) = sub_dispatch(uri).await;
        assert_eq!(
            (status, code.as_deref()),
            (400, Some("invalid_path")),
            "{label}: want the (400, invalid_path) pair, got {status} {code:?} — {message}"
        );
        assert!(
            message.contains("D: an address names a peer"),
            "{label}: the refusal must be the address gate's own, got {message:?}"
        );
    }
}

#[tokio::test]
async fn control_the_local_peers_own_authority_is_dispatched() {
    let (status, code, message) = sub_dispatch(|p| format!("entity://{p}/system/tree")).await;
    assert_ne!(
        code.as_deref(),
        Some("invalid_path"),
        "the local authority must pass the address gate: {status} {message}"
    );
    assert!(status < 500, "dispatched, not failed: {status} {message}");
}

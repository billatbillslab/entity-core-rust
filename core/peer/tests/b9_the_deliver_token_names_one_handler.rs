//! ⛔ **CONTINUATION §3.6a: a result `deliver_token` names exactly one handler,
//! one path and one operation `[MUST]`** — `handler_of(deliver_to.uri)`,
//! `deliver_to.uri`, `deliver_to.operation` (cut B B-9; arch
//! `ROUTING-2026-11-07-b` Q4 ruled our two-handler token a departure).
//!
//! The token named `system/inbox` AND `system/inbox/*`, always `receive`, and
//! the URI spelled `entity://…`. The second handler was there for our own host:
//! its handlers-dimension pre-check matched the REQUEST PATH, which §5.2 does
//! not — `matches_scope(handler_pattern, grant.handlers, …)`. So the host row
//! here is the half that discriminates: with the pre-check on the path, the
//! one-handler token is refused `403 capability_denied` at a deep inbox path.
#![cfg(not(target_arch = "wasm32"))]

use entity_peer::{remote, transport, PeerBuilder};

fn token_of(p: &remote::DeliverToParams) -> entity_capability::CapabilityToken {
    entity_capability::CapabilityToken::from_entity(&p.deliver_token).unwrap()
}

#[test]
fn the_minted_token_names_one_handler_one_path_and_the_deliver_to_operation() {
    let kp = entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0x91; 32]));
    let pid = kp.peer_id().to_string();
    for (uri, op) in [
        (format!("entity://{pid}/system/inbox/b9/deep"), "receive"),
        (format!("/{pid}/system/inbox/b9/deep"), "merge"),
    ] {
        let p = remote::generate_result_deliver_token(
            &kp,
            entity_hash::Hash::compute("test", b"servicing"),
            &uri,
            op,
            None,
        )
        .unwrap();
        let t = token_of(&p);
        assert_eq!(t.grants.len(), 1, "{uri}");
        let g = &t.grants[0];
        assert_eq!(
            g.handlers.include,
            vec!["system/inbox".to_string()],
            "{uri}"
        );
        assert!(g.handlers.exclude.is_empty());
        assert_eq!(
            g.resources.include,
            vec![format!("/{pid}/system/inbox/b9/deep")],
            "one path, absolute, whatever the URI's spelling"
        );
        assert_eq!(
            g.operations.include,
            vec![op.to_string()],
            "deliver_to.operation"
        );
    }
}

/// The host: a delivery into a deep inbox path under the one-handler token
/// passes the scope step. Before the fix the pre-check matched the request path
/// against `system/inbox`, which a deep path is not, and answered `403
/// capability_denied` here.
#[tokio::test]
async fn the_host_admits_a_one_handler_token_at_a_deep_inbox_path() {
    use remote::RemoteEndpoint as _;
    use transport::Connector as _;
    use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};

    let registry = MemoryTransportRegistry::new();
    let server_kp =
        entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0x93; 32]));
    let server = PeerBuilder::new()
        .identity_keypair(server_kp.clone_identity())
        .build()
        .unwrap();
    let server_pid = server.peer_id().to_string();
    let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
    let shared = server.shared();
    server.start_engines(&shared);
    let shared_clone = shared.clone();
    let _server = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, shared_clone).await;
    });
    tokio::task::yield_now().await;

    let client =
        entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0x94; 32]));
    let conn = MemoryConnector::new(registry.clone())
        .connect(&format!("memory://{}", server_pid))
        .await
        .unwrap();
    let link = remote::perform_connect(conn, &client, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .unwrap();

    let path = format!("/{server_pid}/system/inbox/b9/deep");
    let dt = remote::generate_result_deliver_token(
        &server_kp,
        client.peer_entity().unwrap().content_hash,
        &path,
        "receive",
        None,
    )
    .unwrap();
    // -K §5.1: a root the server signs carries the server's issuance record;
    // the production mint site writes it, this hand mint must.
    entity_handler::record_issuance_async(
        &server_pid,
        &dt.deliver_token,
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
    )
    .await
    .unwrap();
    let mut included = link.auth_included.clone();
    for e in [&dt.deliver_token_sig, &dt.local_identity] {
        included.insert(e.content_hash, e.clone());
    }
    let message = entity_entity::Entity::new(
        "system/params",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
    )
    .unwrap();
    let resource = entity_capability::ResourceTarget {
        targets: vec![path.clone()],
        exclude: vec![],
    };
    let envelope = remote::build_authenticated_execute(
        &client,
        &dt.deliver_token,
        &included,
        &std::collections::HashMap::new(),
        "b9-host",
        &path,
        &server_pid,
        "receive",
        &message,
        Some(&resource),
        None,
        None,
        entity_hash::default_hash_format(),
    )
    .unwrap();
    let resp = link
        .dispatch_raw(
            "b9-host".to_string(),
            entity_wire::encode_envelope(&envelope),
        )
        .await
        .unwrap();
    let code = ciborium::from_reader::<ciborium::Value, _>(resp.result.data.as_slice())
        .ok()
        .and_then(|v| {
            v.as_map()?
                .iter()
                .find(|(k, _)| k.as_text() == Some("code"))
                .and_then(|(_, v)| v.as_text().map(String::from))
        });
    assert_ne!(
        (resp.status, code.as_deref()),
        (403, Some("capability_denied")),
        "the scope step reads the resolved handler's pattern (§5.2), so a token naming \
         `system/inbox` reaches a path under it"
    );
    assert!(resp.status < 400, "delivered: {} {:?}", resp.status, code);
}

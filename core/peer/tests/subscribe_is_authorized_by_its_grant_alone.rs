//! ⛔ **No path family is refused to a grant that covers it** (folded
//! 2026-11-22: `PROPOSAL-A-GRANT-IS-READ-ONE-WAY-AND-NO-PATH-FAMILY-IS-REFUSED-REGARDLESS-OF-ITS-GRANT`;
//! `EXTENSION-SUBSCRIPTION` 3.22; GUIDE-CAPABILITIES §10 deleted).
//!
//! *"What a principal may do at a path is what its grant says, read the one way
//! the core reads every grant."* A `subscribe` is authorized by core §5.2's
//! grant check over its pattern, and nothing else. The operator-class gate this
//! replaces answered `403 sensitive_path` to every pattern covering
//! `system/capability`, `system/runtime` or `system/continuation` — including
//! the owner's own `*`-scoped self-capability on `/{P}/*`.
//!
//! Driven through the real wire dispatch (handshake, envelope, §5.2), because
//! the control row's refusal is the CORE's, and a handler-direct row cannot
//! see which site answered. The control asserts the `(status, code)` pair.
#![cfg(all(not(target_arch = "wasm32"), feature = "subscription"))]

use std::collections::HashMap;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::{remote, transport, PeerBuilder};

fn now_ms() -> u64 {
    entity_capability::wall_clock_ms()
}

fn sign(signer: &entity_crypto::IdentityKeypair, target: &Hash) -> Entity {
    entity_types::SignatureData {
        target: *target,
        signer: signer.peer_entity().unwrap().content_hash,
        signature: signer.sign(&target.to_bytes()),
    }
    .to_entity()
    .unwrap()
}

fn root(granter: Hash, grantee: Hash, grants: Vec<GrantEntry>) -> Entity {
    CapabilityToken {
        minted_under: None,
        grants,
        granter: Granter::Single(granter),
        grantee,
        parent: None,
        created_at: now_ms().saturating_sub(1_000),
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
    .to_entity()
    .unwrap()
}

fn grant(handler: &str, operations: &[&str], resources: PathScope) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handler.into()]),
        resources,
        operations: IdScope::new(operations.iter().map(|o| (*o).to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

fn code_of(e: &Entity) -> Option<String> {
    ciborium::from_reader::<ciborium::Value, _>(e.data.as_slice())
        .ok()
        .and_then(|v| {
            v.as_map()?
                .iter()
                .find(|(k, _)| k.as_text() == Some("code"))
                .and_then(|(_, v)| v.as_text().map(String::from))
        })
}

/// Stand a server up, dial it, and `subscribe` on each pattern under a
/// capability the server signs whose `resources` are `resources`. Returns each
/// pattern's `(status, code)`.
async fn subscribe_under(
    seed: u8,
    resources: impl Fn(&str) -> PathScope,
    patterns: impl Fn(&str) -> Vec<String>,
) -> Vec<(String, u32, Option<String>)> {
    use remote::RemoteEndpoint as _;
    use transport::Connector as _;
    use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};

    let registry = MemoryTransportRegistry::new();
    let server_kp =
        entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([seed; 32]));
    let server = PeerBuilder::new()
        .identity_keypair(server_kp.clone_identity())
        .build()
        .unwrap();
    let pid = server.peer_id().to_string();
    let listener = MemoryListener::bind(pid.clone(), registry.clone()).unwrap();
    let shared = server.shared();
    server.start_engines(&shared);
    let task_shared = shared.clone();
    let task = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, task_shared).await;
    });
    tokio::task::yield_now().await;

    let client_kp = entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed(
        [seed.wrapping_add(1); 32],
    ));
    let client_identity = client_kp.peer_entity().unwrap();
    let server_identity = server_kp.peer_entity().unwrap();
    let conn = MemoryConnector::new(registry.clone())
        .connect(&format!("memory://{pid}"))
        .await
        .unwrap();
    let link = remote::perform_connect(conn, &client_kp, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .unwrap();

    // The capability under test: signed by the server, recorded as issued
    // (-K), granted to the client, `subscribe` and tree `get` over `resources`.
    let scope = resources(&pid);
    let cap = root(
        server_identity.content_hash,
        client_identity.content_hash,
        vec![
            grant(
                "system/subscription",
                &["subscribe", "unsubscribe"],
                scope.clone(),
            ),
            grant("system/tree", &["get"], scope),
        ],
    );
    let cap_sig = sign(&server_kp, &cap.content_hash);
    entity_handler::record_issuance_async(
        &pid,
        &cap,
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
    )
    .await
    .unwrap();

    // The subscriber's own delivery token for its own inbox: self-delivery
    // across peers (DRAFT 2 §2), so the subscriber roots it and the publisher
    // is its grantee. ⚠ The uri names the CLIENT's inbox by its peer: a bare
    // `user/inbox` is the server's own, which this token cannot reach
    // (Amendment 1 row 1), and provenance refuses it at subscribe.
    let token = root(
        client_identity.content_hash,
        server_identity.content_hash,
        vec![grant("*", &["*"], PathScope::new(vec!["*".into()]))],
    );
    let deliver_uri = format!("entity://{}/system/inbox/sub", client_kp.peer_id().as_str());
    let token_sig = sign(&client_kp, &token.content_hash);

    let mut out = Vec::new();
    for (i, pattern) in patterns(&pid).into_iter().enumerate() {
        let params = Entity::new(
            "system/subscription/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("deliver_to"),
                    entity_ecf::Value::Map(vec![
                        (entity_ecf::text("operation"), entity_ecf::text("receive")),
                        (entity_ecf::text("uri"), entity_ecf::text(&deliver_uri)),
                    ]),
                ),
                (
                    entity_ecf::text("deliver_token"),
                    entity_ecf::Value::Bytes(token.content_hash.to_bytes().to_vec()),
                ),
            ])),
        )
        .unwrap();
        let mut included = link.auth_included.clone();
        for e in [
            &cap_sig,
            &token,
            &token_sig,
            &server_identity,
            &client_identity,
        ] {
            included.insert(e.content_hash, e.clone());
        }
        let resource = entity_capability::ResourceTarget {
            targets: vec![pattern.clone()],
            exclude: vec![],
        };
        let rid = format!("family-{seed}-{i}");
        let envelope = remote::build_authenticated_execute(
            &client_kp,
            &cap,
            &included,
            &HashMap::new(),
            &rid,
            &format!("/{pid}/system/subscription"),
            &pid,
            "subscribe",
            &params,
            Some(&resource),
            None,
            None,
            entity_hash::default_hash_format(),
        )
        .unwrap();
        let resp = link
            .dispatch_raw(rid, entity_wire::encode_envelope(&envelope))
            .await
            .unwrap();
        out.push((pattern, resp.status, code_of(&resp.result)));
    }
    task.abort();
    out
}

/// A grant over everything subscribes to everything — the peer's whole tree and
/// the `system/capability` family alike. The withdrawn gate refused both rows
/// `403 sensitive_path`.
#[tokio::test]
async fn a_grant_covering_a_family_subscribes_to_it() {
    for (scope, label) in [("/*/*", "/*/*"), ("{P}", "/{P}/*")] {
        let rows = subscribe_under(
            0xc1,
            |pid| {
                PathScope::new(vec![if scope == "{P}" {
                    format!("/{pid}/*")
                } else {
                    scope.to_string()
                }])
            },
            |pid| {
                vec![
                    format!("/{pid}/*"),
                    format!("/{pid}/system/capability/*"),
                    format!("/{pid}/system/runtime/*"),
                    format!("/{pid}/system/continuation/*"),
                ]
            },
        )
        .await;
        for (pattern, status, code) in rows {
            assert_eq!(
                (status, code.as_deref()),
                (200, None),
                "a grant on {label} covers {pattern}: no path family is refused to it"
            );
        }
    }
}

/// The control: a grant too wide is fixed IN THE GRANT, and the core's own
/// check enforces its `exclude` — `403 capability_denied` (core §5.2), the
/// caller's authority failing, not a family rule. The sibling pattern the
/// exclude does not touch still subscribes, so the refusal is the exclude's.
#[tokio::test]
async fn a_grant_excluding_a_family_is_refused_it_by_the_core() {
    let rows = subscribe_under(
        0xc5,
        |_| PathScope::with_exclude(vec!["*".into()], vec!["system/capability/*".into()]),
        |pid| {
            vec![
                format!("/{pid}/system/capability/*"),
                format!("/{pid}/app/*"),
            ]
        },
    )
    .await;
    assert_eq!(
        (rows[0].1, rows[0].2.as_deref()),
        (403, Some("capability_denied")),
        "{}: the grant's exclude refuses it at §5.2",
        rows[0].0
    );
    assert_eq!(
        (rows[1].1, rows[1].2.as_deref()),
        (200, None),
        "{}: outside the exclude, the same grant subscribes",
        rows[1].0
    );
}

//! ⛔ **-K (post-`0.8.3.33` DRAFT 1): a root is honored only while its issuer
//! holds its record, and losing state never widens authority.** Its §8 rows,
//! over the wire, against a real peer and a real handshake token.
//!
//! Written from the CONTRACT against an injected restart or failure (-K §8:
//! *"never from one kernel's observed behavior"*). Every refusal row asserts
//! the `(status, code)` PAIR and has a control on the same peer that is not
//! refused, so a peer refusing everything passes none of them.
//!
//! - restart under the same key, tree lost: a token issued before it is
//!   refused, revoked or not;
//! - a dropped record: refused, and that is not revocation;
//! - a record cannot un-revoke;
//! - an `authenticate` whose record write fails delivers no token.

// Test code keeps the index's synchronous reads and writes, which step 5 keeps.
#![allow(clippy::disallowed_methods)]
#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope, ResourceTarget};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::remote::{self, RemoteEndpoint as _};
use entity_peer::transport::{
    Connector as _, MemoryConnector, MemoryListener, MemoryTransportRegistry,
};
use entity_peer::{PeerBuilder, PeerShared};

const SERVER_SEED: u8 = 0xc1;
const CLIENT_SEED: u8 = 0xc2;
const SEEDED: &str = "k/seeded";

fn wildcard() -> Vec<(String, Vec<GrantEntry>)> {
    vec![(
        "default".to_string(),
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["*".into()]),
            resources: PathScope::new(vec!["*".into()]),
            operations: IdScope::new(vec!["*".into()]),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
    )]
}

struct Server {
    pid: String,
    shared: Arc<PeerShared>,
    registry: Arc<MemoryTransportRegistry>,
    task: tokio::task::JoinHandle<()>,
}

/// A server under `SERVER_SEED` on a fresh registry — and, unless `store` is
/// given, a fresh memory tree: starting one twice is the restart that keeps
/// the key and loses the tree (-K §1).
async fn start(store: Option<Arc<dyn entity_store::ContentStore>>) -> Server {
    let registry = MemoryTransportRegistry::new();
    let mut b = PeerBuilder::new()
        .keypair(Keypair::from_seed([SERVER_SEED; 32]))
        .with_seed_policy(wildcard());
    if let Some(s) = store {
        b = b.content_store(s);
    }
    let peer = b.build().unwrap();
    let pid = peer.peer_id().to_string();
    let shared = peer.shared();
    let seeded = Entity::new("test/k", entity_ecf::to_ecf(&entity_ecf::text("x"))).unwrap();
    let h = shared.content_store.put(seeded).unwrap();
    shared.location_index.set(&format!("/{pid}/{SEEDED}"), h);
    let listener = MemoryListener::bind(pid.clone(), registry.clone()).unwrap();
    peer.start_engines(&shared);
    let s = shared.clone();
    let task = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, s).await;
    });
    tokio::task::yield_now().await;
    Server {
        pid,
        shared,
        registry,
        task,
    }
}

fn client() -> IdentityKeypair {
    IdentityKeypair::Ed25519(Keypair::from_seed([CLIENT_SEED; 32]))
}

async fn connect(server: &Server) -> Result<remote::RemoteConnection, String> {
    let conn = MemoryConnector::new(server.registry.clone())
        .connect(&format!("memory://{}", server.pid))
        .await
        .map_err(|e| e.to_string())?;
    remote::perform_connect(conn, &client(), entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .map_err(|e| e.to_string())
}

/// The handshake token a link was granted, and what travels with it.
fn token_of(link: &remote::RemoteConnection) -> (Entity, HashMap<Hash, Entity>) {
    let cap = link
        .auth_included
        .values()
        .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
        .expect("the handshake granted a token")
        .clone();
    (cap, link.auth_included.clone())
}

/// A `tree:get` of the seeded path over `link`, presenting `cap`.
async fn get_under(
    server: &Server,
    link: &remote::RemoteConnection,
    cap: &Entity,
    carried: &HashMap<Hash, Entity>,
    rid: &str,
) -> (u32, Option<String>) {
    let path = format!("/{}/{SEEDED}", server.pid);
    let params = Entity::new(
        "system/tree/get-params",
        entity_ecf::to_ecf(&entity_ecf::Value::Null),
    )
    .unwrap();
    let envelope = remote::build_authenticated_execute(
        &client(),
        cap,
        carried,
        &HashMap::new(),
        rid,
        &format!("/{}/system/tree", server.pid),
        &server.pid,
        "get",
        &params,
        Some(&ResourceTarget {
            targets: vec![path],
            exclude: vec![],
        }),
        None,
        None,
    )
    .unwrap();
    let resp = link
        .dispatch_raw(rid.to_string(), entity_wire::encode_envelope(&envelope))
        .await
        .unwrap();
    let code = entity_handler::decode_error_entity(&resp.result).and_then(|(c, _)| c);
    (resp.status, code)
}

fn denied() -> (u32, Option<String>) {
    (403, Some("capability_denied".into()))
}

/// ⛔ **Every root the handshake mints is recorded before the response is
/// sent, and a dropped record refuses the root** (-K §5.1, §5.5). Dropping is
/// not revocation: the code is `capability_denied`, not `capability_revoked`.
#[tokio::test]
async fn k_a_handshake_token_is_honored_with_its_record_and_refused_once_it_is_dropped() {
    let server = start(None).await;
    let link = connect(&server).await.expect("handshake");
    let (cap, carried) = token_of(&link);
    assert!(
        entity_handler::holds_issuance_record_async(
            &server.pid,
            &cap.content_hash,
            server.shared.location_index.as_ref()
        )
        .await
        .unwrap(),
        "-K §4.2: the token the handshake minted is recorded"
    );
    assert_eq!(
        get_under(&server, &link, &cap, &carried, "k-held").await.0,
        200,
        "control: with its record the token is honored"
    );
    entity_handler::drop_issuance_record_async(
        &server.pid,
        &cap.content_hash,
        server.shared.pipeline.as_ref(),
    )
    .await
    .expect("the record is dropped");
    assert_eq!(
        get_under(&server, &link, &cap, &carried, "k-dropped").await,
        denied(),
        "-K §5.5: a root whose record was dropped is refused"
    );
    // -K §4.2: *"A granter MAY return a previously minted token only if … its
    // issuance record is held"* — the holder re-establishes and gets a token
    // that works, never the dropped one handed back.
    let again = connect(&server).await.expect("re-handshake");
    let (fresh, fresh_carried) = token_of(&again);
    assert_ne!(
        fresh.content_hash, cap.content_hash,
        "-K §4.2: a token whose record was dropped is not reused"
    );
    assert_eq!(
        get_under(&server, &again, &fresh, &fresh_carried, "k-reestablished")
            .await
            .0,
        200,
        "and the re-established token is honored"
    );
    server.task.abort();
}

/// ⛔ **THE RESTART ROW** (-K §1, §8 rows 1–2; keystone F271's probe): the same
/// key, the tree lost. A token issued before the restart — revoked before it,
/// or not — is refused, because the restarted peer holds no record of it. The
/// control is a token the restarted peer issues itself.
#[tokio::test]
async fn k_a_restart_under_the_same_key_honors_nothing_issued_before_it() {
    // Before the restart: token A, then revoked, so the next handshake mints
    // token B, unrevoked. Both are honored or refused here on their merits.
    let before = start(None).await;
    let link_a = connect(&before).await.expect("handshake");
    let (a, a_carried) = token_of(&link_a);
    entity_handler::write_revocation_marker_async(
        &before.pid,
        &a.content_hash,
        before.shared.identity_hash,
        None,
        entity_capability::wall_clock_ms(),
        before.shared.content_store.as_ref(),
        before.shared.pipeline.as_ref(),
    )
    .await
    .expect("the marker is written");
    let link_b = connect(&before).await.expect("second handshake");
    let (b, b_carried) = token_of(&link_b);
    assert_ne!(
        a.content_hash, b.content_hash,
        "a revoked token is never reused"
    );
    assert_eq!(
        get_under(&before, &link_b, &b, &b_carried, "k-before")
            .await
            .0,
        200,
        "control: B is honored before the restart"
    );
    before.task.abort();

    // The restart: the same key, the tree lost.
    let after = start(None).await;
    assert_eq!(after.pid, before.pid, "the same key");
    let link = connect(&after).await.expect("handshake after the restart");
    assert_eq!(
        get_under(&after, &link, &a, &a_carried, "k-after-revoked").await,
        denied(),
        "-K: a token revoked before the restart is refused after it (before -K it \
         was honored: its marker was lost with the tree)"
    );
    assert_eq!(
        get_under(&after, &link, &b, &b_carried, "k-after-unrevoked").await,
        denied(),
        "-K: an unrevoked token issued before the restart is refused too; its \
         holder re-authenticates"
    );
    let (c, c_carried) = token_of(&link);
    assert_eq!(
        get_under(&after, &link, &c, &c_carried, "k-after-fresh")
            .await
            .0,
        200,
        "control: the restarted peer honors what it issued itself"
    );
    after.task.abort();
}

/// ⛔ **A record cannot un-revoke** (-K §3.3, §8 row 4): a marked root stays
/// refused — `capability_revoked` — whether or not its record is bound, and
/// re-binding the record changes nothing.
#[tokio::test]
async fn k_a_record_cannot_unrevoke() {
    let server = start(None).await;
    let link = connect(&server).await.expect("handshake");
    let (cap, carried) = token_of(&link);
    entity_handler::write_revocation_marker_async(
        &server.pid,
        &cap.content_hash,
        server.shared.identity_hash,
        None,
        entity_capability::wall_clock_ms(),
        server.shared.content_store.as_ref(),
        server.shared.pipeline.as_ref(),
    )
    .await
    .expect("the marker is written");
    let revoked = (403, Some("capability_revoked".to_string()));
    assert_eq!(
        get_under(&server, &link, &cap, &carried, "k-revoked").await,
        revoked,
        "a marked root with its record held is revoked"
    );
    entity_handler::record_issuance_async(
        &server.pid,
        &cap,
        server.shared.content_store.as_ref(),
        server.shared.pipeline.as_ref(),
    )
    .await
    .unwrap();
    assert_eq!(
        get_under(&server, &link, &cap, &carried, "k-rebound").await,
        revoked,
        "-K §3.3: re-binding the record does not un-revoke"
    );
    server.task.abort();
}

/// ⛔ **An `authenticate` whose record write fails delivers no token** (-K
/// §5.1: *"If the write fails, the operation fails (`500 storage_error`, `507
/// storage_full`) and delivers nothing."*), against an injected full store.
#[tokio::test]
async fn k_an_authenticate_whose_record_write_fails_delivers_no_token() {
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let server = start(Some(cold.clone())).await;
    cold.set_full(true);
    let err = match connect(&server).await {
        Ok(_) => panic!("-K: a handshake whose token cannot be recorded delivered one"),
        Err(e) => e,
    };
    assert!(
        err.contains("507") && err.contains("storage_full"),
        "-K: the refusal is the storage pair, never a 400 blaming the caller: {err}"
    );
    let client_identity = client().peer_entity().unwrap().content_hash;
    for e in server
        .shared
        .location_index
        .list(&format!("/{}/system/capability/issued/", server.pid))
    {
        assert!(
            server
                .shared
                .content_store
                .load(&e.hash)
                .await
                .unwrap()
                .is_none_or(|t| {
                    entity_capability::CapabilityToken::from_entity(&t)
                        .map_or(true, |t| t.grantee != client_identity)
                }),
            "and no record names a token for this client"
        );
    }
    cold.set_full(false);
    assert!(
        connect(&server).await.is_ok(),
        "control: the same peer, room again, admits it"
    );
    server.task.abort();
}

//! ⛔ **A read that fails is not a read that found nothing** (PLAN-2026-11-18-a
//! step 3; K-41). Each row makes ONE held entity unreadable
//! (`ColdBodiesStore::make_unreadable`: `has` answers, `load` is `Err`) at a
//! site where answering it as absent changed a decision, drives the peer's
//! real entry point, and asserts the storage pair — never the answer the
//! absence used to produce.

// Test code keeps `ContentStore::get` until step 5 deletes it (PLAN-2026-11-18-a step 3).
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
use entity_peer::{Peer, PeerBuilder, PeerShared};
use entity_store::testing::ColdBodiesStore;

const SERVER_SEED: u8 = 0xd1;
const CLIENT_SEED: u8 = 0xd2;
const SEEDED: &str = "s3/seeded";

fn grant(handlers: &str, operations: &str) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handlers.into()]),
        resources: PathScope::new(vec!["*".into()]),
        operations: IdScope::new(vec![operations.into()]),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    }
}

fn wildcard() -> Vec<(String, Vec<GrantEntry>)> {
    vec![("default".to_string(), vec![grant("*", "*")])]
}

struct Server {
    peer: Peer,
    pid: String,
    shared: Arc<PeerShared>,
    registry: Arc<MemoryTransportRegistry>,
    task: tokio::task::JoinHandle<()>,
}

async fn start(store: Arc<ColdBodiesStore>) -> Server {
    let registry = MemoryTransportRegistry::new();
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([SERVER_SEED; 32]))
        .with_seed_policy(wildcard())
        .content_store(store)
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let shared = peer.shared();
    let seeded = Entity::new("test/s3", entity_ecf::to_ecf(&entity_ecf::text("x"))).unwrap();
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
        peer,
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

/// `system/tree:get` of the seeded path under the handshake's token.
async fn get_seeded(
    server: &Server,
    link: &remote::RemoteConnection,
    rid: &str,
) -> (u32, Option<String>) {
    let cap = link
        .auth_included
        .values()
        .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
        .expect("the handshake granted a token")
        .clone();
    let carried: HashMap<Hash, Entity> = link.auth_included.clone();
    let path = format!("/{}/{SEEDED}", server.pid);
    let params = Entity::new(
        "system/tree/get-params",
        entity_ecf::to_ecf(&entity_ecf::Value::Null),
    )
    .unwrap();
    let envelope = remote::build_authenticated_execute(
        &client(),
        &cap,
        &carried,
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

/// ⛔ **The handshake's policy entry, held and unreadable, refuses the
/// handshake `(500, storage_error)`** — never the next form down. The lookup
/// falls through hex → Base58 → `default`, so read as absent, the operator's
/// entry naming THIS key was skipped and `default` matched: other grants, and
/// `default`'s lifetime for a key the operator named.
#[tokio::test]
async fn an_unreadable_policy_entry_refuses_the_handshake_not_the_default_entry() {
    let store = Arc::new(ColdBodiesStore::new());
    let server = start(store.clone()).await;
    let client_identity = client().peer_entity().unwrap().content_hash;
    let segment = client_identity.to_hex();
    let arr: Vec<entity_ecf::Value> = [grant("system/tree", "get")]
        .iter()
        .map(entity_capability::encode_grant_entry)
        .collect::<Result<_, _>>()
        .unwrap();
    let entry = Entity::new(
        entity_types::TYPE_CAP_POLICY_ENTRY,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("grants"), entity_ecf::Value::Array(arr)),
            (entity_ecf::text("peer_pattern"), entity_ecf::text(&segment)),
        ])),
    )
    .unwrap();
    let entry_hash = server.shared.content_store.put(entry).unwrap();
    server.shared.location_index.set(
        &format!("/{}/system/capability/policy/{}", server.pid, segment),
        entry_hash,
    );

    // Control: the entry read, the handshake grants.
    assert!(
        connect(&server).await.is_ok(),
        "control: with the entry readable the handshake succeeds"
    );

    store.make_unreadable(entry_hash);
    let err = match connect(&server).await {
        Ok(_) => panic!(
            "a handshake whose named policy entry could not be read was granted — the \
             `default` entry answered for a key the operator named"
        ),
        Err(e) => e,
    };
    assert!(
        err.contains("500") && err.contains("storage_error"),
        "the refusal is the storage pair: {err}"
    );
    server.task.abort();
}

/// ⛔ **A handler grant that is bound and held and unreadable is `(500,
/// storage_error)` at the grant step** — never §6.8's `(403,
/// permission_denied)`, which tells the caller the operator's grant is broken.
#[tokio::test]
async fn an_unreadable_handler_grant_is_a_storage_error_not_permission_denied() {
    let store = Arc::new(ColdBodiesStore::new());
    let server = start(store.clone()).await;
    let link = connect(&server).await.expect("handshake");
    assert_eq!(
        get_seeded(&server, &link, "s3-grant-control").await,
        (200, None),
        "control: the tree handler's grant reads, the get is served"
    );

    let grant_hash = server
        .shared
        .location_index
        .get(&format!(
            "/{}/system/capability/grants/system/tree",
            server.pid
        ))
        .expect("system/tree's grant is bound");
    store.make_unreadable(grant_hash);
    assert_eq!(
        get_seeded(&server, &link, "s3-grant-unreadable").await,
        (500, Some("storage_error".to_string())),
        "a bound grant this peer could not read was answered as a broken one"
    );
    server.task.abort();
}

/// ⛔ **A published-root head that is bound and held and unreadable refuses
/// the next publish** — read as no head, the next root was `seq 0` with no
/// `predecessor`: a fork of the signed chain.
#[tokio::test]
async fn an_unreadable_published_root_head_refuses_the_publish_rather_than_forking() {
    let store = Arc::new(ColdBodiesStore::new());
    let server = start(store.clone()).await;
    let root_a = Hash::compute("test/root", b"a");
    let root_b = Hash::compute("test/root", b"b");
    let head = server.peer.publish_root(root_a).expect("first publish");
    let second = server
        .peer
        .publish_root(root_b)
        .expect("control: a second publish");
    assert_ne!(head, second, "control: a new root is a new head");

    store.make_unreadable(second);
    let root_c = Hash::compute("test/root", b"c");
    match server.peer.publish_root(root_c) {
        Ok(h) => {
            let data = entity_types::PublishedRootData::from_entity(
                &server.shared.content_store.get(&h).unwrap(),
            )
            .unwrap();
            panic!(
                "published over an unreadable head: seq {} predecessor {:?}",
                data.seq, data.predecessor
            );
        }
        Err(e) => assert!(
            e.to_string().contains("could not be read"),
            "the refusal names the unreadable head: {e}"
        ),
    }
    server.task.abort();
}

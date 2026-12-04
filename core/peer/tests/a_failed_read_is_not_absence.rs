//! ⛔ **A read that fails is not a read that found nothing** (PLAN-2026-11-18-a
//! step 3; K-41). Each row makes ONE held entity unreadable
//! (`ColdBodiesStore::make_unreadable`: `has` answers, `load` is `Err`) at a
//! site where answering it as absent changed a decision, drives the peer's
//! real entry point, and asserts the storage pair — never the answer the
//! absence used to produce.

// Test code keeps `ContentStore::get` and the synchronous writes until step 5
// deletes them (PLAN-2026-11-18-a steps 3 and 4).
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

/// A server whose index's waiting reads fail under `/{pid}/{rel}` (its
/// synchronous reads still answer, so boot and the fixtures bind as before).
async fn start_unreadable_under(rel: &str) -> Server {
    let pid = Keypair::from_seed([SERVER_SEED; 32]).peer_id().to_string();
    let registry = MemoryTransportRegistry::new();
    let index = Arc::new(entity_store::testing::UnreadableUnder::new(format!(
        "/{pid}/{rel}"
    )));
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([SERVER_SEED; 32]))
        .with_seed_policy(wildcard())
        .location_index(index)
        .build()
        .unwrap();
    let shared = peer.shared();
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

/// ⛔ Step 4: **the handshake's mint reads the revocation marker and binds
/// its issuance record through the waiting index and the awaited write**, so
/// a marker it cannot read, and a record whose bind the pipeline refused, each
/// refuse the handshake `(500, storage_error)`. Read through the synchronous
/// index, the marker read as *not revoked* (a token a marker may name went
/// out), and the record's synchronous read-back passed on a medium that could
/// not answer. Control: the same server shape, unreadable elsewhere, grants.
#[tokio::test]
async fn the_handshakes_marker_read_and_record_bind_refuse_on_an_unreadable_index() {
    let control = start_unreadable_under("elsewhere/").await;
    assert!(
        connect(&control).await.is_ok(),
        "control: an index unreadable elsewhere grants"
    );
    control.task.abort();

    for (rel, what) in [
        (
            entity_hash::REVOCATIONS_PREFIX,
            "a marker that could not be read was read as not revoked",
        ),
        (
            entity_hash::ISSUED_PREFIX,
            "an issuance record whose bind could not establish the prior binding was taken as recorded",
        ),
    ] {
        let server = start_unreadable_under(rel).await;
        let err = match connect(&server).await {
            Ok(_) => panic!("{what}: the handshake granted"),
            Err(e) => e,
        };
        assert!(
            err.contains("500") && err.contains("storage_error"),
            "{what}: the refusal is the storage pair: {err}"
        );
        server.task.abort();
    }
}

/// A local `system/tree:put` of a fresh entity at `/{pid}/{rel}`, through the
/// handler dispatch: the awaited write road, which reaches every Phase-1
/// consumer through its awaited form.
async fn put_through_dispatch(peer: &Peer, pid: &str, rel: &str, body: &str) -> u32 {
    let entity = Entity::new("test/s4", entity_ecf::to_ecf(&entity_ecf::text(body))).unwrap();
    let params = Entity::new(
        "system/tree/put-request",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("entity"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("content_hash"),
                    entity_ecf::Value::Bytes(entity.content_hash.to_bytes()),
                ),
                (entity_ecf::text("data"), entity_ecf::text(body)),
                (entity_ecf::text("type"), entity_ecf::text("test/s4")),
            ]),
        )])),
    )
    .unwrap();
    peer.execute_with_options(
        "system/tree",
        "put",
        params,
        entity_handler::ExecuteOptions {
            resource: Some(ResourceTarget {
                targets: vec![format!("/{pid}/{rel}")],
                exclude: vec![],
            }),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .status
}

/// ⛔ Step 4: **the published-root publisher's awaited form reads the head
/// through `load`, and a head it cannot read publishes nothing** — read as no
/// head, the next root was `seq 0` with no `predecessor`, a fork of the signed
/// chain. Driven by a dispatched `tree:put` under the tracked prefix, whose
/// awaited cascade reaches the tracker and, through the tracker's own root
/// write, the publisher. Control: the same put over a readable head moves it.
#[tokio::test]
async fn an_unreadable_head_publishes_nothing_on_the_awaited_cascade() {
    let store = Arc::new(ColdBodiesStore::new());
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([SERVER_SEED; 32]))
        .content_store(store.clone())
        .with_published_root("app/")
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let first = peer.published_root_head().expect("boot published a head");

    assert_eq!(put_through_dispatch(&peer, &pid, "app/a", "a").await, 200);
    let second = peer.published_root_head().expect("a head");
    assert_ne!(second, first, "control: a put under the prefix republishes");

    store.make_unreadable(second);
    assert_eq!(put_through_dispatch(&peer, &pid, "app/b", "b").await, 200);
    assert_eq!(
        peer.published_root_head(),
        Some(second),
        "a head that could not be read was read as no head, and a new chain began"
    );
}

/// ⛔ Step 4, the same rule where the synchronous road would have published:
/// **a head binding the index cannot read publishes nothing** on the awaited
/// cascade. The synchronous publisher's `get` answers from memory over this
/// medium and moves the head; the awaited one asks the medium (`lookup`).
/// This is the arm that witnesses the hook's awaited form is the one wired.
#[tokio::test]
async fn an_unreadable_head_binding_publishes_nothing_on_the_awaited_cascade() {
    let pid = Keypair::from_seed([SERVER_SEED; 32]).peer_id().to_string();
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([SERVER_SEED; 32]))
        .location_index(Arc::new(entity_store::testing::UnreadableUnder::new(
            entity_peer::published_root::published_root_head_path(&pid),
        )))
        .with_published_root("app/")
        .build()
        .unwrap();
    let first = peer.published_root_head().expect("boot published a head");
    assert_eq!(put_through_dispatch(&peer, &pid, "app/a", "a").await, 200);
    assert_eq!(
        peer.published_root_head(),
        Some(first),
        "a head binding that could not be read was read as no head, or the \
         synchronous publisher ran on the awaited cascade"
    );
}

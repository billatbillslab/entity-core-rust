//! ⛔ **A read that fails is not a read that found nothing** (PLAN-2026-11-18-a
//! step 3; K-41). Each row makes ONE held entity unreadable
//! (`ColdBodiesStore::make_unreadable`: `has` answers, `load` is `Err`) at a
//! site where answering it as absent changed a decision, drives the peer's
//! real entry point, and asserts the storage pair — never the answer the
//! absence used to produce.

// Test code keeps the index's synchronous reads and writes, which step 5 keeps;
// one row drives the synchronous `Peer::publish_root`, the form it tests.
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
                &server.shared.content_store.load(&h).await.unwrap().unwrap(),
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

/// A server whose index's waiting reads fail under `/{pid}/{rel}` once it has
/// booted: readable for the boot, since a boot read that fails stops the start.
async fn start_unreadable_under(rel: &str) -> Server {
    let pid = Keypair::from_seed([SERVER_SEED; 32]).peer_id().to_string();
    let registry = MemoryTransportRegistry::new();
    let index = Arc::new(entity_store::testing::UnreadableUnder::new(format!(
        "/{pid}/{rel}"
    )));
    index.set_armed(false);
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([SERVER_SEED; 32]))
        .with_seed_policy(wildcard())
        .location_index(index.clone())
        .build()
        .unwrap();
    index.set_armed(true);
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
    let first = peer
        .published_root_head_async()
        .await
        .unwrap()
        .expect("boot published a head");

    assert_eq!(put_through_dispatch(&peer, &pid, "app/a", "a").await, 200);
    let second = peer
        .published_root_head_async()
        .await
        .unwrap()
        .expect("a head");
    assert_ne!(second, first, "control: a put under the prefix republishes");

    store.make_unreadable(second);
    assert_eq!(put_through_dispatch(&peer, &pid, "app/b", "b").await, 200);
    assert_eq!(
        peer.published_root_head_async().await.unwrap(),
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
    // Readable for the boot (a boot read that fails stops the start), then not.
    let index = Arc::new(entity_store::testing::UnreadableUnder::new(
        entity_peer::published_root::published_root_head_path(&pid),
    ));
    index.set_armed(false);
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([SERVER_SEED; 32]))
        .location_index(index.clone())
        .with_published_root("app/")
        .build()
        .unwrap();
    let first = peer
        .published_root_head_async()
        .await
        .unwrap()
        .expect("boot published a head");
    index.set_armed(true);
    assert_eq!(put_through_dispatch(&peer, &pid, "app/a", "a").await, 200);
    // The instrument reads below the rule: disarmed, so the awaited read
    // answers what is bound rather than the failure the row injects.
    index.set_armed(false);
    assert_eq!(
        peer.published_root_head_async().await.unwrap(),
        Some(first),
        "a head binding that could not be read was read as no head, or the \
         synchronous publisher ran on the awaited cascade"
    );
}

/// How the A-minted credential reaches B's outbound gate in [`outbound_drive`].
#[derive(Clone, Copy)]
enum Carried {
    /// As the dispatch's `opts.capability`: the bundle `make_execute_fn`
    /// assembles before the dial walks its chain.
    AsTheDispatchCapability,
    /// As the standing credential B's session with A holds: §1.4 PD-2's
    /// candidate, walked by `presented_credential_relaxes_peers` alone.
    AsTheHeldSessionCredential,
}

/// B sub-dispatches `system/validate/echo` to peer A (never running) under a
/// handler grant that cannot reach A, holding a credential A minted for B —
/// single-sig, rooted at A, A's signature at A's §3.5 pointer in B's tree, and
/// **A's identity in B's store, not carried**. With `unreadable`, that
/// identity is held and cannot be read.
///
/// `Ok` is the answer the gate (or the bundler) minted before the dial;
/// `Err(text)` is the dispatch reaching the connection attempt — there is no
/// peer A, so that transport error IS *allowed* — or a `HandlerError`.
async fn outbound_drive(
    carried: Carried,
    unreadable: bool,
) -> Result<(u32, Option<String>), String> {
    use entity_capability::{CapabilityToken, Granter};
    let store = Arc::new(ColdBodiesStore::new());
    let b = PeerBuilder::new()
        .keypair(Keypair::from_seed([0xb7; 32]))
        .content_store(store.clone())
        .build()
        .unwrap();
    let shared = b.shared();
    let b_identity = shared.identity_hash;

    let a_kp = Keypair::from_seed([0xa7; 32]);
    let a_pid = a_kp.peer_id().to_string();
    let a_entity = a_kp.peer_entity().unwrap();
    let a_identity = a_entity.content_hash;
    shared.content_store.put(a_entity).unwrap();

    let cap = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/validate/echo".into()]),
            resources: PathScope::new(vec!["*".into()]),
            operations: IdScope::new(vec!["echo".into()]),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
        granter: Granter::Single(a_identity),
        grantee: b_identity,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
    }
    .to_entity()
    .unwrap();
    shared.content_store.put(cap.clone()).unwrap();
    let sig = entity_types::SignatureData {
        target: cap.content_hash,
        signer: a_identity,
        signature: a_kp.sign(&cap.content_hash.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap();
    let sig_hash = shared.content_store.put(sig).unwrap();
    shared.location_index.set(
        &entity_hash::invariant_signature_path(&a_pid, &cap.content_hash),
        sig_hash,
    );
    if let Carried::AsTheHeldSessionCredential = carried {
        let session = entity_peer::session_entity::PeerSession::new_held(
            a_pid.clone(),
            a_identity,
            None,
            entity_peer::session_entity::CapabilityRef {
                hash: cap.content_hash,
                chain: vec![cap.content_hash],
            },
            0,
            None,
        );
        let h = shared.content_store.put(session.to_entity()).unwrap();
        shared
            .location_index
            .set(&format!("/{}/{}", b.peer_id(), session.path_for()), h);
    }
    if unreadable {
        store.make_unreadable(a_identity);
    }

    // The §6.9 bootstrap default: wide on Dimensions 1-3, `peers` absent, so
    // only the credential's Dimension-4 relaxation reaches A.
    let ceiling = CapabilityToken {
        minted_under: None,
        grants: entity_capability::unrestricted_handler_scope(),
        granter: Granter::Single(b_identity),
        grantee: b_identity,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
    };
    let execute_fn = entity_peer::connection::make_execute_fn(
        shared.clone(),
        Some(b_identity),
        HashMap::new(),
        None,
        None,
        entity_peer::connection::DispatchCeiling::Handler(Some(Box::new(ceiling))),
    );
    let opts = entity_handler::ExecuteOptions {
        capability: match carried {
            Carried::AsTheDispatchCapability => Some(cap),
            Carried::AsTheHeldSessionCredential => None,
        },
        resource: None::<ResourceTarget>,
        ..Default::default()
    };
    let params = Entity::new("primitive/any", entity_ecf::to_ecf(&entity_ecf::text("x"))).unwrap();
    match execute_fn(
        format!("entity://{a_pid}/system/validate/echo"),
        "echo".into(),
        params,
        opts,
    )
    .await
    {
        Ok(r) => Ok((
            r.status,
            entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c),
        )),
        Err(e) => Err(e.to_string()),
    }
}

/// ⛔ Step 5 (c): **a dispatch capability whose granter identity is held and
/// cannot be read refuses `(500, storage_error)` before the dial** — the
/// bundler walks the chain through `load`. Read as absent, it was §4.3's
/// `chain_unreachable`, which names a chain this peer does not hold. The
/// control (readable) bundles and reaches the dial.
///
/// **Mutation RUN 2026-11-18:** the bundler's `Err(StoreError)` arm answering
/// `HandlerError::Internal("chain_unreachable")` → red.
#[tokio::test]
async fn an_unreadable_link_of_the_dispatch_capability_is_a_storage_error_not_chain_unreachable() {
    let control = outbound_drive(Carried::AsTheDispatchCapability, false).await;
    assert!(
        control.is_err() && !control.as_ref().unwrap_err().contains("chain_unreachable"),
        "control: a readable chain bundles, relaxes Dimension 4 and reaches the dial: {control:?}"
    );
    assert_eq!(
        outbound_drive(Carried::AsTheDispatchCapability, true).await,
        Ok((500, Some("storage_error".to_string()))),
        "a held link that could not be read is the storage pair, never chain_unreachable"
    );
}

/// ⛔ Step 5 (c): **§1.4 PD-2's standing credential whose granter identity is
/// held and cannot be read refuses `(500, storage_error)`** — the credential's
/// chain is walked through `load`. Read as absent, the credential *relaxed
/// nothing*, and the unrelaxed handler grant answered `403
/// capability_denied`: a refusal blaming the caller's authority for a read
/// that failed. The control (readable) relaxes and reaches the dial.
///
/// **Mutation RUN 2026-11-18:** `presented_credential_relaxes_peers`' walk
/// answering `Ok(false)` on a read that failed → red, `(403,
/// capability_denied)`.
#[tokio::test]
async fn an_unreadable_link_of_the_held_credential_is_a_storage_error_not_a_denial() {
    let control = outbound_drive(Carried::AsTheHeldSessionCredential, false).await;
    assert!(
        control.is_err(),
        "control: the held credential relaxes Dimension 4 and the dispatch reaches the dial: \
         {control:?}"
    );
    assert_eq!(
        outbound_drive(Carried::AsTheHeldSessionCredential, true).await,
        Ok((500, Some("storage_error".to_string()))),
        "a held link that could not be read is the storage pair, never 403"
    );
}

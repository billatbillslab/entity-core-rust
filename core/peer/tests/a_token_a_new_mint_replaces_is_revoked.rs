//! ⛔ **-P: a handshake token a fresh mint replaces is revoked, so a withdrawal
//! can name everything outstanding** (post-`0.8.3.33` -P DRAFT 2 §4–§5; arch
//! `-24-a` §2.2).
//!
//! Over the wire, against a real peer and real handshake tokens. Before -P the
//! slot was overwritten and the replaced token stayed live with no end: after
//! the operator narrowed a remote's entry and withdrew it as CAP-4 says, the
//! remote presented the token from before and was admitted, wide.
//!
//! The dialing end's row (the §6.5 reciprocal grant) needs a rendezvous dial,
//! which only the crate's own seam stub can stand in for:
//! `p_the_dialers_reciprocal_grant_is_the_slots_one_live_token` in
//! `core/peer/src/lib.rs`.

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

const SEEDED: &str = "p/seeded";

fn wide() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["*".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::new(vec!["*".into()]),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    }]
}

/// `tree:get` of the seeded path only — narrower than [`wide`], so a fresh
/// connect under it fails §4.2's *same scope* and mints.
fn narrow() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![SEEDED.into()]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }]
}

struct Server {
    pid: String,
    shared: Arc<PeerShared>,
    registry: Arc<MemoryTransportRegistry>,
    task: tokio::task::JoinHandle<()>,
}

async fn start(seed: u8) -> Server {
    let registry = MemoryTransportRegistry::new();
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([seed; 32]))
        .with_seed_policy(vec![("default".to_string(), wide())])
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let shared = peer.shared();
    let seeded = Entity::new("test/p", entity_ecf::to_ecf(&entity_ecf::text("x"))).unwrap();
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

/// Bind the policy entry `segment` (`default`, or a remote's identity hex).
fn bind_policy(shared: &PeerShared, segment: &str, grants: Vec<GrantEntry>, ttl_ms: Option<u64>) {
    let arr: Vec<entity_ecf::Value> = grants
        .iter()
        .map(entity_capability::encode_grant_entry)
        .collect::<Result<_, _>>()
        .unwrap();
    let mut fields = vec![
        (entity_ecf::text("grants"), entity_ecf::Value::Array(arr)),
        (entity_ecf::text("peer_pattern"), entity_ecf::text(segment)),
    ];
    if let Some(ttl) = ttl_ms {
        fields.push((
            entity_ecf::text("ttl_ms"),
            entity_ecf::Value::Integer(ciborium::value::Integer::from(ttl)),
        ));
    }
    let entity = Entity::new(
        entity_types::TYPE_CAP_POLICY_ENTRY,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
    )
    .unwrap();
    let hash = shared.content_store.put(entity).unwrap();
    shared.location_index.set(
        &format!("/{}/system/capability/policy/{segment}", shared.peer_id),
        hash,
    );
}

fn client(seed: u8) -> IdentityKeypair {
    IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32]))
}

async fn connect(server: &Server, kp: &IdentityKeypair) -> remote::RemoteConnection {
    let conn = MemoryConnector::new(server.registry.clone())
        .connect(&format!("memory://{}", server.pid))
        .await
        .unwrap();
    remote::perform_connect(conn, kp, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .unwrap()
}

fn token_of(link: &remote::RemoteConnection) -> (Entity, HashMap<Hash, Entity>) {
    let cap = link
        .auth_included
        .values()
        .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
        .expect("the handshake granted a token")
        .clone();
    (cap, link.auth_included.clone())
}

/// `tree:get` of the seeded path over `link`, presenting `cap` with `carried`.
async fn get_under(
    server: &Server,
    kp: &IdentityKeypair,
    link: &remote::RemoteConnection,
    cap: &Entity,
    carried: &HashMap<Hash, Entity>,
    rid: &str,
) -> (u32, Option<String>) {
    let params = Entity::new(
        "system/tree/get-params",
        entity_ecf::to_ecf(&entity_ecf::Value::Null),
    )
    .unwrap();
    let envelope = remote::build_authenticated_execute(
        kp,
        cap,
        carried,
        &HashMap::new(),
        rid,
        &format!("/{}/system/tree", server.pid),
        &server.pid,
        "get",
        &params,
        Some(&ResourceTarget {
            targets: vec![format!("/{}/{SEEDED}", server.pid)],
            exclude: vec![],
        }),
        None,
        None,
        entity_hash::default_hash_format(),
    )
    .unwrap();
    let resp = link
        .dispatch_raw(rid.to_string(), entity_wire::encode_envelope(&envelope))
        .await
        .unwrap();
    let code = entity_handler::decode_error_entity(&resp.result).and_then(|(c, _)| c);
    (resp.status, code)
}

fn marked(server: &Server, token: &Entity) -> bool {
    server
        .shared
        .location_index
        .get(&entity_hash::revocation_marker_path(
            &server.pid,
            &token.content_hash,
        ))
        .is_some()
}

/// The token the server's slot for `kp` names.
async fn slot(server: &Server, kp: &IdentityKeypair) -> Option<Hash> {
    let identity = kp.peer_entity().unwrap().content_hash;
    let path = format!(
        "/{}/{}",
        server.pid,
        entity_peer::session_entity::PeerSession::relative_path(&identity)
    );
    let h = server.shared.location_index.get(&path)?;
    let e = server.shared.content_store.load(&h).await.ok()??;
    entity_peer::session_entity::PeerSession::from_entity(&e)
        .ok()?
        .minted_capability
        .map(|c| c.hash)
}

/// -P §5 row 1: T1 under a wide entry; the operator narrows the remote's
/// entry; a reconnect mints T2. T1, presented on a fresh session, is refused
/// `403 capability_revoked` — §5.2's revocation step, core's code for a revoked
/// capability. Control: T2 is accepted, and the slot names it.
#[tokio::test]
async fn a_token_a_fresh_mint_replaced_is_refused_capability_revoked() {
    let server = start(0xd1).await;
    let kp = client(0xd2);
    let (t1, c1) = token_of(&connect(&server, &kp).await);
    bind_policy(
        &server.shared,
        &kp.peer_entity().unwrap().content_hash.to_hex(),
        narrow(),
        None,
    );
    let link2 = connect(&server, &kp).await;
    let (t2, c2) = token_of(&link2);
    assert_ne!(t1.content_hash, t2.content_hash, "a narrowed entry mints");
    assert_eq!(
        slot(&server, &kp).await,
        Some(t2.content_hash),
        "the slot names T2"
    );
    assert_eq!(
        get_under(&server, &kp, &link2, &t1, &c1, "p-t1").await,
        (403, Some("capability_revoked".into())),
        "the token the mint replaced"
    );
    assert_eq!(
        get_under(&server, &kp, &link2, &t2, &c2, "p-t2").await,
        (200, None),
        "control: the replacing token"
    );
    server.task.abort();
}

/// Reuse is not replacement: an unchanged entry hands back the slot's token,
/// and nothing is revoked — so a second session to the same remote keeps
/// working.
#[tokio::test]
async fn a_reused_token_is_not_revoked() {
    let server = start(0xd3).await;
    let kp = client(0xd4);
    let (t1, _) = token_of(&connect(&server, &kp).await);
    let link2 = connect(&server, &kp).await;
    let (t2, c2) = token_of(&link2);
    assert_eq!(
        t1.content_hash, t2.content_hash,
        "§4.2: the token is reused"
    );
    assert!(!marked(&server, &t1), "a reused token carries no marker");
    assert_eq!(
        get_under(&server, &kp, &link2, &t1, &c2, "p-reused").await,
        (200, None)
    );
    server.task.abort();
}

/// -P §4: only an UNEXPIRED replaced token owes a marker. An entry with a short
/// `ttl_ms`: T1 expires, the reconnect mints T2, and T1 takes no marker.
#[tokio::test]
async fn an_expired_replaced_token_takes_no_marker() {
    let server = start(0xd5).await;
    bind_policy(&server.shared, "default", wide(), Some(150));
    let kp = client(0xd6);
    let (t1, _) = token_of(&connect(&server, &kp).await);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let (t2, _) = token_of(&connect(&server, &kp).await);
    assert_ne!(
        t1.content_hash, t2.content_hash,
        "an expired token is re-minted"
    );
    assert!(!marked(&server, &t1), "an expired token owes no marker");
    assert_eq!(slot(&server, &kp).await, Some(t2.content_hash));
    server.task.abort();
}

//! ⛔ **A verification walk that cannot READ refuses `(500, storage_error)`**
//! (PLAN-2026-11-18-a step 5 (d1); K-41). `entity_protocol`'s walks are
//! synchronous, so each async caller runs them under
//! `entity_store::read_ahead`: every body and binding a walk asks for is read
//! through the reads that wait. Read through the synchronous `get`, a body that
//! could not be read was *absent* (a link that does not resolve is *revoked*,
//! a signature that is not there is *denied*) and a binding the synchronous
//! index still answered was read as if the medium could answer.
//!
//! Each row drives the peer's real entry point, has a control on the same
//! drive that is served, and asserts the storage pair **and** a message only
//! the site under test writes — a refusal from another site is not this one.

#![cfg(not(target_arch = "wasm32"))]
// Fixtures bind through the index's synchronous `set`, which step 5 keeps.
#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::sync::Arc;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ResourceTarget};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::remote::{self, RemoteEndpoint as _};
use entity_peer::transport::{
    Connector as _, MemoryConnector, MemoryListener, MemoryTransportRegistry,
};
use entity_peer::{Peer, PeerBuilder, PeerShared};
use entity_store::testing::{ColdBodiesStore, UnreadableUnder};

const SERVER_SEED: u8 = 0xe1;
const CLIENT_SEED: u8 = 0xe2;
const SEEDED: &str = "d1/seeded";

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

fn server_kp() -> Keypair {
    Keypair::from_seed([SERVER_SEED; 32])
}

fn client() -> IdentityKeypair {
    IdentityKeypair::Ed25519(Keypair::from_seed([CLIENT_SEED; 32]))
}

struct Server {
    peer: Peer,
    pid: String,
    shared: Arc<PeerShared>,
    registry: Arc<MemoryTransportRegistry>,
    task: tokio::task::JoinHandle<()>,
}

/// A server over `store` and `index` (either may be a failing double), with
/// a seeded entry at `/{pid}/d1/seeded`.
async fn start(store: Option<Arc<ColdBodiesStore>>, index: Option<Arc<UnreadableUnder>>) -> Server {
    let registry = MemoryTransportRegistry::new();
    let mut b = PeerBuilder::new()
        .keypair(server_kp())
        .with_seed_policy(wildcard());
    if let Some(s) = store {
        b = b.content_store(s);
    }
    if let Some(i) = index {
        b = b.location_index(i);
    }
    let peer = b.build().unwrap();
    let pid = peer.peer_id().to_string();
    let shared = peer.shared();
    let seeded = Entity::new("test/d1", entity_ecf::to_ecf(&entity_ecf::text("x"))).unwrap();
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

/// An index whose waiting reads under `/{server pid}/{rel}` fail once armed;
/// built disarmed, since a boot read that fails stops the start.
fn unreadable_under(rel: &str) -> Arc<UnreadableUnder> {
    let pid = server_kp().peer_id().to_string();
    let index = Arc::new(UnreadableUnder::new(format!("/{pid}/{rel}")));
    index.set_armed(false);
    index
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

/// `system/tree:get` of the seeded path under the handshake's token, over
/// the wire: `(status, code, message)`.
async fn get_seeded(
    server: &Server,
    link: &remote::RemoteConnection,
    rid: &str,
) -> (u32, Option<String>, String) {
    let cap = link
        .auth_included
        .values()
        .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
        .expect("the handshake granted a token")
        .clone();
    let carried: HashMap<Hash, Entity> = link.auth_included.clone();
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
    let (code, message) = entity_handler::decode_error_entity(&resp.result).unwrap_or_default();
    (resp.status, code, message.unwrap_or_default())
}

/// ⛔ **The issuance record is read ahead, at its OWN step** (-K DRAFT 3
/// §6.5, after revocation): a record this peer could not READ refuses `(500,
/// storage_error)` at the record step — never a root with no record (`403`),
/// and never the synchronous index's answer on a medium that could not give
/// one. ⚠ **Re-taken from DRAFT 2**, where this row asserted the refusal came
/// from the verification step: the record is no longer read there.
#[tokio::test]
async fn an_unreadable_issuance_record_refuses_at_the_record_step() {
    let index = unreadable_under(entity_hash::ISSUED_PREFIX);
    let server = start(None, Some(index.clone())).await;
    let link = connect(&server).await.expect("handshake");
    let control = get_seeded(&server, &link, "d1-issued-control").await;
    assert_eq!(control.0, 200, "control: the record reads: {control:?}");

    index.set_armed(true);
    let (status, code, message) = get_seeded(&server, &link, "d1-issued-unreadable").await;
    assert_eq!(
        (status, code.as_deref()),
        (500, Some("storage_error")),
        "a record the verify could not read was answered as read: {message}"
    );
    assert!(
        message.starts_with("issuance record:"),
        "the record step's own refusal, not another site's: {message}"
    );
    server.task.abort();
}

/// ⛔ **A step never reached reads nothing** (-K Amendment 5: *"Under core
/// §6.5's order the first failing step answers. A step never reached reads
/// nothing, so its store failure is never seen."*). The token is revoked AND
/// its record is unreadable: two steps fail, revocation is first, and the
/// answer is `403 capability_revoked` — not the record read's `500`. The
/// control is the previous row: the same unreadable record, unrevoked, is
/// `500`.
#[tokio::test]
async fn a_revoked_token_whose_record_cannot_be_read_answers_revoked() {
    let index = unreadable_under(entity_hash::ISSUED_PREFIX);
    let server = start(None, Some(index.clone())).await;
    let link = connect(&server).await.expect("handshake");
    let cap = link
        .auth_included
        .values()
        .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
        .expect("the handshake granted a token")
        .clone();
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
    index.set_armed(true);
    // ⚠ Reads that answer at once would hide the defect: the marker would be
    // in hand before the record is asked for, in any order of reads. A
    // waiting medium batches what one pass asked for.
    index.set_lookups_wait(true);
    let (status, code, message) = get_seeded(&server, &link, "d1-issued-revoked").await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("capability_revoked")),
        "revocation answers before the record step is reached: {message}"
    );
    server.task.abort();
}

/// ⛔ **§5.2's revocation step reads ahead**, after scope: a marker this peer
/// could not READ refuses `(500, storage_error)` — never *not revoked*.
#[tokio::test]
async fn an_unreadable_marker_refuses_the_dispatch_revocation_step() {
    let index = unreadable_under(entity_hash::REVOCATIONS_PREFIX);
    let server = start(None, Some(index.clone())).await;
    let link = connect(&server).await.expect("handshake");
    let control = get_seeded(&server, &link, "d1-marker-control").await;
    assert_eq!(control.0, 200, "control: markers read: {control:?}");

    index.set_armed(true);
    let (status, code, message) = get_seeded(&server, &link, "d1-marker-unreadable").await;
    assert_eq!(
        (status, code.as_deref()),
        (500, Some("storage_error")),
        "a marker the revocation step could not read was read as absent: {message}"
    );
    assert!(
        message.starts_with("revocation:"),
        "the revocation step's own refusal, not another site's: {message}"
    );
    server.task.abort();
}

/// ⛔ **RE-TAKEN (`-41-B` G7 DRAFT 5): a request's revocation walk reads the
/// links the request CARRIES, so this peer's own copy being unreadable moves
/// nothing.** This row asserted the opposite — *"store-first … never the
/// envelope's copy standing in for it"*, `(500, storage_error)` — which G7
/// withdrew: *"`is_revoked` walks the links of the chain it is given: for a
/// request, that collection"*. The marker reads stay on the store, and
/// `an_unreadable_marker_refuses_the_dispatch_revocation_step` still holds
/// them to `500`.
#[tokio::test]
async fn an_unreadable_held_copy_of_a_carried_link_moves_no_verdict() {
    let store = Arc::new(ColdBodiesStore::new());
    let server = start(Some(store.clone()), None).await;
    let link = connect(&server).await.expect("handshake");
    let control = get_seeded(&server, &link, "d1-link-control").await;
    assert_eq!(control.0, 200, "control: the token reads: {control:?}");

    let token = link
        .auth_included
        .values()
        .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
        .unwrap()
        .content_hash;
    assert!(
        server.shared.content_store.has(&token),
        "precondition: the server holds the token it minted"
    );
    store.make_unreadable(token);
    let (status, code, message) = get_seeded(&server, &link, "d1-link-unreadable").await;
    assert_eq!(
        (status, code.as_deref()),
        (200, None),
        "the request carries the link; this peer's own copy was read anyway: {message}"
    );
    server.task.abort();
}

/// ⛔ **The handshake's policy entry: its `minted_under` walk reads ahead.**
/// A link this peer holds and could not READ refuses the handshake `(500,
/// storage_error)` — never a dead entry, which grants nothing and lets the
/// handshake through on the floor.
#[tokio::test]
async fn an_unreadable_policy_entry_link_refuses_the_handshake() {
    let store = Arc::new(ColdBodiesStore::new());
    let server = start(Some(store.clone()), None).await;
    let identity = server_kp().peer_entity().unwrap().content_hash;
    let link_cap = CapabilityToken {
        minted_under: None,
        grants: vec![grant("system/tree", "get")],
        granter: Granter::Single(identity),
        grantee: identity,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
    .to_entity()
    .unwrap();
    let link_hash = server.shared.content_store.put(link_cap).unwrap();
    let segment = client().peer_entity().unwrap().content_hash.to_hex();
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
            (
                entity_ecf::text("minted_under"),
                entity_ecf::Value::Bytes(link_hash.to_bytes().to_vec()),
            ),
        ])),
    )
    .unwrap();
    let entry_hash = server.shared.content_store.put(entry).unwrap();
    server.shared.location_index.set(
        &format!("/{}/system/capability/policy/{}", server.pid, segment),
        entry_hash,
    );
    assert!(
        connect(&server).await.is_ok(),
        "control: the entry's link reads, the handshake grants"
    );

    store.make_unreadable(link_hash);
    let err = match connect(&server).await {
        Ok(_) => panic!(
            "a handshake whose policy entry's `minted_under` could not be read was \
             granted — the entry was read as dead"
        ),
        Err(e) => e,
    };
    assert!(
        err.contains("500") && err.contains("storage_error"),
        "the refusal is the storage pair: {err}"
    );
    server.task.abort();
}

/// A handler grant for `system/tree` like the one the peer wrote, re-minted
/// with a `minted_under` link and re-signed at this peer's pointer.
async fn rebind_tree_grant_under(shared: &PeerShared, pid: &str, link: Hash) {
    let path = format!("/{pid}/system/capability/grants/system/tree");
    let bound = shared.location_index.get(&path).expect("tree grant bound");
    let current = shared.content_store.load(&bound).await.unwrap().unwrap();
    let mut token = CapabilityToken::from_entity(&current).unwrap();
    token.minted_under = Some(link);
    let entity = token.to_entity().unwrap();
    let kp = server_kp();
    let id = kp.peer_entity().unwrap();
    let sig = entity_types::SignatureData {
        target: entity.content_hash,
        signer: id.content_hash,
        signature: kp.sign(&entity.content_hash.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap();
    let sh = shared.content_store.put(sig).unwrap();
    shared.location_index.set(
        &entity_hash::invariant_signature_path(pid, &entity.content_hash),
        sh,
    );
    let gh = shared.content_store.put(entity).unwrap();
    shared.location_index.set(&path, gh);
}

/// A local `system/tree:get` of the seeded path: `(status, code, message)`.
async fn local_get(peer: &Peer, pid: &str) -> (u32, Option<String>, String) {
    let params = Entity::new(
        "system/tree/get-params",
        entity_ecf::to_ecf(&entity_ecf::Value::Null),
    )
    .unwrap();
    let r = peer
        .execute_with_options(
            "system/tree",
            "get",
            params,
            entity_handler::ExecuteOptions {
                resource: Some(ResourceTarget {
                    targets: vec![format!("/{pid}/{SEEDED}")],
                    exclude: vec![],
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let (code, message) = entity_handler::decode_error_entity(&r.result).unwrap_or_default();
    (r.status, code, message.unwrap_or_default())
}

/// ⛔ **S-15 rule 3: a handler grant's `minted_under` is walked for revocation
/// through the reads that wait.** A marker this peer could not READ refuses
/// the dispatch `(500, storage_error)` at the grant step — never *not
/// revoked*, which served the handler on authority nobody could check.
#[tokio::test]
async fn an_unreadable_marker_on_a_handler_grants_link_refuses_the_grant_step() {
    let index = unreadable_under(entity_hash::REVOCATIONS_PREFIX);
    let server = start(None, Some(index.clone())).await;
    let identity = server_kp().peer_entity().unwrap().content_hash;
    let link = CapabilityToken {
        minted_under: None,
        grants: vec![grant("*", "*")],
        granter: Granter::Single(identity),
        grantee: identity,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
    .to_entity()
    .unwrap();
    let link_hash = server.shared.content_store.put(link).unwrap();
    // The link is a root this peer granted, and its mint left the issuance
    // record `-41-C` F9's re-read asks for.
    server.shared.location_index.set(
        &entity_hash::issuance_record_path(&server.pid, &link_hash),
        link_hash,
    );
    rebind_tree_grant_under(&server.shared, &server.pid, link_hash).await;
    let control = local_get(&server.peer, &server.pid).await;
    assert_eq!(
        control.0, 200,
        "control: the link's markers read: {control:?}"
    );

    index.set_armed(true);
    let (status, code, message) = local_get(&server.peer, &server.pid).await;
    assert_eq!(
        (status, code.as_deref()),
        (500, Some("storage_error")),
        "a handler grant's link whose marker could not be read was read as live: {message}"
    );
    assert!(
        message.contains("the handler grant for") && message.contains("/system/tree:"),
        "the grant step's own refusal: {message}"
    );
    server.task.abort();
}

/// ⛔ **A standing capability is verified through the reads that wait**
/// (class 3): its granter's signature, held at the §3.5 pointer and
/// unreadable, refuses `(500, storage_error)` — never `capability_denied`,
/// which tells the arming principal its capability is forged.
#[tokio::test]
async fn an_unreadable_signature_on_a_standing_capability_is_a_storage_error() {
    let store = Arc::new(ColdBodiesStore::new());
    let server = start(Some(store.clone()), None).await;
    let shared = server.shared.clone();
    let pid = server.pid.clone();
    let kp = server_kp();
    let identity = kp.peer_entity().unwrap().content_hash;
    let cap = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::all(),
            resources: PathScope::new(vec!["/*/*".into()]),
            operations: IdScope::all(),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::Single(identity),
        grantee: identity,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
    .to_entity()
    .unwrap();
    shared.content_store.put(cap.clone()).unwrap();
    entity_handler::record_issuance_async(
        &pid,
        &cap,
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
    )
    .await
    .unwrap();
    let sig = entity_types::SignatureData {
        target: cap.content_hash,
        signer: identity,
        signature: kp.sign(&cap.content_hash.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap();
    let sig_hash = shared.content_store.put(sig).unwrap();
    shared.location_index.set(
        &entity_hash::invariant_signature_path(&pid, &cap.content_hash),
        sig_hash,
    );

    let spend = |armed: Entity| {
        let shared = shared.clone();
        let pid = pid.clone();
        async move {
            let execute_fn = entity_peer::connection::make_execute_fn(
                shared.clone(),
                Some(identity),
                HashMap::new(),
                None,
                None,
                entity_peer::connection::DispatchCeiling::PeerRoot,
            );
            let opts = entity_handler::ExecuteOptions {
                capability: Some(armed),
                resource: Some(ResourceTarget {
                    targets: vec![format!("/{pid}/{SEEDED}")],
                    exclude: vec![],
                }),
                ..Default::default()
            };
            let params = Entity::new(
                "primitive/any",
                entity_ecf::to_ecf(&entity_ecf::Value::Null),
            )
            .unwrap();
            let r = execute_fn(
                format!("entity://{pid}/system/tree"),
                "get".into(),
                params,
                opts,
            )
            .await
            .unwrap();
            let (code, message) =
                entity_handler::decode_error_entity(&r.result).unwrap_or_default();
            (r.status, code, message.unwrap_or_default())
        }
    };
    let control = spend(cap.clone()).await;
    assert_eq!(control.0, 200, "control: the signature reads: {control:?}");

    store.make_unreadable(sig_hash);
    let (status, code, message) = spend(cap).await;
    assert_eq!(
        (status, code.as_deref()),
        (500, Some("storage_error")),
        "a standing capability's signature that could not be read was read as missing: \
         {message}"
    );
    assert!(
        message.contains("the standing capability's chain"),
        "the standing-principal step's own refusal: {message}"
    );
    server.task.abort();
}

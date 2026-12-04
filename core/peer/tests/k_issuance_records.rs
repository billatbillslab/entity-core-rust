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
//! - an `authenticate` whose record write fails delivers no token;
//! - DRAFT 2: a marked root with its record dropped answers
//!   `capability_revoked`, and the boot sweep drops only records of roots
//!   expired past `expires_at + S`.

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
    start_with(store, wildcard()).await
}

/// [`start`] under `policy` rather than the wildcard.
async fn start_with(
    store: Option<Arc<dyn entity_store::ContentStore>>,
    policy: Vec<(String, Vec<GrantEntry>)>,
) -> Server {
    let registry = MemoryTransportRegistry::new();
    let mut b = PeerBuilder::new()
        .keypair(Keypair::from_seed([SERVER_SEED; 32]))
        .with_seed_policy(policy);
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
    get_at(server, link, cap, carried, SEEDED, rid).await
}

/// A `tree:get` of `/{server}/{rel}` over `link`, presenting `cap`.
async fn get_at(
    server: &Server,
    link: &remote::RemoteConnection,
    cap: &Entity,
    carried: &HashMap<Hash, Entity>,
    rel: &str,
    rid: &str,
) -> (u32, Option<String>) {
    let path = format!("/{}/{rel}", server.pid);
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

/// ⛔ **A marked root whose record was DROPPED answers `capability_revoked`**
/// (-K DRAFT 2 §3.3, §8 row 5; go's `authz_revoked_record_dropped_still_revoked`).
/// The root fails two steps — root trust (no record) and revocation (a marker)
/// — and the record check runs first, so without the pin this was
/// `capability_denied`. The control is the same drop with no marker:
/// `capability_denied`, so the code here is the marker's and not the drop's.
#[tokio::test]
async fn k_a_marked_root_with_its_record_dropped_answers_revoked() {
    let server = start(None).await;
    let marked_link = connect(&server).await.expect("handshake");
    let (marked, marked_carried) = token_of(&marked_link);
    entity_handler::write_revocation_marker_async(
        &server.pid,
        &marked.content_hash,
        server.shared.identity_hash,
        None,
        entity_capability::wall_clock_ms(),
        server.shared.content_store.as_ref(),
        server.shared.pipeline.as_ref(),
    )
    .await
    .expect("the marker is written");
    // The next handshake mints a fresh token (a revoked one is never reused).
    let plain_link = connect(&server).await.expect("second handshake");
    let (plain, plain_carried) = token_of(&plain_link);
    assert_ne!(plain.content_hash, marked.content_hash);
    for root in [&marked, &plain] {
        entity_handler::drop_issuance_record_async(
            &server.pid,
            &root.content_hash,
            server.shared.pipeline.as_ref(),
        )
        .await
        .expect("the record is dropped");
        assert!(
            !entity_handler::holds_issuance_record_async(
                &server.pid,
                &root.content_hash,
                server.shared.location_index.as_ref()
            )
            .await
            .unwrap(),
            "the drop landed, or this row measures nothing"
        );
    }
    assert_eq!(
        get_under(
            &server,
            &marked_link,
            &marked,
            &marked_carried,
            "k-marked-dropped"
        )
        .await,
        (403, Some("capability_revoked".to_string())),
        "-K DRAFT 2 §3.3: a root with a held marker answers capability_revoked whether \
         or not its record is held"
    );
    assert_eq!(
        get_under(
            &server,
            &plain_link,
            &plain,
            &plain_carried,
            "k-unmarked-dropped"
        )
        .await,
        denied(),
        "control: the same drop with no marker is capability_denied"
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

/// A root this peer would record, expiring at `expires_at`; `created_at`
/// steps so each is its own token (DRAFT 2 §3.2: equal fields are one record).
fn root_expiring(shared: &PeerShared, created_at: u64, expires_at: Option<u64>) -> Entity {
    entity_capability::CapabilityToken {
        grants: wildcard().remove(0).1,
        granter: entity_capability::Granter::Single(shared.identity_hash),
        grantee: shared.identity_hash,
        parent: None,
        minted_under: None,
        created_at,
        expires_at,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
    .to_entity()
    .unwrap()
}

/// ⛔ **The peer drops the record of a root expired past `expires_at + S`, at
/// start, and keeps every other** (-K DRAFT 2 §3.2: *"After `expires_at + S` a
/// record decides nothing, and a peer SHOULD drop it. A root with no
/// `expires_at` keeps its record"*). Driven through `start_engines`, the road
/// a peer boots by, so the row fails if the sweep is not started there. Arms:
/// expired past S (dropped); expired, but within S (kept); unexpired (kept);
/// no `expires_at` (kept); a record whose body is not held (left — the sweep
/// acts on nothing it could not read).
#[tokio::test]
async fn k_draft_2_the_boot_sweep_drops_only_records_expired_past_s() {
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([SERVER_SEED; 32]))
        .with_seed_policy(wildcard())
        .build()
        .unwrap();
    let shared = peer.shared();
    let pid = peer.peer_id().to_string();
    let now = entity_capability::wall_clock_ms();
    let s = entity_capability::validity::RECOMMENDED_SKEW_MS;
    let past_s = root_expiring(&shared, 1, Some(now - s - 60_000));
    let within_s = root_expiring(&shared, 2, Some(now - s / 2));
    let unexpired = root_expiring(&shared, 3, Some(now + 3_600_000));
    let forever = root_expiring(&shared, 4, None);
    for root in [&past_s, &within_s, &unexpired, &forever] {
        entity_handler::record_issuance_async(
            &pid,
            root,
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
        )
        .await
        .unwrap();
    }
    // A record bound to a root whose body this peer does not hold.
    let unheld = root_expiring(&shared, 5, Some(1));
    shared.location_index.set(
        &entity_hash::issuance_record_path(&pid, &unheld.content_hash),
        unheld.content_hash,
    );
    let held = |root: &Entity| {
        let li = shared.location_index.clone();
        let (pid, h) = (pid.clone(), root.content_hash);
        async move {
            entity_handler::holds_issuance_record_async(&pid, &h, li.as_ref())
                .await
                .unwrap()
        }
    };
    assert!(held(&past_s).await, "control: recorded before the boot");

    peer.start_engines(&shared);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while held(&past_s).await {
        assert!(
            std::time::Instant::now() < deadline,
            "-K DRAFT 2 §3.2: the boot sweep never dropped a record expired past S"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        held(&within_s).await,
        "expired within S: the record still decides"
    );
    assert!(held(&unexpired).await, "an unexpired root keeps its record");
    assert!(
        held(&forever).await,
        "a root with no expires_at keeps its record"
    );
    assert!(
        held(&unheld).await,
        "a record whose root the sweep could not read is left"
    );
}

// ---------------------------------------------------------------------------
// -K DRAFT 3 (§3.3, §6.5): the record is its own step, after revocation
// ---------------------------------------------------------------------------

/// A policy whose handshake token reaches `tree:get` of the seeded path only:
/// a narrow root, so a request outside it is refused by scope.
fn narrow() -> Vec<(String, Vec<GrantEntry>)> {
    vec![(
        "default".to_string(),
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec![SEEDED.into()]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
    )]
}

async fn revoke(server: &Server, root: &Entity) {
    entity_handler::write_revocation_marker_async(
        &server.pid,
        &root.content_hash,
        server.shared.identity_hash,
        None,
        entity_capability::wall_clock_ms(),
        server.shared.content_store.as_ref(),
        server.shared.pipeline.as_ref(),
    )
    .await
    .expect("the marker is written");
}

async fn drop_record(server: &Server, root: &Entity) {
    entity_handler::drop_issuance_record_async(
        &server.pid,
        &root.content_hash,
        server.shared.pipeline.as_ref(),
    )
    .await
    .expect("the record is dropped");
    assert!(
        !entity_handler::holds_issuance_record_async(
            &server.pid,
            &root.content_hash,
            server.shared.location_index.as_ref()
        )
        .await
        .unwrap(),
        "the drop landed, or this row measures nothing"
    );
}

/// ⛔ **F278, the two-condition row: a REVOKED root presented OUTSIDE its
/// scope answers scope's code, with its record held and with it dropped**
/// (-K DRAFT 3 §8; go's `authz_out_of_scope_revoked_root_record_held_and_dropped`).
///
/// It fails two steps — scope and revocation — and three with the record
/// dropped. Scope runs first (§6.5), so the answer is `403 capability_denied`
/// both times. DRAFT 2's pin answered `capability_revoked` once the record was
/// dropped: a code that moved with record state the caller cannot see. The
/// controls: in scope the live root is admitted, and in scope the revoked root
/// answers `capability_revoked`, so the marker is live.
#[tokio::test]
async fn k_draft_3_an_out_of_scope_revoked_root_answers_scope_with_its_record_held_and_dropped() {
    let server = start_with(None, narrow()).await;
    let other = Entity::new("test/k", entity_ecf::to_ecf(&entity_ecf::text("y"))).unwrap();
    let h = server.shared.content_store.put(other).unwrap();
    server
        .shared
        .location_index
        .set(&format!("/{}/k/outside", server.pid), h);
    let link = connect(&server).await.expect("handshake");
    let (root, carried) = token_of(&link);
    assert_eq!(
        get_under(&server, &link, &root, &carried, "f278-in")
            .await
            .0,
        200,
        "control: the live root is admitted in scope"
    );
    assert_eq!(
        get_at(&server, &link, &root, &carried, "k/outside", "f278-out").await,
        denied(),
        "control: the live root outside its scope is scope's refusal"
    );
    revoke(&server, &root).await;
    assert_eq!(
        get_under(&server, &link, &root, &carried, "f278-in-revoked").await,
        (403, Some("capability_revoked".into())),
        "control: in scope, the marker answers"
    );
    assert_eq!(
        get_at(&server, &link, &root, &carried, "k/outside", "f278-held").await,
        denied(),
        "-K DRAFT 3: revoked, out of scope, record held: scope runs first"
    );
    drop_record(&server, &root).await;
    assert_eq!(
        get_at(&server, &link, &root, &carried, "k/outside", "f278-dropped").await,
        denied(),
        "-K DRAFT 3 (F278): revoked, out of scope, record DROPPED: still scope's \
         answer — no earlier step's code may depend on the record"
    );
    server.task.abort();
}

/// ⛔ **F277: an EXPIRED chain whose root's record was dropped answers `403
/// capability_expired`** (-K DRAFT 3 §8; go's
/// `authz_expired_chain_root_record_dropped`). Driven as go drives it: the
/// expired link is a child the client delegates from its live handshake root,
/// so validity judges it before the record step. It fails two steps (validity
/// and the record); validity runs first. The control is a LIVE sibling under
/// the same root, which answers the record step's `capability_denied` after
/// the drop — so the drop is real and the record step runs.
#[tokio::test]
async fn k_draft_3_an_expired_chain_whose_root_record_was_dropped_answers_expired() {
    let server = start(None).await;
    let link = connect(&server).await.expect("handshake");
    let (root, carried) = token_of(&link);
    let root_token = entity_capability::CapabilityToken::from_entity(&root).unwrap();
    let client_kp = Keypair::from_seed([CLIENT_SEED; 32]);
    let client_identity = client().peer_entity().unwrap();
    let now = entity_capability::wall_clock_ms();
    let cap_at = |expires_at: u64| {
        root_token
            .expires_at
            .map_or(expires_at, |e| e.min(expires_at))
    };
    let child = |created_at: u64, expires_at: u64| {
        let (cap, sig) = entity_capability::mint_reattenuated(
            &client_kp,
            &client_identity,
            client_identity.content_hash,
            &root,
            vec![GrantEntry {
                readable: true,
                handlers: PathScope::new(vec![format!("/{}/system/tree", server.pid)]),
                resources: PathScope::new(vec![format!("/{}/{SEEDED}", server.pid)]),
                operations: IdScope::new(vec!["get".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            created_at,
            Some(cap_at(expires_at)),
        )
        .expect("the client delegates a child");
        let mut with = carried.clone();
        with.insert(root.content_hash, root.clone());
        with.insert(client_identity.content_hash, client_identity.clone());
        with.insert(sig.content_hash, sig);
        (cap, with)
    };
    // Past every declared skew (S ≤ 300 s).
    let (expired, expired_carried) = child(now - 3_600_000, now - 600_000);
    let (live, live_carried) = child(now, now + 300_000);
    assert_eq!(
        get_under(&server, &link, &live, &live_carried, "f277-live")
            .await
            .0,
        200,
        "control: a live child of the recorded root is admitted"
    );
    assert_eq!(
        get_under(&server, &link, &expired, &expired_carried, "f277-held").await,
        (403, Some("capability_expired".into())),
        "control: the expired child with the root's record held"
    );
    drop_record(&server, &root).await;
    assert_eq!(
        get_under(&server, &link, &live, &live_carried, "f277-live-dropped").await,
        denied(),
        "control: after the drop the live sibling meets the record step"
    );
    assert_eq!(
        get_under(&server, &link, &expired, &expired_carried, "f277-dropped").await,
        (403, Some("capability_expired".into())),
        "-K DRAFT 3 (F277): validity runs before the record step; DRAFT 2 answered \
         capability_denied here"
    );
    server.task.abort();
}

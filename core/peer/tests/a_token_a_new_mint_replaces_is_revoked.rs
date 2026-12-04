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
use entity_store::LocationIndex;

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
    start_on(seed, None).await
}

/// [`start`], over `index` when one is given.
async fn start_on(seed: u8, index: Option<Arc<dyn LocationIndex>>) -> Server {
    let registry = MemoryTransportRegistry::new();
    let mut builder = PeerBuilder::new()
        .keypair(Keypair::from_seed([seed; 32]))
        .with_seed_policy(vec![("default".to_string(), wide())]);
    if let Some(index) = index {
        builder = builder.location_index(index);
    }
    let peer = builder.build().unwrap();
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

/// An in-memory index whose waiting reads of a session row WAIT, as SQLite's
/// and IndexedDB's do. In memory they answer at once, the mint never suspends
/// between its read of the slot and its write, and the B1 row below stayed
/// green with the slot lock deleted — it measured nothing.
struct WaitingIndex(entity_store::MemoryLocationIndex);

impl LocationIndex for WaitingIndex {
    fn set(&self, path: &str, hash: Hash) {
        self.0.set(path, hash)
    }
    fn get(&self, path: &str) -> Option<Hash> {
        self.0.get(path)
    }
    fn has(&self, path: &str) -> bool {
        self.0.has(path)
    }
    fn remove(&self, path: &str) -> Option<Hash> {
        self.0.remove(path)
    }
    fn list(&self, prefix: &str) -> Vec<entity_store::LocationEntry> {
        self.0.list(prefix)
    }
    fn len_prefix(&self, prefix: &str) -> usize {
        self.0.len_prefix(prefix)
    }
    fn lookup<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, Option<Hash>> {
        Box::pin(async move {
            if path.contains("/system/peer/session/") {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            Ok(self.0.get(path))
        })
    }
    fn probe<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, bool> {
        Box::pin(async move { Ok(self.0.has(path)) })
    }
    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> entity_store::IndexFuture<'a, entity_store::ScanPage> {
        self.0.scan(prefix, after, limit)
    }
}

/// ⛔ **B1-a: concurrent authenticates for one identity leave ONE token
/// honored** (post-`0.8.3.39` -B DRAFT 2 B1, §4.2: the revoke is *"in the same
/// step"* as the record). Eight first connects at once, on a multi-threaded
/// server: with nothing holding the slot between its read and its write, each
/// read *no prior*, each minted, and every token stayed live (go's `B1-a`
/// measured 2 honored of 6 here). Every delivered token is presented; exactly
/// one is admitted and the slot names it, and every other one is refused
/// `403 capability_revoked` — the pair, not the status.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b1_concurrent_authenticates_for_one_identity_leave_one_token_honored() {
    let server = Arc::new(
        start_on(
            0xd7,
            Some(Arc::new(WaitingIndex(
                entity_store::MemoryLocationIndex::new(),
            ))),
        )
        .await,
    );
    let kp = Arc::new(client(0xd8));
    let dials: Vec<_> = (0..8)
        .map(|_| {
            let (server, kp) = (server.clone(), kp.clone());
            tokio::spawn(async move { connect(&server, &kp).await })
        })
        .collect();
    let mut links = Vec::new();
    for d in dials {
        links.push(d.await.unwrap());
    }
    let mut delivered: HashMap<Hash, (Entity, HashMap<Hash, Entity>)> = HashMap::new();
    for link in &links {
        let (cap, carried) = token_of(link);
        delivered.entry(cap.content_hash).or_insert((cap, carried));
    }
    let mut honored = Vec::new();
    for (i, (hash, (cap, carried))) in delivered.iter().enumerate() {
        match get_under(&server, &kp, &links[0], cap, carried, &format!("b1-{i}")).await {
            (200, None) => honored.push(*hash),
            refused => assert_eq!(
                refused,
                (403, Some("capability_revoked".into())),
                "a delivered token that is not the live one is revoked"
            ),
        }
    }
    assert_eq!(
        honored.len(),
        1,
        "{} distinct tokens delivered, {} honored",
        delivered.len(),
        honored.len()
    );
    assert_eq!(
        slot(&server, &kp).await,
        Some(honored[0]),
        "the slot names it"
    );
    server.task.abort();
}

/// An index whose waiting `lookup`s under one prefix are refused once `allow`
/// of them have answered; `probe` and the synchronous reads always answer. A
/// write's previous-binding read is a `lookup` (§6.7.6 item 3: a binding the
/// index cannot read is refused before the write), so this refuses the WRITE
/// at that path while the mint's own earlier reads still answer.
struct RefusesUnder {
    inner: entity_store::MemoryLocationIndex,
    rule: std::sync::Mutex<Option<(String, usize)>>,
}

impl RefusesUnder {
    fn new() -> Self {
        Self {
            inner: entity_store::MemoryLocationIndex::new(),
            rule: std::sync::Mutex::new(None),
        }
    }
    fn arm(&self, prefix: String, allow: usize) {
        *self.rule.lock().unwrap() = Some((prefix, allow));
    }
}

impl LocationIndex for RefusesUnder {
    fn set(&self, path: &str, hash: Hash) {
        self.inner.set(path, hash)
    }
    fn get(&self, path: &str) -> Option<Hash> {
        self.inner.get(path)
    }
    fn has(&self, path: &str) -> bool {
        self.inner.has(path)
    }
    fn remove(&self, path: &str) -> Option<Hash> {
        self.inner.remove(path)
    }
    fn list(&self, prefix: &str) -> Vec<entity_store::LocationEntry> {
        self.inner.list(prefix)
    }
    fn len_prefix(&self, prefix: &str) -> usize {
        self.inner.len_prefix(prefix)
    }
    fn lookup<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, Option<Hash>> {
        let refused = {
            let mut rule = self.rule.lock().unwrap();
            match rule.as_mut() {
                Some((prefix, allow)) if path.starts_with(prefix.as_str()) => {
                    if *allow == 0 {
                        true
                    } else {
                        *allow -= 1;
                        false
                    }
                }
                _ => false,
            }
        };
        let answer = if refused {
            Err(entity_store::StoreError::Internal(
                "refused under the armed prefix (a test double)".into(),
            ))
        } else {
            Ok(self.inner.get(path))
        };
        Box::pin(async move { answer })
    }
    fn probe<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, bool> {
        self.inner.probe(path)
    }
    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> entity_store::IndexFuture<'a, entity_store::ScanPage> {
        self.inner.scan(prefix, after, limit)
    }
}

fn issued(server: &Server) -> usize {
    server
        .shared
        .location_index
        .list(&format!("/{}/system/capability/issued/", server.pid))
        .len()
}

/// ⛔ **`-29-h` (K-29b-2): a mint whose step fails leaves the state before
/// it** — go `-29-c` §2, R-29c-2. The remote holds T1; its entry is narrowed,
/// so the next connect mints. Two arms, each a write refused at one path:
///
/// - **the marker revoking T1** (the mint's last write): the slot is put back
///   on T1, and T2's issuance record is dropped;
/// - **the slot** (before the marker now): T2's record is dropped, and T1 was
///   never revoked.
///
/// Each asserts the three facts the ruling names: the slot still names T1, T1
/// carries no marker, and no fresh issuance record stays bound. Red at the
/// parent's order (record → revoke → slot): the slot arm left T1 REVOKED, the
/// marker arm left T2's record bound.
#[tokio::test]
async fn a_mint_that_fails_leaves_the_state_before_it() {
    for (label, prefix_of, allow) in [
        (
            "the marker fails",
            Box::new(|pid: &str, _: &IdentityKeypair| {
                format!("/{pid}/system/capability/revocations/")
            }) as Box<dyn Fn(&str, &IdentityKeypair) -> String>,
            0usize,
        ),
        (
            "the slot write fails",
            Box::new(|pid: &str, kp: &IdentityKeypair| {
                format!(
                    "/{pid}/{}",
                    entity_peer::session_entity::PeerSession::relative_path(
                        &kp.peer_entity().unwrap().content_hash
                    )
                )
            }),
            1usize,
        ),
    ] {
        let index = Arc::new(RefusesUnder::new());
        let server = start_on(0xe1, Some(index.clone())).await;
        let kp = client(0xe2);
        let (t1, _) = token_of(&connect(&server, &kp).await);
        bind_policy(
            &server.shared,
            &kp.peer_entity().unwrap().content_hash.to_hex(),
            narrow(),
            None,
        );
        let records_before = issued(&server);
        index.arm(prefix_of(&server.pid, &kp), allow);

        let dial = MemoryConnector::new(server.registry.clone())
            .connect(&format!("memory://{}", server.pid))
            .await
            .expect("transport");
        let refused = remote::perform_connect(dial, &kp, entity_hash::HASH_ALGORITHM_SHA256).await;
        assert!(
            refused.is_err(),
            "{label}: the mint fails, nothing delivered"
        );

        assert_eq!(
            slot(&server, &kp).await,
            Some(t1.content_hash),
            "{label}: the slot still names T1"
        );
        assert!(!marked(&server, &t1), "{label}: T1 is not revoked");
        assert_eq!(
            issued(&server),
            records_before,
            "{label}: no fresh issuance record stays bound"
        );
        server.task.abort();
    }
}

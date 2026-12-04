//! ⛔ **Carried admission at the destination — `EXTENSION-INBOX` §3.2a, §9.1
//! *MUST Implement*; `EXTENSION-RELAY` §10.1 *Relayed delivery*** (`R-RELAY-TERM-1`,
//! G-20i-2; a precondition of the core tag, arch `ROUTING-2026-11-21-u-…` §2).
//!
//! **Driven at the real entry point**: a `system/inbox:receive` written onto a
//! live session, so the dispatcher's own verification of the deposit (the
//! depositor's `receive` capability) and of the carried request both run. Every
//! row asserts **what only the executed inner request produces** — the binding
//! its `tree:put` writes — or, for a step-5 refusal, the one
//! `system/inbox/delivery` that reached its `deliver_to`. A row reading the
//! receive's status alone could not see the defect this file exists for: the
//! inbox answered `200` and filed the request.
//!
//! | row | answered to the depositor | the inner put | at `deliver_to` |
//! |---|---|---|---|
//! | a — granted depositor, valid request | `202` | **binds** | its `200` |
//! | a — the same carried entity again | `409 duplicate_request_id` | does not run again | — |
//! | b — depositor holding no `receive` grant | `403 capability_denied` | not bound | — |
//! | c — wrapper signed by the depositor, not the author | `401 authentication_failed` | not bound | — |
//! | d — wrapper `audience` names another peer | `400 invalid_request` | not bound | — |
//! | e — wrapper `expires_at` passed | `403 request_expired` | not bound | — |
//! | f — wrapper `expires_at` beyond the horizon | `400 invalid_request` | not bound | — |
//! | g — EXECUTE with no `deliver_to` | `400 invalid_request` | not bound | — |
//! | h — inner op outside the author's capability | `202` | not bound | `403 capability_denied` |
//! | i — EXECUTE with no `expires_at` of its own | `202` | not bound | `400 invalid_request` |
//! | j — EXECUTE's own `expires_at` passed | `202` | not bound | `403 request_expired` |
//! | k — order: wrapper both unsigned AND expired | `401 authentication_failed` (step 1 before 2) | not bound | — |
//!
//! # Mutations — executed; see `docs/agents/memory/TESTING-AND-EVIDENCE.md`
//! (*carried admission*) for the measured table.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_entity::{Entity, Envelope};
use entity_hash::Hash;
use entity_peer::{remote, transport, Peer, PeerBuilder, PeerShared};
use remote::RemoteEndpoint as _;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn kp(seed: u8) -> entity_crypto::IdentityKeypair {
    entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([seed; 32]))
}

struct Dest {
    peer: Peer,
    shared: Arc<PeerShared>,
    kp: entity_crypto::IdentityKeypair,
    pid: String,
    registry: Arc<transport::MemoryTransportRegistry>,
    _server: tokio::task::JoinHandle<()>,
}

/// The destination. The author (`author_seed`) is granted, by a per-grantee
/// policy entry, `tree:put`/`get` under `/{dest}/test/*` and `inbox:receive`
/// under `/{dest}/system/inbox/*`; everyone else holds the default connection
/// grants, which name no inbox — PASS 7b's posture.
async fn destination(seed: u8, author_seed: u8) -> Dest {
    use transport::{MemoryListener, MemoryTransportRegistry};
    let registry = MemoryTransportRegistry::new();
    let dest_kp = kp(seed);
    let author_pid = kp(author_seed).peer_id().to_string();
    let dest_pid = dest_kp.peer_id().to_string();
    let grants = vec![
        GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec![format!("/{dest_pid}/test/*")]),
            operations: IdScope::new(vec!["put".into(), "get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        },
        GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/inbox".into()]),
            resources: PathScope::new(vec![format!("/{dest_pid}/system/inbox/*")]),
            operations: IdScope::new(vec!["receive".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        },
    ];
    let peer = PeerBuilder::new()
        .identity_keypair(dest_kp.clone_identity())
        .with_seed_policy(vec![(author_pid, grants)])
        .build()
        .unwrap();
    let listener = MemoryListener::bind(dest_pid.clone(), registry.clone()).unwrap();
    let shared = peer.shared();
    peer.start_engines(&shared);
    let run = shared.clone();
    let server = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, run).await;
    });
    tokio::task::yield_now().await;
    Dest {
        peer,
        shared,
        kp: dest_kp,
        pid: dest_pid,
        registry,
        _server: server,
    }
}

/// A party with an established session to the destination.
struct Party {
    kp: entity_crypto::IdentityKeypair,
    link: remote::RemoteConnection,
}

async fn party(dest: &Dest, seed: u8) -> Party {
    use transport::Connector as _;
    let kp = kp(seed);
    let conn = transport::MemoryConnector::new(dest.registry.clone())
        .connect(&format!("memory://{}", dest.pid))
        .await
        .unwrap();
    let link = remote::perform_connect(conn, &kp, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("session");
    Party { kp, link }
}

fn put_params(value: &str) -> Entity {
    let payload = Entity::new(
        "test/carried-payload",
        entity_ecf::to_ecf(&entity_ecf::text(value)),
    )
    .unwrap();
    let payload_value: entity_ecf::Value = ciborium::from_reader(payload.data.as_slice()).unwrap();
    Entity::new(
        "system/tree/put-request",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("entity"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("content_hash"),
                    entity_ecf::Value::Bytes(payload.content_hash.to_bytes()),
                ),
                (entity_ecf::text("data"), payload_value),
                (
                    entity_ecf::text("type"),
                    entity_ecf::text(&payload.entity_type),
                ),
            ]),
        )])),
    )
    .unwrap()
}

/// The result inbox at the destination for one row, and the deliver token the
/// destination presents to deliver there: rooted at the destination (it owns
/// the inbox), recorded as issued (-K), granted to itself.
async fn results_inbox(dest: &Dest, row: &str) -> (String, remote::DeliverToParams) {
    let path = format!("/{}/system/inbox/carried-results-{row}", dest.pid);
    let dt = remote::generate_result_deliver_token(
        &dest.kp,
        dest.kp.peer_entity().unwrap().content_hash,
        &format!("entity://{}/system/inbox/carried-results-{row}", dest.pid),
        "receive",
        None,
    )
    .unwrap();
    entity_handler::record_issuance_async(
        &dest.pid,
        &dt.deliver_token,
        dest.shared.content_store.as_ref(),
        dest.shared.pipeline.as_ref(),
    )
    .await
    .unwrap();
    (path, dt)
}

/// What the author signs: a `tree:put` at `path` on the destination.
struct Inner {
    path: String,
    expires_at: Option<u64>,
    deliver_to: Option<remote::DeliverToParams>,
    audience: Option<String>,
}

fn author_request(author: &Party, dest: &Dest, row: &str, inner: Inner) -> Envelope {
    let resource = entity_capability::ResourceTarget {
        targets: vec![inner.path.clone()],
        exclude: vec![],
    };
    remote::build_authenticated_execute_with(
        &author.kp,
        &author.link.capability,
        &author.link.auth_included,
        &HashMap::new(),
        &format!("carried-{row}"),
        &format!("/{}/system/tree", dest.pid),
        inner.audience.as_deref().unwrap_or(&dest.pid),
        "put",
        &put_params(row),
        Some(&resource),
        inner.deliver_to.as_ref(),
        None,
        remote::AuthoredTerms {
            expires_at: inner.expires_at,
            once: None,
        },
        entity_hash::default_hash_format(),
    )
    .unwrap()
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

/// The wrapper (`system/inbox/carried`), signed by `wrapper_signer`.
fn wrap(
    inner: &Envelope,
    audience: &str,
    expires_at: u64,
    wrapper_signer: &entity_crypto::IdentityKeypair,
) -> (Entity, Entity) {
    let carried = entity_types::InboxCarriedData {
        audience: audience.to_string(),
        expires_at,
        request: inner.root.content_hash,
    }
    .to_entity()
    .unwrap();
    let sig = sign(wrapper_signer, &carried.content_hash);
    (carried, sig)
}

/// The deposit: a `system/inbox:receive` the DEPOSITOR authors on its own
/// session, carrying the wrapper as `params` and the request with everything
/// its references resolve in as `included` — go's `depositAsRelay` shape.
async fn deposit(
    depositor: &Party,
    dest: &Dest,
    row: &str,
    inner: &Envelope,
    carried: &Entity,
    carried_sig: &Entity,
    author: &entity_crypto::IdentityKeypair,
) -> (u32, String) {
    let mut extra: HashMap<Hash, Entity> = inner
        .included
        .iter()
        .map(|(h, e)| (*h, e.clone()))
        .collect();
    extra.insert(inner.root.content_hash, inner.root.clone());
    extra.insert(carried_sig.content_hash, carried_sig.clone());
    let author_id = author.peer_entity().unwrap();
    extra.insert(author_id.content_hash, author_id);
    let inbox = format!("/{}/system/inbox/deposit-{row}", dest.pid);
    let request_id = format!("deposit-{row}-{}", now_ms());
    let env = remote::build_authenticated_execute(
        &depositor.kp,
        &depositor.link.capability,
        &depositor.link.auth_included,
        &extra,
        &request_id,
        &inbox,
        &dest.pid,
        "receive",
        carried,
        Some(&entity_capability::ResourceTarget {
            targets: vec![inbox.clone()],
            exclude: vec![],
        }),
        None,
        None,
        entity_hash::default_hash_format(),
    )
    .unwrap();
    let resp = tokio::time::timeout(
        Duration::from_secs(5),
        depositor
            .link
            .dispatch_raw(request_id, entity_wire::encode_envelope(&env)),
    )
    .await
    .expect("every EXECUTE is answered")
    .expect("a response, not a transport error");
    (resp.status, code_of(&resp.result))
}

fn code_of(e: &Entity) -> String {
    ciborium::from_reader::<ciborium::Value, _>(e.data.as_slice())
        .ok()
        .and_then(|v| {
            v.as_map()?
                .iter()
                .find(|(k, _)| k.as_text() == Some("code"))
                .and_then(|(_, v)| v.as_text().map(String::from))
        })
        .unwrap_or_default()
}

/// Is `path` bound at the destination within `wait`? The carried put runs in
/// the dispatcher's spawned `deliver_to` task, so a positive row polls.
async fn bound_within(dest: &Dest, path: &str, wait: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        if dest.peer.tree().load(path).await.unwrap().is_some() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// The `system/inbox/delivery` messages in `inbox`, as `(status, code)`,
/// polled until one is present or `wait` has passed.
async fn deliveries_within(dest: &Dest, inbox: &str, wait: Duration) -> Vec<(u32, String)> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let entries =
            entity_store::scan_all(dest.shared.location_index.as_ref(), &format!("{inbox}/"))
                .await
                .unwrap();
        let mut out = Vec::new();
        for e in entries {
            let Some(ent) = dest.shared.content_store.load(&e.hash).await.unwrap() else {
                continue;
            };
            if ent.entity_type != entity_types::TYPE_INBOX_DELIVERY {
                continue;
            }
            let v: ciborium::Value = ciborium::from_reader(ent.data.as_slice()).unwrap();
            let m = v.as_map().unwrap();
            let status = m
                .iter()
                .find(|(k, _)| k.as_text() == Some("status"))
                .and_then(|(_, v)| v.as_integer())
                .map(|i| i128::from(i) as u32)
                .unwrap_or(0);
            let code = m
                .iter()
                .find(|(k, _)| k.as_text() == Some("result"))
                .and_then(|(_, v)| v.as_map())
                .and_then(|r| r.iter().find(|(k, _)| k.as_text() == Some("data")))
                .and_then(|(_, d)| d.as_map())
                .and_then(|d| d.iter().find(|(k, _)| k.as_text() == Some("code")))
                .and_then(|(_, c)| c.as_text().map(String::from))
                .unwrap_or_default();
            out.push((status, code));
        }
        if !out.is_empty() || tokio::time::Instant::now() >= deadline {
            return out;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

const AHEAD_MS: u64 = 60_000;

/// One valid carried put at `/{dest}/test/carried/{row}`, its result to
/// `carried-results-{row}`, wrapped and signed by its author.
async fn valid(
    dest: &Dest,
    author: &Party,
    row: &str,
) -> (Envelope, Entity, Entity, String, String) {
    let (inbox, dt) = results_inbox(dest, row).await;
    let path = format!("/{}/test/carried/{row}", dest.pid);
    let inner = author_request(
        author,
        dest,
        row,
        Inner {
            path: path.clone(),
            expires_at: Some(now_ms() + AHEAD_MS),
            deliver_to: Some(dt),
            audience: None,
        },
    );
    let (carried, sig) = wrap(&inner, &dest.pid, now_ms() + AHEAD_MS, &author.kp);
    (inner, carried, sig, path, inbox)
}

/// **Row (a), the control — and the replay.** A depositor the destination
/// granted `receive` deposits a valid carried `tree:put`: it EXECUTES, its
/// result reaches its `deliver_to`, and the same carried entity deposited again
/// is `409 duplicate_request_id` and does not run a second time.
#[tokio::test]
async fn a_relay_it_granted_receive_delivers_and_the_request_runs_once() {
    let dest = destination(0xC1, 0xC2).await;
    let author = party(&dest, 0xC2).await;
    let (inner, carried, sig, path, inbox) = valid(&dest, &author, "a").await;

    let (status, code) = deposit(&author, &dest, "a", &inner, &carried, &sig, &author.kp).await;
    assert_eq!(
        (status, code.as_str()),
        (202, ""),
        "§3.2a: steps 1–4 pass and the deposit is answered 202; the request's own \
         answer goes to its deliver_to"
    );
    assert!(
        bound_within(&dest, &path, Duration::from_secs(3)).await,
        "§3.2a step 5: the carried tree:put EXECUTED — its binding exists. Unbound is \
         the defect this row is for: the inbox filed the request and answered success"
    );
    assert_eq!(
        deliveries_within(&dest, &inbox, Duration::from_secs(3)).await,
        vec![(200, String::new())],
        "its result reached its deliver_to, once"
    );

    // The replay. Unbind first, so a second execution would be observable.
    dest.peer.tree().remove_async(&path).await.unwrap();
    let (status, code) = deposit(&author, &dest, "a", &inner, &carried, &sig, &author.kp).await;
    assert_eq!(
        (status, code.as_str()),
        (409, "duplicate_request_id"),
        "§3.2a step 3: the same carried entity, again"
    );
    assert!(
        !bound_within(&dest, &path, Duration::from_millis(500)).await,
        "a replay does not execute twice: the binding stays removed"
    );
}

/// **Row (b).** A depositor holding no `receive` grant from the destination is
/// refused `403 capability_denied`, and nothing executes. ⚠ **Run behind its
/// own control**: a 403 from a destination that refuses every deposit says
/// nothing about the grant (go's same rule).
#[tokio::test]
async fn a_relay_holding_no_receive_grant_is_403_and_nothing_executes() {
    let dest = destination(0xC3, 0xC4).await;
    let author = party(&dest, 0xC4).await;
    let stranger = party(&dest, 0xC5).await;

    let (inner, carried, sig, path, _) = valid(&dest, &author, "b-control").await;
    let (status, _) = deposit(
        &author,
        &dest,
        "b-control",
        &inner,
        &carried,
        &sig,
        &author.kp,
    )
    .await;
    assert_eq!(status, 202, "control");
    assert!(
        bound_within(&dest, &path, Duration::from_secs(3)).await,
        "the control executed, so the refusal below is about the grant"
    );

    let (inner, carried, sig, path, _) = valid(&dest, &author, "b").await;
    let (status, code) = deposit(&stranger, &dest, "b", &inner, &carried, &sig, &author.kp).await;
    assert_eq!(
        (status, code.as_str()),
        (403, "capability_denied"),
        "RELAY §3.5/§10.1: a relay the destination granted no receive is refused"
    );
    assert!(
        !bound_within(&dest, &path, Duration::from_millis(500)).await,
        "and the carried put did not execute"
    );
}

/// Deposit `inner` wrapped as given, by the author, and assert the depositor's
/// pair and that nothing ran.
#[allow(clippy::too_many_arguments)]
async fn refused_at_the_inbox(
    dest: &Dest,
    author: &Party,
    row: &str,
    inner: &Envelope,
    carried: &Entity,
    sig: &Entity,
    path: &str,
    inbox: Option<&str>,
    want: (u32, &str),
    why: &str,
) {
    let (status, code) = deposit(author, dest, row, inner, carried, sig, &author.kp).await;
    assert_eq!((status, code.as_str()), want, "{why}");
    assert!(
        !bound_within(dest, path, Duration::from_millis(500)).await,
        "{why}: and the carried put did not execute"
    );
    if let Some(inbox) = inbox {
        assert!(
            deliveries_within(dest, inbox, Duration::from_millis(300))
                .await
                .is_empty(),
            "{why}: steps 1–4 answer the depositor and deliver nothing"
        );
    }
}

/// **Row (c).** A wrapper signed by anyone but the author — here the depositor
/// signs it — is refused at step 1.
#[tokio::test]
async fn a_wrapper_not_signed_by_the_author_is_401_and_not_executed() {
    let dest = destination(0xC6, 0xC7).await;
    let author = party(&dest, 0xC7).await;
    let (inner, _, _, path, inbox) = valid(&dest, &author, "c").await;
    let forger = kp(0xC8);
    let (carried, sig) = wrap(&inner, &dest.pid, now_ms() + AHEAD_MS, &forger);
    refused_at_the_inbox(
        &dest,
        &author,
        "c",
        &inner,
        &carried,
        &sig,
        &path,
        Some(&inbox),
        (401, "authentication_failed"),
        "§3.2a step 1: system/inbox/carried is signed by the EXECUTE's author",
    )
    .await;
}

/// **Row (d).** A wrapper whose `audience` is another peer.
#[tokio::test]
async fn a_wrapper_addressed_to_another_peer_is_400_and_not_executed() {
    let dest = destination(0xC9, 0xCA).await;
    let author = party(&dest, 0xCA).await;
    let (inner, _, _, path, inbox) = valid(&dest, &author, "d").await;
    let other = kp(0xCB).peer_id().to_string();
    let (carried, sig) = wrap(&inner, &other, now_ms() + AHEAD_MS, &author.kp);
    refused_at_the_inbox(
        &dest,
        &author,
        "d",
        &inner,
        &carried,
        &sig,
        &path,
        Some(&inbox),
        (400, "invalid_request"),
        "§3.2a step 1: the wrapper's audience is this peer",
    )
    .await;
}

/// **Row (e).** A wrapper whose `expires_at` has passed (by more than `S`).
#[tokio::test]
async fn a_wrapper_past_its_deadline_is_403_request_expired_and_not_executed() {
    let dest = destination(0xCC, 0xCD).await;
    let author = party(&dest, 0xCD).await;
    let (inner, _, _, path, inbox) = valid(&dest, &author, "e").await;
    let past = now_ms() - 10 * 60_000;
    let (carried, sig) = wrap(&inner, &dest.pid, past, &author.kp);
    refused_at_the_inbox(
        &dest,
        &author,
        "e",
        &inner,
        &carried,
        &sig,
        &path,
        Some(&inbox),
        (403, "request_expired"),
        "§3.2a step 2: the author's deadline, request_expired and never a capability's",
    )
    .await;
}

/// **Row (f).** A wrapper whose `expires_at` lies beyond the inbox's horizon.
#[tokio::test]
async fn a_wrapper_beyond_the_horizon_is_400_and_not_executed() {
    let dest = destination(0xCE, 0xCF).await;
    let author = party(&dest, 0xCF).await;
    let (inner, _, _, path, inbox) = valid(&dest, &author, "f").await;
    let far = now_ms() + entity_inbox::DEFAULT_CARRIED_HORIZON_MS + 10 * 60_000;
    let (carried, sig) = wrap(&inner, &dest.pid, far, &author.kp);
    refused_at_the_inbox(
        &dest,
        &author,
        "f",
        &inner,
        &carried,
        &sig,
        &path,
        Some(&inbox),
        (400, "invalid_request"),
        "§3.2a step 2: beyond carried_horizon_ms",
    )
    .await;
}

/// **Row (g).** A carried EXECUTE with no `deliver_to`: its result has nowhere
/// to go.
#[tokio::test]
async fn a_carried_execute_with_no_deliver_to_is_400_and_not_executed() {
    let dest = destination(0xD0, 0xD1).await;
    let author = party(&dest, 0xD1).await;
    let path = format!("/{}/test/carried/g", dest.pid);
    let inner = author_request(
        &author,
        &dest,
        "g",
        Inner {
            path: path.clone(),
            expires_at: Some(now_ms() + AHEAD_MS),
            deliver_to: None,
            audience: None,
        },
    );
    let (carried, sig) = wrap(&inner, &dest.pid, now_ms() + AHEAD_MS, &author.kp);
    refused_at_the_inbox(
        &dest,
        &author,
        "g",
        &inner,
        &carried,
        &sig,
        &path,
        None,
        (400, "invalid_request"),
        "§3.2a step 1: a carried EXECUTE names deliver_to",
    )
    .await;
}

/// Deposit a request that passes steps 1–4 and is refused at step 5: the
/// depositor gets `202`, nothing runs, and exactly one delivery carrying the
/// refusal's pair reaches its `deliver_to`.
async fn refused_at_dispatch(
    dest: &Dest,
    author: &Party,
    row: &str,
    inner: Inner,
    want: (u32, &str),
    why: &str,
) {
    let (inbox, dt) = results_inbox(dest, row).await;
    let path = inner.path.clone();
    let inner = author_request(
        author,
        dest,
        row,
        Inner {
            deliver_to: Some(dt),
            ..inner
        },
    );
    let (carried, sig) = wrap(&inner, &dest.pid, now_ms() + AHEAD_MS, &author.kp);
    let (status, code) = deposit(author, dest, row, &inner, &carried, &sig, &author.kp).await;
    assert_eq!(
        (status, code.as_str()),
        (202, ""),
        "{why}: steps 1–4 pass; step 5's refusal is the request's, not the depositor's"
    );
    assert!(
        !bound_within(dest, &path, Duration::from_millis(500)).await,
        "{why}: not executed"
    );
    assert_eq!(
        deliveries_within(dest, &inbox, Duration::from_secs(3)).await,
        vec![(want.0, want.1.to_string())],
        "{why}: INBOX v5.13 §3.2a step 5 — a refusal is a response, delivered once to \
         deliver_to as a system/inbox/delivery carrying its status and code"
    );
}

/// **Row (h).** The carried EXECUTE's own capability does not cover its op —
/// it runs under that capability and never under the depositor's.
#[tokio::test]
async fn an_inner_op_outside_its_capability_is_refused_and_the_refusal_delivered() {
    let dest = destination(0xD2, 0xD3).await;
    let author = party(&dest, 0xD3).await;
    let path = format!("/{}/elsewhere/h", dest.pid);
    refused_at_dispatch(
        &dest,
        &author,
        "h",
        Inner {
            path,
            expires_at: Some(now_ms() + AHEAD_MS),
            deliver_to: None,
            audience: None,
        },
        (403, "capability_denied"),
        "§3.2a step 5 / §4.2a: the author's capability covers /test/*, not /elsewhere",
    )
    .await;
}

/// **Row (i).** A carried EXECUTE with no `expires_at` of its own — even
/// deposited by its author, it is unprotected.
#[tokio::test]
async fn an_inner_execute_with_no_expires_at_is_refused_400_and_the_refusal_delivered() {
    let dest = destination(0xD4, 0xD5).await;
    let author = party(&dest, 0xD5).await;
    let path = format!("/{}/test/carried/i", dest.pid);
    refused_at_dispatch(
        &dest,
        &author,
        "i",
        Inner {
            path,
            expires_at: None,
            deliver_to: None,
            audience: None,
        },
        (400, "invalid_request"),
        "§3.2a step 5 / §4.2a: a carried request carries its own expires_at",
    )
    .await;
}

/// **Row (j).** A carried EXECUTE whose own `expires_at` has passed, inside a
/// live wrapper.
#[tokio::test]
async fn an_inner_execute_past_its_own_deadline_is_403_and_the_refusal_delivered() {
    let dest = destination(0xD6, 0xD7).await;
    let author = party(&dest, 0xD7).await;
    let path = format!("/{}/test/carried/j", dest.pid);
    refused_at_dispatch(
        &dest,
        &author,
        "j",
        Inner {
            path,
            expires_at: Some(now_ms() - 10 * 60_000),
            deliver_to: None,
            audience: None,
        },
        (403, "request_expired"),
        "§3.2a step 5: the EXECUTE's own deadline, judged by §5.2's deadline step",
    )
    .await;
}

/// **Row (k), the order.** A wrapper that is BOTH signed by someone else AND
/// past its deadline fails steps 1 and 2; only the order decides the answer,
/// and step 1 is first — *"a request that is both forged and expired is a
/// forgery first."*
#[tokio::test]
async fn a_wrapper_both_forged_and_expired_is_a_forgery_first() {
    let dest = destination(0xD8, 0xD9).await;
    let author = party(&dest, 0xD9).await;
    let (inner, _, _, path, inbox) = valid(&dest, &author, "k").await;
    let (carried, sig) = wrap(&inner, &dest.pid, now_ms() - 10 * 60_000, &kp(0xDA));
    refused_at_the_inbox(
        &dest,
        &author,
        "k",
        &inner,
        &carried,
        &sig,
        &path,
        Some(&inbox),
        (401, "authentication_failed"),
        "§3.2a: step 1 (the signatures) before step 2 (the deadline)",
    )
    .await;
}

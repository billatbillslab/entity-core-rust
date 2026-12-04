//! ⛔ **A dial into a counterpart that never answers ends, and every dispatch
//! queued behind it ends with it** (`K-73`, `entity-browser-rust`
//! `ROUTING-2026-11-29-a-entity-core-rust-K-73-A-DIAL-INTO-A-SILENT-COUNTERPART-NEVER-ENDS-AND-EVERY-LATER-DISPATCH-TO-THAT-PEER-WAITS-BEHIND-IT`).
//!
//! Neither the transport connect nor the handshake over it had a deadline, and
//! §10.3 obligation 5's per-peer gate turned one stuck dial into a stuck peer:
//! browser-rust measured 1,996 dispatches entering over 50 minutes and none
//! leaving. Two phases, two roads:
//!
//! - **The connect never completes** (a WebSocket upgrade nobody answers):
//!   driven through `remote::get_or_connect`, the lazy road every dispatch
//!   takes, with a queue of concurrent misses behind the gate.
//! - **The connect completes and the handshake never does** (a socket accepted
//!   and never read or written): driven through `connect_to`, the explicit road.
//!
//! ⚠ **Each row FAILS on the defect rather than hanging**: the whole row runs
//! under an outer bound well past the establishment deadline. And the queue
//! row asserts the connect COUNT, because a deadline with no shared outcome
//! still ends every caller — one deadline after another, each redialing.

#![cfg(not(target_arch = "wasm32"))]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use entity_crypto::Keypair;
use entity_peer::remote::DEFAULT_ESTABLISH_TIMEOUT;
use entity_peer::transport::{Connection, Connector, TransportError};
use entity_peer::{remote, transport_profile, PeerBuilder, PeerError};

/// Slack above the deadline for a loaded box. The defect is "never", so any
/// finite margin discriminates.
const SLACK: Duration = Duration::from_secs(5);

/// A connector whose `connect` never resolves — the WebSocket upgrade a
/// half-open relay accepts at TCP and never answers. Counts attempts.
struct SilentConnector {
    attempts: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Connector for SilentConnector {
    async fn connect(&self, _addr: &str) -> Result<Connection, TransportError> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        std::future::pending().await
    }
    fn transport_type(&self) -> &'static str {
        "silent"
    }
}

fn connection_error(r: Result<Arc<dyn remote::RemoteEndpoint>, PeerError>) -> String {
    match r {
        Err(PeerError::ConnectionError(s)) => s,
        Err(other) => panic!("a dial that could not complete is a connection error, got {other:?}"),
        Ok(_) => panic!("nothing answers, so nothing can connect"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_whose_connect_never_completes_ends_and_the_queue_behind_it_ends_with_it() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let dialer = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x73u8; 32]))
        .connector(Arc::new(SilentConnector {
            attempts: attempts.clone(),
        }))
        .build()
        .expect("dialer builds");
    dialer.local_only();
    let shared = dialer.shared();
    let local = shared.peer_id.to_string();

    // A durable profile for the counterpart, so resolution succeeds and the
    // dial reaches the connector — the shape browser-rust's app publishes.
    let target = Keypair::from_seed([0x74u8; 32]).peer_id().to_string();
    let hex = remote::load_peer_id_hex(
        &target,
        shared.content_store.as_ref(),
        shared.location_index.as_ref(),
        &local,
    )
    .await
    .unwrap()
    .expect("an identity-form peer id derives its hex");
    let profile = transport_profile::TcpProfileData::for_local_listener_no_clock(
        &target,
        "tcp://127.0.0.1:9".to_string(),
    )
    .to_entity();
    dialer
        .tree()
        .put_async(
            &format!("/{local}/system/peer/transport/{hex}/primary"),
            profile,
        )
        .await
        .expect("profile written");

    let dial = || {
        let shared = shared.clone();
        let target = target.clone();
        let local = local.clone();
        async move {
            remote::get_or_connect(
                &shared.remote,
                &target,
                &shared.keypair,
                shared.content_store.as_ref(),
                shared.pipeline.as_ref(),
                &local,
                shared.connector.as_ref(),
                shared.config.home_hash_format,
                Some(shared.clone()),
            )
            .await
        }
    };

    // ── Five concurrent misses: one dials, four queue on the gate. ──
    const QUEUED: usize = 5;
    let started = Instant::now();
    let calls: Vec<_> = (0..QUEUED).map(|_| tokio::spawn(dial())).collect();
    let ended = tokio::time::timeout(DEFAULT_ESTABLISH_TIMEOUT * 3, async {
        let mut ended = Vec::new();
        for call in calls {
            ended.push(call.await);
        }
        ended
    })
    .await
    .expect(
        "K-73: the dial into a silent counterpart never ended, and every dispatch \
         queued on the per-peer gate waited behind it",
    );
    let elapsed = started.elapsed();
    let errors: Vec<String> = ended
        .into_iter()
        .map(|joined| connection_error(joined.expect("the dial task ran")))
        .collect();

    assert!(
        elapsed <= DEFAULT_ESTABLISH_TIMEOUT + SLACK,
        "every queued dispatch ends with the dial it waited on, not one deadline \
         after another: {elapsed:?} for {QUEUED} callers"
    );
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "the queue behind a failed dial ends with it; it does not redial once per \
         waiter. errors: {errors:#?}"
    );
    assert!(
        errors.iter().any(|e| e.contains("establishment deadline")),
        "the dialer's error says it ran out of time rather than naming some other \
         fault: {errors:#?}"
    );
    assert!(
        errors
            .iter()
            .filter(|e| e.contains("in flight when this request arrived failed"))
            .count()
            == QUEUED - 1,
        "each waiter says it ended with the dial it waited on: {errors:#?}"
    );

    // ── A request that arrives AFTER the failure dials anew. ──
    let later = tokio::time::timeout(DEFAULT_ESTABLISH_TIMEOUT + SLACK, dial())
        .await
        .expect("a fresh dial is bounded too");
    let later = connection_error(later);
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        2,
        "a failure is shared only with the callers queued while it ran — a later \
         request is a new attempt, or one dead moment would end every later one: {later}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dial_whose_handshake_never_answers_ends() {
    // A counterpart that accepts TCP and never reads or writes — the relay in
    // browser-rust's reproduction, after it cut the carried connections.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let held = tokio::spawn(async move {
        let mut sockets = Vec::new();
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            sockets.push(socket);
        }
    });

    let dialer = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x75u8; 32]))
        .build()
        .expect("dialer builds");
    dialer.local_only();

    let started = Instant::now();
    let r = tokio::time::timeout(
        DEFAULT_ESTABLISH_TIMEOUT * 3,
        dialer.connect_to(&format!("tcp://127.0.0.1:{port}")),
    )
    .await
    .expect("K-73: a handshake into a counterpart that stopped answering never ended");
    let elapsed = started.elapsed();
    match r {
        Err(PeerError::ConnectionError(s)) => assert!(
            s.contains("establishment deadline"),
            "the error names the deadline, not some other fault: {s}"
        ),
        other => panic!("a silent counterpart is a connection error, got {other:?}"),
    }
    assert!(
        elapsed <= DEFAULT_ESTABLISH_TIMEOUT + SLACK,
        "the connect and the handshake share one deadline: {elapsed:?}"
    );

    held.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_explicit_dial_whose_connect_never_completes_ends() {
    // The lazy road's connect deadline, on the explicit road: a step wired
    // into one road does not run on another.
    let attempts = Arc::new(AtomicUsize::new(0));
    let dialer = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x76u8; 32]))
        .connector(Arc::new(SilentConnector {
            attempts: attempts.clone(),
        }))
        .build()
        .expect("dialer builds");
    dialer.local_only();

    let r = tokio::time::timeout(
        DEFAULT_ESTABLISH_TIMEOUT * 3,
        dialer.connect_to("tcp://127.0.0.1:9"),
    )
    .await
    .expect("K-73: connect_to into a connect that never completes never ended");
    match r {
        Err(PeerError::ConnectionError(s)) => assert!(
            s.contains("establishment deadline"),
            "the error names the deadline: {s}"
        ),
        other => panic!("a silent counterpart is a connection error, got {other:?}"),
    }
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "control: the dial reached the connector"
    );
}

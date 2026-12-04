//! ⛔ **A connection evicted from the outbound pool releases its transport once
//! the last holder lets go** (`K-75`, `entity-browser-rust`
//! `ROUTING-2026-11-30-b-entity-core-rust-K-75-ON-WASM-AN-EVICTED-CONNECTION-IS-NEVER-CLOSED`).
//!
//! The reader task owns the read half and a clone of the write half, so the
//! transport lives exactly as long as the task. On wasm the task had no stop:
//! `RemoteConnection`'s `Drop` was native-only, eviction dropped the pool's
//! `Arc` and nothing else, and a browser kept every evicted WebSocket open until
//! the page's cap (≈200) refused every new one. The stop is now one
//! `AbortHandle` on both targets, so these native rows drive the same mechanism
//! the browser relies on; only the spawner differs.
//!
//! The observable is the transport's own halves, counted by a connector that
//! wraps them: a half that is dropped is the socket closing (`ws_stream_wasm`
//! closes on drop; a TCP stream likewise). Driven through `connect_to` and
//! `RemoteState::remove`, the roads browser-rust's reconnect takes.

#![cfg(not(target_arch = "wasm32"))]

use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use entity_crypto::Keypair;
use entity_peer::transport::{
    Connection, Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry, TransportError,
};
use entity_peer::PeerBuilder;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Wraps one transport half; `live` counts the halves not yet dropped.
struct Tracked<T> {
    inner: T,
    live: Arc<AtomicUsize>,
}

impl<T> Drop for Tracked<T> {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Tracked<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Tracked<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct TrackingConnector {
    inner: MemoryConnector,
    live: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Connector for TrackingConnector {
    async fn connect(&self, addr: &str) -> Result<Connection, TransportError> {
        let conn = self.inner.connect(addr).await?;
        self.live.fetch_add(2, Ordering::SeqCst);
        Ok(Connection {
            reader: Box::new(Tracked {
                inner: conn.reader,
                live: self.live.clone(),
            }),
            writer: Box::new(Tracked {
                inner: conn.writer,
                live: self.live.clone(),
            }),
            remote_addr: conn.remote_addr,
            transport_type: conn.transport_type,
        })
    }
    fn transport_type(&self) -> &'static str {
        "memory"
    }
}

struct Pair {
    dialer: entity_peer::Peer,
    served: String,
    live: Arc<AtomicUsize>,
    _server: tokio::task::JoinHandle<()>,
}

async fn pair(seed: u8) -> Pair {
    let registry = MemoryTransportRegistry::new();
    let server = PeerBuilder::new()
        .keypair(Keypair::from_seed([seed; 32]))
        .build()
        .expect("server builds");
    let served = server.peer_id().to_string();
    let listener = MemoryListener::bind(served.clone(), registry.clone()).unwrap();
    let shared = server.shared();
    server.start_engines(&shared);
    let server_task = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, shared).await;
    });
    tokio::task::yield_now().await;

    let live = Arc::new(AtomicUsize::new(0));
    let dialer = PeerBuilder::new()
        .keypair(Keypair::from_seed([seed.wrapping_add(1); 32]))
        .connector(Arc::new(TrackingConnector {
            inner: MemoryConnector::new(registry),
            live: live.clone(),
        }))
        .build()
        .expect("dialer builds");
    dialer.local_only();
    let got = dialer
        .connect_to(&format!("memory://{served}"))
        .await
        .expect("the dial completes");
    assert_eq!(got, served, "control: we reached the peer we served");
    assert_eq!(
        live.load(Ordering::SeqCst),
        2,
        "control: one dial, both halves held while pooled"
    );
    Pair {
        dialer,
        served,
        live,
        _server: server_task,
    }
}

/// Poll until the transport's halves are gone, or give up after `within`.
async fn released(live: &AtomicUsize, within: Duration) -> bool {
    let until = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < until {
        if live.load(Ordering::SeqCst) == 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    live.load(Ordering::SeqCst) == 0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_evicted_connection_releases_both_transport_halves() {
    let p = pair(0x75).await;
    let shared = p.dialer.shared();
    assert!(shared.remote.get(&p.served).is_some(), "control: pooled");

    shared.remote.remove(&p.served);

    assert!(
        released(&p.live, Duration::from_secs(5)).await,
        "K-75: the connection left the pool and nothing holds it, yet {} transport \
         half/halves are still open — the reader task kept them, which in a browser \
         is one WebSocket leaked per eviction",
        p.live.load(Ordering::SeqCst)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_in_flight_holder_keeps_the_transport_until_it_lets_go() {
    // The other side of the same rule: eviction is not a close. A caller that
    // took the endpoint before the eviction finishes on it.
    let p = pair(0x77).await;
    let shared = p.dialer.shared();
    let held = shared.remote.get(&p.served).expect("control: pooled");

    shared.remote.remove(&p.served);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        p.live.load(Ordering::SeqCst),
        2,
        "an evicted connection a caller still holds stays open for that caller"
    );

    drop(held);
    assert!(
        released(&p.live, Duration::from_secs(5)).await,
        "K-75: the last holder let go and {} transport half/halves are still open",
        p.live.load(Ordering::SeqCst)
    );
}

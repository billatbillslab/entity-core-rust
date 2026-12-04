//! ⛔ **§4.10 (f) and (g), and the drain that closes a refused `authenticate`**
//! (`PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED`
//! DRAFT 6 §4.2, §4.10; go `ROUTING-2026-12-02-f-…` R-02d-1, R-02f-1).
//!
//! Every row drives `handle_connection`, the responder's real entry, over a
//! memory transport, and each is red on the tree before `preauth`:
//!
//! - **the drain** — the responder returned straight after its `CLOSE`, so its
//!   task ended while the initiator was still writing (over TCP, the reset go's
//!   P4-b saw). Here: the task must still be draining after 128 KiB more, and
//!   must end once the initiator's `CLOSE` arrives.
//! - **(g)** — an `authenticate` carrying 96 KiB was answered (`200`, 1,577
//!   bytes at go's probe). It must end the session with no frame; the same
//!   `authenticate` unpadded is the control that it is (g) and not the frame.
//! - **(f)** — a session that sends nothing after the responder's first frame
//!   was held forever. Under a paused clock it must end by (f).
//!
//! (e)'s eviction is `preauth`'s unit rows. The exact (g) boundary — the tag
//! and `tls13`'s record counted, what the unit carries after given back — is
//! go's P4-c and its controls, which need a byte-exact wire this transport
//! does not give.

use std::time::Duration;

use entity_peer::{connection, transport, PeerBuilder};
use entity_wire::{read_frame, DEFAULT_MAX_FRAME_SIZE};
use tokio::io::AsyncWriteExt as _;

fn responder() -> std::sync::Arc<entity_peer::PeerShared> {
    PeerBuilder::new()
        .identity_keypair(entity_crypto::IdentityKeypair::Ed25519(
            entity_crypto::Keypair::from_seed([0xD6u8; 32]),
        ))
        .build()
        .expect("responder builds")
        .shared()
}

fn dialer() -> entity_crypto::IdentityKeypair {
    entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0xD7u8; 32]))
}

/// An `authenticate` over `binding`; a foreign `binding` makes it §4.6 step 1's
/// replay arm, refused `401`.
fn authenticate(binding: &[u8; 32]) -> entity_entity::Envelope {
    entity_protocol::build_authenticate_envelope(
        &dialer(),
        binding,
        &entity_protocol::default_advertised_protocols(),
        &entity_protocol::default_advertised_hash_formats(entity_hash::HASH_ALGORITHM_SHA256),
        &entity_protocol::default_advertised_key_types(),
        entity_protocol::channel::CHANNEL_ECS,
    )
    .expect("authenticate")
}

async fn send(
    writer: &mut entity_peer::session_link::SessionWriter,
    env: &entity_entity::Envelope,
) {
    let frame = entity_wire::encode_envelope(env);
    writer
        .write_all(&(frame.len() as u32).to_be_bytes())
        .await
        .expect("len");
    writer.write_all(&frame).await.expect("frame");
    writer.flush().await.expect("flush");
}

fn status_of(bytes: &[u8]) -> u32 {
    let env = entity_wire::decode_envelope(bytes).expect("a decodable answer");
    entity_protocol::parse_execute_response(&env)
        .expect("an EXECUTE_RESPONSE")
        .status
}

/// ⛔ **A refused `authenticate`: the refusal, the responder's `CLOSE`, then a
/// drain that lasts to the initiator's `CLOSE`** (DRAFT 6 §4.2; P4-b's teeth).
#[tokio::test]
async fn a_refused_authenticate_drains_until_the_initiators_close() {
    let (client, srv) = transport::memory_transport_pair();
    let served = tokio::spawn(connection::handle_connection(srv, responder()));
    let mut dialed = entity_peer::session_link::dial_session(client)
        .await
        .expect("§4.0's exchange and the first frame");

    send(&mut dialed.writer, &authenticate(&[7u8; 32])).await;
    let refusal = read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE)
        .await
        .expect("the refusal is answered");
    assert_eq!(status_of(&refusal), 401, "§4.6 step 1's replay arm");
    assert!(
        read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE)
            .await
            .is_err(),
        "after the refusal, the responder's CLOSE: this direction reads as over"
    );

    // 128 KiB more behind the refusal, as P4-b writes it: the drain takes it.
    let more = vec![0x5Au8; 128 * 1024];
    tokio::time::timeout(Duration::from_secs(5), async {
        dialed
            .writer
            .write_all(&more)
            .await
            .expect("the drain reads");
        dialed.writer.flush().await.expect("flush");
    })
    .await
    .expect("the responder reads what is written behind its refusal");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !served.is_finished(),
        "DRAFT 6 §4.2: the drain ends at the initiator's CLOSE, the transport's end, a \
         message §4.0 ends a session on, the drain deadline or (e) — the responder ended \
         with none of them, closing on input unread (R-02f-1's reset)"
    );

    dialed
        .writer
        .send_close()
        .await
        .expect("the initiator's CLOSE");
    let ended = tokio::time::timeout(Duration::from_secs(5), served)
        .await
        .expect("the initiator's CLOSE ends the drain")
        .expect("the task");
    assert!(ended.is_err(), "a refused authenticate ends the session");
}

/// ⛔ **§4.10(g): an `authenticate` whose own bytes run past 64 KiB ends the
/// session with no byte; the same `authenticate` within it is answered.**
#[tokio::test]
async fn an_authenticate_past_g_is_ended_with_no_byte_and_its_control_is_answered() {
    for padded in [false, true] {
        let (client, srv) = transport::memory_transport_pair();
        let served = tokio::spawn(connection::handle_connection(srv, responder()));
        let mut dialed = entity_peer::session_link::dial_session(client)
            .await
            .expect("§4.0's exchange and the first frame");

        let mut auth = authenticate(&dialed.binding);
        if padded {
            let pad = entity_entity::Entity::new(
                "test/pad",
                entity_ecf::to_ecf(&entity_ecf::Value::Bytes(vec![0u8; 96 * 1024])),
            )
            .expect("pad");
            auth.included.insert(pad.content_hash, pad);
        }
        send(&mut dialed.writer, &auth).await;
        let read = tokio::time::timeout(
            Duration::from_secs(10),
            read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE),
        )
        .await
        .expect("the responder answers or ends");
        if padded {
            assert!(
                read.is_err(),
                "§4.10(g): 96 KiB of authenticate is past 64 KiB, so the session ends with \
                 no byte, whatever the frame — got a frame of {} bytes",
                read.map(|f| f.len()).unwrap_or(0)
            );
        } else {
            assert_eq!(
                status_of(&read.expect("the control is answered")),
                200,
                "the control: the same authenticate within (g) establishes, so the row \
                 above measures (g) and not the frame"
            );
        }
        drop(dialed);
        let _ = served.await;
    }
}

/// ⛔ **§4.10(f): a session whose initiator sends nothing after the responder's
/// first frame ends by the declared deadline, with no byte.**
#[tokio::test(start_paused = true)]
async fn a_silent_initiator_is_ended_by_f() {
    let (client, srv) = transport::memory_transport_pair();
    let served = tokio::spawn(connection::handle_connection(srv, responder()));
    let mut dialed = entity_peer::session_link::dial_session(client)
        .await
        .expect("§4.0's exchange and the first frame");

    let ended = tokio::time::timeout(
        entity_peer::preauth::PRE_AUTH_DECISION_DEADLINE + Duration::from_secs(1),
        served,
    )
    .await
    .expect("(f) ends a session that never authenticates")
    .expect("the task");
    let why = ended.expect_err("a session ended by (f) is not established");
    assert!(why.to_string().contains("4.10(f)"), "ended by (f): {why}");
    assert!(
        read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE)
            .await
            .is_err(),
        "with no byte"
    );
}

/// A transport writer that takes nothing once `stalled` is set: every write
/// stays pending, as a send to an initiator that never reads does once its
/// buffers are full. Over TCP a refusal and a `CLOSE` never fill one, so a row
/// on loopback would pass with the bug present (go `-03-a` §1).
struct Stalling {
    inner: Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
    stalled: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl tokio::io::AsyncWrite for Stalling {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.stalled.load(std::sync::atomic::Ordering::SeqCst) {
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.stalled.load(std::sync::atomic::Ordering::SeqCst) {
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.stalled.load(std::sync::atomic::Ordering::SeqCst) {
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// ⛔ **A refused session ends within the declared deadline when its initiator
/// never reads** (0.8.4 §4.2: *"the refusal's write and the `CLOSE`'s
/// included"*; go `-03-a` R-03a-1). The refusal was written with no timer
/// before `REFUSAL_DRAIN_DEADLINE` started, so this session was held forever.
#[tokio::test(start_paused = true)]
async fn a_refused_session_ends_when_the_initiator_never_reads() {
    let (client, mut srv) = transport::memory_transport_pair();
    let stalled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    srv.writer = Box::new(Stalling {
        inner: srv.writer,
        stalled: stalled.clone(),
    });
    let served = tokio::spawn(connection::handle_connection(srv, responder()));
    let mut dialed = entity_peer::session_link::dial_session(client)
        .await
        .expect("§4.0's exchange and the first frame");

    // From here the responder can write nothing: its refusal blocks.
    stalled.store(true, std::sync::atomic::Ordering::SeqCst);
    send(&mut dialed.writer, &authenticate(&[7u8; 32])).await;

    let ended = tokio::time::timeout(
        entity_peer::preauth::REFUSAL_DRAIN_DEADLINE + Duration::from_secs(1),
        served,
    )
    .await
    .expect(
        "0.8.4 §4.2: a refused session ends within the declared deadline, the refusal's \
         write included — it was still open with the refusal's write blocked",
    )
    .expect("the task");
    assert!(ended.is_err(), "a refused authenticate ends the session");
    drop(dialed);
}

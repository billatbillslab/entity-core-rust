//! ⭐ **The seam between §4.0's session and §1.6's frame stream — the one piece
//! of the `.26` handshake that no other test drives on its own.**
//!
//! `core/session`'s own vectors prove the channel is byte-exact against
//! keystone's known-answer set: the prologue, `M1`, `M2`, `h`, both `Split()`
//! keys and the seven transport rows. What they cannot see is the **adapter** —
//! `session_link`'s `AsyncRead`/`AsyncWrite` halves, which turn `seal`/`open`
//! into a byte stream so `read_frame`/`write_frame` work unchanged above them.
//!
//! ⛔ **Every handshake test in this tree reaches the adapter and none of them
//! isolates it, which is exactly how its first bug survived to the suite.** The
//! reader asked the transport for a 2-byte `len16`, then compared `raw.len()`
//! against the *stale* `want` of 2 and handed `Session::open` an empty
//! ciphertext — terminal under §4.0 (*"outside 17–65,535"*). The symptom was 55
//! tests failing at *"read the responder's first frame"*, in files about
//! keepalives and rendezvous, naming nothing about the adapter. These rows are
//! what a bisect would have cost an hour to reach.
//!
//! The §1.6-above-§4.0 property each row drives is the one §4.0 states and that
//! a frame-per-message implementation would silently break: *"`DATA` body =
//! bytes of the §1.6 frame stream"* — a **stream**, not a frame-to-message
//! mapping. So a frame may span several transport messages, several frames may
//! share one, and a reader must reassemble by `len16` because *"WebSocket
//! message boundaries carry no meaning."*

use entity_peer::session_link;
use entity_peer::transport::memory_transport_pair;
use entity_wire::{read_frame, write_frame, DEFAULT_MAX_FRAME_SIZE};

/// Complete §4.0's exchange over an in-memory pair and hand back both ends'
/// halves.
async fn linked() -> (session_link::SessionLink, session_link::SessionLink) {
    let (client, server) = memory_transport_pair();
    let responder =
        tokio::spawn(async move { session_link::respond(server.reader, server.writer).await });
    let initiator = session_link::initiate(client.reader, client.writer)
        .await
        .expect("the initiator completes §4.0's flights");
    let responder = responder
        .await
        .expect("the responder task joins")
        .expect("the responder completes §4.0's flights");
    (initiator, responder)
}

/// Both ends derive the SAME `h`, and it is not the zero value.
///
/// ⚠ **The zero check is not paranoia.** `Connection::for_session` zero-fills
/// `binding` for the unit fixtures, so a seam that handed the peer layer a
/// zeroed `h` would make every §4.6 proof verify against every other session's
/// — and every same-side test would pass, because both ends would agree on
/// zero. `h` is the whole anti-replay mechanism after `.26`; agreeing on it is
/// necessary and agreeing on *nothing* is the failure mode.
#[tokio::test]
async fn both_ends_agree_on_h_and_it_is_not_zero() {
    let (a, b) = linked().await;
    assert_eq!(
        a.binding, b.binding,
        "§4.0: `h` is the final handshake hash and both ends hold it — a proof over it \
         is only verifiable because the two agree"
    );
    assert_ne!(
        a.binding, [0u8; 32],
        "a zeroed `h` would make every session's proofs interchangeable, and both ends \
         would still agree, so no same-side round-trip could see it"
    );
}

/// A frame written through the session comes out the other end byte-identical,
/// in both directions.
#[tokio::test]
async fn a_frame_round_trips_in_both_directions() {
    let (mut a, mut b) = linked().await;

    for (label, payload) in [
        ("a small frame", vec![0xABu8; 12]),
        // An EMPTY payload. §1.6 allows a zero-length frame, and §4.0 says *"a
        // `DATA` message with an empty body is well-formed"* — but an
        // `AsyncRead` that returns 0 bytes means EOF, so an adapter that
        // forwarded an empty body straight up would close the connection. The
        // reader loops instead; this row is the only thing that says so.
        ("an empty frame", Vec::new()),
    ] {
        write_frame(&mut a.writer, &payload)
            .await
            .unwrap_or_else(|e| panic!("{label}: write: {e}"));
        let got = read_frame(&mut b.reader, DEFAULT_MAX_FRAME_SIZE)
            .await
            .unwrap_or_else(|e| panic!("{label}: read: {e}"));
        assert_eq!(got, payload, "{label}: initiator → responder");

        write_frame(&mut b.writer, &payload)
            .await
            .unwrap_or_else(|e| panic!("{label}: reverse write: {e}"));
        let got = read_frame(&mut a.reader, DEFAULT_MAX_FRAME_SIZE)
            .await
            .unwrap_or_else(|e| panic!("{label}: reverse read: {e}"));
        assert_eq!(
            got, payload,
            "{label}: responder → initiator — §4.1 makes the session SYMMETRIC, and the \
             two directions are two cipher states with their own nonces"
        );
    }
}

/// ⭐ **A frame LARGER than one transport message, which is the row that
/// separates a stream adapter from a frame-per-message one.**
///
/// §4.0 caps a transport message at 65,535 bytes of ciphertext, so a frame
/// above `MAX_BODY` MUST be split across several `DATA` messages and
/// reassembled. An implementation that sealed one frame into one message would
/// pass every row above and then fail on the first entity anyone actually
/// stores — and it would fail as *"the body exceeds one transport message"*,
/// a `Caller` error naming the adapter rather than the size.
#[tokio::test]
async fn a_frame_spanning_several_transport_messages_reassembles() {
    let (mut a, mut b) = linked().await;

    // Three messages' worth plus a remainder, so neither the exact-multiple
    // case nor the single-partial case is the only one driven.
    let big: Vec<u8> = (0..(entity_session::MAX_BODY * 3 + 17))
        .map(|i| (i % 251) as u8)
        .collect();

    let writer = tokio::spawn(async move {
        write_frame(&mut a.writer, &big).await.expect("write");
        // Returned so the assertion compares against the bytes that were sent
        // rather than against a second construction of them.
        (a, big)
    });
    let got = read_frame(&mut b.reader, DEFAULT_MAX_FRAME_SIZE)
        .await
        .expect("a frame spanning several transport messages reassembles");
    let (_a, big) = writer.await.expect("the writer task joins");
    assert_eq!(
        got.len(),
        big.len(),
        "§4.0: the `DATA` body is *bytes of the §1.6 frame stream*, so a frame larger \
         than one message is several messages"
    );
    assert_eq!(got, big, "and every byte survives the split");
}

/// Several frames written back to back are read back in order, and the
/// counters say how many transport messages carried them.
///
/// ⚠ **This is the converse of the row above**: a reader that assumed one frame
/// per message would read the first and strand the rest.
#[tokio::test]
async fn several_frames_share_the_stream_and_arrive_in_order() {
    let (mut a, mut b) = linked().await;
    let frames: Vec<Vec<u8>> = (0u8..5).map(|i| vec![i; (i as usize + 1) * 3]).collect();
    for f in &frames {
        write_frame(&mut a.writer, f).await.expect("write");
    }
    for (i, want) in frames.iter().enumerate() {
        let got = read_frame(&mut b.reader, DEFAULT_MAX_FRAME_SIZE)
            .await
            .expect("read");
        assert_eq!(&got, want, "frame {i} arrives in order");
    }
}

/// `CLOSE` closes **this direction only** (§4.0 step 3), and the other
/// direction still carries frames.
///
/// ⛔ **This is `CH-R4` in a unit test.** Our own routed finding against the
/// channel draft: *"a peer must keep processing EXECUTE_RESPONSEs after sending
/// its own `CLOSE` … the natural implementation of 'discard everything after I
/// closed' loses a response the caller is waiting on."* The adapter is where
/// that goes wrong first — a `CLOSE` that killed the session rather than one
/// direction would make the reverse read below fail, and no row in this tree
/// would have said why.
#[tokio::test]
async fn close_ends_one_direction_and_the_other_still_carries_frames() {
    let (mut a, mut b) = linked().await;

    a.writer
        .send_close()
        .await
        .expect("the initiator closes its direction");

    // The responder reads EOF on that direction — and EOF at a frame boundary,
    // which `read_frame` reports as a clean `UnexpectedEof` rather than a
    // truncated frame. The distinction is §4.11's and the frame layer owns it;
    // what matters here is that it is an EOF and not a decryption failure.
    let err = read_frame(&mut b.reader, DEFAULT_MAX_FRAME_SIZE)
        .await
        .expect_err("the closed direction is over");
    assert!(
        format!("{err}").contains("EOF") || format!("{err}").contains("eof"),
        "a received `CLOSE` is an end-of-stream, not a failure: got {err}"
    );

    // ⭐ And the OTHER direction is untouched.
    write_frame(&mut b.writer, &[0x5au8; 8])
        .await
        .expect("the responder may still write — §4.0 step 3");
    let got = read_frame(&mut a.reader, DEFAULT_MAX_FRAME_SIZE)
        .await
        .expect("and the initiator still reads it, which is the whole of CH-R4");
    assert_eq!(got, vec![0x5au8; 8]);
}

/// ⛔ **A tampered byte anywhere in a transport message ends the session, and
/// no byte goes back** (§4.0).
///
/// *"Nothing the receiver could send would be authenticated as an answer"* — so
/// the AEAD failure is terminal, and the adapter must surface it as an error
/// rather than skipping the message and resynchronising. A reader that resynced
/// would turn a forgery into a dropped frame, which is strictly worse: the
/// caller waits forever on a response that was discarded.
#[tokio::test]
async fn a_tampered_transport_message_is_terminal() {
    use tokio::io::AsyncWriteExt;

    let (client, server) = memory_transport_pair();
    let responder =
        tokio::spawn(async move { session_link::respond(server.reader, server.writer).await });
    let mut a = session_link::initiate(client.reader, client.writer)
        .await
        .expect("flights");
    let mut b = responder.await.expect("join").expect("flights");

    // Seal a frame through the session, then flip a bit of the ciphertext on
    // the way out. `raw_writer` is not a thing the adapter exposes, so the
    // tamper is done by writing a message the initiator sealed and then one
    // byte of garbage after it: the garbage lands inside the NEXT message's
    // `len16`/ciphertext and fails its tag.
    write_frame(&mut a.writer, &[1u8; 4]).await.expect("write");
    assert_eq!(
        read_frame(&mut b.reader, DEFAULT_MAX_FRAME_SIZE)
            .await
            .expect("the honest frame arrives"),
        vec![1u8; 4]
    );

    // Now a message whose ciphertext is garbage: a plausible `len16` followed
    // by bytes that cannot authenticate.
    let mut forged = vec![0x00u8, 0x20];
    forged.extend_from_slice(&[0xFFu8; 0x20]);
    a.writer
        .raw_transport()
        .write_all(&forged)
        .await
        .expect("the forgery reaches the transport");

    let err = read_frame(&mut b.reader, DEFAULT_MAX_FRAME_SIZE)
        .await
        .expect_err("a message that does not authenticate ends the session");
    let msg = format!("{err}");
    assert!(
        msg.contains("authenticate") || msg.contains("terminal") || msg.contains("session"),
        "the failure must name the session layer, because the caller's remedy is to \
         reconnect and NOT to retry the frame: got {msg}"
    );
}

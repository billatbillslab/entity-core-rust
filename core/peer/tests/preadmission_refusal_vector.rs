//! ⛔ **`CORE-PREADMISSION-REFUSAL-1` — a refused frame is ANSWERED, not
//! dropped and not bare-closed** (`ENTITY-CORE-PROTOCOL` §4.11, `0.8.2.25`),
//! **over a socket**.
//!
//! # What §4.11 is, and why it is one section rather than five
//!
//! A **pre-admission refusal** is the refusal of an inbound frame *before it
//! becomes an admitted request*. §4.9(c)'s deliver-or-signal rule is scoped to
//! *"every request the peer admits"* and therefore reaches none of them, which
//! is why the obligation is stated separately:
//!
//! > A peer that refuses a frame pre-admission **MUST** put a coded
//! > EXECUTE_RESPONSE on the wire — correlated by `request_id` where the id is
//! > available, otherwise a **best-effort coded frame** carrying no correlation.
//! > **Whether the peer closes afterwards is its own choice.**
//!
//! The class had **five homes at four strengths** before `0.8.2.25` — §4.6
//! forbidding the bare close, §5.2a forbidding the drop *and* the close,
//! §4.10(a) permitting the close, §3.3 **requiring** it with no coded frame at
//! all, and the framing arm stated nowhere. Three implementations produced three
//! different caller-observable answers to one input, and **ours was the silent
//! one**: `connection.rs` logged a warning and `continue`d, so a malformed frame
//! got no response and no close and the caller blocked to its own §6.11(c)
//! deadline. §4.11 makes the drop and the bare close **two distinct
//! non-conformances**, and names the drop the weaker of the two precisely
//! because nothing surfaces it.
//!
//! # ⭐ Why every row here crosses a socket
//!
//! Because there is nothing else to test. Every arm is a property of the
//! **frame-read loop** — what the peer does with bytes that never become a
//! request — and no in-process `HandlerContext` exists at the point where it
//! happens. An in-tree row here is not a weaker vector, it is not a vector at
//! all. That is also why arm (c) and arm (a)'s truncated form are driven
//! **pre-handshake**: a forged length prefix cannot be sent through any endpoint
//! API, so the rows that need one write raw bytes at a `memory_transport_pair`
//! as the first thing the connection ever sees.
//!
//! # The four dispositions, and why the split is where it is
//!
//! | arm | input | answer | connection |
//! |---|---|---|---|
//! | (a) framing | a WHOLE frame whose payload is not an envelope | `400 invalid_request` | **survives** |
//! | (a') truncated | a length prefix whose payload never arrives | `400 invalid_request` | closes |
//! | (b) root type | a well-formed envelope rooted at a third type | `400 invalid_request` | **survives** |
//! | (c) oversize | a length prefix past `DEFAULT_MAX_FRAME_SIZE` | `413 payload_too_large` | closes |
//!
//! **The close is not a style choice and it is not §4.11's `[MUST]` either — it
//! tracks whether the STREAM is still synchronized.** (a) and (b) read a whole
//! frame, so the next read lands on a real boundary and there is nothing to
//! resynchronize by closing; (a') and (c) consumed a prefix whose payload was
//! never taken off the wire, so the next read would land mid-frame. Getting this
//! backwards in either direction is a defect: close on (a)/(b) and you spend
//! every admitted in-flight request on the multiplexed connection (arm (f));
//! continue on (a')/(c) and the peer reinterprets the tail of one frame as the
//! head of the next.
//!
//! # ⚠ The code belongs to the CAUSE, not to the class
//!
//! §4.11 is explicit that one code for the class *"would answer an honest caller
//! under the wrong reason and send them to the wrong layer"*, and the four
//! remedies really are different: `413` says shrink the payload, `400
//! invalid_request` says fix the bytes, `400 hash_mismatch` says re-key the
//! `included` map, `401` says re-authenticate. So **row (c) asserting `413` is
//! not decoration** — it is the row that fails a peer which answers the right
//! *class* under one blanket code. `400 non_canonical_ecf` is ruled out on the
//! framing arm for the same reason: `ENTITY-CBOR-ENCODING` §6.3 defines that
//! code for CBOR **tag-policy** violations, and *"your bytes are truncated"* is
//! not *"re-encode without the tag."*
//!
//! ⚠ **Pre-`0.8.2.26` that was stated as a flat prohibition and it was too
//! wide.** §4.11's framing row read *"un-parseable, truncated or
//! **non-canonical** CBOR"*, so a tag on a data field satisfied that row and
//! §6.3's MUST **simultaneously and incompatibly** — it is non-canonical, it is
//! detected at decode, and it never becomes an Envelope. `.26`'s `DR-3`
//! partitions them instead of ranking them: bytes that **do not decode at all**
//! are the framing arm, bytes that **do decode and carry a forbidden tag** are
//! §6.3's, and the second is a pre-admission refusal owing the frame obligation
//! like any other member (arm (5a), the last two rows in this file). The
//! original sentence survives for the sub-case it was always true of — the
//! truncated one — and the rows below assert it there.
//!
//! Every assertion reads the decoded **`code` key**, never a substring of the
//! body — a code is `(status, field, spelling)` and a byte scan measures only
//! the last.
//!
//! # Mutations RUN, and which rows reddened
//!
//! Eight mutations, each **run** and each recorded by the rows it reddened —
//! not by "verified", which is indistinguishable from a mutation nobody
//! executed. `(hs)` is the handshake emission site, `(est)` the message loop's.
//!
//! | # | mutation | rows reddened |
//! |---|---|---|
//! | 1 | restore the silent `continue` on the decode arm | (a) framing · (f) in-flight |
//! | 2 | restore the bare `Err` on the **message loop's** read arm | (c) est · (a') est |
//! | 3 | delete the wrong-root-type gate | (b) |
//! | 4 | `preadmission_disposition` → one blanket `400 invalid_request` | (c) hs · (c) est |
//! | 5 | framing arm `continue` → `return` (close on refusal) | (a) framing · (f) in-flight |
//! | 6 | `is_clean_eof` widened to any `UnexpectedEof` | (a') hs |
//! | 7 | `is_clean_eof` → `false` | clean-disconnect control |
//! | 8 | `read_frame` drops the phase distinction (truncation → plain EOF) | (a') hs · (a') est |
//!
//! # ⭐ Two of these were written down WRONG before they were run, and the
//! corrections are the useful part
//!
//! **Mutation 2 was the finding.** It was predicted to redden the oversize and
//! truncated rows. It reddened **nothing at all** against the original six-row
//! file — because those rows drive the *handshake* frame reads, and the
//! `(status, code)` table is shared between the two sites while the **emission
//! is not**. `write_preadmission_refusal` and `send_preadmission_refusal` are
//! different code on different socket halves, and restoring the exact
//! pre-`0.8.2.25` bare close on the message loop left a green suite. That is
//! what the tapping proxy above exists for, and it is this repo's own rule
//! arriving from the other direction: *a rule satisfiable at two sites needs a
//! mutation per site, and a site whose mutation reddens nothing owes a row that
//! observes it directly.*
//!
//! **Mutation 1 was predicted to leave the in-flight row green.** It does not,
//! and the reason is worth keeping rather than tidying away: the arm-(f) row
//! asserts *both* that the refusal is answered and that the admitted request
//! survives, so an answer-side mutation reddens it too. Mutations 1 and 5 are
//! therefore **not** disjoint from each other — 5 is the survival mutation and 1
//! is the answer mutation, and both rows carry both assertions. What is disjoint
//! is the partition by **arm**: {1,5} → the framing/in-flight pair, {3} → root
//! type, {4} → the per-cause code table, {2,6,7,8} → the read-phase arms. No
//! single mutation reddens across those groups, which is what separates *this
//! peer answers the class* from *this peer answers one member of it*.
//!
//! Two greens that are worth naming rather than reading as slack. The
//! blanket-code mutation (4) leaves (a), (a') and (b) green **because
//! `invalid_request` genuinely is their code** — only the oversize arm can tell
//! a per-cause table from a per-class one, which is why that row has to exist
//! even though `413` was already a MUST before `0.8.2.25`. And the root-type
//! mutation (3) leaves (a) green because a third-typed root *decodes perfectly*:
//! the two guards refuse disjoint inputs, so neither can ever witness the other.

use std::sync::Arc;

use entity_peer::{connection, remote, transport, PeerBuilder, PeerShared};
use entity_wire::{decode_envelope, encode_envelope, read_frame, DEFAULT_MAX_FRAME_SIZE};

/// A refusal as the caller sees it: the status and the decoded `code` key.
#[derive(Debug, PartialEq, Eq)]
struct Coded {
    status: u32,
    code: String,
}

fn coded_from_response(resp: &entity_protocol::ParsedResponse) -> Coded {
    let val: ciborium::Value =
        ciborium::from_reader(resp.result.data.as_slice()).unwrap_or(ciborium::Value::Null);
    Coded {
        status: resp.status,
        code: val
            .as_map()
            .and_then(|m: &Vec<(ciborium::Value, ciborium::Value)>| {
                m.iter().find(|(k, _)| k.as_text() == Some("code"))
            })
            .and_then(|(_, v)| v.as_text())
            .unwrap_or_default()
            .to_string(),
    }
}

fn server() -> (Arc<PeerShared>, String) {
    let peer = PeerBuilder::new()
        .identity_keypair(entity_crypto::IdentityKeypair::Ed25519(
            entity_crypto::Keypair::from_seed([0xA1u8; 32]),
        ))
        .build()
        .expect("server builds");
    let pid = peer.peer_id().to_string();
    let shared = peer.shared();
    peer.start_engines(&shared);
    (shared, pid)
}

// ---------------------------------------------------------------------------
// Group A — raw bytes, pre-establishment (INSIDE the §4.0 session)
// ---------------------------------------------------------------------------
//
// ⛔ **`0.8.3.26` MOVED THIS WHOLE SURFACE AND THE MOVE IS THE INTERESTING PART
// `[MUST]` (§4.0).** *"Every connection begins with a key exchange, and nothing
// crosses it in the clear … There is no plaintext mode."* So a §1.6 frame is no
// longer the first thing a connection carries — flight 1 is — and the bytes
// these rows forge cannot reach `read_frame` from outside the session at all.
//
// ⭐ **The consequence is a security property, not a test problem: a party that
// cannot complete the key exchange can no longer forge a frame.** The forged
// length prefix every row below depends on now requires the session keys, which
// means an authenticated peer. §4.11's refusal surface is *inside* §4.0, and
// what sits outside it is §4.0's own disposition — *"a malformed flight 1 … is
// closed with no byte"* — which `offer_at_the_first_byte_is_not_a_frame` drives.
//
// ⚠ **This is also why the Group A2 TAP is gone.** It was a byte-level
// man-in-the-middle between a real dialer and a real acceptor, and it worked
// because the frame layer was on the wire. It is now under an AEAD: the tap can
// neither read a frame the acceptor sent nor inject one it would accept. The
// replacement is the dialer's **own** `SessionWriter`, which is the only thing
// that can seal arbitrary bytes — and that is the honest shape, because it is
// also the only thing an attacker could be.

/// Complete §4.0's exchange against a fresh acceptor and hand back the session
/// halves plus the server task.
///
/// ⚠ **Every read in these rows is under an explicit timeout.** A row here that
/// hangs is worse than one that fails: the first draft of this file's `.26` port
/// left the tap's frame-level reader in place, `perform_connect` never
/// completed, and `cargo test` sat forever with two rows printing *"has been
/// running for over 60 seconds"* — a wedged container rather than a red row.
async fn dialed_session(
    shared: Arc<PeerShared>,
) -> (
    entity_peer::session_link::DialedSession,
    tokio::task::JoinHandle<()>,
) {
    let (client, srv) = transport::memory_transport_pair();
    let handshake = tokio::spawn(async move {
        // Returns Err after writing the refusal on every row here — the
        // connection closes, which §4.11 leaves to the peer and which is not
        // what these rows measure.
        let _ = connection::handle_connection(srv, shared).await;
    });
    let dialed = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        entity_peer::session_link::dial_session(client),
    )
    .await
    .expect("§4.0's exchange completes")
    .expect("§4.0's exchange and §4.1's first frame");
    (dialed, handshake)
}

/// Read one answer from the session, or `None` for a silent drop / bare close.
///
/// §4.11 makes those two distinct non-conformances; both are `None` here because
/// both leave the caller with nothing to act on, and each row says which it got
/// from its own message.
async fn answer_within(
    dialed: &mut entity_peer::session_link::DialedSession,
    secs: u64,
) -> Option<Coded> {
    let env = answer_envelope_within(dialed, secs).await?;
    let resp = entity_protocol::parse_execute_response(&env)
        .expect("the refusal is an EXECUTE_RESPONSE (§4.11's emission shape)");
    Some(coded_from_response(&resp))
}

/// [`answer_within`] before the response is parsed — the whole envelope, for a
/// row that needs what rides in `included` (the handshake's grant) rather than
/// just the `(status, code)` pair.
///
/// ⚠ **`decode_envelope` here is the CLOSED decoder, which is deliberate**: a
/// response whose wrapper is not §3.1's shape is one a caller discards (F121),
/// so a peer of ours emitting one should redden a row rather than be tolerated
/// by the harness that reads it.
async fn answer_envelope_within(
    dialed: &mut entity_peer::session_link::DialedSession,
    secs: u64,
) -> Option<entity_entity::Envelope> {
    let answered = tokio::time::timeout(
        std::time::Duration::from_secs(secs),
        read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE),
    )
    .await;
    let frame = match answered {
        Err(_) | Ok(Err(_)) => return None,
        Ok(Ok(f)) => f,
    };
    Some(decode_envelope(&frame).expect("the refusal is a decodable envelope"))
}

/// Write `bytes` verbatim as the first thing the SESSION ever carries, then read
/// whatever the peer answers — the **handshake-site** emission, at the
/// `authenticate` read.
///
/// **Raw, deliberately.** These rows forge a length *prefix*, which no endpoint
/// API can express — `dispatch_raw` frames what it is handed, so a caller using
/// it can never produce the input arm (c) is about. This is the raw-frame
/// injection `entity-core-go` records as owed by their validate harness; it
/// exists here, and after `.26` it requires the session keys to perform.
async fn raw_in_session(bytes: Vec<u8>, shared: Arc<PeerShared>) -> Option<Coded> {
    use tokio::io::AsyncWriteExt as _;
    let (mut dialed, handshake) = dialed_session(shared).await;
    dialed
        .writer
        .write_all(&bytes)
        .await
        .expect("the dialer can write on its own session");
    dialed.writer.flush().await.expect("flush");
    let got = answer_within(&mut dialed, 5).await;
    handshake.abort();
    got
}

/// ⭐ **§4.0 at the transport's FIRST BYTE — the row that replaced Group A's
/// premise, and `CH-R6` from the other side.**
///
/// A forged §1.6 length prefix is what every row below sends *inside* the
/// session. Sent *outside* it, as flight 1, it is not an `"ECS" 0x01` stream,
/// and §4.0's disposition is absolute: *"A malformed flight 1 — wrong prefix … —
/// is closed with no byte."*
///
/// ⚠ **No frame comes back, and that is conformant here while being a
/// non-conformance three lines down.** The difference is whether a key exists:
/// §4.6's status boundary requires a coded refusal *before* the close because
/// *"a bare close is indistinguishable from a network fault"* — but flight 1 is
/// pre-everything, and *"there is no key under which an answer could be
/// authenticated."* This row and `a_truncated_frame_is_answered_400_invalid_request`
/// send nearly the same bytes to opposite dispositions, which is why both exist.
///
/// ⭐ This is also our own `CH-R6` measured from the responder's side: we told go
/// and keystone that `"ECS" 0x01` at a pre-session listener reads as a
/// 1,162,040,065-byte length and is refused `FrameTooLarge` before the
/// allocation. The symmetric hazard — a §1.6 frame at a session listener — is
/// this row, and it must not allocate either.
#[tokio::test]
async fn offer_at_the_first_byte_is_not_a_frame() {
    use tokio::io::AsyncWriteExt as _;
    let (shared, _pid) = server();
    let (mut client, srv) = transport::memory_transport_pair();
    let handshake = tokio::spawn(async move {
        let _ = connection::handle_connection(srv, shared).await;
    });

    // A 32 MiB length prefix and four bytes — Group A's oversize fixture,
    // offered as flight 1.
    let mut bytes = (32u32 * 1024 * 1024).to_be_bytes().to_vec();
    bytes.extend_from_slice(b"\x00\x00\x00\x00");
    client.writer.write_all(&bytes).await.expect("write");
    client.writer.flush().await.expect("flush");
    client.writer.shutdown().await.expect("half-close");

    let answered = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        read_frame(&mut client.reader, DEFAULT_MAX_FRAME_SIZE),
    )
    .await;
    handshake.abort();
    assert!(
        !matches!(answered, Ok(Ok(_))),
        "§4.0: a malformed flight 1 is CLOSED WITH NO BYTE — there is no key under \
         which an answer could be authenticated, so a peer that answers here is \
         emitting an unauthenticated frame at a stream that is not this protocol"
    );
}

/// Arm (c) — an oversize frame is `413 payload_too_large`, coded, before the
/// close (§4.10(a) + §4.11).
///
/// The prefix claims 32 MiB against `DEFAULT_MAX_FRAME_SIZE`'s 16 MiB and the
/// body is four bytes: the whole point of §4.10(a) is that the refusal happens
/// **at the length prefix**, before anything is buffered, so a fixture that
/// actually sent 32 MiB would be testing a different sentence (and allocating
/// 32 MiB to do it).
///
/// ⭐ **This is the row that holds the per-cause table honest.** Every other arm
/// in this file answers `400 invalid_request`, so a peer that collapsed §4.11
/// into a single class-wide code would pass all of them. Only this row fails.
#[tokio::test]
async fn an_oversize_frame_is_answered_413_before_the_close() {
    let (shared, _pid) = server();
    let mut bytes = (32u32 * 1024 * 1024).to_be_bytes().to_vec();
    bytes.extend_from_slice(b"\x00\x00\x00\x00");

    let got = raw_in_session(bytes, shared).await.expect(
        "§4.11: an oversize frame MUST be answered with a coded frame. Nothing \
         came back, which is the bare close this peer shipped until 0.8.2.25 — \
         indistinguishable to the caller from a network fault, and the two \
         remedies are opposite",
    );
    assert_eq!(
        got,
        Coded {
            status: 413,
            code: "payload_too_large".to_string()
        },
        "§4.10(a) names this code, and §4.11 requires it rather than the \
         class's generic one: `413` tells the caller to shrink the payload, \
         which is a different instruction from `400 invalid_request`'s fix \
         your bytes"
    );
}

/// Arm (a') — a frame that starts and does not finish is `400 invalid_request`,
/// coded, before the close.
///
/// ⚠ **The fixture's second half is load-bearing: the write half must be
/// DROPPED.** Without it the server's payload read simply pends, nothing is
/// refused, and the row would time out against a perfectly conformant peer. The
/// input this arm is about is *EOF part-way through a frame*, not *a slow
/// sender* — §4.10's own text keeps those apart, and the §6.11(c) deadline is
/// what answers the second.
///
/// ⭐ **And this row is why `read_frame` had to change.** `read_exact` reports
/// "the peer hung up between frames" and "the peer sent three bytes and
/// vanished" as the same `UnexpectedEof`, so the phase — the only thing that
/// distinguishes an ordinary disconnect from a §4.11 member — is unavailable to
/// the caller. The clean-disconnect control below is the other half of that
/// claim.
///
/// ⚠ **The EOF is now delivered by dropping the SESSION, not by half-closing a
/// socket**, and the two are not interchangeable: the session's reader reports
/// transport EOF as a read of zero bytes (§4.0 step 4's *truncated* transport),
/// which is what `read_frame` then sees mid-payload.
#[tokio::test]
async fn a_truncated_frame_is_answered_400_invalid_request() {
    use tokio::io::AsyncWriteExt as _;
    let (shared, _pid) = server();
    let (mut dialed, handshake) = dialed_session(shared).await;

    let mut bytes = 64u32.to_be_bytes().to_vec();
    bytes.extend_from_slice(b"only ten b");
    dialed
        .writer
        .write_all(&bytes)
        .await
        .expect("partial frame");
    dialed.writer.flush().await.expect("flush");

    // EOF mid-frame — the input this arm exists for. ⚠ **`send_close`, not a
    // bare drop.** §4.0 step 3's `CLOSE` ends this direction and the acceptor
    // reads it as end-of-stream mid-payload; dropping the writer while the
    // reader half is still alive signals nothing, which is the same trap the
    // pre-`.26` fixture documented one layer down (`tokio::io::split` keeps the
    // duplex alive through the other half).
    dialed
        .writer
        .send_close()
        .await
        .expect("close this direction");

    let got = answer_within(&mut dialed, 5)
        .await
        .expect("§4.11: a truncated frame MUST be answered, not silently dropped or bare-closed");
    handshake.abort();

    assert_eq!(
        got,
        Coded {
            status: 400,
            code: "invalid_request".to_string()
        },
        "§4.11's framing row: truncated bytes are `invalid_request`. NOT \
         `non_canonical_ecf` — that is `ENTITY-CBOR-ENCODING` §6.3's code for a \
         tag on a data field, which `0.8.2.26` `DR-3` partitions away from this \
         arm rather than merely forbidding here (see the arm-(5a) rows at the \
         end of this file) — and NOT `413`, which would send the caller to \
         shrink a payload that was the right size"
    );
}

/// ⚠ **CONTROL for the arm above, and it is the one that could not be written
/// before `read_frame` learned the difference.**
///
/// A caller that completes the session and closes its direction **at a frame
/// boundary** owes nothing — it is an ordinary disconnect, not a refusal — and a
/// peer that answers it is emitting a `400` at a socket that is already gone and
/// calling a normal client lifecycle a protocol violation.
///
/// Without this row the truncated arm is satisfiable by *"answer `400` on any
/// `UnexpectedEof`"*, which is one character of diff away and wrong. Verified by
/// running exactly that mutation: widening `is_clean_eof` to match any
/// `UnexpectedEof` leaves the truncated row **green** and reddens nothing, while
/// narrowing it to `false` reddens **this** row alone.
#[tokio::test]
async fn a_clean_disconnect_at_a_frame_boundary_is_not_a_refusal() {
    let (shared, _pid) = server();
    let (mut dialed, handshake) = dialed_session(shared).await;

    // §4.0 step 3 with nothing sent on this direction — a clean boundary.
    dialed
        .writer
        .send_close()
        .await
        .expect("clean close of this direction");

    let spoke = answer_within(&mut dialed, 2).await.is_some();
    handshake.abort();
    assert!(
        !spoke,
        "a peer that completes the session and leaves without sending a frame has \
         refused nothing; §4.11 is about frames this peer REFUSES, and answering an \
         ordinary disconnect makes every client lifecycle look like a protocol \
         violation"
    );
}

// ---------------------------------------------------------------------------
// Group A2 — raw bytes on an ESTABLISHED session
// ---------------------------------------------------------------------------
//
// ⭐ **Two emission sites, and this is still the second one.** The oversize and
// truncated arms have two in this tree: `write_preadmission_refusal` at the
// handshake's `authenticate` read (Group A), and `send_preadmission_refusal`
// through the serial writer channel in the message loop (here). They share
// `preadmission_disposition` — so the `(status, code)` table is measured once
// and covers both — but the *emission* is different code on a different socket
// half at a different point in the connection's life.
//
// ⛔ **Found by a mutation rather than by review, and the property survives
// `.26`:** restoring the bare `Err` on the message loop's read arm — the exact
// pre-`0.8.2.25` behaviour, the bare close §4.11 names as a non-conformance —
// left every Group A row green. The site was unobserved, and a green suite said
// otherwise.
//
// ⚠ **The TAP is gone and the injector is the dialer's own session.** See Group
// A's header: a byte-level MITM cannot reach the frame layer through an AEAD.
// What replaced it is strictly closer to the threat model — the only party that
// can forge a frame on a `.26` connection is one that completed the exchange.

/// Stand a real acceptor up, complete the handshake honestly, and hand back the
/// session halves — ready for arbitrary bytes.
async fn established_session() -> (
    entity_peer::session_link::DialedSession,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::AsyncWriteExt as _;
    let (shared, _pid) = server();
    let (mut dialed, handshake) = dialed_session(shared).await;

    let client =
        entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0xA4u8; 32]));
    let auth = entity_protocol::build_authenticate_envelope(
        &client,
        &dialed.binding,
        &entity_protocol::default_advertised_protocols(),
        &entity_protocol::default_advertised_hash_formats(entity_hash::HASH_ALGORITHM_SHA256),
        &entity_protocol::default_advertised_key_types(),
        entity_protocol::channel::CHANNEL_ECS,
    )
    .expect("authenticate");
    let frame = entity_wire::encode_envelope(&auth);
    dialed
        .writer
        .write_all(&(frame.len() as u32).to_be_bytes())
        .await
        .expect("len");
    dialed.writer.write_all(&frame).await.expect("authenticate");
    dialed.writer.flush().await.expect("flush");

    let got = answer_within(&mut dialed, 10)
        .await
        .expect("the handshake completes honestly — every row below is post-establishment");
    assert_eq!(
        got.status, 200,
        "a genuine handshake, end to end: these rows measure the MESSAGE LOOP's \
         emission site and a failed authenticate would put them back on the \
         handshake site, which Group A already covers"
    );
    (dialed, handshake)
}

/// Arm (c) **on an established session** — `413 payload_too_large`, coded,
/// through the message loop rather than the handshake.
///
/// ⚠ **This row and its Group A twin are two sites, not one row driven twice.**
/// `preadmission_disposition` is shared, so the code table is measured once; the
/// emission is not. Verified: restoring the bare `Err` on the message loop's
/// read arm reddens **this** row and leaves every Group A row green, and the
/// converse holds for the handshake site.
#[tokio::test]
async fn an_oversize_frame_on_an_established_connection_is_answered_413() {
    use tokio::io::AsyncWriteExt as _;
    let (mut dialed, handshake) = established_session().await;

    let mut bytes = (32u32 * 1024 * 1024).to_be_bytes().to_vec();
    bytes.extend_from_slice(b"\x00\x00\x00\x00");
    dialed.writer.write_all(&bytes).await.expect("inject");
    dialed.writer.flush().await.expect("flush");

    let got = answer_within(&mut dialed, 5).await.expect(
        "§4.10(a) + §4.11: an oversize frame on an ESTABLISHED session MUST be \
         answered with a coded frame before the close. Nothing came back, which is \
         the bare close — and note that the handshake-phase rows stay green against \
         it, because they are a different emission site",
    );
    handshake.abort();
    assert_eq!(
        got,
        Coded {
            status: 413,
            code: "payload_too_large".to_string()
        },
    );
}

/// Arm (a') **on an established session** — a truncated frame is
/// `400 invalid_request`, coded, and the peer then closes because the stream is
/// desynchronized.
#[tokio::test]
async fn a_truncated_frame_on_an_established_connection_is_answered_400() {
    use tokio::io::AsyncWriteExt as _;
    let (mut dialed, handshake) = established_session().await;

    // A prefix promising 4096 bytes, followed by ten — and then this direction
    // closes. The acceptor is left mid-frame.
    let mut bytes = 4096u32.to_be_bytes().to_vec();
    bytes.extend_from_slice(b"only ten b");
    dialed.writer.write_all(&bytes).await.expect("inject");
    dialed.writer.flush().await.expect("flush");
    // §4.0 step 3 is what turns "a slow sender" into "EOF part-way through a
    // frame" — the input this arm is about. §4.10's own §6.11(c) deadline
    // answers the first and MUST NOT answer this.
    dialed
        .writer
        .send_close()
        .await
        .expect("close this direction");

    let got = answer_within(&mut dialed, 5)
        .await
        .expect("§4.11: a truncated frame MUST be answered, not bare-closed");
    handshake.abort();
    assert_eq!(
        got,
        Coded {
            status: 400,
            code: "invalid_request".to_string()
        },
        "the framing row's code — NOT `413`, which would tell an honest caller \
         to shrink a payload that was the right size"
    );
}

// ---------------------------------------------------------------------------
// Group B — an established, multiplexed connection
// ---------------------------------------------------------------------------

/// Arms (a), (b) and (f) on a real handshake.
///
/// ⛔ **READ OFF THE SOCKET, NOT THROUGH A CALLER — AND THAT CHANGED AT
/// CARRIED-REQUEST DRAFT 6.** This helper used `dispatch_raw` and awaited the
/// answer as an ordinary caller would. Every refusal it drives is one §3a now
/// gives **no `request`** — a frame that is not an envelope, a tag in a `data`
/// field, a non-canonical encoding (F118) — and *"a refusal with no `request`
/// ends nothing"*, so **a conformant caller is required to discard exactly the
/// answers these rows exist to read.** The await timed out and the rows reported
/// *"nothing came back"* while the peer was answering correctly.
///
/// ⚠ **That is a false negative with a confident message, which is the worst
/// shape a row can have** — the failure text asserted a silent drop, which is a
/// real defect this file was written for, so a reader would have gone looking
/// for a regression in the emission site. The rule changed; the obligation did
/// not. **So the instrument moves below §3a rather than the rows being deleted
/// or weakened.**
///
/// ⭐ **And it is strictly the better instrument**: it measures what the peer
/// *emits*, which is what §4.11 obliges, with no dependence on what a caller
/// does with it. The §3a caller half has its own rows
/// (`core/protocol`'s `signed_responses_3a`, and the discard-counter row in
/// `core/peer`'s `a_miskeyed_included_map_…`).
async fn established_refusal(payload: Vec<u8>) -> (Option<Coded>, bool) {
    use tokio::io::AsyncWriteExt as _;

    let (mut dialed, grant, client, server_pid, handshake) = established_session_with_grant().await;

    async fn write_frame_raw(dialed: &mut entity_peer::session_link::DialedSession, frame: &[u8]) {
        dialed
            .writer
            .write_all(&(frame.len() as u32).to_be_bytes())
            .await
            .expect("length prefix");
        dialed.writer.write_all(frame).await.expect("frame");
        dialed.writer.flush().await.expect("flush");
    }

    write_frame_raw(&mut dialed, &payload).await;
    let refusal = answer_within(&mut dialed, 5).await;

    // ⭐ **Arm (f), the arm nothing else implies.** The refusal must not take the
    // connection with it: on a multiplexed connection a bare close destroys
    // every unrelated ADMITTED request, which §4.9(c) forbids for each of them
    // independently. Without this half, "refuses the frame" and "kills the
    // stream" produce the same observation for the refused frame itself, and
    // only one of the two is conformant.
    //
    // ⚠ **Kept as a genuinely ADMITTED request**, not as a second refusal. A
    // second refusal would prove only that the read loop is alive; what §4.9(c)
    // protects is an admitted request in flight, so the control stays an
    // authenticated EXECUTE served on the same session. The grant it needs is
    // recovered from the handshake's own response.
    let params = entity_entity::Entity::new(
        "system/params",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
    )
    .unwrap();
    let control = remote::build_authenticated_execute(
        &client,
        &grant.capability,
        &grant.included,
        &std::collections::HashMap::new(),
        "arm-f-control",
        &format!("/{}/system/tree", server_pid),
        server_pid.as_str(),
        "get",
        &params,
        Some(&entity_capability::ResourceTarget {
            targets: vec![format!("/{}/system/type/", server_pid)],
            exclude: vec![],
        }),
        None,
        None,
        entity_hash::default_hash_format(),
    )
    .expect("build the arm-(f) control EXECUTE");
    write_frame_raw(&mut dialed, &entity_wire::encode_envelope(&control)).await;
    let survived = answer_within(&mut dialed, 5)
        .await
        .map(|c| c.status < 400)
        .unwrap_or(false);

    handshake.abort();
    (refusal, survived)
}

/// What the handshake hands back that a later authenticated EXECUTE needs.
struct Grant {
    capability: entity_entity::Entity,
    included: std::collections::HashMap<entity_hash::Hash, entity_entity::Entity>,
}

/// [`established_session`] plus the grant recovered from the `authenticate`
/// response, so a row can build an authenticated EXECUTE over the raw halves.
///
/// The capability is found **by type, with a second-hit guard** — the
/// `authenticate` response includes exactly one `system/capability/token`, and a
/// scan that took the first would silently pick the wrong entity if that ever
/// stopped being true.
async fn established_session_with_grant() -> (
    entity_peer::session_link::DialedSession,
    Grant,
    entity_crypto::IdentityKeypair,
    String,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::AsyncWriteExt as _;
    let (shared, pid) = server();
    let (mut dialed, handshake) = dialed_session(shared).await;

    let client =
        entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0xA2u8; 32]));
    let auth = entity_protocol::build_authenticate_envelope(
        &client,
        &dialed.binding,
        &entity_protocol::default_advertised_protocols(),
        &entity_protocol::default_advertised_hash_formats(entity_hash::HASH_ALGORITHM_SHA256),
        &entity_protocol::default_advertised_key_types(),
        entity_protocol::channel::CHANNEL_ECS,
    )
    .expect("authenticate");
    let frame = entity_wire::encode_envelope(&auth);
    dialed
        .writer
        .write_all(&(frame.len() as u32).to_be_bytes())
        .await
        .expect("len");
    dialed.writer.write_all(&frame).await.expect("authenticate");
    dialed.writer.flush().await.expect("flush");

    let env = answer_envelope_within(&mut dialed, 10)
        .await
        .expect("the handshake completes honestly — every row below is post-establishment");
    let resp = entity_protocol::parse_execute_response(&env).expect("the grant is a response");
    assert_eq!(
        resp.status, 200,
        "a genuine handshake, end to end: these rows measure the MESSAGE LOOP's \
         emission site and a failed authenticate would put them back on the \
         handshake site, which Group A already covers"
    );

    let mut capability = None;
    for e in env.included.values() {
        if e.entity_type != entity_types::TYPE_CAP_TOKEN {
            continue;
        }
        assert!(
            capability.is_none(),
            "the authenticate response includes exactly one capability token; two means \
             this scan is picking an entity by type where it should resolve one by hash"
        );
        capability = Some(e.clone());
    }
    let capability = capability.expect("the authenticate response grants a capability token");

    let included: std::collections::HashMap<_, _> =
        env.included.iter().map(|(h, e)| (*h, e.clone())).collect();

    (
        dialed,
        Grant {
            capability,
            included,
        },
        client,
        pid,
        handshake,
    )
}

/// Arm (a) — a whole frame whose payload is not an envelope is answered
/// `400 invalid_request`, and the connection **survives**.
///
/// ⛔ **This is the row for the defect this seat actually shipped.** The framing
/// arm was a `tracing::warn!` and a `continue`: no response, no close, and the
/// caller blocked to its own §6.11(c) deadline. It is the *silent* disposition
/// of the three-way split — go bare-closed, py answered — and §4.11 names it the
/// weaker of the two non-conformances precisely because nothing surfaces it. The
/// mutation restoring it fails this row as a **timeout**, not an assertion,
/// which is exactly the shape that let it ship.
#[tokio::test]
async fn an_undecodable_frame_is_answered_and_the_connection_survives() {
    // Valid CBOR framing is not required and not wanted: these bytes are the
    // "never becomes an Envelope" population by construction.
    let (refusal, survived) =
        established_refusal(b"\xff\xff\xff\xff not an envelope".to_vec()).await;

    let got = refusal.expect(
        "§4.11: an un-parseable frame MUST be answered. A timeout here is the \
         silent drop — fail-closed and unobservable to the caller and to every \
         instrument",
    );
    assert_eq!(
        got,
        Coded {
            status: 400,
            code: "invalid_request".to_string()
        },
        "§4.11's framing row. Specifically NOT `hash_mismatch`, which is the \
         adjacent §5.2a arm's code: nothing here was ever hashed, and §4.11 \
         calls a code that is merely in the right family still wrong"
    );
    assert!(
        survived,
        "arm (f): the frame decoded as nothing, but it decoded WHOLE — the \
         stream is synchronized on the next boundary, so there is nothing to \
         resynchronize by closing, and closing would spend every admitted \
         in-flight request on this multiplexed connection"
    );
}

/// Arm (b) — a well-formed envelope whose root is neither EXECUTE nor
/// EXECUTE_RESPONSE is answered `400 invalid_request` (§3.3 + §4.11).
///
/// ⚠ **This arm and arm (a) cannot witness each other**, which is why both rows
/// exist. A third-typed root *decodes perfectly*: it sails past the framing
/// guard and is refused by a different one. Deleting the root-type gate leaves
/// arm (a) green; restoring the silent `continue` leaves this one green. Two
/// guards that refuse different inputs tell you nothing about each other.
///
/// ⭐ **§3.3 is the sentence that MOVED, and it moved the furthest of the five.**
/// It used to *mandate the bare close* here, with no coded frame in it at all —
/// the one member of the class whose stated requirement was itself one of the
/// two non-conformances §4.11 now names. We had no gate at all, so the frame
/// fell through to `dispatch_request` and came back as whatever the verification
/// path happened to mint.
#[tokio::test]
async fn a_third_root_type_is_answered_400_invalid_request() {
    // A `system/hello` root post-handshake: a real entity type, correctly
    // encoded, in a position §3.3 admits only two types for.
    let hello = entity_entity::Entity::new(
        entity_types::TYPE_HELLO,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
    )
    .expect("hello entity");
    let frame = encode_envelope(&entity_entity::Envelope::new(hello));

    let (refusal, survived) = established_refusal(frame).await;

    let got = refusal.expect(
        "§3.3 as rewritten at 0.8.2.25: a third-typed root MUST be answered \
         `400 invalid_request` before any close",
    );
    assert_eq!(
        got,
        Coded {
            status: 400,
            code: "invalid_request".to_string()
        },
        "§4.11's root-type row. A peer with no gate here answers whatever its \
         verification path mints for a root carrying no `uri` — which is a \
         code in the right family for the wrong reason"
    );
    assert!(
        survived,
        "the frame decoded whole, so the same arm-(f) reasoning binds as for \
         the framing arm: §3.3's pre-0.8.2.25 close is now the peer's choice, \
         and on a multiplexed connection it is the wrong one"
    );
}

/// ⭐ **Arm (f) proper — a refusal arriving while an admitted request is
/// genuinely IN FLIGHT does not cost that request its response.**
///
/// The rows above assert the connection is usable *afterwards*, which is the
/// weaker claim: it cannot separate "the refusal did not disturb the in-flight
/// work" from "the refusal happened to finish first." Here the real request is
/// registered and its future left un-awaited — so it is, by construction, still
/// pending in the demux — and only then is the garbage frame injected. Both are
/// awaited at the end.
///
/// §4.11 calls this *"the arm that cannot be inferred from the others"* and
/// records that it **has never been driven**. It is driven here.
#[tokio::test]
async fn a_refusal_does_not_cancel_an_admitted_request_in_flight() {
    use remote::RemoteEndpoint as _;
    use transport::{Connector as _, MemoryConnector, MemoryListener, MemoryTransportRegistry};

    let registry = MemoryTransportRegistry::new();
    let (shared, pid) = server();
    let listener = MemoryListener::bind(pid.clone(), registry.clone()).unwrap();
    let shared_run = shared.clone();
    let task = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, shared_run).await;
    });
    tokio::task::yield_now().await;

    let client =
        entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0xA3u8; 32]));
    let conn = MemoryConnector::new(registry.clone())
        .connect(&format!("memory://{}", pid))
        .await
        .expect("connect");
    let endpoint = remote::perform_connect(conn, &client, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("handshake");

    let params = entity_entity::Entity::new(
        "system/params",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
    )
    .unwrap();

    // Admitted request, registered and NOT yet awaited. The bindings are hoisted
    // out of the call because the future borrows them and must outlive the
    // statement — the whole point of this row is that it stays pending.
    let uri = format!("/{}/system/tree", pid);
    let resource = entity_capability::ResourceTarget {
        targets: vec![format!("/{}/system/type/", pid)],
        exclude: vec![],
    };
    let extra = std::collections::HashMap::new();
    let admitted = remote::send_execute(
        &endpoint,
        &client,
        &uri,
        "get",
        &params,
        Some(&resource),
        None,
        None,
        &extra,
        None,
    );
    tokio::pin!(admitted);

    // The refusal lands on the same connection while the above is pending.
    //
    // ⛔ **Its future is EXPECTED never to resolve, and that is DRAFT 6, not a
    // hang.** These bytes are not an envelope, so §3a gives the refusal **no
    // `request`** — and *"a refusal with no `request` ends nothing"*, so this
    // caller is required to discard it and leave the request outstanding. The
    // row previously awaited this future as proof the refusal was emitted; that
    // proof has moved to the discard counter, which §3a asks a caller to keep
    // for exactly this purpose.
    //
    // ⚠ **Only the refusal's half changed. Arm (f) — the property this row
    // exists for — is untouched**: the admitted request must still be served,
    // and it is still awaited to completion below.
    let refusal = endpoint.dispatch_raw(String::new(), b"\xde\xad\xbe\xef garbage".to_vec());
    tokio::pin!(refusal);

    let served = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        futures_util::future::select(refusal, admitted),
    )
    .await
    .expect("arm (f)'s half may not hang: the admitted request MUST be answered");

    let served = match served {
        // The admitted request finished — the ordering this row asserts.
        futures_util::future::Either::Right((served, _)) => served,
        // The discarded refusal resolved first, which would mean a caller ended
        // a wait on a response naming nothing.
        futures_util::future::Either::Left(_) => panic!(
            "§3a: a refusal naming no `request` must NOT end the wait it was written \
             against. This resolving at all is the deleted id-only match coming back"
        ),
    };

    assert!(
        served.is_ok(),
        "arm (f): an admitted request in flight on a multiplexed connection \
         MUST still receive its response. A peer that closes on a \
         pre-admission refusal fails every one of them at once, which §4.9(c) \
         forbids for each of them independently"
    );
    assert_eq!(
        endpoint.discarded_responses(),
        1,
        "and the refusal WAS emitted — §4.11's `[MUST]` still binds, it is only no \
         longer addressed to a waiting caller. Zero here is the silent-drop defect \
         this file was written for, now observable only through this counter"
    );

    task.abort();
}

// ---------------------------------------------------------------------------
// Arm (5a) — the TAG-POLICY refusal (`0.8.2.26` `DR-3`).
// ---------------------------------------------------------------------------

/// Build a `system/hello`-rooted envelope whose root `data` is `{"a": <inner>}`,
/// where `inner` is spliced in **raw**.
///
/// The pair this produces is the whole point: two frames that differ in exactly
/// the tag head and nothing else — same root type, same field, same nesting,
/// both self-consistently hashed over their own bytes. A row built from two
/// independently-authored fixtures cannot tell *"the tag was detected"* from
/// *"the second fixture was malformed in some other way."*
fn envelope_with_raw_inner(inner: &[u8]) -> Vec<u8> {
    let base = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("a"),
        entity_ecf::text("placeholder"),
    )]));
    let data = entity_wire::cbor_map_set_raw(&base, "a", inner).expect("splice");
    let root = entity_entity::Entity::new(entity_types::TYPE_HELLO, data).expect("root entity");
    encode_envelope(&entity_entity::Envelope::new(root))
}

/// ⛔ **`0.8.2.26` `DR-3` — bytes that DO decode and carry a CBOR tag are the
/// tag-policy arm, `400 non_canonical_ecf`, NOT the framing arm.**
///
/// `.26` partitions an input §4.11's framing row used to swallow whole:
///
/// | input | code |
/// |---|---|
/// | bytes that do not decode into CBOR at all | `400 invalid_request` |
/// | bytes that decode, carrying a major-type-6 item in a data-field position | `400 non_canonical_ecf` |
///
/// and says the second *"is a pre-admission refusal governed by this section's
/// frame obligation like any other member"* — so it owes a coded frame, and a
/// silent drop or a bare close is non-conformant for it exactly as for arm (a).
///
/// ⚠ **The relay said this seat does not move for `.26`, and measured here it
/// does.** The obligation itself is older than `.26` — `ENTITY-CBOR-ENCODING`
/// §6.3 has said *"MUST reject any received protocol frame containing a CBOR tag
/// on a data field … Implementations MUST NOT silently strip tags, MUST NOT
/// preserve them through forwarding"* since it was written. What `.26` adds is
/// the arm's **identity**: a row in §4.11's table, a line in the §9.1 profile,
/// and the frame obligation. Measured at `86e313b`, before any edit: this peer
/// ran **no tag check on any inbound path**. `cbor_item_end` treated major 6 as
/// an ordinary item and walked past it (`6 => cbor_item_end(data, after_head)`),
/// and `decode_entity` takes `data` as a raw slice by construction, so a tagged
/// frame decoded, admitted, and was answered on its merits.
///
/// ⭐ **And the §5.4 byte-fidelity fix two commits back MOVED WHICH PROHIBITION
/// WE VIOLATE, without touching this code.** Before `23513a0`, `to_ecf` on the
/// forward path dropped tags — §6.3's *"MUST NOT silently strip"*. After it,
/// `data` rides as raw bytes — §6.3's *"MUST NOT preserve them through
/// forwarding"*. Neither disposition is the one §6.3 asks for, and the fix
/// swapped one for the other with a green suite either way, because no row in
/// this tree drove a tag. **A validator we shipped had zero callers:**
/// `is_canonical_ecf` carries a complete strict-ECF arm for major 6 and lives
/// only in `cmd/wire-conformance`, scoring `decode_reject` *vectors* — the
/// standing *validator-with-no-consumer* shape, and the same one the
/// `storage-substitute-http` handler had.
///
/// # Why the control is the same bytes minus the tag
///
/// The untagged twin is the existing arm-(b) input — a third-typed root — and it
/// answers `400 invalid_request`. That is what makes this row a discriminator
/// rather than an assertion that *some* refusal happens: **the tag check must
/// fire AHEAD of the root-type gate**, which is where §4.11's own pseudocode
/// puts it (tag rejection sits between the decode and *"Validate root entity
/// hash"*). If the tag arm answered `invalid_request` the tag was never seen and
/// the root-type gate refused it for its own reason — which is precisely the
/// pre-fix observation.
#[tokio::test]
async fn a_cbor_tag_in_a_data_field_is_refused_non_canonical_ecf_not_invalid_request() {
    // Tag 0 (date/time string) on a tstr: legal, IANA-registered, semantically
    // coherent CBOR. The frame is refused by POLICY, not because the bytes are
    // broken — which is the whole distinction `.26` drew.
    let untagged = [0x61u8, b'x']; // "x"
    let tagged = [0xc0u8, 0x61, b'x']; // 0("x")

    let (control, control_survived) = established_refusal(envelope_with_raw_inner(&untagged)).await;
    let (refusal, survived) = established_refusal(envelope_with_raw_inner(&tagged)).await;

    assert_eq!(
        control.expect("the untagged twin must be answered"),
        Coded {
            status: 400,
            code: "invalid_request".to_string()
        },
        "control: with no tag present these bytes are arm (b) — a third-typed \
         root. If this row ever reports `non_canonical_ecf` the scan is firing \
         on something that is not a tag"
    );
    assert!(control_survived);

    let got = refusal.expect(
        "§4.11 arm (5a): a tagged frame is a pre-admission refusal and MUST be \
         answered with a coded frame. A timeout here is the silent drop",
    );
    assert_eq!(
        got,
        Coded {
            status: 400,
            code: "non_canonical_ecf".to_string()
        },
        "`ENTITY-CBOR-ENCODING` §6.3 + §4.11's tag-policy row. \
         `invalid_request` here is the PRE-FIX answer and it is the framing \
         arm's code: it says *your bytes are broken* where the caller's actual \
         remedy is *re-encode without the tag*, and §4.11 calls a code that is \
         merely in the right family still wrong"
    );
    assert!(
        survived,
        "the bytes DECODED — this is (a1)-shaped, not (a2): the length prefix \
         completed and the frame was consumed whole, so the stream is \
         synchronized and arm (f) binds. `.26` exempts only the truncated half"
    );
}

/// §6.3's nesting clause: *"Detection covers any CBOR major-type-6 item
/// appearing anywhere within an entity's `data` field at any nesting depth."*
///
/// ⚠ **This row is not implied by the one above and cannot be inferred from
/// it.** A check placed at the top of `data` — the obvious reading of *"a
/// data-field position"* — passes the row above and fails this one, and that
/// shallow check is the cheap implementation somebody reaches for precisely
/// because `decode_entity` holds `data` as one opaque slice. The depth here is
/// three (`data` → map → array → tag).
#[tokio::test]
async fn a_tag_nested_deep_inside_data_is_refused_at_every_depth() {
    // {"a": [ 0("x") ]}  — the tag is two containers below the data field.
    let nested = [0x81u8, 0xc0, 0x61, b'x'];
    let (refusal, survived) = established_refusal(envelope_with_raw_inner(&nested)).await;

    assert_eq!(
        refusal.expect("a nested tag MUST be answered"),
        Coded {
            status: 400,
            code: "non_canonical_ecf".to_string()
        },
        "§6.3 detection is at every nesting depth, not at the top of `data`"
    );
    assert!(survived);
}

// ---------------------------------------------------------------------------
// The non-canonical class (§1.11, ECF §9.2) — relocated here at DRAFT 6
// ---------------------------------------------------------------------------

/// ⛔ **The three non-canonical shapes are refused `400 non_canonical_ecf`, each
/// with the code that names the caller's remedy.**
///
/// ⚠ **RELOCATED from `merge_byte_fidelity_vector.rs` at carried-request
/// DRAFT 6, with every assertion intact.** There, all three were driven as the
/// `params` of an authenticated EXECUTE and read through a `RemoteConnection`.
/// A non-canonical envelope is F118's shape — refused with **no `request`** —
/// and *"a refusal with no `request` ends nothing"*, so a conformant caller
/// discards it and its body is unreachable from any caller API. The rows became
/// timeouts reporting *"a dropped frame, not a refusal"*, which was the opposite
/// of what the peer was doing.
///
/// ⭐ **Three inputs, three spec revisions, one class, and two of them were
/// go's reds.** `NON_CANONICAL` is `0.8.3.23`'s; `undefined` and the unassigned
/// simple value are ECF 1.11's (P-6), and go measured this peer **admitting the
/// first with `200`** and **answering nothing at all** for the second. That is
/// why the code, not just the status, is asserted — and why it is asserted off
/// the socket.
#[tokio::test]
async fn the_three_non_canonical_shapes_are_refused_non_canonical_ecf() {
    // `{"v": 1}` with `1` written as a two-byte head — decodes perfectly, and
    // its ENCODING is what is wrong, so `invalid_request` would tell an honest
    // caller its frame is broken when its encoder is.
    const NON_CANONICAL: [u8; 5] = [0xa1, 0x61, 0x76, 0x18, 0x01];
    // `{"v": undefined}` — not an ECF value (ECF 1.11, P-6).
    const UNDEFINED: [u8; 4] = [0xa1, 0x61, 0x76, 0xf7];
    // `{"v": simple(0)}` — every simple value but false/true/null is non-ECF.
    const UNASSIGNED_SIMPLE: [u8; 4] = [0xa1, 0x61, 0x76, 0xe0];

    for (label, data, why) in [
        (
            "non-minimal integer",
            NON_CANONICAL.to_vec(),
            "a member of §9.2's class since 0.8.3.23 — NOT `invalid_request`, which \
             would tell an honest caller its frame is broken when its encoder is",
        ),
        (
            "undefined",
            UNDEFINED.to_vec(),
            "ECF 1.11: `undefined` is not an ECF value; go measured this peer ADMITTING \
             it with 200 (`merge_p6_undefined_refused`)",
        ),
        (
            "unassigned simple value",
            UNASSIGNED_SIMPLE.to_vec(),
            "ECF 1.11: every simple value but false/true/null is non-ECF. go got NO \
             RESPONSE for this one (`merge_p6_unassigned_simple_refused`) — a \
             pre-admission refusal owes a coded frame (§4.11)",
        ),
    ] {
        // Spliced raw into a root `data` field — the same carrier the tag rows
        // above use, and for the same reason: the whole-frame canonical pass is
        // position-independent, so this measures the class and not one field.
        let (refusal, survived) = established_refusal(envelope_with_raw_inner(&data)).await;

        assert_eq!(
            refusal,
            Some(Coded {
                status: 400,
                code: "non_canonical_ecf".to_string()
            }),
            "{label}: refused at admission with the code that names the remedy (§4.7) — \
             {why}. `None` here is a silent drop or a bare close, which §4.11 makes two \
             distinct non-conformances and both of which leave a caller nothing to act on"
        );
        assert!(
            survived,
            "{label}: arm (f) — the refusal must not take the connection with it"
        );
    }
}

// ---------------------------------------------------------------------------
// F121 — the closed wrapper, ON THE WIRE (carried-request DRAFT 7)
// ---------------------------------------------------------------------------

/// ⛔ **A frame whose wrapper carries a key §3.1 does not define is refused
/// `400 invalid_request`, OVER A SOCKET, and the connection survives.**
///
/// ⚠ **`core/wire`'s `closed_wire_wrapper.rs` is the floor under this row, not a
/// substitute for it** — this repo's standing distinction, and it has been
/// load-bearing twice (`merge_byte_fidelity_vector`'s header records four layers
/// between the socket and the handler that each re-encoded a payload with the
/// unit rows green). What this row adds is that the refusal **reaches the wire
/// as a coded frame**: §4.11's obligation is about emission, and a decoder that
/// returns the right error into a path that drops it is the silent disposition
/// this whole file exists for.
///
/// ⭐ **The attack, restated at the level this row measures it.** These bytes are
/// an honest request plus one key no hash covers, so they carry the honest
/// request's name (§3a). A peer that tolerated the key would answer **under that
/// name** — and the answer is signed, so a caller accepts it and discards the
/// real one. Anyone on the path can write it. The refusal must therefore name
/// **nothing**, which is what `answer_within` reading `request: None` below
/// pins.
#[tokio::test]
async fn a_frame_whose_wrapper_carries_an_undefined_key_is_refused_invalid_request() {
    // An honest `system/hello`-rooted envelope — the same carrier the tag rows
    // use — with a 14-character key appended to the ENVELOPE map. ECF §1.3
    // orders keys by encoded length first, so a key this long sorts after both
    // `root` and `included` and the frame stays canonical. A shorter key would
    // be refused `non_canonical_ecf` by the pass one layer up, and the row would
    // then be measuring the wrong check.
    let honest = envelope_with_raw_inner(&[0xa1, 0x61, b'v', 0x01]);
    let with_extra = {
        let count = (honest[0] - 0xa0) as u64;
        let mut out = Vec::new();
        entity_ecf::encode_head(&mut out, 5 << 5, count + 1);
        out.extend_from_slice(&honest[1..]);
        entity_ecf::encode_cbor_text(&mut out, "zzzzzzzzzzzzzz");
        out.push(0x01);
        out
    };

    // CONTROL: the same frame WITHOUT the extra key is refused for its root type
    // (`system/hello` is not an EXECUTE), not for its wrapper. Without this, the
    // row below passes for a peer that refuses every frame — and both refusals
    // are `400 invalid_request`, so the control is what separates them.
    let (control, control_survived) = established_refusal(honest).await;
    assert!(
        control_survived,
        "CONTROL: arm (f) — the connection survives the root-type refusal"
    );
    assert_eq!(
        control.map(|c| c.status),
        Some(400),
        "CONTROL: the honest-wrapper frame is answered. If this is `None` the row below \
         cannot tell `refused the key` from `refused everything`"
    );

    let (refusal, survived) = established_refusal(with_extra).await;
    assert_eq!(
        refusal,
        Some(Coded {
            status: 400,
            code: "invalid_request".to_string()
        }),
        "F121: §3.1's wrapper is closed, and a frame that breaks it is `400 \
         invalid_request`. `None` here is the silent drop — and tolerating the key \
         instead would be worse than either, because the peer would then ANSWER, under \
         the honest request's name"
    );
    assert!(
        survived,
        "arm (f): the refusal must not take the connection with it"
    );
}

/// ⛔ **`{root, included: {}}` is refused on the wire too** — F121's shape ④,
/// which needs no extra key at all.
///
/// `{root}` and `{root, included: {}}` have **one name**, because the name is
/// computed from the root's hash and the `included` keys and an empty map
/// contributes none.
///
/// ⛔ **The rule is right; arch's stated reason for it is FALSE** (F122, found at
/// `entity-core-py`). §12d says *"no request meets it honestly, since every
/// request carries its author's signature in `included`"* — but `renew`, `ping`
/// and an unauthenticated read have **no author**, and this peer sends all
/// three. **The sound reason is one value, one encoding**: absent and empty are
/// the same fact, so the wire gets one spelling for it, which holds whether or
/// not any honest request has an `included` map at all.
///
/// Our own encoder has always written `{root}` — pinned in `core/wire`'s
/// `our_encoder_omits_an_empty_included_rather_than_writing_it`, which is why
/// py's break against go is py's encoder and not ours. ⚠ **It is now OUR break
/// with py too**, and that is wider than go's `-16-d` said: from this commit a
/// rust peer refuses every py frame written the old way, exactly as go does.
#[tokio::test]
async fn a_frame_writing_an_empty_included_map_is_refused_invalid_request() {
    let honest = envelope_with_raw_inner(&[0xa1, 0x61, b'v', 0x01]);
    assert_eq!(
        honest[0], 0xA1,
        "fixture: the carrier writes a one-key envelope map, so `included` is absent"
    );
    let empty_included = {
        let mut out = vec![0xA2];
        out.extend_from_slice(&honest[1..]);
        entity_ecf::encode_cbor_text(&mut out, "included");
        out.push(0xA0);
        out
    };

    let (refusal, survived) = established_refusal(empty_included).await;
    assert_eq!(
        refusal,
        Some(Coded {
            status: 400,
            code: "invalid_request".to_string()
        }),
        "F121 shape ④: `included` is present only when it has entries"
    );
    assert!(survived, "arm (f)");
}

/// ⛔ **A reserved `content_hash` format code is `400
/// unsupported_content_hash_format`, not `invalid_request` — and THIS SEAT HAD
/// IT WRONG.**
///
/// ⭐ **The defect, measured here before it was fixed.** `decode_entity` parsed
/// the hash with `Hash::from_bytes(..).map_err(|e| CborDecode(e.to_string()))`.
/// `from_bytes` **already** distinguished an unsupported format from malformed
/// bytes; the `to_string()` threw the distinction away one line later, so every
/// frame ingress answered a reserved code `400 invalid_request`. The right
/// family and the wrong remedy — §4.11's own rule is that this still counts as
/// the wrong code, because the code selects what the sender does next.
///
/// ⚠ **No row saw it because every row asserted the status**, and the status was
/// right. This file's header already says the code belongs to the cause and not
/// to the class; that principle had a hole in it at the hash axis.
///
/// ⚠ **And a reserved code's width is an earmark, not a fact** — `0x02` with a
/// 32-byte digest is still this code, because `0x09` and `0x0A`–`0x1F` have no
/// width at all. §1.2's `peer_id` rule (`0.8.3.25`) on the hash axis.
#[tokio::test]
async fn a_reserved_content_hash_format_is_its_own_code_not_invalid_request() {
    // A root whose `content_hash` is `0x02 || 32 bytes`: a reserved format code,
    // at a width the §1.2 table does not earmark for it.
    let frame = {
        let mut e = vec![0xA3];
        entity_ecf::encode_cbor_text(&mut e, "data");
        e.extend_from_slice(&[0xa1, 0x61, b'v', 0x01]);
        entity_ecf::encode_cbor_text(&mut e, "type");
        entity_ecf::encode_cbor_text(&mut e, entity_types::TYPE_EXECUTE);
        entity_ecf::encode_cbor_text(&mut e, "content_hash");
        let mut h = vec![0x02u8];
        h.extend_from_slice(&[0u8; 32]);
        entity_ecf::encode_cbor_bstr(&mut e, &h);
        let mut out = vec![0xA1];
        entity_ecf::encode_cbor_text(&mut out, "root");
        out.extend_from_slice(&e);
        out
    };

    let (refusal, survived) = established_refusal(frame).await;
    assert_eq!(
        refusal,
        Some(Coded {
            status: 400,
            code: "unsupported_content_hash_format".to_string()
        }),
        "§1.2 / DRAFT 7 `put` step 1: a format code this peer does not run gets its own \
         code, whatever the digest's length. `invalid_request` here is the defect this \
         row was written for — it tells a sender its bytes are broken when its FORMAT \
         is the thing this peer cannot read"
    );
    assert!(survived, "arm (f)");
}

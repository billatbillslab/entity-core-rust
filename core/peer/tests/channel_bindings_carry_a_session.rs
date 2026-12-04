//! ⛔ **Three registered bindings, one session layer above them** — §4.0's
//! contract, §4.0a's registry, and the one document per binding under
//! `specs/channels/`.
//!
//! # What this file is the gate for
//!
//! `ecs` was the only binding this tree served until now, by an election
//! recorded in `core/protocol/src/channel.rs` (*"rust declined `tls13`"*) and
//! visible from outside in `entity-core-go`'s
//! `scripts/validate-complete.sh`: *"go both; python plain; **rust neither
//! yet**"*. So go's PASS 6 (`plain`) and PASS 8 (`tls13`) printed **NOT RUN**
//! for us on every run, and nothing in our own four `make` verbs noticed —
//! they are all same-side, and a binding nobody serves has no failing row.
//!
//! ⭐ **The contract this measures is the one the channel proposal exists for,
//! and it cannot be measured on one binding.** DRAFT 3 §3: *"the contract is
//! validated only when the same layer A and S checks pass over more than one
//! binding (§5, §9): one binding cannot show that nothing above it depends on
//! its details."* So these rows drive the **same** handshake — the responder's
//! first frame, `authenticate`, the K-1/K-2 session proof, the reciprocal
//! grant — over all three, and then run an ordinary operation on each.
//!
//! ⚠ **This is same-side and it cannot see a wrong binding VALUE.** Both ends
//! here are this code: they agree on `plain`'s digest and on the RFC 9266
//! exporter under any label, right or wrong. `AGENTS.md`: *"Same-side
//! round-trip tests pass with the wrong shape too."* The instruments that can
//! see it are the binding spec's own known-answer vector (§2 of
//! `ENTITY-CHANNEL-PLAIN.md`, asserted in `entity_session::plain`) and go's
//! `validate-peer -channel plain|tls13`. **What these rows do establish** is
//! everything a wrong-value run would still pass: that the layer above is
//! genuinely binding-agnostic, that K-1 names the binding that actually ran,
//! and that §4.4 rule 3's consent gate is a gate.
//!
//! # The rows
//!
//! | row | drives |
//! |---|---|
//! | 1 | all three bindings complete §4.7 and serve an operation |
//! | 2 | K-1: the proof and the record name the binding that **ran** |
//! | 3 | §4.4 rule 3 — `plain` at a peer that did not enable it is **closed with no byte** |
//! | 4 | the same for `tls13` when the operator turned it off |
//! | 5 | `is_secure` splits the three the way §3 says, read off the recorded name |

#![cfg(not(target_arch = "wasm32"))]

use entity_peer::{remote, transport, PeerBuilder};

/// A server peer serving the bindings named, plus a client dialled over one.
async fn dial_over(
    channel: &str,
    server_seed: u8,
    accept_plain: bool,
    accept_tls13: bool,
) -> Result<(remote::RemoteConnection, String), entity_peer::PeerError> {
    use transport::Connector as _;
    use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
    let registry = MemoryTransportRegistry::new();

    let server = PeerBuilder::new()
        .identity_keypair(entity_crypto::IdentityKeypair::Ed25519(
            entity_crypto::Keypair::from_seed([server_seed; 32]),
        ))
        .accept_plain(accept_plain)
        .accept_tls13(accept_tls13)
        .build()
        .unwrap();
    let server_pid = server.peer_id().to_string();
    let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
    let shared = server.shared();
    server.start_engines(&shared);
    let shared_clone = shared.clone();
    tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, shared_clone).await;
    });
    tokio::task::yield_now().await;

    let client =
        entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0xC1; 32]));
    let conn = MemoryConnector::new(registry.clone())
        .connect(&format!("memory://{}", server_pid))
        .await
        .unwrap();

    // The seam under test: one dial site, the binding as a parameter. ⛔ **The
    // transport is identical on all three rows** — a memory pair — so nothing
    // a row measures can be a property of the transport.
    let remote = remote::perform_connect_with_dispatch(
        conn,
        &client,
        entity_hash::HASH_ALGORITHM_SHA256,
        None,
        false,
        channel,
    )
    .await?;
    Ok((remote, server_pid))
}

/// The §5.2 `ping` params, shaped as the keepalive engine builds them
/// (EXTENSION-NETWORK §2.3). ⚠ **An empty params entity draws `400
/// invalid_request`** — `ping` reads `sequence`, so the row would measure the
/// params rather than the binding.
fn ping_params(sequence: i64) -> entity_entity::Entity {
    entity_entity::Entity::new(
        "system/network/ping",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("sequence"),
                entity_ecf::Value::Integer(sequence.into()),
            ),
            (
                entity_ecf::text("timestamp"),
                entity_ecf::Value::Integer(0.into()),
            ),
        ])),
    )
    .unwrap()
}

/// ⛔ **Row 1 + row 2.** Every registered binding completes the whole of §4.7
/// and carries an ordinary operation, and the name it reports is the one that
/// ran.
///
/// ⭐ **The handshake completing is most of the assertion.** Reaching a
/// `RemoteConnection` means the responder's first frame was read and verified
/// (§4.1/§4.7), the session proof verified at both ends with its `binding`
/// matching this end's own value and its `channel` naming this binding (K-1),
/// `authenticate` was admitted (§4.6), and the reciprocal grant was minted.
/// None of that is binding-specific code, which is exactly the claim.
#[tokio::test]
async fn every_registered_binding_completes_the_handshake_and_serves_an_operation() {
    for (seed, channel) in [(0x21u8, "ecs"), (0x22, "plain"), (0x23, "tls13")] {
        let (remote, server_pid) = dial_over(channel, seed, true, true)
            .await
            .unwrap_or_else(|e| {
                panic!("{channel}: §4.0 completes and authenticate is admitted: {e}")
            });

        // Row 2 — K-1. `conn.channel` is what the proof signed and what
        // `system/connection.parameters.channel` records; it is read off the
        // handshake that ran, never from a literal at the call site.
        assert_eq!(
            remote.channel(),
            channel,
            "the session names the binding it ran over (§4.3, K-1)"
        );

        // An ordinary operation. `ping` on `system/protocol/connect` is the
        // §5.2 verb every peer answers, so a row that gets a response has
        // driven the frame stream in both directions over this binding.
        let response = remote::send_execute(
            &remote,
            &entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0xC1; 32])),
            &format!("/{server_pid}/system/protocol/connect"),
            "ping",
            &ping_params(1),
            None,
            None,
            None,
            &std::collections::HashMap::new(),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("{channel}: ping is answered: {e}"));
        assert_eq!(
            response.status, 200,
            "{channel}: an ordinary operation is served over this binding"
        );
    }
}

/// ⛔ **Row 3 — §4.4 rule 3.** *"A responder accepts `"ECP"` only if its
/// operator enabled `plain`; otherwise it closes with no byte."*
///
/// ⚠ **The honest observable is a failed dial, not a refusal.** There is no
/// session, no frame and no `request_id` at the moment the decision is made,
/// so nothing could carry a `status`/`code` pair — which is why this asserts
/// an error and deliberately does **not** assert a code.
///
/// ⛔ **This is the row that makes the default a gate rather than a
/// preference.** With `accept_plain` defaulting to `false`, a peer started
/// with no binding flags serves `ecs` and `tls13` and closes a `plain`
/// opening; the test harness has to ask for it, exactly as an operator does.
#[tokio::test]
async fn plain_at_a_peer_that_did_not_enable_it_is_closed_with_no_byte() {
    let refused = dial_over("plain", 0x31, false, true).await;
    assert!(
        refused.is_err(),
        "§4.4 rule 3: a plain opening at a peer whose operator did not enable \
         plain is closed with no byte"
    );

    // And the gate is the operator's switch, not something about `plain` being
    // unreachable: the same peer with the same code serves it when told to.
    let (served, _) = dial_over("plain", 0x31, true, true)
        .await
        .expect("the same peer serves plain once its operator enables it");
    assert_eq!(served.channel(), "plain");
}

/// ⛔ **Row 4.** `tls13` defaults on, so this drives the other direction: an
/// operator who turned a secure binding **off** is obeyed.
#[tokio::test]
async fn tls13_is_closed_with_no_byte_when_the_operator_turned_it_off() {
    let refused = dial_over("tls13", 0x41, false, false).await;
    assert!(
        refused.is_err(),
        "§4.2: a ClientHello at a peer with --accept-tls13 false is closed with no byte"
    );

    // ⚠ **And the default is ON** — a peer told nothing about bindings serves
    // it. This half is the one that would fail if the default flipped, which
    // would silently un-run go's PASS 8 again.
    let (served, _) = dial_over("tls13", 0x41, false, true)
        .await
        .expect("tls13 is served beside ecs by default");
    assert_eq!(served.channel(), "tls13");
}

/// ⛔ **Row 5 — the one question the core asks about a binding** (channel §3),
/// read off the name the session recorded rather than off a constant.
///
/// ⚠ **`plain` being *not secure* is load-bearing above this layer**: it is
/// what makes §4.2a require `expires_at` on every authored request served over
/// it, what a received `CLOSE` proves, and §1.12's P-2/P-3/P-5. A row that
/// asserted `is_secure` on the three literals would pass with the recorded
/// name wrong; this one reads what the handshake actually reported.
#[tokio::test]
async fn is_secure_reads_the_recorded_name_and_splits_the_three() {
    for (seed, channel, secure) in [
        (0x51u8, "ecs", true),
        (0x52, "plain", false),
        (0x53, "tls13", true),
    ] {
        let (remote, _) = dial_over(channel, seed, true, true)
            .await
            .unwrap_or_else(|e| panic!("{channel} establishes: {e}"));
        assert_eq!(
            entity_protocol::channel::is_secure(remote.channel()),
            secure,
            "{channel}: channel §3's one question, on the name the session carries"
        );
        assert!(
            entity_protocol::channel::is_registered(remote.channel()),
            "{channel}: and it is a registered name (§4.0a)"
        );
    }
}

/// ⛔ **A frame larger than one transport message is split on THIS binding's
/// body bound, and the two bounds differ by `ecs`'s 16-byte AEAD tag.**
///
/// ⭐ **This row exists, and is shaped the way it is, because mutation found
/// the first version of it vacuous.** Replacing the writer's
/// `session.max_body()` with `entity_session::MAX_BODY` — the `ecs` constant —
/// left every row in this tree green, including a payload comparison over a
/// 69 KiB frame: splitting on too SMALL a bound delivers every byte in order
/// and merely uses more messages. ⛔ **So the payload is not the observable;
/// the MESSAGE COUNT is**, and it is asserted exactly.
///
/// | mutation | caught by |
/// |---|---|
/// | `MAX_BODY` (ecs's, too small) over `plain`/`tls13` | the count: 2 messages where 1 is owed |
/// | `PLAIN_MAX_BODY` (too large) over `ecs` | `seal` refuses the body → the write errors |
///
/// ⚠ **The second arm used to HANG rather than fail** — the writer died and
/// the reader waited forever — which is a gate that reports nothing. Both
/// halves now run under a deadline, so a wrong bound is a failing row and not
/// a stalled suite.
#[tokio::test]
async fn a_frame_past_one_transport_message_is_split_on_this_binding_s_bound() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // ⛔ **Exactly TWICE the larger bound, and the factor is load-bearing.**
    // The two bounds differ by 16 bytes, so most sizes give the same message
    // count under both and the count discriminates nothing — at
    // `PLAIN_MAX_BODY + 4096` both are 2, which is why the first version of
    // this row survived the mutation. At `2 × PLAIN_MAX_BODY` the counts are 2
    // and 3. Sized from the constant so it tracks any future change to it.
    let size = 2 * entity_session::plain::PLAIN_MAX_BODY;
    let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();

    for (channel, body_bound) in [
        ("ecs", entity_session::MAX_BODY),
        ("plain", entity_session::plain::PLAIN_MAX_BODY),
        ("tls13", entity_session::plain::PLAIN_MAX_BODY),
    ] {
        let (a, b) = tokio::io::duplex(1 << 20);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);

        let accepting = entity_peer::session_link::Accepting {
            plain: true,
            tls13: true,
        };
        let responder = tokio::spawn(async move {
            entity_peer::session_link::respond_any(Box::new(br), Box::new(bw), accepting).await
        });
        let initiator = entity_peer::session_link::initiate_on(channel, Box::new(ar), Box::new(aw))
            .await
            .unwrap_or_else(|e| panic!("{channel}: the binding establishes: {e}"));
        let responder = responder
            .await
            .expect("join")
            .unwrap_or_else(|e| panic!("{channel}: the responder establishes: {e}"));

        assert_eq!(initiator.channel, channel);
        assert_eq!(responder.channel, channel);

        let expected = payload.clone();
        let mut writer = initiator.writer;
        let write = tokio::spawn(async move {
            writer.write_all(&expected).await?;
            writer.flush().await
        });

        let mut reader = responder.reader;
        let mut got = vec![0u8; size];
        // ⚠ The deadline is what turns a dead writer into a failing row.
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            reader.read_exact(&mut got),
        )
        .await
        .unwrap_or_else(|_| {
            panic!(
                "{channel}: timed out reading a {size}-byte frame — the writer                  almost certainly refused a body over this binding's bound"
            )
        });
        read.unwrap_or_else(|e| panic!("{channel}: every byte arrives in order: {e}"));
        write
            .await
            .expect("join the writer")
            .unwrap_or_else(|e| panic!("{channel}: the write completes: {e}"));

        assert_eq!(
            got, payload,
            "{channel}: a {size}-byte frame crosses whole, reassembled from \
             several transport messages (§4.0: a DATA body is bytes of the \
             §1.6 frame stream, not a frame)"
        );

        // ⛔ **The count, which is the half a payload comparison cannot see.**
        // A writer filling each message to this binding's bound uses exactly
        // `ceil(size / bound)`; one splitting on the other binding's bound uses
        // more.
        let owed = size.div_ceil(body_bound) as u64;
        assert_eq!(
            reader.message_count(),
            owed,
            "{channel}: {size} bytes at a {body_bound}-byte body bound is {owed} \
             transport message(s). A different count means the writer split on \
             another binding's bound — correct bytes, wrong framing."
        );
    }
}

/// ⛔ **One `write_frame` is ONE transport message** (§1.6 over §4.0).
///
/// ⭐ **This row exists because `entity-core-go` found the defect and nothing
/// here could.** `write_frame` wrote the 4-byte length prefix and the payload
/// as two `write_all` calls; the session's stream adapter turns each
/// `poll_write` into one transport message, so **every frame cost two messages
/// and the first carried only the length** — including the responder's very
/// first frame, where the hello then arrived in the *second* message.
///
/// ⚠ **It is legal and it was still wrong.** §4.0 says a `DATA` body is *"bytes
/// of the §1.6 frame stream"*, so a frame may span messages and a receiver must
/// reassemble by `len16` — which is why every row in this tree passed, why
/// `read_frame` never noticed, and why go's `ecs` and `tls13` checks cannot see
/// it either (one reassembles before matching, the other asserts an absence).
/// `plain`'s `plain_hello_is_first_frame_in_the_clear` asserts the *first*
/// message carries the hello, and that is the whole instrument.
///
/// ⛔ **So the assertion here is the COUNT, not the bytes.** A payload
/// comparison passes under either framing; `message_count` is what moves from
/// 2 to 1.
#[tokio::test]
async fn one_write_per_frame_so_one_transport_message_per_frame() {
    for channel in ["ecs", "plain", "tls13"] {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);

        let accepting = entity_peer::session_link::Accepting {
            plain: true,
            tls13: true,
        };
        let responder = tokio::spawn(async move {
            entity_peer::session_link::respond_any(Box::new(br), Box::new(bw), accepting).await
        });
        let initiator = entity_peer::session_link::initiate_on(channel, Box::new(ar), Box::new(aw))
            .await
            .unwrap_or_else(|e| panic!("{channel}: establishes: {e}"));
        let responder = responder
            .await
            .expect("join")
            .unwrap_or_else(|e| panic!("{channel}: responder establishes: {e}"));

        let mut writer = initiator.writer;
        let payload = b"a small frame's worth of ECF".to_vec();
        let sent = payload.clone();
        let write = tokio::spawn(async move {
            entity_wire::write_frame(&mut writer, &sent).await.unwrap();
            // A second frame, so the row distinguishes "one message per frame"
            // from "the first frame happens to be one message".
            entity_wire::write_frame(&mut writer, &sent).await.unwrap();
        });

        let mut reader = responder.reader;
        for n in 1..=2 {
            let got = entity_wire::read_frame(&mut reader, entity_wire::DEFAULT_MAX_FRAME_SIZE)
                .await
                .unwrap_or_else(|e| panic!("{channel}: frame {n} reads back: {e}"));
            assert_eq!(got, payload, "{channel}: frame {n} crosses whole");
        }
        write.await.expect("the writer finishes");

        assert_eq!(
            reader.message_count(),
            2,
            "{channel}: two frames are two transport messages. 4 means \
             `write_frame` is writing its length prefix separately again — \
             legal under §4.0, and it put the responder's hello in the SECOND \
             message, which go's plain_hello_is_first_frame_in_the_clear reads."
        );
    }
}

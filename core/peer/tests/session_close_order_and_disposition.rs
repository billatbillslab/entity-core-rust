//! ⛔ **§4.0 *Close* — STEP 1'S PLACEMENT IN §5.2's ORDER, AND STEP 3'S TWO
//! FACTS `[MUST]`** (§4.0 *Close* (1) and (3), *What a caller learns*; §5.2's
//! order ladder; landed 2026-10-13, built here 2026-10-20).
//!
//! ```text
//! … → the receive boundary (unnamed refusals, §4.11)
//!   → session not established?  (§4.2)
//!   → SESSION CLOSING?          (§4.0 Close (1))  → 503 session_closing, named
//!   → member types              (§5.2 step 1)     → 400 invalid_request
//!   → the address gate → … → the handler
//! ```
//!
//! ⛔ **THE ROWS HERE DRIVE AN INPUT THAT FAILS TWO STEPS**, which is the whole
//! discipline of an order file (`fold_refusal_order.rs`'s margin, and go's note
//! that *"an order row has to drive the input a wrongly placed earlier check
//! would refuse"*). A frame with a **mistyped `audience`** is `400 invalid_request`
//! at member types; on a closing session it must be `503 session_closing`
//! instead. A row that drove a well-formed frame would pass with the closing
//! step anywhere in the ladder.
//!
//! ⚠ **`audience` rather than `uri`, for `fold_refusal_order.rs`'s reason:** a
//! malformed `uri` and a foreign `uri` are both `400 invalid_request`, so the
//! two steps would be indistinguishable. Here the codes differ at every step.
//!
//! **What this file measured when it was written:** nothing refused anything.
//! §4.0 step 1 was unbuilt — this peer had no concept of *intending to close*,
//! so a shutdown reached every counterparty as step 4's **truncation** and
//! every outstanding request learned *outcome unknown* where the spec promised
//! *not admitted*. go named both halves (`R-5`) after reading our source.
#![cfg(not(target_arch = "wasm32"))]

use entity_peer::{remote, transport, PeerBuilder};

struct Linked {
    server: entity_peer::Peer,
    server_pid: String,
    remote: remote::RemoteConnection,
    _server_handle: tokio::task::JoinHandle<()>,
}

/// ⚠ **The `Peer` is RETAINED, and that is what the rows need.** §4.0 step 1's
/// subject is *a peer that intends to close*, and the intent is an act — the
/// `Peer::begin_close()` API — not a state a socket can infer. A fixture that
/// dropped the peer after `shared()` could only reach the flag by writing the
/// `AtomicBool` directly, which would measure the refusal and not the API that
/// is supposed to arm it.
async fn linked(server_seed: u8, client_seed: u8) -> Linked {
    use transport::Connector as _;
    use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
    let registry = MemoryTransportRegistry::new();

    let server = PeerBuilder::new()
        .identity_keypair(entity_crypto::IdentityKeypair::Ed25519(
            entity_crypto::Keypair::from_seed([server_seed; 32]),
        ))
        .build()
        .unwrap();
    let server_pid = server.peer_id().to_string();
    let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
    let shared = server.shared();
    server.start_engines(&shared);
    let shared_clone = shared.clone();
    let server_handle = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, shared_clone).await;
    });
    tokio::task::yield_now().await;

    let client = entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed(
        [client_seed; 32],
    ));
    let conn = MemoryConnector::new(registry.clone())
        .connect(&format!("memory://{}", server_pid))
        .await
        .unwrap();
    let remote = remote::perform_connect(conn, &client, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("§4.0 completes and `authenticate` is admitted");

    Linked {
        server,
        server_pid,
        remote,
        _server_handle: server_handle,
    }
}

fn empty_params() -> entity_entity::Entity {
    entity_entity::Entity::new(
        "system/params",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
    )
    .unwrap()
}

#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Served,
    Refused { status: u32, code: String },
}

/// ⚠ **Reads the decoded `code` KEY, never a substring of the body.** A code is
/// `(status, field, spelling)` and a byte scan measures only the last —
/// `AGENTS.md`'s *assert the pair*.
async fn drive(link: &Linked, request_id: &str, envelope: entity_entity::Envelope) -> Answer {
    use remote::RemoteEndpoint as _;
    let frame = entity_wire::encode_envelope(&envelope);
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        link.remote.dispatch_raw(request_id.to_string(), frame),
    )
    .await
    .expect("§4.1: every EXECUTE receives a response — a timeout here is a silent drop")
    .expect("the answer must be a response, not a transport error");

    if resp.status < 400 {
        return Answer::Served;
    }
    let val: ciborium::Value =
        ciborium::from_reader(resp.result.data.as_slice()).expect("error body decodes");
    let code = val
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("code")))
        .and_then(|(_, v)| v.as_text())
        .map(String::from)
        .unwrap_or_else(|| "<no code>".to_string());
    Answer::Refused {
        status: resp.status,
        code,
    }
}

/// An EXECUTE with no `author` and an `audience` of the caller's choosing.
/// (It was a mistyped `once` until `once` left the core at `0.8.3.40`, when it
/// became an unknown member that member types ignores.)
/// Hand-built because no builder in this tree can express a malformed member —
/// which is the enforcement point working, not an inconvenience.
fn unauthored_execute_with_audience(
    uri: &str,
    request_id: &str,
    audience: entity_ecf::Value,
) -> entity_entity::Envelope {
    let data = entity_wire::cbor_map_set_raw(
        &entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("audience"), audience),
            (entity_ecf::text("operation"), entity_ecf::text("get")),
            (entity_ecf::text("request_id"), entity_ecf::text(request_id)),
            (entity_ecf::text("uri"), entity_ecf::text(uri)),
        ])),
        "params",
        &entity_wire::encode_entity(&empty_params()),
    )
    .expect("splice params");
    entity_entity::Envelope::new(
        entity_entity::Entity::new(entity_types::TYPE_EXECUTE, data).expect("execute"),
    )
}

/// ⛔ **THE ORDER ROW — `503 session_closing` IS ABOVE MEMBER TYPES, and the
/// SAME FRAME answers `400 invalid_request` while the session is open.**
///
/// §5.2's floor states exactly this pair: *"an EXECUTE whose `uri` is not text
/// → `400 invalid_request`, named, on an open session, and `503
/// session_closing` on a closing one."*
///
/// ⭐ **One frame, two sessions, two answers — so the row cannot pass under a
/// different ordering.** Driving the closing case alone would pass against a
/// peer that answered `503` from anywhere in the ladder, including below member
/// types where it would have answered `400`.
#[tokio::test]
async fn session_closing_is_above_member_types_and_the_same_frame_moves() {
    let link = linked(171, 172).await;
    let uri = format!("/{}/system/tree", link.server_pid);

    // ── The control, FIRST and on an open session. Without it this row is
    // satisfied by a peer that 503s everything. ──
    assert!(
        !link.server.is_closing(),
        "fixture: the session must start open, or the control measures nothing"
    );
    assert_eq!(
        drive(
            &link,
            "clo-open",
            unauthored_execute_with_audience(&uri, "clo-open", entity_ecf::integer(5)),
        )
        .await,
        Answer::Refused {
            status: 400,
            code: "invalid_request".to_string()
        },
        "control: on an OPEN session a mistyped `audience` is member types' 400 — which is \
         the step the closing refusal has to beat"
    );

    // ── §4.0 step 1: the peer declares the intent. ──
    assert!(
        !link.server.begin_close(),
        "`begin_close` reports the PREVIOUS value, so the first call is false"
    );
    assert!(link.server.is_closing());
    assert!(
        link.server.begin_close(),
        "idempotent: a second call reports that the peer was already closing. §4.0 \
         describes a drain, not a mode a peer toggles — a peer that resumed admitting \
         would have told a caller *not admitted* about a session it then kept using"
    );

    // ── The same bytes, now on a closing session. ──
    assert_eq!(
        drive(
            &link,
            "clo-closing",
            unauthored_execute_with_audience(&uri, "clo-closing", entity_ecf::integer(5)),
        )
        .await,
        Answer::Refused {
            status: 503,
            code: "session_closing".to_string()
        },
        "§4.0 Close step 1 / §5.2's ladder: on a CLOSING session the closing step answers \
         before anything in the request is read — so the member-types 400 the control \
         just measured must NOT be the answer here"
    );
}

/// ⛔ **A WELL-FORMED, IN-SCOPE REQUEST IS REFUSED TOO, and nothing in it is
/// judged.**
///
/// ⚠ **The second half is what makes this more than a duplicate of the order
/// row.** §5.2: the closing refusal *"refuses every request that passed the
/// boundary, **before anything in it is read**"* — so a request that would
/// have been **served** is refused, not merely one that was already doomed.
/// A row driving only malformed input cannot tell *refuses everything* from
/// *refuses what it was going to refuse anyway*.
#[tokio::test]
async fn a_request_that_would_have_been_served_is_refused_once_the_peer_is_closing() {
    let link = linked(173, 174).await;
    let resource = entity_capability::ResourceTarget {
        targets: vec![format!("/{}/system/type/", link.server_pid)],
        exclude: vec![],
    };
    let build = |request_id: &str| {
        remote::build_authenticated_execute(
            &entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([174; 32])),
            &link.remote.capability,
            &link.remote.auth_included,
            &std::collections::HashMap::new(),
            request_id,
            &format!("/{}/system/tree", link.server_pid),
            &link.server_pid,
            "get",
            &empty_params(),
            Some(&resource),
            None,
            None,
            entity_hash::default_hash_format(),
        )
        .expect("build execute")
    };

    assert_eq!(
        drive(&link, "clo-served", build("clo-served")).await,
        Answer::Served,
        "control: this exact request is SERVED while the session is open"
    );

    link.server.begin_close();

    assert_eq!(
        drive(&link, "clo-refused", build("clo-refused")).await,
        Answer::Refused {
            status: 503,
            code: "session_closing".to_string()
        },
        "§4.0 Close step 1: a request that WOULD have been served is refused once the \
         peer has stopped admitting — *not admitted*, which is the fact the caller may \
         act on (§4.0 *What a caller learns*)"
    );
}

/// ⛔ **STEP 3 — *NOT ADMITTED* AND *OUTCOME UNKNOWN* ARE TWO FACTS, AND THE
/// BINDING DECIDES WHICH `[MUST]`** (§4.0 *Close* (3) and (4)).
///
/// > *"Over a secure binding it was sent by the other end (C-2), so each of the
/// > receiver's requests outstanding on that session was **not admitted**. Over
/// > a binding that is not secure anyone on the path can write a `CLOSE`, so it
/// > ends the direction and proves nothing more: requests outstanding at it
/// > have an **unknown** outcome, as after `connection_broken`."*
///
/// ⭐ **All four cells of the matrix, because three of the four answer the same
/// way and a row that drove only the `true`/secure cell would pass against a
/// peer that ignored the binding entirely.** That peer is not hypothetical: it
/// is the honest reading of *"a `CLOSE` means not admitted"*, and it reports
/// *not admitted* over `plain`, where it invites a resend of work that may
/// already have run.
///
/// ⚠ **A unit row and not a wire drive, on purpose.** The wire half — making a
/// counterparty send a `CLOSE` and reading what the awaiting caller is told —
/// is `channel_bindings_carry_a_session.rs`'s territory and needs a live peer
/// per binding; what cannot be driven that way is the `plain` cell, because
/// this peer does not serve `plain` unless an operator says so (§4.4 rule 3).
/// This row is the rule; the binding's own file is the traffic.
#[test]
fn the_close_disposition_reads_the_binding_and_not_only_the_close() {
    use entity_peer::session_link::CloseDisposition;
    use entity_protocol::channel::{CHANNEL_ECS, CHANNEL_PLAIN, CHANNEL_TLS13};

    for secure in [CHANNEL_ECS, CHANNEL_TLS13] {
        assert_eq!(
            CloseDisposition::read(true, secure),
            CloseDisposition::NotAdmitted,
            "a CLOSE over {secure} was sent by the other end (C-2), so an outstanding \
             request was NOT ADMITTED"
        );
        assert_eq!(
            CloseDisposition::read(false, secure),
            CloseDisposition::OutcomeUnknown,
            "{secure} without a CLOSE is step 4's truncation — outcome unknown, however \
             clean the binding's own close signal looked"
        );
    }

    assert_eq!(
        CloseDisposition::read(true, CHANNEL_PLAIN),
        CloseDisposition::OutcomeUnknown,
        "⛔ the cell that discriminates: over `plain` anyone on the path can write a \
         CLOSE, so it proves nothing more than that the direction ended. Answering \
         NotAdmitted here is the fail-open direction — it tells a caller to resend work \
         that may have run"
    );
    assert_eq!(
        CloseDisposition::read(false, CHANNEL_PLAIN),
        CloseDisposition::OutcomeUnknown
    );

    // An unregistered name is not secure, and that is the fail-closed answer
    // rather than a panic: `is_secure` answers `false` for anything it does not
    // know, so a binding this peer has never heard of cannot earn the stronger
    // fact.
    assert_eq!(
        CloseDisposition::read(true, "quic-someday"),
        CloseDisposition::OutcomeUnknown,
        "a name no §4.0a row registers is not a secure binding"
    );

    // §6.12's code for the unknown case, and the absence of one for the other:
    // §4.0 gives the caller the FACT, and the only coded form of *not admitted*
    // is a `503 session_closing` the other end signed.
    assert_eq!(
        CloseDisposition::OutcomeUnknown.as_str(),
        "connection_broken"
    );
}

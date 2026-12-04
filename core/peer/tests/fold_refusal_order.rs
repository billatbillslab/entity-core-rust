//! ⛔ **§5.2's REFUSAL ORDER AS FOLDED — resource admission, then handler
//! resolution, then scope `[MUST]`** (`0.8.3.29`; §5.2's order and §6.5's
//! chain, which are now the same list).
//!
//! ```text
//! … → the chain → resource admission (400 invalid_path)
//!               → handler resolution (404 handler_not_found)
//!               → scope             (403 capability_denied)
//!               → validity → revocation → the handler's grant → …
//! ```
//!
//! ⛔ **EVERY ROW HERE DRIVES AN INPUT THAT FAILS TWO STEPS, and that is the
//! whole discipline of an order file.** go's note on this exact fold: *"an
//! order row has to drive the input a wrongly placed earlier check would
//! refuse"* — go's own tests passed with two of these out of order, and
//! keystone found it (G-K32-1/-2). A row that fails only the step it names
//! passes under every ordering and measures nothing.
//!
//! ⚠ **This is a WIRE drive, because the order under test is the dispatcher's.**
//! The three checks live in `entity_peer::connection::dispatch_request`, each in
//! a different function; no in-process row can see which one answers first.
//!
//! **What this file measured when it was written** (the dispatcher before
//! `0.8.3.29`): row 2 answered `403 capability_denied` where the fold says
//! `404` — the `handlers`-dimension check ran above handler resolution — and
//! row 3's inadmissible `exclude` was **not refused at all**, because admission
//! read `targets` and nothing else.
#![cfg(not(target_arch = "wasm32"))]

use entity_peer::{remote, transport, PeerBuilder};

struct Linked {
    client: entity_crypto::IdentityKeypair,
    server_pid: String,
    remote: remote::RemoteConnection,
    _server_handle: tokio::task::JoinHandle<()>,
}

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
        client,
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
    // The decoded `code` KEY, never a substring of the body: a code is
    // `(status, field, spelling)` and a byte scan measures only the last.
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

#[allow(clippy::too_many_arguments)]
async fn request(
    link: &Linked,
    request_id: &str,
    uri: &str,
    operation: &str,
    resource: Option<&entity_capability::ResourceTarget>,
) -> Answer {
    let envelope = remote::build_authenticated_execute(
        &link.client,
        &link.remote.capability,
        &link.remote.auth_included,
        &std::collections::HashMap::new(),
        request_id,
        uri,
        &link.server_pid,
        operation,
        &empty_params(),
        resource,
        None,
        None,
    )
    .expect("build execute");
    drive(link, request_id, envelope).await
}

/// A target inside the connection grant, so a row not refused by the step under
/// test is refused by nothing at all.
fn in_grant_resource(server_pid: &str) -> entity_capability::ResourceTarget {
    entity_capability::ResourceTarget {
        targets: vec![format!("/{}/system/type/", server_pid)],
        exclude: vec![],
    }
}

/// **Row 0 — the control.** Without it every row below is satisfied by a peer
/// that refuses all traffic.
#[tokio::test]
async fn row0_an_ordinary_in_scope_request_is_served() {
    let link = linked(141, 142).await;
    let resource = in_grant_resource(&link.server_pid);
    assert_eq!(
        request(
            &link,
            "ord-row0",
            &format!("/{}/system/tree", link.server_pid),
            "get",
            Some(&resource),
        )
        .await,
        Answer::Served,
        "control: the ladder admits an ordinary request, so each row below measures its \
         own step rather than a peer that refuses everything"
    );
}

/// ⛔ **ROW 1 — ADMISSION PRECEDES HANDLER RESOLUTION.** An inadmissible
/// `targets` entry on a path that resolves to **no handler**: `400
/// invalid_path`, not `404`.
///
/// §5.2's reason: *"an inadmissible path is a fault in the caller's own bytes:
/// its answer depends on nothing the caller is or holds, so it is the same for
/// every caller and reveals nothing about authority or existence."* A `404`
/// here would reveal the absence of a handler to a caller whose bytes were
/// never readable.
#[tokio::test]
async fn row1_an_inadmissible_target_beats_a_missing_handler() {
    let link = linked(143, 144).await;
    let resource = entity_capability::ResourceTarget {
        // `./` canonicalizes to NEVER_MATCH (§1.4, §5.4).
        targets: vec!["./escape".to_string()],
        exclude: vec![],
    };
    assert_eq!(
        request(
            &link,
            "ord-row1",
            // No handler is registered here, and the caller holds no
            // `handlers` scope over it either — so this input fails THREE
            // steps and only admission may answer it.
            &format!("/{}/no/such/handler", link.server_pid),
            "get",
            Some(&resource),
        )
        .await,
        Answer::Refused {
            status: 400,
            code: "invalid_path".to_string()
        },
        "§6.5: resource admission is ahead of handler resolution and of scope"
    );
}

/// ⛔ **ROW 2 — HANDLER RESOLUTION PRECEDES SCOPE, AND THIS IS THE ROW THAT WAS
/// RED.** A path with **no handler** that the caller's `handlers` scope also
/// does not cover: `404 handler_not_found`, not `403 capability_denied`.
///
/// ⚠ **Measured at this seat before the fold: `403 capability_denied`.** The
/// `handlers`-dimension check sat above `resolve_handler`, so the scope step
/// answered an input whose `404` the fold makes first. §5.2: *"Handler
/// resolution precedes scope because `check_permission` takes the resolved
/// handler as input."*
///
/// ⚠ **The resource target is admissible and in-grant**, so admission (row 1)
/// cannot be what answers this.
#[tokio::test]
async fn row2_a_missing_handler_beats_an_out_of_scope_handlers_dimension() {
    let link = linked(145, 146).await;
    let resource = in_grant_resource(&link.server_pid);
    assert_eq!(
        request(
            &link,
            "ord-row2",
            &format!("/{}/no/such/handler", link.server_pid),
            "get",
            Some(&resource),
        )
        .await,
        Answer::Refused {
            status: 404,
            code: "handler_not_found".to_string()
        },
        "§5.2/§6.5: the `404` comes before the `403`. Mutation: move the \
         `handlers`-dimension check back above `resolve_handler` and this row reads \
         `403 capability_denied`, which is what this tree emitted"
    );
}

/// ⛔ **ROW 3 — ADMISSION COVERS `exclude`, WHICH WAS NOT ADMITTED AT ALL**
/// (F157). Every other part of this request is valid and in-grant: a handler
/// resolves, the operation is covered, the target is covered. The only thing
/// wrong with it is an `exclude` entry with an empty segment.
///
/// ⚠ **Before the fold this request was refused by nothing** — the admission
/// loop read `rt.targets` and never looked at `rt.exclude`. That is the
/// fail-open direction, and it compounds: an *unmatchable* exclude that reaches
/// `effective_targets` covers no target at all (`matches_pattern` is false on
/// `NEVER_MATCH`), so the operation runs wider than the caller asked for.
#[tokio::test]
async fn row3_an_inadmissible_exclude_is_refused_like_a_target() {
    let link = linked(147, 148).await;
    let resource = entity_capability::ResourceTarget {
        targets: vec![format!("/{}/system/type/", link.server_pid)],
        exclude: vec![format!("/{}/system//type/secret", link.server_pid)],
    };
    assert_eq!(
        request(
            &link,
            "ord-row3",
            &format!("/{}/system/tree", link.server_pid),
            "get",
            Some(&resource),
        )
        .await,
        Answer::Refused {
            status: 400,
            code: "invalid_path".to_string()
        },
        "F157: each entry of `targets` AND of `exclude` is admitted. Mutation: drop \
         `exclude` from `admit_resource_target`'s chain and this row is SERVED"
    );
}

/// ⛔ **ROW 4 — AND NOTHING ELSE. The over-refusal direction, which is the one
/// go shipped.**
///
/// A target whose first segment is not a peer-id breaks no §1.4 path rule and
/// canonicalizes to itself, so **admission admits it** and the answer comes
/// from scope. go ran the whole of `ValidateAbsolutePath` at this step and
/// refused `exclude: ["/*/secret"]` `400` until `13352ad`; this seat ran it on
/// every non-pattern target, which refuses this input for a reason the fold
/// does not allow.
///
/// ⚠ **The assertion is `403`, not "not-400"**, because *"a row that asserts
/// only the status cannot see a wrong code"* — and here the whole question is
/// which step answered.
#[tokio::test]
async fn row4_a_non_peer_id_first_segment_is_admitted_and_answered_by_scope() {
    let link = linked(149, 150).await;
    let resource = entity_capability::ResourceTarget {
        targets: vec!["/not-a-peer-id/x".to_string()],
        exclude: vec![],
    };
    assert_eq!(
        request(
            &link,
            "ord-row4",
            &format!("/{}/system/tree", link.server_pid),
            "get",
            Some(&resource),
        )
        .await,
        Answer::Refused {
            status: 403,
            code: "capability_denied".to_string()
        },
        "F157: admission is a null byte, an empty segment, or a NEVER_MATCH form — and \
         `validate_absolute_path`'s peer-id test is not an admission rule, because an \
         entry may be a pattern"
    );
}

/// ⛔ **ROW 5 — a pattern `exclude` naming every peer is ADMISSIBLE.** The
/// input go's defect refused, driven here directly.
#[tokio::test]
async fn row5_a_cross_peer_pattern_exclude_is_admissible() {
    let link = linked(151, 152).await;
    let resource = entity_capability::ResourceTarget {
        targets: vec![format!("/{}/system/type/", link.server_pid)],
        // First segment `*`: `validate_absolute_path` refuses this, admission
        // does not. It canonicalizes to itself, not to NEVER_MATCH — only a
        // *leading* `*/` is unmatchable.
        exclude: vec!["/*/secret".to_string()],
    };
    assert_eq!(
        request(
            &link,
            "ord-row5",
            &format!("/{}/system/tree", link.server_pid),
            "get",
            Some(&resource),
        )
        .await,
        Answer::Served,
        "`exclude: [\"/*/secret\"]` is a legitimate caller exclude and is admitted; it \
         excludes nothing the target covers, so the request runs"
    );
}

/// ⛔ **ROW 6 — MEMBER TYPES IS AHEAD OF THE CONNECT `409`** (§4.7 **step
/// 1a**, `0.8.3.29`: after pre-admission, before step 2's `501` and step 3's
/// `409`).
///
/// A **second `authenticate`** — which is `409
/// connection_already_established` — carrying `resource: {targets: 5}`. The
/// `400` wins, because no later step can read a member it cannot type and
/// *"every EXECUTE path shares this one rule."*
///
/// ⚠ **The control is the same frame with a well-typed `resource`**, which must
/// still be `409`: without it this row passes against a peer that refuses every
/// second `authenticate` with a `400`.
#[tokio::test]
async fn row6_member_types_beats_the_connect_409() {
    let link = linked(153, 154).await;
    let connect_uri = format!("/{}/system/protocol/connect", link.server_pid);

    let malformed = connect_execute_with_resource(
        &connect_uri,
        "ord-row6",
        "authenticate",
        // §5.2's own worked example of what a floor gets wrong: `targets` is
        // well-formed CBOR and not a list.
        entity_ecf::Value::Map(vec![(
            entity_ecf::text("targets"),
            entity_ecf::Value::Integer(5.into()),
        )]),
    );
    assert_eq!(
        drive(&link, "ord-row6", malformed).await,
        Answer::Refused {
            status: 400,
            code: "invalid_request".to_string()
        },
        "§4.7 step 1a: member types is numbered ahead of the 409"
    );

    let well_typed = connect_execute_with_resource(
        &connect_uri,
        "ord-row6b",
        "authenticate",
        entity_ecf::Value::Map(vec![(
            entity_ecf::text("targets"),
            entity_ecf::Value::Array(vec![entity_ecf::text(format!(
                "/{}/system/type/",
                link.server_pid
            ))]),
        )]),
    );
    assert_eq!(
        drive(&link, "ord-row6b", well_typed).await,
        Answer::Refused {
            status: 409,
            code: "connection_already_established".to_string()
        },
        "control: with a well-typed `resource` the same frame is the 409 — so row 6 \
         measures the step and not a peer that 400s every second `authenticate`"
    );
}

/// ⛔ **ROW 7 — MEMBER TYPES IS AHEAD OF THE SIGNATURE STEP.** An EXECUTE
/// carrying **no `author`**, which is `401 authentication_failed` at §5.2's
/// signature step (B C-14), and a `once` that is not a boolean. The `400` wins.
///
/// ⚠ **`once` rather than `uri`, deliberately:** a malformed `uri` and a
/// foreign `uri` are both `400 invalid_request`, so a row built on the address
/// gate could not tell which step answered. The two codes here differ.
#[tokio::test]
async fn row7_member_types_beats_the_signature_step() {
    let link = linked(155, 156).await;
    let uri = format!("/{}/system/tree", link.server_pid);

    let malformed = unauthored_execute_with_once(&uri, "ord-row7", entity_ecf::text("yes"));
    assert_eq!(
        drive(&link, "ord-row7", malformed).await,
        Answer::Refused {
            status: 400,
            code: "invalid_request".to_string()
        },
        "§5.2: member types is the FIRST step, ahead of the signature"
    );

    // ⭐ **The control, and it pins a second rule for free.** `once: FALSE`, not
    // `true`: `once: true` with no `author` is itself `400 invalid_request`
    // (§4.2b item 1 — the record's key is `(author, request_id)`, so there is
    // none), which would make the control measure that step instead. And
    // `once: false` **is the same request as no `once`** (§3.2, §4.2b), so this
    // frame must reach the signature step exactly as a frame with no `once`
    // does.
    let well_typed =
        unauthored_execute_with_once(&uri, "ord-row7b", entity_ecf::Value::Bool(false));
    assert_eq!(
        drive(&link, "ord-row7b", well_typed).await,
        Answer::Refused {
            status: 401,
            code: "authentication_failed".to_string()
        },
        "control: with a well-typed `once` the same frame is the signature step's 401"
    );
}

/// A connect EXECUTE carrying a `resource` of the caller's choosing. Hand-built
/// because no builder here can express a malformed member — which is the
/// enforcement point working.
fn connect_execute_with_resource(
    uri: &str,
    request_id: &str,
    operation: &str,
    resource: entity_ecf::Value,
) -> entity_entity::Envelope {
    let data = entity_wire::cbor_map_set_raw(
        &entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("operation"), entity_ecf::text(operation)),
            (entity_ecf::text("request_id"), entity_ecf::text(request_id)),
            (entity_ecf::text("resource"), resource),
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

/// An EXECUTE with no `author` and a `once` of the caller's choosing.
fn unauthored_execute_with_once(
    uri: &str,
    request_id: &str,
    once: entity_ecf::Value,
) -> entity_entity::Envelope {
    let data = entity_wire::cbor_map_set_raw(
        &entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("once"), once),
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

/// ⛔ **ROW 8 — A CONNECT EXECUTE CARRIES NONE OF THE FIVE** (§4.2a; §4.7 step
/// 4, `0.8.3.29` D-6/D-13). Each is `400 invalid_request`.
///
/// > *"Each binds a request to an author, and a connect operation has no author
/// > and no signature, so on one they are claims nobody signed; honouring one
/// > and ignoring it answer one input two ways."*
///
/// ⚠ **`audience` is driven too**, and it is the member that does not follow
/// from the others: §4.2a requires `audience` *with `author`*, so an `audience`
/// alone reads as harmless. go **served one as the session's own** until D-6.
#[tokio::test]
async fn row8_a_connect_execute_carries_none_of_the_five() {
    let link = linked(157, 158).await;
    let uri = format!("/{}/system/protocol/connect", link.server_pid);
    let a_hash = entity_hash::Hash::compute("system/peer", b"anybody");

    let cases: Vec<(&str, entity_ecf::Value)> = vec![
        (
            "author",
            entity_ecf::Value::Bytes(a_hash.to_bytes().to_vec()),
        ),
        (
            "capability",
            entity_ecf::Value::Bytes(a_hash.to_bytes().to_vec()),
        ),
        ("audience", entity_ecf::text(link.server_pid.clone())),
        (
            "expires_at",
            entity_ecf::Value::Integer(9_999_999_999_999u64.into()),
        ),
        ("once", entity_ecf::Value::Bool(true)),
    ];
    for (i, (member, value)) in cases.into_iter().enumerate() {
        let rid = format!("ord-row8-{i}");
        let env = connect_execute_with(&uri, &rid, "ping", vec![(member, value)]);
        assert_eq!(
            drive(&link, &rid, env).await,
            Answer::Refused {
                status: 400,
                code: "invalid_request".to_string()
            },
            "a connect `ping` carrying `{member}` is `400 invalid_request` at §4.7 step 4"
        );
    }

    // ⭐ The control: the same `ping` with none of the five is SERVED, so the
    // row measures the members and not the connect path.
    // ⚠ **Real `ping` params, not `empty_params()`**: the pong path judges the
    // params type and answers `400 invalid_params` to anything else, which
    // would make the control fail for a reason that has nothing to do with the
    // five members.
    let env = connect_execute_with_params(&uri, "ord-row8-ok", "ping", vec![], &ping_params());
    assert_eq!(
        drive(&link, "ord-row8-ok", env).await,
        Answer::Served,
        "control: a bare connect `ping` is answered — §4.2 pre-authorizes connect"
    );
}

/// ⛔ **ROW 9 — STEP 4 IS BELOW STEP 2's `501` AND STEP 3's `409`** (`0.8.3.29`
/// D-7/D-13): *"an unimplemented operation is still `501` and a second
/// `authenticate` still `409`, whatever these members hold."*
#[tokio::test]
async fn row9_the_501_and_the_409_beat_the_connect_member_refusal() {
    let link = linked(159, 160).await;
    let uri = format!("/{}/system/protocol/connect", link.server_pid);
    let a_hash = entity_hash::Hash::compute("system/peer", b"anybody");
    let author = || {
        (
            "author",
            entity_ecf::Value::Bytes(a_hash.to_bytes().to_vec()),
        )
    };

    // Step 2: an operation this peer does not implement, carrying `author` and
    // `once: true` as well.
    let env = connect_execute_with(
        &uri,
        "ord-row9a",
        "no-such-connect-op",
        vec![author(), ("once", entity_ecf::Value::Bool(true))],
    );
    assert_eq!(
        drive(&link, "ord-row9a", env).await,
        Answer::Refused {
            status: 501,
            code: "unsupported_operation".to_string()
        },
        "D-7: `once: true` on an unimplemented connect operation is the `501`, not the \
         `400` — step 2 is above step 4"
    );

    // Step 3: a second `authenticate`, carrying the same members.
    let env = connect_execute_with(
        &uri,
        "ord-row9b",
        "authenticate",
        vec![author(), ("once", entity_ecf::Value::Bool(true))],
    );
    assert_eq!(
        drive(&link, "ord-row9b", env).await,
        Answer::Refused {
            status: 409,
            code: "connection_already_established".to_string()
        },
        "D-7: and on a second `authenticate` it is the `409` — step 3 is above step 4"
    );
}

/// ⛔ **ROW 10 — THE SENDER HALF: THIS PEER SENDS CONNECT OPERATIONS BARE,
/// FROM EVERY PATH** (§4.2a; D-6).
///
/// ⚠ **The keepalive was never the exposure, and checking only it is the
/// mistake go names.** `keepalive.rs` has always built through
/// `build_connect_execute_at`; the general path — `Peer::execute` →
/// `make_execute_fn` → `remote::send_execute` — **authored** anything it was
/// given, connect path included. The fix is in `send_execute`, the one outbound
/// authoring path, so a handler's sub-dispatch gets it too.
///
/// ⭐ **This row is a round trip against our own receiving half**, which is the
/// only instrument that sees both: an authored connect frame is `400` at row 8,
/// so a `200` here proves the frame left bare.
#[tokio::test]
async fn row10_this_peer_sends_connect_operations_bare_from_the_general_path() {
    use remote::RemoteEndpoint;
    let link = linked(161, 162).await;
    let uri = format!("/{}/system/protocol/connect", link.server_pid);
    let params = ping_params();

    let resp = remote::send_execute(
        &link.remote as &dyn RemoteEndpoint,
        &link.client,
        &uri,
        "ping",
        &params,
        // ⚠ A `resource` IS passed, and it must be dropped with the rest: a
        // connect operation is answered before verification and reads none of
        // it. A sender that kept it would put an unsigned claim on an unsigned
        // frame.
        Some(&in_grant_resource(&link.server_pid)),
        None,
        None,
        &std::collections::HashMap::new(),
        None,
    )
    .await
    .expect("the ping round-trips");

    assert_eq!(
        resp.status, 200,
        "the general execute path must send a connect operation BARE — a `400 \
         invalid_request` here is this peer authoring one and its own step 4 refusing it \
         (D-6). Mutation: delete the connect arm at the top of `send_execute` and this \
         row reads 400"
    );
}

/// `system/network/ping` params — both members the pong path reads.
fn ping_params() -> entity_entity::Entity {
    entity_entity::Entity::new(
        "system/network/ping",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("sequence"),
                entity_ecf::Value::Integer(7u64.into()),
            ),
            (
                entity_ecf::text("timestamp"),
                entity_ecf::Value::Integer(1_700_000_000_000u64.into()),
            ),
        ])),
    )
    .unwrap()
}

/// A connect EXECUTE with `extra` members of the caller's choosing.
fn connect_execute_with(
    uri: &str,
    request_id: &str,
    operation: &str,
    extra: Vec<(&str, entity_ecf::Value)>,
) -> entity_entity::Envelope {
    connect_execute_with_params(uri, request_id, operation, extra, &empty_params())
}

fn connect_execute_with_params(
    uri: &str,
    request_id: &str,
    operation: &str,
    extra: Vec<(&str, entity_ecf::Value)>,
    params: &entity_entity::Entity,
) -> entity_entity::Envelope {
    let mut entries = vec![
        (entity_ecf::text("operation"), entity_ecf::text(operation)),
        (entity_ecf::text("request_id"), entity_ecf::text(request_id)),
        (entity_ecf::text("uri"), entity_ecf::text(uri)),
    ];
    for (k, v) in extra {
        entries.push((entity_ecf::text(k), v));
    }
    let data = entity_wire::cbor_map_set_raw(
        &entity_ecf::to_ecf(&entity_ecf::Value::Map(entries)),
        "params",
        &entity_wire::encode_entity(params),
    )
    .expect("splice params");
    entity_entity::Envelope::new(
        entity_entity::Entity::new(entity_types::TYPE_EXECUTE, data).expect("execute"),
    )
}

/// ⛔ **ROW 11 — OPERATION-EXISTENCE BEATS THE `once` STEP, AND BOTH ARE
/// `501`** (§5.2's order, `0.8.3.29`: *"a `once` request naming an operation
/// the handler does not implement is `501 unsupported_operation` and is not
/// recorded"*).
///
/// ⚠ **THIS IS THE ROW A STATUS-ONLY ASSERTION CANNOT WRITE.** Both answers
/// are `501`; only the `code` differs — `unsupported_operation` against
/// `once_unsupported`. `AGENTS.md` has the general form of this: *a row that
/// asserts only the `status` cannot see a wrong `code`.* Measured here before
/// the fix: `501 once_unsupported`, because our operation-existence refusal is
/// the handler's own `NotSupported` raised **inside** `handle()`, which runs
/// after the `once` step.
///
/// ⚠ **`once: true` needs `author` and `expires_at` to get past the structure
/// step** (§4.2b item 1), so the frame carries both — and it must still not be
/// recorded, which is the reason the order matters.
#[tokio::test]
async fn row11_operation_existence_beats_the_once_step() {
    // ⛔ **The CLIENT IS THE SERVER'S OWN IDENTITY, and that is forced rather
    // than convenient.** §6.5 forbids answering `501` to a request
    // `check_permission` would refuse (the `0.8.2.30` operation-set oracle), so
    // a row about the `501` has to get *past* scope — and a bare peer's
    // connection grant is `system/tree:get` and nothing else, so **every**
    // other operation is `403 capability_denied` and the two `501`s are
    // unreachable. A connection authenticating as the peer's own identity
    // receives the §6.9a owner grant (`handlers: ["*"], operations: ["*"]`),
    // which is the smallest fixture that reaches the step at all.
    //
    // ⚠ Written with two different seeds first: the row answered `403
    // capability_denied`, i.e. it was measuring the scope step.
    let link = linked(165, 165).await;
    let resource = in_grant_resource(&link.server_pid);

    // A `once: true` request naming an operation `system/tree` does not
    // implement. `build_authenticated_execute` carries `author`, `capability`
    // and `audience`; `once` and `expires_at` are spliced in.
    let answer = request_with_once(
        &link,
        "ord-row11",
        &format!("/{}/system/tree", link.server_pid),
        "no-such-operation",
        Some(&resource),
    )
    .await;
    assert_eq!(
        answer,
        Answer::Refused {
            status: 501,
            code: "unsupported_operation".to_string()
        },
        "§5.2: operation-existence is ahead of the `once` step. A `501 once_unsupported` \
         here is the two steps inverted — the same status, the wrong code, and a row \
         asserting only the status would read green"
    );

    // ⭐ The control: `once: true` on an operation the handler DOES implement
    // reaches the `once` step and gets its refusal, because this peer does not
    // offer `once`.
    let answer = request_with_once(
        &link,
        "ord-row11b",
        &format!("/{}/system/tree", link.server_pid),
        "get",
        Some(&resource),
    )
    .await;
    assert_eq!(
        answer,
        Answer::Refused {
            status: 501,
            code: "once_unsupported".to_string()
        },
        "control: on an implemented operation the `once` step still answers — so row 11 \
         measures the ORDER and not the absence of one of the two steps"
    );
}

/// An authored EXECUTE carrying `once: true` and an `expires_at`, spliced into
/// the builder's output so the signature covers them.
async fn request_with_once(
    link: &Linked,
    request_id: &str,
    uri: &str,
    operation: &str,
    resource: Option<&entity_capability::ResourceTarget>,
) -> Answer {
    let identity = link.client.peer_entity().expect("client identity");
    let params = empty_params();
    let mut entries = vec![
        (
            entity_ecf::text("author"),
            entity_ecf::Value::Bytes(identity.content_hash.to_bytes().to_vec()),
        ),
        (
            entity_ecf::text("audience"),
            entity_ecf::text(link.server_pid.clone()),
        ),
        (
            entity_ecf::text("capability"),
            entity_ecf::Value::Bytes(link.remote.capability.content_hash.to_bytes().to_vec()),
        ),
        // §4.2b item 1: `once: true` owes both of these at the structure step,
        // which is well before the two steps this row is about.
        (
            entity_ecf::text("expires_at"),
            entity_ecf::Value::Integer(9_999_999_999_999u64.into()),
        ),
        (entity_ecf::text("once"), entity_ecf::Value::Bool(true)),
        (entity_ecf::text("operation"), entity_ecf::text(operation)),
        (entity_ecf::text("request_id"), entity_ecf::text(request_id)),
        (entity_ecf::text("uri"), entity_ecf::text(uri)),
    ];
    if let Some(rt) = resource {
        entries.push((
            entity_ecf::text("resource"),
            entity_ecf::Value::Map(vec![(
                entity_ecf::text("targets"),
                entity_ecf::Value::Array(rt.targets.iter().map(entity_ecf::text).collect()),
            )]),
        ));
    }
    let data = entity_wire::cbor_map_set_raw(
        &entity_ecf::to_ecf(&entity_ecf::Value::Map(entries)),
        "params",
        &entity_wire::encode_entity(&params),
    )
    .expect("splice params");
    let execute = entity_entity::Entity::new(entity_types::TYPE_EXECUTE, data).expect("execute");

    // Signed for real: the row must reach the handler step, not the signature.
    let sig_bytes = link.client.sign(&execute.content_hash.to_bytes());
    let sig = entity_entity::Entity::new(
        entity_entity::TYPE_SIGNATURE,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("algorithm"),
                entity_ecf::text(link.client.key_type().label()),
            ),
            (
                entity_ecf::text("signature"),
                entity_ecf::Value::Bytes(sig_bytes),
            ),
            (
                entity_ecf::text("signer"),
                entity_ecf::Value::Bytes(identity.content_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("target"),
                entity_ecf::Value::Bytes(execute.content_hash.to_bytes().to_vec()),
            ),
        ])),
    )
    .expect("signature entity");

    let mut envelope = entity_entity::Envelope::new(execute);
    envelope.include(identity);
    envelope.include(link.remote.capability.clone());
    envelope.include(sig);
    for (h, ent) in &link.remote.auth_included {
        if envelope.find_included(h).is_none() {
            envelope.include(ent.clone());
        }
    }
    drive(link, request_id, envelope).await
}

// ─────────────────────────────────────────────────────────────────────────
// post-`0.8.3.29` DRAFT 1 — D-15 and D-16, at the step that answers them.
//
// ⛔ **BOTH ROWS FAIL TWO STEPS, and that is what makes them order rows.**
// Each target below is also OUT OF THE CALLER'S GRANT, so a seat that refuses
// it one step late answers `403 capability_denied` — which is exactly what
// this seat and py measured before the ruling. A row driving an in-grant
// target would pass under either placement and measure nothing.
//
// ⛔ **AND EVERY REFUSED INPUT IS PAIRED WITH AN ADMITTED ONE** (F165 /
// `GUIDE-CONFORMANCE` §2.4a). The admitted half is not decoration: it is the
// half that catches the over-refusal direction, which is the direction this
// tree was wrong in at the tree boundary (`char::is_control` took C1 with it).
// ─────────────────────────────────────────────────────────────────────────

/// ⛔ **ROW 12 — D-16: A CONTROL CHARACTER IS REFUSED AT ADMISSION, AHEAD OF
/// SCOPE `[MUST]`** (post-`0.8.3.29` D-16 rule 3).
///
/// ⚠ **Measured at this seat before the ruling: `404 not_found`** — the entry
/// passed admission and scope and reached the handler, and the control
/// character was first seen at the store boundary (go's R-19-2). The harm is
/// not that the path was acted on; it never was. It is that **one input had
/// three answers depending on the caller's grant** — `400`, `403` or `404` —
/// where §6.5 gives it one.
#[tokio::test]
async fn row12_a_control_character_in_a_target_is_refused_at_admission_not_by_scope() {
    let link = linked(161, 162).await;
    for (probe, what) in [
        ("\u{01}", "U+0001, the vector's own probe value"),
        ("\u{7f}", "U+007F DEL, the other end of the set"),
    ] {
        let resource = entity_capability::ResourceTarget {
            // ⚠ Deliberately OUT of the connection grant — this is the second
            // step the input fails.
            targets: vec![format!("/{}/out/of/grant/a{probe}b", link.server_pid)],
            exclude: vec![],
        };
        assert_eq!(
            request(
                &link,
                &format!("ord-row12-{}", probe.escape_debug()),
                &format!("/{}/system/tree", link.server_pid),
                "get",
                Some(&resource),
            )
            .await,
            Answer::Refused {
                status: 400,
                code: "invalid_path".to_string()
            },
            "D-16 ({what}): §1.4's control characters are refused at §6.5 admission, above \
             scope. Mutation: move `path_rules_hold` out of `inadmissible_resource_entry` \
             and this row reads `403 capability_denied` — a status-only assertion would \
             not have seen that either, which is why the code is asserted with it"
        );
    }
}

/// ⛔ **ROW 13 — D-16's ADMITTED HALF: C1 AND SPACE ARE NOT CONTROL CHARACTERS
/// `[MUST]`** (F165's pairing; D-16's *"C1 is not in the set"*).
///
/// The same out-of-grant target as row 12, differing only in the character, so
/// the pair isolates the boundary: these must reach **scope** and answer
/// `403`, not `400`.
///
/// ⚠ **This is the row that fails on a `char::is_control`**, which is Rust's
/// Unicode `Cc` category and includes U+0080–U+009F. Three sites in this tree
/// refused `a\u{85}b` that way — refusing a path go and py store, which is the
/// replication break at the seam that D-16's one-set argument exists to
/// prevent, pointing the other way.
#[tokio::test]
async fn row13_c1_and_space_are_admitted_and_answered_by_scope() {
    let link = linked(163, 164).await;
    for (probe, what) in [
        (
            "\u{85}",
            "U+0085 NEL — C1, two bytes in UTF-8, both >= 0x80",
        ),
        ("\u{9f}", "U+009F — the other end of C1"),
        (" ", "SPACE — a naming character"),
    ] {
        let resource = entity_capability::ResourceTarget {
            targets: vec![format!("/{}/out/of/grant/a{probe}b", link.server_pid)],
            exclude: vec![],
        };
        assert_eq!(
            request(
                &link,
                &format!("ord-row13-{}", probe.escape_debug()),
                &format!("/{}/system/tree", link.server_pid),
                "get",
                Some(&resource),
            )
            .await,
            Answer::Refused {
                status: 403,
                code: "capability_denied".to_string()
            },
            "D-16 ({what}): admitted by §1.4 and answered by scope. A `400` here is the \
             OVER-refusal direction and makes a path the cohort stores unspellable at \
             this peer"
        );
    }
}

/// ⛔ **ROW 14 — D-15: AN EMPTY AUTHORITY IS AN EMPTY SEGMENT, AND THIS IS
/// R-19-1** (post-`0.8.3.29` D-15 ruling 2).
///
/// ⚠ **Measured at this seat before the ruling: `403 capability_denied`.** A
/// scheme *strip* turns `entity:///x` into `/x`, which carries no `//` and was
/// admitted; the entry then canonicalized to `/{local}/entity:///x`, matched
/// nothing, and died at scope. Normalization keeps the authority — `//x` — so
/// §1.4 sees it.
#[tokio::test]
async fn row14_a_degenerate_entity_uri_is_refused_at_admission() {
    let link = linked(165, 166).await;
    for entry in [
        // The empty authority — R-19-1's exact input.
        "entity:///system/type/system/peer".to_string(),
        // Its sibling, which this seat already refused: a real authority and
        // a genuine empty segment after it.
        format!("entity://{}//x", link.server_pid),
    ] {
        let resource = entity_capability::ResourceTarget {
            targets: vec![entry.clone()],
            exclude: vec![],
        };
        assert_eq!(
            request(
                &link,
                "ord-row14",
                &format!("/{}/system/tree", link.server_pid),
                "get",
                Some(&resource),
            )
            .await,
            Answer::Refused {
                status: 400,
                code: "invalid_path".to_string()
            },
            "D-15 ({entry:?}): §6.5 tests §1.4's path rules on the NORMALIZED entry. \
             Mutation: replace `EntityUri::normalize` with a `strip_prefix` of the scheme \
             and the first input reads `403 capability_denied`"
        );
    }
}

/// ⛔ **ROW 15 — D-15's ADMITTED HALF, AND THE PAIR IS THE RULING `[MUST]`**
/// (D-15 input 3: *"`/{p}/x` and `entity://{p}/x` give the same answer under
/// the same grant"*).
///
/// ⚠ **"Admitted" is not the assertion — "the SAME answer" is.** A row that
/// only checked the `entity://` spelling was not `400` would pass at a seat
/// where the two spellings resolve to different paths and answer `200` and
/// `403`. Both spellings of an **in-grant** target are driven, and the two
/// answers are compared to each other.
#[tokio::test]
async fn row15_both_spellings_of_one_in_grant_address_give_one_answer() {
    let link = linked(167, 168).await;

    let absolute = request(
        &link,
        "ord-row15-abs",
        &format!("/{}/system/tree", link.server_pid),
        "get",
        Some(&entity_capability::ResourceTarget {
            targets: vec![format!("/{}/system/type/", link.server_pid)],
            exclude: vec![],
        }),
    )
    .await;

    let uri_form = request(
        &link,
        "ord-row15-uri",
        &format!("/{}/system/tree", link.server_pid),
        "get",
        Some(&entity_capability::ResourceTarget {
            targets: vec![format!("entity://{}/system/type/", link.server_pid)],
            exclude: vec![],
        }),
    )
    .await;

    assert_eq!(
        absolute, uri_form,
        "D-15: §5.5a REQUIRES a cross-peer capability to write its resources as \
         `entity://{{target}}/…`, so a seat that answers the two spellings differently \
         turns a capability's own vocabulary away at the request"
    );
    // ⭐ And not vacuous: row 0 is the served control, and this asserts the
    // shared answer is that one rather than a shared refusal.
    assert!(
        matches!(absolute, Answer::Served),
        "both spellings must be SERVED, not merely equal — two equal refusals would \
         satisfy an equality-only row, which is how an over-refusal hides in a pairing"
    );
}

//! ⛔ **THE WIRE SURFACE FOLLOWS THE CONNECTION'S ACTIVE FORMAT, NOT THE HOME**
//! (§4.5a items 1 and 1b; §4.7 step 4; go `ROUTING-2026-11-22-d-entity-core-rust-
//! entity-core-py-the-wire-surface-follows-the-active-format-all-three-seats-
//! authored-it-under-the-home-new-freeze-at-6bd9be7f`, G-22d-1).
//!
//! A SHA-384 home advertises `[sha384, sha256]`, so against a SHA-256-only
//! counterpart it **negotiates down**, and on that connection:
//!
//! | | rule | this seat before |
//! |---|---|---|
//! | EXECUTE_RESPONSE root + its signature | item 1: active | home (`0x01`) |
//! | outbound EXECUTE root + its signature | item 1: active | home |
//! | the initiator's `authenticate` root | item 1b: floor | home (params were floor) |
//! | a supported non-floor `authenticate` received | §4.7 step 4: `400 invalid_request` | admitted (only `params` was judged) |
//!
//! ⚠ **Why nothing saw it: every run put both ends at ONE format**, where active
//! = home and the two rules are the same byte. So this file runs in its own
//! process with the home at SHA-384 — the CLI's `--hash-type sha384` — and every
//! row first asserts the posture (the connection negotiated BELOW the home), so
//! a row that measured a same-format connection fails rather than passing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use entity_crypto::IdentityKeypair;
use entity_hash::{HASH_ALGORITHM_SHA256 as FLOOR, HASH_ALGORITHM_SHA384 as S384};
use entity_peer::remote::RemoteEndpoint as _;
use entity_peer::{connection, remote, transport, PeerBuilder, WireDirection};
use entity_wire::{read_frame, DEFAULT_MAX_FRAME_SIZE};
use tokio::io::AsyncWriteExt as _;

/// The process home, as `run_peer` sets it for `--hash-type sha384`. Every row
/// in this file wants the same value, so concurrent rows cannot disagree.
fn home_sha384() {
    entity_hash::set_default_hash_format(S384);
}

fn kp(seed: u8) -> IdentityKeypair {
    IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([seed; 32]))
}

/// The signature in `included` whose `target` is `root` — by target, never by
/// type (a response carries more than one).
fn signature_over<'a>(
    included: impl Iterator<Item = &'a entity_entity::Entity>,
    root: entity_hash::Hash,
) -> Option<entity_entity::Entity> {
    included
        .filter(|e| e.entity_type == entity_entity::TYPE_SIGNATURE)
        .find(|e| {
            entity_types::SignatureData::from_entity(e)
                .map(|sd| sd.target == root)
                .unwrap_or(false)
        })
        .cloned()
}

fn tree_get_params() -> entity_entity::Entity {
    entity_entity::Entity::new(
        "system/tree/get-request",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
    )
    .unwrap()
}

struct Served {
    pid: String,
    registry: Arc<transport::MemoryTransportRegistry>,
    recv: Arc<Mutex<Vec<Vec<u8>>>>,
    _handle: tokio::task::JoinHandle<()>,
}

/// A peer at `home`, listening on a memory transport, recording every frame it
/// receives on an established session.
async fn serve(seed: u8, home: u8) -> Served {
    use transport::{MemoryListener, MemoryTransportRegistry};
    let registry = MemoryTransportRegistry::new();
    let recv = Arc::new(Mutex::new(Vec::new()));
    let sink = recv.clone();
    let peer = PeerBuilder::new()
        .identity_keypair(kp(seed))
        .home_hash_format(home)
        .with_wire_hook("active-format-recv", move |ev| {
            if ev.direction == WireDirection::Recv {
                sink.lock().unwrap().push(ev.frame_bytes.clone());
            }
        })
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let listener = MemoryListener::bind(pid.clone(), registry.clone()).unwrap();
    let shared = peer.shared();
    peer.start_engines(&shared);
    let handle = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, shared).await;
    });
    tokio::task::yield_now().await;
    Served {
        pid,
        registry,
        recv,
        _handle: handle,
    }
}

async fn dial(
    served: &Served,
    client: &IdentityKeypair,
    client_home: u8,
) -> remote::RemoteConnection {
    use transport::Connector as _;
    let conn = transport::MemoryConnector::new(served.registry.clone())
        .connect(&format!("memory://{}", served.pid))
        .await
        .expect("the memory transport connects");
    remote::perform_connect(conn, client, client_home)
        .await
        .expect("§4.0 completes and `authenticate` is admitted")
}

/// ⛔ **Item 1, responder side: a SHA-384 home that negotiated down signs its
/// responses under the ACTIVE format** — the served answer and a dispatcher
/// refusal, root and signature both. go's `response_framing_under_the_active_
/// format` found this at `0x01` on a `0x00` connection.
#[tokio::test]
async fn a_sha384_home_negotiated_down_frames_its_responses_under_the_active_format() {
    home_sha384();
    let served = serve(0xA1, S384).await;
    let client = kp(0xA2);
    // A SHA-256-only initiator: advertises `[sha256]`, so the connection
    // negotiates below the responder's home.
    let link = dial(&served, &client, FLOOR).await;
    assert_eq!(
        link.active_hash_format(),
        FLOOR,
        "posture: the connection negotiated BELOW the responder's SHA-384 home, or this row \
         measures nothing"
    );

    let served_ok = remote::build_authenticated_execute(
        &client,
        link.capability(),
        link.auth_included(),
        &HashMap::new(),
        "af-served",
        &format!("/{}/system/tree", served.pid),
        &served.pid,
        "get",
        &tree_get_params(),
        None,
        None,
        None,
        link.active_hash_format(),
    )
    .unwrap();
    // A refusal: `audience` names somebody else — refused at the address gate.
    let refused = remote::build_authenticated_execute(
        &client,
        link.capability(),
        link.auth_included(),
        &HashMap::new(),
        "af-refused",
        &format!("/{}/system/tree", served.pid),
        &kp(0xA3).peer_id().to_string(),
        "get",
        &tree_get_params(),
        None,
        None,
        None,
        link.active_hash_format(),
    )
    .unwrap();

    for (id, env) in [("af-served", served_ok), ("af-refused", refused)] {
        let resp = link
            .dispatch_raw(id.to_string(), entity_wire::encode_envelope(&env))
            .await
            .expect("an answer comes back");
        assert_eq!(
            resp.root_content_hash.algorithm, FLOOR,
            "{id} ({}): §4.5a item 1 — the response root is authored under the active 0x00, \
             not the responder's 0x01 home",
            resp.status
        );
        let sig = signature_over(resp.included.values(), resp.root_content_hash)
            .unwrap_or_else(|| panic!("{id}: §3a — a signature over the response root"));
        assert_eq!(
            sig.content_hash.algorithm, FLOOR,
            "{id}: §4.5a item 1 — and so is the signature over it"
        );
    }
}

/// ⛔ **Items 1 and 1b, initiator side: a SHA-384 home dialing a SHA-256 peer
/// authors `authenticate` at the floor and every request under the active
/// format** — on both outbound roads, the authored request and the bare connect
/// operation (`send_execute`'s two arms).
///
/// ⚠ **The handshake completing is half the evidence**: the responder is ours
/// and judges §4.7 step 4 on the root, so a home-authored `authenticate` is
/// refused and `perform_connect` fails here. The frames the responder received
/// are the other half.
#[tokio::test]
async fn a_sha384_home_dialing_a_sha256_peer_authors_its_requests_under_the_active_format() {
    home_sha384();
    // The responder advertises `[sha256]` only.
    let served = serve(0xB1, FLOOR).await;
    let client = kp(0xB2);
    let link = dial(&served, &client, S384).await;
    assert_eq!(
        link.active_hash_format(),
        FLOOR,
        "posture: the dialer's SHA-384 home negotiated down to 0x00"
    );

    let _ = remote::send_execute(
        &link,
        &client,
        &format!("/{}/system/tree", served.pid),
        "get",
        &tree_get_params(),
        None,
        None,
        None,
        &HashMap::new(),
        None,
    )
    .await
    .expect("the authored request is answered");
    let ping = entity_entity::Entity::new(
        "system/network/ping",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
    )
    .unwrap();
    let _ = remote::send_execute(
        &link,
        &client,
        &format!("/{}/system/protocol/connect", served.pid),
        "ping",
        &ping,
        None,
        None,
        None,
        &HashMap::new(),
        None,
    )
    .await;

    let frames = served.recv.lock().unwrap().clone();
    let mut seen = Vec::new();
    for bytes in &frames {
        let env = entity_wire::decode_envelope(bytes).expect("a received frame decodes");
        if env.root.entity_type != entity_types::TYPE_EXECUTE {
            continue;
        }
        let exec = entity_protocol::decode_execute_fields(&env.root.data).expect("an EXECUTE");
        assert_eq!(
            env.root.content_hash.algorithm, FLOOR,
            "`{}`: §4.5a item 1 — the EXECUTE root is authored under the active 0x00, not the \
             dialer's 0x01 home",
            exec.operation
        );
        if let Some(sig) = signature_over(env.included.values(), env.root.content_hash) {
            assert_eq!(
                sig.content_hash.algorithm, FLOOR,
                "`{}`: §4.5a item 1 — and the author's signature over it",
                exec.operation
            );
        }
        seen.push(exec.operation);
    }
    assert!(
        seen.iter().any(|o| o == "get") && seen.iter().any(|o| o == "ping"),
        "both roads reached the responder (got {seen:?}) — an empty capture would pass every \
         assertion above"
    );
}

/// `(status, code)` of the answer to an `authenticate` passed through `shape`,
/// sent to a fresh SHA-384-home responder over its real entry point; and the
/// formats of the answer's root and of the signature over it.
async fn authenticate_answer(
    shape: impl FnOnce(entity_entity::Envelope) -> entity_entity::Envelope,
) -> ((u32, Option<String>), u8, Option<u8>) {
    home_sha384();
    let peer = PeerBuilder::new()
        .identity_keypair(kp(0xC1))
        .home_hash_format(S384)
        .build()
        .unwrap();
    let shared = peer.shared();
    let (client, srv) = transport::memory_transport_pair();
    let served = tokio::spawn(async move {
        let _ = connection::handle_connection(srv, shared).await;
    });
    let mut dialed = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        entity_peer::session_link::dial_session(client),
    )
    .await
    .expect("§4.0 completes")
    .expect("§4.0 and §4.1's first frame");
    let auth = entity_protocol::build_authenticate_envelope(
        &kp(0xC2),
        &dialed.binding,
        &entity_protocol::default_advertised_protocols(),
        &entity_protocol::default_advertised_hash_formats(FLOOR),
        &entity_protocol::default_advertised_key_types(),
        entity_protocol::channel::CHANNEL_ECS,
    )
    .expect("authenticate");
    let frame = entity_wire::encode_envelope(&shape(auth));
    dialed
        .writer
        .write_all(&(frame.len() as u32).to_be_bytes())
        .await
        .unwrap();
    dialed.writer.write_all(&frame).await.unwrap();
    dialed.writer.flush().await.unwrap();
    let bytes = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE),
    )
    .await
    .expect("the responder answers")
    .expect("a frame");
    drop(dialed);
    let _ = served.await;
    let env = entity_wire::decode_envelope(&bytes).expect("a decodable answer");
    let resp = entity_protocol::parse_execute_response(&env).expect("an EXECUTE_RESPONSE");
    let code = entity_handler::decode_error_entity(&resp.result).and_then(|(c, _)| c);
    let sig = signature_over(env.included.values(), env.root.content_hash)
        .map(|s| s.content_hash.algorithm);
    ((resp.status, code), env.root.content_hash.algorithm, sig)
}

fn reauthor(e: &entity_entity::Entity, format: u8) -> entity_entity::Entity {
    entity_entity::Entity::new_with_format(&e.entity_type, e.data.clone(), format).unwrap()
}

/// ⛔ **§4.7 step 4: an `authenticate` authored under a SUPPORTED non-floor
/// format is `400 invalid_request`** — its ROOT, which is what go's
/// `authenticate_outside_the_floor_is_invalid_request` re-authors and what this
/// seat did not judge (it read `params` only, and answered `200`).
///
/// The responder's home is SHA-384, so `0x01` is supported: this is step 4,
/// not §1.2's `unsupported_content_hash_format`. The control is the same frame
/// at the floor, so the answer is attributable to the format alone — and the
/// control's answer is itself under the active `0x00` (item 1).
#[tokio::test]
async fn an_authenticate_whose_root_is_outside_the_floor_is_invalid_request() {
    let (control, root_fmt, sig_fmt) = authenticate_answer(|a| a).await;
    assert_eq!(
        control.0, 200,
        "control: the floor `authenticate` is admitted"
    );
    assert_eq!(
        (root_fmt, sig_fmt),
        (FLOOR, Some(FLOOR)),
        "control: the `authenticate` response, root and signature, is under the negotiated \
         0x00, not the responder's 0x01 home"
    );

    let (probe, _, _) = authenticate_answer(|a| {
        let mut out = entity_entity::Envelope::new(reauthor(&a.root, S384));
        for e in a.included.into_values() {
            out.include(e);
        }
        out
    })
    .await;
    assert_eq!(
        probe,
        (400, Some("invalid_request".to_string())),
        "§4.7 step 4: the `authenticate` root at 0x01 is structure — the pair, not the status"
    );
}

/// ⛔ **And its `params` at `0x01` is the same step — refused BEFORE the proof**,
/// which this shape also fails: the proof covers the params entity (K-2), so a
/// re-authored one no longer matches it. Two steps fail; §4.7's order puts
/// structure (4) above §4.6's proof, so the answer is `400 invalid_request`,
/// never `401`.
#[tokio::test]
async fn an_authenticate_whose_params_are_outside_the_floor_is_refused_at_structure_not_the_proof()
{
    let (probe, root_fmt, sig_fmt) = authenticate_answer(|a| {
        let floor_params = a
            .included
            .values()
            .find(|e| e.entity_type == entity_types::TYPE_AUTHENTICATE)
            .cloned()
            .expect("`authenticate` carries its params entity in `included`");
        let params = reauthor(&floor_params, S384);
        let root = entity_protocol::build_connect_execute(
            "connect-authenticate",
            "authenticate",
            &params,
            FLOOR,
        )
        .unwrap();
        let mut out = entity_entity::Envelope::new(root);
        for e in a.included.into_values() {
            if e.content_hash != floor_params.content_hash {
                out.include(e);
            }
        }
        out.include(params);
        out
    })
    .await;
    assert_eq!(
        probe,
        (400, Some("invalid_request".to_string())),
        "§4.7 step 4 precedes §4.6's proof: structure, not `401 authentication_failed`"
    );
    // Refused before step 6 negotiates anything, so the refusal is a floor
    // frame (item 1b) — not the responder's home, which `Connection` used to
    // hold as its pre-negotiation default.
    assert_eq!(
        (root_fmt, sig_fmt),
        (FLOOR, Some(FLOOR)),
        "§4.5a item 1b: a refusal sent before negotiation is authored under the floor"
    );
}

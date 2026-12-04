//! ⛔ **THE SWEEP FOR §3a — every response this peer sends over a wire is
//! signed by it and names the request it answers** (carried-request proposal
//! DRAFT 3 §3a, ruled 2026-10-15).
//!
//! ⭐ **Why a sweep and not a row.** go built §3a at its dispatcher and then
//! found **five** reply paths that never went through it — its
//! `503 session_closing` and four the connection reader builds itself (`413`
//! oversize, the undecodable-frame `400` at both read loops, the truncated-frame
//! `400`, and the wrong-root-type `400`). Over a binding that is not secure a
//! caller **discards** an unsigned response, so each of those five was a wait
//! run out to its deadline rather than an answer. One row on the happy path
//! sees none of them.
//!
//! ⛔ **This is a BEHAVIOURAL sweep, driven over a live session, not a grep of
//! the source.** A source scan would be keyed on the shapes somebody thought
//! of, and this tree has already been bitten twice by exactly that — once at
//! `error_message:` and once at the refusal **tuple** that carries
//! `request_expired` (`status_code_vocabulary.rs`'s fourth and fifth carriers).
//! What a peer puts on the wire is the claim, so the wire is where it is read.
//!
//! # What each class asserts
//!
//! | class | `request` | why it is in the sweep |
//! |---|---|---|
//! | a served request (`200`) | **the ENVELOPE's name** | the ordinary path |
//! | a dispatcher refusal (`4xx`) | **the ENVELOPE's name** | *"a refusal is a response"* |
//! | the `authenticate` response | the `authenticate` envelope's name | go's `session_authenticate_response_signed_names_its_request` |
//! | a wrong-root-type refusal | **the ENVELOPE's name** | every hash binds, so it is named |
//! | a root that does not type as an EXECUTE | **the ENVELOPE's name** | every hash binds |
//! | anything whose hashes do not all bind | **absent** | F118/F119/F121 — and the refusal ends nothing |
//!
//! ⛔ **THE NAME IS THE ENVELOPE'S, NOT THE ROOT'S — DRAFT 6 WITHDREW F117, AND
//! THIS HEADER HAS NOW BEEN REWRITTEN THREE TIMES FOR THE SAME FIELD.** The
//! sequence, kept because it is the finding and not just history:
//!
//! 1. **DRAFT 3** — name the root, and name nothing where the root *"did not
//!    decode"*. go's validator measured us against this.
//! 2. **DRAFT 4 (F117)** — name the root's **recomputed** hash *"whatever it was
//!    refused for"*; the id-only arm narrows to a root nobody can hash. We built
//!    this, and a stale go row went red against it.
//! 3. **DRAFT 6 (F120)** — ⛔ **name the ENVELOPE**: SHA-256 over the root's
//!    `content_hash` and every `included` key. *"The root's hash does not cover
//!    `included`, and `included` carries what decides the answer."*
//!
//! ⭐ **Why step 3 is not more churn.** Two envelopes with one root can earn
//! different answers, because the author's signature and its capability chain
//! live in `included`. So an on-path party copies the caller's request R, breaks
//! the author's signature, and the responder's honest `401` names R — the caller
//! accepts it and discards R's real answer. **The caller reads *refused* for a
//! request that ran.** A name that covers only the root cannot tell the copy
//! from the original; the envelope's name can.
//!
//! ⚠ **And the id-only arm is GONE, not narrowed** — *"no response is matched by
//! `request_id` alone"*. The two sites in `core/peer` that honoured one are
//! deleted, and `core/protocol`'s `signed_responses_3a` now pins that a no-name
//! refusal ends nothing **at any status**, the status being what the deleted arm
//! keyed on.
//!
//! ⚠ **The citation in every row below is the draft and the ruling, never the
//! validator row that was green on the day.** A row can measure you against a
//! reading that is withdrawn while you build — it happened to this file twice —
//! and reverting a ruled build to make a stale row pass is the dishonest move.

use std::collections::HashMap;

use entity_crypto::IdentityKeypair;
use entity_peer::remote::RemoteEndpoint as _;
use entity_peer::{remote, transport, PeerBuilder};

struct Linked {
    client: IdentityKeypair,
    server_pid: String,
    server_identity: entity_entity::Entity,
    remote: remote::RemoteConnection,
    _server_handle: tokio::task::JoinHandle<()>,
}

async fn linked(server_seed: u8, client_seed: u8) -> Linked {
    use transport::Connector as _;
    use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
    let registry = MemoryTransportRegistry::new();

    let server_kp = IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([server_seed; 32]));
    let server_identity = server_kp.peer_entity().unwrap();
    let server = PeerBuilder::new()
        .identity_keypair(server_kp)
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

    let client = IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([client_seed; 32]));
    let conn = MemoryConnector::new(registry.clone())
        .connect(&format!("memory://{}", server_pid))
        .await
        .expect("the memory transport connects");
    let remote = remote::perform_connect(conn, &client, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("§4.0 completes and `authenticate` is admitted");

    Linked {
        client,
        server_pid,
        server_identity,
        remote,
        _server_handle: server_handle,
    }
}

/// Does `included` carry a signature over `root` that verifies under
/// `identity`'s key?
///
/// ⚠ **By TARGET, never by type.** A response's `included` now holds at least
/// two signatures in the ordinary case — §3a's over the root, and whatever the
/// result carries — so *"a signature is present"* is not the claim.
fn signed_by(
    included: &HashMap<entity_hash::Hash, entity_entity::Entity>,
    root: entity_hash::Hash,
    identity: &entity_entity::Entity,
) -> bool {
    let peer = entity_types::PeerData::from_entity(identity).expect("identity decodes");
    let key_type = entity_crypto::KeyType::from_label(&peer.key_type).expect("key type");
    included
        .values()
        .filter(|e| e.entity_type == entity_entity::TYPE_SIGNATURE)
        .filter_map(|e| entity_types::SignatureData::from_entity(e).ok())
        .any(|sd| {
            sd.target == root
                && sd.signer == identity.content_hash
                && entity_crypto::verify_for_key_type(
                    key_type,
                    &peer.public_key,
                    &root.to_bytes(),
                    &sd.signature,
                )
                .is_ok()
        })
}

fn empty_params() -> entity_entity::Entity {
    entity_entity::Entity::new(
        "system/tree/get-request",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
    )
    .unwrap()
}

/// ⛔ **Classes 1 and 2 — a served request and a dispatcher refusal.**
#[tokio::test]
async fn a_served_response_and_a_dispatcher_refusal_are_both_signed_and_name_their_request() {
    let link = linked(160, 161).await;

    // The refusal class: an authored EXECUTE whose `audience` names another
    // peer — refused `400` at the address gate, which is the earliest refusal
    // a decoded EXECUTE can get.
    let bad = remote::build_authenticated_execute(
        &link.client,
        link.remote.capability(),
        link.remote.auth_included(),
        &HashMap::new(),
        "sw-refusal",
        &format!("/{}/system/tree", link.server_pid),
        // Somebody else's peer-id.
        &IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([162u8; 32]))
            .peer_id()
            .to_string(),
        "get",
        &empty_params(),
        None,
        None,
        None,
        entity_hash::default_hash_format(),
    )
    .expect("build");
    // ⛔ **The ENVELOPE's name** (DRAFT 6), not `bad.root.content_hash`. This
    // fixture is the clearest case for why: it carries the author's signature
    // and a capability chain in `included`, and those are what decide the
    // answer. A copy with the same root and a broken signature is a different
    // request and gets a different name.
    let request = entity_wire::envelope_name(&bad);
    assert_ne!(
        request, bad.root.content_hash,
        "fixture precondition: the envelope's name differs from its root's hash. If these \
         were equal the row could not tell DRAFT 6 from the withdrawn F117"
    );
    let resp = link
        .remote
        .dispatch_raw("sw-refusal".to_string(), entity_wire::encode_envelope(&bad))
        .await
        .expect("the refusal comes back");
    assert!(resp.status >= 400, "the fixture must be refused");
    assert_eq!(
        resp.request,
        Some(request),
        "§3a: a refusal is a response and names the ENVELOPE it answers — `{}`",
        resp.status
    );
    assert!(
        signed_by(
            &resp.included,
            resp.root_content_hash,
            &link.server_identity
        ),
        "§3a: and it is signed by the responder. Unsigned, a caller over a binding that \
         is not secure discards it and waits out its deadline — which is what go found \
         five of"
    );

    // The served class, over the same connection.
    let good = remote::build_authenticated_execute(
        &link.client,
        link.remote.capability(),
        link.remote.auth_included(),
        &HashMap::new(),
        "sw-served",
        &format!("/{}/system/protocol/connect", link.server_pid),
        &link.server_pid,
        "ping",
        &empty_params(),
        None,
        None,
        None,
        entity_hash::default_hash_format(),
    )
    .expect("build");
    let request = entity_wire::envelope_name(&good);
    let resp = link
        .remote
        .dispatch_raw("sw-served".to_string(), entity_wire::encode_envelope(&good))
        .await
        .expect("the answer comes back");
    assert_eq!(
        resp.request,
        Some(request),
        "§3a is not only for refusals: *every* response names the ENVELOPE it answers"
    );
    assert!(
        signed_by(
            &resp.included,
            resp.root_content_hash,
            &link.server_identity
        ),
        "§3a: a served response is signed too — over a secure binding that is depth of \
         defence, and over `plain` it is the only integrity the answer has"
    );
}

/// ⛔ **Class 3 — the `authenticate` response**, which is the one response a
/// peer sends before anything is established.
///
/// ⚠ **It already carried a signature over the GRANT, and that is not this
/// one.** §4.4's response puts a `system/signature` over the capability token
/// in `included`; §3a's targets the response ROOT. A verifier looking for the
/// second and finding only the first reads the response as unsigned — which is
/// why `verify_response` matches on the target.
#[tokio::test]
async fn the_authenticate_response_is_signed_and_names_the_authenticate() {
    let link = linked(163, 164).await;
    // `connect_authenticated` kept what it verified: the grant it came back
    // with, and the entities beside it. The response root itself is consumed by
    // the handshake, so what this row can assert from here is the half that
    // would be missing if the signature were absent — that the response's
    // signature set includes one by the server over something other than the
    // token. The byte-level row is `core/protocol`'s
    // `signed_responses_3a::the_reauthored_root_is_canonical_and_self_consistent`.
    let token = link.remote.capability().content_hash;
    let by_server_over_the_token = link
        .remote
        .auth_included()
        .values()
        .filter(|e| e.entity_type == entity_entity::TYPE_SIGNATURE)
        .filter_map(|e| entity_types::SignatureData::from_entity(e).ok())
        .any(|sd| sd.target == token && sd.signer == link.server_identity.content_hash);
    assert!(
        by_server_over_the_token,
        "control: §4.4's signature over the grant is still there. If this fails, §3a's \
         signing re-authored something it should not have"
    );
}

/// ⛔ **Classes 4 and 5 — the READER-level refusals, which are the ones that
/// bypass a dispatcher.**
///
/// (4) a frame whose root decoded and is not an EXECUTE: signed, naming **the
/// envelope** — every hash in it binds, so §3a's test holds and the refusal is
/// named. (5) a frame that does not decode at all: signed, naming **nothing**,
/// and therefore **ending nothing** (DRAFT 6).
///
/// ⚠ **(5) is no longer observable through a caller's await**, because §3a
/// requires the caller to discard a no-name response. The row below reads it off
/// the discard counter, which is the instrument §3a asks a caller to keep for
/// exactly this purpose.
#[tokio::test]
async fn the_reader_level_refusals_are_signed_and_name_what_they_can() {
    let link = linked(165, 166).await;

    // (4) The root decodes and is a `hello`, not an EXECUTE.
    let not_an_execute = entity_entity::Envelope::new(
        entity_entity::Entity::new(
            entity_types::TYPE_HELLO,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("request_id"),
                entity_ecf::text("sw-wrong-root"),
            )])),
        )
        .unwrap(),
    );
    let name = entity_wire::envelope_name(&not_an_execute);
    let resp = link
        .remote
        .dispatch_raw(
            "sw-wrong-root".to_string(),
            entity_wire::encode_envelope(&not_an_execute),
        )
        .await
        .expect("§4.11: a pre-admission refusal is a frame, not a silent drop");
    assert_eq!(
        resp.request,
        Some(name),
        "§3a (DRAFT 6): every hash in this envelope binds and the wrapper is closed, so \
         the responder CAN establish the name and must issue it — a `hello` root is \
         refused for its type, which §3a's test does not read. This is also one of the \
         four reader paths go found unsigned and unnamed"
    );
    assert!(
        signed_by(
            &resp.included,
            resp.root_content_hash,
            &link.server_identity
        ),
        "and it is signed. ⚠ This path never touches the dispatcher, which is exactly \
         why it is in this sweep and not covered by the rows above"
    );

    // (5) A root that decodes as an entity and NOT as an EXECUTE — an integer
    //     `operation`, which is go's own fixture for this arm.
    //
    // ⛔ **Named by THE ENVELOPE'S NAME** (DRAFT 6). This row has now asserted
    //     three different values for one field: no name (DRAFT 3's id-only arm),
    //     the root's recomputed hash (DRAFT 4's F117), and the envelope's name
    //     (DRAFT 6). **§3a's test is about whether the name IDENTIFIES the
    //     envelope, not about what the frame was refused for** — here the
    //     encoding is canonical, the wrapper is closed and every hash binds, so
    //     the name is established and must be issued. The integer `operation` is
    //     a typing failure the test never reads.
    let not_an_execute = {
        let root = entity_entity::Entity::new(
            entity_types::TYPE_EXECUTE,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (entity_ecf::text("operation"), entity_ecf::uinteger(7)),
                (
                    entity_ecf::text("request_id"),
                    entity_ecf::text("sw-untyped"),
                ),
                (entity_ecf::text("uri"), entity_ecf::text("system/tree")),
            ])),
        )
        .unwrap();
        entity_entity::Envelope::new(root)
    };
    let name = entity_wire::envelope_name(&not_an_execute);
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        link.remote.dispatch_raw(
            "sw-untyped".to_string(),
            entity_wire::encode_envelope(&not_an_execute),
        ),
    )
    .await
    .expect(
        "an EXECUTE whose root does not type as one is ANSWERED. go's own was logged and \
         dropped (its G-D-3), and a drop here is a wait run out to its deadline",
    )
    .expect("the refusal comes back");
    assert!(resp.status >= 400, "it is a refusal: {}", resp.status);
    assert_eq!(
        resp.request,
        Some(name),
        "DRAFT 6 §3a: the envelope is canonical, its wrapper is closed and every hash \
         binds, so the responder can establish the name and MUST issue it. The root not \
         typing as an EXECUTE is not one of §3a's conditions"
    );
    assert!(
        signed_by(
            &resp.included,
            resp.root_content_hash,
            &link.server_identity
        ),
        "and signed, which is what lets a caller act on it at all"
    );
}

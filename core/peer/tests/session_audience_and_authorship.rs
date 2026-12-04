//! ⛔ **§4.2a over the wire — a request is valid at ONE peer, and a carried
//! request runs under its own capability `[MUST]`** (`ENTITY-CORE-PROTOCOL`
//! §4.2a / §6.5, `0.8.3.26`, **as the carried-request proposal replaces §4.2a**:
//! DRAFT 3 §3, ruled 2026-10-15).
//!
//! # ⛔ What changed on 2026-10-15, and why the rows were RE-TAKEN
//!
//! `0.8.3.26`'s *"a session carries only frames its authenticated peer
//! authored"* and `401 not_session_author` are **deleted**. A session carries
//! any authored request and verifies it on its own signature, `audience` and
//! capability chain, **whoever sent it**.
//!
//! ⭐ **Two of the five rows here tested the deleted rule, and they were
//! re-measured rather than removed.** `AGENTS.md`: *"Moving a check does not
//! move its coverage … Re-take a moved check's rows; do not port them."* What
//! the old rows were really for survives the rule they named:
//!
//! | old row | what it was for | re-taken as |
//! |---|---|---|
//! | row 4, `401 not_session_author` | a stranger's frame does not get the session's authority | row 4 (a)/(b) — **M-2**: the carried request is carried, and the carrier's grant names the wrong grantee |
//! | row 5, authorship before the signature | a frame with **two** live defects is the only input whose answer the ordering decides | row 5 (a)/(b)/(c) — the whole of **F110**'s order |
//!
//! # The ladder, in the order §5.2 now fixes
//!
//! > address gate (`400`, §6.5) → **structure** (`400 invalid_request`: an
//! > unprotected request with no `expires_at`) → signature (`401`) → **the
//! > author's deadline** (`403 request_expired`) → chain (`403
//! > capability_denied`) → … so **one bad request gets one code everywhere.**
//!
//! `audience` is the third rung of the address gate; the structure step is the
//! rung immediately below it. A peer can implement any one of these correctly
//! and still answer the wrong code for the others, so they are driven here
//! together with the **position** rows, which are the only thing distinguishing
//! a check that runs in the right place from one that merely exists.
//!
//! # ⭐ What this file is the gate for
//!
//! `audience` was **entirely absent** from this tree until `0.8.3.26`'s session
//! landed and `entity-core-go` measured it:
//!
//! | go check | answered here | owed |
//! |---|---|---|
//! | `session_layer.session_request_audience_other_400` | **`200`** | `400 invalid_request` |
//!
//! That one still matters most. A correctly-signed request addressed to
//! **another peer** was executed here: `audience` is inside the signed entity
//! precisely so that a request lifted off its session verifies nowhere else, and
//! with no gate reading it the signature covered everything *except who the
//! request was for*.
//!
//! # Mutations — EXECUTED, and the measured answers, not the predicted ones
//!
//! | mutation | measured |
//! |---|---|
//! | delete rung 3 (the `audience` comparison) | rows 2 **and** 3 → **`200 Served`** — a correctly-signed request addressed to another peer is *executed* |
//! | treat an **absent** `audience` as permissible (`audience.is_some() &&` …) | **row 3 only** → `200 Served`. This is why row 2 alone is not the gate |
//! | delete the structure step | row 4 (b) → `403 capability_denied` (the chain answers instead), row 5 (a) → `401 authentication_failed` |
//! | judge the deadline **before** the signature | row 5 (b) → `403 request_expired` — a forgery read as an expiry |
//! | judge the deadline **after** the chain | row 5 (c) → `403 capability_denied` — the right status with the wrong owner |
//!
//! ⚠ **The authorship-rung mutations are GONE with the rung**, and the two
//! measurements they produced are kept in the history of this file rather than
//! here: they described a check that no longer exists, and a mutation table
//! naming one is a table a reader cannot run.
//!
//! ⚠ **Three of those four answers are not what this header predicted before
//! the mutations were run, and the corrections are the useful part.**
//!
//! 1. Rows 2 and 3 first reddened as `403 capability_denied`, not `200` — they
//!    carried no `resource`, so they were refused at the scope step either way
//!    and were only ever telling one refusal from another. See
//!    [`in_grant_resource`]. **A row that reddens under the right mutation can
//!    still be measuring the wrong thing.**
//! 2. Deleting the authorship rung yields `403 capability_denied`, not the
//!    `400 verification_failed` go measured, because these frames are authored
//!    by a stranger whose identity is not the capability's `grantee` — §5.2's
//!    chain step answers first. go's fixture differs; the *code a peer emits
//!    for a given frame* is fixture-dependent, and that is precisely why the
//!    cross-impl measurement is the authority and this file is only the floor.
//! 3. The ordering mutation reddens **both** author rows, not row 5 alone.
//!    Row 5 remains the one that cannot be satisfied by an accident: it is the
//!    only row where two rungs both have grounds to refuse and only the
//!    ordering decides which code comes back.
//!
//! # ⛔ What this file does NOT gate
//!
//! **Deriving `audience` from the `uri`'s peer segment is inert here**, and that
//! mutation was therefore not run. Rung 2 has already refused any frame whose
//! `uri` names a peer that is not us, so at rung 3 the `uri`'s peer and the
//! local id are necessarily equal and the two comparisons cannot be
//! distinguished by *any* inbound frame.
//!
//! The self-confirming hazard is real but lives on the **emit** side, where
//! there is no rung 2 to pin the two values together: see
//! `build_authenticated_execute`'s contract, and the dispatch closure in
//! `core/peer/src/lib.rs` whose rows vary the `uri`'s peer segment while holding
//! `audience` fixed. Stating the gap rather than implying coverage: a mutation
//! nobody can run is not a mutation that passed.

#![cfg(not(target_arch = "wasm32"))]

use entity_peer::{remote, transport, PeerBuilder};

/// An established §4.0 session between a fresh client identity and a fresh
/// server peer, plus everything a row needs to author a frame on it.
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

/// A `resource` target inside the connection grant, so a row that is **not**
/// refused by the rung under test is refused by nothing at all.
///
/// ⛔ **EVERY AUDIENCE ROW NEEDS THIS, and leaving it off silently halved the
/// gate.** A bare `system/tree:get` naming no resource is refused `403
/// capability_denied` at the scope step. Rows 2 and 3 were written without it,
/// passed, and reddened under the rung-3 mutation — all of which looked correct.
/// But the mutation's measured answer was `403 capability_denied`, not `200`:
/// those rows were only ever distinguishing one refusal from another, and the
/// claim they are named for — *a request addressed to another peer is
/// **executed*** — was never under test. With the target they answer `200
/// Served` once the rung is removed, which is the defect `entity-core-go`
/// measured here.
fn in_grant_resource(server_pid: &str) -> entity_capability::ResourceTarget {
    entity_capability::ResourceTarget {
        targets: vec![format!("/{}/system/type/", server_pid)],
        exclude: vec![],
    }
}

/// What the peer answered: either it ran the request, or it refused with a
/// `(status, code)` pair. The pair is the whole subject — a row that asserted on
/// the status alone could not tell `not_session_author` from
/// `verification_failed`, which is exactly the defect this file gates.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Served,
    Refused { status: u32, code: String },
}

async fn drive(link: &Linked, request_id: &str, envelope: entity_entity::Envelope) -> Answer {
    use remote::RemoteEndpoint as _;
    // Encoded directly: these fixtures are about the bytes on the wire, and
    // `Envelope::include` would repair some of them.
    let frame = entity_wire::encode_envelope(&envelope);
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        link.remote.dispatch_raw(request_id.to_string(), frame),
    )
    .await
    .expect(
        "§4.1: every EXECUTE receives a response — a timeout here is a silent drop, \
         which is fail-closed and unobservable",
    )
    .expect("the answer must be a response, not a transport error");

    if resp.status < 400 {
        return Answer::Served;
    }
    // The decoded `code` KEY, never a substring of the body — a code is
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

/// **Row 1 — the control.** Without it every row below is satisfied by a peer
/// that refuses all traffic, and the `audience` rung is the easiest check in
/// this file to over-apply: a gate that compared against the wrong value would
/// refuse *every* authored request and rows 2–5 would all still pass.
///
/// ⚠ **It carries a `resource` target and the other rows do not, and that is
/// deliberate.** This is the only row that has to traverse the WHOLE ladder —
/// address, authorship, signature, chain, scope — so it is the only one a
/// capability-scope refusal can reach. Measured: without the target this row
/// answered `403 capability_denied`, i.e. the control was red for a reason that
/// has nothing to do with §4.2a and would have read as "the audience gate
/// refuses everything". The target is the same one `entity-peer`'s own
/// mis-keyed-envelope control uses, so it is known to be inside the connection
/// grant. Rows 2–5 are each refused *before* the scope step and so need none.
#[tokio::test]
async fn row1_a_request_naming_this_peer_as_its_audience_is_served() {
    let link = linked(101, 102).await;
    let resource = in_grant_resource(&link.server_pid);
    let envelope = remote::build_authenticated_execute(
        &link.client,
        &link.remote.capability,
        &link.remote.auth_included,
        &std::collections::HashMap::new(),
        "aud-row1",
        &format!("/{}/system/tree", link.server_pid),
        &link.server_pid,
        "get",
        &empty_params(),
        Some(&resource),
        None,
        None,
    )
    .expect("build execute");

    assert_eq!(
        drive(&link, "aud-row1", envelope).await,
        Answer::Served,
        "§4.2a: a request whose `audience` IS this peer is an ordinary request — the \
         rung refuses the wrong receiver, not every receiver"
    );
}

/// **Row 2 — the defect go measured.** A request correctly signed by the
/// session's own peer, naming **another peer** as its audience.
///
/// ⚠ **Everything about this frame except `audience` is valid**, which is the
/// point: the signature verifies, the capability chain verifies, the author is
/// the session's peer. The only thing wrong with it is that it was addressed to
/// somebody else — and before rung 3 existed this answered `200`.
#[tokio::test]
async fn row2_a_request_addressed_to_another_peer_is_400_invalid_request() {
    let link = linked(103, 104).await;
    // A real, well-formed peer-id that is not ours. Derived from a keypair
    // rather than spelled out, so it is in §1.5's declared form and cannot be
    // refused as a malformed address by some earlier rung.
    let stranger =
        entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([105u8; 32]))
            .peer_id()
            .to_string();
    assert_ne!(stranger, link.server_pid, "fixture precondition");

    let envelope = remote::build_authenticated_execute(
        &link.client,
        &link.remote.capability,
        &link.remote.auth_included,
        &std::collections::HashMap::new(),
        "aud-row2",
        // ⛔ The **uri still names the server**. Only `audience` is foreign, so
        // rung 2 (the §1.4 handler-address gate) cannot be what answers this —
        // if it were, a peer deriving `audience` from the `uri` would pass.
        &format!("/{}/system/tree", link.server_pid),
        &stranger,
        "get",
        &empty_params(),
        Some(&in_grant_resource(&link.server_pid)),
        None,
        None,
    )
    .expect("build execute");

    assert_eq!(
        drive(&link, "aud-row2", envelope).await,
        Answer::Refused {
            status: 400,
            code: "invalid_request".to_string()
        },
        "§4.2a/§6.5: `audience` ≠ the local peer is refused AS AN ADDRESS — a signed \
         request names its receiver, so one taken off its session is valid at no other peer"
    );
}

/// **Row 3 — absent is wrong, not permissible.**
///
/// ⛔ **This is the row that cannot be derived from row 2, and the rule has no
/// force without it.** A request naming *no* receiver is valid at **every**
/// peer, which is the property §4.2a exists to destroy — so absent takes the
/// same `400 invalid_request` as a foreign name. go's gate is the same shape
/// (`execData.Audience != string(d.LocalPeerID)` under `!execData.Author.
/// IsZero()`), so a peer treating absent as permissible is refused by every go
/// responder the moment it dispatches, while reading interop-clean here.
///
/// The frame is assembled by hand rather than through
/// `build_authenticated_execute`, because that builder now takes `audience` as a
/// required `&str` and **cannot express this shape** — which is the enforcement
/// point working. What is built here is exactly the pre-`0.8.3.26` frame an
/// un-upgraded peer still sends, signed correctly, so the only thing missing is
/// the field.
#[tokio::test]
async fn row3_an_authored_request_with_no_audience_at_all_is_400_invalid_request() {
    let link = linked(106, 107).await;
    let identity = link.client.peer_entity().expect("client identity");
    let params = empty_params();

    // The §4.2a field set minus `audience`. `to_ecf` sorts into ECF key order,
    // and `params` is spliced raw per §5.4 — the same two steps the builder
    // takes, so this differs from a conformant frame in one field and nothing
    // else.
    let data = entity_wire::cbor_map_set_raw(
        &entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("author"),
                entity_ecf::Value::Bytes(identity.content_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("capability"),
                entity_ecf::Value::Bytes(link.remote.capability.content_hash.to_bytes().to_vec()),
            ),
            (entity_ecf::text("operation"), entity_ecf::text("get")),
            (entity_ecf::text("request_id"), entity_ecf::text("aud-row3")),
            // The same in-grant target rows 1 and 2 carry, as §3.4's BARE CBOR
            // map (`system/protocol/resource-target` is a typed struct, not an
            // entity wrapper). Without it this row is refused at the scope step
            // and says nothing about `audience`.
            (
                entity_ecf::text("resource"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("targets"),
                    entity_ecf::Value::Array(vec![entity_ecf::text(format!(
                        "/{}/system/type/",
                        link.server_pid
                    ))]),
                )]),
            ),
            (
                entity_ecf::text("uri"),
                entity_ecf::text(format!("/{}/system/tree", link.server_pid)),
            ),
        ])),
        "params",
        &entity_wire::encode_entity(&params),
    )
    .expect("splice params");
    let execute = entity_entity::Entity::new(entity_types::TYPE_EXECUTE, data).expect("execute");

    assert!(
        entity_wire::cbor_map_get_text(&execute.data, "audience").is_none(),
        "fixture precondition: this row is about an ABSENT key, not an empty string — \
         an empty-string audience is a different input and would be refused by the same \
         comparison for a different reason"
    );

    // Signed for real: the row must reach rung 3, not the signature step.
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

    assert_eq!(
        drive(&link, "aud-row3", envelope).await,
        Answer::Refused {
            status: 400,
            code: "invalid_request".to_string()
        },
        "§4.2a: `audience` is REQUIRED with `author`, and a request that names no \
         receiver is valid at every peer — the exact property the field exists to remove"
    );
}

/// **Row 4 — A SESSION CARRIES A STRANGER'S REQUEST, and the carrier's
/// authority is never lent to it** (carried-request proposal DRAFT 3 §3,
/// replacing §4.2a; ruled 2026-10-15).
///
/// ⛔ **RE-TAKEN, not ported.** This row read *"a frame authored by another peer
/// is `401 not_session_author`"* until 2026-10-15, and that rule is **deleted**:
/// *"A session carries frames … carries `author`, `capability`, `audience` and a
/// signature, and is verified on them (§5.2), **whoever sent it**."* `AGENTS.md`
/// is explicit that moving a check does not move its coverage, so what the old
/// row measured is re-measured here against the rule that replaced it rather
/// than deleted with it.
///
/// ⭐ **What makes the deletion safe is M-2, and this row is its gate.** A
/// carried request *"runs under its own `capability` and nothing else — the
/// carrying session's grant, the floor and the policy entry for the session's
/// peer never apply to it."* Here the stranger presents the **carrier's** grant,
/// whose `grantee` is the session's peer: it is refused at the chain step, so
/// the confused deputy `not_session_author` prevented **by accident** is now
/// prevented on purpose. go's row is
/// `session_carried_request_never_lent_the_carriers_authority`.
///
/// ⚠ **The pair is the point.** The same frame **without** `expires_at` is
/// refused earlier and with a different code — which is what shows the
/// structure step runs *before* the chain, and neither row alone can see that.
#[tokio::test]
async fn row4_a_carried_request_is_carried_and_never_lent_the_carriers_authority() {
    let link = linked(108, 109).await;
    let stranger =
        entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([110u8; 32]));
    assert_ne!(
        stranger.peer_id().to_string(),
        link.client.peer_id().to_string(),
        "fixture precondition: the author must not be the session's peer"
    );

    let carried = |rid: &'static str, terms: remote::AuthoredTerms| {
        remote::build_authenticated_execute_with(
            &stranger,
            &link.remote.capability,
            &link.remote.auth_included,
            &std::collections::HashMap::new(),
            rid,
            &format!("/{}/system/tree", link.server_pid),
            &link.server_pid,
            "get",
            &empty_params(),
            None,
            None,
            None,
            terms,
        )
        .expect("build execute")
    };

    // (a) WITH the author's deadline: admitted past structure, and then refused
    //     by the CHAIN — the capability it presents was granted to the session's
    //     peer, not to its author.
    let answer = drive(
        &link,
        "aud-row4a",
        carried(
            "aud-row4a",
            remote::AuthoredTerms {
                expires_at: Some(far_future()),
                once: None,
            },
        ),
    )
    .await;
    assert_eq!(
        answer,
        Answer::Refused {
            status: 403,
            code: "capability_denied".to_string()
        },
        "M-2: a carried request runs under ITS OWN capability. Presenting the carrier's \
         grant names the wrong grantee, and the chain step says so — never \
         `not_session_author`, which no longer exists, and never `200`, which would be \
         the carrier's authority lent to a stranger"
    );

    // (b) WITHOUT it: refused at the STRUCTURE step, before the chain ever runs.
    let answer = drive(&link, "aud-row4b", carried("aud-row4b", Default::default())).await;
    assert_eq!(
        answer,
        Answer::Refused {
            status: 400,
            code: "invalid_request".to_string()
        },
        "§4.2a as replaced: an unprotected request MUST carry `expires_at`. The code \
         differs from (a) on one field, which is how this pair shows structure runs \
         before the chain"
    );
}

/// A deadline comfortably beyond any skew window — *"the author meant it"*.
fn far_future() -> u64 {
    now_ms() + 3_600_000
}

/// A deadline comfortably past one.
fn well_past() -> u64 {
    now_ms().saturating_sub(3_600_000)
}

fn now_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .expect("the epoch is in the past")
        .as_millis() as u64
}

/// **Row 5 — THE ORDER, which no single-defect row can see** (carried-request
/// proposal DRAFT 3 §3's order; F110, ruled 2026-10-15 after go and keystone's
/// spike placed two of these steps differently).
///
/// ```text
/// address gate → STRUCTURE (400) → signature (401) → THE DEADLINE (403
/// request_expired) → chain (403 capability_denied) → …
/// ```
///
/// ⛔ **RE-TAKEN from the old row 5**, which drove *"authorship precedes the
/// signature"*. The principle it was written for is the one that matters and it
/// survives the rule it was testing: **a frame with TWO live defects is the only
/// input whose answer is decided by the ordering alone.** So each arm here fails
/// exactly two steps, and the code says which ran first.
///
/// ⚠ **A row that proves a check RUNS does not prove WHERE it runs** — this
/// tree's own lesson from the §6.5 address gate, and the reason three arms are
/// cheaper than the bug.
#[tokio::test]
async fn row5_the_refusal_order_is_structure_then_signature_then_deadline_then_chain() {
    let link = linked(111, 112).await;
    let stranger =
        entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([113u8; 32]));

    let carried = |rid: &'static str, terms: remote::AuthoredTerms| {
        remote::build_authenticated_execute_with(
            &stranger,
            &link.remote.capability,
            &link.remote.auth_included,
            &std::collections::HashMap::new(),
            rid,
            &format!("/{}/system/tree", link.server_pid),
            &link.server_pid,
            "get",
            &empty_params(),
            None,
            None,
            None,
            terms,
        )
        .expect("build execute")
    };

    // Break the signature's bytes, leaving `signer`/`target` intact so the frame
    // is still *located* and still fails to verify.
    let forge = |envelope: entity_entity::Envelope| {
        let sig_hash = *envelope
            .included
            .iter()
            .find(|(_, e)| {
                e.entity_type == entity_entity::TYPE_SIGNATURE
                    && entity_types::SignatureData::from_entity(e)
                        .is_ok_and(|sd| sd.target == envelope.root.content_hash)
            })
            .map(|(h, _)| h)
            .expect("the frame carries its EXECUTE signature");
        let sig = envelope.included.get(&sig_hash).unwrap().clone();
        let sig_data = entity_types::SignatureData::from_entity(&sig).expect("signature decodes");
        let mut broken_bytes = sig_data.signature.clone();
        broken_bytes[0] ^= 0xFF;
        let broken = entity_types::SignatureData {
            target: sig_data.target,
            signer: sig_data.signer,
            algorithm: sig_data.algorithm.clone(),
            signature: broken_bytes,
        }
        .to_entity()
        .expect("broken signature entity");
        let mut included = envelope.included.clone();
        included.remove(&sig_hash);
        included.insert(broken.content_hash, broken);
        entity_entity::Envelope::with_included(envelope.root.clone(), included)
    };

    // (a) STRUCTURE before the SIGNATURE: no `expires_at` AND a forged
    //     signature. *"Structure needs no signature to judge"*, so the answer
    //     is the structural `400` — and a seat that judged the signature first
    //     would answer `401` here and still pass every one-defect row.
    assert_eq!(
        drive(
            &link,
            "aud-row5a",
            forge(carried("aud-row5a", Default::default()))
        )
        .await,
        Answer::Refused {
            status: 400,
            code: "invalid_request".to_string()
        },
        "F110: structure is judged before the signature, and a request that fails both \
         is refused at the same step everywhere"
    );

    // (b) SIGNATURE before the DEADLINE: expired AND forged. *"A request that
    //     is both forged and expired is a forgery first"* — `expires_at` is the
    //     author's only once the signature says the author wrote it, so judging
    //     it earlier judges a field anyone could have set.
    let answer = drive(
        &link,
        "aud-row5b",
        forge(carried(
            "aud-row5b",
            remote::AuthoredTerms {
                expires_at: Some(well_past()),
                once: None,
            },
        )),
    )
    .await;
    match answer {
        Answer::Refused { status, ref code } => {
            assert_eq!(
                status, 401,
                "F110: the signature step comes first, so a forged AND expired request is \
                 a forgery — got {status}/{code}"
            );
            assert_ne!(
                code, "request_expired",
                "and specifically not the deadline's code, which is the whole point of \
                 the arm"
            );
        }
        other => panic!("a forged, expired request must be refused: {other:?}"),
    }

    // (c) THE DEADLINE before the CHAIN: expired, validly signed, and outside
    //     its capability (it presents the carrier's grant, as row 4 (a) does).
    //     Both the deadline and the chain have grounds; the deadline runs first.
    assert_eq!(
        drive(
            &link,
            "aud-row5c",
            carried(
                "aud-row5c",
                remote::AuthoredTerms {
                    expires_at: Some(well_past()),
                    once: None,
                },
            ),
        )
        .await,
        Answer::Refused {
            status: 403,
            code: "request_expired".to_string()
        },
        "F110: the deadline is judged immediately after the signature and BEFORE the \
         chain, so this is `request_expired` and not row 4 (a)'s `capability_denied` — \
         the two arms differ only in the deadline, which is how the position is visible"
    );
}

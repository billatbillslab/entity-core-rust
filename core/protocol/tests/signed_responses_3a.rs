//! ⛔ **The gate for §3a — every response is signed by its responder and names
//! the request it answers** (carried-request proposal DRAFT 3 §3a, ruled
//! 2026-10-15).
//!
//! ⭐ **What §3a closes has been open in every version.** No response was ever
//! signed: before `0.8.3.26` a party on the path could alter one, and since
//! `0.8.3.26` only the channel prevents it. A response is the only statement on
//! the wire that claims an origin and verifies by nothing of its own.
//!
//! The rows here are the **object** half — the bytes, and the caller's test.
//! The wiring half (that every path which sends a frame goes through
//! `sign_response`) is `core/peer`'s
//! `every_response_this_peer_sends_is_signed.rs`, because that is where the
//! paths are; go found five of its own that bypassed its dispatcher.

use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::{Entity, Envelope};
use entity_hash::Hash;
use entity_protocol::ResponseRejection;
use entity_types::TYPE_EXECUTE_RESPONSE;

fn kp(seed: u8) -> IdentityKeypair {
    IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32]))
}

fn result_entity() -> Entity {
    Entity::new(
        "system/protocol/error",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("code"),
                entity_ecf::text("request_expired"),
            ),
            (entity_ecf::text("message"), entity_ecf::text("past it")),
        ])),
    )
    .unwrap()
}

fn signed(
    keypair: &IdentityKeypair,
    request: Option<Hash>,
    status: u32,
) -> (Envelope, Entity, Hash) {
    let identity = keypair.peer_entity().unwrap();
    let plain =
        entity_protocol::build_execute_response("r-1", status, result_entity()).expect("build");
    let env = entity_protocol::sign_response(
        keypair,
        identity.content_hash,
        plain,
        request,
        entity_hash::default_hash_format(),
    )
    .expect("sign");
    let root = env.root.content_hash;
    (env, identity, root)
}

/// ⛔ **The re-authored root must be CANONICAL ECF and self-consistent.**
///
/// ⚠ **This is the row that earns the splice.** `sign_response` rebuilds the
/// response root to insert `request`, and the key order is computed — by
/// encoded-key length then lexicographically, which puts `request` between
/// `status` and `request_id`. A wrong order is non-canonical ECF, which every
/// counterpart refuses at the decode boundary with `non_canonical_ecf` — a
/// failure that would look like *our encoder is broken*, which it would be.
#[test]
fn the_reauthored_root_is_canonical_and_self_consistent() {
    let k = kp(1);
    let request = Hash::compute("system/protocol/execute", b"the request");
    let (env, _identity, _) = signed(&k, Some(request), 403);

    assert_eq!(env.root.entity_type, TYPE_EXECUTE_RESPONSE);
    env.root
        .validate()
        .expect("the re-authored root's content hash matches its bytes");
    entity_wire::require_canonical_ecf(&env.root.data).expect(
        "the spliced root must be canonical ECF — a counterpart refuses anything else at \
         the decode boundary (`non_canonical_ecf`), and the key order here is computed, \
         not guessed. This is the receive-boundary predicate itself, not a second \
         opinion about it",
    );

    // And it survives the wire codec both ways, which is the only test of the
    // splice that a counterpart's decoder would also run.
    let bytes = entity_wire::encode_envelope(&env);
    let back = entity_wire::decode_envelope(&bytes).expect("the frame decodes");
    assert_eq!(back.root.content_hash, env.root.content_hash);

    let parsed = entity_protocol::parse_execute_response(&back).expect("parses as a response");
    assert_eq!(parsed.request_id, "r-1");
    assert_eq!(parsed.status, 403);
    assert_eq!(
        parsed.result.content_hash,
        result_entity().content_hash,
        "the result entity's own bytes are spliced, never re-encoded (§5.4)"
    );
    assert_eq!(
        entity_protocol::extract_response_request(&back),
        Some(request),
        "`request` is the content hash of the EXECUTE answered"
    );
}

/// The happy path of the caller's test.
#[test]
fn a_signed_response_naming_its_request_is_accepted() {
    let k = kp(2);
    let request = Hash::compute("system/protocol/execute", b"mine");
    let (env, identity, _) = signed(&k, Some(request), 200);
    entity_protocol::verify_response(&env, &identity, request)
        .expect("signed by the peer we asked, naming the request we sent");
}

/// ⛔ **A response the responder did not sign is DISCARDED, and the request
/// stays outstanding.**
///
/// ⚠ **Three distinct inputs, because they are three different lies**: another
/// key's signature, a signature over other bytes, and a signature naming the
/// right signer that does not verify.
#[test]
fn a_response_signed_by_another_key_or_over_other_bytes_is_discarded() {
    let ours = kp(3);
    let imposter = kp(4);
    let request = Hash::compute("system/protocol/execute", b"mine");

    // Signed by the imposter, presented as the peer we asked.
    let (env, _, _) = signed(&imposter, Some(request), 200);
    let our_identity = ours.peer_entity().unwrap();
    assert_eq!(
        entity_protocol::verify_response(&env, &our_identity, request),
        Err(ResponseRejection::BadSignature),
        "a response from another key is not an answer from the peer we asked"
    );

    // Signed by us, over a DIFFERENT root: take the signature off a second
    // response and graft it onto this one.
    let (mut env, identity, _) = signed(&ours, Some(request), 200);
    let (other, _, _) = signed(&ours, Some(request), 500);
    env.included = other.included.clone();
    assert_eq!(
        entity_protocol::verify_response(&env, &identity, request),
        Err(ResponseRejection::BadSignature),
        "a signature whose target is another response does not cover this one"
    );
}

/// ⛔ **A validly signed response naming a request the caller did not send is
/// discarded too** — the second half of the caller's test, and the one a
/// signature-only check passes.
#[test]
fn a_signed_response_naming_another_request_is_discarded() {
    let k = kp(5);
    let answered = Hash::compute("system/protocol/execute", b"some other request");
    let (env, identity, _) = signed(&k, Some(answered), 200);
    let mine = Hash::compute("system/protocol/execute", b"mine");
    assert_eq!(
        entity_protocol::verify_response(&env, &identity, mine),
        Err(ResponseRejection::WrongRequest),
        "`request` must name the request THIS caller sent — correlation by `request_id` \
         alone cannot tell two authors on one session apart (§6.11 (b))"
    );
}

/// ⛔ **THE SWITCH IS THROWN: A RESPONSE CARRYING NEITHER FIELD IS DISCARDED,
/// AND THE BINDING IS NOT AN INPUT `[MUST]`** (`0.8.3.29` §1.1).
///
/// ⚠ **RE-TAKEN, NOT PORTED, and the old row is the reason the rule needs one.**
/// This was `a_response_with_neither_field_follows_the_binding`, and it asserted
/// F113's *emit first, enforce second* transition in both directions — `Ok(())`
/// over a secure binding, `Unsigned` over one that is not. The fold **withdraws**
/// the first of those, so porting the row under a new name would have left a
/// withdrawn rule under test and reading green. `AGENTS.md`: *re-take a moved or
/// withdrawn check's rows; do not port them.*
///
/// ⭐ **The instrument is now the SIGNATURE, not an assertion.** The transition
/// was a `bool` parameter, and what pins the off arm shut is that there is no
/// longer a parameter to pass — a row asserting *"`false` also refuses"* cannot
/// be written, because `false` cannot be expressed. That is the enforcement
/// point, and it is why the parameter was deleted rather than defaulted to
/// `true`: a defaulted parameter is one a future call site can still pass.
#[test]
fn a_response_with_neither_field_is_discarded_on_every_binding() {
    let k = kp(6);
    let identity = k.peer_entity().unwrap();
    let mine = Hash::compute("system/protocol/execute", b"mine");
    // The pre-fold shape: built, not signed, no `request`. A peer at
    // `0.8.3.26` sends exactly this, and it no longer interoperates.
    let landed = entity_protocol::build_execute_response("r-1", 200, result_entity()).unwrap();

    assert_eq!(
        entity_protocol::verify_response(&landed, &identity, mine),
        Err(ResponseRejection::Unsigned),
        "a response carrying neither a signature nor `request` is discarded — there is no \
         binding on which it is heard, and the request stays outstanding to its deadline"
    );
}

/// ⛔ **A response carrying EITHER field is held to BOTH** — otherwise a party
/// on the path strips one and gets the other unchecked.
///
/// ⚠ **This row OUTLIVES the transition it was named for.** It was
/// `carrying_one_field_does_not_buy_the_transition_for_the_other`, and the
/// transition is gone; the rule it drives is not, because *neither* and *one of
/// two* are still different inputs and only the first was ever heard.
#[test]
fn carrying_one_field_still_requires_the_other() {
    let k = kp(7);
    let identity = k.peer_entity().unwrap();
    let mine = Hash::compute("system/protocol/execute", b"mine");

    // `request` present, signature absent. Refused as `BadSignature` — the
    // sender built §3a, so both halves are owed.
    let plain = entity_protocol::build_execute_response("r-1", 200, result_entity()).unwrap();
    let with_request_unsigned = {
        let signed_env = entity_protocol::sign_response(
            &k,
            identity.content_hash,
            plain,
            Some(mine),
            entity_hash::default_hash_format(),
        )
        .unwrap();
        // Strip every signature, keeping the root that names the request.
        let mut e = Envelope::new(signed_env.root.clone());
        for (_, inc) in signed_env.included {
            if inc.entity_type != entity_entity::TYPE_SIGNATURE {
                e.include(inc);
            }
        }
        e
    };
    assert_eq!(
        entity_protocol::verify_response(&with_request_unsigned, &identity, mine),
        Err(ResponseRejection::BadSignature),
        "one field present means the sender built §3a, so both are required"
    );
}

/// ⛔ **A VALIDLY SIGNED REFUSAL NAMING NO REQUEST **ENDS NOTHING** — it is
/// `NoName`, AND NO CALLER MAY HONOUR IT** (carried-request DRAFT 6 §3a, ruled
/// 2026-10-16; `entity-core-protocol` `96de1da`).
///
/// ⚠ **RE-TAKEN, NOT RENAMED.** This row asserted DRAFT 4's F117 reading — *a
/// refusal naming no request is information until the caller can show exactly
/// one outstanding request carries its `request_id`* — which DRAFT 6
/// **withdraws**. The field it rested on is gone: *"no response is matched by
/// `request_id` alone, because a `request_id` is bound to nothing the responder
/// judged."* Porting the old assertion under the new variant name would have
/// left the withdrawn rule under test and read green.
///
/// ⭐ **What the rule is now, and why the id-only arm had to go.** A no-name
/// refusal is a shape **anyone on the path can manufacture** from an honest
/// request: break a hash, add a wrapper key, strip a `type`. The signature
/// proves only that the session's peer refused *something*. So honouring one by
/// id hands an on-path party a denial for a request that is still running
/// (F120). The caller discards it and waits to its deadline.
///
/// The `NoName` verdict is therefore **terminal for the response and not for the
/// request** — and `core/peer` no longer has a decision to make here, which is
/// the point: the two sites that used to make it are deleted.
#[test]
fn a_signed_refusal_naming_no_request_ends_nothing() {
    let k = kp(8);
    let (env, identity, _) = signed(&k, None, 400);
    let mine = Hash::compute("system/protocol/execute", b"mine");
    assert_eq!(
        entity_protocol::verify_response(&env, &identity, mine),
        Err(ResponseRejection::NoName),
        "signed and naming no request: DISCARDED. The request stays outstanding and fails \
         as `recv_timeout` if nothing valid arrives (DRAFT 6 §3a)"
    );
    assert_eq!(
        entity_protocol::extract_response_request(&env),
        None,
        "and §4.11's uncorrelated refusal carries no `request` either"
    );

    // ⛔ **The planted defect, stated as an assertion rather than as prose.** A
    // caller that re-admitted the id-only arm would have to turn `NoName` into
    // `Ok` for a refusal status. Pin that `verify_response` does NOT, whatever
    // the status — the status is the one input the deleted arm keyed on.
    for status in [400u32, 401, 403, 500, 503] {
        let (refusal, id, _) = signed(&k, None, status);
        assert_eq!(
            entity_protocol::verify_response(&refusal, &id, mine),
            Err(ResponseRejection::NoName),
            "status {status}: a no-name refusal ends nothing at ANY status. The deleted \
             id-only arm fired on `status >= 400`, so that is the shape this pins against"
        );
    }
}

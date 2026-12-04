//! ⛔ **A `grants` THAT IS NULL, ABSENT OR EMPTY AUTHORIZES NOTHING — IT IS NOT
//! A DECODE ERROR `[MUST]`** (§3.3; arch R-18-2, post-`0.8.3.29`).
//!
//! > §3.3, as arch restates it in `ROUTING-2026-10-18-d`: *"`verification_failed`
//! > is not a defined code: §3.3 names it only as a catch-all that **MUST NOT**
//! > be surfaced on an authorization path."*
//!
//! ⚠ **This is `grant_readable.rs`'s G-2 applied one level up, and nobody
//! carried it there.** G-2 rules a missing or `null` *dimension* unreadable
//! rather than a decode error, and gives the reason: *"The grant is signed and
//! the chain is sound; what fails is what it AUTHORIZES, so the refusal has to
//! arrive through the ordinary no-grant-matched fallthrough as `403
//! capability_denied`."* Every word of that is true of the grant **list**.
//! This tree answered `400 verification_failed` to a token whose `grants` was
//! `null`.
//!
//! ⭐ **Found because it blocked FOUR of go's validator rows at this seat** —
//! `session_amend_d14_exclude_admitted`, `session_amend_f128_resource_admission_first`,
//! `session_amend_d10_absent_resource_checked_on_its_prefix` and
//! `session_post29_d16_control_characters`. Each failed on its **control**
//! leg, so each reported *"the control failed, so the row is not driven"*:
//! **one cause presenting as four defects**, with the two this round was
//! actually about hidden behind it.
//!
//! ⚠ **The input is go's, and it is measured rather than inferred.** go's
//! `narrowedOps` keeps only grants whose `handlers` include `*`; at a bare
//! `entity peer init` peer there are none, so it returns a **nil** Go slice.
//! `CapabilityTokenData.Grants` carries no `MarshalCBOR`, so nil encodes as
//! CBOR `null` (`f6`) where an empty slice encodes `[]` (`80`) — the exact
//! divergence go's own `CapabilityScope.MarshalCBOR` exists to prevent one
//! field down. Bytes read off go's encoder, not reasoned about. Routed back;
//! this seat fails closed either way, which is what [ADR-0002]'s robustness
//! rule and §3.3's code discipline both require of the receiver.
//!
//! ⚠ **Posture is why this is only visible here.** go's own run used
//! `peer-manager --debug`, whose operator policy DOES grant `*` handlers, so
//! `narrowedOps` produced a non-empty child and all four controls passed at
//! go's posture while failing at a bare peer's. *"A green run is not a green
//! cohort"* cuts both ways: a red run is not always a defect, and an
//! unmeasurable row is neither.

use ciborium::Value;
use entity_capability::CapabilityToken;

fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

/// A token body with `grants` spelled however the caller likes. Every other
/// required member is present and well-formed, so the only thing under test is
/// `grants`.
fn token_with(grants: Option<Value>) -> entity_entity::Entity {
    let mut entries = vec![
        (
            text("granter"),
            Value::Bytes(entity_hash::Hash::zero().to_bytes().to_vec()),
        ),
        (
            text("grantee"),
            Value::Bytes(entity_hash::Hash::zero().to_bytes().to_vec()),
        ),
        (text("created_at"), Value::Integer(1.into())),
    ];
    if let Some(g) = grants {
        entries.push((text("grants"), g));
    }
    entity_entity::Entity::new(
        entity_types::TYPE_CAP_TOKEN,
        entity_ecf::to_ecf(&Value::Map(entries)),
    )
    .expect("token entity")
}

#[test]
fn a_null_absent_or_empty_grants_list_decodes_and_authorizes_nothing() {
    for (label, grants) in [
        (
            "grants: null — go's nil slice on the wire",
            Some(Value::Null),
        ),
        ("grants: [] — go's empty slice", Some(Value::Array(vec![]))),
        ("grants absent — this tree's own encoder", None),
    ] {
        let token = CapabilityToken::from_entity(&token_with(grants)).unwrap_or_else(|e| {
            panic!(
                "{label}: the token DECODES. A decode error here surfaces as `400 \
                 verification_failed`, which §3.3 forbids on an authorization path and \
                 arch has ruled is not a defined code at all. Got: {e:?}"
            )
        });
        assert!(
            token.grants.is_empty(),
            "{label}: and it carries no grant, so the refusal arrives through the \
             ordinary no-grant-matched fallthrough as `403 capability_denied` — never \
             a 400"
        );
    }
}

/// ⭐ **The control, and it is what keeps the row about EMPTINESS rather than
/// about `grants` being ignored.**
///
/// A `grants` that is not a list at all is still malformed: a type confusion is
/// not an empty set, and collapsing the two would make a garbled capability
/// read as a well-formed powerless one — which is the fail-open direction of
/// the same edit.
#[test]
fn a_grants_that_is_not_a_list_is_still_a_decode_error() {
    for (label, bad) in [
        ("grants: 7", Value::Integer(7.into())),
        ("grants: \"x\"", text("x")),
        ("grants: {}", Value::Map(vec![])),
    ] {
        assert!(
            CapabilityToken::from_entity(&token_with(Some(bad))).is_err(),
            "{label}: a non-list `grants` is MALFORMED, not empty"
        );
    }
}

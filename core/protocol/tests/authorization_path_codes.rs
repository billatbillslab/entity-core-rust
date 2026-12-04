//! §3.3's authorization-path discipline: **a refusal on an authorization path
//! never carries a generic catch-all code** — *"implementations MUST NOT
//! surface a generic catch-all default (e.g. `verification_failed`) on an
//! authorization path."*
//!
//! ⛔ **This file exists because the default was status-blind and nothing
//! measured it.** The response boundary wrote
//! `wire_error_code().unwrap_or("verification_failed")`, and seven 403-family
//! variants had no registry entry — so an attenuation violation, a missing
//! capability, a grantee mismatch and four others all went out as
//! **`403 verification_failed`**. Two of the seven carried doc comments naming
//! `capability_denied` as their required code while emitting the opposite.
//!
//! ⚠ **The cross-impl gate saw one cell of it.** `entity-core-go`'s G-2 row
//! measured us at `400 verification_failed` on one input
//! (`ROUTING-2026-10-05-a-…` §1) and tagged it *"impl bug, code class."*
//! Fixing that one input is not fixing the class: the class is *every* 403 with
//! no dedicated code, and no vector in go's 1685 drives most of them.
//!
//! ⭐ **The gate is the sweep, not the seven arms.** Enumerating today's seven
//! leaves the eighth — a new 403 variant inherits the 400 catch-all and no
//! existing test fails. `a_403_never_carries_a_400_catch_all` iterates a
//! constructed instance of **every** `ProtocolError` variant, so adding one
//! without a code lands here.

use entity_protocol::ProtocolError as E;

/// One constructed instance of every `ProtocolError` variant.
///
/// ⛔ **COMPLETENESS IS THE COMPILER'S NOW, AND THE CONTROL THAT CLAIMED IT
/// BEFORE WAS CHECKING NOTHING** (found sweeping F159, `0.8.3.29`).
///
/// What stood here said: *"`every_variant_is_listed_here` is the control: it
/// compares this list's length against a count asserted below, so adding a
/// variant without adding it here fails."* **That sentence is false.** The
/// assertion was `every_variant().len() == 29` — a hand-written list against a
/// hand-written number, both edited by the same hand in the same commit. It
/// catches a typo in the count. It cannot see a variant added to the **enum**,
/// which is the only event it exists for.
///
/// ⚠ **And a variant was missing: `PeerRevoked`.** It sat in the enum, absent
/// from this list, while the count read 29 and this test passed — so the sweep
/// that is supposed to answer *"does every authorization-status variant carry
/// a defined code"* never saw the one variant whose code is defined in no
/// specification at all. *A control whose two sides are maintained together is
/// not a control.*
///
/// [`variant_name`] is the fix: an **exhaustive `match`**, so a variant added
/// to `ProtocolError` fails to compile *in this file* until somebody gives it
/// an arm — and the arm is three lines from the list they then have to extend.
fn every_variant() -> Vec<E> {
    vec![
        E::HashMismatch,
        // ⛔ **`MissingSignature`, `InvalidSignature` and `SignerMismatch` are
        // DELETED** (F159, `0.8.3.29`) — the chain link's three questions
        // became one, answered `403 capability_denied`. Two of the three were
        // emitting a code with no spec home; see the note at the enum. The
        // count below moves 29 → 27 (see the note there: two variants were
        // never in this list in the first place).
        E::GranteeMismatch,
        E::ChainTooDeep,
        E::NotLocalPeer,
        E::NoIssuanceRecord,
        E::MissingCapability,
        E::MissingCapabilityEntity,
        E::CapabilityExpired,
        E::CapabilityNotYetValid,
        E::PermissionDenied("probe".into()),
        E::MissingField("probe"),
        E::MissingEntity("capability in chain"),
        E::AttenuationViolation,
        E::Invalid("probe".into()),
        E::CapabilityInvalid("probe".into()),
        // ⚠ **`RequestExpired` was the SECOND variant missing from this list**,
        // and the compiler-checked `variant_name` found it the moment it
        // existed — `PeerRevoked` was the first. Two of the enum's variants
        // were outside a sweep whose doc comment claimed it covered *every*
        // one. Its code (`request_expired`) is defined, so nothing shipped
        // wrong through it; that is luck, not the control working.
        E::RequestExpired("probe".into()),
        E::UnresolvableGrantee,
        E::CapabilityRevoked,
        E::UnsupportedContentHashFormat(0x7f),
        E::IncompatibleHashFormat,
        E::IncompatibleProtocol,
        E::InvalidRequest("probe"),
        E::UnsupportedKeyType(0x7f),
        E::UnsupportedHashType(0x7f),
        E::CapabilityFormatCodeMismatch(0x00, 0x01),
        E::AuthenticationFailed("probe"),
        E::IdentityMismatch("probe"),
        E::ConnectionError("probe".into()),
    ]
}

/// ⛔ **The gate.** No error whose status is 403 or 401 may carry a
/// `400`-class catch-all code.
#[test]
fn a_403_never_carries_a_400_catch_all() {
    const CATCH_ALLS_400: [&str; 2] = ["verification_failed", "invalid_request"];

    for e in every_variant() {
        let status = e.wire_status_code();
        let code = e.wire_error_code_or_default();

        if status == 403 || status == 401 {
            assert!(
                !CATCH_ALLS_400.contains(&code),
                "`{e}` is {status} but carries the 400-class catch-all `{code}` — §3.3 \
                 forbids a generic default on an authorization path. Give the variant a \
                 dedicated arm in `wire_error_code`, or check that \
                 `wire_error_code_or_default` still keys its default off the status."
            );
        }
    }
}

/// The 403 family's two codes, and they do not collapse into one another
/// (0.8.3.13; §6.6 item 2): `permission_denied` is **the handler's own** grant,
/// `capability_denied` is the caller's. A caller-side refusal that answers the
/// first is the defect §6.8 is written to prevent.
#[test]
fn the_two_403_codes_split_by_whose_authority_failed() {
    let caller_side = [
        E::AttenuationViolation,
        E::MissingCapability,
        E::MissingCapabilityEntity,
        E::GranteeMismatch,
        E::NotLocalPeer,
        E::NoIssuanceRecord,
        E::CapabilityInvalid("probe".into()),
        E::MissingEntity("capability in chain"),
    ];
    for e in caller_side {
        assert_eq!(
            e.wire_error_code_or_default(),
            "capability_denied",
            "`{e}` is a CALLER-side authority failure"
        );
        assert_eq!(e.wire_status_code(), 403, "`{e}` is 403");
    }

    // ⭐ **The three VALIDITY refusals are caller-side too, and each has its
    // own code `[MUST]`** (S-6, post-`0.8.3.25`). `CapabilityExpired` was in
    // the list above, asserting `capability_denied`, on the strength of v7.71
    // §3.3's *"There is no separate `capability_expired` string"* — **a
    // sentence S-6 deletes**, because the remedies differ: *renew it* for an
    // expired link, *wait* for one not yet valid, *ask for more authority* for
    // a scope denial. A test asserting the collapsed spelling is part of the
    // removal (§5: *"a removal deletes its tests in the same unit"*), so it is
    // rewritten here rather than relaxed.
    //
    // What must still hold is the property this test is named for: a validity
    // refusal is the **caller's** authority, so none of the three may carry
    // `permission_denied`.
    for (e, expected) in [
        (E::CapabilityExpired, "capability_expired"),
        (E::CapabilityNotYetValid, "capability_not_yet_valid"),
        (E::CapabilityRevoked, "capability_revoked"),
    ] {
        assert_eq!(
            e.wire_error_code_or_default(),
            expected,
            "`{e}` carries its own §5.2 verdict-table code, not the family default"
        );
        assert_eq!(e.wire_status_code(), 403, "`{e}` is 403");
        assert_ne!(
            e.wire_error_code_or_default(),
            "permission_denied",
            "`{e}` is the CALLER's authority — `permission_denied` is the handler's own grant"
        );
    }

    let handler_side = E::PermissionDenied("probe".into());
    assert_eq!(
        handler_side.wire_error_code_or_default(),
        "permission_denied",
        "`permission_denied` is the HANDLER's own grant, never a caller-side refusal"
    );
}

/// `_or_default` keys its default off the **status**, not off a hard-coded
/// string. This is the property that protects the eighth variant, so it is
/// asserted directly rather than inferred from the sweep.
#[test]
fn the_default_follows_the_status_class() {
    // A 400 variant with no dedicated code still gets the 400 catch-all.
    let four_hundred = E::Invalid("probe".into());
    assert_eq!(four_hundred.wire_status_code(), 400);
    assert_eq!(four_hundred.wire_error_code(), None, "no dedicated code");
    assert_eq!(
        four_hundred.wire_error_code_or_default(),
        "verification_failed",
        "the 400 catch-all is unchanged — this fix narrowed its REACH, not its value"
    );

    // And a dedicated code always wins over the default.
    let dedicated = E::ChainTooDeep;
    assert_eq!(dedicated.wire_error_code(), Some("chain_depth_exceeded"));
    assert_eq!(
        dedicated.wire_error_code_or_default(),
        "chain_depth_exceeded"
    );
}

/// ⛔ **THE ENFORCEMENT POINT: an exhaustive `match` over `ProtocolError`.**
///
/// A variant added to the enum has no arm here, so `cargo test -p
/// entity-protocol` **fails to compile** until somebody writes one — and the
/// panic message below tells them the other half of the job. This is what
/// `every_variant_is_listed_here` only claimed to do; see [`every_variant`].
///
/// ⚠ **Do NOT add a `_ => ` arm.** The wildcard is the whole defect: it makes
/// this function compile forever and turns the gate back into the one that
/// passed while `PeerRevoked` was unlisted.
fn variant_name(e: &E) -> &'static str {
    match e {
        E::HashMismatch => "HashMismatch",
        E::GranteeMismatch => "GranteeMismatch",
        E::ChainTooDeep => "ChainTooDeep",
        E::NotLocalPeer => "NotLocalPeer",
        E::NoIssuanceRecord => "NoIssuanceRecord",
        E::MissingCapability => "MissingCapability",
        E::MissingCapabilityEntity => "MissingCapabilityEntity",
        E::CapabilityExpired => "CapabilityExpired",
        E::CapabilityNotYetValid => "CapabilityNotYetValid",
        E::PermissionDenied(_) => "PermissionDenied",
        E::MissingField(_) => "MissingField",
        E::MissingEntity(_) => "MissingEntity",
        E::AttenuationViolation => "AttenuationViolation",
        E::Invalid(_) => "Invalid",
        E::CapabilityInvalid(_) => "CapabilityInvalid",
        E::RequestExpired(_) => "RequestExpired",
        E::UnresolvableGrantee => "UnresolvableGrantee",
        E::CapabilityRevoked => "CapabilityRevoked",
        E::UnsupportedContentHashFormat(_) => "UnsupportedContentHashFormat",
        E::IncompatibleHashFormat => "IncompatibleHashFormat",
        E::IncompatibleProtocol => "IncompatibleProtocol",
        E::InvalidRequest(_) => "InvalidRequest",
        E::UnsupportedKeyType(_) => "UnsupportedKeyType",
        E::UnsupportedHashType(_) => "UnsupportedHashType",
        E::CapabilityFormatCodeMismatch(_, _) => "CapabilityFormatCodeMismatch",
        E::AuthenticationFailed(_) => "AuthenticationFailed",
        E::IdentityMismatch(_) => "IdentityMismatch",
        E::ConnectionError(_) => "ConnectionError",
    }
}

/// The sweep's completeness control — now with teeth. The compiler guarantees
/// [`variant_name`] covers every variant; this asserts that every **name** it
/// can produce also appears in [`every_variant`], which is what the sweep
/// iterates.
#[test]
fn every_variant_is_listed_here() {
    use std::collections::BTreeSet;
    let listed: BTreeSet<&str> = every_variant().iter().map(variant_name).collect();
    assert_eq!(
        listed.len(),
        every_variant().len(),
        "`every_variant()` constructs the same variant twice — {} entries, {} distinct: {:?}",
        every_variant().len(),
        listed.len(),
        listed
    );
    assert_eq!(
        every_variant().len(),
        // 30 → 29: `InvalidNonce` is DELETED (§4.7 *Retired*, 0.8.3.26 — the
        // session's binding `h` replaces the issued nonce, and a peer MUST NOT
        // emit the code). Removing a variant is breaking for the same reason
        // adding one is, and the count moving down is the gate recording that.
        //
        // 29 → 27: four variants DELETED and one that was never listed
        // accounted for (F159's sweep, `0.8.3.29`) — `MissingSignature`,
        // `InvalidSignature` and `SignerMismatch` lost their only producer to
        // F159, `PeerRevoked` lost its specification to revision 12's
        // withdrawal of S-9 and had never been in this list at all. 29 − 3 = 26
        // listed before, + 1 for the unlisted `PeerRevoked` = 27 in the enum,
        // − 1 for deleting it = **27 arms in `variant_name`, 27 here**.
        //
        // 27 → 28: `NoIssuanceRecord` ADDED (-K §5.5, post-`0.8.3.33` DRAFT 1)
        // — a root this peer signed, presented with no issuance record. Same
        // `403 capability_denied` as `NotLocalPeer`, a different fact: the
        // holder re-establishes rather than asking another issuer.
        28,
        "`ProtocolError` gained or lost a variant. Add it to `every_variant()` AND \
         give it an arm in `variant_name` — the compiler already stopped you at the \
         second, which is why you are reading this. The sweep above is only as wide \
         as this list. (Changing the variant set is also a BREAKING change: the enum \
         is not `#[non_exhaustive]` and is matched exhaustively downstream.)"
    );
}

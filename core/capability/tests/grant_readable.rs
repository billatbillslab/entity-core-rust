//! §5.2 `grant_readable` `[MUST]` (0.8.3.24) — *"a grant the verifier cannot
//! read grants nothing."*
//!
//! ⛔ **Two of these rows were live fail-opens in this tree, and the gate that
//! should have caught them was same-side.** The decoder read `exclude` with
//! `if let Some(arr) = v.as_array()` and each element with
//! `if let Some(s) = item.as_text()`, so an ill-typed element **dropped the
//! exclusion and kept the include** — a grant strictly wider than the one the
//! granter signed, with no error raised anywhere. A non-map `constraints` was
//! documented as *"treated as an empty map (defensive)"*, and an empty
//! constraints map is **unconstrained** — the defensive default was the widest
//! value in the domain.
//!
//! ⚠ **No cross-impl run could see either.** `entity-core-go`'s
//! `validate-complete.sh` does not drive these inputs over the wire (go said so
//! in `ROUTING-2026-10-05-a-…` §2: *"what go's gate does NOT drive yet, so a
//! green row there proves nothing"*), and our own round-trip tests encode
//! readable grants and decode them back, which agrees with itself. The inputs
//! come from `entity-core-keystone`'s P-1 probe; **this file is the measurement
//! obligation that relay transferred to us**, which is why the rows are driven
//! from raw CBOR rather than from `GrantEntry` literals.
//!
//! The positive rows matter as much as the refusals: `0.8.3.24` folds keystone
//! G-3, under which `peers: null` is **absent** and takes its §3.6 default. A
//! blanket *"any null is unreadable"* reading fails closed and is also wrong.

use ciborium::Value;
use entity_capability::{
    check_permission, decode_grant_entry, encode_grant_entry, grant_readable, CapabilityToken,
    GrantEntry, Granter, IdScope, PathScope,
};
use entity_hash::Hash;

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

fn int(i: i64) -> Value {
    Value::Integer(i.into())
}

/// `{include: [...]}` as raw CBOR.
fn scope(include: &[&str]) -> Value {
    Value::Map(vec![(
        text("include"),
        Value::Array(include.iter().map(|s| text(s)).collect()),
    )])
}

/// A wide-open grant as raw CBOR, with `f` applied to mutate one member.
fn wide_grant_with(f: impl FnOnce(&mut Vec<(Value, Value)>)) -> Value {
    let mut entries = vec![
        (text("handlers"), scope(&["*"])),
        (text("resources"), scope(&["*"])),
        (text("operations"), scope(&["*"])),
    ];
    f(&mut entries);
    Value::Map(entries)
}

/// Replace the value of `key`, or add it if absent.
fn put(entries: &mut Vec<(Value, Value)>, key: &str, value: Value) {
    if let Some(slot) = entries.iter_mut().find(|(k, _)| k.as_text() == Some(key)) {
        slot.1 = value;
    } else {
        entries.push((text(key), value));
    }
}

/// Decode and return `(readable, grants-nothing)`. The second half is the one
/// that matters: `readable: false` is only meaningful if the authority check
/// actually consults it.
fn verdict(grant: &Value) -> (bool, bool) {
    let g = decode_grant_entry(grant).expect("an unreadable grant DECODES — it does not error");
    let token = CapabilityToken {
        minted_under: None,
        grants: vec![g.clone()],
        granter: Granter::Single(Hash::from_bytes(&[0u8; 33]).unwrap_or_else(|_| Hash::zero())),
        grantee: Hash::zero(),
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let admits = check_permission("get", "system/tree", "local", None, &token, "local");
    (grant_readable(&g), !admits)
}

// ---------------------------------------------------------------------------
// The scope clause — an ill-typed include or exclude, in either position
// ---------------------------------------------------------------------------

/// ⛔ **The measured fail-open.** keystone's P-1 inputs — `exclude: [7]` and
/// `exclude: "delete"` — on each of the three dimensions, in both positions.
///
/// Before `0.8.3.24` every `exclude` row here returned *readable, admits* with
/// the exclusion silently gone. `include` was accidentally fail-closed (an
/// empty include matches nothing), which is exactly why only half of this
/// mattered and why the whole of it is pinned: the *include* rows passing was
/// never evidence that the *exclude* rows did.
#[test]
fn an_ill_typed_scope_element_makes_the_whole_grant_unreadable_in_either_position() {
    for dimension in ["handlers", "resources", "operations"] {
        for position in ["include", "exclude"] {
            for (label, bad) in [
                ("an integer element", Value::Array(vec![int(7)])),
                ("a text string, not an array", text("delete")),
                ("a mixed array", Value::Array(vec![text("a"), int(7)])),
                ("a map", Value::Map(vec![])),
                ("a bool element", Value::Array(vec![Value::Bool(true)])),
            ] {
                let g = wide_grant_with(|e| {
                    let mut inner = vec![(text("include"), Value::Array(vec![text("*")]))];
                    put(&mut inner, position, bad.clone());
                    put(e, dimension, Value::Map(inner));
                });
                let (readable, grants_nothing) = verdict(&g);
                assert!(
                    !readable,
                    "{dimension}.{position} = {label} MUST be unreadable (§5.2)"
                );
                assert!(
                    grants_nothing,
                    "{dimension}.{position} = {label}: an unreadable grant MUST satisfy \
                     nothing — this is the 0.8.2.21 sentinel fail-open reached through the \
                     TYPE of the value"
                );
            }
        }
    }
}

/// One ill-typed element does not yield the readable subset. The predecessor
/// returned `exclude: ["a"]` for `["a", 7]` — a partial read, which is a grant
/// nobody authored.
#[test]
fn there_is_no_partial_read_of_a_scope() {
    let g = wide_grant_with(|e| {
        put(
            e,
            "handlers",
            Value::Map(vec![
                (text("include"), Value::Array(vec![text("*")])),
                (
                    text("exclude"),
                    Value::Array(vec![text("system/secret"), int(7)]),
                ),
            ]),
        );
    });
    let decoded = decode_grant_entry(&g).expect("decodes");
    assert!(!grant_readable(&decoded), "unreadable");
    assert!(
        decoded.handlers.exclude.is_empty() && decoded.handlers.include.is_empty(),
        "an unreadable dimension decodes to an inert empty scope, not to its readable \
         subset — got include={:?} exclude={:?}",
        decoded.handlers.include,
        decoded.handlers.exclude
    );
}

/// A scope that is not a map at all, and a scope with no `include`.
#[test]
fn a_scope_must_be_a_map_carrying_an_include() {
    for (label, bad) in [
        ("not a map", Value::Array(vec![text("*")])),
        (
            "no include key",
            Value::Map(vec![(text("exclude"), Value::Array(vec![]))]),
        ),
        (
            "include is null",
            Value::Map(vec![(text("include"), Value::Null)]),
        ),
    ] {
        let g = wide_grant_with(|e| put(e, "resources", bad.clone()));
        let (readable, grants_nothing) = verdict(&g);
        assert!(!readable, "resources = {label} MUST be unreadable");
        assert!(grants_nothing, "resources = {label} MUST grant nothing");
    }
}

// ---------------------------------------------------------------------------
// The required-dimension clause (keystone G-2) — and its CODE
// ---------------------------------------------------------------------------

/// **G-2.** A missing or `null` required dimension is unreadable — not a decode
/// error.
///
/// ⚠ **The distinction is wire-observable and it is why this row asserts `Ok`.**
/// Until `0.8.3.24` this tree returned `CapabilityError::Invalid("missing
/// resources in grant")`, which surfaces as **`400 verification_failed`** — a
/// code §3.3 forbids on an authorization path, and the code go measured against
/// us (`ROUTING-2026-10-05-a-…` §1). The grant is signed and the chain is sound;
/// what fails is what it *authorizes*, so the refusal has to arrive through the
/// ordinary no-grant-matched fallthrough as `403 capability_denied`.
#[test]
fn a_missing_or_null_required_dimension_is_unreadable_and_not_a_decode_error() {
    for dimension in ["handlers", "resources", "operations"] {
        // Missing.
        let missing = Value::Map(
            ["handlers", "resources", "operations"]
                .iter()
                .filter(|d| **d != dimension)
                .map(|d| (text(d), scope(&["*"])))
                .collect(),
        );
        let (readable, grants_nothing) = verdict(&missing);
        assert!(!readable, "a missing `{dimension}` MUST be unreadable");
        assert!(grants_nothing, "a missing `{dimension}` MUST grant nothing");

        // Present and null.
        let nulled = wide_grant_with(|e| put(e, dimension, Value::Null));
        let (readable, grants_nothing) = verdict(&nulled);
        assert!(!readable, "`{dimension}: null` MUST be unreadable");
        assert!(grants_nothing, "`{dimension}: null` MUST grant nothing");
    }
}

// ---------------------------------------------------------------------------
// constraints / allowances (go's P-1 finding, confirmed here)
// ---------------------------------------------------------------------------

/// ⛔ **The second measured fail-open.** A present, non-null, non-map
/// `constraints` or `allowances` is unreadable (§5.2).
///
/// The predecessor returned `Some({})` for `constraints: 7`, and an empty
/// constraints map is **unconstrained** — so a `constraints` meant to narrow a
/// consumer's scope leaked everything it was written to restrict. go found its
/// own copy of this in its query handler and confirmed the leak; this row is
/// ours.
#[test]
fn a_present_non_map_constraints_or_allowances_is_unreadable() {
    for field in ["constraints", "allowances"] {
        for (label, bad) in [
            ("an integer", int(7)),
            ("a text string", text("all")),
            ("an array", Value::Array(vec![text("a")])),
            ("a bool", Value::Bool(true)),
        ] {
            let g = wide_grant_with(|e| put(e, field, bad.clone()));
            let (readable, grants_nothing) = verdict(&g);
            assert!(!readable, "`{field}` = {label} MUST be unreadable");
            assert!(
                grants_nothing,
                "`{field}` = {label} MUST grant nothing: an unreadable NARROWING that is \
                 silently dropped is the widest possible reading of the grant"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// The optional-field clause (keystone G-3) — null is ABSENT, not unreadable
// ---------------------------------------------------------------------------

/// **G-3, and it is the row that keeps the rule from over-firing.** `null` on an
/// *optional* field is absent (§1), so `peers: null` takes its §3.6 default and
/// the grant stays **readable**. Likewise `constraints: null` / `allowances:
/// null` and `exclude: null`.
///
/// Stated as its own row because the cheap implementation of every refusal above
/// — *any null anywhere is unreadable* — passes all of them and fails this one.
#[test]
fn null_on_an_optional_field_is_absent_and_the_grant_stays_readable() {
    for field in ["peers", "constraints", "allowances"] {
        let g = wide_grant_with(|e| put(e, field, Value::Null));
        let decoded = decode_grant_entry(&g).expect("decodes");
        assert!(
            grant_readable(&decoded),
            "`{field}: null` is ABSENT (§1), not unreadable"
        );
        assert!(
            decoded.peers.is_none(),
            "`peers: null` takes the §3.6 default — this peer alone"
        );
    }

    // `exclude: null` inside a scope.
    let g = wide_grant_with(|e| {
        put(
            e,
            "handlers",
            Value::Map(vec![
                (text("exclude"), Value::Null),
                (text("include"), Value::Array(vec![text("*")])),
            ]),
        );
    });
    let decoded = decode_grant_entry(&g).expect("decodes");
    assert!(grant_readable(&decoded), "`exclude: null` is absent (§1)");
    assert_eq!(decoded.handlers.include, vec!["*".to_string()]);
    assert!(decoded.handlers.exclude.is_empty());
}

/// ⛔ **The `peers` VALUE clause is NOT decode-time readability, and this row
/// is the one that says so — because the literal transcription of §5.2 is what
/// `entity-core-go`'s gate caught.**
///
/// §5.2 reads *"`peers`, if present and not null, is readable and holds only
/// `*` and peer-ids"*, so a literal implementation marks the grant unreadable
/// at decode. This tree did exactly that for one commit, and
/// `authz.dispatch_inbound_foreign_namespace_refused` went from
/// `400 invalid_request` to **`403 capability_denied`**.
///
/// The mechanism: that check delegates a cap carrying a *syntactic-but-unowned*
/// `peers` value and sends an EXECUTE at a FOREIGN handler uri. go's comment on
/// its own fixture — *"the peers scope on the delegated cap is irrelevant, **the
/// gate fires ahead of authorization**, so any scope exercises it"*. An
/// unreadable grant fails §5.6 attenuation inside `verify_request`, which §6.5
/// runs **before** the §1.4 address gate — so the address refusal §6.5 step 3
/// calls *"a gate, not an ordering preference"* never fires, and the peer
/// answers an authorization verdict about a request it owed an address refusal.
///
/// ⚠ **So the SHAPE of `peers` is readability and its VALUES are not**, and the
/// effect §3.6 rule 2 requires is delivered where it already was:
/// `peers_dimension_admits` answers *"this grant satisfies no dispatch"* at the
/// dispatch check, and `non_canonical_peers_value` refuses it at mint with
/// `400 unsupported_key_type` — which is the code §3.6 names there anyway, not
/// a readability refusal.
///
/// The underlying cross-impl question is **routed, not decided**: whether §3.6
/// rule 2's *"peer-ids"* means the SHAPE check (`is_peer_id`, ≥46 Base58 — what
/// go's fixture is built to satisfy) or the FORM check (§1.5's table, what our
/// `is_canonical_peer_id` applies), and whether the clause belongs in
/// attenuation readability at all given that ordering. See
/// `docs/SPEC-AMBIGUITIES.md`.
#[test]
fn a_peers_value_that_is_not_a_peer_id_is_not_a_decode_time_readability_failure() {
    for position in ["include", "exclude"] {
        let g = wide_grant_with(|e| {
            let mut inner = vec![(text("include"), Value::Array(vec![text("*")]))];
            put(&mut inner, position, Value::Array(vec![text("not-a-peer")]));
            put(e, "peers", Value::Map(inner));
        });
        let decoded = decode_grant_entry(&g).expect("decodes");
        assert!(
            grant_readable(&decoded),
            "peers.{position} holding a non-peer-id is SHAPED, so the grant stays              readable at decode. Marking it unreadable here reorders the refusal ahead              of §6.5's §1.4 address gate — measured by go's              `dispatch_inbound_foreign_namespace_refused`"
        );
    }

    // ⚠ The SHAPE of `peers` still is readability — an ill-typed `peers` scope
    // cannot be read at all, so there is nothing for a later check to judge.
    for (label, bad) in [
        ("not a map", Value::Array(vec![text("*")])),
        (
            "an integer element",
            Value::Map(vec![(text("include"), Value::Array(vec![int(7)]))]),
        ),
        (
            "no include",
            Value::Map(vec![(text("exclude"), Value::Array(vec![]))]),
        ),
    ] {
        let g = wide_grant_with(|e| put(e, "peers", bad.clone()));
        let decoded = decode_grant_entry(&g).expect("decodes");
        assert!(
            !grant_readable(&decoded),
            "peers = {label}: the SHAPE clause is readability — an ill-typed scope is              normalized away at decode, so it cannot be re-judged later. This is the              line between the two halves of §5.2's `peers` sentence"
        );
    }

    // And the dispatch-side effect §3.6 rule 2 requires is still delivered: the
    // grant admits no dispatch to a non-peer-id target.
    let g = wide_grant_with(|e| {
        put(
            e,
            "peers",
            Value::Map(vec![(
                text("include"),
                Value::Array(vec![text("not-a-peer")]),
            )]),
        );
    });
    let (_readable, grants_nothing) = verdict(&g);
    assert!(
        grants_nothing,
        "§3.6 rule 2's EFFECT holds wherever the clause lives: a grant whose `peers`          value is not a peer-id satisfies no dispatch"
    );
}

// ---------------------------------------------------------------------------
// §5.6 — per PAIR (keystone G-5)
// ---------------------------------------------------------------------------

/// ⛔ **G-5: attenuation is per grant PAIR, so an unreadable grant must
/// disqualify ITSELF and not the token.**
///
/// This is the row that rules out the obvious implementation. Refusing the whole
/// capability when any grant is unreadable is fail-closed — and wrong: it voids
/// a readable sibling parent grant that legitimately covers the child. go
/// measured exactly that failure building its own copy and had to back it out
/// (`ROUTING-2026-10-05-a-…` §3 item 2). Which is also why this tree marks the
/// grant instead of returning `Err` from the decoder: an `Err` cannot be
/// per-pair.
#[test]
fn an_unreadable_parent_grant_does_not_void_a_readable_sibling() {
    let readable = GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec!["*".into()]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    };
    let unreadable = GrantEntry {
        readable: false,
        ..readable.clone()
    };

    let token = |grants: Vec<GrantEntry>| CapabilityToken {
        minted_under: None,
        grants,
        granter: Granter::Single(Hash::zero()),
        grantee: Hash::zero(),
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };

    let child = token(vec![readable.clone()]);

    // Unreadable sibling FIRST, so an implementation that bails on the first
    // unreadable parent rather than skipping it fails here.
    let parent_both = token(vec![unreadable.clone(), readable.clone()]);
    assert!(
        entity_capability::is_attenuated(&child, &parent_both, "local"),
        "a readable sibling parent grant still covers the child (§5.6 per pair)"
    );

    let parent_only_unreadable = token(vec![unreadable]);
    assert!(
        !entity_capability::is_attenuated(&child, &parent_only_unreadable, "local"),
        "an unreadable grant covers nothing"
    );
}

/// The other direction: an unreadable CHILD grant is covered by nothing.
#[test]
fn an_unreadable_child_grant_is_covered_by_no_parent() {
    let wide = GrantEntry {
        readable: true,
        handlers: PathScope::all(),
        resources: PathScope::all(),
        operations: IdScope::all(),
        peers: None,
        constraints: None,
        allowances: None,
    };
    let token = |grants: Vec<GrantEntry>| CapabilityToken {
        minted_under: None,
        grants,
        granter: Granter::Single(Hash::zero()),
        grantee: Hash::zero(),
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let child = token(vec![GrantEntry {
        readable: false,
        ..wide.clone()
    }]);
    assert!(
        !entity_capability::is_attenuated(&child, &token(vec![wide]), "local"),
        "an unreadable child grant is not an attenuation of anything, however wide the parent"
    );
}

// ---------------------------------------------------------------------------
// Never re-encoded (go's §3 item 3)
// ---------------------------------------------------------------------------

/// ⛔ **An unreadable grant is never re-encoded.** Once the grant is *marked*
/// rather than rejected, every encoder is a forgery risk: the ill-typed value
/// was normalized away at decode, so re-encoding emits a **well-formed grant
/// the granter never signed**, indistinguishable downstream from an authentic
/// one.
#[test]
fn an_unreadable_grant_is_never_re_encoded() {
    let g = decode_grant_entry(&wide_grant_with(|e| {
        put(
            e,
            "handlers",
            Value::Map(vec![
                (text("exclude"), Value::Array(vec![int(7)])),
                (text("include"), Value::Array(vec![text("*")])),
            ]),
        );
    }))
    .expect("decodes");

    assert!(
        encode_grant_entry(&g).is_err(),
        "re-encoding an unreadable grant MUST refuse — the output would be a grant \
         the granter never signed"
    );

    let token = CapabilityToken {
        minted_under: None,
        grants: vec![g],
        granter: Granter::Single(Hash::zero()),
        grantee: Hash::zero(),
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    assert!(
        token.to_ecf().is_err(),
        "and the token-level encoder refuses with it"
    );
    assert!(token.to_entity().is_err(), "and so does `to_entity`");
}

/// A readable grant still round-trips — the refusal above is scoped to the
/// unreadable case and has not made the encoder useless.
#[test]
fn a_readable_grant_still_round_trips() {
    let g = decode_grant_entry(&wide_grant_with(|_| {})).expect("decodes");
    assert!(grant_readable(&g));
    let re = encode_grant_entry(&g).expect("a readable grant encodes");
    let again = decode_grant_entry(&re).expect("and decodes back");
    assert_eq!(g, again, "round-trip is stable");
}

/// ⚠ **Every grant this tree CONSTRUCTS is readable**, which is the premise the
/// `readable: true` at ~190 literals rests on. If a default-grant builder ever
/// starts producing an unreadable value, every connection breaks at encode —
/// so this row names the premise rather than leaving it implicit.
#[test]
fn the_grants_this_tree_constructs_are_all_readable() {
    for (label, grants) in [
        (
            "default_connection_grants",
            entity_capability::default_connection_grants(),
        ),
        ("debug_open_grants", entity_capability::debug_open_grants()),
        (
            "wildcard_handler_grant",
            entity_capability::wildcard_handler_grant(),
        ),
        (
            "unrestricted_handler_scope",
            entity_capability::unrestricted_handler_scope(),
        ),
        (
            "owner_self_grant",
            entity_capability::owner_self_grant("local"),
        ),
    ] {
        for (i, g) in grants.iter().enumerate() {
            assert!(
                grant_readable(g),
                "{label}[{i}] is constructed by this tree and MUST be readable"
            );
            assert!(
                encode_grant_entry(g).is_ok(),
                "{label}[{i}] MUST encode — an unreadable default grant breaks every connection"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// V-4 — readability before the §1.4 relaxation (entity-core-keystone)
// ---------------------------------------------------------------------------

/// ⛔ **keystone's `V-4`, routed to us by name**: *"Send an outbound
/// sub-dispatch whose handler grant is unreadable in any dimension, alongside a
/// valid target-minted credential. It must be refused. **The matcher-level
/// readability test does not see it, because the relaxation ORs in after the
/// matcher.**"*
///
/// ⚠ **Three of keystone's five peers failed this OPEN**, and the three failed
/// it in two different ways — *"lean, ocaml: an unreadable handler grant was
/// rescued by a valid target-minted credential (`peersMatch(g.peers) ‖
/// peersMatch(relaxTo)`) → ALLOW. **go:** the relaxation took the credential's
/// first grant whatever its readability."* keystone's own note: **no check in
/// go's set drives V-1…V-4**, so a green cross-impl run says nothing here. This
/// is a probe we were asked to run, and it is driven rather than argued.
///
/// ⭐ **We are closed by SHAPE, not by luck, and the row pins the shape.**
/// §1.4's one exemption is implemented as a `relax_peers` **flag threaded into
/// the single loop body** — not as a second matcher ORed in beside the first —
/// and `grant_readable` opens that loop *above* the flag. So the relaxation
/// cannot rescue anything: there is nothing to OR with. The two failure modes
/// keystone measured both require the relaxation to be a separate matcher or a
/// separate grant selection, and neither is representable here.
///
/// The row exists because that is a property of the loop's shape, and a future
/// reader adding a second entry point for the credential path would reintroduce
/// exactly what keystone found.
#[test]
fn an_unreadable_grant_is_not_rescued_by_the_peers_relaxation() {
    let token = |grants: Vec<GrantEntry>| CapabilityToken {
        minted_under: None,
        grants,
        granter: Granter::Single(Hash::zero()),
        grantee: Hash::zero(),
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };

    // A grant that is wide open in every dimension the relaxed check still
    // tests (operations, handlers, resources) and unreadable. Under
    // `relax_peers` the ONLY dimension skipped is `peers` — so if readability
    // were consulted after the relaxation, or beside it, this would ALLOW.
    let unreadable = GrantEntry {
        readable: false,
        handlers: PathScope::all(),
        resources: PathScope::all(),
        operations: IdScope::all(),
        peers: None,
        constraints: None,
        allowances: None,
    };

    assert!(
        !entity_capability::check_permission_relax_peers(
            "get",
            "system/tree",
            None,
            &token(vec![unreadable.clone()]),
            "local",
        ),
        "V-4: an unreadable handler grant MUST NOT be rescued by the §1.4 peers \
         relaxation — readability is a precondition, so it is checked BEFORE the \
         relaxation and not ORed in beside it"
    );

    // The same grant, readable: the relaxed check ALLOWS it. Without this
    // control the row above passes for a relaxed check that denies everything —
    // which would hide a broken §1.4 exemption rather than a working one.
    assert!(
        entity_capability::check_permission_relax_peers(
            "get",
            "system/tree",
            None,
            &token(vec![GrantEntry {
                readable: true,
                ..unreadable.clone()
            }]),
            "local",
        ),
        "CONTROL: the same grant READABLE is admitted under the relaxation, so the \
         row above measures readability and not a dead exemption"
    );

    // And the unreadable grant does not get rescued when it sits BESIDE a
    // readable one either — §5.6 is per pair, so each grant stands on its own.
    // The unreadable one is first, so an implementation that bails on the first
    // grant rather than skipping it fails here.
    assert!(
        entity_capability::check_permission_relax_peers(
            "get",
            "system/tree",
            None,
            &token(vec![
                unreadable.clone(),
                GrantEntry {
                    readable: true,
                    ..unreadable
                },
            ]),
            "local",
        ),
        "a readable sibling still grants under the relaxation — the unreadable one is \
         skipped, not fatal to the token"
    );
}

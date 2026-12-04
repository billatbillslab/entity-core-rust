//! ⛔ **S-13 — a restriction a verifier does not understand DENIES `[MUST]`**
//! (post-`0.8.3.25`; §2.10, §5.6, §5.7).
//!
//! **The defect, in two places.** §5.7: *"Unknown fields in the
//! `delegation_caveats` block follow standard open type rules (§2.10):
//! preserved on forwarding, not enforced by peers that do not understand
//! them."* §5.6 called a constraint key *"a named restriction interpreted by
//! the handler"* and said nothing about a handler that does not know one.
//!
//! **MUST-ignore is the right rule for extensibility and the wrong rule for
//! restriction, where skipping is widening.** A delegator that writes a
//! restriction the root verifier does not implement has issued a link *wider
//! than it wrote*; the narrowing collapses silently at the verifier, and **no
//! test at the issuer can see it**. Macaroons fail an unrecognized caveat,
//! Biscuit fails a check that does not pass, X.509 rejects an unrecognized
//! critical extension, JOSE has `crit`.
//!
//! **The rule is keyed on the CONTAINER, never on the field** (L-17), because
//! a verifier cannot tell whether a field it does not know narrows authority:
//!
//! | container | an unknown key there |
//! |---|---|
//! | `delegation_caveats` | denies **the whole link** — `403 capability_denied` |
//! | `constraints` | makes **that grant entry** unreadable for that handler; `check_permission` skips it and tries the next |
//! | anywhere **outside** both | stays MUST-ignore |
//!
//! ⚠ **The two outcomes are deliberately different, and arch ruled against
//! the uniform reading.** go implemented deny-on-match for `constraints` too;
//! arch moved it (rev 4 §10.2): *"**Not taken as read.** The entry is skipped
//! and the next one tried, as `check_permission` already does for
//! `grant_readable`. Grant entries are a union."* The observable difference is
//! a token with one enforceable entry and one not — deny refuses it, skip
//! admits it on the sibling.
//!
//! Measured red at this seat as `security.restriction_undeclared_constraint_denied`
//! (*"lone undeclared entry **admitted `200`**"*) and `_unknown_caveat_denied`
//! (*"unchanged: admitted"*). ⚠ go also notes that
//! `restriction_undeclared_constraint_entry_skipped` **passed at both seats
//! for the wrong reason** — by ignoring `constraints` altogether, which
//! admits the lone-entry case too. That is why both halves are driven here.

use std::collections::BTreeMap;

use entity_capability::{
    check_path_permission, check_permission, check_permission_with_declared_constraint_keys,
    declared_constraint_keys, grant_constraints_enforceable, CapabilityToken, DelegationCaveats,
    GrantEntry, Granter, IdScope, PathScope, NO_DECLARED_CONSTRAINT_KEYS,
};
use entity_ecf::{text, to_ecf, Value};
use entity_entity::Entity;
use entity_hash::Hash;

const LOCAL: &str = "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe";

fn grant(constraints: Option<BTreeMap<String, ciborium::Value>>) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::all(),
        operations: IdScope::new(vec!["get".into()]),
        peers: Some(IdScope::all()),
        constraints,
        allowances: None,
    }
}

fn constraint(key: &str) -> BTreeMap<String, ciborium::Value> {
    let mut m = BTreeMap::new();
    m.insert(key.to_string(), ciborium::Value::Bool(true));
    m
}

fn token(grants: Vec<GrantEntry>) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants,
        granter: Granter::Single(Hash::compute("system/peer", b"g")),
        grantee: Hash::compute("system/peer", b"e"),
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

// ---------------------------------------------------------------------------
// `constraints` — the entry is skipped
// ---------------------------------------------------------------------------

/// ⭐ **The lone-entry case, which is the red row.** One entry, one constraint
/// key the handler does not declare, nothing else to fall back on → denied.
#[test]
fn a_lone_entry_whose_constraint_key_is_undeclared_authorizes_nothing() {
    let cap = token(vec![grant(Some(constraint("max_rows")))]);
    assert!(
        !check_permission("get", "system/tree", LOCAL, None, &cap, LOCAL),
        "S-13: the handler declares no constraint keys, so this entry cannot be \
         enforced, contributes nothing, and — with no sibling — the result is \
         `403 capability_denied`. It was admitted `200` before this."
    );

    // CONTROL: the same entry with no constraints authorizes. Without this the
    // test above is satisfied by a checker that denies everything.
    let plain = token(vec![grant(None)]);
    assert!(
        check_permission("get", "system/tree", LOCAL, None, &plain, LOCAL),
        "control: an entry with no `constraints` is unaffected"
    );
}

/// ⛔ **`-41-C` F8: the skip is in the PATH loop too** — `check_path_permission`,
/// which every listing reaches through `check_caller_path`. The dispatch check
/// above skipped the entry while the path loop admitted on it, so a `get` the
/// dispatcher refused was LISTED (go's
/// `restriction_undeclared_constraint_path_permission_and_listing`). The
/// listing arm: a second, unconstrained entry covers the prefix and not P, so
/// P is admitted only through the constrained entry, which must not count.
/// **Control:** the same entry without `constraints` admits P.
#[test]
fn the_path_loop_skips_an_entry_whose_constraint_key_is_undeclared() {
    let p = format!("/{LOCAL}/data/secret");
    let constrained = GrantEntry {
        resources: PathScope::new(vec![p.clone()]),
        ..grant(Some(constraint("k")))
    };
    let prefix_only = GrantEntry {
        resources: PathScope::new(vec![format!("/{LOCAL}/data/")]),
        ..grant(None)
    };
    let cap = token(vec![constrained.clone(), prefix_only.clone()]);
    assert!(
        !check_path_permission("get", &p, &cap, "system/tree", LOCAL, LOCAL),
        "F8: P is admitted only by an entry the tree handler cannot enforce, so the \
         path loop must skip it as dispatch does"
    );
    assert!(
        check_path_permission(
            "get",
            &format!("/{LOCAL}/data/"),
            &cap,
            "system/tree",
            LOCAL,
            LOCAL
        ),
        "and the sibling still covers the listing prefix — skip, not deny"
    );
    let plain = token(vec![
        GrantEntry {
            constraints: None,
            ..constrained
        },
        prefix_only,
    ]);
    assert!(
        check_path_permission("get", &p, &plain, "system/tree", LOCAL, LOCAL),
        "CONTROL: without `constraints` the entry admits P"
    );
}

/// ⭐ **The paired case — and the reason the rule is SKIP and not DENY.** Two
/// entries, one unenforceable and one not: the request is admitted on the
/// sibling. *"A grant entry is a union term: an entry that cannot be enforced
/// contributes nothing, and takes nothing from its siblings."*
#[test]
fn an_unenforceable_entry_takes_nothing_from_its_siblings() {
    let cap = token(vec![grant(Some(constraint("max_rows"))), grant(None)]);
    assert!(
        check_permission("get", "system/tree", LOCAL, None, &cap, LOCAL),
        "arch ruled SKIP over DENY (rev 4 §10.2): the unenforceable entry is skipped \
         and the next tried. A deny-on-match implementation refuses this token, which \
         is the difference the two readings actually produce."
    );
}

/// ⭐ **A declared key makes the entry enforceable again** — the control that
/// shows the rule is about the *declaration* and not about the presence of
/// `constraints` at all.
#[test]
fn a_declared_constraint_key_leaves_the_entry_usable() {
    let cap = token(vec![grant(Some(constraint("max_rows")))]);
    let declared = vec!["max_rows".to_string()];
    assert!(
        check_permission_with_declared_constraint_keys(
            "get",
            "system/tree",
            LOCAL,
            None,
            &cap,
            LOCAL,
            &declared,
        ),
        "the handler declares `max_rows`, so the entry is enforceable and authorizes"
    );
    // A second, undeclared key alongside it still sinks the entry: the rule is
    // *every* key inside the container, not *any*.
    let mut both = constraint("max_rows");
    both.insert("mystery".to_string(), ciborium::Value::Bool(true));
    let cap2 = token(vec![grant(Some(both))]);
    assert!(
        !check_permission_with_declared_constraint_keys(
            "get",
            "system/tree",
            LOCAL,
            None,
            &cap2,
            LOCAL,
            &declared,
        ),
        "one undeclared key among declared ones still makes the entry unenforceable — \
         `constraints` is restriction-bearing, so EVERY key in it is a restriction"
    );
}

#[test]
fn the_predicate_itself_is_keyed_on_the_declaration() {
    let g = grant(Some(constraint("max_rows")));
    assert!(!grant_constraints_enforceable(
        &g,
        NO_DECLARED_CONSTRAINT_KEYS
    ));
    assert!(grant_constraints_enforceable(&g, &["max_rows".to_string()]));
    // No constraints at all — always enforceable.
    assert!(grant_constraints_enforceable(
        &grant(None),
        NO_DECLARED_CONSTRAINT_KEYS
    ));
}

/// ⛔ **The declaration comes from the STORED handler entity**, and an absent
/// or ill-typed field reads as *declares none* — fail closed.
#[test]
fn the_declaration_is_read_from_the_stored_handler_and_absent_means_none() {
    let with_keys = Entity::new(
        "system/handler",
        to_ecf(&Value::Map(vec![(
            text("constraint_keys"),
            Value::Array(vec![text("max_rows"), text("region")]),
        )])),
    )
    .unwrap();
    assert_eq!(
        declared_constraint_keys(Some(&with_keys)),
        vec!["max_rows".to_string(), "region".to_string()]
    );

    let without = Entity::new(
        "system/handler",
        to_ecf(&Value::Map(vec![(text("interface"), text("/x"))])),
    )
    .unwrap();
    assert!(
        declared_constraint_keys(Some(&without)).is_empty(),
        "§6.13: absent means none"
    );

    // Ill-typed — a string where an array belongs. Not repaired, not an error:
    // an empty list, which is the fail-closed direction.
    let ill_typed = Entity::new(
        "system/handler",
        to_ecf(&Value::Map(vec![(
            text("constraint_keys"),
            text("max_rows"),
        )])),
    )
    .unwrap();
    assert!(
        declared_constraint_keys(Some(&ill_typed)).is_empty(),
        "an ill-typed declaration declares nothing — repairing it would let a malformed \
         field widen authority, which is 0.8.2.21's `exclude` fail-open arriving through \
         the TYPE of a value"
    );

    assert!(declared_constraint_keys(None).is_empty());
}

// ---------------------------------------------------------------------------
// `delegation_caveats` — the whole link is denied
// ---------------------------------------------------------------------------

/// ⛔ **An unknown `delegation_caveats` key must survive the DECODE**, which is
/// where the fail-open was: a typed decoder's `_ => {}` arm dropped the key
/// before any check could run, so the verifier could not have denied it if it
/// wanted to. go hit the same thing: *"S-13 needs the raw map"* (`-06-g` §2.7).
#[test]
fn an_unknown_caveat_key_survives_the_decode() {
    let cap_data = to_ecf(&Value::Map(vec![
        (text("created_at"), entity_ecf::uinteger(0)),
        (
            text("delegation_caveats"),
            Value::Map(vec![
                (text("max_delegation_depth"), entity_ecf::uinteger(3)),
                // The key no verifier in this cohort knows.
                (text("only_on_tuesdays"), entity_ecf::bool_val(true)),
            ]),
        ),
        (
            text("grantee"),
            Value::Bytes(Hash::compute("system/peer", b"e").to_bytes().to_vec()),
        ),
        (
            text("granter"),
            Value::Bytes(Hash::compute("system/peer", b"g").to_bytes().to_vec()),
        ),
        (text("grants"), Value::Array(vec![])),
    ]));
    let entity = Entity::new("system/capability/token", cap_data).unwrap();
    let decoded_token = CapabilityToken::from_entity(&entity).expect("token decodes");
    let caveats = decoded_token
        .delegation_caveats
        .expect("caveats round-trip");

    assert_eq!(
        caveats.max_delegation_depth,
        Some(3),
        "control: the known key still decodes"
    );
    assert!(
        caveats.has_unknown_restriction(),
        "the unknown key MUST be recorded. A typed decode that drops it is the \
         fail-open: the information is gone before the check runs, so no amount of \
         enforcement downstream can refuse the link."
    );
    assert_eq!(caveats.unknown_keys, vec!["only_on_tuesdays".to_string()]);
}

/// A caveats block with only known keys carries no unknown restriction — the
/// control that stops `has_unknown_restriction` being satisfied by a function
/// that always returns `true`.
#[test]
fn a_fully_understood_caveats_block_carries_no_unknown_restriction() {
    let caveats = DelegationCaveats {
        no_delegation: Some(false),
        max_delegation_depth: Some(2),
        max_delegation_ttl: Some(3_600_000),
        unknown_keys: Vec::new(),
    };
    assert!(!caveats.has_unknown_restriction());
}

/// ⭐ **An allowance OUTSIDE the containers stays MUST-ignore** (rev 5's K-29
/// row). The rule is keyed on the container, so a field the verifier does not
/// know *beside* `delegation_caveats` and `constraints` is not a restriction
/// and does not deny — which is what keeps the open type rule alive for
/// extensibility.
#[test]
fn an_unknown_field_beside_the_containers_is_still_must_ignore() {
    let cap_data = to_ecf(&Value::Map(vec![
        (text("created_at"), entity_ecf::uinteger(0)),
        (
            text("grantee"),
            Value::Bytes(Hash::compute("system/peer", b"e").to_bytes().to_vec()),
        ),
        (
            text("granter"),
            Value::Bytes(Hash::compute("system/peer", b"g").to_bytes().to_vec()),
        ),
        (text("grants"), Value::Array(vec![])),
        // Not inside either restriction-bearing container.
        (text("some_future_field"), text("whatever")),
    ]));
    let entity = Entity::new("system/capability/token", cap_data).unwrap();
    let decoded = CapabilityToken::from_entity(&entity)
        .expect("an unknown field BESIDE the containers is ignored, not a decode failure");
    assert!(
        decoded.delegation_caveats.is_none(),
        "and it is certainly not read as a caveat"
    );
}

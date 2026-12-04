//! **Core -M DRAFT 2 §5, row by row** — *a peer wildcard overlaps the peer it
//! stands for* (`entity-core-protocol`
//! `PROPOSAL-POST-0.8.3.33-M-A-PEER-WILDCARD-OVERLAPS-THE-PEER-IT-STANDS-FOR`).
//!
//! Each row is named by its id so results exchange with go's `TestMRows`
//! (`core/capability/m_rows_test.go`) and py's by id, not by prose. Driven at
//! `check_resource_scope` (§5.2's pattern-target arm), the same function go
//! drives; the §6.3 pattern-subject road (`check_path_permission`) is driven
//! for the hole rows too, because a fix in one consumer is not a fix in the
//! other (`AGENTS.md`, *one rule, every statement*). M-e — the reach through
//! SUBSCRIPTION's `include_payload` — is in `extensions/subscription`
//! (`m_e_*`), where the handler's own check site answers.
//!
//! "admitted" is `check_resource_scope == true`; the text's `403
//! capability_denied` is the dispatcher's answer to `false` (§5.2), which these
//! rows cannot see — the pair is asserted at the subscription site.

use entity_capability::{
    check_path_permission, check_resource_scope, CapabilityToken, GrantEntry, Granter, IdScope,
    PathScope, ResourceTarget,
};
use entity_hash::Hash;

/// `PeerId::from_public_key(&[0x11; 32])` — decodes as a peer-id (§1.5).
const P: &str = "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe";
/// `PeerId::from_public_key(&[0x22; 32])` — a peer other than P.
const Q: &str = "2K65KvwBGvMDsRmByBz5Y8RGaTGptacSR5ourZKjqrcAyf";

#[derive(Clone)]
struct Row {
    id: &'static str,
    include: String,
    exclude: String,
    target: String,
    caller_exclude: Option<String>,
    admit: bool,
}

fn rows() -> Vec<Row> {
    let row = |id, include: &str, exclude: &str, target: &str, ce: Option<&str>, admit| Row {
        id,
        include: include.to_string(),
        exclude: exclude.to_string(),
        target: target.to_string(),
        caller_exclude: ce.map(str::to_string),
        admit,
    };
    let p = |rest: &str| format!("/{P}/{rest}");
    let q = |rest: &str| format!("/{Q}/{rest}");
    vec![
        row("M-a", "/*/*", "/*/secret/*", &p("secret/*"), None, false),
        row("M-b", "/*/*", &p("secret/*"), "/*/secret/*", None, false),
        row(
            "M-c",
            "/*/*",
            &p("secret/*"),
            "/*/secret/*",
            Some(&p("secret/*")),
            true,
        ),
        row("M-d", "/*/*", "/*/secret/*", &p("public/*"), None, true),
        row("M-f/1", "/*/*", "/*/secret/*", &p("*"), None, false),
        row("M-f/2", "/*/*", &p("secret/*"), "/*/*", None, false),
        row("M-g", "/*/*", "/*/secret/*", "/*/public/*", None, true),
        // Peer-relative: canonicalized against the local peer, P.
        row("M-h", "/*/*", "/*/secret/*", "secret/*", None, false),
        row("M-i", "/*/*", &q("secret/*"), &p("secret/*"), None, true),
        row("M-j", &p("*"), &p("data"), &p("data/*"), None, true),
    ]
}

fn admitted(r: &Row) -> bool {
    check_resource_scope(
        &ResourceTarget {
            targets: vec![r.target.clone()],
            exclude: r.caller_exclude.iter().cloned().collect(),
        },
        &PathScope::with_exclude(vec![r.include.clone()], vec![r.exclude.clone()]),
        P,
        P,
    )
}

#[test]
fn m_rows_m_a_to_m_j_at_check_resource_scope() {
    let mut bad = Vec::new();
    for r in rows() {
        let got = admitted(&r);
        if got != r.admit {
            bad.push(format!(
                "{}: grant include {} exclude {}, target {} caller exclude {:?}: admitted = {got}, \
                 want {}",
                r.id, r.include, r.exclude, r.target, r.caller_exclude, r.admit
            ));
        }
    }
    assert!(bad.is_empty(), "-M DRAFT 2 §5:\n  {}", bad.join("\n  "));
}

fn token(include: &str, exclude: &str) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::with_exclude(vec![include.into()], vec![exclude.into()]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::Single(Hash::zero()),
        grantee: Hash::zero(),
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

/// §6.3's pattern subject is authorized *"exactly as §5.2 authorizes a pattern
/// target"* with no caller exclude, so every row without one answers the same
/// here. This is the road SUBSCRIPTION §2.3's `include_payload` check takes.
#[test]
fn m_rows_without_a_caller_exclude_answer_the_same_as_a_pattern_subject() {
    let mut bad = Vec::new();
    for r in rows().into_iter().filter(|r| r.caller_exclude.is_none()) {
        let subject = entity_capability::canonicalize(&r.target, P);
        let got = check_path_permission(
            "get",
            &subject,
            &token(&r.include, &r.exclude),
            "system/tree",
            P,
            P,
        );
        if got != r.admit {
            bad.push(format!(
                "{}: subject {subject}: permitted = {got}, want {}",
                r.id, r.admit
            ));
        }
    }
    assert!(bad.is_empty(), "-M via §6.3:\n  {}", bad.join("\n  "));
}

/// ⛔ **Not a -M row: this seat's, from building it.** DRAFT 2's `after_peer`
/// gives `""` for the one-segment `/*`, so `patterns_overlap("/*",
/// "/*/secret/*")` recurses to `matches_pattern("", "secret/*")` — `false` —
/// and a grant of include `/*` (which §5.4 reads as every absolute path),
/// exclude `/*/secret/*` admits the target `/*` over the excluded subtree. Our
/// `after_peer` answers `*` for `/*`, which M2 permits (a `false` can only
/// become a `true`). Filed in `docs/SPEC-AMBIGUITIES.md`.
#[test]
fn m_rust_1_a_universal_target_overlaps_a_peer_wildcard_exclude() {
    let r = Row {
        id: "m-rust-1",
        include: "/*".into(),
        exclude: "/*/secret/*".into(),
        target: "/*".into(),
        caller_exclude: None,
        admit: false,
    };
    // Premise: the grant really covers the target, so the refusal below is
    // the exclude and not a coverage miss.
    assert!(
        entity_capability::matches_pattern("/*", "/*"),
        "premise: include `/*` covers the target `/*`"
    );
    assert!(
        entity_capability::matches_pattern(&format!("/{P}/secret/x"), "/*"),
        "premise: the target `/*` reaches the excluded subtree"
    );
    assert_eq!(
        admitted(&r),
        r.admit,
        "{}: include `/*` exclude `/*/secret/*`, target `/*`",
        r.id
    );
    // ⛔ **The admitted half** (`CORE-OVERLAP-ROOT-WILDCARD`, -M Amendment 1,
    // `0.8.3.36`): the same target with the caller excluding `/*/secret/*` is
    // admitted. A refusal row alone passes under a check that refuses `/*`
    // outright, which is the over-enforcement direction of the same ruling.
    let admitted_half = Row {
        caller_exclude: Some("/*/secret/*".into()),
        admit: true,
        ..r.clone()
    };
    assert_eq!(
        admitted(&admitted_half),
        admitted_half.admit,
        "CORE-OVERLAP-ROOT-WILDCARD: include `/*` exclude `/*/secret/*`, target `/*` \
         with caller exclude `/*/secret/*` is admitted"
    );
    // Control: a target the exclude does not reach is still admitted.
    let control = Row {
        target: format!("/{P}/public/*"),
        admit: true,
        ..r
    };
    assert_eq!(admitted(&control), control.admit, "m-rust-1 control");
}

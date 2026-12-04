//! **`RZ-1` and `RZ-2` — DRIVEN, and both confirmed.**
//!
//! `entity-system-architecture` inferred these two from a source read of this
//! tree at `69a15f7` and asked for them to be confirmed or refuted by driving
//! (`ROUTING-2026-10-01-b` §4 item 7, sharpened in `-d` §3 item 4). This file is
//! the drive. **Both are real**, and `RZ-2` is wider than the inference: it is
//! not that the sub-dispatch is authorized by the serving handler's own grant,
//! it is that on a `resource`-free sub-dispatch **no Level-2 check runs at
//! all**, at either level.
//!
//! # What these tests assert, and why it is the current behaviour
//!
//! ⚠ **These are characterization rows, not conformance rows.** They assert what
//! this peer does TODAY, which is the thing arch asked to have measured, and the
//! behaviour they pin is **non-conformant** under `EXTENSION-CONTINUATION` 1.26
//! §3.6b and `ENTITY-CORE-PROTOCOL` §6.8 row 1. They exist so that:
//!
//! 1. the finding is a measurement rather than a source read, and
//! 2. the `0.8.3.1` / `0.8.3.2` row-1 unit — `check_caller_path` +
//!    `serve_bound` + `ctx.serve_bound`, which is scoped as its own unit because
//!    it reaches every Level-2 call site in the tree, content, history, query and
//!    subscription handlers — turns them **red** when it lands, which is the
//!    point. A finding with no tripwire is a finding that gets re-discovered.
//!
//! Each row therefore says, in its own assertion message, what the conformant
//! answer is and what to do with the row when it arrives.
//!
//! # Why in-process rather than over the wire
//!
//! Both findings are about the **in-process sub-dispatch seam** — the authority a
//! deputy exercises when it dispatches on a caller's behalf — and that seam is
//! reached through `make_execute_fn`, not through a frame. §6.8 is explicit that
//! the defect class here is wire-invisible: *"the defect is wire-invisible,
//! because both readings produce a well-formed response and differ only in which
//! authority was consulted."* A wire drive would show a 200 either way.

#![cfg(not(target_arch = "wasm32"))]

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ResourceTarget};
use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_peer::PeerBuilder;

/// A grant covering nothing — a present, well-formed capability whose scope
/// admits no handler, operation or path. §6.8: *"a grant with an empty `grants`
/// array … is a valid, signed grant"*, so this is a capability that **fails**
/// every check rather than one that is absent.
fn covers_nothing() -> Vec<GrantEntry> {
    vec![]
}

/// A grant wide on every dimension.
fn covers_everything() -> Vec<GrantEntry> {
    vec![GrantEntry {
        handlers: PathScope::all(),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::all(),
        peers: None,
        constraints: None,
        allowances: None,
    }]
}

const SEEDED: &str = "app/secret/ledger";

/// Build a peer with one seeded entity, and drive one in-process sub-dispatch
/// through `make_execute_fn`.
///
/// `principal` becomes `opts.capability` — the value
/// `EXTENSION-CONTINUATION` §3.6b calls the *standing principal capability* for
/// an advance. `ceiling` is the executing handler's own grant, i.e. the
/// `DispatchCeiling::Handler` the dispatcher installs. `resource` is the
/// request's resource target, or `None` for the `resource`-free shape.
async fn sub_dispatch(
    seed: u8,
    principal: Vec<GrantEntry>,
    ceiling: Vec<GrantEntry>,
    resource: Option<ResourceTarget>,
) -> u32 {
    let kp = Keypair::from_seed([seed; 32]);
    let identity = kp.peer_entity().unwrap().content_hash;
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([seed; 32]))
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let shared = peer.shared();

    // Put before bind — the location index reads the entity to learn its type.
    let seeded = Entity::new(
        "test/ledger",
        entity_ecf::to_ecf(&entity_ecf::text("the balance")),
    )
    .unwrap();
    let seeded_hash = seeded.content_hash;
    shared.content_store.put(seeded).unwrap();
    shared
        .location_index
        .set(&format!("/{}/{}", pid, SEEDED), seeded_hash);

    let token = |grants: Vec<GrantEntry>| CapabilityToken {
        grants,
        granter: Granter::Single(identity),
        grantee: identity,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
    };

    let execute_fn = entity_peer::connection::make_execute_fn(
        shared.clone(),
        Some(identity),
        std::collections::HashMap::new(),
        None,
        // No propagated caller capability: this is the autonomous-advance shape,
        // so nothing but `opts.capability` could supply a principal.
        None,
        entity_peer::connection::DispatchCeiling::Handler(Some(Box::new(token(ceiling)))),
    );

    let params = Entity::new(
        "primitive/any",
        entity_ecf::to_ecf(&entity_ecf::Value::Null),
    )
    .unwrap();
    let opts = entity_handler::ExecuteOptions {
        capability: Some(token(principal).to_entity().unwrap()),
        resource,
        ..Default::default()
    };

    execute_fn(
        format!("entity://{}/system/tree", pid),
        "get".into(),
        params,
        opts,
    )
    .await
    .map(|r| r.status)
    .unwrap_or(599)
}

/// **`RZ-1` CONFIRMED** — `opts.capability` is read **only on the remote
/// branch**, so a local sub-dispatch's Level-1 check runs against the executing
/// handler's own grant and the standing principal capability is never consulted.
///
/// The probe is the discriminating direction, and the other one is not: a
/// *narrow ceiling* refusing would be conformant under §6.8 row 1, because the
/// serve bound is a ceiling and *"Both MUST pass."* So this row inverts it — the
/// principal capability covers **nothing** and the ceiling covers
/// **everything**. Under §3.6b the access is refused (the principal fails);
/// under this tree it is allowed, which can only mean the principal was not read.
///
/// `EXTENSION-CONTINUATION` 1.26 §3.6b: *"Level 2 is `check_caller_path` with
/// `dispatch_capability` as the standing principal capability."* And §6.8's table
/// files an advance's path accesses in **row 1** by name: *"the continuation
/// handler's own dispatch of an advance (whose **path accesses** exercise
/// `dispatch_capability` and are row 1)."*
#[tokio::test]
async fn rz1_a_local_sub_dispatch_never_reads_the_standing_principal_capability() {
    let status = sub_dispatch(
        0x91,
        covers_nothing(),
        covers_everything(),
        Some(ResourceTarget {
            targets: vec![SEEDED.to_string()],
            exclude: vec![],
        }),
    )
    .await;

    assert_ne!(
        status, 403,
        "RZ-1 is CONFIRMED if this row passes. `opts.capability` grants nothing \
         and the access is still authorized, so the only authority consulted was \
         the executing handler's ceiling. Under EXTENSION-CONTINUATION §3.6b and \
         §6.8 row 1 the conformant answer is 403 — the principal capability and \
         the serve bound must BOTH pass. ⚠ WHEN THE 0.8.3.1 ROW-1 UNIT LANDS THIS \
         ROW GOES RED: rewrite it to `assert_eq!(status, 403)` and move it out of \
         this file, which exists only to hold the measurement until then"
    );
}

/// **`RZ-2` CONFIRMED, and WIDER than the inference** — on a `resource`-free
/// in-process sub-dispatch, **no Level-2 check runs at either level**.
///
/// Arch's inference was that such a dispatch *"may be authorized by the serving
/// handler's own grant alone."* The measurement is stronger: it is authorized by
/// **nothing**.
///
/// - The dispatcher's §5.2 resource-dimension check is inside `if let Some(ref
///   rt) = resource_target`, so a dispatch naming no resource skips it entirely.
/// - `TreeHandler::authorize_path` returns `Ok(())` when `!ctx.is_external`, and
///   an in-process sub-dispatch is not external.
///
/// So the path is read with no authority tested anywhere, and the ceiling is not
/// even consulted — the second bullet is why this row drives with a ceiling that
/// **covers nothing**: if the own grant were the authority, as the inference
/// supposed, an empty ceiling would refuse.
///
/// This is not a new discovery in this tree so much as a measurement of something
/// `authorize_path`'s own comment already stated in prose — *"where that dispatch
/// carries no `resource` they are bounded by nothing"* — and routed as a design
/// question. `0.8.3.1`/`0.8.3.2` answer it: `ctx.handler_grant` is the row-2
/// authority and `serve_bound` the row-1 ceiling, both already in the context.
#[tokio::test]
async fn rz2_a_resource_free_sub_dispatch_runs_no_level_2_check_at_all() {
    let status = sub_dispatch(0x92, covers_nothing(), covers_nothing(), None).await;

    assert_ne!(
        status, 403,
        "RZ-2 is CONFIRMED if this row passes. NEITHER capability covers \
         anything — not the principal, not the executing handler's own grant — \
         and the dispatch is still authorized, because the dispatcher's resource \
         check is gated on a resource being present and `authorize_path` returns \
         early for a non-external dispatch. The conformant answer is 403 under \
         §6.8 row 2 (the own grant, and only that) whichever row this access is \
         filed in, because an empty grant covers nothing. ⚠ SAME INSTRUCTION AS \
         RZ-1: this row goes red when the row-1 unit lands, and that is the signal"
    );

    // The control, and it is what makes the row above a measurement of the SEAM
    // rather than of a broken fixture: the identical dispatch WITH a resource
    // target is refused, because the dispatcher's §5.2 resource check does run
    // then and the empty ceiling fails it. One field is the difference between
    // "checked against the handler's grant" and "checked against nothing".
    let with_resource = sub_dispatch(
        0x93,
        covers_nothing(),
        covers_nothing(),
        Some(ResourceTarget {
            targets: vec![SEEDED.to_string()],
            exclude: vec![],
        }),
    )
    .await;
    assert_eq!(
        with_resource, 403,
        "control: naming a resource DOES engage the dispatcher's §5.2 resource \
         dimension against the ceiling, so the drive reaches a real gate and the \
         row above measures its absence rather than a dispatch that never arrived"
    );
}

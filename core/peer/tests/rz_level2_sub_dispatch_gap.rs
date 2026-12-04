//! **`RZ-1` and `RZ-2` — the two Level-2 holes at the in-process sub-dispatch
//! seam, now CLOSED and pinned.**
//!
//! `entity-system-architecture` inferred both from a source read of this tree
//! at `69a15f7` and asked for them to be confirmed or refuted by driving
//! (`ROUTING-2026-10-01-b` §4 item 7, sharpened in `-d` §3 item 4). The drive
//! confirmed both, and `RZ-2` was **wider** than the inference: not *"the
//! sub-dispatch is authorized by the serving handler's own grant"* but **no
//! Level-2 check ran at all**, at either level.
//!
//! ⚠ **These were characterization rows and are now conformance rows.** They
//! asserted what this peer did *before* the `0.8.3.1` row-1 unit, with an
//! instruction at each assertion to flip it when the unit landed. The unit
//! landed; both rows went red on the same run, which is what the instruction
//! was for. Each assertion below now states the spec answer, and the mutation
//! that restores the old behaviour is named at the row it reddens.
//!
//! # The two fixes, which are at different layers and must both hold
//!
//! - **`RZ-1` is at the ACCESS SITE.** `opts.capability` is §6.8 row 1's
//!   *standing principal* — *"a standing capability a principal armed for this
//!   handler (an installation grant; a continuation's `dispatch_capability`)"*
//!   — and this closure read it only on the **remote** branch. It is now
//!   threaded into `ctx.principal_capability`, and `TreeHandler::authorize_path`
//!   runs `check_caller_path` against it. `entity-core-go` flagged exactly this
//!   split (`ROUTING-2026-10-01-i` §3: *"confirm your RZ-1 fix lands at the
//!   access site, not only in the sub-dispatch seam — the two are not the same
//!   surface"*), and it is why row 1 below drives a **get that reads a path**
//!   rather than only asserting the seam's verdict.
//! - **`RZ-2` is at the SEAM.** §5.2's dispatch check was wrapped in `if let
//!   Some(rt) = resource_target`, so a resource-free sub-dispatch skipped
//!   `handlers`, `operations` and `peers` as well. §5.2 makes only the
//!   **resource dimension** conditional. The check is now unconditional and
//!   `check_permission` skips the one dimension that has no subject.
//!
//! # Why in-process rather than over the wire
//!
//! Both are about the **in-process sub-dispatch seam** — the authority a deputy
//! exercises when it dispatches — and that seam is reached through
//! `make_execute_fn`, not through a frame. §6.8 is explicit that this defect
//! class is wire-invisible: *"the defect is wire-invisible, because both
//! readings produce a well-formed response and differ only in which authority
//! was consulted."* A wire drive shows `200` either way. The row-1 **ceiling**
//! half does cross a socket, and it is in
//! `core/peer/tests/handler_grant_vector.rs` row 4.

#![cfg(not(target_arch = "wasm32"))]
// Rows build fixtures with the synchronous writes until step 5 deletes them
#![allow(clippy::disallowed_methods)]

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
        readable: true,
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
/// `principal` becomes `opts.capability` — the value `EXTENSION-CONTINUATION`
/// §3.6b calls the *standing principal capability* for an advance, and `None`
/// is the shape where nothing armed one. `ceiling` is the **dispatching**
/// handler's own grant, i.e. the `DispatchCeiling::Handler` the dispatcher
/// installs — not the tree handler's serve bound, which comes from the tree
/// handler's own bootstrap grant and is wide. `resource` is the request's
/// resource target, or `None` for the `resource`-free shape.
async fn sub_dispatch(
    seed: u8,
    principal: Option<Vec<GrantEntry>>,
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
        minted_under: None,
        grants,
        granter: Granter::Single(identity),
        grantee: identity,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };

    let execute_fn = entity_peer::connection::make_execute_fn(
        shared.clone(),
        Some(identity),
        std::collections::HashMap::new(),
        None,
        // No propagated caller capability: this is the autonomous-advance
        // shape, so nothing but `opts.capability` could supply a principal.
        // That separation is the point — the propagated field is attribution.
        None,
        entity_peer::connection::DispatchCeiling::Handler(Some(Box::new(token(ceiling)))),
    );

    let params = Entity::new(
        "primitive/any",
        entity_ecf::to_ecf(&entity_ecf::Value::Null),
    )
    .unwrap();
    // ⚠ The principal is a REAL armed capability: signed by its granter, its
    // signature kept at the §3.5 pointer the way install keeps it. A standing
    // capability that does not verify now refuses outright (class 3), so an
    // unsigned fixture would measure that instead of row 1.
    let armed = match principal {
        None => None,
        Some(g) => {
            let cap = token(g).to_entity().unwrap();
            let sig = entity_types::SignatureData {
                target: cap.content_hash,
                signer: identity,
                signature: kp.sign(&cap.content_hash.to_bytes()).to_vec(),
            }
            .to_entity()
            .unwrap();
            let sig_hash = shared.content_store.put(sig).unwrap();
            shared.location_index.set(
                &entity_hash::invariant_signature_path(&pid, &cap.content_hash),
                sig_hash,
            );
            // -K §5.1: and its issuance record, as a production mint writes it.
            entity_handler::record_issuance_async(
                &pid,
                &cap,
                shared.content_store.as_ref(),
                shared.pipeline.as_ref(),
            )
            .await
            .unwrap();
            Some(cap)
        }
    };
    let opts = entity_handler::ExecuteOptions {
        capability: armed,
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

fn named(path: &str) -> Option<ResourceTarget> {
    Some(ResourceTarget {
        targets: vec![path.to_string()],
        exclude: vec![],
    })
}

/// **`RZ-1`, closed: a local sub-dispatch now reads the standing principal.**
///
/// `EXTENSION-CONTINUATION` 1.26 §3.6b: *"Level 2 is `check_caller_path` with
/// `dispatch_capability` as the standing principal capability."* §6.8's table
/// files an advance's path accesses in **row 1** by name: *"the continuation
/// handler's own dispatch of an advance (whose **path accesses** exercise
/// `dispatch_capability` and are row 1)."*
///
/// ⛔ **The probe inverts the obvious direction, and the reason is a trap for
/// whoever writes the cohort vector.** A *narrow ceiling* refusing is
/// conformant — the serve bound is a ceiling and *"Both MUST pass"* — so a
/// probe where the principal covers the path and the ceiling does not measures
/// the ceiling, not the principal. The discriminating input is the reverse: the
/// principal covers **nothing**, the ceiling covers **everything**. Before the
/// unit this was ALLOWED, which could only mean the principal was never read.
///
/// Mutation to re-run if this row is ever in doubt: drop the
/// `opts.capability` → `principal_capability` threading in `make_execute_fn`.
/// The access then has no principal, falls to row 2, and the tree handler's
/// own wide grant allows it — `200`, and this row reddens while the control
/// below stays green.
#[tokio::test]
async fn a_standing_principal_that_covers_nothing_refuses_the_path_it_was_armed_for() {
    let status = sub_dispatch(
        0x91,
        Some(covers_nothing()),
        covers_everything(),
        named(SEEDED),
    )
    .await;

    assert_eq!(
        status, 403,
        "§6.8 row 1: the principal's capability and the serve bound must BOTH \
         pass, and this principal covers nothing. The ceiling covering \
         everything is what makes this a measurement of the PRINCIPAL half — \
         under a narrow ceiling a refusal here would prove nothing"
    );

    let control = sub_dispatch(
        0x94,
        Some(covers_everything()),
        covers_everything(),
        named(SEEDED),
    )
    .await;
    assert_eq!(
        control, 200,
        "CONTROL, and it is not optional: the same drive with a principal that \
         DOES cover the path is served. Without it the row above is satisfied \
         by a seam that refuses every sub-dispatch, which is one edit away"
    );
}

/// **`RZ-2`, closed at the seam: a `resource`-free sub-dispatch is checked.**
///
/// The original measurement was that **no Level-2 check ran at either level** —
/// the dispatcher's §5.2 check was inside `if let Some(rt) = resource_target`,
/// and `authorize_path` returned early for a non-external dispatch. Both are
/// gone: §5.2's conditional is on the **resource dimension** alone, so the
/// check is unconditional and `check_permission` skips the dimension that has
/// no subject; and `authorize_path`'s only early return is now `ctx.peer_root`.
///
/// This row drives the shape with **no principal at all** (`opts.capability`
/// absent), because that is the one the access site cannot catch: with no
/// principal the access is §6.8 **row 2**, the tree handler's own grant is wide
/// by construction, and the seam is the only thing standing between a deputy
/// and any path in the store.
///
/// Mutation: restore `if let Some(ref rt) = resource_target` around the §5.2
/// check. This row goes `200` — the deputy's grant covering nothing is never
/// consulted — and the resource control below stays `403`, which is exactly the
/// pair that made the hole invisible.
#[tokio::test]
async fn a_resource_free_sub_dispatch_is_checked_against_the_deputys_grant() {
    let status = sub_dispatch(0x92, None, covers_nothing(), None).await;
    assert_eq!(
        status, 403,
        "§5.2: `handlers`, `operations` and `peers` are unconditional — only \
         the RESOURCE dimension is *when `resource` is present*. A deputy whose \
         grant covers no handler cannot dispatch to one by omitting a field"
    );

    let with_resource = sub_dispatch(0x93, None, covers_nothing(), named(SEEDED)).await;
    assert_eq!(
        with_resource, 403,
        "the original control, kept: naming a resource engaged the §5.2 check \
         even under the old code. One field used to be the difference between \
         *checked against the deputy's grant* and *checked against nothing*; it \
         is now no difference at all, which is the fix"
    );

    let control = sub_dispatch(0x95, None, covers_everything(), None).await;
    assert_eq!(
        control, 200,
        "CONTROL: a deputy whose grant DOES cover the dispatch is served with \
         no resource named and no principal armed — row 2, *the executing \
         handler's own grant, and only that*. This row is what separates \
         'the seam checks' from 'the seam refuses everything resource-free', \
         and the second would break every bookkeeping sub-dispatch in the tree"
    );
}

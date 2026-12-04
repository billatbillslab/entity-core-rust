//! ⛔ **The seam gate on the IN-PROCESS sub-dispatch path — the third surface
//! §7 rev 10's reading (c) reaches, and the one this seat shipped open.**
//!
//! The gate had two halves and needed three:
//!
//! | surface | where | what it reads |
//! |---|---|---|
//! | inbound wire dispatch | `connection::dispatch_request` | the **caller's** chain root |
//! | a root this peer mints | `without_seam_names` at the mint | what this peer may say |
//! | **a handler's sub-dispatch** | `make_execute_fn`'s local branch | **the executing grant's root** |
//!
//! ⚠ **The third was reached by a caller-chosen URI under a wildcard grant.**
//! A handler that declares no `internal_scope` holds
//! `default_handler_self_grant()` — `handlers: *`, which covers every handler,
//! the seams included — and several handlers dispatch a URI their *caller*
//! chose: `continuation`'s `target`, `compute`'s graph nodes. §5.2's
//! four-dimension check passes (`*` covers it), the seam gate never ran on
//! this path, and the sub-dispatch reached `system/validate/clock` with
//! **200**. `elapse` then `discard` raises `R` past every deadline, after
//! which the peer mints and signs nothing — reached without any token naming
//! a seam anywhere.
//!
//! ⭐ **This is `entity-core-go`'s door 2** (`ROUTING-2026-10-10-a` §2.2,
//! §3.2 item 2, go `311a5b5`), routed to this seat as a grep rather than as an
//! ask — *"does your seam check run on the handler-internal dispatch path, or
//! only at wire entry?"* It ran only at wire entry. Measured here, fixed here,
//! and it rides the same unruled reading as the other two halves (`A-R10-1`),
//! so expect it to move.
//!
//! ⛔ **The gate is the executing grant's ROOT, which is why §7a.1's narrow
//! grant is not collateral damage.** `dispatch-outbound`'s own grant is
//! scoped to `system/validate/echo` by `internal_scope()` — GUIDE-CONFORMANCE
//! §7a.1 requires exactly that — and `create_handler_grant` mints it as a
//! root. So that root *names a seam* and the handler keeps the one seam it was
//! built to reach, while every default-scope handler's root names `*` and
//! reaches none. The rule discriminates on the same axis the wire gate does,
//! and a wildcard still does not count.

#![cfg(all(feature = "conformance", feature = "capability-handler"))]

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_peer::connection::DispatchCeiling;
use entity_peer::PeerBuilder;

/// The grant a handler that declares no `internal_scope` holds — `handlers:
/// *`, which covers the seams because `*` covers everything.
fn default_scope() -> Vec<GrantEntry> {
    entity_capability::default_handler_self_grant()
}

/// A grant that names the seam by hand — the `internal_scope` shape
/// `dispatch-outbound` declares, and the control that says this gate is not
/// *"refuse every seam sub-dispatch"*.
fn names_the_clock_seam() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/validate/clock".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::all(),
        peers: None,
        constraints: None,
        allowances: None,
    }]
}

/// Drive one in-process sub-dispatch at `system/validate/clock` and hand back
/// the status.
///
/// `ceiling` is the **dispatching** handler's own grant — the
/// `DispatchCeiling::Handler` the dispatcher installs for a handler-internal
/// call. `None` for `ceiling` drives the peer-root shape instead (the peer
/// dispatching in its own namespace as itself), which takes no check at all
/// and is pinned below so the exemption is deliberate rather than incidental.
async fn seam_sub_dispatch(seed: u8, ceiling: Option<Vec<GrantEntry>>) -> u32 {
    let kp = Keypair::from_seed([seed; 32]);
    let identity = kp.peer_entity().unwrap().content_hash;
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([seed; 32]))
        .with_conformance_handlers()
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let shared = peer.shared();

    let ceiling = match ceiling {
        Some(grants) => DispatchCeiling::Handler(Some(Box::new(CapabilityToken {
            grants,
            granter: Granter::Single(identity),
            grantee: identity,
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
        }))),
        None => DispatchCeiling::PeerRoot,
    };

    let execute_fn = entity_peer::connection::make_execute_fn(
        shared.clone(),
        Some(identity),
        std::collections::HashMap::new(),
        None,
        // No propagated caller capability. `ctx.caller_capability` is
        // attribution, never authority (§6.8), so threading one here would
        // measure the wrong field — and the autonomous-advance shape, which is
        // the one a continuation sweep takes, has none anyway.
        None,
        ceiling,
    );

    let params = Entity::new(
        "primitive/any",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
    )
    .unwrap();
    execute_fn(
        format!("entity://{}/system/validate/clock", pid),
        "read".into(),
        params,
        entity_handler::ExecuteOptions::default(),
    )
    .await
    .map(|r| r.status)
    .unwrap_or(599)
}

/// ⛔ **A WILDCARD GRANT DOES NOT CARRY A HANDLER INTO A SEAM, on the
/// in-process path as on the wire** (§7 rev 10; go's door 2).
///
/// The discriminating pair is the two ceilings: `*` covers
/// `system/validate/clock` on every dimension §5.2 checks, so a refusal here
/// can only come from the seam gate — and the control names the seam in the
/// same grant and is served, so the refusal cannot be the seam handler
/// declining or the dispatcher refusing seams outright.
///
/// Mutation: delete the `SEAMS_PREFIX` block from `make_execute_fn`'s local
/// branch. This row answers `200` and the control stays `200` — which is
/// exactly the pair that made the hole invisible, because nothing in the
/// response distinguishes *authorized* from *never asked*.
#[tokio::test]
async fn a_handlers_sub_dispatch_reaches_a_seam_only_on_a_grant_that_names_it() {
    let wildcard = seam_sub_dispatch(0xd1, Some(default_scope())).await;
    assert_eq!(
        wildcard, 403,
        "§7 rev 10: a seam is reached only on an authority whose ROOT names a \
         `system/validate/` handler, and `*` names nothing. A `200` here is the \
         seams reached with no token naming one anywhere — `continuation`'s \
         installer-chosen `target` dispatched under a bootstrap-scope grant"
    );

    let named = seam_sub_dispatch(0xd2, Some(names_the_clock_seam())).await;
    assert_eq!(
        named, 200,
        "CONTROL, and it is the whole reason the rule is *the root names it* \
         rather than *no sub-dispatch reaches a seam*: `dispatch-outbound`'s own \
         `internal_scope` names `system/validate/echo` (§7a.1 ⛔ requires that \
         narrow grant), and a gate that refused it would break the §7a.2a \
         reentry surface the conformance suite drives"
    );
}

/// ⚠ **The peer dispatching as ITSELF is exempt, deliberately** — `PeerRoot`
/// is the ceiling for `Peer::execute`, where the process holding the keypair
/// is the caller. §5.2's dimension check already returns `true` for it, and
/// the seam rule is about *"a caller the operator did not choose"*: the
/// operator's own process is not one.
///
/// Pinned because the exemption is one `match` arm and reads as an oversight.
/// If the reading ever narrows to *the root, always, with no exemption*, this
/// row is where that lands — and `cmd/entity-peer`'s own local drives are what
/// it costs.
#[tokio::test]
async fn the_peer_dispatching_as_itself_still_reaches_its_own_seam() {
    let as_itself = seam_sub_dispatch(0xd3, None).await;
    assert_eq!(
        as_itself, 200,
        "`DispatchCeiling::PeerRoot` is the peer in its own namespace as root — \
         there is no grant to read a root from, and the party is the operator's \
         own process"
    );
}

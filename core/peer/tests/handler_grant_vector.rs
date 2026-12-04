//! ⛔ **§6.8 dispatch-time grant validation, over the wire `[MUST]`**
//! (`ENTITY-CORE-PROTOCOL` §6.5 / §6.8 / §6.6 item 2; `0.8.3.6` → `0.8.3.13`,
//! item 2's codes corrected by `0.8.3.17`).
//!
//! # The four facts, and why each needs its own row
//!
//! `0.8.3.13` is one revision that moved three things, and a peer can get any
//! two of them right while the third is a live defect:
//!
//! 1. **A handler whose own grant is missing is not dispatched** — `403
//!    permission_denied`. This tree enforced it for **entity-native** handlers
//!    and not for compiled ones, which is the branch on handler shape §6.6's
//!    uniformity rule forbids. The fall-through was not even a branch: the
//!    context attached a grant `if let Some(g)` and a compiled handler ran either
//!    way with `ctx.handler_grant == None`.
//! 2. **A grant that fails validation is treated identically to a missing one**
//!    (§6.8: granter equality, signature, temporal validity). A peer that checks
//!    presence and not validity passes row 2 and fails row 3.
//! 3. **The code is `permission_denied`, not `capability_denied`.** The two were
//!    one code before `0.8.3.13` split them by *whose* authority failed. Getting
//!    this wrong tells a correctly-authorized caller that its capability is the
//!    problem.
//! 4. **The grant is validated AFTER `check_permission`** — and row 5 is the only
//!    row that can see it. Reverse the two and a caller with no authorization
//!    over the handler reads `permission_denied` against `capability_denied` and
//!    learns the state of the operator's grant for a handler it may not touch.
//!    §6.5 names this an oracle and says the ordering *"and nothing else"* closes
//!    it.
//!
//! # Why a wire vector and not an in-process row
//!
//! The refusal lives at the **dispatcher**, between `check_permission` and the
//! handler step, and both of those are layers a hand-built `HandlerContext`
//! skips. An in-process probe that constructs a context with
//! `handler_grant: None` and calls the handler measures the handler's own
//! fail-closed arm — which was already correct here, in the one place it
//! existed, and which is exactly why the compiled-handler fall-through survived.
//!
//! # Mutations RUN, not predicted, and what each one actually did
//!
//! | mutation | measured |
//! |---|---|
//! | drop the `handler_grant.is_none()` refusal in `dispatch_request` | **row 2 → `Served`.** Not a wrong code — a served read. The ungranted compiled tree handler answered `200` with `ctx.handler_grant == None`, which is the fail-open this revision closes |
//! | emit `capability_denied` instead of `permission_denied` | **row 2 reddens** on the code alone, status unchanged |
//! | hoist the grant check **above** `check_permission` | **row 5 reddens**, `permission_denied` where `capability_denied` is owed — the oracle, printed |
//!
//! The mutations redden **different** rows, which is what makes this a check set
//! rather than three spellings of one assertion. Row 1 is green under all of them:
//! each is a change a peer could otherwise have "passed" by refusing everything.
//!
//! ⚠ **Row 5 was asserting nothing in its first draft, and the hoist mutation is
//! what said so.** See `caller_grant` — a caller narrowed on the `handlers`
//! dimension is refused at a gate far above the one §6.5 orders, so the row
//! stayed green under the mutation it exists to catch. The axis has to be the
//! `operations` dimension.

#![cfg(not(target_arch = "wasm32"))]
// Rows build fixtures with the synchronous writes until step 5 deletes them
#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ResourceTarget};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_peer::{remote, transport, PeerBuilder};
use entity_types::SignatureData;

/// The handler the rows drive. `system/tree` is deliberate: it is a **compiled**
/// bootstrap handler, so it is the shape the fall-through let through, and it is
/// present in every feature configuration this file compiles in.
const PATTERN: &str = "system/tree";

/// A leaf under the tree handler's own prefix, seeded so row 1's control is a
/// real read rather than a 200 over an empty listing.
const SEEDED: &str = "system/tree/alpha";

/// Which fact the row drives.
#[allow(clippy::enum_variant_names)] // every row IS about the grant; the prefix is the subject
enum Row {
    /// **Row 1 — the control.** Everything as `PeerBuilder` built it. Must be
    /// served. Without this row every assertion below is satisfied by a peer that
    /// refuses all traffic.
    GrantIntact,
    /// **Row 2.** The grant binding is removed from the tree: `location_index`
    /// resolves nothing at `system/capability/grants/system/tree`.
    GrantMissing,
    /// **Row 3.** A grant IS bound, is well-formed, is signed, and names a
    /// **granter that is not the local peer** — §6.8 check 2, *"cross-peer grant
    /// copy is a category error"*, the shape a revision pull or a manual subtree
    /// import drags in. Presence is satisfied; validity is not.
    GrantInvalidGranter,
    /// **Row 4.** A grant bound with an **empty** `grants` array. §6.8: *"Empty
    /// grants are valid. A grant with an empty `grants` array is a valid, signed
    /// grant for a pure-functional handler."* This row is the negative boundary of
    /// rows 2 and 3 — a peer that reads *"no authority"* as *"no grant"* refuses
    /// here, and `0.8.3.14`'s relay recorded `entity-core-py` doing exactly that.
    /// The handler's own per-op checks then refuse the work, which is a different
    /// answer from refusing the dispatch.
    GrantEmptyScope,
    /// **Row 5 — the ordering oracle.** The handler grant is missing **and** the
    /// caller's capability does not cover the OPERATION. §6.5: the answer MUST be
    /// the caller's code, because `check_permission` runs first and a caller with
    /// no authority over the request must learn nothing about the operator's
    /// grant for the handler it names.
    GrantMissingAndCallerUncovered,
}

/// What the peer answered.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Served,
    Refused { status: u32, code: String },
}

fn sign(kp: &Keypair, signer: entity_hash::Hash, target: entity_hash::Hash) -> Entity {
    SignatureData {
        target,
        signer,
        signature: kp.sign(&target.to_bytes()).to_vec(),
    }
    .to_entity()
    .expect("signature entity")
}

/// The caller's grant. Wide on every dimension **except** in row 5, so that no
/// row above 5 can be refused for a caller-scope reason and report it as a
/// handler-grant fact.
///
/// ⚠ **Row 5 narrows the OPERATION, not the handler, and the difference is the
/// whole row.** `dispatch_request` refuses an uncovered *handler* at its own
/// early `handlers`-dimension gate, far above where the handler grant is loaded
/// — so a row-5 caller that fails Dimension 1 is refused before the ordering
/// under test is even reachable, and the row passes whatever the order is.
/// Measured: with `handlers: ["/*/app/unrelated"]` this row stayed green under
/// the hoist mutation, i.e. it was asserting nothing. Narrowing `operations`
/// instead lands the refusal on `check_permission`'s matching-grant search, which
/// is the check immediately above the grant load — the one edge §6.5 orders.
fn caller_grant(covers_operation: bool) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::all(),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: if covers_operation {
            IdScope::all()
        } else {
            IdScope::new(vec!["an-operation-the-tree-handler-does-not-have".into()])
        },
        peers: None,
        constraints: None,
        allowances: None,
    }
}

/// Bind a handler grant for `PATTERN` exactly as `create_handler_grant` does —
/// entity in the content store, binding at
/// `system/capability/grants/{pattern}`, detached signature at the §3.5
/// invariant-pointer path — so `load_local_handler_grant`'s whole §6.8 ladder
/// runs against it rather than being short-circuited by a malformed fixture.
///
/// `granter` is a parameter because row 3's entire content is that it is not the
/// local identity, and a fixture that could not vary it would make row 3
/// unwritable.
fn rebind_grant(
    shared: &std::sync::Arc<entity_peer::PeerShared>,
    kp: &Keypair,
    pid: &str,
    granter: entity_hash::Hash,
    grants: Vec<GrantEntry>,
) {
    let identity = shared.identity_hash;
    let token = CapabilityToken {
        minted_under: None,
        grants,
        granter: Granter::Single(granter),
        grantee: identity,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let entity = token.to_entity().expect("grant entity");
    let hash = entity.content_hash;
    shared.content_store.put(entity).expect("grant put");
    // Signed by the LOCAL key in every row: row 3's defect must be the `granter`
    // field and not a signature that fails to verify, or the row stops
    // discriminating check 2 from check 3.
    let sig = sign(kp, identity, hash);
    let sig_hash = sig.content_hash;
    shared.content_store.put(sig).expect("sig put");
    shared.location_index.set(
        &format!("/{}/system/capability/grants/{}", pid, PATTERN),
        hash,
    );
    shared
        .location_index
        .set(&entity_hash::invariant_signature_path(pid, &hash), sig_hash);
}

/// Drive one row end to end: a real peer, a real handshake, a caller capability
/// minted and signed by the server, and a `system/tree:get` EXECUTE.
async fn drive(row: Row) -> Answer {
    use remote::RemoteEndpoint as _;
    use transport::{Connector as _, MemoryConnector, MemoryListener, MemoryTransportRegistry};

    let registry = MemoryTransportRegistry::new();

    const SERVER_SEED: [u8; 32] = [0x71u8; 32];
    let server_kp = Keypair::from_seed(SERVER_SEED);
    let server_identity = server_kp
        .peer_entity()
        .expect("server identity")
        .content_hash;
    let server = PeerBuilder::new()
        .keypair(Keypair::from_seed(SERVER_SEED))
        .build()
        .expect("server builds");
    let server_pid = server.peer_id().to_string();
    let shared = server.shared();

    // Put before bind — the location index reads the entity out of the content
    // store to learn its type.
    let seeded = Entity::new("test/leaf", entity_ecf::to_ecf(&entity_ecf::text("alpha")))
        .expect("seed entity");
    let seeded_hash = seeded.content_hash;
    shared.content_store.put(seeded).expect("seed put");
    shared
        .location_index
        .set(&format!("/{}/{}", server_pid, SEEDED), seeded_hash);

    let grant_path = format!("/{}/system/capability/grants/{}", server_pid, PATTERN);
    match row {
        Row::GrantIntact => {}
        Row::GrantMissing | Row::GrantMissingAndCallerUncovered => {
            shared.location_index.remove(&grant_path);
        }
        Row::GrantInvalidGranter => {
            // A granter that resolves to a real identity and is not ours.
            let foreign = Keypair::from_seed([0x7Fu8; 32])
                .peer_entity()
                .expect("foreign identity")
                .content_hash;
            shared.location_index.remove(&grant_path);
            rebind_grant(
                &shared,
                &server_kp,
                &server_pid,
                foreign,
                vec![caller_grant(true)],
            );
        }
        Row::GrantEmptyScope => {
            shared.location_index.remove(&grant_path);
            rebind_grant(&shared, &server_kp, &server_pid, server_identity, vec![]);
        }
    }

    let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
    server.start_engines(&shared);
    let shared_clone = shared.clone();
    let server_task = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, shared_clone).await;
    });
    tokio::task::yield_now().await;

    let client = IdentityKeypair::Ed25519(Keypair::from_seed([0x72u8; 32]));
    let client_identity = client.peer_entity().expect("client identity").content_hash;
    let conn = MemoryConnector::new(registry.clone())
        .connect(&format!("memory://{}", server_pid))
        .await
        .expect("connect");
    let endpoint = remote::perform_connect(conn, &client, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("handshake");

    let covers = !matches!(row, Row::GrantMissingAndCallerUncovered);
    let cap = CapabilityToken {
        minted_under: None,
        grants: vec![caller_grant(covers)],
        granter: Granter::Single(server_identity),
        grantee: client_identity,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let cap_entity = cap.to_entity().expect("capability entity");
    let cap_sig = sign(&server_kp, server_identity, cap_entity.content_hash);
    // -K §5.1: a root the server signs carries the server's issuance record,
    // as its production mint sites write it.
    entity_handler::record_issuance_async(
        &server_pid,
        &cap_entity,
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
    )
    .await
    .unwrap();
    let mut extra = HashMap::new();
    extra.insert(cap_sig.content_hash, cap_sig);

    let target = format!("/{}/{}", server_pid, SEEDED);
    let params = Entity::new(
        "system/tree/get-params",
        entity_ecf::to_ecf(&entity_ecf::Value::Null),
    )
    .expect("params entity");
    let request_id = "handler-grant-1".to_string();
    let envelope = remote::build_authenticated_execute(
        &client,
        &cap_entity,
        endpoint.auth_included(),
        &extra,
        &request_id,
        &format!("/{}/{}", server_pid, PATTERN),
        &server_pid,
        "get",
        &params,
        Some(&ResourceTarget {
            targets: vec![target],
            exclude: vec![],
        }),
        None,
        None,
        entity_hash::default_hash_format(),
    )
    .expect("build execute");

    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        endpoint.dispatch_raw(request_id.clone(), entity_wire::encode_envelope(&envelope)),
    )
    .await
    .expect("the peer must ANSWER — a timeout is a dropped frame, not a refusal")
    .expect("the answer must be a response, not a transport error");

    server_task.abort();

    if resp.status == 200 {
        return Answer::Served;
    }
    // Read the code from the decoded `code` KEY, never a substring of the body:
    // a byte scan measures the spelling of a message as readily as the code.
    let val: ciborium::Value =
        ciborium::from_reader(resp.result.data.as_slice()).unwrap_or(ciborium::Value::Null);
    let code = val
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("code")))
        .and_then(|(_, v)| v.as_text())
        .unwrap_or_default()
        .to_string();
    Answer::Refused {
        status: resp.status,
        code,
    }
}

fn refused(status: u32, code: &str) -> Answer {
    Answer::Refused {
        status,
        code: code.to_string(),
    }
}

/// All five rows in one test, collected rather than asserted inline: rows 2–5
/// redden in different directions and an inline failure on row 2 would report
/// nothing about row 5, which is the row that measures the ORDER.
#[tokio::test]
async fn a_handler_with_no_valid_grant_is_not_dispatched() {
    let intact = drive(Row::GrantIntact).await;
    let missing = drive(Row::GrantMissing).await;
    let invalid = drive(Row::GrantInvalidGranter).await;
    let empty = drive(Row::GrantEmptyScope).await;
    let uncovered = drive(Row::GrantMissingAndCallerUncovered).await;

    assert_eq!(
        intact,
        Answer::Served,
        "row 1, the control: with its bootstrap grant intact the handler serves. \
         Every row below is satisfied by a peer that refuses everything, so this \
         is the row that makes them evidence"
    );

    assert_eq!(
        missing,
        refused(403, "permission_denied"),
        "row 2 — §6.8: *'Before invoking a handler, the dispatcher MUST verify \
         the handler's grant entity … If absent → 403 permission_denied'*, and \
         §6.6 item 2 reserves that code for the HANDLER's own grant. This is a \
         COMPILED handler: the enforcement here used to live only inside \
         `dispatch_tree_only_handler`, so entity-native handlers failed closed \
         and compiled ones failed open — a branch on handler shape that §6.6's \
         uniformity rule forbids by name"
    );

    assert_eq!(
        invalid,
        refused(403, "permission_denied"),
        "row 3 — §6.8: *'A grant that fails any check is treated identically to \
         a missing grant.'* The grant is present, well-formed and signed by this \
         peer's own key; only its `granter` is foreign, which is check 2. A peer \
         that tests for PRESENCE rather than calling the validator passes row 2 \
         and fails here, and the shape it would miss is the one a revision pull \
         or a manual subtree import actually produces"
    );

    // ⛔ **ROW 4'S VERDICT MOVED TO `Served` AT REVISION 14, AND THE REASON IS
    // §6.3's PRECEDENCE — not a weakening of rows 2 and 3.**
    //
    // The row asserted `refused(403, "capability_denied")` on this argument:
    // *"with no declared `max_scope`, the serve bound IS the empty own grant
    // (0.8.3.2), so the handler's caller-serving reach is nothing."* True —
    // **while `system/tree` declared no `max_scope`.** Revision 14's S-15 made
    // every built-in declare what it reaches, so `system/tree` now declares
    // one, and §6.3 is explicit about which wins: *"the manifest's `max_scope`
    // when declared; otherwise the handler's own grant."*
    //
    // ⚠ **So emptying a handler's stored grant no longer stops it serving, if
    // it declares a `max_scope` in code.** That is a real operator control that
    // changed hands, and it is worth being precise about what is and is not
    // left:
    //
    // - the own grant still gates every **sub-dispatch** the handler makes
    //   (§6.8 row 2 / §5.2 E1), so emptying it still removes the handler's
    //   ability to act through others;
    // - row 1 still requires the **caller's** capability to cover the path, so
    //   an emptied grant does not hand anything to a caller who lacks authority;
    // - what is gone is *"empty the grant to disable the handler"* as a lever on
    //   a handler whose bound ships with its code. The operator's remaining
    //   levers are `unregister` and the callers' own grants.
    //
    // **Routed to arch**, because revision 14 adds the declaration requirement
    // without saying it costs this.
    assert_eq!(
        empty,
        Answer::Served,
        "row 4 at revision 14 — §6.3: *'the manifest's `max_scope` when \
         declared; otherwise the handler's own grant.'* `system/tree` declares \
         one under S-15, so an emptied own grant no longer empties its serve \
         bound. Rows 2 and 3 still measure grant VALIDATION and are unaffected; \
         what this row measures now is the precedence. The empty-grant-admits- \
         nothing rule is pinned on its own, at \
         `an_empty_own_grant_with_no_declared_bound_serves_nothing` in \
         `core/capability`, where no built-in's declaration can mask it."
    );

    assert_eq!(
        uncovered,
        refused(403, "capability_denied"),
        "row 5 — §6.5 `[MUST]`: the handler grant is validated AFTER \
         `check_permission`. The grant is missing here too, and the answer is \
         still the CALLER's code, because this caller has no authority over the \
         handler and must learn nothing about the operator's grant for it. \
         Hoisting the grant check above the permission check turns \
         `permission_denied` vs `capability_denied` into a two-valued oracle over \
         the operator's installation — *'the same oracle this ordering closes for \
         501'*"
    );
}

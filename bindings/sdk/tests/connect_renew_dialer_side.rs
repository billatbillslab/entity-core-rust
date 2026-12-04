// Rows build fixtures with the synchronous L0 writes until step 5 deletes them (K-55).
#![allow(deprecated)]
//! ⭐ **`connect:renew`, dialer side (core §4.4), over two real in-process
//! peers and the real wire.**
//!
//! The lane shipped in three commits (`2cd27f9`, `ee8a90b`, `b056bed`) with no
//! row in this repo — each was driven only by `entity-browser-rust`'s e2e
//! tests. The responder half has its own rows
//! (`connection.rs`'s `a_renew_after_the_policy_widened_delivers_the_wider_grant`);
//! these drive the SENDER, through `PeerContext::renew`, and witness each road
//! the three fixes named:
//!
//! 1. **Outbound road** — B dialled A. A widens its policy for B after the
//!    handshake; B's direct dispatch is refused, renew, the same dispatch is
//!    served. Also the witness that the renewed token travels WITH its proof
//!    (`originating_included`): the handshake's `auth_included` beside a
//!    renewed token is a chain no signature verifies, `403 capability_denied`.
//! 2. **Accepted road** (`ee8a90b`) — A dialled B, so B holds only the accepted
//!    `InboundReentryEndpoint` for A. B's renew toward A must find it, and B's
//!    next request over it must be authorized.
//! 3. **The session row** (`b056bed`, K-32) — a HANDLER's sub-dispatch
//!    (`revision:pull`'s inner `fetch`) is gated by
//!    `outbound_sub_dispatch_authorized`, which reads the standing credential
//!    off `/{local}/system/peer/session/{remote}`, not the endpoint. A renew
//!    that reached only the endpoint left pull at 403.
//! 4. A renew toward a peer with no connection is an error, not `Ok`.
//!
//! ⚠ **Rows 1 and 2 assert the `(status, code)` pair of the refusal and the
//! served entity's bytes**, not a status alone. Every authority fixture here is
//! a policy entry written into A's tree — the same shape `connect:renew`'s
//! responder rows and `rev10_scoped_expiry_and_seam_root.rs`'s `bind_policy`
//! use — because the entry must appear *between* the handshake and the renew.
//!
//! **Falsified — measured, not predicted** (each mutation in
//! `core/peer/src/remote.rs`, restored by the inverse edit and `cmp`'d against
//! a backup):
//!
//! | mutation | red | measured |
//! |---|---|---|
//! | `send_execute` ships `auth_included`, not `originating_included()` | 1, 2, 3 | `403 capability_denied`; row 3 `502 remote_fetch_failed` (inner 403) |
//! | `RemoteConnection::install_renewed_grant` stores nothing | 1, 3 | `403 capability_denied`; row 3 as above |
//! | `renew_held_grant` drops the `get_inbound` fallback | 2 | `connect:renew: no connection to …` |
//! | `InboundReentryEndpoint::install_renewed_grant` drops `renewed_included` | 2 | `403 capability_denied` |
//! | `rewrite_held_session_capability` not called | 3 only | renew `Ok`, pull `502 remote_fetch_failed` (inner 403) — K-32 |
//! | no endpoint returns `Ok(Hash::zero())` | 4 | `Ok` |
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::time::Duration;

use entity_entity::Entity;
use entity_handler::ExecuteOptions;
use entity_peer::transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerShared;
use entity_sdk::{PeerContext, PeerContextBuilder};

/// Every await that has a peer on the other end gets a deadline, so a wedged
/// handshake is a red row naming itself rather than a hung runner
/// (`TESTING-AND-EVIDENCE.md`, *A test that can hang is worse than one that
/// fails*).
const DEADLINE: Duration = Duration::from_secs(10);

async fn within<F: std::future::Future>(what: &str, f: F) -> F::Output {
    tokio::time::timeout(DEADLINE, f)
        .await
        .unwrap_or_else(|_| panic!("{what}: timed out after {DEADLINE:?}"))
}

fn peer(reg: &Arc<MemoryTransportRegistry>) -> PeerContext {
    PeerContextBuilder::new()
        .generate_keypair()
        .connector(Arc::new(MemoryConnector::new(reg.clone())))
        .build()
        .expect("peer builds")
}

/// Serve `ctx` on the memory registry under its own peer id.
fn listen(ctx: &PeerContext, reg: &Arc<MemoryTransportRegistry>) -> tokio::task::JoinHandle<()> {
    let listener = MemoryListener::bind(ctx.peer_id().to_string(), reg.clone()).expect("bind");
    let shared = ctx.peer_shared();
    tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, shared).await;
    })
}

fn note(s: &str) -> Entity {
    Entity::new("app/note", entity_ecf::to_ecf(&entity_ecf::text(s))).unwrap()
}

fn grant(handler: &str, resource: &str, ops: &[&str]) -> entity_capability::GrantEntry {
    entity_capability::GrantEntry {
        readable: true,
        handlers: entity_capability::PathScope::new(vec![handler.into()]),
        resources: entity_capability::PathScope::new(vec![resource.into()]),
        operations: entity_capability::IdScope::new(ops.iter().map(|o| o.to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

/// ⭐ **A widens its policy for `grantee` — AFTER the handshake.** §4.4's
/// assembly is floor ∪ the entry at `system/capability/policy/{grantee hex}`,
/// read at mint time, so the token minted at the handshake does not carry it
/// and a renew's does.
///
/// ⚠ **One entry per handler**: §3's advertisement filter drops an entry no
/// single advertised handler covers (`assemble_inbound_grants`), and a dropped
/// entry would make the post-renew arm fail for a reason unrelated to renew.
fn widen_policy(
    granter: &Arc<PeerShared>,
    grantee: &Arc<PeerShared>,
    grants: &[entity_capability::GrantEntry],
) {
    assert!(
        granter
            .handler_registry
            .get(&format!("/{}/system/capability", granter.peer_id))
            .is_some(),
        "§4.4's policy union reads the capability handler; without it this file measures nothing"
    );
    let segment = grantee.identity_hash.to_hex();
    let arr: Vec<entity_ecf::Value> = grants
        .iter()
        .map(entity_capability::encode_grant_entry)
        .collect::<Result<_, _>>()
        .expect("the grants encode");
    let entry = Entity::new(
        entity_types::TYPE_CAP_POLICY_ENTRY,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("grants"), entity_ecf::Value::Array(arr)),
            (entity_ecf::text("peer_pattern"), entity_ecf::text(&segment)),
        ])),
    )
    .expect("the policy entry encodes");
    let hash = granter.content_store.put(entry).expect("stored");
    granter.location_index.set(
        &format!("/{}/system/capability/policy/{}", granter.peer_id, segment),
        hash,
    );
}

/// `system/tree:get` of `path` AT `remote`, dispatched by `from` as itself —
/// `PeerContext::execute`'s `DispatchCeiling::PeerRoot`, so no outbound gate
/// runs here and whatever answers is the REMOTE's authorization of what we
/// presented.
async fn remote_get(from: &PeerContext, remote: &str, path: &str) -> entity_handler::HandlerResult {
    try_remote_get(from, remote, path)
        .await
        .expect("the dispatch reaches the wire")
}

async fn try_remote_get(
    from: &PeerContext,
    remote: &str,
    path: &str,
) -> Result<entity_handler::HandlerResult, entity_sdk::SdkError> {
    let opts = ExecuteOptions {
        resource: Some(entity_capability::ResourceTarget {
            targets: vec![path.into()],
            exclude: vec![],
        }),
        ..Default::default()
    };
    let params = Entity::new("system/empty", entity_ecf::to_ecf(&entity_ecf::Value::Null)).unwrap();
    within(
        "remote tree:get",
        from.execute(format!("/{remote}/system/tree"), "get", params, opts),
    )
    .await
}

fn status_and_code(r: &entity_handler::HandlerResult) -> (u32, Option<String>) {
    let code = if r.status >= 400 {
        entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c)
    } else {
        None
    };
    (r.status, code)
}

/// The `held_capability` hash on `local`'s session row for `remote` — the
/// standing credential `outbound_sub_dispatch_authorized` reads, so a row can
/// say *the renewed one*, not *some token*.
async fn session_held_capability(
    local: &PeerContext,
    remote: &PeerContext,
) -> Option<entity_hash::Hash> {
    let shared = local.peer_shared();
    let path = format!(
        "/{}/system/peer/session/{}",
        shared.peer_id,
        remote.peer_shared().identity_hash.to_hex()
    );
    let h = shared.location_index.get(&path)?;
    let e = shared
        .content_store
        .load(&h)
        .await
        .expect("a session row read")?;
    entity_peer::session_entity::PeerSession::from_entity(&e)
        .ok()?
        .held_capability
        .map(|c| c.hash)
}

/// ⭐ **Row 1 — the outbound road.** B dials A; A shares `files/r1/` with B
/// after the handshake; B is refused, renews, and is served — over the same
/// pooled `RemoteConnection`, no re-dial.
///
/// What only this road witnesses: `RemoteConnection::install_renewed_grant`
/// filling `renewed`, `originating_capability` presenting it, and
/// `send_execute` shipping `originating_included` — the renew's proof —
/// instead of the handshake's `auth_included`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_authored_after_the_dial_is_presented_after_one_renew_on_the_dialed_connection() {
    let reg = MemoryTransportRegistry::new();
    let a = peer(&reg);
    let b = peer(&reg);
    let a_pid = a.peer_id().to_string();
    let server = listen(&a, &reg);

    let path = format!("/{a_pid}/files/r1/note.md");
    let shared_note = note("shared after the handshake");
    a.store()
        .put_async(&path, shared_note.clone())
        .await
        .unwrap();

    within("dial", b.connect_to(&format!("memory://{a_pid}")))
        .await
        .expect("B dials A");
    assert!(
        b.peer_shared().remote.get(&a_pid).is_some(),
        "B holds a pooled outbound connection to A — this is the dialed road"
    );

    widen_policy(
        &a.peer_shared(),
        &b.peer_shared(),
        &[grant("system/tree", "files/r1/*", &["get"])],
    );

    // Before: the handshake's token is floor-only.
    let before = remote_get(&b, &a_pid, &path).await;
    assert_eq!(
        status_and_code(&before),
        (403, Some("capability_denied".into())),
        "B holds the handshake's grant, minted before A shared files/r1/ — refused \
         by A. A 200 here means the share reached B without a renew and this row \
         no longer measures one"
    );

    let token = within("renew", b.renew(&a_pid))
        .await
        .expect("renew over the dialed connection");

    let after = remote_get(&b, &a_pid, &path).await;
    assert_eq!(
        status_and_code(&after),
        (200, None),
        "after one renew, the same dispatch over the same connection is served. \
         `403 capability_denied` here is either the endpoint still presenting the \
         handshake's token, or the renewed token travelling with the HANDSHAKE's \
         proof (2cd27f9's first version) — both measured"
    );
    assert_eq!(after.result, shared_note, "A served the bytes it shared");
    assert_eq!(
        b.peer_shared()
            .remote
            .get(&a_pid)
            .and_then(|c| c.originating_capability())
            .map(|c| c.content_hash),
        Some(token),
        "the endpoint presents the token the renew returned"
    );
    server.abort();
}

/// ⭐ **Row 2 — the accepted road (`ee8a90b`).** A dials B, so B holds only an
/// accepted `InboundReentryEndpoint` for A and nothing in its outbound pool.
/// Before `ee8a90b` B's renew answered *"no connection"* to a peer it was
/// talking to.
///
/// After the renew, B's request over that same accepted connection must be
/// served: the renewed token sits in `held_grant` WITH its proof
/// (`renewed_included`) — a renewed grant is in no ledger, so unlike the §6.5
/// reciprocal grant it cannot be wielded by reference.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renew_over_a_connection_the_counterpart_dialled_is_ok_and_its_grant_is_presented() {
    let reg = MemoryTransportRegistry::new();
    let a = peer(&reg);
    let b = peer(&reg);
    let a_pid = a.peer_id().to_string();
    let b_pid = b.peer_id().to_string();
    // Only B listens: A is reachable from B solely over the connection A made.
    let server = listen(&b, &reg);

    let path = format!("/{a_pid}/files/r2/note.md");
    let shared_note = note("shared with the peer that accepted");
    a.store()
        .put_async(&path, shared_note.clone())
        .await
        .unwrap();

    within("dial", a.connect_to(&format!("memory://{b_pid}")))
        .await
        .expect("A dials B");
    // The accept side registers the endpoint a beat after A's dial returns.
    let mut seen = false;
    for _ in 0..100 {
        if b.peer_shared().remote.get_inbound(&a_pid).is_some() {
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(seen, "B holds an accepted inbound endpoint for A");
    assert!(
        b.peer_shared().remote.get(&a_pid).is_none(),
        "B has NO pooled outbound connection to A — else this is row 1's road again"
    );

    widen_policy(
        &a.peer_shared(),
        &b.peer_shared(),
        &[grant("system/tree", "files/r2/*", &["get"])],
    );

    // Before: a plain memory dial mints B no §6.5 reciprocal grant, so the
    // accepted endpoint holds nothing B may originate under. A dispatch here is
    // refused at B (`no originating authority`, measured) — but read as STATE,
    // not by dispatching, so this row measures renew alone (the last row in
    // this file is the one about a refusal that sends nothing).
    assert!(
        b.peer_shared()
            .remote
            .get_inbound(&a_pid)
            .and_then(|c| c.originating_capability())
            .is_none(),
        "before a renew B holds no originating authority over the accepted \
         connection — else this row does not measure what the renew installs"
    );

    let token = within("renew", b.renew(&a_pid)).await.expect(
        "renew over the connection A dialled must be Ok — `no connection` here is \
         renew_held_grant looking only at the outbound pool (ee8a90b)",
    );

    let after = remote_get(&b, &a_pid, &path).await;
    assert_eq!(
        status_and_code(&after),
        (200, None),
        "B's request over the accepted connection presents the renewed grant and \
         its proof"
    );
    assert_eq!(after.result, shared_note, "A served the bytes it shared");
    assert_eq!(
        b.peer_shared()
            .remote
            .get_inbound(&a_pid)
            .and_then(|c| c.originating_capability())
            .map(|c| c.content_hash),
        Some(token),
        "the accepted endpoint's held grant is the renewed token"
    );
    server.abort();
}

/// ⭐ **Row 3 — K-32 (`b056bed`): a handler's sub-dispatch presents the renewed
/// grant.** `revision:pull` runs at B and sub-dispatches `fetch` to A under
/// `DispatchCeiling::Handler(revision's scope)`, whose `peers: None` is
/// relaxed only by a target-minted credential covering the dispatch — read by
/// `outbound_sub_dispatch_authorized` off B's SESSION ROW for A, not off the
/// endpoint. A renew that reached only the endpoint: renew `Ok`, pull `403`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_renew_a_handler_sub_dispatch_presents_the_renewed_grant_from_the_session_row() {
    let reg = MemoryTransportRegistry::new();
    let a = peer(&reg);
    let b = peer(&reg);
    let a_pid = a.peer_id().to_string();
    let b_pid = b.peer_id().to_string();
    let server = listen(&a, &reg);

    let remote_prefix = format!("/{a_pid}/files/k32/");
    let from_a = note("from A, shared after the connection");
    a.store()
        .put_async(&format!("{remote_prefix}notes.md"), from_a.clone())
        .await
        .unwrap();
    within("A commit", a.revision().commit(remote_prefix.clone()))
        .await
        .expect("A commits");

    // A pull merges INTO a local head, so B has one.
    let local_prefix = format!("/{b_pid}/files/k32/");
    b.store()
        .put_async(&format!("{local_prefix}seed"), note("B's own"))
        .await
        .unwrap();
    within("B commit", b.revision().commit(local_prefix.clone()))
        .await
        .expect("B commits");

    within("dial", b.connect_to(&format!("memory://{a_pid}")))
        .await
        .expect("B dials A");
    let handshake_held = session_held_capability(&b, &a)
        .await
        .expect("the dial wrote B's session row for A with the handshake's grant");

    // THEN A shares the prefix's versions with B. ⛔ Re-taken (core -L
    // Amendment 5 item 2): a history is readable only to a principal with
    // `system/tree` `get` on the prefix ITSELF, so `fetch` alone — what this
    // row granted — is now `403` at A for want of the read, with or without a
    // renew. The row's subject is the renew, not the read, so A shares the
    // read too; without it the pull fails at A's history check, never at the
    // session row this row measures.
    widen_policy(
        &a.peer_shared(),
        &b.peer_shared(),
        &[
            grant(
                "system/revision",
                "files/k32/*",
                &["fetch", "fetch-entities"],
            ),
            grant("system/tree", "files/k32/*", &["get"]),
        ],
    );

    let pull = || {
        b.revision().pull(
            local_prefix.clone(),
            a_pid.clone(),
            Some(remote_prefix.clone()),
            None,
            None,
        )
    };

    let refused = within("pull before renew", pull()).await;
    let msg = format!("{refused:?}");
    assert!(
        refused.is_err() && msg.contains("remote_fetch_failed") && msg.contains("403"),
        "before a renew B's standing credential is the handshake's, which does not \
         cover revision:fetch — the pull must be refused (inner 403). Got {msg}"
    );

    let token = within("renew", b.renew(&a_pid))
        .await
        .expect("renew over the dialed connection");
    assert_ne!(token, handshake_held, "the renew minted a new token");

    let merged = within("pull after renew", pull())
        .await
        .expect("after one renew, revision:pull's inner fetch is authorized (K-32)");
    assert_eq!(merged.status, "merged", "{merged:?}");
    assert_eq!(
        b.store().get(&format!("{local_prefix}notes.md")).as_ref(),
        Some(&from_a),
        "A's record arrived under B's own prefix"
    );
    assert_eq!(
        session_held_capability(&b, &a).await,
        Some(token),
        "the session row's held_capability is the RENEWED token — the credential a \
         handler sub-dispatch presents (K-32)"
    );
    server.abort();
}

/// **Row 4 — a renew with no connection is an error, not `Ok`.** There is no
/// endpoint to install a grant in, so an `Ok` would report a renew the next
/// request does not present.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renew_toward_a_peer_with_no_connection_is_an_error() {
    let reg = MemoryTransportRegistry::new();
    let a = peer(&reg);
    let b = peer(&reg);
    let a_pid = a.peer_id().to_string();
    let err = within("renew", b.renew(&a_pid))
        .await
        .expect_err("no connection to A, in either direction: renew must not be Ok");
    assert!(
        format!("{err}").contains("no connection"),
        "the refusal names its cause: {err}"
    );
}

/// ⛔ **A LOCAL refusal must not evict a live accepted connection** — a defect
/// found writing row 2, fixed by `PeerError::NoOriginatingAuthority`, which the
/// dispatch site's §A1 demotion does not treat as a transport failure.
///
/// Input: A dials B (plain memory dial, so B holds an accepted
/// `InboundReentryEndpoint` and no §6.5 reciprocal grant); B dispatches
/// `system/tree:get` to A. Observed: `send_execute` refuses at B with
/// `PeerError::NoOriginatingAuthority` — nothing is
/// sent — and `make_execute_fn`'s remote branch treats every `send_execute`
/// error as a transport failure: `demote_peer_on_transport_error` evicts the
/// accepted endpoint (`evict_inbound_if_bound`) and writes A `suspect`. B's next
/// `renew` toward A then answers `no connection` over a connection that is
/// still up. Expected: a refusal that sent nothing leaves the connection bound
/// and the peer's liveness alone; the renew is `Ok`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dispatch_refused_before_sending_does_not_evict_the_accepted_connection() {
    let reg = MemoryTransportRegistry::new();
    let a = peer(&reg);
    let b = peer(&reg);
    let a_pid = a.peer_id().to_string();
    let b_pid = b.peer_id().to_string();
    let server = listen(&b, &reg);
    within("dial", a.connect_to(&format!("memory://{b_pid}")))
        .await
        .expect("A dials B");
    let mut seen = false;
    for _ in 0..100 {
        if b.peer_shared().remote.get_inbound(&a_pid).is_some() {
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(seen, "B holds an accepted inbound endpoint for A");

    let refused = try_remote_get(&b, &a_pid, &format!("/{a_pid}/files/x")).await;
    assert!(
        matches!(&refused, Err(e) if format!("{e}").contains("no originating authority")),
        "the precondition: refused at B before sending — {:?}",
        refused.as_ref().map(status_and_code)
    );
    assert!(
        b.peer_shared().remote.get_inbound(&a_pid).is_some(),
        "a refusal that sent nothing evicted the accepted connection to A"
    );
    within("renew", b.renew(&a_pid))
        .await
        .expect("the connection is still up, so the renew is Ok");
    server.abort();
}

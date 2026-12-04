//! ⛔ **The gate for post-`0.8.3.25` revision 9 — the two rules that replaced
//! the quota and the chosen set.**
//!
//! Revisions 4 to 8 bounded the revocation store by **counting** records per
//! party, and needed a set of *"parties the operator chose"* to charge them to.
//! Rev 9 withdrew both (§15) and bounds the store by **lifetime** instead. Two
//! `[MUST]`s carry that, and each is driven here over a real transport, because
//! both are properties of the *dispatcher* and no in-process unit can see them:
//!
//! 1. **S-7:** *"Every capability the handshake or `connect:renew` mints carries
//!    `expires_at`."* Then every record any identity can cause with what the
//!    floor grants it expires, and the store is bounded by the admission rate
//!    times the lifetimes issued.
//! 2. **S-10:** *"Carrying a thing persists nothing."* What an envelope's
//!    `included` carries is request-scoped **for every caller** — and an
//!    operation that binds an entity binds the verified signatures carried over
//!    **that** entity, which is the half that keeps statements counting.
//!
//! ⚠ **Rule 2's two halves have to be driven together, and the reason is a
//! regression this build nearly shipped.** Removing the operator-chosen
//! ingestion arm without adding the `tree:put` bind leaves a peer that stores a
//! signed entity and loses the signature — and §7.8 (a) says a statement counts
//! only when its signature does, so the entity goes quiet rather than failing.
//! Nothing in the first half's assertions can see that.
//!
//! ⚠ **The caller here is POLICY-NAMED on purpose.** A floor-only caller's
//! carriage was already request-scoped at revision 7, so a row driven with one
//! passes against the withdrawn rule *and* against this one. The discriminating
//! input is the caller that **used to be chosen**: an exact-match policy entry
//! with non-empty grants. That is go's
//! `security.carriage_operator_chain_signatures_bound_nowhere`.

#![cfg(feature = "capability-handler")]

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_peer::{transport, PeerBuilder};
use entity_types::SignatureData;

fn open_grants() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["*".into()]),
        resources: PathScope::new(vec!["*".into()]),
        operations: IdScope::new(vec!["*".into()]),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    }]
}

/// An **exact-match** policy entry for `peer_hash`, which is what revisions 7
/// and 8 called an operator-chosen party, plus a `default` entry so the dial
/// itself is served.
fn policy_for(peer_hash: &entity_hash::Hash) -> Vec<(String, Vec<GrantEntry>)> {
    vec![
        (peer_hash.to_hex(), open_grants()),
        ("default".to_string(), open_grants()),
    ]
}

/// A detached `system/signature` by `kp` over `target`.
fn signature_over(kp: &Keypair, signer: entity_hash::Hash, target: entity_hash::Hash) -> Entity {
    SignatureData {
        target,
        signer,
        algorithm: kp.key_type().label().to_string(),
        signature: kp.sign(&target.to_bytes()).to_vec(),
    }
    .to_entity()
    .expect("signature entity encodes")
}

/// ⛔ **S-7 rev 9 — the handshake-minted capability carries `expires_at`.**
///
/// The responder's minted token is the one every floor caller wields, so its
/// lifetime is what bounds every record such a caller can cause. Read from the
/// responder's own session entity — the R3a anchor — because that is where the
/// granter records what it minted.
///
/// ⚠ **`None` here is the whole of the old behaviour**, and it reads as benign:
/// a token with no expiry is simply a token that keeps working. What it meant
/// was that a fresh identity's revocation records were permanent and the quota
/// was the only thing standing between the store and unbounded growth.
#[tokio::test]
async fn every_capability_the_handshake_mints_carries_an_expiry() {
    use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};

    let registry = MemoryTransportRegistry::new();
    let server = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x91u8; 32]))
        .build()
        .expect("responder builds");
    let server_pid = server.peer_id().to_string();
    let server_shared = server.shared();
    let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).expect("bind");
    server.start_engines(&server_shared);
    let task_shared = server_shared.clone();
    let handle = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, task_shared).await;
    });
    tokio::task::yield_now().await;

    let client_kp = Keypair::from_seed([0x92u8; 32]);
    let client_identity = client_kp.peer_identity_hash();
    let client = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x92u8; 32]))
        .connector(std::sync::Arc::new(MemoryConnector::new(registry.clone())))
        .build()
        .expect("initiator builds");
    client.local_only();
    client
        .connect_to(&format!("memory://{}", server_pid))
        .await
        .expect("the handshake completes");

    let session_path = format!(
        "/{}/system/peer/session/{}",
        server_pid,
        client_identity.to_hex()
    );
    let session = server_shared
        .tree
        .get(&session_path)
        .expect("the responder recorded what it minted");
    let decoded = entity_peer::session_entity::PeerSession::from_entity(&session)
        .expect("the session entity decodes");
    let minted = decoded
        .minted_capability
        .expect("granter-side session entity carries the minted capability");
    let token_entity = server_shared
        .content_store
        .get(&minted.hash)
        .expect("the minted token is in the responder's store");
    let token = entity_capability::CapabilityToken::from_entity(&token_entity)
        .expect("the minted token decodes");

    let expires_at = token.expires_at.expect(
        "S-7 rev 9 `[MUST]`: every capability the handshake mints carries `expires_at`. \
         Without it, every record a floor caller can cause is permanent, and the quota \
         revision 9 withdrew was the only bound on the store.",
    );
    let now = entity_capability::wall_clock_ms();
    assert!(
        expires_at > now,
        "the mint is live when it is issued (created_at ≤ F < expires_at)"
    );
    assert!(
        expires_at <= now + entity_capability::HANDSHAKE_TOKEN_TTL_MS + 5_000,
        "and its lifetime is the declared local policy, not an arbitrary far future: \
         `expires_at` {expires_at} is past F + {} ms",
        entity_capability::HANDSHAKE_TOKEN_TTL_MS
    );
    assert!(
        token.created_at <= now + 5_000 && token.created_at + 5_000 >= now,
        "⛔ go's trap T-1: a mint stamps by the clock its validity is judged on (`F`, \
         through the declared seam), never the raw wall clock. Stamped on the wrong \
         clock, a renewal re-issues a token already expired on `F`."
    );

    handle.abort();
}

/// ⛔ **S-10 rev 9 — carrying persists nothing, for a POLICY-NAMED caller.**
///
/// The caller holds an exact-match policy entry with non-empty grants, so under
/// revisions 7 and 8 it was *the operator-chosen party* whose whole `included`
/// was ingested durably. It carries a signature over an unrelated target on an
/// ordinary request. After the request, the signer's §3.5 slot is empty and the
/// signature is in neither store.
///
/// ⚠ **The control is the *second* half of the assertion.** A request that was
/// simply refused would also leave the slot empty, so the row asserts the
/// request **succeeded** first. go's row measures the same pair.
#[tokio::test]
async fn an_inbound_execute_binds_nothing_it_carries_even_for_a_policy_named_caller() {
    use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};

    let registry = MemoryTransportRegistry::new();
    let client_kp = Keypair::from_seed([0x94u8; 32]);
    let client_identity = client_kp.peer_identity_hash();

    let server = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x93u8; 32]))
        .with_seed_policy(policy_for(&client_identity))
        .build()
        .expect("responder builds");
    let server_pid = server.peer_id().to_string();
    let server_shared = server.shared();
    let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).expect("bind");
    server.start_engines(&server_shared);
    let task_shared = server_shared.clone();
    let handle = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, task_shared).await;
    });
    tokio::task::yield_now().await;

    let client = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x94u8; 32]))
        .connector(std::sync::Arc::new(MemoryConnector::new(registry.clone())))
        .build()
        .expect("initiator builds");
    let client_shared = client.shared();
    client.start_engines(&client_shared);
    client
        .connect_to(&format!("memory://{}", server_pid))
        .await
        .expect("the handshake completes");

    // A statement over a target of the caller's choosing — the shape the open
    // ingest bound N of, permanently, for any caller.
    let target = entity_hash::Hash::compute("app/thing", b"a target of my choosing");
    let sig = signature_over(&client_kp, client_identity, target);
    let client_pid = client_kp.peer_id().to_string();
    let slot = entity_hash::invariant_signature_path(&client_pid, &target);

    let params = Entity::new(
        "system/tree/get-request",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("path"),
            entity_ecf::text(format!("/{}/system/peer", server_pid)),
        )])),
    )
    .unwrap();
    let res = client
        .execute_with_options(
            &format!("entity://{}/system/tree", server_pid),
            "get",
            params,
            entity_handler::ExecuteOptions {
                included: vec![sig.clone(), client_kp.peer_entity().unwrap()],
                ..Default::default()
            },
        )
        .await
        .expect("the request reaches the responder");
    assert!(
        res.status < 400,
        "CONTROL: the request itself is served ({}), so an empty slot below is the \
         scoping rule and not a refusal: {:?}",
        res.status,
        String::from_utf8_lossy(&res.result.data)
    );

    assert!(
        server_shared.location_index.get(&slot).is_none(),
        "S-10 rev 9 `[MUST]`: *\"carrying a thing persists nothing\"*. This caller is \
         named by an exact-match policy entry — the operator-chosen party revisions 7 \
         and 8 ingested durably — and its carried signature must still be bound \
         nowhere. A peer that keeps the chosen arm passes every floor-caller row and \
         fails this one (go's `carriage_operator_chain_signatures_bound_nowhere`)."
    );
    assert!(
        !server_shared.content_store.has(&sig.content_hash),
        "...and *\"content store only\"* is not a middle ground: it is still a durable \
         write, and keystone's proposal to allow it was explicitly not taken"
    );

    handle.abort();
}

/// ⛔ **S-10 rev 9's other half — an operation that BINDS an entity binds the
/// verified signatures its `included` carries over that entity.**
///
/// > *"The caller's capability for the operation authorizes both, and the
/// > statement goes on counting (§7.8 (a))."*
///
/// ⚠ **Without this, the rule above is a silent regression rather than a fix.**
/// A `tree:put` of a signed entity would bind the entity and drop the
/// signature, and §7.8 (a) counts a statement only when its signature
/// verifies — so the entity would be *present and quiet*. Nothing refuses,
/// nothing logs, and the next reader of that statement sees nothing wrong.
#[tokio::test]
async fn a_tree_put_binds_the_signature_carried_over_the_entity_it_binds() {
    use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};

    let registry = MemoryTransportRegistry::new();
    let client_kp = Keypair::from_seed([0x96u8; 32]);
    let client_identity = client_kp.peer_identity_hash();

    let server = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x95u8; 32]))
        .with_seed_policy(policy_for(&client_identity))
        .build()
        .expect("responder builds");
    let server_pid = server.peer_id().to_string();
    let server_shared = server.shared();
    let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).expect("bind");
    server.start_engines(&server_shared);
    let task_shared = server_shared.clone();
    let handle = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, task_shared).await;
    });
    tokio::task::yield_now().await;

    let client = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x96u8; 32]))
        .connector(std::sync::Arc::new(MemoryConnector::new(registry.clone())))
        .build()
        .expect("initiator builds");
    let client_shared = client.shared();
    client.start_engines(&client_shared);
    client
        .connect_to(&format!("memory://{}", server_pid))
        .await
        .expect("the handshake completes");

    // The statement: an entity, and this caller's signature over it.
    let statement = Entity::new(
        "app/statement",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("says"),
            entity_ecf::text("this is mine"),
        )])),
    )
    .unwrap();
    let sig = signature_over(&client_kp, client_identity, statement.content_hash);
    let client_pid = client_kp.peer_id().to_string();
    let slot = entity_hash::invariant_signature_path(&client_pid, &statement.content_hash);
    let path = format!("/{}/app/statements/one", server_pid);

    // §6.3's structural admission wants the inline three-key entity map —
    // `{content_hash, data, type}`. A two-key fixture is refused `400` since
    // 0.8.2.11.
    let inner: ciborium::Value = ciborium::from_reader(statement.data.as_slice()).unwrap();
    let params = Entity::new(
        "system/tree/put-request",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("entity"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("content_hash"),
                    entity_ecf::Value::Bytes(statement.content_hash.to_bytes()),
                ),
                (entity_ecf::text("data"), inner),
                (
                    entity_ecf::text("type"),
                    entity_ecf::text(&statement.entity_type),
                ),
            ]),
        )])),
    )
    .unwrap();

    let res = client
        .execute_with_options(
            &format!("entity://{}/system/tree", server_pid),
            "put",
            params,
            entity_handler::ExecuteOptions {
                resource: Some(entity_capability::ResourceTarget {
                    targets: vec![path.clone()],
                    exclude: Vec::new(),
                }),
                included: vec![sig.clone(), client_kp.peer_entity().unwrap()],
                ..Default::default()
            },
        )
        .await
        .expect("the put reaches the responder");
    assert_eq!(
        res.status,
        200,
        "CONTROL: the put itself is authorized: {:?}",
        String::from_utf8_lossy(&res.result.data)
    );
    assert_eq!(
        server_shared.location_index.get(&path),
        Some(statement.content_hash),
        "CONTROL: the entity is bound — the operation's own effect"
    );

    assert_eq!(
        server_shared.location_index.get(&slot),
        Some(sig.content_hash),
        "S-10 rev 9 `[MUST]`: *\"an operation that binds an entity also binds the \
         verified signatures its `included` carries over that entity\"*. Dropped, the \
         statement is present and does not count (§7.8 (a)) — and nothing refuses or \
         logs, which is why this row exists beside the one above rather than instead \
         of it (go's `carriage_tree_put_binds_signed_entity`)."
    );

    handle.abort();
}

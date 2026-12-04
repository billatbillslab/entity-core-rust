//! ⛔ **The gate for post-`0.8.3.25` revision 10 — the scoping of rev 9's
//! blanket expiry, and what a seam's root must name.**
//!
//! Revision 9 made **every** handshake mint carry `expires_at`. That bounded
//! the revocation store, and it also expired *the operator's own remote
//! authority*: landed §6.9a.2 makes the handshake's policy grant *"the path by
//! which a remote peer receives authority over the local peer's namespace"*, so
//! a continuation's cross-peer dispatch chain, a compute installation grant and
//! a role derived by a remote administrator all died with it. Rev 10 scopes the
//! MUST to the threat it answered:
//!
//! > *"Every capability the handshake or `connect:renew` mints for a key **that
//! > no policy entry names** — from the floor and the `default` entry alone —
//! > carries `expires_at`. … A policy entry that names a key sets the lifetime
//! > of what the handshake and renewal mint for that key, by its existing
//! > `ttl_ms`; absent, the token has no `expires_at`. A key matched only by
//! > `default` always gets one: the lesser of `default`'s `ttl_ms` and the
//! > peer's own value."*
//!
//! ⚠ **Four rows, and three of them are about a token NOT expiring**, which is
//! the direction that reads as a regression. The discriminator is *who the
//! operator named*: a stranger's token expiring is the rule, a named key's
//! token outliving it is the rule too, and a seat that builds only the first
//! passes rev 9's row and breaks every durable remote installation.
//!
//! ⛔ **And the seam rows, which are the other half of ruling A-33.** §7 no
//! longer phrases its seam rule in the withdrawn *chosen* concept; what admits
//! a seam is **the chain's root naming a `system/validate/` handler**
//! (`entity-core-go`'s reading (c), routed for a ruling as `A-R10-1`). The
//! dispatch half is `core/protocol`'s `seam_chain_gate.rs`. **The row here is
//! the mint half**, and it is this seat's own finding: reading (c) at dispatch
//! is not sufficient on a peer with a `system/capability:request` handler,
//! because `request` mints a **root**.

// Test code keeps the index's synchronous reads and writes, which step 5 keeps.
#![allow(clippy::disallowed_methods)]
#![cfg(feature = "capability-handler")]

use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_peer::{transport, PeerBuilder, PeerShared};

fn open_grants() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["*".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::new(vec!["*".into()]),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    }]
}

/// Bind a `system/capability/policy-entry` with an optional `ttl_ms`.
///
/// Written straight into the tree rather than through `with_seed_policy`,
/// **because that builder cannot express `ttl_ms` and neither can the
/// cross-peer seed-policy file** (`seed-policy.schema.json`, keystone's). Rev
/// 10 gives that field a second job — the handshake's lifetime — so the only
/// operator-facing path to it today is `capability:configure`. Routed.
fn bind_policy(shared: &Arc<PeerShared>, segment: &str, ttl_ms: Option<u64>) {
    let arr: Vec<entity_ecf::Value> = open_grants()
        .iter()
        .map(entity_capability::encode_grant_entry)
        .collect::<Result<_, _>>()
        .expect("the grant encodes");
    let mut fields = vec![
        (entity_ecf::text("grants"), entity_ecf::Value::Array(arr)),
        (entity_ecf::text("peer_pattern"), entity_ecf::text(segment)),
    ];
    if let Some(ttl) = ttl_ms {
        fields.push((
            entity_ecf::text("ttl_ms"),
            entity_ecf::Value::Integer(ciborium::value::Integer::from(ttl)),
        ));
    }
    let entity = entity_entity::Entity::new(
        entity_types::TYPE_CAP_POLICY_ENTRY,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
    )
    .expect("the policy entry encodes");
    let hash = shared.content_store.put(entity).expect("stored");
    shared.location_index.set(
        &format!("/{}/system/capability/policy/{}", shared.peer_id, segment),
        hash,
    );
}

/// Dial `server` from a fresh peer and hand back the token the responder
/// recorded as minted — the R3a anchor, which is where the granter writes what
/// it issued.
async fn minted_token_for(
    server_shared: &Arc<PeerShared>,
    server_pid: &str,
    registry: &Arc<transport::MemoryTransportRegistry>,
    client_seed: [u8; 32],
) -> entity_capability::CapabilityToken {
    use transport::MemoryConnector;

    let client_identity = Keypair::from_seed(client_seed).peer_identity_hash();
    let client = PeerBuilder::new()
        .keypair(Keypair::from_seed(client_seed))
        .connector(Arc::new(MemoryConnector::new(registry.clone())))
        .build()
        .expect("initiator builds");
    client.local_only();
    client
        .connect_to(&format!("memory://{}", server_pid))
        .await
        .expect("the handshake completes");

    let session = server_shared
        .tree
        .load(&format!(
            "/{}/system/peer/session/{}",
            server_pid,
            client_identity.to_hex()
        ))
        .await
        .unwrap()
        .expect("the responder recorded what it minted");
    let minted = entity_peer::session_entity::PeerSession::from_entity(&session)
        .expect("the session entity decodes")
        .minted_capability
        .expect("the granter-side session entity carries the minted capability");
    let token_entity = server_shared
        .content_store
        .load(&minted.hash)
        .await
        .unwrap()
        .expect("the minted token is in the responder's store");
    entity_capability::CapabilityToken::from_entity(&token_entity).expect("the token decodes")
}

/// Stand a responder up on the memory transport.
async fn responder(
    seed: [u8; 32],
    registry: &Arc<transport::MemoryTransportRegistry>,
) -> (
    Arc<PeerShared>,
    String,
    tokio::task::JoinHandle<()>,
    Arc<PeerShared>,
) {
    use transport::MemoryListener;

    let server = PeerBuilder::new()
        .keypair(Keypair::from_seed(seed))
        .build()
        .expect("responder builds");
    let pid = server.peer_id().to_string();
    let shared = server.shared();
    let listener = MemoryListener::bind(pid.clone(), registry.clone()).expect("bind");
    server.start_engines(&shared);
    let task_shared = shared.clone();
    let handle = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, task_shared).await;
    });
    tokio::task::yield_now().await;
    let probe = shared.clone();
    (shared, pid, handle, probe)
}

/// ⛔ **A key NO policy entry names gets `expires_at` — the rule rev 9 wrote
/// and rev 10 kept, now as the narrow case `[MUST]`.**
#[tokio::test]
async fn a_stranger_s_handshake_token_expires() {
    let registry = Arc::new(transport::MemoryTransportRegistry::new());
    let (shared, pid, handle, _) = responder([0xa1u8; 32], &registry).await;

    let token = minted_token_for(&shared, &pid, &registry, [0xa2u8; 32]).await;
    let now = entity_capability::wall_clock_ms();
    let expires_at = token.expires_at.expect(
        "S-7 `[MUST]`: a key the operator has not named is a free identity, and every \
         record a free identity can cause must expire with the token that caused it",
    );
    assert!(expires_at > now);
    assert!(
        expires_at <= now + entity_capability::HANDSHAKE_TOKEN_TTL_MS + 5_000,
        "…and the lifetime is this peer's declared value, not an arbitrary far future"
    );

    handle.abort();
}

/// ⛔ **A key a policy entry NAMES, whose entry sets no `ttl_ms`, gets NO
/// `expires_at` `[MUST]`** (S-7 rev 10).
///
/// ⚠ **This is the row rev 9 got wrong, and the damage was three files away.**
/// Naming a key is the operator's decision to give it durable authority here;
/// expiring that token expires every durable installation made over it
/// (`EXTENSION-CONTINUATION` §4.2, `EXTENSION-COMPUTE` §7.2, `EXTENSION-ROLE`
/// §5.1/§5.3), and each of those fails **later**, closed, naming something
/// else.
#[tokio::test]
async fn a_named_key_whose_entry_sets_no_ttl_gets_no_expiry() {
    let registry = Arc::new(transport::MemoryTransportRegistry::new());
    let (shared, pid, handle, _) = responder([0xa3u8; 32], &registry).await;

    let client_identity = Keypair::from_seed([0xa4u8; 32]).peer_identity_hash();
    bind_policy(&shared, &client_identity.to_hex(), None);
    // …and a `default` entry alongside it, so the row cannot pass merely
    // because the policy table is empty.
    bind_policy(&shared, "default", Some(60_000));

    let token = minted_token_for(&shared, &pid, &registry, [0xa4u8; 32]).await;
    assert_eq!(
        token.expires_at, None,
        "S-7 rev 10 `[MUST]`: *\"A policy entry that names a key sets the lifetime … \
         absent, the token has no `expires_at`\"*. The `default` entry beside it names \
         nobody and MUST NOT reach this key."
    );

    handle.abort();
}

/// ⛔ **A named entry's `ttl_ms` IS the handshake token's lifetime `[MUST]`.**
///
/// No new field: landed §3.6's ceiling on tokens minted under the entry, whose
/// reach rev 10 extends from the `request` path to the handshake. A seat whose
/// mint ignores `ttl_ms` today now reads it.
#[tokio::test]
async fn a_named_entrys_ttl_is_the_handshake_tokens_lifetime() {
    let registry = Arc::new(transport::MemoryTransportRegistry::new());
    let (shared, pid, handle, _) = responder([0xa5u8; 32], &registry).await;

    let client_identity = Keypair::from_seed([0xa6u8; 32]).peer_identity_hash();
    bind_policy(&shared, &client_identity.to_hex(), Some(90_000));

    let token = minted_token_for(&shared, &pid, &registry, [0xa6u8; 32]).await;
    let expires_at = token.expires_at.expect("the entry sets a lifetime");
    assert_eq!(
        expires_at - token.created_at,
        90_000,
        "the entry's `ttl_ms` is the lifetime, measured from the mint's own \
         `created_at` — and NOT this peer's 24 h default, which is what a mint that \
         ignores the entry produces"
    );

    handle.abort();
}

/// ⛔ **A key matched only by `default` ALWAYS gets a lifetime — the lesser of
/// the entry's and this peer's own `[MUST]`.**
///
/// ⚠ **`default` names nobody**, so it cannot confer durable authority however
/// it is written. The discriminating input is a `default` `ttl_ms` **shorter**
/// than this peer's value: a mint that read the entry as a *named* one would
/// honour an absent `ttl_ms` as *no expiry*, and a mint that ignored the entry
/// would issue the full 24 h.
#[tokio::test]
async fn a_default_only_key_gets_the_lesser_of_the_entrys_and_this_peers() {
    let registry = Arc::new(transport::MemoryTransportRegistry::new());
    let (shared, pid, handle, _) = responder([0xa7u8; 32], &registry).await;

    bind_policy(&shared, "default", Some(30_000));

    let token = minted_token_for(&shared, &pid, &registry, [0xa8u8; 32]).await;
    let expires_at = token.expires_at.expect(
        "a key matched only by `default` always expires: the entry names nobody, so it \
         is not the operator's decision to give this key durable authority",
    );
    assert_eq!(
        expires_at - token.created_at,
        30_000,
        "the lesser of `default`'s 30 s and this peer's 24 h"
    );

    handle.abort();
}

/// ⛔ **A `default` entry with NO `ttl_ms` still expires — at this peer's own
/// value.** The `(false, None)` arm, which the three rows above do not reach:
/// an absent `ttl_ms` means *no lifetime* only for an entry that names the key.
#[tokio::test]
async fn a_default_entry_with_no_ttl_still_expires_at_this_peers_value() {
    let registry = Arc::new(transport::MemoryTransportRegistry::new());
    let (shared, pid, handle, _) = responder([0xa9u8; 32], &registry).await;

    bind_policy(&shared, "default", None);

    let token = minted_token_for(&shared, &pid, &registry, [0xaau8; 32]).await;
    let expires_at = token
        .expires_at
        .expect("`default` names nobody, so an absent `ttl_ms` is not a durable grant");
    assert_eq!(
        expires_at - token.created_at,
        entity_capability::HANDSHAKE_TOKEN_TTL_MS
    );

    handle.abort();
}

// ⛔ **The `request`-minted-root seam row is DELETED** — revision 11 withdrew
// the seam rule it drove (`entity-core-protocol` `42ee763`). It was go's one
// red row against us
// (`security.seams_request_minted_root_names_no_seam_for_an_unnamed_key`), we
// fixed the real defect it found, and eleven days later the rule went.
//
// ⭐ **The defect class it found outlived the rule** and is kept at the site in
// `extensions/capability`: the narrowed value guarded the `is_empty()` check
// while the **unnarrowed** one reached the mint, so the seam-only arm refused
// correctly and the mixed arm was signed with the seam intact. An
// all-or-nothing row cannot see that. Assert on the bytes the peer signed.

/// ⛔ **A SHORTENED `ttl_ms` TAKES EFFECT AT THE NEXT HANDSHAKE, not whenever
/// the old token ages out** (`entity-core-go`'s note from building rev 10).
///
/// §4.2's reuse lets two handshakes resolve to the same token. Without the
/// upper clause in `lifetime_agrees` — *no more than all of the lifetime due
/// now* — the operator narrows the entry and the peer keeps handing back the
/// long token, for as long as half of it remains. The grants are identical
/// across the two dials, so reuse is otherwise live and this row is about the
/// lifetime alone.
#[tokio::test]
async fn shortening_a_named_entrys_ttl_is_honoured_on_the_next_handshake() {
    let registry = Arc::new(transport::MemoryTransportRegistry::new());
    let (shared, pid, handle, _) = responder([0xabu8; 32], &registry).await;

    let client_identity = Keypair::from_seed([0xacu8; 32]).peer_identity_hash();
    let segment = client_identity.to_hex();
    bind_policy(&shared, &segment, Some(10_000_000));
    let first = minted_token_for(&shared, &pid, &registry, [0xacu8; 32]).await;
    assert_eq!(
        first.expires_at.map(|e| e - first.created_at),
        Some(10_000_000)
    );

    // The operator narrows the entry. `bind_policy` overwrites the binding.
    bind_policy(&shared, &segment, Some(20_000));
    let second = minted_token_for(&shared, &pid, &registry, [0xacu8; 32]).await;
    assert_eq!(
        second.expires_at.map(|e| e - second.created_at),
        Some(20_000),
        "the narrowed entry is what the next handshake mints under; reusing the long \
         token here would keep the old regime alive for ~58 days"
    );

    handle.abort();
}

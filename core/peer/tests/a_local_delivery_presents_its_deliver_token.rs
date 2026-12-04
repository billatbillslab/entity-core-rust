//! ⛔ **A delivery into an inbox on the publishing peer presents its deliver
//! token, and that peer's dispatch chain judges it like any arrival**
//! (`PROPOSAL-THE-PUBLISHER-CHECKS-THAT-THE-INBOX-S-PEER-MINTED-THE-DELIVER-TOKEN-AND-THE-INBOX-DECIDES-WHAT-IT-COVERS`
//! DRAFT 2 §2.4 and Amendment 1; arch `-24-c` G-24a-1).
//!
//! A real server, a real client on a memory link, `subscribe` on the wire, then
//! a tree write at the server, and the server's own inbox read back. Before
//! DRAFT 2 the engine dispatched a same-peer delivery under `PeerRoot` with no
//! token, so rows 2 and 3 below delivered, and row 1 subscribed.
//!
//! | row | token | uri | expects |
//! |---|---|---|---|
//! | 1 | rooted at the subscriber | the server's inbox | `403 deliver_token_insufficient` at subscribe |
//! | 2 (control) | rooted at the server, the inbox in its frame | the server's inbox | delivered |
//! | 3 | rooted at the server over `/S/system/inbox/*`, a leaf in S's frame | the server's `system/inbox/y` | accepted; NOT delivered; a `lost` marker |

#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::{remote, transport, PeerBuilder, PeerShared};
use remote::RemoteEndpoint as _;

fn sign(signer: &entity_crypto::IdentityKeypair, signer_id: &Entity, target: &Hash) -> Entity {
    entity_types::SignatureData {
        target: *target,
        signer: signer_id.content_hash,
        signature: signer.sign(&target.to_bytes()),
    }
    .to_entity()
    .unwrap()
}

fn cap_link(granter: Hash, grantee: Hash, parent: Option<Hash>, grants: Vec<GrantEntry>) -> Entity {
    CapabilityToken {
        minted_under: None,
        grants,
        granter: Granter::Single(granter),
        grantee,
        parent,
        created_at: 1,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
    .to_entity()
    .unwrap()
}

fn grant(handler: &str, ops: &[&str], resource: &str) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handler.into()]),
        resources: PathScope::new(vec![resource.into()]),
        operations: IdScope::new(ops.iter().map(|s| s.to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

fn code_of(e: &Entity) -> Option<String> {
    entity_handler::decode_error_entity(e).and_then(|(c, _)| c)
}

struct Rig {
    shared: std::sync::Arc<PeerShared>,
    server: entity_peer::Peer,
    pid: String,
    server_kp: entity_crypto::IdentityKeypair,
    server_id: Entity,
    client_kp: entity_crypto::IdentityKeypair,
    client_id: Entity,
    link: remote::RemoteConnection,
    cap: Entity,
    cap_sig: Entity,
    task: tokio::task::JoinHandle<()>,
}

async fn rig(seed: u8) -> Rig {
    use transport::Connector as _;
    use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
    let registry = MemoryTransportRegistry::new();
    let server_kp =
        entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([seed; 32]));
    let server = PeerBuilder::new()
        .identity_keypair(server_kp.clone_identity())
        .build()
        .unwrap();
    let pid = server.peer_id().to_string();
    let listener = MemoryListener::bind(pid.clone(), registry.clone()).unwrap();
    let shared = server.shared();
    server.start_engines(&shared);
    let task_shared = shared.clone();
    let task = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, task_shared).await;
    });
    tokio::task::yield_now().await;
    let client_kp = entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed(
        [seed.wrapping_add(1); 32],
    ));
    let client_id = client_kp.peer_entity().unwrap();
    let server_id = server_kp.peer_entity().unwrap();
    let conn = MemoryConnector::new(registry)
        .connect(&format!("memory://{pid}"))
        .await
        .unwrap();
    let link = remote::perform_connect(conn, &client_kp, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .unwrap();
    // The subscriber's capability: the server's root, recorded (-K).
    let cap = cap_link(
        server_id.content_hash,
        client_id.content_hash,
        None,
        vec![grant("system/subscription", &["subscribe"], "/*/*")],
    );
    let cap_sig = sign(&server_kp, &server_id, &cap.content_hash);
    entity_handler::record_issuance_async(
        &pid,
        &cap,
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
    )
    .await
    .unwrap();
    Rig {
        shared,
        server,
        pid,
        server_kp,
        server_id,
        client_kp,
        client_id,
        link,
        cap,
        cap_sig,
        task,
    }
}

impl Rig {
    /// A root the SERVER signs and records, granting the client `grants`.
    async fn server_root(&self, grants: Vec<GrantEntry>) -> (Entity, Entity) {
        let root = cap_link(
            self.server_id.content_hash,
            self.client_id.content_hash,
            None,
            grants,
        );
        entity_handler::record_issuance_async(
            &self.pid,
            &root,
            self.shared.content_store.as_ref(),
            self.shared.pipeline.as_ref(),
        )
        .await
        .unwrap();
        let sig = sign(&self.server_kp, &self.server_id, &root.content_hash);
        (root, sig)
    }

    /// The client's leaf back to the server, under `parent`.
    fn client_leaf(&self, parent: &Entity, grants: Vec<GrantEntry>) -> (Entity, Entity) {
        let leaf = cap_link(
            self.client_id.content_hash,
            self.server_id.content_hash,
            Some(parent.content_hash),
            grants,
        );
        let sig = sign(&self.client_kp, &self.client_id, &leaf.content_hash);
        (leaf, sig)
    }

    /// `subscribe` on `/{server}/app/*`, delivering to `uri` under `token`,
    /// carrying `extra` in `included`.
    async fn subscribe(
        &self,
        uri: &str,
        token: &Entity,
        extra: &[&Entity],
    ) -> (u32, Option<String>) {
        let params = Entity::new(
            "system/subscription/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("deliver_to"),
                    entity_ecf::Value::Map(vec![
                        (entity_ecf::text("operation"), entity_ecf::text("receive")),
                        (entity_ecf::text("uri"), entity_ecf::text(uri)),
                    ]),
                ),
                (
                    entity_ecf::text("deliver_token"),
                    entity_ecf::Value::Bytes(token.content_hash.to_bytes().to_vec()),
                ),
            ])),
        )
        .unwrap();
        let mut included = self.link.auth_included.clone();
        for e in [&self.cap_sig, token, &self.server_id, &self.client_id]
            .into_iter()
            .chain(extra.iter().copied())
        {
            included.insert(e.content_hash, e.clone());
        }
        let rid = format!("sub-{}", token.content_hash);
        let envelope = remote::build_authenticated_execute(
            &self.client_kp,
            &self.cap,
            &included,
            &HashMap::new(),
            &rid,
            &format!("/{}/system/subscription", self.pid),
            &self.pid,
            "subscribe",
            &params,
            Some(&entity_capability::ResourceTarget {
                targets: vec![format!("/{}/app/*", self.pid)],
                exclude: vec![],
            }),
            None,
            None,
            entity_hash::default_hash_format(),
        )
        .unwrap();
        let resp = self
            .link
            .dispatch_raw(rid, entity_wire::encode_envelope(&envelope))
            .await
            .unwrap();
        (resp.status, code_of(&resp.result))
    }

    /// One write under `app/`, then wait for the inbox at `inbox` to bind
    /// something or for a `lost` marker. Returns `(delivered, lost markers)`.
    async fn write_and_watch(&self, inbox: &str) -> (bool, Vec<String>) {
        let changed = Entity::new("app/data", b"changed".to_vec()).unwrap();
        self.server
            .tree()
            .put_async(&format!("/{}/app/x", self.pid), changed)
            .await
            .unwrap();
        let inbox_prefix = format!("/{}/{}/", self.pid, inbox);
        let lost_prefix = format!("/{}/system/runtime/chain-errors/lost/", self.pid);
        for _ in 0..200 {
            let delivered = !self.shared.location_index.list(&inbox_prefix).is_empty();
            let lost: Vec<String> = self
                .shared
                .location_index
                .list(&lost_prefix)
                .into_iter()
                .map(|e| e.path)
                .collect();
            if delivered || !lost.is_empty() {
                return (delivered, lost);
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        (false, Vec::new())
    }
}

/// Row 1: a remote subscriber names the server's own inbox with a token it
/// rooted itself. Provenance refuses it at subscribe.
#[tokio::test]
async fn a_token_the_subscriber_rooted_cannot_name_the_publishers_inbox() {
    let r = rig(0x71).await;
    let token = cap_link(
        r.client_id.content_hash,
        r.server_id.content_hash,
        None,
        vec![grant("*", &["*"], "/*/*")],
    );
    let token_sig = sign(&r.client_kp, &r.client_id, &token.content_hash);
    assert_eq!(
        r.subscribe("system/inbox/p", &token, &[&token_sig]).await,
        (403, Some("deliver_token_insufficient".into()))
    );
    r.task.abort();
}

/// Row 2, the CONTROL: a token the server rooted, naming the inbox in the
/// server's frame and the handler this peer resolves the uri to (`system/inbox`
/// — §5.4's `system/inbox/*` does not match it, DRAFT 2 §2.2), is accepted at subscribe — which the pre-DRAFT 2 check
/// refused, comparing resources as written — and the notification is
/// delivered through the server's own dispatch chain.
#[tokio::test]
async fn a_token_rooted_at_the_inbox_peer_in_its_frame_delivers() {
    let r = rig(0x73).await;
    let inbox = format!("/{}/system/inbox/*", r.pid);
    let grants = vec![grant("system/inbox", &["receive"], &inbox)];
    let (root, root_sig) = r.server_root(grants.clone()).await;
    let (leaf, leaf_sig) = r.client_leaf(&root, grants);
    assert_eq!(
        r.subscribe("system/inbox/q", &leaf, &[&leaf_sig, &root, &root_sig])
            .await,
        (200, None)
    );
    let (delivered, lost) = r.write_and_watch("system/inbox/q").await;
    assert!(delivered, "the control delivers; lost markers: {lost:?}");
    assert!(lost.is_empty(), "{lost:?}");
    r.task.abort();
}

/// Row 3: the server grants the client `receive` on the CLIENT's inbox
/// subtree. The client's leaf names bare `system/inbox/*` — in its own frame
/// the same set, so the leaf attenuates — and names the server's
/// `system/inbox/y`. Provenance holds and subscribe accepts (it judges no
/// coverage); the arrival canonicalizes every link in its granter's frame and
/// refuses. The handler and operation are the control's, so the FRAME is the
/// only thing that differs. Nothing is delivered, and the §4.7 `lost` marker carries the
/// refusal's code.
#[tokio::test]
async fn a_leaf_in_its_granters_frame_does_not_carry_the_root_elsewhere() {
    let r = rig(0x75).await;
    let client_pid = r.client_kp.peer_id().to_string();
    let (root, root_sig) = r
        .server_root(vec![grant(
            "system/inbox",
            &["receive"],
            &format!("/{client_pid}/system/inbox/*"),
        )])
        .await;
    let (leaf, leaf_sig) = r.client_leaf(
        &root,
        vec![grant("system/inbox", &["receive"], "system/inbox/*")],
    );
    assert_eq!(
        r.subscribe("system/inbox/y", &leaf, &[&leaf_sig, &root, &root_sig])
            .await,
        (200, None),
        "subscribe does not judge what the token covers (DRAFT 2 §3.1)"
    );
    let (delivered, lost) = r.write_and_watch("system/inbox/y").await;
    assert!(
        !delivered,
        "the leaf carried the root to an inbox it does not cover"
    );
    assert_eq!(lost.len(), 1, "one §4.7 lost marker: {lost:?}");
    assert!(
        lost[0].contains("/capability_denied/"),
        "the marker names the refusal's code: {lost:?}"
    );
    r.task.abort();
}

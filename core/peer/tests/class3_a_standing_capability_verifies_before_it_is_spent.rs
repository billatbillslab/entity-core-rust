//! Class 3 (go 11-06-b §3 row 3; CONTINUATION §3.6 step 5, §4.2, §4.3): a
//! continuation's stored `dispatch_capability` is VERIFIED before an advance
//! spends it — signatures, local root, validity, revocation — and one that
//! does not verify refuses the dispatch.
//!
//! go's driven case: an installer holding only `install` + `advance` stores a
//! self-authored `/*/*` cap and reaches a handler it has no grant for. Here
//! the local sub-dispatch decoded `opts.capability` and made it §6.8 row 1's
//! principal without verifying anything. Every refusing row has a control on
//! the same drive that is served, so a seam refusing every armed dispatch
//! fails the controls.

#![cfg(not(target_arch = "wasm32"))]
// Rows build fixtures with the synchronous writes until step 5 deletes them
#![allow(clippy::disallowed_methods)]

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::PeerBuilder;

const SEEDED: &str = "app/ledger";

fn wide() -> Vec<GrantEntry> {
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

struct Armed {
    signer: Option<Keypair>,
    granter: Hash,
    parent: Option<Hash>,
    expires_at: Option<u64>,
}

struct Fixture {
    peer: entity_peer::Peer,
    kp: Keypair,
}

impl Fixture {
    fn new(seed: u8) -> Self {
        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([seed; 32]))
            .build()
            .unwrap();
        let shared = peer.shared();
        let pid = peer.peer_id().to_string();
        let seeded =
            Entity::new("test/ledger", entity_ecf::to_ecf(&entity_ecf::text("x"))).unwrap();
        let h = shared.content_store.put(seeded).unwrap();
        shared.location_index.set(&format!("/{pid}/{SEEDED}"), h);
        Self {
            peer,
            kp: Keypair::from_seed([seed; 32]),
        }
    }
    fn identity(&self) -> Hash {
        self.kp.peer_entity().unwrap().content_hash
    }
    /// A capability persisted as install persists it: the entity in the store,
    /// its granter's signature kept at the granter's §3.5 pointer.
    async fn arm(&self, a: Armed) -> Entity {
        let shared = self.peer.shared();
        let cap = CapabilityToken {
            minted_under: None,
            grants: wide(),
            granter: Granter::Single(a.granter),
            grantee: self.identity(),
            parent: a.parent,
            created_at: 0,
            expires_at: a.expires_at,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
        .to_entity()
        .unwrap();
        shared.content_store.put(cap.clone()).unwrap();
        // -K §5.1: a root this peer issued carries its issuance record, as a
        // production mint writes it — so the rows below still measure the
        // signature, the chain and revocation, not a missing record.
        if a.parent.is_none() && a.granter == self.identity() {
            entity_handler::record_issuance_async(
                self.peer.peer_id().as_str(),
                &cap,
                shared.content_store.as_ref(),
                shared.pipeline.as_ref(),
            )
            .await
            .unwrap();
        }
        if let Some(signer) = a.signer {
            let id = signer.peer_entity().unwrap();
            shared.content_store.put(id.clone()).unwrap();
            let sig = entity_types::SignatureData {
                target: cap.content_hash,
                signer: id.content_hash,
                signature: signer.sign(&cap.content_hash.to_bytes()).to_vec(),
            }
            .to_entity()
            .unwrap();
            let sh = shared.content_store.put(sig).unwrap();
            shared.location_index.set(
                &entity_hash::invariant_signature_path(
                    signer.peer_id().as_str(),
                    &cap.content_hash,
                ),
                sh,
            );
        }
        cap
    }
    async fn mine(&self, parent: Option<Hash>, expires_at: Option<u64>) -> Entity {
        self.arm(Armed {
            signer: Some(Keypair::from_seed(self.kp.secret_key_bytes())),
            granter: self.identity(),
            parent,
            expires_at,
        })
        .await
    }
    /// The advance's sub-dispatch: a tree `get` of the seeded path under the
    /// armed capability, by a deputy whose own grant covers everything — so
    /// only the armed capability can refuse it.
    async fn spend(&self, armed: Entity) -> (u32, String) {
        let shared = self.peer.shared();
        let pid = self.peer.peer_id().to_string();
        let ceiling = CapabilityToken {
            minted_under: None,
            grants: wide(),
            granter: Granter::Single(self.identity()),
            grantee: self.identity(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let execute_fn = entity_peer::connection::make_execute_fn(
            shared.clone(),
            Some(self.identity()),
            std::collections::HashMap::new(),
            None,
            None,
            entity_peer::connection::DispatchCeiling::Handler(Some(Box::new(ceiling))),
        );
        let opts = entity_handler::ExecuteOptions {
            capability: Some(armed),
            resource: Some(entity_capability::ResourceTarget {
                targets: vec![format!("/{pid}/{SEEDED}")],
                exclude: vec![],
            }),
            ..Default::default()
        };
        let params = Entity::new(
            "primitive/any",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        match execute_fn(
            format!("entity://{pid}/system/tree"),
            "get".into(),
            params,
            opts,
        )
        .await
        {
            Ok(r) => {
                let code = entity_handler::decode_error_entity(&r.result)
                    .and_then(|(c, _)| c)
                    .unwrap_or_default();
                (r.status, code)
            }
            Err(e) => (599, e.to_string()),
        }
    }
}

fn denied() -> (u32, String) {
    (403, "capability_denied".into())
}

#[tokio::test]
async fn an_unsigned_self_authored_wide_cap_is_not_spent() {
    let f = Fixture::new(0x81);
    let unsigned = f
        .arm(Armed {
            signer: None,
            granter: f.identity(),
            parent: None,
            expires_at: None,
        })
        .await;
    assert_eq!(f.spend(unsigned).await, denied());
    assert_eq!(
        f.spend(f.mine(None, None).await).await.0,
        200,
        "control: signed and local"
    );
}

#[tokio::test]
async fn a_cap_revoked_after_install_is_not_spent() {
    let f = Fixture::new(0x82);
    let cap = f.mine(None, None).await;
    assert_eq!(
        f.spend(cap.clone()).await.0,
        200,
        "control: before the revoke"
    );
    let shared = f.peer.shared();
    entity_handler::write_revocation_marker_async(
        f.peer.peer_id().as_str(),
        &cap.content_hash,
        f.identity(),
        None,
        1,
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
    )
    .await
    .expect("the marker is written");
    assert_eq!(f.spend(cap).await, (403, "capability_revoked".into()));
}

#[tokio::test]
async fn an_expired_ancestor_under_a_leaf_with_no_expiry_is_not_spent() {
    let f = Fixture::new(0x83);
    let expired_root = f.mine(None, Some(1)).await;
    let leaf = f.mine(Some(expired_root.content_hash), None).await;
    // A leaf with no expiry under a finite ancestor fails §5.6's attenuation
    // (structure) before validity is judged — so the authorization refusal.
    assert_eq!(f.spend(leaf).await, denied());
    let ended = f.mine(None, Some(1)).await;
    assert_eq!(
        f.spend(ended).await,
        (403, "capability_expired".into()),
        "an ended leaf"
    );
    let live_root = f.mine(None, None).await;
    let leaf = f.mine(Some(live_root.content_hash), None).await;
    assert_eq!(f.spend(leaf).await.0, 200, "control: a live ancestor");
}

#[tokio::test]
async fn a_foreign_root_is_not_a_local_dispatch_authority() {
    let f = Fixture::new(0x84);
    let stranger = Keypair::from_seed([0x85; 32]);
    let foreign = f
        .arm(Armed {
            granter: stranger.peer_entity().unwrap().content_hash,
            signer: Some(stranger),
            parent: None,
            expires_at: None,
        })
        .await;
    assert_eq!(f.spend(foreign).await, denied());
}

/// ⛔ **-K DRAFT 3 on the standing-principal road: the root's issuance record
/// is its own step, after validity and revocation** (§6.5; go's DRAFT 3 relay
/// §1 item 1: *"check every site that verifies a chain rooted at the local
/// peer, not only the wire entry"*). Each arm fails two steps — the record is
/// dropped on all three — and the earlier step answers: an expired root is
/// `capability_expired`, a revoked one `capability_revoked`. The live root
/// with its record dropped is the record step's `capability_denied`, so the
/// drop is real and the step runs.
#[tokio::test]
async fn k_draft_3_a_standing_capability_owes_its_record_after_validity_and_revocation() {
    let f = Fixture::new(0x86);
    let shared = f.peer.shared();
    let pid = f.peer.peer_id().to_string();
    let live = f.mine(None, None).await;
    let expired = f.mine(None, Some(1)).await;
    let revoked = f.mine(None, Some(u64::MAX / 2)).await;
    assert_eq!(
        f.spend(live.clone()).await.0,
        200,
        "control: recorded and live"
    );
    entity_handler::write_revocation_marker_async(
        &pid,
        &revoked.content_hash,
        f.identity(),
        None,
        1,
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
    )
    .await
    .expect("the marker is written");
    for root in [&live, &expired, &revoked] {
        entity_handler::drop_issuance_record_async(
            &pid,
            &root.content_hash,
            shared.pipeline.as_ref(),
        )
        .await
        .expect("the record is dropped");
        assert!(
            !entity_handler::holds_issuance_record_async(
                &pid,
                &root.content_hash,
                shared.location_index.as_ref()
            )
            .await
            .unwrap(),
            "the drop landed"
        );
    }
    assert_eq!(f.spend(live).await, denied(), "the record step refuses");
    assert_eq!(
        f.spend(expired).await,
        (403, "capability_expired".into()),
        "validity answers before the record step"
    );
    assert_eq!(
        f.spend(revoked).await,
        (403, "capability_revoked".into()),
        "revocation answers before the record step"
    );
}

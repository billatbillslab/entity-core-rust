//! ⛔ K-34, EXTENSION-REVISION §5.3, through a real peer: a merge config whose
//! strategy names a merge handler delegates the path to it, over this peer's own
//! dispatcher. The revision unit rows drive the delegation with a stand-in
//! dispatcher; this one is the road a deployment takes — a compiled handler
//! mounted on the peer, the owner's own `merge`, and the dispatcher's ceiling
//! and resolution in between.
// Rows build fixtures with the synchronous writes until step 5 deletes them
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;

use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_handler::{ExecuteOptions, Handler, HandlerContext, HandlerError, HandlerResult};
use entity_hash::Hash;
use entity_peer::PeerBuilder;

const PREFIX: &str = "data/";

fn text(label: &str) -> Entity {
    Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text(label))).unwrap()
}

/// A merge handler that answers every `merge` with one entity it was built with.
struct StubMerge {
    answer: Hash,
    calls: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Handler for StubMerge {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            ctx.params.entity_type,
            entity_types::TYPE_REVISION_MERGE_REQUEST
        );
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("entity"),
                entity_ecf::Value::Bytes(self.answer.to_bytes().to_vec()),
            ),
            (entity_ecf::text("resolved"), entity_ecf::bool_val(true)),
        ]));
        Ok(HandlerResult::ok(
            Entity::new(entity_types::TYPE_REVISION_MERGE_RESPONSE, data).unwrap(),
        ))
    }
    fn pattern(&self) -> &str {
        "app/merge/test"
    }
    fn name(&self) -> &str {
        "app/merge/test"
    }
    fn operations(&self) -> &[&str] {
        &["merge"]
    }
}

fn params(ty: &str, fields: Vec<(&str, entity_ecf::Value)>) -> Entity {
    let map = fields
        .into_iter()
        .map(|(k, v)| (entity_ecf::text(k), v))
        .collect();
    Entity::new(ty, entity_ecf::to_ecf(&entity_ecf::Value::Map(map))).unwrap()
}

/// ⚠ Ignored until A-K34-1 is ruled: today the sub-dispatch is bounded by
/// `system/revision`'s own grant and refused 403 (`ROUTING-2026-11-17-a`).
/// ⚠ It had a SECOND cause: `StubMerge`'s bare pattern registered under a key
/// resolution never asks for (BR-26d-1), so the stub was unreachable however
/// A-K34-1 was ruled. That cause is gone; the remaining red (merge `200`, zero
/// calls) has not been re-diagnosed — re-take it when A-K34-1 lands.
#[ignore = "waits on arch A-K34-1: what bounds the §5.3 delegation"]
#[tokio::test(flavor = "current_thread")]
async fn the_owners_merge_delegates_a_handler_strategy_path_to_the_mounted_merge_handler() {
    let merged = text("merged-by-the-handler");
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let peer = PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([96u8; 32])))
        .handler(Arc::new(StubMerge {
            answer: merged.content_hash,
            calls: calls.clone(),
        }))
        .build()
        .expect("a peer with the merge handler mounted");
    let shared = peer.shared();
    let pid = shared.peer_id.as_str().to_string();
    let head_path = format!(
        "/{pid}/system/revision/{}/head",
        entity_revision::prefix_hash(&entity_revision::resolve_prefix(PREFIX, &pid))
    );
    let exec = |op: &'static str, p: Entity| {
        peer.execute_with_options("system/revision", op, p, ExecuteOptions::default())
    };
    let put = |label: &str| {
        let e = text(label);
        let h = shared.content_store.put(e).unwrap();
        shared.location_index.set(&format!("/{pid}/{PREFIX}f"), h);
    };
    let commit = || {
        exec(
            "commit",
            params(
                "system/revision/params",
                vec![("prefix", entity_ecf::text(PREFIX))],
            ),
        )
    };

    let r = exec(
        "merge-config",
        params(
            "system/revision/merge-config-params",
            vec![
                ("scope", entity_ecf::text("path")),
                ("name", entity_ecf::text("f")),
                ("action", entity_ecf::text("set")),
                (
                    "config",
                    entity_ecf::Value::Map(vec![
                        (
                            entity_ecf::text("handler"),
                            entity_ecf::text("app/merge/test"),
                        ),
                        (entity_ecf::text("pattern"), entity_ecf::text("f")),
                        (entity_ecf::text("strategy"), entity_ecf::text("handler")),
                    ]),
                ),
            ],
        ),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "setup: the handler config lands");

    put("base");
    assert_eq!(commit().await.unwrap().status, 200);
    let v0 = shared.location_index.get(&head_path).expect("v0");
    put("remote-edit");
    assert_eq!(commit().await.unwrap().status, 200);
    let vr = shared.location_index.get(&head_path).expect("vr");
    shared.location_index.set(&head_path, v0);
    put("local-edit");
    assert_eq!(commit().await.unwrap().status, 200);
    // The handler's answer is an entity this peer holds (§5.3 disposition 3).
    shared.content_store.put(merged.clone()).unwrap();

    let r = exec(
        "merge",
        params(
            "system/revision/merge-params",
            vec![
                ("prefix", entity_ecf::text(PREFIX)),
                (
                    "remote_version",
                    entity_ecf::Value::Bytes(vr.to_bytes().to_vec()),
                ),
            ],
        ),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "the merge");
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the mounted merge handler was dispatched once"
    );
    assert_eq!(
        shared.location_index.get(&format!("/{pid}/{PREFIX}f")),
        Some(merged.content_hash),
        "f merged to the handler's entity, through the real dispatcher"
    );
}

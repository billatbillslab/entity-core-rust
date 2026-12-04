//! ⛔ BR-26d-1 (entity-browser-rust `-26-d` §4): a custom handler's pattern has
//! two consumers — the manifest `bootstrap_handler` writes at `/{pid}/{bare}`,
//! and the registry key resolution asks for at that same qualified prefix. The
//! registry took `pattern()` verbatim, so a BARE pattern registered under a key
//! nothing asked for while its manifest still landed: dispatch resolved
//! tree-only and refused `501`, naming the compute extension. Both shapes now
//! register at the one qualified key; a shape no dispatch here could resolve
//! refuses the build rather than mounting an unreachable handler.
//!
//! Driven through the real road (`PeerBuilder::handler` → `build` → a local
//! dispatch), and the answer is asserted by an entity type only this handler
//! produces, so a fallback that answers `200` cannot pass.

use std::sync::Arc;

use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_handler::{ExecuteOptions, Handler, HandlerContext, HandlerError, HandlerResult};
use entity_peer::PeerBuilder;

const BARE: &str = "app/echo";
const OPERATION: &str = "say";
const ANSWER_TYPE: &str = "app/echo/answer";

struct Echo {
    pattern: String,
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Handler for Echo {
    async fn handle(&self, _ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![]));
        Ok(HandlerResult::ok(Entity::new(ANSWER_TYPE, data).unwrap()))
    }
    fn pattern(&self) -> &str {
        &self.pattern
    }
    fn name(&self) -> &str {
        "echo"
    }
    fn operations(&self) -> &[&str] {
        &[OPERATION]
    }
}

fn keypair(seed: u8) -> Keypair {
    Keypair::from_seed([seed; 32])
}

fn build_with(pattern: String, seed: u8) -> Result<entity_peer::Peer, entity_peer::PeerError> {
    PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(keypair(seed)))
        .handler(Arc::new(Echo { pattern }))
        .build()
}

async fn answers(peer: &entity_peer::Peer) {
    let params = Entity::new(
        "app/echo/request",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
    )
    .unwrap();
    let r = peer
        .execute_with_options(BARE, OPERATION, params, ExecuteOptions::default())
        .await
        .expect("dispatch returns a result");
    assert_eq!(
        (r.status, r.result.entity_type.as_str()),
        (200, ANSWER_TYPE),
        "the compiled handler answered, not a tree-only resolution ({:?})",
        entity_handler::decode_error_entity(&r.result)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_bare_pattern_handler_is_dispatchable() {
    let peer = build_with(BARE.to_string(), 41).expect("a bare pattern builds");
    answers(&peer).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_pattern_qualified_with_this_peer_is_dispatchable() {
    let pid = keypair(42).peer_id().to_string();
    let peer = build_with(format!("/{pid}/{BARE}"), 42).expect("a qualified pattern builds");
    answers(&peer).await;
}

#[test]
fn a_pattern_qualified_with_another_peer_refuses_the_build() {
    let other = keypair(43).peer_id().to_string();
    let pattern = format!("/{other}/{BARE}");
    let err = build_with(pattern.clone(), 44)
        .err()
        .expect("another peer's prefix cannot be served here");
    assert!(
        err.to_string().contains(&pattern),
        "the refusal names the pattern: {err}"
    );
}

#[test]
fn an_absolute_pattern_under_no_peer_refuses_the_build() {
    let err = build_with(format!("/{BARE}"), 45)
        .err()
        .expect("an absolute path under no peer cannot be served here");
    assert!(err.to_string().contains("/app/echo"), "{err}");
}

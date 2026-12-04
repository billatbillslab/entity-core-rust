//! **A consumer can compose an extension through the SDK** —
//! `PeerContextBuilder::handler` + `::with_seed_policy`.
//!
//! ## Why this pair, and why it is one file
//!
//! `PeerContext::register_handler` takes the declarative `HandlerSpec` +
//! `HandlerBody` shape and is the right road for an **app-defined** verb. An
//! **extension's own** handler is a `dyn Handler` implementation (
//! `entity_signaling::SignalingHandler`, for one) with no spec/body form, so a
//! consumer composing an extension the kernel does not install by default had
//! no road through the SDK at all — and `PeerBuilder` is not a substitute,
//! because `PeerContext`'s fields are private and there is no `from_peer`: a
//! peer built that way cannot be handed back to the SDK.
//!
//! And the seed policy travels with it. A handler that a remote peer must
//! reach needs its **admission grant**; a mount with no seed policy serves
//! everyone while capabilities are off and refuses everyone the moment they
//! are on, with a refusal that names the caller rather than the missing
//! policy. The consumer that found this is `entity-browser-rust`'s desktop
//! backend, where `signaling_node::mount` returns handler and policy as **one
//! value** precisely so a call site cannot install one without the other.
//!
//! ## What each test would catch
//!
//! - **the handler one** — a `handler()` the build path drops on the floor.
//!   Falsified by deleting the `custom_handlers` forward in `build_inner`: the
//!   dispatch then refuses with no handler for the pattern.
//! - **the seed-policy one** — a `with_seed_policy()` the build path drops.
//!   Falsified the same way: the L0 entry is absent.
//! - **the pairing one** — both set in one expression, which is the real call
//!   shape, asserted to produce both effects on one peer. A forward that
//!   works alone and not beside the other is the shape neither single test
//!   sees.
//! - **the durable-default one** — the same pair plus `sqlite`, through
//!   **`EntitySDKBuilder`**, which is the only road to the SDK's *default*
//!   peer and had none of the three. The first three all pass with that
//!   builder untouched, so this is the row that keeps it covered.
//! - **the manager one** — `PeerManager::from_sdk`. A consumer's router holds
//!   a `PeerManager`, so a durable default peer that cannot be *managed* is
//!   not reachable by the host at all; every other constructor fixes the
//!   default peer's shape, and the durable one is WASM-only.

use std::sync::Arc;

use async_trait::async_trait;
use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_ecf::{text, to_ecf, Value};
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerError, HandlerResult};
use entity_sdk::PeerContextBuilder;

/// The smallest thing that is genuinely a `dyn Handler`: one pattern, one
/// operation, an answer a test can recognize. Deliberately **not** a mock of
/// the SDK's `HandlerBody` — the whole point is the trait-object road.
///
/// ⛔⛔ **`pattern()` must be PEER-QUALIFIED — `/{peer_id}/app/echo`, not
/// `app/echo`.** `HandlerRegistry::register` keys on `pattern()` verbatim, and
/// `load_resolved_handler` looks the registry up at the **same fully-qualified
/// prefixes** it walks the tree at, so a bare pattern registers under a key
/// nothing ever asks for. The handler is then invisible to the registry while
/// `bootstrap_handler` still writes its tree manifest — and the dispatch
/// resolves **tree-only** and refuses `501 unsupported_operation` with *"no
/// runnable body … no expression evaluator"*, a sentence that names the
/// compute extension and not the missing prefix. Every core and extension
/// handler holds a `qualified_pattern` field for this reason
/// (`core/tree/src/lib.rs:1217`, `extensions/signaling/src/handler.rs:174`).
/// Measured here first, 2026-11-26, by writing it the wrong way.
struct EchoHandler {
    qualified_pattern: String,
}

const PATTERN: &str = "app/echo";
const OPERATION: &str = "say";
/// The answer's entity type, which is what the assertion reads: a result that
/// came from somewhere else cannot carry it.
const ANSWER_TYPE: &str = "app/echo/answer";

#[async_trait]
impl Handler for EchoHandler {
    async fn handle(&self, _ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let data = to_ecf(&Value::Map(vec![(text("heard"), Value::Bool(true))]));
        let entity =
            Entity::new(ANSWER_TYPE, data).map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult::ok(entity))
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "echo"
    }

    fn operations(&self) -> &[&str] {
        &[OPERATION]
    }
}

fn params() -> Entity {
    Entity::new("app/echo/request", to_ecf(&Value::Map(vec![]))).expect("params entity")
}

/// One grant, narrow on every dimension, so an assertion that finds it cannot
/// be reading a wildcard somebody else wrote.
fn admission_grant() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![PATTERN.into()]),
        resources: PathScope::new(vec![format!("{PATTERN}/*")]),
        operations: IdScope::new(vec![OPERATION.into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }]
}

/// The grantee key. A seed-policy entry is addressed by it
/// (`/{pid}/system/capability/policy/{key}`), so the test reads back at the
/// key it asked for rather than listing and hoping.
const GRANTEE: &str = "default";

/// A keypair and the peer-id it implies, together — the handler's qualified
/// pattern has to be built **before** the peer exists, so the test mints the
/// identity rather than letting the builder generate one.
fn identity() -> (entity_crypto::Keypair, String) {
    let kp = entity_crypto::Keypair::generate();
    let pid = kp.peer_id().to_string();
    (kp, pid)
}

fn echo_for(pid: &str) -> Arc<dyn Handler> {
    Arc::new(EchoHandler {
        qualified_pattern: format!("/{pid}/{PATTERN}"),
    })
}

#[tokio::test]
async fn a_handler_added_through_the_sdk_builder_is_dispatchable() {
    let (kp, pid) = identity();
    let ctx = PeerContextBuilder::new()
        .keypair(kp)
        .handler(echo_for(&pid))
        .build()
        .expect("a peer composing one custom handler");

    let result = ctx
        .execute(PATTERN, OPERATION, params(), Default::default())
        .await
        .expect("the composed handler answers a local dispatch");

    assert_eq!(
        result.result.entity_type,
        ANSWER_TYPE,
        "the answer came from the composed handler, not from a fallback \
         (status {}, {:?})",
        result.status,
        entity_handler::decode_error_entity(&result.result)
    );
}

#[tokio::test]
async fn a_seed_policy_added_through_the_sdk_builder_is_materialized_at_l0() {
    let ctx = PeerContextBuilder::new()
        .generate_keypair()
        .with_seed_policy(vec![(GRANTEE.to_string(), admission_grant())])
        .build()
        .expect("a peer composing one seed-policy entry");

    let path = format!("/{}/system/capability/policy/{}", ctx.peer_id(), GRANTEE);
    let entity = ctx
        .get(&path)
        .await
        .expect("read the policy entry")
        .expect("the seed-policy entry is bound at L0");

    assert_eq!(
        entity.entity_type,
        entity_types::TYPE_CAP_POLICY_ENTRY,
        "the entry is a capability policy entry"
    );

    // The grant is read back DECODED, not merely present: an entry whose
    // body does not carry the operation we asked for confers nothing, and
    // `entity_type` alone cannot tell the difference.
    let val: ciborium::Value =
        ciborium::de::from_reader(entity.data.as_slice()).expect("cbor body");
    let grants = val
        .as_map()
        .expect("entry body is a map")
        .iter()
        .find(|(k, _)| k.as_text() == Some("grants"))
        .map(|(_, v)| v)
        .expect("the entry carries grants");
    let arr = grants.as_array().expect("grants is an array");
    assert_eq!(arr.len(), 1, "exactly the one grant we passed");
    let decoded = entity_capability::decode_grant_entry(&arr[0]).expect("decode the grant");
    assert_eq!(decoded.handlers.include, vec![PATTERN.to_string()]);
    assert_eq!(decoded.operations.include, vec![OPERATION.to_string()]);
}

/// ⭐ **The real call shape** — an extension mount is a handler **and** its
/// admission grant, installed in one expression. Asserted on one peer because
/// a forward that works alone and not beside the other is exactly what the two
/// tests above cannot see.
#[tokio::test]
async fn a_mount_installs_its_handler_and_its_admission_grant_together() {
    let (kp, pid) = identity();
    let ctx = PeerContextBuilder::new()
        .keypair(kp)
        .handler(echo_for(&pid))
        .with_seed_policy(vec![(GRANTEE.to_string(), admission_grant())])
        .build()
        .expect("a peer composing a handler and its admission grant");

    let result = ctx
        .execute(PATTERN, OPERATION, params(), Default::default())
        .await
        .expect("the composed handler answers");
    assert_eq!(result.result.entity_type, ANSWER_TYPE);

    let path = format!("/{}/system/capability/policy/{}", ctx.peer_id(), GRANTEE);
    assert!(
        ctx.get(&path)
            .await
            .expect("read the policy entry")
            .is_some(),
        "the mount's admission grant is bound beside its handler"
    );
}

/// ⭐⭐ **The host's actual shape: a DURABLE DEFAULT peer with a mount.**
///
/// `EntitySDKBuilder` is the only road to the SDK's *default* peer, and it had
/// neither `sqlite` nor the mount pair — so a host whose peer must outlive the
/// session (a desktop backend) could not build it through the SDK at all.
/// `create_peer_with_sqlite` makes a durable peer but never the default one.
///
/// This row is the one that would have stayed red while the three above went
/// green, because it exercises the **second** builder.
#[tokio::test]
async fn the_sdk_builds_a_durable_default_peer_carrying_a_mount() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let db = dir.path().join("store.db");
    let (kp, pid) = identity();

    let sdk = entity_sdk::EntitySDK::builder()
        .keypair(kp)
        .sqlite(&db)
        .handler(echo_for(&pid))
        .with_seed_policy(vec![(GRANTEE.to_string(), admission_grant())])
        .build()
        .expect("a durable default peer carrying a mount");

    assert_eq!(sdk.default_peer_id(), pid, "our peer IS the default peer");
    let ctx = sdk.peer(&pid).expect("the default peer's context");
    assert_eq!(
        ctx.storage_kind(),
        "sqlite",
        "the default peer's tree is on disk, not in memory"
    );

    let result = ctx
        .execute(PATTERN, OPERATION, params(), Default::default())
        .await
        .expect("the composed handler answers on the durable default peer");
    assert_eq!(
        result.result.entity_type,
        ANSWER_TYPE,
        "status {}, {:?}",
        result.status,
        entity_handler::decode_error_entity(&result.result)
    );

    let path = format!("/{pid}/system/capability/policy/{GRANTEE}");
    assert!(
        ctx.get(&path)
            .await
            .expect("read the policy entry")
            .is_some(),
        "the admission grant is bound on the durable peer"
    );

    // The database exists on disk: `storage_kind` is the SDK's own label, and
    // a label is not a file. Both are asserted because either alone has been
    // wrong before.
    assert!(
        db.exists(),
        "the SQLite file was created at the path we gave"
    );
}

/// ⭐ **And a `PeerManager` can be the manager OF that peer.**
///
/// The host's handle is `PeerManager`, not `EntitySDK`, and every other
/// constructor decides the default peer's shape for it: `new`/`with_keypair`
/// are in-memory and `with_keypair_idb*` is WASM-only. So a durable native
/// default peer could be **built** and then not **managed** — which is the
/// whole peer, since the manager is what a consumer's router holds.
#[tokio::test]
async fn a_consumer_built_sdk_can_be_wrapped_as_its_peer_manager() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let db = dir.path().join("store.db");
    let (kp, pid) = identity();

    let sdk = entity_sdk::EntitySDK::builder()
        .keypair(kp)
        .sqlite(&db)
        .handler(echo_for(&pid))
        .build()
        .expect("a durable default peer carrying a mount");

    let pm = entity_sdk::PeerManager::from_sdk(sdk, None);

    assert_eq!(
        pm.primary_peer_id(),
        pid,
        "the manager's primary IS the peer the consumer built — not a \
         generated one beside it"
    );
    let ctx = pm
        .peer_context(&pid)
        .expect("the peer's context, through the manager");
    assert_eq!(ctx.storage_kind(), "sqlite");
    let result = ctx
        .execute(PATTERN, OPERATION, params(), Default::default())
        .await
        .expect("the mount answers through the managed peer");
    assert_eq!(result.result.entity_type, ANSWER_TYPE);
}

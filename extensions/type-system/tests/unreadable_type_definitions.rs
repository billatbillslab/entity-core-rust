//! ⛔ **A type definition this peer holds and cannot READ is not an absent
//! one** (PLAN-2026-11-18-a step 3, K-41). Read with `get`, every resolution
//! below answered *not resolved* for it, and each verdict changed: `validate`
//! said `valid: false` ("type not resolved"), the §6.4 narrowing walk reported
//! a parent it never read, `compare` said `404 type_not_found`, and a
//! `type_pattern` constraint PASSED (§4.6's pass-with-warning for a
//! resolution failure). Each is now `(500, storage_error)`, driven through
//! the handler's `handle`.
// Rows build fixtures with the synchronous writes until step 5 deletes them.
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;

use ciborium::Value;
use entity_ecf::{cbor_map, text};
use entity_entity::Entity;
use entity_handler::{ExecuteOptions, Handler, HandlerContext, HandlerResult};
use entity_hash::Hash;
use entity_store::testing::ColdBodiesStore;
use entity_store::{ContentStore, LocationIndex, MemoryLocationIndex};
use entity_type_system::{StandardConstraintHandler, TypeHandler};

const PEER_ID: &str = "test-peer";

fn store_type_def(
    cs: &Arc<ColdBodiesStore>,
    li: &Arc<MemoryLocationIndex>,
    name: &str,
    def: Value,
) -> Hash {
    let entity = Entity::new("system/type", entity_ecf::to_ecf(&def)).unwrap();
    let hash = cs.put(entity).unwrap();
    li.set(&format!("/{}/system/type/{}", PEER_ID, name), hash);
    hash
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

fn type_handler(cs: &Arc<ColdBodiesStore>, li: &Arc<MemoryLocationIndex>) -> TypeHandler {
    TypeHandler::new(
        PEER_ID.to_string(),
        cs.clone() as Arc<dyn ContentStore>,
        li.clone() as Arc<dyn LocationIndex>,
    )
}

fn exec() -> entity_handler::ExecuteFn {
    let ch = Arc::new(StandardConstraintHandler::new(PEER_ID.to_string()));
    Arc::new(move |handler_path, op, params, _opts: ExecuteOptions| {
        let ch = ch.clone();
        Box::pin(async move {
            let ctx = HandlerContext::builder(params.clone(), params)
                .pattern(handler_path)
                .operation(op)
                .request_id("test")
                .build();
            ch.handle(&ctx).await
        })
    })
}

fn run(handler: &dyn Handler, pattern: &str, op: &str, params: Entity) -> HandlerResult {
    let ctx = HandlerContext::builder(params.clone(), params)
        .pattern(pattern)
        .operation(op)
        .request_id("test")
        .execute_fn(exec())
        .build();
    block_on(handler.handle(&ctx)).unwrap()
}

fn pair(res: &HandlerResult) -> (u32, Option<String>) {
    let code = entity_handler::decode_error_entity(&res.result).and_then(|(c, _)| c);
    (res.status, code)
}

fn validate_request(entity_type: &str, entity_data: Value) -> Entity {
    let params = cbor_map! {
        "entity" => cbor_map! { "type" => text(entity_type), "data" => entity_data }
    };
    Entity::new("system/type/validate-request", entity_ecf::to_ecf(&params)).unwrap()
}

fn user_def() -> Value {
    cbor_map! {
        "name" => text("app/user"),
        "fields" => Value::Map(vec![
            (text("name"), cbor_map! { "type_ref" => text("primitive/string") }),
        ])
    }
}

#[test]
fn validate_against_an_unreadable_type_definition_is_a_storage_error_not_a_verdict() {
    let cs = Arc::new(ColdBodiesStore::new());
    let li = Arc::new(MemoryLocationIndex::new());
    let def = store_type_def(&cs, &li, "app/user", user_def());
    cs.make_unreadable(def);
    let h = type_handler(&cs, &li);
    let res = run(
        &h,
        &format!("/{PEER_ID}/system/type"),
        "validate",
        validate_request("app/user", cbor_map! { "name" => text("alice") }),
    );
    assert_eq!(
        pair(&res),
        (500, Some("storage_error".into())),
        "an unreadable type definition was answered `type not resolved`"
    );
}

#[test]
fn narrowing_over_an_unreadable_parent_is_a_storage_error_not_a_violation() {
    let cs = Arc::new(ColdBodiesStore::new());
    let li = Arc::new(MemoryLocationIndex::new());
    // The meta-type, so a `system/type` entity resolves and reaches §6.4.
    store_type_def(
        &cs,
        &li,
        "system/type",
        cbor_map! { "name" => text("system/type") },
    );
    let parent = store_type_def(&cs, &li, "app/parent", user_def());
    cs.make_unreadable(parent);
    let h = type_handler(&cs, &li);
    let child = cbor_map! {
        "name" => text("app/child"),
        "extends" => text("app/parent"),
        "fields" => Value::Map(vec![
            (text("name"), cbor_map! { "type_ref" => text("primitive/string") }),
        ])
    };
    let res = run(
        &h,
        &format!("/{PEER_ID}/system/type"),
        "validate",
        validate_request("system/type", child),
    );
    assert_eq!(
        pair(&res),
        (500, Some("storage_error".into())),
        "an unreadable parent was reported as a narrowing violation"
    );
}

#[test]
fn compare_against_an_unreadable_type_definition_is_a_storage_error_not_type_not_found() {
    let cs = Arc::new(ColdBodiesStore::new());
    let li = Arc::new(MemoryLocationIndex::new());
    store_type_def(&cs, &li, "app/user", user_def());
    let b = store_type_def(&cs, &li, "app/other", user_def());
    cs.make_unreadable(b);
    let h = type_handler(&cs, &li);
    let params = cbor_map! {
        "type_a" => text("system/type/app/user"),
        "type_b" => text("system/type/app/other")
    };
    for op in ["compare", "compatible"] {
        let res = run(
            &h,
            &format!("/{PEER_ID}/system/type"),
            op,
            Entity::new("system/type/compare-request", entity_ecf::to_ecf(&params)).unwrap(),
        );
        assert_eq!(
            pair(&res),
            (500, Some("storage_error".into())),
            "{op}: an unreadable type definition was answered `type_not_found`"
        );
    }
}

/// The constraint handler's `type_pattern` (§4.6): a resolution failure passes
/// with a warning, and an entity this peer holds and cannot read is not one.
/// The control (an absent hash) still passes, so the row discriminates.
#[test]
fn a_type_pattern_over_an_unreadable_entity_is_a_storage_error_not_a_pass() {
    let cs = Arc::new(ColdBodiesStore::new());
    let li = Arc::new(MemoryLocationIndex::new());
    let target = cs
        .put(Entity::new("app/doc", entity_ecf::to_ecf(&text("x"))).unwrap())
        .unwrap();
    cs.make_unreadable(target);
    let h = StandardConstraintHandler::new(PEER_ID.to_string()).with_tree_access(
        cs.clone() as Arc<dyn ContentStore>,
        li.clone() as Arc<dyn LocationIndex>,
    );
    let request = |value: Hash| {
        let data = cbor_map! {
            "value" => Value::Bytes(value.to_bytes().to_vec()),
            "constraint_type" => text(entity_types::TYPE_CONSTRAINT_TYPE_PATTERN),
            // Matches nothing `app/doc` is, so only a pass-on-miss reads valid.
            "constraint_data" => cbor_map! { "pattern" => text("system/*") }
        };
        Entity::new(
            "system/type/constraint/validate-request",
            entity_ecf::to_ecf(&data),
        )
        .unwrap()
    };
    let pattern = format!("/{PEER_ID}/system/type/constraint");

    let res = run(&h, &pattern, "validate", request(target));
    assert_eq!(
        pair(&res),
        (500, Some("storage_error".into())),
        "an unreadable reference passed as a resolution failure"
    );

    let absent = Hash::compute("app/doc", b"not held");
    let res = run(&h, &pattern, "validate", request(absent));
    let result: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    let valid = result
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("valid")))
        .and_then(|(_, v)| v.as_bool());
    assert_eq!(
        (res.status, valid),
        (200, Some(true)),
        "control: an ABSENT reference is §4.6's pass-with-warning"
    );
}

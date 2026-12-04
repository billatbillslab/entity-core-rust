//! Shared handler result + error entity builders.

use std::collections::HashMap;

use entity_ecf::{text, to_ecf, Value};
use entity_entity::Entity;
use entity_handler::HandlerResult;
use entity_hash::Hash;

pub(crate) fn make_error_entity(code: &str, message: &str) -> Entity {
    let data = to_ecf(&Value::Map(vec![
        (text("code"), text(code)),
        (text("message"), text(message)),
    ]));
    Entity::new(entity_types::TYPE_ERROR, data).expect("error entity")
}

pub(crate) fn error(status: u32, code: &str, message: &str) -> HandlerResult {
    HandlerResult::error(status, make_error_entity(code, message))
}

/// ⛔ **Every `401 stale_request` carries `now` `[MUST]`** (core rev 6 #1).
///
/// ⚠ **Named for what it CARRIES, not for the code, and the first attempt was
/// named `stale_request_error` — which went straight through the hole
/// `AGENTS.md` names.** `status_code_vocabulary.rs` extracts the code from the
/// **argument** at a refusal site; a helper that bakes the literal into its own
/// name emits a wire code the gate cannot see, and the gate reported the
/// spelling as **GONE** rather than as hidden. *"A code-hygiene grep MUST
/// follow the `CODE_*` constant hop; a literal-only search reports clean on a
/// tree that emits the code through one"* — and a function name is a hop with
/// no constant to follow. So the code stays an argument.
///
/// > *"`system/protocol/error` (§3.3) gains two optional fields: `now`
/// > (`primitive/uint`), the receiver's `F` when it refused, in milliseconds
/// > since the Unix epoch; and `bound` (`primitive/uint`), the lifetime bound
/// > that applied, in milliseconds. **Every `401 stale_request` carries `now`;
/// > one refused for its lifetime also carries `bound`**, so a sender tells the
/// > two refusals apart by `bound`'s presence."*
///
/// ⚠ **`bound` is `None` here, and that is the signal, not an omission.** This
/// is a **freshness** refusal — the statement's `issued_at` is outside the
/// window — not a **lifetime** refusal, and the whole point of two fields is
/// that a sender distinguishes them by `bound`'s presence. Passing `Some` here
/// would tell the sender to shorten a lifetime it never set.
pub(crate) fn error_with_clock(
    status: u32,
    code: &str,
    message: &str,
    now_ms: u64,
    bound_ms: Option<u64>,
) -> HandlerResult {
    let mut fields = vec![
        (text("code"), text(code)),
        (text("message"), text(message)),
        (
            text("now"),
            Value::Integer(ciborium::value::Integer::from(now_ms)),
        ),
    ];
    if let Some(bound) = bound_ms {
        fields.push((
            text("bound"),
            Value::Integer(ciborium::value::Integer::from(bound)),
        ));
    }
    let entity =
        Entity::new(entity_types::TYPE_ERROR, to_ecf(&Value::Map(fields))).expect("error entity");
    HandlerResult::error(status, entity)
}

/// Build a `system/protocol/status` result entity from CBOR map fields.
pub(crate) fn status_result(fields: Vec<(Value, Value)>) -> HandlerResult {
    status_result_with(entity_handler::STATUS_OK, fields)
}

/// [`status_result`] at an explicit non-200 success status.
pub(crate) fn status_result_with(status: u32, fields: Vec<(Value, Value)>) -> HandlerResult {
    let result = Entity::new(
        entity_types::TYPE_PROTOCOL_STATUS,
        to_ecf(&Value::Map(fields)),
    )
    .expect("status entity");
    HandlerResult {
        status,
        result,
        included: HashMap::new(),
    }
}

/// `register-request`'s own result entity — REGISTRY §6a.9 `[RULED 2026-08-12]`.
///
/// One type for both branches, with `status` discriminating: `bound` carries
/// `binding_hash`, `pending_review` carries `pending_hash`. The ruling rejects
/// `system/protocol/status` (what this handler previously returned) **on
/// structure** — a carrier with room for neither hash pushes the payload
/// somewhere else and re-opens the divergence one field down — and forbids
/// borrowing another operation's result type on payload coincidence.
pub(crate) fn register_result(status: u32, fields: Vec<(Value, Value)>) -> HandlerResult {
    let result = Entity::new(
        entity_types::TYPE_REGISTRY_REGISTER_RESULT,
        to_ecf(&Value::Map(fields)),
    )
    .expect("register-result entity");
    HandlerResult {
        status,
        result,
        included: HashMap::new(),
    }
}

/// Return an entity verbatim as the 200 result. Used where the spec makes
/// the response *the stored entity* (REGISTRY §6a.9.2's two policy ops),
/// so the caller reads back the same bytes that were written — no
/// decode-and-re-encode, which would author a second entity with a
/// different `content_hash`.
pub(crate) fn entity_result(result: Entity) -> HandlerResult {
    HandlerResult {
        status: entity_handler::STATUS_OK,
        result,
        included: HashMap::new(),
    }
}

/// `{ <key>: <bare hash> }` result (e.g. `binding_hash`).
pub(crate) fn hash_result(key: &str, hash: Hash) -> HandlerResult {
    status_result(vec![(text(key), Value::Bytes(hash.to_bytes().to_vec()))])
}

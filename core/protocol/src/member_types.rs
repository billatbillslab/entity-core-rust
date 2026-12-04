//! ⛔ **§5.2'S FIRST STEP: MEMBER TYPES, TO THE DEPTH THE DECLARATION NAMES
//! `[MUST]`** (§5.2 *"How deep member types goes"*, `0.8.3.29`; §4.7 step 1a,
//! *"here too"*).
//!
//! > *"Member types judges every member of `execute.data` that §3.2 declares,
//! > against its declared type, **through every type that declaration names**:
//! > `resource` is a `system/protocol/resource-target` whose `targets` and
//! > `exclude` are lists of `system/tree/path`, and `bounds`, `deliver_to` and
//! > `audience` are judged the same way."*
//!
//! ⭐ **It is the FIRST step because no later step can read a member it cannot
//! type** — the address gate cannot gate a `uri` that is not text — and every
//! refusal from here on names its envelope (§3.3).
//!
//! ⛔ **THIS IS THE REQUIREMENT, NOT A FLOOR, and that sentence is the whole
//! reason the step is a function rather than an accident of decoding.** §5.2:
//! *"a floor lets `resource: {targets: 5}` be `400 invalid_request` at one peer
//! and something else at another."* Before this module, this seat typed
//! `execute.data`'s members only as a **side effect of
//! `decode_execute_fields`** — a wrongly-typed `uri` read as *absent*, a
//! wrongly-typed `resource` read as *no resource at all*, and `targets: []` and
//! `request_id: ""` were admitted. Three different peers' answers, and two of
//! them not refusals.
//!
//! ⛔ **IT JUDGES ONLY THE MEMBERS §3.2 DECLARES `[MUST]`** (D-9). *"An
//! extension MAY define an additional member of the EXECUTE. It is inside the
//! signed root, and a peer not running the extension ignores it (§2.10). A peer
//! MUST NOT refuse an extension's member at core member types: that would
//! answer one input with a code that differs by which extensions a peer runs,
//! ahead of the signature, deadline and chain every peer emits."* So the
//! iteration is over a **closed list of names**, and an unrecognized key is
//! skipped rather than refused — see [`DECLARED`].
//!
//! ⚠ **Typing a path checks that it is TEXT and never calls
//! `validate_absolute_path`** (§5.2), *"so the `invalid_path` arms stay
//! reachable"*: the address gate and §6.5's resource admission are later steps
//! with their own code, and typing a path as a path here would swallow both.
//!
//! ⚠ **It stops at `params.data`**, whose type is the operation's `input_type`
//! and is the handler's to judge (`400 invalid_params`). What this step owes
//! `params` is that it IS an entity and that its `content_hash` binds (§1.8).

use entity_entity::Entity;
use entity_hash::Hash;

/// ⛔ **§3.2's declared members, as a CLOSED list** — the enforcement point for
/// D-9's *"judges only the members §3.2 declares"*.
///
/// A member not in this list is **skipped**, because it belongs to an extension
/// that judges it where it reads it. Adding a name here makes a core `400`
/// reachable for it, so a name goes in only when §3.2 declares it.
pub const DECLARED: &[&str] = &[
    "request_id",
    "uri",
    "operation",
    "resource",
    "params",
    "bounds",
    "deliver_to",
    "author",
    "capability",
    "audience",
    "expires_at",
];

fn is_text(v: &ciborium::Value) -> bool {
    v.as_text().is_some()
}

fn is_uint(v: &ciborium::Value) -> bool {
    v.as_integer()
        .map(|i| u64::try_from(i).is_ok())
        .unwrap_or(false)
}

/// A `system/hash` is **always a CBOR bstr** (`format varint || digest`) —
/// never a record and never a map (§4.5's bstr extension overrides §2.8).
///
/// ⛔ **`-41-B` G4 (DRAFT 4–6): member types judges whether a hash DECODES,
/// whatever its format.** A hash under a format this peer does not run decodes
/// (a code and a digest), so it passes here and is refused **named**, `400
/// unsupported_content_hash_format`, at the step that resolves it — `author`
/// at the signature step, `capability` at the chain step. Refusing it here was
/// `400 invalid_request`, which no sentence of `0.8.3.41` gives. A hash that
/// does not decode (`h''`, `h'02'`, a wrong width under a run format) is still
/// refused here: malformed wins (`Hash::from_bytes`).
fn is_hash(v: &ciborium::Value) -> bool {
    v.as_bytes()
        .map(|b| {
            matches!(
                Hash::from_bytes(b),
                Ok(_)
                    | Err(entity_hash::HashError::UnsupportedAlgorithm(_)
                        | entity_hash::HashError::ReservedFormat(_))
            )
        })
        .unwrap_or(false)
}

fn array_of_paths(v: &ciborium::Value, member: &str) -> Result<usize, String> {
    let arr = v
        .as_array()
        .ok_or_else(|| format!("`{member}` is not a list (§3.2)"))?;
    for (i, e) in arr.iter().enumerate() {
        if !is_text(e) {
            return Err(format!(
                "`{member}[{i}]` is not a `system/tree/path` — a path is a text string \
                 (§3.2, §5.2 member types)"
            ));
        }
    }
    Ok(arr.len())
}

fn map_of<'a>(
    v: &'a ciborium::Value,
    member: &str,
) -> Result<&'a Vec<(ciborium::Value, ciborium::Value)>, String> {
    v.as_map()
        .ok_or_else(|| format!("`{member}` is not a map (§3.2)"))
}

fn get<'a>(
    map: &'a [(ciborium::Value, ciborium::Value)],
    key: &str,
) -> Option<&'a ciborium::Value> {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
}

/// ⛔ **`resource` is a `system/protocol/resource-target`, judged through to
/// each path** — and this is where §5.2's **cardinality** rule lives.
///
/// > *"Member types judges presence and cardinality. An absent required member
/// > is refused here, so a `resource` with no `targets` is `400
/// > invalid_request`. So is a stated minimum: §3.2 states two,
/// > `resource.targets` MUST contain at least one entry and `request_id` is any
/// > non-empty string, so `targets: []` and `request_id: ""` are each `400
/// > invalid_request`."*
///
/// ⭐ **`targets: []` has to be refused BEFORE authority, and §5.2 says why:**
/// *"An empty `targets` list would make `check_resource_scope` vacuous, since it
/// loops over no target and returns `true`, and caller-controlled input that
/// makes an authority check vacuous is refused before authority."*
///
/// ⚠ **`targets: [P], exclude: [P]` is NOT this refusal.** It is well-typed and
/// narrowed to empty, so it is admitted and answered `400 path_required` by the
/// handler (§3.3) — the two-empties discriminator the dispatcher preserves.
/// Collapsing the two would delete that distinction at the step before it.
fn judge_resource(v: &ciborium::Value) -> Result<(), String> {
    let map = map_of(v, "resource")?;
    let targets = get(map, "targets").ok_or_else(|| {
        "`resource` carries no `targets` — a required member of \
         `system/protocol/resource-target` (§3.2, §5.2 member types)"
            .to_string()
    })?;
    let n = array_of_paths(targets, "resource.targets")?;
    if n == 0 {
        return Err(
            "`resource.targets` is empty — §3.2 states it MUST contain at least one \
                    entry, and an empty list makes `check_resource_scope` vacuous (§5.2)"
                .to_string(),
        );
    }
    if let Some(exclude) = get(map, "exclude") {
        array_of_paths(exclude, "resource.exclude")?;
    }
    Ok(())
}

/// ⛔ **`params` is a `core/entity`, and its `content_hash` BINDS `[MUST]`**
/// (§3.4 as folded: *"`params.content_hash` MUST bind its `{type, data}`, and is
/// judged at member types (§5.2): a `params` whose hash does not bind is `400
/// invalid_request`"*; D-2).
///
/// ⚠ **It takes the EXECUTE's RAW BYTES, not a decoded `ciborium::Value`, and
/// that is forced rather than stylistic.** An entity's `data` member is the
/// **raw CBOR item** on the wire — a map, usually — and not a byte string, so
/// `Value`-level typing cannot reach the bytes the hash covers without
/// re-encoding them. `entity_ecf::to_ecf` sorts keys, normalizes non-minimal
/// heads and drops tags, so a re-encode would compute the hash of bytes the
/// sender never sent and refuse conformant requests.
///
/// ⭐ **Written against a `Value` first, and it refused this seat's own
/// keepalive**: *"`params.data` is absent or not a byte string"* on every
/// `ping`, because `data` is a map. Sixteen rows named the ping, not the
/// decoder.
///
/// ⚠ **An absent `content_hash` is refused too, and that is a change here.**
/// `extract_params_entity` deliberately tolerated the two-key form — *"a
/// `content_hash` is not load-bearing for dispatch and a peer that omits it
/// should still be served"* — which was true while this was a SHOULD at receipt
/// (§3.4's older text). The fold makes it a member-types MUST, and go's
/// `paramsIsEntity` decodes-then-`Validate()`s, which refuses the two-key form
/// at the same step. One input, one answer.
///
/// ⚠ **Only fields typed `core/entity` get the wrapper**; `resource`, `bounds`
/// and `deliver_to` are bare maps (`AGENTS.md`). Judging `params` as a bare map,
/// or any of those three as a wrapper, is the same defect twice.
fn judge_params(execute_data: &[u8]) -> Result<(), String> {
    let raw = entity_wire::cbor_map_field_raw(execute_data, "params")
        .ok_or_else(|| "`params` is not readable as a CBOR item (§3.2)".to_string())?;
    let entity = entity_wire::decode_entity(raw)
        .map_err(|e| format!("`params` is not an entity — §3.2 declares it `core/entity` ({e})"))?;
    // ⛔ **Hash input is only `{type, data}`**, never the carried `content_hash`
    // itself (§7.1) — which is what `Entity::validate` recomputes, under the
    // carried hash's own format code. The receive boundary has already refused
    // a format this peer does not run.
    entity.validate().map_err(|_| {
        "`params.content_hash` does not bind its `{type, data}` — a `params` whose hash does \
         not bind is refused at member types (§5.2, §3.4, §1.8)"
            .to_string()
    })
}

/// `system/bounds` — core §3.11's seven fields, each judged against its
/// declared primitive. Every one is `optional: true`, so this judges types and
/// not presence.
fn judge_bounds(v: &ciborium::Value) -> Result<(), String> {
    let map = map_of(v, "bounds")?;
    for name in ["ttl", "budget", "cascade_depth", "chain_depth"] {
        if let Some(x) = get(map, name) {
            if !is_uint(x) {
                return Err(format!(
                    "`bounds.{name}` is not an unsigned integer (§3.11)"
                ));
            }
        }
    }
    for name in ["chain_id", "parent_chain_id"] {
        if let Some(x) = get(map, name) {
            if !is_text(x) {
                return Err(format!("`bounds.{name}` is not a text string (§3.11)"));
            }
        }
    }
    if let Some(x) = get(map, "visited") {
        array_of_paths(x, "bounds.visited")?;
    }
    Ok(())
}

/// `system/delivery-spec` — `uri` required, `operation` optional (§3.11).
fn judge_deliver_to(v: &ciborium::Value) -> Result<(), String> {
    let map = map_of(v, "deliver_to")?;
    match get(map, "uri") {
        Some(u) if is_text(u) => {}
        Some(_) => return Err("`deliver_to.uri` is not a `system/tree/path` (§3.11)".to_string()),
        None => return Err("`deliver_to.uri` is absent — it is required (§3.11)".to_string()),
    }
    if let Some(op) = get(map, "operation") {
        if !is_text(op) {
            return Err("`deliver_to.operation` is not a text string (§3.11)".to_string());
        }
    }
    Ok(())
}

/// ⛔ **§5.2's member-types step over one EXECUTE root.** `None` admits;
/// `Some(message)` is **`400 invalid_request`**, named (§3.3).
///
/// ⚠ **It takes the ROOT ENTITY, not pre-decoded fields**, deliberately: the
/// whole point is to judge members a field decoder silently drops. A caller
/// that handed this `ExecuteFields` would be asking the defect to judge itself.
pub fn member_types_refusal(execute: &Entity) -> Option<String> {
    let value: ciborium::Value = match ciborium::from_reader(execute.data.as_slice()) {
        Ok(v) => v,
        // Not reachable from the wire — the receive boundary refuses bytes that
        // do not decode — but this function is `pub` and fails closed.
        Err(e) => return Some(format!("`execute.data` does not decode: {e}")),
    };
    let map = match value.as_map() {
        Some(m) => m,
        None => return Some("`execute.data` is not a map (§3.2)".to_string()),
    };

    for (k, v) in map {
        // D-9: only the members §3.2 declares. An extension's member is the
        // extension's to judge, and is skipped here.
        let Some(name) = k.as_text() else { continue };
        if !DECLARED.contains(&name) {
            continue;
        }
        let bad = match name {
            "request_id" => {
                if !is_text(v) {
                    Some("`request_id` is not a text string (§3.2)".to_string())
                } else if v.as_text() == Some("") {
                    // ⛔ `request_id: ""` is the value a refusal that read no
                    // `request_id` carries (§3.3, D-8), and it keeps that one
                    // meaning — so a sender MUST NOT write it.
                    Some(
                        "`request_id` is the empty string — §3.2 requires any NON-EMPTY \
                         string, because `\"\"` is what a refusal that read no `request_id` \
                         carries (§3.3) and it keeps that one meaning"
                            .to_string(),
                    )
                } else {
                    None
                }
            }
            "uri" => (!is_text(v)).then(|| {
                "`uri` is not a `system/tree/path` — a path is a text string (§3.2)".to_string()
            }),
            "operation" => (!is_text(v))
                .then(|| "`operation` is not a text string (§3.2, §4.7 step 1a)".to_string()),
            "resource" => judge_resource(v).err(),
            "params" => judge_params(&execute.data).err(),
            "bounds" => judge_bounds(v).err(),
            "deliver_to" => judge_deliver_to(v).err(),
            "author" => (!is_hash(v)).then(|| {
                "`author` is not a `system/hash` — a 33-byte bstr (§3.2, §4.5)".to_string()
            }),
            "capability" => (!is_hash(v)).then(|| {
                "`capability` is not a `system/hash` — a 33-byte bstr (§3.2, §4.5)".to_string()
            }),
            "audience" => (!is_text(v))
                .then(|| "`audience` is not a `system/peer-id` — a text string (§3.2)".to_string()),
            "expires_at" => {
                (!is_uint(v)).then(|| "`expires_at` is not an unsigned integer (§3.2)".to_string())
            }
            _ => None,
        };
        if bad.is_some() {
            return bad;
        }
    }

    // Presence, after type. §3.2 declares three members without `optional:
    // true` besides `params`: `request_id`, `uri` and `operation`.
    //
    // ⚠ **`params` is required too and it is required on a CONNECT EXECUTE as
    // well** — §4.6's `authenticate` carries the `authenticate` entity as its
    // params. A peer that made it optional would admit a connect frame with no
    // declaration at all.
    for required in ["request_id", "uri", "operation", "params"] {
        if get(map, required).is_none() {
            return Some(format!(
                "`{required}` is absent — §3.2 declares it without `optional: true` (§5.2 \
                 member types judges presence)"
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use entity_types::TYPE_EXECUTE;

    fn cbor(v: &ciborium::Value) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(v, &mut out).expect("encode");
        out
    }

    fn text(s: &str) -> ciborium::Value {
        ciborium::Value::Text(s.to_string())
    }

    /// Build an EXECUTE root from `(key, raw value bytes)` pairs.
    ///
    /// ⚠ **Raw value BYTES, not `ciborium::Value`s**, because an entity's `data`
    /// member is a raw CBOR item and `params` has to be splice-encoded exactly
    /// as the wire carries it — the shape that made a `Value`-level
    /// implementation refuse this seat's own keepalive.
    fn exec(entries: &[(&str, Vec<u8>)]) -> Entity {
        let mut data = Vec::new();
        // A definite-length map head. Canonical ECF order is not asserted by
        // this step (the receive boundary owns that), so insertion order is
        // enough to drive it.
        assert!(entries.len() < 24, "fixture: single-byte map head only");
        data.push(0xA0 | entries.len() as u8);
        for (k, v) in entries {
            entity_ecf::encode_cbor_text(&mut data, k);
            data.extend_from_slice(v);
        }
        Entity::new(TYPE_EXECUTE, data).expect("root")
    }

    fn empty_params() -> Vec<u8> {
        let e = Entity::new("primitive/any", vec![0xa0]).expect("params");
        entity_wire::encode_entity(&e)
    }

    /// The well-formed minimum, so every refusal row below is measuring its own
    /// member rather than a fixture that was never admissible.
    fn good() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("uri", cbor(&text("/p/system/tree"))),
            ("params", empty_params()),
            ("operation", cbor(&text("get"))),
            ("request_id", cbor(&text("r-1"))),
        ]
    }

    fn with(key: &'static str, value: Vec<u8>) -> Entity {
        let mut entries: Vec<(&'static str, Vec<u8>)> =
            good().into_iter().filter(|(k, _)| *k != key).collect();
        entries.push((key, value));
        exec(&entries)
    }

    #[test]
    fn the_well_formed_minimum_is_admitted() {
        assert_eq!(
            member_types_refusal(&exec(&good())),
            None,
            "control: without this every row below is satisfied by a step that refuses \
             everything"
        );
    }

    /// ⛔ **`once` left the core at `0.8.3.40`**: on an EXECUTE it is now an
    /// unknown member, MUST-ignore (§2.10) — of any type, and never refused
    /// here. Mutation: `"once"` restored to the declared set → RED.
    #[test]
    fn once_is_an_unknown_member_and_is_ignored_whatever_it_holds() {
        for v in [
            ciborium::Value::Bool(true),
            text("true"),
            ciborium::Value::Integer(1.into()),
        ] {
            assert_eq!(
                member_types_refusal(&with("once", cbor(&v))),
                None,
                "`once` carrying {v:?} is ignored, not judged (0.8.3.40)"
            );
        }
    }

    /// ⛔ **The two STATED MINIMUMS** (§5.2, §3.2): `request_id: ""` and
    /// `targets: []`.
    #[test]
    fn the_two_stated_minimums_are_refused() {
        assert!(
            member_types_refusal(&with("request_id", cbor(&text("")))).is_some(),
            "`request_id: \"\"` is `400 invalid_request`: it is the value a refusal that \
             read no `request_id` carries (§3.3) and keeps that one meaning"
        );
        let empty_targets = cbor(&ciborium::Value::Map(vec![(
            text("targets"),
            ciborium::Value::Array(vec![]),
        )]));
        assert!(
            member_types_refusal(&with("resource", empty_targets)).is_some(),
            "`targets: []` is refused BEFORE authority — it makes `check_resource_scope` \
             vacuous, since it loops over no target and returns true"
        );
    }

    /// ⛔ **`resource` is judged THROUGH to each path** (§5.2's depth rule), and
    /// `resource: {targets: 5}` is the spec's own worked example of what a floor
    /// gets wrong.
    #[test]
    fn resource_is_judged_through_every_type_the_declaration_names() {
        let cases: Vec<(&str, ciborium::Value)> = vec![
            // The worked example: `targets` not a list at all.
            (
                "targets is not a list",
                ciborium::Value::Map(vec![(text("targets"), ciborium::Value::Integer(5.into()))]),
            ),
            // `resource` itself not a map.
            ("resource is not a map", ciborium::Value::Integer(5.into())),
            // A required member of the inner type absent.
            (
                "no targets member",
                ciborium::Value::Map(vec![(
                    text("exclude"),
                    ciborium::Value::Array(vec![text("app/x")]),
                )]),
            ),
            // An ENTRY of the list not a path.
            (
                "a target entry is not text",
                ciborium::Value::Map(vec![(
                    text("targets"),
                    ciborium::Value::Array(vec![ciborium::Value::Integer(5.into())]),
                )]),
            ),
            // ⚠ And the same for `exclude`, whose entries are the same type.
            (
                "an exclude entry is not text",
                ciborium::Value::Map(vec![
                    (text("targets"), ciborium::Value::Array(vec![text("app/x")])),
                    (
                        text("exclude"),
                        ciborium::Value::Array(vec![ciborium::Value::Integer(5.into())]),
                    ),
                ]),
            ),
            (
                "exclude is not a list",
                ciborium::Value::Map(vec![
                    (text("targets"), ciborium::Value::Array(vec![text("app/x")])),
                    (text("exclude"), ciborium::Value::Integer(5.into())),
                ]),
            ),
        ];
        for (why, v) in cases {
            assert!(
                member_types_refusal(&with("resource", cbor(&v))).is_some(),
                "{why}: §5.2 types `resource` down to each path, and this is the \
                 requirement rather than a floor"
            );
        }

        // ⭐ The control: a well-typed `resource`, patterns included, is
        // admitted — member types types a path and never VALIDATES one, so the
        // `invalid_path` arms at the address gate and §6.5 admission stay
        // reachable.
        let ok = ciborium::Value::Map(vec![
            (
                text("targets"),
                ciborium::Value::Array(vec![text("./not-a-path"), text("/*/*")]),
            ),
            (
                text("exclude"),
                ciborium::Value::Array(vec![text("*/leading")]),
            ),
        ]);
        assert_eq!(
            member_types_refusal(&with("resource", cbor(&ok))),
            None,
            "a path that member types ADMITS may still be inadmissible at §6.5 — typing \
             a path checks that it is text, so `./x` reaches resource admission and is \
             `400 invalid_path` THERE"
        );
    }

    /// ⛔ **Each remaining declared member against its declared type.**
    #[test]
    fn every_declared_member_is_judged_against_its_declared_type() {
        let bad: Vec<(&'static str, ciborium::Value)> = vec![
            ("uri", ciborium::Value::Integer(5.into())),
            ("operation", ciborium::Value::Integer(5.into())),
            ("request_id", ciborium::Value::Integer(5.into())),
            // A `system/hash` is a 33-byte bstr — not a map, not a text
            // string, and not a bstr of another width.
            ("author", ciborium::Value::Bytes(vec![0u8; 32])),
            ("author", text("a-peer-id-string")),
            ("capability", ciborium::Value::Bytes(vec![0u8; 8])),
            ("audience", ciborium::Value::Integer(5.into())),
            ("expires_at", text("soon")),
            ("expires_at", ciborium::Value::Integer((-1).into())),
            ("bounds", ciborium::Value::Integer(5.into())),
            ("deliver_to", ciborium::Value::Integer(5.into())),
        ];
        for (member, v) in bad {
            assert!(
                member_types_refusal(&with(member, cbor(&v))).is_some(),
                "`{member}` carrying {v:?} is `400 invalid_request` at member types"
            );
        }

        // `bounds` and `deliver_to` are judged through their own declarations
        // (§3.11), which is what "the same way" means in §5.2's depth rule.
        let bounds_bad = ciborium::Value::Map(vec![(text("ttl"), text("forever"))]);
        assert!(member_types_refusal(&with("bounds", cbor(&bounds_bad))).is_some());
        let bounds_bad = ciborium::Value::Map(vec![(
            text("visited"),
            ciborium::Value::Array(vec![ciborium::Value::Integer(5.into())]),
        )]);
        assert!(member_types_refusal(&with("bounds", cbor(&bounds_bad))).is_some());
        let deliver_no_uri = ciborium::Value::Map(vec![(text("operation"), text("receive"))]);
        assert!(
            member_types_refusal(&with("deliver_to", cbor(&deliver_no_uri))).is_some(),
            "`deliver_to.uri` is required by §3.11, and presence is this step's too"
        );
    }

    /// ⛔ **PRESENCE: the four members §3.2 declares without `optional: true`.**
    #[test]
    fn an_absent_required_member_is_refused_here() {
        for required in ["request_id", "uri", "operation", "params"] {
            let entries: Vec<(&'static str, Vec<u8>)> =
                good().into_iter().filter(|(k, _)| *k != required).collect();
            assert!(
                member_types_refusal(&exec(&entries)).is_some(),
                "`{required}` absent is refused at member types (§5.2 judges presence)"
            );
        }
    }

    /// ⛔ **`params` IS an entity and its `content_hash` BINDS** (§3.4, D-2).
    #[test]
    fn params_must_be_an_entity_whose_hash_binds() {
        // Not an entity at all.
        assert!(member_types_refusal(&with("params", cbor(&text("not an entity")))).is_some());

        // An entity wrapper whose `content_hash` names other content. Built by
        // hand: `encode_entity` would compute a hash that binds.
        let mut forged = Vec::new();
        forged.push(0xA3);
        entity_ecf::encode_cbor_text(&mut forged, "data");
        forged.push(0xa0); // an empty map
        entity_ecf::encode_cbor_text(&mut forged, "type");
        entity_ecf::encode_cbor_text(&mut forged, "primitive/any");
        entity_ecf::encode_cbor_text(&mut forged, "content_hash");
        entity_ecf::encode_cbor_bstr(
            &mut forged,
            &Hash::compute("primitive/any", b"something else").to_bytes(),
        );
        assert!(
            member_types_refusal(&with("params", forged)).is_some(),
            "a `params` whose hash does not bind its `{{type, data}}` is `400 \
             invalid_request` HERE — before the handler, which would otherwise resolve \
             through a false address"
        );

        // ⭐ The control: a `params` carrying a REAL payload, not just the empty
        // map, so the row is not satisfied by `a0` being a special case.
        let payload = Entity::new(
            "app/thing",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("k"),
                entity_ecf::text("v"),
            )])),
        )
        .unwrap();
        assert_eq!(
            member_types_refusal(&with("params", entity_wire::encode_entity(&payload))),
            None
        );
    }

    /// ⛔ **D-9 — AN EXTENSION'S MEMBER IS NOT REFUSED HERE, IN ANY SHAPE.**
    ///
    /// *"A peer MUST NOT refuse an extension's member at core member types:
    /// that would answer one input with a code that differs by which extensions
    /// a peer runs, ahead of the signature, deadline and chain every peer
    /// emits."*
    ///
    /// ⚠ **The shapes are deliberately the ones a core member would be refused
    /// for**, so the row measures the closed list and not the absence of any
    /// check at all.
    #[test]
    fn an_extension_member_is_skipped_whatever_its_shape() {
        for v in [
            ciborium::Value::Integer(5.into()),
            text("anything"),
            ciborium::Value::Array(vec![ciborium::Value::Bool(false)]),
            ciborium::Value::Map(vec![(text("targets"), ciborium::Value::Integer(5.into()))]),
            ciborium::Value::Null,
        ] {
            assert_eq!(
                member_types_refusal(&with("durability", cbor(&v))),
                None,
                "an extension's member is the extension's to judge, where it reads it"
            );
        }
        assert!(
            !DECLARED.contains(&"durability"),
            "fixture precondition: the member driven here is NOT one §3.2 declares — if a \
             future revision declares it, this row needs a different name"
        );
    }
}

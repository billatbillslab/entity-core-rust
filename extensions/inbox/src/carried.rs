//! ⛔ **Carried admission — `EXTENSION-INBOX` §3.2a `[MUST]`** (§9.1 *MUST
//! Implement*; `R-RELAY-TERM-1`, ruled a precondition of the core tag by arch
//! `ROUTING-2026-11-21-u-…` §2, R-21a-2).
//!
//! > *"A carried request deposited in an inbox is executed only here: once, at
//! > its audience, before a deadline its author signed. The deposit, and the
//! > admission record it causes, are authorized by the depositor's `receive`
//! > capability; the carried request's execution by its own capability,
//! > verified as on a direct request."*
//!
//! ⚠ **What stood here was the mailbox.** A `system/inbox/carried` was filed
//! under its `request_id` and answered `200`, and nothing ran — so every row
//! that read the receive's status saw a success. The instrument that saw it
//! was go's `relay_destination_grant`, which asserts the carried put's
//! **binding**.
//!
//! # The split, and why it is here
//!
//! Steps 1–4 answer the **depositor** and deliver nothing — *"they run before
//! the EXECUTE is authenticated as its author's, so nothing they refuse can
//! choose where a delivery goes."* They are this handler's. Step 5 is the
//! dispatcher's own verification of the request, reached through
//! [`HandlerContext::admit_carried`]: **never** a second `verify_request`
//! written here, because a rule restated is a rule that will drift.
//!
//! | step | refusal (to the depositor) |
//! |---|---|
//! | the parts: a wrapper that decodes, an EXECUTE in `included` | `400 invalid_request` |
//! | 1 — the wrapper and the EXECUTE both signed by the EXECUTE's `author` | `401 authentication_failed` |
//! | 1 — the EXECUTE names a `deliver_to` | `400 invalid_request` |
//! | 1 — both `audience`s name this peer | `400 invalid_request` |
//! | 2 — `now ≥ expires_at + S` | `403 request_expired` |
//! | 2 — `expires_at` past now + `carried_horizon_ms` | `400 invalid_request` |
//! | 3 — already in the admission record | `409 duplicate_request_id` |
//! | 4 — the record, kept until `expires_at + S` | — |
//! | 5 — the dispatch, its refusal delivered to `deliver_to` | — (the depositor gets `202`) |
//!
//! ⚠ **The `401` is go's code for an unsigned wrapper and §9.1 names none**
//! (*"a carried entity signed by anyone but the author → refused"*). It is §5.2's
//! signature-step code, defined in §3.3; recorded in `docs/SPEC-AMBIGUITIES.md`.

use std::collections::{BTreeMap, HashMap};

use entity_entity::{Entity, Envelope};
use entity_handler::{
    HandlerContext, HandlerError, HandlerResult, STATUS_ACCEPTED, STATUS_AUTH_FAILED,
    STATUS_BAD_REQUEST, STATUS_CONFLICT, STATUS_INTERNAL_ERROR,
};
use entity_hash::Hash;
use entity_store::{CasError, EmitContext};
use entity_types::{InboxCarriedData, PeerData, TYPE_ENVELOPE, TYPE_EXECUTE, TYPE_INBOX_CARRIED};

use crate::InboxHandler;

/// The carried horizon this inbox applies when it declares none: how far
/// ahead of now a carried request's `expires_at` may lie (§3.2a step 2). The
/// declaration's home is the inbox-relay declaration (`EXTENSION-RELAY` §3.5),
/// which this tree does not yet publish; an implementation's choice until it
/// does — go's value, so the two seats bound a deposit alike.
pub const DEFAULT_CARRIED_HORIZON_MS: u64 = 3_600_000;

/// Is this `receive` payload a carried request — the `system/inbox/carried`
/// entity itself, or the inner envelope a terminal relay delivers with it as
/// root (`EXTENSION-RELAY` §3.1.1)?
pub(crate) fn is_carried(params: &Entity) -> bool {
    params.entity_type == TYPE_INBOX_CARRIED || params.entity_type == TYPE_ENVELOPE
}

fn refuse(status: u32, code: &str, message: &str) -> Result<HandlerResult, HandlerError> {
    Ok(HandlerResult::error(
        status,
        entity_handler::error_entity(code, message),
    ))
}

/// The carried entity and the set its references resolve in. A relay delivers
/// the inner envelope's bytes unaltered (`EXTENSION-RELAY` §3.1.1), whose root
/// is the carried entity; a depositor may also pass the carried entity itself,
/// with the rest in the request's `included`.
///
/// ⚠ **The inner envelope is CONTENT, so its wrapper stays open**
/// (`decode_content_envelope`): closing it is the over-enforcement direction of
/// the ruling that closes the frame's.
fn carried_parts(
    params: &Entity,
    included: &HashMap<Hash, Entity>,
) -> Result<(Entity, BTreeMap<Hash, Entity>), String> {
    if params.entity_type == TYPE_INBOX_CARRIED {
        return Ok((
            params.clone(),
            included.iter().map(|(h, e)| (*h, e.clone())).collect(),
        ));
    }
    let env = entity_wire::decode_content_envelope(&params.data)
        .map_err(|e| format!("the carried inner envelope does not decode: {e}"))?;
    if env.root.entity_type != TYPE_INBOX_CARRIED {
        return Err(format!(
            "the inner envelope's root is {}, not {TYPE_INBOX_CARRIED}",
            env.root.entity_type
        ));
    }
    Ok((env.root, env.included))
}

/// Did `author` sign `target`? `included` first, then the author's invariant
/// pointer at this peer (`entity_handler::signer_signed`, the §3.5 read
/// recipe). `Err` is a read this peer could not do — never *unsigned*.
async fn author_signed(
    handler: &InboxHandler,
    set: &BTreeMap<Hash, Entity>,
    identity: &PeerData,
    author: &Hash,
    target: &Hash,
) -> Result<bool, entity_store::StoreError> {
    let at_pointer = match identity.canonical_peer_id() {
        Some(pid) => {
            entity_handler::load_at_pointer(
                handler.location_index.as_ref(),
                handler.content_store.as_ref(),
                &pid,
                target,
            )
            .await?
        }
        None => None,
    };
    Ok(entity_handler::signer_signed(
        set.values(),
        at_pointer.as_ref(),
        target,
        author,
        identity,
    ))
}

/// The author's `system/peer`, located by its hash — the request's `included`
/// first, then this peer's store. Nothing is SELECTED: the key is the hash
/// (`AGENTS.md`, F160), and an entity whose hash does not bind is no identity.
async fn author_identity(
    handler: &InboxHandler,
    set: &BTreeMap<Hash, Entity>,
    author: &Hash,
) -> Result<Option<PeerData>, entity_store::StoreError> {
    let held = match set.get(author) {
        Some(e) => Some(e.clone()),
        None => handler.content_store.load(author).await?,
    };
    Ok(held
        .filter(|e| e.content_hash == *author && e.validate().is_ok())
        .and_then(|e| PeerData::from_entity(&e).ok()))
}

/// `receive` given a carried request: §3.2a's five steps.
pub(crate) async fn admit(
    handler: &InboxHandler,
    ctx: &HandlerContext,
) -> Result<HandlerResult, HandlerError> {
    let local = handler.local_peer_id.as_str();

    // --- The parts ---
    let (carried, set) = match carried_parts(&ctx.params, &ctx.included) {
        Ok(p) => p,
        Err(why) => return refuse(STATUS_BAD_REQUEST, "invalid_request", &why),
    };
    // ⛔ An entity whose hash does not bind is not the entity its key names:
    // the wrapper, the EXECUTE and every link below are looked up by hash.
    if carried.validate().is_err() || set.iter().any(|(k, e)| *k != e.content_hash) {
        return refuse(
            STATUS_BAD_REQUEST,
            "invalid_request",
            "carried request: an entity's content_hash does not bind it",
        );
    }
    let data = match InboxCarriedData::from_entity(&carried) {
        Ok(d) => d,
        Err(e) => {
            return refuse(
                STATUS_BAD_REQUEST,
                "invalid_request",
                &format!("system/inbox/carried does not decode: {e} (EXTENSION-INBOX §2.4)"),
            )
        }
    };
    let exec = match set.get(&data.request) {
        Some(e) if e.entity_type == TYPE_EXECUTE && e.validate().is_ok() => e.clone(),
        _ => {
            return refuse(
                STATUS_BAD_REQUEST,
                "invalid_request",
                "the carried EXECUTE `request` names is not in included (EXTENSION-INBOX §2.4)",
            )
        }
    };
    let fields = match entity_protocol::decode_execute_fields(&exec.data) {
        Ok(f) => f,
        Err(e) => {
            return refuse(
                STATUS_BAD_REQUEST,
                "invalid_request",
                &format!("the carried EXECUTE does not decode: {e}"),
            )
        }
    };

    // --- Step 1: both signatures by the EXECUTE's author ---
    let Some(author) = fields.author else {
        return refuse(
            STATUS_AUTH_FAILED,
            "authentication_failed",
            "the carried EXECUTE names no `author`, so nothing can sign it as theirs \
             (EXTENSION-INBOX §3.2a step 1)",
        );
    };
    let identity = match author_identity(handler, &set, &author).await {
        Ok(Some(id)) => id,
        Ok(None) => {
            return refuse(
                STATUS_AUTH_FAILED,
                "authentication_failed",
                "the carried EXECUTE's author identity is not in included and not held \
                 here (EXTENSION-INBOX §3.2a step 1)",
            )
        }
        Err(e) => {
            return Ok(entity_handler::store_refusal_result(
                &e,
                "carried admission: the author's identity could not be read",
            ))
        }
    };
    for (target, what) in [
        (carried.content_hash, "system/inbox/carried"),
        (exec.content_hash, "the carried EXECUTE"),
    ] {
        match author_signed(handler, &set, &identity, &author, &target).await {
            Ok(true) => {}
            Ok(false) => {
                return refuse(
                    STATUS_AUTH_FAILED,
                    "authentication_failed",
                    &format!(
                        "{what} carries no signature by the carried EXECUTE's author \
                         (EXTENSION-INBOX §3.2a step 1)"
                    ),
                )
            }
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "carried admission: a signature pointer could not be read",
                ))
            }
        }
    }
    // A place to deliver: present and not null (§2.4 — *"its result has
    // nowhere to go"*).
    if !matches!(entity_wire::cbor_map_field_raw(&exec.data, "deliver_to"), Some(raw) if raw != [0xf6])
    {
        return refuse(
            STATUS_BAD_REQUEST,
            "invalid_request",
            "a carried EXECUTE with no deliver_to: its result has nowhere to go \
             (EXTENSION-INBOX §3.2a step 1)",
        );
    }
    if data.audience != local || fields.audience.as_deref() != Some(local) {
        return refuse(
            STATUS_BAD_REQUEST,
            "invalid_request",
            &format!(
                "carried audience {:?} / EXECUTE audience {:?} is not this peer \
                 (EXTENSION-INBOX §3.2a step 1)",
                data.audience,
                fields.audience.as_deref().unwrap_or("")
            ),
        );
    }

    // --- Step 2: the author's deadline, and the horizon ---
    //
    // ⛔ **`deadline_refusal` is the core's one deadline predicate** — §5.5's
    // `now` and `S`, the same function §5.2's deadline step calls. This
    // `expires_at` is the author's deadline, so its code is `request_expired`
    // and never a capability's lifetime (v5.13).
    let clocks = entity_capability::Clocks::now();
    if let Some((status, code, why)) =
        entity_protocol::carried::deadline_refusal(Some(data.expires_at), &clocks)
    {
        return refuse(status, code, &format!("system/inbox/carried: {why}"));
    }
    if data.expires_at > clocks.f_ms.saturating_add(handler.carried_horizon_ms) {
        return refuse(
            STATUS_BAD_REQUEST,
            "invalid_request",
            &format!(
                "expires_at {} is beyond this inbox's carried_horizon_ms ({}) \
                 (EXTENSION-INBOX §3.2a step 2)",
                data.expires_at, handler.carried_horizon_ms
            ),
        );
    }

    // --- Steps 3–4: at most once, by the admission record ---
    prune_admitted(handler, &clocks).await;
    let record_path = format!(
        "/{local}/{}/{}",
        entity_types::INBOX_ADMITTED_PREFIX,
        carried.content_hash.to_hex()
    );
    if let Err(e) = handler.content_store.put(carried.clone()) {
        return Err(HandlerError::Internal(e.to_string()));
    }
    // ⛔ **Check-and-insert is ONE step** (`compare_and_create`): two deposits
    // of one carried entity racing on two sessions cannot both find the record
    // absent and both execute.
    match handler
        .pipeline
        .compare_and_create_async(&record_path, carried.content_hash, EmitContext::default())
        .await
    {
        Ok(cascade) => {
            if let Some(refused) = entity_handler::write_refusal_result(
                &cascade,
                "carried admission: the admission record",
            ) {
                return Ok(refused);
            }
        }
        Err(CasError::Mismatch(_)) => {
            return refuse(
                STATUS_CONFLICT,
                "duplicate_request_id",
                "this carried request was already admitted (EXTENSION-INBOX §3.2a step 3)",
            )
        }
        Err(CasError::Refused(cascade)) => {
            return Ok(entity_handler::write_refusal_result(
                &cascade,
                "carried admission: the admission record",
            )
            .unwrap_or_else(|| {
                HandlerResult::error(
                    STATUS_INTERNAL_ERROR,
                    entity_handler::error_entity(
                        "internal_error",
                        "carried admission: the admission record was refused",
                    ),
                )
            }))
        }
        Err(CasError::NotFound) => {
            return Err(HandlerError::Internal(
                "carried admission: compare_and_create answered NotFound".into(),
            ))
        }
    }

    // --- Step 5: dispatch as the author's ---
    let Some(admit) = ctx.admit_carried.as_ref() else {
        return refuse(
            STATUS_INTERNAL_ERROR,
            "internal_error",
            "carried admission is not wired: this receive was dispatched without a \
             dispatcher, so the carried request cannot be executed — and is not filed",
        );
    };
    let inner = Envelope {
        root: exec.clone(),
        included: set
            .into_iter()
            .filter(|(h, _)| *h != exec.content_hash && *h != carried.content_hash)
            .collect(),
    };
    let status = admit(inner).await;
    tracing::debug!(
        request_id = %ctx.request_id,
        record = %record_path,
        status,
        "carried admission: dispatched"
    );

    let result = Entity::new(
        "system/inbox/receive-result",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("admitted"),
            entity_ecf::Value::Bool(true),
        )])),
    )
    .map_err(|e| HandlerError::Internal(e.to_string()))?;
    Ok(HandlerResult {
        status: STATUS_ACCEPTED,
        result,
        included: HashMap::new(),
    })
}

/// Drop admission records past `expires_at + S` (§3.2a step 4, *"kept until"*):
/// a request that old is refused at step 2 without one. Best effort — a
/// record that stays is a replay refused `409` instead of `403`, never one
/// admitted twice.
async fn prune_admitted(handler: &InboxHandler, clocks: &entity_capability::Clocks) {
    let prefix = format!(
        "/{}/{}/",
        handler.local_peer_id,
        entity_types::INBOX_ADMITTED_PREFIX
    );
    let Ok(entries) = entity_store::scan_all(handler.location_index.as_ref(), &prefix).await else {
        return;
    };
    for entry in entries {
        let Ok(Some(record)) = handler.content_store.load(&entry.hash).await else {
            continue;
        };
        let Ok(d) = InboxCarriedData::from_entity(&record) else {
            continue;
        };
        if entity_protocol::carried::deadline_refusal(Some(d.expires_at), clocks).is_some() {
            let _ = handler
                .pipeline
                .remove_async(&entry.path, EmitContext::default())
                .await;
        }
    }
}

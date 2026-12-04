//! ⛔ **A signature means what its math says, and the invariant pointer is
//! where you look** (post-`0.8.3.30` C, DRAFT 8; companion DRAFT 8).
//!
//! This module replaces S-10's bind choke point (`signature_bind`). Three
//! rules went with it, and each was answering a real finding while assuming
//! the rule before it: *"a verified binding is never displaced"* (`0.8.3.26`),
//! the slot write rule and its `400 signature_path_conflict` (`0.8.3.30`
//! D-17), and the §6.5 auto-binding of carried signatures. F173 is what that
//! stack produced — P's own signature, relabelled, reached P's pointer first
//! and kept P's genuine copy out of it for good. **C removes the permanence
//! and corrects the read recipe, and F173 has nothing left to act on.**
//!
//! What is here, and every reader and writer reaches it:
//!
//! | rule | function |
//! |---|---|
//! | the bytes verify over the ASKED hash under the EXPECTED signer's key, dispatched from its `key_type` (C items 2, 2a, 7) | [`verifies_under`] |
//! | in `included`, a candidate is a `system/signature` whose `target` and `signer` name what is asked, and nothing else carried is one (C item 2, DRAFT 7) | [`any_signature_verifies`] |
//! | at a pointer, **no field is compared, the type included** (C item 2) | [`pointer_signature_verifies`] |
//! | the whole read recipe: `included` candidates, then the pointer (C item 2; companion §0) | [`signer_signed`] |
//! | the ONE way a signature is stored at a pointer (C item 3c; companion item 6) | [`keep_signature`] |
//!
//! ⚠ **Not found is never *"B did not sign"*.** Each predicate here answers
//! *was B's signature over H found HERE*; whether a miss is a refusal or a
//! fetch is the calling operation's decision.

use entity_entity::Entity;
use entity_hash::{invariant_signature_path, Hash, HASH_ALGORITHM_SHA256};
use entity_store::{
    ContentStore, EmitContext, LocationIndex, Retentions, StoreError, WritePipeline,
};
use entity_types::{PeerData, SignatureData, TYPE_SIGNATURE};

/// The key types this peer verifies (C §2 item 7, DRAFT 6): **only those whose
/// exact verification the specification states** — Ed25519 (RFC 8032 §5.1.7)
/// and Ed448 (§5.2.7). An allocated key type whose verification is not stated
/// (ML-DSA-65), the experimental-test type and any unknown label verify
/// nothing, and a site that must verify under one answers `400
/// unsupported_key_type` (§1.5).
pub fn verifiable_key_type(label: &str) -> Option<entity_crypto::KeyType> {
    match entity_crypto::KeyType::from_label(label) {
        Ok(kt @ (entity_crypto::KeyType::Ed25519 | entity_crypto::KeyType::Ed448)) => Some(kt),
        _ => None,
    }
}

/// ⛔ **C §2 items 2 / 2a — the bytes verify over the ASKED hash under the
/// EXPECTED signer's key.** The key is the expected signer's (the EXECUTE's
/// `author`, a capability's `granter`, the signer an extension names), never a
/// key a signature entity names or carries; the verifier is dispatched from
/// that signer's `key_type`, never from a field of the signature (`algorithm`
/// is gone, C item 7a). Strict per C item 7 — `entity_crypto` holds the exact
/// set.
///
/// ⚠ **The hash is `asked.to_bytes()`** — `varint(format) || digest`, which
/// is what every signer in this tree signs: the format code is inside the
/// signed bytes, so a SHA-256 and a SHA-384 hash of one entity do not share a
/// signature.
pub fn verifies_under(signer: &PeerData, asked: &Hash, signature: &[u8]) -> bool {
    let Some(key_type) = verifiable_key_type(&signer.key_type) else {
        return false;
    };
    entity_crypto::verify_for_key_type(key_type, &signer.public_key, &asked.to_bytes(), signature)
        .is_ok()
}

/// A signature entity **located by its fields** verifies under `signer`: its
/// bytes over its own `target`. Only for a candidate whose `target` and
/// `signer` the caller has ALREADY matched to what it asks (an `included`
/// candidate, a `keep` request, a statement this peer just authored) — there
/// the asked hash and `sig.target` are one value.
pub fn signature_verifies(signer: &PeerData, sig: &SignatureData) -> bool {
    verifies_under(signer, &sig.target, &sig.signature)
}

/// ⛔ **§5.2 `signature_verifies(target, signer_id, signer, included)` — the
/// ONE predicate for `included` `[MUST]`** (F159; C item 2 DRAFT 7).
///
/// A candidate is a `system/signature` whose `target` is `target` and whose
/// `signer` is `signer_id`, **and nothing else carried is one**: a relabel in
/// `included` is a signature filed under the wrong name, not one a reader must
/// find, and a reader that verified every carried signature against every key
/// would disagree with one that filters by the fields — `200` against `403` on
/// one chain — and verify a number of pairs the caller chooses. True when ANY
/// candidate verifies; order-independent, and fail-closed.
///
/// ⚠ **Two decoys, and a test needs both**: one *by another signer* defeats a
/// by-target lookup, one *naming the right signer that does not verify*
/// defeats a by-signer lookup.
pub fn any_signature_verifies<'a, I>(
    entities: I,
    target: &Hash,
    signer_id: &Hash,
    signer: &PeerData,
) -> bool
where
    I: IntoIterator<Item = &'a Entity>,
{
    entity_entity::signatures_by_signer(entities, target, signer_id)
        .into_iter()
        .filter_map(|e| SignatureData::from_entity(e).ok())
        .any(|sig| verifies_under(signer, target, &sig.signature))
}

/// The `signature` bytes of an entity, **whatever its type** — the one member
/// a pointer read uses. `None` when the data is not a map or has no byte-string
/// `signature`: *"an entity there with no `signature` bytes is not B's
/// signature found there"* (C item 2).
pub fn signature_bytes(entity: &Entity) -> Option<Vec<u8>> {
    let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    value.as_map()?.iter().find_map(|(k, v)| {
        (k.as_text() == Some("signature"))
            .then(|| v.as_bytes().cloned())
            .flatten()
    })
}

/// ⛔ **C §2 item 2 — at a pointer, the fields locate nothing and the math
/// judges everything.** The path already names B and H; the entity there is
/// B's signature over H exactly when its `signature` bytes verify over `asked`
/// under B's key. **No field is compared, its `type` included** (DRAFT 7):
/// `target`, `signer` and `type` are outside the signed bytes, so a comparison
/// against them can only refuse a genuine signature (F173's relabel) and can
/// never admit a false one, which the math already refuses.
pub fn pointer_signature_verifies(at_pointer: &Entity, asked: &Hash, signer: &PeerData) -> bool {
    signature_bytes(at_pointer).is_some_and(|bytes| verifies_under(signer, asked, &bytes))
}

/// The entity at `signer_pid`'s invariant pointer for `target`, if both the
/// binding and its entity resolve.
// step 5 deletes: kept for its synchronous callers (`store_kept`,
// `pointer_signed_by_peer_id`, and other crates'); [`load_at_pointer`] is the
// waiting form.
#[allow(clippy::disallowed_methods)]
pub fn entity_at_pointer(
    location_index: &dyn LocationIndex,
    content_store: &dyn ContentStore,
    signer_pid: &str,
    target: &Hash,
) -> Option<Entity> {
    let bound = location_index.get(&invariant_signature_path(signer_pid, target))?;
    content_store.get(&bound)
}

/// [`entity_at_pointer`] as a read that may wait and fail: `Ok(None)` when the
/// pointer is unbound or its entity is not held, **`Err` when either read
/// failed** — which a caller must not answer as *unsigned* (K-41). The same
/// path; the sync form goes when `ContentStore::get` does (PLAN-2026-11-18-a
/// step 5).
pub async fn load_at_pointer(
    location_index: &dyn LocationIndex,
    content_store: &dyn ContentStore,
    signer_pid: &str,
    target: &Hash,
) -> Result<Option<Entity>, entity_store::StoreError> {
    let path = invariant_signature_path(signer_pid, target);
    let Some(bound) = location_index.lookup(&path).await? else {
        return Ok(None);
    };
    content_store.load(&bound).await
}

/// ⛔ **The whole §3.5 read recipe, for a reader that asks *"did B sign H"*.**
/// `included` first, located by `target` and `signer` ([`any_signature_verifies`]),
/// then whatever B's invariant pointer holds, verified with no field compared
/// ([`pointer_signature_verifies`]). `false` is *not found here* — never a
/// finding that B did not sign.
pub fn signer_signed<'a, I>(
    included: I,
    at_pointer: Option<&Entity>,
    target: &Hash,
    signer_id: &Hash,
    signer: &PeerData,
) -> bool
where
    I: IntoIterator<Item = &'a Entity>,
{
    any_signature_verifies(included, target, signer_id, signer)
        || at_pointer.is_some_and(|e| pointer_signature_verifies(e, target, signer))
}

/// The key of the identity a **peer_id** names: derived from the peer_id when
/// it embeds its key (identity form), else the stored `system/peer` that
/// `hint` resolves to — accepted only if it derives `peer_id`. `hint` is a
/// LOOKUP aid (typically the `signer` member of the entity at the pointer):
/// what decides is that the identity derives the peer the path names.
// step 5 deletes: kept for `pointer_signed_by_peer_id` and other crates'
// synchronous callers.
#[allow(clippy::disallowed_methods)]
pub fn identity_for_peer_id(
    peer_id: &str,
    content_store: &dyn ContentStore,
    hint: Option<&Hash>,
) -> Option<PeerData> {
    if let Some((public_key, key_type_byte)) =
        entity_crypto::PeerId::from(peer_id).derive_public_key()
    {
        let key_type = entity_crypto::KeyType::from_byte(key_type_byte).ok()?;
        return Some(PeerData {
            public_key,
            key_type: key_type.label().to_string(),
        });
    }
    let identity = PeerData::from_entity(&content_store.get(hint?)?).ok()?;
    (identity.canonical_peer_id().as_deref() == Some(peer_id)).then_some(identity)
}

/// [`identity_for_peer_id`] as a read that may wait and fail: `Ok(None)` where
/// it answers `None`, **`Err` when the `hint`'s identity is held and could not
/// be read** — never answered as *no identity* (K-41). The same path; the sync
/// form goes when `ContentStore::get` does (PLAN-2026-11-18-a step 5).
pub async fn load_identity_for_peer_id(
    peer_id: &str,
    content_store: &dyn ContentStore,
    hint: Option<&Hash>,
) -> Result<Option<PeerData>, entity_store::StoreError> {
    if let Some((public_key, key_type_byte)) =
        entity_crypto::PeerId::from(peer_id).derive_public_key()
    {
        let Ok(key_type) = entity_crypto::KeyType::from_byte(key_type_byte) else {
            return Ok(None);
        };
        return Ok(Some(PeerData {
            public_key,
            key_type: key_type.label().to_string(),
        }));
    }
    let Some(hint) = hint else {
        return Ok(None);
    };
    let Some(entity) = content_store.load(hint).await? else {
        return Ok(None);
    };
    Ok(PeerData::from_entity(&entity)
        .ok()
        .filter(|identity| identity.canonical_peer_id().as_deref() == Some(peer_id)))
}

/// Did the peer `peer_id` sign `target`, **by what its invariant pointer
/// holds**? The reader that has a peer_id rather than an identity hash (a
/// pinned registry, a declaring destination). No field is compared; the
/// `signer` member is read only as [`identity_for_peer_id`]'s lookup hint for
/// a SHA-256-form peer_id, whose key appears nowhere else.
// step 5: calls a synchronous form (K-63).
#[allow(clippy::disallowed_methods)]
pub fn pointer_signed_by_peer_id(
    location_index: &dyn LocationIndex,
    content_store: &dyn ContentStore,
    peer_id: &str,
    target: &Hash,
) -> bool {
    let Some(at_pointer) = entity_at_pointer(location_index, content_store, peer_id, target) else {
        return false;
    };
    let hint = SignatureData::from_entity(&at_pointer)
        .ok()
        .map(|s| s.signer);
    identity_for_peer_id(peer_id, content_store, hint.as_ref())
        .is_some_and(|identity| pointer_signature_verifies(&at_pointer, target, &identity))
}

/// [`pointer_signed_by_peer_id`] as a read that may wait and fail: **`Err`
/// when the pointer, its entity or the hinted identity could not be read** —
/// which a caller must not answer as *unsigned* (K-41). The same path; the
/// sync form goes when `ContentStore::get` does (PLAN-2026-11-18-a step 5).
pub async fn load_pointer_signed_by_peer_id(
    location_index: &dyn LocationIndex,
    content_store: &dyn ContentStore,
    peer_id: &str,
    target: &Hash,
) -> Result<bool, entity_store::StoreError> {
    let Some(at_pointer) = load_at_pointer(location_index, content_store, peer_id, target).await?
    else {
        return Ok(false);
    };
    let hint = SignatureData::from_entity(&at_pointer)
        .ok()
        .map(|s| s.signer);
    Ok(
        load_identity_for_peer_id(peer_id, content_store, hint.as_ref())
            .await?
            .is_some_and(|identity| pointer_signature_verifies(&at_pointer, target, &identity)),
    )
}

// ---------------------------------------------------------------------------
// system/signature:keep (C §2 item 3c)
// ---------------------------------------------------------------------------

/// The `system/signature/keep-result`: the invariant pointer, and whether this
/// call stored anything (`false` when a signature that verifies was already
/// there).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    pub path: String,
    pub stored: bool,
}

/// `keep`'s refusals, **in the order it checks them** (C item 3c, DRAFT 6).
/// Every check that reads only the request precedes the one that reads the
/// peer's state, so only a caller holding a genuine signature over T learns
/// whether the peer holds T.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeepRefusal {
    /// The request against `keep-request`, `identity` against `system/peer`.
    InvalidParams(String),
    /// `identity` is not the floor identity `signer` names, or the bytes do
    /// not verify.
    SignatureUnverified(String),
    /// The identity's `key_type` is not one this peer verifies (§1.5).
    UnsupportedKeyType(String),
    /// The peer does not hold the entity `target` names.
    TargetNotHeld,
    /// The store refused the write.
    Internal(String),
    /// ⛔ **A read or write the store could not do** (step 4's awaited keep):
    /// the store's own pair, `500 storage_error` / `507 storage_full`. A
    /// failed *is it held* read is this, **never [`Self::TargetNotHeld`]**
    /// (§6.7.6 item 2).
    Storage {
        status: u32,
        code: &'static str,
        message: String,
    },
}

impl KeepRefusal {
    /// The `(status, code)` pair the handler answers.
    pub fn status_code(&self) -> (u32, &'static str) {
        match self {
            KeepRefusal::InvalidParams(_) => (400, "invalid_params"),
            KeepRefusal::SignatureUnverified(_) => (400, "signature_unverified"),
            KeepRefusal::UnsupportedKeyType(_) => (400, "unsupported_key_type"),
            KeepRefusal::TargetNotHeld => (404, "target_not_held"),
            KeepRefusal::Internal(_) => (500, "internal_error"),
            KeepRefusal::Storage { status, code, .. } => (*status, code),
        }
    }

    /// A store failure, with the pair [`crate::store_refusal`] gives it.
    pub fn storage(e: &StoreError, what: &str) -> Self {
        let (status, code) = crate::store_refusal(e);
        KeepRefusal::Storage {
            status,
            code,
            message: format!("{what}: {e}"),
        }
    }

    /// The diagnostic.
    pub fn message(&self) -> String {
        match self {
            KeepRefusal::InvalidParams(m)
            | KeepRefusal::SignatureUnverified(m)
            | KeepRefusal::UnsupportedKeyType(m)
            | KeepRefusal::Internal(m)
            | KeepRefusal::Storage { message: m, .. } => m.clone(),
            KeepRefusal::TargetNotHeld => {
                "this peer does not hold the entity the signature's target names".into()
            }
        }
    }
}

/// ⛔ **`system/signature:keep` — the ONE way a signature is stored at an
/// invariant pointer `[MUST]`** (C §2 item 3c; companion item 6: *"an
/// extension stores a signature at an invariant pointer only through
/// `system/signature:keep`, its own signatures included"*).
///
/// `signature` is a `system/signature` entity; `identity_data` is the
/// `identity` map **exactly as carried** — its members as received and the
/// hash of the `system/peer` entity whose `data` is that map. A decoder that
/// rebuilt the two-member identity would drop a member it does not model and
/// judge a different identity than the one that arrived (DRAFT 7).
///
/// The fields locate: the key is `identity`'s, which must be the floor
/// identity `signer` names, and the pointer is
/// `/{its peer_id}/system/signature/{hex(target)}`. Where the signature came
/// from (an envelope, a fetch, a sync) confers nothing and is not asked:
/// **verification is the whole admission.**
///
/// It stores the signature unless the pointer already holds an entity that
/// verifies there (then `stored: false`), and in both cases stores `identity`,
/// so a later reader can verify a SHA-256-form signer. It never reads the
/// calling request's `included` — a target only that request carries is not
/// held.
///
/// ⚠ **No keeper removes what this stores**: a kept signature lasts while its
/// target is held. The write is the peer's own, under `keep`'s contract; no
/// grant over a `system/signature/` path is involved, for any caller.
// step 5 deletes: a synchronous helper kept for other crates' synchronous callers; the awaited sibling is `keep_signature_async`.
#[allow(clippy::disallowed_methods)]
pub fn keep_signature(
    signature: &Entity,
    identity_data: &[u8],
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    retentions: &Retentions,
) -> Result<Kept, KeepRefusal> {
    keep_signature_via(
        signature,
        identity_data,
        content_store,
        location_index,
        retentions,
        &|path, hash| location_index.set(path, hash),
    )
}

/// [`keep_signature`] with the pointer write supplied by the caller — for a
/// writer whose binds carry an execution context (the published-root
/// publisher tags its own writes so the root tracker skips them). The checks,
/// their order and what is stored are `keep`'s; only the final `set` differs.
pub fn keep_signature_via(
    signature: &Entity,
    identity_data: &[u8],
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    retentions: &Retentions,
    bind: &dyn Fn(&str, Hash),
) -> Result<Kept, KeepRefusal> {
    // 1. The request against `keep-request`, `identity` against `system/peer`.
    let request = parse_keep_request(signature, identity_data)?;
    // 2-4. The identity floor, the key type, the bytes.
    verify_keep_request(&request)?;
    // 5. The peer holds the target — a binding or a declared retention, never
    // content-store presence and never this request's `included`.
    if !entity_store::is_held(location_index, retentions, request.target()) {
        return Err(KeepRefusal::TargetNotHeld);
    }
    store_kept(&request, content_store, location_index, bind)
}

/// A `keep-request` that passed step 1 — the request against
/// `keep-request`, `identity` against `system/peer` — and nothing else yet.
///
/// ⛔ **The steps are public so that `keep`'s two roads are one statement of
/// the rule** (`POST-0.8.3.31-A` DRAFT 2 §2.4). The peer's own `keep` runs
/// them as [`keep_signature_via`]; a REMOTE caller's `keep` interleaves the
/// path checks DRAFT 2 orders between them (`entity_peer::signature_handler`)
/// and calls the same three functions, never a second copy of a check.
pub struct KeepRequest<'a> {
    signature: &'a Entity,
    sig: SignatureData,
    identity: PeerData,
    identity_entity: Entity,
    member_count: usize,
}

impl KeepRequest<'_> {
    /// The hash the signature names.
    pub fn target(&self) -> &Hash {
        &self.sig.target
    }

    /// ⚠ **Asks *is the signer's identity entity the request's author's*** —
    /// §1.5's identity question, not *is this the same peer*. DRAFT 2 §2.3
    /// rule 4: a remote caller keeps only its OWN signature (`signer` = the
    /// EXECUTE's `author`, both identity hashes), which removes key
    /// multiplication per grant.
    pub fn signer_is_the_author(&self, author: &Hash) -> bool {
        self.sig.signer == *author
    }
}

/// `keep`'s step 1: the request against `keep-request`, `identity` against
/// `system/peer` → [`KeepRefusal::InvalidParams`].
pub fn parse_keep_request<'a>(
    signature: &'a Entity,
    identity_data: &[u8],
) -> Result<KeepRequest<'a>, KeepRefusal> {
    if signature.entity_type != TYPE_SIGNATURE {
        return Err(KeepRefusal::InvalidParams(
            "keep-request: `signature` is not a system/signature".into(),
        ));
    }
    let sig = SignatureData::from_entity(signature).map_err(|e| {
        KeepRefusal::InvalidParams(format!("keep-request: `signature` does not decode: {e}"))
    })?;
    if sig.signature.is_empty() {
        return Err(KeepRefusal::InvalidParams(
            "keep-request: `signature` carries no signature bytes".into(),
        ));
    }
    let (identity, member_count) = identity_as_carried(identity_data)?;
    let identity_entity = Entity::new_with_format(
        entity_types::TYPE_PEER,
        identity_data.to_vec(),
        HASH_ALGORITHM_SHA256,
    )
    .map_err(|e| KeepRefusal::InvalidParams(format!("keep-request: `identity`: {e}")))?;
    Ok(KeepRequest {
        signature,
        sig,
        identity,
        identity_entity,
        member_count,
    })
}

/// `keep`'s steps 2-4, which read the request and nothing else.
pub fn verify_keep_request(request: &KeepRequest<'_>) -> Result<(), KeepRefusal> {
    // 2. `identity` is the identity `signer` names, in the floor shape — the
    // hash of the map AS RECEIVED, and exactly `{public_key, key_type}`.
    if request.identity_entity.content_hash != request.sig.signer || request.member_count != 2 {
        return Err(KeepRefusal::SignatureUnverified(
            "`identity` is not the two-member identity the signature's `signer` names".into(),
        ));
    }

    // 3. Its key type is one this peer verifies.
    if verifiable_key_type(&request.identity.key_type).is_none() {
        return Err(KeepRefusal::UnsupportedKeyType(format!(
            "this peer does not verify signatures under key_type {:?}",
            request.identity.key_type
        )));
    }

    // 4. The bytes verify, strictly, over the target the signature names.
    if !signature_verifies(&request.identity, &request.sig) {
        return Err(KeepRefusal::SignatureUnverified(
            "the signature does not verify under the key its signer names, over the target it names"
                .into(),
        ));
    }
    Ok(())
}

/// `keep`'s store, once every check its road owes has passed: the identity,
/// then the signature at its signer's invariant pointer — unless one that
/// verifies is already there (`stored: false`).
// step 5: calls a synchronous form (K-63).
#[allow(clippy::disallowed_methods)]
pub fn store_kept(
    request: &KeepRequest<'_>,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    bind: &dyn Fn(&str, Hash),
) -> Result<Kept, KeepRefusal> {
    let signer_pid = request.identity.canonical_peer_id().ok_or_else(|| {
        KeepRefusal::SignatureUnverified("`identity` derives no canonical peer_id".into())
    })?;
    let target = &request.sig.target;
    let path = invariant_signature_path(&signer_pid, target);

    put_if_absent(content_store, &request.identity_entity)?;
    if entity_at_pointer(location_index, content_store, &signer_pid, target)
        .is_some_and(|e| pointer_signature_verifies(&e, target, &request.identity))
    {
        return Ok(Kept {
            path,
            stored: false,
        });
    }
    put_if_absent(content_store, request.signature)?;
    bind(&path, request.signature.content_hash);
    Ok(Kept { path, stored: true })
}

/// [`keep_signature`] for an in-process keeper holding the signer's identity
/// as an entity rather than as a carried map. The identity is judged as its
/// data — the same bytes a request would carry.
// step 5: calls a synchronous form (K-63).
#[allow(clippy::disallowed_methods)]
pub fn keep_with_identity(
    signature: &Entity,
    identity: &Entity,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    retentions: &Retentions,
) -> Result<Kept, KeepRefusal> {
    if identity.entity_type != entity_types::TYPE_PEER {
        return Err(KeepRefusal::InvalidParams(
            "keep: `identity` is not a system/peer".into(),
        ));
    }
    keep_signature(
        signature,
        &identity.data,
        content_store,
        location_index,
        retentions,
    )
}

/// [`keep_with_identity`] for a keeper that has **already bound** the
/// statement it signs: *held* is then a binding, so no retention is consulted.
///
/// ⛔ **That order is the reversed one** (companion DRAFT 9 item 6: *"a
/// statement is not reachable before it is verifiable … retain, keep, bind,
/// release"*): between the binding and this call a reader sees the statement
/// and not its signature. A keeper of its own statement keeps FIRST with
/// [`keep_ahead`] and a local window, then binds. No production call site
/// remains; `signature_bind_sites.rs`'s
/// `no_keeper_binds_its_statement_before_keeping_it` keeps it that way. Kept
/// for a caller whose statement someone else bound earlier.
pub fn keep_bound_statement(
    signature: &Entity,
    identity: &Entity,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
) -> Result<Kept, KeepRefusal> {
    keep_with_identity(
        signature,
        identity,
        content_store,
        location_index,
        &Retentions::new(),
    )
}

/// Keep `signature` over a statement its writer has stored and **will bind
/// next** (companion DRAFT 8 item 25; go's `KeepAhead`). Bind what is
/// referenced before the reference that makes it reachable, so a reader that
/// sees the statement can always resolve its signature — but `keep` refuses a
/// target that is not held, so the statement is retained until the writer's
/// binding holds it. **The binding is the event that ends the retention**:
/// call [`Retentions::release`] on the returned effect once the statement is
/// bound, or has failed to bind.
// step 5 deletes: a synchronous helper kept for other crates' synchronous callers; the awaited sibling is `keep_ahead_async`.
#[allow(clippy::disallowed_methods)]
pub fn keep_ahead(
    signature: &Entity,
    identity: &Entity,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    retentions: &Retentions,
) -> (Result<Kept, KeepRefusal>, String) {
    keep_ahead_via(
        signature,
        identity,
        content_store,
        location_index,
        retentions,
        &|path, hash| location_index.set(path, hash),
    )
}

/// [`keep_ahead`] with the pointer write supplied by the caller (see
/// [`keep_signature_via`]).
pub fn keep_ahead_via(
    signature: &Entity,
    identity: &Entity,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    retentions: &Retentions,
    bind: &dyn Fn(&str, Hash),
) -> (Result<Kept, KeepRefusal>, String) {
    let sig = match SignatureData::from_entity(signature) {
        Ok(sig) => sig,
        Err(e) => {
            return (
                Err(KeepRefusal::InvalidParams(format!("keep-ahead: {e}"))),
                String::new(),
            )
        }
    };
    let effect = entity_store::effect_at("keep-ahead", &sig.target.to_hex());
    retentions.retain(&effect, sig.target);
    if identity.entity_type != entity_types::TYPE_PEER {
        return (
            Err(KeepRefusal::InvalidParams(
                "keep: `identity` is not a system/peer".into(),
            )),
            effect,
        );
    }
    let kept = keep_signature_via(
        signature,
        &identity.data,
        content_store,
        location_index,
        retentions,
        bind,
    );
    (kept, effect)
}

/// ⛔ **Authority stored for later keeps its chain** (companion DRAFT 8 item
/// 20; core §6.5's second bullet; go's `KeepChain`).
///
/// A handler that stores a capability to wield or present after the request
/// **retains every link** under `effect` — the stored authority that relies on
/// them, named by [`entity_store::effect_at`] — and then keeps, through
/// [`keep_signature`], each link's signature by the signers its granter
/// entitles, with that signer's identity (which `keep` stores; no identity is
/// stored as a separate step). Links are retained first, so each signature's
/// target is held when kept.
///
/// Signatures are located in `included` by their fields (C item 2): a carried
/// signature by anyone the granter does not entitle is not kept. A granter's
/// signature that is not carried is not an error — it may already be kept, or
/// be fetched later. **The event that ends the authority releases `effect`**
/// ([`Retentions::release`]); a link another effect retains stays held.
///
/// ⛔ **Call it BEFORE binding the authority** (companion DRAFT 9 item 6:
/// retain, keep, bind, release), with `effect` the authority's generation
/// from [`Retentions::begin_bound`] — so the binding's commit, and any later
/// write that unbinds or replaces it, ends the retention.
// step 5 deletes: synchronous `pub`, called only from other crates' handlers
// (compute, identity, handler-ops, capability, subscription, continuation).
#[allow(clippy::disallowed_methods)]
pub fn keep_chain(
    chain: &[Entity],
    included: &std::collections::HashMap<Hash, Entity>,
    effect: &str,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    retentions: &Retentions,
) -> Result<(), KeepRefusal> {
    for link in chain {
        put_if_absent(content_store, link)?;
        retentions.retain(effect, link.content_hash);
    }
    for link in chain {
        let Ok(token) = entity_capability::CapabilityToken::from_entity(link) else {
            continue;
        };
        let signers: Vec<Hash> = match &token.granter {
            entity_capability::Granter::Single(h) => vec![*h],
            entity_capability::Granter::Multi(m) => m.signers.clone(),
        };
        for signer in signers {
            let identity = included
                .get(&signer)
                .cloned()
                .or_else(|| content_store.get(&signer));
            let Some(identity) = identity else { continue };
            for candidate in
                entity_entity::signatures_by_signer(included.values(), &link.content_hash, &signer)
            {
                match keep_with_identity(
                    candidate,
                    &identity,
                    content_store,
                    location_index,
                    retentions,
                ) {
                    Ok(_) => break,
                    Err(KeepRefusal::Internal(m)) => return Err(KeepRefusal::Internal(m)),
                    Err(_) => continue,
                }
            }
        }
    }
    Ok(())
}

// -- The awaited keep (PLAN-2026-11-18-a step 4) ----------------------------
//
// ⛔ **The same checks in the same order** — `parse_keep_request`,
// `verify_keep_request`, *held*, then the store — with the two reads that can
// fail waiting and failing (`is_held_async`, `load_at_pointer`) and the
// pointer bound through the awaited write. A failed read is
// `KeepRefusal::Storage`, never *not held* and never *nothing verifies there*.

/// [`keep_signature`], awaited. `ctx` is the bind's execution context (the
/// published-root publisher tags its writes; everyone else passes the
/// default), which replaces the `_via` forms' bind closure.
pub async fn keep_signature_async(
    signature: &Entity,
    identity_data: &[u8],
    content_store: &dyn ContentStore,
    pipeline: &dyn WritePipeline,
    retentions: &Retentions,
    ctx: EmitContext,
) -> Result<Kept, KeepRefusal> {
    let request = parse_keep_request(signature, identity_data)?;
    verify_keep_request(&request)?;
    match entity_store::is_held_async(pipeline, retentions, request.target()).await {
        Ok(true) => {}
        Ok(false) => return Err(KeepRefusal::TargetNotHeld),
        Err(e) => return Err(KeepRefusal::storage(&e, "keep: whether the target is held")),
    }
    store_kept_async(&request, content_store, pipeline, ctx).await
}

/// [`store_kept`], awaited.
pub async fn store_kept_async(
    request: &KeepRequest<'_>,
    content_store: &dyn ContentStore,
    pipeline: &dyn WritePipeline,
    ctx: EmitContext,
) -> Result<Kept, KeepRefusal> {
    let signer_pid = request.identity.canonical_peer_id().ok_or_else(|| {
        KeepRefusal::SignatureUnverified("`identity` derives no canonical peer_id".into())
    })?;
    let target = &request.sig.target;
    let path = invariant_signature_path(&signer_pid, target);

    put_if_absent(content_store, &request.identity_entity)?;
    match load_at_pointer(pipeline, content_store, &signer_pid, target).await {
        Ok(Some(e)) if pointer_signature_verifies(&e, target, &request.identity) => {
            return Ok(Kept {
                path,
                stored: false,
            })
        }
        Ok(_) => {}
        Err(e) => return Err(KeepRefusal::storage(&e, "keep: the pointer")),
    }
    put_if_absent(content_store, request.signature)?;
    let cascade = pipeline
        .set_async(&path, request.signature.content_hash, ctx)
        .await;
    if let Err(e) = crate::refused_as_store_error(&cascade, &path) {
        return Err(KeepRefusal::storage(&e, "keep: the pointer write"));
    }
    Ok(Kept { path, stored: true })
}

/// [`keep_with_identity`], awaited.
pub async fn keep_with_identity_async(
    signature: &Entity,
    identity: &Entity,
    content_store: &dyn ContentStore,
    pipeline: &dyn WritePipeline,
    retentions: &Retentions,
) -> Result<Kept, KeepRefusal> {
    if identity.entity_type != entity_types::TYPE_PEER {
        return Err(KeepRefusal::InvalidParams(
            "keep: `identity` is not a system/peer".into(),
        ));
    }
    keep_signature_async(
        signature,
        &identity.data,
        content_store,
        pipeline,
        retentions,
        EmitContext::default(),
    )
    .await
}

/// [`keep_ahead`], awaited, with the bind's context (see
/// [`keep_signature_async`]).
pub async fn keep_ahead_async(
    signature: &Entity,
    identity: &Entity,
    content_store: &dyn ContentStore,
    pipeline: &dyn WritePipeline,
    retentions: &Retentions,
    ctx: EmitContext,
) -> (Result<Kept, KeepRefusal>, String) {
    let sig = match SignatureData::from_entity(signature) {
        Ok(sig) => sig,
        Err(e) => {
            return (
                Err(KeepRefusal::InvalidParams(format!("keep-ahead: {e}"))),
                String::new(),
            )
        }
    };
    let effect = entity_store::effect_at("keep-ahead", &sig.target.to_hex());
    retentions.retain(&effect, sig.target);
    if identity.entity_type != entity_types::TYPE_PEER {
        return (
            Err(KeepRefusal::InvalidParams(
                "keep: `identity` is not a system/peer".into(),
            )),
            effect,
        );
    }
    let kept = keep_signature_async(
        signature,
        &identity.data,
        content_store,
        pipeline,
        retentions,
        ctx,
    )
    .await;
    (kept, effect)
}

/// [`keep_chain`], awaited: a signer identity that could not be read, and a
/// keep the store could not do, are `Err` — the chain is not kept, and the
/// authority it backs must not be bound as if it were.
pub async fn keep_chain_async(
    chain: &[Entity],
    included: &std::collections::HashMap<Hash, Entity>,
    effect: &str,
    content_store: &dyn ContentStore,
    pipeline: &dyn WritePipeline,
    retentions: &Retentions,
) -> Result<(), KeepRefusal> {
    for link in chain {
        put_if_absent(content_store, link)?;
        retentions.retain(effect, link.content_hash);
    }
    for link in chain {
        let Ok(token) = entity_capability::CapabilityToken::from_entity(link) else {
            continue;
        };
        let signers: Vec<Hash> = match &token.granter {
            entity_capability::Granter::Single(h) => vec![*h],
            entity_capability::Granter::Multi(m) => m.signers.clone(),
        };
        for signer in signers {
            let identity = match included.get(&signer) {
                Some(identity) => identity.clone(),
                None => match content_store.load(&signer).await {
                    Ok(Some(identity)) => identity,
                    Ok(None) => continue,
                    Err(e) => {
                        return Err(KeepRefusal::storage(&e, "keep-chain: a signer identity"))
                    }
                },
            };
            for candidate in
                entity_entity::signatures_by_signer(included.values(), &link.content_hash, &signer)
            {
                match keep_with_identity_async(
                    candidate,
                    &identity,
                    content_store,
                    pipeline,
                    retentions,
                )
                .await
                {
                    Ok(_) => break,
                    Err(refusal @ (KeepRefusal::Internal(_) | KeepRefusal::Storage { .. })) => {
                        return Err(refusal)
                    }
                    Err(_) => continue,
                }
            }
        }
    }
    Ok(())
}

fn put_if_absent(content_store: &dyn ContentStore, entity: &Entity) -> Result<(), KeepRefusal> {
    if content_store.has(&entity.content_hash) {
        // Held. A store that keeps later covers it: a write scope's commit
        // waits for everything queued before it (`entity_store::scope`).
        return Ok(());
    }
    content_store
        .put(entity.clone())
        .map(|_| ())
        .map_err(|e| KeepRefusal::Internal(format!("store {}: {e}", entity.content_hash)))
}

/// `identity` as carried: the decoded `{public_key, key_type}` and the number
/// of members the map ACTUALLY has. Missing or mistyped members are
/// `invalid_params`; an extra member is not a shape failure — the next check
/// refuses it as `signature_unverified`.
fn identity_as_carried(data: &[u8]) -> Result<(PeerData, usize), KeepRefusal> {
    let value: ciborium::Value = ciborium::from_reader(data).map_err(|e| {
        KeepRefusal::InvalidParams(format!("keep-request: `identity` is not CBOR: {e}"))
    })?;
    let map = value.as_map().ok_or_else(|| {
        KeepRefusal::InvalidParams("keep-request: `identity` is not a map".into())
    })?;
    let member = |name: &str| {
        map.iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .map(|(_, v)| v)
    };
    let public_key = member("public_key").and_then(|v| v.as_bytes()).cloned();
    let key_type = member("key_type")
        .and_then(|v| v.as_text())
        .map(str::to_string);
    match (public_key, key_type) {
        (Some(public_key), Some(key_type)) => Ok((
            PeerData {
                public_key,
                key_type,
            },
            map.len(),
        )),
        _ => Err(KeepRefusal::InvalidParams(
            "keep-request: `identity` needs a byte-string `public_key` and a text `key_type`"
                .into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    // Rows build fixtures with the index's synchronous `set` and read it with
    // `get`, storage primitives step 5 keeps.
    #![allow(clippy::disallowed_methods)]
    //! C §6's `keep` rows and the read recipe's, driven at the function every
    //! keeper and the `system/signature` handler call. The wire rows are go's
    //! (`security.signature_keep_*`); these pin the order and the predicates.
    use super::*;
    use entity_crypto::Keypair;
    use entity_store::{MemoryContentStore, MemoryLocationIndex, Unhooked};

    fn sig_entity(signer: Hash, target: Hash, bytes: Vec<u8>) -> Entity {
        SignatureData {
            target,
            signer,
            signature: bytes,
        }
        .to_entity()
        .unwrap()
    }

    struct F {
        cs: MemoryContentStore,
        li: Unhooked,
        r: Retentions,
        kp: Keypair,
        id: Entity,
        pid: String,
        target: Entity,
    }

    fn f() -> F {
        let kp = Keypair::from_seed([33u8; 32]);
        let id = kp.peer_entity().unwrap();
        let pid = kp.peer_id().to_string();
        let target =
            Entity::new("test/statement", entity_ecf::to_ecf(&entity_ecf::text("T"))).unwrap();
        F {
            cs: MemoryContentStore::new(),
            li: Unhooked::new(std::sync::Arc::new(MemoryLocationIndex::new())),
            r: Retentions::new(),
            kp,
            id,
            pid,
            target,
        }
    }

    impl F {
        fn genuine(&self) -> Entity {
            let t = self.target.content_hash;
            sig_entity(
                self.id.content_hash,
                t,
                self.kp.sign(&t.to_bytes()).to_vec(),
            )
        }
        fn hold(&self) {
            self.cs.put(self.target.clone()).unwrap();
            self.li
                .set(&format!("/{}/app/t", self.pid), self.target.content_hash);
        }
        async fn keep(&self, sig: &Entity, identity: &[u8]) -> Result<Kept, KeepRefusal> {
            keep_signature_async(
                sig,
                identity,
                &self.cs,
                &self.li,
                &self.r,
                EmitContext::default(),
            )
            .await
        }
        fn pointer(&self) -> Option<Hash> {
            self.li.get(&invariant_signature_path(
                &self.pid,
                &self.target.content_hash,
            ))
        }
    }

    fn map(pairs: Vec<(&str, entity_ecf::Value)>) -> Vec<u8> {
        entity_ecf::to_ecf(&entity_ecf::Value::Map(
            pairs
                .into_iter()
                .map(|(k, v)| (entity_ecf::text(k), v))
                .collect(),
        ))
    }

    #[tokio::test]
    async fn keep_stores_what_verifies_over_a_held_target_and_the_identity_with_it() {
        let f = f();
        f.hold();
        let sig = f.genuine();
        let kept = f.keep(&sig, &f.id.data).await.unwrap();
        assert!(kept.stored);
        assert_eq!(f.pointer(), Some(sig.content_hash));
        assert!(f.cs.has(&f.id.content_hash), "keep stores the identity");
        // Again: a verifying signature is already there.
        assert!(!f.keep(&sig, &f.id.data).await.unwrap().stored);
    }

    #[tokio::test]
    async fn keep_order_request_shape_then_identity_then_key_type_then_bytes_then_held() {
        let f = f();
        // Nothing held, and every earlier check failing too: each row fails
        // TWO steps and must answer the earlier one.
        let t = f.target.content_hash;
        let s_plus_l_or_junk = sig_entity(f.id.content_hash, t, vec![0x5a; 64]);
        // identity with no key_type → invalid_params, before everything.
        let no_kt = map(vec![(
            "public_key",
            entity_ecf::Value::Bytes(f.kp.public_key_bytes().to_vec()),
        )]);
        assert_eq!(
            f.keep(&s_plus_l_or_junk, &no_kt)
                .await
                .unwrap_err()
                .status_code(),
            (400, "invalid_params")
        );
        // identity that does not hash to signer AND an unsupported key type →
        // signature_unverified (identity before key type).
        let mldsa = map(vec![
            ("key_type", entity_ecf::text("ml-dsa-65")),
            ("public_key", entity_ecf::Value::Bytes(vec![1; 32])),
        ]);
        assert_eq!(
            f.keep(&f.genuine(), &mldsa)
                .await
                .unwrap_err()
                .status_code(),
            (400, "signature_unverified")
        );
        // A junk signature over an UNHELD target → signature_unverified, not
        // 404: the bytes are checked before the peer's state is read.
        assert_eq!(
            f.keep(&s_plus_l_or_junk, &f.id.data)
                .await
                .unwrap_err()
                .status_code(),
            (400, "signature_unverified")
        );
        // A genuine signature over an unheld target → 404.
        assert_eq!(
            f.keep(&f.genuine(), &f.id.data).await.unwrap_err(),
            KeepRefusal::TargetNotHeld
        );
        assert_eq!(f.pointer(), None);
    }

    #[tokio::test]
    async fn an_identity_with_a_third_member_is_not_the_identity_signer_names() {
        let f = f();
        f.hold();
        let three = map(vec![
            ("extra", entity_ecf::text("x")),
            ("key_type", entity_ecf::text("ed25519")),
            (
                "public_key",
                entity_ecf::Value::Bytes(f.kp.public_key_bytes().to_vec()),
            ),
        ]);
        assert_eq!(
            f.keep(&f.genuine(), &three)
                .await
                .unwrap_err()
                .status_code(),
            (400, "signature_unverified")
        );
        // And signer = the hash of THAT three-member map: still refused — the
        // floor shape is two members (judged as carried, not rebuilt).
        let three_id =
            Entity::new_with_format("system/peer", three.clone(), HASH_ALGORITHM_SHA256).unwrap();
        let t = f.target.content_hash;
        let relabelled = sig_entity(three_id.content_hash, t, f.kp.sign(&t.to_bytes()).to_vec());
        assert_eq!(
            f.keep(&relabelled, &three).await.unwrap_err().status_code(),
            (400, "signature_unverified")
        );
        assert_eq!(f.pointer(), None, "nothing is stored");
    }

    #[tokio::test]
    async fn keep_repairs_junk_and_leaves_a_genuine_signature_alone() {
        let f = f();
        f.hold();
        let t = f.target.content_hash;
        let junk = sig_entity(f.id.content_hash, t, vec![0x5a; 64]);
        f.cs.put(junk.clone()).unwrap();
        f.li.set(&invariant_signature_path(&f.pid, &t), junk.content_hash);
        let kept = f.keep(&f.genuine(), &f.id.data).await.unwrap();
        assert!(kept.stored, "junk at the pointer is repaired");
        assert_eq!(f.pointer(), Some(f.genuine().content_hash));
    }

    #[tokio::test]
    async fn held_is_visible_retention_never_content_store_presence() {
        let f = f();
        // In the content store, bound nowhere, retained by nothing → not held.
        f.cs.put(f.target.clone()).unwrap();
        assert_eq!(
            f.keep(&f.genuine(), &f.id.data).await.unwrap_err(),
            KeepRefusal::TargetNotHeld
        );
        // Retained by a declared effect → held.
        f.r.retain("compute/install:/p", f.target.content_hash);
        assert!(f.keep(&f.genuine(), &f.id.data).await.unwrap().stored);
        // The effect ends → not held again (the signature stays; nothing
        // removes a kept signature at a keeper's request).
        f.r.release("compute/install:/p");
        assert_eq!(
            f.keep(&f.genuine(), &f.id.data).await.unwrap_err(),
            KeepRefusal::TargetNotHeld
        );
    }

    #[test]
    fn a_relabel_at_the_pointer_is_the_signers_signature_and_in_included_it_is_not_found() {
        let f = f();
        let t = f.target.content_hash;
        let bytes = f.kp.sign(&t.to_bytes()).to_vec();
        let other = Hash::compute("system/peer", b"someone else");
        let relabel = sig_entity(other, t, bytes.clone());
        let signer = PeerData::from_entity(&f.id).unwrap();
        // At the pointer no field is compared: it IS the signer's signature.
        assert!(pointer_signature_verifies(&relabel, &t, &signer));
        // Even under another type — the type is not compared either.
        let retyped = Entity::new("app/anything", relabel.data.clone()).unwrap();
        assert!(pointer_signature_verifies(&retyped, &t, &signer));
        // In `included` it is located by its fields, so it is not found.
        assert!(!any_signature_verifies(
            [&relabel],
            &t,
            &f.id.content_hash,
            &signer
        ));
        // Control: the honest copy carried is found.
        assert!(any_signature_verifies(
            [&f.genuine()],
            &t,
            &f.id.content_hash,
            &signer
        ));
        // F178: the signer's genuine signature over ANOTHER hash, at the
        // pointer for T, is not its signature over T.
        let x = Hash::compute("test/other", b"X");
        let over_x = sig_entity(f.id.content_hash, t, f.kp.sign(&x.to_bytes()).to_vec());
        assert!(!pointer_signature_verifies(&over_x, &t, &signer));
    }

    #[test]
    fn a_key_type_without_stated_verification_verifies_nothing() {
        assert!(verifiable_key_type("ed25519").is_some());
        assert!(verifiable_key_type("ed448").is_some());
        assert!(verifiable_key_type("ml-dsa-65").is_none());
        assert!(verifiable_key_type("experimental-test").is_none());
    }

    // -- The awaited keep (step 4) -------------------------------------------

    /// ⛔ **The awaited keep answers what the synchronous one answers on a
    /// readable store, and a failed *is it held* read is the store's pair,
    /// never `404 target_not_held`** (§6.7.6 item 2).
    #[tokio::test]
    async fn the_awaited_keep_keeps_as_keep_does_and_an_unreadable_index_is_a_storage_error() {
        let f = f();
        let pipeline =
            entity_store::Unhooked::over(std::sync::Arc::new(MemoryLocationIndex::new()));
        f.cs.put(f.target.clone()).unwrap();
        #[allow(clippy::disallowed_methods)]
        pipeline.set(&format!("/{}/app/t", f.pid), f.target.content_hash);
        let sig = f.genuine();
        let keep = || {
            keep_signature_async(
                &sig,
                &f.id.data,
                &f.cs,
                &*pipeline,
                &f.r,
                EmitContext::default(),
            )
        };
        let kept = keep().await.unwrap();
        assert!(kept.stored);
        assert_eq!(
            pipeline
                .lookup(&invariant_signature_path(&f.pid, &f.target.content_hash))
                .await
                .unwrap(),
            Some(sig.content_hash)
        );
        assert!(
            !keep().await.unwrap().stored,
            "already there, as keep answers"
        );

        let unreadable = entity_store::Unhooked::over(std::sync::Arc::new(
            entity_store::testing::UnreadableUnder::new(""),
        ));
        let refused = keep_signature_async(
            &sig,
            &f.id.data,
            &f.cs,
            &*unreadable,
            &f.r,
            EmitContext::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(refused.status_code(), (500, "storage_error"));
    }

    /// ⛔ **A marker that could not be confirmed absent is not written as if
    /// it were, and not reported as written** (S-7: a revocation with no
    /// marker revoked nothing).
    #[tokio::test]
    async fn an_awaited_marker_write_over_an_unreadable_index_is_an_error_not_done() {
        let cs = MemoryContentStore::new();
        let token = Hash::compute("test", b"token");
        let by = Hash::compute("test", b"by");
        let pid = Keypair::from_seed([33u8; 32]).peer_id().to_string();
        let readable =
            entity_store::Unhooked::over(std::sync::Arc::new(MemoryLocationIndex::new()));
        crate::write_revocation_marker_async(&pid, &token, by, None, 1, &cs, &*readable)
            .await
            .unwrap();
        let path = entity_hash::revocation_marker_path(&pid, &token);
        let first = readable.lookup(&path).await.unwrap();
        assert!(first.is_some());
        crate::write_revocation_marker_async(&pid, &token, by, None, 2, &cs, &*readable)
            .await
            .unwrap();
        assert_eq!(readable.lookup(&path).await.unwrap(), first, "idempotent");

        let unreadable = entity_store::Unhooked::over(std::sync::Arc::new(
            entity_store::testing::UnreadableUnder::new(""),
        ));
        assert!(
            crate::write_revocation_marker_async(&pid, &token, by, None, 1, &cs, &*unreadable)
                .await
                .is_err()
        );
        assert!(
            crate::holds_issuance_record_async(&pid, &token, &*unreadable)
                .await
                .is_err(),
            "could not say, never not held"
        );
    }
}

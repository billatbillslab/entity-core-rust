//! Request verification (§5.2).

use std::collections::BTreeMap;
// **`web_time`, not `std::time`** (AGENTS.md). `std::time::SystemTime::now()`
// panics outright on `wasm32-unknown-unknown` — "time not implemented on this
// platform" — and both call sites below are on the request-verification path,
// which every peer runs on every inbound request. In a browser that panic kills
// the dispatch task: no response is ever written and the caller waits out its
// full timeout with nothing logged on either side.
//
// It stayed invisible because a browser peer runs no listener, so inbound
// dispatch had never executed in wasm at all until the §7.4.1 responder path
// (`f00170c`) let a handshake complete. Note the `.unwrap_or_default()` below
// guards `duration_since`, not `now()`, so it never caught this.
//
// `web_time` re-exports the std types on native targets, so this is a no-op
// off-wasm.

use entity_capability::{CapabilityToken, Granter};
use entity_crypto::KeyType;
use entity_entity::{Entity, Envelope};
use entity_hash::{invariant_signature_path, Hash};
use entity_types::{PeerData, TYPE_CAP_TOKEN, TYPE_PEER};
use thiserror::Error;

use crate::ProtocolError;

/// Max capability chain depth (§5.5).
pub const MAX_CHAIN_DEPTH: u64 = 64;

// ⛔ **`peer_data_sig_ok` AND `verify_peer_data_sig` ARE DELETED, AND THEIR
// ABSENCE IS AN ENFORCEMENT POINT** (F159, `0.8.3.29`).
//
// They were *"verify THIS signature against this signer's key"* — one
// skipping on failure, one propagating a typed error — and between them they
// served every named-signer check in this file: the request's own signature,
// each single-sig chain link, each multi-sig constituent, the writer check.
// Under F159 none of those questions can be asked about a single signature any
// more, so both helpers lost their last caller the moment the four sites moved
// to `entity_handler::any_signature_verifies`.
//
// ⭐ **Keeping either one would be keeping the loaded gun on the table.** A
// `fn(&PeerData, &[u8], &[u8]) -> bool` in the chain verifier's own module is
// what a future site reaches for, and the call looks correct at every call
// site — that is the whole reason F159 survived four revisions of review in
// three implementations. The one-signature primitive still exists where it
// belongs: `entity_handler::signature_verifies`, beside the bind choke point,
// documented as *not* the rule a verifier applies.

/// Verified request data extracted during verification.
#[derive(Debug)]
pub struct VerifiedRequest {
    pub author_hash: Hash,
    pub capability_hash: Hash,
    /// Decoded capability token for permission checking in dispatch.
    pub capability: CapabilityToken,
    pub request_id: String,
    pub uri: String,
    pub operation: String,
    // ⛔ **`case_b_revoke` is DELETED — revision 12 withdrew S-7 case (b).**
    // There is no longer a verdict a dispatcher must read to know that scope was
    // already established by a chain predicate: `revoke` is authorized by an
    // ordinary capability, like every other operation.
}

/// ⛔ **Who "this peer" is, in BOTH spellings §5.5 needs `[MUST]`.**
///
/// A single-granter root is rooted here when the granter's `system/peer`
/// derives this peer's **`peer_id`**; a multi-granter root is valid here when
/// its `audience` **hash** equals this peer's `system/peer` **content hash**
/// (M6, rev 6). The two are different values and neither derives the other, so
/// a verifier that carries only one of them has to approximate the other.
///
/// ⚠ **The approximation that was available is unsound across seats.**
/// Resolving `audience` through `included` and comparing the derived `peer_id`
/// accepts a `system/peer` whose stored `peer_id` **field** disagrees with its
/// own key, where a hash compare refuses it: same bytes, two verdicts, which is
/// the cross-peer divergence [ADR-0012] exists to prevent — and it reads as
/// correct from inside this tree, because nothing here can see the other seat.
/// So the identity hash is **carried**, not derived.
///
/// ⚠ **The two IDENTITY fields are bare, never `Option`: a required value that
/// can be `None` is an omission that is both representable and invisible
/// (`hello.timestamp`).** `signature_for` is a third field and it IS an
/// `Option`, deliberately — it is not an identity, it is a *capability of the
/// caller*, and `None` means **`included`-only**, which is the correct and
/// complete behaviour for every caller with no store in hand. The rule is
/// "match what the value actually is", not "no `Option`s here".
#[derive(Clone, Copy)]
pub struct LocalPeer<'a> {
    pub peer_id: &'a str,
    /// The content hash of **this peer's own `system/peer` entity**.
    pub identity: Hash,
    /// ⛔ **`(target, signer) → signature`, through the §3.5 INVARIANT POINTER
    /// — for STORED authority only** (§6.8 row 2: `crate::standing`, which
    /// verifies what was persisted). ⛔ **A request's verification never
    /// supplies it** (`-41-B` G7 DRAFT 5/7): its signatures are read from its
    /// `included` *"and from nowhere else"*, this peer's own co-signature
    /// included, and a kept co-signature counted here answered `200` on go's
    /// `multisig_signature_kept_at_responder_not_carried_403`. F159
    /// (`0.8.3.29`) had required the pointer on the request path; G7 withdrew it.
    ///
    /// `None` is **`included`-only**, the request path's and every caller's
    /// with no persisted authority in hand.
    pub signature_for: Option<&'a SignatureFromPointer<'a>>,
    /// ⛔ **-K §5.5: whether root trust owes this peer's issuance record**
    /// (post-`0.8.3.33`). Required at construction, never defaulted: a record
    /// check that a constructor could omit is a root-trust step that is both
    /// representable-as-absent and invisible (`hello.timestamp`). The record
    /// itself is read later, as its own step ([`IssuanceStep`]).
    pub issued: Issuance,
}

/// ⛔ **Whose issuance record a chain's root is checked against** (-K §5.5).
///
/// > *"A root the local peer signed is honored only while the local peer holds
/// > its issuance record of it (§5.1). The record is checked as its own step,
/// > after revocation of every link (§6.5): with no record, `403
/// > capability_denied`. … Where root trust is relaxed (the presented-authority
/// > arm, §1.4), the check of the record is relaxed with it."*
///
/// ⛔ **The record is NOT read at the chain step** (-K DRAFT 3 §3.3; keystone
/// F277–F279). The chain step only names the root whose record is owed — an
/// [`IssuanceStep`] — and the caller discharges it after validity and
/// revocation, so no earlier step's code depends on record state, and a record
/// read that fails is never seen by a request an earlier step refuses
/// (Amendment 5). DRAFT 2's `marked` pin is deleted with the reason it existed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Issuance {
    /// The frame peer IS this peer: a root it signed (single-sig, or a
    /// multi-granter it co-signed) owes this peer's record, as its own step.
    Records,
    /// The frame peer is ANOTHER peer — the presented-authority arm (§1.4
    /// PD-2, narrowed by `-I`), which verifies a credential the target minted
    /// in the target's frame. The record is the target's, and the target
    /// checks it on arrival. ⛔ One production site; `issuance_record_sites.rs`.
    TheFramePeers,
}

impl Issuance {
    /// The record step a root rooted in this frame owes: `root` under
    /// `Records`, nothing under `TheFramePeers`.
    fn owed(self, root: Hash) -> IssuanceStep {
        match self {
            Issuance::Records => IssuanceStep { root: Some(root) },
            Issuance::TheFramePeers => IssuanceStep { root: None },
        }
    }
}

/// ⛔ **-K §6.5's issuance-record step, owed by a verified chain and run AFTER
/// revocation of every link `[MUST]`** (DRAFT 3).
///
/// The pinned order: *"… → revocation of every link (`403 capability_revoked`)
/// → **the issuance record** (`403 capability_denied`) → the handler's grant"*.
/// A chain step that verified a root this peer signed returns one of these
/// naming the root; [`Self::discharge_record`] reads the record. ⚠ **Dropping
/// one is the record check switched off** — the type is `#[must_use]`, and the
/// production sites that discharge it are a closed set
/// (`core/handler/tests/issuance_record_sites.rs`).
#[must_use = "an IssuanceStep that is never discharged means the root's issuance record was \
              never checked: discharge it AFTER validity and revocation (-K DRAFT 3 §6.5)"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuanceStep {
    root: Option<Hash>,
}

impl IssuanceStep {
    /// The root whose record this step reads, or `None` where root trust is
    /// relaxed (the presented-authority arm) and no record is owed here.
    pub fn root(&self) -> Option<Hash> {
        self.root
    }

    /// Read the record (§5.5 `holds_issuance_record`, through
    /// [`RevocationView::holds_issuance_record`]): none is
    /// [`ProtocolError::NoIssuanceRecord`] (`403 capability_denied`). Call it
    /// **after** validity and revocation have answered.
    pub fn discharge_record<V: RevocationView + ?Sized>(
        self,
        view: &V,
    ) -> Result<(), ProtocolError> {
        match self.root {
            Some(root) if !view.holds_issuance_record(&root) => {
                Err(ProtocolError::NoIssuanceRecord)
            }
            _ => Ok(()),
        }
    }
}

/// `(target, signer) → the signature entity`, resolved however the caller can —
/// in practice the §3.5 invariant pointer under the signer's own namespace.
pub type SignatureFromPointer<'a> = dyn Fn(&Hash, &Hash) -> Option<Entity> + Send + Sync + 'a;

// `Debug` by hand: the closure is not printable, and `LocalPeer` appears in
// diagnostics often enough that losing the derive would cost more than the ten
// lines. The lookup prints as present/absent, which is the only thing about it
// a log line ever wants.
impl std::fmt::Debug for LocalPeer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalPeer")
            .field("peer_id", &self.peer_id)
            .field("identity", &self.identity)
            .field("signature_for", &self.signature_for.is_some())
            .field(
                "issued",
                &match self.issued {
                    Issuance::Records => "records",
                    Issuance::TheFramePeers => "the frame peer's",
                },
            )
            .finish()
    }
}

impl<'a> LocalPeer<'a> {
    pub fn new(peer_id: &'a str, identity: Hash, issued: Issuance) -> Self {
        Self {
            peer_id,
            identity,
            signature_for: None,
            issued,
        }
    }

    /// Carry the §3.5 pointer lookup — **stored authority only** (see the
    /// field): never on a request's verification (`-41-B` G7).
    pub fn with_signature_lookup(mut self, f: &'a SignatureFromPointer<'a>) -> Self {
        self.signature_for = Some(f);
        self
    }
}

/// Verify an EXECUTE request's integrity (§5.2).
///
/// Checks: content hash, signature, author identity, capability chain.
/// Does NOT check permission (that requires handler resolution first).
///
/// ⚠ **The chain step alone**: validity, revocation and -K's issuance record
/// all follow scope in §6.5's order, so none of them runs here. A caller that
/// wants them wants [`verify_request_with_ctx`] (no scope step) or
/// [`verify_request_staged`] (a dispatcher with one).
#[tracing::instrument(level = "debug", skip_all, fields(included = envelope.included.len()))]
pub fn verify_request(
    envelope: &Envelope,
    local: &LocalPeer<'_>,
) -> Result<VerifiedRequest, ProtocolError> {
    verify_request_judging(envelope, local, None).map(|(verified, _chain_only)| verified)
}

/// [`verify_request`] with the author's-deadline step at §5.2's position
/// (F110). `deadline` is `None` for every caller that does not judge one — see
/// [`VerifyContext::author_deadline`].
pub fn verify_request_judging(
    envelope: &Envelope,
    local: &LocalPeer<'_>,
    deadline: Option<&entity_capability::Clocks>,
) -> Result<(VerifiedRequest, IssuanceStep), ProtocolError> {
    let execute = &envelope.root;

    // 1. V7 §1.2 v7.66 format-code dispatch precedes hash validation.
    //    An unsupported `content_hash_format` byte at this boundary
    //    surfaces as `400 unsupported_content_hash_format` (per §4.7
    //    normative status table) rather than masquerading as
    //    `HashMismatch` (which would mis-signal as a presentation error
    //    when the impl simply doesn't speak the format). The check fires
    //    on the EXECUTE root and on every `envelope.included` entity
    //    BEFORE their per-entity hash recompute (validate()).
    if !execute.content_hash.is_supported_format() {
        return Err(ProtocolError::UnsupportedContentHashFormat(
            execute.content_hash.algorithm,
        ));
    }
    for entity in envelope.included.values() {
        if !entity.content_hash.is_supported_format() {
            return Err(ProtocolError::UnsupportedContentHashFormat(
                entity.content_hash.algorithm,
            ));
        }
    }

    // 2. Validate content hash on the EXECUTE root.
    execute
        .validate()
        .map_err(|_| ProtocolError::HashMismatch)?;

    // 2b. Validate content hash on every envelope.included entity.
    //
    // PROPOSAL-CROSS-IMPL-STANDARDIZATION-CATCHUP §4 / `ENTITY-CBOR-ENCODING`
    // §5.4 (Entity Fidelity — the canonical home of this contract; the
    // MACHINE-SPEC §1.8 this used to cite is a RETIRED document, arch Q-2):
    // an entity's claimed hash MUST be verified before trust. Prior to this
    // pass only the root was checked; included caps, identities, signatures,
    // and chain entities reached downstream consumers with their claimed
    // hashes unverified — a forgery surface where a peer could substitute
    // an entity for a known hash via envelope manipulation (downstream
    // hash-keyed lookups like `included[h]` would index the substitute under
    // h, even though h ≠ recomputed(substitute.bytes)).
    //
    // ⛔ **That paragraph describes TWO checks and this loop used to run ONE.**
    // `validate()` answers *"is this entity self-consistent?"* — it recomputes
    // `Hash::compute(type, data)` and compares it to the entity's **own**
    // `content_hash` field. The sentence above is about something else: the
    // **map key**, which is the address every downstream lookup uses
    // (`included.get(&fields.granter)`, `.get(&fields.grantee)`,
    // `collect_authority_chain`'s resolver). Iterating `.values()` throws the
    // key away, so a **self-consistent entity filed under a foreign hash**
    // passed the guard written to stop exactly that — the comment named the
    // attack and the code checked the other half of it.
    //
    // Measured, not reasoned (`core/protocol/tests/included_key_binding.rs`):
    // file the attacker's own `system/peer` entity under a victim's identity
    // hash and `verify_capability_chain` returns `Ok(())` on a delegation the
    // victim never signed. The attacker needs **no key and no identity entity
    // of the victim's** — only the victim's identity *hash*, which is the
    // public `grantee` field of any capability the victim presents. Every
    // per-link check passes on its own terms: `sig.signer == cap.granter`, the
    // resolved entity is a `system/peer`, and `verify_peer_data_sig` verifies
    // the attacker's signature against the attacker's key, because that is the
    // key it just looked up under the victim's hash. So an observer of any
    // chain could mint a leaf off it, up to the parent's own scope.
    //
    // The invariant is a property of the map, not of a code path: **in a
    // content-addressed map the key IS the hash of the value** — see
    // [`verify_included_key_binding`]. Three sites enforce it, and the
    // mutations were run PER SITE rather than per behaviour:
    //
    // | site | mutation reddens |
    // |---|---|
    // | `entity_wire::decode_envelope` (the constructor, wire bytes) | the decoder row |
    // | `verify_capability_chain` (the `pub fn` returning the verdict) | the forgery row |
    // | **this call** | **nothing** |
    //
    // ⚠ **This call is defence in depth and is recorded as such rather than
    // described as a guard.** Every path that reaches it goes through the
    // decoder first and the chain verifier after, so no row in the suite can
    // redden on it alone. What it covers that neither of those does is the
    // **non-chain** hash-keyed lookups on an `Envelope` built in-process rather
    // than decoded: `ctx.included` outlives this function and handlers address
    // it by hash (`handle_diff`'s `included.get(&base_hash)`,
    // `authorize_path`'s granter resolution), and `verify_capability_chain`
    // does not run at all on an EXECUTE carrying no capability. That property
    // is real and is currently **unmeasured**; do not read the green suite as
    // evidence for it.
    for entity in envelope.included.values() {
        entity.validate().map_err(|_| ProtocolError::HashMismatch)?;
    }
    verify_included_key_binding(&envelope.included)?;

    // 2. Extract author and capability hashes from execute data
    let execute_data = decode_execute_fields(&execute.data)?;

    // ⛔ **`-41-B` G4: an `author` or `capability` under a format this peer
    // does not run is refused NAMED, `400 unsupported_content_hash_format`, at
    // the step that resolves it** — `author` here, at the signature step;
    // `capability` at the chain step, below the signature and the deadline.
    // `decode_execute_fields` reads such a hash as absent, which was `401
    // missing author` (G4's reading (c), a lookup and a miss) — §1.2 forbids
    // reading an unrun format as a miss. Member types passed it: it decodes.
    let author_hash = match (
        execute_data.author,
        unrun_hash_format_of(&execute.data, "author"),
    ) {
        (Some(h), _) => h,
        (None, Some(code)) => return Err(ProtocolError::UnsupportedContentHashFormat(code)),
        (None, None) => return Err(ProtocolError::AuthenticationFailed("missing author")),
    };
    let capability_unrun = unrun_hash_format_of(&execute.data, "capability");
    let capability_hash = match (execute_data.capability, capability_unrun) {
        (Some(h), _) => Some(h),
        (None, Some(_)) => None,
        (None, None) => return Err(ProtocolError::MissingCapability),
    };

    // 3. Find and verify signature. §5.2 step-2 is authentication (401),
    //    distinct from the step-3+ capability-chain signature checks (403).
    //
    // ⛔ **ANY signature over the root BY THE AUTHOR that verifies suffices
    // `[MUST]`** (F159 / D-5, `0.8.3.29`): *"other signatures over the root
    // are ignored. First-match would let a third party deny an honest request
    // on a channel that is not secure by adding any signature over its root,
    // and no guarantee rests on the channel (§4.0)."*
    //
    // ⚠ **The identity is resolved BEFORE the signature now, and the order is
    // forced rather than chosen.** The predicate needs the author's key to
    // answer at all, so *"is there a signature"* and *"does it verify"* stop
    // being separable questions — which is the point: a signature by someone
    // else is no longer an input that can produce any answer.
    //
    // The two refusals that remain are both `401`: an author we cannot resolve
    // or type, and no verifying signature by that author. `400` stays for an
    // unallocated `key_type` — malformed, not unauthenticated.
    let author_entity =
        envelope
            .find_included(&author_hash)
            .ok_or(ProtocolError::AuthenticationFailed(
                "author identity not in included",
            ))?;

    if author_entity.entity_type != TYPE_PEER {
        return Err(ProtocolError::Invalid("author is not system/peer".into()));
    }

    let author_identity =
        PeerData::from_entity(author_entity).map_err(|e| ProtocolError::Invalid(e.to_string()))?;

    // ⚠ **An unallocated `key_type` keeps its `400`, and it is checked here
    // rather than inferred from the predicate's `false`.**
    // `any_signature_verifies` answers one bit, so an unverifiable key type
    // and a forged signature would collapse into one `401` — where
    // `verify_peer_data_sig` separated them (`Invalid` → `400`,
    // `InvalidSignature` → the `401` mapping below). The predicate is
    // fail-closed either way; this keeps the two remedies apart, which is the
    // same rule F159 itself turns on.
    KeyType::from_label(&author_identity.key_type)
        .map_err(|e| ProtocolError::Invalid(e.to_string()))?;

    if !entity_handler::any_signature_verifies(
        envelope.included.values(),
        &execute.content_hash,
        &author_hash,
        &author_identity,
    ) {
        return Err(ProtocolError::AuthenticationFailed(
            "no signature over the request's root by its author verifies (§5.2 step 2)",
        ));
    }

    // ── §5.2, THE AUTHOR'S DEADLINE — after the signature, before the chain ──
    //
    // ⛔ **The position is the rule `[MUST]`** (carried-request DRAFT 3 §3,
    // F110; go and keystone's spike placed two steps differently before it was
    // ruled). Judged by §5.5's one validity predicate, whatever carried the
    // request.
    //
    // ⚠ **A row that proves the check RUNS does not prove where it runs**, so
    // the gate for this is a pair of two-dimension inputs: expired + forged is
    // `401`, and expired + outside its capability is `403 request_expired`.
    // Those are go's `session_order_*` rows.
    if let Some(clocks) = deadline {
        let fields = decode_execute_fields(&execute.data)?;
        if let Some((_status, _code, message)) =
            crate::carried::deadline_refusal(fields.expires_at, clocks)
        {
            return Err(ProtocolError::RequestExpired(message));
        }
    }

    // ⛔ **S-7 CASE (b) IS DELETED — revision 12 withdrew it, with its
    // carriage** (`entity-core-protocol` `d46f852`). Revision 14 §0.4 gives the
    // reason in full: *"A record at the root peer caused by a party holding no
    // token there is a record nothing bounds: a delegator can mint any number
    // of links offline and revoke each, and the root peer cannot tell which of
    // them will ever be presented. A delegator protects itself with
    // `expires_at` on what it delegates (S-8) and with renewal (S-6); or the
    // root peer's operator grants it revoke authority."*
    //
    // So `revoke` is authorized as landed and nothing else: a token covering
    // `system/capability:revoke` on the target, whose `resources` cover the
    // marker path it writes (S-7, revision 13's F94). There is no
    // self-certifying arm, no `CaseBVerdict`, and no `normalize` remapping of
    // case (a)'s code.
    //
    // ⚠ **The ordering lesson outlives the feature and is why this comment
    // stays.** Case (b) had to be decided BEFORE the ordinary checks, because
    // `grantee == author` and the target's expiry each refuse a granter's
    // revoke first — so a seat that implemented it after had written code that
    // never executed, and its tests passed if they drove only case (a). go hit
    // exactly that and so would we. **A branch placed after the check that
    // pre-empts it is a branch that cannot run**, and nothing about that
    // depends on case (b).
    let normalize = |e: ProtocolError| -> ProtocolError { e };

    // 5. Verify capability — G4's chain step for `capability` itself.
    let capability_hash = match (capability_hash, capability_unrun) {
        (Some(h), _) => h,
        (None, Some(code)) => return Err(ProtocolError::UnsupportedContentHashFormat(code)),
        (None, None) => return Err(ProtocolError::MissingCapability),
    };
    let cap_entity = envelope
        .find_included(&capability_hash)
        .ok_or_else(|| normalize(ProtocolError::MissingCapabilityEntity))?;

    if cap_entity.entity_type != TYPE_CAP_TOKEN {
        return Err(ProtocolError::Invalid(
            "capability is not system/capability/token".into(),
        ));
    }

    // ⛔ **`-41-C` G10/G11 and `-41-B` G4: the leaf's `grantee` is judged
    // first, from the leaf's own bytes, in one order** — absent or does not
    // decode `401` → under a format this peer does not run the named `400` →
    // otherwise not well-formed (`ZERO_HASH`, a wrong width) `401` → ≠
    // `author` `403`. Then the leaf's `parent`, which collection reaches
    // first: under an unrun format the named `400`, one that does not decode
    // `403` (`ChainUnreachable`). Both were inside `CapabilityToken::from_entity`,
    // whose decode error answered `400 verification_failed` — a code §3.3 does
    // not define (R-18-2) — for all four inputs.
    leaf_grantee_verdict(&cap_entity.data, &author_hash)?;
    let leaf_unrun = match decode_capability_chain_fields(&cap_entity.data) {
        Err(ProtocolError::UnsupportedContentHashFormat(code)) => {
            return Err(ProtocolError::UnsupportedContentHashFormat(code))
        }
        Err(_) => return Err(ProtocolError::MissingEntity("capability in chain")),
        Ok(f) => f.unrun_address.is_some(),
    };

    // Decode full capability token. ⚠ **Not yet when the leaf holds an
    // unrun-format address** (`-41-B` G4 arm (f), a leaf `granter` under
    // `0x02`): the token decoder refuses it as `400 invalid`, ahead of the
    // chain step that owes the named `400` in `-41-C` G11's order. The chain
    // step below refuses that leaf, so the deferred decode is never reached.
    let decode_token = || {
        CapabilityToken::from_entity(cap_entity)
            .map_err(|e| ProtocolError::Invalid(format!("capability decode: {}", e)))
    };
    let cap_token = if leaf_unrun {
        None
    } else {
        Some(decode_token()?)
    };

    // ⛔ **THE LEAF'S GRANTEE IS MATCHED BEFORE IT IS RESOLVED `[MUST]`**
    // (rev 8 R-i; S-5, §5.2).
    //
    // > *"At the chain step, the leaf link's `grantee` is compared with the
    // > request's `author` **by hash** before any resolution: a well-formed
    // > `grantee` that is not the author is **403 `capability_denied`**, and no
    // > resolution is attempted. **401 `unresolvable_grantee`** remains for a
    // > `grantee` that is absent, zero or not a well-formed hash, and for one
    // > that is the author's and does not resolve."*
    //
    // ⚠ **This tree resolved first, and the order is wire-observable.** Landed
    // PR-3's reading put resolution ahead of equality so a bearer cap could not
    // reach the 403; under revision 7's request scoping a request's view holds
    // only what it carries, so *"resolution-first made the code depend on
    // whether some other party's identity happened to be carried"* — the same
    // forged-grantee chain answered `401` when the attacker omitted the
    // grantee's identity and `403` when it carried it. py measured it
    // (`SA-PY-81`) and arch ruled the match first.
    //
    // A decode that produced no well-formed hash never reaches here
    // (`CapabilityToken::from_entity` fails first); `is_zero` is the *absent*
    // spelling the wire can still carry.
    // Deferred: `leaf_grantee_verdict` has already shown the leaf's grantee
    // is `author`.
    let leaf_grantee = cap_token.as_ref().map_or(author_hash, |t| t.grantee);
    if leaf_grantee.is_zero() {
        return Err(normalize(ProtocolError::UnresolvableGrantee));
    }
    if leaf_grantee != author_hash {
        return Err(normalize(ProtocolError::GranteeMismatch));
    }
    // …and only now the author's own identity has to be present, which is the
    // one resolution PR-3's 401 is still for. The cohort oracle's
    // `grantee_author_mismatch` carries the grantee identity, so it fires the
    // 403 under either order; `AUTHZ-GRANTEE-1` is the row that discriminates.
    match envelope.find_included(&leaf_grantee) {
        Some(g) if g.entity_type == TYPE_PEER => {}
        _ => return Err(normalize(ProtocolError::UnresolvableGrantee)),
    }

    // ⛔ **VALIDITY IS NOT CHECKED HERE ANY MORE — it is step 3 of a FOUR-step
    // order and this is step 1 `[MUST]`** (rev 7 G-1).
    //
    // Revision 3 pinned *"chain, scope and expiry"* as **one** step carrying
    // three codes, so *"an expired capability presented outside its scope got a
    // different code at different seats."* Rev 7 splits it:
    //
    // > **chain → scope → validity → revocation**
    //
    // *"Scope precedes validity for the reason landed §6.5 puts permission
    // before operation-existence: the answer to a request the grant does not
    // cover is the grant's refusal, whatever else is true of the capability."*
    //
    // ⚠ **Scope is not visible from inside this function, and that is the whole
    // problem.** It needs the resolved handler, which needs this function's
    // verdict first. So validity and revocation are returned as a **pending
    // verdict** and discharged by the dispatcher after `check_permission` —
    // see [`PendingChecks`], and see `verify_request_with_ctx` for the
    // composition a caller with no scope step wants.
    let record = verify_capability_chain_structure(&capability_hash, &envelope.included, local)
        .map_err(normalize)?;

    Ok((
        VerifiedRequest {
            author_hash,
            capability_hash,
            capability: match cap_token {
                Some(t) => t,
                None => decode_token()?,
            },
            request_id: execute_data.request_id,
            uri: execute_data.uri,
            operation: execute_data.operation,
        },
        record,
    ))
}

/// ⛔ **§5.2's steps 3 and 4, held back until scope has answered `[MUST]`**
/// (rev 7 G-1).
///
/// A `PendingChecks` is what `verify_request_with_ctx` hands a dispatcher that
/// has a **scope** step of its own. The dispatcher runs `check_permission`
/// first and then [`Self::discharge`]; running them the other way round answers
/// `capability_expired` to a request the grant never covered, which is the
/// divergence G-1 exists to close and is **wire-observable**.
///
/// ⚠ **Ignoring one is a live fail-open: no validity check and no revocation
/// check at all.** The gate is
/// `core/peer/tests/verify_order_scope_before_validity.rs`, which drives both
/// orders over a socket — an in-process row cannot see the position, only the
/// presence, which is the lesson this tree already paid for once.
#[must_use = "a PendingChecks that is never discharged means the request's validity and               revocation were never checked — discharge it AFTER the scope check (rev 7 G-1)"]
#[derive(Debug, Clone, Copy)]
pub struct PendingChecks {
    capability_hash: Hash,
    validity: entity_capability::Validity,
    record: IssuanceStep,
}

impl PendingChecks {
    /// Step 3 (validity, S-8's predicate) then step 4 (revocation of every link
    /// and key). Call **after** the scope check.
    ///
    /// ⛔ **Returns the issuance-record step, which comes next** (-K DRAFT 3
    /// §6.5) and is discharged by the caller — through its own read where the
    /// reads are the caller's, so a record read that fails is never seen by a
    /// request validity or revocation refused (Amendment 5: *"a step never
    /// reached reads nothing"*).
    pub fn discharge<V: RevocationView + ?Sized>(
        self,
        view: &V,
    ) -> Result<IssuanceStep, ProtocolError> {
        validity_error(self.validity)?;
        if is_revoked(&self.capability_hash, view) {
            return Err(ProtocolError::CapabilityRevoked);
        }
        Ok(self.record)
    }

    /// The validity verdict alone, for a caller that holds no revocation view.
    pub fn validity(self) -> Result<(), ProtocolError> {
        validity_error(self.validity)
    }
}

/// ⛔ **One code per validity refusal `[MUST]`** (rev 7 G-2, G-6).
///
/// - **not yet valid** → `403 capability_not_yet_valid`;
/// - **expired** → `403 capability_expired`;
/// - **an empty interval** (`start ≥ end`, `ttl_ms: 0`) → **`403
///   capability_expired`** (rev 7 G-6). This tree answered
///   `CapabilityInvalid` → `capability_denied`, reading the empty interval as a
///   malformed bound. Rev 7 rules it an expiry: *"it is valid at no instant and
///   never will be, so the caller's remedy is a new one, as for an expired
///   one."* `capability_denied` tells the caller to ask for wider authority,
///   which is the one remedy that cannot work.
///
/// A **future-dated link** (`created_at > F + S`) is `capability_not_yet_valid`
/// (G-2) and reaches it through the predicate itself: with `not_before` absent,
/// `start = created_at`, so `start − S ≤ F` fails and the predicate answers
/// `NotYetValid` before the explicit future-dating refusal is consulted. See
/// the one in [`verify_capability_chain_structure`], which is now reachable
/// only when `not_before` is **below** `created_at` — and which rev 7 moves to
/// the same code for the same reason.
fn validity_error(v: entity_capability::Validity) -> Result<(), ProtocolError> {
    match v {
        entity_capability::Validity::Valid => Ok(()),
        entity_capability::Validity::NotYetValid => Err(ProtocolError::CapabilityNotYetValid),
        entity_capability::Validity::Expired => Err(ProtocolError::CapabilityExpired),
        entity_capability::Validity::EmptyInterval => Err(ProtocolError::CapabilityExpired),
    }
}

/// S-8's predicate over **every link** of a chain, leaf included (§5.5).
///
/// The worst verdict wins, and *"not yet valid"* is reported ahead of
/// *"expired"* only in the sense that the first failing link decides — the two
/// cannot both describe one link.
pub fn chain_validity(
    capability_hash: &Hash,
    included: &BTreeMap<Hash, Entity>,
) -> entity_capability::Validity {
    let clocks = entity_capability::Clocks::now();
    let Ok(chain) = collect_authority_chain(capability_hash, |h| included.get(h).cloned()) else {
        // An unwalkable chain is not a validity question; the structural pass
        // has already refused it. Reported Valid so the structural code stands.
        return entity_capability::Validity::Valid;
    };
    for (_entity, fields) in chain.iter() {
        // ⛔ **S-8 / §5.7 — a FUTURE-DATED link is `capability_not_yet_valid`,
        // whatever its `not_before`** (`-41-C` G12), decided before the
        // interval test. A delegator cannot choose the clock its own bound is
        // measured on, so every link is tested: an intermediate's
        // future-dating is what buys the lifetime its children inherit. Not
        // `capability_denied`: it heals as `F` advances (rev 7 G-2). ⚠ **Not
        // at a sender** (`-A` A2): this function is the verifier's; a sender
        // measuring a target-minted credential runs `chain_structure` under
        // `ClockReads::Sender` and never calls it.
        if entity_capability::link_is_future_dated(fields.created_at, &clocks) {
            return entity_capability::Validity::NotYetValid;
        }
        let v = entity_capability::capability_validity(
            fields.created_at,
            fields.not_before,
            fields.expires_at,
            &clocks,
        );
        if !v.is_valid() {
            return v;
        }
    }
    entity_capability::Validity::Valid
}

// ⛔ **`REVOKE_OPERATION`, `CaseBVerdict` and `try_case_b_revoke` are DELETED
// with S-7 case (b)** (revision 12). See the note at the former call site in
// `verify_request` for why, and for the one lesson that outlives it.
// ⛔ **`chain_signature_and_root_ok`, `uri_targets_capability_handler` and
// `revoke_request_token` are DELETED** (revision 12). All three existed for
// S-7 case (b) and for `chain_verifies_rooted_here`; with both gone they had no
// callers left.
//
// ⚠ **Nothing was lost by deleting the signature/linkage/root checker.** It was
// case (b)'s *second* walk over a chain — the ordinary path has always verified
// signatures, linkage, attenuation and caveats in
// `verify_capability_chain_structure`, and a multi-granter root's `threshold` is
// counted there under §5.5 M4. Two implementations of one rule was the cost
// case (b) imposed; it came out with the feature.

/// ⛔ **`supports_revocation` is GONE, and its `false` arm with it `[MUST]`**
/// (S-7, post-`0.8.3.25`). §5.1 let a peer set `supports_revocation = false`
/// and skip the check *while `revoke` still answered `200`* — a revocation
/// accepted and never applied. **The opt-out is deleted: every peer checks
/// every link.** Keeping the flag as a default-on knob would leave the
/// no-check path reachable, and a configuration that silently disables a
/// `[MUST]` is the same defect one indirection further away.
#[derive(Debug, Clone, Copy)]
pub struct VerifyContext<'a> {
    pub local: LocalPeer<'a>,
    /// ⛔ **THE AUTHOR'S DEADLINE STEP, and it lives inside verification
    /// because its POSITION is the rule** (carried-request DRAFT 3 §3, F110).
    ///
    /// `Some(clocks)` runs it immediately after the signature step and before
    /// the chain: *"`expires_at` is the author's only once the signature says
    /// the author wrote it"*, so a request both forged and expired is a forgery
    /// first (`401`), and an expired request outside its capability is
    /// `403 request_expired` rather than `403 capability_denied`.
    ///
    /// ⚠ **`None` means *this caller judges no deadline*, and the only callers
    /// that set it are the WIRE boundaries.** An in-process dispatch builds its
    /// own requests; a step placed where it cannot be reached is the defect
    /// this file already records once (S-7 case (b)), so the field says which
    /// callers run it rather than leaving it to a `connState != nil` read far
    /// from here.
    pub author_deadline: Option<entity_capability::Clocks>,
}

impl<'a> VerifyContext<'a> {
    pub fn new(local: LocalPeer<'a>) -> Self {
        Self {
            local,
            author_deadline: None,
        }
    }

    /// Judge `expires_at` at §5.2's position, against `clocks` (§5.5's one
    /// validity predicate, with the peer's own `F` and `S`).
    pub fn with_author_deadline(mut self, clocks: entity_capability::Clocks) -> Self {
        self.author_deadline = Some(clocks);
        self
    }
}

/// V7 §5.2 verify_request with V7.62 closeout F2 revocation wire-in.
///
/// Runs the same Steps 1-6 as [`verify_request`] and then, when
/// `ctx.supports_revocation` is true, executes Step 4 — invokes
/// [`is_revoked`] over the verified capability chain and rejects with
/// [`ProtocolError::CapabilityRevoked`] on a hit. Closeout F2 promoted
/// this wire-in from SHOULD to MUST: v7.62 introduced the marker
/// mechanism precisely so wire-only caps could be revoked, but the
/// marker is operationally inert unless `verify_request` reads it.
///
/// `view` supplies the store reads ([`RevocationView`]).
pub fn verify_request_with_ctx<V: RevocationView + ?Sized>(
    envelope: &Envelope,
    ctx: &VerifyContext<'_>,
    view: &V,
) -> Result<VerifiedRequest, ProtocolError> {
    let (verified, pending) = verify_request_staged(envelope, ctx)?;
    pending.discharge(view)?.discharge_record(view)?;
    Ok(verified)
}

/// ⛔ **§5.2's order for a caller that HAS a scope step `[MUST]`** (rev 7 G-1).
///
/// Returns the verified request plus the checks that must wait for scope:
///
/// ```text
/// chain  ←  here
/// scope  ←  the caller's check_permission
/// validity   ┐
/// revocation ┘ ←  PendingChecks::discharge
/// ```
///
/// ⚠ **The dispatcher is the only caller that should use this**, and it owes
/// the discharge. Anything else wants [`verify_request_with_ctx`], which runs
/// all four in order with no scope step between them.
pub fn verify_request_staged(
    envelope: &Envelope,
    ctx: &VerifyContext<'_>,
) -> Result<(VerifiedRequest, PendingChecks), ProtocolError> {
    let (verified, record) =
        verify_request_judging(envelope, &ctx.local, ctx.author_deadline.as_ref())?;
    let capability_hash = verified.capability_hash;
    let validity = chain_validity(&capability_hash, &envelope.included);
    Ok((
        verified,
        PendingChecks {
            capability_hash,
            validity,
            record,
        },
    ))
}

/// Errors from `collect_authority_chain` and downstream consumers.
///
/// Distinct from `ProtocolError` because the chain-walk primitive is a
/// pre-validation step used by both dispatch-time verification and
/// install-time creator checks — surfacing as either 404 `chain_unreachable`
/// (when callers map at the protocol boundary) or `DENY` (dispatch-time).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ChainWalkError {
    #[error("chain unreachable: parent reference cannot be resolved")]
    Unreachable,
    #[error("chain too deep: exceeded MAX_CHAIN_DEPTH ({MAX_CHAIN_DEPTH})")]
    TooDeep,
    /// A link's `parent` names a format this peer does not run (`-41-B` G4):
    /// refused **named** where collection reaches it, never read as a miss
    /// (§1.2). A `parent` that does not decode is [`Self::Unreachable`].
    #[error(
        "chain link's parent is under content_hash_format {0:#04x}, which this peer does not run"
    )]
    UnsupportedContentHashFormat(u8),
}

/// Walk a capability's authority chain from leaf to root and return the
/// collected entities **paired with their decoded chain fields** (V7 §5.5
/// `collect_authority_chain`, PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE).
///
/// This is the **shared** chain-walk primitive — every other walker
/// (`verify_capability_chain`, `check_creator_authority`, `is_revoked` if
/// implemented) MUST call this rather than reimplementing parent traversal.
/// Centralizing the walk eliminates the class of bugs where independent
/// implementations short-circuit, miss reachability checks, or diverge on
/// edge cases.
///
/// **Always walks to root.** No early return on any condition. If any
/// `resolve(parent)` returns `None`, returns `ChainWalkError::Unreachable`
/// before any consumer-specific check runs. Reachability is enforced by
/// construction.
///
/// **Resolution source is parameterized.** `resolve` looks up an entity by
/// hash from whatever sources the caller composes. By convention:
/// - dispatch-time: `included[hash]` only (chain must travel in envelope)
/// - install-time: `included[hash] ?? content_store.get(hash)`
/// - revocation: `content_store.get(hash) ?? included[hash]` (store-first)
///
/// The returned vector is leaf-to-root (`[leaf, ..., root]`); the root has
/// `parent = None`. Each element is `(entity, fields)`; `fields` are the
/// already-decoded `granter` / `grantee` / `parent` so per-level callers
/// don't need to re-decode the same CBOR.
pub fn collect_authority_chain<F>(
    leaf_hash: &Hash,
    resolve: F,
) -> Result<Vec<(Entity, CapabilityChainFields)>, ChainWalkError>
where
    F: Fn(&Hash) -> Option<Entity>,
{
    // ⛔ **An unrun-format address inside a link is refused named, AFTER
    // collection** (`-41-B` G4 DRAFT 7), so a collection error still wins
    // (`-41-C` G11) and no caller ever reads the link's placeholder
    // `granter`/`grantee`. The request's chain step alone defers it past
    // `minted_under`, through [`collect_chain_deferring_unrun_addresses`].
    let chain = collect_chain_deferring_unrun_addresses(leaf_hash, resolve)?;
    match first_unrun_address(&chain) {
        Some(code) => Err(ChainWalkError::UnsupportedContentHashFormat(code)),
        None => Ok(chain),
    }
}

/// The first link, from the leaf, holding an address under a format this peer
/// does not run (`CapabilityChainFields::unrun_address`).
fn first_unrun_address(chain: &[(Entity, CapabilityChainFields)]) -> Option<u8> {
    chain.iter().find_map(|(_, f)| f.unrun_address)
}

/// [`collect_authority_chain`] without its unrun-address refusal: **only for a
/// caller that runs the test itself, at its place in `-41-C` G11's order.**
fn collect_chain_deferring_unrun_addresses<F>(
    leaf_hash: &Hash,
    resolve: F,
) -> Result<Vec<(Entity, CapabilityChainFields)>, ChainWalkError>
where
    F: Fn(&Hash) -> Option<Entity>,
{
    let mut chain = Vec::new();
    let mut current_hash = *leaf_hash;
    let mut depth: u64 = 0;

    loop {
        if depth > MAX_CHAIN_DEPTH {
            return Err(ChainWalkError::TooDeep);
        }
        let entity = match resolve(&current_hash) {
            Some(e) => e,
            None => return Err(ChainWalkError::Unreachable),
        };
        let fields = match decode_capability_chain_fields(&entity.data) {
            Ok(f) => f,
            Err(ProtocolError::UnsupportedContentHashFormat(code)) => {
                return Err(ChainWalkError::UnsupportedContentHashFormat(code))
            }
            // Malformed cap entity at any chain level is treated as a
            // reachability failure: we couldn't resolve a usable cap there.
            Err(_) => return Err(ChainWalkError::Unreachable),
        };
        let parent_hash = fields.parent;
        chain.push((entity, fields));
        match parent_hash {
            None => return Ok(chain),
            Some(p) => {
                current_hash = p;
                depth += 1;
            }
        }
    }
}

/// Gather the full set of entities a remote verifier needs to validate
/// `leaf_hash`'s authority chain — EXTENSION-CONTINUATION §4.3 / §8.2 C-3,
/// the **dispatch chain-walk + bundle helper**.
///
/// For a cross-peer continuation step whose `target` is a remote peer B,
/// §4.2 "Chain transport" makes the *dispatching* peer responsible for
/// placing the **transitive** authority chain in the dispatched EXECUTE
/// envelope's `included`. The general V7 §3.1/§3.2 rule only carries the
/// leaf cap (it alone is referenced from EXECUTE `data`); each parent /
/// granter cap is referenced from *within* a cap entity and would otherwise
/// be missing at B, failing B's `VerifyChain` (V7 §5.2).
///
/// Returns, keyed by content hash: every capability from the leaf up to its
/// root, plus each link's **granter and grantee** `system/peer` identity
/// entities, plus — best-effort — the granter's signature over that link
/// (resolved from the V7 invariant pointer path
/// `/{signer_peer_id}/system/signature/{target_hex}` that envelope ingest
/// binds, so the bundle matches what B's signature resolver expects).
///
/// **Identity entities are a `[MUST]`, not best-effort (v1.22, §4.3).** The
/// bundle MUST carry a `system/peer` for *every* granter and *every* grantee
/// in the transported chain, and a bundler that cannot resolve one MUST fail
/// **at bundle time** with `chain_unreachable` rather than dispatch an
/// incomplete bundle. This is what makes V7 §5.5 step 2a's per-link grantee
/// resolution (→ `401 UnresolvableGrantee`) satisfiable: a MUST on the
/// verifier over entities the bundler omitted best-effort is an interop bug
/// by construction, and it is why a chain with a third-party installer
/// (§4.2 case 3) authorized or failed depending on what the dispatcher's
/// store happened to hold.
///
/// **Over-inclusion is intentional and free.** Content-addressing dedups any
/// entity B already holds, eliminating the "B GC'd a parent → `VerifyChain`
/// fails" failure mode at zero correctness cost (§4.2).
///
/// **Signatures stay best-effort.** §4.3 pins identity entities; the bound
/// signature is resolved through a tree pointer that a wire-only cap may
/// legitimately not have locally, and B fails closed if it needed it.
///
/// `resolve` is the content resolver (by convention the installer's content
/// store — §3.2 step 5 persisted the full chain there at install). `locate`
/// resolves a tree path to a content hash (the location index), used only
/// for the signature invariant-pointer path. Generic over closures to match
/// the [`collect_authority_chain`] idiom — no store-trait dependency.
///
/// Propagates [`ChainWalkError`] from the underlying walk (an unreachable or
/// over-deep chain is a real failure — the leaf chain itself must resolve),
/// and returns [`ChainWalkError::Unreachable`] for an identity the bundle
/// requires and cannot resolve.
pub fn collect_chain_bundle<R, L>(
    leaf_hash: &Hash,
    resolve: R,
    locate: L,
) -> Result<std::collections::HashMap<Hash, Entity>, ChainWalkError>
where
    R: Fn(&Hash) -> Option<Entity>,
    L: Fn(&str) -> Option<Hash>,
{
    let chain = collect_authority_chain(leaf_hash, &resolve)?;
    let mut bundle: std::collections::HashMap<Hash, Entity> =
        std::collections::HashMap::with_capacity(chain.len() * 3);

    for (cap_entity, fields) in chain {
        let cap_hash = cap_entity.content_hash;
        bundle.insert(cap_hash, cap_entity);

        // Granter identities for this link — single-sig: one; multi-sig:
        // every constituent signer.
        let signers: Vec<Hash> = match &fields.granter {
            Granter::Single(h) => vec![*h],
            Granter::Multi(m) => m.signers.clone(),
        };
        for signer in signers {
            // §4.3 [MUST]: an identity this bundle needs and cannot resolve
            // fails the bundle here, rather than travelling incomplete and
            // failing the far side's step 2a with a 401 the dispatcher could
            // have prevented.
            let id_entity = match resolve(&signer) {
                Some(e) if e.entity_type == TYPE_PEER => e,
                _ => return Err(ChainWalkError::Unreachable),
            };
            // V7 §1.5 v7.65: derive canonical wire peer_id from
            // (public_key, key_type). The entity no longer carries
            // peer_id as a hashable field.
            let peer_id = PeerData::from_entity(&id_entity)
                .ok()
                .and_then(|d| d.canonical_peer_id())
                .ok_or(ChainWalkError::Unreachable)?;
            bundle.insert(id_entity.content_hash, id_entity);

            // Best-effort, and deliberately so — see the doc comment.
            let sig_path = invariant_signature_path(&peer_id, &cap_hash);
            if let Some(sig_hash) = locate(&sig_path) {
                if let Some(sig_entity) = resolve(&sig_hash) {
                    if sig_entity.entity_type == entity_entity::TYPE_SIGNATURE {
                        bundle.insert(sig_entity.content_hash, sig_entity);
                    }
                }
            }
        }

        // Grantee identity for this link (v1.22, §4.3). Previously collected
        // only where a grantee happened also to be a granter, which is why a
        // self-rooted cap — granter and grantee collapsing onto peers both
        // sides already hold — passed while a third-party installer chain did
        // not.
        match resolve(&fields.grantee) {
            Some(e) if e.entity_type == TYPE_PEER => {
                bundle.insert(e.content_hash, e);
            }
            _ => return Err(ChainWalkError::Unreachable),
        }
    }
    Ok(bundle)
}

// The marker path and its prefix live in `core/hash` — one home, read by this
// walk and by the `revoke` handler alike. Re-exported here so §5.1's reader
// finds them beside the algorithm that uses them.
//
// ⛔ **The S-9, S-14 and withdrawal paths are gone with their items** (revision
// 12), and so is the grow-only reservation that was the third reader. One
// prefix is left, and it is the only one revision 14's S-7 names.
pub use entity_hash::{revocation_marker_path, REVOCATIONS_PREFIX};

/// Everything §5.1's revocation walk reads.
///
/// ⭐ **A trait rather than loose closures, because the rule has to be ONE
/// implementation.** A seat that spells *"is this link revoked"* differently at
/// the handshake, at the author check and inside the chain walk has three
/// predicates that agree by coincidence — the shape `AGENTS.md` records as the
/// expensive half, because each site reads as conformant on its own.
///
/// ⚠ **It is much smaller than it was.** S-9's key tier and the withdrawal
/// lookup are gone (revision 12), so what is left is content resolution, the
/// location index, this peer's id, the marker read, and the signature lookup
/// landed §5.5's threshold count needs.
pub trait RevocationView {
    /// Content lookup. By §5.1's convention for revocation, **store-first,
    /// then the envelope's `included`.**
    fn resolve(&self, h: &Hash) -> Option<Entity>;

    /// Location-index lookup, for every `*_exists` predicate below.
    fn locate(&self, path: &str) -> Option<Hash>;

    /// The peer whose namespace qualifies every path. §5.1's pseudocode uses
    /// bare paths; this tree's location index is peer-rooted.
    fn local_peer_id(&self) -> &str;

    // ⛔ **`key_revoked`, `key_revoked_durable` and `key_denied_before` are
    // DELETED — S-9 is withdrawn entirely** (revision 12). Revision 14 §0.4:
    // *"A stolen identity key is that identity. What it holds beyond any fresh
    // identity is exactly what policy entries and tokens grant it: the operator
    // withdraws the policy entry (`configure` or `tree:put`) and `revoke`s the
    // tokens it knows."* §1.12's *Not provided* list says the same in the
    // threat model — *"protection from a stolen identity key — to whoever dials
    // its `peer_id` or verifies its signatures the thief IS that peer"*.
    //
    // So no key is consulted here. Revision 14's `is_revoked` reads markers and
    // parent links, and nothing else.

    /// §5.1 `marker_exists` — **is THIS link revoked?**
    ///
    /// ⛔ **The durable marker subtree is the WHOLE of the answer** (revision
    /// 10's A-32 withdrew the marker cache, and revisions 12–14 keep it
    /// withdrawn). The split from [`Self::marker_exists_durable`] survives only
    /// so that an implementor who ever widens this does it by calling the
    /// durable half rather than by restating the subtree read. ⚠ **Do not
    /// override the durable one** — a second copy of a path rule is a rule with
    /// a hole.
    fn marker_exists(&self, link: &Hash) -> bool {
        self.marker_exists_durable(link)
    }

    /// The **bound** half of [`Self::marker_exists`] — the grow-only subtree,
    /// and nothing else.
    fn marker_exists_durable(&self, link: &Hash) -> bool {
        self.locate(&revocation_marker_path(self.local_peer_id(), link))
            .is_some()
    }

    /// -K §5.5 `holds_issuance_record` — **does this peer hold its record of
    /// root `h`**, read through this view's [`Self::locate`]. The predicate's
    /// one statement is `entity_handler::holds_issuance_record_via`; this is
    /// the read the dispatcher's record step ([`IssuanceStep`]) makes, after
    /// revocation. ⚠ **Do not override it**: a second copy of the predicate
    /// is a rule with a hole.
    fn holds_issuance_record(&self, root: &Hash) -> bool {
        entity_handler::holds_issuance_record_via(self.local_peer_id(), root, |p| self.locate(p))
    }

    // ⛔ **`withdrawn` is DELETED with withdrawals** (revision 12).

    // ⛔ **`signature_for` IS DELETED, AND IT HAD NO CALLER — F159's sweep is
    // what found that out** (`0.8.3.29`).
    //
    // It was this trait's answer to *"did this signer sign that"*, with an
    // override in `core/peer` that read the envelope's `included` and then the
    // §3.5 pointer. **Revision 14 moved the multi-granter signature count out
    // of `is_revoked` into landed §5.5 M4**, and M4 runs inside
    // `verify_capability_chain_structure`, which holds `included` directly and
    // takes the pointer through `LocalPeer::signature_for` instead. Nothing
    // has called the view's method since. The override, its doc, and
    // `IncludedLookup::find_signature` beneath it went with it.
    //
    // ⚠ **It read as the enforcement point for a rule it was not enforcing**,
    // which is why it is named here rather than quietly removed: a first-match
    // lookup on a **public trait**, carrying the longest doc comment in the
    // file about why its resolution order mattered, is exactly what a reader
    // auditing F159 would check and then believe they had covered the view
    // path. *A dead override is indistinguishable from a live one at the
    // definition site*, and the thing that distinguished them was asking who
    // calls it.
}

/// The durable state a revocation walk reads — the content store and the
/// location index, never a request's `included` — walked through
/// [`Self::is_revoked_async`] (step 5 deleted its synchronous
/// [`RevocationView`] impl: a body read may wait). A stored authority's link
/// names the configurer's token, and resolving it from a request's view would
/// let a caller carry a fresh copy of a revoked one and re-animate the record.
pub struct DurableRevocationView<'a> {
    pub local_peer_id: &'a str,
    pub content_store: &'a dyn entity_store::ContentStore,
    pub location_index: &'a dyn entity_store::LocationIndex,
}

impl DurableRevocationView<'_> {
    /// §5.1 [`is_revoked`] over durable state, **read ahead** through the
    /// reads that wait (`entity_store::read_ahead`): the walk runs over what
    /// has been loaded, and every link and marker it asks for is loaded before
    /// it runs again. ⛔ **`Err` when a link or a marker could not be READ** —
    /// never *revoked* (a different refusal) and never *not revoked*.
    pub async fn is_revoked_async(
        &self,
        leaf_hash: &Hash,
    ) -> Result<bool, entity_store::StoreError> {
        let empty = std::collections::HashMap::new();
        entity_store::read_ahead(self.content_store, self.location_index, &empty, |ra| {
            is_revoked(
                leaf_hash,
                &ReadAheadRevocationView::new(self.local_peer_id, ra),
            )
        })
        .await
    }
}

/// A [`RevocationView`] over what its async caller read ahead
/// (`entity_store::read_ahead`): bodies through [`entity_store::ReadAhead::entity`],
/// bindings through [`entity_store::ReadAhead::locate`]. Every miss is noted,
/// so the next pass has it; the walk never reads a store itself.
///
/// ⚠ **Durable state only, as [`DurableRevocationView`]**: a caller whose
/// §5.1 resolution also reads a request's `included` puts it in front of or
/// behind this view itself (`core/peer`'s `PeerRevocationView`), so the
/// store-first order stays the caller's statement.
pub struct ReadAheadRevocationView<'a, 'c> {
    local_peer_id: &'a str,
    reads: &'a entity_store::ReadAhead<'c>,
}

impl<'a, 'c> ReadAheadRevocationView<'a, 'c> {
    pub fn new(local_peer_id: &'a str, reads: &'a entity_store::ReadAhead<'c>) -> Self {
        Self {
            local_peer_id,
            reads,
        }
    }
}

impl RevocationView for ReadAheadRevocationView<'_, '_> {
    fn resolve(&self, h: &Hash) -> Option<Entity> {
        self.reads.entity(h)
    }

    fn locate(&self, path: &str) -> Option<Hash> {
        self.reads.locate(path)
    }

    fn local_peer_id(&self) -> &str {
        self.local_peer_id
    }
}

/// A stored authority's own `expires_at` has passed — the first half of
/// [`stored_authority_live_async`].
fn stored_authority_expired(expires_at: Option<u64>) -> bool {
    expires_at.is_some_and(|exp| {
        !entity_capability::capability_validity(
            0,
            None,
            Some(exp),
            &entity_capability::Clocks::now(),
        )
        .is_valid()
    })
}

/// ⛔ **Is a stored authority live?** — the ONE statement of the rule a record
/// written at a caller's request answers to (core §6.2 *Mints at a caller's
/// request* rules 2 and 3, B C-10): its own `expires_at` has not passed, and
/// its `minted_under` resolves from durable state and is not revoked
/// (`is_revoked`, §5.1). A record the peer wrote as its own act carries neither
/// field and is live. Two records answer to it: a capability policy entry
/// (revision 15 ruling 1 / F98) and IDENTITY's `peer_config` (repair set §7.6
/// rule 3). A dead record still MATCHES and grants — mints — nothing.
///
/// Through the reads that wait ([`DurableRevocationView::is_revoked_async`]). ⛔ **`Err` when the
/// `minted_under` walk could not READ a link or a marker** — never *dead*
/// (which grants nothing) and never *live*.
pub async fn stored_authority_live_async(
    expires_at: Option<u64>,
    minted_under: Option<Hash>,
    view: &DurableRevocationView<'_>,
) -> Result<bool, entity_store::StoreError> {
    if stored_authority_expired(expires_at) {
        return Ok(false);
    }
    match minted_under {
        Some(m) => Ok(persisted_chain_async(&m, view).await? == PersistedChain::Live),
        None => Ok(true),
    }
}

/// What [`persisted_chain_async`] found, in the order it asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistedChain {
    /// Every fact the check re-reads holds.
    Live,
    /// A link is not held here, does not decode, or the walk is past
    /// [`MAX_CHAIN_DEPTH`]: *"a chain that is no longer held is not valid"*.
    NotHeld,
    /// §5.1 `is_revoked` over any link.
    Revoked,
    /// A link is outside its validity interval (§5.5).
    OutsideInterval,
    /// The root has no issuance record here (-K §5.5 root trust). Not
    /// revocation: a peer MAY drop a record.
    RootUnrecorded,
}

/// ⛔ **The ONE statement of what a check of a PERSISTED chain re-reads**
/// (`-41-C` F9 DRAFT 5, core §6.2 rule 3 / §6.8 item 5): *"the facts about
/// that chain that can change after the mint: that it is still held, every
/// link's revocation (§5.1 `is_revoked`), every link's validity interval, and
/// the root's issuance record"*, from `link` to its root, over durable state.
/// Signatures and linkage were verified when it was persisted and cannot
/// change (every link is named by its content hash), so they are not re-read.
///
/// Two consumers: [`stored_authority_live_async`] (a policy entry, IDENTITY's
/// `peer_config`) and the dispatcher's handler-grant check. Before this, the
/// first read held-and-unrevoked and the second added only the first link's
/// interval; neither re-read an ancestor's interval or the root's record.
///
/// ⛔ **`Err` when a read could not be done** — never a verdict.
pub async fn persisted_chain_async(
    link: &Hash,
    view: &DurableRevocationView<'_>,
) -> Result<PersistedChain, entity_store::StoreError> {
    let mut links = Vec::new();
    let mut next = Some(*link);
    let mut root = *link;
    while let Some(h) = next {
        if links.len() > MAX_CHAIN_DEPTH as usize {
            return Ok(PersistedChain::NotHeld);
        }
        let Some(entity) = view.content_store.load(&h).await? else {
            return Ok(PersistedChain::NotHeld);
        };
        let Ok(fields) = decode_capability_chain_fields(&entity.data) else {
            return Ok(PersistedChain::NotHeld);
        };
        if fields.unrun_address.is_some() {
            return Ok(PersistedChain::NotHeld);
        }
        root = h;
        next = fields.parent;
        links.push(fields);
    }
    if view.is_revoked_async(link).await? {
        return Ok(PersistedChain::Revoked);
    }
    let clocks = entity_capability::Clocks::now();
    if links.iter().any(|f| {
        !entity_capability::capability_validity(f.created_at, f.not_before, f.expires_at, &clocks)
            .is_valid()
    }) {
        return Ok(PersistedChain::OutsideInterval);
    }
    if !entity_handler::holds_issuance_record_async(view.local_peer_id, &root, view.location_index)
        .await?
    {
        return Ok(PersistedChain::RootUnrecorded);
    }
    Ok(PersistedChain::Live)
}

/// §5.1 `is_revoked` — **a chain is revoked if ANY link is `[MUST]`**
/// (S-7, revision 14).
///
/// ```text
/// is_revoked(capability, ctx):
///   current = capability;  visited = set()
///   loop:
///     if current.content_hash in visited: return true          ; cycle
///     visited.add(current.content_hash)
///     if marker_exists(current.content_hash, ctx): return true
///     if current.data.parent is null: return false             ; root reached
///     parent = resolve(current.data.parent, ctx)
///     if parent is null: return true                           ; unresolvable
///     current = parent
/// ```
///
/// ⭐ **That is the whole algorithm, and revision 14 made it smaller twice
/// over.** Markers and parent links; no key check, no signature count, no
/// cache, no path binding.
///
/// ⛔ **The S-9 key tier is DELETED** (revision 12 withdrew S-9), and so is the
/// multi-granter liveness count. The count has not been lost — landed §5.5 M4
/// enforces `threshold` inside `verify_capability_chain_structure`, which is
/// where revision 14 leaves it, and revision 14's S-7 is explicit about the
/// K-of-N case instead: *"A K-of-N root has a root peer per signer. Each reads its own
/// markers; a `revoke` at one stops that one honouring the root, and a revoker
/// that wants all of them to stop revokes at each."*
///
/// ⛔ **What this replaced, and why it was a no-op.** The pre-S-7 implementation
/// walked to the root and checked **only the root's** marker, so `revoke` of any
/// delegated token or intermediate link *changed nothing* — the marker was
/// written, `revoke` answered `200`, and the next request under the revoked
/// token was admitted. Measured live at this seat by `entity-core-go`'s
/// `security.revocation_leaf_link_denied` and `_intermediate_link_denied`. A
/// delegation chain confers authority only if every link does, which is why
/// X.509 path validation checks every certificate. **That half is untouched by
/// revisions 11–14 and is the one thing in S-7 that has never moved.**
///
/// ⛔ **The path-binding mechanism stays DELETED.** S-7: *"A capability's
/// storage path is an index: a missing or rebound path is not evidence either
/// way."* It was unsound in **both** directions — a renewal that rebinds the
/// path revoked every delegation through the old token, and binding the path
/// again undid a revocation.
///
/// ⚠ **The grow-only reservation that used to make "markers are the sole
/// authority" safe is gone too** (revision 12), and revision 14 replaced it with
/// a sentence rather than a mechanism (A-52). So a holder of write authority
/// over `system/capability/revocations/` can now unbind a marker and un-revoke
/// a chain. This function is unchanged by that; it reads what is bound.
///
/// **The ancestor short-circuit stays deleted.** §5.2's old performance note let
/// "not revoked at T" be cached and the walk stop at a cached ancestor, which
/// skips every descendant's marker — i.e. it reintroduces the defect above. A
/// negative cache is permitted only where every marker write invalidates it
/// synchronously; this tree has none.
///
/// Returns `true` (revoked) on any resolution failure — fail-closed per §1.11.
pub fn is_revoked<V: RevocationView + ?Sized>(leaf_hash: &Hash, view: &V) -> bool {
    let mut visited: std::collections::HashSet<Hash> = std::collections::HashSet::new();
    let mut current = match view.resolve(leaf_hash) {
        Some(e) => e,
        // The leaf itself does not resolve. Fail closed, as the walk does for
        // any other link.
        None => return true,
    };

    loop {
        // Cycle guard (defensive — §5.1 carries it explicitly). A cycle has no
        // root, so without this the walk would not terminate; `true` is the
        // fail-closed answer for a chain that cannot be shown to have one.
        if !visited.insert(current.content_hash) {
            return true;
        }

        // `marker_exists(current.content_hash, ctx)` — THIS link, not the root.
        if view.marker_exists(&current.content_hash) {
            return true;
        }

        let fields = match decode_capability_chain_fields(&current.data) {
            // An unrun-format address keeps the posture it had when it failed
            // the decode (G4's `400` is the chain step's, which ran first).
            Ok(f) if f.unrun_address.is_none() => f,
            // A link that does not decode is a link we cannot show is
            // unrevoked. Same posture as `collect_authority_chain`'s.
            _ => return true,
        };

        let parent_hash = match fields.parent {
            // Root reached and no link was revoked.
            None => return false,
            Some(p) => p,
        };
        current = match view.resolve(&parent_hash) {
            Some(e) => e,
            // Unresolvable link ⇒ revoked (§5.1, fail-closed).
            None => return true,
        };
    }
}

/// V7.62 §5.1 `capability_path_for` — scan-based fallback.
///
/// Returns the canonical storage path for `cap_hash` if it is bound under
/// a known capability-storage prefix, else `None` (wire-only / unknown).
///
/// Spec-defined prefix the core protocol always knows: handler grants at
/// `system/capability/grants/{pattern}`. Application-issued caps live
/// under application-defined prefixes — implementations SHOULD maintain a
/// reverse index for O(1) lookup; this scan is the MAY-level fallback per
/// §5.1.
///
/// `list_by_prefix(prefix)` returns every `(path, hash)` pair the
/// LocationIndex has under the given prefix; the caller provides this
/// without a hard store-trait dependency on `core/protocol`.
pub fn capability_path_for_scan<F>(
    cap_hash: &Hash,
    local_peer_id: &str,
    list_by_prefix: F,
) -> Option<String>
where
    F: Fn(&str) -> Vec<(String, Hash)>,
{
    let prefix = format!("/{}/system/capability/grants/", local_peer_id);
    for (path, h) in list_by_prefix(&prefix) {
        if h == *cap_hash {
            return Some(path);
        }
    }
    None
}

/// Result of the R1 creator-authority check.
///
/// The collected `chain` is returned alongside `found` so callers can persist
/// it without re-walking — coherent-cap §2 chain-entity persistence becomes a
/// loop over this slice rather than a third independent walk.
///
/// **Persist only when `found == true`.** Rejected requests must not
/// contribute caps to the local store.
#[derive(Debug, Clone)]
pub struct CreatorAuthorityResult {
    pub found: bool,
    pub chain: Vec<Entity>,
}

/// R1 creator-authorization check (V7 §5.5 `check_creator_authority`,
/// PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE §3.2). Replaces the retired
/// `identity_in_authority_chain` helper.
///
/// Used by extensions that embed capability references for later dispatch
/// (continuation install, subscription subscribe, compute install audit).
/// Returns `Ok(CreatorAuthorityResult)` when the chain is fully reachable
/// (regardless of whether the identity matched), or
/// `Err(ChainWalkError::Unreachable)` when any parent is missing —
/// reachability errors take precedence over identity match by virtue of
/// `collect_authority_chain` always walking to root before returning.
///
/// Caller mapping at protocol boundary:
/// - `Err(Unreachable)` or `Err(TooDeep)` → 404 `chain_unreachable`
/// - `Ok({found: false, ..})` → 403 `embedded_cap_unauthorized`
/// - `Ok({found: true, chain})` → 200 + persist `chain` to content store
///
/// ⛔ **G7 (`-41-B` DRAFT 6) and E1–E3: the embedded capability's chain and a
/// multi-sig writer's identity are what the request CARRIES, and nothing
/// else.** This took a resolver, and every caller passed
/// `included[h] ?? content_store.get(h)`. With `ChainUnreachable` ahead of the
/// writer test, a writer naming any `parent` P learned whether this peer holds
/// a chain under P: `403 embedded_cap_unauthorized` if it did, `404
/// chain_unreachable` if not (P-13). **The parameter is gone, not narrowed at
/// the call sites:** a store-backed resolver handed to a helper is how the
/// probe got in, and the type is the enforcement point. A writer that installs
/// twice carries its chain twice. Persisted authority a handler re-checks for
/// its own dispatch is §6.8 row 2 and does not come through here.
pub fn check_creator_authority(
    cap_hash: &Hash,
    identity: &Hash,
    included: &std::collections::HashMap<Hash, Entity>,
) -> Result<CreatorAuthorityResult, ChainWalkError> {
    let resolve = |h: &Hash| included.get(h).cloned();
    let chain = collect_authority_chain(cap_hash, resolve)?;
    let mut found = false;
    for (entity, fields) in &chain {
        match &fields.granter {
            // Single-sig: writer matches the granter hash.
            Granter::Single(granter_id) => {
                if granter_id == identity {
                    found = true;
                    break;
                }
            }
            // Multi-sig (M7 strict-with-signature): writer must be in `signers`
            // AND have actually signed at this link. A peer listed but never
            // signing did not participate.
            //
            // The writer's identity and its signature are read from the
            // request's `included` only (G7).
            Granter::Multi(multi) => {
                if !multi.signers.iter().any(|s| s == identity) {
                    continue;
                }
                let writer_identity_entity = match resolve(identity) {
                    Some(e) => e,
                    None => continue,
                };
                let writer_identity = match PeerData::from_entity(&writer_identity_entity) {
                    Ok(i) => i,
                    Err(_) => continue,
                };
                // ⛔ **ANY signature over this link BY THE WRITER that verifies
                // `[MUST]`** (M7, F159, `0.8.3.29`). First-match by signer let
                // a planted non-verifying signature naming the writer answer
                // *"did not participate"* about a constituent who did — and
                // the caller mapping turns that into `403
                // embedded_cap_unauthorized` on an honest install.
                if entity_handler::any_signature_verifies(
                    included.values(),
                    &entity.content_hash,
                    identity,
                    &writer_identity,
                ) {
                    found = true;
                    break;
                }
            }
        }
    }
    // Strip fields for the public result — preserves the existing
    // `CreatorAuthorityResult.chain: Vec<Entity>` shape used by extensions.
    let chain_entities = chain.into_iter().map(|(e, _)| e).collect();
    Ok(CreatorAuthorityResult {
        found,
        chain: chain_entities,
    })
}

/// ⛔ **In a content-addressed map the KEY is the hash of the VALUE.**
///
/// Every authority lookup on a received `included` map addresses it by a hash
/// read out of *another entity's data* — `fields.granter`, `fields.grantee`,
/// `fields.parent`, `collect_authority_chain`'s resolver. So the key is the
/// only thing binding a `system/peer` entity to the identity a capability
/// names, and an entity filed under a foreign hash is an **identity
/// substitution**: it makes `verify_peer_data_sig` check the attacker's
/// signature against the attacker's key while the capability says the granter
/// was someone else.
///
/// This is NOT what `Entity::validate()` checks. `validate()` recomputes
/// `Hash::compute(type, data)` against the entity's **own** `content_hash`
/// field — self-consistency — and is satisfied by any honestly-built entity,
/// including the attacker's. The two questions read alike and are different;
/// `verify_request` step 2b asked only the first one for as long as it has
/// existed, under a comment naming the second.
///
/// Kept as a named function rather than a loop at each site so the rule has one
/// definition: three call paths need it (the security pass, the public chain
/// verifier, and the wire decoder, which enforces the same rule structurally
/// because it is the constructor).
fn verify_included_key_binding(included: &BTreeMap<Hash, Entity>) -> Result<(), ProtocolError> {
    for (key, entity) in included.iter() {
        if *key != entity.content_hash {
            return Err(ProtocolError::HashMismatch);
        }
    }
    Ok(())
}

/// Verify a capability chain back to a root capability (§5.5).
///
/// Restructured under PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE: walk the chain
/// once via `collect_authority_chain`, then validate per-level. Behaviorally
/// identical to the prior inline walk for valid chains; for compound failures
/// (e.g., bad signature at level 0 AND unreachable parent at level 1), chain
/// reachability now takes precedence — both fail closed, the difference is
/// which error code surfaces. Implementations sharing one walker prevents the
/// short-circuit / divergence bugs that arose when each consumer rolled its
/// own loop.
pub fn verify_capability_chain(
    capability_hash: &Hash,
    included: &BTreeMap<Hash, Entity>,
    local: &LocalPeer<'_>,
) -> Result<IssuanceStep, ProtocolError> {
    let record = verify_capability_chain_structure(capability_hash, included, local)?;
    // ⚠ **Structure THEN validity, and this composition is for callers with no
    // scope step of their own** (an outbound credential check, a creator-
    // authority check). The *dispatch* path must not use it: rev 7 G-1 puts
    // **scope** between these two, and the dispatcher gets the two halves
    // separately so it can. See [`PendingChecks`].
    //
    // ⛔ **The record step is returned, not run** (-K DRAFT 3): it follows
    // revocation, which this composition does not check.
    validity_error(chain_validity(capability_hash, included))?;
    Ok(record)
}

/// The chain's **structure** — step 1 of rev 7 G-1's order: signatures,
/// linkage, attenuation and caveats. **No temporal validity**: that is step 3,
/// and the dispatcher runs scope between them.
pub fn verify_capability_chain_structure(
    capability_hash: &Hash,
    included: &BTreeMap<Hash, Entity>,
    local: &LocalPeer<'_>,
) -> Result<IssuanceStep, ProtocolError> {
    chain_structure(capability_hash, included, local, ClockReads::Verifier)
}

/// Whose clock the chain's structure step may read (`-A`, post-`0.8.3.37`).
///
/// ⛔ **At a SENDER, no structure check reads the clock** (`-A` A2): the
/// future-dated `created_at` refusal and §5.7's `now + S` bound on `child_ttl`
/// are the target's, on arrival, against the clock that counts. A sender whose
/// clock runs behind the target's refused a link the target accepts — `-I`'s
/// defect class. What the bytes fix is kept (A1), `max_delegation_ttl`
/// included, measured unclamped from the link's own `created_at`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ClockReads {
    /// This peer verifies a credential presented to it: every check runs.
    Verifier,
    /// This peer presents a credential the target minted ([`minted_for`]).
    Sender,
}

fn chain_structure(
    capability_hash: &Hash,
    included: &BTreeMap<Hash, Entity>,
    local: &LocalPeer<'_>,
    clock_reads: ClockReads,
) -> Result<IssuanceStep, ProtocolError> {
    let local_peer_id = local.peer_id;
    // -K DRAFT 3: the root's record step, owed once root trust has named a
    // root this peer signed. Nothing is owed until it does.
    let mut record = IssuanceStep { root: None };
    // 0. ⛔ The map this function is handed must be **content-addressed**, and
    //    that is a precondition of every line below rather than a nicety: the
    //    chain walk resolves `granter`, `grantee` and `parent` by KEY, so an
    //    entity filed under someone else's hash is an identity substitution.
    //    Checked here and not only at the caller because this is a `pub fn`
    //    whose return value is a security verdict, and its two callers build
    //    their maps differently — `verify_request` from `envelope.included`,
    //    `connection.rs::presented_authority_authorizes` from a §7a.2a chain
    //    bundle merged with the parent envelope's `included`. An invariant that
    //    lives in the callers is one the next caller does not inherit.
    verify_included_key_binding(included)?;

    // 1. Collect the full chain. Reachability errors fire here, before any
    //    per-level validation runs. Fields are decoded once during the walk.
    let chain =
        collect_chain_deferring_unrun_addresses(capability_hash, |h| included.get(h).cloned())
            .map_err(|e| match e {
                ChainWalkError::TooDeep => ProtocolError::ChainTooDeep,
                ChainWalkError::Unreachable => ProtocolError::MissingEntity("capability in chain"),
                ChainWalkError::UnsupportedContentHashFormat(code) => {
                    ProtocolError::UnsupportedContentHashFormat(code)
                }
            })?;

    // 1b. V7 §5.5 v7.66 cap-chain format-code freeze (Reading A). All
    //     chain links MUST share the same `content_hash_format` for the
    //     entities' own `content_hash`es; a cross-format chain without a
    //     continuous re-signing event is rejected. Reading A scope:
    //     chain's own link content_hashes, NOT signed targets (signed
    //     targets are resolved via §1.2 prefix-routing dispatch — the
    //     `is_supported_format()` check at the validation boundary
    //     above). Today only `0x00` is in production use; this check is
    //     structurally inert until a second format is allocated.
    if let Some(((first_entity, _), _)) = chain.split_first() {
        let baseline = first_entity.content_hash.algorithm;
        for (entity, _) in chain.iter().skip(1) {
            let alg = entity.content_hash.algorithm;
            if alg != baseline {
                return Err(ProtocolError::CapabilityFormatCodeMismatch(baseline, alg));
            }
        }
    }

    // ⛔ **2-C10. A PRESENTED CAPABILITY THAT CARRIES `minted_under` IS
    //    REFUSED `403 capability_denied` `[MUST]`** (B C-10, ruled 2026-10-15;
    //    §5.2 step 3, one new row in §5.2a).
    //
    //    `minted_under` marks a grant this peer minted **because a caller
    //    asked** — the handler's own dispatch authority, whose grantee is the
    //    peer itself. Such a grant is never a bearer credential, so (b)'s rule
    //    (*a stored grant is never presented*) becomes a property any verifier
    //    can read off the field and check.
    //
    // ⚠ **The rename alone fails OPEN, and this is the half that closes it.**
    //    Before C-10, a stored grant presented as a `deliver_token` was
    //    chain-walked across `parent` and failed linkage — the path failed
    //    closed by accident. Rename the field and the walker sees no link at
    //    all, so the same grant, signed by this peer, verifies as a **root**
    //    token and the registering token is never consulted.
    //
    // ⚠ **EVERY LINK, not the leaf alone** (C-10 DRAFT 4, go's first reading,
    //    confirmed by arch): *"a stored grant reached as an ancestor is still
    //    presented, and (b) says it never is."* `chain` is the whole presented
    //    chain, leaf-to-root, which is why the check is a loop and not a test on
    //    `capability_hash`.
    for (entity, fields) in chain.iter() {
        if let Some(m) = fields.minted_under {
            tracing::warn!(
                link = %entity.content_hash,
                minted_under = %m,
                "presented capability carries `minted_under` — a grant minted at a \
                 caller's request is never presented (B C-10)"
            );
            return Err(ProtocolError::CapabilityInvalid(format!(
                "capability {} carries `minted_under`: a grant minted at a caller's \
                 request is the handler's own dispatch authority, its grantee this peer, \
                 and is never presented (B C-10; §5.2 step 3)",
                entity.content_hash
            )));
        }
    }

    // ⛔ **2-G4. EVERY ADDRESS INSIDE THE CHAIN UNDER A FORMAT THIS PEER DOES
    //    NOT RUN IS `400 unsupported_content_hash_format`, NAMED** (`-41-B` G4
    //    DRAFT 7, arms (f)–(h)): a single-sig `granter` (the leaf's included),
    //    an interior `grantee`, and **every listed multi-granter signer,
    //    whatever count the threshold has reached**. Here, after collection and
    //    `minted_under` and before every other link test (`-41-C` G11). It was
    //    a decode failure — the walker's `Unreachable`, `403` — so an unrun
    //    address read as a miss, which §1.2 forbids.
    if let Some(code) = first_unrun_address(&chain) {
        return Err(ProtocolError::UnsupportedContentHashFormat(code));
    }

    // 2a. Per-link grantee resolution (PROPOSAL-ROLE-V2.0-PRODUCTION-READINESS
    //     PR-3 / V7 v7.39 §3.6 + §5.5). Every cap in the chain MUST have a
    //     `grantee` that resolves to a present `system/peer` entity in
    //     `included` — same lookup table as granter resolution per §5.5.
    //     Self-caps (grantee == granter) satisfy naturally because granter
    //     resolution at step 3 will already require the entity to be present.
    //     Bearer caps (zero-hash grantee, or any other unresolvable hash) are
    //     rejected with `UnresolvableGrantee` → 401. Runs before per-link
    //     signature work so structurally invalid caps are surfaced cheaply.
    for (_entity, fields) in chain.iter() {
        let grantee_entity = included
            .get(&fields.grantee)
            .ok_or(ProtocolError::UnresolvableGrantee)?;
        if grantee_entity.entity_type != TYPE_PEER {
            return Err(ProtocolError::UnresolvableGrantee);
        }
    }

    // 2c. ⛔ **THE FUTURE-DATING REFUSAL HAS MOVED TO [`chain_validity`]**
    //     (`-41-C` G12: *"§5.5 Validity gains §5.7's rule at the same step"*).
    //     It sat here as a structural test, so a future-dated link answered
    //     `capability_not_yet_valid` ahead of a missing signature, an
    //     unmatchable pattern and SCOPE — all of which §5.2 orders first.

    // 2d. ⛔ Unmatchable scope patterns (§5.4 — 0.8.2.21). A capability ANY of
    //     whose scope patterns canonicalizes to `NEVER_MATCH` is INVALID, at
    //     mint, at delegation, and here. The reason it is a MUST rather than a
    //     MAY is precisely this surface: an unmatchable pattern is fail-closed
    //     in an `include` and fail-OPEN in an `exclude`, so a peer honouring
    //     such a capability and a peer refusing it reach **different
    //     authorization decisions on the same capability bytes** — which is a
    //     cross-peer divergence, not a local policy choice.
    //
    //     Every link, not just the leaf: an intermediate whose exclude carves
    //     out nothing is a grant wider than its author wrote, and `is_attenuated`
    //     read it as a narrowing on the way down.
    //
    //     Runs with the other structural passes, before any signature work, so
    //     a malformed cap is refused cheaply. Surfaces as `CapabilityInvalid` →
    //     `403 capability_denied` per the §3.3 status-normalization rule.
    //
    //     A link that does not DECODE is deliberately skipped rather than
    //     erroring here. This pass introduces the first full-token decode on
    //     the chain walk, and turning a decode failure into a verdict would be
    //     a strictness change wider than the ruling — an undecodable token is
    //     already refused where it matters (the leaf at `verify_request`, an
    //     intermediate at the attenuation pass below, both of which decode).
    //     Skipping is not fail-open: a grant list we cannot read is a grant list
    //     `check_permission` cannot iterate either.
    for (entity, _fields) in chain.iter() {
        let Ok(token) = CapabilityToken::from_entity(entity) else {
            continue;
        };
        if let Some(bad) = entity_capability::unmatchable_scope_pattern(&token.grants) {
            return Err(ProtocolError::CapabilityInvalid(format!(
                "scope pattern matches nothing and would silently widen the grant: {:?} \
                 (a peer-wildcard is `/*/…`, not `*/…`) — §5.4, 0.8.2.21",
                bad
            )));
        }

        // ⛔ **2e. S-13 — an unknown `delegation_caveats` key DENIES THE WHOLE
        // LINK `[MUST]`** (post-`0.8.3.25`; §2.10, §5.7).
        //
        // §5.7 made unknown caveats MUST-ignore: *"preserved on forwarding,
        // not enforced by peers that do not understand them."* **MUST-ignore
        // is right for extensibility and wrong for restriction, where
        // skipping is widening.** A delegator that writes a caveat the root
        // verifier does not implement has issued a link *wider than it wrote*,
        // the narrowing collapses silently at the verifier, and no test at the
        // issuer can see it. Macaroons fail an unrecognized caveat; X.509
        // rejects an unrecognized critical extension.
        //
        // ⚠ **Keyed on the CONTAINER, never on the field** (L-17): a verifier
        // cannot tell whether a field it does not know narrows authority, so
        // *"`delegation_caveats` and `constraints` are restriction-bearing
        // containers. Every key inside them is a restriction. An allowance is
        // never added inside them, only in a field of its own outside."* A
        // field the verifier does not know **beside** the containers stays
        // MUST-ignore (rev 5's K-29 row).
        //
        // Every link, not just the leaf: an intermediate carrying an
        // unenforceable narrowing is the same silently-wider grant, and
        // `is_attenuated` read it as a narrowing on the way down.
        if let Some(caveats) = &token.delegation_caveats {
            if caveats.has_unknown_restriction() {
                return Err(ProtocolError::CapabilityInvalid(format!(
                    "delegation_caveats carries a restriction this verifier does not \
                     understand, so the link is denied rather than silently widened: \
                     {:?} — S-13, §2.10/§5.7",
                    caveats.unknown_keys
                )));
            }
        }
    }

    // 2b. M3 validity pass (PROPOSAL-MULTISIG-CORE-PRIMITIVE §3.3 MUST level).
    //    Multi-sig caps MUST have parent: None; signers/threshold must be
    //    well-formed. Run before any per-link signature work so malformed
    //    caps are rejected up front (within-cap precedence rule,
    //    follow-up #4: M3 fires before signature verification on the same cap).
    //
    //    Errors surface as `CapabilityInvalid` → `403 capability_denied` per
    //    the §3.3 status-normalization rule, NOT as generic `Invalid` → 400.
    for (i, (_entity, fields)) in chain.iter().enumerate() {
        if let Granter::Multi(multi) = &fields.granter {
            if fields.parent.is_some() {
                return Err(ProtocolError::CapabilityInvalid(
                    "multi-sig capability must have parent: null (M3)".into(),
                ));
            }
            // Multi-sig must be at chain root (== chain.len()-1) — implied by
            // parent: None plus chain-walk shape, but assert defensively.
            if i + 1 != chain.len() {
                return Err(ProtocolError::CapabilityInvalid(
                    "multi-sig capability appeared at non-root chain position (M3)".into(),
                ));
            }
            multi
                .validate()
                .map_err(|e| ProtocolError::CapabilityInvalid(e.to_string()))?;
        }
    }

    // 3. Per-level validation.
    for i in 0..chain.len() {
        let (entity, fields) = &chain[i];
        let current_hash = entity.content_hash;

        match &fields.granter {
            // ---------- Single-sig path (V7 §5.5, unchanged) ----------
            Granter::Single(granter_id) => {
                let granter_entity = included
                    .get(granter_id)
                    .ok_or(ProtocolError::MissingEntity("granter identity"))?;
                let granter_identity = PeerData::from_entity(granter_entity)
                    .map_err(|e| ProtocolError::Invalid(e.to_string()))?;

                // ⛔ **ANY signature over this link BY ITS GRANTER that
                // verifies suffices `[MUST]`** (§5.5 single-sig path, F159,
                // `0.8.3.29`). The lookup was by **target alone** and then
                // compared the signer, so a signature over the link by anybody
                // — which anyone who can add to `included` can supply, and
                // `included` is outside the signed root — refused an honest
                // chain outright.
                //
                // ⛔ **ONE REFUSAL, `403 capability_denied` — and THREE
                // `ProtocolError` variants are deleted with the three
                // questions it replaces `[MUST]`** (§5.2's chain step: *"the
                // chain: … linkage, signatures, attenuation and caveats … 403
                // `capability_denied`"*; §5.5's verdict is `DENY`).
                //
                // What stood here asked three separable questions and had a
                // variant for each — `MissingSignature` (no signature for this
                // target), `SignerMismatch` (its signer is not the granter),
                // `InvalidSignature` (it does not verify). Under F159 the
                // middle one is not a refusal at all, and the other two are
                // one question asked of a *set*: does any signature by the
                // granter verify.
                //
                // ⚠ **TWO OF THOSE VARIANTS WERE EMITTING CODES WITH NO SPEC
                // HOME, on a live wire path, for as long as they have
                // existed.** `missing_signature` is defined in **no**
                // specification; `invalid_signature` is named in §3.3 as *"the
                // pre-v7.61 spelling … superseded by `authentication_failed`;
                // impls emitting `invalid_signature` … should migrate"* and
                // again in the `handshake_failed` / `unknown_operation`
                // minted-synonym list. The connect path migrated (see
                // `connect.rs`'s two mutation notes, which assert that
                // *restoring* either variant there fails); the **chain** path
                // never did.
                //
                // ⚠ **`status_code_vocabulary.rs` could not see either one**,
                // and that is the ratified *"a gate is only as wide as the
                // shapes in it"* lesson landing a second time on the same
                // file: it scans four **call-site carriers**
                // (`error_entity(`, `bad_request(`, `error_message:`, the
                // refusal tuple), and `ProtocolError::wire_error_code`'s own
                // map is a **fifth** — a `code` that reaches the wire without
                // ever appearing as an argument at a call site. The scan now
                // reads it; see that file's `enum_codes` half.
                KeyType::from_label(&granter_identity.key_type)
                    .map_err(|e| ProtocolError::Invalid(e.to_string()))?;
                if !entity_handler::any_signature_verifies(
                    included.values(),
                    &current_hash,
                    granter_id,
                    &granter_identity,
                ) {
                    return Err(ProtocolError::CapabilityInvalid(
                        "no signature over this chain link by its granter verifies (§5.5 \
                         single-sig path; any verifying signature suffices, F159)"
                            .into(),
                    ));
                }

                if i + 1 < chain.len() {
                    let (parent_entity, parent_fields) = &chain[i + 1];
                    if parent_fields.grantee != *granter_id {
                        return Err(ProtocolError::GranteeMismatch);
                    }
                    let child_token = CapabilityToken::from_entity(entity)
                        .map_err(|e| ProtocolError::Invalid(format!("child cap decode: {e}")))?;
                    let parent_token = CapabilityToken::from_entity(parent_entity)
                        .map_err(|e| ProtocolError::Invalid(format!("parent cap decode: {e}")))?;

                    // V7 §5.5a / §PR-8 (chain-walk surface): each link's
                    // resource patterns canonicalize against ITS OWN granter's
                    // peer_id, not the verifier's. Conflating with
                    // `local_peer_id` lets a foreign-granted bare `*` (which
                    // MUST canon to `/{granter}/*`) silently canon to
                    // `/{verifier}/*` and pass attenuation — the V1'
                    // authority-escalation the cohort triple-confirmed. The
                    // child's granter identity is already loaded + sig-verified
                    // above; resolve the parent's from `included`. Multi-sig
                    // granter (root-only per M3) is locally-rooted → local frame.
                    // ⛔ **A GRANTER WHOSE PEER-ID WILL NOT DERIVE IS A REFUSAL,
                    // NEVER THE LOCAL FRAME `[MUST]`.**
                    //
                    // ⚠ **Both of these read `unwrap_or_else(|| local_peer_id)`,
                    // and that fallback is the escalation this very comment
                    // forbids.** `entity-core-py` found the class at its own seat
                    // (`-08-b` §1: *"a foreign granter stopped resolving, the
                    // frame fell back to this peer, and a bare `*` on a
                    // foreign-granted capability authorized our whole
                    // namespace"*) and asked both siblings to add **capability**
                    // to `GO-1`'s noun list: *a site that resolves a presented
                    // capability's granter to decide a FRAME rather than a
                    // signature is the same class, and it is the only member
                    // that fails open.*
                    //
                    // ⚠ **It was unreachable here, and only by a coincidence of
                    // two functions.** `canonical_peer_id` answers `None` for any
                    // `key_type` label outside {`ed25519`, `ed448`} and for a
                    // wrong-length key; `verify_peer_data_sig` refuses the same
                    // set (`experimental-test`/`0xFE` has `supports_signing() ==
                    // false`), so a link that reached the frame had always
                    // derived. **The parent's signature is verified at the NEXT
                    // iteration, not this one**, so the coincidence is the only
                    // thing holding this closed — and S-14's `ed25519-next` is a
                    // third key type, specified and unbuilt here, whose arrival
                    // in `KeyType` and in the verifier but not in
                    // `PeerData::canonical_peer_id` (a different crate, a
                    // different function) would open it silently.
                    let frame_of = |id: &PeerData| -> Result<String, ProtocolError> {
                        id.canonical_peer_id().ok_or(ProtocolError::Invalid(
                            "a chain link's granter `system/peer` does not derive a canonical \
                             peer_id, so its resource patterns have no frame — refusing rather \
                             than framing a foreign grant at the verifier (§5.5a / §PR-8)"
                                .into(),
                        ))
                    };
                    let child_granter_peer_id = frame_of(&granter_identity)?;
                    let parent_granter_peer_id = match &parent_fields.granter {
                        Granter::Single(parent_granter_id) => {
                            let pe = included
                                .get(parent_granter_id)
                                .ok_or(ProtocolError::MissingEntity("parent granter identity"))?;
                            frame_of(
                                &PeerData::from_entity(pe)
                                    .map_err(|e| ProtocolError::Invalid(e.to_string()))?,
                            )?
                        }
                        // A multi-granter is root-only (M3) and valid only at its
                        // `audience`, which M6 has already compared with this
                        // peer's own identity hash — so the local frame here is
                        // the verified fact, not a fallback.
                        Granter::Multi(_) => local_peer_id.to_string(),
                    };

                    if !entity_capability::is_attenuated_framed(
                        &child_token,
                        &parent_token,
                        &child_granter_peer_id,
                        &parent_granter_peer_id,
                        local_peer_id,
                    ) {
                        return Err(ProtocolError::AttenuationViolation);
                    }
                    // Delegation caveats (V7 §5.7, pseudocode line 2290):
                    // enforce the parent's no_delegation / max_delegation_depth
                    // / max_delegation_ttl against this direct child. `depth`
                    // is the child's leaf-distance index `i`, matching the
                    // spec's `check_delegation_caveats(parent, current, i)`.
                    // ⚠ At a sender, `max_delegation_ttl` is measured from the
                    // link's own `created_at`, unclamped (`-A` A1/A2).
                    let caveats_hold = match clock_reads {
                        ClockReads::Verifier => entity_capability::check_delegation_caveats(
                            &parent_token,
                            &child_token,
                            i as u64,
                        ),
                        ClockReads::Sender => {
                            entity_capability::check_delegation_caveats_as_sender(
                                &parent_token,
                                &child_token,
                                i as u64,
                            )
                        }
                    };
                    if !caveats_hold {
                        return Err(ProtocolError::CapabilityInvalid(
                            "delegation caveat violated".into(),
                        ));
                    }
                } else {
                    // Single-sig root: granter must be local peer (V7 §5.5).
                    // V7 §1.5 v7.65: derive canonical peer_id from
                    // (public_key, key_type) — entity no longer carries it.
                    let granter_peer_id = match granter_identity.canonical_peer_id() {
                        Some(p) => p,
                        None => return Err(ProtocolError::NotLocalPeer),
                    };
                    if granter_peer_id != local_peer_id {
                        return Err(ProtocolError::NotLocalPeer);
                    }
                    // -K §5.5: and the local peer's issuance record is owed —
                    // read as its own step, after revocation (DRAFT 3 §3.3).
                    record = local.issued.owed(current_hash);
                }
            }

            // ---------- Multi-sig path (M4 + M6) ----------
            //
            // By the M3 pass above, multi-sig only appears at the root
            // (i == chain.len() - 1, parent: None). M4 and M6 collapse here:
            // both fire at the same chain position and share the same scan
            // over `signers`. The loop verifies K signatures (M4) and tracks
            // whether the local peer was among the validated signers (M6).
            //
            // Identity-hash-based, not identity-status-based (M11): we consult
            // only included signatures and the cap's `signers` identity hashes.
            // Constituent revocation status is NOT checked at the core layer.
            Granter::Multi(multi) => {
                let mut seen: Vec<Hash> = Vec::with_capacity(multi.signers.len());
                let mut valid: u64 = 0;
                let mut local_peer_signed = false;
                for candidate in &multi.signers {
                    if seen.iter().any(|h| h == candidate) {
                        continue; // defensive: dedupe (M3 already rejected dupes)
                    }
                    seen.push(*candidate);

                    let candidate_identity_entity = match included.get(candidate) {
                        Some(e) => e,
                        None => continue,
                    };
                    let candidate_identity = match PeerData::from_entity(candidate_identity_entity)
                    {
                        Ok(i) => i,
                        Err(_) => continue,
                    };
                    // ⛔ **`included`, and the §3.5 pointer ONLY for stored
                    // authority** (`-41-B` G7: a request's signatures are what
                    // it carries; `local.signature_for` is `None` on the
                    // request path — see the field). Every candidate from both
                    // places counts if it verifies: a non-verifying signature
                    // in `included` must not suppress a verified binding at the
                    // pointer, and a planted signature naming a constituent
                    // must not remove that constituent from the count.
                    let from_pointer: Vec<Entity> = local
                        .signature_for
                        .and_then(|f| f(&current_hash, candidate))
                        .into_iter()
                        .collect();
                    // ⛔ **The two places have different locators** (post-
                    // `0.8.3.30` C §2 item 2): `included` is located by
                    // `target` and `signer`; at the pointer the path already
                    // names both, so NO field is compared and the bytes
                    // decide. Feeding the pointer's entity through the
                    // `included` filter refused a relabel there — F173's
                    // effect, one reader late.
                    if !entity_handler::signer_signed(
                        included.values(),
                        from_pointer.first(),
                        &current_hash,
                        candidate,
                        &candidate_identity,
                    ) {
                        continue;
                    }
                    valid += 1;
                    // V7 §1.5 v7.65: derive canonical peer_id for local-
                    // peer-signed comparison; entity no longer carries it.
                    if candidate_identity.canonical_peer_id().as_deref() == Some(local_peer_id) {
                        local_peer_signed = true;
                    }
                }
                // ⛔ **`403 capability_denied`, not `invalid_signature`
                // `[MUST]`** (rev 7 G-4).
                //
                // > *"A root whose verified constituent signatures never
                // > reached `threshold` fails §5.5 M4 and is `403
                // > capability_denied`."*
                //
                // ⚠ **The distinction is the caller's remedy, and it is paired
                // with G-4's other half.** A root **killed by withdrawals or a
                // revoked key** fails `is_revoked`'s count and is `403
                // capability_revoked` — nothing will bring it back. A root that
                // *never reached* `threshold` is a grant still being assembled:
                // more signatures may yet arrive. `invalid_signature` said
                // neither, and told the caller a signature was forged when
                // every signature it carried verified.
                if valid < multi.threshold {
                    return Err(ProtocolError::CapabilityInvalid(format!(
                        "a multi-granter root's verified constituent signatures did not                          reach `threshold` ({valid} of {}) — it fails §5.5 M4, which is                          `capability_denied` and not a forged signature (rev 7 G-4)",
                        multi.threshold
                    )));
                }
                // ⛔ **M6 rev 4: the root is valid only where `local_peer_id =
                // audience`, AND the local peer has signed `[MUST]`.**
                //
                // Landed §5.5 was the second half alone — *"is the frame peer
                // among the signers, and did it sign"* — which accepted a
                // K-of-N root at **every** constituent. That is the exposure
                // rev 4 closes, and it is live until a seat builds this:
                // `multisig.audience_other_constituent_rejected` measured a
                // root minted for *another* constituent admitted `200` here.
                //
                // ⚠ **The `audience` check must come FIRST of the two.** Both
                // refusals are 403, so the order is not wire-observable, but a
                // root for another constituent that this peer also signed
                // passes `local_peer_signed` — so a seat that checks only the
                // second predicate reads as implementing M6 and admits
                // precisely the input the item is about.
                // ⛔ **`audience` IS CHECKED WHEN PRESENT AND NO LONGER
                // REQUIRED — revision 12 withdrew the field** (*"the
                // multi-granter `audience` (landed M6 stands)"*).
                //
                // ⚠ **"Landed M6 stands" is about the SIGNER RULE, not the
                // field**, and reading it the other way is what reddened three
                // of go's multisig rows here. Landed §5.5 M6 is *"the local
                // peer MUST be in `signers` AND MUST have signed"* — which is
                // the `local_peer_signed` check below, and it is now the whole
                // of M6 for a root that names no audience.
                //
                // ⚠ **That restores the exposure revision 4 closed, and it is
                // arch's choice rather than ours**: landed §5.5 *"accepted a
                // K-of-N root at **every** constituent that signed it"*, and
                // without a required audience it does so again — a root
                // assembled for one constituent is admitted at every other
                // constituent that signed. go's own
                // `multisig.audience_other_constituent_rejected` is the row
                // that measured it, and it is not in the revision-14 set.
                // **Named in our report.**
                //
                // When the field IS present it still binds: rev 6 (#13) made it
                // a **hash** compare against this peer's own `system/peer`, not
                // a peer-id compare, and a root naming another peer is refused
                // here exactly as before.
                if let Some(audience) = multi.audience {
                    if audience != local.identity {
                        return Err(ProtocolError::NotLocalPeer);
                    }
                }
                // ⭐ **`audience` ∈ `signers` moved to `MultiGranter::validate`
                // (rev 6).** It used to live here because it compared a peer-id
                // against hashes and so needed each signer's identity entity —
                // and that is exactly why it was **unrunnable for a listed
                // signer that had not signed**, which supplies no key to derive
                // a peer-id from. As a hash on both sides it is a byte compare
                // over the granter's own fields, so it runs for every root at
                // the structural predicate, signed or not.
                if let Err(e) = multi.validate() {
                    return Err(ProtocolError::CapabilityInvalid(e.to_string()));
                }
                // …and the local peer has signed. Rev 5's K-23 row: *"a root
                // listing the local peer and not signed by it → `403`"* — a
                // fail-open keystone's own M1 found in itself.
                if !local_peer_signed {
                    return Err(ProtocolError::NotLocalPeer);
                }
                // -K §5.5: *"For a multi-sig root, the local peer holds its
                // record of having signed it"* — owed, and read as its own
                // step after revocation (DRAFT 3 §3.3).
                record = local.issued.owed(current_hash);
                // Multi-sig is root-only (M3) — no chain-linkage check at this
                // position.
            }
        }
    }

    Ok(record)
}

/// ⛔ **Was this credential minted BY `target_peer` FOR `grantee`?** Core §1.4
/// PD-2 as `-I` amends it, and the provenance check of the deliver-token
/// proposal (DRAFT 2 §2): **one predicate, every consumer.** The outbound gate
/// asks it of a credential it relaxes Dimension 4 on; `subscribe` asks it of
/// a deliver token for the peer its delivery uri names. go's is
/// `capability.MintedFor`, shared the same way.
///
/// All three parts are decided from the bytes alone:
/// - the leaf `grantee` is `grantee` (an identity-entity hash: *is this the
///   same identity entity*, §1.5's second question, which is what both callers
///   hold);
/// - the chain's **structure** verifies in `target_peer`'s frame — §5.5 root
///   trust there is *"the single-sig root's granter is the frame peer"*;
/// - the root is single-signature. A K-of-N root is a group's authority, and
///   one constituent being the target does not make the target its granter
///   (0.8.2.19 E3), so it is refused here deliberately.
///
/// ⚠ **No clock, no markers, no record.** Validity, revocation and the -K
/// issuance record are the target's, judged on arrival (`-I` §7); a caller
/// that reads them here judges an input it may not hold. **The structure step
/// reads no clock either** (`-A`): no future-dating refusal, and
/// `max_delegation_ttl` measured unclamped ([`ClockReads::Sender`]).
///
/// ⚠ **Every `system/peer` in `bundle` deriving to `target_peer` is a
/// candidate** (F160: a selection above the verify is the denial a sender
/// picks). None is the zero sentinel, which fails root trust.
pub fn minted_for(
    capability_hash: &Hash,
    bundle: &BTreeMap<Hash, Entity>,
    target_peer: &str,
    grantee: &Hash,
) -> bool {
    let Some(leaf) = bundle
        .get(capability_hash)
        .and_then(|e| CapabilityToken::from_entity(e).ok())
    else {
        return false;
    };
    if &leaf.grantee != grantee {
        return false;
    }
    let mut candidates: Vec<Hash> = bundle
        .values()
        .filter(|e| e.entity_type == TYPE_PEER)
        .filter(|e| {
            PeerData::from_entity(e)
                .ok()
                .and_then(|p| p.canonical_peer_id())
                .as_deref()
                == Some(target_peer)
        })
        .map(|e| e.content_hash)
        .collect();
    if candidates.is_empty() {
        candidates.push(Hash::zero());
    }
    if !candidates.iter().any(|identity| {
        chain_structure(
            capability_hash,
            bundle,
            &LocalPeer::new(target_peer, *identity, Issuance::TheFramePeers),
            ClockReads::Sender,
        )
        .is_ok()
    }) {
        return false;
    }
    match collect_authority_chain(capability_hash, |h| bundle.get(h).cloned()) {
        Ok(chain) => matches!(
            chain.last(),
            Some((_, root)) if !matches!(root.granter, Granter::Multi(_))
        ),
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// EXECUTE field decoding
// ---------------------------------------------------------------------------

/// Public so callers can peek at `uri`/`operation`/`request_id` — the three
/// fields present on every EXECUTE, connect-shaped or generic — before
/// deciding whether full verification (which requires `author`+`capability`)
/// even applies. See `entity_peer::connection::dispatch_request`'s RT-6
/// pre-verification intercept.
pub struct ExecuteFields {
    pub request_id: String,
    pub uri: String,
    pub operation: String,
    pub author: Option<Hash>,
    pub capability: Option<Hash>,
    /// §4.2a's `audience` — the peer this request is for, as a `system/peer-id`
    /// **string** and not a hash (0.8.3.26).
    ///
    /// `Option` because the field is optional *on the type* — a connect-path
    /// EXECUTE carries neither `author` nor `audience`. It is **required with
    /// `author`**, and the enforcement point for that is §6.5's address gate
    /// (`entity_peer::connection`), which refuses an authored EXECUTE whose
    /// `audience` is not this peer — **absent included**, since a request that
    /// names no receiver names someone other than us just as much as one that
    /// names a stranger. Both are `400 invalid_request`.
    pub audience: Option<String>,
    /// **The author's deadline** (carried-request DRAFT 3 §3), ms since the
    /// epoch, signed with the request.
    ///
    /// ⚠ **`Option` is the WIRE's third state here, not a transition.** The
    /// field is genuinely absent on a request a secure channel protects, and
    /// *which* requests may omit it is a fact about the receiver's own binding —
    /// so the enforcement point is the structure step at the dispatcher
    /// ([`crate::carried::structure_refusal`]) and cannot be the type.
    pub expires_at: Option<u64>,
}

pub fn decode_execute_fields(data: &[u8]) -> Result<ExecuteFields, ProtocolError> {
    let value: ciborium::Value =
        ciborium::from_reader(data).map_err(|e| ProtocolError::Invalid(e.to_string()))?;
    let map = value
        .as_map()
        .ok_or_else(|| ProtocolError::Invalid("execute data must be a map".into()))?;

    let mut request_id = None;
    let mut uri = None;
    let mut operation = None;
    let mut author = None;
    let mut capability = None;
    let mut audience = None;
    let mut expires_at = None;

    for (k, v) in map {
        match k.as_text() {
            Some("request_id") => request_id = v.as_text().map(|s| s.to_string()),
            Some("uri") => uri = v.as_text().map(|s| s.to_string()),
            Some("operation") => operation = v.as_text().map(|s| s.to_string()),
            Some("audience") => audience = v.as_text().map(|s| s.to_string()),
            Some("author") => {
                if let Some(b) = v.as_bytes() {
                    author = Hash::from_bytes(b).ok();
                }
            }
            Some("capability") => {
                if let Some(b) = v.as_bytes() {
                    capability = Hash::from_bytes(b).ok();
                }
            }
            // ⚠ **A present-but-wrongly-typed `expires_at` reads as ABSENT
            // here, and that is the fail-CLOSED direction**: an unprotected
            // request with no readable deadline is refused `400` at the
            // structure step, exactly as one with no field at all. Reading it
            // as *no deadline* on a protected request costs nothing, because
            // such a request is allowed to carry none.
            Some("expires_at") => {
                expires_at = v.as_integer().and_then(|i| u64::try_from(i).ok());
            }
            _ => {}
        }
    }

    Ok(ExecuteFields {
        expires_at,
        request_id: request_id.ok_or(ProtocolError::MissingField("request_id"))?,
        uri: uri.ok_or(ProtocolError::MissingField("uri"))?,
        operation: operation.ok_or(ProtocolError::MissingField("operation"))?,
        author,
        capability,
        audience,
    })
}

/// Lightweight projection of a capability entity — the three fields needed
/// for chain-walk reachability and per-link delegation checks. Decoded once
/// during `collect_authority_chain` and threaded through to consumers so we
/// don't re-decode the same CBOR map twice (or N+1 times for an N-link chain).
///
/// `granter` is polymorphic per PROPOSAL-MULTISIG-CORE-PRIMITIVE M1: either a
/// single identity hash or a multi-sig granter struct.
#[derive(Debug, Clone)]
pub struct CapabilityChainFields {
    pub granter: Granter,
    pub grantee: Hash,
    pub parent: Option<Hash>,
    /// Temporal validity bounds, decoded per-link so the chain walk can
    /// enforce them on every cap (V7 §5.5), not just the leaf.
    ///
    /// ⚠ **`created_at` is here because S-8 needs it per link, not only at
    /// the leaf.** §5.5's `start` is `not_before` *if present else
    /// `created_at`*, and §5.7's future-dating refusal reads `created_at`
    /// directly — so a chain walk that decoded only the two optional bounds
    /// could enforce neither on an intermediate, which is exactly the link
    /// whose future-dating buys the lifetime its children inherit.
    pub created_at: u64,
    pub not_before: Option<u64>,
    pub expires_at: Option<u64>,
    /// ⛔ **S-15 rule 3's link (B C-10) — decoded HERE and not with the full
    /// token, because the refusal it drives must reach a link the token decoder
    /// would skip.** The 2d/2e passes below skip a link that does not decode as
    /// a `CapabilityToken`; this walk's fields decode for every link the chain
    /// has, and C-10's refusal is about *presentation*, not about grants.
    pub minted_under: Option<Hash>,
    /// ⛔ **`-41-B` G4 (DRAFT 7): an address inside the link — a single-sig
    /// `granter`, any listed multi-granter signer, the `grantee` — under a
    /// format this peer does not run.** Recorded here, never refused here:
    /// `-41-C` G11 orders collection, then `minted_under`, then every other
    /// link test, and failing the decode would have put this `400` ahead of a
    /// deeper `ChainUnreachable`. When it is `Some`, `granter`/`grantee` are
    /// placeholders that no reader may act on, so [`collect_authority_chain`]
    /// refuses the chain once collection completes and only the request's
    /// chain step defers the test to its place in the order.
    pub(crate) unrun_address: Option<u8>,
}

/// The format code of a `system/hash` bstr that decodes under a format this
/// peer does not run, else `None` (a hash that does not decode is not this).
fn unrun_format_of_bytes(b: &[u8]) -> Option<u8> {
    match Hash::from_bytes(b) {
        Err(
            entity_hash::HashError::UnsupportedAlgorithm(code)
            | entity_hash::HashError::ReservedFormat(code),
        ) => Some(code),
        _ => None,
    }
}

/// The first unrun-format address in a `granter` value: the single-sig hash,
/// else every listed signer, in list order — **every one, whatever count a
/// threshold would reach** (`-41-B` G4 DRAFT 7: M4's loop `break`s, so a test
/// made on lookup would answer one root two ways by list order).
fn unrun_format_in_granter(v: &ciborium::Value) -> Option<u8> {
    if let Some(b) = v.as_bytes() {
        return unrun_format_of_bytes(b);
    }
    v.as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some("signers"))?
        .1
        .as_array()?
        .iter()
        .find_map(|s| s.as_bytes().and_then(|b| unrun_format_of_bytes(b)))
}

/// The format code of `data`'s `key` member when it is a `system/hash` that
/// decodes under a format this peer does not run (`-41-B` G4), else `None`.
fn unrun_hash_format_of(data: &[u8], key: &str) -> Option<u8> {
    let v: ciborium::Value = ciborium::from_reader(data).ok()?;
    let b = v
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some(key))?
        .1
        .as_bytes()?
        .clone();
    match Hash::from_bytes(&b) {
        Err(
            entity_hash::HashError::UnsupportedAlgorithm(code)
            | entity_hash::HashError::ReservedFormat(code),
        ) => Some(code),
        _ => None,
    }
}

/// ⛔ **The leaf's `grantee`, in `-41-C` G11's order, before anything is
/// resolved** (§5.2): absent or does not decode → `401
/// unresolvable_grantee`; `ZERO_HASH` → `401`, recognized by value (`-41-A`
/// Z1); under a format this peer does not run → `400
/// unsupported_content_hash_format` (G4); a wrong width → `401`; ≠ `author` →
/// `403 capability_denied`.
///
/// ⚠ **`ZERO_HASH` is tested before the format** (Z1). G11's text puts the
/// format test first; the two differ only at a peer that does not run `0x00`,
/// which this peer does, and the disagreement is filed with arch
/// (`ROUTING-2026-11-30-c`, A-30c-1).
fn leaf_grantee_verdict(leaf_data: &[u8], author: &Hash) -> Result<(), ProtocolError> {
    let v: ciborium::Value =
        ciborium::from_reader(leaf_data).map_err(|_| ProtocolError::UnresolvableGrantee)?;
    let raw = v
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("grantee")))
        .and_then(|(_, g)| g.as_bytes().cloned())
        .ok_or(ProtocolError::UnresolvableGrantee)?;
    if raw == Hash::zero().to_bytes() {
        return Err(ProtocolError::UnresolvableGrantee);
    }
    let grantee = match Hash::from_bytes(&raw) {
        Ok(h) => h,
        Err(
            entity_hash::HashError::UnsupportedAlgorithm(code)
            | entity_hash::HashError::ReservedFormat(code),
        ) => return Err(ProtocolError::UnsupportedContentHashFormat(code)),
        Err(_) => return Err(ProtocolError::UnresolvableGrantee),
    };
    if grantee != *author {
        return Err(ProtocolError::GranteeMismatch);
    }
    Ok(())
}

pub(crate) fn decode_capability_chain_fields(
    data: &[u8],
) -> Result<CapabilityChainFields, ProtocolError> {
    let value: ciborium::Value =
        ciborium::from_reader(data).map_err(|e| ProtocolError::Invalid(e.to_string()))?;
    let map = value
        .as_map()
        .ok_or_else(|| ProtocolError::Invalid("capability data must be a map".into()))?;

    let mut granter = None;
    let mut grantee = None;
    let mut parent = None;
    let mut minted_under = None;
    let mut created_at: u64 = 0;
    let mut not_before = None;
    let mut expires_at = None;
    let mut unrun_address = None;

    for (k, v) in map {
        match k.as_text() {
            Some("granter") => {
                if let Some(code) = unrun_format_in_granter(v) {
                    unrun_address = unrun_address.or(Some(code));
                    granter = Some(Granter::Single(Hash::zero()));
                    continue;
                }
                granter = Some(
                    entity_capability::decode_granter(v)
                        .map_err(|e| ProtocolError::Invalid(e.to_string()))?,
                );
            }
            Some("grantee") => {
                if let Some(b) = v.as_bytes() {
                    if let Some(code) = unrun_format_of_bytes(b) {
                        unrun_address = unrun_address.or(Some(code));
                        grantee = Some(Hash::zero());
                    } else {
                        grantee = Hash::from_bytes(b).ok();
                    }
                }
            }
            // ⛔ **`-41-B` G4 / `-41-C` G11: a `parent` is an address
            // collection resolves, so it never reads as absent.** This was
            // `from_bytes(b).ok()`: a `parent` that did not decode became
            // `None`, and the link read as a ROOT. Now one that does not decode
            // is a decode error (the walker's `Unreachable`, `403`), and one
            // under a format this peer does not run is the named `400`. Null
            // is absent (§1.3).
            Some("parent") => match v {
                ciborium::Value::Null => {}
                ciborium::Value::Bytes(b) => match Hash::from_bytes(b) {
                    Ok(h) => parent = Some(h),
                    Err(
                        entity_hash::HashError::UnsupportedAlgorithm(code)
                        | entity_hash::HashError::ReservedFormat(code),
                    ) => return Err(ProtocolError::UnsupportedContentHashFormat(code)),
                    Err(e) => {
                        return Err(ProtocolError::Invalid(format!(
                            "parent does not decode: {e}"
                        )))
                    }
                },
                _ => return Err(ProtocolError::Invalid("parent is not a system/hash".into())),
            },
            Some("minted_under") => {
                if let Some(b) = v.as_bytes() {
                    minted_under = Hash::from_bytes(b).ok();
                }
            }
            Some("created_at") => {
                // A `created_at` that is not a `primitive/uint` reads as 0 —
                // the epoch — which is the fail-closed direction here: it is
                // never future-dated and it makes `start` as early as
                // possible, so nothing is admitted that an honest value would
                // have refused.
                created_at = v
                    .as_integer()
                    .and_then(|i| u64::try_from(i).ok())
                    .unwrap_or(0);
            }
            Some("not_before") => {
                not_before = v.as_integer().and_then(|i| u64::try_from(i).ok());
            }
            Some("expires_at") => {
                expires_at = v.as_integer().and_then(|i| u64::try_from(i).ok());
            }
            _ => {}
        }
    }

    Ok(CapabilityChainFields {
        created_at,
        granter: granter.ok_or(ProtocolError::MissingField("granter"))?,
        grantee: grantee.ok_or(ProtocolError::MissingField("grantee"))?,
        parent,
        not_before,
        expires_at,
        minted_under,
        unrun_address,
    })
}

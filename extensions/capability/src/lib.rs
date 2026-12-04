//! `system/capability` handler — V7 §6.2 (`request` / `delegate` / `revoke`).
//!
//! ## Operations
//!
//! - **`request`** — attenuate from the caller's authenticated capability.
//!   The peer mints a new token rooted at the local peer identity granting
//!   any subset of what the caller already holds. Cannot widen.
//! - **`delegate`** — given a peer-issued parent token (granter ==
//!   local peer identity) plus a desired attenuation, mint a child token
//!   with `parent` set to the parent's hash. Caller-to-caller delegation
//!   is not handled here — the caller signs that locally.
//! - **`revoke`** — write a revocation marker at
//!   `system/capability/revocations/{token-hash}`. Only the granter of
//!   the token (i.e. the local peer for tokens it issued) may revoke.
//!
//! Several aspects of V7 §6.2 are under-specified; the interim picks
//! match Go's `ext/capability` for cross-impl interop and are logged in
//! `docs/SPEC-AMBIGUITIES.md` (entries V7-6.2-A1..A5).

use std::sync::Arc;

use async_trait::async_trait;
use entity_capability::{
    decode_grant_entry, is_attenuated, mint_within_presented, CapabilityToken, GrantEntry, Granter,
};
use entity_crypto::IdentityKeypair;
use entity_entity::{Entity, TYPE_SIGNATURE};
use entity_handler::{
    error_entity, Handler, HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST,
    STATUS_FORBIDDEN, STATUS_NOT_FOUND, STATUS_NOT_SUPPORTED,
};
use entity_hash::{revocation_marker_path, Hash};
use entity_store::{ContentStore, LocationIndex, StoreError};
use entity_types::{
    PeerData, TYPE_CAP_GRANT, TYPE_CAP_POLICY_ENTRY, TYPE_CAP_REVOCATION, TYPE_CAP_TOKEN, TYPE_PEER,
};

const STATUS_UNAUTHENTICATED: u32 = 401;
const STATUS_INTERNAL: u32 = 500;

/// Policy-table fallback segment (V7.62 §6.2 closeout F8) — re-exported
/// from `core/capability` so callers can reference the constant via the
/// handler crate they already depend on.
pub use entity_capability::POLICY_FALLBACK_SEGMENT;

/// Which of the three §6.2 policy-lookup forms produced a match.
///
/// ⚠ **Not diagnostics any more (rev 10).** `Fallback` is the `default` entry,
/// which **names nobody** — so it may not set a durable lifetime and may not
/// name a `system/validate/` seam, and the two named forms may. The handshake
/// side carries the same distinction as `MatchedPolicy::exact`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyMatchForm {
    /// `system/capability/policy/{hex(identity_hash)}` — the canonical form.
    Hex,
    /// `system/capability/policy/{base58_peer_id}` — the pre-contact
    /// affordance, canonicalized to hex on match.
    Base58,
    /// `system/capability/policy/default` — the peer-wide fallback, matched
    /// only because this caller had no entry of their own.
    Fallback,
}

impl PolicyMatchForm {
    fn as_str(self) -> &'static str {
        match self {
            Self::Hex => "hex",
            Self::Base58 => "base58",
            Self::Fallback => POLICY_FALLBACK_SEGMENT,
        }
    }
}

/// A matched `system/capability/policy/{peer_pattern}` entry, as the two
/// ceilings it carries: `grants` (the scope ceiling, §6.2 step 3) and
/// `ttl_ms` (the temporal ceiling, §6.2 step 4).
struct PolicyEntry {
    grants: Vec<GrantEntry>,
    /// Optional; absent = this entry adds no temporal bound. It is **not**
    /// a default TTL — it is a CEILING, and it is this peer's withdrawal
    /// latency for tokens already minted under the entry.
    ttl_ms: Option<u64>,
    /// ⛔ **S-15: the entry's own `expires_at`, set by `configure` from the
    /// configurer's token.** A token minted under this entry expires **no later
    /// than** it (revision 14's `configure` bullet) — **while the entry is
    /// `live`.** A dead entry's instant is in the past, and using it as a
    /// ceiling would refuse with the wrong code (B C-9).
    expires_at: Option<u64>,
    /// ⛔ **Revision 15 ruling 1 / keystone F98: a DEAD entry MATCHES and
    /// GRANTS NOTHING** — expired, or its `parent` expired or revoked. It is
    /// still an entry, so it still suppresses `default`; its `grants` are
    /// emptied, which makes the §6.2 step-3 ceiling zero and `request` able to
    /// mint nothing under it.
    ///
    /// ⚠ **This was `return None` — fall-through — and the comment here said so
    /// and said it was fail-open, which keystone's F98 named and arch has now
    /// ruled.** The shape: an operator's delegate `configure`s an entry that
    /// RESTRICTS one peer; when the delegate's token is revoked the restriction
    /// lapsed into `default`, or into no ceiling at all. Three seats were
    /// fail-open here in the same way and all three said so — ⭐ **cohort
    /// agreement on a reading that every seat had flagged as suspect**, which is
    /// the shape [ADR-0012] warns about and the second time this arc has hit it.
    live: bool,
}

/// `system/capability` handler implementing request / delegate / revoke.
pub struct CapabilityHandler {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    /// What this handler's writes go through ([`Self::with_pipeline`]); ⚠
    /// until the peer supplies it, an [`entity_store::Unhooked`] over
    /// `location_index` — on a peer the dispatcher, whose synchronous write
    /// runs the consumers as every write here did before step 4.
    pipeline: Arc<dyn entity_store::WritePipeline>,
    local_peer_id: String,
    qualified_pattern: String,
    /// Hash of the local peer's `system/peer` identity entity. The
    /// granter on every token minted here.
    identity_hash: Hash,
    /// Cached identity entity, re-emitted with each grant in `included`
    /// so the caller's chain verifier can resolve the granter without a
    /// follow-up `tree:get`.
    identity_entity: Entity,
    /// Local peer keypair — signs every minted token. Polymorphic over
    /// key_type (v7.67 Phase 2) so an Ed448 peer signs with Ed448.
    keypair: IdentityKeypair,
    /// The peer's declared retentions (post-`0.8.3.30` C DRAFT 10 item 3c):
    /// the chain a `configure` at a caller's request stores is held while its
    /// entry is bound. Share the peer's set via [`Self::with_retentions`].
    retentions: Arc<entity_store::Retentions>,
}

/// The authority a policy entry binds at `system/capability/policy/{key}`:
/// the entry itself, so a re-`configure` is a new generation and a plain
/// `tree:put` removing or replacing the entry ends the old one (CAP-3).
fn policy_entry_authority(entity: &Entity) -> Option<String> {
    (entity.entity_type == TYPE_CAP_POLICY_ENTRY).then(|| entity.content_hash.to_string())
}

impl CapabilityHandler {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        local_peer_id: String,
        identity_hash: Hash,
        identity_entity: Entity,
        keypair: IdentityKeypair,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/capability", local_peer_id);
        Self {
            content_store,
            pipeline: Arc::new(entity_store::Unhooked::new(location_index.clone())),
            location_index,
            local_peer_id,
            qualified_pattern,
            identity_hash,
            identity_entity,
            keypair,
            retentions: Self::registered(Arc::new(entity_store::Retentions::new())),
        }
    }

    /// ⭐ **The peer's write pipeline** (the same object as the index): the
    /// handler's binds then wait, run each consumer's awaited form, and report
    /// a bind that did not commit (PLAN-2026-11-18-a step 4).
    pub fn with_pipeline(mut self, pipeline: Arc<dyn entity_store::WritePipeline>) -> Self {
        self.pipeline = pipeline;
        self
    }

    /// Share the peer's declared retentions (see the field).
    pub fn with_retentions(mut self, retentions: Arc<entity_store::Retentions>) -> Self {
        self.retentions = Self::registered(retentions);
        self
    }

    /// `retentions`, told which authority a policy entry binds — so the commit
    /// observer ends an entry's retention at a write this handler did not make.
    fn registered(retentions: Arc<entity_store::Retentions>) -> Arc<entity_store::Retentions> {
        retentions.register_authority("capability/configure", Arc::new(policy_entry_authority));
        retentions
    }

    async fn handle_request(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let caller_cap = match ctx.caller_capability.as_ref() {
            Some(c) => c,
            None => {
                return Ok(HandlerResult::error(
                    STATUS_UNAUTHENTICATED,
                    error_entity(
                        // §3.3's 401 default `code` (X-10). `unauthenticated` is
                        // defined in no specification, and §3.3's Default-code
                        // force has made an undefined spelling non-conformant
                        // since `0.8.2.7` — the row simply named no default to
                        // fall back to until X-10 pinned `authentication_failed`
                        // (the code §5.2a already assigns to this class).
                        "authentication_failed",
                        "request requires an authenticated caller capability",
                    ),
                ));
            }
        };
        let author = match ctx.author {
            Some(h) => h,
            None => {
                return Ok(HandlerResult::error(
                    STATUS_UNAUTHENTICATED,
                    error_entity(
                        // §3.3's 401 default `code` (X-10). `unauthenticated` is
                        // defined in no specification, and §3.3's Default-code
                        // force has made an undefined spelling non-conformant
                        // since `0.8.2.7` — the row simply named no default to
                        // fall back to until X-10 pinned `authentication_failed`
                        // (the code §5.2a already assigns to this class).
                        "authentication_failed",
                        "request requires an EXECUTE author identity",
                    ),
                ));
            }
        };

        // P-2 rung 1, BEFORE the typed decode — see `grants_list_shape_refusal`
        // for why the order is the requirement and not a preference.
        if let Some(refusal) = grants_list_shape_refusal(&ctx.params) {
            return Ok(refusal);
        }

        let req = match decode_capability_request(&ctx.params) {
            Ok(r) => r,
            Err(msg) => {
                return Ok(HandlerResult::error(
                    STATUS_BAD_REQUEST,
                    error_entity("invalid_params", &msg),
                ));
            }
        };
        if req.grants.is_empty() {
            return Ok(HandlerResult::error(
                STATUS_BAD_REQUEST,
                error_entity(
                    "invalid_params",
                    "capability-request must specify at least one grant entry",
                ),
            ));
        }
        // ⛔ §5.4 (0.8.2.21) — an unmatchable scope pattern makes the capability
        // INVALID, and the refusal belongs here because this is the last moment
        // the **granter** can be told. `exclude: ["*/secret"]` is a plausible
        // spelling of *not `secret`, in any peer's namespace* (the intended
        // form is `/*/secret`); it canonicalizes to NEVER_MATCH, carves out
        // nothing, and hands back a grant silently WIDER than its author wrote,
        // with no error anywhere, because the sentinel is designed not to raise.
        //
        // `unmatchable_scope_pattern` is why this is not also a `MAY`: two
        // conformant peers, one refusing and one honouring the wider grant,
        // reach different authorization decisions on the same capability bytes.
        // The evaluation-side deny in `matches_scope` / `check_resource_scope`
        // is the other layer and neither substitutes for the other.
        //
        // ⭐ **All four mint rungs are one function now** — see
        // [`issuable_grants_refusal`] for the order and for the readability
        // rung `0.8.3.24` added. They were two open-coded checks here and two
        // in `delegate`, which is how `configure` ended up with none of them.
        if let Some(refusal) = issuable_grants_refusal(&req.grants) {
            return Ok(refusal);
        }

        // The matched policy entry is consulted twice — as the scope CEILING
        // at step 3 below, and as the temporal ceiling (`ttl_ms`) at step 4 —
        // so resolve it once, up front.
        //
        // ⛔ An entry this peer could not READ is not an absent one: absent
        // falls through to `default`, so a restricting entry that fails to
        // read lapsed into the wider fallback (F98's shape, by a failed read).
        // `500 storage_error` / `507`, nothing minted.
        let policy = match self.lookup_policy_entry(&author).await {
            Ok(p) => p,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "capability:request: the policy entry",
                ))
            }
        };
        let created_at = now_ms();
        // §6.2 step 4's temporal ceiling, computed BEFORE the step-3
        // attenuation probe so the probe and the minted token share a shape.
        // They must: `is_attenuated` enforces §5.6's "child expiration must
        // not exceed parent's", and a probe carrying `expires_at: None`
        // against a caller cap that *does* expire is an infinite child under
        // a finite parent — every request from an expiring cap would 403,
        // whatever `ttl_ms` it asked for. (EXTENSION-ROLE v1.7 §5.3 names the
        // same rule for the RL2 hypothetical, in its escalating direction:
        // build the probe with the expiry the issued cap will actually get.)
        let expires_at = clamp_mint_expiry(
            created_at,
            caller_cap.expires_at,
            policy.as_ref().and_then(|(e, _)| e.ttl_ms),
            req.ttl_ms,
            // ⛔ **A DEAD entry's `expires_at` is in the PAST and is not a
            // ceiling** (B C-9: *"it does not make the token expire on
            // arrival"*). Passing it would refuse with ruling 5's
            // `capability_expired`, which says the caller asked for too long a
            // lifetime — when what actually happened is that the entry's
            // ceiling is now zero and the refusal owed is
            // `scope_exceeds_authority` from the step-3 probe below.
            // **Fail-closed either way; the CODE is the difference, and it is
            // the thing the caller acts on.**
            policy
                .as_ref()
                .filter(|(e, _)| e.live)
                .and_then(|(e, _)| e.expires_at),
        );

        // ⛔ **The seam strip on this mint is DELETED — revision 11 withdrew
        // the seam rule** (`entity-core-protocol` `42ee763`). `request` mints
        // what the caller asked for, bounded by the caller's own capability and
        // by the policy entry's ceilings (landed §6.2 steps 3–4), and by
        // nothing that reads a handler name.
        //
        // ⚠ **The lesson from the arm that WAS here survives the rule's
        // withdrawal, and it is why this comment stays.** go's validator caught
        // a defect in the strip itself: the narrowed value guarded the
        // `is_empty()` check and the **unnarrowed** one reached the mint, so a
        // seam-*only* request refused correctly while a **mixed** one was signed
        // with the seam intact. An all-or-nothing row cannot see that —
        // `is_empty()` is a different predicate from *this is what we signed*.
        // **Assert on the bytes the peer signed, not on the status.** That rule
        // is in `AGENTS.md` and governs every clause, not just the dead one.
        let requested_grants = req.grants.clone();

        // ⛔ **`child` IS THE TOKEN, not a probe of it — the mint below reads
        // `child.grants` and never `req.grants` again.**
        //
        // ⚠ This is the arm `entity-core-go`'s validator caught here
        // (`security.seams_request_minted_root_names_no_seam_for_an_unnamed_key`,
        // go `82170d5`): the strip reached the attenuation probe and the
        // *empty* refusal, while `mint_and_return` was still handed
        // `req.grants`. A **seam-only** request therefore refused correctly —
        // every entry had been dropped, so the `is_empty()` arm fired — and a
        // **mixed** one (`[[system/query], [system/validate/clock]]`) was
        // minted with the seam name intact. The narrowed set guarding the
        // check while the unnarrowed set reaches the write is the defect
        // class, and the row that only drives the all-or-nothing arm cannot
        // see it: `is_empty()` is a different predicate from *this is what we
        // signed*. Mint from the same value the checks ran against.
        let child = CapabilityToken {
            minted_under: None,
            grants: requested_grants,
            granter: Granter::single(self.identity_hash),
            grantee: author,
            parent: None,
            created_at,
            expires_at,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        // V7.62 §6.2 evaluation contract for `request` step 3: validate the
        // request grants as a subset of BOTH the caller's authenticated cap
        // (attenuation floor) AND the matched policy entry (per-peer
        // ceiling), if a policy entry exists. Pure-attenuation flow works
        // without a policy entry by skipping the policy ceiling.
        //
        // ⛔ The floor is §5.5a surface 4 (X-12): the child in this peer's
        // frame, the caller's capability in its granter's. The policy
        // ceiling below is this peer's own and stays local-both.
        if !mint_within_presented(
            &child,
            caller_cap,
            &self.local_peer_id,
            &self.identity_hash,
            |h| ctx.included.get(h),
        ) {
            return Ok(HandlerResult::error(
                STATUS_FORBIDDEN,
                error_entity(
                    "scope_exceeds_authority",
                    "requested scope is not an attenuation of the caller's authenticated capability",
                ),
            ));
        }
        if let Some((entry, form)) = policy.as_ref() {
            let policy_token = CapabilityToken {
                minted_under: None,
                grants: entry.grants.clone(),
                granter: Granter::single(self.identity_hash),
                grantee: self.identity_hash,
                parent: None,
                created_at: 0,
                expires_at: None,
                not_before: None,
                delegation_caveats: None,
                nonce: None,
            };
            if !is_attenuated(&child, &policy_token, &self.local_peer_id) {
                // Say WHICH entry did this. A `default` entry is the fallback
                // for every caller without a more specific one, so a narrow
                // one silently becomes the ceiling for the whole peer — and it
                // reads as purely additive at the seeding API, because on the
                // *connection* path (`assemble_inbound_grants`) the same entry
                // is UNIONED on as a floor. One key, two opposite meanings, in
                // two different crates. That collision cost a 13/13 → 7 P/6 F
                // regression on 2026-08-08; the operator's only clue was a
                // bare 403, so name the form here.
                tracing::warn!(
                    policy_form = form.as_str(),
                    "capability: §6.2 request attenuated to nothing by the \
                     matched policy entry — this entry is a CEILING here and a \
                     FLOOR on the connection path; a `default` entry narrower \
                     than what callers legitimately request rejects all of them"
                );
                return Ok(HandlerResult::error(
                    STATUS_FORBIDDEN,
                    error_entity(
                        "scope_exceeds_authority",
                        "requested scope exceeds the matched policy entry's grants",
                    ),
                ));
            }
        }

        self.mint_and_return(
            child.grants,
            author,
            None,
            created_at,
            expires_at,
            &ctx.included,
        )
        .await
    }

    /// V7 §6.2 v7.64 dual-form policy resolution. Walks the lookup
    /// order: (1) hex form, (2) Base58 form, (3) `default`. Returns
    /// the first matching entry — its `grants` array and its optional
    /// `ttl_ms` ceiling — **and which form matched**, or `None` if no
    /// entry exists at any of the three paths.
    ///
    /// **First match wins, and an exact match suppresses `default` even
    /// when it is empty.** That is what makes `configure{grants: []}` a
    /// withdrawal rather than a no-op: the empty entry matches at step
    /// (1), so `default` is never consulted, and an empty ceiling fails
    /// every non-empty request's subset check. Removing the entry is the
    /// distinct third operation — it restores the `default` fallback.
    /// (PROPOSAL-CAPABILITY-EMPTY-GRANTS-AND-POLICY-WITHDRAWAL §2.2/§3.)
    ///
    /// The form is carried purely for diagnostics — a
    /// [`PolicyMatchForm::Fallback`] match means this caller had no
    /// entry of their own and inherited the peer-wide `default`, which
    /// is the case where a narrow entry rejects requests its author
    /// never meant to reject.
    ///
    /// Hex is canonical; Base58 is the pre-configuration affordance
    /// (operator pasted the handle before knowing the public_key).
    /// When a Base58 entry matches, the handler MAY canonicalize it
    /// (write the hex form, delete the Base58 form — §2.3 SHOULD,
    /// self-healing idempotent pair). This impl canonicalizes; if a
    /// concurrent handshake races the write the worst case is a
    /// transient overlap with hex winning on next read.
    ///
    /// The caller's canonical Base58 PeerID is derived from their
    /// `system/peer` entity at `&Hash` per V7 §1.5 v7.65 — pure function
    /// of `(public_key, key_type)`. This dual-form policy mechanism is
    /// the v7.65 §6 lazy-canonicalization machinery: operator may write
    /// a pre-configured Base58-form entry before having the public_key;
    /// on first match (post-handshake) it canonicalizes in place.
    ///
    /// ⛔ **`Err` when a read this walk decides on fails** — an entry, or the
    /// author's identity that names its Base58 form. Never *no entry*: the
    /// walk would fall through to a WIDER `default`.
    async fn lookup_policy_entry(
        &self,
        author: &Hash,
    ) -> Result<Option<(PolicyEntry, PolicyMatchForm)>, StoreError> {
        let author_hex = hex_of(author);
        let by_hex = format!(
            "/{}/system/capability/policy/{}",
            self.local_peer_id, author_hex
        );
        if let Some(entry) = self.read_policy_entry(&by_hex).await? {
            return Ok(Some((entry, PolicyMatchForm::Hex)));
        }

        // Try the Base58 form (pre-configured "pending-canonicalization"
        // entry per V7 §3.6 v7.65). The peer's canonical Base58 is derived
        // from `(public_key, key_type)` in their content-addressed
        // `system/peer` entity. Absent or malformed → skip to default; a
        // failed read is `Err`.
        if let Some(author_b58) = self.lookup_peer_canonical_base58(author).await? {
            let by_b58 = format!(
                "/{}/system/capability/policy/{}",
                self.local_peer_id, author_b58
            );
            if let Some(entry) = self.read_policy_entry(&by_b58).await? {
                // V7 §3.6 v7.65 lazy-canonicalization event: pubkey is now
                // known (this codepath only fires post-resolve); rebind the
                // policy entry under the canonical hex form and clear the
                // Base58 entry. Idempotent + self-healing.
                self.canonicalize_policy_entry(&by_b58, &by_hex).await;
                return Ok(Some((entry, PolicyMatchForm::Base58)));
            }
        }

        let by_default = format!(
            "/{}/system/capability/policy/{}",
            self.local_peer_id, POLICY_FALLBACK_SEGMENT
        );
        Ok(self
            .read_policy_entry(&by_default)
            .await?
            .map(|e| (e, PolicyMatchForm::Fallback)))
    }

    /// Derive the canonical wire PeerID (Base58) for the peer at
    /// `identity_hash` by decoding their `system/peer` entity and applying
    /// V7 §1.5 v7.65 canonical-form-per-`key_type` (Ed25519 → identity-
    /// multihash). Returns `None` for non-peer entities or malformed data,
    /// `Err` when the entity is held and could not be read.
    async fn lookup_peer_canonical_base58(
        &self,
        identity_hash: &Hash,
    ) -> Result<Option<String>, StoreError> {
        let Some(entity) = self.content_store.load(identity_hash).await? else {
            return Ok(None);
        };
        if entity.entity_type != entity_crypto::TYPE_PEER {
            return Ok(None);
        }
        Ok(PeerData::from_entity(&entity)
            .ok()
            .and_then(|data| data.canonical_peer_id()))
    }

    /// V7 §6.2 v7.64 §2.3 canonicalization. Two independent idempotent
    /// operations: copy entity from Base58 path to hex path, then delete
    /// Base58 path. Errors are logged + tolerated — the next match-and-
    /// canonicalize cycle re-runs the delete; the system converges.
    ///
    /// Through the awaited writes (step 4): ⛔ **the Base58 entry is deleted
    /// only once the hex one has bound** — a delete after a hex bind that did
    /// not commit would lose the entry. A read or write that fails is logged
    /// and the next cycle retries, as before.
    async fn canonicalize_policy_entry(&self, b58_path: &str, hex_path: &str) {
        let h = match self.location_index.lookup(b58_path).await {
            Ok(Some(h)) => h,
            Ok(None) => return, // raced — already gone, nothing to canonicalize
            Err(e) => {
                tracing::warn!(error = %e, "policy canonicalization: the Base58 entry could not be read");
                return;
            }
        };
        // C DRAFT 10 item 3c: the entry's retention moves with it — the same
        // authority, now bound at the hex key — before either write, so
        // neither commit ends it.
        self.retentions.move_bound(b58_path, hex_path);
        // Write hex (idempotent — overwriting with same bytes is a no-op).
        let bound = self
            .pipeline
            .set_async(hex_path, h, entity_store::EmitContext::default())
            .await;
        if let Err(e) = entity_handler::refused_as_store_error(&bound, hex_path) {
            tracing::warn!(error = %e, "policy canonicalization: the hex entry did not bind; the Base58 entry stays");
            return;
        }
        // Delete Base58 (idempotent — absent is a no-op).
        let (_, removed) = self
            .pipeline
            .remove_async(b58_path, entity_store::EmitContext::default())
            .await;
        if let Err(e) = entity_handler::refused_as_store_error(&removed, b58_path) {
            tracing::warn!(error = %e, "policy canonicalization: the Base58 entry stays bound");
        }
        tracing::debug!(
            from = %b58_path,
            to = %hex_path,
            "V7 §6.2 v7.64: canonicalized Base58-form policy entry to hex form"
        );
    }

    /// The policy entry at `path`: `Ok(None)` when none is bound or held, or
    /// what is there is not an entry; `Err` when a read failed.
    async fn read_policy_entry(&self, path: &str) -> Result<Option<PolicyEntry>, StoreError> {
        let Some(h) = self.location_index.lookup(path).await? else {
            return Ok(None);
        };
        let Some(entity) = self.content_store.load(&h).await? else {
            return Ok(None);
        };
        self.decode_policy_entry(path, &entity).await
    }

    /// [`Self::read_policy_entry`]'s decode, over an entity already read.
    /// ⛔ **`Err` when the entry's `minted_under` walk could not READ a link
    /// or a marker** (step 5 (d2)): the synchronous walk read a failed read as
    /// an unresolvable link, so the entry was dead and granted nothing — a
    /// storage failure answered as a revocation.
    async fn decode_policy_entry(
        &self,
        path: &str,
        entity: &Entity,
    ) -> Result<Option<PolicyEntry>, StoreError> {
        if entity.entity_type != TYPE_CAP_POLICY_ENTRY {
            return Ok(None);
        }
        let Ok(val) = ciborium::de::from_reader::<ciborium::Value, _>(entity.data.as_slice())
        else {
            return Ok(None);
        };
        let Some(map) = val.as_map() else {
            return Ok(None);
        };
        let mut grants: Option<Vec<GrantEntry>> = None;
        let mut ttl_ms: Option<u64> = None;
        let mut expires_at: Option<u64> = None;
        let mut minted_under: Option<entity_hash::Hash> = None;
        for (k, v) in map {
            match k.as_text() {
                Some("grants") => {
                    let Some(arr) = v.as_array() else {
                        return Ok(None);
                    };
                    let mut out = Vec::with_capacity(arr.len());
                    for entry in arr {
                        let Ok(g) = decode_grant_entry(entry) else {
                            return Ok(None);
                        };
                        out.push(g);
                    }
                    grants = Some(out);
                }
                Some("ttl_ms") => {
                    ttl_ms = entity_capability::decode_ttl_ms(v);
                }
                Some("expires_at") => {
                    expires_at = v.as_integer().and_then(|i| u64::try_from(i).ok());
                }
                // ⛔ **B C-10: the entry's rule-3 link is `minted_under`.**
                // `parent` is §5.5's chain link and a policy entry is never
                // one, so the old spelling made one word mean two things.
                Some("minted_under") => {
                    minted_under = v
                        .as_bytes()
                        .and_then(|b| entity_hash::Hash::from_bytes(b).ok());
                }
                _ => {}
            }
        }
        // ⛔ **AN EXPIRED ENTRY, OR ONE WHOSE `parent` FAILS, STILL MATCHES AND
        // GRANTS NOTHING `[MUST]`** — revision 15 ruling 1, arch's answer to
        // keystone's **F98**, which all five M1 builders hit independently and
        // which this reader recorded as open and fail-open until now.
        //
        // > *"A policy entry that is expired, or whose `parent` is expired or
        // > revoked, **still matches and grants nothing.** It suppresses
        // > `default`."*
        //
        // ⭐ **The fail-open shape F98 named, for the record:** an operator's
        // delegate `configure`s an entry that **restricts** one peer, with
        // narrow or empty grants suppressing a wider `default`. Under the old
        // *"no entry"* reading, revoking the delegate's token made the
        // restriction lapse into `default` — **a restriction lapsing into a
        // wider grant.** Emptying the grants instead makes the §6.2 step-3
        // ceiling zero, so a `request` under a dead entry can mint nothing.
        //
        // ⚠ **The `minted_under` half is read from DURABLE state** (B C-10's
        // name for the link), like the handler grant's: an entry's link names
        // the configurer's token, and resolving it from a request's view would
        // let a caller carry a fresh copy of a revoked one and re-animate a
        // ceiling.
        // The rule is `entity_protocol::stored_authority_live_async`, which
        // IDENTITY's `peer_config` (repair set §7.6 rule 3) answers to as well.
        let live = entity_protocol::stored_authority_live_async(
            expires_at,
            minted_under,
            &entity_protocol::DurableRevocationView {
                local_peer_id: &self.local_peer_id,
                content_store: self.content_store.as_ref(),
                location_index: self.location_index.as_ref(),
            },
        )
        .await?;
        if !live {
            tracing::debug!(
                path = %path,
                "policy entry is past its own `expires_at`, or its `minted_under` is revoked \
                 or unresolvable — it still MATCHES and grants nothing (revision 15 ruling 1 \
                 / F98; S-15 rule 3, B C-10)"
            );
        }
        // No `grants` key at all is not a policy entry we can consult — an
        // entry that carries `grants: []` IS one (the withdrawal form).
        let grants = match (live, grants) {
            (true, Some(grants)) => grants,
            (true, None) => return Ok(None),
            (false, _) => Vec::new(),
        };
        Ok(Some(PolicyEntry {
            grants,
            ttl_ms,
            expires_at,
            live,
        }))
    }

    async fn handle_delegate(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let author = match ctx.author {
            Some(h) => h,
            None => {
                return Ok(HandlerResult::error(
                    STATUS_UNAUTHENTICATED,
                    error_entity(
                        // §3.3's 401 default `code` (X-10). `unauthenticated` is
                        // defined in no specification, and §3.3's Default-code
                        // force has made an undefined spelling non-conformant
                        // since `0.8.2.7` — the row simply named no default to
                        // fall back to until X-10 pinned `authentication_failed`
                        // (the code §5.2a already assigns to this class).
                        "authentication_failed",
                        "delegate requires an EXECUTE author identity",
                    ),
                ));
            }
        };

        // V7.62 closeout F1 (same-peer-only): v1 enforces `caller ==
        // local_peer`. Cross-peer self-attenuation is structurally
        // underspecified (V7 §5.5 requires `child.granter` to sign, but
        // the handler runs on the issuer peer and does not hold a remote
        // caller's keypair — so the resulting chain `hash_equals(parent.
        // grantee = remote, child.granter = local)` fails verification).
        // Return 501 (not 403): this is a missing-mechanism case, not a
        // missing-authority case; the caller should self-attenuate
        // client-side rather than re-request with a wider cap. Spec edit
        // pending (PROPOSAL-V7-CAPABILITY-HANDLER-CLOSEOUT-AMENDMENTS).
        if author != self.identity_hash {
            return Ok(HandlerResult::error(
                STATUS_NOT_SUPPORTED,
                error_entity(
                    "unsupported_operation",
                    "delegate is same-peer-only in v1: cross-peer self-attenuation is performed client-side (construct + sign the child cap locally from the parent)",
                ),
            ));
        }

        // V7.62 §3.6 amended: input is `system/capability/delegate-request`
        // = {parent, grants, ttl_ms?}. Parent moved off the resource_target
        // (where v7.60-era impl read it) and into params.
        // P-2 rung 1, BEFORE the typed decode (see `grants_list_shape_refusal`).
        if let Some(refusal) = grants_list_shape_refusal(&ctx.params) {
            return Ok(refusal);
        }

        let req = match decode_delegate_request(&ctx.params) {
            Ok(r) => r,
            Err(msg) => {
                return Ok(HandlerResult::error(
                    STATUS_BAD_REQUEST,
                    error_entity("invalid_params", &msg),
                ));
            }
        };
        let parent_hash = req.parent;
        if req.grants.is_empty() {
            return Ok(HandlerResult::error(
                STATUS_BAD_REQUEST,
                error_entity(
                    "invalid_params",
                    "delegate-request must specify at least one grant entry",
                ),
            ));
        }
        // ⛔ §5.4 (0.8.2.21) — see `handle_request`. Delegation is the second
        // authoring surface the ruling names, and it is the one where the
        // widening compounds: `is_attenuated` reads the child's `exclude` as a
        // narrowing, so an unmatchable exclude passes the subset check as
        // though it narrowed and then carves out nothing at use.
        //
        // ⚠ **And delegation is where the readability rung bites hardest.**
        // §5.6's attenuation is per grant PAIR, so an unreadable child grant is
        // covered by nothing and would fail the subset bound anyway — but it
        // would fail it as an *attenuation violation* (`403`), telling the
        // caller its scope was too wide when its grant was unreadable. P-2
        // puts the shape refusal first for that reason.
        if let Some(refusal) = issuable_grants_refusal(&req.grants) {
            return Ok(refusal);
        }

        // ⛔ A parent this peer could not READ is `500`/`507`, never
        // `404 parent_not_found`.
        let parent_entity = match self.content_store.load(&parent_hash).await {
            Ok(Some(e)) => e,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "capability:delegate: the parent token",
                ))
            }
            Ok(None) => {
                return Ok(HandlerResult::error(
                    STATUS_NOT_FOUND,
                    error_entity(
                        "parent_not_found",
                        &format!(
                            "delegate parent token not in store: {}",
                            hex_of(&parent_hash)
                        ),
                    ),
                ));
            }
        };
        if parent_entity.entity_type != TYPE_CAP_TOKEN {
            return Ok(HandlerResult::error(
                STATUS_BAD_REQUEST,
                error_entity(
                    "invalid_parent",
                    &format!(
                        "delegate parent must be {TYPE_CAP_TOKEN}, got: {}",
                        parent_entity.entity_type
                    ),
                ),
            ));
        }
        let parent_token = match CapabilityToken::from_entity(&parent_entity) {
            Ok(t) => t,
            Err(e) => {
                return Ok(HandlerResult::error(
                    STATUS_INTERNAL,
                    error_entity(
                        "internal_error",
                        &format!("failed to decode parent token: {e}"),
                    ),
                ));
            }
        };
        // V7.62 §6.2: "Handler checks parent.grantee == caller's
        // authenticated identity (direct hold, not chain-walk)." This is
        // the v1 self-attenuation auth model. The v7.60-era granter check
        // is replaced.
        if parent_token.grantee != author {
            return Ok(HandlerResult::error(
                STATUS_FORBIDDEN,
                error_entity(
                    "scope_exceeds_authority",
                    "delegate requires caller to directly hold the parent (parent.grantee == caller); chain-walked indirection is not in v1",
                ),
            ));
        }

        let child = CapabilityToken {
            minted_under: None,
            grants: req.grants.clone(),
            granter: Granter::single(self.identity_hash),
            grantee: author,
            parent: Some(parent_hash),
            created_at: 0,
            expires_at: parent_token.expires_at,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        if !is_attenuated(&child, &parent_token, &self.local_peer_id) {
            return Ok(HandlerResult::error(
                STATUS_FORBIDDEN,
                error_entity(
                    "scope_exceeds_authority",
                    "delegated scope is not an attenuation of the parent capability",
                ),
            ));
        }

        let created_at = now_ms();
        let mut expires_at = req.ttl_ms.and_then(|t| created_at.checked_add(t));
        if let Some(parent_exp) = parent_token.expires_at {
            expires_at = Some(match expires_at {
                Some(e) => e.min(parent_exp),
                None => parent_exp,
            });
        }

        self.mint_and_return(
            req.grants,
            author,
            Some(parent_hash),
            created_at,
            expires_at,
            &ctx.included,
        )
        .await
    }

    async fn handle_configure(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // V7.62 §6.2 baseline policy surface: write a policy entry at
        // `system/capability/policy/{peer_pattern}`. Auth on the caller's
        // cap is already enforced by the dispatcher (standard handler-op
        // cap check); this handler manages its own namespace (§6.2
        // self-namespace authorization) and the tree write is
        // handler-authorized.
        if ctx.params.entity_type != TYPE_CAP_POLICY_ENTRY {
            return Ok(HandlerResult::error(
                STATUS_BAD_REQUEST,
                error_entity(
                    "invalid_params",
                    &format!(
                        "configure params must be {TYPE_CAP_POLICY_ENTRY}, got: {}",
                        ctx.params.entity_type
                    ),
                ),
            ));
        }
        let peer_pattern = match decode_policy_peer_pattern(&ctx.params) {
            Ok(p) => p,
            Err(msg) => {
                return Ok(HandlerResult::error(
                    STATUS_BAD_REQUEST,
                    error_entity("invalid_params", &msg),
                ));
            }
        };
        // P-8 (0.8.3.24): two codes, split by whether the value decodes AS a
        // peer-id. `invalid_peer_pattern` — which this site minted until
        // `0.8.3.24`, and which go measured on all three of its
        // `poldf_configure_*` cells — appears in no specification.
        match classify_peer_pattern(&peer_pattern) {
            PeerPatternVerdict::Valid => {}
            PeerPatternVerdict::UnsupportedKeyType(why) => {
                return Ok(HandlerResult::error(
                    STATUS_BAD_REQUEST,
                    error_entity(
                        "unsupported_key_type",
                        &format!(
                            "peer_pattern decodes as a peer-id in a form §1.5 does not admit \
                             ({why}); got: {peer_pattern:?}"
                        ),
                    ),
                ));
            }
            PeerPatternVerdict::InvalidRequest => {
                return Ok(HandlerResult::error(
                    STATUS_BAD_REQUEST,
                    error_entity(
                        "invalid_request",
                        &format!(
                            "peer_pattern must be the literal `{POLICY_FALLBACK_SEGMENT}`, a §3.5 invariant-pointer peer hash (66 hex chars — the §4.5a item 1a SHA-256 floor, unconditionally), or a Base58 PeerID; got: {peer_pattern:?}"
                        ),
                    ),
                ));
            }
        }

        // ⛔ **`configure` is an ISSUING operation and had NO grant validation
        // at all** (P-2, `0.8.3.24`; go's `-a` §3 item 4). It checked the
        // params' entity type and the `peer_pattern` and then stored
        // `ctx.params` verbatim — no readability check, no `peers` check, no
        // shape check on the `grants` array.
        //
        // ⚠ **It matters MORE here than at `request`/`delegate`, not less: a
        // stored policy entry is a CEILING every later mint is bounded by.** An
        // unreadable grant written here satisfies nothing (§5.2), so every
        // subsequent `request` from that peer fails the §6.2 step-3 subset
        // bound against a ceiling that cannot be read — and the caller is told
        // *"requested scope exceeds the matched policy entry's grants"*, which
        // sends them to fix the wrong thing. keystone's §5 found all five of
        // its peers storing ill-typed grants; go found its own copy.
        //
        // The `grants` key is OPTIONAL on a policy entry — `lookup_policy_entry`
        // treats a missing one as "not an entry we can consult" and
        // `grants: []` as the withdrawal form — so the ladder runs only when
        // the key is present, and rung 1's absent-case does not apply.
        match decode_policy_grants(&ctx.params) {
            // Absent `grants` — not an entry to consult; nothing to validate.
            Ok(None) => {}
            Ok(Some(grants)) => {
                if let Some(refusal) = issuable_grants_refusal(&grants) {
                    return Ok(refusal);
                }
            }
            Err(msg) => {
                return Ok(HandlerResult::error(
                    STATUS_BAD_REQUEST,
                    error_entity("invalid_request", &msg),
                ));
            }
        }

        // ⛔ **F2 (`-41-C`, a new MUST): `configure` IS AUTHORIZED ON THE PATH
        // IT WRITES**, `system/capability/policy/{peer_pattern}` as written,
        // whatever `EXECUTE.resource` carries — `revoke`'s rule, for the same
        // reason (`handle_revoke`): the target is in `params`, so the
        // dispatcher's resource dimension saw nothing and a caller holding
        // `configure` for one entry wrote any other, `default` and the
        // owner's included. **Order:** classification's `400`s and the grants'
        // shape `400`s above (the caller's own bytes, judged before authority,
        // the reason F2 gives for classification), this `403`, then S-15
        // rule 1's `scope_exceeds_authority`. §6.8 ROW 1, as
        // at `revoke`; a peer-root dispatch takes no check.
        let path = format!(
            "/{}/system/capability/policy/{}",
            self.local_peer_id, peer_pattern
        );
        if !ctx.peer_root {
            if let Err(denial) =
                ctx.check_caller_path("configure", &path, &ctx.pattern, &self.local_peer_id)
            {
                tracing::debug!(
                    path = %path,
                    refusal = ?denial,
                    "configure refused at §6.8 row 1 (F2, -41-C)"
                );
                return Ok(HandlerResult::error(
                    STATUS_FORBIDDEN,
                    error_entity(
                        "capability_denied",
                        &format!(
                            "a configure writes `{path}` and the presented capability \
                             does not cover it (§6.2, F2): {}",
                            denial.message()
                        ),
                    ),
                ));
            }
        }

        // ⛔ **S-15 — THE ENTRY IS BOUNDED BY THE CALLER'S TOKEN IN SCOPE, TIME
        // AND REVOCATION, AND THE PEER SETS THE LAST TWO `[MUST]`** (revision
        // 14, §6.2's *Mints at a caller's request*; `configure`'s bullet).
        //
        // > *"`configure`: the entry obeys 1–3. **Edit, §3.6
        // > `system/capability/policy-entry`:** add `expires_at` (timestamp,
        // > optional) and `parent` (`system/hash`, optional), set by `configure`
        // > as above and absent on an entry the peer writes itself."*
        //
        // ⚠ **A policy entry is a CEILING, which makes rule 1 here the most
        // load-bearing of the three.** `configure` writes what every later mint
        // for that peer is bounded by, so an entry beyond the configurer's own
        // authority is the confused deputy with a permanent effect — worse than
        // `register`'s, because it survives `unregister`.
        //
        // ⚠ **The peer DROPS whatever `expires_at` or `parent` a caller puts on
        // the entry**, which is go's wording and is the point of *"the peer sets
        // it, the caller does not"*: an entry is no longer stored verbatim.
        let (entry_expires_at, entry_minted_under) = match ctx.principal_capability.as_ref() {
            Some(presented) => {
                // Rule 1 — scope. The entry's grants ⊆ the presented
                // capability's. The probe carries the expiry the entry will get,
                // for the same reason `register`'s and `request`'s do: a probe
                // with no expiry under an expiring parent measures §5.6 instead
                // of scope.
                if let Ok(Some(grants)) = decode_policy_grants(&ctx.params) {
                    let probe = CapabilityToken {
                        minted_under: None,
                        grants,
                        granter: Granter::single(self.identity_hash),
                        grantee: ctx.author.unwrap_or(self.identity_hash),
                        parent: None,
                        created_at: 0,
                        expires_at: presented.expires_at,
                        not_before: None,
                        delegation_caveats: None,
                        nonce: None,
                    };
                    // §5.5a surface 4 (X-12): an entry admitted wider than the
                    // presented capability is re-minted at every handshake.
                    if !mint_within_presented(
                        &probe,
                        presented,
                        &self.local_peer_id,
                        &self.identity_hash,
                        |h| ctx.included.get(h),
                    ) {
                        return Ok(HandlerResult::error(
                            STATUS_FORBIDDEN,
                            error_entity(
                                "scope_exceeds_authority",
                                "S-15 rule 1: a policy entry may not grant more than the \
                                 configurer's presented capability. An entry is the ceiling \
                                 every later mint for that peer is bounded by, so this one \
                                 outlives the request that wrote it",
                            ),
                        ));
                    }
                }
                (presented.expires_at, ctx.capability_hash)
            }
            // ⛔ **The peer's own local configuration is not at a caller's
            // request** — S-15's last paragraph — so it carries neither field.
            // `ctx.peer_root` is the discriminator, as at `register`.
            None if ctx.peer_root => (None, None),
            None => {
                return Ok(HandlerResult::error(
                    STATUS_FORBIDDEN,
                    error_entity(
                        "capability_denied",
                        "S-15: a `configure` at a caller's request writes an entry bounded \
                         by the caller's presented capability, and this dispatch carries no \
                         principal and is not the peer's own act (§6.3, 0.8.3.17)",
                    ),
                ));
            }
        };

        // Re-author the entry with the peer's own `expires_at` and
        // `minted_under` (B C-10), dropping any the caller supplied.
        let stored_entry =
            match stamp_policy_entry(&ctx.params, entry_expires_at, entry_minted_under) {
                Ok(e) => e,
                Err(msg) => {
                    return Ok(HandlerResult::error(
                        STATUS_INTERNAL,
                        error_entity("internal_error", &msg),
                    ));
                }
            };

        // ⛔ **S-10: `configure` PERSISTS THE PRESENTED CHAIN, for the same
        // reason `register` does `[MUST]`** (revision 14's S-10: *"a handler
        // that stores authority for later persists exactly what verifying it
        // later needs — each link, each link's verified signature, and the
        // `system/peer` of each granter and grantee"*).
        //
        // ⛔ **And without it rule 3 fails CLOSED at a reader in ANOTHER
        // CRATE.** The entry records the configurer's token as `parent`; the
        // **handshake** reader (`core/peer`'s `decode_policy_grants_at`)
        // resolves that parent from durable state, finds nothing, and treats the
        // entry as no entry — so the entry silently stops granting. go's
        // `s15_configure_token_revoked_entry_mints_nothing` reported it as its
        // **positive control** failing: *"while the configuring token stands,
        // the identity's handshake token does not carry the entry's grant, so
        // the row cannot discriminate."*
        //
        // ⭐ **That is the most useful shape of failure message in this round**:
        // it did not say *the rule is wrong*, it said *the row cannot tell*. A
        // deny-only row would have passed — the entry grants nothing after the
        // revoke, which is what the row wants, for entirely the wrong reason.
        // The presented chain, leaf first — what C 3c's retention holds.
        let mut presented_chain: Vec<Entity> = Vec::new();
        if let Some(h) = ctx.capability_hash {
            if let Some(e) = ctx.included.get(&h) {
                if !self.content_store.has(&h) {
                    let _ = self.content_store.put(e.clone());
                }
            }
            if ctx.principal_capability.is_some() {
                // ⛔ A leaf this peer could not READ is not an absent one: the
                // entry would be kept with its chain's leaf unretained, and
                // silently stop granting at the handshake reader.
                let leaf = match ctx.included.get(&h).cloned() {
                    Some(e) => Some(e),
                    None => match self.content_store.load(&h).await {
                        Ok(e) => e,
                        Err(e) => {
                            return Ok(entity_handler::store_refusal_result(
                                &e,
                                "capability:configure: the presented capability",
                            ))
                        }
                    },
                };
                presented_chain.extend(leaf);
            }
        }
        if let Some(presented) = ctx.principal_capability.as_ref() {
            let mut cursor = presented.parent;
            let mut depth = 0usize;
            while let Some(h) = cursor {
                depth += 1;
                if depth > 32 {
                    break;
                }
                let Some(link) = ctx.included.get(&h).cloned() else {
                    break;
                };
                let next = CapabilityToken::from_entity(&link)
                    .ok()
                    .and_then(|t| t.parent);
                presented_chain.push(link.clone());
                if !self.content_store.has(&h) {
                    let _ = self.content_store.put(link);
                }
                cursor = next;
            }
            // Signatures and `system/peer` entities by TYPE — a signature is
            // keyed in `included` by its own content hash, which nothing names,
            // so it cannot be fetched by hash.
            for e in ctx.included.values() {
                if (e.entity_type == "system/signature" || e.entity_type == TYPE_PEER)
                    && !self.content_store.has(&e.content_hash)
                {
                    let _ = self.content_store.put(e.clone());
                }
            }
        }

        let entry_hash = match self.content_store.put(stored_entry.clone()) {
            Ok(h) => h,
            Err(e) => {
                return Ok(HandlerResult::error(
                    STATUS_INTERNAL,
                    error_entity(
                        "internal_error",
                        &format!("failed to store policy entry: {e}"),
                    ),
                ));
            }
        };
        // ⛔ **The authority `configure` stores at a caller's request is HELD
        // while its entry is bound, and released when it is not** (post-
        // `0.8.3.30` C DRAFT 10 item 3c). Persisted above (S-10) and retained
        // by nothing until now. One generation per entry at its key: the
        // entry's removal by a plain `tree:put` (CAP-3) or a `configure` at
        // the same key ends it at the commit (`RetentionEndHook`), and §6.9a.1's
        // canonicalization moves it with the entry. Per target: a replacement
        // whose chain holds the same link keeps it held.
        let generation = (!presented_chain.is_empty()).then(|| {
            self.retentions.begin_bound(
                &path,
                &policy_entry_authority(&stored_entry).unwrap_or_default(),
            )
        });
        let kept = match generation.as_ref() {
            Some(g) => Some(
                entity_handler::keep_chain_async(
                    &presented_chain,
                    &ctx.included,
                    g.effect(),
                    self.content_store.as_ref(),
                    self.pipeline.as_ref(),
                    &self.retentions,
                )
                .await,
            ),
            None => None,
        };
        let refused = match kept {
            Some(Err(entity_handler::KeepRefusal::Internal(e))) => Some(HandlerResult::error(
                STATUS_INTERNAL,
                error_entity("internal_error", &format!("keep the entry's chain: {e}")),
            )),
            // ⛔ A keep the store could not do is the store's pair, never an
            // entry bound with its chain not kept (step 4).
            Some(Err(r @ entity_handler::KeepRefusal::Storage { .. })) => {
                let (status, code) = r.status_code();
                Some(HandlerResult::error(
                    status,
                    error_entity(code, &format!("keep the entry's chain: {}", r.message())),
                ))
            }
            _ => None,
        };
        if let Some(refused) = refused {
            if let Some(g) = generation {
                if let Err(e) = g
                    .abandon_loaded(self.location_index.as_ref(), self.content_store.as_ref())
                    .await
                {
                    tracing::warn!(error = %e, "configure: the entry's retention is left held");
                }
            }
            return Ok(refused);
        }
        // ⛔ **The entry binds through the awaited write, and one that did not
        // commit is the store's answer** (step 4): `200` with no entry bound
        // told the operator a policy was in force that is not.
        let cascade = self
            .pipeline
            .set_async(&path, entry_hash, entity_store::EmitContext::default())
            .await;
        let settled = match generation {
            Some(g) => {
                g.settle_loaded(self.location_index.as_ref(), self.content_store.as_ref())
                    .await
            }
            // The peer's own entry presents no chain: it replaces whatever a
            // caller's entry at this key retained.
            None => {
                if cascade.binding_committed {
                    self.retentions.settle_bound(&path, Some(&stored_entry));
                }
                Ok(())
            }
        };
        if let Some(refused) =
            entity_handler::write_refusal_result(&cascade, "capability:configure: the policy entry")
        {
            return Ok(refused);
        }
        if let Err(e) = settled {
            return Ok(entity_handler::store_refusal_result(
                &e,
                "capability:configure: settling the entry's retention",
            ));
        }

        Ok(HandlerResult::ok(stored_entry))
    }

    async fn handle_revoke(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // V7.62 §6.2: revoke is the universal entry point. Authz model is
        // "caller MUST hold a cap covering system/capability:revoke" —
        // the standard dispatcher check, NO granter-identity carve-out.
        // The v7.60-era "only the granter may revoke" branch is removed.
        // Behavior is path-agnostic and uniform across all caps:
        //   - path-bound caps: tree-unbind the entry AND write the marker
        //     (defense-in-depth — covers both is_revoked checks)
        //   - wire-only caps: write the marker only
        let rv = match decode_capability_revocation(&ctx.params) {
            Ok(r) => r,
            Err(msg) => {
                return Ok(HandlerResult::error(
                    STATUS_BAD_REQUEST,
                    error_entity("invalid_params", &msg),
                ));
            }
        };
        if rv.token.is_zero() {
            return Ok(HandlerResult::error(
                STATUS_BAD_REQUEST,
                error_entity(
                    "invalid_params",
                    "revoke-request must specify a non-zero token hash",
                ),
            ));
        }

        // ⛔ **The tree-unbind is GONE `[MUST]`** (S-7). *"A capability's
        // storage path is an index: a missing or rebound path is not evidence
        // either way."* Unbinding it was never the revocation — the marker is
        // — and it was actively harmful: for a handler grant, `grants/{pattern}`
        // is what `unregister` owns, and destroying it on `revoke` conflated
        // two operations. **Markers are the sole revocation authority**, and
        // `is_revoked` no longer reads a path at all.

        // §5.1's marker path.
        let rev_path = revocation_marker_path(&self.local_peer_id, &rv.token);

        // ⛔ **`revoke`'s RESOURCE IS THE MARKER IT WRITES `[MUST]`** (revision
        // 13's F94; revision 14 S-7: *"`revoke`'s resource is the marker it
        // writes, `system/capability/revocations/{hex(target)}`, so a grant's
        // `resources` bound what it may revoke as they bound every other
        // write"*).
        //
        // ⚠ **Dispatch cannot do this, and that is the whole finding.** The
        // target is in `params`, not in the EXECUTE's `resource`, so the
        // dispatcher's §5.2 resource dimension saw nothing to check and a grant
        // covering `system/capability:revoke` on *any* resource revoked
        // *anything*. The check has to be here, where the target is decoded.
        //
        // §6.8 **ROW 1**: the access serves a principal, so it is the caller's
        // capability **and** this handler's serve bound, both — never a bare
        // scope test. See `AGENTS.md` on the two rows and why the call site
        // decides.
        if let Err(denial) =
            ctx.check_caller_path("revoke", &rev_path, &ctx.pattern, &self.local_peer_id)
        {
            // ⚠ **The REFUSAL VARIANT is logged, and it earned its place.**
            // `Row1Refusal` has five variants precisely so a log line can say
            // which half of §6.8 row 1 said no — two of them
            // (`NoCeiling`, `UnresolvableGranter`) are not about the caller's
            // grant at all, and without the variant this line reads as *"the
            // caller's grant is too narrow"* for all five.
            //
            // ⭐ **And the ARM is logged, which is what actually found the
            // bug.** go's row drives a deny arm and an admit arm through this
            // same site, so the log carries two entries per run — and reading
            // the halves from one line while reading the refusal from the other
            // sent this diagnosis in a circle for several cycles. **A log line
            // for a check that runs more than once per request owes a
            // discriminator**, and the principal's own resource pattern is the
            // cheapest one here.
            tracing::debug!(
                token = %rv.token,
                path = %rev_path,
                refusal = ?denial,
                pattern = %ctx.pattern,
                arm = ?ctx.principal_capability.as_ref().map(|p| p
                    .grants
                    .iter()
                    .flat_map(|g| g.resources.include.clone())
                    .collect::<Vec<_>>()),
                "revoke refused at §6.8 row 1 (S-7, revision 13 F94)"
            );
            return Ok(HandlerResult::error(
                STATUS_FORBIDDEN,
                error_entity(
                    "capability_denied",
                    &format!(
                        "a revoke writes `{rev_path}` and the presented capability's \
                         `resources` do not cover it (§6.2, S-7): {}",
                        denial.message()
                    ),
                ),
            ));
        }

        // ⭐ **Idempotent on an already-revoked token.** S-7: *"the marker is
        // never overwritten"*, and revision 14 keeps that while deleting the
        // grow-only reservation that used to enforce it at the index — so this
        // arm is now the **only** thing making a repeat idempotent rather than
        // a silent overwrite with a fresh `revoked_at`.
        //
        // ⛔ A marker this peer could not READ is not an absent one: absent
        // overwrites it with a fresh `revoked_at`. `500`/`507`, nothing written.
        let existing = match self.location_index.lookup(&rev_path).await {
            Ok(existing) => existing,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "capability:revoke: the existing marker",
                ))
            }
        };
        if let Some(existing) = existing {
            match self.content_store.load(&existing).await {
                Ok(Some(e)) => return Ok(revoke_answers_the_marker(&existing, e)),
                Ok(None) => {}
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "capability:revoke: the existing marker",
                    ))
                }
            }
        }

        // ⛔ **CASE (b), WITHDRAWALS, `revoked_by`, THE MARKER'S `expires_at`,
        // THE LIFETIME PREDICATE AND THE `404` ARE ALL DELETED** (revisions 12
        // and 13). What is left is landed: decode the target, check the
        // caller's grant covers the marker path, write the marker.
        //
        // - **case (b)** — revision 14 §0.4: *"A record at the root peer caused
        //   by a party holding no token there is a record nothing bounds."*
        // - **withdrawals and the held group** — withdrawn with S-11's co-sign
        //   exception.
        // - **the marker's `expires_at`** — revision 14 §0.4: *"Discarding a
        //   marker when the chain it cancels expires revives that chain if the
        //   clock is set back. A marker is a write `revoke`'s authority caused,
        //   and it is kept, as landed."*
        // - **`revoked_by`** — deleted with the rest of the proposal's additions
        //   to the type; `system/capability/revocation` is landed's type again.
        // - **the lifetime predicate and `404 target_unresolved`** — they
        //   existed to bound a store that is no longer bounded. A revoke of a
        //   hash this peer cannot resolve now simply records a marker.
        //
        // ⚠ **That last one is a deliberate, stated regression in one
        // direction**: wherever the floor or `default` covers `revoke` on the
        // marker subtree, a fresh identity can write permanent markers for
        // hashes it names. Revision 14's answer is the resource bound above —
        // the operator's `resources` are what stop it — rather than a quota.
        let revoked_at = now_ms();
        let rev_entity = match build_revocation_entity(&rv, revoked_at) {
            Ok(e) => e,
            Err(msg) => {
                return Ok(HandlerResult::error(
                    STATUS_INTERNAL,
                    error_entity("internal_error", &msg),
                ));
            }
        };
        let rev_hash = match self.content_store.put(rev_entity.clone()) {
            Ok(h) => h,
            Err(e) => {
                return Ok(HandlerResult::error(
                    STATUS_INTERNAL,
                    error_entity(
                        "internal_error",
                        &format!("failed to store revocation: {e}"),
                    ),
                ));
            }
        };
        // ⛔ **A marker that did not bind revoked nothing** (S-7; step 4): the
        // synchronous `set` had no answer, so a refused bind was a `200` over
        // a token still live. The awaited write reports it.
        let cascade = self
            .pipeline
            .set_async(&rev_path, rev_hash, entity_store::EmitContext::default())
            .await;
        if let Some(refused) =
            entity_handler::write_refusal_result(&cascade, "capability:revoke: the marker")
        {
            return Ok(refused);
        }

        Ok(revoke_answers_the_marker(&rev_hash, rev_entity))
    }

    // ⛔ **SIX HELPERS DELETED with the rules they served** (revisions 12
    // and 13):
    //
    // - `revocation_lifetime_known` — revision 9's *"a record is bound only
    //   when its lifetime is known here"*, and its `404 target_unresolved`.
    //   Revision 12 deleted both, because the store it bounded is no longer
    //   bounded;
    // - `try_withdrawal` — withdrawals are withdrawn;
    // - `holds_group`, `operator_choices`, `operator_choices_for` — the
    //   *"this peer holds the root's group or has itself signed the root"*
    //   predicate, whose only caller was the withdrawal condition. The held
    //   group went with S-11's co-sign exception;
    // - `request_signature_lookup` — it existed to feed that predicate this
    //   request's `included`;
    // - `earliest_chain_expiry` — the marker's `expires_at` is deleted
    //   (revision 13), so there is nothing to measure a chain for.
    //
    // ⭐ **One argument from that era is worth keeping, because it was right
    // and is now unexercised rather than wrong.** `holds_group` delegated to a
    // single implementation in `core/protocol` instead of carrying its own
    // copy: *"two spellings of a security predicate agree by coincidence and
    // each reads as correct on its own."* That is still how this handler should
    // treat any predicate the dispatcher also asks.

    // ⛔ **`capability_path_for` is DELETED with the mechanism it served**
    // (S-7; §5's removal rule). It existed for two callers, both gone: the
    // path-binding half of `is_revoked` (*"a missing or rebound path is not
    // evidence either way"*) and this handler's tree-unbind on `revoke`
    // (*"revocation by path unbinding"*, on the removals list, undone by
    // binding the path again). Keeping the helper would leave a reverse index
    // whose only purpose was to answer a question the specification no longer
    // asks.

    async fn mint_and_return(
        &self,
        grants: Vec<GrantEntry>,
        grantee: Hash,
        parent: Option<Hash>,
        created_at: u64,
        expires_at: Option<u64>,
        carried: &std::collections::HashMap<Hash, Entity>,
    ) -> Result<HandlerResult, HandlerError> {
        let token = CapabilityToken {
            minted_under: None,
            grants,
            granter: Granter::single(self.identity_hash),
            grantee,
            parent,
            created_at,
            expires_at,
            not_before: None,
            delegation_caveats: None,
            // -K §3.6: a runtime mint draws its own nonce (Amendments 2–4).
            nonce: Some(entity_capability::Nonce::fresh()),
        };
        let cap_entity = match token.to_entity() {
            Ok(e) => e,
            Err(e) => {
                return Ok(HandlerResult::error(
                    STATUS_INTERNAL,
                    error_entity(
                        "internal_error",
                        &format!("failed to build token entity: {e}"),
                    ),
                ));
            }
        };
        let sig_bytes = self.keypair.sign(&cap_entity.content_hash.to_bytes());
        let sig_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("signature"),
                entity_ecf::Value::Bytes(sig_bytes),
            ),
            (
                entity_ecf::text("signer"),
                entity_ecf::Value::Bytes(self.identity_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("target"),
                entity_ecf::Value::Bytes(cap_entity.content_hash.to_bytes().to_vec()),
            ),
        ]));
        let sig_entity = match Entity::new(TYPE_SIGNATURE, sig_data) {
            Ok(e) => e,
            Err(e) => {
                return Ok(HandlerResult::error(
                    STATUS_INTERNAL,
                    error_entity(
                        "internal_error",
                        &format!("failed to build signature entity: {e}"),
                    ),
                ));
            }
        };

        let cap_hash = cap_entity.content_hash;
        let sig_hash = sig_entity.content_hash;

        if let Err(e) = self.content_store.put(self.identity_entity.clone()) {
            return Ok(HandlerResult::error(
                STATUS_INTERNAL,
                error_entity(
                    "internal_error",
                    &format!("failed to store granter identity: {e}"),
                ),
            ));
        }
        // ⛔ -K §5.1 / §6.2 `request` step 4: *"The handler writes the token's
        // issuance record (§5.1) before it returns it."* A ROOT only — a child
        // (`delegate`, `parent: Some`) is checked at its chain's root. The
        // record write holds the token in the content store too; a failure
        // returns nothing (`500 storage_error` / `507 storage_full`).
        let stored = if parent.is_none() {
            entity_handler::record_issuance_async(
                &self.local_peer_id,
                &cap_entity,
                self.content_store.as_ref(),
                self.pipeline.as_ref(),
            )
            .await
        } else {
            self.content_store.put(cap_entity.clone()).map(|_| ())
        };
        if let Err(e) = stored {
            return Ok(entity_handler::store_refusal_result(
                &e,
                "failed to store token entity",
            ));
        }
        // ⛔ **Nothing is written at an invariant pointer here** (post-`0.8.3.30`
        // C §2 items 3a and 3c; companion item 6). The minted token is returned,
        // not bound, so this peer does not HOLD it and `keep` would refuse it
        // (`404 target_not_held`); and a write at the pointer outside `keep` is
        // what companion item 6 forbids an extension. The signature is stored
        // in the content store and carried in the result's `included` (§6.2's
        // result envelope), and the HOLDER keeps its links' signatures while it
        // holds the capability (C item 3a) — as go's `mintAndReturn` does.
        if let Err(e) = self.content_store.put(sig_entity.clone()) {
            return Ok(HandlerResult::error(
                STATUS_INTERNAL,
                error_entity(
                    "internal_error",
                    &format!("failed to store signature entity: {e}"),
                ),
            ));
        }

        let grant_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("token"),
            entity_ecf::Value::Bytes(cap_hash.to_bytes().to_vec()),
        )]));
        let grant_entity = match Entity::new(TYPE_CAP_GRANT, grant_data) {
            Ok(e) => e,
            Err(e) => {
                return Ok(HandlerResult::error(
                    STATUS_INTERNAL,
                    error_entity(
                        "internal_error",
                        &format!("failed to build grant entity: {e}"),
                    ),
                ));
            }
        };

        // V7.62 §6.2 result-envelope: MUST carry leaf token + leaf sig +
        // leaf granter identity (the three below). MAY carry the full
        // parent chain. SDKs targeting cross-peer dispatch SHOULD include
        // the chain by default — this handler does so by walking parents
        // up to root, best-effort (a missing parent / sig is omitted, not
        // an error).
        let mut included = std::collections::HashMap::new();
        included.insert(cap_hash, cap_entity);
        included.insert(sig_hash, sig_entity);
        included.insert(self.identity_hash, self.identity_entity.clone());
        if let Some(parent_hash) = parent {
            self.bundle_parent_chain(parent_hash, carried, &mut included)
                .await;
        }

        Ok(HandlerResult::ok_with_included(grant_entity, included))
    }

    /// V7.62 §6.2 parent-chain bundling. Walks the parent chain via the
    /// content store, surfacing each parent's token + signature (at the
    /// §3.5 invariant pointer path) + granter identity. Best-effort: a
    /// hop whose pieces don't resolve is omitted, not an error. Cycle-
    /// safe via a visited set.
    async fn bundle_parent_chain(
        &self,
        leaf_parent: Hash,
        carried: &std::collections::HashMap<Hash, Entity>,
        bundle: &mut std::collections::HashMap<Hash, Entity>,
    ) {
        let mut current = leaf_parent;
        let mut visited = std::collections::HashSet::new();
        loop {
            if !visited.insert(current) {
                return; // cycle — stop
            }
            // Decided (K-41): the parent chain is a MAY-carry (§6.2), bundled
            // best-effort after the token is minted and recorded — a hop that
            // does not resolve is omitted, never an error, and a reader that
            // needs it asks or fails closed. A failed read is that same
            // omission (logged); refusing here would discard a kept mint.
            let cap_entity = match entity_store::error_as_absent(
                self.content_store.load(&current).await,
                &current,
            )
            .or_else(|| carried.get(&current).cloned())
            {
                Some(e) if e.entity_type == TYPE_CAP_TOKEN => e,
                _ => return,
            };
            let token = match CapabilityToken::from_entity(&cap_entity) {
                Ok(t) => t,
                Err(_) => return,
            };
            bundle.insert(current, cap_entity);

            let signers: Vec<Hash> = match &token.granter {
                Granter::Single(h) => vec![*h],
                Granter::Multi(m) => m.signers.clone(),
            };
            for signer_hash in &signers {
                // Decided (K-41): as the hop above — best-effort bundling of a
                // MAY-carry; a failed read is the same omission, logged.
                let Some(id_entity) = entity_store::error_as_absent(
                    self.content_store.load(signer_hash).await,
                    signer_hash,
                )
                .or_else(|| carried.get(signer_hash).cloned()) else {
                    continue;
                };
                let Ok(identity) = PeerData::from_entity(&id_entity) else {
                    continue;
                };
                bundle.insert(id_entity.content_hash, id_entity.clone());
                // ⛔ **Carried only when it is the granter's signature over this
                // link** (post-`0.8.3.30` C §2 item 2): the request's own
                // `included`, located by `target` and `signer` — the HOLDER
                // keeps its links' signatures and carries them (C item 3a) —
                // then the granter's pointer, where no field is compared and
                // the bytes decide. Anything else at the pointer is not found
                // here and is not bundled.
                let carried_sig =
                    entity_entity::signatures_by_signer(carried.values(), &current, signer_hash)
                        .into_iter()
                        .find(|e| {
                            entity_types::SignatureData::from_entity(e)
                                .is_ok_and(|sd| entity_handler::signature_verifies(&identity, &sd))
                        })
                        .cloned();
                let at_pointer = match identity.canonical_peer_id() {
                    // Decided (K-41): as the hop above — best-effort bundling
                    // of a MAY-carry; a failed read is the same omission.
                    Some(pid) => entity_store::error_as_absent(
                        entity_handler::load_at_pointer(
                            self.location_index.as_ref(),
                            self.content_store.as_ref(),
                            &pid,
                            &current,
                        )
                        .await,
                        &current,
                    )
                    .filter(|e| entity_handler::pointer_signature_verifies(e, &current, &identity)),
                    None => None,
                };
                if let Some(sig_entity) = carried_sig.or(at_pointer) {
                    bundle.insert(sig_entity.content_hash, sig_entity);
                }
            }

            match token.parent {
                Some(next) => current = next,
                None => return,
            }
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for CapabilityHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "request" => self.handle_request(ctx).await,
            "delegate" => self.handle_delegate(ctx).await,
            "revoke" => self.handle_revoke(ctx).await,
            "configure" => self.handle_configure(ctx).await,
            other => Ok(HandlerResult::error(
                // V7 §6.2 capability-handler operation status codes: 501
                // when the handler is registered but does not implement
                // the named operation. Distinct from 404 (handler not
                // registered at all) and 403 (registered + supported but
                // caller's authority insufficient).
                STATUS_NOT_SUPPORTED,
                error_entity(
                    "unsupported_operation",
                    &format!("system/capability does not implement operation: {other}"),
                ),
            )),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "capability"
    }

    fn operations(&self) -> &[&str] {
        &["request", "delegate", "revoke", "configure"]
    }

    /// ⛔ **What this handler WRITES, declared** — keystone's revision-14 table
    /// for `system/capability`: *"`put` on `system/capability/{policy,
    /// revocations}/*`, `/*/system/signature/*`"*.
    ///
    /// The marker `revoke` binds, the policy entry `configure` writes, and the
    /// signature slots a mint binds at the §3.5 invariant pointer — whose peer
    /// segment is the **signer's**, which is why the third pattern is
    /// `/*/system/signature/*` and not local-qualified.
    ///
    /// ⚠ **go declares NOTHING here and that is a real difference between the
    /// seats, not a defect in either.** go's `-10-12-a` §2.3: *"go's compiled
    /// built-ins write the tree directly. Their own grant is not consulted for
    /// those writes."* Ours go through the emit path, so the declaration is
    /// load-bearing here. go's §4.2 asks arch whether a built-in's direct
    /// writes must be inside its own grant; **if arch says yes, go gains a
    /// check and we already have it; if no, ours is merely stricter than
    /// required.** Either way it is named.
    fn internal_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(vec![entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
            resources: entity_capability::PathScope::new(vec![
                "system/capability/policy/*".into(),
                "system/capability/revocations/*".into(),
                "system/capability/grants/*".into(),
                "/*/system/signature/*".into(),
            ]),
            operations: entity_capability::IdScope::new(vec!["get".into(), "put".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }])
    }

    /// And the ceiling for `revoke`'s row-1 check on the marker path it writes
    /// (revision 13's F94) — the frame there is `ctx.pattern`.
    fn max_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(entity_capability::serve_bound_scope(
            &["system/capability", "system/tree"],
            &["get", "put", "request", "delegate", "revoke", "configure"],
        ))
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

struct CapabilityRequest {
    grants: Vec<GrantEntry>,
    ttl_ms: Option<u64>,
}

struct DelegateRequest {
    parent: Hash,
    grants: Vec<GrantEntry>,
    ttl_ms: Option<u64>,
}

struct CapabilityRevocation {
    token: Hash,
    reason: Option<String>,
}

fn decode_delegate_request(params: &Entity) -> Result<DelegateRequest, String> {
    let val: ciborium::Value = ciborium::de::from_reader(params.data.as_slice())
        .map_err(|e| format!("decode delegate-request: {e}"))?;
    let map = val
        .as_map()
        .ok_or_else(|| "delegate-request data must be a map".to_string())?;

    let mut parent: Option<Hash> = None;
    let mut grants: Vec<GrantEntry> = Vec::new();
    let mut ttl_ms: Option<u64> = None;
    for (k, v) in map {
        match k.as_text() {
            Some("parent") => {
                if let ciborium::Value::Bytes(b) = v {
                    parent =
                        Some(Hash::from_bytes(b).map_err(|e| format!("decode parent hash: {e}"))?);
                }
            }
            Some("grants") => {
                let arr = v
                    .as_array()
                    .ok_or_else(|| "grants must be an array".to_string())?;
                for entry in arr {
                    let g = decode_grant_entry(entry)
                        .map_err(|e| format!("decode grant entry: {e}"))?;
                    grants.push(g);
                }
            }
            Some("ttl_ms") => {
                ttl_ms = entity_capability::decode_ttl_ms(v);
            }
            _ => {}
        }
    }
    let parent = parent.ok_or_else(|| "delegate-request missing `parent`".to_string())?;
    Ok(DelegateRequest {
        parent,
        grants,
        ttl_ms,
    })
}

/// ⛔ **P-2's mint-side ladder, in order, for ALL THREE issuing operations**
/// (§3.6, `0.8.3.24`): `request`, `delegate` **and `configure`**.
///
/// ```text
/// grants absent / null / not an array           -> 400 invalid_request
/// any grant unreadable (§5.2 grant_readable)    -> 400 invalid_request
/// a non-canonical `peers` value                 -> 400 unsupported_key_type
/// an unmatchable scope pattern (§5.4, ours)     -> 400 invalid_path
/// ...and all of it BEFORE the subset bound.
/// ```
///
/// ⛔ **The readability rung is new and it closes a hole `0.8.3.24` OPENED
/// here.** Before this revision `decode_grant_entry` returned `Err` on a
/// missing dimension, so an unreadable grant was refused by the decoder — with
/// the wrong code, which is what go measured, but refused. Marking the grant
/// instead of rejecting it (which §5.6's per-pair rule requires) means an
/// unreadable grant now **decodes successfully and reaches the mint**, so
/// without this rung we would have *issued* one. A fail-closed defect traded
/// for a fail-open one is not a fix; this is the other half of that change.
///
/// ⚠ **Rung 1 reads the RAW params and not the decoded struct, deliberately.**
/// A typed decode turns *"grants must be an array"* into the decoder's own
/// error code (`invalid_params` here), and P-2 names `invalid_request` — the
/// same reason go gives: *"read on the raw params, because a typed decode turns
/// it into the decode error's code."* An absent `grants` is also
/// indistinguishable from `grants: []` after decoding, and those are different
/// facts.
///
/// ⚠ **`configure` had NO grant validation of any kind** — not a readability
/// check, not a `peers` check, not even a shape check; it stored `ctx.params`
/// verbatim. go found the same gap in its own `configure` and keystone's §5
/// found all five of its peers storing ill-typed grants. It matters more than
/// the mint path: **a stored policy entry is a CEILING every later mint is
/// bounded by**, so an unreadable grant written here is a ceiling that
/// satisfies nothing, and every subsequent `request` from that peer silently
/// fails the subset bound against it with no indication why.
/// A policy entry's `grants`, for [`issuable_grants_refusal`] to judge:
/// `Ok(None)` when the key is **absent**, `Ok(Some(..))` when it is present and
/// an array, `Err` on anything else.
///
/// ⚠ **The three-way return is the point.** A policy entry's `grants` is
/// optional — `lookup_policy_entry` reads a missing one as *"not an entry we
/// can consult"* and `grants: []` as the **withdrawal form** — so *absent* and
/// *empty* are different facts and a `Vec<GrantEntry>` cannot tell them apart.
/// Collapsing them would either refuse the withdrawal form or skip the ladder
/// on a malformed entry.
///
/// Only the array's *shape* is fatal here: an **unreadable** entry decodes
/// successfully (that is what `grant_readable` is for) and is caught by the
/// ladder's rung 2, with the code P-2 names.
fn decode_policy_grants(params: &Entity) -> Result<Option<Vec<GrantEntry>>, String> {
    let val: ciborium::Value = ciborium::de::from_reader(params.data.as_slice())
        .map_err(|e| format!("decode policy-entry: {e}"))?;
    let map = val
        .as_map()
        .ok_or_else(|| "policy-entry data must be a map".to_string())?;
    let Some((_, value)) = map.iter().find(|(k, _)| k.as_text() == Some("grants")) else {
        return Ok(None);
    };
    let arr = value
        .as_array()
        .ok_or_else(|| "`grants` must be an array (§3.6, P-2)".to_string())?;
    arr.iter()
        .map(|e| decode_grant_entry(e).map_err(|err| format!("decode grant entry: {err}")))
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// ⛔ **P-2's rung 1, and it MUST run before the typed decode** (§3.6,
/// `0.8.3.24`): the `grants` list is absent, `null`, or not an array →
/// `400 invalid_request`.
///
/// ⚠ **Read on the RAW params, and the ordering against the decoder is the
/// whole requirement** — go states the reason and we measured it: *"read on the
/// raw params, because a typed decode turns it into the decode error's code."*
/// `decode_capability_request` answers a non-array `grants` with
/// `"grants must be an array"`, which this handler surfaces as
/// **`invalid_params`** — so calling this after the decode is unreachable code
/// that looks like a check. The first cut of this landed below the decode and
/// the `grants = null` row failed with `invalid_params`, which is how the
/// ordering got measured rather than assumed.
///
/// A typed decode also cannot distinguish **absent** from **`[]`**, and those
/// are different facts (`[]` is the policy withdrawal form).
fn grants_list_shape_refusal(params: &Entity) -> Option<HandlerResult> {
    let raw: ciborium::Value = match ciborium::de::from_reader(params.data.as_slice()) {
        Ok(v) => v,
        Err(e) => {
            return Some(HandlerResult::error(
                STATUS_BAD_REQUEST,
                error_entity("invalid_request", &format!("params do not decode: {e}")),
            ))
        }
    };
    let entry = raw
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("grants")))
        .map(|(_, v)| v.clone());
    match entry {
        Some(ciborium::Value::Array(_)) => None,
        other => {
            let what = match other {
                None => "absent",
                Some(ciborium::Value::Null) => "null",
                Some(_) => "not an array",
            };
            Some(HandlerResult::error(
                STATUS_BAD_REQUEST,
                error_entity(
                    "invalid_request",
                    &format!(
                        "`grants` is {what} — §3.6 requires an array at every issuing \
                         operation, refused before the subset bound (P-2, 0.8.3.24)"
                    ),
                ),
            ))
        }
    }
}

fn issuable_grants_refusal(grants: &[GrantEntry]) -> Option<HandlerResult> {
    // Rung 2 — readability, before any dimension and before the `peers` value.
    if let Some(i) = grants
        .iter()
        .position(|g| !entity_capability::grant_readable(g))
    {
        return Some(HandlerResult::error(
            STATUS_BAD_REQUEST,
            error_entity(
                "invalid_request",
                &format!(
                    "grant entry {i} is unreadable — a required dimension is missing, null \
                     or ill-typed, a scope is not a map of text-string arrays, a `peers` \
                     value is neither `*` nor a peer-id, or `constraints`/`allowances` is \
                     present and not a map (§3.6, §5.2 grant_readable, 0.8.3.24). A grant \
                     the verifier cannot read grants nothing, so minting one is refused \
                     before the subset bound"
                ),
            ),
        ));
    }

    // Rung 3 — §1.5 / §3.6: a non-canonical `peers` value as the only defect
    // carries the KEY-TYPE code, not `invalid_request`. It is below rung 2
    // because P-2 orders it there: an unreadable grant is a shape defect and
    // answers first, so a grant that is both gets `invalid_request`.
    if let Some(bad) = entity_capability::non_canonical_peers_value(grants) {
        return Some(HandlerResult::error(
            STATUS_BAD_REQUEST,
            error_entity(
                "unsupported_key_type",
                &format!(
                    "`peers` value {bad:?} is not a peer-id in the one form §1.5 admits \
                     for its key_type — each identity has exactly one peer-id string \
                     (§1.5, §3.6, 0.8.3.21)"
                ),
            ),
        ));
    }

    // Rung 4 — §5.4's unmatchable-pattern refusal (0.8.2.21). Ours, not P-2's,
    // and it stays last: it is about a pattern that is well-typed and means
    // nothing, which is a narrower defect than an unreadable grant.
    if let Some(bad) = entity_capability::unmatchable_scope_pattern(grants) {
        return Some(HandlerResult::error(
            STATUS_BAD_REQUEST,
            error_entity(
                "invalid_path",
                &format!(
                    "scope pattern matches nothing and would silently widen the grant: \
                     {bad:?} (a peer-wildcard is `/*/…`, not `*/…`)"
                ),
            ),
        ));
    }

    None
}

fn decode_capability_request(params: &Entity) -> Result<CapabilityRequest, String> {
    let val: ciborium::Value = ciborium::de::from_reader(params.data.as_slice())
        .map_err(|e| format!("decode capability-request: {e}"))?;
    let map = val
        .as_map()
        .ok_or_else(|| "capability-request data must be a map".to_string())?;

    let mut grants: Vec<GrantEntry> = Vec::new();
    let mut ttl_ms: Option<u64> = None;
    for (k, v) in map {
        match k.as_text() {
            Some("grants") => {
                let arr = v
                    .as_array()
                    .ok_or_else(|| "grants must be an array".to_string())?;
                for entry in arr {
                    let g = decode_grant_entry(entry)
                        .map_err(|e| format!("decode grant entry: {e}"))?;
                    grants.push(g);
                }
            }
            Some("ttl_ms") => {
                ttl_ms = entity_capability::decode_ttl_ms(v);
            }
            _ => {}
        }
    }
    Ok(CapabilityRequest { grants, ttl_ms })
}

fn decode_capability_revocation(params: &Entity) -> Result<CapabilityRevocation, String> {
    let val: ciborium::Value = ciborium::de::from_reader(params.data.as_slice())
        .map_err(|e| format!("decode capability-revocation: {e}"))?;
    let map = val
        .as_map()
        .ok_or_else(|| "capability-revocation data must be a map".to_string())?;

    let mut token = Hash::zero();
    let mut reason: Option<String> = None;
    for (k, v) in map {
        match k.as_text() {
            Some("token") => {
                if let ciborium::Value::Bytes(b) = v {
                    token = Hash::from_bytes(b).map_err(|e| format!("decode token hash: {e}"))?;
                }
            }
            Some("reason") => {
                reason = v.as_text().map(|s| s.to_string());
            }
            _ => {}
        }
    }
    Ok(CapabilityRevocation { token, reason })
}

fn decode_policy_peer_pattern(params: &Entity) -> Result<String, String> {
    let val: ciborium::Value = ciborium::de::from_reader(params.data.as_slice())
        .map_err(|e| format!("decode policy-entry: {e}"))?;
    let map = val
        .as_map()
        .ok_or_else(|| "policy-entry data must be a map".to_string())?;
    for (k, v) in map {
        if k.as_text() == Some("peer_pattern") {
            return v
                .as_text()
                .map(|s| s.to_string())
                .ok_or_else(|| "peer_pattern must be a text string".to_string());
        }
    }
    Err("policy-entry missing `peer_pattern`".to_string())
}

/// V7 §6.2 v7.64 dual-form: `{peer_pattern}` MUST be exactly one of:
/// - the literal fallback segment [`POLICY_FALLBACK_SEGMENT`] (`default`)
/// - a §3.5 invariant-pointer hex form — lowercase hex of the full wire
///   hash (leading format-code byte + digest). The width is
///   **format-relative** per v7.70 §1.2: 66 chars for SHA-256, 98 for
///   SHA-384, and so on for any allocated format (the format byte is part
///   of the address, V7 §1.2; see also v7.64 §2.4)
/// - a Base58 PeerID per V7 §1.5 (the pre-configuration affordance —
///   operator pastes the handle without yet having the public_key, and the
///   handler resolves at handshake time)
///
/// The three forms are unambiguously distinguishable: `default` is the
/// exact 7-char string, hex form is all-hex with a format-valid width, and
/// any well-formed PeerID decodes via [`entity_crypto::PeerId::validate`].
///
/// V7 §6.2 v7.64 strengthened SHOULD → MUST: arbitrary garbage in
/// `peer_pattern` makes the resolver behave undefined for that entry,
/// so the handler MUST reject it at `configure` time with `400
/// invalid_peer_pattern`.
/// The verdict on a §6.2 policy `peer_pattern`, carrying **which refusal** —
/// P-8 (`0.8.3.24`).
///
/// ⛔ **`invalid_peer_pattern` is defined in no specification and this type is
/// why it is gone.** This handler minted it, and go's gate measured all three
/// of its `poldf_configure_*` cells against us as
/// `400 invalid_peer_pattern` — a code §4.7 forbids minting (it is a synonym of
/// `invalid_request`). A `bool` could not carry the ruled split, so the
/// predecessor's single refusal site had nothing to discriminate with; making
/// the **verdict** the return type puts the choice where the evidence is.
#[derive(Debug, PartialEq)]
enum PeerPatternVerdict {
    Valid,
    /// It **decodes as a peer-id** and the form is not one §1.5 admits — the
    /// SHA-256 spelling of an Ed25519 key, an unallocated `key_type`, or a
    /// digest whose length contradicts its declared form. The defect is the
    /// *form of an identity*, so the remedy is *present the identity in the
    /// form this protocol admits* → **`400 unsupported_key_type`**.
    UnsupportedKeyType(String),
    /// It is outside the three §6.2 forms altogether — a partial prefix, a
    /// wildcard, a slash, empty, length-but-non-hex, Base58 garbage →
    /// **`400 invalid_request`**.
    InvalidRequest,
}

/// §6.2's **classification order** `[MUST]` (`X-7`) — *"`configure` decides
/// which form a `peer_pattern` is in this order, and the first that applies
/// decides the outcome."*
///
/// ```text
/// 1. the literal `default`                        → the default entry
/// 2. is_canonical_peer_id(p)                      → the Base58 form
/// 3. non-empty and every character lowercase hex  → the hex form if it is
///    `00` + 64 hex digits, otherwise 400 invalid_request
/// 4. decode_peer_id(p) decodes                    → 400 unsupported_key_type
/// 5. anything else                                → 400 invalid_request
/// ```
///
/// ⛔ **Step 3 ahead of step 4 is the whole ruling, and without it the answer
/// was decided by whether the value happened to contain a `0`.** §6.2 lists
/// three forms and two refusal codes and gave no order, so this function tried
/// the hex form only at its *accepting* width and then fell through to the
/// Base58 decode. Base58's alphabet excludes `0`, `O`, `I` and `l`, so a
/// wrong-width lowercase-hex string **containing** a `0` failed to decode and
/// came back `invalid_request`, while one **without** a `0` decoded as some
/// `key_type` and came back `unsupported_key_type`. Two values that are the
/// same kind of mistake, two codes, selected by an incidental property of the
/// digits — go measured `"ab"×49` (98 characters, no `0`) red against us at
/// `400 unsupported_key_type` where §6.2's existing MUST already said
/// `invalid_request`. **A lowercase-hex value is a form only at this path**
/// (§6.2): hex is no form at all in a `peers` scope, where the same value may
/// legitimately be `unsupported_key_type`.
///
/// ⚠ **Step 2 must precede step 3, and cannot misclassify.** No canonical form
/// in §1.5's table is 66 characters long — identity forms of ≤ 33-byte keys and
/// 34-byte SHA-256 forms are 46–48 Base58 characters — so a well-formed entry
/// of either kind lands on its own step. Step 2 is
/// [`entity_capability::is_canonical_peer_id`], which reads §1.5's **tables**
/// (`X-5`), so a declared-form ML-DSA-65 pattern is accepted here even though
/// this peer cannot verify that algorithm: a policy `peer_pattern` is judged by
/// §1.5's tables, *"never by which algorithms the peer implements"* (§1.5
/// *Where this binds*).
///
/// ⚠ **`is_peer_id` is NOT used here.** It is §5.4's path-segment pre-filter
/// (a 46-character Base58 floor), and keystone classifying by it is why a
/// 44-character `Base58(01 00 ‖ 31 B)` was `invalid_request` at `configure`
/// and `unsupported_key_type` in `peers` — one value, two codes, on one peer.
fn classify_peer_pattern(s: &str) -> PeerPatternVerdict {
    // 1 — the literal fallback segment.
    if s == POLICY_FALLBACK_SEGMENT {
        return PeerPatternVerdict::Valid;
    }

    // 2 — the Base58 peer-id form, by §1.5's tables.
    if entity_capability::is_canonical_peer_id(s) {
        return PeerPatternVerdict::Valid;
    }

    // 3 — all-lowercase-hex is the hex form, and `00` + 64 hex is its only
    // admissible spelling (§4.5a item 1a; see `is_invariant_pointer_hex`).
    // Anything else all-hex is `invalid_request` and never reaches step 4.
    if !s.is_empty() && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return if is_invariant_pointer_hex(s) {
            PeerPatternVerdict::Valid
        } else {
            PeerPatternVerdict::InvalidRequest
        };
    }

    // 4 — it decodes as a peer-id, in a form §1.5 does not admit. The same
    // predicate a `peers` scope uses (`decode_peer_id`), so a value carrying
    // no `/` takes the same code on both surfaces (§3.6).
    match entity_crypto::PeerId::from(s).decode() {
        Ok(decoded) => PeerPatternVerdict::UnsupportedKeyType(format!(
            "decodes as key_type {:#04x} / hash_type {:#04x} with a {}-byte digest, \
             which is not the one form §1.5 declares for that key_type",
            decoded.key_type,
            decoded.hash_type,
            decoded.digest.len(),
        )),
        // 5 — outside the three §6.2 forms altogether. A value carrying a `/`
        // lands here, because `/` is neither a hex digit nor a Base58 character.
        Err(_) => PeerPatternVerdict::InvalidRequest,
    }
}

/// Whether `s` is a §3.5 invariant-pointer hex form for an **identity**:
/// lowercase hex of the full 33-byte wire hash — format code `0x00` plus a
/// 32-byte SHA-256 digest — i.e. exactly **66 characters**.
///
/// ⛔ **One width, unconditionally, and that is `§4.5a item 1a` rather than a
/// simplification** (`U-2`, `0.8.3.24`). A policy `peer_pattern` names a peer's
/// `system/peer` identity entity, and item 1a is emphatic about what that hash
/// is: the identity entity *"is authored under **ECFv1-SHA-256 (`0x00`)
/// unconditionally** — on every connection, whatever the active format, and
/// whatever the peer's home format."* §1.2's home-format paragraph calls it
/// *"the one named exception"* to uniform home-format authoring, and §4.5a
/// item 4 spells out the consequence this function depends on: the authored
/// identity hash and the floor-derived one *"are the same bytes"*, so
/// `signature.signer`, a cap's `granter`/`grantee` and **the `{peer_id_hex}`
/// path segment** are *"one value instead of two that coincide."*
///
/// So 66 is not *the floor's width*, it is **the only width an identity hash
/// can ever have**. There is nothing to read a format byte for.
///
/// ⚠ **This narrows what we accepted, and the predecessor was wrong under
/// EVERY reading.** It read the leading format byte and accepted any allocated
/// format's self-consistent width — 66 **or 98** — which admits a 98-character
/// value that no `system/peer` entity can produce and so names nothing. The
/// comment justifying it (*"rather than hardcoding per-format widths …so any
/// future allocated format is accepted"*) is good instinct applied to the one
/// surface where item 1a makes it wrong.
///
/// ⛔ **And it puts us in conflict with §6.2's folded `U-2` clause, which we
/// believe is the text that is wrong.** `0.8.3.24` folded keystone's U-2 as
/// *"policy hex `peer_pattern` must be the **active** format's length,
/// otherwise `400 invalid_request`"* — 98 characters on a SHA-384 home. Under
/// that reading a SHA-384 peer MUST refuse the only width item 1a can ever
/// produce, and could therefore never write a policy entry at all. The two
/// rules cannot both hold. `entity-core-go` reached the same conclusion from
/// its own code and sent it to arch as `unsure` (`ROUTING-2026-10-05-a-…` §3
/// item 8); this is a **second, independent lineage** agreeing, with the
/// citation chain above, which per [ADR-0012] is worth more than either
/// reading alone. Filed in `docs/SPEC-AMBIGUITIES.md` and routed; the interim
/// choice is the one that keeps a SHA-384 peer functional.
///
/// ⚠ **Scope: identities only.** A §3.5 invariant pointer to any *other*
/// entity is home-format-relative and genuinely does need the format byte read
/// — this function is not the general reader and must not be reused as one.
const IDENTITY_POINTER_HEX_LEN: usize = 2 * (1 + 32);

fn is_invariant_pointer_hex(s: &str) -> bool {
    s.len() == IDENTITY_POINTER_HEX_LEN
        && s.starts_with("00")
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `system/capability/revocation` (§3.6, with S-7's two new fields).
///
/// ECF is deterministic — sorted keys — and `to_ecf` sorts, so the push order
/// here is readability only.
fn build_revocation_entity(rv: &CapabilityRevocation, revoked_at: u64) -> Result<Entity, String> {
    // ⛔ **`revoked_by`, `expires_at` and `charged_to` are DELETED — revisions
    // 12 and 13 restored landed's `system/capability/revocation` type.**
    //
    // The marker is `{token, reason?, revoked_at}` again. Each of the three
    // additions died for its own reason:
    //
    // - **`expires_at`** — revision 14 §0.4: *"Discarding a marker when the
    //   chain it cancels expires revives that chain if the clock is set back.
    //   A marker is a write `revoke`'s authority caused, and it is kept, as
    //   landed."*
    // - **`revoked_by`** — went with the rest of the proposal's additions.
    //   ⚠ **It was ruled REQUIRED at revision 8 (R-h) and both other seats
    //   moved to match**; this seat argued for it (`ARCH-A5`) and go raised the
    //   same thing as T-1. Four revisions later the field does not exist. **A
    //   ruling in our favour is not a guarantee the field survives the
    //   proposal**, and a required member we argued into the text is exactly
    //   the kind of thing to re-check against the current revision rather than
    //   against the round that settled it.
    // - **`charged_to`** — the quota's payer, deleted at revision 9 already.
    let mut fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = Vec::with_capacity(3);
    fields.push((
        entity_ecf::text("token"),
        entity_ecf::Value::Bytes(rv.token.to_bytes().to_vec()),
    ));
    if let Some(reason) = rv.reason.as_deref() {
        fields.push((entity_ecf::text("reason"), entity_ecf::text(reason)));
    }
    fields.push((
        entity_ecf::text("revoked_at"),
        entity_ecf::Value::Integer(ciborium::value::Integer::from(revoked_at)),
    ));
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    Entity::new(TYPE_CAP_REVOCATION, data).map_err(|e| e.to_string())
}

// ⛔ **`build_withdrawal_entity` is DELETED with withdrawals** (revision 12).
// `system/capability/withdrawal` was a separate type from the marker on arch's
// Q-19 ruling, *"because the two are read differently — a marker ends the
// token, a withdrawal subtracts one from a count that may still reach
// `threshold`"*. With the count out of `is_revoked` and withdrawals withdrawn,
// nothing writes it.

/// ⛔ **`revoke` ANSWERS THE MARKER, not a `{path, record}` wrapper** —
/// revision 12 deleted `revoke-result`.
///
/// The `system/capability/revocation` entity *is* the result. A caller that
/// wants the path computes it: it is `system/capability/revocations/{hex(token)}`
/// under the responder's own namespace, which is the one place it can be.
///
/// ⚠ **This is a wire-shape change and it is not additive.** Revision 10's
/// `revoke-result` carried two required members (`path`, `record`); a peer at
/// revision 10 reading a revision-14 answer finds neither.
fn revoke_answers_the_marker(record: &Hash, entity: Entity) -> HandlerResult {
    let mut included = std::collections::HashMap::new();
    included.insert(*record, entity.clone());
    HandlerResult::ok_with_included(entity, included)
}

/// V7 §6.2 `request` step 4 — the minted token's `expires_at` is the MIN of
/// every **defined** temporal ceiling:
///
/// ```text
/// MIN(caller_capability.expires_at, created_at + policy.ttl_ms, created_at + request.ttl_ms)
/// ```
///
/// `request` mints a **root** cap (`parent: null`), so §5.6's parent→child
/// expiry attenuation never reaches it: without this clamp a caller whose own
/// cap expires in an hour can ask for `ttl_ms = 10 years` and get it, and the
/// policy author has no handle on the lifetime of what is minted under its own
/// entry. That also makes withdrawal a bounded operation — the entry's
/// `ttl_ms` is the withdrawal latency for tokens already issued.
/// (`PROPOSAL-CAPABILITY-MINT-TEMPORAL-CEILING-AND-THE-WITHDRAWAL-BOUND` §3.2;
/// the §5.6 MIN-defined construction, generalized from ROLE to `request`.)
///
/// Only defined values participate; `caller_exp` is absolute, both `ttl_ms`
/// values are relative to `created_at`. All-undefined yields `None` (no
/// expiry). **`ttl_ms == 0` is a defined bound**, not an absent one — it means
/// "expires immediately," which is what an operator writing a zero withdrawal
/// latency is asking for; reading it as "no bound" would invert a caller's
/// most restrictive request into its most permissive. (go's `> 0` guard
/// currently reads it the other way — filed to arch, 2026-08-17-d.)
///
/// **Overflow drops the term** rather than wrapping: `created_at + ttl_ms`
/// past `u64::MAX` would otherwise mint a token born already-expired from a
/// huge caller-supplied `ttl_ms`. The spec's MIN formula is silent here and
/// the cohort had diverged (rust drops, py cannot wrap, go wrapped until
/// `b5cecbf`); dropping leaves the other, real ceilings to bind.
fn clamp_mint_expiry(
    created_at: u64,
    caller_exp: Option<u64>,
    policy_ttl_ms: Option<u64>,
    req_ttl_ms: Option<u64>,
    entry_expires_at: Option<u64>,
) -> Option<u64> {
    let from_ttl = |ttl: u64| created_at.checked_add(ttl);
    [
        caller_exp,
        policy_ttl_ms.and_then(from_ttl),
        req_ttl_ms.and_then(from_ttl),
        // ⛔ **S-15: *"its token's `expires_at` is no later than the entry's"***
        // (revision 14's `configure` bullet). A FOURTH ceiling, and it is an
        // absolute instant rather than a TTL — the entry's own lifetime, which
        // `configure` set from the configurer's token.
        //
        // ⚠ **Absent means it imposes nothing, not that it imposes now.** An
        // entry the peer wrote itself carries no `expires_at`, and every entry
        // written before revision 14 carries none either — so `None` has to be
        // *no bound*, or upgrading a peer would expire every token it mints.
        entry_expires_at,
    ]
    .into_iter()
    .flatten()
    .min()
}

fn hex_of(h: &Hash) -> String {
    let bytes = h.to_bytes();
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes.iter() {
        s.push(hex_char(b >> 4));
        s.push(hex_char(b & 0x0f));
    }
    s
}

fn hex_char(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + n - 10) as char,
        _ => '0',
    }
}

fn now_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;

/// ⛔ **Re-author a policy entry with the PEER's `expires_at` and `parent`,
/// dropping whatever the caller supplied `[MUST]`** (revision 14's S-15 rule
/// 2/3 at `configure`; §3.6's `policy-entry` gains both fields).
///
/// ⚠ **Dropping is the point, not a side effect.** *"The peer drops whatever
/// `expires_at` or `parent` a caller puts on a policy entry"* — otherwise rule
/// 2 is advice: a caller would simply write an entry that never expires and the
/// bound would be whatever it asked for.
///
/// ⚠ **Both fields are OPTIONAL and absent is the encoding**, per
/// `AGENTS.md`: an entry the peer writes itself carries neither, and emitting
/// `null` would make it a different content hash from go's and keystone's for
/// the same entry.
///
/// The rest of the entry is preserved key-for-key — this is a re-author of two
/// fields, not a re-encode of a shape we decided.
fn stamp_policy_entry(
    params: &Entity,
    expires_at: Option<u64>,
    minted_under: Option<Hash>,
) -> Result<Entity, String> {
    let value: ciborium::Value = ciborium::from_reader(params.data.as_slice())
        .map_err(|e| format!("decode policy entry: {e}"))?;
    let existing = value
        .as_map()
        .ok_or_else(|| "policy entry is not a map".to_string())?;
    let mut fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = Vec::new();
    for (k, v) in existing {
        let Some(key) = k.as_text() else { continue };
        // ⛔ **Both names are dropped, and `parent` is dropped because it has
        // no meaning on this entity at all** (B C-10): a caller that wrote one
        // would otherwise leave a field every reader now ignores, which is a
        // ceiling nobody can see.
        if key == "expires_at" || key == "parent" || key == "minted_under" {
            continue;
        }
        fields.push((entity_ecf::text(key), from_cbor_value(v)));
    }
    if let Some(exp) = expires_at {
        fields.push((
            entity_ecf::text("expires_at"),
            entity_ecf::Value::Integer(ciborium::value::Integer::from(exp)),
        ));
    }
    if let Some(m) = minted_under {
        fields.push((
            entity_ecf::text("minted_under"),
            entity_ecf::Value::Bytes(m.to_bytes().to_vec()),
        ));
    }
    // ECF is deterministic — sorted keys, minimal integers, definite lengths —
    // so the encoder orders these, not this function.
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    Entity::new(TYPE_CAP_POLICY_ENTRY, data).map_err(|e| e.to_string())
}

/// `ciborium::Value` → `entity_ecf::Value`, for the keys
/// [`stamp_policy_entry`] carries over untouched.
fn from_cbor_value(v: &ciborium::Value) -> entity_ecf::Value {
    match v {
        ciborium::Value::Text(t) => entity_ecf::text(t),
        ciborium::Value::Integer(i) => entity_ecf::Value::Integer(*i),
        ciborium::Value::Bytes(b) => entity_ecf::Value::Bytes(b.clone()),
        ciborium::Value::Bool(b) => entity_ecf::bool_val(*b),
        ciborium::Value::Null => entity_ecf::Value::Null,
        ciborium::Value::Array(a) => {
            entity_ecf::Value::Array(a.iter().map(from_cbor_value).collect())
        }
        ciborium::Value::Map(m) => entity_ecf::Value::Map(
            m.iter()
                .map(|(k, val)| (from_cbor_value(k), from_cbor_value(val)))
                .collect(),
        ),
        // Floats and tags do not appear in a policy entry; ECF has no float
        // and a tag here would already have failed `issuable_grants_refusal`.
        _ => entity_ecf::Value::Null,
    }
}

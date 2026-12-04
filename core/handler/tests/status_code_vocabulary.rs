//! ⭐ **The status-code vocabulary is FROZEN, and widening it is a deliberate
//! act `[MUST]` (§3.3's Default-code force, `0.8.2.7`; `X-10`).**
//!
//! §3.3: *"An undefined spelling is non-conformant, and it falls back to that
//! status's default."* So every `code` this tree puts on the wire owes a
//! definition in a specification — core's §3.3 enumerations, or the code table
//! of the extension that raises it. Nothing in `make test`, `make clippy` or
//! `make features` asks that question, and `validate-complete.sh` cannot: a
//! refusal nobody drives carries whatever spelling the handler happened to
//! choose, and go's gate only sees the ones its vectors reach.
//!
//! ⛔ **This is why `0.8.3.25` found four undefined spellings here** — `401
//! unauthenticated`, `409 already_registered`, `429 capacity_exhausted` and
//! `409 branch_exists` — **every one of them shipped, green, for months.**
//! Three had a *defined* code sitting unused beside them (`authentication_failed`,
//! `path_exists`, `rate_limited`); the fourth had no allocation at all, **and
//! two days after we retired it and routed the gap, arch allocated it** (V-1),
//! so `branch_exists` is in `FROZEN` now. `entity-core-go` emitted seven of the same
//! class and `entity-core-py` five, so this is a cohort-wide blind spot rather
//! than one tree's sloppiness — which is the argument for a gate rather than a
//! review habit.
//!
//! **How this test works, and what it does NOT claim.** It freezes the SET of
//! spellings. It does **not** verify that each one has a spec home — doing that
//! for all 179 is owed work, named in `docs/agents/memory/CONFORMANCE-GATES.md`.
//! What it buys is that the set cannot GROW or change by accident: adding a
//! refusal with a new spelling fails here, and the author must then come to
//! this list and, in the same edit, satisfy themselves the code is defined
//! somewhere. **The check moves the question from "did anyone think to ask" to
//! "the build asked."**
//!
//! ⚠ **Deleting a code from the list is as much a decision as adding one.** The
//! equality assertion is two-sided on purpose: a code that disappears means a
//! refusal path was removed or its spelling changed, and either is worth a
//! sentence in the commit message.
//!
//! ⛔ **A gate keyed on the SHAPE of a call site is only as wide as the shapes
//! enumerated in it, and a missing carrier is SILENT.** This scan knew three
//! carriers and the tree had four: `CascadeHalt`'s single message field was
//! read as the wire `code` by `core/tree`'s `build_partial_result`, so
//! `cascade_depth_exceeded`, `cross_peer_cascade_depth_exceeded` and two
//! `format!("invalid path: {e}")` sentences were live `code` values this test
//! never saw — one of them undefined in any specification, which is precisely
//! the class it exists to catch. Found while building C-1, 2026-10-07.
//! **The `sites` floor below cannot detect this**: adding a carrier raises the
//! count and omitting one never lowers it, so the floor is a guard against the
//! extraction breaking, not against it being incomplete. When you add a way to
//! spell a refusal, add it to `scan`'s needle list in the same edit.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Spellings this tree has emitted and MUST NOT emit again — each one defined
/// in no specification, each replaced by the defined code beside it.
///
/// Kept separate from the frozen set because a regression here is a different
/// event from a widening: it means somebody reintroduced a spelling we removed
/// on evidence, and the message should say so rather than reading as
/// "the list needs updating".
const RETIRED: &[(&str, &str)] = &[
    ("unauthenticated", "§3.3's 401 default is `authentication_failed` (§5.2a)"),
    ("already_registered", "§3.3's 409 row defines `path_exists`"),
    ("capacity_exhausted", "§3.3's 429 default is `rate_limited`; EXTENSION-SIGNALING §8.2 uses it"),
    // ⭐ `branch_exists` sat here, retired on 2026-10-05 for the right reason —
    // no specification allocated it — and arch ALLOCATED it two days later
    // (V-1), so it is in `FROZEN` now. **Routing the gap is what moved it:**
    // the code was retired *and* reported, so the allocation came back rather
    // than the spelling quietly returning. A retirement is a question asked
    // upstream, not only a line removed here.
    ("replay", "EXTENSION-REGISTRY §6a.9 allocates `replay_detected` (R-1)"),
    // ⛔ **`signature_path_conflict` IS RETIRED AGAIN, and this time the RULE is
    // gone** (post-`0.8.3.30` C §2 item 6: *"`signature_path_conflict` is
    // removed from the code set. No condition raises it."*). A write under
    // `system/signature/` is governed by capability like any other path.
    ("signature_path_conflict", "C §2 item 6 removes it from §3.3's 400 row; no condition raises it"),
    // Its history, kept because the next reversal will want it: it LEFT this
    // list on 2026-10-20 when D-17 gave it a defining home (post-`0.8.3.29`
    // DRAFT 2, D-17 (F166), §3.5).
    //
    // ⭐ **It was retired here for the *opposite* reason to the others and the
    // reason was half right.** S-10 did delete §6.5's *ingestion* conflict
    // refusal — which had made an attacker's squatted slot a denial of service
    // on every later envelope carrying the genuine signature — and a collision
    // at a signer's invariant pointer is still resolved by verification. What
    // the retirement did NOT follow is that §3.3's 400 row never stopped
    // listing the spelling: the code had no *section*, not no future. D-17 is
    // that section, and it is about a different operation — a `tree:put` at a
    // slot the caller named, which S-10 always refused and which this tree
    // answered `403 permission_denied`.
    //
    // ⚠ **Third shape worth naming beside the two below: a retirement that
    // outlives its reason reads exactly like a correct one, and the gate is
    // green either way** — a retired code is an *absence*, and this scan
    // cannot tell an absence that is right from one nobody re-checked. go read
    // our source and asked (`R-4`); nothing of ours would have.
    ("cross_peer_cascade_depth_exceeded", "a second spelling for the one depth-32 bound; C-1 allocates `cascade_depth_exceeded` for both"),
    ("decode_entity", "defined nowhere; §3.3's 502 row (Y-1) defines `bad_gateway`"),
    // ⭐ Retired for the same reason as `signature_path_conflict`: the spelling
    // was right and the RULE it reported is gone. The carried-request proposal
    // (DRAFT 3 §3, ruled 2026-10-15) replaces §4.2a — *"a session carries
    // frames … verified on them, **whoever sent it**"* — so there is no
    // not-the-session's-author condition left to report. What stands in its
    // place is the structure step's `400 invalid_request` for an unprotected
    // request with no `expires_at`, which is a different fact about a different
    // field.
    // ⛔ Citation re-pointed at `0.8.3.29` §1.12: the authority is no longer a
    // proposal but **§4.7's retirement note** — *"Retired (0.8.3.27):
    // `not_session_author`. … Implementations MUST NOT emit it; an EXECUTE with
    // no `author` outside the connect path is `401 authentication_failed` at
    // the signature step (§5.2a)."*
    ("not_session_author", "RETIRED at 0.8.3.27 — §4.7's retirement note. A session carries any request that verifies on its own (§4.2a); an EXECUTE with no `author` off the connect path is 401 authentication_failed at the signature step"),
    ("rehash", "defined nowhere; §3.3's 502 row (Y-1) defines `bad_gateway`"),
    // ⛔ **A WITHDRAWAL TOOK THE DEFINITION AND LEFT THE CODE** (F159's sweep,
    // `0.8.3.29`). S-9 §7.7 allocated `peer_revoked` at two statuses — *"its
    // `authenticate` is 401 `peer_revoked`; a request it authors is 403
    // `peer_revoked`"* — and **revision 12 withdrew S-9 in full.**
    // `ProtocolError::PeerRevoked` outlived it: no producer anywhere in the
    // tree, a `code()` row still mapping the spelling, and a doc comment still
    // quoting the deleted item as normative. Grepped, not remembered:
    // `peer_revoked` is in neither `entity-core-protocol`'s specs nor
    // `entity-system-architecture`'s extension corpus.
    //
    // ⚠ **Third entry here retired for a withdrawn RULE rather than a bad
    // spelling** (`signature_path_conflict`, `not_session_author`, this). The
    // shape is now worth naming: **when a revision withdraws an item, sweep
    // for the codes it allocated** — a status enum is where they survive,
    // because nothing drives a refusal that has no producer and every test
    // stays green.
    // Retired for a RULING, as the three above: `configure` with no live
    // controller is `200`, no caps (companion DRAFT 10 item 28), and the
    // spelling had no specification home either.
    // Retired for a ruling too, and the same rule applied once more: an
    // unverified controller is ignored, never fatal (companion DRAFT 12 item
    // 36). Phase 3 was its only producer and is removed.
    // ROLE's RL2 refusal predates core §6.2 rule 1, which names the code of
    // every mint at a caller's request (`POST-0.8.3.31-A` DRAFT 3 E7, cut D
    // D-3): both ROLE sites answer `scope_exceeds_authority` now.
    // Retired for a ruling: A-67 DRAFT 3 §3's `fetch-diff` row — beside `404
    // base_not_found` it was a three-valued oracle over the store (held and a
    // version / held and not / not held). One answer for the object now.
    // Retired for a withdrawn RULE once more: the operator-class family gate
    // (GUIDE-CAPABILITIES §10, GUIDE-INSPECTABILITY §3.4.1) was its only
    // producer, and both texts lose it — *"no path family is refused to a
    // grant that covers it"*. An uncovered pattern is core §5.2's `403
    // capability_denied`.
    // Retired for a withdrawn RULE: `0.8.3.40` folds `once` out of the core
    // (§4.2b removed, its number never reused) and withdraws the code with it.
    // `EXTENSION-ONCE` 0.1 (Draft) restates the rule as a handler a peer
    // without the extension refuses `404`; no seat builds it.
    ("once_unsupported", "core 0.8.3.40: §4.2b removed and `501 once_unsupported` withdrawn; `once` is an unknown member, ignored (§2.10)"),
    ("sensitive_path", "PROPOSAL-A-GRANT-IS-READ-ONE-WAY-AND-NO-PATH-FAMILY-IS-REFUSED-REGARDLESS-OF-ITS-GRANT (folded 2026-11-22): the family gate is withdrawn with GUIDE-CAPABILITIES §10; an uncovered subscription is 403 capability_denied"),
    ("base_not_a_version", "A-67 DRAFT 3 §3 / Amendment 2 §14.1: retired — a held base that is not a version is 404 base_not_found, as a base not held"),
    ("assigner_authority_insufficient", "POST-0.8.3.31-A DRAFT 3 E7: ROLE's RL2 coverage check is core §6.2 rule 1's mint refusal, 403 scope_exceeds_authority"),
    ("controller_invalid", "companion DRAFT 12 item 36: §6.0a phase 3 is removed and the code retired; an unverified controller cert is ignored by phase 2"),
    ("no_live_controller", "companion DRAFT 10 item 28: no live controller is 200 with no caps (IDENTITY §6.0a); defined in no specification"),
    ("peer_revoked", "S-9 allocated it and revision 12 withdrew S-9; defined in no specification since. `ProtocolError::PeerRevoked` is deleted with it"),
    ("invalid_peer_pattern", "§4.7 forbids minting it — a synonym of `invalid_request` (P-8)"),
    ("unknown_operation", "§3.3's 501 row: a synonym of `unsupported_operation` and MUST NOT be emitted (0.8.2.6)"),
    ("http_status", "defined nowhere; the status decides (`not_found` / `service_unavailable`)"),
    ("read_body", "defined nowhere; §3.3's 503 default is `service_unavailable`"),
    ("network_error", "EXTENSION-SUBSTITUTE uses it in prose but its §3.2 owned-codes list omits it — routed; interim is the 503 default"),
    // ⛔ **The two §4.7 retires outright, and these are the only entries here
    // the SPEC forbids by name `[MUST]` (§4.7 *Retired*, 0.8.3.26):** *"The
    // session's binding `h` replaces the issued nonce, and before establishment
    // nothing but `authenticate` is admitted and nothing else is answered
    // (§4.2). Implementations MUST NOT emit either."* Every other row above is
    // a spelling with no spec home; these two had homes and the homes were
    // withdrawn.
    //
    // ⚠ **`invalid_nonce` is why this gate exists.** The handshake rewrite took
    // out three of its four emission sites and left the fourth —
    // `dispatch_request`'s RT-6 intercept — answering it on an established
    // session, with every handshake test green. This file reported
    // `connection_sequence_error` GONE and `invalid_nonce` present, which is
    // what found it. A refusal path nobody re-read is invisible to every
    // instrument except a code sweep.
    ("invalid_nonce", "§4.7 retires it (0.8.3.26): `h` replaces the issued nonce. §4.2 makes a second `authenticate` `connection_already_established`"),
    ("connection_sequence_error", "§4.7 retires it (0.8.3.26): before establishment §4.2 admits only `authenticate` and answers nothing else — the refusal is silence, not a code"),
];

/// Every `code` spelling reachable from a refusal site in this workspace.
///
/// ⚠ **Sorted, and regenerate it by running this test** — the failure message
/// prints the current set in paste-ready form.
const FROZEN: &[&str] = &[
    // ⛔ **SEVEN CODES JOIN THE FREEZE WITH THE SIXTH CARRIER, and they were
    // live on the wire the whole time** (F159's sweep, `0.8.3.29`):
    // `capability_expired`, `capability_not_yet_valid`, `capability_revoked`,
    // `chain_depth_exceeded`, `identity_mismatch`, `incompatible_protocol`,
    // `unresolvable_grantee`. Every one is `ProtocolError::wire_error_code`'s
    // — the enum's own map, which is not a call site, so none of the five
    // argument-position carriers above could ever see them. Each was checked
    // against `ENTITY-CORE-PROTOCOL` `0.8.3.29` before being added here, and
    // each has a home (§5.2's verdict table, §4.10 (b), §4.7, §3.3's 401 row).
    //
    // ⚠ **An eighth did not: `peer_revoked` is in `RETIRED`.** Same carrier,
    // same sweep, no definition in any specification — see its entry.
    "access_denied",
    "active_branch",
    "advertise_encode_failed",
    "already_decided",
    "ambiguous_input",
    "ambiguous_parent",
    "ambiguous_resource",
    "assignee_excluded",
    "attestation_not_found",
    "attestation_not_verified",
    "authentication_failed",
    "backend_error",
    "bad_gateway",
    "base_not_found",
    "bind_already_exists",
    "bind_invalid_name",
    "binding_cert_not_found",
    "binding_cert_wrong_kind",
    "binding_controller_not_live",
    "binding_missing_agent_cert",
    "binding_missing_handle_cert",
    "bounds_exceeded",
    "branch_exists",
    "branch_not_found",
    "bucket_full",
    "candidate_write_failed",
    "capability_denied",
    "capability_expired",
    "capability_not_yet_valid",
    "capability_revoked",
    "chain_depth_exceeded",
    "chain_unreachable",
    "checkout_denied_under_auto_version",
    "connection_already_established",
    "connection_failed",
    "content_store_requires_type_scope",
    "delegate_excluded",
    "delegator_does_not_hold_role",
    "delegator_must_be_local_peer",
    "deliver_token_insufficient",
    // `EXTENSION-CONTINUATION` §3.2 step 4's `404`, defined there since
    // install's pseudocode was written and never emitted here: an unresolvable
    // leaf fell into the chain walk and answered `chain_unreachable`. Emitted
    // now for a dispatch_capability not CARRIED (core §6.5, -L L5; A-67 §4).
    "dispatch_capability_not_found",
    // `EXTENSION-INBOX` §7.1 / §3.2a step 3 (and core §4.2b item 3): the
    // carried entity is already in the admission record. Emitted by carried
    // admission (`extensions/inbox/src/carried.rs`, `R-RELAY-TERM-1`).
    "duplicate_request_id",
    "embedded_cap_unauthorized",
    "empty_query",
    "encode_failed",
    "endpoint_decode",
    "entity_not_found",
    "entity_too_large",
    "entry_decode",
    "expired_on_arrival",
    "forbidden_pattern",
    "handler_expression_missing",
    "handler_not_found",
    "hash_mismatch",
    "https_required",
    "identity_mismatch",
    "incompatible_hash_format",
    "incompatible_protocol",
    // EXTENSION-TREE §3.8 R1 and Appendix A's `(any walk)` row: `502`, a node
    // the walk needed did not resolve. Emitted by `core/tree`'s diff, merge and
    // extract (G-20d-8), through `error_entity_with`.
    "incomplete_walk",
    "inner_store_failed",
    "internal_error",
    "invalid_action",
    "invalid_assign_request",
    "invalid_continuation",
    "invalid_delegate_request",
    "invalid_deliver_token",
    "invalid_entity",
    "invalid_envelope",
    "invalid_expression",
    "invalid_kind",
    "invalid_manifest",
    "invalid_params",
    "invalid_parent",
    "invalid_path",
    "invalid_prefix",
    "invalid_request",
    // ⛔ `invalid_resource_path` is GONE (`0.8.3.29` F157). It was the §6.5
    // resource-admission refusal at the dispatcher, and it is **defined in no
    // specification** — grepped across `entity-core-protocol/specs/` and
    // `entity-system-architecture/`, no home in either. §6.5's own text says
    // that step is `400 invalid_path`, which is what it emits now. Third
    // undefined code found here in two days, after `peer_revoked` and
    // `missing_signature`.
    "invalid_scope",
    "invalid_strategy",
    "invalid_target_mode",
    "invalid_transform_args",
    "io_error",
    "join_error",
    "join_requires_slot_path",
    "linkage_decode_failed",
    "malformed_resource",
    "manifest_pattern_mismatch",
    "message_too_large",
    "missing_author",
    "missing_caller_capability",
    "missing_deliver_token",
    "missing_dispatch_capability",
    "missing_input",
    "name_taken",
    "namespace_invalid",
    "no_authorization_path",
    "no_conflict",
    "no_head",
    "no_inbox_relay",
    "no_local_state",
    "no_parent",
    "no_parent_cap",
    "no_route",
    "no_transport_source",
    "non_canonical_ecf",
    "not_entitled",
    "not_found",
    "not_in_history",
    "not_publishable_kind",
    "not_registered",
    "not_subscription_owner",
    "not_suspended",
    "parent_decode_failed",
    "parent_not_found",
    "path_exists",
    "path_required",
    "payload_too_large",
    "payload_unauthorized",
    "permission_denied",
    "policy_rejected",
    "previous_not_found",
    "put_by_mismatch",
    "quorum_chain_forked",
    "quorum_not_found",
    "quorum_resolver_unavailable",
    "rate_limited",
    "reentry_dispatch_failed",
    "remote_fetch_failed",
    "replay_detected",
    "request_expired",
    "resolved_not_found",
    "result_encode_failed",
    "role_decode_failed",
    "role_not_found",
    "role_path_mismatch",
    "scope_exceeds_authority",
    "scope_exceeds_delegator_authority",
    "scope_must_be_literal",
    // ⛔ **§3.3's 503 DEFAULT.** Reached from `handshake_error_envelope`'s
    // §4.0-step-3 arm — a `NotAdmitted`/`ConnectionBroken` is a caller-side
    // fact and cannot arrive there, but the arm maps it honestly rather than
    // to a `400`, which would blame a caller's bytes for a session that
    // ended. §3.3's Default-code force is exactly what picks this spelling.
    "service_unavailable",
    // ⛔ **§4.0 *Close* step 1, named as a more-specific 503 by §3.3's own 503
    // row** — *"`session_closing` (§4.0)"*. Emitted by
    // `dispatch_request_on_session`'s closing step, which §5.2's order ladder
    // places above member types.
    "session_closing",
    "sig_encode_failed",
    // ⛔ **`system/signature:keep`'s two codes** (post-`0.8.3.30` C §2 item
    // 3c): `signature_unverified` is added to §3.3's 400 row by that item, and
    // `404 target_not_held` is the held check's answer, defined in the same
    // item.
    "signature_unverified",
    "snapshot_not_found",
    "stale_expected_hash",
    "stale_request",
    "storage_error",
    "storage_full",
    "store_entry_encode_failed",
    "store_failed",
    "subscription_not_found",
    "tag_exists",
    // `system/signature:keep`'s held check (post-`0.8.3.30` C §2 item 3c).
    "target_not_held",
    "tag_not_found",
    "token_derivation_failed",
    "ttl_exhausted",
    "type_not_authorized",
    "type_not_found",
    "unexpected_slot",
    "unknown_backend",
    "unknown_policy_mode",
    "unknown_profile_ref",
    "unknown_transform_op",
    "unresolvable_grantee",
    "unsupported_content_hash_format",
    "unsupported_key_type",
    "unsupported_mode",
    "unsupported_operation",
    // A-67 DRAFT 3 Amendment 2 §14.1 (*"version: `404 version_not_found`"*, one
    // not-held code per object) and KEPT §3f.4: an inadmissible version and a
    // version not held, at every REVISION version row.
    "version_not_found",
    "watcher_error",
    "wrong_entry_type",
    "wrong_substitute_type",
];

/// `error_entity("code", ..)`, `bad_request("code", ..)` and
/// `STATUS_X, "code"` — the three shapes this tree spells a refusal in, plus
/// the `CODE_*` constants the signaling and relay extensions route through.
///
/// ⚠ **The constant indirection is not optional to follow.** `entity-core-go`
/// searched for literal spellings and reported `capacity_exhausted` as
/// "not settled", because ours reaches the wire through
/// `signaling::CODE_CAPACITY_EXHAUSTED` — a scanner that reads only literals
/// returns clean on a tree that emits the code.
fn scan() -> (BTreeSet<String>, usize) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let mut files = Vec::new();
    for dir in ["core", "extensions", "cmd", "bindings"] {
        collect_rs(&root.join(dir), &mut files);
    }
    assert!(
        files.len() > 100,
        "the scan found only {} .rs files — it has stopped looking at the tree, and a          scanner that finds nothing reports clean",
        files.len()
    );

    let sources: Vec<String> = files
        .iter()
        .map(|p| std::fs::read_to_string(p).unwrap_or_default())
        .collect();
    let consts = code_consts(&sources);
    codes_at_sites(&sources, &consts)
}

/// `const CODE_X: &str = "y";` — resolved first, because a call site may
/// reference a constant defined in another crate.
fn code_consts(sources: &[String]) -> Vec<(String, String)> {
    let mut consts: Vec<(String, String)> = Vec::new();
    for s in sources {
        for (idx, _) in s.match_indices("const CODE_") {
            let rest = &s[idx + "const ".len()..];
            let Some(colon) = rest.find(':') else {
                continue;
            };
            let name = rest[..colon].trim().to_string();
            let Some(eq) = rest.find('=') else { continue };
            let after = &rest[eq + 1..];
            if let Some(code) = first_string_literal(after, 40) {
                consts.push((name, code));
            }
        }
    }
    consts
}

/// Every code at a refusal site in `sources`, and how many sites matched.
fn codes_at_sites(sources: &[String], consts: &[(String, String)]) -> (BTreeSet<String>, usize) {
    let mut codes = BTreeSet::new();
    let mut sites = 0usize;
    for s in sources {
        // ⛔ **A file's OWN constant wins, as Rust resolves it** (found by a
        // mutation of the QUORUM slot gate, 2026-11-04). The table is the whole
        // tree's and was searched by NAME, first match — and
        // `CODE_INVALID_REQUEST` is defined in three crates. So QUORUM's own
        // constant could be respelled `"invalid_quorum"` and every gate here
        // stayed green, reading another crate's `"invalid_request"`. The
        // tree-wide table is the fallback, for a path-qualified constant.
        let scoped: Vec<(String, String)> = code_consts(std::slice::from_ref(s))
            .into_iter()
            .chain(consts.iter().cloned())
            .collect();
        let consts = scoped.as_slice();
        for (needle, skip) in [
            ("error_entity(", "error_entity(".len()),
            ("bad_request(", "bad_request(".len()),
            // ⛔ **The FOURTH carrier, and the gate was blind to it for as long
            // as it has existed** (found building C-1, 2026-10-07).
            // `CascadeHalt.error_message` is not a diagnostic string: it
            // becomes the `code` field of the `system/tree/partial-result`
            // entity `core/tree`'s `build_partial_result` puts on the wire. So
            // `cascade_depth_exceeded` and `cross_peer_cascade_depth_exceeded`
            // were live wire codes that this scan never saw, and one of the two
            // was defined in no specification at all — exactly the class this
            // file exists to catch, missed because the enumeration of carriers
            // was taken as complete when it was a list of the three somebody
            // thought of.
            //
            // ⚠ **The lesson generalizes past this needle:** a gate keyed on
            // the SHAPE of a call site is only as wide as the shapes enumerated
            // in it, and a new carrier is invisible rather than noisy. The
            // floor assertion on `sites` cannot see this either — adding a
            // carrier raises the count, it never lowers it.
            ("error_message:", "error_message:".len()),
            // `core/tree`'s error entity that carries further members
            // (`incomplete_walk`'s `missing_hash` / `declared_by`) — a carrier
            // added in the same edit as its first code, as this file requires.
            ("error_entity_with(", "error_entity_with(".len()),
        ] {
            for (idx, _) in s.match_indices(needle) {
                let after = &s[idx + skip..];
                if let Some(code) = first_arg_code(after, consts) {
                    codes.insert(code);
                    sites += 1;
                }
            }
        }
        // ⛔ **THE FIFTH CARRIER — a typed refusal TUPLE, and the gate was
        // blind to it the day it was written** (found building the
        // carried-request proposal's §5.2 order, 2026-10-15).
        //
        // `entity_protocol::carried::StepRefusal` is `(u32, &'static str,
        // String)`: a step returns `Some((403, "request_expired", why))` and
        // the dispatcher hands the three to `build_error_response`. Two live
        // wire codes — `request_expired` and `once_unsupported` — reached the
        // wire through it and this scan reported **NEW: []**.
        //
        // ⭐ **This is the same class as the fourth carrier, in a new shape,
        // and that is what makes it worth a rule rather than a fix.** The
        // margin above already says it: *"a gate keyed on the SHAPE of a call
        // site is only as wide as the shapes enumerated in it, and a new
        // carrier is invisible rather than noisy."* It bit once at
        // `error_message:` and once here. **Adding a refusal carrier means
        // adding its shape HERE, in the same edit** — and the symptom if you
        // do not is this gate passing.
        //
        // ⚠ **Keyed on `Some((` and not on the digits alone**, deliberately: a
        // bare `(401, "authentication_failed")` is how half this tree's tests
        // spell an *assertion*, and matching those would file codes the tree
        // only ever checks for as codes it emits — which is a different claim
        // and a weaker list.
        for (idx, _) in s.match_indices("Some((") {
            // ⚠ **`trim_start` on both halves, and the first version of this
            // loop lacked it — so it matched nothing and printed clean.**
            // `rustfmt` breaks a three-element refusal tuple across lines, so
            // the real shape in this tree is `Some((\n    403,\n "code",`.
            // A carrier matcher that only handles the one-line spelling is the
            // blindness this carrier was added to fix, one layer down.
            let after = s[idx + "Some((".len()..].trim_start();
            let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                continue;
            }
            let Some(tail) = after[digits.len()..].trim_start().strip_prefix(',') else {
                continue;
            };
            if let Some(code) = first_arg_code(tail, consts) {
                codes.insert(code);
                sites += 1;
            }
        }
        // `STATUS_X,` followed by the code — the `build_error_response` and
        // `HandlerResult::error` shapes.
        //
        // ⚠ **This shape also matches a TEST assertion tuple**, unlike `Some((`
        // above: `assert_eq!((r.status, s), (STATUS_OK, "merged"))` in a `mod
        // tests` filed the result status `merged` as a NEW code (H-7 build,
        // 2026-11-12). The remedy is in the test — assert the status and the
        // literal apart — not a widened exclusion here, which would hide a real
        // emit spelled the same way.
        for (idx, _) in s.match_indices("STATUS_") {
            let after = &s[idx..];
            let Some(comma) = after.find(',') else {
                continue;
            };
            if after[..comma].contains(|c: char| !(c.is_ascii_uppercase() || c == '_')) {
                continue;
            }
            if let Some(code) = first_arg_code(&after[comma + 1..], consts) {
                codes.insert(code);
                sites += 1;
            }
        }
        // ⛔ **THE SIXTH CARRIER — AN ERROR ENUM'S OWN CODE MAP, and it is not
        // a call site at all** (found sweeping F159, 2026-10-18).
        //
        // `ProtocolError::wire_error_code` is `match self { … => Some("code")
        // }`. Nothing **passes** these codes anywhere: the dispatcher asks the
        // error for its own spelling and puts the answer on the wire. So every
        // one of the five carriers above — each keyed on an argument position
        // — is structurally incapable of seeing them, and 22 live wire codes
        // sat outside this gate's reach since the gate was written.
        //
        // ⚠ **Two of them had no business being there.** `missing_signature`
        // is defined in **no** specification, and `invalid_signature` is named
        // in §3.3 as a spelling to migrate off; both were live `403` codes on
        // the chain-verification path. F159 deleted their variants, which is
        // the only reason they are not in `FROZEN` below — had the sweep gone
        // the other way, the honest move would have been to add them to
        // `RETIRED` and route the gap, as `branch_exists` was.
        //
        // ⭐ **Third time for the same lesson, and the shape is now worth
        // stating in the general:** the carriers this gate knows are the ones
        // somebody *thought of*, and a `code` does not have to be an argument
        // to reach the wire. `error_message:` was a struct field,
        // `Some((..))` was a tuple, and this is a method return. **When a
        // refusal learns a new way to spell itself, it owes its shape to this
        // scan in the same edit** — the symptom otherwise is this gate
        // passing.
        // ⛔ **THE SEVENTH CARRIER — a bare `(status, code)` TUPLE in a match
        // arm, and a local `refused(status, code, …)` helper** (found building
        // post-`0.8.3.30` C's `keep`, 2026-10-29).
        //
        // `KeepRefusal::status_code` is `match self { X => (400,
        // "signature_unverified"), … }` and the `system/signature` handler
        // passes the pair to `refused(status, code, msg)`. Neither is a
        // `Some((`, a `STATUS_` constant or a method returning `Some("…")`, so
        // this scan printed **NEW: []** over two codes `keep` introduced —
        // the fourth bite of the carrier rule, on the day the rule's own
        // margin was re-read.
        for needle in ["=> (", "refused("] {
            for (idx, _) in s.match_indices(needle) {
                let after = s[idx + needle.len()..].trim_start();
                let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
                if digits.len() != 3 {
                    continue;
                }
                let Some(tail) = after[digits.len()..].trim_start().strip_prefix(',') else {
                    continue;
                };
                if let Some(code) = first_arg_code(tail, consts) {
                    codes.insert(code);
                    sites += 1;
                }
            }
        }
        for (idx, _) in s.match_indices("=> Some(\"") {
            let after = &s[idx + "=> Some(\"".len()..];
            let Some(end) = after.find('"') else { continue };
            let lit = &after[..end];
            if is_code_shaped(lit) {
                codes.insert(lit.to_string());
                sites += 1;
            }
        }
    }
    (codes, sites)
}

/// The next argument, as a code: a bare `"lowercase_literal"` or a `CODE_*`
/// identifier resolved through the constant table. Comment lines are skipped —
/// this repo puts the reasoning for a code immediately above it, so requiring
/// the literal to be adjacent would miss exactly the best-documented sites.
fn first_arg_code(after: &str, consts: &[(String, String)]) -> Option<String> {
    let mut rest = after;
    loop {
        let trimmed = rest.trim_start();
        if let Some(tail) = trimmed.strip_prefix("//") {
            let nl = tail.find('\n')?;
            rest = &tail[nl..];
            continue;
        }
        if let Some(tail) = trimmed.strip_prefix('"') {
            let end = tail.find('"')?;
            let lit = &tail[..end];
            return is_code_shaped(lit).then(|| lit.to_string());
        }
        // ⛔ **A **PATH-QUALIFIED** CONSTANT IS A SEVENTH CARRIER SHAPE, and
        // this matcher saw only the bare one** (found landing D-17's
        // `CODE_SIGNATURE_PATH_CONFLICT`, 2026-10-20).
        //
        // The constant table above resolves `CODE_*` names across crates
        // precisely so a call site may reference one defined elsewhere — and
        // referencing one defined elsewhere is spelled
        // `entity_handler::CODE_X`, which this `starts_with("CODE_")` test
        // then failed. So the *one* case the table was built for was the one
        // case the matcher could not read, and a code emitted that way reports
        // as **GONE** — the gate claiming a refusal path was deleted when it
        // was only spelled differently.
        //
        // ⚠ **Fourth instance of the file's own rule** (`error_message:`, the
        // refusal tuple, the enum's `code()` map, this): *a new carrier or
        // emission shape owes its shape to this scan in the same edit.* This
        // one is the first where the blindness printed a **false negative with
        // a name in it** rather than a silent `NEW: []`, which is why it was
        // caught at all.
        //
        // ⚠ **Bounded to the TOKEN first, and the first version of this fix
        // was not** — `trimmed` is the whole remainder of the file, so a bare
        // `rsplit("::")` over it took the tail after the *last* `::` anywhere
        // downstream and twelve already-frozen codes went **GONE** in one run.
        // A widening that silently narrows is this file's own failure mode
        // from the other side.
        let token_end = trimmed
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
            .unwrap_or(trimmed.len());
        let trimmed = trimmed[..token_end]
            .rsplit("::")
            .next()
            .unwrap_or(&trimmed[..token_end]);
        if trimmed.starts_with("CODE_") {
            let end = trimmed
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(trimmed.len());
            let name = &trimmed[..end];
            return consts
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.clone());
        }
        return None;
    }
}

/// ⚠ **`window` is a CHARACTER budget, not a byte slice.** Slicing by a byte
/// count panics the moment a comment in the window holds a non-ASCII character,
/// and this tree's comments are full of `§`, `⛔` and `⚠` — the first run of
/// this test died exactly there.
fn first_string_literal(s: &str, window: usize) -> Option<String> {
    let w: String = s.chars().take(window).collect();
    let start = w.find('"')? + 1;
    let end = w[start..].find('"')? + start;
    let lit = &w[start..end];
    is_code_shaped(lit).then(|| lit.to_string())
}

fn is_code_shaped(s: &str) -> bool {
    !s.is_empty()
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            // ⚠ **Not this file.** Its own documentation quotes the shapes it
            // matches (`error_entity("code", ..)`), so a scanner that reads
            // itself reports a code the tree does not emit — which it did, on
            // the first run, and the failure reads exactly like a real one.
            if p.file_name()
                .is_some_and(|n| n == "status_code_vocabulary.rs")
            {
                continue;
            }
            out.push(p);
        }
    }
}

#[test]
fn no_refusal_emits_a_status_code_spelling_outside_the_frozen_set() {
    let (found, sites) = scan();

    // The floor. A scan that silently matches nothing prints byte-identically
    // to a clean one, so the count is asserted rather than trusted.
    assert!(
        sites >= 500,
        "the scanner matched only {sites} refusal sites where it used to match 683 — the          extraction has drifted away from how this tree spells a refusal, and a gate that          finds nothing reports clean. Fix the scanner before touching the list."
    );

    let frozen: BTreeSet<String> = FROZEN.iter().map(|s| s.to_string()).collect();

    for (retired, why) in RETIRED {
        assert!(
            !found.contains(*retired),
            "`{retired}` is back on the wire. It was removed on evidence, not taste:              {why}. This is a regression, not a list that needs updating."
        );
    }

    let added: Vec<_> = found.difference(&frozen).collect();
    let removed: Vec<_> = frozen.difference(&found).collect();
    if added.is_empty() && removed.is_empty() {
        return;
    }

    let paste = found
        .iter()
        .map(|c| format!("    \"{c}\","))
        .collect::<Vec<_>>()
        .join("\n");
    panic!(
        "the status-code vocabulary moved.

  NEW: {added:?}
  GONE: {removed:?}

         For each NEW spelling, find its home in a specification BEFORE adding it here —          core §3.3's enumerations for a core condition, or the raising extension's own          code table. If it has no home, it is non-conformant (§3.3's Default-code force)          and the fix is the status's default code, not this list. For each GONE spelling,          say in the commit message which refusal path changed.

         Paste-ready replacement for FROZEN:
{paste}
"
    );
}

// ===========================================================================
// The code SLOT, per extension (companion DRAFT 14 item 47)
// ===========================================================================

/// Core §3.3's rows a domain handler can reach: the 400 default and the
/// more-specific 400s a handler's own resource and params checks raise, the
/// two 403 codes (§6.6 item 2), the 404/501 handler-resolution rows, and the
/// 500 rows.
const CORE_SLOT: &[&str] = &[
    "invalid_request",
    "invalid_params",
    "invalid_path",
    "path_required",
    "ambiguous_resource",
    "malformed_resource",
    "capability_denied",
    "permission_denied",
    "handler_not_found",
    "unsupported_operation",
    "internal_error",
    "storage_error",
];

/// Every code `extensions/{crate_dir}/src` emits outside its tests — the
/// consts table is the whole tree's, since a site may name another crate's.
fn slot_of(crate_dir: &str) -> (BTreeSet<String>, usize) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut all = Vec::new();
    for dir in ["core", "extensions", "cmd", "bindings"] {
        collect_rs(&root.join(dir), &mut all);
    }
    let read = |ps: &[PathBuf]| -> Vec<String> {
        ps.iter()
            .map(|p| std::fs::read_to_string(p).unwrap_or_default())
            .collect()
    };
    let consts = code_consts(&read(&all));
    let mut own = Vec::new();
    collect_rs(
        &root.join("extensions").join(crate_dir).join("src"),
        &mut own,
    );
    own.retain(|p| p.file_name().is_some_and(|n| n != "tests.rs"));
    assert!(
        !own.is_empty(),
        "no sources under extensions/{crate_dir}/src — the slot scan is blind"
    );
    codes_at_sites(&read(&own), &consts)
}

fn assert_slot(crate_dir: &str, table: &[&str], held: &[(&str, &str)], floor: usize) {
    let (found, sites) = slot_of(crate_dir);
    assert!(
        sites >= floor,
        "{crate_dir}: the slot scan matched only {sites} sites (floor {floor}) — a scanner \
         that finds nothing reports clean"
    );
    let allowed: BTreeSet<&str> = CORE_SLOT
        .iter()
        .chain(table)
        .copied()
        .chain(held.iter().map(|(c, _)| *c))
        .collect();
    let outside: Vec<_> = found
        .iter()
        .filter(|c| !allowed.contains(c.as_str()))
        .collect();
    assert!(
        outside.is_empty(),
        "{crate_dir} emits {outside:?}, in neither its specification's code table nor core \
         §3.3's rows. Core §3.3's default-code force (companion DRAFT 14 item 47): an \
         undefined spelling falls back to its status's default."
    );
}

/// ⛔ **QUORUM's slot is §6.6's table and core's rows** (items 38, 47).
#[test]
fn quorum_emits_only_its_code_slot() {
    assert_slot(
        "quorum",
        &[
            "quorum_chain_forked",
            "quorum_not_found",
            "quorum_resolver_unavailable",
        ],
        &[],
        20,
    );
}

/// ⛔ **IDENTITY's slot is its §6 table and core's rows** (item 47). Swept
/// 2026-11-04: twenty-one spellings defined nowhere fell back to their
/// status's default or to the table code naming the same condition.
#[test]
fn identity_emits_only_its_code_slot() {
    assert_slot(
        "identity",
        &[
            "invalid_mode_for_function",
            "invalid_target_mode",
            "not_publishable_kind",
            "binding_controller_not_live",
            "binding_cert_wrong_kind",
            "binding_missing_agent_cert",
            "binding_missing_handle_cert",
            "scope_exceeds_authority",
            "attestation_not_found",
            "binding_cert_not_found",
            // Companion DRAFT 15 item 52: a statement that does not verify,
            // in create/supersede/revoke/process_attestation, §9.4 and item 55.
            "attestation_not_verified",
            // Item 53: `configure` naming a `trusts_quorum` this peer does not
            // hold. HELD here as a routed divergence (A-R35-1, go `-11-03-h`
            // (d)) until arch ruled it into IDENTITY's table.
            "quorum_not_found",
            // Repair set §7.6, ruled 2026-11-09 (cut D D-4): a caller's
            // `configure` whose record would be born dead — core §6.2 rule
            // 2's code, and §6.5 gains the row.
            "capability_expired",
        ],
        &[],
        40,
    );
}

//! Capability tokens, grants, pattern matching, scope checking.
//!
//! Implements the 4D grant model from Entity Core Protocol v7.9 §3.6, §5.4:
//! - handlers (path-scope): which handlers can be called
//! - resources (path-scope): which data paths can be accessed
//! - operations (id-scope): which operations are authorized
//! - peers (id-scope, optional): which peers the grant applies to
//!
//! Pattern matching follows §5.4: `*` matches everything, `prefix/*` matches
//! subtrees, `/*/pattern` is a peer wildcard. All paths are absolute after
//! canonicalization (leading `/`).

/// S-8's single validity predicate — see [`validity`].
pub mod validity;
pub use validity::{
    capability_validity, child_ttl_ms, link_is_future_dated, seam, wall_clock_ms, Clocks, Validity,
    RECOMMENDED_SKEW_MS, S_MAX_MS, W_DEFAULT_MS,
};

/// ⚠ **No longer the handshake's lifetime.** Landed §4.4 (0.8.3.26) gives a
/// handshake mint its policy entry's `ttl_ms`, `default` included, and none for
/// what the floor alone grants; this seat's handshake reads no default since go
/// R-30q-1. Kept because it is public. What follows is the history of the value.
///
/// Was: **the lifetime of every capability the handshake or `connect:renew`
/// mints** (S-7 rev 9: *"Every capability the handshake or `connect:renew`
/// mints carries `expires_at` [MUST]. Its value is local policy"*).
///
/// ⭐ **This constant is what replaced the quota.** Revisions 4 to 8 bounded the
/// revocation store by counting records per party; rev 9 bounds it by lifetime —
/// *"then every record any identity can cause with what the floor or `default`
/// grants it expires, and the store is bounded by the rate the peer admits times
/// the lifetimes it issues."*
///
/// 24 hours, matching `entity-core-go`'s `DefaultHandshakeTokenTTL`: a session is
/// replaced by a fresh exchange within 24 h (P-5), and a live holder renews on
/// its session (S-6). **Local policy, so the value is the operator's** — it is a
/// constant here because this seat exposes no knob for it yet.
///
/// ⚠ **`connect:renew` is unbuilt at this seat**, so re-handshaking is the only
/// renewal: a holder that reconnects is handed a token with more than half its
/// lifetime left or a fresh one (below), and a holder that never reconnects
/// loses its authority at the TTL. Named in the packet rather than papered over
/// with an infinite TTL.
pub const HANDSHAKE_TOKEN_TTL_MS: u64 = 24 * 60 * 60 * 1000;

use entity_hash::Hash;
use thiserror::Error;

mod mint;
pub use mint::{mint_reattenuated, MintError};

/// Policy-table fallback segment (V7.62 §6.2 closeout F8 — was `*` in
/// v7.62; renamed to the literal `default` to remove the glyph collision
/// with `*`-as-glob everywhere else in V7). Lives in `core/capability`
/// (not the optional handler crate) so the §4.4 connection-time policy
/// reader in `core/peer` can share the same constant without taking on a
/// feature-gated dependency.
pub const POLICY_FALLBACK_SEGMENT: &str = "default";

// ---------------------------------------------------------------------------
// Scope types (§3.6)
// ---------------------------------------------------------------------------

/// Path-based scope for handlers and resources.
///
/// `include` patterns define what's allowed, `exclude` patterns carve out exceptions.
/// Pattern syntax: `*` = all, `prefix/*` = subtree, `*/rest` = any peer.
#[derive(Debug, Clone, PartialEq)]
pub struct PathScope {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl PathScope {
    pub fn new(include: Vec<String>) -> Self {
        Self {
            include,
            exclude: Vec::new(),
        }
    }

    pub fn with_exclude(include: Vec<String>, exclude: Vec<String>) -> Self {
        Self { include, exclude }
    }

    /// Wildcard scope matching everything.
    pub fn all() -> Self {
        Self::new(vec!["*".into()])
    }

    /// Empty scope matching nothing (valid for resource-less handlers).
    pub fn none() -> Self {
        Self::new(vec![])
    }
}

/// Identifier-based scope for operations and peers.
///
/// Unlike `PathScope`, id-scope patterns match the raw value as a **literal
/// string** (§5.2) — no §5.4 path canonicalization. Exactly two wildcards:
/// bare `*` (any) and a trailing `/*` (literal segment-prefix).
#[derive(Debug, Clone, PartialEq)]
pub struct IdScope {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl IdScope {
    pub fn new(include: Vec<String>) -> Self {
        Self {
            include,
            exclude: Vec::new(),
        }
    }

    pub fn with_exclude(include: Vec<String>, exclude: Vec<String>) -> Self {
        Self { include, exclude }
    }

    pub fn all() -> Self {
        Self::new(vec!["*".into()])
    }
}

/// A single grant entry covering all four dimensions (§3.6).
///
/// All four dimensions must match simultaneously within the same grant entry
/// for authorization to succeed.
#[derive(Debug, Clone, PartialEq)]
pub struct GrantEntry {
    /// §5.2's `grant_readable` `[MUST]` (0.8.3.24) — `false` means **this grant
    /// satisfies nothing, in any dimension and either position**, and it is
    /// never re-encoded.
    ///
    /// ⛔ **A flag and not a decode error, because rejecting the token voids a
    /// readable SIBLING.** 0.8.3.24 makes attenuation **per grant pair** (§5.6,
    /// keystone G-5): a readable parent grant may still cover the child even
    /// when an ill-typed sibling sits beside it in the same token. The obvious
    /// shape — `decode_grant_entry` returning `Err` on an unreadable dimension,
    /// which is what this tree did until `0.8.3.24` — is fail-closed but *too*
    /// closed, and it also answered the wrong code: a `CapabilityError` on the
    /// authority path surfaces as `400 verification_failed`, which §3.3 forbids
    /// there. An unreadable grant is a grant that **grants nothing**, so the
    /// refusal is `403 capability_denied` and it is reached by the ordinary
    /// no-grant-matched fallthrough.
    ///
    /// ⚠ **Every value this tree constructs is readable by construction** — the
    /// field is `true` at every literal — so the only producer of `false` is
    /// [`decode_grant_entry`], reading bytes somebody else signed. It is a bare
    /// `bool` rather than an `Option<Unreadable>` for the same reason
    /// [`NEVER_MATCH`] is a sentinel: the value has to survive *in the grant
    /// list* so the per-pair rule can still see its neighbours.
    pub readable: bool,
    pub handlers: PathScope,
    pub resources: PathScope,
    pub operations: IdScope,
    /// When None, defaults to `{include: [local_peer_id]}` — local peer only.
    pub peers: Option<IdScope>,
    /// Domain-specific narrowing fields (map_of: primitive/any).
    /// Each key is a named restriction. Absent = unconstrained.
    /// During delegation: child MUST retain all parent constraint keys (§5.6).
    pub constraints: Option<std::collections::BTreeMap<String, ciborium::Value>>,
    /// Domain-specific expanding fields (map_of: primitive/any).
    /// Each key is a named privilege. Absent = most restricted.
    /// During delegation: child MUST NOT add keys parent doesn't have (§5.6).
    pub allowances: Option<std::collections::BTreeMap<String, ciborium::Value>>,
}

/// Default connection grants per §4.4.
///
/// Three grants:
/// 1. Tree handler: read type definitions and handler manifests.
/// 2. Capability handler: request capabilities (V7 §6.2).
/// 3. Network handler: `observe-address` only — `EXTENSION-NETWORK` §6.7.4's
///    `system/capability/network-reflect`, which that section makes a **broad
///    default grant** on the reasoning that reflection is a mirror: it returns
///    the caller's own transport source and leaks nothing the caller did not
///    reveal by connecting. Deliberately *only* `observe-address` — §6.7.2's
///    `check-reachability` is the restricted one (`network-dialback`), because
///    it causes this peer to **emit traffic at an address**, and a broad grant
///    there would make every peer a DDoS reflector.
///
/// > **Found by the cross-impl matrix, not by review.** Rust shipped the
/// > §6.7.1 responder reachable only to a caller that already held a
/// > `system/network` grant, so Go's client got a 403 where the spec says it
/// > should get a mapping. Neither impl's own suite could see it: Go's client
/// > only ever met Go's responder, whose defaults already covered it, and
/// > Rust had a client and a responder that never spoke to each other.
///
/// Both targets are registered as bootstrap handlers when the matching
/// feature flag is on (default). Per RULING-CAPABILITY-HANDLER-
/// ADVERTISEMENT, an advertised grant SHALL only reference
/// handlers registered on this peer — keep these in sync with the
/// `capability-handler` and `handlers` feature gates in core/peer.
pub fn default_connection_grants() -> Vec<GrantEntry> {
    vec![
        GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec!["system/type/*".into(), "system/handler/*".into()]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        },
        GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/capability".into()]),
            resources: PathScope::new(vec![]),
            operations: IdScope::new(vec!["request".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        },
        GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/network".into()]),
            // No resource scope: reflection addresses no tree resource, and
            // attaching one reads as "not granted" rather than as the mistake
            // it is.
            resources: PathScope::new(vec![]),
            operations: IdScope::new(vec!["observe-address".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        },
    ]
}

/// Wide-open connection grants for debugging/testing.
///
/// Single grant covering all handlers, all resources, all operations,
/// across any peer namespace. **Never use in production** — bypasses all
/// authorization scoping.
///
/// R-5 (CROSS-IMPL-ACME-RUST): resource patterns use the
/// cross-namespace peer-wildcard form `/*/*` rather than bare `*` so
/// the grant covers paths under any peer namespace within the local
/// tree. The bare `*` resource canonicalizes to `/{local_peer_id}/*`
/// per `canonicalize`, which would reject writes to `/{X}/...` where
/// X is e.g. an ephemeral peer's signature-path namespace per V7 §6.5
/// invariant-pointer semantics. The peer-scope stays `*` (any local-side
/// `target_peer` value satisfies via `IdScope`).
pub fn debug_open_grants() -> Vec<GrantEntry> {
    use std::collections::BTreeMap;

    // Query-specific grant with content_store access + wildcard type_scope
    let type_scope = vec![(
        ciborium::Value::Text("include".into()),
        ciborium::Value::Array(vec![ciborium::Value::Text("*".into())]),
    )];
    let mut constraints = BTreeMap::new();
    constraints.insert("type_scope".to_string(), ciborium::Value::Map(type_scope));
    let mut allowances = BTreeMap::new();
    allowances.insert(
        "scope".to_string(),
        ciborium::Value::Text("content_store".into()),
    );

    vec![
        // Query grant with content_store scope + wildcard type_scope
        GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/query".into()]),
            resources: PathScope::new(vec!["/*/*".into()]),
            operations: IdScope::new(vec!["find".into(), "count".into()]),
            peers: None,
            constraints: Some(constraints),
            allowances: Some(allowances),
        },
        // General wildcard grant — resources are cross-namespace.
        GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["*".into()]),
            resources: PathScope::new(vec!["/*/*".into()]),
            operations: IdScope::new(vec!["*".into()]),
            peers: Some(IdScope::new(vec!["*".into()])),
            constraints: None,
            allowances: None,
        },
    ]
}

/// Tree-binding storage path for a multi-sig root capability
/// (PROPOSAL-MULTISIG-CORE-PRIMITIVE M12).
///
/// Multi-sig root caps are stored at
/// `system/capability/grants/multi-sig-root/{cap_hash}`. `is_revoked` checks
/// the tree binding here; removing it revokes the cap.
///
/// `cap_hash` is rendered in the protocol's display form (`ecfv1-sha256:…`,
/// V7 §1.2). The path is bare (peer-relative); callers qualify with the
/// peer ID before tree access (peer-qualified paths convention).
pub fn capability_path_for_multisig_root(cap_hash: &Hash) -> String {
    format!("system/capability/grants/multi-sig-root/{}", cap_hash)
}

/// Principal-level owner-authority scope for a peer over its own namespace
/// `/{peer_id}/*` (F27 §6.9a peer-authority-bootstrap).
///
/// All handlers, all operations, all peers — resources scoped to the peer's
/// own namespace. This is the **principal-level** owner capability the
/// key-holder receives when authenticating as the peer's own identity over
/// the wire. It is distinct from the **handler-level** per-handler
/// self-grants ([`wildcard_handler_grant`] / `internal_scope`) that cover
/// peer-internal dispatch (§6.9a.4 coexistence — both are seeded at
/// peer-init; neither subsumes the other).
pub fn owner_self_grant(peer_id: &str) -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::all(),
        resources: PathScope::new(vec![format!("/{}/*", peer_id)]),
        operations: IdScope::all(),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    }]
}

/// Wildcard handler grant scope: all handlers, all operations, all peers, and
/// all resources **in the local peer's own namespace** — the bare `*` resource
/// canonicalizes to `/{local}/*` (see [`check_resource_scope`] / `canonicalize`).
///
/// **This is the own-namespace form.** For the §6.9 per-handler self-grant the
/// peer seeds at init, use [`unrestricted_handler_scope`] instead: that one is
/// the ceiling for a handler's in-process sub-dispatches (§5.2 D1), and a peer's
/// own store legitimately holds foreign-namespace subtrees (V7 §1.4 Category A),
/// so confining it to `/{local}/*` forbids the peer's own engine from writing
/// its own mirrors. Kept as-is for the call sites that *want* own-namespace
/// confinement (the SDK owner self-cap builds on it and adds an explicit
/// cross-namespace read grant on top).
pub fn wildcard_handler_grant() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::all(),
        resources: PathScope::all(),
        operations: IdScope::all(),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    }]
}

/// ⛔ **THE WHOLE LOCAL SPACE — and this is NO LONGER A DEFAULT `[MUST]`**
/// (revision 14's S-15 deleted the default self-grant and its three rationale
/// paragraphs).
///
/// All handlers, all operations, **all resources across every namespace**
/// (`/*/*`), and `peers` **absent** — which is not `*`.
///
/// ⚠ **It was `default_handler_self_grant` and it was what a handler declaring
/// nothing received.** Revision 14: *"Every handler, the peer's built-ins
/// included, receives exactly the scope it declares; a handler that declares
/// none is the landed pure-functional handler, and its serve bound admits
/// nothing. … **A grant no one asked for is fail-open**, and S-13 made the rest
/// of this proposal fail-closed."* The function survives the rename because two
/// kinds of caller legitimately want this shape; **nothing is defaulted to it.**
///
/// ⭐ **Caller 1: `system/continuation`, which genuinely needs the whole
/// space** — and that is landed §5.2 E1's doing, not a shortcut. E1 (`0.8.2.19`)
/// gates dimensions 1–3 of every **outbound** sub-dispatch on the executing
/// handler's own grant, and a continuation dispatches whatever its installer
/// authorized. So under revision 14 the continuation handler must declare
/// handlers `*`, operations `*`, resources `/*/*`, or **no cross-peer
/// continuation can run at all**. go hit this as `rexec_delivered` and declares
/// the same thing with the reason in its manifest (`-10-12-a` §4.1); arch has
/// not ruled it, and it is the one legitimate whole-space declaration either
/// seat has.
///
/// ⭐ **Caller 2: a test fixture that wants the SERVE BOUND out of the way**, so
/// a row measures the principal half of §6.8 row 1 rather than the ceiling. A
/// fixture measuring the ceiling passes a narrower bound.
///
/// **Why `resources` spans namespaces while `peers` does not.** The two
/// dimensions are orthogonal and bound different things (§6.3). A peer's store
/// is one local address space keyed by peer id (§1.4), so `/{them}/…` names a
/// **local** region holding their cached or mirrored data; writing there is a
/// local write, not a remote reach. The network bound is carried entirely by
/// `peers`, which is absent here and therefore defaults to
/// `{include: [local_peer_id]}` — **and is still checked** (§5.2 Dimension 4).
/// A handler on this scope consequently cannot dispatch at a foreign peer,
/// which is the escalation that matters, while it can still write the mirrors
/// its own store legitimately holds. §6.2 named `peers: ["*"]` here as
/// *"specifically wrong"* and that paragraph is deleted with the rest, but the
/// reasoning was right and the field stays absent.
///
/// ⚠ **The bare `*` form would be WRONG here**: it canonicalizes to
/// `/{local}/*` and excludes exactly the foreign-namespace paths a peer's own
/// store legitimately holds (V7 §1.4 Category A — a cached foreign content
/// site, a `follow` mirror at `/{them}/app/...`). Under the bare-`*` form
/// `follow(Continuation)`'s standing leg 403'd at its `system/tree:merge` step.
pub fn unrestricted_handler_scope() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::all(),
        // R-5 form — see `debug_open_grants`. Bare `*` would canonicalize to
        // `/{local}/*` and exclude the foreign-namespace paths this peer's own
        // store holds.
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::all(),
        // ABSENT, not `*` — §6.2. Absent defaults to `{include: [local_peer_id]}`
        // and is still checked; `*` would authorize dispatch at foreign peers'
        // handlers. See the doc comment above before widening this.
        peers: None,
        constraints: None,
        allowances: None,
    }]
}

/// ⛔ **A SERVE BOUND for a handler that authorizes a path its CALLER named**
/// (§6.3 `serve_bound`; revision 14's S-15 and §5's §6.8 edit).
///
/// `handlers` is the **frame** the handler passes to `check_caller_path` — the
/// handler that owns the operation, which for a tree read reached through
/// `query`, `history`, `subscription` or `compute` is `system/tree` and not the
/// reaching handler's own pattern (§6.3, `0.8.2.23`). ⚠ **Getting that wrong
/// produces a bound that refuses every access while reading as if it were
/// about resources.**
///
/// `resources` is `/*/*` because a serve bound is a **ceiling on what the
/// handler may serve, not a grant of anything**: the caller's own capability is
/// the other half of row 1 and is what actually narrows the access. A ceiling
/// narrower than `/*/*` here would forbid serving the foreign-namespace paths a
/// peer's own store legitimately holds (V7 §1.4 Category A).
///
/// ⭐ **THIS IS THE FUNCTION TO REACH FOR, NOT [`unrestricted_handler_scope`]**,
/// and the distinction is the trap keystone caught two of its five builders in:
/// giving `system/tree` a `/*/*` **own grant** re-creates the whole-store grant
/// under a declared name. *"The tree needs a serve bound, not authority."* A
/// serve bound is read by `check_caller_path` and authorizes nothing on its own;
/// an own grant is the authority for a sub-dispatch.
pub fn serve_bound_scope(handlers: &[&str], operations: &[&str]) -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(handlers.iter().map(|h| (*h).to_string()).collect()),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::new(operations.iter().map(|o| (*o).to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: None,
    }]
}

/// The one grant a result `deliver_token` carries for a delivery to
/// `deliver_to_uri` with `receive` — [`deliver_token_grant_for`] with INBOX
/// §5.1's operation.
pub fn deliver_token_grant(deliver_to_uri: &str) -> GrantEntry {
    deliver_token_grant_for(deliver_to_uri, "receive")
}

/// The handler a `deliver_to` names: `deliver_to.uri` is an inbox (INBOX §4.5),
/// and the inbox is one handler, `system/inbox`, at every depth under it.
pub const DELIVER_TOKEN_HANDLER: &str = "system/inbox";

/// The one grant a result `deliver_token` carries (CONTINUATION §3.6a, INBOX
/// §5.1). **One function** so that what CONTINUATION install bounds against the
/// installer's presented capability (§3.6a v1.27) is exactly what the dispatch
/// later mints.
///
/// ⛔ **Exactly one handler, one path and one operation** (§3.6a `[MUST]`; arch
/// `ROUTING-2026-11-07-b` Q4): `handler_of(deliver_to.uri)`, `deliver_to.uri` as
/// an absolute path, and `deliver_to.operation`. This grant named two handlers
/// (`system/inbox` and `system/inbox/*`), always `receive`, and the URI spelled
/// `entity://…`. The second handler existed only because our host matched the
/// handlers dimension against the request PATH rather than the resolved
/// handler pattern §5.2 names; the host is fixed, and the token is the MUST.
pub fn deliver_token_grant_for(deliver_to_uri: &str, deliver_to_operation: &str) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![DELIVER_TOKEN_HANDLER.to_string()]),
        operations: IdScope::new(vec![deliver_to_operation.to_string()]),
        resources: PathScope::new(vec![deliver_to_path(deliver_to_uri)]),
        // **ABSENT, not `["*"]`** (§1.4 / `0.8.2.19` phase 1). This token is
        // the credential a recipient arms a delivering engine with, and its
        // whole job is to relax **Dimension 4** of that engine's handler
        // grant. A wildcard `peers` makes the dimension it exists to satisfy
        // vacuous. Absent defaults to the granter's own peer, which is where
        // the delivery is going.
        peers: None,
        constraints: None,
        allowances: None,
    }
}

/// ⛔ **A `deliver_to` whose path or operation carries a `*` names a PATTERN**,
/// so the token [`deliver_token_grant_for`] would build for it is a standing
/// grant over an inbox subtree, where CONTINUATION §3.6a `[MUST]` gives one
/// path and one operation (go `-11-09-a` §4, G-09a-1; py found it at B-9).
/// **One predicate, two callers:** install refuses it (`403
/// scope_exceeds_authority`) and the result mint refuses it.
pub fn deliver_to_names_a_pattern(deliver_to_uri: &str, deliver_to_operation: &str) -> bool {
    deliver_to_uri.contains('*') || deliver_to_operation.contains('*')
}

/// `deliver_to.uri` as the one path a deliver token names: an
/// `entity://{peer}/…` URI is the absolute path `/{peer}/…`; a path is itself.
fn deliver_to_path(uri: &str) -> String {
    match uri.strip_prefix("entity://") {
        Some(rest) => format!("/{}", rest),
        None => uri.to_string(),
    }
}

/// Resource target from an EXECUTE message (§3.2).
#[derive(Debug, Clone, PartialEq)]
pub struct ResourceTarget {
    pub targets: Vec<String>,
    pub exclude: Vec<String>,
}

/// Multi-signature granter (PROPOSAL-MULTISIG-CORE-PRIMITIVE §3.2 / M2).
///
/// `signers` are identity hashes (content hashes of `system/peer` entities,
/// V7 §1.5). `threshold` is K. The validity constraint is K ∈ [2, N], N ≥ 2,
/// no duplicate signers (M3); enforced at chain-walk entry by `validate`.
///
/// Encoded on the wire as a CBOR map with `signers` (array of bstr) and
/// `threshold` (uint). Distinguished from a single-sig granter (CBOR bstr) by
/// CBOR major type — no tag is emitted (M8).
#[derive(Debug, Clone, PartialEq)]
pub struct MultiGranter {
    pub signers: Vec<Hash>,
    pub threshold: u64,
    /// ⛔ **The one peer at which this root is valid `[MUST]`** — required,
    /// and a member of `signers` (§3.6, §5.5 M6; S-7 rev 4).
    ///
    /// **Why this field exists.** Landed §5.5 accepted a K-of-N root at
    /// **every** constituent that signed it. That contradicts the premise the
    /// whole of S-7 rests on — *one peer verifies a chain, and so the root peer
    /// is the only place a revocation needs to reach* — and it contradicts
    /// §5.5's own statement that each participant holds its own capability
    /// rooted at its own peer. A group that wants authority at several peers
    /// issues **one root for each**.
    ///
    /// ⚠ **`Option` rather than a bare field, and the reason is the wire, not
    /// convenience.** A required member is normally a non-`Option` field so the
    /// compiler is the gate (`hello.timestamp`'s lesson). Here the decoder must
    /// be able to *represent* an arriving root with no `audience` in order to
    /// **refuse** it — that refusal is the live exposure
    /// (`multisig.audience_absent_rejected`: a root with no `audience` was
    /// admitted `200`). So the `None` state exists only between decode and
    /// refusal, and [`Self::validate`] is where it dies. **Nothing downstream
    /// may read `None` as "valid anywhere"**, which is exactly what landed
    /// §5.5 did.
    ///
    /// ⛔ **A `system/hash`, not a peer-id (rev 6 #13 — our own A-4).** It is
    /// the content hash of the audience peer's `system/peer` entity. Rev 4
    /// typed it `system/peer-id`, and that put the *"MUST be a member of
    /// `signers`"* check somewhere it could not run: `signers` are hashes, so
    /// the comparison needed each signer's **public key** to derive a peer-id,
    /// and **a listed signer that has not signed supplies none**. As a hash it
    /// is a byte compare — so it moves into [`Self::validate`], and M6 becomes
    /// *"`audience` equals the content hash of the local peer's `system/peer`"*.
    ///
    /// ⚠ **`None` ALSO means "this is a held group definition"** (rev 6 #2):
    /// the group bound at `system/capability/multi-granters/{hex}` is this type
    /// as `{signers, threshold}` with no `audience`. The two readings of `None`
    /// are kept apart by *which predicate runs* — [`Self::validate`] for a root
    /// (refuses `None`), [`Self::validate_group`] for a group (requires it).
    pub audience: Option<Hash>,
}

impl MultiGranter {
    /// Validate M3 constraints **and rev 4's `audience`**. Called at
    /// MUST-level chain-walk entry.
    ///
    /// - N (signers count) ≥ 2 (use single-sig form for N=1)
    /// - K (threshold) ∈ [2, N] (K=0 invalid, K=1 invalid, K>N invalid)
    /// - No duplicate signers
    /// - `audience` present (S-7 rev 4)
    ///
    /// ⭐ **Membership of `audience` in `signers` IS checked here now (rev 6),
    /// and that is the whole point of retyping the field.** While `audience`
    /// was a peer-id the comparison needed each signer's identity **entity** to
    /// derive a peer-id from, so it could only run at §5.5 M6 — and it could
    /// not run there either for a listed signer that had not signed, which
    /// supplies no key. As a `system/hash` it is a byte compare over data this
    /// struct already holds, so it belongs at the structural predicate and runs
    /// for every root, signed or not.
    ///
    /// M6's *other* half — *"`audience` is the content hash of **the local
    /// peer's** `system/peer`"* — stays at `verify_capability_chain`: it is the
    /// only half that depends on who is verifying.
    pub fn validate(&self) -> Result<(), CapabilityError> {
        // M3 first, so a root with a nonsense N/K still reports N/K — the
        // audience clauses below are about field semantics and are only
        // meaningful once the set is a set.
        self.validate_shape()?;
        // ⛔ **`audience` IS NO LONGER REQUIRED — revision 12 withdrew the
        // multi-granter `audience`** (*"the multi-granter `audience` (landed M6
        // stands)"*).
        //
        // ⚠ **"Landed M6 stands" does NOT mean the field stands, and reading it
        // that way cost three red rows.** Landed §5.5 M6 is *"the local peer
        // MUST be in `signers` AND MUST have signed"* — a rule about the signer
        // set. The proposal's addition was a **required `audience` field**
        // naming the one peer at which the root is valid, and that is what
        // went. go's `multisig.valid_2of3_peer_signed_accepted` builds a valid
        // 2-of-3 root with **no `audience`** and expects it admitted; requiring
        // one refused it, and took
        // `local_listed_not_signed_rejected` and
        // `multisig_root_forged_local_signature_binds_nothing` down with it,
        // because both use that root as their positive control.
        //
        // ⭐ **Three rows, one cause, and two of them reported it honestly:**
        // *"positive control not admitted, so the arm cannot discriminate."*
        // A row that says it cannot tell is worth more than one that says FAIL.
        //
        // `audience` stays on the struct and is still **validated when
        // present** (below): it is a landed optional field, and a root that
        // names a non-signer is still malformed. What is gone is the
        // requirement that it be there at all.
        if let Some(audience) = self.audience.as_ref() {
            if !self.signers.contains(audience) {
                return Err(CapabilityError::Invalid(
                    "multi-granter `audience` is present and is not a member of `signers` \
                     (§3.6). A coordinator that could name a non-signer as the audience \
                     would make the root valid at a peer the group never chose"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    /// ⛔ **The HELD GROUP's predicate (S-7 / S-11 rev 6, and rev 7's
    /// re-check).** A `system/capability/multi-granter` bound at
    /// `system/capability/multi-granters/{hex(h)}` is a group only when
    ///
    /// - `audience` is **absent** — a group is `{signers, threshold}`; it is
    ///   roots that name an audience, and one group serves many roots;
    /// - `signers` are **sorted bytewise ascending and distinct**, so the hash
    ///   a root computes from its own `signers` is the only hash that finds it;
    /// - M3 holds (N ≥ 2, K ∈ [2, N]).
    ///
    /// The path check — *"its content hash is `h`"* — is the caller's, because
    /// only the caller holds the path. [`multi_granter_group_hash`] is the
    /// other side of it.
    ///
    /// ⚠ **`audience` absent is REQUIRED rather than merely tolerated.** A
    /// bound entity carrying one is a root someone stored under a group path,
    /// and admitting it would let a root vouch for its own group — which is
    /// precisely the unbounded durable write rev 6 closed.
    pub fn validate_group(&self) -> Result<(), CapabilityError> {
        self.validate_shape()?;
        if self.audience.is_some() {
            return Err(CapabilityError::Invalid(
                "a held group definition is `{signers, threshold}` with no `audience` \
                 (S-7 rev 6) — an entity carrying one is a root, and a root may not \
                 vouch for its own group"
                    .into(),
            ));
        }
        for pair in self.signers.windows(2) {
            if pair[0].to_bytes() >= pair[1].to_bytes() {
                return Err(CapabilityError::Invalid(
                    "a held group's `signers` MUST be sorted bytewise ascending and \
                     distinct (S-7 rev 6) — a root finds its group by hashing its own \
                     sorted set, so any other order is unreachable and any duplicate \
                     makes two hashes for one group"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    /// M3's structural constraints, shared by a root and a held group.
    fn validate_shape(&self) -> Result<(), CapabilityError> {
        let n = self.signers.len();
        if n < 2 {
            return Err(CapabilityError::Invalid(format!(
                "multi-granter must have N ≥ 2 signers, got {}",
                n
            )));
        }
        if self.threshold < 2 {
            return Err(CapabilityError::Invalid(format!(
                "multi-granter threshold K must be ≥ 2, got {}",
                self.threshold
            )));
        }
        if self.threshold > n as u64 {
            return Err(CapabilityError::Invalid(format!(
                "multi-granter threshold K ({}) exceeds N ({})",
                self.threshold, n
            )));
        }
        // Duplicate detection — small N (recommended ≤ 32, M9), O(n²) is fine.
        for i in 0..self.signers.len() {
            for j in (i + 1)..self.signers.len() {
                if self.signers[i] == self.signers[j] {
                    return Err(CapabilityError::Invalid(
                        "multi-granter contains duplicate signers".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Polymorphic granter (PROPOSAL-MULTISIG-CORE-PRIMITIVE §3.1 / M1).
///
/// Either a single identity hash (single-sig, identical to today's behavior)
/// or a multi-sig granter (K-of-N). Multi-sig is restricted to root caps
/// (`parent: None`) by validity constraint M3.
#[derive(Debug, Clone, PartialEq)]
pub enum Granter {
    Single(Hash),
    Multi(MultiGranter),
}

impl Granter {
    /// Construct a single-sig granter from a hash.
    pub fn single(hash: Hash) -> Self {
        Granter::Single(hash)
    }

    /// Construct a multi-sig granter from a `MultiGranter` value.
    pub fn multi(multi: MultiGranter) -> Self {
        Granter::Multi(multi)
    }

    /// If single-sig, return the granter hash; otherwise None.
    pub fn as_single(&self) -> Option<&Hash> {
        match self {
            Granter::Single(h) => Some(h),
            Granter::Multi(_) => None,
        }
    }

    /// If multi-sig, return the multi-granter value; otherwise None.
    pub fn as_multi(&self) -> Option<&MultiGranter> {
        match self {
            Granter::Multi(m) => Some(m),
            Granter::Single(_) => None,
        }
    }

    pub fn is_multi(&self) -> bool {
        matches!(self, Granter::Multi(_))
    }
}

impl From<Hash> for Granter {
    fn from(h: Hash) -> Self {
        Granter::Single(h)
    }
}

/// ⛔ **-K §3.6's `nonce`: what makes a token this peer mints at runtime its
/// own token** (post-`0.8.3.33` -K Amendments 2–4).
///
/// > *"every token the peer mints at runtime, a root or a child it delegates
/// > itself, carries a `nonce` of 16 bytes from a cryptographically secure
/// > random source `[MUST]`"* — *"The minter chooses the nonce, never the
/// > request `[MUST]`"*.
///
/// A token is the hash of its fields, so without it two mints with equal
/// fields are ONE token with one record and one marker: a post-restart re-mint
/// reproduces a revoked root's bytes (keystone F280), and a drop meant for one
/// holder ends the other's. **Read by no one** — nothing verifies it and no
/// authority depends on it. Configured authority the peer re-issues at every
/// start MAY omit it (Amendment 3), and then a revoked one stays revoked for
/// as long as its marker is kept.
///
/// ⚠ **Never taken from a request.** The only constructors are [`Self::fresh`]
/// (a mint) and [`Self::from_wire`] (the decoder reproducing bytes that already
/// exist). ⚠ **A term comparison ignores it** — two grants with the same terms
/// and different nonces are the same terms, different tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nonce(Vec<u8>);

impl Nonce {
    /// The length a minter draws (-K §3.4: *"16 bytes"*).
    pub const LEN: usize = 16;

    /// A fresh nonce: [`Self::LEN`] bytes from the OS CSPRNG
    /// ([`entity_crypto::random_bytes`]). Every runtime mint site calls this;
    /// `core/handler/tests/mint_site_authority.rs` holds the list.
    pub fn fresh() -> Self {
        Self(entity_crypto::random_bytes::<{ Nonce::LEN }>().to_vec())
    }

    /// The bytes a decoded token carries, kept as they are, whatever their
    /// length: the token's hash is over them, and *read by no one* leaves a
    /// verifier nothing to judge.
    pub fn from_wire(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Capability token data (§3.6).
#[derive(Debug, Clone, PartialEq)]
pub struct CapabilityToken {
    pub grants: Vec<GrantEntry>,
    /// Polymorphic granter — single-sig (`Granter::Single`) or multi-sig
    /// (`Granter::Multi`) per PROPOSAL-MULTISIG-CORE-PRIMITIVE M1.
    /// Multi-sig requires `parent: None` (M3).
    pub granter: Granter,
    pub grantee: Hash,
    /// **§5.5's chain link, and nothing else** (B C-10, ruled 2026-10-15).
    pub parent: Option<Hash>,
    /// ⛔ **S-15 rule 3's link — the token that AUTHORIZED this mint, which is
    /// not a §5.5 chain link** (B C-10).
    ///
    /// `parent` carried both meanings until C-10 split them, and the two cannot
    /// share a field: a grant minted at a caller's `register` has the local peer
    /// as its `granter` and the caller as its parent's `grantee`, so §5.5
    /// linkage across it can never hold. Dispatch reads this field for validity
    /// and revocation only (`core/peer`'s `load_local_handler_grant`), and the
    /// policy entry `configure` writes carries the same field for the same
    /// reason.
    ///
    /// ⚠ **A token carrying it is never PRESENTED, and that is enforced at
    /// every link of a presented chain** (`verify_capability_chain_structure`,
    /// `403 capability_denied`). Without that refusal the rename fails *open*:
    /// before it, a stored grant presented as a `deliver_token` was chain-walked
    /// across `parent` and failed linkage, so the path failed closed; rename the
    /// field alone and the walker sees no link, the same grant verifies as a
    /// **root** token signed by this peer, and the registering token is never
    /// consulted.
    pub minted_under: Option<Hash>,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub not_before: Option<u64>,
    pub delegation_caveats: Option<DelegationCaveats>,
    /// -K §3.6's `nonce` ([`Nonce`]): `Some(Nonce::fresh())` on every token
    /// this peer mints at runtime, root or link; `None` only on configured
    /// authority re-issued at every start, a probe that is never signed, or a
    /// decoded token that carried none. Absent on the wire when `None`.
    pub nonce: Option<Nonce>,
}

/// Delegation caveats — flat struct, NOT an array (§5.7).
#[derive(Debug, Clone, PartialEq)]
pub struct DelegationCaveats {
    pub no_delegation: Option<bool>,
    pub max_delegation_depth: Option<u64>,
    pub max_delegation_ttl: Option<u64>,
    /// ⛔ **Keys inside `delegation_caveats` that this verifier does not
    /// understand — a key it does not know, a defined caveat whose value is
    /// not of its declared type, or a container that is not a map (F1,
    /// `-41-C`) — and a link carrying ANY of them is DENIED `[MUST]`**
    /// (S-13, post-`0.8.3.25`; §2.10, §5.7).
    ///
    /// §5.7 said *"Unknown fields in the `delegation_caveats` block follow
    /// standard open type rules (§2.10): preserved on forwarding, not enforced
    /// by peers that do not understand them."* **MUST-ignore is the right rule
    /// for extensibility and the wrong rule for restriction, where skipping is
    /// widening**: a delegator that writes a restriction the root verifier does
    /// not implement has issued a link *wider than it wrote*, the narrowing
    /// silently collapses at the verifier, and **no test at the issuer can see
    /// it**. Macaroons fail an unrecognized caveat, Biscuit fails a check that
    /// does not pass, X.509 rejects an unrecognized critical extension.
    ///
    /// ⚠ **The field exists because a typed decode is the fail-open.** This
    /// decoder's `_ => {}` arm dropped unknown keys on the floor, so the
    /// verifier could not have denied them if it wanted to — the information
    /// was gone before any check ran. go hit the same thing and said so:
    /// *"S-13 needs the raw map. A typed decode of `delegation_caveats` drops
    /// unknown keys silently, which is exactly the fail-open"* (`-06-g` §2.7).
    /// Keeping the names (rather than a bare `bool`) is what lets the refusal
    /// say which restriction it could not honour.
    pub unknown_keys: Vec<String>,
}

impl DelegationCaveats {
    /// S-13: does this block carry a restriction this verifier cannot enforce?
    pub fn has_unknown_restriction(&self) -> bool {
        !self.unknown_keys.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Pattern matching (§5.4)
// ---------------------------------------------------------------------------

/// The unmatchable canonical value (§5.4, 0.8.2.20).
///
/// A single-segment absolute path whose first segment cannot be a `peer_id`
/// — [`entity_entity::EntityUri::is_peer_id`] requires ≥ 46 Base58 characters
/// and `-` is outside the Base58 alphabet — so it is unreachable as a real
/// canonical path *by construction*, not by a prohibition somebody has to
/// remember. Star-free, plain ASCII, greppable.
///
/// **Why a sentinel and not `Option`.** Until 0.8.2.20 this module's
/// `canonicalize` returned `Option<String>` and every caller was obliged to
/// read `None` as deny. That is a stronger contract in Rust — the compiler
/// asks the question — and it was the right shape for as long as the rule was
/// *"a malformed pattern denies."* It is the wrong shape for
/// [`effective_targets`], whose defined behaviour is that a malformed target
/// **stays in the effective list** so the arity rule counts it and
/// `validate_absolute_path` refuses it (§5.2). `None` cannot be put in that
/// list; a value that matches nothing can. The sentinel is also the cohort's
/// wire-visible vocabulary, which an `Option` is not.
pub use entity_entity::NEVER_MATCH;

/// Canonicalize a path or pattern to absolute form. **Total** (§5.4,
/// 0.8.2.20): the return domain is *a canonical path or [`NEVER_MATCH`]*, and
/// there is no error channel.
///
/// It became total because every normative call site is a **matcher**, which
/// has nowhere to put an error — `matches_scope` ends in a `matches_pattern`
/// over two canonicalized operands, `is_covered_by` canonicalizes inside a
/// matcher argument. A declared failure mode that every caller structurally
/// discards is not a contract (R11). The diagnostic lives at admission (§6.5),
/// which has a caller to answer; see `connection.rs`'s `invalid_path` refusal.
///
/// ⛔ **ITS FIRST STEP IS `normalize` (§1.4) `[MUST]`** — post-`0.8.3.29`
/// D-15 ruling 1: *"§5.4, `canonicalize`'s first step is `path =
/// normalize(path)`. It stays total."* The scheme is resolved to the address it
/// names **before** any other arm runs, so the `entity://` spelling and the
/// absolute spelling of one address converge here and nowhere else.
///
/// ⚠ **The arm this replaces admitted `entity://{p}/x` and silently did NOT
/// admit `entity:///x`.** It was guarded on `!uri.peer_id.is_empty()`, so an
/// empty authority fell past it to the bare-path arm and came out
/// `/{local}/entity:///x` — a value that matches nothing, which is why the
/// input answered `403 capability_denied` instead of §6.5's `400 invalid_path`
/// (R-19-1). [`entity_entity::EntityUri::normalize`] is total and keeps the
/// authority, empty or not, so the degenerate form reaches §1.4's rules as
/// `//x` and is **refused by admission** rather than being quietly unmatchable.
///
/// Rules:
/// - `"entity://{peer}/{path}"` → `"/{peer}/{path}"` (address, not scheme)
/// - `starts_with("/")` → pass through (already absolute)
/// - `"*"` → `"/{local_peer_id}/*"` (peer-relative wildcard)
/// - `"./..."` / `"../..."` → [`NEVER_MATCH`] (reserved, §1.4)
/// - `"*/..."` → [`NEVER_MATCH`] (ambiguous — use `/*/...`)
/// - bare path → `"/{local_peer_id}/{path}"`
///
/// The three consumers of [`NEVER_MATCH`] are ruled by §5.4 and all three are
/// implemented here or next door: [`matches_pattern`] returns `false` for
/// either operand; [`entity_entity::EntityUri::validate_absolute_path`] errors
/// on it (its first segment is not a `peer_id`); and `core/store` refuses to
/// store or resolve it.
pub fn canonicalize(path: &str, local_peer_id: &str) -> String {
    // ── D-15 ruling 1: normalize FIRST, and it is the identity on every input
    // that does not start with `entity://` — so every arm below is unchanged
    // for every input that used to reach it.
    let normalized = entity_entity::EntityUri::normalize(path);
    let path = normalized.as_str();

    // Reserved directory-relative prefixes (§1.4).
    if path.starts_with("./") || path.starts_with("../") {
        return NEVER_MATCH.to_string();
    }
    // Ambiguous bare */rest — must use /*/rest. Matches nothing rather than
    // erroring (R11): a `*/`-leading pattern in a grant is admitted and
    // covers no path.
    if path.starts_with("*/") {
        return NEVER_MATCH.to_string();
    }
    // ⚠ **The `entity://` arm that used to sit here is GONE, folded into the
    // `normalize` above (D-15 ruling 1), and that is a narrowing of behaviour
    // by exactly one input.** It read the URI with `EntityUri::parse` and
    // returned only when `peer_id` was non-empty; `entity:///x` therefore
    // escaped it. The reason the arm existed at all is unchanged and still
    // holds: a cross-peer `deliver_uri`'s `entity://` form (the shape the spec
    // uses, so the shape a `deliver_token`'s `resources` scope carries) must
    // resolve to the address it names, or every cross-peer delivery `403`s.
    // *Cleaning* preserves the scheme (`EntityUri::clean_path`);
    // *canonicalizing* resolves it. Mirrors Go's `capability.Canonicalize`.

    // Already absolute — pass through
    if path.starts_with('/') {
        return path.to_string();
    }
    // Bare wildcard → local peer all paths
    if path == "*" {
        return format!("/{}/*", local_peer_id);
    }
    // Bare path — prepend / + local peer
    format!("/{}/{}", local_peer_id, path)
}

/// Check if a concrete path matches a pattern (§5.4).
///
/// Both `path` and `pattern` should already be canonicalized (absolute).
///
/// Pattern types:
/// - `*` — matches everything (recursive case from `/*/*` decomposition)
/// - `prefix/*` — subtree match (path starts with prefix)
/// - `/*/rest` — peer wildcard (any peer, match rest)
/// - anything else — exact match
pub fn matches_pattern(path: &str, pattern: &str) -> bool {
    // §5.4 (0.8.2.20): NEVER_MATCH never matches, in EITHER operand. This arm
    // is deliberately FIRST and is a *matcher rule*, not a property of the
    // string — the `pattern == "*"` arm immediately below returns true for any
    // path, so safety here MUST NOT rest on the sentinel merely looking
    // unmatchable. Reorder these two and a bare-`*` grant covers every
    // malformed target in the tree.
    if path == NEVER_MATCH || pattern == NEVER_MATCH {
        return false;
    }
    if pattern == "*" {
        return true;
    }

    // Peer wildcard: /*/rest — match any peer's subtree
    if let Some(remainder) = pattern.strip_prefix("/*/") {
        // path is /{peer_id}/rest — extract rest after peer segment
        if let Some(after_slash) = path.strip_prefix('/') {
            if let Some(slash) = after_slash.find('/') {
                let path_rest = &after_slash[slash + 1..];
                // Recurse: both sides are now bare sub-paths
                return matches_pattern(path_rest, remainder);
            }
        }
        return false;
    }

    // Subtree prefix: prefix/*
    if let Some(prefix) = pattern.strip_suffix("/*") {
        return path.starts_with(prefix)
            && path.len() > prefix.len()
            && path.as_bytes()[prefix.len()] == b'/';
    }

    // Exact match
    path == pattern
}

/// Check if a value matches an id-scope pattern (§5.2).
///
/// id-scope (`operations`, `peers`) matches the raw value as a **literal
/// string** — no §5.4 path canonicalization (no leading-`/` universal scope,
/// no `/*/` interior peer-wildcard, no peer-relative→`/{local}/…`
/// qualification). Exactly two wildcards: bare `*` (any) and a trailing `/*`
/// (literal segment-prefix, e.g. `compute/*` matches `compute/apply`).
fn matches_id_pattern(value: &str, pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        return value.starts_with(prefix)
            && value.len() > prefix.len()
            && value.as_bytes()[prefix.len()] == b'/';
    }
    value == pattern
}

/// Check if a value matches an id-scope (include/exclude) (§5.2).
///
/// The value must match at least one include pattern and must not match any
/// exclude pattern, both compared literally per [`matches_id_pattern`].
pub fn matches_id_scope(value: &str, include: &[String], exclude: &[String]) -> bool {
    if !include
        .iter()
        .any(|pattern| matches_id_pattern(value, pattern))
    {
        return false;
    }
    !exclude
        .iter()
        .any(|pattern| matches_id_pattern(value, pattern))
}

/// §5.2's `is_canonical_peer_id` `[MUST]` (0.8.3.21) — *"true when `p` is a
/// peer-id in the one form §1.5 admits for its `key_type`."*
///
/// ⭐ **This replaces ~240 lines of two-spelling machinery, and the deletion
/// IS the fix.** `canonical_peer_id`, `resolve_peer_scope`,
/// `RecordedPeerKey`/`recorded_public_key`, `peer_scope_values` and the
/// include/exclude asymmetry all existed for one reason: §1.5 used to admit a
/// second spelling of an Ed25519 identity — its SHA-256 form — which cannot be
/// turned back into the key, so every comparison against one needed a key
/// lookup, and the lookups were the source of every `peers` defect ruled at
/// `0.8.2.29` and `0.8.3.20`. `0.8.3.21` removed the second spelling, so
/// **every comparison of peer-ids is byte equality and no comparison needs a
/// public key.**
///
/// ⚠ **The `exclude` fail-open closes STRUCTURALLY here, not by a tri-state.**
/// Once an unreadable scope means *this grant satisfies nothing*, there is no
/// *"unresolvable exclude admits the peer"* path left to guard — the state
/// that produced the hole no longer exists. We had reached for a tri-state
/// resolver before `.21` landed; `entity-core-go` hit the same thing and
/// reports the same conclusion (`ROUTING-2026-10-02-d` §2).
///
/// ⛔ **This predicate reads §1.5's TABLES, never what this peer implements
/// `[MUST]` (`0.8.3.24`; comment narrowed by `X-5`).** §5.2's pseudocode is
/// *"if `p` does not decode, **or `key_type` is not allocated (§1.5)**:
/// return false; return `in_declared_form(key_type, hash_type, digest)"*, and
/// §1.5 defines *allocated* as **listed in the seed table with a status other
/// than Reserved** — a fact about the protocol version, not about this build.
///
/// ⚠ **It used to route through
/// [`entity_crypto::DecodedPeerId::classify_form`], and that was a live
/// cross-peer ALLOW split.** `classify_form` starts at `KeyType::from_byte`,
/// which knows the three codes we implement, so a canonical **ML-DSA-65**
/// peer-id (`Base58(03 01 ‖ 32 B)`, `0x03` = Allocated) was *"not a peer-id"*
/// here and **is** one at `entity-core-go` and `entity-core-py`: a received,
/// signed grant whose `peers` named one was **void at this peer and honoured
/// at theirs**. §5.2 forbids exactly that — *"two peers MUST decide one
/// grant's readability identically"* — and the grant's bytes plus the protocol
/// version are the only admissible inputs. Measured on the wire by go's
/// `peers_exclude_allocated_unimplemented_id_readable` row before this landed.
///
/// §1.5's *"a peer that does not implement one still refuses it"* is **not**
/// about this predicate: it is the `unsupported_key_type` rule, and it binds
/// *"where it must **verify** the identity — a `peer_id` field at `hello` or
/// `authenticate` (§4.7 step 7) — and nowhere else."* Naming an identity in a
/// scope is not verifying it, and the universal address space deliberately
/// addresses identities this peer cannot verify (§1.4).
pub fn is_canonical_peer_id(p: &str) -> bool {
    match entity_crypto::PeerId::from(p).decode() {
        Ok(dec) => {
            entity_crypto::key_type_is_allocated(dec.key_type)
                && entity_crypto::in_declared_form(dec.key_type, dec.hash_type, dec.digest.len())
        }
        Err(_) => false,
    }
}

/// §5.2's `peers_scope_readable` `[MUST]` (0.8.3.21) — every value of the
/// scope is `"*"` or a peer-id (§3.6 rule 2).
///
/// ⛔ **One disposition, BOTH positions, and that symmetry is the rule rather
/// than a simplification of it.** §3.6: *"a grant whose `peers` scope holds a
/// value that is neither `*` nor a peer-id satisfies no dispatch `[MUST]`,
/// whether the value sits in `include` or in `exclude`."* A received
/// capability is signed and its bytes cannot be rewritten, so a verifier does
/// not repair one — it fails closed in both directions: an unreadable
/// `exclude` must not carve out nothing, and an unreadable `include` must not
/// grant.
///
/// ⚠ **This replaced an asymmetric predecessor** (`resolve_peer_scope`:
/// unresolvable `include` dropped, unresolvable `exclude` refuses the grant),
/// which was the correct reading of the *old* §5.2 and is now simply the wrong
/// shape — `.21` collapsed the two directions into one because there is no
/// longer such a thing as a value that is a peer-id but unresolvable.
fn peers_scope_readable(peers: &IdScope) -> bool {
    peers
        .include
        .iter()
        .chain(peers.exclude.iter())
        .all(|p| p == "*" || is_canonical_peer_id(p))
}

/// The whole `peers` dimension of §5.2 for one grant entry (0.8.3.21).
/// `false` means *skip this grant entry*.
///
/// Three gates, all fail-closed, in §5.2's order:
///
/// 1. the scope is readable ([`peers_scope_readable`]) — else the grant
///    satisfies no dispatch;
/// 2. the **target** is a canonical peer-id — else it satisfies no grant;
/// 3. the literal id-scope match, byte equality under the id-scope grammar.
///
/// ⚠ **Gate 2 is the half a same-side test cannot see, and it survives `.21`
/// unchanged** (0.8.3.20). On §1.4's internal-dispatch class — which §3.6 rule
/// 4 calls *"the only class where this dimension does work"* — the comparand
/// comes from a URI **a handler built**, which nothing received and nothing
/// validated. On the inbound path §6.5 step 3 has already forced caller and
/// target equal, which is why a gap here hides: every inbound test passes
/// either way.
fn peers_dimension_admits(target_peer: &str, raw_peers: &IdScope) -> bool {
    if !peers_scope_readable(raw_peers) {
        return false;
    }
    if !is_canonical_peer_id(target_peer) {
        return false;
    }
    matches_id_scope(target_peer, &raw_peers.include, &raw_peers.exclude)
}

/// Check if a value matches a scope (include/exclude) (§5.4).
///
/// The value must match at least one include pattern and must not
/// match any exclude pattern.
pub fn matches_scope(
    value: &str,
    include: &[String],
    exclude: &[String],
    local_peer_id: &str,
) -> bool {
    // A malformed value canonicalizes to NEVER_MATCH, which the include loop
    // below cannot match (§5.4's matcher rule) — so it falls through to DENY
    // without needing a guard of its own.
    let cv = canonicalize(value, local_peer_id);

    // A malformed include can never grant — it simply doesn't match.
    let matched = include
        .iter()
        .any(|pattern| matches_pattern(&cv, &canonicalize(pattern, local_peer_id)));

    if !matched {
        return false;
    }

    // ⛔ §5.4 (0.8.2.21): AN UNMATCHABLE EXCLUDE EXCLUDES EVERYTHING.
    //
    // The sentinel's safety is DIRECTIONAL and 0.8.2.20 argued it from the
    // include side only. *Matches nothing* is fail-closed in an include (covers
    // nothing → the grant grants nothing) and fail-OPEN here (carves out
    // nothing → the grant is silently WIDER than its author wrote, with no
    // error anywhere, because the sentinel is designed not to raise). A granter
    // writing `exclude: ["*/secret"]` — a plausible spelling of *not `secret`,
    // in any peer's namespace*, where the intended form is `/*/secret` — got an
    // exclusion that excluded nothing.
    //
    // This is the disposition this line carried BEFORE 0.8.2.20 reversed it;
    // the reversal is corrected at the spec's end and the fail-closed reading
    // is restored. It is stated HERE, at the scope layer, which already knows
    // which array it is reading — `matches_pattern` stays uniform over its
    // operands so it remains transcribable into 46 languages.
    //
    // `check_resource_scope`'s concrete arm carries the same arm; its pattern
    // arm is fail-closed already (see there). The caller's OWN exclude in
    // `effective_targets` deliberately does not: an unmatchable caller exclude
    // carves out nothing, so MORE of the caller's targets face the grant check
    // — that direction narrows, and refusing it would reject a request the
    // caller is entitled to make.
    for pattern in exclude {
        let cp = canonicalize(pattern, local_peer_id);
        if cp == NEVER_MATCH {
            return false;
        }
        if matches_pattern(&cv, &cp) {
            return false;
        }
    }

    true
}

/// The first scope pattern in `grants` that canonicalizes to [`NEVER_MATCH`],
/// if any — §5.4's *"a capability carrying an unmatchable scope pattern is
/// INVALID"* `[MUST]` (0.8.2.21).
///
/// ⛔ **This is the authoring half of the fail-open, and it is a MUST rather
/// than a MAY for a cross-peer reason.** An unmatchable pattern is fail-closed
/// in an `include` and fail-OPEN in an `exclude`; the evaluation-side deny
/// ([`matches_scope`], [`check_resource_scope`]) closes the hole, and this
/// closes it at the only moment the **granter** — the party a silently-wider
/// grant harms — is still present to be told. A peer that refuses the
/// capability and a peer that honours a grant wider than written reach
/// **different authorization decisions on the same capability bytes**, which is
/// the class the specification pins rather than leaves open. Two layers,
/// because a single layer that author input can make vacuous is not a gate.
///
/// **Frame-independent, deliberately, and there is no `local_peer_id`
/// parameter.** [`canonicalize`] yields [`NEVER_MATCH`] for exactly three
/// reserved prefixes — `./`, `../`, `*/` — all decided *before* any peer-id
/// qualification, so the granter frame and the verifier frame give the same
/// answer. Taking a peer id here would invite a call site to pass the wrong one
/// and read as though the verdict depended on it.
///
/// **Path scopes only.** `operations` and `peers` are id-scopes (§5.2): they
/// match literally with no §5.4 canonicalization, so no id-scope pattern can
/// be unmatchable and there is nothing here to check. Stated rather than
/// omitted — an absent check reads the same as an overlooked one.
///
/// Call sites: mint (`system/capability:request`), delegation
/// (`system/capability:delegate`) → `400 invalid_path`; and chain verification
/// (§5.5), where it is an invalid capability.
pub fn unmatchable_scope_pattern(grants: &[GrantEntry]) -> Option<String> {
    // The frame is irrelevant (see the doc comment); this one is named so that
    // nobody "fixes" it by threading a peer id in and making the verdict look
    // frame-dependent. `frame_is_irrelevant_to_the_unmatchable_verdict` fails if
    // that stops being true.
    const ANY_FRAME: &str = "unused-frame-see-doc-comment";
    for grant in grants {
        for scope in [&grant.handlers, &grant.resources] {
            for pattern in scope.include.iter().chain(scope.exclude.iter()) {
                if canonicalize(pattern, ANY_FRAME) == NEVER_MATCH {
                    return Some(pattern.clone());
                }
            }
        }
    }
    None
}

/// The **mint-side** half of `0.8.3.21`: the first `peers` value in `grants`
/// that is neither `*` nor a peer-id in the one form §1.5 admits, or `None`.
///
/// §1.5's refusal table: *"in a `peers` value at mint (§3.6) the refusal is
/// `400 unsupported_key_type`"* — the caller's code, not `invalid_path`,
/// because the defect is the **form of an identity**, and the remedy is
/// *present the identity in the form this protocol admits*.
///
/// ⛔ **Separate from [`unmatchable_scope_pattern`], and deliberately not
/// folded into it.** That function walks `handlers` and `resources`, which are
/// **path** scopes under §5.4's grammar; `peers` is an **id** scope whose
/// values are peer-ids, and §5.4's path transforms do not reach it (§3.6:
/// *"neither is a reading of the other"*). Folding the two would re-introduce
/// the F40 over-grant — applying path canonicalization to `peers` — which is
/// the mistake this tree already made once, in the other direction.
///
/// ⚠ **Mint-side only, and the evaluation side is NOT redundant with it.** A
/// received capability is signed, so its bytes cannot be repaired: this stops
/// one being *minted here*, and [`peers_scope_readable`] stops one that
/// arrived from another seat satisfying anything. Neither substitutes for the
/// other — exactly the two-layer argument `unmatchable_scope_pattern` carries.
pub fn non_canonical_peers_value(grants: &[GrantEntry]) -> Option<String> {
    for grant in grants {
        let Some(peers) = grant.peers.as_ref() else {
            continue;
        };
        for value in peers.include.iter().chain(peers.exclude.iter()) {
            if value != "*" && !is_canonical_peer_id(value) {
                return Some(value.clone());
            }
        }
    }
    None
}

/// Check if a path/pattern is covered by a set of patterns.
fn is_covered_by(path: &str, pattern_set: &[String], local_peer_id: &str) -> bool {
    // A malformed pattern canonicalizes to NEVER_MATCH and covers nothing.
    pattern_set
        .iter()
        .any(|p| matches_pattern(path, &canonicalize(p, local_peer_id)))
}

/// Check if a string contains a wildcard.
fn is_pattern(path: &str) -> bool {
    path.contains('*')
}

/// Strip trailing wildcard for overlap checking.
fn strip_wildcard(pattern: &str) -> &str {
    if let Some(prefix) = pattern.strip_suffix("/*") {
        prefix
    } else if pattern == "*" {
        ""
    } else {
        pattern
    }
}

/// Check if two patterns could match any common concrete path (§5.2's
/// `patterns_overlap`, as corrected by post-`0.8.3.33` -M DRAFT 2).
///
/// ⛔ **THE ERROR DIRECTION IS PART OF THE CONTRACT** (-M M2). A wrong `true`
/// refuses more than it must; a wrong `false` is an authorization hole,
/// because [`pattern_subject_survives_grant_excludes`] `continue`s past a
/// grant exclude this function calls disjoint, and the pattern target is
/// admitted over the paths that exclude names. This function MAY answer
/// `true` more often than the text's, and MUST NOT answer `false` more often.
///
/// Three arms, in the text's order:
/// - **A concrete operand is answered by [`matches_pattern`]** (-M M3). A
///   concrete path overlaps a pattern exactly when the pattern matches it, so
///   the arm is exact — and it keeps a node and its own subtree (`/{P}/a`,
///   `/{P}/a/*`) disjoint, as §5.4 makes them (row M-j).
/// - **The peer wildcard** (-M M1). `/*/rest` matches any peer's subtree
///   (§5.4), so when EITHER operand begins `/*/` both drop their first segment
///   ([`after_peer`]) and the remainders are compared — the step
///   `matches_pattern` takes. Compared as characters, `/*/secret` and
///   `/{P}/secret` share no prefix, and the exclude was skipped (rows M-a,
///   M-b, M-f, M-h).
/// - **Otherwise the character-prefix comparison**, kept deliberately: it
///   over-answers `/{P}/sec/*` against `/{P}/secret/*` (a safe denial), and
///   segment-exact overlap is -M §6 item 1, still open.
pub fn patterns_overlap(a: &str, b: &str) -> bool {
    if !is_pattern(a) {
        return matches_pattern(a, b);
    }
    if !is_pattern(b) {
        return matches_pattern(b, a);
    }
    if a.starts_with("/*/") || b.starts_with("/*/") {
        return patterns_overlap(after_peer(a), after_peer(b));
    }
    let pa = strip_wildcard(a);
    let pb = strip_wildcard(b);
    pa.starts_with(pb) || pb.starts_with(pa)
}

/// -M's `after_peer`: `p` without its first segment, `/{seg}/rest` → `rest`.
/// A path of one segment has nothing after it: `""`. Bare `*` is unchanged.
///
/// ⛔ **One departure from DRAFT 2's text, in M2's permitted direction: `/*`
/// gives `*`, not `""`.** `/*` is §5.4's universal subtree (`matches_pattern`
/// admits every absolute path under it), so what follows its first segment is
/// *anything*. The text's `""` makes `patterns_overlap("/*", "/*/secret/*")`
/// recurse to `matches_pattern("", "secret/*")` — **`false`** — so a grant of
/// include `/*`, exclude `/*/secret/*` admits the pattern target `/*` over the
/// excluded subtree (row `m_rust_1_a_universal_target_overlaps_a_peer_wildcard_exclude`;
/// `docs/SPEC-AMBIGUITIES.md`). Answering `*` can only turn a `false` into a
/// `true`, which M2 allows.
fn after_peer(p: &str) -> &str {
    if p == "*" || p == "/*" {
        return "*";
    }
    match p.get(1..).and_then(|rest| rest.find('/')) {
        Some(i) => &p[i + 2..],
        None => "",
    }
}

// ---------------------------------------------------------------------------
// Permission checking (§5.4)
// ---------------------------------------------------------------------------

/// The declared `constraint_keys` of a handler that declares none — which is
/// **every built-in handler today** (S-13: *"Built-in handlers declare the
/// constraint keys the core defines for them, and today it defines none"*).
///
/// Named rather than written as `&[]` at each site so that the reading is
/// explicit: this is *"this handler enforces no constraint keys"*, under which
/// a grant entry carrying any is unenforceable and skipped. It is **not** *"we
/// do not know"* — an unknown declaration would be a reason to fail closed,
/// which is what this already does.
pub const NO_DECLARED_CONSTRAINT_KEYS: &[String] = &[];

/// S-13 — read `constraint_keys` from a **stored** `system/handler` (or a
/// `system/handler/manifest`).
///
/// ⚠ **"The dispatcher reads it from the stored `system/handler`"**, which is
/// S-13's wording and the load-bearing half: a declaration taken from a
/// manifest *in the request* would let the caller declare which of its own
/// constraint keys the handler enforces, i.e. declare them all enforced and
/// restore the fail-open the item closes.
///
/// Absent means none (§6.13), so an undecodable or ill-typed field yields an
/// empty list — fail closed, since an entry whose key cannot be shown to be
/// enforced contributes nothing.
pub fn declared_constraint_keys(stored_handler: Option<&entity_entity::Entity>) -> Vec<String> {
    let Some(entity) = stored_handler else {
        return Vec::new();
    };
    let Ok(value) = ciborium::from_reader::<ciborium::Value, _>(entity.data.as_slice()) else {
        return Vec::new();
    };
    let Some(map) = value.as_map() else {
        return Vec::new();
    };
    map.iter()
        .find(|(k, _)| k.as_text() == Some("constraint_keys"))
        .and_then(|(_, v)| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|i| i.as_text().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Check whether a capability authorizes an operation (§5.4).
///
/// This is the Level 1 "dispatch scope" check, called after handler resolution.
/// All four dimensions must match within the same grant entry.
///
/// ⚠ **S-13: this entry point assumes the target handler declares NO
/// constraint keys**, which is correct for every built-in handler and for any
/// call site that does not hold the handler's stored `system/handler`. The
/// dispatcher, which does, calls
/// [`check_permission_with_declared_constraint_keys`]. The default is the
/// fail-closed direction — an entry whose constraint key cannot be shown to be
/// enforced contributes nothing — so a site that *should* have passed a
/// declaration refuses rather than widens.
pub fn check_permission(
    operation: &str,
    handler_pattern: &str,
    target_peer: &str,
    resource_target: Option<&ResourceTarget>,
    capability: &CapabilityToken,
    local_peer_id: &str,
) -> bool {
    check_permission_inner(
        operation,
        handler_pattern,
        target_peer,
        resource_target,
        capability,
        local_peer_id,
        false,
        ConstraintDeclaration::keys_only(NO_DECLARED_CONSTRAINT_KEYS),
    )
}

/// [`check_permission`] with the target handler's declared `constraint_keys`
/// (S-13; §6.13's `system/handler/manifest` and `system/handler`).
///
/// **Which handler is "the target" (rev 5, Q-18)** is *"the handler whose
/// operation the check authorizes: the dispatched handler at
/// `check_permission`; **the tree handler** at `check_path_permission` and for
/// a listing, since those authorize tree reads and writes; and at a §6.8
/// sub-dispatch, the handler sub-dispatched to."* The dispatcher reads the
/// declaration from the **stored** `system/handler`, not from the manifest in
/// a request.
#[allow(clippy::too_many_arguments)]
pub fn check_permission_with_declared_constraint_keys(
    operation: &str,
    handler_pattern: &str,
    target_peer: &str,
    resource_target: Option<&ResourceTarget>,
    capability: &CapabilityToken,
    local_peer_id: &str,
    declared_constraint_keys: &[String],
) -> bool {
    check_permission_inner(
        operation,
        handler_pattern,
        target_peer,
        resource_target,
        capability,
        local_peer_id,
        false,
        ConstraintDeclaration::keys_only(declared_constraint_keys),
    )
}

/// [`check_permission`] with **Dimension 4 (`peers`) relaxed** — §1.4's one
/// exemption (0.8.2.19).
///
/// The outbound sub-dispatch gate calls this, and only this, when a valid
/// credential minted by the TARGET peer has already answered *where*. The
/// target answers where; this grant still answers *what*, so Dimensions 1–3
/// are checked exactly as [`check_permission`] checks them.
///
/// **It is not dimension-mixing, and the loop shape is what enforces that.**
/// §5.2 requires all applicable dimensions to be satisfied *by a single grant
/// entry*; this skips the peers **test**, it does not let entry A supply
/// `handlers` while entry B supplies `peers`. Written as a flag threaded into
/// one body rather than a second copy of the loop for exactly that reason — a
/// second copy is where the two would drift apart.
///
/// **A credential is not a grant.** There is deliberately no entry point here
/// that authorizes from the credential alone: with no handler grant there is
/// nothing to supply Dimensions 1–3 and the caller must refuse. Reintroducing
/// the pre-0.8.2.19 bypass requires adding a new early return at the gate, not
/// passing a different argument here.
pub fn check_permission_relax_peers(
    operation: &str,
    handler_pattern: &str,
    resource_target: Option<&ResourceTarget>,
    capability: &CapabilityToken,
    local_peer_id: &str,
) -> bool {
    check_permission_inner(
        operation,
        handler_pattern,
        // Unread when `relax_peers` is set; passing the local peer id keeps the
        // argument honest rather than inventing a sentinel.
        local_peer_id,
        resource_target,
        capability,
        local_peer_id,
        true,
        ConstraintDeclaration::keys_only(NO_DECLARED_CONSTRAINT_KEYS),
    )
}

#[allow(clippy::too_many_arguments)]
fn check_permission_inner(
    operation: &str,
    handler_pattern: &str,
    target_peer: &str,
    resource_target: Option<&ResourceTarget>,
    capability: &CapabilityToken,
    local_peer_id: &str,
    relax_peers: bool,
    declared: ConstraintDeclaration<'_>,
) -> bool {
    for grant in &capability.grants {
        // §3.6 / §5.2 `grant_readable` (0.8.3.24) — BEFORE any dimension.
        if !grant_readable(grant) {
            continue;
        }

        // ⛔ **S-13, and it sits HERE for a reason**: beside `grant_readable`
        // and before any dimension, because the rule is *"skips it and tries
        // the next entry, as it already does for an entry that fails
        // `grant_readable`"*. Putting it after a dimension would make the
        // outcome depend on which dimension failed first.
        if !declared.enforceable(grant) {
            continue;
        }

        // Operations (id-scope, §5.2 — literal match, no canonicalization)
        if !matches_id_scope(
            operation,
            &grant.operations.include,
            &grant.operations.exclude,
        ) {
            continue;
        }

        // Handlers (path-scope, §5.4)
        if !matches_scope(
            handler_pattern,
            &grant.handlers.include,
            &grant.handlers.exclude,
            local_peer_id,
        ) {
            continue;
        }

        // Peers (id-scope, §5.2 — literal match over §1.5 FORM-canonicalized
        // operands; 0.8.2.29 + 0.8.3.20). See `peers_dimension_admits` for the
        // asymmetry and for why this is NOT the §5.4 path canonicalization the
        // id-scope grammar forbids.
        //
        // Skipped, and ONLY skipped, under §1.4's one exemption — see
        // `check_permission_relax_peers`. Nothing to canonicalize there: the
        // dimension is not tested at all, so there is no operand.
        if !relax_peers {
            // An absent `peers` defaults to this peer alone (§3.6). The default
            // is synthesized from `local_peer_id`, which §1.5's construction
            // gate keeps canonical — `from_public_key_with_hash_type` refuses to
            // mint an Ed25519 SHA-256-form id — so it resolves to itself. If it
            // ever did not, the disposition is denial: safe, but total.
            let default_peers = IdScope::new(vec![local_peer_id.into()]);
            let raw_peers = grant.peers.as_ref().unwrap_or(&default_peers);
            if !peers_dimension_admits(target_peer, raw_peers) {
                continue;
            }
        }

        // Resources — only checked when resource is present.
        // This entry point keeps the self-issued (granter == local) frame:
        // the dispatch boundary that needs granter-aware canonicalization
        // (PR-8) goes through `check_permission_with_grant`.
        if let Some(rt) = resource_target {
            if !check_resource_scope(rt, &grant.resources, local_peer_id, local_peer_id) {
                continue;
            }
        }

        return true;
    }
    false
}

/// Check permission and return the matching grant entry (§5.4).
///
/// Same logic as `check_permission`, but returns a clone of the first
/// matching grant entry. This is needed by handlers that inspect the
/// grant's `constraints` field (e.g., the query handler).
///
/// `granter_peer_id` is the namespace frame for the cap's peer-relative
/// resource patterns (V7 §5.5 / PR-8) — resolve it from the cap's `granter`
/// via [`resolve_granter_peer_id`]. This is the dispatch-time authorization
/// boundary; pass the real granter so a foreign-granted bare-`*` cap cannot
/// reach the verifier's namespace.
#[allow(clippy::too_many_arguments)]
pub fn check_permission_with_grant(
    operation: &str,
    handler_pattern: &str,
    target_peer: &str,
    resource_target: Option<&ResourceTarget>,
    capability: &CapabilityToken,
    local_peer_id: &str,
    granter_peer_id: &str,
    // S-13 — the target handler's declaration: its `constraint_keys` and its
    // own shape predicate for a structured value (rev 6).
    declared: ConstraintDeclaration<'_>,
) -> Option<GrantEntry> {
    for grant in &capability.grants {
        // §3.6 / §5.2 `grant_readable` (0.8.3.24) — BEFORE any dimension.
        if !grant_readable(grant) {
            continue;
        }

        // ⛔ **S-13, in the same position as in `check_permission_inner`.**
        // Both loops carry it, through the same predicate, for the reason the
        // peers comment two screens down gives about its own rule: *"written
        // as a flag threaded into one body rather than a second copy of the
        // loop for exactly that reason — a second copy is where the two would
        // drift apart."* These two loops ARE two copies (they return different
        // things), so each check has to be stated in both or the dispatcher's
        // path and the ambient path disagree about the same token.
        if !declared.enforceable(grant) {
            continue;
        }

        // Operations (id-scope, §5.2 — literal match, no canonicalization)
        if !matches_id_scope(
            operation,
            &grant.operations.include,
            &grant.operations.exclude,
        ) {
            continue;
        }
        // Handlers (path-scope, §5.4)
        if !matches_scope(
            handler_pattern,
            &grant.handlers.include,
            &grant.handlers.exclude,
            local_peer_id,
        ) {
            continue;
        }
        // Peers — the same rule as `check_permission_inner`, through the same
        // function so the two cannot drift (0.8.2.29 + 0.8.3.20).
        let default_peers = IdScope::new(vec![local_peer_id.into()]);
        let raw_peers = grant.peers.as_ref().unwrap_or(&default_peers);
        if !peers_dimension_admits(target_peer, raw_peers) {
            continue;
        }
        if let Some(rt) = resource_target {
            if !check_resource_scope(rt, &grant.resources, local_peer_id, granter_peer_id) {
                continue;
            }
        }
        return Some(grant.clone());
    }
    None
}

/// Resolve the peer_id whose namespace a capability's peer-relative resource
/// patterns canonicalize against (V7 §5.5 / PR-8).
///
/// Single-sig granters resolve to the granter identity's derived peer_id;
/// multi-sig granters fall back to the local peer (M3 root-only — multi-sig
/// caps are locally rooted, §5.5 root-trust). For a self-issued cap (granter
/// == local peer) the result equals `local_peer_id`.
///
/// `lookup` resolves a granter hash to its `system/peer` entity — pass a
/// closure over the envelope's `included` map (or content store). Returns
/// `None` when a single-sig granter cannot be resolved to a present
/// `system/peer` entity; callers MUST treat `None` as fail-closed (deny, §1.11).
pub fn resolve_granter_peer_id<'a>(
    granter: &Granter,
    local_peer_id: &str,
    lookup: impl FnOnce(&Hash) -> Option<&'a entity_entity::Entity>,
) -> Option<String> {
    let granter_hash = match granter.as_single() {
        Some(h) => h,
        None => return Some(local_peer_id.to_string()), // multi-sig → local
    };
    let granter_entity = lookup(granter_hash)?;
    if granter_entity.entity_type != entity_types::TYPE_PEER {
        return None;
    }
    entity_types::PeerData::from_entity(granter_entity)
        .ok()?
        .canonical_peer_id()
}

/// §5.2's **pattern-subject** exclude rule — the grant-exclude half of
/// `check_resource_scope`'s pattern arm, factored out because §6.3 now routes a
/// second subject through the identical rule `[MUST]` (0.8.2.22).
///
/// A pattern subject cannot be tested against a grant exclude the way a concrete
/// path is: `matches_pattern` is a **literal** comparison, so `/{p}/app/*` does
/// not "match" the exclude `/{p}/app/secret` and re-spells straight past an
/// exclusion it **spans**. The rule is therefore coverage, not matching — every
/// grant exclude that `patterns_overlap`s the subject is uncovered unless the
/// **caller's own** exclude already carves it out, and an uncovered one DENIES.
///
/// `caller_exclude` is the caller's `resource.exclude` at `check_resource_scope`
/// and **empty** at `check_path_permission`, where there is no `resource` in
/// scope — §6.3 says so in as many words. Empty is not a special case: with no
/// caller exclude, `is_covered_by` is false for every overlap, so *every*
/// overlapping grant exclude denies, which is exactly the sentence §6.3 states.
///
/// ⛔ **The sentinel arm is FIRST and that is a control-flow obligation, not a
/// line** (§5.4, 0.8.2.22). `patterns_overlap(subject, NEVER_MATCH)` is `false`
/// for every real pattern — `strip_wildcard` leaves the path-shaped sentinel
/// intact and neither string prefixes the other — so a sentinel check written
/// after the overlap test `continue`s past itself and is never reached. This
/// tree shipped the arm in the right order at `9beb723` as a **routed departure**
/// from `0.8.2.21`, which had called the pattern arm *"fail-closed by accident"*;
/// `0.8.2.22` ratified the departure and now states the ordering rule generally.
/// Keeping it in one function is what stops the two consumers drifting back.
fn pattern_subject_survives_grant_excludes(
    canonical_subject: &str,
    grant_exclude: &[String],
    caller_exclude: &[String],
    local_peer_id: &str,
    granter_peer_id: &str,
) -> bool {
    for ge in grant_exclude {
        let cge = canonicalize(ge, granter_peer_id);
        if cge == NEVER_MATCH {
            return false;
        }
        if !patterns_overlap(canonical_subject, &cge) {
            continue;
        }
        if !is_covered_by(&cge, caller_exclude, local_peer_id) {
            return false;
        }
    }
    true
}

/// Check resource scope — caller's requested targets must fit within grant scope (§5.2).
///
/// Two canonicalization frames (V7 §5.5 / PR-8): the **request target** and the
/// caller's own exclude canonicalize against `local_peer_id` (request-path
/// semantics, §5.4); the **grant's** include/exclude patterns canonicalize
/// against `granter_peer_id` — a bare `*` in a cap resource means
/// `/{granter_peer_id}/*` (the granter's namespace), never the verifier's. For
/// a self-issued cap the two frames coincide (pass `local_peer_id` for both).
pub fn check_resource_scope(
    resource_target: &ResourceTarget,
    grant_resources: &PathScope,
    local_peer_id: &str,
    granter_peer_id: &str,
) -> bool {
    let caller_exclude = &resource_target.exclude;
    let grant_include = &grant_resources.include;
    let grant_exclude = &grant_resources.exclude;

    // §5.2 (0.8.2.20): the authorizer iterates the EFFECTIVE set, named rather
    // than computed inline. The skip loop that used to live here IS
    // `effective_targets`; the handler calls the same function, which is the
    // whole point of the extraction (`F68`/`CP-12a` was two layers deriving one
    // set independently and drifting).
    for target in effective_targets(Some(resource_target), local_peer_id) {
        // `effective_targets` returns the RAW survivors (§5.2, 0.8.2.21), so
        // this scope check canonicalizes for its own matching. Re-canonicalizing
        // is not a second derivation of the effective SET — the set is already
        // decided, and decided canonically inside that function; this is the
        // same total function applied to a member of it.
        let ct = canonicalize(&target, local_peer_id);

        // Validate concrete path targets at the protocol boundary, and CONSUME
        // the verdict (§5.4, 0.8.2.20 — R11/G6). This call did not exist here
        // at all, so a target like `/notapeerid/x` was matched against the
        // grant as an ordinary string and a broad grant (`*`, `/*/*`) covered
        // it. NEVER_MATCH is refused by this arm too, by construction: its
        // first segment is not a peer_id.
        //
        // 0.8.3.21 adds the form clause: a first segment that decodes as a
        // peer-id in a form §1.5 does not admit names no peer, so it fails
        // `validate_absolute_path` too. Without it a target under a SHA-256-form
        // Ed25519 segment is matched as an ordinary string here — the same
        // over-grant this arm was added to close, one spelling along.
        if !is_pattern(&ct)
            && (entity_entity::EntityUri::validate_absolute_path(&ct).is_err()
                || entity_crypto::check_path_peer_id_form(&ct).is_err())
        {
            return false;
        }

        // Target must be covered by grant include (granter frame per PR-8)
        if !is_covered_by(&ct, grant_include, granter_peer_id) {
            return false;
        }

        if is_pattern(&ct) {
            // Pattern target: grant excludes must be covered by caller excludes.
            //
            // ⛔ **This arm carries the NEVER_MATCH deny too, and that is a
            // DEPARTURE from 0.8.2.21's pseudocode — routed, with the
            // measurement.** The fold's own ledger calls this arm *"fail-closed
            // BY ACCIDENT, the test is negated for an unrelated reason"* and so
            // adds the arm only to the concrete branch. The accident does not
            // hold: `is_covered_by`'s negated test is never REACHED, because
            // `patterns_overlap(ct, "/never-match")` is false for every real
            // pattern target — `strip_wildcard` leaves the sentinel intact and
            // neither string is a prefix of the other — so the loop `continue`s
            // and the unmatchable grant exclude is skipped exactly as it was in
            // the concrete arm. Measured, not reasoned:
            // `the_pattern_arm_is_not_fail_closed_by_accident` fails against a
            // build of this function without this `if`. Spec-literal here is
            // fail-OPEN on the third of the three sites 0.8.2.21 enumerates.
            //
            // **0.8.2.22 ratified that departure and added a SECOND consumer**
            // (§6.3's pattern subject), so the rule moved into
            // [`pattern_subject_survives_grant_excludes`] rather than being
            // copied. The body is unchanged — sentinel first, then overlap, then
            // caller-exclude coverage — and the only thing this call site still
            // decides is whose exclude set plays the caller's part. Here it is
            // the caller's own; at §6.3 there is none.
            if !pattern_subject_survives_grant_excludes(
                &ct,
                grant_exclude,
                caller_exclude,
                local_peer_id,
                granter_peer_id,
            ) {
                return false;
            }
        } else {
            // Concrete target: must not be in grant exclude (granter frame).
            //
            // ⛔ Unmatchable exclude excludes everything (§5.2, 0.8.2.21) — see
            // `matches_scope` for the direction argument. Without this arm a
            // grant exclude the granter misspelled carves out NOTHING and the
            // grant is wider than written.
            for ge in grant_exclude {
                let cge = canonicalize(ge, granter_peer_id);
                if cge == NEVER_MATCH {
                    return false;
                }
                if matches_pattern(&ct, &cge) {
                    return false;
                }
            }
        }
    }
    true
}

/// The targets a request **actually names**, after the caller's own exclusions
/// (§5.2 `effective_targets`, 0.8.2.20/0.8.2.21).
///
/// **Returns the RAW survivors; decides the skip on the CANONICAL forms
/// (0.8.2.21).** Both halves are load-bearing and they pull in opposite
/// directions. The *skip* MUST be canonical, because two layers have to agree
/// on which targets survive — that agreement is the whole point of the
/// function. The *value handed back* is the target as the caller wrote it,
/// because §6.13 derives a handler's install pattern from this function against
/// the `system/handler/` prefix and its own worked example target is
/// peer-relative, so a canonical return makes the derivation it states not
/// fire. A consumer needing the absolute form calls [`canonicalize`] itself —
/// `entity_handler::single_effective_target` does, which is why no handler in
/// this tree changed shape when the return did.
///
/// The security property is unchanged under either return: the canonical form
/// of a raw survivor is a member of the canonical effective set, so
/// `subject ⊆ effective_targets` holds both ways.
///
/// **The authorizer and every handler MUST derive their subject from this one
/// function.** It is a named function rather than a rule in prose because the
/// defect it closes is two layers computing the same set independently and
/// drifting: [`check_resource_scope`] skipped caller-excluded targets while
/// every handler in the corpus indexed `resource.targets[0]`, and *which*
/// targets differed was the caller's to choose. A third statement of the rule
/// would drift the same way; a function has one definition.
///
/// Its parameters are deliberately only values a handler already holds
/// (`ctx.resource_target`, the local peer id) — no grant, no capability, no
/// dispatch state — so a handler specified in another document can call it.
///
/// ⛔ **The count is not the rule; the selection is.** `targets:[P,Q]
/// exclude:[P]` has an effective list of exactly one, so an arity check
/// *passes* — and `targets[0]` is still `P`. Index the list you counted. Use
/// [`require_single_resource_path`](crate::require_single_resource_path)
/// rather than open-coding the arity arms.
///
/// An absent resource yields the empty list, so callers need no separate null
/// check: *absent* and *present but fully self-excluded* are the same answer to
/// the same question, and §3.3 gives them the same code (`path_required`).
pub fn effective_targets(
    resource_target: Option<&ResourceTarget>,
    local_peer_id: &str,
) -> Vec<String> {
    let Some(rt) = resource_target else {
        return Vec::new();
    };
    // ⛔ **AN UNMATCHABLE CALLER EXCLUDE COVERS EVERY TARGET `[MUST]`** (§5.2
    // `effective_targets`, `0.8.3.29` F156). **FIRST, before any target is
    // tested.**
    //
    // ⚠ **The reason it cannot live in the loop below is that
    // [`is_covered_by`] structurally cannot see it**: [`matches_pattern`] is
    // false on [`NEVER_MATCH`] *in either operand* (§5.4), so an unmatchable
    // exclude covers nothing, is silently ignored, and the operation runs
    // **wider than the request asked for**. The caller wrote *"not this"* and
    // got *"all of it"*.
    //
    // ⚠ **In-process only, and that is why it is still owed.** An inbound
    // EXECUTE never reaches here carrying one — §6.5's admission refuses such
    // an `exclude` `400 invalid_path` (`admit_resource_target`) — so the
    // reachable caller is a handler's sub-dispatch, which no wire drive can
    // produce. A unit row is the instrument; there is no cross-impl row.
    //
    // The empty set is §3.3's narrowed-to-empty, which the two-empties
    // discriminator at the dispatcher deliberately does not collapse.
    for e in &rt.exclude {
        if canonicalize(e, local_peer_id) == NEVER_MATCH {
            return Vec::new();
        }
    }
    let mut out = Vec::with_capacity(rt.targets.len());
    for target in &rt.targets {
        let ct = canonicalize(target, local_peer_id);

        // The caller targeted it and then excluded it — redundant but valid,
        // and NOT a subject. The skip is correct and is retained: demanding
        // grant coverage for a path nobody requested would refuse legitimate
        // traffic. The defect was never the skip; it was that only one layer
        // performed it.
        //
        // NEVER_MATCH is deliberately NOT skipped: it cannot be covered by any
        // exclude (§5.4's matcher rule), so it stays in the list, counts toward
        // the arity, and is refused by `validate_absolute_path` downstream.
        if is_covered_by(&ct, &rt.exclude, local_peer_id) {
            continue;
        }
        // The RAW survivor, not `ct` (0.8.2.21). The skip above used `ct`;
        // only the returned value is raw.
        out.push(target.clone());
    }
    out
}

/// ⛔ **§6.5's RESOURCE ADMISSION ON ONE ENTRY — AND IT COVERS `exclude`
/// `[MUST]`** (`0.8.3.29` F157; §6.5, §5.4). Returns the refusal's message, or
/// `None` when the entry is admitted. Every refusal is **`400 invalid_path`**.
///
/// The entry is judged **NORMALIZED (§1.4) and otherwise as written**, before
/// any qualification, and exactly two causes refuse it (post-`0.8.3.29` D-15
/// ruling 2, D-16 ruling 3):
///
/// 1. the normalized entry **breaks §1.4's path rules**
///    ([`entity_entity::path_rules_hold`]) — a **control character** (U+0000–
///    U+001F or U+007F) or an **empty segment** (`//`);
/// 2. a form that **canonicalizes to [`NEVER_MATCH`]** — a leading `./`, `../`
///    or `*/`, or the sentinel written out.
///
/// ⛔ **BOTH OF THIS SEAT'S POST-`0.8.3.29` REDS WERE ONE OMISSION EACH, AND
/// BOTH WERE INVISIBLE TO A ROW THAT ASSERTS ONLY A REFUSAL.**
///
/// - **R-19-1 — `entity:///x` answered `403 capability_denied`.** The old rule
///   *stripped* the scheme and then looked for `//`, so `entity:///x` became
///   `/x`, was admitted, and died later as unmatchable. Normalization sees the
///   empty authority (`//x`) and §1.4 refuses it here: **`400 invalid_path`**.
/// - **R-19-2 — `targets: ["…/a\x01b"]` answered `404 not_found`.** A control
///   character was refused only at the store/tree boundary, which is **below
///   scope**, so the same entry answered `400`, `403` or `404` depending on
///   what the caller's grant happened to cover. D-16 rule 3 puts it at
///   admission so there is **one answer at every scope**.
///
/// ⚠ **The second is why "no path is ever acted on at either seat" was the
/// wrong defence**, and this comment used to make it. Where a refusal lands
/// decides the *code*, and the code is the surface (§3.3) — a caller reading
/// `404` is told the path does not exist, which is a different fact from the
/// path being unspellable.
///
/// ⛔ **AND NOTHING ELSE. `validate_absolute_path`'s peer-id test is NOT an
/// admission rule, because an entry MAY BE A PATTERN.** `exclude: ["/*/secret"]`
/// is a legitimate caller exclude whose first segment is `*`, and running the
/// absolute-path validator over it refuses a conformant request `400`. go ran
/// the whole of `ValidateAbsolutePath` here and had exactly that defect until
/// `13352ad`; this seat's version was narrower but wrong in the other direction
/// too — it ran `validate_absolute_path` on every non-pattern **target** and
/// **never looked at `exclude` at all**.
///
/// ⚠ **Narrowing admission does not weaken anything, and the reason is §5.4's
/// boundary rule, not optimism.** *"Every path that reaches the location index,
/// the content store, or the tree is validated at that boundary — whatever
/// carried it."* A concrete target that is not a usable absolute path is
/// admitted here and fails closed later: at `check_resource_scope`, or at the
/// store/tree boundary (`entity_store`'s and `entity_tree`'s own path guards,
/// which refuse **every** control character, not only NUL).
///
/// ⚠ **THE DIVERGENCE FROM `entity-core-go` RECORDED HERE IS CLOSED, AND IT
/// CLOSED go's WAY.** This comment used to say the split was *"only which step
/// refuses a non-NUL control character"* and that arch's interim instruction
/// was to build §1.4 as written. Arch ruled D-16 for go's reading
/// (`ROUTING-2026-10-18-d`): the controls are refused **at admission** as well
/// as at dispatch and storage, through one predicate. ⚠ **And the widening it
/// predicted — *"cause 1 widens to `char::is_control`"* — would have been
/// WRONG: `char::is_control` is the Unicode `Cc` category and takes C1 with it,
/// which D-16 rules **admitted**. A guess at a pending ruling, written down as
/// the migration, is a guess the next reader applies without re-reading the
/// ruling.
pub fn inadmissible_resource_entry(entry: &str, local_peer_id: &str) -> Option<String> {
    // D-15 ruling 2 — §1.4's rules are tested on the NORMALIZED entry. The
    // scheme is URI syntax and its `//` is not two separators, but an empty
    // authority IS an empty segment, and only normalization can tell them
    // apart (`EntityUri::normalize`'s table).
    let normalized = entity_entity::EntityUri::normalize(entry);
    if let Some(b) = entity_entity::first_control_byte(&normalized) {
        return Some(format!(
            "invalid path: {entry:?} contains a control character (0x{b:02X}) — §1.4 forbids \
             U+0000–U+001F and U+007F (§6.5 admission, D-16)"
        ));
    }
    if !entity_entity::path_rules_hold(&normalized) {
        return Some(format!(
            "invalid path: {entry:?} contains an empty segment (//) (§1.4; §6.5 admission)"
        ));
    }
    // ⚠ **Measured, not foreseen, and the reason normalization is not optional
    // here.** An earlier rewrite tested the raw string and so refused
    // `entity://{peer}/system/sdk/subs/{id}` `400 invalid_path` — this seat's
    // own cross-peer reactive push stopped delivering
    // (`follow_payload_delivers_reactively_cross_peer`, three SDK rows). D-15
    // is the ruling that makes the admitted half normative rather than a
    // local reading: *"a rule that refuses one spelling makes that address
    // inexpressible in a `resource`."*
    if canonicalize(entry, local_peer_id) == NEVER_MATCH {
        return Some(format!(
            "unmatchable path: {entry:?} canonicalizes to NEVER_MATCH — a leading ./, ../ \
             or */ (§1.4, §5.4; §6.5 admission)"
        ));
    }
    None
}

/// ⛔ **§6.5's resource admission over a whole `resource`: EVERY entry of
/// `targets` AND of `exclude` `[MUST]`** (`0.8.3.29` F157).
///
/// ⚠ **`exclude` is the half that was missing here**, and it fails in the
/// dangerous direction: an inadmissible `exclude` entry was admitted, and an
/// unmatchable one then covered nothing (see [`effective_targets`]'s F156 arm),
/// so the request ran **wider than it asked to**. The two findings are one
/// input seen from two sides, which is why the sentinel arm is in-process only:
/// this function is what makes it unreachable from the wire.
pub fn admit_resource_target(
    resource_target: &ResourceTarget,
    local_peer_id: &str,
) -> Result<(), String> {
    for entry in resource_target
        .targets
        .iter()
        .chain(&resource_target.exclude)
    {
        if let Some(msg) = inadmissible_resource_entry(entry, local_peer_id) {
            return Err(msg);
        }
    }
    Ok(())
}

/// Handler-level path authorization (§6.3 `check_path_permission`).
///
/// **This is not a secondary check `[MUST]` (§5.2, 0.8.2.20.)** The
/// dispatch-level [`check_permission`] authorizes the request the caller
/// *made*; this authorizes the path the handler is *about to touch*. The two
/// differ whenever any part of the subject is derived after dispatch:
///
/// - `EXECUTE.resource` absent — then this is the **sole** resource enforcement,
///   because §3.2 runs no dispatch-level resource check at all;
/// - a path resolved at handler time (a `params.prefix` fallback, a merge
///   resolving a snapshot into individual writes);
/// - a listing expanded per entry (`CP-12a`'s wider class — the authorizer
///   evaluated a prefix *string*, the handler enumerates a *set*);
/// - `resource` present but the dispatch-level check made vacuous by a caller
///   exclude covering the caller's own target (`F68`/`CP-12a`).
///
/// §6.7 is **act-neutral** (0.8.2.20): reads or writes. The measured harm was a
/// `get` — disclosure rather than mutation.
///
/// `path` MUST come from [`effective_targets`], never `resource.targets[0]`.
/// Unlike [`check_permission`] this consults three dimensions, not four:
/// `handlers`, `operations`, `resources`. The `peers` dimension is the dispatch
/// boundary's and is not re-asked here (§6.3's pseudocode).
///
/// **Two canonicalization frames, as at §5.2 (PR-8).** §6.3's pseudocode passes
/// one `local_peer_id` and predates PR-8; taking it literally would let a
/// foreign-granted bare `*` in `resources` canonicalize into *our* namespace —
/// the V1' escalation — and that matters here precisely because this check is
/// **sole** enforcement when `resource` is absent, so no dispatch-level check
/// has applied the right frame first. The `path` is a request path and
/// canonicalizes against `local_peer_id`; the grant's `resources` patterns
/// canonicalize against `granter_peer_id`. `handlers` and `operations` carry no
/// peer-id namespace semantics and stay on the local frame. For a self-issued
/// capability the two coincide — pass `local_peer_id` twice.
///
/// ⛔ **The parameter is `authority`, not `capability` (§6.3 — renamed at
/// 0.8.2.21 because the old name is what caused the defect).** It is NOT *"the
/// capability on the request"*. It is the authority that authorized **this
/// dispatch for THIS path**, selected by **who NAMED the path** (§6.8), never
/// by who initiated the chain:
///
/// | the handler is about to touch | the authority is |
/// |---|---|
/// | a path the **caller named** — resource target, URI suffix, a `params` path the caller supplied | the caller's **verified** capability |
/// | a path the **handler derived** that the caller did not name — an autonomous write, a continuation's onward leg | the **executing handler's own grant** |
/// | a **peer-root** dispatch | **no check** — the capability is informational, and checking it would make this check stricter than the dispatch-level one for the same dispatch |
///
/// The two are the same value on the wire and different values everywhere else.
/// **Measured here:** on a continuation's standing leg the value arriving at
/// `system/tree:put` was the **inbox deliver token** (`handlers:[system/inbox]`,
/// `operations:[receive]`), four hops after the delivery that minted it, because
/// `caller_capability` propagates unchanged **for attribution** — its producer's
/// own comment says so. Two independent seats filled a parameter named
/// `capability` from that field.
///
/// ⚠ **Two rows of §6.8's table are NOT applied in this tree, and the reason is
/// a contradiction inside `0.8.2.21` rather than a gap here — routed.** The
/// table classes *"a merge expansion"* and *"a listing entry"* as
/// handler-derived and therefore authorized by the handler's own grant. Both
/// derive from a path the caller **did** name (`params.target_prefix`; the
/// listing prefix), and §6.3's own *"Listing filter"* MUST — unchanged in the
/// same revision — says each entry is checked *"against the **request's**
/// capability"*. Applying the table there would filter the listing against a
/// grant of `/*/*` and hand back exactly the entries `F71`/`CP-12a` closed.
/// This tree keeps §6.3's reading for both.
pub fn check_path_permission(
    operation: &str,
    path: &str,
    authority: &CapabilityToken,
    handler_pattern: &str,
    local_peer_id: &str,
    granter_peer_id: &str,
) -> bool {
    grants_admit_path(
        operation,
        path,
        &authority.grants,
        handler_pattern,
        local_peer_id,
        granter_peer_id,
    )
}

/// The three-dimension loop §6.3 runs over a set of grant entries — the body of
/// [`check_path_permission`], factored out because **row 1 evaluates it twice**
/// (0.8.3.1): once over the principal's grants and once over the ceiling's.
///
/// ⛔ **One loop, two callers, deliberately.** The alternative — a second copy
/// of the loop for the ceiling — is how a dimension gets fixed on one authority
/// and not the other, and §6.3's own `check_caller_path` is defined as two calls
/// of *the same* function for exactly that reason. Every rule that lands here
/// (0.8.2.21's sentinel arm, J3's pattern subject, PR-8's two frames) lands on
/// both halves of row 1 or on neither.
///
/// A [`ServeBound`] is not a [`CapabilityToken`], so it cannot be passed to
/// [`check_path_permission`] by mistake; this is the shared primitive both go
/// through.
fn grants_admit_path(
    operation: &str,
    path: &str,
    grants: &[GrantEntry],
    handler_pattern: &str,
    local_peer_id: &str,
    granter_peer_id: &str,
) -> bool {
    // A malformed path canonicalizes to NEVER_MATCH, which matches no grant
    // (§5.4), so it falls through to DENY below rather than being compared
    // against anything.
    let canonical_path = canonicalize(path, local_peer_id);

    grants.iter().any(|grant| {
        // §6.3 inherits `grant_readable` (0.8.3.24) — and so does every listing
        // that reaches a tree walk through here.
        //
        // ⛔ **`-41-C` F8: and §5.6's skip — an entry carrying a `constraints`
        // key the target handler does not declare is unreadable for it.** This
        // loop never applied it, so a `get` refused at dispatch (where
        // `check_permission` skips the entry) was LISTED here, and a row-1
        // path check admitted on it. Every caller frames a handler that
        // declares no constraint keys — `system/tree` (a tree access reached
        // through query, compute, history or subscription spends the tree's
        // authority) or a built-in running a row-1 check on its own path — so
        // the declaration is the empty one, which fails closed (§2.10).
        grant_readable(grant)
            && ConstraintDeclaration::keys_only(NO_DECLARED_CONSTRAINT_KEYS).enforceable(grant)
            && matches_scope(
                handler_pattern,
                &grant.handlers.include,
                &grant.handlers.exclude,
                local_peer_id,
            )
            && matches_id_scope(
                operation,
                &grant.operations.include,
                &grant.operations.exclude,
            )
            && path_scope_admits_subject(
                // ⛔ **A FOURTH site of 0.8.2.21's fail-open, which the ruling does
                // not enumerate because all three of its sites are in §5.2 — and
                // this one is OURS, not the spec's.** §6.3's own pseudocode reads
                // `matches_scope(canonical_path, grant.resources, …)`; this line
                // open-coded it as `is_covered_by(include) && !is_covered_by(exclude)`,
                // which is `matches_scope`'s body with the 0.8.2.21 arm missing. An
                // unmatchable resource exclude therefore carved out nothing HERE
                // even after the three §5.2 sites were fixed — and this is the check
                // that is SOLE enforcement when `resource` is absent.
                //
                // The enforcement point is the call, not a fourth copy of the arm:
                // one rule, one function. Grep `is_covered_by(` on any path that is
                // implementing a scope rather than asking a containment question.
                //
                // **Frames (PR-8) survive the switch.** `matches_scope` canonicalizes
                // its value with the peer id it is given, and `canonical_path` is
                // already absolute — canonicalizing an absolute path is identity — so
                // passing `granter_peer_id` puts the grant's patterns in the granter
                // frame without moving the path into it.
                //
                // ⛔ **And a fifth shape at the same line: the subject may be a
                // PATTERN, and `matches_scope` answers the wrong question for one**
                // (§6.3, 0.8.2.22 — J3). `matches_scope`'s exclude test is
                // `matches_pattern`, a literal comparison, so a subject of
                // `/{p}/app/*` does not "match" the exclude `/{p}/app/secret` and is
                // ALLOWED — while the set it names plainly contains the excluded
                // path. See [`path_scope_admits_subject`] for the split.
                &canonical_path,
                &grant.resources,
                local_peer_id,
                granter_peer_id,
            )
    })
}

/// The resources dimension of §6.3, which is `matches_scope` for a **concrete**
/// subject and §5.2's pattern-target rule for a **pattern** one `[MUST]`
/// (0.8.2.22).
///
/// Two subjects, two questions that read alike:
///
/// - a **concrete** path asks *is this path in the scope?* — an exclude either
///   matches it or does not, and [`matches_scope`] answers it (with 0.8.2.21's
///   sentinel arm, which is why this function calls it rather than re-deriving);
/// - a **pattern** asks *is every path this could name in the scope?* — and a
///   literal exclude test answers the first question about the second subject,
///   which is a fail-OPEN. `/{p}/app/*` is not literally equal to the exclude
///   `/{p}/app/secret`, so it passes; the set it names contains `secret`.
///
/// §6.3 pins the pattern reading to §5.2's — *"a pattern subject is authorized
/// exactly as §5.2 authorizes a pattern target, with the caller-exclude set
/// empty"* — so this is the same [`pattern_subject_survives_grant_excludes`]
/// that `check_resource_scope`'s pattern arm calls, with `&[]` for the caller
/// exclude because §6.3 has no `resource` in scope to supply one.
///
/// ⚠ **Reachability, stated rather than implied, because an unreachable arm and
/// an overlooked one look identical from outside.** Neither production consumer
/// of [`check_path_permission`] passes a pattern today: `core/tree` passes
/// effective targets and listing/extract entries, `extensions/query` passes a
/// `candidate.path` — all concrete. The arm is written anyway because this is a
/// `pub fn` whose return value is a security verdict, and §6.3 names a
/// caller-facing rule that routes a pattern into it (`EXTENSION-SUBSCRIPTION`
/// §2.3's `include_payload` read check). In this tree that check does not go
/// through here — `extensions/subscription` routes it through
/// [`check_permission`], which reaches `check_resource_scope`'s pattern arm and
/// is therefore already conformant — so the hole was latent rather than live.
/// **An invariant that lives in the callers is one the next caller does not
/// inherit**, and the next caller is the one this arm is for.
fn path_scope_admits_subject(
    canonical_subject: &str,
    scope: &PathScope,
    local_peer_id: &str,
    granter_peer_id: &str,
) -> bool {
    if !is_pattern(canonical_subject) {
        return matches_scope(
            canonical_subject,
            &scope.include,
            &scope.exclude,
            granter_peer_id,
        );
    }
    // The include half is the same coverage test under either subject shape —
    // `matches_scope` runs `matches_pattern(value, include_pattern)` and so does
    // `is_covered_by`. Only the exclude half differs, which is the whole of J3.
    is_covered_by(canonical_subject, &scope.include, granter_peer_id)
        && pattern_subject_survives_grant_excludes(
            canonical_subject,
            &scope.exclude,
            &[],
            local_peer_id,
            granter_peer_id,
        )
}

// ---------------------------------------------------------------------------
// §6.8 row 1 — the serve bound and `check_caller_path` (0.8.3.1 / 0.8.3.2)
// ---------------------------------------------------------------------------

/// §6.8 row 1's **ceiling**: how far a caller may direct this handler
/// `[MUST]` (§6.3 `serve_bound`; 0.8.3.2).
///
/// ⛔ **A bound is not an authority, and this is a distinct type for that
/// reason.** §6.3: *"A bound is not an authority: it is only ever intersected
/// with a principal's capability, so it is not signed and confers nothing."*
/// Modelling it as a [`CapabilityToken`] would make it passable to
/// [`check_permission`] / [`check_path_permission`] — i.e. usable **as** an
/// authority — which is the substitution §6.8 row 1 forbids in as many words
/// (*"a handler MUST NOT substitute its own grant for the caller's capability
/// on a path whose result reaches the caller"*). A newtype makes that
/// unrepresentable rather than merely discouraged; it has no granter, no
/// grantee, no signature and no expiry, because none of those mean anything
/// for a ceiling.
///
/// It is also why there is no `From<CapabilityToken>`: a serve bound is
/// **constructed** by [`ServeBound::for_handler`], which is the function that
/// knows the `max_scope`-else-own-grant rule.
///
/// **Frame (PR-8).** A serve bound always canonicalizes against the **local**
/// peer: both of its sources are local. `max_scope` is a field of the local
/// `system/handler` manifest, and a handler's own grant is self-issued — §6.8
/// dispatch-time grant validation check 2 requires `granter == local identity`
/// and refuses anything else. So there is no granter frame to thread, and a
/// serve bound carrying a foreign frame is not a state this type can hold.
#[derive(Debug, Clone, PartialEq)]
pub struct ServeBound {
    grants: Vec<GrantEntry>,
}

impl ServeBound {
    /// §6.3 `serve_bound(handler, handler_grant)`: *"The manifest's `max_scope`
    /// when declared; otherwise the handler's own grant."*
    ///
    /// ⚠ **The two must be separate objects before this is called, and that is
    /// a precondition on the REGISTRATION path, not on this function.** py's
    /// `0.8.3.2` finding was a seat holding one object in two slots, which
    /// mints a declared `max_scope` as the own grant and widens row 2. In this
    /// tree they are separate by construction: the own grant comes from
    /// `requested_scope`-else-`internal_scope`-else-`[]`
    /// (`extensions/handler-ops`'s `register`, §6.2's own pseudocode) and
    /// `max_scope` is copied from the manifest into the `system/handler` entity
    /// and read by nothing else. The gate is
    /// `a_declared_max_scope_is_not_minted_as_the_handlers_own_grant`.
    pub fn for_handler(
        max_scope: Option<Vec<GrantEntry>>,
        handler_grant: &CapabilityToken,
    ) -> Self {
        match max_scope {
            Some(grants) => Self { grants },
            None => Self {
                grants: handler_grant.grants.clone(),
            },
        }
    }

    /// The bound of a handler that DECLARES a `max_scope` — [`Self::for_handler`]'s
    /// first arm, for a caller that holds the declaration and no grant: a
    /// handler asking a read another built-in owns (core `-L` Amendment 5
    /// item 3), under that built-in's compiled declaration.
    pub fn declared(max_scope: Vec<GrantEntry>) -> Self {
        Self { grants: max_scope }
    }

    /// [`Self::for_handler`] reading `max_scope` straight off the
    /// `system/handler` manifest the dispatcher resolved (§3.7).
    ///
    /// ⛔ **A declared-but-undecodable `max_scope` yields a bound that admits
    /// NOTHING, never a fall back to the own grant.** The own grant is the
    /// default *for a handler that declares no reach*; a handler that declared
    /// one and wrote it unreadably has not said "use the default", and
    /// resolving the ambiguity in the wider direction is how a ceiling becomes
    /// decoration. Same asymmetry as an unresolvable `peers` exclude
    /// (`0.8.2.29` §3.6 rule 4): *cannot tell* is not *does not apply*. The
    /// cost is availability — every caller-serving access through that handler
    /// refuses until the manifest is fixed — and never authority.
    /// ⛔ **The stored manifest's `max_scope` if there is one, else the
    /// handler's COMPILED declaration, else the own grant** (revision 14: *"it
    /// ships with the handler's code — for `register`, the stored
    /// `system/handler`; for a built-in, the peer's own declaration"*).
    ///
    /// ⚠ **This exists because [`Self::from_manifest`] alone could not see a
    /// built-in's bound, and after revision 14 that is no longer a cosmetic
    /// gap.** With the default self-grant deleted, a built-in whose own grant
    /// is empty and whose `max_scope` is unreadable has a serve bound that
    /// admits nothing — so every caller-directed path it serves refuses. That
    /// is the 56-check failure `entity-core-go` hit after deleting the default
    /// with its unit suite green (`-10-12-a` §1).
    ///
    /// The stored manifest wins when present, because `register` is where a
    /// caller's declaration lands and S-15 bounds it; the compiled declaration
    /// is the peer's own and cannot be written from the wire.
    pub fn from_manifest_or_declared(
        manifest: Option<&entity_entity::Entity>,
        declared: Option<Vec<GrantEntry>>,
        handler_grant: &CapabilityToken,
    ) -> Self {
        match Self::manifest_max_scope(manifest) {
            Some(grants) => Self { grants },
            None => Self::for_handler(declared, handler_grant),
        }
    }

    /// The manifest's `max_scope`, decoded. `Some(empty)` is a real answer —
    /// *declared and unreadable* — and is distinguished from absent by the
    /// `Option`, so `from_manifest_or_declared` does not fall back past it.
    fn manifest_max_scope(manifest: Option<&entity_entity::Entity>) -> Option<Vec<GrantEntry>> {
        let manifest = manifest?;
        if manifest.entity_type != entity_types::TYPE_HANDLER {
            return None;
        }
        let declared = ciborium::from_reader::<ciborium::Value, _>(manifest.data.as_slice())
            .ok()
            .and_then(|v| {
                v.as_map().and_then(|m| {
                    m.iter()
                        .find(|(k, _)| k.as_text() == Some("max_scope"))
                        .map(|(_, v)| v.clone())
                })
            })?;
        match declared
            .as_array()
            .map(|items| items.iter().map(decode_grant_entry).collect())
        {
            Some(Ok(grants)) => Some(grants),
            // ⛔ **Declared and NOT readable — admits nothing, and does NOT
            // fall through to the compiled declaration.** See
            // [`Self::from_manifest`] for the full argument: *cannot tell* is
            // not *does not apply*.
            Some(Err(_)) | None => Some(Vec::new()),
        }
    }

    pub fn from_manifest(
        manifest: Option<&entity_entity::Entity>,
        handler_grant: &CapabilityToken,
    ) -> Self {
        let Some(manifest) = manifest else {
            return Self::for_handler(None, handler_grant);
        };
        if manifest.entity_type != entity_types::TYPE_HANDLER {
            return Self::for_handler(None, handler_grant);
        }
        let declared = ciborium::from_reader::<ciborium::Value, _>(manifest.data.as_slice())
            .ok()
            .and_then(|v| {
                v.as_map().and_then(|m| {
                    m.iter()
                        .find(|(k, _)| k.as_text() == Some("max_scope"))
                        .map(|(_, v)| v.clone())
                })
            });
        let Some(declared) = declared else {
            return Self::for_handler(None, handler_grant);
        };
        match declared
            .as_array()
            .map(|items| items.iter().map(decode_grant_entry).collect())
        {
            // Declared and readable.
            Some(Ok(grants)) => Self { grants },
            // Declared and NOT readable — admits nothing. See above.
            Some(Err(_)) | None => Self { grants: Vec::new() },
        }
    }

    /// The bound's scope entries. Read by [`check_caller_path`]; there is no
    /// reason for anything else to look.
    pub fn grants(&self) -> &[GrantEntry] {
        &self.grants
    }
}

/// §6.8 **row 1** — a handler-level path check on an access that exercises a
/// **principal's** authority `[MUST]` (§6.3 `check_caller_path`; 0.8.3.1,
/// ceiling 0.8.3.2).
///
/// ```text
/// check_caller_path(operation, path, principal_capability, ceiling, handler_pattern, local_peer_id):
///   if check_path_permission(operation, path, principal_capability, ...) != ALLOW: return DENY
///   return check_path_permission(operation, path, ceiling, ...)
/// ```
///
/// ⛔ **A single [`check_path_permission`] call is NOT row 1**, in either
/// direction (§6.3): *"on the principal's capability alone it omits the
/// ceiling, and on the handler's grant alone it is the substitution §6.8
/// forbids."* Row **2** — an access on the handler's own behalf — is the single
/// call, on `ctx.handler_grant`, and stays [`check_path_permission`].
///
/// ⛔ **`principal_capability` is the principal's, never a propagated one.** It
/// is the live caller's **verified** capability, or a **standing** capability a
/// principal armed for this handler (an installation grant, a continuation's
/// `dispatch_capability`). The propagated `caller_capability` is attribution —
/// measured in this tree as an inbox deliver token arriving at `system/tree:put`
/// four hops after the delivery that minted it. The two are the same value on
/// the wire and different values everywhere else, which is why the context
/// carries them in **separate fields** and this parameter is filled from the
/// principal one.
///
/// **Frames (PR-8), and they differ between the two calls.** The principal's
/// `resources` patterns canonicalize against **its own granter**
/// (`principal_granter_peer_id`, resolved from the envelope at the call site);
/// the ceiling's canonicalize against the **local** peer, always — see
/// [`ServeBound`]. Passing one frame for both is the V1' escalation on the
/// principal half and a no-op on the ceiling half, so the asymmetry is in the
/// signature rather than in a comment.
///
/// **Which failure, for the caller:** this returns a plain verdict. §6.8 gives
/// both halves the same refusal — the ceiling is not a different error code,
/// because *"a bound confers nothing"* and telling a caller which of the two
/// refused leaks the handler's declared reach.
pub fn check_caller_path(
    operation: &str,
    path: &str,
    principal_capability: &CapabilityToken,
    ceiling: &ServeBound,
    handler_pattern: &str,
    local_peer_id: &str,
    principal_granter_peer_id: &str,
) -> bool {
    if !grants_admit_path(
        operation,
        path,
        &principal_capability.grants,
        handler_pattern,
        local_peer_id,
        principal_granter_peer_id,
    ) {
        return false;
    }
    grants_admit_path(
        operation,
        path,
        ceiling.grants(),
        handler_pattern,
        local_peer_id,
        // The ceiling's frame is local by construction (see `ServeBound`).
        local_peer_id,
    )
}

// ---------------------------------------------------------------------------
// Attenuation (§5.6)
// ---------------------------------------------------------------------------

/// Check that a child capability is a valid attenuation of its parent.
///
/// The child can only restrict, never amplify — every child grant must be
/// covered by some parent grant, and expiration cannot exceed parent's.
///
/// **Self-issued frame:** both caps' peer-relative resource patterns
/// canonicalize against `local_peer_id`. Correct when granter == local peer at
/// every link (the dominant self-issued path: capability/role handlers minting
/// from the caller's own cap). For a delegation **chain** whose links have
/// *different* granters, use [`is_attenuated_framed`] — V7 §5.5a requires each
/// link's resources to canonicalize against its OWN granter's namespace.
pub fn is_attenuated(
    child: &CapabilityToken,
    parent: &CapabilityToken,
    local_peer_id: &str,
) -> bool {
    is_attenuated_inner(child, parent, local_peer_id, local_peer_id, local_peer_id)
}

/// Per-link granter-frame attenuation check (V7 §5.5a / §PR-8 — the chain-walk
/// surface, distinct from the dispatch boundary).
///
/// Identical to [`is_attenuated`] except each cap's **resource** patterns
/// canonicalize against ITS OWN granter's peer_id — `child_granter_peer_id`
/// for the child cap, `parent_granter_peer_id` for the parent. Per V7 §5.5 a
/// bare `*` means `/{granter_peer_id}/*` (the granter's own namespace), so a
/// foreign-granted bare `*` in a parent link no longer silently covers the
/// verifier's namespace — the V1' authority-escalation the cohort confirmed.
/// Handlers, operations, and peers carry no peer-id namespace semantics and
/// stay on `local_peer_id`. `verify_capability_chain` derives both granter
/// peer_ids from the chain's included identities and calls this; self-issued
/// callers use [`is_attenuated`] (granter == local at every link).
pub fn is_attenuated_framed(
    child: &CapabilityToken,
    parent: &CapabilityToken,
    child_granter_peer_id: &str,
    parent_granter_peer_id: &str,
    local_peer_id: &str,
) -> bool {
    is_attenuated_inner(
        child,
        parent,
        child_granter_peer_id,
        parent_granter_peer_id,
        local_peer_id,
    )
}

/// §5.5a **surface 4** — a mint at a caller's request (`POST-0.8.3.31-A`
/// DRAFT 2 §1, X-12): `canon(minted, P) ⊆ canon(presented, granter(presented))`.
///
/// What this peer is about to sign is read in **this** peer's frame; the
/// capability the caller presented is read in **its granter's**. Resources
/// only: handlers, operations and the `peers` default stay local on both sides
/// (§5.4, §1.4), which [`is_attenuated_framed`] already does.
///
/// ⛔ **Both single-frame readings escalate.** Reading both sides locally (what
/// every mint site here did, through [`is_attenuated`]) let a caller holding
/// X's leaf `data/*` mint `/{P}/data/*`, which nobody in its chain held, and
/// refused the legitimate `/{X}/data/sub/*`. Reading both in the caller's frame
/// admits a mint the caller's granter never wrote.
///
/// The presented frame: a capability **this peer granted**
/// (`local_identity_hash`) or a multi-signature root is read locally (§1.3 item
/// 4); any other single-sig granter resolves through `lookup` to its
/// `system/peer` entity, and **an unresolvable granter refuses** — it never
/// defaults to the local frame, which is the escalation this closes.
///
/// Sites (§1.3 item 7): `request`'s floor, `configure`, `register`, ROLE's
/// assign / define / re-derive, IDENTITY `configure`, CONTINUATION install's
/// `deliver_to`. **Not** `delegate` (surface 2 bounds it by its parent link),
/// and **not** a policy ceiling, which is this peer's own and local-both.
pub fn mint_within_presented<'a>(
    minted: &CapabilityToken,
    presented: &CapabilityToken,
    local_peer_id: &str,
    local_identity_hash: &Hash,
    lookup: impl FnOnce(&Hash) -> Option<&'a entity_entity::Entity>,
) -> bool {
    let presented_frame = if presented.granter.as_single() == Some(local_identity_hash) {
        Some(local_peer_id.to_string())
    } else {
        resolve_granter_peer_id(&presented.granter, local_peer_id, lookup)
    };
    let Some(presented_frame) = presented_frame else {
        return false;
    };
    is_attenuated_framed(
        minted,
        presented,
        local_peer_id,
        &presented_frame,
        local_peer_id,
    )
}

fn is_attenuated_inner(
    child: &CapabilityToken,
    parent: &CapabilityToken,
    child_granter_peer_id: &str,
    parent_granter_peer_id: &str,
    local_peer_id: &str,
) -> bool {
    // Every child grant must be covered by some parent grant
    for child_grant in &child.grants {
        if !grant_covered_by(
            child_grant,
            &parent.grants,
            child_granter_peer_id,
            parent_granter_peer_id,
            local_peer_id,
        ) {
            return false;
        }
    }

    // Child expiration must not exceed parent's
    if let Some(parent_exp) = parent.expires_at {
        match child.expires_at {
            // ⛔ **REFUSED, and this arm has now been reversed TWICE `[MUST]`**
            // (revision 14: *"Landed §5.6's nil-vs-finite rule stands
            // unchanged: a link with no `expires_at` under a parent that has
            // one is refused, as one expiring after its parent is."*).
            //
            // | revision | a child with no `expires_at` under an expiring parent |
            // |---|---|
            // | landed §5.6 | **refused** |
            // | 5 (ruling Q-13) | **accepted** — *"an absent field is not a later value, and the link is dead when its parent is, because every link is checked"* |
            // | 13 | accepted **outside** `max_delegation_ttl` too, and go's `-10-11-c` §3 told rust, py and keystone to check theirs for it |
            // | **14** | **refused again**, and go's revision-13 advice is explicitly withdrawn |
            //
            // ⚠ **Revision 5's argument was not wrong; it was traded away.**
            // S-7 does check every link and S-8 does run the predicate on each,
            // so the parent's own expiry really does kill the chain. Revision 14
            // keeps the refusal anyway — landed §5.6 is the conservative rule
            // and the accept arm bought nothing a delegator needed. **The
            // reasoning being sound is not the same as the rule surviving.**
            //
            // ⚠ **We followed go's revision-13 advice before go withdrew it**,
            // which is the whole argument for building from the proposal rather
            // than from a relay: this seat had the accept arm from revision 5,
            // go's `-10-11-c` confirmed it, and revision 14 reverses both.
            None => return false,
            Some(child_exp) if child_exp > parent_exp => return false,
            _ => {}
        }
    }

    true
}

/// Check if a child grant is covered by any parent grant.
fn grant_covered_by(
    child_grant: &GrantEntry,
    parent_grants: &[GrantEntry],
    child_granter_peer_id: &str,
    parent_granter_peer_id: &str,
    local_peer_id: &str,
) -> bool {
    parent_grants.iter().any(|pg| {
        grant_subset(
            child_grant,
            pg,
            child_granter_peer_id,
            parent_granter_peer_id,
            local_peer_id,
        )
    })
}

/// Check if a child grant is a subset of a parent grant (all four dimensions).
///
/// Per V7 §5.5a / §PR-8, only the **resource** dimension is granter-frame-
/// relative: child resources canonicalize against `child_granter_peer_id`,
/// parent resources against `parent_granter_peer_id`. Handlers, operations,
/// and peers have no peer-id namespace semantics and stay on `local_peer_id`
/// for both sides (existing behavior).
fn grant_subset(
    child: &GrantEntry,
    parent: &GrantEntry,
    child_granter_peer_id: &str,
    parent_granter_peer_id: &str,
    local_peer_id: &str,
) -> bool {
    // ⛔ **§5.6 `grant_readable`, and the per-PAIR position is the rule, not an
    // implementation detail** (0.8.3.24, keystone G-5). An unreadable grant
    // covers nothing and is covered by nothing — but the verdict belongs
    // *here*, on the pair, and not one level up on the token: `grant_covered_by`
    // reaches this through `.any()` over the parent grants, so an unreadable
    // parent grant disqualifies **itself** while a readable sibling parent grant
    // can still cover the child. Lifting this check to `is_attenuated_inner` (or
    // refusing the whole token at decode, which is what this tree did before
    // `0.8.3.24`) is fail-closed and WRONG: it voids the readable sibling, and
    // go measured exactly that failure building its own copy.
    if !grant_readable(child) || !grant_readable(parent) {
        return false;
    }

    if !grant_axes_subset(
        child,
        parent,
        child_granter_peer_id,
        parent_granter_peer_id,
        local_peer_id,
    ) {
        return false;
    }

    // Constraint attenuation (§5.6): child MUST retain all parent constraint keys
    // with byte-identical values. Child MAY add new constraint keys (narrows).
    let empty_map = std::collections::BTreeMap::new();
    let parent_constraints = parent.constraints.as_ref().unwrap_or(&empty_map);
    let child_constraints = child.constraints.as_ref().unwrap_or(&empty_map);
    for (key, parent_val) in parent_constraints {
        match child_constraints.get(key) {
            None => return false, // Key dropped — escalation
            Some(child_val) if !cbor_bytes_equal(parent_val, child_val) => return false, // Value changed
            _ => {} // Key present, value identical
        }
    }

    // Allowance attenuation (§5.6): child MUST NOT add keys parent doesn't have.
    // Child MAY remove allowance keys (narrows).
    let parent_allowances = parent.allowances.as_ref().unwrap_or(&empty_map);
    let child_allowances = child.allowances.as_ref().unwrap_or(&empty_map);
    for (key, child_val) in child_allowances {
        match parent_allowances.get(key) {
            None => return false, // Key added — escalation
            Some(parent_val) if !cbor_bytes_equal(parent_val, child_val) => return false, // Value changed
            _ => {} // Key present, value identical
        }
    }

    true
}

/// The **four-axis** half of [`grant_subset`] — handlers, operations,
/// resources, peers — without §5.6's constraint/allowance attenuation.
///
/// Split out because the §3 advertisement filter names exactly these four
/// (see [`advertisement_covers`]) while delegation attenuation needs both
/// halves. Delegation's behavior is unchanged: `grant_subset` calls this first
/// and then applies §5.6 as before.
fn grant_axes_subset(
    child: &GrantEntry,
    parent: &GrantEntry,
    child_granter_peer_id: &str,
    parent_granter_peer_id: &str,
    local_peer_id: &str,
) -> bool {
    // Handlers: no §PR-8 frame — both sides canonicalize under local_peer_id.
    if !scope_subset_path(
        &child.handlers,
        &parent.handlers,
        local_peer_id,
        local_peer_id,
    ) {
        return false;
    }
    if !scope_subset_id(&child.operations, &parent.operations) {
        return false;
    }
    // Resources: §PR-8 per-link granter frame (child vs parent granter).
    if !scope_subset_path(
        &child.resources,
        &parent.resources,
        child_granter_peer_id,
        parent_granter_peer_id,
    ) {
        return false;
    }
    // ⚠ **The `peers` comparison here is LITERAL on purpose, and that is a
    // ruling rather than an oversight.** 0.8.2.29 / 0.8.3.20 put §1.5 form
    // canonicalization on the `peers` MATCH (§3.6 rule 4, `check_permission` /
    // `check_grant_covers` — see `peers_dimension_admits`). arch examined this
    // site when folding 0.8.3.20 and left it: *"`scope_subset`'s literal
    // `peers` comparison was examined and not changed. A form mismatch there
    // refuses an attenuation, which costs availability and grants nothing."*
    //
    // So do NOT "finish the sweep" by routing this through
    // `resolve_peer_scope`. The direction is what decides it: at a match, a
    // form mismatch on an `exclude` ADMITS a peer (authority); at a subset
    // test, it refuses a delegation (availability). Same function name, two
    // positions, opposite dispositions — which is the lesson 0.8.2.21 taught on
    // the path-scope surface and this is its id-scope twin.
    //
    // `advertisement_covers` reuses this relation and inherits the same reading.
    let default_peers = IdScope::new(vec![local_peer_id.into()]);
    let child_peers = child.peers.as_ref().unwrap_or(&default_peers);
    let parent_peers = parent.peers.as_ref().unwrap_or(&default_peers);
    scope_subset_id(child_peers, parent_peers)
}

/// Does an advertised served-scope **cover** a grant entry?
///
/// The §4.4 / EXTENSION-SIGNALING §6.5 (b) *advertisement filter* (arch ruling
/// 2026-08-05): an assembled entry is retained iff some advertised entry covers
/// it under the **same four-axis `scope_subset` relation the chain uses for
/// attenuation** — i.e. [`grant_subset`], the one already used for delegation.
/// Exact-op-match and namespace-prefix-match are explicitly non-conformant, so
/// this deliberately reuses the relation rather than re-deriving a filter.
///
/// **Four axes only.** The ruling says *four-axis*, so this uses
/// [`grant_axes_subset`], not `grant_subset` — §5.6's allowance rule ("child
/// MUST NOT add keys the parent lacks") is right for delegation and wrong here:
/// a handler manifest expresses no allowances, so applying it would drop every
/// operator-authored entry carrying one, silently and entry-wide.
///
/// **Entry-level, and drop-not-narrow.** An entry that is only partly covered
/// is dropped whole; rewriting its scope would hand the counterpart a grant no
/// operator authored.
///
/// All three granter frames collapse to `local_peer_id`: the advertised scope
/// and the assembled entry are both authored by *this* peer at the same moment,
/// so §PR-8's per-link granter frame has no two links to distinguish.
pub fn advertisement_covers(
    advertised: &[GrantEntry],
    entry: &GrantEntry,
    local_peer_id: &str,
) -> bool {
    // UNIVERSAL-HANDLER CARVE-OUT — the boundary the ruling does not address.
    //
    // An advertised served-scope is a finite set of registered handlers, so no
    // union of advertised entries can cover a `handlers: ["*"]` claim. Under a
    // literal "uncovered entries drop, not narrow", every open-access grant is
    // deleted and such a peer hands its counterparts exactly nothing.
    //
    // That does not close a divergence — the ruling's worked example is a
    // *narrower* mismatch (`system/tree:put` against an advertised `foo/*`),
    // which is what the four-axis relation genuinely fixes. A `*` grant
    // dispatched at a registered handler works, and at an unregistered one 404s
    // — the same outcome an absent grant reaches one layer later.
    //
    // So bare `*` is retained iff this peer serves anything at all: "backed by
    // whatever we serve", not "always backed". `entity-core-go` reached the same
    // carve-out independently (`advertisedCovers`, `core/protocol/connect.go`)
    // and routed it; this is convergence on their landed shape, not two
    // implementations agreeing by construction. Routed to arch — if the literal
    // reading is ruled, this block deletes and the pin below changes with it.
    if entry.handlers.include.iter().any(|p| p == "*") {
        return !advertised.is_empty();
    }
    advertised
        .iter()
        .any(|a| grant_axes_subset(entry, a, local_peer_id, local_peer_id, local_peer_id))
}

/// Compare two ciborium::Values by their canonical CBOR encoding.
fn cbor_bytes_equal(a: &ciborium::Value, b: &ciborium::Value) -> bool {
    let mut buf_a = Vec::new();
    let mut buf_b = Vec::new();
    if ciborium::into_writer(a, &mut buf_a).is_err() {
        return false;
    }
    if ciborium::into_writer(b, &mut buf_b).is_err() {
        return false;
    }
    buf_a == buf_b
}

/// Check if child PathScope is a subset of parent PathScope (§5.6).
///
/// Each side canonicalizes its peer-relative patterns against its OWN frame
/// (V7 §5.5a / §PR-8): child against `child_canon_peer_id`, parent against
/// `parent_canon_peer_id`. For dimensions where §PR-8 does not apply (handlers),
/// callers pass the same `local_peer_id` for both — one frame, behavior
/// unchanged.
fn scope_subset_path(
    child: &PathScope,
    parent: &PathScope,
    child_canon_peer_id: &str,
    parent_canon_peer_id: &str,
) -> bool {
    // Every child include must be covered by some parent include.
    // An unmatchable child include (NEVER_MATCH) is covered by nothing and
    // denies — the same answer the `Option` form gave, for the same reason.
    for ci in &child.include {
        let cc = canonicalize(ci, child_canon_peer_id);
        if !parent
            .include
            .iter()
            .any(|pi| matches_pattern(&cc, &canonicalize(pi, parent_canon_peer_id)))
        {
            return false;
        }
    }

    // Child must inherit ALL parent excludes. An unmatchable parent exclude is
    // inherited by nothing and denies — again unchanged, and deliberately left
    // strict: §5.6 is not among §5.4's three ruled consumers of NEVER_MATCH,
    // and refusing an attenuation we cannot reason about costs a delegation
    // rather than a grant.
    for pe in &parent.exclude {
        let cp = canonicalize(pe, parent_canon_peer_id);
        let child_has = child
            .exclude
            .iter()
            .any(|ce| matches_pattern(&cp, &canonicalize(ce, child_canon_peer_id)));
        if !child_has {
            return false;
        }
    }

    true
}

/// Check if child IdScope is a subset of parent IdScope (§5.2, §5.6).
///
/// id-scope compares literally — no canonicalization frame, unlike
/// [`scope_subset_path`].
fn scope_subset_id(child: &IdScope, parent: &IdScope) -> bool {
    // Every child include must be covered by some parent include
    for ci in &child.include {
        if !parent.include.iter().any(|pi| matches_id_pattern(ci, pi)) {
            return false;
        }
    }

    // Child must inherit ALL parent excludes
    for pe in &parent.exclude {
        let child_has = child.exclude.iter().any(|ce| matches_id_pattern(pe, ce));
        if !child_has {
            return false;
        }
    }

    true
}

// ---------------------------------------------------------------------------
// Delegation caveats (§5.7)
// ---------------------------------------------------------------------------

/// Check delegation caveats from parent against child capability.
pub fn check_delegation_caveats(
    parent: &CapabilityToken,
    child: &CapabilityToken,
    depth: u64,
) -> bool {
    caveats_hold(parent, child, depth, Some(&validity::Clocks::now()))
}

/// [`check_delegation_caveats`] at a **sender** presenting a credential the
/// target minted (`-A`, post-`0.8.3.37`): `max_delegation_ttl` is measured as
/// the link's `expires_at` less its own `created_at`, **unclamped**. The
/// `now + S` bound reads this peer's clock, and is the target's, on arrival.
pub fn check_delegation_caveats_as_sender(
    parent: &CapabilityToken,
    child: &CapabilityToken,
    depth: u64,
) -> bool {
    caveats_hold(parent, child, depth, None)
}

/// `clocks` is the verifier's `F`/`S`, or `None` at a sender (no clock read).
fn caveats_hold(
    parent: &CapabilityToken,
    child: &CapabilityToken,
    depth: u64,
    clocks: Option<&validity::Clocks>,
) -> bool {
    let caveats = match &parent.delegation_caveats {
        None => return true,
        Some(c) => c,
    };

    // ⛔ **S-13: a restriction this verifier does not understand DENIES.** A
    // parent whose caveats carry a key we cannot read may be narrowing
    // delegation in a way we cannot honour, so we cannot authorize the
    // delegation at all. The chain walk refuses such a link outright
    // (`verify_capability_chain`); this arm is the mint/delegate-time half,
    // where the granter is still present to be told.
    if caveats.has_unknown_restriction() {
        return false;
    }

    if caveats.no_delegation == Some(true) {
        return false;
    }

    if let Some(max_depth) = caveats.max_delegation_depth {
        if depth >= max_depth {
            return false;
        }
    }

    if let Some(max_ttl) = caveats.max_delegation_ttl {
        match child.expires_at {
            // *"under a `max_delegation_ttl` caveat a link with no
            // `expires_at` is refused"* (S-8) — an infinite lifetime exceeds
            // any finite limit.
            //
            // ⚠ **This arm is correct ONLY under the caveat.** Rev 5:
            // *"**Outside that caveat, a link with no `expires_at` under a
            // parent that has one is accepted** — an absent field is not a
            // later value, and the link is dead when its parent is, because
            // every link is checked."* `is_attenuated` owns that comparison;
            // refusing it there would be the reading arch declined (Q-13).
            None => return false,
            Some(exp) => {
                // ⛔ **Measured from `min(created_at, F + S)` `[MUST]`** (S-8).
                // `exp - created_at` let a delegate set `created_at =
                // expires_at − max_delegation_ttl` and take any lifetime it
                // liked: *"a bound is a bound only if the party it constrains
                // cannot choose the clock it is measured on."*
                let child_ttl = match clocks {
                    Some(clocks) => validity::child_ttl_ms(child.created_at, exp, clocks),
                    None => exp.saturating_sub(child.created_at),
                };
                if child_ttl > max_ttl {
                    return false;
                }
            }
        }
    }

    true
}

// ---------------------------------------------------------------------------
// CBOR encode/decode for CapabilityToken
// ---------------------------------------------------------------------------

impl CapabilityToken {
    /// Validate well-formedness of the cap (SEC-18 / M3 / V7 v7.39 PR-3).
    ///
    /// Defense-in-depth check intended to be called by mint-time call sites
    /// (role assign/delegate, custom cap-issuance handlers). Mirrors Go's
    /// `CapabilityTokenData.ValidateStructure`. Returns:
    /// - `Invalid` for the M3 multi-sig parent constraint
    /// - `Invalid` (with an `unresolvable_grantee` marker in the message)
    ///   for a zero-hash grantee — never resolves to a `system/peer` entity,
    ///   so the cap would fail chain-walk under PR-3 anyway.
    ///
    /// Chain-walk in `core/protocol/verify.rs::verify_capability_chain` is
    /// the load-bearing enforcement; this method just lets issuers fail
    /// fast at mint time instead of leaving a dud cap bound in the tree.
    pub fn validate_structure(&self) -> Result<(), CapabilityError> {
        if let Granter::Multi(multi) = &self.granter {
            if self.parent.is_some() {
                return Err(CapabilityError::Invalid(
                    "multi-sig capability MUST have parent: null (M3)".into(),
                ));
            }
            multi.validate()?;
        }
        if self.grantee.is_zero() {
            return Err(CapabilityError::Invalid(
                "unresolvable_grantee: capability grantee MUST be a non-zero \
                 hash (SEC-18 / V7 v7.39 PR-3)"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Encode to ECF bytes suitable for creating an entity.
    ///
    /// Fallible since 0.8.3.24: it refuses a token carrying an unreadable grant
    /// (see [`encode_grant_entry`]).
    pub fn to_ecf(&self) -> Result<Vec<u8>, CapabilityError> {
        use entity_ecf::{text, uinteger, Value};

        let mut entries = Vec::new();

        // created_at
        entries.push((text("created_at"), uinteger(self.created_at)));

        // delegation_caveats
        if let Some(ref dc) = self.delegation_caveats {
            entries.push((text("delegation_caveats"), dc.to_value()));
        }

        // expires_at
        if let Some(exp) = self.expires_at {
            entries.push((text("expires_at"), uinteger(exp)));
        }

        // grantee
        entries.push((
            text("grantee"),
            Value::Bytes(self.grantee.to_bytes().to_vec()),
        ));

        // granter — polymorphic per M1/M8: bstr for single-sig, map for multi-sig
        entries.push((text("granter"), encode_granter(&self.granter)));

        // grants
        let grants: Vec<Value> = self
            .grants
            .iter()
            .map(|g| g.to_value())
            .collect::<Result<_, _>>()?;
        entries.push((text("grants"), Value::Array(grants)));

        // minted_under — S-15 rule 3's link (B C-10). Optional, and absent
        // means *nobody's request minted this*, which is the case for every
        // token a peer writes for itself and for every link of a chain.
        if let Some(ref m) = self.minted_under {
            entries.push((text("minted_under"), Value::Bytes(m.to_bytes().to_vec())));
        }

        // nonce — -K §3.6, absent when there is none (one value, one encoding)
        if let Some(ref n) = self.nonce {
            entries.push((text("nonce"), Value::Bytes(n.as_bytes().to_vec())));
        }

        // not_before
        if let Some(nb) = self.not_before {
            entries.push((text("not_before"), uinteger(nb)));
        }

        // parent
        if let Some(ref p) = self.parent {
            entries.push((text("parent"), Value::Bytes(p.to_bytes().to_vec())));
        }

        Ok(entity_ecf::to_ecf(&Value::Map(entries)))
    }

    /// Create an entity from this capability token: a **child link in its
    /// parent's format**, read off the parent's `content_hash`; a root under the
    /// process home `content_hash_format` ([`entity_hash::default_hash_format`]
    /// — V7 §1.2). Connection caps minted under a negotiated active format
    /// (§4.5a) use [`CapabilityToken::to_entity_with_format`] instead.
    ///
    /// ⛔ **A child takes its parent's format** (R-23a-2 (a), ruled before the
    /// tag: *"an entity a peer received, carries, keeps, rebuilds or delegates
    /// stays in the format its `content_hash` declares"*; §5.5's freeze). Every
    /// child mint — `mint_reattenuated`, CAPABILITY and ROLE `delegate`, ROLE's
    /// derived token — minted under the home, so a chain whose parent another
    /// peer authored at another format was refused at its own verifier.
    pub fn to_entity(&self) -> Result<entity_entity::Entity, CapabilityError> {
        self.to_entity_with_format(self.link_format())
    }

    /// The format [`Self::to_entity`] authors this token under: its parent's,
    /// for a child; the home, for a root.
    pub fn link_format(&self) -> u8 {
        self.parent
            .map(|p| p.format_code())
            .unwrap_or_else(entity_hash::default_hash_format)
    }

    /// Create an entity from this capability token under an explicit
    /// `content_hash_format` (V7 §4.5a — mint connection caps under the
    /// negotiated active format). A cap chain has a self-consistent format
    /// (§5.5 freeze), so every link a peer mints for a connection uses the
    /// connection's active format.
    pub fn to_entity_with_format(
        &self,
        format_code: u8,
    ) -> Result<entity_entity::Entity, CapabilityError> {
        // ⛔ A chain has one format (§5.5 freeze): a child authored under any
        // other than its parent's is refused here, where it is built, rather
        // than at the verifier that cannot walk it.
        if let Some(parent) = self.parent {
            if parent.format_code() != format_code {
                return Err(CapabilityError::Invalid(format!(
                    "a child link is authored in its parent's format ({}), not {}",
                    parent.format_code(),
                    format_code
                )));
            }
        }
        let data = self.to_ecf()?;
        entity_entity::Entity::new_with_format(entity_types::TYPE_CAP_TOKEN, data, format_code)
            .map_err(|e| CapabilityError::EntityError(e.to_string()))
    }

    /// Decode a CapabilityToken from an entity.
    pub fn from_entity(entity: &entity_entity::Entity) -> Result<Self, CapabilityError> {
        if entity.entity_type != entity_types::TYPE_CAP_TOKEN {
            return Err(CapabilityError::Invalid(format!(
                "expected {}, got {}",
                entity_types::TYPE_CAP_TOKEN,
                entity.entity_type
            )));
        }

        let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice())
            .map_err(|e| CapabilityError::Invalid(e.to_string()))?;
        let map = value
            .as_map()
            .ok_or_else(|| CapabilityError::Invalid("capability data must be a map".into()))?;

        let mut grants = None;
        let mut granter = None;
        let mut grantee = None;
        let mut parent = None;
        let mut minted_under = None;
        let mut created_at = None;
        let mut expires_at = None;
        let mut not_before = None;
        let mut delegation_caveats = None;
        let mut nonce = None;

        for (k, v) in map {
            match k.as_text() {
                // ⛔ **A GRANT SET THAT IS NULL, ABSENT OR EMPTY AUTHORIZES
                // NOTHING — IT IS NOT A DECODE ERROR `[MUST]`** (§3.3; arch
                // R-18-2, post-`0.8.3.29`).
                //
                // ⚠ **Measured by go's validator, and it blocked FOUR of its
                // rows at this seat.** Our answer was `400
                // "verification_failed"` where `403 capability_denied` is
                // owed; because that answer came from the *control* leg, the
                // rows reported *"the control failed, so the row is not
                // driven"* — D-14, F128, D-10 and D-16 all unmeasurable here
                // for one shared cause, which reads as four defects.
                //
                // ⭐ **`verification_failed` is the code arch has just ruled
                // does not exist:** §3.3 names it only as a catch-all that
                // *"MUST NOT"* be surfaced on an authorization path. This
                // tree already learned that lesson one level down —
                // `grant_readable.rs`'s G-2: *"The grant is signed and the
                // chain is sound; what fails is what it AUTHORIZES, so the
                // refusal has to arrive through the ordinary no-grant-matched
                // fallthrough as `403 capability_denied`."* The same sentence
                // is true of the grant LIST and nobody carried it up.
                //
                // ⚠ **The input is real and it is go's, measured not
                // inferred:** `CapabilityTokenData.Grants` carries no
                // `MarshalCBOR`, so a **nil** Go slice encodes as CBOR `null`
                // (`f6`) where an empty one encodes `[]` (`80`) — go's own
                // `CapabilityScope.MarshalCBOR` exists to stop exactly that
                // one field down. Routed back; this seat fails closed either
                // way, which is what [ADR-0002]'s robustness and §3.3's code
                // discipline both require.
                Some("grants") => {
                    grants = Some(match v.as_array() {
                        Some(arr) => {
                            let mut entries = Vec::new();
                            for item in arr {
                                entries.push(decode_grant_entry(item)?);
                            }
                            entries
                        }
                        // `null` — the one non-array spelling that means
                        // *nothing here*. Any OTHER non-array value (a text,
                        // an integer, a map) is still a malformed token and
                        // still `Invalid`: a type confusion is not an empty
                        // set, and collapsing the two would make a garbled
                        // capability read as a well-formed powerless one.
                        None if v.is_null() => Vec::new(),
                        None => {
                            return Err(CapabilityError::Invalid(
                                "grants must be an array (or absent/null, which grants \
                                 nothing)"
                                    .into(),
                            ))
                        }
                    });
                }
                Some("granter") => {
                    granter = Some(decode_granter(v)?);
                }
                Some("grantee") => {
                    if let Some(b) = v.as_bytes() {
                        grantee = Some(
                            Hash::from_bytes(b)
                                .map_err(|e| CapabilityError::Invalid(e.to_string()))?,
                        );
                    }
                }
                Some("parent") => {
                    if let Some(b) = v.as_bytes() {
                        parent = Some(
                            Hash::from_bytes(b)
                                .map_err(|e| CapabilityError::Invalid(e.to_string()))?,
                        );
                    }
                }
                Some("minted_under") => {
                    if let Some(b) = v.as_bytes() {
                        minted_under = Some(
                            Hash::from_bytes(b)
                                .map_err(|e| CapabilityError::Invalid(e.to_string()))?,
                        );
                    }
                }
                Some("created_at") => {
                    created_at = decode_temporal_field(v, "created_at")?;
                }
                Some("expires_at") => {
                    expires_at = decode_temporal_field(v, "expires_at")?;
                }
                Some("not_before") => {
                    not_before = decode_temporal_field(v, "not_before")?;
                }
                Some("delegation_caveats") => {
                    if !v.is_null() {
                        delegation_caveats = Some(decode_delegation_caveats(v));
                    }
                }
                // -K §3.6: `primitive/bytes`, optional. Kept as carried so the
                // token re-encodes to its own bytes; `null` is absent (our
                // optional-field convention), any other type is malformed.
                Some("nonce") => {
                    if let Some(b) = v.as_bytes() {
                        nonce = Some(Nonce::from_wire(b.clone()));
                    } else if !v.is_null() {
                        return Err(CapabilityError::Invalid(
                            "nonce must be bytes (primitive/bytes)".into(),
                        ));
                    }
                }
                _ => {}
            }
        }

        Ok(CapabilityToken {
            // Absent is the same fact as `null` and as `[]` — a token that
            // grants nothing, refused by scope, never by the decoder. See the
            // `grants` arm above.
            grants: grants.unwrap_or_default(),
            granter: granter.ok_or_else(|| CapabilityError::Invalid("missing granter".into()))?,
            grantee: grantee.ok_or_else(|| CapabilityError::Invalid("missing grantee".into()))?,
            parent,
            minted_under,
            created_at: created_at
                .ok_or_else(|| CapabilityError::Invalid("missing created_at".into()))?,
            expires_at,
            not_before,
            delegation_caveats,
            nonce,
        })
    }
}

/// Decode one of the token's `primitive/uint` millisecond fields
/// (`created_at` / `expires_at` / `not_before`).
///
/// **A value that does not fit `u64` is malformed, not absent.** Reading it as
/// absent is fail-*open* on the one field that bounds a token's life: an
/// `expires_at` a peer minted at arbitrary precision (`created_at + ttl_ms`
/// with no overflow check — the CAP-6 defect) would land here as "no expiry"
/// and hand the grantee an immortal cap, while a `u64` implementation that
/// refuses to decode it — go does — sees a malformed token. Two peers reading
/// one token two ways is exactly what §5.10 cross-peer determinism forbids, so
/// this refuses too. §5.6's rule is that an unrepresentable term is **absent**
/// on the wire, and only the minter can make it so.
///
/// `null` stays legal: our optional-field convention is *SHOULD be absent, null
/// is valid*, and both spell "no bound".
fn decode_temporal_field(v: &ciborium::Value, field: &str) -> Result<Option<u64>, CapabilityError> {
    if v.is_null() {
        return Ok(None);
    }
    let i = v.as_integer().ok_or_else(|| {
        CapabilityError::Invalid(format!("{field} must be an integer (primitive/uint)"))
    })?;
    u64::try_from(i).map(Some).map_err(|_| {
        CapabilityError::Invalid(format!(
            "{field} does not fit primitive/uint — an unrepresentable temporal value MUST be \
             absent on the wire, never carried at arbitrary precision, wrapped, or saturated"
        ))
    })
}

impl GrantEntry {
    fn to_value(&self) -> Result<entity_ecf::Value, CapabilityError> {
        encode_grant_entry(self)
    }
}

/// Encode a grant entry to ECF CBOR. Public so consumer extensions
/// (identity peer-config, role) can serialize grants without a full
/// CapabilityToken round-trip.
pub fn encode_grant_entry(g: &GrantEntry) -> Result<entity_ecf::Value, CapabilityError> {
    use entity_ecf::{text, Value};

    // ⛔ **An unreadable grant is NEVER re-encoded** (0.8.3.24; go's `-a` §3
    // item 3). Once an ill-typed grant is *marked* rather than rejected, every
    // encoder becomes a forgery risk: the ill-typed value was normalized away at
    // decode, so re-encoding emits a **well-formed grant the granter never
    // signed** — narrower or wider than the original, and indistinguishable
    // from an authentic one downstream. `bindings/sdk/src/role.rs` is the live
    // decode→re-encode path in this tree, which is why this returns a `Result`
    // rather than trusting its callers: the signature is the enforcement point,
    // and the compiler names every site.
    if !grant_readable(g) {
        return Err(CapabilityError::Invalid(
            "refusing to re-encode an unreadable grant: the ill-typed value was \
             normalized at decode, so the output would be a well-formed grant \
             the granter never signed (§5.2 grant_readable, 0.8.3.24)"
                .into(),
        ));
    }

    let mut entries = Vec::new();
    if let Some(ref allowances) = g.allowances {
        entries.push((text("allowances"), string_map_to_ecf(allowances)));
    }
    if let Some(ref constraints) = g.constraints {
        entries.push((text("constraints"), string_map_to_ecf(constraints)));
    }
    entries.push((text("handlers"), scope_to_value_path(&g.handlers)));
    entries.push((text("operations"), scope_to_value_id(&g.operations)));
    if let Some(ref peers) = g.peers {
        entries.push((text("peers"), scope_to_value_id(peers)));
    }
    entries.push((text("resources"), scope_to_value_path(&g.resources)));
    Ok(Value::Map(entries))
}

/// Convert a BTreeMap<String, ciborium::Value> to entity_ecf::Value for encoding.
fn string_map_to_ecf(
    map: &std::collections::BTreeMap<String, ciborium::Value>,
) -> entity_ecf::Value {
    use entity_ecf::{text, Value};
    Value::Map(
        map.iter()
            .map(|(k, v)| (text(k), ciborium_to_ecf(v)))
            .collect(),
    )
}

/// Convert a ciborium::Value to entity_ecf::Value for encoding in grant entries.
fn ciborium_to_ecf(val: &ciborium::Value) -> entity_ecf::Value {
    use entity_ecf::Value;
    match val {
        ciborium::Value::Null => Value::Null,
        ciborium::Value::Bool(b) => Value::Bool(*b),
        ciborium::Value::Integer(i) => {
            let n: i128 = (*i).into();
            entity_ecf::integer(n as i64)
        }
        ciborium::Value::Text(s) => Value::Text(s.clone()),
        ciborium::Value::Bytes(b) => Value::Bytes(b.clone()),
        ciborium::Value::Array(arr) => Value::Array(arr.iter().map(ciborium_to_ecf).collect()),
        ciborium::Value::Map(map) => Value::Map(
            map.iter()
                .map(|(k, v)| (ciborium_to_ecf(k), ciborium_to_ecf(v)))
                .collect(),
        ),
        ciborium::Value::Float(f) => Value::Float(*f),
        _ => Value::Null,
    }
}

fn scope_to_value_path(scope: &PathScope) -> entity_ecf::Value {
    use entity_ecf::{text, Value};
    let mut entries = Vec::new();
    if !scope.exclude.is_empty() {
        let exc: Vec<Value> = scope.exclude.iter().map(text).collect();
        entries.push((text("exclude"), Value::Array(exc)));
    }
    let inc: Vec<Value> = scope.include.iter().map(text).collect();
    entries.push((text("include"), Value::Array(inc)));
    Value::Map(entries)
}

fn scope_to_value_id(scope: &IdScope) -> entity_ecf::Value {
    use entity_ecf::{text, Value};
    let mut entries = Vec::new();
    if !scope.exclude.is_empty() {
        let exc: Vec<Value> = scope.exclude.iter().map(text).collect();
        entries.push((text("exclude"), Value::Array(exc)));
    }
    let inc: Vec<Value> = scope.include.iter().map(text).collect();
    entries.push((text("include"), Value::Array(inc)));
    Value::Map(entries)
}

/// Encode a `Granter` to ECF Value (M8).
///
/// - `Granter::Single(hash)` → CBOR byte string (major type 2)
/// - `Granter::Multi(multi)` → CBOR map (major type 5) with `signers` and `threshold`
///
/// No CBOR tags are emitted (ENTITY-CBOR-ENCODING.md §11).
pub fn encode_granter(granter: &Granter) -> entity_ecf::Value {
    use entity_ecf::{integer, text, Value};
    match granter {
        Granter::Single(h) => Value::Bytes(h.to_bytes().to_vec()),
        Granter::Multi(m) => {
            let signers: Vec<Value> = m
                .signers
                .iter()
                .map(|h| Value::Bytes(h.to_bytes().to_vec()))
                .collect();
            // ECF key order is alphabetical: audience, signers, threshold.
            let mut entries = Vec::with_capacity(3);
            // rev 6 (#13): a `system/hash`, so a 33-byte CBOR bstr
            // (`algorithm || digest`) exactly as every other `system/hash`
            // field is — never a text peer-id, and never a `{format, digest}`
            // record (§4.5's bstr extension).
            if let Some(aud) = m.audience.as_ref() {
                entries.push((text("audience"), Value::Bytes(aud.to_bytes().to_vec())));
            }
            entries.push((text("signers"), Value::Array(signers)));
            entries.push((text("threshold"), integer(m.threshold as i64)));
            Value::Map(entries)
        }
    }
}

/// Decode a `Granter` from a CBOR value (M8).
///
/// Branches on CBOR major type:
/// - byte string (`as_bytes`) → `Granter::Single`
/// - map (`as_map`) → `Granter::Multi`
/// - any other type (including tag-wrapped) → reject (M8 bans tags on data fields)
pub fn decode_granter(value: &ciborium::Value) -> Result<Granter, CapabilityError> {
    // Tag rejection (M8 / ENTITY-CBOR-ENCODING.md §11): test vector #18c.
    if matches!(value, ciborium::Value::Tag(_, _)) {
        return Err(CapabilityError::Invalid(
            "granter MUST NOT be CBOR-tagged (ENTITY-CBOR-ENCODING.md §11)".into(),
        ));
    }
    if let Some(b) = value.as_bytes() {
        let h = Hash::from_bytes(b).map_err(|e| CapabilityError::Invalid(e.to_string()))?;
        return Ok(Granter::Single(h));
    }
    if let Some(map) = value.as_map() {
        let mut signers: Option<Vec<Hash>> = None;
        let mut threshold: Option<u64> = None;
        let mut audience: Option<Hash> = None;
        for (k, v) in map {
            match k.as_text() {
                Some("audience") => {
                    // Decoded into `Option` so an absent one can be REFUSED by
                    // `validate` rather than being unrepresentable here — see
                    // the field's doc. An `audience` of the wrong CBOR type
                    // decodes to `None` and dies at the same gate; it is not
                    // repaired and not silently dropped.
                    //
                    // rev 6 (#13): a 33-byte `system/hash` bstr. A **text**
                    // `audience` is the rev-4 shape, and it decodes to `None`
                    // here — so a rev-4 root arriving at a rev-6 peer is
                    // refused as *audience absent* rather than mis-read, which
                    // is the fail-closed direction.
                    audience = v.as_bytes().and_then(|b| Hash::from_bytes(b).ok());
                }
                Some("signers") => {
                    let arr = v.as_array().ok_or_else(|| {
                        CapabilityError::Invalid("multi-granter signers must be an array".into())
                    })?;
                    let mut out = Vec::with_capacity(arr.len());
                    for item in arr {
                        let bytes = item.as_bytes().ok_or_else(|| {
                            CapabilityError::Invalid(
                                "multi-granter signer entries must be byte strings".into(),
                            )
                        })?;
                        out.push(
                            Hash::from_bytes(bytes)
                                .map_err(|e| CapabilityError::Invalid(e.to_string()))?,
                        );
                    }
                    signers = Some(out);
                }
                Some("threshold") => {
                    threshold = v.as_integer().and_then(|i| u64::try_from(i).ok());
                }
                _ => {}
            }
        }
        let signers = signers
            .ok_or_else(|| CapabilityError::Invalid("multi-granter missing signers".into()))?;
        let threshold = threshold
            .ok_or_else(|| CapabilityError::Invalid("multi-granter missing threshold".into()))?;
        return Ok(Granter::Multi(MultiGranter {
            signers,
            threshold,
            audience,
        }));
    }
    Err(CapabilityError::Invalid(
        "granter must be a byte string (single-sig) or map (multi-sig)".into(),
    ))
}

/// Decode a single grant entry CBOR value into a GrantEntry struct.
/// Made public so handler-side code (e.g., the handlers handler installing a
/// derived grant from a manifest's `internal_scope` array) can decode without
/// going through full CapabilityToken::from_entity round-trips.
/// ⛔ **The only producer of an unreadable [`GrantEntry`], and the ONLY place a
/// scope's shape is read** (§5.2 `grant_readable`, 0.8.3.24). An ill-typed
/// dimension does not error and is not repaired: the entry comes back with
/// `readable: false`, satisfies nothing, and keeps its place in the list so
/// §5.6's per-pair attenuation can still see its siblings.
///
/// ⚠ **What this replaced was a silent widener, measured, not reviewed.** The
/// predecessor read `exclude` with `if let Some(arr) = v.as_array()` and
/// `if let Some(s) = item.as_text()`, so an `exclude: [7]` **dropped the
/// exclusion and kept the `include`** — `{include: ["*"], exclude: ["secret"]}`
/// with one ill-typed element became `{include: ["*"]}`, a grant strictly wider
/// than the one the granter signed, with no error anywhere. `exclude: "delete"`
/// (a text string, not an array) did the same. That is 0.8.2.21's sentinel
/// fail-open reached through the **type** of the value instead of the spelling
/// of the pattern, which is precisely what P-1 names, and it was live here.
/// Two P-1 inputs, two fail-opens: see also `constraints` below.
pub fn decode_grant_entry(value: &ciborium::Value) -> Result<GrantEntry, CapabilityError> {
    let map = value
        .as_map()
        .ok_or_else(|| CapabilityError::Invalid("grant entry must be a map".into()))?;

    let mut handlers = None;
    let mut resources = None;
    let mut operations = None;
    let mut peers = None;
    let mut constraints = None;
    let mut allowances = None;
    // Set by any clause that reads an ill-typed value. Never cleared.
    let mut readable = true;

    for (k, v) in map {
        match k.as_text() {
            Some("handlers") => handlers = read_scope_lists(v),
            Some("resources") => resources = read_scope_lists(v),
            Some("operations") => operations = read_scope_lists(v),
            // §1: a present CBOR `null` on an OPTIONAL field is absent, so
            // `peers: null` takes its §3.6 default (this peer alone) rather
            // than being unreadable — keystone G-3, folded at 0.8.3.24.
            // ⛔ **The SHAPE of `peers` is readability; its VALUES are NOT
            // judged here, and that placement is measured rather than
            // preferred.** §5.2's clause reads *"`peers`, if present and not
            // null, is readable and holds only `*` and peer-ids"*, so a literal
            // transcription sets `readable = false` for a non-peer-id value
            // right here. This tree did that for one commit and
            // `entity-core-go`'s gate caught it:
            // `authz.dispatch_inbound_foreign_namespace_refused` went from
            // `400 invalid_request` to **`403 capability_denied`**.
            //
            // Why: that check delegates a cap carrying
            // `peers: {include: ["1FZfarForeignPeerRRR…"]}` — a deliberately
            // *syntactic-but-unowned* id, 46 Base58 characters so every impl's
            // `is_peer_id` accepts it on shape — and then sends an EXECUTE at a
            // FOREIGN handler uri. go's own comment: *"the peers scope on the
            // delegated cap is irrelevant — **the gate fires ahead of
            // authorization** — so any scope exercises it."* Marking the grant
            // unreadable at decode makes the whole capability fail §5.6
            // attenuation inside `verify_request`, which §6.5 runs **before**
            // the §1.4 address gate — so the address refusal §6.5 step 3 calls
            // *"a gate, not an ordering preference"* never fires, and the peer
            // answers an authorization verdict about a request it should have
            // refused as an address.
            //
            // So the value clause stays in [`peers_dimension_admits`], where it
            // was and where it still answers *"this grant satisfies no
            // dispatch"* — the effect §3.6 rule 2 requires — without reordering
            // itself ahead of the address gate. The **mint** side is covered by
            // `non_canonical_peers_value`, which is where §3.6 puts it anyway
            // (`400 unsupported_key_type`, not a readability refusal).
            //
            // ⚠ **There is a real cross-impl question underneath, and it is
            // ROUTED rather than decided here**: whether §3.6 rule 2's
            // *"peer-ids"* means the SHAPE check (`is_peer_id`, ≥46 Base58 —
            // which is what go's fixture is built to satisfy) or the FORM check
            // (§1.5's table, which is what our `is_canonical_peer_id` applies),
            // and whether the clause participates in **attenuation**
            // readability at all given the ordering above. See
            // `docs/SPEC-AMBIGUITIES.md`.
            Some("peers") => {
                if !matches!(v, ciborium::Value::Null) {
                    match read_scope_lists(v) {
                        Some((include, exclude)) => peers = Some(IdScope { include, exclude }),
                        None => readable = false,
                    }
                }
            }
            // ⛔ **The second P-1 fail-open, and go found its own copy of it
            // (`-a` §3 item 1).** The predecessor's doc comment said
            // *"non-map values are treated as empty maps (defensive)"* — but an
            // empty `constraints` map is **unconstrained**, so a non-map
            // `constraints` meant to narrow `type_scope` leaked every type. The
            // defensive default was the widest value in the domain.
            Some("constraints") => {
                if !matches!(v, ciborium::Value::Null) {
                    match read_string_keyed_map(v) {
                        Some(m) => constraints = Some(m),
                        None => readable = false,
                    }
                }
            }
            Some("allowances") => {
                if !matches!(v, ciborium::Value::Null) {
                    match read_string_keyed_map(v) {
                        Some(m) => allowances = Some(m),
                        None => readable = false,
                    }
                }
            }
            _ => {}
        }
    }

    // A required dimension missing, `null`, or ill-typed is unreadable (§3.6,
    // keystone G-2) — *not* a decode error, and the empty scope substituted
    // here is inert: `readable: false` is what denies, and an all-empty scope
    // set matches nothing even if a future caller forgets to ask.
    let dimension = |read: Option<(Vec<String>, Vec<String>)>, flag: &mut bool| match read {
        Some((include, exclude)) => (include, exclude),
        None => {
            *flag = false;
            (Vec::new(), Vec::new())
        }
    };
    let (h_inc, h_exc) = dimension(handlers, &mut readable);
    let (r_inc, r_exc) = dimension(resources, &mut readable);
    let (o_inc, o_exc) = dimension(operations, &mut readable);

    Ok(GrantEntry {
        readable,
        handlers: PathScope {
            include: h_inc,
            exclude: h_exc,
        },
        resources: PathScope {
            include: r_inc,
            exclude: r_exc,
        },
        operations: IdScope {
            include: o_inc,
            exclude: o_exc,
        },
        peers,
        constraints,
        allowances,
    })
}

/// A `constraints` / `allowances` value (§5.2): a map, or **unreadable**.
///
/// `None` is unreadable. Non-text keys are skipped rather than fatal — the
/// readability clause 0.8.3.24 states is *"`constraints` and `allowances`, if
/// present and not null, are maps"*, and it does not reach into the keys.
fn read_string_keyed_map(
    value: &ciborium::Value,
) -> Option<std::collections::BTreeMap<String, ciborium::Value>> {
    let entries = value.as_map()?;
    let mut result = std::collections::BTreeMap::new();
    for (k, v) in entries {
        if let Some(key) = k.as_text() {
            result.insert(key.to_string(), v.clone());
        }
    }
    Some(result)
}

/// §5.2 `grant_readable`'s scope clause (0.8.3.24): *"a scope is readable when
/// it is a map whose `include` is an array of text strings and whose `exclude`,
/// if present and not null, is likewise."*
///
/// `None` is unreadable, and that is the entire return domain — **there is no
/// partial read**, which is the property the predecessor lacked. One ill-typed
/// element makes the whole scope unreadable; it does not yield the readable
/// subset.
fn read_scope_lists(value: &ciborium::Value) -> Option<(Vec<String>, Vec<String>)> {
    let map = value.as_map()?;

    let mut include: Option<Vec<String>> = None;
    let mut exclude = Vec::new();

    for (k, v) in map {
        match k.as_text() {
            Some("include") => include = Some(read_text_array(v)?),
            Some("exclude") => {
                // Optional field, so `null` is absent (§1).
                if !matches!(v, ciborium::Value::Null) {
                    exclude = read_text_array(v)?;
                }
            }
            _ => {}
        }
    }

    // `include` is REQUIRED by the clause above; our own encoder emits it
    // unconditionally (`scope_to_value_path`), empty included.
    Some((include?, exclude))
}

/// An array of text strings, or `None` for anything else — including an array
/// with one non-text element.
fn read_text_array(value: &ciborium::Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|item| item.as_text().map(str::to_string))
        .collect()
}

/// §5.2 `grant_readable` (0.8.3.24) as a predicate, for the grant loops.
///
/// ⛔ **Every loop that filters by grant opens with this, before any
/// dimension** — §3.6, §5.2, §5.6, §6.3, and so every listing. The decode
/// boundary has already done the reading; this is the gate those loops share,
/// so that adding a loop and forgetting the gate is a visible omission rather
/// than a silent one. Grep: a `for grant in` / `.grants.iter()` with no
/// `grant_readable` above it.
pub fn grant_readable(grant: &GrantEntry) -> bool {
    grant.readable
}

/// ⛔ **S-13: a `constraints` key the target handler does not declare makes
/// that grant entry UNREADABLE for that handler `[MUST]`**
/// (post-`0.8.3.25`; §5.6, §6.13's manifest).
///
/// > *"`check_permission` skips it and tries the next entry, as it already
/// > does for an entry that fails `grant_readable` (0.8.3.24). If no entry
/// > authorizes the request, the result is **403 `capability_denied`**. A grant
/// > entry is a union term: an entry that cannot be enforced contributes
/// > nothing, and takes nothing from its siblings."*
///
/// ⭐ **Skip, not deny — and arch ruled against the other reading explicitly.**
/// go implemented deny-on-match and arch moved it (rev 4 §10.2: *"go `-06-f`
/// §4 — an undeclared constraint denies the whole request. **Not taken as
/// read.** The entry is skipped and the next one tried … Grant entries are a
/// union"*). The observable difference is a token with two entries, one
/// enforceable and one not: deny refuses it, skip admits it on the sibling.
/// `restriction_undeclared_constraint_entry_skipped` is that pair, and go
/// notes both seats currently pass it **for the wrong reason** — by ignoring
/// `constraints` altogether, which admits the lone-entry case too.
///
/// ⚠ **An empty `declared` is the correct default, not a stub.** §6.13's
/// `constraint_keys` is optional and *"absent means none"*, and *"built-in
/// handlers declare the constraint keys the core defines for them, and today
/// it defines none"*. So an entry with any `constraints` key aimed at a
/// built-in handler is unenforceable, by design: *"an entry with
/// `handlers: ["*"]` and a handler-specific key is usable only at handlers
/// that declare that key. That is intended: grant authors write one entry per
/// handler."*
pub fn grant_constraints_enforceable(grant: &GrantEntry, declared: &[String]) -> bool {
    ConstraintDeclaration::keys_only(declared).enforceable(grant)
}

/// ⛔ **What the TARGET HANDLER declares it enforces (S-13), both halves.**
///
/// `keys` is §6.13's `constraint_keys` — the key *names*. `understood` is rev
/// 6's addition: *"a handler that declares a key whose value is **structured**
/// declares that it understands **every field** of that value"*, and only the
/// handler knows the shape, so the predicate is the handler's.
///
/// ⚠ **`understood: None` is the keys-only form, and it is fail-OPEN on the
/// inner fields.** It exists for the ambient call sites that have no handler in
/// hand (a listing, a §5.6 delegation check), where there is no shape to
/// consult. The **dispatcher** always has the resolved handler and always
/// supplies it; a dispatch path that passed `None` would be exactly the
/// seat-wide fail-open rev 6 closed — *"an unknown field inside either failed
/// open at every seat that checked only the outer keys."*
#[derive(Clone, Copy)]
pub struct ConstraintDeclaration<'a> {
    keys: &'a [String],
    understood: Option<&'a ConstraintShapePredicate<'a>>,
}

/// The handler's own *"do I understand every field of this value"* predicate —
/// `Handler::constraint_value_understood`, erased so `core/capability` need not
/// see the handler trait.
/// ⚠ **The `+ 'a` is load-bearing.** Without it the alias means `dyn Fn +
/// 'static`, and the dispatcher's predicate borrows the resolved handler — so
/// it would not compile there, which is where it is needed.
pub type ConstraintShapePredicate<'a> = dyn Fn(&str, &ciborium::Value) -> bool + 'a;

impl<'a> ConstraintDeclaration<'a> {
    /// The key names alone. No inner-field check — see the type's warning.
    pub fn keys_only(keys: &'a [String]) -> Self {
        Self {
            keys,
            understood: None,
        }
    }

    /// The full declaration: names plus the handler's own shape predicate
    /// (`Handler::constraint_value_understood`).
    pub fn new(keys: &'a [String], understood: &'a ConstraintShapePredicate<'a>) -> Self {
        Self {
            keys,
            understood: Some(understood),
        }
    }

    /// Is every `constraints` key on this entry declared, **and** every field
    /// inside every structured value understood?
    pub fn enforceable(&self, grant: &GrantEntry) -> bool {
        let Some(c) = &grant.constraints else {
            return true;
        };
        for (key, value) in c {
            if !self.keys.iter().any(|d| d == key) {
                return false;
            }
            if let Some(understood) = self.understood {
                if !understood(key, value) {
                    return false;
                }
            }
        }
        true
    }
}

fn decode_delegation_caveats(value: &ciborium::Value) -> DelegationCaveats {
    let mut no_delegation = None;
    let mut max_delegation_depth = None;
    let mut max_delegation_ttl = None;
    let mut unknown_keys = Vec::new();

    // ⛔ **F1 (`-41-C`): a container that is not a map, or a defined caveat
    // that is not of its declared type, DENIES the link — `403
    // capability_denied`, as an unknown key does.** A typed read that returns
    // `None` on `no_delegation: 1` reads the restriction as absent, the one
    // reading that widens. Recorded in `unknown_keys`, the field the chain
    // walk and `caveats_hold` already refuse on; never a decode error, which
    // would answer `400` for a refusal §5.7 places at the link. Null is
    // absent (§1.3), for the container and for each caveat.
    let Some(map) = value.as_map() else {
        unknown_keys.push("<delegation_caveats is not a map>".to_string());
        return DelegationCaveats {
            no_delegation,
            max_delegation_depth,
            max_delegation_ttl,
            unknown_keys,
        };
    };

    let uint = |v: &ciborium::Value| v.as_integer().and_then(|i| u64::try_from(i).ok());
    for (k, v) in map {
        let defined = matches!(
            k.as_text(),
            Some("no_delegation" | "max_delegation_depth" | "max_delegation_ttl")
        );
        if defined && v.is_null() {
            continue;
        }
        let mistyped = match k.as_text() {
            Some("no_delegation") => {
                no_delegation = v.as_bool();
                no_delegation.is_none()
            }
            Some("max_delegation_depth") => {
                max_delegation_depth = uint(v);
                max_delegation_depth.is_none()
            }
            Some("max_delegation_ttl") => {
                max_delegation_ttl = uint(v);
                max_delegation_ttl.is_none()
            }
            // ⛔ **S-13: recorded, not dropped.** `delegation_caveats` is a
            // restriction-bearing container, so *every* key inside it is a
            // restriction and an unknown one denies the whole link. A
            // non-text key is unknown too — it is a restriction whose name
            // this verifier cannot even read.
            other => {
                unknown_keys.push(
                    other
                        .map(str::to_string)
                        .unwrap_or_else(|| "<non-text key>".to_string()),
                );
                false
            }
        };
        if mistyped {
            unknown_keys.push(format!(
                "{} (not of its declared type)",
                k.as_text().unwrap_or_default()
            ));
        }
    }

    DelegationCaveats {
        no_delegation,
        max_delegation_depth,
        max_delegation_ttl,
        unknown_keys,
    }
}

impl DelegationCaveats {
    fn to_value(&self) -> entity_ecf::Value {
        use entity_ecf::{text, Value};
        let mut entries = Vec::new();
        if let Some(max_depth) = self.max_delegation_depth {
            entries.push((
                text("max_delegation_depth"),
                entity_ecf::integer(max_depth as i64),
            ));
        }
        if let Some(max_ttl) = self.max_delegation_ttl {
            entries.push((
                text("max_delegation_ttl"),
                entity_ecf::integer(max_ttl as i64),
            ));
        }
        if let Some(nd) = self.no_delegation {
            entries.push((text("no_delegation"), entity_ecf::bool_val(nd)));
        }
        Value::Map(entries)
    }
}

/// Decode a `ttl_ms` (`request`, `delegate`, the `policy-entry` ceiling, and
/// — rev 10 — the **handshake** mint, which reads the matched entry's).
///
/// A negative value, a non-integer, **or a value that does not fit `u64`** all
/// yield `None` — "this source declares no bound," which is what
/// [`clamp_mint_expiry`] does with an overflowing term anyway.
///
/// This replaces three hand-rolled copies of the same `if n >= 0 { n as u64 }`.
/// The cast was **not** a live truncation, which is worth writing down because
/// it reads like one: `ciborium::value::Integer` is bounded to CBOR's own
/// integer range (`-2^64 ..= 2^64-1`), so a non-negative one always fits `u64`,
/// and anything larger arrives as a bignum tag that never matched the
/// `Value::Integer` arm in the first place. What the shared decoder buys is
/// that the out-of-range form is now *deliberately* undefined at one site
/// instead of incidentally undefined at three.
pub fn decode_ttl_ms(v: &ciborium::Value) -> Option<u64> {
    let i = v.as_integer()?;
    u64::try_from(i).ok()
}

// ⛔ **`SEAMS_PREFIX`, `root_names_seams` and `without_seam_names` are DELETED
// — revision 11 withdrew the seam rule outright** (`entity-core-protocol`
// `42ee763`, 2026-10-11): *"a token grants what it grants: the
// conformance-handler restriction is withdrawn"*. Revision 14 §0.2 states the
// replacement principle positively — *"nothing here restricts what a token may
// contain, and nothing here decides by who a party is"* — and S-15 is what
// bounds a mint instead: not by the handler it names, but by the **caller's
// presented capability**.
//
// ⚠ **Three seats built this rule and two of them wrote parts of it.** Our own
// `R-10-3` argued for a third clause widening it, go's reading (c) became
// revision 10 §7, and on 2026-10-10 both seats spent a session closing "doors"
// in it — each door found, fixed, tested and gated. None of those commits asked
// whether a test-only operation should be fenced by **who the caller is**. See
// `docs/agents/memory/SPEC-RULINGS-AND-ROUTING.md` for the ratchet entry; the
// short form is that cohort agreement was read as evidence and is not.
//
// `system/validate/echo` and `system/validate/dispatch-outbound` are unaffected:
// they are `GUIDE-CONFORMANCE` §7a wire-gate handlers, not the seam rule. The
// two handlers that existed ONLY for the rule — `system/validate/clock` and
// `system/validate/discovery-dial` — go with it.

#[derive(Debug, Error)]
pub enum CapabilityError {
    #[error("capability denied: {0}")]
    Denied(String),

    #[error("invalid capability: {0}")]
    Invalid(String),

    #[error("delegation error: {0}")]
    DelegationError(String),

    #[error("entity error: {0}")]
    EntityError(String),

    #[error("expired capability")]
    Expired,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⛔ **One address, two readers: dispatch's `qualify_path` and the
    /// capability's `canonicalize` classify a path by its leading `/` alone**
    /// (cut D D-5; arch `ROUTING-2026-11-09-a` §2.7, backlog X-13). Dispatch
    /// read `{X}/a` as `/{X}/a` when X was peer-id-shaped while this read
    /// `/{local}/{X}/a`, so a caller holding `/{local}/*` was refused a put
    /// its capability covers (go `tree_operations.path_classify_by_leading_slash`)
    /// — and at py the same split let the check and the write differ.
    #[test]
    fn dispatch_and_the_capability_qualify_a_peer_id_first_segment_alike() {
        let local = entity_crypto::Keypair::from_seed([42u8; 32]).peer_id();
        let x = entity_crypto::Keypair::from_seed([43u8; 32]).peer_id();
        for p in [
            format!("{x}/data/a"),
            x.to_string(),
            "data/a".to_string(),
            format!("/{x}/data/a"),
            format!("entity://{x}/data/a"),
        ] {
            assert_eq!(
                entity_entity::EntityUri::qualify_path(&p, local.as_str()),
                canonicalize(&p, local.as_str()),
                "{p}: dispatch and the capability must read one address"
            );
        }
        assert_eq!(
            canonicalize(&format!("{x}/data/a"), local.as_str()),
            format!("/{local}/{x}/data/a")
        );
    }

    /// ⭐ **`X-5` — readability is a function of the BYTES and the protocol
    /// version, never of this peer's algorithm set `[MUST]`.** §5.2: *"two
    /// peers MUST decide one grant's readability identically."*
    ///
    /// ⛔ **The ML-DSA-65 row is a measured cross-peer ALLOW split, not a
    /// hypothetical.** `0x03` is **Allocated** in §1.5's seed table with a
    /// declared form of SHA-256-form, and this peer does not implement the
    /// algorithm — so under the old predicate (`classify_form`, which starts at
    /// `KeyType::from_byte`) a signed grant naming one in `peers` was **void
    /// here and honoured at `entity-core-go` and `entity-core-py`.** go
    /// measured it on the wire (`peers_exclude_allocated_unimplemented_id_readable`).
    ///
    /// **Mutation (route this back through `classify_form`): the `0x03` row
    /// goes red and nothing else moves** — which is why the defect survived a
    /// green suite. The three control rows below are what make the fix
    /// attributable: `0x04` is in the canonical-form table but **Reserved**, so
    /// table-membership alone is not the test; `0xF0` is **allocated with no
    /// declared form**, so allocation alone is not either; and a wrong digest
    /// length under an allocated code is still not a peer-id.
    #[test]
    fn is_canonical_peer_id_reads_the_tables_not_what_this_peer_implements() {
        let d32 = [0x5au8; 32];
        let syn = |kt, ht, d: &[u8]| {
            entity_crypto::synthesize_peer_id_for_fixture(kt, ht, d)
                .as_str()
                .to_string()
        };

        // ML-DSA-65 (0x03): Allocated, declared form = SHA-256-form + 32 B.
        // This peer cannot verify the algorithm and that is irrelevant here.
        assert!(
            is_canonical_peer_id(&syn(0x03, 0x01, &d32)),
            "a declared-form ML-DSA-65 id IS a peer-id on every peer (§1.5 'Where this \
             binds'), whatever the local algorithm set — this returned false and split \
             grant readability across the cohort"
        );

        // Ed25519 and 0xFE: implemented here, and still decided by the table.
        assert!(is_canonical_peer_id(&syn(0x01, 0x00, &d32)));
        assert!(is_canonical_peer_id(&syn(0xFE, 0x01, &d32)));

        // Control 1 — 0x04 (SLH-DSA-SHA2-128s) has a declared form AND is
        // Reserved. §1.2's Status force governs §1.5's table too, so a
        // Reserved code is one no peer supports: not allocated, not a peer-id.
        assert!(
            !is_canonical_peer_id(&syn(0x04, 0x00, &d32)),
            "a Reserved key_type is not allocated, so it is no peer-id however \
             well-formed — table membership is not allocation"
        );

        // Control 2 — 0xF0 is allocated (experimental range, deployment-local)
        // and §1.5's canonical-form table gives it no form. There is no form to
        // be in, so `in_declared_form` is false.
        assert!(
            !is_canonical_peer_id(&syn(0xF0, 0x01, &d32)),
            "allocated with NO declared form is not a peer-id either — allocation is \
             not sufficient"
        );

        // Control 3 — the right code, the wrong form.
        assert!(
            !is_canonical_peer_id(&syn(0x03, 0x00, &d32)),
            "wrong hash_type"
        );
        assert!(
            !is_canonical_peer_id(&syn(0x03, 0x01, &[0x5au8; 31])),
            "a 31-byte digest under a 32-byte declared form names no key"
        );
        assert!(!is_canonical_peer_id("not-base58-at-all-0OIl"));
    }

    /// ⚠ **A fixture peer id MUST now DECODE, not merely look Base58** — and
    /// this constant has been tightened twice by the same lesson, one notch
    /// apart, which is why the history is written down rather than replaced.
    ///
    /// - **0.8.2.20** made `check_resource_scope` consume
    ///   `validate_absolute_path`'s verdict on every concrete target (§5.4
    ///   R11/G6), so a readable `/some-other-peer/...` became a malformed path
    ///   and denied. Three fixtures were that shape and were replaced with
    ///   46-char Base58 strings.
    /// - **0.8.2.29 + 0.8.3.20** put §1.5 FORM canonicalization on both
    ///   operands of the `peers` match, and a value that does not decode as
    ///   `varint(key_type) || varint(hash_type) || digest` is unresolvable —
    ///   which denies. The previous value here *looked* like a peer id and
    ///   decoded to `varint: value 16236 exceeds u8`; **ten tests in this
    ///   module failed at the `peers` gate for a reason none of them was
    ///   about.** Base58-shaped is not peer-id-shaped.
    ///
    /// So these are **derived**, not invented: identity-multihash form
    /// (`hash_type = 0x00`, canonical for Ed25519) over a fixed synthetic
    /// public key, i.e. `PeerId::from_public_key(&[0x11; 32])`. Re-derive
    /// rather than hand-edit a character.
    const LOCAL_PEER: &str = "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe";
    /// A second peer id — `PeerId::from_public_key(&[0x22; 32])`. See
    /// [`LOCAL_PEER`] for why this must decode.
    const OTHER_PEER: &str = "2K65KvwBGvMDsRmByBz5Y8RGaTGptacSR5ourZKjqrcAyf";

    /// §6.2 — the default per-handler self-grant carries `peers` **absent**, and
    /// `resources` **`/*/*`**. The two are pinned in one test because they are
    /// the two halves of one sentence and each is the wrong answer to the
    /// other's question.
    ///
    /// `peers` absent defaults to `{include: [local_peer_id]}` and is still
    /// checked (§5.2 Dimension 4), so a default-scope handler cannot dispatch at
    /// a foreign peer. `IdScope::all()` — which we shipped until arch ruled go's
    /// spec-issue `2026-08-23-a` — authorizes exactly that, under a bootstrap
    /// grant nobody minted for the purpose. §6.2 names it "specifically wrong"
    /// and "the one direction that must not be widened".
    ///
    /// `resources` stays `/*/*` and this test exists as much to hold that as to
    /// move `peers`. Edit E proposed narrowing it to `/{local_peer_id}/*`;
    /// entity-core-go refuted it by building it (their foreign-namespace ceiling
    /// test failed), and arch withdrew the narrowing at 0.8.2.3. The reason the
    /// two dimensions differ is §6.3: a peer's store is ONE local address space
    /// keyed by peer id, so `/{them}/…` is a local region and writing there is a
    /// local write. `resources` bounds the address space; `peers` bounds the
    /// network. Narrowing `resources` closes no hole `peers` does not already
    /// close, and it breaks the follow-mirror write.
    ///
    /// This is inert in this tree today — `make_execute_fn` returns at its
    /// `is_remote` branch before the ceiling check, so Dimension 4 never sees a
    /// foreign target on that path. That is the argument FOR pinning it, not
    /// against: an unread field spelled wrong is the exact shape that produced
    /// the `resources` defect the moment D1 made this grant an enforcement input.
    #[test]
    fn the_unrestricted_handler_scope_omits_peers_and_spans_namespaces() {
        let grant = unrestricted_handler_scope();
        assert_eq!(grant.len(), 1, "§6.2 describes a single default entry");
        assert!(
            grant[0].peers.is_none(),
            "`peers` MUST be absent, not `*`. Absent means the local peer and is \
             still checked; `*` authorizes sub-dispatch at foreign peers' \
             handlers and undoes the dimension §5.2 Dimension 4 exists to close"
        );
        assert_eq!(
            grant[0].resources.include,
            vec!["/*/*".to_string()],
            "`resources` MUST stay universal. Bare `*` canonicalizes to \
             `/{{local}}/*` and a narrowed ceiling 403s a default-scope handler's \
             follow-mirror write into the foreign-namespace region its OWN store \
             holds (§1.4 Category A) — the regression Edit E proposed and arch \
             withdrew at 0.8.2.3"
        );

        // The neighbouring constructor keeps `*`, and that is deliberate: it is
        // the own-namespace form for call sites that want confinement. If a
        // future edit "unifies" the two, this row is what says they were never
        // the same function.
        assert!(
            wildcard_handler_grant()[0].peers.is_some(),
            "`wildcard_handler_grant` is a different grant with a different \
             purpose — collapsing the two is how the default gets re-widened"
        );
    }

    // --- resolve_granter_peer_id (PR-8 / V7 §5.5) ---
    //
    // These pin the B-side decision point behind the cross-impl
    // `convergence.rexec_delivered` seam (arch `ROUTING-2026-08-13-m`,
    // relaying `entity-core-go`). Under EXTENSION-CONTINUATION §4.2 case 3 the
    // leaf granter is the INSTALLER — a third peer that is neither the EXECUTE
    // author (A) nor the peer serving the request (B). PR-8 canonicalizes the
    // grant's resource patterns against the GRANTER's namespace, so B must know
    // the installer's peer-id, and the only place it can learn it is the
    // granter's `system/peer` entity riding in `envelope.included`.
    //
    // `collect_chain_bundle` gathered those identities best-effort when these
    // tests were written; v1.22 §4.3 made them a MUST, so a bundler that
    // cannot resolve one now fails at bundle time rather than dispatching an
    // incomplete bundle (resolving in-band authority first — §7a.2a — before
    // its own store). B's side is unchanged and is what these pin: whatever
    // reaches it, it authorizes only on identities actually present.

    #[test]
    fn granter_identity_absent_from_included_denies_fail_closed() {
        let installer = entity_crypto::Keypair::generate();
        let installer_id = installer.peer_entity().unwrap();

        // The §4.2 case-3 leaf: granter is the installer, not the local peer.
        let granter = Granter::Single(installer_id.content_hash);

        // B receives a bundle WITHOUT the installer's identity entity.
        let resolved = resolve_granter_peer_id(&granter, LOCAL_PEER, |_| None);

        assert_eq!(
            resolved, None,
            "an unresolvable granter MUST deny rather than fall back to the              local peer — falling back would canonicalize a foreign bare-`*`              grant into THIS peer's namespace"
        );
    }

    #[test]
    fn granter_identity_present_in_included_resolves_to_the_installer() {
        let installer = entity_crypto::Keypair::generate();
        let installer_id = installer.peer_entity().unwrap();
        let expected = installer.peer_id().as_str().to_string();
        let granter = Granter::Single(installer_id.content_hash);

        let resolved = resolve_granter_peer_id(&granter, LOCAL_PEER, |h| {
            (*h == installer_id.content_hash).then_some(&installer_id)
        });

        assert_eq!(
            resolved.as_deref(),
            Some(expected.as_str()),
            "with the identity present the leaf granter resolves to the              installer — NOT to the local peer"
        );
        assert_ne!(
            resolved.as_deref(),
            Some(LOCAL_PEER),
            "resolving to the local peer would silently widen a foreign grant"
        );
    }

    // --- Pattern matching ---

    #[test]
    fn test_matches_pattern_wildcard() {
        assert!(matches_pattern("/peer/anything/at/all", "*"));
        assert!(matches_pattern("anything", "*"));
    }

    #[test]
    fn test_matches_pattern_exact() {
        assert!(matches_pattern("/peer/system/tree", "/peer/system/tree"));
        assert!(!matches_pattern(
            "/peer/system/tree",
            "/peer/system/handler"
        ));
    }

    #[test]
    fn test_matches_pattern_prefix() {
        assert!(matches_pattern(
            "/peer/system/tree/foo",
            "/peer/system/tree/*"
        ));
        assert!(matches_pattern(
            "/peer/system/tree/foo/bar",
            "/peer/system/tree/*"
        ));
        assert!(!matches_pattern(
            "/peer/system/treefoo",
            "/peer/system/tree/*"
        ));
        assert!(!matches_pattern("/peer/system/tree", "/peer/system/tree/*"));
    }

    #[test]
    fn test_matches_pattern_peer_wildcard() {
        assert!(matches_pattern("/somepeer/system/tree", "/*/system/tree"));
        assert!(!matches_pattern("system/tree", "/*/system/tree"));
    }

    #[test]
    fn test_matches_pattern_double_peer_wildcard() {
        // /*/*  matches any peer, any path
        assert!(matches_pattern("/peer/system/tree", "/*/*"));
        assert!(matches_pattern("/otherpeer/anything", "/*/*"));
    }

    #[test]
    fn test_matches_pattern_peer_wildcard_subtree() {
        // /*/system/* matches any peer, subtree under system/
        assert!(matches_pattern("/peer/system/tree", "/*/system/*"));
        assert!(matches_pattern("/peer/system/handler/foo", "/*/system/*"));
        assert!(!matches_pattern("/peer/local/files", "/*/system/*"));
    }

    // --- Canonicalize ---

    #[test]
    fn test_canonicalize_wildcard() {
        assert_eq!(canonicalize("*", LOCAL_PEER), format!("/{}/*", LOCAL_PEER));
    }

    #[test]
    fn test_canonicalize_absolute_peer_wildcard() {
        assert_eq!(
            canonicalize("/*/system/tree", LOCAL_PEER).as_str(),
            "/*/system/tree"
        );
    }

    #[test]
    fn test_canonicalize_rejects_bare_star_slash() {
        // Fail-closed (§1.11): ambiguous `*/rest` → None, never a panic.
        assert_eq!(canonicalize("*/system/tree", LOCAL_PEER), NEVER_MATCH);
    }

    #[test]
    fn test_canonicalize_rejects_dot_slash() {
        // Fail-closed (§1.11): reserved `./` and `../` → None, never a panic.
        assert_eq!(canonicalize("./relative", LOCAL_PEER), NEVER_MATCH);
        assert_eq!(canonicalize("../escape", LOCAL_PEER), NEVER_MATCH);
    }

    #[test]
    fn test_canonicalize_bare_path() {
        assert_eq!(
            canonicalize("system/tree", LOCAL_PEER),
            format!("/{}/system/tree", LOCAL_PEER)
        );
    }

    #[test]
    fn test_canonicalize_already_absolute() {
        let path = format!("/{}/system/tree", LOCAL_PEER);
        assert_eq!(canonicalize(&path, LOCAL_PEER).as_str(), path.as_str());
    }

    // --- matches_scope ---

    #[test]
    fn test_matches_scope_basic() {
        assert!(matches_scope("get", &["*".into()], &[], LOCAL_PEER,));
        assert!(matches_scope(
            "get",
            &["get".into(), "put".into()],
            &[],
            LOCAL_PEER,
        ));
        assert!(!matches_scope(
            "delete",
            &["get".into(), "put".into()],
            &[],
            LOCAL_PEER,
        ));
    }

    #[test]
    fn test_matches_scope_with_exclude() {
        // After canonicalization, paths become absolute — exclude still works
        assert!(!matches_scope(
            "system/tree/secret",
            &["system/tree/*".into()],
            &["system/tree/secret".into()],
            LOCAL_PEER,
        ));
    }

    // --- matches_id_scope (F40, §5.2) ---
    //
    // id-scope compares literally: a pattern carrying path syntax (`/*/get`)
    // matches only as a literal string, never canonicalized against a peer
    // frame the way path-scope is. These mirror the oracle's accept-path
    // vectors (entity-core-go `f40_id_scope_exclude_literal` /
    // `f40_id_scope_include_no_overgrant`).

    #[test]
    fn test_f40_id_scope_exclude_literal_does_not_block_real_operation() {
        // A canonicalizing matcher would resolve "/*/get" to a peer-wildcard
        // pattern and treat the literal operation "get" as matching it,
        // wrongly excluding it. Literal matching: "get" != "/*/get".
        assert!(matches_id_scope("get", &["*".into()], &["/*/get".into()]));
    }

    #[test]
    fn test_f40_id_scope_include_no_overgrant() {
        // A canonicalizing matcher would resolve "/*/get" to a peer-wildcard
        // subtree pattern and let it authorize the bare operation "get".
        // Literal matching: an include of "/*/get" never matches "get".
        assert!(!matches_id_scope("get", &["/*/get".into()], &[]));
        // It also doesn't over-grant via the segment-prefix wildcard reading
        // ("/*/*" as "anything") — still a literal string comparison.
        assert!(!matches_id_scope("get", &["/*/*".into()], &[]));
    }

    #[test]
    fn test_f40_id_scope_trailing_wildcard_is_literal_segment_prefix() {
        assert!(matches_id_scope(
            "compute/apply",
            &["compute/*".into()],
            &[]
        ));
        assert!(!matches_id_scope("compute", &["compute/*".into()], &[]));
        assert!(!matches_id_scope(
            "computeextra",
            &["compute/*".into()],
            &[]
        ));
    }

    #[test]
    fn test_f40_id_scope_bare_star_matches_any() {
        assert!(matches_id_scope("anything/at/all", &["*".into()], &[]));
    }

    #[test]
    fn test_f40_check_permission_exclude_literal_does_not_block_real_get() {
        // Same accept-path shape as the oracle vector, at the check_permission
        // level: a grant excluding the literal pattern "/*/get" must not deny
        // a real "get" operation.
        let mut grant = make_grant(&["system/tree"], &["*"], &["*"]);
        grant.operations = IdScope::with_exclude(vec!["*".into()], vec!["/*/get".into()]);
        let token = make_token(vec![grant]);
        assert!(check_permission(
            "get",
            "system/tree",
            LOCAL_PEER,
            None,
            &token,
            LOCAL_PEER
        ));
    }

    #[test]
    fn test_f40_check_permission_include_does_not_overgrant() {
        let grant = make_grant(&["system/tree"], &["*"], &["/*/get"]);
        let token = make_token(vec![grant]);
        assert!(!check_permission(
            "get",
            "system/tree",
            LOCAL_PEER,
            None,
            &token,
            LOCAL_PEER
        ));
    }

    // --- check_permission ---

    fn make_grant(handlers: &[&str], resources: &[&str], ops: &[&str]) -> GrantEntry {
        GrantEntry {
            readable: true,
            handlers: PathScope::new(handlers.iter().map(|s| s.to_string()).collect()),
            resources: PathScope::new(resources.iter().map(|s| s.to_string()).collect()),
            operations: IdScope::new(ops.iter().map(|s| s.to_string()).collect()),
            peers: None,
            constraints: None,
            allowances: None,
        }
    }

    /// §5.2 peers dimension — the P-1/P-2/P-3 trio go's
    /// `authz.authz_peers_target_from_uri` runs, as an in-process unit.
    ///
    /// The dimension is what stops a grant that names only the LOCAL peer from
    /// authorizing a dispatch into a FOREIGN namespace. It is load-bearing only
    /// if `target_peer` is `extract_peer(execute.data.uri, local)`; a caller
    /// that passes `local_peer_id` makes P-2 and P-3 compare local against
    /// local, always match, and allow the escalation. That is exactly what
    /// `core/peer/src/connection.rs` did, and go measured it as
    /// `P2 grant={L} uri=/R/: allow=true` / `P3 absent uri=/R/: allow=true`
    /// while go and py both denied.
    ///
    /// Teeth: pass `LOCAL_PEER` instead of `FOREIGN_PEER` as the third argument
    /// and P-2/P-3 flip to allow.
    #[test]
    fn peers_dimension_denies_a_foreign_target_from_a_local_or_absent_scope() {
        // `PeerId::from_public_key(&[0x33; 32])` — derived, for the reason
        // `LOCAL_PEER`'s doc comment gives. This used to be `LOCAL_PEER` with
        // its last character changed, which stopped decoding at all once
        // 0.8.3.20 made the target operand canonicalize.
        const FOREIGN_PEER: &str = "2K7DwxNJC6QHvH8jDpQA5kN9hRRXU14X62JrBiKCc3JqTg";
        let foreign_uri_handler = format!("/{}/system/tree", FOREIGN_PEER);

        // Cross-peer wildcards on handlers/resources (`/*/*`, not bare `*`) so
        // the PEERS dimension is the only thing that can deny. A bare `*`
        // canonicalizes into the local namespace and would fail P-1 on the
        // handlers dimension instead, hiding what this test is about.
        let with_peers = |peers: Option<IdScope>| {
            let mut g = make_grant(&["/*/*"], &["/*/*"], &["get"]);
            g.peers = peers;
            make_token(vec![g])
        };

        // P-1 (control): a grant naming the foreign peer allows it.
        assert!(
            check_permission(
                "get",
                &foreign_uri_handler,
                FOREIGN_PEER,
                None,
                &with_peers(Some(IdScope::new(vec![FOREIGN_PEER.into()]))),
                LOCAL_PEER,
            ),
            "P-1: peers={{R}} must allow a dispatch to R"
        );

        // P-2: a grant naming only the LOCAL peer must NOT reach R.
        assert!(
            !check_permission(
                "get",
                &foreign_uri_handler,
                FOREIGN_PEER,
                None,
                &with_peers(Some(IdScope::new(vec![LOCAL_PEER.into()]))),
                LOCAL_PEER,
            ),
            "P-2: peers={{local}} must DENY a dispatch to a foreign peer — \
             allowing it is foreign-namespace privilege escalation"
        );

        // P-3: an ABSENT peers field defaults to {include:[local]} and is still
        // checked — absent is not "unscoped".
        assert!(
            !check_permission(
                "get",
                &foreign_uri_handler,
                FOREIGN_PEER,
                None,
                &with_peers(None),
                LOCAL_PEER,
            ),
            "P-3: absent peers defaults to {{include:[local]}} and MUST still deny R"
        );

        // The same trio through the dispatch-boundary entry point, which is the
        // one `connection.rs` actually calls.
        assert!(check_permission_with_grant(
            "get",
            &foreign_uri_handler,
            FOREIGN_PEER,
            None,
            &with_peers(Some(IdScope::new(vec![FOREIGN_PEER.into()]))),
            LOCAL_PEER,
            LOCAL_PEER,
            ConstraintDeclaration::keys_only(NO_DECLARED_CONSTRAINT_KEYS),
        )
        .is_some());
        assert!(
            check_permission_with_grant(
                "get",
                &foreign_uri_handler,
                FOREIGN_PEER,
                None,
                &with_peers(None),
                LOCAL_PEER,
                LOCAL_PEER,
                ConstraintDeclaration::keys_only(NO_DECLARED_CONSTRAINT_KEYS),
            )
            .is_none(),
            "the dispatch boundary must deny the absent-peers escalation too"
        );
    }

    // ── §3.6 rule 4 — the `peers` FORM canonicalization (0.8.2.29, 0.8.3.20) ──
    //
    // Three peer identities, each in BOTH §1.5 wire forms. The pairs are the
    // whole point: `*_ID` and `*_SHA` name the SAME identity, so a rule that
    // compares them literally treats one peer as two.
    //
    // Derived, never invented — `PeerId::from_public_key(&[seed; 32])` for the
    // identity form, and `bs58(0x01 || 0x01 || SHA-256(pk))` for the legacy
    // SHA-256 form. `A` is `LOCAL_PEER`'s identity and `B` is `OTHER_PEER`'s.
    const A_ID: &str = "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe";
    const A_SHA: &str = "2KMCSpFu3JwJeo1rPZ5gvGjLZjGtquTFT962uonUEUinA7";
    const B_ID: &str = "2K65KvwBGvMDsRmByBz5Y8RGaTGptacSR5ourZKjqrcAyf";
    const C_SHA: &str = "2KbzhCgbAPRVoq4mLaKBQFg2HYQV3GFHZzw2Bhr8EF84nu";

    /// A grant whose only discriminating dimension is `peers`: cross-peer
    /// wildcards (`/*/*`, never bare `*`, which canonicalizes into the local
    /// namespace and would deny on handlers instead — hiding what this is
    /// about).
    fn peers_token(peers: IdScope) -> CapabilityToken {
        let mut g = make_grant(&["/*/*"], &["/*/*"], &["get"]);
        g.peers = Some(peers);
        make_token(vec![g])
    }

    fn allows(target: &str, peers: IdScope) -> bool {
        check_permission(
            "get",
            &format!("/{}/system/tree", target),
            target,
            None,
            &peers_token(peers),
            LOCAL_PEER,
        )
    }

    /// ⛔ **The fail-open this unit closes: an `exclude` in identity form did
    /// NOT exclude the same identity's SHA-256 form `[MUST]`** (§3.6 rule 4;
    /// 0.8.2.29 for the grant operand, 0.8.3.20 for the target).
    ///
    /// §3.6 names the defect precisely: *"An implementation that skips the
    /// first because the grammar forbade the second has the `exclude`
    /// fail-open in rule 4."* This tree had exactly that — the id-scope
    /// grammar forbids §5.4 PATH canonicalization (correct, the F40 fix), and
    /// both `peers` sites then matched a raw `target_peer` literally.
    ///
    /// **Teeth, measured:** revert `peers_dimension_admits` to
    /// `matches_id_scope(target_peer, &peers.include, &peers.exclude)` and this
    /// row flips to allow — `A_SHA` is not literally equal to `A_ID`, so the
    /// exclude carves out nothing and the excluded peer is admitted. That is
    /// authority granted by a canonicalization gap.
    #[test]
    fn a_peers_exclude_in_identity_form_excludes_the_same_identitys_sha256_form() {
        let scope = IdScope::with_exclude(vec!["*".into()], vec![A_ID.into()]);

        // Control: the exclude bites in the form it is written in.
        assert!(
            !allows(A_ID, scope.clone()),
            "control: an exclude of A must deny a dispatch addressed to A"
        );

        // The driver. Same identity, the other wire form.
        assert!(
            !allows(A_SHA, scope.clone()),
            "0.8.3.20: A_SHA and A_ID are ONE identity. An exclude of A_ID must \
             deny a dispatch addressed to A_SHA — matching raw admits it"
        );

        // Positive control: the exclude is not a blanket denial. B is a
        // different identity and the `*` include still reaches it.
        assert!(
            allows(B_ID, scope),
            "positive control: excluding A must not deny B, or the row above \
             would pass for the wrong reason"
        );
    }

    /// ⛔ **WITHDRAWN AND INVERTED by `0.8.3.21`.** This test asserted that an
    /// `include` of `A_ID` admits `A_SHA` — *"the same identity"* — which was
    /// the correct `0.8.3.20` reading and is now the statement of a
    /// non-conformance: **`A_SHA` is not an identity at all.** §1.5 admits one
    /// `hash_type` per `key_type`, so the SHA-256 form of an Ed25519 key is
    /// not a peer-id, and the question *"does this grant cover that peer's
    /// other spelling"* has no referent.
    ///
    /// Everything the old version reasoned about — arm (b) recovering a key
    /// from an identity-form sibling, the non-symmetric include direction, the
    /// `RZ-E` availability residual routed off it — is **dissolved, not
    /// fixed**. Arch: *"§1.5 no longer admits a second spelling, so none of
    /// them has an input."*
    ///
    /// Kept rather than deleted because the inputs are still the ones an
    /// implementation gets wrong, and a test that merely disappears leaves no
    /// record that the answer moved.
    #[test]
    fn a_sha256_form_value_is_not_the_same_identity_in_either_position() {
        // The reversal, both directions. Neither is "the same identity".
        assert!(
            !allows(A_SHA, IdScope::new(vec![A_ID.into()])),
            "an include of A_ID must NOT admit A_SHA: A_SHA is not a peer-id, \
             so it satisfies no grant (§1.5, §3.6 rule 2, 0.8.3.21). This \
             assertion was `allows(..)` before `.21`"
        );
        assert!(
            !allows(A_ID, IdScope::new(vec![A_SHA.into()])),
            "and an include written in SHA-256 form makes the SCOPE unreadable, \
             so the grant satisfies nothing — not even the identity it meant"
        );
        // ⚠ The row that used to prove arm (b) worked now proves the scope is
        // unreadable regardless of what else is in the entry: readability is a
        // property of EVERY value, not of whether one of them is recoverable.
        assert!(
            !allows(A_ID, IdScope::new(vec![A_SHA.into(), A_ID.into()])),
            "an identity-form sibling does NOT rescue a non-canonical entry — \
             `peers_scope_readable` is universally quantified over the scope"
        );
        assert!(
            allows(A_ID, IdScope::new(vec![A_ID.into()])),
            "control: a canonical include admits its own identity"
        );
        assert!(
            !allows(B_ID, IdScope::new(vec![A_ID.into()])),
            "control: and not another"
        );
    }

    /// **`entity-core-keystone`'s §2 input, measured here so the cohort split
    /// has a rust row: is a peer's OWN key "recorded"?**
    ///
    /// `ROUTING-2026-10-01-c-entity-core-keystone-0-8-3-20-is-built-on-all-five-and-it-leaves-one-question-is-a-peers-own-key-recorded`
    /// §2: a SHA-256-form target naming the **local** peer, under a grant with
    /// no identity-form entry for it (`{include:["*"]}` — the wildcard is not a
    /// peer-id and carries no form to recover a key from). §3.6 rule 1 scopes
    /// arm (a) to a key *"recorded at handshake"*, and **a peer never
    /// handshakes with itself**, so the text does not decide it. Four of
    /// keystone's five M1 peers store their own `system/peer` at start-up and
    /// resolve it; go does not and denies.
    ///
    /// ⚠ **rust DENIES, and for a third reason worth distinguishing from both
    /// of theirs:** arm (a) has no caller here at all (`recorded_key` is
    /// `None` at every production site, because the peer store sits above
    /// `core/capability` in the DAG and `check_permission`'s signature is
    /// public surface). So we do not deny because our own key is unrecorded —
    /// we deny because **nothing is**. Whichever way arch rules §2, a seat with
    /// no arm (a) answers the same as a seat whose own key is not on hand, and
    /// those are different implementations giving one answer.
    ///
    /// Pinned as **characterization**: it records what this tree does today and
    /// what it is contingent on. It flips if arm (a) gains a caller AND arch
    /// rules (a) — the local peer's key is on hand by definition.
    #[test]
    fn a_sha256_target_naming_the_local_peer_is_unresolvable_here() {
        assert!(
            !allows(A_SHA, IdScope::new(vec!["*".into()])),
            "keystone §2's input: A_SHA names the LOCAL peer, the scope is the \
             bare id-scope wildcard, and nothing in it carries A's key. Arm (b) \
             has no identity-form value to recover from and arm (a) has no \
             caller, so the target is unresolvable and rule 4's third arm \
             denies. haskell/lean/ocaml/swift answer ALLOW on this input; go \
             and rust answer DENY"
        );
        assert!(
            allows(A_ID, IdScope::new(vec!["*".into()])),
            "CONTROL: the SAME peer in identity form under the SAME wildcard \
             scope is admitted — so the row above is about the FORM being \
             unresolvable, not about the wildcard failing to match. Without \
             this the row is satisfied by a `peers` dimension that denies \
             everything"
        );
    }

    /// ⛔ **WITHDRAWN AND INVERTED by `0.8.3.21`: the two positions are now
    /// SYMMETRIC, and that is the rule rather than a simplification of it.**
    ///
    /// This test asserted the opposite at `[MUST]` strength — unresolvable
    /// `include` **dropped**, unresolvable `exclude` **refuses the grant** —
    /// and it was right for `0.8.3.20`. `.21` collapses both into one
    /// disposition because the state the asymmetry managed no longer exists:
    /// there is no value that is a peer-id *and* unresolvable. §3.6 rule 2:
    /// *"a grant whose `peers` scope holds a value that is neither `*` nor a
    /// peer-id satisfies no dispatch `[MUST]`, whether the value sits in
    /// `include` or in `exclude`."*
    ///
    /// ⚠ **The `exclude` fail-open this guarded is closed structurally, not by
    /// a tri-state.** Same conclusion `entity-core-go` reached building `.21`
    /// (`ROUTING-2026-10-02-d` §2): once an unreadable scope satisfies
    /// nothing, there is no *"unresolvable exclude admits the peer"* path left
    /// to defend.
    #[test]
    fn a_non_canonical_value_sinks_the_whole_entry_from_either_position() {
        // INCLUDE — no longer "dropped". A sibling does not rescue the entry.
        assert!(
            !allows(B_ID, IdScope::new(vec![C_SHA.into(), B_ID.into()])),
            "a non-canonical INCLUDE makes the scope unreadable, so the grant \
             satisfies nothing — B_ID no longer rides alongside it. This \
             assertion was `allows(..)` before `.21`"
        );
        assert!(
            !allows(C_SHA, IdScope::new(vec![C_SHA.into(), B_ID.into()])),
            "and the non-canonical value still grants nothing to itself"
        );

        // EXCLUDE — same disposition, reached by the same predicate rather
        // than by its own special case.
        assert!(
            !allows(
                B_ID,
                IdScope::with_exclude(vec!["*".into()], vec![C_SHA.into()])
            ),
            "a non-canonical EXCLUDE must not carve out nothing — the grant is \
             unreadable and satisfies no dispatch"
        );

        // Control: the same shapes, canonical throughout, still work.
        assert!(
            allows(B_ID, IdScope::new(vec![A_ID.into(), B_ID.into()])),
            "control: a readable scope admits a member"
        );
        assert!(
            !allows(
                A_ID,
                IdScope::with_exclude(vec!["*".into()], vec![A_ID.into()])
            ),
            "control: and a readable exclude bites, by byte equality"
        );
    }

    /// ⛔ **WITHDRAWN by `0.8.3.21` — `scope_values` has no input left.**
    ///
    /// This drove §5.2's `values = peers_scope.include + exclude` rule, which
    /// existed so arm (b) of `canonical_peer_id` could recover a key for a
    /// SHA-256-form `exclude` from an identity-form `include`. With one form
    /// per `key_type` there is nothing to recover and no `scope_values`
    /// argument anywhere in the tree.
    ///
    /// Re-pointed at the fact that replaced it: **`peers` matching is byte
    /// equality** (§1.5: *"every comparison of peer-ids is byte equality, and
    /// no comparison needs a public key"*). The mixed-form entry this test was
    /// built from is now simply an unreadable scope.
    #[test]
    fn peers_matching_is_byte_equality_over_one_form() {
        // The old fixture: an identity-form include and a SHA-256-form
        // exclude. Once "two spellings of A" is not a thing, this is just a
        // scope with a non-peer-id in it.
        let mixed = IdScope::with_exclude(vec![A_ID.into(), B_ID.into()], vec![A_SHA.into()]);
        assert!(
            !allows(B_ID, mixed.clone()),
            "the entry is unreadable, so B goes dark — and under `.21` that is \
             CORRECT, because the author wrote an exclude naming no peer. This \
             assertion was `allows(..)` before `.21`"
        );
        assert!(!allows(A_ID, mixed.clone()), "and A is not admitted either");
        assert!(!allows(A_SHA, mixed), "nor the non-peer-id itself");

        // What the author meant, spelled in the one admitted form, works by
        // byte equality alone — no key lookup, no recovery, no second table.
        let canonical = IdScope::with_exclude(vec![A_ID.into(), B_ID.into()], vec![A_ID.into()]);
        assert!(
            allows(B_ID, canonical.clone()),
            "B is admitted: include matches by byte equality"
        );
        assert!(
            !allows(A_ID, canonical),
            "A is excluded: exclude matches by byte equality"
        );
    }

    /// **0.8.3.20's third fail-closed arm: a target that cannot be
    /// canonicalized does not satisfy the grant `[MUST]`** — and arch ruled
    /// exactly this residual, including the `*` case: *"Only `*` could admit
    /// it, and §1.5 requires canonical form for that address anyway."*
    #[test]
    fn an_unresolvable_target_does_not_satisfy_even_a_wildcard_peers_grant() {
        assert!(
            !allows(C_SHA, IdScope::all()),
            "0.8.3.20: peers=[*] must NOT admit a target whose form cannot be \
             canonicalized — fail closed, by ruling, not by accident"
        );
        assert!(
            allows(B_ID, IdScope::all()),
            "control: peers=[*] does admit a canonical target, so the row above \
             is about the target's FORM and not about `*`"
        );
        // And the resolvable-by-arm-(b) case, which is the same target value
        // with its identity form present in the scope: now it resolves.
        assert!(
            !allows(
                C_SHA,
                IdScope::with_exclude(vec!["*".into()], vec![B_ID.into()])
            ),
            "C_SHA stays unresolvable when the scope carries a DIFFERENT \
             identity's identity-form value — arm (b) matches on the key, not \
             on the presence of any identity-form entry"
        );
    }

    /// The **orthogonality** guard `[MUST]` (0.8.2.29): adding §1.5 FORM
    /// canonicalization must NOT drag in §5.4 PATH canonicalization. *"Neither
    /// is a reading of the other"* — one direction is the `exclude` fail-open,
    /// the other is the F40 over-grant, and this unit must land the first
    /// without the second.
    ///
    /// ⚠ **This row is green with and without the form rule, and that is
    /// correct — it is a regression guard, not a driver.** Stated because a
    /// reader counting green rows as evidence for *this* unit would be
    /// miscounting: the five rows that drive the fail-open are the ones above,
    /// and they were confirmed to redden on a mutation that restores the raw
    /// `matches_id_scope(target_peer, …)` call. What this row catches is the
    /// *other* defect arriving later.
    #[test]
    fn peers_form_canonicalization_did_not_introduce_path_canonicalization() {
        // A path-shaped `peers` value is the pre-F40 spelling. It is not a
        // peer-id, does not decode, and therefore grants NOTHING — §3.6: "an
        // `include` written this way grants nothing". If path canonicalization
        // had leaked in, `/*/...` would start matching peers.
        assert!(
            !allows(B_ID, IdScope::new(vec![format!("/{}/system/tree", B_ID)])),
            "a path-shaped peers include must grant nothing — not match B_ID"
        );
        assert!(
            !allows(B_ID, IdScope::new(vec!["/*/*".into()])),
            "and a path wildcard in `peers` is not a peer wildcard"
        );
        // `*` remains the one id-scope wildcard, untouched by form rules.
        assert!(
            allows(B_ID, IdScope::new(vec!["*".into()])),
            "`*` is the id-scope wildcard and has no form to canonicalize"
        );
    }

    /// `check_permission_with_grant` is the entry point `connection.rs` calls
    /// at the dispatch boundary, and it carried its own copy of the `peers`
    /// comparison. **One rule, one function** — so the fail-open is driven
    /// through the second door too, or the two drift apart exactly as they did.
    #[test]
    fn the_dispatch_boundary_entry_point_enforces_the_same_peers_form_rule() {
        let scope = IdScope::with_exclude(vec!["*".into()], vec![A_ID.into()]);
        let with_grant = |target: &str, peers: IdScope| {
            check_permission_with_grant(
                "get",
                &format!("/{}/system/tree", target),
                target,
                None,
                &peers_token(peers),
                LOCAL_PEER,
                LOCAL_PEER,
                ConstraintDeclaration::keys_only(NO_DECLARED_CONSTRAINT_KEYS),
            )
        };
        assert!(
            with_grant(A_SHA, scope.clone()).is_none(),
            "the dispatch boundary must deny A_SHA under an exclude of A_ID too"
        );
        assert!(
            with_grant(B_ID, scope).is_some(),
            "control: and still admit B_ID"
        );
        assert!(
            with_grant(C_SHA, IdScope::all()).is_none(),
            "and refuse an unresolvable target under peers=[*]"
        );
    }

    /// ⭐ **`is_canonical_peer_id` is the whole of §1.5's form question now
    /// (0.8.3.21)** — the predicate that replaced `canonical_peer_id` and its
    /// two recovery arms.
    ///
    /// ⛔ **This test used to assert the opposite and was green.** It drove
    /// `canonical_peer_id(A_SHA, [A_ID]) == Some(A_ID)` — *"arm (b) recovers
    /// the key from an identity-form value of the scope"* — which was a
    /// correct reading of `0.8.3.20` and is a **non-conformance** under
    /// `0.8.3.21`: the SHA-256 form of an Ed25519 key is not a peer-id, so
    /// there is nothing to recover and nothing to recover it from. Arch's
    /// ruling is explicit that *"checks that assert acceptance of a
    /// non-canonical form now assert a non-conformance and are withdrawn."*
    /// Inverted rather than deleted, because the input is still the one that
    /// matters and the answer is what moved.
    #[test]
    fn only_the_one_form_per_key_type_is_a_peer_id() {
        // Ed25519's canonical form is identity-multihash.
        assert!(
            is_canonical_peer_id(A_ID),
            "an identity-form Ed25519 peer-id is THE form §1.5 admits"
        );

        // ⛔ The reversal. Every one of these was `Some(...)` before `.21`.
        for (label, value) in [
            ("the SHA-256 form of a key we hold", A_SHA),
            ("the SHA-256 form of another identity", C_SHA),
        ] {
            assert!(
                !is_canonical_peer_id(value),
                "{label}: the SHA-256 form of an Ed25519 key is NOT a peer-id \
                 (§1.5, 0.8.3.21) — no scope value and no recorded key makes it one"
            );
        }

        // And the two structural refusals, which `.21` did not change.
        assert!(!is_canonical_peer_id("not-a-peer-id"), "does not decode");
        assert!(
            !is_canonical_peer_id("2DFfrCdapVgjiNBPRUdNpwKLfLsmUaKHod4jmhakzBDs3W"),
            "Base58-shaped, decodes to an unallocated key_type"
        );

        // ⚠ The carve-out that survives: SHA-256-form IS canonical for a key
        // type whose §1.5 row says so. `.21` removed the SECOND spelling, not
        // the SHA-256 form — a reader who deletes the form outright breaks
        // Ed448, whose 57-byte key does not fit the identity form.
        let ed448 = entity_crypto::Ed448Keypair::from_seed(&[7u8; 57]).expect("ed448 seed");
        assert!(
            is_canonical_peer_id(ed448.peer_id().as_str()),
            "Ed448's canonical form IS SHA-256-form (§1.5 table) and stays admissible"
        );
    }

    /// `peers_scope_readable` fails closed in **both** positions — the
    /// symmetry `.21` introduced, replacing `resolve_peer_scope`'s
    /// drop-include / refuse-exclude asymmetry.
    ///
    /// ⚠ **The `exclude` row is the one with history.** It was the fail-open
    /// arch flagged as a *security* item for go: an `exclude` the verifier
    /// could not read carved out nothing, so the grant came out silently wider
    /// than its author wrote. Under `.21` it does not need its own disposition
    /// — the scope is simply unreadable, and an unreadable scope satisfies
    /// nothing from either side.
    #[test]
    fn an_unreadable_peers_scope_satisfies_nothing_in_either_position() {
        assert!(
            !peers_scope_readable(&IdScope::new(vec![A_SHA.into()])),
            "an unreadable INCLUDE must not grant"
        );
        assert!(
            !peers_scope_readable(&IdScope::with_exclude(vec!["*".into()], vec![A_SHA.into()])),
            "an unreadable EXCLUDE must not carve out nothing — the fail-open"
        );
        assert!(
            peers_scope_readable(&IdScope::with_exclude(vec!["*".into()], vec![A_ID.into()])),
            "control: `*` plus a canonical peer-id is readable"
        );
    }

    /// The mint-side refusal (§3.6; `400 unsupported_key_type`), driven at the
    /// predicate so the handler test does not have to enumerate shapes.
    #[test]
    fn minting_a_peers_value_in_a_form_1_5_does_not_admit_is_caught() {
        let grant = |peers: IdScope| GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["/*/*".into()]),
            resources: PathScope::new(vec!["/*/*".into()]),
            operations: IdScope::all(),
            peers: Some(peers),
            constraints: None,
            allowances: None,
        };
        assert_eq!(
            non_canonical_peers_value(&[grant(IdScope::new(vec![A_SHA.into()]))]).as_deref(),
            Some(A_SHA),
            "a SHA-256-form Ed25519 value in `include` is refused at mint"
        );
        assert_eq!(
            non_canonical_peers_value(&[grant(IdScope::with_exclude(
                vec!["*".into()],
                vec![A_SHA.into()]
            ))])
            .as_deref(),
            Some(A_SHA),
            "and in `exclude` — one disposition, both positions"
        );
        assert_eq!(
            non_canonical_peers_value(&[grant(IdScope::with_exclude(
                vec!["*".into()],
                vec![A_ID.into()]
            ))]),
            None,
            "control: canonical values mint"
        );
    }

    /// **0.8.2.16 in the DELEGATION path — the two defects core-go found in
    /// their own `grantCovers`, driven against ours.**
    ///
    /// §5.2 has said since `0.8.1` that a scope is matched **by its scope type**
    /// — `path-scope` (handlers, resources) canonicalized, `id-scope`
    /// (operations, peers) compared as literal identifiers — and that *"an id
    /// dimension canonicalized is a conformance defect."* `0.8.2.16` found that
    /// **both** normative code blocks did the thing the prose forbids, under a
    /// comment reading `; Uniform scope check for all grant dimensions`, and
    /// that *"an implementation reading the prose was conformant; one reading
    /// the pseudocode was not, and the pseudocode is what gets transcribed."*
    ///
    /// We read the prose. `check_permission` and `scope_subset_id` have always
    /// matched `operations` and `peers` literally, so this fold is a **no-op in
    /// this tree** — and the rule here is that an unproven negative in a sweep is
    /// how a no-op gets reported as a fix. These are the proofs, one per defect
    /// core-go reported at their seat:
    ///
    /// 1. **Operations matched with the path matcher instead of literal
    ///    id-scope**, which over-permits on a subset check. Under
    ///    canonicalization both sides of the pair below become
    ///    `/{local}/…`-qualified paths and `matches_pattern` reads the parent's
    ///    `pwn/*` as covering the child — the child is judged an attenuation of
    ///    a parent that does not grant it.
    /// 2. **The `peers` dimension not checked in the subset at all**, so a child
    ///    grant widens its network reach past its parent. Latent until PD-2
    ///    (0.8.2.17) makes `peers` live on the outbound path, and reachable the
    ///    moment it does — which it now is, at
    ///    `connection.rs::outbound_sub_dispatch_authorized`.
    ///
    /// **Enforcement is the mutation, not the assertion.** For (1), swapping
    /// `scope_subset_id` for `scope_subset_path` on the `operations` line of
    /// `grant_axes_subset` reddens the first row. For (2), deleting the final
    /// `scope_subset_id(child_peers, parent_peers)` — i.e. returning `true` —
    /// reddens the second. Both verified; each mutation reddens only its own row,
    /// which is what says the two dimensions are checked separately rather than
    /// one masking the other.
    #[test]
    fn delegation_attenuates_operations_and_peers_as_literal_id_scope() {
        let child_ops = make_token(vec![{
            let mut g = make_grant(&["*"], &["*"], &["pwn/escalate"]);
            g.peers = Some(IdScope::new(vec!["peer-a".into()]));
            g
        }]);
        let parent_ops = make_token(vec![{
            // `pwn/*` is a literal segment-prefix over IDENTIFIERS. It covers
            // `pwn/escalate` under either reading, so it is not the discriminator
            // — `system/tree` is: a canonicalizing matcher qualifies both sides
            // to `/{local}/…` and the parent's include list, read as paths, no
            // longer says what it says as identifiers.
            let mut g = make_grant(&["*"], &["*"], &["/*/pwn/escalate"]);
            g.peers = Some(IdScope::new(vec!["peer-a".into()]));
            g
        }]);
        assert!(
            !is_attenuated(&child_ops, &parent_ops, "local"),
            "operations is id-scope: the parent's `/*/pwn/escalate` is a LITERAL \
             identifier and does not cover the operation `pwn/escalate`. A \
             canonicalizing matcher reads it as a peer-wildcard path pattern and \
             covers it — that is 0.8.2.16 defect (1), and it widens authority \
             down a chain nobody re-checks."
        );

        let child_peers = make_token(vec![{
            let mut g = make_grant(&["*"], &["*"], &["*"]);
            g.peers = Some(IdScope::new(vec!["peer-a".into(), "peer-b".into()]));
            g
        }]);
        let parent_peers = make_token(vec![{
            let mut g = make_grant(&["*"], &["*"], &["*"]);
            g.peers = Some(IdScope::new(vec!["peer-a".into()]));
            g
        }]);
        assert!(
            !is_attenuated(&child_peers, &parent_peers, "local"),
            "peers is one of the four attenuated dimensions (§5.6): a child that \
             adds `peer-b` reaches a peer its parent never granted. Skipping the \
             dimension in the subset check is 0.8.2.16 defect (2)."
        );

        // The control the two rows above need: an honest narrowing on BOTH
        // dimensions still attenuates. Without it a `scope_subset` that returns
        // `false` unconditionally satisfies every assertion here.
        let honest = make_token(vec![{
            let mut g = make_grant(&["*"], &["*"], &["get"]);
            g.peers = Some(IdScope::new(vec!["peer-a".into()]));
            g
        }]);
        let broad = make_token(vec![{
            let mut g = make_grant(&["*"], &["*"], &["*"]);
            g.peers = Some(IdScope::new(vec!["peer-a".into(), "peer-b".into()]));
            g
        }]);
        assert!(
            is_attenuated(&honest, &broad, "local"),
            "narrowing operations and peers together is a valid attenuation"
        );
    }

    /// The other half of `0.8.2.16`, and it is an **absence** rather than a
    /// check: `scope_subset` gained `if child_scope.type != parent_scope.type:
    /// return false`, and there is nothing here to add.
    ///
    /// The spec's scopes are entities carrying their own `type`
    /// (`system/capability/path-scope` / `system/capability/id-scope`), so a
    /// grant can carry a mismatched pair and a transcribing implementation must
    /// refuse it. In this tree the scope type is fixed by the **dimension name**
    /// at the decoder — `decode_grant_entry` reads every dimension through the
    /// one shape-checking `read_scope_lists` and then *constructs* a `PathScope`
    /// for `handlers`/`resources` and an `IdScope` for `operations`/`peers`, the
    /// dimension name deciding which and no wire field consulted — so
    /// `PathScope` and `IdScope` are distinct Rust
    /// types and a mismatched pair does not typecheck. `grant_axes_subset` calls
    /// `scope_subset_path` and `scope_subset_id` on fixed dimensions; there is no
    /// call site where the two could meet.
    ///
    /// **Stated rather than silently omitted, per the closed-grammar rule**: a
    /// refusal that is unrepresentable and a refusal that was forgotten look
    /// identical from outside, and the next reader porting the spec's line has to
    /// know which this is. This test is the statement — it pins the
    /// dimension→scope-type mapping the argument rests on, so if a decoder ever
    /// starts reading a declared `type` off the wire, this row is where the
    /// missing refusal surfaces.
    #[test]
    fn scope_type_is_fixed_by_dimension_so_a_mismatched_pair_is_unrepresentable() {
        let g = decode_grant_entry(&ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("handlers".into()),
                ciborium::Value::Map(vec![(
                    ciborium::Value::Text("include".into()),
                    ciborium::Value::Array(vec![ciborium::Value::Text("system/tree".into())]),
                )]),
            ),
            (
                ciborium::Value::Text("resources".into()),
                ciborium::Value::Map(vec![(
                    ciborium::Value::Text("include".into()),
                    ciborium::Value::Array(vec![ciborium::Value::Text("*".into())]),
                )]),
            ),
            (
                ciborium::Value::Text("operations".into()),
                ciborium::Value::Map(vec![
                    (
                        ciborium::Value::Text("include".into()),
                        ciborium::Value::Array(vec![ciborium::Value::Text("get".into())]),
                    ),
                    // A declared `type` claiming the OTHER scope type. The
                    // decoder does not read it, which is the point: there is no
                    // input that produces a mismatched child/parent pair.
                    (
                        ciborium::Value::Text("type".into()),
                        ciborium::Value::Text("system/capability/path-scope".into()),
                    ),
                ]),
            ),
        ]))
        .expect("grant decodes");

        // `operations` came back an IdScope regardless of the declared type —
        // it is the field name that decides, at exactly one site.
        assert_eq!(g.operations.include, vec!["get".to_string()]);
        assert!(
            !matches_id_scope("/local/get", &g.operations.include, &g.operations.exclude),
            "operations matches LITERALLY: a path-shaped value does not match the \
             identifier `get`, whatever the scope map claimed its type was"
        );
        assert!(matches_id_scope(
            "get",
            &g.operations.include,
            &g.operations.exclude
        ));
    }

    fn make_token(grants: Vec<GrantEntry>) -> CapabilityToken {
        CapabilityToken {
            minted_under: None,
            grants,
            granter: Granter::Single(Hash::zero()),
            grantee: Hash::zero(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
    }

    /// **core-go's cohort question, answered by measurement rather than by
    /// reading our own dispatch code** — "can a delegated child capability
    /// `register` in your tree?"
    ///
    /// Our previous answer was that we found no rule treating a child
    /// (`parent != None`) differently, so it "points toward yes". Under §5.5a
    /// that reasoning describes the **defect**, not the pass, and it was
    /// looking at the wrong dimension entirely: nothing about delegation
    /// decides this. The **granter frame** does.
    ///
    /// §5.5a: a peer-relative resource pattern (bare `*`, `system/foo`)
    /// canonicalizes against the **granter's** peer-id, not the verifier's.
    /// A cap granted by the client therefore authorizes only the *client's*
    /// namespace, and reaches nothing on the responder — so `403` is the
    /// spec-REQUIRED answer, not a defect. go withdrew the same theory after
    /// reading the same passage.
    ///
    /// The control is the half that makes this a measurement: the identical
    /// cap with `/*/*` (explicit cross-peer form, which §5.5a MANDATES for
    /// cross-peer dispatch) **is** admitted. Without it, "denied" would be
    /// satisfied by a peer that denies everything.
    #[test]
    fn foreign_granted_peer_relative_resources_reach_nothing_locally() {
        // The cap is minted by REMOTE and presented against LOCAL_PEER.
        // ⛔ **Was a fabricated placeholder** —
        // `"2KRemoteGranterBase58xxxxxxxxxxxxxxxxxxxxxxxxx"`, 46 Base58 chars,
        // which satisfied the old syntactic `is_peer_id` and nothing else.
        // Under `0.8.3.21` a made-up Base58 string is not a peer-id at the
        // dispatch, path or readability gates, so `/{REMOTE_GRANTER}/…` stopped
        // validating and this test's granter-namespace arm went red.
        //
        // ⚠ **The failure is the check starting to work, not the migration
        // breaking something** — and it is the predicted class:
        // `entity-core-go` hit the same thing and had to migrate placeholders
        // to real minted ids across six packages (`ROUTING-2026-10-02-d` §2).
        // A real canonical peer-id distinct from `LOCAL_PEER` is the fixture
        // the assertions actually meant.
        const REMOTE_GRANTER: &str = B_ID;
        let target = ResourceTarget {
            targets: vec![format!("/{}/system/registry", LOCAL_PEER)],
            exclude: vec![],
        };

        // Every peer-relative spelling go probed, including the wildcard and
        // a literal path. All are granter-local, so none of them reach here.
        for resource in ["*", "system/registry", "system/registry/*"] {
            let token = make_token(vec![make_grant(&["*"], &[resource], &["*"])]);
            assert!(
                check_permission_with_grant(
                    "register-request",
                    "system/registry",
                    LOCAL_PEER,
                    Some(&target),
                    &token,
                    LOCAL_PEER,
                    REMOTE_GRANTER,
                    ConstraintDeclaration::keys_only(NO_DECLARED_CONSTRAINT_KEYS),
                )
                .is_none(),
                "peer-relative resource {:?} on a FOREIGN-granted cap authorized \
                 the verifier's namespace — §5.5a says it canonicalizes to the \
                 granter's",
                resource,
            );
        }

        // Control: explicit cross-peer form is admitted. This is the arm that
        // proves the denials above are about the frame and not about the cap
        // being refused wholesale.
        let open = make_token(vec![make_grant(&["*"], &["/*/*"], &["*"])]);
        assert!(
            check_permission_with_grant(
                "register-request",
                "system/registry",
                LOCAL_PEER,
                Some(&target),
                &open,
                LOCAL_PEER,
                REMOTE_GRANTER,
                ConstraintDeclaration::keys_only(NO_DECLARED_CONSTRAINT_KEYS),
            )
            .is_some(),
            "explicit cross-peer /*/* form must still authorize — §5.5a mandates \
             exactly this form for cross-peer dispatch",
        );

        // And the same peer-relative cap DOES reach its own granter's
        // namespace — the frame is applied, not merely ignored.
        let self_target = ResourceTarget {
            targets: vec![format!("/{}/system/registry", REMOTE_GRANTER)],
            exclude: vec![],
        };
        let token = make_token(vec![make_grant(&["*"], &["system/registry"], &["*"])]);
        assert!(
            check_permission_with_grant(
                "register-request",
                "system/registry",
                LOCAL_PEER,
                Some(&self_target),
                &token,
                LOCAL_PEER,
                REMOTE_GRANTER,
                ConstraintDeclaration::keys_only(NO_DECLARED_CONSTRAINT_KEYS),
            )
            .is_some(),
            "a granter-local resource must cover the GRANTER's own namespace",
        );
    }

    #[test]
    fn test_check_permission_simple() {
        let token = make_token(vec![make_grant(&["system/tree"], &["*"], &["get"])]);
        assert!(check_permission(
            "get",
            "system/tree",
            LOCAL_PEER,
            None,
            &token,
            LOCAL_PEER
        ));
        assert!(!check_permission(
            "put",
            "system/tree",
            LOCAL_PEER,
            None,
            &token,
            LOCAL_PEER
        ));
    }

    #[test]
    fn test_check_permission_wildcard_handlers() {
        let token = make_token(vec![make_grant(&["*"], &["*"], &["*"])]);
        assert!(check_permission(
            "get",
            "system/tree",
            LOCAL_PEER,
            None,
            &token,
            LOCAL_PEER
        ));
        assert!(check_permission(
            "put",
            "system/handler",
            LOCAL_PEER,
            None,
            &token,
            LOCAL_PEER
        ));
    }

    #[test]
    fn test_check_permission_wrong_handler() {
        let token = make_token(vec![make_grant(&["system/tree"], &["*"], &["get"])]);
        assert!(!check_permission(
            "get",
            "system/handler",
            LOCAL_PEER,
            None,
            &token,
            LOCAL_PEER
        ));
    }

    #[test]
    fn test_check_permission_with_resource() {
        let token = make_token(vec![make_grant(
            &["system/tree"],
            &["system/type/*"],
            &["get"],
        )]);
        let rt = ResourceTarget {
            targets: vec!["system/type/foo".into()],
            exclude: vec![],
        };
        assert!(check_permission(
            "get",
            "system/tree",
            LOCAL_PEER,
            Some(&rt),
            &token,
            LOCAL_PEER
        ));

        let rt_bad = ResourceTarget {
            targets: vec!["system/handler/foo".into()],
            exclude: vec![],
        };
        assert!(!check_permission(
            "get",
            "system/tree",
            LOCAL_PEER,
            Some(&rt_bad),
            &token,
            LOCAL_PEER
        ));
    }

    #[test]
    fn test_check_permission_multiple_grants() {
        let token = make_token(vec![
            make_grant(&["system/tree"], &["*"], &["get"]),
            make_grant(&["system/capability"], &[], &["request"]),
        ]);
        assert!(check_permission(
            "get",
            "system/tree",
            LOCAL_PEER,
            None,
            &token,
            LOCAL_PEER
        ));
        assert!(check_permission(
            "request",
            "system/capability",
            LOCAL_PEER,
            None,
            &token,
            LOCAL_PEER
        ));
    }

    /// R-5 (CROSS-IMPL-ACME-RUST): a grant whose resources use
    /// the bare `*` wildcard does NOT cover paths in other peers' namespaces
    /// (canonicalize maps `*` → `/{local}/*`). Cross-namespace coverage
    /// requires the explicit peer-wildcard form `/*/*`. This test pins the
    /// distinction so future grant constructors don't drift.
    #[test]
    fn test_resource_wildcard_local_vs_cross_namespace() {
        // Bare `*` — local-namespace-only.
        let local_only_token = make_token(vec![make_grant(&["system/tree"], &["*"], &["put"])]);
        let local_target = ResourceTarget {
            targets: vec![format!("/{}/system/foo", LOCAL_PEER)],
            exclude: vec![],
        };
        let cross_target = ResourceTarget {
            targets: vec![format!("/{}/system/signature/abc", OTHER_PEER)],
            exclude: vec![],
        };
        assert!(
            check_permission(
                "put",
                "system/tree",
                LOCAL_PEER,
                Some(&local_target),
                &local_only_token,
                LOCAL_PEER
            ),
            "bare `*` covers local-namespace paths"
        );
        assert!(
            !check_permission(
                "put",
                "system/tree",
                LOCAL_PEER,
                Some(&cross_target),
                &local_only_token,
                LOCAL_PEER
            ),
            "bare `*` MUST NOT cover other-peer namespaces"
        );

        // Explicit `/*/*` — cross-namespace.
        let cross_token = make_token(vec![make_grant(&["system/tree"], &["/*/*"], &["put"])]);
        assert!(
            check_permission(
                "put",
                "system/tree",
                LOCAL_PEER,
                Some(&cross_target),
                &cross_token,
                LOCAL_PEER
            ),
            "/*/* MUST cover any peer namespace (V7 §6.5 invariant pointer)"
        );
    }

    /// R-5 conformance: `debug_open_grants` MUST authorize tree:put to
    /// signature paths under any peer namespace. The pre-R-5 shape used
    /// bare `*` for resources, which canonicalized to local-only and
    /// rejected cross-namespace writes the test driver issues.
    #[test]
    fn test_debug_open_grants_authorizes_cross_namespace_signature_writes() {
        let token = make_token(debug_open_grants());
        let rt = ResourceTarget {
            targets: vec![format!("/{}/system/signature/abcdef", OTHER_PEER)],
            exclude: vec![],
        };
        assert!(
            check_permission(
                "put",
                "system/tree",
                LOCAL_PEER,
                Some(&rt),
                &token,
                LOCAL_PEER
            ),
            "R-5: --debug-grants MUST permit cross-namespace tree:put"
        );
    }

    // --- §3 advertisement filter (arch ruling 2026-08-05) ---

    /// One advertised entry in the shape `advertised_served_scope` builds:
    /// a handler, everything else unconstrained.
    fn advertised_entry(handler: &str, ops: Vec<&str>) -> GrantEntry {
        GrantEntry {
            readable: true,
            handlers: PathScope::new(vec![handler.into()]),
            resources: PathScope::new(vec!["*".into()]),
            operations: IdScope::new(ops.into_iter().map(String::from).collect()),
            peers: None,
            constraints: None,
            allowances: None,
        }
    }

    fn grant_entry(handlers: Vec<&str>, ops: Vec<&str>) -> GrantEntry {
        GrantEntry {
            readable: true,
            handlers: PathScope::new(handlers.into_iter().map(String::from).collect()),
            resources: PathScope::new(vec![]),
            operations: IdScope::new(ops.into_iter().map(String::from).collect()),
            peers: None,
            constraints: None,
            allowances: None,
        }
    }

    /// The ruled matching rule: entry ⊆ advertised on the four axes, under the
    /// same relation the chain uses for attenuation. Exact-op-match and
    /// namespace-prefix-match are named non-conformant, so the cases that
    /// distinguish them are the load-bearing ones.
    #[test]
    fn test_advertisement_filter_matching_rule() {
        let advertised = vec![advertised_entry("foo/bar", vec!["*"])];

        // Ordinary attenuation direction — covered.
        assert!(
            advertisement_covers(
                &advertised,
                &grant_entry(vec!["foo/bar"], vec!["get"]),
                LOCAL_PEER
            ),
            "entry ⊆ advertised on every axis is exactly the retained case"
        );

        // A sibling under the same namespace prefix is NOT covered: the
        // advertised scope names `foo/bar`, not `foo/*`. Namespace-prefix
        // matching is what the ruling calls non-conformant.
        assert!(
            !advertisement_covers(
                &advertised,
                &grant_entry(vec!["foo/baz"], vec!["get"]),
                LOCAL_PEER
            ),
            "namespace-prefix matching is non-conformant — `foo/baz` is not served"
        );

        // A wildcard subtree claim exceeds the single advertised handler.
        assert!(
            !advertisement_covers(
                &advertised,
                &grant_entry(vec!["foo/*"], vec!["get"]),
                LOCAL_PEER
            ),
            "`foo/*` claims more than the one handler advertised under it"
        );

        // Operations narrow correctly against an advertised operation set.
        let narrow = vec![advertised_entry("foo/bar", vec!["get"])];
        assert!(advertisement_covers(
            &narrow,
            &grant_entry(vec!["foo/bar"], vec!["get"]),
            LOCAL_PEER
        ),);
        assert!(
            !advertisement_covers(
                &narrow,
                &grant_entry(vec!["foo/bar"], vec!["put"]),
                LOCAL_PEER
            ),
            "an operation the advertised scope does not carry is not covered"
        );
    }

    /// **Drop, not narrow** — the half of the ruling a rewrite would quietly
    /// violate. A mixed entry naming one served and one unserved handler is
    /// dropped whole; it is NOT rewritten to the served half, because that
    /// would hand a counterpart a grant no operator authored.
    #[test]
    fn test_advertisement_filter_drops_a_mixed_entry_whole() {
        let advertised = vec![advertised_entry("foo/bar", vec!["*"])];
        let mixed = grant_entry(vec!["foo/bar", "app/echo"], vec!["get"]);

        assert!(
            !advertisement_covers(&advertised, &mixed, LOCAL_PEER),
            "an entry is retained only if ALL of it is covered — any-include \
             matching would retain this one and grant `app/echo` authority the \
             peer does not serve"
        );
    }

    /// §5.6 constraint/allowance attenuation is deliberately NOT applied: the
    /// ruling names four axes, and an advertised scope is a statement about
    /// what this peer serves, not a parent capability. Applying the allowance
    /// rule ("child MUST NOT add keys the parent lacks") against a manifest
    /// that expresses no allowances would drop every operator entry carrying
    /// one, silently and entry-wide.
    #[test]
    fn test_advertisement_filter_ignores_constraints_and_allowances() {
        let advertised = vec![advertised_entry("foo/bar", vec!["*"])];
        let mut entry = grant_entry(vec!["foo/bar"], vec!["get"]);
        let mut allowances = std::collections::BTreeMap::new();
        allowances.insert(
            "scope".to_string(),
            ciborium::Value::Text("content_store".into()),
        );
        entry.allowances = Some(allowances);

        assert!(
            advertisement_covers(&advertised, &entry, LOCAL_PEER),
            "an operator-authored allowance is not an unadvertised handler"
        );
    }

    /// The universal-handler carve-out, pinned so that a later arch ruling
    /// against it is a visible test change rather than silent drift.
    ///
    /// No finite advertised scope covers `handlers: ["*"]`, so the literal
    /// "drop, not narrow" deletes open access entirely. Retained iff this peer
    /// serves anything at all. Converged with `entity-core-go`'s
    /// `advertisedCovers`; both routed.
    #[test]
    fn test_advertisement_filter_keeps_the_universal_carve_out() {
        let advertised = vec![advertised_entry("foo/bar", vec!["*"])];
        let universal = grant_entry(vec!["*"], vec!["*"]);

        assert!(
            advertisement_covers(&advertised, &universal, LOCAL_PEER),
            "the universal grant was dropped — that is the literal reading, and \
             it deletes open access on every peer. If arch rules for the literal \
             reading this test changes deliberately"
        );
        assert!(
            !advertisement_covers(&[], &universal, LOCAL_PEER),
            "a peer that serves nothing advertises nothing — the carve-out is \
             'backed by whatever we serve', not 'always backed'"
        );
    }

    // --- Resource scope checking ---

    #[test]
    fn test_check_resource_scope_simple() {
        let rt = ResourceTarget {
            targets: vec!["system/type/foo".into()],
            exclude: vec![],
        };
        let scope = PathScope::new(vec!["system/type/*".into()]);
        assert!(check_resource_scope(&rt, &scope, LOCAL_PEER, LOCAL_PEER));
    }

    #[test]
    fn test_check_resource_scope_denied() {
        let rt = ResourceTarget {
            targets: vec!["system/handler/foo".into()],
            exclude: vec![],
        };
        let scope = PathScope::new(vec!["system/type/*".into()]);
        assert!(!check_resource_scope(&rt, &scope, LOCAL_PEER, LOCAL_PEER));
    }

    #[test]
    fn test_check_resource_scope_with_grant_exclude() {
        let rt = ResourceTarget {
            targets: vec!["system/type/secret".into()],
            exclude: vec![],
        };
        let scope = PathScope::with_exclude(
            vec!["system/type/*".into()],
            vec!["system/type/secret".into()],
        );
        assert!(!check_resource_scope(&rt, &scope, LOCAL_PEER, LOCAL_PEER));
    }

    /// V7 §5.5 / PR-8 (v7.73 V2(a) shape): a cap's bare `*` resource pattern
    /// canonicalizes against the *granter's* namespace, not the verifier's.
    /// A foreign-granted bare-`*` cap MUST NOT cover a target in the verifier's
    /// namespace; the same cap self-issued (granter == verifier) DOES.
    #[test]
    fn test_check_resource_scope_pr8_granter_frame() {
        // Any peer-id distinct from LOCAL_PEER; canonicalize only string-formats it.
        const FOREIGN_GRANTER: &str = "9aBcDeFgHiJkLmNoPqRsTuVwXyZabcdefghijkLmNoPqRsTu";
        let scope = PathScope::new(vec!["*".into()]); // peer-local-of-granter
        let rt = ResourceTarget {
            targets: vec!["system/type/system/peer".into()], // bare → verifier (local) frame
            exclude: vec![],
        };
        // Foreign granter: grant `*` → /{FOREIGN}/*, target → /{LOCAL}/... → DENY.
        assert!(
            !check_resource_scope(&rt, &scope, LOCAL_PEER, FOREIGN_GRANTER),
            "foreign-granted bare-* cap must not reach the verifier's namespace (PR-8)"
        );
        // Self-issued: grant `*` → /{LOCAL}/*, covers the local-frame target → ALLOW.
        assert!(
            check_resource_scope(&rt, &scope, LOCAL_PEER, LOCAL_PEER),
            "self-issued bare-* cap covers the local namespace"
        );
    }

    // -----------------------------------------------------------------------
    // §5.2 `effective_targets` + §5.4 R11/G6 (0.8.2.20)
    // -----------------------------------------------------------------------

    /// `effective_targets` is **pattern-aware and canonicalizing**, not set
    /// subtraction.
    ///
    /// This row exists because `[t for t in targets if t not in exclude]` is the
    /// obvious reading of *"targets minus the caller's own exclude"* and it
    /// implements none of the rule: an exclude of `app/*` removes a target of
    /// `/{p}/app/x`, and an exclude written peer-relative removes a target
    /// written absolute. A naive string reduction removes nothing, the arity
    /// stays 1, and the fix reports done while the bypass is open.
    #[test]
    fn effective_targets_is_pattern_aware_and_canonicalizing() {
        // Pattern exclude removes a concrete target under it.
        let rt = ResourceTarget {
            targets: vec![format!("/{}/app/x", LOCAL_PEER)],
            exclude: vec!["app/*".into()], // peer-relative, canonicalizes
        };
        assert!(
            effective_targets(Some(&rt), LOCAL_PEER).is_empty(),
            "a patterned, peer-relative exclude must remove an absolute target under it"
        );

        // Mixed: the survivor is the one NOT excluded, and it is the SUBJECT.
        let rt = ResourceTarget {
            targets: vec![
                format!("/{}/app/secret", LOCAL_PEER),
                format!("/{}/app/public", LOCAL_PEER),
            ],
            exclude: vec![format!("/{}/app/secret", LOCAL_PEER)],
        };
        let eff = effective_targets(Some(&rt), LOCAL_PEER);
        assert_eq!(
            eff.len(),
            1,
            "arity one — an arity check alone says `proceed`"
        );
        assert_eq!(
            eff[0],
            format!("/{}/app/public", LOCAL_PEER),
            "⛔ the element, not targets[0]: `targets[0]` is the EXCLUDED path, and \
             a handler that counts this list and then indexes targets[0] has \
             implemented the arithmetic completely and shipped the bypass"
        );

        // An absent resource and a fully self-excluded one are the same answer.
        assert!(effective_targets(None, LOCAL_PEER).is_empty());
        let rt = ResourceTarget {
            targets: vec![format!("/{}/app/x", LOCAL_PEER)],
            exclude: vec![format!("/{}/app/x", LOCAL_PEER)],
        };
        assert!(effective_targets(Some(&rt), LOCAL_PEER).is_empty());
    }

    /// ⛔ **F156 — AN UNMATCHABLE CALLER EXCLUDE COVERS EVERY TARGET**
    /// (`0.8.3.29` §5.2 `effective_targets`).
    ///
    /// ⚠ **A unit row is the ONLY instrument, and that is a property of the
    /// rule rather than a shortcut.** §6.5's admission refuses such an
    /// `exclude` `400 invalid_path` before any dispatch reaches this function
    /// (`core/peer/tests/fold_refusal_order.rs` row 1 drives it), so **no wire
    /// frame can produce this input.** What can is a handler's in-process
    /// sub-dispatch, which builds a `ResourceTarget` directly. go says the same
    /// of its own row.
    ///
    /// ⭐ **Why the arm cannot live in the loop:** [`is_covered_by`] calls
    /// [`matches_pattern`], which is false on [`NEVER_MATCH`] *in either
    /// operand* (§5.4) — so an unmatchable exclude covers nothing, is silently
    /// ignored, and the operation runs **wider than the request asked for**.
    /// The caller wrote *"not this"* and got *"all of it"*.
    #[test]
    fn an_unmatchable_caller_exclude_narrows_the_effective_set_to_empty() {
        for unmatchable in ["./x", "../x", "*/x", NEVER_MATCH] {
            let rt = ResourceTarget {
                targets: vec![
                    format!("/{}/app/a", LOCAL_PEER),
                    format!("/{}/app/b", LOCAL_PEER),
                ],
                exclude: vec![unmatchable.to_string()],
            };
            assert!(
                effective_targets(Some(&rt), LOCAL_PEER).is_empty(),
                "exclude {unmatchable:?}: F156 returns the empty set BEFORE any target is \
                 tested. Mutation: delete the sentinel loop and this returns both \
                 targets — the exclude ignored, the operation wider than the request"
            );
        }

        // ⭐ **The control, and it is what makes the row about the sentinel
        // rather than about the presence of any exclude at all**: a *matchable*
        // exclude that covers neither target removes neither.
        let rt = ResourceTarget {
            targets: vec![
                format!("/{}/app/a", LOCAL_PEER),
                format!("/{}/app/b", LOCAL_PEER),
            ],
            exclude: vec![format!("/{}/other/*", LOCAL_PEER)],
        };
        assert_eq!(
            effective_targets(Some(&rt), LOCAL_PEER).len(),
            2,
            "control: an exclude naming something else narrows nothing"
        );
    }

    /// ⛔ **F157 — ADMISSION IS TWO CAUSES, OVER `targets` AND `exclude`, AND
    /// NOTHING ELSE** (§6.5, §5.4; post-`0.8.3.29` D-15 ruling 2, D-16 rule 3).
    ///
    /// The causes were three and are now two, because D-16 folded *a null
    /// byte* and *an empty segment* into §1.4's one predicate and widened the
    /// first to every C0 control and DEL:
    ///
    /// 1. the **normalized** entry breaks §1.4's path rules (`path_rules_hold`);
    /// 2. the entry canonicalizes to [`NEVER_MATCH`].
    ///
    /// ⛔ **EVERY REFUSED INPUT IS PAIRED WITH AN ADMITTED ONE FROM JUST
    /// OUTSIDE THE REFUSED SET `[MUST]`** — F165 /
    /// `GUIDE-CONFORMANCE` §2.4a, which binds our own check sets and not only
    /// the cohort's. The pairing is what makes this a row about *where the
    /// boundary is* rather than about refusal happening at all: the table
    /// below is written as pairs for that reason, and a one-sided version of
    /// it passes with admission replaced by *"refuse everything"*.
    #[test]
    fn resource_admission_is_two_causes_over_both_members() {
        // ⛔ **D-16 and D-15's refused half, each beside the admitted input
        // just outside it.** Read the pairs across, not down.
        //
        // | refused | admitted just outside | the boundary being drawn |
        // |---|---|---|
        // | `a\x01b`  | `a\u{85}b` | C0 is refused, C1 is NOT (`char::is_control` gets this wrong) |
        // | `a\x7fb`  | `a b`      | DEL is refused, SPACE is a naming character |
        // | `entity://{p}//x` | `entity://{p}/x` | the scheme's `//` is not an empty segment; a second one is |
        // | `entity:///x` | `/{p}/x` | an empty AUTHORITY is an empty segment — R-19-1 |
        for bad in [
            // §1.4's control characters, at admission (D-16 rule 3). ⚠ Before
            // this ruling `a\x01b` reached the HANDLER here and answered
            // `404 not_found` (go's R-19-2).
            "app/a\u{01}b",
            "app/a\u{7f}b",
            "app/\0/x",
            "app/a\u{1f}b",
            // Empty segments, in every spelling (D-15 ruling 2).
            "app//x",
            "/a//b",
            "entity://2KJxiTX9edZhVe7NwkH4DMrQ19RdpZTeFFMNsyL1ZeKuwk//x",
            // ⛔ **R-19-1.** An empty authority normalizes to `//x`. This
            // answered `403 capability_denied` until D-15, because a scheme
            // *strip* left `/x` and the entry died later as unmatchable.
            "entity:///x",
            // Unmatchable forms.
            "./x",
            "../x",
            "*/x",
            NEVER_MATCH,
        ] {
            assert!(
                inadmissible_resource_entry(bad, LOCAL_PEER).is_some(),
                "{bad:?} is inadmissible (§6.5; 400 invalid_path)"
            );
            // And through both members of the whole resource.
            let as_target = ResourceTarget {
                targets: vec![bad.to_string()],
                exclude: vec![],
            };
            let as_exclude = ResourceTarget {
                targets: vec![format!("/{}/app/a", LOCAL_PEER)],
                exclude: vec![bad.to_string()],
            };
            assert!(
                admit_resource_target(&as_target, LOCAL_PEER).is_err(),
                "{bad:?} as a target"
            );
            assert!(
                admit_resource_target(&as_exclude, LOCAL_PEER).is_err(),
                "{bad:?} as an EXCLUDE — the half that was not admitted at all before \
                 the fold"
            );
        }

        // ⛔ **Admitted, and each of these is a direction a wider rule breaks.**
        for ok in [
            // A pattern whose first segment is `*`: `validate_absolute_path`
            // refuses it, admission must not (go's measured defect).
            "/*/secret",
            "/*/*",
            // Peer-relative and bare-wildcard forms.
            "app/x",
            "*",
            "app/*",
            // A first segment that is not a peer-id: a fault, but not an
            // admission fault — scope answers it.
            "/not-a-peer-id/x",
            // A trailing slash is DATA for the tree's prefix operations.
            "app/test/follow/",
            // ⚠ **The `entity://` form**, whose scheme contains `//` and is not
            // an empty segment. Written without normalization, this seat's own
            // cross-peer reactive push stopped delivering.
            "entity://2KJxiTX9edZhVe7NwkH4DMrQ19RdpZTeFFMNsyL1ZeKuwk/system/sdk/subs/1",
            // ⛔ **D-16's admitted half, and it is the half this tree got
            // WRONG in the other direction.** C1 is two bytes in UTF-8, both
            // ≥ 0x80, so no byte-oriented consumer acts on it; SPACE is a
            // naming character. Three sites here refused `a\u{85}b` on a
            // `char::is_control`, which is the Unicode `Cc` category.
            "app/a\u{85}b",
            "app/a b",
            "app/a\u{9f}b",
        ] {
            assert!(
                inadmissible_resource_entry(ok, LOCAL_PEER).is_none(),
                "{ok:?} is admissible — admission is §1.4's path rules on the NORMALIZED \
                 entry, or a NEVER_MATCH form, and nothing else"
            );
            // The admitted half has to be admitted through the whole resource
            // too, or `exclude` quietly keeps a stricter rule than `targets`.
            assert!(
                admit_resource_target(
                    &ResourceTarget {
                        targets: vec![format!("/{}/app/a", LOCAL_PEER)],
                        exclude: vec![ok.to_string()],
                    },
                    LOCAL_PEER
                )
                .is_ok(),
                "{ok:?} as an EXCLUDE is admitted too"
            );
        }
    }

    /// ⛔ **D-15 — THE TWO SPELLINGS OF ONE ADDRESS GIVE ONE ANSWER, AND THAT
    /// IS THE RULING'S POINT `[MUST]`** (post-`0.8.3.29` D-15 input 3:
    /// *"`/{p}/x` and `entity://{p}/x` give the same answer under the same
    /// grant"*).
    ///
    /// ⚠ **An admission row cannot see this.** Both spellings are *admitted*,
    /// so a row that only asserts admission passes while the two forms resolve
    /// to different paths and answer `200` and `403`. The subject is what they
    /// CANONICALIZE to, which is the value scope is evaluated on.
    #[test]
    fn one_address_in_two_spellings_resolves_to_one_path() {
        const P: &str = "2KJxiTX9edZhVe7NwkH4DMrQ19RdpZTeFFMNsyL1ZeKuwk";
        let absolute = canonicalize(&format!("/{P}/app/x"), LOCAL_PEER);
        let uri_form = canonicalize(&format!("entity://{P}/app/x"), LOCAL_PEER);
        assert_eq!(
            absolute, uri_form,
            "D-15: §5.5a REQUIRES a cross-peer capability to be writable as \
             `entity://{{target}}/…`, so a seat where the two spellings canonicalize apart \
             makes an address its own capability vocabulary can name unreachable"
        );
        // And the same for the peer this peer is not — the dimension-4 case,
        // which is the one a local-only fixture never drives.
        assert_ne!(
            absolute,
            canonicalize("app/x", LOCAL_PEER),
            "control: a peer-RELATIVE spelling names a different address, and must not \
             collapse into the foreign one"
        );
    }

    /// A malformed target **stays in the effective list** (§5.2's comment:
    /// *"NEVER_MATCH is not skipped here — it cannot be covered by any
    /// exclude"*), so it counts toward the arity and is refused downstream.
    ///
    /// Dropping it instead would be the quiet wrong answer: `targets:[*/x, good]`
    /// would reduce to `[good]` and **proceed**, where the rule makes it two
    /// entries and therefore `ambiguous_resource`.
    #[test]
    fn a_malformed_target_stays_in_the_effective_list_and_counts() {
        let rt = ResourceTarget {
            targets: vec!["*/x".into(), format!("/{}/app/good", LOCAL_PEER)],
            exclude: vec![],
        };
        let eff = effective_targets(Some(&rt), LOCAL_PEER);
        assert_eq!(eff.len(), 2, "the malformed target is counted, not dropped");
        // The RAW survivor (0.8.2.21) — the target as the caller wrote it. The
        // SKIP that let it survive was decided on the canonical form, which is
        // the half that has to agree across layers; the returned value is not.
        assert_eq!(
            eff[0], "*/x",
            "returns the raw survivor, not its canonical form"
        );
        assert_eq!(
            canonicalize(&eff[0], LOCAL_PEER),
            NEVER_MATCH,
            "and canonicalizing it is still NEVER_MATCH — the consumer's job"
        );

        // And it cannot be excluded away, which is why the skip is safe to run
        // before the refusal.
        let rt = ResourceTarget {
            targets: vec!["*/x".into()],
            exclude: vec!["*".into(), "/*/*".into()],
        };
        assert_eq!(
            effective_targets(Some(&rt), LOCAL_PEER),
            vec!["*/x".to_string()],
            "no exclude — not even a universal one — removes the NEVER_MATCH target"
        );
    }

    /// The raw return is a property of the VALUE only; the SKIP still runs on
    /// canonical forms, and that half is what two layers have to agree on.
    ///
    /// The discriminator is a peer-relative target excluded by its absolute
    /// spelling: under a raw *skip* the two strings never compare equal and the
    /// target survives — which is `F68` with the comparison done in the wrong
    /// frame. Mutation-verified: replacing `is_covered_by(&ct, …)` with
    /// `is_covered_by(target, …)` reddens this row and leaves the raw-return
    /// assertions above green.
    #[test]
    fn the_skip_is_canonical_even_though_the_return_is_raw() {
        let rt = ResourceTarget {
            targets: vec!["app/secret".into()],
            exclude: vec![format!("/{}/app/secret", LOCAL_PEER)],
        };
        assert!(
            effective_targets(Some(&rt), LOCAL_PEER).is_empty(),
            "a peer-relative target excluded by its ABSOLUTE spelling is still excluded"
        );

        // And the surviving value is the caller's spelling, not ours — this is
        // what §6.13's install-pattern derivation reads.
        let rt = ResourceTarget {
            targets: vec!["system/handler/myapp".into()],
            exclude: vec![],
        };
        assert_eq!(
            effective_targets(Some(&rt), LOCAL_PEER),
            vec!["system/handler/myapp".to_string()],
            "§6.13 derives the install pattern against the `system/handler/` \
             prefix and its worked example target is peer-relative — a canonical \
             return makes that derivation not fire"
        );
    }

    /// §5.4's matcher rule, asserted **directly on the function** because that is
    /// the level the spec rules it at: *"NEVER_MATCH never matches, in either
    /// operand. This arm is FIRST and is a matcher rule, not a property of the
    /// string: the arm below returns true for a bare `*` operand, so safety MUST
    /// NOT rest on a value merely looking unmatchable."*
    ///
    /// ⚠ **This row exists because the claim was written in a comment and the
    /// mutation that was supposed to prove it PASSED.** Moving the NEVER_MATCH
    /// arm after the `pattern == "*"` arm left every other test in this file
    /// green — `canonicalize` never yields a bare `*` (it yields
    /// `/{peer}/*`), and `/*/*` reaches the recursion through the `/*/` arm, so
    /// no fixture anywhere put NEVER_MATCH next to a bare `*`. The ordering is
    /// still the rule; it was simply unmeasured, which is indistinguishable from
    /// absent.
    #[test]
    fn never_match_loses_to_every_pattern_including_a_bare_star() {
        assert!(
            !matches_pattern(NEVER_MATCH, "*"),
            "the bare-`*` arm returns true for any path — the NEVER_MATCH arm \
             MUST precede it, and this is the only assertion in the tree that \
             fails if the two are swapped"
        );
        // CONTROL: the bare-`*` arm still matches an ordinary path, so the row
        // above is not satisfied by a matcher that refuses everything.
        assert!(matches_pattern(&format!("/{}/app/x", LOCAL_PEER), "*"));

        // Either operand, and the other shapes for completeness.
        assert!(!matches_pattern(NEVER_MATCH, "/*/*"));
        assert!(!matches_pattern(NEVER_MATCH, NEVER_MATCH));
        assert!(!matches_pattern(
            &format!("/{}/app/x", LOCAL_PEER),
            NEVER_MATCH
        ));
        assert!(!matches_pattern(NEVER_MATCH, &format!("/{}/*", LOCAL_PEER)));
    }

    /// ⛔ **`CORE-EXCLUDE-UNMATCHABLE-1` (§5.2, §5.4 — 0.8.2.21), at the three
    /// sites the ruling enumerates, plus the control that makes a denial mean
    /// something.**
    ///
    /// The vector's own shape: a grant `{include:["/*/*"], exclude:["*/secret"]}`
    /// and a request for `/{peer}/secret`. `*/`-leading canonicalizes to
    /// `NEVER_MATCH`, so under `0.8.2.20` the exclusion excluded **nothing** and
    /// the request was allowed — a grant silently wider than its author wrote,
    /// with no error anywhere, because the sentinel is designed not to raise.
    ///
    /// **Every deny row here is paired with the well-formed-exclude control the
    /// vector requires**, because all three denials pass trivially against a
    /// peer that denies everything, and that peer is what a "fix" that deletes
    /// the exclude arm looks like from outside.
    #[test]
    fn an_unmatchable_exclude_excludes_everything_at_every_site() {
        let secret = format!("/{}/secret", LOCAL_PEER);
        let other = format!("/{}/public", LOCAL_PEER);

        // --- Site 1: matches_scope's exclude loop (every dimension, every grant)
        assert!(
            !matches_scope(&secret, &["/*/*".into()], &["*/secret".into()], LOCAL_PEER),
            "site 1 (matches_scope): an unmatchable exclude denies"
        );
        assert!(
            !matches_scope(&secret, &["/*/*".into()], &["/*/secret".into()], LOCAL_PEER),
            "CONTROL: a well-formed exclude denies the path it covers"
        );
        assert!(
            matches_scope(&other, &["/*/*".into()], &["/*/secret".into()], LOCAL_PEER),
            "CONTROL: and it allows the path it does not — a working exclusion \
             is not a matcher that refuses everything"
        );

        // --- Site 2: check_resource_scope, CONCRETE target arm
        let concrete = ResourceTarget {
            targets: vec![secret.clone()],
            exclude: vec![],
        };
        let unmatchable = PathScope::with_exclude(vec!["/*/*".into()], vec!["*/secret".into()]);
        let well_formed = PathScope::with_exclude(vec!["/*/*".into()], vec!["/*/secret".into()]);
        assert!(
            !check_resource_scope(&concrete, &unmatchable, LOCAL_PEER, LOCAL_PEER),
            "site 2 (concrete arm): the vector's own row"
        );
        assert!(
            !check_resource_scope(&concrete, &well_formed, LOCAL_PEER, LOCAL_PEER),
            "CONTROL: well-formed exclude still denies"
        );
        let elsewhere = ResourceTarget {
            targets: vec![other.clone()],
            exclude: vec![],
        };
        assert!(
            check_resource_scope(&elsewhere, &well_formed, LOCAL_PEER, LOCAL_PEER),
            "CONTROL: the discriminating allow — without it the two denies above \
             are satisfied by a peer that denies everything"
        );

        // --- Site 3: check_resource_scope, PATTERN target arm.
        //
        // ⚠ **This is a DEPARTURE from 0.8.2.21's pseudocode and the reason is a
        // measurement, not a reading.** The fold enumerates three sites and adds
        // the arm to two, calling this one *"fail-closed BY ACCIDENT, the test
        // is negated for an unrelated reason"* — the negated test being
        // `if not is_covered_by(cge, caller_exclude): return false`, which does
        // deny, because `is_covered_by` cannot cover NEVER_MATCH.
        //
        // That line is never REACHED. `patterns_overlap(ct, "/never-match")` is
        // false for every real pattern target — `strip_wildcard` leaves the
        // sentinel intact and neither string is a prefix of the other — so the
        // loop `continue`s and the unmatchable exclude is skipped, exactly as it
        // was in the concrete arm. Spec-literal, site 3 is fail-OPEN.
        //
        // The two assertions below are the measurement: the first states the
        // overlap predicate's answer (the premise), the second states the
        // consequence.
        assert!(
            !patterns_overlap(&format!("/{}/*", LOCAL_PEER), NEVER_MATCH),
            "the premise: an unmatchable grant exclude does not OVERLAP a pattern \
             target, so the negated is_covered_by test the ruling relies on is \
             never reached"
        );
        let pattern_target = ResourceTarget {
            targets: vec![format!("/{}/*", LOCAL_PEER)],
            exclude: vec![],
        };
        assert!(
            !check_resource_scope(&pattern_target, &unmatchable, LOCAL_PEER, LOCAL_PEER),
            "site 3 (pattern arm): denies here too — spec-literal this ALLOWS"
        );
        assert!(
            check_resource_scope(
                &pattern_target,
                &PathScope::new(vec!["/*/*".into()]),
                LOCAL_PEER,
                LOCAL_PEER
            ),
            "CONTROL: a pattern target under a grant with no exclude is allowed"
        );
    }

    /// ⛔ **The FOURTH site, which `0.8.2.21` does not enumerate: §6.3's
    /// `check_path_permission`.**
    ///
    /// The ruling measures three sites and all three are in §5.2, because §6.3's
    /// pseudocode delegates its resource dimension to `matches_scope` and
    /// therefore inherits the fix for free. **Ours did not**: it open-coded the
    /// same predicate as `is_covered_by(include) && !is_covered_by(exclude)`,
    /// which is `matches_scope`'s body minus the arm — so the fail-open survived
    /// here after the three named sites were closed.
    ///
    /// This is the site where it costs most. §6.3 is **sole** resource
    /// enforcement whenever `EXECUTE.resource` is absent (§3.2 runs no
    /// dispatch-level resource check at all), so there is no §5.2 layer behind
    /// it to catch the miss.
    ///
    /// Mutation-verified: restoring the `is_covered_by` pair reddens the first
    /// row here and leaves both controls green.
    #[test]
    fn an_unmatchable_exclude_also_denies_at_the_handler_level_check() {
        let secret = format!("/{}/secret", LOCAL_PEER);
        let cap = |exclude: Vec<String>| {
            make_token(vec![GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/tree".into()]),
                resources: PathScope::with_exclude(vec!["/*/*".into()], exclude),
                operations: IdScope::new(vec!["get".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }])
        };
        let check = |token: &CapabilityToken, path: &str| {
            check_path_permission("get", path, token, "system/tree", LOCAL_PEER, LOCAL_PEER)
        };

        assert!(
            !check(&cap(vec!["*/secret".into()]), &secret),
            "an unmatchable exclude denies at §6.3 too — this is the check that \
             is SOLE enforcement when `resource` is absent"
        );
        assert!(
            !check(&cap(vec!["/*/secret".into()]), &secret),
            "CONTROL: a well-formed exclude still denies"
        );
        assert!(
            check(
                &cap(vec!["/*/secret".into()]),
                &format!("/{}/public", LOCAL_PEER)
            ),
            "CONTROL: and a working exclusion is not a check that denies everything"
        );
    }

    // -----------------------------------------------------------------
    // §6.8 row 1 — `serve_bound` + `check_caller_path` (0.8.3.1 / 0.8.3.2)
    // -----------------------------------------------------------------

    /// A grant covering `get` on everything, for whichever authority needs it.
    fn wide_get() -> Vec<GrantEntry> {
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec!["/*/*".into()]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }]
    }

    /// A grant covering `get` only under `app/`.
    fn narrow_get() -> Vec<GrantEntry> {
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec![format!("/{}/app/*", LOCAL_PEER)]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }]
    }

    /// ⛔ **Row 1 is a CONJUNCTION, and the four-row truth table is the whole
    /// of `0.8.3.1` — *"Both MUST pass"*.**
    ///
    /// The two single-authority readings each pass two of these four rows, and
    /// each of them is a different shipped defect:
    ///
    /// | principal | ceiling | row 1 | the principal-only reading | the ceiling-only reading |
    /// |---|---|---|---|---|
    /// | covers | covers | ALLOW | ALLOW ✓ | ALLOW ✓ |
    /// | covers | does not | DENY | **ALLOW ✗** — the ceiling omitted | DENY ✓ |
    /// | does not | covers | DENY | DENY ✓ | **ALLOW ✗** — §6.8's substitution |
    /// | does not | does not | DENY | DENY ✓ | DENY ✓ |
    ///
    /// So **a test set that only drives rows 1 and 4 measures nothing**: under
    /// both wrong readings it is green, because those are the rows where the
    /// two authorities AGREE. This is the same shape as `F67` — *whenever an
    /// outcome is reachable from more than one source of authority, the check
    /// set needs a row where the sources disagree.* Rows 2 and 3 are that pair,
    /// and they must redden in **opposite** directions under the two mutations.
    #[test]
    fn row_one_denies_unless_the_principal_and_the_ceiling_both_pass() {
        let under_app = format!("/{}/app/notes", LOCAL_PEER);
        let elsewhere = format!("/{}/other/notes", LOCAL_PEER);
        let wide = make_token(wide_get());
        let narrow = make_token(narrow_get());
        // Declared `max_scope` is the ceiling's other source, and the one that
        // can differ from the own grant — so the table drives it through
        // `for_handler`'s declared arm rather than fabricating a `ServeBound`.
        let bound = |g: Vec<GrantEntry>| ServeBound::for_handler(Some(g), &wide);
        let row = |principal: &CapabilityToken, ceiling: &ServeBound, path: &str| {
            check_caller_path(
                "get",
                path,
                principal,
                ceiling,
                "system/tree",
                LOCAL_PEER,
                LOCAL_PEER,
            )
        };

        assert!(
            row(&wide, &bound(wide_get()), &elsewhere),
            "row 1 of the table: both cover → ALLOW. This row is green under \
             BOTH wrong readings, which is why it cannot be the only one"
        );
        assert!(
            !row(&wide, &bound(narrow_get()), &elsewhere),
            "row 2, THE DISCRIMINATOR FOR THE CEILING: a principal covering the \
             path, a serve bound that does not. A peer that omits the ceiling \
             (one check_path_permission on the caller capability) answers ALLOW \
             here, and that is 0.8.3.1's first failure mode"
        );
        assert!(
            !row(&narrow, &bound(wide_get()), &elsewhere),
            "row 3, THE DISCRIMINATOR FOR THE PRINCIPAL: a ceiling covering the \
             path, a principal that does not. A peer that checks only the \
             handler's grant answers ALLOW here — §6.8's forbidden substitution, \
             *a handler MUST NOT substitute its own grant for the caller's \
             capability on a path whose result reaches the caller*"
        );
        assert!(
            !row(&narrow, &bound(narrow_get()), &elsewhere),
            "row 4: neither covers → DENY, green under every reading"
        );
        assert!(
            row(&narrow, &bound(narrow_get()), &under_app),
            "CONTROL, and it is not optional: the narrow pair still ALLOWS the \
             path it does cover. Without it every assertion above is satisfied \
             by a function that returns false"
        );
    }

    /// §6.3 `serve_bound`: *"The manifest's `max_scope` when declared;
    /// otherwise the handler's own grant."*
    ///
    /// ⚠ **The second row is the one that matters and it is about a
    /// PRECONDITION, not about this function.** py's `0.8.3.2` finding was a
    /// seat holding the own grant and `max_scope` in one object, which mints a
    /// declared `max_scope` AS the own grant and widens row 2 — the ceiling
    /// then confers authority, which is exactly what a bound must never do.
    /// Here they are separate by construction: the own grant comes from
    /// `requested_scope`-else-`internal_scope`-else-`[]` and nothing in the
    /// tree reads `max_scope` as a grant.
    /// ⛔ **AN EMPTY OWN GRANT WITH NO DECLARED BOUND SERVES NOTHING, and
    /// `absent` is not a representable state here `[MUST]`** (revision 14's
    /// S-15 and §5's §6.8 edit; go's `-10-12-a` §2.3 asks every seat this by
    /// name).
    ///
    /// > *"A fail-open the deletion would have opened, closed first. go's
    /// > serve-bound check reads a **nil** bound as 'none populated' and applies
    /// > no ceiling. That path exists for hand-built test contexts. An empty own
    /// > grant decodes with nil grants, so a handler declaring nothing would
    /// > have served everything its caller's token allows: the opposite of
    /// > revision 14 §5's 'its serve bound admits nothing.' … **rust, py,
    /// > keystone: if your serve bound distinguishes absent from empty, check
    /// > which one an empty grant produces.**"*
    ///
    /// ⭐ **The answer at this seat is that it CANNOT**, and that is a property
    /// of the type rather than of a check: [`ServeBound`] holds
    /// `Vec<GrantEntry>`, not `Option<Vec<GrantEntry>>`, so there is no nil to
    /// mistake for *no ceiling*. `ctx.serve_bound` is an `Option` one level up
    /// and its `None` **denies** (`Row1Refusal::NoCeiling`), which is the
    /// opposite of go's nil arm.
    ///
    /// ⚠ **This row is asserted anyway, because "the type makes it impossible"
    /// is the claim that stops being true quietly.** Someone adding an
    /// `Option` for a hand-built context — exactly what go's nil arm exists for
    /// — would reintroduce the fail-open with no test to catch it. The
    /// enforcement point is this row plus `Row1Refusal::NoCeiling`.
    #[test]
    fn an_empty_own_grant_with_no_declared_bound_serves_nothing() {
        let empty_own = make_token(Vec::new());
        let bound = ServeBound::for_handler(None, &empty_own);
        assert!(
            bound.grants().is_empty(),
            "an empty own grant with no declared `max_scope` yields a bound with no \
             entries — not an absent bound, and not a permissive one"
        );
        assert!(
            !check_path_permission(
                "get",
                &format!("/{LOCAL_PEER}/app/anything"),
                &empty_own,
                "system/tree",
                LOCAL_PEER,
                LOCAL_PEER,
            ),
            "and nothing matches it: revision 14 §5 — *its serve bound admits nothing, so \
             it serves no caller-directed path*"
        );

        // CONTROL: the same empty own grant with a DECLARED bound serves what
        // the declaration says, which is §6.3's precedence and is what row 4 of
        // `handler_grant_vector.rs` measures on the wire.
        let declared = ServeBound::for_handler(Some(wide_get()), &empty_own);
        assert!(
            !declared.grants().is_empty(),
            "control: a declared `max_scope` is the bound regardless of the own grant — \
             otherwise this row would pass for a seat that always returns empty"
        );
    }

    #[test]
    fn a_declared_max_scope_is_not_minted_as_the_handlers_own_grant() {
        let own = make_token(wide_get());

        let defaulted = ServeBound::for_handler(None, &own);
        assert_eq!(
            defaulted.grants(),
            own.grants.as_slice(),
            "undeclared → the handler's own grant IS the bound (0.8.3.2); it is \
             never absent, which is what makes *Both MUST pass* always bind"
        );

        let declared = ServeBound::for_handler(Some(narrow_get()), &own);
        assert_eq!(
            declared.grants(),
            narrow_get().as_slice(),
            "declared → the manifest's max_scope IS the bound"
        );
        assert_eq!(
            own.grants,
            wide_get(),
            "and the own grant is UNTOUCHED by the declaration — the two are \
             separate objects. A seat that returns one object for both slots \
             passes the row above and fails this one"
        );
    }

    /// ⛔ **A declared-but-undecodable `max_scope` admits NOTHING, and never
    /// falls back to the own grant.**
    ///
    /// The own grant is the default *for a handler that declared no reach*. A
    /// handler that declared one and wrote it unreadably has not asked for the
    /// default, and resolving that ambiguity in the wider direction is how a
    /// ceiling becomes decoration. Same asymmetry as an unresolvable `peers`
    /// exclude (`0.8.2.29` §3.6 rule 4): *cannot tell* is not *does not apply*.
    #[test]
    fn an_undecodable_max_scope_is_a_ceiling_that_admits_nothing() {
        let own = make_token(wide_get());
        let manifest = entity_entity::Entity::new(
            entity_types::TYPE_HANDLER,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("max_scope"),
                // Declared, and not an array of grant entries.
                entity_ecf::text("nonsense"),
            )])),
        )
        .unwrap();

        let bound = ServeBound::from_manifest(Some(&manifest), &own);
        assert!(
            bound.grants().is_empty(),
            "a declared max_scope that does not decode denies every \
             caller-serving access through this handler — availability, never \
             authority"
        );

        let no_field = entity_entity::Entity::new(
            entity_types::TYPE_HANDLER,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("interface"),
                entity_ecf::text("system/handler/x"),
            )])),
        )
        .unwrap();
        assert_eq!(
            ServeBound::from_manifest(Some(&no_field), &own).grants(),
            own.grants.as_slice(),
            "CONTROL: a manifest with no max_scope at all takes the own-grant \
             default. Without this row the one above is satisfied by a function \
             that always returns an empty bound, which would refuse every \
             caller-serving access in the system"
        );
        assert_eq!(
            ServeBound::from_manifest(None, &own).grants(),
            own.grants.as_slice(),
            "CONTROL: and so does a handler the dispatcher resolved with no \
             manifest entity at all (a registry-only bootstrap resolution)"
        );
    }

    /// ⛔ **§6.3's PATTERN SUBJECT (0.8.2.22 — J3): a pattern re-spells past a
    /// concrete grant exclude it SPANS, because `matches_scope`'s exclude test
    /// is a literal comparison.**
    ///
    /// The two subjects ask different questions in the same call:
    ///
    /// | subject | question | a concrete exclude `/{p}/app/secret` |
    /// |---|---|---|
    /// | `/{p}/app/secret` | *is this path in scope?* | matches → DENY ✓ |
    /// | `/{p}/app/*` | *is every path this names in scope?* | does not literally equal it → **ALLOW** ✗ |
    ///
    /// Row 1 below is that fail-open. The subject `/{p}/app/*` names a set that
    /// plainly contains `/{p}/app/secret`, the grant excludes exactly that path,
    /// and the literal test answered ALLOW — authorizing a subject strictly
    /// wider than the grant. §6.3 pins the correct reading to §5.2's: *"a pattern
    /// subject is authorized exactly as §5.2 authorizes a pattern target, with
    /// the caller-exclude set empty"*, so every **overlapping** grant exclude is
    /// uncovered and denies.
    ///
    /// **The controls are the load-bearing half, because the fix is one edit away
    /// from "deny every pattern".** Row 3 is a pattern subject under a grant whose
    /// exclude does NOT overlap it — that MUST still be allowed, and it is the row
    /// that fails if the pattern arm is written as a blanket refusal. Row 4 is the
    /// concrete subject the same grant covers, which pins that routing patterns
    /// through a second arm did not disturb the concrete one.
    ///
    /// ⚠ **Latent, not live, and the distinction is recorded rather than left to
    /// be rediscovered.** Neither production consumer passes a pattern here today
    /// (see [`path_scope_admits_subject`]); `EXTENSION-SUBSCRIPTION` §2.3's
    /// `include_payload` check — §6.3's own worked case for a pattern subject —
    /// routes through [`check_permission`] in this tree and so reaches
    /// `check_resource_scope`'s pattern arm, which has had the rule since
    /// `9beb723`. Row 5 drives that path to pin the equivalence, so the two
    /// consumers cannot answer the same question differently.
    ///
    /// **Mutation-verified, and the result corrects what was written here before
    /// it was run.** Forcing `path_scope_admits_subject` to take the
    /// `matches_scope` branch for every subject reddens **row 1 only** — rows 2
    /// through 5 stay green.
    ///
    /// Row 2 staying green is the useful part, not a gap: `matches_scope` carries
    /// 0.8.2.21's sentinel arm itself (site 1, `9beb723`), so an unmatchable
    /// exclude denies a pattern subject under **either** implementation. Row 2 is
    /// therefore a **containment pin** rather than a discriminator — it fails if
    /// the new pattern arm is ever written without the sentinel, which is the one
    /// way this refactor could have lost a rule it was supposed to inherit. The
    /// prediction that it would redden was a guess about which of two guards
    /// catches the input, and two guards that refuse the same input tell you
    /// nothing about each other — the same no-op-mutation shape this repo has
    /// already recorded once.
    ///
    /// The single-row result is also why row 1 is written with a **concrete**
    /// exclude rather than a sentinel one: only a well-formed exclude that the
    /// literal test misses can separate the two readings.
    #[test]
    fn a_pattern_subject_is_authorized_as_a_pattern_not_matched_as_a_literal() {
        let app_star = format!("/{}/app/*", LOCAL_PEER);
        let secret = format!("/{}/app/secret", LOCAL_PEER);

        let cap = |exclude: Vec<String>| {
            make_token(vec![GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/tree".into()]),
                resources: PathScope::with_exclude(vec![format!("/{}/app/*", LOCAL_PEER)], exclude),
                operations: IdScope::new(vec!["get".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }])
        };
        let check = |token: &CapabilityToken, path: &str| {
            check_path_permission("get", path, token, "system/tree", LOCAL_PEER, LOCAL_PEER)
        };

        let spanning = cap(vec![secret.clone()]);
        let disjoint = cap(vec![format!("/{}/other/thing", LOCAL_PEER)]);

        let mut mismatches: Vec<String> = Vec::new();
        let mut row = |label: &str, got: bool, expected: bool| {
            if got != expected {
                mismatches.push(format!("[{label}]: got {got}, expected {expected}"));
            }
        };

        row(
            "row 1 — a pattern subject SPANNING a concrete grant exclude denies",
            check(&spanning, &app_star),
            false,
        );
        row(
            "row 2 — and an UNMATCHABLE grant exclude denies a pattern subject too \
             (the sentinel arm, which sits before the overlap test)",
            check(&cap(vec!["*/secret".into()]), &app_star),
            false,
        );
        row(
            "row 3 CONTROL — a pattern subject under a NON-overlapping exclude is \
             still ALLOWED; this is the row a blanket pattern refusal fails",
            check(&disjoint, &app_star),
            true,
        );
        row(
            "row 4 CONTROL — the concrete arm is undisturbed: the excluded path \
             itself still denies",
            check(&spanning, &secret),
            false,
        );
        row(
            "row 5 — §5.2's pattern-target arm answers identically, which is what \
             says the two consumers share one rule rather than two copies",
            check_resource_scope(
                &ResourceTarget {
                    targets: vec![app_star.clone()],
                    exclude: vec![],
                },
                &PathScope::with_exclude(vec![format!("/{}/app/*", LOCAL_PEER)], vec![secret]),
                LOCAL_PEER,
                LOCAL_PEER,
            ),
            false,
        );

        assert!(
            mismatches.is_empty(),
            "§6.3 pattern subject (0.8.2.22 J3):\n  {}",
            mismatches.join("\n  ")
        );
    }

    /// The unmatchable verdict does not depend on the canonicalization frame,
    /// which is why [`unmatchable_scope_pattern`] takes no peer id.
    ///
    /// `canonicalize` yields `NEVER_MATCH` for exactly three reserved prefixes,
    /// all decided before any peer-id qualification — so the granter's frame and
    /// the verifier's frame give the same answer, and a call site cannot get it
    /// wrong by passing the one it happens to hold. This row fails if that stops
    /// being true.
    #[test]
    fn frame_is_irrelevant_to_the_unmatchable_verdict() {
        for pattern in ["*/secret", "./x", "../x"] {
            for frame in [LOCAL_PEER, "some-other-frame", ""] {
                assert_eq!(
                    canonicalize(pattern, frame),
                    NEVER_MATCH,
                    "{pattern:?} is unmatchable in every frame"
                );
            }
        }
        // CONTROL: an ordinary peer-relative pattern IS frame-dependent, so the
        // row above is not satisfied by a canonicalize that ignores its frame.
        assert_ne!(
            canonicalize("app/*", LOCAL_PEER),
            canonicalize("app/*", "other"),
        );

        let grants = vec![GrantEntry {
            readable: true,
            handlers: PathScope::all(),
            resources: PathScope::with_exclude(vec!["/*/*".into()], vec!["*/secret".into()]),
            operations: IdScope::all(),
            peers: None,
            constraints: None,
            allowances: None,
        }];
        assert_eq!(
            unmatchable_scope_pattern(&grants).as_deref(),
            Some("*/secret")
        );

        // Both path scopes are swept, and the exclude arrays too — the
        // `include`-only reading is the one that would leave the fail-OPEN
        // direction unguarded.
        let handler_side = vec![GrantEntry {
            readable: true,
            handlers: PathScope::with_exclude(vec!["*".into()], vec!["../escape".into()]),
            resources: PathScope::all(),
            operations: IdScope::all(),
            peers: None,
            constraints: None,
            allowances: None,
        }];
        assert_eq!(
            unmatchable_scope_pattern(&handler_side).as_deref(),
            Some("../escape")
        );

        // CONTROL: an ordinary grant is not flagged. `operations`/`peers` are
        // id-scopes — literal matching, no canonicalization — so a `*/`-leading
        // OPERATION is a legal (if odd) literal and is deliberately not swept.
        let ok = vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::with_exclude(vec!["/*/*".into()], vec!["/*/secret".into()]),
            operations: IdScope::new(vec!["*/weird".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }];
        assert!(unmatchable_scope_pattern(&ok).is_none());
    }

    /// **G6 / `CORE-CANONICALIZE-TOTAL-1`'s discriminating arm** — a malformed
    /// concrete target reaching `check_resource_scope` MUST return `false`.
    ///
    /// `check_resource_scope` called `validate_absolute_path` nowhere at all, so
    /// `/notapeerid/x` was matched against the grant as an ordinary string and a
    /// broad grant covered it. The CONTROL is the same broad grant against a
    /// WELL-FORMED cross-namespace target, which MUST still be allowed —
    /// otherwise this row is satisfied by a grant that refuses everything, and
    /// the R-5 invariant-pointer behaviour (`/*/*` reaches any namespace) is a
    /// pin one screen up.
    #[test]
    fn a_malformed_concrete_target_is_refused_by_check_resource_scope() {
        let open = PathScope::new(vec!["/*/*".into()]);

        for bad in ["/notapeerid/x", "/abc/system/tree", "*/x", "./x", "../x"] {
            let rt = ResourceTarget {
                targets: vec![bad.into()],
                exclude: vec![],
            };
            assert!(
                !check_resource_scope(&rt, &open, LOCAL_PEER, LOCAL_PEER),
                "a malformed target ({bad}) must deny even under a `/*/*` grant — \
                 the verdict of validate_absolute_path is consumed, not discarded"
            );
        }

        // CONTROL — a well-formed foreign-namespace target under the same grant
        // is ALLOWED, so the rows above are attributable to the path being
        // malformed and not to the grant refusing cross-namespace access.
        let good = ResourceTarget {
            targets: vec![format!("/{}/app/x", OTHER_PEER)],
            exclude: vec![],
        };
        assert!(
            check_resource_scope(&good, &open, LOCAL_PEER, LOCAL_PEER),
            "CONTROL: `/*/*` must still reach a well-formed foreign namespace"
        );

        // CONTROL — a PATTERN target is not put through validate_absolute_path
        // (§5.4: "NOT called on patterns — patterns may have wildcard segments
        // which are valid pattern syntax but not valid peer_ids"), so the guard
        // must be `!is_pattern`-conditioned rather than unconditional.
        let pattern = ResourceTarget {
            targets: vec!["/*/*".into()],
            exclude: vec![],
        };
        assert!(
            check_resource_scope(&pattern, &open, LOCAL_PEER, LOCAL_PEER),
            "CONTROL: a pattern target must not be run through the peer_id validator"
        );
    }

    /// Fail-closed (V7 §1.11, F5): a malformed resource pattern in a grant
    /// MUST yield a clean DENY, never a panic / dropped connection. Covers
    /// every dimension — a malformed include, a malformed exclude, and a
    /// malformed requested target each deny rather than crash.
    #[test]
    fn test_malformed_pattern_fails_closed() {
        let target = ResourceTarget {
            targets: vec!["system/type/foo".into()],
            exclude: vec![],
        };

        // Malformed resource include in the grant → cannot grant (previously
        // panicked inside canonicalize, dropping the connection).
        let bad_include = make_token(vec![make_grant(
            &["system/tree"],
            &["../escape/*"],
            &["get"],
        )]);
        assert!(!check_permission(
            "get",
            "system/tree",
            LOCAL_PEER,
            Some(&target),
            &bad_include,
            LOCAL_PEER
        ));

        // ⛔ A malformed EXCLUDE **denies** — §5.4/§5.2 (0.8.2.21), and this row
        // has now flipped twice. 0.8.2.20 ruled `matches_pattern` returns false
        // on either operand and argued the safety from the `include` side only,
        // so this line became an ALLOW; we shipped it with the control below and
        // filed the objection. 0.8.2.21 upholds the objection: matches-nothing
        // is fail-closed in an include and fail-OPEN here, and an unmatchable
        // exclude now excludes EVERYTHING. The disposition is the one this file
        // carried before 0.8.2.20.
        //
        // Kept as the SAME row through both flips on purpose: an assertion that
        // gets deleted and rewritten loses the history that it is contested.
        let scope = PathScope::with_exclude(vec!["system/type/*".into()], vec!["*/sneaky".into()]);
        assert!(
            !check_resource_scope(&target, &scope, LOCAL_PEER, LOCAL_PEER),
            "0.8.2.21: an unmatchable grant exclude carves out nothing and so must \
             exclude everything — otherwise the grant is silently wider than written"
        );
        // CONTROL 1, and it is the whole reason that row is allowed to flip: a
        // WELL-FORMED exclude still excludes. Without this the assertion above
        // is indistinguishable from having deleted the exclude arm.
        let well_formed =
            PathScope::with_exclude(vec!["system/type/*".into()], vec!["system/type/foo".into()]);
        assert!(
            !check_resource_scope(&target, &well_formed, LOCAL_PEER, LOCAL_PEER),
            "a well-formed grant exclude still denies the target it covers"
        );
        // CONTROL 2 — the one `CORE-EXCLUDE-UNMATCHABLE-1` names by name, and
        // the one control 1 cannot supply. Both rows above are DENIALS, so a
        // peer that denies everything passes both. This row must ALLOW: the same
        // include, a well-formed exclude that does NOT cover the target.
        let elsewhere = PathScope::with_exclude(
            vec!["system/type/*".into()],
            vec!["system/type/other".into()],
        );
        assert!(
            check_resource_scope(&target, &elsewhere, LOCAL_PEER, LOCAL_PEER),
            "a working exclusion is not a peer that denies everything — without \
             this row the two denials above cannot tell those apart"
        );

        // Malformed HANDLER exclude → same ruling, same direction, and this is
        // the site the vector does not name: `matches_scope`'s exclude loop runs
        // for **every dimension of every grant**, not only `resources`. Flipped
        // with the resources row at 0.8.2.21.
        let mut grant = make_grant(&["system/tree"], &["*"], &["get"]);
        grant.handlers.exclude = vec!["*/sneaky".into()];
        let bad_handler_exclude = make_token(vec![grant]);
        assert!(!check_permission(
            "get",
            "system/tree",
            LOCAL_PEER,
            None,
            &bad_handler_exclude,
            LOCAL_PEER
        ));
        // CONTROL: the same grant with NO handler exclude still authorizes, so
        // the denial above is not "check_permission refuses everything".
        let grant = make_grant(&["system/tree"], &["*"], &["get"]);
        assert!(check_permission(
            "get",
            "system/tree",
            LOCAL_PEER,
            None,
            &make_token(vec![grant]),
            LOCAL_PEER
        ));
        // CONTROL: a well-formed handler exclude still denies.
        let mut grant = make_grant(&["system/tree"], &["*"], &["get"]);
        grant.handlers.exclude = vec!["system/tree".into()];
        assert!(!check_permission(
            "get",
            "system/tree",
            LOCAL_PEER,
            None,
            &make_token(vec![grant]),
            LOCAL_PEER
        ));

        // Malformed requested resource target → deny, not panic.
        let good = make_token(vec![make_grant(
            &["system/tree"],
            &["system/type/*"],
            &["get"],
        )]);
        let bad_target = ResourceTarget {
            targets: vec!["../escape".into()],
            exclude: vec![],
        };
        assert!(!check_resource_scope(
            &bad_target,
            &good.grants[0].resources,
            LOCAL_PEER,
            LOCAL_PEER
        ));
    }

    // --- Attenuation ---

    #[test]
    fn test_is_attenuated_same_scope() {
        let parent = make_token(vec![make_grant(&["*"], &["*"], &["*"])]);
        let child = make_token(vec![make_grant(&["system/tree"], &["*"], &["get"])]);
        assert!(is_attenuated(&child, &parent, LOCAL_PEER));
    }

    #[test]
    fn test_is_attenuated_amplification_denied() {
        let parent = make_token(vec![make_grant(&["system/tree"], &["*"], &["get"])]);
        let child = make_token(vec![make_grant(&["*"], &["*"], &["*"])]);
        assert!(!is_attenuated(&child, &parent, LOCAL_PEER));
    }

    #[test]
    fn test_is_attenuated_expiration() {
        let mut parent = make_token(vec![make_grant(&["*"], &["*"], &["*"])]);
        parent.expires_at = Some(1000);

        let mut child = make_token(vec![make_grant(&["*"], &["*"], &["*"])]);
        child.expires_at = Some(500);
        assert!(is_attenuated(&child, &parent, LOCAL_PEER));

        child.expires_at = Some(2000);
        assert!(
            !is_attenuated(&child, &parent, LOCAL_PEER),
            "a LATER `expires_at` than the parent's is still a widening — two fields, \
             compared exactly, no clock"
        );

        // ⛔ **THIS ASSERTION HAS NOW BEEN INVERTED TWICE, and the second
        // inversion puts it back where landed §5.6 had it** (revision 14:
        // *"Landed §5.6's nil-vs-finite rule stands unchanged"*; go's `-10-12-a`
        // §2.1 withdraws the revision-13 advice to accept it).
        //
        // Revision 5's ruling Q-13 accepted it — *"an absent field is not a
        // later value, and the link is dead when its parent is, because every
        // link is checked"* — and that argument is still true. Revision 14
        // keeps the refusal anyway.
        //
        // ⚠ **A row whose verdict has flipped twice should say so rather than
        // read as a quote from the current text**, which is what this file got
        // wrong the first time: the comment above presented revision 5's
        // sentence as settled and cited arch's *Not taken* list, both accurate
        // on the day and both stale nine revisions later.
        child.expires_at = None;
        assert!(
            !is_attenuated(&child, &parent, LOCAL_PEER),
            "revision 14: a link with no `expires_at` under a parent that has one is \
             refused, as one expiring after its parent is. Landed §5.6, restored."
        );
    }

    #[test]
    fn test_is_attenuated_split_grants() {
        let parent = make_token(vec![make_grant(&["*"], &["*"], &["*"])]);
        // Child splits into two narrower grants — this is valid
        let child = make_token(vec![
            make_grant(&["system/tree"], &["*"], &["get"]),
            make_grant(&["system/handler"], &["*"], &["register"]),
        ]);
        assert!(is_attenuated(&child, &parent, LOCAL_PEER));
    }

    // --- Delegation caveats ---

    #[test]
    fn test_delegation_caveats_none() {
        let parent = make_token(vec![]);
        let child = make_token(vec![]);
        assert!(check_delegation_caveats(&parent, &child, 0));
    }

    #[test]
    fn test_delegation_caveats_no_delegation() {
        let mut parent = make_token(vec![]);
        parent.delegation_caveats = Some(DelegationCaveats {
            no_delegation: Some(true),
            max_delegation_depth: None,
            max_delegation_ttl: None,
            unknown_keys: Vec::new(),
        });
        assert!(!check_delegation_caveats(&parent, &make_token(vec![]), 0));
    }

    #[test]
    fn test_delegation_caveats_max_depth() {
        let mut parent = make_token(vec![]);
        parent.delegation_caveats = Some(DelegationCaveats {
            no_delegation: None,
            max_delegation_depth: Some(1),
            max_delegation_ttl: None,
            unknown_keys: Vec::new(),
        });
        assert!(check_delegation_caveats(&parent, &make_token(vec![]), 0));
        assert!(!check_delegation_caveats(&parent, &make_token(vec![]), 1));
    }

    #[test]
    fn test_delegation_caveats_max_ttl() {
        let mut parent = make_token(vec![]);
        parent.delegation_caveats = Some(DelegationCaveats {
            no_delegation: None,
            max_delegation_depth: None,
            max_delegation_ttl: Some(3_600_000),
            unknown_keys: Vec::new(),
        });

        let mut child = make_token(vec![]);
        child.created_at = 1000;
        child.expires_at = Some(1000 + 3_600_000);
        assert!(check_delegation_caveats(&parent, &child, 0));

        child.expires_at = Some(1000 + 7_200_000);
        assert!(!check_delegation_caveats(&parent, &child, 0));

        child.expires_at = None; // infinite
        assert!(!check_delegation_caveats(&parent, &child, 0));
    }

    // --- Token encoding ---

    #[test]
    fn test_capability_token_to_entity() {
        let token = make_token(vec![make_grant(&["system/tree"], &["*"], &["get"])]);
        let entity = token.to_entity().unwrap();
        assert_eq!(entity.entity_type, entity_types::TYPE_CAP_TOKEN);
        assert!(entity.validate().is_ok());
    }

    #[test]
    fn test_capability_token_roundtrip() {
        let granter = Hash::compute("system/peer", &[1, 2, 3]);
        let grantee = Hash::compute("system/peer", &[4, 5, 6]);
        let parent = Hash::compute("system/capability/token", &[7, 8, 9]);

        let token = CapabilityToken {
            minted_under: None,
            grants: vec![
                GrantEntry {
                    readable: true,
                    handlers: PathScope::new(vec!["system/tree".into()]),
                    resources: PathScope::with_exclude(
                        vec!["system/type/*".into()],
                        vec!["system/type/secret".into()],
                    ),
                    operations: IdScope::new(vec!["get".into(), "put".into()]),
                    peers: Some(IdScope::new(vec!["*".into()])),
                    constraints: None,
                    allowances: None,
                },
                GrantEntry {
                    readable: true,
                    handlers: PathScope::new(vec!["system/capability".into()]),
                    resources: PathScope::none(),
                    operations: IdScope::new(vec!["request".into()]),
                    peers: None,
                    constraints: None,
                    allowances: None,
                },
            ],
            granter: Granter::Single(granter),
            grantee,
            parent: Some(parent),
            created_at: 1710000000,
            expires_at: Some(1710003600),
            not_before: Some(1710000000),
            delegation_caveats: Some(DelegationCaveats {
                no_delegation: Some(false),
                max_delegation_depth: Some(3),
                max_delegation_ttl: Some(86400000),
                unknown_keys: Vec::new(),
            }),
            nonce: None,
        };

        let entity = token.to_entity().unwrap();
        let decoded = CapabilityToken::from_entity(&entity).unwrap();

        assert_eq!(decoded.grants, token.grants);
        assert_eq!(decoded.granter, token.granter);
        assert_eq!(decoded.grantee, token.grantee);
        assert_eq!(decoded.parent, token.parent);
        assert_eq!(decoded.created_at, token.created_at);
        assert_eq!(decoded.expires_at, token.expires_at);
        assert_eq!(decoded.not_before, token.not_before);
        assert_eq!(decoded.delegation_caveats, token.delegation_caveats);
    }

    #[test]
    fn test_capability_token_roundtrip_minimal() {
        let token = make_token(vec![make_grant(&["*"], &["*"], &["*"])]);
        let entity = token.to_entity().unwrap();
        let decoded = CapabilityToken::from_entity(&entity).unwrap();
        assert_eq!(decoded.grants, token.grants);
        assert_eq!(decoded.granter, token.granter);
        assert_eq!(decoded.grantee, token.grantee);
        assert_eq!(decoded.parent, token.parent);
        assert_eq!(decoded.created_at, token.created_at);
        assert_eq!(decoded.expires_at, token.expires_at);
        assert_eq!(decoded.delegation_caveats, token.delegation_caveats);
    }

    #[test]
    fn test_capability_token_from_entity_wrong_type() {
        let entity = entity_entity::Entity::new(
            "system/wrong",
            entity_ecf::to_ecf(&entity_ecf::text("test")),
        )
        .unwrap();
        assert!(CapabilityToken::from_entity(&entity).is_err());
    }
}

#[cfg(test)]
mod canonicalize_entity_uri_tests {
    use super::*;

    const LOCAL: &str = "2KLocalPeerIdBase58xxxxxxxxxxxxxxxxxxxxxxxxxxx";
    const REMOTE: &str = "2KRemotePeerIdBase58xxxxxxxxxxxxxxxxxxxxxxxxxx";

    /// Arch ruling 24: `entity://{p}/x` and `/{p}/x` are the same address, so
    /// canonicalization MUST converge them. This was Rust's longest-standing
    /// cross-impl blocker (logged in docs/SPEC-AMBIGUITIES.md) and the ruling
    /// is that it was never a cross-impl question: *cleaning* preserves the
    /// scheme, *canonicalizing* resolves it. Rust had conflated the two.
    #[test]
    fn entity_uri_canonicalizes_to_the_address_it_names() {
        assert_eq!(
            canonicalize(&format!("entity://{}/system/inbox", REMOTE), LOCAL),
            format!("/{}/system/inbox", REMOTE),
        );
        // The two spellings of one address MUST converge — this is the whole
        // point, and the property the 403 came from violating.
        assert_eq!(
            canonicalize(&format!("entity://{}/system/inbox", REMOTE), LOCAL),
            canonicalize(&format!("/{}/system/inbox", REMOTE), LOCAL),
        );
        // Bare peer, no path.
        assert_eq!(
            canonicalize(&format!("entity://{}", REMOTE), LOCAL),
            format!("/{}", REMOTE),
        );
    }

    /// The regression this actually fixes: a cross-peer `deliver_token`'s
    /// `resources` scope carries the `entity://` form (the shape the spec
    /// uses for a cross-peer deliver_uri), and the delivery-time request
    /// target is the normalized absolute path. Pre-ruling these could never
    /// match, so every cross-peer delivery 403'd `operation permission
    /// denied` — including the spec-model inbox delivery.
    #[test]
    fn entity_uri_scope_matches_normalized_delivery_target() {
        let scope = canonicalize(&format!("entity://{}/system/inbox/*", REMOTE), LOCAL);
        let target = canonicalize(&format!("/{}/system/inbox/msg-1", REMOTE), LOCAL);
        assert!(
            matches_pattern(&target, &scope),
            "an entity:// deliver_token scope {:?} must cover its own \
             delivery target {:?} — this mismatch was the cross-peer 403",
            scope,
            target,
        );
    }

    /// Pre-ruling behavior, pinned so it cannot come back: the bare-path arm
    /// swallowed the scheme and produced a path naming the LOCAL peer and a
    /// literal `entity:` segment.
    #[test]
    fn entity_uri_is_not_mangled_into_a_local_path() {
        let got = canonicalize(&format!("entity://{}/system/inbox", REMOTE), LOCAL);
        assert!(
            !got.contains("entity:"),
            "the scheme survived canonicalization: {}",
            got
        );
        assert!(
            !got.starts_with(&format!("/{}/entity", LOCAL)),
            "a remote address canonicalized to a LOCAL path: {}",
            got
        );
    }
}

#[cfg(test)]
mod temporal_field_wire_tests {
    use super::*;

    fn token_with_expiry(expires_at: Option<u64>) -> CapabilityToken {
        CapabilityToken {
            minted_under: None,
            grants: Vec::new(),
            granter: Granter::single(Hash::compute("system/peer", &[9])),
            grantee: Hash::compute("system/peer", &[8]),
            parent: None,
            created_at: 1_700_000_000_000,
            expires_at,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
    }

    /// `expires_at` is `primitive/uint`. Encoding it through `x as i64` made
    /// every value above `i64::MAX` **negative** on the wire — and the values
    /// that reach that range are exactly the ones a saturating temporal clamp
    /// produces (`u64::MAX`, e.g. EXTENSION-ROLE §5.3's `saturating_add`). A
    /// negative `expires_at` is refused by a `u64` reader (or read as absent),
    /// so the cast turned an absurd expiry into a malformed one.
    #[test]
    fn an_expires_at_above_i64_max_survives_the_round_trip() {
        for exp in [u64::MAX, (i64::MAX as u64) + 1, 1_700_000_000_000] {
            let entity = token_with_expiry(Some(exp)).to_entity().unwrap();
            let back = CapabilityToken::from_entity(&entity).unwrap();
            assert_eq!(
                back.expires_at,
                Some(exp),
                "expires_at {exp} must round-trip as a CBOR uint, not wrap negative"
            );
        }
    }

    /// The ingest half of CAP-6, and the fail-open one. A peer that computes
    /// `created_at + ttl_ms` at arbitrary precision (py's defect, wire-caught
    /// by core-go's no-ceiling probe) mints an `expires_at` no `u64` reader can
    /// represent. Reading it as *absent* would hand the grantee an immortal
    /// cap while go refuses the same bytes — one token, two peers, two
    /// lifetimes, which is what §5.10 determinism forbids. Refuse it.
    #[test]
    fn an_unrepresentable_expires_at_is_refused_not_read_as_absent() {
        // The two shapes an out-of-range `expires_at` actually arrives in:
        // a CBOR bignum (tag 2 — what a language whose integers cannot
        // overflow emits for `created_at + ttl_ms`), and a negative integer
        // (what a `u64 as i64` encoder emits above `i64::MAX` — the bug fixed
        // one test up, whose output any peer may still be holding).
        let bignum = ciborium::Value::Tag(
            2,
            Box::new(ciborium::Value::Bytes(
                (u128::from(u64::MAX) + 1_000).to_be_bytes().to_vec(),
            )),
        );
        let negative = ciborium::Value::Integer(ciborium::value::Integer::from(-11i64));
        for hostile in [bignum, negative] {
            let entity = token_with_expiry(Some(1_700_000_000_000))
                .to_entity()
                .unwrap();
            let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
            let mut map = value.as_map().unwrap().clone();
            for (k, v) in map.iter_mut() {
                if k.as_text() == Some("expires_at") {
                    *v = hostile.clone();
                }
            }
            let data = entity_ecf::to_ecf(&ciborium::Value::Map(map));
            let entity = entity_entity::Entity::new(entity_types::TYPE_CAP_TOKEN, data).unwrap();
            let err = CapabilityToken::from_entity(&entity)
                .expect_err("a token whose expires_at is not a primitive/uint is malformed");
            assert!(
                err.to_string().contains("expires_at"),
                "the error must name the field: {err}"
            );
        }
    }

    /// `null` remains the legal-but-discouraged spelling of "no bound" — the
    /// optional-field convention is *SHOULD be absent, null is valid*, and the
    /// refusal above must not sweep it up.
    #[test]
    fn a_null_expires_at_still_decodes_as_no_expiry() {
        let entity = token_with_expiry(None).to_entity().unwrap();
        let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
        let mut map = value.as_map().unwrap().clone();
        map.push((entity_ecf::text("expires_at"), ciborium::Value::Null));
        map.sort_by(|a, b| {
            a.0.as_text()
                .unwrap_or_default()
                .cmp(b.0.as_text().unwrap_or_default())
        });
        let data = entity_ecf::to_ecf(&ciborium::Value::Map(map));
        let entity = entity_entity::Entity::new(entity_types::TYPE_CAP_TOKEN, data).unwrap();
        assert_eq!(
            CapabilityToken::from_entity(&entity).unwrap().expires_at,
            None
        );
    }
}

#[cfg(test)]
mod d15_canonicalize_normalizes_first {
    use super::*;

    const P: &str = "12D3KooWQYV9dGMFoRzNStwpXztXaBUjtPqi6aU76ZgUriHhKust";
    const LOCAL: &str = "12D3KooWLocalLocalLocalLocalLocalLocalLocalLocalLoca";

    /// ⛔ **D-15: the two spellings are ONE address, and the degenerate ones
    /// stay unmatchable rather than becoming peer-relative.**
    ///
    /// ⚠ **Every refused form is paired with the admitted form just outside
    /// it** — F165's mirror shape, which is a `[MUST]` on the check set
    /// (`GUIDE-CONFORMANCE` §2.4a). A row that only drives the refusals passes
    /// with `canonicalize` replaced by `|_, _| NEVER_MATCH.to_string()`.
    #[test]
    fn the_scheme_spelling_and_the_absolute_spelling_canonicalize_alike() {
        // Admitted — and the pair is the point: both spellings, one value.
        assert_eq!(
            canonicalize(&format!("entity://{P}/x"), LOCAL),
            format!("/{P}/x")
        );
        assert_eq!(canonicalize(&format!("/{P}/x"), LOCAL), format!("/{P}/x"));
        // An authority with no path.
        assert_eq!(
            canonicalize(&format!("entity://{P}"), LOCAL),
            format!("/{P}")
        );

        // Refused by §1.4 downstream — and the value is what carries them
        // there: the empty segment SURVIVES canonicalization rather than being
        // swallowed into a peer-relative path nobody can match.
        assert_eq!(
            canonicalize(&format!("entity://{P}//x"), LOCAL),
            format!("/{P}//x")
        );
        assert_eq!(canonicalize("entity:///x", LOCAL), "//x");
    }

    /// ⚠ **`normalize` is the identity off the scheme, so no other arm moved.**
    /// This is the row that would catch a `normalize` that trimmed, cleaned or
    /// collapsed anything — which would silently re-admit `/{p}//x`.
    #[test]
    fn normalizing_first_leaves_every_non_scheme_arm_exactly_as_it_was() {
        assert_eq!(canonicalize("./x", LOCAL), NEVER_MATCH);
        assert_eq!(canonicalize("../x", LOCAL), NEVER_MATCH);
        assert_eq!(canonicalize("*/x", LOCAL), NEVER_MATCH);
        assert_eq!(canonicalize("*", LOCAL), format!("/{LOCAL}/*"));
        assert_eq!(
            canonicalize("system/tree", LOCAL),
            format!("/{LOCAL}/system/tree")
        );
        assert_eq!(canonicalize("/*/secret", LOCAL), "/*/secret");
        // Not collapsed. `canonicalize` is not `clean_path`.
        assert_eq!(canonicalize(&format!("/{P}//x"), LOCAL), format!("/{P}//x"));
    }
}

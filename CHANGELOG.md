# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

**Conformance is the contract, not the version number** ([ADR-0012]). Entries that
claim a wire behaviour name the cross-impl evidence; a green unit suite is not a
release. Published numbers are oracle-pinned and reproducible.

## [Unreleased]

Development lands on `dev`; `master` carries the last release.

## [0.11.0] — 2026-12-03

This section is the net change from `0.10.0` to `0.11.0`. Each item is stated once, in its final
form. An item whose effect was later undone is not listed.

The protocol text this release implements is `ENTITY-CORE-PROTOCOL` 0.8.4 (`specs/ENTITY-CORE-PROTOCOL.md`, sha256
`79f84bb1b76d3e05dfbba9690b745bda845f9965eab1fa6cb2d9e35157548668`), and `EXTENSION-ROLE` 2.9. 0.8.4 is a
wire break with 0.8.3 despite its patch-level number; the protocol's own changelog says what moved. **It does not
interoperate with 0.10.0 on the wire**: the connection handshake changed (see
[Session and handshake](#session-and-handshake)).

### Changed in ways that can break an existing caller

**Breaking: yes**, on all three counts: exported signatures and error enums changed, behaviour an existing
caller can observe changed (refusals, stored records, defaults), and the wire format changed — a 0.10.0 peer
and a 0.11.0 peer cannot complete a handshake. What a caller must do is in [Upgrade notes](#upgrade-notes):
upgrade every peer that talks to another together, re-obtain tokens and re-subscribe, update exhaustive
`match`es on the error enums, move to the awaited storage and SDK forms, and treat the IndexedDB upgrade as
roll-forward only.

At a glance — each line links to the area that describes it, and every item there carries **Breaking: yes.**

- **Wire:** every connection begins with a key exchange; the responder speaks first; the nonce is gone; the
  session proof names its channel. A 0.10.0 peer cannot connect. ([Session](#session-and-handshake))
- **Wire:** the `http` transport no longer establishes a session. ([Session](#session-and-handshake))
- **Wire:** a peer whose home format is SHA-384 hashes its requests, responses and their signatures
  under the format the connection negotiated, and its `authenticate` under SHA-256. A responder refuses an
  `authenticate` hashed under any other format. ([Session](#session-and-handshake))
- **Wire:** every response is signed and names the request envelope; an authored request must name its
  `audience`; a frame's envelope wrapper is closed; non-canonical ECF is refused. Several refusals changed
  their `status`/`code` pair. ([Requests and responses](#requests-responses-and-the-receive-boundary))
- **Wire:** EXTENSION-DURABILITY is removed, with its three published type descriptors and its two EXECUTE
  members. ([Durability](#extension-durability-removed))
- **Authority:** a root capability this peer signed is honoured only while its issuance record is held;
  tokens 0.10.0 issued are refused after an upgrade. ([Authorization](#authorization-and-capabilities))
- **Authority:** handlers get no default self-grant, and `Handler::internal_scope()` returning `None` now
  means an empty grant. ([Authorization](#authorization-and-capabilities))
- **Authority:** revocation is checked at every link of a chain; unknown restriction keys deny; a dead
  policy entry grants nothing. ([Authorization](#authorization-and-capabilities))
- **Authority:** a stored subscription is re-armed at start only from the capability it names, which must
  verify and grant `subscribe` over its pattern; `SubscriptionData` gains public fields.
  ([Authorization](#authorization-and-capabilities), [Upgrade notes](#upgrade-notes))
- **Authority:** a peer signs, serves under closure and builds on only a tree root it computed;
  `PublishRootHook::new` takes the tracker's record of those roots. ([Authorization](#authorization-and-capabilities))
- **Authority:** a handshake token that a fresh mint replaces is revoked, at both ends of a handshake.
  ([Authorization](#authorization-and-capabilities))
- **Authority:** `subscribe` checks that the peer its delivery uri names minted the deliver token for this
  peer, and no longer judges what the token covers. A delivery into an inbox on the publishing peer presents
  the deliver token and is checked there like any arriving request; a refused delivery binds a `lost`
  marker. ([Authorization](#authorization-and-capabilities), [SDK](#sdk-and-bindings))
- **Authority:** an embedded capability's chain is read only from the request that carries it. Continuation
  `install`, `subscribe` and compute's install audit no longer complete a chain from the peer's store, so a
  writer that installs twice carries its chain twice; `entity_protocol::check_creator_authority` loses its
  resolver parameter. ([Authorization](#authorization-and-capabilities))
- **Authority:** a multi-signature root counts only the signatures the request carries, this peer's own
  co-signature included; a signature kept at its pointer here is not counted.
  ([Authorization](#authorization-and-capabilities))
- **Authority:** a grant or policy entry minted under a caller's token lives only while that token's stored
  chain does: every link inside its interval and the root's issuance record held.
  ([Authorization](#authorization-and-capabilities))
- **Wire:** `system/tree:get` reads its params: `mode`, `limit` and `offset` apply, and a value outside
  their definitions is `400 invalid_params`. ([Tree](#revision-tree-and-history))
- **Wire:** a subscriber without tree `get` over its pattern is told only that something changed: its
  notifications carry `subscription_id` and `event`, with no `uri` and no hash, and `uri` is optional in
  the published descriptor. `L1SubscriptionEvent.path` is an `Option`.
  ([Authorization](#authorization-and-capabilities), [SDK](#sdk-and-bindings))
- **Authority:** no path family is refused to a grant that covers it. The operator-class check on
  subscriptions to `system/capability`, `system/runtime` and `system/continuation`, and its
  `403 sensitive_path`, are removed, and so are `entity_protocol::is_operator_class_for`,
  `PeerContext::is_operator_class_for` and the Godot `EntityPeer.is_operator_class_for`.
  ([Authorization](#authorization-and-capabilities), [SDK](#sdk-and-bindings))
- **Error enums** (matched exhaustively, so every added or removed variant breaks a `match`):
  `ProtocolError`, `WireError`, `PeerError`, `StoreError`, `CasError`, `TreeError`,
  `entity_content::VerifyError`, `VerifyCertError`, `QuorumError`, `CompareError`, `ForwardOutcome`,
  `ContentRemoveOutcome`. ([Error enums](#error-enums))
- **Storage traits:** `ContentStore::get` is removed and `load`/`header` are required; the write pipeline
  is a separate trait with awaited writes only; the consumer hooks are awaited only.
  ([Storage](#storage-contract-and-backends), [Write pipeline](#write-pipeline-and-write-scopes))
- **Query indexes:** `SqliteQueryIndexes::new` takes the `SqliteStore` it indexes, so its rows commit in the
  same transaction as the bindings. ([Storage](#storage-contract-and-backends))
- **Browser stores:** IndexedDB is on-disk format version 2 and cannot be rolled back; OPFS writes a new
  journal record. ([Upgrade notes](#upgrade-notes), [Storage](#storage-contract-and-backends))
- **Wire:** an EXECUTE_RESPONSE no longer also carries its result in `included`.
  ([Requests and responses](#requests-responses-and-the-receive-boundary))
- **Wire:** `fetch-entities` and content `get` list what did not fit the frame budget in `deferred`,
  never in `missing`, and an entity too large for the connection in `too_large`.
  ([Revision](#revision-tree-and-history))
- **Reads that fail are errors:** across every handler, a stored record that cannot be read is
  `500 storage_error`, never treated as absent; many functions became `async`.
  ([Reads](#reads-that-wait-and-fail))
- **SDK:** the synchronous writes are removed; `put`/`put_cas` return a `WriteOutcome`; several reads and
  `content_remove` are `async`. ([SDK](#sdk-and-bindings))
- **Compute:** `store` is an awaited pipeline write; `EvalContext` gains fields and cannot be built with a
  struct literal; a closure the request names reads only bindings it supplied or may read
  (`scope_unreachable` otherwise); a program node is read only when it was supplied, made by the evaluation,
  sealed at install, or bound where the evaluation's authority may `get` it (`not_found` otherwise), so an
  entity-native handler's grant must cover its own program. ([Compute](#compute),
  [Upgrade notes](#upgrade-notes))
- **Continuation:** `install` takes its `dispatch_capability` only from the request's `included`; one merely
  held is `404 dispatch_capability_not_found`. ([Authorization](#authorization-and-capabilities))
- **Local files:** a content-mode `write` takes its blob only from the request's `included` or from
  `system/content` where the caller may `get` it; one merely held is `404 content_not_found`.
  ([Authorization](#authorization-and-capabilities))
- **Local files:** the reverse write puts a file on disk only when its blob was carried in the tree write
  that placed it, or is in `system/content` where that write's caller may `get` it. A blob merely held
  is not written. `ExecutionContext` gains the public field `writer`.
  ([Authorization](#authorization-and-capabilities))
- **Revision:** prefixes are absolute everywhere, and `/` now means every namespace this peer holds.
  ([Revision](#revision-tree-and-history))
- **Revision:** `checkout`, `merge`, `cherry-pick` and `revert` check the caller's `put` on every path they
  bind, before any write; a caller without it is `403 capability_denied` and nothing moves.
  ([Revision](#revision-tree-and-history))
- **Revision:** a version, snapshot or base hash the caller names is admitted only from the named prefix's
  history (its head, branches and tags), read by a caller with tree `get` on the prefix itself; otherwise the
  answer is the one a hash not held gets. Several `status`/`code` pairs changed (`version_not_found`,
  `snapshot_not_found`, `base_not_found`, `branch_not_found`; `base_not_a_version` is gone); `fetch`,
  `fetch-diff`, `log`, `diff`, `find-ancestor`, `status` and `branch`/`tag` `list` are `403` without that
  `get`; `diff` and `status` leave out every path the caller may not `get`; `find-ancestor` requires
  `prefix`; every writing operation that serves no principal is `403`.
  ([Revision](#revision-tree-and-history))
- **Identity, quorum, attestation, signatures:** `system/signature` loses `algorithm`; `keep` is the one
  way to store a signature; many identity and quorum answers changed.
  ([Signatures and identity](#signatures-attestation-quorum-and-identity))
- **Relay:** each hop is gated, and a hop the next relay refuses is `403`, not `200 forwarded`.
  ([Relay](#relay-and-handshake-advertisement))
- **Relayed delivery:** a carried request deposited in an inbox is executed by carried admission and
  answered `202`, where it was filed and answered `200`; the terminal relay hop to a destination that
  declares an inbox is a `system/inbox:receive` the relay authors. `HandlerContext` gains a field.
  ([Relay](#relay-and-handshake-advertisement))
- **Published type descriptors:** ten added, three removed, several changed.
  ([Descriptors](#published-type-descriptors))
- **Liveness records:** a starting peer rewrites every `connected`/`suspect` peer status as `disconnected`
  and removes every `system/connection` entry; a closed session's record is removed, never rewritten
  `closed`. ([Peer start](#peer-start-network-and-handler-registration))
- **Network:** overlapping `maintain-peer` calls for one peer answer as one-at-a-time calls; a waiter on a
  failed first connection is `502`, not `200`. ([Peer start](#peer-start-network-and-handler-registration))

### Upgrade notes

**Peers.** A peer of this release and a 0.10.0 peer cannot complete a handshake. Upgrade every peer that
talks to another together.

**Tokens.** A root capability is now honoured only while this peer holds its issuance record at
`system/capability/issued/{hex(hash)}`. 0.10.0 wrote no such records, so after an in-place upgrade:
- **Refused** (`403 capability_denied`): every token 0.10.0 issued and handed out — `authenticate` and
  `renew` tokens, reciprocal grants, `request` tokens, deliver tokens, role-derived and identity controller
  capabilities, and the SDK's chain and delivery capabilities. Holders re-authenticate, and anything that
  stored such a token must obtain a new one.
- **Re-recorded at boot:** each handler's own grant (`system/capability/grants/*`). A grant whose record
  this boot cannot write, or whose body it cannot read, fails the start.
- **Re-minted at build:** the SDK's owner self-capability. A stored one without a record is replaced by a
  new token, which is recorded.
- A revoked token stays revoked: a record never un-revokes.

**Subscriptions.** A stored subscription is re-armed at start only when it names the capability its
subscriber presented (`subscriber_capability`). 0.10.0 stored none, so after an in-place upgrade no
existing subscription is re-armed: each subscriber subscribes again. A subscription made by a dispatch
that serves no principal is live until the next start and is not re-armed after it. A stored subscription
must also name its disclosure level (`disclosure`), which earlier builds of this release did not write; such
a record is not re-armed either.

**IndexedDB: roll forward only.** The IndexedDB store's on-disk format is version 2: one database whose
headers commit in the same transaction as their entities. A 0.10.0 database is upgraded in place on first
open. **A rollback is not supported.** A 0.10.0 build cannot open a version-2 database (the browser refuses
it with `VersionError`), so it boots that profile empty. This release ships the format change and the
check that refuses a newer format (`idb::IDB_VERSION`, `idb::stored_version`) together. The refusal
protects against a *later* format, not against going back to 0.10.0. Export anything you need before
upgrading if you may have to roll back.

**OPFS: removes are now saved.** In 0.10.0 an OPFS remove was in memory only, and the entity came back on
the next start. The journal now writes a remove record (record version 2) to `entities.log`. 0.10.0 does
not understand that record and skips it, so after a rollback every entity removed under this release
reappears. `entities.log` put records and `locations.log` are unchanged.

**Web Worker.** The worker protocol is version 16 (0.10.0 was 12). The host page and the worker must come
from the same build.

**Configuration.**
- `PeerConfig.durability_policy` and `PeerBuilder::durability_policy` are gone. Remove them.
- `--accept-tls13` defaults to **on** and `--accept-plain` to **off** (`PeerConfig.accept_tls13`,
  `accept_plain`).
- A revision or tracking prefix of `/` now means every namespace this peer holds. To keep 0.10.0's meaning
  (this peer's own subtree), write `/{peer_id}/`. A prefix that does not end in `/` is refused. A tracked
  root's head is stored at `system/tree/root/{absolute prefix}`, so `project/` is now
  `system/tree/root/{peer_id}/project`.
- Handlers you register or compile: one that relied on the default self-grant must now declare its scope
  (`requested_scope`/`internal_scope`), or it is refused at its first impure operation.

**Compute programs.** A program evaluated for a caller other than the peer itself needs every node it
reaches by hash to be supplied or readable:
- **`eval` from a remote caller:** carry the program's nodes in `included`, or bind each one at a path the
  caller's capability may `get`.
- **Entity-native handlers:** the handler's grant must cover `system/tree` `get` on a path binding each node
  of its program, operands included. A grant that names only the expression path now evaluates to
  `compute/error{not_found}`.
- **Installed subgraphs:** the installation grant must cover a path binding each node of the program. Bind
  the nodes in the tree, not only in the content store.

**Transports.** Dial over `tcp`, `websocket` or a reliable ordered data channel. An `http` dial now fails
with `PeerError::ConnectionError`.

### Session and handshake

#### Breaking

**Breaking: yes. A connect declaration of the wrong type is refused.** An `authenticate` whose `protocols`,
`hash_formats` or `key_types` is not an array of strings, or whose `key_type` is not a string, is `400
invalid_request`. A wrong-typed list read as an empty one, which intersects nothing, and a wrong-typed
`key_type` read as `"ed25519"`. A null member is absent. An initiator refuses a responder's first frame of
that shape the same way.

**Breaking: yes. Before a session is established, only an `authenticate` is answered.** A frame is an
`authenticate` when its `uri` and `operation` say so. Every other frame received before establishment
ends the session with no byte, neither a refusal nor a `CLOSE`: a request at any other path (it was `401
authentication_failed`, or `400 invalid_request` for a foreign namespace), a response root, a connect
operation other than `authenticate` (an unimplemented one was `501 unsupported_operation`), a frame that
does not decode, and a truncated frame. A frame past the size bound or the nesting-depth bound ends the
session with no byte whatever it is, an `authenticate` included, because neither can be judged after its
`uri` and `operation` are read. An `authenticate` that fails the receive boundary is still answered `400
invalid_request` with no `request`. On an established session nothing changes. **The declared nesting
bound is 64**, §4.10(d)'s recommended default, counted over array, map and tag heads with the outermost
item at depth 1; it was an undeclared 128. API: `entity_wire::is_nesting_bound_error` (new).

**Breaking: yes. A responder enforces the pre-authentication bounds of `ENTITY-CORE-PROTOCOL` §4.10 (e)
to (h), and a refused `authenticate` is drained before the transport closes.** Before, none of the four was
enforced. Each one now ends the session with no byte:
- **(g):** more than 64 KiB received before establishment. The count runs from the session's first byte, the
  channel binding's exchange included, through the end of the first `authenticate` and the protection after
  it in the unit its binding reads whole. That unit is the transport message under `ecs` and `plain` and the
  TLS record under `tls13`. What that unit carries after the `authenticate` is not counted.
- **(f):** no `authenticate` read within 10 s of accept.
- **(e):** more than 256 sessions whose initiator is not yet authenticated. The oldest is dropped.
- **(h):** more than 1000 handshakes begun in one second, or more than 200 from one source (an IPv4 address,
  or an IPv6 /64). A `connect:renew` counts against the same bound, and past it is answered `429
  rate_limited`.

Until the `authenticate` is decided, a responder holds no input past that unit.

A refused `authenticate` is answered, then the responder sends `CLOSE`, then it reads and discards. The drain
ends at the initiator's `CLOSE`, at the transport's end, at a message that fails to open, or when (e) drops the
session. **A refused session ends within 10 s of the decision to refuse it**, the refusal's write and the
`CLOSE`'s included, so an initiator that never reads cannot hold it open. Before, the transport closed right after the `CLOSE` with the initiator's input
unread, and over TCP the reset that followed could destroy the refusal. API: `entity_peer::preauth` (new: the
declared bounds, `PreauthGauge`, `PreauthSlots`, `HandshakeRate`, `source_key`); `PeerShared::preauth_slots`
and `PeerShared::handshake_rate` (new public fields).

- **The wire surface is authored under the connection's negotiated hash format, not the peer's home format**
  (`ENTITY-CORE-PROTOCOL` §4.5a items 1 and 1b). A SHA-384 peer that negotiates down to SHA-256 now hashes
  the EXECUTE and EXECUTE_RESPONSE roots it sends, and the signatures over them, under SHA-256. Before, it
  used SHA-384, and a responder that enforces §4.7 refused its `authenticate`. The `authenticate` EXECUTE
  root is hashed under SHA-256, as its parameters already were. Before negotiation, `Connection` uses
  SHA-256 (it used the home format). An `authenticate` whose root is hashed under a supported format other
  than SHA-256 is now refused `400 invalid_request`. Before, only its parameters were checked. Results and
  other content keep their own format. API: `entity_protocol::sign_response`,
  `build_connect_execute`, `build_connect_execute_at`, `remote::build_authenticated_execute` and
  `build_authenticated_execute_with` take a format argument; `RemoteEndpoint` requires
  `active_hash_format()`; `InboundReentryEndpoint::new` takes the session's format; `SignatureData` gains
  `to_entity_with_format`. **Breaking: yes** (wire, between SHA-384 peers and SHA-256 counterparts; API).

- **An acceptor carries the reciprocal reentry grant's proof when it wields it** (`EXTENSION-SIGNALING`,
  step 1 of two): the grant, the granter's signature over it and the granter identity ride in every request
  it originates over that connection, instead of the grant's hash alone. A granter still resolves a grant
  sent by reference. `RemoteEndpoint::set_originating_capability` takes the proof as a second argument.
  **Breaking: yes** (trait signature).

**Breaking: yes.** The connection handshake follows `ENTITY-CORE-PROTOCOL` §4.0–§4.7 as of 0.8.3.26 and
later:
- **Every connection begins with a key exchange (`ecs`), and no frame crosses it in the clear.** The new
  `entity-session` crate (`core/session`) is the channel: bytes in, bytes out, no I/O.
- **The responder speaks first.** Right after the exchange it sends a frame rooted at its `hello`, with its
  `system/peer`, its session proof and the signature. The initiator answers with `authenticate`. A
  responder no longer receives a `hello`.
- **The nonce is gone.** `HelloData.nonce`, `AuthenticateData.nonce` and
  `Connection::{local_nonce, remote_nonce}` are removed, and so is `ProtocolError::InvalidNonce`.
  `invalid_nonce` and `connection_sequence_error` are no longer emitted. A second `authenticate` on an
  established session is `409 connection_already_established`.
- **The session proof names the binding it ran over and covers the peer's declarations** (`channel` and
  `declarations`), on every binding. A proof without them is refused. `AuthenticateData` now carries
  `protocols`, `hash_formats`, `key_types`, `timestamp` and `grant`.
- **`hello.timestamp` is required** (`HelloData.timestamp` is `u64`, was `Option<u64>`).
- **A present `authenticate.grant` is the bare record `{token}`**, or `400 invalid_request`. The all-zero
  token is refused.
- **An `authenticate` with more than one session proof is `401 authentication_failed`.** A responder's
  first frame with more than one `system/peer` is accepted: any candidate that satisfies identity, key type
  and signature passes, and the session records that candidate.
- **The `http` transport cannot establish a session**, because §4.0 needs an ordered byte stream and
  `EXTENSION-NETWORK` does not yet say how the key exchange crosses stateless POSTs. `connect` over `http`
  returns `PeerError::ConnectionError`.
- `Connection` gains `binding`, `channel` and `remote_identity`.

**Breaking: yes.** Connect-operation refusals:
- An unimplemented connect operation is `501 unsupported_operation` in any state (was
  `400 invalid_request`).
- A `peer_id` whose `hash_type` this peer does not implement is `400 unsupported_key_type` (was
  `400 invalid_request`). New variant `ProtocolError::UnsupportedHashType`.
- The refusal order is structure, then `protocols`, then `hash_formats`, then key types. An input failing
  several now gets the first of these.
- A connect EXECUTE carrying `author`, `capability`, `audience` or `expires_at` is
  `400 invalid_request`; any other member is ignored, `once` included. This peer sends its own connect operations (including `ping`) bare.

**Breaking: yes.** `TcpProfileData` and `HttpProfileData` gain a public `channel` field (§3.13), so a
struct literal needs it.

#### Added

- **All three §4.0a channel bindings are served** on one listener, which reads the binding off the first
  three bytes: `ecs` (always), `tls13` (`--accept-tls13`, default on) and `plain` (`--accept-plain`,
  default off; setting it is the operator's consent). `PeerBuilder::{accept_tls13, accept_plain}`. The
  `tls13` feature of `entity-peer` is on by default; it does not build for wasm32.
  - `tls13`: TLS 1.3 with `X25519MLKEM768` only, ALPN `entity-core/1` required, no PSK (no resumption, no
    0-RTT), a self-signed certificate that is never read for identity, and the binding value from the
    RFC 9266 exporter.
  - `plain`: no channel protection. Identity, declarations, authority and every response stay signed, and
    an authored request served over it must carry `expires_at`.
- **A dial names its binding** (`plain://host:port`, `tls13://host:port`, none meaning `ecs`) and never
  falls back. A published profile's `channel` is the binding the dial speaks; an unregistered one is
  refused, not dialed over `ecs`. `RemoteEndpoint::channel()` (defaulted).
- **Closing a session** (§4.0 *Close*): `Peer::begin_close()` and `is_closing()`. After it, a new EXECUTE
  is `503 session_closing`, placed after *session not established* and above member types. A caller learns
  which fact it has: a `CLOSE` received over a secure binding means its request was **not admitted**
  (`PeerError::NotAdmitted`, safe to resend under a new `request_id`); a truncation, or a `CLOSE` over a
  binding that is not secure, leaves the outcome **unknown** (`PeerError::ConnectionBroken`).
- **`connect:renew`**: `Peer::renew`, `PeerContext::renew`.
- The test vectors `test-vectors/v1/plain-binding-vectors.json`, `tls13-exporter-vectors.json` and
  `session-vectors-keystone-r14.json` are vendored and driven.

#### Changed

- **Keepalive runs at both ends of a connection.** The accepting end pings only an initiator that has shown
  it accepts inbound requests (its first `connect:ping`); a ping to a dial-only client would corrupt its
  next read. Sleeps are jittered within `[0.75 × interval, interval]`, and the detection bound is 150 s at
  the defaults.

#### Fixed

- **A handshake mint that fails leaves the state it found.** A failed write while minting a session token
  (at `authenticate`, `renew` or the dialer's grant) left the token it replaced revoked, or the new token's
  issuance record bound. The replaced token is now revoked last, and on any failure the session slot is put
  back as it was read and the new token's record is dropped.
- **Concurrent handshakes for one identity leave one live token.** Recording a fresh handshake token
  revokes the one it replaces in the same step (core `PROPOSAL-POST-0.8.3.39-B` B1): the session record
  naming the live token is now read, revoked against, written and committed under one per-record lock,
  so two `authenticate` exchanges racing no longer both keep their tokens. Evidence: entity-core-go's
  `security.handshake_tokens_from_concurrent_authenticates_leave_one_live`, PASS 10 of 10.
- **A dispatch refused before sending no longer drops a live connection.** New variant
  `PeerError::NoOriginatingAuthority`. A dispatch over a connection holding no authority granted by the
  remote failed as a `ConnectionError`, so the peer evicted the connection and marked the remote
  `suspect`. The connection and the remote's liveness are now left alone. **Breaking: yes.**
- **A dial into a counterpart that stops answering ends.** Opening a connection — the transport connect
  and the handshake over it — now completes or fails within `remote::DEFAULT_ESTABLISH_TIMEOUT` (10 s,
  new; this peer's declared establishment bound), on every road that dials: a dispatch's lazy dial, `connect_to`, the handshake after a traversal,
  and `perform_connect*`. Before, a counterpart that accepted the connection and never answered held the
  dial forever, and every later dispatch to that peer waited behind it on the per-peer dial gate. A
  dispatch queued behind a dial that fails now fails with it, rather than starting a dial of its own; a
  dispatch that arrives after the failure dials again. The error is the existing
  `PeerError::ConnectionError`.
- **A frame is written in one call**, so it is one transport message. Each frame used to cross as two, the
  first carrying only the length prefix. Receive behaviour is unchanged.

### Requests, responses and the receive boundary

#### Breaking

**Breaking: yes. A present `expected_hash` is always a condition, and the zero hash has one spelling.**
`tree:put` reads a present `expected_hash: null` as CAS-create, as it reads the zero hash: `409
hash_mismatch` at a bound path, the binding unchanged. It was read as absent, an unconditional overwrite,
which is what the subscription mirror recipe sends on a created event. The zero hash is exactly `0x00`
followed by 32 zero bytes; an `expected_hash` that does not decode as a hash (an empty string, `h'00'`, a
wrong width) is `400 invalid_params`, and one under a format this peer does not run is `400
unsupported_content_hash_format`. A hash that is a format code with no digest (`h'02'`) does not decode,
whatever the code, so it is malformed everywhere this peer reads one (`400 invalid_request` on a `put`'s
entity and at the receive boundary), never `unsupported_content_hash_format`. An `authenticate` whose
`grant.token` is the zero hash now establishes: nothing at `authenticate` resolves the token, and the
grant confers nothing. API: `entity_hash::Hash::from_bytes` returns `HashError::InvalidFormat` for a
format code with no digest.

**Breaking: yes.** Requests (§4.2a, §5.2):
- **An EXECUTE carrying `author` must carry `audience`**, and a peer refuses one that does not name it:
  `400 invalid_request`, at the address gate. Absent is refused the same as foreign. This peer now emits
  `audience` on every authored EXECUTE. `ExecuteFields` gains `audience` and `expires_at`.
  `entity_peer::remote::build_authenticated_execute` takes a required `audience: &str` after `uri`.
- **A session carries any authored request**, verified on its own signature, `audience` and capability
  chain, whoever sent it.
- **An unprotected request must carry `expires_at`.** Over a binding that is not secure, an authored
  request without one is refused at the structure step. **An expired request is `403 request_expired`**,
  checked right after the signature. New variant `ProtocolError::RequestExpired`.
- **`once` is not a core member** (0.8.3.40): on any EXECUTE it is an unknown member and is ignored.
- `request_id` is 16 random bytes per call (it was a per-connection counter that restarted).

**Breaking: yes.** Responses (§3a, §3.3):
- **Every response is signed by its responder** and carries `request`.
- **`request` names the whole envelope**, not the root entity: SHA-256 over the ECF array of the root's
  `content_hash` followed by every `included` key in `ENTITY-CBOR-ENCODING` §1.3 order, as a `system/hash`
  under format code `0x00`. A caller that matched on the root's content hash will reject every response.
- **A responder issues `request` only when it can show the name identifies the envelope** (canonical
  encoding, a closed wrapper, a root that is an entity, every carried hash binding). Otherwise it is absent,
  and a response with no `request` ends nothing: the caller discards it and the request stays outstanding
  until its deadline.
- **Correlating a response by `request_id` alone is removed**, in both directions.
- A response that fails these checks is discarded and counted. New: `entity_protocol::ResponseRejection`
  (`BadSignature`, `NoName`, `Unsigned`, `WrongRequest`). `ParsedResponse` gains `request` and
  `root_content_hash` and loses `durability`. New: `entity_wire::{envelope_name, envelope_name_from_parts,
  established_envelope_name, decode_content_envelope}`, `entity_hash::Hash::sha256_over_bytes`.
- **A response-typed frame that fails the receive boundary is discarded, never answered**
  (`PeerShared::discarded_response_frames`). Answering it reflected a refusal at its sender.

**Breaking: yes.** The receive boundary:
- **A frame's envelope wrapper is closed.** The envelope map carries `root` and, only when it has entries,
  `included`; the root and each `included` value carry `type`, `data` and `content_hash`. Anything else,
  including `included: {}`, is `400 invalid_request` with no `request`. An envelope held inside a `data`
  field stays open to unknown fields. New variant `WireError::ClosedWrapper`.
- **Non-canonical ECF is `400 non_canonical_ecf`**: a non-minimal integer, an indefinite length, map keys
  out of order, a duplicate key, a non-shortest float, an undefined or unassigned simple value. New variant
  `WireError::NonCanonicalEcf`.
- **A `content_hash` or `included` key under a format code this peer does not run is
  `400 unsupported_content_hash_format`** (was `400 invalid_request`). Bytes that do not decode as a
  `system/hash` stay `400 invalid_request`. New variant `WireError::UnsupportedContentHashFormat`.
- **The boundary is cause-major:** each cause runs over every entity and hash before the next, so the
  sender cannot choose the code by ordering entries. The root's `content_hash` binding is checked at the
  boundary: a frame failing it and member types answers `400 hash_mismatch`. New variant
  `WireError::RootHashMismatch`.
- **Member types (§5.2's first step) are checked**, on `authenticate` too: a mistyped `uri`, `resource` or
  `audience`, `targets: []`, `request_id: ""`, or a `params` whose hash does not bind is refused. Only
  §3.2's members are judged; an extension's member is never a core `400`.
- **The order is §5.2's:** resource admission (`400 invalid_path`), then handler resolution (`404`), then
  scope (`403`); operation-existence (`501 unsupported_operation`) is the last step before the handler.
- **Resource admission** is `400 invalid_path` (was `400 invalid_resource_path`). It covers `exclude` too,
  tests §1.4's rules on the normalized entry, and refuses C0 control characters and DEL in a path (not
  C1). `entity:///x` is `400 invalid_path`. The scheme is not a path segment: `entity://{peer}/x` is
  admitted. New: `EntityUri::normalize`, `entity_entity::path_rules_hold`.
- A `get` with no `resource` is checked on the root, and answers what `targets: [""]` answers.
- A refusal that read no `request_id` carries `""`.
- **Published descriptors follow the spec's blocks** (four rows ruled against every implementation):
  `system/peer` has no `peer_id` field; `system/delivery-spec` `operation` is optional; `compute/error`
  `message` is optional; `system/protocol/execute/response` gains the optional `budget_consumed`. No entity
  changes: each is the published type only.
- **A delivery spec with no `operation` delivers to `receive`.** A continuation's `deliver_to` or
  `on_error` without one dispatched an empty operation. The Godot `execute_async_with_options` takes an
  empty `deliver_to_operation` as `receive` instead of refusing it.
- **An EXECUTE_RESPONSE carries its result inline only.** It also put the result entity in the envelope's
  `included`, so every response carried its result twice; a response near the frame maximum went out over
  it and the receiver refused the frame. The outer `included` holds only what the handler put there and the
  response signature (core §3.1). **Breaking: yes** (wire): a consumer that read a response's result from
  `included` must read `result`.
- An envelope's own signature over its root is not ingested.

#### Added

- The conformance scaffold's `system/validate/dispatch-outbound` (`--validate`) accepts
  `reentry_ancestors`: a presented credential's parent links, up to its root, so a delegated chain can be
  presented. Supplied without the rest of the authority set it is `400 invalid_params`.

### Authorization and capabilities

#### Breaking

**Breaking: yes. A path check skips a grant entry whose `constraints` the target handler does not
declare, as dispatch already did.** A listing, and every check of a path a caller named, read every
readable grant entry, so an entry the dispatcher skipped as unenforceable still admitted a path in a
listing. It is skipped there too; its siblings are unaffected.

**Breaking: yes. A capability chain's addresses answer in one order, and a hash under a format this peer
does not run is refused by name where it is resolved.** An `author` or `capability` under such a format is
`400 unsupported_content_hash_format`, at the signature step and the chain step respectively; it was `400
invalid_request` at member types, which now passes any hash that decodes. The leaf's `grantee` is judged
before anything is resolved: absent, not decodable or the zero hash is `401 unresolvable_grantee`, under an
unrun format the named `400`, not the author `403 capability_denied`. A link's `parent` under an unrun
format is the named `400` where collection reaches it, and a `parent` that does not decode is `403
capability_denied`; it was read as no parent, which made the link a root. These inputs answered `400
verification_failed` before. API: `entity_protocol::ChainWalkError` gains `UnsupportedContentHashFormat(u8)`.

**Breaking: yes. Every address inside a capability chain is tested for its format, whatever else the chain
does.** A single-signature `granter` (the leaf's included), an interior `grantee` and every signer a
multi-signature root lists are `400 unsupported_content_hash_format` when they are under a format this peer
does not run, even when the other signers already meet the threshold. They were read as undecodable links,
`403 capability_denied`. The test follows collection and the `minted_under` refusal, so an unreachable
link or a `minted_under` still answers first. `entity_protocol::collect_authority_chain` refuses such a chain
with `ChainWalkError::UnsupportedContentHashFormat` once the walk completes.

**Breaking: yes. A multi-signature root counts only the signatures the request carries.** The count also
read each signer's signature pointer in this peer's store, so a co-signature kept here satisfied the
threshold without being presented. A request now carries every co-signature it relies on, this peer's own
included. Verifying a capability this peer stored for later still reads what was stored.

**Breaking: yes. A link dated in the future is refused at the validity step.** A link whose `created_at` is
later than now plus the clock tolerance is `403 capability_not_yet_valid`, decided with the other validity
tests, after the chain's structure and the scope check. It was decided before the chain's signatures, so a
link that also failed one of those, or a request outside the grant's scope, answered
`capability_not_yet_valid` rather than `403 capability_denied`. A sender measuring a credential its
target minted still does not apply it.

**Breaking: yes. A grant or policy entry minted at a caller's request lives only while the caller's stored
chain does.** A handler's grant and a capability policy entry (and IDENTITY's peer configuration) that name
the caller's token in `minted_under` are checked against the chain stored with them: every link still held,
none revoked, every link inside its validity interval, and the root's issuance record held. Only the named
token's own interval and the chain's revocation were checked before. A refusal is `403 permission_denied`
for a handler grant; a dead policy entry still matches and grants nothing. API: `entity_protocol` gains
`persisted_chain_async` and `PersistedChain`.

**Breaking: yes. An embedded capability's chain is what the request carries.** Continuation `install`
(`dispatch_capability`), `subscribe` (`deliver_token`) and compute's install audit (a literal
`compute/apply` capability) read the capability's chain, a multi-signature writer's identity and the
signatures over its links from the request's `included`, and from nowhere else. Before, a link missing from
the request was looked up in the peer's store, so `403 embedded_cap_unauthorized` against `404
chain_unreachable` told a writer whether the peer held a chain under a hash the writer named. A link the
request does not carry is now `404 chain_unreachable` whatever the store holds, and a stored link that
cannot be read is no longer a `500` here, because it is not read. `subscribe`'s check that the deliver token
was minted for this peer reads the same way, except for this peer's own identity, which it reads from its own store. A writer that installs or subscribes again carries its chain
again. Authority a handler stored for its own later dispatch is unchanged. API:
- `entity_protocol::check_creator_authority(cap_hash, identity, included)`: the `resolve` parameter is
  removed.

**Breaking: yes. A root capability this peer signed is honoured only while it holds the root's issuance
record.** Every root this peer signs is recorded at `system/capability/issued/{hex(hash)}` before it leaves
the peer: `authenticate` and `renew` tokens, the reciprocal grant, `request` tokens, deliver tokens,
role-derived and controller capabilities, handler grants, and the SDK's owner, chain and delivery
capabilities. If the record cannot be written, the operation fails and delivers nothing (`500
storage_error` or `507 storage_full`). A peer that keeps its key and loses its tree honours nothing it
issued before. A cached handshake token is handed back only while its record is held. **The record is
checked as its own step, immediately after revocation of every link**, so a revoked root answers `403
capability_revoked`, an expired chain `403 capability_expired` and a request outside the root's scope
scope's `403 capability_denied`, whether or not the record is held; an unrecorded root that passes every
earlier step is `403 capability_denied`. A record that cannot be read is `500 storage_error` at that step,
and is never read for a request an earlier step refuses. A serving peer drops the record of a root expired
past `expires_at` plus its clock-skew allowance, at start and every ten minutes; a root with no
`expires_at` keeps its record. API:
- `entity_protocol::VerifyContext` is `{ local: LocalPeer, author_deadline }`; `local_peer_id` and
  `supports_revocation` are removed. New: `LocalPeer::new(peer_id, identity, Issuance)`, where
  `Issuance` is `Issuance::Records` (a root this peer signed owes its record) or
  `Issuance::TheFramePeers`.
- New: `entity_protocol::IssuanceStep` (`#[must_use]`), the record step a verified chain owes, discharged
  with `IssuanceStep::discharge_record(&view)` after validity and revocation. `verify_capability_chain`
  and `verify_capability_chain_structure` return `Result<IssuanceStep, ProtocolError>`;
  `PendingChecks::discharge` returns the `IssuanceStep`; `verify_request_judging` returns
  `(VerifiedRequest, IssuanceStep)`. `verify_request_with_ctx` runs the record step itself;
  `verify_request` does not (it is the chain step alone). New provided method
  `RevocationView::holds_issuance_record`.
- New variants `ProtocolError::NoIssuanceRecord` (`403 capability_denied`) and `PeerError::Storage`.
- **Wire: `system/capability/token` gains an optional `nonce`** (`primitive/bytes`), and its published
  type descriptor changes with it. Every token this peer mints at runtime — a root or a link it delegates
  itself: handshake and reciprocal tokens, `request` and `delegate` tokens, deliver tokens, role-derived
  and controller capabilities, `register`'s grant, and the SDK's chain, delivery and handler grants —
  carries 16 bytes from the operating system's random source, chosen by the minter and never by a
  request. Two mints with equal fields are now two tokens with two records, and a root minted after a
  restart never reproduces a revoked one's bytes. Configured authority re-issued at every start (handler
  self-grants, the SDK's owner capability) carries none. A decoded token keeps the nonce it carried. The
  handshake's re-mint loop draws a new nonce for a candidate a marker names, instead of stepping
  `created_at`, and still refuses after eight. API: `CapabilityToken` gains the public field
  `nonce: Option<Nonce>` (every struct literal must name it); new `entity_capability::Nonce`
  (`fresh`, `from_wire`, `as_bytes`, `LEN`) and `entity_crypto::random_bytes`.
- New: `entity_handler::{record_issuance_async, drop_issuance_record_async,
  holds_issuance_record_async, sweep_expired_issuance_records_async, IssuanceSweep}`.

**Breaking: yes. Revocation** (§5.1):
- **`is_revoked` checks every link's marker**, not only the root's. A revoked delegated or intermediate
  link is refused. A missing or rebound path is no longer evidence either way.
- `VerifyContext.supports_revocation` and its opt-out are removed.
- **Every operation that revokes writes a marker**: `revoke`, ROLE's unassign, exclude and re-derive, and
  IDENTITY's cascade. An exclusion that arrives by sync revokes the excluded peer's role tokens. Re-deriving
  one role revokes only that role's token. Two role tokens minted with equal terms in one millisecond are
  no longer one token. `RoleExclusionSweepHook::new` takes the peer's identity hash.
- `revoke` answers the marker it wrote.

**Breaking: yes. Handler grants** (§6.6, §6.8):
- **There is no default self-grant.** A handler receives exactly the scope it declares (the manifest's
  `requested_scope` or `internal_scope`, else none). **`Handler::internal_scope()` returning `None` now
  means an empty grant**, where it used to mean an unrestricted one; the signature did not change, so a
  handler relying on the old default compiles and is refused at its first impure operation.
- New: `Handler::max_scope()` (a compiled handler's serve bound) and `Handler::constraint_keys()`.
- **A handler whose own grant is missing or fails validation is `403 permission_denied` and is not
  dispatched**, compiled handlers included. A handler with no runnable body is `501 unsupported_operation`,
  after the permission and grant checks (was `404 handler_not_found`).
- A handler-level path check is either for a principal it serves (`HandlerContext::check_caller_path`,
  bounded by the serve bound) or on its own behalf (`check_own_behalf_path`). `HandlerContext` gains
  `serve_bound`, `principal_capability` and `peer_root`.

**Breaking: yes. Restrictions and grants:**
- **A restriction a verifier does not understand denies.** An unknown key in `delegation_caveats` denies
  the whole link; an unknown key in a grant entry's `constraints` makes that entry unreadable for that
  handler, and the next entry is tried. A handler declares the constraint keys it enforces.
  `DelegationCaveats` gains `unknown_keys`; `GrantEntry` gains `readable`.
- **A grant set that is null, absent or empty authorizes nothing: `403 capability_denied`** (was
  `400 verification_failed`). A `grants` that is not a list is still malformed.
- **A dead capability policy entry matches and grants nothing.** An expired entry, or one whose parent is
  expired or revoked, no longer falls through to the wider `default` entry.
- **A link with no `expires_at` under an expiring parent is refused.**
- **`minted_under`:** `CapabilityToken` and `CapabilityChainFields` gain `minted_under`. A presented
  capability carrying it is `403 capability_denied`. `register` and `configure` at a caller's request are
  bounded in scope, time and revocation by the caller's token.
- **A multi-granter root is valid at one peer.** `MultiGranter` gains `audience`, which is required, must
  be a member of `signers` and must equal the local peer.
- **A chain-link signature refusal is `403 capability_denied`** (was `403 missing_signature` or
  `403 invalid_signature`).
- **Any verifying signature by the named signer suffices.** A planted signature that does not verify no
  longer hides one that does, at every signature check (the request, chain links, multi-signature
  constituents, the session proof, grant acceptance, `deliver_to`, ATTESTATION and QUORUM). The lookups
  return every candidate: `entity_entity::{signatures_by_signer, signatures_for_target}` and
  `entity_handler::any_signature_verifies`. Removed: `entity_entity::{find_signature_for_target,
  find_signature_by_signer}`, `Envelope::find_signature_for`. The same applies one step above a signature:
  where several `system/peer` entities derive the same peer id, every candidate is tried.
- **Every `403` from compute's `install` is `capability_denied`** (was `permission_denied`).
- A continuation `deliver_to` whose path or operation contains `*` is `403 scope_exceeds_authority` at
  install (`entity_capability::deliver_to_names_a_pattern`). A result deliver token names exactly one
  handler, path and operation.
- **A continuation `install` accepts its `dispatch_capability` only when the request carries it** in
  `included` (`EXTENSION-CONTINUATION` §3.2 step 4; core §6.5, *a capability named only by hash is not
  presented*). A capability this peer merely holds is answered **`404 dispatch_capability_not_found`**,
  exactly as one it does not hold, before the chain is walked, and nothing is installed. Install used to
  find it in the store: a writer in its chain installed a continuation under it, and one outside it got
  `403 embedded_cap_unauthorized`. An unheld `dispatch_capability` was `404 chain_unreachable`. The SDK's
  `ContinuationOps::install` and `follow` now carry the capability they name.
- **No path family is refused to a grant that covers it.** What a caller may do at a path is what its
  capability grants there, read the one way every grant is read. A `subscribe` on a pattern under
  `system/capability/`, `system/runtime/` or `system/continuation/` used to be refused `403 sensitive_path`
  unless the caller's chain was *operator-class* (rooted at this peer's identity, every link naming the
  pattern literally, with no wildcard). That check is withdrawn from the specifications and removed here:
  such a subscription is authorized by the capability's grant over its pattern, like any other, and a
  grant that does not cover it is refused `403 capability_denied`. To keep a wide grant out of those
  families, exclude them in the grant (`resources: {include: ["*"], exclude: ["system/capability/*"]}`),
  which every delegate inherits. `sensitive_path` is no longer emitted. **Breaking: yes** (behaviour and
  API). Removed: `entity_protocol::is_operator_class_for`, `entity_sdk::PeerContext::is_operator_class_for`
  and the Godot method `EntityPeer.is_operator_class_for`. `SubscriptionHandler::new` no longer takes the
  peer's identity hash. `entity_capability::patterns_overlap` is now public.

- **A child capability is authored in its parent's format.** `CapabilityToken::to_entity` authored every
  token under the peer's home format, so a delegation, re-attenuation or role-derived child of a parent
  authored at another format (by another peer, or on a connection that negotiated a different one) mixed
  two formats in one chain, and every verifier refused it. A child now takes the format its parent's
  `content_hash` declares; a root still takes the home. `to_entity_with_format` refuses a child under any
  other format, and `CapabilityToken::link_format` is added. **Breaking: yes** (behaviour).
- **A peer signs, serves and builds on only a tree root it computed itself.** The tracked-root path
  (`system/tree/root/{prefix}`) and the published-root head (`system/peer/published-root`) are tree paths
  that anyone holding `put` over them can write. The publisher signed whatever root was bound at the
  tracked path, the tracker built its next root on top of it, and closure serving (`--serve-closure-root`)
  served every hash a bound head's root named, signed or not. So a principal with `put` there could have
  this peer sign, and serve to unauthenticated readers, any content it holds. Now the tracker records the
  roots it computes; it builds only on one of those (any other binding triggers a full rebuild from the
  live tree) and replaces a foreign binding at once. The publisher signs only a recorded root, the next
  head chains only from a head this peer signed, closure serving opens only a head this peer signed, and
  revision auto-versioning and the snapshot fast path take only a recorded root.
  `entity_tree::root_tracker::OwnRoots` is added, with `RootTrackerEngine::{with_own_roots, own_roots,
  wrote, own_root_async}`, `TreeHandler::with_own_roots` and `RevisionEngine::with_own_roots`.
  **Breaking: yes.** `PublishRootHook::new` takes the tracker's `OwnRoots`.
- **A handshake token that a fresh mint replaces is revoked.** When this peer mints a new handshake token
  for a remote it already gave an unexpired, unrevoked one (its policy entry changed, the old token passed
  half its lifetime, or the connection's format differs), it now writes a revocation marker for the old
  token as it records the new one. So there is at most one live handshake token per remote identity, and a
  withdrawal that revokes the token a remote holds ends its access; the old token used to stay valid,
  indefinitely when the entry set no `ttl_ms`. A replaced token presented later is refused `403
  capability_revoked`. This holds at both ends of a handshake: the reciprocal grant a dialer gives the
  peer it reached at a rendezvous key now uses the same per-remote record, reuses a token it may, and
  revokes the one it replaces (it used to mint a new one on every such dial). A handshake whose marker or
  per-remote record cannot be written delivers no token. **Breaking: yes** (behaviour).
- **A deliver token is checked for where it came from at `subscribe`, and for what it covers where the
  delivery arrives.** `subscribe` used to compare the token's `resources` with the delivery uri as written.
  That refused a token naming the inbox in its own peer's frame (`/{peer}/system/inbox/…`), and accepted a
  peer-relative one that, read in its granter's frame, names a different inbox. It also never checked who
  minted the token, and a delivery into an inbox on this peer ran under this peer's own authority without
  presenting the token at all. A remote subscriber could therefore name an inbox on this peer with a token
  it minted itself, and every notification was written there, advancing whatever continuation was bound at
  that inbox. Now:
  - `subscribe` refuses `403 deliver_token_insufficient` unless the token's chain verifies, its root is a
    single-signature root granted by the peer the delivery uri names, and its leaf is granted to this peer.
    This runs before the check that the subscriber is in the token's chain.
  - `subscribe` does not refuse a token on its `handlers`, `resources`, `operations`, expiry or revocation.
  - A delivery into an inbox on this peer, by a subscription or by a request's `deliver_to`, is authored
    under the deliver token and passes through this peer's full request verification: chain, root trust and
    issuance record, scope against the resolved handler, expiry and revocation. A token's `handlers` must
    name the handler this peer resolves the uri to; `system/inbox/*` does not cover `system/inbox`.
  - A cross-peer delivery presents the deliver token rather than the connection grant.
  - A delivery that is refused, locally or remotely, is a failed delivery: it binds the `lost` marker, whose
    `{reason}` is the refusal's `code`. Refused deliveries used to be counted as delivered.
  - The subscription engine's own `lost` markers notify no subscription. A subscription whose pattern
    covered `system/runtime/chain-errors/lost/` was notified of each marker, and a failing delivery of that
    notification bound another.

  - **The subscriber's stored capability is checked live at every delivery** (A-67 DRAFT 3 Amendment 1
    §13.1). A subscriber whose capability was revoked, has expired, or whose root's issuance record is gone
    is delivered nothing more: the subscription ends, and its `lost` marker's `{reason}` is the failed
    check's code (`capability_revoked`, …). A notification still queued for a subscription that has ended
    is dropped. A reader whose share was taken back used to keep receiving every edit, payloads included.

  `SubscriptionHandler::with_local_identity` is added, and a handler built without it refuses every
  `subscribe`. `entity_protocol::minted_for` is added: the provenance test, shared with the outbound
  sub-dispatch gate. `entity_subscription::delivery_refused` is added. **Breaking: yes** (behaviour).

#### Changed

- **A request's revocation walk reads the links the request carries.** It read each link from this peer's
  store first, so a link the request carried answered `500 storage_error` when the stored copy could not be
  read. Revocation markers are still read from the store.

- **An outbound sub-dispatch no longer judges a target-minted credential's own scope or validity.** It
  checks that the chain is well formed, that its root is a single-signature root granted by the target, and
  that we are its grantee. The target decides the rest. The executing handler's own grant still bounds all
  four dimensions.
- The §6.5 reentry grant reads the capability its root names, never one chosen by type from `included`.

#### Fixed

- **A handshake token minted under the floor alone carries no `expires_at`, and one minted under a policy
  entry carries exactly that entry's `ttl_ms`, `default` included** (core §4.4). The floor's token expired
  after 24 hours, and a `default` entry's token was capped at 24 hours or given one when it set no `ttl_ms`;
  both followed a draft rule the specification did not adopt. A live entry's own `expires_at` still caps
  the token. `entity_capability::HANDSHAKE_TOKEN_TTL_MS` is kept and no longer sets any lifetime.
- **A capability that is held and does not decode is refused, never passed unjudged.** A subscription's
  `deliver_token` that does not decode is the `capability_denied` rejection (its expiry check was skipped
  and the notification delivered), and a handler grant whose `minted_under` link does not decode is `403
  permission_denied` (its validity check was skipped).
- **An expired installation grant freezes its compute subgraph.** The check compared `expires_at`
  (milliseconds) with the clock in seconds, so no installation grant ever expired; it now uses the
  capability validity predicate.
- **A subscription pattern matches a subtree only on its segment boundary** (core §5.4, as
  `EXTENSION-SUBSCRIPTION` §4.3 requires). `/P/secret/*` matched `/P/secretive/x` and delivered that entity
  under a grant of `/P/secret/*` only. The subscription engine now uses the capability matcher itself, and so
  do the SDK's watch filter and the Worker proxy's cache coverage, which had the same defect. A `/*/…`
  pattern now matches across peers as a capability pattern does.
- **A grant exclude spelled with the peer wildcard now excludes the subtree it stands for** (core §5.2
  `patterns_overlap`, post-0.8.3.33 -M DRAFT 2). Under a grant of `/*/*` excluding `/*/secret/*`, a pattern
  target or subscription subject `/{P}/secret/*` was admitted — and the reverse spelling too — so a
  subscription with `include_payload` was delivered the excluded entities' bytes. Overlap now reads `/*/` as
  matching does, and a concrete operand is compared exactly. The same missing arm is fixed where it refused
  instead: a deliver token over `/*/system/inbox/*`, and a HISTORY configuration on `/*/project/*`, which
  recorded nothing. HISTORY's older bare spelling `*/project/*` is read as `/*/project/*`, so it no longer
  matches the node `/{P}/project` itself.
- **A CAS `409 hash_mismatch` no longer names the hash bound at the path.** A caller that may only `put`
  learned it from the message; one that may `get` asks for it.
- **A stored subscription is not authority, so a peer re-decides each one at start** (`EXTENSION-SUBSCRIPTION`
  §1.1: a direct `tree:put` *"bypasses the subscribe operation's validation"*). The start armed every record
  under `system/subscription/` that decoded. A caller allowed only to `put` there could store a record with
  any pattern, `include_payload` and its own delivery address, and after the next restart receive every
  change on the peer with its body. `subscribe` now stores the hash of the capability the subscriber
  presented (`subscriber_capability`) and keeps that capability with its chain. At start a record is armed
  only when it names its own slot, its pattern is absolute, and the capability it names is held, decodes,
  verifies in this peer's frame and is not revoked or expired. That capability must also be granted to the
  record's `subscriber_identity` and grant `subscribe` over the pattern. `include_payload` is armed only when
  the same capability grants tree `get` over the pattern; otherwise the subscription is armed without
  its payload. A record that fails is skipped and logged by path. The start does not fail on it. A record or
  capability that cannot be read still fails the start. **Breaking: yes.** `SubscriptionData` gains the
  public field `subscriber_capability: Option<Hash>`. `Engine::with_identity` is added, and an engine built
  without it re-arms nothing. `delivery_authority` now names the subscriber capability too.
  `entity_protocol::stored_capability_verifies` is added: one verifier for a stored capability, used at
  start and for a local dispatch's standing capability.
- **A subscriber that may not read the paths it watches is not told what changed there.** A subscriber
  holding `subscribe` but no tree `get` over its pattern received, for every write under it, the path and
  the new and previous hashes. A hash names the content, so it confirms a guess about it, and a path under a
  content namespace or a signature slot ends in one. `subscribe` now decides a disclosure level from the
  subscriber's capability, with the same check `include_payload` makes (tree `get` over the whole pattern,
  under the handler's declared `max_scope`). The level is `hashes` when that check passes and `event`
  otherwise, and partial coverage is `event`. There is no third level. The level is stored on the
  subscription as `disclosure`. An `event` notification carries `subscription_id` and `event` only, with
  `uri`, `hash` and `previous_hash` absent. A `hashes` notification is unchanged. Such a subscription is
  accepted, not refused. At start the level is derived again from the stored capability and the narrower of
  the stored and derived levels is armed. A record that names no level, or one this build does not know, is
  not armed. A body (`include_payload`) is bundled only at `hashes`. **Breaking: yes** (wire and API).
  `SubscriptionData` gains the public field `disclosure: Option<Disclosure>`, and the enum
  `entity_subscription::engine::Disclosure` is added.
- **A handshake whose every candidate token is already revoked is refused** with `500 internal_error`
  (`PeerError::NoUnrevokedCandidate`). After eight collisions the responder recorded, signed and delivered
  the last candidate, which a revocation marker named.
- **`system/content:get` serves a hash only when the namespace binds it and the caller may `get` that
  leaf.** Before this, any caller with `get` on a namespace received any entity this peer held, whether or not
  the namespace contained it and whether or not the caller's grant excluded `{namespace}/{hex(H)}`. Each hash
  is now admitted only when `{namespace}/{hex(H)}` binds it and the caller's capability covers `get` on that
  leaf, checked in `system/content`'s frame. A hash that fails either test is in `missing`, and the answer is
  byte-identical to the one for a hash this peer does not hold. A refused leaf is never offered to the
  substitute-source miss hook. A namespace binding that cannot be read answers `500 storage_error`. Content
  stored without `ingest` into a namespace is no longer served from it. A caller with no `get` on the
  namespace is refused as before.
- **A `local/files` content-mode `write` admits the blob it names only if the caller supplied it or may
  already read it.** Before this, a caller holding `write` on a root could name any blob this peer held by
  its hash and have it reassembled into a file the caller can read. The blob, and every chunk it lists, is
  now admitted only when it is carried in the request's `included` (keyed by the hash the peer computes), or
  when it is bound at `system/content/{hex(H)}` and the caller's capability covers `get` on that leaf in
  `system/content`'s frame. A chunk is admitted on its own terms, never by being listed in an admitted blob.
  Anything else is `404 content_not_found`, the answer for a blob not held, and nothing is written. A carried
  blob that is not a `system/content/blob`, or a carried listed chunk that is not a `system/content/chunk`,
  is `400 invalid_params`. Every refusal is decided before anything the request carried is stored.
  **Breaking: yes** (behaviour): a content-mode write of a blob that is held but neither carried nor ingested
  into `system/content` now answers `404`. Carry the blob and its chunks, as a `read` returns them. Added
  (additive): `HandlerContext::check_caller_path_under`, `HandlerContext::supplied`,
  `ServeBound::declared`, and in `entity_content` the functions `admit_content_leaf`,
  `content_serve_bound` and `blob_entity_chunk_hashes` and the enum `Admission`.
- **The `local/files` reverse write admits the blob a tree write names for the caller who made that write.**
  Before this, a caller who could write a `local/files/file` entity into a mapped root through
  `system/tree:put` could name any blob this peer held. The reverse write then put the bytes on disk at a path
  the caller could read. The blob, and every chunk it lists, is now written only when it was carried in that
  tree write's `included` (keyed by the hash the peer computes), or is bound at `system/content/{hex(H)}` and
  that write's capability covers `get` on the leaf in `system/content`'s frame. These are the rules the
  content-mode `write` uses. Otherwise the disk is left as it was, and the file waits for its bytes. A
  binding that no request placed (bootstrap, an engine, a write-time consumer's own write) carries no
  writer, so the reverse write writes nothing for it. **Breaking: yes** (behaviour): a file entity
  written into a mapped root, or copied within one, whose blob is held but neither carried nor ingested into
  `system/content` no longer reaches the disk. Neither does one bound by a REVISION operation. **Breaking:
  yes** (API): `entity_store::ExecutionContext` gains the public field `writer:
  Option<WriterAuthority>`. A struct literal that names every field must add `writer: None`. Added
  (additive): `entity_store::WriterAuthority`, `entity_handler::WriterSnapshot` and
  `entity_content::admit_content_leaf_for_writer`.

### Signatures, attestation, quorum and identity

#### Breaking

**Breaking: yes. Signatures** (`ENTITY-CORE-PROTOCOL` §3.5):
- **`system/signature` loses `algorithm`.** A received one is ignored; the published type descriptor
  changed. `SignatureData::algorithm` is removed.
- **`system/signature:keep` is the one way to store a signature** (new handler, with
  `system/signature/keep-request` and `keep-result`). It refuses, in order, and keeps only over a target
  this peer holds (a binding or a declared retention). Neither `tree:put` nor an inbound EXECUTE stores a
  carried signature.
- **No write rule at a signature pointer.** A `tree:put` under `system/signature/` is governed by
  capability like any other path, and a reader verifies what it reads there. 0.10.0 refused some of these
  writes with `403 permission_denied`.
- **Strict Ed25519 and strict Ed448, exactly.** Small-order and non-canonical inputs that 0.10.0 accepted
  are refused; an Ed448 mixed-order key whose equation holds is accepted. Every published `ed25519-strict`
  and `ed448-strict` vector gets its verdict.
- A `tree:put` removal of an unbound path with the zero `expected_hash` is `404 not_found` (was
  `200 {removed: false}`).
- An internal sub-dispatch at an `entity://` authority that is not a peer id is `400 invalid_path`;
  `EntityUri::extract_peer` returns `NO_PEER` for one.
- `entity_peer::ingest_envelope_signatures` is replaced by `ingest_envelope_signatures_async`.
  `verify_binding_signature` takes the issuer's peer id and is `async`. REGISTRY's ownership proof is read
  from `included` only, and a binding verifies only under its issuer's key.

**Breaking: yes. Retention.** A stored authority keeps its chain, and the chain is released when the
authority's binding is removed or replaced by one that no longer holds it, or at the operation that ends it
(`abandon`, last execution, uninstall, `unsubscribe`). `system/signature:keep` of a target held only by
such an authority answers `404 target_not_held` once it ends. New: `entity_store::{Retentions,
bound_effect, BoundRetention, RetentionEndHook, AuthorityReader}`, `Retentions::move_bound`,
`HandlersHandler::with_retentions`, `CapabilityHandler::with_retentions`,
`entity_subscription::engine::delivery_authority`. `PeerShared` and `RemoteState` gain `retentions`.

**Breaking: yes. Quorum** (`EXTENSION-QUORUM`):
- New variants `QuorumError::ChainForked` and `QuorumError::NotFound`. `current_signer_set` no longer
  returns `ResolverDepthExceeded` or `ResolverCycle`: a failing member voids only its own slot.
- **A quorum's statement verifies as the quorum's** (K-of-N, through the verifier QUORUM registers into
  ATTESTATION). **The signer set is a fresh walk** forward from the quorum entity over updates that verify;
  a fork determines no set. A quorum's revocation of its own event is final.
- **A `quorum-publish` verifies** only when it names the reader's current set and that set signs it, or
  when it supersedes an unrevoked publish that verifies and is signed by that predecessor's keys. An
  initial `publish` whose `signers` and `threshold` do not match the current set is `400 invalid_request`;
  on a forked chain it is `409 quorum_chain_forked`.
- `quorum:verify` always carries `signed_by`, and on a forked chain `valid: false` with
  `reason: "quorum_chain_forked"` (the `system/quorum/verify-result` descriptor gains `reason?`). A quorum in
  an unregistered mode is `400 quorum_resolver_unavailable` on `publish` and `valid: false` on `verify`.
- `update`, `publish` and `verify` naming a quorum this peer does not hold are `404 quorum_not_found`.
  `update` and `publish` refuse a resource other than `system/quorum/{hex(quorum_id)}` with
  `400 invalid_request`, and bind their event at `system/quorum/{q}/event/{hash}`. The undefined codes
  `invalid_threshold`, `signer_set_failed`, `encode_failed` and `store_failed` are `invalid_request`.
- New: `entity_quorum::{register_attesting_verifier, verify_as_quorum, bound, publish_verifies,
  publish_head, publish_links_back, PublishHead, publish_is_revoked, published_handle}`,
  `helpers::{constituents_signed, entitled_signers_arriving}`.

**Breaking: yes. Identity** (`EXTENSION-IDENTITY`):
- New variant `VerifyCertError::Confined`: §9.2's confinement applies to every link of a certificate
  chain. At an identity's own agent, a statement bound under `system/identity/public/` is
  `400 attestation_not_verified` if a counted signer is a controller that is not the handle.
- `IdentityCtx` gains `local_peer_id` and carries `reads` instead of `content_store`. `PeerConfigData` gains
  `minted_under` and `expires_at`.
- **A certificate chain is walked once, and verifies when any chain of verifying links reaches its
  quorum.** Every link is checked in full, authority revocation included (`identity_verify_link`).
- **A synced statement is judged.** A `tree:merge` or `tree:put` of an identity statement runs §6.3 as an
  arrival, to a fixed point: a statement that does not verify is removed, a publish seeds its contact
  entry, a lifecycle event is applied. A synced statement's carried signatures are kept before it binds.
- **`identity:process_attestation`** is addressed by the attestation's stored path (params are ignored);
  an unbound path is `404 attestation_not_found`; a statement that does not verify is
  `400 attestation_not_verified` and the binding stays. `create_attestation`, `supersede_attestation` and
  `revoke_attestation` refuse the same way instead of answering `200`.
- **A lifecycle event answers to the reader's own anchor.** A recovery, retirement or revocation by a
  quorum applies only where this peer's anchor for the target is that quorum. A contact entry is seeded
  only by a publish its handle signed, and moves only along its chain.
- **Controller capabilities:** a controller certificate must end at this agent's own anchor. A handoff
  moves the controller function to the new key and revokes the old key's capability; a recovery issues one
  to the recovery's key and revokes the recovered key's; a retirement leaves no controller on that chain.
  A capability expires no later than its certificate chain and its configuration. Revoking the capability
  a caller configured identity under revokes every controller capability minted from that record. Two
  configurations with the same terms never share a capability. An index of granted controller capabilities
  is bound at `system/identity/granted-controller-caps/{link}/{capability}`.
- `identity:configure`: an unsigned controller certificate is ignored (no more `403 controller_invalid`);
  with no live controller it answers `200` with no capabilities (was `404 no_live_controller`); a caller's
  `configure` whose record would already be expired is `403 capability_expired`; one with no caller that is
  not the peer's own act is `403 capability_denied`. `identity:create_quorum` is authorized as
  `system/quorum` `create`.
- `recognize-on-attestation` recognizes an agent through IDENTITY's own certificate verification when the
  peer hosts IDENTITY.
- New: `identity_verify_cert_recognized_by`, `IdentityHandler::{recognizes_agent_over, with_pipeline,
  with_retentions}`, `validation::identity_controller_counts`, `sync_keeper`.

**Breaking: yes. ROLE.** The coverage refusal at `assign` and `define` is `403 scope_exceeds_authority`
(was `403 assigner_authority_insufficient`). A role-recognition certificate counts only if it verifies.

**Attestation.** A statement that is live is not thereby valid: liveness counts only statements that
verify, and the chain walk is existential. `attestation:create` keeps its entitled signer's signature
only. New: `entity_attestation::{AttestingVerifierRegistry, verify_attestation_signature_as_of,
walk_attesting_chain_excluding, StoreReads, read_ahead_attestation, ReadingRecognizer, lookup_awaited}`,
`AttestationIndex::attesting_verifiers`. `AttestationCtx` carries `reads` instead of `content_store`.

### Storage contract and backends

#### Breaking

**Breaking: yes. `entity_store::ContentStore`:**
- `get` is removed. **`load` (awaited) and `header` are required**; every store, wrapper and test double
  states its own. `load`'s `Err` means *held, and could not be read*.
- New `load_now`: `load`'s answer if the store can give it without waiting, defaulted to `load` polled
  once. A store whose `load` starts a read when called should state its own; a wrapper should forward it.
- New variant `StoreError::Full` (`507 storage_full`).
- `MemoryContentStore::get_now` is the in-memory store's own synchronous accessor.

**Breaking: yes. `entity_store::LocationIndex`:**
- The write-pipeline methods (`set_with_context`, `remove_with_context`, the three
  `compare_and_*_with_context`) are no longer on it; see [Write pipeline](#write-pipeline-and-write-scopes).
  A backend implements reads, plain writes and compare-and-swap only.
- New, defaulted: `lookup`, `probe` and `scan(prefix, after, limit)`, the waiting forms of `get`, `has` and
  `list`. Each returns a `Result`, so a failed read is an error, never an absent path. `scan` returns a
  `ScanPage` with a `next` cursor; `entity_store::scan_all` reads every page.
- New variant `CasError::Refused(Box<CascadeResult>)`: a compare-and-swap refused before the write (the
  cascade depth bound, an invalid path) is no longer reported as `Mismatch`. `tree:put` with
  `expected_hash` answers the refusal's own pair (was `409 hash_mismatch`). `CascadeResult` and
  `CascadeHalt` derive `PartialEq` and `Eq`; `CascadeHalt` gains `wire_code`.

**Breaking: yes.** The `persist` feature (`JournaledContentStore`, `JournaledLocationIndex`) is removed; it
did not build on its own.

**Breaking: yes. `entity_query::SqliteQueryIndexes::new(&SqliteStore)`** (was the shared
`Arc<Mutex<Connection>>`). The query rows a dispatch writes are now held with its other writes and committed
in the same SQLite transaction, so a refused commit leaves no query match for a binding that never landed. The
on-disk tables are unchanged.

**Breaking: yes. The IndexedDB store** (`entity_store::idb`) is rebuilt as a bounded write-behind store:
- **On-disk format version 2** (see [Upgrade notes](#upgrade-notes)). New: `IDB_VERSION`,
  `stored_version`, `index_db_name`, `BootReport`, `IdbStore::{open_with, boot_report}`.
- **Bounded memory.** A body is in memory only while queued for write or while the cache keeps it
  (`IdbOptions::cache_bytes`, default `DEFAULT_CACHE_BYTES`, 32 MiB). A body the cache lets go is read again
  and re-hashed. An upload is ingested a chunk at a time. A boot reads headers, not bodies.
- **An optional bound on unsaved bytes** (`IdbOptions::unsaved_limit_bytes`, off by default) refuses a
  write past it as `507 storage_full`.
- **Damaged data is quarantined, not deleted**: never served, still removable, replaced by a `put` of the
  true bytes, and `load` answers it `Err`.
- `FlushHealth` gains many public fields (`resident_bytes`, `held_count`, `held_bytes`, the cache counters,
  `disk_reads`, `disk_read_errors`, `quarantined`, `unsaved_bytes`, `scoped_bytes`, `unsaved_limit_bytes`,
  `unsaved_refused`, `records_refused`, `index_bytes` and more). Code that builds it with a struct literal
  must add them or use `..Default::default()`.

**Breaking: yes. The OPFS store** (`entity_store::opfs`) is a second medium beneath the same core:
- New: `OpfsOptions { cache_bytes, unsaved_limit_bytes }`, `OpfsStore::{open_with, checkpoint}`,
  `OpfsContentStore::{health, checkpoint}`, `OpfsLocationIndex::journal_damage`, `OpfsHealth { store,
  journal_bytes, journal_damage }`, `JournalDamage`, `OpfsCheckpoint`, and `opfs::{FlushHealth,
  WriteBehind, DEFAULT_CACHE_BYTES}`.
- **A write is saved once its batch lands.** A dispatched write is kept before it answers; any other write
  once `checkpoint()` (or `scope::commit_now()`) answers. A failed append is retried, shows in
  `health().store`, and is `checkpoint()`'s `Err`.
- **Removes are saved** (a new journal record; see [Upgrade notes](#upgrade-notes)). A remove or binding
  whose record does not reach the journal stays queued and is retried.
- A batch is appended as three runs (entity puts, location records, entity removes). A crash between runs
  never leaves a binding to a body that is not there. A record over 256 MiB is refused at the put.
- Bodies are read from `entities.log` once the cache lets them go, and re-hashed; damaged bodies are
  quarantined when read.

#### Changed

- **SQLite: a write scope is one transaction.** Inside a dispatch, writes are held pending and committed
  together. A write the database refuses fails the dispatch (`500 storage_error`, `507 storage_full`) and
  nothing it wrote is kept. Change announcements wait for the commit. A compare-and-swap compares against
  another open scope's pending write, so two dispatches cannot both win one path. Writes through
  `SqliteStore::connection()` are outside every scope; a table derived from the bindings attaches with
  `SqliteStore::attach` and commits inside the scope's transaction, as the SQLite query indexes now do.
- **The in-memory query indexes follow the write scope**: over a store that commits later (IndexedDB, OPFS),
  a dispatch's index changes apply when its writes are kept and are dropped if the commit is refused.
- **SQLite: no failure poisons the store.** A failed read with no error channel panics its caller after
  releasing the connection, and every other caller goes on. `SqliteContentStore::load` answers `Err` for a
  failed read or for bytes that do not re-hash. A binding row whose hash does not decode is an error, not an
  unbound path.

#### Added

- `FlushHealth::index_bytes` and `MemoryLocationIndex::index_bytes`: the bytes the index holds.
- `entity_store::sqlite::SqliteDerived`, `SqliteStore::{attach, enlist}`, and `Clone` for `SqliteStore`: a
  table derived from the bindings, written inside each write scope's transaction.
- `entity_query::QueryIndexStore::is_persistent` (defaulted `false`; `true` for `SqliteQueryIndexes`) and
  `entity_query::rebuild`, which rebuilds an index from every binding and fails on a body it cannot read.
- `ContentStore::load_uncached`: `load`'s answer, without keeping a body read from disk in the store's
  cache. Defaulted to `load`; the IndexedDB and OPFS stores override it, and a wrapping store should
  forward it.
- `entity_store::test_suite` is public behind the `testing` feature: `run_content_cases` and
  `run_index_cases` are the closed lists every backend must pass. `entity_store::testing::ColdBodiesStore`
  (`make_cold`, `make_all_cold`, `set_loads_wait_once`, `waited`) simulates a store whose bodies are on
  disk.

#### Fixed

- SQLite: a query's type glob `prefix/*` is a literal, case-sensitive prefix, as in memory (SQL `LIKE` read
  `_` and `%` as wildcards and ignored case).
- SQLite: `list` and `len_prefix` no longer panic on a prefix ending in a character whose UTF-8 ends in
  `0xBF`.
- **A query after a browser reload answers what it answered before.** On IndexedDB and OPFS the query
  index is in memory and started empty at every boot, so `find` and `count` saw nothing written before a
  reload. A peer whose query index does not persist now rebuilds it from the stored bindings when it is
  built; a body that cannot be read fails the build (`query index rebuild: …`) rather than leaving it out.
  The rebuild reads each body without caching it, so a reload does not leave every stored body in memory.
- SQLite: the query index no longer panics on a failed write, and a row that cannot be decoded stops the
  read instead of being dropped from the answer.
- The Web Worker host's subscription snapshot waits for every body, so a held entity whose body was not in
  memory is in it (it was left out, and the main-thread mirror then reported it absent). Changes that land
  while the snapshot is read are sent after it, in order. A snapshot that cannot be read fails the subscribe.

### Write pipeline and write scopes

#### Breaking

**Breaking: yes. The write pipeline is its own trait.** `entity_store::WritePipeline: LocationIndex` holds
the attributed writes, all awaited: `set_async`, `set_carrying_async`, `keep_before_bind_async`,
`merge_committed_async`, `remove_async`, `compare_and_{swap,remove,create}_async`. Only the peer's
dispatcher implements it; reach it through `Peer::pipeline()` or `PeerShared::pipeline`.
`entity_store::Unhooked` is a pipeline that runs no hook, for a bare index. `LocationIndex::{set, remove,
compare_and_*}` on the peer's index run the awaited write once without waiting; a consumer that would wait
is not run for that write, and that is logged at `error`.

**Breaking: yes. Write-time consumers are awaited.** `SyncTreeHook::on_tree_change` is replaced by the
required `on_tree_change_async`. New traits `PreBindHook` (`before_bind_async`, with `PreBindRelease`) and
`PostMergeHook` (`after_merge_async`), registered with `NotifyingLocationIndex::{register_pre_bind_hook,
register_post_merge_hook}`. `PostMergeHook` fires once per `tree:merge` and once for a `tree:put` that binds.
A consumer that reads nothing stored answers `Box::pin(std::future::ready(..))`.

**Breaking: yes. Every write says what it did:** committed, committed with a consumer halted (`207`), or
refused (`500 storage_error` / `507 storage_full`, nothing bound). New: `WriteOutcome`, `PipelineFuture`,
`is_held_async`, `is_bound_anywhere_async`. A consumer that errors after a committed write is named in the
`207` result's `consumers_halted`. The cascade depth is counted per write, so concurrent writes no longer
add to each other's depth. About forty operations that answered success for a refused write now answer the
refusal's own pair.

**Breaking: yes. A write is kept before it is seen, and before anything leaves the peer.** Every root
dispatch runs in a write scope (`entity_store::scope`: `run`, `commit_now`, `after_commit`, `Deferred`,
`unscoped_writes`, `unscoped_writes_on_this_thread`). A store that commits later (IndexedDB, OPFS, SQLite)
holds the scope's writes until one commit keeps them; no reader sees them, and no answer, outbound request
or change event leaves, before that. A failed commit is `507` or `500`, and nothing the dispatch wrote is
kept. Subscription notifications and binding-stream callbacks are delivered only for kept writes. A
cross-peer subscribe keeps its delivery grant before sending it. A failed commit before an outbound request
is not treated as a transport error.

New handler builders `with_pipeline(..)`; `SignatureHandler::{new, new_serving_remote_callers}`,
`entity_peer::remote::get_or_connect` and `PeerRelayForwarder::new` take the pipeline. `PeerLink::
{mint_deliver_token, write_released, write_retry_exhausted, mark_connection_closed}` are `async`.
`TreeHandler::{put_async, remove_async}`; new variant `TreeError::Refused { status, code, message }`. New:
`entity_handler::KeepRefusal` (with `Storage`), `write_refusal_result`, `refused_as_store_error`, and the
awaited keep and marker helpers (`keep_signature_async`, `store_kept_async`, `keep_with_identity_async`,
`keep_ahead_async`, `keep_chain_async`, `write_revocation_marker_async`). The peer's own connection,
liveness and session records go through the awaited pipeline. `QueryIndexHook` is the query indexer.

#### Removed

- `entity_query::IndexingLocationIndex` and `QueryIndexStore::rebuild`.

### Reads that wait and fail

#### Breaking

**Breaking: yes. A stored record that cannot be read is an error, never an absence.** Across the workspace,
such a read is now `500 storage_error` (or `507`), or halts the consumer, where it used to be treated as
absent and decide something wrong. On a healthy store nothing changes. Among the decisions this corrects: a
handshake falling through to the `default` policy entry; a revoked registry binding resolving; a role
re-derive leaving the old token live; `tree:merge` overwriting an unreadable target under `no-overwrite`;
`checkout` unbinding paths over an unreadable trie node; an issuance record, marker or signature read as
missing in dispatch; a relay route skipped so a less specific one won. Bodies held but unreadable are
`500 storage_error` at `system/tree` `get` and `extract`, `system/query` `find`, `system/revision`
`fetch-entities`, and the HTTP `content/{hash}` and manifest routes. `system/content` `get` keeps such a
hash in `missing` (*retry later*). `system/tree` `put` refused by the store is `507 storage_full` or
`500 storage_error`.

**Breaking: yes. A boot read that fails stops the start.** New `PeerBuilder::build_async`: every boot read
waits and can fail. `build` runs it once without waiting; over a store whose read would wait it returns
`PeerError::BuildError` naming `build_async`. A boot fails to start when it cannot read a tree tracking
config, a compute process, a local-files root config, a handler grant, a subscription, an attestation,
the published-root head, or the seed policy entry's install-once check.

**Breaking: yes. Functions that became `async` and return `Result`**, or take a read in place of a store:
- `entity_type_system::compare::{compare, compatible}` (new variant `CompareError::Storage`),
  `narrowing::verify_narrowing`;
- `entity_history::engine::find_history_config`, `HistoryEngine::process_event`;
- `entity_revision::dag::{walk_history, find_common_ancestor, is_ancestor, check_relationship,
  detect_oscillation}`, `merge::{merge_snapshots, find_merge_strategy}`;
- `entity_registry::peer_issued::resolve_one`, `local_name::{resolve_one, load_local_name_config}`,
  `resolver::verify_binding_signature`;
- `entity_storage_substitute_sources::ChainConsultHook::candidates_for` (an unreadable entry is `503`);
- `entity_peer::remote::resolve_transport_address`; `Peer::lookup_attestation`;
- `entity_relay::InboxRelayResolver::resolve` returns `Result<Option<InboxRelayData>, StoreError>`;
- `entity_attestation::AttestationStore::lookup` returns a future of `Result`;
- `entity_local_files::LocalFilesHandler::start_watcher`;
- `entity_compute::resolve::{resolve, resolve_or_error}` take a read closure;
- the attestation, quorum, identity and role contexts carry `reads: &dyn StoreReads`;
  `recognize_identity_cert` takes `reads`.

**Breaking: yes. Synchronous storage reads and their helpers are removed**, with awaited forms kept:
- `entity_tree::TreeHandler::{get, get_by_hash, put, list, handle_listing, has, remove}` (use `load`,
  `load_by_hash`, `put_async`, `remove_async`, `scan_all`); `trie::{trie_put, trie_remove, trie_get,
  load_trie_node, collect_all_bindings, collect_all_hashes, collect_node_closure,
  collect_trie_entities_except}` (pure `trie_put_with`, `trie_remove_with`, `build_trie_edit`; awaited
  `trie_put_onto_async`, `trie_remove_onto_async`, `collect_all_bindings_async`, `collect_node_closure_async`,
  `collect_all_hashes_async`, `collect_trie_entities_except_async`, with `TrieWalkError` and
  `TrieEditError`); `RootTrackerEngine::{bootstrap, tracked_root}` (`_async`);
- `entity_handler`: the synchronous issuance-record, marker and keep helpers, `earliest_chain_expiry` and
  `resolve_handler` (awaited siblings and `load_*` forms stay);
- `entity_content::{reassemble, reassemble_stream, verify_content, blob_chunk_hashes}` (`_async`; new
  variant `VerifyError::Unreadable`); `SystemContentHandler::with_location_index` (`with_pipeline`);
- `entity_peer`: `Peer::published_root_head` (`published_root_head_async`),
  `remote::{resolve_peer_id_hex, resolve_peer_identity_hash}` (`load_peer_id_hex`,
  `load_peer_identity_hash`), `ingest_envelope_signatures`,
  `published_root::PublishRootEngine::{publish, current_head, current_head_hash}` and
  `PublishRootHook::{publish_initial, current_head_hash}` (`publish_async`, `publish_at_async`,
  `publish_initial_async`). `Peer::publish_root{,_with_prefix}` run their `_async` form once; one whose read
  would wait is refused with an error naming it;
- extensions: `entity_role::{resolve_grants, build_policy_resolver, startup_role_assignment,
  StartupAssignmentResult}` (`resolve_grants_awaited`); `entity_attestation::persist_attestation`;
  `entity_subscription::Engine::load`; `entity_continuation::{collect_expired_markers,
  retention_from_config}`; `entity_revision::store_conflict`; `entity_registry::ResolutionLog::record`;
  `entity_local_files::LocalFilesHandler::{add_root, load}` (`add_root_async`, `load_async`) and
  `Watcher::start`; `entity_revision::RevisionHandler::perform_commit` (no longer public).

#### Added

- `entity_store::{read_ahead, ReadAhead, load_for_sync_walk}`: run a synchronous check over bodies and
  bindings loaded ahead. A read the store can answer without waiting is answered inside the pass; only a read
  that waits costs another pass. `entity_protocol::{ReadAheadRevocationView, DurableRevocationView,
  stored_authority_live_async}`, `entity_peer::PeerRevocationView`.
- Awaited forms: `entity_handler::{load_at_pointer, load_resolved_handler, load_earliest_chain_expiry,
  load_identity_for_peer_id, load_pointer_signed_by_peer_id}`, `BoundRetention::{settle_loaded,
  abandon_loaded}`, `entity_content::{verify_content_async, reassemble_async, reassemble_stream_async,
  blob_chunk_hashes_async}`, `RootTrackerEngine::tracked_root_async`.
- `entity_local_files::atomic::{open_stream_tmp, finish_stream_tmp}`.

### Compute

#### Breaking

**Breaking: yes. `store` is a real tree write**, as `EXTENSION-COMPUTE` §3.5 requires:
- A write the pipeline refuses is a `compute/error` value carrying the refusal's code. It used to answer
  `true` for a write that never happened.
- The write and its consumers finish before the next `let` binding, so a later `compute/lookup/tree` of the
  path reads the stored value. A write that waits pauses the evaluation until it lands.
- An evaluation that runs more than once reads the tree the same way each time, and makes each `store`
  exactly once.
- `store` with no capability is `permission_denied`.

**Breaking: yes. A closure the request names reads only what the request supplied or the evaluation may
read** (`EXTENSION-COMPUTE` §2.3 N4 as bounded by A-67's COMPUTE row):
- A closure built by this evaluation keeps reading its captured values directly (N4). Any other closure, such
  as one carried in the request or stored by an earlier evaluation, resolves each `kind:"entity"` binding only
  from the request's `included` or through the evaluation's own access model. A binding the store merely
  holds is `scope_unreachable`, the same answer as one not held. Such closures used to return any held entity.
- A closure whose environment is not held is `scope_unreachable`. It used to run over an empty scope.

**Breaking: yes. Being a compute type no longer makes a held entity readable** (`EXTENSION-COMPUTE` §4.2
Tier 1, as A-67 Amendment 3 §15.4 rewrites it). A program node the evaluation reaches by hash (an operand,
a `lookup/hash` target, a closure body, a closure's environment) resolves only when one of these holds:
- the request supplied it in `included`, under the hash this peer computes;
- this evaluation made it, or read it through a `lookup/tree` its authority covered;
- it is in the installed subgraph's sealed set (Tier 2);
- it is bound at a path the evaluation's authority may `get` in `system/tree`. That authority is the
  caller's capability on `eval`, the handler's grant on entity-native dispatch, and the installation grant
  on a reactive re-evaluation.

Otherwise the answer is `200` with `compute/error{not_found}`, byte for byte the answer for a node this peer
does not hold. Tier 1 used to return any held `compute/literal`, `compute/result` or other compute-typed
entity to any caller who named its hash, which was a read of every such entity the peer holds. The owner's
own `eval` through the SDK is the peer acting as itself and still reads what the peer holds. Registering a
handler or installing a subgraph admits no node by itself.

**Breaking: yes. API:**
- `entity_compute::resolve::{resolve, resolve_or_error}` take a `held_admitted` predicate, and a held
  entity is read only when it is sealed or the predicate admits it. An `included` entry counts only under
  the hash its entity computes to.
- `EvalContext` gains the public field `listing` (`with_listing`, type `eval::ListingResolver`), the index
  listing it learns a hash's bindings from, and `EvalContext::may_get`. An evaluation built without a
  listing admits no held program node by a binding.
- `EvalContext` gains public fields `bodies` (a body resolver, `with_bodies`), `incomplete`
  (`with_incomplete`) and `tree` (`with_tree`, new trait `eval::TreeAccess`). An evaluation built without a
  `tree` refuses every `store`. It also gains a crate-private field (the scopes the evaluation created), so it
  can no longer be built with a struct literal; use `EvalContext::new` and the `with_*` setters.
- `dispatch_entity_native_async` takes the write pipeline (`Arc<dyn WritePipeline>`) in place of the
  location index.
- `ComputeEngine::register_subgraph_dependencies` is replaced by `dependency_paths` and
  `register_dependency_paths`; `ComputeEngine::rebuild_index` by `rebuild_index_async`.
- Removed: the synchronous `dispatch_entity_native`, `walker::{walk_expression_graph, walk_tree_lookups,
  audit_subgraph}` (`walk_expression_graph_with`, `audit_subgraph_with`).
- A `ComputeHandler` built without an engine refuses to keep signatures.

#### Changed

- An installed subgraph with no sealed data hashes writes no `authorized_data_hashes`, rather than an empty
  array, so it hashes as the other implementations' does.
- **COMPUTE uses the capability the caller presented, byte for byte.** `install` stored the decoded token
  re-encoded under the peer's home format, and an evaluation presented that re-encoding when it dispatched
  and bound it as `caller_capability`. A capability authored at another format was therefore kept and
  presented under a hash that is not its own: its chain was not found and its signature did not verify,
  so every `apply` and every later evaluation of an installed program was refused `capability_denied`.
  The conformance scaffold's `dispatch-outbound` (`--validate`) keeps a presented capability's and its
  signatures' own hashes the same way, and refuses `400` one whose hash does not bind.
- `eval` and entity-native dispatch run under read-ahead; a dispatch is sent once, with its declared params.
  A body that cannot be read is `500 storage_error` (was `200` with `not_found`). A reactive re-evaluation
  over an unreadable body halts and keeps the result.
- A synchronous check over a store that answers at once is one pass, not one per level of reads (compute
  was about 27 times slower on a memory store).

### Revision, tree and history

#### Breaking

**Breaking: yes.**
- **`system/tree:get` reads `system/tree/get-request`.** It ignored its params. `mode` is `"entity"` (the
  default) or `"hash"`, which answers the bound hash as a `system/hash` entity whose `data` is that hash;
  any other value, the empty string included, is `400 invalid_params`. `offset` and `limit` page a listing
  in segment order after the scope filter, `limit: 0` returns no entries, and `count` stays the filtered
  total. A `limit` or `offset` that is not an unsigned integer is `400 invalid_params`.
- **A revision or tracking prefix is its absolute path in every engine.** `/` is every namespace this peer
  holds, with fully qualified trie keys; this peer's own subtree is `/{peer_id}/`. A tracked root is stored
  at `system/tree/root/{absolute prefix}`. A prefix in another peer's namespace is tracked and
  auto-versioned, with its head in this peer's namespace. A prefix not ending in `/` is
  `400 invalid_params`. `--serve-closure-root` publishes `/{peer_id}/` as before.
- **`system/revision/config-params` gains `prefix`**, and a `delete` is addressed by it
  (`400 config/invalid-prefix`, `404 config/not-found`). The SDK's `config_delete` sends its argument as the
  prefix; `build_config_params_at` takes a separate label.
- **A path is absolute if and only if it begins with `/`.** `EntityUri::qualify_path`,
  `strip_peer_prefix`, `remote::is_remote_uri` and `remote::extract_peer_id_from_uri` no longer treat a
  relative path whose first segment looks like a peer id as that peer's.
- **A merge path with strategy `handler` is delegated** (`EXTENSION-REVISION` §5.3): `merge`,
  `cherry-pick` and `revert` dispatch `merge` to the named handler with a `system/revision/merge-request`,
  under the caller's capability. Anything but a held result leaves the conflict entity. With the default
  grants the revision handler's own grant does not reach a custom handler, so the path stays a conflict.
  `merge::ConflictInfo` gains `handler`.
- **A `merge` whose `strategy` or `deletion_resolution` is outside the tables is `400 invalid_strategy`**,
  before anything is fetched or merged.
- `tree:merge` refuses a `source_envelope` that is not an envelope, and a source, base or target that is not
  a snapshot. With neither prefix it binds relative paths in this peer's namespace (was `400 invalid_path`).
- A snapshot with an unreadable interior trie node is refused, not diffed, merged or checked out over the
  part that read.
- **The binding writes of `checkout`, `merge` (including fast-forward), `cherry-pick` and `revert` are
  authorized by the caller's capability, path by path** (`EXTENSION-REVISION` §9.5). Every path the
  operation would bind or unbind is checked with `put` under `system/tree`, with the handler's serve bound
  as the ceiling, before the first write; one path denied is `403 capability_denied` and nothing is
  written, head included. These writes were not checked at all. A merge that serves no caller and is not
  the peer's own act binds nothing. The revision handler declares `max_scope` (tree `get`/`put` on `/*/*`).
  The check runs before the head moves too: a refused `checkout`, three-way `merge`, `cherry-pick` or
  `revert` used to answer `403` with the head already advanced.
- **A hash the caller names is authority to nothing** (`PROPOSAL-POST-0.8.3.33-L` L1–L3, Amendments 2–5;
  the REVISION rows of `PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ`
  DRAFT 3 and its Amendment 2). Under a caller's capability:
  - A version named at `checkout`, `merge`, `cherry-pick`, `revert`, `branch` (`from`), `tag`
    (`version`), `diff`, `log` (`start_at`) and `find-ancestor` is admitted only when it is reachable,
    by parent links, from the prefix's head, a branch or a tag, and the caller may `get` the prefix
    itself. Anything else — another history's version, a version no reference keeps, a hash not held —
    is **`404 version_not_found`**, with the same bytes, and nothing is written. These rows used to act
    on any version the store held (`cherry-pick`/`revert` answered `400` for one it did not; `log`
    answered `200` with no versions; `find-ancestor` `200` with no ancestor; `branch` and `tag` pointed
    at any hash, held or not).
  - **`find-ancestor` requires `prefix`** (`400 invalid_params` without it), and answers no ancestor
    only for two admitted versions.
  - **`fetch`, `fetch-diff`, `log`, `diff`, `find-ancestor`, `status`, and `branch` and `tag` `list`
    are `403 capability_denied`** for a caller without tree `get` on the prefix itself, decided by the
    capability alone before anything is read; `get` under a subtree reads no history. `diff` and
    `find-ancestor` answered `404 version_not_found` here, and `status` and `list` answered `200`.
    `branch` and `tag` `create` are not gated, and a caller without that `get` is not told the version
    hash in `version`.
  - **`diff` and `status` answer per path** (A-67 §15.3). A path the caller may not `get` is not in
    `diff`'s `added`, `removed` or `changed` and is not counted in `unchanged`. It is not counted in
    `status`'s `pending` or `conflicts`. Both returned every path under the prefix, so an `exclude` under
    a readable prefix hid nothing.
  - **`fetch-entities`**: a snapshot that is not the root of a version of the history is **`404
    snapshot_not_found`** (was `400 snapshot_not_found`, and `404 no_head` for a prefix with none).
  - **A trie node with any binding the caller may not `get` is withheld** as not held: `missing` at
    `fetch-entities`, left out of `fetch`'s `included`, not carried by `fetch-diff`. A leaf is served only
    at a path the caller may `get`.
  - **`fetch-diff`**: a `base` that is not a version of the history is `404 base_not_found` whether or not
    it is held; **`400 base_not_a_version` is removed.** A leaf the closure must carry and this peer does
    not hold is **`502 incomplete_walk`** (`missing_hash`, `declared_by`), never a shorter envelope.
  - **`resolve`** binds `resolved` only if it is what the conflict's path (or its conflict path) already
    binds and the caller may `get` that path; otherwise `404 resolved_not_found`. Write new content with
    `system/tree:put` first.
  - **`checkout` by a branch that does not exist is `404 branch_not_found`** (was `400 invalid_params`).
  - **`pull`** fetches a node or value it holds only for someone else instead of skipping it, admits the
    trie of every version the merge will make reachable, and answers `502 remote_fetch_failed` when the
    remote does not send a whole trie (it merged over what had arrived).
  A peer-root dispatch (the owner) is not judged by the rule; its version rows still answer `404
  version_not_found` for a version not held.
- **A REVISION operation that writes and serves no principal is `403 capability_denied`** before its first
  write (KEPT §3f.5, H-13): `commit`, `config`, `merge-config`, `merge`, `cherry-pick`, `revert`,
  `checkout`, `branch`/`tag` create and delete, `resolve`, `push`, `pull`. `config` and `merge-config`
  answered `200` and wrote. A history read with no principal and not as the peer's own act reads nothing,
  so a `pull` from this peer itself is refused at its own `fetch`.
- **A bulk response stops at the frame budget and says what it left out** (the `deferred` proposal,
  DRAFT 2). `system/revision` `fetch-entities` is bounded by a frame budget, as `system/content` `get`
  already was. Both list a held hash that did not fit in a new `deferred` list, never in `missing`, so
  `missing` means only *not served for this request*. An entity larger by itself than the budget is listed
  in `missing` and in a new `too_large` list, and the response goes on to the next hash; `get` used to
  carry it in a response over the budget. A caller that retried `missing` to complete a set must re-ask
  for `deferred`. Published descriptors: `system/content/content-response` gains `deferred` and
  `too_large`; `system/revision/fetch-entities-result` is published. Added:
  `RevisionHandler::with_frame_budget`, `entity_handler::response_budget`.
  **Breaking: yes** (wire).

#### Added

- `pull` and `merge` take a merge rule for one call: `pull` accepts `strategy` and `deletion_resolution`,
  `merge` accepts `deletion_resolution`. Published descriptors `system/revision/merge-params` and
  `system/revision/pull-params`. `entity_revision::merge::{PerCallRule, merge_snapshots_with_rule}`,
  `entity_sdk::revision::{PerCallMergeRule, build_pull_params, build_pull_params_with_rule,
  build_merge_params_with_rule}`, `RevisionOps::{pull, pull_with_rule, merge_with_rule}`.
- `Peer::publish_root_with_prefix_at` and `PublishRootEngine::publish_at_async`: regenerate a published root
  byte-identically from a given `published_at`.

#### Fixed

- **A merge applies a strategy only to a path both sides changed.** A path only one side changed takes
  that side's change, whatever the strategy, as `EXTENSION-REVISION` §4.4.4 classifies it. Before, two
  real entities at one path went straight to the strategy: under `keep-both` (the FILES default) an
  edit on one side, merged with any change on the other, put the old bytes back at the path and moved
  the edit to `{path}.keep-both-…`; `source-wins`/`target-wins` could drop a one-sided edit; `manual`,
  `lww` and `handler` raised a conflict nobody made.
- **A merge of two versions with one root now converges on one head.** The head moves to the larger
  of the two version hashes, as `EXTENSION-REVISION` §4.4.4's content-identity tie-break says; it used to
  answer `converged_identical` and leave each side's head where it was, so members that reached the same
  folder by different histories kept different heads indefinitely.
- `pull` keeps asking `fetch-entities` while each round receives something, instead of stopping after 32
  rounds, so a remote that answers in parts no longer fails a large pull with `502 remote_fetch_failed`.
  An entity the remote lists as `too_large` (larger by itself than the connection's frame budget) ends
  the pull at once with `502 entity_too_large`, a code distinct from the `remote_fetch_failed` a caller
  retries. `entity_content::ensure_closure` counts only rounds that receive nothing toward its retry
  bound, and stops with `EnsureClosureError::TooLarge` for a `too_large` entity.
  `entity_sdk::revision::RevisionFetchEntities` gains `deferred` and `too_large`. **Breaking: yes** (a
  public field and an error variant).
- `content_remove_if_unbound` also refuses a hash any binding reaches through hash references, so a
  retained version's bytes survive.
- Retention: a hold begun before a bind survives a concurrent write at the path, and a bind the index
  refused releases it.
- `local/files` unbinds a deleted file only when the root is present and readable and the file is not found.
- **A pulled file reaches a mounted directory.** Every working-tree write a revision operation makes
  (`pull`, `merge`, `checkout`, `revert`, `resolve`) names its caller as the writer, which is the
  principal a LOCAL-FILES reverse write admits the bytes for. They named none, so a folder pulled into a
  mount never reached disk.
- **A prefix configured for auto-version keeps versioning.** A config load that was waiting on the store
  while a `system/revision:config` set landed wrote its older listing back, and the new prefix minted no
  version until the next config change. The listing is now kept only if nothing invalidated it during the
  load, and a config write invalidates again when it commits.

- **REVISION config CAS conflicts name no current hash.** `config` set and delete (`409 config/concurrent-modification`) and `merge-config` (`409 stale_expected_hash`) answered `expected …, actual <hash>`, disclosing the bound value to a caller that may only write it. The status/code pairs are unchanged; a caller that may `get` the path asks `system/tree:get`.

### Relay and handshake advertisement

#### Breaking

**Breaking: yes.**
- **Relay hops go through the gate** (`EXTENSION-RELAY` 1.8 §3.1.1). The forward connects, then gates,
  then sends. A hop the next relay refuses is `403 capability_denied` with the hop's own code, and nothing is
  stored. It used to reach the caller as `200 forwarded`. New variant `ForwardOutcome::Refused`;
  `ForwardCtx` gains `handler_grant`. `system/relay` declares the grant the gate reads.
- `relay:forward` answers `500 storage_error` when a route or the destination's inbox-relay declaration is
  stored but cannot be read.
- **Carried admission** (`EXTENSION-INBOX` §3.2a, §9.1). A `system/inbox:receive` whose content is a
  `system/inbox/carried` — or a relay's inner `system/envelope` with one as its root — now **executes** the
  carried request: once, at its `audience`, before the deadline its author signed, under the request's own
  capability and never the depositor's. The depositor is answered `202` with `{admitted: true}`. Until now
  the inbox filed such a request in its mailbox, answered `200`, and never ran it. The depositor's refusals
  are `400 invalid_request` (a wrapper or request that does not decode, no `deliver_to`, an `audience`
  that is not this peer, an `expires_at` beyond the carried horizon), `401 authentication_failed` (the
  wrapper or the request not signed by the request's `author`), `403 request_expired` (the wrapper's
  deadline has passed) and `409 duplicate_request_id` (already admitted). A refusal by the request's own
  verification is delivered once to its `deliver_to` as a `system/inbox/delivery` carrying the refusal's
  `status` and error. Admission records are kept at `system/inbox/admitted/{hex(hash)}` until
  `expires_at` plus the skew allowance. The carried horizon defaults to one hour
  (`entity_inbox::DEFAULT_CARRIED_HORIZON_MS`; `InboxHandler::with_carried_horizon_ms`).
- **The terminal relay hop** (`EXTENSION-RELAY` v1.6 §3.1.1). When the destination's verified inbox-relay
  declaration names an `inbox`, the terminal relay delivers the inner envelope, unaltered, as the content
  of a `system/inbox:receive` it authors there, and answers the destination's refusal of that deposit as
  the hop's own. With no declared inbox it delivers the inner envelope's bytes as before. `ForwardCtx`
  gains `carried_inbox`; `InboxRelayData` gains `inbox` and `carried_horizon_ms`; the `system/relay` grant
  adds `system/inbox` `receive`.
- `HandlerContext` gains `admit_carried` (`entity_handler::AdmitCarriedFn`), set by the dispatcher on every
  context it builds, with a builder setter. A struct literal must name it.
- New: `entity_types::InboxCarriedData`, `TYPE_INBOX_CARRIED`, `INBOX_ADMITTED_PREFIX`;
  `entity_protocol::carried::carried_admission_structure_refusal`.

#### Changed

- The handshake's advertisement filter logs every grant entry it drops at `warn`. An entry is kept only
  when one advertised handler covers it, so an entry naming several handlers should be split.

### SDK and bindings

- **`ComputeOps::install` carries the chain of every literal capability in the subgraph it installs**
  (`GUIDE-CAPABILITIES` §8.5). The responder reads such a capability's chain from the request alone, and the
  SDK sent none, so installing any subgraph whose `compute/apply` names a literal capability failed `404
  chain_unreachable`. The Godot and shell `compute install` paths call it and are fixed with it. The SDK's
  `compute` feature now depends on `entity-compute` directly.

#### Breaking

**Breaking: yes.**
- **The synchronous writes are removed:** `StoreAccess::{put, put_content, remove}`, `Scope::{put, remove}`,
  `PeerManager::put_entity`, `PeerContext::{mint_chain_capability, mint_chain_capability_bound}`. Use
  `put_async`, `put_content_async`, `remove_async`, `put_entity_async`, `mint_chain_capability_async` and
  `mint_chain_capability_bound_async`: each waits until the write is kept and reports what happened. The
  awaited mints keep the token's issuance record before returning it.
- **`PeerContext::put`/`put_cas` and `EntitySDK::put`/`put_cas` return `(Hash, WriteOutcome)`.** A `207`
  is `Ok((hash, WriteOutcome::Halted(cascade)))` (was `Err("unexpected status 207")`).
- **`PeerContext::{get, list, has, remove}` return owning futures (`SdkFuture`)**, as `put` and `execute`
  do. A caller that awaits them is unchanged. The Web Worker host no longer panics on two requests at once.
- **`PeerContext::content_remove` and `content_remove_if_unbound` are `async`.** They walk the live set
  through reads that wait. New variant `ContentRemoveOutcome::Unchecked`: the index or a body on the path
  could not be read, so nothing is removed.
- **`PeerContext::bundle_cross_peer_chain` is `async`**, and refuses a held link it cannot read.
- The SDK's owner self-capability revocation check and the subscribe's delivering-engine identity refuse
  an unreadable read instead of treating it as absent.
- **The SDK's deliver tokens name the handler they deliver to, and travel with their signature.** A
  subscription's token named `system/inbox`, while its delivery handler is `system/sdk/subs/{id}`; it was
  delivered only because no arrival checked it. The token now names the handler the uri resolves to at the
  subscribing peer, and the token's signature and its granter's identity ride with `subscribe`, so a
  publisher can check where it came from.
- **`L1SubscriptionEvent.path` is `Option<String>`.** It is `None` for a notification at the `event`
  disclosure level, which names no path. Such notifications used to be dropped. `new_hash` and
  `previous_hash` are `None` with it. A follow mirror skips them, and so does the Web Worker host, which
  does not turn them into a `Change`. The Godot binding reports an empty path.

#### Added

- `PeerContext::keep()`: waits for the writes every IndexedDB store on the thread took outside a dispatch.
- `PeerContext::opfs_health()`, `Peer::opfs_health()`, `PeerContext::discover_handler_bindings()`.
- `StoreAccess::read` and `entity_sdk::body_copy`: the synchronous read a render draws from. A body the
  store answers at once is returned at once; one it must wait for answers `HeldRead::Loading` and fills a
  bounded process-wide copy; a failed read is `HeldRead::Unreadable`, never absent. `StoreAccess` also
  gains `load`, `load_by_hash`, `header`, `hash_at`, `has_content` and `list_entities_async`.
- `HandlerInfo::from_entity` is public.
- `entity-local-files`' vocabulary (`types`, `domain_types`) builds for wasm32; `decode_hash_record` and
  `value_to_u64` are re-exported at the crate root.
- The worker protocol is version 16: `ContentGet`, `ContentHas`, `ContentPut`, `MemoryStats` and
  `RenewPeer` requests.
- **Composing an extension through the SDK.** `PeerContextBuilder` and `EntitySDKBuilder` gain
  `handler()` (an extension's own `dyn Handler`, which has no `HandlerSpec`/`HandlerBody` form) and
  `with_seed_policy()` (its admission grant; accumulates across calls). `EntitySDKBuilder::sqlite()` makes
  the SDK's *default* peer durable on native, which no constructor could do before.
  `PeerManager::from_sdk(sdk, connector_override)` manages an `EntitySDK` the caller built; it is the one
  road to a durable native default peer, and there is no per-combination constructor beside it.
- `PeerContext::add_local_root` and `PeerContext::start_local_watcher` (feature `local-files`, native):
  mount a directory, and watch it disk → tree. Tree → disk needs no verb: `start_engines` already runs it
  wherever `entity-peer/local-files` is compiled in.
- `entity_sdk::build_put_params` is public, for a `put` at another peer's tree.
- A subscription cancel that is refused, fails or is never sent (no runtime) is logged at `warn`; the raw
  handle reads the cancel's answer instead of discarding it.

### EXTENSION-DURABILITY removed

**Breaking: yes.** The durability extension is withdrawn from the specifications. Nothing replaces it: a
write's answer reports what the write did. Removed:
- the `entity-durability` crate (`extensions/durability`) and `entity_peer::durability`;
- `PeerConfig.durability_policy`, `PeerBuilder::durability_policy`, `PeerShared.preserved_requests`;
- `ParsedResponse.durability`, `entity_protocol::build_execute_response_full` (use
  `build_execute_response_with_included`); `entity_peer::connection::build_202_response` takes the request
  id only;
- `entity_handler::STATUS_PRECONDITION_FAILED` (`412`);
- `entity_types::{TYPE_DURABILITY_REQUEST, TYPE_DURABILITY_RESULT}`;
- the published type descriptors `system/durability-request`, `system/durability-result` and
  `system/durability-advertisement`, and the members `durability_request` on `system/protocol/execute` and
  `durability` on `system/protocol/execute/response`.

On the wire, a `durability_request` is an unknown member and is ignored. No response carries `durability`;
the `409` on a replayed durable request and the `412` are gone, and nothing is preserved at
`/{peer}/system/inbox/{request_id}`. A peer no longer publishes `/{peer}/system/durability`. A request with
`deliver_to` is still answered `202`.

### Published type descriptors

**Breaking: yes.** Besides the changes named above, the published descriptor set changed:
- **Added:** `system/protocol/connect/session-proof`, `system/signature/keep-request`,
  `system/signature/keep-result`, `system/revision/merge-params`, `system/revision/pull-params`,
  `system/revision/ancestor-params` (`prefix` required), `system/capability/multi-granter-group`, `system/capability/withdrawal`,
  `system/capability/revoke-result`, `system/inbox/carried`.
- **Removed:** `system/durability-request`, `system/durability-result`,
  `system/durability-advertisement`.
- **Changed:** `system/peer/inbox-relay` (`inbox?`, `carried_horizon_ms?`), `system/signature` (no
  `algorithm`), `system/quorum/verify-result` (`reason?`), the connect
  types (session proof `channel` and `declarations` required),
  `system/protocol/execute` (`audience`, `expires_at`; no `durability_request`),
  `system/subscription` (`subscriber_capability?`, `disclosure?`), and
  `system/subscription/notification` (`uri` is optional).
- **Changed at a SHA-384 home format only:** the five built-ins that carry inline field
  constraints (`system/type/compatibility-report`, `system/type/compatible-request`,
  `system/type/converge-request`, `system/type/reconcile-request`, `system/type/violation`) hash
  each constraint under the home format, as the descriptor itself is hashed. They used SHA-256, so
  on a SHA-384 peer those five descriptors' hashes change. Nothing changes at SHA-256.

No published artifact path moved other than the removed `extensions/durability/` crate.

### Peer start, network and handler registration

**Breaking: yes.** Each change below alters an answer or a stored record an existing caller can observe.

**`system/handler:register` refuses a manifest `pattern` that differs from the resource's by any byte.**
An empty `pattern` and a `pattern` that is not text were treated as absent, and the handler was installed at
the resource's pattern. Both are now `400 manifest_pattern_mismatch`, and nothing is installed. A null
`pattern` is absent.

**A peer's start leaves no liveness record claiming a live session** (core §3.13). Before it accepts a
connection, a starting peer rewrites every `system/peer/status` entry reading `connected` or `suspect` as
`disconnected`, with no `connection` and no `reason`; an open failure episode's `failing_since` is kept, and
otherwise set to the start. It removes every `system/connection` entry. A peer that was killed, rather than
shut down, used to restart with its old `connected` records standing, sometimes for weeks. A store that
cannot list, read or rewrite these records now fails `build()`. **A closed or failed session's
`system/connection` record is removed**, no longer rewritten with status `closed`: §3.13 keeps no record of
a closed session, and `CONNECTION_STATUS_CLOSED` is no longer written. A reader that looked for `closed`
finds no record.

**Overlapping `maintain-peer` calls for one peer answer as if made one at a time** (EXTENSION-NETWORK
§4.1). Calls that waited on a first connection that failed answered `200` naming a session that had just
been dropped, and left a retry continuation bound; they now answer `502 connection_failed` and leave
nothing. Calls that connect together install one set of lifecycle subscriptions and answer one
`session_id`. A continuation graph that survived a restart counts as an existing relationship. A first
call to an unreachable peer is `502`, as before.

**A custom handler with a bare pattern is dispatchable.** `PeerBuilder::handler` (and the SDK builders'
`handler()`, which forward to it) registered `pattern()` verbatim, while its manifest was written at
`/{peer_id}/{pattern}` and resolution asks the registry at that qualified prefix. A bare `app/echo` was
therefore never found, and every dispatch to it was refused `501 unsupported_operation` as a
tree-only handler with no runnable body. A bare pattern and one qualified with this peer now both
register at the qualified key (`HandlerRegistry::register_at`, new). **A pattern qualified with another
peer, or absolute under no peer, now refuses `build()`**; before, it built and could never be reached.

**Hashes a peer authors or checks follow its format, not SHA-256.** On a SHA-384 home format, a
substitute-source fetch is checked under the format of the hash it was asked for (it could never
match before, so every fetch was discarded), and the `202` acknowledgement's null result is hashed
under the home format, as a parsed one is.

### Error enums

None of these enums is `#[non_exhaustive]`, so an exhaustive `match` downstream must change.

**Breaking: yes.**
- `entity_protocol::ProtocolError`: added `NoIssuanceRecord`, `RequestExpired`, `UnsupportedHashType`;
  removed `InvalidNonce`, `InvalidSignature`, `MissingSignature`, `SignerMismatch`.
- `entity_wire::WireError`: added `ClosedWrapper`, `NonCanonicalEcf`, `RootHashMismatch`,
  `UnsupportedContentHashFormat`.
- `entity_peer::PeerError`: added `ConnectionBroken`, `NoOriginatingAuthority`, `NotAdmitted`,
  `NoUnrevokedCandidate`, `Storage`.
- `entity_store::StoreError`: added `Full`. `entity_store::CasError`: added `Refused`.
- `entity_tree::TreeError`: added `Refused`.
- `entity_content::VerifyError`: added `Unreadable`. `entity_content::EnsureClosureError`: added
  `TooLarge`.
- `entity_identity::VerifyCertError`: added `Confined`.
- `entity_quorum::QuorumError`: added `ChainForked`, `NotFound`.
- `entity_type_system::CompareError`: added `Storage`.
- `entity_relay::ForwardOutcome`: added `Refused`.
- `entity_sdk::ContentRemoveOutcome`: added `Unchecked`.
- `entity_peer::IngestError`: removed `SignaturePathConflict`.
- Removed with their crates or features: `entity_durability::DurabilityLevel`, `entity_store::PersistError`.

## [0.10.0] — 2026-09-21

Development lands on `dev`; `master` carries the last release.

### Changed in ways that can break an existing caller

**Breaking: yes**, on all three counts — an exported signature moved, a published path
went away, and refusals that a peer can observe changed their `status`/`code` pair. This
section had said *Documentation* and nothing else, which was a false summary of the
tree: read it as the correction, not as a late addition.

**A published file is gone.** `conformance/vectors-v1.cbor` has been in every release
since `v0.8.0` and is **not** in this one. The corpus it carried was superseded and
de-versioned; the file that replaces it is `conformance/conformance-vectors.cbor`, and
`conformance/MANIFEST.md` carries both digests so the two are distinguishable by content
rather than by filename. **Anything pinning the old path gets a 404** — repoint it. The
new corpus is 71 vectors and is not a rename of the old 69; it is a different corpus.

**Exported items that moved.** Each needs a caller edit, not a recompile:

- `entity_capability::canonicalize` returns `String`, not `Option<String>`. The two
  reserved shapes it used to answer `None` for — a `./`- or `../`-leading path, and a bare
  `*/rest` — now canonicalize to the `NEVER_MATCH` sentinel, which matches nothing in
  either operand of `matches_pattern`. A caller that treated `None` as *reject* and
  `Some` as *admit* now admits a grant that covers no path, which is the intended
  §5.4 reading; a caller that needs the old rejection must test for the sentinel.
- `entity_relay::CODE_UNKNOWN_OPERATION` is removed. Use
  `entity_relay::CODE_UNSUPPORTED_OPERATION`. The string moved too — see the wire note
  below; this is not a pure rename.
- `entity_relay::ModeStore::put` takes two further arguments, `cost: u64` and
  `now_ms: i64`, so the store can account for live bytes against a retention window.
- `entity_signaling::webrtc::find_counterpart_offer` takes `&[Collected]` where it took
  an `IntoIterator`, plus a third argument, the caller's own peer id. It now returns the
  **newest** unanswered counterpart offer rather than the first one it finds, and skips
  offers this peer has already answered.
- `entity_peer::remote::RemoteState::remove_inbound` is removed; the eviction it wrapped
  is reached through the teardown path that owns it.

**Error enums gained variants, and neither is `#[non_exhaustive]`.** An exhaustive `match`
downstream stops compiling until the new arms are handled:

- `entity_protocol::ProtocolError` — `IncompatibleProtocol`, `InvalidRequest(&'static str)`,
  `InvalidNonce(&'static str)`, `IdentityMismatch(&'static str)`.
- `entity_wire::WireError` — `CborTag { offset }`, `IncludedKeyMismatch { key, actual }`,
  `TruncatedFrame`.

**Public structs gained public fields**, so a full struct literal no longer compiles
(`..Default::default()` is unaffected where a `Default` exists): `PeerConfig`
(`relay_store_retention_ms`, `relay_max_storage_bytes`), `Connection` (`local_protocols`),
`ForwardRequest` (`expires_at`), `AdvertiseLimits` (`max_retention_ms`), `StoredEntry`
(`cost`).

**Refusals a peer can observe changed.** These are wire-visible and a conformance
expectation pinned to the old pair will fail:

- An unimplemented relay operation answers **`501 unsupported_operation`**, not
  `400 unknown_operation`. The old code was a minted synonym in no spec code set, and the
  old status told the caller its request was malformed when the request was fine.
- A CBOR **tag** (major type 6) anywhere in a frame is refused `400 non_canonical_ecf`
  rather than being decoded. Tags are not part of ECF; this is a pre-admission refusal
  distinct from *these bytes do not decode*.
- An EXECUTE whose handler URI names a peer that is not us is refused
  `400 invalid_request`. It was previously served — our handler ran under their address.
- A pre-`hello` `authenticate` is discriminated on the frame's operation rather than on
  connection state, so it is no longer processed as a `hello` and no longer answers
  `400 handshake_failed`.
- Capability `exclude` is honoured at sites where it previously failed open, and the
  authorization subject is the first effective target rather than the raw request path.
  A grant that was accepted before may now be refused; that is the fix.
- Relay storage is bounded: entries carry a byte cost against a retention window, and a
  `put` over the ceiling is refused `507`. A payload over the frame ceiling is `413`.

**Kernel consumers should expect to edit, not just re-pin.** `PeerConfig`, `ProtocolError`
and `WireError` are all on the embedding path, so a downstream peer moving to this release
does more than bump a ref.

### Documentation

- **`AGENTS.md` split into `AGENTS.md` + `docs/agents/memory/`.** It had reached
  217,374 bytes — one file, loaded in full by every agent, holding both *how to
  work here* and every failure mode this implementation has earned. `AGENTS.md`
  is now ~17 KiB of the first thing; the 55 catalogued anti-patterns moved
  verbatim into eight topic files indexed **by symptom** in
  `docs/agents/memory/INDEX.md`. Nothing was deleted, and the scripts that
  performed the move are in `tools/` so the diff is checkable as a move.
- **`README.md`** gained a *Working on this repo* section and had two lines
  corrected that had been wrong for some time: `make check` is `lint + test +
  godot` (not `lint + test`), and the downstream-consumer example pinned a
  release tag that does not exist. The **standalone-build contract is now
  measured** rather than asserted: a clean clone with no sibling checkouts
  present runs `make test` green — 131 suites, 2,774 tests, exit 0.
- **Routing packets moved to `docs/outbox/`**, with the receiving half
  (per-counterpart watermarks) in `docs/status/TRACKER-*.md`. Internal;
  neither publishes.
- **`CANONICAL-DOCS.toml`** now declares what each documentation directory *is*,
  so the release gates stop inferring it from path names.

## [0.9.0] — 2026-08-23

_This number is this implementation's own, not the protocol's_ ([ADR-0002]:
3-field SemVer per implementation, spec level carried out-of-band). **0.9.0 and
not 0.8.1** because the changes below are breaking for a consumer — the `log`
decoder split from `fetch`, optional arrays remodelled from `Option<Vec>` to
`Vec`, the §10.3 seam returning `Result` where it returned `Option`, a new
dispatch-ceiling type in the peer's signature — and pre-1.0 SemVer puts breaking
in MINOR. **0.9.0 and not 0.8.2** because 0.8.2 is `entity-core-protocol`'s
release number and this repo never chose it. `entity-core-go` and
`entity-core-py` independently reached 0.9.0 by their own derivations; that is a
coincidence, not a fleet version.

Work since `v0.8.0` (311 commits on the development line). Curated by consequence
rather than exhaustive — `docs/STATUS.md` carries the per-packet narrative, and
every measurement quoted below is stated here in full: the validation reports it
was drawn from are internal working memory and do not publish.

**Cross-impl state at this entry.** `scripts/validate-complete.sh rust` (core-go's
release gate) — **`REAL_EXIT=0`, all six passes exit 0**, which had not previously
been true at this seat. Pass 1 **1611 · 1601P · 10W · 0F · 0S**; pass 1b **755 · 645P
· 7W · 0F** (103 profile-keyed skips, exempt by V7 §9.0); pass 2 **55/55**; pass 3
**registry_issuer 32/32** + **substitute 8/8**. Two declared exclusions
(`docs/validation/CONFORMANCE-EXCLUSIONS.md`) are *not* passes and are not counted.

### Security

- **Persisted private keys are `0600`, set at creation** — both the Ed25519 and
  Ed448 `save_to_file` arms route through one `write_private_key_file` (`O_CREAT`
  with mode, plus a permission clamp on the open fd so re-minting over an existing
  `0644` key repairs it). Previously world-readable. Release blocker B-1.
- **A tampered interior HAMT node is a forgery, not an absence** — a node whose
  bytes failed verification left `VerifyingFetchStore::get` by the same door as a
  node that was never published, so `resolve` answered `Ok(None)` ("the publisher
  never bound that key") about an origin that had just served a forgery. Reached
  every consumer of a signed root. The mismatch is now latched and checked before
  `resolve` believes a `None`.
- **The in-process sub-dispatch path ran no authorization check of any dimension**
  (§5.2 D1) — proven by enumerating every authorization symbol across the whole
  function, not by grep. Fixed with a new `DispatchCeiling::{PeerRoot,
  Handler(Option<_>)}`, because `Option<CapabilityToken>`'s `None` had to mean
  *deny* for a grantless handler and *allow* for the peer's own entry points.
- **Capability temporal terms cannot wrap on either side of the wire** (CAP-6) — an
  `expires_at` above `i64::MAX` was encoded negative, and an unrepresentable one was
  *decoded as absent*, i.e. ingested as a capability that never expires while
  core-go refused the same bytes. Mint, encode and decode are all bound now.
- **`request`-minted root tokens are clamped** to `MIN(caller_cap.expires_at, now +
  policy.ttl_ms, now + request.ttl_ms)` (§6.2 step 4), and the hypothetical probe
  that made the mint unreachable — every expiring caller got a 403 — is built with
  the clamped value.
- **The §4.3 pin-delta predicate compares raw field bytes**, never decoded structs:
  a decode-then-re-encode compare drops forward-compat keys and reads a changed pin
  list as "no change", rewriting the registry's most privileged row under
  `registry-configure` alone.
- **`compute/apply` on a builtin path rejects a carried `capability`/`resource`**
  (§2.1 Q23) at both arms, including the unrecognized-bare-name fall-through that
  reached external dispatch with them still attached.
- Registry `revoke`/`renew` verify the caller at all three layers; the §6a.6
  by-target revocation index is consistent across its read *and* write shapes;
  `--signaling-node` no longer seeds a `default` capability policy.

### Added

- **COMPUTE v3.24→v3.26** — the four collection primitives (`range`, `group-by`,
  `concat`, `assoc`), their five spec-pinned args types, the v3.25 corner rulings,
  and the contained-error boundary. C-11 Corner 1 (`map`'s output element is a
  contained position, with a carve-out keyed on the shared-resource criterion and
  on the error `code`), C-12, and D3 (`concat-args.collections` as a scalar hash).
- **REGISTRY** — v1.13 TTL cascade and ceilings, v1.19's §4.1b broad/narrow
  classifier, §4.3 `set-resolver-config`/`get-resolver-config`, the §6a.9 peer-issued
  carrier with its manual-approval path, and R-27's four pin-authority clauses.
- **SIGNALING / NETWORK / WebRTC** — the §6.1 sealed deposits, the §6.3 container
  (parametric over key type), §6.5 symmetric originate and mutual minting, §7
  rendezvous-key narrowing, §6.7.1 multi-reflector NAT probing, §6.7.2
  check-reachability, and the browser arm of the §10.3 establisher seam across the
  wasm worker boundary.
- **wasm worker stack** — control plane versioned to `PROTOCOL_VERSION` 12, WebRTC
  provisioning, per-peer install reporting, ICE gathering observability.
- **SDK** — `follow()` subtree mirroring, `FollowMode::Continuation`,
  `ContinuationSpec`, and the §10.3 seam exposed on the builders.
- **Peer/CLI** — §6.9a `--seed-policy` (the third posture between open access and
  the bare floor), `--signaling-node`, `--ws-listen`, signed-root republish on every
  tree-root change, and single-flight establishment per peer.
- **Continuation §3.10 marker collection** — a MUST-write now has a named reaper,
  swept at the top of the bind path, wired at every binder.
- `docs/validation/CONFORMANCE-EXCLUSIONS.md` — declared exclusions, each with the
  in-process satisfaction and the mutation that proves it has teeth.

### Changed

- **`log` takes `start_at`; `fetch` keeps `since`** (§4.4.2). The two operations had
  shared one decoder while `since` meant an exclusive watermark walking newer on one
  and an inclusive cursor walking older on the other — the same argument returned
  disjoint sets with no error anywhere. The decoder and the SDK builder are split.
- Optional arrays are encoded by **absence**, not `[]`, and modelled as a plain
  `Vec` rather than an `Option<Vec>`.
- `system/inbox/delivery` and `system/subscription/notification` are cut — the
  one-round MUST.
- The §4.1 registry filter is a pure function of the name, and `name_constraints`
  is §4's one matcher (both arch rulings; neither seat's original reading survived).

### Fixed

- §4.4.17 V6 exclude-pattern validation at the writer, covering `exclude_types` as
  well as `exclude`; the REGISTRY §4 dispatch grammar refuses nothing, and says so
  at the matcher.
- §4.4.18 revision merge total order at both sites; §4.6 type patterns defer to the
  §5.4 matcher.
- Hash-width assumptions swept per SPECIFICATION-FORMAT §8.4.5 — the content-URL
  builders were already right but one guarding test was a tautology; two genuine
  fixed-width pins (`revision::is_prefix_config_path`, `store::opfs` framing) were
  write-shape/read-shape asymmetries inside a single file.
- The v1.22 §4.3 fail-closed bundler no longer 502s reentrant
  `system/validate/dispatch-outbound` — it reads in-band authority for transport
  assembly while still refusing an unresolvable granter.
- The §A1 eviction no longer kills the loop that owes the §5.4 escalation.
- `canonicalize` resolves `entity://` to the address it names.
- Four v3.24 args-type descriptors were answerable but unadvertised — the third
  registration site.
- **`system/substitute/http` is registered on the peer** (EXTENSION-SUBSTITUTE §6/§7)
  — it was built, tested and reachable from nothing, which is why the release gate
  scored it as an unexercised surface. Registering it exposed four conformance
  defects, all now fixed: §2.3's `entry` was encoded as a CBOR `bstr` where go and py
  carry the source entity as a **value** (our encoder and decoder were wrong
  together, so the round-trip was green throughout); the §7 plaintext refusal
  answered 400 rather than **403**; and §2.2's `content_url_prefix` — REQUIRED, with
  the spec naming optional-with-derivation non-conformant — was derived from
  `tree_url_prefix`, in both the absent and the empty-string forms.

### Known gaps

- The §3 substitute chain-consult orchestrator (`ChainConsultHook`) is not registered
  as a `MissResolver` on any peer. This does not affect wire conformance — Ruling 4
  makes `claimed_source_peer_id` local dispatcher context, so the §3 chain is
  undrivable over the wire in all three implementations by design — but the
  `TV-SS-*` vectors remain satisfied in-process only. Declared in
  `docs/validation/CONFORMANCE-EXCLUSIONS.md`.
- COMPUTE §5.2 has no request field for evaluation **depth**, so a depth-declaring
  conformance vector has no wire representation at any seat. Logged in
  `docs/SPEC-AMBIGUITIES.md` and routed upstream.
- Remaining items tracked in `docs/BACKLOG.md`; spec under-specifications in
  `docs/SPEC-AMBIGUITIES.md`.

## [0.8.0] - 2026-06-21

- Initial public research-preview release.

[ADR-0012]: https://github.com/entity-church/entity-core-rust/blob/master/docs/adr/
</content>

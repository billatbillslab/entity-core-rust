@AGENTS-STANDARD.md

# entity-core-rust

**`AGENTS-STANDARD.md` is imported above and is always loaded with this file** — it
holds the ecosystem-wide conventions and wins on those; this file wins on
entity-core-rust specifics. `METHODOLOGY.md` sits beside them, carried but **not**
loaded: open it by trigger (below). `CLAUDE.md` is a shim to this file and nothing
else.

⚠ **The overlay now carries the routing and watermark rules**, so the local copies of those
came out on 2026-10-10 — only the rust-specific halves remain below. **Do not
re-sync the overlay file unilaterally**: it is byte-identical fleet-wide and owned at the
release boundary.
A repo **MAY** edit it locally when it judges a change justified — the next publish
reconciles, adopting the edit for everyone or dropping it with a reason — but that is a
deliberate act, not tidying.

## Overview

Rust implementation of Entity Core Protocol v7.9 — a clean rewrite replacing
`entity-core-rs`. This repo **implements** the spec; it does not design protocol.
Three deployment roles from one codebase: data toolkit, embedded peer, standalone
server. The crate DAG and design rationale live in `docs/ARCHITECTURE.md`; WASM
compatibility and the worker stack live in `docs/ARCHITECTURE-WASM-AND-TRANSPORT.md`
— this file does not repeat them.

## Our public surface — what "breaking" is measured against

**In:** every item reachable from a workspace crate's root (`pub` through a `pub mod` or a
`pub use`) — its signature, its variants, its public fields, its documented behaviour; the
**wire contract** we implement (frame shapes, ECF encoding, and the `status`/`code` pair a
given refusal carries, because a peer reads those and a sibling implementation is tested
against them); the `cmd/*` binaries' flags, exit codes and `--json` lines where those are
cross-impl agreements; and **the repo-relative paths of the artifacts we publish**, the
conformance corpus among them.

**Out:** module layout beneath a crate root, `#[doc(hidden)]` items, anything not `pub`,
test fixtures and vectors we consume rather than ship, `docs/status/` and the routing
corpus, and the `bindings/wasm-worker-*` internals (wasm32-only, no native consumer).

⚠ **Artifact paths are surface, and that is the non-obvious half.** A consumer that pins
`conformance/<file>` has no symbol to compile against and no deprecation to read — it gets
a 404. So **de-versioning or moving a published file is a breaking change**, is recorded in
`.release-removals`, and is named in the changelog's breaking verdict. The bump does not
care that no `pub fn` moved.

⚠ **Our error enums are not `#[non_exhaustive]`.** `ProtocolError` and `WireError` are
matched exhaustively downstream, so **adding a variant is breaking** — it is not an
additive change, and it does not become one by being a bug fix.

## Committing & pushing — standing authorization

**Commit and push finished work without asking.** When a change is complete and the
gate is green (`make test` / `make clippy` / `make fmt`, plus `make wasm` when it
applies), `git commit -s` it and `git push origin <branch>` — do not stop to ask
whether to commit or push, and do not end a turn leaving finished work uncommitted.
Sibling repos pin our commits; an uncommitted tree is an unciteable one.

The golden rules still bind: **never force-push**, never rewrite shared history, and
never push to the `codeberg` mirror (append-only, ADR-0014) — `origin` is the push
target. Ask only when a push would be non-fast-forward, or when the work is genuinely
unfinished.

## Our addressable name, and where packets go

**This repo's addressable name is `entity-core-rust`** — its directory name. That is what
other seats write in a `To:`/`cc:` line and what we answer to; stated because two seats
have inferred a third repo's name differently.

**`AGENTS-STANDARD.md` now carries the rest of the routing rules** — `docs/outbox/` and its
archive, the addressee block and its required fields, `To:` naming repositories, the
per-counterpart tracker, the watermark and its three honesty rules (fetch first, go by the
filename's date, **record the letter**, write down *could not look*), and the row owed for
packets we decline. **Read them there; they are not repeated here.** What is ours:

- ⛔ **Naming recipients in the TITLE LINE parses as `unaddressed`**, and arch's
  `spec inbound` then files the packet as **UNKNOWN rather than "not ours"** — our four
  `.26` asks reached the architecture seat only because `entity-core-go` relayed them. The
  addressee block goes **before** the prose title does any addressing.
- ⛔ **When you CHANGE a scanning rule, re-take every reading made under the old one, in
  the same session.** Fixing the rule does not fix the lines already written: a date-only
  watermark left standing on three trackers the day after the letter rule landed hid a py
  packet addressed `To:` us for a day. The dangerous residue is a **confident negative
  claim in prose** — *"a real empty scan rather than a checkout that was not refreshed"* —
  which is what stops the next session looking.
  `grep -l 'Last read' docs/status/TRACKER-*.md` is a closed list.

## How we work here — tier **CORE**

This repo runs the entity-OS methodology at the **Core** tier — the framework is
`METHODOLOGY.md` (injected, identical everywhere; read it once). Conformance gates the wire
here. It does **not** catch process drift, stale build-state claims, unaccounted accumulation,
or a discipline quietly eaten by a competing legitimate pressure. Those need the ratchet.

What binds today:

- **Universal disciplines D1–D12** (`METHODOLOGY.md` §4) — apply as written; nothing to re-derive.
- **The review questions** (§6) — run on every diff.
- **The Audit Doctrine A0–A12** (§7.2) — open it for *"Y is broken"* or *"something feels
  wrong,"* including when the thing that feels wrong is our own process. **A1 is the prime:
  trace a value before you theorize.** The Foundation Audit Doctrine (§7.3) when opening a new
  surface to design against.
- **The ratchet** — every audit ends by syncing what it taught into this file, same session.
  **If it didn't land here, it didn't land.**
- **The promotion ladder** (§3) — bit us once → an anti-pattern entry; a second time in a
  different shape → a ratified discipline. Candidates are applied, not yet claimed to generalize.
  **A discipline with no enforcement point is theater** — name the grep, the lint rule, or the
  gate test.

**Owed:** a standing `DISCIPLINE-*` doc assembling this repo's own rules with an anti-pattern
catalog, each entry grounded by a source commit. The near-term native candidates are the ones
this stack actually forces — ownership/`Drop` accounting across the extension boundary, and the
cargo-feature-gating hazard where a `#[cfg(feature)]`-gated handler reads as an absent substrate
surface and tempts a reinvention (the `local-files` reinvention is the worked instance of that
class ecosystem-wide).

## Memory — where the rest of what we know lives

This file answers *how do I work here today*. **`docs/agents/memory/` answers *what
will bite me when I hit it*** — start at
[`docs/agents/memory/INDEX.md`](docs/agents/memory/INDEX.md), which indexes the
entries **by symptom**, because that is what a reader arrives with.

| home | answers | lifecycle |
|---|---|---|
| `AGENTS.md` | how do I work here today? | living, **bounded** (≤ 30 KiB), edited in place |
| `docs/agents/memory/` | what would I otherwise rediscover the hard way? | living, **indexed** |
| `docs/status/` | where are we this week? | dated, written once, ages out |

**One question decides where a finding goes:** *would a competent newcomer need this
**before** their first change, or only when they hit the thing it describes?* The
second one is memory, not this file.

⭐ **And an entry that could become a check SHOULD become one — and is then deleted
from memory.** Memory is where a finding waits *while it is still only prose*; it is
not where findings retire. The ratchet still binds: every audit ends by syncing what
it taught into this file **or** into a memory file, same session. **If it didn't
land, it didn't land.**

## Setup / environment

- **Cargo workspace.** Build via `make` over podman (host needs only `make` + podman);
  see `Makefile` for the verb set — `make test` / `make clippy` / `make fmt` / `make godot` /
  `make wasm`.
- **Edition / MSRV:** edition 2021; toolchain pinned to **1.94.1** via `rust-toolchain.toml`
  (ships `clippy`, `rustfmt`, and the `wasm32-unknown-unknown` target).
- Cross-compile target for browser builds: `wasm32-unknown-unknown`.
- Idioms: `tokio` (async, base `features = ["sync"]`), `ciborium` (CBOR),
  `thiserror` (per-crate typed errors), `async-trait`. Godot binding: `gdext 0.4`;
  FFI: `cdylib` + `cbindgen`.

## Build & test

```bash
make test                      # full suite over default-members (see below)
make clippy                    # lint
make fmt                       # format
cargo test -p entity-core      # single crate (use -p <crate> for any other)
make godot                     # bindings/godot lane — NOT in default-members (see below)
make wasm                      # wasm32 CI build (see below)
make features                  # 27-configuration cfg matrix — see below
make check                     # lint + test + godot
```

**The gate is four commands, not three: `make test` · `make lint` · `make godot`
· `make wasm`** (`make check` = the first three; `make features` on top whenever a change
adds or moves a `cfg` guard). Two of them exist because two members are deliberately out
of `default-members`, and each of those exclusions names its lane at the exclusion.

**Where the gate does not reach is written down, not remembered**:
`docs/agents/memory/BUILD-AND-RUST.md` carries the cfg matrix (a `#[cfg(feature)]`
symbol can remove a security guard, and `make features` never compiles the *tests*)
and the package set (`default-members` **is** the coverage boundary — an excluded
member owes a comment naming the lane that covers it). Read it before you add a
`cfg` guard, a crate, or a `make` verb.

If the podman build fails with `could not parse/generate dep info … Permission
denied (os error 13)`, that is an SELinux MCS relabel race against the shared
`~/.cache/cargo-target-entity-core-rust` volume (`:Z` on a concurrently-used
mount), not a code error. Re-run; it is not a signal about the diff.

WASM CI build excludes `websocket` (tokio-tungstenite doesn't compile for wasm32):

```bash
cargo build --target wasm32-unknown-unknown -p entity-peer --no-default-features \
  --features "inbox,continuation,subscription,clock,revision,query,history,compute,handlers,identity,role,registry,discovery,type-system,content,signaling,network"
```

Add `-p entity-wasm-worker-host -p entity-wasm-worker-proxy -p entity-wasm-worker-protocol`
when touching the worker crates. `attestation`/`quorum` are transitive via `identity`
(list only when testing without identity). `local-files` MAY be enabled on wasm32 but is
conventionally left out for clarity. Check WASM only for changes to async/await, time,
networking, or spawn.

⚠ **`signaling` and `network` are IN the wasm lane and their TCP wiring is not** —
`punch_establisher`, `srflx` and `reuseport` stay `not(target_arch = "wasm32")`, and a
browser's traversal comes from a WebRTC `LiveEstablish` at the §10.3 seam. **Don't "fix"
those gates by making the TCP path compile on wasm32**; §13 of
`docs/ARCHITECTURE-WASM-AND-TRANSPORT.md` says what each half carries.

## Code style

- **Spec-first, minimal-diff.** Every decision traces to a spec section; read the passage
  before coding. No opportunistic refactors; closeout-tier tasks ship ~the proposed LOC.
- Errors: `thiserror` enums per crate, no string errors. Wire: **CBOR only** (no JSON).
  Concurrency: `tokio` + `Arc<RwLock<>>`.
- **WASM handler impls** use cfg-gated `async_trait`; use `web_time` not `std::time`. See
  `docs/ARCHITECTURE-WASM-AND-TRANSPORT.md` for the exact pattern and the worker-boundary rules.
- **Hot paths, concurrency, and shared state** have their own rules and they are
  enforcement-bearing, not advice: `docs/agents/memory/CONCURRENCY-AND-STATE.md`
  (`SyncTreeHook` config caching, read-modify-write under a cascade, a MUST-write
  owing a collector).
- **Before writing an authorization check, a test you intend to cite as evidence, or
  a reply to a routed item**, open the matching memory file — the failure modes there
  are ours, measured, with the grep and the gate test named:
  `AUTHORIZATION-AND-CAPABILITY.md` · `TESTING-AND-EVIDENCE.md` ·
  `CONFORMANCE-GATES.md` · `SPEC-RULINGS-AND-ROUTING.md` · `WIRE-AND-ENCODING.md` ·
  `PATHS-AND-VALIDATION.md`.

## Project structure

The strict crate DAG (a crate may import only crates above it; never introduce cycles)
is documented in `docs/ARCHITECTURE.md`. Two invariants that govern where changes may
land: only four extension-to-extension substrate edges are permitted (`quorum→attestation`,
`role→attestation`, `identity→attestation+quorum`, `relay→route`) — no others; and entity
storage (bootstrap, handler emit, tree put) goes through the single `emit()` path, never a
direct `store.put()`. Other key facts:

- `entity-core` is the facade crate re-exporting `core/*` as namespaced modules.
- ⛔ `core/session` is §4.0's `ecs` channel: a **leaf with no `entity-*` dep** (bytes in,
  bytes out, no I/O) — never add one. Its only instrument is keystone's known-answer set;
  `make` cannot see a byte of it. `CONFORMANCE-GATES.md`.
- `bindings/wasm-worker-*` crates are **wasm32-only** (`#![cfg(target_arch = "wasm32")]`).
- Naming: the L3 frontend team is **"Dom"**, not "EGUI".

## Boundaries — do NOT modify

- **No protocol design.** No new primitives, wire messages, or handler operations not in the
  spec; no pluggable validator registries / new hook types / new context fields to paper over
  a gap. Log ambiguities to `docs/SPEC-AMBIGUITIES.md` (exact passage + ambiguity + interim
  choice) and route upstream — don't invent a mechanism.
- `../entity-core-rs/` (old Rust impl) — **reference only**; do not replicate its patterns.
  `../entity-core-go/` and `../entity-core-py/` — interop context only; do not copy structure.
- **wasm-worker-\* crates must not affect native bindings.** Godot/FFI/CLI stay unaffected by
  worker changes (the crates are wasm32-only at lib root).
- **Private keys** belong only in the per-peer keystore (PEM on disk / OPFS / app config) or
  in a live in-memory `Keypair`. Never into bundles/exports/"portable" structs, capability or
  delegation chains, wire messages, logs, or anything `Serialize`/`Debug`-derived. When
  porting a Go field, confirm the Rust shape actually needs it (Bundle v1 shipped a vestigial
  `keypair_pem` — Go's ceremony-rerun shape needed it, Rust's entity-shape didn't).

## Protocol / interop invariants agents get wrong

Cross-impl wire fidelity. Same-side round-trip tests pass with the **wrong** shape too
(encoder + decoder agree); only a cross-impl validator catches these.

⭐ **The outside measurement exists, it runs against US, and it is the gate for a
wire-shape change: `../entity-core-go/scripts/validate-complete.sh rust`.** It builds this
repo's image (`make build` first) and drives go's full check set at a live rust peer —
~1754 checks over nine passes, **every pass exiting 0**, of which 5 and 6 are go-only (so
quote *seven of nine*). ⚠ **Reach for `validate-peer -addr <a> -category <c>` plus
`peer-manager logs <name>` FIRST** — 12 ms and a per-arm diagnostic, against 70 s and a
held port. Our four `make` verbs are all same-side and cannot see any of it. Run it for any
frame shape, refusal code, handshake member or admission rule, and quote the pass line.

- ⚠ **The harness binds FIXED ports host-wide, so two seats cannot run it at once, and the
  collision presents as a peer defect rather than as contention** — we blocked py for an
  afternoon without knowing. **Say so on the relevant tracker id before a long run.**
- ⚠ **A green run is not a green cohort.** It is go's check set; a member no vector covers
  is invisible to it — which is how `hello.timestamp` went missing.
  `docs/agents/memory/CONFORMANCE-GATES.md`.

⛔ **A REQUIRED wire member is a non-`Option` field, and the type is the enforcement
point.** `hello.timestamp` was `Option<u64>`; all six constructions set it to `None`, the
key never reached the wire, and **every core-rust peer was refused by every go peer at
`hello`** until `0.8.3.22`. ⚠ **The cohort could not see it**: our responder did not enforce
the member either, so rust↔rust passed both ways — *cohort-consistent, not independent
convergence* ([ADR-0012]). An `Option` on a required member makes the omission both
representable and invisible; a bare field makes the compiler the gate. When a spec
revision adds a required member, change the **type**, not the call sites.

⛔ **A value the spec PINS to a constant format must not be reached through a
configurable default** — `0.8.3.24`. Three are pinned: the `system/peer` identity entity
(§4.5a item 1a), the **responder's first frame** and **`authenticate`** (§4.5a items 1a/1b,
`0.8.3.26`). `Entity::new` reads the process home, so a peer started `--hash-type sha384` was
**refused at §4.7 step 4 by every conformant responder, its own included**; use
`new_with_format(.., HASH_ALGORITHM_SHA256)`. ⚠ **A claim that holds by coincidence of a
default reads exactly like one that holds by construction.** Gate: `hello_floor_authoring.rs`,
which *sets* the home format rather than trusting it; the cohort-blindness story is in
`docs/agents/memory/TESTING-AND-EVIDENCE.md`.

- **Byte fidelity:** entity `data` must be preserved as-is — never decode+re-encode.
- **ECF is deterministic:** sorted keys, minimal integers, definite lengths (RFC 8949 §4.2).
- **Hash input is only `{type, data}`** — never the `content_hash` itself.
- **A routed pointer is a starting point, not the boundary — derive the boundary from
  the normative sentence, then sweep it.** *(Ratified.)* The worked instances — sibling
  sites, arms, directions, derivations, producers, index halves, fields, trait methods,
  rulings in one fold, inputs at one call site — are in
  `docs/agents/memory/SPEC-RULINGS-AND-ROUTING.md`, along with our deliberate,
  filed departure from §4.1's pseudocode ordering. **Read it before implementing a
  routed item**; closing the item at the pointer leaves the defect in the tree.
⛔ **§1.5 asks TWO questions and `KeyType` answers only one of them.** *"Is this a
peer-id"* — grant readability, a `peers` value, a policy `peer_pattern`, a path's first
segment — is a function of §1.5's **tables and the value, never of the algorithms the
evaluating peer implements** (§5.2: *"two peers MUST decide one grant's readability
identically"*): use `key_type_is_allocated` / `has_declared_form` / `in_declared_form`.
*"Must I verify this identity"* — a `peer_id` at `hello` or `authenticate` — is local
support, `classify_form`, and refusing an allocated code we do not implement is conformant
**there and nowhere else**. Reading the second for the first made a signed grant naming a
canonical ML-DSA-65 id (`0x03`, Allocated) **void here and honoured at go and py**. The
five call sites, the three predicates and the `0xF0`–`0xFD` / `0x04`–`0x0A` controls:
`WIRE-AND-ENCODING.md`; gate
`is_canonical_peer_id_reads_the_tables_not_what_this_peer_implements`.

⛔ **Markers are the SOLE revocation authority, and an unbind is not a revocation**
(S-7, post-`0.8.3.25`). `is_revoked` checks **every link's** marker and reads no storage
path at all, so **every operation that revokes owes a marker write** — `revoke`, ROLE's
unassign/exclude/re-derive, IDENTITY's cascade; all four of ours revoked by unbinding
alone, and the walk without markers would have revoked nothing with **every role test
still green**. `revoked_by` is **required** (rev 8 R-h) and a peer's own sweep names
**this peer**. Helper: `entity_handler::write_revocation_marker`; gate
`every_role_revocation_path_writes_a_marker_not_only_an_unbind`. **Grep before you touch a
revocation path: an unbind with no marker write.** The four reserved subtrees
(`capability/revocations`, `capability/withdrawals`, `peer/revocations`,
`peer/successions`) are grow-only at the location index, in both layers
`path_is_storable` uses; a signature slot is **not** (S-10's reclaim is a legitimate
overwrite) and is enforced in the tree handler, which has the store.

⛔ **A signature reaches its invariant pointer through ONE function** —
`entity_handler::bind_verified_signature` (S-10 §3.5: bind only after it verifies, reclaim
a slot holding one that does not, **never displace a verified binding**). Seven writers go
through it; `signature_bind_sites.rs` is the gate. ⚠ **Routing the writers was not enough
— `tree:put` straight at the slot was a sixth way in**, and go's row measured the junk
displacing the verified signature *after* the choke point and its nine tests were green.
Nothing unbinds a signature anywhere: *a signature is not authority (markers are), and an
orphaned signature is harmless.*

⛔ **A RECORD IS BOUND ONLY WHEN ITS LIFETIME IS KNOWN HERE, AND OTHERWISE THE REVOKE IS
REFUSED** — S-7 rev 10; the quota, `charged_to`, the `429` and *chosen* are withdrawn.
`revoke` measures the **target's** chain for case (a) and (b) alike
(`chain_verifies_rooted_here`); otherwise **`404 target_unresolved`**, nothing recorded,
and `revoke-result` is `{path, record}` with both required. ⚠ **The rev-9 marker cache is
gone: a bounded store of records that may still matter is fail-open, and promoting one on
next use narrows the window without closing it** — so the durable marker subtree is again
the whole of `is_revoked`'s authority. **Authority a STRANGER can obtain expires; a key a
policy entry NAMES takes that entry's `ttl_ms`, and none if it sets none** — rev 9's
blanket MUST expired the operator's own remote authority, and with it every durable remote
installation (CONTINUATION §4.2, COMPUTE §7.2, ROLE §5.1/§5.3), each failing later, closed,
naming something else. The §6.5 (b) reciprocal mint **is** a handshake mint, and a reused
token must carry the lifetime policy gives *now*. **Carrying persists nothing, for every
caller**; an operation that binds an entity binds the signatures carried over it
(`core/tree`'s put). Gates: `rev10_scoped_expiry_and_seam_root.rs`,
`rev9_lifetime_and_carriage.rs`, `record_lifetime` rows in `extensions/capability`. ⚠ **A mint stamps by
`F` (`entity_capability::wall_clock_ms`), never the raw wall clock** — invisible until a
seam moves `F`, then a renewal re-issues an already-expired token. ⚠ **A rule that stops
PERSISTING something breaks every reader that resolved it from the store, each failing
closed while naming something else**: R-1 took out 23 `registry_issuer` rows through the
*tree* handler, and **py's noun for that class is `capability`** — a site that frames a
presented capability's granter is the same class and the only one that fails *open*
(gate `frame_never_defaults_to_the_verifier.rs`). Read
`docs/agents/memory/AUTHORIZATION-AND-CAPABILITY.md` before narrowing what any path
persists.

⛔ **A `system/validate/` SEAM IS REACHED ONLY ON AN AUTHORITY WHOSE ROOT NAMES IT** (§7 rev
10; *chosen* is withdrawn, so the gate makes no tree read). A **wildcard does not count** —
the gate runs open-access peers, whose floor is `*` — and neither does a child's name, since
§5.6 lets a holder of a `*` token name itself into anything its parent covers. ⚠ **It is
THREE surfaces, because the rule is about roots and this peer MINTS them**: dispatch at wire
entry (the caller's chain); **every root we mint** — `grants_for_minted_root`, which keeps a
seam name only when an exact-match policy entry names **both** parties (`request`, role
derive, the identity controller cap, whose grants are a params field); and **a handler's
sub-dispatch**, whose authority is the executing grant's root, where a default-scope
handler's `*` reached a seam with `200` on a caller-chosen URI. Gates: `seam_chain_gate.rs`,
`rev10_scoped_expiry_and_seam_root.rs`, `rev10_seam_sub_dispatch.rs`, and
`root_mint_sites.rs`, which **fails the build on a new `CapabilityToken` construction until
somebody classifies it**. `A-R10-1` is unruled; expect it to move.

⛔ **A NARROWED VALUE THAT GUARDS THE CHECK WHILE THE UNNARROWED ONE REACHES THE WRITE is
the defect, in any clause.** `request` fed the seam strip to its attenuation probe and
minted `req.grants`: seam-**only** refused (every entry dropped, so the `is_empty()` arm
fired) and **mixed** was signed with the seam intact. An all-or-nothing row cannot see it —
`is_empty()` is a different predicate from *this is what we signed*. **Assert on the bytes
the peer signed, not on the status**; go's row read the minted root's includes and ours did
not.

⛔ **An "unconstrained" axis has a SPELLING, and `*` and absent are not it.** In
`advertised_served_scope`, `resources: ["*"]` canonicalizes to `/{this peer}/*` and
`peers: None` means *no cross-peer authority* — so the §3 filter **silently dropped** every
operator entry naming a foreign-namespace resource or expressing dimension 4, go's four
rev-10 seam entries among them, which under the rule above is a token naming no seam and a
whole category red for a reason nobody would look for. Use `/*/*` and an explicit `*`.
Gate: `the_advertisements_unconstrained_axes_keep_a_foreign_namespace_seam_entry`.

⛔ **If you add a `grant.constraints` read, declare the key in the same edit** (S-13). An
undeclared key makes that grant entry unreadable **for that handler** — skipped, next
entry tried — so the symptom is a **403 on a capability that looks correct**. Declare on
the `Handler` trait's `constraint_keys()` *and* on the stored manifest (⚠ **a compiled
built-in has none**, which reddened four `query.deleg_*` rows on grants that were
entirely right); the dispatcher unions them. **Rev 6: fail-closed reaches INSIDE a
structured value**, and only the handler knows the shape, so it is
`Handler::constraint_value_understood`, never a dispatcher table. Today's keys and the
worked cases: `docs/agents/memory/AUTHORIZATION-AND-CAPABILITY.md`.

- **Every `code` we emit owes a definition in a specification** (§3.3's Default-code force,
  `0.8.2.7`), gated by `core/handler/tests/status_code_vocabulary.rs`, which freezes the 179
  spellings this tree emits. Prefer a *defined* more-specific code over §3.3's default
  (`path_exists`, not `conflict`, for a path already bound). ⚠ **`502` is in no §3.3 row**, so
  nothing emitted there can be conformant — routed. A code-hygiene grep MUST follow the
  `CODE_*` constant hop; a literal-only search reports clean on a tree that emits through one.

- **`system/hash` is always a 33-byte CBOR bstr** (`algorithm || digest`, 0x00 + 32-byte
  digest) — as a single field, array element, or map key. NOT a flat `{format_code, digest}`
  record and NOT a CBOR map. (§4.5 bstr-extension overrides §2.8's named-type→record rule.)
- **Typed-struct fields are bare CBOR maps**, not entity wrappers. Only fields typed
  `core/entity` (`result`, `params`) get the `{type, data, content_hash}` wrapper; fields
  typed as a specific struct (`deliver_to`, `bounds`, `durability`/`durability_request`) are
  bare maps. Reference: `core/peer/src/durability.rs::to_cbor` (encoder),
  `connection.rs::extract_deliver_to` (parser).
- **Optional fields SHOULD be absent** (key not present), not null (null is valid). For an
  optional *array*, absent and empty are the same fact, so **absent is the encoding** — emit
  no key rather than `[]`, decode absent to an empty collection, and model it as a plain
  `Vec` (an `Option<Vec>` invents a third state the wire cannot carry). Reference:
  `advertisement_to_entity` (`extensions/signaling/src/data.rs`), gated by
  `a_node_serving_no_reflection_omits_the_key_entirely`.
⛔ **THE RESPONDER SPEAKS FIRST, THERE IS NO NONCE, AND NOTHING CROSSES IN THE CLEAR**
(§4.0–§4.7, `0.8.3.26`). `process_hello` is **deleted** — a responder sends a `hello`, it never
receives one — so §4.6 step 0 and §4.7's refusal order run on **`authenticate`**, and
`invalid_nonce` / `connection_sequence_error` are **MUST-NOT-emit**. `session_link.rs` is where
`core/session` gets its only socket. ⚠ **Moving a check does not move its coverage: three defects
here were reachable only after the move**, each sound by the *old ordering* alone. **Re-take a
moved check's rows; do not port them.** `docs/agents/memory/WIRE-AND-ENCODING.md`.
- **A handler-level path check is §6.8 ROW 1 or ROW 2, and the CALL SITE decides
  which — never a shared helper, never the dispatcher.** Row 1 (the access serves a
  principal) is `ctx.check_caller_path(..)`: the principal's capability **and** the
  handler's serve bound, both. Row 2 (the handler's own behalf) is
  `ctx.check_own_behalf_path(..)`. A peer-root dispatch takes **no** check. ⚠
  **`ctx.principal_capability` is row 1's authority and `ctx.caller_capability` is
  attribution** — equal only on an inbound wire dispatch, never inherited, and reading
  the propagated one as an authority is the defect §6.8 prevents. An access that merely
  asks *is this caller entitled to ask* is not row 1 however path-shaped its argument.
  Truth table, the four entitlement sites, the mutations and the fixture rules:
  `docs/agents/memory/AUTHORIZATION-AND-CAPABILITY.md`.
- **The two 403 codes are split by WHOSE authority failed** (0.8.3.13; §6.6 item 2):
  `permission_denied` is **the handler's own grant** missing or failing §6.8 validation —
  and a handler with no valid grant is **not dispatched**; `capability_denied` is the
  caller's. Never use the first for a caller-side refusal. A resolved handler with **no
  runnable body** is `501`, after both checks, never `404`.
- **Signature signer field = `system/hash`** (content hash of the identity entity), not a
  `peer_id` string.
- **Capability `delegation_caveats` = flat struct**, not an array of objects.
- **Worker peer-scoping:** every peer-targeted `Request` variant MUST carry an explicit
  `peer_id: String` — never let "defaults to primary" be silent (see the v6 Subscribe fix).
  New fields on existing variants use `#[serde(default)]`; bump `PROTOCOL_VERSION` on any
  wire-shape change.

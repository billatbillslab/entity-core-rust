@AGENTS-STANDARD.md

# entity-core-rust

**`AGENTS-STANDARD.md` is imported above and is always loaded with this file** — it holds the
ecosystem-wide conventions and wins on those; this file wins on entity-core-rust specifics.
`METHODOLOGY.md` sits beside them, carried but **not** loaded: open it by trigger (below).
`CLAUDE.md` is a shim to this file and nothing else.

⚠ **The overlay carries the routing and watermark rules**, so only the rust-specific halves
remain below. **Do not re-sync the overlay unilaterally**: it is byte-identical fleet-wide and
owned at the release boundary. A repo **MAY** edit it locally when it judges a change justified
— the next publish reconciles — but that is a deliberate act, not tidying.

## Overview

Rust implementation of Entity Core Protocol v7.9, replacing `entity-core-rs`. This repo
**implements** the spec; it does not design protocol. Three deployment roles from one codebase:
data toolkit, embedded peer, standalone server. The crate DAG and rationale are in
`docs/ARCHITECTURE.md`; WASM and the worker stack in
`docs/ARCHITECTURE-WASM-AND-TRANSPORT.md` — not repeated here.

## Our public surface — what "breaking" is measured against

**In:** every item reachable from a workspace crate's root (`pub` through a `pub mod` or
`pub use`) — signature, variants, public fields, documented behaviour; the **wire contract** we
implement (frame shapes, ECF encoding, **the published type descriptors**, and the
`status`/`code` pair a refusal carries, because a sibling is tested against them); `cmd/*`
flags, exit codes and `--json` lines where those are cross-impl agreements; and **the
repo-relative paths of the artifacts we publish**.

**Out:** module layout beneath a crate root, `#[doc(hidden)]`, anything not `pub`, fixtures and
vectors we consume rather than ship, `docs/status/` and the routing corpus, and the
`bindings/wasm-worker-*` internals (wasm32-only, no native consumer).

⚠ **Artifact paths are surface, and that is the non-obvious half.** A consumer that pins
`conformance/<file>` has no symbol to compile against and no deprecation to read — it gets a
404. So **de-versioning or moving a published file is a breaking change**, recorded in
`.release-removals` and named in the changelog's breaking verdict, however little `pub` moved.

⚠ **Our error enums are not `#[non_exhaustive]`.** `ProtocolError` and `WireError` are matched
exhaustively downstream, so **adding OR renaming a variant is breaking** — not additive, and it
does not become additive by being a bug fix (`RequestExpired`; then `WireError::ClosedWrapper` +
`UnsupportedContentHashFormat` and `ResponseRejection::IdOnly`→`NoName`). **A refusal whose CODE
differs earns a variant** — the code selects the sender's remedy, so folding two dispositions
into one stringly error is a defect, not tidiness (it hid one for us: see `hash_from_wire`).

## Committing & pushing — standing authorization

**Commit and push finished work without asking.** When a change is complete and the gate is
green, `git commit -s` it and `git push origin <branch>` — do not stop to ask, and do not end a
turn leaving finished work uncommitted. Sibling repos pin our commits; an uncommitted tree is
an unciteable one.

The golden rules still bind: **never force-push**, never rewrite shared history, never push to
the `codeberg` mirror (append-only, ADR-0014). Ask only when a push would be non-fast-forward,
or when the work is genuinely unfinished.

## Our addressable name, and where packets go

**This repo's addressable name is `entity-core-rust`** — its directory name. That is what other
seats write in a `To:`/`cc:` line and what we answer to; stated because two seats have inferred a
third repo's name differently.

**`AGENTS-STANDARD.md` carries the rest of the routing rules** — `docs/outbox/` and its
archive, the addressee block, `To:` naming repositories, the per-counterpart tracker, the
watermark and its honesty rules (fetch first, go by the filename's date, **record the letter**,
write down *could not look*), and the row owed for packets we decline. **Read them there.**
⭐ **The watermark is not insurance, it is a control that fires:** reading **arch** directly
caught a ruling that withdrew a reading we had shipped ninety minutes earlier (F117), and next
day caught the *warrant* a faithful relay had summarised away. ⚠ **Arch addresses go, and we are
`cc:` at best.** ⚠ **But the relay is a second reading, not a lossy copy — it has been the better
source** (go stated a rule's reason correctly where arch's own text had it false, F122). **Read
both.** ⛔ **And re-scan before the BUILD and again before the REPORT**: a once-per-session
watermark is structurally one session behind a counterpart cutting several packets a day, which is
what five consecutive scans of go's outbox have measured. What is ours:

- ⛔ **Naming recipients in the TITLE LINE parses as `unaddressed`**, and arch's `spec inbound`
  then files the packet as **UNKNOWN rather than "not ours"** — our four `.26` asks reached the
  architecture seat only because `entity-core-go` relayed them. The addressee block goes
  **before** the prose title does any addressing.
- ⛔ **When you CHANGE a scanning rule, re-take every reading made under the old one, in the same
  session.** Fixing the rule does not fix the lines already written: a date-only watermark left
  standing on three trackers the day after the letter rule landed hid a py packet addressed `To:`
  us for a day. The dangerous residue is a **confident negative claim in prose** — *"a real empty
  scan rather than a checkout that was not refreshed"* — which is what stops the next session
  looking. `grep -l 'Last read' docs/status/TRACKER-*.md` is a closed list.

## How we work here — tier **CORE**

This repo runs the entity-OS methodology at the **Core** tier — the framework is
`METHODOLOGY.md` (injected, identical everywhere; read it once). Conformance gates the wire here.
It does **not** catch process drift, stale build-state claims, unaccounted accumulation, or a
discipline quietly eaten by a competing legitimate pressure. Those need the ratchet.

What binds today:

- **Universal disciplines D1–D12** (`METHODOLOGY.md` §4) — as written.
- **The review questions** (§6) — on every diff.
- **The Audit Doctrine A0–A12** (§7.2) for *"Y is broken"* or *"something feels wrong"*,
  including when the thing that feels wrong is our own process. **A1 is the prime: trace a
  value before you theorize.** §7.3 when opening a new surface to design against.
- **The ratchet** — every audit ends by syncing what it taught into this file, same session.
  **If it didn't land here, it didn't land.**
- **The promotion ladder** (§3) — bit us once → an anti-pattern entry; a second time in a
  different shape → a ratified discipline. **A discipline with no enforcement point is
  theater** — name the grep, the lint rule or the gate test.

**Owed:** a standing `DISCIPLINE-*` doc assembling this repo's rules with an anti-pattern
catalog, each entry grounded by a source commit. Candidates: `docs/agents/memory/INDEX.md`.

## Memory — where the rest of what we know lives

This file answers *how do I work here today*. **`docs/agents/memory/` answers *what will bite me
when I hit it*** — start at [`INDEX.md`](docs/agents/memory/INDEX.md), which indexes entries **by
symptom**, because that is what a reader arrives with.

| home | answers | lifecycle |
|---|---|---|
| `AGENTS.md` | how do I work here today? | living, **bounded** (≤ 30 KiB), edited in place |
| `docs/agents/memory/` | what would I otherwise rediscover the hard way? | living, **indexed** |
| `docs/status/` | where are we this week? | dated, written once, ages out |

**One question decides where a finding goes:** *would a competent newcomer need this **before**
their first change, or only when they hit the thing it describes?* The second is memory. ⚠ **This
file is AT its cap**: landing a new rule here means compressing or relocating an old one in the
same edit, and *"no room"* is not a reason to skip the ratchet.

⭐ **An entry that could become a check SHOULD become one — and is then deleted from memory.**
Memory is where a finding waits *while it is still only prose*, not where findings retire. The
ratchet binds either way: same session, this file **or** a memory file. **If it didn't land, it
didn't land.**

## Setup / environment

- **Cargo workspace.** Build via `make` over podman (host needs only `make` + podman); see
  `Makefile` for the verb set. **Edition 2021; toolchain pinned to 1.94.1** via
  `rust-toolchain.toml` (ships `clippy`, `rustfmt` and `wasm32-unknown-unknown`).
- Idioms: `tokio` (async, base `features = ["sync"]`), `ciborium`, `thiserror`, `async-trait`.
  Godot: `gdext 0.4`; FFI: `cdylib` + `cbindgen`.

## Build & test

`make test` · `clippy` · `fmt` · `check` (= lint + test + godot) · `godot` (not in
`default-members`) · `wasm` (wasm32 CI) · `features` (27-config cfg matrix) ·
`cargo test -p <crate>` for one crate.

**The gate is four commands, not three: `make test` · `make lint` · `make godot` ·
`make wasm`** (`make check` = the first three; `make features` on top whenever a change adds or
moves a `cfg` guard). Two exist because two members are deliberately out of `default-members`,
and each exclusion names its lane at the exclusion.

**Where the gate does not reach is written down, not remembered**: `BUILD-AND-RUST.md` carries
the cfg matrix (a `#[cfg(feature)]` symbol can remove a security guard, and `make features` never
compiles the *tests*) and the package set (`default-members` **is** the coverage boundary). Read
it before adding a `cfg` guard, a crate or a `make` verb.

⚠ A podman `Permission denied (os error 13)` on dep info is an SELinux relabel race, not a code
error — re-run. Details: `BUILD-AND-RUST.md`.

The wasm lane excludes `websocket` (tokio-tungstenite does not build for wasm32). **The exact
feature list, the worker-crate `-p` flags and when a wasm check is owed are in
`BUILD-AND-RUST.md`** — `make wasm` runs it, so the command need not be here. Check WASM for
changes to async/await, time, networking or spawn.

⚠ **`signaling` and `network` are IN the wasm lane and their TCP wiring is not** —
`punch_establisher`, `srflx` and `reuseport` stay `not(target_arch = "wasm32")`, and a browser's
traversal comes from a WebRTC `LiveEstablish` at the §10.3 seam. **Don't "fix" those gates by
making the TCP path compile on wasm32**; `ARCHITECTURE-WASM-AND-TRANSPORT.md` §13 splits them.

## Code style

- **Spec-first, minimal-diff.** Read the passage before coding. No opportunistic refactors.
- Errors: `thiserror` enums per crate, no string errors. Wire: **CBOR only**. Concurrency:
  `tokio` + `Arc<RwLock<>>`.
- **WASM handler impls** use cfg-gated `async_trait` and `web_time`, never `std::time` —
  `ARCHITECTURE-WASM-AND-TRANSPORT.md` has the pattern and worker-boundary rules.
- **Hot paths, concurrency and shared state** have their own enforcement-bearing rules:
  `CONCURRENCY-AND-STATE.md` (`SyncTreeHook` config caching, read-modify-write under a cascade, a
  MUST-write owing a collector).
- **Before writing an authorization check, a test you intend to cite as evidence, or a reply
  to a routed item**, open the matching memory file — the failure modes there are ours,
  measured, with the grep and gate named: `AUTHORIZATION-AND-CAPABILITY.md` ·
  `TESTING-AND-EVIDENCE.md` · `CONFORMANCE-GATES.md` · `SPEC-RULINGS-AND-ROUTING.md` ·
  `WIRE-AND-ENCODING.md` · `PATHS-AND-VALIDATION.md`.

## Project structure

The strict crate DAG (import only upward; no cycles) is in `docs/ARCHITECTURE.md`. Two
invariants govern where changes may land: only four extension-to-extension substrate edges exist
(`quorum→attestation`, `role→attestation`, `identity→attestation+quorum`, `relay→route`); and
entity storage (bootstrap, handler emit, tree put) goes through the single `emit()` path, never a
direct `store.put()`. Other key facts:

- `entity-core` is the facade crate re-exporting `core/*` as namespaced modules.
- ⛔ `core/session` is §4.0's `ecs` channel: a **leaf with no `entity-*` dep** (bytes in, bytes
  out, no I/O) — never add one. Its only instrument is keystone's known-answer set; `make` cannot
  see a byte of it. `CONFORMANCE-GATES.md`.
- `bindings/wasm-worker-*` crates are **wasm32-only** (`#![cfg(target_arch = "wasm32")]`).
- Naming: the L3 frontend team is **"Dom"**, not "EGUI".

## Boundaries — do NOT modify

- **No protocol design.** No new primitives, wire messages or handler operations not in the
  spec; no pluggable validator registries, hook types or context fields to paper over a gap.
  Log ambiguities to `docs/SPEC-AMBIGUITIES.md` (passage + ambiguity + interim choice) and route
  upstream — don't invent a mechanism.
- `../entity-core-rs/` — **reference only**; do not replicate its patterns.
  `../entity-core-go/`, `../entity-core-py/` — interop context only; do not copy structure.
- **wasm-worker-\* crates must not affect native bindings** (wasm32-only at lib root).
- **Private keys** belong only in the per-peer keystore (PEM on disk / OPFS / app config) or a
  live in-memory `Keypair`. Never into bundles, exports, "portable" structs, capability or
  delegation chains, wire messages, logs, or anything `Serialize`/`Debug`-derived. Porting a Go
  field, confirm the Rust shape needs it (Bundle v1 shipped a vestigial `keypair_pem`).

## Protocol / interop invariants agents get wrong

Cross-impl wire fidelity. Same-side round-trip tests pass with the **wrong** shape too (encoder
+ decoder agree); only a cross-impl validator catches these.

⭐ **The outside measurement exists, it runs against US, and it is the gate for a wire-shape
change: `../entity-core-go/scripts/validate-complete.sh rust`** (`make build` first; ten passes,
of which 5, 6 and 8 are go-only or need `plain`/`tls13` — quote *seven of ten ran* — PASS 1 being
the all-surface ~1766). Our four `make` verbs are all same-side and cannot see any of it.
⛔ **But reach for `go build ./cmd/validate-peer` + `-addr <a> -category <c>` FIRST** — ~7 ms, a
per-arm diagnostic, no held port, and it **builds and runs with no network**, which the image
build does not. ⭐ **And run it A/B against your commit's PARENT on a second port**, so every
number is a *difference*: a bare `entity peer init` peer has ~34 rows red for want of operator
policy alone. Recipe and the reporting rules: `CONFORMANCE-GATES.md`.

- ⚠ **The full harness binds FIXED ports host-wide, so two seats cannot run it at once, and the
  collision presents as a peer defect rather than as contention** — we blocked py for an
  afternoon without knowing. **Say so on the relevant tracker id before a long run**, and keep
  `POLL_PORT`/`PI_PORT` **below 32768**: inside the ephemeral range the peer dies a pass later
  with `EADDRINUSE`, which reads as a regression (the script now aborts and says so).
- ⚠ **Process killing is denied on this box (fleet policy).** A peer you start for a measurement
  **outlives your turn** — pick an unusual port, and tell the operator what you left running.
- ⚠ **A green run is not a green cohort.** It is go's check set; a member no vector covers is
  invisible to it — how `hello.timestamp` went missing. `CONFORMANCE-GATES.md`.

⛔ **A REQUIRED wire member is a non-`Option` field, and the type is the enforcement point.**
`hello.timestamp` was `Option<u64>`, all six constructions set `None`, and **every core-rust peer
was refused by every go peer at `hello`** until `0.8.3.22` — invisible to the cohort, because our
responder did not enforce it either, so rust↔rust passed both ways (*cohort-consistent, not
independent convergence*, [ADR-0012]). Change the **type**, not the call sites. ⚠ **And where a member is optional *on the
wire* during a transition, the enforcement point moves to the BUILDER** — K-1/K-2 are `Option`
on receive and required parameters of `session_proof::author`, which is the only shape that is
honest while *emit first, enforce second* holds.

⛔ **A value the spec PINS to a constant format must not be reached through a configurable
default** — `0.8.3.24`. Three are pinned: the `system/peer` identity entity, the **responder's
first frame** and **`authenticate`** (§4.5a 1a/1b). `Entity::new` reads the process home, so a
peer started `--hash-type sha384` was **refused at §4.7 step 4 by every conformant responder, its
own included**; use `new_with_format(.., HASH_ALGORITHM_SHA256)`. ⚠ **A claim that holds by
coincidence of a default reads exactly like one that holds by construction** — which is why a
value a *binding* pins (K-1's `channel`) is a parameter, not a literal. Gate:
`hello_floor_authoring.rs`, which *sets* the home format rather than trusting it;
`TESTING-AND-EVIDENCE.md`.

- **Byte fidelity:** entity `data` is preserved as-is — never decode+re-encode. **ECF is
  deterministic:** sorted keys, minimal integers, definite lengths. **Hash input is only
  `{type, data}`**, never the `content_hash` itself.
- **A routed pointer is a starting point, not the boundary — derive the boundary from the
  normative sentence, then sweep it.** *(Ratified; three seats counted F159's sites at 4 / 7 / 9
  and all three were right about their own tree.)* Worked instances and our filed §4.1 departure:
  `SPEC-RULINGS-AND-ROUTING.md`. **Read it before implementing a routed item.**
⛔ **A SUPERSEDED PACKET IS A WRONG PACKET, AND ONLY ITS SUCCESSOR'S `Re:` LINE SAYS SO.** go's
`-17-b` listed seven items; `-18-c` superseded it with twelve. Building the first would have
missed D-10–D-14, F156, F157 and G-K30-2 with every row of ours green. **Before building a
relayed worklist, re-scan for a successor** — the watermark's value here was not finding a packet
we had missed but finding that the one we had was void.
⛔ **§1.5 asks TWO questions and `KeyType` answers only one.** *"Is this a peer-id"* — grant
readability, a `peers` value, a `peer_pattern`, a path's first segment — reads §1.5's **tables
and the value, never the algorithms this peer implements**: `key_type_is_allocated` /
`has_declared_form` / `in_declared_form`. *"Must I verify this identity"* is local support,
`classify_form`. Reading the second for the first made a signed grant naming a canonical
ML-DSA-65 id **void here and honoured at go and py**. Call sites: `WIRE-AND-ENCODING.md`; gate
`is_canonical_peer_id_reads_the_tables_not_what_this_peer_implements`.

⛔ **Markers are the SOLE revocation authority, and an unbind is not a revocation** (S-7,
post-`0.8.3.25`). `is_revoked` checks **every link's** marker and reads no storage path, so
**every operation that revokes owes a marker write** — `revoke`, ROLE's
unassign/exclude/re-derive, IDENTITY's cascade; all four of ours revoked by unbinding alone, with
**every role test still green**. `revoked_by` is **required** (rev 8 R-h). Helper:
`entity_handler::write_revocation_marker`; gate
`every_role_revocation_path_writes_a_marker_not_only_an_unbind`. **Grep before touching a
revocation path: an unbind with no marker write.** The four reserved subtrees are grow-only; a
signature slot is **not** — `AUTHORIZATION-AND-CAPABILITY.md`.


⛔ **A signature reaches its invariant pointer through ONE function** —
`entity_handler::bind_verified_signature` (S-10 §3.5: bind only after it verifies, reclaim a slot
holding one that does not, **never displace a verified binding**). Seven writers; gate
`signature_bind_sites.rs`. ⚠ **Routing the writers was not enough — `tree:put` straight at the
slot was a sixth way in**, measured by go after our choke point with nine tests green.

⛔ **A RECORD IS BOUND ONLY WHEN ITS LIFETIME IS KNOWN HERE, AND OTHERWISE THE REVOKE IS
REFUSED** — S-7 rev 10; the quota, `charged_to`, the `429` and *chosen* are withdrawn. `revoke`
measures the **target's** chain for (a) and (b) alike (`chain_verifies_rooted_here`); else **`404
target_unresolved`**, nothing recorded. The durable marker subtree is the whole of `is_revoked`'s
authority (the rev-9 cache is gone). **Authority a STRANGER can obtain expires; a key a policy
entry NAMES takes that entry's `ttl_ms`. Carrying persists nothing, for every caller.** ⚠ **A
rule that stops PERSISTING something breaks every reader that resolved it from the store, each
failing closed while naming something else.** Gates: `rev10_scoped_expiry_and_seam_root.rs`,
`rev9_lifetime_and_carriage.rs`, `frame_never_defaults_to_the_verifier.rs`. **Read
`AUTHORIZATION-AND-CAPABILITY.md` before narrowing what any path persists.**

⛔ **A `system/validate/` SEAM IS REACHED ONLY ON AN AUTHORITY WHOSE ROOT NAMES IT** (§7 rev 10),
and **S-15 RULE 3'S LINK IS `minted_under`, NOT `parent`** (B C-10). A wildcard counts for
neither. Both are about roots **this peer mints**, so both reach three surfaces and a build-
failing gate (`root_mint_sites.rs`): **`AUTHORIZATION-AND-CAPABILITY.md`, relocated there
2026-10-18.**

⛔ **A NARROWED VALUE THAT GUARDS THE CHECK WHILE THE UNNARROWED ONE REACHES THE WRITE is the
defect, in any clause.** `request` fed the seam strip to its attenuation probe and minted
`req.grants`: seam-**only** refused and **mixed** signed with the seam intact. An all-or-nothing
row cannot see it. **Assert on the bytes the peer signed, not on the status.** ⚠ **Same in a
signer: a hash RECOMPUTED guards nothing if the CARRIED one is what gets signed.**

⛔ **An "unconstrained" axis has a SPELLING, and `*` and absent are not it.** In
`advertised_served_scope`, `resources: ["*"]` canonicalizes to `/{this peer}/*` and `peers: None`
means *no cross-peer authority* — so the §3 filter **silently dropped** every operator entry
naming a foreign-namespace resource or expressing dimension 4. Use `/*/*` and an explicit `*`.
Gate: `the_advertisements_unconstrained_axes_keep_a_foreign_namespace_seam_entry`.

⛔ **If you add a `grant.constraints` read, declare the key in the same edit** (S-13). An
undeclared key makes that entry unreadable **for that handler**, so the symptom is a **403 on a
capability that looks correct**. Declare on `Handler::constraint_keys()` *and* the stored manifest
(⚠ **a compiled built-in has none** — it reddened four `query.deleg_*` rows on correct grants);
the dispatcher unions them. **Rev 6: fail-closed reaches INSIDE a structured value** —
`Handler::constraint_value_understood`, never a dispatcher table.
`AUTHORIZATION-AND-CAPABILITY.md`.

- **Every `code` we emit owes a definition in a specification** (§3.3's Default-code force),
  gated by `status_code_vocabulary.rs`, which freezes this tree's spellings. Prefer a *defined*
  more-specific code over §3.3's default. ⚠ **`502` is in no §3.3 row** — routed. ⛔ **The freeze
  records what we EMIT, not what the specs DEFINE** — three codes of ours were defined nowhere
  (`peer_revoked`, `missing_signature`, `invalid_resource_path`) and the gate was green on all
  three. **Grep both spec repos by subject when you add one.**
⛔ **A GATE IS ONLY AS WIDE AS THE SHAPES IN IT, AND A NEW CARRIER IS INVISIBLE RATHER THAN
NOISY.** *(Ratified: `error_message:`, then a refusal **tuple** that hid two live codes while the
scan printed `NEW: []`.)* **A new refusal carrier or emission shape owes its shape to the scanner
in the same edit** — the symptom otherwise is the gate *passing* — and the matcher must survive
`rustfmt`'s line breaks. ⚠ **The same blindness by AXIS: a row that asserts only the `status`
cannot see a wrong `code`** (how `unsupported_content_hash_format` hid). Assert the pair.
⛔ **A WIRE MEMBER ADDED HERE OWES ITS TYPE-DESCRIPTOR LINE IN THE SAME EDIT.** *(Ratified:
`hello`'s `compression`/`encryption` fossils, then K-1/K-2 on the wire and absent from the
descriptor.)* go's descriptors are **reflected** from its wire structs; ours are hand-written, so
only go's `type_system_*_match` sees the drift — as a **WARN**, which is why it accumulates while
every category reads green. Gate: `connect_types_match_3_8.rs`, a **closed** member set.

- **`system/hash` is always a 33-byte CBOR bstr** (`algorithm || digest`) — field, array element
  or map key. NOT a `{format_code, digest}` record and NOT a map (§4.5's bstr extension overrides
  §2.8's named-type→record rule).
- **Typed-struct fields are bare CBOR maps**, not entity wrappers. Only fields typed
  `core/entity` (`result`, `params`) get the `{type, data, content_hash}` wrapper; a field
  typed as a specific struct (`deliver_to`, `bounds`, `durability*`) is a bare map.
  Reference: `durability.rs::to_cbor`, `connection.rs::extract_deliver_to`.
- ⛔ **ONE VALUE, ONE ENCODING — absent, never an empty collection or null.** *(Ratified: the
  reflection key; then `included: {}`, two spellings of one envelope with **one name**, F121's
  cheapest attack.)* No key rather than `[]`/`{}`; decode absent to an empty collection; a plain
  `Vec`, since an `Option<Vec>` invents a third state the wire cannot carry; **refuse the empty
  form where a name is computed over it.** Gates:
  `a_node_serving_no_reflection_omits_the_key_entirely`,
  `our_encoder_omits_an_empty_included_rather_than_writing_it`.
⛔ **THE RESPONDER SPEAKS FIRST AND THERE IS NO NONCE** (§4.0–§4.7, `0.8.3.26`).
`process_hello` is **deleted**, so §4.6 step 0 and §4.7's order run on **`authenticate`**;
`invalid_nonce` / `connection_sequence_error` are **MUST-NOT-emit**. `session_link.rs` is
`core/session`'s only socket. ⚠ **"Nothing crosses in the clear" is now a fact about `ecs`, not
about the protocol**: §4.0a registers `plain`, never a default and never a fallback.
⛔ **AN ORDER IS A PASS STRUCTURE, NOT A COMMENT — AND AN ORDER ROW MUST FAIL TWO STEPS.**
*(Ratified: §5.2's ladder, where this tree had the `handlers` check above `resolve_handler`, the
`once` step above operation-existence, and a receive boundary that was **entry**-major so the
SENDER chose the code.)* A row failing one step passes under every ordering; drive an input that
fails two and assert one answer. ⚠ **Both `once` codes are `501` and both admission/resolution
codes are `400`/`404` — assert the PAIR.** §5.2 = §6.5's chain: member types → address →
structure → signature → deadline → chain → admission → resolution → scope → validity →
revocation → handler grant → operation-existence → `once` → the handler. Gates:
`fold_refusal_order.rs` (wire, 12 rows), `closed_wire_wrapper.rs`'s three cause-order rows.
⛔ **A STEP WIRED INTO THE POST-ESTABLISHMENT DISPATCHER DOES NOT RUN ON THE HANDSHAKE.** Member
types was wired there and the pre-establishment `authenticate` — the one frame every session
begins with — was never typed, so a mistyped `audience` ESTABLISHED the session (D-1, found by
go's validator). ⚠ **No row of ours could have caught it:** a harness holding a
`RemoteConnection` drives an established session by construction. §4.7 step 1a is a **second call
site**, in `handle_connection`.
⛔ **A MUTATION THAT DOES NOT APPLY REPORTS "PASS", WHICH READS AS "THE ROW IS VACUOUS".** A
`cargo fmt` reflow silently broke a string-replace mutation and we nearly recorded a good row as
toothless. **Assert the mutation text was found before running it.** And for a fixture: equal-
length CBOR keys when the row needs to control map order (ECF sorts by length then bytes), or the
row passes with the rule deleted.
⛔ **RE-TAKE A MOVED OR WITHDRAWN CHECK'S ROWS; DO NOT PORT THEM.** *(Ratified.)* Moving a check
does not move its coverage, and two rows of ours tested a deleted rule. ⚠ **Worst shape: a row
whose failure MESSAGE asserts the old diagnosis** — four read *"a dropped frame, not a refusal"*
while the peer answered correctly, and three relay rows named a retired code while asserting an
ABSENCE, which holds under either rule. **A row that observes an absence cannot catch its own
citation going stale.** When a rule makes a response unobservable to a caller, move the
instrument below the rule.
⛔ **THE SESSION'S RULES:** the proof **names its binding and covers its declarations**
(K-1/K-2, **required on every binding since the switch**); **every response is signed**, through
**one** function (§3a); a response-typed frame that fails the boundary is **discarded and
counted, never answered**; and
**`request` names the ENVELOPE** — SHA-256 over the root's `content_hash` and the `included`
keys, ECF §1.3 order, under `0x00` — issued **only** when every hash binds and the wrapper is
closed, **otherwise ABSENT, and an absent name ENDS NOTHING** (DRAFT 6/7; F117 and the id-only
match are **withdrawn**). ⛔ **The frame's wrapper is closed; an envelope inside `data` stays
OPEN** — `decode_envelope` vs `decode_content_envelope`; closing both is the over-enforcement
direction of one ruling. ⚠ **Ruled three ways in two days: cite the draft and the ruling, never
the row that was green on the day.** The vector, the reserved-format defect we had, and why a
ruling's *because* clause needs checking as hard as its MUST (F122): `WIRE-AND-ENCODING.md`.
- **A handler-level path check is §6.8 ROW 1 or ROW 2, and the CALL SITE decides which — never a
  shared helper, never the dispatcher.** Row 1 (serving a principal) `ctx.check_caller_path`; row
  2 (own behalf) `ctx.check_own_behalf_path`; a peer-root dispatch takes **no** check. ⚠
  **`ctx.principal_capability` is row 1's authority, `ctx.caller_capability` is attribution.**
  ⚠ **A `get` with no `resource` is checked on its PREFIX — the root for the empty target — and
  answers what `targets: [""]` answers** (D-10). Truth table, entitlement sites, fixtures:
  `AUTHORIZATION-AND-CAPABILITY.md`.
- **The two 403 codes split by WHOSE authority failed** (§6.6 item 2): `permission_denied` is the
  handler's own grant — and its **one** declared absence is a COMPILED handler whose grant scope
  is empty; `capability_denied` is the caller's. No runnable body is `501`, after both, never
  `404`.
- **Signature `signer` = `system/hash`** (the identity entity's content hash), never a `peer_id`
  string. **`delegation_caveats` = flat struct**, not an array of objects.
- **Worker peer-scoping:** every peer-targeted `Request` variant MUST carry an explicit
  `peer_id: String` — never let "defaults to primary" be silent. New fields use
  `#[serde(default)]`; bump `PROTOCOL_VERSION` on any wire-shape change.

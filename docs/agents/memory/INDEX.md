# Agent memory — index

What this repo would otherwise rediscover the hard way. **`AGENTS.md` answers *how
do I work here today*; this directory answers *what will bite me when I hit it*.**
Nothing here is needed before your first change — open a file when its symptom is
the one in front of you.

Every entry states the **mechanism**, an **enforcement point** (a grep, a gate
test, a lint rule — a rule with none is theatre), and its **provenance**: the
promotion ladder is earned on our own bugs, so entries carry what earned them.
That is provenance, not session narration.

⛔ **Provenance here is a DATE, a symbol or a gate-test name — never a short
SHA.** This corpus is declared `[[doc]]`, so it **publishes**, and published
commits are authored fresh at the release boundary ([ADR-0027]): a `dev` SHA
resolves to nothing for the reader these files are addressed to ([ADR-0012]
Am. 1). This paragraph used to say *"the commit or the date"*, which invited the
SHA — and a 2026-10-07 session duly wrote four of them before the checker
caught it. The corpus still carries 169 from before the rule existed; that is
`docs/status/FINDING-2026-10-01-the-memory-corpus-publishes-and-is-full-of-internal-shas.md`,
which holds the decision open. **Do not add to them.** Check with
`python3 <arch-tools>/spec-tool/cli.py pins --root .`

> ⭐ **An entry that could become a check SHOULD become one — and then it is
> deleted from here.** Memory is where a finding waits *while it is still only
> prose*. The maintenance pass is not "trim the file"; it is, per entry: *could a
> test, a lint rule, a build assertion or a gate make this impossible instead of
> merely documented?*

## Owed — a standing discipline charter

**A `DISCIPLINE-*` doc assembling this repo's ratified rules with an anti-pattern catalog, each
entry grounded by its source.** `AGENTS.md` carries the rules themselves and is **at its 30 KiB
cap**, so every new one now costs a compression there; the charter is where they go when the
cap stops being payable. *(The item lived in `AGENTS.md` under *"How we work here"* until
2026-10-21 and was relocated here — its own named candidate home — to pay for the F167 ratchet.
Moving it is not doing it.)*

## The files

| file | answers |
|---|---|
| [`BUILD-AND-RUST.md`](BUILD-AND-RUST.md) | Which `make` verb sees what; where the cfg matrix and the package set stop; two Rust shapes that are expensive to retrofit |
| [`CONCURRENCY-AND-STATE.md`](CONCURRENCY-AND-STATE.md) | Read-modify-write under a cascade; hot-path config caching; collectors for spec'd writes; residue a previous attempt left |
| [`AUTHORIZATION-AND-CAPABILITY.md`](AUTHORIZATION-AND-CAPABILITY.md) | §5.2/§6.3: whose authority is spent, which argument decides it, what a relocated check starts reading |
| [`PATHS-AND-VALIDATION.md`](PATHS-AND-VALIDATION.md) | One path rule implemented by two helpers; what a boundary may do with a malformed path; fixture peer ids |
| [`WIRE-AND-ENCODING.md`](WIRE-AND-ENCODING.md) | Byte fidelity, ECF, closed grammars, the `(status, field, spelling)` of an error code, the sender half of a rule; **the envelope's name and the closed wrapper** — and what breaks when a rule makes a response unobservable to a caller |
| [`TESTING-AND-EVIDENCE.md`](TESTING-AND-EVIDENCE.md) | Whether a test measures anything: controls, mutations actually run, fixtures the codec cannot author, the boundary a row crosses |
| [`CONFORMANCE-GATES.md`](CONFORMANCE-GATES.md) | Reading a cross-impl run — what a green category, a WARN, a SKIP, a `[self]` row and a FAIL detail line are each evidence of; the **A/B recipe** for measuring against go without the full harness |
| [`SPEC-RULINGS-AND-ROUTING.md`](SPEC-RULINGS-AND-ROUTING.md) | Reading a ruling, a fold, a routed item; deriving the boundary from the normative sentence; answering with a measurement |

## By symptom — what you arrived with

| you are seeing | start at |
|---|---|
| **a response is refused `frame too large` while the handler's budget rows are green, or only once the peer holds large content** | `WIRE-AND-ENCODING.md` → **a budget checked on the handler's RESULT is not the FRAME**: measure at the frame, with go's row, A/B |
| **a TREE `diff`/`merge` answers about a hash the caller named, or `502 incomplete_walk` where a `200` was expected** | `AUTHORIZATION-AND-CAPABILITY.md` → **a hash the request names admits nothing** (core -L): under a principal, the walk reads only what was supplied plus the anchor trie. Carry the nodes, or name `prefix`/`source_prefix` |
| **a REVISION read (`diff`, `status`, a `list`, a `create` result) shows a path or a version hash the caller's grant excludes** | `AUTHORIZATION-AND-CAPABILITY.md` → **an exemption from a read gate carries a premise about the RESPONSE**: the history gate (`history_refusal`) on the capability, then `PathReader::may_read` per path; decode an exempt operation's result under a refused caller |
| **a refusal row stays green with its fix reverted** | `TESTING-AND-EVIDENCE.md` → **a refusal row passes vacuously when an earlier step refuses**: carry everything but the thing under test, then compare against a second peer that does not hold it |
| **a planted record (a `tree:put` of a handler's own record type) is honoured after a restart, or a restart test plants by `store.put` + `index.set` and expects the engine to arm it** | `AUTHORIZATION-AND-CAPABILITY.md` → **a stored record a `put` can write is not authority**: the boot road re-decides from the capability the record names (`subscriber_capability`, `stored_capability_verifies`) |
| **`cannot find function` for a symbol you just added, in a worktree, gone on re-run** | `BUILD-AND-RUST.md` → **a shared `CARGO_TARGET_DIR` across worktrees**: touch what you edited before every `cargo` run |
| **a `*_sites.rs` gate counts a site in a test-only module file** | `TESTING-AND-EVIDENCE.md` → **the site gates read `src/` as production**: put test modules under `src/tests/` |
| **`cargo check` in a worktree fails on code that is not in it** (a field missing, a variant without a member you can see) | `BUILD-AND-RUST.md` → **a CARGO_TARGET_DIR shared between worktrees reuses another tree's artifacts**: one target dir per worktree |
| **a carried or relayed request is answered `200`/`202` and nothing runs, or a carried-admission row is green with the fix reverted** | `TESTING-AND-EVIDENCE.md` → **a carried request filed in the mailbox reads `200`**: assert the inner put's binding or the `deliver_to` delivery; gate `carried_admission_at_the_destination.rs` |
| **`relay_destination_grant` is an "unknown category", or `inbox_carried_admission` says this peer does not build carried admission** | `CONFORMANCE-GATES.md` → **measuring carried admission**: one is multi-peer (`-peers a,b`), the other needs `--debug-grants` |
| **a revocation "succeeds" and the token still works, or a large exclusion revokes nothing, or a `207` names no consumer** | `AUTHORIZATION-AND-CAPABILITY.md` → **a store failure is not an absence**. A `get` asked a type question, or an unbind ran after a marker that did not land; rows in ROLE `hook.rs` and `core/tree` (K-46, K7) |
| **a subscriber or the app hears of a write that a failed commit then drops** | `CONCURRENCY-AND-STATE.md` → **a Phase-1 hook runs at WRITE time** (K-47): its output goes through `scope::after_commit`. Sweep `impl.*SyncTreeHook for` for sends, spawns and callbacks |
| **a counting row stays green with the counting line deleted** | `TESTING-AND-EVIDENCE.md` → **a process-global counter asserted with `> before`** passes under parallel rows (K-50). Assert an exact delta on `unscoped_writes_on_this_thread()` |
| **an asynchronous consumer (a broadcast subscriber, the reverse write) must judge who made the write** | `AUTHORIZATION-AND-CAPABILITY.md` → **a consumer that runs AFTER the request judges the WRITER** (§16.1): `ExecutionContext::writer`, resolved at write time, cleared per consumer; refusal rows need a barrier |
| **an argument that a write is "applied, then refused by a hook"** | `CONCURRENCY-AND-STATE.md` → **a Phase-1 consumer never reverses a binding** (K-55): a halt is `207`; the reason a synchronous write cannot survive async hooks is that Phase 1 is inline |
| **a storage change that ripples through every wrapper, or a hook/context type on `ContentStore`/`LocationIndex`** | **a gate now, not memory:** `core/store/tests/the_storage_traits_name_no_pipeline_type.rs` (K-54 (b)). A method a backend cannot implement without knowing the protocol goes on `WritePipeline` |
| **a type change makes you wrap a value to compile (`Unhooked::over`, an adapter)** | `TESTING-AND-EVIDENCE.md` → **a type change that makes you WRAP a value can wrap the thing you are replacing**: trace every type-erased (E0308) site to its `let` first |
| **a plan's call-site count turns out an order of magnitude low** | `TESTING-AND-EVIDENCE.md` → **a step sized by method NAMES misses writes by another name**: read the seam's implementation before counting callers |
| **an import `cargo check` calls unused breaks `make test` when removed** | `BUILD-AND-RUST.md` → **an unused import can be used by the TEST build**: move it into the test module |
| **a spawned task or app-called `async fn` whose writes are visible before kept, or a frame that leaves before its record** | `CONCURRENCY-AND-STATE.md` → **a spawned task is a root** (store plan step 1): wrap it in `scope::run`; ⚠ `unscoped_writes()` reads 0 on native either way, use `testing::ScopeProbe`. **A sync prelude before the scope opens is a root too** (K-56) |
| **a full local disk demotes a live remote peer, or a send-side refusal loses its `507` code** | `CONCURRENCY-AND-STATE.md` → **a local store refusing the commit before a frame is not a transport error** |
| **one write the disk refuses and every dispatch answers `507`** | `CONCURRENCY-AND-STATE.md` → **a wait on a SHARED sequence ties every caller to the slowest write** (K-49): wait for what was relied on; ⚠ the peer's wrapper never calls `put` for a duplicate |
| **a row is green for its own input and the defect is live for the same input minus one line** | `TESTING-AND-EVIDENCE.md` → **a fixture that adds a write "so the path runs"** hides the case with no write (K-49) |
| **a measurement is about to overturn a design and nobody can say what would break** | `SPEC-RULINGS-AND-ROUTING.md` → **a falsifier that scores a COST as a correctness failure** (K-45): say which one it falsifies |
| **a durability row passes with the fix reverted** | `TESTING-AND-EVIDENCE.md` → **a second reader of the same medium can be ordered behind the write**. Run the mutation; a reader the medium serialises behind the flush cannot race it |
| **a root this peer minted is refused `403 capability_denied` with its signature and chain fine, or a handler stops working when an unrelated one closes** | `AUTHORIZATION-AND-CAPABILITY.md` → **an issuance record names a TOKEN, not an installation** (-K). A mint site that writes no `record_issuance`, or a drop that did not check the other bindings; gate `issuance_record_sites.rs`. **A code that changes with record state** (revoked/expired/out-of-scope answering `capability_denied`, or `500` for a revoked root whose record read fails) is the record step out of its -K DRAFT 3 place: after revocation, in its own read-ahead (`IssuanceStep`) |
| **a mutation of a read ORDER inside one verification pass stays green** | `TESTING-AND-EVIDENCE.md` → **a read-ahead over an in-memory index cannot see a batched read** (`UnreadableUnder::set_lookups_wait`) |
| **a write the index holds reports `binding_committed: false`, and no hook ran for it** | `CONCURRENCY-AND-STATE.md` → **a refusal inside `dispatch_event` is a refusal AFTER the commit** (cut B B-8). Every write refusal is pre-write; grep `CascadeResult::rejected` in `dispatch_event` |
| **an install is bound and holds nothing, or a hold outlives a bind the index refused** | `CONCURRENCY-AND-STATE.md` → **a hold begun before the bind is not the path's to settle** (E-14). Installs end with `settle(li, cs)`, never `set` then `bound()` |
| **a finding is ranked latent because "nothing in production calls it"** | `SPEC-RULINGS-AND-ROUTING.md` → **"no production callers" is a negative about every consumer's tree** (`publish_root*`, 2026-11-19): grep browser-rust too |
| **a delegated search agent hands back a table of paths and symbols to cite** | `SPEC-RULINGS-AND-ROUTING.md` → **a delegated code read is a hypothesis**: 10 of 10 paths fabricated once (2026-11-13). Resolve every path and symbol before it enters a packet |
| **a counterpart says the spec's procedure is exponential and yours is fast** | `SPEC-RULINGS-AND-ROUTING.md` → **a "cheaper variant" is a different predicate** (§3.6: our links skipped step 3). Memoise the verdict, never drop a step |
| **a put at `{X}/…` (X peer-id-shaped) is `403` under `/{local}/*`, or `entity://{local}/{X}/…` routes to X** | `PATHS-AND-VALIDATION.md` → **a relative path whose first segment looks like a peer id is still relative** (D-5). Grep `is_peer_id(` after `strip_prefix('/').unwrap_or(` |
| **a ruling says extension X's rule IS extension Y's function, and X may not depend on Y** | `SPEC-RULINGS-AND-ROUTING.md` → **inject at `core/peer`, through additive `_with` entry points**; the old code becomes a named fallback (cut H, ROLE §4.7) |
| **an unscored `[excluded from scoring]` row is FAIL in one arm, with no message** | `CONFORMANCE-GATES.md` → **`-only` runs every row**: re-run it scored, on a fresh cohort, in both arms, and report the tally |
| **a verification guard (in-progress set, verdict memo) that a nested call could restart** | `CONCURRENCY-AND-STATE.md` → the THREAD-LOCAL bound, **second instance**: IDENTITY's verdict scope (§7.7). Scope it at the public entry |
| **`/`, a foreign prefix or `{X}/d/` vs `/{X}/d/` versions or keys differently from go** | `PATHS-AND-VALIDATION.md` → **a prefix is its absolute path in every engine** (H-5/H-6). One statement: `root_tracker::{absolute_prefix, normalize_prefix_key, root_storage_path}` |
| **`make features` fails `never used` on code nobody touched** | `BUILD-AND-RUST.md` → **a helper whose every caller is feature-gated** is dead only under the narrow arms |
| **a recovery, retirement or revocation VERIFIES and must still be refused** | `AUTHORIZATION-AND-CAPABILITY.md` → **a lifecycle event answers to the reader's own anchor** (companion DRAFTS 15/16). K-of-N proves who signed, never who may: any quorum certifies any key. `extensions/identity/src/lifecycle.rs`, one module; grep for a `target_cert` side effect with no `lifecycle_applies` above it |
| **a statement synced by `tree:merge` is never judged** (stays bound unverified, seeds nothing, applies nothing) while every invoked row is green | `TESTING-AND-EVIDENCE.md` → **a rule every row reaches by INVOKING the op is not built on the sync road.** The arrival pass runs once per merge (`entity_store::PostMergeHook`), never per binding: a merge binds identity paths before quorum paths |
| **a statement synced together with its quorum is unbound, or one merge's verdict flips with bind order** | `CONCURRENCY-AND-STATE.md` → **a sync keeper runs before the merge has bound what selects its set** (ratified: every predicate on the selection path sees `binds`); `TESTING-AND-EVIDENCE.md` → **a pass that judges each statement once, in bind order** (judge to a fixed point) |
| **a cert from ANOTHER quorum earns this agent's cap** | `AUTHORIZATION-AND-CAPABILITY.md` → **an anchor rule fixed on the removal side leaves the grant side open.** Grep an `issue_*_cap` with no `agent_anchor` beside it |
| **a verification I ADDED made an access succeed that used to be refused** | `AUTHORIZATION-AND-CAPABILITY.md` → **an authority that fails verification refuses; dropping it to "absent" moves the access to another §6.8 row and widens it** (class 3, 2026-11-07). Grep a `.filter(..verif..)` feeding `principal_capability` |
| **a length or range rule was relaxed and a negative row went red** | `TESTING-AND-EVIDENCE.md` → **a rule that becomes a minimum re-opens every row that used an over-length value as its negative.** Decode the value before choosing a new one: by the text it may name something |
| **a tracker row says *deferred* and nobody remembers what it waits on** | `SPEC-RULINGS-AND-ROUTING.md` → **a deferral keyed on an event outlives the event** (browser-rust K-3/K-21a/K-23/K-24, six cuts stale). `grep -n -i 'deferred\|until cut' docs/status/TRACKER-*.md` at every watermark move |
| "the suite is green and the wire is not" | `TESTING-AND-EVIDENCE.md`, then `CONFORMANCE-GATES.md` |
| **a sibling's row is still FAIL after my fix, but its MESSAGE changed** | `TESTING-AND-EVIDENCE.md` → **the verdict carried no information and the message carried all of it.** S-26 was three nested defects, each reachable only once the one before it landed; both tips read FAIL and only the detail line moved. Read the detail of a row that was already red, never the pass/fail counts alone |
| **I fixed why a feature never fired, and now it fires without a guard it should have had** | `TESTING-AND-EVIDENCE.md` → **a defect that makes a feature INERT also hides its guards** (K-19: one canonical form fed the matcher AND §6.1's reentrancy validator). Grep every site that reads the value, guards first |
| **my fix has a mutation-verified row and the defect is still live** | `TESTING-AND-EVIDENCE.md` → **a row asserting a RETURN VALUE cannot see a second consumer**, and a row calling the checked function **directly** cannot witness its call site. Grep the consumers; drive the real entry point |
| "is the relay's forward authorized before or after the dial?" | `AUTHORIZATION-AND-CAPABILITY.md` → **after**, and it is the opposite order from the generic outbound path, correctly. Also `SA-PY-98`: whether PD-2's ordering collides with §6.2.1 depends on whether your gate lives in the kernel or in a forwarder that owns its dial |
| "a caller cannot tell *not admitted* from *outcome unknown*" | `WIRE-AND-ENCODING.md` → §4.0 `Close` step 3. `poll_read` returns `Ok(0)` for a received `CLOSE` and for a truncation alike; the fact has to be lifted out of the reader, and the **binding** decides what a `CLOSE` proves |
| "a sibling's check scores us FAIL" | `CONFORMANCE-GATES.md` → a failing check is a hypothesis, not a verdict |
| "a sibling's check scores us PASS and I want to cite it" | `CONFORMANCE-GATES.md` → a green category is not evidence about a surface it does not check |
| **a conformance check that passes some runs and fails others** | `TESTING-AND-EVIDENCE.md` → **a flaky row is a defect report, not noise.** `session_authenticate_two_proofs_401` failed 2 runs in 3 on one binary: a `.values().find(..)` over a `HashMap` let the *sender* choose which of two valid session-proofs was checked. Run a surprising row 3–5 times before believing either verdict |
| "the run says `PARTIAL` / I have 30 skips" | `CONFORMANCE-GATES.md` → every skip was harness-**arming**, not a peer gap; arming them added 81 checks and one real red. A skip counts as a failure, so an unarmed run measures a smaller thing in the same shape |
| "`type_system_*_match` WARN" / "go's descriptor differs from ours" | `WIRE-AND-ENCODING.md` → *a hand-written descriptor lags its struct*. Read the WARN against the **landed text**, not go: at `074f5b8` ours was the departure on every row, and go had once copied one of ours |
| "nothing arrived at the other peer" / an unattributable delivery timeout | `WIRE-AND-ENCODING.md` → **check what WE put on the wire first.** A REQUIRED field we emitted nowhere (`audience`) made go refuse every authored dispatch; it presented as `convergence.rexec_delivered` timing out with a message declining to attribute it |
| **my row's AFTER arm fails for a reason its subject cannot produce** (a renew answers `no connection` right after a refused dispatch; a policy entry changes nothing under `-p entity-sdk`) | `TESTING-AND-EVIDENCE.md` → **a probing request in a BEFORE arm can change the state the AFTER arm measures** (a local refusal evicts the accepted endpoint — open defect, ignored row). And an `entity-sdk`-only build has no capability handler, so §4.4's policy union is silently off |
| "my gate reddens under the mutation, so it works" | `TESTING-AND-EVIDENCE.md` → read the mutation's **value**, not its colour: two rows reddened as `403 capability_denied` where the defect is `200 Served`, so they were telling one refusal from another and never tested their own claim |
| "a fold landed and nothing I shipped in that section moves" | `SPEC-RULINGS-AND-ROUTING.md` → re-read `SPEC-AMBIGUITIES.md` for an entry whose **premise** the fold retracts, not one about the folded section. §4.2a voided our filed RELAY §3.1.1 choice without naming relays |
| "a routing/ruling landed and I am scoping the work" | `SPEC-RULINGS-AND-ROUTING.md` → the boundary is the normative sentence, not the routed pointer; a rule about a token's contents owes a sweep of every path that MINTS one, and every reader between |
| "a revision MOVED a check and I am porting its tests" | `WIRE-AND-ENCODING.md` → moving a check does not move its coverage; three defects were reachable only after the move, each sound before it by *ordering* alone |
| **a cross-impl row goes green and the reading behind it was retired** (or is red and the ruling says it should be) | `WIRE-AND-ENCODING.md` → **cite the draft and the ruling, never the row that was green on the day**, and do not revert a ruled build to pass a stale row. F114 → F117 in one afternoon; the watermark on **arch's** outbox is what caught it, because arch addresses go and we are `cc:` at best |
| a caller that waits out its full deadline on a request the peer answered | `WIRE-AND-ENCODING.md` → §3a: a reply path that bypasses the one signer is discarded over a non-secure binding. go found **five**; the gate is behavioural, over a live session |
| a kept answer (a `503`, a refusal, a result) that verifies against a LATER request | `WIRE-AND-ENCODING.md` → F108: a per-connection `request_id` **counter** makes the ordinary resend byte-identical. "Fresh per call" is false of any sequence that restarts, and no row sees it |
| a grant the peer minted for a handler verifying as a PRESENTED capability | `AUTHORIZATION-AND-CAPABILITY.md` → C-10: the `minted_under` rename alone fails **open**, so the refusal is the other half, at every link of the chain |
| **a parallel agent's branch sits on an old commit, or every agent's gate is green and the merge is red** | `BUILD-AND-RUST.md` → **splitting a migration across parallel worktrees**: name the base SHA in the brief; whole-workspace scanning gates judge the union, so the full gate runs on the merge; `isolation: "worktree"` bases on `master`, so create the worktrees yourself |
| **an OPFS reopen in a browser row fails `NoModificationAllowedError`** | `BUILD-AND-RUST.md` → **the browser stores have their own lanes**: a checkpoint handle (or a backed-off retry) still holds the journals. Drop it first |
| **a mutation run reports GREEN for a row whose output says FAILED** | `TESTING-AND-EVIDENCE.md` → **`make check \| tail` reports the PIPE's exit status**, second shape: score the result line, not the exit |
| **`make test-browser` fails "schema version 0.2.130 / 0.2.129" in a fresh worktree** | `BUILD-AND-RUST.md` → same section: `Cargo.lock` is uncommitted and floated; copy the main tree's |
| **a widened `clippy.toml` lock reports a short list of new sites** | `BUILD-AND-RUST.md` → **a function-level clippy allow hides every NEW lock entry**: the census is `#[deprecated]` + `--cap-lints warn` in a scratch tree |
| **`make test` reads *N passed / 1 failed* and the fix turns up more reds** | `TESTING-AND-EVIDENCE.md` → **a red `make test` is not a count**: re-run with `--no-fail-fast` |
| **a row is still red (or green) after restoring a mutation** | `TESTING-AND-EVIDENCE.md` → **a mutation restored with `mv` keeps the old mtime**: `cp` or `touch` |
| **a row fails `BuildError("boot binding … refused")` but tests something after boot** | same entry: the boot now reads what the double fails; `UnreadableUnder::set_armed(false)` across the build |
| **an awaited form's doc links to a deleted form, or an ordering rule vanished with a deletion** | `TESTING-AND-EVIDENCE.md` → **a deletion takes its doc block with it**: move the doc and the body's `⛔` comments onto the sibling first |
| **a row's CONTROL fails over `UnreadableUnder` disarmed** | `TESTING-AND-EVIDENCE.md` → **a double's failure arm that ignores its own switch** (the parent-prefix `scan` arm, fixed) |
| **a computation is many times slower on a fast store and every row is green** | `CONCURRENCY-AND-STATE.md` → **a computation re-run per pass costs depth × itself** (K-66): answer a ready read inside the pass (`load_now`); row it as a count. Gate `every_content_store_states_load_now.rs` |
| **a compute `store` writes twice, or a read before it answers its write — only in the browser** | `CONCURRENCY-AND-STATE.md` → **a computation re-run per pass replays its tree reads, not only its effects**: one road (`EvalContext::tree`), answers by program position, recorded only while the pass is a prefix. Gate `the_evaluator_reads_and_writes_the_tree_through_one_road.rs` |
| **SQLite answers a refused write `200`, keeps half a dispatch, or panics on every call after one error** | `CONCURRENCY-AND-STATE.md` → **on SQLite a write scope is one transaction** (storage audit D1/D2); writes through `connection()` are outside it |
| **After a browser reload, bodies nobody asked for are resident again (`resident_bytes` ≈ everything held)** | `CONCURRENCY-AND-STATE.md` → **a read that touches every body once must not cache what it read** (K-69): `ContentStore::load_uncached`, never `load`, for a boot or full scan. Gate `every_content_store_states_load_uncached` |
| **`find` returns rows for a write whose commit was refused, `find` sees nothing after a browser reload, or a worker mirror says *absent* for a held entity** | `CONCURRENCY-AND-STATE.md` → **derived state commits with the binding or not at all** (G-20c-2): `SqliteStore::attach`, `scope::after_commit`, `QueryIndexStore::is_persistent` + `entity_query::rebuild`, the held-`Change` snapshot. Gate `snapshot_listing_sites.rs` |
| **an agent in a worktree cannot find a file that is on `dev`, or its branch is hundreds of commits from `dev`** | `BUILD-AND-RUST.md` → **an agent worktree is cut from `origin/HEAD` = `master`, the release cut**: fast-forward it to `dev` first; check the base before merging |
| **a crate fails "cannot find function" for code you can see, or a row's result does not move with your edit, in an agent worktree** | `BUILD-AND-RUST.md` → **a shared `CARGO_TARGET_DIR` serves another worktree's build as `Fresh`**: `touch` what you changed |
| **a crate's `#![allow]` "known debt" is deleted and the lint stays silent, or clippy flags a borrow you `drop()`ped** | `BUILD-AND-RUST.md` → **a wasm32-only crate is linted by no lane unless a lane names it**; scope the borrow in a block |
| **os error 13 recurs on re-run with nothing of ours in parallel** | `BUILD-AND-RUST.md` → **another seat's container mounting the parent directory**: `podman ps`, wait, re-run |
| **a mutation leaves a row hanging instead of red** | `TESTING-AND-EVIDENCE.md` → **a mutation that makes the old code SPIN**: outer `timeout`, exit 124 is red |
| **concurrent awaited writes refuse each other `409 cascade_depth_exceeded`, or a call-stack measure is wrong across an await** | `CONCURRENCY-AND-STATE.md` → **state that measures a call stack must travel with the call** |
| **a consumer row stays green under the consumer's mutation** | `TESTING-AND-EVIDENCE.md` → **a double that fails the path being written** |
| **a comment says a store "stops" or "fails closed" on failure, and a reviewer finds it fails open** | `TESTING-AND-EVIDENCE.md` → **a comment that states another component's failure behaviour** |
| **a subscription, watch or Worker cache covers a SIBLING name** (`/P/secret/*` takes `/P/secretive/x`) | `PATHS-AND-VALIDATION.md` → **a subtree pattern matches on its segment boundary**: three copies of §5.4's arm, one documented as equal to the bug. Call `matches_pattern`; gate `subtree_matcher_sites.rs` |
| **a grant exclude spelled `/*/…` (or a target spelled `/*/…`) does not exclude** — a subscription with `include_payload` admitted over it | `PATHS-AND-VALIDATION.md` → **a peer wildcard overlaps the peer it stands for** (-M): overlap reads `/*/` as `matches_pattern` does; a wrong `true` is allowed, a wrong `false` is the hole — and DRAFT 2's `after_peer("/*")` left one. Rows `m_rows.rs`; gate `subtree_matcher_sites.rs` |
| **a SQLite peer lists, counts or type-queries differently from a memory peer**, or its index panics on every read after one | `PATHS-AND-VALIDATION.md` → **a SQLite query matches what the in-memory index matches**: a byte-incremented range end (a panic that poisons the lock) and `LIKE` (wildcards, case). Gate `no_production_sql_matches_with_like`; parity rows on both backends |
| **a path the cohort stores that we refuse** (or vice versa), with every row green | `PATHS-AND-VALIDATION.md` → §1.4's rules have ONE site, and `char::is_control` is not it: Rust's `Cc` category takes C1, which D-16 rules **admitted**. Three of our four control tests were the wrong one, and the correct fourth is what made them read as consistent. Over-refusal is the direction a refusal row cannot see |
| an `entity://` resource target answered `403` where a sibling says `400` | `PATHS-AND-VALIDATION.md` → `normalize` is not `normalize_path`: a scheme **strip** cannot see a degenerate authority, so `entity:///x` became `/x`, was admitted, and died unmatchable at scope |
| **several unrelated cross-impl rows failing on their CONTROL at once** | `AUTHORIZATION-AND-CAPABILITY.md` → look for one shared cause first. A `grants` that was null decoded as an error and answered `400 verification_failed`; that single input blocked the control leg of **four** of go's rows and read as four defects |
| a sibling's report of our commit shows far fewer failures than our own run of it | `CONFORMANCE-GATES.md` → **posture.** They measure with operator policy provisioned; a bare `entity peer init` peer has no `*` grant. The number is useless and the **A/B against the parent commit** is not |
| **after a key handoff the old key still has the cap, or the resolver still answers it** | `AUTHORIZATION-AND-CAPABILITY.md` → *who holds a function under Q* is the heads of Q's rotation roads (`crate::holders`), never `attesting == Q`, and an ending marks every key handed off from what it ends. Gate `holder_lookup_sites` |
| **restoring a mutation and the fix (or the new rows) are gone** | `TESTING-AND-EVIDENCE.md` → `git checkout -- <file>` resets to HEAD, and your fix is unstaged work in that file. Stage before mutating; restore by the inverse edit |
| **a rule holds on every road but one, every row green** | `TESTING-AND-EVIDENCE.md` → *a rule every row reaches by INVOKING the op*: name every road in (invoked, local create, merge, handshake) and give each a row — the third shape was the local create, on a list that already named it; the fifth is **boot**: a stored record re-armed with none of its accept-time checks (subscription `load_async`, 2026-11-21) |
| a mutation applied and nothing went red, so the row looks vacuous | `TESTING-AND-EVIDENCE.md` → the rule may have **two** enforcing expressions and your mutation killed one. Asserting the mutation text exists is necessary, not sufficient: require the behaviour to MOVE |
| **a reader keeps a statement because it is LIVE** (a cert walk, a recognition, a binding check) | `TESTING-AND-EVIDENCE.md` → liveness never verifies the statement's own signature; verify it as its party's (`verify_attestation_signature`, item 26), and build the positive row on signed fixtures. Gate `liveness_is_not_validity.rs` |
| `make` fails `Permission denied (os error 13)` on every re-run while another worktree builds | `BUILD-AND-RUST.md` → shared `:Z` caches; give each tree its own `CARGO_CACHE`/`TARGET_CACHE` |
| a pinned-count gate says a site `vanished` from a file you only added a test to, or gated a test-only function in | `TESTING-AND-EVIDENCE.md` → ⛔ **a mid-file `#[cfg(test)]` blinds every scanner that truncates at the first one** (ratified 2026-11-24). Test-only code goes in the file's test module, at the END |
| **a delivery into an inbox on this peer is refused on arrival, or a subscribe is refused `deliver_token_insufficient`** | `AGENTS.md` → **a local arrival is an arrival**: the token must be rooted at the peer the uri names, granted to the publisher, and name the handler the uri resolves to (`system/inbox/*` does not cover `system/inbox`). The SDK resolves it (`delivery_handler_for`) |
| an expired request answering `capability_denied`, or a forged one answering `request_expired` | `AUTHORIZATION-AND-CAPABILITY.md` → F110's order: the deadline is judged after the signature and before the chain, and `request_expired` is its own code |
| **the code-vocabulary gate prints `NEW: []` while a new code is on the wire** | `CONFORMANCE-GATES.md` → a gate keyed on call-site **shape** is only as wide as the shapes in it; a new refusal carrier owes its shape to the scanner in the same edit (and the matcher must survive `rustfmt`) |
| a `type_system_*_match` WARN saying `optional locally, missing remotely` | `CONFORMANCE-GATES.md` → **we** are *remote*: a wire member was added here without its type-descriptor line. go's descriptors are reflected from its wire structs; ours are hand-written |
| the validator's peer dying `EADDRINUSE` a pass into a run | `CONFORMANCE-GATES.md` → `POLL_PORT`/`PI_PORT` must be **below 32768**; inside the ephemeral range a fixed listener collides with an outbound source port |
| "I am wiring an encrypted channel under the frame stream" | `WIRE-AND-ENCODING.md` → the adapter belongs at the **stream's** type, and the four properties a frame-per-message version never exercises |
| "I just rewrote a flow and want to know what I missed" | `CONFORMANCE-GATES.md` → a refusal path nobody re-read is invisible to everything but a code sweep |
| "a sibling just built this surface and I am about to measure" | `CONFORMANCE-GATES.md` → read their defect list FIRST; it tells you which of your gaps are the dangerous shape |
| "`cargo test` is hanging, not failing" | `TESTING-AND-EVIDENCE.md` → no per-test timeout exists; a hang names nothing and wedges the container |
| an architect's per-seat table says "check" or "unchanged" for your seat | `SPEC-RULINGS-AND-ROUTING.md` → a per-seat "check" is a reading done without building; build the control row. And list every `[MUST]` sentence of an item you build — item 38's last sentence went unbuilt for a round |
| resuming a round a previous session did not finish (crash, full disk, cut-off) | `SPEC-RULINGS-AND-ROUTING.md` → the watermark and the CHANGELOG entry are the writes that vanish silently; check both before anything else |
| a sibling asks whether a worker-protocol change needs a `PROTOCOL_VERSION` bump | `BUILD-AND-RUST.md` → yes, for every new variant: the v10 paragraph above the constant is the ruling; `CONTRIBUTING.md` restated it wrong until 2026-11-05 |
| "the packet says nothing I shipped moves" | `SPEC-RULINGS-AND-ROUTING.md` → a delta is against the *sibling's* tree; a withdrawal redirects the input somewhere |
| **a sibling's harness prints NOT RUN for us, run after run** | `CONFORMANCE-GATES.md` → **a capability nobody serves has no failing row.** `ecs`-only was conformant and also unmeasured: go's `plain`/`tls13` passes skipped for weeks with all four `make` verbs green. A declined option is a standing claim in someone else's tree |
| a responder's first frame arriving in the SECOND transport message | `WIRE-AND-ENCODING.md` → **one `poll_write` is one transport message.** `write_frame`'s two `write_all`s made every frame two messages, the first carrying only the 4-byte length. Legal, and visible to exactly one of the cohort's checks |
| **a count-based row that survives the mutation it was written for** | `TESTING-AND-EVIDENCE.md` → if the count derives from two near-equal constants, most inputs give the same answer under both. Pick an input where they DIFFER and size it from the constants |
| a mutated row that hangs instead of failing | `TESTING-AND-EVIDENCE.md` → deadline any read whose counterpart is a task that can die; a stall reports nothing |
| "I am implementing a channel binding and my loopback test is green" | `TESTING-AND-EVIDENCE.md` → a loopback agrees with itself under a wrong label or context. The published vectors and a sibling's `validate-peer -channel` are the instruments; say which one your row is NOT |
| an authored request with no `expires_at` answering `200` over a non-secure binding | `SPEC-RULINGS-AND-ROUTING.md` → the recorded channel name defaulted to `ecs`, so `is_secure` was true over `plain`. Thread the name from the handshake that ran; py shipped this and the packet is how we checked ours |
| a 403 on a request that should be authorized | `AUTHORIZATION-AND-CAPABILITY.md` → probes that differ from the write; the propagated caller capability is attribution |
| **a subscriber with `subscribe` but no `get` is delivered the changed path or hash** (go hole `subscribe_lean_without_get`), or an `event` notification is dropped by a reader | `AUTHORIZATION-AND-CAPABILITY.md` → **a hash is a read, and so is a path**: `hashes` or `event`, decided once with `include_payload`'s read, stored as `disclosure`, narrowed at load; `uri` is optional, so every reader must take it absent |
| **a subscription (or any operation) refused for the path FAMILY it names, under a grant that covers it** | `PATHS-AND-VALIDATION.md` → **WITHDRAWN — the sensitive-family gate**: no family is refused to a grant that covers it (GUIDE-CAPABILITIES §10 deleted); an uncovered pattern is core §5.2's `403 capability_denied`. Read a family rule against TREE §8.7 |
| a 200/disclosure on a request that should be refused | `AUTHORIZATION-AND-CAPABILITY.md` → the authorizer's subject vs the handler's derived set; two authorities that agree on every row |
| an enumerating handler (`location_index.list`) with no per-entry filter | `AUTHORIZATION-AND-CAPABILITY.md` |
| a revoke answering `404 target_unresolved` on a chain you think resolves | `AUTHORIZATION-AND-CAPABILITY.md` → rev 10's lifetime predicate: the wrong bundler requires grantees; a by-hash resolver cannot find a carried signature. (`200 cached: true` was rev 9's answer and is withdrawn) |
| a handshake token that does not expire, or one that does when the operator said otherwise | `AUTHORIZATION-AND-CAPABILITY.md` → rev 10 scopes expiry to keys no policy entry names; `default` names nobody; the reciprocal mint is a handshake mint |
| a durable remote installation that died — a continuation chain, a compute subgraph, a remotely derived role | `AUTHORIZATION-AND-CAPABILITY.md` → the installer's handshake grant is its root, so a lifetime rule reaches it; *stops lasting* is the R-1 class in the temporal direction |
| a `system/validate/` seam refused for a caller the operator did configure | `AUTHORIZATION-AND-CAPABILITY.md` → the ROOT must NAME the seam (a wildcard does not), and an advertised axis spelled `*`/absent drops the entry that names it |
| a `system/validate/` seam REACHED by a caller or a handler holding only `*` | `AUTHORIZATION-AND-CAPABILITY.md` → the clause has four doors here: a mixed `request`, the in-process sub-dispatch seam, `role:assign`, and `identity`'s controller cap. Gate `root_mint_sites.rs` makes a new mint answer for itself |
| a narrowing rule that works on the all-or-nothing input and not on the mixed one | `AUTHORIZATION-AND-CAPABILITY.md` → the narrowed value guarded the check and the unnarrowed one reached the write; assert on the bytes the peer signed, never on the status |
| a `make` verb that reports success while a sub-verb failed | `TESTING-AND-EVIDENCE.md` → `make check \| tail` returns the PIPE's exit status; read the exit from the command |
| a stored entity whose statement has quietly stopped counting | `AUTHORIZATION-AND-CAPABILITY.md` → carriage persists nothing, so the operation that binds the entity owes the signature bind |
| a token that is valid at the peer and expired on `F`, or a renewal that re-issues an expired one | `AUTHORIZATION-AND-CAPABILITY.md` → a mint stamps by the clock validity is judged on |
| a revoked key whose authority comes back, a role that returns | `AUTHORIZATION-AND-CAPABILITY.md` → S-9's configuration tier is wider than policy and deny; an unregistered party-keyed extension prints nothing |
| a caller that hangs, or a frame dropped with no answer | `WIRE-AND-ENCODING.md` → a refusal upstream of the response answers nobody |
| an error `code` that a conformant reader cannot see | `WIRE-AND-ENCODING.md` → a code is `(status, field, spelling)`, and the failure named decides the slot |
| a merge/put that returns `200` over bindings resolving to nothing | `WIRE-AND-ENCODING.md` → byte fidelity the type cannot express |
| a panic or `assert!` reachable from caller input | `PATHS-AND-VALIDATION.md` |
| twenty fixtures suddenly refused after a validator change | `PATHS-AND-VALIDATION.md` |
| a race that the in-process load test cannot reproduce | `CONCURRENCY-AND-STATE.md` → forced interleave, not `-race` |
| a stack overflow / `SIGABRT` on a received frame | `PATHS-AND-VALIDATION.md` → two walkers over the same bytes, one depth bound |
| a rule that is pinned to a constant but reached through a configurable default | `TESTING-AND-EVIDENCE.md` → a claim that holds by coincidence of a default |
| a hash or descriptor that matches go at SHA-256 and differs only at SHA-384 | `TESTING-AND-EVIDENCE.md` → the inverse: a home value reached through the floor constructor |
| a SHA-384 peer is refused at `authenticate` by go, or a validator says framing is `0x01` on a `0x00` connection | `WIRE-AND-ENCODING.md` → **the third format, ACTIVE**: framing and its signature follow the connection, not the home or the floor (G-22d-1) |
| a byte-fidelity row whose fixture just became inadmissible | `TESTING-AND-EVIDENCE.md` → strict admission can empty a fixture class |
| a refusal that moved EARLIER than it used to and broke a sibling's check | `SPEC-RULINGS-AND-ROUTING.md` → a new clause transcribed into a boundary outranks the gates that ran first |
| a reject you were told to turn into a marked/flagged state | `SPEC-RULINGS-AND-ROUTING.md` → the rejection was doing unnoticed work elsewhere |
| a sibling's `type_system_*_match` red on a type nothing here reads | `CONFORMANCE-GATES.md` → a declaration nobody reads goes wrong silently, and a positive `has(x)` check is blind in the deletion direction |
| anything under §4.0 — the `ecs` handshake, the offer/retry, transport messages | `CONFORMANCE-GATES.md` → `core/session`'s only instrument is keystone's known-answer set; assert the negative rows on LIVENESS, not on the error's name |
| a policy/grant fixture whose row passes while the feature is absent | `TESTING-AND-EVIDENCE.md` → an authorization filter between the fixture and the behaviour can empty the fixture, silently |
| a retry, reconnect or re-negotiation that works once and then never | `CONCURRENCY-AND-STATE.md` → residue is an input |
| a 100×+ slowdown on put | `CONCURRENCY-AND-STATE.md` → hot paths |
| `keep` answers `200` after the authority that retained its target is gone or replaced | `CONCURRENCY-AND-STATE.md` → a retention's lifetime is its authority's binding |
| an operation's event replaced the entity it is about, or binds where the caller's resource points | `AUTHORIZATION-AND-CAPABILITY.md` → a handler that binds where the CALLER named |
| every wire call to a handler is `403 capability_denied` and every in-process row is green | `AUTHORIZATION-AND-CAPABILITY.md` → row 1 owes a SERVE BOUND, and a fixture that supplies one cannot see it missing |
| `keep` answers `404 target_not_held` for a link of a chain `register`/`configure` stored | `CONCURRENCY-AND-STATE.md` → persisting is not retaining |
| a caller's carried-but-unbound entity decides whose synced signatures are kept | `CONCURRENCY-AND-STATE.md` → a sync keeper selects from what the write BINDS |
| **a synchronous write logs "applied" and the binding is not there** | `CONCURRENCY-AND-STATE.md` → **an awaited write polled once drops everything before its first side effect** |
| green `make test` + green `make clippy` over a defect | `BUILD-AND-RUST.md` → the cfg matrix and the package set |
| a store or SDK-barrier change green under the four verbs and wrong in a browser | `BUILD-AND-RUST.md` → **the browser stores have their own lanes**: `make test-browser`, the per-feature wasm clippy |
| `Finished … in 0.0Ns` with no `Compiling` line after a mutation | `BUILD-AND-RUST.md` → the mtime trap |
| a `Send`/lifetime wall in the SDK accessors | `BUILD-AND-RUST.md` → `'static` futures |
| a check made fail-closed, and something unrelated breaks | `AUTHORIZATION-AND-CAPABILITY.md` → the fall-through was load-bearing for an unaudited registration writer |
| a fail-open fixed, and a listing starts returning MORE | `AUTHORIZATION-AND-CAPABILITY.md` → the fast-path guard keyed on the same condition |
| a connect-path rule that works in the handshake and nowhere else | `PATHS-AND-VALIDATION.md` → `is_connect_path` misses the qualified §4.3 spelling |
| a liveness loop that pings once and goes quiet, or every other tick | `SPEC-RULINGS-AND-ROUTING.md` → the `[SHOULD]` introduced what the `[MUST]` prevents |
| you fixed a scanning rule and the trackers still look clean | `SPEC-RULINGS-AND-ROUTING.md` → correcting a control does not correct the readings taken under it; re-take them |
| a ruling landed at one end of a connection and the other end starts failing | `SPEC-RULINGS-AND-ROUTING.md` → a both-ends loop cannot land one end at a time |
| a byte-fidelity check that went red the day an admission rule landed | `TESTING-AND-EVIDENCE.md` → strict admission retires every non-canonical fixture, and the replacement must be measured |
| a fidelity fixture you picked off a suggested list | `TESTING-AND-EVIDENCE.md` → every candidate on arch's list survives our codec; run `to_ecf(from_reader(b)) != b` before trusting one |
| the cross-impl validator will not start, or a sibling's gate "broke" | `CONFORMANCE-GATES.md` → fixed ports, host-wide; contention presents as a peer defect |
| one check in a 1600-check run failed once | `CONFORMANCE-GATES.md` → an intermittent is not a flake until located; report the runs, not the best one |
| a test about scopes, frames or compute fails and never mentions peer-ids | `PATHS-AND-VALIDATION.md` → `0.8.3.21` retired fabricated placeholder ids; the breakage is a DENY naming the wrong subsystem |
| a path-scope wildcard behaving more narrowly than you expected | `PATHS-AND-VALIDATION.md` → §5.2's id-scope prohibitions are not §5.4's wildcard set; path `*` is peer-scoped, id `*` is universal |
| a required wire member that every one of our own tests is happy about | `AGENTS.md` → an `Option` on a required member is invisible to a uniformly permissive cohort; make it a bare field |
| a green row you cannot make fail, on a detector | `TESTING-AND-EVIDENCE.md` → two defects cancelling; a detector owes a false-positive control |
| a whole suite still green after you added a gate to the path it covers | `TESTING-AND-EVIDENCE.md` → a file of refusals cannot see a refusal that moved; add the positive control first |
| sixty fixtures red after a context field was added | `AUTHORIZATION-AND-CAPABILITY.md` → a hand-built context declares a dispatch kind it never chose; name the kind, do not fill the field |
| a grant void here and honoured at a sibling, on identical signed bytes | `WIRE-AND-ENCODING.md` → *"is this a peer-id"* reads §1.5's tables; *"must I verify it"* reads local support |
| a path segment under an unimplemented key type admitted as addressable | `WIRE-AND-ENCODING.md` → `has_declared_form` is not *implemented*, and Reserved codes have declared forms |
| a ruling that CONFIRMS an argument your comment already made | `WIRE-AND-ENCODING.md` → the reasoning beside a check is not the check; re-read the predicate |
| a `pub fn` more permissive than the spec, with a green test over it | `TESTING-AND-EVIDENCE.md` → a deleted rule produces no task, so the tests keep it |
| a gate reordered and the suite green in BOTH orders | `TESTING-AND-EVIDENCE.md` → to test an order the input must fail both gates |
| one classifier, two codes, and nine green negative rows | `TESTING-AND-EVIDENCE.md` → a negative corpus can be biased toward the hidden branch |
| a sibling reports a code "not found in any spec" and you emit it | `CONFORMANCE-GATES.md` → a literal grep misses the `CODE_*` constant hop, and English words return prose |
| you respell a crate's own `CODE_*` constant and no vocabulary gate notices | `TESTING-AND-EVIDENCE.md` → instance table: a constant defined in several crates resolved by name, first match |
| go's `validate-complete.sh` must run at go's tip without touching go's checkout, or the image came out `-dirty` mid-run | `CONFORMANCE-GATES.md` → *running go's full harness from an EXPORT* |
| a seat asks you to "check yours" and a doc comment says the check runs | `TESTING-AND-EVIDENCE.md` → *a comment can say a MUST runs when nothing implements it*: open the function |
| an error `code` at 401 / 409 / 429 / 503, or any status at 502 | `CONFORMANCE-GATES.md` → §3.3's Default-code force, and 502 is in no row |
| a new authority added to a check, and every existing row still passes | `AUTHORIZATION-AND-CAPABILITY.md` → they all live in the cells where the two authorities agree |
| "where does this ceiling / row-1 check belong?" | `AUTHORIZATION-AND-CAPABILITY.md` → a shared helper cannot decide the row; the three entitlement shapes that are not row 1 |
| a standing capability refused with *granter unresolvable* | `AUTHORIZATION-AND-CAPABILITY.md` → a locally-armed authority has no envelope; the dispatcher owes the granter entity |
| a granted cap still live after its authority is revoked, or a revoked cap re-minted | `AUTHORIZATION-AND-CAPABILITY.md` → a slot is where a cap is bound, not the index of what was granted; a millisecond does not make a mint unique |
| a capability admitted at install and refused at its first advance, or by a pre-flight and not the far side | `AUTHORIZATION-AND-CAPABILITY.md` → relaxing a shared refusal moves an obligation onto every caller |
| a confined statement refused alone and accepted as a chain link | `AUTHORIZATION-AND-CAPABILITY.md` → "under `public/`" has one statement (`lifecycle::under_public`) |
| a handler serves (or fetches) an entity because the request NAMED its hash and the store holds it | `AUTHORIZATION-AND-CAPABILITY.md` → a hash the caller names is authority to nothing: admit the leaf from the grant before anything is read |
| a closure apply answers `scope_unreachable` for a binding the store holds, or a continuation `install` is `404 dispatch_capability_not_found` for a capability the peer holds | `AUTHORIZATION-AND-CAPABILITY.md` → a closure the request names, and a capability it names, admit nothing by being held: supply the binding / carry the capability in `included` (N4 is this evaluation's own closures only) |
| `eval`, an entity-native handler or a reactive re-evaluation answers `compute/error{not_found}` for a program node the store holds (an operand, a `lookup/hash` target) | `AUTHORIZATION-AND-CAPABILITY.md` → **being a compute type admits nothing** (A-67 §15.4): supply the node, or bind it where the evaluation's authority (caller cap / handler grant / installation grant) may `get`. A row's fixture: `bind_program` |
| a `local/files` content-mode `write` is `404 content_not_found` for a blob the store holds, or a handler other than CONTENT asks whether a caller may read a content leaf | `AUTHORIZATION-AND-CAPABILITY.md` → a content hash another handler names is admitted by CONTENT's predicate, under CONTENT's ceiling: carry the blob and chunks, or ingest them; call `admit_content_leaf` with `content_serve_bound()`, never `ctx.serve_bound` |
| a row asserting *the binding did not move* stays green with the check it guards deleted | `TESTING-AND-EVIDENCE.md` → a rebind that writes a byte-identical record is invisible; make the first record differ (an old disk time), then mutate with `--no-fail-fast` |
| a reverse write rewrites a file with its own bytes when the remote blob is chunked differently, and only with the stat cache warm | `WIRE-AND-ENCODING.md` → a cached hash settles *differs* only under the incoming blob's chunking; L-2 compares under the bound blob's |
| a REVISION op takes a version/snapshot/base hash, or a revision row goes `404 version_not_found` after `li.set(head, older)` | `AUTHORIZATION-AND-CAPABILITY.md` → a version the caller names is admitted only from the named prefix's history (`admit_version`; an orphaned version is outside it) |
| **a merge conflict where one side calls a function's new shared home and the other rewrote its old body** | `BUILD-AND-RUST.md` → **merging parallel agent branches**: apply the edit in the new home, keep the call, re-pin the site gate |
| **we reported an item "built" because a counterpart's instrument went green** | `TESTING-AND-EVIDENCE.md` → **"built" checked against an instrument covers only its rows**: list the counterpart's build sites, one commit each |

## Adding to this directory

- **One file per part of the system.** Never `MISC`, `NOTES`, `TIPS`, `GOTCHAS` —
  a file named for a category of feeling accepts anything and becomes the next
  catch-all.
- **Supersede, do not append.** Git holds the history; an entry that has been
  overtaken is edited, not annotated.
- Point at code — `file:line`, a symbol, a test name. Never paste a secret or a
  matched scan finding: name the `file:line` and describe the shape.
- **Both directions have to agree**: a file here is listed above, and everything
  listed above exists. Every file is declared in `CANONICAL-DOCS.toml`.

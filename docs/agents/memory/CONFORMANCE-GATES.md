# Reading a cross-impl run

> What a green category, a passing gate, a WARN, a SKIP and a FAIL detail line are each evidence of — and the several ways a run can say `clean` about a surface it never touched.

Working memory for `entity-core-rust`, indexed from
[`INDEX.md`](INDEX.md). Entries are **findable by symptom** — the bolded lead
sentence is the shape you arrive with. Each carries its mechanism, its
enforcement point, and its provenance (the promotion ladder needs the source
commit; that is provenance, not session narration).

**An entry that could become a check SHOULD become one — and is then deleted
from here.** Memory is where a finding waits while it is still only prose.

## What the outside measurement sees that a green local suite cannot

- **Four of five defects in one build were in code that was green, reviewed and covered by
  passing tests written minutes earlier.** *(Ratified: a second shape of the
  cohort-blindness class, 2026-10-07, building step 1 of the post-`0.8.3.25` proposal.)* Step 1 of the post-`0.8.3.25` proposal
  went from 19 F to 0 F only after `validate-complete.sh rust` ran twice; the first run
  measured 15 F, of which **10 rows were regressions the build had introduced**. The five
  causes, each with why nothing here could see it:

  | cause | why the local suite was blind |
  |---|---|
  | `is_revoked` runs **before** §6.5's signature ingest, so a multi-granter root's signatures were not bound yet and the count read it as revoked | the ordering is a property of the **dispatcher**; every unit test hands `is_revoked` a store that already holds everything |
  | a hand-rolled `params` decoder read a shape the sibling does not send | **the fixture was wrong the same way**, so encoder and decoder agreed — the canonical instance of `AGENTS.md`'s *"same-side round-trip tests pass with the wrong shape too"* |
  | a guard that evaluated to a constant (see `TESTING-AND-EVIDENCE.md`) | the row that drives its own subject passes under both readings |
  | `tree:put` straight at a signature slot bypassed the S-10 choke point | the choke point and its nine tests were green; the sixth way in was an ordinary tree write with a capability |
  | S-13's `constraint_keys` is owed by **compiled** handlers, which have no stored manifest | the item's text says *"the stored `system/handler`"*, and a registry-resolved built-in has none |

  ⭐ **The pattern across all five: each was a property of a SEAM** — dispatch ordering, an
  encoder/decoder pair, a collection's indexing, a write path, a resolution source — and a
  unit test that owns both sides of a seam cannot measure it. Enforcement: for a wire-shape
  or authority change, the measurement is the sibling's validator and nothing else counts;
  and **run it before you believe a green suite**, not after.

- **Measure with `-category` first, not with the full script.** *(Same day.)*
  `validate-peer -addr <a> -category security` is ~12 ms against ~70 s for
  `validate-complete.sh`, gives the same per-arm detail line, and does not hold the
  fixed ports another seat may be waiting for. With `peer-manager start --name <n> --type
  rust --debug` and `peer-manager logs <n>`, a `tracing::debug!` at each arm of a refusal
  predicate turns *"the row is red"* into *"the predicate declined at step 1 because the
  params did not decode"* in one cycle. ⚠ **A predicate that returns "not applicable" and a
  predicate that was never written produce the identical observable**, so a declined arm
  that logs nothing costs a whole measurement cycle to distinguish — which is what it cost
  here. The full nine-pass run is for the *claim*, not for the *search*.

## A ledger's adjective is not a severity

- **A ledger's description of an item is not evidence about its severity — a "one-line
  hygiene fix" can be a scored cross-impl FAIL.** *(Candidate: bit us once, `6c889df`.)*
  Cohort item R-17 rode the board as *"rust's one-liner"* (a `type_ref` reading `core/entity`
  where REGISTRY §4.3's own table names the precise token). Landing it and then reverting it on
  the wire scored `type_system` **431/438 · 1F** — it had been a live scored failure against us
  the whole time, because the sibling that fixed it first makes its descriptor the one every
  seat is compared to. **A cohort item touching a *published contract* — a type descriptor, an
  advertised handler interface, a status code — is measured by a check somewhere; find the
  check before you accept the ledger's adjective.** Enforcement: `grep -rn <symbol>
  cmd/internal/validate/` in core-go for the item's surface, and if a check names it, report
  the item's state as that check's verdict rather than as the ledger's wording.

## Agreement is evidence only if each seat measured the condition

- **N impls agreeing is evidence only if each one measured the stated condition — check that the
  harness transmits the vector's preconditions before you read agreement as convergence.**
  *(Candidate: bit us once, 2026-08-22, caught before the report went out.)* The 362-vector
  cross-bless would not lock; the single vector was `cv9a` (`map` contains `depth_exceeded`), and the
  harness's own §4 classifier read *"one-differs → core-go's bug"* from rust + py + the frozen
  emission's disagreement. **The attribution was backwards.** The control that settled it was driving
  **go's own peer** over the wire and cross-blessing it against go's *in-process* emission: go
  disagreed with **itself**, and the three "agreeing" peers all matched go-over-the-wire. Mechanism,
  proven by construction at both ends rather than inferred from the vote: the driver encodes exactly
  one budget key (`{"budget": Operations}`), **`Depth` is never transmitted**, and §5.2 has no request
  field for evaluation depth at any seat — so every wire emission ran the vector at
  `PEER_DEFAULT_MAX_DEPTH` (1024) instead of its declared 24, and its 60-level element never tripped.
  Three emissions from one harness that drops the same precondition are **cohort-consistent by
  construction**, which is exactly the case the standard's *"cohort-consistent, not independent
  convergence"* warns about — here wearing the shape of a majority verdict against the one emission
  that was right. **Enforcement:** for any vector whose outcome turns on a declared precondition
  (budget, depth, clock, capability constraint), enumerate that precondition against the fields the
  driver actually **encodes** before citing a lock or filing a divergence; when a cross-bless does not
  lock, **run the sibling against itself over both routes** — it is one extra emission and it
  distinguishes "their evaluator" from "the transport" in a single comparison. Corollary, and it is
  about our own back-catalogue: `worked/recurse/tail-sum` pins `Depth: 16` and has locked in every
  wire bless we ever reported, but its recursion is *tail* and 5 levels deep, so it passes at 16 and
  at 1024 alike — **every "N/N LOCKED" we have published over route B was silent about the depth
  axis.** Not wrong; narrower than it read, and a report should say which.
- **A failing cross-impl check is a hypothesis about which peer is wrong, not a verdict —
  and the pressure to converge runs toward whoever wrote the check.** *(Candidate: bit us
  once, `479de51`, caught before landing.)* `registry.v15_dispatch_grammar` failed against
  us. The matcher it names was correct; the failure was §4.1 step 2's **filter** semantics,
  where the paragraph has two clauses that contradict each other and the two seats each
  implement one. Converging looked like closing a divergence and would have adopted a
  reading that contradicts a plain normative sentence — *"backends with [an entry] are
  consulted ONLY when the pattern matches"* — on the surface §4.1 calls the primary privacy
  mechanism. **Before changing code to turn a sibling's check green, name which sentence
  each behaviour follows from.** If both readings have text, it is a spec question and it is
  routed, not settled by whoever shipped the check first — the same call arch upheld for
  core-go one field over. Two further things the near-miss taught: state the argument
  **against** your own reading in the routing (ours makes §4.1's catch-all MUST evadable by
  omitting a row, which is the strongest case for theirs), and **pin both sides in tests**,
  so whichever way it is ruled exactly one test flips and neither reading is accidental.
  **Vindicated, 2026-08-19 (`898e55b`)** — and by the outcome the rule predicts rather than
  by a second bite, so it stays a candidate. Arch ruled both routed registry items and
  **neither seat's reading survived either one**: the §4.1 filter is now a pure function of
  the name (our row 1 lost on the argument we filed against ourselves; go's no-match fallback
  lost too) and `name_constraints` is §4's one matcher (go's and py's filing, our divergent
  side). Converging on the sibling would have shipped a reading the spec later withdrew, in
  both directions. Two additions the landing earned: when the ruling arrives, **run the
  mutation on the pins** — reinstate each withdrawn branch and confirm exactly one test goes
  red, because "one flips" is a claim about the tests, not about the ruling (three runs here,
  one failing test each). And **ask for a ruling, not for a winner**: both seats asked "which
  of us?" and the answer was a third reading, because the defect was that one paragraph
  answered the question twice — a routing that offers only two options invites ratifying half
  of a sentence that should not have been written.

## A DECLARATION nobody reads goes wrong silently, and a positive check cannot see it

- ⛔ **A served type that declares a DELETED member is invisible to this entire
  tree, and `assert!(registry.has("x"))` over a list is why.** *(Candidate: bit
  us once, 2026-10-14, found by reading §3.8 against the code rather than by any
  test.)* `system/protocol/connect/hello` declared a `nonce` that `0.8.3.26`
  retired, plus a `compression` and an `encryption` §3.8 **never** listed;
  `authenticate` declared a `nonce` and was missing five members. 2,966 tests
  were green across all four lanes. **Nothing in the tree reads
  `hello.compression`, so no code path could fail**, and a missing *declaration*
  breaks nothing locally either — the only instrument that sees any of it is
  `entity-core-go`'s `type_system.type_system_protocol_connect_*_match` and its
  *"N ratified-core types missing from remote"*.
  ⭐ **The mechanism is the shape of the check, not the diligence of the author:
  a positive membership assertion cannot see a field nobody named.** The old
  test asserted a list of names were present; every deleted member was outside
  the list, so it passed. **Enforcement:** `core/types/tests/connect_types_match_3_8.rs`
  compares each type as a **closed set** of `(member, optional)` pairs, so an
  ADDED member fails too and whoever adds it must name the spec line.
  ⚠ **Generalise the shape, not the instance:** any gate written as *"these are
  present"* over a published descriptor is blind in the deletion direction. A
  served type, a manifest's operation list, an advertised interface and a
  `CANONICAL-DOCS.toml` entry are all that class. ⚠ **And a served type is
  PUBLIC SURFACE** (`AGENTS.md`), so this is not cosmetic: the `nonce` member
  told a conformant counterparty to populate a field for a challenge the
  protocol no longer issues.

## The §4.0 session layer's only instrument is keystone's known-answer set

- ⭐ **`core/session` is gated against three independent implementations, and
  nothing else in this repo can see a byte of it.** *(2026-10-14, the crate's
  first build.)* go's `validate-complete.sh` drives frames **inside** a session
  and never observes the handshake that carried them; all four `make` verbs are
  same-side, and a same-side round trip passes with the wrong shape. The gate is
  `entity-core-keystone`'s `ffi-generator/c-abi/conformance/session-vectors-draft.json`,
  vendored to `test-vectors/v1/session-vectors-keystone-r14.json` and asserted
  field by field in `core/session`'s `keystone_known_answer_vectors` module:
  prologue, `M1`, `M2`, `h_after_m1`, the binding `h`, both `Split()` keys, the
  `retry_k1` derivation and the seven transport rows **in order and per
  direction**. The input seeds are
  `ffi-generator/c-abi/spec/SESSION-VECTORS-DRAFT.md`'s table.
- ⚠ **The independence claim is bounded, and the bound is in the module.**
  keystone's C (libsodium) and Rust (RustCrypto) codecs were written
  independently of each other and agree on all 60 fields; `entity-core-go`'s
  `nnhfs-vectors-go.json` agrees on the handshake, `retry_k1` and transport
  fields; the transport rows also equal a raw ChaCha20-Poly1305 recomputation.
  **We share `ml-kem` 0.3.2 with keystone's Rust codec** — so agreement with the
  C set and with go's is what carries independence here, and agreement with
  keystone-rust alone would be two seats on one library ([ADR-0012]'s cohort
  rule).
- ⚠ **Assert the negative rows on LIVENESS, not on the error's name.** §4.0 cuts
  two populations that look alike and are not: a protocol failure *"ends the
  session with no byte sent"*, a caller mistake does not — and tearing down a
  live session over local API misuse would hand any misuse a denial of service.
  keystone records `-10` for the fourteen terminal rows and `-1` for the four
  caller ones; our gate checks `SessionError::is_terminal()` **and** that
  `Session::is_dead()` agrees, then proves the session still works and is still
  at nonce 0 after each caller refusal.
- ⚠ **The crafted-negative controls are not optional.** `SESSION-VECTORS-DRAFT.md`
  requires that *"each crafted refusal has a control"*: without opening crafted
  `01 61`, `01` and `02` successfully, a broken crafting helper makes all
  fourteen terminal rows pass for the wrong reason.

## A green category is not evidence about a surface it does not check

- **A green category is not evidence about a surface the category does not check.**
  *(Candidate: `479de51`.)* `revision 103/103`, `history 34/34` and `type 27/30` were green
  in the same run that carried this packet's REVISION §4.4.18, HISTORY §6.2 and TYPE §4.6
  work — and `validate-peer` has **no** check for merge specificity, `HIST-CONFIG-SPECIFICITY-1`,
  or `type_pattern`. Enumerate the checks by name before citing a category total as
  cross-impl verification of what you changed (`grep -rn <vector-id> cmd/internal/validate/`);
  `registry_issuer` **did** carry `set_issuer_policy_max_ttl_ceiling`,
  `register_ttl_clamped_to_max` and `renew_ttl_clamped_to_max`, so the TTL half is
  wire-verified and the other three surfaces are in-tree only. Report the difference.
  **And one level OUT, at the multi-pass GATE: a pass can exit 0 without running.** *(Candidate:
  bit us once, 2026-09-01, caught by reading the pass line.)* `validate-complete.sh rust` reports
  `PASS 4 exit 0 (relay_store_bounds, §8.1 armed)` — and PASS 4 never scored us, because
  `startRustPeer` does not forward `--relay-store-retention-ms`, so both rows report
  `SKIP [excluded from scoring]` and the pass exits 0 **trivially**. An exit code is a claim about
  the checks that *ran*; a harness that cannot arm your peer produces the same 0 as a clean sweep.
  We had just landed §8.1, so citing that 0 would have read as confirmation of the thing it could
  not see. **Enforcement:** for any posture-gated pass, grep the run for the category's rows and
  confirm they are `PASS`, not `SKIP` — and when the harness cannot arm you, drive the category by
  hand against a peer you started with the flags, report *that* number, and say at the report that
  the gate's pass is structural. Then hand the sibling the flag names so the gap closes.
  **(Closed 2026-09-03: the harness forwards the flags now — PASS 4 scores `2P/0F/0S` on
  `v1_retention_clamp_beyond_ceiling_live` and `v2_retention_clamp_null_takes_ceiling_live`.
  The entry stays because the check that caught it — read the ROWS, not the exit code — is
  the transferable part.)**
  **⚠ RE-OPENED 2026-09-13 and CORRECTED the same day. The re-opening was WRONG, and the
  way it was wrong is the entry's most useful level: a row name belongs to a PASS, and the
  same row is DECLARED in several passes where SKIP is the correct answer.** The re-opening
  reported both §8.1 rows as `SKIP [excluded from scoring]` and concluded PASS 4 exits 0
  trivially. Driven at `155a6b8` (image label `dirty=false` at HEAD, `ps` confirming
  `--relay-store-retention-ms 3600000` on the peer): `relay_store_bounds` scores **2P/0W/0F/0S**
  standalone, and in a full `validate-complete.sh rust` run **PASS 4 scores 2P/0F/0S** while the
  whole gate exits `PASS 0..5, all 0`. The two `SKIP … [excluded from scoring]` lines are real
  and are **PASS 1's** — the log's only two, at line 4305 of 10295, between the `==> PASS 1/2`
  and `==> PASS 1b` banners, where the gate excludes the category **by design**
  (`PASS4_ONLY="relay_store_bounds"`, whose own comment says *"the surface is UNARMED on this
  target, not covered"*). The 2026-09-03 closure was correct the whole time; what the
  re-opening actually found was its own grep crossing a pass boundary.
  **So the rule the previous entry drew — *"a closure note is a claim with an expiry date"* —
  is true and was the wrong lesson to draw from this evidence, and drawing it is what made a
  correct gate read as a live defect for a day.** The rule that survives is one level finer
  than *read the rows, not the exit code*: **a row is `(pass, check, verdict)`, and a
  `grep <check_name>` returns every pass that DECLARED it — including the passes whose whole
  purpose is to leave it unarmed.** Enforcement, and it is one command:
  `grep -n '^==> PASS' <log>` first, then attribute each row to the banner above it; a
  posture-gated category will legitimately SKIP in every pass but its own, so *finding* a SKIP
  for it proves nothing and only the row under **its** banner is evidence. And before
  attributing a harness observation to your peer at all, reproduce it standalone —
  `peer-manager start --type <impl> <the posture flags>` + `validate-peer -category <one>` is
  ~2 minutes and it is what separates *"our peer does not enforce this"* from *"I read the
  wrong twenty lines."* **The transferable half of the original entry is unchanged: never cite
  a posture-gated pass's exit code.** The half about closure notes is withdrawn as unearned
  here — it was inferred from a misread, and an anti-pattern entry grounded on a
  misattribution is worse than none.
  **Fifth level, and it is the one a green run actively conceals: a sibling's check may be a
  `[self]` check, measuring the harness's own implementation inside a run nominally scoring
  YOURS.** *(Candidate: bit us once, 2026-09-10 — caught by reading the row's marker while
  looking for something else.)* §4.5a **item 1a** pins the `system/peer` identity entity to the
  ECFv1-SHA-256 floor unconditionally. go's `hash_format_sha_384_1` covers it, including the
  negative half (*"authoring `system/peer` under 0x01 is refused"*), and it PASSed in our
  `validate-complete.sh rust` run — while our `Entity::new_with_format` accepted it and
  `core/types::PeerData::to_entity` authored the identity under the **home** format, which on a
  `--hash-type sha384` peer is exactly the defect the rule exists to prevent. go's harness is
  honest about it (41 rows print `[self]`, and `result.go` says outright that a PASS there in a
  run against rust proves nothing about rust) — the failure was ours, for reading a green row as
  being about us.
  **And the class is structurally invisible on the wire, which is why it can only ever be a
  `[self]` check.** A non-floor identity entity is well-formed; it carries a *second*
  `content_hash` for the one value item 1a exists to collapse, and both sides of every downstream
  `grantee` / `granter` / `signer` comparison are then wrong the same way. Nothing fails. That is
  the same-side round-trip pitfall raised to the level of an entire seat, and no cross-impl probe
  at any seat can catch it.
  **Enforcement:** `grep -n '\[self\]'` the run before citing any row as evidence about your
  peer, and for each self-check ask what the equivalent code in **your** tree does — the row's own
  declaration names the rule, which is enough to go read it. And when the rule is *"this value may
  only ever be built one way"*, put the refusal in the **constructor**, not at the call sites: a
  per-call-site obligation is one no gate enforces and every new caller re-opens. Teeth:
  `system_peer_is_refused_at_any_format_but_the_floor` (`core/entity`), whose control — an
  ordinary CONTENT entity at SHA-384, which §4.5a item 2 permits — reddens if the guard is
  written type-blind.
  **And one level BELOW the row: read the row's DETAIL LINE, because a harness failure wears the
  vector's name.** *(Candidate: bit us once, 2026-09-09, cost one wrong bisect plan.)* A
  `validate-complete.sh rust` run came back with six `peer_issued` FAILs reading
  `REG-PEERISSUED-RESOLVE-1 — by-name → binding → verify against the pinned registry key`,
  `…-VERIFY-FAIL-1 — §2.1 step 3 MUST`, and four more — a coherent, spec-shaped story about the
  registry chain, in the same run that landed a change to outbound dispatch authorization, which
  is exactly what a live-fetch vector would exercise. Every one of them was
  `bind: address already in use` on the `PI_PORT` we had picked: the fixture bundle could not
  listen, so nothing was measured. **A FAIL names the check that did not pass, not the reason**,
  and the reason is on the indented line under it. Enforcement: before attributing any cross-impl
  FAIL, `grep -A 1 '  FAIL '` the report and read the detail; a message naming a socket, a path,
  a build or a timeout is harness state, not a verdict. Corollary on the port rule already
  recorded above — *"pick free ports"* means pick them **freshly measured**
  (`socket.bind(('127.0.0.1', 0))`), not plausibly-high; a guessed port that collides does not
  announce itself as a collision.
  **And the third level: a harness TOLERANCE encodes the pre-ruling answer, so the first seat
  to land a ruling is the seat that turns it red.** *(Candidate: bit us once, 2026-09-03,
  predicted-by-nothing and found only by running the gate.)* Our 501 slot sweep made
  `op_converge_roundtrip` / `op_adopt_roundtrip` / `op_reconcile_roundtrip` go **WARN → FAIL**.
  Not our defect: `checkOptionalOp` (`cmd/internal/validate/typeext.go`) tolerates an
  unimplemented TYPE §7.4–§7.6 MAY op **only at `status == 400`**, under a comment reading
  *"Implementations that don't ship the op emit `unknown_operation`"* — the exact pair 0.8.2.7
  retires. go cannot see it: go **implements** all three, so that branch is unreachable
  against go, and go's own `system/type` default already answers `501 unsupported_operation`
  (`ext/type/handler.go:85`) — the harness contradicts the peer that ships it. Same family as
  the descriptor bite (*"the first seat to land goes red, and that is the check working"*),
  with a sharper cause: there the check compared us to a sibling's table, here the check
  **hard-codes a value the ruling deleted**, and the seat that owns the check is immune.
  **Enforcement, and it is one grep that would have predicted both this and the `reachability`
  tolerance:** when a ruling changes a code you EMIT, grep the sibling harness for the **old**
  token before running the gate — `grep -rn '<retired_code>' ../entity-core-go/cmd/internal/validate/`
  — and read every hit for a tolerance keyed on the pre-ruling answer. A red row you predicted
  is a routing item with a one-line fix attached; the same row discovered by the gate is an
  hour of deciding whether to revert.
  **Fourth level, 2026-09-04, and it is the tolerance's mirror image: a NEW check can classify a
  conformant absence as a SCORING SKIP, so the gate exits 1 on a category with zero failures.**
  Same file, same three ops, one commit later. go's `runMissingType404` (`typeext.go`) probes the
  §7.4–§7.6 MAY ops for `404 type_not_found` and returns `SkipCheck` when the peer answers 501 —
  and *"a skip counts as a failure"* is the suite's own rule, so we score `27P/3W/0F/3S` →
  `Result: FAIL (un-allowlisted skips)` while go scores `33P/0F/0S` → `PASS`. **The harness gives
  the identical response two verdicts in one run:** `classifyOptionalTypeOp` calls the same 501
  WARN (*"acceptable for the §12.2/§12.3 MAY op"*) on the row directly above. Not a defect of
  ours and nothing to converge — but a red *gate*, not a red row, and the difference matters when
  someone cites an exit code. The author is immune for the same structural reason as the
  tolerance above: go implements all three, so the 501 arm is unreachable against go. **So the
  rule generalises past tolerances: when a sibling lands a check against a surface you
  legitimately do not implement, run it before they relay it, and read the disposition their
  harness assigns your absence — WARN, SKIP-that-scores, and SKIP-that-does-not are three
  different outcomes and only one of them is "conformant."** The report that clears you will say
  the check *"SKIPs cleanly"*; the run says whether clean means exit 0.
  **The same holds *inside* a check, and that half is newly earned (`898e55b`).** A
  multi-row check short-circuits at the first failing row, so a FAIL is evidence about **one**
  row and silence about the rest — including rows measuring the *same* defect. go's
  `name_constraints_grammar` reported us FAIL at row 1 (`?` read as a wildcard) and their
  report says outright that rows 2 and 4 "were not reached"; both were **also** wrong here,
  and row 4 was wrong in a way their rationale does not describe — the row exists because a
  shell-glob fails it by *erroring* (go 500ed), while our POSIX matcher failed it by
  answering, refusing the literal name its own policy names. **Fix the defect the rows
  describe, not the row that turned red**, and when the failing row is fixed, re-run for the
  rest rather than reading one green line as the whole check.

## Published descriptors and fixture corpora

- **A ruling that changes a PUBLISHED DESCRIPTOR cannot be landed seat-by-seat — the first
  seat to land it goes red, and that is the check working, not a defect.** *(Candidate: bit us
  once, 2026-08-21, caught on the wire and backed out the same session.)* C-11 Corner 2 (D3)
  narrows `system/compute/concat-args.collections` from `array_of system/hash` to a scalar. We
  implemented it from the routing's §4 worklist; `cargo test`, `clippy` and `make features` were
  all green, and `validate-peer -category type_system` scored **1F** on
  `type_system_compute_concat_args_match`. The check compares our *published* descriptor against
  **the sibling's local type table** (`allLocalTypes` → `compareTypeDefsOutcome`), so a descriptor
  edit is a divergence the moment one seat makes it and until the last seat does. Two things this
  earns, and the second is the one that generalises:
  - **The grep that says "not scored" has to match the check's *construction*, not its name.**
    `grep -rn concat-args cmd/internal/validate/` returned nothing and we read that as "no check
    names this surface" — but the check name is **generated** (`"type_" + sanitizeName(def.Name) +
    "_match"`), so no literal ever appears. For a per-item check, grep the **loop that declares
    it**, not the item. This is the same "published contract is measured somewhere" entry as R-17
    above, failing from the other direction: there the ledger's adjective was wrong, here our own
    absence-proof was.
  - **DRAFT is a status, and it binds.** The proposal carrying D3 is `Status: DRAFT` targeting
    v3.27, and the standard says implement the **landed** spec, not an in-flight proposal — arch's
    own packet said *"do not implement from this packet's prose"* two sections after the worklist
    that asked for it. When a routing's worklist and its "what arch still owes" table disagree,
    the **spec's landed text wins** and the disagreement is the thing to report. Ship the
    behaviour a ruling calls existing non-conformance (Corner 1 was explicitly ungated: the
    asymmetry violates the *landed* §2.4); hold the ones that edit a declaration until the fold,
    and say so at the code with the measurement attached.
- **A cross-impl vector suite is a fixture set — re-bless at every new SHA, because "we blessed
  at N" says nothing about N+3.** *(Candidate, same session.)* We reported `352/352 LOCKED` and
  routed it as the evidence for C-6. go then seeded CV-7a/b/c (→355) and CV-8a/b/c (→358), and
  bisect at our own `145cd1c` measured **3 two-way**, not 0: `cv7c` (a real, un-caught defect —
  `concat` answered `type_mismatch` where an error *sub-collection* must short-circuit), `cv8a`,
  and `sweep/0281` — **a vector nobody named in any routing**, which the same fix closed. The
  defect was live under a green PASS for the same reason go's was: *the two readings agree
  everywhere the fixtures live.* **Enforcement:** a corpus SHA in a report is a claim with an
  expiry date. Before citing a LOCK as evidence, re-generate and re-bless at the sibling's current
  freeze; and when a bless comes back dirty, **bisect before attributing** — `git stash` →
  `peer-manager start` → emit → cross-bless is ~4 minutes and it is the difference between "this
  is pre-existing" and "I measured that this is pre-existing." Both of ours turned out to be
  pre-existing; the run is what makes that sentence worth anything.

## Declared exclusions

- **A declared exclusion whose ground is "nothing installs it" is a gap wearing an exemption —
  register the surface and let the wire tell you what it was hiding.** *(Candidate: bit us once,
  2026-08-22.)* `CONFORMANCE-EXCLUSIONS.md`'s substitute entry rested on two grounds: Ruling 4
  (`claimed_source_peer_id` is dispatcher context, not a wire field — a property of the *protocol*,
  cohort-convergent, a real exclusion) and *"nothing installs the surface"* — exhaustively true, and
  **not an exclusion ground at all**. The second one is the shape our own charter already names, a
  surface present in the tree and absent from the substrate, and writing it into the exclusions doc
  is how it survived: `substitute 0P/**1S**` read as *declared* rather than as *undone*, and a skip
  counts as a failure. It was the sole reason this implementation's release gate exited 1 while go's exited 0.
  **Wiring it (one `builder.handler(...)` line) turned an unmeasured surface into `5P/3F`
  immediately, and a fourth defect surfaced while fixing those three.** All four had been shipping,
  invisible, behind a fully green in-tree suite:
  - §2.3's `entry` travelled as a **`bstr`** where go (`Entry entity.Entity`) and py (a dict) both
    carry the entity as a **value**, so every cross-impl call died at the first field. Our encoder
    and our decoder agreed with each other — the same-side round-trip pitfall already stated at the
    top of this section, realized as completely as it can be, because no cross-impl caller existed
    to disagree.
  - The §7 plaintext refusal answered **400** where it is a **403** (an authorization decision about
    the scheme, not a malformed request).
  - §2.2's *"`content_url_prefix` is REQUIRED, no derivation default"* was implemented as a
    derivation — and then, after the absent case was fixed, **still failed on the empty-string
    case**, because go's `TransportEndpoint` carries no `omitempty` and "unset" arrives as
    `Some("")`. *"Absent and empty are the same fact"* is already a rule here for optional arrays;
    it binds a REQUIRED string too, from the other direction — both mean "the publisher committed
    to nothing", and refusing only `None` let the empty string fall through to the scheme gate and
    report the **wrong defect**, which is what kept the check red through a fix that looked complete
    in-tree.
  **Enforcement, two greps.** (a) Any entry in `CONFORMANCE-EXCLUSIONS.md` whose *"not drivable"*
  paragraph cites our own build rather than the protocol is a work item, not an exemption — re-read
  them at each release. (b) For every `impl Handler` in `extensions/`, grep the peer binary for its
  constructor; a handler no `cmd/` crate depends on is unreachable, and the dependency graph is the
  region that makes that enumeration exhaustive (`grep -rn <crate-name> --include=Cargo.toml .`).
  **And the corollary about citations:** our decoder cited *"D-14, §6.4 — workbench-go review"* by
  name and implemented it faithfully; the spec later pinned the opposite and said outright that an
  impl doing what D-14 asked *"is non-conformant."* **A code comment citing a proposal or a review
  item is a claim with an expiry date, and the comment will never tell you it expired** — when a
  ruling lands on a surface, grep the tree for the superseded item's identifier, not just for the
  behaviour.

- ⛔ **`validate-complete.sh` binds FIXED ports host-wide: two seats cannot run it
  at once, and the collision presents as a peer defect rather than as contention.**
  *(Anti-pattern, earned 2026-10-02 — by us, against `entity-core-py`.)*

  We ran `../entity-core-go/scripts/validate-complete.sh rust` three times in an
  afternoon. `entity-core-py` could not run theirs at all for that whole window —
  our peer held `9451` — and their `.23` report shipped with **no validator number
  and every claim in it source-read only** (`ROUTING-2026-10-02-a-py-…` §2). We
  did not know we were holding anything.

  **Enforcement:** before a long validator run, say so on
  `docs/status/TRACKER-<counterpart>.md`; after it, confirm the containers are
  down (`scripts/validate-complete.sh` tears down its own unless `KEEP=1`). The
  cost of not doing it is not our run failing — it is **a sibling's gate silently
  becoming un-runnable**, which they then have to diagnose as if it were theirs.

- ⚠ **An intermittent is not a flake until you have located it, and "it passed
  twice" is not a diagnosis.** *(Candidate: 2026-10-02.)* Three runs of the same
  harness against the **same binary**:
  `liveness.liveness_disconnected_on_keepalive_miss` PASS 6.046 s / **FAIL** /
  PASS 6.052 s, the failure stuck at `suspect` inside a 19 s budget. A 3× spread
  on a timer-driven escalation is either a real scheduling hazard in our §5.4a
  grace path or a tight harness budget — and the honest report says which runs
  were taken and that it is unresolved, **before** anyone quotes the `0F` beside
  it. Recorded in `ROUTING-2026-10-02-c` §3.6 rather than re-run until green.

## The status-code vocabulary gate, the 179 homes still owed, and why a literal grep lies

**Symptom.** A `code` with no definition in any specification ships green for months. Nothing in
`make test` / `make clippy` / `make features` asks the question, and `validate-complete.sh`
cannot: a refusal nobody drives carries whatever spelling the handler chose.

§3.3's **Default-code force** (`0.8.2.7`, `0.8.2.9`): *"An undefined spelling is non-conformant,
and it falls back to that status's default."* Four rows named no default until `X-10` pinned them
— 401 `authentication_failed`, 409 `conflict`, 429 `rate_limited`, 503 `service_unavailable` — so
at those statuses the fallback had nothing to fall back to. **We were emitting four undefined
spellings; go seven, py five.** Cohort-wide blind spot, which is the argument for a gate rather
than a review habit.

**The gate:** `core/handler/tests/status_code_vocabulary.rs`. Freezes the **set** of spellings —
**179 distinct across 683 refusal sites** — plus a `RETIRED` denylist of the nine removed on
evidence, which fires with its own message so a regression does not read as *"the list needs
updating"*. Any addition, removal or rename fails, and the author must find the code's spec home
in the same edit.

⚠ **It follows the `CODE_*` constant indirection, and that is the load-bearing part.** Our
`capacity_exhausted` reached the wire through `signaling::CODE_CAPACITY_EXHAUSTED`, so
`entity-core-go`'s literal-only search reported it **"not settled"** against a tree that emits it
— a scanner that reads only string literals returns **clean** on the defect. Any code-hygiene
sweep in this ecosystem owes the constant hop.

⛔ **OWED, and the gate does not claim it: the 179 spec homes are unverified.** The check asserts
the set cannot *move*; it does not assert each member is *defined*. Most are extension-domain
codes whose homes are their own extensions' code tables. The sweep is a real piece of work and was
offered to go and py as a three-way split, since each seat knows its own extensions best. **Until
it is done, a green vocabulary gate means "nothing new slipped in", not "every code is
conformant."**

Two things the sweep will have to settle, both filed in `docs/SPEC-AMBIGUITIES.md` and routed as
`ARCH-R2`/`ARCH-R3`:

- **A code used normatively in prose and omitted from its own document's code table.**
  `EXTENSION-SUBSTITUTE` §3.2 closes a list of four owned codes; `network_error` is in four other
  passages of the same document, one as `502 network_error`, and in test vector `TV-CDN-PUB-1`.
- ⛔ **`502` is in no §3.3 row.** The status set is `200 · 207 · 400 · 401 · 403 · 404 · 409 · 429
  · 500 · 501 · 503`, so a refusal at 502 has **no default `code` to fall back to and no
  conformant spelling available at all** — `X-10`'s defect one status over, in an extension. Four
  sites in this tree emit it; three are left pending the ruling.

⚠ **And a method note worth more than either verdict: a whole-word grep for a code that is also an
ordinary English word returns prose.** `unauthenticated` hits ten spec files because §4.7 writes
*"an unauthenticated `ping`"*; `network_error` hits two because it is genuinely defined. Both were
reported as *"found in neither"*, so the hit count cannot have been read. **Grep for the code in a
code position** — a table row, a backticked `status code` pair — not for the bare word.

## Reading a run you are about to quote (2026-10-08)

- ⛔ **A number that predates your last edit is a number about something else.**
  The revisions 6/7 build quoted `1744 · 0 F` in a commit message from a run
  taken **three commits earlier**; the final two runs were re-taken against the
  committed tree and the numbers held — but they did not have to, and nothing in
  the first run's output says which tree it measured. **Enforcement:** re-run
  after the last code change, or quote the SHA the run actually measured and say
  so. The check-set side of this is already a rule here (*name the tip you
  scanned at*); the **subject** side is the same claim.

- ⭐ **The per-category form found a whole-pass regression the full script could
  not attribute, in 46 ms against 70 s.** `validate-complete.sh rust` reported
  *"PASS 3 exit 1"* and 23 red `registry_issuer` rows — a regression we had
  introduced, with no indication of which of nine passes' postures mattered.
  `validate-peer -addr … -category registry_issuer`, against a peer started the
  way pass 3 starts one (`--issuer-policy-mode open --issuer-policy-default-ttl
  --issuer-policy-max-ttl`), reproduced it immediately **and the failure text
  named its own cause**: *"publish ownership proof: tree put status 403"*. ⚠ **The
  posture flags are the part worth copying out of the script**: a bare peer makes
  three categories fail for posture reasons (`--validate` for the seams,
  `--publish-root` for K-33, the issuer-policy trio for pass 3) and those read
  exactly like defects. Six runs on this build, five of them diagnostic.

- ⚠ **A row can fail because it could not REACH its subject, and then it reports
  on something else.** go's `durable_write_floor_signatures_bound_nowhere` drives
  *"a handler in the same request still finds a carried signature at its
  pointer"* through `attestation:verify` — which refused the **attestation**
  (index-only lookup), on an operator-chosen chain too. The row's own message
  said so (*"its refusal is about the attestation, not the signature's
  visibility"*), which is the most useful thing a failing row can say. **When a
  row fails, read whether its control also failed**: a check that cannot reach
  its subject is evidence about the harness's reach, not about the rule.

## A diagnostic peer is for ONE arm at a time

⚠ **The per-category loop is the right first instrument and it has an edge.**
`validate-peer -addr <a> -category security` reproduced all ten of revision 9's
new rows in **1.5 s** against a peer started with pass 1's posture flags, before
any full run — the loop `AGENTS.md` says to reach for first.

⛔ **Then a second back-to-back full default-category run against that same
long-lived `--debug` peer killed it.** The log ends in a keepalive storm over the
hundreds of pooled connections `resource_bounds.r3_connection_flood` leaves
behind; the container was gone, and the next invocation reported `connectivity
1 F` and 1,710 checks of noise **that read exactly like a peer defect**. Four
categories' worth of "failures" that were nothing of the kind.

**So:** one category per diagnostic peer, and restart it between arms — the
categories mutate state (`registry_issuer` rewrites the issuer policy, the flood
row leaves the pool full) and the script keeps them on separate peers for that
reason. ⚠ **A diagnostic number that disagrees with the full script is the
diagnostic's fault until bisected**, and the full script starts its own peers,
which is why its runs were clean through all of this.

---

## A refusal path nobody re-read is invisible to every instrument except a code sweep

**Symptom:** you have just rewritten a flow, every test is green, and you want to know what you
missed.

`status_code_vocabulary.rs` freezes the SET of `code` spellings this tree emits, and its
two-sidedness is what earned its keep in the `0.8.3.26` round. The handshake rewrite retired two
codes; it took out **three** of `invalid_nonce`'s four emission sites and left the fourth —
`dispatch_request`'s RT-6 intercept, answering it on an *established* session. The gate reported
`connection_sequence_error` **GONE** and `invalid_nonce` **present**, on a tree where every
handshake test passed.

⛔ **Nothing else could have reported it.** The unit suite was green because no test drove a second
`authenticate` on an established session expecting a *new* code; clippy says nothing about a live
string literal; and go's validator would have reported it as a red row we then had to
diagnose from the outside. **The two-sided equality is the mechanism** — a code that *disappears*
is as much a decision as one that appears, and the message asks for a sentence about which refusal
path changed.

⭐ **The generalisation: after a flow rewrite, the question "which refusal paths did I not
re-read?" has exactly one instrument, and it is a sweep over emissions rather than over tests.**
A test suite can only ask about paths somebody thought to drive.

## Read a sibling's defect list BEFORE taking a measurement, not after

**Symptom:** you are about to run the cross-impl validator on a surface a sibling has just built.

`entity-core-py`'s first session gate run was `494 F` of 1,717 and they routed the five defects
with the causes. Read before measuring, that list cost ten minutes and found a live defect here
(`D-3`: `SessionWriter::send_close` with no caller — see `WIRE-AND-ENCODING.md`). Read after, it
would have been a row to diagnose.

Of their five in this implementation: one was correct here by construction, one was **live and identical**,
one was addressed by the same fix, and **two were worse here** — `audience` absent entirely where
py had it emitted-but-uncompared (`R-AUDIENCE-1`), and §4.10 (e)/(f)/(h) unbuilt (`R-410-1`).

⚠ **The two directions are not symmetric and the asymmetry is the useful part.** py's `audience`
defect was *the field is checked for absence and never for value* — enforcement-shaped and
vacuous, which is the expensive kind. Ours is *the field does not exist*, which is more obviously
wrong and less dangerous for exactly that reason. **A sibling's defect list tells you which of
your gaps are the dangerous shape**, and that is not something your own tree can tell you.

⚠ **This is the payoff of the watermark candidate** recorded the round before: *"a counterpart's
commits are a surface the watermark does not cover at all — read their tip's subject line too."*
The round it was written, py had built the session with no packet and `git log` was the only
instrument. The round after, py had routed, the watermark found it, and reading it first is what
paid. **The candidate is promoted to the standing practice: scan a counterpart's outbox AND their
tip before a measurement on a shared surface.**

## ⛔ ARMING THE SURFACES IS THE DIFFERENCE BETWEEN `PARTIAL` AND A NUMBER YOU MAY QUOTE

2026-10-15, the first encrypted measurement. Same peer, same check set, two runs:

| run | result |
|---|---|
| `validate-peer -addr … -reference-peer …` | 1706 — 1648 P / 28 W / 0 F / **30 S** → `Summary: **PARTIAL** … 7 surface(s) were UNEXERCISED … do not cite this total` |
| the same, with every surface armed | **1787 — 1765 P / 21 W / 1 F / 0 S** |

⭐ **All 30 skips were harness-arming, not peer gaps**, and arming them raised the exercised
total by **81 checks** — one of which was a real red (`relay.v10`) that no unarmed run can
reach. **A skip counts as a failure, so an unarmed run is not a weaker measurement of the
same thing; it is a measurement of a smaller thing that prints the same shape.**

The flags, as one block (each closes the surface named):

```
-files "<name>:/dir:local/files/<name>/"   # local_files round-trip + the frame-budget check
-signaling-node                            # the whole §4/§5 rendezvous surface (8 checks)
-validate                                  # §7a concurrent-reentry attestation
-publish-root -http-poll-addr <a>          # + validator: -poll-url http://<a>
-keepalive 2000,1000,2                     # + validator: -keepalive-envelope-ms 6000
-relay-store-retention-ms 3600000          # relay_store_bounds — and relay.v10 lives here
-peer-issued-registry "<pid>@http://<a>"   # + validator: -peer-issued-bundle/-peer-issued-addr
```

⚠ **`--serve-namespace` and `--serve-closure-root` are MUTUALLY EXCLUSIVE in our CLI**, so
`serving_mode` and the closure-root half of `published_root` cannot be armed in one pass.
That is why the harness script has *passes*; a single `validate-peer` invocation has to pick
one. Both were covered from the `--serve-namespace` side in this round (0 skips), but do not
assume that holds — read the skip list, never the count.

⚠ **Build the peer-issued bundle with `-wire`, never the cohort bundle.** The validator
refuses the cohort form rather than reporting six green checks that measured nothing (the
cohort bundle puts all six vectors on one name, so each resolves the previous one's
leftovers).

## ✅ RETIRED 2026-11-19: `validate-complete.sh rust` no longer forces plaintext on us

go's script at `ae9ee74f` has no `--temporary-plaintext` branch, and a full run measured all three bindings
(passes 1, 6 plain, 8 tls13). The section below is the history, kept for the general lesson in its last
paragraph (a harness that silently substitutes a mode); its "wrong instrument" claim is void.

### (history) `validate-complete.sh rust` WAS THE WRONG INSTRUMENT FOR US, AND IT FAILED QUIETLY

`scripts/validate-complete.sh` hard-codes the plaintext flag for every non-go target:

```sh
if [ "$TYPE" != "go" ]; then PT_PEER=(--temporary-plaintext); PT_VALIDATE=(-temporary-plaintext); fi
```

Since `0.8.3.26` this tree has **no plaintext mode** — `session_link` is the only socket — so
that branch either fails to connect or, worse, measures a peer that is not the one we ship and
reports `session_layer_measured` as *not measured*. ⛔ **The script's own `-temporary-plaintext`
help text, and `peer-manager start`'s note printed on every rust start (*"this peer type has no
encrypted session yet and runs plaintext"*), both assert the same stale fact.** Three places,
one claim, all now false.

**Until go changes that branch, the measurement is the per-category + hand-armed
`validate-peer` form above**, and `AGENTS.md`'s *"reach for `validate-peer -addr -category`
FIRST"* is not merely the faster path, it is the only correct one. Routed as `C-PLAINTEXT-1`.

⚠ **A harness that silently substitutes a different mode for your peer is worse than one that
errors** — the run completes, exits 0 on the passes it took, and the category that would have
said so is the one it skipped.

## ⛔ A GREEN CROSS-IMPL CATEGORY IS NOT COVERAGE OF THE SURFACE IT IS NAMED FOR

go's `relay` category reported **15/15** across every run in the 2026-10-15 round — while our
relay's **terminal hop was non-conformant and could not deliver to any conformant destination,
our own included** (`R-RELAY-TERM-1`). The category cannot reach it: its inner envelope is an
unsigned `ExecuteData`, so the raw-frame terminal path is never driven. Our own
`SPEC-AMBIGUITIES.md` entry had said so for weeks — *"the validator **cannot** test it (its
inner is the wrong shape)"* — and the 15/15 still read as relay coverage.

Two rules out of it:

- **When a category is green and you know one of its vectors is undrivable, the green is
  scoped to the drivable remainder.** Write that scope down next to the number, or the next
  reader inherits the wrong one.
- **What found it was an unrelated rule landing** — §4.2a's authorship rung refused our own
  relay's delivery, and two live-TCP tests went red naming nothing about relays. **The
  instrument that catches an undrivable-vector gap is usually not in the conformance suite at
  all.**

## ⛔ A GATE KEYED ON THE SHAPE OF A CALL SITE IS ONLY AS WIDE AS THE SHAPES IN IT

**Symptom: the gate prints `NEW: []` while a new code is live on the wire.**

*(RATIFIED 2026-10-15 — second occurrence, different shape. First: `error_message:`, the
fourth carrier, which hid `cascade_depth_exceeded` and `cross_peer_cascade_depth_exceeded`,
one of them defined in no specification at all.)*

`status_code_vocabulary.rs` freezes every `code` spelling this tree emits by scanning for the
**shapes** a refusal is spelled in. The carried-request build added a **fifth**: a typed refusal
**tuple** — `entity_protocol::carried::StepRefusal`, i.e. `Some((403, "request_expired", why))`
— and two live wire codes (`request_expired`, `once_unsupported`) reached the wire while the scan
reported **`NEW: []`**.

⚠ **The file's own margin had already written the rule at the fourth carrier:** *"a gate keyed
on the SHAPE of a call site is only as wide as the shapes enumerated in it, and a new carrier is
invisible rather than noisy. The floor assertion on `sites` cannot see this either — adding a
carrier raises the count, it never lowers it."* Twice is the promotion ladder, so it is now
written **at the loop** rather than only in prose:

> **Adding a refusal carrier — or any new emission shape — means adding its shape to the
> scanner in the same edit.** The symptom otherwise is this gate *passing*.

**Two sub-findings worth as much as the rule:**

1. ⚠ **A matcher must survive `rustfmt`.** The first version of the tuple matcher keyed on the
   one-line spelling; `rustfmt` breaks a three-element refusal tuple across lines, so it matched
   **nothing and printed clean** — the same blindness one layer down. `trim_start()` on both
   halves is what makes it see the real shape.
2. ⚠ **Key on `Some((` and not on the digits alone.** A bare `(401, "authentication_failed")` is
   how half this tree's tests spell an *assertion*; matching those would file codes the tree only
   ever checks **for**, which is a different claim and a weaker list.

**A code retired for the right reason gets a `RETIRED` row, not a deletion.** `not_session_author`
left `FROZEN` this round because the **rule** it reported is gone (the carried-request proposal
replaces §4.2a), which is the same shape as `signature_path_conflict` — *the spelling was fine,
the rule it reported is gone.* The row is what stops the spelling quietly returning.

## ⛔ A WIRE MEMBER ADDED HERE OWES ITS TYPE-DESCRIPTOR LINE IN THE SAME EDIT

**Symptom: every category reads green and go's `type_system_*_match` carries a WARN saying
`optional locally, missing remotely` — *local* is go, *remote* is us.**

*(RATIFIED 2026-10-15 — second occurrence. First: `hello` declared `compression` and
`encryption`, fields §3.8 never listed, invisible because nothing in this tree read them.)*

K-1 and K-2 were built on the wire — every `session_layer` row green against go — and the two
members were **not** written into the published descriptors. Nor was `once_max_ms`, on either
`hello` or `authenticate`.

⛔ **The cause is a shape, not a bug: go's descriptors come from REFLECTION over its wire
structs, so they move with the wire by construction. Ours are hand-written, so they do not.**

- **A served type is public surface** (`AGENTS.md`): a counterpart fetches ours to decide what to
  send us, so a lagging descriptor tells a conformant peer to populate nothing, or leaves it
  guessing at a member we require.
- **The only instrument is `type_system_*_match`, and it reports a WARN**, because the drift is
  open-type-tolerable — which is exactly why it accumulates while the gate exits 0.
- **Gate: `core/types/tests/connect_types_match_3_8.rs`, a CLOSED member set.** `assert!(has("x"))`
  over a list is what let three deleted members live for a revision; an exact set of
  `(name, optional)` pairs fails on an **addition** too, so whoever adds a member must name its
  normative line. It did its job this round — it went red the moment the members were added.

⚠ **A member may be declared and deliberately not emitted, and that is not a lag.**
`once_max_ms` is in both descriptors and on neither of our wires: *present means offered* (§4.2b
item 7) and we refuse `once`, so emitting it would declare a guarantee we do not keep. Declaring
it lets a counterpart read our silence as *not offered* rather than as an unknown shape.

**The residue, measured:** 12 `type_system` warns remain, all extension types (CONTINUATION
`round_id` / `completion_deadline_ms`, RELAY `expires_at` / `max_retention_ms` /
`carried_horizon_ms`, REGISTRY `issued_at`). Same class, pre-existing, ours to close; routed as
`R-DESCRIPTOR-LAG-1` so no seat assumes otherwise.

## ⚠ The validator's fixed ports must be BELOW the ephemeral range

`validate-complete.sh` binds `POLL_PORT`/`PI_PORT` host-wide. **Inside 32768–60999 a fixed
listener collides with an outbound source port grabbed mid-run, and the peer dies with
`EADDRINUSE` a pass later — a false regression story.** The script now aborts and says so. Use
`POLL_PORT=9451 PI_PORT=9401`.

⭐ **And reach for `validate-peer -category <c>` first, always.** It is ~7 ms against ~70 s, and
this round it found the one wrong row **twice** — before either long run — while the reading
behind the row was itself moving.

---

## Measuring against go without the full harness — the A/B recipe (2026-10-16)

**Symptom you arrive with:** you changed a wire shape, `validate-complete.sh` wants fixed
host-wide ports (or the box has no network for the image build), and you need a number you can
defend in a packet.

### The recipe

```bash
cd ../entity-core-go && go build -o ~/.cache/scratch/ab/validate-peer ./cmd/validate-peer   # builds OFFLINE

# your build, and your commit's PARENT, on two ports
ENTITY_HOME=~/.cache/scratch/ab/new  ./target/debug/entity peer init new  && \
  ./target/debug/entity peer start new  -l 127.0.0.1:19777 --debug-grants --history '*' &
git stash -u && cargo build -q -p entity-cli                 # the parent's binary
ENTITY_HOME=~/.cache/scratch/ab/base ./target/debug/entity peer init base && \
  ./target/debug/entity peer start base -l 127.0.0.1:19778 --debug-grants --history '*' &
git stash pop

for c in session_layer security connectivity type_system; do
  ~/.cache/scratch/ab/validate-peer -addr 127.0.0.1:19777 -category $c -channel ecs   # then 19778
done
```

⛔ **`--history '*'` is gate posture, and without it `history` reads 23 F.** `peer-manager start`
defaults `--history "*"`; a hand-started arm without it fails exactly 23 `history` rows (34/34 with
it, same binary, 2026-11-27 (b)). Those 23 were carried as "predate this work" in our tracker from
2026-11-07 to 2026-11-27 and never measured. **A FAIL present at both arms is posture until an
arm with the gate's flags reproduces it** — read the flags in `cmd/peer-manager/start.go`'s
`startRustPeer` before calling one a defect.

⛔ **Start each arm as a harness BACKGROUND task, not with `&`, and `TaskStop` it when done**
(2026-11-25 (c): both arms of the LOCAL-FILES A/B stopped that way, ports confirmed free with
`ss -ltnp`). An arm started with `&` cannot be stopped by an agent here (no `kill`; `entity peer`
has no `stop`), and sessions left peers listening three times (2026-11-21, -22 (b), -25 (b)).
`peer-manager` can stop what it starts, but it runs the image at HEAD, so it cannot serve the
parent arm. **Whatever is still up at the end, hand the operator `kill <pid>` per process with
what it is** (`AGENTS.md`). ⚠ **Build under `~/.cache/scratch/<name>`, never `/tmp`** — `/tmp` is
RAM on this box, and two release binaries are half a gigabyte. The parent arm builds cleanly from
`git worktree add --detach <scratch>/parent-src <parent>`, with no stash of a dirty tree.

⭐ **A running peer already holds its binary in memory, so rebuilding on disk does not change
it.** That is what lets one checkout serve both arms: start the new peer, stash, rebuild, start
the baseline, pop.

⚠ **`go build ./cmd/validate-peer` succeeds with no network** (module cache), where the
`validate-complete.sh` image build does not. Offline is not a reason to ship a wire change
unmeasured.

### ⛔ Why A/B and not a single reading

**A bare `entity peer init` peer has no operator policy**, so roughly **34** `security` rows —
every chain, delegation and revocation row — are red *for want of grants*, and 2 `connectivity`
rows with them. Read once, that is a wall of FAILs over a change that touched none of it. **A/B
makes every number a difference**: diff the FAIL/WARN name sets, and *byte-identical to the
parent* is a defensible claim where *"those are pre-existing"* is an assertion. It also lets you
say **which rows your change turned green**, which is the only number a reviewer can act on.

⚠ **Never quote the un-provisioned categories as passes either.** Say the sets are identical and
point at the last properly-provisioned measurement (go runs one through `peer-manager`, which
provisions policy). The standing honesty rule applies: a category red for environmental reasons is
neither a pass nor a regression — it is **unmeasured**, and it is reported as that.

### What it is still not

- **Not a full-surface number.** The per-category runs print `PARTIAL — … 1 surface(s) were
  UNEXERCISED … do not cite this total as one` for a reason. Name the categories that ran.
- **Not a green cohort.** It is go's check set; a member no vector covers is invisible to it.
- **`type_system` WARNs are ours and standing** — 12 hand-written descriptor rows go's reflected
  descriptors disagree with. A known list, not this round's news.

### ⚠ Stopping a process is denied on this box (fleet policy)

A hook blocks it outright, by pattern **and** by PID — and it also blocks any *command string*
containing those words, which is why this section spells none of them. **A peer you start for a
measurement outlives your turn.** So: pick unusual ports, use a throwaway `ENTITY_HOME`, and
**tell the operator what you left running** at the end of the turn. Do not route around the hook.

---

### Running go's full harness from an EXPORT, and why the tree must stay still (2026-11-04)

`validate-complete.sh` builds go's peers from **its working directory** and refuses to score outside
a git checkout. To measure at go's tip without running anything in go's checkout:

```bash
cd ../entity-core-go && git fetch -q origin && git archive origin/dev | tar -x -C ~/.cache/scratch/go-X
cd ~/.cache/scratch/go-X && git init -q && git add -A && git -c user.name=s -c user.email=s@l commit -qm export
ln -s <church>/entity-core-protocol <church>/entity-system-architecture ~/.cache/scratch/   # else passes 0/0b NOT RUN
ENTITY_RUST_DIR=<this repo> POLL_PORT=14451 PI_PORT=14401 ./scripts/validate-complete.sh rust
```

⚠ **Do not edit this tree while it runs.** `peer-manager` rebuilds our image before each pass, and a
dirty tree is built as **`<sha>-dirty`**: on 2026-11-04 pass 1 ran clean and passes 2–8 ran
`-dirty` because the report was being written in `docs/`. Docs-only dirt leaves the code under test
unchanged, but the number then needs a provenance paragraph. Draft in `~/.cache/scratch/` until the run ends.

### Pass 7's shape by hand: our peer as A, go as B and C, and what `-only` does (2026-11-10)

When go's rows are multi-peer (`-peers a,b,c`), measure them in the shape the harness scores, with
**our peer as A and two go peers as B and C**, rather than three of ours. That way a row that passes
only because two rust peers agree with each other cannot pass.

```bash
cd ../entity-core-go && go build -o ~/.cache/scratch/X/validate-peer ./cmd/validate-peer && go build -o ~/.cache/scratch/X/go-peer ./cmd/entity-peer
ENTITY_HOME=~/.cache/scratch/X/home-a ./entity peer init a && ./entity peer start a -l 127.0.0.1:<pA> --debug-grants &
~/.cache/scratch/X/go-peer -addr 127.0.0.1:<pB> -debug -open-access &        # and <pC>
~/.cache/scratch/X/validate-peer -peers 127.0.0.1:<pA>,…<pB>,…<pC> -identity framework-admin -only "convergence.<row>,…"
# pass 7b (ROLE gating): ours `--seed-policy ~/.entity/seed-policies/entity-seed-policy-framework-admin.json`,
# go `-seed-policy-file <same>`, no -open-access, two peers
```

- ⚠ **A go peer started with `-name X` refuses to start** unless `~/.entity/peers/X/keypair`
  exists, because `peer-manager` writes it first. Start it with no `-name`, which gives an ephemeral key. The
  identity rows did not need a persistent one.
- ⚠ **`-only` scores the selection, but it RUNS EVERY ROW.** The rest print `[excluded from scoring]`, **with no
  failure message**. So comparing the full FAIL name sets across arms is free, but an unscored FAIL cannot be
  diagnosed. Re-run that row with it in `-only`, on a **fresh** cohort, in both arms, more than once. On
  2026-11-10 `quorum_first_publish_after_an_update` failed unscored in 2 of 7 full runs at the new code, and its
  sibling failed once at the parent. It passed every time it was scored, which makes it intermittent in both arms
  rather than a regression. Report the tally. Don't round it to zero.
- **Re-measure the commit you name.** If `rustfmt` or a lint fix lands after the measured binary, rebuild at the
  committed tip and re-run the scored rows, then name *that* tip.

## A bare peer's reds are mostly posture, and only the A/B tells you which

**Symptom.** `validate-peer` against a peer you just started reports far more failures than the
sibling's report of the *same commit* did.

**Mechanism.** go measures us with `peer-manager start --type rust --debug`, which provisions
**operator policy** — in particular a session grant with `*` handlers, `*` resources and `*`
operations. A bare `entity peer init` peer has none of it. Measured 2026-10-19 at one commit:

| posture | `session_layer` | all categories |
|---|---|---|
| go's, via `peer-manager --debug` | 79 · 2 F | — |
| ours, bare `entity peer init` | 79 · 6 F | 1178 · 164 F |

**The four extra are not defects**, and two of them stay red after every fix in this round:
`session_fold_once_after_operation_existence` wants `501 unsupported_operation` and gets `403`
because the bare grant does not cover the operation, so scope answers before operation-existence
ever runs; `session_amend_d10_...` wants `200` on `targets: [""]` under a session grant that does
not reach the root. **Both are green at go's posture at the same commit.**

⭐ **So the number is useless and the DIFFERENCE is not.** Run the parent commit on a second port
and diff the failure *names*:

```
git worktree add ~/.cache/scratch/ecr-parent <parent-sha> && (cd ~/.cache/scratch/ecr-parent && cargo build --release --bin entity)
ENTITY_HOME=<fresh> ./target/release/entity peer init <name>          # per peer
ENTITY_HOME=<fresh> ./target/release/entity peer start <name> --listen 127.0.0.1:284NN
~/.cache/scratch/validate-peer -addr 127.0.0.1:284NN -failures-only | grep '^  FAIL' | sed 's/ \+ENTITY-CORE.*//' | sort > fails-NN
comm -23 fails-parent fails-head   # fixed
comm -13 fails-parent fails-head   # REGRESSIONS — the column that matters
```

That turns *"160 failures"* into *"four fixed, zero regressions"*, which is the only claim worth
sending. ⚠ **Both halves are owed:** a round that reports what it fixed and not what it broke has
measured one column of a two-column table.

⚠ **A worktree + release build of the parent is ~60 s and needs no network** — cheaper than
reasoning about whether a red is yours, and it is the only thing that settles it.

⚠ **Ports: keep them below 32768** (above it a peer dies a pass later with `EADDRINUSE`, reading
as a regression) and **pick unusual ones** — this box denies process killing, so every peer you
start outlives your turn and you owe the operator its port and home directory.

**Provenance.** post-`0.8.3.29` DRAFT 1 build, 2026-10-19.

---

## Measuring a channel binding: `validate-peer -channel`, A/B against the parent

*(2026-10-19, the round that built `plain` and `tls13`.)*

`entity-core-go`'s `cmd/validate-peer` takes **`-channel ecs|plain|tls13`**, and every dial in the
run then uses that binding. This is the per-arm diagnostic — seconds, no held port, no image
build — and it is what to reach for before the full harness, which binds fixed host-wide ports and
blocks other seats.

```
go build -o ~/.cache/scratch/validate-peer ./cmd/validate-peer          # in entity-core-go
entity peer start <name> --listen 127.0.0.1:<port> --accept-plain --debug-grants
~/.cache/scratch/validate-peer -channel plain -addr 127.0.0.1:<port> -category session_layer
~/.cache/scratch/validate-peer -plain-refused -addr <a peer started WITHOUT --accept-plain>
```

⭐ **The claim worth making is not the total; it is that the FAILING SET is identical across
bindings.** The channel proposal's §3 is explicit that the contract *"is validated only when the
same layer A and S checks pass over more than one binding — one binding cannot show that nothing
above it depends on its details."* So run all surfaces once per binding on **one peer** and diff
the failing check names, not the counts. A matching count with a different set is two defects
cancelling.

⚠ **The per-binding totals differ legitimately**, because `session_layer` declares
binding-specific rows: `ecs` 79, `plain` 74, `tls13` 76 at the time of writing. A total that moved
by exactly that difference has not moved.

⚠ **`-channel` is not enough on its own: a bare peer's failures are posture.** Diff against the
same run on the commit's parent (`git worktree add`, a second port) or the numbers are
uninterpretable — see this file's A/B rule.

⛔ **And a binding a peer does not serve produces NO failing rows anywhere.** While this implementation
served `ecs` only, go's harness printed **NOT RUN** for its `plain` and `tls13` passes on every
run, and all four of our `make` verbs stayed green. A declined option is a standing claim about us
in a sibling's tree; it is worth re-reading, not filing as closed.

## Measuring carried admission: which posture each category needs (2026-11-21)

- **`relay_destination_grant` is MULTI-PEER**: `-addr … -category relay_destination_grant` answers *unknown
  category*, and `-peers a` alone *"requires at least 2 peer addresses"*. Run
  `-peers <target>,<any second peer> -identity framework-admin -only relay_destination_grant`; only
  `clients[0]` is driven, so the second can be the A/B arm's other peer. Posture **7b**: our peer started with
  `--seed-policy ~/.entity/seed-policies/entity-seed-policy-framework-admin.json`, no `--debug-grants`.
- **`inbox_carried_admission` is NOT APPLICABLE under 7b** — it authors with a **fresh keypair**, which holds
  only the default connection grants, so its receive is `403` and its control reads *"does not build carried
  admission"* about a peer that does. Measure it on a `--debug-grants` peer, with
  `-require-carried-admission` to turn NOT APPLICABLE into FAIL. ⚠ Its two `once` rows then FAIL here
  regardless: this peer offers no `once` (no `once_max_ms` in `hello`), which is a separate gap.
- **Measured 2026-11-21, A/B against the parent on ports 19791–19794:** `relay_destination_grant` 0 P / 2 F →
  **2 P / 0 F**; `inbox_carried_admission` (debug) 0 P / 5 F → **3 P / 2 F** (the `once` pair); the full
  single-peer debug run 1687 P / 35 W / 29 F / 37 S → **1691 P / 31 W / 29 F / 37 S** of 1788, identical FAIL set
  (the four rows moved WARN → PASS: three carried-admission rows and `type_system_peer_inbox_relay_match`).
- The **`relay` category stays 18/18 either way** and the 7c destination rows deliver Mode F's raw inner, so
  neither ever saw this gap — *a green cross-impl category is not coverage of the surface it is named for*
  (above), measured again.

## ⛔ A MUST whose value no wire carries has no failing row, and the cohort reads green while it is missing (2026-12-02)

**Symptom you arrive with:** a counterpart's packet says a bound is missing here (go `-02-d` R-02d-1: *"named
searches … found no pre-establishment byte count"*), and you are about to build only that one.

**Mechanism.** `ENTITY-CORE-PROTOCOL` §4.10 (e)–(h) have been MUSTs since `0.8.3.26`, each *"finite and
declared"*. **This tree enforced none of the four until 2026-12-02**, and every gate and every cohort run was green
for ten weeks: (e), (f) and (h) turn on values the responder declares and no wire carries, and (g)'s rows arrived
only with `-42-A`. A silent initiator was held forever. Reading for (g) found the other three. **(h) looked
built**: the comment on `renew` called it *"the per-session budget"* every EXECUTE passes, which is not what (h)
bounds. A comment that restates a rule wrongly turns an unbuilt MUST into a built-looking one, and grepping our
own tree for the rule's letter finds the comment.

**Do.** When a row-less obligation is reported missing, read **its whole paragraph** in the spec and grep each
clause **by its normative noun** (*"handshakes begun"*, *"concurrent sessions"*, *"time from accept"*), not by
our name for it. Treat a comment as a claim to verify. Then build a row that drives the real entry point for each
one. DRAFT 6 §4 makes those rows ours to own.

**Enforcement.** `core/peer/tests/the_pre_authentication_bounds_and_the_refusal_drain.rs` (the drain, (g), (f) on a
paused clock), `preauth::tests` ((e)'s eviction, (g)'s backstop, (h) per source and in total, the /64 key) and
`connection::connect_renew_tests::a_renew_past_h_is_429_rate_limited`. Each was red under its mutation.
⚠ **go's `resource_bounds.r3_connection_flood` (a §4.10(c) row) PASSES here because of (h)**, not (c), which is
unbuilt: the flood crosses 200 handshakes per second from one source. Do not cite r3 as (c).


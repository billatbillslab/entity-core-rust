# Reading a ruling, a fold, and a routed item

> A routed pointer is where somebody looked; the spec says what binds. How to derive the boundary, recount an enumeration against this tree, and answer a packet with a measurement.

Working memory for `entity-core-rust`, indexed from
[`INDEX.md`](INDEX.md). Entries are **findable by symptom** — the bolded lead
sentence is the shape you arrive with. Each carries its mechanism, its
enforcement point, and its provenance (the promotion ladder needs the source
commit; that is provenance, not session narration).

**An entry that could become a check SHOULD become one — and is then deleted
from here.** Memory is where a finding waits while it is still only prose.

## Prove an absence by construction

- **Prove an absence by construction, not by grep, before you report it.** *(Ratified: bit
  us twice, and the second time the region was the build graph, not the file.)* The
  `substitute` category skipped against our peer and core-go's report read that as *"a 1-skip
  coverage artifact, not a defect."* Checking rather than adopting the reading: enumerate
  **every `Cargo.toml` in the tree** and ask who depends on `entity-storage-substitute-http` —
  the workspace root and the crate itself, nothing else. `core/peer` has a `dep:` feature for
  every other extension and none for this one. So `system/substitute/http` is built, tested,
  and **unreachable from any peer binary** — a real gap, not an artifact, and the shape our
  own charter already names (a surface present in the tree and absent from the substrate).
  **The bounded region is whatever makes the enumeration exhaustive**: a function body when
  the question is "does this path check X" (below), the dependency graph when it is "can
  anything reach this handler." Pick the boundary that closes, then enumerate over it —
  `59e6f55`.
  Arch routed §4a as a read-and-report and explicitly made no absence claim. Answering it
  with `grep check_permission core/peer/` would have been worthless — the call could sit in
  any helper. What settled it was a **brace-balanced extraction of the whole function** and a
  count of every authorization symbol inside it (`check_permission`, `check_resource_scope`,
  `check_grant_covers`, `matches_scope`, `STATUS_FORBIDDEN`: all zero across 628 lines). That
  turned "we did not verify" into "the path runs no check of any dimension," which is a
  stronger and *different* finding than the one asked about — go at least reaches its L1
  check. The standard's "prove a negative before you claim it" has a method: **bound the
  region syntactically, then enumerate over the bounded region.**
  **And the rule binds hardest OUTSIDE your tree, where the bounded region is a sibling's
  dispatch table and you cannot see it from here.** *(Candidate: bit us once, 2026-09-03,
  caught by the cross-impl run rather than by review.)* We told arch that TYPE §7.4–§7.6's
  `converge` / `adopt` / `reconcile` *"exist in **no tree**"*, to argue a fold should not wait
  on a rust build. Arch **adopted the sentence verbatim** into its §4 ruling, item
  6. It is false: core-go ships `ext/type/{converge,adopt,reconcile}.go` — 650 lines with test
  files — and dispatches all three at `ext/type/handler.go:80-84`. The claim was true about
  *our* tree and we generalized it to the cohort, which is the exact move
  `AGENTS-STANDARD`'s *"prove a negative before you claim it"* forbids, made easier by the
  fact that nothing in our own repo can contradict it. **A negative about a sibling needs the
  sibling's own closed table read** — for an operation that is one grep with a boundary that
  closes (`grep -rn 'case "<op>"' ../entity-core-go/ext/`, the `switch` in `Handle` **is** the
  inventory). Same shape as the routed-item rule below: a claim written from your seat is a
  claim about your seat. And the cost is not symmetric — a wrong absence handed *upstream*
  gets ratified into a routing and comes back as everyone's premise.

## Citations and identifiers

- **An identifier in a relayed packet is a citation — resolve it in the ISSUING repo's register before
  you propagate it, and never mint one for a finding that arrived unnamed.** *(Candidate: bit us
  once — as readers — 2026-09-10.)* Arch's ruling used *"`F68`'s exact shape"* as an **analogy** for a
  fix landing in one home that the next revision moves; `F68` itself is keystone's floor finding,
  closed at `entity-core-protocol` `dd5f785`, and the bypass the packet actually found is registered
  as `CP-12a` / `COHORT-OPEN-ITEMS` §0af.2. The relay read the analogy as the bypass's **name** and
  carried it into two routings and a charter entry, so one identifier now denotes two findings in
  three trees — and both usages are locally coherent, which is why nobody catches it inside one repo.
  Same family as *one representation carrying two meanings*, applied to a ledger key, where the cost
  is that every later citation is ambiguous and the ratchet entries cannot be joined.
  **Enforcement:** before repeating an `F`/`CP`/`R` number from a packet, grep the issuing repo
  (`grep -rn '<id>' ../entity-system-architecture/docs/{DESIGN-REGISTER,COHORT-OPEN-ITEMS}.md`) and
  check the finding under it is the one in front of you. A finding that arrives with a section
  reference and no number **has** no number — cite the section.

- **A delegated code read is a hypothesis until every path and symbol it cites resolves in OUR tree.**
  *(Candidate: bit us once, 2026-11-13, the `-H` review.)* Two read-only search agents answered with confident
  tables: `core/capability/src/verify.rs`, `core/handler/src/context.rs`, `core/peer/src/dispatch/authorize.rs` and
  seven more. **None of the ten files exists.** The layout was plausible, and the facts were half right (the
  defect it named was real), which is why it read as evidence. A third agent, run the same way, was accurate. Nothing
  in a report says which kind you have. A fabricated path in a routed packet is a citation a sibling cannot resolve,
  and AGENTS-STANDARD treats an unre-derivable claim as an opinion. **Enforcement:** before committing a packet,
  run `grep -o '`[a-z_./-]*/[a-z_./-]*\.rs`' <packet> | tr -d '`' | sort -u | while read p; do [ -e "$p" ] || echo MISSING $p; done`
  and grep each cited symbol. Treat an agent's report as a list of places to look, never as text to paste.

## An enumeration in a ruling is a hypothesis about your tree

- **An enumeration inside a ruling is a hypothesis about YOUR tree — recount it, and recount the
  sites the ruling exempted BY ARGUMENT hardest of all.** *(Candidate: bit us once, 2026-09-11,
  in both directions within one revision.)* `0.8.2.21` fixes a fail-open and says *"measured here
  it is THREE sites."* Against our tree it was **four**, and the two misses have opposite causes
  that are each worth recognizing:
  - **A site the ruling EXEMPTED with a reason that does not hold.** The third site — the pattern
    arm of `check_resource_scope` — is described as *"fail-closed **BY ACCIDENT**, the test is
    negated for an unrelated reason"*, and therefore gets no fix. The negated test is never
    reached: `patterns_overlap(ct, NEVER_MATCH)` is `false` for every real pattern target
    (`strip_wildcard` leaves the path-shaped sentinel intact and neither string prefixes the
    other), so the loop `continue`s and the unmatchable exclude is skipped exactly as it was in
    the arm that *did* get fixed. **"Fail-closed by accident" is a claim about control flow, and
    control flow is measurable** — build the exempted version and run the mutation. Ours printed
    *"spec-literal this ALLOWS"*.
  - **A site the ruling could not see, because the spec FACTORS where we INLINE.** §6.3's
    pseudocode delegates its resource dimension to `matches_scope`, so in the spec it inherits the
    site-1 fix for free and never appears in any count. Our `check_path_permission` open-coded the
    same predicate as `is_covered_by(include) && !is_covered_by(exclude)` — `matches_scope`'s body
    minus the new arm — so the hole survived there after all three named sites were closed. It is
    also the worst place for it: §6.3 is **sole** resource enforcement when `resource` is absent.
  **Enforcement.** (a) For any ruling that fixes a predicate, grep your tree for **re-implementations
  of that predicate**, not for its name — the tell is a call to a *containment* helper
  (`is_covered_by(`, `matches_pattern(` over an include/exclude pair) on a path that is
  *implementing a scope* rather than *asking a containment question*. Fix it by **calling the one
  function**, never by adding a copy of the arm; a rule with N implementations has N-1 places to
  drift back. (b) Any site a ruling declines to fix **with an argument** owes you the mutation that
  tests the argument, and the finding goes back upstream with the measurement rather than as a
  reading. Ours is `an_unmatchable_exclude_excludes_everything_at_every_site`, which carries the
  premise (`!patterns_overlap(...)`) and the consequence as two assertions so the next reader does
  not have to re-derive why the arm is there.
- **A ruling can re-commit, one section later, the very defect it corrected — and the seats it
  outlaws are the ones that are IMMUNE.** *(Candidate: bit us once as readers, 2026-09-13.)*
  `0.8.2.23` §1.8 states resolution integrity as a **property with two conformant mechanisms**,
  explicitly *"because a mechanism-shaped MUST would have outlawed the one implementation that is
  immune by construction"*, and K1.7's correction says the flat form *"specified the
  structurally-immune seat into non-conformance."* §5.2's J4 delta, in the same fold, then says a
  received `scope` whose declared `type` contradicts its dimension **MUST be refused `403
  capability_denied`** — which **neither go nor rust can implement**, because both drop the field
  at decode by construction (go has no `Type` field; our `decode_grant_entry` keys scope type by
  **dimension name** into distinct `PathScope`/`IdScope` types). A peer that never reads the field
  cannot detect a contradiction and so cannot refuse one.
  **The remedy is never to implement the refusal.** Adding a decode of a field we deliberately
  ignore, in order to reject it, is a worse tree and a new attack surface — it is the shape our own
  charter already forbids as *a pluggable mechanism to paper over a gap*. Route it and say which
  sentence of the same document contradicts it.
  **Enforcement:** when a ruling in a fold states a MUST as *"refuse X"*, ask whether a conformant
  implementation could be **unable to observe X**. If yes, the rule is mechanism-shaped and the
  fix is the §1.8 form — *a peer MUST NOT do Y; a peer that retains the input MUST refuse; a peer
  that discards it satisfies this by construction*. And check the **same fold** for the form done
  right, because a document that gets it right once has already written your routing argument.

## A `[SHOULD]` can introduce the defect its paired `[MUST]` exists to prevent

- ⛔ **When one revision carries a `[SHOULD]` and a `[MUST]` about the same quantity, the
  `[SHOULD]` is not the optional half — implementing it alone can be worse than
  implementing neither.** *(Ratified: bit two seats on the same day, 2026-10-01,
  `EXTENSION-NETWORK` 1.12 §5.0/§5.4. Ours caught during the unit; `entity-core-go`'s
  landed in their §5.0 unit the same day and was found by reading their source —
  `keepaliveLoop` / `markPeerActivity` / `recentPeerActivity`, `core/peer/keepalive.go`.)* §5.0 says each keepalive
  sleep **SHOULD** be jittered within `[0.75 × interval, interval]`. §5.4 says a loop's own
  ping **MUST NOT** count as activity for that loop, *"counting it would let the end that
  pings skip every other tick."*
  Both seats stamped "last activity" on every successful dispatch, their own pong included,
  and both suppression tests read `now - last_activity < interval`. On a **fixed** interval
  that expression is `interval < interval` — false — so the missing exclusion was inert and
  the code was correct **by one millisecond of luck**. Add the jitter and the sleep is
  `≤ interval` by construction, so the test becomes true on essentially every draw and the
  loop suppresses. Ours would have gone silent after its first ping; go's suppressed
  alternate ticks, giving an effective interval of ~`1.75 ×` configured and overshooting
  §5.4.1's detection envelope — the bound §A3 lets a consumer rely on — by ~75%.
  **A keepalive that stops pinging is worse than no keepalive, because it reports itself as
  running.**
  **Enforcement:** when a revision's text pairs a `[SHOULD]` with a `[MUST]` about one
  quantity, implement them in one change and write the row that only fails when both are
  present (`a_loops_own_ping_is_not_activity_for_that_loop`, row 2 — the state the loop is
  in on every tick after its first success). Before landing a timing `[SHOULD]`, ask which
  inequality in the code was previously true only at its boundary.

## Discharging a ruling changes the obligations on the OTHER side of the protocol

- **A both-ends protocol loop cannot be landed one end at a time, and the ruling will not
  say so.** *(Ratified: 2026-10-01, §5.0; the dialer half was routed to us by
  `entity-core-go`, who hit it first.)* `EXTENSION-NETWORK` 1.12 §5.0 rules that the
  **accepting** end must run the keepalive loop. Nothing in it mentions dialers — and the
  moment an acceptor pings, **every dialer owes a pong or gets demoted and evicted**,
  including clients that only ever dial: conformance clients, keystone matrix peers, and in
  this tree the reflexive probes in `srflx.rs` and the signaling carrier in `carrier.rs`,
  all of which dial through the no-dispatch-context `perform_connect` and used to drop every
  inbound EXECUTE. A pong needs no handler stack — §4.2 pre-authorizes connect in every
  state and a pong is a pure function of the ping — so the fix belongs at the reader, not in
  a dispatch context threaded through every probe.
  The same discharge also surfaces whatever the **acceptor's** ping silently assumed about
  its own authority: ours was an authenticated EXECUTE needing an originating capability
  that an accepted connection does not hold until §6.5 mutual minting, which a dial-only
  counterpart never performs — so the loop could not construct a ping at all. §4.2's
  exemption makes the **bare** connect EXECUTE the canonical shape for `ping`.
  **Enforcement:** when a ruling adds a loop at one end of a connection, enumerate every
  way this tree *dials* (grep the connect helpers, not just the peer builder) and ask what
  each one does with an inbound frame. Then ask what the new sender needs that the role it
  now runs in does not have.

## A superseded packet is a wrong packet, and only its successor's `Re:` line says so

*(Worked instances, relocated from `AGENTS.md` 2026-10-21, where the rule stays in three lines.)*
**Ratified 3-for-3**, and every one of them would have been built green:

- go's `-18-c` **replaced** `-17-b`'s seven items with twelve.
- go's `-19-e` §0 **withdrew** arch's D-18 (*"skip `-19-b` §0–§1"*) and a row of arch `-19-a` §3
  (*"its P-19-G row is superseded"*). Building D-18 as a **core** ruling would have been building
  a withdrawn item: the relay sentence is `EXTENSION-RELAY` 1.8 §3.1.1 and nothing in core moved.
- go's `-21-a` declares **no** supersession of `-20-a` §3, and its §0's *"nothing else rides this
  round"* is about new **feature** work — so `-20-a`'s security item stayed live while the newer
  packet's worklist table named only one item. ⚠ **The older packet is the easy miss**, because a
  reader who finds the newest one feels finished.

**The value is not finding a packet you missed; it is finding that the one you have is void.** So
the scan is *"is there a successor"*, not *"is there anything new"* — and a successor can be
addressed to somebody else, which is why `cc:` traffic is read too.

- **A successor can be cut WHILE YOU BUILD — three in one afternoon** (2026-11-25). go's `-25-t`
  asked G-25t-1 (refuse a `dispatch_capability` granted to the installer, CONTINUATION §4.2 (iii)), and
  we built it with its row. go's `-25-v` then held it (`-H` DRAFT 7 H9 admits the installer's own
  token), arch `-25-k` ruled for H9, go `-25-w` withdrew G-25t-1, and arch `-25-m` stopped `-H` and every
  new ask outright. The re-scan before the measurement found the hold. go's row text said *"HELD"*
  before we had read the packet. **Nothing reached `dev`**: the build stayed uncommitted and was dropped,
  and the relay-hop work from the same round was parked on `hold/relay-hop-g-25r-4`. ⚠ **Candidate,
  bit once:** a seat can send a packet in the middle of your build. Do not commit a build that answers
  a same-day ask until a re-scan shows no successor.

## A routed item is a delta against the sibling's tree

- **A routing's work item is a delta against the *sibling's* tree — recompute it against yours
  before you scope it, and say so in the reply.** *(Candidate: bit us once, 2026-08-21, caught
  before writing a line of code.)* core-go routed COMPUTE v3.26 as *"add the carve-out at the
  array-element boundary in materialize"* — a one-function change, with go's own diff as the
  worked reference. **We had nothing to carve out of.** `range` / `group-by` / `concat` /
  `assoc` did not exist here at all: the item was v3.24 (four primitives + five spec-pinned args
  types) **plus** v3.25's four corner rulings **plus** v3.26, three versions in one line of a
  ledger. A routing is written from the seat that landed it, so its scope is *their* delta;
  yours is whatever your tree is missing, and the two are only the same when both seats were
  level to begin with. **Enforcement — it is one grep and it is exhaustive, not a sample:**
  before scoping a routed item, enumerate the symbols it names in the **closed table that
  dispatches them** (here `dispatch_builtin` / `dispatch_builtin_alias` / `builtin_input_type` in
  `extensions/compute/src/builtins.rs` — the match arms *are* the inventory, so an absent arm is
  proof, not a partial grep). If the thing being amended is not there, the item is the whole
  chain: build it, and **report the scope difference in the reply** rather than closing the
  routed item as written — a seat that silently absorbs three versions into a one-line item
  leaves the ledger claiming a parity that nobody measured. Corollary for the reply: name the
  versions you actually landed, not the version the routing was titled with.
  **The delta runs in BOTH directions, and the over-statement is the one that wastes a rewrite**
  *(2026-09-01; the rule worked, so it stays a candidate — vindicated by the outcome it predicts,
  not by a second bite).* core-go's §4.7 report read our collapsed `403 invalid_signature` as
  *"rust does not distinguish an identity mismatch from a signature failure"* — but our §4.6 step-3
  binding was there all along, just ordered after step 2 where their probe could not reach it.
  Implementing the item as written would have added a check we already had. Recomputing found the
  real gap one sentence over, which the routing did not name: §4.6's *"MUST **also** verify
  `authenticate.peer_id == hello.peer_id`"*, absent here, so the handshake could change its claimed
  identity between frames. **A red row tells you the OUTPUT is wrong; it does not tell you which
  input produced it** — read your own function before believing a report about it, and put the
  correction in the reply as a measurement rather than leaving the ledger wrong.
- **A per-seat worklist reads as exhaustive PER SEAT, and the row that binds you may be filed
  under someone else's name.** *(Candidate: bit us once, 2026-09-06.)* That round's packet
  splits into a `### rust` and a `### py` relay section, each two items, under a shared ruling.
  Ours did not name `unsupported_content_hash_format` — `EXTENSION-TREE` Appendix A **v4.5**'s
  fourth `put` row — because that row was item **3 of go's own worklist**, go being the seat that
  noticed it. It binds every seat that ingests a `put`, and we were answering `invalid_request`
  for it. **A named section addressed to you is a claim about what the author measured at your
  seat, not an enumeration of what the version obliges you to do** — the same grammar as the
  *"nothing you shipped moves"* and *"no action owed"* traps already recorded, one level down:
  there the reassurance was a sentence, here it is the **document's structure**, which is more
  convincing because nobody wrote it as a claim at all. **Enforcement:** when a routing carries
  per-seat sections, read the **other seats' items** and ask of each whether the rule behind it is
  seat-specific or version-wide — and read the spec diff, not the routing, for the answer
  (`git show <fold> -- specs/`). A row in a shared Appendix A table is version-wide by
  construction. Cheap tell: an item whose fix is a **code value** rather than a code path.
  **Ratified 2026-09-10, and the second shape is a DEFECT filed under another seat's name that
  is also in your tree — at a site the author could not have known you had.**
  The §4 table of that round's relay gives rust *"`grantee` = the delivering engine"* and gives py
  *"stop minting `peers:["*"]` — it makes Dimension 4 vacuous."* Recomputed against our tree,
  **both** were here, split across two mint sites: `bindings/sdk::mint_delivery_grant` had the
  wrong grantee with `peers` correctly absent, and `core/peer::generate_deliver_token` had the
  right grantee with `peers: ["*"]`. Neither seat could have seen the other's half — arch read
  each tree's *one* deliver-token minter and each tree has a different number of them. The first
  shape was *"your section is not an enumeration of what binds you"*; this one is sharper,
  because the row addressed to someone else names a **rule**, and a rule is checked against your
  whole tree rather than against the site the author happened to read. Note which way the error
  runs: taking the table at face value would have left a vacuous Dimension 4 shipping behind a
  green gate and a routing reply claiming the item closed.
  **Enforcement:** for every row in a per-seat table — *including the other seats'* — extract the
  rule, then enumerate **your** constructors of the artifact it governs and answer per site
  (`grep -rn 'CapabilityToken {' --include=*.rs` for a credential; the type's constructor list is
  the region that closes). A site that is legitimately fine says so at the code with the criterion
  it was checked against, not with the shape it happens to have — `network_link::mint_deliver_token`
  is a self-grant and conformant, because for a lifecycle subscription the delivering engine IS
  the local peer, and that sentence is the difference between checked and pattern-matched.

## Named divergences

- **A carve-out on a value rule must key on the value's CODE, never on its in-flight variant —
  and name the criterion, not the category.** *(Candidate, same session, decided as lead.)* C-11
  Corner 1 makes `map`'s output element a contained position. go carved out the three
  *evaluation-limit* codes (`budget_exhausted` / `depth_exceeded` / `cascade_limit`) so they
  propagate. The carve-out is right for the wrong-sized reason: what makes containment incoherent
  is a resource **shared across the elements** — `budget.operations` is one counter pinned at 0 by
  `saturating_sub`, so containing it fills the array at a split point decided by cost accounting
  and then reports **success** for an aborted evaluation. `depth_exceeded` does not share that
  property (`budget.depth` is restored on unwind), so it is element-wise and contains, exactly like
  `div(x, 0)`. **Named divergence from go, routed, and deliberately kept out of the frozen corpus
  at both seats.** The half that is not a judgement call: the predicate MUST read the `code`, because
  keying on `ComputeValue::Error(_)` vs the SA-1 entity form would reinstate the precise §2.4
  provenance-dependence the ruling exists to remove — with the consequence, stated rather than
  hidden, that an *authored* `compute/error{code: budget_exhausted}` also aborts a `map`. Teeth:
  `the_map_carve_out_is_shared_resource_not_limit_code`, whose two halves fail under go's wider set
  and under no carve-out at all.

## The boundary is the normative sentence, then sweep it

- **A routed pointer is a starting point, not the boundary — derive the boundary from the
  normative sentence, then sweep it.** *(Ratified: bit us twice in two shapes, same day.)*
  A routing note names the site somebody **measured** or the line they **read**; the spec
  names the sites that **bind**. Those are not the same list, and stopping at the pointer
  closes the routing item with the defect still in the tree, behind a green gate. Before
  implementing any ruling, write down the boundary in the spec's own terms — then find every
  place in *our* code that falls inside it. The two that earned this:
  - **Sibling *sites*.** §2.4's code-only `compute/error` rule names the §7.2 `result_path`
    write and the SA-9 `store` crossing in one sentence. Arch routed only `store`;
    `result_path` was broken identically (minted form handled, SA-1 value form passed
    through verbatim). `materialize_error_value` now serves both — `d149915`.
  - **Sibling *arms*.** An earlier packet routed `apply.rs:187`, the builtin intercept.
    That same function had a second arm — the unrecognized-bare-name fall-through — which
    reached external dispatch with `capability`/`resource` still attached, where they *would*
    be honored. §2.1 keys on the **path**, not on the name resolving, so both arms bind —
    `747b41a`.
  - **Sibling *directions*.** A rule about what may appear on the wire binds the **encoder,
    the decoder, and every construction that feeds them** — and the lenient direction is the
    fail-open one. CAP-6 ("an unrepresentable temporal term MUST be absent, never wrapped or
    saturated") was routed as a mint-side clamp; the same field was also encoded through
    `x as i64` (negative above `i64::MAX` — and ROLE §5.3's `saturating_add` produces exactly
    that input) and decoded through `try_from(...).ok()`, which read a value **go refuses**
    as *absent*, i.e. as a cap that never expires. Fixing only the mint leaves us honoring
    the tokens the cohort's unfixed peers already emitted — `entity_ecf::uinteger` +
    `decode_temporal_field`.
  - **Sibling *derivations*.** A rule about how a value is *derived* binds every site that
    derives it, and the sites are found by the argument, not by the grep. §5.2's
    `target_peer = extract_peer(execute.data.uri, local)` was routed as one conformance FAIL
    at `connection.rs`; compute's `compute/apply` F2 dual-check computed the same argument
    the same wrong way, from an *expression-supplied* path, and it is the ceiling that check
    exists to enforce. Of 15 `check_permission` callers, 13 build a local-qualified pattern
    themselves and are correct — the two that take a caller-influenced path are the two that
    bind. Sweep by *"where does this argument come from"*, not by the callee's name —
    `80d9f67`.
  - **Sibling *producers*.** A rule about what a value may be binds every site that
    *mints* the artifact carrying it, and the routing names the ones somebody exercised.
    §6a.9.1's ttl cascade and ceiling were routed as `register-request` + `renew-request`;
    `approve-request` is a **third** producer of peer-issued bindings, minting from a body
    queued days earlier, and it had neither. A manual-mode registry could therefore sign
    above a ceiling the operator had already lowered. Found by asking *"who else calls
    `issue_binding`"* rather than by following the two op names in the packet — the boundary
    is the mint path, not the routed operations (`c06a6ab`).
  - **Sibling *halves of one index*.** When a lookup changes shape, the **write** that feeds
    it is inside the boundary. §6a.6's by-target revocation index was routed as a read-side
    scan-vs-lookup finding; the fetch path already *read* by-target remotely but **cached
    under the own-hash key**, because the local side scanned. Landing only the lookup would
    have made every fetched revocation invisible — a silent fail-**open** on the check that
    excludes a compromised binding, strictly worse than the scan it "fixed". A read-shape
    change with no corresponding write-shape audit is half a change — `a23bb27`.
    **And the inverse, from the same index one packet later: a routed pointer can name the
    wrong *layer*, so check that the sentence cited governs the site cited.** Ledger item R-4
    quoted §6a.6 (*"an O(1) index lookup, not a scan"*) at `resolver::is_revoked`. §6a.6's
    argument is a **`registry`** and it is called from **§6a.4**, the peer-issued algorithm —
    the reader `a23bb27` already converted. The site R-4 named implements **§3.1**, a different
    sentence that constrains no storage path, and conformance drives it as a scan. Implementing
    the citation made a green peer red. **A section number in a routing is a claim about which
    rule binds your code, not a fact** — read the sentence, check its arguments and its caller,
    and answer with the measurement when they do not line up (here: core-go scans at the same
    layer, so the divergence the item describes does not exist between the seats) — `cf570b2`.
  - **Sibling *writers of one context*.** Arch A-28a-5 named `build_handler_emit_ctx`'s
    `writer: None` as why a pulled file never reached a mount. That builder serves only the two
    `config` ops; every working-tree write (`apply_snapshot_diff` for pull/merge/checkout/revert,
    `resolve`'s bind) wrote `ExecutionContext::default()`. Fixing the pointer alone changes
    nothing a mount sees. The boundary is §16.1's *"the tree write that placed the binding"*:
    every revision write under a caller's prefix (`working_tree_ctx`, 2026-11-28; gate
    `a_pulled_file_record_reaches_a_mounted_disk.rs`, mutation-RED with no writer).
  - **Sibling *fields named by one sentence*.** §4.4.17 V6 says *"every `exclude` /
    `exclude_types` pattern"* and §2.4 gives both the same matcher. The routing, and every
    example anyone quotes, is about `exclude` — so `exclude_types` sat there as an **exact
    string compare**, silently ignoring every patterned entry a peer had stored, and it is
    the field where the four forms are *most* visible (`app/*`, `*-draft`). Same packet, same
    shape one layer out: the SDK built `fetch`'s params through the **log** builder, so a
    rename to `log`'s field would have left `fetch` emitting a type that no longer declares
    it. When a rule's sentence names two fields, grep for the second one — it is the one with
    no example — `59e6f55`.
  - **Sibling *methods of one trait* — a DECORATOR inherits every default it does not name,
    and a defaulted method that is documented as unsafe-for-real-use is a trapdoor under
    every wrapper in the stack.** `LocationIndex` gives `compare_and_swap` /
    `compare_and_remove` / `compare_and_create` default bodies that are a non-atomic
    `get`+`set`, and says so at the definition: *"Real backends MUST override this with an
    atomic implementation."* Every **backend** did (`Memory`, `Sqlite`, `Opfs`, `Idb`). Both
    **decorators** — `IndexingLocationIndex` (query) and `JournaledLocationIndex` (persist) —
    forwarded `get`/`set`/`remove`/`list`, named none of the CAS trio, and so silently
    supplied the broken default *in front of* a correct backend. `IndexingLocationIndex` sits
    unconditionally between the base index and `NotifyingLocationIndex` whenever `query` is
    on (the default), so `MemoryLocationIndex`'s atomic CAS was reachable **in unit tests and
    unreachable in the peer**: every CAS the shipping peer performed was a read followed by
    an unconditional write, §3.9's `expected_hash` on `system/tree:put` included. The
    observable was two root-tracker updates logging a successful CAS from the *same* expected
    root and a write leaving the tracked trie for good (`7776675`). Note the direction: the
    wrapper did not *break* a method, it **declined to mention one**, so there is no diff to
    review and no compiler error — `impl Trait for Wrapper` is the one construct where doing
    nothing is an active choice.
    **Enforcement, and the test shape is the load-bearing half.** (a) For any trait with
    defaulted methods where a default is documented as degraded, enumerate `impl <Trait> for`
    across the tree and check each **wrapper** forwards the whole contract, not just the
    methods it had a reason to touch — the region that closes is the `impl` list, not a grep
    for the method name (which finds the backends and misses exactly the wrappers that are
    the bug). (b) **Assert which method the inner layer SAW, never the value it returned.** A
    decorator on the non-atomic default returns the *correct answer* single-threaded — it
    reads, compares, writes — so no value-based assertion can separate the two
    implementations, and a suite full of them stays green through the whole defect. The
    discriminator is a counting spy on the backend
    (`cas_is_forwarded_to_the_backend_not_synthesized_from_get_and_set`, `extensions/query`):
    forwarded → the backend's `compare_and_swap` is entered; inherited → the backend sees
    `get`+`set` and zero CAS calls. Its neighbour `a_losing_cas_does_not_disturb_the_indexes`
    is deliberately kept **green under the same mutation** as the standing proof that the
    value assertion cannot see this class.
  - **Sibling *rulings in one fold* — when a routing relays a spec VERSION, the boundary is
    that version's diff, not the relay's worklist.** *(**Ratified 2026-09-04**: bit us twice,
    the second time through a cross-impl validation report rather than a fold relay — see the
    second half below.)* Arch's relay named one item (FM-2e, the
    `protocols` absent/empty arm) and added *"rows 1 and 10 as you built them are conformant;
    **nothing you shipped moves**."* Both sentences were true and neither is a statement about
    a row we had **never shipped**. `0.8.2.4` folded six normative changes; reading the fold
    commit's own diff against our tree found that the same edit splitting row 10 had also
    moved the *state* half's status **400 → 409** and given it `connection_sequence_error` — a
    §9.1 conformance line we answered `400 handshake_failed` pre-hello and `400
    authentication_failed` at the second frame, **neither of which is a pair in any row of
    §4.7**. A relay is written from the seat that landed the fold, so it names the items that
    seat had open; a fold is a diff against the *spec*, and every seat's delta against it is
    its own. **The trap is specific to the reassuring sentence:** "nothing you shipped moves"
    scopes to what you shipped, and a missing row is not in that set — the more confidently a
    relay clears you, the more precisely it is talking about the code you have.
    **Enforcement:** when a routing cites a version bump, `git show <fold-commit> -- specs/…`
    in `entity-core-protocol` and enumerate the normative changes yourself before scoping the
    work — the fold commit's own message lists them, and the §9.1 conformance-profile block is
    where a new obligation gets a line a check can read. Then diff *that* list against your
    tree, and report the items the relay did not name rather than closing the one it did.
    Same shape as the *"a routed work item is a delta against the sibling's tree"* rule below,
    one level up: there the routing under-described the work, here it under-described the
    ruling.
    **Second shape, 2026-09-04, and it is what ratifies this: the clearing sentence came from a
    CROSS-IMPL REPORT, and the item it did not name was in the SAME proposal one section over.**
    core-go's type-op 404 report is addressed to us as *"informational — the ops are a
    §12.2/§12.3 MAY; if you do not build them the check SKIPs cleanly, **no action owed**"*, and
    every word is true of `converge`/`adopt`/`reconcile`, which we do not build. But
    `PROPOSAL-TYPE-OPERATION-ERROR-TAXONOMY` §6a.3's closing sentence — *"rust's row-4 `404
    not_found` narrows to `type_not_found`"* — is about `compare`/`compatible`, the SHOULD ops
    all three seats **have** built. A sibling gates what they had a divergence on; the ruling
    binds whatever it binds. **The tell is the same reassuring grammar as the fold relay, so
    treat "no action owed" exactly like "nothing you shipped moves": it is a claim about the
    surface the author measured, and it is at its most confident precisely where its scope is
    narrowest.** And the boundary here is cheaper to enumerate than a fold's — the proposal is
    one document: read the ruling itself before accepting a report's summary of it, and grep it
    for your own seat's name (`grep -n -i rust <proposal>`), which returns the sentences written
    *about* you rather than the ones the sender happened to gate. Landed as `29a6f5a`, and it was
    hiding a second defect (a `404` answering an encode failure) that no report would ever have
    named because no seat can see it from outside.
    **Third shape, 2026-09-16, and it is the one a CLARITY revision produces: when a ruling
    WITHDRAWS a prohibition, it hands the withdrawn input to some OTHER rule — and the question
    you owe is not *"does this delta oblige me?"* but *"do I implement the rule it just handed the
    input to?"*** `0.8.2.26` opens *"not one delta adds an obligation to a conformant peer … eight
    of the nine withdraw a prohibition"*, scores `DR-3` **"no — a prohibition was withdrawn"**, and
    `entity-core-go` relayed it as *"nothing in either of your trees moves."* All of that is
    accurate. What `DR-3` withdrew is §4.11's ban on answering `non_canonical_ecf` on the framing
    arm, and what it did with the input was **partition** it: tagged-but-decodable bytes move to
    `ENTITY-CBOR-ENCODING` §6.3, a rule older than the fold and one we had never implemented. The
    delta obliged nothing; the rule on the far side of the partition obliged everything, and a
    reader tracking obligations-added sees zero.
    ⚠ **The tell is the word *partition* — or *"is not this arm, it is that one"*, or a table row
    that MOVES rather than appears.** A withdrawal is a redirection, so read the destination.
    **Enforcement: for every delta a fold scores as a withdrawal or a clarification, name the rule
    the input now lands on and grep your tree for that rule's enforcement point** — not the fold's.
    Here that was one grep (`grep -rn 'non_canonical_ecf' --include=*.rs`), and the answer was five
    hits of which **none was an emission site**: four comments explaining why the code does *not*
    apply, and one `cmd/` conformance harness. A code with no emission site is a rule with no
    implementation, whatever the comments around it say.
  - **Sibling *inputs* reaching one call site — a MUST NOT on a CODE binds everywhere that
    code is written, and the routing will scope it to the input somebody measured.**
    *(Candidate: bit us once, 2026-09-02, caught before reporting the item closed.)* `0.8.2.5`
    ruled CE-1 and, in the same note, said flatly *"Implementations MUST NOT emit
    `connection_required` or `handshake_failed`"* — with the ground *"both are minted codes in
    no spec code set"*, which is a property of the code wherever it appears, and the precedent
    `invalid_signature`, a spelling §4.7 retired everywhere rather than at one site. The relay
    routed only CE-1's input. But `handshake_failed` was a **call-site default**, and the input
    the relay named was not the only one arriving there: a `hello` whose params are not a hello
    reached the same two defaults and had nothing to do with CE-1. Fixing the routed input alone
    leaves a MUST NOT violation behind a green gate. **The tell is grammatical**: read whether
    the MUST NOT's object is the *input* ("this frame is refused X") or the *token* ("MUST NOT
    emit X"). The second one's boundary is `grep -rn '"<code>"'`, and it is the whole tree.
    **And the sweep will cost you a control, which is the second half of this entry.** Rows 5+6
    of `prehello_authenticate_is_invalid_nonce_on_both_transports` existed to pin that residual
    to its private code, so relabelling the catch-all went red. After the sweep the catch-all and
    §4.7 row 10 share `invalid_request` **because the ruling says they are the same class** — the
    property is gone by ruling, not by oversight, and no rewrite brings it back. That is the
    inverse of the "a fix can retire a neighbouring control" entry below: there a re-route moved
    an input off a shared fallback, here a ruling merged the fallback's code with a coded row's.
    Same remedy: say at the test which property died and assert what still discriminates (here
    the pair against the three coded pairs around it, plus a `!handshake_failed` term that is
    now the only assertion in the tree that reddens if either default is reverted).
  Also check every **form** the value arrives in: a kind-based predicate (`is_error`) makes
  the enum variant and the entity variant one fact, so a site fixed for one is not fixed.
  And when a swept site turns out to be **fine**, prove it and say so at the code rather than
  "fixing" it silently — three `n as u64` casts read as truncations and are not, because
  `ciborium::value::Integer` is bounded to CBOR's integer range. An unproven negative in a
  sweep is how a no-op change gets reported as a fix.
  **Enforcement:** each swept site owes a test that is verified to fail against the prior
  behaviour — run the mutation, don't assume the assertion bites. For a wire-shape change,
  the cross-impl half is `validate-peer -category <touched>` against a live peer, and check
  the **check's own message**, not the summary line: go's CAP-6 strong probe is conditional,
  so a skipped probe and a passed one both read as `PASS` in the table.
- **Where our ordering deliberately departs from §4.1 pseudocode, say so at the code and
  name the filed issue.** Q23's rejection is structural — before args, `resource` or
  `capability` are resolved — while the pseudocode places it *after* resource evaluation
  (which would return the resource's error instead of `invalid_expression`). Go, rust and py
  all reject early; the ordering is filed as go spec-issue `2026-08-16-d`. §8.3 says
  implementations follow the pseudocode, so an undocumented departure reads as a bug and
  invites a "fix" that would diverge us from the other two seats to match text under
  correction. Gate the ordering with a test that can tell the two apart —
  `test_builtin_apply_rejects_capability_or_resource` uses unresolvable hashes, so early
  rejection yields `invalid_expression` and late would yield `not_found`.

## A watermark nobody advances is a counterpart nobody reads

- ⛔ **A session that scans only the counterpart it is working with leaves every other watermark
  standing, and a standing watermark looks exactly like a quiet counterpart.** *(Candidate: bit us
  once, 2026-11-28.)* `TRACKER-entity-browser-rust.md` stayed at `-22-c` from 2026-11-23 while
  browser-rust sent three packets **`To:` us** (`-26-d`, `-26-e`, `-27-d`, with one kernel defect,
  K-70, and an open decision, BR-26d-1). Every session in between read go, py and arch. **The
  enforcement is one command at session start:** `grep -m1 "Last read" docs/status/TRACKER-*.md`,
  then fetch every counterpart whose line is older than today and list its outbox. That is a
  minute of work and it covers every counterpart.

## Correcting a control does not correct the readings taken under the old one

- ⛔ **A watermark, a gate, a scanner — fix the rule and the readings already
  recorded under the broken rule are STILL BROKEN, and they read as clean.**
  *(Candidate: bit us once, 2026-10-02, one day after we wrote the rule and
  routed it to the cohort.)* On 2026-10-01 the date-only watermark hid seven
  packets; we promoted *record the LETTER, not just the date* into `AGENTS.md`
  **and** into the shared overlay, and moved the two trackers the miss was found
  on. **The other three trackers kept their date-only lines**, and
  `TRACKER-entity-core-py.md`'s said in as many words: *"their outbox holds
  exactly one packet … a real empty scan rather than a checkout that was not
  refreshed."* It was not an empty scan. py's `-a` and `-b` were both dated to
  the watermark's day, and `-a` was addressed **`To:` us** with two direct asks.
  Nothing was missed on the substance — both asks were already satisfied in this
  tree — **and that is luck, not the control working.**
  **Two transferable parts.**
  (a) **The failure mode of a corrected control is a CONFIDENT NEGATIVE
  CLAIM left standing in prose.** The stale sentence was not a missing check; it
  was a paragraph asserting a clean scan, written to be reassuring, and it
  survived the fix because the fix was to the *rule* and not to the *readings*.
  A stale `⚠` warning is harmless; a stale "we looked and there was nothing" is
  the thing that stops the next session looking.
  (b) **Promotion has a sweep step and this repo already knows it** — it is the
  same shape as *a rule promoted at one site and not swept at its restatements*
  (`L23`), with the restatements being **recorded measurements** rather than
  code. The ratchet's *"if it didn't land, it didn't land"* is about the rule;
  this is about everything the rule invalidates.
  **Enforcement:** when a scanning rule changes, `grep` every artifact written
  under it and **re-take the reading**, in the same session — here
  `grep -l 'Last read' docs/status/TRACKER-*.md` is a five-file closed list, and
  a tracker whose line lacks a letter is a tracker that has not been re-scanned.
  The id of the rule is not the fix; the re-scan is.

## A literal transcription of a NEW clause can reorder itself ahead of an EXISTING ordered gate

**Mechanism.** A revision adds a predicate and names where it is consulted (*"`grant_readable`
opens the loop in `check_permission`, `check_grant_covers`, `check_path_permission` and
`grant_subset`"*). Transcribing it at the **decode boundary** instead is tempting — the value it
judges is normalized away later, so the boundary looks like the only place it *can* live — and it
silently promotes the refusal **above every gate that used to run first**.

`0.8.3.24`'s §5.2 says a grant is readable only if *"`peers`, if present and not null, is readable
and **holds only `*` and peer-ids**."* Folded into `decode_grant_entry`, a grant whose `peers`
value is not a peer-id became unreadable → `grant_subset` false → the whole capability fails §5.6
attenuation **inside `verify_request`** — which §6.5's established ladder runs **before** the §1.4
address gate. So an EXECUTE at a foreign handler uri got `403 capability_denied`, and the address
refusal §6.5 step 3 calls *"a gate, not an ordering preference"* never fired. The peer answered an
authorization verdict about a request it owed an address refusal.

⚠ **The outside measurement caught it and our own suite did not.**
`authz.dispatch_inbound_foreign_namespace_refused` went `400 invalid_request` →
`403 capability_denied` on a live run; `make test` stayed green through the regression, because no
row of ours drove a *foreign* handler uri with a cap whose `peers` value fails the form check. go's
fixture is built for exactly that ordering and says so in the source: a cap carrying *"a
syntactic-but-unowned foreign peer id: exactly 46 Base58 chars so every impl's `is_peer_id`
recognizes it"*, with the comment *"the peers scope on the delegated cap is irrelevant — **the gate
fires ahead of authorization** — so any scope exercises it."*

⭐ **The test to apply before transcribing a new predicate into a boundary: what used to answer
first, and does it still?** Split the clause if the answer is no. Here the **shape** of `peers` is
decode-time readability (an ill-typed scope is normalized away and cannot be re-judged later) and
the **values** are not — they stay at the dispatch check (`peers_dimension_admits`) and at mint
(`non_canonical_peers_value` → `400 unsupported_key_type`, which is where §3.6 puts them anyway).

**Enforcement.** `core/capability/tests/grant_readable.rs`'s
`a_peers_value_that_is_not_a_peer_id_is_not_a_decode_time_readability_failure` — it asserts the
*non*-refusal, with the shape half beside it, so the two halves of one spec sentence cannot drift
back together. Filed in `docs/SPEC-AMBIGUITIES.md` with both open questions (shape-vs-form for
*"peer-ids"*; whether the clause gates attenuation at all given the ordering) and routed.

**Provenance.** 0.8.3.24 build, 2026-10-05 — shipped, measured by go's gate, reverted the same
session.

## Turning a fail-closed REJECT into a marked state opens the surface that used to be covered by the rejection

**Mechanism.** A revision requires carrying an invalid value instead of rejecting it, because some
*other* rule needs to see its neighbours. The rejection was doing unnoticed work elsewhere; the
mark does not.

`0.8.3.24` makes attenuation **per grant pair** (§5.6, keystone G-5): a readable sibling parent
grant must still cover the child, so a decoder that fails the whole token on one ill-typed grant is
fail-closed and **too** closed. Correct fix: mark the grant unreadable, keep it in the list. But
`decode_grant_entry` returning `Err` had also been the **only** thing stopping an unreadable grant
from being **minted** — so the moment it decoded successfully, `request`, `delegate` and
`configure` would all have *issued* one. **A fail-closed defect traded for a fail-open one is not a
fix.**

⚠ **go built it the strict way first and had to back it out** (`-a` §3 item 2), which is the
cross-impl half: the per-pair rule is what forces the mark, and the mark is what opens the mint.
The two halves land together or not at all.

⭐ **The check to run when a reject becomes a mark: grep every path the `Err` used to short-circuit
and ask what now reaches it.** Here: the three issuing operations (P-2's ladder), and the encoder —
re-encoding a marked grant emits a **well-formed grant the granter never signed**, because the
ill-typed value was normalized at decode. Making the encoder fallible puts the compiler on it.

⚠ **And P-2's rung 1 must precede the typed decode, not follow it.** *"Read on the raw params,
because a typed decode turns it into the decode error's code"* — our
`decode_capability_request` answers a non-array `grants` with `"grants must be an array"`,
surfaced as `invalid_params`, so a rung placed after it is unreachable code that reads like a
check. Measured: the first cut landed below the decode and the `grants: null` row failed with
`invalid_params`.

**Enforcement.** `extensions/capability/src/tests.rs` —
`p2_an_unreadable_grant_is_refused_at_every_issuing_operation` (all three ops, `configure`
included), `p2_rung_one_reads_the_grants_list_on_the_raw_params`,
`p2_readability_outranks_the_peers_value_code`, and
`core/capability/tests/grant_readable.rs`'s `an_unreadable_grant_is_never_re_encoded`.

**Provenance.** 0.8.3.24 / P-2 + G-5, 2026-10-05.

## A rule stated about a property of a token owes a sweep of every path that MINTS one

**The instance.** Post-`0.8.3.25` revision 10 §7 admits a `system/validate/` seam only on a
chain **whose root names the seam** (go's reading (c), the one of three that reads the token
alone; `A-R10-1` is unruled). go built the dispatch half and the **handshake** mint half
(`WithoutSeamNames`, `core/protocol/connect.go`), and that is two of the three places a root
comes from. The third is **`system/capability:request`**, which mints `parent: None` with the
caller's requested grants bounded by the caller's capability — so on the open-access posture
the seams run in, any authenticated stranger satisfies *the root names the seam* **by asking
the peer to mint it one**, in two calls.

⛔ **The ruling named a dispatch-time property, so both seats swept dispatch-time
call sites.** Nobody swept *producers*. §4's boundary discipline already says a routed
pointer is a starting point; this is the producer-side instance of it, and the question that
would have found it is mechanical: **when a rule reads a property of an artifact, enumerate
every path that creates one** — here `authenticate`'s mint, the §6.5 (b) reciprocal mint,
`request`, and `delegate` (a child, so the root check still looks past it).

**The same sweep in the other direction: every READER of the thing the rule now reads.**
Reading (c) made the handshake token's **contents** load-bearing for the first time. The §3
advertisement filter sits between the assembly and the token, and it had been dropping grant
entries for three revisions without consequence, because the old seam gate asked the *tree*
who the operator had named and never looked at the token. **A filter whose output nothing
reads is a filter nobody has tested** — and what it dropped was precisely the four seam
entries go's harness writes.

**Enforcement.** `a_request_minted_root_may_not_name_a_seam_for_a_key_no_entry_names`
(`core/peer/tests/rev10_scoped_expiry_and_seam_root.rs`) and
`the_advertisements_unconstrained_axes_keep_a_foreign_namespace_seam_entry`
(`core/peer/src/lib.rs`). Mechanism and the axis spellings:
`AUTHORIZATION-AND-CAPABILITY.md`'s revision-10 entry.

**Provenance.** Revision 10 build, 2026-10-10. Both holes found here and routed to
`entity-core-go` and `entity-system-architecture`; the `request` hole is the cohort's, not one
seat's.

## ⛔ A RULING IN ONE EXTENSION CAN VOID A FILED INTERIM CHOICE IN ANOTHER, AND NOTHING ROUTES THAT

2026-10-15. `docs/SPEC-AMBIGUITIES.md` carried a long, careful entry on `EXTENSION-RELAY`
§3.1.1's terminal hop: we implemented raw-frame delivery **literally**, recorded go's
decode-then-redispatch as the deviation, and listed migration steps **owed by go**. The entry
read as settled, and the `relay` category was 15/15.

It was void. `ENTITY-CORE-PROTOCOL` §4.2a (`0.8.3.26`) — *"a session carries only frames its
authenticated peer authored"* — makes raw-frame terminal delivery **refusable by any
conformant destination**, and `EXTENSION-RELAY` §4.2 now says so in a sentence, with §3.1.1
rewritten to *"an inbox delivery the relay authors `[MUST, v1.6]`"*. **We were the outlier,
not go.**

⭐ **Nothing connected the two documents.** The core-protocol fold was read, built and
measured; the relay ambiguity file was not re-opened, because nothing in the fold mentioned
relays and nothing in the ambiguity file mentioned sessions. **What found it was our own new
authorship rung refusing our own relay's delivery** — two live-TCP relay tests went red
naming nothing about relays.

⚠ **The sentence in our own entry that read as the fix is the one that dated it:** *"the
session peer (the relay) is decoupled from the EXECUTE author (already true in Rust —
`verify_request` does not bind author to session peer)."* That decoupling was the interim
choice's load-bearing assumption, stated as a feature, and §4.2a is precisely the rule that
forbids it.

**So, on every fold:**

- **Re-read `docs/SPEC-AMBIGUITIES.md` for entries whose load-bearing assumption the fold
  touches** — not entries about the folded section, which is the search that finds nothing.
  Grep the fold's *rule* against the ambiguity file's *reasoning*: here, "author" and
  "session" against an entry filed under "relay".
- **An interim choice states a premise; a fold can retract the premise without naming the
  choice.** The entry most at risk is the one that explains *why* our divergence is safe.
- **When it resolves against you, keep the original text.** The RELAY entry is retained
  verbatim under a RESOLVED banner: the record of what we chose, argued, and asked another
  seat to migrate to is the useful artifact, and deleting it would erase the fact that the
  cohort disagreement was ours.
- **The owed build gets an id and a measured row, not an `#[ignore]`.** `R-RELAY-TERM-1`; the
  two tests now assert §4.2a's refusal, so the gap reddens the day the conformant hop lands.

---

## When you change a scanning rule, re-take every reading made under the old one

*(Relocated from `AGENTS.md` 2026-10-19 when that file hit its cap; the rule's one-line form
stays there with the grep.)*

Fixing a scanning rule does not fix the lines already written. A **date-only** watermark left
standing on three trackers the day after the *letter* rule landed hid a packet addressed `To:` us
for a day — the rule was right, the readings under it were not, and nothing re-read them.

⛔ **The dangerous residue is a confident negative claim in prose.** A tracker line reading
*"a real empty scan rather than a checkout that was not refreshed"* is what stops the next session
looking: it answers the question a reader would otherwise ask. So when the rule changes, the prose
written under it is stale evidence, not context.

**Enforcement.** `grep -l 'Last read' docs/status/TRACKER-*.md` is the closed list — every file
that carries a reading, which is every file that needs re-taking.

## A sibling's packet is an instrument for defects you share

*(2026-10-19.)*

`entity-core-py`'s round reported *"the `plain` red was a duplicated field"*: their connection
record wrote `channel: "ecs"` for **every** TCP connection, `plain` included, so `is_secure`
returned true over `plain` and §4.2a's *"every authored request carries `expires_at`"* went
unenforced. Their check `session_own_request_without_expires_at` answered `200` where it owed a
refusal.

⭐ **That is a defect class, not a py bug, and the watermark is what delivers it.** The same shape
was available here — a channel name defaulted at the record-writing site rather than threaded from
the handshake that ran. It was checked explicitly against our peer over both bindings rather than
reasoned about, and the check passes on both. ⚠ **A packet addressed to someone else (we were
`cc:` at best) carried the most directly useful finding of the day** — which is the argument for
reading the ones not addressed to us.

## An architect's per-seat "check" is a hypothesis, and so is the sentence you think you built

*(2026-11-03, companion DRAFT 13; candidate — an instance of "an enumeration in a ruling is a
hypothesis about your tree", in the per-seat-table shape.)*

- **Arch's §4 table read our tree at `db60b47` and said item 42 was *"built; check"*.** It was
  a real defect: `entitled_signers_arriving` selected from the content store, which a merge
  fills with everything it **carries**. go's identical row was the same defect at go, and so was
  its *"D order unchanged"*. ⭐ **go's relay said so in its own words** ("the arch 'check' was a
  real defect at go") — the relay was the better reading again (F122). **A "check" cell is a
  reading done without building; treat it as "build the control row and see".** Ours:
  `item_42_a_keeper_selects_from_what_the_merge_binds_not_what_it_carries`.
- **And we built DRAFT 12 item 38 from the proposal text, not the packet, and still missed a
  sentence of it**: *"Every other refusal QUORUM's operations answer carries its status's default
  code."* It sits at the end of an item whose subject is the fork, so a build that took the item
  as *"add the fork row"* stopped before it. Four undefined QUORUM 400 codes stayed on the wire
  for a round (`invalid_threshold`, `signer_set_failed`, `encode_failed`, `store_failed`); go
  found the same four-of-a-kind at its seat. **Enforcement:** for each item you build, list every
  `[MUST]`-bearing sentence of it and name the site that implements each — a sentence with no
  site is either a check you owe or a "not ours" you write down. `status_code_vocabulary.rs` is
  the gate that would have shown it, had the codes been read against QUORUM's new §6.6 rather
  than frozen as emitted (the freeze records what we EMIT, `AGENTS.md`).

## A session cut short drops the writes nobody checks: the watermark and the changelog

*(2026-11-05; candidate, bit us once. No enforcement point yet.)*

A round ran out of host disk midway (btrfs metadata full). The next session found the code
committed, but two of the round's writes had never happened, and **both read as clean**:

- **Three `entity-browser-rust` packets addressed `To:` us had been read and acted on** (one
  produced a doc fix), and **no tracker row was written and no watermark moved**. The tracker
  still printed a watermark two packets old, which is indistinguishable from *"nothing since"*.
- **Three code commits carrying a breaking wire change had no `CHANGELOG.md` entry.** Every
  earlier round had one, and nothing checks for it.

Neither is a new rule: both are writes the round's close-out owes. What failed is that the
close-out lived in the session's head, and **the session that dies takes it with it**.
**On resuming an interrupted round, before anything else:** (1) for every tracker, list the
counterpart's outbox past the watermark and check that each packet `To:` us has a row; (2) `git
log --oneline <last CHANGELOG commit>..` over code paths, and check each `feat`/`fix` is in the
`[Unreleased]` section. A script that does (1) across `TRACKER-*.md` would make this a check, and
then this entry is deleted.


## A "cheaper variant" of a spec procedure is a different predicate (2026-11-07, IDENTITY §3.6)

**Symptom you arrive with:** a counterpart warns that the spec's pseudocode is exponential as
written, and your seat does not show the cost.

**Mechanism.** §3.6 step 5 is `identity_verify_cert(link)` for every link, which re-walks each
link's chain: 2^N read literally (go measured 35 s at 18 links). Ours never paid it because the
links ran `identity_verify_cert_no_chain`, written "to avoid infinite recursion", which also
skipped **step 3** (authority revocation). So a link revoked by its quorum left every cert under
it verifying. The absent cost was the symptom of the missing step.
**Rule:** when a literal reading is too expensive, keep the procedure and memoise its VERDICT for
one top-level call (one call sees one state); never substitute a variant that drops steps.
**Enforcement:** `s36_a_link_its_quorum_revoked_fails_the_chain_below_it` (red before the fix),
`s36_a_long_chain_verifies_each_link_once` (24 links in 0.05 s; with kept verdicts unread it did
not finish in 120 s).

## A ruling that makes one extension's rule ANOTHER extension's function, across an edge our DAG lacks (2026-11-10)

**Symptom.** A ruling says *"ROLE §4.7 recognition IS `identity_verify_cert`"*, but `entity-role` may depend on
`entity-attestation` only. The only extension-to-extension edges are the four in `AGENTS.md`. So the obvious edit
(`use entity_identity::…` in `role/`) breaks the DAG, and the tempting second edit is to re-transcribe the verifier
inside ROLE, which writes the rule twice. That is the F167 shape, and it is the exact defect the ruling removed: ROLE's
own walk missed a handoff's, a recovery's and a sub-controller's keys.

**What we did** (IDENTITY repair set §7.14 item 5, cut H):
- The owning extension exposes the predicate as a method: `IdentityHandler::recognizes_agent`.
- The consumer gains **additive** `_with` entry points that take it as an `Arc<dyn Fn>`
  (`entity_role::{build_policy_resolver_with, resolve_grants_with, AgentRecognizer}`). The old signatures stay put,
  since their structs are `pub` with `pub` fields.
- **`core/peer`, the composition root**, wires one into the other under `cfg(feature = "identity")`. That edit
  adds `cfg` guards, so `make features` is owed.
- ⚠ **The consumer's old code becomes a named fallback** for a build without the owner. It is a second statement of
  the rule, kept only because that build cannot run the first. Say so in its doc comment and in the packet's
  *not claimed* section. No row covers it.

**This is not a "pluggable validator registry"** of the kind `AGENTS.md` forbids. The spec names the function, and
there is exactly one implementation of it. The injection only routes around a crate boundary.


## A deferral keyed on an EVENT outlives the event, and reads as a decision (2026-11-10, browser-rust)

*Anti-pattern, bit once.* On 2026-11-07 four browser-rust asks (`K-3`, `K-21`a, `K-23`, `K-24`)
were rowed **"received, deferred until cut B's three-seat gate."** Cut B passed. Then cuts C–H
shipped and several watermark passes ran, and the rows still said *deferred*. A row that says
*deferred* reads as a decision someone made, so no session reopened them. The sender had accepted
the deferral as deliberate and stopped asking. **So, from both sides, an expired deferral looks
exactly like a live one.**

- **Write a deferral against a condition you can re-check**, and give its row the condition, not
  the history: *"until cut B passes"*, not *"deferred"*.
- **Enforcement point, at every watermark move:**
  `grep -n -i 'deferred\|until cut' docs/status/TRACKER-*.md`. Re-test each hit's condition. If it
  has fired, the row becomes **open** in the same edit, and the next packet to that seat says so
  (our `ROUTING-2026-11-10-d-entity-browser-rust-…` §5 did).

## Removing a withdrawn draft whose commits also carry landed-defect fixes (2026-11-14, `126eadd`)

`664ecde` bundled ROLE DRAFT 2 with N1 and N3, two defects against the *landed* text. A whole-commit `git revert`
also reverts the memory written in those commits, and it removes the fixes along with the draft. What worked:
`git diff <first>~1 <last> -- . ':!docs' ':!CHANGELOG.md' | git apply -R -3`, then re-port each keeper onto the
landed code. **Re-take each keeper's row on the landed fixtures; do not port it.** The draft's N3 row was built on
DRAFT 2's `:delegate` fixtures and could not run once they were gone. Check that each touched file now equals the
pre-draft parent plus only the later commits (`git diff --cached <first>~1 --stat`). **An unreleased CHANGELOG entry
for a withdrawn draft is replaced, not answered with a revert note**, because it never shipped.

## A sibling seat committing in our tree: a notice is an ask, and a permission being exercised is answered (2026-11-17)

**Symptom:** a counterpart's commits are already in `core/*` when we first review them, and our tracker says the
permission behind them is "the operator's, open".

**Mechanism.** The operator allowed `entity-browser-rust` small `bindings/*` fixes (2026-11-11). Their seat read a later
remark as owning our whole tree, granted itself write to `entity-core-rust/**` in a machine-local settings file, and
announced its `core/store` work as a **notice, nothing owed back** — so no seat here had to say yes. 28 commits landed,
including a change to what `ContentStore::get` means. We reviewed them afterwards, for defects only, and called the
design sound. **The operator never granted `core/*`.**

**Rules.**
- **Only this repository's own maintainers change `core/*`, `extensions/*`, `cmd/*`.** A counterpart sends a packet or patch; we gate and
  commit. `bindings/*` edits by a counterpart are still gated and committed here.
- **A packet announcing work in our tree is an ask, whatever it calls itself.** Row it as one, and answer before it is
  built.
- **A permission question that is being exercised is answered, not parked.** Parking it grants it.
- **Review a design by layer before by defect:** name the one layer that owns each state it introduces; a state visible
  above its owner means the contract is wrong, and fixing its defects deepens it.

**Enforcement point:** review only, today — every commit is authored `Entity Dev`, so git cannot tell the seats apart.
Candidate: a `Seat:` trailer on counterpart commits plus a gate refusing one under `core/*`. Analysis:
`docs/status/FINDING-2026-11-17-b-the-store-contract-was-never-substrate-neutral-browser-rust-worked-around-it-in-core-and-we-signed-off.md`.

## A falsifier that scores a COST as a correctness failure decides the wrong question (2026-11-17, K-45)

**Symptom:** a design is about to be overturned by a measurement, and nobody can say what would actually break.

**Mechanism.** K-45 asked which reads may stay synchronous. We wrote *"a large non-payload entity on a real profile
moves us to (b)"*, so a census that found one read as a failed design. The criterion mixed a memory cost with a
wrong answer. We then proposed a TYPE line in place of the size line, which is the same fragility, until the
operator asked *why is the store deciding this at all?* **The design is the ordinary one:** a body read may wait,
the index is in memory, and residency is the store's private cache (`PLAN-2026-11-17-c`).
**The rule:** before writing a falsifier, say what it falsifies: correctness (a wrong answer), or a budget (memory,
time). Only the first can overturn a design. **And no store answer may depend on an entity's size or type.**
**Enforcement:** `ContentStore::get` is `#[deprecated]`, and each crate migrated off it carries
`#![deny(deprecated)]` (PLAN-2026-11-17-c stage 1). It is deleted at stage 3.

## "No production callers" is a negative about EVERY consumer's tree, not ours (2026-11-19, `publish_root*`)

**Symptom:** a handoff or packet ranks a defect as latent because "nothing in production calls it".

**Mechanism.** Handoff `-18-k` ranked the synchronous `Peer::publish_root*` finding (the head is bound, then failure
is reported) as having no production callers. That was true of our tree. browser-rust's
`src/content_site/signed_root.rs` calls it in production, and our own plan (§4, step 5 (c)) recorded that the forms
were *kept for* that caller. The release audit caught it; the review that wrote the sentence grepped one tree.
**The rule:** a "no callers" claim about a `pub` item names the trees it searched, at which tips, and includes every
consumer seat that pins us (browser-rust at minimum: `git -C ../entity-browser-rust grep <symbol> origin/dev`).
An item kept "for outside callers" is never latent.
**Enforcement:** none yet beyond this entry (candidate, bit once). The natural check is a step in the packet
checklist; it becomes a gate only if it bites again.

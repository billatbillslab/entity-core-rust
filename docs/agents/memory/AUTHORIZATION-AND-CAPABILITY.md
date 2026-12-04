# Authorization, capabilities, and the dispatch gate

> The §5.2/§6.3 checks: which authority is spent, which argument decides it, what a relocated or newly-consuming check starts reading, and how a correct predicate gets asked the wrong question.

Working memory for `entity-core-rust`, indexed from
[`INDEX.md`](INDEX.md). Entries are **findable by symptom** — the bolded lead
sentence is the shape you arrive with. Each carries its mechanism, its
enforcement point, and its provenance (the promotion ladder needs the source
commit; that is provenance, not session narration).

**An entry that could become a check SHOULD become one — and is then deleted
from here.** Memory is where a finding waits while it is still only prose.

## An alternative authorization case has to be decided BEFORE the ordinary one

- **An authorization fork placed after the ordinary checks is code that never runs, and
  its tests pass if they drive only the ordinary case.** *(Candidate: bit us once, 2026-10-07, building S-7
  case (b); the gate is `revocation_case_b.rs`.)* S-7 case (b) — *a granter may revoke a link it granted, with no
  capability* — is decided **from the request's form**, before verification. The ordinary
  §5.2 path checks `grantee == author` and the target's expiry, and **either one refuses a
  granter's revoke first**: a delegator is not the grantee of the link it granted, and
  revoking an already-expired link is the common real case. `entity-core-go` hit this at
  its own seat and said so (`-07-c` §3.1). Enforcement: `revocation_case_b.rs`'s
  `a_granter_may_revoke_an_expired_link` is the row that reddens on a fork placed late;
  the stranger and holder-own-token rows are the controls that stop the fork becoming
  *"every revoke is case (b)"*.

- **A verdict established in one layer must be CARRIED to the next, or the layer above
  overrules it silently.** *(Same day.)* Case (b) needs no capability, so the
  dispatcher's `check_permission` must be skipped — and the `capability` a case-(b) revoke
  carries is the **target**, not an authority, so running the ordinary scope check against
  it asks whether the revoked link grants `system/capability:revoke` and answers `403
  capability_denied`. ⚠ **That is the identical observable to never having implemented
  case (b)**, which is why `VerifiedRequest::case_b_revoke` exists as one bit rather than
  as a re-derivation: a second copy of a predicate is a second predicate.

- **"Any other failure is `403 capability_denied`" is a statement about the CODE, not only
  the verdict.** *(Same day, measured by go.)* A revoke carried in case (b)'s form that
  case (a) then refuses was answering whichever ordinary check failed first — `401
  unresolvable_grantee` for a constituent revoking below a K-of-N root. The refusal was
  right, the link survived, every security property held, and the only thing broken was
  the branch the caller takes. **A wrong-but-legal code is the expensive half**: it reads
  as conformant at every seat and no token census can see it. Enforcement: the case-(a)
  tail normalizes its error when the request had case-(b) carriage — **and it is not a
  blanket refusal on form**, because a holder presenting its own token is still authorized
  at 200.

## What a guard's own comment owes, and content-addressed keys

- **A guard's own comment is an INVENTORY of the checks it owes — read it as a checklist
  against the code beneath it, because a loop that binds a variable and uses it only in the
  error message has discarded half the invariant.** *(Candidate: bit us once, 2026-09-13, and
  it had been shipping since the guard was written. Severity: capability forgery.)*
  `verify_request` step 2b exists to close *"a forgery surface where a peer could substitute
  an entity for a known hash via envelope manipulation — downstream hash-keyed lookups like
  `included[h]` would index the substitute under h, even though h ≠ recomputed(substitute
  .bytes)"*. That sentence names **two** checks. The loop was
  `for entity in envelope.included.values() { entity.validate()?; }` and ran **one**:
  `validate()` recomputes `Hash::compute(type, data)` against the entity's **own**
  `content_hash` field — *self-consistency*, which any honestly-built entity satisfies,
  **including the attacker's**. The half about the **map key** — the address every downstream
  lookup actually uses — was thrown away by `.values()`.
  **What that bought an attacker, measured (`core/protocol/tests/included_key_binding.rs`,
  `verify_capability_chain` returned `Ok(())`):** file your own `system/peer` entity under a
  victim's identity hash, and every per-link check passes on its own terms —
  `sig.signer == cap.granter`, the resolved entity is a `system/peer`, and
  `verify_peer_data_sig` verifies **your** signature against **your** key, because that is the
  key it just looked up under the victim's hash. You need no key and no identity entity of the
  victim's, only the victim's identity *hash*, which is the public `grantee` field of any
  capability they present. So an observer of any chain could mint a leaf off it, up to the
  parent's own scope. The root link stays genuine, attenuation holds because you wrote the
  leaf, and nothing anywhere looks wrong.
  **Three transferable parts.**
  (a) **`validate()`-shaped and `is-this-the-right-one`-shaped are different questions that
  read alike.** *Self-consistent* and *correctly addressed* are one word apart in English and
  are unrelated properties; a function named `validate` answers the first and will be read as
  answering both. Same family as *one representation carrying two meanings*, at the level of a
  method name.
  (b) **In a content-addressed map the KEY is the hash of the VALUE, and that is a property of
  the TYPE, not of a code path.** Enforce it at the constructor — `decode_envelope`, which is
  where such a map is built from received bytes — and at any `pub fn` whose return value is a
  security verdict and whose callers build their maps differently
  (`verify_capability_chain`: `verify_request` builds from `envelope.included`,
  `presented_authority_authorizes` from a §7a.2a bundle merged with the parent envelope's).
  An invariant that lives in the callers is one the next caller does not inherit.
  (c) **The greps.** `grep -rn '\.values()' --include=*.rs` over any loop that validates a
  hash-keyed map, and `grep -rn 'included.get(' --include=*.rs` to enumerate what addresses it
  by key (here: `granter`, `grantee`, `parent`, `collect_authority_chain`'s resolver,
  `handle_diff`'s snapshot resolution). If a lookup keys on a hash read out of *another
  entity's data*, the key is load-bearing and something must bind it.
  **Enforcement and the measured per-site result**, because this rule is satisfiable at three
  sites and three sites is where one becomes an unmeasured claim: the decoder mutation reddens
  the decoder row, the `verify_capability_chain` mutation reddens the forgery row — **disjoint**
  — and the `verify_request` step-2b mutation reddens **nothing**, so that call is recorded at
  the code as defence in depth with the property it *would* cover (non-chain `ctx.included`
  lookups on an in-process `Envelope`) named as **unmeasured**. The control
  (`a_correctly_filed_delegation_chain_still_verifies`) is not optional: the fix is a
  comparison of two `Hash`es and getting it backwards refuses every well-formed envelope in
  the system.
  **Cohort note, and the evidence level is stated because it differs by seat.** Read at the
  line, core-go's `Envelope.ValidateAll` (`core/entity/envelope.go:57-62`) has the identical
  shape — it binds `h` in `for h, ent := range e.Included` and uses it only in the error
  string — and `grep -rn '!= ent.ContentHash' core/` finds no key comparison. That is a code
  read, **not a drive**: routed to go and py to confirm and drive in their own trees. Our own
  finding is measured; theirs is not, and the report says which is which.

## Probes, hypotheticals, and mint paths

- **A hypothetical you check MUST carry the shape you will write.** *(Ratified: bit us
  twice, in opposite directions.)* When a decision is made by probing a synthetic value
  through the real validator — `is_attenuated(&child, parent)`, an RL2 hypothetical, any
  "would this pass?" construction — build the probe with **every** field the persisted
  value will actually carry, and compute the derived ones *before* the probe, not after.
  A probe that differs from the write is a check against a value that never exists:
  - **Too permissive** → passes at issue, rejected at use. ROLE v1.7 §5.3 names this
    verbatim ("RL2 OK at issue, chain-invalid at use") — `build_hypothetical_token` +
    `effective_expires_at`, `extensions/role/src/handler.rs`.
  - **Too strict** → nothing issues at all, and the 403 looks like a scope defect. §6.2
    `request` built its probe `expires_at: None` while `is_attenuated` enforces §5.6's
    "child expiry ≤ parent's" — so **every** request from a caller whose cap expires was
    403, and the arch proposal that measured us read the symptom backwards. Fix: clamp
    first, probe with the clamped value (`clamp_mint_expiry` → `child`).
  **Enforcement:** the probe's assertion belongs in a test that fixes the derived field on
  the *parent* — `request_mint_cannot_outlive_the_caller_capability` fails (403, not a
  wrong expiry) if the probe and the mint drift apart again. Grep for `is_attenuated(&`
  and any `hypothetical`/`probe`/`would_` construction when touching a mint path.

## Ceilings: the third state, and a field that was inert

- **An `Option<T>` whose `None` must mean opposite things is the wrong type — name the
  third state.** *(Ratified with the rule above; this is the first of the two shapes,
  `7c21d04`.)* §5.2's resource dimension needed a
  ceiling for in-process sub-dispatch. Modelled as `Option<CapabilityToken>`, `None` had to
  mean **deny** for a handler holding no grant and **allow** for the peer's own SDK/engine
  entry points, which present no capability because they are the root authority. Both are
  correct readings of "absent," and either default is a shipped bug: deny breaks every
  `Peer::execute_with_options`, allow reinstates the escalation for exactly the grantless
  caller. `DispatchCeiling::{PeerRoot, Handler(Option<_>)}` makes the distinction
  unrepresentable-as-a-mistake and forces every call site to state which it is. **Reach for
  the enum the moment you catch yourself writing "`None` here means…" twice with different
  answers** — the compiler then finds the call sites for you, which is how the sweep stayed
  honest across 14 of them.
- **A check added to a path that ran none starts READING fields that were written when
  nothing read them — audit the values it will now consult, not just the call sites the
  compiler makes you touch.** *(Candidate: bit us once, `7c21d04` → found 2026-08-23.)*
  D1 gave `make_execute_fn` a §5.2 resource ceiling. The type change forced 14 call sites
  and every one got a considered answer; what nobody looked at was the **`resources` field
  of the grants the ceiling would now consult**, because until that commit no code path
  read it. §6.9's default per-handler self-grant is described as *"all resources"* and was
  written `PathScope::all()` — bare `*`, which `canonicalize` resolves to `/{local}/*`.
  Harmless as an unread field; as a ceiling it means **own namespace only**, so the peer's
  own engine could no longer write the foreign-namespace subtrees its store legitimately
  holds (V7 §1.4 Category A — a cached foreign site, a `follow` mirror at `/{them}/app/…`).
  `follow(Continuation)`'s standing leg 403'd at its `system/tree:merge` step and stayed
  red for five days. The same trap was already documented one function over: `debug_open_grants`
  carries an R-5 note saying bare `*` excludes `/{X}/…` and uses `/*/*` for exactly this
  reason — a *written* precedent that the new reader did not inherit. Fix is
  `default_handler_self_grant()` (`/*/*`), kept distinct from `wildcard_handler_grant()` so
  the own-namespace call sites that want confinement still say so.
  **Enforcement:** when a commit turns an inert field into an authorization input, grep every
  constructor of that field (`grep -rn 'resources:' --include=*.rs`) and ask what each one
  **means** versus what it **encodes** — the two are only the same once something checks. And
  pin the answer at *both* ends: `default_handler_grant_ceiling_reaches_a_foreign_namespace_path`
  (core/peer) fails against the pre-fix `wildcard_handler_grant()`, and its narrow-deputy
  control fails if the new check is neutered — verified by running both mutations, because
  "widening the default" and "putting a hole in D1" are one edit apart.

## A check that moves to a new party, or into a new scope

- **When a ruling moves a check to a NEW PARTY, audit what that party is guaranteed to hold — the
  material may have been assembled best-effort for someone else.** *(Candidate: bit us once,
  2026-09-09; the defect had been shipping invisibly since the code existed.)* 0.8.2.17's
  presented-authority arm requires the **dispatcher** to chain-verify a capability the target
  minted. Every input already existed, so it reads as a composition. It is not: §5.5 verification
  needs a detached signature per link, and `EXTENSION-CONTINUATION` §4.3 makes bundled signatures
  explicitly **best-effort** — *"B fails closed if it needed it"* — because the design had always
  assumed the **recipient** verifies. Move the check to the dispatcher and it inherits a bundle
  nobody promised would be complete.
  Underneath that was a real defect: §6.5 envelope-signature ingestion ran on **inbound EXECUTEs
  only, never on the connect response**, so this peer held a connection grant whose granter's
  signature sat live on the connection (`auth_included`) and bound at **no path** — unreachable to
  `collect_chain_bundle`, which resolves signatures only through the §3.5 invariant pointer. Every
  chain rooted at that grant was unverifiable *locally*, and nothing could see it because the far
  side verifies against its own store where its own signature **is** bound. It surfaced as
  `MissingSignature` on `follow(Continuation)`'s standing leg — a legitimate credential refused
  for want of a proof we were holding.
  **Enforcement:** for any rule that relocates a verification, name the artifact it consumes and
  find the site that PRODUCES that artifact locally; if the producer's own contract says
  *best-effort*, *silently omitted*, or *the verifier fails closed*, the relocation has a material
  gap and the fix is to close the gap, not to soften the check. In this tree the pair is
  `ingest_envelope_signatures` (producer) and `collect_chain_bundle` (consumer), and the question
  that closes it is *"which envelopes does ingestion run on?"* — the answer was one, and the code
  said so nowhere.
  **Ratified 2026-09-10, and the second bite was the SAME producer at a THIRD surface.** 0.8.2.19
  E4 generalizes §6.5 ingestion to *any received envelope carrying an `included` map*, and the one
  we still did not run it on was the **`EXECUTE_RESPONSE`** — which §6.2 names as the *deliberate*
  runtime carrier of a target-minted credential (*"the capability handler is the runtime entry
  point for in-band capability management, while §4.4 covers initial-grant delivery"*). So a peer
  that goes and **acquires** a credential in order to make a presented-authority sub-dispatch
  acquired it with its signature bound at no path: the identical `MissingSignature`, one surface
  later, and mutation-measured as `left: None` — the binding did not exist at all
  (`a_capability_minted_in_an_execute_response_lands_with_its_signature_bound`). **Two surfaces
  were each enumerated one at a time, each after a failure; the rule is the fix, not a third
  enumeration** — the enforcement question is now *"does this code path receive an envelope?"*,
  and every `yes` owes an `ingest_envelope_signatures` call. Grep `parse_execute_response(` and
  `\.included` on any receive path.
- **A ruling that says "X is IN scope" is answered by an INVENTORY, not by the one site the
  routing named — and a seam that re-roots its own dispatch to peer authority is how the scope
  rule gets emptied.** *(Candidate: bit us once, 2026-09-10; both instances found by our own
  sweep, neither named by the sibling's routing.)* 0.8.2.19's E2 decides §1.4 scope by **authority
  provenance** — *does this dispatch spend a handler's grant, or the peer's own root authority?* —
  and adds *"a peer MUST NOT exempt the class on the ground that no caller was on the stack."*
  The sibling's routing flagged one class (subscription delivery). Enumerating **every**
  `DispatchCeiling::PeerRoot` construction in the tree instead found **two** that fail the test:
  the delivery engine (`core/peer/src/lib.rs`) and `PeerLink::self_execute`
  (`core/peer/src/network_link.rs`), whose §9.2 close notification is a real outbound dispatch to
  a **caller-supplied** peer id, originated inside the `system/network` handler.
  **The transferable half is the argument, not the count.** `self_execute`'s doc comment said
  *"dispatch as the local peer identity — the same path `Peer::execute_with_options` takes"*, and
  that reads as a fact about the mechanism rather than as a claim about authority. It is a claim
  about authority: **if a handler may declare its own dispatch `PeerRoot`, the provenance rule is
  evadable by every handler and means nothing.** Prose describing a seam is not a scope argument,
  which is the same failure as a comment asserting a concurrency invariant without naming the
  construct that enforces it.
  **Enforcement:** when a ruling defines a scope, the region that closes is the **constructor of
  the thing being classified** — here `grep -rn 'DispatchCeiling::PeerRoot' --include=*.rs`, a
  closed list — and each site owes one line saying which side of the test it falls on and why.
  Sites legitimately out of scope (the SDK entry points, `Peer::execute_with_options`) say so;
  sites in scope and not yet flipped say **what blocks the flip**, because *"we know"* with no
  stated blocker is indistinguishable from an exemption. Both are pinned at the code citing
  the packet routed that day. And note which way the cost runs: the subscription instance cannot be
  flipped from one seat — our `deliver_token` is A-rooted (conformant, §1.2) but minted as a
  **self-grant**, so its leaf `grantee` is not this engine and it relaxes nothing; flipping the
  ceiling alone refuses every cross-peer delivery. **A restrictive fix whose correctness depends
  on a credential shape three seats must mint identically is a coordination item, not a fix.**
- **A STRUCTURAL fix landed for an earlier ruling can make a later ruling's branch UNREACHABLE —
  when a new rule turns a field into a decision, enumerate every seam that TRANSFORMS that field
  before implementing it at the site the worklist names.** *(Candidate: bit us once, 2026-09-14,
  found by the wire vector after the in-tree rows were green.)* `0.8.2.24`'s `N6` splits the two
  empties of `resource`: a **genuinely absent** one takes the operation's absent-case behaviour, a
  **present** one whose effective list is empty is `400 path_required`. Landed exactly where the
  routing names it — `core/tree`'s three resource-optional ops, plus the one derivation they share
  — with 108 in-tree rows green and three mutations reddening disjoint sets. **Over a real socket
  it answered `200` anyway.** `0.8.2.20`'s structural boundary narrowing (`rt.targets =
  effective_targets(...)` in `dispatch_request`, the fix that made the subject rule *structural
  rather than an obligation re-discharged at ~20 handlers*) had already rewritten the request to
  `targets: []` — which is the absent case — so the new `SelfExcluded` arm was **dead code at the
  only door that matters**. Two rulings, one field, and the earlier one's fix silently deletes the
  later one's input.
  **Three transferable parts.**
  (a) **The tell is a PROJECTION that is lossy about its own emptiness.** Narrowing `[P]` with
  `exclude:[P]` to `[]` is not a smaller answer, it is a *different fact*. The remedy is not to
  revert the narrowing — it is a defence, and `the_dispatch_boundary_hands_the_handler_only_the_
  effective_targets` exists because a cross-impl oracle cannot attribute which of the two layers
  earned its green. It is to exempt the case that would erase the distinction: **narrow when
  narrowing leaves something, keep the pair when it would not.** The effective set is identical
  either way (`effective_targets` is idempotent and every consumer calls it), so nothing downstream
  computes a different subject.
  (b) **There were TWO seams, and the first read stopped one statement short.** The inbound wire
  path and the in-process sub-dispatch path both narrow. Reading `extract_resource_target` — which
  does hand back the raw pair — and concluding the wire seam was safe was wrong by two lines:
  `dispatch_request` narrows immediately after qualifying. A comment asserting that asymmetry was
  written, and the wire run deleted it. **Grep the field, not the function you happened to open**
  (`grep -rn 'effective_targets(' --include=*.rs` — the transform sites are the inventory), and
  keep the seams in step: a seam that narrows and one that does not is how the same request gets
  two answers depending on which door it came in.
  (c) **This is the third instance of *an in-process row is a floor under a vector, not one*, and
  the first where the floor was green while the peer was non-conformant.** The earlier two were
  about what a row *proves*; this one is about what it *cannot see* — every layer between the
  socket and the branch gets a vote, and a `HandlerContext` built by hand skips all of them.
  **Enforcement: any ruling that turns a request field into a branch owes a row that crosses a
  socket, written BEFORE the item is reported closed** — `core/peer/tests/two_empties_vector.rs`
  is the shape, and the mutation to run is *narrow unconditionally at the boundary*, which reddens
  the wire row and **nothing** in the handler's own suite.
  **Cohort note, and it is why this was routed rather than just fixed:** the boundary narrowing is
  `0.8.2.20`'s recommended structural shape, so **any seat that adopted it has this defect and a
  handler-only `N6` does not close it** — while a seat that only ever narrowed inside the handler
  is unaffected and will read the item as done. The two populations cannot tell each other apart
  from a green category.
- **A spec rule that relocates an authorization check makes you read a field that was ATTRIBUTION
  until that moment — and the propagated caller capability is the one with a comment saying so.**
  *(Ratified 2026-09-11: this is the third instance of *"a check added to a path that ran none
  starts READING fields that were written when nothing read them"*, and the first where the field's
  own doc comment told us it was not an authorization input.)* §6.3's handler-level path check is
  *"not a secondary check"* at `0.8.2.20`, so `core/tree` now authorizes the path it is about to
  touch against *"the request's capability."* Implemented as `ctx.caller_capability`, it refused
  `follow(Continuation)`'s standing mirror — and the capability arriving at `tree:put` was the
  **inbox deliver token** (`handlers:[system/inbox]`, `operations:[receive]`), four hops after the
  delivery that minted it. `make_execute_fn` says why in as many words: *"caller_capability
  propagates unchanged through sub-dispatch chains so history transitions record the original
  external caller."* It is the chain initiator, for attribution. The authority §5.2 actually checks
  for a sub-dispatch is the dispatching handler's `DispatchCeiling`, which the handler context does
  not carry.
  **So the scope of a relocated check is a question about which dispatch KIND the field means
  something for, and there are three**: inbound wire (`is_external` — the field is the verified
  caller capability, and this is the only kind where it authorizes), in-process sub-dispatch
  (attribution), and peer-root (§6.8: *"bypasses capability verification — the peer is operating as
  the tree owner"*, and the capability is *"informational, not a security assertion"*). Treating
  peer-root as checkable makes the handler-level check **stricter than the dispatch-level one for
  the same dispatch**, because `check_permission`'s resource dimension already short-circuits on
  `DispatchCeiling::PeerRoot`.
  **Enforcement:** before reading any context field as an authorization input, grep for the site
  that WRITES it and read that comment (`grep -rn '<field>' core/peer/src/connection.rs`); if the
  producer's own words are *propagates unchanged*, *for attribution*, *informational*, or *records
  the original*, it is not an authorization input and the check needs a different source or a
  narrower scope. Say the scope at the `fn` with the measurement attached
  (`TreeHandler::authorize_path`), and **pin the narrowing you caused** — gating on `is_external`
  removed a check that previously ran on every dispatch, so
  `snapshot_params_prefix_is_not_checked_on_an_internal_dispatch` asserts the reduction rather than
  leaving it to be rediscovered as a defect.
  **And the open half, stated because an unstated gap is an exemption:** a deputy's Level-2
  authority has no source in this tree. Routed, not papered over with the attribution field.

## A fail-open and the fast path that agrees with it

- ⛔ **When a fail-open check and a performance guard are keyed on the same condition, they
  are ONE defect, and fixing either alone is worse than fixing neither.** *(Ratified:
  2026-10-01, `0.8.3.17`, `core/tree/src/lib.rs`.)* `authorize_path` returned ALLOW for an
  external dispatch carrying no caller capability. Separately, `cap_filter_active` existed
  — deliberately, with a comment explaining why it must not be re-spelled at call sites —
  to tell a listing fast path whether the per-entry capability filter *decides* anything,
  and it read `is_external && caller_capability.is_some()`. Both conditions named the same
  input, and for exactly as long as the fail-open existed they were **equivalent and
  correct**: the input was allowed, so the filter really did decide nothing, so skipping it
  for the tracked-root fast path really was free.
  Close the fail-open and that stops being true in one step: the input now **denies**, the
  filter decides everything on it, and a guard still reporting *inactive* routes it through
  the fast path and returns **the unfiltered listing the deny was supposed to withhold** —
  i.e. the fix converts a fail-open into a disclosure. The reverse order is no better: tighten
  the guard first and every peer-root dispatch pays an O(N) rebuild to run a filter that
  cannot remove anything.
  **Enforcement:** before changing a check's verdict for any input, `grep` the condition
  that selects the input and read **every** site. A guard whose predicate is extracted into
  a named function is the good case — this one said in its own doc *"if the early returns in
  `authorize_path` ever change, this changes with them"* — so treat an extracted predicate
  as a **work item attached to the check**, not as documentation of it. Duplicated
  conditions are invisible precisely while they agree.

## Failing closed is a census of every registration path nobody audited

- ⭐ **A fall-through is load-bearing for whatever registers handlers by a route the core's
  own bootstrap does not use — and the symptom of that class is SILENCE, not a failure.**
  *(Ratified: bit two seats in two shapes on 2026-10-01. Ours: `bindings/sdk`, found by
  landing `0.8.3.13`. `entity-core-go`'s: `ext/signaling/node.Handler` registered in
  production with no `Manifest()`, found by arch's census.)* `0.8.3.13` requires a handler
  with no valid grant to be refused rather than dispatched. In this tree nothing tested the
  grant at all — the context attached one `if let Some(g)` and a compiled handler ran either
  way — so landing the refusal was expected to be inert. It turned **eleven** SDK tests red,
  and both causes were real and years-latent:
  1. `register_handler` wrote **no grant** when `internal_scope` was absent, encoding *this
     handler needs no impure authority* as *this handler has no grant*. §6.8 gives those
     different meanings — the first is a grant with an **empty `grants` array**, the second
     is *not dispatched* — so every pure-functional SDK handler was registered
     un-dispatchable.
  2. The grant it **did** write was unloadable: the detached signature went into the content
     store and was bound at **no tree path**, so the dispatcher's §6.8 check-3 lookup failed
     and *every* SDK-registered handler ran with `handler_grant: None` and therefore no
     ceiling on anything it sub-dispatched. `core/peer`'s `create_handler_grant` has always
     bound both. **Two writers of one tree shape had diverged and only one was exercised by
     a dispatch that checked.**
  **Enforcement, two greps, both cheap:** (a) find every function that writes a handler
  grant and confirm it is the one bootstrap uses or matches it field-for-field — in
  particular that it binds the signature at `invariant_signature_path`; (b) find every
  `handler_registry.register` call and confirm a grant write accompanies it.
  **And the generalization worth more than either:** *a seat that removes a fall-through and
  sees nothing break should go looking for a second registration writer*, because this class
  does not announce itself. Carried to the cohort in
  `docs/outbox/ROUTING-2026-10-01-a-…` §2.3.

## Two authorities, and the row where they disagree

- **Two ALTERNATIVE authorities is a bypass wearing a design; the shape that is not is one gate
  with a named exemption — and the two vectors everyone writes are the two that cannot tell them
  apart.** *(Candidate: bit us once, 2026-09-10, **F67**; found by `entity-core-keystone`, not by
  us, not by go, not by py, not by arch. We wrote design prose defending it.)* 0.8.2.17 said a
  target-minted credential's *"own four dimensions authorize the sub-dispatch"* while exempting
  the handler's `peers` scope **by name**. Three independent ground-up implementations read the
  first clause as sufficient and returned *authorized* before the executing handler's grant was
  ever consulted. Because that credential arrives as a **caller-supplied parameter**, a caller
  holding a copy of any `T → P` capability could steer **any** handler on P past its own grant —
  the confused deputy, with the ceiling removed by name. 0.8.2.19 corrects it to **one gate and
  one exemption**: the handler's grant decides all four dimensions, a valid target-minted
  credential relaxes **Dimension 4 only**. *The target answers where; the handler's grant answers
  what.*
  **Three things to carry, and none of them is "read §1.4 harder."**
  1. **The reading was available and cheap.** §6.8 states the gate *positively and
     unconditionally* — *"the authorization decision for an internal sub-request is made on the
     executing handler's grant, never on the propagated caller capability"* — and that sentence
     has **two halves**. Everyone answered the second (a target-minted credential is not the
     propagated caller capability — true, and it survives) and nobody answered the first.
     `EXTENSION-CONTINUATION` §3.6b had already resolved the identical shape as *Level 1 = the
     dispatch gate, Level 2 = the caller capability*; we made a credential Level 1 for the first
     time in the corpus, on the surface where it costs most. **When a fold hands you a new
     authority, open the section that already states the gate and reconcile the two — an
     over-broad clause is a spec-issue to ROUTE, not a licence to implement from.**
  2. **The test set could not see it, and the reason generalizes past this bug.** Our two PD-2
     rows were *credential + covering grant → allow* and *no credential → refuse*. Under a bypass
     and under a compose those give the **same** answers, because in both rows the two authority
     sources **agree**. The discriminating vector is the one where they **disagree**: a valid
     credential presented to a handler whose grant does NOT cover the request → MUST refuse.
     **Whenever an outcome can be reached by more than one source of authority, the check set
     needs a row where the sources disagree — otherwise it measures their union, and a bypass and
     a composition have the same union.**
  3. **The structure is the fix; the condition is not.** Do not patch it as an `&&`. The
     credential check is now a **predicate that produces a bit**
     (`presented_credential_relaxes_peers`), never an authorizer, feeding one call to
     `check_permission_relax_peers`; the relaxation is a flag threaded into the *same* loop body
     so §5.2's all-dimensions-from-one-grant-entry rule cannot drift, and there is **no code path
     by which a credential authorizes alone**. Reinstating F67 requires adding a new early return.
     **`-> bool` meaning "authorized" and `-> bool` meaning "one dimension is relaxed" are the
     same type and opposite facts** — the function name and the doc comment are the only thing
     stopping the next reader from re-fusing them, so both say so.
  **Enforcement:** the pair is mandatory and **both mutations must be RUN, not predicted**, and
  their reddened rows must be **disjoint** — restore-the-bypass reddens the discriminator and
  leaves the relaxation control green; neuter-the-relaxation reddens the control and leaves the
  discriminator green (measured: `5P/2F` each way, `core/peer/tests/conformance_reentry_7a2a.rs`).
  A negative security test can PASS for the wrong reason — refused upstream of the gate — so
  "refused" is worth nothing until the restore mutation shows the probe *reaches* the gate. And
  note what a green cross-impl run was worth here: three seats passed both arms and the report
  read *"PD-2 both arms converged."* **Convergence on a shared reading of one spec sentence is
  cohort-consistency, not independent verification** (ADR-0012, verbatim) — and here it actively
  masked a security hole for as long as it stood.

## Carriers that go plural

- **When a carrier goes from singular to PLURAL, the empty array is a new state the old code
  could not express — and if the field selects an authorization ARM, reading presence off the
  MAP KEY instead of the array's length silently deletes the arm.** *(Candidate: bit us once,
  2026-09-10, caught by writing the row before the code.)* `GUIDE-CONFORMANCE` §7a.1's reentry
  carriers went plural at `0.8.2.19` (`reentry_granters` / `reentry_cap_signatures`) so a K-of-2
  multi-sig root could be expressed on the wire at all. The all-or-none rule then selects §1.4's
  **presented** arm from *credential + ≥1 granter + ≥1 signature*, the **ambient** arm from all
  three absent, and `400 invalid_params` from anything between. `reentry_granters: []` is the row
  that separates the two readings: key present, array empty. Our own already-ratified rule says
  absent and empty are the same fact for an optional array — so it is the **ambient** arm, and a
  peer whose presence test is `cbor_map_field_raw(...).is_some()` calls it partial and 400s it.
  That is the *exact* unmeasurability `0.8.2.17` fixed (an early refusal makes a peer look strict
  and the arm under test unreachable), reintroduced by a params change made for an unrelated
  reason. **The pluralization is where an optional-array rule stops being an encoding nicety and
  becomes an authorization branch.**
  **Enforcement:** when a scalar field becomes an array, enumerate the three states the change
  creates — absent key, present-and-empty, present-and-non-empty — and write the row for the
  middle one first; if the answer to *"is this the same as absent?"* is yes, the presence test
  must read the decoded **length**, never the key. Grep `cbor_map_field_raw` on any path whose
  result feeds a `match`/`if` that picks a code path rather than a value. Teeth:
  `all_keys_present_but_both_arrays_empty_is_the_ambient_arm` (`extensions/conformance`),
  mutation-verified as the **only** row the key-presence reading reddens — the five partial rows
  beside it stay green under it, because under that reading they are still partial.

## The authorizer's subject vs the handler's set

- **An authorization check evaluates the target it was GIVEN; a handler acts on the set that target
  DERIVES — and where those differ, the dimension does not bind however correct the check is.**
  *(Candidate: bit us once, 2026-09-10, found by recomputing arch's `CP-12a` against our tree rather
  than by the routing.)* `CP-12a` names one instance — a target the caller also excludes is *skipped*
  by `check_resource_scope` and then acted on anyway — and its fix (count the **effective** set) is
  about arity. The class is wider and the fix does not reach it: **a prefix, a wildcard, a snapshot
  root, a merge source is one string to the authorizer and a subtree to the handler.** Driven at our
  line: a grant `{include:[app/*], exclude:[app/secret]}` **authorizes** `system/tree:get` on
  `/{p}/app/` — the exclude does not match the prefix *string* — and `handle_listing` then returns
  `secret` and its hash, while the child's own path is correctly refused. The direct read is denied,
  the enumeration is not, so nothing looks wrong from either side. §5.2's own pseudocode comment
  states the property (*"Otherwise the effective target includes paths the grant forbids"*) and its
  pattern arm makes the caller's `exclude` **load-bearing for the authorization decision** — a promise
  no consumer in any tree applies.
  **The second half is ours and is the same *sibling arms* miss one layer down.** `handle_snapshot`
  carries a documented confused-deputy check for its `params.prefix` fallback; `handle_merge`
  (287 lines) and `handle_extract` (173 lines) carry **zero authorization symbols** — brace-bounded
  extraction, counting `check_permission` / `check_resource_scope` / `check_path_permission` /
  `caller_capability` / `STATUS_FORBIDDEN` / `capability_denied` / `access_denied` / `matches_scope`.
  `merge` reads no resource target at all and writes wherever `params.target_prefix` says, which is
  `EXTENSION-TREE` §11's *"MUST verify authorization before applying any writes"* and §12.1's atomic-403
  MUST, unimplemented. **core-go implements all three** (`core/tree/operations.go` — snapshot,
  per-path inside the merge loop, extract); we implement one, and one arm getting the fix is how the
  other two stayed invisible.
  **Enforcement, and the tell is a primitive rather than a rule:** when a change touches an
  authorization input that is a path, grep the handlers for the **expansion** primitives —
  `location_index.list(`, any prefix walk, any pattern match against stored paths — and for each,
  state whether the authorizer evaluated the *string* or the *set*. Where it evaluated the string, the
  handler owes either a per-entry filter against the grant (`extensions/query`'s post-filter is the
  in-tree model, and it is the one enumerating consumer that gets it right) or a refusal. A negative
  control is mandatory and it is the non-obvious half: the **child's own path must still be refused**,
  because that row passing is exactly what makes the leak read as a working guard.
  **Ratified 2026-09-13, and the third enumerating consumer is the one where the disclosure is
  DEFERRED: a path-check EXEMPTION is a claim about the exempt operation's upstream PRODUCER.**
  `listing` and `extract` disclose in their own response, so the entry above found them by asking
  what leaves the function. `snapshot` leaves a **33-byte root** and discloses nothing — the caller
  spends it one operation later at `diff`, which `EXTENSION-TREE` §11 exempts from path checks
  *entirely*. Compose them and `diff(empty, scoped_snapshot).added` returns the excluded key **and
  its content hash**, with no authorization run anywhere in the composition: `snapshot` authorized
  the prefix string, and `diff` is exempt by construction. Nothing about §11 or `handle_diff` is
  wrong; the exemption's unstated premise — *a root cannot commit to what the caller may not see* —
  is a proof obligation on `handle_snapshot`, and the entire fix is there.
  **Enforcement:** for every operation a spec exempts from a check, write down what the exemption
  assumes about its inputs and name the function that has to make it true — then test THAT function.
  The grep is the exemption, not the check: `grep -n 'exempt\|no path check\|not authorized here'`
  over the extension specs, and each hit names a producer. And the assertion cannot stop at the
  response: a snapshot body contains neither the key nor the hash under either implementation, so
  the row has to **walk the root** (`collect_all_bindings`) — which is also why no in-tree suite and
  no single-operation vector could have caught it, and why it took a cross-impl check composing two
  operations (`exclude_matrix.snapshot_diff_no_leak`).
  **The second half is about the FAST PATH, and it is the one that would have shipped a green
  suite over a live leak.** The tracked trie root (§3.4) is a *peer-level* artifact built over every
  binding with no caller in scope, so a filter placed only on the rebuild branch is skipped whenever
  a root happens to be tracked — the same request under the same cap leaking or not depending on
  whether a `system/tree/root/{prefix}` binding exists. **A fast path that returns a precomputed
  answer must be bypassed on exactly the condition that makes the filter decide something**, and the
  way to stop those two conditions drifting is to not spell them twice: `cap_filter_active(ctx)` is
  one predicate, used by the bypass and documented as tracking `authorize_path`'s early returns.
  **And the fixture lesson, which is a new shape of *a control the code path can MASK*: a control
  armed with the CANONICAL value cannot observe which branch produced it.** The first draft armed
  the tracker with `build_trie` over exactly the indexed bindings and asserted the cap-free answer
  `== tracked_root` — a **tautology**, because that is precisely what the rebuild branch also
  produces. Measured rather than reasoned: deleting the fast path outright left it GREEN and
  reddened only the pre-existing `test_handler_snapshot_uses_tracked_root_when_present`, which uses
  a fabricated root for this exact reason. The fix is a **sentinel** the other branch cannot mint (a
  key present in the tracked root with no binding in the index). **When a test asserts that an
  optimization ran, the expected value must be one only the optimization can produce** — otherwise
  it measures the answer, and both branches agree on the answer, which is the whole point of an
  optimization. Teeth: `a_snapshot_root_omits_a_binding_the_callers_grant_excludes` and
  `snapshot_under_a_scoped_cap_does_not_take_the_tracked_root_fast_path`, whose three mutations were
  RUN and redden **disjoint** rows (filter removed → both; fast path un-bypassed → only the
  fast-path row, the plain filter row **stays green**, which is what earns that row its existence;
  fast path deleted → the fast-path row and the §3.4 row).
  **⚠ And the boundary this closed does NOT reach, stated because an unstated gap is an exemption:**
  `check_path_permission` has exactly **two** production consumers in this tree (`core/tree`,
  `extensions/query` — `grep -rn 'check_path_permission(' --include=*.rs`), while
  `grep -rn 'location_index.list(' --include=*.rs extensions/` returns ~15 enumerating handlers that
  run **zero** per-entry filter (registry name listing, role assignment/derived sweeps, subscription,
  revision branch/tag listing, relay, identity, local-files). §6.3's sentence says *"the **tree
  handler** returns a listing"*, so whether it binds a **domain** listing is a spec question and not
  ours to decide — routed. Do not read the three-green tree filters as covering the class.

## Tables, matrices, and the argument that decides whose authority

- **A ruling that adds a CLASSIFICATION TABLE can contradict an unchanged MUST in the same
  document, and the fold diff is exactly the wrong place to look for it.** *(Candidate: bit us
  once, 2026-09-11, caught before implementing.)* `0.8.2.21`'s §6.8 answers *"which authority does
  the handler-level check run against?"* with a three-row table, and classes *"a listing entry"*
  and *"a merge expansion"* as handler-derived → **the executing handler's own grant**. §6.3's
  *"Listing filter"* MUST answers the same question for the same subject and says **the request's
  capability** — and it is untouched by the fold, so `git show <fold> -- specs/` (this file's own
  prescribed enforcement for a version bump) shows it to nobody. Implementing the table would
  filter a listing against the §6.9 default self-grant's `/*/*` and hand back exactly the entries
  `F71`/`CP-12a` closed. Same for merge: its expansion derives from `params.target_prefix`, a
  caller-supplied `params` path, which is **row 1 of the same table** and which §6.7 forbids the
  handler to answer with its own grant.
  **The transferable part is that a new table is a RESTATEMENT**, and this file already records
  what restatements do (`L23`: a rule promoted at one site and not swept at its restatements). A
  table is the most convincing possible restatement because it reads as the complete answer.
  **Enforcement:** when a ruling introduces a table, a list, or any enumeration that *classifies*,
  grep the spec for every **other** sentence that answers the same question for the same subject
  (here: `grep -n "check_path_permission" specs/ENTITY-CORE-PROTOCOL.md` — twelve hits, one of
  them the contradiction) and reconcile them before writing code. Where they disagree, **hold the
  narrower one, say so at the `fn` with both citations, and route** — do not pick. The cost of
  picking wrong here is silently re-opening a closed disclosure, which no oracle can see because
  both readings produce a well-formed response.
  **⭐ Ratified 2026-09-15, and the second bite makes the enforcement CHEAPER rather than harder,
  because the table CITED the section it contradicts.** `EXTENSION-TREE` v4.11 §2.2a declares, per
  operation, whether a resource-optional op's absent case is **BROAD** (refuse the self-excluded
  case `400 path_required`) or an **optional FILTER** (answer it empty) — the field `0.8.2.25` says
  three implementations were each inferring privately, and it is a genuinely good rule. Three of its
  eight rows are wrong against the same document:
  - `diff` is declared `resource` **required**, and **§4.2 — the section the row cites — says *"the
    `resource` field is optional; when omitted, handler-scope authorization (§11) suffices."***
    `diff` compares two *content-addressed snapshot roots*; it has no path subject to name.
  - `create` and `destroy` are declared **required**, and §7.2/§7.3 give them `params` of
    `system/tree/config` (a `tree_id`) and `primitive/string` (a `tree_id`) — no path — while §7.4's
    own authorization table, untouched by v4.11, reads *"Handler scope only"* for both.
  Measured before reporting rather than read: **core-go's `handleDiff` requires no resource either**
  (`core/tree/operations.go`, and their `path_required` sites are `get`/`snapshot`/`extract` only),
  so implementing the column verbatim would have made *us* the one seat refusing `diff` — including
  the `snapshot`→`diff` composition our own `exclude_matrix` leak fix depends on, and go's
  `convergence.extractAndMerge`. **The three BROAD rows are right and we already conform; it is the
  `required` column that was filled in by symmetry.**
  **So the enforcement gets a first step that is cheaper than the grep:** a classifying table's rows
  usually carry a **section reference**, and the reference is the reconciliation target — read the
  cited section *before* the rest of the document. A row whose own citation contradicts it is the
  easiest possible catch and the one most likely to be skipped, precisely because the citation reads
  as provenance rather than as a claim. Second step unchanged: the sentence elsewhere that answers
  the same question for the same subject (here §7.4's table, which v4.11 did not touch). And the
  disposition is the entry's existing one and it held: **hold the narrower reading, implement
  nothing from the disputed column, and route it** — a table with three bad rows out of eight is
  not a thing to implement selectively on your own reading of which three.
  **Corollary, and it is the larger half of this bite: an obligation stated in CORE but discharged
  in EXTENSIONS is landed in exactly one extension on the day it lands.** §3.3 now requires *every*
  resource-optional operation to declare BROAD or FILTER. `EXTENSION-TREE` §2.2a does, for its
  eight. The other **25** extension specs do not (`grep -l 'BROAD' specs/extensions/*.md` → one
  file), while 26 files in `extensions/` here read a resource target — so the field the ruling says
  must stop being inferred is still inferred everywhere but one handler. It also leaves
  `CORE-RESOURCE-TWO-EMPTIES-1` arm **(c)** — the optional-FILTER arm — with **no declared subject
  anywhere in the corpus**, so that arm is undrivable rather than merely unimplemented. **Check the
  denominator before scoping a per-operation obligation**, and report the count upward: one
  extension conforming is the start of the work, not the end of it.
- **A rule about an EXCLUDE is a rule about a matrix, and the axis nobody enumerates is the
  ARGUMENT the check is asked about.** *(Candidate: bit us once, 2026-09-12, and the finding came
  out of auditing a sibling's sweep rather than our own.)* `0.8.2.21`'s H1 is *"an unmatchable
  exclude excludes everything"*, and our four-site sweep at `9beb723` was complete **on the axes
  the ruling names** — the sites that read an exclude, × include/exclude, × concrete/pattern. go's
  `77da7ea` then closed five coordinates on axes the ruling does not name (the handlers dimension
  at both read sites, the authoring gate walking handlers as well as resources, the §5.2 pattern
  arm, and the §8.2 listing/extract filter), and go's own ratchet calls the lesson *the matrix
  blast-radius*. Re-running that matrix against **our** tree found three more, and none of them is
  an exclude-reading site at all:
  - **`extensions/query`'s step-6b filter read `resources` only, across EVERY grant.** So a path
    covered by grant B was enumerated for a query grant A authorized — `{handlers:[system/inbox],
    resources:[/{p}/secret/*]}` beside a narrow query grant enumerated the secret subtree.
    Measured: `["secret/s","users/alice"]` where one path is authorized. §5.2 answers **all
    dimensions from one grant entry**; a filter that consults one dimension across the union of
    grants is `F67`'s shape reached from a filter instead of a bypass. It also used the wrong PR-8
    frame and skipped the check entirely under the `content_store` allowance. Fix is the one
    function §5.2 step 6b names — `check_path_permission` — never a local predicate.
  - **`core/peer/src/http_live`'s content face decided membership with an open-coded literal scope
    test** (`h == "*" || h == "system/tree"`). A *patterned* handler exclude (`system/*`) and an
    *unmatchable* one (`*/tree`) were both invisible to it, `resources.exclude` was never read on
    that face at all, and there is no second layer behind it. This is go's G-3 in a file go does
    not have.
  - **`core/tree` asked §6.3 about the wrong ARGUMENT, and this is the transferable half.**
    `EXTENSION-TREE` §11's `map_operation` is closed — `get`/`snapshot`/`extract` → **`get`**,
    `put`/`merge` → **`put`** — and says whose job it is: *"performed by the handler, not by
    `check_permission` or `check_path_permission` — those functions receive the already-mapped
    permission name."* We passed `ctx.operation` through unmapped at `handle_snapshot` and
    `handle_extract`. The dispatch check asks the grant's `operations` about the **literal** name
    and the path check must then ask about **`get`**; ask it about `"extract"` and it agrees with
    the dispatch check, so a grant of `{operations:{include:["*"], exclude:["get"]}}` sails through
    both and `extract` returns an envelope of every bound entity under the prefix (`200` where the
    mapped question answers `403`, both sites mutation-measured). **The exclude was well-formed,
    the matcher was correct, the site was one of the four we had just fixed — and the check was
    asked a question whose answer does not bind.** Both siblings map (go's `checkPathPerm` takes a
    literal `"get"`/`"put"` at all seven of its sites; py's `check_caller_permission("get", …)`),
    so this was rust-only and invisible to every cross-impl row.
  **Enforcement, and it is three greps, in this order.** (a) For any rule about a *scope*, grep for
  **re-implementations** rather than for the rule's name — the tell is a literal comparison
  (`== "*"`, `.contains(`, `.iter().any(|h| h ==`) or a containment helper standing in for
  `matches_scope`/`matches_id_scope`/`check_path_permission` on a path that is *implementing a
  scope*. (b) For every authorization call, read the **arguments** against the spec's own
  parameter list: which permission, whose capability, whose frame — a correct predicate asked the
  wrong question is a fail-open with nothing wrong at the site. The enforcement point we shipped is
  the *parameter name*: `authorize_path(ctx, base_permission, path)` has no `operation` to fill
  from `ctx.operation`, and each caller names the §11 row it applies. (c) For any enumerating
  handler (`location_index.list(`, an index scan, a trie walk), ask whether its per-entry filter is
  `check_path_permission` or a local approximation; `extensions/query` was cited **in this file**
  as *"the in-tree model for an enumerating consumer"* and was the weakest of the three.
  **And the reporting half: a green cross-impl category is not evidence about any of them.**
  Measured before citing: `query` 47P/0F contains **zero** `Exclude` in any grant it delegates and
  **zero** omission assertions, so it cannot witness step 6b; `tree_operations` 62P/0F drives
  `extract` on the connection's broad cap, so it cannot witness the §11 mapping; `serving_mode`
  runs `NamespaceScope`, not `CapTokenScope`. Three surfaces, three greens, three vector asks —
  the same shape as `CORE-TREE-LISTING-1`, which we had already filed against ourselves.
- **An authorization call has a parameter that decides WHOSE AUTHORITY is being spent, it is
  tested upstream of every dimension, and a wrong one is indistinguishable from a broken
  matcher.** *(**Ratified 2026-09-13**: this is the third instance of *a correct predicate asked
  the wrong question*, and the first where the wrong argument is wrong in **both** directions at
  once.)* §6.3's `handler_pattern` is **the handler that OWNS the operation being authorized,
  never the handler running the check** (0.8.2.23). `extensions/query`'s step-6b filter passed
  `ctx.pattern` — `system/query` — while authorizing a **tree read**. Every worked example in the
  corpus and core-go's own line (`ext/query/handler.go:605`) pass the literal `"system/tree"`.
  **The two-direction part is what earns the ratification**, because a one-direction error is a
  bug and a two-direction one is an argument nobody owns: the wrong frame **refused** the
  conformant split `{system/query: find}` + `{system/tree: get}` (the tree grant is discarded
  unread — no grant naming `system/tree` survives a `handlers` test against `system/query` — and
  the surviving query grant then fails `operations` on `get`, so **every result is dropped**),
  **and admitted** a caller holding only `{handlers:[system/query], operations:[find, get]}` and
  no tree grant at all. Note the tell: the symptom of the first direction is *"the filter returns
  nothing"*, which reads as a **scope** defect and sends you to the matcher.
  **The other three frame-bearing sites here were already right, and one of them proves the rule
  is not "always pass a literal":** `core/tree` passes `ctx.pattern` and is **conformant**, because
  there owner *is* runner — which §6.3 names explicitly. A literal in query and `ctx.pattern` in
  tree are one rule. "Hard-code `system/tree` everywhere" is a different and wrong rule.
  **Enforcement.** For every `check_path_permission` / `check_permission` call, answer at the call
  site *which handler's namespace does this access land in?* — and if the answer is not the
  running handler, the frame is a **literal**, written out, with the owning handler named. Grep
  `ctx.pattern` on any path that authorizes something: the hits that are correct are the ones where
  the handler is authorizing its **own** surface. This is the same family as the §11
  `map_operation` bite (`74e2afb`) — *a correct predicate asked the wrong question is a fail-open
  with nothing wrong at the site* — with the argument being *whose authority* rather than *which
  permission*.
  **And the reporting half, which is the larger finding and was MEASURED: no vector in the cohort
  can see this.** Frame defect restored, **peer rebuilt** (`dirty=true` at HEAD, label checked),
  re-scored: `query` **48P/0F**, `security` **31P/0F**, `capability` **18P/0F**, `tree_operations`
  **64P/0F** — 161 rows, four categories, none of which reddens. The cause is the one already
  ratified here: every grant those categories delegate either names **both** `system/query` and
  `system/tree` (`query.go:679` — both frames allow) or omits `get` (`query.go:744` — both frames
  deny), so **the two frames agree on every row that exists**. *Whenever an outcome is reachable
  from more than one source of authority, a check set that never makes the sources disagree
  measures their union.* The discriminating pair is the two rows above, and they must redden in
  **opposite** directions — that is what separates a wrong frame from a merely narrow one. Teeth:
  `the_tree_read_filter_is_framed_by_the_owning_handler_not_the_running_one`, three mutations RUN.
  **Corollary on the cohort:** all three seats reported K4/K5 as conforming by **reading four call
  sites at the line**. That is honest and it is not a measurement, and neither is a green category —
  say which one you have.
  **And the half that was owed onward, landed 2026-09-13: "we have the vector built" was a
  claim about an IN-PROCESS test, and a vector is defined by the boundary it crosses.** The
  packet offered the discriminating rows to arch and keystone on the strength of
  `the_tree_read_filter_is_framed_by_the_owning_handler_not_the_running_one` — which sets
  `ctx.pattern` and `ctx.caller_capability` **by hand** on a constructed `HandlerContext`. That
  proves the filter's logic and says nothing about whether a real capability, carried on a real
  envelope through `verify_request` and the §5.2 dispatch check, **arrives** at the filter as
  the authority the rule names — which is the entire question when the artifact is a check three
  seats will be scored against. **An in-process row and a vector are different artifacts with
  the same assertions, and the word "built" hides the difference.** Landed as
  `core/peer/tests/handler_frame_vector.rs`: a peer, a handshake, a capability minted and signed
  by the server and presented on the EXECUTE, and an assertion on the decoded `matches` key.
  Both mutations were RUN against the wire rows and reproduce the in-process table exactly —
  `&ctx.pattern` reddens **both** rows in **opposite** directions (row 1 `[]`; row 2 disclosed
  the qualified path under a capability holding no tree grant), `"*"` reddens **row 1 only**
  (it fails closed at this matcher, per the prediction-was-backwards note above). Two fixture
  obligations the build earned, both of which would have made the rows lie: **put before bind**
  — `IndexingLocationIndex` reads the entity out of the content store to learn its type, so a
  bind preceding the put indexes nothing and *every* row goes trivially empty, passing row 2 for
  no reason — and **an empty 200 is not a 403**, so `drive` returns the refusal status as a
  distinct outcome rather than folding it into "disclosed nothing," which is what stops row 2
  passing because the request never reached the filter (the same unmeasurability the §7a.1
  fixture-guard entry records). **Enforcement: when offering a row to the cohort as a vector,
  state the boundary it crosses in the same sentence — and if the answer is "a `HandlerContext`
  we built," it is a floor under a vector, not one.**

- **Two canonicalizations can govern one comparison, and skipping the one a rule FORBIDS is not
  the same as skipping the one it REQUIRES.** *(Candidate: bit us once, 2026-10-01 —
  the `peers` exclude was fail-open for the whole life of the dimension.)* §5.2's `peers`
  dimension is id-scope, and the id-scope grammar **forbids** §5.4 **path** canonicalization on
  it (no leading-`/` universal scope, no interior peer-wildcard, no peer-relative qualification)
  — that is the F40 rule, and we implemented it correctly. §1.5 **form** canonicalization — one
  wire-form of a peer-id normalized to the canonical form of the same identity — is a *different
  rule on the same comparison*, it is **required** (`0.8.2.29` §3.6 rule 4, extended to the
  target operand by `0.8.3.20`), and we never had it. The site even said so out loud:
  *"Peers (id-scope, §5.2 — literal match, no canonicalization"*. The consequence is one-directional
  and it is the dangerous direction: a `peers.exclude` naming a peer in identity form did not
  match that identity's SHA-256 form, so **the excluded peer was admitted** — authority granted
  by a canonicalization gap. §3.6 states the trap in a sentence worth memorising: *"An
  implementation that skips the first because the grammar forbade the second has the `exclude`
  fail-open in rule 4; one that applies the second because the first was required has the F40
  over-grant. **Neither is a reading of the other.**"*
  **Two sub-rules that are not obvious once you start implementing it.** (1) **The dispositions
  of an unresolvable value are asymmetric by POSITION** — an unresolvable `include` is *dropped*
  (narrower than written: authority withheld), an unresolvable `exclude` *refuses the whole grant
  entry* (because "cannot tell" treated as "does not match" carves out nothing). This is
  `0.8.2.21`'s unmatchable-exclude asymmetry arriving on the id-scope surface, and it is the
  second time that shape has appeared — **expect it a third time on any new scope dimension.**
  (2) **The same literal comparison is correct at a SUBSET test and wrong at a MATCH** —
  arch examined `scope_subset`'s literal `peers` comparison when folding `0.8.3.20` and left it,
  because a form mismatch there refuses an attenuation, which costs availability and grants
  nothing. Direction decides it, not the function name.
  **Enforcement:** one function for the whole dimension (`peers_dimension_admits`), called by
  both `check_permission` and `check_permission_with_grant`, so the dispatch boundary and the
  Level-1 check cannot drift — and the deliberate non-change at `scope_subset` carries its
  reasoning as a comment *at the site*, because a half-swept rule reads exactly like an
  unswept one. Grep `matches_id_scope(` on any `peers` operand: every hit should be going
  through the resolver, or be the documented subset exception.
  ⚠ **And the gap had been landed upstream for weeks with nothing pointing at us.** `0.8.2.29`
  had **zero** hits in this tree — code, docs, memory, `SPEC-AMBIGUITIES`, every routing packet
  — until this entry was written; keystone drove the `0.8.3.20` half and arch's fold scoped the impact to
  *"go, rust and py"* in a packet addressed to neither of us. **A revision nobody routes is not a
  revision nobody owes.** Read the fold's own changelog, not only your worklist.

## A second authority, a third dispatch kind, and the fixtures that modelled neither

- ⭐ **When a rule gives one access TWO authorities, every pre-existing row is
  green under the single-authority reading — because every one of them was written
  when the two could not disagree.** *(Ratified 2026-10-02 landing the `0.8.3.1`
  row-1 unit; this is the THIRD instance of *whenever an outcome is reachable from
  more than one source of authority, a check set that never makes the sources
  disagree measures their union*, after `F67` and the K4/K5 frame, and the first
  where the second authority did not exist yet.)* §6.8 row 1 is
  `check_caller_path` = the principal's capability **AND** the handler's serve
  bound. The four-cell table has two cells where the authorities agree (both cover
  → ALLOW, neither covers → DENY) and two where they disagree, and **the whole
  `CP-12a`/`F71` corpus in `core/tree` lives in the agreeing cells**: every one of
  those rows runs under the own-grant default (`/*/*`), where the ceiling admits
  everything and the principal decides alone. A peer that omits the ceiling passes
  all of them.
  **What this means procedurally, and it is the transferable half:** the rows that
  measure a new authority **have to be written new**. Re-running the existing suite
  after adding one tells you only that you did not break the old authority. Here
  the two discriminators are *principal covers, ceiling does not* (a peer that
  omits the ceiling answers ALLOW — `0.8.3.1`'s first failure mode) and *ceiling
  covers, principal does not* (a peer that checks only the handler's grant answers
  ALLOW — §6.8's forbidden substitution), and **they must redden under OPPOSITE
  mutations**. Measured: dropping the ceiling call reddens
  `row_one_denies_…both_pass` row 2, `a_serve_bound_narrower_than_the_caller_…`
  (core/tree), `install_requires_the_caller_and_the_serve_bound_…` (compute) and
  `handler_grant_vector` row 4 — and leaves the entire `CP-12a` set green.
  **Enforcement:** when a revision adds an authority to an existing check, build
  the truth table of the two authorities *before* writing code, and name which
  existing rows sit in which cell. If every existing row is in an agreeing cell,
  say so in the commit — that is the measurement that the new rows are load-bearing.

- ⛔ **A SHARED path-check helper cannot decide §6.8's row — the call site must —
  and the three shapes that are NOT row 1 all read like path accesses.** *(Candidate:
  2026-10-02, and the evidence is `entity-core-go`'s conformance gate rather than
  our own bug — their first cut put the ceiling inside a shared
  `CheckPathCapability` and FAILed `registry.v15_dispatch_config_refused`,
  `ROUTING-2026-10-01-i` §2.)* §6.8 selects the authority by *what the access is
  for*, and arch's ruling says in as many words that *"the dispatcher cannot derive
  the row"*. The three in this tree, each annotated at the site:
  - **`extensions/registry`'s `pin-bindings` gate** — the "operation" is a
    capability-permission NAME the registry never performs, and the "path" is the
    handler's own config entity. A ceiling would demand the registry's own narrow
    grant cover `pin-bindings`.
  - **`extensions/content`'s `ingest`** — an entitlement subject (*may this caller
    ingest into this namespace*); the caller-serving write is the downstream
    `tree:put`, which runs its own row 1.
  - **`core/peer/src/http_live/scope.rs`** — **no principal exists** at the poll
    boundary, which the file already said: *"there's no protocol cap, so the served
    scope IS the auth."* One authority, nothing to intersect.
  A fourth lives one function away inside a converted handler: `compute`'s
  `handler_targets` arm is a §5.2 **dispatch** entitlement (four dimensions,
  including `peers`) sitting between two row-1 loops.
  **Enforcement:** at every path-check call site ask *whose authority does this
  spend, and does the result reach them?* — and if the answer is "it asks whether
  the caller is entitled to ask", it is not row 1 however path-shaped the argument
  is. Grep for the ceiling's type (`ServeBound`) rather than for the check: each
  use should sit at a site that can answer that question in one sentence.

- ⛔ **`is_external` was ONE BIT over THREE dispatch kinds, and `!is_external` had
  to mean opposite things in two files.** *(This is the second bite of the ratified
  rule *an `Option<T>` whose `None` must mean opposite things is the wrong type —
  name the third state*, in a new shape: a `bool`, not an `Option`, and the two
  meanings were in different crates rather than at one call site.)* The three kinds
  are inbound wire, in-process sub-dispatch, and peer-root. `TreeHandler::
  authorize_path` read `!is_external` as *"peer-root — the peer is tree owner, skip
  the check"*, which is §6.8 row 3 and correct for one of the two kinds it covers;
  for the other it was `RZ-2`, a sub-dispatch reading any path with no authority
  tested anywhere. The fix is `ctx.peer_root`, set from `DispatchCeiling::PeerRoot`
  at the one seam that knows — **the same distinction `DispatchCeiling` itself was
  introduced to name, one layer up**, which is the tell: if a lower layer has to
  re-derive a distinction an upper layer already modelled, it will get it wrong on
  the kind the upper layer does not pass down.
  **Enforcement:** `grep -rn 'is_external' --include=*.rs` — every read must answer
  *which of the three kinds am I actually asking about?* A read that means
  "not peer-root" is a bug waiting for the second caller.

- ⛔ **Adding an authorization input to a shared context makes every hand-built
  fixture silently declare a dispatch kind it never chose — and the honest fix is
  to NAME the kind, not to fill in the field.** *(Candidate: 2026-10-02; ~60 rows
  across six crates went red in one run.)* `ctx.serve_bound` /
  `ctx.principal_capability` / `ctx.peer_root` default to *no principal, no
  ceiling*, which is correctly fail-closed and is what a dispatcher never
  produces. Every fixture that built a `HandlerContext` literal with
  `caller_capability: None` had been relying on `authorize_path`'s
  `!is_external → Ok(())`, i.e. it was **implicitly a peer-root dispatch** and
  nothing said so. Setting `peer_root: true` in those builders restores exactly
  the old semantics and writes down what the fixture always was; the alternative —
  arming a principal to make the red go away — would have changed what ~60 rows
  measure.
  **And the fixtures that DID arm a capability needed all of it at once.** A row
  that sets `caller_capability` alone is now arming the **attribution** field and
  measuring the wrong row, so each crate grew one `arm_as_wire_caller(ctx, cap)`
  that sets principal + attribution + serve bound + handler grant + `is_external`
  + `peer_root` together, the way `connection.rs` does. **Enforcement: a fixture
  helper, not a field.** Grep `HandlerContext {` — a literal is a fixture, and a
  fixture that sets one of a group of co-set fields is the defect. Two frame
  tightenings fell out of the same pass and are worth expecting next time: a
  fixture granter must be a real `system/peer` entity in `included` (PR-8 resolves
  it and fails closed), and it must usually be the **local** peer, because a
  peer-relative `resources: ["*"]` canonicalizes into its *granter's* namespace.

- ⛔ **A locally-armed authority arrives with NO ENVELOPE, so the frame resolver
  has nothing to resolve — and the dispatcher owes it the granter entity.**
  *(Third instance of *for any rule that relocates a verification, name the
  artifact it consumes and find the site that PRODUCES it locally*, after the two
  `ingest_envelope_signatures` surfaces.)* `0.8.3.1` reads a **standing** principal
  — a continuation's `dispatch_capability`, an installation grant, an SDK owner
  self-cap — through `check_caller_path`, which resolves PR-8's granter frame out
  of `ctx.included` and **fails closed**. On the wire the granter rides in the
  envelope; a standing capability has no envelope at all, so without a producer
  every advance would have refused with *granter unresolvable* — a legitimate
  credential refused for want of a proof the peer is holding, which is the exact
  symptom the `MissingSignature` entry records. Fixed at the sub-dispatch seam:
  resolve the granter hash out of the **content store** and insert it into the
  child's `included`. Deliberately not "substitute the local peer id" — a granter
  this peer has never seen still fails closed.
  **Enforcement:** when a check starts reading a credential that can arrive
  **in-process**, ask what the wire path supplies alongside it and name the local
  producer of the same material. `grep -rn 'resolve_granter_peer_id' --include=*.rs`
  — every caller is a consumer of that material, and each one owes an answer to
  *where does this come from when there is no envelope?*

- ⛔ **A rule that stops PERSISTING something breaks every reader that resolved
  it from the store — and each one fails closed while naming something else.**
  *(Fourth instance of* for any rule that relocates a verification, name the
  artifact it consumes and find the site that PRODUCES it locally*, and the first
  where the rule removed the producer rather than moving it. 2026-10-08, core
  post-`0.8.3.25` rev 7 R-1.)* R-1 makes an inbound EXECUTE's `included`
  **request-scoped**: nothing it carries reaches the content store or the tree
  unless the chain is rooted at an operator-chosen grantee. §6.5's ingest had
  persisted every `system/peer` and bound every `system/signature` for **any**
  caller since `0.8.3.18`, so a store-only or pointer-only lookup downstream
  *happened to work* — and three of them did:

  | reader | resolved | presented as |
  |---|---|---|
  | the **tree handler's** S-10 guard (`refuse_unverified_signature_write`) | the signature's signer, store-only | **23 rows of `registry_issuer`**, every one *"publish ownership proof: tree put status 403"* |
  | `accept_carried_peer_revocation` → `find_self_signature` | the self-signature, through the §3.5 pointer only | a carried revocation verified, was unfindable, and **the revoked key kept authenticating and kept its live session** |
  | `attestation:verify` | the attestation, index-only | go's K-34 row could not drive its handler arm at all and **reported on the attestation instead of the signature it was testing** |

  ⭐ **The tree-handler one is the shape to remember: a whole EXTENSION's
  conformance surface broke on a CORE ingestion rule, through a handler neither
  item mentions.** No amount of reading either item points at it. And the
  dependency had been **written down** at the ingest call site — *"After ingest,
  because the self-signature is resolved through the §3.5 invariant pointer that
  ingest binds"* — and was still not swept when the thing it named changed.
  **Enforcement:** when a rule narrows what gets persisted, grep every consumer
  of the material it stops persisting, not the rule's own call sites:
  `grep -rn 'invariant_signature_path\|content_store.get(' --include=*.rs core/ extensions/`
  and ask of each hit *where does this come from when the envelope is all there
  is?* The one implementation that reads both halves is
  `RevocationView::signature_for`; reaching past it was the defect in two of the
  three.

- ⛔ **A predicate whose input is produced by the thing the predicate gates
  deadlocks, and it presents three steps downstream.** R-4's *"the local peer
  holds the root's group **or has itself signed the root**"* read only the §3.5
  pointer. Our signature over a multi-granter root is bound by §6.5's ingest;
  under R-1 ingest binds only when the verdict is already *chosen*; and for a
  multi-granter root that verdict **is this predicate**. Pointer empty → not
  chosen → request-scoped → nothing bound → pointer empty for ever. It surfaced
  as a **withdrawal** refusal on a root *"this peer signed and has seen in use"*,
  three layers from the cause. **Enforcement:** for any predicate that gates a
  *write*, name the artifact it reads and ask whether that write is what creates
  it. A cycle here is invisible to every row that supplies the artifact by hand.

- ⛔ **LOCATING a caller-supplied signature is not evidence; VERIFYING it is —
  and the row that finds the bug passes either way.** The fix to the deadlock
  above is to read the request's `included` too. A `system/signature` there is
  caller bytes: if locating one claiming `signer = this peer` were enough, **any
  fresh identity would make its own multi-granter root operator-chosen and buy
  every durable write the bound exists to deny.** Verifying it against the local
  peer's own key costs one check and is exact — only this peer can produce one.
  ⚠ **`withdrawal_charged_to_constituent_without_cosignatures` cannot tell the
  two apart**: once the lookup exists the row is green, because the harness
  supplies a genuine signature. **Enforcement:** the mutation is the row — a
  forged `system/signature` naming the local peer as signer, over the attacker's
  own root, must not make it chosen. Grep: a `find_signature_by_signer` whose
  result is tested with `.is_some()` and never verified.

- ⛔ **A clause in the handler, an obstacle in the verifier: S-7's pre-threshold
  withdrawal was UNREACHABLE and nothing in the item connected the two files.**
  S-7 lists four conditions for a withdrawal and *"does not wait for the root to
  reach `threshold`"* is the first thing it says. But a case-(b) revoke reaches
  the handler **through the chain predicate**, which checks §5.5 M4 — and M4 *is*
  `threshold`. So the pre-threshold case never reached the handler: it failed M4,
  fell to case (a), and answered `403 capability_denied`. ⚠ **Our comment beside
  it asserted the premise that broke it** — *"the signature was verified by the
  case-(b) chain predicate, which counted `threshold` valid signatures over this
  very entity"*: true, and the exact reason the clause could not fire. **A note
  explaining why a check is unnecessary is the most expensive comment to get
  wrong, because it stops the next reader looking.** The narrowing also matters:
  the withdrawer's root link needs **its own** signature counted over **itself
  alone**, never a threshold of 1 over the set — that would let any constituent
  stand in for the withdrawer, which is the veto rev 5's Q-11 refused, and both
  spellings pass the row. **Enforcement:**
  `rev7_order_and_codes.rs` plus go's two withdrawal rows; and when an item names
  conditions for an operation, check what *admits* the request to that operation
  before implementing them.

## Revision 9 — what seven revisions of bookkeeping were replaced by, and the two gaps in the replacement

Post-`0.8.3.25` revision 9 (proposal `18997ef`, §15) **withdrew the quota, its
`429`, its counts, `charged_to` and the whole set of *"parties the operator
chose"*** — with every rule conditioned on them. Nothing in this section is
about how to implement the old mechanism; it is here because **the removal has
failure modes of its own**, and two of them are shapes a seat reaches by
building only half the change.

- ⛔ **The bound is LIFETIME now, and the predicate is one function.**
  `entity_protocol::chain_verifies_rooted_here` answers *is this target's
  lifetime known here* — the target's chain verifies to this peer by signature
  and root, or this peer authored the revoke. Otherwise `200` with `cached:
  true`, into `BoundedMarkerCache`. **Both cases, (a) and (b)**, and that is the
  half with teeth: revisions 4–8 measured the **request's** chain and only for
  case (b), because a case-(a) marker is `revoke`'s own authorized effect — which
  left *"wherever the floor or `default` covers `revoke`, every fresh identity
  wrote a permanent marker, on its own token or on any hash it named."*
  **Enforcement:** `revocation_case_a_unresolvable_cached` at go;
  `a_revoke_of_a_hash_that_resolves_to_no_chain_here_is_cached_not_bound` here —
  which is the **inverse** of the row that was there before, and the inversion is
  the rule.

- ⚠ **`collect_chain_bundle` is the WRONG bundler for this predicate, and the
  symptom is a legitimate revoke silently going to the cache.** That builder is
  for *transporting* a chain, so §4.3 makes it fail unless every **grantee**'s
  `system/peer` resolves too (PR-3's per-link resolution at the far side). The
  lifetime question reads granters and signatures and never a grantee — and under
  rev 9 an inbound caller's identities are **not persisted**, so requiring
  grantees sends a resolvable chain to the cache. Two unit rows in
  `extensions/capability` went red on exactly this before the bundler was
  rewritten inline.

- ⚠ **A by-hash resolver cannot answer *"is there a signature over this?"***, and
  case (a)'s commonest shape depends on it: a holder revoking the very token it
  presents, whose signature is in that envelope and nowhere else. A signature is
  keyed in `included` by **its own** content hash, which nothing names, so it is
  found by *scanning* for `(target, signer)`. Hence `chain_verifies_rooted_here`
  takes `carried: &[Entity]` as a parameter rather than pretending `resolve` can
  do it. A seat that omits it answers `cached: true` to every self-revoke.

- ⛔ **Carriage persists nothing — and the OTHER half has to land in the same
  commit.** An inbound EXECUTE is `IngestScope::RequestScoped` for every caller
  (the operator-chosen arm is deleted), and `core/tree`'s put binds the verified
  signatures carried over the entity it binds. **Removing the first without
  adding the second stores a signed entity and loses its signature**, and §7.8
  (a) counts a statement only when its signature does: the entity is *present and
  quiet*, nothing refuses, nothing logs. ⚠ go's row
  `carriage_tree_put_binds_signed_entity` was **green at this seat for the wrong
  reason** — the old ingest bound it because the row's caller is policy-named — so
  the green row would have gone red at the moment the arm came out, not before.
  **Enforcement:** `rev9_lifetime_and_carriage.rs`, whose two carriage rows are
  each mutation-measured, in opposite directions.

- ⛔ **A mint stamps by the clock its validity is judged on.** `F`, through the
  declared seam (`entity_capability::wall_clock_ms`), never
  `web_time::SystemTime::now()`. **Invisible until a seam moves `F`** — and then a
  token minted at raw-wall-clock `t` on a peer whose `F` is ten years ahead is
  already expired, and the renewal that would fix it re-issues the same expired
  token. go hit it (its trap T-1) the moment `expires_at` became mandatory. Two
  mint sites here: the responder's `build_authenticate_response_envelope` and the
  §6.5 (b) reciprocal `build_reentry_grant_envelope`.

- ⛔ **R3a reuse meets expiry and revocation, and it needs THREE guards plus a
  step.** *"Two handshakes resolve to the same token"* was written before tokens
  expired or could be revoked by their own holder:
  1. never reuse a token a **marker** names, or one the **marker cache** names —
     a holder that revokes its own handshake token and reconnects used to get it
     straight back, bypassing a real, bound revocation;
  2. reuse only while **more than half** the lifetime remains, so a reconnect
     *extends* authority rather than handing back a token about to die (and one
     minted before rev 9, with no `expires_at`, is replaced);
  3. never reuse one whose `created_at` is **ahead of now** — minted under a clock
     since set back, so not yet valid, and `cap_is_live` cannot see it because it
     reads `not_before`, which a mint does not set;
  4. and below the reuse layer: **a fresh mint in the same millisecond as a
     revoked token is byte-identical to it**, hence already revoked. Step
     `created_at` (and `expires_at` with it) until the hash is one no marker
     names.

- ⛔ **S-9's configuration tier is WIDER than policy and deny**, and every member
  missing from it is fail-**open** on eviction. It is: a policy entry · a deny
  entry · **a held group** (a constituent's signature counts on every root of
  that group) · **any entry an extension keys by a party** — a role assignment
  above all, which on eviction **hands the role back** (go's trap T-4, found at
  its own seat) · and, on go's unruled R9-1, **a statement the key signed that is
  bound here**. Core cannot import an extension, so the last-but-one is a
  registration seam: `entity_peer::revocation::register_party_config`, with
  `extensions/role` registering `role_assignment_names_party` at wiring. ⚠ **An
  extension that keys configuration by a party and does not register prints
  nothing.**
  - ⚠ **And the bound-statement tier has a trap in the fixture, not the code.**
    A test that delivers a carried revocation the way §6.5's *old* ingest did —
    binding its self-signature at the signer's §3.5 slot first — makes that key
    *hold a bound statement*, so **every** carried revocation lands in the
    configuration tier and the third tier collapses to *Bound*. `open a session,
    revoke yourself, repeat` grows the permanent subtree again, **through** the
    retention split rather than past it. Two rows in `peer_key_revocation.rs`
    inverted on exactly that until the fixture was moved to `included`.
  - ⚠ **A revocation this peer KEEPS must stay verifiable, so keeping it keeps
    its signature and its key.** Until rev 9, ingest had already persisted both,
    so binding the revocation alone left a complete record by accident. Carriage
    persists nothing now; a bind that keeps only the revocation leaves a permanent
    statement whose signature exists nowhere.

- ⛔ **py's noun for the R-1 reader class is `capability`, and it is the only
  member that fails OPEN.** *"A site that resolves a presented capability's
  granter or grantee to decide a **frame** rather than a signature is the same
  class"* (py `-08-b` §1). Run here: both §5.5a framing sites read
  `canonical_peer_id().unwrap_or_else(|| local_peer_id.to_string())` — three
  lines under a comment forbidding exactly that — so a granter that did not
  derive framed a foreign-granted bare `*` at the **verifier**, which is the V1′
  escalation. ⚠ **It was unreachable, and only by coincidence:**
  `canonical_peer_id` answers `None` for any `key_type` label outside {`ed25519`,
  `ed448`} and `verify_peer_data_sig` refuses the same set — two functions in two
  crates agreeing on a key set — **and the parent granter's signature is verified
  at the NEXT loop iteration, not before the frame**. S-14's `ed25519-next` is a
  third key type: added to `KeyType` and the verifier but not to
  `PeerData::canonical_peer_id`, it opens this silently. **Enforcement:**
  `frame_never_defaults_to_the_verifier.rs` — a **grep**, deliberately, because a
  wire row cannot discriminate (a non-deriving granter is refused one iteration
  later for its signature whatever the frame did, so the row prints PASS against
  the fail-open code), with a positive control over the exact line this repo
  shipped.

- **What the withdrawn predicate still serves.** `seam_chain_allowed` (was
  `durable_write_for_chain`) is now the **seam gate** and nothing else: §7's rev-7
  R-3 arm, which rev 9 keeps while withdrawing the *concept* it is phrased in.
  `entity-core-go` kept the same definition for the same consumer
  (`seamChainAllowed`), and both seats routed the mismatch. ⚠ **A seat reading
  only revision 9 would build neither**, which is why this is a routed ask
  (`ARCH-R9-1`) and not a note.

## Revision 10 — the mechanism that was deleted, the scoping that saved it, and two holes the new seam rule opened

Post-`0.8.3.25` revision 10 (proposal `111a05e`, §16) is the end of an arc: revisions 4–8
bounded the revocation store with a **quota**, revision 9 replaced it with **lifetime** and
kept a **cache** for the one case whose lifetime was unknowable, and revision 10 deletes the
cache too. The entry above describes the mechanism rev 10 removed; read this one next or the
two will contradict each other.

### The cache is gone, and *promotion on next use* was not a fix

A revoke whose target does not resolve here to a chain rooted at this peer, and which this
peer did not author, is **`404 target_unresolved`** — nothing recorded. `revoke-result` is
`{path, record}`, both required: **a `200` always means a record is bound.**

⛔ **The argument generalises past this field, and it is the reason to write it down.**
*A bounded store of records that may still matter is fail-open by construction.* Revocations
are never refused for budget, so anyone who could reach the operation could evict a genuine
held record with junk — and py's remedy (bind the record when its chain is next resolved)
closes only the window **after** the first use. py's own end-to-end row drove *revoke, use,
flood* and never *revoke, flood, use*, which is why the defect survived a row written for it.
**When a bound is a capacity and the thing bounded is a denial, the bound is the
vulnerability.**

⚠ **This row has now inverted twice in three revisions** — rev 7 bound it permanently, rev 9
cached it, rev 10 refuses it — and each time the *old* assertion read as a specification
quote. The doc comment on
`a_revoke_of_a_hash_that_resolves_to_no_chain_here_is_refused_404` is dated for that reason.

⚠ **S-9's `BoundedRevocationCache` is a DIFFERENT cache and it stays** (keyed by
`system/peer`, not by link). Its promotion clause is a **SHOULD** as of rev 10, so this seat
no longer owes the rev-5 *"bind one if the key gains authority while held"* item. go has
asked arch to delete S-9's cache note as well (`R10-2`); **this seat's sharper argument is
that while the note stands the cache is not a "means" at all** — whether a peer holds it
decides whether an `authenticate` is refused, which is wire-observable, so two conformant
peers disagree about admission on the same bytes.

### The scoping: a handshake mint's lifetime is its entry's, and the floor sets none

⛔ **WITHDRAWN AND RAN HERE ANYWAY (found 2026-12-01, go `R-30q-1`).** Rev 10's split — *a key
no entry names expires at this peer's own value; `default` gets the lesser of its `ttl_ms` and
ours* — **did not survive the fold.** Rev 15 S-6 says only *"What the floor alone grants is
minted as landed §4.4 says"*, and landed §4.4 (0.8.3.26) reads: *"A token the handshake or
`renew` mints under a policy entry — `default` included — carries that entry's `ttl_ms` …;
with no `ttl_ms`, no `expires_at`. … What the floor alone grants is minted as above."* go and
py minted no `expires_at` for a floor-only key; we minted 24 h for **eight weeks**, every row
green, because our rows pinned the revision rather than the fold. **The bound on a stranger's
records is §5.1's record drop (*"SHOULD drop first those a holder can re-establish by itself,
such as a handshake token"*), not a lifetime.** Lesson, same as the K-1 retirement: **a
revision's rule is not the fold's; re-read the folded sentence before trusting a row that
cites a rev.**

Rev 9's *"every handshake mint carries `expires_at`"* broke durable remote authority —
**landed §6.9a.2 makes the handshake's policy grant the only path by which a remote peer
receives authority over this peer's namespace** — so expiring it expired the operator's own
remote authority, and with it every durable installation made over the wire:
`EXTENSION-CONTINUATION` §4.2's cross-peer dispatch chains, `EXTENSION-COMPUTE` §7.2's
installation grants, `EXTENSION-ROLE` §5.1/§5.3's remotely derived tokens.

⛔ **This is the R-1 class again, in the temporal direction**: a rule that narrows what
*persists* breaks every reader that resolved it, each failing **later** and **closed**, naming
something else. The first class was *stops persisting*; this one is *stops lasting*. Ask it of
any lifetime change: **what did somebody root in this, and does that thing outlive it?**

The shape, in `connection.rs::handshake_mint_expiry` (since go `R-30q-1`):

| matched | `ttl_ms` | `expires_at` |
|---|---|---|
| any entry, `default` included | set | `created_at + ttl_ms`, capped by a **live** entry's `expires_at` (C-9) |
| any entry, `default` included | absent | **none** |
| nothing (the floor alone) | — | **none** |

- **The §6.5 (b) reciprocal mint is a handshake mint.** Ours used one fixed lifetime for
  everyone, so the same key got two different lifetimes depending on who dialled.
- ⚠ **R3a reuse must check the lifetime policy gives NOW, both directions.** Without the
  upper bound (*no more than all of it*), **shortening an entry's `ttl_ms` does not take
  effect until the old token ages out** — which for our 24 h default is up to ~12 h, and for
  a long entry can be months. `lifetime_agrees`; gate
  `shortening_a_named_entrys_ttl_is_honoured_on_the_next_handshake`.
- ⚠ **The step-back loop on a same-millisecond collision must handle `expires_at: None`.**
  A named key's token has no expiry to step.
- **`ttl_ms` is reachable only through `capability:configure` today.** Neither
  `PeerBuilder::with_seed_policy` nor the cross-peer `seed-policy.schema.json` carries the
  field, and rev 10 gives it a second job. Routed to keystone/arch.

### The seam rule, and two holes reading (c) opens

§7's seam clause was phrased in the *chosen* concept rev 9 withdrew; rev 10 deletes the clause
(A-33). What admits a `system/validate/` seam is **the chain's root naming one** — go's
reading (c) of three, the only one that reads the token alone, and **none of the three is in
the text** (`A-R10-1`, unruled). `seam_chain_allowed` now makes no tree read at all;
`OperatorChoices` survives only for `revoke`'s withdrawal condition.

- ⛔ **`request` MINTS A ROOT, so the dispatch half is not the whole rule.** §6.2's `request`
  mints `parent: None` with the caller's requested grants bounded by the caller's capability
  — on an open-access peer that bound is `*`, which covers `system/validate/clock`. So any
  authenticated stranger reaches the seams in **two calls**: `request` a token naming one,
  then use it. Closed here by `without_seam_names` at every root this peer mints for a key no
  entry names (403 if that empties the request). go applies `WithoutSeamNames` at the
  handshake only (`core/protocol/connect.go`), so **the hole is the cohort's**. Gate:
  `a_request_minted_root_may_not_name_a_seam_for_a_key_no_entry_names`.
  **The general question: when a rule reads a property of a token, enumerate every path that
  MINTS one.** Here there were two and the ruling discussed one.
- ⛔ **An "unconstrained" axis has a spelling, and `*` and absent are not it.**
  `advertised_served_scope` advertised `resources: ["*"]`, which `canonicalize` turns into
  `/{this peer}/*`, and `peers: None`, which in a **parent** position means *no cross-peer
  authority*. The §3 filter therefore **silently dropped** every operator entry naming a
  foreign-namespace resource or expressing dimension 4 — including all four seam entries go's
  `ensureOperatorChosen` writes (`resources: ["*", "/*/*"]`, `peers: ["*"]`). Under reading
  (c) that is a token naming no seam and a whole conformance category red, for a reason
  neither seat would look for. Fixed to `/*/*` and an explicit `*`. Gate:
  `the_advertisements_unconstrained_axes_keep_a_foreign_namespace_seam_entry` — it builds the
  **old** spellings and shows them dropping the same entry, because the live run can only
  show today's surviving.
  ⚠ **Invisible for three revisions**: while the seam gate asked the *tree* who the operator
  had named, a dropped seam entry changed no verdict. **A filter whose output nothing reads
  is a filter nobody has tested.**

**Provenance.** Revision 10 built at rust 2026-10-10, `f243948`; measured by
`../entity-core-go/scripts/validate-complete.sh rust` at go's check set `5bd856f`, both hash
formats, seven of nine passes exit 0, pass 1 `1754 · 1737 P · 17 W · 0 F · 0 S` (SHA-256) and
`1754 · 1732 P · 22 W · 0 F · 0 S` (SHA-384).

### …and the clause has FOUR doors here, three of which we shipped open

Same day, later: go's next check set reddened one row against us, and running the
enumeration behind it found three more. **The pointer was `request`; the boundary was every
root this peer mints.** This is the worked instance of *a routed pointer is a starting point*
on an authority clause rather than on a spec sentence.

⛔ **1. The mixed arm of `request` — the strip guarded the CHECK and the mint got the
original.** `without_seam_names` fed `child`, which is the attenuation probe and the
`requested_grants.is_empty()` refusal; `mint_and_return` was handed `req.grants`. The two arms
then split:

| the request | what happened | why |
|---|---|---|
| seam-**only** | `403 scope_exceeds_authority` ✓ | every entry dropped → `is_empty()` fired |
| **mixed** (`[[system/query], [system/validate/clock]]`) | **minted, seam intact** | one entry survived, so `is_empty()` never fired, and the mint never saw the narrowed set |

⭐ **The transferable rule: a narrowed value that guards the check while the unnarrowed one
reaches the write is the defect, in any clause — and an all-or-nothing row cannot see it.**
`is_empty()` is a different predicate from *this is what we signed*. Our row drove the
seam-only arm and a control and was **green through the whole defect**; go's row read the
minted root's `handlers.include` and printed `["system/query", "system/validate/clock"]`. py's
three-arm row had the narrowing arm from the start. **Assert on the bytes the peer signed.**
Fix: `self.mint_and_return(child.grants, ..)`. Row: the mixed arm of
`a_request_minted_root_may_not_name_a_seam_for_a_key_no_entry_names`, which now decodes the
token out of the §6.2 envelope's `included`.

⛔ **2. The in-process sub-dispatch seam — the gate ran at wire entry only.** A handler that
declares no `internal_scope` holds `default_handler_self_grant()`, whose `handlers` is `*`, and
several handlers dispatch a URI their **caller** chose (`continuation`'s `target`, `compute`'s
graph nodes). §5.2's four dimensions all pass, nothing read a root, and the sub-dispatch
reached `system/validate/clock` with **200** — measured. The authority is the **executing
grant** (§6.8 row 2), never `parent_caller_capability`, which is attribution. ⭐ **Why the rule
is *the root names it* and not *no sub-dispatch reaches a seam*:** `dispatch-outbound`'s
`internal_scope` names `system/validate/echo` (§7a.1 ⛔ requires that narrow grant) and
`create_handler_grant` mints it as a root, so it keeps the one seam it was built for and the
§7a.2a reentry rows stay green. `PeerRoot` is exempt, pinned by its own row. Gate:
`rev10_seam_sub_dispatch.rs`; helper `seam_root_allowed_for_token` (the decoded-token entry
point — `DispatchCeiling` carries no hash).

⛔ **3. `role:assign` and the re-derive cascade.** PR-1 makes a role-derived cap a **root**, and
the only authority check is RL2 — *the derived grants attenuate the assigner's* — **which a
floor `*` satisfies for any seam**. `system/role` is a default feature with `define`/`assign`
advertised, so a fresh identity could define a role naming the clock seam and assign it to
itself. Measured: `["system/tree", "system/validate/clock"]`. Fixed at
`derive_and_persist_token`, the one function both callers reach.

⛔ **4. `identity:configure`'s controller cap — ours alone, not on go's list.** A root whose
grants are a **params field** (`controller_grants`), re-read later by `process_attestation`.
**go's identity cascade does not take its grants from the caller, so no routed list would have
named this one** — it came out of the enumeration and nothing else would have found it.

**What the rule is, in one line:** `entity_handler::grants_for_minted_root` keeps seam names
only when **every party** — the key whose authority wrote the grants *and* the key that will
hold them — is this peer or named by an **exact-match** policy entry. Checking only the holder
lets a stranger's role definition smuggle a seam into a named key's token; checking only the
author lets a named administrator hand one to anybody. `default` is excluded by construction,
not by a flag.

⭐ **And the enumeration is now the gate:** `core/handler/tests/root_mint_sites.rs` pins all 21
`CapabilityToken` constructions in non-test source (13 files) with the reason each cannot name
a seam for an unnamed party, two-sided, mutation-checked. A new construction fails the build
until somebody answers the question. ⚠ It is only as wide as the shape it matches —
`CapabilityToken {` — so a builder or struct-update mint is invisible and the count never drops
to say so; same class as the vocabulary gate's missing fourth carrier.

**Also learned, and not about capabilities at all:** `make check | tail` reports the **pipe's**
exit status, so a red `make lint` reads as 0. `cargo fmt --check` had been red on `dev`
already — three hunks nobody authored this session. The validator note already says *read
the exit from the script, never through a pipe*; it applies to our own `make` verbs too.

**Provenance.** 2026-10-10, the same day revision 10 landed: found by
`entity-core-go`'s `security.seams_request_minted_root_names_no_seam_for_an_unnamed_key`,
the single red row against this tree in that day's check set. Gates
`a_request_minted_root_may_not_name_a_seam_for_a_key_no_entry_names` (mixed arm),
`rev10_seam_sub_dispatch.rs`, `a_role_derived_root_names_no_seam_for_keys_no_policy_entry_names`
with its operator-named control, `seam_mint`'s three rows, and `root_mint_sites.rs`.
Re-measured at both hash formats, **exit 0**, pass 1 `1755 · 1738 P · 17 W · 0 F · 0 S`
(SHA-256) and `1755 · 1733 P · 22 W · 0 F · 0 S` (SHA-384).

## ⛔ C-10 — S-15 rule 3's link is `minted_under`, and the RENAME ALONE FAILS OPEN

**Symptom: a grant the peer minted for a handler verifies as a presented capability.**

*(B C-10, ruled 2026-10-15. go's review found the fail-open; we reproduced it rather than
taking it on trust.)*

`parent` carried **two meanings** and they cannot share a field:

- **§5.5's chain link** — kept as `parent`.
- **S-15 rule 3's link**, from a grant this peer minted *because a caller asked* to the token
  that authorized it — now **`minted_under`**.

They could never have been one field honestly: a `register`-minted grant's `granter` is the local
peer and its parent's `grantee` is the caller, so §5.5 linkage across it can never hold.

⛔ **C-10 IS TWO CHANGES, AND THE SECOND IS WHY.** Before it, a stored grant presented as a
`deliver_token` was chain-walked across `parent` and failed linkage — **the path failed closed by
accident.** Rename the field and the walker sees no link at all: the same grant, signed by this
peer, verifies as a **root** token, and the registering token is never consulted. So:

> **A presented capability that carries `minted_under` is `403 capability_denied`** — at **every
> link** of the presented chain, because *a stored grant reached as an ancestor is still
> presented.*

**Reproduced here, not quoted:** `c10_minted_under_is_never_presented.rs`'s
`a_register_minted_grant_presented_back_is_refused_rather_than_read_as_a_root` builds exactly
what `register` mints — granter the peer, grantee the peer, **no `parent`**, `minted_under`
naming the caller's token — and **with the refusal disabled it verifies.** Its leaf-only
counterpart (`an_ancestor_carrying_minted_under_is_refused_too`) is the row a leaf-only
implementation passes everything else on.

**The rename reaches every field rule 3 stamps** (DRAFT 4's second reading): `register`'s minted
grant (which now also carries **no `parent`** — go's `s15_register_within_caller_is_that_grant`
asserts both halves), the policy entry `configure` writes **in both of its readers** (`request`'s
in `extensions/capability` and the **handshake's** in `core/peer` — the pair the rev-15 ruling-1
sweep already found), and `load_local_handler_grant`'s validity and revocation reads.

⚠ **`configure` now drops a caller's `parent` as well as its `minted_under`.** That is not in
the ruling; it follows from it. The name has no meaning on a policy entry at all after C-10, so
an entry that kept one would carry a ceiling field every reader ignores.

**Two descriptor hashes moved**, and both are confirmed by go's `type_system` rather than merely
asserted: `system/capability/policy-entry` →
`0037895a0df581ee2058eb3e5343376e1cb3894c1d397891c4f95a90290e97516c`, and
`system/capability/token`, which **had no pin at all** — which is how its sibling drifted alone.
**Pin both halves of a pair.**

## ⛔ The author's deadline is the author's, and its POSITION is the rule

*(Carried-request DRAFT 4 §3, F110, 2026-10-15.)*

`expires_at` is judged **inside verification**, immediately after the signature step and before
the chain — `VerifyContext::with_author_deadline`, set only by the **wire** boundaries.

- ⛔ **After the signature**, because *"`expires_at` is the author's only once the signature says
  the author wrote it"*: judging it earlier judges a field anyone could have set. A request both
  forged and expired is a **forgery first** (`401`).
- ⛔ **Before the chain**, so an expired request outside its capability is `403 request_expired`
  and not `403 capability_denied`.
- ⛔ **`request_expired` is its OWN code** (Q-2): the author's deadline and the capability's
  lifetime are different facts with different owners, and the remedies differ — re-sign, against
  ask for a new capability. Reusing `capability_expired` sends a caller to the wrong party.
- ⛔ **The `once` step is LAST**, after every refusal that could stop the handler: §3.3 makes
  every `501` reachable only after `check_permission`, and *a record written for a request that
  is then refused would make a later `409` say "it was admitted" when it was not.*

⚠ **`with_author_deadline` is opt-in rather than a default so the callers that judge no deadline
say so by not asking** — this file's own scar is S-7 case (b), a branch placed after the check
that pre-empted it, i.e. a branch that could not run and whose tests passed anyway.

**A row that proves a check RUNS does not prove WHERE it runs.** The gate is therefore three arms
each failing **exactly two** steps (`row5_the_refusal_order_is_structure_then_signature_then_deadline_then_chain`),
because a two-defect input is the only one whose answer the ordering decides. All three mutations
were executed; the measured answers are in the test's own table.


---

## The `system/validate/` seam, and S-15 rule 3's link — relocated from `AGENTS.md` (2026-10-18)

> **Why these are here.** `AGENTS.md` is at its 30 KiB cap and the `0.8.3.29` fold earned four
> new rules there. Both entries below are *"what bites me when I hit it"* rather than *"what I
> need before my first change"*, and both already had their worked detail in this file — so the
> charter keeps a one-line pointer and the full statement lives here. The rules themselves are
> **unchanged**; nothing was weakened to make room.

### A `system/validate/` seam is reached only on an authority whose ROOT names it (§7 rev 10)

A **wildcard does not count** — the conformance gate runs open-access peers, whose floor is `*`,
so a rule that accepted `*` would be satisfied by every peer it is meant to constrain. Nor does a
**child's name**: §5.6 lets a `*` holder name itself into anything its parent covers, so a child
claiming the seam under a wildcard parent is self-issued authority.

⛔ **THREE surfaces, because the rule is about ROOTS and this peer MINTS them:**

1. **dispatch at wire entry** — the executing authority's root;
2. **every root we mint** (`grants_for_minted_root`) — a seam name survives into a minted root
   only when an **exact-match** policy entry names **both** parties. A wildcard policy entry
   mints a root with the seam stripped;
3. **a handler's sub-dispatch**, whose authority is the executing grant's root, not the
   handler's own grant.

Gates: `seam_chain_gate.rs`, `rev10_scoped_expiry_and_seam_root.rs`, `rev10_seam_sub_dispatch.rs`,
and `root_mint_sites.rs` — which **fails the build on a new `CapabilityToken` construction until
somebody classifies it**, and is the reason surface 2 cannot regress silently.

`A-R10-1` is unruled; expect this to move.

### S-15 rule 3's link is `minted_under`, not `parent` (B C-10)

**Two changes, because the rename alone fails OPEN.** The old path failed closed only *by
accident* — a `parent` walk that failed linkage — so renaming the field without adding the
refusal shows the walker a **root** token this peer signed, which it then honours.

- the refusal (`403 capability_denied` on a **presented** capability carrying `minted_under`)
  runs at **every link**, leaf and ancestor alike;
- the rename reaches **every field rule 3 stamps**.

Gate: `c10_minted_under_is_never_presented.rs`, whose mutation measures the fail-open — revert the
refusal and the row reports a presented root as valid.

---

## A grant set that is null, absent or empty AUTHORIZES NOTHING — it is not a decode error

**Symptom.** A cross-impl check reports *"the control failed, so the row is not driven"* — and
several unrelated rows report it at once.

**Mechanism.** `CapabilityToken::from_entity` required a `grants` **array** and answered
`CapabilityError::Invalid` otherwise, which surfaces as **`400 "verification_failed"`**. Two
things are wrong with that, and they are separable:

1. ⛔ **`verification_failed` IS NOT A DEFINED CODE** (§3.3; arch R-18-2, post-`0.8.3.29`): §3.3
   names it *only* as a catch-all that **MUST NOT** be surfaced on an authorization path. A
   `400` with no more specific code is `invalid_request`.
2. ⛔ **The status is wrong too.** The token is signed, its chain is sound; what fails is what it
   **authorizes**. The refusal is owed through the ordinary no-grant-matched fallthrough as
   **`403 capability_denied`**.

⚠ **This tree had already ratified point 2 one level down and nobody carried it up.**
`grant_readable.rs`'s G-2 rules a missing or `null` *dimension* unreadable-not-a-decode-error, in
those words, *"so the refusal has to arrive through the ordinary no-grant-matched fallthrough"*.
Every word of it is true of the grant **list**. ⭐ **When you fix a code-class defect at one
level of a nested structure, ask the same question of the level above — the reasoning is almost
never specific to the depth you found it at.**

**The input is real, and it is measured.** go's `narrowedOps` keeps only grants whose `handlers`
include `*`; at a bare `entity peer init` peer there are none, so it returns a **nil** Go slice.
`types.CapabilityTokenData.Grants` carries no `MarshalCBOR`, so nil encodes as CBOR `null`
(`f6`) where an empty slice encodes `[]` (`80`) — the divergence go's own
`CapabilityScope.MarshalCBOR` exists to prevent one field down. Bytes read off go's encoder.
Routed to go; we fail closed either way, which is what [ADR-0002] asks of the receiver.

⚠ **Keep the type confusion separate from the empty set.** `null`, absent and `[]` are one fact
(*grants nothing*). A `grants` that is a text, an integer or a map is still **malformed** —
collapsing the two makes a garbled capability read as a well-formed powerless one, which is the
fail-open direction of the same edit.

⛔ **ONE BLOCKED CONTROL READS AS N DEFECTS.** This single cause failed the *control* leg of
**four** of go's rows — `session_amend_d14_exclude_admitted`,
`session_amend_f128_resource_admission_first`, `session_amend_d10_...`,
`session_post29_d16_control_characters` — so the report showed four reds and the two the round
was actually about were hidden behind it. **When several unrelated rows fail on their control,
look for one shared cause before reading any of them as a finding.**

**Enforcement.** `core/capability/tests/grants_list_is_not_a_decode_error.rs` — the three
empty spellings decode and grant nothing, and the three malformed ones still error.

**Provenance.** arch R-18-2 / post-`0.8.3.29`, 2026-10-19.

## The relay hop, PD-2's ordering, and the one input two rulings answer differently

- ⛔ **The relay's forward is an outbound sub-dispatch, and the gate runs AFTER the connect**
  (`EXTENSION-RELAY` **1.8** §3.1.1; §1.4 PD-2; §6.9a.2; arch `ROUTING-2026-10-19-b` §1, carried
  by `-19-c`). *"The intermediate hop forwards under the capability the next relay granted it —
  whatever that relay's policy delivered when this relay connected, or has issued since."* So the
  credential that relaxes Dimension 4 **does not exist until the socket is open**, and gating
  before the dial refuses every hop. ⚠ **This is the opposite order from the generic outbound path
  in `connection.rs`**, which gates before `get_or_connect` by design (*a sub-dispatch the peer
  may not make is not a reason to open a connection*) — and that is not an inconsistency to
  tidy: for an ordinary handler the ceiling is known locally, and for a relay hop it is minted by
  the counterpart. **Both orders are correct for their own input.**
- ⛔ **A refused hop is NOT an unreachable one, and a two-state outcome type forces the error.**
  Our `ForwardOutcome` had `Forwarded | Unreachable`, so *"not forwarded"* had exactly one
  spelling — meaning even a *noticed* refusal would have taken §6.2.1's fallback and **stored**
  the envelope, which 1.8 forbids in terms. `Refused { status, code, message }` is the fix, and
  the type is the enforcement point. ⚠ **py's defect was the same fact reached from the other
  side**: a reachability predicate written as a negation of success
  (`result.ok or result.result is not None`), so a `403` that *answered* read as reachable. **The
  tell py routed to us: a reachability predicate written as a negation of success** — the question
  is not *do you have a fallback condition* but *can a locally-generated refusal reach it?*
- ⚠ **Only `401`/`403` travel back from the next hop.** go measured that narrowing and gave the
  reason: what the hop met *further down* is unruled (go `-19-f` §3 item 5), and relaying every
  status makes a multi-hop route's failure read as a refusal of the first hop. A `502 no_route`
  from three hops away is not this hop's answer.
- ⛔ **A handler whose forward now meets the gate owes an `internal_scope`.** Revision 14 made the
  fallback the **empty** grant (*"a grant no one asked for is fail-open"*), so a relay that
  declares nothing is refused on every hop once PD-2 is wired — and that cost nothing while the
  forwarder bypassed the gate. ⚠ **`peers: None` is the CORRECT value here**, and `AGENTS.md`'s
  rule that it means *no cross-peer authority* is what makes it correct: Dimension 4 is relaxed
  per hop by the credential that hop delivered, which is arch's admitted row verbatim (*"a relay
  whose own grant declares no `peers`"*). A `/*/*` there hands the relay blanket reach and makes
  the next hop's policy decorative. ⚠ **py's note on why they kept `peers: ["*"]` is worth
  reading before narrowing anything**: *"every in-tree fallback row stubs `ctx.execute` and never
  reaches the PD-2 gate"*, so narrowing left every `queued-fallback` assertion green while the
  real path answered `403`. **Check what your fallback rows actually drive.**
- ⭐ **`SA-PY-98` — PD-2's ordering and §6.2.1 demand opposite answers on one input, and whether
  you have it depends on WHERE your gate lives.** py's argument, accepted as stated: an
  unreachable hop yields no credential → the unrelaxed gate denies → the relay sees a *refusal*,
  so §6.2.1 does not fire; but the hop **was** unreachable, which is §6.2.1's trigger. *"The
  ordering makes **authorized** depend on **reachable**."* **This tree is clear of it because the
  forwarder owns its own dial** and returns `Unreachable` on the connect error before the gate is
  reached — the two facts never pass through one predicate. A relay that dispatches through the
  **kernel** (py's and go's shape) is handed one `403` either way and cannot tell them apart.
  Pinned: `an_unreachable_hop_is_unreachable_and_not_a_gate_refusal`, mutation-verified by making
  the connect error return `Refused`, which reproduces py's observable exactly. ⚠ **Unruled: do
  not "fix" this by moving our gate ahead of the dial** — that adopts py's collision and breaks
  1.8's ordering at the same time.
- ⚠ **`OutboundGate` exists so that *one gate* means one function.** The forwarder holds transport
  pieces and no `PeerShared`, and the gate took a `&PeerShared`; the alternative to narrowing the
  parameter was a second copy of the check, which is exactly what F67's margin records going
  wrong. The three fields it reads were found by deleting the parameter and letting the compiler
  enumerate — not by reading.

## A handler that binds where the CALLER named — and the serve bound the fixture supplied

*(2026-11-03, companion DRAFT 13 round; two defects only go's wire rows reached, one of them
introduced by the fix for the other.)*

- ⛔ **`quorum:update` / `quorum:publish` bound the event at `resource.targets[0]`**, and QUORUM
  §3.2/§3.3 fix where an event is *"Stored at"* (`system/quorum/{q}/event/{hash}`). go's
  validator and **our own SDK** name the quorum's path as the resource, so every SDK `update` or
  `publish` against a rust peer **replaced the quorum entity with the event**, and `is_quorum_id`
  turned false. No row of ours published through the operation at the quorum path. go's DRAFT 13
  rows were the first. Fix: `QuorumHandler::event_binding` (the spec path, whatever the resource
  says; A-R34-1). **Grep for a handler that binds at `require_single_resource_path`'s answer when
  the spec says *"Stored at"*.**
- ⛔ **A path derived at handler time owes §6.8 row 1, and row 1 owes a SERVE BOUND.** The first
  `event_binding` checked the derived path with `check_caller_path` and refused **every** wire
  `update`/`publish` (`403 capability_denied`, six convergence rows red), because QUORUM declared
  no `max_scope`, so its serve bound was the empty own grant (revision 14: *an empty serve bound
  admits nothing*). **Every in-process row stayed green**, because the fixture built the context
  itself: `peer_root: true` (no check at all), or `ServeBound::for_handler(Some(unrestricted…))`,
  a bound production never builds for QUORUM. **A row whose fixture supplies the serve bound
  cannot see the handler's missing one.** That is *a row that calls the checked function
  directly cannot witness the call site* (`AGENTS.md`) moved into the context. **Enforcement:**
  `a_self_event_binds_at_its_own_path_never_over_the_quorum` takes the bound from
  `handler.max_scope()`, as dispatch does, and goes red with `max_scope` → `None` (measured). ⚠
  **When a handler gains its first `check_caller_path`, it gains a `max_scope` in the same edit**
  (`serve_bound_scope(&[its pattern], &[its operations])`), and the row reads it from the
  handler.
- ⚠ **And a 403 row needs a 200 control with ONE difference.** The first draft's refusal came
  from an unresolvable granter (`Hash::zero()`) and from the fixture's non-peer-id local id
  `"test"`, both `(403, capability_denied)` like the path refusal. Only the covering-capability
  control (`{q_path}/*` → `200`) showed which site answered.

## ⛔ A lifecycle event answers to the READER'S OWN ANCHOR — a verifying statement by the wrong quorum is still refused

*(Companion DRAFTS 15 and 16, items 54–60, built 2026-11-04. Ratified upstream; three doors here.)*

**Symptom.** A recovery, retirement or revocation verifies — K of N good signatures — and the peer
must still refuse it, because the quorum that signed it is not the one this reader trusts for
that identity.

**Mechanism.** `identity_topology_for` judges a lifecycle event K-of-N over **its own**
`attesting` quorum, and nothing tied that quorum to the target. Every quorum can certify any key
without that key signing (§3.6), so *"who signed"* is never *"who may"*. Three doors were open in
this tree, each with every IDENTITY row green:

| door | what Q′ could do |
|---|---|
| `process_attestation`'s retirement arm | revoke the victim's peer→controller cap at the victim's own agent — **go measured it live here** |
| `identity_is_authorized_revoker`'s chain-root walk | revoke every agent cert under a controller key, by certifying that key with a cert ground to sort first |
| `walk_cert_chain_to_current_controller`'s lowest-hash pick | answer a compromised key after its recovery, about half the time |

**The rule** (`extensions/identity/src/lifecycle.rs`, one module, every consumer): the reader's own
quorum for a handle it certified decides alone (found by a **named** lookup of Q's attestations,
never a walk); else the contacts entry the target names; else `trusts_quorum`; else not applied.
A recovered or retired target is excluded from `configure`, the controller walk and
`identity_verify_cert`'s chain walk — **from the walk, never from `admissible`**, which also
decides supersession (a retired successor would revive what it superseded):
`entity_attestation::walk_attesting_chain_excluding`.

⚠ **Recursion trap.** Deciding whether a recovery applies asks whether Q certified the handle.
That lookup reads DEFAULT liveness, never "has this been recovered", or it asks itself.

⚠ **A keeper on one road is a rule with one statement.** Item 22 (*the creating operation keeps
its entitled signers' carried signatures before it binds*) was built on the sync path and in the
attestation handler, never in IDENTITY's own creates — invisible while no local create verified
anything, and exactly the `400` on every signed create the moment item 52 made them verify.
`IdentityHandler::keep_entitled_carried` is now the one selection both roads call (the ratified
*one rule, every statement*).

**Enforcement.** Rows in `extensions/identity/src/tests.rs`, each mutation-verified red:
`item55_a_retirement_by_another_quorum_revokes_no_cap`, `item56_a_revocation_is_judged_by_the_readers_anchor`
(asserts the rival cert sorts first), `item57_a_recovered_target_holds_nothing` (asserts the
recovery sorts ABOVE its target), `item58_the_readers_own_quorum_decides_over_a_contacts_entry`,
`item59_a_dead_entry_applies_a_retirement_and_refuses_a_recovery`, `item60_handle_bearing_is_function_and_path`,
`item54_only_a_publish_the_handle_signed_seeds`, `item55_a_lifecycle_event_binds_its_target`.
**Grep before adding any IDENTITY side effect:** a `match kind` arm acting on `target_cert` with
no `lifecycle_applies` above it.

## ⛔ An anchor rule fixed on the REMOVAL side leaves the GRANT side open

*(2026-11-05, found building DRAFT 17's receiving side; pre-existing.)* Item 55 tied a
retirement to the reader's own anchor, and we built it on the arm that **revokes** a cap. The arm
that **mints** one — `maybe_issue_local_controller_cap` — kept issuing this agent's
peer→controller cap for any controller cert that verified, and phase 1 verifies a cert over **its
own** quorum: Q′'s controller cert at an agent of Q answered `200` with the cap live. go never had
it (its `identity-cert` branch mints nothing), so no sibling row could see it. And the arrival
pass, which runs the same dispatch on every sync, would have opened it to any peer that could get a
cert merged.

**Do:** when an anchor rule lands on one side of a `(grant, revoke)` pair, grep the other side of
the same `match kind` in the same edit. The rule is §5's `resolve_controller_for_grants`
(*"return the cert that terminates at"* `trusts_quorum`): `agent_anchor == att.attesting`.
**Enforcement:** `a_foreign_quorums_controller_cert_mints_this_agent_no_cap` (mutation-verified red
with the gate removed). **Grep:** an `issue_*_cap` call with no `agent_anchor` beside it.

## ⛔ An authority that FAILS verification REFUSES — dropping it to "absent" moves the access to another §6.8 row, and widens it

*(2026-11-07, building go's class 3 for cut A; candidate.)* A continuation's `dispatch_capability`
is §6.8 row 1's **standing principal** on a local advance (`opts.capability` →
`ctx.principal_capability`). Nothing verified it: a self-authored `/*/*` cap passed
`check_creator_authority`, because the author was its granter, and was then spent. The obvious fix
was to verify it and, when it fails, **leave the principal empty**. **That is §6.8 ROW 2**, the
handler's own behalf, so the access is then judged against the deputy's ceiling alone, and a wide
ceiling admits it. `rz_level2_sub_dispatch_gap.rs`'s principal-covers-nothing row measured **200
where it had been 403**: the "stricter" edit was a widening.

**The rule:** an authority someone ARMED for an access, which fails, refuses the access with
its own code. It never degrades to the absent case, because absence has its own row, and that row
can be wider. This is the opposite polarity of *"a null/empty grant set authorizes nothing"* above.
There, absence is the narrow answer. Here it is the wide one, and which it is depends on the row
absence selects.

**Do:** `connection::standing_principal_verifies` returns the refusal code (`verify_request`'s
temporal family keeps its own; everything else is `capability_denied`, never a handshake code), and
the sub-dispatch returns it. **Enforcement:** `core/peer/tests/class3_a_standing_capability_verifies_before_it_is_spent.rs`
(4 rows, each red with the gate removed) and `rz_level2_sub_dispatch_gap.rs`, under a ceiling that
covers everything. **Grep before touching a principal:** a `.filter(|cap| …verif…)` that feeds
`principal_capability`.

⚠ **Two consequences, both found by this fix:** an SDK owner self-cap whose signature was
*stored, never kept* (the pointer was empty, so every SDK subscribe refused; it is now retained
and kept, `OWNER_SELF_CAP_EFFECT`); and **the single-sig chain path reads a link's signature
from the BUNDLE only.** `LocalPeer::with_signature_lookup` serves M4's multi-sig count and nothing
else, so a verifier assembling a bundle from the store must carry each link's granter signature
from its §3.5 pointer.


## ⛔ A slot is where a cap is BOUND, not the index of what this peer GRANTED — and a millisecond does not make a mint unique

*(IDENTITY repair set §7.9, cut E, 2026-11-09. Ratified upstream; two defects live here.)*

**Symptom.** A controller cap this peer granted stays presentable after the authority it was
minted under is revoked; or a controller whose cap was revoked is granted the same, still-revoked
cap again; or revoking one caller's record ends another caller's cap.

**Mechanism.** Every controller-cap mint binds at `peer-to-controller/{controller}`, so a second
mint binds OVER the first. Binding over a cap does not revoke it (markers are the sole revocation
authority), so the first cap stays live, and **a cascade that finds caps by walking the slots
never sees it.** Both of ours did: §7.6 item 4's (which matched the CURRENT record's fields) and
§6.4's (by grantee). Separately, `created_at` is the mint time in **ms**, so two same-terms mints
inside one millisecond are **byte-identical**: in-process, 26 of 40 back-to-back pairs of
configures minted one cap under two links, and a re-mint after a revocation reproduced the
revoked bytes (go's lockout, which our cut D comment said could not happen here). **Over the wire
the parent passed both of those rows**, by timing only: a fast in-process row measured it and a
slow wire row could not.

**The rule** (`extensions/identity/src/link_cascade.rs`): every granted cap is also bound at
`system/identity/granted-controller-caps/{hex(link)|own}/{hex(cap)}`, named BEFORE the slot binds
it; both cascades read that index (§6.4 still walks the slots too, for a cap that was never
indexed); the §7.6 cascade loops to a fixed point, because its own marker can end a record minted
under a controller cap; a marked entry leaves the index; and a mint whose bytes are a marked cap,
or a cap indexed under ANOTHER link, takes a later `created_at`.

⚠ **Two things that hold here only by what this tree lacks, not by construction:**
- **A replaced record's link still resolves** because no content collector exists: ending a
  retention never removes content. **If a collector lands, the index must retain its links'
  chains**, or a replaced record's link reads as revoked and its caps are over-revoked (go
  `-09-g` §2). The row that goes red is `r79_a_later_records_revocation_leaves_an_earlier_records_cap`.
- **A store written before this rule has unindexed caps.** §7.6's cascade cannot find them by
  link; §6.4's slot walk still finds the one each slot binds.

**Enforcement.** `extensions/identity/src/tests.rs`, the `r79_*` rows, six of seven red before the
build: `r79_a_replaced_records_cap_is_revoked_with_its_own_link`,
`r79_revoking_the_controller_marks_every_cap_it_was_granted`,
`r79_a_revoked_cap_does_not_lock_the_controller_out`,
`r79_a_later_records_revocation_leaves_an_earlier_records_cap`,
`r79_a_record_minted_under_a_controller_cap_ends_with_it`,
`r79_same_terms_configures_in_one_millisecond_mint_distinct_caps`. **Grep before adding a cap
mint or a cap cascade:** a `location_index.list(` over a `grants/` prefix used to decide what to
revoke.

**Second instance, ROLE (2026-11-12, found by a fixture, not a row).** Two roles with equal
resolved grants assigned to one peer in one millisecond were ONE token under two linkages, so
unassigning one marked the other's; the same shape makes a re-assign after an exclusion born
revoked. Two of this session's own rows first failed on it as "fixture artifacts" before it was
read as the defect. `mint_role_root` now takes a later `created_at` for bytes it already holds;
row `two_roles_with_equal_grants_assigned_in_one_millisecond_are_two_tokens`. ⚠ **A fixture
collision in a content-addressed store is a defect report about the mint until shown otherwise.**

## ⛔ Relaxing a shared refusal moves an obligation onto EVERY caller — and a road that never called the check inherits nothing

*(Core companion post-`0.8.3.33`-A item 1, 2026-11-12. go's instance: arch `-11-e` §2.)*

**Symptom.** A capability is admitted on one road and refused on another: a continuation installs
and dies on its first advance; a pre-flight says yes and the far side says no.

**Mechanism.** C-10 refused every presented `minted_under` link in
`verify_capability_chain_structure`, so every caller got the refusal for free. The companion
relaxes it: a third-party mint is ADMITTED at its granter on the condition that its `minted_under`
chain is then judged for validity and revocation, which the structure check cannot do (it is
step 4, after scope). That judgement is now the CALLER's. go's continuation install took the
relaxation without the obligation. **Ours had a worse shape: our install never ran the chain step
at all** — `check_creator_authority` only, no validity, no revocation — so it already admitted an
expired or revoked `dispatch_capability` that every advance refuses. The `minted_under` half is
built at install (`ContinuationHandler::minted_under_refusal`); **the general gap is not**, and is
reported rather than widened unasked.

**The rule.** Every caller of the chain step judges the targets: the dispatcher through
`PendingChecks` (`with_held_lookup`), a standing capability through `minted_under_standing`,
install through the same. A caller with no store arms no held lookup and refuses every
`minted_under` link, the pre-companion verdict (the outbound pre-flight, which is advisory).

⛔ **But a caller judges only what IT will be presented.** The first install build judged every
`dispatch_capability`, and go's `c3_inscope_lands` went red: a cross-peer continuation carries a
B-rooted chain whose B-minted link has a `minted_under` only B holds, and *"a third-party mint is
judged only at its granter"*. Install now judges a chain ROOTED HERE and leaves the rest to its
target. **Wire it into every road, then ask of each road whose frame the capability is used in** —
an in-process row built on local roots cannot see the second question; only the multi-peer pass
did.

**Enforcement.** `an_install_under_a_mint_whose_minted_under_is_revoked_is_refused_at_install`
and `an_install_whose_chain_is_rooted_at_another_peer_leaves_minted_under_to_its_granter`
(continuation), go's `convergence.c3_*` (pass 7), the K rows in `core/protocol/tests/companion_a_third_party_mint_is_judged_at_its_granter.rs`,
and `minted_under_standing`'s doc, which names the roads. **Grep before adding a road that accepts
a capability:** `verify_capability_chain` or `collect_authority_chain` with no
`minted_under_standing` beside it.

## ⛔ "Under `public/`" has one statement: where it is bound, then its target's tier, then its `mode`

*(Repair set §7.7 step 4a, cut E, 2026-11-09. An instance of the ratified* one rule, every
statement*.)* Step 4a (§9.2 in the verdict, so every chain link gets it) asked only *"is this
statement bound at the public cert path"*, while `lifecycle::bound_public`, which `handle_bearing`
reads, already placed a cert bound nowhere by its `mode`, as go's `underPublic` does. A confined
`mode: public` link held but bound nowhere, the shape of a link carried in `included`, therefore
authorized the cert below it here and was refused at go. **One statement now:**
`lifecycle::under_public`. **Enforcement:**
`r77_step_4a_a_confined_link_bound_nowhere_is_placed_by_its_mode`, red with the path-only check
restored. **Grep before adding a tier test:** `path_public_cert(` compared against a
`location_index.get` outside `lifecycle.rs`.

## ⛔ "Who holds a function under Q now" is the heads of Q's rotation roads — and an ending names every key on the road

*(2026-11-10, IDENTITY repair set §7.12, cut G.)* A handoff's `attesting` is the OLD key (§4.3), so
every reader that looked up `attesting == Q` never saw one. Here that was four statements of one
question: `configure`'s phase 2, the arrival / local-create mint, `walk_cert_chain_to_current_controller`
(the `identity-resolved` resolver) and item 58's `own_quorum_certified`. After a graceful roll the
new key had no cap, was not the resolved controller and was not anchored, while the old key kept all
three. Every row was green, because no row handed off and then asked.

**One statement now:** `crate::holders` (`rotation_roads`, `controller_holders`). Roots are Q's
certs and recoveries, next steps are handoffs found by `find_attestations_by(S.attested)`, and the
**heads** hold the function. Two readers differ in what they count, and the difference is named at
each site:
- `binding_controller_not_live` reads heads **and links**, because certs the old key signed still
  verify.
- Item 58 counts links, uses default liveness and asks no `is_ended`, because asking it would loop.

**The cascade half has the same shape.** A recovery, retirement or revocation marked
`target.attested` alone, so a key handed off from the ended cert kept its cap. `end_holders_of`
now marks `descendant_keys(target)`, spares a current holder, and runs only where the target's road
is rooted at the anchor.

**Enforcement:**
- `holder_lookup_sites` walks `src/` and fails on any `find_attestations_by(` not named with its
  subject.
- Thirteen `r712_*` rows, each driven red by a mutation that restores the old lookup or the old
  cascade.

⚠ **Two guards no row witnesses:** the anchor condition on the retirement cascade, and the handoff
arm's `is_counted`. In each case the spare-current-holders rule or item 58's phase-1 refusal answers
first.

## ⛔ An issuance record names a TOKEN, not an installation — and "never presented" is a claim about every road

*(2026-11-17, -K DRAFT 1, candidate: bit us once.)* -K's record is bound at
`system/capability/issued/{hex(h)}`, keyed by the root's content hash. **Two mints with equal fields
in one millisecond are one entity, so they share one record**, and every empty-scope handler grant
from one boot is exactly that. When the SDK closed a handler it dropped the shared record, and the
bootstrap handlers' grants were refused in effect. A flaky row found it
(`a_dropped_subscription_leaves_no_binding_behind`: the tree held one binding FEWER after the drop,
and only when the subscription's grant landed in the bootstrap's millisecond).

- **Drop a record only once no other path still binds the token.** `RegisteredHandler::close`
  lists `system/capability/grants/` first. ROLE and IDENTITY step `created_at` until the bytes are
  unique, which is the other way out (*"a millisecond does not make a mint unique"*, above).
- ⛔ **Never drop a record as part of a revocation** — DRAFT 2 deleted revoke's optional unbind; a
  revocation is a marker. (The code no longer depends on it: see the DRAFT 2 pin below.)

**DRAFT 2 pinned the code; DRAFT 3 deleted the pin and moved the step** (2026-11-19, then
2026-11-21). DRAFT 2 read the record inside the chain step and answered `capability_revoked` over a
missing record when a link was marked. That pin reached one later answer and not the others:
keystone's F277 (an expired chain whose root's record was dropped answered `capability_denied`) and
F278 (an out-of-scope revoked root answered `capability_revoked` once its record was dropped — a code
that moved with state the caller cannot see). **DRAFT 3: the record is its own step in §6.5's order,
immediately after revocation of every link.** Shape here: `Issuance::{Records, TheFramePeers}` is a
mode; the chain step returns an `IssuanceStep` (`#[must_use]`) naming the root and reads nothing;
`PendingChecks::discharge` returns it after validity and revocation; `discharge_record(&view)`
reads it through `RevocationView::holds_issuance_record`.

- ⛔ **The record step runs in its OWN read-ahead, after the revocation read-ahead answered**
  (Amendment 5: *"a step never reached reads nothing"*). Folded into the revocation pass, the record
  read is fetched in the same batch as the markers, so a failing record read answers `500` to a
  request a marker refuses. ⚠ **An in-memory index hides this**: it answers `locate` at once, the
  marker is in hand first, and the mutation that folds the passes stays GREEN. The row needs
  `UnreadableUnder::set_lookups_wait(true)` (`a_revoked_token_whose_record_cannot_be_read_answers_revoked`).
- **Every road that verifies a chain rooted here owes the step**: the wire dispatcher and the
  standing-principal road (`standing_principal_verifies`); the presented-authority arm owes none.
  Gate: `issuance_record_sites.rs` pins the `discharge_record(` sites as a closed set.
- **The nonce (Amendments 2–4)** is what makes "a root minted after a start differs from every root
  minted before" true on any clock: every runtime mint, root or link, draws `Nonce::fresh()`; the
  handshake loop redraws it. Configured authority re-issued at every start omits it (and a revoked
  one stays revoked while its marker is kept). Gate: `mint_site_authority.rs`'s per-construction
  `every_runtime_mint_draws_a_nonce_and_the_exemptions_are_named`.

`§3.2's sweep` drops records of roots `Expired` under §5.5's predicate
(`sweep_expired_issuance_records_async`, started from `start_engines`), and owes the discard record
`R` nothing: a record is positive, dropping one narrows.

**The second half is the subject rule, and a relay got our tree wrong.** go's relay read *"no road
where rust presents a handler grant"*. NETWORK's standing continuations carry the handler grant as
`dispatch_capability`, and an advance spends it as a standing principal, so the `a12_*` reconnect
rows went red until `create_handler_grant` recorded. **Pick the roots by "would this peer honor it if
presented", and find the presentation roads by grepping the CONSUMERS (`opts.capability`,
`dispatch_capability`), never the mint sites.**

**Enforcement:** `issuance_record_sites.rs` (a closed per-file set of `record_issuance(` sites;
`Issuance::TheFramePeers` has one production use; the `discharge_record(` sites are closed),
`k_issuance_records.rs` (restart, dropped record, no un-revoke, a failed write delivers nothing, a
marked root with its record dropped answers `capability_revoked`, **F277 and F278 over the wire**,
the boot sweep), `class3_*`'s standing-principal order row, `a_verify_walk_that_cannot_read_refuses.rs`
(the record step's own `500`, and revoked-and-unreadable answers revoked), and `core/tree`'s
`a_listing_whose_read_fails_partway_is_a_storage_error_not_a_shorter_listing` (§11.1). All
mutation-checked red.
⚠ **What no gate sees:** a NEW mint site that records nothing. `mint_site_authority.rs` lists every
`CapabilityToken {` construction, so a presentable root added there owes a `SITES` line in the
record gate in the same edit.

## ⛔ A store failure is not an absence — and a marker that did not land means the unbind does not happen

**Mechanism.** ROLE's revocation roads read a body with `get` and treated `None` as *"not a token"*, *"not an
exclusion"* or *"a garbage link"*. They also ignored `write_revocation_marker`'s `false`. On a store that keeps
bodies over 64 KiB off the heap, or one that fails a read, that `None` is **held and unreadable**. So:
- a large exclusion swept nothing, and the hook reported `Ok`;
- an unreadable token was unbound with no marker. S-7 says an unbind revokes nothing, so the token stayed live;
- unassign unbound a link it could not read, which was the only road to its token.

**The rule.** Ask a type question with `header`, never `get`. A held hash whose header does not answer is a store
failure. **Unbind only after the marker landed**: a bound unrevoked token is one the next sweep finds, while an
unbound one is lost. A store failure in a sync hook is an **errored** halt (`is_error: true`, `500
storage_error`), and `build_partial_result` names errored consumers in `consumers_halted` too (§2.7A has one list).

**Enforcement.** `hook.rs` rows `a_large_exclusion_still_sweeps_and_marks` and
`a_refused_marker_halts_with_storage_error_and_leaves_the_token_bound` (`ColdBodiesStore`, red under mutation);
`core/tree` `a_consumer_that_errored_after_the_commit_is_a_207_naming_it`. Grep before touching a revocation road:
`write_revocation_marker` whose result is unused (`#[must_use]` on ROLE's two wrappers). **Provenance:** K-46,
2026-11-17 (browser-rust `-17-d`, arch `-17-f` §3). Five sites, where one had been reported.

## ⛔ A hash the caller names is authority to nothing — admit the LEAF from the grant before anything is read

**Mechanism.** `system/content:get` checked only the namespace path (the dispatcher's §5.2 gate), then served
whatever `content_store` held. Any caller with `get` on any namespace received any H the peer held for anyone,
including an H bound nowhere in that namespace (go's hole row `content_get_namespace`), and an H whose leaf
`{ns}/{hex(H)}` its own grant excluded. Every content row was green: each one seeded with `store.put` and no binding,
so **the fixtures encoded *held = served*, which is the defect** (core `-L` L3).

**The rule** (core `-L` L1–L3 and Amendments 4–5; A-67 DRAFT 3 §3; arch `ROUTING-2026-11-21-l` §1). Each requested
H goes through `SystemContentHandler::admit_leaf` (since 2026-11-22 a call to the shared
`entity_content::admit_content_leaf`, which LOCAL-FILES also calls), in this order:
1. **Row 1, from the grant alone, before the index or the store is read.** `ctx.check_caller_path("get", leaf,
   "system/content", ..)`. The frame is the content handler's own (Amendment 5 item 3), so the ceiling is its
   `max_scope`, which already covers `system/content get` on `/*/*`. A refusal goes to `missing` and is **never
   offered to the miss-hook**.
2. **The namespace binds it:** `pipeline.lookup(leaf) == Some(H)`. If it does not, the store is never read and H is
   answered as an unheld one.
3. **A failed `lookup` is `500 storage_error`**, never `missing` (A-17f-3).

No principal is §6.8 row 2 and a peer-root dispatch is row 3. `-L` judges neither, so neither runs the leaf check.
Both still need the binding, because that is the namespace topology and not the caller rule. **The order is
deliberate and differs from go's.** go checks the binding first and sends every unbound hash to the chain, so the
chain's traffic shows whether an excluded leaf is bound (`A-L21-1`). `namespace_leaf` is the single spelling of the
leaf, shared by `ingest`'s binding and `get`'s check. A second spelling would make every honest ingest `missing`.

**Two fixture traps, both of which make the row vacuous rather than red:**
- **A zero-calls row on the miss-hook needs a live `execute_fn`.** `try_substitute_resolve` returns `None` before it
  calls the resolver when the context has none, so "never called" holds under every implementation. Pair it with a
  control that IS called.
- **"Byte-identical to not held" needs the right baseline.** Use a caller *permitted* on the namespace asking a peer
  that never held H. The same refused caller against an empty peer is identical under the defect too.

**Enforcement.** `extensions/content/tests/a_caller_names_a_hash.rs`: five rows, each mutation-checked red (leaf
check deleted → rows 1 and 2; refused folded into unbound → row 2; header read without the binding → row 4; lookup
error as unbound → the storage-error row). `handler_integration.rs`'s four `get` rows were **re-taken, not ported**.
They now seed stored-and-bound, as `ingest` does. ⚠ **What no gate sees:** a new handler that dereferences a
caller-named hash (`content_store.get`/`load`/`header` on a hash from params). About 30 such sites are listed in A-67
§1–§4. CONTENT's §4.3 inline chunks do not apply here, because our `get` serves only the requested hashes and never
expands a blob. ⚠ **No peer binary installs a `MissResolver`** (`with_miss_resolver` has no caller outside tests), so
the chain rows measure the seam, not production traffic. **Provenance:** 2026-11-21, `-L` / A-67 CONTENT first pass.

## ⛔ A hash the request names admits nothing, so a trie walk under a principal reads what the operation ADMITS and never the store (core -L, TREE half, 2026-11-21)

**Mechanism.** `diff`, `merge` and `extract` reached an entity by a hash the caller named, then read it out of the
content store: `load_snapshot` (store first) and `collect_all_bindings_async(store, root)`. The store holds entities
for every principal and dedups across them, so *held* became a read grant. A caller that knew a root could rebuild
`{root}` and list a private subtree through `diff` (`tree_diff_leaked_root`), and a trie naming H(X) bound X where
the caller could read it (`tree_merge_unsupplied_leaf`).

**The rule as built (`core/tree/src/lib.rs`).**
- **Who it judges:** `admission_applies`, which is §6.8 row 1 only (`!peer_root && principal_capability.is_some()`).
  Rows 2 and 3 are the peer's own act and read the store, as -L §3 says.
- **The reader IS the admission.** Under a principal, a walk reads through a closure over `supplied_in(...)` (the
  request's `included`, the envelope's `included`, each re-hashed) plus the `Anchor`'s nodes. A node held for someone
  else and a node not held therefore miss at the same step, through one code path. That is L2 by construction, and
  the answer is `502 incomplete_walk`.
- **The anchor is a trie built in memory over what the caller may `get`** (`load_anchor`), never the tracked root.
  It persists nothing. A snapshot not supplied is admitted only when its hash equals the anchor's snapshot hash.
  An earlier state of the prefix is `404 snapshot_not_found`, the same as a snapshot not held.
- **A leaf** (merge) is admitted when supplied, already bound at its target, or bound at `source_prefix` + rel
  with `get` there. Otherwise the answer is `403 capability_denied`, decided before any write and without
  consulting the store.

**Not built here, and owed:** §13.1's staging (a refused or `dry_run` merge still stores the envelope it carried).
The revision half switched `fetch-diff` to `collect_trie_entities_except_complete_*` (next entry).

## ⛔ A version the caller names is admitted only from the named prefix's history (core -L, REVISION half, 2026-11-21)

**Mechanism.** Every REVISION version row took a hash and read it from the store: `checkout`/`merge`/`cherry-pick`/
`revert` bound its trie (checked only by `put` on the paths), `branch`/`tag` pointed at it unchecked (held or
not), `diff` decoded `prefix` and ignored it, `log` walked from any `start_at`, `find-ancestor` took no prefix and
answered `200` null, `fetch-entities` served any trie root reachable from the head and every leaf in it,
`fetch`/`fetch-diff`/`log` served a history to a caller with no `get` on the prefix, and `resolve` bound any held
hash. `config`/`merge-config` with no principal answered `200` and wrote; `checkout` and the three-way merge,
`cherry-pick` and `revert` bound the head BEFORE the §9.5 check that then refused.

**The rule as built (`extensions/revision/src/admit.rs`, one function per question).**
- **Who is judged:** `admit::reader` — `Owner` (peer-root, not judged, reads what it holds), `Principal` (row 1,
  judged), `Nobody` (no principal, not peer-root: reads nothing, writes nothing — `-C` Am. 1, H-13). ⚠ Unlike
  `core/tree`, row 2 is NOT read-the-store here (`A-LR-2`): REVISION's own grant has no tree `get`, and letting it
  read would make `pull` a confused deputy.
- **`admit_version`** is the one admission: supplied (what a `pull` received, re-hashed) → admitted; owner → held
  and a `system/revision/entry`; principal → `history_readable` (`get` of the prefix ITSELF, Am. 5 item 2) and
  reachable by parent links from head/`branches/*`/`tags/*`, bounded (`ADMIT_WALK_LIMIT`). ⚠ **`remotes/*` is not
  an anchor** (`A-LR-1`). Not admitted → `404 version_not_found` with one message per row, so held-not-admitted and
  not-held are the same bytes.
- **Not-held codes, one per object:** version `version_not_found`, snapshot `snapshot_not_found` (was `400`; and
  `no_head` is gone at `fetch-entities`), base `base_not_found` (**`base_not_a_version` retired**), names keep
  `branch_not_found` (checkout by branch was `400`). `find-ancestor` requires `prefix` and answers null only for
  two admitted versions.
- **Servability (`servable`)**: a node is served only if every binding beneath it is readable, a leaf only at a
  path the caller may `get`; the rest is answered as not held — `missing` at `fetch-entities`, absent from
  `fetch`'s `included`, joined to `skip` at `fetch-diff`, whose refusing collector then makes a readable leaf not
  held `502 incomplete_walk` (declared by its bucket node). Withheld-and-held = not-held (L2).
- **`pull`** records what it RECEIVED, requests any node or leaf that is not received or locally readable (*held*
  admits nothing — Am. 3 item 2), admits the trie of every version the merge will make reachable (Am. 5 item 1),
  answers `502 remote_fetch_failed` when the remote will not complete one, and passes the received set to `merge`
  as supplied. A supplied version not in the history must have its whole trie received or locally readable.
- **H-13** (`refuse_no_principal`) is the first step of every writing operation (12, go's list).

**Fixture trap, and it bit five rows.** A row that commits `v2` and then `li.set(head, v1)` has ORPHANED `v2`: no
reference reaches it, so no principal may name it (-L Am. 3 item 4). Keep the side under a branch first (go's
validator does). Rows driven as `make_ctx` (no principal, not peer-root) now hit H-13 at every write; the mechanics
rows were re-taken as `owner_ctx`, and the §9.5 put-denial rows gained a caller that may READ the history
(`put_denied_cap`) — without it they refuse one step earlier and measure the wrong step.

**Enforcement.** `extensions/revision/src/lib.rs` `tests::l_admission`, 10 rows, each red with its fix mutated
(2026-11-21, every mutation text found once): principal read as owner → all nine version rows red (each names
itself); `history_readable = true`; `admit_snapshot_root = true`; `servable = everything`; withheld not joined to
`skip`; omitting collector back; H-13 off (commit, config, merge-config, branch, tag, resolve, push written; pull
dialled); `admit_resolved` = `has`; pull's admitted = `true`; checkout's and cherry-pick's pre-authorize removed
(head moved); find-ancestor's admission removed. Grep before adding a REVISION read of a caller-named hash:
`content_store.load(` on a hash from params in a `handle_*` that does not go through `admit_version`. **Still owed:**
`A-LR-3` (pull presents the session credential, not the principal's), `A-LR-5` (`diff` per path; `status`/`list`).

**Enforcement:** `core/tree`'s `tests::l_admission` (8 rows, each mutation-checked). Grep before adding a TREE read
of a caller-named hash: `content_store.load(` / `load_snapshot(` in an arm where `admission_applies(ctx)` is true.

## ⛔ A closure the request names, and a capability it names, admit nothing by being held (core -L, COMPUTE and CONTINUATION, 2026-11-21)

**Mechanism, COMPUTE.** `load_scope` resolved every `kind:"entity"` binding (and the environment itself)
envelope-then-store, on N4's *"the closure was authorized at creation"*. A request carrying its own closure — env
binding `s` → H(X), body `lookup/scope("s")` — got X back, which the same caller is refused by `lookup/hash`. An
unheld environment loaded as an EMPTY scope and the body ran.
**Mechanism, CONTINUATION.** `install` never resolved the `dispatch_capability` itself: the chain walk read it from
`included` or the store. A writer in the chain of a capability held here armed a continuation under it (`200`); a
writer not in it got `403 embedded_cap_unauthorized` where an unheld hash got `404 chain_unreachable` — the code told
the caller what the store held. `dispatch_capability_not_found`, CONTINUATION §3.2 step 4's own code, was never
emitted.

**The rule as built.**
- `EvalContext::created_scopes` (crate-private) records what `capture_scope` made; N4 holds for those only, within
  one evaluation (each read-ahead pass is its own). Any other environment and its bindings go through
  `scope::admit_scope_entity`: *supplied* (`included`, key == computed hash) or `resolve` with no `included`. Not
  admitted and not held answer the same `scope_unreachable`, including the environment (§14.1 replaces `not_found`).
- `handle_install` admits the leaf from `included` only (key == computed hash), before the author check and the
  walk; otherwise `404 dispatch_capability_not_found`, nothing bound.
- ⚠ **Moving admission to the request moves the work to every caller that sends a hash.** The SDK's
  `ContinuationOps::install` and `follow` named the owner capability by hash and carried nothing — three SDK rows went
  red. They carry now (`PeerContext::execute_carrying`). That is A-67 §14.2's search, done once: grep every builder of
  a hash-naming request for a matching `included` push.

**Enforcement.** `extensions/compute/src/eval/tests.rs` (6 rows from `a_request_named_closure_does_not_read_a_held_binding`)
plus the `eval` road row `eval_of_a_request_named_closure_admits_a_binding_by_supplied_never_by_held`;
`extensions/continuation/src/lib.rs` `install_refuses_a_dispatch_capability_held_but_not_carried`,
`a_dispatch_capability_held_but_not_carried_answers_as_not_held`,
`a_carried_dispatch_capability_is_keyed_by_the_hash_the_peer_computes`. Each mutation-checked red, text found once
(`created = true`; hash check dropped; env back to `Ok(Scope::new())`; capture not recorded; install check
`false &&`). **Not built (residue, A-67 §13.2):** the install walk's parent links fall back to the store; `advance`
wields what the entry names. `A-LN-1`. Tier 1 is built (next entry).

## ⛔ Being a compute type admits nothing: Tier 1 is supplied, created, sealed or bound-readable (A-67 Am. 3 §15.4, 2026-11-22)

**Mechanism.** `validate_compute_resolvable` returned any held entity whose type was a compute type, for any
caller naming its hash. `compute/literal` carries arbitrary data and `compute/result` another principal's result,
so `lookup/hash(H)` (or H as any operand) was a by-hash read of every compute-typed entity the peer holds.
**The rule as built.** `resolve::resolve` admits `included` only under the computed hash, then the encountered set
(what this evaluation made or read through an admitted `lookup/tree`), and reads the store **only** for a sealed
hash or one `EvalContext::held_admitted` admits: `peer_own_act` (set only by `eval` from `ctx.peer_root`), a
captured scope, or `bound_readable`. That one lists the index once per pass (`EvalContext::listing`, the road's
`ReadAhead::list("/")`, so a listing that fails is `500`) and asks `may_get` of each path binding the hash.
`may_get` is also `lookup/tree`'s check: one statement of the rule. Entity-native dispatch is never own act
(G-22a-5), and reactive runs under the installation grant.
**The fixtures were the defect again.** 15 compute rows put a program in the store, bound only its root, and
leaned on held = read. They were re-taken with `bind_program`/`bind_held_program` (`lib.rs` tests), or by
supplying the program where the row has no capability. `EvalContext::for_rows` marks a row as own act, the meaning
it was written under. A new row about Tier 1 must turn that off or drive a real road.
**Enforcement.** `lib.rs` `entity_native_tests::tier1_*` (5) and `a_handler_grant_must_cover_its_program`;
`engine.rs` `a_reevaluation_reads_its_program_only_where_the_installation_grant_may`. Each was red under its
mutation, with the text found once: admission off (5 red), `may_get` ignored (3), own act ignored (1), included key
unchecked (1), entity-native as own act (1), no listing on the reactive road (1) and on `eval` (1).
⚠ **Not seen by any gate:** a NEW road that builds an `EvalContext` without `with_listing`. It fails closed
(not_found), so it shows up as a consumer breaking rather than as a hole. **Cost:** `bound_readable` lists the
whole index once per pass when a held node is not otherwise admitted, because there is no reverse index
(go has `PathsBinding`). **Residue:** install's audit walk (`audit_subgraph_with`) still reads held nodes by hash to
audit them, and its 403 message names a path it found inside one.

## ⛔ A content hash another handler names is admitted by CONTENT's predicate, under CONTENT's ceiling (core -L, LOCAL-FILES content mode, 2026-11-22)

**Mechanism.** DOMAIN-LOCAL-FILES §4.3 content mode resolved `content: H` with `cs.has` + reassembly from the store,
so a caller holding `write` on a root copied any blob this peer held into a file it could read (A-67 §15.5, arch
`ROUTING-2026-11-22-a-…` R-21d-2). Every content-mode row in `handler_ops.rs` seeded the blob with
`create_blob_fastcdc` and no binding: **the fixtures encoded *held = written***, as CONTENT's did before its pass.

**The rule as built.** `operations.rs::admit_content_blob`, called in `handle_write` before the K-59 preload: the
blob and EACH listed chunk admit when supplied (`HandlerContext::supplied`) or `entity_content::admit_content_leaf`
says `Bound` in `/{peer}/system/content` (go's G-22a-4: the namespace LOCAL-FILES' own grant names). Else `404
content_not_found`; a supplied wrong-type blob or chunk `400 invalid_params`; supplied entities stored only after
every hash admits (go `ca7d40b5`'s finding). `admit_content_leaf` is now the ONE statement of the content leaf rule;
CONTENT's `admit_leaf` is a call to it.

⛔ **The trap, measured: the ceiling is the OWNING handler's, and the asking handler's ceiling refuses everyone.**
`ctx.check_caller_path` intersects with `ctx.serve_bound` — LOCAL-FILES' own grant, whose content entry names
`system/content` exactly and no leaf. Under it arm (b) admits no live caller and the fix silently becomes
*supplied only*; every refusal row stays green. Hence `HandlerContext::check_caller_path_under(.., ceiling)` and
`entity_content::content_serve_bound()`. Mutation `Some(&ceiling)` → `ctx.serve_bound` reddens exactly the
bound-and-readable row. **Grep before asking a read another handler owns: `check_caller_path(` with a frame
literal that is not the running handler's pattern.**

⚠ **Divergence from go, row 2:** a dispatch with no principal and not peer-root admits a bound blob here (the
content predicate's row 2 is unjudged, as CONTENT's `get` is); go's `principalMayGet` reads nothing there (`-C`
Am. 1). No inbound wire road reaches row 2.

**Enforcement.** `extensions/local-files/tests/a_write_names_a_hash.rs`, 6 rows under a least grant, each asserting
the disk and the store, mutation-checked 2026-11-22 (text found once each): admission call off → 5 red; supplied arm
off → supplied + wrong-type red; bound arm off → bound row red; ceiling swapped → bound row red;
`check_caller_path_under` in `admit_content_leaf` off → both exclusion rows red (and CONTENT's two); chunk loop off →
3 red; chunk type check off → `200` with a garbage file; blob type check (both halves) off → `404`.
`handler_ops.rs`' dedup and streaming rows were re-taken to carry the blob, K-59's to ingest it first (with a `200`
control). ~~**Not built (residue):** the reverse write~~ — **it was a hole, and our §3.3 classing it *after* read
arch's §15.7 table correctly while the table was wrong**: built 2026-11-23, next entry.
**QUERY §4.1 (checked, nothing owed):** every candidate comes from an index row keyed by a binding path
(`indexing::maintain` from the hook's `event.path` and `rebuild`'s `scan_all`), and `path_is_storable` refuses
`""` at every backend, so `filter_by_capability`'s pathless `content_store` arm is unreachable. **If an indexer
ever adds a store-only row, that arm becomes a by-hash read: delete it in the same edit.**

## ⛔ A consumer that runs AFTER the request judges the WRITER, resolved when the write was made (binding-admission Amendment 4 §16.1, 2026-11-23)

**Mechanism.** DOMAIN-LOCAL-FILES §5.2–§5.3: a `system/tree:put` of a `local/files/file` under a mapped prefix made
`reverse_write_file` `load` `data.content` and write it to disk, so a `put` grant there was a read of the whole
store: §15.5's hole by another road (arch A-23a-4; go `312266df`). **The rule is the content-mode `write`'s (entry
above), for the principal whose write placed the binding.** But the consumer runs off the Phase-2 broadcast after
the request returned, and the event carried only capability HASHES. **A carried capability and a carried supply
are persisted nowhere** (*carrying persists nothing*), so nothing can be re-resolved later.

**Built.** `TreeHandler::build_execution_context` puts `entity_handler::WriterSnapshot::of(ctx)` (principal,
granter frame RESOLVED NOW, `peer_root`, `included`) on `ExecutionContext::writer`. It is an opaque
`entity_store::WriterAuthority`, because the store sits below `entity-capability`. `Attribution::to_consumer`
**takes it for every Phase-1 consumer**, so a hook's own write carries none. The reverse write calls
`admit_content_blob(Admitted::Writer(..))`: ONE body for both roads. Its leaf check is
`admit_content_leaf_for_writer`, which shares `admit_leaf` with `admit_content_leaf`. Row 1 shares `row1_check`,
and supply shares `supplied_in`. **No writer → nothing written.** A writer with no principal that is not the
peer admits nothing bound. That is narrower than §16.4's own-grant reading, which arch puts after the tag. A REVISION
write sets `writer: None`. Gate `extensions/local-files/tests/a_tree_write_names_a_hash.rs`, 7 rows on the real
road (`tree:put` → pipeline → broadcast → consumer). ⭐ **A refusal is an ABSENCE on disk, so every refusal row
ends with a BARRIER**: a supplied write to a fresh path that the one consumer loop handles after it. Mutations, each
text found once: not-admitted return dropped → 4 red. No-writer skip → 2. Writer leaf check off → 2. Supply
unfiltered → mis-key row. Supply `None` → all 7. Chunk bound check deleted → chunk row only. Consumer keeps the writer
→ hook row. Tree sets no writer → all 7. ⚠ **The first mis-key row refused under EITHER rule** (a chunk filed
under the blob's key is wrong-type anyway). The attack that needs the filter is a FORGED blob under the real key:
it persists under its own hash, and the reassembly then reads the REAL held blob.

**Not built:** §16.1's own-record arm (copying a file within a root needs the blob supplied or bound); the v1.6
remote fetch.

## ⛔ A stored record a `put` can write is not authority — the boot road re-decides it, and the fixtures were the attack

**Mechanism.** `Engine::load_async` armed every `system/subscription/*` record that decoded. A caller allowed only
`tree:put` there wrote the same bytes `subscribe` writes (SUBSCRIPTION §1.1 says a direct put *"bypasses the
subscribe operation's validation"*), so after a restart it had a change feed of the whole peer, payload included.
Every check `subscribe` makes ran on the live road only; the boot road read the record as if `subscribe` had.

**The rule.** A record re-armed at start is re-decided from durable authority it NAMES (A-67 DRAFT 3 Amendment 2
§14.1): the capability (`subscriber_capability`) held, decoding, verifying in this peer's frame
(`entity_protocol::stored_capability_verifies`, the ONE verifier for a stored capability, which the continuation
standing-principal road also calls), granted to the record's subject, granting the operation over the record's
pattern; the pattern absolute; the record naming its own slot; anything the record opts into (`include_payload`)
re-derived and the narrower armed. A refusal skips that record and logs its path. Only a failed READ refuses the boot.

⚠ **Three fixtures planted the capability-less record and asserted it re-armed** — `restart.rs`, the engine's
unreadable-load control, and the SDK sweep row's "foreign" subscription. Each encoded the defect as the expected
behaviour, and each went red with the fix. Re-take them with real authority (a capability this peer signs, records and
keeps). Do not delete the assertion. **A row that plants by `store.put` + `index.set` and expects the engine to honour
it is a row asserting the plant works.**

**Enforcement.** `extensions/subscription/src/tests/reload.rs`: one row per check, each red with only that check deleted
(mutation run 2026-11-21), plus a control written by `subscribe`; `core/peer/tests/restart.rs` (real boot road,
`--features sqlite`). Grep before adding a boot-time loader: `scan_all(` over a prefix a caller can `put` under, followed
by a register with no capability read. **Provenance:** 2026-11-21, arch `ROUTING-2026-11-21-r` §4 (go `-21-a`
G-21a-2), go S-3 and its bare-`*` load row.

⚠ **`stored_capability_verifies` needs the granter's AND the leaf grantee's identities in `included`.** The chain
verifier resolves grantees from the bundle it is handed, not the store, so a call with an empty map answers
`capability_denied` for an honest, live capability — measured 2026-11-28, when the first cut of §13.1's delivery
liveness passed `HashMap::new()` and every live subscriber stopped being delivered (nine rows red). Call it through
`Engine::stored_verifies`, the one call the load re-arm and delivery liveness share; a third caller passes both
identities. **Delivery liveness** (A-67 DRAFT 3 Amendment 1 §13.1, arch `-28-i` A-28i-1) runs in
`Engine::live_at_delivery` before every `deliver_fn`; rows `extensions/subscription/src/tests/delivery_liveness.rs`;
go's cross-peer row `subscription_delivery_stops_when_the_subscriber_capability_is_revoked` (red before 2026-11-28's fix, green after).

## ⛔ A hash is a read, and so is a path: a subscriber without `get` is told THAT, never WHAT or WHERE (G-20d-3)

**Mechanism.** A subscriber holding `subscribe` and no tree `get` over its pattern was delivered, for every write
under it, `uri`, `hash` and `previous_hash`. SUBSCRIPTION §2.3 called that the *lean* shape and treated it as
harmless. A hash names content, so it confirms a guess, and a path under a content namespace or a signature slot
ends in a hash. go's hole row `subscribe_lean_without_get` read OPEN at `da97173`.

**The rule** (A-67 DRAFT 3 Amendment 2 §14.1, arch `-21-r` §2): two levels and no third. **`hashes`** applies when
the capability covers tree `get` over the whole pattern under the declared `max_scope`, and **`event`** otherwise:
`subscription_id` + `event`, with every other member absent. ⚠ **There is no `paths` level and no `list`
operation** (the tree handler has `get` and `put`, and a listing is a `get` whose entries carry hashes). Amendment
1 named one, go built it, and §14.1 withdrew it. The level is decided at `subscribe` from **the same read**
`include_payload` makes (`may_get`, asked once, two consumers), stored as `disclosure`, re-derived at load with
the narrower armed (`Disclosure::narrower`), and a record naming none arms nothing. A body is bundled only at
`hashes`. A planted `event` + `include_payload` record was the shape that would otherwise leak it.

⚠ **Every consumer of the notification had to learn that `uri` can be absent.** The SDK decoder required it
(`path?`) and would have silently DROPPED every `event` notification. That is the "a rule that stops carrying
something breaks every reader" shape again. `L1SubscriptionEvent.path` is `Option` now, and follow, the worker host
and Godot each state what they do without it.

**Enforcement.** `extensions/subscription/src/tests/reload.rs`: (a) `a_subscriber_without_get_is_delivered_the_event_only`
asserts the members AND that the changed hash and path are absent from the bytes; (b) `…_with_get_is_delivered_the_hashes`;
(c) `a_record_re_armed_without_get_coverage_narrows_to_event`, `a_record_stored_at_event_is_never_widened_at_load`
(also the body); `a_record_naming_no_disclosure_arms_nothing`. Each went red with its fix mutated (2026-11-21,
text found once each). Descriptor: `connect_types_match_3_8.rs`'s closed sets for `system/subscription` and
`system/subscription/notification` (`uri` optional). Cross-impl: go's hole register `subscribe_lean_without_get`
HOLDS. `A-S21-2` holds the no-principal and no-verdict choices.

## ⛔ An exemption from a read gate carries a premise about the RESPONSE, and the premise can be false at every seat (G-21b-9, G-22a-2)

**Mechanism.** A-67 §15.3 gates every REVISION operation that reads a history's references, and go's G-22a-2
exempted `branch`/`tag` `create` *"because it returns no hash and discloses nothing."* At both go and here,
`create` with no `from`/`version` points at the HEAD and returned it in `version`, so a caller with no `get` on the
prefix could read the head hash the `403` on `status` and `list` exists to withhold. The exemption was right and its
reason was false. Taking the reading as written would have shipped the hole beside its own fix.

**Same session, a prefix gate is not a per-path answer.** `diff` and `status` ran the history gate (or nothing) on
the prefix string and then returned every path beneath it, so an `exclude` under a readable prefix did nothing. This
is *"the authorizer evaluates the string, the handler acts on the set"* again. The fix is the one predicate
`PathReader::may_read` (`admit.rs`), which `fetch`, `fetch-diff`, `fetch-entities`, `diff` and `status` all ask.

**Enforcement.** For every operation a ruling exempts from a gate, decode its success RESULT under a caller the gate
would refuse and check that no gated value is in it. Rows (`extensions/revision`, `l_admission`):
`create_is_not_read_gated_and_discloses_no_head_to_a_non_reader`, `every_reference_reader_needs_get_on_the_prefix_itself`
(five gate sites, each mutation red at its own row only), `diff_answers_per_path_under_an_exclude`,
`status_answers_per_path_under_an_exclude`. ⚠ **Fixture trap:** a commit writes a deletion marker for an unbound
path, so a forward diff reports it as `changed`. Only the reverse diff produces `removed`. Drive both.

## ⛔ Removing a store arm breaks every SENDER that leaned on it, and every read of THIS peer's own facts (G7, 2026-11-30)

**Mechanism.** `-41-B` G7: a request's chain is what it carries. Taking the store out of
`check_creator_authority` and subscribe's provenance closed the probe (`403` against `404` told a writer whether
we held a chain under a hash it named). It broke two things go's rows could not see, because go's rows carry
everything:

1. **Our own senders.** The SDK's `follow` and `ContinuationOps::install` carried the leaf alone and leaned on the
   receiver's store, so every install with a delegated capability became `404 chain_unreachable`. `make test`
   saw it (two `follow` rows); the cohort A/B did not. Fixed at the sender: `execute_carrying` bundles each
   carried capability's chain from the sender's own store (`sdk::carried_chain`, §5.8).
2. **Reads of our OWN facts.** A deliver token's leaf grantee is this peer, and the chain step resolves its
   `system/peer`. `included`-only refused an honest subscriber that did not carry our identity. py had kept the
   read; we found it in py's packet, not in any row (`676aecd`).

**The test is the KEY, not the store.** A read keyed by a hash the CALLER chose is a probe and goes. A read keyed by
this peer's own hash, or by a path this peer constructs from facts it verified (markers, issuance records), says
nothing a caller can choose to learn, and stays.

**Enforcement.** Rows: `the SDK follow tests` (red before the bundling), `a_subscriber_need_not_carry_this_peers_own_identity`
(red with the own-identity read skipped), `an_uncarried_chain_link_at_install_is_unreachable_whatever_the_store_holds`
(held, held-unreadable, not held → one pair). **Grep before removing any store read:** every caller of the function
(is a SENDER leaning on it?), and every key the read takes (is it a caller's hash or ours?).

**The third sender, missed by the first sweep (2026-12-02, go `-02-a` §2 on `GUIDE-CAPABILITIES` §8.5).**
`ComputeOps::install` sent no `included` at all, and the compute responder walks each static literal
`compute/apply.capability`'s chain from `included` only — so every install of a subgraph naming one was `404
chain_unreachable` at our own responder for two days. The first sweep went by the capability **in params**
(`follow`, continuation's `dispatch_capability`); compute's sits **in the stored subgraph**, so a grep for
params-carried capabilities could not find it. **Ask of every sender: where does the responder find the capability
it walks — params, the subgraph, a stored record — and does the sender read the same place?** Fix: the SDK runs the
responder's own audit walk (`compute::static_literal_capabilities`, `audit_subgraph_with`) and carries through
`execute_carrying_found`. Row `compute::tests::install_carries_a_literal_capabilitys_chain`, red with exactly that
pair when the carry is emptied; it runs in the `make godot` lane, where `compute` is on.

## ⛔ A write scope commits what its body wrote even when the body returns `Err` — a multi-write step owes its own order and undo (R-29c-2, 2026-11-30)

**Mechanism.** `entity_store::scope::run` commits at the end whatever the future's output was. Its *"nothing
landed"* is about a refused COMMIT, not a failed body. The handshake mint wrote record → revoke the replaced token
→ slot, so a slot write that failed left the remote's live token revoked and the fresh record bound (arch `-29-h`:
*"revoke-then-fail does not conform"*). go and py had the same order. Now: record → slot → revoke LAST, with the
slot restored as read and the fresh record dropped on any failure (`mint_or_reuse_handshake_token`, `191d3ca`).

**Enforcement.** `a_mint_that_fails_leaves_the_state_before_it` (`a_token_a_new_mint_replaces_is_revoked.rs`): an
index that refuses one path's WRITE (its previous-binding `lookup`) while `probe` answers, so the mint's own reads
pass. Two arms, each red at the old order, **run separately**: a loop that stops at the first failing arm cannot
witness the second. **Before writing a step that makes more than one binding:** name the destructive write, put it
last, and give each earlier write an undo.

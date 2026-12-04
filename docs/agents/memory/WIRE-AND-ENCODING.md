# Wire shapes, byte fidelity, and error codes

> What may appear on the wire and what a peer must preserve: byte fidelity, closed grammars, the `(status, field, spelling)` of an error code, the sender half of a normative rule, and validators with no caller.

Working memory for `entity-core-rust`, indexed from
[`INDEX.md`](INDEX.md). Entries are **findable by symptom** — the bolded lead
sentence is the shape you arrive with. Each carries its mechanism, its
enforcement point, and its provenance (the promotion ladder needs the source
commit; that is provenance, not session narration).

**An entry that could become a check SHOULD become one — and is then deleted
from here.** Memory is where a finding waits while it is still only prose.

## ⛔ A decoder that REQUIRES a member no reader acts on breaks interop the day the member goes

**Mechanism.** `SignatureData::from_entity` refused a `system/signature` with no `algorithm`
(`DecodeError("missing algorithm")`), although no reader in this tree ever acted on the field —
the verifier is the signer's `key_type`. post-`0.8.3.30` C §2 item 7a removed the member, go
stopped authoring it, and **our previous commit could not authenticate to go's oracle at all**
(`authenticate 401`; 11 checks ran of 1,764). Same-side tests were green throughout: our encoder
still wrote the field our decoder demanded.

**The rule.** Required-on-decode is a claim the member is load-bearing. A member no reader acts
on is decoded tolerantly and, when a specification removes it, MUST-ignored (core §3's unknown-
member rule) — never demanded. The mirror of `AGENTS.md`'s *a REQUIRED member is a non-`Option`
field*: the type is the enforcement point in both directions.

**Enforcement.** `SignatureData` has no `algorithm` field, so the compiler found every author;
`security.signature_algorithm_is_ignored` (go) drives the receive half on the wire.
**Provenance.** post-`0.8.3.30` C build, 2026-10-29.

## A second decoder for a shape that already has one

- **An inline entity is decoded by `entity_wire::decode_entity` and by nothing else — a
  hand-rolled read of `params.data` reads one of its forms and misses the others.**
  *(Ratified: this is the second time — the first deleted
  `decode_entity_from_value`; 2026-10-07, in `revoke_request_token`.)* S-7 case (b) needs the
  `token` out of a `revoke`'s `params`, and the first implementation pulled `data` out as
  a `bstr` from a `ciborium::Value` map. `entity-core-go` sends the form `decode_entity`
  reads, so **three `security.revocation_by_granter_*` rows stayed `403 capability_denied`
  while the predicate, its thirteen tests and its dispatcher bypass were all correct and
  green.**

  ⚠ **`core/protocol` had already written this lesson in its own margin**, two hundred
  lines from the new defect: when `decode_entity_from_value` was deleted for being a
  second decoder it left *"a helper that exists is a helper the next
  decode-an-inline-entity site will reach for."* That next site reached for a hand-rolled
  read instead. Enforcement: `grep -rn 'cbor_map_field_raw(.*"params"' --include=*.rs` —
  every hit must be followed by `decode_entity`, never by a `Value` walk into `data`.

- **A fixture that hand-builds a wire shape agrees with an implementation that hand-reads
  it, and both can be wrong.** *(Same day.)* `revocation_case_b.rs` built `params` as
  `{type, data, content_hash}` exactly as the implementation read it, and thirteen rows
  passed over a predicate that never fired on a real wire. Enforcement: **a fixture goes
  through the ENCODER (`entity_wire::encode_entity`, `cbor_map_set_raw`) and the
  implementation through the DECODER.** Any other arrangement makes the test evidence
  about itself.

## One representation carrying two meanings

- **One representation carrying two meanings is the bug — split it so the distinction
  cannot be a mistake.** *(Ratified: bit us twice, in two representations.)* The first was a
  type (`7c21d04`, below). The second was a **field name**: `since` meant an *exclusive
  watermark walking newer* on `fetch` and an *inclusive cursor walking older* on `log`, so
  the same argument returned **disjoint** sets from the two operations with no error
  anywhere — and in our tree the collision was literally one function, `decode_log_params`,
  serving both handlers, with the SDK's `build_log_params` serving both encoders. **When two
  operations share a decoder, they share a vocabulary; check they mean the same thing by
  it.** The fix is never to pick one reading: §4.4.2 removed the collision (`log` takes
  `start_at`, `fetch` keeps `since`) and we split both the decoder and the builder, because
  a shared code path is what lets the two meanings drift back together (`59e6f55`).
  **Third shape, and it is an ARGUMENT rather than a type or a name: one parameter carrying more
  than one rule, so passing the wrong value silently deletes a check instead of mis-formatting a
  value.** *(2026-09-09; it is the same family, so it strengthens this entry rather than opening
  one.)* `verify_capability_chain(hash, bundle, local_peer_id)` reads as a canonicalization frame,
  and mostly is. It is also the input to **§5.5 root-trust** — *"the single-sig root's granter must
  be the local peer"* — and to the absent-`peers` default. Verifying a capability the **target**
  minted requires passing `target_peer` there; passing our own peer id does not mis-canonicalize a
  path, it answers `NotLocalPeer` on every credential the check exists to accept, and in the other
  direction it would default `peers` to `{include: [local]}` where the minter meant *"at me."* The
  tell is the same as the `Option<T>` one: you catch yourself explaining what an argument means
  **twice with different answers** depending on who granted the thing. Remedy here was not a new
  type — the call sites are two — but naming every rule the argument decides at the call site, so
  the next reader cannot "simplify" it back to our own pid
  (`connection.rs::presented_authority_authorizes`). Grep `local_peer_id` on any path that
  verifies a **foreign-granted** artifact and ask, per rule, whose frame it is.
- **A closed grammar needs a writer that refuses, not just a matcher that omits — and
  where nothing *can* be refused, say so at the `fn`.** *(Ratified: bit us twice, and the
  second time the correct answer was the opposite one.)* §2.4 pinned the exclude matcher to four forms; the
  matcher is only half the rule. A peer that drops `**` from its matcher and a peer that
  rejects `**` at config write are **indistinguishable until a config carries one** — and
  then they silently disagree about trie membership, which decides the version root, which
  is the version's identity. §4.4.17 V6 is the load-bearing half, and it belongs **before**
  any check that interprets the value: our required-exclude coverage test would otherwise
  have read `system/**` as coverage and stored a pattern we refuse to evaluate. Same shape
  for any pinned vocabulary — validate at the boundary that persists it, and put the
  refusal ahead of the interpretation.
  The second bite inverted it. REGISTRY §4's `name_format_dispatch` grammar is *also*
  closed — `*` only, every other byte literal — and reaching for the same V6 shape would
  have been wrong: **no pattern is invalid there**, because every non-`*` byte is a literal,
  so §4 says outright that a registry MUST NOT reject a pattern for containing `?`, `[`, or
  `\`. Two closed grammars, opposite write-time dispositions, and the difference is whether
  the grammar *can* be violated. So the rule has two halves: refuse at the writer when the
  grammar admits a violation, and **state the absence of a refusal at the matcher when it
  does not** — otherwise the next reader ports V6 across and starts 400-ing legal configs
  (`9f02618`, `dispatch_match`).

## Error codes: the slot, the field, and the failure named

- **A census of a code SLOT must key on the status VALUE, not on a spelling of the status —
  a local `const` alias hides the sites from the grep that looks for the canonical one. And a
  census cannot ask the one question that decides a slot sweep: whether a site names a DIFFERENT
  FAILURE that merely shares the status.** *(Candidate: bit us once, 2026-09-03; the second half
  added 2026-09-04, `daef7c4`, and it is the cost of the first half's own remedy.)* 0.8.2.7 makes
  the unit of conformance the **code slot** — the set of `code` values emitted at a given
  status — precisely because `grep -c <token>` says nothing about what else occupies the
  token's position. Censusing our own 500 slot against that ruling, arch put our debt at
  **3** bare `internal`; the tree had **19**. The 16 they could not see live in
  `extensions/capability` and `extensions/handler-ops`, which each declare their own
  `const STATUS_INTERNAL: u32 = 500;` and emit through `error_entity("internal", …)`, so a
  census reading `STATUS_INTERNAL_ERROR` misses every one. A seventeenth, `handler_error`,
  was mis-filed into our **501** row and is the dispatcher's whole generic-500 surface.
  **The slot is a property of the wire, and every layer of indirection between the emit site
  and the number is a place a census stops.** Enforcement, in order: `grep -rn 'const STATUS_'
  --include=*.rs` to enumerate the aliases FIRST, then census on the resolved integer, and
  treat any helper that fixes a status internally (`bad_request(code, msg)`,
  `error_result(STATUS, code, msg)`) as its own emit shape to enumerate. A census whose method
  you cannot state is a grep, and a grep is what produced the claim this ruling struck.
  **And one layer BELOW the slot, which is where the recursion ends: a code is
  `(status, FIELD, spelling)`, and a census keyed on the first and third is blind to the
  second.** *(Candidate: bit us once, 2026-09-03, found by a sibling's harness and not by any
  gate of ours.)* `extensions/type-system/{validate,constraint}.rs` each declared a local
  `fn error_entity(error_type: &str, …)` shadowing `entity_handler::error_entity` and wrote the
  code under key **`type`**, not `code` — so all 14 of their emit sites decoded to
  `code = absent` at a conformant reader. The 501 sweep of `4d888f8` had just landed
  `unsupported_operation` at two of those sites and **could not be observed on the wire**: the
  spelling was right, the slot was right, the field was wrong, and every census we ran counted
  it as closed. `system/protocol/error` declares `code` **REQUIRED**
  (`core/types::system_protocol_error`), so the local shape also violated our own published
  descriptor — and `validate.rs` imported the canonical *decoder* while using its own encoder,
  so the crate's internal constraint dispatch silently dropped the code from its own
  `DispatchFailed` reason. The canonical helper's doc comment states the intent verbatim
  (*"keeps the wire shape in one place so extensions can't drift on field names"*); a local
  copy is exactly how that intent is defeated, and `impl`-local `fn`s are invisible to a
  call-site grep.
  **Why nothing here could catch it, and it is the transferable half.** Our own test for that
  body — `a_malformed_validate_request_is_invalid_request_never_bad_request` — scans
  `res.result.data` for the **substring** `invalid_request`, which is present under `type` and
  under `code` alike. It passes under both shapes and stayed green through the whole defect:
  a byte scan measures the spelling, which is the layer the census was already blind at.
  Same class as the same-side round-trip pitfall — the assertion and the defect share a
  vocabulary.
  **Enforcement:** the mint sites of a wire error are a closed region — enumerate them
  (`grep -rn 'Entity::new(TYPE_ERROR\|Entity::new("system/protocol/error"' --include=*.rs`;
  25 here) and extract the **field key** written at each, not the code value. Any local
  `fn error_entity` outside `core/handler` is the finding, whatever its body says. An assertion
  about a code MUST read the decoded **key** (`Value::Map` lookup), never a substring of the
  body and never a round-trip through our own reader. Teeth:
  `every_type_handler_error_carries_its_code_in_the_code_field`
  (`extensions/type-system/tests/validate_integration.rs`), one row per handler because both
  files shadowed the helper independently — verified RED per file, and verified **on the wire**
  (`validate-peer -category type`: `27P/3W/0F` fixed vs `27P/0W/3F` against the restored local
  helper, peer rebuilt `dirty=true` at HEAD). Note the category: the op rows live in `type`,
  while `type_system` is the descriptor category and scores `438P/8W/0F` under **both** shapes.
  **The third layer is not a layer of the KEY at all, and it is where a slot sweep does damage:
  a code is `(status, field, spelling)` — but whether a site BELONGS to the slot is a question
  about the FAILURE, and no census asks it.** *(2026-09-04, `daef7c4`.)* Our 0.8.2.7 sweep read
  §9.1's 501 blacklist as owning the whole status and rewrote every 501 in the tree to
  `unsupported_operation`, including `registry`'s stored-`domain-control` refusal. 0.8.2.8 then
  ruled the opposite and named that exact row as the worked case: *"A domain code defined for a
  different failure that also answers 501 is not a synonym and is not blacklisted"* — the handler
  is registered and `register` **is** implemented, so it was never the unimplemented-operation row.
  **The sweep was mechanically correct and semantically wrong**, because a census enumerates
  *sites at a status* and the slot is defined by *the failure named*. Nothing about the grep could
  have caught it. **Enforcement: a slot sweep is not a rename — for each site, state in one line
  what failed, and if that sentence is not the slot's own row, the site is out of scope and owes a
  domain table row instead** (OP-3's whole subject). The tell is a site whose message names a
  *thing* rather than an *operation*: "mode X cannot be enforced" is a domain failure wearing a
  shared status; "op X is not implemented" is the row. And when a ruling later un-retires a token,
  the seats that swept it are the seats that must move — we and go both did, and py, which never
  swept, was right the whole time.
  **And the layer ABOVE all of them, which is where a SIBLING's census of your tree goes wrong: a
  code-shaped token in a MESSAGE is not an emit site, and a returned `Err(HandlerError)` has no
  code of its own — the dispatcher's slot map is the emit site.** *(Candidate: bit us once,
  2026-09-05, and it was a sibling's report that carried the error.)* core-go routed EXTENSION-TREE
  v4.4 to us as *"`invalid_entity` ×2 at `core/tree/src/lib.rs:708,713`"*, read out of our source.
  Neither line emitted it. Both were
  `.map_err(|e| HandlerError::InvalidParams(format!("invalid_entity: {e}")))` — the token sat in
  the **message**, and `connection::handler_error_slot` supplied the code, so the wire carried
  `400 invalid_params` at both sites. Driven before and after (`peer-manager start --type rust`,
  image label `dirty=true` at HEAD, code read from the decoded `code` **key**): row 1
  `invalid_params` → `invalid_request`, row 2 `invalid_params` → `hash_mismatch`, control `200`
  unchanged. **The misreading is symmetric and that is what makes it worth an entry.** It
  *over*-stated — we never shipped the undefined spelling the report is titled after, and go's
  own worklist hedged (*"may surface as `invalid_params`; drive a put and read
  `result.data.code`"*), which is the sentence that turned out to be the finding. And it
  *under*-stated — the real defect was a **defined but wrong** specific standing where v4.4 pins
  `hash_mismatch`, which is invisible to any census that greps for undefined tokens, because
  `invalid_params` is one of §3.3's five legal 400 specifics. A wrong-but-legal code is the
  expensive half: it reads as conformant at every seat and it silently costs the caller the one
  branch the row exists to give them.
  **Enforcement, and it is the cheap half of an already-cheap loop.** (a) When a report names a
  code at a `file:line` in **your** tree, check whether that line *is* the emit site before
  scoping: in this tree the emit sites are `error_result(...)` / `bad_request(...)` / an
  `Entity::new(TYPE_ERROR, …)`, and an `Err(HandlerError::X)` is a *slot reference* whose real
  spelling lives in `handler_error_slot` — one function, closed `match`, and it is the inventory.
  (b) Then run the probe, because the token census cannot see the wrong-but-legal case: a
  `peer-manager start` + a hand-driven EXECUTE reading the decoded `code` key is ~3 minutes, and it
  is the only thing that distinguishes *"we emit the undefined token"* from *"we emit a defined
  token that is not this row's."* (c) The same rule pointed outward is the reason to reply with the
  before/after pair rather than *"landed"* — a seat that closes the item as written leaves the
  ledger asserting a defect we never had and silent about the one we did.
  **Corollary, and it is the sweep half: the sibling could only see the sites where the token was
  NOT a code, and missed the one where it was.** `extensions/content/src/handler.rs:422` passed
  `invalid_entity` to `bad_request` — a genuine wire emission of a spelling with zero occurrences
  in either spec corpus, in a handler whose extension defines no error table at all (its one named
  400 is `path_required`), which is precisely 0.8.2.9's *"the absence of a table is not an unfilled
  slot"* case. Straight re-application of *"a MUST NOT on a token means `grep -rn '\"<code>\"'`,
  and the region is the whole tree"* — with the twist that the routing's `file:line` pointed away
  from the only real instance. Teeth:
  `ingest_rejects_an_undecodable_entity_with_the_defined_400_default`, mutation-verified RED.

## The sender half, and refusals that answer nobody

- **A spec rule that goes normative in a direction it had only described binds the SENDER too, and
  the sender site is the constructor.** *(Candidate: bit us once, 2026-09-13.)* §3.1 stated the
  `included` map's keying in the indicative for seven revisions; `0.8.2.23` makes it normative in
  **both** directions. We had enforced the **receiver** half at three sites since `0fc01ad` and
  keyed the map, at `Envelope::include`, from the entity's **stamped** `content_hash`. Only
  `decode_entity` can produce an entity whose stamp disagrees with its content — §5.4 byte fidelity
  forbids a decode+re-encode — so any path that receives an envelope and forwards one of its
  entities onward (a relay, a mirror, a `follow` leg) could re-emit it under the lie, making **us**
  the sender that violates §3.1. core-go closed the same shape at their `Envelope.Include`.
  **Two things the fix had to get right and a test had to pin.** (a) Recompute under the hash's
  **own declared format**, not `default_hash_format()` — the default silently re-addresses every
  entity on a SHA-384 connection, which is what the *unmoved honest entity* control exists to
  catch. (b) Do **not** repair the entity's own `content_hash`: the map becomes content-addressed,
  which is the property §3.1 protects, while the entity stays self-inconsistent and the receiver's
  §1.8 item-1 validation answers `hash_mismatch` **about the entity**. Self-consistency and correct
  addressing are different properties and each keeps its own error — the same distinction that made
  `validate()` the wrong check for the forgery in the first place.
  **Enforcement:** when a rule goes from indicative to normative, grep for the site that
  **constructs** the thing, not only the sites that consume it — and the fixture must carry a value
  **the codec cannot emit** (here a mis-stamped entity), because for any honestly-built entity
  `key = entity.content_hash` and `key = recompute(entity)` are the **same address** and no
  assertion can separate the two implementations. Teeth:
  `include_keys_by_recomputed_content_not_by_the_stamped_field`.
- **A fail-closed refusal placed UPSTREAM of the point where a response can be built answers
  nobody — and "drops the frame" reads in the code exactly like "refuses the request."**
  *(Candidate: bit us once, 2026-09-13, found by being asked what our disposition was.)* Our §1.8
  binding sits at `decode_envelope`, the constructor, which is the right place for the **check**.
  What nobody had asked is what a **caller** sees when it fires, and the answer was **nothing**:
  the TCP message loop treated `WireError::CborDecode` as one thing and `continue`d, so a mis-keyed
  envelope was dropped with no response and no close, and the caller blocked until its own timeout.
  http-live answered a `text/plain` 400 with no `code` field. Neither is §5.2a's `400
  hash_mismatch`, and the drop is weaker than the connection close core-go answers with — a caller
  cannot tell a refusal from a lost frame, and **no vector can score a peer that answers nothing**.
  **The distinction the code collapsed is worth stating generally: un-parseable bytes and a
  structurally-fine envelope that fails a SEMANTIC check are not the same error.** The first has no
  `request_id` to reply to and dropping it is correct. The second has one sitting in a root that
  decodes fine, so §4.1's *"every EXECUTE receives a response"* binds. Folding them into one
  stringly error is what made the refusal silent, which is why the new variant is **typed** —
  the caller has to tell them apart to answer.
  **Enforcement:** for every refusal that fires **before** dispatch, name what the caller receives,
  in the test, driven over the wire. The tell in a diff is a `continue` or an early `return` in a
  read loop on a path whose error is about *meaning* rather than *framing*. And the test must carry
  a **short explicit timeout**: the mutation here fails as `Elapsed(())` — a request timeout, not an
  assertion — which is precisely the shape that let the defect ship, and against the default
  request timeout it would read as a slow suite. Also assert the **connection survives** (a
  multiplexed connection carries unrelated in-flight requests, so "refuses the envelope" and "kills
  the stream" are indistinguishable from one request's point of view). Teeth:
  `a_miskeyed_included_map_is_answered_with_a_coded_400_not_dropped`.

## Advertised interfaces

- **An operation added to a `Handler` has two registration sites, and the second one is in
  another crate.** `impl Handler::operations()` makes it answerable; `bootstrap_handler(...)` in
  `core/peer/src/lib.rs` writes the **advertised** `system/handler/{pattern}` interface entity
  that publishes the contract (§4.4 advertised-handler discipline). A peer that answers an
  operation it does not advertise is inconsistent with its own published interface, and the
  in-tree handler tests cannot see it — they construct the handler directly and never read the
  interface entity. Grep `bootstrap_handler(` when adding an op; it is one line and it is the
  only place the peer says out loud what it serves.

## Validators with no consumer, and byte fidelity the type cannot express

- **⭐ RATIFIED 2026-09-16 — *a validator with no consumer* has now bitten three times in three
  different disguises, and the third one was WEARING A GREEN CROSS-IMPL GATE.** The first was a
  handler built, tested and unreachable from any peer binary (`storage-substitute-http`). The
  second was a `LocationIndex` decorator declining to forward the CAS trio. The third is the
  sharpest and is the one that promotes this to a discipline: `is_canonical_ecf` — a complete
  strict-ECF validator with an explicit major-type-6 arm, shipped since the initial release,
  carrying its own F29/F30 unit suite — **had zero callers on any protocol boundary.** Its only
  consumer was `cmd/wire-conformance`, scoring `decode_reject` *vectors*. So
  `ENTITY-CBOR-ENCODING` §6.3's *"MUST reject any received protocol frame containing a CBOR tag on
  a data field"* was unimplemented in the peer for the whole life of the tree, behind a suite that
  tested the validator and a cohort gate that scored its output.
  **Three transferable parts, and the third is new.**
  (a) **The enforcement point is a question asked of the VALIDATOR, not of the rule.** For every
  `fn` in this tree whose name or doc says *validate / canonical / reject / is_\**, grep its call
  sites and ask **which of them is on a path a remote caller reaches**. A validator whose only
  callers are `cmd/`, `tests/`, or a conformance emitter is a validator the peer does not run, and
  the rule it implements is unimplemented however good the function is. `grep -rn 'fn is_canonical\|fn validate_' --include=*.rs`
  then `grep -rn '<name>(' --include=*.rs` per hit; a hit list with no `core/peer` or `core/wire`
  entry **is** the finding.
  (b) **A fix in one direction can move you from one half of a two-sided MUST NOT to the other.**
  §6.3 forbids **both** *"silently strip"* and *"preserve through forwarding"*. Before the §5.4
  byte-fidelity fix (`23513a0`) `to_ecf`'s `Value::Tag(_, inner)` arm stripped tags on the forward
  path; after it, `data` rides raw and we preserved them. **The tree was on one side or the other
  of that sentence the entire time, the fix swapped sides without touching the file, and the suite
  was green for both** — because no row drove a tag. When a rule forbids two dispositions, a
  change that alters which one you have is not a fix, and the only thing that can tell them apart
  is a row that drives the input.
  (c) ⛔ **A conformance category driven from an EMISSION FILE scores the emitter, not the peer —
  and that is invisible from inside a green run.** go's `tag_reject` gate
  (`cmd/internal/validate/conformance.go`) collects each impl's `decode_results` / `decode_codes`
  and asserts *"rejected by all N impls with code `non_canonical_ecf`"*. Every seat emits those
  from its **conformance CLI**, so three seats passed a tag gate while at least two peers admitted
  the frame. This is the `[self]`-check rule one level out: there the check measured the harness's
  own implementation, here the check measures an **artifact the peer does not produce**.
  **Before citing a conformance category as evidence about your peer, ask what the harness
  actually drove — a socket, or a file your CLI wrote.** If it is a file, the category is a
  statement about your emitter and the peer is unmeasured.
- **A byte-fidelity rule the TYPE cannot express is a rule every site re-decides, and every site
  will get it wrong the same way — find the missing primitive, not the missing call.** *(Candidate:
  bit us once, 2026-09-15, at **eight** sites simultaneously; found by a sibling's read of one of
  them.)* §5.4 says an entity's `data` is preserved as-is, never decoded and re-encoded. `core/wire`
  holds that line perfectly — `decode_entity` captures `data` as a raw slice, `encode_entity`
  splices it. Everywhere else in the tree it was violated, because **`entity_ecf::Value` IS
  `ciborium::Value` and cannot hold raw bytes**: the moment a site needs to inline an entity inside
  another entity's data — `{content_hash, data, type}`, which is §3.4's params shape, §3.1's
  `included` entries, and every result wrapper — the only tool available was
  `ciborium::from_reader` + `to_ecf`. Two helpers existed for exactly that purpose
  (`core/tree::raw_cbor_value`, `core/protocol::decode_entity_from_value`), which is how the pattern
  propagated: the second site copied the first. **go has no such rule to remember — its
  `Entity.Data` is `cbor.RawMessage`, so its encoder splices by construction.** A rule one
  implementation gets for free from a type is a rule the other implementation will break at every
  site, and the fix is a primitive (`entity_wire::cbor_map_set_raw`), not N call-site edits. Delete
  the lossy helpers in the same commit — a helper that exists is a helper the next site reaches for,
  and `raw_cbor_value` going dead was the signal that `core/tree` was actually clean.
  **What it cost, measured:** `to_ecf` sorts map keys, normalizes non-minimal integer and length
  encodings, folds indefinite-length items to definite and **drops tags**; ciborium's own round trip
  does all but the first and last. So a `tree:merge` of any entity this peer did not author stored it
  at a hash the source trie does not name — `200 applied:N` over bindings resolving to nothing — and
  a re-addressed *trie node* silently drops an entire subtree, because
  `trie::collect_bindings_into` skips a `Link` it cannot load.
  **Enforcement, and it is the grep plus the fixture rule.** (a) `grep -rn 'text("content_hash")'
  --include=*.rs` enumerates the inline-an-entity sites; for each, read what the `data` key is given.
  A decoded `Value` is the defect. (b) **Any test of this class needs a fixture whose BYTES our own
  codec cannot author** — the entry above already says a byte-exactness fixture needs a *field* the
  codec cannot emit; this is the same rule one level down. `{"v": 1}` with the `1` written
  non-minimally (`0xa1 0x61 0x76 0x18 0x01`) is self-consistent, valid CBOR, and unauthorable by ECF.
  Built with `to_ecf` instead, the broken and the fixed implementation are byte-identical and the
  assertion is a tautology — which is why this shipped behind a green suite and a green cross-impl
  gate.
  **And the half that is about WHERE the row lives, because a handler-side fix was dead code for the
  second time this month.** `core/tree`'s rows were green with the defect fully live on the wire:
  four more layers between the socket and the handler re-encoded independently — the outbound EXECUTE
  builder, `extract_params_entity` (every handler's `ctx.params`), the in-process sub-dispatch
  builder, and `parse_execute_response`. That last one is the sharpest: `build_execute_response_full`
  has **always** spliced raw, so the write half was right and only the read half was wrong, and **a
  round-trip test is structurally unable to see an encoder/decoder disagreement** — it is the one
  shape where two functions can disagree and still round-trip. Same conclusion as `0.8.2.24` N6:
  *an in-process row is a floor under a vector, not one.* Teeth:
  `core/peer/tests/merge_byte_fidelity_vector.rs`, two peers over a real handshake, whose **two axes
  are both load-bearing** — a non-canonical fixture AND a target peer that has never seen the entity.
  Measured: with the target sharing the source's store the pre-fix code **passed**, because merge
  binds `path → hash` from the source trie and a target that already holds that hash resolves it
  whether or not the ingest did anything. Six mutations RUN, all six reddening that row and **no**
  pre-existing row in the 133-suite set.
  **Cohort note, stated at the right evidence level:** core-go's `tree_operations.roundtrip_verify_
  entity` is the check that would catch this and misses on **both** axes (an `ecf.Encode` fixture,
  and a `tree-ops/` → `tree-ops-mirror/` round trip on one peer); its cross-peer
  `convergence.extractAndMerge` helper re-encodes the envelope in the **harness**
  (`cbor.Unmarshal` → `ecf.Encode`), so it would flatten the fixture before any peer saw it. That is
  a code read of their tree, not a drive — routed for them to confirm and to own the vector.

## A status-blind default puts a 400-class code on a 403

**Mechanism.** The response boundary writes `wire_error_code().unwrap_or("verification_failed")`.
Every error variant with a dedicated §4.7 registry entry is right; every variant **without** one
inherits the 400 catch-all **regardless of its own status**. §3.3 forbids exactly that: *"an
implementation MUST NOT surface a generic catch-all default (e.g. `verification_failed`) on an
authorization path."*

**Seven** `ProtocolError` variants were 403 in `wire_status_code` and absent from
`wire_error_code`, so an attenuation violation, a missing capability, a grantee mismatch, a
non-local granter, a missing capability entity and an invalid capability all went out as
**`403 verification_failed`**. Two of them (`CapabilityInvalid`, `MissingEntity`) carried doc
comments *naming* `capability_denied` as their required code while the code emitted the opposite —
`MissingEntity` had an arm, `CapabilityInvalid` did not.

⚠ **A cross-impl gate sees one cell of this, not the class.** `entity-core-go` measured one input
(G-2's missing-dimension grant) at `400 verification_failed` and tagged it *"impl bug, code
class."* Fixing that one input is not fixing the class: the class is every refusal whose status is
403/401 and whose variant has no dedicated code, and no vector in go's 1685 drives most of them.

⛔ **Enumerating today's arms leaves tomorrow's.** Adding the seven arms is correct and
insufficient — the eighth 403 variant anyone adds inherits the 400 catch-all and no existing test
fails. **Make the default a function of the status**
(`ProtocolError::wire_error_code_or_default`: 403 → `capability_denied`, 401 →
`authentication_failed`, else `verification_failed`) and call *that* at the boundary.

⚠ **And the two 403 codes do not collapse** (0.8.3.13; §6.6 item 2): `permission_denied` is the
**handler's own** grant, `capability_denied` is the **caller's**. A status-keyed default must emit
the caller-side code, with `permission_denied` as an explicit arm.

**Enforcement.** `core/protocol/tests/authorization_path_codes.rs` —
`a_403_never_carries_a_400_catch_all` sweeps a constructed instance of **every** variant (with a
hand-maintained list plus a count assertion, because there is no reflection to enumerate from, so
a new variant shrinking the sweep fails rather than passing quietly).

**Provenance.** 0.8.3.24 build, 2026-10-05; traced from go's single G-2 row.

## A correlation-recovery path must not share the decoder's failure modes

**Mechanism.** §4.11 lets a pre-admission refusal go out **uncorrelated** only *"where the id is
unavailable."* If the `request_id` is recovered with the same general-purpose decoder the frame is
being refused *for*, then the frames most in need of an answer are exactly the ones that come back
with an empty id — the refusal is emitted, carries no correlation, the caller's correlation map
never matches it, and the caller blocks to its own §6.11(c) deadline. **A coded refusal that
nobody can correlate is indistinguishable from a dropped frame**, which is the silent-drop defect
`0.8.2.25` closed, re-entering through the correlation field.

Measured from outside first: `entity-core-go` saw 20 seconds of silence from our peer on a merge
leaf carrying `0xE0`. Reproduced locally on the first attempt. The recovery ran
`ciborium::from_reader::<Value>` over the whole root `data`, and an unassigned simple value
anywhere in that tree — including deep inside `params.data` — is a ciborium error (*"invalid type:
simple, expected known simple value"*).

⚠ **The discriminating pair is why one input would not have found it.** `undefined` (`0xF7`)
recovered its id — ciborium decodes it — and `0xE0` did not. Two sibling values of one class,
opposite outcomes.

**The fix is structural reading, not a better decoder.** Walk item **extents** and decode only the
one value asked for; a nested item the walker cannot interpret is skipped by length, never parsed
(`entity_wire::cbor_map_get_text`). The same argument applies to *"is this key present"* after a
typed decode — absent and empty-value arrive identically, and the spec distinguishes them (§3.6's
policy `grants`: absent = *"not an entry to consult"*, `[]` = withdrawal).

**Enforcement.** `core/wire/tests/correlation_survives_the_refusal.rs` — every refusable value must
still yield its `request_id`, **plus** a row asserting that the old decoder-based recovery really
does fail on `0xE0`, so *"ciborium would have managed that one too"* cannot be assumed of the next
input somebody adds.

**Provenance.** 0.8.3.24 / P-6, 2026-10-05.

## Two questions wear the same words: *"is this a peer-id"* vs *"must I verify this identity"*

**Symptom.** A grant naming a peer-id is void at this peer and honoured at `entity-core-go` or
`entity-core-py`, on identical signed bytes. Or: a path segment under a key type we do not
implement is admitted as *"addressable"* where §5.4 refuses it.

⛔ **§1.5 holds TWO tables and this tree's `KeyType` enum is neither of them.** The enum covers the
three codes we implement; the protocol allocates `0x01`, `0x02`, `0x03`, `0xF0`–`0xFE`, and
declares a canonical form for eleven codes including Reserved ones. `0.8.3.24` split the
predicates accordingly and `X-5` narrowed the comment that let a reader miss it:

| site | the question | the predicate |
|---|---|---|
| `is_canonical_peer_id` — grant readability, a `peers` value | is this a peer-id | `key_type_is_allocated` ∧ `in_declared_form` |
| `classify_peer_pattern` — §6.2 `configure` | is this a peer-id | same |
| `check_path_peer_id_form` — §5.4's `.21` clause | is this a peer-id | `has_declared_form` ∧ ¬`in_declared_form` |
| `process_hello` step 7 | must I **verify** this identity | `classify_form` (local support) |
| `process_authenticate` step 0 | must I **verify** this identity | `classify_form` (local support) |

§5.2 states the rule the left column serves: *"a function of §1.5's tables and the value, never of
the algorithms the evaluating peer implements … **two peers MUST decide one grant's readability
identically**."* Decide it from local support and two conformant peers compute different authority
from one signed grant. §1.5's *"a peer that does not implement one still refuses it"* is the
right column only — *"where it must verify it … and nowhere else"* — because the universal
address space deliberately addresses identities this peer cannot verify (§1.4).

⚠ **The three predicates are independent and each pair of them differs somewhere.** Allocated ∧ no
declared form: `0xF0`–`0xFD` (not a peer-id anywhere). Declared form ∧ Reserved: `0x04`–`0x0A`
(not a peer-id, but §5.4 **does** judge its form). Allocated ∧ declared ∧ unimplemented: `0x03`
(a peer-id on every peer, and the cell where we split the cohort). **A test that gets `0x03`
right and `0x04` or `0xF0` wrong is not reading the tables** — those two are the controls, and
without them the fix is not attributable.

⛔ **The hardest instance to see: a correct ARM reached through the wrong PREDICATE.**
`check_path_peer_id_form` had *already argued itself to `X-5`'s conclusion* in its own comment —
*"the literal reading conflates ALLOCATED with IMPLEMENTED"* — and `0.8.3.24` then wrote that
reading into §5.4's pseudocode, confirming it. But the test under the prose was still
`classify_form`, so *implemented* stood in for *has a declared form*, and eight codes fell on the
wrong side. **The reasoning beside a check is not the check.** When a ruling confirms an argument
you already made, re-read the predicate, not the prose.

Gate: `is_canonical_peer_id_reads_the_tables_not_what_this_peer_implements` (`core/capability`),
with the `0x04` / `0xF0` / wrong-length controls. Grep for new consumers:
`rg 'classify_form' core/ extensions/` — every hit owes an answer to *which column am I in*.

---

## The §4.0 session sits under the frame stream, and the adapter belongs at the STREAM's type

**Symptom:** you are wiring an encrypted channel in and wondering which layer to change — the
frame loop, each transport, or something else. Or a handshake test fails at *"read the responder's
first frame"* in a file about keepalives.

§4.0's `DATA` body is *"bytes of the §1.6 frame stream"* — a **stream**, not a frame per message.
So the session is a transformation of the byte stream and belongs at the stream's *type*:
`core/peer/src/session_link.rs` gives `core/session` (a leaf, no I/O) its only socket and exposes
`SessionReader`/`SessionWriter` as `AsyncRead`/`AsyncWrite`. `read_frame`/`write_frame` then work
**unchanged**, and tcp, websocket, memory, the punch wrapper and the relay wrapper all reach the
session through `AsyncRead + AsyncWrite` without a line of change.

⭐ **That choice is why the `0.8.3.26` flow inversion was not a rewrite of every transport.** The
alternative — sealing one frame into one message at the frame loop — passes a small round-trip and
then breaks on the first entity anyone stores, because §4.0 caps a message at 65,535 ciphertext
bytes. `entity-core-py` shipped exactly that and their first gate run was **494 F of 1,717**: a
66,285-byte response raised inside a handler, took the session with it, and ~450 checks cascaded
off the dead connection (their `D-1`). **The split is the sender's and is invisible above the
channel.**

Four properties a stream adapter owes that a frame-per-message one never exercises, all gated in
`core/peer/tests/session_link_stream.rs`:

| property | why it bites |
|---|---|
| a frame spans several `DATA` messages | py's `D-1`, above |
| several frames share one stream | a reader assuming one frame per message reads the first and strands the rest |
| an **empty** `DATA` body is well-formed and is **not** EOF | `AsyncRead` returning 0 bytes means EOF, so forwarding an empty body up closes the connection |
| `len16` is re-derived **after** each read | see below |

⛔ **Re-derive the expected length after the read; never reuse the value from before it.** The
first pass asks for 2 bytes — the `len16` — and on getting them `raw.len() == want` is true while
the *message* has not started, so the stale `want` hands `Session::open` an **empty ciphertext**,
which §4.0 kills the session for (*"outside 17–65,535"*). ⚠ **The symptom named nothing about the
adapter**: 55 tests failed at *"read the responder's first frame"*, in files about keepalives,
rendezvous and punch. Every handshake test in the tree reaches the adapter and none of them
isolated it, which is how this survived to the suite — the isolating rows are what a bisect would
otherwise cost an hour to reach.

⭐ **A §4.11 forgery now requires the session keys, and that is a security property rather than a
test problem.** The pre-`.26` `preadmission_refusal_vector.rs` injected a forged §1.6 length
prefix through a byte-level **MITM** between a real dialer and a real acceptor; under an AEAD that
proxy can neither read a frame the acceptor sent nor inject one it would accept. The injector is
now the dialer's **own** `SessionWriter` — which is strictly closer to the threat model, because
the only party that can forge a frame on a `.26` connection is one that completed the exchange.
What sits *outside* the session is §4.0's own disposition (*"a malformed flight 1 … is closed with
no byte"*), gated by `offer_at_the_first_byte_is_not_a_frame`: nearly the same bytes as the
truncated-frame row, to the opposite answer, because **the difference is whether a key exists**.

⚠ **`send_close` is a method that can exist with no caller, and nothing in the build says so.**
§4.0 step 2's `CLOSE` had none here, so every session this peer ended reached the counterparty as
step 4's **truncation** — outstanding requests failing `connection_broken` *"outcome unknown"*
instead of the *"not admitted"* a clean close states. An unreferenced `pub` method is invisible to
`make test` *and* to clippy, so a spec step with no implementation and a method with no caller look
identical. Found by reading py's defect list (`D-3`), not by any gate of ours. Placement: **after**
the response channel drains in the writer task (the loop ending IS §4.0's *"holds no admitted,
unanswered request"*), and **immediately** on a pre-establishment refusal, where nothing has been
admitted so the assertion is true by construction. `R-CLOSE-1` is the dialer half, still open.

## Moving a check does not move its coverage — re-take a moved check's rows

**Symptom:** a revision relocates a gate from one frame to another and you are porting the tests.

`0.8.3.26` moved §4.6 step 0 and §4.7 steps 4–7 off `hello` onto `authenticate`, and the port
found **three live defects, every one reachable only after the move** and every one sound before
it *by ordering alone*:

1. an `authenticate.peer_id` that does not decode answered `(400, <no registry code>)` —
   `ProtocolError::Invalid` carries none. `process_hello` ran first and refused it correctly at
   step 4, and §4.6 step 3's second half then forced the two `peer_id`s equal, so the wrong arm was
   unreachable. §4.1 deleted **both** of the things keeping it so.
2. a malformed `authenticate` answered `(400, authentication_failed)` — a pair in no §4.7 row. The
   status came from the error and the code from the call-site default, so the two halves came from
   different places and neither was checked against the table.
3. §4.6 step 3's deleted second half (`authenticate.peer_id == hello.peer_id`) was written
   `if let Some(hello_pid) = self.remote_peer_id`, which on a responder is `None` until the
   function sets it. **Ported, it would have read as enforcement, cost nothing to keep, and
   enforced nothing.**

⛔ **The comment beside (1) had already named the hazard** — *"a guarantee that holds by
coincidence of ordering reads exactly like one that holds by construction"* — and was describing
the line above it. Nobody had reason to re-read it, because nothing had changed *at that line*.
**What changed was what ran before it.**

Enforcement: when a revision relocates a gate, drive every row of the old suite against the new
surface rather than translating the fixtures. The §4.5 negotiation vectors in
`core/peer/tests/peer_canon_v7_69.rs` are the worked example — nine rows, the same inputs, a
different frame — and `an_authenticate_peer_id_form_this_peer_does_not_implement_is_unsupported_key_type`
is the row that went red on the first run.

## ⛔ §4.2a — `audience`, authorship, and the proof count: three rungs in one fixed order

Landed 2026-10-15 from the first encrypted measurement; all three were **absent** before it.
`ENTITY-CORE-PROTOCOL` §5.2's ordering sentence is why the order is normative rather than an
implementation detail — *"so one bad request gets one code everywhere"*:

```
address gate (400, §6.5) → STRUCTURE (400) → signature (401) → THE AUTHOR'S DEADLINE
  (403 request_expired) → chain/attenuation (403) → scope (403) → validity → revocation
  → … → THE `once` STEP (501/409/503) → the handler
```

⛔ **UPDATED 2026-10-15, LATER THE SAME DAY: `401 not_session_author` is DELETED and the
authorship rung is GONE** (carried-request DRAFT 4 §3). A session carries **any** authored
request and verifies it on its own signature, `audience` and chain, *whoever sent it*. What
stands where authorship stood is the **structure** step — an *unprotected* request with no
`expires_at` is `400 invalid_request` — and the order above is F110's, placed whole. The
`audience` rung below is unchanged and is still the valuable half of this entry.

**`audience` is the address gate's THIRD rung** (`entity_peer::connection`, after the
`validate_absolute_path` and foreign-namespace rungs):

- It is a `system/peer-id` **string**, not a hash, and it is **inside the signed entity** —
  which is the whole mechanism: a request lifted off its session verifies at no other peer
  because the signature covers *who the request was for*.
- ⛔ **ABSENT COUNTS AS WRONG.** A request naming no receiver is valid at *every* peer, which
  is the property §4.2a exists to destroy. The comparison is against `Some(local_pid)`, so an
  authored EXECUTE with no `audience` takes the same `400 invalid_request`. go's gate is the
  same shape (`execData.Audience != string(d.LocalPeerID)` under `!execData.Author.IsZero()`).
- ⛔ **NEVER DERIVE IT FROM THE `uri`.** The receiver compares it against *itself*, so a value
  read off the address we are sending to is self-confirming. `send_execute` passes
  `conn.remote_peer_id()`. (Inbound, deriving from the uri is *inert* rather than wrong — rung
  2 has already pinned uri-peer == local-peer — so no inbound fixture can catch the mistake.
  The hazard is entirely on the emit side.)
- **The enforcement point is the TYPE**: `build_authenticated_execute` takes `audience: &str`,
  not `Option<&str>`. It is the tree's only production builder of an author-carrying EXECUTE,
  so a bare `&str` makes the omission unrepresentable and the compiler the gate at every call
  site. Same rule as `hello.timestamp` — *change the type, not the call sites*.

**Where authorship was, two predicates now stand, and they are deliberately different
questions** (F111 — one reading of them refused an author's own session grant over `plain`):

- **carried** — `author != session.remote_identity_hash`. It governs **authority**: such a
  request runs under its own `capability` and nothing else, never the carrying session's grant,
  the floor, or the policy entry for the session's peer. *The confused deputy
  `not_session_author` prevented by accident.*
- **unprotected** — carried **or** on a binding that is not secure. It governs **`expires_at`**
  and nothing else. *"The receiver knows its own binding, so this needs no field."*

⚠ **The authority half needed NO CODE here, and that is worth knowing before someone adds
some**: the authority a request runs under at this seat is only the `capability` it names, and
`verify_request` checks `grantee == author`, so a carried request presenting the carrier's grant
fails the chain step. There is no session-grant fallback to remove. The gate asserts the refusal
anyway — *"we have no code path for that"* is a claim about today's code.

⚠ **The refusal is scoped to a SESSION, matching go**, while `is_unprotected` answers `true`
off one. The two are not in conflict: the predicate states the fact, the refusal is a wire
contract two seats must agree on, and a seat refusing where go admits is red on every row driven
over a connection that is not a session. Recorded rather than resolved locally — the proposal's
§8 reads as *refuse* and go reads it as *wait for the fold*.

The unauthored arm is **not** here — an EXECUTE with no `author` whose target is not the connect
path fails §5.2's signature step and is `401 authentication_failed` (B C-14).

**The proof count is §4.6 step 1**: exactly one session-proof and exactly one `system/peer`,
on **both** legs, via `sole_included_of_type`. See `TESTING-AND-EVIDENCE.md` — the `.find`
over a `HashMap` let the sender choose which proof was checked, and it presented as a flake.

Gates: `core/peer/tests/session_audience_and_authorship.rs` — **rows 4 and 5 were RE-TAKEN, not
ported**, when `not_session_author` was deleted. Row 4 is now M-2's (a carried request is
carried, and the carrier's grant names the wrong grantee), in a **pair** whose two codes show
structure runs before the chain; row 5 is the whole of F110's order in **three arms, each
failing exactly two steps**, because a two-defect input is the only one whose answer the
ordering decides. All three of its mutations were executed and the measured answers are in its
table. Also `two_session_proofs_are_refused_whichever_one_iteration_reaches_first`.

## ⛔ A MISSING REQUIRED FIELD ON THE **EMIT** SIDE READS AS THE COUNTERPART'S DELIVERY BUG

The most expensive single fact of the 2026-10-15 round, and it cost a whole category's worth
of misattribution.

We emitted `audience` **nowhere**. go refuses an authored EXECUTE that does not name it as the
audience. So **every rust→go authored dispatch was refused** — and what that looked like was:

```
FAIL convergence.rexec_delivered
  no delivery at result inbox after 6s (cont_inbox=0 entries). The dispatch spans BOTH
  peers — A hosts the continuation, B serves the tree:get — so this names neither.
```

A delivery timeout on a two-peer path, with a message explicitly declining to attribute it.
Adding the field took `convergence` **9 P / 1 F → 30 P / 0 F** and `origination`
**2 P / 3 S → 5 P / 0 S** in one edit.

- **An inbound gate you have not built makes your own OUTBOUND omission invisible.** We did
  not refuse the field either, so rust↔rust passed both ways — *cohort-consistent, not
  independent convergence* ([ADR-0012]), the same shape as `hello.timestamp`.
- **A refusal at the far end of a multi-peer path surfaces as "nothing arrived."** Before
  theorising about the counterpart, diff **what we put on the wire** against the field table
  (A1: trace a value). The emit side is the cheaper half to check and the likelier half to be
  wrong, because nothing local fails when a field is simply never written.
- ⚠ **A skipped downstream check hides the size of it**: three `origination` rows were
  skipped *because* `rexec` failed (`"skipped -- rexec must pass first"`), so one missing
  field accounted for 1 F + 3 S + 21 unexercised convergence checks while presenting as a
  single unattributable timeout.

## ⛔ A ROW CAN MEASURE YOU AGAINST A READING THAT IS WITHDRAWN WHILE YOU BUILD

**Symptom: you satisfy a cross-impl row, it goes green, and the reading behind it was retired
hours earlier — or the reverse, a row is red and the ruling says it should be.**

*(2026-10-15, F114 → F117, one afternoon. Ratified as a routing rule, not a wire rule.)*

The sequence, because the shape is the lesson:

1. We named `request` on every response whose **envelope** decoded.
2. go's `session_undecoded_root_refused_with_request_id` reddened, with better words than the
   draft had: *"a root nobody could decode has no hash the caller can match."* We built that
   reading — `request` only when the root decoded **as an EXECUTE** — and the row went green.
3. **Arch withdrew that reading the same day, as F117**: *"A root whose content hash the
   responder can compute, under the format received, is named by that hash, whatever it is
   refused for."* The row we had just satisfied is the one arch told go to rewrite.

**What to do, in order:**

- ⛔ **Cite the draft and the ruling in the code, never the row that was green on the day.** A
  comment saying *"go's row wants X"* ages into a lie; one saying *"DRAFT 4 §3a, F117"* does not.
- ⛔ **Do not revert a ruled build to make a stale row pass.** We are the **inverse plant** arch
  asked for (*"a peer still on reading 1 must turn the rewritten row red"*), and a green number
  bought by implementing a withdrawn reading is a false conformance claim.
- ⚠ **Fetch arch's outbox before writing a tracker or a packet, not after.** Arch addresses go;
  we are `cc:` at best. A ruling landing **after** go's relay reaches us only by reading arch
  directly — and go relays faithfully, so there is nobody to blame and nothing to fix but the
  habit.
- **Record the reading in the commit.** `b858d60` says this line was written three ways in one
  day, which is the only reason the next reader can tell a correction from a flip-flop.

**F117's reason is also worth keeping, because it is not derivable from either earlier
position:** *a response names its request by the strongest name its responder holds.* The hash
matches exactly the bytes the author sent, so it needs **no *exactly one outstanding id* test**
— one rule, instead of a judgement about how far a frame decoded.

⚠ **The name must be RECOMPUTED, at every naming site** (`recomputed_entity_hash`). On the path
the rule exists for, the frame was refused *because* a hash did not bind, so the carried
`content_hash` is precisely the value not to trust. The two agree everywhere else, which is why
reading the field passes every test but the one that matters.

**The `request_id`-only arm is UNDRIVEN here and we believe it unreachable over a session**: the
`request_id` lives inside the root's `data`, so recovering it means holding `type` + `data` —
the hash's own input. Arch asked go the same question; our answer is recorded in
`ROUTING-2026-10-15-b`. **Do not delete the arm** — it is cheaper to keep an unreachable branch
than to discover it was reachable after removing it.

## ⛔ §3a — EVERY RESPONSE IS SIGNED, AND THE BYPASSES ARE THE DEFECT

**Symptom: a caller waits out its full deadline on a request the peer answered.**

*(Carried-request DRAFT 4 §3a, built 2026-10-15.)* A response is *"the only statement on the
wire that claims an origin and verifies by nothing of its own"* — so before §3a a party on the
path could alter one, and since `0.8.3.26` only the channel prevented it.

⛔ **ONE CHOKE POINT (`entity_protocol::sign_response`), REACHED FROM SIX PATHS**, and the count
is the point: go built §3a at its dispatcher and then found **five** reply paths that never went
through it — its `503 session_closing` and four the connection reader builds itself. Over a
binding that is not secure a caller **discards** an unsigned response, so every one of those was
a wait run to its deadline rather than an answer. Ours: dispatch, the pre-admission refusals at
**both** read loops, the handshake refusals, the `authenticate` response, the **dialer-side
reentry direction** (§4.1's symmetry makes a dialer a responder for requests it serves), and the
`http` POST.

**Gate: `core/peer/tests/every_response_this_peer_sends_is_signed.rs` — BEHAVIOURAL, over a live
session, deliberately not a source grep.** A source scan would be keyed on the shapes somebody
thought of, and this tree has been bitten twice by exactly that (`status_code_vocabulary.rs`'s
fourth and fifth carriers). Its mutation: disabling the signer on **one** reader path reddens it.

**The caller's half has a property that is easy to get backwards:** a response that fails either
test is **discarded and the request STAYS OUTSTANDING**, failing later as `recv_timeout`. *A
forged response must not be able to end a wait it could not answer* — a caller that treated a
failed check as a failed request would hand an on-path party exactly the denial it was reaching
for. Count the discards (§3a asks): *"the only sign that someone on the path is writing them."*

⚠ **§3a puts a SECOND `system/signature` in every response's `included`, and any consumer that
picks "the signature" BY TYPE now picks wrong.** Our production readers key on `target`
(`find_signature_for`, the §6.5 ingest — which additionally skips a root-targeted signature,
0.8.3.18, so §3a does not bind one tree entry per response forever). One **test** did not, and
was passing by hash-map order. Grep when touching anything near a response:
`entity_type == TYPE_SIGNATURE` without a `target` test.

## ⛔ F108 — A PER-CONNECTION REQUEST-ID COUNTER MAKES A RESEND BYTE-IDENTICAL

**Symptom: none. No row sees it. A kept answer verifies against a later request.**

*(Found 2026-10-15 by building F108's text, not by a failing check. Keystone's finding;
ours to have had.)*

Our `request_id` was `req-1`, `req-2`, … from a sequence **reset by every new
`RemoteConnection`**. So the ordinary resend — the same call again after a lost connection —
minted `req-1` a second time and produced an EXECUTE **byte-identical to the first**. F108:

> *A response names the bytes it answers, not which arrival of them. Two presentations of one
> request share every answer, so a party that kept an answer to the first (a `503
> session_closing`, a refusal, a result) can write it onto the second, and its signature and
> `request` both verify.*

⚠ **The trap is in the wording of the requirement.** go's relay reads *"go's caller already
mints a `request_id` per call, so the caller does not change"* — **true of 16 random bytes and
false of a counter that restarts.** A per-call counter satisfies the letter; the case the rule
exists for is a *new call on a new connection*, which is exactly where the counter repeats.

**Now `fresh_request_id()`: 16 random bytes, hex, on BOTH directions** (§4.1's symmetry gives the
reentry direction the same obligation). §4.2b item 8's requirement is *unique among its own
requests within their lifetimes, and unpredictable* — a sequence fails both halves.

**If another seat's ids are a sequence, F108 is live there too**, and nothing refuses a duplicate
id: the answer simply comes from the wrong presentation. Filed to py as `R-PY-REQID-1`.

---

## The envelope's name, and the wrapper the hashes do not cover (DRAFT 6/7, 2026-10-16)

**Symptom you arrive with:** a caller's wait never ends and the peer says it answered; or a
refusal carries the *right status under the wrong code*; or a gate row insists the peer dropped a
frame that it demonstrably sent.

### What `request` is now

**SHA-256 over the ECF array of the root's `content_hash`, then every `included` key in ECF §1.3
order, as a `system/hash` under `0x00`.** `entity_wire::envelope_name` is the single function;
`established_envelope_name` is the §3a gate that decides whether a responder may issue it at all.

**Issued only when** the envelope is canonical, its wrapper is closed, the root is an entity by
`put` step 1, and the root's `content_hash` **and** every `included` key bind. **Otherwise
absent — and an absent name ENDS NOTHING.**

⛔ **The reason the name could not stay the root's.** `included` carries the author's signature
and the signatures on its capability chain — *the things that decide the answer*. So two
envelopes with one root can earn different answers (F120): an on-path party copies request R with
the author's signature altered, the responder's honest `401` names R's root, it arrives first, and
the caller accepts it and discards R's real answer. **The caller reads *refused* for a request
that ran.** Reachable through a carrier on **any** binding, not only `plain`.

⚠ **This field was ruled three different ways in two days** — DRAFT 3 (name the root, nothing for
an undecoded one), DRAFT 4/F117 (the root's *recomputed* hash, whatever the refusal), DRAFT 6
(the envelope). We shipped F117 and a go validator row went red against it the same day, because
arch had already withdrawn the reading the row encoded. **Cite the draft and the ruling in code,
never the row that was green on the day**, and never revert a ruled build to make a stale row
pass.

### The closed wrapper has TWO halves, and one of them is easy to over-enforce

| position | rule | function |
|---|---|---|
| a **frame's** envelope | **closed** — `{root, included?}`, entities `{type, data, content_hash}`, `included` only with entries | `decode_envelope` |
| a `system/envelope` inside **`data`** | **open**, as content is (§2.10) | `decode_content_envelope` |

⛔ **§2.10's reason is that the content hash covers those fields.** The wrapper is framing, which
no hash covers, so a key there travels bound to nothing. That asymmetry is the whole ruling —
arch answered the open-type objection explicitly at §12d rather than leaving it to a reader, and
searched `specs/` in both corpora plus the extension `guides/` for any spec-defined wrapper key
before closing it.

⚠ **So closing both is a conformance defect in the other direction**: `core/tree`'s
`ingest_source_envelope` pulls an envelope out of a `params` field, and refusing an unknown key
there rejects a `tree:merge` the spec admits. **No cross-impl row of go's would catch it**,
because go measures what we refuse on the wire and this is content.

⭐ **Closed is the DEFAULT, and the open one must be asked for by name.** A new frame ingress that
does not think about which decoder it wants gets the safe one. The inverse — an opt-in
`decode_frame_envelope` — is go's own HTTP-live trap, where one receive path skipped the
whole-frame check and named envelopes it never established. Ours reach one choke point: TCP,
http-live, http-connection, session-link.

### F121's four shapes, and why the plant is the row

① a key in the envelope map · ② a key in the root's entity map · ③ a key in an `included`
entity's map · ④ `{root, included: {}}`.

**Each is canonical ECF, and each leaves every hash the name is computed from untouched** — so a
tolerant decoder computes the *honest* envelope's name for an envelope nobody wrote. Gate
`closed_wire_wrapper.rs::the_four_f121_shapes_are_refused` asserts that collision **first**, then
the refusal; without the first assertion the row is indistinguishable from ordinary input
validation. This tree decoded all four `Ok` until DRAFT 7.

⚠ **Fixture trap, measured:** an extra key must be **longer** than every defined key in the map
it joins, because ECF §1.3 orders by encoded length *first*. `"zz"` (3 encoded bytes) sorts before
`"root"` (5), so appending it produced a non-canonical map that was refused by the pass one layer
up — and every assertion below it would have been vacuous. `EXTRA_KEY` is 14 characters.

### ⛔ `included: {}` — the rule is right and arch's stated REASON is false (F122)

§12d: *"no request meets it honestly, since every request carries its author's signature in
`included`."* **It does not.** `renew`, `ping` and an unauthenticated read have **no author** and
so nothing to carry; this peer sends all three, each as `{root}`.

⭐ **The sound reason is one value, one encoding** — ECF's own principle applied to the wrapper.
*Absent* and *empty* are the same fact, so the wire gets one spelling for it. That holds whether
or not any honest request has an `included` map, which is why the rule survives its own false
premise intact. (Same rule as the optional-array one:
`a_node_serving_no_reflection_omits_the_key_entirely`.)

⚠ **How it propagated, which is the part worth keeping.** go's *relay* stated it correctly
(`-16-d` §1 names `renew`/`ping`/unauthored reads); arch's *ruling* stated it falsely. We read
go's sentence and then wrote arch's into a decoder comment, a gate row and a packet draft. py
found it, from their own tree, uncommitted. **A wrong reason propagates further than a wrong
rule** — a MUST gets built and a gate fires on it; a *because* gets pasted. **Check a ruling's
warrant with the same care as its MUST, and do not treat a relay as strictly lossy w.r.t. the
ruling it relays.**

### The hash-format table — we had the reserved-code arm wrong

| shape | code |
|---|---|
| a format code we do not run — reserved, unallocated, earmarked, **at any width** | `400 unsupported_content_hash_format` |
| a truncated or non-minimal varint, the format byte alone, a wrong-length digest for a code we **do** run | `400 invalid_request` |

⛔ **Measured, not inferred: this answered `invalid_request` at every frame ingress until
DRAFT 7.** `Hash::from_bytes` already distinguished the two; `decode_entity`'s
`map_err(|e| e.to_string())` one line later flattened them, so the per-cause code table could not
tell them apart. **No row saw it because every row asserted the `status`, and the status was
right.** `hash_from_wire` is the typed split; `WireError::UnsupportedContentHashFormat` is the
variant (a refusal whose *code* differs earns a variant — folding dispositions into one stringly
error is a defect, not tidiness).

⚠ **A reserved code's width in the §1.2 table is an earmark, not a fact about the code** — `0x09`
and `0x0A`–`0x1F` have no width at all — so `0x02` with a 32-byte digest is the unsupported code
and **not** a length complaint. §1.2's `peer_id` rule (`0.8.3.25`) on the hash axis; the same
shape as `key_type_is_allocated` vs `classify_form`.

⭐ **go had the complement wrong and this one right** (it read `0x80 0x00` as a one-byte code
until its DRAFT 7 cut); we had the varint right and the reserved code wrong. **Neither seat's fix list
predicted the other's defect** — drive the whole table at your own seat rather than porting a
sibling's list.

### The name's vector, and the ordering rule it is NOT allowed to inherit

go's known-answer vector reproduces here from our own construction, first run:

```
preimage  83 5821 00b573…caf9  5821 00223f…972e  5821 0084f9…5e38
name      0012fb05aeb4893c06681dea29017f57ee73399fea71c36342e419e1b20132fc2d
```

⚠ **go's packet labels the two `included` entities backwards** (`test/a` with `data = a1616e02`
hashes to `84f9…`, not `223f…`). The preimage and name are unaffected, because the array is
sorted by key.

⛔ **The keys are ordered by ECF §1.3 at the name site, NOT by `Hash`'s `Ord`.** The two agree
today only because our two format codes happen to sort the same way round as their widths — a
coincidence of the table, not the rule. A third format whose width does not sort with its code
would silently produce a name no other seat computes, and **a wrong name is a wait that never
ends, not a test that fails.** The mutation swapping the rules reddens **nothing** today;
`the_name_orders_keys_by_the_ecf_rule_not_by_hash_ord` exists as a tripwire for that future
format, and says so rather than implying coverage.

### ⛔ A rule that makes a response unobservable to a CALLER breaks every row that watched it through one

**This is the generalisable finding of the round.** DRAFT 6 requires a caller to **discard** a
refusal that names nothing. Four gate rows of ours observed exactly such refusals by awaiting
their own request — so they began timing out, and reported:

> *"the peer must ANSWER — a timeout here is a dropped frame, not a refusal"*

**which was true when written and is now a false negative whose own message asserts a real defect
this tree has shipped.** A reader would have gone hunting for a regression in the emission site.

⭐ **The instrument moves below the rule; the rows are not weakened or deleted.** Three options,
in order of preference:

1. **Read the socket.** `preadmission_refusal_vector.rs`'s `established_refusal` now writes raw
   frames at a `DialedSession` and reads the answer with `read_frame`. This measures what the peer
   *emits*, which is what §4.11 obliges, with no dependence on caller behaviour at all — strictly
   the better instrument. Its arm-(f) control still needs a genuinely **admitted** request, so
   the grant is recovered from the handshake response (`established_session_with_grant`).
2. **Use §3a's discard counter.** `RemoteConnection::discarded_responses()` moving 0 → 1 proves
   the frame arrived, parsed, verified under the peer's identity key, and was rejected *only* for
   naming nothing. Zero is the silent-drop defect. The spec asks a caller to keep this count for
   precisely this purpose, so it is an instrument the rule itself provides.
3. **Relocate the row** to the file that has the right instrument. The three non-canonical shapes
   left `merge_byte_fidelity_vector.rs` for `preadmission_refusal_vector.rs`, with both
   assertions each, because their *code* is unreachable from any caller API — only the status
   would have survived, and the code is what the row was for.

⚠ **A row whose failure MESSAGE encodes the old diagnosis is worse than no row.** When you
withdraw or move a rule, grep the failure strings of the rows that touched it, not just the
assertions.

---

## One `poll_write` is one transport message, so a frame goes out in ONE write

*(2026-10-19, found by `entity-core-go`'s `plain_hello_is_first_frame_in_the_clear`;
gate `one_write_per_frame_so_one_transport_message_per_frame` in
`core/peer/tests/channel_bindings_carry_a_session.rs`.)*

**Mechanism.** `entity_wire::write_frame` wrote §1.6's 4-byte length prefix and the payload as
two `write_all` calls. Above a §4.0 session the writer it is handed is `session_link`'s stream
adapter, where **each `poll_write` seals one transport message** — so every frame became two
messages and **the first carried nothing but the four length bytes**. The responder's `hello`,
which §4.1 makes its first frame, therefore arrived in the *second* message of the session.

**Why nothing here could see it.** §4.0 says a `DATA` body is *"bytes of the §1.6 frame
stream"* — a byte stream, not a frame-per-message mapping — so a frame spanning messages is
**legal**, and `read_frame` reassembles by `len16` without noticing. Every same-side row passed.
It is also invisible to two of the three bindings' cross-impl checks: over `ecs` the checker
decrypts and reassembles before matching, and over `tls13` the check asserts an *absence* (no ECF
on the wire). Only `plain`'s **positive** assertion — *the first transport message is a `DATA`
carrying the hello in the clear* — reads the granularity at all.

⛔ **The generalisable rule: when a lower layer turns writes into units, the number of writes is
part of the wire behaviour.** It does not appear in any type signature, no round-trip test can
see it, and "legal" is not the same as "what the cohort's checks assert".

⚠ **The receive side stays permissive.** A frame spanning messages is still legal to *receive*
and `read_frame` still reassembles; only the writer changed. Narrowing the reader would have been
the over-enforcement direction of one finding.

⚠ **It cost a message per frame on every binding**, `ecs` included — so this was an efficiency
defect too, and the fix halves the transport-message count for every `authenticate`, EXECUTE and
response. The fix costs one copy of the payload; a vectored write is not available, because the
session adapter cannot implement `poll_write_vectored` without framing knowledge it deliberately
does not have.

**Instrument.** The row asserts the **message count**, not the bytes: a payload comparison passes
under either framing. `SessionReader::message_count()` exists for this, and §4.0 defines the
counter (*"the count of messages in that direction from zero"*).

## §4.0 `Close` — three steps, and two of them have no instrument until you build the trigger

- ⛔ **Step 1 needs an ACT to hang on, which is why step 2 was built here and step 1 was not for
  six days.** §4.0: *"A peer that **intends** to close stops admitting: a later EXECUTE is refused
  `503 session_closing`."* Step 2's trigger is the response channel draining — a condition the
  transport already has — so it landed on its own. Step 1's subject is *a peer that intends*, and
  intent is an operator decision: `Peer::begin_close()`, peer-wide (the sentence's subject is the
  peer, not a socket). A peer that simply stops reaches every counterparty as step 4's
  **truncation**. ⚠ **Idempotent and one-way**: a peer that resumed admitting would have told a
  caller *not admitted* about a session it then kept using, and by then the caller's resend is a
  **new request** (§4.2a).
- ⛔ **The refusal's PLACEMENT is the rule, and §5.2's ladder states the discriminating pair.**
  After *session not established*, **above member types** — so an EXECUTE with a mistyped member
  is `400 invalid_request` on an open session and `503 session_closing` on a closing one, which
  §5.2's floor row says in terms. One frame, two sessions, two answers; a row driving only the
  closing case passes with the step anywhere in the ladder. ⚠ **Named, which is the opposite
  disposition from the drain's**: §3.3's *"the drain's `503 session_closing` may read none"* is
  about a refusal that read no `request_id`. *"Nothing in the request is judged"* bounds what you
  may READ, not what you may NAME.
- ⛔ **Step 3's two facts were ONE OBSERVABLE here, and the reason is the `AsyncRead` contract.**
  `SessionReader::recv_closed` was a private `bool`; `poll_read` returns `Ok(0)` for a received
  `CLOSE` **and** for a truncation — which is correct at that layer, since inventing a
  session-layer error would be a byte sent on a session that is over — but it left the fact
  trapped in a field the reader task owns. Every clean close therefore reported *outcome
  unknown*, the weaker of the two answers. Now a shared `Arc<AtomicBool>` read through
  `CloseDisposition::read(close_received, channel)`.
- ⛔ **The BINDING decides, and this is one of the core's three places that reads whether a
  binding is secure** (§4.0a names *"what a received `CLOSE` proves"* as the second of three).
  Over `plain` anyone on the path can write a `CLOSE`, so it ends the direction and proves
  nothing more. ⚠ **Both halves are needed and neither is enough**: a peer answering *not
  admitted* from the flag alone invites a resend of work that may have run — the direction that
  loses data — and one answering *unknown* for every clean close makes every correct caller pay
  for a round it did not need. **Drive all four cells**; three of the four answer the same way, so
  a row driving only `close && secure` passes against a peer that ignores the binding entirely,
  and *"a `CLOSE` means not admitted"* is the honest reading that peer would have.
- ⚠ **Still open: step 2 on the DIALER side** (`R-CLOSE-1`). `perform_connect_with_dispatch` boxes
  the `SessionWriter` as `AsyncWrite`, which **erases `send_close`** — the one §4.0 affordance not
  reachable through that trait — so a dialed session still ends as a truncation. go's R-5 scoped
  us to steps 1 and 3; this is ours and it is named in the packet rather than implied.

## §4.2a — `expires_at` is owed by the AUTHOR, on the binding that ran

- ⛔ **Every request this peer authors over a binding that is not secure carries `expires_at`, and
  one over a secure binding carries NONE.** §4.0a: over `plain` *"a request can be presented again
  within its signed lifetime (§4.2a)"*. Both arms matter: a fix that authored a deadline
  unconditionally passes a `plain`-only row and is wrong, because ONE VALUE ONE ENCODING makes
  *no deadline* an absence rather than a far-future number.
- ⛔ **Authored at `send_execute`, this crate's ONE outbound authoring path** — the same reason
  the bare-connect fix lives there. A fix at `Peer::execute` leaves the sub-dispatch path
  authoring without one, and the subscription delivery go's row actually drives **is** a
  sub-dispatch. `RemoteEndpoint::channel()` exists so the authoring site can see what it is
  sending over; it defaults to `ecs` for the endpoints that run no §4.0 session (the §6.11(b)
  reentry endpoint answers over a session the other side established; the HTTP endpoint has
  none), because no registered non-secure binding reaches either.
- ⚠ **`AuthoredTerms` existed with no caller for as long as the comment explaining why was true.**
  *"`ecs` is the only binding we serve … the door exists because the day either changes — `plain`
  …"*. That day was our own commit of the day before, and the comment then read as a reason not
  to look. `TESTING-AND-EVIDENCE.md`'s deferral-comment rule, applied to a doc comment on an
  **unused type** rather than on a test: **the enabling change can be a sibling commit, so the
  trigger to re-price a deferral is "did anything it names become true?", not "did I touch this
  file?"**

## ⛔ A HAND-WRITTEN DESCRIPTOR LAGS ITS STRUCT, AND KEEPS A WITHDRAWN REVISION'S MEMBERS (2026-11-14)

**Symptom.** go's `type_system_*_match` WARNs against us. They are open-type-tolerable, so they **accumulate while
every category reads green**: twelve at `074f5b8`.

**What they were** (read member by member against the landed text; our go `-14-a` §3):
- **On five, our code matched the spec and only `core/types/src/core_types.rs` lagged**: relay forward-request
  `expires_at`, advertise-limits `max_retention_ms`, pending-binding `transports` typed as strings over a `Vec<Hash>`,
  renew-request's required `nonce`/`issued_at`, and continuation's `round_id` members.
- **On three, the descriptor kept members a withdrawn revision added**: `revoked_by` and `expires_at` on revocation,
  `audience` on multi-granter (post-`0.8.3.25` rev 5–8, deleted by rev 12 `d46f852`), and `now`/`bound` on error.
  `MultiGranter::validate` had already dropped `audience` for rev 12; the descriptor two files away had not.
- **go had weakened its own descriptor to match ours** (`core.go` overrides renew-request's `nonce`/`issued_at` to
  optional *"to match Rust + Python"*). A WARN can be **cohort-consistent and wrong on both sides**.

**Rule (candidate).** When a revision withdraws a member, grep the **descriptor** as well as the struct and the
reader. ⭐ **The check this should become:** `connect_types_match_3_8.rs`'s closed member set, widened past the
connect types to every descriptor whose struct exists. Until then, `validate-peer -category type_system` A/B is the
instrument, and a WARN there is read against the spec, never against go.

## ⛔ THE THIRD FORMAT: ACTIVE — framing follows the CONNECTION (G-22d-1, 2026-11-22)

**Symptom.** A peer started `--hash-type sha384` is refused `400 invalid_request` at `authenticate` by
every go peer at go `6bd9be7f` or later (liveness, network and relay passes go PARTIAL), and go's PASS 9
says *"root and signature at 0x01 on a 0x00 connection"*. Every same-format run is green.

**Cause.** §4.5a has three formats, not two. **Pinned** (floor): the identity, the first frame, and
`authenticate`, **root as well as params**. **Active**: every EXECUTE / EXECUTE_RESPONSE root and the
signature over it. **Home**: content. We had pinned and home. Framing used `Entity::new`, which is the home,
so a SHA-384 home negotiated down to SHA-256 framed at `0x01`. Step 4 judged only `params`, so go's probe
(which re-authors the root alone) was admitted. Four separate sites, all fixed at `27977d4`: `sign_response`,
`build_authenticated_execute`, `build_connect_execute`, and the two pre-negotiation defaults
(`set_local_advertisement`, the dialer's `AuthenticatedSession`).

**Enforcement.** The format is a required parameter everywhere framing is built, and
`RemoteEndpoint::active_hash_format` has no default. Gate `the_wire_surface_follows_the_active_format.rs`
runs in its own process at a SHA-384 home, and each row first asserts the posture (negotiated below the
home). Eleven mutations were all red. ⚠ **Not rowed at two formats:** the dialer answering over its own dial,
and the renew / keepalive / reentry-grant builders.

**Open, information only (G-22d-3, §4.5a item 5).** The handshake grant mints under the active format and
refuses a cached token of another format. **Deliver tokens (`generate_result_deliver_token`), the
CAPABILITY extension's mint and COMPUTE's grants author under the home (`to_entity()`)**, so on a
negotiated-down connection they would carry a home-format chain. Unbuilt; go has not audited its side either.


## ⛔ A cached blob hash is a blob of the bytes under SOME chunking, so a different hash is not a change (2026-11-25, CS-6)

**Symptom:** go's `local_files.remote_write_of_equal_bytes_under_fixed_chunking_is_skipped` is red
while our cold-cache CS-6 row is green. The file is rewritten with its own bytes. **Mechanism:**
the stat cache records whatever blob the last road computed. After a `write` that is the local
default (FastCDC, 1 MiB). After an unchanged read it is the bound blob, under its own chunking.
A remote blob of the same bytes under fixed chunking is another hash, and the reverse write took
*cached ≠ incoming* for *definitely a write*. **Rule:** a differing cached hash settles *differs*
only when the cached blob was chunked the way the incoming one declares. Otherwise recompute at the
incoming blob's parameters (C4). The same holds for L-2: compare under the **bound** blob's
chunking (`bound::unchanged`), never the local default. go found the same and keyed its cache on
chunking. **Enforcement:**
`cs_6_a_warm_stat_cache_under_another_chunking_does_not_settle_differs`,
`unchanged_is_judged_under_the_bound_blobs_chunking_not_the_local_default`.

## ⛔ A retry bound that counts every round reads PROGRESS as failure (2026-11-26, K1 step 1)

**Symptom:** a large transfer fails with `502 remote_fetch_failed` (*did not arrive whole*) or
`EnsureClosureError::PendingSync`, and the remote holds every byte. **Mechanism:** `pull`'s
`fetch-entities` loop had a fixed cap of 32 rounds, and `ensure_closure` counted every round toward
its bound of 8. While responders were unbounded, rounds followed trie depth and neither limit was
ever reached. A responder that stops at the frame budget and **defers** the rest (the `deferred`
proposal, D-1) adds rounds as the set grows past the budget. On a small-frame connection both limits
were hit while every round was still receiving. **Rule:** bound a re-ask loop by **progress**:
end it when a round receives nothing it asked for, and count only those rounds toward a retry
bound. D-2 guarantees progress, so the loop still ends. An entity the responder lists as
`too_large` is terminal **on this connection**: stop and say so, never re-ask. **Enforcement:**
`a_pull_completes_a_closure_deferred_one_entity_per_response`,
`ensure_closure_completes_a_set_deferred_one_entity_per_response`, and the two `too_large` rows.

## ⛔ A budget checked on the handler's RESULT is not the FRAME (2026-11-27, K1 step 2)

**Symptom:** go's `defer_fetch_entities` fails with `frame too large` at a peer whose in-process
budget rows are green, or a response refused for size only once the peer holds large content.
**Mechanism:** `fetch-entities` placed its entities exactly at the budget, and its rows asserted the
handler's result, which was right. Below the handler, `build_execute_response_with_included` put the
result inline **and** in the envelope's `included`, since the first release, so the frame was twice
what the handler budgeted (31 MB for a 15.7 MB result). Content `get` hid it: its entities ride in
the frame's `included` and its result is a small list. go and py never copied the result. Core
§3.1 reserves the outer `included` for protocol entities. **Rule:** a size rule is a rule about the
**frame**, so measure it at the frame: go's `validate-peer` row, or an encoded response. The
handler's return value is not where the rule lives. This is *a row that calls the checked function
cannot witness the call site* (`AGENTS.md`), with the encoder as the call site. **Enforcement:**
`a_response_carries_its_result_inline_and_not_in_included` (`core/protocol`); go's
`defer_fetch_entities` and `defer-content`, A/B against the parent (`CONFORMANCE-GATES.md`).

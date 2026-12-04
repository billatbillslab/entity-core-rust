# Tests, mutations, and what counts as evidence

> The difference between a test that passes and a test that measures something: controls, mutations actually run, fixtures your own codec cannot author, and the boundary a row crosses.

Working memory for `entity-core-rust`, indexed from
[`INDEX.md`](INDEX.md). Entries are **findable by symptom** — the bolded lead
sentence is the shape you arrive with. Each carries its mechanism, its
enforcement point, and its provenance (the promotion ladder needs the source
commit; that is provenance, not session narration).

**An entry that could become a check SHOULD become one — and is then deleted
from here.** Memory is where a finding waits while it is still only prose.

## A gate keyed on a call-site SHAPE is only as wide as the shapes enumerated in it

**The instance list, relocated from `AGENTS.md` 2026-10-21** (the rule stays there; the evidence
lives here). Each is a gate that **passed** while the defect it exists for was live, or printed a
**false GONE**:

| the shape the scanner lacked | what it cost |
|---|---|
| `error_message:` as a second carrier of a code | a live code invisible to the freeze |
| a refusal returned as a **tuple** | two live codes hidden while the scan printed `NEW: []` |
| an F160 sweep written over **signatures** | blind to a selected **identity**, one step above the loop |
| a **path-qualified** `CODE_*` constant | the one case the scanner's constant table exists for |
| F160 needles written over **identities** | blind to a selected **capability token** — the reentry grant, 2026-10-21 |
| a signature-pointer writer spelled `set_with_context(`, `put_at(`, `signature_pointer_path(`, a `format!` path, or a path held in a **local** | **seven** direct writers `signature_bind_sites.rs` passed, one binding unverified bundle data — post-`0.8.3.30` C, 2026-10-29 |
| a bare `(status, code)` **match-arm tuple**, and a local `refused(status, code, …)` | `keep`'s two new codes, and a pre-existing `500 ingest_io_error` defined nowhere — `status_code_vocabulary.rs`'s seventh carrier, 2026-10-29 |
| a `CODE_*` constant **defined in more than one crate**, resolved tree-wide **by name, first match** | QUORUM's own `CODE_INVALID_REQUEST` respelled `"invalid_quorum"` and every gate stayed green, reading relay's `"invalid_request"` instead. Found only by mutating the new per-crate slot gate (companion DRAFT 14 item 47, 2026-11-04); a file's own constant now wins in `codes_at_sites` |
| a **build lane** that names the crates it compiles, and a crate whose cross-target half no lane named | `entity-local-files`' vocabulary became wasm32-portable (K-12, 2026-11-05) and `make wasm` never built it: a native import planted in `types.rs` left the old lane green. The lane now names the crate; mutation-checked both ways |
| the store contract suite **called by name**, case by case, in each backend's own test module | a case added to `test_suite.rs` ran on whichever backends someone remembered, and the browser stores ran **none** of it until step 5 (e) (2026-11-19). Now two closed lists every backend runs (`run_content_cases`, `run_index_cases`) and a gate over the file's own `test_*` names: `every_case_is_in_a_list_every_backend_runs`, mutation-checked |
| a sibling's wire row that drives only a **literal** `deliver_to` | CONTINUATION §3.6a's pattern (`*` in path or operation) live at our seat while go's `deliver_token_names_one_handler_path_operation` PASSED on our parent; the pattern arms are in-process at go, so no wire row measured it at any seat (2026-11-09, G-09a-1; asked of go) |

⚠ **A widening can silently narrow.** Bounding `rsplit("::")` to the whole remainder rather than
to the token took **twelve** frozen codes out of the scan in one run — the edit read as a
widening and the file still said the rule held. When you touch a matcher, print the match COUNT
before and after and put the floor in the gate.


- **A scanner that matches call-site shapes goes blind to a carrier nobody listed, and
  prints byte-identically to a clean run.** *(Candidate: bit us once, 2026-10-07, building `C-1`;
  the gate is `status_code_vocabulary.rs` and the carrier was `CascadeHalt`.)* `status_code_vocabulary.rs` enumerated **three** ways this tree spells a
  refusal (`error_entity(`, `bad_request(`, `STATUS_X, "code"`) and the tree had **four**:
  `CascadeHalt`'s single message field was read as the wire `code` by `core/tree`'s
  `build_partial_result`. So `cascade_depth_exceeded`, `cross_peer_cascade_depth_exceeded`
  and two `format!("invalid path: {e}")` **sentences** were live `code` values the gate
  never saw — one of them defined in no specification, which is precisely the class the
  gate exists to catch. ⚠ **The `sites >= N` floor cannot detect this**: adding a carrier
  raises the count and omitting one never lowers it, so the floor guards against the
  extraction *breaking*, not against it being *incomplete*. Enforcement: the needle list
  gained `error_message:`, and `CascadeHalt` gained a `wire_code` field so the compiler
  found all eleven construction sites — the shape that also fixed two sentences and one
  `"{code}: {message}"` concatenation reaching a peer's branch field.

## An inventory beats an analysis when the rule is not greppable

- **A gate that flags 15 correct sites to catch 2 is a gate somebody deletes — freeze the
  SET and make each entry justify itself instead.** *(Candidate: bit us once, 2026-10-07, building S-11;
  the gate is `signing_oracle.rs`.)* S-11's rule is *"a signer is never handed a bare hash: it obtains the
  entity … recomputes its content hash."* The first gate for it looked for
  `.sign(&<x>.content_hash.to_bytes())` and flagged **17 sites of which 15 were fine** —
  nearly every one binds the hash a line earlier and signs the local, which no syntactic
  rule can see without following the binding. K-16's own wording is the way out: it
  *"enumerates the signing operations a peer **declares** it exposes."* Enforcement:
  `signing_oracle.rs` freezes the set of files containing `.sign(`, each with (a)
  entity-derived / (b) domain-tagged / (p) local pass-through and why; a new one fails the
  gate and the author must answer the question. **Same trade `status_code_vocabulary.rs`
  makes: the check moves the question from "did anyone think to ask" to "the build
  asked."**

- **A liveness floor has to be keyed on something that cannot legitimately become zero.**
  *(Same day.)* `signature_bind_sites.rs` first asserted `total_sites >= 1` *"because it
  must at least match the choke point itself"* — and that premise was **false**: the choke
  point computes the path into a local and writes it later, which is exactly the shape a
  *bypassing* site does not have. The floor fired on a correct tree. It is now a positive
  control (`the_detector_matches_a_bypass_and_ignores_a_read`), which is a claim the
  detector can actually be held to.

- **A file that documents the shapes a scanner matches gets scanned.** *(Bit us twice:
  `status_code_vocabulary.rs` on its own first run, then `signature_bind_sites.rs` and
  `core/store/src/lib.rs` on 2026-10-07.)* Quoting `STATUS_X, "code"` in a doc comment
  reported a code the tree does not emit; quoting `location_index.set()` beside
  `invariant_signature_path` reported two offenders that were prose. ⚠ **The second time,
  the fix was to make the SCANNER strip comments and inline `#[cfg(test)] mod tests`**
  rather than to write the comments around it — a scanner that cannot be documented near
  is a scanner whose documentation moves away from it.

## A predicate that reads like a guard and evaluates to a constant

- **`chain[0] == token` in a walk that STARTS at the token is `true` — and a guard that is
  always true passes review, passes the row that drives its own subject, and is switched
  off.** *(Candidate: bit us once, 2026-10-07, in
  `try_case_b_revoke`.)* Rev 5's Q-11 (*a multi-granter
  constituent may revoke only the root*) was implemented as
  `target_is_this_link(&chain, &token)`, comparing the chain's **first** element to the
  token. `collect_authority_chain` starts at the token, so every chain satisfied it, and
  any constituent of a K-of-N root could revoke any link below it — one of N vetoing a
  grant the threshold exists to protect. Found by `entity-core-go`'s
  `multisig.constituent_revoke_below_root_denied` (*"ACCEPTED (200)"*), not by any local
  test, because the test that drives the root itself passes under both readings.
  Enforcement: compare **this** element (`entity.content_hash == token`), and when a guard
  is an identity check over a collection, say which element and why.

## A test edited beside the behaviour witnesses nothing

- **A fix that rewrites its own test's expectation has destroyed the evidence that it is a
  fix — the mutation still goes red, and it goes red against the new belief.** *(Candidate:
  bit us once, `aaa591e` → `cf570b2`, caught by the cross-impl gate in the same session.)*
  Cohort item R-4 said `is_revoked` scans where the spec mandates an O(1) index. Implemented
  as written; the fixture that filed a revocation the old way was updated to the new way in
  the same commit; `entity-registry` went 77 green and the mutation *did* bite. All of it
  was worthless: go's `registry.v6` writes a revocation at the own-hash path via `tree-put`
  and requires exclusion, so the index-only reader was **non-conformant**, and the armed gate
  scored 1586/**1F** where the same gate had scored 1587/0F an hour earlier. **A mutation
  proves a test is coupled to the code; it cannot prove the test asserts the right thing** —
  and a test edited in the same commit as the behaviour is not an independent witness of
  anything. **Enforcement:** when a change alters *what a test asserts* rather than whether it
  passes, the in-tree suite is downgraded from evidence to a smoke check — run the cross-impl
  instrument (`scripts/validate-complete.sh <impl>` in core-go, not a bare `validate-peer`)
  **before** reporting the item closed, and say which fixtures you rewrote. The bare run is
  not the instrument: it prints posture noise for every impl and says so itself.
  **Applied as written, 2026-08-20 (`6c889df`), and it stays a candidate** — by the outcome
  the rule predicts, not by a second bite. REGISTRY v1.19's §4.1b classifier inverted two rows
  of our own in-tree table (`alice` broad→narrow, `*.lab` narrow→broad), so the rewritten table
  could not witness itself. What settled it was **mutating on the wire**: revert the classifier,
  **rebuild the peer**, score it — `registry` 17/18·1F. Two things the run added. First, the
  mutation is evidence only if the harness rebuilds from the dirty tree; check the build line
  (`peer-manager` prints `working tree dirty at <sha>`) or you have mutated a binary nobody
  re-made. Second, and cheaper than it looks: `peer-manager start --type rust` +
  `validate-peer -category <one>` is a ~2-minute loop, so *"the cross-impl instrument is too
  slow to mutate against"* is not true for a single category and should not be offered as a
  reason. `validate-complete.sh` is the **gate**; the single-category start/stop is the
  **probe**, and it is what turns a PASS into a measurement.

## Unobservable branches

- **An unobservable branch is not shipped, even when it is "obviously" faster.** *(Same
  session, same entry's other half.)* Fixing R-4 by consulting the index *first* and falling
  back to the scan looked strictly better. Mutation: delete the fast path — **no test failed**,
  because `by-target/{hex}` sits *inside* the scanned prefix, so the keyed lookup can only find
  what the scan finds. A branch that reads as covered and cannot fail is worse than its
  absence: it is an unmeasured claim in the shape of an optimization. Ship the scan, pin the
  containment that makes the fast path pointless (`revocation_by_target_is_inside_the_scanned_prefix`),
  and let it fail loudly if the two paths ever diverge.

## Fixtures your own codec cannot author

- **A byte-exactness claim tested with a value your own codec authored proves nothing — the
  fixture must carry a field the codec cannot emit.** *(Candidate: bit us once, caught by the
  mutation before landing, §4.3 `set-resolver-config`.)* "Stores the submitted bytes verbatim"
  and "re-encodes the decoded struct" are **the same address** for any value the codec models
  completely, because `to_entity(from_entity(x)) == x` is exactly what the round-trip test one
  file up already asserts. So a `assert_eq!(got.content_hash, submitted.content_hash)` over a
  config built by `ResolverConfigData::to_entity` is green under both implementations, and the
  mutation *"replace the verbatim store with `config.to_entity()`"* survived it. What separates
  them is a **forward-compat key** — `schema_version_2027` here, the shape §4.2 exists to permit
  — which the decoder ignores, the encoder cannot produce, and a re-encoding peer silently drops.
  Same shape as the ratified probe rule and pointed the other way: there, the probe must carry
  every field the *write* will; here, the fixture must carry a field the *codec* will not.
  **Enforcement:** any test whose name or assertion says *byte-exact* / *as written* / *verbatim*
  owes one unmodelled key, and the mutation to prove it (`set_resolver_config_stores_the_
  submitted_bytes_and_get_returns_them`, whose modelled rows pass the re-encode mutation and
  whose last row is the one that fails).
  **Broadened 2026-08-20, and the second shape is a DECISION rather than a storage path** —
  *"byte-identical" in a spec MUST is a comparison whose answer is a security verdict, and the
  same decode-then-re-encode loss becomes a fail-open instead of a hash mismatch.* §4.3's
  pin-delta is that shape: the predicate decides whether a write needs pin authority, so a
  decoded compare that drops a §4.2 forward-compat key reads a changed pin list as *"no
  change"* and rewrites the registry's most privileged row under `registry-configure` alone.
  We read the word literally and compared raw field bytes; **core-go's typed-struct decode did
  not, and that is where it bit** (go `f44ed4d`, mutation-verified). Arch adopted the reading
  into R-27 §5 rather than ruling it, because *"the operation name and the byte rule are the
  two halves of one check."* **Provenance stated exactly: this did not bite us a second time —
  we found it in a sibling.** So the rule is broadened on evidence but stays a **candidate**
  in this implementation, per the ladder. **Enforcement, the new half:** when a spec MUST turns on
  *byte-identical* — or you are comparing two encodings of the "same" value to reach an
  authz / dedup / change verdict — extract the **raw field bytes**
  (`entity_wire::cbor_map_field_raw`) from both sides; never compare decoded structs.
  Grep for `from_entity(` on a value that feeds a comparison rather than a read. Teeth:
  `a_pin_field_this_codec_does_not_model_still_counts_as_a_pin_change`, which is the one row
  of that suite the decoded-compare mutation fails.
  **And the corollary the same packet taught: a green in-tree suite cannot see this class at
  all.** Our own codec never emits the unmodelled key, so only a hand-built forward-compat
  fixture — or a sibling's peer — can bite. That is the same *"cross-impl FAIL is the true
  signal"* shape as the invariant-pointer path, and it is why the fixture rule above is written
  as *the codec cannot emit it* rather than *the codec does not use it*.
  **Broadened again 2026-08-21, and the third shape is the cheapest to write and the hardest to
  see: a test whose EXPECTED value is computed by the code under test.** NETWORK §6.5.3's
  hex-strictness item routed as *"`BuildContentURL` must render `hex(h.Bytes())`, not
  `hex(h.EffectiveDigest())`"*. Our builder was already right — but the test guarding it was
  `assert_eq!(content_url(base, &h), format!("{base}/content/{}", h.to_hex()))`, which compares
  the builder against **the very function the builder calls**, so any mutation of the shared
  helper moves both sides together and the assertion cannot fail. Measured, not assumed:
  mutating `Hash::to_hex` to the digest-only form — *the precise shape core-go shipped* — leaves
  `url_construction_matches_http_live_routes` **green** and reddens only the new property test.
  A round-trip is not a claim about bytes; it is a claim that the encoder and decoder agree,
  which is exactly the thing that is true under both implementations. **Enforcement:** a test
  whose expected value invokes a helper the implementation also invokes is a tautology — assert
  the **property** instead (here: the hex begins with the format-code byte and its length is
  `2 + 2*digest_len(format)`, exercised at **two** formats so a hardcoded 66 fails the SHA-384
  row), and **run the mutation on the shared helper, not on the caller** — mutating the caller
  alone makes a tautological test look like it bites. Teeth:
  `content_url_hex_is_the_full_wire_form_at_every_format_width` (`published_root.rs`) and
  `content_url_hex_width_follows_the_format_byte_at_every_layout` (`storage-substitute-http`).
  **Provenance stated exactly: no defect escaped here — what the mutation caught was the test
  being theater**, so this stays a **candidate** rather than promoting the entry.
  **The sweep that same rule's boundary demanded, and what it found.** SPECIFICATION-FORMAT
  §8.4.5 states its own enforcement point — *"grep a draft for `33`, `66`, `49`, `98`,
  `hex33`, 'fixed-length'; every hit is either a worked instance labelled as one, or a
  defect"* — and the boundary is **every site that pins a hash width**, not just the routed
  http-poll routes. Run over our tree it surfaced two genuine ones the routing did not name,
  both invisible while one algorithm ships: `revision::is_prefix_config_path` gated on
  `rest.len() != 66 + "/config".len()` while its **own writer** emits format-relative
  `Hash::to_hex`, and `store::opfs`'s replay framed the head hash at a fixed 33 while
  `encode_entity_record` writes variable-length `Hash::to_bytes`. **Both are a write-shape /
  read-shape asymmetry inside a single file** — the inverse of the by-target index bite below,
  and closer to home, because there is no sibling to blame and no cross-impl check that would
  ever see it. When a routed item is about a hash's *encoding*, run §8.4.5's grep before
  reporting it closed.

## Comments that stop anyone driving a branch

- ⛔ **A comment can state a REASON the attack is unbuildable, and the reason can be false — then
  it is the proof nobody re-checks.** *(2026-10-21, F167; the third bite of this entry and the
  sharpest, because the comment was not a deferral but an ARGUMENT.)* `core/tree`'s D-17 row 5
  (*"a verified binding is never displaced"*) tested the refusal with an idempotent re-put and
  said why it could do no better: *"Ed25519 is deterministic, so a second signature by the same
  key over the same target is byte-identical — the displacing candidate has to come from a second
  key, which is also row 3's wrong-signer case."* **Both sentences are true and the conclusion is
  false.** The displacing candidate needs different bytes in the signature **entity**, not a
  different signature: the same bytes relabelled under a same-key `system/peer` (one extra data
  member) are a different entity that derives the same peer-id and lands on the same slot. The arm
  therefore had no adversarial row, judged the occupant by `occupant.signer == sig.signer`, and a
  `tree:put` at a held slot answered **`200`** where DRAFT 3 item 2a wants `400
  signature_path_conflict`. go read the same source for item 2a and called it **conforming**; go's
  own wire row (`security.signature_ingestion_skips_a_held_slot`) failed it here.
  **What to take:** a comment of the form *"X cannot be constructed because Y"* is a **claim about
  the attacker's options**, and it ages exactly as badly as a deferral. Re-derive it rather than
  read it — and prefer writing the row that would refute it, which here was twenty lines.
  Keystone's cause B (*an input nobody pictured*) and its rule — **an adversarial input carries
  every property but the one under test** — are the general form; this is the instance where the
  tree had written down, in prose, the reason not to look.

- ⛔ **A comment can say a MUST RUNS when nothing implements it** *(2026-11-04, companion DRAFT 14
  item 46; go found the same shape in its own tree the same day, go `-11-03-g` §3).*
  `process_attestation`'s publish arm said *"the substrate validates K-of-N for quorum entities
  itself; we just cache"*, and `seed_contact_quorum_publish_cache`'s doc named *"the fail-closed
  K-of-N gate as the trust anchor that catches divergence"*. **Nothing verified the publish, and
  nothing tied its quorum to the handle**: any quorum seeded any handle, last write won, and §9.4
  then accepted that quorum's recovery. go's comments claimed §9.4 ran *"via fail-closed"*, and
  go had no `seed_contacts_cache` at all. **What to take:** answering *"check yours"* means
  **opening the function and tracing the value** (A1), never reading its doc. A comment naming a
  protection is a claim with the same expiry as a deferral. Enforcement: `item46_*` rows, each
  confirmed red against its planted defect.

- **A comment explaining why a surface is UNTESTED is a standing instruction not to try, and it
  never expires on its own — re-price it before you believe it.** *(**Ratified 2026-09-11**: bit
  us twice, and the second time the comment was in a CONFORMANCE CHECK rather than in our own
  test tree — see the end of this entry.)* `handle_pull`'s three
  test rows sat under *"End-to-end behavior requires a wire-connected remote peer and is exercised
  by the cross-impl probe."* True when written. The consequence is that every row drove a
  **precondition** failure — missing `remote`, absent `execute_fn` — and the entire path *past* the
  outbound dispatch had zero coverage, which is where REVISION §4.4.8's `remote_empty` answered
  `500` for as long as it has existed, behind `revision 103P/0F` on the wire. What it actually took
  to reach the branch was a stub `execute_fn` returning the envelope an empty remote sends: about
  fifteen lines. **The comment was not wrong, it was load-bearing** — it answered the question
  *"why is this untested?"* convincingly enough that nobody re-asked it, which is the same failure
  mode as a code comment citing a superseded proposal, one directory over and pointed at the test
  suite instead of the implementation.
  Note the second half, because it is what makes this cheap to enforce: **the deferral named a
  substitute — *"exercised by the cross-impl probe"* — and no probe existed.** A category can be
  green at 103 rows and touch none of the branch, and the comment is what stops you checking.
  **Enforcement:** grep the test tree for deferral prose (`requires a wire`, `covered by`,
  `exercised by`, `end-to-end`, `integration only`) and for each hit answer two questions in the
  diff you are already writing — *does the named substitute exist and does it drive this branch?*
  and *what would a stub cost today?* If the substitute cannot be named as a **row**, the surface
  is untested and the comment should say that instead. Same rule as *"a declared exclusion whose
  ground is 'nothing installs it' is a gap wearing an exemption"*, applied to a deferral rather
  than an exclusion.
  **Second bite, and it ratifies the entry by moving it out of our own tree: the deferral was in
  a CONFORMANCE CHECK, so the surface it left untested is the whole cohort's — and the check
  carries the vector's `[MUST]` while measuring something else.** `CORE-TREE-LISTING-1` is §6.3's
  cap-coverage listing filter (*"entries for which `check_path_permission` returns DENY MUST be
  omitted… `count` MUST reflect the filtered count"*), in the `--profile core` set. core-go's
  `core_tree_listing_1` seeds two paths **with the connection's broad cap**, lists, and asserts
  **both appear** — a positive-presence assertion, so **a peer that filters nothing passes by
  construction**. Its comment declares the narrower scope honestly and names the substitute:
  *"a full cap-coverage filter test requires a narrowed delegated cap, which the broader security
  category exercises."* Grepped the harness: **no check anywhere asserts a listing entry is
  omitted.** The substitute does not exist, and the sibling whose tree it scores has no per-entry
  filter at all (`handleListing`'s signature takes no capability).
  **The half that is about us: the row was green against US too, and our filter is real.** A PASS
  there was never evidence of `handle_listing_filtered`; it was a return-shape check wearing a
  security vector's name, and we had cited it. **So the deferral rule binds a category name as
  well as a comment: before citing a vector ID as covering what its §9 row says it covers, read
  the check's ASSERTIONS** — `grep -n 'r.Run("<check_name>"' -A 40` in the sibling harness — and
  ask whether any arm could fail against a peer that does nothing. A vector whose every assertion
  is positive-presence cannot witness an omission MUST. This is the *"a green category is not
  evidence about a surface the category does not check"* entry one level finer: there the check
  was absent, here it is present, correctly named, and measuring a different property.
- **A precondition guard on a TEST FIXTURE can make the behaviour under test unreachable — and
  it reads as strictness, not as a hole.** *(Candidate: bit us once, 2026-09-09, found by a
  sibling's check scoring us FAIL for a reason unrelated to what it measures.)* 0.8.2.17's §9.1
  negative arm is driven by core-go's `origination.dispatch_outbound_ambient_refused`, which sends
  `system/validate/dispatch-outbound` **with the §7a.2a authority triple deliberately absent** so
  the sub-dispatch rides ambient authority. Our conformance handler *required* the triple and
  answered `400 invalid_params`, so the probe never reached the outbound branch: we scored FAIL on
  an arm that was correctly implemented and never entered. The 400 looked careful. It was
  unmeasurability — **a handler that refuses early makes its peer look strict and makes the thing
  under test unobservable**, and `400` and `403` are one word to a reader and two different facts
  to a check.
  Same family as the deferral-comment entry above, one layer out: there a *comment* stopped anyone
  driving a branch, here a *guard* did, and a guard leaves no prose for a reviewer to disbelieve.
  **Enforcement:** when a ruling adds an arm selected by the ABSENCE of a field, grep the fixture
  handlers on that path for a required-field check over the same field
  (`extensions/conformance/`, and any `--validate`-only scaffolding) — an absent-field 400 there is
  the arm's off-switch. And the fix owes a discriminator, because relaxing a guard and deleting it
  are one edit apart: **all-or-none**, with *partial* still refused
  (`a_partial_reentry_triple_is_still_a_malformed_request`, mutation-verified — collapsing the
  partial arm into the absent arm reddens the control and leaves the relaxed row green). Note the
  ladder position: this commit rewrote a test's own expectation, so per the rule above the in-tree
  green is a smoke check and the evidence is that control plus the cross-impl row.

## Attribution: which layer earned the green

- **A CROSS-IMPL oracle scores the UNION of your layers — when a rule can be satisfied at two
  sites, a green row says nothing about which one earned it, and the redundant one is an
  unmeasured claim.** *(Candidate: bit us once, 2026-09-11, caught by running the mutation the
  report would otherwise have asserted.)* `0.8.2.20`'s subject rule can be discharged at the
  dispatch **boundary** (narrow `resource.targets` to `effective_targets` once, so no handler can
  see a skipped target) or at **each handler** (`require_single_resource_path`), and the spec says
  so outright: *"this document does not mandate two sites."* We shipped both. core-go's
  `resource_effective` oracle then scored `6P/0F` — and **restoring the exact bypass arch flags in
  ⛔ capitals, `targets.first()` inside `handle_get`, still scored `6P/0F`**, because by then
  `rt.targets` *is* the effective list. Only disabling BOTH reddened `case_d_witness` (`5P/1F`);
  restoring the handler half alone with the boundary off scored `6P/0F` again. Three runs, and the
  one-line report *"the oracle confirms the selection"* would have been false about which code it
  confirmed.
  **Enforcement.** When a rule is satisfiable at two sites, run the mutation **per site**, not per
  behaviour — and if a site's mutation cannot be reddened by any cross-impl row, it owes an in-tree
  test that observes it *directly*. For the boundary that meant a probe handler which reads
  `targets[0]` **on purpose** (`the_dispatch_boundary_hands_the_handler_only_the_effective_targets`,
  `core/peer`): every conformant consumer draws from `effective_targets` and is therefore blind to
  whether the narrowing happened, so the only observer is a deliberately non-conformant one. Report
  the per-site result, never the category total — *"6/6 and here is which layer each row is
  attributable to"* is a different and more useful sentence than *"6/6."*
  **Ratified 2026-09-15, and the second bite is the inverse of the first: there the two sites were
  REDUNDANT and a green row could not say which earned it; here the two sites were
  COMPLEMENTARY — one per connection PHASE — and a green suite could not say that one of them was
  never entered.** §4.11's pre-admission refusal has two emission sites in this tree, because the
  serial writer task does not exist until the handshake completes: `write_preadmission_refusal` at
  the two hello/authenticate frame reads, and `send_preadmission_refusal` through `resp_tx` in the
  message loop. They share the `(status, code)` table — `preadmission_disposition`, one function,
  deliberately — and that shared half is exactly what made the split invisible. Six rows drove the
  handshake site; restoring the **exact pre-`0.8.2.25` bare close** on the message loop's read arm
  left all six **green**.
  **The tell is that a "shared helper" makes two sites look like one.** A single `fn` answering
  *what code* reads as the whole rule, and the half it does not answer — *who puts it on the wire,
  and on which socket half* — is the half with the phase-specific bug in it. Factor the decision,
  never the delivery, and then ask per delivery site what drives it.
  **Enforcement, and it is the same rule pointed at coverage rather than at attribution: a mutation
  that reddens NOTHING is a finding about the test set, not a no-op.** The first instinct on a green
  mutation is *"the two guards must be equivalent"* — which was true the last time this shape
  appeared (`extensions/tree`'s double refusal) and false here. Resolve it by naming the input that
  reaches each site and checking a row drives it; if no row can, build the driver. Here that meant a
  **tapping proxy** (`core/peer/tests/preadmission_refusal_vector.rs::tapped_pair`): a byte-level
  man-in-the-middle between a real dialer and a real acceptor, so a **forged length prefix** — which
  `dispatch_raw` cannot express, because it frames what it is handed — can be written at an
  **established** connection and the acceptor's answer read back. That is the raw-frame injection
  `entity-core-go` records as owed by their validate harness, and it is ~60 lines. Two fixture traps
  it cost, both of which silently pass a conformant peer: **a dropped half of a `tokio::io::split`
  signals no EOF at all**, so `drop(writer)` where `shutdown().await` is meant turns *"EOF part-way
  through a frame"* into *"a slow sender"* and the row times out against correct code — and a proxy
  must **propagate** that EOF rather than merely stopping its copy loop.

## Predictions are not results

- **Two written mutation predictions in one session were both WRONG, in opposite ways — so the
  rule is not "run the mutation", it is "do not write the sentence until the run is in the
  transcript, and when the answer surprises you, keep the surprise."** *(**Ratified 2026-09-13**:
  the *"a mutation WRITTEN DOWN but not RUN is prose"* entry has now bitten a fourth and fifth
  time, both inside one commit, so the enforcement moves from *run it* to *the recorded result is
  the artifact*.)* Both wrong predictions were about **which of two guards catches an input**, and
  both taught something the correct prediction would not have:
  - *"a `"*"` frame passes row 1 and fails row 2"* — **backwards.** `"*"` fails closed at this
    matcher: `canonicalize("*")` is `/{local}/*`, and `matches_scope` compares it **as a value**
    against each grant's include patterns, so it matches a grant whose `handlers` is `*` and **no**
    grant that names a handler. §6.3's *"MUST NOT treat an absent or empty `handler_pattern` as
    match-all"* is therefore a rule about a matcher that **special-cases the value**, which ours
    does not — worth writing down so the next reader does not add a special case in order to have
    something to forbid.
  - *"the J3 mutation reddens rows 1 and 2"* — **row 1 only.** Row 2 stays green because
    `matches_scope` carries `0.8.2.21`'s sentinel arm **itself**, so an unmatchable exclude denies a
    pattern subject under either implementation. That makes row 2 a **containment pin**, not a
    discriminator: it fails only if the new pattern arm is ever written without the sentinel, which
    is the one way that refactor could have silently dropped a rule it was meant to inherit.
  **Two guards that refuse the same input tell you nothing about each other** — already recorded
  once, and it is the cause of both misses.
  **Enforcement, sharpened:** a doc comment naming a mutation states **which rows reddened and
  which stayed green**, and a green row gets a sentence saying *why* it is green — unreachable, or
  caught by a second guard, or a containment pin. A row recorded only as "verified" is
  indistinguishable from one nobody ran. And **a multi-row test collects rather than asserts
  inline** when its rows can fail in opposite directions: an inline first row short-circuits and
  reports nothing about the second, which is exactly what hid the *admits-what-it-should-not*
  half of the frame defect on the first run. Same for `assert!` rows — the §3.1 sender test's row 2
  needed a **second run with row 1 neutered** before "row 2 reddens" was a claim rather than a hope.


*(2026-11-24.)* R-23a-2 (b) was "COMPUTE `install` stores a re-encoded grant", and storing it as
presented read as the fix. go's C1 rows (`v38`/`v310`/`v314`) were re-run against the tip and
moved not at all: the dispatch path presented a SECOND re-encoding of the same token. **Re-run the
row that named the defect before calling it fixed.** `CONFORMANCE-GATES.md` has the A/B recipe.

## A fixture an AUTHORIZATION FILTER drops makes the row pass for a reason unrelated to its subject

- ⛔ **§3's advertisement filter reaches test fixtures, and a filtered policy
  entry reads as "the feature does not work" — or worse, as "it does."**
  *(Candidate: bit us once, 2026-10-14, writing the `connect:renew` gate.)* The
  row that gives `renew` its meaning is *"a renew after the policy widened
  delivers the wider grant"* (§4.2's **under its current policy**). It was
  written with a policy entry naming `system/validate/echo` against a peer built
  without the conformance handlers — so `assemble_inbound_grants`'s §3 filter
  (*"a peer MUST NOT grant authority it does not advertise it serves"*)
  **silently dropped the entry**, both calls returned the floor, and the
  assertion compared `floor` with `floor`.
  ⚠ **The failure mode that matters is the inverted one.** Here the row was
  written to fail-loud (`after > floor`) so the drop surfaced as a red. Written
  the other way — asserting two calls agree, or asserting a *narrowing* takes
  effect — a dropped entry would have made it **pass vacuously forever**, and
  the feature could have been entirely absent.
  **Enforcement, at the fixture rather than the subject:** a policy-entry
  fixture asserts (1) the entry is findable via the real lookup
  (`lookup_capability_policy`), (2) the `system/capability` handler is
  registered, since §4.4's union is *"a no-op against an absent table"*, and
  (3) it names a handler the peer under test actually serves. The `renew` rows
  carry all three.
  ⭐ **This is `AGENTS.md`'s measured §3-filter trap arriving in a second
  shape.** There it dropped *operator* entries naming a foreign-namespace
  resource or expressing dimension 4, and the symptom was a whole category red
  for a reason nobody would look for. The generalisation: **any authorization
  filter between your fixture and the behaviour can empty the fixture, and the
  filter is silent by design** — assert the fixture arrived, not just that the
  behaviour answered.

## Discriminators and controls

- **A control whose expected answer IS the defect cements it — and the row it guards stays green
  through the fix that should have broken it.** *(Candidate, K-72, 2026-11-28.)* Three H-7 rows
  (`h7_a_per_call_strategy_outranks_a_path_config_for_that_merge_only`, the pull half of
  `h7_pull_forwards_the_per_call_rule_to_its_merge`,
  `an_unreadable_merge_config_is_a_storage_error_not_a_different_strategy`) needed a `manual`
  path config to CONFLICT as their control, and built it on a path only ONE side changed —
  *"Nothing overlaps, so a three-way merge is clean — and a `manual` config makes `a.md` a
  conflict anyway."* That is §4.4.4 violated in the fixture's own comment: a one-sided change
  never reaches a strategy. The defect (`keep-both` moving a person's own edit to a copy) shipped
  to an application, and the rows asserting it were ours. go built the same cell
  (`rev_per_call_outranks_path`) on a real divergence, and the vector's wording (*"merges a
  non-conflicting `.md` change cleanly"*) describes a cell that is green under either rule.
  **Before writing a control, ask whether the spec PERMITS the answer you assert — a control is
  a claim about the rule, not about today's tree.** Teeth:
  `a_path_only_one_side_changed_takes_that_change_under_every_strategy` (`merge.rs`), red at the
  pre-fix shape.
- **A probe's axis must break the gate you are measuring, not merely reach a refusal —
  and a handler is usually guarded by several gates at different depths.** *(Ratified:
  third shape of "the discriminator is defeated by something the row does not control",
  2026-10-01, `handler_grant_vector`.)* `0.8.3.13` orders the handler-grant check **after**
  `check_permission`, and the row that proves the order needs a caller who fails
  `check_permission` *and* a handler with no grant. The first draft narrowed the caller on
  the **handlers** dimension — and `dispatch_request` refuses an uncovered handler at its
  own early gate, hundreds of lines above where the grant is loaded. So the input never
  reached the edge under test and **the row stayed green under the hoist mutation it
  exists to catch**. Narrowing `operations` instead lands the refusal on
  `check_permission`'s matching-grant search, which is the check the ordering is actually
  about.
  **Enforcement:** for a row asserting *A is checked before B*, run the mutation that
  swaps them. If the row does not redden, your input is being refused by a **third** gate
  — find which, and move the axis. Record the dead axis in the fixture's doc (done at
  `caller_grant`) so the next author does not re-pick it.

- ⛔ **Two defects can cancel into a green row, and the green row is then load-bearing for
  both.** *(Ratified: 2026-10-01, `a12_keepalive_runs_on_the_accepted_connection_too`.)*
  The accepted-side keepalive vector asserted *"the acceptor notices a counterpart that
  went away"* and passed — while (a) the acceptor's ping could not be **constructed** at
  all (it needed an originating capability an accepted connection does not hold), so every
  tick failed and **any** accepted connection was demoted on a timer, and (b) the probe
  made its counterpart go away by **closing** the connection, which the read path answers
  without any loop. Neither defect is visible through the other: (a) makes the assertion
  pass for every input, so (b) is never noticed; (b) means the test never needed a working
  ping, so (a) is never noticed. Fixing (a) alone turned the row RED, which is how it was
  found.
  **Enforcement, and it is cheap:** a row whose claim is *"the peer notices X"* owes a
  control that the peer does **not** notice not-X — here, that a healthy counterpart is
  left alone (`a12_a_context_free_dialer_answers_the_acceptors_ping`). A detector with no
  false-positive control is indistinguishable from a peer that fires on everything, and
  that is exactly the shape that hides a second defect behind it.

- **"The counterpart went away" has two shapes and only one of them exercises a liveness
  loop.** *(Same provenance; the mechanism generalizes past keepalive.)* A counterpart that
  **closes** is noticed by the read path — EOF, a transport error, a dropped channel — and
  a probe built that way measures the transport, not the loop. §5.0's case is a counterpart
  that *"stops without closing"*, which *"produces no read error on an idle connection."*
  Dropping a peer object is usually the first shape, and sometimes **neither**: dropping a
  `Peer` here leaves its spawned reader task alive, and the reader answers pings, so the
  counterpart is not silent at all.
  **Enforcement:** to build a silent counterpart, hold a raw socket half, complete the
  handshake by hand, and then never read again — nothing closes and nothing can answer.
  Grep for `drop(client)` in a liveness test and ask which of the three shapes it is.

- **A vector's discriminator can be defeated by something the vector does not control —
  check the row actually distinguishes before reporting it green.** *(Ratified: bit us
  twice in one packet, in two different repos' vectors.)* A conformance row asserts an
  outcome; whether reaching that outcome *required* the behaviour under test is a separate
  question, and it is the one that decides whether a PASS is evidence.
  - **`MERGE-SPEC-TIE-1`** says write the two configs *"in both orders"*. Our
    `LocationIndex` is `BTreeMap`-backed, and within one config prefix path order **is**
    `{name}` order — so re-inserting in the other order changes nothing about what is
    enumerated, and a keep-whichever-came-first peer passes **both** rows. §4.4.18's own
    argument is that `list_entities` **ordering** is unspecified: insertion order is not a
    proxy for enumeration order. The row only went red against rank-only comparison once it
    ran through a deliberately reverse-enumerating store double (`0e325ba`).
  - **`HIST-CONFIG-SPECIFICITY-1`** says write at *"a path both match"* using
    `a/b/c/d` and `a/*/c/*/e`. **No such path exists** — under §5.4 the second is an
    *exact* pattern whose interior `*`s are literal bytes. The pair separates the scorer and
    cannot drive the selection, so the two claims need two tests (`ea27715`).
  - And from the other side of the wire: core-go's `registry.v15_dispatch_grammar` drives
    the **grammar** through the **filter**, so against our filter reading every row returns
    `resolved` and its three `resolved` rows pass **trivially, for the wrong reason**.
  **Enforcement:** for any row whose property is "X does not depend on Y", vary **Y** — not
  a proxy for Y — and run the mutation. If the row cannot be made to fail, it is not
  measuring anything; write the unreachability down (see
  `merge_spec_key_3_pattern_order_is_unreachable_by_construction`) rather than leave a
  branch that reads as covered.
  **Fourth axis, and it is the one that makes a sibling's red row *your* evidence problem: within a
  NUMBERED algorithm, a probe aimed at step N must FAIL step N and PASS steps 1..N−1 on their own
  terms — otherwise it discriminates check ORDER, and order may be a freedom the spec left open.**
  *(Candidate: bit us once, 2026-09-01, caught before converging.)* core-go's §4.7 row-8 probe
  ("`peer_id` not derived from `public_key`" → 401 `identity_mismatch`) signs with the key whose
  `peer_id` is claimed while presenting a *different* key's `public_key`. §4.6 **step 2** says
  verify the signature against `authenticate.public_key` — so that input fails step 2 and never
  reaches the step-3 binding it is named for. go answers `identity_mismatch` because go runs the
  binding first; we answer `authentication_failed` because we run the numbered order. **Both seats
  implement all three checks**, and §4.6 pins order for exactly one pair (0 before 3). The red row
  was a divergence about sequencing wearing the shape of a missing check — and the pull to "just
  make it green" was to adopt an ordering with no text behind it.
  **Enforcement, and it is constructive rather than a standoff:** for a probe against step N of an
  ordered algorithm, write down what each earlier step does with that input; if any earlier step
  rejects it, the probe is not measuring step N and the fix is a *better input*, not a code change.
  Here the step-3-isolating input is one field different — sign with the key you present, claim
  someone else's `peer_id` — and it is unambiguous under every reading
  (`peer_id_not_derived_from_public_key_is_401_identity_mismatch`). Offer that input in the reply.
  Note the sibling's own rule usually disqualifies their row for them: go kept four §4.7 rows out of
  the suite for discriminating on an unruled semantic, and this is a fifth. Pin your reading in a
  test whose assertion is written to flip in one edit (`authenticate_signing_key_mismatch_is_step_2`)
  and route the ordering, per *"ask for a ruling, not a winner"* below.
  **Third axis, and the cheapest to miss: the process ENVIRONMENT can be the thing the row does
  not control** *(B-1, `bd44465`)*. The obvious test for the 0600 key fix —
  `assert mode == 0o600` after a mint — is a claim about the **umask**, not about the code:
  measured under `umask 0077` it **passes against the unfixed `fs::write`** (3F at 0022, 1F at
  0077). The row that holds at every umask is the **re-mint over an existing 0644 file**, because
  `write` preserves a mode it did not create. When an assertion reads a value the OS, the clock, the
  locale or the filesystem also gets a vote on, run the mutation under **two** settings of it — one
  run cannot tell "the code is right" from "the environment was kind."
  **Fifth axis, and it is the one where the vector controls everything and still misses: a probe
  that drives only ONE of a field's legal SPELLINGS measures one spelling.** *(Candidate: bit us
  once, 2026-09-01, caught before landing.)* §4.7 row 10's refusal has to answer *"an operation the
  connect handler does not implement, in any state."* §4.3 gives the connect URI two legal forms —
  peer-relative `system/protocol/connect` (the handshake, before the initiator knows our peer-id)
  and fully qualified `/{pid}/system/protocol/connect` (what an established client actually sends).
  We wrote the refusal against `Connection::is_connect_path`, which strips only an `entity://`
  scheme and **never matches the qualified form**, so the post-Established arm was dead code — and
  **core-go's `connect_unknown_operation` would have scored us PASS**, because it sends the
  peer-relative spelling pre-handshake. A green cross-impl row certifying a dead branch is worse
  than a red one. **Enforcement:** when a rule is about an *address*, enumerate the spellings the
  spec admits for it and drive each one; in this tree the two path helpers are the tell —
  `is_connect_path` (scheme-only) and `extract_handler_path` + `qualify_path` (what the dispatcher
  actually uses), and a check written with the first while the dispatcher uses the second is the
  defect. Grep `is_connect_path(` on any path that makes a decision. Teeth: the qualified row in
  `incompatible_protocol_and_unknown_connect_op_on_both_transports`, which fails against the
  `is_connect_path` form while every other row stays green.
- **A control asserted in a COMMENT is not a control, and a control the code path can MASK is not
  one either — run the mutation on the control, not just on the row.** *(**Ratified 2026-09-04**:
  bit us twice, and the second shape was a control CITED BY NAME rather than described in prose —
  see the end of this entry.)* §4.7 row 10's obvious implementation is *"not `hello` and
  not `authenticate` → refuse"*, which passes the routed probe and **breaks every §5.1 keepalive**,
  because `ping` is a connect operation we implement. We wrote the control as a paragraph — *"`ping`
  must still be answered"* — and never sent a ping: the mutation **passed**. Then we sent one, and
  it **passed again**, because the post-Established dispatch site carried its own hand-written
  `"ping" => {}` arm that caught the frame before the helper was ever consulted. Two failures of the
  same kind stacked: the first was a claim with no measurement behind it, the second was a
  measurement a duplicated inventory made unobservable. **Both halves have an enforcement point.**
  (a) A control whose property is *"X is still allowed"* must **drive X** and assert on the answer;
  if the assertion does not name a value the mutation changes, it is prose. (b) A closed set that
  decides behaviour belongs in **one** constant, read by every site — here `CONNECT_OPERATIONS`,
  which is now literally the list `bootstrap_handler` advertises, so the dispatchable set and the
  published interface cannot drift; a `match` arm that re-spells one member is a second copy, and a
  second copy is what silently absorbs the mutation. Falling through IS the ping arm. Teeth: the
  ping row in `incompatible_protocol_and_unknown_connect_op_on_both_transports`, verified RED under
  `matches!(op, "hello" | "authenticate")` only after the duplicate arm was removed.
  **The "X is still allowed" row does not TEAR DOWN like its neighbours, and in an in-process
  handshake test that is a hang rather than a failure.** *(Candidate: bit us once, 2026-09-02, cost
  ~30 min of a `make test` that looked slow.)* Every refusal row in a
  `memory_transport_pair` + `handle_connection` test makes the server write its refusal and
  **return**, so the row's `handshake.await` terminates on its own. The control row's input
  *succeeds* — so the server advances to the next phase and blocks on `read_frame` for a frame the
  test never sends, while the test awaits that task holding the client end open. Nothing fails;
  the binary sits at ~0% CPU forever and `make test` reads as a long compile. **Enforcement:** a
  success-path row over an in-process transport must `drop(client)` before awaiting the server
  task — the drop is what turns the pending read into EOF — and it therefore cannot reuse the
  refusal rows' driver closure. Diagnose the shape with `podman top <container>`: a test binary
  with a multi-minute `ELAPSED` at ~0% CPU is a deadlock, not progress, and that is the one check
  that distinguishes them from outside.
  **Second shape, and it is what ratifies this entry: naming an EXISTING test as your control reads
  like evidence and is the same prose.** *(2026-09-04, `daef7c4`, caught by running the mutation on
  the control.)* Landing B2 rewrote a test's own expectation (`unsupported_operation` →
  `unsupported_mode`), so per the rule below it witnesses nothing alone and owes an untouched
  control. We cited one **by name** —
  `pin_bindings_is_a_discriminator_and_not_a_dispatchable_operation`, which does assert
  `501 unsupported_operation` — and wrote at the test that a slot relabel would redden it. It does
  not: that row drives the **resolver** handler, and the site we changed is in the *peer-issued*
  handler, so relabelling that file's own default arm left all 101 tests green. The citation was
  more convincing than the paragraph version and exactly as worthless. **Enforcement, and it is
  cheap enough that there is no excuse: mutate the thing the control is supposed to catch and
  confirm the control is the row that reddens** — not that *something* reddens, and not that the
  test exists. A control is scoped to the code path its input takes, and a test name does not state
  that path. The replacement (`an_unimplemented_peer_issued_op_is_still_unsupported_operation`)
  lives on the same handler as the fix and was verified RED before being described as a control.
  **Corollary for a discrimination fix specifically:** when a ruling splits one code into two
  (*"the test is the failure named, never the status shared"*), the control must prove the two
  **still disagree** — put it on the same handler, ideally the same file, because the failure mode
  is a relabel and a relabel is file-local.
- **A fix that gives an input its own coded path can RETIRE a neighbouring test's control without
  touching it — re-run the old mutation, because the control will still be green.** *(Candidate:
  bit us once, 2026-09-01.)* FM-1's anti-rename control sent a frame that was neither `hello` nor
  `authenticate` and required it to exit through `handshake_error_envelope`'s catch-all, so that
  "fixing" FM-1 by relabelling that default would go red. FM-2's row 10 then gave exactly that frame
  a coded refusal of its own — so the control **no longer reached the catch-all at all**, and its
  assertion (`status == 400 && !invalid_nonce`) was satisfied by the new code just as well as the
  old. Nothing failed; nothing was edited; the property was simply gone. **Measured, not inferred:
  relabelling the default to `invalid_nonce` left the whole FM-1 test GREEN.** This is the inverse
  of the usual hazard — not a test edited to match new behaviour, but a test left untouched while
  the behaviour moved out from under it, which no diff review can see because there is no diff.
  **Enforcement:** when a change re-routes an input away from a shared fallback, re-run the
  mutations of every test that used that fallback as its control; a control is scoped to the path
  its input takes, and that path is not stated in the assertion. The repair is a *new* input that
  still reaches the fallback (here a `hello` whose params are not a hello), never a widening of the
  old one — teeth in `prehello_authenticate_is_invalid_nonce_on_both_transports` rows 5+6.
- **A recovery test that only exercises the seed does not reach the loop.** *(Same session; the
  mutation caught it, review did not.)* `fold`'s accumulator is bound, not consumed, so a closure
  that ignores it recovers — and there are **two** branches that must not short-circuit: the
  `initial`, and each `fn` result threaded into the next invocation. Our first test set only
  `initial` to an error and the closure never produced one, so restoring the per-iteration
  `if acc.is_error() { return acc }` left it **green**. The discriminator has to make the *loop*
  produce the error: `fold(λ(acc, x). div(1, x), 0, [0, 1])` → `1`, where iteration 1 mints the
  error and iteration 2 ignores it. **Run the mutation per branch, not per behaviour** — "the
  feature is tested" and "this branch is tested" are different claims, and only the second one is
  what a mutation measures.
  **And the mutation itself needs scoping, because a MULTI-ROW test short-circuits at its first
  failing assertion — an older row will absorb the mutation and tell you nothing about the row you
  just added.** *(Candidate: bit us once, 2026-09-04, caught in the same minute it happened.)*
  Adding the SA-PY-35 half-open `ping` row to
  `incompatible_protocol_and_unknown_connect_op_on_both_transports`, the obvious mutation —
  exempt `ping` from `out_of_order_connect_operation_refusal` — went RED on the **pre-hello**
  `ping` row three blocks earlier and stopped. The run reddened, and it was evidence about a row
  that already existed. The scoped mutation (`fields.operation == "ping" && expected ==
  "authenticate"`) isolates the new arm and reddens exactly it. This is the sibling's
  short-circuit rule (below) turned on our own suite: **a mutation is only evidence about the
  first assertion it reaches, so mutate the narrowest thing the new row depends on and check the
  failure message names *your* row** — a green neighbour list is part of the result, not a
  formality.
  **And the other way the same test lies: a mutation WRITTEN DOWN but not RUN. A doc comment that
  says "mutation verified" is prose in exactly the way a cited control is.** *(2026-09-05, and it
  is the third instance of the entry above, so it ratifies as the enforcement rather than as a new
  rule.)* Landing the EXTENSION-TREE v4.4 `put` rows, the test's own doc comment claimed
  *"collapsing the validate branch to a bare `hash_mismatch` reddens the non-decoding row."* Run,
  it went **green** — the non-decoding row exits at `decode_entity_from_cbor` and never reaches
  `validate`, so a mutation of one 400 arm says nothing about the other. The sentence was written
  because both rows live in one `fn`, one screen apart, and *look* like one path. **Two error
  arms in one function are two code paths, and a claim about a control's reach is a claim about
  which arm the input takes — which the test name, the file, and the visual proximity all fail to
  state.** Enforcement: every *"mutation verified"* in a comment names the mutation **and the row
  it reddened**, and no such sentence is written before the failing run is in the transcript; the
  three that bite here are recorded at
  `put_error_codes_are_the_three_appendix_a_rows`, along with the fourth that deliberately does
  **not** bite, so the next reader does not re-derive its greenness as a defect. Recording the
  no-op mutation is the new half: an unreachable-by-construction arm looks identical to a
  toothless test from the outside, and only the paired containment pin
  (`validate_on_the_put_path_can_only_fail_with_hash_mismatch`) tells them apart.
  **Fourth instance, 2026-09-06, and it failed in BOTH directions inside one commit — which is
  what the two failure modes are.** (a) *Too weak.* *"Removing the non-bstr `else` reddens both
  rows"* — run, it went **green**: a later `ok_or_else` refuses the same input with the same code,
  so the two spellings are **behaviourally equivalent** and the mutation was a no-op wearing the
  shape of a defect. The biting mutation was the *combination* with a second edit. **When a
  function has two guards that can refuse the same input, mutating one proves nothing about
  either** — and if nothing reddens, the honest finding is that the new guard is defence in depth,
  not that the test is toothless. (b) *Scope-shifted.* *"Dropping the SDK's hash leaves every
  put/get test green, which is the finding"* — **true at the parent commit, false by the end of
  the same commit**, once the peer half landed and made ~12 tests red. **A mutation's result is
  scoped to the tree state at the moment you ran it**, so in a two-half flag-day change (encoder +
  decoder, writer + reader, SDK + peer) a claim measured after the first half describes a tree
  that no longer exists. Enforcement: re-run the first half's mutation once the second half lands,
  and if the answer moved, **write down both** — the change in the answer is the compensating pair
  becoming visible, and it is the most useful sentence in the commit.

## A cross-seat drive that does not cross the seat

- **A CROSS-SEAT drive that does not cross the seat boundary looks exactly like one that does —
  assert on a value only the FAR seat can produce, never on the status alone.** *(Candidate: bit
  us once, 2026-09-06, caught by reading an error message.)* The acceptance test for the
  0.8.2.11 SDK half was *"drive our `put` against a strict go peer: 400 before the fix, 200
  after."* Written with `PeerContext::put` against a path in the remote peer's namespace, it
  produced **exactly that pair** — and measured our own peer twice. `put` dispatches at the bare
  `system/tree` URI, which resolves to the **local** tree handler even when the resource target
  names a foreign namespace (that is the site-cache / `follow` mirror shape, and it is a local
  write); only the qualified `entity://{peer}/system/tree` form routes. Both halves of the
  before/after were locally produced, so the mutation "worked," the status codes were right, and
  the whole thing was a tautology of the kind already named above — with the twist that the
  tautology was **which peer answered**, not which function computed the expectation.
  **The tell was the 400's MESSAGE.** Ours reads *"submitted entity is not a core/entity: missing
  'content_hash' field…"*; go's reads *"entity missing required content_hash field"*. A status
  code is the one part of a refusal that every seat spells identically, which is precisely why it
  cannot witness *whose* refusal it is. **Enforcement:** any test whose name or docstring says
  *cross-impl*, *foreign*, *boundary*, or *strict peer* must assert on something the far seat
  authored — its error wording, its `peer_id`, a hash only it holds — and the run must print it.
  In this tree the discriminator is the URI helper: `execute` at a bare handler name is local,
  `entity://{pid}/…` is remote, and `grep -n 'entity://' bindings/sdk/src/sdk.rs` finds the sites
  that actually leave the process. Same family as the `is_connect_path` bite — a path helper that
  reads plausibly and routes somewhere else — pointed at a test instead of a guard.

## A refusal that moves, under a file of refusals

- ⛔ **A file whose rows all assert the SAME refusal cannot tell you that the
  refusal moved — add a positive control before you add a gate.** *(Candidate:
  2026-10-02, landing the `0.8.3.1` ceiling at `compute:install`. Caught by
  asking why the suite was green, not by a failure.)* Every `install` row in
  `extensions/compute` asserts `403 capability_denied`: an uncovered caller, an
  absent caller, an undecodable one. The row-1 ceiling added a NEW `403` ahead
  of all of them — an absent `ctx.serve_bound` denies — and the whole file
  stayed green while `install` had become **unreachable**. Nothing in the crate
  could distinguish *refused for the reason this row names* from *refused before
  the row's subject was ever evaluated*.
  **This is the other direction of a rule already here.** The recorded shape is
  *a negative security test can PASS for the wrong reason — refused upstream of
  the gate — so "refused" is worth nothing until the restore mutation shows the
  probe reaches the gate.* That one is about a probe that never arrives. This one
  is about a gate that **moves in front of** a probe that used to arrive, which
  no mutation of the original defect can surface, because the original defect is
  not what is refusing any more.
  **Enforcement, and it is cheap:** before adding a refusal to a code path, grep
  the path's test module for an assertion of **success** on it
  (`assert_eq!(…status, 200)` / `Answer::Served`). If there is none, write it
  first — it is the row that makes every refusal in the file attributable, and it
  is the row your new gate will redden if you placed it wrong. Same pass found
  the ordering bug: the ceiling resolution had to sit **below** §3.3's resource
  arity check, because an install with no `resource` is `400 path_required` and
  resolving first turned it into a `403`. Lowest-numbered-failing-step (§9.1), and
  the only row that saw it was an existing positive-ish one asserting the `400`.

- ⭐ **A strict admission rule RETIRES every fixture built from the bytes it now
  refuses — and the replacement has to be MEASURED, not picked off a list.**
  *(Candidate: 2026-10-02, building `0.8.3.23` + ECF 1.10.)*

  `0.8.3.23` made this peer refuse non-canonical ECF at the receive boundary. Two
  §5.4 byte-fidelity checks here were built on `{"v": 1}` with a non-minimal `1`
  — `merge_byte_fidelity_vector` (cross-peer) and `core/tree`'s in-process twin —
  and both instantly went red for the *right* reason, which meant they had
  stopped measuring byte fidelity at all. `entity-core-go`'s
  `merge_noncanonical_byte_fidelity` had the identical defect; arch routed it as
  `ROUTING-2026-10-02-a` §3.2.

  **The trap is the replacement.** These checks only have teeth if the fixture
  survives admission AND is destroyed by a decode-and-rebuild. Arch offered a
  candidate list — *an unknown field, `null` versus absent, a float16, an integer
  versus an equal float, a large integer*. **Every single one survives this
  codec's round trip byte-for-byte**, because `to_ecf` emits shortest floats,
  sorts length-first, and handles `u64` past `i64::MAX`. Taking any of them on
  faith would have left two green, toothless checks and a report saying byte
  fidelity was covered.

  Measured (`ciborium` 0.2.2 + `entity_ecf::to_ecf`): the one canonical value
  that does **not** survive is **`undefined` (`0xF7`)** — it decodes and is
  written back as `null` (`0xF6`). That is the fixture both checks now use.

  **Enforcement — the probe, not the answer.** Before trusting a fidelity
  fixture, run it: `to_ecf(from_reader(bytes)) != bytes` is the whole predicate,
  and it takes one throwaway test. ⚠ **The answer is codec-specific and does not
  transfer** — a seat whose decoder preserves `undefined` needs its own
  measurement, which is why the routed finding is the *method*. The generalization
  is the one this file already carries in another costume: **a fixture the codec
  can author measures the codec, not the boundary** — and a spec change can turn
  a good fixture into an unauthorable one overnight, silently, from outside the
  repo.

- ⚠ **Same shape, 2026-11-04: an `assert_ne!(status, 200)` row stayed green through a REQUEST
  change.** `rotation_recovery_fails_closed_without_cached_quorum_publish` asserted only *not 200*;
  when item 59 made `process_attestation` read its path, the params-only request was refused
  `400 path_required` before anything was judged, and the row went on passing while measuring
  nothing. It now asserts `(400, attestation_not_verified)` and that the path was unbound. The
  ratified *assert the pair* is the enforcement; `status_code(&r)` in the identity tests is the
  helper.
- ⛔ **Second bite, 2026-11-20 — it hid a wrong CODE, not only a moved request.** The re-mint
  bound's first row (`a_handshake_whose_every_candidate_is_revoked_delivers_no_token.rs`) asserted
  *not 200*; pinning the pair showed the refusal answered `400 invalid_request` — blaming an honest
  dialer's bytes for this peer's failure to mint (`PeerError::ConnectionError` → the handshake's
  `400`). Fixed with `PeerError::NoUnrevokedCandidate` → `500 internal_error`. **Now a check:**
  `core/peer/tests/a_refusal_row_asserts_the_pair_not_not_200.rs` — every `assert_ne!` against
  `200`/`STATUS_OK` is named with what pins the answer beside it. Its first run found two more
  (identity's `create_attestation_rejects_missing_{function,mode}`), now pinned as measured
  `(400, invalid_request)` with §3.3's `invalid_params` left open.

## A claim that holds by coincidence of a default reads exactly like one that holds by construction

**Mechanism.** A rule is pinned to a constant (*"authored at the ECFv1-SHA-256 floor"*) and the
code reaches it through a **configurable** default that happens to equal that constant. Every
test passes, the comment beside it asserts the rule, and the assertion is true — until a
deployment moves the default.

`HelloData::to_entity` called `Entity::new`, which reads the **process home** format
(`set_default_hash_format`, set once at peer construction). §4.7 / 0.8.3.14 requires both legs of
`hello` to be authored at the floor `0x00`. On the default SHA-256 home the home format *is* the
floor, so the hello came out at `0x00` and the comment at the paired receive-side check read
*"`to_entity` always emits the floor, which is the conformant shape."* A peer started
`--hash-type sha384` authored its hello at `0x01` and **was refused at §4.7 step 4 by every
conformant responder, its own included**. Measured under `set_default_hash_format(0x01)`: `0x01`.

⚠ **The receive half was implemented AND tested.** Both halves of the rule existed; only the
authoring half was coincidental. A paired-direction test proves nothing about which half is
load-bearing when both run on the same default.

⛔ **The whole cohort was blind at once, which is the part that generalises.** `entity-core-go`
had the identical defect and found it only by running `HASH_TYPE=sha384 validate-complete.sh`,
which it had not run since `0.8.3.14`. go's own `hello` probes were being refused at the floor
check before reaching the step they test — so **go's gate could not measure any seat's SHA-384
handshake until go fixed its own**. A green cross-impl run over that window is evidence about
nobody's SHA-384 surface, including the runner's.

**Enforcement.** `core/protocol/tests/hello_floor_authoring.rs` — it *sets* the home format
rather than trusting it, and loops `0x00`/`0x01` with a sanity assert that the home really moved
(or the loop is vacuous). Generalised grep: `Entity::new(` on any value the spec pins to a
constant format; the pinned ones are `system/peer` (§4.5a item 1a) and both `hello` legs
(0.8.3.14), and both want `new_with_format(.., HASH_ALGORITHM_SHA256)`.

**Provenance.** 0.8.3.24 build, 2026-10-05. Relayed as go's item 7 in
`ROUTING-2026-10-05-a-entity-core-rust-entity-core-py-build-0-8-3-24-…`; measured here before
fixing.

### The inverse: a home value reached through the FLOOR constructor (2026-11-22, go G-22c-2)

Same coincidence, other direction. `ConstraintRef::content_hash` (`core/types`) called
`Hash::compute`, which is **always SHA-256**, while `ConstraintRef::to_entity` and the descriptor
around it used `Entity::new` (home). At a SHA-256 home the two agree, so every test passed. On a
SHA-384 peer every constrained built-in published a 49-byte descriptor over 33-byte constraint
hashes, and go's `type_system` `*_match` rows reported five WARNs (`compatibility-report`,
`compatible-request`, `converge-request`, `reconcile-request`, `violation`). As WARNs they did
not move the freeze, and go could not say whose bug it was. **`Hash::compute`'s own doc said
"the process default for non-connection-bound authoring", which was false and is what made the
call look right**; the doc is corrected.

The sweep it started found two more of the same: `storage-substitute-sources`'
`entity_hash_matches` recomputed at the floor, so a SHA-384 fetch could never match; and
`build_202_response` hand-built its null entity at the floor, which `entity_protocol`'s
`null_result_entity` claimed to equal. ⚠ **The first sweep cut each file at its first
`#[cfg(test)]` and missed a live site** (`compute/src/lib.rs`); strip by brace counting.

**Enforcement.** `core/hash/tests/floor_constructor_sites.rs` (every production
`Hash::compute(` is a closed list with its reason, and one entry is marked CANDIDATE);
`core/types/tests/constraint_hash_follows_home_format.rs` (reads the published descriptor bytes
at `0x00` and `0x01`). Both were mutation-checked against the old line.

## Strict canonical admission can EMPTY a fixture class, and the emptiness needs its own alarm

**Mechanism.** A byte-fidelity row needs a fixture that is **admissible and lossy** — bytes the
boundary accepts and the codec's decode→re-encode changes — because the transform under scrutiny
is the identity on everything the codec itself authors. Tighten admission and the lossy values
become inadmissible one by one, until the class is empty and the row silently measures nothing.

Twice, now. `{"v": 1}` with a non-minimal `1` was retired by `0.8.3.23` (§1.11 refuses
non-canonical frames at admission). `{"v": undefined}` (`0xF7`) — chosen by measurement as the
*only* remaining admissible-and-lossy value — was retired by `0.8.3.24` / ECF 1.11.

⛔ **And there is no third candidate, structurally rather than for want of looking.** Canonical
ECF is a **unique** encoding, so a canonical encoder is the identity on every canonical input —
which is exactly what §10.3's *re-encode-and-compare* detection rests on. *Admissible ⇒ not
lossy* is now a theorem. Re-measured against ciborium 0.2.2 under `0.8.3.24` admission: float16
`1.0`/`-0.0`/`NaN`/`Infinity`, a float64 past f32 range, a `u64` past `i64::MAX`, a large
negative, `null`, `true`, an empty bstr, a nested empty map and correctly-ordered
mixed-major-type keys are **all** the identity; the three still lossy (`undefined`, a
non-shortest float32, out-of-order mixed-major keys) are **all inadmissible**.

⚠ **So coverage MOVED rather than vanished — but say which.** `merge_byte_fidelity_vector`'s five
discriminators (M1/M2/M6/M7/M8, all once-live re-encode defects) now describe **unreachable**
defects rather than undetected ones: for admissible bytes a decode+re-encode cannot change them.
What is genuinely lost is the **regression** signal — reintroduce any of those five re-encodes
today and the row stays green.

⭐ **The emptiness is load-bearing, so it gets an alarm, not a comment.** If a codec bump or a
spec revision makes some admissible value lossy again, byte infidelity is a live defect again
*with no fixture left to catch it*, and nothing would say so. Without the alarm, *"no fixture is
possible"* decays silently into *"nobody checked."*

**Enforcement.** `entity_wire`'s `an_admissible_frame_is_a_fixed_point_of_our_encoder` — the
converse of `a_frame_our_own_encoder_produced_is_always_canonical`, swept over hand-written
admissible frames (not encoder output, which would be circular), and its failure message names
the two headers that depend on it. The retired fixtures are kept as **refusal** vectors in the
same file, which is more conformance signal than either gave as a fidelity fixture.

**Provenance.** 0.8.3.24 build, 2026-10-05; arch predicted it in
`ROUTING-2026-10-03-b-entity-core-go-0-8-3-24-is-folded-…` and go relayed it as *"your fidelity
fixture needs another candidate"* — the answer is that there isn't one.

## A spec revision that DELETES a rule leaves the tests asserting it, and then the tests are the rule

⛔ **AND A *RETIREMENT* THAT OUTLIVES ITS REASON READS EXACTLY LIKE A CORRECT ONE.**
*(Relocated from `AGENTS.md` 2026-10-21, where the rule stays in one line.)* We recorded
`signature_path_conflict` as a **retired** code because S-10 deleted §6.5's refusal that emitted
it — and §3.3's `400` row had listed the spelling all along. The code lacked a *section* to cite,
not a future, and DRAFT 2's D-17 then made it the disposition of **every** refusal at a signature
slot. **A retired code is an ABSENCE, and an absence is the one thing a scan cannot re-check**:
nothing goes red when the reason for the retirement stops being true. Treat *"retired"* as a claim
with a citation — the section that deleted the emission — and re-read that section whenever the
area moves, because the entry itself will never tell you.

⚠ **Same shape, 2026-11-25: a row asserting a DEFECT as the rule.** R6's
`test_r6_bidirectional_held_and_minted_after_single_dial` asserted *"the dialer MUST NOT have
`minted_capability`"* for the whole stretch since core §4.4 (`0.8.3.26`) said a serving dialer
grants. It went red only once A-25i-3 was built, which is the row starting to work. And
`test_s65_dial_by_address_grants_no_reciprocal_authority` (an 08-05 ruling) stays green **only
because our responder ignores a received `authenticate.grant`**, so a gap now holds it, not the
ruling. **When a ruling makes one end do something new, grep the other end's rows for the
absence it used to guarantee.**

**Symptom.** A `pub fn` is more permissive than the current spec, there is a green test asserting
the old behaviour, and two other tests in the same file assert the new one. The suite passes.

⛔ **`0.8.3.21` removed §1.5's second spelling of an identity. `pim_3_mixed_form_interop` asserted
*"both forms … verify against the same public_key"* — the deleted carve-out, verbatim — and stayed
green for the whole interval, holding `verify_public_key_bytes` permissive underneath it.** §4.6
step 3 binds a remote identity on that function's answer, so the fossil was not cosmetic: it
pinned an admission. The SHA-256 spelling of an Ed25519 key would have bound an identity there.

⚠ **Two neighbouring tests already asserted the post-`.21` rule** — the file contradicted itself
and nothing noticed, because the three tests never touched the same function. **Agreement within a
test file is not checked by anything.**

⭐ **The reason this class is systematically missed: a removal has no new assertion to write.** A
spec revision that *adds* a MUST produces a task ("write the test"), and someone does it. A
revision that *deletes* one produces no artifact at all, so the only thing that changes is a
sentence in a spec nobody re-greps. **When a revision deletes a rule, grep the test corpus for it
in the same unit.** The handles that worked here:

```bash
rg -l 'wire-acceptance|mixed.form|both forms|carve-out|legacy' --glob '*.rs'
rg 'v7\.6[0-9]|v7\.5[0-9]' --glob '*.rs' | rg -i 'test|assert'
```

A test or comment citing a version older than the rule it describes is the signal. Both sibling
seats shipped the same two-spelling machinery, so this was routed as `GO-R2` rather than kept.

## A check that exercises a gate does not necessarily exercise its POSITION

**Symptom.** A gate is reordered and the whole suite stays green, in both orders. A sibling seat's
check set then finds the ordering defect.

⛔ **`inbound_execute_naming_a_foreign_peer_is_refused_before_handler_resolution` presents a
VERIFIABLE frame** — a real cap with `peers: ["*"]`, the shape the conformance driver uses — so
`verify_request` passes and the address gate is reached whichever side of it the gate sits on. It
was green with the gate below `verify_request` and green with it above; **both measured in the
same session.** `X-2`'s whole ruling was the position.

⭐ **To test an ORDER, the input must fail BOTH gates.** That is the only shape where the answer
discriminates: whichever gate is first is the one that answers. go's C-13 rows are built that way
(foreign namespace **and** a bad signature; foreign namespace **and** an unreadable grant), which
is why they found it and nothing of ours did.

And the pairing a position-test needs, or the rows pass for a peer that 400s everything: **a
control that passes the first gate and fails the second** — a well-formed *local* address on the
same unverifiable shape, which must still reach verification and answer `401`. Gate:
`the_address_is_refused_before_verification_on_an_established_connection`; mutation reds all three
rows at `401 authentication_failed`.

## A negative-test corpus can be systematically biased, and nine rows can all share one blind spot

**Symptom.** A classifier gives two codes to one kind of input and a suite with nine negative rows
for that function is green on all of them.

⛔ **§6.2's `peer_pattern` classifier answered by whether the value happened to contain a `0`.**
Base58's alphabet excludes `0`, `O`, `I` and `l`, so a wrong-width lowercase-hex string
**containing** a `0` failed to Base58-decode → `invalid_request`, while one **without** → decoded
as some `key_type` → `unsupported_key_type`. Same mistake, two codes, selected by a digit.

⚠ **`pol_df_7` had nine negative rows for exactly this function and every one of them carried a
`0`** — eight because they begin with the `00` format prefix, one because it is `"00abc"`. The
corpus was not merely silent, it was *systematically* silent: the sample was drawn from a shape
that correlates with the hidden branch. go's `"ab"×49` has no `0` in it, which is the whole
reason their row caught it.

⭐ **When a predicate's behaviour can turn on an incidental property of the input (an alphabet, a
length parity, a prefix), pair every negative row with a twin differing only in that property.**
Ours now does: `"ab"×49` beside `"ab"×24 + "0" + "ab"×24`, with the Base58-decodability of each
asserted as a premise so the rows cannot pass for the wrong reason. A check set that samples one
value from a biased corpus has a coin-flip chance of picking the one that happens to be right, and
the two outcomes are indistinguishable from a single row.

- ⛔ **A code-hygiene scanner cannot see a code baked into a FUNCTION NAME, and
  it reports the spelling as REMOVED rather than as hidden.** *(2026-10-08.)*
  `AGENTS.md` already carries *"a code-hygiene grep MUST follow the `CODE_*`
  constant hop; a literal-only search reports clean on a tree that emits the code
  through one"* — and **a function name is a hop with no constant to follow.**
  A refusal helper written as `stale_request_error(status, message, now, bound)`
  emits `stale_request` on the wire with no literal at any call site, and
  `status_code_vocabulary.rs` duly reported `stale_request` as **GONE**. The
  failure is louder than the alternative and still points the wrong way: it reads
  as *a refusal path was deleted*, which invites editing the list.
  **Resolution, and it is a naming rule rather than a scanner change:** a refusal
  helper is named for **what it carries**, never for the code it emits
  (`error_with_clock`), and the code stays an **argument**. Widening the scanner
  to match `<code>_error(` was tried and rejected — `_error(` matches 61
  `set_last_error(`, 60 `is_error(` and a dozen more, so it would add bogus
  spellings to the frozen set, which is the same gate lying in the other
  direction. **Enforcement:** `grep -rnE 'fn [a-z_]+_error\(' --include=*.rs` —
  a helper whose name contains a §3.3 code spelling is the defect.

- ⛔ **A fixture can hide a second, independent defect for exactly as long as the
  check ORDER hides it.** `chain_per_link_temporal_denied` asserted
  *not-yet-valid* on an A→B→C chain built with `ms_grants()` — a bare `*`, which
  under §5.5a per-link framing canonicalizes to each link's **own granter's**
  namespace, so the leaf's `/{bob}/*` is not a subset of the mid link's
  `/{alice}/*`: an attenuation violation the row never mentioned. Validity was
  checked **before** attenuation, so the row was green on the code it asserted
  **and would have been green with no temporal check at all.** Rev 7 G-1 moved
  validity after the chain step and the row went red on `AttenuationViolation` —
  which is the reorder working, not breaking. **Enforcement:** a row asserting
  one refusal on a multi-hop chain uses the frame-invariant grants
  (`ms_grants_xpeer()`, `/*/*`), so the defect it names is the only one present.
  Generally: when a reorder reddens a row, ask whether the row's input had two
  defects before assuming the reorder is wrong.

## When the behaviour is not drivable, the gate goes on the SHAPE OF THE CODE — and says so

⛔ **A row that cannot discriminate is not weak evidence, it is none.** The §5.5a
frame defect (`AUTHORIZATION-AND-CAPABILITY.md`, revision 9 section) is the
worked case: both framing sites defaulted a non-deriving granter's frame to the
verifier, and **no wire fixture can show it**, because a granter whose peer-id
does not derive is refused one loop iteration later *for its signature* whatever
the frame did. A behavioural row prints PASS against the fail-open code and
PASS against the fix. What held the hole closed was two functions in two crates
agreeing on a key set — a coincidence, not a construction — and the thing that
would open it is a **third key type** arriving in one of them and not the other.

So the gate is a **grep over the tree** (`frame_never_defaults_to_the_verifier.rs`),
and this repo already has the idiom (`signature_bind_sites.rs`,
`status_code_vocabulary.rs`). Three things make one of these honest, and the
first two are what separate it from decoration:

- ⚠ **A positive control over the exact line the repo shipped.** A grep that
  stops matching prints byte-identically to a clean sheet. The control asserts
  the detector fires on the old shape *and* does not fire on the fixed one.
- ⚠ **A liveness assertion on the scan itself** — *"the scan found only N files,
  it has gone blind"*. A path-keyed scanner goes silent the day the code moves.
- **Over-inclusive matching, deliberately.** A false positive costs one rewrite;
  a false negative costs the rule.

⭐ **And say in the packet that it is a grep and why**, with an invitation: *if
either of you can construct a wire row that discriminates, we would rather have
the row.* A source-shape gate is the weakest instrument that still has teeth,
and presenting it as equivalent to a driven row is the overclaim.

## A row that asserts the STATUS passes through a defect in what the peer signed

A refusal row says *the request was refused*. For a rule that **narrows** rather than
refuses, that is the wrong question, and the arm that exposes it is the **mixed** input.

§7 rev 10's mint-side seam clause strips `system/validate/` names from a root this peer
mints for an unnamed key. Our row drove a **seam-only** request (`403`) plus an ordinary
control (`200`) and was green through a live hole: the strip reached the attenuation probe
and the *every-entry-dropped* refusal, while the mint was handed the caller's original
grants. So a request pairing a seam with one ordinary entry was **signed with the seam
intact**, and the row could not see it — `requested_grants.is_empty()` had fired for the
seam-only arm and was simply never reached for the mixed one.

⭐ **Two rules come out of it, and the second is the one that generalizes:**

1. **Drive the mixed arm.** An all-or-nothing input tests the *refusal*; only a mixed input
   tests the *narrowing*. py's row had three arms (strip · narrow · the named-key control)
   from the start and was never exposed.
2. ⛔ **Assert on the artifact, not the verdict.** go's row decoded the minted token and
   printed its `handlers.include` — `["system/query", "system/validate/clock"]` — which is
   the defect stated in one line. Ours asserted `status == 403`. **When a rule is about what
   a peer puts in a token, a file, or a frame, read it back and assert on it**: the status is
   a summary written by the same code the rule is about. The minted token comes back in the
   §6.2 envelope's `included`, so this cost nothing but asking.

⚠ **The control is not enough either.** Our row *had* the "an ordinary request still mints"
control, which is the usual answer to *does this gate refuse everything* — and it was
satisfied, correctly, while the gate leaked. A control proves the gate is not stuck shut; it
says nothing about a gate that is ajar.

**Enforcement.** The mixed arm and an `include`-level assertion in
`a_request_minted_root_may_not_name_a_seam_for_a_key_no_entry_names`
(`core/peer/tests/rev10_scoped_expiry_and_seam_root.rs`). **Provenance:** 2026-10-10, found
by `entity-core-go`'s `security.seams_request_minted_root_names_no_seam_for_an_unnamed_key`
— the single red row against this tree in that day's check set.

## `make check | tail` reports the PIPE's exit status, and a red lint reads as green

Running a gate through a pipe to read its tail reports the **last** command's status. A
failing `make lint` inside `make check` came back as *exit code 0* with the failure text
sitting in the output nobody scored. `cargo fmt --check` had in fact been red on `dev` —
three hunks from earlier commits — and the four-verb gate was being quoted as green.

**The rule is already written down for the cross-impl validator** (*"exit read from the
script, never through a pipe"*, `CONFORMANCE-GATES.md`). It applies identically to our own
`make` verbs, which is the half that was missing: `make check > /tmp/log 2>&1; echo $?`, then
grep the log. **Any instrument you read through a pipe is reporting on the pipe.**

**Provenance:** 2026-10-10, mid-session, while gating the seam-mint fix — the three
unformatted hunks were already on `dev` and `make lint` had been exiting 1 for them.

**Second shape, 2026-11-19 (step 5 (e)): a mutation harness.** It ran `cargo test … | tail` and scored the
exit status, and printed *GREEN (row did not see it)* for three rows whose output said `test result: FAILED`.
Read as written, that is three vacuous rows, and the next step would have been to "fix" correct rows. The browser
runner adds a third spelling: `wasm-bindgen-test-runner` ends with *"some tests failed"*, not cargo's line.
**Score a mutation by the result line in the captured output** (`test result: FAILED`, `panicked at`, `some
tests failed`), and report a compile error as a compile error, never as either colour.

---

## A test that can hang is worse than one that fails

**Symptom:** `cargo test` sits with *"has been running for over 60 seconds"* and never returns.

`cargo test` has **no per-test timeout**. So a fixture that waits on something that will never
arrive does not produce a red row naming itself — it wedges the runner, and under `make` it wedges
a container. The `0.8.3.26` round produced the worked instance: `preadmission_refusal_vector.rs`'s
`tapped_pair` was a byte-level proxy that completed a real handshake through a **frame-level**
reader, and once §4.0 put the frame stream under an AEAD that reader misparsed
`0x00 ‖ len16(M2) ‖ M2`, so `perform_connect` never returned. Two rows hung forever and the
session had to ask an operator to clear the process, because **process killing is denied to agent
seats on this box by hook**.

⛔ **The cost is not the lost minutes, it is that the failure names the wrong thing.** A red row
says *this input, this assertion*. A wedged runner says nothing at all, and the next session
inherits a held container and a `make test` that cannot start.

**Enforcement, and it is cheap:** every socket read in a fixture that can block goes through
`tokio::time::timeout`. In `preadmission_refusal_vector.rs` that is `answer_within`, and the
handshake itself is wrapped too (`dialed_session`). The timeout's `expect` message is where the
diagnosis goes: *"§4.11: a truncated frame MUST be answered, not silently dropped"* distinguishes
the silent drop from the bare close, which is a distinction §4.11 makes and a hang erases.

⚠ **Reach for this in any fixture that drives a real handshake over a real transport**, not only
in refusal rows: the hang arises from the *fixture* being a protocol participant, and a
participant that falls behind a revision stops completing the exchange rather than failing it.

## ⛔ A FLAKY CONFORMANCE ROW IS A DEFECT REPORT, NOT NOISE

**`session_authenticate_two_proofs_401` failed two runs in three against one unchanged
binary** (2026-10-15, first encrypted measurement). The instinct a flake invites — re-run
it, see green, move on — would have scored the round clean and shipped the defect.

The cause was the defect, exactly:

```rust
envelope.included.values().find(|e| e.entity_type == TYPE_SESSION_PROOF)   // ⛔
```

`included` is a `HashMap`. B C-5's rule is *"a verifier that picks one has let the **sender**
choose which proof is checked"* — and `.find` over an unordered map means **iteration order
chose**, so an `authenticate` carrying its own valid proof plus another key's was accepted
whenever the walk happened to reach its own first.

⭐ **The non-determinism was not a symptom of the defect, it WAS the defect's signature.**
When a check's answer depends on which of several equally-valid candidates a lookup reaches
first, that is the shape of "the sender gets to choose." So:

- **A conformance row that is not reproducible is a finding about the peer until proven
  otherwise.** Run it 3–5 times before believing either verdict; a one-shot green over a
  `HashMap` walk is a coin flip reported as a measurement.
- **The fix is a COUNT, not a better search.** `sole_included_of_type` returns the single
  member or the count, and every §4.4/§4.6 member located *by type* goes through it on both
  legs. A "pick the right one" rule would have the same hole with extra steps.
- **The gate loops.** `two_session_proofs_are_refused_whichever_one_iteration_reaches_first`
  drives 32 fresh envelopes, because a regression to `find` reddens *in expectation* rather
  than reliably, and a flaky gate is the shape that let this ship in the first place.

⚠ **The comment three lines above the `.find` already asserted the invariant** — *"§4.4's
frame carries exactly one of each, and the proof is what names the identity, so nothing here
may be selected by a hash the sender chose."* A described invariant with no instrument. The
prose was right and load-bearing and enforced nothing, which is the same class as the
vacuously-true check in `§4.6 step 3`.

## ⛔ A ROW CAN REDDEN UNDER THE RIGHT MUTATION AND STILL BE MEASURING THE WRONG THING

The sharpest lesson of the 2026-10-15 round, and it survived two layers of review that both
looked fine.

`session_audience_and_authorship.rs` rows 2 and 3 drive a request addressed to **another
peer**. They passed. The rung-3 mutation (delete the `audience` comparison) reddened them.
Every signal said the gate worked.

**But the mutation's measured answer was `403 capability_denied`, not `200`.** Those rows
carried no `resource` target, so a bare `system/tree:get` was refused at the *scope* step
whether or not the audience rung existed. They were only ever distinguishing **one refusal
from another** — and the claim they are named for, *a request addressed to another peer is
**executed***, was never under test. Adding an in-grant `resource` made the same mutation
answer `200 Served`, which is the actual defect go measured.

**The check that catches this is not "does the row redden" but "does it redden AS the defect
the row is named for."** Read the mutation's *value*, never just its colour:

- a row whose both arms are refusals measures a **code**, not a behaviour;
- if removing the gate still refuses the request, the row cannot speak for *"the gate is what
  stops this"*;
- **a control that is red for an unrelated reason is the same bug one row over** — row 1 here
  first failed `403 capability_denied` and would have read as "the audience gate refuses
  everything."

⚠ **The converse, measured 2026-11-12: a mutation that leaves a row GREEN because a STRONGER
guard answers the same pair.** K-5 (*a third-party mint presented at a peer other than its granter
is refused*) was written as a root presented elsewhere. Deleting the granter rule left it green:
§5.5 root trust refuses a foreign root with the same `(403, capability_denied)`. The rule is
reachable only on an INTERIOR link, where root trust is satisfied, and that row
(`k5_an_interior_mint_whose_granter_is_not_this_peer_is_refused_though_its_minted_under_is_held`)
goes red. **When a guard sits behind another that answers the same pair, the row has to reach the
inner one's input with the outer one satisfied** — and asserting the message, not only the pair,
names which guard answered.

## ⛔ MUTATION ANSWERS ARE MEASURED, NOT PREDICTED — THREE OF FOUR PREDICTIONS WERE WRONG

The header table of `session_audience_and_authorship.rs` was written from reasoning, then the
mutations were run. The corrections, all four:

| predicted | measured |
|---|---|
| rung 3 off → rows 2,3 serve `200` | ✅ only **after** the fixture gained a `resource`; first measured `403 capability_denied` |
| authorship rung off → `400 verification_failed` (go's value) | **`403 capability_denied`** — these frames' author is not the cap's `grantee`, so §5.2's chain step answers first |
| authorship moved below the signature check → **row 5 only** | **rows 4 and 5**, with two *different* wrong codes (`403 capability_denied`, `401 authentication_failed`) |
| absent `audience` permitted → row 3 only | ✅ correct |

⚠ **The second row is the transferable one: the code a peer emits for a given frame is
FIXTURE-DEPENDENT.** go measured `400 verification_failed` for its own two-proof frame and we
measure `403 capability_denied` for ours, from the same missing rung, because the fixtures
differ in whether the author is the capability's grantee. **So an in-tree gate cannot be
written to go's observed value, and a cross-impl number cannot be reproduced from an in-tree
one.** The cross-impl measurement is the authority; the local file is the floor.

**Write the table after the run.** A predicted mutation table that is 75% wrong reads
exactly like a measured one.

---

## A mutation that only half-applies reports PASS, and reads as a vacuous row

**Symptom.** You mutate the fix, the row stays green, and you are one keystroke from writing
*"this row measures nothing"* in a packet.

**Mechanism.** Ratified already, in the shape where a `cargo fmt` reflow broke a string-replace.
**Hit again 2026-10-19 in a new shape: the rule had TWO enforcing expressions and the mutation
removed one.** Admission tests `first_control_byte(&normalized)` *and* `path_rules_hold(&normalized)`
— and `path_rules_hold` tests control bytes too. Killing only the first left the rule fully
enforced; the D-16 row stayed green and looked toothless. It was the **mutation** that was
toothless.

⛔ **So asserting the mutation TEXT was found is necessary and not sufficient.** The text was
found both times. What was missing is the other half: **after mutating, confirm the behaviour
actually moved** — if neither the row nor any other row changes colour, the mutation did not
land, and that is a fact about your edit, not about the row. A mutation that changes nothing is
indistinguishable from a rule that does nothing, and the two have opposite remedies.

The honest sequence, and all four steps are load-bearing:

1. assert the mutation text exists (else a silent no-op);
2. apply it, and **re-read the function** — count the expressions that enforce the rule;
3. run, and require the expected rows to go **red with the expected value** (`403
   capability_denied`, not merely *not-400*);
4. restore, and re-run to green.

**Provenance.** post-`0.8.3.29` D-16 build, 2026-10-19; first shape at `0.8.3.29`.

⛔ **Undo a mutation with the INVERSE EDIT, never `git checkout -- <file>`** (2026-11-10, twice in
one session). Step 4's restore by checkout resets the file to HEAD, and **the fix under test is
unstaged work in that same file** — the first restore deleted 235 lines of new rows, the second the
fix in `supersede_attestation.rs`, both silently, and the gate would then have run against a tree
missing them. **Do:** `git add` the fix and its rows **before** mutating (a checkout then restores
the index, not HEAD), and after restoring grep that the fix's text is back (`grep -c`) before the
next run.

**Hit again 2026-11-04 (companion DRAFT 15/16), twice in one session, and the remedy splits.**
Two of twenty planted defects left their row green, and both times a SECOND enforcement point
answered:

- *A handoff of a recovered target is not applied* (item 55): deleting that check, the handoff
  was refused anyway — its chain runs through the recovered cert, which item 57 excludes from the
  walk. **Remedy: an input only the mutated site refuses** — a second, unrecovered cert of the
  same key keeps the chain alive, and the row then went red (`item55_a_lifecycle_event_binds_its_target`).
- *A move to the current mode is a no-op* (item 51): `publish_attestation` already guarded the
  unbind with `op != new_path`, so the hazard the ruling names never existed here. **No input
  separates the two guards; the honest report is "held already, the new branch is redundant"**,
  never "the row caught it".

---

## ⛔ A mid-file `#[cfg(test)]` blinds every scanner that truncates at the first one

*(Ratified 2026-11-24: the second instance, in a different shape — a test-only FUNCTION, not a
module. -P moved the §6.5 reciprocal mint out of `core/peer/src/remote.rs` and left its fresh-mint
builder behind under `#[cfg(test)]`, beside production code. Both pinned-count gates
(`mint_site_authority.rs`, `issuance_record_sites.rs`) then read the deliver-token mint below it as
GONE. The builder now lives in the file's `mod tests`.)* **Rule: test-only code goes in the
file's test module, never `#[cfg(test)]` beside production code.** Enforcement: the pinned-count
scanners, which fail loudly on exactly this — a search-only scanner would have reported clean.

**Symptom.** A pinned-count gate reports that a site in an unrelated file *"vanished"*, after an
edit that added only a test.

**Mechanism.** `mint_site_authority.rs` scans sources for capability constructions and truncates
each file at its **first** `#[cfg(test)]`, so production code below that point is invisible.
Adding a `#[cfg(test)] mod` **beside the function it tests** — at line ~860 of a 5 600-line
`core/capability/src/lib.rs` — hid every mint site between there and the real test module, and
the gate reported `core/capability/src/lib.rs` dropping from 1 to 0.

⭐ **The gate was right and the placement was wrong.** An inline test module goes at the **end**
of the file in this tree, not next to its subject, and that is now a property the scanners
depend on rather than a style preference. Any new truncating scanner inherits the same
assumption.

⚠ **Note which way this failed: loudly.** The scanner's pinned-count design is what made a
silent blinding into a build failure — a scanner that merely *searched* would have reported
clean and been wrong about three dozen sites.

**Provenance.** post-`0.8.3.29` DRAFT 1 build, 2026-10-19.

---

## Four rows of one round passed with their guard off, each for a reason only the mutation showed (2026-11-24)

*(Instances of the ratified mutation rule — `AGENTS.md`'s *"assert the mutation text was found,
then require the behaviour to MOVE"*. Deliver-token DRAFT 2, -P, G-24a-2 and the §4.7 marker
loop, one session; every row below was green with its fix reverted until re-rigged.)*

| row | why it passed with the guard off | re-rig |
|---|---|---|
| `a_token_whose_leaf_grantee_is_not_the_publisher_is_refused` | the other grantee's `system/peer` was not in `included`, so the chain did not ASSEMBLE and provenance refused on that | carry the identity; only the grantee differs |
| `a_head_this_peer_did_not_sign_is_not_served_or_chained_from` | (1) the forged head's `root_hash` was the secret itself, no trie node, so a closure walk reaches nothing under either rule; (2) under the universal prefix a write at the head path moves the tracked root and the publisher REPLACES the head in the same cascade — even a direct `set`, because `shared.location_index` notifies | a trie node naming the secret; track `app/`, not `/` |
| `the_engines_own_lost_marker_notifies_no_subscription` | (1) the token did not decode, so the engine ended the subscription with a sync marker and never reached the deliverer; (2) the row counted MARKERS: a second identical marker re-binds the same path and fires nothing, so the count stays 1 while the loop ran | a token that decodes; assert the DELIVERIES (measured: 2 before the fix) |

⭐ **Each was green for a reason one step away from its subject.** The discriminator was the
same every time: break the guard and look at what still refuses.

---

## A count row whose two constants are nearly equal is vacuous at most inputs

*(2026-10-19; gate `a_frame_past_one_transport_message_is_split_on_this_binding_s_bound`.)*

**Mechanism.** `plain`/`tls13` admit a 65,534-byte `DATA` body and `ecs` admits 65,518 — they
differ by the AEAD tag. A row was written to prove the stream writer splits a frame on *this*
binding's bound, asserting the transport-message count over a payload of `PLAIN_MAX_BODY + 4096`.
**It passed under the mutation it was written for.** At that size both bounds give 2 messages:
`ceil(69630/65534) = ceil(69630/65518) = 2`. The row measured nothing.

⛔ **When a row asserts a value derived from two near-equal constants, pick an input where the
derived values DIFFER, and prove it by mutation.** Here `2 × PLAIN_MAX_BODY` gives 2 against 3.
Size it *from the constants* so it tracks them, rather than writing a literal that can quietly
stop discriminating.

⚠ **This sharpens the existing rule, it does not replace it.** *"A mutation that does not apply
reports PASS"* is about the mutation failing to land; this is about a mutation that lands
perfectly on a row whose chosen input cannot resolve the difference. Both present as a green row.

## A row that HANGS is a gate that reports nothing

*(Same round, same row.)*

The mirror mutation — the larger bound applied to an `ecs` session — makes `seal` refuse the body,
so the writer dies and the reader waits forever. The row "failed" by never finishing, which under
a suite timeout is indistinguishable from infrastructure trouble and under none is a stuck
session. ⛔ **Put a deadline on any read whose counterpart is a task that can die**, so a wrong
answer is a failing row with a message rather than a stall.

## Where a cross-impl instrument exists, the same-side row says what it is NOT for

*(2026-10-19; `core/peer/tests/channel_binding_vectors.rs`.)*

The `tls13` binding value is the RFC 9266 exporter, and `ENTITY-CHANNEL-TLS13.md` §4 makes
cross-stack agreement the *definition* of implementing it: *"a stack implements the exporter only
if its output matches an independent stack's."* Two ends of one codebase agree under a wrong
label or a wrong Derive-Secret context, so a loopback handshake establishes **everything except
the one value the binding is named for**.

⭐ **Three instruments, and they cover different things — say which is which in the row.**
(1) The published vectors (`test-vectors/v1/{plain-binding,tls13-exporter}-vectors.json`, digests
quoted in the module header so a re-pin is visible) pin the arithmetic against stacks that are not
ours. (2) A sibling's validator over the live binding is the only check on the *live* path, because
`rustls` exposes no exporter secret and §6's *"its live exporter output"* is not reachable from a
test here. (3) Loopback rows cover composition — that the handshake completes, the group is
verified, ALPN matches. ⚠ **The row that cannot see a wrong value must say so**, or a reader takes
the green as covering it.

⭐ **A published NEGATIVE value is worth more than the positive one alone.** The `tls13` vector
carries the exporter computed with the empty string where RFC 8446 §7.5 requires `Hash("")` —
a convention a shipped stack (Haskell `tls` 2.4.3) got wrong. Driving **both** proves the two are
distinguishable *and* which one this implementation computes; the positive alone proves only that we agree
with something.

## A test path that does not reach the thing under test

- ⛔ **A row that calls the checked function DIRECTLY cannot witness the call site — and the
  escape can be invisible, because a different site may answer identically.** *(Candidate: bit us
  once, 2026-10-20, building R-1; found by running the mutation, not by reading.)* Two unit rows
  drove `hop_authorized` with three ceilings each and were green, precise and mutation-verified
  against `DispatchCeiling::PeerRoot`. **Deleting `if !hop_authorized(..)` from
  `PeerRelayForwarder::forward` left both green** — a test path that does not reach the gate,
  measuring a gate nobody is obliged to call. That is `AGENTS.md`'s *no outbound sub-dispatch by
  any path that does not reach the gate*, reappearing one layer up in the test tree.
  ⭐ **The second half is what makes this expensive to find.** The row that *does* drive
  `forward` still passed with the gate deleted, because the hop then reached the next peer, whose
  own grant did not cover `system/relay:forward` either — so its refusal came back through the
  propagation arm wearing **the same `(403, capability_denied)`**. One mutation, two
  indistinguishable routes. **Enforcement:** drive the real entry point, and assert something
  only your own site produces — here the refusal's `message` (`PD-2` present, *"the next relay"*
  absent), which is the only observable that names *which site answered*. ⚠ **This is the one
  legitimate use of a failure-message assertion**: `AGENTS.md` warns that a row whose message
  asserts the old diagnosis cannot catch its citation going stale, and that still binds — the
  assertion here is on the *subject's* message, not the row's, and it is the discriminator rather
  than the claim.

## A fix at the producer, and the consumers nobody enumerated

- ⛔ **Teaching a producer to emit a richer value is half a fix; every consumer of that value is
  the other half, and a row that asserts the RETURN VALUE cannot see any of them.** *(Candidate:
  bit us once and inside a single commit, 2026-10-20, S-26.)* `resolve_transport_address` learned
  to emit `plain://host:port` so a published profile's `channel` would reach the dial, with a
  mutation-verified row asserting exactly that string. `get_or_connect` then handed the **whole**
  string to the connector, whose `strip_prefix("tcp://").unwrap_or(addr)` left the scheme on, so
  the TCP connector resolved `plain://127.0.0.1:34481` as a host and a port and **every such dial
  failed**. `connect_and_pool` had split it since the binding schemes landed; this path never
  had to. **Enforcement:** when you change what a value *means*, grep its consumers before the
  row — and where the change makes one string carry two facts, pin the **pair** (`plain` to the
  session layer, `tcp://host:port` to the connector), because stripping for both loses the
  binding and stripping for neither is the defect.
  ⭐ **How it was actually found, and it is a note about reading a sibling's output:** go's row
  **changed its message and kept its verdict** — *"the target dialed a profile naming plain and
  opened with `\"ECS\"`"* became *"the target never dialed the counterpart's plain profile within
  15s"*. Both FAIL. **The verdict carried no information and the message carried all of it.**
  A re-run that only compares pass/fail counts between two tips cannot see a defect move; read
  the detail lines of a row that was already red.
  ⚠ **And the third defect only became reachable once the second was fixed** — the request
  authored over `plain` carried no `expires_at`, because `AuthoredTerms` had no caller at all.
  A row gated behind an earlier failure is not evidence about anything past it, which is the
  *"a pass can exit 0 without running"* shape at the level of one check's two halves.

- ⛔ **A defect that makes a feature INERT also hides every guard of that feature that is not
  running — so fixing the feature can arm the hole.** *(Candidate: bit us once, 2026-11-06,
  browser-rust K-19, `79f333b`.)* `canonicalize_prefix` left the peer id on an absolute
  revision prefix, so `config_matches` never fired for one — the reported defect. The **same**
  canonical form fed §6.1's required-exclude validator, where `/{peer}/` became `{peer}`,
  "encompassed" no `system/…` path, and a whole-namespace auto-version config **with no excludes**
  was accepted. Inert while the matcher was broken; fixing the matcher alone would have switched on
  the reentrancy cascade §6.1 forbids. **Enforcement:** when a value's spelling changes, grep
  **every** site that canonicalizes it — `grep -n canonicalize_prefix extensions/revision/src` was
  five sites, one of them a guard — and drive the guard through the handler with the input the old
  spelling made inert (`config_set_holds_a_peer_qualified_prefix_to_the_required_excludes`).
  ⚠ **Same session, two more of `AGENTS.md`'s ratified shapes, each now a gate rather than prose:**
  one inventory spelled twice (manifest op literals beside `operations()`, 5 of 26 drifted, **and
  go's validator was green A/B on all eight categories that read them** —
  `handler_manifests_advertise_what_dispatches.rs`); and a store keyed by the **carried** hash, so
  an L0 put that crossed a wire could shadow another entity's name (`put_content` validates;
  `put_content_refuses_an_entity_whose_hash_is_not_its_own`).
- ⛔ **A rule built at the reader you were asked about is unbuilt at every OTHER reader that reaches
  the same statement — and "terminates by construction" was true of one of them.** *(2026-11-02,
  companion DRAFT 12 item 33; the *one rule, every statement* discipline, by reader rather than by
  restated predicate.)* Our interim for A-R32-1 made `Walk::revoked` count a quorum's own
  revocation R by its fields alone, and our report said the walk *terminates by construction* —
  true. But ATTESTATION's generic liveness reaches the same R by another road
  (`is_attestation_live(U)` → R's liveness → QUORUM's registered verifier for R′), and there R′ fell
  through to `current_signer_set(Q)`: stopped only by the resolution bound inside a walk, and
  **verified** when asked at top level, so generic liveness answered U live while the walk did not.
  go's wire row `quorum_own_revocation_is_final` passes under both mechanisms, which is why go's
  relay said to check it in-process. **Enforcement:** for a rule about a STATEMENT, enumerate every
  entry point that can be asked about that statement (the walk, `verify_attestation_signature`,
  `is_attestation_live`, the keeper's `entitled_signers`), and drive the row through the one that
  is not the walk — `a_quorums_own_revocation_is_final` asserts on the verifier and on generic
  liveness, signed by the set that holds Q (the only signer for which falling through verifies).

## ⛔ A positive authority row built on UNSIGNED fixtures is the defect, written down as the spec

*(2026-11-02, go `-11-02-b` §3a.)* `recognize_on_attest_positive_returns_role_grants` recognized
a peer through two identity certs **nobody signed**, over hashes no key derives. It passed for
months because recognition counted live certs and never verified them. The day verification
landed, the positive row went red, and only the negatives had been written to catch anything.
**A positive row whose fixture signs nothing asserts presence, not validity**, and it holds the
defect in place: the fix reads as a regression. go met the same class from the other side (a
12-deep resolution "passed" because no level's cert was ever verified, so nothing recursed): *a
row that passes too easily is a finding*.

**Do:** build an authority row's fixture from real keys, with each signature the reader relies
on, and pair it with the negative that differs by exactly that signature
(`recognition_refuses_an_unsigned_{agent,controller}_cert`). *(Second instance, 2026-11-07: the
`rz_level2` fixtures armed unsigned principals, and the moment a standing capability had to
verify, both positive controls refused for the wrong reason. They now sign and keep at the
pointer.)* *(Third, 2026-11-24, deliver-token DRAFT 2: while a same-peer delivery presented no
token, nothing checked what any producer minted. The day an arrival checked it, the SDK's token
named `system/inbox` for a handler at `system/sdk/subs/{id}` and travelled without its signature,
and 18 fixture rows here — py counted 33 of its own — held tokens rooted at the wrong peer. **A
shortcut that never checked hides every producer it never checked.**)* **Enforcement:**
`core/handler/tests/liveness_is_not_validity.rs` fails any reader that keeps a live statement
without verifying it, and the row pairs in `extensions/{identity,role}/src/tests.rs` move under
the plant of removing each verify (measured 2026-11-02).


## ⛔ A rule every row reaches by INVOKING the op is not built on the SYNC road

*(2026-11-05; the second shape of AGENTS.md's "a step wired into the post-establishment
dispatcher does not run on the handshake", so the class is the same: one rule, two entry points,
every row through one of them.)* IDENTITY §6.3 is *"the convergence point … regardless of source
(sync, …)"*. Ours ran only when someone invoked `process_attestation`: a `tree:merge` ran the
keeper and nothing else. So a synced cert that did not verify stayed bound, a synced publish seeded
nothing, and a synced retirement applied nothing, while **every in-round row, ours and go's, was
green**, because every one of them invoked the op over a path. go's two-peer rows (DRAFT 17 §4,
statements delivered by `extract` + `merge`) were the first instrument on the other road. They
found the arrival gap's last trace in the keeper: a recovery's second-anchor signatures were never
kept (`item49_a_synced_recovery_keeps_the_cached_publishs_set_too`).

⚠ **And the obvious fix was wrong in a way no single-binding row shows.** A `SyncTreeHook` judges
per binding, and a merge binds in path order (`system/identity/…` before `system/quorum/…`), so
fail-closed per binding would unbind every cert synced together with its quorum. The pass runs once,
after the whole merge (`entity_store::PostMergeHook`).

**Do:** for a rule the spec says holds *regardless of source*, name every road into the store (an
invoked op, a local create, a merge) and give each one a row. **Enforcement:**
`core/tree`'s `a_merge_runs_its_arrival_passes_once_after_every_binding` (FAILs when called per
binding) and `extensions/identity`'s `an_arrival_that_does_not_verify_is_unbound_and_one_that_does_stays`,
`item54_on_arrival_a_publish_seeds_before_a_recovery_in_the_same_merge_is_judged`,
`item55_on_arrival_a_retirement_by_another_quorum_is_unbound_and_revokes_no_cap`, each
mutation-verified. go's `identity_d17_two_peer_*` rows are the wire measurement.

**The first shape, relocated from `AGENTS.md` (2026-11-10).** Member types was wired into the
post-establishment dispatcher, and `authenticate` — the frame every session begins with — was never
typed (D-1, found by go). No row of ours could have caught it: a harness holding a
`RemoteConnection` drives an established session by construction. §4.7 step 1a is a **second call
site**, in `handle_connection`.

**The third shape, 2026-11-10 (cut F, go `-09-k` §4, G-R09k-2) — and this entry's own *Do* named
it.** After the merge road was built, phase 2 ran on two roads (invoked, merge) and still not on the
third: `create_attestation` / `supersede_attestation` ran phase 1 (`local_create_refused`) and
returned. IDENTITY §6 names *"local create_attestation, local supersede_attestation"* among the
roads. Harmless until §7.10 bounded a cap by its cert: then a renewal created here left the
controller holding a cap that ends at the first cert's expiry, a lockout. go found it in its own
tree and read it in ours; **the list above said "a local create" and we built two of three roads
anyway** — a written rule with no row per road is not enforced. **Enforcement:**
`r710_a_renewal_created_here_mints_the_new_cap` — with only the local-supersede call reverted it is
the one row that FAILs. ⚠ `revoke_attestation` still runs its §6.4 cascade inline rather than
through `local_create_processed`; equivalent today (a revocation has no `apply_cap_effects` arm),
and a second statement of the effect if that changes.

**The fourth shape, 2026-11-11 (`K-27`, found by `entity-browser-rust`) — the DIAL has two roads
too.** The §6.5 dialer-side ingestion (keep the responder's signature over the handshake
capability, retain the capability while held) was inline in `adopt_transport_connection`, the lazy
`get_or_connect` road, and absent from `connect_and_pool`, the explicit `connect_to` road every
binding takes. An explicit dialer held a credential whose chain it could not bundle
(`collect_chain_bundle` → `Unreachable`), so PD-2's Dimension-4 relaxation never fired for it.
Every row that reached a peer came in by the lazy road. It surfaced only when `system/revision` got
the `internal_scope()` it had also been missing: the first fix moved the failure one gate down,
and browser-rust's draft answered it with `peers: ["*"]`. **A wildcard that makes a row green is a
step missing from a road until you have shown otherwise.** ⚠ **Our own pull row had pinned the
defect as the expected value** — `(502, remote_fetch_failed)`, read as *"no route in a
single-peer harness"*. It now asserts `remote_empty`, which only a dispatched `fetch` can produce.
**Enforcement:** one function, `remote::keep_the_held_connection_grant`, that both roads call;
`bindings/sdk` `a_two_peer_pull_over_an_explicit_dial_merges_the_remotes_records`, red with either
the call or `internal_scope` reverted.

**The fifth shape, 2026-11-21 (go `-20-f` §4 / SA-PY-136, found by reading another seat's fix against our
tree) — RESTART is a road.** `subscribe` checks that the caller's capability grants `subscribe` over the
pattern, and that a payload needs `get`. `SubscriptionEngine::load_async` re-arms every stored record that
decodes and checks neither, and the delivery decision (`decide`) checks only that the `deliver_token` is
held and unexpired. **So a record planted by `tree:put` under `system/subscription/` is armed at the next
boot.** No row restarts a peer over a record that `subscribe` did not write, so every row was green.
**Add to the list of roads: re-arming from the store at boot.** Every check made when a record is
*accepted* has to be made again when it is *loaded*, or the store becomes a way round the check.
**Enforcement owed:** a row that plants the record by `put`, restarts, and asserts that nothing is
delivered (with the mutation red). It is built with the fix, which is first in our `-21-a` §3 order.

**The sixth shape, 2026-11-25 (go `-25-m`/`-25-s`, G-25r-4) — ONE ARGUMENT, TWO JOBS, and `None` for one
switched off the other.** `5410f7e` minted the dialer's `authenticate.grant` from `reentry:
Option<Arc<PeerShared>>`, the argument that also makes a dialed link a reentry target. The relay forwarder
passes `None` **on purpose** (its next-hop links stay response-only), so the relay hop dialed with no grant
while every other road sent one. go's dialing-end row dials through the relay forward, the one road it can
trigger from outside. **Do:** when a new step hangs off an existing `Option` context, grep every caller
that passes `None` and ask whether it declined the *old* job or the *new* one. **Fix:** a grant-only
context (`remote::get_or_connect_granting`, `grant_from`) read by the mint alone; the forwarder holds the
peer weakly, bound in `start_engines`. **Enforcement:**
`relay_forwarder::tests::g25r4_a_relay_hop_s_dial_carries_the_relay_s_grant` drives the real `forward`
(red with `grant_from` forced to `None`), plus its unbound control.

## A pass that judges each statement ONCE, in bind order, lets one statement's side effect go stale under another's verdict

- ⛔ **Judging once in order makes the verdict a function of the order whenever accepting one
  statement changes what another reads.** *(2026-11-05, repair set §7.2, R-G-05h-1; candidate.)*
  The arrival pass seeded publishes first and then judged each identity statement once. Item 54's
  entry move is a side effect that another recovery's §9.4 verdict reads. X (naming
  `old_handle = k1`) judged first passed against Q′'s entry. R then moved the entry for k1, and
  nothing judged X again. With R first, X was refused. Our in-process arrival rows each carried
  **one** statement reading an entry, so none could see it. **The fix is a fixed point:** judge
  every statement every pass; run the side effect a verdict reads on first acceptance; unbind
  only at the fixed point; run the side effects no verdict reads once, at the end, for what is
  still accepted. **Enforcement:**
  `two_statements_reading_one_entry_have_one_verdict_in_both_bind_orders` (both orders; red at the
  parent). The residue, a moved entry that a later refusal does not undo, is `A-R38-1`.
- ⚠ **Phase 1 had been stated twice** (`local_create_refused` and `process_bound`), so §9.2 would
  have landed on one road. It is now one function, `judge_bound`, that every road calls. That is
  AGENTS.md's *one rule, every statement* applied before the drift instead of after it.

## A rule that becomes a MINIMUM re-opens every row that used an over-length value as its NEGATIVE

*(2026-11-07, I-3.)* `is_peer_id` required exactly 46 characters; §5.4 says *at least* 46. Two of
our rows used `{pid}x`, 47 Base58 characters, as their example of "not a peer". After the fix
both were red, and the tempting edit was to pick a longer garbage string. **Decode it first:**
`{pid}x` is key_type **0x3a**, which has no declared form, and §5.4 leaves such a segment
*addressable* (0.8.3.24). By the text it names a peer, so the row was asserting the old rule. The
re-taken rows drive what the text actually refuses: a shape failure (non-Base58) and a form failure
(a declared key_type with the wrong digest length). This is an instance of AGENTS.md's ratified
*re-take a moved check's rows; do not port them*. **Enforcement:**
`core/peer/tests/d_an_address_names_a_peer_or_is_refused.rs` and `core/entity`'s
`extract_peer_reads_the_uri_authority_not_the_local_peer`.

⚠ **Adjacent, same session:** an assertion MESSAGE shaped like an emission pair (`STATUS_OK,
"control"`) is read by `status_code_vocabulary.rs` as a new code. Write messages as sentences.


## A probing request in a row's BEFORE arm can change the state its AFTER arm measures

*(2026-11-12, the dialer-side `connect:renew` rows.)* Row 2 drove a *"refused before the renew"*
dispatch over an accepted connection, then renewed. The renew answered *"no connection"*. The cause
was the probe, not renew: `send_execute`'s local `no originating authority` refusal (nothing sent)
comes back as `PeerError::ConnectionError`, and `make_execute_fn` treats every `send_execute` error
as a transport failure. So `demote_peer_on_transport_error` **evicted the live accepted endpoint**
and wrote the peer `suspect`. **Do:** when a before arm exists only to show *not yet authorized*,
read it as **state** (`originating_capability().is_none()`) unless the refusal itself is under
test. When a probe changes the outcome, the probe has found something. Here it is an open defect,
pinned by the ignored row
`a_dispatch_refused_before_sending_does_not_evict_the_accepted_connection`
(`bindings/sdk/tests/connect_renew_dialer_side.rs`, red under `--ignored`).

⚠ **Same file, second trap: an `entity-sdk`-only test build has NO `system/capability` handler.**
entity-sdk builds `entity-peer` with `default-features = false` and does not forward
`capability-handler`. §4.4's policy union is gated on that handler being registered. Without it,
a policy entry a fixture writes is **silently ignored**, every renew re-mints the floor, and a
positive row can only be red for a reason unrelated to its subject. The workspace-wide `make test`
unifies the feature back on, so the row would *pass there and fail under `-p entity-sdk`*.
**Enforcement:** the crate's `[dev-dependencies]` enables `entity-peer/capability-handler`, and
`widen_policy` asserts the handler is registered before writing.

## ⛔ A second reader of the same medium can be ORDERED behind the write you meant to catch

**Mechanism.** To prove *"a `put` that answered is on disk"*, a row opened a second IndexedDB connection on the
same database after the `put` and read the binding. It passed with the write scope bypassed, which meant the
answer came back before the commit. IndexedDB queues the second connection's read transaction behind the
flush's write transaction, so the reader always saw the flush complete. **The instrument was ordered behind
the event it was meant to race.**

**The rule.** A row whose reader shares the writer's medium must show the race can happen: run it under the
mutation and see it go red. If it cannot go red, it is vacuous. Withdraw it and say so; don't keep it as
evidence. The real falsifier for *"answered means kept"* is a kill-and-reload that is outside the medium's
ordering, which browser-rust's e2e can do.

**Enforcement.** The mutation is run, and both results are recorded in the commit: the two
`idb_barrier_browser.rs` rows go red with the IndexedDB store's scoped branch bypassed in `set`/`put`, and the
reopen row did not. **Provenance:** store round, 2026-11-17.

## A process-global counter asserted with `> before` passes under the tests beside it (2026-11-17, K-50)

**Symptom:** a counting row stays green with the counting line deleted.

**Mechanism.** `scope::unscoped_writes()` is one process-wide atomic, and `cargo test` runs rows
on parallel threads, each writing. `assert!(after > before)` is satisfied by **any** row's write,
so the row measured the suite, not the store. `an_unscoped_write_is_counted` had the shape from
the day it was written; its K-50 sibling for `remove` showed it, by passing under the mutation.
**The rule:** assert an exact delta on a reading only this row can move —
`scope::unscoped_writes_on_this_thread()` (a deferred store is single-threaded) — and run the
mutation.
**Enforcement:** `an_unscoped_remove_is_counted_on_both_stores` (red with either store's
`note_unscoped_write` removed). **Grep:** `> before` against a global counter.

## A fixture that adds a write "so the path runs" hides the case with no write (2026-11-17, K-49)

**Symptom:** a row is green and the defect it is named for is live, for inputs exactly like its own
minus one line.

**Mechanism.** The W-B2 row gave its scope an unrelated location write *"so the scope has a commit
to make"*. Without that write, a scope whose only write was a duplicate had **no** pending entry.
`commit` answered `Ok` at once, so a dispatch that re-put an unsaved body was answered *kept*. The
helper write made the row reach the queue-wide wait, and it also kept the row from ever showing the
empty case.
**The rule:** when a fixture adds anything to make the code path run, add the sibling row without
it. The empty case is usually the defect.
**Enforcement:** `a_scoped_dedup_of_an_unflushed_body_is_not_kept_until_that_body_is` (no write of
its own; red with `has()`'s reliance removed). **Grep:** `so the scope has` / `so it has a` in a
row's comments.


## A type change that makes you WRAP a value can wrap the very thing you are replacing (2026-11-18, K-54 (b))

- ⚠ **CANDIDATE.** Moving the pipeline methods off `LocationIndex` broke ~45 test sites that built an engine
  over a bare index. The mechanical fix is `Unhooked::over(li)` (the old no-hook default, named). Safe where
  the compiler names a **concrete** bare type (E0277, `MemoryLocationIndex: WritePipeline` not satisfied).
  **Not safe where it names a type-ERASED one** (E0308, `expected WritePipeline, found LocationIndex`): two of
  those were a `NotifyingLocationIndex` erased to `Arc<dyn LocationIndex>` (`subscription::chain_error`'s
  row, `continuation`'s retention row, the one that needs `RetentionEndHook`). Wrapping either would have
  compiled, dropped every hook, and left the row asserting nothing. **Trace an erased value to its `let`
  before you wrap it; retype it instead if it is the real thing.** Tool used: an origin tracer over the
  compiler's `file:line:col`, auto-wrapping E0277 only and stopping on every E0308.

## A step sized by a grep of method NAMES misses the writes that reach the same code by another name (2026-11-18)

- ⚠ **CANDIDATE, second shape of step 1's miss** (step 1 listed five unscoped roads; a sweep found nine).
  Step 2 was sized as "~60 call sites" of the `_with_context` methods. But on the dispatcher, plain
  `set`/`remove`/CAS run the hooks too (`set_impl(.., None)`), so ~410 plain writes were pipeline writes under
  another name, and the plan's target (*a pipeline that does not implement `LocationIndex`*) would have
  meant retyping all of them. **Size a step by what the code DOES at the seam, not by the names that cross
  it:** read the implementation of the trait you are splitting before counting its callers. Measured with a
  grep per method form, recorded in `PLAN-2026-11-18-a` §4.

## A double that fails the path being WRITTEN cannot see a consumer's read of that path (2026-11-18, step 4)

**Symptom:** a row meant to witness a consumer's fail-closed read stays green when you mutate the consumer back to
reading the failure as absent.

**Mechanism.** The awaited bind reads the previous binding at its own path first (`set_async` →
`lookup`) and refuses the write when that read fails. A double that fails every read under the written path
(`UnreadableUnder` on the history head) therefore refuses the write before any consumer runs: the row measured the
pipeline's refusal, not the consumer's. Agent B found it in its own history head row and replaced the double with
one that fails only the consumer's read (`FailsFirstLookup`).

**Rule:** when the row is about a consumer, the double fails **only the read the consumer makes**, never the
path the write itself touches; the mutation of the consumer is what proves it. **Enforcement:** the mutation step
(`/tmp/mutate.sh` pattern: assert the text was found, require red).

## A comment that states ANOTHER component's failure behaviour is a claim to check in that component (2026-11-18, K-60)

**Symptom:** a site under an allow says *"fails closed: SQLite's `get` stops the process rather than answer"* and
an outside reviewer finds it fails open.

**Mechanism.** SQLite's synchronous `get` panicked on a failed **query**, which is what the comment author
checked, and mapped a row whose bytes did not **decode** to `None`. Three agents wrote the same reassurance at
five sites (the revocation views' `locate`, role `is_excluded`, the seed policy probe); browser-rust's read-only
review measured it (`-18-e` K-60). The fix went to the mechanism (`fail_stop_hash`), not to the five comments.

**Rule:** a comment that says what a store, codec or peer does on failure cites the line that does it, or is
written as a condition ("on a medium whose synchronous read answers unbound…"). **Enforcement:**
`sqlite::tests::an_undecodable_index_record_is_an_error_or_a_stop_never_an_unbound_path` (red if `get` or `list`
tolerates the row again).

## A red `make test` is not a count, and a boot that fails closed breaks fixtures that boot over a failing double (2026-11-18, step 5 (b))

**`make test` (`cargo test`) stops at the first test binary that fails.** Step 5 (b)'s first run read
*229 passed / 1 failed*: one binary's count, and three more failures sat behind it. **On a red, re-run with
`cargo test --release --no-fail-fast`** before reading a number or fixing anything, so the fix covers the whole set.

**Making a boot read fail the start breaks every row that boots a peer over a double whose reads fail**:
`UnreadableUnder` was built to fail on the waiting reads, and the boot only now makes them. Those four rows tested
something after boot (a CLI bind, the published-root head, a handshake, an HTTP poll). Their failures named the
boot (`BuildError("boot binding … refused")`), not what each row tests. **Arm the double after the build**:
`UnreadableUnder::set_armed(false)`, build, `set_armed(true)`. ⚠ Never weaken the boot rule to keep such a row
green: a boot over an index it cannot read is exactly what the rule exists to stop.

## A mutation restored with `mv` keeps the old mtime, and cargo then tests the MUTATED build (2026-11-18, step 5 (d1))

`cp f f.orig; <mutate f>; cargo test; mv f.orig f; cargo test`: the restored file carries `f.orig`'s mtime,
OLDER than the mutated build's, so cargo judges the build fresh and the second run tests the mutated code: a false
red (or a false green) on the restore. **Restore with `cp f.orig f`, or `touch f` after the `mv`.**

## A deletion takes its doc block with it, and the rationale lived there (2026-11-18, step 5 (d2))

**Symptom:** after deleting a synchronous form, its awaited sibling's doc opens *"[`Self::foo`] through reads that
wait…"* — a link to nothing — and the load-bearing *why* (revision's head-before-root ordering, the published
root's signature-before-head ordering, the CAS rationale) is gone from the tree.

**Mechanism.** The step-4 siblings were written as deltas against the synchronous form: their docs said *"X,
awaited"* and the rule lived on X, sometimes in its **body** comments. Deleting X deleted the rule. **Rule:** before
deleting a form, move its doc block and any `⛔`/ordering comment in its body onto the sibling that keeps the
behaviour, and rewrite *"[X] through …"* to stand alone. Grep after: ``rg '\[`(Self::)?<deleted>`\]'``.

## A double's failure arm that ignores its own switch fails rows it was never armed for (2026-11-18, step 5 (d2))

`UnreadableUnder::scan` refused a listing of any **parent** prefix of its unreadable one *regardless of
`set_armed`*, so a row that disarmed it to build a control read failed its control the moment the code under test
listed `"/"` (QUORUM's quorum lookup). Fixed in the double: the parent-prefix arm obeys `set_armed`. **Rule:** every
failure arm of a double reads the same switch; a control arm that fails is a fixture defect until shown otherwise.


## A mutation that makes the old code SPIN cannot be timed out from inside the row (2026-11-19, CAS refusal)

**Symptom:** a row wrapped in `tokio::time::timeout` hangs forever under its mutation instead of failing, because the
mutated loop never yields (every future it awaits is ready) and the timer never gets polled. **Rule:** score such a
mutation with an OUTER `timeout N cargo test …` and read exit `124` as the red; build first (`--no-run`) so the
timeout measures the row, not the compile. ⚠ And read the exit of the command, not of a `| tail` behind it.

## A CONTROL that fails is the fixture, not the fix (2026-11-19, CAS refusal)

**Symptom:** a row driving a chain at the cross-peer depth bound had its control (the put without `expected_hash`,
which must be refused) answer `200`. **Cause:** `prepare_event` overwrites a context's `cascade_depth` with
`depth_here() + 1`, so a chain's depth is spent by `CASCADE_DEPTH_LIMIT` writes on it, never by one write carrying a
large depth. **Rule:** when a control fails, fix the fixture before reading the row; a row with a failed control
measured nothing. Instance: `core/tree`'s
`a_put_with_expected_hash_refused_before_the_write_answers_the_refusals_pair`, whose subject is a SAME-STATUS split
(`409 hash_mismatch` vs `409 cascade_depth_exceeded`) that only the pair sees.

## A refusal row passes VACUOUSLY when an earlier step refuses for another reason (2026-11-21, -L TREE half)

**Mechanism.** `a_diff_of_a_rebuilt_snapshot_lists_nothing_the_caller_did_not_supply` asserted *"no 200 listing
X, and `502 incomplete_walk`"*. With the fix reverted (admission off), it stayed green. The walk started at the
baseline, and the empty baseline's root node was carried by no one, so the walk missed there, before it ever
reached the private trie. The refusal was real, but it came from the wrong step. The row measured the fixture.

**Rule.** Carry everything except the thing under test, whole: the baseline snapshot and its node, the leaves the
row is not about. Then require the row to go red under the mutation that removes the fix. ⭐ **The L2 instrument
that worked:** to show that *held, not admitted* answers byte-identically to *not held*, drive the same request
context against a SECOND fresh peer that does not hold the hash, and compare `(status, result.content_hash)`.
Nothing else differs between the two, which a hand-built "not held" hash cannot promise.

**Enforcement:** the row now carries the baseline whole, and its admission-off mutation run is recorded in the
commit message.

## ⚠ The site gates read a crate's `src/` as production unless the test code is where they look for it

**Symptom:** `issuance_record_sites.rs` (or another `*_sites.rs` scanner) fails with a new site in a file that only
holds test fixtures. **Cause:** the scanners skip a `tests/` directory, a file named exactly `tests.rs`, and
everything after a file's first `#[cfg(test)]` — and nothing else. A test module declared `#[cfg(test)] mod
foo_tests;` keeps its gate in the PARENT file, so `foo_tests.rs` has no `#[cfg(test)]` of its own and is counted.
**Remedy:** put it under `src/tests/` (`#[cfg(test)] #[path = "tests/foo.rs"] mod foo_tests;`), as
`extensions/subscription/src/tests/reload.rs` is. Do not add the fixture to `SITES`: a pinned test site is a
production count that lies. (2026-11-21.)
⛔ **And declare that module at the END of the parent file, beside its other `#[cfg(test)]` block.** Declared at
the top (as first merged, 2026-11-21), its `#[cfg(test)]` became the file's FIRST, and every `*_sites` scanner
stopped there — blind to all of `subscription/src/lib.rs`'s production code, while still passing. Only
`subtree_matcher_sites`'s pinned positive control (`scope_includes`'s trailing `*`) noticed, and only after a
merge. **A scanner keyed on "first `#[cfg(test)]`" is a gate a one-line edit switches off.**

## ⚠ A read-ahead over an in-memory index cannot see a batched read — the mutation stays green

*(2026-11-21, -K Amendment 5, candidate: bit us once.)* `entity_store::read_ahead` answers a
`locate` at once when the index's future is ready, and batches only what pended. Every memory
double is ready at once, so **an ordering defect between two reads in one pass is invisible**: the
first read's answer is in hand before the second is asked for, in either order. Measured: folding
the -K record step into the revocation pass (record read batched with the markers) left
`a_revoked_token_whose_record_cannot_be_read_answers_revoked` green until the index pended.
**Instrument:** `UnreadableUnder::set_lookups_wait(true)` — every `lookup` pends once, as a disk
read does. Use it on any row about *a step never reached reads nothing*, then require the mutation
to move. Rows on IndexedDB/OPFS/SQLite stores would see it for free; the memory rows do not.

## ⛔ A carried request filed in the mailbox reads `200` to every row that asserts the receive (2026-11-21, carried admission)

**Symptom:** a peer that "receives" relayed or carried requests answers every deposit `200` and every row
reading the `receive`'s status is green — while nothing ever runs. That was this tree until 2026-11-21: the
inbox filed a `system/inbox/carried` under its `request_id`. go's `relay_destination_grant` saw it because it
asserts the carried `tree:put`'s **binding**. **Rule:** a carried-admission row asserts what only the
EXECUTED inner request produces (its binding), or for a step-5 refusal the one `system/inbox/delivery` at its
`deliver_to` carrying the pair — never the deposit's status alone. And the 403 row (a relay holding no
`receive`) runs **behind its own control**: a 403 from a destination that refuses every deposit proves nothing.

Gate: `core/peer/tests/carried_admission_at_the_destination.rs` (11 rows) and the two relay rows in
`core/peer/src/lib.rs` (`test_relay_terminal_raw_frame_delivery`, `test_relay_source_route_three_hop`, right
side up again). **Mutations executed, text asserted found, measured:**

| mutation | rows that reddened |
|---|---|
| the `is_carried` branch removed (the old mailbox) | all 11, and both relay rows |
| step 1 signatures not checked | wrapper-not-signed (c), forged-and-expired (k) |
| step 1 `audience` not checked | (d) only — the dispatcher's own audience gate then refuses at step 5 and the depositor sees `202` |
| step 1 `deliver_to` not required | (g) — the request then runs synchronously and binds |
| step 2 deadline / horizon not checked | (e) / (f) |
| step 3 record not checked (`set` for `compare_and_create`) | (a)'s replay half |
| step 5 refusal not delivered | (h), (i), (j) |
| the dispatcher's carried structure step returning `None` | (i) |
| the forwarder ignoring the declared inbox / the handler resolving none / the relay grant lacking `receive` | both relay rows |

⚠ **Not run, and why:** an ORDER mutation (step 2 before step 1) — row (k) fails two steps and reddens under
"signatures not checked", which is the same observation; a mutation swapping the two blocks was not built.

## `dispatch_raw(request_id, frame)` demuxes on the id you PASS, so a mismatch is a hang, not an error (2026-11-21)

**Symptom:** every row times out with *"every EXECUTE is answered: Elapsed"* — which reads as the peer
dropping frames. **Cause:** the test passed `"deposit-{row}"` to `dispatch_raw` while the envelope carried
`"deposit-{row}-{now}"`; the response arrived and was never matched. **Rule:** compute the `request_id` once
and pass the same value to the builder and to `dispatch_raw`.

## ⛔ "Built" checked against a counterpart's INSTRUMENT covers only the rows it has (2026-11-21)

**What happened:** our `-21-b` told go and arch that release item 2 ("-L first pass") was built, because go's hole
register went 1 → 8 HOLD and every `revision` row passed. go had built -L at **six** handlers. We had built two
(CONTENT, TREE). The REVISION half, go's `223f6f15` with its nine version rows, has **no row in either instrument**,
so the register and the validator were green over an open confidentiality hole. It was caught only by reading
go's next packet, which listed what it built by commit. Corrected in our `-21-c`.
**Rule:** a completion claim names the counterpart's **build list** (commit by commit), not its row list. Before
saying an item is built, list the sites the counterpart's packet names for it and point at ours for each one. An
instrument going green says only that the rows it has now pass; that is the ratified *a gate is only as wide as
the shapes in it*, applied to a status claim instead of a gate. **Enforcement:** none mechanical. The check is the
per-site list in the packet. A tracker row that says "built" cites one commit per counterpart site.

## ⚠ A "did it rebind?" row is vacuous when the rebind would write a byte-identical record (2026-11-25, L-2)

**Symptom:** a row asserting *the binding did not move* stays green with the check it guards
deleted. **Mechanism:** the record is a pure function of its inputs, so a rebind that produces the
same bytes is the same hash and is invisible. Two `write`s a millisecond apart stamp the same
`modified_at`, so the deleted L-2 check rebound to an identical `app/files/file` and
`a_save_of_unchanged_bytes_rebinds_nothing` passed. **Fix:** make the first record differ from what
a rebind would write. There, it is bound by a read under a disk time years old. go's row sleeps
1.1 s for the same reason. **Enforcement:** the mutation (make `bound::unchanged` answer `None`)
turns the row red. Run it with `--no-fail-fast`: cargo stops at the first red binary and hides
the rest.

## ⚠ A behaviour a packet DEFENDS owes a row first — ours had none (2026-11-28, R-28c-2)

**What happened:** our `-28-c` told go and arch that rust's liveness check *withholds* a notification on a store
read failure and does not end the subscription, and argued it against go's reading. `delivery_liveness.rs` had a
revoked row and a live row. **The arm being defended had no row**, so a later edit could have flipped it with every
gate green while the packet stood. Found only while writing `-28-f`, when the packet's own sentence naming *"rust's
row"* had nothing to point at. The row is
`a_liveness_read_that_fails_withholds_the_notification_and_ends_nothing`, mutation-red with the arm ending.
**Rule (candidate):** before a packet states or defends what one arm of our code does, name the row that holds
that arm, and write it if there is none. A difference from a sibling with no row on our side is an opinion about
our own code. **Enforcement:** none mechanical. The check is the packet citing the row by name. `ColdBodiesStore`'s
`make_unreadable` / `make_readable` is the instrument for a read-failure arm.

**Same session, the stale-comment shape** (an instance of *re-take a moved check's rows*): browser-rust's
`EchoHandler` doc in `bindings/sdk/tests/composed_handler_and_seed_policy.rs` asserted *"`pattern()` must be
PEER-QUALIFIED"* as a standing fact. BR-26d-1 made it false. The row stayed green, because a qualified pattern
still works. **A fix that widens what is accepted leaves every row written for the narrow rule green and every comment
explaining the narrow rule wrong.** Grep the old rule's wording when you widen.

## ⚠ A rule that starts READING a fact fails every fixture that never had it (2026-11-30, `-41-C` F9)

**What happened:** F9 made a persisted chain's check read the root's issuance record. Sixteen IDENTITY rows, one
policy-entry row and one marker row went red at their **controls**, never at their refusals. Each had hand-minted
a root with `store.put` and no record, which no real mint does: the dispatcher's root trust needs the record
before any of these chains can be presented. py hit the same thing on the same day (four fixtures).
**Rule (candidate):** when a check starts reading a fact, a wave of red controls means the fixtures are short of
what production has. Give the fixture the fact through the production road (`record_issuance_async`, or the
binding its reader checks), then add the negative arm that removes it. Never narrow the check to fit them.
**Enforcement:** the negative arm (`a_policy_entry_whose_root_record_was_dropped_grants_nothing`,
`a_minted_under_grant_re_reads_every_link_and_the_root_record`), mutation-red.

**Same session, the in-process shape of a vacuous row** (an instance of *a mutation that does not apply…*): the
first dispatch-level G7-a row stayed green with the pointer lookup restored, because the in-process fixture never
stored the caller's identity, which a session's `authenticate` does. With nothing to resolve, the lookup found
nothing either way. **An in-process row lacks what the session would have left; run the mutation before you
trust the row.**

## ⚠ Moving a check across the order flips another seat's row whose input fails two steps (2026-11-30, G12-a)

**What happened:** `-41-C` G12 moved future-dating to validity's step, after scope. go's G12-a, which passed here
the hour before, failed. Its link also outlived its parent (`expires_at` two days out under a minutes-long
connection grant), so it failed attenuation in the chain step, which we now answer first. The row's description
says nothing about the parent: it was a two-step input by construction, not by intent.
**Rule (candidate):** when an order change turns a sibling's row red, read the row's input for a second failing
step before reverting. If there is one, the row measures order, and the fix is its input (route it) or a ruling
(route that). **Enforcement:** none mechanical. The A/B sweep (`CONFORMANCE-GATES.md`) is what surfaces it, and
the peer's own refusal log names the step that answered.

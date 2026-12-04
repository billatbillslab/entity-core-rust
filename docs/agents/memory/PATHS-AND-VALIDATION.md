# Path helpers, boundary dispositions, and fixtures

> One rule implemented by two path helpers, what a boundary may do with a malformed path, and what happens to the fixtures when a structural validator's verdict starts being consumed.

Working memory for `entity-core-rust`, indexed from
[`INDEX.md`](INDEX.md). Entries are **findable by symptom** — the bolded lead
sentence is the shape you arrive with. Each carries its mechanism, its
enforcement point, and its provenance (the promotion ladder needs the source
commit; that is provenance, not session narration).

**An entry that could become a check SHOULD become one — and is then deleted
from here.** Memory is where a finding waits while it is still only prose.

## `is_connect_path` misses the qualified §4.3 spelling — third bite

- ⛔ **`Connection::is_connect_path` only strips an `entity://` scheme. It matches
  `system/protocol/connect` and NOT `/{peer_id}/system/protocol/connect`, and §4.3 permits
  both — so any decision made with it silently covers the handshake only.** *(Ratified:
  third bite, 2026-10-01. First: `unknown_connect_operation_refusal` refused nothing
  post-Established. Second: the §4.7 post-Established rows, same cause. Third: the §5.0
  pong arm in the dialer's reader loop never fired, because an **established** counterpart
  sends the qualified form — and the loop it was answering is the acceptor's keepalive, so
  the symptom was the acceptor demoting a healthy connection.)*
  The handshake uses the peer-relative spelling because the initiator does not yet know the
  responder's peer-id; **everything after establishment uses the qualified one.** So the
  helper is right for exactly the phase in which nothing interesting happens and wrong for
  every state-independent or post-established rule — which is most of them.
  **Enforcement:** `grep -rn 'is_connect_path' --include=*.rs` and, at each hit, ask *which
  connection states does this decision bind?* If the answer is anything but *pre-hello only*,
  the test is the qualified comparison —
  `EntityUri::strip_peer_prefix(EntityUri::extract_handler_path(uri)) == CONNECT_PATH`, or
  the `qualify_path` form against `/{local}/…` where a local peer-id is in hand. Both
  existing fixed sites carry that comparison and say why.
  **And the meta-lesson, which is why this is ratified rather than a third anti-pattern
  entry: all three were found by PROBING whether a real frame reached the arm, never by
  reading the code.** The reading is reassuring in every case — the function is named for
  the thing you want. Write the vector first and watch it fail before the fix.

## A pair of helpers, one rule, two dispositions

- **A pair of helpers implementing one §1.4 rule will drift in their DISPOSITION, and the one that
  panics is reachable from the wire.** *(**Ratified 2026-09-11**: bit us twice in one day, the
  second time in a helper nobody had looked at — see the end of this entry.)* §5.4's three reserved path shapes (`./`, `../`, `*/`) are handled
  by two functions in this tree: `entity_capability::canonicalize` returned `None`, and
  `entity_entity::EntityUri::qualify_path` **`assert!`ed**. The dispatch sites run
  `validate_path_input` before `qualify_path` — which rejects `./` and `../` and **not `*/`** — so
  an inbound EXECUTE carrying `resource: {targets: ["*/anything"]}` reached the `assert!` and
  unwound the connection task, *before* `check_permission`. A `#[should_panic]` test sat over it,
  which is what made it read as intentional.
  **Three transferable parts.** (a) Same family as the `is_connect_path` bite — two path helpers,
  one rule, and a decision made with the wrong one — with a panic at the end instead of a wrong
  route. Grep: for any rule about a path SHAPE, enumerate the functions that implement it
  (`grep -rn 'starts_with("\*/")\|starts_with("\./")'`) and check they agree on the *disposition*,
  not just on the set. (b) **A guard that is a superset in one place and a subset in another is the
  defect**, and the tell is a pre-validator and a validator listing different shapes. (c)
  `#[should_panic]` on a function reachable from caller-controlled input is a finding on sight: the
  attribute converts a crash into an assertion and nothing re-asks whether the caller can reach it.
  **Enforcement:** `grep -rn 'should_panic' --include=*.rs` and, for each, answer *can a wire
  caller construct this input?* Teeth: `a_reserved_resource_target_is_answered_not_a_panic`
  (`core/peer`) drives all four shapes over the real wire and asserts a 4xx **answer**, with a live
  control after them proving the connection survived — mutation-verified by restoring the asserts,
  which reproduces the panic as a 30s request timeout rather than as a visible crash, which is the
  other half of why it went unnoticed.
  **Second bite, same day, and it is what ratifies (c): the `should_panic` grep this entry
  PRESCRIBED had two hits and only one of them got asked the question.** `EntityUri::clean_path`
  asserted on a leading `./` or `../` under `test_clean_path_rejects_dot_slash`, and the answer to
  *"can a wire caller construct this input?"* was *"not through `qualify_path`"* — true, because
  `qualify_path` answers the reserved prefixes with `NEVER_MATCH` before calling it. **That is the
  same sentence that was true about the other one until a `params` channel appeared**, and
  `clean_path` is `pub`, recurses through its own `entity://` arm (`clean_path("entity://./x")`
  panicked while `qualify_path("entity://./x")` did not), and sits on the store side of the tree.
  `0.8.2.21` then ruled the general form: *"a boundary MUST NOT assert on a malformed path"* — a
  property, not an enumeration of reachable call sites. **So the rule loses its reachability
  clause: a path helper that asserts is a defect whether or not you can currently reach it, and
  the disposition belongs at the boundary with a caller to answer** (`validate_path_input` → `400`,
  `canonicalize` → `NEVER_MATCH`). Sweeping for the property rather than for reachability also
  found `SqliteLocationIndex::set`'s `.expect("sqlite location set failed")` — a locked-database
  error as a panic in the dispatch task, which no `should_panic` grep would ever have surfaced.
  Teeth: `clean_path_is_total_on_the_reserved_prefixes` (mutation-verified by restoring the
  assert) and `a_malformed_storage_key_is_refused_and_never_panics` (`core/store`), whose rows are
  written as `remove`/`list`/`get` calls precisely because each would *unwind* rather than fail if
  the boundary asserted.

## When a validator's verdict starts being consumed

- **When a validator's verdict starts being consumed, the first thing it refuses is your own test
  fixtures — and a readable placeholder peer id is a malformed path.** *(**Ratified** 2026-10-01:
  bit us 2026-09-11 as a path-shape refusal across five crates, and again 2026-10-01 as a
  peer-id **decode** refusal across six (`canonical_peer_id`, `core/capability`). Two shapes,
  one lesson, and the second one walked straight through the enforcement check this entry
  used to recommend.)* §5.4's
  G6 makes `check_resource_scope` consume `validate_absolute_path`'s verdict on every concrete
  target. `validate_absolute_path` requires the first segment to be a **real** peer id — ≥ 46
  characters, Base58 alphabet — so `/some-other-peer/...`, `/z6MkTestPeerIdForRegistry/...` and
  `testpeer123456789012345678901234567890123456` (44 chars, and containing `0`, which is not in
  Base58 at all) all became denials. Four fixtures were one character short; three contained
  non-Base58 letters (`0`, `O`, `I`, `l`) and had *never* been valid.
  **The useful half is what the churn revealed, not the churn.** `core/tree`'s entire unit suite
  bound and addressed **bare** paths (`docs/readme`) while `effective_targets` canonicalizes — so
  the fixtures were exercising a tree state this peer cannot produce, and `handle_merge`'s
  `namespace_is_peer_id` test was false throughout, meaning every merge fixture took an
  unqualified write path production never reaches. A `qp()` helper and a qualified `ctx.pattern`
  fixed both.
  **The second shape, 2026-10-01 — Base58-shaped is not peer-id-shaped.** `0.8.2.29`
  §3.6 rule 4 + `0.8.3.20` put §1.5 **form** canonicalization on both operands of the `peers`
  match, so a `peers` value or a target peer that does not decode as
  `varint(key_type) || varint(hash_type) || digest` is *unresolvable*, and unresolvable **denies**.
  **18 rows across six crates went red and not one of them was about `peers`** — they were
  compute's tree lookups, registry's pin-entitlement row, subscription's `include_payload`
  read-auth gate, storage-substitute's chain consult. The fixtures were
  `2DFfrCdapVgjiNBPRUdNpwKLfLsmUaKHod4jmhakzBDs3W` (46 chars, pure Base58 — and decodes to
  `varint: value 16236 exceeds u8`), `"test_peer"`, `"peer-A"`, `"z6MkTestPeeridForRegistry…"`.
  ⛔ **The one-line check this entry used to recommend — length ≥ 46 and Base58 alphabet — passes
  the first of those.** It measured the *alphabet*, and the rule is about the *encoding*. A check
  that gives false confidence is worse than none, so it is replaced rather than supplemented:

  ```rust
  // The only honest check: make the decoder answer.
  entity_crypto::PeerId::from(s).decode().map(|d| d.classify_form()) == Ok(PeerIdForm::Supported)
  ```

  **Enforcement — derive, never write.** `PeerId::from_public_key(&[seed; 32])` for an
  identity-form Ed25519 id; every surviving fixture in this tree now carries that derivation in
  a comment beside it, and the one hardcoded `/test_peer/system/subscription` literal that
  shadowed a fixture was rewritten to `format!("/{}/…", test_peer_id())` so the two cannot drift.
  **And when a change starts consuming a structural validator's verdict, expect the fixtures to
  fail first and read each failure before fixing it** — 2026-09-11's were three different facts (a
  short id, a non-Base58 id, a whole suite on the wrong path shape) wearing one error, and
  2026-10-01's were a single fact wearing 18 unrelated test names. **Neither churn was the
  finding; in both cases the finding was what the churn revealed.**

- ⚠ **Under `0.8.3.21` a fabricated placeholder peer-id is no longer a peer-id
  anywhere — and the failure it produces is a DENY that names the wrong
  subsystem.** *(Candidate: 2026-10-02. `entity-core-go` warned the cohort first
  — `ROUTING-2026-10-02-d` §2 — and they were right.)*

  §1.5 now admits one `hash_type` per `key_type`, so a hand-typed 46-char Base58
  string fails at the dispatch, path and scope-readability gates. **The breakage
  does not say "peer-id" anywhere.** Ours surfaced as *"a granter-local resource
  must cover the GRANTER's own namespace"* — a capability-frame message, in a
  test about resource frames, caused entirely by `REMOTE_GRANTER` being
  `"2KRemoteGranterBase58xxxxxxxxxxxxxxxxxxxxxxxxx"`. `entity-core-py` had 26 such
  tests break and reports the same misattribution (*"no mention of peer-ids
  anywhere"*). **Budget for the misattribution, not just the edit.**

  Two consequences that are easy to miss:

  - **A fixture id cannot be made by mutating a real one.** Appending or changing
    a character changes the decoded `(key_type, hash_type)` pair. Derive:
    `PeerId::from_public_key(&[seed; 32])`.
  - ⚠ **Every canonical Ed25519 peer-id is exactly 46 characters**, so §5.4's
    *"46 is a **minimum**"* floor-not-equality rule **cannot be witnessed with an
    Ed25519 fixture at all** — it needs a non-Ed25519 `key_type` (we have Ed448
    and the `0xFE` experimental-test allocation; neither currently drives it, and
    that is a gap at this seat). *(py's finding, `ROUTING-2026-10-02-a` §4.3.)*

- ⛔ **§5.2's id-scope prohibition list is NOT a description of §5.4's wildcard
  set, and reading it as one is F40 run backwards.** *(Candidate: 2026-10-02,
  building Tranche A.)*

  §5.2 says id-scope *"MUST NOT apply the §5.4 path transforms: no leading-`/`
  universal-scope reading, **no `/*/` interior peer-wildcard**, no
  peer-relative→`/{local}/…` qualification."* Read while writing a **path**-scope
  table that enumeration parses as *what the wildcard space is*, and §5.4's own
  `matches_pattern` — which **does** define the interior peer-wildcard, recursing
  on the sub-path — is 1,400 lines away in the same document.

  Four Tranche A cells were written on the wrong reading; the implementation was
  right and the cells went red. **F40 is applying the path matcher to an id
  scope; this is applying the id scope's prohibitions to the path matcher**, and
  it fails **CLOSED** (under-grant), which is why no existing row would ever have
  caught it. A seat making this mistake in an *implementation* rather than a test
  narrows every grant silently.

  **Enforcement:** the path matcher's behaviour is `matches_pattern`'s own
  pseudocode (§5.4) and nothing else — **read it, do not infer it from a
  prohibition stated about a different scope type**. The measured facts, which
  are worth keeping because two of them are counter-intuitive: a bare `*` in a
  **path** scope canonicalizes to `/{local}/*` and is **peer-scoped, not
  universal**; a bare `*` in an **id** scope **is** universal, because the id
  matcher never canonicalizes; `/*/x` consumes **exactly one** segment and is not
  a prefix. Routed for an editorial fix as `RZ-H`.

## Two walkers over the same bytes, one depth bound — and the unbounded one sits on the bounded one's ERROR path

**Mechanism.** A recursive walk over attacker-supplied bytes needs a depth bound or a frame of
nested array heads — **one byte per level**, so the attacker pays nothing — overflows the stack and
**aborts the process**. `require_canonical_ecf` had that bound (`MAX_DEPTH = 128`) and refused the
frame correctly. `cbor_item_end`, the *other* recursive walker over the same bytes, had none.

⛔ **And the sibling's bound is precisely why this was missed.** `decode_envelope_root`
**deliberately does not run** the canonical walk — it is called on a frame that has *just been
refused*, to recover the `request_id` for §4.11's coded refusal — and it reaches `cbor_item_end`.
So the pre-authentication path that **emits the refusal** was the one that killed the process:
refusing the frame correctly, then dying while addressing the refusal. The unbounded walker sat
**downstream of the bounded walker's error path**, which is the one place a reader checking "is the
walk bounded?" does not look.

Measured, not inferred: 50 000 levels in a 50 007-byte frame → `signal: 6, SIGABRT`, *"has
overflowed its stack"*. Same class as the remote DoS `entity-core-py` reported on a null-byte path
(`ROUTING-2026-10-01-b`): cheap to send, fatal to receive, reachable before any handshake.

⭐ **P-7's wording is *"the depth bound at EVERY walk"* and the word *every* is the rule.** Grep
for recursive descent over received bytes: a `fn` that calls itself on a cursor into `&[u8]`.
In this tree that is `canonical::walk` and `cbor_item_end`; a third one is the next defect.

**Enforcement.** `core/wire/tests/depth_bound_at_every_walk.rs` — drives 200 / 5 000 / 50 000
levels through **both** walkers and through `decode_envelope_root` specifically. A regression does
not fail this test, it **aborts the test binary**, which is unmistakable. It carries the
no-false-positive half too (ordinary nesting of 0–20 still decodes) — and note that the
negative-path fixture is **not** reusable as the positive-path one: a bare nested array where
`root` must be an entity map is refused on shape at every depth, including zero, which reads as
the bound being too tight.

**Provenance.** 0.8.3.24 / P-7, 2026-10-05.

---

## §1.4's path rules have ONE site, and `char::is_control` is not it

**Symptom.** A path the rest of the cohort binds is refused here, or one it refuses is admitted
here — and every row you have is green, because they all assert *refusals*.

**Mechanism.** Post-`0.8.3.29` D-16 settles the set and F163 gives it a site:

> *"Paths MUST NOT contain a control character — U+0000 to U+001F, or U+007F — and MUST NOT
> contain empty segments."*

⛔ **C1 (U+0080–U+009F) IS NOT IN THE SET, AND `char::is_control` TAKES IT.** Rust's
`char::is_control` is the Unicode `Cc` category, which is C0 **and** C1. D-16's reasoning is
byte-oriented — *"in UTF-8 it is two bytes, both ≥ 0x80, and is never a single byte a
byte-oriented consumer acts on"* — so the predicate must read **bytes**: `b < 0x20 || b == 0x7F`.
SPACE is admitted too; it is a naming character.

**This tree had four control-character tests and three of them were the wrong one** —
`store::path_is_storable`, `tree::validate_extract_subpath`, `tree::validate_tree_boundary_path`
— while the fourth (`tree::first_illegal_path_byte`) was right and matched go. ⚠ **The correct
one is what made the other three read as consistent.** All four now go through
`entity_entity::path_rules_hold`.

⭐ **Over-refusal is the direction a refusal row cannot see, and it is a replication break.**
D-16's whole argument is *"the path set must be one set, because a peer caches another's subtree
under the other's id"* — a path one peer stores and another refuses breaks replication **at the
seam**, and it does not matter which direction the disagreement runs. Our rows all drove
`a\x01b` and asserted `400`; not one drove `a\u{85}b` and asserted it **binds**.

**`normalize` is not `normalize_path`, and the difference is a whole refusal.**

| function | strips | answers |
|---|---|---|
| `EntityUri::normalize_path` | scheme **and authority** | *what path is this* — handler dispatch |
| `EntityUri::normalize` (§1.4, D-15) | scheme only | *what address is this* — admission, `canonicalize` |

⛔ **A scheme STRIP cannot see a degenerate authority.** `entity:///x`.strip(`entity://`) is
`/x` — no empty segment, admitted, then unmatchable, then **`403 capability_denied`** where the
ruling is `400 invalid_path`. Normalizing keeps the authority: `//x`, which §1.4 refuses. That
one input is the whole of go's R-19-1, and every other D-15 input was already right here.

**Where the rules are called:** `validate_absolute_path` (dispatch, storage, entity-data path
fields) and §6.5 admission, **on the normalized entry**. Admission does **not** call
`validate_absolute_path` and does **not** test the first segment (F164) — an entry may be a
pattern.

⚠ **Where a refusal lands decides the CODE, and the code is the surface.** Refusing a control
character only at the store boundary is below scope, so one input answered `400`, `403` or `404`
depending on what the caller's grant happened to cover. *"No such path is ever acted on"* was our
defence and it was answering a different question — §6.5 gives the input **one** answer.

**Enforcement.** `entity_entity::path_rules_hold` / `first_control_byte` (the only site);
`core/peer/tests/fold_refusal_order.rs` rows 12–15, each refused input paired with the admitted
one just outside it (F165); `entity-tree`'s
`a_tree_write_refuses_c0_and_del_and_binds_c1_and_space`;
`entity-capability`'s `resource_admission_is_two_causes_over_both_members` and
`one_address_in_two_spellings_resolves_to_one_path`.

**Provenance.** post-`0.8.3.29` DRAFT 1 D-15/D-16/F163/F164, 2026-10-19; go's R-19-1 and R-19-2.

## A prefix is its absolute path in every engine — and a divergence the code DOCUMENTS is still one (2026-11-07, cut B B-4/B-4′)

**Symptom:** a version root, a tracked-root key or an exclude match differs from go's for `/`, for
a foreign prefix, or for a peer-relative `{X}/data/` versus `/{X}/data/`.

**Mechanism.** The tracker read `/` as `/{local}/` (keys peer-stripped, foreign namespaces
untracked) but stored it at the universal key, and its own doc comment called that "a spelling
mismatch in our own config … deliberately not done". The revision engine stripped the local peer
id before matching excludes, so under `/` the runtime subject was `system/history/x` where H-6
names `{local}/system/history/x`, and a foreign prefix never fired. **The rule (H-5/H-6):** a
configured prefix is resolved to absolute and read that way by the tracker, the dispatch, the
version-root builder, the validator and `tree:snapshot`'s lookup — one statement,
`root_tracker::{absolute_prefix, normalize_prefix_key, root_storage_path}` and
`engine::required_in_frame`. ⚠ **A comment that records a known divergence is a finding waiting
for its ruling:** re-read every such comment when a ruling lands in its area.
**Enforcement:** `h6_required_excludes_are_judged_in_the_prefixs_frame`,
`h6_the_dispatch_matches_the_subject_the_validator_judged`, `root_storage_path_follows_3_4_1_substitution`,
`a_configured_foreign_prefix_fires_and_heads_locally`; go's `auto_version` and `tree_operations`.

## A relative path whose first segment LOOKS like a peer id is still relative (2026-11-09, cut D D-5)

**Symptom:** a caller holding `/{local}/*` is refused `403 capability_denied` putting at `{X}/data/a`
(X peer-id-shaped), or a URI like `entity://{local}/{X}/a` is routed to X.

**Mechanism.** Arch ruled classification **syntactic** (backlog X-13): a path is absolute iff it begins
with `/`, and nothing decodes a segment to decide. Core §1.4's *Peer-relative paths* clause ("no peer_id
as its first segment") invited the guess, and the clause is deleted. `entity_capability::canonicalize`
never guessed. **The guess had FOUR statements, and the capability's reader was not one of them:**
`EntityUri::qualify_path` (dispatch's reader — so scope was judged on an address the capability never
named), `EntityUri::strip_peer_prefix`, and the two routing classifiers `remote::is_remote_uri` /
`remote::extract_peer_id_from_uri`. ⚠ **`normalize_path` strips scheme AND authority with no leading
`/`**, so the authority-stripped remainder of `entity://{local}/{X}/a` reached those classifiers as
`{X}/a` — the guess reached routing through a helper that looks unrelated. At our seat the split failed
closed; at py the same guess let the check and the write differ.
**Rule:** one rule, every statement — a classifier reads the leading `/`, never `is_peer_id` on the first
segment of a path that does not start with `/`.
**Enforcement:** `dispatch_and_the_capability_qualify_a_peer_id_first_segment_alike` (both readers over
five shapes; red with `qualify_path`'s arm restored), `a_relative_path_names_no_peer_whatever_its_first_segment`
(red with the relative arm restored in `is_remote_uri`); go's `tree_operations.path_classify_by_leading_slash`.
**Grep:** `is_peer_id(` after a `strip_prefix('/').unwrap_or(` — that is the guess.

## A SQLite query matches what the in-memory index matches — or the backends answer differently (2026-11-18, A-17f-3 sweep)

**Symptom:** a listing, count or type query on a SQLite-backed peer returns more, fewer or different entries
than the same request on a memory-backed one; or a SQLite peer's index starts panicking on every read.

**Mechanism.** Two shapes in one sweep of `core/store/src/sqlite.rs` and `extensions/query/src/sqlite_index.rs`.
(1) A prefix range's end was built by **incrementing the last byte**, which is invalid UTF-8 after a
continuation byte `0xBF` (`¿`), and `String::from_utf8(..).expect(..)` panicked **with the connection lock
held**, poisoning it for every later read. The end is now built by character (`prefix_upper_bound`). (2) A type
glob `p/*` was `LIKE 'p/%%'`, so `_`/`%` in `p` were wildcards and ASCII case was ignored. It is now a literal
`substr` comparison. **Every SQL predicate over a caller's string owes the in-memory index's semantics**, and
only a parity row on both backends sees a divergence. A same-backend row passes with either.
⚠ **Neighbouring, same file:** the sync `get` answers an undecodable record as *unbound*, and `list` drops
one silently. `lookup`/`scan` return `Err`; the sync forms keep their behaviour until step 5.
**Enforcement:** `no_production_sql_matches_with_like` (grammar), and the parity rows
`a_prefix_ending_in_a_continuation_byte_lists_and_counts_without_panicking` and
`a_type_glob_is_a_literal_case_sensitive_prefix_as_in_memory`.


## A subtree pattern matches on its segment boundary — and the pointer named one copy of three (2026-11-20, G-20c-1)

**Symptom:** a subscription on `/P/secret/*` is delivered `/P/secretive/x`, payload included; a watch on
`a/b/*` fires on `a/bc/d`; the Worker proxy's `cache_get` serves a sibling name.

**Cause:** three hand-written copies of core §5.4's subtree arm — the subscription engine's
`pattern_matches`, the SDK's `watch_pattern_matches`, the proxy's `prefix_covers` — each `strip_suffix("/*")`
then `starts_with`, with no `/` after the prefix. `capability::matches_pattern` had the boundary all along.
⚠ **The proxy's copy was documented as *byte-for-byte equivalent* to the engine's bug** — the second time a
divergence the code DOCUMENTS was still one (§ above, B-4). go routed the engine alone; fixing only the
engine would have left the proxy claiming coverage the worker no longer keeps.

**Rule:** a path matcher calls `entity_capability::matches_pattern`; SUBSCRIPTION §4.3 says it is the same
matcher. **Gate:** `core/capability/tests/subtree_matcher_sites.rs` — the closed set of non-test files that
strip a trailing `/*`, each named with why it is not a second matcher, plus a positive control.


## A peer wildcard overlaps the peer it stands for — and the text's fix left one spelling open (2026-11-21, -M DRAFT 2, G-20c-4)

**Symptom:** a grant excludes `/*/secret/*` and a pattern target or a subscription with `include_payload` on
`/{P}/secret/*` is admitted — or the reverse spelling (exclude `/{P}/secret/*`, target `/*/secret/*`). Fail-closed
cousins of the same missing arm: a deliver token over `/*/system/inbox/*` refused `deliver_token_insufficient`, a
HISTORY config on `/*/project/*` recording nothing.

**Cause:** `patterns_overlap` compared `/*/` as the character `*`, so `pattern_subject_survives_grant_excludes`
called the exclude disjoint and `continue`d past it. The text's own function, transcribed at all three seats.

**Rule:** overlap reads `/*/` the way `matches_pattern` does (drop the first segment of BOTH when either has it), and
a concrete operand goes to `matches_pattern` (M3, keeps `/{P}/a` and `/{P}/a/*` disjoint). ⚠ **The error direction is
the contract** (M2): a wrong `true` costs availability, a wrong `false` is a hole — so when the text's own helper
leaves a `false`, depart toward `true` and file it. DRAFT 2's `after_peer("/*")` is `""`, which keeps the hole open
for a target `/*` under include `/*`; ours answers `*` (`A-M-1`). ⚠ **Brute-force reviews miss what their pattern
universe omits**: the review's 34 patterns had no one-segment subtree. When checking an overlap function, include
`*`, `/*`, `/*/*` and a one-segment concrete path in the universe.

**Enforcement:** rows `core/capability/tests/m_rows.rs` (M-a…M-j by id, at `check_resource_scope` and the §6.3
subject road; `m-rust-1`); M-e at the subscription site (`m_e_*`, asserts `403 payload_unauthorized`); the gate
`subtree_matcher_sites.rs` now scans the `/*/` and bare-`*/` shapes and a bare trailing `*`, and pins the arm by name
(`patterns_overlap_still_reads_the_peer_wildcard`).

**Not built, recorded:** `http_live/scope.rs`'s content-face namespace projection and ancestor listing arm do not
read `/*/` (fail-closed, -M §7's class); HISTORY 1.8's
`canonicalize_pattern` (bare `*` → `/{local}/*`, `*/rest` → `/*/rest`) and `pattern_exclude` are unbuilt here.


## WITHDRAWN 2026-11-22 — the sensitive-family gate; no path family is refused to a grant that covers it

**What stood here (2026-11-21):** *a pattern that covers a sensitive family is sensitive* — `pattern_is_sensitive`
(SUBSCRIPTION) widened from a segment comparison to `entity_capability::patterns_overlap` against
`system/{capability,runtime,continuation}`, so `*`, `/*/*` and `/{P}/*` were refused `403 sensitive_path` without
GUIDE-CAPABILITIES §10 operator-class authority — which a covering pattern can never have. That refused the owner's
own `*`-scoped self-capability on `/{P}/*` (browser-rust's seven windows went dark).

**Ruling:** `PROPOSAL-A-GRANT-IS-READ-ONE-WAY-AND-NO-PATH-FAMILY-IS-REFUSED-REGARDLESS-OF-ITS-GRANT` (arch
`ROUTING-2026-11-22-a-entity-core-go-A-GRANT-MEANS-WHAT-IT-SAYS-ALL-NINE-AND-RUSTS-SIXTEEN-RULED-AND-THREE-HOLES-CLOSE-BEFORE-THE-FREEZE`
§1): *"What a principal may do at a path is what its grant says, read the one way the core reads every grant."*
GUIDE-CAPABILITIES §10 is deleted; INBOX 5.15, CONTINUATION 1.32, REVISION §12 and SUBSCRIPTION 3.22 lose their
refusals. A grant too wide is fixed in the grant (`exclude`), and core §5.2 refuses it `403 capability_denied`.
The gate, `is_operator_class_for` (protocol, SDK, Godot) and `sensitive_path` are removed; the code is in
`status_code_vocabulary.rs`'s `RETIRED`.

**What to keep:** the test any future family rule is read against is `EXTENSION-TREE` §8.7, *"a handler's authority
is its grant"*. A refusal keyed to a path family **beside** the grant is a second permission system; it refused
`subscribe` and never `get` over the same grant, which is how to see it was closing nothing. The overlap lesson
itself (*"does pattern P reach family F"* is `patterns_overlap`, never a segment comparison) stands for any
reach question, and `patterns_overlap` stays `pub`.

**Enforcement:** `core/peer/tests/subscribe_is_authorized_by_its_grant_alone.rs` (wire: a `/*/*` and a `/{P}/*`
grant subscribe to `/{P}/*` and each family `(200, None)`; an `exclude: ["system/capability/*"]` grant is refused
`(403, capability_denied)` there and admitted at `/{P}/app/*`) and `reload_tests::a_pattern_covering_a_family_subscribes_under_a_grant_that_covers_it`
(handler entry point). Both go red with the gate restored.

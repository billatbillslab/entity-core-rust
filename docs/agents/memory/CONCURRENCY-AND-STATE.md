# Concurrency, shared state, and residue

> Read-modify-write on state a cascade can re-enter, hot-path caching, collectors for spec'd writes, and what a previous attempt leaves behind.

Working memory for `entity-core-rust`, indexed from
[`INDEX.md`](INDEX.md). Entries are **findable by symptom** — the bolded lead
sentence is the shape you arrive with. Each carries its mechanism, its
enforcement point, and its provenance (the promotion ladder needs the source
commit; that is provenance, not session narration).

**An entry that could become a check SHOULD become one — and is then deleted
from here.** Memory is where a finding waits while it is still only prose.

## Hot paths

- **Hot paths:** `SyncTreeHook`/`on_tree_change` engines MUST cache their decoded config in
  `RwLock<...>` and refresh only on events under their own config subtree — never
  `location_index.list()` + `content_store.get()` + decode per put (that was a 100×+
  regression). Canary: `core/peer/src/lib.rs::perf_treeput_1100` (`--release`).

## Read-modify-write and the comment that claims serialization

- **A comment asserting a concurrency invariant MUST name the construct that enforces it —
  and a read-modify-write on shared state is a defect until it does.** *(Candidate: bit us
  once, `7776675`, and it cost a sibling ten days of wrong analysis.)* `auto_version_once`
  advanced the revision head with a plain `set()` under a comment reading *"SyncTreeHooks fire
  synchronously within a single cascade thread; cross-thread contention is handled by the
  NotifyingLocationIndex cascade discipline. A plain set() is conformant under that
  serialization property."* **There is no such property.** `set_impl` mutates the inner index
  and then calls `dispatch_event` holding no lock, so N writers run N cascades — and N copies
  of every hook — in parallel. The comment named a mechanism (*"the cascade discipline"*) that
  does not exist as code, and nobody checked, because prose that sounds like an invariant reads
  like one. `RootTrackerEngine::apply_event` had the same shape with no comment at all. The
  cost was not only ours: meta's cross-impl read declared rust *"structurally exempt"* from
  go's last-burst-write loss **on the strength of this comment**, so the analysis that should
  have found our bug cited it as the reason we could not have one.
  **Enforcement.** Grep the pattern, not the prose: a `get(...)` / `list(...)` followed by a
  `set(...)`/`put(...)` to the **same path** in one function is a read-modify-write, and on any
  path a `SyncTreeHook` can reach it needs CAS+retry or a lock, named at the `fn`. When you
  write a comment claiming serialization, cite the **type and the field** that provides it
  (`Mutex<_>` at `X::y`) — if you cannot, you have found the bug. And prefer CAS to a lock on
  any path whose write re-enters the cascade: a per-prefix mutex in `auto_version_once` would
  deadlock, because a universal-prefix config routes that write back through the root tracker
  into the same function for the same prefix.
  **The other half, and it is why the in-tree suite could never have caught this: an
  in-process load test is not a net for an in-process race.** An 8-writer × 40-round burst
  through the real `NotifyingLocationIndex` + tracker + revision chain **passed with the head
  advance mutated back to the broken `set()`** — the window between the read and the write is
  nanoseconds when there is no socket in the path, so the scheduler never interleaves. It was
  written, measured against the mutation, found toothless, and **deleted rather than kept as
  reassurance**. What works is a forced interleave: a `LocationIndex` decorator that fires a
  one-shot injected write on the first read of the watched path, *after* sampling the value the
  caller gets back (`InterleaveOnRead`, in both `core/tree` and `extensions/revision`). That is
  deterministic, single-threaded, and mutation-RED every time — the same conclusion core-go
  reached from the other side (*"net it with a deterministic forced-interleave test, not
  `-race` or test-starved"*). Corollary for reporting: **a concurrency fix's wire number is the
  evidence; the in-tree green is not.** Ours went 4-of-8-lost → PASS 5/5 at ~30ms, and the
  image label must read `dirty` at your HEAD or you measured a stale binary.
- ⛔ **RATIFIED 2026-11-28 — second shape: the handshake token's SLOT** (post-`0.8.3.39` -B B1;
  go `ROUTING-2026-11-27-f-…-39-b-b1-is-live-at-rust-relay-of-27-k-and-the-client-note`).
  `mint_or_reuse_handshake_token` read `/{us}/system/peer/session/{hex}`, awaited the marker
  probe, the issuance record and the prior's revoke, then wrote the slot. Two authenticates for
  one identity read one prior, each revoked only it, and **both fresh tokens stayed live**: go's
  `B1-a` honored 2 of 6, 3/3, with every row of ours green. The dialer's `held_capability`
  write and `connect:renew`'s rewrite read-modify-write the **same row**, so either could
  restore a stale `minted_capability` and leave the fresh token named by nothing. **The rule
  holds as stated; the new half is the deferred store:** the guard (`crate::session_slot`,
  keyed by the row's path) is held **until `scope::commit_now` returns**, because on SQLite /
  IndexedDB a scope's write is invisible to every other scope, and a lock dropped at the `put`
  lets the next holder read the prior anyway. **Enforcement:** every writer of the row takes
  `session_slot::lock` (grep `with_minted\|with_held\|new_minted(\|new_held(` outside tests: three
  sites, all locked); row `b1_concurrent_authenticates_for_one_identity_leave_one_token_honored`.
  ⚠ **That row was VACUOUS on the in-memory index** — green 3/3 with the lock deleted, the
  same finding as above. A `WaitingIndex` that sleeps on a session-row `lookup` (the shape a
  real store has) made it mutation-RED 3/3 (8 delivered, 8 honored). **A race row over a store
  that never suspends measures nothing; make the read WAIT, then mutate.** The wire number is
  go's `B1-a`.
- ⛔ **Third shape, 2026-11-28 — a READ-THROUGH CACHE filled after awaited reads** (K-71,
  browser-rust `ROUTING-2026-11-28-f-entity-core-rust-K-71-…`). `RevisionEngine::
  loaded_auto_version_configs` read `None`, awaited `scan_all` and a `load` per config, then
  wrote `Some(result)` **unconditionally**. A config `set` whose event invalidated during that
  suspension was overwritten by the listing taken before it, and the new prefix minted no version
  until the next config change — one join in two at browser-rust over IndexedDB. **A cache fill is
  the write half of a read-modify-write; the invalidation is the other writer.** Fix: a generation
  every invalidation bumps, compared before the fill (`ConfigCache`). ⚠ **And the deferred-store
  half again:** the hook invalidates at write time, before the config binding is visible to other
  scopes, so it invalidates a second time in `scope::after_commit`. **Enforcement:** row
  `a_load_suspended_across_a_config_write_does_not_cache_the_stale_listing` (a `HeldScan` index
  that reads, then waits — mutation-RED with the generation check deleted); grep for a cache
  `= Some(` after an `.await` in the same `fn` with no generation compare. ⚠ The after-commit
  invalidation has **no row of its own** (needs a deferred store in-tree).

## A MUST-write owes a collector

- **A MUST-write owes a named collector, swept BEFORE the write.** A spec'd write with no
  reaper is a leak by construction (CONTINUATION v1.23 §3.4 A.1 — ~1,440 marker nodes/day
  against one dead peer). When adding the reaper: sweep at the top of the bind path, never
  after it — an entry whose *origination* timestamp already predates the window would
  otherwise be removed by the very call that wrote it, which reads from outside as the write
  silently failing. Wire it at **every** binder you actually run, not just the one that owns
  the sweep code (here: the continuation handler *and* the dispatcher's `rejected` markers,
  which are caller-driven and unbounded). Reference: `extensions/continuation/src/marker_collect.rs`;
  the ordering is held by `test_distinct_timestamps_yield_distinct_paths` /
  `test_path_safety_sanitization` / `test_mirror_pointer_in_body`, which fail if the sweep
  moves after the bind.

## Residue from a prior attempt

- **Residue from a PRIOR attempt is an input to the next one — failed OR completed — and a suite
  that only ever runs one attempt cannot see it.** *(**Ratified 2026-09-15**: bit us twice the
  same day, the second time through the first fix — see the end of this entry. First bite found
  by `entity-browser-rust` reading our source after a long session stopped recovering, not by
  any gate of ours.)* Two §6.5 defects, one shape. (a) The signaling bucket outlives a
  negotiation: an offerer that times out re-offers under a fresh session and its abandoned offers
  stay collectable for the TTL, oldest first, so `find_counterpart_offer`'s *first* match
  answered a dead session on every retry — the peers met at the node and never connected, and a
  browser reload changed nothing because the residue lived in the node. (b) `PeerCarrier` cached
  its node connection **outside the pool**, so none of the pool's demote-and-redial touched it and
  the first transport failure was permanent. Every negotiation test started from an empty bucket
  and every carrier test from a fresh dial, which is exactly the one state a long session never
  returns to.
  **Enforcement:** for any operation a caller retries (a negotiation, a dial, a reconnect), write
  the row as **attempt 2 after a failed attempt 1** and assert on what attempt 1 left behind; and
  for any connection/handle cached outside `RemoteState`, name its eviction at the struct (`grep
  -rn 'Mutex<Option<Arc<' --include=*.rs core/peer/src`). Teeth:
  `an_answerer_answers_the_newest_offer_not_a_stale_one_still_in_the_bucket` (signaling) and
  `a_carrier_redials_after_losing_the_node` (core/peer, `--features signaling`), whose two rows
  were RUN against each half of the fix and redden **disjointly**: no before-use `reader_ended`
  check reddens *closed by the node* only, no evict-on-error reddens *gone silent* only.
  **Second bite, and it came through the fix: a SELECTION rule is a claim about a set of two or
  more, and the residue that matters is usually a set of one.** `c3f2b76` made the answerer take
  the *newest* offer so it would skip abandoned ones. A **completed** negotiation leaves residue
  too — the counterpart's offer beside our own answer to it — and once the counterpart's channel is
  up it stops offering, so that consumed offer is the only one in the bucket, where newest and
  first are the same choice. Any later negotiation from the answerer (re-establish, teardown)
  answered it again, an answer no offerer will read (`find_answer` and go's `FindWebRTCAnswer` both
  take the first). `entity-browser-rust` measured it as K-6: answerer 8/12/16 deposits against one
  offer. **The routing's framing pointed at the wrong side**, and reading it per role is what found
  it. *"One caller 12–16, the other 4, where the old kernel gave 8 and 4"* was true, and it hid that
  the heavy side had **flipped** from offerer to answerer. The node's `offer: deposit` line also
  counts every carrier deposit, ICE candidates included, not just SDP offers. What separated a
  re-negotiation from a candidate re-trickle was the collect sequence: `included_count` 4→8→12→16,
  one collect per burst, against a destructive drain and a node that dedups identical blobs.
  **Enforcement, extended:** the attempt-2 row is owed after a **completed** attempt 1 as well as a
  failed one. For any "pick the best of the residue" rule, write the row where the residue has
  exactly **one** member and it is the wrong one. When a routed measurement is a count, break it
  out per role and per read before theorizing, since a one-sided summary can hide which side moved.
  Teeth: `an_answerer_never_re_answers_an_offer_it_already_answered`. Mutation (drop
  `!already_answered`) was RUN: row 1 reddens, and row 2 (answer the counterpart's *new* offer) is
  green, verified in a second run with row 1's assert neutered. The skip keys on the answer's
  **verified signer**, never on the session alone, so a third party cannot deposit an answer to
  suppress a live offer.

## The quorum resolution bound is THREAD-LOCAL, and that is safe only because every hop is synchronous

*(2026-11-02, companion DRAFT 11 item 29.)* `entity_quorum::bound` carries the resolution
depth and the in-progress set through every verifier, resolver and liveness check reached from
one top-level read. It is a `thread_local!`, scoped to the outermost resolution on the stack, so
a nested context **cannot** restart it by being built fresh. Restarting it was the defect: go's
peer died of a stack overflow on one unsigned attestation, and our double plant (entitlement and
bound both removed) reproduced it as `has overflowed its stack`.

⛔ **It holds only while nothing between a reader and the resolutions it causes awaits.** An
`.await` inside would split one top-level call across tasks that share a thread, so frames from
another task read as *in progress* (false voids) or a resumed task finds its frames gone.
**Enforcement is the types:** `ResolverFn`, `AttestingClaimsFn`, `AttestingVerifyFn` and the
`resolve` closure of `bound::resolve_member` are all synchronous `Fn`, so an `await` cannot be
written inside them. Keep them that way. An async verifier is a redesign that passes the bound
in the context, not a signature change.

⛔ **Second instance, 2026-11-09 (repair set §7.7, cut D D-1): IDENTITY's verdict scope.** §3.6's
"one verdict per statement" and "re-entered while in progress does not verify" were a `&mut Verdicts`
threaded through a PRIVATE recursion — and every re-entry through `identity_is_ended`
(`lifecycle::target_ended`/`ended_under`) called the PUBLIC `identity_verify_cert`, which built a fresh
scope. That is exactly the shape that killed go's peer (each re-entry restarted at depth 0; stack
overflow after ~6 min on one request). **Ours was bounded only by coincidence** — a removal is
quorum-attested, so its step 5 never walks — which reads exactly like by construction. The scope is now
thread-local, held by the outermost call (`validation.rs` `VERDICTS`, reset in the `Scope` drop guard).
**Rule (candidate, second shape):** a recursion guard handed down by `&mut` is restarted by every
re-entry through the public entry; scope it at the public entry. **Enforcement:**
`s36_two_certs_authorizing_each_others_attesting_both_verify`; grep `Verdicts::default()` — it belongs
only in the drop guard.

## A retention's lifetime is its authority's BINDING, not its operation

- **A retention named by the handler's own end operation outlives every OTHER way the authority
  stops being bound — and a name keyed only by path cannot tell a replacement from a re-install.**
  *(Bit us once: companion DRAFT 9 item 6, S-35, 2026-11-02; go's
  `security.signature_keep_released_when_its_{binding_is_removed,authority_is_replaced}` were
  red here while every same-side row was green.)* DRAFT 8's model released only at
  `uninstall`/`unsubscribe`/`abandon`, under `effect_at(kind, path)`, and `retain` *extended*
  an existing effect — so a plain `tree:put` removal released nothing, and a re-install or a
  SUBSCRIPTION renewal under a new chain kept the old chain held forever. **Mechanism now:** one
  generation per `(path, authority)` (`Retentions::begin_bound`), begun BEFORE the bind; the
  binding's commit (`BoundRetention::bound`) and the peer's commit observer
  (`entity_store::RetentionEndHook`, registered FIRST so a halting hook cannot skip it) end every
  generation at the path except the one naming the authority now bound, read by the extension's
  registered reader (`register_authority`) — **never by the bound entity's hash**, or a frozen
  subgraph or a decremented `remaining_executions` would release a chain still relied on.
  **Enforcement:** `extensions/compute`'s `a_plain_removal_…`, `a_replacement_releases_…`,
  `a_frozen_rebinding_…`; `extensions/subscription`'s `a_renewal_releases_…`;
  `extensions/continuation`'s `a_continuation_retention_…`. Mutations RUN 2026-11-02: hook
  disabled → removal rows red only (wire too); one effect per path → replacement red only (wire
  too); authority = entity hash → frozen row red only. ⚠ **A new stored-authority keeper owes a
  reader AND `begin_bound`**; one that retains under a bare `effect_at` is the DRAFT 8 shape.
  ⛔ **And PERSISTING is not RETAINING** (post-`0.8.3.30` C DRAFT 10 item 3c, 2026-11-03):
  `register` and `configure` wrote the caller's chain into the content store for S-10 and
  retained none of it, so after either, `keep` of a link's signature answered `404
  target_not_held` — *held* never reads the content store. Both now take a generation at the
  grant / entry path (`grant_authority`, `policy_entry_authority`; `unregister` releases; §6.9a.1
  canonicalization moves it, `Retentions::move_bound`). go had the identical gap. Rows:
  `a_registrations_retention_ends_at_unregister_and_holds_per_target`,
  `a_policy_entrys_retention_ends_at_removal_and_replacement` (retention off → step 1 red;
  `unregister` release off → step 2 red; measured). **Grep a new `content_store.put` of
  something a later reader relies on: is a generation begun beside it?**
- **The order is retain, keep, bind — and `keep_bound_statement` is the reversed one.** Every
  keeper of this peer's own statements called it after binding; all now `keep_ahead` under a local
  window and bind after. Gate: `signature_bind_sites.rs`'s
  `no_keeper_binds_its_statement_before_keeping_it` (no call site outside `signature.rs`).

## A sync keeper runs BEFORE the merge has bound what selects its set (ratified 2026-11-05)

- ⛔ **`tree:merge` binds a sync's entities one path at a time, so a pre-bind keeper can run
  before the merge binds the quorum entity or the predecessor event that decides WHOSE signatures
  it keeps.** *(2026-11-02, companion DRAFT 12 item 34; candidate.)* `PreBindHook`s run inside
  `set_with_context_carrying`, while the path is still unbound: that is the rule (retain, keep,
  bind, release). But a keeper that resolves its entitled set from bound state alone
  (`load_quorum`, the attestation index) gets nothing, or the wrong set, for a statement whose
  quorum or predecessor arrived in the same merge. It then keeps no signature a reader counts, and
  the synced update silently never takes effect. **The fix is local to SELECTION, and it selects
  from what the same write BINDS** (companion DRAFT 13 item 42, *binds, not carries*): `tree:merge`
  computes its bind set before its loop and hands it to every keeper (`PreBindHook::before_bind`'s
  `binds`); `entitled_signers_arriving` reads the content store **only for a hash in it**.
  ⛔ **Our first fix (`5f161da`) read the content store by hash, and that was the defect**: a
  merge's envelope is stored before anything binds, so *in the content store* means *carried*,
  and a caller could carry a predecessor it never binds and choose whose signatures were kept.
  go's `46467aa` had it too; arch's packet called both seats *"check"*. ⚠ **Never widen a verifier
  either way:** `keep` verifies every signature it stores, and readers judge over bound state
  only. **Enforcement:** the wrapper half is now structural (K-54 (b), 2026-11-18): the keep
  methods are `WritePipeline`'s and **required**, so no wrapper can take a silent default; gate
  `core/store/tests/the_storage_traits_name_no_pipeline_type.rs` (`carrying_write_delegation.rs`
  retired with it).
  The selection half is `item_34_a_sync_carrying_the_quorum_and_its_chain_keeps_in_any_bind_order`
  (bound U2 → U1 → Q; red with selection from bound state only) and
  `item_42_a_keeper_selects_from_what_the_merge_binds_not_what_it_carries` (U1 carried, not bound
  → X's signature over U2 not kept; red with the content-store read, measured 2026-11-03);
  `merge_binds_carrying_the_envelope_and_the_request` asserts the call site hands `binds` over.
- ⛔ **RATIFIED 2026-11-05 — second shape: `binds` reached the selector, and a PREDICATE asked
  first did not see it.** R-G-05f-1, measured by go's
  `identity_d17_two_peer_one_merge_is_judged_after_its_last_binding` arm 1. The sync keeper
  dispatches on `identity_topology_for`. That asked `is_quorum_id(attesting)`, which reads bound
  state, and only then would it reach quorum's `entitled_signers_arriving`, which does read
  `binds`. A controller cert merged together with its Q binds first (identity paths sort before
  `system/quorum/…`). The predicate said *not a quorum*, the topology became single-sig by Q, the
  keeper kept nothing, and the arrival pass unbound a correct cert. **The rule, stated once: every
  predicate on a keeper's selection path decides over bound state ∪ `binds`, not only the
  selector at the end.** A predicate that answers *no* from bound state routes around the selector
  that would have answered *yes*. **Enforcement:**
  `a_controller_cert_merged_with_its_quorum_keeps_its_signers_and_stays_bound` (both bind orders;
  red at the parent). **Grep before adding a branch to `sync_keeper.rs`:** any `is_quorum_id`,
  `identity_is_quorum_link`, `load_quorum` or `attestation_index.get` there that is not paired
  with a `binds.contains` is this defect.

## A refusal inside `dispatch_event` is a refusal AFTER the commit (2026-11-07, cut B B-8)

**Symptom you arrive with:** a write that the index holds reports `binding_committed: false`,
and something downstream of the commit — a retention end, a tracked root, a history transition —
never happened for it.

**Mechanism.** `NotifyingLocationIndex::*_impl` writes `inner` and then calls `dispatch_event`.
Any `return CascadeResult::rejected(..)` inside `dispatch_event` therefore runs on a write that
already committed, and it returns before Phase 1, so **no hook runs**. The cross-peer cascade
bound sat there: a committed write said *not committed*, and a replaced authority's hold leaked
(E-14), the root tracker missed the write, history recorded nothing. The local bound was always
pre-write; the cross-peer one now is too (`cross_peer_depth_refusal`, all five write paths).

**The rule:** every refusal of a write is decided before `inner` is touched. `dispatch_event`
reports what happened; it never refuses.
**Enforcement:** `the_cross_peer_cascade_bound_refuses_before_the_write` (red with set's
pre-check removed). **Grep:** a `CascadeResult::rejected` in `dispatch_event`'s body.

## A hold begun before the bind is not the path's to settle (2026-11-07, cut B B-8, E-14)

**Symptom:** an installed authority is bound and holds nothing, after a concurrent write landed at
its path between `begin_bound` and the bind; or a hold outlives an install whose bind the index
refused.

**Mechanism.** `begin_bound` registers the generation at the path, and every committed write
there settles the path against *its* authority. A competing write in the gap released our
generation, and `bound()` cannot bring it back. Separately, `set` returns nothing when the index
refuses (invalid path, cascade bound), so `set` then `bound()` kept holding with nothing bound.
**Rule (arch Q3):** one hold, continuous across the bind; an exit without the bind releases; the
bound hold ends on any removal or replacement. A begun generation is `pending` and only its own
`bound`/`settle`/`abandon` ends it; installs end with `settle(li, cs)`, which reads what the path
binds.
**Enforcement:** `a_pending_generation_survives_another_writes_settle` (red with the pending
filter off), `a_refused_bind_settles_as_an_exit`. **Grep:** `.bound()` straight after a
`location_index.set(` — use `settle`.

## A Phase-1 hook runs at WRITE time, so what it hands out leaves before the commit (2026-11-17, K-47)

**Symptom:** on the IndexedDB store, a subscriber or the app hears of a write, and then the write's
commit fails (`507`/`500`) and the write is gone.

**Mechanism.** A `SyncTreeHook` runs synchronously inside the `put`, inside the writer's write
scope, **before** that scope commits. Anything it does there that reaches another task is output
ahead of the commit: the subscription notifier queued `DeliveryWork` for its delivery worker (and
fired its emit hooks), and `BindingObserver` called the app's binding callbacks (the worker
bridge, SDK inspect sinks) — while the Phase-2 broadcast beside them already went through
`scope::after_commit`. A memory or SQLite store hides it: nothing is enlisted, so a hook's output
and the commit are the same instant.
**The rule:** a hook may change state and write; **a hook that hands anything to another task, a
channel, a callback or the network does it inside `entity_store::scope::after_commit`**, which runs
it on commit and never on failure (and at once where nothing is deferred).
**Enforcement:** `a_notification_leaves_only_once_its_write_is_kept_and_never_if_the_commit_fails`
(subscription), `a_binding_observer_hears_of_a_write_only_once_it_is_kept` (peer) — each red with
its `after_commit` removed. **Sweep:** `grep -rn "impl.*SyncTreeHook for"` and read every
`on_tree_change` for a `.send(`, a spawn or a callback call. ⚠ A hook's **in-memory** state
(attestation's index, retention's release, the engines' caches) is not rolled back by a failed
commit either; it does not leave the peer, but it can drift from the store.

## A wait on a SHARED sequence ties every caller to the slowest write in it (2026-11-17, K-49)

**Symptom:** on the IndexedDB store, one write the disk refuses (an L0 write over quota) and
**every** dispatch answers `507` until it clears, though their own writes would have fit.

**Mechanism.** Three couplings, each added as a guard. A scope's commit was refused at once
while the queue's retry was backed off. The retry merged the stuck write back into one
transaction with every waiting scope. And each commit then awaited
`durable_through(seq at commit)`, so it needed **the whole queue** before it, to cover the one case
(W-B2) where a scope wrote nothing because the peer's wrapper found the body already held.
`seq` is a single counter and `flushed_seq` moves only when a whole batch lands. So waiting on a
sequence number means waiting on every writer that came before you.
**The rule:** a commit waits for **what it relied on**, recorded where the reliance happens.
Here that is `Pending::relies_on`, set by `has()` (the wrapper's duplicate probe) and by a
binding set to the value already there. A merged batch that fails is retried **without the
queue**, then one scope at a time (`commit_scopes`). A scope that commits ahead of the queue is
the later write, so the queue's older records under its keys are dropped (`scopes_landed`).
⚠ **`NotifyingContentStore::put` returns on `inner.has()` and never calls the store's `put` for a
duplicate.** A rule a deferred store keys on its own `put` is invisible on the peer's road. The
first K-49 build carried the body in `put`, and only the row that drove the real wrapper saw it.
**Enforcement:** `scope_tests::{a_scope_commits_while_the_queues_retry_is_backed_off,
a_merged_batch_that_fails_commits_its_scopes_again_alone,
one_scopes_refusal_is_not_every_scope_in_its_batch,
a_queued_write_does_not_land_over_a_scope_that_committed_ahead_of_it}`, and
`tests::a_scoped_dedup_of_an_unflushed_body_is_not_kept_until_that_body_is`. Each was mutated
red. **Grep:** `durable_through(` reached from a scoped road.

## ⛔ A single-flight gate makes one stuck attempt a stuck PEER, and a deadline alone makes it N deadlines (2026-11-29, K-73) — the ratified second shape of K-49

**Symptom:** after a pooled connection drops, one `connecting to remote peer` and then nothing:
no error, no timeout, and every later dispatch to that peer enters and never leaves
(`entity-browser-rust` measured 1,996 over 50 minutes on a person's desktop).

**Mechanism.** `get_or_connect` holds §10.3 obligation 5's per-peer `dial_gate` across the
transport connect and the handshake, and neither had a deadline. The only clock in `remote.rs`
was the per-*request* one, which starts once a connection exists. So a counterpart that accepted
the socket and never answered held the gate forever. ⚠ **Bounding the attempt is half the fix.**
With the deadline and nothing else, N queued misses each take the gate in turn and each wait a
full deadline: the queue still drains at one deadline per caller. **The rule:** the gate carries
the outcome of the attempt it serialized (`DialGuard::record` / `failed_while_waiting`). A caller
that arrived while that attempt ran ends with its failure. A caller that arrives later gets an
attempt of its own, or one dead moment would end every later dispatch. This is K-49's rule (*wait
for what you relied on, not for the whole sequence*) in a second shape, so it is **ratified** in
`AGENTS.md`.
⚠ **Every road that dials owes the bound**, not only the one the report named: the lazy dial,
`connect_and_pool`, the handshake after a §10.3 traversal (the traversal has its own budget; the
handshake after it had none), and the public `perform_connect*` (carrier, srflx, the `cmd/`
tools). The bound therefore lives in `perform_connect_granting`, which every handshake goes
through, with the caller's deadline threaded in so that a connect and its handshake share one
budget.
**Enforcement:** `core/peer/tests/a_dial_into_a_silent_counterpart_ends.rs`: three rows, each
mutation-red. Removing the shared outcome makes the queue row fail (5 connects, past its bound).
Making either connect unbounded, or the handshake unbounded, fails its own row. Each row runs
under an outer timeout so that the defect FAILS rather than hangs. **Grep:** an `.await` on a
counterpart (`connect(`, `read_frame(`, `initiate_on(`) reached with no `until_deadline` /
`timeout` above it.

## "A write is visible, then refused by a hook": no such state exists

- ⚠ **CANDIDATE (2026-11-18, K-55).** A Phase-1 consumer **never reverses a binding**
  (ENTITY-CORE-PROTOCOL, `tree.put` atomicity: *"a Phase 1 consumer's error signal does not
  reverse the binding update"*). A halt is `207`, binding kept. `PreBindHook` keepers refuse nothing.
  The only pre-write refusals are path validity and cascade depth (`NotifyingLocationIndex::set_impl`).
  browser-rust's `-18-b` reasoned from *"refused by a hook"*. The conclusion survived, but on a
  different reason: Phase 1 is **inline**, so its writes must commit in the binding's scope. **When a
  packet's argument turns on what a hook can do, check it against that sentence first.**

## A spawned task is a root: it opens its own write scope, or its writes are visible before kept

- ⚠ **CANDIDATE (2026-11-18, step 1 of the store plan), with the gate owed.** The scope is installed
  per poll and **never follows into a spawned task**. A dispatch is scoped by `make_execute_fn` and
  the inbound session's dispatch, but a body spawned from one is not. The plan listed five roads; a
  sweep of every spawn site found four more, and one was a **-K defect**: the responder's handshake
  (`connection::handle_connection`, always spawned) sent the minted token while its issuance record
  was still queued on IndexedDB, with no `commit_now` before `write_frame`. Fixed shapes: boot
  (`PeerContextBuilder::build_async`), the inbox's spawned advance, the local-files watcher, the
  handshake, a dial and a renew (`remote::{connect_and_pool, get_or_connect, renew_held_grant}`),
  the subscription delivery worker. **When you add a spawn, or a `pub async fn` the app calls
  outside a dispatch, wrap its body in `entity_store::scope::run`** (a nested one joins).
  ⚠ **A row on `scope::unscoped_writes()` proves nothing on native**: only the IndexedDB store
  counts, and none is built on native, so it reads 0 either way. Use
  `entity_store::testing::ScopeProbe` (records `scope::current()` per binding write) natively, or a
  `Deferred` fake that enlists (`the_responder_handshake_is_one_write_scope.rs`). **Owed:** a gate
  listing every spawn site, each scoped or exempt with a reason. **Grep until then:**
  `tokio::spawn\|spawn_local\|spawn_task(\|runtime::spawn` outside tests, then read each body.
- ⚠ **Second shape (K-56, 2026-11-18 (d)): a SYNCHRONOUS PRELUDE before the scope opens is a root
  too.** Cross-peer subscribe minted its delivery grant (`subscription::mint_delivery_grant`, both
  sites) in the sync half of the fn, *then* dispatched through `make_execute_fn`'s scope. The
  dispatch was scoped; the record it depended on was not, and `write_behind`'s commit waits only for
  unscoped writes the scope **relied on** (K-49), so the token left with its record queued. Fixed:
  the mint moved inside one `scope::run` that the dispatch joins. Rows:
  `a_cross_peer_subscribe_keeps_its_token_record_before_the_token_leaves` (SDK, entry point) and
  `a_scope_that_never_reads_an_unscoped_record_answers_kept_before_it_is` (store; it shows the store
  is right and the fix belongs at the mint). **Ask of a mint: is the scope that commits before the
  frame already open when the record is written?** Not yet fixed: `mint_chain_capability` (sync,
  `pub`, returns the token to the app; no deferred-store caller today), which closes with step 4's
  awaitable direct writes. ⚠ **Two shapes of one rule, so it is due for ratification, but only with
  the spawn-site gate as its enforcement point.**
- ⛔ **A local store refusing the commit before a frame is not a transport error** (found with
  K-56). `dispatch_raw`'s `commit_now` failure is `PeerError::Storage`, and the remote branch of
  `make_execute_fn` sent it through the generic arm that **evicts the live connection and demotes
  the peer to suspect**, returning a bare string that lost `(507, storage_full)`. Now its own arm:
  `store_refusal_result`, no demote. **Grep before adding a send-side error arm:**
  `demote_peer_on_transport_error` and check that no `PeerError::Storage` can reach it.

## ⛔ State that measures a CALL STACK must travel with the call once the call can wait (2026-11-18, step 4)

**Symptom:** concurrent writes refuse each other `409 cascade_depth_exceeded` at depth 1, or a depth bound that
never fires on the awaited road.

**Mechanism.** The cascade depth was one `Mutex<u32>` on the dispatcher, incremented around each Phase-1 run. That
measured *this* cascade only while every cascade was one synchronous call stack. Once a consumer awaits a disk read,
a second write starts while the first is suspended inside its consumers and reads the first one's depth as its own.
The same is true of anything shaped *"how deep am I / which scope am I in"*: the write scope (`scope.rs`) solved it
first, by installing state per poll.

**Rule:** such state is installed for a synchronous run (`cascade_depth::enter`) and **per poll** for an awaited one
(`cascade_depth::at_depth`), keyed by its owner, never held in a field across an await. **Enforcement:**
`the_write_path_waits.rs`'s `two_awaited_writes_in_flight_together_each_run_at_their_own_depth` (red when the depth
stays installed across a suspension) and `an_awaited_cascade_nests_its_depth_and_is_refused_at_the_bound`.

⚠ **Related shape, accepted for step 4 only:** identity and role drive their shared async logic on the synchronous
road by polling it once with a no-op waker (`road.rs::on_the_sync_road`); a future that pends is reported as a store
error (fail closed), never blocked on. It is sound only while every read on that road is ready at first poll. Step 5
deletes it with the synchronous road.


## ⛔ An awaited write polled once drops everything BEFORE its first side effect, too (2026-11-18, step 5 (d2))

**Symptom:** a synchronous wrapper that polls an `async` write once (`polled_once`) logs *"the write is applied, the
consumers after the wait did no work"* — and the binding is not there. `NotifyingLocationIndex::set` polled
`set_async_impl`, whose **first** await is the previous-binding `lookup`; a lookup that waited dropped the future
before `inner.set` ran. Latent (every production `lookup` is `index_ready` today), live the day a medium's is not.

**Rule:** a once-polled form polls each await that precedes the side effect **on its own**, then runs a body whose
side effect lands before its first await (`bind_after_lookup`). Its log text says what the code guarantees, and a
row drives an index whose pre-effect read waits. Gate: `the_write_path_waits.rs`'s
`a_synchronous_set_whose_lookup_would_wait_still_binds` (red under the one-future form).


## ⛔ A computation re-run per pass costs depth × itself unless a ready read answers INSIDE the pass (2026-11-19, K-66)

**Symptom:** compute about 27× slower on a plain memory store (browser-rust's oracle rows 4.5 s → 120 s; one browser
tick 0.70 s → 5.15 s) after compute moved onto `read_ahead`, with every row still green. The cost was invisible to
every functional row because the answer is the same, only reached N+1 times.

**Mechanism:** `read_ahead` runs a synchronous computation, notes the reads it missed, loads them, and runs it again.
It answered only from what earlier passes loaded, never from the store, so a dependent chain (each read naming the
next) discovered one level per pass on every store, including memory and SQLite where every read answers at once.

**Rule:** a pass-structured computation answers **inside the pass** every read the store can give without waiting
(`ContentStore::load_now`; an index read polled once); only a read that would wait costs a pass. ⚠ **A store whose
`load` starts a read when CALLED must state its own `load_now` from memory only**, or every cold read is issued twice
(the default polls `load` once and drops it); a wrapper forwards it. **Row it as a COUNT, never a time**: passes, and
awaited loads. **Enforcement:** `sync_walk.rs`'s `a_dependent_chain_over_a_store_that_never_waits_is_one_pass` and
`only_a_read_that_waits_costs_a_pass_and_it_is_read_once`; compute's
`eval_over_a_store_that_never_waits_reads_each_body_once_in_one_pass` (41 awaited loads → 1); `write_behind.rs`'s
`load_now_answers_from_memory_and_never_starts_a_read`; gate `core/store/tests/every_content_store_states_load_now.rs`
(closed set). ⚠ Not fixed by this: a chain of reads that really WAIT (cold bodies in a browser store) still costs a
pass each, and each pass runs the whole computation.

## ⛔ A computation re-run per pass replays its TREE READS, not only its effects (2026-11-19, P0 item 4)

**Symptom:** none, on any row: every store row ran on a memory index, where an evaluation is one pass. The cases
are the browser (cold bodies, so more than one pass) and a pipeline write that waits.

**Mechanism:** the memo that makes a dispatch happen once (`DispatchMemo`) covered effects. It did not cover the
*reads* those effects depend on. `lookup/tree` read the index live, so pass 2 read pass 1's `store`. A read placed
before the store then answered the store's write, the store's value changed, and it was bound a second time. A
`store` also bound through the synchronous `set`, which drops a refusal and drops a write that waits.

**Rule:** a synchronous computation run under `read_ahead` answers **every impure step by its place in the program**:
the n-th read of a path, the n-th bind of `(path, hash)`, the n-th dispatch with a key. Record an answer **only while
the pass is still the last pass's prefix** (`may_effect`). A read past a miss, or past a waiting bind, is not kept. A
write that waits is kept and awaited between passes, never dropped (`TreeEffects::settle`, called after every pass,
a failed one too). **Enforcement:** gate `extensions/compute/tests/the_evaluator_reads_and_writes_the_tree_through_one_road.rs`;
rows `a_read_ahead_of_a_store_answers_the_same_on_every_pass` (red under live reads; ⚠ its first version stayed
green under the mutation because the re-run hit a type error and ended the `let` before the store, so assert the
read's own answer), `a_store_whose_bind_waits_lands_before_the_lookup_after_it`,
`a_store_the_pipeline_refuses_is_an_error_value_not_true`.

## ⛔ On SQLite a write scope is one transaction; what is written through `connection()` is outside it (2026-11-19, storage audit D1/D2)

**Symptom (before):** a `tree:put` SQLite refused answered `(200, None)`: `SqliteLocationIndex::set` logged the
failure and the dispatch reported it kept; a dispatch failing partway kept what it had written so far; one `.expect`
under the connection guard poisoned the shared `Mutex<Connection>` and every later operation on the peer panicked.

**Now:** one core (`sqlite.rs`'s `Core`) is the `scope::Deferred` for both SQLite stores: a scope's writes are pending,
read back by that scope only, and kept in ONE transaction at its commit; a failed statement rolls all back and refuses
the commit (`507` for a full disk, else `500`). A CAS in a scope compares against another open scope's pending write
first and records what it relied on, re-checked inside the commit. ⚠ **Writes through `SqliteStore::connection()` are
outside every scope** — which is why derived tables go through `SqliteStore::attach` instead (next entry; the query
indexes did not until G-20c-2 F-1). ⚠ **Lock order is scope-map then connection**, everywhere (`commit`,
`cas_scoped`); a reader takes the scope map and releases it before the connection. **Enforcement:** `sqlite.rs`'s
`a_scoped_write_is_seen_by_its_scope_and_by_nobody_else_until_it_commits`, `a_commit_that_fails_lands_nothing_the_scope_wrote`,
`a_compare_and_swap_in_a_scope_is_never_a_lost_update`, `a_failed_sync_read_leaves_the_store_usable`, and the full
stack `core/peer/tests/sqlite_a_refused_commit_lands_nothing.rs`, each red on the old implementation. A fault is
injected with a SQLite `TRIGGER … RAISE(ABORT)` on one path, which fails the commit at exactly that statement.

## ⛔ A read that touches every body once must not cache what it read (2026-11-21, K-69)

**Symptom:** after a browser reload a ~3.5 MB file was fully resident again (browser-rust
`a_large_file_comes_back_from_disk_after_a_reload`, both arms: `resident` 6 157 → 3 534 761) — from the merge of the
F-2 rebuild on, with every core-rust row green. No row asserted residency *after a boot that does work*; the store rows
asserted it after a bare reopen, where nothing reads.

**Mechanism:** the browser stores' shared core (`write_behind.rs`) keeps every body read from the medium in its
byte-bounded LRU (`read_cold` → `Bodies::cache`, default 32 MiB): *the tab holds what it reads*, which is right for
a body a caller asked for. The F-2 boot rebuild `load`s **every** bound body — and since -L CONTENT (2026-11-21) every chunk of an
ingested file is a binding — so the boot filled the cache with the whole store, up to its bound.

**Rule:** a reader that touches every body once and will not touch it again reads through
**`ContentStore::load_uncached`**: memory answers if the body is already there, else one read, verified and
quarantined exactly as `load` (`read_cold`, `Retain::Nothing`), that does not enter the cache. The default is `load`
(right for a map or SQLite); ⚠ **a store with a cache states its own and a wrapper forwards it**, or it answers
through the inner store's caching `load`. Rejected: deciding from a header (type + size) that a body has no refs —
`walker::extract_hash_refs` reads any body's CBOR untyped, so a header cannot prove an empty answer. The boot still
reads every body (one read per binding, I/O); it no longer keeps them. **Enforcement:** gate
`every_content_store_states_load_now.rs`'s `every_content_store_states_load_uncached` (closed set);
`write_behind.rs` `a_body_read_without_caching_leaves_memory_as_it_found_it` (red with `Retain::Cache`),
`a_read_without_caching_quarantines_bytes_that_do_not_rehash`; `indexing.rs`
`the_rebuild_reads_each_body_once_and_keeps_none_of_them` (a caching spy store; red with `load` in `rebuild`);
browser `idb_cases` / `opfs_browser.rs` `a_read_that_keeps_nothing_leaves_a_re{opened,started}_store_cold`, and the
whole boot in `query_reload_browser.rs` `a_reload_does_not_keep_the_bodies_its_rebuild_read`.

## ⛔ Derived state commits with the binding or not at all, and an index that does not persist is rebuilt at boot (2026-11-21, G-20c-2 F-1/F-2/F-3)

**Symptom (before):** a dispatch whose commit was refused left `find` matches for a binding that never landed
(SQLite: `SqliteQueryIndexes` wrote straight to `connection()` in Phase 1 and `.expect`ed; memory: `QueryIndexes`
applied at once). On IndexedDB/OPFS, `find`/`count` saw nothing written before a reload — the in-memory index started
empty at every boot and `QueryIndexStore::rebuild` had been deleted with no caller. A worker subscription's snapshot
seeded a mirror that lacked held, cold bodies (`build_initial_snapshot` used the synchronous `list_entities`, which
drops a body still being read), so `cache_slots` answered *absent*.

**Now.** (1) **A table derived from bindings is a `SqliteDerived`** attached to the store (`SqliteStore::attach`,
held weakly): a scope's rows are held (`pending::Delta`), read back by that scope only, and written by `Core::commit`
**inside the scope's one transaction**, after bodies and bindings; `forget` runs on every end (kept, refused,
discarded). `SqliteStore::enlist` names the scope. (2) **In memory, a scope's index writes ride
`scope::after_commit`** — applied when a deferred store's commit keeps the scope, at once when nothing deferred is
enlisted, and dropped with the closure (a `Drop` guard, `Flush`) when the commit is refused. ⚠ **Do not enlist a
memory index as a `Deferred`**: enlisting anything flips `after_commit` from *now* to *at commit* for every
announcement in a memory peer's scope. (3) **`QueryIndexStore::is_persistent`** (default `false`, SQLite `true`) and
`entity_query::rebuild` (`scan_all` + `load_uncached`, `Err` on any read, the build fails `query index rebuild: …`)
run in `build_async` before the indexer is registered. A new non-persistent index pays a boot scan of every body; that
is the cost model arch named, not a defect — ⚠ **but the scan must not KEEP what it read** (next entry, K-69). (4) **A snapshot a mirror trusts waits for every body**
(`list_entities_async`), and the `Change` events routed while it is read are **held and sent after it**, in order —
the proxy drops a `Change` that precedes its `Snapshot`, so an awaited snapshot without the hold loses writes.

**Enforcement:** `indexing.rs` `a_refused_commit_leaves_no_index_rows_for_the_binding_it_refused`,
`a_rebuilt_index_answers_what_the_index_answered_before_the_reload`, `a_rebuild_that_cannot_read_a_body_is_err_not_a_shorter_index`;
`sqlite_index.rs` `a_refused_commit_leaves_no_query_rows_for_the_binding_it_refused`,
`a_scopes_query_rows_are_seen_by_nobody_else_until_it_commits`; `core/peer/tests/a_query_after_a_reload_answers_what_it_answered_before.rs`
(native reload: stores that outlive the peer); `bindings/sdk/tests/query_reload_browser.rs` (a real IndexedDB
reopened, `make test-browser`); `bindings/sdk/tests/snapshot_listing_sites.rs` (a closed list of synchronous
`list_entities` callers — the worker host is wasm32-only with no lane that can drive a subscribe, so its half is a
grep). Each was red with its fix reverted (2026-11-21). ⚠ **Not covered:** the subscription callback's own
`lookup.get_by_hash` for a `Change` (a just-written body, hot in practice) and godot's `list_entities_async`, which
calls the synchronous form on a native store.

## ⛔ A task's STOP is one mechanism on every target, or the target without it leaks what the task holds (2026-11-30, K-75)

*Candidate (first occurrence).* `RemoteConnection`'s reader task holds the read half **and a clone of the write
half** (it answers §5.1 pings), so the transport lives exactly as long as the task. Native aborted it in a
`#[cfg(not(target_arch = "wasm32"))] impl Drop`. Wasm's handle was `()`, with a comment saying *"the loop ends at
stream EOF"*, but no EOF comes on a socket we never close. Every eviction leaked one WebSocket until the browser's
cap (≈200) refused every new one, across all windows. **Every native row was green, because the stop they drove was
not the one the browser ran.** Fix: `futures_util::future::abortable` on both targets; only the spawner is `cfg`'d.
**When a task owns a resource, ask what stops it on EACH target, and prefer a target-free stop so the native rows
witness it.** Grep: `cfg(not(target_arch = "wasm32"))` on an `impl Drop`.

**Enforcement:** `core/peer/tests/an_evicted_connection_releases_its_transport.rs` (both rows red with the `Drop`
body removed, 2026-11-30). ⚠ **Not covered:** a browser run. No lane runs `entity-peer` under wasm; browser-rust's
socket count is the measurement. `server.rs`'s wasm accept tasks still have no stop ("live until Worker
termination"). That is the inbound side, not measured.

## ⛔ A deadline that starts after a write does not bound the write: the peer that never reads controls it (2026-12-03, R-03a-1)

*Candidate (first occurrence).* A refused `authenticate` was answered by an untimed `write_frame`, and the refusal
deadline (`REFUSAL_DRAIN_DEADLINE`) started inside `preauth::close_refused`, after it. An initiator that never reads
fills the send path, the write never returns, and the session (and a slot of §4.10(e)) is held without end. 0.8.4
§4.2 counts the deadline from no later than the decision, *"the refusal's write and the `CLOSE`'s included"*. **Every
row was green, because every row's transport buffered the refusal**: a refusal and a `CLOSE` never fill a TCP or
64 KiB duplex buffer. Fix: the refusal frame is an argument of `close_refused`, written inside its `within`, with the
clock read at the decision. **When a phase is bounded, list its awaits and ask which one the counterparty can stall —
a write is one.** Grep: `write_frame(` in `connection::handle_connection` not inside `preauth::within` or
`close_refused`.

**Enforcement:** `a_refused_session_ends_when_the_initiator_never_reads`
(`core/peer/tests/the_pre_authentication_bounds_and_the_refusal_drain.rs`), over a writer that stops taking bytes
after the first frame; red with the fix reverted (2026-12-03). ⚠ **Not covered:** the same shape on an established
session's writer task (its own bounds, not §4.2's).

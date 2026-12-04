# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

**Conformance is the contract, not the version number** ([ADR-0012]). Entries that
claim a wire behaviour name the cross-impl evidence; a green unit suite is not a
release. Published numbers are oracle-pinned and reproducible.

## [Unreleased]

Development lands on `dev`; `master` carries the last release.

### Removed — the synchronous storage reads, pipeline writes and consumer forms (step 5)

**Breaking: yes.** What an implementor or caller of these crates must change:
- **`entity_store::ContentStore`**: `get` is removed. `load` and `header` are required — every store, wrapper and
  test double states its own. An in-memory double reads its own map (`MemoryContentStore::get_now`).
- **`SyncTreeHook`, `PreBindHook`, `PostMergeHook`**: `on_tree_change`, `before_bind` and `after_merge` are
  removed; `on_tree_change_async`, `before_bind_async` and `after_merge_async` are required. A consumer that reads
  nothing stored answers `Box::pin(std::future::ready(..))`.
- **`WritePipeline`**: `set_with_context`, `set_with_context_carrying`, `keep_before_bind`, `merge_committed`,
  `remove_with_context` and the three `compare_and_*_with_context` forms are removed; the `*_async` forms are
  required. `LocationIndex::{set, remove, compare_and_*}` stay; on the pipeline each is now the awaited write run
  once without waiting: a consumer that would wait is not run for that write, and that is logged at `error`.
- **`entity_tree::TreeHandler::{get, get_by_hash, put, list, handle_listing, has, remove}`** are removed (`load`,
  `load_by_hash`, `put_async`, `remove_async`, `scan_all`). `entity_tree::trie`: `trie_put`, `trie_put_onto`,
  `trie_remove`, `trie_remove_onto`, `trie_get`, `load_root_node`, `load_trie_node`, `collect_all_bindings`,
  `collect_all_bindings_whole`, `collect_node_closure`, `collect_all_hashes`, `collect_reachable_hashes` and
  `collect_trie_entities_except` are removed; their `_with` and `_async` forms stay. `RootTrackerEngine::{bootstrap,
  tracked_root}` are removed.
- **`entity_handler`**: the synchronous signature, revocation-marker and issuance-record helpers are removed
  (`entity_at_pointer`, `identity_for_peer_id`, `pointer_signed_by_peer_id`, `keep_signature`,
  `keep_signature_via`, `store_kept`, `keep_with_identity`, `keep_bound_statement`, `keep_ahead`, `keep_ahead_via`,
  `keep_chain`, `write_revocation_marker`, `earliest_chain_expiry`, `resolve_handler`, `record_issuance`,
  `drop_issuance_record`, `holds_issuance_record`); their awaited siblings stay. `AttestationStore::lookup` returns
  a future of `Result`.
- **`entity_protocol`**: `stored_authority_live` is removed (`stored_authority_live_async`), and
  `DurableRevocationView` no longer implements `RevocationView` (`is_revoked_async`).
- **`entity_content`**: `reassemble`, `reassemble_stream`, `verify_content` and `blob_chunk_hashes` are removed
  (their `_async` forms stay); `SystemContentHandler::with_location_index` is removed (`with_pipeline`).
- **`entity_peer`**: `Peer::published_root_head`, `remote::{resolve_peer_id_hex, resolve_peer_identity_hash}`,
  `ingest_envelope_signatures` and the publisher's synchronous forms are removed. `Peer::lookup_attestation` is
  `async` and returns `Result`. `Peer::publish_root{,_with_prefix,_with_prefix_at}` stay, as their `_async` form run
  once: one whose read would wait is refused with an error naming the `_async` form.
- **Extensions**: `entity_query::IndexingLocationIndex` and `QueryIndexStore::rebuild`; `entity_role::{resolve_grants,
  build_policy_resolver, build_policy_resolver_with, AgentRecognizer, role_assignment_names_party}`;
  `entity_attestation::{SyncReads, persist_attestation}`, `AttestationIndex::try_load`;
  `IdentityHandler::recognizes_agent`; `entity_subscription::Engine::{load, try_load}`;
  `entity_continuation::{collect_expired_markers, retention_from_config}`; `entity_revision::store_conflict`;
  `entity_registry::ResolutionLog::record`; `entity_local_files::LocalFilesHandler::{add_root, load}` and
  `Watcher::start`; compute's synchronous `rebuild_index`, `dispatch_entity_native`, `walk_expression_graph`,
  `walk_tree_lookups`, `audit_subgraph`. `LocalFilesHandler::start_watcher` and
  `entity_registry::resolver::verify_binding_signature` are `async`. `entity_attestation::StoreReads` gains `list`.
- **`entity-store`**: the `persist` feature (`JournaledContentStore`, `JournaledLocationIndex`) is removed; it did
  not build on its own. `is_bound_anywhere` and `is_held` are removed (`_async`). `ColdBodiesStore::cold_misses`,
  `idb::set_sync_large_get_hook` and `FlushHealth::{sync_large_gets, cold_misses}` remain, inert, until the size
  line is removed.

**Behaviour, on a store that fails.** Each of these answered a read it could not make as an absence, and now
refuses (`500 storage_error`):
- a capability policy entry whose `minted_under` link cannot be read (it was dead and granted nothing, `403`);
- QUORUM's quorum lookup when the tree listing cannot be read (it was *not a quorum*);
- IDENTITY's §7.6 item 4 cascade over a link it cannot read (it marked the cap) and an arrival mint over a
  `peer_config` whose link cannot be read (it was dead);
- the handshake under ROLE's initial-grant policy when a role definition cannot be read (it fell through to the
  static connection grants);
- the identity attestation lookup (it was `NotAttested`);
- the closure-of-signed-root HTTP scope over a trie node it cannot read (it served a smaller closure);
- the SDK's owner self-cap revocation check (it was *not revoked*) and the subscribe's delivering-engine identity
  over a session it cannot read (it fell back to the self-grant shape).

### Changed — the checks that read storage synchronously read it ahead

**Breaking: yes.** New: `entity_store::{read_ahead, ReadAhead}`, which runs a synchronous check over bodies and
bindings loaded ahead through the reads that wait. A read that fails is an error, never absence.
`load_for_sync_walk` is its body-only form.
- `entity_protocol`: `ReadAheadRevocationView`, `DurableRevocationView::is_revoked_async`,
  `stored_authority_live_async`. `entity_peer`'s `PeerRevocationView::new` takes a `&ReadAhead`;
  `OwnedRevocationView` is removed.
- `entity_peer::remote::get_or_connect` and `PeerRelayForwarder::new` take the write pipeline. Four `PeerLink`
  methods are async (`mint_deliver_token`, `write_released`, `write_retry_exhausted`, `mark_connection_closed`).
- The attestation, quorum, identity and role contexts (`AttestationCtx`, `QuorumCtx`, `IdentityCtx`,
  `ResolverContext`) carry `reads: &dyn entity_attestation::StoreReads` instead of a content store.
  `recognize_identity_cert` takes `reads`. New: `StoreReads`, `SyncReads`, `read_ahead_attestation`,
  `resolve_grants_awaited`, `ReadingRecognizer`, `recognizes_agent_over`, `lookup_awaited`.
- Removed: `entity_attestation::AttestationIndex::load`, `entity_role::startup_role_assignment` and
  `StartupAssignmentResult` (no caller).
- `entity_compute::EvalContext` has a new public field, `incomplete`. A `ComputeHandler` built without an engine
  refuses to keep signatures. Handler-ops always writes through a pipeline.
- `entity_store::MemoryContentStore::get_now`: the in-memory store's own synchronous accessor.
- The trie's edits are pure over a node reader (`trie_put_with`, `trie_remove_with`, `build_trie_edit`), with
  awaited forms (`trie_put_onto_async`, `trie_remove_onto_async`, `collect_node_closure_async`,
  `collect_all_hashes_async`, `collect_trie_entities_except_async`).

**Behaviour.** Each of these read a failed read as absent and now answers `500 storage_error`, or halts:
- **dispatch:** an issuance record, a revocation marker, a held link, a handler grant's link marker, or a standing
  capability's signature that cannot be read. These were answered `200`, `403 capability_revoked` or
  `403 capability_denied`.
- **handshake:** a policy entry's `minted_under` that cannot be read. The handshake used to be granted.
- **attestation, quorum, identity, role:** a signature, quorum, anchor or attestation that cannot be read. These
  were `invalid_signature`, `404`, `400` or `200`. Identity's arrival pass used to **unbind** a statement whose
  supporting reads failed; it now stays bound.
- **revision:** `fetch-entities` and `fetch-diff` over a trie node that cannot be read. These used to answer
  `missing` or a shorter diff.
- **compute:** `eval` and entity-native dispatch over a body that cannot be read. These used to answer `200` with
  `not_found`. A dispatch is sent once, with its declared params, however many passes the read-ahead takes. A
  `store` binds the real value once.
- **root tracker:** an update over a trie sub-node that is not in memory now waits and advances. It used to fail
  `500 internal_error`.

### Changed — the event roads and the dispatch checks read through reads that wait

**Breaking: yes.**
- `entity_history::HistoryEngine::process_event` is `async`.
- `entity_compute::resolve::{resolve, resolve_or_error}` take a read closure instead of a `ContentStore`.
- New awaited siblings: `Peer::{publish_root_async, publish_root_with_prefix_async,
  publish_root_with_prefix_at_async}` and `entity_peer::remote::load_peer_identity_hash`.

**Behaviour, on a store that fails.** Each of these decided something wrong and now refuses or halts:
- **clock:** the advance on the broadcast road halts over a counter it cannot read and keeps the counter. It
  used to restart the counter from zero.
- **history:** the recorder keeps the chain over a head it cannot read.
- **compute:** a reactive re-evaluation over a body it cannot read halts `500 storage_error` and keeps the
  result. It used to write `not_found` over the result.
- **revision:** auto-version over a snapshot node it cannot read halts `500 storage_error`. It used to report
  `500 internal_error`, which was counted as an invariant violation.
- **dispatch:** an unreadable link in a request's dispatch capability is `500 storage_error`. It used to be
  `chain_unreachable`.
- **credentials:** an unreadable link of a held credential is `500 storage_error`. It used to be refused
  `403 capability_denied`.

### Changed — a peer's boot can wait for storage, and a boot read that fails stops the start

**Breaking: in behaviour.** `entity_peer::PeerBuilder::build_async` is new: every read the boot makes waits and
can fail, and every binding it writes goes through the write pipeline's awaited write. `PeerBuilder::build` stays
and runs `build_async` once without waiting. Over memory and SQLite, whose reads answer at once, it builds as before.
Over a store whose read would wait, it returns `PeerError::BuildError` naming `build_async`. On wasm the SDK's
`build_async` now awaits it.

A boot now **fails to start**, instead of starting without what it could not read, when the store holds one of
these records and cannot read it:
- a tree tracking config (`system/tree/tracking-config/*`); it was skipped, leaving its prefix untracked;
- a compute process (`system/compute/processes/*`); it was skipped, so it never re-evaluated;
- a local-files root config (`system/config/local/files/*`); the root was not served;
- a handler's own grant (`system/capability/grants/*`), whose issuance record is renewed at every start; it was
  not renewed, so the grant was refused when presented;
- the seed policy entry's install-once check; a failed read counted as *not there*, so the entry was written over
  the bound one.

A boot binding that the pipeline refuses, or whose write-time consumer fails, also fails the start. A consumer that
halts on purpose is logged, as before.

New: `entity_tree::root_tracker::RootTrackerEngine::tracked_root_async`,
`entity_peer::published_root::PublishRootHook::publish_initial_async`. A failed subscription load now names the
subscription's path.

### Removed — the SDK's synchronous writes

**Breaking: yes.** Removed: `StoreAccess::{put, put_content, remove}`, `Scope::{put, remove}`,
`PeerManager::put_entity`, `PeerContext::{mint_chain_capability, mint_chain_capability_bound}`, each deprecated in
favour of its `_async` form below. Use `put_async`, `put_content_async`, `remove_async`, `put_entity_async`,
`mint_chain_capability_async` and `mint_chain_capability_bound_async`: each waits until the write is kept and
reports what happened. The removed synchronous forms answered success for a write the store refused.

- `entity_store::testing::ColdBodiesStore` (feature `testing`) gains `make_cold(hash)`, which makes a body cold
  whatever its size, and `set_loads_wait_once(true)`, under which a cold body's `load` returns `Pending` once
  before it answers, as a read from disk does. `waited()` counts those loads.
- `entity_local_files::atomic::{open_stream_tmp, finish_stream_tmp}`: the two halves of `atomic_write_stream`, for
  a fill that awaits.

### Changed — every write can wait, and says what it did

**Breaking: yes.** Writes now run their write-time consumers in a form that can wait for storage, and every
write reports one of three outcomes: committed, committed with a consumer halted (`207`), or refused
(`500 storage_error` / `507 storage_full`, nothing bound). On a healthy store the wire answers are unchanged.

**If you use the SDK:**
- `PeerContext::put` / `put_cas` and `EntitySDK::put` / `put_cas` return `(Hash, WriteOutcome)`. A `207` used to
  be answered `Err("unexpected status 207")`, a write that landed reported as one that failed; it is now
  `Ok((hash, WriteOutcome::Halted(cascade)))`, the cascade naming who halted and who was skipped.
- New awaited direct (L0) writes: `StoreAccess::{put_async, put_content_async, remove_async}`,
  `Scope::{put_async, remove_async}`, `PeerManager::put_entity_async`. They wait until the write is kept and
  report the outcome. **Deprecated** (removed in a later release): `StoreAccess::{put, put_content, remove}`,
  `Scope::{put, remove}`, `PeerManager::put_entity`.
- `mint_chain_capability_async` and `mint_chain_capability_bound_async` keep the token's issuance record before
  returning the token; a refused commit returns no token. The synchronous forms are deprecated.

**If you use the kernel crates:**
- `entity_store::WritePipeline` gains awaited writes (`set_async`, `set_carrying_async`, `keep_before_bind_async`,
  `merge_committed_async`, `remove_async`, `compare_and_{swap,remove,create}_async`), and the three consumer traits
  gain awaited forms (`SyncTreeHook::on_tree_change_async`, `PreBindHook::before_bind_async`,
  `PostMergeHook::after_merge_async`) defaulting to the synchronous ones. New: `WriteOutcome`, `PipelineFuture`,
  `is_held_async`, `is_bound_anywhere_async`, `load_for_sync_walk`.
- `entity_tree::TreeHandler::{put_async, remove_async}`; `TreeError::Refused { status, code, message }` (new
  variant).
- `entity_handler::KeepRefusal::Storage { status, code, message }` (new variant: a failed read is the store's
  pair, never `404 target_not_held`). New awaited helpers: `record_issuance_async`, `drop_issuance_record_async`,
  `holds_issuance_record_async`, `write_revocation_marker_async`, `keep_signature_async`, `store_kept_async`,
  `keep_with_identity_async`, `keep_ahead_async`, `keep_chain_async`, `write_refusal_result`,
  `refused_as_store_error`.
- `entity_peer::signature_handler::SignatureHandler::{new, new_serving_remote_callers}` take an
  `Arc<dyn WritePipeline>`.
- `entity_query::IndexingLocationIndex` is no longer wired by the peer; `QueryIndexHook` is the indexer, the first
  write-time consumer.
- Handlers gain `with_pipeline(..)` builders; a handler built without one writes through the synchronous road.
- `entity_peer::signature_handler::TreeServeBound` is an awaited callback answering
  `Result<Option<ServeBound>, StoreError>`.
- `entity_tree::trie::{collect_all_bindings_async, collect_all_bindings_whole}` and `TrieWalkError`: a snapshot
  walk that refuses instead of skipping a trie node it cannot load. `collect_all_bindings` still skips.
- **SQLite:** a binding row whose hash does not decode now stops the process on the synchronous index reads
  (`get`, `list`, `remove`), as a failed query already did; it was answered as unbound, or dropped from a listing.

**Behaviour, on a store that fails** (each was deciding something wrong, and now refuses or halts):
- the cascade depth was counted on one shared counter, so concurrent writes waiting on storage added to each
  other's depth and could refuse each other `409 cascade_depth_exceeded`;
- `tree:merge` over a target it could not read overwrote it under `no-overwrite`; it now refuses before binding;
- a boot over an unreadable subscription or attestation skipped it (notifications dropped, a revoked target looked
  live); the start now fails;
- identity's revocation cascade skipped a capability it could not read, leaving it live; it now marks everything
  it can read and halts `500` naming the rest;
- the clock restarted from zero over an unreadable state and wrote it back; history recorded a transition with no
  predecessor over an unreadable head; compute froze a subgraph permanently over an unreadable grant; the query
  indexer left a path unindexed and the write answered `200`; the retention observer released every hold at a path
  whose body it could not read; the root tracker rebuilt a root from an empty trie. Each now halts `500
  storage_error`, and the binding stays;
- a snapshot with an unreadable interior trie node was diffed, merged or checked out over the part that read
  (`checkout` then unbound the head's paths and answered `200`); it is now refused, `500` when unreadable and `400
  invalid_params` when not held;
- a remote `keep`'s reach check ran under `system/tree`'s compiled scope when its manifest could not be read; it now
  answers `500 storage_error`;
- an entity-native handler and a local-files content-mode write read an unreadable body as absent or as a
  malformed blob; both now answer `500 storage_error`;
- about forty operations answered success for a write the pipeline refused (revocation markers, registry pointers,
  role and identity binds, continuation abandon/resume, revision config/branch/tag, subscription unsubscribe,
  compute uninstall, relay put, network installs); each now answers the refusal's own pair.

### Changed — every handler reads stored data in a form that can wait, and a failed read is an error

**Breaking: yes.** Across the workspace, a read of stored data that fails is now answered `500 storage_error`
(or `507 storage_full`), where it used to be treated as absent. On a healthy store nothing changes. On a failing
one, these used to decide something wrong, and now refuse:

- a handshake fell through to the `default` policy entry; a handler grant read as `403 permission_denied`; a
  published root restarted its signed chain at `seq 0`; a transport dial skipped to the next endpoint; a manifest
  resolved a shorter prefix's handler;
- `subscription:unsubscribe` skipped its ownership check; `system/handler:register` overwrote a bound handler;
  `compute` installed an expression graph it had not fully audited; a restricting capability policy fell through to
  the wider default; a revoked registry binding resolved; a role re-derive left the old token live;
- revision chose another merge base or returned a shorter log; history rolled back as if a transition were absent;
  a type definition that could not be read produced a verdict.

**If you call these, they are now `async` and return `Result<_, StoreError>` (or a crate error with a storage
case):**
- `entity_type_system::compare::{compare, compatible}` (new `CompareError::Storage`),
  `entity_type_system::narrowing::verify_narrowing`;
- `entity_history::engine::find_history_config`;
- `entity_revision::dag::{walk_history, find_common_ancestor, is_ancestor, check_relationship, detect_oscillation}`,
  `entity_revision::merge::{merge_snapshots, merge_snapshots_with_rule, find_merge_strategy}`;
- `entity_registry::peer_issued::resolve_one`, `entity_registry::local_name::{resolve_one, load_local_name_config}`;
- `entity_storage_substitute_sources::ChainConsultHook::candidates_for` (an unreadable entry is a transient miss,
  `503`, not *disabled*);
- `entity_peer::remote::resolve_transport_address` (new `PeerError::Storage`).

**Added, the waiting forms beside synchronous helpers that remain until the synchronous body read is removed:**
`entity_handler::{load_resolved_handler, load_earliest_chain_expiry, load_identity_for_peer_id,
load_pointer_signed_by_peer_id}`, `entity_store::BoundRetention::{settle_loaded, abandon_loaded}`,
`entity_tree::Tree::{load, load_by_hash}`, `entity_peer::remote::load_peer_id_hex`,
`entity_content::{verify_content_async, reassemble_stream_async}`, `entity_compute::dispatch_entity_native_async`,
`entity_compute::walker::{walk_expression_graph_with, audit_subgraph_with}`.

**Also:** `entity-peer` fails to start when the published-root head is stored but unreadable. The HTTP
`content/{hash}` and manifest routes answer `500` rather than `404` for a body that is held but unreadable.

### Changed — relay refuses a forward it cannot read the routing facts for

**Breaking: yes.** `InboxRelayResolver::resolve` now returns `Result<Option<InboxRelayData>, StoreError>`.
`Ok(None)` still means no declaration, or one that does not verify. `Err` means this peer could not read it.

- **If you implement `InboxRelayResolver`:** wrap your answer in `Ok`, and return `Err` for a storage failure
  instead of `None`.
- **Behaviour:** `relay:forward` answers `500 storage_error` when a route in its table, or the destination's
  inbox-relay declaration, is stored but cannot be read. Before, the unreadable route was skipped (so a less
  specific route could win and send the message to a different hop), and the unreadable declaration was
  treated as absent (so the message was stored under the default namespace instead of the declared one). A
  healthy store answers exactly as before.
- **Added:** `entity_handler::load_at_pointer`, the waiting form of `entity_at_pointer`.

### Added — index reads that can wait and fail

**Breaking: no.** `LocationIndex` has three new methods with defaults: `lookup(path)`, `probe(path)` and
`scan(prefix, after, limit)`, the waiting forms of `get`, `has` and `list`. Each returns a future of
`Result<_, StoreError>`, so an index kept off the heap can answer them, and a read that fails is an error, never
an absent path. `scan` returns a `ScanPage` (entries in path order and a `next` cursor to pass back as `after`), so
no read has to hold a whole prefix in memory. `entity_store::scan_all` reads every page. On SQLite they fail where
the synchronous reads panic or answer a corrupt record as unbound.

- **If you implement `LocationIndex`:** the defaults answer through your `get`, `has` and `list`, so nothing
  breaks. A wrapper should forward them to whatever index its own reads use.

### Changed — the write pipeline is no longer part of the storage trait

**Breaking: yes.** `LocationIndex` no longer has `set_with_context`, `set_with_context_carrying`,
`keep_before_bind`, `merge_committed`, `remove_with_context`, `compare_and_swap_with_context`,
`compare_and_remove_with_context` or `compare_and_create_with_context`. They are the required methods of a new
trait, `entity_store::WritePipeline: LocationIndex`, which only the peer's dispatcher
(`NotifyingLocationIndex`) implements. A storage backend now implements reads, plain writes and
compare-and-swap, and knows nothing of hooks or execution contexts.

- **If you implement `LocationIndex`:** delete any of those methods you defined. Nothing else changes.
- **If you call them:** take the peer's pipeline, `PeerShared::pipeline` or `Peer::pipeline()`. It is the
  same object as `location_index`, typed for an attributed write.
- **If you have no dispatcher** (a bare index, in a tool or a test): `entity_store::Unhooked` is a pipeline
  that runs no hook and drops the context, which is what the removed defaults did.
- A plain `set`/`remove` on the peer's index still runs its hooks, as before. `PeerShared` has a new public
  field, `pipeline`.

### Fixed — a query's type glob matches the same entities on SQLite as in memory

**Breaking: no.** On a SQLite-backed peer, a type filter `prefix/*` was matched with SQL `LIKE`, which reads `_`
and `%` in the prefix as wildcards and ignores ASCII case: `my_app/*` also matched `myXapp/…` and `MY_APP/…`. It
is now a literal, case-sensitive prefix, as the in-memory index has always answered it. Results were still
filtered by the caller's capability, so the extra entries were wrong answers, not disclosures.

### Fixed — the SQLite index no longer panics on a prefix ending in some non-ASCII characters

**Breaking: no.** `SqliteLocationIndex::list` and `len_prefix` computed the end of a prefix range by adding one
to the prefix's last byte. After a character whose UTF-8 ends in `0xBF` (`¿`, for one) that is not valid UTF-8,
and the conversion panicked while holding the database lock, which left every later read on that index
panicking too. The range end is now computed by character. Answers are unchanged for every other prefix.

### Fixed — a cross-peer subscribe keeps its delivery grant before sending it

**Breaking: no.** On a store that commits later (the browser's IndexedDB store), a cross-peer subscribe could
send its delivery grant before the record of that grant was kept, so a crash in between left a peer holding a
grant its issuer would refuse. The grant is now minted in the subscribe's write scope, which is kept before the
request leaves. If that commit fails, the subscribe returns `507 storage_full` (or `500 storage_error`) and
nothing is sent. A failed commit before an outbound request is also no longer treated as a transport error, so
it no longer drops the connection or marks the remote peer suspect.

### Fixed — the SQLite store reports a failed or corrupt read instead of crashing

**Breaking: no.** `SqliteContentStore::load` now answers `Err` when the database cannot be read, where it
used to panic, and `Err` when the stored bytes do not re-hash to their key, where it used to return them.
`header` answers an entity's type and size from the index without reading its body. A synchronous `get` of
bytes that do not re-hash now panics, as a failed read already did, rather than returning the wrong entity.

### Changed — a write is kept before it is seen, and before anything leaves the peer

**Breaking: yes.** Every root dispatch (an inbound request, and every local execute) now runs in a **write
scope** (`entity_store::scope`). A store that commits later, such as the browser's IndexedDB store, holds the
scope's writes until one commit keeps them. No other reader sees them before that, and nothing leaves the peer
first: the answer, an outbound request, or a change event. A commit that fails is `507 storage_full` (quota) or
`500 storage_error`, and nothing the dispatch wrote is kept. Stores that commit inside each write (memory,
SQLite, the journaled store) behave as before.

A consumer that **errors** after a committed write is now named in the `207` result's `consumers_halted`.
Before, it was left out, and the `207` named no one.

Removed:
- `entity_sdk::SdkError::NotYetSaved` and `PeerContext::execute_held`: a dispatched write that succeeds has
  been kept;
- `entity_store::ContentStore::held_put`;
- `entity_store::idb::{Refusals, refusals_of, InScope}`.

Added:
- `entity_store::scope` (`run`, `commit_now`, `after_commit`, `Deferred`, `unscoped_writes`,
  `unscoped_writes_on_this_thread`);
- `entity_sdk::PeerContext::keep()`, which waits for the writes every IndexedDB store on the thread took
  outside a dispatch.

Also in this change:
- A subscription notification, and the binding-stream callbacks registered with `with_binding_hook`, are
  delivered only once the write they report is kept, and never for a write whose commit failed.
- A keepalive ping no longer waits for, or fails on, writes made outside a dispatch. A write refused for
  quota no longer makes every ping fail and the connected peers go offline.
- On the IndexedDB store, a write made outside a dispatch after a dispatch's commit is no longer overwritten
  by that dispatch's earlier value to the same path.
- A failed commit whose refusal cannot be encoded no longer falls back to the success response.
- On the IndexedDB store, a dispatch's commit no longer fails because a write made outside a dispatch is
  failing. Before, one such write refused by the disk (for example on a full quota) made every dispatch
  answer `507` until it landed. A dispatch now commits in a transaction of its own. When dispatches that
  committed together fail, each is tried alone, so one dispatch's refusal is not another's. A dispatch that
  only re-wrote something not yet saved, such as a body or a binding already there, is answered once that is
  saved. It waits for nothing else.
- **Breaking:** `entity_store::idb::FlushHealth` has a new public field, `scoped_bytes`: the bytes held by
  dispatches that have not committed yet. They are now counted in `unsaved_bytes` and against
  `set_unsaved_limit`, and a dispatch's write past the limit is refused `507`. Code that builds
  `FlushHealth` with a struct literal must add the field, or use `..Default::default()`.

`PeerContext::idb_checkpoint()` remains: the store's health, and its waits for writes made outside a
dispatch.

### Removed — EXTENSION-DURABILITY

**Breaking: yes.** The durability extension has been withdrawn from the specifications and is no longer
implemented. Nothing replaces it: a write's answer reports what the write did. Removed:
- the `entity-durability` crate (`extensions/durability`) and its re-export `entity_peer::durability`;
- `PeerConfig.durability_policy`, `PeerBuilder::durability_policy` and `PeerShared.preserved_requests` (the
  replay index);
- `ParsedResponse.durability` and `entity_protocol::build_execute_response_full` (use
  `build_execute_response_with_included`); `entity_peer::connection::build_202_response` takes the request id only;
- `entity_handler::STATUS_PRECONDITION_FAILED` (`412`), which only this extension emitted;
- `entity_types::TYPE_DURABILITY_REQUEST` and `TYPE_DURABILITY_RESULT`;
- the published type descriptors `system/durability-request`, `system/durability-result` and
  `system/durability-advertisement`, and the members that named them: `durability_request` on
  `system/protocol/execute` and `durability` on `system/protocol/execute/response`.

Behaviour:
- An EXECUTE's `durability_request` is an unknown member and is ignored. A well-formed one, an unknown level and a
  mistyped value each get the same answer as the request without it, and the handler runs.
- No response carries a `durability` member. The `409` on a replayed durable request and the `412` for an unmet
  required level are gone, and nothing is preserved at `/{peer}/system/inbox/{request_id}` on their behalf.
- A peer no longer publishes `/{peer}/system/durability`.
- A request with `deliver_to` is still answered `202` and delivered as before.

### Changed — a root capability is honored only while this peer holds its issuance record (`-K`)

**Breaking: yes.**
- `entity_protocol::LocalPeer::new` takes a third argument, `Issuance`: the issuer's record lookup, or
  `Issuance::TheFramePeers` where a chain is verified in another peer's frame.
- `ProtocolError` gains `NoIssuanceRecord` (`403 capability_denied`).
- `PeerError` gains `Storage` (`500 storage_error`, or `507 storage_full`).
- Behaviour: a token issued before a restart that lost the tree is refused.

Every root capability this peer signs is recorded at `system/capability/issued/{hex(hash)}` before it leaves the
peer. That covers the `authenticate` and `renew` tokens, the reciprocal grant, `request` tokens, deliver tokens,
role-derived and controller capabilities, handler grants, and the SDK's owner, chain and delivery capabilities. A
root this peer signed is honored only while its record is held. A peer that restarts with the same key and an empty
tree therefore honors nothing it issued before, revoked or not, and the holder re-authenticates.
- If the record cannot be written, the operation fails and delivers nothing: `500 storage_error`, or
  `507 storage_full`.
- A record never un-revokes: a revoked root stays `403 capability_revoked`.
- A cached handshake token is handed back only while its record is held.

### Changed — an outbound sub-dispatch no longer judges a target-minted credential's own scope or validity (`-I`)

**Breaking: no.**

When a handler sub-dispatches to another peer and presents a credential that peer minted for us, this peer now
checks only that the credential's chain is well formed, that its root is a single-signature root granted by the
target, and that we are its grantee. It no longer refuses on the credential's own `handlers`, `operations`, `peers`
or `resources`, its expiry, or its revocation: the target decides those when the request arrives. The executing
handler's own grant still bounds all four dimensions.

### Added — a merge config's custom merge handler is delegated to (`EXTENSION-REVISION` §5.3)

**Breaking: yes** (Rust only): `merge::ConflictInfo` gains `handler`.

A path whose merge strategy is `handler` is no longer recorded as a conflict outright. `merge`, `cherry-pick` and
`revert` dispatch `merge` to the named handler with a `system/revision/merge-request` (`{base, local, remote}`, the
two sides as the merge orders them), under the caller's capability, which must itself reach that handler; a
peer-root merge is the owner's. A `merge-response` that resolves to an entity this peer holds is what the path
merges to. A merge serving no caller, a handler the caller's capability does not reach, one that cannot be reached
or answers anything else, and an entity this peer does not hold all leave the conflict entity, never a failed merge.
⚠ The dispatch is also bounded by the revision handler's own grant, which by default does not reach a custom
handler, so on a peer with the default grants the delegation refuses and the path stays a conflict.

### Changed — a body this peer holds and cannot read is `500 storage_error`, never a miss

**Breaking: yes** (Rust only): `entity_content::VerifyError` gains `Unreadable`.

When the store holds an entity and cannot produce it — a read that failed, or bytes that do not re-hash to their
key — these now answer core §3.3's `500 storage_error` instead of as though it were absent:
- `system/tree` `get` of a bound path (was `404 not_found`);
- `system/tree` `extract` (the entity was left out of the envelope, which still answered `200`);
- `system/query` `find` with `include_entities` (the match was left out of `included`);
- `system/revision` `fetch-entities` (the hash was reported `missing`, which that operation defines as *not in the
  content store*);
- `reassemble_async` and `blob_chunk_hashes_async` return `VerifyError::Unreadable` (was `ChunkMissing` /
  `BlobMissing`).

`system/tree` `put` refused by the store answers core §3.3's more specific codes: `507 storage_full` when the store
is full, `500 storage_error` for any other store failure (both were a bare `500`).

`system/content` `get` keeps such a hash in `missing`, which `EXTENSION-CONTENT` §6.2 defines as *retry later*,
and still offers it to the miss hook, which is how a damaged body is fetched again. A store that keeps every body
in memory never answers a read this way, so nothing changes for it.

### Changed — the browser stores keep large bodies on disk, and a write is saved only once it is on disk

**Breaking: yes** (Rust only).
- `StoreError` gains `Full`.
- `SdkError` gains `NotYetSaved`.
- On the IndexedDB and OPFS stores, `ContentStore::get` of a body over 64 KiB now answers `None`: read it through
  the new awaited `ContentStore::load`, whose `Err` means *held, and could not be read*.

**Release order — ⛔ read before tagging.** The IndexedDB store's on-disk format is now version 2: one database,
whose headers commit in the same transaction as their entity. A version-1 profile is upgraded in place on first
open. **A build older than this one boots a version-2 profile empty.** The change that lets a build recognise a
profile newer than it reads, and refuse it without touching it (`IDB_VERSION`, `stored_version`), must therefore
reach users **one release before** the format change. Both are unreleased here; a release that carries both
without a refusal-only release before it lets a user's rollback lose their saved data.

- **Bounded memory in the browser.** The IndexedDB and OPFS stores keep a body over 64 KiB on disk and read it
  when asked. An upload is ingested a chunk at a time, and no `put` or hash copies the body it is given; the
  content hash of every input is unchanged.
- **Saved means on disk.** The IndexedDB store commits in groups, each commit strict. `PeerContext::{put, remove,
  execute}` answer only once the write is on disk, and `NotYetSaved` while it is held and retried;
  `PeerContext::execute_held` answers without waiting. An optional bound on bytes waiting for the disk (off by
  default) refuses a `put` past it as `storage_full`. A peer over IndexedDB answers another peer's request that
  wrote only once the write is on disk, and `500 storage_error` when the commit fails (the write is kept and
  retried).
- **Damaged data is kept, not deleted.** On both browser stores, a stored body that does not re-hash to its key, or
  a record that does not decode, is quarantined: never served, still removable, and replaced by a `put` of the true
  bytes; `load` answers it `Err`, never as absent. A damaged journal record no longer costs the records after it.
  A full disk is `StoreError::Full` on both. `JournalDamage` and `OpfsHealth` gain counters.
- The worker protocol is version 16 (`MemoryStats`).

### Fixed — a dispatch refused before sending no longer drops a live connection

**Breaking: yes** (Rust only). `PeerError` gains `NoOriginatingAuthority`. A dispatch over a connection that holds
no authority granted by the remote used to fail as a `ConnectionError`, and was read as a transport failure: the
peer evicted a live accepted connection and marked the remote `suspect`, so the `connect:renew` that would have
fixed it answered "no connection". It now fails with the new variant, and the connection and the remote's liveness
are left alone. `connect:renew` from the dialer side now has rows of its own, on both connection roads and through
a handler's sub-dispatch.

### Changed — built to `ENTITY-CORE-PROTOCOL` 0.8.3.33; two ROLE revocation fixes

**Breaking: yes** (Rust only): `RoleExclusionSweepHook::new` takes the peer's identity hash.

This peer is built to the landed `ENTITY-CORE-PROTOCOL` 0.8.3.33 and `EXTENSION-ROLE` 2.9. A presented capability
carrying `minted_under` is `403 capability_denied`, and `system/role:delegate` keeps its 2.9 request and codes.

- **An exclusion that arrived by sync unbound the excluded peer's role tokens without revoking them.** It now
  writes a revocation marker for each, through the same sweep `exclude` runs.
- **Re-deriving one role revoked every token the peer held in that context**, including its other roles' tokens
  and delegations it had received. It now revokes only the token that role's linkage named.
- **Two role tokens minted with equal terms in one millisecond were one token.** Unassigning one role then revoked
  the other's, and a re-mint after a revocation was born revoked. A mint whose bytes the peer already holds now
  takes a later `created_at`.

### Added — `pull` and `merge` take a merge rule for one call

**Breaking: no** in the Rust API. Additions: `entity_revision::merge::{PerCallRule, merge_snapshots_with_rule}`,
`entity_sdk::revision::{PerCallMergeRule, build_pull_params_with_rule, build_merge_params_with_rule}`,
`RevisionOps::{pull_with_rule, merge_with_rule}`, and the published descriptors `system/revision/merge-params`
and `system/revision/pull-params`. **One wire refusal is new**: a `merge` whose `strategy` is outside the
strategy table (or is `handler`, which a call cannot pair with its handler path) was merged by the configured
rules as if the field were absent, and is now `400 invalid_strategy`.

- **`pull` accepts `strategy` and `deletion_resolution` and passes both to its merge.** Before, `pull` dropped
  any rule, so the only way to apply one subject's rule was a `merge-config`, which applies to every merge on
  the peer while it exists.
- **`merge` accepts `deletion_resolution`**, the delete-against-edit half that only `strategy` had before.
  Each half overrides every configured rule for that one merge and is never stored.
- **A value outside the tables is `400 invalid_strategy`, before anything is fetched or merged.** That covers
  `keep-both` or `lww` as `deletion_resolution`, and the `handler` sentinel as `strategy`.

### Added — a published root can be regenerated byte-identically; a dropped grant entry is logged

**Breaking: no.** Additions: `Peer::publish_root_with_prefix_at`, `PublishRootEngine::publish_at`, and
`entity_local_files::{decode_hash_record, value_to_u64}` at the crate root (they were already public under
`types::`).

- **`publish_root_with_prefix_at` takes `published_at`** in place of the clock. With one key, one root and one
  instant, the signed head is the same bytes on every run, so a committed fixture corpus no longer moves when it
  is regenerated. `published_at` claims the root was signed *no earlier than* that instant, so pass the real
  instant or an earlier one.
- **The handshake's advertisement filter now logs every grant entry it drops at `warn`**, with the entry's
  handlers, operations and resources. An entry is kept only when one advertised handler covers it, so an entry
  naming several handlers is dropped whole and should be split, one entry per handler. Before, the filter logged
  only a count, at `debug`.
- Documentation: `HandlerInfo::pattern` is the manifest's advertisement field and may carry a glob the dispatcher
  does not read; `DirectoryData::from_entity` fails the whole directory on one malformed row, deliberately.

### Added — the SDK can issue a revision `pull`

**Breaking: no.** Additions only: `entity_sdk::revision::build_pull_params`, `RevisionOps::pull`, and
`HandlerInfo::from_entity` is now `pub`.

- **`pull` was unreachable from the SDK.** The only builder for its params type was `build_fetch_params`, which
  cannot name the peer to pull from, so every SDK-built `pull` was refused with `400 invalid_params`.
  `build_pull_params(prefix, remote, remote_prefix, depth, since)` carries the remote peer-id and, when the two
  peers address the subtree differently, the remote's prefix. `RevisionOps::pull` dispatches it and returns the
  merge result; an empty remote is `status == "remote_empty"`, not an error.
- **`HandlerInfo::from_entity` is public**, so a consumer reading a peer's `system/handler/` entries over the
  protocol — for a backend-hosted or remote peer, where `discover_handlers` has no local context — decodes them
  the same way `discover_handlers` does.

### Changed — identity chains count only statements that verify, and a recovery of a handoff no longer restores the old key

**Breaking: no.** No public signature changed. Additions: `entity_identity::identity_verify_cert_recognized_by`,
`entity_identity::IdentityHandler::recognizes_agent`, and `entity_role::{build_policy_resolver_with,
resolve_grants_with, AgentRecognizer}`. On the wire:

- **A certificate verifies when any chain of verifying links reaches its quorum.** Previously the first chain in
  hash order was taken and its links checked afterwards, so a certificate with one revoked road and one good road
  could be refused, depending on how the hashes sorted.
- **Who holds the controller function now counts only statements that verify.** A quorum's revocation of a key
  handoff makes the handed-off certificate's key the controller again, and revokes the new key's capability. A
  handoff to a key the identity confines moves nothing.
- **A recovery or retirement of a handoff no longer makes the key that handed off a controller again.** After a
  recovery, the recovery's key alone is the controller. After a retirement, no key on that chain is.
- **A revocation that arrives by sync now revokes the controller capabilities it ends**, as a local revocation
  does. That includes the keys handed off from the revoked statement. A revocation that does not verify revokes
  nothing.
- **`recognize-on-attestation` recognizes an agent through IDENTITY's own certificate verification** when the peer
  hosts IDENTITY. An agent certified by a handed-off, recovered or sub-controller key is now recognized, and so is
  one whose chain ends at the quorum of a contact entry this peer holds. A chain ending at any other quorum is not.

### Changed — a key handoff moves the controller function to the new key

**Breaking: no.** No public signature changed. `entity_identity::walk_cert_chain_to_current_controller` keeps its
signature and now answers the handed-off key after a handoff. On the wire:

- **After a key handoff of a controller of this peer's own quorum, the new key is the controller.** It is issued
  the controller capability, whether the handoff arrives by sync or is created here, and the old key's
  capability is revoked. A `configure` after the handoff issues a capability to the new key and none to the old.
  The `identity-resolved` quorum mode resolves the identity to the new key.
- **A key that is still a controller through another certificate keeps its capability** across a handoff of the
  first.
- **The new key's capability expires no later than any certificate on its rotation chain**, including the one it
  was handed off from.
- **A recovery, retirement or revocation now also revokes the capabilities of every key handed off from the
  statement it ends**, except a key that is still a controller another way. It acts only for this peer's own
  quorum. A handoff under another identity's quorum changes no capability here.
- **Certificates the old key issued keep verifying after a handoff**, so a binding whose agent certificate the old
  key issued is still accepted by `configure`.

### Changed — a controller capability ends no later than its certificate, and a recovery moves it to the new key

**Breaking: no.** No public item changed. On the wire:

- **A controller capability this peer issues expires no later than the certificate it was issued for**, as well as
  no later than the configuration's bound. Where one capability stands for several live certificates of a
  controller, the latest expiry bounds it, and a certificate with no expiry imposes none.
- **A recovery of a controller of this peer's own quorum revokes the recovered key's controller capabilities**
  (this peer writes a revocation marker for each) **and issues one to the new key.** A recovery by any other
  quorum changes no capability here.
- **A certificate created or superseded locally now has the same effects as one that arrives by sync.** Before,
  renewing a controller's certificate here issued no new capability until the next `configure`.

### Changed — every controller capability this peer grants can be revoked, and every link of an identity chain is confined like its head

**Breaking: yes.** `entity_identity::VerifyCertError` gains a variant, `Confined`, so an exhaustive `match` on it no
longer compiles. On the wire:

- **Revoking the capability a caller configured identity under now revokes every controller capability minted from
  that record, including after a later `configure` replaced it.** Before, only the capability currently bound for
  each controller was found, so one issued under a replaced record stayed valid indefinitely when it carried no
  expiry.
- **Revoking a controller's certificate revokes every controller capability this peer granted to it**, not only the
  one currently bound.
- **A record minted under a controller's own capability ends when that capability is revoked**, and so do the
  capabilities minted from it.
- **Two configurations with the same terms never share a capability**, and a revoked capability is never issued
  again: a mint that would reproduce either takes a later `created_at`.
- The peer binds an index of the controller capabilities it granted at
  `system/identity/granted-controller-caps/{link}/{capability}` (`own` for a configuration the peer made itself).
- **§9.2's confinement is part of `identity_verify_cert`**, so it applies to every link of a certificate chain: a
  public statement signed by a confined controller no longer authorizes the certificate below it. A statement bound
  nowhere is placed by its `mode`.

### Changed — a certificate chain is walked once, revoking a configurer's token revokes its controller capabilities, and a path is absolute only if it begins with `/`

**Breaking: yes.** On the wire and in the crate surface:

- **An identity certificate chain is walked once.** Each link is checked for structure, liveness, authority
  revocation and signature, and is not walked again (`identity_verify_link`, new). Two certificates that each
  authorize the other's key, each with its own road to the quorum, now both verify; one of them was refused as a
  cycle. A statement reached again while its own verification is in progress still fails.
- **Revoking the capability a caller configured identity under revokes the controller capabilities minted from
  that `peer_config`.** This peer writes a revocation marker for each. A configuration the peer made as its own act
  is never affected.
- **A caller's `identity:configure` whose record would already be expired is refused with `403
  capability_expired`**, and nothing is written.
- **ROLE's coverage refusal is `403 scope_exceeds_authority`**, at `assign` and at `define`. It was `403
  assigner_authority_insufficient`.
- **A path is absolute if and only if it begins with `/`.** A relative path is this peer's, whatever its first
  segment looks like. `EntityUri::qualify_path` and `EntityUri::strip_peer_prefix` no longer treat a relative path
  whose first segment is shaped like a peer id as that peer's. Nor do `remote::is_remote_uri` and
  `remote::extract_peer_id_from_uri`. A request writing at `{peer_id}/data/a` lands at
  `/{this peer}/{peer_id}/data/a`.
- **A continuation `deliver_to` whose path or operation contains `*` is refused at install** with `403
  scope_exceeds_authority`, and no result deliver token is minted for one
  (`entity_capability::deliver_to_names_a_pattern`, new).

### Changed — revision prefixes are absolute everywhere, a config delete names its prefix, and five authority fixes

**Breaking: yes.** On the wire and in the crate surface:

- **A revision or tracking prefix is read as its absolute path by every engine.** `/` is now the universal tree:
  every namespace this peer holds, with fully qualified trie keys. It used to mean this peer's own subtree, which is
  now spelled `/{peer_id}/`. A tracked root is stored at `system/tree/root/{absolute prefix}`, so `project/` moves
  to `system/tree/root/{peer_id}/project`. A prefix in another peer's namespace is tracked and auto-versioned, with
  its head in this peer's namespace. A prefix that does not end in `/` is refused with `400 invalid_params`. The
  required excludes are checked in the prefix's own frame, so under `/` the covering pattern is
  `{peer_id}/system/*`. `--serve-closure-root` publishes `/{peer_id}/` as before.
- **`system/revision/config-params` gains `prefix`**, and a `delete` is addressed by it (`400
  config/invalid-prefix` when absent, `404 config/not-found`). `name` is a label. The SDK's `config_delete` sends
  its argument as the prefix; `build_config_params_at` takes a separate label.
- **`identity:configure` at a caller's request records the caller's capability** on `peer_config`
  (`minted_under`, `expires_at`, both new fields on `PeerConfigData`). Controller capabilities expire no later than
  the record. A record whose link is revoked or expired mints nothing, including when a controller certificate
  arrives by sync. A `configure` with no caller that is not the peer's own act is refused with `403
  capability_denied`.
- **A result deliver token names exactly one handler, one path and one operation.** The peer's handler-scope check
  reads the resolved handler, which is what §5.2 specifies; it used to read the request path.
- **An identity certificate chain verifies every link in full**, authority revocation included. A link revoked by
  its quorum now fails the chain below it. Each link is verified once per call.
- **`tree:merge` refuses a `source_envelope` that is not an envelope**, and names the upstream error when one was
  forwarded. It also refuses a source, base or target that is not a snapshot.
- **Retention:** a hold begun before a bind survives a concurrent write at the path, and a bind the index refused
  releases it. The store refuses a cross-peer cascade before the write, never after it.
- **`local/files`** unbinds a deleted file only when the root is present and readable and the file is not found.
- **`content_remove_if_unbound`** also refuses a hash any binding reaches through hash references, so a retained
  version's bytes survive.

### Changed — identity repair set §7: a write is judged to a fixed point, `put` is an arrival, and §9.2 confines non-handle controllers

**Breaking: yes, on the wire.** Four behaviours change. Nothing is removed from the crate surface. `entity_store::PostMergeHook` now
also fires once for a `system/tree:put` that binds, with its one binding.

- **A controller cert merged together with its quorum was removed.** The merge bound the cert
  before the quorum, and the sync keeper read the cert as single-signed by an unknown party. It
  kept none of its signatures, and the arrival pass then found the cert unsigned. The keeper now
  treats a quorum bound by the same write as a quorum.
- **A merge's bind order could decide a verdict.** A recovery judged against a contacts entry
  that another recovery in the same merge then moved was never judged again. Every identity
  statement in a write is now judged until no verdict changes. A refused statement is removed
  only at that point. Capability side effects run once, for what is still accepted.
- **A `system/tree:put` of an identity statement is now judged as an arrival** (IDENTITY §6.3,
  *"regardless of source"*). Only a merge was judged before.
- **IDENTITY §9.2, as scoped by the repair set.** At an identity's own agent, a statement bound
  under `system/identity/public/` is refused `400 attestation_not_verified` if one of its
  counted signers is a controller that is not the handle. That covers a non-handle controller
  certified under this agent's own anchor, or a sub-controller of one, and still applies after
  the controller is retired. The three-key default, where the controller is the handle, is
  unaffected.

### Changed — `local/files`' vocabulary builds for wasm32

**Breaking: no.** `entity-local-files` was empty on `wasm32` (a crate-level cfg). Its vocabulary —
`types` (the `*Data` structs and `TYPE_*` tags) and `domain_types` (`all_domain_types`) — now
compiles on every target, so a browser host can name `local/files`' types rather than respell
them. The handler, watcher, reverse write, atomic rename, stat cache and config helpers stay
native-only. Nothing changes on native targets.

### Changed — signature companion DRAFT 17: an invoked `process_attestation` removes nothing, and a synced statement is judged

**Breaking: yes.** On the wire: `identity:process_attestation` that refuses a statement (`400
attestation_not_verified`, or a lifecycle event that cannot apply) leaves the binding at the
named path in place — it removed it. A `system/tree:merge` now runs IDENTITY's §6.3 over what it
bound, once, after its last binding: an identity statement that arrived and does not verify is
removed, a publish that arrived seeds the contacts entry for its handle, and a lifecycle event
that arrived is applied. Revocations are not judged on arrival. A recovery or retirement whose
target is a rotation (a handoff or a recovery) takes the tier of the cert its chain ends at; it
was an internal error. In the crate surface, additive: `entity_store::PostMergeHook`,
`LocationIndex::merge_committed` (a default no-op), `NotifyingLocationIndex::register_post_merge_hook`.

- **A merge judged no synced identity statement** (§6.3). It ran only the pre-bind keeper, so a
  synced cert that did not verify stayed bound and a synced publish seeded nothing.
- **An agent trusting one quorum minted its controller capability to another quorum's
  controller.** Any controller cert that verified was enough; it must now terminate at this
  agent's own anchor.
- **A synced recovery after a quorum update was refused at every contact.** The keeper kept the
  signatures for the quorum's current set, never the set the contact's cached publish names,
  which §9.4 also counts.
- **A caller granted `process_attestation` could delete a kept create** still waiting for its
  signatures (item 59).

**Cross-impl evidence.** `entity-core-go`'s `scripts/validate-complete.sh rust`, at the oracle
cut carrying companion DRAFT 17's two-peer rows: **10 of eleven passes ran and exited 0** (pass 5,
`serving_cap_scope`, did not run); pass 1 `1843 · 1824 P · 19 W · 0 F · 0 S`, pass 7 (multi-peer)
`244 · 244 P`. The rows these changes answer deliver by extract and merge between two peers —
`convergence.identity_d16_an_invoked_process_attestation_unbinds_nothing` and the five
`convergence.identity_d17_two_peer_*` rows — and all six pass. Against this tree before the
cached-publish keeper, the recovery row was red on its control.

### Changed — signature companion DRAFTS 15 and 16: a lifecycle event answers to the reader's own anchor, a handle names its quorum, a recovered target holds nothing, and a local create verifies

**Breaking: yes.** On the wire: `identity:process_attestation`'s request is the attestation's stored
path as its resource, and params are ignored (it required `params.attestation_hash`; a path-only
request was `400 invalid_params`), and an unbound path is `404 attestation_not_found`; a statement
that does not verify answers `400 attestation_not_verified` in `process_attestation` (was `400
invalid_request`) and now also in `create_attestation`, `supersede_attestation` and
`revoke_attestation`, which answered `200` whatever their signatures — the binding stays, and a
create carrying its entitled signers' signatures keeps them before it binds; a recovery,
retirement or revocation by a quorum is applied only where this peer's own anchor for the target
is that quorum (`trusts_quorum` at the identity's agents, and the contacts entry the target names
at a contact), and a lifecycle event whose `target_cert` is not found is `404
attestation_not_found`; a recovered or retired cert is no longer enumerated as a live controller,
so `configure` mints no cap for it and the identity-resolved controller is the recovery's key; a
contacts entry is seeded only by a publish its `published_handle` signed, follows a recovery only
where the new key signed it, and is dead (refusing every recovery) once its publish is revoked; a
revoked `quorum-publish` is not its chain's head; `publish_attestation` checks the path it leaves
as well as the one it binds (`403 capability_denied`), checks the new path before looking the
attestation up, and a move to the current mode is a no-op. `revoke_attestation` authors under this
peer's anchor for the target, not under the root of the target's chain. In the crate surface:
**`entity_identity::IdentityCtx` gains a public field, `local_peer_id`**; `identity_is_authorized_revoker`
no longer walks the target's chain. Additive: `entity_attestation::walk_attesting_chain_excluding`,
`entity_quorum::{publish_is_revoked, published_handle}`.

- **A lifecycle event answers to the reader's own anchor** (items 55, 56, 58–60). Another quorum's
  retirement of an identity's controller cert verified over that quorum's own set and revoked the
  identity's local controller cap at its own agent; a quorum certifying a victim's controller key
  with a cert that sorted first could revoke every agent cert under it.
- **A recovered target holds nothing** (item 57). Both the recovered cert and the recovery stayed
  live, and the lowest hash between them answered the compromised key about half the time.
- **A handle names its quorum** (item 54). Any quorum could certify a victim's handle and seed
  every contact that held no entry for it.
- **A local create runs phase 1** (item 52), and **a revocation verifies as its quorum's
  statement** — it was refused as not an identity attestation.

### Changed — signature companion DRAFT 14: a publish is anchored or continues one that verifies, a cached anchor is its handle's quorum's, and a derived path is checked in its owner's frame

**Breaking: yes.** On the wire: a `quorum-publish` verifies only when it names the reader's current
signer set and that set signs it, or when it supersedes an unrevoked publish that verifies and is
signed by that predecessor's keys — a superseding publish over a predecessor that does not verify
no longer verifies; `quorum:update` and `quorum:publish` refuse a resource other than
`system/quorum/{hex(quorum_id)}` with `400 invalid_request`; `quorum:update`, `:publish` and
`:verify` naming a quorum this peer does not hold answer `404 quorum_not_found` (`:update` bound
and answered `200`); a quorum in an unregistered mode is `400 quorum_resolver_unavailable` on
`:publish` and `200 {valid: false, reason: "quorum_resolver_unavailable"}` on `:verify`;
`identity:process_attestation` seeds a contact's cached publish only for the handle's own quorum,
never overwrites it except along its chain, and refuses a recovery against another quorum's cached
publish; `identity:create_quorum` is authorized as `system/quorum` `create`, and IDENTITY's
derived tier, supersede, revoke and publish paths are checked against the caller (`403
capability_denied`); a `create_attestation` naming a `target_cert` this peer does not hold is `404
attestation_not_found`; twenty IDENTITY codes defined in no table now carry their status's default
or the table code for the same condition. In the crate surface: **`QuorumError::NotFound` is a new
variant** of an exhaustively matched enum. Additive: `entity_quorum::{publish_verifies,
publish_head, publish_links_back, PublishHead}`; `IdentityHandler` declares `max_scope`.

- **A publish is anchored or continues a chain that verifies** (item 41). A set the chain has
  replaced could forge a first publish naming itself and a successor naming any set, and a reader
  new to the quorum accepted the successor.
- **A cached anchor is its handle's quorum's, set once, and moved only along its chain** (item 46).
  The contacts cache was keyed by `published_handle` alone and overwritten by any publish, so any
  quorum could seed any handle and §9.4 would accept its recovery.
- **A derived path is checked in the frame of the namespace it lands in** (item 45). A grant on
  `system/identity` `create_quorum` created quorums that QUORUM's own grants could not see.
- **QUORUM and IDENTITY emit only their code tables and core's rows** (item 47), gated per crate.

### Changed — signature companion DRAFT 13, core C DRAFT 10 and D DRAFT 3: a publish names keys, a keeper selects from what the write binds, and a core retention ends

**Breaking: yes.** On the wire: an initial `quorum:publish` whose `signers` and `threshold` do not
match the resolved current set, compared as a set, answers `400 invalid_request` (it was bound);
QUORUM's undefined `400` codes `invalid_threshold`, `signer_set_failed`, `encode_failed` and
`store_failed` are now `invalid_request`, the status's default; no reader resolves a
`quorum-publish`'s `signers` again; `quorum:update` and `quorum:publish` bind their event at
`system/quorum/{q}/event/{hash}` whatever the resource names (a resource naming the quorum's path
replaced the quorum entity), and a caller whose capability does not cover that path is refused
`403 capability_denied`; a `tree:merge` with neither prefix binds its relative paths in this
peer's namespace (it answered `400 invalid_path`); after `register` or `configure` at a caller's
request, `system/signature:keep` of a link of the presented chain is accepted while the grant or
entry is bound and refused `404 target_not_held` after `unregister`, removal or replacement. In
the crate surface (unreleased since the previous entry): `PreBindHook::before_bind`,
`LocationIndex::set_with_context_carrying`, `entity_quorum::helpers::entitled_signers_arriving` and
`entity_identity::sync_keeper::identity_entitled_signers_arriving` take the write's bind set.
Additive: `Retentions::move_bound`, `HandlersHandler::with_retentions`,
`CapabilityHandler::with_retentions`.

- **A keeper selects from what the write binds, never what it only carries** (item 42). `tree:merge`
  computes its bind set before binding. The sync keeper read the content store, which holds
  everything a merge carries, so a caller could choose whose signatures were kept.
- **A publish names keys** (item 41): the initial publish matches the resolved set; a superseding
  publish, and a revocation of one, is judged K-of-N over its predecessor's `signers` as written; a
  first publish is judged by the current set. IDENTITY's §9.4 anchor already checked the cached
  publish as written.
- **A core retention ends when its authority is no longer bound** (C DRAFT 10 item 3c): `register`
  and `configure` persisted the caller's chain and retained none of it. Both now hold it under a
  generation per grant or entry, released at `unregister`, removal or replacement, per target;
  §6.9a.1's canonicalization moves it with the entry.
- **`put` checks the path, then admission, then the precondition** (D DRAFT 3): unchanged here,
  now pinned in-process for a tampered entity at a path the caller may not write.
- QUORUM declares a serve bound (`max_scope`), so a caller-serving path check can admit anything.

### Changed — signature companion DRAFT 12: a quorum's own revocation is final, `configure` ignores an unverified controller, and a forked chain is named on the wire

**Breaking: yes.** On the wire: `quorum:verify` now always carries `signed_by` (§6.4 requires it;
it was never emitted) and, on a forked chain, `reason: "quorum_chain_forked"`; an initial
`quorum:publish` on a forked chain answers `409 quorum_chain_forked` (it bound the publish);
`identity:configure` no longer answers `403 controller_invalid` — an unsigned controller cert is
ignored; a synced statement's carried signatures are now kept. The
`system/quorum/verify-result` type descriptor gains `reason?`. Additive:
`entity_quorum::helpers::constituents_signed`, `entity_identity::validation::identity_controller_counts`.

- **A quorum's revocation of its own event is final** (item 33): neither a revocation of it nor a
  successor of it counts, and no verifier runs for one. The walk already counted it by its own
  fields; ATTESTATION's generic liveness did not, and could answer a revoked update live again.
- **`configure` enumerates verified controllers** (item 36): one predicate, shared with §3.6's
  controller walk. Phase 3 is removed.
- **A fork's answer** (item 38): a read on `quorum:verify`, a `409` on the write that needs the set.
- **Entitlement before verification** in IDENTITY's authority-revocation step (item 29).
- **A synced statement's signatures are kept before it binds** (item 34, item 22): `tree:merge`
  binds carrying what the sync carried (the request's `included` and the source envelope's), and
  QUORUM and IDENTITY keep the entitled signers' signatures from it first — for a quorum, the
  **resolved** set. A synced identity cert or quorum update now verifies at the receiving side
  with nothing carried; before, nothing kept its signatures at all. Additive:
  `entity_store::{PreBindHook, PreBindRelease}`, `LocationIndex::set_with_context_carrying`
  (defaulted), `NotifyingLocationIndex::register_pre_bind_hook`,
  `entity_quorum::helpers::entitled_signers_arriving`, `entity_identity::sync_keeper`.
- Not built: §6.3's *signers match the current set* on an initial publish
  (`docs/SPEC-AMBIGUITIES.md` A-R33-1).

### Changed — signature companion DRAFTs 9, 10 and 11: a quorum's statement verifies as the quorum's, its signer set is a walk over verified links, and a statement that is live is not thereby valid

**Breaking: yes.** On the wire: an unsigned `quorum-update` no longer changes a quorum's signer
set; `quorum:verify` on a forked update chain answers `200 {valid: false}`; `identity:configure`
with no live controller answers `200` with no capabilities (was `404 no_live_controller`, a code
no specification defines); an identity cert or role-recognition cert that does not verify no
longer counts. In the crate surface: `QuorumError::ChainForked` is added (our error enums are
matched exhaustively); `current_signer_set` no longer returns `ResolverDepthExceeded` or
`ResolverCycle`, because a failing member now voids only its own slot. Additive:
`entity_attestation::{AttestingVerifierRegistry, verify_attestation_signature_as_of}`,
`AttestationIndex::attesting_verifiers`, `entity_quorum::{register_attesting_verifier,
verify_as_quorum, bound}`.

- **A statement is verified as its party's, by the party's kind** (item 26): single-signature for
  a peer, and for a quorum through the one verifier QUORUM registers into ATTESTATION. A reader
  that passes nothing now counts a quorum's K-of-N revocation; role recognition did not.
- **The signer set is a fresh walk forward from the quorum entity** (items 27, 30): an update
  counts only if it verifies over its predecessor's set and its predecessor counts. The walk is
  over branches, so a chain of three updates answers its head, and a retired set that revokes
  the update which installed it cannot roll the chain back. Nothing is cached.
- **A statement about a quorum's own update is judged by that update's set** (item 29), the
  entitled party is checked before any verifier runs, the resolution bound spans every hop, and
  a member whose resolution fails contributes no signer.
- **A fork determines no set** (item 31): two verified branches → no statement verifies as the
  quorum.
- **Strict Ed448, exactly** (C DRAFT 9 item 7). Verification computes the cofactorless equation
  `[S]B = R + [k]A` with the four refusals, and no longer refuses a mixed-order public key whose
  equation holds. All 25 of the public `ed448-strict` vectors now get their verdict; two were
  refused before.
- **Live is not valid.** An identity-resolved member's controller cert, and both certs role
  recognition reads, now count only if they verify. One unsigned cert could previously make any
  key a member's controller, or recognize a connecting peer under `identity_required`.

### Changed — signature companion DRAFT 9's retention rules: a retention ends when its authority is no longer bound, and a statement is kept before it is reachable

**Breaking: no.** Additive: `entity_store::{bound_effect, BoundRetention, RetentionEndHook,
AuthorityReader}`, `Retentions::{begin_bound, register_authority, authority_of, has_bound_at,
release_bound_except, release_bound_at, settle_bound}`, and
`entity_subscription::engine::delivery_authority`. On the wire: `system/signature:keep` of a
target held only by a stored authority now answers `404 target_not_held` once that authority's
binding is removed by any write, or replaced by one whose chain no longer holds the target.

- **A retention ends at its authority's binding, not only at its own operation.** A COMPUTE
  installation, a SUBSCRIPTION and a CONTINUATION retain their chain under one generation per
  bound authority. A plain `tree:put` removal ends it, a replacement ends the replaced
  authority's (after the replacing write commits — a write that fails releases nothing), and a
  rebinding that changes only state (a frozen subgraph, a decremented `remaining_executions`, a
  renewal under the same token) releases nothing. A target two authorities retain stays held
  until both end. A SUBSCRIPTION renewal replaces its binding instead of removing it first.
- **Retain, keep, bind.** Every keeper of a statement this peer authors or holds now keeps its
  signature before the binding that makes the statement reachable: attestation create,
  the peer-to-controller capability, role-derived capabilities, handler grants (peer, SDK and
  handler-ops), the registry holder's cache and the CLI's peer-issued binding, and the chains of
  COMPUTE, SUBSCRIPTION and CONTINUATION. The published root already did.

### Changed — post-`0.8.3.30` C DRAFT 8 + companion DRAFT 8 + D DRAFT 1: a signature means what its math says, `keep` is the one way to store one, and a removal of nothing is `404`

**Breaking: yes.** On the wire: `system/signature` loses `algorithm` (a received one is
ignored; its published type descriptor changes), `400 signature_path_conflict` is no longer
emitted, a `tree:put` removal of an unbound path with the zero `expected_hash` answers
`404 not_found` (was `200 {removed: false}`), and an internal sub-dispatch at an `entity://`
authority that is not a peer_id answers `400 invalid_path`. In the crate surface:
`SignatureData::algorithm`, `bind_verified_signature`, `occupant_verifies_at_slot`,
`BindOutcome` and `CODE_SIGNATURE_PATH_CONFLICT` are removed; `verify_binding_signature` takes
the issuer's peer_id; `ingest_envelope_signatures` takes the peer's retentions;
`EntityUri::extract_peer` returns `NO_PEER` for a uri `dispatch_path` refuses. Additive: the
`system/signature` handler with `keep`, its two types, `entity_store::Retentions`, and the
`entity_handler` read-recipe and `keep_*` functions.

- **Strict Ed25519, exactly** (C item 7). Our verifier accepted four of keystone's eleven strict
  vectors that must be refused — a small-order `R`, a small-order `A`, the identity point as both
  with `S = 0`, and a non-canonical `A`. All eleven now get their verdict.
- **No write rule and no permanence at a pointer** (C items 1, 6); **carrying persists nothing**
  (C item 3): neither a `tree:put` nor an inbound EXECUTE stores a carried signature.
- **The read recipe** (C item 2): `included` is located by `target` and `signer`, and at a pointer
  no field is compared — applied at multisig, attestation, quorum, relay, substitute, the handler
  grant and the registry. Attestation and quorum lose their Ed25519-only verify.
- **`system/signature:keep`** (C item 3c), with its ordered refusals and *held* as a binding or a
  declared retention; **every** writer of a pointer goes through it (companion item 6) — seven did
  not.
- **Stored authority keeps its chain** (companion item 20): continuation, compute and subscription
  retain their chains and release them at `abandon`/last execution, uninstall, and
  `unsubscribe`/termination.
- **Liveness counts only verified statements, and the chain walk is existential** (companion items
  15–18), IDENTITY passing its own `admissible`; `attestation:create` keeps its entitled signer's
  signature only (item 23).
- **REGISTRY**: the ownership proof is read from `included` only (item 11);
  `verify_binding_signature` verified a binding under whatever key its signature named, so a
  binding signed by **anyone** verified; the resolver's cache bound a remote signature at the
  registry's pointer before verifying it.
- **D**: `extract_peer` is the first segment of `dispatch_path`'s result; a removal answers for the
  binding it names, with the path check first (see `A-R31-1`).

### Fixed — DRAFT 3's F167 at **two** sites, and F160's third spelling at the reentry grant

**Breaking: no.** No wire shape, no published artifact, no `code`/`status` pair moved. One
function is added to `entity-handler`'s surface (`occupant_verifies_at_slot`), which is additive.

**post-`0.8.3.29` DRAFT 3 F167 — *"a verified binding is never displaced"*, which this tree
stated twice and got wrong in both.** Both sites judged the signature already in a slot by
comparing its `signer` hash to the **carried** signature's. A slot is keyed on a **peer-id**, and
a peer-id is derived from a key, so the same key under a second `system/peer` — one extra data
member — is a different signer hash that derives the same peer-id and lands on the same slot. The
verified occupant then failed an equality it was never the subject of:

- **`bind_verified_signature`** reported `Reclaimed` and displaced it (every bind site, so
  `tree:put` reaches it too);
- **`core/tree`'s D-17 arm 4** did not refuse, so a `tree:put` **naming** that slot answered
  **`200`** where DRAFT 3 item 2a requires `400 signature_path_conflict`, slot unchanged.

Both now call one predicate, `entity_handler::occupant_verifies_at_slot`: the occupant covers
this slot's target, its **own** signer resolves to a `system/peer` whose canonical peer-id keys
this slot, and it verifies under that entity's key. **Measured:** go's wire row
`security.signature_ingestion_skips_a_held_slot` failed here in passes 1, 1b and 6 before the
second fix and passes after it. ⚠ `entity-core-go` read this source for item 2a and reported it
**conforming** — the arm existed; it answered the wrong question on the one input the new row
builds.

**post-`0.8.3.29` DRAFT 1 F160, third spelling — the §6.5 reentry grant's capability was chosen
by TYPE out of `included`** (`accept_reentry_grant`), a first match in content-hash order over a
map that is outside anything the author signed, while the frame's root has named the cap all
along. A planted token sorting first was chosen, failed the granter leg, and took the honest
grant down with it; the minting side had the same choice spelled *exactly one or refuse*. Both
now ask `reentry_grant_cap`, which reads the hash the root names and refuses a root that names
none. Reported by `entity-core-go`, who found the class in its own tree and swept all three.

**Gates.** `signature_lookup_sites.rs`'s F160 detectors are widened past *identity* needles to
any authority-bearing entity (a capability token is the shape that walked through them), with
their scope decision and a positive control written down; `signature_bind_sites.rs` gains
`a_signer_hash_equality_is_named_and_says_which_question_it_asks`, which names every production
signer-hash comparison and what question it asks. `core/tree`'s D-17 row 6 drives the relabel,
and row 5's comment — which argued the input was unconstructible — is corrected rather than
deleted.

### Fixed — §4.0 `Close`, DRAFT 2's D-17 and §4.7, `EXTENSION-RELAY` 1.8's gated hop, and `system/transport.channel`

**Breaking: yes, two items**, both on `core/peer`'s Rust surface and neither on the wire:

- **`PeerError` gains `NotAdmitted` and `ConnectionBroken`.** The enum is not
  `#[non_exhaustive]` and is matched exhaustively downstream. The variants exist because §4.0
  *What a caller learns* is **two facts with two remedies** — *not admitted* licenses a plain
  resend under a new `request_id`, *outcome unknown* does not — and one string for both forces
  every caller to pick the pessimistic path always or the optimistic one always.
- **`TcpProfileData` and `HttpProfileData` gain a public `channel` field**, so a struct literal
  over either needs the new member. `system/transport.channel` is a field §3.13 declares and we
  did not carry.

`ForwardOutcome` gains `Refused` (`entity-relay`); `RelayForwarder`'s `ForwardCtx` gains
`handler_grant`. `RemoteEndpoint` gains a defaulted `channel()`. No published artifact moved and
no `code`/`status` pair changed except where a ruling moved it (below).

**`ENTITY-CORE-PROTOCOL` §4.0 *Close*, steps 1 and 3.** A peer that intends to close now stops
admitting: `Peer::begin_close()` arms it, and a later EXECUTE is refused **`503
session_closing`**, placed where §5.2's order puts it — after *session not established* and
**above member types**, so a mistyped member is `400 invalid_request` on an open session and
`503` on a closing one. And a caller now learns which of §4.0's two facts it has: a received
`CLOSE` over a **secure** binding means its outstanding request was **not admitted**; a
truncation, or a `CLOSE` over a binding that is not secure — where anyone on the path can write
one — leaves the outcome **unknown**. Previously both were one observable, because the session
reader reports a received `CLOSE` and a truncated transport as the same end-of-stream, so every
clean close reported the weaker fact.

**DRAFT 2 D-17 (F166) — a write at a signature slot that cannot bind there.** Every refusal at
`/{p}/system/signature/{hex(t)}` is now **`400 signature_path_conflict`** and binds nothing,
where it was `403 permission_denied`; §3.3 reserves that code for the executing handler's own
grant, and nothing about the handler's grant fails here. **This supersedes an earlier ruling that
this implementation cited by name.** A fourth refusal arm is new and closes a real hole: the
signature's `target` is now compared with the target the slot's path names, so a verifying
signature over another entity can no longer bind at this one's slot — it verified, so no
verification-shaped check could see it.

**DRAFT 2 F160 items 3 and 6 — §4.7's identity and signature checks are one condition on one
candidate.** A responder's first frame carrying more than one `system/peer` is no longer refused:
§4.4 requires exactly one **session-proof**, which is still enforced, and says nothing of the
kind about `system/peer`. Any candidate satisfying identity, key type and signature passes, and
the session records **that** candidate rather than re-deriving one.

**`EXTENSION-RELAY` 1.8 §3.1.1 — the intermediate and terminal hops go through the §1.4 PD-2
gate.** The relay's forward reached the wire by a path the gate did not cover, so the relay's own
grant bounded it on no dimension. It now connects, then gates — the credential that relaxes
Dimension 4 is the one the next hop delivers on connect — then sends. A hop the next relay
refuses is answered **`403 capability_denied`** with the hop's own code, and **nothing is
stored**: a refused hop is not an unreachable one, so §6.2.1's fallback does not fire. Previously
a next hop's `403` reached the caller as `200 forwarded`. `system/relay` now declares the own
grant the gate reads, with no `peers` — Dimension 4 is relaxed per hop.

**§4.0a / §3.13 — a published profile's `channel` is the binding the dial speaks.** `channel` was
never read, so a profile naming `plain` was dialed over `ecs`. An unregistered name, or one on an
address whose scheme cannot carry a binding, is refused rather than dialed over the floor.
Relatedly, **every request authored over a binding that is not secure now carries `expires_at`**
(§4.2a), and one over a secure binding still carries none.

**Cross-impl evidence.** `entity-core-go`'s `scripts/validate-complete.sh rust`, at the oracle
cut carrying `EXTENSION-RELAY` 1.8 and post-`0.8.3.29` DRAFT 2: **10 of eleven passes ran and
exited 0**; pass 1 `1798 · 1779 P · 19 W · 0 F · 0 S` (pass 5, `serving_cap_scope`, did not run).
The 19 warnings are unchanged from the prior measurement of this tree and none is new. The five
rows these changes answer —
`security.signature_path_conflict_refuses_and_binds_nowhere`,
`relay.relay_hop_forwards_under_the_grant_the_next_relay_delivered`,
`relay.relay_hop_refused_by_the_next_relay_is_403_not_fallback`,
`liveness.session_hello_decoy_identity_initiator_completes` and
`liveness.liveness_plain_dial_carries_expires_at` — all pass.

### Added — `tls13` and `plain`: this peer now serves all three §4.0a channel bindings

**Breaking: no.** No `pub` item changed signature, no variant was added or renamed, no published
artifact moved. `entity-peer`'s `tls13` feature is new and **on by default**; the wasm lane
excludes it, as it excludes `websocket`.

Implements `entity-core-protocol` `specs/channels/ENTITY-CHANNEL-TLS13.md` 1.1 and
`ENTITY-CHANNEL-PLAIN.md` 1.1, registered at `ENTITY-CORE-PROTOCOL` §4.0a. Until this cut this
implementation served `ecs` alone — conformant (`ecs` is the floor, `tls13` is optional and
`plain` is a MAY) and unmeasured: a sibling's `plain` and `tls13` passes reported **NOT RUN**
against it.

**What an operator sees.** `ecs`, the floor, is always served. `--accept-tls13` (**default
true**) answers a TLS 1.3 `ClientHello`; `--accept-plain` (**default false**) answers a `plain`
opening, and setting it is the operator's consent under `ENTITY-CHANNEL-PLAIN.md` §4 rule 3 — a
peer that has not set it closes a `plain` opening with no byte. One listener serves all three:
the binding is read off the first three bytes of the opening. A dial names its binding
(`plain://host:port`, `tls13://host:port`, absent meaning `ecs`) and **never falls back**.

- **`tls13`** — TLS 1.3 with `X25519MLKEM768` and no classical-only group offered, ALPN
  `entity-core/1` required at both ends, no PSK offered or accepted (so no resumption and no
  0-RTT), a self-signed certificate that is **never read for identity**, and the binding value
  taken from the RFC 9266 exporter (label `EXPORTER-Channel-Binding`, empty context, 32 bytes).
  All four constraints are read off the **completed** handshake, not assumed from configuration.
- **`plain`** — the session with no channel protection: C-0 and C-5 only. Identity,
  declarations, authority and every response remain signed, and an authored request served over
  it requires `expires_at` (§4.2a), which follows from the binding being recorded as not secure.

**Cross-impl evidence**, `entity-core-go`'s `validate-peer` driven once per binding against one
peer, A/B against this round's parent on a second port, all bare peers:

| binding | `session_layer` | all categories |
|---|---|---|
| parent, `ecs` | 79 · 79 P · **0 F** | 1723 · 1636 P · 27 W · **23 F** · 37 S |
| this cut, `ecs` | 79 · 79 P · **0 F** | 1723 · 1636 P · 27 W · **23 F** · 37 S |
| this cut, `plain` | 74 · 74 P · **0 F** | 1718 · 1631 P · 27 W · **23 F** · 37 S |
| this cut, `tls13` | 76 · 76 P · **0 F** | 1720 · 1633 P · 27 W · **23 F** · 37 S |

⭐ **The failing set is byte-identical across all three bindings and identical to the parent's**
— 23 `revision`/`history`/`context` checks, none channel-related, all **posture** on a peer with
no operator policy. That identity is the claim worth making: the channel contract holds only when
the same layer A and S checks pass over more than one binding, since one binding cannot show that
nothing above it depends on its details. Totals differ only by the binding-specific
`session_layer` rows each run declares (5 and 3). `plain_refused_unless_enabled` passes against a
peer started without the switch. The full harness was **not** run: it binds fixed ports host-wide.

**The published vectors are driven**, vendored to `test-vectors/v1/` at the digests the spec
names: `plain-binding-vectors.json` (sha256 `7dc8943c…e1dea1e`) and `tls13-exporter-vectors.json`
(sha256 `7a548dc1…6efa5`). `plain`'s binding value matches both cases. For `tls13`, the
`X25519MLKEM768` key shares and the 64-byte shared secret are reproduced from the vector's fixed
draws — the group is composed here from `ml-kem` and `x25519-dalek` through `rustls`'s public
`SupportedKxGroup` seam rather than by adding a second crypto backend, so these are the only
checks that can see its layout — and the exporter's `Hash("")` Derive-Secret convention is
recomputed from the vector's exporter secret and distinguished from the published wrong answer.

### Fixed — a frame is written in one call, so it is one transport message

**Breaking: no.** Receive behaviour is unchanged: a frame spanning transport messages is still
legal and still reassembled.

`entity_wire::write_frame` wrote §1.6's four-byte length prefix and the payload as two separate
writes. Above a §4.0 session each write becomes one transport message, so **every frame crossed
as two messages, the first carrying nothing but the length** — including the responder's first
frame, whose `hello` therefore arrived in the second message. This is permitted by §4.0 (*"a
`DATA` body is bytes of the §1.6 frame stream"*), which is why no test here and no check over
`ecs` or `tls13` could observe it; `entity-core-go`'s `plain_hello_is_first_frame_in_the_clear`
asserts the first message carries the hello and is the instrument that found it. The fix also
halves the transport-message count for every frame on every binding.

### Changed — post-`0.8.3.29` DRAFT 1: the scheme is not a segment, §1.4's path rules get one site, and two F160 picks sat one step above a verify

**Breaking: no.** No `pub` item changed signature, no variant was added or renamed, no published
artifact moved. Three behaviours change, each toward the ruling and each a refusal the cohort
already gives.

Builds `entity-core-protocol`
`PROPOSAL-POST-0.8.3.29-A-SIGNATURE-CHECK-ACCEPTS-ANY-CANDIDATE-THAT-VERIFIES-AND-A-SCHEME-IS-NOT-A-SEGMENT`
DRAFT 1 — D-15, D-16, F163, F164 and F165 — relayed by `entity-core-go` as R-19-1 and R-19-2.

**Cross-impl evidence**, `entity-core-go`'s `validate-peer` carrying the four `session_post29_*`
rows, A/B against this round's parent on a second port, **both bare peers with no operator
policy**:

| | `session_layer` | all categories |
|---|---|---|
| parent | 79 · 73 P · **6 F** | 1178 · **164 F** |
| **this cut** | 79 · 77 P · **2 F** | 1178 · **160 F** |

**Four failures closed, 0 new** — `session_post29_d15_scheme_is_not_a_segment`,
`session_post29_d16_control_characters`, `session_amend_d14_exclude_admitted` and
`session_amend_f128_resource_admission_first`. ⚠ The two `session_layer` rows still red are red
at the parent too and are **posture**: a bare peer's session grant covers neither the operation
`session_fold_once_after_operation_existence` needs nor the root `d10` needs, and go measured
both green at this same parent under `peer-manager --debug`. The full harness
(`validate-complete.sh`) was **not** run — it binds fixed ports host-wide and go runs it against
this tip on receipt.

**D-15 — the scheme is not a segment.** §1.4's `normalize` lands as
`EntityUri::normalize` (total; the identity off `entity://`) and becomes `canonicalize`'s first
step, replacing an arm that resolved the URI only when its authority was non-empty. §6.5
admission now tests §1.4's rules on the **normalized** entry, so `entity:///x` is `400
invalid_path` where it was `403 capability_denied` — the one D-15 input this tree got wrong.

**D-16 — control characters, in one predicate, at every site.** `entity_entity::path_rules_hold`
is §1.4's rules' only implementation (F163); `validate_absolute_path` calls it first and §6.5
admission calls it on each normalized entry, **above scope**, so `a\x01b` is one answer at every
scope instead of `400`/`403`/`404` by grant. ⛔ **And the set is C0 and DEL, not
`char::is_control`** — three sites here used Rust's Unicode `Cc` category, which takes C1, and so
refused `a\u{85}b`, a path go and py bind. That is the replication break D-16's one-set argument
exists to prevent, pointing the other way; every row we had asserted a refusal, so none saw it.

**F160 — two picks one step above a verify, found by asking go's question of this tree.**
`connection::presented_credential_relaxes_peers` chose the **first** `system/peer` in the chain
bundle deriving to the target and verified the chain under that hash; a second identity with the
same key and one extra data member derives the same `peer_id` under a different content hash, and
the bundle is a `BTreeMap` with the wire's `included` merged in, so a ground decoy denied a
correctly-minted target-issued credential **deterministically**. Every candidate is now tried.
`remote.rs` likewise read the remote's identity hash and public key off the first `system/peer`
in the frame rather than the one §4.7 verified. Our existing F159 sweep could not see either:
the selection was not of a signature.

**A grant set that is null, absent or empty authorizes nothing** (§3.3; arch R-18-2).
`CapabilityToken::from_entity` answered `CapabilityError::Invalid` → **`400
"verification_failed"`**, a code §3.3 names only as a catch-all that MUST NOT reach an
authorization path. It is now `403 capability_denied` through the ordinary no-grant-matched
fallthrough; a `grants` that is not a list at all is still malformed. This one input blocked the
**control** leg of four of go's rows, so it presented as four defects.

**Gates.** `fold_refusal_order.rs` rows 12–15 (wire; every refused input paired with the
admitted one just outside it, per F165) · `entity-tree`'s
`a_tree_write_refuses_c0_and_del_and_binds_c1_and_space` ·
`grants_list_is_not_a_decode_error.rs` · `signature_lookup_sites.rs` gains an identity-selection
scan with an empty allowlist. Each was mutation-verified: the mutation text asserted present, the
expected rows red with the expected `(status, code)` pair, then restored.

### Changed — `ENTITY-CORE-PROTOCOL` `0.8.3.29` is built whole: the switch is thrown, the boundary is cause-major, and member types exists

**Breaking: yes.** A wire break with `0.8.3.26`, as the fold states, plus three refusal-pair
changes and two Rust-API breaks named below.

`0.8.3.29` is `0.8.3.27`'s fold, `0.8.3.28`'s re-read and the amendment's DRAFTs 2–4. All twelve
items of its §1, its §2 (F159, built the round before) and keystone's G-K30-2.

**Cross-impl evidence**, `entity-core-go`'s `validate-peer` against a live peer, A/B against this
round's parent on a second port, both with operator grants provisioned:

| | total | P | W | F | S |
|---|---|---|---|---|---|
| parent | 1723 | 1618 | 28 | 40 | 37 |
| **this cut** | 1723 | **1636** | **27** | **23** | 37 |

**17 failures closed, 0 new, 1 WARN closed.** The 23 remaining fail at **both** cuts and are all
`EXTENSION-HISTORY` rows plus `w6_caller_cap_absent` — a surface this round did not touch.
`session_layer` is **75 P / 0 F** (58 P / 17 F at the parent). ⚠ On a peer with no operator
policy it reads 75 P / 5 F, and four of the five say *"the control failed, so the row is not
driven"*; both numbers are real and the difference is policy, not conformance.

**The switch (§3.3, §3.8, §4.6, §3a).** Every response is signed and names the envelope it
answers; a session proof signs `channel` and `declarations`. On **every** binding — the
transitional arms are **deleted, not defaulted**: `verify_response` loses its `require_signed`
parameter and `session_proof::verify` its two `is_secure` guards, because a parameter with a safe
default is one a future call site can still pass. A peer at `0.8.3.26` no longer interoperates.

**Member types (§5.2's first step; §4.7 step 1a) did not exist here.** `execute.data`'s members
were typed only as a side effect of field decoding, whose misses are silent and are not refusals:
a wrongly-typed `uri` read as *absent*, a wrongly-typed `resource` read as *no resource at all*,
and `targets: []`, `request_id: ""` and a `params` whose hash does not bind were all **admitted**.
Now judged through every type the declaration names, with presence and the two stated minimums —
and judging **only** §3.2's members, so an extension's member is never a core `400` (D-9).

**The receive boundary is cause-major (§4.11, D-4/D-12).** Each cause runs over every entity and
hash before the next. It was *entry*-major — one pass per `included` entry — so for a frame whose
entry A fails the entity test and entry B is mis-keyed, **the sender chose the code** by choosing
the entries. Within the format cause a malformed hash now wins over an unsupported one, in two
sub-passes. The root's `content_hash` binding moves from `verify_request` (i.e. after member
types) to the boundary, where §6.5 puts it — so a frame failing both now answers `400
hash_mismatch` rather than `400 invalid_request`.

**The order (§5.2 = §6.5's chain).** Resource admission (`400 invalid_path`) now precedes handler
resolution (`404`), which precedes scope (`403`). The `handlers`-dimension check ran **above**
`resolve_handler`, so a path with no handler that the caller's scope also did not cover answered
`403 capability_denied` where the fold says `404`. And `once` moves below operation-existence: a
`once: true` request on an unimplemented operation answered `501 once_unsupported` where the fold
says `501 unsupported_operation` — the same status, the wrong code.

**F157 — resource admission covers `exclude`, and nothing beyond three causes.** `exclude` was
**not admitted at all**, which compounds with F156: an unmatchable exclude covers no target, so
the request ran **wider than it asked to**. And admission over-refused in the other direction, by
running `validate_absolute_path` on non-pattern targets — whose peer-id test the ruling says is
not an admission rule, *because an entry may be a pattern*.

**F156** — an unmatchable caller exclude narrows the effective set to empty, before any target is
tested. Reachable only in-process, because admission now refuses the input from the wire.

**Connect operations (§4.7 step 4; D-6/D-7/D-13).** A connect EXECUTE carrying `author`,
`capability`, `audience`, `expires_at` or `once: true` is `400 invalid_request`, after step 2's
`501` and step 3's `409`. **And the sender half was ours too:** the keepalive was always bare, but
`Peer::execute` → `send_execute` authored anything it was given, connect path included — so our
own `ping` through the general path drew `400` from our own peer the moment the receiving half
landed. Fixed at `send_execute`, the one outbound authoring path.

**D-10** — a `get` with no `resource` is checked on its prefix, **the root**. Ours checked
`/{peer}/system/tree`, the handler's own pattern, so the omission was answered *differently* from
`targets: [""]` — which §6.3 forbids in terms.

**D-8** — a refusal that read no `request_id` carries `""`, never a minted `"unknown"`.

**keystone G-K30-2** — a present `authenticate.grant` is the bare record `{token}` or `400
invalid_request`. It was read **as absent**, which is go's own measured defect: an envelope-form
grant established the session. The all-zero token is refused with it (G-I-3).

**The handler grant's one declared absence** is narrowed to a compiled handler whose grant scope
is empty; a bound grant that fails a check is `403 permission_denied` for every handler.

#### Three codes, and one of them was defined in no specification

- ⛔ **`invalid_resource_path` has no home in any spec** — grepped across
  `entity-core-protocol/specs/` and `entity-system-architecture/`. It was the §6.5
  resource-admission refusal here; §6.5 says that step is `400 invalid_path`, which is what it
  emits now. **Third undefined code found in this tree in two days**, after `peer_revoked` and
  `missing_signature`. Routed.
- `WireError::RootHashMismatch` is a **new variant** on an enum matched exhaustively downstream —
  breaking, and taken deliberately rather than folded into `IncludedKeyMismatch`, which carries
  the same code and a different fact.
- The §6.5 admission pair changes from `(400, invalid_resource_path)` to `(400, invalid_path)`,
  and the two order moves change which of `(400 invalid_path | 404 handler_not_found | 403
  capability_denied)` a request failing several of them receives.

#### Three defects only the outside instrument could see

Found by `validate-peer` after the twelve items were green here:

- **Member types never ran on the pre-establishment `authenticate` (D-1).** The step was wired
  into the post-`Established` dispatcher, so the one frame every session begins with was never
  typed: a mistyped `audience` **established the session**. ⚠ No row we can write would have
  caught it — our order harness drives an established session, which is what a harness holding a
  connection can do.
- **A response was ANSWERED.** Every §4.11 refusal site emitted a coded frame without asking what
  the frame's root was, so a response-typed frame that failed the boundary drew an
  EXECUTE_RESPONSE **back at its sender** — an amplifier, a loop between two peers, and forgeable
  from either peer's address by a third party with no authority at all. Discarded and counted now
  (`PeerShared::discarded_response_frames`).
- **The session-proof type descriptor still published K-1/K-2 as optional**, one commit after the
  wire was made to refuse their absence. go's descriptors are reflected from its wire structs and
  ours are hand-written, so only its `type_system_*_match` sees the drift — as a **WARN**, while
  every category reads green.

#### One divergence from `entity-core-go`, routed rather than resolved

`entity://{peer}/x` is a legitimate resource target (arch's ruling 24; `canonicalize` resolves
it; a `deliver_token`'s `resources` scope is written that way), and the `//` in its scheme is not
an empty segment. go's admission is a bare `strings.Contains(p, "//")`, so go refuses that form
`400 invalid_path`. We strip the scheme first. One input, two answers. Measured, not foreseen:
written without the strip, admission refused this seat's own cross-peer reactive push.

#### Owed, and named rather than quietly skipped

§4.0's `Close` rules are **unbuilt**: `503 session_closing` is referenced in three comments and
emitted nowhere, and *"after sending `CLOSE`, a peer still delivers responses to its own
requests"* (§4.0 *Close* (2)) has no code path. Found reading `0.8.3.27`'s *"also changed at this
revision"* list against the tree, which is what go asked for. Not in §1's twelve, not built here.

Gates: `core/peer/tests/fold_refusal_order.rs` (12 wire rows, every one driving an input that
fails two steps), `core/protocol/src/member_types.rs` (7 unit rows with controls), three
cause-order rows in `closed_wire_wrapper.rs`, `d10_an_absent_resource_answers_what_the_empty_target_answers`,
`a_present_authenticate_grant_is_a_bare_record_or_400`,
`an_unmatchable_caller_exclude_narrows_the_effective_set_to_empty`,
`resource_admission_is_three_causes_over_both_members`. **Each was driven red by its own
mutation**, and the mutations are named in the commits.

### Fixed — a signature that does not verify no longer hides one that does (F159), and four error variants go with it

**Breaking: yes**, in the public API. **On the wire it only removes refusals**, plus one code
change named below.

**Security.** `ENTITY-CORE-PROTOCOL` `0.8.3.29` §5.2 `signature_verifies`: *"true when **any**
signature in `included` with this target **and** this signer verifies."* Every signature lookup
in this tree returned a **single** candidate which the caller then verified alone, so anyone who
can add to `included` — any party on the path over a binding that is not secure, the carrier of a
carried request — planted a signature over an already-signed target and had the honest request,
chain link, constituent or handshake **refused**. Nothing is accepted that was refused before:
the only answer that changes is the attack's.

- **It was live at nine sites, where the ruling names four.** The four: the request's own
  signature, the single-sig chain link, the multi-sig constituent, the writer check. The five
  found by sweeping the *locator* rather than the list: **§4.6 step 2's session proof** (an honest
  `authenticate` answered `401`, before any session exists — the cheapest place the attack runs,
  and the only one not behind an established session), **grant acceptance** (a correctly issued
  reciprocal grant rejected, silently: the handshake completes carrying no authority), **the
  `deliver_to` bundle** (the wrong signature *carried*, so the delivery dispatch refused an
  authorized `deliver_to`), and **both extension helpers** — `EXTENSION-ATTESTATION` §4.2 and
  `EXTENSION-QUORUM` §4.1, which read the envelope's `included` **before** the §3.5 tree slot and
  so are attacker-writable at this seat.
- **It was deterministic here, not intermittent.** `Envelope::included` is a `BTreeMap<Hash, _>`
  iterated in content-hash order, so a decoy whose own hash sorts below the genuine signature wins
  **every** time. The same input is a coin flip in an implementation with randomised map order.
- **The fix is a return type, not a comparison.** `entity_entity::signatures_by_signer` and
  `signatures_for_target` return `Vec`; `entity_handler::any_signature_verifies` is the one
  predicate every named-signer check uses. **Removed from the public API:**
  `entity_entity::find_signature_for_target`, `find_signature_by_signer`,
  `Envelope::find_signature_for`, `entity_protocol::RevocationView::signature_for` (uncalled since
  revision 14 moved the multi-granter count into §5.5 M4) and `IncludedLookup::find_signature`.
- **`ProtocolError` loses four variants** — `MissingSignature`, `InvalidSignature`,
  `SignerMismatch` (the chain link's three questions became one) and `PeerRevoked`. The enum is
  not `#[non_exhaustive]` and is matched exhaustively downstream, so this is breaking.
- **One wire code changes: a chain-link signature refusal is `403 capability_denied`**, per §5.2's
  chain step. It was `403 missing_signature` or `403 invalid_signature` — **`missing_signature` is
  defined in no specification**, and §3.3 names `invalid_signature` a superseded spelling
  implementations *"should migrate"* off. `peer_revoked` is retired for the same reason: S-9
  allocated it and **revision 12 withdrew S-9**, leaving the code with no definition and the
  variant with no producer.
- **Three gates widened, and each widening found something.** `status_code_vocabulary.rs` gained a
  **sixth refusal carrier** — an error enum's own `wire_error_code` map, which is not a call site
  and so was invisible to all five argument-position carriers; it surfaced 22 live wire codes,
  seven of which join the freeze and one (`peer_revoked`) which is retired. Measured, not asserted:
  with a `missing_signature` arm planted the scan reports `NEW: ["missing_signature"]`.
  `authorization_path_codes.rs`'s completeness control compared a hand-written list's length to a
  hand-written number — it could not see a variant added to the enum, and **two were missing**
  (`PeerRevoked`, `RequestExpired`); it is now an exhaustive `match`, so the build fails until a
  new variant is listed. `signature_lookup_sites.rs` is new: it fails on a re-introduced
  `Option`-returning locator and on any reduction of a plural locator's result to one element.
- **Rows.** `f159_any_verifying_signature.rs` drives all five verifying sites with **both** decoy
  shapes (one by another signer, which defeats a by-target lookup; one naming the right signer that
  does not verify, which defeats a by-signer lookup), asserts a decoy sorts *before* the genuine
  signature so the row cannot pass vacuously, and keeps two fail-closed controls. Against a
  first-match mutant: **five of seven red, the two controls green.**
- **Two rows re-taken rather than ported.** `test_q1_phase2_references_only_wielding_*` pinned
  `missing_signature` to tell *refused at the chain walk* from *refused as a missing capability* —
  a distinction the collapsed code can no longer carry, so the instrument moved to the walk's own
  refusal sentence, and traced (not assumed) to the step each of its two inputs now reaches.
- **One pre-existing flake fixed at its cause.** `c10_minted_under_is_never_presented.rs` read the
  clock once per token, so a millisecond tick between building a root and its child made the
  child's `expires_at` outlive its parent's — a widening, so the chain failed attenuation. The row
  it broke was a **positive control**.

### Changed in ways that can break an existing caller — a response names the ENVELOPE, and a frame's wrapper is closed

**Breaking: yes**, on the wire and in the public API.

**Cross-impl evidence.** `entity-core-go`'s `validate-peer` at its carried-request DRAFT 7 cut,
run A/B against a live peer of this tree and a live peer built from the immediately preceding
commit: `session_layer` **43 P / 7 F → 50 total, 50 P / 0 W / 0 F / 0 S**. `type_system`
unchanged (448, 436 P, 12 W, 0 F — a standing list of hand-written-descriptor warnings).
⚠ **`security` and `connectivity` are NOT quoted here**: both arms ran against peers with no
operator policy provisioned, so ~34 chain/delegation/revocation rows are red for want of grants
in *both* arms. Their failure sets are byte-identical between the two arms, which is evidence of
**no regression** and is not a pass. The full-surface `validate-complete.sh` number was not taken
this round.

- **`request` on an EXECUTE_RESPONSE now names the whole ENVELOPE, not the root entity.** Its
  value is SHA-256 over the ECF array of the root's `content_hash` followed by every `included`
  key in `ENTITY-CBOR-ENCODING` §1.3 order, carried as a `system/hash` under format code `0x00`
  whatever format the root uses. **A caller that matched on the root's content hash will reject
  every response from this peer**, and vice versa. The type and optionality of the member are
  unchanged.
- **A responder now issues `request` only when it can establish that the name identifies the
  envelope** — canonical encoding, a closed wrapper, a root that is an entity, and every carried
  hash binding to what it labels. **Otherwise the member is absent, and a response with no
  `request` ends nothing**: a caller discards it and the request stays outstanding until its
  deadline. Previously a refusal named the root's recomputed hash whatever it was refused for, so
  a copy of a request with its author's signature altered earned a refusal under the original
  request's name — a party on the path could end a wait for a request that was still running.
- **Correlating a response by `request_id` alone is no longer permitted and is removed from this
  peer, in both directions** (the dialer's and the symmetric reentry direction). A `request_id` is
  bound to nothing a responder judged.
- **A frame's envelope wrapper is now closed.** The envelope map carries `root` and, only when it
  has entries, `included`; the root and each `included` value carry `type`, `data` and
  `content_hash`. Anything else — including `included` written as an empty map — is refused
  `400 invalid_request` with no `request`, and a response whose wrapper breaks the rule is
  discarded. **A sender that writes `included: {}` on every frame will have every frame refused.**
  This peer has always omitted the key when empty.
  - ⚠ **This governs the frame only.** A `system/envelope` or `core/entity` value held inside a
    `data` field is content and stays open to unknown fields, as `ENTITY-CORE-PROTOCOL` §2.10
    requires: the content hash covers those fields, where no hash covers the wrapper.
- **A `content_hash` or an `included` key under a format code this peer does not run is now
  `400 unsupported_content_hash_format`.** It was `400 invalid_request` — the right status
  reached under the wrong code, which selects the wrong remedy for the sender. The refusal is the
  same for a reserved code at any length, because a reserved code's width in §1.2's table is an
  earmark rather than a fact about the code. Bytes that do not decode as a `system/hash` — a
  truncated or non-minimal format varint, the format byte alone, a wrong-length digest for a code
  this peer does run — remain `400 invalid_request`.
- **Public API, breaking:** `entity_wire::WireError` gains `ClosedWrapper` and
  `UnsupportedContentHashFormat`, and `entity_protocol::ResponseRejection::IdOnly` is renamed
  `NoName`. Neither enum is `#[non_exhaustive]`, so downstream exhaustive matches must be
  updated. New: `entity_wire::{envelope_name, envelope_name_from_parts,
  established_envelope_name, decode_content_envelope}` and `entity_hash::Hash::sha256_over_bytes`.
- **No published artifact path moved**, so `.release-removals` is unchanged.

### Changed in ways that can break an existing caller — §4.2a: `audience`, authorship, one proof

**Breaking: yes**, on the wire and in the public API, and the wire half is the one that
matters to a counterpart.

**Cross-impl evidence.** `entity-core-go`'s `session_layer` category, driven at a live peer
of this tree with `-temporary-plaintext` **dropped** (the session is the only mode this
tree has): **28 / 28, 0 F, 0 S**, over five consecutive runs. Full surface with every
surface armed: **1787 checks — 1765 P / 21 W / 1 F / 0 S**; the single failure is
`relay.v10_put_poll_cursor_advance_live`, bisected to pre-existing against a rebuilt
pre-change image.

- **An EXECUTE carrying `author` now MUST carry `audience`, and this peer refuses one that
  does not name it** — `400 invalid_request`, at §6.5's address gate, ahead of authorship
  and ahead of the signature (§4.2a, `0.8.3.26`). **An absent `audience` is refused
  identically to a foreign one**: a request naming no receiver is valid at every peer,
  which is the property the field exists to remove. Previously this peer read the field
  nowhere and **executed requests addressed to other peers** on `200`.
- **This peer now emits `audience` on every authored EXECUTE it sends.** A counterpart that
  refuses an authored request without it — as the spec requires — was previously refusing
  *every* authored dispatch from this tree. That is the larger interop half of this entry:
  cross-peer remote execute to a conformant peer did not work.
- **An EXECUTE whose `author` is not the session's authenticated peer is now
  `401 not_session_author`**, a newly-emitted code. It was `400 verification_failed` — the
  right status reached through the signature step, which is the wrong step and the wrong
  vocabulary for a frame whose signature is valid.
- **An `authenticate` carrying more than one session-proof is now
  `401 authentication_failed`**, as is a responder first frame carrying more than one proof
  or more than one `system/peer` (B C-5). Previously one was selected by `HashMap`
  iteration order, so a frame carrying its own valid proof plus another key's was accepted
  non-deterministically.
- **Public API:** `entity_peer::remote::build_authenticated_execute` takes a new required
  `audience: &str` parameter, positioned after `uri`. `entity_protocol::ExecuteFields` gains
  a public `audience: Option<String>` field. Both are source-breaking for existing callers;
  the parameter is deliberately not an `Option`, so that omitting the member cannot compile.
- **Relay, terminal hop:** this peer's raw-frame terminal delivery is now refused by any
  conformant destination, its own included, because the frame it writes is authored by the
  originator rather than by the relay. `EXTENSION-RELAY` §3.1.1 (v1.6) replaces it with a
  relay-authored `system/inbox:receive` admitted by `EXTENSION-INBOX` §3.2a, which is **not
  implemented here** — so relayed requests route and do not complete. Tracked as a known
  gap rather than silently skipped; see `docs/SPEC-AMBIGUITIES.md`, where this repo's filed
  interim choice is recorded as resolved against it.

### Changed in ways that can break an existing caller

**Breaking: yes** — refusals a peer can observe changed their `status`/`code` pair, and
an error enum gained a variant. The wire changes are the larger half: a counterpart that
keys error handling off `result.data.code`, as the protocol requires, sees different
values for the same inputs.

**Refusals that changed, and the input each one answers.** Every row is a cross-peer
observable and each is pinned by a vector in this tree:

- An **unimplemented connect operation** is now `501 unsupported_operation`, in any
  connection state. It was `400 invalid_request`. A well-formed call naming an operation
  this peer does not implement has no *fix your request* remedy, which is what the old
  code named.
- A **`peer_id` whose `hash_type` this peer does not implement** is now `400
  unsupported_key_type`. It was `400 invalid_request`. `invalid_request` remains the
  answer for a `peer_id` that does not decode at all, and for one whose digest length
  contradicts the form it declares.
- An **`authenticate` with no `nonce` field** is now `400 invalid_request`. It was `(400,
  authentication_failed)`, a pair in no row of the refusal table, which told a caller its
  credentials had failed when they were never examined.
- A **`hello` authored under a supported non-floor `content_hash_format`** is now `400
  invalid_request`. It was accepted.
- **A second `authenticate` after a refused one** is now `401 invalid_nonce`. An admitted
  `authenticate` consumes the issued challenge whether it is accepted or refused — one
  proof attempt per challenge — so a connection whose attempt failed is dead to the
  handshake and the caller reconnects. A retry on the same challenge used to be evaluated
  afresh.
- **The order refusals are evaluated in changed**, which moves the answer for any input
  that fails more than one dimension. Structure, then `protocols`, then `hash_formats`,
  then key types. The key type a `peer_id` encodes was checked first; a hello sharing no
  protocol version with this peer and also carrying an unsupported key type answered
  `unsupported_key_type` and now answers `incompatible_protocol`.
- **A handler whose own grant is missing or fails validation** is refused `403
  permission_denied` and is **not dispatched**. Enforcement covered entity-native
  handlers only; a compiled handler ran with no grant. Callers of such a handler now see
  a refusal where they saw a result.
- **A handler that resolves with no runnable body** is `501 unsupported_operation`, after
  the permission and grant checks. It was `404 handler_not_found` at resolution, which
  both stated something false about the tree and leaked handler existence ahead of
  authorization.
- **Every `403` the compute handler's `install` emits** carries `capability_denied`. It
  carried `permission_denied`, which is now reserved for a fact about the handler's own
  grant rather than the caller's capability. The eval surface is unchanged — an impure-op
  denial during evaluation remains a `200` carrying `compute/error{permission_denied}` as
  a propagated value.

**An error enum gained a variant, and it is not `#[non_exhaustive]`.** An exhaustive
`match` downstream stops compiling until the new arm is handled:

- `entity_protocol::ProtocolError` — `UnsupportedHashType(u8)`. Its wire code is
  `unsupported_key_type`, the same as `UnsupportedKeyType`; the two are separate Rust
  variants because the diagnostic differs, and reporting an unsupported *key type* for a
  `peer_id` whose only defect is its `hash_type` sends a reader after a key type that is
  in fact supported.

**Exported items that moved.** Each needs a caller edit, not a recompile:

- `entity_peer::ingest_envelope_signatures` takes a leading
  `root_content_hash: Option<Hash>`. A signature targeting the envelope's own root is no
  longer ingested — it was persisted and bound at one tree entry per request, forever,
  and nothing dereferences it. Pass the root's hash; `None` means *no root to exclude*.
- `entity_protocol::ParsedResponse` has a further public field, `root_content_hash`, so a
  struct-literal construction needs it. It exists because the rule above has to reach the
  response carrier too, and the root is consumed by the parse.
- `entity_protocol::Connection::local_nonce` is **cleared when the challenge is
  consumed**, and an empty value is the single-use mechanism. Read it through
  `Connection::has_live_nonce` rather than testing it directly.

**Behaviour a reader should know about even though no signature moved.** The keepalive
loop now runs on **accepted** connections as well as dialed ones, at both ends of every
full-duplex connection a peer holds. A peer that accepted a connection and never
dispatched over it used to report the counterpart `connected` indefinitely, because the
only thing watching was a read error that a counterpart which stops without closing never
produces. Sleeps are jittered within `[0.75 × interval, interval]`; the detection
envelope is unchanged.

## [0.10.0] — 2026-09-21

Development lands on `dev`; `master` carries the last release.

### Changed in ways that can break an existing caller

**Breaking: yes**, on all three counts — an exported signature moved, a published path
went away, and refusals that a peer can observe changed their `status`/`code` pair. This
section had said *Documentation* and nothing else, which was a false summary of the
tree: read it as the correction, not as a late addition.

**A published file is gone.** `conformance/vectors-v1.cbor` has been in every release
since `v0.8.0` and is **not** in this one. The corpus it carried was superseded and
de-versioned; the file that replaces it is `conformance/conformance-vectors.cbor`, and
`conformance/MANIFEST.md` carries both digests so the two are distinguishable by content
rather than by filename. **Anything pinning the old path gets a 404** — repoint it. The
new corpus is 71 vectors and is not a rename of the old 69; it is a different corpus.

**Exported items that moved.** Each needs a caller edit, not a recompile:

- `entity_capability::canonicalize` returns `String`, not `Option<String>`. The two
  reserved shapes it used to answer `None` for — a `./`- or `../`-leading path, and a bare
  `*/rest` — now canonicalize to the `NEVER_MATCH` sentinel, which matches nothing in
  either operand of `matches_pattern`. A caller that treated `None` as *reject* and
  `Some` as *admit* now admits a grant that covers no path, which is the intended
  §5.4 reading; a caller that needs the old rejection must test for the sentinel.
- `entity_relay::CODE_UNKNOWN_OPERATION` is removed. Use
  `entity_relay::CODE_UNSUPPORTED_OPERATION`. The string moved too — see the wire note
  below; this is not a pure rename.
- `entity_relay::ModeStore::put` takes two further arguments, `cost: u64` and
  `now_ms: i64`, so the store can account for live bytes against a retention window.
- `entity_signaling::webrtc::find_counterpart_offer` takes `&[Collected]` where it took
  an `IntoIterator`, plus a third argument, the caller's own peer id. It now returns the
  **newest** unanswered counterpart offer rather than the first one it finds, and skips
  offers this peer has already answered.
- `entity_peer::remote::RemoteState::remove_inbound` is removed; the eviction it wrapped
  is reached through the teardown path that owns it.

**Error enums gained variants, and neither is `#[non_exhaustive]`.** An exhaustive `match`
downstream stops compiling until the new arms are handled:

- `entity_protocol::ProtocolError` — `IncompatibleProtocol`, `InvalidRequest(&'static str)`,
  `InvalidNonce(&'static str)`, `IdentityMismatch(&'static str)`.
- `entity_wire::WireError` — `CborTag { offset }`, `IncludedKeyMismatch { key, actual }`,
  `TruncatedFrame`.

**Public structs gained public fields**, so a full struct literal no longer compiles
(`..Default::default()` is unaffected where a `Default` exists): `PeerConfig`
(`relay_store_retention_ms`, `relay_max_storage_bytes`), `Connection` (`local_protocols`),
`ForwardRequest` (`expires_at`), `AdvertiseLimits` (`max_retention_ms`), `StoredEntry`
(`cost`).

**Refusals a peer can observe changed.** These are wire-visible and a conformance
expectation pinned to the old pair will fail:

- An unimplemented relay operation answers **`501 unsupported_operation`**, not
  `400 unknown_operation`. The old code was a minted synonym in no spec code set, and the
  old status told the caller its request was malformed when the request was fine.
- A CBOR **tag** (major type 6) anywhere in a frame is refused `400 non_canonical_ecf`
  rather than being decoded. Tags are not part of ECF; this is a pre-admission refusal
  distinct from *these bytes do not decode*.
- An EXECUTE whose handler URI names a peer that is not us is refused
  `400 invalid_request`. It was previously served — our handler ran under their address.
- A pre-`hello` `authenticate` is discriminated on the frame's operation rather than on
  connection state, so it is no longer processed as a `hello` and no longer answers
  `400 handshake_failed`.
- Capability `exclude` is honoured at sites where it previously failed open, and the
  authorization subject is the first effective target rather than the raw request path.
  A grant that was accepted before may now be refused; that is the fix.
- Relay storage is bounded: entries carry a byte cost against a retention window, and a
  `put` over the ceiling is refused `507`. A payload over the frame ceiling is `413`.

**Kernel consumers should expect to edit, not just re-pin.** `PeerConfig`, `ProtocolError`
and `WireError` are all on the embedding path, so a downstream peer moving to this release
does more than bump a ref.

### Documentation

- **`AGENTS.md` split into `AGENTS.md` + `docs/agents/memory/`.** It had reached
  217,374 bytes — one file, loaded in full by every agent, holding both *how to
  work here* and every failure mode this implementation has earned. `AGENTS.md`
  is now ~17 KiB of the first thing; the 55 catalogued anti-patterns moved
  verbatim into eight topic files indexed **by symptom** in
  `docs/agents/memory/INDEX.md`. Nothing was deleted, and the scripts that
  performed the move are in `tools/` so the diff is checkable as a move.
- **`README.md`** gained a *Working on this repo* section and had two lines
  corrected that had been wrong for some time: `make check` is `lint + test +
  godot` (not `lint + test`), and the downstream-consumer example pinned a
  release tag that does not exist. The **standalone-build contract is now
  measured** rather than asserted: a clean clone with no sibling checkouts
  present runs `make test` green — 131 suites, 2,774 tests, exit 0.
- **Routing packets moved to `docs/outbox/`**, with the receiving half
  (per-counterpart watermarks) in `docs/status/TRACKER-*.md`. Internal;
  neither publishes.
- **`CANONICAL-DOCS.toml`** now declares what each documentation directory *is*,
  so the release gates stop inferring it from path names.

## [0.9.0] — 2026-08-23

_This number is this implementation's own, not the protocol's_ ([ADR-0002]:
3-field SemVer per implementation, spec level carried out-of-band). **0.9.0 and
not 0.8.1** because the changes below are breaking for a consumer — the `log`
decoder split from `fetch`, optional arrays remodelled from `Option<Vec>` to
`Vec`, the §10.3 seam returning `Result` where it returned `Option`, a new
dispatch-ceiling type in the peer's signature — and pre-1.0 SemVer puts breaking
in MINOR. **0.9.0 and not 0.8.2** because 0.8.2 is `entity-core-protocol`'s
release number and this repo never chose it. `entity-core-go` and
`entity-core-py` independently reached 0.9.0 by their own derivations; that is a
coincidence, not a fleet version.

Work since `v0.8.0` (311 commits on the development line). Curated by consequence
rather than exhaustive — `docs/STATUS.md` carries the per-packet narrative, and
every measurement quoted below is stated here in full: the validation reports it
was drawn from are internal working memory and do not publish.

**Cross-impl state at this entry.** `scripts/validate-complete.sh rust` (core-go's
release gate) — **`REAL_EXIT=0`, all six passes exit 0**, which had not previously
been true at this seat. Pass 1 **1611 · 1601P · 10W · 0F · 0S**; pass 1b **755 · 645P
· 7W · 0F** (103 profile-keyed skips, exempt by V7 §9.0); pass 2 **55/55**; pass 3
**registry_issuer 32/32** + **substitute 8/8**. Two declared exclusions
(`docs/validation/CONFORMANCE-EXCLUSIONS.md`) are *not* passes and are not counted.

### Security

- **Persisted private keys are `0600`, set at creation** — both the Ed25519 and
  Ed448 `save_to_file` arms route through one `write_private_key_file` (`O_CREAT`
  with mode, plus a permission clamp on the open fd so re-minting over an existing
  `0644` key repairs it). Previously world-readable. Release blocker B-1.
- **A tampered interior HAMT node is a forgery, not an absence** — a node whose
  bytes failed verification left `VerifyingFetchStore::get` by the same door as a
  node that was never published, so `resolve` answered `Ok(None)` ("the publisher
  never bound that key") about an origin that had just served a forgery. Reached
  every consumer of a signed root. The mismatch is now latched and checked before
  `resolve` believes a `None`.
- **The in-process sub-dispatch path ran no authorization check of any dimension**
  (§5.2 D1) — proven by enumerating every authorization symbol across the whole
  function, not by grep. Fixed with a new `DispatchCeiling::{PeerRoot,
  Handler(Option<_>)}`, because `Option<CapabilityToken>`'s `None` had to mean
  *deny* for a grantless handler and *allow* for the peer's own entry points.
- **Capability temporal terms cannot wrap on either side of the wire** (CAP-6) — an
  `expires_at` above `i64::MAX` was encoded negative, and an unrepresentable one was
  *decoded as absent*, i.e. ingested as a capability that never expires while
  core-go refused the same bytes. Mint, encode and decode are all bound now.
- **`request`-minted root tokens are clamped** to `MIN(caller_cap.expires_at, now +
  policy.ttl_ms, now + request.ttl_ms)` (§6.2 step 4), and the hypothetical probe
  that made the mint unreachable — every expiring caller got a 403 — is built with
  the clamped value.
- **The §4.3 pin-delta predicate compares raw field bytes**, never decoded structs:
  a decode-then-re-encode compare drops forward-compat keys and reads a changed pin
  list as "no change", rewriting the registry's most privileged row under
  `registry-configure` alone.
- **`compute/apply` on a builtin path rejects a carried `capability`/`resource`**
  (§2.1 Q23) at both arms, including the unrecognized-bare-name fall-through that
  reached external dispatch with them still attached.
- Registry `revoke`/`renew` verify the caller at all three layers; the §6a.6
  by-target revocation index is consistent across its read *and* write shapes;
  `--signaling-node` no longer seeds a `default` capability policy.

### Added

- **COMPUTE v3.24→v3.26** — the four collection primitives (`range`, `group-by`,
  `concat`, `assoc`), their five spec-pinned args types, the v3.25 corner rulings,
  and the contained-error boundary. C-11 Corner 1 (`map`'s output element is a
  contained position, with a carve-out keyed on the shared-resource criterion and
  on the error `code`), C-12, and D3 (`concat-args.collections` as a scalar hash).
- **REGISTRY** — v1.13 TTL cascade and ceilings, v1.19's §4.1b broad/narrow
  classifier, §4.3 `set-resolver-config`/`get-resolver-config`, the §6a.9 peer-issued
  carrier with its manual-approval path, and R-27's four pin-authority clauses.
- **SIGNALING / NETWORK / WebRTC** — the §6.1 sealed deposits, the §6.3 container
  (parametric over key type), §6.5 symmetric originate and mutual minting, §7
  rendezvous-key narrowing, §6.7.1 multi-reflector NAT probing, §6.7.2
  check-reachability, and the browser arm of the §10.3 establisher seam across the
  wasm worker boundary.
- **wasm worker stack** — control plane versioned to `PROTOCOL_VERSION` 12, WebRTC
  provisioning, per-peer install reporting, ICE gathering observability.
- **SDK** — `follow()` subtree mirroring, `FollowMode::Continuation`,
  `ContinuationSpec`, and the §10.3 seam exposed on the builders.
- **Peer/CLI** — §6.9a `--seed-policy` (the third posture between open access and
  the bare floor), `--signaling-node`, `--ws-listen`, signed-root republish on every
  tree-root change, and single-flight establishment per peer.
- **Continuation §3.10 marker collection** — a MUST-write now has a named reaper,
  swept at the top of the bind path, wired at every binder.
- `docs/validation/CONFORMANCE-EXCLUSIONS.md` — declared exclusions, each with the
  in-process satisfaction and the mutation that proves it has teeth.

### Changed

- **`log` takes `start_at`; `fetch` keeps `since`** (§4.4.2). The two operations had
  shared one decoder while `since` meant an exclusive watermark walking newer on one
  and an inclusive cursor walking older on the other — the same argument returned
  disjoint sets with no error anywhere. The decoder and the SDK builder are split.
- Optional arrays are encoded by **absence**, not `[]`, and modelled as a plain
  `Vec` rather than an `Option<Vec>`.
- `system/inbox/delivery` and `system/subscription/notification` are cut — the
  one-round MUST.
- The §4.1 registry filter is a pure function of the name, and `name_constraints`
  is §4's one matcher (both arch rulings; neither seat's original reading survived).

### Fixed

- §4.4.17 V6 exclude-pattern validation at the writer, covering `exclude_types` as
  well as `exclude`; the REGISTRY §4 dispatch grammar refuses nothing, and says so
  at the matcher.
- §4.4.18 revision merge total order at both sites; §4.6 type patterns defer to the
  §5.4 matcher.
- Hash-width assumptions swept per SPECIFICATION-FORMAT §8.4.5 — the content-URL
  builders were already right but one guarding test was a tautology; two genuine
  fixed-width pins (`revision::is_prefix_config_path`, `store::opfs` framing) were
  write-shape/read-shape asymmetries inside a single file.
- The v1.22 §4.3 fail-closed bundler no longer 502s reentrant
  `system/validate/dispatch-outbound` — it reads in-band authority for transport
  assembly while still refusing an unresolvable granter.
- The §A1 eviction no longer kills the loop that owes the §5.4 escalation.
- `canonicalize` resolves `entity://` to the address it names.
- Four v3.24 args-type descriptors were answerable but unadvertised — the third
  registration site.
- **`system/substitute/http` is registered on the peer** (EXTENSION-SUBSTITUTE §6/§7)
  — it was built, tested and reachable from nothing, which is why the release gate
  scored it as an unexercised surface. Registering it exposed four conformance
  defects, all now fixed: §2.3's `entry` was encoded as a CBOR `bstr` where go and py
  carry the source entity as a **value** (our encoder and decoder were wrong
  together, so the round-trip was green throughout); the §7 plaintext refusal
  answered 400 rather than **403**; and §2.2's `content_url_prefix` — REQUIRED, with
  the spec naming optional-with-derivation non-conformant — was derived from
  `tree_url_prefix`, in both the absent and the empty-string forms.

### Known gaps

- The §3 substitute chain-consult orchestrator (`ChainConsultHook`) is not registered
  as a `MissResolver` on any peer. This does not affect wire conformance — Ruling 4
  makes `claimed_source_peer_id` local dispatcher context, so the §3 chain is
  undrivable over the wire in all three implementations by design — but the
  `TV-SS-*` vectors remain satisfied in-process only. Declared in
  `docs/validation/CONFORMANCE-EXCLUSIONS.md`.
- COMPUTE §5.2 has no request field for evaluation **depth**, so a depth-declaring
  conformance vector has no wire representation at any seat. Logged in
  `docs/SPEC-AMBIGUITIES.md` and routed upstream.
- Remaining items tracked in `docs/BACKLOG.md`; spec under-specifications in
  `docs/SPEC-AMBIGUITIES.md`.

## [0.8.0] - 2026-06-21

- Initial public research-preview release.

[ADR-0012]: https://github.com/entity-church/entity-core-rust/blob/master/docs/adr/
</content>

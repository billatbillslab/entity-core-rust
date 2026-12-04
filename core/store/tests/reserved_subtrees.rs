//! ⛔ **S-7's grow-only reservation, and §5.4's storable-path guard, driven
//! across every backend `[MUST]`.**
//!
//! Two sweeps, one file, because they are the same shape of rule — a property
//! of the *index boundary* that each backend must enforce for itself — and the
//! enumeration of backends is the thing that goes stale.
//!
//! ⚠ **`every_backend_refuses_a_malformed_storage_key` did not exist.**
//! `core/store`'s `path_is_storable` doc has named it since `0.8.2.21`, in
//! these words: *"A new backend that does not delegate owes this call — the
//! enumeration is `grep -rn 'impl LocationIndex for'`, and
//! `every_backend_refuses_a_malformed_storage_key` is where it is checked."*
//! There was no such test. **A doc comment that cites a gate by name reads
//! exactly like a gate**, and this one had been read that way for six weeks —
//! `AGENTS.md`'s *"a discipline with no enforcement point is theater"*, in the
//! most deceptive form it takes, because the citation is what stops the next
//! reader from looking. Both sweeps are written here now.
//!
//! **Why the reservation is enforced at the index and not in `core/tree`.**
//! S-7: *"The reservation binds every write path, not one handler: it is
//! enforced where every bind passes — `tree`, merge, revision,
//! `system/handler`'s `unregister`, and every handler that writes. A merge
//! that writes the index directly does not bypass it."* Five write paths; a
//! reservation in one handler is a reservation with four holes, and each hole
//! reads as a different feature rather than as a missing check.

use entity_ecf::{text, to_ecf, Value};
use entity_entity::Entity;
use entity_hash::{
    peer_revocation_path, revocation_marker_path, withdrawal_path, Hash, GROW_ONLY_PREFIXES,
};
use entity_store::{
    grow_only_violation, path_is_storable, reserved_grow_only_prefix, ExecutionContext,
    LocationIndex, MemoryLocationIndex,
};
use std::sync::Arc;

/// A Base58-shaped peer id. The emit pathway runs
/// `EntityUri::validate_absolute_path`, whose first-segment-is-a-peer-id
/// clause the raw `set` deliberately does not apply — so a test that uses a
/// readable placeholder passes at the backend layer and fails its own CONTROL
/// at the emit layer, which is how this constant earned a comment.
const PEER: &str = "testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn h(tag: &str) -> Hash {
    Hash::compute("test", tag.as_bytes())
}

/// Every backend that holds its own map. `Opfs` and `Idb` delegate their `set`
/// to a `MemoryLocationIndex` and are wasm32-only, so guarding `Memory` covers
/// three; `Sqlite` is the second home.
fn backends() -> Vec<(&'static str, Arc<dyn LocationIndex>)> {
    let mut out: Vec<(&'static str, Arc<dyn LocationIndex>)> =
        vec![("memory", Arc::new(MemoryLocationIndex::new()))];
    #[cfg(feature = "sqlite")]
    {
        // The store keeps the connection alive, so it is leaked into the test
        // rather than dropped at the end of this function.
        let store = Box::leak(Box::new(
            entity_store::sqlite::SqliteStore::open_in_memory().expect("in-memory sqlite"),
        ));
        out.push(("sqlite", Arc::new(store.location_index())));
    }
    out
}

// ---------------------------------------------------------------------------
// §5.4 — the storable-path guard the doc comment has been promising
// ---------------------------------------------------------------------------

#[test]
fn every_backend_refuses_a_malformed_storage_key() {
    // The shapes §1.4 forbids at every layer, per `path_is_storable`'s doc.
    let malformed = [
        ("empty", ""),
        ("never-match sentinel", entity_entity::NEVER_MATCH),
        ("empty segment", "/peer-x//system/tree"),
        ("control byte", "/peer-x/system/\u{0}tree"),
        ("dot segment", "/peer-x/./system"),
        ("dotdot segment", "/peer-x/../system"),
    ];
    let hash = h("v");

    for (name, index) in backends() {
        // Control first: a well-formed path binds, so a backend that refuses
        // everything cannot pass this test by refusing everything.
        index.set("/peer-x/system/tree/ok", hash);
        assert_eq!(
            index.get("/peer-x/system/tree/ok"),
            Some(hash),
            "{name}: control — a well-formed key MUST bind"
        );

        for (shape, path) in malformed {
            assert!(
                !path_is_storable(path),
                "{shape}: the predicate itself must refuse this"
            );
            index.set(path, hash);
            assert!(
                index.get(path).is_none(),
                "{name} bound a malformed storage key ({shape}: {path:?}). §5.4: *a path \
                 that canonicalizes to NEVER_MATCH MUST NOT be stored, used as a storage \
                 key, or resolved against the tree* — and this layer is the one that makes \
                 it safe when a call site forgets to tell the caller."
            );
        }
    }
}

// ---------------------------------------------------------------------------
// S-7 — grow-only
// ---------------------------------------------------------------------------

#[test]
fn the_reservation_covers_every_prefix_s7_names() {
    // The list is normative (S-7's edit to §6.3), so it is asserted rather
    // than trusted. A prefix dropped from the constant is a subtree that
    // silently becomes writable, and nothing else in the suite notices.
    assert_eq!(
        GROW_ONLY_PREFIXES,
        &[
            "system/capability/revocations/",
            "system/capability/withdrawals/",
            "system/peer/revocations/",
            "system/peer/successions/",
        ],
        "S-7's reservation covers these four subtrees; the signature slots are \
         governed by S-10's displacement rule instead, which is not grow-only (a slot \
         holding a signature that does not verify IS reclaimed by one that does)"
    );
}

#[test]
fn the_reservation_matches_in_every_peers_namespace_not_just_the_local_one() {
    // A reservation keyed on the local peer's id leaves every other namespace
    // in the same tree unprotected — and a tree holds several (revision pull,
    // relay placement, subtree import all write foreign namespaces).
    for pid in ["peer-a", "peer-b", "some-other-peer"] {
        let path = revocation_marker_path(pid, &h("t"));
        assert!(
            reserved_grow_only_prefix(&path).is_some(),
            "{path} must be reserved — the reservation is on the subtree, not on one peer"
        );
    }
    // And a bare (non-peer-qualified) toolkit key is matched too.
    assert!(reserved_grow_only_prefix("system/capability/revocations/abcd").is_some());
    // Control: a neighbouring path is NOT reserved.
    assert!(
        reserved_grow_only_prefix("/peer-a/system/capability/grants/local/files").is_none(),
        "control: `grants/` is ordinary, writable tree — only the four subtrees are reserved"
    );
}

/// ⭐ **A first bind grows the set; an overwrite and a delete do not.** This is
/// the whole of "grow-only", and both halves are load-bearing: a rule that
/// refused the first bind would make `revoke` unable to write a marker at all,
/// and the gate would still pass every "cannot delete" assertion.
#[test]
fn a_first_bind_is_allowed_an_overwrite_and_a_delete_are_not() {
    let path = revocation_marker_path(PEER, &h("token"));
    let first = h("marker-1");
    let second = h("marker-2");

    assert!(
        !grow_only_violation(&path, None, Some(first)),
        "a FIRST bind grows the set — refusing it would stop `revoke` writing a marker"
    );
    assert!(
        grow_only_violation(&path, Some(first), Some(second)),
        "an overwrite is refused: *the marker is never overwritten* (S-7)"
    );
    assert!(
        grow_only_violation(&path, Some(first), None),
        "a delete is refused: K-23 — *deleting a marker through `tree` → refused, and the \
         token stays revoked*"
    );
    assert!(
        !grow_only_violation(&path, Some(first), Some(first)),
        "a rebind to the SAME hash changes nothing, so it is not a violation — this is \
         what lets a second `revoke` of an already-revoked token be idempotent rather \
         than answering 403 about a token that is, in fact, revoked"
    );
}

#[test]
fn every_backend_refuses_to_unbind_or_overwrite_a_reserved_entry() {
    let marker = revocation_marker_path(PEER, &h("token"));
    let first = h("marker-1");
    let second = h("marker-2");

    for (name, index) in backends() {
        // The first bind lands.
        index.set(&marker, first);
        assert_eq!(
            index.get(&marker),
            Some(first),
            "{name}: control — the marker's first bind MUST land, or revocation cannot \
             be recorded at all"
        );

        // An overwrite does not.
        index.set(&marker, second);
        assert_eq!(
            index.get(&marker),
            Some(first),
            "{name} overwrote a revocation marker. Markers are the SOLE revocation \
             authority under S-7, so a writable marker makes revocation reversible by \
             anyone holding a `tree:put` capability on the path."
        );

        // Neither does a delete.
        let removed = index.remove(&marker);
        assert!(
            removed.is_none(),
            "{name}: `remove` must report that it removed nothing"
        );
        assert_eq!(
            index.get(&marker),
            Some(first),
            "{name} unbound a revocation marker"
        );

        // Control: an ordinary path in the same backend is still fully
        // mutable. Without this, a backend that refused every write would pass
        // every assertion above.
        let ordinary = format!("/{PEER}/system/capability/grants/local/files");
        index.set(&ordinary, first);
        index.set(&ordinary, second);
        assert_eq!(
            index.get(&ordinary),
            Some(second),
            "{name}: control — an ordinary path is still overwritable"
        );
        assert!(
            index.remove(&ordinary).is_some(),
            "{name}: control — an ordinary path is still removable"
        );
    }
}

/// The other three subtrees, not only markers. Each is a different item
/// (S-7 rev 5, S-9 §7.7, S-14 rev 5) and each would be a separate fail-open.
#[test]
fn the_other_three_reserved_subtrees_are_grow_only_too() {
    let paths = [
        (
            "withdrawal (S-7 rev 5)",
            withdrawal_path(PEER, &h("root"), &h("signer")),
        ),
        (
            "peer revocation (S-9 §7.7)",
            peer_revocation_path(PEER, &h("stolen-key")),
        ),
        (
            "succession (S-14 rev 5)",
            entity_hash::peer_succession_path(PEER, &h("old-key")),
        ),
    ];
    let first = h("a");
    let second = h("b");
    for (what, path) in paths {
        let index = MemoryLocationIndex::new();
        index.set(&path, first);
        index.set(&path, second);
        assert_eq!(
            index.get(&path),
            Some(first),
            "{what}: an entry at {path} was overwritten"
        );
        index.remove(&path);
        assert_eq!(
            index.get(&path),
            Some(first),
            "{what}: an entry at {path} was unbound"
        );
    }
}

/// ⭐ **The caller-facing half: a refused write is `403 permission_denied` on
/// the wire, not a silent no-op.**
///
/// Layer 2 (the backend `set`/`remove` above) makes the operation *safe*;
/// layer 1 is what the caller is *told*. A reservation that only dropped the
/// write would report `200` for a delete that did not happen — which is the
/// shape S-7 calls out in §5.1's old opt-out: *"a revocation accepted and
/// never applied"*, with the direction reversed.
#[test]
fn the_emit_pathway_refuses_with_403_permission_denied() {
    let inner: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let notifying = entity_store::NotifyingLocationIndex::new(inner.clone(), Arc::new(|_| {}));
    let marker = revocation_marker_path(PEER, &h("token"));
    let first = h("marker-1");

    let ok = notifying.set_with_context(&marker, first, ExecutionContext::default());
    assert!(
        ok.binding_committed,
        "control: the first bind commits through the emit pathway too"
    );

    let refused = notifying.set_with_context(&marker, h("marker-2"), ExecutionContext::default());
    assert!(!refused.binding_committed, "an overwrite does not commit");
    let halt = refused
        .consumers_halted
        .first()
        .expect("the refusal carries a halt the tree handler can answer with");
    assert_eq!(halt.error_code, 403, "S-7: the reservation refuses 403");
    assert_eq!(
        halt.wire_code, "permission_denied",
        "arch confirmed the code (rev 4 §10.2, go `-06-f` §4): the write itself is not \
         available here, for every caller including the operator — not `capability_denied`, \
         which would say the CALLER's authority was short"
    );

    let (removed, refused_delete) =
        notifying.remove_with_context(&marker, ExecutionContext::default());
    assert!(removed.is_none());
    assert!(!refused_delete.binding_committed);
    assert_eq!(
        refused_delete
            .consumers_halted
            .first()
            .expect("the delete refusal carries a halt too")
            .error_code,
        403
    );
}

/// A sanity check that the reservation does not depend on the entity's type:
/// it is keyed on the **path**, because the attacker chooses the entity.
#[test]
fn the_reservation_is_keyed_on_the_path_not_on_what_is_bound_there() {
    let index = MemoryLocationIndex::new();
    let marker_path = revocation_marker_path(PEER, &h("token"));
    let real = Entity::new(
        "system/capability/revocation",
        to_ecf(&Value::Map(vec![(text("token"), text("t"))])),
    )
    .unwrap();
    index.set(&marker_path, real.content_hash);

    // An attacker binding an unrelated entity type over the marker is the
    // same refusal — a type check here would be a check on the attacker's
    // own input.
    let decoy = Entity::new("system/error", to_ecf(&Value::Map(vec![]))).unwrap();
    index.set(&marker_path, decoy.content_hash);
    assert_eq!(index.get(&marker_path), Some(real.content_hash));
}

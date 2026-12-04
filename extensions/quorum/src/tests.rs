//! Cross-impl test vectors for EXTENSION-QUORUM v1.0.
//!
//! - TV-Q1 through TV-Q5 — pluggable signer-resolution fail-closed (§5.3.1)
//! - TV-Q6 through TV-Q9 — `is_quorum_id` (§4.3)
//! - TV-QF12 through TV-QF15 — `current_signer_set` cache invalidation (§4.2.1)

// Rows plant and read fixtures through the index's synchronous primitives
// (`LocationIndex::{get, set, list, ...}`), which step 5 keeps.
#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::sync::Arc;

use entity_attestation::{AttestationData, AttestationIndex};
use entity_crypto::Keypair;
use entity_ecf::{text, Value};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};
use entity_types::SignatureData;

use crate::cache::SignerSetCache;
use crate::data::{path_quorum, path_quorum_event, QuorumData};
use crate::helpers::{current_signer_set, is_quorum_id, verify_k_of_n_signatures, QuorumCtx};
use crate::resolver::ResolverRegistry;
use crate::{KIND_QUORUM_UPDATE, RESOLUTION_CONCRETE};

// ---------------------------------------------------------------------------
// Test harness
// ---------------------------------------------------------------------------

struct Harness {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    attestation_index: Arc<AttestationIndex>,
    resolver_registry: ResolverRegistry,
    signer_set_cache: Arc<SignerSetCache>,
    keypairs: HashMap<String, Keypair>,
    identity_hashes: HashMap<String, Hash>,
    included: HashMap<Hash, Entity>,
}

/// [`Harness::ctx`] reads through the harness's CURRENT stores (a row may
/// swap either for a double).
impl entity_attestation::StoreReads for Harness {
    fn entity(&self, h: &Hash) -> Option<Entity> {
        entity_attestation::reads::testing::ready_entity(self.content_store.as_ref(), h)
    }
    fn locate(&self, path: &str) -> Option<Hash> {
        entity_attestation::reads::testing::ready_locate(self.location_index.as_ref(), path)
    }
    fn list(&self, prefix: &str) -> Vec<entity_store::LocationEntry> {
        entity_attestation::reads::testing::ready_list(self.location_index.as_ref(), prefix)
    }
}

impl Harness {
    fn new() -> Self {
        Self::over(Arc::new(MemoryContentStore::new()))
    }

    /// [`Harness::new`] over `content_store`.
    fn over(content_store: Arc<dyn ContentStore>) -> Self {
        let location_index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let attestation_index = Arc::new(AttestationIndex::new());
        let resolver_registry = ResolverRegistry::new();
        let signer_set_cache = Arc::new(SignerSetCache::new());
        // Item 26: registered at install, as `QuorumHandler::new` does.
        crate::register_attesting_verifier(
            &attestation_index,
            resolver_registry.clone(),
            signer_set_cache.clone(),
        );
        Self {
            content_store,
            location_index,
            attestation_index,
            resolver_registry,
            signer_set_cache,
            keypairs: HashMap::new(),
            identity_hashes: HashMap::new(),
            included: HashMap::new(),
        }
    }

    fn add_peer(&mut self, name: &str) -> Hash {
        let kp = Keypair::generate();
        let id_entity = kp.peer_entity().unwrap();
        let id_hash = id_entity.content_hash;
        self.content_store.put(id_entity).unwrap();
        self.identity_hashes.insert(name.to_string(), id_hash);
        self.keypairs.insert(name.to_string(), kp);
        id_hash
    }

    fn peer(&self, name: &str) -> Hash {
        *self.identity_hashes.get(name).unwrap()
    }

    /// Persist a `system/quorum` entity at canonical path.
    fn add_quorum(
        &mut self,
        signer_names: &[&str],
        threshold: u64,
        resolution: Option<&str>,
    ) -> Hash {
        let signers: Vec<Hash> = signer_names.iter().map(|n| self.peer(n)).collect();
        let q = QuorumData {
            signers,
            threshold,
            signer_resolution: resolution.map(|s| s.to_string()),
            name: None,
            metadata: None,
        };
        let entity = q.to_entity().unwrap();
        let q_hash = entity.content_hash;
        self.content_store.put(entity).unwrap();
        let path = format!("/test/{}", path_quorum(&q_hash));
        self.location_index.set(&path, q_hash);
        q_hash
    }

    /// Sign `target_hash` with each named signer's keypair, persist each
    /// signature entity, and bind at the V7 invariant pointer path.
    fn sign_with(&mut self, target_hash: &Hash, signer_names: &[&str]) {
        for name in signer_names {
            let kp = self.keypairs.get(*name).unwrap();
            let signer = self.peer(name);
            let sig_bytes = kp.sign(&target_hash.to_bytes());
            let sig_data = SignatureData {
                target: *target_hash,
                signer,
                signature: sig_bytes.to_vec(),
            };
            let sig_entity = sig_data.to_entity().unwrap();
            let sig_hash = sig_entity.content_hash;
            self.content_store.put(sig_entity).unwrap();
            // The signer's real invariant pointer — the one place the read
            // recipe looks (companion DRAFT 8 item 1).
            let path = entity_hash::invariant_signature_path(kp.peer_id().as_str(), target_hash);
            self.location_index.set(&path, sig_hash);
        }
    }

    /// Build, sign, persist, and index a `quorum-update` attestation.
    /// Signs K-of-N with the named signers (caller chooses the right K).
    #[allow(clippy::too_many_arguments)]
    fn add_quorum_update(
        &mut self,
        quorum_id: Hash,
        new_signer_names: &[&str],
        new_threshold: u64,
        supersedes: Option<Hash>,
        sign_with: &[&str],
    ) -> Hash {
        let new_signers: Vec<Hash> = new_signer_names.iter().map(|n| self.peer(n)).collect();
        let mut props: Vec<(ciborium::Value, ciborium::Value)> = vec![
            (text("kind"), text(KIND_QUORUM_UPDATE)),
            (
                text("new_signers"),
                Value::Array(
                    new_signers
                        .iter()
                        .map(|h| Value::Bytes(h.to_bytes().to_vec()))
                        .collect(),
                ),
            ),
            (
                text("new_threshold"),
                entity_ecf::integer(new_threshold as i64),
            ),
        ];
        props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
        let att = AttestationData {
            attesting: quorum_id,
            attested: quorum_id,
            properties: props,
            supersedes,
            not_before: None,
            expires_at: None,
        };
        let entity = att.to_entity().unwrap();
        let att_hash = entity.content_hash;
        self.content_store.put(entity).unwrap();
        let path = format!("/test/{}", path_quorum_event(&quorum_id, &att_hash));
        self.location_index.set(&path, att_hash);
        self.attestation_index.insert(att_hash, att);
        self.sign_with(&att_hash, sign_with);
        att_hash
    }

    fn ctx(&self) -> QuorumCtx<'_> {
        QuorumCtx {
            attestation_index: &self.attestation_index,
            reads: self,
            location_index: &self.location_index,
            included: &self.included,
            resolver_registry: &self.resolver_registry,
            signer_set_cache: &self.signer_set_cache,
        }
    }
}

// ===========================================================================
// Codec round-trip
// ===========================================================================

/// R-7' (cross-impl ACME ruling, Round-6): `load_quorum` must
/// tolerate type-collisions on its `ends_with`-based path scan. The history
/// engine writes transitions at `/{peer}/system/history/head{event.path}`
/// — when event.path is `/{peer}/system/quorum/{q_hex}`, the resulting
/// transition path ends with `system/quorum/{q_hex}` and (since BTreeMap
/// iteration is alphabetical, h < q) shadows the actual quorum binding.
/// Pre-fix Rust's `current_signer_set` returned Err on the type-mismatch,
/// surfacing as `topology_dispatch_failed` in `:configure`.
#[test]
fn r7_prime_load_quorum_tolerates_history_transition_path_collision() {
    let mut h = Harness::new();
    h.add_peer("k1");
    h.add_peer("k2");
    h.add_peer("k3");

    // Bind the actual quorum at its canonical path.
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2, None);

    // Synthesize a `system/history/transition` entity bound at a path
    // that ends with `system/quorum/{q_hex}` — exactly what the history
    // engine produces when it observes a tree write to the quorum's
    // canonical path. Sort-order: `system/history/...` precedes
    // `system/quorum/...` in BTreeMap iteration so this entry is hit
    // FIRST by load_quorum's scan.
    let transition_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (text("event"), text("created")),
        (
            text("path"),
            text(format!("/test/{}", path_quorum(&q_hash))),
        ),
    ]));
    let transition = Entity::new(entity_types::TYPE_HISTORY_TRANSITION, transition_data).unwrap();
    let transition_hash = transition.content_hash;
    h.content_store.put(transition).unwrap();
    let history_head_path = format!("/test/system/history/head/test/{}", path_quorum(&q_hash));
    h.location_index.set(&history_head_path, transition_hash);

    // Sanity: the history-head path sorts BEFORE the quorum path.
    assert!(history_head_path < format!("/test/{}", path_quorum(&q_hash)));

    // load_quorum must skip the history transition and return the actual
    // quorum. Pre-fix this returned Err with "expected system/quorum, got
    // system/history/transition".
    let result = current_signer_set(&q_hash, &h.ctx());
    assert!(
        result.is_ok(),
        "R-7': load_quorum must tolerate path-suffix collision with system/history/transition; got {:?}",
        result.err()
    );
    let signer_set = result.unwrap();
    assert_eq!(signer_set.signers.len(), 3);
    assert_eq!(signer_set.threshold, 2);
}

#[test]
fn quorum_codec_roundtrip() {
    let mut h = Harness::new();
    h.add_peer("a");
    h.add_peer("b");
    h.add_peer("c");
    let q = QuorumData {
        signers: vec![h.peer("a"), h.peer("b"), h.peer("c")],
        threshold: 2,
        signer_resolution: Some("identity-resolved".into()),
        name: Some("test".into()),
        metadata: None,
    };
    let entity = q.to_entity().unwrap();
    let decoded = QuorumData::from_entity(&entity).unwrap();
    assert_eq!(decoded.signers.len(), 3);
    assert_eq!(decoded.threshold, 2);
    assert_eq!(decoded.resolution_mode(), "identity-resolved");
    assert_eq!(decoded.name.as_deref(), Some("test"));
}

// ===========================================================================
// is_quorum_id (§4.3) — TV-Q6..TV-Q9
// ===========================================================================

#[test]
fn tv_q6_known_quorum_returns_true() {
    let mut h = Harness::new();
    h.add_peer("a");
    h.add_peer("b");
    let q_hash = h.add_quorum(&["a", "b"], 2, None);
    assert!(is_quorum_id(&q_hash, &h.ctx()));
}

#[test]
fn tv_q7_no_entity_returns_false() {
    let h = Harness::new();
    let bogus = Hash::zero();
    assert!(!is_quorum_id(&bogus, &h.ctx()));
}

#[test]
fn tv_q8_wrong_type_at_path_returns_false() {
    // Bind a non-quorum entity at a quorum path; is_quorum_id rejects.
    let mut h = Harness::new();
    let alice = h.add_peer("alice");
    // alice's identity entity at the canonical quorum path for some hash
    let path = format!("/test/{}", path_quorum(&alice));
    h.location_index.set(&path, alice);
    assert!(!is_quorum_id(&alice, &h.ctx()));
}

#[test]
fn tv_q9_quorum_visible_after_write() {
    let mut h = Harness::new();
    h.add_peer("a");
    h.add_peer("b");
    let bogus = Hash::zero();
    assert!(!is_quorum_id(&bogus, &h.ctx()));
    let q_hash = h.add_quorum(&["a", "b"], 2, None);
    // Subsequent re-evaluation sees it.
    assert!(is_quorum_id(&q_hash, &h.ctx()));
}

// ===========================================================================
// Pluggable signer resolution (§5.3.1) — TV-Q1..TV-Q5
// ===========================================================================

#[test]
fn tv_q1_concrete_mode_validates_normally() {
    let mut h = Harness::new();
    h.add_peer("a");
    h.add_peer("b");
    h.add_peer("c");
    let q_hash = h.add_quorum(&["a", "b", "c"], 2, Some(RESOLUTION_CONCRETE));
    let set = current_signer_set(&q_hash, &h.ctx()).unwrap();
    assert_eq!(set.threshold, 2);
    assert_eq!(set.signers.len(), 3);
}

#[test]
fn tv_q2_identity_resolved_with_resolver_succeeds() {
    let mut h = Harness::new();
    h.add_peer("a");
    h.add_peer("resolved");
    let q_hash = h.add_quorum(&["a"], 1, Some("identity-resolved"));
    let resolved_hash = h.peer("resolved");
    let _ = h.resolver_registry.register(
        "identity-resolved",
        Arc::new(move |_input, _rctx| Ok(resolved_hash)),
    );
    let set = current_signer_set(&q_hash, &h.ctx()).unwrap();
    assert_eq!(set.signers, vec![resolved_hash]);
}

#[test]
fn tv_q3_identity_resolved_no_resolver_fails_closed() {
    let mut h = Harness::new();
    h.add_peer("a");
    let q_hash = h.add_quorum(&["a"], 1, Some("identity-resolved"));
    let err = current_signer_set(&q_hash, &h.ctx()).unwrap_err();
    match err {
        crate::QuorumError::ResolverUnavailable {
            mode_name,
            available_modes,
            ..
        } => {
            assert_eq!(mode_name, "identity-resolved");
            assert!(available_modes.contains(&"concrete".to_string()));
        }
        other => panic!("expected ResolverUnavailable, got {:?}", other),
    }
}

#[test]
fn tv_q4_unknown_mode_fails_closed() {
    let mut h = Harness::new();
    h.add_peer("a");
    let q_hash = h.add_quorum(&["a"], 1, Some("future-mode-xyz"));
    let err = current_signer_set(&q_hash, &h.ctx()).unwrap_err();
    assert!(matches!(
        err,
        crate::QuorumError::ResolverUnavailable { .. }
    ));
}

#[test]
fn tv_q5_resolver_registered_after_initial_call_works() {
    let mut h = Harness::new();
    h.add_peer("a");
    h.add_peer("resolved");
    let q_hash = h.add_quorum(&["a"], 1, Some("identity-resolved"));
    // First call fails (no resolver).
    assert!(current_signer_set(&q_hash, &h.ctx()).is_err());
    // Register late.
    let resolved_hash = h.peer("resolved");
    let _ = h.resolver_registry.register(
        "identity-resolved",
        Arc::new(move |_input, _rctx| Ok(resolved_hash)),
    );
    // Spec §4.3: MUST NOT cache "not a quorum"/"resolver missing" status —
    // re-evaluates fresh. Our impl doesn't cache the failure either.
    let set = current_signer_set(&q_hash, &h.ctx()).unwrap();
    assert_eq!(set.signers, vec![resolved_hash]);
}

// ===========================================================================
// Cache invalidation (§4.2.1) — TV-QF12..TV-QF15
// ===========================================================================

// TV-QF12..TV-QF15 are restated ON ANSWERS (companion DRAFT 11 item 30): a
// cache is not observable, so each asserts what the next call returns. They
// asserted cache occupancy and *"cache returns stale value until
// invalidated"* — QF13 pinned the staleness item 30 forbids.

/// Q's set as the members' names, sorted.
fn set_names(h: &Harness, q: &Hash) -> Vec<String> {
    let set = current_signer_set(q, &h.ctx()).expect("signer set");
    let mut names: Vec<String> = h
        .identity_hashes
        .iter()
        .filter(|(_, v)| set.signers.contains(v))
        .map(|(k, _)| k.clone())
        .collect();
    names.sort();
    names
}

/// A statement attesting `q`, signed by `signers` — and whether it verifies
/// as Q's through the DEFAULT verifier (item 26), which is what every reader
/// that passes nothing asks.
fn statement_verifies_as(h: &mut Harness, q: Hash, tag: &str, signers: &[&str]) -> bool {
    let att = AttestationData {
        attesting: q,
        attested: q,
        properties: vec![
            (text("kind"), text("test-statement")),
            (text("tag"), text(tag)),
        ],
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let entity = att.to_entity().unwrap();
    let hash = entity.content_hash;
    h.content_store.put(entity).unwrap();
    h.attestation_index.insert(hash, att.clone());
    h.sign_with(&hash, signers);
    entity_attestation::verify_attestation_signature(&hash, &att, &h.ctx().attestation_ctx())
}

#[test]
fn tv_qf13_a_valid_update_is_the_next_calls_set() {
    let mut h = Harness::new();
    for n in ["a", "b", "c"] {
        h.add_peer(n);
    }
    let q = h.add_quorum(&["a", "b"], 2, None);
    assert_eq!(set_names(&h, &q), ["a", "b"]);
    h.add_quorum_update(q, &["a", "b", "c"], 2, None, &["a", "b"]);
    assert_eq!(
        set_names(&h, &q),
        ["a", "b", "c"],
        "no invalidation call needed"
    );
}

/// S-38 (item 30): an update nobody signed changes nothing. This took effect
/// at once: N's statements verified as Q's and F's did not.
#[test]
fn tv_qf14_an_unsigned_update_changes_nothing() {
    let mut h = Harness::new();
    h.add_peer("f");
    h.add_peer("n");
    let q = h.add_quorum(&["f"], 1, None);
    h.add_quorum_update(q, &["n"], 1, None, &[]);
    assert_eq!(set_names(&h, &q), ["f"]);
    assert!(
        !statement_verifies_as(&mut h, q, "by-n", &["n"]),
        "N's is not Q's"
    );
    assert!(
        statement_verifies_as(&mut h, q, "by-f", &["f"]),
        "F's still is"
    );
    // Control: the same shape, signed by F, over a second quorum.
    let q2 = h.add_quorum(&["f", "n"], 1, None);
    h.add_quorum_update(q2, &["n"], 1, None, &["f"]);
    assert_eq!(set_names(&h, &q2), ["n"]);
    assert!(statement_verifies_as(&mut h, q2, "by-n-2", &["n"]));
    assert!(!statement_verifies_as(&mut h, q2, "by-f-2", &["f"]));
}

/// QF14a (item 30): the same update, its K-th signature kept afterwards with
/// no other write → the next call counts it.
#[test]
fn tv_qf14a_a_late_signed_update_takes_effect_at_the_next_call() {
    let mut h = Harness::new();
    h.add_peer("f");
    h.add_peer("n");
    let q = h.add_quorum(&["f"], 1, None);
    let u = h.add_quorum_update(q, &["n"], 1, None, &[]);
    assert_eq!(set_names(&h, &q), ["f"]);
    h.sign_with(&u, &["f"]);
    assert_eq!(set_names(&h, &q), ["n"]);
}

#[test]
fn tv_qf15_an_update_to_one_quorum_leaves_another_alone() {
    let mut h = Harness::new();
    h.add_peer("a");
    h.add_peer("b");
    let qa = h.add_quorum(&["a"], 1, None);
    let qb = h.add_quorum(&["b"], 1, None);
    h.add_quorum_update(qa, &["b"], 1, None, &["a"]);
    assert_eq!(set_names(&h, &qa), ["b"]);
    assert_eq!(set_names(&h, &qb), ["b"]);
    h.add_quorum_update(qb, &["a"], 1, None, &[]);
    assert_eq!(set_names(&h, &qb), ["b"], "unsigned on qb");
    assert_eq!(set_names(&h, &qa), ["b"]);
}

/// ⛔ **A link's predecessor must itself be a link** (go `-11-02-b` §2,
/// `quorum_unverified_link_carries_nothing_above_it`). Q = [F]; an unsigned
/// U1 to [X]; U2 `{supersedes: U1}` to [X], signed by X — U2 verifies over
/// U1's set, and checking only that gave X the quorum in two writes.
#[test]
fn an_unverified_link_carries_nothing_above_it() {
    let mut h = Harness::new();
    h.add_peer("f");
    h.add_peer("x");
    let q = h.add_quorum(&["f"], 1, None);
    let u1 = h.add_quorum_update(q, &["x"], 1, None, &[]);
    h.add_quorum_update(q, &["x"], 1, Some(u1), &["x"]);
    assert_eq!(set_names(&h, &q), ["f"]);
    assert!(!statement_verifies_as(&mut h, q, "by-x", &["x"]));
    // Control: U1 signed by F → both links count.
    h.sign_with(&u1, &["f"]);
    assert_eq!(set_names(&h, &q), ["x"]);
}

/// ATTESTATION §5.3's literal `live_successors` filter drops a successor that
/// has a live successor of its own, so from the first update a chain of three
/// answers the entity's set (go `-11-02-a` §2). The walk is over branches.
#[test]
fn a_chain_of_three_updates_answers_its_head() {
    let mut h = Harness::new();
    for n in ["s0", "s1", "s2", "s3"] {
        h.add_peer(n);
    }
    let q = h.add_quorum(&["s0"], 1, None);
    let u1 = h.add_quorum_update(q, &["s1"], 1, None, &["s0"]);
    let u2 = h.add_quorum_update(q, &["s2"], 1, Some(u1), &["s1"]);
    h.add_quorum_update(q, &["s3"], 1, Some(u2), &["s2"]);
    assert_eq!(set_names(&h, &q), ["s3"]);
}

fn add_revocation(h: &mut Harness, q: Hash, target: Hash, signers: &[&str]) -> Hash {
    let att = AttestationData {
        attesting: q,
        attested: target,
        properties: vec![(text("kind"), text(entity_attestation::KIND_REVOCATION))],
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let entity = att.to_entity().unwrap();
    let hash = entity.content_hash;
    h.content_store.put(entity).unwrap();
    h.attestation_index.insert(hash, att);
    h.sign_with(&hash, signers);
    hash
}

/// Item 29: a revocation of U counts when K of **the set U installed** sign
/// it, and predecessor revival restores the set before. The set U replaced
/// cannot revoke it.
#[test]
fn a_quorum_revokes_its_own_update_by_the_set_that_update_installed() {
    let mut h = Harness::new();
    h.add_peer("f");
    h.add_peer("n");
    let q = h.add_quorum(&["f"], 1, None);
    let u = h.add_quorum_update(q, &["n"], 1, None, &["f"]);
    add_revocation(&mut h, q, u, &["f"]);
    assert_eq!(set_names(&h, &q), ["n"], "the replaced set cannot revoke U");
    add_revocation(&mut h, q, u, &["n"]);
    assert_eq!(
        set_names(&h, &q),
        ["f"],
        "U's own set revoked it; F revives"
    );
}

/// go `-11-02-a` §2 (A-G-02a-1): a retired set revoking the update that
/// installed it does not roll the quorum back — a revoked link with a live
/// branch above it is passed through.
#[test]
fn a_retired_set_cannot_roll_the_chain_back() {
    let mut h = Harness::new();
    for n in ["s0", "s1", "s2", "s3"] {
        h.add_peer(n);
    }
    let q = h.add_quorum(&["s0"], 1, None);
    let u1 = h.add_quorum_update(q, &["s1"], 1, None, &["s0"]);
    let u2 = h.add_quorum_update(q, &["s2"], 1, Some(u1), &["s1"]);
    h.add_quorum_update(q, &["s3"], 1, Some(u2), &["s2"]);
    add_revocation(&mut h, q, u2, &["s2"]);
    assert_eq!(set_names(&h, &q), ["s3"]);
}

/// Item 29: a successor of U is judged over U's set — never over
/// `current_signer_set`, which is what made item 26 recurse.
#[test]
fn a_successor_of_an_own_update_is_judged_by_that_updates_set() {
    let mut h = Harness::new();
    for n in ["f", "n", "m"] {
        h.add_peer(n);
    }
    let q = h.add_quorum(&["f"], 1, None);
    let u = h.add_quorum_update(q, &["n"], 1, None, &["f"]);
    let s = h.add_quorum_update(q, &["m"], 1, Some(u), &[]);
    assert_eq!(set_names(&h, &q), ["n"], "unsigned successor");
    h.sign_with(&s, &["f"]);
    assert_eq!(set_names(&h, &q), ["n"], "signed by the set U replaced");
    h.sign_with(&s, &["n"]);
    assert_eq!(set_names(&h, &q), ["m"], "signed by U's set");
}

/// Item 29 termination: an unsigned `{attesting: Q, supersedes: U}` of ANY
/// kind is judged over U's set, with no walk — the peer answers. Run as a
/// unit row: a peer that loops stops answering, and so does this test.
#[test]
fn the_walk_terminates_on_a_statement_about_its_own_update() {
    let mut h = Harness::new();
    h.add_peer("f");
    h.add_peer("n");
    let q = h.add_quorum(&["f"], 1, None);
    let u = h.add_quorum_update(q, &["n"], 1, None, &["f"]);
    let junk = AttestationData {
        attesting: q,
        attested: q,
        properties: vec![(text("kind"), text("test-junk"))],
        supersedes: Some(u),
        not_before: None,
        expires_at: None,
    };
    let e = junk.to_entity().unwrap();
    let jh = e.content_hash;
    h.content_store.put(e).unwrap();
    h.attestation_index.insert(jh, junk.clone());
    assert_eq!(set_names(&h, &q), ["n"]);
    assert!(!entity_attestation::verify_attestation_signature(
        &jh,
        &junk,
        &h.ctx().attestation_ctx()
    ));
    // Control: the same successor signed by U's set verifies as Q's.
    h.sign_with(&jh, &["n"]);
    assert!(entity_attestation::verify_attestation_signature(
        &jh,
        &junk,
        &h.ctx().attestation_ctx()
    ));
}

/// Item 31: two verified first updates, both in effect → no set, and nothing
/// verifies as Q. ATTESTATION's `(not_before, content_hash)` tie-break would
/// hand Q to whichever the signer chose to make larger.
#[test]
fn a_fork_determines_no_set() {
    let mut h = Harness::new();
    for n in ["f1", "f2", "n"] {
        h.add_peer(n);
    }
    let q = h.add_quorum(&["f1", "f2"], 2, None);
    h.add_quorum_update(q, &["n"], 1, None, &["f1", "f2"]);
    assert_eq!(set_names(&h, &q), ["n"], "control: U1 alone");
    add_quorum_update_at(
        &mut h,
        q,
        &["f1", "f2"],
        2,
        None,
        Some(1_000),
        &["f1", "f2"],
    );
    let err = current_signer_set(&q, &h.ctx()).unwrap_err();
    assert!(
        matches!(err, crate::QuorumError::ChainForked { .. }),
        "got {err:?}"
    );
    assert!(!statement_verifies_as(&mut h, q, "by-n", &["n"]));
    assert!(!statement_verifies_as(&mut h, q, "by-f", &["f1", "f2"]));
}

// ===========================================================================
// K-of-N validation
// ===========================================================================

#[test]
fn k_of_n_validates_threshold_signatures() {
    let mut h = Harness::new();
    h.add_peer("a");
    h.add_peer("b");
    h.add_peer("c");
    let target = Hash::zero();
    h.sign_with(&target, &["a", "b"]);
    let signers = vec![h.peer("a"), h.peer("b"), h.peer("c")];
    assert!(verify_k_of_n_signatures(&target, &signers, 2, &h.ctx()));
}

#[test]
fn k_of_n_fails_below_threshold() {
    let mut h = Harness::new();
    h.add_peer("a");
    h.add_peer("b");
    h.add_peer("c");
    let target = Hash::zero();
    h.sign_with(&target, &["a"]); // only one
    let signers = vec![h.peer("a"), h.peer("b"), h.peer("c")];
    assert!(!verify_k_of_n_signatures(&target, &signers, 2, &h.ctx()));
}

#[test]
fn k_of_n_threshold_zero_is_trivially_true() {
    let h = Harness::new();
    let signers: Vec<Hash> = vec![];
    assert!(verify_k_of_n_signatures(
        &Hash::zero(),
        &signers,
        0,
        &h.ctx()
    ));
}

// ===========================================================================
// current_signer_set — quorum-update chain
// ===========================================================================

#[test]
fn signer_set_tracks_quorum_update_chain() {
    let mut h = Harness::new();
    h.add_peer("a");
    h.add_peer("b");
    h.add_peer("c");
    h.add_peer("d");
    let q_hash = h.add_quorum(&["a", "b"], 2, None);
    let set0 = current_signer_set(&q_hash, &h.ctx()).unwrap();
    assert_eq!(set0.signers.len(), 2);
    h.signer_set_cache.invalidate(&q_hash);

    let u1 = h.add_quorum_update(q_hash, &["a", "b", "c"], 2, None, &["a", "b"]);
    let set1 = current_signer_set(&q_hash, &h.ctx()).unwrap();
    assert_eq!(set1.signers.len(), 3);
    h.signer_set_cache.invalidate(&q_hash);

    let _u2 = h.add_quorum_update(q_hash, &["a", "c", "d"], 2, Some(u1), &["a", "b", "c"]);
    let set2 = current_signer_set(&q_hash, &h.ctx()).unwrap();
    assert_eq!(set2.signers.len(), 3);
    let signer_hashes: Vec<Hash> = set2.signers.clone();
    assert!(signer_hashes.contains(&h.peer("a")));
    assert!(signer_hashes.contains(&h.peer("c")));
    assert!(signer_hashes.contains(&h.peer("d")));
    assert!(!signer_hashes.contains(&h.peer("b")));
}

// ===========================================================================
// SI-16 — `as_of` parameter on current_signer_set
// ===========================================================================

use crate::helpers::current_signer_set_as_of;

/// Build a quorum-update with explicit `not_before`. Variant of
/// `add_quorum_update` for as_of testing.
fn add_quorum_update_at(
    h: &mut Harness,
    quorum_id: Hash,
    new_signer_names: &[&str],
    new_threshold: u64,
    supersedes: Option<Hash>,
    not_before: Option<u64>,
    sign_with: &[&str],
) -> Hash {
    let new_signers: Vec<Hash> = new_signer_names.iter().map(|n| h.peer(n)).collect();
    let mut props: Vec<(ciborium::Value, ciborium::Value)> = vec![
        (text("kind"), text(KIND_QUORUM_UPDATE)),
        (
            text("new_signers"),
            Value::Array(
                new_signers
                    .iter()
                    .map(|hh| Value::Bytes(hh.to_bytes().to_vec()))
                    .collect(),
            ),
        ),
        (
            text("new_threshold"),
            entity_ecf::integer(new_threshold as i64),
        ),
    ];
    props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
    let att = AttestationData {
        attesting: quorum_id,
        attested: quorum_id,
        properties: props,
        supersedes,
        not_before,
        expires_at: None,
    };
    let entity = att.to_entity().unwrap();
    let att_hash = entity.content_hash;
    h.content_store.put(entity).unwrap();
    let path = format!("/test/{}", path_quorum_event(&quorum_id, &att_hash));
    h.location_index.set(&path, att_hash);
    h.attestation_index.insert(att_hash, att);
    h.sign_with(&att_hash, sign_with);
    att_hash
}

#[test]
fn tv_q_v16a_as_of_before_u2_returns_s1() {
    // Quorum Q with quorum-update u1 (not_before=t1, signers=S1) and
    // u2 (not_before=t2 > t1, signers=S2; supersedes u1);
    // current_signer_set(Q, as_of=t1.5) → S1
    let mut h = Harness::new();
    h.add_peer("a");
    h.add_peer("b");
    h.add_peer("c");
    h.add_peer("d");
    let q_hash = h.add_quorum(&["a", "b"], 2, None);
    let u1 = add_quorum_update_at(
        &mut h,
        q_hash,
        &["a", "b", "c"], // S1
        2,
        None,
        Some(1_000_000), // t1
        &["a", "b"],
    );
    let _u2 = add_quorum_update_at(
        &mut h,
        q_hash,
        &["a", "c", "d"], // S2
        2,
        Some(u1),
        Some(2_000_000), // t2
        &["a", "b", "c"],
    );
    // as_of = t1.5 (between t1 and t2)
    let set = current_signer_set_as_of(&q_hash, Some(1_500_000), &h.ctx()).unwrap();
    assert_eq!(set.signers.len(), 3);
    assert!(set.signers.contains(&h.peer("a")));
    assert!(set.signers.contains(&h.peer("b")));
    assert!(set.signers.contains(&h.peer("c")));
    assert!(!set.signers.contains(&h.peer("d")));
}

#[test]
fn tv_q_v16b_as_of_after_u2_returns_s2() {
    let mut h = Harness::new();
    h.add_peer("a");
    h.add_peer("b");
    h.add_peer("c");
    h.add_peer("d");
    let q_hash = h.add_quorum(&["a", "b"], 2, None);
    let u1 = add_quorum_update_at(
        &mut h,
        q_hash,
        &["a", "b", "c"],
        2,
        None,
        Some(1_000_000),
        &["a", "b"],
    );
    let _u2 = add_quorum_update_at(
        &mut h,
        q_hash,
        &["a", "c", "d"],
        2,
        Some(u1),
        Some(2_000_000),
        &["a", "b", "c"],
    );
    // as_of = t2 + 1 (after both updates)
    let set = current_signer_set_as_of(&q_hash, Some(2_000_001), &h.ctx()).unwrap();
    assert!(set.signers.contains(&h.peer("a")));
    assert!(set.signers.contains(&h.peer("c")));
    assert!(set.signers.contains(&h.peer("d")));
    assert!(!set.signers.contains(&h.peer("b")));
}

// ===========================================================================
// IDENTITY-2 — Resolver max_depth + cycle detection
// ===========================================================================

// TV-Q-V-IDENTITY-2 and its `-cycle` are restated by item 29: a member whose
// resolution exceeds depth or meets one in progress CONTRIBUTES NO SIGNER, and
// the set resolves without it — nothing verifies as Q_a. They expected the
// error at the set, which gave one member a veto over its whole quorum.

#[test]
fn tv_q_v_identity_2_a_too_deep_member_voids_its_slot() {
    let mut h = Harness::new();
    h.add_peer("a");
    let q = h.add_quorum(&["a"], 1, Some("recursive-mode"));
    h.resolver_registry
        .register(
            "recursive-mode",
            Arc::new(|input, rctx| {
                let mut next = *input;
                loop {
                    let mut bytes = next.to_bytes().to_vec();
                    bytes.push(0xAA);
                    next = entity_entity::Entity::new("test/recurse", bytes)
                        .unwrap()
                        .content_hash;
                    rctx.enter(next)?;
                }
            }),
        )
        .unwrap();
    let set = current_signer_set(&q, &h.ctx()).expect("the set resolves");
    assert!(set.signers.is_empty(), "a void slot contributes no signer");
    assert!(!statement_verifies_as(&mut h, q, "by-a", &["a"]));
}

#[test]
fn tv_q_v_identity_2_cycle_a_cyclic_member_voids_its_slot() {
    let mut h = Harness::new();
    h.add_peer("a");
    let q = h.add_quorum(&["a"], 1, Some("cyclic-mode"));
    h.resolver_registry
        .register(
            "cyclic-mode",
            Arc::new(|input, rctx| {
                rctx.enter(*input)?;
                rctx.enter(*input)?;
                Ok(*input)
            }),
        )
        .unwrap();
    let set = current_signer_set(&q, &h.ctx()).expect("the set resolves");
    assert!(set.signers.is_empty());
}

/// Item 29's new control: in `[A, B]`, K = 1, with A's resolution failing,
/// B's statement verifies as the quorum's.
#[test]
fn a_failing_member_voids_only_its_own_slot() {
    let mut h = Harness::new();
    let a = h.add_peer("a");
    h.add_peer("b");
    let q = h.add_quorum(&["a", "b"], 1, Some("half-mode"));
    h.resolver_registry
        .register(
            "half-mode",
            Arc::new(move |input, _rctx| {
                if *input == a {
                    Err(crate::ResolverError::Cycle(*input))
                } else {
                    Ok(*input)
                }
            }),
        )
        .unwrap();
    assert_eq!(set_names(&h, &q), ["b"]);
    assert!(statement_verifies_as(&mut h, q, "by-b", &["b"]));
    assert!(!statement_verifies_as(&mut h, q, "by-a", &["a"]));
}

/// The bound: *visited* is *in progress*. A member resolved twice in one
/// top-level call, once finished, is not a cycle; one re-entered while still
/// resolving is. Driven on `bound::resolve_member` directly because the
/// re-entry needs a resolver that calls back into a resolution.
#[test]
fn the_bound_reads_in_progress_not_ever_reached() {
    use crate::bound::{resolve_member, SlotOutcome};
    let m = entity_entity::Entity::new("test/m", vec![1])
        .unwrap()
        .content_hash;
    let j = entity_entity::Entity::new("test/j", vec![2])
        .unwrap()
        .content_hash;
    let outer = entity_entity::Entity::new("test/o", vec![3])
        .unwrap()
        .content_hash;
    let r = resolve_member(outer, None, || {
        // A diamond: J resolved under two members, sequentially.
        let first = resolve_member(j, None, || Some(m));
        let second = resolve_member(j, None, || Some(m));
        assert_eq!(first, SlotOutcome::Resolved(m));
        assert_eq!(second, SlotOutcome::Resolved(m), "finished ≠ in progress");
        // A cycle: `outer` met again while it is still resolving.
        assert_eq!(resolve_member(outer, None, || Some(m)), SlotOutcome::Cycle);
        Some(m)
    });
    assert_eq!(r, SlotOutcome::Resolved(m));
    assert_eq!(crate::bound::depth(), 0, "every frame popped");
}

// PR-6 (PROPOSAL-SYSTEM-PEER-RENAME §PR-6): resolver_already_registered.
// Re-registering a `mode_name` with a DIFFERENT handler MUST be rejected;
// re-registering the SAME handler (Arc::ptr_eq) is a no-op success for
// hot-reload scenarios. No silent replacement; no stacking.
#[test]
fn pr6_register_already_registered_different_handler() {
    let registry = crate::ResolverRegistry::new();
    let r1: crate::ResolverFn = Arc::new(|_input, _rctx| Ok(Hash::zero()));
    let r2: crate::ResolverFn = Arc::new(|_input, _rctx| Ok(Hash::zero()));

    // First registration succeeds.
    registry.register("test-mode", r1).unwrap();

    // Re-registration with a different handler is rejected.
    let err = registry.register("test-mode", r2).unwrap_err();
    assert!(
        matches!(err, crate::RegisterError::AlreadyRegistered(ref m) if m == "test-mode"),
        "expected AlreadyRegistered(\"test-mode\"), got {:?}",
        err
    );
}

#[test]
fn pr6_register_idempotent_same_arc() {
    let registry = crate::ResolverRegistry::new();
    let r: crate::ResolverFn = Arc::new(|_input, _rctx| Ok(Hash::zero()));

    // First and second registration with the SAME Arc both succeed (no-op).
    registry.register("test-mode", r.clone()).unwrap();
    registry.register("test-mode", r).unwrap();
}

// ===========================================================================
// `quorum:update` keeps its entitled signers' carried signatures (item 23)
// ===========================================================================

/// ⛔ go's `quorum_unsigned_update_changes_nothing` CONTROL, through the real
/// entry point: `quorum:update` of Q = [F] to [N], with F's signature carried
/// in `included` and nothing stored → the next walk counts it. Carrying
/// persists nothing, so this needs `:update` to KEEP F's signature; it kept
/// nothing, and once item 30 stopped counting unverified updates the control
/// went red on go's wire (2026-11-02). A signature by a non-entitled key
/// carried alongside is not kept.
#[tokio::test]
async fn quorum_update_keeps_its_entitled_signers_carried_signatures() {
    use entity_handler::{Handler, HandlerContext};
    let mut h = Harness::new();
    h.add_peer("f");
    h.add_peer("n");
    h.add_peer("stranger");
    let q = h.add_quorum(&["f"], 1, None);
    let handler = crate::QuorumHandler::new(
        h.content_store.clone(),
        h.location_index.clone(),
        h.attestation_index.clone(),
        h.resolver_registry.clone(),
        h.signer_set_cache.clone(),
        "test".to_string(),
    );
    // The attestation `:update` will author, built identically here so its
    // hash can be signed in advance.
    let n = h.peer("n");
    let mut props = vec![
        (text("kind"), text(KIND_QUORUM_UPDATE)),
        (
            text("new_signers"),
            Value::Array(vec![Value::Bytes(n.to_bytes().to_vec())]),
        ),
        (text("new_threshold"), entity_ecf::integer(1)),
    ];
    props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
    let update = AttestationData {
        attesting: q,
        attested: q,
        properties: props,
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let u_hash = update.to_entity().unwrap().content_hash;
    let mut included = HashMap::new();
    for name in ["f", "stranger"] {
        let kp = h.keypairs.get(name).unwrap();
        let sig = SignatureData {
            target: u_hash,
            signer: h.peer(name),
            signature: kp.sign(&u_hash.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        included.insert(sig.content_hash, sig);
        let id = kp.peer_entity().unwrap();
        included.insert(id.content_hash, id);
    }
    let params = entity_entity::Entity::new(
        "test/params",
        entity_ecf::to_ecf(&Value::Map(vec![
            (
                text("new_signers"),
                Value::Array(vec![Value::Bytes(n.to_bytes().to_vec())]),
            ),
            (text("new_threshold"), entity_ecf::integer(1)),
            (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec())),
        ])),
    )
    .unwrap();
    let ctx = HandlerContext {
        handler_grant: None,
        caller_capability: None,
        principal_capability: None,
        serve_bound: None,
        // No capability is the PEER'S OWN ACT (§6.8 row 3): a wire dispatch
        // always carries one. `event_binding` checks a caller's authority over
        // the derived event path, so a context with neither is one production
        // cannot build.
        peer_root: true,
        execute: entity_entity::Entity::new("test/execute", vec![0xa0]).unwrap(),
        params,
        pattern: String::new(),
        suffix: String::new(),
        resource_target: Some(entity_capability::ResourceTarget {
            targets: vec![format!("/test/{}", path_quorum(&q))],
            exclude: vec![],
        }),
        author: None,
        request_id: String::new(),
        operation: "update".to_string(),
        execute_fn: None,
        included,
        matching_grant: None,
        capability_hash: None,
        handler_grant_hash: None,
        bounds: None,
        is_external: false,
        reactive_trigger: false,
        session_peer_id: None,
        admit_carried: None,
    };
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(result.status, 200);
    assert_eq!(set_names(&h, &q), ["n"], "F's carried signature was kept");
    let stranger_kp = h.keypairs.get("stranger").unwrap();
    let path = entity_hash::invariant_signature_path(stranger_kp.peer_id().as_str(), &u_hash);
    assert!(
        h.location_index.get(&path).is_none(),
        "a non-entitled signer's carried signature is not kept"
    );
}

// ===========================================================================
// Companion DRAFT 12 (items 32, 33, 38)
// ===========================================================================

/// ⛔ **Item 33: a quorum's revocation of its own event is FINAL.** Q = [F],
/// U → [N], R revokes U signed by N (U's set) → F holds. R′, a revocation of R
/// signed by **F — the set that holds Q** — counts for nothing, and neither
/// does a successor of R. Before item 33 R′ fell through to
/// `current_signer_set(Q)`, which is F, so it VERIFIED here when asked at top
/// level, and ATTESTATION's generic liveness then answered U live again while
/// the walk said F: two answers for one chain. Refused by fields, no set.
#[test]
fn a_quorums_own_revocation_is_final() {
    let mut h = Harness::new();
    h.add_peer("f");
    h.add_peer("n");
    let q = h.add_quorum(&["f"], 1, None);
    let u = h.add_quorum_update(q, &["n"], 1, None, &["f"]);
    let r = add_revocation(&mut h, q, u, &["n"]);
    assert_eq!(set_names(&h, &q), ["f"], "R hands back to F");
    let r_prime = add_revocation(&mut h, q, r, &["f"]);
    let actx = h.ctx().attestation_ctx();
    let r_prime_att = h.attestation_index.get(&r_prime).unwrap();
    assert!(
        !entity_attestation::verify_attestation_signature(&r_prime, &r_prime_att, &actx),
        "a revocation of R verifies as nothing, even signed by the holder"
    );
    let u_att = h.attestation_index.get(&u).unwrap();
    assert!(
        !entity_attestation::is_attestation_live(&u, &u_att, &actx, None),
        "generic liveness agrees with the walk: U stays revoked"
    );
    assert_eq!(set_names(&h, &q), ["f"]);
    // A successor of R, signed by F, counts for nothing either.
    let succ = AttestationData {
        attesting: q,
        attested: u,
        properties: vec![(text("kind"), text(entity_attestation::KIND_REVOCATION))],
        supersedes: Some(r),
        not_before: Some(1),
        expires_at: None,
    };
    let e = succ.to_entity().unwrap();
    let sh = e.content_hash;
    h.content_store.put(e).unwrap();
    h.attestation_index.insert(sh, succ.clone());
    h.sign_with(&sh, &["f"]);
    assert!(!entity_attestation::verify_attestation_signature(
        &sh,
        &succ,
        &h.ctx().attestation_ctx()
    ));
    assert!(crate::helpers::entitled_signers(&succ, &h.ctx()).is_empty());
    // Control: F's statement about anything else verifies as Q's.
    assert!(statement_verifies_as(&mut h, q, "by-f", &["f"]));
}

/// Item 32's control, **on its own chain** (go `-11-02-e` §2): U1 → U2 → U3
/// with S3 revoking U3 hands back to S2. On the chain where S2 has ALSO
/// revoked U2, the same handback answers S1 — S2's revocation is final (item
/// 33) and takes effect once S3 hands back past U3.
#[test]
fn a_handback_past_the_head_reaches_the_set_below_unless_that_set_handed_back_too() {
    let chain = |h: &mut Harness| {
        for n in ["s0", "s1", "s2", "s3"] {
            h.add_peer(n);
        }
        let q = h.add_quorum(&["s0"], 1, None);
        let u1 = h.add_quorum_update(q, &["s1"], 1, None, &["s0"]);
        let u2 = h.add_quorum_update(q, &["s2"], 1, Some(u1), &["s1"]);
        let u3 = h.add_quorum_update(q, &["s3"], 1, Some(u2), &["s2"]);
        (q, u2, u3)
    };
    let mut fresh = Harness::new();
    let (q, _, u3) = chain(&mut fresh);
    add_revocation(&mut fresh, q, u3, &["s3"]);
    assert_eq!(
        set_names(&fresh, &q),
        ["s2"],
        "fresh chain: S3 hands back to S2"
    );

    let mut h = Harness::new();
    let (q, u2, u3) = chain(&mut h);
    add_revocation(&mut h, q, u2, &["s2"]);
    assert_eq!(set_names(&h, &q), ["s3"]);
    add_revocation(&mut h, q, u3, &["s3"]);
    assert_eq!(set_names(&h, &q), ["s1"], "S2's revocation of U2 stands");
}

fn quorum_op_ctx(
    operation: &str,
    params: Vec<(Value, Value)>,
    target: Option<String>,
) -> entity_handler::HandlerContext {
    entity_handler::HandlerContext {
        handler_grant: None,
        caller_capability: None,
        principal_capability: None,
        serve_bound: None,
        // The peer's own act (§6.8 row 3) — see the fixture above.
        peer_root: true,
        execute: entity_entity::Entity::new("test/execute", vec![0xa0]).unwrap(),
        params: entity_entity::Entity::new("test/params", entity_ecf::to_ecf(&Value::Map(params)))
            .unwrap(),
        pattern: String::new(),
        suffix: String::new(),
        resource_target: target.map(|t| entity_capability::ResourceTarget {
            targets: vec![t],
            exclude: vec![],
        }),
        author: None,
        request_id: String::new(),
        operation: operation.to_string(),
        execute_fn: None,
        included: HashMap::new(),
        matching_grant: None,
        capability_hash: None,
        handler_grant_hash: None,
        bounds: None,
        is_external: false,
        reactive_trigger: false,
        session_peer_id: None,
        admit_carried: None,
    }
}

fn result_map(r: &entity_handler::HandlerResult) -> Vec<(Value, Value)> {
    let v: Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    v.into_map().unwrap()
}

fn field<'a>(m: &'a [(Value, Value)], k: &str) -> Option<&'a Value> {
    m.iter()
        .find(|(key, _)| key.as_text() == Some(k))
        .map(|(_, v)| v)
}

/// ⛔ **Item 38, through the real entry points.** A forked Q: `quorum:verify`
/// is a read — `200 {valid: false, signed_by: [], reason:
/// "quorum_chain_forked"}` — and an initial `quorum:publish` is `409
/// quorum_chain_forked`. Control, U1 alone: valid, `signed_by` names N, no
/// `reason`. ⚠ `signed_by` had never been emitted here at all (§6.4).
#[tokio::test]
async fn a_fork_is_a_reason_on_verify_and_409_on_publish() {
    use entity_handler::Handler;
    let mut h = Harness::new();
    for n in ["f1", "f2", "n"] {
        h.add_peer(n);
    }
    let q = h.add_quorum(&["f1", "f2"], 2, None);
    h.add_quorum_update(q, &["n"], 1, None, &["f1", "f2"]);
    let handler = crate::QuorumHandler::new(
        h.content_store.clone(),
        h.location_index.clone(),
        h.attestation_index.clone(),
        h.resolver_registry.clone(),
        h.signer_set_cache.clone(),
        "test".to_string(),
    );
    let target = Hash::zero();
    h.sign_with(&target, &["n"]);
    let verify = || {
        quorum_op_ctx(
            "verify",
            vec![
                (
                    text("entity_hash"),
                    Value::Bytes(target.to_bytes().to_vec()),
                ),
                (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec())),
            ],
            None,
        )
    };
    let n = h.peer("n");
    let ok = handler.handle(&verify()).await.unwrap();
    assert_eq!(ok.status, 200);
    let m = result_map(&ok);
    assert_eq!(field(&m, "valid"), Some(&Value::Bool(true)), "control");
    assert_eq!(
        field(&m, "signed_by"),
        Some(&Value::Array(vec![Value::Bytes(n.to_bytes().to_vec())]))
    );
    assert!(
        field(&m, "reason").is_none(),
        "no reason when a set is determined"
    );

    add_quorum_update_at(
        &mut h,
        q,
        &["f1", "f2"],
        2,
        None,
        Some(1_000),
        &["f1", "f2"],
    );
    let forked = handler.handle(&verify()).await.unwrap();
    assert_eq!(forked.status, 200, "a read, not a refusal");
    let m = result_map(&forked);
    assert_eq!(field(&m, "valid"), Some(&Value::Bool(false)));
    assert_eq!(field(&m, "signed_by"), Some(&Value::Array(vec![])));
    assert_eq!(field(&m, "reason"), Some(&text("quorum_chain_forked")));

    let publish = quorum_op_ctx(
        "publish",
        vec![
            (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec())),
            (
                text("signers"),
                Value::Array(vec![Value::Bytes(n.to_bytes().to_vec())]),
            ),
            (text("threshold"), entity_ecf::integer(1)),
        ],
        Some(format!("/test/{}", path_quorum(&q))),
    );
    let refused = handler.handle(&publish).await.unwrap();
    assert_eq!(refused.status, 409);
    let err: Value = ciborium::from_reader(refused.result.data.as_slice()).unwrap();
    let em = err.into_map().unwrap();
    assert_eq!(field(&em, "code"), Some(&text("quorum_chain_forked")));
}

/// Bind and index a `quorum-publish` of `q` naming `signers` (keys) at
/// `threshold`, superseding `supersedes`, signed by `sign_with`.
fn add_publish(
    h: &mut Harness,
    q: Hash,
    signers: &[&str],
    threshold: u64,
    supersedes: Option<Hash>,
    sign_with: &[&str],
) -> (Hash, AttestationData) {
    add_publish_naming(h, q, signers, threshold, supersedes, None, sign_with)
}

/// [`add_publish`] with a `published_handle` — two publishes that differ in
/// it alone are two entities.
fn add_publish_naming(
    h: &mut Harness,
    q: Hash,
    signers: &[&str],
    threshold: u64,
    supersedes: Option<Hash>,
    published_handle: Option<Hash>,
    sign_with: &[&str],
) -> (Hash, AttestationData) {
    let mut props = vec![
        (text("kind"), text(crate::KIND_QUORUM_PUBLISH)),
        (
            text("signers"),
            Value::Array(
                signers
                    .iter()
                    .map(|n| Value::Bytes(h.peer(n).to_bytes().to_vec()))
                    .collect(),
            ),
        ),
        (text("threshold"), entity_ecf::integer(threshold as i64)),
    ];
    if let Some(handle) = published_handle {
        props.push((
            text("published_handle"),
            Value::Bytes(handle.to_bytes().to_vec()),
        ));
    }
    props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
    let att = AttestationData {
        attesting: q,
        attested: q,
        properties: props,
        supersedes,
        not_before: None,
        expires_at: None,
    };
    let entity = att.to_entity().unwrap();
    let hash = entity.content_hash;
    h.content_store.put(entity).unwrap();
    h.location_index
        .set(&format!("/test/{}", path_quorum_event(&q, &hash)), hash);
    h.attestation_index.insert(hash, att.clone());
    h.sign_with(&hash, sign_with);
    (hash, att)
}

/// ⛔ **A first publish is judged by the CURRENT set** (companion DRAFT 13
/// item 41; §4's row). Q = [F], U → [N] signed by F; a first publish naming
/// [N], signed by N → valid through item 26's verifier. **Control:** the same
/// publish signed by F → not valid. A first publish is about none of Q's own
/// events, so it takes `current_signer_set`, never the entity's set (go's and
/// py's DRAFT 12 reading, arch `-11-03-a` §2a).
#[test]
fn a_first_publish_is_judged_by_the_current_set() {
    let run = |signer: &str| {
        let mut h = Harness::new();
        h.add_peer("f");
        h.add_peer("n");
        let q = h.add_quorum(&["f"], 1, None);
        h.add_quorum_update(q, &["n"], 1, None, &["f"]);
        let (p, att) = add_publish(&mut h, q, &["n"], 1, None, &[signer]);
        entity_attestation::verify_attestation_signature(&p, &att, &h.ctx().attestation_ctx())
    };
    assert!(
        run("n"),
        "a first publish signed by the current set verifies"
    );
    assert!(
        !run("f"),
        "control: signed by the entity's set, which U replaced → not valid"
    );
}

/// ⛔ **The initial publish compares SETS** (companion DRAFT 13 item 41,
/// A-R33-1; §4's row). Q = [A, B], K = 2: `quorum:publish` naming `[B, A]`, 2
/// → `200`. **Control:** `[A]` → `400 invalid_request` (item 38's default
/// code); so is the right set at the wrong threshold. Before this, every
/// initial publish was bound whatever it named.
#[tokio::test]
async fn the_initial_publish_compares_sets() {
    use entity_handler::Handler;
    let mut h = Harness::new();
    h.add_peer("a");
    h.add_peer("b");
    let q = h.add_quorum(&["a", "b"], 2, None);
    let handler = crate::QuorumHandler::new(
        h.content_store.clone(),
        h.location_index.clone(),
        h.attestation_index.clone(),
        h.resolver_registry.clone(),
        h.signer_set_cache.clone(),
        "test".to_string(),
    );
    let publish = |names: &[&str], k: i64| {
        quorum_op_ctx(
            "publish",
            vec![
                (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec())),
                (
                    text("signers"),
                    Value::Array(
                        names
                            .iter()
                            .map(|n| Value::Bytes(h.peer(n).to_bytes().to_vec()))
                            .collect(),
                    ),
                ),
                (text("threshold"), entity_ecf::integer(k)),
            ],
            Some(format!("/test/{}", path_quorum(&q))),
        )
    };
    let code = |r: &entity_handler::HandlerResult| {
        let v: Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
        field(&v.into_map().unwrap(), "code").and_then(|c| c.as_text().map(str::to_string))
    };
    let permuted = handler.handle(&publish(&["b", "a"], 2)).await.unwrap();
    assert_eq!(permuted.status, 200, "a permutation of the set is the set");
    for (names, k, why) in [
        (&["a"][..], 2, "a subset"),
        (&["a", "b"][..], 1, "the set at another threshold"),
    ] {
        let refused = handler.handle(&publish(names, k)).await.unwrap();
        assert_eq!(
            (refused.status, code(&refused).as_deref()),
            (400, Some("invalid_request")),
            "control: {why} → 400 with the default code"
        );
    }
}

/// ⛔ **A self-event binds at its own path, never at the resource** (QUORUM
/// §3.2 / §3.3 *"Stored at"*). `quorum:publish` and `quorum:update` naming
/// the QUORUM's path as resource — go's validator and our own SDK do — bound
/// the event over the quorum entity, and nothing verified as Q again. After
/// both: Q is still bound at its path, `is_quorum_id` holds, and each event is
/// at `system/quorum/{q}/event/{hash}`. And a caller whose capability does not
/// cover the derived event path is `403 capability_denied` (§6.8 row 1).
#[tokio::test]
async fn a_self_event_binds_at_its_own_path_never_over_the_quorum() {
    use entity_handler::Handler;
    let mut h = Harness::new();
    h.add_peer("a");
    let q = h.add_quorum(&["a"], 1, None);
    // The local peer is A, a real peer-id, so §6.3's frame is computed as
    // in production; Q is bound where the harness binds it.
    let pid = h.keypairs["a"].peer_id().to_string();
    let bound_at = format!("/test/{}", path_quorum(&q));
    let q_bound = h.location_index.get(&bound_at);
    let q_path = format!("/{pid}/{}", path_quorum(&q));
    let handler = crate::QuorumHandler::new(
        h.content_store.clone(),
        h.location_index.clone(),
        h.attestation_index.clone(),
        h.resolver_registry.clone(),
        h.signer_set_cache.clone(),
        pid.clone(),
    );
    let a = Value::Array(vec![Value::Bytes(h.peer("a").to_bytes().to_vec())]);
    let qid = || (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec()));
    let publish = quorum_op_ctx(
        "publish",
        vec![
            qid(),
            (text("signers"), a.clone()),
            (text("threshold"), entity_ecf::integer(1)),
        ],
        Some(q_path.clone()),
    );
    let update = quorum_op_ctx(
        "update",
        vec![
            qid(),
            (text("new_signers"), a),
            (text("new_threshold"), entity_ecf::integer(1)),
        ],
        Some(q_path.clone()),
    );
    for (ctx, field_name) in [(publish, "publish_hash"), (update, "update_hash")] {
        let r = handler.handle(&ctx).await.unwrap();
        assert_eq!(r.status, 200, "{field_name}");
        let m = result_map(&r);
        let e = Hash::from_bytes(field(&m, field_name).unwrap().as_bytes().unwrap()).unwrap();
        assert_eq!(
            h.location_index
                .get(&format!("/{pid}/{}", path_quorum_event(&q, &e))),
            Some(e),
            "the event is at its own path"
        );
        assert_eq!(
            h.location_index.get(&bound_at),
            q_bound,
            "Q is still bound at its path"
        );
        assert_eq!(
            h.location_index.get(&q_path),
            None,
            "nothing is bound at the resource"
        );
        assert!(is_quorum_id(&q, &h.ctx()), "Q is still a quorum");
    }

    // A caller holding `resources` = `covers`, with a granter that resolves
    // (from the envelope), so a refusal is the path's and nothing else's.
    let a_id = h.content_store.load(&h.peer("a")).await.unwrap().unwrap();
    let as_caller = |covers: &str, n: i64| {
        let cap = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/quorum".into()]),
                resources: entity_capability::PathScope::new(vec![covers.to_string()]),
                operations: entity_capability::IdScope::new(vec!["publish".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: entity_capability::Granter::Single(a_id.content_hash),
            grantee: Hash::zero(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let mut ctx = quorum_op_ctx(
            "publish",
            vec![
                qid(),
                (
                    text("signers"),
                    Value::Array(vec![Value::Bytes(h.peer("a").to_bytes().to_vec())]),
                ),
                (text("threshold"), entity_ecf::integer(1)),
                (
                    text("properties"),
                    Value::Map(vec![(text("n"), entity_ecf::integer(n))]),
                ),
            ],
            Some(q_path.clone()),
        );
        ctx.peer_root = false;
        ctx.principal_capability = Some(cap.clone());
        ctx.caller_capability = Some(cap);
        ctx.included.insert(a_id.content_hash, a_id.clone());
        // The serve bound dispatch builds: the handler's OWN declaration over
        // an empty own grant — never one the fixture supplies, which is how
        // an undeclared bound (row 1 admits nothing) stayed invisible here.
        ctx.serve_bound = Some(entity_capability::ServeBound::for_handler(
            handler.max_scope(),
            &entity_capability::CapabilityToken {
                minted_under: None,
                grants: Vec::new(),
                granter: entity_capability::Granter::Single(Hash::zero()),
                grantee: Hash::zero(),
                parent: None,
                created_at: 0,
                expires_at: None,
                not_before: None,
                delegation_caveats: None,
                nonce: None,
            },
        ));
        ctx
    };
    let refused = handler.handle(&as_caller(&q_path, 2)).await.unwrap();
    assert_eq!(
        refused.status, 403,
        "a capability over the quorum's path alone does not cover the derived event path"
    );
    let control = handler
        .handle(&as_caller(&format!("{q_path}/*"), 3))
        .await
        .unwrap();
    assert_eq!(
        control.status, 200,
        "control: one that covers the event path → 200"
    );
}

// ===========================================================================
// Companion DRAFT 14 item 41 — a publish is anchored or continues one that
// verifies; two heads are a fork
// ===========================================================================

fn publish_ok(h: &Harness, p: &(Hash, AttestationData)) -> bool {
    entity_attestation::verify_attestation_signature(&p.0, &p.1, &h.ctx().attestation_ctx())
}

/// ⛔ **A first publish, after an update** (DRAFT 14 §4). Q = [F]; P names [F],
/// signed by F → verifies. U → [N], signed by F → P does not verify at a
/// reader that holds U. P′ supersedes P, names [N], signed by F and N →
/// verifies and is the head. **Control:** P″ supersedes P, names [N] with a
/// different `published_handle`, signed by F only → does not verify: C's
/// fields without C's signatures carry the retired set's payload (hole A).
#[test]
fn item41_a_first_publish_after_an_update() {
    let mut h = Harness::new();
    h.add_peer("f");
    h.add_peer("n");
    let q = h.add_quorum(&["f"], 1, None);
    let p = add_publish(&mut h, q, &["f"], 1, None, &["f"]);
    assert!(
        publish_ok(&h, &p),
        "anchored at the entity's set, before any update"
    );
    h.add_quorum_update(q, &["n"], 1, None, &["f"]);
    assert!(!publish_ok(&h, &p), "after U, P names a set that is not C");
    let p1 = add_publish(&mut h, q, &["n"], 1, Some(p.0), &["f", "n"]);
    assert!(publish_ok(&h, &p1), "P′ names C and C signs it");
    match crate::publish_head(&q, None, &h.ctx()) {
        crate::PublishHead::Head(head, _) => assert_eq!(head, p1.0, "P′ is the head"),
        other => panic!("expected P′ as the head, got {other:?}"),
    }
    let handle_f = h.peer("f");
    let p2 = add_publish_naming(&mut h, q, &["n"], 1, Some(p.0), Some(handle_f), &["f"]);
    assert!(
        !publish_ok(&h, &p2),
        "control: names C, signed only by the retired set → not valid"
    );
}

/// ⛔ **A retired set's chain does not verify** (DRAFT 14 §4; the DRAFT 13
/// hole). After U → [N], F signs a first publish naming [F] and a successor of
/// it naming [X] → neither verifies at a reader that holds U. **DRAFT 13
/// verified the successor** over its predecessor's keys, whether or not the
/// predecessor verified. **Control:** at a reader that holds no update, both
/// verify — first-contact trust, pinned rather than hidden.
#[test]
fn item41_a_retired_sets_chain_does_not_verify() {
    let run = |holds_update: bool| {
        let mut h = Harness::new();
        h.add_peer("f");
        h.add_peer("n");
        h.add_peer("x");
        let q = h.add_quorum(&["f"], 1, None);
        if holds_update {
            h.add_quorum_update(q, &["n"], 1, None, &["f"]);
        }
        let first = add_publish(&mut h, q, &["f"], 1, None, &["f"]);
        let next = add_publish(&mut h, q, &["x"], 1, Some(first.0), &["f"]);
        (publish_ok(&h, &first), publish_ok(&h, &next))
    };
    assert_eq!(
        run(true),
        (false, false),
        "a reader that holds U accepts neither"
    );
    assert_eq!(
        run(false),
        (true, true),
        "control: no update held → both verify"
    );
}

/// ⛔ **Two heads determine nothing** (DRAFT 14 §4) — two verifying publishes
/// that supersede one publish, including when both name the same set.
#[test]
fn item41_two_heads_are_a_fork() {
    let mut h = Harness::new();
    h.add_peer("f");
    let q = h.add_quorum(&["f"], 1, None);
    let p = add_publish(&mut h, q, &["f"], 1, None, &["f"]);
    match crate::publish_head(&q, None, &h.ctx()) {
        crate::PublishHead::Head(head, _) => assert_eq!(head, p.0),
        other => panic!("one publish is the head, got {other:?}"),
    }
    let handle_f = h.peer("f");
    let a = add_publish_naming(&mut h, q, &["f"], 1, Some(p.0), Some(handle_f), &["f"]);
    let b = add_publish(&mut h, q, &["f"], 1, Some(p.0), &["f"]);
    assert!(publish_ok(&h, &a) && publish_ok(&h, &b), "both verify");
    match crate::publish_head(&q, None, &h.ctx()) {
        crate::PublishHead::Forked(heads) => {
            let mut want = vec![a.0, b.0];
            want.sort_by_key(|x| x.to_bytes());
            assert_eq!(heads, want);
        }
        other => panic!("two heads naming the same set are a fork, got {other:?}"),
    }
}

/// ⛔ **A publish continues only an UNREVOKED predecessor** (item 41 clause
/// 2, item 33). Q = [F]; P0 names [F] (anchored); P1 supersedes P0, names [X],
/// signed by F → verifies by continuing. Q revokes P0, signed by P0's keys →
/// P1 no longer verifies.
#[test]
fn item41_a_revoked_predecessor_continues_nothing() {
    let mut h = Harness::new();
    h.add_peer("f");
    h.add_peer("x");
    let q = h.add_quorum(&["f"], 1, None);
    let p0 = add_publish(&mut h, q, &["f"], 1, None, &["f"]);
    let p1 = add_publish(&mut h, q, &["x"], 1, Some(p0.0), &["f"]);
    assert!(
        publish_ok(&h, &p1),
        "continues an anchored, unrevoked publish"
    );
    add_revocation(&mut h, q, p0.0, &["f"]);
    assert!(
        !publish_ok(&h, &p1),
        "its predecessor is revoked → not valid"
    );
}

/// ⛔ **A revoked publish verifies and is NOT a head** (companion DRAFT 15
/// item 50). Q = [F]; P1 names [F]; P2 supersedes P1, naming [X] (a different
/// set, or P3 below would BE P2 — go's trap); Q revokes P2 → P2 still
/// verifies, P1 stays superseded, and the chain has no head. P3 continuing
/// P1 then IS the head — not a fork, because the revoked P2 is not a head.
#[test]
fn item50_a_revoked_publish_is_not_a_head() {
    let mut h = Harness::new();
    h.add_peer("f");
    h.add_peer("x");
    h.add_peer("y");
    let q = h.add_quorum(&["f"], 1, None);
    let p1 = add_publish(&mut h, q, &["f"], 1, None, &["f"]);
    let p2 = add_publish(&mut h, q, &["x"], 1, Some(p1.0), &["f"]);
    match crate::publish_head(&q, None, &h.ctx()) {
        crate::PublishHead::Head(head, _) => assert_eq!(head, p2.0, "control: P2 heads"),
        other => panic!("P2 is the head before it is revoked, got {other:?}"),
    }
    assert!(
        !crate::publish_is_revoked(&p2.0, &h.ctx()),
        "control: not revoked yet"
    );
    // Revoking a publish takes K of its own snapshot (items 26, 33): P2's [X].
    add_revocation(&mut h, q, p2.0, &["x"]);
    assert!(crate::publish_is_revoked(&p2.0, &h.ctx()), "Q revoked P2");
    assert!(publish_ok(&h, &p2), "a revoked publish still verifies");
    assert!(
        matches!(
            crate::publish_head(&q, None, &h.ctx()),
            crate::PublishHead::None
        ),
        "P2 is not a head and P1 stays superseded: no head"
    );
    let p3 = add_publish(&mut h, q, &["y"], 1, Some(p1.0), &["f"]);
    assert_ne!(p3.0, p2.0, "fixture: P3 is not P2");
    match crate::publish_head(&q, None, &h.ctx()) {
        crate::PublishHead::Head(head, _) => assert_eq!(head, p3.0),
        other => panic!("P3 continuing P1 is the head, not a fork, got {other:?}"),
    }
}

/// ⛔ **The keeper keeps the predecessor's keys and, for a publish naming C,
/// C's** (item 41, *"who reads it"*). After U → [N]: a successor of P naming
/// [N] entitles F (P's keys) and N (C); a first publish naming a set that is
/// not C entitles nobody.
#[test]
fn item41_a_keeper_keeps_both_sets_for_a_successor_naming_c() {
    let mut h = Harness::new();
    h.add_peer("f");
    h.add_peer("n");
    let q = h.add_quorum(&["f"], 1, None);
    let p = add_publish(&mut h, q, &["f"], 1, None, &["f"]);
    h.add_quorum_update(q, &["n"], 1, None, &["f"]);
    let (_, successor) = add_publish(&mut h, q, &["n"], 1, Some(p.0), &[]);
    let mut got = crate::helpers::entitled_signers(&successor, &h.ctx());
    got.sort_by_key(|x| x.to_bytes());
    let mut want = vec![h.peer("f"), h.peer("n")];
    want.sort_by_key(|x| x.to_bytes());
    assert_eq!(got, want);
    let handle_n = h.peer("n");
    let (_, stale) = add_publish_naming(&mut h, q, &["f"], 1, None, Some(handle_n), &[]);
    // Its `published_handle` only (companion DRAFT 15 item 54): the handle's
    // signature is what seeds a contact, and the keeper runs before anyone
    // knows whether this publish heads its chain.
    assert_eq!(
        crate::helpers::entitled_signers(&stale, &h.ctx()),
        vec![handle_n],
        "a first publish not naming C entitles nobody but its handle"
    );
}

// ===========================================================================
// Companion DRAFT 14 items 44 and 47 — what `:update`/`:publish` name, and
// QUORUM's two new rows
// ===========================================================================

fn handler_for(h: &Harness) -> crate::QuorumHandler {
    crate::QuorumHandler::new(
        h.content_store.clone(),
        h.location_index.clone(),
        h.attestation_index.clone(),
        h.resolver_registry.clone(),
        h.signer_set_cache.clone(),
        "test".to_string(),
    )
}

fn status_code(r: &entity_handler::HandlerResult) -> (u32, Option<String>) {
    let v: Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    let code = v
        .into_map()
        .ok()
        .and_then(|m| field(&m, "code").and_then(|c| c.as_text().map(str::to_string)));
    (r.status, code)
}

fn update_params(q: &Hash, to: &Hash) -> Vec<(Value, Value)> {
    vec![
        (
            text("new_signers"),
            Value::Array(vec![Value::Bytes(to.to_bytes().to_vec())]),
        ),
        (text("new_threshold"), entity_ecf::integer(1)),
        (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec())),
    ]
}

/// ⛔ **`:update` and `:publish` name the quorum, and the handler compares**
/// (item 44). A resource naming another quorum → `400 invalid_request`, and
/// nothing binds. **Control:** naming Q → `200`.
#[tokio::test]
async fn item44_update_and_publish_refuse_a_resource_naming_another_quorum() {
    use entity_handler::Handler;
    let mut h = Harness::new();
    h.add_peer("f");
    h.add_peer("n");
    let q = h.add_quorum(&["f"], 1, None);
    let other = h.add_quorum(&["n"], 1, None);
    let handler = handler_for(&h);
    let before = h.location_index.list("/").len();
    let wrong = quorum_op_ctx(
        "update",
        update_params(&q, &h.peer("n")),
        Some(format!("/test/{}", path_quorum(&other))),
    );
    let r = handler.handle(&wrong).await.unwrap();
    assert_eq!(status_code(&r), (400, Some("invalid_request".into())));
    let publish = quorum_op_ctx(
        "publish",
        vec![
            (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec())),
            (
                text("signers"),
                Value::Array(vec![Value::Bytes(h.peer("f").to_bytes().to_vec())]),
            ),
            (text("threshold"), entity_ecf::integer(1)),
        ],
        Some(format!("/test/{}", path_quorum(&other))),
    );
    let r = handler.handle(&publish).await.unwrap();
    assert_eq!(status_code(&r), (400, Some("invalid_request".into())));
    assert_eq!(h.location_index.list("/").len(), before, "nothing bound");
    let right = quorum_op_ctx(
        "update",
        update_params(&q, &h.peer("n")),
        Some(format!("/test/{}", path_quorum(&q))),
    );
    assert_eq!(handler.handle(&right).await.unwrap().status, 200, "control");
}

/// ⛔ **`404 quorum_not_found`** (item 47) — `:update`, `:publish` and
/// `:verify` naming a quorum this peer does not hold. `:update` answered
/// `200` and BOUND an event under the absent quorum (go's DRAFT 14 row,
/// measured at our `32f0a32`).
#[tokio::test]
async fn item47_an_absent_quorum_is_404_quorum_not_found() {
    use entity_handler::Handler;
    let mut h = Harness::new();
    h.add_peer("f");
    let handler = handler_for(&h);
    let absent = Hash::from_bytes(&[[0u8].as_slice(), &[7u8; 32]].concat()).unwrap();
    let at = Some(format!("/test/{}", path_quorum(&absent)));
    let want = (404, Some("quorum_not_found".to_string()));
    let r = handler
        .handle(&quorum_op_ctx(
            "update",
            update_params(&absent, &h.peer("f")),
            at.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(status_code(&r), want, ":update");
    assert!(
        h.location_index.list("/").is_empty(),
        "nothing bound under it"
    );
    let publish = vec![
        (text("quorum_id"), Value::Bytes(absent.to_bytes().to_vec())),
        (
            text("signers"),
            Value::Array(vec![Value::Bytes(h.peer("f").to_bytes().to_vec())]),
        ),
        (text("threshold"), entity_ecf::integer(1)),
    ];
    let r = handler
        .handle(&quorum_op_ctx("publish", publish, at))
        .await
        .unwrap();
    assert_eq!(status_code(&r), want, ":publish");
    let verify = vec![
        (
            text("entity_hash"),
            Value::Bytes(Hash::zero().to_bytes().to_vec()),
        ),
        (text("quorum_id"), Value::Bytes(absent.to_bytes().to_vec())),
    ];
    let r = handler
        .handle(&quorum_op_ctx("verify", verify, None))
        .await
        .unwrap();
    assert_eq!(status_code(&r), want, ":verify");
}

/// ⛔ **`quorum_resolver_unavailable`** (item 47): a quorum in an unregistered
/// mode — `:publish` → `400 quorum_resolver_unavailable`; `:verify` → `200
/// {valid: false, signed_by: [], reason: "quorum_resolver_unavailable"}`, a
/// read, as it answers a fork.
#[tokio::test]
async fn item47_an_unregistered_mode_is_quorum_resolver_unavailable() {
    use entity_handler::Handler;
    let mut h = Harness::new();
    h.add_peer("f");
    let q = h.add_quorum(&["f"], 1, Some("no-such-mode"));
    let handler = handler_for(&h);
    let publish = vec![
        (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec())),
        (
            text("signers"),
            Value::Array(vec![Value::Bytes(h.peer("f").to_bytes().to_vec())]),
        ),
        (text("threshold"), entity_ecf::integer(1)),
    ];
    let r = handler
        .handle(&quorum_op_ctx(
            "publish",
            publish,
            Some(format!("/test/{}", path_quorum(&q))),
        ))
        .await
        .unwrap();
    assert_eq!(
        status_code(&r),
        (400, Some("quorum_resolver_unavailable".into()))
    );
    let verify = vec![
        (
            text("entity_hash"),
            Value::Bytes(Hash::zero().to_bytes().to_vec()),
        ),
        (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec())),
    ];
    let r = handler
        .handle(&quorum_op_ctx("verify", verify, None))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "a read, not a refusal");
    let m = result_map(&r);
    assert_eq!(field(&m, "valid"), Some(&Value::Bool(false)));
    assert_eq!(field(&m, "signed_by"), Some(&Value::Array(vec![])));
    assert_eq!(
        field(&m, "reason"),
        Some(&text("quorum_resolver_unavailable"))
    );
}

fn add_statement(
    h: &mut Harness,
    q: Hash,
    attested: Hash,
    kind: &str,
    supersedes: Option<Hash>,
    signers: &[&str],
) -> (Hash, AttestationData) {
    let att = AttestationData {
        attesting: q,
        attested,
        properties: vec![(text("kind"), text(kind))],
        supersedes,
        not_before: None,
        expires_at: None,
    };
    let entity = att.to_entity().unwrap();
    let hash = entity.content_hash;
    h.content_store.put(entity).unwrap();
    h.attestation_index.insert(hash, att.clone());
    h.sign_with(&hash, signers);
    (hash, att)
}

/// ⛔ T-1b (`POST-0.8.3.31-A` DRAFT 2 §4, E8; DRAFT 2 §5's rows). Q{a} →
/// U₁{b} → U₂{c}. Case 3 judged ANY statement naming an own event in
/// `supersedes` by that event's set, so the retired set b signed anything as
/// Q by writing `supersedes: U₁`. Only a `quorum-update` or a revocation is
/// judged by an old event's set; any other kind is the current set's.
#[test]
fn t1b_a_retired_set_cannot_sign_an_app_statement_as_the_quorum() {
    let mut h = Harness::new();
    for n in ["a", "b", "c"] {
        h.add_peer(n);
    }
    let q = h.add_quorum(&["a"], 1, None);
    let u1 = h.add_quorum_update(q, &["b"], 1, None, &["a"]);
    h.add_quorum_update(q, &["c"], 1, Some(u1), &["b"]);
    assert_eq!(set_names(&h, &q), ["c"]);

    let (bh, b_stmt) = add_statement(&mut h, q, q, "app/claim", Some(u1), &["b"]);
    assert!(
        !entity_attestation::verify_attestation_signature(&bh, &b_stmt, &h.ctx().attestation_ctx()),
        "retired b, naming U₁, is not Q"
    );
    // Control: the current set signs the same shape and it is Q's statement.
    let (ch, c_stmt) = add_statement(&mut h, q, q, "app/claim", Some(u1), &["c"]);
    assert!(
        entity_attestation::verify_attestation_signature(&ch, &c_stmt, &h.ctx().attestation_ctx()),
        "case 5: the current set c"
    );
    assert_eq!(
        set_names(&h, &q),
        ["c"],
        "and neither statement moves the set"
    );
}

/// T-1b's revocation half and go's class 1 (11-06-b §3 row 1): a revocation
/// of U₂ carrying `supersedes: U₁` is judged by U₂'s set (`attested`), never
/// U₁'s. Retired b's is refused and the set stays [c]; c's counts and the
/// set hands back to [b].
#[test]
fn t1b_a_revocation_is_judged_by_what_it_revokes_not_what_it_supersedes() {
    let mut h = Harness::new();
    for n in ["a", "b", "c"] {
        h.add_peer(n);
    }
    let q = h.add_quorum(&["a"], 1, None);
    let u1 = h.add_quorum_update(q, &["b"], 1, None, &["a"]);
    let u2 = h.add_quorum_update(q, &["c"], 1, Some(u1), &["b"]);
    add_statement(
        &mut h,
        q,
        u2,
        entity_attestation::KIND_REVOCATION,
        Some(u1),
        &["b"],
    );
    assert_eq!(set_names(&h, &q), ["c"], "retired b cannot revoke U₂");
    add_statement(
        &mut h,
        q,
        u2,
        entity_attestation::KIND_REVOCATION,
        Some(u1),
        &["c"],
    );
    assert_eq!(set_names(&h, &q), ["b"], "control: U₂'s own set revokes it");
}

/// E9: the walk reads only `quorum-update` statements, on every link. Once
/// T-1b sends a non-update statement to case 5, the CURRENT set can sign one
/// that names the head in `supersedes` and it verifies as Q's — so the walk
/// must not take it as a successor. Driven at the head (U₂), where a filter
/// applied only to the first link would not reach.
#[test]
fn e9_a_valid_non_update_statement_naming_the_head_is_not_a_link() {
    let mut h = Harness::new();
    for n in ["a", "b", "c"] {
        h.add_peer(n);
    }
    let q = h.add_quorum(&["a"], 1, None);
    let u1 = h.add_quorum_update(q, &["b"], 1, None, &["a"]);
    let u2 = h.add_quorum_update(q, &["c"], 1, Some(u1), &["b"]);
    let (jh, junk) = add_statement(&mut h, q, q, "test-junk", Some(u2), &["c"]);
    assert!(
        entity_attestation::verify_attestation_signature(&jh, &junk, &h.ctx().attestation_ctx()),
        "fixture: the junk is a valid statement of Q (case 5)"
    );
    assert_eq!(set_names(&h, &q), ["c"], "and it is not a successor of U₂");
}

/// ⛔ **An entitled signer's identity that is held and cannot be read is not
/// an absent one** (PLAN-2026-11-18-a step 3). `:update` carrying F's
/// signature, F's identity NOT carried and unreadable in the store: read with
/// `get`, the identity was `None`, F's signature was silently not kept, and
/// the update bound with `200` and never took effect. Now `(500,
/// storage_error)`, and the update is not bound.
#[tokio::test]
async fn an_unreadable_entitled_signer_identity_is_a_storage_error_not_an_update_that_keeps_nothing(
) {
    use entity_handler::{Handler, HandlerContext};
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let mut h = Harness::over(cold.clone());
    h.add_peer("f");
    h.add_peer("n");
    let q = h.add_quorum(&["f"], 1, None);
    cold.make_unreadable(h.peer("f"));
    let handler = crate::QuorumHandler::new(
        h.content_store.clone(),
        h.location_index.clone(),
        h.attestation_index.clone(),
        h.resolver_registry.clone(),
        h.signer_set_cache.clone(),
        "test".to_string(),
    );
    let n = h.peer("n");
    let mut props = vec![
        (text("kind"), text(KIND_QUORUM_UPDATE)),
        (
            text("new_signers"),
            Value::Array(vec![Value::Bytes(n.to_bytes().to_vec())]),
        ),
        (text("new_threshold"), entity_ecf::integer(1)),
    ];
    props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
    let update = AttestationData {
        attesting: q,
        attested: q,
        properties: props,
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let u_hash = update.to_entity().unwrap().content_hash;
    let kp = h.keypairs.get("f").unwrap();
    let sig = SignatureData {
        target: u_hash,
        signer: h.peer("f"),
        signature: kp.sign(&u_hash.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap();
    // F's signature is carried; F's identity is not.
    let included = HashMap::from([(sig.content_hash, sig)]);
    let params = entity_entity::Entity::new(
        "test/params",
        entity_ecf::to_ecf(&Value::Map(vec![
            (
                text("new_signers"),
                Value::Array(vec![Value::Bytes(n.to_bytes().to_vec())]),
            ),
            (text("new_threshold"), entity_ecf::integer(1)),
            (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec())),
        ])),
    )
    .unwrap();
    let ctx = HandlerContext {
        handler_grant: None,
        caller_capability: None,
        principal_capability: None,
        serve_bound: None,
        peer_root: true,
        execute: entity_entity::Entity::new("test/execute", vec![0xa0]).unwrap(),
        params,
        pattern: String::new(),
        suffix: String::new(),
        resource_target: Some(entity_capability::ResourceTarget {
            targets: vec![format!("/test/{}", path_quorum(&q))],
            exclude: vec![],
        }),
        author: None,
        request_id: String::new(),
        operation: "update".to_string(),
        execute_fn: None,
        included,
        matching_grant: None,
        capability_hash: None,
        handler_grant_hash: None,
        bounds: None,
        is_external: false,
        reactive_trigger: false,
        session_peer_id: None,
        admit_carried: None,
    };
    let result = handler.handle(&ctx).await.unwrap();
    let code = entity_handler::decode_error_entity(&result.result).and_then(|(c, _)| c);
    assert_eq!(
        (result.status, code.as_deref()),
        (500, Some("storage_error")),
        "a failed read of F's identity was answered as no identity"
    );
    assert!(
        h.attestation_index.get(&u_hash).is_none(),
        "nothing is bound on a failed read"
    );
}

// ---------------------------------------------------------------------------
// PLAN-2026-11-18-a step 4: the write path can wait
// ---------------------------------------------------------------------------

/// ⛔ **`:create` and `:update` whose bind did not commit answer the store's
/// failure, never `200`.** The handler binds through the peer's pipeline; the
/// pipeline cannot read the binding it would replace under
/// `system/quorum/`, so it refuses (`500 storage_error`, nothing bound, the
/// update not indexed). The synchronous `set` had no answer to give.
#[tokio::test]
async fn step4_a_create_or_update_whose_bind_does_not_commit_is_a_storage_error() {
    use entity_handler::Handler;
    let pid = Keypair::from_seed([0x71; 32]).peer_id().to_string();
    let mut h = Harness::new();
    let unreadable: Arc<dyn LocationIndex> = Arc::new(entity_store::testing::UnreadableUnder::new(
        format!("/{pid}/system/quorum/"),
    ));
    h.location_index = unreadable.clone();
    h.add_peer("f");
    h.add_peer("n");
    let pipeline = Arc::new(entity_store::NotifyingLocationIndex::new(
        unreadable.clone(),
        Arc::new(|_| {}),
    ));
    let handler = crate::QuorumHandler::new(
        h.content_store.clone(),
        pipeline.clone(),
        h.attestation_index.clone(),
        h.resolver_registry.clone(),
        h.signer_set_cache.clone(),
        pid.clone(),
    )
    .with_pipeline(pipeline);

    // :create
    let q = QuorumData {
        signers: vec![h.peer("f")],
        threshold: 1,
        signer_resolution: None,
        name: None,
        metadata: None,
    };
    let q_entity = q.to_entity().unwrap();
    let q_hash = q_entity.content_hash;
    let q_path = format!("/{pid}/{}", path_quorum(&q_hash));
    let create = quorum_op_ctx(
        "create",
        vec![
            (
                text("signers"),
                Value::Array(vec![Value::Bytes(h.peer("f").to_bytes().to_vec())]),
            ),
            (text("threshold"), entity_ecf::integer(1)),
        ],
        Some(q_path.clone()),
    );
    let r = handler.handle(&create).await.unwrap();
    assert_eq!(
        status_code(&r),
        (500, Some("storage_error".into())),
        ":create — a bind that did not commit was answered as a created quorum"
    );
    assert_eq!(unreadable.get(&q_path), None, "nothing is bound");

    // :update, over a quorum bound (and readable to the synchronous walk).
    h.content_store.put(q_entity).unwrap();
    unreadable.set(&q_path, q_hash);
    let before = unreadable.list("/").len();
    let r = handler
        .handle(&quorum_op_ctx(
            "update",
            update_params(&q_hash, &h.peer("n")),
            Some(q_path.clone()),
        ))
        .await
        .unwrap();
    assert_eq!(
        status_code(&r),
        (500, Some("storage_error".into())),
        ":update — a bind that did not commit was answered as an update"
    );
    assert_eq!(unreadable.list("/").len(), before, "nothing is bound");
    assert!(
        h.attestation_index
            .lookup_by_kind(KIND_QUORUM_UPDATE)
            .is_empty(),
        "an update that did not bind is not indexed"
    );
}

/// ⛔ **The keeper's AWAITED form keeps what the synchronous form keeps**
/// (step 4, rule 2: one decision, two roads). G = [F]; an update of G to [N]
/// signed by F arrives by an awaited carrying write (`set_carrying_async`, the
/// road `tree:merge` takes now) carrying F's signature and identity →
/// afterwards G's set is [N] with nothing carried: F's signature was kept.
/// Control: nothing carried → nothing kept → G is still [F].
#[tokio::test]
async fn step4_the_keepers_awaited_form_keeps_a_synced_updates_signature() {
    use entity_store::WritePipeline as _;
    for carry in [true, false] {
        let pid = Keypair::from_seed([0x72; 32]).peer_id().to_string();
        let mut h = Harness::new();
        h.add_peer("f");
        h.add_peer("n");
        let q = QuorumData {
            signers: vec![h.peer("f")],
            threshold: 1,
            signer_resolution: None,
            name: None,
            metadata: None,
        };
        let q_entity = q.to_entity().unwrap();
        let g = q_entity.content_hash;
        h.content_store.put(q_entity).unwrap();
        h.location_index
            .set(&format!("/{pid}/{}", path_quorum(&g)), g);
        let d = Arc::new(entity_store::NotifyingLocationIndex::new(
            h.location_index.clone(),
            Arc::new(|_| {}),
        ));
        d.register_hook(Arc::new(entity_attestation::AttestationIndexHook::new(
            h.attestation_index.clone(),
            h.content_store.clone(),
            pid.clone(),
        )));
        let keeper = Arc::new(
            crate::QuorumHandler::new(
                h.content_store.clone(),
                d.clone(),
                h.attestation_index.clone(),
                h.resolver_registry.clone(),
                h.signer_set_cache.clone(),
                pid.clone(),
            )
            .with_pipeline(d.clone()),
        );
        d.register_pre_bind_hook(keeper);
        let n = h.peer("n");
        let mut props = vec![
            (text("kind"), text(KIND_QUORUM_UPDATE)),
            (
                text("new_signers"),
                Value::Array(vec![Value::Bytes(n.to_bytes().to_vec())]),
            ),
            (text("new_threshold"), entity_ecf::integer(1)),
        ];
        props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
        let update = AttestationData {
            attesting: g,
            attested: g,
            properties: props,
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        let u_entity = update.to_entity().unwrap();
        let u = u_entity.content_hash;
        h.content_store.put(u_entity).unwrap();
        let mut carried = HashMap::new();
        if carry {
            let kp = h.keypairs.get("f").unwrap();
            let sig = SignatureData {
                target: u,
                signer: h.peer("f"),
                signature: kp.sign(&u.to_bytes()).to_vec(),
            }
            .to_entity()
            .unwrap();
            carried.insert(sig.content_hash, sig);
            let id = kp.peer_entity().unwrap();
            carried.insert(id.content_hash, id);
        }
        let r = d
            .set_carrying_async(
                &format!("/{pid}/{}", path_quorum_event(&g, &u)),
                u,
                Default::default(),
                &carried,
                &std::collections::HashSet::from([u]),
            )
            .await;
        assert!(r.binding_committed);
        h.signer_set_cache.invalidate(&g);
        let set = current_signer_set(&g, &h.ctx()).unwrap();
        assert_eq!(
            set.signers == vec![n],
            carry,
            "carried = {carry}: the awaited keeper kept F's signature, so the update took effect"
        );
    }
}

// ---------------------------------------------------------------------------
// PLAN-2026-11-18-a step 5 (d1): the verification stack reads ahead
// ---------------------------------------------------------------------------

/// The signature entity `name` made over `target` in [`Harness::sign_with`].
fn signature_entity_hash(h: &Harness, name: &str, target: &Hash) -> Hash {
    SignatureData {
        target: *target,
        signer: h.peer(name),
        signature: h.keypairs[name].sign(&target.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap()
    .content_hash
}

/// ⛔ **A quorum entity this peer holds and cannot read is `500
/// storage_error`, never `404 quorum_not_found`** (step 5 (d1)) — on
/// `:update`, `:publish` and `:verify`. `is_quorum_id` and `load_quorum` read
/// it with `get`, so a failed read was *no quorum here*. Control: readable,
/// the three answer as for a held quorum.
#[tokio::test]
async fn an_unreadable_quorum_entity_is_a_storage_error_not_quorum_not_found() {
    use entity_handler::Handler;
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let mut h = Harness::over(cold.clone());
    h.add_peer("f");
    let q = h.add_quorum(&["f"], 1, None);
    let handler = handler_for(&h);
    let at = Some(format!("/test/{}", path_quorum(&q)));
    let publish = || {
        vec![
            (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec())),
            (
                text("signers"),
                Value::Array(vec![Value::Bytes(h.peer("f").to_bytes().to_vec())]),
            ),
            (text("threshold"), entity_ecf::integer(1)),
        ]
    };
    let verify = || {
        vec![
            (
                text("entity_hash"),
                Value::Bytes(Hash::zero().to_bytes().to_vec()),
            ),
            (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec())),
        ]
    };
    let r = handler
        .handle(&quorum_op_ctx("verify", verify(), None))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "control: :verify over a held quorum");

    cold.make_unreadable(q);
    let want = (500, Some("storage_error".to_string()));
    let r = handler
        .handle(&quorum_op_ctx(
            "update",
            update_params(&q, &h.peer("f")),
            at.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(status_code(&r), want, ":update");
    let r = handler
        .handle(&quorum_op_ctx("publish", publish(), at))
        .await
        .unwrap();
    assert_eq!(status_code(&r), want, ":publish");
    let r = handler
        .handle(&quorum_op_ctx("verify", verify(), None))
        .await
        .unwrap();
    assert_eq!(status_code(&r), want, ":verify");
}

/// ⛔ **A quorum LISTING that cannot be read is `500 storage_error`, never
/// `404 quorum_not_found`** (step 5 (d2)). `is_quorum_id` and `load_quorum`
/// find a quorum by listing the tree; the listing was the synchronous
/// `LocationIndex::list`, outside the read-ahead, so a medium whose listing
/// failed answered *not a quorum* — a failed read read as absence. Now the
/// listing is read ahead through `scan_all`. Over an index whose waiting
/// reads fail under `system/quorum/` (its synchronous reads still answer):
/// `:update`, `:publish` and `:verify` refuse `(500, storage_error)`.
/// Control: the same index readable, `:verify` answers for a held quorum.
#[tokio::test]
async fn an_unreadable_quorum_listing_is_a_storage_error_not_quorum_not_found() {
    use entity_handler::Handler;
    let unreadable = Arc::new(entity_store::testing::UnreadableUnder::new(
        "/test/system/quorum/",
    ));
    unreadable.set_armed(false);
    let mut h = Harness::new();
    h.location_index = unreadable.clone();
    h.add_peer("f");
    let q = h.add_quorum(&["f"], 1, None);
    let handler = handler_for(&h);
    let at = Some(format!("/test/{}", path_quorum(&q)));
    let verify = || {
        vec![
            (
                text("entity_hash"),
                Value::Bytes(Hash::zero().to_bytes().to_vec()),
            ),
            (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec())),
        ]
    };
    let r = handler
        .handle(&quorum_op_ctx("verify", verify(), None))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "control: :verify over a held quorum");

    unreadable.set_armed(true);
    let want = (500, Some("storage_error".to_string()));
    let r = handler
        .handle(&quorum_op_ctx(
            "update",
            update_params(&q, &h.peer("f")),
            at.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(status_code(&r), want, ":update");
    let publish = vec![
        (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec())),
        (
            text("signers"),
            Value::Array(vec![Value::Bytes(h.peer("f").to_bytes().to_vec())]),
        ),
        (text("threshold"), entity_ecf::integer(1)),
    ];
    let r = handler
        .handle(&quorum_op_ctx("publish", publish, at))
        .await
        .unwrap();
    assert_eq!(status_code(&r), want, ":publish");
    let r = handler
        .handle(&quorum_op_ctx("verify", verify(), None))
        .await
        .unwrap();
    assert_eq!(status_code(&r), want, ":verify");
}

/// ⛔ **A signature on the quorum's chain that cannot be read is `500
/// storage_error`, never a link that does not count** (step 5 (d1)). U1
/// moves Q to {n}, signed by f; f's signature is held and unreadable.
/// `current_signer_set` and the keeper read it with `get`, so U1 silently
/// stopped being a link: `:publish` was judged against Q's entity set, a
/// successor publish kept for the wrong set and bound, `:verify` counted for
/// the wrong set. Each is now the store's answer, and nothing binds.
#[tokio::test]
async fn an_unreadable_signature_on_the_chain_is_a_storage_error_not_a_set() {
    use entity_handler::Handler;
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let mut h = Harness::over(cold.clone());
    h.add_peer("f");
    h.add_peer("n");
    let q = h.add_quorum(&["f"], 1, None);
    let u1 = h.add_quorum_update(q, &["n"], 1, None, &["f"]);
    let handler = handler_for(&h);
    let at = Some(format!("/test/{}", path_quorum(&q)));
    cold.make_unreadable(signature_entity_hash(&h, "f", &u1));
    let want = (500, Some("storage_error".to_string()));
    let before = h.location_index.list("/").len();

    // It names the set U1 puts in effect, {n}: read as Q's entity set {f},
    // the initial check refused it `400` instead.
    let publish = vec![
        (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec())),
        (
            text("signers"),
            Value::Array(vec![Value::Bytes(h.peer("n").to_bytes().to_vec())]),
        ),
        (text("threshold"), entity_ecf::integer(1)),
    ];
    let r = handler
        .handle(&quorum_op_ctx("publish", publish, at.clone()))
        .await
        .unwrap();
    assert_eq!(status_code(&r), want, ":publish's signer set");

    // A successor publish skips the initial check; its keeper selects the
    // entitled signers from the set in effect, which reads U1's signature.
    let successor = vec![
        (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec())),
        (
            text("signers"),
            Value::Array(vec![Value::Bytes(h.peer("n").to_bytes().to_vec())]),
        ),
        (
            text("supersedes"),
            Value::Bytes(Hash::zero().to_bytes().to_vec()),
        ),
        (text("threshold"), entity_ecf::integer(1)),
    ];
    let r = handler
        .handle(&quorum_op_ctx("publish", successor, at))
        .await
        .unwrap();
    assert_eq!(
        status_code(&r),
        want,
        "a successor :publish's entitled signers"
    );

    let verify = vec![
        (text("entity_hash"), Value::Bytes(u1.to_bytes().to_vec())),
        (text("quorum_id"), Value::Bytes(q.to_bytes().to_vec())),
    ];
    let r = handler
        .handle(&quorum_op_ctx("verify", verify, None))
        .await
        .unwrap();
    assert_eq!(status_code(&r), want, ":verify's count");
    assert_eq!(h.location_index.list("/").len(), before, "nothing bound");
}

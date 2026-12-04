//! Cross-impl test vectors for EXTENSION-QUORUM v1.0.
//!
//! - TV-Q1 through TV-Q5 — pluggable signer-resolution fail-closed (§5.3.1)
//! - TV-Q6 through TV-Q9 — `is_quorum_id` (§4.3)
//! - TV-QF12 through TV-QF15 — `current_signer_set` cache invalidation (§4.2.1)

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

impl Harness {
    fn new() -> Self {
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
            content_store: Arc::new(MemoryContentStore::new()),
            location_index: Arc::new(MemoryLocationIndex::new()),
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
            content_store: &self.content_store,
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
        peer_root: false,
        execute: entity_entity::Entity::new("test/execute", vec![0xa0]).unwrap(),
        params,
        pattern: String::new(),
        suffix: String::new(),
        resource_target: Some(entity_capability::ResourceTarget {
            targets: vec![format!("/test/{}", path_quorum_event(&q, &u_hash))],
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
        peer_root: false,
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
        Some(format!("/test/{}", path_quorum_event(&q, &Hash::zero()))),
    );
    let refused = handler.handle(&publish).await.unwrap();
    assert_eq!(refused.status, 409);
    let err: Value = ciborium::from_reader(refused.result.data.as_slice()).unwrap();
    let em = err.into_map().unwrap();
    assert_eq!(field(&em, "code"), Some(&text("quorum_chain_forked")));
}

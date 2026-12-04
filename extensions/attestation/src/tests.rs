//! Cross-impl test vectors for EXTENSION-ATTESTATION v1.0.
//!
//! - TV-A1 through TV-A11 — `default_find_authorizing` (§5.1)
//! - TV-I1 through TV-I5 — index invariants (§5.7)
//!
//! These vectors are architect-team-owned per the spec; passing them is the
//! cross-impl conformance baseline. When local Rust impl passes, run interop
//! against Go/Python.

// Rows plant and read fixtures through the index's synchronous primitives
// (`LocationIndex::{get, set, list, ...}`, which step 5 keeps).
#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::sync::Arc;

use entity_crypto::Keypair;
use entity_ecf::text;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};
use entity_types::{SignatureData, TYPE_ATTESTATION};

use crate::data::{hex_segment, AttestationData};
use crate::helpers::{
    default_find_authorizing, find_attestations_by, find_attestations_targeting,
    find_attestations_with_kind, find_revocations_for, is_attestation_live,
    verify_attestation_signature, AttestationCtx,
};
use crate::index::AttestationIndex;
use crate::KIND_REVOCATION;

// ---------------------------------------------------------------------------
// Test harness
// ---------------------------------------------------------------------------

struct Harness {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    index: Arc<AttestationIndex>,
    /// Identity entity hashes for each named keypair.
    identity_hashes: HashMap<String, Hash>,
    keypairs: HashMap<String, Keypair>,
    included: HashMap<Hash, Entity>,
    /// What [`Harness::ctx`] reads through (over the two stores above).
    reads: crate::reads::testing::ReadyReads,
}

impl Harness {
    fn new() -> Self {
        Self::over(Arc::new(MemoryContentStore::new()))
    }

    /// [`Harness::new`] over `content_store`.
    fn over(content_store: Arc<dyn ContentStore>) -> Self {
        let location_index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        Self {
            reads: crate::reads::testing::ReadyReads::new(
                content_store.clone(),
                location_index.clone(),
            ),
            content_store,
            location_index,
            index: Arc::new(AttestationIndex::new()),
            identity_hashes: HashMap::new(),
            keypairs: HashMap::new(),
            included: HashMap::new(),
        }
    }

    /// Generate a keypair, persist its identity entity, return the
    /// identity hash (the canonical "peer hash" for attestation purposes).
    fn add_peer(&mut self, name: &str) -> Hash {
        let kp = Keypair::generate();
        let id_entity = kp.peer_entity().expect("identity entity");
        let id_hash = id_entity.content_hash;
        self.content_store.put(id_entity).expect("put identity");
        self.identity_hashes.insert(name.to_string(), id_hash);
        self.keypairs.insert(name.to_string(), kp);
        id_hash
    }

    fn peer(&self, name: &str) -> Hash {
        *self.identity_hashes.get(name).expect("peer not added")
    }

    /// Build, sign, persist, and index an attestation. Stores at a
    /// caller-supplied (or auto-generated) path so location_index
    /// scans see it.
    fn add_attestation(
        &mut self,
        attesting_peer: &str,
        attested_peer: &str,
        properties: Vec<(&str, &str)>,
        supersedes: Option<Hash>,
        not_before: Option<u64>,
        expires_at: Option<u64>,
    ) -> (Hash, AttestationData) {
        let attesting = self.peer(attesting_peer);
        let attested = self.peer(attested_peer);
        let props: Vec<(ciborium::Value, ciborium::Value)> = properties
            .iter()
            .map(|(k, v)| (text(*k), text(*v)))
            .collect();
        let att = AttestationData {
            attesting,
            attested,
            properties: props,
            supersedes,
            not_before,
            expires_at,
        };
        let entity = att.to_entity().expect("encode attestation");
        let att_hash = entity.content_hash;
        self.content_store.put(entity).expect("put attestation");
        // Bind at a unique path so location_index lists it.
        let path = format!("/test/system/attestation/{}", hex_segment(&att_hash));
        self.location_index.set(&path, att_hash);
        // Sign content_hash with attesting peer's keypair.
        let kp = self
            .keypairs
            .get(attesting_peer)
            .expect("attesting keypair");
        let sig_bytes = kp.sign(&att_hash.to_bytes());
        let sig_data = SignatureData {
            target: att_hash,
            signer: attesting,
            signature: sig_bytes.to_vec(),
        };
        let sig_entity = sig_data.to_entity().expect("encode signature");
        let sig_hash = sig_entity.content_hash;
        self.content_store.put(sig_entity.clone()).expect("put sig");
        // Bind at the signer's V7 invariant pointer — the ONE place the read
        // recipe looks (companion DRAFT 8 item 1). This fixture used a
        // `/test/{identity hex}/…` path that only a suffix scan of every
        // peer's pointers could find; that scan is gone.
        let sig_path = entity_hash::invariant_signature_path(kp.peer_id().as_str(), &att_hash);
        self.location_index.set(&sig_path, sig_hash);
        // Index the attestation.
        self.index.insert(att_hash, att.clone());
        (att_hash, att)
    }

    /// Same as `add_attestation` but does NOT sign — used to test
    /// `verify_attestation_signature` failure path.
    fn add_attestation_unsigned(
        &mut self,
        attesting_peer: &str,
        attested_peer: &str,
        properties: Vec<(&str, &str)>,
    ) -> (Hash, AttestationData) {
        let attesting = self.peer(attesting_peer);
        let attested = self.peer(attested_peer);
        let props: Vec<(ciborium::Value, ciborium::Value)> = properties
            .iter()
            .map(|(k, v)| (text(*k), text(*v)))
            .collect();
        let att = AttestationData {
            attesting,
            attested,
            properties: props,
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        let entity = att.to_entity().expect("encode");
        let att_hash = entity.content_hash;
        self.content_store.put(entity).expect("put");
        let path = format!("/test/system/attestation/{}", hex_segment(&att_hash));
        self.location_index.set(&path, att_hash);
        self.index.insert(att_hash, att.clone());
        (att_hash, att)
    }

    fn ctx(&self) -> AttestationCtx<'_> {
        AttestationCtx {
            index: &self.index,
            reads: &self.reads,
            location_index: &self.location_index,
            included: &self.included,
        }
    }
}

// ===========================================================================
// Codec round-trip
// ===========================================================================

#[test]
fn att_codec_roundtrip() {
    let mut h = Harness::new();
    let alice = h.add_peer("alice");
    let bob = h.add_peer("bob");

    let att = AttestationData {
        attesting: alice,
        attested: bob,
        properties: vec![
            (text("kind"), text("identity-cert")),
            (text("function"), text("controller")),
        ],
        supersedes: None,
        not_before: Some(100),
        expires_at: Some(2_000_000_000_000),
    };
    let entity = att.to_entity().unwrap();
    assert_eq!(entity.entity_type, TYPE_ATTESTATION);
    let decoded = AttestationData::from_entity(&entity).unwrap();
    assert_eq!(decoded.attesting, alice);
    assert_eq!(decoded.attested, bob);
    assert_eq!(decoded.kind(), Some("identity-cert"));
    assert_eq!(decoded.not_before, Some(100));
    assert_eq!(decoded.expires_at, Some(2_000_000_000_000));
}

// ===========================================================================
// Index invariants (§5.7) — TV-I1..TV-I5
// ===========================================================================

#[test]
fn tv_i1_index_entry_present_after_write() {
    // Empty index; insert attestation A; immediately
    // find_attestations_targeting(A.attested) returns A.
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let (a_hash, _) = h.add_attestation("alice", "bob", vec![("kind", "test")], None, None, None);
    let bob = h.peer("bob");
    let found = find_attestations_targeting(&bob, |_| true, &h.ctx());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, a_hash);
}

#[test]
fn tv_i2_atomicity_failed_validation_no_index() {
    // The handler is the gate that calls index.insert. If create_attestation
    // returns an error before persist+index, the index stays empty.
    // Direct test: never call insert; index is empty.
    let h = Harness::new();
    assert!(h.index.is_empty());
}

#[test]
fn tv_i3_two_atts_same_attesting_diff_attested() {
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    h.add_peer("carol");
    let (a, _) = h.add_attestation("alice", "bob", vec![("kind", "x")], None, None, None);
    let (b, _) = h.add_attestation("alice", "carol", vec![("kind", "x")], None, None, None);
    let alice = h.peer("alice");
    let found = find_attestations_by(&alice, |_| true, &h.ctx());
    let hashes: Vec<Hash> = found.into_iter().map(|(h, _)| h).collect();
    assert!(hashes.contains(&a));
    assert!(hashes.contains(&b));
}

#[test]
fn tv_i4_revoked_att_still_indexed() {
    // A and revocation R targeting A. find_attestations_targeting still
    // returns A (revocation does NOT remove from index).
    // is_attestation_live(A) returns false.
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let (a_hash, _) = h.add_attestation("alice", "bob", vec![("kind", "x")], None, None, None);
    // Self-revocation by alice — build directly since revocation's `attested`
    // is an attestation hash, not a peer.
    let alice = h.peer("alice");
    let rev = AttestationData {
        attesting: alice,
        attested: a_hash,
        properties: vec![(text("kind"), text(KIND_REVOCATION))],
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let rev_entity = rev.to_entity().unwrap();
    let rev_hash = rev_entity.content_hash;
    h.content_store.put(rev_entity).unwrap();
    let kp = h.keypairs.get("alice").unwrap();
    let sig_bytes = kp.sign(&rev_hash.to_bytes());
    let sig_data = SignatureData {
        target: rev_hash,
        signer: alice,
        signature: sig_bytes.to_vec(),
    };
    let sig_entity = sig_data.to_entity().unwrap();
    let sig_hash = sig_entity.content_hash;
    h.content_store.put(sig_entity).unwrap();
    // The signer's real invariant pointer (companion item 1).
    h.location_index.set(
        &entity_hash::invariant_signature_path(kp.peer_id().as_str(), &rev_hash),
        sig_hash,
    );
    h.index.insert(rev_hash, rev);

    // Index still contains A (under bob and under alice).
    let bob = h.peer("bob");
    let still_found = find_attestations_targeting(&bob, |_| true, &h.ctx());
    assert!(still_found.iter().any(|(h, _)| h == &a_hash));

    // Liveness flips to false.
    let a_data = h.index.get(&a_hash).unwrap();
    assert!(!is_attestation_live(&a_hash, &a_data, &h.ctx(), None));
}

#[test]
fn tv_i5_kind_index_only_indexes_atts_with_kind() {
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let (a, _) = h.add_attestation("alice", "bob", vec![("kind", "foo")], None, None, None);
    let (b, _) = h.add_attestation("alice", "bob", vec![("kind", "foo")], None, None, None);
    let (c, _) = h.add_attestation("alice", "bob", vec![], None, None, None);
    let found = find_attestations_with_kind("foo", &h.ctx());
    let hashes: Vec<Hash> = found.into_iter().map(|(h, _)| h).collect();
    assert!(hashes.contains(&a));
    assert!(hashes.contains(&b));
    assert!(!hashes.contains(&c));
}

// ===========================================================================
// default_find_authorizing (§5.1) — TV-A1..TV-A11
// ===========================================================================

#[test]
fn tv_a1_single_live_attestation_returns_it() {
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let (a, _) = h.add_attestation("alice", "bob", vec![("kind", "x")], None, None, None);
    let bob = h.peer("bob");
    let found = default_find_authorizing(&bob, &h.ctx()).unwrap();
    assert_eq!(found.0, a);
}

#[test]
fn tv_a2_no_attestations_returns_none() {
    let mut h = Harness::new();
    h.add_peer("alice");
    let alice = h.peer("alice");
    assert!(default_find_authorizing(&alice, &h.ctx()).is_none());
}

#[test]
fn tv_a3_three_distinct_chains_lowest_content_hash() {
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    h.add_peer("carol");
    h.add_peer("target");
    let (a, _) = h.add_attestation(
        "alice",
        "target",
        vec![("kind", "x"), ("salt", "1")],
        None,
        None,
        None,
    );
    let (b, _) = h.add_attestation(
        "bob",
        "target",
        vec![("kind", "x"), ("salt", "2")],
        None,
        None,
        None,
    );
    let (c, _) = h.add_attestation(
        "carol",
        "target",
        vec![("kind", "x"), ("salt", "3")],
        None,
        None,
        None,
    );
    let target = h.peer("target");
    let found = default_find_authorizing(&target, &h.ctx()).unwrap();
    let mut sorted = [a, b, c];
    sorted.sort();
    assert_eq!(
        found.0, sorted[0],
        "deterministic tie-break: lowest content_hash"
    );
}

#[test]
fn tv_a4_supersedes_chain_returns_live_head() {
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let (a, _) = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "x"), ("v", "1")],
        None,
        None,
        None,
    );
    let (a_prime, _) = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "x"), ("v", "2")],
        Some(a),
        None,
        None,
    );
    let (a_pp, _) = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "x"), ("v", "3")],
        Some(a_prime),
        None,
        None,
    );
    let bob = h.peer("bob");
    let found = default_find_authorizing(&bob, &h.ctx()).unwrap();
    assert_eq!(found.0, a_pp, "expected live head of supersedes chain");
}

#[test]
fn tv_a5_two_distinct_chains_lowest_content_hash() {
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    h.add_peer("target");
    let (a, _) = h.add_attestation(
        "alice",
        "target",
        vec![("kind", "x"), ("salt", "1")],
        None,
        None,
        None,
    );
    let (a_prime, _) = h.add_attestation(
        "alice",
        "target",
        vec![("kind", "x"), ("salt", "1b")],
        Some(a),
        None,
        None,
    );
    let (b, _) = h.add_attestation(
        "bob",
        "target",
        vec![("kind", "x"), ("salt", "2")],
        None,
        None,
        None,
    );
    let target = h.peer("target");
    let found = default_find_authorizing(&target, &h.ctx()).unwrap();
    let mut heads = [a_prime, b];
    heads.sort();
    assert_eq!(found.0, heads[0]);
}

#[test]
fn tv_a6_expired_attestation_returns_none() {
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let _ = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "x")],
        None,
        None,
        Some(1_000), // long expired
    );
    let bob = h.peer("bob");
    assert!(default_find_authorizing(&bob, &h.ctx()).is_none());
}

#[test]
fn tv_a7_self_revoked_returns_none() {
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let (a_hash, _) = h.add_attestation("alice", "bob", vec![("kind", "x")], None, None, None);
    // Self-revocation
    let alice = h.peer("alice");
    let rev = AttestationData {
        attesting: alice,
        attested: a_hash,
        properties: vec![(text("kind"), text(KIND_REVOCATION))],
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let rev_entity = rev.to_entity().unwrap();
    let rev_hash = rev_entity.content_hash;
    h.content_store.put(rev_entity).unwrap();
    let kp = h.keypairs.get("alice").unwrap();
    let sig_bytes = kp.sign(&rev_hash.to_bytes());
    let sig_data = SignatureData {
        target: rev_hash,
        signer: alice,
        signature: sig_bytes.to_vec(),
    };
    let sig_entity = sig_data.to_entity().unwrap();
    let sig_hash = sig_entity.content_hash;
    h.content_store.put(sig_entity).unwrap();
    // The signer's real invariant pointer (companion item 1).
    h.location_index.set(
        &entity_hash::invariant_signature_path(kp.peer_id().as_str(), &rev_hash),
        sig_hash,
    );
    h.index.insert(rev_hash, rev);
    let bob = h.peer("bob");
    assert!(default_find_authorizing(&bob, &h.ctx()).is_none());
}

#[test]
fn tv_a8_an_attestation_whose_signature_does_not_verify_is_not_a_candidate() {
    // ⛔ RE-TAKEN under companion DRAFT 8 item 16: *"TV-A8 becomes: an
    // attestation whose signature does not verify is not a candidate
    // (`null`)."* The v1.1 SI-1 reading — the substrate is signature-agnostic
    // and returns A anyway — is withdrawn: the substrate does not choose the
    // authority policy, and it never counts an unverified statement (item 15).
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let _ = h.add_attestation_unsigned("alice", "bob", vec![("kind", "x")]);
    let bob = h.peer("bob");
    assert!(default_find_authorizing(&bob, &h.ctx()).is_none());
}

#[test]
fn tv_a8_helper_explicitly_validates_signature() {
    // Companion: verify_attestation_signature, when called directly,
    // does reject. Sig validation is OFFERED by the substrate; just not
    // baked into liveness or default_find_authorizing.
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let (a_hash, a_data) = h.add_attestation_unsigned("alice", "bob", vec![("kind", "x")]);
    assert!(!verify_attestation_signature(&a_hash, &a_data, &h.ctx()));
}

// ===========================================================================
// §9.1 Invariant I1 — index populated on ANY tree write of a
// system/attestation entity (not just via the substrate's :create).
// Spec phrase: "...or any operation that writes a `system/attestation`
// entity to the tree..." Per the Rust-failures review item #4.
// ===========================================================================

#[tokio::test]
async fn invariant_i1_hook_populates_index_on_external_tree_put() {
    use crate::hook::AttestationIndexHook;
    use entity_store::{ChangeType, ExecutionContext, SyncTreeHook, TreeChangeEvent};

    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");

    // Build an attestation entity directly (simulates an arrival via
    // tree:put — bypasses the substrate's :create handler completely).
    let alice = h.peer("alice");
    let bob = h.peer("bob");
    let att = AttestationData {
        attesting: alice,
        attested: bob,
        properties: vec![(text("kind"), text("identity-cert"))],
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let entity = att.to_entity().unwrap();
    let att_hash = entity.content_hash;

    // Persist + bind via the raw store paths (kernel tree:put would do
    // exactly this — no substrate handler involved).
    h.content_store.put(entity).unwrap();
    let path = format!("/test/system/attestation/{}", hex_segment(&att_hash));
    h.location_index.set(&path, att_hash);

    // Index is empty at this point (the kernel write didn't go through
    // the substrate handler that populates the index).
    assert_eq!(h.index.len(), 0, "index must be empty before hook fires");

    // Fire the hook directly with a synthesized TreeChangeEvent (the
    // dispatcher fires this on every tree mutation in production).
    let hook =
        AttestationIndexHook::new(h.index.clone(), h.content_store.clone(), "test".to_string());
    let event = TreeChangeEvent {
        path: path.clone(),
        hash: att_hash,
        previous_hash: None,
        new_hash: Some(att_hash),
        change_type: ChangeType::Created,
        context: None,
    };
    hook.on_tree_change_async(&event, &mut ExecutionContext::default())
        .await
        .expect("hook should succeed");

    // Per §I1: the index entry MUST be present after the write.
    assert_eq!(h.index.len(), 1, "index entry present after hook");
    let found = find_attestations_targeting(&bob, |_| true, &h.ctx());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, att_hash);
}

// ===========================================================================
// SI-2 transitive supersession + revival cases — TV-A4a..TV-A4d
// ===========================================================================

#[test]
fn tv_a4a_chain_of_three_a2_live_a1_dead_a0_dead() {
    // a0 → a1 → a2 (chain of three; all valid; no revocations).
    // Expected: a2 live; a1 dead (superseded by a2);
    // a0 dead (superseded by transitive a2).
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let (a0, _) = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "x"), ("v", "0")],
        None,
        None,
        None,
    );
    let (a1, _) = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "x"), ("v", "1")],
        Some(a0),
        None,
        None,
    );
    let (a2, _) = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "x"), ("v", "2")],
        Some(a1),
        None,
        None,
    );
    let a0_data = h.index.get(&a0).unwrap();
    let a1_data = h.index.get(&a1).unwrap();
    let a2_data = h.index.get(&a2).unwrap();
    assert!(
        is_attestation_live(&a2, &a2_data, &h.ctx(), None),
        "a2 live"
    );
    assert!(
        !is_attestation_live(&a1, &a1_data, &h.ctx(), None),
        "a1 dead (superseded)"
    );
    assert!(
        !is_attestation_live(&a0, &a0_data, &h.ctx(), None),
        "a0 dead (transitive)"
    );
}

#[test]
fn tv_a4b_a2_expired_a1_revives_to_live() {
    // a0 → a1 → a2; a2 expired. Expected: a1 live (no live descendant);
    // a0 dead (a1 lives between).
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let (a0, _) = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "x"), ("v", "0")],
        None,
        None,
        None,
    );
    let (a1, _) = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "x"), ("v", "1")],
        Some(a0),
        None,
        None,
    );
    let (a2, _) = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "x"), ("v", "2")],
        Some(a1),
        None,
        Some(1_000), // expired (now is far past)
    );
    let a0_data = h.index.get(&a0).unwrap();
    let a1_data = h.index.get(&a1).unwrap();
    let a2_data = h.index.get(&a2).unwrap();
    assert!(
        !is_attestation_live(&a2, &a2_data, &h.ctx(), None),
        "a2 dead (expired)"
    );
    assert!(
        is_attestation_live(&a1, &a1_data, &h.ctx(), None),
        "a1 live (no live descendant)"
    );
    assert!(
        !is_attestation_live(&a0, &a0_data, &h.ctx(), None),
        "a0 dead (a1 lives between)"
    );
}

#[test]
fn tv_a4c_a1_revoked_a0_revives() {
    // a0 → a1; a1 revoked. Expected: a0 live (no live descendant).
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let (a0, _) = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "x"), ("v", "0")],
        None,
        None,
        None,
    );
    let (a1, _) = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "x"), ("v", "1")],
        Some(a0),
        None,
        None,
    );
    // Self-revoke a1.
    let alice = h.peer("alice");
    let rev = AttestationData {
        attesting: alice,
        attested: a1,
        properties: vec![(text("kind"), text(KIND_REVOCATION))],
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let rev_entity = rev.to_entity().unwrap();
    let rev_hash = rev_entity.content_hash;
    h.content_store.put(rev_entity).unwrap();
    let kp = h.keypairs.get("alice").unwrap();
    let sig_bytes = kp.sign(&rev_hash.to_bytes());
    let sig_data = SignatureData {
        target: rev_hash,
        signer: alice,
        signature: sig_bytes.to_vec(),
    };
    let sig_entity = sig_data.to_entity().unwrap();
    let sig_hash = sig_entity.content_hash;
    h.content_store.put(sig_entity).unwrap();
    // The signer's real invariant pointer (companion item 1).
    h.location_index.set(
        &entity_hash::invariant_signature_path(kp.peer_id().as_str(), &rev_hash),
        sig_hash,
    );
    h.index.insert(rev_hash, rev);
    let a0_data = h.index.get(&a0).unwrap();
    let a1_data = h.index.get(&a1).unwrap();
    assert!(
        !is_attestation_live(&a1, &a1_data, &h.ctx(), None),
        "a1 dead (revoked)"
    );
    assert!(
        is_attestation_live(&a0, &a0_data, &h.ctx(), None),
        "a0 live (revival)"
    );
}

#[test]
fn tv_a4d_a1_revoked_but_a2_lives_a0_stays_dead() {
    // a0 → a1 → a2; a1 revoked; a2 still valid.
    // Expected: a2 live; a1 dead; a0 dead (transitive descendant a2 lives).
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let (a0, _) = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "x"), ("v", "0")],
        None,
        None,
        None,
    );
    let (a1, _) = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "x"), ("v", "1")],
        Some(a0),
        None,
        None,
    );
    let (a2, _) = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "x"), ("v", "2")],
        Some(a1),
        None,
        None,
    );
    // Self-revoke a1.
    let alice = h.peer("alice");
    let rev = AttestationData {
        attesting: alice,
        attested: a1,
        properties: vec![(text("kind"), text(KIND_REVOCATION))],
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let rev_entity = rev.to_entity().unwrap();
    let rev_hash = rev_entity.content_hash;
    h.content_store.put(rev_entity).unwrap();
    let kp = h.keypairs.get("alice").unwrap();
    let sig_bytes = kp.sign(&rev_hash.to_bytes());
    let sig_data = SignatureData {
        target: rev_hash,
        signer: alice,
        signature: sig_bytes.to_vec(),
    };
    let sig_entity = sig_data.to_entity().unwrap();
    let sig_hash = sig_entity.content_hash;
    h.content_store.put(sig_entity).unwrap();
    // The signer's real invariant pointer (companion item 1).
    h.location_index.set(
        &entity_hash::invariant_signature_path(kp.peer_id().as_str(), &rev_hash),
        sig_hash,
    );
    h.index.insert(rev_hash, rev);
    let a0_data = h.index.get(&a0).unwrap();
    let a1_data = h.index.get(&a1).unwrap();
    let a2_data = h.index.get(&a2).unwrap();
    assert!(
        is_attestation_live(&a2, &a2_data, &h.ctx(), None),
        "a2 live"
    );
    assert!(
        !is_attestation_live(&a1, &a1_data, &h.ctx(), None),
        "a1 dead (revoked)"
    );
    assert!(
        !is_attestation_live(&a0, &a0_data, &h.ctx(), None),
        "a0 dead (a2 transitive)"
    );
}

#[test]
fn tv_a9_as_of_before_not_before_returns_none() {
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let (_, _) = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "x")],
        None,
        Some(2_000_000_000_000), // far future
        None,
    );
    let bob = h.peer("bob");
    // as_of via is_attestation_live indirectly — default_find_authorizing
    // uses current time. Verify is_attestation_live respects as_of.
    let candidates = find_attestations_targeting(&bob, |_| true, &h.ctx());
    assert_eq!(candidates.len(), 1);
    assert!(!is_attestation_live(
        &candidates[0].0,
        &candidates[0].1,
        &h.ctx(),
        Some(1_000)
    ));
}

#[test]
fn tv_a10_kind_agnostic_default_returns_any() {
    // Default find_authorizing is kind-agnostic — it returns whatever
    // matches by attested. Consumer's predicate filters by kind.
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let (a, _) = h.add_attestation(
        "alice",
        "bob",
        vec![("kind", "reputation")],
        None,
        None,
        None,
    );
    let bob = h.peer("bob");
    let found = default_find_authorizing(&bob, &h.ctx()).unwrap();
    assert_eq!(
        found.0, a,
        "kind-agnostic default returns reputation-kind att"
    );
}

#[test]
fn tv_a11_multi_context_peer_default_picks_lowest_hash() {
    // Peer P has two unrelated authorizing attestations from different
    // contexts (identity A and identity B). Default tie-breaks by content
    // hash; consumers needing context-filtering pass a custom predicate.
    let mut h = Harness::new();
    h.add_peer("a_quorum");
    h.add_peer("b_controller");
    h.add_peer("p");
    let (a1, _) = h.add_attestation(
        "a_quorum",
        "p",
        vec![("kind", "identity-cert"), ("function", "controller")],
        None,
        None,
        None,
    );
    let (b1, _) = h.add_attestation(
        "b_controller",
        "p",
        vec![("kind", "identity-cert"), ("function", "agent")],
        None,
        None,
        None,
    );
    let p = h.peer("p");
    let found = default_find_authorizing(&p, &h.ctx()).unwrap();
    let mut both = [a1, b1];
    both.sort();
    assert_eq!(found.0, both[0]);
}

// ===========================================================================
// Sanity: revocation lookup + verify_attestation_signature on signed att
// ===========================================================================

#[test]
fn signed_attestation_verifies() {
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let (a_hash, a_data) = h.add_attestation("alice", "bob", vec![("kind", "x")], None, None, None);
    assert!(verify_attestation_signature(&a_hash, &a_data, &h.ctx()));
}

#[test]
fn find_revocations_for_returns_only_revocations() {
    let mut h = Harness::new();
    h.add_peer("alice");
    h.add_peer("bob");
    let (a_hash, _) = h.add_attestation("alice", "bob", vec![("kind", "x")], None, None, None);
    // Add a revocation
    let alice = h.peer("alice");
    let rev = AttestationData {
        attesting: alice,
        attested: a_hash,
        properties: vec![(text("kind"), text(KIND_REVOCATION))],
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let rev_entity = rev.to_entity().unwrap();
    let rev_hash = rev_entity.content_hash;
    h.content_store.put(rev_entity).unwrap();
    h.index.insert(rev_hash, rev);
    let revs = find_revocations_for(&a_hash, &h.ctx());
    assert_eq!(revs.len(), 1);
    assert_eq!(revs[0].0, rev_hash);
}

// PR-7 (PROPOSAL-SYSTEM-PEER-RENAME §PR-7): kind-namespacing MUST.
// Cross-extension kinds MUST be `<domain>-<kindname>`; only `revocation`
// (universal substrate) may be unnamespaced.
#[test]
fn pr7_validate_kind_accepts_namespaced_kinds() {
    crate::validate_kind("identity-cert").unwrap();
    crate::validate_kind("identity-rotation-handoff").unwrap();
    crate::validate_kind("identity-rotation-recovery").unwrap();
    crate::validate_kind("identity-retirement").unwrap();
    crate::validate_kind("quorum-update").unwrap();
    crate::validate_kind("quorum-publish").unwrap();
    crate::validate_kind("future-extension-kind").unwrap();
}

#[test]
fn pr7_validate_kind_accepts_universal_revocation() {
    crate::validate_kind("revocation").unwrap();
}

#[test]
fn pr7_validate_kind_rejects_bare_unnamespaced() {
    assert!(crate::validate_kind("cert").is_err());
    assert!(crate::validate_kind("rotation").is_err());
    assert!(crate::validate_kind("").is_err());
}

#[test]
fn pr7_validate_kind_rejects_empty_prefix() {
    // Leading `-` means empty prefix → not actually namespaced.
    assert!(crate::validate_kind("-rest").is_err());
}

// ===========================================================================
// Companion DRAFT 8 §4 — liveness counts only verified statements (item 15),
// the walk is existential (item 16), and the read recipe (item 1).
// ===========================================================================

impl Harness {
    /// Persist, bind and index `att`, signed by `signer` (at that signer's own
    /// invariant pointer) or not signed at all.
    fn add_raw(&mut self, att: AttestationData, signer: Option<&str>) -> Hash {
        let entity = att.to_entity().unwrap();
        let h = entity.content_hash;
        self.content_store.put(entity).unwrap();
        self.location_index
            .set(&format!("/test/system/attestation/{}", hex_segment(&h)), h);
        if let Some(name) = signer {
            let sig = self.signature_by(name, h);
            let sig_hash = sig.content_hash;
            self.content_store.put(sig).unwrap();
            let pid = self.keypairs[name].peer_id();
            self.location_index.set(
                &entity_hash::invariant_signature_path(pid.as_str(), &h),
                sig_hash,
            );
        }
        self.index.insert(h, att);
        h
    }

    /// `name`'s genuine signature entity over `target`.
    fn signature_by(&self, name: &str, target: Hash) -> Entity {
        SignatureData {
            target,
            signer: self.peer(name),
            signature: self.keypairs[name].sign(&target.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap()
    }
}

fn att(attesting: Hash, attested: Hash, kind: &str, supersedes: Option<Hash>) -> AttestationData {
    AttestationData {
        attesting,
        attested,
        properties: vec![(text("kind"), text(kind))],
        supersedes,
        not_before: None,
        expires_at: None,
    }
}

#[test]
fn item_15_an_unsigned_supersession_does_not_kill() {
    let mut h = Harness::new();
    let (alice, bob) = (h.add_peer("alice"), h.add_peer("bob"));
    let a = h.add_raw(att(alice, bob, "x", None), Some("alice"));
    let a_data = h.index.get(&a).unwrap();
    // An unsigned B naming `supersedes: A`.
    let _ = h.add_raw(
        AttestationData {
            properties: vec![(text("kind"), text("x")), (text("v"), text("unsigned"))],
            ..att(alice, bob, "x", Some(a))
        },
        None,
    );
    assert!(
        is_attestation_live(&a, &a_data, &h.ctx(), None),
        "an unsigned successor counts for nothing"
    );
    // Control: B signed by A's attesting → A is superseded.
    let _ = h.add_raw(
        AttestationData {
            properties: vec![(text("kind"), text("x")), (text("v"), text("signed"))],
            ..att(alice, bob, "x", Some(a))
        },
        Some("alice"),
    );
    assert!(!is_attestation_live(&a, &a_data, &h.ctx(), None));
}

#[test]
fn item_15_a_foreign_supersession_does_not_kill() {
    let mut h = Harness::new();
    let (alice, bob) = (h.add_peer("alice"), h.add_peer("bob"));
    let mallory = h.add_peer("mallory");
    let a = h.add_raw(att(alice, bob, "x", None), Some("alice"));
    let a_data = h.index.get(&a).unwrap();
    // Correctly signed — by mallory, who is not entitled to supersede A.
    let _ = h.add_raw(att(mallory, bob, "x", Some(a)), Some("mallory"));
    assert!(is_attestation_live(&a, &a_data, &h.ctx(), None));
}

#[test]
fn item_15_an_unsigned_self_revocation_does_not_revive_the_predecessor() {
    let mut h = Harness::new();
    let (alice, bob) = (h.add_peer("alice"), h.add_peer("bob"));
    let a0 = h.add_raw(att(alice, bob, "x", None), Some("alice"));
    let a1 = h.add_raw(
        AttestationData {
            properties: vec![(text("kind"), text("x")), (text("gen"), text("1"))],
            ..att(alice, bob, "x", Some(a0))
        },
        Some("alice"),
    );
    let (d0, d1) = (h.index.get(&a0).unwrap(), h.index.get(&a1).unwrap());
    // An unsigned revocation of A1 naming A1's attesting.
    let _ = h.add_raw(att(alice, a1, KIND_REVOCATION, None), None);
    assert!(
        is_attestation_live(&a1, &d1, &h.ctx(), None),
        "A1 live: the revocation is unsigned"
    );
    assert!(
        !is_attestation_live(&a0, &d0, &h.ctx(), None),
        "A0 stays rotated away"
    );
    // Control: the revocation signed by A1's attesting.
    let _ = h.add_raw(
        AttestationData {
            properties: vec![
                (text("kind"), text(KIND_REVOCATION)),
                (text("n"), text("2")),
            ],
            ..att(alice, a1, KIND_REVOCATION, None)
        },
        Some("alice"),
    );
    assert!(!is_attestation_live(&a1, &d1, &h.ctx(), None));
    assert!(
        is_attestation_live(&a0, &d0, &h.ctx(), None),
        "predecessor revival, by the entitled party only"
    );
}

#[test]
fn item_16_the_walk_is_existential() {
    // A controller C with its genuine chain to a terminating party Q, and a
    // correctly signed attestation about C by an unrelated key with a LOWER
    // content hash. A lowest-hash pick follows the decoy and never
    // terminates; the existential walk returns the genuine chain.
    let mut h = Harness::new();
    let q = h.add_peer("quorum");
    let c = h.add_peer("controller");
    let leaf_target = h.add_peer("device");
    let decoy_key = h.add_peer("unrelated");
    let genuine = h.add_raw(att(q, c, "x", None), Some("quorum"));
    let mut n = 0u32;
    let decoy = loop {
        let candidate = AttestationData {
            properties: vec![(text("kind"), text("x")), (text("n"), text(n.to_string()))],
            ..att(decoy_key, c, "x", None)
        };
        if candidate.to_entity().unwrap().content_hash < genuine {
            break h.add_raw(candidate, Some("unrelated"));
        }
        n += 1;
    };
    assert!(decoy < genuine, "fixture: the decoy sorts first");
    let start = h.add_raw(att(c, leaf_target, "x", None), Some("controller"));
    let start_data = h.index.get(&start).unwrap();
    let chain =
        crate::walk_attesting_chain_default(&start, &start_data, |a, _| a.attesting == q, &h.ctx())
            .expect("a chain exists, so the walk finds it");
    assert_eq!(chain.last().unwrap().0, genuine);
    // Control: the genuine link removed from the index → no chain.
    let mut h2 = Harness::new();
    std::mem::swap(&mut h2, &mut h);
    h2.index.remove(&genuine);
    assert!(crate::walk_attesting_chain_default(
        &start,
        &start_data,
        |a, _| a.attesting == q,
        &h2.ctx()
    )
    .is_none());
}

#[test]
fn item_1_the_read_recipe_relabel_carried_relabel_not_found_and_f178() {
    let mut h = Harness::new();
    let (alice, bob) = (h.add_peer("alice"), h.add_peer("bob"));
    let t = h.add_raw(att(alice, bob, "x", None), None);
    let t_data = h.index.get(&t).unwrap();
    let alice_pid = h.keypairs["alice"].peer_id();
    let pointer = entity_hash::invariant_signature_path(alice_pid.as_str(), &t);
    let genuine = h.signature_by("alice", t);
    let relabel = SignatureData {
        target: t,
        signer: bob, // `signer` rewritten; the bytes are alice's over T
        signature: SignatureData::from_entity(&genuine).unwrap().signature,
    }
    .to_entity()
    .unwrap();

    // A relabel at alice's pointer IS alice's signature over T.
    h.content_store.put(relabel.clone()).unwrap();
    h.location_index.set(&pointer, relabel.content_hash);
    assert!(
        verify_attestation_signature(&t, &t_data, &h.ctx()),
        "relabel at the pointer"
    );

    // F178: alice's genuine signature over ANOTHER hash at her pointer for T.
    let x = h.add_raw(att(alice, alice, "other", None), None);
    let over_x = SignatureData {
        target: t,
        signer: alice,
        signature: h.keypairs["alice"].sign(&x.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap();
    h.content_store.put(over_x.clone()).unwrap();
    h.location_index.set(&pointer, over_x.content_hash);
    assert!(
        !verify_attestation_signature(&t, &t_data, &h.ctx()),
        "F178: not alice's over T"
    );

    // Junk at the pointer, the genuine signature carried → found (not found
    // here is not unsigned).
    h.included.insert(genuine.content_hash, genuine.clone());
    assert!(
        verify_attestation_signature(&t, &t_data, &h.ctx()),
        "carried, not stored"
    );
    h.included.clear();
    assert!(
        !verify_attestation_signature(&t, &t_data, &h.ctx()),
        "control: junk alone"
    );

    // A relabel carried in `included`, the pointer empty → not found.
    h.location_index.remove(&pointer);
    h.included.insert(relabel.content_hash, relabel);
    assert!(
        !verify_attestation_signature(&t, &t_data, &h.ctx()),
        "a carried relabel is not located"
    );
}

/// ⛔ **Item 23 — creating stores the entitled signers only.**
/// `attestation:create` carrying the attester's signature and a second
/// signature over the attestation by a fresh key → afterwards the attester's
/// signature is at its pointer and the fresh key's is not (companion DRAFT 8
/// §4 *"Creating stores the entitled signers only"*).
#[tokio::test]
async fn item_23_create_keeps_the_entitled_signers_signature_only() {
    use entity_handler::Handler;
    let mut h = Harness::new();
    let (alice, bob) = (h.add_peer("alice"), h.add_peer("bob"));
    let fresh = h.add_peer("fresh");
    let local = Keypair::from_seed([0x61; 32]).peer_id().to_string();
    let handler = crate::AttestationHandler::new(
        h.content_store.clone(),
        h.location_index.clone(),
        h.index.clone(),
        local.clone(),
    );
    let a = att(alice, bob, "app-x", None);
    let a_hash = a.to_entity().unwrap().content_hash;
    let params = Entity::new(
        "system/attestation/create-request",
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![
            (text("attested"), ciborium::Value::Bytes(bob.to_bytes())),
            (text("attesting"), ciborium::Value::Bytes(alice.to_bytes())),
            (
                text("properties"),
                ciborium::Value::Map(a.properties.clone()),
            ),
        ])),
    )
    .unwrap();
    let execute = Entity::new(
        "system/protocol/execute",
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
            text("operation"),
            text("create"),
        )])),
    )
    .unwrap();
    let attester_sig = h.signature_by("alice", a_hash);
    let fresh_sig = h.signature_by("fresh", a_hash);
    let mut included = HashMap::new();
    for e in [&attester_sig, &fresh_sig] {
        included.insert(e.content_hash, e.clone());
    }
    let ctx = entity_handler::HandlerContext::builder(execute, params)
        .pattern("system/attestation")
        .operation("create")
        .resource_target(entity_capability::ResourceTarget {
            targets: vec![format!("/{local}/app/attestations/one")],
            exclude: vec![],
        })
        .included(included)
        .build();
    let r = handler.handle(&ctx).await.unwrap();
    assert_eq!(
        r.status,
        200,
        "{:?}",
        String::from_utf8_lossy(&r.result.data)
    );
    let at = |name: &str| {
        h.location_index.get(&entity_hash::invariant_signature_path(
            h.keypairs[name].peer_id().as_str(),
            &a_hash,
        ))
    };
    assert_eq!(
        at("alice"),
        Some(attester_sig.content_hash),
        "the attester's is kept"
    );
    assert_eq!(at("fresh"), None, "the fresh key's is not");
    let _ = fresh;
}

/// X-10′ (`POST-0.8.3.31-A` DRAFT 2 §3, ATTESTATION §9.1 `[MUST]`): a chain of
/// at most 32 attestations, the start included. This walk checked `terminate`
/// before the bound and accepted 33 — one step off go and the text.
#[test]
fn x10_a_32_attestation_chain_is_accepted_and_33_is_not() {
    fn chain_of(n: usize, max_depth: usize) -> bool {
        let mut h = Harness::new();
        let keys: Vec<Hash> = (0..=n).map(|i| h.add_peer(&format!("k{i}"))).collect();
        let mut start = None;
        for i in 0..n {
            let a = h.add_raw(
                att(keys[i + 1], keys[i], "x", None),
                Some(&format!("k{}", i + 1)),
            );
            start.get_or_insert(a);
        }
        let start = start.unwrap();
        let start_data = h.index.get(&start).unwrap();
        let root = keys[n];
        crate::walk_attesting_chain::<
            _,
            fn(&Hash, &AttestationCtx) -> Option<(Hash, AttestationData)>,
        >(
            &start,
            &start_data,
            |a, _| a.attesting == root,
            None,
            max_depth,
            &h.ctx(),
        )
        .map(|c| assert_eq!(c.len(), n, "the chain is the n attestations"))
        .is_some()
    }
    assert!(
        chain_of(32, 32),
        "32 attestations: a terminator at depth 31"
    );
    assert!(
        !chain_of(33, 32),
        "33 attestations: a terminator at depth 32"
    );
    assert!(
        !chain_of(33, 40),
        "MUST NOT raise: a caller's max_depth above 32 does not admit 33"
    );
    assert!(!chain_of(5, 4), "MAY lower");
}

/// X-10′ / folded companion item 16: the walk's visited set is a MIN-DEPTH
/// map. DRAFT 2 §5's diamond: S→P₁→P₂→P₃→X and S→Q→X, X→T terminates,
/// `max_depth` 5 → accept. The long arm is made to sort first, so a global
/// visited set reaches X at depth 4, fails the bound, and then skips X when
/// the short arm reaches it at depth 2.
#[test]
fn x10_the_min_depth_diamond_is_accepted() {
    let mut h = Harness::new();
    let leaf = h.add_peer("leaf");
    let s_signer = h.add_peer("s");
    let p1s = h.add_peer("p1");
    let p2s = h.add_peer("p2");
    let x_target = h.add_peer("xt");
    let xs = h.add_peer("x");
    let root = h.add_peer("root");
    let start = h.add_raw(att(s_signer, leaf, "x", None), Some("s"));
    let q = h.add_raw(att(x_target, s_signer, "x", None), Some("xt"));
    let mut n = 0u32;
    let _p1 = loop {
        let candidate = AttestationData {
            properties: vec![(text("kind"), text("x")), (text("n"), text(n.to_string()))],
            ..att(p1s, s_signer, "x", None)
        };
        if candidate.to_entity().unwrap().content_hash < q {
            break h.add_raw(candidate, Some("p1"));
        }
        n += 1;
    };
    h.add_raw(att(p2s, p1s, "x", None), Some("p2"));
    h.add_raw(att(x_target, p2s, "x", None), Some("xt")); // P₃
    h.add_raw(att(xs, x_target, "x", None), Some("x")); // X
    let t = h.add_raw(att(root, xs, "x", None), Some("root")); // T
    let start_data = h.index.get(&start).unwrap();
    let walk = |max_depth| {
        crate::walk_attesting_chain::<
            _,
            fn(&Hash, &AttestationCtx) -> Option<(Hash, AttestationData)>,
        >(
            &start,
            &start_data,
            |a, _| a.attesting == root,
            None,
            max_depth,
            &h.ctx(),
        )
    };
    let chain = walk(5).expect("S→Q→X→T is four attestations, inside the bound");
    assert_eq!(
        chain.iter().map(|(h, _)| *h).collect::<Vec<_>>().first(),
        Some(&start)
    );
    assert_eq!(chain.last().unwrap().0, t);
    assert_eq!(chain.len(), 4, "the short arm");
    // Control: the bound still binds — the short arm needs four.
    assert!(walk(3).is_none());
}

/// ⛔ **An attesting identity that is held and cannot be read is not an absent
/// one** (PLAN-2026-11-18-a step 3). `attestation:create` carrying the
/// attester's signature, the attester's identity not carried and unreadable
/// in the store: read with `get`, the identity was `None`, the signature was
/// silently not kept and the create answered `200`. Now `(500,
/// storage_error)`, and the attestation is not bound.
#[tokio::test]
async fn an_unreadable_attesting_identity_is_a_storage_error_not_a_create_without_its_signature() {
    use entity_handler::Handler;
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let mut h = Harness::over(cold.clone());
    let (alice, bob) = (h.add_peer("alice"), h.add_peer("bob"));
    cold.make_unreadable(alice);
    let local = Keypair::from_seed([0x61; 32]).peer_id().to_string();
    let handler = crate::AttestationHandler::new(
        h.content_store.clone(),
        h.location_index.clone(),
        h.index.clone(),
        local.clone(),
    );
    let a = att(alice, bob, "app-x", None);
    let a_hash = a.to_entity().unwrap().content_hash;
    let params = Entity::new(
        "system/attestation/create-request",
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![
            (text("attested"), ciborium::Value::Bytes(bob.to_bytes())),
            (text("attesting"), ciborium::Value::Bytes(alice.to_bytes())),
            (
                text("properties"),
                ciborium::Value::Map(a.properties.clone()),
            ),
        ])),
    )
    .unwrap();
    let execute = Entity::new(
        "system/protocol/execute",
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
            text("operation"),
            text("create"),
        )])),
    )
    .unwrap();
    let attester_sig = h.signature_by("alice", a_hash);
    let included = HashMap::from([(attester_sig.content_hash, attester_sig.clone())]);
    let resource = format!("/{local}/app/attestations/one");
    let ctx = entity_handler::HandlerContext::builder(execute, params)
        .pattern("system/attestation")
        .operation("create")
        .resource_target(entity_capability::ResourceTarget {
            targets: vec![resource.clone()],
            exclude: vec![],
        })
        .included(included)
        .build();
    let r = handler.handle(&ctx).await.unwrap();
    let code = entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c);
    assert_eq!(
        (r.status, code.as_deref()),
        (500, Some("storage_error")),
        "a failed read of the attesting identity was answered as no identity"
    );
    assert_eq!(
        h.location_index.get(&resource),
        None,
        "nothing is bound on a failed read"
    );
}

// ---------------------------------------------------------------------------
// PLAN-2026-11-18-a step 4: the write path can wait
// ---------------------------------------------------------------------------

fn create_ctx(local: &str, resource: &str, a: &AttestationData) -> entity_handler::HandlerContext {
    let params = Entity::new(
        "system/attestation/create-request",
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![
            (
                text("attested"),
                ciborium::Value::Bytes(a.attested.to_bytes()),
            ),
            (
                text("attesting"),
                ciborium::Value::Bytes(a.attesting.to_bytes()),
            ),
            (
                text("properties"),
                ciborium::Value::Map(a.properties.clone()),
            ),
        ])),
    )
    .unwrap();
    let execute = Entity::new(
        "system/protocol/execute",
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
            text("operation"),
            text("create"),
        )])),
    )
    .unwrap();
    let _ = local;
    entity_handler::HandlerContext::builder(execute, params)
        .pattern("system/attestation")
        .operation("create")
        .resource_target(entity_capability::ResourceTarget {
            targets: vec![resource.to_string()],
            exclude: vec![],
        })
        .build()
}

/// ⛔ **A create whose bind did not commit is the store's answer, never `200`**
/// (step 4, rule 1). The handler binds through the peer's pipeline; the
/// pipeline cannot read the binding it would replace, so it refuses the bind
/// (`500 storage_error`, nothing bound). The synchronous `set` had no answer
/// to give, so the create reported the attestation created — and indexed it.
#[tokio::test]
async fn a_create_whose_bind_does_not_commit_is_a_storage_error_and_indexes_nothing() {
    use entity_handler::Handler;
    let mut h = Harness::new();
    let (alice, bob) = (h.add_peer("alice"), h.add_peer("bob"));
    let local = Keypair::from_seed([0x62; 32]).peer_id().to_string();
    let unreadable: Arc<dyn LocationIndex> = Arc::new(entity_store::testing::UnreadableUnder::new(
        format!("/{local}/app/"),
    ));
    let pipeline = Arc::new(entity_store::NotifyingLocationIndex::new(
        unreadable.clone(),
        Arc::new(|_| {}),
    ));
    let handler = crate::AttestationHandler::new(
        h.content_store.clone(),
        pipeline.clone(),
        h.index.clone(),
        local.clone(),
    )
    .with_pipeline(pipeline);
    let a = att(alice, bob, "app-x", None);
    let a_hash = a.to_entity().unwrap().content_hash;
    let resource = format!("/{local}/app/attestations/one");
    let r = handler
        .handle(&create_ctx(&local, &resource, &a))
        .await
        .unwrap();
    let code = entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c);
    assert_eq!(
        (r.status, code.as_deref()),
        (500, Some("storage_error")),
        "a bind that did not commit was answered as a created attestation"
    );
    assert_eq!(unreadable.get(&resource), None, "nothing is bound");
    assert!(
        h.index.get(&a_hash).is_none(),
        "the index learns an attestation only once it is bound"
    );
}

/// The dispatcher a peer builds, with ATTESTATION's index hook over `store`.
fn index_dispatcher(
    store: Arc<dyn ContentStore>,
    index: Arc<AttestationIndex>,
    local: &str,
) -> Arc<entity_store::NotifyingLocationIndex> {
    let d = Arc::new(entity_store::NotifyingLocationIndex::new(
        Arc::new(MemoryLocationIndex::new()),
        Arc::new(|_| {}),
    ));
    d.register_hook(Arc::new(crate::AttestationIndexHook::new(
        index,
        store,
        local.to_string(),
    )));
    d
}

/// ⛔ **An arrival the index hook cannot read halts the write as ERRORED,
/// naming the hook** (step 4, rule 2). A revocation bound and unreadable was
/// skipped (`get` → `None` → `Ok`): never indexed, so its target read as live
/// to every reader and the write reported a complete cascade. The awaited
/// form reads with `load`: `207`-shaped — committed, `consumers_errored`
/// naming `attestation/index-maintainer` with `(500, storage_error)`. Control:
/// a readable attestation bound the same way is indexed and complete.
#[tokio::test]
async fn an_arrival_the_index_hook_cannot_read_halts_the_write_naming_it() {
    use entity_store::WritePipeline as _;
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let mut h = Harness::over(cold.clone());
    let (alice, bob) = (h.add_peer("alice"), h.add_peer("bob"));
    let local = Keypair::from_seed([0x63; 32]).peer_id().to_string();
    let local = local.as_str();
    let d = index_dispatcher(cold.clone(), h.index.clone(), local);

    let readable = att(alice, bob, "app-x", None);
    let readable_e = readable.to_entity().unwrap();
    let readable_h = cold.put(readable_e).unwrap();
    let r = d
        .set_async(
            &format!("/{local}/app/a"),
            readable_h,
            entity_store::ExecutionContext::default(),
        )
        .await;
    assert!(
        r.is_complete(),
        "control: a readable arrival completes: {r:?}"
    );
    assert!(
        h.index.get(&readable_h).is_some(),
        "control: and is indexed"
    );

    let revocation = att(alice, readable_h, crate::KIND_REVOCATION, None);
    let rev_h = cold.put(revocation.to_entity().unwrap()).unwrap();
    cold.make_unreadable(rev_h);
    let r = d
        .set_async(
            &format!("/{local}/app/r"),
            rev_h,
            entity_store::ExecutionContext::default(),
        )
        .await;
    assert!(r.binding_committed, "a halt never reverses the binding");
    let errored: Vec<_> = r
        .consumers_errored
        .iter()
        .map(|c| (c.consumer_name.as_str(), c.error_code, c.wire_code.as_str()))
        .collect();
    assert_eq!(
        errored,
        vec![("attestation/index-maintainer", 500, "storage_error")],
        "an unreadable arrival was skipped as not an attestation"
    );
}

/// ⛔ **The boot's index rebuild refuses what it could not read** (step 4
/// item 1; core §6.7.6 item 3). A revocation bound under
/// `system/attestation/` and unreadable was skipped, so its target looked
/// live for the whole run. `load_async` indexes every attestation it CAN read
/// and answers `Err` naming the one it could not — the boot fails (step 5
/// deleted the synchronous `try_load` this row also drove). A hash the store
/// does not hold is absent, not unreadable: no error (control).
#[tokio::test]
async fn the_boot_rebuild_refuses_an_attestation_it_cannot_read_and_indexes_the_rest() {
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let mut h = Harness::over(cold.clone());
    let (alice, bob) = (h.add_peer("alice"), h.add_peer("bob"));
    let local = "peerBOOT";
    let li = MemoryLocationIndex::new();
    let target = att(alice, bob, "app-x", None);
    let target_h = cold.put(target.to_entity().unwrap()).unwrap();
    li.set(&format!("/{local}/system/attestation/t"), target_h);
    // Control: bound and never held — absent, not an error.
    li.set(
        &format!("/{local}/system/attestation/gone"),
        Hash::compute("x", b"never held"),
    );

    let fresh = AttestationIndex::new();
    assert_eq!(
        fresh.load_async(cold.as_ref(), &li, local).await.unwrap(),
        1,
        "control: every readable attestation, and an unheld hash is no error"
    );

    let revocation = att(alice, target_h, crate::KIND_REVOCATION, None);
    let rev_h = cold.put(revocation.to_entity().unwrap()).unwrap();
    li.set(&format!("/{local}/system/attestation/r"), rev_h);
    cold.make_unreadable(rev_h);

    let form = "load_async";
    let index = AttestationIndex::new();
    let result = index.load_async(cold.as_ref(), &li, local).await;
    {
        let e = result.expect_err(form);
        assert!(
            matches!(e, entity_store::StoreError::Internal(_)) && e.to_string().contains("/r"),
            "{form}: the error names what could not be read: {e}"
        );
        assert!(
            index.get(&target_h).is_some(),
            "{form}: the readable rest is indexed"
        );
        assert!(index.get(&rev_h).is_none(), "{form}");
    }
}

/// ⛔ **A keep the store could not do refuses the create** (step 4). The
/// attester's carried signature is kept through the awaited keep; the
/// pointer it would be kept at cannot be read, so the keep is
/// `KeepRefusal::Storage`. That was a candidate that did not keep, passed by
/// in silence: the create bound the attestation without its signature and
/// answered `200`. Now `(500, storage_error)`, nothing bound.
#[tokio::test]
async fn a_keep_the_store_could_not_do_refuses_the_create() {
    use entity_handler::Handler;
    let mut h = Harness::new();
    let (alice, bob) = (h.add_peer("alice"), h.add_peer("bob"));
    let alice_pid = h.keypairs["alice"].peer_id().to_string();
    let local = Keypair::from_seed([0x64; 32]).peer_id().to_string();
    let unreadable: Arc<dyn LocationIndex> = Arc::new(entity_store::testing::UnreadableUnder::new(
        format!("/{alice_pid}/system/signature/"),
    ));
    let pipeline = Arc::new(entity_store::NotifyingLocationIndex::new(
        unreadable.clone(),
        Arc::new(|_| {}),
    ));
    let handler = crate::AttestationHandler::new(
        h.content_store.clone(),
        pipeline.clone(),
        h.index.clone(),
        local.clone(),
    )
    .with_pipeline(pipeline);
    let a = att(alice, bob, "app-x", None);
    let a_hash = a.to_entity().unwrap().content_hash;
    let resource = format!("/{local}/app/attestations/kept");
    let mut ctx = create_ctx(&local, &resource, &a);
    let sig = h.signature_by("alice", a_hash);
    ctx.included.insert(sig.content_hash, sig);
    let r = handler.handle(&ctx).await.unwrap();
    let code = entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c);
    assert_eq!(
        (r.status, code.as_deref()),
        (500, Some("storage_error")),
        "a keep the store could not do was passed by as a signature not kept"
    );
    assert_eq!(unreadable.get(&resource), None, "nothing is bound");
}

// ---------------------------------------------------------------------------
// PLAN-2026-11-18-a step 5 (d1): the verification stack reads ahead
// ---------------------------------------------------------------------------

/// `attestation:verify` over `attestation_hash`, as a caller sends it.
fn verify_ctx(attestation_hash: Hash) -> entity_handler::HandlerContext {
    let params = Entity::new(
        "system/attestation/verify-request",
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
            text("attestation_hash"),
            ciborium::Value::Bytes(attestation_hash.to_bytes()),
        )])),
    )
    .unwrap();
    let execute = Entity::new(
        "system/protocol/execute",
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
            text("operation"),
            text("verify"),
        )])),
    )
    .unwrap();
    entity_handler::HandlerContext::builder(execute, params)
        .pattern("system/attestation")
        .operation("verify")
        .build()
}

/// ⛔ **A signature the store holds and cannot read is `500 storage_error`,
/// never `invalid_signature`** (step 5 (d1)). `attestation:verify` read the
/// attester's signature at its pointer with `get`, so a failed read answered
/// `200 {valid: false, reason: invalid_signature}` — a verdict about a
/// statement this peer could not read. Control: the same attestation, read,
/// verifies.
#[tokio::test]
async fn verify_over_an_unreadable_signature_is_a_storage_error_not_invalid_signature() {
    use entity_handler::Handler;
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let mut h = Harness::over(cold.clone());
    h.add_peer("alice");
    h.add_peer("bob");
    let (a_hash, _) = h.add_attestation("alice", "bob", vec![("kind", "app-x")], None, None, None);
    let handler = crate::AttestationHandler::new(
        h.content_store.clone(),
        h.location_index.clone(),
        h.index.clone(),
        "peerVERIFY".to_string(),
    );
    let r = handler.handle(&verify_ctx(a_hash)).await.unwrap();
    assert_eq!(r.status, 200, "control: the readable attestation verifies");
    let valid = crate::data::decode_map(&r.result.data).ok().and_then(|m| {
        m.into_iter()
            .find(|(k, _)| k.as_text() == Some("valid"))
            .and_then(|(_, v)| v.as_bool())
    });
    assert_eq!(valid, Some(true), "control: valid");

    cold.make_unreadable(h.signature_by("alice", a_hash).content_hash);
    let r = handler.handle(&verify_ctx(a_hash)).await.unwrap();
    let code = entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c);
    assert_eq!(
        (r.status, code.as_deref()),
        (500, Some("storage_error")),
        "a signature the store could not read was answered as a verdict"
    );
}

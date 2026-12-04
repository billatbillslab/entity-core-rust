//! Integration tests for EXTENSION-IDENTITY v3.2.
//!
//! Exercises the 7 handler ops plus the convergence side effects in
//! `process_attestation`. Substrate primitives (attestation + quorum)
//! have their own test suites covering TV-A1–A11, TV-I1–I5, TV-Q1–Q9,
//! TV-QF12–15. These tests cover the v3.2 identity contributions:
//! kind+function topology dispatch, chain walking, §9.4 fail-closed
//! recovery validation, peer-config + cap issuance.

// Rows plant and read fixtures through the index's synchronous primitives
// (`LocationIndex::{get, set, list, ...}`), which step 5 keeps.
#![allow(clippy::disallowed_methods)]

use entity_store::WritePipeline as _;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use entity_attestation::{AttestationData, AttestationIndex};
use entity_capability::{wildcard_handler_grant, ResourceTarget};
use entity_crypto::Keypair;
use entity_ecf::{text, to_ecf, Value};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_quorum::{path_quorum, path_quorum_event, QuorumData, ResolverRegistry, SignerSetCache};
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};
use entity_types::SignatureData;

use crate::handler::IdentityHandler;
use crate::kinds::{KIND_IDENTITY_CERT, KIND_IDENTITY_ROTATION_RECOVERY};
use crate::paths::{path_internal_cert, path_public_cert};
use crate::validation::{identity_topology_for, identity_verify_cert, IdentityCtx, Topology};

// ---------------------------------------------------------------------------
// Test harness
// ---------------------------------------------------------------------------

struct Harness {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    attestation_index: Arc<AttestationIndex>,
    resolver_registry: ResolverRegistry,
    signer_set_cache: Arc<SignerSetCache>,
    /// Local peer's identity hash (used as the granter for caps).
    local_identity_hash: Hash,
    /// Local peer's keypair.
    local_keypair: Keypair,
    /// Local peer's PeerID string.
    local_peer_id: String,
    /// Named keypairs for ceremony participants.
    keypairs: HashMap<String, Keypair>,
    identity_hashes: HashMap<String, Hash>,
}

/// [`Harness::ictx`] reads through the harness's CURRENT stores (a row may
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

/// `AttestationStore::lookup` over a fixture's ready stores, polled once: a
/// store that would wait, or a read that fails, is a fixture error.
fn looked_up(
    store: &dyn entity_handler::AttestationStore,
    peer: &Hash,
) -> entity_handler::AttestationStatus {
    let mut f = store.lookup(peer);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(r) => r.expect("the fixture's stores are readable"),
        std::task::Poll::Pending => panic!("the fixture's stores would wait"),
    }
}

impl Harness {
    fn new() -> Self {
        let content_store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let location_index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        // Local peer's keypair.
        let local_keypair = Keypair::from_seed([1u8; 32]);
        let local_id_entity = local_keypair.peer_entity().unwrap();
        let local_identity_hash = local_id_entity.content_hash;
        content_store.put(local_id_entity).unwrap();
        let local_peer_id = local_keypair.peer_id().to_string();
        let attestation_index = Arc::new(AttestationIndex::new());
        let resolver_registry = ResolverRegistry::new();
        let signer_set_cache = Arc::new(SignerSetCache::new());
        // Item 26: QUORUM's verifier is registered at install, as a peer does.
        entity_quorum::register_attesting_verifier(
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
            local_identity_hash,
            local_keypair,
            local_peer_id,
            keypairs: HashMap::new(),
            identity_hashes: HashMap::new(),
        }
    }

    fn add_peer(&mut self, name: &str, seed: u8) -> Hash {
        let kp = Keypair::from_seed([seed; 32]);
        let id_entity = kp.peer_entity().unwrap();
        let id_hash = id_entity.content_hash;
        self.content_store.put(id_entity).unwrap();
        self.identity_hashes.insert(name.to_string(), id_hash);
        self.keypairs.insert(name.to_string(), kp);
        id_hash
    }

    fn peer(&self, name: &str) -> Hash {
        *self.identity_hashes.get(name).expect("peer not added")
    }

    fn keypair(&self, name: &str) -> &Keypair {
        self.keypairs.get(name).expect("keypair missing")
    }

    fn handler(&self) -> IdentityHandler {
        IdentityHandler::new(
            self.content_store.clone(),
            self.location_index.clone(),
            self.attestation_index.clone(),
            self.resolver_registry.clone(),
            self.signer_set_cache.clone(),
            self.local_peer_id.clone(),
            self.local_identity_hash,
            entity_crypto::IdentityKeypair::Ed25519(self.local_keypair.clone_inner()),
        )
    }

    fn qualify(&self, bare: &str) -> String {
        format!("/{}/{}", self.local_peer_id, bare)
    }

    /// Persist a quorum at canonical path.
    fn add_quorum(&mut self, signer_names: &[&str], threshold: u64) -> Hash {
        let signers: Vec<Hash> = signer_names.iter().map(|n| self.peer(n)).collect();
        let q = QuorumData {
            signers,
            threshold,
            signer_resolution: None,
            name: None,
            metadata: None,
        };
        let entity = q.to_entity().unwrap();
        let q_hash = entity.content_hash;
        self.content_store.put(entity).unwrap();
        let path = self.qualify(&path_quorum(&q_hash));
        self.location_index.set(&path, q_hash);
        q_hash
    }

    /// Sign `target` with each named signer and bind at the V7 invariant
    /// pointer path so the substrate's signature lookup finds it.
    fn sign_with(&mut self, target: &Hash, signer_names: &[&str]) {
        for name in signer_names {
            let kp = self.keypair(name);
            let signer = self.peer(name);
            let sig_bytes = kp.sign(&target.to_bytes());
            let sig_data = SignatureData {
                target: *target,
                signer,
                signature: sig_bytes.to_vec(),
            };
            let sig_entity = sig_data.to_entity().unwrap();
            let sig_hash = sig_entity.content_hash;
            self.content_store.put(sig_entity).unwrap();
            // The signer's real invariant pointer — the one place the read
            // recipe looks (companion DRAFT 8 item 1).
            let path = entity_hash::invariant_signature_path(kp.peer_id().as_str(), target);
            self.location_index.set(&path, sig_hash);
        }
    }

    /// The named signers' signatures over `target`, CARRIED — built, not
    /// stored or bound: what a caller sends in `envelope.included` so that
    /// a local create keeps them before it binds (item 22) and its phase 1
    /// finds them (companion DRAFT 15 item 52).
    fn carried(&self, target: &Hash, signer_names: &[&str]) -> HashMap<Hash, Entity> {
        signer_names
            .iter()
            .map(|name| {
                let sig = SignatureData {
                    target: *target,
                    signer: self.peer(name),
                    signature: self.keypair(name).sign(&target.to_bytes()).to_vec(),
                }
                .to_entity()
                .unwrap();
                (sig.content_hash, sig)
            })
            .collect()
    }

    /// The content hash of the revocation `revoke_attestation` authors for
    /// `target` under `quorum` — what a caller computes and signs, so the
    /// signatures travel with the request (companion DRAFT 15 item 52).
    fn revocation_hash(&self, quorum: Hash, target: Hash, reason: &str) -> Hash {
        AttestationData {
            attesting: quorum,
            attested: target,
            properties: vec![
                (text("kind"), text(entity_attestation::KIND_REVOCATION)),
                (text("reason"), text(reason)),
            ],
            supersedes: None,
            not_before: None,
            expires_at: None,
        }
        .to_entity()
        .unwrap()
        .content_hash
    }

    /// This peer is one of `quorum`'s identity's agents: `peer-config` names
    /// it `trusts_quorum` — the reader's anchor at the identity's agents
    /// (companion DRAFT 15 item 55).
    fn trust_quorum(&self, quorum: Hash) {
        let pc = crate::data::PeerConfigData {
            trusts_quorum: quorum,
            controller_grants: vec![],
            bindings: vec![],
            expires_at: None,
            minted_under: None,
        }
        .to_entity()
        .unwrap();
        let pc_hash = pc.content_hash;
        self.content_store.put(pc).unwrap();
        self.location_index
            .set(&self.qualify(crate::paths::PATH_PEER_CONFIG), pc_hash);
    }

    /// `process_attestation` as item 59 rules its request: the resource is
    /// the attestation's stored path, and params carry nothing.
    async fn process(
        &self,
        handler: &IdentityHandler,
        path: &str,
    ) -> entity_handler::HandlerResult {
        let empty = to_ecf(&Value::Map(vec![]));
        handler
            .handle(&build_ctx_as_caller(
                self,
                handler,
                "process_attestation",
                Some(path),
                empty,
            ))
            .await
            .expect("handle ok")
    }

    /// Build, sign, persist, and index an `identity-cert` attestation.
    fn add_identity_cert(
        &mut self,
        attesting_peer: &str,
        attested_peer: &str,
        function: &str,
        mode: &str,
        sign_with: &[&str],
        contact_id: Option<&str>,
    ) -> Hash {
        let attesting = self.peer(attesting_peer);
        let attested = self.peer(attested_peer);
        let mut props: Vec<(ciborium::Value, ciborium::Value)> = vec![
            (text("function"), text(function)),
            (text("kind"), text(KIND_IDENTITY_CERT)),
            (text("mode"), text(mode)),
        ];
        if let Some(cid) = contact_id {
            let cid_hash = self.peer(cid);
            props.push((
                text("contact_id"),
                Value::Bytes(cid_hash.to_bytes().to_vec()),
            ));
        }
        props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
        let att = AttestationData {
            attesting,
            attested,
            properties: props,
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        let entity = att.to_entity().unwrap();
        let att_hash = entity.content_hash;
        self.content_store.put(entity).unwrap();
        let bare_path = match mode {
            "internal" => path_internal_cert(&att_hash),
            "public" => path_public_cert(&att_hash),
            other => panic!("unsupported test mode: {}", other),
        };
        let path = self.qualify(&bare_path);
        self.location_index.set(&path, att_hash);
        self.attestation_index.insert(att_hash, att);
        self.sign_with(&att_hash, sign_with);
        att_hash
    }

    /// Build, sign, persist, and index a quorum-publish for a contact's
    /// quorum. Used for §9.4 fail-closed tests.
    fn add_quorum_publish_cache(
        &mut self,
        quorum_id: Hash,
        signer_names: &[&str],
        threshold: u64,
        published_handle: Hash,
        sign_with: &[&str],
    ) -> Hash {
        let signers: Vec<Hash> = signer_names.iter().map(|n| self.peer(n)).collect();
        let mut props: Vec<(ciborium::Value, ciborium::Value)> = vec![
            (text("kind"), text(entity_quorum::KIND_QUORUM_PUBLISH)),
            (
                text("published_handle"),
                Value::Bytes(published_handle.to_bytes().to_vec()),
            ),
            (
                text("signers"),
                Value::Array(
                    signers
                        .iter()
                        .map(|h| Value::Bytes(h.to_bytes().to_vec()))
                        .collect(),
                ),
            ),
            (text("threshold"), entity_ecf::integer(threshold as i64)),
        ];
        props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
        let att = AttestationData {
            attesting: quorum_id,
            attested: quorum_id,
            properties: props,
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        let entity = att.to_entity().unwrap();
        let att_hash = entity.content_hash;
        self.content_store.put(entity).unwrap();
        let path = self.qualify(&path_quorum_event(&quorum_id, &att_hash));
        self.location_index.set(&path, att_hash);
        self.attestation_index.insert(att_hash, att);
        self.sign_with(&att_hash, sign_with);
        // Seed the contact-quorum cache (the convergence point's job).
        let cache_path = self.qualify(&crate::paths::path_contact_quorum_publish(
            &published_handle,
        ));
        self.location_index.set(&cache_path, att_hash);
        att_hash
    }

    /// Add a rotation-recovery attestation. Caller controls signing.
    fn add_rotation_recovery(
        &mut self,
        quorum_id: Hash,
        new_key: Hash,
        target_cert: Hash,
        old_handle: Hash,
        sign_with: &[&str],
    ) -> (Hash, AttestationData) {
        let mut props: Vec<(ciborium::Value, ciborium::Value)> = vec![
            (text("kind"), text(KIND_IDENTITY_ROTATION_RECOVERY)),
            (
                text("old_handle"),
                Value::Bytes(old_handle.to_bytes().to_vec()),
            ),
            (
                text("target_cert"),
                Value::Bytes(target_cert.to_bytes().to_vec()),
            ),
        ];
        props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
        let att = AttestationData {
            attesting: quorum_id,
            attested: new_key,
            properties: props,
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        let entity = att.to_entity().unwrap();
        let att_hash = entity.content_hash;
        self.content_store.put(entity).unwrap();
        // Same audience tier as target.
        let path = self.qualify(&path_public_cert(&att_hash));
        self.location_index.set(&path, att_hash);
        self.attestation_index.insert(att_hash, att.clone());
        self.sign_with(&att_hash, sign_with);
        (att_hash, att)
    }

    fn ictx(&self) -> IdentityCtx<'_> {
        IdentityCtx {
            attestation_index: &self.attestation_index,
            reads: self,
            location_index: &self.location_index,
            included: leak_empty(),
            resolver_registry: &self.resolver_registry,
            signer_set_cache: &self.signer_set_cache,
            local_peer_id: &self.local_peer_id,
        }
    }
}

fn leak_empty() -> &'static HashMap<Hash, Entity> {
    use std::sync::OnceLock;
    static EMPTY: OnceLock<HashMap<Hash, Entity>> = OnceLock::new();
    EMPTY.get_or_init(HashMap::new)
}

// ===========================================================================
// Topology dispatch (§3.6)
// ===========================================================================

#[test]
fn topology_top_level_controller_is_k_of_n() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    h.add_peer("ctrl", 20);
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32])); // unused; quorum doesn't sign as a peer
    let cert_hash = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let cert = h.attestation_index.get(&cert_hash).unwrap();
    let topology = identity_topology_for(&cert, &h.ictx()).expect("topology");
    match topology {
        Topology::KofN { signers, threshold } => {
            assert_eq!(signers.len(), 3);
            assert_eq!(threshold, 2);
        }
        other => panic!("expected K-of-N, got {:?}", other),
    }
}

#[test]
fn topology_agent_cert_is_single_sig() {
    let mut h = Harness::new();
    h.add_peer("ctrl", 20);
    h.add_peer("agent", 30);
    let cert_hash = h.add_identity_cert("ctrl", "agent", "agent", "internal", &["ctrl"], None);
    let cert = h.attestation_index.get(&cert_hash).unwrap();
    let topology = identity_topology_for(&cert, &h.ictx()).expect("topology");
    match topology {
        Topology::Single { expected_signer } => {
            assert_eq!(expected_signer, h.peer("ctrl"));
        }
        other => panic!("expected Single, got {:?}", other),
    }
}

// ===========================================================================
// Three-key default ceremony — full chain validation
// ===========================================================================

#[test]
fn three_key_default_ceremony_validates_chain() {
    let mut h = Harness::new();
    // Quorum constituents.
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    // Controller (= handle in 3-key default).
    h.add_peer("ctrl", 20);
    // Agent (per-device daemon).
    h.add_peer("agent", 30);

    // 1. Quorum entity.
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));

    // 2. Controller cert (public, K-of-N signed).
    let ctrl_cert = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );

    // 3. Agent cert (internal, single-sig from controller).
    let agent_cert = h.add_identity_cert("ctrl", "agent", "agent", "internal", &["ctrl"], None);

    // Validate both certs via identity_verify_cert.
    let ctrl_data = h.attestation_index.get(&ctrl_cert).unwrap();
    let agent_data = h.attestation_index.get(&agent_cert).unwrap();
    identity_verify_cert(&ctrl_cert, &ctrl_data, &h.ictx())
        .expect("controller cert should validate");
    identity_verify_cert(&agent_cert, &agent_data, &h.ictx())
        .expect("agent cert should validate (chain walks back to quorum)");
}

#[test]
fn missing_quorum_signature_fails_chain_validation() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    h.add_peer("ctrl", 20);
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    // Sign with only K=1 instead of K=2.
    let cert = h.add_identity_cert("quorum", "ctrl", "controller", "public", &["k1"], None);
    let cert_data = h.attestation_index.get(&cert).unwrap();
    let result = identity_verify_cert(&cert, &cert_data, &h.ictx());
    assert!(result.is_err(), "K=1 should fail K-of-N=2 validation");
}

// ===========================================================================
// Handler ops — configure, create_attestation, process_attestation
// ===========================================================================

use entity_handler::{Handler, HandlerContext, STATUS_OK};

/// [`build_ctx`] for a BROAD wire caller: a principal over `/*/*` on IDENTITY
/// and QUORUM, every operation, and the serve bound dispatch builds — the
/// handler's own `max_scope` over an empty own grant, never a bound the
/// fixture supplies. Rows that test what an operation does use this, so they
/// also witness that IDENTITY's declared bound admits a real caller (item 45:
/// an undeclared bound refuses every derived write, go's `06dc70d`).
fn build_ctx_as_caller(
    h: &Harness,
    handler: &IdentityHandler,
    operation: &str,
    resource: Option<&str>,
    params_data: Vec<u8>,
) -> HandlerContext {
    let broad = grant(&["system/identity", "system/quorum"], &["*"], &["/*/*"]);
    build_ctx_with_grants(h, handler, operation, resource, params_data, vec![broad])
}

/// The `(status, code)` pair a result answers — a row asserting the status
/// alone cannot see a wrong code. `""` for a success.
fn status_code(r: &entity_handler::HandlerResult) -> (u32, String) {
    let code = ciborium::from_reader::<ciborium::Value, _>(r.result.data.as_slice())
        .ok()
        .and_then(|v| {
            v.as_map()?
                .iter()
                .find_map(|(k, v)| {
                    (k.as_text() == Some("code")).then(|| v.as_text().map(String::from))
                })
                .flatten()
        })
        .unwrap_or_default();
    (
        r.status,
        if r.status == STATUS_OK {
            String::new()
        } else {
            code
        },
    )
}

fn grant(
    handlers: &[&str],
    operations: &[&str],
    resources: &[&str],
) -> entity_capability::GrantEntry {
    let v = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    entity_capability::GrantEntry {
        readable: true,
        handlers: entity_capability::PathScope::new(v(handlers)),
        resources: entity_capability::PathScope::new(v(resources)),
        operations: entity_capability::IdScope::new(v(operations)),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

/// [`build_ctx_as_caller`] for a caller holding exactly `grants`.
fn build_ctx_with_grants(
    h: &Harness,
    handler: &IdentityHandler,
    operation: &str,
    resource: Option<&str>,
    params_data: Vec<u8>,
    grants: Vec<entity_capability::GrantEntry>,
) -> HandlerContext {
    use entity_handler::Handler;
    let token = |grants| entity_capability::CapabilityToken {
        minted_under: None,
        grants,
        granter: entity_capability::Granter::Single(h.local_identity_hash),
        grantee: h.local_identity_hash,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let broad = token(grants);
    let mut ctx = build_ctx(handler, operation, resource, params_data);
    ctx.serve_bound = Some(entity_capability::ServeBound::for_handler(
        handler.max_scope(),
        &token(Vec::new()),
    ));
    arm_principal(h, &mut ctx, &broad);
    // Row 1 resolves the principal's granter from the envelope (PR-8).
    let granter = h.local_keypair.peer_entity().unwrap();
    ctx.included.insert(granter.content_hash, granter);
    ctx
}

/// A `configure` the PEER runs as its own act (§6.0f): no principal, the
/// peer's own authority. S-15 refuses a no-principal dispatch that is not this,
/// so a fixture that means the peer's act says so.
fn own_ctx(
    handler: &IdentityHandler,
    operation: &str,
    resource: Option<&str>,
    params_data: Vec<u8>,
) -> HandlerContext {
    let mut ctx = build_ctx(handler, operation, resource, params_data);
    ctx.peer_root = true;
    ctx
}

/// Arm `token` as the presented capability the way the dispatcher does: the
/// principal, its content hash, and the entity in `included` — a `configure` at
/// a caller's request records the hash as `peer_config.minted_under` (§7.6).
/// Arm the dispatcher's two capability slots with `token`, and — as the mint
/// that issued it did — hold its issuance record here when it is a root this
/// peer granted (-K §5.5): a stored record minted under it is live only while
/// that record is held (`-41-C` F9, `entity_protocol::persisted_chain_async`).
fn arm_principal(
    h: &Harness,
    ctx: &mut HandlerContext,
    token: &entity_capability::CapabilityToken,
) {
    let e = token.to_entity().unwrap();
    if token.parent.is_none()
        && token.granter == entity_capability::Granter::Single(h.local_identity_hash)
    {
        h.content_store.put(e.clone()).unwrap();
        h.location_index.set(
            &entity_hash::issuance_record_path(&h.local_peer_id, &e.content_hash),
            e.content_hash,
        );
    }
    ctx.capability_hash = Some(e.content_hash);
    ctx.included.insert(e.content_hash, e);
    ctx.principal_capability = Some(token.clone());
    ctx.caller_capability = Some(token.clone());
}

fn build_ctx(
    handler: &IdentityHandler,
    operation: &str,
    resource: Option<&str>,
    params_data: Vec<u8>,
) -> HandlerContext {
    let _ = handler;
    let params = Entity::new("test/params", params_data).unwrap();
    HandlerContext {
        handler_grant: None,
        caller_capability: None,
        // Row-1 defaults for a hand-built context: no principal and no
        // ceiling, which DENIES at every §6.8 row-1 site. A fixture that
        // needs row 1 to pass arms both, the way the dispatcher does.
        principal_capability: None,
        serve_bound: None,
        peer_root: false,
        execute: Entity::new("test/execute", vec![0xa0]).unwrap(),
        params,
        pattern: String::new(),
        suffix: String::new(),
        resource_target: resource.map(|r| ResourceTarget {
            targets: vec![r.to_string()],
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

/// R-1 (cross-impl spec): `create_attestation` request shape
/// per EXTENSION-ATTESTATION §6.1 nests `kind`/`function`/`mode`/etc. under
/// a `properties: map` field. Pre-R-1 Rust flattened them; that broke wire
/// parity with Go/Python.
#[tokio::test]
async fn create_attestation_writes_at_canonical_path_and_indexes() {
    let mut h = Harness::new();
    h.add_peer("ctrl", 20);
    h.add_peer("agent", 30);
    let handler = h.handler();
    let ctrl = h.peer("ctrl");
    let agent = h.peer("agent");
    let params = to_ecf(&Value::Map(vec![
        (text("attested"), Value::Bytes(agent.to_bytes().to_vec())),
        (text("attesting"), Value::Bytes(ctrl.to_bytes().to_vec())),
        (
            text("properties"),
            Value::Map(vec![
                (text("function"), text("agent")),
                (text("kind"), text(KIND_IDENTITY_CERT)),
                (text("mode"), text("internal")),
            ]),
        ),
    ]));
    let ctx = build_ctx_as_caller(&h, &handler, "create_attestation", None, params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    // ⛔ **A local create runs phase 1, and a statement that does not verify
    // is `400 attestation_not_verified` with the binding KEPT** (companion
    // DRAFT 15 item 52; landed §6.3 phase 2a: *"without unbinding the
    // entity"*). This cert is unsigned and chains to no quorum. It answered
    // `200`, because no local create verified anything.
    assert_eq!(
        status_code(&result),
        (400, "attestation_not_verified".into()),
        "an unsigned agent cert does not verify"
    );
    // The attestation is in the index, and bound at its canonical path.
    assert_eq!(
        h.attestation_index.len(),
        1,
        "exactly one attestation indexed"
    );
    let hash = AttestationData {
        attesting: ctrl,
        attested: agent,
        properties: vec![
            (text("function"), text("agent")),
            (text("kind"), text(KIND_IDENTITY_CERT)),
            (text("mode"), text("internal")),
        ],
        supersedes: None,
        not_before: None,
        expires_at: None,
    }
    .to_entity()
    .unwrap()
    .content_hash;
    assert_eq!(
        h.location_index.get(&h.qualify(&path_internal_cert(&hash))),
        Some(hash),
        "the binding stays: the caller re-submits or rolls back"
    );
}

#[tokio::test]
async fn create_attestation_rejects_missing_function_for_identity_cert() {
    let mut h = Harness::new();
    h.add_peer("ctrl", 20);
    h.add_peer("agent", 30);
    let handler = h.handler();
    let ctrl = h.peer("ctrl");
    let agent = h.peer("agent");
    let params = to_ecf(&Value::Map(vec![
        (text("attested"), Value::Bytes(agent.to_bytes().to_vec())),
        (text("attesting"), Value::Bytes(ctrl.to_bytes().to_vec())),
        (
            text("properties"),
            Value::Map(vec![
                (text("kind"), text(KIND_IDENTITY_CERT)),
                (text("mode"), text("internal")),
                // function omitted
            ]),
        ),
    ]));
    let ctx = build_ctx(&handler, "create_attestation", None, params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    // ⚠ Pinned as MEASURED, not as ruled correct: §3.3 lists `invalid_params`
    // as the more-specific 400 "where one applies", and a missing required
    // param looks like one. Open with go (do go and py answer the same?).
    assert_eq!(
        status_code(&result),
        (400, String::from("invalid_request")),
        "missing function should reject"
    );
}

#[tokio::test]
async fn create_attestation_rejects_missing_mode_for_identity_cert() {
    let mut h = Harness::new();
    h.add_peer("ctrl", 20);
    h.add_peer("agent", 30);
    let handler = h.handler();
    let ctrl = h.peer("ctrl");
    let agent = h.peer("agent");
    let params = to_ecf(&Value::Map(vec![
        (text("attested"), Value::Bytes(agent.to_bytes().to_vec())),
        (text("attesting"), Value::Bytes(ctrl.to_bytes().to_vec())),
        (
            text("properties"),
            Value::Map(vec![
                (text("function"), text("agent")),
                (text("kind"), text(KIND_IDENTITY_CERT)),
                // mode omitted
            ]),
        ),
    ]));
    let ctx = build_ctx(&handler, "create_attestation", None, params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    // ⚠ Pinned as MEASURED, not as ruled correct: §3.3 lists `invalid_params`
    // as the more-specific 400 "where one applies", and a missing required
    // param looks like one. Open with go (do go and py answer the same?).
    assert_eq!(
        status_code(&result),
        (400, String::from("invalid_request")),
        "missing mode should reject"
    );
}

/// R-4 (cross-impl spec): `:create_quorum` MUST preserve
/// `name` and `metadata` from the request so that the recomputed canonical
/// path matches the caller's locally-computed canonical path. Pre-R-4 Rust
/// dropped both → resource_target_mismatch under R-3 strict.
///
/// This test follows the SDK shape exactly: caller computes the canonical
/// QuorumData hash locally (with all fields included), passes the canonical
/// path as the resource target, and dispatches `:create_quorum`. The handler
/// MUST persist the entity at that path with byte-identical content_hash.
#[tokio::test]
async fn create_quorum_preserves_name_and_metadata_for_canonical_path() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    let handler = h.handler();
    let signers = vec![h.peer("k1"), h.peer("k2"), h.peer("k3")];

    // Caller-side canonical: build the exact QuorumData the handler will
    // build from these inputs, hash it, derive the canonical path.
    let quorum_metadata = vec![(text("purpose"), text("acme-founders"))];
    let canonical_q = QuorumData {
        signers: signers.clone(),
        threshold: 2,
        signer_resolution: None,
        name: Some("acme-founders-quorum".into()),
        metadata: Some(quorum_metadata.clone()),
    };
    let canonical_hash = canonical_q.to_entity().unwrap().content_hash;
    let canonical_path = h.qualify(&path_quorum(&canonical_hash));

    // Dispatch the request with the canonical path as the resource target.
    let params = to_ecf(&Value::Map(vec![
        (text("metadata"), Value::Map(quorum_metadata)),
        (text("name"), text("acme-founders-quorum")),
        (
            text("signers"),
            Value::Array(
                signers
                    .iter()
                    .map(|p| Value::Bytes(p.to_bytes().to_vec()))
                    .collect(),
            ),
        ),
        (text("threshold"), entity_ecf::integer(2)),
    ]));
    let ctx = build_ctx_as_caller(&h, &handler, "create_quorum", Some(&canonical_path), params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status, STATUS_OK,
        "R-4: create_quorum must succeed with canonical path matching name+metadata"
    );

    // Tree binding lands at the canonical path with the canonical hash.
    let bound = h
        .location_index
        .get(&canonical_path)
        .expect("quorum bound at canonical path");
    assert_eq!(
        bound, canonical_hash,
        "R-4: bound hash MUST equal the caller-computed canonical hash"
    );

    // Round-trip via from_entity: name and metadata both persist.
    let entity = h
        .content_store
        .load(&bound)
        .await
        .unwrap()
        .expect("quorum in store");
    let decoded = QuorumData::from_entity(&entity).unwrap();
    assert_eq!(decoded.name.as_deref(), Some("acme-founders-quorum"));
    assert!(decoded.metadata.is_some(), "metadata MUST round-trip");
}

/// R-4 negative: a request whose name doesn't match the canonical path
/// MUST be rejected with `resource_target_mismatch` under R-3 strict.
#[tokio::test]
async fn create_quorum_rejects_when_request_diverges_from_canonical_path() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    let handler = h.handler();
    let signers = vec![h.peer("k1"), h.peer("k2")];

    // Caller-side canonical built WITHOUT a name.
    let canonical_no_name = QuorumData {
        signers: signers.clone(),
        threshold: 2,
        signer_resolution: None,
        name: None,
        metadata: None,
    };
    let no_name_path = h.qualify(&path_quorum(
        &canonical_no_name.to_entity().unwrap().content_hash,
    ));

    // Dispatch WITH a name in params (creates a different QuorumData) but
    // supply the no-name canonical path as the resource. R-3 strict +
    // R-4 round-trip MUST surface the mismatch.
    let params = to_ecf(&Value::Map(vec![
        (text("name"), text("oops-name")),
        (
            text("signers"),
            Value::Array(
                signers
                    .iter()
                    .map(|p| Value::Bytes(p.to_bytes().to_vec()))
                    .collect(),
            ),
        ),
        (text("threshold"), entity_ecf::integer(2)),
    ]));
    let ctx = build_ctx_as_caller(&h, &handler, "create_quorum", Some(&no_name_path), params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status, 400,
        "R-3 strict + R-4 fidelity: divergent canonical path MUST 400"
    );
}

/// R-6 (cross-impl spec): `:create_attestation` with
/// `properties.mode = "embedded"` MUST return the AttestationData inline
/// under `embedded_attestation`, with `attestation_hash` and `storage_path`
/// absent (the absence of `attestation_hash` is the wire signal for "not
/// bound in tree" per Go's reference shape).
#[tokio::test]
async fn create_attestation_embedded_returns_inline_entity() {
    let mut h = Harness::new();
    h.add_peer("ctrl", 20);
    h.add_peer("agent", 30);
    let handler = h.handler();
    let ctrl = h.peer("ctrl");
    let agent = h.peer("agent");

    // Embedded mode is signaled by `mode: "embedded"` in properties.
    // `compute_storage_path` returns None for embedded mode (no canonical
    // tree path), and the (None, None) branch routes through the
    // embedded-result helper.
    let params = to_ecf(&Value::Map(vec![
        (text("attested"), Value::Bytes(agent.to_bytes().to_vec())),
        (text("attesting"), Value::Bytes(ctrl.to_bytes().to_vec())),
        (
            text("properties"),
            Value::Map(vec![
                (text("function"), text("agent")),
                (text("kind"), text(KIND_IDENTITY_CERT)),
                (text("mode"), text("embedded")),
            ]),
        ),
    ]));
    let ctx = build_ctx(&handler, "create_attestation", None, params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status, STATUS_OK,
        "embedded create_attestation must succeed"
    );

    // The result entity carries the per-op type tag (R-2).
    assert_eq!(
        result.result.entity_type, "system/identity/create-attestation-result",
        "R-2: embedded result MUST use the spec-pinned type tag"
    );

    // Decode the result payload.
    let result_value: ciborium::Value =
        ciborium::from_reader(result.result.data.as_slice()).expect("CBOR result decodes");
    let result_map = result_value.as_map().expect("result is a CBOR map");

    // R-6: `embedded_attestation` MUST be present and be a sub-map.
    let embedded = result_map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("embedded_attestation") {
                Some(v)
            } else {
                None
            }
        })
        .expect("R-6: embedded_attestation field MUST be present");
    let embedded_map = embedded
        .as_map()
        .expect("embedded_attestation is a sub-map");

    // The embedded sub-map MUST carry the AttestationData fields.
    let has_attesting = embedded_map
        .iter()
        .any(|(k, _)| k.as_text() == Some("attesting"));
    let has_attested = embedded_map
        .iter()
        .any(|(k, _)| k.as_text() == Some("attested"));
    let has_properties = embedded_map
        .iter()
        .any(|(k, _)| k.as_text() == Some("properties"));
    assert!(has_attesting, "embedded_attestation MUST carry `attesting`");
    assert!(has_attested, "embedded_attestation MUST carry `attested`");
    assert!(
        has_properties,
        "embedded_attestation MUST carry `properties`"
    );

    // R-6: `attestation_hash` MUST be absent (Go's omitempty contract;
    // hash presence is the "bound in tree" wire signal).
    assert!(
        result_map
            .iter()
            .all(|(k, _)| k.as_text() != Some("attestation_hash")),
        "R-6: embedded mode MUST omit attestation_hash"
    );
    // `storage_path` MUST also be absent (no tree binding).
    assert!(
        result_map
            .iter()
            .all(|(k, _)| k.as_text() != Some("storage_path")),
        "R-6: embedded mode MUST omit storage_path"
    );
}

/// R-6 round-trip: the inline `embedded_attestation` payload must be
/// byte-identical to the canonical `AttestationData::to_entity().data`
/// — i.e., re-decoding the inline map yields a CBOR Value equivalent to
/// the canonical encoding. This pins the contract that callers can
/// embed the inline payload directly into a cap envelope without
/// re-encoding.
#[tokio::test]
async fn create_attestation_embedded_inline_matches_canonical_encoding() {
    let mut h = Harness::new();
    h.add_peer("ctrl", 20);
    h.add_peer("agent", 30);
    let handler = h.handler();
    let ctrl = h.peer("ctrl");
    let agent = h.peer("agent");

    let params = to_ecf(&Value::Map(vec![
        (text("attested"), Value::Bytes(agent.to_bytes().to_vec())),
        (text("attesting"), Value::Bytes(ctrl.to_bytes().to_vec())),
        (
            text("properties"),
            Value::Map(vec![
                (text("function"), text("agent")),
                (text("kind"), text(KIND_IDENTITY_CERT)),
                (text("mode"), text("embedded")),
            ]),
        ),
    ]));
    let ctx = build_ctx(&handler, "create_attestation", None, params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(result.status, STATUS_OK);

    // Re-encode the canonical AttestationData (matches what the handler built).
    let canonical_props = vec![
        (text("function"), text("agent")),
        (text("kind"), text(KIND_IDENTITY_CERT)),
        (text("mode"), text("embedded")),
    ];
    let canonical_att = AttestationData {
        attesting: ctrl,
        attested: agent,
        properties: canonical_props,
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let canonical_entity = canonical_att.to_entity().expect("canonical encode");
    let canonical_value: ciborium::Value =
        ciborium::from_reader(canonical_entity.data.as_slice()).expect("decode canonical");

    // Extract the embedded sub-map from the result.
    let result_value: ciborium::Value =
        ciborium::from_reader(result.result.data.as_slice()).expect("CBOR result decodes");
    let result_map = result_value.as_map().expect("result is a CBOR map");
    let embedded = result_map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("embedded_attestation") {
                Some(v.clone())
            } else {
                None
            }
        })
        .expect("embedded_attestation present");

    assert_eq!(
        embedded, canonical_value,
        "R-6: inline embedded_attestation MUST match AttestationData canonical encoding"
    );
}

/// ⛔ **S-15 RULE 1 — `controller_grants` BEYOND THE CONFIGURER'S TOKEN IS
/// `403 scope_exceeds_authority`** (revision 14's S-15, *Extension mints*:
/// *"`EXTENSION-IDENTITY` §6.0a (`controller_grants` ⊆ the caller's
/// capability)"*).
///
/// ⚠ **This mint is the one we told go it could not have, and go had it in
/// another shape.** Its grants arrive as a **params field**, and the only
/// condition on the controller is a certificate verifying under a quorum
/// **the caller names** — so on an open-access peer the caller chooses the
/// grants, the grantee, and the quorum vouching for the grantee. The withdrawn
/// seam rule fenced the handler-name axis of that; S-15 fences the authority
/// axis, which was always the one that mattered.
///
/// ⚠ **RULES 2 AND 3 ARE DELIBERATELY NOT ASSERTED HERE.** Revision 14: *"
/// `identity:configure`'s `controller_grants`: **rule 1 only**. Whether rules
/// 2–3 reach the extension mints is arch §3's open item."* go built rule 1 only
/// too. A row asserting a `parent` on this cap would pin a reading nobody has
/// ruled.
#[tokio::test]
async fn s15_controller_grants_beyond_the_callers_capability_is_refused() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    h.add_peer("ctrl", 20);
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );

    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    // The caller asks for the WHOLE SPACE as the controller's grants…
    let wildcard_grant = Value::Map(vec![
        (
            text("handlers"),
            Value::Map(vec![(text("include"), Value::Array(vec![text("*")]))]),
        ),
        (
            text("operations"),
            Value::Map(vec![(text("include"), Value::Array(vec![text("*")]))]),
        ),
        (
            text("resources"),
            Value::Map(vec![(text("include"), Value::Array(vec![text("/*/*")]))]),
        ),
    ]);
    let params = to_ecf(&Value::Map(vec![
        (text("bindings"), Value::Array(vec![])),
        (
            text("controller_grants"),
            Value::Array(vec![wildcard_grant]),
        ),
        (
            text("trusts_quorum"),
            Value::Bytes(q_hash.to_bytes().to_vec()),
        ),
    ]));
    let mut ctx = build_ctx(&handler, "configure", Some(&pc_path), params);

    // …while holding only `identity:configure` on this peer's own config path.
    let narrow = entity_capability::CapabilityToken {
        minted_under: None,
        grants: vec![entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["system/identity".into()]),
            resources: entity_capability::PathScope::new(vec![pc_path.clone()]),
            operations: entity_capability::IdScope::new(vec!["configure".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: entity_capability::Granter::Single(h.local_identity_hash),
        grantee: h.local_identity_hash,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    arm_principal(&h, &mut ctx, &narrow);

    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status, 403,
        "a caller holding `configure` and nothing else may not name the whole space as \
         a third party's grants"
    );
    let data: Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
    let code = data
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("code")))
        .and_then(|(_, v)| v.as_text().map(str::to_string));
    assert_eq!(
        code.as_deref(),
        Some("scope_exceeds_authority"),
        "S-15's code for a mint that exceeds its caller"
    );
}

/// R-7 (cross-impl spec): `:configure` MUST issue one
/// local-peer→controller cap per live top-level controller-cert anchored
/// under `trusts_quorum`. Pre-R-7 Rust iterated `bindings` only and
/// returned 200 with empty caps when the controller-cert was created
/// via `:create_attestation` ahead of `:configure` without bindings.
/// Algorithm follows Go's `enumerateLiveControllerCerts`: walk by
/// `attesting=trusts_quorum` filtered by `identity_confers_function(controller)`,
/// then liveness-filter and verify each.
#[tokio::test]
async fn pr7_configure_issues_cap_per_live_controller_under_quorum() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    h.add_peer("ctrl", 20);

    // Quorum + controller-cert (signed K-of-N). Cert is bound +
    // attestation-index-populated by `add_identity_cert`.
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let cert_hash = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let ctrl_peer = h.peer("ctrl");

    // Dispatch `:configure` with the trusted quorum + wildcard
    // controller_grants. No bindings supplied (R-7 quorum-walk path).
    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let wildcard_grant = Value::Map(vec![
        (
            text("handlers"),
            Value::Map(vec![(text("include"), Value::Array(vec![text("*")]))]),
        ),
        (
            text("operations"),
            Value::Map(vec![(text("include"), Value::Array(vec![text("*")]))]),
        ),
        (
            text("resources"),
            Value::Map(vec![(text("include"), Value::Array(vec![text("/*/*")]))]),
        ),
    ]);
    let params = to_ecf(&Value::Map(vec![
        (text("bindings"), Value::Array(vec![])),
        (
            text("controller_grants"),
            Value::Array(vec![wildcard_grant]),
        ),
        (
            text("trusts_quorum"),
            Value::Bytes(q_hash.to_bytes().to_vec()),
        ),
    ]));
    let ctx = own_ctx(&handler, "configure", Some(&pc_path), params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status, STATUS_OK,
        "R-7: configure with live controller-cert must succeed; got {}",
        result.status
    );

    // Decode result; expect exactly one cap whose grantee == ctrl_peer.
    let result_value: ciborium::Value =
        ciborium::from_reader(result.result.data.as_slice()).expect("decode result");
    let result_map = result_value.as_map().expect("result is map");
    let caps = result_map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("local_peer_to_controller_caps") {
                v.as_array()
            } else {
                None
            }
        })
        .expect("result MUST carry local_peer_to_controller_caps");
    assert_eq!(
        caps.len(),
        1,
        "R-7: one live controller-cert MUST yield exactly one cap"
    );
    let cap_hash_bytes = caps[0].as_bytes().expect("cap is hash bytes");
    let cap_hash = Hash::from_bytes(cap_hash_bytes).expect("decode cap hash");
    let cap_entity = h
        .content_store
        .load(&cap_hash)
        .await
        .unwrap()
        .expect("cap in store");
    let cap_token = entity_capability::CapabilityToken::from_entity(&cap_entity).unwrap();
    assert_eq!(
        cap_token.grantee, ctrl_peer,
        "R-7: cap grantee MUST be the controller-cert's `attested` field"
    );
    let _ = cert_hash;
}

/// R-7' (Round-4 reframe — cross-impl spec):
/// Exact-wire reproduction of `acme_14_1_configure_ceremony` mirroring
/// Go's mintAndSignControllerCert + Configure flow. All steps dispatch
/// through the handler (not direct put). Includes Go's `name` field on
/// the quorum (per ext/identity/sdk/client.go::CreateQuorum).
#[tokio::test]
async fn pr7_prime_configure_via_dispatch_full_acme_flow() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    h.add_peer("ctrl", 20);

    // Persist founder identity entities in content store (the wire test
    // driver binds these via the connection envelope; the harness binds
    // directly). Without this, resolve_peer can't look them up.
    for n in ["k1", "k2", "k3"] {
        let kp = h.keypair(n);
        let id_entity = kp.peer_entity().unwrap();
        h.content_store.put(id_entity).unwrap();
    }
    let signers = vec![h.peer("k1"), h.peer("k2"), h.peer("k3")];
    let ctrl_peer = h.peer("ctrl");
    let handler = h.handler();

    // Step 1: dispatch :create_quorum with a `name` (mirrors Go's
    // `CreateQuorum(ctx, founderHashes, 2, "acme-founders-...")`).
    let canonical_q = QuorumData {
        signers: signers.clone(),
        threshold: 2,
        signer_resolution: None,
        name: Some("acme-founders-test".into()),
        metadata: None,
    };
    let q_hash = canonical_q.to_entity().unwrap().content_hash;
    let q_path = h.qualify(&path_quorum(&q_hash));
    let q_params = to_ecf(&Value::Map(vec![
        (text("name"), text("acme-founders-test")),
        (
            text("signers"),
            Value::Array(
                signers
                    .iter()
                    .map(|p| Value::Bytes(p.to_bytes().to_vec()))
                    .collect(),
            ),
        ),
        (text("threshold"), entity_ecf::integer(2)),
    ]));
    let r1 = handler
        .handle(&build_ctx_as_caller(
            &h,
            &handler,
            "create_quorum",
            Some(&q_path),
            q_params,
        ))
        .await
        .unwrap();
    assert_eq!(r1.status, STATUS_OK, "create_quorum must succeed");

    // Step 2: dispatch :create_attestation building controller-cert.
    let cert_props = vec![
        (text("function"), text("controller")),
        (text("kind"), text(KIND_IDENTITY_CERT)),
        (text("mode"), text("internal")),
    ];
    let canonical_cert = AttestationData {
        attesting: q_hash,
        attested: ctrl_peer,
        properties: cert_props.clone(),
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let cert_hash = canonical_cert.to_entity().unwrap().content_hash;
    let cert_path = h.qualify(&path_internal_cert(&cert_hash));
    let cert_params = to_ecf(&Value::Map(vec![
        (
            text("attested"),
            Value::Bytes(ctrl_peer.to_bytes().to_vec()),
        ),
        (text("attesting"), Value::Bytes(q_hash.to_bytes().to_vec())),
        (text("properties"), Value::Map(cert_props)),
    ]));
    // The founders' signatures travel WITH the create (companion DRAFT 15
    // item 52: a local create runs phase 1, so a cert created first and
    // signed afterwards is `400 attestation_not_verified`), and the create
    // keeps them before it binds (item 22).
    let mut cert_ctx = build_ctx_as_caller(
        &h,
        &handler,
        "create_attestation",
        Some(&cert_path),
        cert_params,
    );
    cert_ctx
        .included
        .extend(h.carried(&cert_hash, &["k1", "k2"]));
    let r2 = handler.handle(&cert_ctx).await.unwrap();
    assert_eq!(
        r2.status,
        STATUS_OK,
        "create_attestation must succeed; got {}: {:?}",
        r2.status,
        String::from_utf8_lossy(&r2.result.data)
    );

    // Step 3 bound 2-of-3 founder signatures at their invariant pointers
    // AFTER the create; they were kept by the create itself above, so
    // configure below reads only what the create kept.

    // Step 4: dispatch :configure. Expected: 200 with one cap.
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let cfg_params = to_ecf(&Value::Map(vec![
        (text("bindings"), Value::Array(vec![])),
        (text("controller_grants"), Value::Array(vec![])),
        (
            text("trusts_quorum"),
            Value::Bytes(q_hash.to_bytes().to_vec()),
        ),
    ]));
    let r4 = handler
        .handle(&build_ctx_as_caller(
            &h,
            &handler,
            "configure",
            Some(&pc_path),
            cfg_params,
        ))
        .await
        .unwrap();
    assert_eq!(
        r4.status,
        STATUS_OK,
        "R-7' (Round-4): configure with dispatch-bound cert must succeed; got status {} body {:?}",
        r4.status,
        String::from_utf8_lossy(&r4.result.data)
    );
}

/// R-13 (cross-impl spec, Round 7): the local-peer→controller
/// cap MUST be tree-bound at the controller-keyed canonical path
/// `system/capability/grants/identity/peer-to-controller/{controller_hex}`
/// per Go's `ext/identity/paths.go::localPeerToControllerCapPath`. Pre-R-13
/// Rust used `system/capability/grants/controller/{hex}` which broke the
/// Acme test driver's tree:get and the multi-controller addressability
/// (§11.6 / `assign_under_controller_cap` blocked).
#[tokio::test]
async fn pr13_peer_to_controller_cap_bound_at_canonical_path() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    h.add_peer("ctrl", 20);

    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let _ctrl_cert = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let ctrl_peer = h.peer("ctrl");

    // Dispatch :configure.
    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let wildcard_grant = Value::Map(vec![
        (
            text("handlers"),
            Value::Map(vec![(text("include"), Value::Array(vec![text("*")]))]),
        ),
        (
            text("operations"),
            Value::Map(vec![(text("include"), Value::Array(vec![text("*")]))]),
        ),
        (
            text("resources"),
            Value::Map(vec![(text("include"), Value::Array(vec![text("/*/*")]))]),
        ),
    ]);
    let params = to_ecf(&Value::Map(vec![
        (text("bindings"), Value::Array(vec![])),
        (
            text("controller_grants"),
            Value::Array(vec![wildcard_grant]),
        ),
        (
            text("trusts_quorum"),
            Value::Bytes(q_hash.to_bytes().to_vec()),
        ),
    ]));
    let ctx = own_ctx(&handler, "configure", Some(&pc_path), params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(result.status, STATUS_OK);

    // R-13: cap MUST be readable at the controller-keyed canonical path.
    let canonical_cap_path = h.qualify(&format!(
        "system/capability/grants/identity/peer-to-controller/{}",
        entity_attestation::hex_segment(&ctrl_peer)
    ));
    let bound_cap_hash = h
        .location_index
        .get(&canonical_cap_path)
        .expect("R-13: cap MUST be bound at peer-to-controller/{controller_hex}");

    // Sanity: the bound cap matches the cap returned in the configure result.
    let result_value: ciborium::Value =
        ciborium::from_reader(result.result.data.as_slice()).expect("decode result");
    let result_map = result_value.as_map().expect("map");
    let result_caps = result_map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("local_peer_to_controller_caps") {
                v.as_array()
            } else {
                None
            }
        })
        .expect("local_peer_to_controller_caps");
    assert_eq!(result_caps.len(), 1);
    let returned_hash = Hash::from_bytes(result_caps[0].as_bytes().unwrap()).unwrap();
    assert_eq!(
        bound_cap_hash, returned_hash,
        "R-13: bound cap hash MUST match the hash returned in the configure result"
    );

    // R-13 negative: the OLD divergent path MUST NOT carry the binding.
    let old_divergent_path = h.qualify(&format!(
        "system/capability/grants/controller/{}",
        entity_attestation::hex_segment(&ctrl_peer)
    ));
    assert!(
        h.location_index.get(&old_divergent_path).is_none(),
        "R-13: cap MUST NOT be bound at the pre-Round-7 divergent path"
    );

    // EXTENSION-IDENTITY v3.6 (I-7): the granter's self-signature MUST
    // be bound at the V7 invariant pointer path
    // `/{granter_peer_id}/system/signature/{cap_content_hash_hex}` —
    // NOT the v3.5 PI-10 `{cap_path}/signature` sibling-path convention,
    // which v3.6 removed. Downstream chain validation discovers cap
    // signatures at the invariant pointer via `find_signature_by_signer`.
    let sig_path = format!(
        "/{}/system/signature/{}",
        h.local_peer_id,
        entity_attestation::hex_segment(&bound_cap_hash)
    );
    let sig_hash_bound = h
        .location_index
        .get(&sig_path)
        .expect("v3.6 I-7: cap signature MUST be bound at V7 invariant pointer path");
    let sig_entity = h
        .content_store
        .load(&sig_hash_bound)
        .await
        .unwrap()
        .expect("sig entity in store");
    assert_eq!(
        sig_entity.entity_type, "system/signature",
        "v3.6 I-7: bound entity at invariant pointer path MUST be system/signature"
    );
    // v3.6 I-7: the old sibling path MUST NOT carry the binding.
    let old_sibling_path = format!("{}/signature", canonical_cap_path);
    assert!(
        h.location_index.get(&old_sibling_path).is_none(),
        "v3.6 I-7: cap signature MUST NOT be bound at the v3.5 PI-10 sibling path"
    );
}

/// R-12 (cross-impl spec, Round 7): `:revoke_attestation`
/// MUST create a `kind=revocation` attestation entity (per
/// EXTENSION-ATTESTATION §6.3 + EXTENSION-IDENTITY §6 / Go's
/// `handleRevokeAttestation` ext/identity/ops.go:147–...). Pre-R-12 Rust
/// just removed a tree binding — that's neither the spec wire shape
/// (`{target_hash, reason?}` not `{resource: path}`) nor the right
/// semantics (revocation is an attestation, not a remove).
#[tokio::test]
async fn pr12_revoke_attestation_creates_revocation_entity() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    h.add_peer("ctrl", 20);
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let target_cert = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );

    // Wire shape: `{target_hash, reason?}`. NO resource target.
    let handler = h.handler();
    let params = to_ecf(&Value::Map(vec![
        (text("reason"), text("test rotation cleanup")),
        (
            text("target_hash"),
            Value::Bytes(target_cert.to_bytes().to_vec()),
        ),
    ]));
    // This peer is the identity's agent, so `trusts_quorum` is the anchor
    // the revocation is authored under (companion DRAFT 16 item 56), and its
    // K-of-N travels with the request (DRAFT 15 item 52).
    h.trust_quorum(q_hash);
    let mut ctx = build_ctx_as_caller(&h, &handler, "revoke_attestation", None, params);
    ctx.included.extend(h.carried(
        &h.revocation_hash(q_hash, target_cert, "test rotation cleanup"),
        &["k1", "k2"],
    ));
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status,
        STATUS_OK,
        "R-12: revoke_attestation must succeed with target_hash + reason; got {}: {}",
        result.status,
        String::from_utf8_lossy(&result.result.data)
    );

    // R-12: a `kind=revocation` attestation MUST be in the index targeting
    // the original cert (attesting=quorum, attested=target_hash).
    let rev_hashes = h.attestation_index.lookup_by_attested(&target_cert);
    let (rev_hash_in_index, rev) = rev_hashes
        .iter()
        .find_map(|rh| {
            let r = h.attestation_index.get(rh)?;
            if r.kind() == Some("revocation") {
                Some((*rh, r))
            } else {
                None
            }
        })
        .expect("R-12: revocation attestation MUST exist in the index");
    assert_eq!(
        rev.attesting, q_hash,
        "R-12: revocation.attesting MUST be quorum_id"
    );
    assert_eq!(
        rev.attested, target_cert,
        "R-12: revocation.attested MUST be target_hash"
    );

    // R-12' (cross-impl spec, Round 8): the result entity
    // MUST carry a non-zero `revocation_hash` field equal to the minted
    // revocation entity's content_hash. Pre-R-12' Rust returned `{}`
    // (empty map), which broke Go's test assertion on `revResult.RevocationHash`.
    let result_value: ciborium::Value =
        ciborium::from_reader(result.result.data.as_slice()).expect("decode result");
    let result_map = result_value.as_map().expect("result is a map");
    let result_rev_hash_bytes = result_map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("revocation_hash") {
                v.as_bytes()
            } else {
                None
            }
        })
        .expect("R-12': result MUST carry `revocation_hash` field");
    let result_rev_hash = Hash::from_bytes(result_rev_hash_bytes).expect("decode revocation_hash");
    assert_eq!(
        result_rev_hash, rev_hash_in_index,
        "R-12': result.revocation_hash MUST equal the indexed revocation entity's hash"
    );
}

/// R-12 negative: revoke with target_hash that's not in the index returns
/// 404 target_not_found.
#[tokio::test]
async fn pr12_revoke_attestation_404_when_target_missing() {
    let mut h = Harness::new();
    h.add_peer("ctrl", 20);
    let phantom = Hash::compute("test", b"phantom-target");
    let handler = h.handler();
    let params = to_ecf(&Value::Map(vec![(
        text("target_hash"),
        Value::Bytes(phantom.to_bytes().to_vec()),
    )]));
    let ctx = build_ctx(&handler, "revoke_attestation", None, params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status, 404,
        "R-12: revoke with unknown target MUST 404"
    );
}

/// ⛔ **Item 28 (companion DRAFT 10; IDENTITY §6.0a): no live controller is
/// not an error.** A bare quorum, no bindings → `200`, no caps, and
/// `peer_config` persisted. This row asserted `404 no_live_controller` — a code
/// no specification defines — which left a quorum that revoked its sole
/// controller unable to reconfigure.
#[tokio::test]
async fn item_28_configure_with_no_live_controller_is_200_with_no_caps() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    let q_hash = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);

    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let params = to_ecf(&Value::Map(vec![
        (text("bindings"), Value::Array(vec![])),
        (text("controller_grants"), Value::Array(vec![])),
        (
            text("trusts_quorum"),
            Value::Bytes(q_hash.to_bytes().to_vec()),
        ),
    ]));
    let ctx = own_ctx(&handler, "configure", Some(&pc_path), params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(result.status, 200, "item 28: no live controller → 200");
    let v: Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
    let caps = v
        .as_map()
        .and_then(|m| {
            m.iter()
                .find(|(k, _)| k.as_text() == Some("local_peer_to_controller_caps"))
        })
        .and_then(|(_, v)| v.as_array().cloned())
        .expect("caps field");
    assert!(caps.is_empty(), "no controller → no caps");
    assert!(
        h.location_index.get(&pc_path).is_some(),
        "peer_config is persisted"
    );
}

/// ⛔ **Item 36 (companion DRAFT 12; IDENTITY §6.0a): an unverified
/// controller cert is ignored, never fatal.** A genuine controller cert
/// (K-of-N by the quorum) and an UNSIGNED one under the same quorum → `200`,
/// one cap, to the genuine controller. Phase 2 filtered on liveness alone and
/// phase 3 then refused the whole call `403 controller_invalid`: anyone who
/// could bind one attestation the index finds held a veto over `configure`.
/// go's `identity_configure_ignores_an_unverified_controller`.
#[tokio::test]
async fn item_36_configure_ignores_an_unverified_controller() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("ctrl", 20);
    h.add_peer("rogue", 21);
    let q_hash = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    h.add_identity_cert("quorum", "rogue", "controller", "public", &[], None);

    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let params = to_ecf(&Value::Map(vec![
        (text("bindings"), Value::Array(vec![])),
        (text("controller_grants"), Value::Array(vec![])),
        (
            text("trusts_quorum"),
            Value::Bytes(q_hash.to_bytes().to_vec()),
        ),
    ]));
    let ctx = own_ctx(&handler, "configure", Some(&pc_path), params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status, 200,
        "item 36: an unsigned controller cert is no veto"
    );
    let v: Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
    let caps = v
        .as_map()
        .and_then(|m| {
            m.iter()
                .find(|(k, _)| k.as_text() == Some("local_peer_to_controller_caps"))
        })
        .and_then(|(_, v)| v.as_array().cloned())
        .expect("caps field");
    assert_eq!(caps.len(), 1, "one cap: the unsigned cert controls nothing");
    let cap_hash = Hash::from_bytes(caps[0].as_bytes().unwrap()).unwrap();
    let cap = entity_capability::CapabilityToken::from_entity(
        &h.content_store.load(&cap_hash).await.unwrap().unwrap(),
    )
    .unwrap();
    assert_eq!(cap.grantee, h.peer("ctrl"), "to the genuine controller");
}

/// R-10 (cross-impl spec): `:configure` with bindings
/// MUST validate per spec §6.1 / PR-8.4. Three error subcodes:
/// - 400 `binding_missing_handle_cert` / `binding_missing_agent_cert` for zero hash
/// - 404 `binding_cert_not_found` for unresolvable hash
/// - 400 `binding_cert_wrong_kind` for resolved entity with wrong kind/function
/// Happy-path: handle_cert (function=controller) + agent_cert (function=agent),
/// both signed and live → 200 with caps.
#[tokio::test]
async fn pr10_configure_with_bindings_happy_path() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    h.add_peer("ctrl", 20);
    h.add_peer("agent", 30);

    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let ctrl_cert = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let agent_cert = h.add_identity_cert("ctrl", "agent", "agent", "internal", &["ctrl"], None);

    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let binding = Value::Map(vec![
        (
            text("agent_cert"),
            Value::Bytes(agent_cert.to_bytes().to_vec()),
        ),
        (
            text("handle_cert"),
            Value::Bytes(ctrl_cert.to_bytes().to_vec()),
        ),
    ]);
    let params = to_ecf(&Value::Map(vec![
        (text("bindings"), Value::Array(vec![binding])),
        (text("controller_grants"), Value::Array(vec![])),
        (
            text("trusts_quorum"),
            Value::Bytes(q_hash.to_bytes().to_vec()),
        ),
    ]));
    let ctx = own_ctx(&handler, "configure", Some(&pc_path), params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status, STATUS_OK,
        "R-10: bindings happy path must succeed; got {}",
        result.status
    );
}

/// PI-2 (PROPOSAL-IDENTITY-COMPOSITION-CLEANUP §PI-2, Rev 3): binding
/// referencing a non-live controller is a phase-2 hard error
/// (`400 binding_controller_not_live`). Builds a valid live-controller
/// scenario, then revokes the controller cert before configure runs;
/// the binding's agent_cert.attesting now references a no-longer-live
/// controller's identity → reject.
#[tokio::test]
async fn pi2_binding_controller_not_live_returns_400() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("ctrl", 20);
    h.add_peer("agent", 30);
    h.add_peer("orphan", 40);

    let q_hash = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));

    // Live controller cert under the trusted quorum.
    let ctrl_cert = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    // Agent cert chains under a DIFFERENT (non-live) identity — `orphan`
    // is a peer with no controller cert under the trusted quorum.
    // Manually-constructed AttestationData since add_identity_cert would
    // chain it through `ctrl` (live).
    let orphan = h.peer("orphan");
    let agent = h.peer("agent");
    let agent_cert_data = AttestationData {
        attesting: orphan,
        attested: agent,
        properties: vec![
            (text("function"), text("agent")),
            (text("kind"), text(KIND_IDENTITY_CERT)),
            (text("mode"), text("internal")),
        ],
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let agent_cert_entity = agent_cert_data.to_entity().unwrap();
    let agent_cert = agent_cert_entity.content_hash;
    h.content_store.put(agent_cert_entity).unwrap();
    h.attestation_index.insert(agent_cert, agent_cert_data);
    let agent_cert_path = h.qualify(&path_internal_cert(&agent_cert));
    h.location_index.set(&agent_cert_path, agent_cert);
    h.sign_with(&agent_cert, &["orphan"]);

    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let binding = Value::Map(vec![
        (
            text("agent_cert"),
            Value::Bytes(agent_cert.to_bytes().to_vec()),
        ),
        (
            text("handle_cert"),
            Value::Bytes(ctrl_cert.to_bytes().to_vec()),
        ),
    ]);
    let params = to_ecf(&Value::Map(vec![
        (text("bindings"), Value::Array(vec![binding])),
        (text("controller_grants"), Value::Array(vec![])),
        (
            text("trusts_quorum"),
            Value::Bytes(q_hash.to_bytes().to_vec()),
        ),
    ]));
    let ctx = own_ctx(&handler, "configure", Some(&pc_path), params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status, 400,
        "PI-2: non-live controller binding MUST 400"
    );

    // Verify the error code is `binding_controller_not_live`.
    let result_value: ciborium::Value =
        ciborium::from_reader(result.result.data.as_slice()).expect("decode result");
    let result_map = result_value.as_map().expect("error map");
    let code = result_map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("code") {
                v.as_text()
            } else {
                None
            }
        })
        .unwrap_or("");
    assert_eq!(
        code, "binding_controller_not_live",
        "PI-2: error code MUST be `binding_controller_not_live`"
    );
}

/// R-10 negative: zero handle_cert hash → 400 `binding_missing_handle_cert`.
#[tokio::test]
async fn pr10_binding_zero_handle_cert_returns_400_missing() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("ctrl", 20);
    h.add_peer("agent", 30);
    let q_hash = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let _ = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let agent_cert = h.add_identity_cert("ctrl", "agent", "agent", "internal", &["ctrl"], None);

    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let binding = Value::Map(vec![
        (
            text("agent_cert"),
            Value::Bytes(agent_cert.to_bytes().to_vec()),
        ),
        (
            text("handle_cert"),
            Value::Bytes(Hash::zero().to_bytes().to_vec()),
        ),
    ]);
    let params = to_ecf(&Value::Map(vec![
        (text("bindings"), Value::Array(vec![binding])),
        (text("controller_grants"), Value::Array(vec![])),
        (
            text("trusts_quorum"),
            Value::Bytes(q_hash.to_bytes().to_vec()),
        ),
    ]));
    let ctx = own_ctx(&handler, "configure", Some(&pc_path), params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(result.status, 400, "R-10: zero handle_cert MUST return 400");
}

/// R-10 negative: handle_cert hash that doesn't resolve → 404 `binding_cert_not_found`.
#[tokio::test]
async fn pr10_binding_unresolvable_handle_cert_returns_404() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("ctrl", 20);
    h.add_peer("agent", 30);
    let q_hash = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let _ = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let agent_cert = h.add_identity_cert("ctrl", "agent", "agent", "internal", &["ctrl"], None);

    let phantom = Hash::compute("test", b"phantom-handle-cert-not-in-store");
    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let binding = Value::Map(vec![
        (
            text("agent_cert"),
            Value::Bytes(agent_cert.to_bytes().to_vec()),
        ),
        (
            text("handle_cert"),
            Value::Bytes(phantom.to_bytes().to_vec()),
        ),
    ]);
    let params = to_ecf(&Value::Map(vec![
        (text("bindings"), Value::Array(vec![binding])),
        (text("controller_grants"), Value::Array(vec![])),
        (
            text("trusts_quorum"),
            Value::Bytes(q_hash.to_bytes().to_vec()),
        ),
    ]));
    let ctx = own_ctx(&handler, "configure", Some(&pc_path), params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status, 404,
        "R-10: unresolvable handle_cert MUST return 404 binding_cert_not_found"
    );
}

/// R-10 negative: handle_cert resolves but is wrong function (e.g., agent
/// instead of controller/identifier) → 400 `binding_cert_wrong_kind`.
#[tokio::test]
async fn pr10_binding_wrong_function_returns_400_wrong_kind() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("ctrl", 20);
    h.add_peer("agent", 30);
    h.add_peer("agent2", 31);
    let q_hash = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let _ = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    // Two agent certs; we'll put an agent cert in the handle_cert slot
    // (wrong function — handle_cert should be controller or identifier).
    let agent_cert_a = h.add_identity_cert("ctrl", "agent", "agent", "internal", &["ctrl"], None);
    let agent_cert_b = h.add_identity_cert("ctrl", "agent2", "agent", "internal", &["ctrl"], None);

    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let binding = Value::Map(vec![
        (
            text("agent_cert"),
            Value::Bytes(agent_cert_a.to_bytes().to_vec()),
        ),
        (
            text("handle_cert"),
            Value::Bytes(agent_cert_b.to_bytes().to_vec()),
        ),
    ]);
    let params = to_ecf(&Value::Map(vec![
        (text("bindings"), Value::Array(vec![binding])),
        (text("controller_grants"), Value::Array(vec![])),
        (
            text("trusts_quorum"),
            Value::Bytes(q_hash.to_bytes().to_vec()),
        ),
    ]));
    let ctx = own_ctx(&handler, "configure", Some(&pc_path), params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status, 400,
        "R-10: wrong-function handle_cert MUST return 400 binding_cert_wrong_kind"
    );
}

/// R-8 (cross-impl spec): `:supersede_attestation` aligns
/// with EXTENSION-ATTESTATION §6.1 flat AttestationData wire shape (Go's
/// reference impl). Pre-R-8 Rust expected `{previous_hash, ...}` (per §6.2's
/// inconsistent pseudo-spec), causing 400 invalid_params on Go-sent requests.
/// Wire shape: `{attesting, attested, supersedes, properties?, not_before?,
/// expires_at?}` where `supersedes` references the predecessor.
#[tokio::test]
async fn pr8_supersede_attestation_succeeds_with_attestation_data_shape() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    h.add_peer("ctrl", 20);
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let ctrl_cert = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let predecessor = h.attestation_index.get(&ctrl_cert).unwrap();

    let handler = h.handler();
    let params = to_ecf(&Value::Map(vec![
        (
            text("attested"),
            Value::Bytes(predecessor.attested.to_bytes().to_vec()),
        ),
        (
            text("attesting"),
            Value::Bytes(predecessor.attesting.to_bytes().to_vec()),
        ),
        (
            text("supersedes"),
            Value::Bytes(ctrl_cert.to_bytes().to_vec()),
        ),
    ]));
    // The successor's signatures travel with it (companion DRAFT 15 item 52).
    let successor = AttestationData {
        supersedes: Some(ctrl_cert),
        ..predecessor.clone()
    };
    let mut ctx = build_ctx_as_caller(&h, &handler, "supersede_attestation", None, params);
    ctx.included
        .extend(h.carried(&successor.to_entity().unwrap().content_hash, &["k1", "k2"]));
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status, STATUS_OK,
        "R-8: supersede with §6.1 AttestationData shape MUST succeed; got {}",
        result.status
    );
    assert_eq!(
        result.result.entity_type,
        "system/identity/supersede-attestation-result"
    );
}

/// R-8' (Round-6 reframe): identity supersede MUST allow `attested` to
/// change (controller rotation legitimately points the cert at a new key).
/// Pre-R-8' Rust enforced strict §6.2 attested-match, which made
/// controller_rotation impossible. Go's `handleSupersedeAttestation`
/// validates only KIND match, not attesting/attested.
#[tokio::test]
async fn pr8_prime_supersede_allows_attested_change_for_rotation() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    h.add_peer("ctrl_old", 20);
    h.add_peer("ctrl_new", 21);
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));

    // OLD controller cert, K-of-N signed.
    let old_cert = h.add_identity_cert(
        "quorum",
        "ctrl_old",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let predecessor = h.attestation_index.get(&old_cert).unwrap();
    let new_ctrl = h.peer("ctrl_new");

    // Supersede with NEW attested (controller rotation). Properties retain
    // the same kind=identity-cert, function=controller, mode=public.
    let handler = h.handler();
    let new_props = Value::Map(vec![
        (text("function"), text("controller")),
        (text("kind"), text(KIND_IDENTITY_CERT)),
        (text("mode"), text("public")),
    ]);
    let params = to_ecf(&Value::Map(vec![
        (text("attested"), Value::Bytes(new_ctrl.to_bytes().to_vec())),
        (
            text("attesting"),
            Value::Bytes(predecessor.attesting.to_bytes().to_vec()),
        ),
        (text("properties"), new_props),
        (
            text("supersedes"),
            Value::Bytes(old_cert.to_bytes().to_vec()),
        ),
    ]));
    // The successor's signatures travel with it (companion DRAFT 15 item 52).
    let successor = AttestationData {
        attested: new_ctrl,
        supersedes: Some(old_cert),
        ..predecessor.clone()
    };
    let mut ctx = build_ctx_as_caller(&h, &handler, "supersede_attestation", None, params);
    ctx.included
        .extend(h.carried(&successor.to_entity().unwrap().content_hash, &["k1", "k2"]));
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status,
        STATUS_OK,
        "R-8': supersede MUST allow attested-change for controller rotation; got {}: {}",
        result.status,
        String::from_utf8_lossy(&result.result.data)
    );
}

/// R-8' kind-match: predecessor and successor MUST share `properties.kind`.
/// Crossing kinds via supersede is a structural error (e.g., identity-cert
/// can't supersede an identity-rotation-recovery).
#[tokio::test]
async fn pr8_prime_supersede_rejects_kind_mismatch() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("ctrl", 20);
    let q_hash = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let ctrl_cert = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let predecessor = h.attestation_index.get(&ctrl_cert).unwrap();

    let handler = h.handler();
    // Supersede with a different kind (rotation-recovery) — should reject.
    let bad_props = Value::Map(vec![(
        text("kind"),
        text(crate::kinds::KIND_IDENTITY_ROTATION_RECOVERY),
    )]);
    let params = to_ecf(&Value::Map(vec![
        (
            text("attested"),
            Value::Bytes(predecessor.attested.to_bytes().to_vec()),
        ),
        (
            text("attesting"),
            Value::Bytes(predecessor.attesting.to_bytes().to_vec()),
        ),
        (text("properties"), bad_props),
        (
            text("supersedes"),
            Value::Bytes(ctrl_cert.to_bytes().to_vec()),
        ),
    ]));
    let ctx = build_ctx(&handler, "supersede_attestation", None, params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(result.status, 400, "R-8': kind mismatch MUST 400");
}

/// PI-1 (PROPOSAL-IDENTITY-COMPOSITION-CLEANUP §PI-1, Rev 3):
/// `:supersede_attestation` for non-REBIND_KINDS preserves predecessor's
/// attesting/attested per substrate `:supersede` semantics. Caller-supplied
/// attesting/attested fields are IGNORED (the new attestation inherits
/// from the predecessor). Only properties + bounds may change.
///
/// Test scenario: kind=identity-rotation-recovery (NOT in REBIND_KINDS).
/// Caller passes bogus attesting/attested; the new attestation MUST keep
/// the predecessor's fields.
#[tokio::test]
async fn pi1_supersede_non_rebind_kind_preserves_attesting_attested() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("ctrl", 20);
    h.add_peer("new_ctrl", 21);
    h.add_peer("other", 30);
    let q_hash = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));

    // Pre-build a controller cert (target of the rotation) and a
    // rotation-recovery predecessor pointing to it.
    let target_cert = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let new_ctrl = h.peer("new_ctrl");
    let old_handle = h.peer("ctrl");
    let (prev_hash, prev_data) =
        h.add_rotation_recovery(q_hash, new_ctrl, target_cert, old_handle, &["k1", "k2"]);

    let handler = h.handler();

    // Supersede with bogus attesting/attested. Per PI-1 non-rebind path,
    // these caller-supplied values MUST be ignored.
    let bogus = h.peer("other");
    let new_props = Value::Map(vec![
        (
            text("kind"),
            text(crate::kinds::KIND_IDENTITY_ROTATION_RECOVERY),
        ),
        (
            text("old_handle"),
            Value::Bytes(old_handle.to_bytes().to_vec()),
        ),
        (
            text("target_cert"),
            Value::Bytes(target_cert.to_bytes().to_vec()),
        ),
    ]);
    let params = to_ecf(&Value::Map(vec![
        (text("attested"), Value::Bytes(bogus.to_bytes().to_vec())),
        (text("attesting"), Value::Bytes(bogus.to_bytes().to_vec())),
        (text("properties"), new_props),
        (
            text("supersedes"),
            Value::Bytes(prev_hash.to_bytes().to_vec()),
        ),
    ]));
    // The successor's signatures travel with it (companion DRAFT 15 item 52),
    // and this peer is the identity's agent, so `trusts_quorum` is the
    // recovery's anchor (item 55).
    h.trust_quorum(q_hash);
    let successor = AttestationData {
        supersedes: Some(prev_hash),
        ..prev_data.clone()
    };
    let mut ctx = build_ctx_as_caller(&h, &handler, "supersede_attestation", None, params);
    ctx.included
        .extend(h.carried(&successor.to_entity().unwrap().content_hash, &["k1", "k2"]));
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status, 200,
        "PI-1: non-rebind supersede must succeed (got status {})",
        result.status
    );

    // Decode result; resolve the new entity; verify attesting/attested
    // came from the predecessor, NOT the caller-supplied bogus fields.
    let result_value: ciborium::Value =
        ciborium::from_reader(result.result.data.as_slice()).expect("decode result");
    let result_map = result_value.as_map().expect("result map");
    let new_hash_bytes = result_map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("attestation_hash") {
                v.as_bytes()
            } else {
                None
            }
        })
        .expect("attestation_hash");
    let new_hash = Hash::from_bytes(new_hash_bytes).expect("hash bytes");
    let new_att = h.attestation_index.get(&new_hash).expect("new attestation");
    assert_eq!(
        new_att.attesting, prev_data.attesting,
        "PI-1: non-rebind kind MUST preserve attesting from predecessor"
    );
    assert_eq!(
        new_att.attested, prev_data.attested,
        "PI-1: non-rebind kind MUST preserve attested from predecessor"
    );
}

/// R-11 (cross-impl spec, Round 6): `:publish_attestation`
/// is a path-MOVE, not a duplicate. After `:publish_attestation` from
/// internal → public, the OLD internal-cert path MUST be unbound. Pre-R-11
/// Rust left the old binding in place, violating the audience-separation
/// invariant (internal cert discoverable at the internal path post-publish).
#[tokio::test]
async fn pr11_publish_attestation_moves_does_not_duplicate() {
    let mut h = Harness::new();
    h.add_peer("ctrl", 20);
    h.add_peer("agent", 30);
    let handler = h.handler();
    let _ = h.peer("ctrl");
    let _ = h.peer("agent");

    // Pre-bind an internal-mode agent cert.
    let cert_hash = h.add_identity_cert("ctrl", "agent", "agent", "internal", &["ctrl"], None);

    // Verify the cert is bound at the internal path.
    let internal_path = h.qualify(&crate::paths::path_internal_cert(&cert_hash));
    assert!(
        h.location_index.get(&internal_path).is_some(),
        "precondition: cert bound at internal path"
    );

    // Dispatch :publish_attestation to promote internal → public.
    let params = to_ecf(&Value::Map(vec![
        (
            text("attestation_hash"),
            Value::Bytes(cert_hash.to_bytes().to_vec()),
        ),
        (text("new_mode"), text("public")),
    ]));
    let ctx = build_ctx_as_caller(&h, &handler, "publish_attestation", None, params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(result.status, STATUS_OK);

    // Cert is bound at the new public path.
    let public_path = h.qualify(&crate::paths::path_public_cert(&cert_hash));
    assert!(
        h.location_index.get(&public_path).is_some(),
        "R-11: cert MUST be bound at the new public path"
    );

    // R-11: cert MUST be UNBOUND at the old internal path (move semantics).
    assert!(
        h.location_index.get(&internal_path).is_none(),
        "R-11: cert MUST be unbound at the old internal path post-publish (move, not copy)"
    );
}

/// R-9 (cross-impl spec): `:publish_attestation` result
/// field name is `new_path`, NOT `storage_path`. Pre-R-9 Rust emitted
/// `storage_path`, causing Go's `IdentityPublishAttestationResultData.NewPath`
/// to decode to empty string. The publish op is the path-move primitive;
/// `new_path` is the post-move canonical destination.
#[tokio::test]
async fn publish_attestation_result_uses_new_path_field() {
    let mut h = Harness::new();
    h.add_peer("ctrl", 20);
    h.add_peer("agent", 30);
    let handler = h.handler();
    let ctrl = h.peer("ctrl");
    let agent = h.peer("agent");

    // Pre-bind an internal-mode agent cert. (publish promotes/demotes
    // between modes; agent function is the only kind allowed to publish
    // per §6 — the publish gate filters at function=agent.)
    let cert_hash = h.add_identity_cert("ctrl", "agent", "agent", "internal", &["ctrl"], None);
    let _ = ctrl;
    let _ = agent;

    // Dispatch :publish_attestation to promote internal → public.
    let params = to_ecf(&Value::Map(vec![
        (
            text("attestation_hash"),
            Value::Bytes(cert_hash.to_bytes().to_vec()),
        ),
        (text("new_mode"), text("public")),
    ]));
    let ctx = build_ctx_as_caller(&h, &handler, "publish_attestation", None, params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(result.status, STATUS_OK, "publish_attestation must succeed");
    assert_eq!(
        result.result.entity_type,
        "system/identity/publish-attestation-result"
    );

    // Decode result and confirm `new_path` is populated, `storage_path` absent.
    let result_value: ciborium::Value =
        ciborium::from_reader(result.result.data.as_slice()).expect("decode result");
    let result_map = result_value.as_map().expect("result map");
    let new_path = result_map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("new_path") {
                v.as_text()
            } else {
                None
            }
        })
        .expect("R-9: result MUST carry `new_path` field");
    assert!(
        new_path.contains("system/identity/public/cert/"),
        "R-9: new_path must be the canonical post-move path, got {}",
        new_path
    );
    assert!(
        result_map
            .iter()
            .all(|(k, _)| k.as_text() != Some("storage_path")),
        "R-9: result MUST NOT carry `storage_path` (renamed to `new_path`)"
    );
}

/// R-1 negative: pre-R-1 Rust silently accepted top-level `kind`. Lock in
/// the new strict behavior — kind at top level (instead of nested under
/// `properties`) MUST return 400 invalid_params for clarity.
#[tokio::test]
async fn create_attestation_rejects_flat_top_level_kind() {
    let mut h = Harness::new();
    h.add_peer("ctrl", 20);
    h.add_peer("agent", 30);
    let handler = h.handler();
    let ctrl = h.peer("ctrl");
    let agent = h.peer("agent");
    let params = to_ecf(&Value::Map(vec![
        (text("attested"), Value::Bytes(agent.to_bytes().to_vec())),
        (text("attesting"), Value::Bytes(ctrl.to_bytes().to_vec())),
        // kind / function / mode at TOP level — pre-R-1 shape, now invalid.
        (text("function"), text("agent")),
        (text("kind"), text(KIND_IDENTITY_CERT)),
        (text("mode"), text("internal")),
    ]));
    let ctx = build_ctx(&handler, "create_attestation", None, params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status, 400,
        "R-1: flat top-level kind/mode/function MUST be rejected"
    );
}

#[tokio::test]
async fn process_attestation_validates_then_succeeds() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    h.add_peer("ctrl", 20);
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let cert_hash = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let handler = h.handler();
    // Item 59: the request is the stored path; params carry nothing.
    let result = h
        .process(&handler, &h.qualify(&path_public_cert(&cert_hash)))
        .await;
    assert_eq!(
        status_code(&result),
        (STATUS_OK, String::new()),
        "process_attestation should succeed"
    );
}

// ===========================================================================
// §9.4 fail-closed compromise-recovery
// ===========================================================================

#[tokio::test]
async fn rotation_recovery_fails_closed_without_cached_quorum_publish() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    h.add_peer("ctrl_old", 20);
    h.add_peer("ctrl_new", 21);
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let target_cert = h.add_identity_cert(
        "quorum",
        "ctrl_old",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let old_handle = h.peer("ctrl_old");
    let new_key = h.peer("ctrl_new");
    let (recovery_hash, _) =
        h.add_rotation_recovery(q_hash, new_key, target_cert, old_handle, &["k1", "k2"]);
    let handler = h.handler();
    let path = h.qualify(&path_public_cert(&recovery_hash));
    // ⚠ **This row asserted only `!= 200`**, so when item 59 refused its
    // params-only request `400 path_required` it stayed green, measuring
    // nothing. The pair, and the path the request now names.
    //
    // No cached publish and no `trusts_quorum`: this reader holds NO anchor
    // for the identity, so the recovery is not applied (item 55), with item
    // 52's one code — and §9.4's reason is not on the wire, which would tell
    // a caller whether this contact holds an anchor for the handle.
    let result = h.process(&handler, &path).await;
    assert_eq!(
        status_code(&result),
        (400, "attestation_not_verified".into()),
        "a recovery this reader holds no anchor for fails closed"
    );
    // ⚠ **This asserted `None`, "phase 2a: unbound"** — the defect item 59
    // (DRAFT 17) names: phase 2a is for a binding that ARRIVES, and this
    // path was invoked. Refused, and still bound.
    assert!(
        h.location_index.get(&path).is_some(),
        "an invoked process_attestation unbinds nothing (item 59)"
    );
}

#[tokio::test]
async fn rotation_recovery_succeeds_with_cached_quorum_publish() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    h.add_peer("ctrl_old", 20);
    h.add_peer("ctrl_new", 21);
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let target_cert = h.add_identity_cert(
        "quorum",
        "ctrl_old",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let old_handle = h.peer("ctrl_old");
    // Seed the contact-quorum cache with a quorum-publish.
    h.add_quorum_publish_cache(q_hash, &["k1", "k2", "k3"], 2, old_handle, &["k1", "k2"]);
    let new_key = h.peer("ctrl_new");
    let (recovery_hash, _) =
        h.add_rotation_recovery(q_hash, new_key, target_cert, old_handle, &["k1", "k2"]);
    let handler = h.handler();
    let result = h
        .process(&handler, &h.qualify(&path_public_cert(&recovery_hash)))
        .await;
    assert_eq!(
        status_code(&result),
        (STATUS_OK, String::new()),
        "recovery with cached quorum-publish should succeed"
    );
}

// ===========================================================================
// Companion DRAFT 15 item 55: a lifecycle event whose `target_cert` is not
// found is `404 attestation_not_found`, and it is not applied.
//
// ⚠ **This row was PI-5's "a phase-2 failure emits a failure_observation"**,
// driven by exactly this retirement: phase 1 passed, the missing target
// failed in phase 2, and the handler emitted an event and answered `200`.
// Item 55 moves the missing target into phase 1, so that road to the event
// stream is gone. The stream itself remains, for a cap-issuance failure,
// which no row drives.
// ===========================================================================

#[tokio::test]
async fn item55_a_lifecycle_event_with_no_target_is_404_and_not_applied() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("ctrl", 20);
    h.add_peer("retired", 21);
    let q_hash = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    h.trust_quorum(q_hash);
    let _ctrl_cert = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let bogus_target = Hash::compute("test/missing", b"target");
    let retirement = AttestationData {
        attesting: q_hash,
        attested: h.peer("retired"),
        properties: vec![
            (text("kind"), text(crate::kinds::KIND_IDENTITY_RETIREMENT)),
            (
                text("target_cert"),
                Value::Bytes(bogus_target.to_bytes().to_vec()),
            ),
        ],
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let entity = retirement.to_entity().unwrap();
    let retirement_hash = entity.content_hash;
    h.content_store.put(entity).unwrap();
    h.attestation_index.insert(retirement_hash, retirement);
    h.sign_with(&retirement_hash, &["k1", "k2"]);
    let path = h.qualify(&path_public_cert(&retirement_hash));
    h.location_index.set(&path, retirement_hash);

    let events_prefix = h.qualify("system/identity/events/");
    let before = h.location_index.list(&events_prefix).len();
    let handler = h.handler();
    let result = h.process(&handler, &path).await;
    assert_eq!(
        status_code(&result),
        (404, "attestation_not_found".into()),
        "a retirement whose target is not found is 404 (item 55)"
    );
    assert_eq!(
        h.location_index.get(&path),
        Some(retirement_hash),
        "an invoked process_attestation unbinds nothing (DRAFT 17 item 59)"
    );
    assert_eq!(
        h.location_index.list(&events_prefix).len(),
        before,
        "nothing reached phase 2, so nothing was emitted"
    );
}

#[tokio::test]
async fn pi13_revoke_attestation_writes_a_marker_and_keeps_the_signature() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("ctrl", 20);
    let q_hash = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));

    // Build live controller cert + run :configure to issue + bind cap.
    let _ctrl_cert = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let configure_params = to_ecf(&Value::Map(vec![
        (text("bindings"), Value::Array(vec![])),
        (text("controller_grants"), Value::Array(vec![])),
        (
            text("trusts_quorum"),
            Value::Bytes(q_hash.to_bytes().to_vec()),
        ),
    ]));
    let configure_ctx =
        build_ctx_as_caller(&h, &handler, "configure", Some(&pc_path), configure_params);
    let configure_result = handler.handle(&configure_ctx).await.expect("configure ok");
    assert_eq!(configure_result.status, STATUS_OK, "configure must succeed");

    // Sanity: cap + signature are bound at canonical paths.
    let ctrl_peer = h.peer("ctrl");
    let cap_path = h.qualify(&format!(
        "system/capability/grants/identity/peer-to-controller/{}",
        entity_attestation::hex_segment(&ctrl_peer)
    ));
    let cap_hash = h
        .location_index
        .get(&cap_path)
        .expect("cap bound pre-revoke");
    // v3.6 I-7: signature at invariant pointer path, not sibling.
    let sig_path = format!(
        "/{}/system/signature/{}",
        h.local_peer_id,
        entity_attestation::hex_segment(&cap_hash)
    );
    assert!(
        h.location_index.get(&sig_path).is_some(),
        "signature bound at invariant pointer pre-revoke"
    );

    // Locate the controller cert hash for revoke.
    let ctrl_cert = _ctrl_cert;
    // Revoke the controller cert.
    let revoke_params = to_ecf(&Value::Map(vec![
        (text("reason"), text("PI-13 cascade test")),
        (
            text("target_hash"),
            Value::Bytes(ctrl_cert.to_bytes().to_vec()),
        ),
    ]));
    let mut revoke_ctx =
        build_ctx_as_caller(&h, &handler, "revoke_attestation", None, revoke_params);
    revoke_ctx.included.extend(h.carried(
        &h.revocation_hash(q_hash, ctrl_cert, "PI-13 cascade test"),
        &["k1", "k2"],
    ));
    let revoke_result = handler.handle(&revoke_ctx).await.expect("revoke ok");
    assert_eq!(revoke_result.status, STATUS_OK, "revoke must succeed");

    // ⛔ **The MARKER is the revocation, and the signature STAYS `[MUST]`**
    // (S-7, S-10; post-`0.8.3.25`).
    //
    // This test used to assert the opposite of its second half — *"revoke MUST
    // cascade-unbind the cap signature"* — and that assertion was load-bearing
    // under the old §5.1, where unbinding the cap's path WAS the revocation.
    // S-7 deletes that rule (*"a missing or rebound path is not evidence
    // either way"*), so a cascade that only unbinds **revokes nothing**, and
    // S-7's `unregister` ruling settles the signature half: *"a signature is
    // not authority (markers are), and an orphaned signature is harmless"*,
    // while S-10 forbids displacing a verified binding at all.
    //
    // So the assertions invert: the marker must be there, and the signature
    // must still be there. (`entity-core-go` `-06-g` §2.1 warned every seat
    // that this exact test would have to change, and that nothing would notice
    // if it did not: *"no existing test noticed until go added
    // `TestRoleSweepWritesMarker_*`"*.)
    assert!(
        h.location_index
            .get(&entity_hash::revocation_marker_path(
                &h.local_peer_id,
                &cap_hash
            ))
            .is_some(),
        "S-7: the identity cascade MUST write a revocation marker — unbinding the cap's \
         path is not a revocation, and without the marker the cascade is a silent no-op"
    );
    assert!(
        h.location_index.get(&cap_path).is_none(),
        "the index entry is still unbound — housekeeping, not the authority"
    );
    assert!(
        h.location_index.get(&sig_path).is_some(),
        "S-10: a verified signature binding is never displaced, and an orphaned \
         signature is harmless"
    );
}

// ===========================================================================
// PI-11 (PROPOSAL-IDENTITY-COMPOSITION-CLEANUP §PI-11): per-function
// valid-modes enforcement at :create_attestation. Reject (function, mode)
// combinations the §4.2 table doesn't permit with `400
// invalid_mode_for_function`. Error envelope MUST carry `function`,
// `attempted_mode`, and `valid_modes_for_function` (array).
// ===========================================================================

#[tokio::test]
async fn pi11_create_attestation_rejects_identifier_public() {
    // function=identifier MUST be mode=internal only.
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("ident", 20);
    let q_hash = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let ident_peer = h.peer("ident");

    let handler = h.handler();
    let props = Value::Map(vec![
        (text("function"), text("identifier")),
        (text("kind"), text(KIND_IDENTITY_CERT)),
        (text("mode"), text("public")),
    ]);
    let params = to_ecf(&Value::Map(vec![
        (
            text("attested"),
            Value::Bytes(ident_peer.to_bytes().to_vec()),
        ),
        (text("attesting"), Value::Bytes(q_hash.to_bytes().to_vec())),
        (text("properties"), props),
    ]));
    // Resource path doesn't matter — phase 1 should reject.
    let bogus_path = h.qualify("system/identity/public/cert/00");
    let ctx = build_ctx(&handler, "create_attestation", Some(&bogus_path), params);
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        result.status, 400,
        "PI-11: identifier+public MUST 400 invalid_mode_for_function"
    );

    // Verify error envelope shape.
    let value: ciborium::Value =
        ciborium::from_reader(result.result.data.as_slice()).expect("decode result");
    let map = value.as_map().expect("error map");
    let code = map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("code") {
                v.as_text()
            } else {
                None
            }
        })
        .unwrap_or("");
    assert_eq!(code, "invalid_mode_for_function", "PI-11: error code");

    let function_field = map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("function") {
                v.as_text()
            } else {
                None
            }
        })
        .unwrap_or("");
    assert_eq!(
        function_field, "identifier",
        "PI-11: error MUST carry function"
    );

    let attempted = map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("attempted_mode") {
                v.as_text()
            } else {
                None
            }
        })
        .unwrap_or("");
    assert_eq!(
        attempted, "public",
        "PI-11: error MUST carry attempted_mode"
    );

    let valid = map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("valid_modes_for_function") {
                v.as_array()
            } else {
                None
            }
        })
        .expect("PI-11: error MUST carry valid_modes_for_function array");
    assert_eq!(valid.len(), 1, "identifier has only one valid mode");
    assert_eq!(valid[0].as_text(), Some("internal"));
}

#[tokio::test]
async fn pi11_create_attestation_accepts_valid_combinations() {
    // function=controller, mode=public is valid (top-level controller).
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("ctrl", 20);
    let q_hash = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));

    // add_identity_cert internally calls :create_attestation; if PI-11
    // were over-aggressive this would fail.
    let cert_hash = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    assert!(
        h.attestation_index.get(&cert_hash).is_some(),
        "PI-11: controller+public MUST be accepted"
    );
}

// ===========================================================================
// AttestationStore — finds live agent cert
// ===========================================================================

#[test]
fn attestation_store_finds_live_agent_cert() {
    use entity_handler::AttestationStatus;

    let mut h = Harness::new();
    h.add_peer("ctrl", 20);
    h.add_peer("agent", 30);
    let cert = h.add_identity_cert("ctrl", "agent", "agent", "internal", &["ctrl"], None);
    let store = crate::IdentityAttestationStore::new(
        h.attestation_index.clone(),
        h.content_store.clone(),
        h.location_index.clone(),
    );
    let agent_hash = h.peer("agent");
    let ctrl_hash = h.peer("ctrl");
    match looked_up(&store, &agent_hash) {
        AttestationStatus::Attested {
            public_identity,
            attestation_hash,
        } => {
            assert_eq!(public_identity, ctrl_hash, "issuer is the controller");
            assert_eq!(attestation_hash, cert);
        }
        AttestationStatus::NotAttested => panic!("expected Attested"),
    }
}

#[test]
fn attestation_store_returns_not_attested_for_unknown_peer() {
    use entity_handler::AttestationStatus;

    let h = Harness::new();
    let store = crate::IdentityAttestationStore::new(
        h.attestation_index.clone(),
        h.content_store.clone(),
        h.location_index.clone(),
    );
    let unknown = Hash::zero();
    assert_eq!(looked_up(&store, &unknown), AttestationStatus::NotAttested);
}

// ===========================================================================
// peer-config codec round-trip
// ===========================================================================

#[test]
fn peer_config_codec_roundtrip() {
    use crate::data::PeerConfigData;
    let pc = PeerConfigData {
        trusts_quorum: Hash::zero(),
        controller_grants: wildcard_handler_grant(),
        bindings: vec![],
        expires_at: None,
        minted_under: None,
    };
    let entity = pc.to_entity().unwrap();
    let decoded = PeerConfigData::from_entity(&entity).unwrap();
    assert_eq!(decoded.trusts_quorum, Hash::zero());
    assert_eq!(decoded.controller_grants.len(), 1);
    // One value, one encoding: the peer's own record carries no link, as no key.
    let raw: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
    let keys: Vec<_> = raw
        .as_map()
        .unwrap()
        .iter()
        .filter_map(|(k, _)| k.as_text())
        .collect();
    assert!(!keys.contains(&"expires_at") && !keys.contains(&"minted_under"));

    // §7.6 rule 1: the caller's link round-trips.
    let linked = PeerConfigData {
        expires_at: Some(42),
        minted_under: Some(Hash::compute("t", b"caller")),
        ..pc
    };
    let decoded = PeerConfigData::from_entity(&linked.to_entity().unwrap()).unwrap();
    assert_eq!(decoded.expires_at, Some(42));
    assert_eq!(decoded.minted_under, linked.minted_under);
}

// SI-11 envelope.included signature ingestion moved to dispatcher
// (V7 v7.37 §6.5). Tests live at `core/peer/src/ingest.rs`.

// ===========================================================================
// SI-1 / TV-I-A8 — consumer-layer signature validation rejection
// ===========================================================================

#[test]
fn tv_i_a8_identity_verify_cert_rejects_invalid_signature() {
    // The substrate is signature-agnostic (TV-A8 amended). The consumer
    // layer (identity_verify_cert) MUST reject when the topology-dispatched
    // signature check fails.
    let mut h = Harness::new();
    h.add_peer("ctrl", 70);
    h.add_peer("agent", 71);
    let ctrl = h.peer("ctrl");
    let agent = h.peer("agent");
    // Build an identity-cert(function=agent) with NO signature attached.
    let mut props: Vec<(ciborium::Value, ciborium::Value)> = vec![
        (text("function"), text("agent")),
        (text("kind"), text(KIND_IDENTITY_CERT)),
        (text("mode"), text("internal")),
    ];
    props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
    let att = AttestationData {
        attesting: ctrl,
        attested: agent,
        properties: props,
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let entity = att.to_entity().unwrap();
    let att_hash = entity.content_hash;
    h.content_store.put(entity).unwrap();
    h.attestation_index.insert(att_hash, att.clone());
    let result = identity_verify_cert(&att_hash, &att, &h.ictx());
    assert!(result.is_err(), "consumer-layer must reject invalid sig");
    match result.unwrap_err() {
        crate::VerifyCertError::InvalidSignature => {}
        other => panic!("expected InvalidSignature, got {:?}", other),
    }
}

// ===========================================================================
// SI-23 / TV-I-V23 — top-level controller cert validates K-of-N
//                    (not via single-sig at quorum_id path)
// ===========================================================================

#[test]
fn tv_i_v23_top_level_controller_cert_validates_via_k_of_n() {
    // Top-level controller cert: att.attesting = quorum_id (no peer keypair).
    // Per spec v3.3 amendment (SI-23): topology-first dispatch validates
    // via K-of-N path, NOT via the substrate's verify_attestation_signature
    // (which would fail because there's no signature at /quorum_id/system/signature/...).
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    h.add_peer("ctrl", 20);
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let cert_hash = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"], // K=2 of N=3
        None,
    );
    let cert = h.attestation_index.get(&cert_hash).unwrap();
    // Confirm there is NO signature at /quorum_id/system/signature/{cert_hash}.
    let bogus_path = format!(
        "/test/{}/system/signature/{}",
        entity_attestation::hex_segment(&q_hash),
        entity_attestation::hex_segment(&cert_hash),
    );
    assert!(
        h.location_index.get(&bogus_path).is_none(),
        "no quorum-as-signer path should exist"
    );
    // identity_verify_cert MUST validate via K-of-N dispatch.
    identity_verify_cert(&cert_hash, &cert, &h.ictx())
        .expect("top-level controller cert validates via K-of-N (not single-sig)");
}

// ===========================================================================
// SI-13 / TV-I-V13a — handoff cert is chain-walkable as controller
// ===========================================================================

#[test]
fn tv_i_v13a_identity_confers_function_via_handoff() {
    // identity_confers_function returns true for a handoff whose target
    // is an identity-cert(function=controller).
    use crate::validation::identity_confers_function;
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    h.add_peer("ctrl_old", 20);
    h.add_peer("ctrl_new", 21);
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let ctrl_cert = h.add_identity_cert(
        "quorum",
        "ctrl_old",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    // Build a handoff attestation targeting ctrl_cert.
    let ctrl_old = h.peer("ctrl_old");
    let ctrl_new = h.peer("ctrl_new");
    let mut handoff_props: Vec<(ciborium::Value, ciborium::Value)> = vec![
        (
            text("kind"),
            text(crate::kinds::KIND_IDENTITY_ROTATION_HANDOFF),
        ),
        (
            text("target_cert"),
            ciborium::Value::Bytes(ctrl_cert.to_bytes().to_vec()),
        ),
    ];
    handoff_props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
    let handoff = AttestationData {
        attesting: ctrl_old,
        attested: ctrl_new,
        properties: handoff_props,
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let handoff_entity = handoff.to_entity().unwrap();
    let handoff_hash = handoff_entity.content_hash;
    h.content_store.put(handoff_entity).unwrap();
    h.attestation_index.insert(handoff_hash, handoff.clone());
    // identity_confers_function for a handoff should resolve to the target
    // cert's function.
    assert!(
        identity_confers_function(&handoff, "controller", &h.ictx()),
        "handoff inherits controller function from target_cert"
    );
    assert!(
        !identity_confers_function(&handoff, "agent", &h.ictx()),
        "handoff does not confer agent"
    );
}

// ===========================================================================
// SI-13 / TV-I-V13b — identity-retirement terminates dead
// ===========================================================================

#[test]
fn tv_i_v13b_identity_retirement_does_not_confer_function() {
    use crate::validation::identity_confers_function;
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("ctrl", 20);
    let q_hash = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let ctrl_cert = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    // Build an identity-retirement targeting ctrl_cert.
    let ctrl = h.peer("ctrl");
    let mut props: Vec<(ciborium::Value, ciborium::Value)> = vec![
        (text("kind"), text(crate::kinds::KIND_IDENTITY_RETIREMENT)),
        (
            text("target_cert"),
            ciborium::Value::Bytes(ctrl_cert.to_bytes().to_vec()),
        ),
    ];
    props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
    let retirement = AttestationData {
        attesting: q_hash,
        attested: ctrl,
        properties: props,
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let entity = retirement.to_entity().unwrap();
    let r_hash = entity.content_hash;
    h.content_store.put(entity).unwrap();
    h.attestation_index.insert(r_hash, retirement.clone());
    assert!(
        !identity_confers_function(&retirement, "controller", &h.ictx()),
        "retirement does NOT confer controller (terminates dead)"
    );
}

/// ⛔ **Companion DRAFT 8 item 18 — IDENTITY §3.6 step 3 counts a revocation
/// only when it is VERIFIED as its `attesting` party's statement** (K-of-N
/// when that party is the quorum) and that party is an authorized revoker.
/// A live cert and an UNSIGNED revocation naming the root quorum → the cert
/// still validates. Control: the same revocation signed K-of-N by the
/// quorum's constituents → `AuthorityRevoked`.
#[test]
fn item_18_an_unsigned_authority_revocation_revokes_nothing() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("k3", 12);
    h.add_peer("ctrl", 20);
    h.add_peer("agent", 30);
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let _ctrl_cert = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let agent_cert = h.add_identity_cert("ctrl", "agent", "agent", "internal", &["ctrl"], None);
    let agent_data = h.attestation_index.get(&agent_cert).unwrap();
    // The reader is the identity's agent: a quorum's revocation counts only
    // where the reader's own anchor is that quorum (companion DRAFT 16 item 56).
    h.trust_quorum(q_hash);

    let revocation = |n: &str| AttestationData {
        attesting: q_hash,
        attested: agent_cert,
        properties: vec![
            (text("kind"), text(entity_attestation::KIND_REVOCATION)),
            (text("n"), text(n)),
        ],
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let bind = |h: &mut Harness, att: AttestationData| -> Hash {
        let e = att.to_entity().unwrap();
        let hash = e.content_hash;
        h.content_store.put(e).unwrap();
        h.location_index.set(
            &h.qualify(&format!("app/revocations/{}", hash.to_hex())),
            hash,
        );
        h.attestation_index.insert(hash, att);
        hash
    };

    let _unsigned = bind(&mut h, revocation("unsigned"));
    identity_verify_cert(&agent_cert, &agent_data, &h.ictx())
        .expect("an unsigned revocation from the root quorum's hash revokes nothing");

    let signed = bind(&mut h, revocation("signed"));
    h.sign_with(&signed, &["k1", "k2"]);
    assert!(
        matches!(
            identity_verify_cert(&agent_cert, &agent_data, &h.ictx()),
            Err(crate::VerifyCertError::AuthorityRevoked)
        ),
        "control: signed K-of-N by the quorum → authority_revoked"
    );
}

/// ⛔ **IDENTITY §3.6 step 5: every link is `identity_verify_cert(link)`** —
/// step 3 included. Our links ran a variant that skipped step 3 (authority
/// revocation), so a LINK revoked by its quorum (a revoker that is not the
/// link's own `attesting`, which liveness alone does not see) left every cert
/// below it verifying. Go's G-07d-2 asked whether our §3.6 follows the
/// pseudocode exponentially: it did not, because it did not follow it at all.
/// quorum → ctrl → sub (controller) → leaf; the quorum revokes `sub`.
#[test]
fn s36_a_link_its_quorum_revoked_fails_the_chain_below_it() {
    let mut h = Harness::new();
    for (n, seed) in [
        ("k1", 10),
        ("k2", 11),
        ("k3", 12),
        ("ctrl", 20),
        ("sub", 25),
        ("leaf", 30),
    ] {
        h.add_peer(n, seed);
    }
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let _ctrl = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let sub = h.add_identity_cert("ctrl", "sub", "controller", "internal", &["ctrl"], None);
    let leaf = h.add_identity_cert("sub", "leaf", "agent", "internal", &["sub"], None);
    let leaf_data = h.attestation_index.get(&leaf).unwrap();
    h.trust_quorum(q_hash);
    identity_verify_cert(&leaf, &leaf_data, &h.ictx()).expect("control: the chain verifies");

    let rev = AttestationData {
        attesting: q_hash,
        attested: sub,
        properties: vec![(text("kind"), text(entity_attestation::KIND_REVOCATION))],
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    let e = rev.to_entity().unwrap();
    let rev_hash = e.content_hash;
    h.content_store.put(e).unwrap();
    h.location_index.set(
        &h.qualify(&format!("app/revocations/{}", rev_hash.to_hex())),
        rev_hash,
    );
    h.attestation_index.insert(rev_hash, rev);
    h.sign_with(&rev_hash, &["k1", "k2"]);
    let sub_data = h.attestation_index.get(&sub).unwrap();
    assert!(
        matches!(
            identity_verify_cert(&sub, &sub_data, &h.ictx()),
            Err(crate::VerifyCertError::AuthorityRevoked)
        ),
        "fixture: the link itself is authority-revoked"
    );
    assert!(
        identity_verify_cert(&leaf, &leaf_data, &h.ictx()).is_err(),
        "§3.6 step 5: a chain through an authority-revoked link does not verify"
    );
}

/// ⛔ **§3.6 step 5 at polynomial cost** (go `ROUTING-2026-11-07-d` §3: read
/// literally the pseudocode is 2^N, so an attestation creator could pin a
/// peer's CPU with ~25 self-signed certs). A 24-link chain of sub-controllers
/// verifies, every link fully, inside a debug-build budget; with each
/// completed verdict re-computed instead of kept, it does not finish.
#[test]
fn s36_a_long_chain_verifies_each_link_once() {
    let mut h = Harness::new();
    for (n, seed) in [("k1", 10u8), ("k2", 11), ("k3", 12)] {
        h.add_peer(n, seed);
    }
    let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let names: Vec<String> = (0..24).map(|i| format!("c{i}")).collect();
    for (i, n) in names.iter().enumerate() {
        h.add_peer(n, 100 + i as u8);
    }
    let mut last = h.add_identity_cert(
        "quorum",
        &names[0],
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    for w in names.windows(2) {
        last = h.add_identity_cert(
            &w[0],
            &w[1],
            "controller",
            "internal",
            &[w[0].as_str()],
            None,
        );
    }
    h.trust_quorum(q_hash);
    let data = h.attestation_index.get(&last).unwrap();
    let t0 = std::time::Instant::now();
    identity_verify_cert(&last, &data, &h.ictx()).expect("a 24-link chain verifies");
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(20),
        "§3.6 step 5 took {:?} for 24 links — each verdict must be computed once",
        t0.elapsed()
    );
}

/// ⛔ **§3.6 step 5 walks ONCE and no link is walked again** (repair set §7.7
/// rules 1–2; cut D D-1). Two certs authorize each other's `attesting`, each
/// with its own road to the quorum: E Q→K1, C Q→K2, A K1→K2, B K2→K1. The
/// seeds are drawn until, in ascending content hash (the walk's order), A's
/// walk is A→B→C and B's is B→A→E. Both are well-founded. **When each link
/// was verified in full, B's own walk went back through A while A was still
/// running, and the cycle rule failed A — and B by symmetry.**
#[test]
fn s36_two_certs_authorizing_each_others_attesting_both_verify() {
    for s in 0u8..60 {
        let mut h = Harness::new();
        for (n, seed) in [("k1", 10u8), ("k2", 11), ("k3", 12)] {
            h.add_peer(n, seed);
        }
        h.add_peer("p1", 40 + 2 * s);
        h.add_peer("p2", 41 + 2 * s);
        let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
        h.identity_hashes.insert("quorum".into(), q_hash);
        h.keypairs
            .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
        let q = |h: &mut Harness, to: &str| {
            h.add_identity_cert("quorum", to, "controller", "public", &["k1", "k2"], None)
        };
        let e = q(&mut h, "p1");
        let c = q(&mut h, "p2");
        let a = h.add_identity_cert("p1", "p2", "controller", "internal", &["p1"], None);
        let b = h.add_identity_cert("p2", "p1", "controller", "internal", &["p2"], None);
        if !(b < e && a < c) {
            continue;
        }
        h.trust_quorum(q_hash);
        for (name, x) in [("A", a), ("B", b)] {
            let data = h.attestation_index.get(&x).unwrap();
            let t0 = std::time::Instant::now();
            let verdict = identity_verify_cert(&x, &data, &h.ictx());
            assert!(
                verdict.is_ok(),
                "§7.7: {name} is well-founded and must verify; got {verdict:?}"
            );
            assert!(t0.elapsed() < std::time::Duration::from_secs(20));
        }
        return;
    }
    panic!("fixture: no seed put both walks through the loop — the row reached nothing");
}

// ===========================================================================
// Companion DRAFT 11 — an identity-resolved member's controller is a cert
// that VERIFIES (go `-11-02-b` §3), and the bound spans the hop (item 29)
// ===========================================================================

impl Harness {
    fn add_quorum_mode(&mut self, signers: &[Hash], threshold: u64, mode: &str) -> Hash {
        let q = QuorumData {
            signers: signers.to_vec(),
            threshold,
            signer_resolution: Some(mode.to_string()),
            name: None,
            metadata: None,
        };
        let entity = q.to_entity().unwrap();
        let q_hash = entity.content_hash;
        self.content_store.put(entity).unwrap();
        let path = self.qualify(&path_quorum(&q_hash));
        self.location_index.set(&path, q_hash);
        q_hash
    }

    fn bind_attestation(&mut self, att: AttestationData) -> Hash {
        let entity = att.to_entity().unwrap();
        let hash = entity.content_hash;
        self.content_store.put(entity).unwrap();
        self.location_index
            .set(&self.qualify(&path_public_cert(&hash)), hash);
        self.attestation_index.insert(hash, att);
        hash
    }

    fn controller_cert(&mut self, attesting: Hash, attested: Hash) -> Hash {
        let mut props = vec![
            (text("function"), text("controller")),
            (text("kind"), text(KIND_IDENTITY_CERT)),
            (text("mode"), text("public")),
        ];
        props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
        self.bind_attestation(AttestationData {
            attesting,
            attested,
            properties: props,
            supersedes: None,
            not_before: None,
            expires_at: None,
        })
    }

    /// A statement attesting `party`, signed by `signers`, and whether the
    /// DEFAULT verifier (item 26) counts it as `party`'s.
    fn verifies_as(&mut self, party: Hash, tag: &str, signers: &[&str]) -> bool {
        let att = AttestationData {
            attesting: party,
            attested: party,
            properties: vec![
                (text("kind"), text("test-statement")),
                (text("tag"), text(tag)),
            ],
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        let hash = self.bind_attestation(att.clone());
        self.sign_with(&hash, signers);
        entity_attestation::verify_attestation_signature(
            &hash,
            &att,
            &self.ictx().attestation_ctx(),
        )
    }
}

/// go's `identity_resolved_unsigned_controller_cert_controls_nothing`: built
/// as IDENTITY §3.6 reads, one unsigned `{attesting: I, attested: X,
/// function: controller}` made X member I's controller in every
/// identity-resolved group I is in. Control: the same cert signed K-of-N by
/// I's quorum makes X I's controller.
#[test]
fn an_unsigned_controller_cert_controls_nothing_in_an_identity_resolved_group() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    let x = h.add_peer("x", 40);
    let i = h.add_quorum(&["k1"], 1);
    let g = h.add_quorum_mode(&[i], 1, "identity-resolved");
    h.handler().register_identity_resolved_resolver();

    let cert = h.controller_cert(i, x);
    assert!(
        !h.verifies_as(g, "unsigned-cert", &["x"]),
        "an unsigned controller cert made X member I's controller"
    );
    h.sign_with(&cert, &["k1"]);
    assert!(
        h.verifies_as(g, "signed-cert", &["x"]),
        "control: signed by I"
    );
}

/// go `-11-01-b` §2's second construction, which crashed go's peer: G = [I]
/// identity-resolved, and an unsigned `{attesting: G, supersedes: C}` where C
/// is I's controller cert. Entitlement excludes it before any verifier runs
/// (item 29), so C stays live and C's subject still signs for G.
#[test]
fn a_foreign_successor_of_a_members_controller_cert_is_not_judged() {
    let mut h = Harness::new();
    h.add_peer("k1", 10);
    let p = h.add_peer("p", 41);
    let i = h.add_quorum(&["k1"], 1);
    let g = h.add_quorum_mode(&[i], 1, "identity-resolved");
    h.handler().register_identity_resolved_resolver();
    let c = h.controller_cert(i, p);
    h.sign_with(&c, &["k1"]);
    h.bind_attestation(AttestationData {
        attesting: g,
        attested: p,
        properties: vec![(text("kind"), text("test-junk"))],
        supersedes: Some(c),
        not_before: None,
        expires_at: None,
    });
    assert!(h.verifies_as(g, "after-junk", &["p"]));
}

/// ⛔ **A too-deep member voids its slot** (item 29; go's
/// `quorum_failing_member_voids_its_slot`). Q_0 = [k] concrete, and each
/// Q_{n+1} = [Q_n] identity-resolved, Q_n's controller p_n certified by Q_n's
/// set. Resolving Q_12 recurses through every level, so past
/// `MAX_RESOLVER_DEPTH` the slot is void and nothing verifies as Q_12.
/// Control: Q_2 resolves, and p_1 signs for it. go measured rust resolving a
/// 12-deep member — because no level's cert was ever verified, nothing
/// recursed (§3's hole seen from the other side).
#[test]
fn a_member_past_the_depth_bound_voids_its_slot() {
    let mut h = Harness::new();
    h.add_peer("k", 10);
    let mut quorums = vec![h.add_quorum(&["k"], 1)];
    let mut signer = "k".to_string();
    for n in 0..12 {
        let name = format!("p{n}");
        let pn = h.add_peer(&name, 50 + n as u8);
        let cert = h.controller_cert(quorums[n], pn);
        h.sign_with(&cert, &[signer.as_str()]);
        let next = h.add_quorum_mode(&[quorums[n]], 1, "identity-resolved");
        quorums.push(next);
        signer = name;
    }
    h.handler().register_identity_resolved_resolver();
    assert!(
        h.verifies_as(quorums[2], "two-deep", &["p1"]),
        "control: 2 deep"
    );
    assert!(
        !h.verifies_as(quorums[12], "twelve-deep", &["p11"]),
        "a 12-deep member resolved past the bound"
    );
}

/// go's `TestBindingCheckerCountsOnlyVerifiedCerts`, as a witness: our
/// checker (`IdentityAttestationStore::lookup`) already verified the agent
/// cert, so one unsigned cert cannot re-bind a grantee whose cert was revoked.
#[test]
fn the_binding_checker_counts_only_a_verified_cert() {
    use entity_handler::AttestationStatus;
    let mut h = Harness::new();
    let ctrl = h.add_peer("ctrl", 20);
    let grantee = h.add_peer("grantee", 30);
    let genuine = h.add_identity_cert("ctrl", "grantee", "agent", "internal", &["ctrl"], None);
    let store = crate::IdentityAttestationStore::new(
        h.attestation_index.clone(),
        h.content_store.clone(),
        h.location_index.clone(),
    );
    assert!(matches!(
        looked_up(&store, &grantee),
        AttestationStatus::Attested { .. }
    ));
    let rev = h.bind_attestation(AttestationData {
        attesting: ctrl,
        attested: genuine,
        properties: vec![(text("kind"), text(entity_attestation::KIND_REVOCATION))],
        supersedes: None,
        not_before: None,
        expires_at: None,
    });
    h.sign_with(&rev, &["ctrl"]);
    h.add_identity_cert("ctrl", "grantee", "agent", "public", &[], None);
    assert_eq!(
        looked_up(&store, &grantee),
        AttestationStatus::NotAttested,
        "one unsigned cert re-bound a grantee whose agent cert was revoked"
    );
}

// ===========================================================================
// Companion DRAFT 12 item 34 (item 22) — the keeper on the sync path
// ===========================================================================

/// The peer's wiring for a sync: a `NotifyingLocationIndex` over the
/// harness's index, ATTESTATION's index hook on it, and QUORUM's and
/// IDENTITY's keepers registered as `entity_peer` registers them.
fn sync_dispatcher(h: &Harness) -> Arc<entity_store::NotifyingLocationIndex> {
    let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
        h.location_index.clone(),
        Arc::new(|_| {}),
    ));
    notifying.register_hook(Arc::new(entity_attestation::AttestationIndexHook::new(
        h.attestation_index.clone(),
        h.content_store.clone(),
        h.local_peer_id.clone(),
    )));
    let li: Arc<dyn LocationIndex> = notifying.clone();
    notifying.register_pre_bind_hook(Arc::new(entity_quorum::QuorumHandler::new(
        h.content_store.clone(),
        li.clone(),
        h.attestation_index.clone(),
        h.resolver_registry.clone(),
        h.signer_set_cache.clone(),
        h.local_peer_id.clone(),
    )));
    notifying.register_pre_bind_hook(Arc::new(IdentityHandler::new(
        h.content_store.clone(),
        li,
        h.attestation_index.clone(),
        h.resolver_registry.clone(),
        h.signer_set_cache.clone(),
        h.local_peer_id.clone(),
        h.local_identity_hash,
        entity_crypto::IdentityKeypair::Ed25519(h.local_keypair.clone_inner()),
    )));
    notifying
}

/// What a sync carries for `target`: each named signer's signature and its
/// `system/peer` — stored nowhere.
fn carried_signatures(h: &Harness, target: &Hash, names: &[&str]) -> HashMap<Hash, Entity> {
    let mut carried = HashMap::new();
    for name in names {
        let kp = h.keypairs.get(*name).unwrap();
        let sig = SignatureData {
            target: *target,
            signer: h.identity_hashes[*name],
            signature: kp.sign(&target.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        carried.insert(sig.content_hash, sig);
        let id = kp.peer_entity().unwrap();
        carried.insert(id.content_hash, id);
    }
    carried
}

/// ⛔ **A synced update keeps for the RESOLVED set** (companion DRAFT 12 item
/// 34; go's `TestQuorumSyncKeepsByTheResolvedSet`). G = [I] identity-resolved,
/// I's controller P. A `quorum-update` of G to [J] (J's controller N), signed
/// by P, arrives by
/// sync carrying P's signature (and a stranger's) → afterwards a statement by
/// N verifies as G's with nothing carried. Bound with no keeper — and that is
/// what rust did, binding first and keeping nothing — G stays [I], and
/// the stranger's carried signature is never kept.
#[tokio::test]
async fn item_34_a_synced_update_keeps_for_the_resolved_set() {
    let run = |carry: bool| async move {
        let mut h = Harness::new();
        h.add_peer("k1", 10);
        h.add_peer("p", 41);
        h.add_peer("n", 42);
        h.add_peer("stranger", 43);
        let p = h.peer("p");
        let i = h.add_quorum(&["k1"], 1);
        let g = h.add_quorum_mode(&[i], 1, "identity-resolved");
        h.handler().register_identity_resolved_resolver();
        let c = h.controller_cert(i, p);
        h.sign_with(&c, &["k1"]);
        // The new member is an identity too, J, whose controller is N.
        h.add_peer("k2", 11);
        let j = h.add_quorum(&["k2"], 1);
        let nc = h.controller_cert(j, h.peer("n"));
        h.sign_with(&nc, &["k2"]);

        let n = j;
        let mut props = vec![
            (text("kind"), text(entity_quorum::KIND_QUORUM_UPDATE)),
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
        let entity = update.to_entity().unwrap();
        let u = entity.content_hash;
        h.content_store.put(entity).unwrap(); // the merge's ingest
        let carried = if carry {
            carried_signatures(&h, &u, &["p", "stranger"])
        } else {
            HashMap::new()
        };
        let li = sync_dispatcher(&h);
        li.set_carrying_async(
            &h.qualify(&path_quorum_event(&g, &u)),
            u,
            Default::default(),
            &carried,
            &HashSet::from([u]),
        )
        .await;
        let stranger_kp = h.keypairs.get("stranger").unwrap();
        let stranger_kept = h
            .location_index
            .get(&entity_hash::invariant_signature_path(
                stranger_kp.peer_id().as_str(),
                &u,
            ))
            .is_some();
        (h.verifies_as(g, "by-n", &["n"]), stranger_kept)
    };
    let (took_effect, stranger_kept) = run(true).await;
    assert!(
        took_effect,
        "the synced update took effect: P's signature was kept"
    );
    assert!(
        !stranger_kept,
        "a non-entitled carried signature is not kept"
    );
    let (took_effect, _) = run(false).await;
    assert!(
        !took_effect,
        "control: nothing carried → nothing kept → G is still [I]"
    );
}

/// **A synced statement arrives with its signature** (companion §4's row).
/// An IDENTITY cert under quorum Q, signed K-of-N, arrives by sync carrying
/// its signatures → afterwards `identity_verify_cert` passes with nothing
/// carried. Control: carried nothing → not valid.
#[tokio::test]
async fn item_34_a_synced_identity_cert_verifies_with_nothing_carried() {
    let run = |carry: bool| async move {
        let mut h = Harness::new();
        h.add_peer("k1", 10);
        h.add_peer("k2", 11);
        let x = h.add_peer("x", 40);
        let q = h.add_quorum(&["k1", "k2"], 2);
        let mut props = vec![
            (text("function"), text("controller")),
            (text("kind"), text(KIND_IDENTITY_CERT)),
            (text("mode"), text("public")),
        ];
        props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
        let cert = AttestationData {
            attesting: q,
            attested: x,
            properties: props,
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        let entity = cert.to_entity().unwrap();
        let c = entity.content_hash;
        h.content_store.put(entity).unwrap();
        let carried = if carry {
            carried_signatures(&h, &c, &["k1", "k2"])
        } else {
            HashMap::new()
        };
        let li = sync_dispatcher(&h);
        li.set_carrying_async(
            &h.qualify(&path_public_cert(&c)),
            c,
            Default::default(),
            &carried,
            &HashSet::from([c]),
        )
        .await;
        let empty = HashMap::new();
        let ictx = IdentityCtx {
            attestation_index: &h.attestation_index,
            reads: &h,
            location_index: &h.location_index,
            included: &empty,
            resolver_registry: &h.resolver_registry,
            signer_set_cache: &h.signer_set_cache,
            local_peer_id: &h.local_peer_id,
        };
        identity_verify_cert(&c, &cert, &ictx).is_ok()
    };
    assert!(
        run(true).await,
        "the synced cert's carried signatures were kept"
    );
    assert!(!run(false).await, "control: nothing carried → not valid");
}

/// ⛔ **One sync carries the quorum AND its chain, bound in the worst order**
/// (companion DRAFT 12 item 34; `CONCURRENCY-AND-STATE.md`, *a sync keeper
/// runs before the merge has bound what selects its set*). Q = [S0], U1 →
/// [S1] signed by S0, U2 → [S2] signed by S1, all arriving in one merge with
/// every signature carried, and bound U2, then U1, then Q. U2's keeper runs
/// while neither Q nor U1 is bound, so a keeper that selects from bound state
/// alone keeps nothing for it → afterwards S2's statement verifies as Q's
/// with nothing carried.
#[tokio::test]
async fn item_34_a_sync_carrying_the_quorum_and_its_chain_keeps_in_any_bind_order() {
    let mut h = Harness::new();
    for (n, seed) in [("s0", 50), ("s1", 51), ("s2", 52)] {
        h.add_peer(n, seed);
    }
    let q_entity = QuorumData {
        signers: vec![h.peer("s0")],
        threshold: 1,
        signer_resolution: None,
        name: None,
        metadata: None,
    }
    .to_entity()
    .unwrap();
    let q = q_entity.content_hash;
    h.content_store.put(q_entity).unwrap();
    let update = |h: &Harness, to: &str, supersedes: Option<Hash>| {
        let mut props = vec![
            (text("kind"), text(entity_quorum::KIND_QUORUM_UPDATE)),
            (
                text("new_signers"),
                Value::Array(vec![Value::Bytes(h.peer(to).to_bytes().to_vec())]),
            ),
            (text("new_threshold"), entity_ecf::integer(1)),
        ];
        props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
        AttestationData {
            attesting: q,
            attested: q,
            properties: props,
            supersedes,
            not_before: None,
            expires_at: None,
        }
    };
    let u1e = update(&h, "s1", None).to_entity().unwrap();
    let u1 = u1e.content_hash;
    let u2e = update(&h, "s2", Some(u1)).to_entity().unwrap();
    let u2 = u2e.content_hash;
    h.content_store.put(u1e).unwrap();
    h.content_store.put(u2e).unwrap();
    let mut carried = carried_signatures(&h, &u1, &["s0"]);
    carried.extend(carried_signatures(&h, &u2, &["s1"]));

    let li = sync_dispatcher(&h);
    let binds = HashSet::from([u2, u1, q]);
    for (path, hash) in [
        (h.qualify(&path_quorum_event(&q, &u2)), u2),
        (h.qualify(&path_quorum_event(&q, &u1)), u1),
        (h.qualify(&path_quorum(&q)), q),
    ] {
        li.set_carrying_async(&path, hash, Default::default(), &carried, &binds)
            .await;
    }
    assert!(
        h.verifies_as(q, "by-s2", &["s2"]),
        "U2 took effect: its keeper selected U1's set before U1 or Q was bound"
    );
    assert!(
        !h.verifies_as(q, "by-s1", &["s1"]),
        "control: S1 no longer holds Q"
    );
}

/// ⛔ **Binds, not carries** (companion DRAFT 13 item 42's control; go's
/// `TestQuorumSyncSelectsFromAPredecessorOnlyWhenTheWriteBindsIt`). Q = [S0]
/// bound. A merge binds U2 (superseding U1) and only CARRIES U1 → [X], with
/// X's signature over U2 carried. U1 is in the content store — a merge's
/// envelope is, before anything binds — and is under no authority here, so
/// selecting U2's entitled set from it would let the caller choose X →
/// nothing is kept at X's pointer for U2. **Control:** the same merge binding
/// U1 as well → X's signature is kept, in either bind order.
#[tokio::test]
async fn item_42_a_keeper_selects_from_what_the_merge_binds_not_what_it_carries() {
    let run = |bind_u1: bool, u1_first: bool| async move {
        let mut h = Harness::new();
        h.add_peer("s0", 60);
        h.add_peer("x", 61);
        let q = h.add_quorum(&["s0"], 1);
        let update = |h: &Harness, to: &str, supersedes: Option<Hash>| {
            let mut props = vec![
                (text("kind"), text(entity_quorum::KIND_QUORUM_UPDATE)),
                (
                    text("new_signers"),
                    Value::Array(vec![Value::Bytes(h.peer(to).to_bytes().to_vec())]),
                ),
                (text("new_threshold"), entity_ecf::integer(1)),
            ];
            props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
            AttestationData {
                attesting: q,
                attested: q,
                properties: props,
                supersedes,
                not_before: None,
                expires_at: None,
            }
        };
        let u1e = update(&h, "x", None).to_entity().unwrap();
        let u1 = u1e.content_hash;
        let u2e = update(&h, "s0", Some(u1)).to_entity().unwrap();
        let u2 = u2e.content_hash;
        h.content_store.put(u1e).unwrap(); // the merge's ingest: carried
        h.content_store.put(u2e).unwrap();
        let mut carried = carried_signatures(&h, &u1, &["s0"]);
        carried.extend(carried_signatures(&h, &u2, &["x"]));
        let li = sync_dispatcher(&h);
        let u1_write = (h.qualify(&path_quorum_event(&q, &u1)), u1);
        let u2_write = (h.qualify(&path_quorum_event(&q, &u2)), u2);
        let (writes, binds) = match (bind_u1, u1_first) {
            (false, _) => (vec![u2_write], HashSet::from([u2])),
            (true, true) => (vec![u1_write, u2_write], HashSet::from([u1, u2])),
            (true, false) => (vec![u2_write, u1_write], HashSet::from([u1, u2])),
        };
        for (path, hash) in writes {
            li.set_carrying_async(&path, hash, Default::default(), &carried, &binds)
                .await;
        }
        let x_kp = h.keypairs.get("x").unwrap();
        h.location_index
            .get(&entity_hash::invariant_signature_path(
                x_kp.peer_id().as_str(),
                &u2,
            ))
            .is_some()
    };
    assert!(
        !run(false, false).await,
        "a predecessor the merge only carries selects nothing: X's signature over U2 is not kept"
    );
    assert!(
        run(true, true).await,
        "control: the merge binds U1 first → X's signature over U2 is kept"
    );
    assert!(
        run(true, false).await,
        "control: the merge binds U2 before U1 → kept all the same (one write's order changes nothing)"
    );
}

/// ⛔ **A controller cert merged with its QUORUM keeps its signers' signatures**
/// (go R-G-05f-1; go's `identity_d17_two_peer_one_merge_is_judged_after_its_
/// last_binding` arm 1; §6.3, item 42). One merge binds Q's controller cert
/// for hk (signed by a), Q, and Q's publish (signed by a and hk) — in path
/// order, the cert first. The cert's keeper asked whether Q is a quorum from
/// BOUND state only, found none, read the cert as single-sig by Q, and kept
/// nothing; the arrival pass then found the cert unsigned and unbound it.
/// → the cert stays bound and the publish seeds the entry for hk, in either
/// bind order.
#[tokio::test]
async fn a_controller_cert_merged_with_its_quorum_keeps_its_signers_and_stays_bound() {
    let run = |cert_first: bool| async move {
        let mut h = Harness::new();
        h.add_peer("a", 70);
        h.add_peer("hk", 71);
        let q_entity = QuorumData {
            signers: vec![h.peer("a")],
            threshold: 1,
            signer_resolution: None,
            name: None,
            metadata: None,
        }
        .to_entity()
        .unwrap();
        let q = q_entity.content_hash;
        h.content_store.put(q_entity).unwrap(); // the merge's ingest
        let mut props = vec![
            (text("function"), text("controller")),
            (text("kind"), text(KIND_IDENTITY_CERT)),
            (text("mode"), text("public")),
        ];
        props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
        let cert_e = AttestationData {
            attesting: q,
            attested: h.peer("hk"),
            properties: props,
            supersedes: None,
            not_before: None,
            expires_at: None,
        }
        .to_entity()
        .unwrap();
        let cert = cert_e.content_hash;
        h.content_store.put(cert_e).unwrap();
        let pub_e = AttestationData {
            attesting: q,
            attested: q,
            properties: vec![
                (text("kind"), text(entity_quorum::KIND_QUORUM_PUBLISH)),
                (
                    text("published_handle"),
                    Value::Bytes(h.peer("hk").to_bytes().to_vec()),
                ),
                (
                    text("signers"),
                    Value::Array(vec![Value::Bytes(h.peer("a").to_bytes().to_vec())]),
                ),
                (text("threshold"), entity_ecf::integer(1)),
            ],
            supersedes: None,
            not_before: None,
            expires_at: None,
        }
        .to_entity()
        .unwrap();
        let publish = pub_e.content_hash;
        h.content_store.put(pub_e).unwrap();
        let mut carried = carried_signatures(&h, &cert, &["a"]);
        carried.extend(carried_signatures(&h, &publish, &["a", "hk"]));

        let li = sync_dispatcher(&h);
        li.register_post_merge_hook(Arc::new(h.handler()));
        let cert_w = (h.qualify(&path_public_cert(&cert)), cert);
        let q_w = (h.qualify(&path_quorum(&q)), q);
        let pub_w = (h.qualify(&path_quorum_event(&q, &publish)), publish);
        let writes = if cert_first {
            vec![cert_w.clone(), q_w, pub_w]
        } else {
            vec![q_w, pub_w, cert_w.clone()]
        };
        let binds = HashSet::from([cert, q, publish]);
        for (path, hash) in &writes {
            li.set_carrying_async(path, *hash, Default::default(), &carried, &binds)
                .await;
        }
        li.merge_committed_async(&writes).await;
        (
            h.location_index.get(&cert_w.0) == Some(cert),
            h.cached(&h.peer("hk")) == Some(publish),
        )
    };
    assert_eq!(
        run(true).await,
        (true, true),
        "the cert binding BEFORE its quorum: (cert stays bound, publish seeds the entry)"
    );
    assert_eq!(
        run(false).await,
        (true, true),
        "control: the quorum binding first — the same verdict"
    );
}

/// ⛔ **A publish is not resolved again** (companion DRAFT 13 item 41, A-R33-2;
/// §4's row). G = [I1, I2] identity-resolved, K = 2, with controllers C1 and
/// C2; a first publish naming [C1, C2] — the resolved set, keys — then a
/// superseding publish signed by C1 and C2 → valid as G's. **Control:** the
/// successor signed by C1 alone → not valid. A verifier that resolved the
/// first publish's `signers` again asked for the controller of a controller,
/// found none, and voided every slot (item 39's failure, `verify_as_quorum` →
/// `verifies_k_of_n_over`).
#[test]
fn a_publish_is_not_resolved_again() {
    let run = |signers: &[&str]| {
        let mut h = Harness::new();
        h.add_peer("k1", 10);
        h.add_peer("k2", 11);
        let c1 = h.add_peer("c1", 42);
        let c2 = h.add_peer("c2", 43);
        let i1 = h.add_quorum(&["k1"], 1);
        let i2 = h.add_quorum(&["k2"], 1);
        let g = h.add_quorum_mode(&[i1, i2], 2, "identity-resolved");
        h.handler().register_identity_resolved_resolver();
        let cert1 = h.controller_cert(i1, c1);
        h.sign_with(&cert1, &["k1"]);
        let cert2 = h.controller_cert(i2, c2);
        h.sign_with(&cert2, &["k2"]);
        let publish = |supersedes: Option<Hash>, tag: &str| {
            let mut props = vec![
                (text("kind"), text(entity_quorum::KIND_QUORUM_PUBLISH)),
                (
                    text("signers"),
                    Value::Array(vec![
                        Value::Bytes(c1.to_bytes().to_vec()),
                        Value::Bytes(c2.to_bytes().to_vec()),
                    ]),
                ),
                (text("tag"), text(tag)),
                (text("threshold"), entity_ecf::integer(2)),
            ];
            props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
            AttestationData {
                attesting: g,
                attested: g,
                properties: props,
                supersedes,
                not_before: None,
                expires_at: None,
            }
        };
        let first = h.bind_attestation(publish(None, "first"));
        h.sign_with(&first, &["c1", "c2"]);
        let successor = publish(Some(first), "second");
        let s = h.bind_attestation(successor.clone());
        h.sign_with(&s, signers);
        entity_attestation::verify_attestation_signature(
            &s,
            &successor,
            &h.ictx().attestation_ctx(),
        )
    };
    assert!(
        run(&["c1", "c2"]),
        "a superseding publish signed K-of-N by its predecessor's keys verifies"
    );
    assert!(!run(&["c1"]), "control: one of two → not valid");
}

// ===========================================================================
// Companion DRAFT 14 item 46 — a cached anchor is its handle's quorum's, is
// set once, and moves only along its chain; §9.4 compares `attesting`
// ===========================================================================

impl Harness {
    /// A bound, signed, indexed `quorum-publish` — the cache is NOT seeded:
    /// `process_attestation` is what seeds it.
    fn add_publish(
        &mut self,
        q: Hash,
        signer_names: &[&str],
        threshold: u64,
        handle: Hash,
        supersedes: Option<Hash>,
        sign_with: &[&str],
    ) -> Hash {
        let signers: Vec<Value> = signer_names
            .iter()
            .map(|n| Value::Bytes(self.peer(n).to_bytes().to_vec()))
            .collect();
        let att = AttestationData {
            attesting: q,
            attested: q,
            properties: vec![
                (text("kind"), text(entity_quorum::KIND_QUORUM_PUBLISH)),
                (
                    text("published_handle"),
                    Value::Bytes(handle.to_bytes().to_vec()),
                ),
                (text("signers"), Value::Array(signers)),
                (text("threshold"), entity_ecf::integer(threshold as i64)),
            ],
            supersedes,
            not_before: None,
            expires_at: None,
        };
        let entity = att.to_entity().unwrap();
        let hash = entity.content_hash;
        self.content_store.put(entity).unwrap();
        self.location_index
            .set(&self.qualify(&path_quorum_event(&q, &hash)), hash);
        self.attestation_index.insert(hash, att);
        self.sign_with(&hash, sign_with);
        hash
    }

    /// A bound, signed, indexed `quorum-update` of `q` to `to`, K = 1.
    fn add_update(&mut self, q: Hash, to: &[&str], sign_with: &[&str]) -> Hash {
        let att = AttestationData {
            attesting: q,
            attested: q,
            properties: vec![
                (text("kind"), text(entity_quorum::KIND_QUORUM_UPDATE)),
                (
                    text("new_signers"),
                    Value::Array(
                        to.iter()
                            .map(|n| Value::Bytes(self.peer(n).to_bytes().to_vec()))
                            .collect(),
                    ),
                ),
                (text("new_threshold"), entity_ecf::integer(1)),
            ],
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        self.bind_attestation(att.clone());
        let hash = att.to_entity().unwrap().content_hash;
        self.sign_with(&hash, sign_with);
        hash
    }

    fn cached(&self, handle: &Hash) -> Option<Hash> {
        self.location_index
            .get(&self.qualify(&crate::paths::path_contact_quorum_publish(handle)))
    }
}

/// `process_attestation` of the attestation `att` at the path it is bound at —
/// its quorum event path, or its public tier path (item 59: the request is
/// the stored path).
async fn process(h: &Harness, handler: &IdentityHandler, att: Hash) -> (u32, Option<String>) {
    let a = h.attestation_index.get(&att).expect("indexed");
    let path = [
        h.qualify(&path_quorum_event(&a.attesting, &att)),
        h.qualify(&path_public_cert(&att)),
    ]
    .into_iter()
    .find(|p| h.location_index.get(p) == Some(att))
    .expect("bound");
    let r = h.process(handler, &path).await;
    let v: Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    let code = v.as_map().and_then(|m| {
        m.iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, c)| c.as_text().map(str::to_string))
    });
    (r.status, code)
}

/// Q = [k1, k2, k3], K = 2, and a controller cert by Q for `ctrl_old` signed
/// by k1 and k2; Q′ = [k1, k2], K = 2, which SHARES Q's keys — so a refusal
/// of Q′ comes from the comparison and not from K-of-N (go's §2 trap).
fn item46_fixture() -> (Harness, Hash, Hash, Hash, Hash) {
    let mut h = Harness::new();
    for (n, seed) in [
        ("k1", 10),
        ("k2", 11),
        ("k3", 12),
        ("ctrl_old", 20),
        ("ctrl_new", 21),
    ] {
        h.add_peer(n, seed);
    }
    let q = h.add_quorum(&["k1", "k2", "k3"], 2);
    let q2 = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let cert = h.add_identity_cert(
        "quorum",
        "ctrl_old",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let handle = h.peer("ctrl_old");
    (h, q, q2, cert, handle)
}

/// ⛔ **A handle names its quorum; a quorum cannot name a handle alone**
/// (companion DRAFT 15 item 54). Q′'s publish naming the victim's handle —
/// well-formed, and verifying as Q′'s (asserted, or the row passes for the
/// wrong reason) — is not signed by the handle → nothing seeded. **Control:**
/// Q's publish, signed by the handle → seeded. A recovery by Q′ against Q's
/// cached publish → refused (§9.4's comparison), and **control:** Q's
/// recovery → accepted.
#[tokio::test]
async fn item54_only_a_publish_the_handle_signed_seeds() {
    let (mut h, q, q2, cert, handle) = item46_fixture();
    let handler = h.handler();
    let foreign = h.add_publish(q2, &["k1", "k2"], 2, handle, None, &["k1", "k2"]);
    {
        let ictx = h.ictx();
        let qctx = ictx.quorum_ctx();
        assert!(
            matches!(entity_quorum::publish_head(&q2, None, &qctx),
                entity_quorum::PublishHead::Head(hh, _) if hh == foreign),
            "fixture: Q′'s publish verifies and is its chain's head"
        );
    }
    assert_eq!(process(&h, &handler, foreign).await.0, STATUS_OK);
    assert_eq!(
        h.cached(&handle),
        None,
        "the handle did not sign Q′'s publish"
    );
    let own = h.add_publish(
        q,
        &["k1", "k2", "k3"],
        2,
        handle,
        None,
        &["k1", "k2", "ctrl_old"],
    );
    assert_eq!(process(&h, &handler, own).await.0, STATUS_OK);
    assert_eq!(
        h.cached(&handle),
        Some(own),
        "control: the publish the handle signed seeds"
    );

    let new_key = h.peer("ctrl_new");
    let (by_q2, _) = h.add_rotation_recovery(q2, new_key, cert, handle, &["k1", "k2"]);
    assert_eq!(
        process(&h, &handler, by_q2).await,
        (400, Some("attestation_not_verified".to_string())),
        "Q′'s recovery against Q's anchor is refused — K-of-N alone would pass"
    );
    let (by_q, _) = h.add_rotation_recovery(q, new_key, cert, handle, &["k1", "k2"]);
    assert_eq!(
        process(&h, &handler, by_q).await.0,
        STATUS_OK,
        "control: Q's recovery"
    );
}

/// ⛔ **A handle cert no longer seeds; only the handle's signature does**
/// (item 54 withdraws DRAFT 14's cert condition). This row was *"the cert
/// arriving second seeds"*: a publish held with no handle cert, then the
/// cert's arrival seeded it. Now the cert's arrival seeds nothing, and the
/// handle's signature over the publish does.
#[tokio::test]
async fn item54_a_handle_cert_seeds_nothing_and_the_handle_s_signature_does() {
    let mut h = Harness::new();
    for (n, seed) in [("k1", 10), ("k2", 11), ("ctrl_old", 20)] {
        h.add_peer(n, seed);
    }
    let q = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let handle = h.peer("ctrl_old");
    let handler = h.handler();
    let p = h.add_publish(q, &["k1", "k2"], 2, handle, None, &["k1", "k2"]);
    process(&h, &handler, p).await;
    assert_eq!(h.cached(&handle), None, "the handle has not signed");
    let cert = h.add_identity_cert(
        "quorum",
        "ctrl_old",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    assert_eq!(process(&h, &handler, cert).await.0, STATUS_OK);
    assert_eq!(
        h.cached(&handle),
        None,
        "Q's cert of the handle is Q's claim, not h's"
    );
    h.sign_with(&p, &["ctrl_old"]);
    process(&h, &handler, p).await;
    assert_eq!(h.cached(&handle), Some(p), "the handle's signature seeds");
}

/// ⛔ **A cached anchor is not overwritten by agreement** (DRAFT 14 §4). P is
/// cached; U → [ctrl_new]; a first publish P2 naming the new set and signed by
/// it verifies, and is the sole head, and does not supersede P → the cache
/// still holds P. **Control:** a successor of P whose link verifies (signed
/// by P's keys and the new set) → it replaces P.
#[tokio::test]
async fn item46_a_cached_anchor_moves_only_along_its_chain() {
    let run = |link: bool| async move {
        let (mut h, q, _, cert, handle) = item46_fixture();
        let handler = h.handler();
        let p = h.add_publish(
            q,
            &["k1", "k2", "k3"],
            2,
            handle,
            None,
            &["k1", "k2", "ctrl_old"],
        );
        process(&h, &handler, p).await;
        assert_eq!(h.cached(&handle), Some(p));
        h.add_update(q, &["ctrl_new"], &["k1", "k2"]);
        let _ = cert;
        let next = if link {
            h.add_publish(
                q,
                &["ctrl_new"],
                1,
                handle,
                Some(p),
                &["k1", "k2", "ctrl_new"],
            )
        } else {
            h.add_publish(q, &["ctrl_new"], 1, handle, None, &["ctrl_new"])
        };
        process(&h, &handler, next).await;
        (h.cached(&handle), p, next)
    };
    let (cached, p, _) = run(false).await;
    assert_eq!(
        cached,
        Some(p),
        "agreement with the current set replaces nothing"
    );
    let (cached, _, next) = run(true).await;
    assert_eq!(
        cached,
        Some(next),
        "control: a linked successor replaces it"
    );
}

// ===========================================================================
// Companion DRAFT 14 item 45 — a derived path is checked in the frame of the
// namespace it lands in
// ===========================================================================

/// ⛔ **The frame of a composed write** (DRAFT 14 §4). `create_quorum` by a
/// caller whose grant names `system/identity` `create_quorum` over
/// `system/quorum/*` and no `system/quorum` `create` → `403
/// capability_denied`, and no quorum is bound. **Control:** with
/// `system/quorum` `create` over the same path → `200`. Until DRAFT 14 the
/// IDENTITY grant alone created the quorum.
#[tokio::test]
async fn item45_create_quorum_is_checked_as_quorum_create() {
    let run = |with_quorum_create: bool| async move {
        let mut h = Harness::new();
        h.add_peer("k1", 10);
        let handler = h.handler();
        let q = QuorumData {
            signers: vec![h.peer("k1")],
            threshold: 1,
            signer_resolution: None,
            name: None,
            metadata: None,
        };
        let path = h.qualify(&path_quorum(&q.to_entity().unwrap().content_hash));
        let params = to_ecf(&Value::Map(vec![
            (
                text("signers"),
                Value::Array(vec![Value::Bytes(h.peer("k1").to_bytes().to_vec())]),
            ),
            (text("threshold"), entity_ecf::integer(1)),
        ]));
        let quorums = format!("/{}/system/quorum/*", h.local_peer_id);
        let mut grants = vec![grant(&["system/identity"], &["create_quorum"], &[&quorums])];
        if with_quorum_create {
            grants.push(grant(&["system/quorum"], &["create"], &[&quorums]));
        }
        let ctx = build_ctx_with_grants(&h, &handler, "create_quorum", Some(&path), params, grants);
        let r = handler.handle(&ctx).await.unwrap();
        let v: Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
        let code = v.as_map().and_then(|m| {
            m.iter()
                .find(|(k, _)| k.as_text() == Some("code"))
                .and_then(|(_, c)| c.as_text().map(str::to_string))
        });
        (r.status, code, h.location_index.get(&path).is_some())
    };
    assert_eq!(
        run(false).await,
        (403, Some("capability_denied".to_string()), false),
        "an IDENTITY grant is not a grant of quorum creation"
    );
    assert_eq!(
        run(true).await,
        (200, None, true),
        "control: system/quorum create"
    );
}

/// ⛔ **A derived tier path is the caller's access** (DRAFT 14 §4). A
/// `create_attestation` with no resource, by a caller whose grant does not
/// cover the tier path it derives → `403`, nothing bound. **Control:** a
/// grant covering it → `200`.
#[tokio::test]
async fn item45_create_attestation_checks_the_derived_tier_path() {
    let run = |tier: &'static str| async move {
        let mut h = Harness::new();
        h.add_peer("ctrl", 20);
        h.add_peer("agent", 30);
        let handler = h.handler();
        let params = to_ecf(&Value::Map(vec![
            (
                text("attested"),
                Value::Bytes(h.peer("agent").to_bytes().to_vec()),
            ),
            (
                text("attesting"),
                Value::Bytes(h.peer("ctrl").to_bytes().to_vec()),
            ),
            (
                text("properties"),
                Value::Map(vec![
                    (text("function"), text("agent")),
                    (text("kind"), text(KIND_IDENTITY_CERT)),
                    (text("mode"), text("internal")),
                ]),
            ),
        ]));
        let scope = format!("/{}/system/identity/{tier}/*", h.local_peer_id);
        let grants = vec![grant(
            &["system/identity"],
            &["create_attestation"],
            &[&scope],
        )];
        let ctx = build_ctx_with_grants(&h, &handler, "create_attestation", None, params, grants);
        let r = handler.handle(&ctx).await.unwrap();
        (status_code(&r), h.attestation_index.len())
    };
    assert_eq!(
        run("public").await,
        ((403, "capability_denied".into()), 0),
        "the internal tier is not covered"
    );
    // The control passes the path check and binds; the cert has no chain to a
    // quorum, so phase 1 then answers `400 attestation_not_verified` and the
    // binding STAYS (companion DRAFT 15 item 52, landed §6.3 phase 2a).
    assert_eq!(
        run("internal").await,
        ((400, "attestation_not_verified".into()), 1),
        "control: the derived tier is covered"
    );
}

// ===========================================================================
// Companion DRAFT 15 (items 49–55) and DRAFT 16 (items 56–60): a lifecycle
// event answers to the READER'S OWN ANCHOR, never to a chain's root.
// ===========================================================================

use crate::kinds::{KIND_IDENTITY_RETIREMENT, KIND_IDENTITY_ROTATION_HANDOFF};

impl Harness {
    /// Bind `att` at its public tier path, index it, and sign it.
    fn bind_signed(&mut self, att: AttestationData, sign_with: &[&str]) -> Hash {
        let hash = self.bind_attestation(att);
        self.sign_with(&hash, sign_with);
        hash
    }

    /// The peer→controller cap for `grantee` is bound and carries no
    /// revocation marker.
    fn cap_live_for(&self, grantee: Hash) -> bool {
        let path = self.qualify(&format!(
            "system/capability/grants/identity/peer-to-controller/{}",
            entity_attestation::hex_segment(&grantee)
        ));
        self.location_index.get(&path).is_some_and(|cap| {
            self.location_index
                .get(&entity_hash::revocation_marker_path(
                    &self.local_peer_id,
                    &cap,
                ))
                .is_none()
        })
    }
}

/// A handoff, recovery or retirement of `target` by `attesting`. `n` is a
/// free field, ground to order the event's hash against another's.
fn lifecycle_event(
    kind: &str,
    attesting: Hash,
    attested: Hash,
    target: Hash,
    old_handle: Option<Hash>,
    n: u32,
) -> AttestationData {
    let mut properties = vec![
        (text("kind"), text(kind)),
        (
            text("target_cert"),
            Value::Bytes(target.to_bytes().to_vec()),
        ),
    ];
    if let Some(o) = old_handle {
        properties.push((text("old_handle"), Value::Bytes(o.to_bytes().to_vec())));
    }
    if n > 0 {
        properties.push((text("n"), entity_ecf::integer(n as i64)));
    }
    properties.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
    AttestationData {
        attesting,
        attested,
        properties,
        supersedes: None,
        not_before: None,
        expires_at: None,
    }
}

/// The first `make(n)` whose content hash `keep` accepts — content hashes are
/// grindable by any free field, which is the attack items 56 and 57 close.
fn grind(make: impl Fn(u32) -> AttestationData, keep: impl Fn(Hash) -> bool) -> AttestationData {
    (1..10_000)
        .map(&make)
        .find(|a| keep(a.to_entity().unwrap().content_hash))
        .expect("a hash in range within 10k tries")
}

/// `configure` trusting `q`; the grantees of the caps it issued.
async fn configure_grantees(h: &Harness, handler: &IdentityHandler, q: Hash) -> Vec<Hash> {
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let params = to_ecf(&Value::Map(vec![
        (text("bindings"), Value::Array(vec![])),
        (text("controller_grants"), Value::Array(vec![])),
        (text("trusts_quorum"), Value::Bytes(q.to_bytes().to_vec())),
    ]));
    let r = handler
        .handle(&build_ctx_as_caller(
            h,
            handler,
            "configure",
            Some(&pc_path),
            params,
        ))
        .await
        .expect("handle ok");
    assert_eq!(status_code(&r), (STATUS_OK, String::new()), "configure");
    let v: Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    let caps = v
        .as_map()
        .and_then(|m| {
            m.iter()
                .find(|(k, _)| k.as_text() == Some("local_peer_to_controller_caps"))
        })
        .and_then(|(_, v)| v.as_array().cloned())
        .expect("caps field");
    let mut grantees = Vec::new();
    for c in caps {
        let cap = Hash::from_bytes(c.as_bytes().unwrap()).unwrap();
        grantees.push(
            entity_capability::CapabilityToken::from_entity(
                &h.content_store.load(&cap).await.unwrap().unwrap(),
            )
            .unwrap()
            .grantee,
        );
    }
    grantees
}

/// Q = [k1, k2], K = 2, certified `ctrl` as its controller (public). Q′ =
/// [z], K = 1, is another identity's quorum — a well-formed one, so a
/// refusal of Q′ comes from the anchor and never from K-of-N.
fn d15_fixture() -> (Harness, Hash, Hash, Hash) {
    let mut h = Harness::new();
    for (n, seed) in [
        ("k1", 10),
        ("k2", 11),
        ("ctrl", 20),
        ("ctrl_new", 21),
        ("agent", 30),
        ("z", 40),
    ] {
        h.add_peer(n, seed);
    }
    let q = h.add_quorum(&["k1", "k2"], 2);
    let q2 = h.add_quorum(&["z"], 1);
    h.identity_hashes.insert("quorum".into(), q);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let cert = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    (h, q, q2, cert)
}

/// ⛔ **Item 55 — go's wire row `identity_d15_a_retirement_by_another_quorum_
/// revokes_no_cap`, in-process.** The agent trusts Q; Q′'s retirement of Q's
/// controller cert verifies over Q′'s OWN set (asserted) → `400
/// attestation_not_verified`, and the cap stays live. Live at rust until
/// this build: `process_attestation`'s retirement arm revoked the cap for
/// whatever target a verifying retirement named. **Control:** Q's
/// retirement → `200`, the cap revoked — and the next `configure` mints
/// nothing for the retired controller (§5.1; go `-11-04-c` §4's second
/// defect, which this tree had too).
#[tokio::test]
async fn item55_a_retirement_by_another_quorum_revokes_no_cap() {
    let (mut h, q, q2, cert) = d15_fixture();
    let ctrl = h.peer("ctrl");
    let handler = h.handler();
    assert_eq!(configure_grantees(&h, &handler, q).await, vec![ctrl]);
    assert!(h.cap_live_for(ctrl));

    let foreign = h.bind_signed(
        lifecycle_event(KIND_IDENTITY_RETIREMENT, q2, ctrl, cert, None, 0),
        &["z"],
    );
    let fa = h.attestation_index.get(&foreign).unwrap();
    assert!(
        identity_verify_cert(&foreign, &fa, &h.ictx()).is_ok(),
        "fixture: Q′'s retirement verifies over Q′'s own set"
    );
    assert_eq!(
        process(&h, &handler, foreign).await,
        (400, Some("attestation_not_verified".to_string())),
        "Q′ is not this reader's anchor"
    );
    assert!(h.cap_live_for(ctrl), "the victim's cap is untouched");
    assert!(
        h.location_index
            .get(&h.qualify(&path_quorum_event(&q2, &foreign)))
            .or_else(|| h
                .location_index
                .get(&h.qualify(&path_public_cert(&foreign))))
            == Some(foreign),
        "and the refused event stays bound: item 59 holds on the lifecycle arm too"
    );

    let own = h.bind_signed(
        lifecycle_event(KIND_IDENTITY_RETIREMENT, q, ctrl, cert, None, 0),
        &["k1", "k2"],
    );
    assert_eq!(
        process(&h, &handler, own).await.0,
        STATUS_OK,
        "control: Q's retirement"
    );
    assert!(
        !h.cap_live_for(ctrl),
        "control: the retired controller's cap is revoked"
    );
    assert_eq!(
        configure_grantees(&h, &handler, q).await,
        Vec::<Hash>::new(),
        "a retired controller is not enumerated live (§5.1)"
    );
}

/// ⛔ **Item 57: an applied recovery ends its target as a holder of its
/// function** — go's wire row `identity_d16_a_recovered_target_holds_nothing`,
/// in-process, plus its resolver and chain halves. Configure trusting Q → one
/// cap, to C. Q's recovery of C onto C′, processed → `200`. Re-configure →
/// one cap, to C′; the controller walk answers the recovery; an agent cert the
/// compromised key issues afterwards no longer verifies. ⚠ **Fixture trap**
/// (go `-11-04-e` §3): the recovery is ground to sort ABOVE its target, or the
/// lowest-hash pick answers the new key whether or not the target ended.
#[tokio::test]
async fn item57_a_recovered_target_holds_nothing() {
    let (mut h, q, _, cert) = d15_fixture();
    let (ctrl, ctrl_new) = (h.peer("ctrl"), h.peer("ctrl_new"));
    let handler = h.handler();
    assert_eq!(configure_grantees(&h, &handler, q).await, vec![ctrl]);
    let before = h.add_identity_cert("ctrl", "agent", "agent", "internal", &["ctrl"], None);
    let before_data = h.attestation_index.get(&before).unwrap();
    assert!(
        identity_verify_cert(&before, &before_data, &h.ictx()).is_ok(),
        "control: C's agent cert verifies before the recovery"
    );

    let recovery = grind(
        |n| {
            lifecycle_event(
                KIND_IDENTITY_ROTATION_RECOVERY,
                q,
                ctrl_new,
                cert,
                Some(ctrl),
                n,
            )
        },
        |hash| hash > cert,
    );
    let rec = h.bind_signed(recovery, &["k1", "k2", "ctrl_new"]);
    assert!(rec > cert, "fixture: the recovery sorts above its target");
    assert_eq!(process(&h, &handler, rec).await.0, STATUS_OK);

    assert_eq!(
        configure_grantees(&h, &handler, q).await,
        vec![ctrl_new],
        "one cap, to the recovered key"
    );
    assert_eq!(
        crate::validation::walk_cert_chain_to_current_controller(&q, &h.ictx()).map(|(h, _)| h),
        Some(rec),
        "the identity-resolved controller is the recovery, never its target"
    );
    let after = h.add_identity_cert("ctrl", "agent", "agent", "public", &["ctrl"], None);
    let after_data = h.attestation_index.get(&after).unwrap();
    assert!(
        identity_verify_cert(&after, &after_data, &h.ictx()).is_err(),
        "the compromised key's agent certs lose their chain with it"
    );
}

/// ⛔ **Item 56: a quorum's revocation answers to the reader's anchor, never
/// to a chain's root.** The agent trusts Q; C (Q's controller) certified
/// agent A. Q′ certifies C as ITS controller with a cert ground to sort
/// BELOW Q's (asserted — keystone's F202 trap), so the existential walk from
/// A ends at Q′ first; Q′ revokes A → A still verifies. **Control:** Q's
/// revocation of A → `authority_revoked`.
#[test]
fn item56_a_revocation_is_judged_by_the_readers_anchor() {
    item56_at(false);
}

/// Item 56 at a CONTACT: no `trusts_quorum`; the anchor is the entry the
/// target names (A is an agent cert, so its `attesting` — C's handle), which
/// caches Q's publish (go's `ARevocationIsJudgedByTheReadersAnchor` runs both).
#[test]
fn item56_at_a_contact_the_entry_the_target_names_decides() {
    item56_at(true);
}

fn item56_at(contact: bool) {
    let (mut h, q, q2, cert) = d15_fixture();
    let ctrl = h.peer("ctrl");
    if contact {
        let p = h.add_publish(q, &["k1", "k2"], 2, ctrl, None, &["k1", "k2", "ctrl"]);
        h.location_index.set(
            &h.qualify(&crate::paths::path_contact_quorum_publish(&ctrl)),
            p,
        );
        assert_eq!(
            crate::lifecycle::agent_anchor(&h.ictx()),
            None,
            "fixture: a contact"
        );
    } else {
        h.trust_quorum(q);
    }
    let a = h.add_identity_cert("ctrl", "agent", "agent", "internal", &["ctrl"], None);
    let a_data = h.attestation_index.get(&a).unwrap();
    let rival = grind(
        |n| {
            let mut c = AttestationData {
                attesting: q2,
                attested: ctrl,
                properties: vec![
                    (text("function"), text("controller")),
                    (text("kind"), text(KIND_IDENTITY_CERT)),
                    (text("mode"), text("public")),
                    (text("n"), entity_ecf::integer(n as i64)),
                ],
                supersedes: None,
                not_before: None,
                expires_at: None,
            };
            c.properties
                .sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
            c
        },
        |hash| hash < cert,
    );
    let rival = h.bind_signed(rival, &["z"]);
    assert!(rival < cert, "fixture: Q′'s cert of C sorts first");

    let revocation = |by: Hash| AttestationData {
        attesting: by,
        attested: a,
        properties: vec![(text("kind"), text(entity_attestation::KIND_REVOCATION))],
        supersedes: None,
        not_before: None,
        expires_at: None,
    };
    h.bind_signed(revocation(q2), &["z"]);
    assert!(
        identity_verify_cert(&a, &a_data, &h.ictx()).is_ok(),
        "Q′ is not this reader's anchor for A's identity, however its chain sorts"
    );
    h.bind_signed(revocation(q), &["k1", "k2"]);
    assert!(
        matches!(
            identity_verify_cert(&a, &a_data, &h.ictx()),
            Err(crate::VerifyCertError::AuthorityRevoked)
        ),
        "control: Q's revocation of A counts"
    );
}

/// ⛔ **Item 58: the reader's own quorum alone decides for the handles it
/// certified.** The agent trusts Q, and Q certified C. A thief holding C's key
/// signs Q′'s publish naming C, so the agent seeds an entry naming Q′
/// (asserted — item 54's stated cost). Q′'s recovery of C → refused; Q's →
/// `200`. Consulting the entry first inverted both.
#[tokio::test]
async fn item58_the_readers_own_quorum_decides_over_a_contacts_entry() {
    let (mut h, q, q2, cert) = d15_fixture();
    let (ctrl, ctrl_new) = (h.peer("ctrl"), h.peer("ctrl_new"));
    h.trust_quorum(q);
    let handler = h.handler();
    let thief = h.add_publish(q2, &["z"], 1, ctrl, None, &["z", "ctrl"]);
    process(&h, &handler, thief).await;
    assert_eq!(
        h.cached(&ctrl),
        Some(thief),
        "fixture: the stolen key seeded Q′"
    );

    let by_q2 = h.bind_signed(
        lifecycle_event(
            KIND_IDENTITY_ROTATION_RECOVERY,
            q2,
            ctrl_new,
            cert,
            Some(ctrl),
            0,
        ),
        &["z"],
    );
    assert_eq!(
        process(&h, &handler, by_q2).await,
        (400, Some("attestation_not_verified".to_string())),
        "the entry does not outrank the reader's own quorum"
    );
    let by_q = h.bind_signed(
        lifecycle_event(
            KIND_IDENTITY_ROTATION_RECOVERY,
            q,
            ctrl_new,
            cert,
            Some(ctrl),
            0,
        ),
        &["k1", "k2"],
    );
    assert_eq!(
        process(&h, &handler, by_q).await.0,
        STATUS_OK,
        "Q's recovery applies"
    );
}

/// ⛔ **Items 50 and 59: a dead entry refuses what TAKES and applies what
/// removes.** A contact (no `trusts_quorum`) caches Q's publish for C, signed
/// by C; Q revokes the publish (K of its own snapshot) → the entry is dead.
/// Q's recovery of C → refused; Q′'s retirement → refused; Q's retirement →
/// `200`.
#[tokio::test]
async fn item59_a_dead_entry_applies_a_retirement_and_refuses_a_recovery() {
    let (mut h, q, q2, cert) = d15_fixture();
    let (ctrl, ctrl_new) = (h.peer("ctrl"), h.peer("ctrl_new"));
    let handler = h.handler();
    let p = h.add_publish(q, &["k1", "k2"], 2, ctrl, None, &["k1", "k2", "ctrl"]);
    process(&h, &handler, p).await;
    assert_eq!(h.cached(&ctrl), Some(p));
    h.bind_signed(
        AttestationData {
            attesting: q,
            attested: p,
            properties: vec![(text("kind"), text(entity_attestation::KIND_REVOCATION))],
            supersedes: None,
            not_before: None,
            expires_at: None,
        },
        &["k1", "k2"],
    );
    assert!(
        crate::lifecycle::entry_dead(&p, &h.ictx()),
        "fixture: the entry is dead"
    );

    let rec = h.bind_signed(
        lifecycle_event(
            KIND_IDENTITY_ROTATION_RECOVERY,
            q,
            ctrl_new,
            cert,
            Some(ctrl),
            0,
        ),
        &["k1", "k2"],
    );
    assert_eq!(
        process(&h, &handler, rec).await,
        (400, Some("attestation_not_verified".to_string())),
        "a dead entry refuses every recovery (item 50)"
    );
    let foreign = h.bind_signed(
        lifecycle_event(KIND_IDENTITY_RETIREMENT, q2, ctrl, cert, None, 0),
        &["z"],
    );
    assert_eq!(
        process(&h, &handler, foreign).await,
        (400, Some("attestation_not_verified".to_string())),
        "a retirement at a dead entry still names the entry's quorum"
    );
    let own = h.bind_signed(
        lifecycle_event(KIND_IDENTITY_RETIREMENT, q, ctrl, cert, None, 0),
        &["k1", "k2"],
    );
    assert_eq!(
        process(&h, &handler, own).await.0,
        STATUS_OK,
        "the entry's quorum's retirement applies at a dead entry (item 59)"
    );
}

/// ⛔ **Item 60: handle-bearing is identifier, or controller bound under
/// `public/cert/`**; a rotation inherits its target's.
#[test]
fn item60_handle_bearing_is_function_and_path() {
    let (mut h, q, _, cert) = d15_fixture();
    let ctrl_new = h.peer("ctrl_new");
    let internal = h.add_identity_cert(
        "quorum",
        "ctrl_new",
        "controller",
        "internal",
        &["k1", "k2"],
        None,
    );
    let identifier = h.add_identity_cert(
        "quorum",
        "agent",
        "identifier",
        "internal",
        &["k1", "k2"],
        None,
    );
    let agent = h.add_identity_cert("ctrl", "agent", "agent", "public", &["ctrl"], None);
    let rotation = h.bind_signed(
        lifecycle_event(KIND_IDENTITY_ROTATION_RECOVERY, q, ctrl_new, cert, None, 0),
        &["k1", "k2"],
    );
    let ictx = h.ictx();
    let bearing = |x: Hash| {
        crate::lifecycle::handle_bearing(&x, &h.attestation_index.get(&x).unwrap(), &ictx)
    };
    assert!(bearing(cert), "a controller under public/cert/");
    assert!(
        !bearing(internal),
        "a controller under internal/cert/ is not"
    );
    assert!(bearing(identifier), "an identifier, wherever it is bound");
    assert!(!bearing(agent), "an agent is not");
    assert!(bearing(rotation), "a rotation of a public controller");
}

/// ⛔ **Item 54: the entry follows its handle only where the NEW handle
/// signed.** A contact caches Q's publish for C. Q's recovery of C onto C′
/// signed by Q alone → `200`, and C′ gets no entry. A recovery also signed by
/// C′ → C′'s entry is C's publish, and C's entry is kept.
#[tokio::test]
async fn item54_the_entry_follows_its_handle_only_where_the_new_key_signed() {
    let (mut h, q, _, cert) = d15_fixture();
    let (ctrl, ctrl_new) = (h.peer("ctrl"), h.peer("ctrl_new"));
    let handler = h.handler();
    let p = h.add_publish(q, &["k1", "k2"], 2, ctrl, None, &["k1", "k2", "ctrl"]);
    process(&h, &handler, p).await;
    assert_eq!(h.cached(&ctrl), Some(p));

    let unsigned = h.bind_signed(
        lifecycle_event(
            KIND_IDENTITY_ROTATION_RECOVERY,
            q,
            ctrl_new,
            cert,
            Some(ctrl),
            1,
        ),
        &["k1", "k2"],
    );
    assert_eq!(process(&h, &handler, unsigned).await.0, STATUS_OK);
    assert_eq!(h.cached(&ctrl_new), None, "C′ did not sign: nothing moves");
    let signed = h.bind_signed(
        lifecycle_event(
            KIND_IDENTITY_ROTATION_RECOVERY,
            q,
            ctrl_new,
            cert,
            Some(ctrl),
            2,
        ),
        &["k1", "k2", "ctrl_new"],
    );
    assert_eq!(process(&h, &handler, signed).await.0, STATUS_OK);
    assert_eq!(h.cached(&ctrl_new), Some(p), "C′ signed: the entry follows");
    assert_eq!(h.cached(&ctrl), Some(p), "and C's entry is kept (§5.1)");
}

/// ⛔ **Item 55's bindings.** A recovery whose `old_handle` is not its
/// target's `attested` → refused. A handoff of a target the reader has seen
/// recovered → refused; **control:** the same handoff before the recovery →
/// `200`.
#[tokio::test]
async fn item55_a_lifecycle_event_binds_its_target() {
    let run = |recovered: bool| async move {
        let (mut h, q, _, cert) = d15_fixture();
        let (ctrl, ctrl_new, z) = (h.peer("ctrl"), h.peer("ctrl_new"), h.peer("z"));
        h.trust_quorum(q);
        let handler = h.handler();
        let wrong = h.bind_signed(
            lifecycle_event(
                KIND_IDENTITY_ROTATION_RECOVERY,
                q,
                ctrl_new,
                cert,
                Some(z),
                0,
            ),
            &["k1", "k2"],
        );
        assert_eq!(
            process(&h, &handler, wrong).await,
            (400, Some("attestation_not_verified".to_string())),
            "old_handle is not the target's attested"
        );
        if recovered {
            let rec = h.bind_signed(
                lifecycle_event(
                    KIND_IDENTITY_ROTATION_RECOVERY,
                    q,
                    ctrl_new,
                    cert,
                    Some(ctrl),
                    1,
                ),
                &["k1", "k2"],
            );
            assert_eq!(process(&h, &handler, rec).await.0, STATUS_OK);
        }
        // A SECOND, unrecovered cert of the same key keeps the handoff's
        // chain alive, so item 57's walk exclusion cannot be what refuses
        // it — only item 55's "a handoff of an ended target" can (without
        // this cert the row stayed green with that rule deleted). ⚠ PUBLIC,
        // made distinct by `not_before`: an INTERNAL cert of ctrl by this
        // reader's anchor confines ctrl under §9.2 (repair set §7.1), and
        // the control's public handoff signed by ctrl is then refused for
        // that reason instead.
        let mut second = h.attestation_index.get(&cert).unwrap();
        second.not_before = Some(1);
        let second = h.bind_attestation(second);
        h.sign_with(&second, &["k1", "k2"]);
        let handoff = h.bind_signed(
            lifecycle_event(KIND_IDENTITY_ROTATION_HANDOFF, ctrl, z, cert, None, 0),
            &["ctrl", "z"],
        );
        process(&h, &handler, handoff).await
    };
    assert_eq!(
        run(false).await.0,
        STATUS_OK,
        "control: a handoff of a live target"
    );
    assert_eq!(
        run(true).await,
        (400, Some("attestation_not_verified".to_string())),
        "a handoff by the key a recovery replaced would undo it"
    );
}

/// ⛔ **Item 51: `publish_attestation` checks the path it LEAVES, and a move
/// to the current mode is a no-op.** An agent cert bound internal; a caller
/// granted only the public tier → `403`, both paths as they were. **Control:**
/// granted both → moved. A move to the current tier → `200`, still bound. And
/// `new_path` is checked before phase 1 answers: an absent attestation the
/// caller could not reach → `403`, not `404`.
#[tokio::test]
async fn item51_a_move_checks_the_path_it_leaves() {
    let (mut h, _, _, _) = d15_fixture();
    let agent = h.add_identity_cert("ctrl", "agent", "agent", "internal", &["ctrl"], None);
    let handler = h.handler();
    let tier = |t: &str| format!("/{}/system/identity/{t}/*", h.local_peer_id);
    let publish = |hash: Hash, mode: &str, tiers: &[&str]| {
        let params = to_ecf(&Value::Map(vec![
            (
                text("attestation_hash"),
                Value::Bytes(hash.to_bytes().to_vec()),
            ),
            (text("new_mode"), text(mode)),
        ]));
        let scopes: Vec<String> = tiers.iter().map(|t| tier(t)).collect();
        let scopes: Vec<&str> = scopes.iter().map(String::as_str).collect();
        let g = vec![grant(
            &["system/identity"],
            &["publish_attestation"],
            &scopes,
        )];
        build_ctx_with_grants(&h, &handler, "publish_attestation", None, params, g)
    };
    let internal = h.qualify(&path_internal_cert(&agent));
    let public = h.qualify(&path_public_cert(&agent));

    let r = handler
        .handle(&publish(agent, "public", &["public"]))
        .await
        .unwrap();
    assert_eq!(
        status_code(&r),
        (403, "capability_denied".into()),
        "the old tier is not covered"
    );
    assert_eq!(
        h.location_index.get(&internal),
        Some(agent),
        "nothing unbound"
    );
    assert_eq!(h.location_index.get(&public), None, "nothing bound");

    let absent = Hash::compute("test", b"absent");
    let r = handler
        .handle(&publish(absent, "internal", &["public"]))
        .await
        .unwrap();
    assert_eq!(
        status_code(&r),
        (403, "capability_denied".into()),
        "new_path before phase 1"
    );

    let r = handler
        .handle(&publish(agent, "internal", &["internal"]))
        .await
        .unwrap();
    assert_eq!(status_code(&r), (STATUS_OK, String::new()), "the same mode");
    assert_eq!(
        h.location_index.get(&internal),
        Some(agent),
        "is a no-op: still bound"
    );

    let r = handler
        .handle(&publish(agent, "public", &["public", "internal"]))
        .await
        .unwrap();
    assert_eq!(
        status_code(&r),
        (STATUS_OK, String::new()),
        "control: both tiers"
    );
    assert_eq!(h.location_index.get(&public), Some(agent));
    assert_eq!(h.location_index.get(&internal), None);

    // ⚠ **`old_path` is where the cert is bound NOW, not where its `mode`
    // puts it** (go `-11-04-c` §4's third defect, which this tree had too):
    // the cert's `mode` still says internal, so a move back read
    // `old_path == new_path` and was a silent no-op while it sat at public.
    let r = handler
        .handle(&publish(agent, "internal", &["public", "internal"]))
        .await
        .unwrap();
    assert_eq!(status_code(&r), (STATUS_OK, String::new()), "a move back");
    assert_eq!(h.location_index.get(&internal), Some(agent), "moved back");
    assert_eq!(h.location_index.get(&public), None, "and left public");
}

/// ⛔ **Item 52 at `revoke_attestation`: a revocation that does not verify
/// revokes nothing.** The agent trusts Q and holds C's cap; a revoke of C's
/// cert with no signatures carried → `400 attestation_not_verified`, and the
/// cap is NOT cascaded. (The carried case is `pi13_…`.)
#[tokio::test]
async fn item52_an_unsigned_local_revoke_cascades_nothing() {
    let (h, q, _, cert) = d15_fixture();
    let ctrl = h.peer("ctrl");
    let handler = h.handler();
    configure_grantees(&h, &handler, q).await;
    let params = to_ecf(&Value::Map(vec![(
        text("target_hash"),
        Value::Bytes(cert.to_bytes().to_vec()),
    )]));
    let r = handler
        .handle(&build_ctx_as_caller(
            &h,
            &handler,
            "revoke_attestation",
            None,
            params,
        ))
        .await
        .unwrap();
    assert_eq!(status_code(&r), (400, "attestation_not_verified".into()));
    assert!(h.cap_live_for(ctrl), "no cascade");
}

/// **Item 53: IDENTITY's table lists `404 quorum_not_found` for `configure`.**
#[tokio::test]
async fn item53_configure_naming_an_absent_quorum_is_404() {
    let h = Harness::new();
    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let params = to_ecf(&Value::Map(vec![
        (text("bindings"), Value::Array(vec![])),
        (text("controller_grants"), Value::Array(vec![])),
        (
            text("trusts_quorum"),
            Value::Bytes(Hash::compute("test", b"no quorum").to_bytes().to_vec()),
        ),
    ]));
    let r = handler
        .handle(&build_ctx_as_caller(
            &h,
            &handler,
            "configure",
            Some(&pc_path),
            params,
        ))
        .await
        .unwrap();
    assert_eq!(status_code(&r), (404, "quorum_not_found".into()));
}

/// ⛔ **Item 59 (DRAFT 17, `SA-PY-112`): an invoked `process_attestation`
/// unbinds nothing** — go's wire row `identity_d16_an_invoked_process_
/// attestation_unbinds_nothing`, in-process. A local create of an agent cert
/// nobody signed → `400 attestation_not_verified`, still bound (control, item
/// 52); `process_attestation` over that path → the same `400`, and **still
/// bound**. Both phase-1 arms unbound here, so any caller granted the op
/// deleted a create kept for its signatures. **Control:** once the
/// controller's signature is kept, the same path answers `200` — the write
/// order item 52 leaves free, which only holds because the binding stayed.
#[tokio::test]
async fn item59_an_invoked_process_attestation_unbinds_nothing() {
    let (mut h, _, _, _) = d15_fixture();
    let handler = h.handler();
    let (ctrl, agent) = (h.peer("ctrl"), h.peer("agent"));
    let props = vec![
        (text("function"), text("agent")),
        (text("kind"), text(KIND_IDENTITY_CERT)),
        (text("mode"), text("internal")),
    ];
    let params = to_ecf(&Value::Map(vec![
        (text("attested"), Value::Bytes(agent.to_bytes().to_vec())),
        (text("attesting"), Value::Bytes(ctrl.to_bytes().to_vec())),
        (text("properties"), Value::Map(props.clone())),
    ]));
    let created = handler
        .handle(&build_ctx_as_caller(
            &h,
            &handler,
            "create_attestation",
            None,
            params,
        ))
        .await
        .unwrap();
    assert_eq!(
        status_code(&created),
        (400, "attestation_not_verified".into()),
        "control: a local create of an unsigned cert (item 52)"
    );
    let hash = AttestationData {
        attesting: ctrl,
        attested: agent,
        properties: props,
        supersedes: None,
        not_before: None,
        expires_at: None,
    }
    .to_entity()
    .unwrap()
    .content_hash;
    let path = h.qualify(&path_internal_cert(&hash));
    assert_eq!(h.location_index.get(&path), Some(hash), "control: kept");

    let r = h.process(&handler, &path).await;
    assert_eq!(
        status_code(&r),
        (400, "attestation_not_verified".into()),
        "an invoked process_attestation answers the verdict"
    );
    assert_eq!(
        h.location_index.get(&path),
        Some(hash),
        "and unbinds nothing (item 59)"
    );

    h.sign_with(&hash, &["ctrl"]);
    let r = h.process(&handler, &path).await;
    assert_eq!(
        status_code(&r),
        (STATUS_OK, String::new()),
        "control: once its signature is kept, the same path answers 200"
    );
}

/// **Item 59's request**: the path alone works (every row above), and an
/// unbound path with a bound attestation's hash in params → `404
/// attestation_not_found` — params are not the request.
#[tokio::test]
async fn item59_process_attestation_reads_its_path_not_its_params() {
    let (h, _, _, cert) = d15_fixture();
    let handler = h.handler();
    let params = to_ecf(&Value::Map(vec![(
        text("attestation_hash"),
        Value::Bytes(cert.to_bytes().to_vec()),
    )]));
    let unbound = h.qualify(&path_internal_cert(&Hash::compute("test", b"unbound")));
    let r = handler
        .handle(&build_ctx_as_caller(
            &h,
            &handler,
            "process_attestation",
            Some(&unbound),
            params,
        ))
        .await
        .unwrap();
    assert_eq!(status_code(&r), (404, "attestation_not_found".into()));
}

/// ⛔ **Only a controller of THIS agent's quorum gets this agent's cap** —
/// item 55's door on the grant side, live at rust until this build. An agent
/// configured to trust Q; Q′'s controller cert, verifying over Q′'s own set
/// (asserted) → `process_attestation` minted this agent's peer→controller
/// cap to Q′'s controller. §5's `resolve_controller_for_grants`: *"return the
/// cert that terminates at"* `trusts_quorum`. **Control:** Q's own controller
/// cert → the cap is minted.
#[tokio::test]
async fn a_foreign_quorums_controller_cert_mints_this_agent_no_cap() {
    let (mut h, q, q2, _cert) = d15_fixture();
    let handler = h.handler();
    let _ = configure_grantees(&h, &handler, q).await;
    h.identity_hashes.insert("quorum2".into(), q2);
    h.keypairs
        .insert("quorum2".into(), Keypair::from_seed([98u8; 32]));
    let thief = h.peer("agent");
    let foreign = h.add_identity_cert("quorum2", "agent", "controller", "public", &["z"], None);
    let fa = h.attestation_index.get(&foreign).unwrap();
    assert!(
        identity_verify_cert(&foreign, &fa, &h.ictx()).is_ok(),
        "fixture: Q′'s controller cert verifies over Q′'s own set"
    );
    let _ = h
        .process(&handler, &h.qualify(&path_public_cert(&foreign)))
        .await;
    assert!(
        !h.cap_live_for(thief),
        "Q′'s controller is minted no cap at an agent of Q"
    );

    let ctrl_new = h.peer("ctrl_new");
    let own = h.add_identity_cert(
        "quorum",
        "ctrl_new",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let r = h
        .process(&handler, &h.qualify(&path_public_cert(&own)))
        .await;
    assert_eq!(status_code(&r), (STATUS_OK, String::new()));
    assert!(
        h.cap_live_for(ctrl_new),
        "control: Q's own controller is minted the cap"
    );
}

async fn read_pc(h: &Harness) -> crate::data::PeerConfigData {
    let pc_hash = h
        .location_index
        .get(&h.qualify(crate::paths::PATH_PEER_CONFIG))
        .expect("peer_config bound");
    let pc = h
        .content_store
        .load(&pc_hash)
        .await
        .unwrap()
        .expect("peer_config bound");
    crate::data::PeerConfigData::from_entity(&pc).unwrap()
}

async fn cap_token_for(h: &Harness, grantee: Hash) -> entity_capability::CapabilityToken {
    let path = h.qualify(&format!(
        "system/capability/grants/identity/peer-to-controller/{}",
        entity_attestation::hex_segment(&grantee)
    ));
    let cap = h.location_index.get(&path).expect("cap bound");
    entity_capability::CapabilityToken::from_entity(
        &h.content_store.load(&cap).await.unwrap().unwrap(),
    )
    .unwrap()
}

/// ⛔ **IDENTITY repair set §7.6 — what a check set must drive.** A
/// caller-requested `configure` records the link on `peer_config` (rule 1);
/// the controller cap carries neither `parent` nor `minted_under` and expires
/// no later than the record (rule 2); then the caller's token is revoked, and
/// an ARRIVING controller cert is minted nothing (rule 3 — py's second road:
/// the arrival mint ran as the peer's own act from the persisted
/// `controller_grants`, after the caller's authority had ended). Control: the
/// same arrival under a live record mints.
#[tokio::test]
async fn s76_a_callers_record_carries_the_link_and_a_revoked_one_mints_nothing() {
    let (mut h, q, _, _) = d15_fixture();
    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let params = to_ecf(&Value::Map(vec![
        (text("controller_grants"), Value::Array(vec![])),
        (text("trusts_quorum"), Value::Bytes(q.to_bytes().to_vec())),
    ]));
    let deadline = 4_102_444_800_000u64; // 2100-01-01
    let presented = entity_capability::CapabilityToken {
        minted_under: None,
        grants: wildcard_handler_grant(),
        granter: entity_capability::Granter::Single(h.local_identity_hash),
        grantee: h.local_identity_hash,
        parent: None,
        created_at: 0,
        expires_at: Some(deadline),
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let mut ctx = build_ctx_as_caller(&h, &handler, "configure", Some(&pc_path), params);
    arm_principal(&h, &mut ctx, &presented);
    let r = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(status_code(&r), (STATUS_OK, String::new()), "configure");

    let pc = read_pc(&h).await;
    let link = presented.to_entity().unwrap().content_hash;
    assert_eq!(
        pc.minted_under,
        Some(link),
        "rule 1: the record names the presented capability"
    );
    assert_eq!(
        pc.expires_at,
        Some(deadline),
        "rule 1: no later than the caller's"
    );
    let ctrl = h.peer("ctrl");
    let cap = cap_token_for(&h, ctrl).await;
    assert!(
        cap.parent.is_none() && cap.minted_under.is_none(),
        "rule 2: no link on the cap"
    );
    assert!(
        cap.expires_at.is_some_and(|e| e <= deadline),
        "rule 2: no later than the record"
    );

    // Control: a live record mints for an arriving controller.
    let ctrl_a = h.peer("ctrl_new");
    let own = h.add_identity_cert(
        "quorum",
        "ctrl_new",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let r = h
        .process(&handler, &h.qualify(&path_public_cert(&own)))
        .await;
    assert_eq!(status_code(&r), (STATUS_OK, String::new()));
    assert!(
        h.cap_live_for(ctrl_a),
        "control: a live record mints on arrival"
    );

    // Revoke the caller's token; the next arrival mints nothing.
    entity_handler::write_revocation_marker_async(
        &h.local_peer_id,
        &link,
        h.local_identity_hash,
        None,
        1,
        h.content_store.as_ref(),
        &entity_store::Unhooked::new(h.location_index.clone()),
    )
    .await
    .expect("the marker landed");
    h.add_peer("late", 61);
    let late = h.peer("late");
    let cert = h.add_identity_cert(
        "quorum",
        "late",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let _ = h
        .process(&handler, &h.qualify(&path_public_cert(&cert)))
        .await;
    assert!(
        !h.cap_live_for(late),
        "rule 3: a record whose link is revoked mints nothing on arrival"
    );
}

/// ⛔ **An arrival mint over a `peer_config` whose link cannot be READ is
/// `500 storage_error`, not a dead record** (step 5 (d2)). Rule 3's liveness
/// walks the record's `minted_under`; the synchronous walk read a held,
/// unreadable link as revoked, so the record was dead and the arrival was
/// answered `200` with nothing minted — a storage failure reported as a
/// revocation. Control: readable, the same arrival mints.
#[tokio::test]
async fn s76_an_arrival_over_a_record_whose_link_cannot_be_read_is_a_storage_error() {
    let (mut h, cold, q, _) = cold_d15_fixture();
    let handler = h.handler();
    let presented = s76_presented(&h, None);
    let r = s76_configure_as_caller(&h, &handler, q, &presented).await;
    assert_eq!(status_code(&r), (STATUS_OK, String::new()), "configure");
    let link = presented.to_entity().unwrap().content_hash;

    h.add_peer("early", 60);
    let early = h.peer("early");
    let cert = h.add_identity_cert(
        "quorum",
        "early",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let r = h
        .process(&handler, &h.qualify(&path_public_cert(&cert)))
        .await;
    assert_eq!(status_code(&r), (STATUS_OK, String::new()), "control");
    assert!(
        h.cap_live_for(early),
        "control: a live record mints on arrival"
    );

    cold.make_unreadable(link);
    h.add_peer("late", 61);
    let late = h.peer("late");
    let cert = h.add_identity_cert(
        "quorum",
        "late",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    let r = h
        .process(&handler, &h.qualify(&path_public_cert(&cert)))
        .await;
    assert_eq!(
        (r.status, status_code(&r).1.as_str()),
        (500, "storage_error"),
        "a record whose link could not be read was judged dead"
    );
    assert!(!h.cap_live_for(late), "and nothing is minted");
}

/// A caller-requested `configure` under `presented`, through the real op.
async fn s76_configure_as_caller(
    h: &Harness,
    handler: &IdentityHandler,
    q: Hash,
    presented: &entity_capability::CapabilityToken,
) -> entity_handler::HandlerResult {
    let params = to_ecf(&Value::Map(vec![
        (text("controller_grants"), Value::Array(vec![])),
        (text("trusts_quorum"), Value::Bytes(q.to_bytes().to_vec())),
    ]));
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let mut ctx = build_ctx_as_caller(h, handler, "configure", Some(&pc_path), params);
    arm_principal(h, &mut ctx, presented);
    handler.handle(&ctx).await.expect("handle ok")
}

fn s76_presented(h: &Harness, expires_at: Option<u64>) -> entity_capability::CapabilityToken {
    entity_capability::CapabilityToken {
        minted_under: None,
        grants: wildcard_handler_grant(),
        granter: entity_capability::Granter::Single(h.local_identity_hash),
        grantee: h.local_identity_hash,
        parent: None,
        created_at: 0,
        expires_at,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

/// Bind a revocation marker for `target` and run the cascade hook over it,
/// as the tree's dispatcher does after the bind.
async fn s76_revoke_and_fire(
    h: &Harness,
    hook: &crate::link_cascade::PeerConfigLinkCascade,
    target: Hash,
) {
    use entity_store::SyncTreeHook;
    entity_handler::write_revocation_marker_async(
        &h.local_peer_id,
        &target,
        h.local_identity_hash,
        None,
        1,
        h.content_store.as_ref(),
        &entity_store::Unhooked::new(h.location_index.clone()),
    )
    .await
    .expect("the marker landed");
    let path = entity_hash::revocation_marker_path(&h.local_peer_id, &target);
    let marker = h.location_index.get(&path).unwrap();
    hook.on_tree_change_async(
        &entity_store::TreeChangeEvent {
            path,
            hash: marker,
            previous_hash: None,
            new_hash: Some(marker),
            change_type: entity_store::ChangeType::Created,
            context: None,
        },
        &mut entity_store::ExecutionContext::default(),
    )
    .await
    .unwrap();
}

/// ⛔ **Repair set §7.6 item 4 (ruled 2026-11-09; cut D D-4): revoking
/// `peer_config`'s `minted_under` revokes the controller caps minted from
/// it.** A caller with no `expires_at` gives the record and its caps none, so
/// before this the caps outlived the caller's revocation forever — only the
/// next arrival's mint saw it. Controls (go's): a marker for another token, a
/// cap the record did not mint, a record the peer wrote as its own act.
#[tokio::test]
async fn s76_revoking_the_records_link_revokes_the_controller_caps_minted_from_it() {
    let (h, q, _, _) = d15_fixture();
    let handler = Arc::new(h.handler());
    let hook = crate::link_cascade::PeerConfigLinkCascade::new(handler.clone());
    let presented = s76_presented(&h, None);
    let r = s76_configure_as_caller(&h, &handler, q, &presented).await;
    assert_eq!(status_code(&r), (STATUS_OK, String::new()), "configure");
    let ctrl = h.peer("ctrl");
    assert!(
        h.cap_live_for(ctrl),
        "fixture: the record minted ctrl's cap"
    );
    assert_eq!(
        cap_token_for(&h, ctrl).await.expires_at,
        None,
        "item 4: no expiry to bound it"
    );

    // A cap the record did not mint, at the same prefix (other grants).
    let other = h.peer("agent");
    handler
        .issue_peer_to_controller_cap_on(&other, &wildcard_handler_grant(), None, None, None)
        .await
        .unwrap();
    assert!(h.cap_live_for(other));

    // Control: a marker for another token leaves the record's caps alone.
    s76_revoke_and_fire(
        &h,
        &hook,
        entity_hash::Hash::sha256_over_bytes(b"another token"),
    )
    .await;
    assert!(
        h.cap_live_for(ctrl),
        "control: another token's marker revokes nothing"
    );

    s76_revoke_and_fire(&h, &hook, presented.to_entity().unwrap().content_hash).await;
    assert!(
        !h.cap_live_for(ctrl),
        "§7.6 item 4: the record's link is revoked, so the cap minted from it is"
    );
    assert!(
        h.cap_live_for(other),
        "control: a cap the record did not mint stands"
    );
}

/// ⛔ **The §7.6 item 4 cascade over a link it cannot READ reports it and
/// marks nothing** (step 5 (d2)). The cascade judges each indexed cap's link
/// through `stored_authority_live`; the synchronous walk read a held,
/// unreadable link as *unresolvable* — revoked — and MARKED the cap: a failed
/// read revoked a live authority. Now the awaited walk's `Err` is noted, the
/// cap stays live, and the hook halts `500 storage_error`.
#[tokio::test]
async fn s76_a_cascade_over_an_unreadable_link_marks_nothing_and_reports_it() {
    use entity_store::SyncTreeHook;
    let (h, cold, q, _) = cold_d15_fixture();
    let handler = Arc::new(h.handler());
    let hook = crate::link_cascade::PeerConfigLinkCascade::new(handler.clone());
    let presented = s76_presented(&h, None);
    let r = s76_configure_as_caller(&h, &handler, q, &presented).await;
    assert_eq!(status_code(&r), (STATUS_OK, String::new()), "configure");
    let ctrl = h.peer("ctrl");
    assert!(
        h.cap_live_for(ctrl),
        "fixture: the record minted ctrl's cap"
    );

    let link = presented.to_entity().unwrap().content_hash;
    assert!(h.content_store.has(&link), "fixture: the link is held");
    cold.make_unreadable(link);
    // Any revocation marker fires the cascade; this one is another token's.
    let other = entity_hash::Hash::sha256_over_bytes(b"another token");
    entity_handler::write_revocation_marker_async(
        &h.local_peer_id,
        &other,
        h.local_identity_hash,
        None,
        1,
        h.content_store.as_ref(),
        &entity_store::Unhooked::new(h.location_index.clone()),
    )
    .await
    .expect("the marker landed");
    let path = entity_hash::revocation_marker_path(&h.local_peer_id, &other);
    let marker = h.location_index.get(&path).unwrap();
    let halt = hook
        .on_tree_change_async(
            &entity_store::TreeChangeEvent {
                path,
                hash: marker,
                previous_hash: None,
                new_hash: Some(marker),
                change_type: entity_store::ChangeType::Created,
                context: None,
            },
            &mut entity_store::ExecutionContext::default(),
        )
        .await
        .expect_err("a link the cascade could not read was judged");
    assert_eq!(
        (halt.error_code, halt.wire_code.as_str()),
        (500, "storage_error"),
        "the pair"
    );
    assert!(
        h.cap_live_for(ctrl),
        "a link that could not be read revoked the cap minted from it"
    );
}

/// The control the cascade must NOT reach: a record the peer wrote as its
/// own act carries no link, so no marker ends it.
#[tokio::test]
async fn s76_a_peer_own_record_is_never_cascaded() {
    let (h, q, _, _) = d15_fixture();
    let handler = Arc::new(h.handler());
    let hook = crate::link_cascade::PeerConfigLinkCascade::new(handler.clone());
    let params = to_ecf(&Value::Map(vec![
        (text("controller_grants"), Value::Array(vec![])),
        (text("trusts_quorum"), Value::Bytes(q.to_bytes().to_vec())),
    ]));
    let r = handler
        .handle(&own_ctx(
            &handler,
            "configure",
            Some(&h.qualify(crate::paths::PATH_PEER_CONFIG)),
            params,
        ))
        .await
        .expect("handle ok");
    assert_eq!(status_code(&r), (STATUS_OK, String::new()));
    assert_eq!(
        read_pc(&h).await.minted_under,
        None,
        "fixture: the peer's own act"
    );
    let ctrl = h.peer("ctrl");
    assert!(h.cap_live_for(ctrl));
    s76_revoke_and_fire(
        &h,
        &hook,
        entity_hash::Hash::sha256_over_bytes(b"any token"),
    )
    .await;
    assert!(h.cap_live_for(ctrl), "a peer-own record has no link to end");
}

/// ⛔ **A record that would be born dead is `403 capability_expired`, and
/// nothing is written** (repair set §7.6, ruled 2026-11-09). This answered
/// 200 and issued the caps over a record no mint could read. Both arms: a
/// fresh peer, and over a bound record (which must be left unchanged).
#[tokio::test]
async fn s76_a_record_born_dead_is_capability_expired_and_writes_nothing() {
    let (h, q, _, _) = d15_fixture();
    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let ctrl = h.peer("ctrl");
    let dead = s76_presented(&h, Some(1));
    let r = s76_configure_as_caller(&h, &handler, q, &dead).await;
    assert_eq!(
        status_code(&r),
        (
            entity_handler::STATUS_FORBIDDEN,
            "capability_expired".into()
        ),
        "fresh peer"
    );
    assert!(
        h.location_index.get(&pc_path).is_none(),
        "no record written"
    );
    assert!(!h.cap_live_for(ctrl), "no cap issued");

    let live = s76_presented(&h, Some(4_102_444_800_000));
    let r = s76_configure_as_caller(&h, &handler, q, &live).await;
    assert_eq!(
        status_code(&r),
        (STATUS_OK, String::new()),
        "control: a live record"
    );
    let bound = h.location_index.get(&pc_path).unwrap();
    let cap_before = cap_token_for(&h, ctrl).await;
    let r = s76_configure_as_caller(&h, &handler, q, &dead).await;
    assert_eq!(
        status_code(&r),
        (
            entity_handler::STATUS_FORBIDDEN,
            "capability_expired".into()
        ),
        "over a bound record"
    );
    assert_eq!(
        h.location_index.get(&pc_path),
        Some(bound),
        "record unchanged"
    );
    assert_eq!(cap_token_for(&h, ctrl).await, cap_before, "cap unchanged");
}

/// §7.6 rule 1 / §6.0f: the peer's own `configure` records no link; a
/// dispatch with no principal that is NOT the peer's own act is refused —
/// it was silently treated as the peer's, and wrote an unbounded record.
#[tokio::test]
async fn s76_the_peers_own_configure_records_no_link_and_an_unattributed_one_is_refused() {
    let (h, q, _, _) = d15_fixture();
    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let params = || {
        to_ecf(&Value::Map(vec![
            (text("controller_grants"), Value::Array(vec![])),
            (text("trusts_quorum"), Value::Bytes(q.to_bytes().to_vec())),
        ]))
    };
    let r = handler
        .handle(&build_ctx(&handler, "configure", Some(&pc_path), params()))
        .await
        .unwrap();
    assert_eq!(
        status_code(&r),
        (
            entity_handler::STATUS_FORBIDDEN,
            "capability_denied".to_string()
        )
    );
    assert!(
        h.location_index.get(&pc_path).is_none(),
        "refused: nothing written"
    );

    let r = handler
        .handle(&own_ctx(&handler, "configure", Some(&pc_path), params()))
        .await
        .unwrap();
    assert_eq!(status_code(&r), (STATUS_OK, String::new()));
    let pc = read_pc(&h).await;
    assert_eq!((pc.expires_at, pc.minted_under), (None, None));
}

/// ⛔ **Item 49 at the keeper: a synced recovery keeps K of the CACHED
/// publish's set, not only the current one's** — go's wire row
/// `identity_d17_two_peer_a_recovery_passes_both_anchors`, whose control was
/// red here (go `-11-05-d` §2 shape 1). A contact caching Q's publish naming
/// S = [k1, k2, k3]; Q updates to N = [n]; Q's recovery arrives by sync
/// carrying n's, k1's and k2's signatures → `process_attestation` answers
/// `200`. The keeper kept n's alone, so §9.4 found no K of S and refused
/// every correct recovery after an update.
#[tokio::test]
async fn item49_a_synced_recovery_keeps_the_cached_publishs_set_too() {
    let (mut h, q, _, cert, handle) = item46_fixture();
    h.add_peer("n", 50);
    let handler = h.handler();
    let own = h.add_publish(
        q,
        &["k1", "k2", "k3"],
        2,
        handle,
        None,
        &["k1", "k2", "ctrl_old"],
    );
    assert_eq!(process(&h, &handler, own).await.0, STATUS_OK);
    assert_eq!(h.cached(&handle), Some(own), "fixture: S is cached");
    h.add_update(q, &["n"], &["k1", "k2"]);

    let new_key = h.peer("ctrl_new");
    let (rec, _) = h.add_rotation_recovery(q, new_key, cert, handle, &[]);
    let path = h.qualify(&path_public_cert(&rec));
    h.location_index.remove(&path);
    let carried = carried_signatures(&h, &rec, &["n", "k1", "k2"]);
    sync_dispatcher(&h)
        .set_carrying_async(
            &path,
            rec,
            Default::default(),
            &carried,
            &HashSet::from([rec]),
        )
        .await;
    assert_eq!(
        process(&h, &handler, rec).await,
        (STATUS_OK, None),
        "K of N and K of S were carried, and both were kept"
    );
}

/// ⛔ **A recovery OF A HANDOFF binds at its cert's tier** (go `-11-05-d` §2
/// shape 3; items 55 and 60 bind this shape). A handoff carries no `mode`,
/// and the tier was read off it, so `create_attestation` of Q's recovery of
/// a handoff of a public controller cert failed as an internal error. Now
/// it binds under `public/cert/` — the cert's tier — whatever its verdict.
#[tokio::test]
async fn a_recovery_of_a_handoff_binds_at_the_certs_tier() {
    let (mut h, q, _, cert, handle) = item46_fixture();
    let handler = h.handler();
    let new_key = h.peer("ctrl_new");
    let handoff = h.bind_attestation(lifecycle_event(
        KIND_IDENTITY_ROTATION_HANDOFF,
        handle,
        new_key,
        cert,
        None,
        0,
    ));
    let rec = lifecycle_event(
        KIND_IDENTITY_ROTATION_RECOVERY,
        q,
        handle,
        handoff,
        Some(new_key),
        0,
    );
    let params = to_ecf(&Value::Map(vec![
        (
            text("attested"),
            Value::Bytes(rec.attested.to_bytes().to_vec()),
        ),
        (
            text("attesting"),
            Value::Bytes(rec.attesting.to_bytes().to_vec()),
        ),
        (text("properties"), Value::Map(rec.properties.clone())),
    ]));
    let r = handler
        .handle(&build_ctx_as_caller(
            &h,
            &handler,
            "create_attestation",
            None,
            params,
        ))
        .await;
    let r = r.expect("a recovery of a handoff is not an internal error");
    assert_ne!(r.status, 500, "not an internal error");
    let hash = rec.to_entity().unwrap().content_hash;
    assert_eq!(
        h.location_index.get(&h.qualify(&path_public_cert(&hash))),
        Some(hash),
        "bound at the cert's tier"
    );
}

// ===========================================================================
// IDENTITY repair set §7.9 — the controller-cap index (cut E, E-2)
// ===========================================================================

/// A caller's presented token, distinct per `n` (its `created_at`), with no
/// `expires_at` — the case time cannot bound.
fn r79_caller(h: &Harness, n: u64) -> entity_capability::CapabilityToken {
    let mut t = s76_presented(h, None);
    t.created_at = n;
    t
}

fn r79_hash(t: &entity_capability::CapabilityToken) -> Hash {
    t.to_entity().unwrap().content_hash
}

/// The cap bound at `grantee`'s slot now.
async fn r79_slot(h: &Harness, grantee: Hash) -> Hash {
    r79_hash(&cap_token_for(h, grantee).await)
}

fn r79_marked(h: &Harness, cap: Hash) -> bool {
    h.location_index
        .get(&entity_hash::revocation_marker_path(&h.local_peer_id, &cap))
        .is_some()
}

/// Two callers configure for `ctrl`, back to back: `(P1, K1, P2, K1′)`.
async fn r79_two_records(
    h: &Harness,
    handler: &IdentityHandler,
    q: Hash,
) -> (
    entity_capability::CapabilityToken,
    Hash,
    entity_capability::CapabilityToken,
    Hash,
) {
    let ctrl = h.peer("ctrl");
    let (p1, p2) = (r79_caller(h, 1), r79_caller(h, 2));
    let r = s76_configure_as_caller(h, handler, q, &p1).await;
    assert_eq!(status_code(&r), (STATUS_OK, String::new()), "P1 configures");
    let k1 = r79_slot(h, ctrl).await;
    let r = s76_configure_as_caller(h, handler, q, &p2).await;
    assert_eq!(status_code(&r), (STATUS_OK, String::new()), "P2 configures");
    let k1b = r79_slot(h, ctrl).await;
    (p1, k1, p2, k1b)
}

/// ⛔ **§7.9 — the measured escape (py `A-PY-09a-1`).** P1 configures (K1), P2
/// configures (K1′, bound over K1), P1 is revoked: K1 is marked and K1′ is
/// not. A cascade that reads the slots or the current record never finds K1.
#[tokio::test]
async fn r79_a_replaced_records_cap_is_revoked_with_its_own_link() {
    let (h, q, _, _) = d15_fixture();
    let handler = Arc::new(h.handler());
    let hook = crate::link_cascade::PeerConfigLinkCascade::new(handler.clone());
    let (p1, k1, _, k1b) = r79_two_records(&h, &handler, q).await;
    assert_ne!(k1, k1b, "fixture: two caps");
    s76_revoke_and_fire(&h, &hook, r79_hash(&p1)).await;
    assert!(
        r79_marked(&h, k1),
        "K1's link is revoked, so K1 is (§7.9 rule 2)"
    );
    assert!(!r79_marked(&h, k1b), "K1′'s link holds");
}

/// ⛔ **§7.9 — the over-revocation control, and §3 of go `-09-g`: two
/// same-terms records mint two caps.** P1 (K1), P2 (K1′), P2 revoked: K1′ is
/// marked and K1 is not. Our records' caps carry the same grants and no
/// `expires_at`, so two configures inside one millisecond minted ONE cap for
/// both links before this — the row's first check.
#[tokio::test]
async fn r79_a_later_records_revocation_leaves_an_earlier_records_cap() {
    let (h, q, _, _) = d15_fixture();
    let handler = Arc::new(h.handler());
    let hook = crate::link_cascade::PeerConfigLinkCascade::new(handler.clone());
    let (_, k1, p2, k1b) = r79_two_records(&h, &handler, q).await;
    assert_ne!(
        k1, k1b,
        "§7.9 rule 4: a mint that would reproduce a cap another link holds takes a later created_at"
    );
    s76_revoke_and_fire(&h, &hook, r79_hash(&p2)).await;
    assert!(r79_marked(&h, k1b), "K1′'s link is revoked");
    assert!(!r79_marked(&h, k1), "K1's link holds: not over-revoked");
}

/// ⛔ **G-09g-3, measured in-process: same-terms mints in one millisecond are
/// distinct caps.** Forty back-to-back pairs of configures by two callers;
/// every pair must mint two caps.
#[tokio::test]
async fn r79_same_terms_configures_in_one_millisecond_mint_distinct_caps() {
    let (h, q, _, _) = d15_fixture();
    let handler = h.handler();
    let ctrl = h.peer("ctrl");
    let mut same = 0;
    for n in 0..40u64 {
        let r = s76_configure_as_caller(&h, &handler, q, &r79_caller(&h, 100 + 2 * n)).await;
        assert_eq!(status_code(&r), (STATUS_OK, String::new()));
        let a = r79_slot(&h, ctrl).await;
        let r = s76_configure_as_caller(&h, &handler, q, &r79_caller(&h, 101 + 2 * n)).await;
        assert_eq!(status_code(&r), (STATUS_OK, String::new()));
        if r79_slot(&h, ctrl).await == a {
            same += 1;
        }
    }
    assert_eq!(same, 0, "pairs that minted one cap under two links");
}

/// ⛔ **§7.9 — §6.4's two-mint arm.** Two records each mint for ctrl, then
/// ctrl's controller cert is revoked: K1 AND K1′ are marked. Landed §6.4
/// walked the slots and marked K1′ only.
#[tokio::test]
async fn r79_revoking_the_controller_marks_every_cap_it_was_granted() {
    let (h, q, _, _) = d15_fixture();
    let handler = h.handler();
    let (_, k1, _, k1b) = r79_two_records(&h, &handler, q).await;
    handler
        .revoke_peer_to_controller_cap_on(&h.peer("ctrl"))
        .await
        .unwrap();
    assert!(r79_marked(&h, k1b), "the bound cap");
    assert!(
        r79_marked(&h, k1),
        "§7.9 rule 2: the cap the slot no longer binds"
    );
}

/// ⛔ **§7.9 — the lockout control (rule 4).** P1 configures (K1), P1 is
/// revoked (K1 marked), P2 configures with the same grants: the slot binds a
/// NEW cap, unmarked.
#[tokio::test]
async fn r79_a_revoked_cap_does_not_lock_the_controller_out() {
    let (h, q, _, _) = d15_fixture();
    let handler = Arc::new(h.handler());
    let hook = crate::link_cascade::PeerConfigLinkCascade::new(handler.clone());
    let ctrl = h.peer("ctrl");
    let p1 = r79_caller(&h, 1);
    let r = s76_configure_as_caller(&h, &handler, q, &p1).await;
    assert_eq!(status_code(&r), (STATUS_OK, String::new()));
    let k1 = r79_slot(&h, ctrl).await;
    s76_revoke_and_fire(&h, &hook, r79_hash(&p1)).await;
    assert!(r79_marked(&h, k1), "fixture: K1 revoked");
    let r = s76_configure_as_caller(&h, &handler, q, &r79_caller(&h, 2)).await;
    assert_eq!(status_code(&r), (STATUS_OK, String::new()));
    let k2 = r79_slot(&h, ctrl).await;
    assert_ne!(k2, k1, "a new cap");
    assert!(!r79_marked(&h, k2), "and it is live");
}

/// ⛔ **§7.9 — the self-rooted control, and the cascade's fixed point.** ctrl
/// configures presenting its own cap K1: the record's link is K1, and the slot
/// binds K2. Both live. Then P is revoked: K1 is marked, and K2 with it,
/// because K1's marker ends the record minted under it (rule 2's re-entry).
#[tokio::test]
async fn r79_a_record_minted_under_a_controller_cap_ends_with_it() {
    let (h, q, _, _) = d15_fixture();
    let handler = Arc::new(h.handler());
    let hook = crate::link_cascade::PeerConfigLinkCascade::new(handler.clone());
    let ctrl = h.peer("ctrl");
    let p = r79_caller(&h, 1);
    let r = s76_configure_as_caller(&h, &handler, q, &p).await;
    assert_eq!(status_code(&r), (STATUS_OK, String::new()));
    let k1_token = cap_token_for(&h, ctrl).await;
    let k1 = r79_hash(&k1_token);
    let r = s76_configure_as_caller(&h, &handler, q, &k1_token).await;
    assert_eq!(
        status_code(&r),
        (STATUS_OK, String::new()),
        "ctrl configures under K1"
    );
    assert_eq!(
        read_pc(&h).await.minted_under,
        Some(k1),
        "fixture: the link is K1"
    );
    let k2 = r79_slot(&h, ctrl).await;
    assert_ne!(k1, k2);
    assert!(!r79_marked(&h, k1) && !r79_marked(&h, k2), "both live");
    s76_revoke_and_fire(&h, &hook, r79_hash(&p)).await;
    assert!(r79_marked(&h, k1), "K1's link is revoked");
    assert!(
        r79_marked(&h, k2),
        "K2's link is K1, which is now revoked: the cascade runs to a fixed point"
    );
}

/// ⛔ **Repair set §7.7, step 4a at a LINK (cut E, E-1; go's
/// `identity_r77_step_4a_…`).** Four-key at the identity's agent: Q4 → c4
/// (internal controller) → i (identifier). M, a PUBLIC agent cert for m signed
/// by c4, is §9.2-confined, and a local create keeps it bound. B, an INTERNAL
/// cert m signs for n, is not under `public/`, so refusing B is the link's
/// verdict: `400 attestation_not_verified`. Control: M signed by i, and B
/// verifies.
#[tokio::test]
async fn r77_step_4a_a_confined_public_link_does_not_authorize_the_cert_below_it() {
    for (signer, confined) in [("c4", true), ("i", false)] {
        let mut h = Harness::new();
        for (n, seed) in [("a4", 100), ("c4", 101), ("i", 102), ("m", 103), ("n", 104)] {
            h.add_peer(n, seed);
        }
        let q4 = h.add_quorum(&["a4"], 1);
        h.identity_hashes.insert("q4".into(), q4);
        h.add_identity_cert("q4", "c4", "controller", "internal", &["a4"], None);
        h.add_identity_cert("c4", "i", "identifier", "internal", &["c4"], None);
        h.trust_quorum(q4);
        let m = h.add_identity_cert(signer, "m", "agent", "public", &[signer], None);
        let handler = h.handler();
        let r = h.process(&handler, &h.qualify(&path_public_cert(&m))).await;
        let expect_m = if confined {
            (400, "attestation_not_verified".to_string())
        } else {
            (STATUS_OK, String::new())
        };
        assert_eq!(status_code(&r), expect_m, "M signed by {signer}");
        let b = h.add_identity_cert("m", "n", "agent", "internal", &["m"], None);
        let r = h
            .process(&handler, &h.qualify(&path_internal_cert(&b)))
            .await;
        let expect_b = if confined {
            (400, "attestation_not_verified".to_string())
        } else {
            (STATUS_OK, String::new())
        };
        assert_eq!(
            status_code(&r),
            expect_b,
            "B below M signed by {signer}: step 4a reaches every link"
        );
    }
}

/// ⛔ **Step 4a at a link BOUND NOWHERE is placed by its `mode`** (one rule:
/// `lifecycle::under_public`, go `underPublic`). The same four-key rig, but M
/// is held — indexed and stored, as a link carried in `included` is — and not
/// bound at any tier path. Step 4a asked only "bound at the public path", so
/// M was no public statement and B verified below it; go refuses B.
#[tokio::test]
async fn r77_step_4a_a_confined_link_bound_nowhere_is_placed_by_its_mode() {
    let mut h = Harness::new();
    for (n, seed) in [("a4", 100), ("c4", 101), ("i", 102), ("m", 103), ("n", 104)] {
        h.add_peer(n, seed);
    }
    let q4 = h.add_quorum(&["a4"], 1);
    h.identity_hashes.insert("q4".into(), q4);
    h.add_identity_cert("q4", "c4", "controller", "internal", &["a4"], None);
    h.add_identity_cert("c4", "i", "identifier", "internal", &["c4"], None);
    h.trust_quorum(q4);
    let m = h.add_identity_cert("c4", "m", "agent", "public", &["c4"], None);
    let m_path = h.qualify(&path_public_cert(&m));
    assert_eq!(
        h.location_index.remove(&m_path),
        Some(m),
        "fixture: M was bound"
    );
    assert!(h.attestation_index.get(&m).is_some(), "fixture: M is held");
    let b = h.add_identity_cert("m", "n", "agent", "internal", &["m"], None);
    let handler = h.handler();
    let r = h
        .process(&handler, &h.qualify(&path_internal_cert(&b)))
        .await;
    assert_eq!(
        status_code(&r),
        (400, "attestation_not_verified".to_string()),
        "a confined mode-public link bound nowhere does not authorize the cert below it"
    );
}

// ===========================================================================
// IDENTITY §6.3 on the sync road — the arrival pass (`crate::arrival`)
// ===========================================================================

/// A dispatcher over the harness's index with the identity handler's arrival
/// pass registered — the road a `tree:merge` takes (`merge_committed`).
fn arrival_dispatcher(
    h: &Harness,
    handler: &Arc<IdentityHandler>,
) -> Arc<entity_store::NotifyingLocationIndex> {
    let li = Arc::new(entity_store::NotifyingLocationIndex::new(
        h.location_index.clone(),
        Arc::new(|_| {}),
    ));
    li.register_post_merge_hook(handler.clone());
    li
}

/// ⛔ **Phase 2a on ARRIVAL: a synced statement that does not verify is
/// unbound** (landed §6.3, *"applies to attestations arriving via cross-peer
/// sync"*; DRAFT 17 item 59 confines it to this road). A merge binding an
/// agent cert nobody signed and one its controller signed → the first is
/// unbound, the second stays. Before the arrival pass a merge judged nothing:
/// both stayed.
#[tokio::test]
async fn an_arrival_that_does_not_verify_is_unbound_and_one_that_does_stays() {
    let (mut h, _, _, _) = d15_fixture();
    let handler = Arc::new(h.handler());
    let agent_cert = |h: &mut Harness, attested: Hash| {
        let mut props = vec![
            (text("function"), text("agent")),
            (text("kind"), text(KIND_IDENTITY_CERT)),
            (text("mode"), text("public")),
        ];
        props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
        let ctrl = h.peer("ctrl");
        h.bind_attestation(AttestationData {
            attesting: ctrl,
            attested,
            properties: props,
            supersedes: None,
            not_before: None,
            expires_at: None,
        })
    };
    let (a, z) = (h.peer("agent"), h.peer("z"));
    let unsigned = agent_cert(&mut h, a);
    let signed = agent_cert(&mut h, z);
    h.sign_with(&signed, &["ctrl"]);
    let (pu, ps) = (
        h.qualify(&path_public_cert(&unsigned)),
        h.qualify(&path_public_cert(&signed)),
    );
    arrival_dispatcher(&h, &handler)
        .merge_committed_async(&[(pu.clone(), unsigned), (ps.clone(), signed)])
        .await;
    assert_eq!(
        h.location_index.get(&pu),
        None,
        "unverified on arrival: unbound"
    );
    assert_eq!(
        h.location_index.get(&ps),
        Some(signed),
        "control: a verifying arrival stays bound"
    );
}

/// ⛔ **Two statements reading ONE contacts entry: the merge's order decides
/// no verdict** (repair set §7.2, R-3's second row; go R-G-05h-1, go's
/// `identity_d17_two_peer_two_statements_reading_one_entry_in_both_orders`).
/// The entry for k1 is Q′'s publish (k1 signed it). One merge carries R, Q's
/// recovery of its cert for hk onto k1, signed by Q's set and by k1 — which,
/// accepted, moves the entry for k1 to Q's publish (item 54) — and X, Q′'s
/// recovery naming `old_handle = k1`. Judged once in bind order, X passed
/// against Q′'s entry when it bound first and nothing judged it again after R
/// moved the entry; R first, X was refused. → R bound, the entry Q's publish,
/// and X refused and unbound, in BOTH orders.
#[tokio::test]
async fn two_statements_reading_one_entry_have_one_verdict_in_both_bind_orders() {
    let run = |r_first: bool| async move {
        let mut h = Harness::new();
        for (n, seed) in [("a", 80), ("hk", 81), ("b", 82), ("k1", 83), ("to", 84)] {
            h.add_peer(n, seed);
        }
        let q = h.add_quorum(&["a"], 1);
        let q2 = h.add_quorum(&["b"], 1);
        let (hk, k1, to) = (h.peer("hk"), h.peer("k1"), h.peer("to"));
        let cert = h.controller_cert(q, hk);
        h.sign_with(&cert, &["a"]);
        let pub_q = h.add_quorum_publish_cache(q, &["a"], 1, hk, &["a", "hk"]);
        let cert2 = h.controller_cert(q2, k1);
        h.sign_with(&cert2, &["b"]);
        let pub_q2 = h.add_quorum_publish_cache(q2, &["b"], 1, k1, &["b", "k1"]);
        assert_eq!(h.cached(&k1), Some(pub_q2), "fixture: k1's entry is Q′'s");
        let (r, _) = h.add_rotation_recovery(q, k1, cert, hk, &["a", "k1"]);
        let (x, _) = h.add_rotation_recovery(q2, to, cert2, k1, &["b"]);
        let at = |hash: &Hash| h.qualify(&path_public_cert(hash));
        let (rw, xw) = ((at(&r), r), (at(&x), x));
        let merge = if r_first {
            vec![rw.clone(), xw.clone()]
        } else {
            vec![xw.clone(), rw.clone()]
        };
        let handler = Arc::new(h.handler());
        arrival_dispatcher(&h, &handler)
            .merge_committed_async(&merge)
            .await;
        (
            h.location_index.get(&rw.0) == Some(r),
            h.cached(&k1) == Some(pub_q),
            h.location_index.get(&xw.0) == Some(x),
        )
    };
    assert_eq!(
        run(true).await,
        (true, true, false),
        "R first: (R bound, the entry for k1 Q's publish, X bound)"
    );
    assert_eq!(
        run(false).await,
        (true, true, false),
        "X first — the same verdicts: X is judged again once R moves the entry it read"
    );
}

/// ⛔ **Item 54 on arrival: a publish seeds when it ARRIVES, and the pass
/// seeds before it judges** (DRAFT 17: *"evaluated when the publish
/// arrives"*). One merge carrying Q's recovery of the handle, Q′'s recovery
/// of it, Q′'s publish naming it, and Q's publish the handle signed — the
/// recoveries listed FIRST, as a merge binds `system/identity/…` before
/// `system/quorum/…`. → the entry is Q's publish; Q's recovery passes §9.4
/// against it and stays; Q′'s is refused and unbound. Judged in bind order,
/// both recoveries would have met no entry and both been unbound.
#[tokio::test]
async fn item54_on_arrival_a_publish_seeds_before_a_recovery_in_the_same_merge_is_judged() {
    let (mut h, q, q2, cert, handle) = item46_fixture();
    let handler = Arc::new(h.handler());
    let new_key = h.peer("ctrl_new");
    let (by_q, _) = h.add_rotation_recovery(q, new_key, cert, handle, &["k1", "k2"]);
    let (by_q2, _) = h.add_rotation_recovery(q2, new_key, cert, handle, &["k1", "k2"]);
    let foreign = h.add_publish(q2, &["k1", "k2"], 2, handle, None, &["k1", "k2"]);
    let own = h.add_publish(
        q,
        &["k1", "k2", "k3"],
        2,
        handle,
        None,
        &["k1", "k2", "ctrl_old"],
    );
    let at = |hash: &Hash| h.qualify(&path_public_cert(hash));
    let ev = |quorum: &Hash, hash: &Hash| h.qualify(&path_quorum_event(quorum, hash));
    let merge = vec![
        (at(&by_q), by_q),
        (at(&by_q2), by_q2),
        (ev(&q2, &foreign), foreign),
        (ev(&q, &own), own),
    ];
    assert_eq!(
        h.cached(&handle),
        None,
        "fixture: no entry before the merge"
    );
    arrival_dispatcher(&h, &handler)
        .merge_committed_async(&merge)
        .await;
    assert_eq!(
        h.cached(&handle),
        Some(own),
        "the publish the handle signed seeded on arrival; Q′'s did not"
    );
    assert_eq!(
        h.location_index.get(&at(&by_q)),
        Some(by_q),
        "Q's recovery passed §9.4 against the entry seeded in the same pass"
    );
    assert_eq!(
        h.location_index.get(&at(&by_q2)),
        None,
        "Q′'s recovery is refused on arrival, and unbound"
    );
}

/// ⛔ **Items 55 and 58 on arrival: a synced retirement answers to this
/// reader's own anchor.** An agent trusting Q; one merge carrying Q′'s
/// retirement of Q's controller cert → refused, unbound, the cap live; then
/// a merge carrying Q's → applied, the cap revoked.
#[tokio::test]
async fn item55_on_arrival_a_retirement_by_another_quorum_is_unbound_and_revokes_no_cap() {
    let (mut h, q, q2, cert) = d15_fixture();
    let ctrl = h.peer("ctrl");
    let handler = Arc::new(h.handler());
    assert_eq!(configure_grantees(&h, &handler, q).await, vec![ctrl]);
    let li = arrival_dispatcher(&h, &handler);

    let foreign = h.bind_signed(
        lifecycle_event(KIND_IDENTITY_RETIREMENT, q2, ctrl, cert, None, 0),
        &["z"],
    );
    let pf = h.qualify(&path_public_cert(&foreign));
    li.merge_committed_async(&[(pf.clone(), foreign)]).await;
    assert_eq!(h.location_index.get(&pf), None, "Q′'s retirement: unbound");
    assert!(h.cap_live_for(ctrl), "and the cap is untouched");

    let own = h.bind_signed(
        lifecycle_event(KIND_IDENTITY_RETIREMENT, q, ctrl, cert, None, 0),
        &["k1", "k2"],
    );
    let po = h.qualify(&path_public_cert(&own));
    li.merge_committed_async(&[(po.clone(), own)]).await;
    assert_eq!(
        h.location_index.get(&po),
        Some(own),
        "control: applied, bound"
    );
    assert!(!h.cap_live_for(ctrl), "control: the cap is revoked");
}

// ===========================================================================
// IDENTITY §9.2 as ruled — repair set §7.1 (`crate::confinement`)
// ===========================================================================

impl Harness {
    /// A public agent cert `by` signed, bound and then merged: was it kept?
    async fn agent_cert_by_is_kept(&mut self, by: &str, to: &str) -> (bool, String) {
        let cert = self.add_identity_cert(by, to, "agent", "public", &[by], None);
        let path = self.qualify(&path_public_cert(&cert));
        let handler = Arc::new(self.handler());
        arrival_dispatcher(self, &handler)
            .merge_committed_async(&[(path.clone(), cert)])
            .await;
        (self.location_index.get(&path) == Some(cert), path)
    }

    /// A lifecycle event signed by `sign_with`, bound at `tier`, then merged:
    /// was it kept?
    async fn lifecycle_is_kept(
        &mut self,
        att: AttestationData,
        internal: bool,
        sign_with: &[&str],
    ) -> bool {
        let e = att.to_entity().unwrap();
        let hash = e.content_hash;
        self.content_store.put(e).unwrap();
        let bare = if internal {
            path_internal_cert(&hash)
        } else {
            path_public_cert(&hash)
        };
        let path = self.qualify(&bare);
        self.location_index.set(&path, hash);
        self.attestation_index.insert(hash, att);
        self.sign_with(&hash, sign_with);
        let handler = Arc::new(self.handler());
        arrival_dispatcher(self, &handler)
            .merge_committed_async(&[(path.clone(), hash)])
            .await;
        self.location_index.get(&path) == Some(hash)
    }
}

/// ⛔ **§9.2 confines the controllers that are NOT the handle** (repair set
/// §7.1; go R-G-05h-2, go's `identity_d17_two_peer_9_2_confines_the_
/// controllers_that_are_not_the_handle`). At the identity's agent:
///
/// - **three-key** (the controller c IS the handle): c's public agent cert and
///   a dual-signed handoff of c are kept — §9.2 built literally refused both;
/// - **a foreign quorum's internal cert for c confines nothing** (the ruling's
///   *whose certs count*: only those verifying to this reader's anchor);
/// - **four-key** (c4 internal, i its identifier): a public agent cert signed
///   by c4 is refused — on the arrival road (unbound) AND on the invoked road
///   (`400 attestation_not_verified`); control, one signed by i is kept; and
///   after Q4 retires c4's cert, c4's is refused still (an ended controller
///   stays in the set).
#[tokio::test]
async fn s9_2_confines_the_controllers_that_are_not_the_handle() {
    // Three-key.
    let mut h = Harness::new();
    for (n, seed) in [
        ("a", 90),
        ("c", 91),
        ("k1", 92),
        ("a2", 93),
        ("x1", 94),
        ("x2", 95),
    ] {
        h.add_peer(n, seed);
    }
    let q = h.add_quorum(&["a"], 1);
    h.identity_hashes.insert("q".into(), q);
    let cert = h.add_identity_cert("q", "c", "controller", "public", &["a"], None);
    h.trust_quorum(q);
    let q2 = h.add_quorum(&["a2"], 1);
    h.identity_hashes.insert("q2".into(), q2);
    h.add_identity_cert("q2", "c", "controller", "internal", &["a2"], None);
    assert!(
        h.agent_cert_by_is_kept("c", "x1").await.0,
        "three-key: the handle's public agent cert is kept, a foreign quorum's internal cert for it notwithstanding"
    );
    let (c, k1) = (h.peer("c"), h.peer("k1"));
    let ho = lifecycle_event(KIND_IDENTITY_ROTATION_HANDOFF, c, k1, cert, None, 0);
    assert!(
        h.lifecycle_is_kept(ho, false, &["c", "k1"]).await,
        "three-key: a dual-signed handoff of the handle is kept"
    );

    // Four-key.
    let mut h = Harness::new();
    for (n, seed) in [
        ("a4", 100),
        ("c4", 101),
        ("i", 102),
        ("x1", 103),
        ("x2", 104),
        ("x3", 105),
    ] {
        h.add_peer(n, seed);
    }
    let q4 = h.add_quorum(&["a4"], 1);
    h.identity_hashes.insert("q4".into(), q4);
    let ctl = h.add_identity_cert("q4", "c4", "controller", "internal", &["a4"], None);
    h.add_identity_cert("c4", "i", "identifier", "internal", &["c4"], None);
    h.trust_quorum(q4);
    let (kept, path) = h.agent_cert_by_is_kept("c4", "x1").await;
    assert!(
        !kept,
        "four-key: a public agent cert signed by the internal controller is unbound on arrival"
    );
    let cert = h.add_identity_cert("c4", "x1", "agent", "public", &["c4"], None);
    assert_eq!(path, h.qualify(&path_public_cert(&cert)));
    let handler = h.handler();
    assert_eq!(
        process(&h, &handler, cert).await,
        (400, Some("attestation_not_verified".to_string())),
        "four-key, invoked road: the same refusal, and the pair"
    );
    assert!(
        h.agent_cert_by_is_kept("i", "x2").await.0,
        "four-key control: one signed by the identifier is kept, so the refusal above is §9.2's"
    );
    let ret = lifecycle_event(KIND_IDENTITY_RETIREMENT, q4, h.peer("c4"), ctl, None, 0);
    assert!(
        h.lifecycle_is_kept(ret, true, &["a4"]).await,
        "fixture: Q4 retires c4's cert"
    );
    assert!(
        !h.agent_cert_by_is_kept("c4", "x3").await.0,
        "four-key: a RETIRED internal controller stays confined"
    );
}

/// X-12 at `identity:configure` (`POST-0.8.3.31-A` DRAFT 2 §1.3 item 7, §5.5a
/// surface 4): `controller_grants` are what THIS peer signs, read locally; the
/// configurer's presented capability is read in ITS GRANTER'S frame. A
/// foreign-granted `*` is `/{X}/*` and covers `data/*` here for nobody — the
/// local-both reading this site shipped admitted it. The foreign `/*/*` arm is
/// the control that shows the refusal is the frame.
#[tokio::test]
async fn x12_configure_reads_the_presented_capability_in_its_granters_frame() {
    let run = |presented_resources: &'static str| async move {
        let mut h = Harness::new();
        h.add_peer("k1", 10);
        h.add_peer("k2", 11);
        h.add_peer("k3", 12);
        h.add_peer("ctrl", 20);
        let q_hash = h.add_quorum(&["k1", "k2", "k3"], 2);
        h.identity_hashes.insert("quorum".into(), q_hash);
        h.keypairs
            .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
        h.add_identity_cert(
            "quorum",
            "ctrl",
            "controller",
            "public",
            &["k1", "k2"],
            None,
        );
        let handler = h.handler();
        let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
        let data_grant = Value::Map(vec![
            (
                text("handlers"),
                Value::Map(vec![(
                    text("include"),
                    Value::Array(vec![text("system/tree")]),
                )]),
            ),
            (
                text("operations"),
                Value::Map(vec![(text("include"), Value::Array(vec![text("get")]))]),
            ),
            (
                text("resources"),
                Value::Map(vec![(text("include"), Value::Array(vec![text("data/*")]))]),
            ),
        ]);
        let params = to_ecf(&Value::Map(vec![
            (text("bindings"), Value::Array(vec![])),
            (text("controller_grants"), Value::Array(vec![data_grant])),
            (
                text("trusts_quorum"),
                Value::Bytes(q_hash.to_bytes().to_vec()),
            ),
        ]));
        let mut ctx = build_ctx(&handler, "configure", Some(&pc_path), params);
        let x = Keypair::from_seed([0x5B; 32]);
        let x_entity = x.peer_entity().unwrap();
        let presented = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["*".into()]),
                resources: entity_capability::PathScope::new(vec![presented_resources.into()]),
                operations: entity_capability::IdScope::new(vec!["*".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: entity_capability::Granter::Single(x_entity.content_hash),
            grantee: h.local_identity_hash,
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        ctx.included.insert(x_entity.content_hash, x_entity);
        arm_principal(&h, &mut ctx, &presented);
        let result = handler.handle(&ctx).await.expect("handle ok");
        let data: Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let code = data
            .as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("code")))
            .and_then(|(_, v)| v.as_text().map(str::to_string));
        (result.status, code)
    };

    assert_eq!(
        run("*").await,
        (403, Some("scope_exceeds_authority".to_string())),
        "a foreign `*` is the granter's namespace"
    );
    let (status, code) = run("/*/*").await;
    assert_eq!(
        status, 200,
        "control: a foreign `/*/*` covers it ({code:?})"
    );
}

/// ⛔ **The put keeper, ruled *keep*** (arch `ROUTING-2026-11-06-a` §3,
/// A-R38-3; go's `identity_d17_a_put_keeps_its_carried_entitled_signatures`).
/// A K-of-N controller cert by Q{a, b} K=2, written by a real `tree:put`
/// carrying a's and b's signatures in `included` → the keeper keeps them
/// before the bind, and the arrival pass leaves the cert bound. This tree
/// kept nothing on a `put` ("carrying persists nothing"), so the arrival pass
/// found the cert unsigned and unbound it. **Control:** the same put
/// carrying nothing is unbound — the cert is not signed any other way.
#[tokio::test]
async fn a_put_of_a_k_of_n_cert_keeps_its_carried_entitled_signatures() {
    async fn run(carry: bool) -> bool {
        let mut h = Harness::new();
        h.add_peer("a", 80);
        h.add_peer("b", 81);
        h.add_peer("hk", 82);
        let q = h.add_quorum(&["a", "b"], 2);
        let mut props = vec![
            (text("function"), text("controller")),
            (text("kind"), text(KIND_IDENTITY_CERT)),
            (text("mode"), text("public")),
        ];
        props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
        let cert_e = AttestationData {
            attesting: q,
            attested: h.peer("hk"),
            properties: props,
            supersedes: None,
            not_before: None,
            expires_at: None,
        }
        .to_entity()
        .unwrap();
        let cert = cert_e.content_hash;
        let carried = if carry {
            carried_signatures(&h, &cert, &["a", "b"])
        } else {
            HashMap::new()
        };

        let li = sync_dispatcher(&h);
        li.register_post_merge_hook(Arc::new(h.handler()));
        let tree =
            entity_tree::TreeHandler::new(h.content_store.clone(), li, h.local_peer_id.clone());
        let path = h.qualify(&path_public_cert(&cert));
        let data: Value = ciborium::from_reader(cert_e.data.as_slice()).unwrap();
        let params = Entity::new(
            "system/tree/put-request",
            to_ecf(&Value::Map(vec![(
                text("entity"),
                Value::Map(vec![
                    (text("content_hash"), Value::Bytes(cert.to_bytes().to_vec())),
                    (text("data"), data),
                    (text("type"), text(&cert_e.entity_type)),
                ]),
            )])),
        )
        .unwrap();
        let execute = Entity::new(
            "system/protocol/execute",
            to_ecf(&Value::Map(vec![(text("operation"), text("put"))])),
        )
        .unwrap();
        let ctx = entity_handler::HandlerContext::builder(execute, params)
            .pattern(h.qualify("system/tree"))
            .operation("put")
            .resource_target(entity_capability::ResourceTarget {
                targets: vec![path.clone()],
                exclude: vec![],
            })
            .included(carried)
            // The peer's own write (§6.8 row 3): this row is about the keeper,
            // not the caller's authority.
            .peer_root(true)
            .build();
        let res = entity_handler::Handler::handle(&tree, &ctx).await.unwrap();
        assert_eq!(res.status, 200, "the put itself binds");
        h.location_index.get(&path) == Some(cert)
    }
    assert!(
        run(true).await,
        "carried entitled signatures are kept: bound"
    );
    assert!(
        !run(false).await,
        "control: nothing carried, nothing signs it: unbound"
    );
}

// ===========================================================================
// IDENTITY repair set §7.10, §7.11 — cut F (F-1, F-2's recovery half, F-3),
// and a local create runs phase 2 (go `-09-k` §4, G-R09k-2)
// ===========================================================================

/// Q's public controller cert for `name`, with `expires_at`, signed K-of-N.
fn f_controller_cert(h: &mut Harness, q: Hash, name: &str, expires_at: Option<u64>) -> Hash {
    let mut properties = vec![
        (text("function"), text("controller")),
        (text("kind"), text(KIND_IDENTITY_CERT)),
        (text("mode"), text("public")),
    ];
    properties.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
    let att = AttestationData {
        attesting: q,
        attested: h.peer(name),
        properties,
        supersedes: None,
        not_before: None,
        expires_at,
    };
    h.bind_signed(att, &["k1", "k2"])
}

fn f_now() -> u64 {
    entity_capability::validity::wall_clock_ms()
}

/// §5.5 at `at`, with the recommended skew declared — the pinned clock.
fn f_valid_at(t: &entity_capability::CapabilityToken, at: u64) -> bool {
    let s = entity_capability::validity::RECOMMENDED_SKEW_MS;
    entity_capability::validity::capability_validity(
        t.created_at,
        t.not_before,
        t.expires_at,
        &entity_capability::validity::Clocks::at(at, 0, s),
    )
    .is_valid()
}

/// ⛔ **§7.10 — what a check set must drive, at `configure`.** A controller
/// cert with `expires_at` T, configured as the peer's own act → the cap is
/// admitted before T and refused after T (+ skew, pinned clock). It carried
/// the record's `expires_at` alone — none — so it stood past the cert
/// (go's `identity_r80_a_controller_cap_ends_no_later_than_its_cert` FAILed
/// here at `1f9b722`). A cert with no `expires_at` imposes none (`ctrl`).
#[tokio::test]
async fn r710_a_controller_cap_ends_no_later_than_its_cert() {
    let (mut h, q, _, _) = d15_fixture();
    let t = f_now() + 60_000;
    let _ = f_controller_cert(&mut h, q, "ctrl_new", Some(t));
    let handler = h.handler();
    let mut grantees = configure_grantees(&h, &handler, q).await;
    grantees.sort();
    let mut want = vec![h.peer("ctrl"), h.peer("ctrl_new")];
    want.sort();
    assert_eq!(grantees, want, "fixture: both controllers are minted");
    let k = cap_token_for(&h, h.peer("ctrl_new")).await;
    assert_eq!(
        k.expires_at,
        Some(t),
        "the cap ends at its cert's expires_at"
    );
    assert!(f_valid_at(&k, t - 1), "admitted before T");
    let s = entity_capability::validity::RECOMMENDED_SKEW_MS;
    assert!(
        !f_valid_at(&k, t + s),
        "refused after T, past the declared skew"
    );
    assert_eq!(
        cap_token_for(&h, h.peer("ctrl")).await.expires_at,
        None,
        "a cert with no expires_at imposes none"
    );
}

/// ⛔ **§7.10 on the ARRIVAL road** — the same bound when the cert arrives
/// after `configure` (§6.3's `maybe_issue_local_controller_cap`).
#[tokio::test]
async fn r710_an_arriving_controller_cert_bounds_its_cap_too() {
    let (mut h, q, _, _) = d15_fixture();
    let handler = h.handler();
    let _ = configure_grantees(&h, &handler, q).await;
    let t = f_now() + 60_000;
    let cert = f_controller_cert(&mut h, q, "ctrl_new", Some(t));
    assert_eq!(process(&h, &handler, cert).await, (STATUS_OK, None));
    assert_eq!(
        cap_token_for(&h, h.peer("ctrl_new")).await.expires_at,
        Some(t)
    );
}

/// ⛔ **§7.10 amended — the bound is the holder's ROAD** (repair set §7.12,
/// cut G G-3): each road of a key bounds it by its EARLIEST `expires_at` (a
/// handoff's road includes the cert it rotated); several roads of one key take
/// the latest of those; a road with none imposes none; and the record still
/// bounds it. Under the per-statement bound a handoff with no `expires_at` of
/// a cert ending at 10 minted a cap with no end.
#[test]
fn r710_the_bound_is_the_road_the_latest_road_wins_and_none_imposes_none() {
    use crate::holders::{Holder, Roads};
    let c = Hash::compute("test", b"c");
    let other = Hash::compute("test", b"other");
    let st = |seed: &[u8], attested: Hash, exp: Option<u64>| {
        (
            Hash::compute("test", seed),
            AttestationData {
                attesting: other,
                attested,
                properties: vec![],
                supersedes: None,
                not_before: None,
                expires_at: exp,
            },
        )
    };
    let holder = |road: Vec<(Hash, AttestationData)>| Holder {
        head: road[0].clone(),
        road,
    };
    let roads = |heads: Vec<Holder>| Roads {
        heads,
        counted: vec![],
    };
    // A handoff with no end, of a cert ending at 10: the road ends at 10.
    let handed = roads(vec![holder(vec![
        st(b"h", c, None),
        st(b"c", other, Some(10)),
    ])]);
    assert_eq!(
        handed.cap_expiry(&c, None),
        Some(10),
        "the rotated cert bounds it"
    );
    assert_eq!(
        handed.cap_expiry(&c, Some(7)),
        Some(7),
        "the record bounds it"
    );
    let two = roads(vec![
        holder(vec![st(b"a", c, Some(10))]),
        holder(vec![st(b"b", c, Some(30)), st(b"r", other, Some(20))]),
        holder(vec![st(b"o", other, Some(5))]),
    ]);
    assert_eq!(
        two.cap_expiry(&c, None),
        Some(20),
        "the latest road, of c's only"
    );
    let open = roads(vec![
        holder(vec![st(b"a", c, Some(10))]),
        holder(vec![st(b"n", c, None)]),
    ]);
    assert_eq!(
        open.cap_expiry(&c, None),
        None,
        "a road with none imposes none"
    );
    assert_eq!(open.cap_expiry(&c, Some(7)), Some(7));
}

/// ⛔ **§7.10's control, on the LOCAL road — and G-R09k-2 measured.** The
/// cert is renewed before T by a local `supersede_attestation` (T2 > T) → a
/// NEW cap whose `expires_at` is T2, admitted after T. A local create ran
/// phase 1 only and the arrival pass runs on a merge alone, so the renewal
/// minted nothing and the controller was locked out at T (go `-09-k` §4: go's
/// own `d23ea2d`; read at our source, and live here).
#[tokio::test]
async fn r710_a_renewal_created_here_mints_the_new_cap() {
    let (mut h, q, _, _) = d15_fixture();
    let t = f_now() + 60_000;
    let t2 = t + 60_000;
    let cert = f_controller_cert(&mut h, q, "ctrl_new", Some(t));
    let handler = h.handler();
    let _ = configure_grantees(&h, &handler, q).await;
    let k = cap_token_for(&h, h.peer("ctrl_new")).await;
    assert_eq!(k.expires_at, Some(t), "fixture: K ends at T");

    let predecessor = h.attestation_index.get(&cert).unwrap();
    let params = to_ecf(&Value::Map(vec![
        (
            text("attested"),
            Value::Bytes(predecessor.attested.to_bytes().to_vec()),
        ),
        (
            text("attesting"),
            Value::Bytes(predecessor.attesting.to_bytes().to_vec()),
        ),
        (text("expires_at"), entity_ecf::integer(t2 as i64)),
        (text("supersedes"), Value::Bytes(cert.to_bytes().to_vec())),
    ]));
    let successor = AttestationData {
        supersedes: Some(cert),
        expires_at: Some(t2),
        ..predecessor.clone()
    };
    let mut ctx = build_ctx_as_caller(&h, &handler, "supersede_attestation", None, params);
    ctx.included
        .extend(h.carried(&successor.to_entity().unwrap().content_hash, &["k1", "k2"]));
    let r = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(status_code(&r), (STATUS_OK, String::new()), "the renewal");

    let k2 = cap_token_for(&h, h.peer("ctrl_new")).await;
    assert_ne!(
        r79_hash(&k2),
        r79_hash(&k),
        "a new cap is minted on the local road"
    );
    assert_eq!(k2.expires_at, Some(t2), "bounded by the renewal");
    let s = entity_capability::validity::RECOMMENDED_SKEW_MS;
    assert!(f_valid_at(&k2, t + s), "admitted after T");
    assert!(h.cap_live_for(h.peer("ctrl_new")));
}

/// ⛔ **§7.11 — a recovery of the anchor's controller ends the old key's caps
/// and mints for the new key.** Q's recovery of C's cert onto C′ → K_C is
/// MARKED (rule 2, through the index) and C′ is minted a cap (rule 1). It
/// moved the handle cache only, so K_C stayed presentable (go's
/// `identity_r80_a_recovery_ends_the_superseded_keys_cap`: K_C still 200 at
/// `1f9b722`) and C′ got nothing until a `configure`. **Control:** a recovery
/// by Q′, another identity's quorum, ends nothing here and mints nothing.
#[tokio::test]
async fn r711_a_recovery_ends_the_superseded_keys_cap_and_mints_the_new_keys() {
    let (mut h, q, q2, cert) = d15_fixture();
    let (ctrl, ctrl_new) = (h.peer("ctrl"), h.peer("ctrl_new"));
    let handler = h.handler();
    assert_eq!(configure_grantees(&h, &handler, q).await, vec![ctrl]);
    let k_c = r79_slot(&h, ctrl).await;

    let foreign = h.bind_signed(
        lifecycle_event(
            KIND_IDENTITY_ROTATION_RECOVERY,
            q2,
            ctrl_new,
            cert,
            Some(ctrl),
            0,
        ),
        &["z"],
    );
    let _ = process(&h, &handler, foreign).await;
    assert!(
        !r79_marked(&h, k_c),
        "control: Q′'s recovery ends no cap here"
    );
    assert!(!h.cap_live_for(ctrl_new), "control: and mints none");

    let rec = h.bind_signed(
        lifecycle_event(
            KIND_IDENTITY_ROTATION_RECOVERY,
            q,
            ctrl_new,
            cert,
            Some(ctrl),
            0,
        ),
        &["k1", "k2"],
    );
    assert_eq!(
        process(&h, &handler, rec).await,
        (STATUS_OK, None),
        "Q's recovery"
    );
    assert!(
        r79_marked(&h, k_c),
        "§7.11 rule 2: the superseded key's cap is marked"
    );
    assert!(!h.cap_live_for(ctrl));
    assert!(
        h.cap_live_for(ctrl_new),
        "§7.11 rule 1: the recovered key is minted the cap the recovery restores"
    );
}

// ===========================================================================
// IDENTITY repair set §7.12 — cut G: a handoff moves the function (G-1…G-3),
// and §7.11 rule 2 amended (an ending reaches every holder it ends)
// ===========================================================================

/// The handoff H of `target` from `from` to `to`, dual-signed, bound public.
fn g_handoff(h: &mut Harness, from: &str, to: &str, target: Hash) -> Hash {
    let (f, t) = (h.peer(from), h.peer(to));
    h.bind_signed(
        lifecycle_event(KIND_IDENTITY_ROTATION_HANDOFF, f, t, target, None, 0),
        &[from, to],
    )
}

/// The holders of `controller` under `q`, by key.
fn g_holder_keys(h: &Harness, handler: &IdentityHandler, q: Hash) -> Vec<Hash> {
    let none = HashMap::new();
    let actx = handler.ctx(h, &none);
    let mut keys: Vec<Hash> = crate::holders::controller_holders(&q, &actx)
        .heads
        .iter()
        .map(|x| x.head.1.attested)
        .collect();
    keys.sort();
    keys
}

/// ⛔ **§7.12 line 1 — a handoff ARRIVING BY SYNC moves the controller cap.**
/// The anchor's controller cert C for `ctrl`, then H (ctrl → ctrl_new, target
/// C) merged → ctrl_new's cap is admitted and K_C is marked. Every reader
/// looked up `attesting == Q` and a handoff's `attesting` is the old key, so
/// the merge minted nothing and K_C stood (go's
/// `identity_r81_a_handoff_arriving_by_sync_moves_the_controller_cap`: K_C
/// 200 at `a911d1b`).
#[tokio::test]
async fn r712_a_handoff_arriving_by_sync_moves_the_controller_cap() {
    let (mut h, q, _, cert) = d15_fixture();
    let (ctrl, ctrl_new) = (h.peer("ctrl"), h.peer("ctrl_new"));
    let handler = Arc::new(h.handler());
    assert_eq!(configure_grantees(&h, &handler, q).await, vec![ctrl]);
    let k_c = r79_slot(&h, ctrl).await;
    let li = arrival_dispatcher(&h, &handler);

    let ho = g_handoff(&mut h, "ctrl", "ctrl_new", cert);
    let p = h.qualify(&path_public_cert(&ho));
    li.merge_committed_async(&[(p.clone(), ho)]).await;
    assert_eq!(h.location_index.get(&p), Some(ho), "fixture: H is kept");
    assert!(h.cap_live_for(ctrl_new), "the new key is minted the cap");
    assert!(r79_marked(&h, k_c), "the old key's cap is marked");
    assert!(!h.cap_live_for(ctrl));
}

/// ⛔ **§7.12 line 2 — the same H CREATED LOCALLY** (§7.13 item 1): the same
/// result, through `create_attestation` with H's two signatures carried.
#[tokio::test]
async fn r712_a_handoff_created_locally_moves_the_controller_cap() {
    let (h, q, _, cert) = d15_fixture();
    let (ctrl, ctrl_new) = (h.peer("ctrl"), h.peer("ctrl_new"));
    let handler = h.handler();
    assert_eq!(configure_grantees(&h, &handler, q).await, vec![ctrl]);
    let k_c = r79_slot(&h, ctrl).await;

    let ho = lifecycle_event(
        KIND_IDENTITY_ROTATION_HANDOFF,
        ctrl,
        ctrl_new,
        cert,
        None,
        0,
    );
    let params = to_ecf(&Value::Map(vec![
        (text("attested"), Value::Bytes(ctrl_new.to_bytes().to_vec())),
        (text("attesting"), Value::Bytes(ctrl.to_bytes().to_vec())),
        (
            text("properties"),
            Value::Map(vec![
                (text("kind"), text(KIND_IDENTITY_ROTATION_HANDOFF)),
                (text("target_cert"), Value::Bytes(cert.to_bytes().to_vec())),
            ]),
        ),
    ]));
    let mut ctx = build_ctx_as_caller(&h, &handler, "create_attestation", None, params);
    ctx.included
        .extend(h.carried(&ho.to_entity().unwrap().content_hash, &["ctrl", "ctrl_new"]));
    let r = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        status_code(&r),
        (STATUS_OK, String::new()),
        "H, created here"
    );
    assert!(h.cap_live_for(ctrl_new), "the new key is minted the cap");
    assert!(r79_marked(&h, k_c), "the old key's cap is marked");
}

/// ⛔ **§7.12 line 3 — `configure` after H mints for the new key ONLY.**
/// Phase 2 looked up `attesting == trusts_quorum`, so it minted for ctrl and
/// never for ctrl_new.
#[tokio::test]
async fn r712_configure_after_a_handoff_mints_for_the_new_key_only() {
    let (mut h, q, _, cert) = d15_fixture();
    let _ = g_handoff(&mut h, "ctrl", "ctrl_new", cert);
    let handler = h.handler();
    assert_eq!(
        configure_grantees(&h, &handler, q).await,
        vec![h.peer("ctrl_new")]
    );
}

/// ⛔ **§7.12 line 4 — the `identity-resolved` resolver after H answers the
/// new key** (`walk_cert_chain_to_current_controller`, through the
/// registered resolver itself). It kept answering ctrl, while a contact had
/// moved its entry to ctrl_new (§9.4).
#[tokio::test]
async fn r712_the_resolved_controller_after_a_handoff_is_the_new_key() {
    let (mut h, q, _, cert) = d15_fixture();
    let handler = h.handler();
    handler.register_identity_resolved_resolver();
    let resolve = |h: &Harness| {
        let f = h
            .resolver_registry
            .lookup("identity-resolved")
            .expect("resolver");
        let mut visited = std::collections::HashSet::new();
        let mut rctx = entity_quorum::ResolverContext {
            reads: h,
            location_index: &h.location_index,
            as_of: None,
            depth: 0,
            visited: &mut visited,
        };
        f(&q, &mut rctx).ok()
    };
    assert_eq!(resolve(&h), Some(h.peer("ctrl")), "fixture: before H");
    let _ = g_handoff(&mut h, "ctrl", "ctrl_new", cert);
    assert_eq!(resolve(&h), Some(h.peer("ctrl_new")), "after H");
}

/// ⛔ **§7.12 control — a handoff of a CONTACT'S controller cert, under
/// another quorum, mints nothing and marks nothing.** Q′ certified the SAME
/// key ctrl (the shared-key case §7.11's anchor condition exists for); its
/// handoff of that cert verifies and is kept, and it is on no road of ours.
#[tokio::test]
async fn r712_a_handoff_under_another_quorum_mints_and_marks_nothing() {
    let (mut h, q, q2, _) = d15_fixture();
    let (ctrl, ctrl_new) = (h.peer("ctrl"), h.peer("ctrl_new"));
    let handler = Arc::new(h.handler());
    assert_eq!(configure_grantees(&h, &handler, q).await, vec![ctrl]);
    let k_c = r79_slot(&h, ctrl).await;
    h.identity_hashes.insert("q2".into(), q2);
    let theirs = h.add_identity_cert("q2", "ctrl", "controller", "public", &["z"], None);
    let li = arrival_dispatcher(&h, &handler);
    let ho = g_handoff(&mut h, "ctrl", "ctrl_new", theirs);
    let p = h.qualify(&path_public_cert(&ho));
    li.merge_committed_async(&[(p.clone(), ho)]).await;
    assert_eq!(h.location_index.get(&p), Some(ho), "fixture: H is kept");
    assert!(!h.cap_live_for(ctrl_new), "no cap is minted");
    assert!(!r79_marked(&h, k_c), "none is marked");
    assert_eq!(g_holder_keys(&h, &handler, q), vec![ctrl]);
}

/// ⛔ **§7.12 control — a recovery of C after H ends the new key's cap**, and
/// the recovery's key is minted one (§7.11 rule 2 amended: an ending reaches
/// every key handed off from what it ends). The recovery arm marked C's own
/// key alone, so ctrl_new kept its cap past the recovery.
#[tokio::test]
async fn r712_a_recovery_after_a_handoff_ends_the_new_keys_cap() {
    let (mut h, q, _, cert) = d15_fixture();
    h.add_peer("rec", 22);
    let (ctrl, ctrl_new, rec) = (h.peer("ctrl"), h.peer("ctrl_new"), h.peer("rec"));
    let handler = h.handler();
    let _ = configure_grantees(&h, &handler, q).await;
    let ho = g_handoff(&mut h, "ctrl", "ctrl_new", cert);
    assert_eq!(process(&h, &handler, ho).await, (STATUS_OK, None), "H");
    assert!(
        h.cap_live_for(ctrl_new),
        "fixture: the handoff moved the cap"
    );
    let k_new = r79_slot(&h, ctrl_new).await;

    let r = h.bind_signed(
        lifecycle_event(KIND_IDENTITY_ROTATION_RECOVERY, q, rec, cert, Some(ctrl), 0),
        &["k1", "k2"],
    );
    assert_eq!(
        process(&h, &handler, r).await,
        (STATUS_OK, None),
        "Q's recovery of C"
    );
    assert!(r79_marked(&h, k_new), "the handed-off key's cap is marked");
    assert!(h.cap_live_for(rec), "the recovery's key is minted the cap");
    assert_eq!(g_holder_keys(&h, &handler, q), vec![rec]);
}

/// ⛔ **§7.12 control — a key holding `controller` by a SECOND live cert
/// under the anchor keeps its cap across a handoff of the first** (§7.11 rule
/// 2's exception: the cap is per key). ⚠ The second cert is public, made
/// distinct by `not_before`, as item 55's row does: an internal one would
/// confine ctrl under §9.2 and refuse H for that reason instead.
#[tokio::test]
async fn r712_a_key_holding_by_a_second_cert_keeps_its_cap_across_a_handoff() {
    let (mut h, q, _, cert) = d15_fixture();
    let (ctrl, ctrl_new) = (h.peer("ctrl"), h.peer("ctrl_new"));
    let mut second = h.attestation_index.get(&cert).unwrap();
    second.not_before = Some(1);
    let second = h.bind_attestation(second);
    h.sign_with(&second, &["k1", "k2"]);
    let handler = h.handler();
    assert_eq!(configure_grantees(&h, &handler, q).await, vec![ctrl]);
    let k_c = r79_slot(&h, ctrl).await;
    let ho = g_handoff(&mut h, "ctrl", "ctrl_new", cert);
    assert_eq!(process(&h, &handler, ho).await, (STATUS_OK, None), "H");
    assert!(h.cap_live_for(ctrl_new), "fixture: the new key is minted");
    assert!(!r79_marked(&h, k_c), "ctrl still holds by its second cert");
    let mut want = vec![ctrl, ctrl_new];
    want.sort();
    assert_eq!(g_holder_keys(&h, &handler, q), want);
}

/// ⛔ **§7.10 amended on a handoff's road** (G-3): C ends at T, H names no
/// end → the new key's cap ends no later than T. Bounded by the head alone,
/// it had no end at all.
#[tokio::test]
async fn r712_a_handoffs_cap_ends_no_later_than_the_cert_it_rotated() {
    let (mut h, q, _, _) = d15_fixture();
    h.add_peer("k_old", 23);
    let t = f_now() + 60_000;
    let c = f_controller_cert(&mut h, q, "k_old", Some(t));
    let handler = h.handler();
    let _ = configure_grantees(&h, &handler, q).await;
    let ho = g_handoff(&mut h, "k_old", "ctrl_new", c);
    assert_eq!(process(&h, &handler, ho).await, (STATUS_OK, None), "H");
    assert_eq!(
        cap_token_for(&h, h.peer("ctrl_new")).await.expires_at,
        Some(t)
    );
}

/// ⛔ **A REVOCATION of C reaches the key handed off from it** (§7.11 rule 2
/// amended, `revoke_attestation`'s cascade): it marked `target.attested` for
/// a controller cert alone. And a RETIREMENT of C, the same — both under the
/// anchor.
#[tokio::test]
async fn r712_a_revocation_or_retirement_of_c_ends_the_handed_off_keys_cap() {
    for retire in [false, true] {
        let (mut h, q, _, cert) = d15_fixture();
        let ctrl_new = h.peer("ctrl_new");
        let handler = h.handler();
        let _ = configure_grantees(&h, &handler, q).await;
        let ho = g_handoff(&mut h, "ctrl", "ctrl_new", cert);
        assert_eq!(process(&h, &handler, ho).await, (STATUS_OK, None), "H");
        let k_new = r79_slot(&h, ctrl_new).await;
        if retire {
            let r = h.bind_signed(
                lifecycle_event(KIND_IDENTITY_RETIREMENT, q, h.peer("ctrl"), cert, None, 0),
                &["k1", "k2"],
            );
            assert_eq!(
                process(&h, &handler, r).await,
                (STATUS_OK, None),
                "retirement"
            );
        } else {
            let rev = AttestationData {
                attesting: q,
                attested: cert,
                properties: vec![(text("kind"), text(entity_attestation::KIND_REVOCATION))],
                supersedes: None,
                not_before: None,
                expires_at: None,
            };
            let params = to_ecf(&Value::Map(vec![(
                text("target_hash"),
                Value::Bytes(cert.to_bytes().to_vec()),
            )]));
            let mut ctx = build_ctx_as_caller(&h, &handler, "revoke_attestation", None, params);
            ctx.included
                .extend(h.carried(&rev.to_entity().unwrap().content_hash, &["k1", "k2"]));
            let r = handler.handle(&ctx).await.expect("handle ok");
            assert_eq!(status_code(&r), (STATUS_OK, String::new()), "revocation");
        }
        assert!(
            r79_marked(&h, k_new),
            "retire={retire}: the handed-off key's cap is marked"
        );
    }
}

/// ⛔ **Nothing revives** (repair set §7.14 item 1, §7.12 rule 1 as amended;
/// inverted from cut G's pin of go `-10-d`'s first reading). A recovery of the
/// HANDOFF ends H, but an ended next step still makes C a link, so ctrl does
/// NOT hold again: the recovery's key alone does. Reviving ctrl returned the
/// function to the key that handed it off — to the thief, if that key was the
/// leak.
#[tokio::test]
async fn r714_a_recovery_of_the_handoff_revives_nothing() {
    let (mut h, q, _, cert) = d15_fixture();
    h.add_peer("rec", 22);
    let (ctrl_new, rec) = (h.peer("ctrl_new"), h.peer("rec"));
    let handler = h.handler();
    let ho = g_handoff(&mut h, "ctrl", "ctrl_new", cert);
    assert_eq!(g_holder_keys(&h, &handler, q), vec![ctrl_new], "fixture");
    let _ = h.bind_signed(
        lifecycle_event(
            KIND_IDENTITY_ROTATION_RECOVERY,
            q,
            rec,
            ho,
            Some(ctrl_new),
            0,
        ),
        &["k1", "k2"],
    );
    assert_eq!(g_holder_keys(&h, &handler, q), vec![rec]);
}

/// ⛔ **A binding whose agent cert the HANDED-OFF key signed is still bound
/// to a live controller's road** (§4.3; go `-10-c` §3's easiest one to miss):
/// `binding_controller_not_live` must not fire on a link.
#[tokio::test]
async fn r712_a_binding_under_the_handed_off_key_is_not_refused_as_not_live() {
    let (mut h, q, _, cert) = d15_fixture();
    let agent_cert = h.add_identity_cert("ctrl", "agent", "agent", "internal", &["ctrl"], None);
    let _ = g_handoff(&mut h, "ctrl", "ctrl_new", cert);
    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let binding = Value::Map(vec![
        (
            text("agent_cert"),
            Value::Bytes(agent_cert.to_bytes().to_vec()),
        ),
        (text("handle_cert"), Value::Bytes(cert.to_bytes().to_vec())),
    ]);
    let params = to_ecf(&Value::Map(vec![
        (text("bindings"), Value::Array(vec![binding])),
        (text("controller_grants"), Value::Array(vec![])),
        (text("trusts_quorum"), Value::Bytes(q.to_bytes().to_vec())),
    ]));
    let r = handler
        .handle(&own_ctx(&handler, "configure", Some(&pc_path), params))
        .await
        .expect("handle ok");
    assert_eq!(status_code(&r), (STATUS_OK, String::new()));
}

/// ⛔ **Item 58 after a handoff** (§7.12 rule 2, `identity_anchor_for`'s
/// certified check): Q certified ctrl, and ctrl handed off to ctrl_new, so Q
/// certified ctrl_new by that road. A thief holding ctrl_new's key seeds Q′'s
/// publish naming it. Q′'s recovery of H → refused; Q's → `200`. The check
/// matched `attesting == Q`, so a handed-off handle was anchored nowhere and
/// the thief's entry decided both — inverted.
#[tokio::test]
async fn r712_item58_a_handed_off_handle_is_still_one_the_readers_quorum_certified() {
    let (mut h, q, q2, cert) = d15_fixture();
    h.add_peer("rec", 22);
    let (ctrl_new, rec) = (h.peer("ctrl_new"), h.peer("rec"));
    h.trust_quorum(q);
    let handler = h.handler();
    let ho = g_handoff(&mut h, "ctrl", "ctrl_new", cert);
    let thief = h.add_publish(q2, &["z"], 1, ctrl_new, None, &["z", "ctrl_new"]);
    process(&h, &handler, thief).await;
    assert_eq!(
        h.cached(&ctrl_new),
        Some(thief),
        "fixture: the stolen key seeded Q′"
    );

    let by_q2 = h.bind_signed(
        lifecycle_event(
            KIND_IDENTITY_ROTATION_RECOVERY,
            q2,
            rec,
            ho,
            Some(ctrl_new),
            0,
        ),
        &["z"],
    );
    assert_eq!(
        process(&h, &handler, by_q2).await,
        (400, Some("attestation_not_verified".to_string())),
        "the entry does not outrank the reader's own quorum"
    );
    let by_q = h.bind_signed(
        lifecycle_event(
            KIND_IDENTITY_ROTATION_RECOVERY,
            q,
            rec,
            ho,
            Some(ctrl_new),
            0,
        ),
        &["k1", "k2"],
    );
    assert_eq!(
        process(&h, &handler, by_q).await.0,
        STATUS_OK,
        "Q's recovery applies"
    );
}

/// ⛔ **Gate: "who holds a function under Q now" is looked up in ONE place**
/// (repair set §7.12 rule 2). Every `find_attestations_by` in this crate's
/// sources is named here with the subject it asks; a new one fails this row
/// until it is. The five §7.12 readers had five `attesting == Q` lookups, and
/// none of them saw a handoff.
#[test]
fn holder_lookup_sites() {
    // Every source file under `src/`, walked — a closed list would not see a
    // new file, and a gate's blindness to a new carrier reads as a pass.
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).expect("src dir") {
            let p = e.expect("entry").path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&src, &mut files);
    assert!(files.len() > 10, "fixture: the walk found the sources");
    // (file, count, the subject it asks)
    let allowed = [
        (
            "holders.rs",
            2,
            "§7.12's roots and next steps — the holders",
        ),
        ("confinement.rs", 1, "§7.1's confined set, not the holders"),
    ];
    for path in files {
        let file = path.file_name().unwrap().to_str().unwrap();
        if file == "tests.rs" {
            continue;
        }
        let n = std::fs::read_to_string(&path)
            .unwrap()
            .matches("find_attestations_by(")
            .count();
        let want = allowed
            .iter()
            .find(|(f, _, _)| *f == file)
            .map_or(0, |(_, c, _)| *c);
        assert_eq!(
            n, want,
            "{file}: {n} `find_attestations_by(` call(s), {want} named. A holder lookup \
             goes through `crate::holders`; any other subject is named in this row"
        );
    }
}

// ===========================================================================
// IDENTITY repair set §7.14 / §7.15 — cut H (H-1, H-3, H-6)
// ===========================================================================

/// A revocation of `target` by `by`.
fn h_revocation(by: Hash, target: Hash) -> AttestationData {
    AttestationData {
        attesting: by,
        attested: target,
        properties: vec![(text("kind"), text(entity_attestation::KIND_REVOCATION))],
        supersedes: None,
        not_before: None,
        expires_at: None,
    }
}

/// ⛔ **The anchor's revocation of a handoff makes the cert it rotated the head
/// again** (§7.15 rule 2). The walk counted what was admissible and live, so
/// Q's revocation of H — refused by the verifier at step 3 — left ctrl_new
/// holding while every cert it signed failed: the anchor's own revocation
/// weaker than the key it revoked. **Control:** ctrl_new is neither H's issuer
/// nor the anchor, so its revocation of H counts toward nothing.
#[tokio::test]
async fn r715_the_anchors_revocation_of_the_handoff_makes_the_rotated_cert_the_head_again() {
    let (mut h, q, _, cert) = d15_fixture();
    h.trust_quorum(q);
    let (ctrl, ctrl_new) = (h.peer("ctrl"), h.peer("ctrl_new"));
    let handler = h.handler();
    let ho = g_handoff(&mut h, "ctrl", "ctrl_new", cert);
    let _ = h.bind_signed(h_revocation(ctrl_new, ho), &["ctrl_new"]);
    assert_eq!(
        g_holder_keys(&h, &handler, q),
        vec![ctrl_new],
        "control: the new key's revocation of H counts toward nothing"
    );
    let _ = h.bind_signed(h_revocation(q, ho), &["k1", "k2"]);
    assert_eq!(g_holder_keys(&h, &handler, q), vec![ctrl]);
}

/// ⛔ **A retirement of the handoff leaves no holder on its road** (§7.14 item
/// 1's control): H is ended, so C is still a link, and neither key holds.
#[tokio::test]
async fn r714_a_retirement_of_the_handoff_leaves_no_holder_on_its_road() {
    let (mut h, q, _, cert) = d15_fixture();
    let ctrl_new = h.peer("ctrl_new");
    let handler = h.handler();
    let ho = g_handoff(&mut h, "ctrl", "ctrl_new", cert);
    let _ = h.bind_signed(
        lifecycle_event(KIND_IDENTITY_RETIREMENT, q, ctrl_new, ho, None, 0),
        &["k1", "k2"],
    );
    assert_eq!(g_holder_keys(&h, &handler, q), Vec::<Hash>::new());
}

/// ⛔ **A revocation ARRIVING BY SYNC ends the controller cap** (§7.14 item 3,
/// §6.3's `(revocation, *)` row). The cascade ran only inside
/// `revoke_attestation`, so Q's revocation of C made at another of its agents
/// ended C and left K_C presentable (go
/// `identity_r82_a_revocation_arriving_by_sync_ends_the_controller_cap`, 200
/// at `a07efc0`). **Control first:** a revocation that does not verify (one
/// of Q's two signatures) marks nothing — a marker is never undone.
#[tokio::test]
async fn r714_a_revocation_arriving_by_sync_ends_the_controller_cap() {
    let (mut h, q, _, cert) = d15_fixture();
    let ctrl = h.peer("ctrl");
    let handler = Arc::new(h.handler());
    assert_eq!(configure_grantees(&h, &handler, q).await, vec![ctrl]);
    let k_c = r79_slot(&h, ctrl).await;
    let li = arrival_dispatcher(&h, &handler);

    let weak = h.bind_signed(
        {
            let mut r = h_revocation(q, cert);
            r.properties.push((text("n"), entity_ecf::integer(1)));
            r
        },
        &["k1"],
    );
    li.merge_committed_async(&[(h.qualify(&path_public_cert(&weak)), weak)])
        .await;
    assert!(
        h.cap_live_for(ctrl),
        "control: an unverified revocation ends nothing"
    );

    let rev = h.bind_signed(h_revocation(q, cert), &["k1", "k2"]);
    li.merge_committed_async(&[(h.qualify(&path_public_cert(&rev)), rev)])
        .await;
    assert!(r79_marked(&h, k_c), "K_C is marked");
    assert!(!h.cap_live_for(ctrl));
}

/// ⛔ **No verdict depends on which road is tried first** (§7.15 rule 1). The
/// agent cert A's signer s holds two sub-controller certs from ctrl, X and Y,
/// and the anchor revoked X. Step 5 took the first chain in `content_hash`
/// order and then checked its links, so with X sorting first A was refused
/// although Y's road is good. Driven in both orders.
#[test]
fn r715_a_cert_verifies_whichever_road_is_tried_first() {
    for x_first in [true, false] {
        let (mut h, q, _, _) = d15_fixture();
        h.trust_quorum(q);
        h.add_peer("s", 50);
        let (ctrl, s) = (h.peer("ctrl"), h.peer("s"));
        let sub = |n: u32| AttestationData {
            attesting: ctrl,
            attested: s,
            properties: vec![
                (text("function"), text("controller")),
                (text("kind"), text(KIND_IDENTITY_CERT)),
                (text("mode"), text("internal")),
                (text("n"), entity_ecf::integer(n as i64)),
            ],
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        let y = h.bind_signed(sub(0), &["ctrl"]);
        let x = grind(sub, |hash| (hash < y) == x_first && hash != y);
        let x = h.bind_signed(x, &["ctrl"]);
        let _ = h.bind_signed(h_revocation(q, x), &["k1", "k2"]);
        let a = h.add_identity_cert("s", "agent", "agent", "internal", &["s"], None);
        let a_data = h.attestation_index.get(&a).unwrap();
        assert!(
            identity_verify_cert(&a, &a_data, &h.ictx()).is_ok(),
            "X tried {}: Y's road verifies A",
            if x_first { "first" } else { "second" }
        );
        let _ = h.bind_signed(h_revocation(q, y), &["k1", "k2"]);
        assert!(
            identity_verify_cert(&a, &a_data, &h.ictx()).is_err(),
            "control: both roads revoked"
        );
    }
}

// ---------------------------------------------------------------------------
// PLAN-2026-11-18-a step 3: a read that fails is never answered as absent
// ---------------------------------------------------------------------------

/// A [`Harness`] over a store whose bodies a row can make unreadable.
fn cold_harness() -> (Harness, Arc<entity_store::testing::ColdBodiesStore>) {
    let mut h = Harness::new();
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    cold.put(h.local_keypair.peer_entity().unwrap()).unwrap();
    h.content_store = cold.clone();
    (h, cold)
}

/// ⛔ **An attestation that is bound and cannot be read is `500`, not `400
/// invalid_request`** ("the entity bound at the path is not an
/// attestation"). The cert is bound and held but not in the in-memory index
/// (a restart whose index rebuild could not read it), and unreadable.
#[tokio::test]
async fn process_attestation_over_an_unreadable_attestation_is_a_storage_error_not_invalid_request()
{
    let (mut h, cold) = cold_harness();
    h.add_peer("k1", 10);
    h.add_peer("k2", 11);
    h.add_peer("ctrl", 20);
    let q_hash = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q_hash);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let cert_hash = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    // Not indexed: only the store can answer, and it cannot.
    h.attestation_index = Arc::new(AttestationIndex::new());
    cold.make_unreadable(cert_hash);
    let handler = h.handler();
    let result = h
        .process(&handler, &h.qualify(&path_public_cert(&cert_hash)))
        .await;
    assert_eq!(
        status_code(&result),
        (500, "storage_error".into()),
        "an unreadable attestation was answered as not an attestation"
    );
}

/// ⛔ **An entitled signer's identity that is held and cannot be read is not
/// an absent one** on a local create (item 22's keep). An agent cert by
/// `ctrl`, carrying `ctrl`'s signature, `ctrl`'s identity unreadable and not
/// carried: read with `get`, the identity was `None`, the signature was not
/// kept, and the create bound the cert and answered `400
/// attestation_not_verified` — telling the caller its signature was missing.
/// Now `(500, storage_error)`, and nothing is bound.
#[tokio::test]
async fn create_attestation_over_an_unreadable_signer_identity_is_a_storage_error_not_unverified() {
    let (mut h, cold) = cold_harness();
    let ctrl = h.add_peer("ctrl", 20);
    let agent = h.add_peer("agent", 30);
    cold.make_unreadable(ctrl);
    let handler = h.handler();
    let props = vec![
        (text("function"), text("agent")),
        (text("kind"), text(KIND_IDENTITY_CERT)),
        (text("mode"), text("internal")),
    ];
    let hash = AttestationData {
        attesting: ctrl,
        attested: agent,
        properties: props.clone(),
        supersedes: None,
        not_before: None,
        expires_at: None,
    }
    .to_entity()
    .unwrap()
    .content_hash;
    let params = to_ecf(&Value::Map(vec![
        (text("attested"), Value::Bytes(agent.to_bytes().to_vec())),
        (text("attesting"), Value::Bytes(ctrl.to_bytes().to_vec())),
        (text("properties"), Value::Map(props)),
    ]));
    let mut ctx = build_ctx_as_caller(&h, &handler, "create_attestation", None, params);
    ctx.included.extend(h.carried(&hash, &["ctrl"]));
    let result = handler.handle(&ctx).await.expect("handle ok");
    assert_eq!(
        status_code(&result),
        (500, "storage_error".into()),
        "an unreadable signer identity was answered as no identity"
    );
    assert_eq!(
        h.location_index.get(&h.qualify(&path_internal_cert(&hash))),
        None,
        "nothing is bound on a failed read"
    );
}

// ---------------------------------------------------------------------------
// PLAN-2026-11-18-a step 4: the write path can wait, and a sweep that could
// not read what it sweeps reports it
// ---------------------------------------------------------------------------

// The double lives in a `#[cfg(test)]` module of its own: this file is
// included only under `cfg(test)`, which a source scanner cannot see
// (`every_location_index_states_its_waiting_reads.rs` reads a file's
// production part as everything above its first `#[cfg(test)] mod`).
#[cfg(test)]
mod doubles_flaky {
    use super::*;

    /// An index whose WAITING reads (`lookup`, `probe`, `scan`) fail under the
    /// prefixes a row arms, after the fixture is built; the synchronous reads and
    /// every write still answer from `inner`.
    pub(super) struct Flaky {
        inner: MemoryLocationIndex,
        armed: std::sync::Mutex<Vec<String>>,
    }

    impl Flaky {
        pub(super) fn new() -> Arc<Self> {
            Arc::new(Self {
                inner: MemoryLocationIndex::new(),
                armed: std::sync::Mutex::new(Vec::new()),
            })
        }
        pub(super) fn arm(&self, prefix: impl Into<String>) {
            self.armed.lock().unwrap().push(prefix.into());
        }
        pub(super) fn refuses(&self, path: &str) -> bool {
            self.armed
                .lock()
                .unwrap()
                .iter()
                .any(|p| path.starts_with(p.as_str()))
        }
        pub(super) fn refuses_scan(&self, prefix: &str) -> bool {
            self.armed
                .lock()
                .unwrap()
                .iter()
                .any(|p| prefix.starts_with(p.as_str()) || p.starts_with(prefix))
        }
        pub(super) fn refusal<'a, T: Send + 'a>() -> entity_store::IndexFuture<'a, T> {
            entity_store::index_ready(Err(entity_store::StoreError::Internal(
                "the index could not be read (a test double)".into(),
            )))
        }
    }

    impl LocationIndex for Flaky {
        fn set(&self, path: &str, hash: Hash) {
            self.inner.set(path, hash)
        }
        fn get(&self, path: &str) -> Option<Hash> {
            self.inner.get(path)
        }
        fn has(&self, path: &str) -> bool {
            self.inner.has(path)
        }
        fn remove(&self, path: &str) -> Option<Hash> {
            self.inner.remove(path)
        }
        fn list(&self, prefix: &str) -> Vec<entity_store::LocationEntry> {
            self.inner.list(prefix)
        }
        fn len_prefix(&self, prefix: &str) -> usize {
            self.inner.len_prefix(prefix)
        }
        fn lookup<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, Option<Hash>> {
            if self.refuses(path) {
                return Self::refusal();
            }
            self.inner.lookup(path)
        }
        fn probe<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, bool> {
            if self.refuses(path) {
                return Self::refusal();
            }
            self.inner.probe(path)
        }
        fn scan<'a>(
            &'a self,
            prefix: &'a str,
            after: Option<&'a str>,
            limit: usize,
        ) -> entity_store::IndexFuture<'a, entity_store::ScanPage> {
            if self.refuses_scan(prefix) {
                return Self::refusal();
            }
            self.inner.scan(prefix, after, limit)
        }
    }
}
use doubles_flaky::Flaky;

/// [`d15_fixture`] over a cold content store: the same peers, quorum and
/// controller cert, with bodies a row can make unreadable.
fn cold_d15_fixture() -> (
    Harness,
    Arc<entity_store::testing::ColdBodiesStore>,
    Hash,
    Hash,
) {
    let (mut h, cold) = cold_harness();
    for (n, seed) in [("k1", 10), ("k2", 11), ("ctrl", 20), ("agent", 30)] {
        h.add_peer(n, seed);
    }
    let q = h.add_quorum(&["k1", "k2"], 2);
    h.identity_hashes.insert("quorum".into(), q);
    h.keypairs
        .insert("quorum".into(), Keypair::from_seed([99u8; 32]));
    let cert = h.add_identity_cert(
        "quorum",
        "ctrl",
        "controller",
        "public",
        &["k1", "k2"],
        None,
    );
    (h, cold, q, cert)
}

/// ⛔ **Step 4 item 1 — the §6.4 cascade marks every cap it CAN read, and an
/// unreadable one is `500 storage_error`, never a skipped cap and `200`.**
/// Two records each mint for ctrl (K1, then K1′ over it at the slot); K1 is
/// held and unreadable. Q's retirement of ctrl's cert, processed: the grantee
/// walk read K1 with `get`, so K1 was *not ctrl's* — left unmarked and live —
/// and the op answered `200`. Now K1′ is marked (the sweep went on) and the
/// answer names what it could not read. Driven through the op, the road the
/// cascade runs on.
#[tokio::test]
async fn step4_a_cap_the_cascade_cannot_read_is_reported_and_every_readable_cap_is_marked() {
    let (mut h, cold, q, cert) = cold_d15_fixture();
    let ctrl = h.peer("ctrl");
    let handler = h.handler();
    let (_, k1, _, k1b) = r79_two_records(&h, &handler, q).await;
    assert_ne!(k1, k1b, "fixture: two caps for ctrl");
    cold.make_unreadable(k1);

    let retirement = h.bind_signed(
        lifecycle_event(KIND_IDENTITY_RETIREMENT, q, ctrl, cert, None, 0),
        &["k1", "k2"],
    );
    assert_eq!(
        process(&h, &handler, retirement).await,
        (500, Some("storage_error".to_string())),
        "a cap the cascade could not read was passed by as another key's"
    );
    assert!(r79_marked(&h, k1b), "every cap it could read is marked");
    assert!(
        !r79_marked(&h, k1),
        "fixture: the unreadable cap is the one reported, not marked"
    );
}

/// The dispatcher a peer builds for IDENTITY's link cascade, over `index`,
/// and the handler writing through it.
fn link_cascade_peer(
    h: &Harness,
    index: Arc<dyn LocationIndex>,
) -> (
    Arc<entity_store::NotifyingLocationIndex>,
    Arc<IdentityHandler>,
) {
    let d = Arc::new(entity_store::NotifyingLocationIndex::new(
        index,
        Arc::new(|_| {}),
    ));
    let li: Arc<dyn LocationIndex> = d.clone();
    let handler = Arc::new(
        IdentityHandler::new(
            h.content_store.clone(),
            li,
            h.attestation_index.clone(),
            h.resolver_registry.clone(),
            h.signer_set_cache.clone(),
            h.local_peer_id.clone(),
            h.local_identity_hash,
            entity_crypto::IdentityKeypair::Ed25519(h.local_keypair.clone_inner()),
        )
        .with_pipeline(d.clone()),
    );
    d.register_hook(Arc::new(crate::link_cascade::PeerConfigLinkCascade::new(
        handler.clone(),
    )));
    (d, handler)
}

/// ⛔ **Step 4 item 1 — the §7.6 item 4 cascade's awaited form, on the real
/// write road: an index it cannot list halts the marker's write `500
/// storage_error`, naming the consumer**, where `list` answered *no caps* and
/// the hook reported `Ok` over caps it never looked at. P1 configures (K1);
/// rule 1's index then cannot be read; P1's marker is bound by an awaited
/// write through the dispatcher. Control first: with the index readable, the
/// same write marks K1 and completes.
#[tokio::test]
async fn step4_the_link_cascade_that_cannot_list_its_index_halts_the_marker_write_naming_it() {
    for armed in [false, true] {
        let (mut h, q, _, _) = d15_fixture();
        let flaky = Flaky::new();
        // The fixture's bindings, onto the double.
        for e in h.location_index.list("") {
            flaky.set(&e.path, e.hash);
        }
        h.location_index = flaky.clone();
        let (d, handler) = link_cascade_peer(&h, flaky.clone());
        let p1 = r79_caller(&h, 1);
        let r = s76_configure_as_caller(&h, &handler, q, &p1).await;
        assert_eq!(status_code(&r), (STATUS_OK, String::new()), "P1 configures");
        let k1 = r79_slot(&h, h.peer("ctrl")).await;
        if armed {
            flaky.arm(h.qualify("system/identity/granted-controller-caps/"));
        }
        let p1_hash = r79_hash(&p1);
        let marker = Entity::new(
            entity_handler::revoke_marker::TYPE_REVOCATION,
            to_ecf(&Value::Map(vec![(
                text("token"),
                Value::Bytes(p1_hash.to_bytes().to_vec()),
            )])),
        )
        .unwrap();
        let marker_hash = h.content_store.put(marker).unwrap();
        let result = d
            .set_async(
                &entity_hash::revocation_marker_path(&h.local_peer_id, &p1_hash),
                marker_hash,
                entity_store::ExecutionContext::default(),
            )
            .await;
        assert!(result.binding_committed, "the marker binds either way");
        let errored: Vec<_> = result
            .consumers_errored
            .iter()
            .map(|c| (c.consumer_name.as_str(), c.error_code, c.wire_code.as_str()))
            .collect();
        if armed {
            assert_eq!(
                errored,
                vec![("identity/peer-config-link-cascade", 500, "storage_error")],
                "an index the cascade could not list was read as no caps"
            );
        } else {
            assert!(errored.is_empty(), "control: {errored:?}");
            assert!(r79_marked(&h, k1), "control: P1's cap is marked");
        }
    }
}

/// ⛔ **Step 4 — `configure` over a quorum binding it cannot read is `500`,
/// not `404 quorum_not_found`** (a failed read is never absence).
#[tokio::test]
async fn step4_configure_over_an_unreadable_quorum_binding_is_a_storage_error() {
    let (mut h, q, _, _) = d15_fixture();
    let flaky = Flaky::new();
    for e in h.location_index.list("") {
        flaky.set(&e.path, e.hash);
    }
    h.location_index = flaky.clone();
    let handler = h.handler();
    flaky.arm(h.qualify(&path_quorum(&q)));
    let r = s76_configure_as_caller(&h, &handler, q, &r79_caller(&h, 1)).await;
    assert_eq!(
        status_code(&r),
        (500, "storage_error".to_string()),
        "an unreadable quorum binding was answered as no quorum"
    );
}

/// ⛔ **Step 4 — a `create_quorum` whose bind did not commit is the store's
/// answer, never a created quorum.** The pipeline cannot read the binding the
/// quorum would replace, so it refuses the bind; the synchronous `set` had no
/// answer and the op said `200`.
#[tokio::test]
async fn step4_a_create_quorum_whose_bind_does_not_commit_is_a_storage_error() {
    let (mut h, _, _, _) = d15_fixture();
    let flaky = Flaky::new();
    for e in h.location_index.list("") {
        flaky.set(&e.path, e.hash);
    }
    h.location_index = flaky.clone();
    let (_, handler) = link_cascade_peer(&h, flaky.clone());
    flaky.arm(h.qualify("system/quorum/"));
    let q = QuorumData {
        signers: vec![h.peer("k1")],
        threshold: 1,
        signer_resolution: None,
        name: None,
        metadata: None,
    };
    let q_hash = q.to_entity().unwrap().content_hash;
    let path = h.qualify(&path_quorum(&q_hash));
    let params = to_ecf(&Value::Map(vec![
        (
            text("signers"),
            Value::Array(vec![Value::Bytes(h.peer("k1").to_bytes().to_vec())]),
        ),
        (text("threshold"), entity_ecf::integer(1)),
    ]));
    let r = handler
        .handle(&build_ctx_as_caller(
            &h,
            &handler,
            "create_quorum",
            Some(&path),
            params,
        ))
        .await
        .unwrap();
    assert_eq!(
        status_code(&r),
        (500, "storage_error".to_string()),
        "a bind that did not commit was answered as a created quorum"
    );
    assert_eq!(flaky.get(&path), None, "nothing is bound");
}

/// A [`d15_fixture`] whose index is a [`Flaky`] holding the fixture's
/// bindings, and the handler writing through a dispatcher over it.
fn flaky_d15() -> (Harness, Arc<Flaky>, Arc<IdentityHandler>, Hash, Hash) {
    let (mut h, q, _, cert) = d15_fixture();
    let flaky = Flaky::new();
    for e in h.location_index.list("") {
        flaky.set(&e.path, e.hash);
    }
    h.location_index = flaky.clone();
    let (_, handler) = link_cascade_peer(&h, flaky.clone());
    (h, flaky, handler, q, cert)
}

fn own_configure_params(q: Hash) -> Vec<u8> {
    to_ecf(&Value::Map(vec![
        (text("controller_grants"), Value::Array(vec![])),
        (text("trusts_quorum"), Value::Bytes(q.to_bytes().to_vec())),
    ]))
}

/// ⛔ **Step 4 — `configure`'s record bind, and its cap mint, answer the
/// store's failure, never `200` / `400`.** (1) The pipeline cannot read the
/// binding `peer_config` replaces, so it refuses the bind: the synchronous
/// `set` had no answer, and `configure` said `200` with no record bound. (2)
/// The mint cannot list rule 1's index: a store failure inside the mint was
/// `400 invalid_request`, the caller's fault.
#[tokio::test]
async fn step4_configure_answers_a_record_bind_and_a_mint_the_store_could_not_do() {
    let pc_path = |h: &Harness| h.qualify(crate::paths::PATH_PEER_CONFIG);

    let (h, flaky, handler, q, _) = flaky_d15();
    flaky.arm(pc_path(&h));
    let r = handler
        .handle(&own_ctx(
            &handler,
            "configure",
            Some(&pc_path(&h)),
            own_configure_params(q),
        ))
        .await
        .unwrap();
    assert_eq!(
        status_code(&r),
        (500, "storage_error".to_string()),
        "a record bind that did not commit was answered as configured"
    );
    assert_eq!(flaky.get(&pc_path(&h)), None, "nothing is bound");

    let (h, flaky, handler, q, _) = flaky_d15();
    flaky.arm(h.qualify("system/identity/granted-controller-caps/"));
    let r = handler
        .handle(&own_ctx(
            &handler,
            "configure",
            Some(&pc_path(&h)),
            own_configure_params(q),
        ))
        .await
        .unwrap();
    assert_eq!(
        status_code(&r),
        (500, "storage_error".to_string()),
        "a mint the store could not do was answered as the caller's invalid request"
    );
}

/// ⛔ **Step 4 — `publish_attestation` reads where the cert is bound with a
/// read that fails, and binds with a write that reports.** (1) The internal
/// binding cannot be read: *bound nowhere* would bind the public path and
/// leave the internal one, a copy where the op is a move. (2) The public bind
/// does not commit: `200` with the cert still only at its old tier.
#[tokio::test]
async fn step4_publish_answers_a_read_and_a_bind_the_store_could_not_do() {
    let setup = || {
        let (mut h, flaky, handler, _, _) = flaky_d15();
        let cert = h.add_identity_cert("ctrl", "agent", "agent", "internal", &["ctrl"], None);
        (h, flaky, handler, cert)
    };
    let publish = |h: &Harness, handler: &IdentityHandler, cert: Hash| {
        let params = to_ecf(&Value::Map(vec![
            (
                text("attestation_hash"),
                Value::Bytes(cert.to_bytes().to_vec()),
            ),
            (text("new_mode"), text("public")),
        ]));
        build_ctx_as_caller(h, handler, "publish_attestation", None, params)
    };

    let (h, flaky, handler, cert) = setup();
    let internal = h.qualify(&path_internal_cert(&cert));
    flaky.arm(internal.clone());
    let r = handler.handle(&publish(&h, &handler, cert)).await.unwrap();
    assert_eq!(
        status_code(&r),
        (500, "storage_error".to_string()),
        "an unreadable current binding was read as bound nowhere"
    );
    assert_eq!(flaky.get(&h.qualify(&path_public_cert(&cert))), None);
    assert_eq!(flaky.get(&internal), Some(cert), "nothing moved");

    let (h, flaky, handler, cert) = setup();
    let public = h.qualify(&path_public_cert(&cert));
    flaky.arm(public.clone());
    let r = handler.handle(&publish(&h, &handler, cert)).await.unwrap();
    assert_eq!(
        status_code(&r),
        (500, "storage_error".to_string()),
        "a bind that did not commit was answered as a move"
    );
    assert_eq!(flaky.get(&public), None);
    assert_eq!(
        flaky.get(&h.qualify(&path_internal_cert(&cert))),
        Some(cert),
        "the old binding is untouched when the new one did not bind"
    );
}

/// ⛔ **Step 4 — a local create binds through the handler's pipeline, and a
/// bind that did not commit is `500`, nothing indexed as created.**
#[tokio::test]
async fn step4_a_local_create_whose_bind_does_not_commit_is_a_storage_error() {
    let (h, flaky, handler, _, _) = flaky_d15();
    let (ctrl, agent) = (h.peer("ctrl"), h.peer("agent"));
    let props = vec![
        (text("function"), text("agent")),
        (text("kind"), text(KIND_IDENTITY_CERT)),
        (text("mode"), text("internal")),
    ];
    let hash = AttestationData {
        attesting: ctrl,
        attested: agent,
        properties: props.clone(),
        supersedes: None,
        not_before: None,
        expires_at: None,
    }
    .to_entity()
    .unwrap()
    .content_hash;
    flaky.arm(h.qualify("system/identity/internal/"));
    let params = to_ecf(&Value::Map(vec![
        (text("attested"), Value::Bytes(agent.to_bytes().to_vec())),
        (text("attesting"), Value::Bytes(ctrl.to_bytes().to_vec())),
        (text("properties"), Value::Map(props)),
    ]));
    let mut ctx = build_ctx_as_caller(&h, &handler, "create_attestation", None, params);
    ctx.included.extend(h.carried(&hash, &["ctrl"]));
    let r = handler.handle(&ctx).await.unwrap();
    assert_eq!(
        status_code(&r),
        (500, "storage_error".to_string()),
        "a bind that did not commit was answered as a created attestation"
    );
    assert_eq!(flaky.get(&h.qualify(&path_internal_cert(&hash))), None);
    assert!(h.attestation_index.get(&hash).is_none(), "not indexed");
}

/// ⛔ **Step 4 item 1 — `revoke_attestation`'s §6.4 cascade, on the op's own
/// road: an unreadable cap is `500 storage_error`, and every readable cap is
/// marked.** Two records mint K1 and K1′ for ctrl; K1 is unreadable; Q
/// revokes ctrl's controller cert. The op answered `200` with K1 unmarked.
#[tokio::test]
async fn step4_revoke_attestation_reports_a_cap_its_cascade_could_not_read() {
    let (h, cold, q, cert) = cold_d15_fixture();
    let handler = h.handler();
    let (_, k1, _, k1b) = r79_two_records(&h, &handler, q).await;
    cold.make_unreadable(k1);
    let params = to_ecf(&Value::Map(vec![
        (text("reason"), text("step 4")),
        (text("target_hash"), Value::Bytes(cert.to_bytes().to_vec())),
    ]));
    let mut ctx = build_ctx_as_caller(&h, &handler, "revoke_attestation", None, params);
    ctx.included
        .extend(h.carried(&h.revocation_hash(q, cert, "step 4"), &["k1", "k2"]));
    let r = handler.handle(&ctx).await.unwrap();
    assert_eq!(
        status_code(&r),
        (500, "storage_error".to_string()),
        "a cascade that could not read a cap was answered as a revocation done"
    );
    assert!(r79_marked(&h, k1b), "every readable cap is marked");
}

/// ⛔ **Step 4 — the keeper's AWAITED form keeps what the synchronous form
/// keeps** (rule 2: one decision, two roads). The synced cert of
/// `item_34_a_synced_identity_cert_verifies_with_nothing_carried`, bound by an
/// awaited carrying write (`set_carrying_async`, the road `tree:merge` takes
/// now): afterwards it verifies with nothing carried. Control: nothing
/// carried → not valid.
#[tokio::test]
async fn step4_the_keepers_awaited_form_keeps_a_synced_certs_signatures() {
    for carry in [true, false] {
        let mut h = Harness::new();
        h.add_peer("k1", 10);
        h.add_peer("k2", 11);
        let x = h.add_peer("x", 40);
        let q = h.add_quorum(&["k1", "k2"], 2);
        let mut props = vec![
            (text("function"), text("controller")),
            (text("kind"), text(KIND_IDENTITY_CERT)),
            (text("mode"), text("public")),
        ];
        props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
        let cert = AttestationData {
            attesting: q,
            attested: x,
            properties: props,
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        let entity = cert.to_entity().unwrap();
        let c = entity.content_hash;
        h.content_store.put(entity).unwrap();
        let carried = if carry {
            carried_signatures(&h, &c, &["k1", "k2"])
        } else {
            HashMap::new()
        };
        let li = sync_dispatcher(&h);
        let r = li
            .set_carrying_async(
                &h.qualify(&path_public_cert(&c)),
                c,
                Default::default(),
                &carried,
                &HashSet::from([c]),
            )
            .await;
        assert!(r.binding_committed);
        assert_eq!(
            identity_verify_cert(&c, &cert, &h.ictx()).is_ok(),
            carry,
            "carried = {carry}: the awaited keeper keeps the carried signatures"
        );
    }
}

/// ⛔ **Step 4 — the arrival pass's AWAITED form judges as the synchronous one
/// does** (one decision, two roads): an awaited merge
/// (`merge_committed_async`, the road `tree:merge` takes) unbinds the
/// unverified agent cert of
/// `an_arrival_that_does_not_verify_is_unbound_and_one_that_does_stays` and
/// keeps the signed one.
#[tokio::test]
async fn step4_the_arrival_pass_awaited_form_unbinds_what_does_not_verify() {
    let (mut h, _, _, _) = d15_fixture();
    let handler = Arc::new(h.handler());
    let agent_cert = |h: &mut Harness, attested: Hash| {
        let mut props = vec![
            (text("function"), text("agent")),
            (text("kind"), text(KIND_IDENTITY_CERT)),
            (text("mode"), text("public")),
        ];
        props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
        let ctrl = h.peer("ctrl");
        h.bind_attestation(AttestationData {
            attesting: ctrl,
            attested,
            properties: props,
            supersedes: None,
            not_before: None,
            expires_at: None,
        })
    };
    let (a, z) = (h.peer("agent"), h.peer("z"));
    let unsigned = agent_cert(&mut h, a);
    let signed = agent_cert(&mut h, z);
    h.sign_with(&signed, &["ctrl"]);
    let (pu, ps) = (
        h.qualify(&path_public_cert(&unsigned)),
        h.qualify(&path_public_cert(&signed)),
    );
    arrival_dispatcher(&h, &handler)
        .merge_committed_async(&[(pu.clone(), unsigned), (ps.clone(), signed)])
        .await;
    assert_eq!(
        h.location_index.get(&pu),
        None,
        "unverified on arrival: unbound"
    );
    assert_eq!(
        h.location_index.get(&ps),
        Some(signed),
        "control: stays bound"
    );
}

/// ⛔ **Step 4 — the cascade's ANCHOR is `peer-config`, and one that cannot be
/// read is `500`, never *no anchor*.** The anchor walk (`agent_anchor`) reads
/// synchronously, where a failed read is no anchor: phase 1 then refused Q's
/// retirement `400 attestation_not_verified` (the wrong cause, the caller's
/// fault) and the cascade never ran, ctrl's cap live. The awaited road reads
/// `peer-config` first, through a read that fails.
#[tokio::test]
async fn step4_a_peer_config_the_cascade_cannot_read_is_a_storage_error_not_no_anchor() {
    let (mut h, cold, q, cert) = cold_d15_fixture();
    let ctrl = h.peer("ctrl");
    let handler = h.handler();
    assert_eq!(configure_grantees(&h, &handler, q).await, vec![ctrl]);
    let pc = h
        .location_index
        .get(&h.qualify(crate::paths::PATH_PEER_CONFIG))
        .expect("fixture: configured");
    cold.make_unreadable(pc);
    let retirement = h.bind_signed(
        lifecycle_event(KIND_IDENTITY_RETIREMENT, q, ctrl, cert, None, 0),
        &["k1", "k2"],
    );
    assert_eq!(
        process(&h, &handler, retirement).await,
        (500, Some("storage_error".to_string())),
        "an unreadable peer-config was read as no anchor, and the cascade skipped"
    );
}

// ---------------------------------------------------------------------------
// PLAN-2026-11-18-a step 5 (d1): every verdict reads ahead, and a read it
// could not make is the store's answer — never a statement that does not
// verify, no anchor or no entry
// ---------------------------------------------------------------------------

/// The hash of `name`'s signature entity over `target` (as `sign_with` stores it).
fn d1_sig(h: &Harness, target: &Hash, name: &str) -> Hash {
    *h.carried(target, &[name]).keys().next().unwrap()
}

/// ⛔ **§6.3 phase 1 over a signature the store holds and cannot read is `500
/// storage_error`, never `400 attestation_not_verified`** (step 5 (d1)).
/// `identity_verify_cert` read k1's signature with `get`, so the controller
/// cert did not verify — a verdict over a statement this peer could not read.
/// Control: readable, it is processed `200`.
#[tokio::test]
async fn d1_process_over_an_unreadable_signature_is_a_storage_error_not_unverified() {
    let (h, cold, _, cert) = cold_d15_fixture();
    let handler = h.handler();
    assert_eq!(process(&h, &handler, cert).await, (200, None), "control");
    cold.make_unreadable(d1_sig(&h, &cert, "k1"));
    assert_eq!(
        process(&h, &handler, cert).await,
        (500, Some("storage_error".to_string())),
        "a signature the store could not read was answered as a statement that does not verify"
    );
}

/// ⛔ **`revoke_attestation` over an anchor it cannot read is `500
/// storage_error`, never `400` *no anchor*** (step 5 (d1); item 56's reader
/// anchor is `peer-config`'s). Configured to trust Q, the `peer-config` body
/// held and unreadable: `agent_anchor` read it with `get` and the peer
/// answered that it holds no anchor for the target's identity.
#[tokio::test]
async fn d1_revoke_over_an_unreadable_anchor_is_a_storage_error_not_no_anchor() {
    let (h, cold, q, cert) = cold_d15_fixture();
    let handler = h.handler();
    configure_grantees(&h, &handler, q).await;
    let pc = h
        .location_index
        .get(&h.qualify(crate::paths::PATH_PEER_CONFIG))
        .expect("fixture: configured");
    cold.make_unreadable(pc);
    let params = to_ecf(&Value::Map(vec![(
        text("target_hash"),
        Value::Bytes(cert.to_bytes().to_vec()),
    )]));
    let r = handler
        .handle(&build_ctx_as_caller(
            &h,
            &handler,
            "revoke_attestation",
            None,
            params,
        ))
        .await
        .expect("handle ok");
    assert_eq!(
        status_code(&r),
        (500, "storage_error".to_string()),
        "an anchor the store could not read was answered as no anchor"
    );
}

/// ⛔ **`configure`'s phase 2 over a controller statement it cannot read is
/// `500 storage_error`, never a quorum with no live controller** (step 5
/// (d1)). The holders walk read k1's signature over ctrl's cert with `get`:
/// the cert did not verify, `configure` answered `200` and minted nothing.
#[tokio::test]
async fn d1_configure_over_an_unreadable_controller_signature_is_a_storage_error() {
    let (h, cold, q, cert) = cold_d15_fixture();
    cold.make_unreadable(d1_sig(&h, &cert, "k1"));
    let handler = h.handler();
    let pc_path = h.qualify(crate::paths::PATH_PEER_CONFIG);
    let params = to_ecf(&Value::Map(vec![
        (text("bindings"), Value::Array(vec![])),
        (text("controller_grants"), Value::Array(vec![])),
        (text("trusts_quorum"), Value::Bytes(q.to_bytes().to_vec())),
    ]));
    let r = handler
        .handle(&build_ctx_as_caller(
            &h,
            &handler,
            "configure",
            Some(&pc_path),
            params,
        ))
        .await
        .expect("handle ok");
    assert_eq!(
        status_code(&r),
        (500, "storage_error".to_string()),
        "a controller signature the store could not read was answered as no live controller"
    );
    assert_eq!(
        h.location_index.get(&pc_path),
        None,
        "nothing is configured"
    );
}

/// ⛔ **The arrival pass does not UNBIND a statement whose verdict it could
/// not read** (step 5 (d1); phase 2a's fail-closed unbind is for a statement
/// that does not verify). ctrl's cert arrives with k1's signature held and
/// unreadable: read with `get`, the cert did not verify and the pass removed
/// it — a store failure turned into a deletion. Control, in the same merge:
/// an unsigned cert is refused and unbound, so the pass ran.
#[tokio::test]
async fn d1_the_arrival_pass_leaves_bound_a_statement_whose_verdict_it_could_not_read() {
    let (mut h, cold, _, cert) = cold_d15_fixture();
    let unsigned = h.add_identity_cert("quorum", "agent", "controller", "public", &[], None);
    cold.make_unreadable(d1_sig(&h, &cert, "k1"));
    let handler = h.handler();
    let (cert_path, unsigned_path) = (
        h.qualify(&path_public_cert(&cert)),
        h.qualify(&path_public_cert(&unsigned)),
    );
    let applied = vec![(cert_path.clone(), cert), (unsigned_path.clone(), unsigned)];
    entity_store::PostMergeHook::after_merge_async(&handler, &applied).await;
    assert_eq!(
        h.location_index.get(&unsigned_path),
        None,
        "control: the unsigned cert is refused and unbound"
    );
    assert_eq!(
        h.location_index.get(&cert_path),
        Some(cert),
        "a statement whose signature could not be read was unbound as one that does not verify"
    );
}

/// ⛔ **A contacts seed over a quorum it cannot read is `500 storage_error`,
/// never *not a quorum*** (step 5 (d1)). A publish by Q processed with Q's
/// entity held and unreadable: `is_quorum_id` read it with `get`, the seed
/// was skipped and the op answered `200` with the entry not established.
#[tokio::test]
async fn d1_a_contacts_seed_over_an_unreadable_quorum_is_a_storage_error() {
    let (mut h, cold, q, _) = cold_d15_fixture();
    let handle = h.peer("ctrl");
    let publish = h.add_quorum_publish_cache(q, &["k1", "k2"], 2, handle, &["k1", "k2", "ctrl"]);
    let handler = h.handler();
    assert_eq!(process(&h, &handler, publish).await, (200, None), "control");
    cold.make_unreadable(q);
    assert_eq!(
        process(&h, &handler, publish).await,
        (500, Some("storage_error".to_string())),
        "a quorum the store could not read was answered as no quorum"
    );
}

/// `IdentityAttestationStore`: the lookup answers a read it could not make as
/// `Err`, through the inherent awaited lookup and through
/// `AttestationStore::lookup` (step 5 (d2) made the trait's lookup the awaited
/// one; the synchronous form answered the failed read as `NotAttested`).
/// Control: readable, it finds the agent cert.
#[tokio::test]
async fn d1_the_awaited_attestation_lookup_is_an_error_on_a_failed_read() {
    let (mut h, cold, _, _) = cold_d15_fixture();
    let agent = h.peer("agent");
    let cert = h.add_identity_cert("ctrl", "agent", "agent", "internal", &["ctrl"], None);
    let store = crate::IdentityAttestationStore::new(
        h.attestation_index.clone(),
        h.content_store.clone(),
        h.location_index.clone(),
    );
    let attested = |s: &entity_handler::AttestationStatus| {
        matches!(s, entity_handler::AttestationStatus::Attested { attestation_hash, .. }
            if *attestation_hash == cert)
    };
    assert!(
        attested(&store.lookup_awaited(&agent).await.unwrap()),
        "control: awaited"
    );
    cold.make_unreadable(d1_sig(&h, &cert, "ctrl"));
    assert!(
        store.lookup_awaited(&agent).await.is_err(),
        "a signature the store could not read was answered as not attested"
    );
    assert!(
        entity_handler::AttestationStore::lookup(&store, &agent)
            .await
            .is_err(),
        "the trait's lookup (step 5 (d2): the awaited one) answered a failed read"
    );
}

/// ⛔ **A local create's phase 1 over a chain it cannot read is `500
/// storage_error`, never `400 attestation_not_verified`** (step 5 (d1); item
/// 52). An agent cert by ctrl, ctrl's signature carried; ctrl's controller
/// cert's k1 signature is held and unreadable, so the chain to Q cannot be
/// read. Control: readable, the create is `200`.
#[tokio::test]
async fn d1_a_local_create_over_an_unreadable_chain_is_a_storage_error_not_unverified() {
    for unreadable in [false, true] {
        let (h, cold, _, cert) = cold_d15_fixture();
        let (ctrl, agent) = (h.peer("ctrl"), h.peer("agent"));
        if unreadable {
            cold.make_unreadable(d1_sig(&h, &cert, "k1"));
        }
        let handler = h.handler();
        let props = vec![
            (text("function"), text("agent")),
            (text("kind"), text(KIND_IDENTITY_CERT)),
            (text("mode"), text("internal")),
        ];
        let hash = AttestationData {
            attesting: ctrl,
            attested: agent,
            properties: props.clone(),
            supersedes: None,
            not_before: None,
            expires_at: None,
        }
        .to_entity()
        .unwrap()
        .content_hash;
        let params = to_ecf(&Value::Map(vec![
            (text("attested"), Value::Bytes(agent.to_bytes().to_vec())),
            (text("attesting"), Value::Bytes(ctrl.to_bytes().to_vec())),
            (text("properties"), Value::Map(props)),
        ]));
        let mut ctx = build_ctx_as_caller(&h, &handler, "create_attestation", None, params);
        ctx.included.extend(h.carried(&hash, &["ctrl"]));
        let result = handler.handle(&ctx).await.expect("handle ok");
        let want = if unreadable {
            (500, "storage_error".to_string())
        } else {
            (STATUS_OK, String::new())
        };
        assert_eq!(
            status_code(&result),
            want,
            "unreadable: {unreadable} — a chain the store could not read was answered as one \
             that does not verify"
        );
    }
}

//! ⛔ **The responder's handshake is one write scope, committed before its
//! answer leaves** (-K §5.1: the token it mints *"is recorded before the
//! response is sent"*; `PLAN-2026-11-18-a` step 1).
//!
//! `handle_connection` runs on a spawned task, so no dispatch scope covers it.
//! On a deferred store (IndexedDB, which the browser peer serves as a WebRTC
//! responder) its writes were each visible before kept, and the token left with
//! its issuance record still queued.
//!
//! Driven through `handle_connection`, the road's real entry, over an index
//! that enlists a fake deferred store on every scoped write. Two rows: a commit
//! that succeeds is called (so the handshake's writes were in a scope), and a
//! commit refused for quota is answered `507 storage_full` with no token.
//! Unscoped, the first sees no commit and the second answers `200`.
// Rows build fixtures with the synchronous writes until step 5 deletes them
#![allow(clippy::disallowed_methods)]

use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;

use entity_peer::{connection, transport, PeerBuilder};
use entity_store::LocationIndex;
use entity_wire::{read_frame, DEFAULT_MAX_FRAME_SIZE};
use tokio::io::AsyncWriteExt as _;

/// 0: commits; 1: refuses for quota (507).
#[derive(Default)]
struct FailingCommit {
    mode: AtomicU8,
    commits: AtomicUsize,
}

impl entity_store::scope::Deferred for FailingCommit {
    fn commit(&self, _scope: entity_store::scope::ScopeId) -> entity_store::scope::CommitFuture {
        self.commits.fetch_add(1, Ordering::SeqCst);
        let mode = self.mode.load(Ordering::SeqCst);
        Box::pin(async move {
            match mode {
                0 => Ok(()),
                _ => Err(entity_store::StoreError::Full("storage_full: quota".into())),
            }
        })
    }
    fn discard(&self, _scope: entity_store::scope::ScopeId) {}
}

struct DeferredIndex {
    inner: entity_store::MemoryLocationIndex,
    deferred: Arc<FailingCommit>,
}

impl DeferredIndex {
    fn enlist(&self) {
        let d: Arc<dyn entity_store::scope::Deferred> = self.deferred.clone();
        entity_store::scope::enlist(&d);
    }
}

impl LocationIndex for DeferredIndex {
    fn set(&self, path: &str, hash: entity_hash::Hash) {
        self.enlist();
        self.inner.set(path, hash)
    }
    fn get(&self, path: &str) -> Option<entity_hash::Hash> {
        self.inner.get(path)
    }
    fn has(&self, path: &str) -> bool {
        self.inner.has(path)
    }
    fn remove(&self, path: &str) -> Option<entity_hash::Hash> {
        self.enlist();
        self.inner.remove(path)
    }
    fn list(&self, prefix: &str) -> Vec<entity_store::LocationEntry> {
        self.inner.list(prefix)
    }
    fn len_prefix(&self, prefix: &str) -> usize {
        self.inner.len_prefix(prefix)
    }
}

/// One honest handshake against a responder over `commit`'s index: the
/// `(status, code)` of its answer, and whether a capability token rode in it.
async fn handshake(commit: Arc<FailingCommit>, mode: u8) -> (u32, Option<String>, bool) {
    let peer = PeerBuilder::new()
        .identity_keypair(entity_crypto::IdentityKeypair::Ed25519(
            entity_crypto::Keypair::from_seed([0xB7u8; 32]),
        ))
        .location_index(Arc::new(DeferredIndex {
            inner: entity_store::MemoryLocationIndex::new(),
            deferred: commit.clone(),
        }))
        .build()
        .expect("server builds");
    let shared = peer.shared();
    // The build is not this row's road: count from here.
    commit.commits.store(0, Ordering::SeqCst);
    commit.mode.store(mode, Ordering::SeqCst);

    let (client, srv) = transport::memory_transport_pair();
    let served = tokio::spawn(async move {
        let _ = connection::handle_connection(srv, shared).await;
    });
    let mut dialed = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        entity_peer::session_link::dial_session(client),
    )
    .await
    .expect("§4.0's exchange completes")
    .expect("§4.0's exchange and §4.1's first frame");

    let dialer =
        entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0xB8u8; 32]));
    let auth = entity_protocol::build_authenticate_envelope(
        &dialer,
        &dialed.binding,
        &entity_protocol::default_advertised_protocols(),
        &entity_protocol::default_advertised_hash_formats(entity_hash::HASH_ALGORITHM_SHA256),
        &entity_protocol::default_advertised_key_types(),
        entity_protocol::channel::CHANNEL_ECS,
    )
    .expect("authenticate");
    let frame = entity_wire::encode_envelope(&auth);
    dialed
        .writer
        .write_all(&(frame.len() as u32).to_be_bytes())
        .await
        .expect("len");
    dialed.writer.write_all(&frame).await.expect("authenticate");
    dialed.writer.flush().await.expect("flush");

    let bytes = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE),
    )
    .await
    .expect("the responder answers")
    .expect("a frame");
    drop(dialed);
    let _ = served.await;

    let env = entity_wire::decode_envelope(&bytes).expect("a decodable answer");
    let resp = entity_protocol::parse_execute_response(&env).expect("an EXECUTE_RESPONSE");
    let code = entity_handler::decode_error_entity(&resp.result).and_then(|(c, _)| c);
    let token = env
        .included
        .values()
        .any(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN);
    (resp.status, code, token)
}

#[tokio::test]
async fn the_handshakes_writes_commit_as_one_scope_before_the_token_leaves() {
    let commit = Arc::new(FailingCommit::default());
    let (status, _, token) = handshake(commit.clone(), 0).await;
    assert_eq!(status, 200, "control: a handshake whose commit succeeds");
    assert!(
        token,
        "control: a handshake that succeeds delivers its token"
    );
    assert!(
        commit.commits.load(Ordering::SeqCst) >= 1,
        "the handshake wrote its issuance record outside any scope, so nothing committed \
         it before the token left"
    );
}

#[tokio::test]
async fn a_handshake_whose_commit_is_refused_is_507_and_delivers_no_token() {
    let commit = Arc::new(FailingCommit::default());
    let (status, code, token) = handshake(commit, 1).await;
    assert_eq!(
        (status, code.as_deref()),
        (507, Some("storage_full")),
        "a record that did not land fails the handshake as a failed record does"
    );
    assert!(!token, "no token leaves whose record was not kept");
}

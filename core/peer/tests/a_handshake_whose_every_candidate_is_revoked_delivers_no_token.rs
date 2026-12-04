//! ⛔ **The handshake's re-mint loop REFUSES at its bound; it never returns the
//! last candidate** (go `ROUTING-2026-11-20-c-…` §1 item 4, G-20c-1; -K
//! Amendment 3).
//!
//! A fresh mint whose hash a revocation marker names is already revoked, so the
//! responder steps to another candidate. The loop was bounded at eight attempts
//! and then fell out with the eighth candidate — still marked — and recorded,
//! signed and delivered it.
//!
//! Driven through `handle_connection`, the road's real entry, over an index on
//! which **every** revocation marker reads as bound: no candidate can be clear,
//! so the only correct answer is a handshake that delivers no token. A control
//! over the plain index shows the same driver delivers one.
// Rows build fixtures with the synchronous writes until step 5 deletes them
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;

use entity_peer::{connection, transport, PeerBuilder};
use entity_store::LocationIndex;
use entity_wire::{read_frame, DEFAULT_MAX_FRAME_SIZE};
use tokio::io::AsyncWriteExt as _;

/// A memory index on which the first `marked` marker probes read as bound
/// (`usize::MAX`: every one), and which records each marker path probed — so a
/// row can see which candidates the loop asked about.
struct EveryMarkerBound {
    inner: entity_store::MemoryLocationIndex,
    marked: usize,
    probed: std::sync::Mutex<Vec<String>>,
}

impl EveryMarkerBound {
    fn is_marker(&self, path: &str) -> bool {
        if !path.contains(entity_hash::REVOCATIONS_PREFIX) {
            return false;
        }
        let mut probed = self.probed.lock().unwrap();
        probed.push(path.to_string());
        probed.len() <= self.marked
    }
}

impl LocationIndex for EveryMarkerBound {
    fn set(&self, path: &str, hash: entity_hash::Hash) {
        self.inner.set(path, hash)
    }
    fn get(&self, path: &str) -> Option<entity_hash::Hash> {
        if self.is_marker(path) {
            return Some(entity_hash::Hash::compute("test/marker", path.as_bytes()));
        }
        self.inner.get(path)
    }
    fn has(&self, path: &str) -> bool {
        self.is_marker(path) || self.inner.has(path)
    }
    fn remove(&self, path: &str) -> Option<entity_hash::Hash> {
        self.inner.remove(path)
    }
    fn list(&self, prefix: &str) -> Vec<entity_store::LocationEntry> {
        self.inner.list(prefix)
    }
    fn len_prefix(&self, prefix: &str) -> usize {
        self.inner.len_prefix(prefix)
    }
}

/// One honest handshake: the `(status, code)` of the answer if a frame came
/// back, and whether a capability token rode in it.
async fn handshake(marked: bool) -> (Option<(u32, Option<String>)>, bool) {
    let (answer, token, _) = handshake_marking(if marked { usize::MAX } else { 0 }).await;
    (answer, token.is_some())
}

/// [`handshake`] over an index whose first `marked` marker probes read bound:
/// the answer, the token delivered, and every marker path the responder
/// probed, in order.
async fn handshake_marking(
    marked: usize,
) -> (
    Option<(u32, Option<String>)>,
    Option<entity_entity::Entity>,
    Vec<String>,
) {
    let index = Arc::new(EveryMarkerBound {
        inner: entity_store::MemoryLocationIndex::new(),
        marked,
        probed: std::sync::Mutex::new(Vec::new()),
    });
    let peer = PeerBuilder::new()
        .identity_keypair(entity_crypto::IdentityKeypair::Ed25519(
            entity_crypto::Keypair::from_seed([0xC1u8; 32]),
        ))
        .location_index(index.clone())
        .build()
        .expect("server builds");
    // Boot reads are not the handshake's.
    index.probed.lock().unwrap().clear();
    let shared = peer.shared();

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
        entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0xC2u8; 32]));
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

    let read = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE),
    )
    .await
    .expect("the responder answers or closes");
    drop(dialed);
    let _ = served.await;

    let probed = index.probed.lock().unwrap().clone();
    let Ok(bytes) = read else {
        return (None, None, probed);
    };
    let env = entity_wire::decode_envelope(&bytes).expect("a decodable answer");
    let resp = entity_protocol::parse_execute_response(&env).expect("an EXECUTE_RESPONSE");
    let code = entity_handler::decode_error_entity(&resp.result).and_then(|(c, _)| c);
    let token = env
        .included
        .values()
        .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
        .cloned();
    (Some((resp.status, code)), token, probed)
}

/// ⛔ **The loop REDRAWS THE NONCE; it does not step the clock** (-K
/// Amendments 2–4; go `-20-c` §3 item 6: *"The handshake loop: it redraws,
/// never steps the clock, and refuses after 8"*). The first three candidates
/// read as revoked, so the responder asks about four, and every one is a
/// different token: a loop that re-encoded the same fields would ask about one
/// hash four times. The token delivered carries a 16-byte nonce and a
/// `created_at` no later than the clock after the handshake — a loop that
/// stepped `created_at` once per collision stamps it three milliseconds
/// ahead of the mint.
#[tokio::test]
async fn the_re_mint_loop_redraws_the_nonce_and_never_steps_the_clock() {
    let before = entity_capability::wall_clock_ms();
    let (answer, token, probed) = handshake_marking(3).await;
    assert_eq!(
        answer.map(|(s, _)| s),
        Some(200),
        "the fourth candidate is clear"
    );
    let token = token.expect("a token is delivered");
    assert_eq!(probed.len(), 4, "one probe per candidate: {probed:#?}");
    let distinct: std::collections::BTreeSet<_> = probed.iter().collect();
    assert_eq!(
        distinct.len(),
        4,
        "every candidate is a different token: {probed:#?}"
    );
    assert!(
        probed
            .last()
            .unwrap()
            .ends_with(&token.content_hash.to_hex()),
        "the token delivered is the candidate that read clear"
    );
    let decoded = entity_capability::CapabilityToken::from_entity(&token).unwrap();
    assert_eq!(
        decoded.nonce.as_ref().map(|n| n.as_bytes().len()),
        Some(entity_capability::Nonce::LEN),
        "-K §3.4: the handshake's token carries a 16-byte nonce"
    );
    let after = entity_capability::wall_clock_ms();
    assert!(
        decoded.created_at >= before && decoded.created_at <= after,
        "created_at {} is the clock at the mint, within [{before}, {after}]: never stepped",
        decoded.created_at
    );
}

#[tokio::test]
async fn control_the_same_handshake_over_an_unmarked_index_delivers_a_token() {
    let (answer, token) = handshake(false).await;
    assert_eq!(
        answer.map(|(s, _)| s),
        Some(200),
        "control: an unmarked handshake succeeds"
    );
    assert!(token, "control: and delivers its token");
}

#[tokio::test]
async fn a_handshake_whose_every_candidate_is_marked_delivers_no_token() {
    let (answer, token) = handshake(true).await;
    assert!(
        !token,
        "the re-mint loop returned a candidate a revocation marker names (answer {answer:?})"
    );
    // ⚠ No specification defines a code for *"every candidate is revoked"*, so
    // this is §3.3's `500` default, the pair a handshake failure that is not a
    // storage refusal answers. Asserted as the PAIR so a change is seen.
    assert_eq!(
        answer.as_ref().map(|(s, c)| (*s, c.as_deref())),
        Some((500, Some("internal_error"))),
        "a handshake with no clear candidate is refused"
    );
}

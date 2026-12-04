//! ⛔ **A serving peer that dials sends `grant` with at least its floor**
//! (core §4.4, *Both ends grant by one rule*, `0.8.3.26`; arch A-25i-3, which
//! ruled that the sentence binds every kernel and that SIGNALING §6.5 (b)'s
//! post-handshake delivery does not release one).
//!
//! This peer dialed with no `grant` for as long as the sentence has been
//! landed: the dialer's capability went out only as §6.5 (b)'s reciprocal
//! frame, after the handshake, and only on a rendezvous. go's
//! `handshake_token_the_dialer_replaced_is_revoked` read INCONCLUSIVE here for
//! that reason (go `-25-m`).
//!
//! The responder below is a bare one: it runs the channel, sends its first
//! frame, and reads the `authenticate` the real dial path writes — so the row
//! asserts on **the bytes the dialer sent**, not on a slot it wrote.

use entity_crypto::{IdentityKeypair, Keypair};
use entity_hash::HASH_ALGORITHM_SHA256;
use entity_peer::PeerBuilder;
use entity_protocol::{
    build_responder_first_frame, default_advertised_hash_formats, default_advertised_key_types,
    default_advertised_protocols, hello_timestamp_now, minted_for, AuthenticateData, HelloData,
};
use entity_wire::{decode_envelope, encode_envelope, read_frame, write_frame};

/// Run the dial against a bare responder; return the `authenticate` it read.
async fn the_authenticate_a_dialer_sends(
    serving: bool,
) -> (entity_entity::Envelope, String, entity_entity::Entity) {
    let responder_keypair = IdentityKeypair::from(Keypair::from_seed([0x5d; 32]));
    let responder_identity = responder_keypair.peer_entity().unwrap();

    let dialer = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x5e; 32]))
        .build()
        .unwrap();
    let shared = dialer.shared();
    dialer.start_engines(&shared);
    let dialer_pid = shared.peer_id.to_string();

    let (a, b) = tokio::io::duplex(1 << 20);
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);

    let responder = tokio::spawn(async move {
        let link = entity_peer::session_link::respond_any(
            Box::new(br),
            Box::new(bw),
            entity_peer::session_link::Accepting {
                plain: false,
                tls13: false,
            },
        )
        .await
        .expect("the responder establishes");
        let hello = HelloData {
            peer_id: responder_keypair.peer_id().to_string(),
            protocols: default_advertised_protocols(),
            hash_formats: default_advertised_hash_formats(HASH_ALGORITHM_SHA256),
            key_types: default_advertised_key_types(),
            timestamp: hello_timestamp_now(),
            skew_ms: None,
        };
        let first =
            build_responder_first_frame(&responder_keypair, &link.binding, &hello, link.channel)
                .unwrap();
        let (mut reader, mut writer) = (link.reader, link.writer);
        write_frame(&mut writer, &encode_envelope(&first))
            .await
            .unwrap();
        let bytes = read_frame(&mut reader, 1 << 24)
            .await
            .expect("the dialer sends authenticate");
        decode_envelope(&bytes).expect("authenticate decodes")
    });

    let conn = entity_peer::transport::Connection {
        reader: Box::new(ar),
        writer: Box::new(aw),
        remote_addr: "duplex".into(),
        transport_type: "memory",
    };
    let reentry = serving.then(|| shared.clone());
    let dial = tokio::spawn(async move {
        // The responder never answers; the dial's outcome is not the subject.
        let _ = entity_peer::remote::perform_connect_with_dispatch(
            conn,
            &shared.keypair,
            HASH_ALGORITHM_SHA256,
            reentry,
            false,
            "ecs",
        )
        .await;
    });
    let auth = tokio::time::timeout(std::time::Duration::from_secs(20), responder)
        .await
        .expect("the responder reads authenticate in time")
        .expect("join");
    dial.abort();
    (auth, dialer_pid, responder_identity)
}

fn grant_of(auth: &entity_entity::Envelope) -> Option<entity_hash::Hash> {
    let params = auth
        .included
        .values()
        .find(|e| e.entity_type == entity_types::TYPE_AUTHENTICATE)
        .expect("authenticate params ride in included");
    AuthenticateData::from_entity(params)
        .expect("the declaration decodes")
        .grant
}

#[tokio::test]
async fn a_serving_dialer_s_authenticate_carries_a_grant_the_dialer_minted_for_the_responder() {
    let (auth, dialer_pid, responder_identity) = the_authenticate_a_dialer_sends(true).await;
    let token = grant_of(&auth).expect(
        "core §4.4: a serving peer that dials sends `grant` with at least its floor — \
         the authenticate carried none",
    );
    assert!(
        auth.included.contains_key(&token),
        "the granted token travels in authenticate's `included`"
    );
    // ⭐ The predicate the responder's own sender check asks (§1.4): rooted in
    // the dialer, a single signature, granted to the responder's identity. The
    // grantee's `system/peer` is the responder's own, which it holds; the
    // dialer's identity and the token's signature ride in `included`.
    let mut bundle = auth.included.clone();
    bundle.insert(responder_identity.content_hash, responder_identity.clone());
    assert!(
        minted_for(
            &token,
            &bundle,
            &dialer_pid,
            &responder_identity.content_hash
        ),
        "the carried grant verifies as the dialer's, for the responder, from \
         authenticate's bytes alone"
    );
}

/// Control: a dialer with no dispatch stack serves nothing here, and sends no
/// `grant` — so the row above is the serving dialer's mint, not a constant.
#[tokio::test]
async fn a_dialer_that_serves_nothing_sends_no_grant() {
    let (auth, _, _) = the_authenticate_a_dialer_sends(false).await;
    assert_eq!(grant_of(&auth), None);
}

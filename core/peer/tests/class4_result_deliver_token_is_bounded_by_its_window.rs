//! Class 4 (go 11-06-b §3 row 4; CONTINUATION §3.6a `[MUST]`): the result
//! `deliver_token` expires no later than the dispatch window it is minted in,
//! and an ended window mints nothing. `generate_deliver_token` — what the
//! dispatch called — minted with no `expires_at` at all.

#![cfg(not(target_arch = "wasm32"))]

use entity_crypto::{IdentityKeypair, Keypair};
use entity_hash::Hash;
use entity_peer::remote::{generate_result_deliver_token, DELIVER_TOKEN_LIFETIME_MS};

fn now_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn expiry(window_end: Option<u64>) -> Result<Option<u64>, String> {
    let kp = IdentityKeypair::Ed25519(Keypair::from_seed([0x72; 32]));
    generate_result_deliver_token(
        &kp,
        Hash::compute("test", b"servicing"),
        "/x/system/inbox/a",
        "receive",
        window_end,
    )
    .map(|p| {
        entity_capability::CapabilityToken::from_entity(&p.deliver_token)
            .unwrap()
            .expires_at
    })
    .map_err(|e| e.to_string())
}

#[test]
fn the_token_expires_with_its_window_and_an_ended_window_mints_nothing() {
    let t0 = now_ms();
    let soon = t0 + 5_000;
    assert_eq!(
        expiry(Some(soon)),
        Ok(Some(soon)),
        "inside the window: its end"
    );

    let unbounded = expiry(None).unwrap().expect("never unbounded");
    assert!(
        unbounded >= t0 + DELIVER_TOKEN_LIFETIME_MS
            && unbounded <= now_ms() + DELIVER_TOKEN_LIFETIME_MS,
        "a window with no end: the lifetime cap"
    );
    let far = t0 + 10 * DELIVER_TOKEN_LIFETIME_MS;
    assert!(
        expiry(Some(far)).unwrap().unwrap() < far,
        "the cap binds a long window too"
    );

    assert!(
        expiry(Some(t0.saturating_sub(1))).is_err(),
        "an ended window mints nothing"
    );
}

/// ⛔ G-09a-1 (CONTINUATION §3.6a: one path, one operation): a `deliver_to`
/// naming a pattern mints no result token. Install refuses it first; this is
/// the mint's own refusal, for a continuation that reached dispatch anyway.
#[test]
fn a_deliver_to_naming_a_pattern_mints_no_token() {
    let kp = IdentityKeypair::Ed25519(Keypair::from_seed([0x72; 32]));
    let mint = |uri: &str, op: &str| {
        generate_result_deliver_token(&kp, Hash::compute("test", b"servicing"), uri, op, None)
    };
    assert!(
        mint("/x/system/inbox/*", "receive").is_err(),
        "a path pattern"
    );
    assert!(
        mint("/x/system/inbox/a", "*").is_err(),
        "an operation pattern"
    );
    assert!(
        mint("/x/system/inbox/a", "receive").is_ok(),
        "control: one literal"
    );
}

//! X-12 — a mint at a caller's request is judged in the frame its grant was
//! written in (`POST-0.8.3.31-A` DRAFT 2 §1, §5.5a surface 4):
//! `canon(new, P) ⊆ canon(L, granter(L))`.
//!
//! These are `AUTHZ-MINT-FOREIGN-GRANTER-SUBSET-1`'s arms (DRAFT 2 §5) driven
//! against the one function every mint site calls, [`mint_within_presented`].
//! The sites' own rows live with their handlers; this file pins the arithmetic.
//!
//! ⚠ **Every arm that is 403 here was 200 under the local-both reading this
//! tree shipped, or the reverse** — A and B fail it in opposite directions,
//! which is why both are here: a row failing one way passes a wrong rule that
//! fails the other way.

use std::collections::HashMap;

use entity_capability::{
    mint_within_presented, CapabilityToken, GrantEntry, Granter, IdScope, PathScope,
};
use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_hash::Hash;

struct World {
    p: String,
    p_identity: Hash,
    x: String,
    x_identity: Hash,
    included: HashMap<Hash, Entity>,
}

fn world() -> World {
    let p = Keypair::from_seed([0x51; 32]);
    let x = Keypair::from_seed([0x52; 32]);
    let x_entity = x.peer_entity().unwrap();
    let x_identity = x_entity.content_hash;
    let mut included = HashMap::new();
    included.insert(x_identity, x_entity);
    World {
        p: p.peer_id().to_string(),
        p_identity: p.peer_entity().unwrap().content_hash,
        x: x.peer_id().to_string(),
        x_identity,
        included,
    }
}

fn grant(include: &[&str], exclude: &[&str]) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["*".into()]),
        resources: PathScope::with_exclude(
            include.iter().map(|s| s.to_string()).collect(),
            exclude.iter().map(|s| s.to_string()).collect(),
        ),
        operations: IdScope::new(vec!["*".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

fn token(granter: Hash, g: GrantEntry) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants: vec![g],
        granter: Granter::Single(granter),
        grantee: Hash::compute("test", b"C"),
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

/// `mint_within_presented(ask, L)` at P, with X's identity in `included`.
fn admits(w: &World, presented: &CapabilityToken, ask: GrantEntry) -> bool {
    let minted = token(w.p_identity, ask);
    mint_within_presented(&minted, presented, &w.p, &w.p_identity, |h| {
        w.included.get(h)
    })
}

#[test]
fn arms_a_to_b_double_prime_under_xs_leaf_data_star() {
    let w = world();
    let l = token(w.x_identity, grant(&["data/*"], &[]));
    let (p, x) = (&w.p, &w.x);
    // A — the escalation: local-both minted `/{P}/data/*`, which nobody held.
    assert!(!admits(&w, &l, grant(&["data/*"], &[])), "A");
    assert!(
        !admits(&w, &l, grant(&[&format!("/{p}/data/*")], &[])),
        "A′"
    );
    // B — the false refusal local-both gave.
    assert!(
        admits(&w, &l, grant(&[&format!("/{x}/data/sub/*")], &[])),
        "B"
    );
    assert!(admits(&w, &l, grant(&[&format!("/{x}/data/*")], &[])), "B′");
    assert!(!admits(&w, &l, grant(&["data/sub/*"], &[])), "B″");
}

#[test]
fn arm_c_a_leaf_naming_this_peer_absolutely_covers_a_relative_ask() {
    let w = world();
    let l = token(w.x_identity, grant(&[&format!("/{}/data/*", w.p)], &[]));
    assert!(admits(&w, &l, grant(&["data/*"], &[])), "C");
}

#[test]
fn arm_d_a_root_this_peer_granted_is_read_in_this_peers_frame() {
    // No `system/peer` for P is in `included`: a capability this peer granted
    // is framed by `local_identity_hash`, never by a lookup that would refuse.
    let w = world();
    let l = token(w.p_identity, grant(&["data/*"], &[]));
    assert!(admits(&w, &l, grant(&["data/*"], &[])), "D");
}

#[test]
fn arm_e_a_wildcard_does_not_short_circuit_the_frame() {
    let w = world();
    let l = token(w.x_identity, grant(&["*"], &[]));
    assert!(!admits(&w, &l, grant(&["*"], &[])), "E");
}

#[test]
fn arm_f_catches_the_callers_frame_reading() {
    let w = world();
    let l = token(w.x_identity, grant(&[&format!("/{}/data/*", w.x)], &[]));
    assert!(!admits(&w, &l, grant(&["data/*"], &[])), "F");
}

#[test]
fn arm_g_the_frame_is_the_leafs_granter_not_a_root_or_mid_link() {
    // Root `/*/data/*`, X₁→X₂ `/*/data/*`, leaf X₂→C `data/*`. Only the leaf is
    // presented to the mint; its granter is X₂, so `/{X₁}/data/*` is outside.
    let w = world();
    let x1 = Keypair::from_seed([0x53; 32]).peer_id().to_string();
    let l = token(w.x_identity, grant(&["data/*"], &[]));
    assert!(
        !admits(&w, &l, grant(&[&format!("/{x1}/data/*")], &[])),
        "G"
    );
}

#[test]
fn arm_h_excludes_are_read_in_their_own_frame() {
    let w = world();
    let l = token(w.x_identity, grant(&["/*/*"], &["data/*"]));
    let (p, x) = (&w.p, &w.x);
    assert!(
        !admits(&w, &l, grant(&["/*/*"], &[&format!("/{p}/data/*")])),
        "H: an exclude of /{{P}}/data/* does not inherit X's /{{X}}/data/*"
    );
    assert!(
        admits(&w, &l, grant(&["/*/*"], &[&format!("/{x}/data/*")])),
        "H control"
    );
}

#[test]
fn an_unresolvable_granter_refuses_rather_than_defaulting_to_this_peer() {
    // X's identity is NOT in `included`. Defaulting the frame to P is exactly
    // the local-both reading, so it must refuse — and arm B's ask, which X's
    // frame admits, is the one that shows it is the frame and not the scope.
    let mut w = world();
    w.included.clear();
    let l = token(w.x_identity, grant(&["data/*"], &[]));
    assert!(!admits(
        &w,
        &l,
        grant(&[&format!("/{}/data/sub/*", w.x)], &[])
    ));
    assert!(!admits(&w, &l, grant(&["data/*"], &[])));
}

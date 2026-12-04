//! ⛔ **A child capability link is authored in its PARENT's format** (R-23a-2
//! (a), ruled before the tag; §5.5's freeze: a chain has one format).
//!
//! Every child mint — `mint_reattenuated`, CAPABILITY and ROLE `delegate`,
//! ROLE's derived token — went through `CapabilityToken::to_entity()`, which
//! authored under the HOME. A chain whose parent another peer authored at
//! another format therefore produced a child the verifier refuses
//! (`CapabilityFormatCodeMismatch`), here and at every peer it was presented
//! to. The rule now lives in the constructor, so every one of those sites
//! takes it without a call-site change.
//!
//! The process home is the default (SHA-256) throughout; the parent is the
//! one authored elsewhere, at SHA-384.

use std::collections::BTreeMap;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_hash::{Hash, HASH_ALGORITHM_SHA256, HASH_ALGORITHM_SHA384};

fn grants() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }]
}

fn token(granter: Hash, grantee: Hash, parent: Option<Hash>) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants: grants(),
        granter: Granter::Single(granter),
        grantee,
        parent,
        created_at: 1,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

fn sign(kp: &Keypair, signer: &Entity, target: &Hash) -> Entity {
    entity_types::SignatureData {
        target: *target,
        signer: signer.content_hash,
        signature: kp.sign(&target.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap()
}

#[test]
fn the_constructor_authors_a_child_in_its_parents_format_and_refuses_another() {
    let a = Hash::compute("test", b"a");
    let b = Hash::compute("test", b"b");
    let root = token(a, b, None);
    assert_eq!(
        root.to_entity().unwrap().content_hash.format_code(),
        HASH_ALGORITHM_SHA256,
        "a root takes the home"
    );
    let parent = root.to_entity_with_format(HASH_ALGORITHM_SHA384).unwrap();
    let child = token(b, a, Some(parent.content_hash));
    assert_eq!(
        child.to_entity().unwrap().content_hash.format_code(),
        HASH_ALGORITHM_SHA384,
        "a child of a SHA-384 parent is SHA-384 at a SHA-256 home"
    );
    assert!(
        child.to_entity_with_format(HASH_ALGORITHM_SHA256).is_err(),
        "a child authored under a format other than its parent's is refused where it is built"
    );
}

/// `mint_reattenuated` (the CONTINUATION standing leg's child mint) over a
/// SHA-384 parent: the child is SHA-384, its signature targets it, and the
/// two-link chain verifies. Before, the child was SHA-256 and the chain was
/// refused `CapabilityFormatCodeMismatch`.
#[test]
fn a_reattenuated_child_of_a_non_home_parent_verifies() {
    let kp_root = Keypair::from_seed([0x51; 32]);
    let kp_mid = Keypair::from_seed([0x52; 32]);
    let root_id = kp_root.peer_entity().unwrap();
    let mid_id = kp_mid.peer_entity().unwrap();
    let leaf_grantee = Keypair::from_seed([0x53; 32]).peer_entity().unwrap();

    let parent = token(root_id.content_hash, mid_id.content_hash, None)
        .to_entity_with_format(HASH_ALGORITHM_SHA384)
        .unwrap();
    let parent_sig = sign(&kp_root, &root_id, &parent.content_hash);
    let (child, child_sig) = entity_capability::mint_reattenuated(
        &kp_mid,
        &mid_id,
        leaf_grantee.content_hash,
        &parent,
        grants(),
        2,
        None,
    )
    .unwrap();
    assert_eq!(child.content_hash.format_code(), HASH_ALGORITHM_SHA384);

    let included: BTreeMap<Hash, Entity> = [
        &root_id,
        &mid_id,
        &leaf_grantee,
        &parent,
        &parent_sig,
        &child,
        &child_sig,
    ]
    .into_iter()
    .map(|e| (e.content_hash, e.clone()))
    .collect();
    let root_pid = kp_root.peer_id().to_string();
    let _record_step = entity_protocol::verify_capability_chain_structure(
        &child.content_hash,
        &included,
        &entity_protocol::LocalPeer::new(
            &root_pid,
            root_id.content_hash,
            entity_protocol::Issuance::TheFramePeers,
        ),
    )
    .expect("a child authored in its parent's format verifies");
}

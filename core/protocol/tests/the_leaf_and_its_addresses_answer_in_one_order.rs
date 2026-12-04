//! ⛔ **`-41-B` G4, `-41-C` G10 and G11: the hashes a chain step resolves
//! answer in one order, and the format test reaches only a hash that decodes.**
//!
//! Every row asserts the wire PAIR (`status`, `code`), never the status alone,
//! and the order rows drive inputs that fail two steps (`AGENTS.md`: an order
//! row must fail two steps).
//!
//! What this replaced: four of these inputs left `CapabilityToken::from_entity`
//! as a decode error and answered `400 verification_failed`, a code §3.3 does
//! not define (go `-30-d` §3), and an unrun-format `author`/`capability` was
//! member types' `400 invalid_request`, a failure against `0.8.3.41`.

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_entity::{Entity, Envelope};
use entity_hash::Hash;
use entity_protocol::{LocalPeer, ProtocolError};
use entity_types::{PeerData, SignatureData};

struct Id {
    kp: Keypair,
    entity: Entity,
    hash: Hash,
    peer_id: String,
}

fn id(seed: u8) -> Id {
    let mut bytes = [0u8; 32];
    bytes[0] = seed;
    bytes[1] = seed.wrapping_mul(11);
    let kp = Keypair::from_seed(bytes);
    let peer_id = kp.peer_id().to_string();
    let entity = PeerData {
        public_key: kp.public_key_bytes().to_vec(),
        key_type: "ed25519".into(),
    }
    .to_entity()
    .unwrap();
    let hash = entity.content_hash;
    Id {
        kp,
        entity,
        hash,
        peer_id,
    }
}

fn sign(kp: &Keypair, signer: Hash, target: Hash) -> Entity {
    SignatureData {
        target,
        signer,
        signature: kp.sign(&target.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap()
}

fn frame(id: &Id) -> LocalPeer<'_> {
    LocalPeer::new(&id.peer_id, id.hash, entity_protocol::Issuance::Records)
}

fn grants() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["/*/*".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::all(),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    }]
}

/// A reserved format code every peer refuses (§1.2), at a 33-byte width, so it
/// decodes and is under a format nobody runs.
fn unrun() -> Vec<u8> {
    [vec![0x02u8], vec![0xabu8; 32]].concat()
}

/// A leaf granted by `local` to `grantee`, with `parent` — then one member
/// replaced by raw CBOR (`None`: removed), which `CapabilityToken` cannot spell.
fn leaf_with(
    local: &Id,
    grantee: Hash,
    parent: Option<Hash>,
    raw: Option<(&str, Option<ciborium::Value>)>,
) -> Entity {
    let base = CapabilityToken {
        minted_under: None,
        grants: grants(),
        granter: Granter::Single(local.hash),
        grantee,
        parent,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
    .to_entity()
    .unwrap();
    let Some((key, value)) = raw else {
        return base;
    };
    let v: ciborium::Value = ciborium::from_reader(base.data.as_slice()).unwrap();
    let mut map = v.into_map().unwrap();
    map.retain(|(k, _)| k.as_text() != Some(key));
    if let Some(value) = value {
        map.push((ciborium::Value::Text(key.into()), value));
    }
    Entity::new(
        "system/capability/token",
        entity_ecf::to_ecf(&ciborium::Value::Map(map)),
    )
    .unwrap()
}

/// An EXECUTE whose `author` and `capability` are raw bytes.
fn execute(local: &Id, author: Vec<u8>, capability: Vec<u8>) -> Entity {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("author"), entity_ecf::Value::Bytes(author)),
        (
            entity_ecf::text("capability"),
            entity_ecf::Value::Bytes(capability),
        ),
        (entity_ecf::text("operation"), entity_ecf::text("get")),
        (entity_ecf::text("request_id"), entity_ecf::text("r1")),
        (
            entity_ecf::text("uri"),
            entity_ecf::text(format!("entity://{}/data/x", local.peer_id)),
        ),
    ]));
    Entity::new("system/protocol/execute", data).unwrap()
}

/// A request by `holder` presenting `cap` (signed by `local`), carrying
/// `extra`; `sign_root` false leaves the author's signature out.
fn request(local: &Id, holder: &Id, cap: &Entity, sign_root: bool, extra: Vec<Entity>) -> Envelope {
    let exec = execute(
        local,
        holder.hash.to_bytes().to_vec(),
        cap.content_hash.to_bytes().to_vec(),
    );
    let mut env = Envelope::new(exec.clone());
    if sign_root {
        env.include(sign(&holder.kp, holder.hash, exec.content_hash));
    }
    for e in [
        local.entity.clone(),
        holder.entity.clone(),
        cap.clone(),
        sign(&local.kp, local.hash, cap.content_hash),
    ]
    .into_iter()
    .chain(extra)
    {
        env.include(e);
    }
    env
}

fn pair(r: Result<impl std::fmt::Debug, ProtocolError>) -> (u32, &'static str) {
    let e = r.expect_err("refused");
    (e.wire_status_code(), e.wire_error_code_or_default())
}

/// G10-a: a leaf `grantee` that is absent, `h'00'`, `ZERO_HASH` or `h'02'` (a
/// code with no digest) is `401 unresolvable_grantee`, each — never the
/// `400 verification_failed` a decode error answered. **Control:** the
/// holder's own hash verifies.
#[test]
fn g10_a_leaf_grantee_that_is_not_well_formed_is_401() {
    let (local, holder) = (id(1), id(2));
    for (label, value) in [
        ("absent", None),
        ("h'00'", Some(ciborium::Value::Bytes(vec![0]))),
        (
            "ZERO_HASH",
            Some(ciborium::Value::Bytes(Hash::zero().to_bytes().to_vec())),
        ),
        ("h'02'", Some(ciborium::Value::Bytes(vec![2]))),
    ] {
        let cap = leaf_with(&local, holder.hash, None, Some(("grantee", value)));
        let env = request(&local, &holder, &cap, true, vec![]);
        assert_eq!(
            pair(entity_protocol::verify_request(&env, &frame(&local))),
            (401, "unresolvable_grantee"),
            "G10-a {label}"
        );
    }
    let cap = leaf_with(&local, holder.hash, None, None);
    let env = request(&local, &holder, &cap, true, vec![]);
    entity_protocol::verify_request(&env, &frame(&local)).expect("CONTROL: verifies");
}

/// G4: a leaf `grantee` under a format this peer does not run is the NAMED
/// `400`, at the chain step, before its comparison with `author`.
#[test]
fn g4_a_leaf_grantee_under_an_unrun_format_is_named() {
    let (local, holder) = (id(3), id(4));
    let cap = leaf_with(
        &local,
        holder.hash,
        None,
        Some(("grantee", Some(ciborium::Value::Bytes(unrun())))),
    );
    let env = request(&local, &holder, &cap, true, vec![]);
    assert_eq!(
        pair(entity_protocol::verify_request(&env, &frame(&local))),
        (400, "unsupported_content_hash_format")
    );
}

/// G4-a (a), (b): an `author`, then a `capability`, under `0x02` at its 33-byte
/// width is `400 unsupported_content_hash_format` — not member types'
/// `400 invalid_request` and not `401` (a lookup and a miss).
///
/// ⛔ **The order half:** `capability` is refused at the CHAIN step, so a
/// request whose author signature does not verify answers the signature
/// step's `401` first. Fails two steps; one answer.
#[test]
fn g4_a_an_unrun_author_or_capability_is_named_at_its_own_step() {
    let (local, holder) = (id(5), id(6));
    let exec = execute(&local, unrun(), Hash::zero().to_bytes().to_vec());
    let env = Envelope::new(exec);
    assert_eq!(
        pair(entity_protocol::verify_request(&env, &frame(&local))),
        (400, "unsupported_content_hash_format"),
        "G4-a (a): `author`, at the signature step"
    );

    for (signed, want) in [
        (true, (400, "unsupported_content_hash_format")),
        (false, (401, "authentication_failed")),
    ] {
        let exec = execute(&local, holder.hash.to_bytes().to_vec(), unrun());
        let mut env = Envelope::new(exec.clone());
        if signed {
            env.include(sign(&holder.kp, holder.hash, exec.content_hash));
        }
        env.include(holder.entity.clone());
        assert_eq!(
            pair(entity_protocol::verify_request(&env, &frame(&local))),
            want,
            "G4-a (b): `capability`, at the chain step (author signed: {signed})"
        );
    }
}

/// G4-a (c), (e): the leaf's `parent` under `0x02` is the named `400` where
/// collection reaches it; a `parent` of `h'02'` (no digest) does not decode and
/// is the chain step's `403 capability_denied` — never the named code, and
/// never read as a root.
#[test]
fn g4_a_the_leafs_parent_is_named_or_malformed_where_collection_reaches_it() {
    let (local, holder) = (id(7), id(8));
    for (label, bytes, want) in [
        (
            "(c) 0x02 at 33 bytes",
            unrun(),
            (400, "unsupported_content_hash_format"),
        ),
        ("(e) h'02'", vec![2u8], (403, "capability_denied")),
    ] {
        let cap = leaf_with(
            &local,
            holder.hash,
            None,
            Some(("parent", Some(ciborium::Value::Bytes(bytes)))),
        );
        let env = request(&local, &holder, &cap, true, vec![]);
        assert_eq!(
            pair(entity_protocol::verify_request(&env, &frame(&local))),
            want,
            "G4-a {label}"
        );
    }
}

/// G11-a (c): a leaf with NO grantee whose `parent` is not carried fails two
/// steps — the grantee test and collection — and the grantee test wins: `401`,
/// never collection's `403`. **Control:** the same leaf with its grantee is the
/// collection refusal, so the `401` is the order and not the input.
#[test]
fn g11_the_grantee_test_precedes_collection() {
    let (local, holder) = (id(9), id(10));
    let phantom = Hash::compute("system/capability/token", b"not carried");
    let cap = leaf_with(&local, holder.hash, Some(phantom), Some(("grantee", None)));
    let env = request(&local, &holder, &cap, true, vec![]);
    assert_eq!(
        pair(entity_protocol::verify_request(&env, &frame(&local))),
        (401, "unresolvable_grantee"),
        "G11 (c): the grantee test first"
    );

    let cap = leaf_with(&local, holder.hash, Some(phantom), None);
    let env = request(&local, &holder, &cap, true, vec![]);
    assert_eq!(
        pair(entity_protocol::verify_request(&env, &frame(&local))),
        (403, "capability_denied"),
        "CONTROL: with its grantee, collection refuses the uncarried parent"
    );
}

// ---------------------------------------------------------------------------
// `-41-B` G4 DRAFT 7, arms (f)–(h): every address INSIDE the chain
// ---------------------------------------------------------------------------

fn bytes(h: Hash) -> ciborium::Value {
    ciborium::Value::Bytes(h.to_bytes().to_vec())
}

/// A link with every member set; `granter`/`grantee` as raw CBOR so an unrun
/// format (which `Hash` cannot hold) can be spelled.
fn link(
    granter: ciborium::Value,
    grantee: ciborium::Value,
    parent: Option<Hash>,
    minted_under: Option<Hash>,
) -> Entity {
    let base = CapabilityToken {
        minted_under,
        grants: grants(),
        granter: Granter::Single(Hash::zero()),
        grantee: Hash::zero(),
        parent,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
    .to_entity()
    .unwrap();
    let v: ciborium::Value = ciborium::from_reader(base.data.as_slice()).unwrap();
    let mut map = v.into_map().unwrap();
    map.retain(|(k, _)| !matches!(k.as_text(), Some("granter" | "grantee")));
    map.push((ciborium::Value::Text("granter".into()), granter));
    map.push((ciborium::Value::Text("grantee".into()), grantee));
    Entity::new(
        "system/capability/token",
        entity_ecf::to_ecf(&ciborium::Value::Map(map)),
    )
    .unwrap()
}

/// A two-link chain at `local`: a root `local → mid` (its members replaceable)
/// and a leaf `mid → holder` under it, both signed. Returns `(leaf, extra)`.
fn two_links(
    local: &Id,
    mid: &Id,
    holder: &Id,
    root_granter: ciborium::Value,
    root_grantee: ciborium::Value,
    root_parent: Option<Hash>,
    leaf_minted_under: Option<Hash>,
) -> (Entity, Vec<Entity>) {
    let root = link(root_granter, root_grantee, root_parent, None);
    let leaf = link(
        bytes(mid.hash),
        bytes(holder.hash),
        Some(root.content_hash),
        leaf_minted_under,
    );
    let extra = vec![
        mid.entity.clone(),
        sign(&local.kp, local.hash, root.content_hash),
        sign(&mid.kp, mid.hash, leaf.content_hash),
        root,
    ];
    (leaf, extra)
}

/// G4-a (f): a single-sig `granter` under `0x02` at the LEAF is the named
/// `400` — it was a decode failure, the walker's `Unreachable`, `403`.
/// **Control:** the same leaf granted by `local` verifies (G10-a's control).
#[test]
fn g4_a_f_a_leaf_granter_under_an_unrun_format_is_named() {
    let (local, holder) = (id(11), id(12));
    let cap = leaf_with(
        &local,
        holder.hash,
        None,
        Some(("granter", Some(ciborium::Value::Bytes(unrun())))),
    );
    let env = request(&local, &holder, &cap, true, vec![]);
    assert_eq!(
        pair(entity_protocol::verify_request(&env, &frame(&local))),
        (400, "unsupported_content_hash_format")
    );
}

/// G4-a (f) at an interior link, and (g): an interior `granter`, then an
/// interior `grantee`, under `0x02` is the named `400`. **Control:** the same
/// two links, well-formed, verify — so the refusal is the address.
#[test]
fn g4_a_f_g_an_interior_granter_or_grantee_under_an_unrun_format_is_named() {
    let (local, mid, holder) = (id(13), id(14), id(15));
    let u = || ciborium::Value::Bytes(unrun());
    for (label, granter, grantee) in [
        ("(f) interior granter", u(), bytes(mid.hash)),
        ("(g) interior grantee", bytes(local.hash), u()),
    ] {
        let (leaf, extra) = two_links(&local, &mid, &holder, granter, grantee, None, None);
        let env = request(&local, &holder, &leaf, true, extra);
        assert_eq!(
            pair(entity_protocol::verify_request(&env, &frame(&local))),
            (400, "unsupported_content_hash_format"),
            "G4-a {label}"
        );
    }
    let (leaf, extra) = two_links(
        &local,
        &mid,
        &holder,
        bytes(local.hash),
        bytes(mid.hash),
        None,
        None,
    );
    let env = request(&local, &holder, &leaf, true, extra);
    entity_protocol::verify_request(&env, &frame(&local)).expect("CONTROL: the chain verifies");
}

/// ⛔ **G11's order, two steps each: collection, then `minted_under`, then the
/// format of an address inside a link.** An interior `grantee` under `0x02`
/// whose link's `parent` is not carried is collection's `403` (it was the
/// named `400` when the decode refused it, ahead of the walk); with the leaf
/// carrying `minted_under` it is C-10's `403`. Each input alone is (g)'s
/// `400` above, so the `403` is the order.
#[test]
fn g11_collection_and_minted_under_precede_an_interior_format_test() {
    let (local, mid, holder) = (id(16), id(17), id(18));
    let phantom = Hash::compute("system/capability/token", b"not carried");
    let u = || ciborium::Value::Bytes(unrun());
    for (label, root_parent, minted_under) in [
        ("collection: an uncarried parent", Some(phantom), None),
        ("C-10: minted_under on the leaf", None, Some(phantom)),
    ] {
        let (leaf, extra) = two_links(
            &local,
            &mid,
            &holder,
            bytes(local.hash),
            u(),
            root_parent,
            minted_under,
        );
        let env = request(&local, &holder, &leaf, true, extra);
        assert_eq!(
            pair(entity_protocol::verify_request(&env, &frame(&local))),
            (403, "capability_denied"),
            "{label} precedes the interior grantee's format test"
        );
    }
}

/// G4-a (h): a K-of-N root whose threshold is MET and whose `signers` also
/// lists an identity under `0x02` that signed nothing — listed first, then
/// last — is the named `400` both times: **every listed signer is tested,
/// whatever count the threshold has reached** (M4's loop `break`s, so a test
/// on lookup answered by list order). **Control:** the third signer a
/// well-formed identity that signed nothing, admitted — the threshold is met.
#[test]
fn g4_a_h_every_listed_signer_is_tested_whatever_the_count() {
    let (local, holder, third) = (id(19), id(20), id(21));
    let multi = |signers: Vec<ciborium::Value>| {
        ciborium::Value::Map(vec![
            (ciborium::Value::Text("audience".into()), bytes(local.hash)),
            (
                ciborium::Value::Text("signers".into()),
                ciborium::Value::Array(signers),
            ),
            (
                ciborium::Value::Text("threshold".into()),
                ciborium::Value::Integer(2.into()),
            ),
        ])
    };
    let u = || ciborium::Value::Bytes(unrun());
    let cases = [
        (
            "first",
            vec![u(), bytes(local.hash), bytes(holder.hash)],
            true,
        ),
        (
            "last",
            vec![bytes(local.hash), bytes(holder.hash), u()],
            true,
        ),
        (
            "CONTROL",
            vec![bytes(local.hash), bytes(holder.hash), bytes(third.hash)],
            false,
        ),
    ];
    for (label, signers, refused) in cases {
        let root = link(multi(signers), bytes(holder.hash), None, None);
        let co_signature = sign(&holder.kp, holder.hash, root.content_hash);
        let env = request(&local, &holder, &root, true, vec![co_signature]);
        let r = entity_protocol::verify_request(&env, &frame(&local));
        if refused {
            assert_eq!(
                pair(r),
                (400, "unsupported_content_hash_format"),
                "G4-a (h): the unrun signer listed {label}"
            );
        } else {
            r.expect("CONTROL: the threshold is met by two carried signatures");
        }
    }
}

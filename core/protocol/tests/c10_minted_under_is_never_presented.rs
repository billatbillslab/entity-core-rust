//! ⛔ **The gate for B C-10 — `minted_under` is S-15 rule 3's link, and a
//! capability carrying it is NEVER PRESENTED** (`PROPOSAL-POST-0.8.3.25-B`
//! C-10, ruled 2026-10-15; §5.2 step 3, one new row in §5.2a).
//!
//! C-10 is **two** changes and this file exists because the first one alone
//! fails *open*:
//!
//! 1. the **rename** — `parent` keeps §5.5's meaning, and the link from a grant
//!    this peer minted at a caller's request to the token that authorized it is
//!    `minted_under`;
//! 2. the **refusal** — a presented capability carrying `minted_under` is
//!    `403 capability_denied`.
//!
//! ⭐ **Why the rename alone is unsafe**, in go's words and reproduced by
//! `a_register_minted_grant_presented_back_is_refused_rather_than_read_as_a_root`
//! below: *before* C-10 a stored grant presented as a `deliver_token` was
//! chain-walked across `parent` and failed linkage, so the path failed closed
//! **by accident**. Rename the field and the walker sees no link at all — the
//! same grant, signed by this peer, verifies as a **root** token, and the
//! registering token is never consulted. One rename turns an accidental
//! fail-closed into a real fail-open.
//!
//! ⚠ **EVERY LINK, not the leaf alone** (C-10 DRAFT 4, go's first reading,
//! confirmed by arch): *"a stored grant reached as an ancestor is still
//! presented."* A leaf-only check passes every row here but
//! `an_ancestor_carrying_minted_under_is_refused_too`, which is the whole
//! reason that row is a pair with its own control.
//!
//! Cross-impl: go's `presented_capability_minted_under_403` and
//! `s15_register_within_caller_is_that_grant` (which asserts `minted_under` is
//! set **and** `parent` is absent).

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

/// ⛔ **ONE clock reading for the whole process, and that is a FIX rather than
/// tidying** (found running the F159 suite, 2026-10-18).
///
/// `root()` and `child()` each called `SystemTime::now()`. A chain is built
/// root-first, so whenever a millisecond ticked between the two calls the
/// child's `expires_at` (`t₂ + 10_000_000`) landed **after** its parent's
/// (`t₁ + 10_000_000`) — and *"a LATER `expires_at` than the parent's is still
/// a widening"* (`core/capability`, §5.6), so the chain failed attenuation.
///
/// ⚠ **The row it broke was a POSITIVE CONTROL**, which is the expensive
/// shape: `the_same_two_link_chain_without_the_field_is_admitted` exists to
/// prove that the ancestor row above measures `minted_under` and not the chain
/// depth. A control that fails intermittently reads as the feature being
/// broken, and a control that is then "fixed" by relaxing it stops controlling
/// anything. Measured at roughly one run in a few hundred — often enough to
/// land in a full-suite run, rare enough to pass every time anybody checked
/// the file on its own, which is exactly how it survived.
fn now_ms() -> u64 {
    static BASE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *BASE.get_or_init(|| {
        web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    })
}

/// A root cap granted by `local` to `holder`. `minted_under` is the parameter
/// under test; `parent` is always `None` here because a root has none.
fn root(local: &Id, holder: &Id, minted_under: Option<Hash>) -> CapabilityToken {
    let now = now_ms();
    CapabilityToken {
        grants: grants(),
        granter: Granter::Single(local.hash),
        grantee: holder.hash,
        parent: None,
        minted_under,
        created_at: now.saturating_sub(1_000),
        expires_at: Some(now + 10_000_000),
        not_before: None,
        delegation_caveats: None,
    }
}

/// A child of `parent_hash`, granted by `holder` to itself (self-attenuation),
/// so the chain has two links and the ancestor is the one carrying the field.
fn child(holder: &Id, parent_hash: Hash, minted_under: Option<Hash>) -> CapabilityToken {
    let now = now_ms();
    CapabilityToken {
        grants: grants(),
        granter: Granter::Single(holder.hash),
        grantee: holder.hash,
        parent: Some(parent_hash),
        minted_under,
        created_at: now.saturating_sub(500),
        expires_at: Some(now + 10_000_000),
        not_before: None,
        delegation_caveats: None,
    }
}

/// Build the EXECUTE envelope presenting `leaf` (plus any further `links` and
/// the identities and signatures each needs), authored by `holder`.
///
/// ⚠ **Every link is signed by its own granter**, so a refusal here is never
/// the signature step standing in for the one under test.
fn envelope_presenting(
    local: &Id,
    holder: &Id,
    leaf: &CapabilityToken,
    ancestors: &[(&Id, CapabilityToken)],
) -> Envelope {
    let leaf_entity = leaf.to_entity().unwrap();
    let leaf_granter = match &leaf.granter {
        Granter::Single(h) if *h == local.hash => &local.kp,
        _ => &holder.kp,
    };
    let leaf_signer = match &leaf.granter {
        Granter::Single(h) => *h,
        _ => unreachable!("single-sig fixtures only"),
    };
    let leaf_sig = sign(leaf_granter, leaf_signer, leaf_entity.content_hash);

    let execute_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("author"),
            entity_ecf::Value::Bytes(holder.hash.to_bytes().to_vec()),
        ),
        (
            entity_ecf::text("capability"),
            entity_ecf::Value::Bytes(leaf_entity.content_hash.to_bytes().to_vec()),
        ),
        (entity_ecf::text("operation"), entity_ecf::text("get")),
        (entity_ecf::text("request_id"), entity_ecf::text("c10")),
        (
            entity_ecf::text("uri"),
            entity_ecf::text(format!("entity://{}/data/x", local.peer_id)),
        ),
    ]));
    let execute = Entity::new("system/protocol/execute", execute_data).unwrap();
    let exec_sig = sign(&holder.kp, holder.hash, execute.content_hash);

    let mut env = Envelope::new(execute);
    for e in [
        local.entity.clone(),
        holder.entity.clone(),
        leaf_entity,
        leaf_sig,
        exec_sig,
    ] {
        env.include(e);
    }
    for (granter, token) in ancestors {
        let e = token.to_entity().unwrap();
        let signer = match &token.granter {
            Granter::Single(h) => *h,
            _ => unreachable!("single-sig fixtures only"),
        };
        let s = sign(&granter.kp, signer, e.content_hash);
        env.include(e);
        env.include(s);
    }
    env
}

fn verify(local: &Id, env: &Envelope) -> Result<(), ProtocolError> {
    let frame = LocalPeer::new(
        &local.peer_id,
        local.hash,
        entity_protocol::Issuance::Records {
            held: &|_| true,
            marked: &|_| false,
        },
    );
    let ctx = entity_protocol::VerifyContext::new(frame);
    entity_protocol::verify_request_staged(env, &ctx).map(|_| ())
}

/// Assert a refusal is C-10's, by **status and code**, not merely by variant.
///
/// ⚠ `AGENTS.md`: *"the two 403 codes are split by whose authority failed"* —
/// this one is the caller's presented chain, so it is `capability_denied` and
/// never `permission_denied`. go's row reads exactly `403`/`capability_denied`,
/// so a seat that refused with the other code would be red there and green on
/// any test that only asserted *some* error.
fn assert_c10_refusal(e: &ProtocolError) {
    assert_eq!(
        e.wire_status_code(),
        403,
        "C-10's refusal is 403 (go's row reads the pair): {e:?}"
    );
    assert_eq!(
        e.wire_error_code_or_default(),
        "capability_denied",
        "C-10's refusal is the CALLER's authority failing, so `capability_denied` and \
         never `permission_denied` (§6.6 item 2): {e:?}"
    );
    assert!(
        e.to_string().contains("minted_under"),
        "the message names the field, because the caller's remedy is to present the \
         token it was minted under instead: {e}"
    );
}

/// ⛔ **The leaf.** A presented capability carrying `minted_under` is refused.
#[test]
fn a_presented_leaf_carrying_minted_under_is_refused() {
    let local = id(11);
    let holder = id(12);
    let authorizer = root(&local, &holder, None).to_entity().unwrap();

    let leaf = root(&local, &holder, Some(authorizer.content_hash));
    let env = envelope_presenting(&local, &holder, &leaf, &[]);

    let e = verify(&local, &env).expect_err("a presented capability carrying the field is refused");
    assert_c10_refusal(&e);
}

/// ⭐ **The control that makes the row above mean something.** The *same* chain
/// with the field absent is admitted — so the refusal is the field's, and not
/// the fixture's signatures, scope or interval.
#[test]
fn the_same_chain_without_the_field_is_admitted() {
    let local = id(11);
    let holder = id(12);
    let leaf = root(&local, &holder, None);
    let env = envelope_presenting(&local, &holder, &leaf, &[]);

    verify(&local, &env).expect(
        "positive control: with no `minted_under` this chain verifies. If this fails the \
         refusal rows above cannot discriminate, exactly as go's probe says of its own \
         control",
    );
}

/// ⛔ **EVERY LINK — an ANCESTOR carrying `minted_under` is refused too**
/// (C-10 DRAFT 4 reading 1).
///
/// ⚠ **This is the row a leaf-only implementation passes everything else on.**
/// The leaf here is clean; the field is on its parent. *"A stored grant reached
/// as an ancestor is still presented, and (b) says it never is."*
#[test]
fn an_ancestor_carrying_minted_under_is_refused_too() {
    let local = id(13);
    let holder = id(14);
    let authorizer = root(&local, &holder, None).to_entity().unwrap();

    // The ROOT carries the field; the leaf is a clean self-attenuated child.
    let dirty_root = root(&local, &holder, Some(authorizer.content_hash));
    let root_hash = dirty_root.to_entity().unwrap().content_hash;
    let leaf = child(&holder, root_hash, None);
    let env = envelope_presenting(&local, &holder, &leaf, &[(&local, dirty_root)]);

    let e = verify(&local, &env).expect_err("an ancestor carrying the field is refused");
    assert_c10_refusal(&e);
}

/// The control for the ancestor row: the same two-link chain, clean.
#[test]
fn the_same_two_link_chain_without_the_field_is_admitted() {
    let local = id(13);
    let holder = id(14);
    let clean_root = root(&local, &holder, None);
    let root_hash = clean_root.to_entity().unwrap().content_hash;
    let leaf = child(&holder, root_hash, None);
    let env = envelope_presenting(&local, &holder, &leaf, &[(&local, clean_root)]);

    verify(&local, &env).expect(
        "positive control: a two-link chain with no `minted_under` verifies, so the \
         ancestor row above measures the field and not the depth",
    );
}

/// ⛔ **THE FAIL-OPEN C-10's SECOND HALF EXISTS FOR, reproduced.**
///
/// This is the exact shape `register` now writes: a grant whose **granter is
/// the local peer**, whose **grantee is the local peer**, with **no `parent`**
/// and `minted_under` naming the caller's token. Signed by this peer, it is a
/// structurally perfect root token.
///
/// ⚠ **Without the refusal this VERIFIES** — the walker sees a root, so the
/// registering token is never consulted and revoking it changes nothing. With
/// the refusal the field is what any verifier reads to say *this was never a
/// bearer credential*.
#[test]
fn a_register_minted_grant_presented_back_is_refused_rather_than_read_as_a_root() {
    let local = id(15);
    let caller = id(16);
    let callers_token = root(&local, &caller, None).to_entity().unwrap();
    let now = now_ms();

    // Byte-for-byte the shape `extensions/handler-ops` mints at `register`.
    let handler_grant = CapabilityToken {
        grants: grants(),
        granter: Granter::Single(local.hash),
        // The grantee is the PEER ITSELF — which is the other half of why such
        // a grant is never presented remotely: presenting it names the wrong
        // grantee anyway.
        grantee: local.hash,
        parent: None,
        minted_under: Some(callers_token.content_hash),
        created_at: now.saturating_sub(1_000),
        expires_at: Some(now + 10_000_000),
        not_before: None,
        delegation_caveats: None,
    };

    // Presented by the peer itself, so `grantee == author` holds and nothing
    // else in the chain can be what refuses it.
    let env = envelope_presenting(&local, &local, &handler_grant, &[]);
    let e = verify(&local, &env).expect_err(
        "a grant minted at a caller's `register`, presented as a capability, is refused. \
         This is the fail-open the rename would have opened: no `parent`, so the walker \
         sees a root this peer signed",
    );
    assert_c10_refusal(&e);
}

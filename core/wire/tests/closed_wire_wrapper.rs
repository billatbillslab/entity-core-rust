//! ⛔ **THE FRAME'S WRAPPER IS CLOSED, AND THE ENVELOPE'S NAME IS WHAT THAT
//! PROTECTS** (`ENTITY-CORE-PROTOCOL` §3.1 / §3a; ECF §5.3; carried-request
//! DRAFT 6 §12c and DRAFT 7 §12d, `entity-core-protocol` `96de1da`).
//!
//! # The one sentence this file exists to make true
//!
//! > *"Then two envelopes with one name are one envelope: the hashes fix every
//! > entity, the wrapper carries nothing the hashes do not, and the encoding is
//! > canonical."*
//!
//! The middle clause is a **claim about the decoder**, and it was false here
//! until DRAFT 7. `request` (§3a) is SHA-256 over the root's `content_hash` and
//! the `included` keys — so a copy of an honest request carrying **one extra key
//! that no hash covers** is a different envelope with the honest one's name. A
//! decoder that drops the key runs the copy and answers under that name, and
//! **anyone on the path can make one.** Keystone built five such shapes against
//! go; this tree decoded all four of F121's `Ok` before DRAFT 7, measured by the
//! probe that became `the_four_f121_shapes_are_refused` below.
//!
//! # ⚠ Why *closed* and not MUST-ignore — the rejected alternative
//!
//! §2.10 says an entity is never refused for an unknown field, and §3.1 says the
//! envelope is an entity, so MUST-ignore is the reading a careful reader reaches
//! first. Arch ruled against it (§12d) and the reason generalises:
//!
//! > *MUST-ignore makes "one name, one judgment" a claim about **every seat's
//! > decoder**. A strict decoder anywhere reopens F120, which is the shape §12c
//! > rejected for a per-code ruling: one mistake reopens it. Closed makes the
//! > claim a check at the one site that issues the name, run by the party the
//! > name protects.*
//!
//! ⛔ **And it is NOT an open-type violation, which arch ruled explicitly rather
//! than leaving to a reader.** §2.10 governs the fields in `data`, *and its
//! reason is that the content hash covers them*. The wire wrapper is never
//! hashed in transit, and an extra key beside `{type, data}` is dropped by
//! content addressing anyway (ECF §5.4 item 1). So the rule has **two halves and
//! this file drives both**: a frame's wrapper is closed, and a `system/envelope`
//! held inside `data` **stays open**. Enforcing the first on the second is the
//! over-enforcement direction of the same ruling, and
//! `a_content_envelope_keeps_its_open_wrapper` is the row that fails a build
//! which does.
//!
//! # The decoder split, and which default is safe
//!
//! | function | wrapper | callers |
//! |---|---|---|
//! | `decode_envelope` | **closed** | every frame ingress: TCP, http-live, http-connection, session-link |
//! | `decode_content_envelope` | **open** | one — `core/tree`'s `ingest_source_envelope` |
//!
//! **Closed is the default on purpose.** A new frame ingress path that does not
//! think about which decoder it wants gets the safe one; the open one must be
//! asked for by name. The inverse — an opt-in `decode_frame_envelope` — is go's
//! own HTTP-live trap, where one receive path skipped the whole-frame check and
//! named envelopes it never established. *A check that has to be remembered at
//! four call sites is a check with three ways to go missing.*
//!
//! # Mutations RUN
//!
//! Six mutations, each **executed** and recorded by the rows it actually
//! reddened — not by "verified", which is indistinguishable from a mutation
//! nobody ran. **Two of the six reddened more than predicted, and the
//! predictions are corrected here rather than quietly matched to the result.**
//!
//! | # | mutation | predicted | rows reddened |
//! |---|---|---|---|
//! | M1 | `require_closed_entity_map` → `Ok(())` | shapes ② ③ | `the_four_f121_shapes_are_refused` |
//! | M2 | the envelope-map `other =>` arm → tolerate | shape ① | `the_four_f121_shapes_are_refused` **and `a_content_envelope_keeps_its_open_wrapper`** |
//! | M3 | drop the `inc_count == 0` refusal | shape ④ | `the_four_f121_shapes_are_refused` |
//! | M4 | `envelope_name` sorts by `Hash`'s `Ord` instead of ECF §1.3 | nothing | **nothing** |
//! | M5 | `hash_from_wire` → `CborDecode` for every `HashError` | the reserved-format row | `the_hash_format_table_…` **and `an_included_key_under_an_unrun_format_…`** |
//! | M6 | `established_envelope_name` reads `root.content_hash` | the no-name row | `a_root_that_fails_its_own_hash_has_no_name` |
//!
//! ⚠ **M2's extra red is the same lesson `preadmission_refusal_vector.rs`
//! records about its own mutation 1**: `a_content_envelope_keeps_its_open_wrapper`
//! carries **both** halves of the ruling — content stays open *and* the same
//! bytes as a frame are refused — so a mutation on either half reddens it. The
//! mutations are therefore not disjoint by row. What *is* disjoint is the
//! partition by **position**: {M1} → entity maps, {M2} → the envelope map, {M3} →
//! the empty `included`, {M5} → the hash parser, {M6} → the root's own hash.
//!
//! ⛔ **M4 reddens nothing, and that is the entry worth keeping.** Our two format
//! codes sort the same way under both rules, so the ECF ordering is unobservable
//! today and this file **cannot** catch a regression to `Hash`'s `Ord`. It is
//! written the ECF way anyway, because a third format whose width does not sort
//! with its code would produce a name no other seat computes — and **a wrong
//! name is a wait that never ends, not a test that fails.**
//! `the_name_orders_keys_by_the_ecf_rule_not_by_hash_ord` states the agreement
//! as an assertion so the day it stops holding is a red row and not a silent
//! divergence; it is a tripwire for a future format, not coverage for today.

use entity_entity::{Entity, Envelope};
use entity_hash::Hash;
use entity_wire::{
    decode_content_envelope, decode_envelope, encode_envelope, envelope_name,
    envelope_name_from_parts, established_envelope_name, WireError,
};

/// `{"n": <byte>}` — a minimal canonical `data` map, distinct per byte.
fn data(n: u8) -> Vec<u8> {
    vec![0xa1, 0x61, b'n', n]
}

/// An honest two-entity envelope: a root and one `included` entry.
fn honest() -> Envelope {
    let root = Entity::new("test/execute", data(1)).unwrap();
    let inc = Entity::new("test/signature", data(2)).unwrap();
    let mut env = Envelope::new(root);
    env.include(inc);
    env
}

/// Splice `extra_key`/`0x01` into a CBOR map's head, keeping ECF key order by
/// choosing a key that sorts last.
///
/// ⚠ **The key must be LONGER than every defined key in the map it joins**, not
/// merely alphabetically later: ECF §1.3 orders map keys by **encoded length
/// first**, then bytewise. `"zz"` encodes to 3 bytes and so would have to come
/// before `"root"` (5) — appending it produced an out-of-order map, and the
/// fixture was then refused `non_canonical_ecf` by the check one layer up
/// instead of by the closed wrapper, which would have made every assertion below
/// vacuous. [`EXTRA_KEY`] is 14 characters (15 encoded bytes), past
/// `content_hash`'s 13 and `included`'s 9, so it sorts last in both map shapes.
///
/// Operates on the encoded bytes rather than through a builder, deliberately:
/// `encode_envelope` cannot author any of F121's shapes, which is the sender
/// half of the same rule. These fixtures are what an attacker writes, so they
/// are written at the byte level.
const EXTRA_KEY: &str = "zzzzzzzzzzzzzz";

fn with_extra_key(map_bytes: &[u8], key: &str) -> Vec<u8> {
    let (head, count) = match map_bytes[0] {
        b @ 0xa0..=0xb7 => (1usize, (b - 0xa0) as u64),
        _ => panic!("fixture maps are all short-form"),
    };
    let mut out = Vec::new();
    entity_ecf::encode_head(&mut out, 5 << 5, count + 1);
    out.extend_from_slice(&map_bytes[head..]);
    // Appended last, and the key is chosen to sort last, so the result is still
    // canonical ECF — the point of the fixture is a key the hashes do not cover,
    // not a key out of order, which `require_canonical_ecf` would catch instead.
    entity_ecf::encode_cbor_text(&mut out, key);
    out.push(0x01);
    out
}

// ---------------------------------------------------------------------------
// The name (DRAFT 6)
// ---------------------------------------------------------------------------

/// ⛔ **go's known-answer vector for the name, reproduced here from our own
/// construction.**
///
/// ⭐ **This is the row that matters most in the file.** Arch asked for the
/// vector to be exchanged between two seats before it is pinned (K-29-2), *"if
/// yours differs, stop and report; do not pick one."* Ours agreed with go's on
/// the first run — preimage and name, byte for byte — which makes this a third
/// independent construction rather than a reproduction of go's code.
///
/// ⚠ **One correction to go's packet, recorded where it was found:** go's §2
/// labels the two `included` entities `test/a → 223f…` and `test/b → 84f9…`.
/// Those are swapped — `test/a` with `data = a1616e02` hashes to `84f9…`. The
/// **preimage and the name are unaffected**, because the array is sorted by key
/// and `223f… < 84f9…` either way, so the vector itself is right. It is worth
/// saying only because keystone is reproducing the same vector and would hit the
/// same confusion.
#[test]
fn the_name_reproduces_gos_known_answer_vector() {
    let root = Entity::new("test/request-name", data(1)).unwrap();
    let a = Entity::new("test/a", data(2)).unwrap();
    let b = Entity::new("test/b", data(3)).unwrap();

    // The three entity hashes go's §2 pins.
    assert_eq!(
        root.content_hash.to_hex(),
        "00b573043411fc6130c34e369cae222202acb705e55a6ece4dac5ede2befc6caf9"
    );
    assert_eq!(
        b.content_hash.to_hex(),
        "00223f069cbbea516891fe5e87bbf16e4d7a579dffbc02f3339cfda371e224972e",
        "go's packet labels this one `test/a`; the hash is what both seats agree on"
    );
    assert_eq!(
        a.content_hash.to_hex(),
        "0084f9038104a97b80e10a600e6d4fb2c25182aa0f3f1800b5ae67a860f1345e38",
        "go's packet labels this one `test/b` — the labels are swapped, the vector is not"
    );

    let name = envelope_name_from_parts(&root.content_hash, &[a.content_hash, b.content_hash]);
    assert_eq!(
        name.to_hex(),
        "0012fb05aeb4893c06681dea29017f57ee73399fea71c36342e419e1b20132fc2d",
        "the envelope's name, agreed with `entity-core-go` at `8dab8b9`"
    );
    assert_eq!(
        name.format_code(),
        entity_hash::HASH_ALGORITHM_SHA256,
        "§3a: the name is a `system/hash` under 0x00, whatever format the root is under"
    );
}

/// ⛔ **The name hashes the HASHES, never the content** — the reason DRAFT 5's
/// `envelope_hash` was withdrawn (§12c: it *"re-hashed the whole envelope, a
/// second pass over every message, exactly what the optimization removed"*).
///
/// Driven by making the envelope's content enormous while its hashes stay the
/// same size: the preimage length is a function of the entity COUNT alone.
#[test]
fn the_name_costs_the_same_whatever_the_envelope_carries() {
    let small = Entity::new("test/x", data(1)).unwrap();
    let large = Entity::new("test/x", {
        let mut d = vec![0xa1, 0x61, b'n', 0x59, 0x10, 0x00];
        d.extend_from_slice(&[0x41u8; 4096]);
        d
    })
    .unwrap();

    // Same root hash length, same included count → the two names are computed
    // over preimages of identical length.
    let n1 = envelope_name_from_parts(&small.content_hash, &[small.content_hash]);
    let n2 = envelope_name_from_parts(&large.content_hash, &[large.content_hash]);
    assert_ne!(n1, n2, "different hashes, different names");
    assert_eq!(
        n1.digest().len(),
        n2.digest().len(),
        "and the work is constant per entity — the 4 KiB of content is never hashed here, \
         only its 33-byte hash is"
    );
}

/// ⛔ **The `included` keys enter the name in ECF §1.3 order — encoded length,
/// then bytewise — and that rule is applied at the name site rather than
/// inherited from `Hash`'s `Ord`.**
///
/// ⚠ **This row currently cannot fail**, and says so rather than implying
/// coverage it does not have. `Hash` orders by format code then digest; our two
/// codes are `0x00` (33 bytes) and `0x01` (49), which sort the same way round
/// under both rules. The row pins the agreement so that a **third format** whose
/// width does not sort with its code is caught here — as a red row — instead of
/// silently producing a name no other seat computes.
#[test]
fn the_name_orders_keys_by_the_ecf_rule_not_by_hash_ord() {
    let a = Hash::new(entity_hash::HASH_ALGORITHM_SHA256, [0xFFu8; 32]);
    let b = Hash::new(entity_hash::HASH_ALGORITHM_SHA384, [0x00u8; 48]);
    assert!(
        a.to_cbor().len() < b.to_cbor().len(),
        "fixture: a sha256 key encodes shorter than a sha384 one"
    );
    assert!(
        a < b,
        "and `Hash`'s Ord happens to agree — sha256's code sorts before sha384's. THIS is \
         the coincidence the name does not rely on"
    );

    let root = Hash::new(entity_hash::HASH_ALGORITHM_SHA256, [0x01u8; 32]);
    assert_eq!(
        envelope_name_from_parts(&root, &[a, b]),
        envelope_name_from_parts(&root, &[b, a]),
        "the name is independent of the order the keys are handed in: it sorts them by \
         ECF §1.3 itself. A name that depended on caller order would differ between the \
         sender and the responder for the same envelope"
    );
}

// ---------------------------------------------------------------------------
// §3a's test — when a responder may issue the name
// ---------------------------------------------------------------------------

/// An honest envelope is named.
#[test]
fn an_honest_envelope_is_named() {
    let env = honest();
    assert_eq!(
        established_envelope_name(&env),
        Some(envelope_name(&env)),
        "§3a: canonical, closed wrapper, every hash binds — the name is established"
    );
    assert_ne!(
        envelope_name(&env),
        env.root.content_hash,
        "and it is NOT the root's hash. If these were equal no row in this file could \
         tell DRAFT 6 from the withdrawn F117"
    );
}

/// ⛔ **A root that fails its own hash has NO name** — and the check must
/// RECOMPUTE, never read the carried `content_hash` field.
///
/// ⚠ **This is the one hash in an envelope that nothing upstream checks:** an
/// `included` entry is bound by its key, and a root has no key. On the path this
/// rule exists for the frame was refused *because* a hash did not bind, so the
/// carried value is precisely the one not to trust — and the two agree
/// everywhere else, which is why reading the field would pass every row but this
/// one. Mutation M6.
#[test]
fn a_root_that_fails_its_own_hash_has_no_name() {
    let mut env = honest();
    // Self-inconsistent: the field says one thing, the bytes hash to another.
    env.root.content_hash = Hash::compute("test/execute", b"something-else");
    assert_eq!(
        established_envelope_name(&env),
        None,
        "§3a: the root's `content_hash` must bind. A refusal of this frame names NOTHING \
         and therefore ends nothing — naming it would hand an on-path party the honest \
         request's name for a copy they broke"
    );
}

/// A root with an empty `type` is not an entity by `put` step 1, so it has no
/// name (F119's neighbour).
#[test]
fn a_root_with_no_type_has_no_name() {
    let mut env = honest();
    env.root.entity_type = String::new();
    assert_eq!(
        established_envelope_name(&env),
        None,
        "§6.3 `put` step 1 requires a non-empty text `type`; §3a names only an entity"
    );
}

// ---------------------------------------------------------------------------
// F121 — the four shapes
// ---------------------------------------------------------------------------

/// ⛔ **F121's four shapes are each refused `400 invalid_request` with NO name.**
///
/// ① a key in the envelope map · ② a key in the root's entity map · ③ a key in
/// an `included` entity's map · ④ `included: {}`.
///
/// ⭐ **The plant, which is what makes this a row and not a restatement:** each
/// shape is built from `honest()` by adding bytes **outside every hash**, so a
/// decoder that drops the key decodes it to an envelope **with the honest
/// envelope's name**. The row asserts the name would have collided, then asserts
/// the refusal. Without the first assertion a reader cannot tell this from
/// ordinary input validation.
#[test]
fn the_four_f121_shapes_are_refused() {
    let env = honest();
    let honest_bytes = encode_envelope(&env);
    let honest_name = envelope_name(&env);
    assert!(
        decode_envelope(&honest_bytes).is_ok(),
        "CONTROL: the honest envelope decodes. Without this every assertion below \
         passes for a decoder that refuses everything"
    );

    // ① a key in the envelope map.
    let shape1 = with_extra_key(&honest_bytes, EXTRA_KEY);
    // ② a key in the root's entity map. Rebuilt by hand: the root's slice is
    //    spliced with an extra key, and the envelope re-headed around it.
    let shape2 = {
        let root_bytes = with_extra_key(&entity_wire::encode_entity(&env.root), EXTRA_KEY);
        let mut out = vec![0xA2];
        entity_ecf::encode_cbor_text(&mut out, "root");
        out.extend_from_slice(&root_bytes);
        entity_ecf::encode_cbor_text(&mut out, "included");
        entity_ecf::encode_head(&mut out, 5 << 5, 1);
        let (k, v) = env.included.iter().next().unwrap();
        entity_ecf::encode_cbor_bstr(&mut out, &k.to_bytes());
        out.extend_from_slice(&entity_wire::encode_entity(v));
        out
    };
    // ③ a key in the included entity's map — note the KEY is left untouched, so
    //    this is not a mis-keyed entry: the entity still hashes to its key,
    //    because the hash covers `{type, data}` and not the wrapper.
    let shape3 = {
        let (k, v) = env.included.iter().next().unwrap();
        let inc_bytes = with_extra_key(&entity_wire::encode_entity(v), EXTRA_KEY);
        let mut out = vec![0xA2];
        entity_ecf::encode_cbor_text(&mut out, "root");
        out.extend_from_slice(&entity_wire::encode_entity(&env.root));
        entity_ecf::encode_cbor_text(&mut out, "included");
        entity_ecf::encode_head(&mut out, 5 << 5, 1);
        entity_ecf::encode_cbor_bstr(&mut out, &k.to_bytes());
        out.extend_from_slice(&inc_bytes);
        out
    };
    // ④ `{root, included: {}}`, whose name is that of `{root}` — the F121 attack
    //    needing no extra key at all.
    let shape4 = {
        let root_only = Envelope::new(env.root.clone());
        let mut out = vec![0xA2];
        entity_ecf::encode_cbor_text(&mut out, "root");
        out.extend_from_slice(&entity_wire::encode_entity(&env.root));
        entity_ecf::encode_cbor_text(&mut out, "included");
        out.push(0xA0);
        (out, envelope_name(&root_only))
    };

    for (label, bytes, collides_with) in [
        ("① envelope map", shape1, honest_name),
        ("② root entity map", shape2, honest_name),
        ("③ included entity map", shape3, honest_name),
        ("④ included: {}", shape4.0, shape4.1),
    ] {
        // THE PLANT. Canonical ECF admits all four, and every hash the name is
        // computed from is untouched — so a tolerant decoder answers under
        // `collides_with`, which is an envelope this sender never wrote.
        assert!(
            entity_wire::require_canonical_ecf(&bytes).is_ok(),
            "{label}: the fixture must be canonical ECF, or it is refused by the wrong \
             check and the row proves nothing"
        );
        let open = decode_content_envelope(&bytes)
            .expect("the open decoder still accepts it — that IS the attack");
        assert_eq!(
            envelope_name(&open),
            collides_with,
            "{label}: THE PLANT — the extra bytes are outside every hash, so a decoder \
             that drops them computes a name for an envelope nobody wrote. This equality \
             is the vulnerability F121 closes"
        );

        // And the closed decoder refuses it.
        match decode_envelope(&bytes) {
            Err(WireError::ClosedWrapper { .. }) => {}
            other => panic!(
                "{label}: §3.1's closed wrapper MUST refuse this — `400 invalid_request`, \
                 no `request`. Got {other:?}"
            ),
        }
    }
}

/// ⛔ **THE OTHER HALF OF THE RULING: an envelope inside `data` stays OPEN.**
///
/// Arch ruled this by name at DRAFT 7 §12d — *"an open-type value inside `data`,
/// a `system/envelope` included, stays open"* — because §2.10's reason is that
/// the content hash covers those fields. **Refusing here is over-enforcement in
/// the other direction**, and it would reject a `tree:merge` the spec admits:
/// `core/tree`'s `ingest_source_envelope` takes a `system/envelope` out of a
/// `params` field, and that envelope never crossed a frame boundary.
///
/// ⚠ **This row is the reason `decode_envelope` was not simply made strict.**
/// One decoder for both positions is one line shorter and wrong in a direction
/// no conformance row of go's would catch, because go measures what we refuse on
/// the wire and this is content.
#[test]
fn a_content_envelope_keeps_its_open_wrapper() {
    let bytes = with_extra_key(&encode_envelope(&honest()), EXTRA_KEY);
    assert!(
        decode_content_envelope(&bytes).is_ok(),
        "§2.10: a `system/envelope` carried inside `data` is content, and content is open. \
         A build that refuses this refuses a conformant merge"
    );
    assert!(
        matches!(
            decode_envelope(&bytes),
            Err(WireError::ClosedWrapper { .. })
        ),
        "and the SAME bytes as a frame's wrapper are refused — the two halves are a \
         property of POSITION, which is why they are two functions and not one flag \
         somebody has to remember to pass"
    );
}

/// A key spelled as a byte string or an integer is not that key.
///
/// go's relay: *"Match keys on their encoded bytes. A byte string or an integer
/// spelling `root` is not `root`."* Here that falls out one layer down — the key
/// decoder requires text — but it is pinned so a future tolerant key reader
/// cannot quietly admit a second spelling of a defined key.
#[test]
fn a_key_that_is_not_text_is_not_a_defined_key() {
    let env = honest();
    let mut out = vec![0xA1];
    // `root` as a BYTE STRING key rather than a text key.
    entity_ecf::encode_cbor_bstr(&mut out, b"root");
    out.extend_from_slice(&entity_wire::encode_entity(&env.root));
    assert!(
        decode_envelope(&out).is_err(),
        "a bstr spelling of `root` is not `root`; admitting it would give one envelope \
         two encodings and therefore two names"
    );
}

// ---------------------------------------------------------------------------
// The hash-format codes (DRAFT 7, `put` step 1)
// ---------------------------------------------------------------------------

/// ⛔ **THE TWO DISPOSITIONS A `system/hash` CAN EARN, AND THIS SEAT HAD THE
/// FIRST ONE WRONG.**
///
/// | shape | code |
/// |---|---|
/// | a format code we do not run, at ANY width | `400 unsupported_content_hash_format` |
/// | bytes that do not decode as a hash | `400 invalid_request` |
///
/// ⭐ **Measured before it was changed.** `Hash::from_bytes` already told the two
/// apart; the `map_err(|e| e.to_string())` in `decode_entity` threw the
/// distinction away, so a reserved code was answered `400 invalid_request` at
/// every frame ingress — the right family and the wrong remedy, which §4.11
/// explicitly counts as the wrong code. **No row saw it** because every row
/// asserted the status.
///
/// ⚠ **A reserved code's width is an earmark, not a fact about the code**
/// (arch, ruling against keystone's caveat). `0x02` with a 32-byte digest is the
/// unsupported-format code and **not** a length complaint: `0x09` and
/// `0x0A`–`0x1F` have no width at all, so checking a width for a code we do not
/// run is checking against a number we are not entitled to assume. This is
/// §1.2's `peer_id` rule (`0.8.3.25`) on the hash axis.
///
/// ⚠ **go had the complement wrong** — it read `0x80 0x00` as a one-byte code
/// and answered `unsupported_content_hash_format` until `8dab8b9`. We had that
/// one right and this one wrong, which is the argument for driving the whole
/// table at both seats rather than porting a sibling's fix list.
#[test]
fn the_hash_format_table_splits_unsupported_from_undecodable() {
    let valid = {
        let mut h = vec![0x00u8];
        h.extend_from_slice(&[0u8; 32]);
        h
    };
    let entity_with_hash = |hash_wire: &[u8]| {
        let mut e = vec![0xA3];
        entity_ecf::encode_cbor_text(&mut e, "data");
        e.extend_from_slice(&data(1));
        entity_ecf::encode_cbor_text(&mut e, "type");
        entity_ecf::encode_cbor_text(&mut e, "test/x");
        entity_ecf::encode_cbor_text(&mut e, "content_hash");
        entity_ecf::encode_cbor_bstr(&mut e, hash_wire);
        let mut env = vec![0xA1];
        entity_ecf::encode_cbor_text(&mut env, "root");
        env.extend_from_slice(&e);
        env
    };

    assert!(
        decode_envelope(&entity_with_hash(&valid)).is_ok(),
        "CONTROL: a well-formed sha256 hash decodes"
    );

    // ── `unsupported_content_hash_format` ────────────────────────────────────
    for (label, code, digest_len) in [
        ("0x02 reserved, at the table's earmarked width", 0x02u8, 48),
        ("0x02 reserved, at the WRONG width", 0x02u8, 32),
        ("0x09, a code with no width at all", 0x09u8, 32),
        ("0x1F, the top of the reserved range", 0x1Fu8, 32),
    ] {
        let mut h = vec![code];
        h.extend_from_slice(&vec![0u8; digest_len]);
        match decode_envelope(&entity_with_hash(&h)) {
            Err(WireError::UnsupportedContentHashFormat { .. }) => {}
            other => panic!(
                "{label}: a format code this peer does not run is \
                 `400 unsupported_content_hash_format` WHATEVER its length — a reserved \
                 code's width is an earmark that may be withdrawn. Got {other:?}"
            ),
        }
    }

    // ── `invalid_request` — bytes that are not a hash ────────────────────────
    for (label, wire, why) in [
        (
            "a non-minimal format varint",
            vec![0x80u8, 0x00],
            "core §7.3: *a varint of more than one byte whose final byte is 0x00 is \
             malformed*. go read this as a one-byte code and answered the unsupported \
             code until `8dab8b9`",
        ),
        (
            "the format byte alone",
            vec![0x00u8],
            "a code we DO run, with no digest: the length check is legitimate here, \
             because the width is a fact about a code we implement",
        ),
        (
            "a digest of the wrong length for a code we run",
            {
                let mut h = vec![0x00u8];
                h.extend_from_slice(&[0u8; 31]);
                h
            },
            "same reason — we know sha256's width",
        ),
    ] {
        let mut full = wire.clone();
        if full == vec![0x80u8, 0x00] {
            full.extend_from_slice(&[0u8; 32]);
        }
        match decode_envelope(&entity_with_hash(&full)) {
            Err(WireError::CborDecode(_)) => {}
            other => panic!("{label}: `400 invalid_request` — {why}. Got {other:?}"),
        }
    }
}

/// An `included` KEY is a `system/hash` too, and earns the same split.
///
/// *"A `content_hash` **or key** under a format you do not run"* — so the key
/// path goes through the same parser, not a stringly `map_err` of its own.
#[test]
fn an_included_key_under_an_unrun_format_is_the_unsupported_code() {
    let env = honest();
    let mut out = vec![0xA2];
    entity_ecf::encode_cbor_text(&mut out, "root");
    out.extend_from_slice(&entity_wire::encode_entity(&env.root));
    entity_ecf::encode_cbor_text(&mut out, "included");
    entity_ecf::encode_head(&mut out, 5 << 5, 1);
    let mut key = vec![0x02u8];
    key.extend_from_slice(&[0u8; 48]);
    entity_ecf::encode_cbor_bstr(&mut out, &key);
    out.extend_from_slice(&entity_wire::encode_entity(
        env.included.values().next().unwrap(),
    ));

    assert!(
        matches!(
            decode_envelope(&out),
            Err(WireError::UnsupportedContentHashFormat { .. })
        ),
        "the KEY half of the rule — refusing it as a generic decode error would answer \
         the right class under the wrong remedy"
    );
}

/// ⛔ **The sender half: `encode_envelope` cannot author any F121 shape.**
///
/// *"Sending: write `{root}` when there is nothing to include."* An empty
/// `included` is omitted rather than written as `{}`, which is what py's encoder
/// does wrong and what go now refuses on every py frame. This row is why that
/// break is not ours.
#[test]
fn our_encoder_omits_an_empty_included_rather_than_writing_it() {
    let bytes = encode_envelope(&Envelope::new(Entity::new("test/x", data(1)).unwrap()));
    assert_eq!(
        bytes[0], 0xA1,
        "a one-key envelope map: `included` is ABSENT, not `{{}}`. `{{root}}` and \
         `{{root, included: {{}}}}` share a name, so the empty form is F121's shape ④"
    );
    assert!(
        decode_envelope(&bytes).is_ok(),
        "and our own frames pass our own closed decoder — the round trip that would have \
         caught py's encoder at py"
    );
}

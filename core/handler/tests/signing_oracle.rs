//! ⛔ **S-11 — a key signs only as its holder's own decision `[MUST]`**
//! (post-`0.8.3.25`, §7.3), and **K-16's signing-oracle sweep.**
//!
//! > *"A peer's identity key signs only (a) the content hash of an ECF entity
//! > and (b) the domain-tagged inputs a specification names, each beginning
//! > with an ASCII tag. **A signer is never handed a bare hash:** it obtains
//! > the entity, decodes it, recomputes its content hash, checks its type, and
//! > decides from the decoded fields, under its own policy, that it makes this
//! > statement."*
//!
//! **K-16:** *"every operation a peer exposes that signs an entity or hash
//! supplied by its caller refuses a bare hash and refuses a `session-proof`,
//! a `system/peer/revocation`, an EXECUTE and an EXECUTE_RESPONSE."*
//!
//! ⚠ **The DEFECT IS THE SHAPE, not the caller.** go's F-2: *"Re-signing a
//! hash read from the tree is a signing oracle. go re-signed whatever
//! capability sat at `system/capability/grants/{pattern}` 'to reproduce' a
//! handler grant's signature. Read the bound signature instead."* A function
//! whose parameter is a bare `Hash` is one refactor away from being handed one
//! off the wire, and **nothing in its type says otherwise** — which is why
//! this gate reads signatures rather than behaviour. `sign_and_bind_cert` in
//! `bindings/sdk` was exactly that shape, with one honest caller.
//!
//! **Why `0x20`–`0x7E` are reserved format codes matters here.** §7.3: *"Domain
//! separation between entity signatures is by type, which is inside the hashed
//! bytes; format codes `0x20`–`0x7E` are reserved and never allocated, so a
//! **tagged input is never a content hash**."* That is what keeps (a) and (b)
//! from colliding — a domain-tagged input starts with an ASCII byte, which no
//! `system/hash` can.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The ASCII-tag prefixes this tree's domain-separated signing inputs use.
///
/// Each is `[0x20, 0x7E]` in its first byte, so none can be confused with a
/// `system/hash` (whose first byte is an allocated format code, and §7.3
/// reserves the printable range precisely so).
const DOMAIN_TAGS: &[&str] = &[
    // `EXTENSION-SIGNALING` §6.2's sealed-blob input.
    "entity-core/signaling",
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn strip_comments(source: &str) -> String {
    source
        .lines()
        .map(|l| {
            if l.trim_start().starts_with("//") {
                ""
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// ⭐ **K-16's inventory: every signing site in this tree, declared, with why
/// it satisfies §7.3.**
///
/// ⚠ **An inventory and not an analysis, deliberately — and the first version
/// of this gate was the analysis, which is why.** It looked for
/// `.sign(&<x>.content_hash.to_bytes())` and flagged everything else, and it
/// flagged **seventeen sites of which fifteen were fine**: nearly every one
/// binds the hash a line or two earlier (`let cert_hash = cert.content_hash;`)
/// and then signs the local. A syntactic rule cannot see that without
/// following the binding, and a gate that cries wolf on fifteen correct sites
/// is a gate somebody deletes.
///
/// K-16's own wording is the way out: it *"enumerates the signing operations a
/// peer **declares** it exposes."* So this asserts the **set** of signing
/// sites, each with a justification a reader can check. A new one fails the
/// gate, and the author has to come here and answer the question — which is
/// the same trade `status_code_vocabulary.rs` makes, and for the same reason:
/// **the check moves the question from "did anyone think to ask" to "the build
/// asked."**
///
/// What each entry must be able to say is one of:
///
/// - **(a) entity-derived** — the signed value is `<entity>.content_hash`,
///   where `<entity>` is an ECF entity this code built or validated. §7.3's
///   *"obtains the entity, decodes it, recomputes its content hash"*.
/// - **(b) domain-tagged** — an ASCII-tagged input a specification names.
/// - **(p) primitive / pass-through** — `core/crypto` and the FFI/binding
///   surfaces, which sign bytes a *local* caller supplies and hold no key on
///   anyone else's behalf. ⚠ These are the entries to re-read when a binding
///   grows a remote surface.
const SIGNING_SITES: &[(&str, &str)] = &[
    // (p) C's read recipe and `keep` (it replaced S-10's choke point): they
    //     verify and store signatures others made, and sign nothing on anyone's
    //     behalf — the `.sign` calls are their own inline fixtures.
    ("core/handler/src/signature.rs", "(p) verification and `keep` only — its `.sign` calls are in its own fixtures"),
    ("core/peer/src/ingest.rs", "(p) fixtures in the inline test module"),
    // ⚠ `core/tree` signs nothing in production. These `.sign(` calls are the
    // inline C rows (no write rule; carrying persists nothing) building
    // signatures over bare target hashes **on purpose**, as the inputs those
    // rows put at a pointer or carry.
    ("core/tree/src/lib.rs", "(p) fixtures in the inline test module — C's no-write-rule and carrying rows; the handler signs nothing"),
    // (a) Entity-derived: each binds `<entity>.content_hash` immediately above.
    ("core/peer/src/published_root.rs", "(a) the published-root head entity this peer just authored"),
    ("core/peer/src/lib.rs", "(a) the relay advertisement and the handler grant, both built here; plus inline-test fixtures"),
    ("core/protocol/src/lib.rs", "(p) inline-test fixtures"),
    ("extensions/compute/src/lib.rs", "(p) inline-test fixture — a granter's signature over a delegated link, for the item-20 retention row"),
    ("extensions/continuation/src/lib.rs", "(p) inline-test fixture — the installer's signature over its own dispatch capability, for the DRAFT 9 item-6 retention row"),
    ("extensions/subscription/src/lib.rs", "(p) inline-test fixture — a granter's signature over a deliver token, for the DRAFT 9 item-6 renewal row"),
    ("extensions/registry/src/registration.rs", "(a) the registry ownership proof over a request entity this peer authored"),
    ("extensions/signaling/src/envelope.rs", "(b) `signing_input` — `entity-core/signaling` ‖ rendezvous key ‖ the inner entity's content hash"),
    ("extensions/identity/src/handler.rs", "(a) the controller cert / cap entity built in the same function"),
    ("extensions/capability/src/lib.rs", "(a) the capability token this handler minted from its own policy"),
    ("extensions/role/src/handler.rs", "(a) the role-derived cap built from a role definition this peer holds"),
    ("extensions/role/src/startup.rs", "(a) the L0 startup role-derived cap"),
    ("extensions/handler-ops/src/lib.rs", "(a) the handler grant built from the manifest being registered"),
    ("extensions/signaling/src/webrtc.rs", "(p) test fixtures"),
    ("cmd/entity-peer/src/commands/peer.rs", "(a) a registry binding request entity the CLI built from its own arguments"),
    ("cmd/wire-conformance/src/main.rs", "(p) a conformance vector generator, not a peer"),
    ("bindings/godot/src/peer_node.rs", "(p) pass-through: a LOCAL panel asks the peer to sign bytes it supplies. ⚠ `peer_node.rs`'s own comment says this *should not reach `peer.sign()` from arbitrary panels* — the surface is local-only and that is the whole of its safety"),
    ("bindings/ffi/src/crypto.rs", "(p) pass-through: the FFI `sign` primitive, bytes supplied by the host process"),
    ("bindings/sdk/src/identity_bootstrap.rs", "(a) the controller cert — **takes the entity and `validate()`s it**, which is the S-11 fix: the parameter was a bare `cert_hash` and the shape, not the caller, was the defect (go's F-2)"),
    ("bindings/sdk/src/register_handler.rs", "(a) `cap_entity.content_hash` — the handler grant built from the manifest being registered"),
    ("bindings/sdk/src/sdk.rs", "(a) `cap_entity.content_hash` — caps the SDK mints from the local peer's own policy"),
    ("bindings/sdk/src/subscription.rs", "(a) `token_entity.content_hash` — the deliver token this peer mints"),
    ("core/capability/src/mint.rs", "(a) `cap_entity.content_hash` — the mint primitive builds the token it signs"),
    ("core/peer/src/connection.rs", "(a) `cap_entity.content_hash` — the §4.4 connection grant minted at authenticate; plus a deliberate `impostor.sign(..)` forgery fixture in the inline test module"),
    ("core/peer/src/remote.rs", "(a) `cap_entity` / `execute` / `token_entity` content hashes — the dialer's reciprocal grant, its own EXECUTEs, and deliver tokens"),
    ("core/protocol/src/connect.rs", "(a) `auth_entity.content_hash` — §4.6's proof of possession over the `authenticate` params entity this initiator built"),
    ("core/protocol/src/session_proof.rs", "(a) `proof.content_hash` — §4.6's session proof. ⭐ **`author()` takes NO entity and NO hash**: its parameters are `(keypair, role, binding)` and it builds the proof itself, so K-16's *refuses a `session-proof`* is satisfied by there being no way to hand it one. A session proof is in S-11's own list of statements a key may make only as its holder's own act, and this function IS that act — for this peer's own role on this peer's own session"),
    ("cmd/webrtc-vectors/src/main.rs", "(p)/(b) a vector generator: entity-derived hashes plus `envelope::signing_input`, not a peer"),
    ("core/protocol/src/response.rs", "(a) `sign_response` — §3a's responder signature over an EXECUTE_RESPONSE this peer is answering with (carried-request DRAFT 3, ruled 2026-10-15). ⭐ **An EXECUTE_RESPONSE is in S-11's own list of statements a key may make only as its holder's own act**, and §3a makes it one this peer MUST make: it is answering. The shape is (a) in both arms and the second one is why this entry is worth reading — the function takes the ENVELOPE, checks the root's type, and **recomputes** the content hash from the root's type and data before signing, in the `request`-absent arm as well as the re-authoring one. It signed the carried `content_hash` field until this gate said so, which is the oracle shape however local the caller"),
    ("core/peer/src/tls13/cert.rs", "(n) ⛔ **NOT AN IDENTITY KEY, which is the whole entry** — S-11 governs what *a peer's identity key* signs, and this key is a fresh per-process Ed25519 key with no relation to any identity, signing a TBSCertificate it built in the same function from constants. §4.2 of `ENTITY-CHANNEL-TLS13.md`: *\"The certificate is never read for identity … identity is proven only by the session proofs (§4.6).\"* So nothing it signs is a statement about this peer, and a holder of it can impersonate nothing. ⚠ **The claim that it is not the identity key is the load-bearing one, so it is a ROW, not a comment** — `the_tls13_certificate_key_is_never_the_peer_s_identity_key` below. (a)/(b)/(p) all presume the identity key; this is the first site where that presumption is false, and reading it as (p) would have been wrong in the direction that matters"),
];

/// ⛔ **The `tls13` certificate key is a key of its own, and that is what
/// makes its `SIGNING_SITES` entry true.**
///
/// §4.2 of `ENTITY-CHANNEL-TLS13.md` says the certificate proves nothing about
/// a `peer_id` — so the key behind it must have nothing to do with the peer's
/// identity. ⚠ **"It currently doesn't" is not the claim worth making; "it
/// cannot without this row failing" is.** A later edit that reached for the
/// peer's keypair to save a keygen would turn a key whose only job is TLS
/// housekeeping into one that signs both a certificate and this peer's session
/// proofs — and S-11's sweep above would still pass, because the file is
/// already declared.
#[test]
fn the_tls13_certificate_key_is_never_the_peer_s_identity_key() {
    let path = repo_root().join("core/peer/src/tls13/cert.rs");
    let source = std::fs::read_to_string(&path).expect("the tls13 certificate module");
    let code = strip_comments(&source);

    for forbidden in [
        "IdentityKeypair",
        "PeerShared",
        "keypair",
        "peer_id",
        "identity",
    ] {
        assert!(
            !code.contains(forbidden),
            "`core/peer/src/tls13/cert.rs` mentions `{forbidden}`. The certificate \
             key is a fresh per-process key that proves nothing (§4.2); reaching \
             the peer's identity from here would make one key sign both a \
             certificate and this peer's session proofs."
        );
    }
    // And it really does mint its own, rather than taking one as a parameter —
    // the oracle shape's cousin: a key handed in is a key the caller chose.
    assert!(
        code.contains("SigningKey::from_bytes(&seed)") && code.contains("OsRng.fill_bytes"),
        "the key is generated here from an OS draw, not supplied by a caller"
    );
}

#[test]
fn the_signing_site_inventory_is_complete() {
    let root = repo_root();
    let mut files = Vec::new();
    for dir in ["core", "extensions", "cmd", "bindings"] {
        collect_rs(&root.join(dir), &mut files);
    }
    assert!(
        files.len() > 100,
        "the scan has stopped looking at the tree"
    );

    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut sites = 0usize;
    for path in &files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        // Out-of-line test files build oracle shapes on purpose — that is how
        // a negative row is written, and forbidding it would forbid testing
        // the rule. Inline `#[cfg(test)]` modules are NOT excluded (several
        // crates keep theirs in `lib.rs`), so their fixtures appear in the
        // inventory, marked `(p)`.
        if rel.contains("/tests/") || rel.ends_with("tests.rs") {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(path) else {
            continue;
        };
        let source = strip_comments(&raw);
        // `core/crypto` IS the primitive; every function in it signs the bytes
        // it was given, which is its contract rather than an oracle.
        if rel.starts_with("core/crypto/") {
            continue;
        }
        let n = source.matches(".sign(").count();
        if n > 0 {
            sites += n;
            found.insert(rel);
        }
    }

    assert!(
        sites >= 5,
        "the scan matched only {sites} `.sign(` sites — it has drifted away from how \
         this tree spells a signature, and a gate that finds nothing reports clean"
    );

    let declared: BTreeSet<String> = SIGNING_SITES.iter().map(|(f, _)| f.to_string()).collect();

    let undeclared: Vec<&String> = found.difference(&declared).collect();
    assert!(
        undeclared.is_empty(),
        "these files sign with an identity key and are not in `SIGNING_SITES`:\n  {}\n\n\
         §7.3: *a key signs a statement only as its holder's own decision. **A signer is \
         never handed a bare hash:** it obtains the entity, decodes it, recomputes its \
         content hash, checks its type, and decides from the decoded fields.*\n\n\
         Add the site here with which of (a) entity-derived, (b) domain-tagged or \
         (p) local pass-through it is, having checked that it is. ⚠ **If the signed value \
         arrives as a bare `Hash` parameter, that is the oracle shape and the parameter \
         has to become the entity** — go's F-2 re-signed whatever capability sat at a \
         tree path, and that path is writable by anyone holding a capability on it. \
         S-11's list of types that may only be signed by their own act: a session proof, \
         a `system/peer/revocation`, an EXECUTE, an EXECUTE_RESPONSE, a capability.",
        undeclared
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n  ")
    );

    let stale: Vec<&String> = declared.difference(&found).collect();
    assert!(
        stale.is_empty(),
        "these files are declared as signing sites and no longer sign anything:\n  {}\n\n\
         Removing a signing path is as much a decision as adding one — say in the commit \
         message which one went.",
        stale
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

/// ⭐ **The reserved printable range is what keeps the two permitted shapes
/// from colliding**, and it is a property of `core/hash`, not of a convention.
///
/// §7.3: *"format codes `0x20`–`0x7E` are reserved and never allocated, so a
/// tagged input is never a content hash."* If one were allocated, a
/// domain-tagged input beginning with that ASCII character would be
/// indistinguishable from a `system/hash` — and a signature over one would
/// verify as a statement about the other.
#[test]
fn no_allocated_content_hash_format_falls_in_the_reserved_ascii_range() {
    for code in 0x20u8..=0x7E {
        assert!(
            entity_hash::digest_len_for_format(code).is_none(),
            "content_hash_format {code:#04x} is allocated and falls in §7.3's reserved \
             printable range. Every ASCII-tagged signing input begins with a byte in \
             that range, so allocating one makes a tagged input a possible content hash \
             — and S-11's two permitted signing shapes stop being distinguishable."
        );
    }

    // CONTROL: the allocated codes are outside the range, so this test is not
    // satisfied by a `digest_len_for_format` that returns `None` for
    // everything.
    assert!(entity_hash::digest_len_for_format(entity_hash::HASH_ALGORITHM_SHA256).is_some());
    assert!(entity_hash::digest_len_for_format(entity_hash::HASH_ALGORITHM_SHA384).is_some());
}

/// Every ASCII tag this tree uses really is ASCII-printable in its first byte
/// — the property the test above protects is only worth anything if the tags
/// have it.
#[test]
fn every_domain_tag_begins_in_the_reserved_range() {
    for tag in DOMAIN_TAGS {
        let first = *tag.as_bytes().first().expect("a tag is not empty");
        assert!(
            (0x20..=0x7E).contains(&first),
            "domain tag {tag:?} begins with {first:#04x}, outside §7.3's reserved \
             printable range — so it is not distinguishable from a content hash by its \
             first byte"
        );
    }
}

//! ⭐ **EVERY CAPABILITY THIS TREE CONSTRUCTS IS CLASSIFIED BY *AT WHOSE
//! REQUEST*, AND A CALLER-REQUESTED ONE MUST NAME A TEST THAT EXISTS** (revision
//! 14's S-15; `entity-core-go`'s `TestEveryMintSiteNamesItsAuthority`).
//!
//! S-15: *"Whenever a peer creates or signs authority **because a caller
//! asked** — a handler's grant at `register`, a policy entry at `configure`, a
//! token an extension mints on the caller's behalf — it is attenuated from the
//! caller's presented capability."* So the question every mint site owes is:
//! **at whose request, and what proves it is bounded?**
//!
//! ⛔ **THIS FILE WAS `root_mint_sites.rs` AND IT ASKED A WITHDRAWN QUESTION.**
//! It asked *"can a caller make this name a `system/validate/` handler?"* —
//! revision 10 §7's seam clause, which revision 11 withdrew outright. Revision
//! 12 re-keys the gate from *names a seam* to S-15, which is the same
//! enumeration pointed at a rule that survived.
//!
//! ⚠ **AND THE ENUMERATION IS WHY THE RE-KEY WAS CHEAP.** The hard part was
//! never the predicate; it was knowing that 21 constructions exist in 13 files
//! and that *every root a peer mints* is part of any rule about minting. That
//! list transferred from the withdrawn clause to S-15 unchanged. **An
//! enumeration outlives the rule that motivated it** — which is the argument
//! for building one even when the rule looks narrow.
//!
//! ⛔ **A NAMED TEST MUST EXIST, and that is go's improvement over what this
//! file used to be.** The old gate accepted a *sentence*, and
//! `entity-core-go`'s `-10-10-c` §2.2 is the finding: its own equivalent gate
//! passed the `identity:configure` site with the reason *"issued only to a
//! controller whose certificate verifies (operator act)"*, and **nothing
//! checked that sentence, and it was false** — the caller chooses the quorum
//! the certificate verifies under. *"A classification gate makes sure every
//! site has a reason. It does not make the reason true."* So for a
//! caller-requested site the reason is a **test name**, and this gate greps the
//! tree for it.
//!
//! ⚠ **Two-sided, and a DISAPPEARING site is as much a decision as a new one**
//! — it means a mint path was deleted or respelled, and either is worth a
//! sentence in the commit.
//!
//! ⚠ **A gate keyed on the SHAPE of a call site is only as wide as the shape it
//! matches, and this one matches `CapabilityToken {`.** A mint assembled some
//! other way — a `..Default::default()` update, a builder, a helper taking the
//! fields apart — is invisible here and the count never drops to say so. If you
//! add a way to construct a capability, add it to `scan`'s needle in the same
//! edit. That failure mode is not hypothetical: the vocabulary gate beside this
//! one was blind to a fourth `code` carrier for as long as it had existed.
//!
//! ⛔ **WHAT THIS GATE STILL DOES NOT COVER, stated so nobody reads it as more
//! than it is.** It covers **token mints**, not every durable write a request
//! causes — markers, carried signatures, policy entries written raw, extension
//! records. go says the same of its own (`-10-11-a` §3.3: *"70 `TreeSet` call
//! sites in 33 files … **Nothing classifies the rest.** It is not built, and
//! this packet does not count it as an answer."*) Ours is the same shape and
//! the same gap, and `register`'s new S-10 persistence is one of the writes in
//! it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// At whose request a site mints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    /// The peer's own act — startup, local configuration, the handlers it
    /// registers itself, a host application calling an SDK entry point. S-15's
    /// last paragraph: *"not at a caller's request, carry no `parent`, and are
    /// bounded by what they declare."*
    PeerOwn,
    /// Not a mint: a decoder, a probe compared against and never signed, or a
    /// child whose bound is its parent link.
    NotAMint,
    /// **At a caller's request** — S-15 applies, and the `&str` is the test
    /// that proves the bound. The gate fails if no test by that name exists.
    Caller(&'static str),
}

/// `file → (count, at whose request, why / which test)`.
///
/// ⚠ **The classification is per FILE, so a file with more than one site owes a
/// sentence about each.** Collapsing two sites into one reason is how a second
/// site inherits the first one's argument.
const SITES: &[(&str, usize, At, &str)] = &[
    (
        "bindings/sdk/src/register_handler.rs",
        1,
        At::PeerOwn,
        "SDK-side self-grant for a handler the HOST APPLICATION registers, minted with the \
         keypair the SDK itself holds. The grants come from the host's own call, not from a \
         remote caller. ⚠ Void the day an SDK entry point is reachable from the wire.",
    ),
    (
        "bindings/sdk/src/sdk.rs",
        2,
        At::PeerOwn,
        "Two owner-side mints, same party: the §6.9a owner self-cap at peer init, and \
         `mint_chain_capability`, a library API whose `grants` argument is the host \
         application's. Neither is reachable by a remote caller.",
    ),
    (
        "bindings/sdk/src/subscription.rs",
        1,
        At::PeerOwn,
        "The delivering-engine token: `handlers` is the constant `system/inbox`, so no input \
         of any kind widens it.",
    ),
    (
        "core/capability/src/lib.rs",
        1,
        At::NotAMint,
        "`from_entity` — the DECODER. It reproduces a token that already exists from its own \
         bytes and mints nothing.",
    ),
    (
        "core/capability/src/mint.rs",
        1,
        At::NotAMint,
        "`mint_reattenuated` REQUIRES a parent — a zero-hash one is `MintError::MissingParent` \
         — so it can never produce a root, and landed §5.6 bounds the child by that parent in \
         scope and expiry. ⚠ Its SDK caller now inherits the parent's `expires_at` when the \
         host passes none; see `cross_peer_cap.rs`.",
    ),
    (
        "core/peer/src/connection.rs",
        1,
        At::PeerOwn,
        "The handshake mint, at both ends (-P: `mint_or_reuse_handshake_token`, one slot): \
         §4.7's `authenticate`/`renew` token and the §6.5 (b) reciprocal grant, which takes \
         the same floor-∪-policy answer as the inbound half — *posture not direction*. Its \
         grants are floor ∪ the matched policy entry's — this peer's own posture under its own \
         policy — and S-6 gives it the entry's `ttl_ms`. A handshake is not a caller's \
         request: the caller presents no capability at it.",
    ),
    (
        "core/peer/src/lib.rs",
        1,
        At::PeerOwn,
        "`create_handler_grant`: the scope is the handler's COMPILED `internal_scope()`, never \
         caller-supplied, and under revision 14 the fallback is `[]` rather than the deleted \
         default self-grant.",
    ),
    (
        "core/peer/src/remote.rs",
        1,
        At::PeerOwn,
        "The INBOX §5.1 `deliver_token` (the §6.5 (b) reciprocal mint moved to \
         `core/peer/src/connection.rs` with -P). Its `handlers` is the \
         constant `system/inbox`; only its RESOURCE is caller-chosen, and §3.6a's bound on \
         `deliver_to` is **not built** (go reports the same, `-10-11-a` §4 item 4).",
    ),
    (
        "extensions/capability/src/lib.rs",
        5,
        At::Caller("request_rejected_when_exceeds_policy_entry"),
        "Five: `request`'s token (landed §6.2 step 3 — the one mint that always had this \
         bound, and S-15's model for the rest); the policy-ceiling probe and the `configure` \
         probe, both compared against and never signed; `delegate`, a child under \
         `parent: Some(..)`; and `mint_and_return`, which signs whatever those callers \
         computed. ⚠ The `configure` entry's own bound is \
         `s15_configure_beyond_the_callers_capability_is_refused` and its stamping is \
         `s15_configure_stamps_the_entry_and_drops_the_callers_values`.",
    ),
    (
        "extensions/continuation/src/lib.rs",
        1,
        At::NotAMint,
        "`install`'s `deliver_to` probe (CONTINUATION §3.6a v1.27, X-12 surface 4): the \
         grant the dispatch will later mint, compared against the installer's presented \
         capability and never signed. The token itself is minted in `core/peer/src/remote.rs` \
         (`generate_result_deliver_token`), bounded by its dispatch window; the bound's row is \
         `class4_deliver_to_beyond_the_installers_capability_is_refused`.",
    ),
    (
        "extensions/handler-ops/src/lib.rs",
        1,
        At::Caller("register_beyond_the_callers_capability_is_refused"),
        "`register`'s grant, now bounded by the registrant's presented capability in scope \
         (rule 1), time (`register_under_an_expiring_token_mints_an_expiring_grant`) and \
         revocation (`register_chains_the_grant_to_the_callers_presented_capability`). \
         ⚠ The peer's own `register` is exempt on `ctx.peer_root` and carries no `parent`.",
    ),
    (
        "extensions/identity/src/ops/configure.rs",
        1,
        At::NotAMint,
        "S-15 rule 1's attenuation PROBE for `controller_grants` — compared against the \
         presented capability and never signed or persisted. ⭐ The gate demanded this \
         entry the moment the probe was written, which is the bargain working: a probe is \
         not a mint, and saying so is a one-line decision somebody now has to make rather \
         than one nobody is asked.",
    ),
    (
        "extensions/identity/src/handler.rs",
        1,
        At::Caller("s15_controller_grants_beyond_the_callers_capability_is_refused"),
        "`issue_peer_to_controller_cap` — a root whose grants ARE caller-written \
         (`configure`'s `controller_grants` params field). Rule 1 at the call; rules 2–3 \
         reach it THROUGH THE RECORD (IDENTITY repair set §7.6, ruled 2026-11-07): \
         `peer_config` carries `minted_under` and the caller's `expires_at`, the cap carries \
         neither `parent` nor `minted_under` and expires no later than the record, and every \
         mint that reads the record checks its link \
         (`s76_a_callers_record_carries_the_link_and_a_revoked_one_mints_nothing`).",
    ),
    (
        "extensions/role/src/handler.rs",
        3,
        At::PeerOwn,
        "`derive_and_persist_token` is the choke point both `assign` and the re-derive \
         cascade reach; `delegate` passes `parent: Some(..)` and is a child; \
         `build_hypothetical_token` is the RL2 probe, compared against and never persisted. \
         ⛔ **`assign`/`derive` are on revision 14's *to read* list for S-15** — *\"Not yet \
         read against it, and read before the fold: `EXTENSION-ROLE` assign and derive\"* — \
         so this is `PeerOwn` **pending that reading**, not settled. RL2 is the only bound \
         today, and `author` is threaded in ready for rule 1.",
    ),
];

/// ⛔ **A floor, because a scan that finds nothing reports clean.** Mutating the
/// needle to something absent would otherwise produce an empty map that equals
/// an empty pin.
const FLOOR: usize = 20;

#[test]
fn every_capability_construction_is_classified_by_at_whose_request() {
    let found = scan();
    let pinned: BTreeMap<String, usize> = SITES
        .iter()
        .map(|(f, n, _, _)| ((*f).to_string(), *n))
        .collect();

    assert_eq!(
        found, pinned,
        "a capability construction appeared, moved or vanished.\n\n\
         S-15 makes every mint owe one answer — **at whose request?** If it is a caller's, \
         the mint is attenuated from the caller's presented capability in scope, time and \
         revocation, and this table names the TEST that proves it. If it is the peer's own \
         act, say which act. Then add the file to `SITES`, in this edit.\n\n\
         If a count DROPPED, say which mint path went away and why in the commit \
         message.\n\n\
         found: {found:#?}\npinned: {pinned:#?}"
    );

    let total: usize = found.values().sum();
    assert!(
        total >= FLOOR,
        "the scan matched {total} constructions, below the floor of {FLOOR} — the needle has \
         stopped matching the tree, and a scanner that finds nothing agrees with any pin"
    );
}

/// ⛔ **THE HALF THE OLD GATE DID NOT HAVE: a named test must EXIST.**
///
/// go's `-10-10-c` §2.2, on its own equivalent gate passing a site whose reason
/// was false: *"Nothing checked that sentence, and it was false. **A
/// classification gate makes sure every site has a reason. It does not make the
/// reason true.**"* A test name is the weakest reason a build can verify, and
/// it is strictly better than prose.
#[test]
fn every_caller_requested_mint_names_a_test_that_exists() {
    let root = workspace_root();
    let mut files = Vec::new();
    for dir in ["core", "extensions", "cmd", "bindings"] {
        collect_rs(&root.join(dir), &mut files);
    }
    // Test sources are EXCLUDED from `scan` and must be INCLUDED here — the
    // named tests live in `tests/` directories and `tests.rs` modules, which is
    // exactly what `scan` skips.
    let mut haystack = String::new();
    for path in &files {
        haystack.push_str(&std::fs::read_to_string(path).unwrap_or_default());
    }
    for dir in ["core", "extensions", "cmd", "bindings"] {
        collect_all_rs(&root.join(dir), &mut haystack);
    }
    assert!(
        haystack.len() > 1_000_000,
        "the haystack is {} bytes — it has stopped reading the tree, and an empty haystack \
         fails every name for the wrong reason",
        haystack.len()
    );

    for (file, _, at, _) in SITES {
        if let At::Caller(test_name) = at {
            assert!(
                haystack.contains(&format!("fn {test_name}(")),
                "`{file}` is classified as minting at a CALLER's request and names \
                 `{test_name}` as what bounds it — and **no test by that name exists in \
                 this tree.** A reason the build cannot check is prose, which is the \
                 failure `entity-core-go` measured on its own gate (`-10-10-c` §2.2). \
                 Either write the test or re-classify the site."
            );
        }
    }
}

/// ⛔ **-K §3.4 (Amendments 2–4): EVERY TOKEN THIS PEER MINTS AT RUNTIME DRAWS
/// A NONCE — roots and the links it delegates itself — and the constructions
/// that do not are a CLOSED, reasoned set** (go's
/// `TestEveryRuntimeMintSiteDrawsANonce`).
///
/// A runtime mint without one reproduces a revoked token's bytes after a
/// restart, or a same-millisecond twin (keystone F280): the new record
/// re-admits the revoked root and every child delegated from it. A new
/// construction that draws none, and is not listed here with its reason, fails
/// the build. ⚠ **Per CONSTRUCTION, not per file** — our files mix a signed
/// mint with an unsigned probe, and a per-file `contains` would let one stand
/// for the other.
const NONCE_EXEMPT: &[(&str, usize, &str)] = &[
    (
        "bindings/sdk/src/sdk.rs",
        1,
        "the §6.9a owner self-cap: configured authority re-minted at its STORED `created_at` on \
         every build so an unchanged cap keeps its hash (B-153); -K §3.4 lets it omit the nonce",
    ),
    (
        "core/capability/src/lib.rs",
        1,
        "`from_entity`, the decoder: it carries the nonce the bytes carry (`nonce,`) and mints \
         nothing",
    ),
    (
        "core/peer/src/lib.rs",
        1,
        "`create_handler_grant`: a configured handler self-grant, re-issued at every start \
         (Amendment 3: a revoked one stays revoked until its configuration changes — go \
         exempts the same)",
    ),
    (
        "extensions/capability/src/lib.rs",
        4,
        "four PROBES, compared against and never signed: `request`'s and `delegate`'s draft \
         child (the signed token is `mint_and_return`'s, which draws), the policy-ceiling \
         token and the `configure` probe",
    ),
    (
        "extensions/continuation/src/lib.rs",
        1,
        "`install`'s `deliver_to` probe, never signed",
    ),
    (
        "extensions/identity/src/ops/configure.rs",
        1,
        "S-15 rule 1's attenuation probe for `controller_grants`, never signed",
    ),
    (
        "extensions/role/src/handler.rs",
        1,
        "`build_hypothetical_token`, the RL2 probe, never signed",
    ),
];

#[test]
fn every_runtime_mint_draws_a_nonce_and_the_exemptions_are_named() {
    let mut undrawn: BTreeMap<String, usize> = BTreeMap::new();
    let mut drawn = 0usize;
    for (file, body) in constructions() {
        if body.contains("Nonce::fresh()") {
            drawn += 1;
        } else {
            *undrawn.entry(file).or_insert(0) += 1;
        }
    }
    let pinned: BTreeMap<String, usize> = NONCE_EXEMPT
        .iter()
        .map(|(f, n, _)| ((*f).to_string(), *n))
        .collect();
    assert_eq!(
        undrawn, pinned,
        "a capability construction that draws no nonce appeared, moved or vanished.\n\n\
         -K §3.4 (Amendments 2–4): every token this peer mints at runtime, a root or a link \
         it delegates itself, carries `nonce: Some(Nonce::fresh())` — chosen by the minter, \
         never taken from a request. Only configured authority re-issued at every start, a \
         probe that is never signed, and the decoder may omit it; list such a site in \
         `NONCE_EXEMPT` with its reason.\n\nundrawn: {undrawn:#?}\npinned: {pinned:#?}"
    );
    assert!(
        drawn >= 10,
        "only {drawn} constructions draw a nonce — the scan has stopped seeing the mint sites"
    );
}

/// Every `CapabilityToken { … }` construction in non-test source, with its
/// brace-matched body — the same exclusions as [`scan`].
fn constructions() -> Vec<(String, String)> {
    let root = workspace_root();
    let mut files = Vec::new();
    for dir in ["core", "extensions", "cmd", "bindings"] {
        collect_rs(&root.join(dir), &mut files);
    }
    let mut out = Vec::new();
    for path in files {
        let src = std::fs::read_to_string(&path).unwrap_or_default();
        let src = match src.find("#[cfg(test)]") {
            Some(i) => &src[..i],
            None => &src[..],
        };
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let mut from = 0usize;
        while let Some(at_rel) = src[from..].find("CapabilityToken {") {
            let at = from + at_rel;
            from = at + 1;
            let line_start = src[..at].rfind('\n').map(|i| i + 1).unwrap_or(0);
            let pre = &src[line_start..at];
            if pre.contains("struct ")
                || pre.contains("impl ")
                || pre.contains("fn ")
                || pre.trim_end().ends_with("->")
                || pre.trim_end().ends_with("-> &")
            {
                continue;
            }
            let open = at + "CapabilityToken ".len();
            let mut depth = 0i32;
            let mut end = open;
            for (i, c) in src[open..].char_indices() {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = open + i;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            out.push((rel.clone(), src[open..=end].to_string()));
        }
    }
    out
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

/// Every `CapabilityToken { … }` construction in non-test source.
///
/// Excluded, and each exclusion is a shape that is not a construction: the
/// struct definition, an `impl` block, a function signature, and a `-> Type {`
/// return position. Test code is excluded by three rules — a `tests/`
/// directory, a `tests.rs` module file, and everything after the first
/// `#[cfg(test)]` in a file — because a fixture's hand-built token is not a
/// mint this peer performs.
fn scan() -> BTreeMap<String, usize> {
    let root = workspace_root();
    let mut files = Vec::new();
    for dir in ["core", "extensions", "cmd", "bindings"] {
        collect_rs(&root.join(dir), &mut files);
    }
    assert!(
        files.len() > 100,
        "the scan found only {} .rs files — it has stopped looking at the tree",
        files.len()
    );

    let mut out = BTreeMap::new();
    for path in files {
        let src = std::fs::read_to_string(&path).unwrap_or_default();
        let src = match src.find("#[cfg(test)]") {
            Some(i) => &src[..i],
            None => &src[..],
        };
        let mut n = 0usize;
        let mut from = 0usize;
        while let Some(rel) = src[from..].find("CapabilityToken {") {
            let at = from + rel;
            from = at + 1;
            let line_start = src[..at].rfind('\n').map(|i| i + 1).unwrap_or(0);
            let pre = &src[line_start..at];
            if pre.contains("struct ")
                || pre.contains("impl ")
                || pre.contains("fn ")
                || pre.trim_end().ends_with("->")
                || pre.trim_end().ends_with("-> &")
            {
                continue;
            }
            n += 1;
        }
        if n > 0 {
            let rel = path
                .strip_prefix(&root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, n);
        }
    }
    out
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            // `tests/` holds integration fixtures, `target/` build output.
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if name == "tests" || name == "target" {
                continue;
            }
            collect_rs(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs")
            && path.file_name().is_some_and(|n| n != "tests.rs")
        {
            out.push(path);
        }
    }
}

/// Every `.rs` file including test sources, concatenated — the haystack the
/// named-test check greps.
fn collect_all_rs(dir: &Path, out: &mut String) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().unwrap_or_default() == "target" {
                continue;
            }
            collect_all_rs(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push_str(&std::fs::read_to_string(&path).unwrap_or_default());
        }
    }
}

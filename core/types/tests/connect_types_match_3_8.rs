//! ⛔ **The three `system/protocol/connect/*` types are pinned to §3.8's
//! listing, member for member and optionality for optionality** (`0.8.3.26`).
//!
//! **Why this gate exists at all, when 2,966 other tests did not notice.**
//! Before this file, `hello` declared a `nonce` that `0.8.3.26` retired and a
//! `compression` and an `encryption` that §3.8 never listed, and
//! `authenticate` declared a `nonce` and was missing five members. **Every one
//! of those was invisible to this whole tree**: nothing in it reads
//! `hello.compression`, so no test could go red, and a missing *declaration*
//! breaks no local code path either. The only instrument that sees any of it is
//! `entity-core-go`'s `type_system.type_system_protocol_connect_*_match` — a
//! cross-impl row, which `AGENTS.md` names as the one class a same-side suite
//! structurally cannot catch.
//!
//! ⚠ **A served type is public surface** (`AGENTS.md`: *"the wire contract we
//! implement"*), and a peer fetches ours to decide what to send us. So a
//! declaration carrying a deleted member is not cosmetic: it tells a
//! conformant counterparty to populate a field we will ignore, and — in the
//! `nonce` case — it told one to expect a challenge this protocol no longer
//! issues.
//!
//! ⭐ **The assertion is a CLOSED set, not a subset.** `assert!(has("x"))` over
//! a list is what let three deleted members live here for a revision: a
//! positive check cannot see a field nobody named. Each type below is compared
//! as an exact set of `(name, optional)` pairs, so **adding** a member fails
//! this gate too, and whoever adds it has to name §3.8's line for it.

use std::collections::BTreeSet;

use entity_types::core_types::all_core_types;
use entity_types::TypeDefinition;

fn find(name: &str) -> Option<TypeDefinition> {
    all_core_types().into_iter().find(|d| d.name == name)
}

/// §3.8's listing for one type: `(member, optional)`.
fn declared(name: &str) -> BTreeSet<(String, bool)> {
    let def = find(name).unwrap_or_else(|| panic!("{name} is not registered — §3.8 declares it"));
    def.fields
        .iter()
        .map(|(f, spec)| (f.clone(), spec.optional))
        .collect()
}

fn expect(name: &str, members: &[(&str, bool)]) {
    let want: BTreeSet<(String, bool)> = members
        .iter()
        .map(|(m, o)| ((*m).to_string(), *o))
        .collect();
    let got = declared(name);
    let extra: Vec<_> = got.difference(&want).collect();
    let missing: Vec<_> = want.difference(&got).collect();
    assert!(
        extra.is_empty() && missing.is_empty(),
        "{name} does not match §3.8's listing.\n  \
         declared and NOT in §3.8 (or wrong optionality): {extra:?}\n  \
         in §3.8 and NOT declared (or wrong optionality): {missing:?}\n\n\
         §3.8 is the authority for membership and `0.8.3.26` is the revision. \
         ⚠ A member here is **public surface** — `entity-core-go`'s \
         `type_system_protocol_connect_*_match` is the only thing that measures \
         it, and nothing in this tree will go red for a wrong answer."
    );
}

/// The responder's declaration — its first frame's root (§4.1, §4.4).
///
/// ⛔ **No `nonce`:** `0.8.3.26` retires the issued nonce outright — *"the
/// session's binding `h` replaces the issued nonce"* — and §4.7 makes
/// `invalid_nonce` MUST-NOT-emit.
///
/// ⛔ **No `compression` and no `encryption`:** a pre-session fossil. §4.0 is
/// the sole protection and is not negotiable (*"a protection that can be
/// negotiated off is removed by whoever is on the path"*), so there is nothing
/// for a hello to advertise. §3.8 never listed either.
#[test]
fn hello_declares_exactly_3_8s_members() {
    expect(
        "system/protocol/connect/hello",
        &[
            ("peer_id", false),
            ("protocols", false),
            // ⛔ Required, and the type is the enforcement point — this member
            // went missing once and every core-rust peer was refused at `hello`
            // by every go peer until `0.8.3.22` (AGENTS.md).
            ("timestamp", false),
            ("hash_formats", true),
            ("key_types", true),
            // S-8's declared `S` (§5.5). Optional in §3.8's own listing, which
            // is why an `Option` is the honest shape here and was not for
            // `timestamp`.
            ("skew_ms", true),
            // ⛔ **`once_max_ms` — carried-request proposal DRAFT 3 §4.2b item
            // 7** (F103/RP-1): *"in **both** `hello` and `authenticate`,
            // because the session is symmetric (§4.1): present means offered,
            // and its value is item 4's longest lifetime."*
            //
            // ⚠ **Optional, and absent on this peer's wire** — we do not offer
            // `once`, and *present means offered*, so emitting it would declare
            // a guarantee we refuse. The member is declared so a counterpart
            // reads our silence as *not offered* rather than as an unknown
            // shape; it is also what go's descriptor carries.
            ("once_max_ms", true),
        ],
    );
}

/// The initiator's identity and declarations (§4.6).
///
/// ⭐ **`protocols`, `timestamp`, `hash_formats` and `key_types` live here
/// because `0.8.3.26` INVERTED the flow.** The responder's `hello` is now its
/// first frame, sent before it has heard anything, so the initiator has no
/// `hello` of its own to carry declarations on — `authenticate` is the only leg
/// it sends, and §4.6 step 0 negotiates all of them off it.
///
/// `grant` is §4.4's symmetry half: *"Both ends grant by one rule — floor ∪ the
/// granter's policy entry for that identity."* Optional, because a peer that
/// serves nothing has an empty floor.
#[test]
fn authenticate_declares_exactly_3_8s_members() {
    expect(
        "system/protocol/connect/authenticate",
        &[
            ("peer_id", false),
            ("public_key", false),
            ("key_type", false),
            ("protocols", false),
            ("timestamp", false),
            ("hash_formats", true),
            ("key_types", true),
            ("grant", true),
            // §4.2b item 7's other half — the symmetric declaration. See the
            // `hello`'s note.
            ("once_max_ms", true),
        ],
    );
}

/// The entity that replaced the issued nonce (§4.6).
///
/// ⭐ **Three members, three attacks:** *"A proof cannot be reflected
/// (`role`), replayed on another session (`binding`), or claimed by another key
/// (`peer_id`)."* All three are required — an optional one would make the
/// attack it defeats representable.
///
/// ⛔ **Two more since 2026-10-15 — K-1 and K-2** (channel proposal DRAFT 4
/// §3): `channel` names the binding the value came from, `declarations` is the
/// content hash of the declaration the proof travels with.
///
/// ⛔ **REQUIRED SINCE THE SWITCH, AND THE TRANSITION'S SPLIT IS CLOSED**
/// (`0.8.3.29` §1.1). These were `optional` here while F113's *emit first,
/// enforce second* window was open — the honest shape then, because a proof
/// from a peer built to the landed text genuinely omitted them and a secure
/// binding accepted it. §4.6 step 1 now refuses that proof **on every
/// binding**, so the listing follows the wire.
///
/// ⚠ **The optionality outlived the wire change by one commit, and only go saw
/// it.** `type_system_protocol_connect_session_proof_match` reported *field
/// "channel": spec mismatch (local: primitive/string, remote:
/// primitive/string?)* — `local` is go, `remote` is us — **after** our own
/// `session_proof::verify` had been made to refuse the absence. Every
/// `session_layer` row was green and this is a WARN, so no category total and
/// nothing in this tree would ever have reported it. *A descriptor that lags
/// its own wire is a divergence with no code path to find it* — third instance
/// in this file, and the first where the lag was an OPTIONALITY rather than a
/// missing member.
///
/// ⭐ **This gate is why they are here at all.** K-1 and K-2 were built on the
/// wire — every `session_layer` row green against go — and these two lines were
/// missed, so go's registry had the members and ours did not. Its
/// `type_system_protocol_connect_session_proof_match` saw it as a **WARN**
/// (open-type-tolerable), which is precisely how it sits unnoticed while the
/// categories read clean.
#[test]
fn session_proof_declares_exactly_3_8s_members() {
    expect(
        "system/protocol/connect/session-proof",
        &[
            ("role", false),
            ("peer_id", false),
            ("binding", false),
            ("channel", false),
            ("declarations", false),
        ],
    );
}

/// `connect:renew` *"takes empty params and returns a
/// `system/capability/grant`"* (§3.8's closing line), so it declares **no
/// params type** — and the absence is the assertion.
///
/// ⚠ **A `system/protocol/connect/renew` type would be a minted one**, and
/// `AGENTS.md`'s boundary forbids inventing protocol: §3.8 gives `renew` a
/// sentence rather than a block precisely because there is nothing to declare.
#[test]
fn renew_has_no_params_type_to_declare() {
    assert!(
        find("system/protocol/connect/renew").is_none(),
        "§3.8 gives `connect:renew` empty params and no type block; declaring \
         one would be minting protocol (AGENTS.md's boundary)"
    );
}

/// ⛔ **`system/protocol/connect/session-proof` is a RATIFIED-CORE type and a
/// peer serves it**, which is what go's `types_all_present` measures: *"1
/// ratified-core types missing from remote"* was this type's absence.
#[test]
fn the_three_connect_types_are_all_registered_and_servable() {
    for name in [
        "system/protocol/connect/hello",
        "system/protocol/connect/authenticate",
        "system/protocol/connect/session-proof",
    ] {
        assert!(
            find(name).is_some(),
            "{name} must be registered — a peer serves its own ratified-core \
             types at `system/type/{{name}}` and go fetches them"
        );
    }
}

// ---------------------------------------------------------------------------
// The subscription record and its notification — the same CLOSED-set check,
// against A-67 DRAFT 3 Amendment 2 §14.1 rather than §3.8.
// ---------------------------------------------------------------------------

/// ⛔ **`system/subscription/notification`: `uri` is OPTIONAL** (§14.1,
/// G-20d-3: *"`uri` becomes optional"*). A notification at the `event`
/// disclosure level carries `subscription_id` and `event` only, so a
/// descriptor still marking `uri` required tells a counterparty our `event`
/// notifications are malformed — go's reflected descriptor already has it
/// `omitempty`, and only its `type_system_*_match` would see the drift.
#[test]
fn subscription_notification_declares_exactly_its_members() {
    expect(
        "system/subscription/notification",
        &[
            ("subscription_id", false),
            ("event", false),
            ("uri", true),
            ("hash", true),
            ("previous_hash", true),
        ],
    );
}

/// ⛔ **`system/subscription` carries the stored verdict `disclosure` and the
/// `subscriber_capability` it was reached under** (§14.1), both optional on
/// the wire, both read (and re-decided) by the load.
#[test]
fn subscription_record_declares_exactly_its_members() {
    expect(
        "system/subscription",
        &[
            ("subscription_id", false),
            ("pattern", false),
            ("events", false),
            ("deliver_uri", false),
            ("deliver_operation", false),
            ("subscriber_identity", false),
            ("deliver_token", false),
            ("created_at", false),
            ("limits", true),
            ("include_payload", true),
            ("subscriber_capability", true),
            ("disclosure", true),
        ],
    );
}

//! Connection handshake logic (§4).
//!
//! Per spec §4.1, handshake messages are EXECUTE/EXECUTE_RESPONSE:
//! - Hello: EXECUTE targeting system/protocol/connect, operation "hello"
//! - Authenticate: EXECUTE targeting system/protocol/connect, operation "authenticate"
//!
//! The hello/authenticate data is the params entity inside the EXECUTE.

use entity_crypto::{IdentityKeypair, KeyType, PeerId};
use entity_entity::{Entity, Envelope};
use entity_hash::Hash;
use entity_types::{TYPE_AUTHENTICATE, TYPE_EXECUTE, TYPE_HELLO};

use crate::ProtocolError;

/// Connection path — sole pre-authorized path (§4.2).
pub const CONNECT_PATH: &str = "system/protocol/connect";

/// Connection state machine (§4.1).
///
/// ⛔ **Only the INITIATOR is ever in [`AwaitingHello`](ConnectionState::AwaitingHello),
/// because the responder is the peer that speaks first `[MUST]` (§4.1,
/// 0.8.3.26).** *"Immediately after `M2` the responder sends its first frame"* —
/// so a responder's connection goes straight to `AwaitingAuthenticate` and there
/// is no state in which it waits to be greeted. Pre-`.26` this enum ran the
/// other way round and the responder's `AwaitingHello` was the state a
/// `hello` EXECUTE arrived in; that EXECUTE no longer exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// **The initiator**, after the §4.0 key exchange, awaiting the responder's
    /// first frame (§4.1). Never a responder state — see the type's note.
    AwaitingHello,
    /// Awaiting `authenticate`. The **responder** is here from the moment it
    /// has sent its first frame; the initiator from the moment it has sent
    /// `authenticate`.
    AwaitingAuthenticate,
    /// Fully connected.
    Established,
}

/// Parsed hello entity data — **the responder's declaration** (§3.8, §4.1).
///
/// ⛔ **There is no `nonce` member, and its absence is the mechanism `[MUST]`
/// (§4.7 *Retired*, 0.8.3.26).** *"The session's binding `h` replaces the issued
/// nonce."* A field here would be an undeclared extra member — MUST-ignore on
/// the wire ([ADR-0002]) and therefore invisible — while making this type
/// disagree with §3.8, which is the `R-NONCE-1` shape: the declarations were
/// retired and the flow was not, so our encoder and our served type said
/// different things for a day.
#[derive(Debug, Clone)]
pub struct HelloData {
    pub peer_id: String,
    pub protocols: Vec<String>,
    /// `content_hash_format` strings (§8.2), preference-ordered. A
    /// **single active value** field (§4.5): the connection's active format
    /// is the first match in the initiator's order. Absent on the wire
    /// defaults to `["ecfv1-sha256"]` (§4.5).
    pub hash_formats: Vec<String>,
    /// `key_type` strings (§3.5), an **accept-set** (§4.5): the set of
    /// key types this peer can verify. Absent on the wire defaults to
    /// `["ed25519"]` (§4.5).
    pub key_types: Vec<String>,
    /// `hello.timestamp` — **required**, an unsigned integer, and its value is
    /// never a reason to refuse (§3.8; §4.6; §4.7 step 4; 0.8.3.22).
    ///
    /// ⛔ **Not `Option<u64>`, and the type IS the fix.** This field was
    /// optional here and every one of the six `HelloData` constructions in the
    /// tree set it to `None`, so `to_entity` emitted no `timestamp` key at all
    /// — which `entity-core-go` @ `0d70141` refuses `400 invalid_request`.
    /// `entity-browser-rust` measured it live
    /// (`ROUTING-2026-10-02-a-entity-core-rust-…`): a real browser dialling a
    /// real go peer, handshake complete at 14:01 and **refused at `hello`** at
    /// 14:45 with nothing but go's version moving. For that window every
    /// core-rust peer — browser, Tauri desktop node, Godot binding — could not
    /// dial a go peer at all.
    ///
    /// ⚠ **An `Option` here made the omission invisible to this whole cohort**,
    /// because our own responder did not enforce the member either: rust↔rust
    /// passed in both directions. That is *cohort-consistent, not independent
    /// convergence* — a missing required member cannot be seen by a cohort
    /// uniformly permissive about it, and it took a second implementation
    /// dialling us for real. Making the field non-optional moves the obligation
    /// from "remember it at six call sites" to the compiler, which is the only
    /// reason the **next** required member will not land the same way.
    pub timestamp: u64,
    /// ⛔ **`skew_ms` — this peer's declared `S` (§5.5, S-8), OPTIONAL**
    /// (revision 13: *"The hello carries optional `skew_ms` instead of
    /// `freshness`"*; revision 14's §3.8 hello shape).
    ///
    /// S-8: *"`S` its skew: at most **300 s** (a protocol constant),
    /// RECOMMENDED 30 s, **declared in its documentation and its `hello`
    /// (`skew_ms`)**."* A counterparty reads it to know how wide this verifier's
    /// tolerance is, which is what makes K-24's boundary rows drivable *"at a
    /// declared `S`"* rather than against a guess.
    ///
    /// ⚠ **`Option`, deliberately, and this is NOT the `hello.timestamp`
    /// mistake repeated.** The two look identical in the type and are opposite
    /// in the specification: `timestamp` is **required**, which is exactly why
    /// an `Option` there made a missing key both representable and invisible
    /// (see above). `skew_ms` is *optional* in revision 14's own §3.8 listing,
    /// so absent is a conformant encoding and the `Option` is the honest shape.
    /// **The rule is "match the specification's optionality", not "never use
    /// `Option` on a hello field".**
    pub skew_ms: Option<u64>,
}

/// A `hello.timestamp` value for a hello we are about to send: milliseconds
/// since the Unix epoch (§3.8; 0.8.3.22).
///
/// §4.6 makes the value **informational** — a responder MUST NOT refuse a
/// `hello` for it, including for clock skew — so the unit is not a cross-impl
/// agreement and ms-vs-s is not an interop question. `entity-core-py` also
/// sends `now_ms`; matching it keeps the cohort's three values comparable in a
/// log, which is the only thing the choice buys.
///
/// `web_time`, not `std::time`: `SystemTime::now()` **panics** on
/// wasm32-unknown-unknown, and the browser is the transport that found this
/// bug in the first place.
pub fn hello_timestamp_now() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

impl HelloData {
    /// Parse hello data from an entity.
    pub fn from_entity(entity: &Entity) -> Result<Self, ProtocolError> {
        if entity.entity_type != TYPE_HELLO {
            return Err(ProtocolError::Invalid(format!(
                "expected {}, got {}",
                TYPE_HELLO, entity.entity_type
            )));
        }

        let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice())
            .map_err(|e| ProtocolError::Invalid(e.to_string()))?;
        let map = value
            .as_map()
            .ok_or_else(|| ProtocolError::Invalid("hello data must be a map".into()))?;

        let mut peer_id = None;
        let mut protocols = Vec::new();
        let mut hash_formats: Option<Vec<String>> = None;
        let mut key_types: Option<Vec<String>> = None;
        let mut timestamp = None;
        let mut skew_ms: Option<u64> = None;

        // A mistyped declaration is not an empty one (as `authenticate`'s:
        // §4.7 step 4, `-41-A` Z6). Null is absent (§1.3).
        let str_array = |v: &ciborium::Value| -> Result<Option<Vec<String>>, ProtocolError> {
            if v.is_null() {
                return Ok(None);
            }
            v.as_array()
                .and_then(|arr| {
                    arr.iter()
                        .map(|v| v.as_text().map(|s| s.to_string()))
                        .collect::<Option<Vec<_>>>()
                })
                .map(Some)
                .ok_or_else(|| {
                    ProtocolError::Invalid(
                        "hello's `protocols`, `hash_formats` and `key_types` are arrays of \
                         strings (§3.8)"
                            .into(),
                    )
                })
        };

        for (k, v) in map {
            match k.as_text() {
                Some("peer_id") => peer_id = v.as_text().map(|s| s.to_string()),
                Some("protocols") => protocols = str_array(v)?.unwrap_or_default(),
                Some("hash_formats") => hash_formats = str_array(v)?,
                Some("key_types") => key_types = str_array(v)?,
                Some("timestamp") => {
                    timestamp = v.as_integer().and_then(|i| u64::try_from(i).ok());
                }
                // S-8's declared `S` (revision 13). ⚠ **An unreadable value is
                // the same as absent here, and that is right**: §4.6 forbids
                // refusing a `hello` for a declaration's value, and `skew_ms`
                // is the counterparty's statement about *its own* tolerance —
                // nothing this verifier does depends on it.
                Some("skew_ms") => {
                    skew_ms = v.as_integer().and_then(|i| u64::try_from(i).ok());
                }
                _ => {}
            }
        }

        // §4.7 **step 4, structure** `[MUST]`: *"a required field absent, or not
        // of its declared type: `400 invalid_request`. Members include … an
        // absent `peer_id` or `nonce` field (in `hello` or `authenticate`)"*
        // (0.8.3.14 names the `nonce` member explicitly, against the
        // `invalid_nonce` row it also matches). `MissingField` carries no
        // registry entry, so it surfaced as the CALL SITE's default code — which
        // on the authenticate path is `authentication_failed`, i.e. `(400,
        // authentication_failed)`: a pair in no row of §4.7, telling a caller its
        // credentials failed when they were never examined.
        //
        // "Not of its declared type" lands here too, and by construction: the
        // decode loop above leaves a wrongly-typed `nonce` (text instead of
        // bytes) as `None`, which is the same input to this rule.
        //
        // ⛔ **`nonce` is NOT in the list any more, and it is not merely
        // tolerated — a peer MUST NOT emit it** (§4.7 *Retired*, 0.8.3.26).
        // 0.8.3.14 had named it explicitly as a step-4 member here; `h`
        // replaced it, so the comment below about the `invalid_nonce` row
        // describes a code this tree no longer has.
        //
        // ⚠ **The member list above is illustrative, and reading it as closed
        // is what cost this tree `0.8.3.22`.** §4.7 step 4 says so in terms:
        // *"§3.8's declarations define membership and the members named here
        // are illustrative; the connect handler owes this step at every
        // type-conformance level (§2.11)."* The enumeration here was written
        // against the pre-`0.8.3.22` text, `timestamp` was added to §3.8, and
        // nothing re-read the list — so the handler enforced a membership
        // snapshot instead of §3.8. The `timestamp` guard below is that unit;
        // **the rule it teaches is that §3.8 is the authority and this comment
        // is a reading aid.**
        Ok(HelloData {
            // S-8's declared `S`, optional — absent means the counterparty
            // declares none and a reader uses its own.
            skew_ms,
            peer_id: peer_id.ok_or(ProtocolError::InvalidRequest(
                "hello.peer_id is required (§4.7 step 4)",
            ))?,
            protocols,
            // §4.5 defaults when the field is absent on the wire (pre-v7.69
            // peers): hash_formats → ["ecfv1-sha256"], key_types → ["ed25519"].
            hash_formats: hash_formats.unwrap_or_else(|| vec!["ecfv1-sha256".to_string()]),
            key_types: key_types.unwrap_or_else(|| vec!["ed25519".to_string()]),
            // §3.8 declares `timestamp` without `optional: true`, so absent —
            // or present and not an unsigned integer, which the decode loop
            // above also leaves as `None` — is step 4 (0.8.3.22).
            //
            // ⛔ **Absent and wrongly-typed collapse to one code on purpose**,
            // because step 4 gives them one: *"a field the connect type
            // declares without `optional: true` absent, **or any declared
            // field not of its declared type**: `400 invalid_request`."* A
            // negative integer reaches here as `None` via the failed
            // `u64::try_from`, which is the right disposition for the right
            // reason — an unsigned integer is what is declared.
            //
            // ⚠ **What this guard MUST NOT grow into is a check on the
            // VALUE.** §4.6: *"a responder MUST NOT refuse a `hello` for the
            // timestamp's value, including for clock skew, and it is not an
            // anti-replay input."* A year-stale timestamp is accepted. The
            // anti-replay mechanism is the nonce (§4.6), and a skew check here
            // would break every peer with a wrong clock while adding no
            // security — gated by `a_stale_hello_timestamp_is_accepted`.
            timestamp: timestamp.ok_or(ProtocolError::InvalidRequest(
                "hello.timestamp is required and MUST be an unsigned integer \
                 (§3.8, §4.7 step 4, 0.8.3.22)",
            ))?,
        })
    }

    /// Build a hello entity, **authored at the ECFv1-SHA-256 floor whatever
    /// this peer's home format is** `[MUST]` (§4.7, 0.8.3.14: *"both legs of
    /// `hello` are authored under the floor, ECFv1-SHA-256 (`0x00`)"* — there
    /// is no active format yet, so the value every party must read first is
    /// pinned, as §4.5a item 1a pins the identity entity).
    ///
    /// ⛔ **This used to be `Entity::new`, and that reads the PROCESS HOME
    /// format — so a peer started on a SHA-384 home authored its hello at
    /// `0x01` and was refused by every conformant responder at §4.7 step 4,
    /// its own included.** The receive half of the rule was already here and
    /// tested; the comment beside it asserted *"`to_entity` always emits the
    /// floor, which is the conformant shape"*, and that was true only while
    /// `default_hash_format()` happened to be the floor. A claim that holds by
    /// coincidence of a default reads exactly like one that holds by
    /// construction.
    ///
    /// ⚠ **Nothing in this tree could see it, and the reason generalises.**
    /// Every test and every lane runs on the default SHA-256 home, where the
    /// home format *is* the floor and the two spellings agree — so the
    /// encoder and the decoder agreed with each other and with every vector.
    /// `entity-core-go` hit the identical defect, found it only by running
    /// `HASH_TYPE=sha384 validate-complete.sh` (which it had not run since
    /// `0.8.3.14`), and reported that **go's gate could not measure anyone's
    /// SHA-384 handshake until go fixed its own** — so the cohort's SHA-384
    /// surface was unmeasured on both sides at once. Measured here before
    /// fixing, under `set_default_hash_format(0x01)`: `0x01`, not `0x00`.
    ///
    /// The fix is in the constructor rather than at the call sites for the
    /// reason go gives: the validator's own custom `hello` probes go through
    /// here too, so a call-site fix leaves the probes authoring at the home
    /// format and being refused at the floor check before reaching the step
    /// they test.
    pub fn to_entity(&self) -> Result<Entity, ProtocolError> {
        let mut entries = vec![(entity_ecf::text("peer_id"), entity_ecf::text(&self.peer_id))];

        if !self.protocols.is_empty() {
            let arr: Vec<entity_ecf::Value> = self.protocols.iter().map(entity_ecf::text).collect();
            entries.push((entity_ecf::text("protocols"), entity_ecf::Value::Array(arr)));
        }

        // §4.5 negotiation fields. Emitted in canonical key order (ECF sorts
        // keys, so source order here is irrelevant). Always advertised so a
        // v7.69 peer's preferences are explicit on the wire; a peer that
        // omits them is read with the §4.5 defaults by the receiver.
        if !self.hash_formats.is_empty() {
            let arr: Vec<entity_ecf::Value> =
                self.hash_formats.iter().map(entity_ecf::text).collect();
            entries.push((
                entity_ecf::text("hash_formats"),
                entity_ecf::Value::Array(arr),
            ));
        }
        if !self.key_types.is_empty() {
            let arr: Vec<entity_ecf::Value> = self.key_types.iter().map(entity_ecf::text).collect();
            entries.push((entity_ecf::text("key_types"), entity_ecf::Value::Array(arr)));
        }

        // §3.8 declares `timestamp` required, so it is emitted unconditionally
        // — there is no `if let` to forget (0.8.3.22).
        //
        // `uinteger`, not `integer(ts as i64)`: step 4 refuses a `timestamp`
        // that is *"not an unsigned integer"*, and the `as i64` cast would
        // write CBOR major type 1 for any value past `i64::MAX`. That is
        // unreachable with a millisecond epoch and is still the wrong
        // instruction to leave in a required-field emitter — the declared type
        // is what the encoder should name.
        entries.push((
            entity_ecf::text("timestamp"),
            entity_ecf::uinteger(self.timestamp),
        ));

        // S-8's declared `S`. **Absent when we have nothing to declare** —
        // `AGENTS.md`: *"Optional fields SHOULD be absent (key not present),
        // not null"*, and emitting `null` here would change the hello's content
        // hash against go's and py's for the same declaration.
        if let Some(skew) = self.skew_ms {
            entries.push((entity_ecf::text("skew_ms"), entity_ecf::uinteger(skew)));
        }

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(entries));
        // `new_with_format(.., HASH_ALGORITHM_SHA256)` and NOT `Entity::new`,
        // which reads the process home format — see the doc comment.
        Entity::new_with_format(TYPE_HELLO, data, entity_hash::HASH_ALGORITHM_SHA256)
            .map_err(|e| ProtocolError::Invalid(e.to_string()))
    }
}

/// Parsed authenticate entity data — **the initiator's identity and
/// declarations** (§3.8, §4.6).
///
/// ⛔ **`authenticate` carries the initiator's whole negotiation surface now,
/// and `nonce` is gone `[MUST]` (§3.8, §4.7 *Retired*, 0.8.3.26).** Under the
/// responder-first flow there is no initiator `hello` to carry `protocols`,
/// `timestamp`, `hash_formats` or `key_types` — §4.6 step 0 reads them *here*,
/// and §4.7 steps 5–7 order their refusals. A peer that moved the flow and left
/// this type at its pre-`.26` shape would run §4.6 step 0 against fields that
/// never arrive, which is the half of `R-NONCE-1` the type system cannot see on
/// its own: every one of these is `Vec`/`u64`, so an omission is a *value*
/// fault, not a compile error. The gate is
/// `connect_types_match_3_8.rs`.
#[derive(Debug, Clone)]
pub struct AuthenticateData {
    pub peer_id: String,
    pub public_key: Vec<u8>,
    pub key_type: String,
    /// §3.8 required: the initiator's `protocols` (§4.5). Was the initiator
    /// `hello`'s until `.26` moved the declaration here.
    pub protocols: Vec<String>,
    /// §3.8 required, and **informational** — §4.6 Hardening forbids refusing a
    /// declaration for its value, *"including for clock skew"*. Non-`Option`
    /// for `HelloData::timestamp`'s reason: the type is the enforcement point
    /// for a required member.
    pub timestamp: u64,
    /// §3.8 optional. Absent on the wire defaults to `["ecfv1-sha256"]` (§4.5).
    pub hash_formats: Vec<String>,
    /// §3.8 optional, an **accept-set** (§4.5). Absent defaults to
    /// `["ed25519"]`.
    pub key_types: Vec<String>,
    /// §3.8 optional — *"the initiator's capability for the responder"* (§4.4's
    /// *Both ends grant by one rule*).
    ///
    /// A serving dialer sends one (*"with at least its floor"*,
    /// [`build_authenticate_envelope_with_grant`]); a dialer that serves
    /// nothing has an empty floor and sends none.
    ///
    /// The member is a **bare CBOR map** `{token: system/hash}` — §3.8 types it
    /// as a specific struct, not as `core/entity`, so it carries no
    /// `{type, data, content_hash}` wrapper (`AGENTS.md`). This field is its one
    /// `token` value; the token entity itself travels in `included`.
    pub grant: Option<Hash>,
}

impl AuthenticateData {
    /// Parse authenticate data from an entity.
    pub fn from_entity(entity: &Entity) -> Result<Self, ProtocolError> {
        // ⛔ **`InvalidRequest`, not `Invalid` — these three are §4.7 step 4
        // structure and they had no registry code at all.** `ProtocolError::Invalid`
        // carries none, so the pair that reached the wire was the CALL SITE's
        // default — `(400, authentication_failed)` on this path, which appears
        // in no row of §4.7 and tells a caller its credentials failed when they
        // were never examined. That is the identical shape `0.8.3.14` corrected
        // for an absent `nonce` field and `FM-1`/`FM-2` corrected twice over at
        // neighbouring sites.
        //
        // ⚠ **It became reachable with the flow inversion.** Pre-`.26` a params
        // entity of the wrong type arrived at `process_hello` first and
        // `build_hello_response_envelope`'s call site defaulted to
        // `invalid_request`, which is the conformant code by luck of which
        // helper the frame hit. Measured by the catch-all row in
        // `a_fresh_sessions_first_frame_earns_the_three_coded_refusals`.
        if entity.entity_type != TYPE_AUTHENTICATE {
            return Err(ProtocolError::InvalidRequest(
                "authenticate params must be a system/protocol/connect/authenticate                  entity (§4.7 step 4)",
            ));
        }

        let value: ciborium::Value =
            ciborium::from_reader(entity.data.as_slice()).map_err(|_| {
                ProtocolError::InvalidRequest(
                    "authenticate data does not decode as CBOR (§4.7 step 4)",
                )
            })?;
        let map = value.as_map().ok_or(ProtocolError::InvalidRequest(
            "authenticate data must be a map (§4.7 step 4)",
        ))?;

        let mut peer_id = None;
        let mut public_key = None;
        let mut key_type = None;
        let mut protocols = Vec::new();
        let mut timestamp = None;
        let mut hash_formats: Option<Vec<String>> = None;
        let mut key_types: Option<Vec<String>> = None;
        let mut grant = None;

        // ⛔ **A declaration of the wrong type is `400 invalid_request`, never
        // an empty one** (§4.7 step 4: *"any declared field not of its
        // declared type"*; `-41-A` Z6: `[]` is a present value that intersects
        // nothing, so reading garbage as `[]` gave a type error a value's
        // meaning). This filtered non-text elements and read a non-array as
        // `[]`, and a mistyped `key_type` read as absent, i.e. `"ed25519"`.
        // Null is absent (§1.3).
        let str_array = |v: &ciborium::Value| -> Result<Option<Vec<String>>, ProtocolError> {
            if v.is_null() {
                return Ok(None);
            }
            v.as_array()
                .and_then(|arr| {
                    arr.iter()
                        .map(|v| v.as_text().map(|s| s.to_string()))
                        .collect::<Option<Vec<_>>>()
                })
                .map(Some)
                .ok_or(ProtocolError::InvalidRequest(
                    "authenticate's `protocols`, `hash_formats` and `key_types` are arrays \
                     of strings (§3.8, §4.7 step 4)",
                ))
        };

        for (k, v) in map {
            match k.as_text() {
                Some("peer_id") => peer_id = v.as_text().map(|s| s.to_string()),
                Some("public_key") => public_key = v.as_bytes().map(|b| b.to_vec()),
                Some("key_type") if !v.is_null() => {
                    key_type = Some(v.as_text().map(|s| s.to_string()).ok_or(
                        ProtocolError::InvalidRequest(
                            "authenticate.key_type is a string (§3.8, §4.7 step 4)",
                        ),
                    )?)
                }
                Some("protocols") => protocols = str_array(v)?.unwrap_or_default(),
                Some("timestamp") => {
                    timestamp = v.as_integer().and_then(|i| u64::try_from(i).ok());
                }
                Some("hash_formats") => hash_formats = str_array(v)?,
                Some("key_types") => key_types = str_array(v)?,
                // ⛔ **`grant` IS A BARE RECORD `{token}`, AND A PRESENT ONE
                // THAT IS NOT IS `400 invalid_request` `[MUST]`** (§3.8;
                // `ENTITY-NATIVE-TYPE-SYSTEM` §2.8: *a named `type_ref` is
                // never wrapped*; keystone G-K30-2, go `-18-c` §5).
                //
                // ⛔ **IT READ AS ABSENT, WHICH IS GO'S OWN MEASURED DEFECT AT
                // THIS SEAT.** The old arm said *"a malformed one reads as
                // absent: `grant` is optional, and the responder's own grant
                // does not depend on it."* That is the inverse-shaped half of
                // what keystone found across five servers: four accepted
                // **only** the envelope form, and go *"read an envelope as no
                // grant, and the session established."* So did this. An
                // initiator that writes `{type, data, content_hash}` is
                // non-conformant, and answering it *as if it had asked for
                // nothing* establishes a session on a declaration neither end
                // agrees about.
                //
                // ⚠ **`optional: true` is about ABSENCE, not about garbage.**
                // §4.7 step 4 is explicit: *"a field the connect type declares
                // without `optional: true` absent, **or any declared field not
                // of its declared type**"*. The second clause covers an
                // optional field that is present, and an envelope wrapper is
                // not a `system/capability/grant`.
                //
                // ⛔ **`-41-A` Z-h (CSF-14): a `ZERO_HASH` `token` ESTABLISHES.**
                // It decodes as a `system/hash`, and nothing at `authenticate`
                // resolves `token` (§4.4), so there is no site to refuse it at
                // — the grant confers nothing. This refused it (G-I-3, ruled
                // the other way before `ZERO_HASH` had one spelling). A token
                // that does not decode (`h''`, Z-i) is still §4.7 step 4's
                // `400 invalid_request`, below.
                Some("grant") => {
                    let token = v
                        .as_map()
                        .and_then(|m| {
                            m.iter()
                                .find(|(gk, _)| gk.as_text() == Some("token"))
                                .map(|(_, gv)| gv)
                        })
                        .and_then(|gv| gv.as_bytes())
                        .and_then(|b| Hash::from_bytes(b).ok())
                        .ok_or(ProtocolError::InvalidRequest(
                            "authenticate.grant is present and is not a `system/capability/grant`: \
                             it is a bare record `{token: system/hash}`, never an entity \
                             wrapper (§3.8, NTS §2.8; §4.7 step 4)",
                        ))?;
                    grant = Some(token);
                }
                _ => {}
            }
        }

        // §4.7 step 4 — structure, `400 invalid_request`. See the identical
        // block in `HelloData::from_entity` for why these are not
        // `MissingField`.
        //
        // ⛔ **`nonce` is no longer a member and no longer has a row** (§4.7
        // *Retired*, 0.8.3.26). 0.8.3.14 had ruled an absent one *structure*
        // against the `invalid_nonce` row it also matched; `h` replaced the
        // mechanism, so neither the member nor the ruling survives. **`protocols`
        // and `timestamp` are the members that took its place as the
        // load-bearing ones here**, because §4.6 step 0 now reads the
        // initiator's declarations off this entity and nothing else carries
        // them.
        Ok(AuthenticateData {
            peer_id: peer_id.ok_or(ProtocolError::InvalidRequest(
                "authenticate.peer_id is required (§4.7 step 4)",
            ))?,
            public_key: public_key.ok_or(ProtocolError::InvalidRequest(
                "authenticate.public_key is required (§4.7 step 4)",
            ))?,
            key_type: key_type.unwrap_or_else(|| "ed25519".to_string()),
            protocols,
            timestamp: timestamp.ok_or(ProtocolError::InvalidRequest(
                "authenticate.timestamp is required and MUST be an unsigned integer \
                 (§3.8, §4.7 step 4)",
            ))?,
            // §4.5's absent-arm defaults, the same two `hello` takes.
            hash_formats: hash_formats.unwrap_or_else(|| vec!["ecfv1-sha256".to_string()]),
            key_types: key_types.unwrap_or_else(|| vec!["ed25519".to_string()]),
            grant,
        })
    }
}

/// Default advertised `hash_formats` for a peer whose home authoring
/// format is `home_format` (§4.5). A peer SHOULD advertise every format it
/// supports (§4.5a); a SHA-384 home peer advertises SHA-384 first (its
/// preference) then SHA-256 (the floor it can negotiate down to), so it
/// interoperates with SHA-256-only peers. A SHA-256 home peer advertises
/// only the floor.
pub fn default_advertised_hash_formats(home_format: u8) -> Vec<String> {
    match home_format {
        entity_hash::HASH_ALGORITHM_SHA384 => {
            vec!["ecfv1-sha384".to_string(), "ecfv1-sha256".to_string()]
        }
        _ => vec!["ecfv1-sha256".to_string()],
    }
}

/// Default advertised `key_types` accept-set (§4.5). This peer can verify
/// signatures from either allocated production key type; each peer signs
/// with the one its own identity holds.
pub fn default_advertised_key_types() -> Vec<String> {
    vec!["ed25519".to_string(), "ed448".to_string()]
}

/// The protocol versions this peer speaks (§4.5 `protocols`). One entry today;
/// the field is a set because §4.5 negotiates it by intersection.
pub fn default_advertised_protocols() -> Vec<String> {
    vec!["entity-core/1.0".to_string()]
}

/// The operations `system/protocol/connect` implements — the closed inventory
/// §4.7's unknown-operation half is measured against.
///
/// This is the **same list** `bootstrap_handler` publishes as the connect
/// handler's advertised `system/handler/{pattern}` interface, imported there
/// rather than re-spelled: an operation this peer answers and does not
/// advertise (or refuses and does advertise) is a divergence from its own
/// published contract, and two hand-kept lists are how that happens. `ping` is
/// EXTENSION-NETWORK §5.1's keepalive, dispatched post-Established.
///
/// ⭐ **`renew` is §4.4's third core operation** (`0.8.3.26`): *"On an
/// established session only, with no `author` and no `capability` — it is the
/// session's own operation (§4.2a). It returns what the `authenticate` exchange
/// would deliver now."*
///
/// ⚠ **`renew` and `ping` are not the same KIND of entry, and this list does
/// not distinguish them — which is a thing to know before reading it as a
/// conformance inventory.** `renew` is core: §4.4 defines it and go's
/// `handlers.handler_connect_operations_match` counts it as a **required**
/// operation (*"missing required operations [renew]"*). `ping` is
/// EXTENSION-NETWORK's, and §4.2 is explicit that *"this document defines no
/// `ping` operation"* and that **a core-profile peer that omits it is
/// conformant**. So a peer built from this tree without the network extension
/// would still owe `renew` and not `ping`.
pub const CONNECT_OPERATIONS: &[&str] = &["authenticate", "hello", "ping", "renew"];

/// §4.5 `protocols` negotiation: the intersection MUST be non-empty.
///
/// A **pure intersection test** over the §8.4 protocol version identifiers.
/// The empty initiator set is not this function's question: 0.8.2.4 refuses it
/// upstream as `400 invalid_request` (see [`Connection::process_hello`]), and
/// the two failures carry different codes by MUST. So `[]` returns `false`
/// here as a matter of arithmetic — an empty set intersects nothing — and the
/// caller never reaches this with one.
///
/// **This is the reading arch ruled against us on 2026-09-02 (SA-PY-31, folded
/// at 0.8.2.4).** We shipped `initiator.is_empty() || …`, arguing that a field
/// with no default carries no claim to contradict; go shipped the same line for
/// the same reason. The measurement neither seat had was one tier away —
/// keystone's `csharp` and `typescript` connect handlers already *required* the
/// field and passed conformance, so reading 1 was never the cohort default and
/// ruling it would have made passing peers non-conformant. Both seats had
/// independently reached the half that survived: `incompatible_protocol` cannot
/// be told to a caller that named no version.
pub fn protocols_compatible(initiator: &[String], responder: &[String]) -> bool {
    initiator.iter().any(|p| responder.iter().any(|r| r == p))
}

/// §4.5 single-active-value negotiation: the active `content_hash_format`
/// is the first entry in the **initiator's** preference order that the
/// **responder** also supports, mapped to its format code. `None` when the
/// intersection is empty (→ `incompatible_hash_format`).
pub fn negotiate_active_format(initiator_order: &[String], responder_set: &[String]) -> Option<u8> {
    initiator_order
        .iter()
        .find(|f| responder_set.iter().any(|r| r == *f))
        .and_then(|f| entity_hash::format_code_for_string(f))
}

/// §4.7's initiator-side check on the **response** `hello`'s `peer_id`
/// `[MUST]` (`0.8.3.24` *"The initiator checks the response `hello` too"*;
/// form half ruled as `X-4`).
///
/// ⭐ **An initiator that skips this records a remote identity §1.5 says names
/// no peer.** §1.5 binds *"wherever a peer-id is presented: in a `peer_id`
/// field"*, and the response `hello`'s `peer_id` is one. Every later
/// identity-equality comparison against the value — a cap's `grantee`, a
/// `peers` scope, the session's own `remote_peer_id` — is then undefined, and
/// `0.8.3.24` gives the reason in one line: *"A rule only one end of a
/// handshake checks lets two permissive peers agree on a defect."*
///
/// ⚠ **Both of this repo's initiators checked NOTHING here — not the form, and
/// not that the value decodes at all.** `HelloData::from_entity` enforces §4.7
/// step 4 structure (member present, of its declared type) and stops there, so
/// a responder could hand us any text string and we would carry it as an
/// identity. That is wider than the defect `X-4` was raised for.
///
/// ⛔ **No frame goes back.** §4.4's close-with-no-frame disposition governs
/// the initiator: it is not a responder, it has nothing to refuse *with*, and
/// the handshake simply fails. Callers surface this as a connection error.
///
/// ⚠ **No conformance vector reaches this today** and that is a property of
/// the harness, not of the rule: every probe in the cohort dials, so no
/// initiator is ever under test. `C-8` is the vector and it needs a
/// responder-side harness nobody has built — *authored, not yet exercised*
/// (proposal §4). Our own gate for it is
/// `a_non_canonical_response_hello_peer_id_fails_the_handshake`, which drives
/// the predicate directly rather than over a socket.
pub fn check_response_hello_peer_id(peer_id: &str) -> Result<(), ProtocolError> {
    if entity_capability::is_canonical_peer_id(peer_id) {
        return Ok(());
    }
    Err(ProtocolError::Invalid(format!(
        "response hello.peer_id {peer_id:?} is not a peer-id in the one form §1.5 admits \
         for its key_type — the handshake fails (§4.7, 0.8.3.24; X-4)"
    )))
}

/// Connection handshake state.
pub struct Connection {
    pub state: ConnectionState,
    pub local_peer_id: PeerId,
    pub remote_peer_id: Option<PeerId>,
    pub remote_public_key: Option<Vec<u8>>,
    /// **This session's binding `h`** — §4.0's final handshake hash, and the
    /// only channel-binding value (§4.6).
    ///
    /// ⛔ **This replaced the issued nonce outright `[MUST]` (§4.7 *Retired*,
    /// 0.8.3.26).** *"The session's binding `h` replaces the issued nonce."*
    /// What the nonce bought — one proof attempt, bound to this connection — `h`
    /// buys better and without state: a proof over `h` *"cannot be replayed on
    /// another session"*, and *"a proof is valid only received under its own
    /// session's keys"*, so there is nothing to issue, nothing to consume, and
    /// no `has_live_nonce` predicate for a refusal path to forget.
    ///
    /// ⚠ **Compared against OUR OWN `h`, never a value read from a frame.** `h`
    /// is computable from wire bytes and is not a secret — a binding taken from
    /// anywhere but this peer's own session state is a value the sender chose.
    /// [`entity_protocol::session_proof::verify`] takes it as a parameter for
    /// that reason.
    ///
    /// Zero-filled on a [`Connection`] built without a session (the unit
    /// fixtures below): there is no plaintext mode on the wire (§4.0), so a
    /// live connection always sets it.
    pub binding: [u8; 32],
    /// **The name of the channel binding this session runs over** (§4.0a, §4.3)
    /// — `"ecs"`, `"tls13"` or `"plain"`.
    ///
    /// ⛔ **K-1's expectation, and it is THIS PEER's own value**, never one read
    /// from a frame: a name taken off the wire is a name the sender chose, for
    /// exactly the reason the binding value is compared against our own.
    ///
    /// ⛔ **It is also the one input to `channel::is_secure`**, which the core
    /// reads in three places and no more (channel §3): the sibling's §4.2a
    /// expiry rule, what a received `CLOSE` proves, and §1.12's P-2/P-3/P-5.
    ///
    /// Defaults to `ecs`, the floor and the only binding this seat implements
    /// (§5; rust declined `tls13`). ⚠ **A default is safe HERE and nowhere a
    /// record is written**: `system/connection.parameters.channel` is required
    /// on every record, `ecs` included (py CH-PY-3), because *"a record of what
    /// happened"* must not make *"ran on `ecs`"* and *"the peer did not write
    /// the field"* one observable.
    pub channel: String,
    /// The remote's **authored** identity `content_hash` — the `signer`
    /// field of the verified authenticate signature (§4.6). This is the
    /// canonical grantee reference per V7 §1.8: the responder MUST use this
    /// authored hash and MUST NOT re-derive the remote identity under its
    /// own format. Set in `process_authenticate`.
    pub remote_identity_hash: Option<Hash>,
    /// The remote's **verified `system/peer` entity**, as it arrived.
    ///
    /// ⛔ **Kept rather than re-derived, for §3a's caller test.** A caller
    /// accepts a response only when a signature over it verifies *"under the
    /// identity key of the peer the request was sent to"*, so the verifier needs
    /// the entity — and §4.5a item 4 forbids re-deriving a received identity's
    /// hash under a different format, which is what rebuilding it from parts
    /// invites. This is the entity whose content hash the proof's signature
    /// named (`verified.identity_hash`), so the two cannot drift.
    pub remote_identity: Option<Entity>,
    /// This peer's advertised `hash_formats` (preference-ordered, §4.5).
    pub local_hash_formats: Vec<String>,
    /// This peer's advertised `key_types` accept-set (§4.5).
    pub local_key_types: Vec<String>,
    /// The protocol versions this peer speaks (§4.5 `protocols`). Both the
    /// intersection gate in `process_hello` and the set echoed in the hello
    /// response read this field, so a peer cannot advertise one thing and
    /// negotiate against another.
    pub local_protocols: Vec<String>,
    /// This peer's own identity `key_type` label (mutual-verifiability, §4.5).
    pub local_key_type: String,
    /// The negotiated active `content_hash_format` for this connection
    /// (§4.5a). Defaults to the peer's home format until hello negotiation
    /// resolves it; both responder (`process_hello`) and initiator
    /// (`negotiate_active_from_response`) converge on the same value.
    pub active_hash_format: u8,
}

impl Connection {
    /// A connection with no session bound yet — `binding` is zero and the state
    /// is the **initiator's** `AwaitingHello` (§4.1). Live code reaches a
    /// connection through [`Connection::for_session`]; this is the unit-fixture
    /// door.
    pub fn new(local_peer_id: PeerId) -> Self {
        Self {
            state: ConnectionState::AwaitingHello,
            local_peer_id,
            remote_peer_id: None,
            remote_public_key: None,
            remote_identity: None,
            binding: [0u8; 32],
            channel: crate::channel::CHANNEL_ECS.to_string(),
            remote_identity_hash: None,
            local_hash_formats: default_advertised_hash_formats(entity_hash::HASH_ALGORITHM_SHA256),
            local_key_types: default_advertised_key_types(),
            local_protocols: default_advertised_protocols(),
            local_key_type: KeyType::Ed25519.label().to_string(),
            active_hash_format: entity_hash::HASH_ALGORITHM_SHA256,
        }
    }

    /// A connection over an established §4.0 session.
    ///
    /// `responder` selects the starting state, and the asymmetry is §4.1's:
    /// the responder *"sends its first frame immediately after `M2`"*, so it
    /// starts at [`ConnectionState::AwaitingAuthenticate`] and is **never** in
    /// `AwaitingHello`; the initiator starts there, awaiting that frame.
    pub fn for_session(local_peer_id: PeerId, binding: [u8; 32], responder: bool) -> Self {
        Self::for_session_on(
            local_peer_id,
            binding,
            responder,
            crate::channel::CHANNEL_ECS,
        )
    }

    /// [`Connection::for_session`] naming the channel binding explicitly
    /// (§4.3, K-1).
    ///
    /// ⚠ **`for_session` keeps `ecs` as its name because `ecs` is the floor and
    /// the only binding this seat serves** — so the two-argument door stays
    /// honest rather than defaulting a value it does not know. A second binding
    /// built here calls this one; a seat that added one and forgot would have
    /// its own proofs refused by its own verifier, which is the failure we want.
    pub fn for_session_on(
        local_peer_id: PeerId,
        binding: [u8; 32],
        responder: bool,
        channel: &str,
    ) -> Self {
        let mut conn = Self::new(local_peer_id);
        conn.binding = binding;
        conn.channel = channel.to_string();
        if responder {
            conn.state = ConnectionState::AwaitingAuthenticate;
        }
        conn
    }

    /// Configure this connection's advertised negotiation surface from the
    /// peer's home authoring format and own identity `key_type` (§4.5).
    /// Leaves `active_hash_format` at the **floor**, ECFv1-SHA-256, until
    /// negotiation resolves it: before a format is negotiated the wire surface
    /// is authored under the floor (§4.5a item 1b), so a refusal sent before
    /// `authenticate`'s step 6 is a floor frame. This set the home here, which
    /// put a SHA-384 home's pre-negotiation refusals at `0x01` (G-22d-1). Call
    /// immediately after [`Connection::new`].
    pub fn set_local_advertisement(&mut self, home_format: u8, own_key_type: &str) {
        self.local_hash_formats = default_advertised_hash_formats(home_format);
        self.local_key_types = default_advertised_key_types();
        self.local_key_type = own_key_type.to_string();
        self.active_hash_format = entity_hash::HASH_ALGORITHM_SHA256;
    }

    /// Initiator-side §4.5 negotiation: derive the active format from the
    /// responder's hello-response advertised set, using *this* (initiator's)
    /// preference order. Converges on the same value the responder computed
    /// in `process_hello`. Empty intersection → `IncompatibleHashFormat`.
    pub fn negotiate_active_from_response(
        &mut self,
        response: &HelloData,
    ) -> Result<u8, ProtocolError> {
        let active = negotiate_active_format(&self.local_hash_formats, &response.hash_formats)
            .ok_or(ProtocolError::IncompatibleHashFormat)?;
        self.active_hash_format = active;
        Ok(active)
    }

    /// Check if the connection is fully established.
    pub fn is_established(&self) -> bool {
        self.state == ConnectionState::Established
    }

    /// Check if a URI targets the connection path (pre-authorized).
    pub fn is_connect_path(uri: &str) -> bool {
        let path = entity_entity::EntityUri::normalize_path(uri);
        path == CONNECT_PATH || path.starts_with(&format!("{}/", CONNECT_PATH))
    }

    /// **This peer's own `hello` declaration** — the root of the responder's
    /// first frame (§3.8, §4.1, §4.4).
    ///
    /// ⛔ **There is no `process_hello` any more, and the deletion IS the
    /// `R-FLOW-1` change `[MUST]` (§4.1, 0.8.3.26).** A responder does not
    /// receive a `hello`: it *sends* one, unsolicited, as its first frame, and
    /// *"it answers no request and receives no response."* What `process_hello`
    /// used to do has split three ways —
    ///
    /// | was | is now |
    /// |---|---|
    /// | author our hello | this function |
    /// | §4.7 steps 4–7 on the initiator's declarations | [`Connection::process_authenticate`], because §4.6 step 0 reads them off `authenticate` |
    /// | check the counterpart's hello | [`Connection::verify_responder_first_frame`], on the **initiator** |
    ///
    /// ⚠ **The negotiation did not move, it changed hands.** Pre-`.26` the
    /// responder resolved the active format from the initiator's hello at the
    /// handshake's *first* frame; now its own first frame goes out before it has
    /// heard anything, so it advertises its set and resolves the active value at
    /// `authenticate`. A responder that kept resolving early would be choosing
    /// a format from its own preferences alone.
    pub fn own_hello(&self) -> HelloData {
        HelloData {
            // ⛔ **S-8's declared `S`, and declaring it is the MUST** —
            // *"declared in its documentation and its `hello` (`skew_ms`)"*.
            // The value is `RECOMMENDED_SKEW_MS`, which is the same constant
            // `Clocks::now()` verifies against, so what we advertise is what we
            // enforce. ⚠ **A second literal here would be a declaration that
            // drifts from the predicate**, which is the shape this tree pays
            // for twice.
            skew_ms: Some(entity_capability::RECOMMENDED_SKEW_MS),
            peer_id: self.local_peer_id.as_str().to_string(),
            // The field the `authenticate` gate reads, not a second hardcoded
            // copy: a responder that refuses against one set and advertises
            // another tells the initiator to retry with a version it will
            // refuse again.
            protocols: self.local_protocols.clone(),
            hash_formats: self.local_hash_formats.clone(),
            key_types: self.local_key_types.clone(),
            // §3.8 declares it without `optional: true`, and §4.6 Hardening
            // makes the value informational — *"a peer MUST NOT refuse a
            // declaration for its value, including for clock skew"*.
            timestamp: hello_timestamp_now(),
        }
    }

    /// **The initiator's check of the responder's first frame — all of §4.7's
    /// ordered list, in one call** `[MUST]` (§4.7 *"The initiator
    /// authenticates the responder before it identifies itself"*, 0.8.3.26).
    ///
    /// On success the connection holds the responder's `peer_id`, identity hash
    /// and public key, the active `content_hash_format` is negotiated, and the
    /// state moves to `AwaitingAuthenticate`.
    ///
    /// ⛔ **Any failure ends the session with no frame, and that is not a
    /// shortcut — it is the rule.** §4.7: *"Any failure ends the session with no
    /// frame: the initiator is answering no request."* An initiator has nothing
    /// to refuse *with*; there is no request_id to correlate a refusal to and no
    /// row of §4.7's MUST-emit table that an initiator emits. Callers surface
    /// these as a connection error.
    ///
    /// ⚠ **`expected_peer_id` is the peer the caller DIALED, and passing `None`
    /// is a discovery dial.** §4.7: *"A dial by address alone is a discovery
    /// dial: it authenticates **a** key, not one the caller chose. An
    /// implementation never makes one implicitly; on one, it sends nothing after
    /// the exchange until its caller has accepted the received `peer_id`"* —
    /// trust on first use. So `None` here does not relax the check, it *defers*
    /// the choice to the caller, and `Connection::remote_peer_id` is what the
    /// caller then accepts or rejects.
    pub fn verify_responder_first_frame(
        &mut self,
        envelope: &Envelope,
        expected_peer_id: Option<&str>,
    ) -> Result<HelloData, ProtocolError> {
        if self.state != ConnectionState::AwaitingHello {
            return Err(ProtocolError::ConnectionError(
                "the responder's first frame is only expected once, immediately after M2 \
                 (§4.1)"
                    .into(),
            ));
        }

        // ── §4.7's list, in its order ─────────────────────────────────────
        // *"the root is a `hello`; the proof's `peer_id` is the peer it dialed;
        // `peer_id_of` the included `system/peer` (§7.4) equals it; its
        // `key_type` is one the initiator can verify; the proof's `role` is
        // `"responder"` and `binding` is the initiator's own `h`; the
        // signature's `signer` is that `system/peer`'s content hash and the
        // signature verifies against its key; the hello's `peer_id` equals the
        // proof's and is canonical, and the hello carries every member §3.8
        // declares without `optional: true`."*

        // 1 — the root is a `hello`. ⚠ **Not an EXECUTE and not a response**
        // (§4.1), so this frame is the one position in the protocol where a
        // third root type is admitted; §4.7's pre-admission row for *"a frame
        // whose root entity is neither EXECUTE nor EXECUTE_RESPONSE"* is about
        // frames offered as requests on an established session.
        if envelope.root.entity_type != TYPE_HELLO {
            return Err(ProtocolError::ConnectionError(format!(
                "the responder's first frame must be rooted in a {} (§4.1), got {}",
                TYPE_HELLO, envelope.root.entity_type
            )));
        }
        // §4.5a item 1a: authored under the floor. There is no active format
        // yet, so the value every party must read first is pinned.
        if envelope.root.content_hash.format_code() != entity_hash::HASH_ALGORITHM_SHA256 {
            return Err(ProtocolError::ConnectionError(
                "the responder's first frame MUST be authored under the floor \
                 content_hash_format ECFv1-SHA-256 (§4.5a item 1a)"
                    .into(),
            ));
        }
        let hello = HelloData::from_entity(&envelope.root)?;

        // 2 — the proof, and the `system/peer` it is signed by. Located by
        // type: §4.4's frame carries exactly one of each, and the proof is what
        // names the identity, so nothing here may be selected by a hash the
        // sender chose.
        //
        // ⛔ **"Exactly one" is now ENFORCED and not merely asserted in this
        // comment** (B C-5). The sentence above was already here, three lines
        // from a `.find` that accepted any number ≥ 1 — a described invariant
        // with no instrument, which is the shape the ratchet exists to catch.
        let proof_entity =
            sole_included_of_type(envelope, crate::session_proof::TYPE_SESSION_PROOF).map_err(
                |n| {
                    ProtocolError::ConnectionError(if n == 0 {
                        "the responder's first frame carries no session-proof (§4.4)".into()
                    } else {
                        "the responder's first frame carries more than one session-proof; §4.4 \
                     carries exactly one and picking one lets the sender choose which is \
                     checked (B C-5)"
                            .to_string()
                    })
                },
            )?;
        // The peer we dialed. ⚠ **Checked against the PROOF's `peer_id`**, per
        // §4.7's own ordering — the proof is the signed value, and the hello's
        // `peer_id` is checked against *it* in step 7 below. Checking the hello
        // first would bind the handshake to an unsigned field.
        let proof = crate::session_proof::SessionProofData::from_entity(proof_entity)?;
        if let Some(want) = expected_peer_id {
            if proof.peer_id != want {
                return Err(ProtocolError::ConnectionError(format!(
                    "dialed {want} and the responder's proof names {} — \
                     a dial names a peer (§4.7)",
                    proof.peer_id
                )));
            }
        }

        // ⛔ **STEPS 3–6 ARE ONE CONDITION ON ONE CANDIDATE, AND THE FRAME
        // PASSES IF *ANY* CANDIDATE SATISFIES ALL THREE `[MUST]`**
        // (post-`0.8.3.29` DRAFT 2, F160 item 3, amending §4.7):
        //
        // > *"some `system/peer` in `included` has `peer_id_of` (§7.4) equal to
        // > it and a `key_type` the initiator can verify, and a signature in
        // > `included` over the proof, whose `signer` is that entity's content
        // > hash, verifies against that entity's key (`signature_verifies`,
        // > §5.2). **The three hold of one candidate; the frame passes if any
        // > candidate satisfies all three.**"*
        //
        // ⛔ **THIS TREE REFUSED A SECOND `system/peer` OUTRIGHT, and the
        // refusal was ours, not §4.4's.** `sole_included_of_type` was correct
        // for the session-proof — §4.4 does say *exactly one* of that — and we
        // extended it to `system/peer`, which §4.4 says nothing like about.
        // DRAFT 2 is explicit that any candidate satisfying the three passes,
        // so a decoy beside the honest entity is a frame the initiator
        // **completes**. go's `liveness.session_hello_decoy_identity_initiator_
        // completes` is the row; it confirmed R-2 against this tree and passes
        // at py, which built item 3 correctly first time.
        //
        // ⛔ **AND MAKING EACH CLAUSE EXISTENTIAL ON ITS OWN IS NOT ENOUGH** —
        // DRAFT 2 says so in terms: *"an identity that derives and a signature
        // that verifies by a *different* entity satisfy both separately."* So
        // the loop below carries **all three** inside one iteration and
        // commits to nothing until the `verify` for *that* candidate returns.
        // This is F160's shape at its sharpest: the pick moves one step up
        // (`AGENTS.md`'s F160 rule), and the step above a signature loop is the
        // **identity** loop.
        //
        // ⚠ **The definite article was the defect and DRAFT 1 removed it from
        // the signature only** — which is why this is the second pass over the
        // same sentence. Two `system/peer` entities with one `public_key` and
        // `key_type` plus a data member the decoder ignores derive one
        // `peer_id` under two content hashes, so one planted to sort first ends
        // the handshake every time `included` iterates in a fixed order. ECF
        // map order is a fixed order.
        //
        // ⚠ **§4.6 is unaffected and must stay that way**: the responder builds
        // the initiator's identity from `authenticate`'s own `{public_key,
        // key_type}` — one value, nothing selected from `included`.
        //
        // The first error met is kept for the diagnostic, so a frame with one
        // candidate still reports the same cause it always did rather than a
        // generic *"no candidate"*. `UnsupportedKeyType` is preserved as its
        // own variant for the same reason — `AGILITY-UNKNOWN-1` reads the
        // dedicated `wire_error_code`, and folding it into a string would
        // retire a wire code by accident.
        let mut first_failure: Option<ProtocolError> = None;
        let mut satisfied: Option<(
            &Entity,
            Vec<u8>,
            KeyType,
            crate::session_proof::VerifiedProof,
        )> = None;
        for candidate in envelope.included.values() {
            if candidate.entity_type != entity_types::TYPE_PEER {
                continue;
            }
            let mut fail = |e: ProtocolError| {
                if first_failure.is_none() {
                    first_failure = Some(e);
                }
            };
            // (a) the identity derives the `peer_id` the proof names (§7.4).
            let Ok(peer_data) = entity_types::PeerData::from_entity(candidate) else {
                fail(ProtocolError::ConnectionError(
                    "the responder's system/peer does not decode (§3.5)".into(),
                ));
                continue;
            };
            // (b) its `key_type` is one this initiator can verify. An unknown
            // label and a known-but-unaccepted one are the same fact from this
            // end — we cannot verify the signature either way.
            let Ok(key_type) = KeyType::from_label(&peer_data.key_type) else {
                fail(ProtocolError::ConnectionError(format!(
                    "the responder's key_type {:?} is not one this peer can verify (§4.7)",
                    peer_data.key_type
                )));
                continue;
            };
            if !self.local_key_types.iter().any(|k| k == key_type.label()) {
                fail(ProtocolError::UnsupportedKeyType(key_type.byte()));
                continue;
            }
            let public_key = peer_data.public_key.clone();
            let Ok(derived) = PeerId::from_public_key_with_key_type(&public_key, key_type) else {
                fail(ProtocolError::ConnectionError(
                    "the responder's system/peer does not yield a peer-id (§7.4)".into(),
                ));
                continue;
            };
            if derived.as_str() != proof.peer_id {
                fail(ProtocolError::ConnectionError(
                    "the responder's system/peer does not derive the peer_id its proof \
                     claims (§4.7)"
                        .into(),
                ));
                continue;
            }
            // (c) a signature over the proof whose `signer` is THIS candidate's
            // content hash verifies against THIS candidate's key. Steps 5 and 6
            // in one call, because §4.6's three expectations have one job each
            // and a verifier that drops one passes every vector for the two it
            // kept.
            let verified = match crate::session_proof::verify(
                envelope,
                proof_entity,
                crate::session_proof::SessionRole::Responder,
                &proof.peer_id,
                &self.binding,
                &public_key,
                key_type,
                // K-1 / K-2: this peer's own binding name, and the declaration
                // the proof arrived with — which on this leg is the frame's
                // ROOT, the responder's `hello` (channel §3).
                &self.channel,
                &envelope.root,
            ) {
                Ok(v) => v,
                Err(e) => {
                    fail(e);
                    continue;
                }
            };
            // *"the signature's `signer` is that `system/peer`'s content
            // hash"* — §4.7 names the entity, so the equality is asserted
            // against the one we read the key out of, not merely against
            // whatever `signer` pointed at. This is what keeps the three
            // clauses on ONE candidate instead of three independently.
            if verified.identity_hash != candidate.content_hash {
                fail(ProtocolError::AuthenticationFailed(
                    "the proof signature's signer is not this included system/peer's content \
                     hash (§4.7)",
                ));
                continue;
            }
            satisfied = Some((candidate, public_key, key_type, verified));
            break;
        }
        let Some((peer_entity, public_key, _key_type, verified)) = satisfied else {
            return Err(first_failure.unwrap_or_else(|| {
                ProtocolError::ConnectionError(
                    "the responder's first frame carries no system/peer (§4.4)".into(),
                )
            }));
        };

        // 7 — the hello's `peer_id` equals the proof's, and is canonical.
        if hello.peer_id != proof.peer_id {
            return Err(ProtocolError::ConnectionError(
                "the responder's hello.peer_id does not equal its proof's (§4.7)".into(),
            ));
        }
        check_response_hello_peer_id(&hello.peer_id)?;

        // §4.5 initiator-side negotiation: the active `content_hash_format` is
        // the first entry in OUR preference order the responder also supports.
        // The responder converges on the same value at `authenticate`, reading
        // the set we send it there.
        self.active_hash_format =
            negotiate_active_format(&self.local_hash_formats, &hello.hash_formats)
                .ok_or(ProtocolError::IncompatibleHashFormat)?;
        if !protocols_compatible(&self.local_protocols, &hello.protocols) {
            return Err(ProtocolError::IncompatibleProtocol);
        }

        // ⛔ **F160 ITEM 6 — WHAT THE CHECK VERIFIED IS WHAT ITS CALLER USES**
        // `[MUST]` (post-`0.8.3.29` DRAFT 2, §5.2 after item 1's rule):
        //
        // > *"A reader downstream of the check — the identity a session records
        // > for its peer, the key a later step verifies against, the entity a
        // > handler persists — takes the candidate that satisfied the check,
        // > and does not select again from `included`."*
        //
        // ⭐ **All four values below come out of the loop's `satisfied` tuple,
        // and that is the whole of item 6 at this site.** Making the check a
        // quantifier is not a local fix: a reader that re-derived *"the"*
        // entity by the old first-match was correct only while both used the
        // same rule, and once the check accepts any candidate the
        // re-derivation can land on a different one — **the planted entity,
        // now on the trusted side.** DRAFT 2 names two reference builds that
        // rewrote the session check and had such a reader.
        self.remote_peer_id = Some(PeerId::from(proof.peer_id.as_str()));
        self.remote_public_key = Some(public_key);
        self.remote_identity_hash = Some(verified.identity_hash);
        // §3a: the entity the signature's `signer` named, which §4.7 already
        // required to BE the candidate we read the key from.
        self.remote_identity = Some(peer_entity.clone());
        self.state = ConnectionState::AwaitingAuthenticate;
        Ok(hello)
    }

    /// Process an authenticate EXECUTE from the remote peer (§4.1).
    ///
    /// The envelope root must be an EXECUTE entity targeting system/protocol/connect
    /// with operation "authenticate". The authenticate data is in the params entity.
    /// The signature targets the params entity's content_hash (not the EXECUTE).
    ///
    /// Returns (remote_peer_id, request_id).
    pub fn process_authenticate(
        &mut self,
        envelope: &Envelope,
    ) -> Result<(PeerId, String), ProtocolError> {
        if self.state != ConnectionState::AwaitingAuthenticate {
            return Err(ProtocolError::ConnectionError(
                "unexpected authenticate: not in AwaitingAuthenticate state".into(),
            ));
        }

        // Unwrap the EXECUTE envelope
        let exec = parse_connect_execute(&envelope.root)?;

        if exec.uri != CONNECT_PATH {
            return Err(ProtocolError::Invalid(format!(
                "expected URI {}, got {}",
                CONNECT_PATH, exec.uri
            )));
        }
        if exec.operation != "authenticate" {
            return Err(ProtocolError::Invalid(format!(
                "expected operation authenticate, got {}",
                exec.operation
            )));
        }

        // ------------------------------------------------------------------
        // ⛔ **THE NO-LIVE-NONCE ARM IS GONE, AND NOTHING REPLACES IT AT THIS
        // POSITION `[MUST]` (§4.7 *Retired*, 0.8.3.26).** The code it emitted —
        // `401 invalid_nonce` — is one of two the revision forbids outright:
        // *"The session's binding `h` replaces the issued nonce, and before
        // establishment nothing but `authenticate` is admitted and nothing else
        // is answered (§4.2). Implementations MUST NOT emit either."*
        //
        // ⚠ **It was not a check that became redundant; it was a STATE that
        // stopped existing.** The arm answered two shapes: pre-hello (no nonce
        // issued yet) and post-consumption (an earlier `authenticate` spent it).
        // Under §4.1 neither is reachable — a responder has sent its first frame
        // before it reads anything, so there is no pre-hello, and `h` is not
        // consumable, so a second `authenticate` is simply §4.2's `409
        // connection_already_established` by **state**. The only residue is
        // `connection.rs`'s `prehello_authenticate_refusal`, deleted with this.
        //
        // What runs here instead is §4.6 step 0 — the declarations — because
        // `authenticate` is now the only frame the responder receives before it
        // establishes, so §4.7 steps 4–7 are owed on *this* entity.
        // ------------------------------------------------------------------

        // §4.7 step 4 — structure. An absent or wrongly-typed declared field is
        // `400 invalid_request` (see `AuthenticateData::from_entity`).
        //
        // §4.5a item 1b: `authenticate` is authored under the floor, like the
        // responder's first frame — *"an `authenticate` authored under a
        // supported format other than the floor"* is named in step 4's own
        // member list. A format we do not support at all is the pre-admission
        // row and never reaches here.
        //
        // ⛔ **The ROOT is the `authenticate`, and it is judged first** — this
        // read only `params`, so an EXECUTE re-authored at `0x01` around floor
        // params was admitted (go `-22-d`, `authenticate_outside_the_floor_is_
        // invalid_request`, G-22d-1). Both are refused: the proof covers
        // `params` (K-2) and the root is what step 4 names.
        if envelope.root.content_hash.format_code() != entity_hash::HASH_ALGORITHM_SHA256
            || exec.params.content_hash.format_code() != entity_hash::HASH_ALGORITHM_SHA256
        {
            return Err(ProtocolError::InvalidRequest(
                "authenticate MUST be authored under the floor content_hash_format \
                 ECFv1-SHA-256 (0x00) (§4.5a item 1b, §4.7 step 4)",
            ));
        }
        let auth_data = AuthenticateData::from_entity(&exec.params)?;

        // ------------------------------------------------------------------
        // §4.6 step 0 — the declarations, ordered by §4.7 steps 5 → 6 → 7
        // `[MUST]` (0.8.3.5, ordered 0.8.3.10).
        //
        // ⭐ **This block MOVED here from `process_hello`, and the move is the
        // wire-observable half of `R-FLOW-1`.** The facts are the same and the
        // entity carrying them is not: §4.6 step 0 names
        // *"`authenticate.key_type` itself"* and §4.7 says *"Steps 4–7 are §4.6
        // step 0; `authenticate` then runs §4.6 steps 1–3"*. A peer that
        // inverted the flow and left these on a `hello` it no longer receives
        // would admit any `protocols`, any `hash_formats` and any accept-set —
        // and **every same-side test would still pass**, because our own
        // initiator sends a compatible set. That is the cohort-blindness shape
        // `hello.timestamp` taught: a gate nobody drives from the other side.
        //
        // ⚠ **Steps 6 and 7 are ordered although neither depends on the
        // other** (0.8.3.10), so that two conformant responders never answer one
        // doubly-failing input with two codes. Reordering this block is a
        // wire-observable change; `authenticate_refusals_follow_the_4_7_order`
        // pins it.
        // ------------------------------------------------------------------

        // Step 5 — `protocols`. Absent or empty is refused FIRST and with a
        // different code (0.8.2.4): running the intersection first would report
        // `incompatible_protocol` to a caller that named no version and point it
        // at the wrong remedy. Absent and empty are one input because the
        // encoder omits the key for an empty list and the decoder yields
        // `vec![]` for an absent one.
        if auth_data.protocols.is_empty() {
            return Err(ProtocolError::InvalidRequest(
                "authenticate.protocols is required and MUST be a non-empty set of §8.4 \
                 protocol version identifiers (§4.5, §4.6 step 0)",
            ));
        }
        if !protocols_compatible(&auth_data.protocols, &self.local_protocols) {
            return Err(ProtocolError::IncompatibleProtocol);
        }

        // Step 6 — `hash_formats`. §4.5's single active value: the first entry
        // in the **initiator's** order that we also support. This is the
        // responder's half of the convergence — the initiator resolved the same
        // value from our first frame's advertised set.
        let active = negotiate_active_format(&auth_data.hash_formats, &self.local_hash_formats)
            .ok_or(ProtocolError::IncompatibleHashFormat)?;
        self.active_hash_format = active;

        // Step 7b — the `key_types` accept-set, mutual verifiability: our own
        // identity `key_type` MUST appear in the initiator's advertised set,
        // else we cannot be verified by them. 7a — the form the presented
        // `peer_id` declares — runs below, where the id is decoded.
        if !auth_data
            .key_types
            .iter()
            .any(|k| k == &self.local_key_type)
        {
            let own_byte = KeyType::from_label(&self.local_key_type)
                .map(|k| k.byte())
                .unwrap_or(0xFE);
            return Err(ProtocolError::UnsupportedKeyType(own_byte));
        }

        // ------------------------------------------------------------------
        // §4.6 proof-of-possession. The steps run in the spec's numbered order
        // — 0 (key-type support) → 1 (nonce echo) → 2 (signature) → 3 (identity
        // binding) — and §4.7 fixes the `(status, code)` pair each one emits as
        // a MUST-emit contract. Every failure below is 401 EXCEPT step 0, which
        // is 400 (`unsupported_key_type`): the algorithm is unsupported, the
        // identity was never mismatched. The spec pins step 0 BEFORE step 3
        // explicitly; the rest of the ordering is the numbering, and it is
        // observable — see `authenticate_signing_key_mismatch_is_step_2` for why
        // the step-2/step-3 boundary is load-bearing rather than cosmetic.
        // ------------------------------------------------------------------

        let pub_key = auth_data.public_key.as_slice();
        let claimed_pid = PeerId::from(auth_data.peer_id.as_str());

        // Step 0 — key-type support (§4.6 step 0, §4.7 row 4 → 400
        // `unsupported_key_type`). Ordered ahead of step 3 by explicit spec
        // MUST: a peer running the numbered steps without this hoist answered
        // `401 identity_mismatch` for an unknown key_type, which names the
        // wrong failure.
        // §4.7 step 4 — structure: does `peer_id` decode AS a peer-id? This is
        // the ONLY peer-id failure that is structure; the form facts below are
        // step 7 (0.8.3.16: *"`invalid_request` only if it does not decode"*).
        //
        // ⛔ **This was `ProtocolError::Invalid`, which carries NO registry
        // code, so the pair on the wire was `(400, <none>)` — in no row of
        // §4.7** — and the flow inversion is what made it reachable. Pre-`.26`
        // `process_hello` ran first on every live connection and refused an
        // undecodable `peer_id` at step 4 with `InvalidRequest`, and §4.6 step
        // 3's second half then forced `authenticate.peer_id == hello.peer_id`,
        // so nothing undecodable could arrive here. **The arm was wrong the
        // whole time and unreachable, and `.26` deleted both of the things that
        // were keeping it unreachable.**
        //
        // ⭐ **Found by the test, not by reading** — the step-7 suite's own
        // discriminator row (*"a value that does not decode AS a peer-id is
        // structure"*), ported from the `hello` surface to this one, went red on
        // the first run. That is the whole argument for re-taking a moved
        // check's rows instead of trusting the port: the comment three stanzas
        // down already said *"a guarantee that holds by coincidence of ordering
        // reads exactly like one that holds by construction"*, and it was
        // describing this line.
        let decoded_pid = claimed_pid.decode().map_err(|_| {
            ProtocolError::InvalidRequest(
                "authenticate.peer_id does not decode as a peer-id (§4.7 step 4)",
            )
        })?;

        // ⭐ **The whole FORM, not just the `key_type` — `authenticate.peer_id`
        // is a `peer_id` field `[MUST]` (§1.5; `X-6`'s sweep).** §1.5 names
        // both homes in one sentence: a value in a form it does not admit is
        // refused *"wherever a peer-id is presented: in a `peer_id` field
        // (§4.6, §4.7 step 7)"* — §4.6 being this operation. This stanza
        // checked `KeyType::from_byte` only, so the `hash_type` and
        // digest-length halves of the form were never tested here.
        //
        // ⚠ **It was sound only by ORDERING, and that is not the same as being
        // checked.** `process_hello` runs first on every live connection and
        // refuses the form at step 7, and §4.6 step 3's second half then
        // requires `authenticate.peer_id == hello.peer_id` — so nothing
        // non-canonical could reach step 3 in practice. But what made it safe
        // was a property of the *sequence*, while the MUST is on the *field*,
        // and the check that was actually missing is the one §4.6 step 3 then
        // leaned on: `verify_public_key_bytes` accepted **either** `hash_type`
        // for any `key_type`, so the SHA-256 spelling of an Ed25519 key — not a
        // peer-id since `0.8.3.21` — would have bound an identity here had it
        // ever arrived. A guarantee that holds by coincidence of ordering reads
        // exactly like one that holds by construction.
        match decoded_pid.classify_form() {
            entity_crypto::PeerIdForm::Supported => {}
            entity_crypto::PeerIdForm::UnsupportedKeyType(b) => {
                return Err(ProtocolError::UnsupportedKeyType(b));
            }
            entity_crypto::PeerIdForm::UnsupportedHashType(ht) => {
                return Err(ProtocolError::UnsupportedHashType(ht));
            }
            entity_crypto::PeerIdForm::MalformedDigest { .. } => {
                return Err(ProtocolError::UnsupportedKeyType(decoded_pid.key_type));
            }
        }
        let remote_key_type = KeyType::from_byte(decoded_pid.key_type)
            .map_err(|_| ProtocolError::UnsupportedKeyType(decoded_pid.key_type))?;

        // ------------------------------------------------------------------
        // §4.6 steps 1 and 2 — **the session proof**, and this is what the
        // nonce echo became `[MUST]` (§4.6, 0.8.3.26).
        //
        // ⛔ **Three expectations, one call, and no partial entry point.** §4.6
        // gives each field of the proof a job — `role` defeats reflection,
        // `binding` defeats replay onto another session, `peer_id` defeats a
        // claim by another key — and *"a verifier that checks two of three
        // still passes every positive vector and every negative vector for the
        // two it kept."* `session_proof::verify` takes all three as parameters
        // for that reason; dropping one here would be unobservable.
        //
        // ⭐ **This strictly dominates the nonce it replaced.** The nonce proved
        // the caller had seen *our challenge on this connection*; `h` proves the
        // caller completed *this key exchange*, which an on-path party cannot
        // forge — §4.0's `NN` *"authenticates neither end: an active party that
        // completes each half itself verifies every tag, and is defeated by
        // §4.6's proofs over `h`"*. And there is no single-use bookkeeping to
        // get wrong: a proof is *"valid only received under its own session's
        // keys"*, so the session itself is the replay window.
        //
        // ⚠ **Verified against `authenticate.public_key` — the FIELD** (§4.6
        // step 2), not against the key of whatever identity the envelope
        // carries as `signature.signer`. That is what makes steps 2 and 3
        // separate checks, and it is why `verify` takes the key from its caller:
        // the initiator's leg reads it from the included `system/peer`, because
        // there no declaration field exists.
        // ------------------------------------------------------------------
        // ⛔ **EXACTLY ONE PROOF, and a second one is 401 at step 1** (B C-5,
        // ruled 2026-10-13). An `authenticate` carrying its own valid proof and
        // another key's — valid for *that* key — proves only that the sender
        // holds one of them, and `.find` over a `HashMap` answered whichever it
        // reached first. §4.6's three expectations are all about *this* key, so
        // the count is part of step 1, not a well-formedness nicety.
        let proof_entity =
            sole_included_of_type(envelope, crate::session_proof::TYPE_SESSION_PROOF).map_err(
                |n| {
                    if n == 0 {
                        ProtocolError::AuthenticationFailed(
                        "authenticate carries no session-proof — §4.6 makes an absent proof and \
                         an invalid one one code",
                    )
                    } else {
                        ProtocolError::AuthenticationFailed(
                            "authenticate carries more than one session-proof; §4.6 verifies the \
                         proof for THIS key and a verifier that picks one has let the sender \
                         choose which proof is checked (B C-5)",
                        )
                    }
                },
            )?;
        let verified = crate::session_proof::verify(
            envelope,
            proof_entity,
            crate::session_proof::SessionRole::Initiator,
            &auth_data.peer_id,
            &self.binding,
            pub_key,
            remote_key_type,
            // K-1 / K-2: this peer's own binding name, and the declaration the
            // proof arrived with — which on this leg is the `authenticate`
            // PARAMS entity, not the EXECUTE root (channel §3).
            &self.channel,
            &exec.params,
        )?;

        // Step 3 — identity binding (§4.6 step 3, §4.7 row 8 → 401
        // `identity_mismatch`). Step 2 proved possession of the key presented in
        // `public_key`; this binds that key to the identity being claimed.
        // Grants resolve by `remote_peer_id`, so without it a caller proves a
        // key it holds and then acts under someone else's id.
        //
        // `verify_public_key_bytes` binds across the **per-`key_type`** form
        // (identity-multihash for Ed25519, SHA-256-form for Ed448 and `0xFE`)
        // and variable-length keys (32-byte Ed25519 / 57-byte Ed448) —
        // re-deriving one form locally and string-comparing would reject a
        // legitimate Ed448 identity. ⚠ This comment used to say *"PeerIDs come
        // in two forms"* and that both were handled, which was v7.64's rule:
        // `0.8.3.21` left one form per `key_type`, and the function now refuses
        // a `hash_type` that is not the declared one rather than binding it.
        if !claimed_pid.verify_public_key_bytes(pub_key) {
            return Err(ProtocolError::IdentityMismatch(
                "authenticate peer_id is not derived from authenticate.public_key",
            ));
        }

        // ⛔ **Step 3's "second half" is DELETED, not relaxed, and deleting it
        // was the only honest option `[MUST]` (§4.6 step 3, 0.8.3.26).** The
        // clause read *"the responder MUST also verify `authenticate.peer_id ==
        // hello.peer_id` for the same connection"* — and §4.1 removed the
        // initiator's `hello`, so there is no second value to compare. The
        // sentence is gone from §4.6 and `grep` finds it nowhere in the spec.
        //
        // ⚠ **Left in place it would have become a vacuously-true check**: it
        // was written `if let Some(hello_pid) = self.remote_peer_id` and on a
        // responder that field is `None` until this function sets it, so the
        // arm would never fire and every test would stay green. That is the
        // worst residue of a flow change — a gate that reads as enforcement,
        // costs nothing to keep, and enforces nothing. What binds the handshake
        // to one key now is §4.6 step 1's `peer_id` expectation inside
        // `session_proof::verify` (the proof names `authenticate.peer_id`) plus
        // step 3 below (the id derives from the key).

        self.state = ConnectionState::Established;
        let remote_pid = PeerId::from(auth_data.peer_id.as_str());
        self.remote_peer_id = Some(remote_pid.clone());
        self.remote_public_key = Some(pub_key.to_vec());
        // §3a: the identity built from `authenticate.public_key` through §4.5a
        // item 4's one derivation function, which step 2 just proved the
        // signature's `signer` equals. ⚠ **Built from the key the proof was
        // verified against, not from whatever `system/peer` the envelope
        // carried** — the two are the same value by step 2 and only one of them
        // is the one we checked.
        self.remote_identity =
            entity_crypto::peer_entity_from_components_with_key_type(pub_key, remote_key_type).ok();
        // V7 §1.8 / §4.6: the canonical reference to the remote's identity
        // is the authored `content_hash` it presented as `signature.signer`
        // (just used to verify the authenticate signature). Capture it so
        // the connect handler uses it directly as the cap `grantee` rather
        // than re-deriving the identity entity under the local format.
        self.remote_identity_hash = Some(verified.identity_hash);

        Ok((remote_pid, exec.request_id))
    }
}

// ---------------------------------------------------------------------------
// EXECUTE helpers for connect operations
// ---------------------------------------------------------------------------

/// The **sole** `included` entity of a type — or the count, when it is not one.
///
/// ⛔ **A VERIFIER THAT PICKS ONE HAS LET THE SENDER CHOOSE WHICH ONE IS
/// CHECKED** (B C-5, ruled 2026-10-13). Every §4.4/§4.6 member located by
/// *type* — the session-proof and the `system/peer` on both legs — is specified
/// as *exactly one*, and `.values().find(..)` enforced the lower bound only: a
/// frame carrying its own valid proof **and** another key's, valid for that key,
/// was accepted whenever the first one iteration reached happened to be the
/// sender's own.
///
/// ⚠ **`included` is a `HashMap`, so `.find` was not even deterministic** —
/// go's `session_authenticate_two_proofs_401` failed two runs in three against
/// the same binary, and a one-run measurement would have read as a pass. The
/// non-determinism is the tell that the sender, not the verifier, was choosing.
///
/// Returning the count rather than a `ProtocolError` keeps each caller on its
/// own §4.7 row: the responder's frame is a `ConnectionError` (the initiator has
/// no session to answer on), `authenticate` is `AuthenticationFailed` (401, at
/// step 1).
fn sole_included_of_type<'a>(
    envelope: &'a Envelope,
    entity_type: &str,
) -> Result<&'a Entity, usize> {
    let mut found = None;
    let mut count = 0usize;
    for e in envelope.included.values() {
        if e.entity_type == entity_type {
            count += 1;
            if count > 1 {
                return Err(count);
            }
            found = Some(e);
        }
    }
    found.ok_or(0)
}

/// Parsed EXECUTE data for connect operations.
struct ConnectExecute {
    request_id: String,
    uri: String,
    operation: String,
    params: Entity,
}

/// Parse an EXECUTE entity's data for a connect operation.
///
/// Validates the entity type is system/protocol/execute, then extracts
/// request_id, uri, operation, and params (decoded as an Entity).
fn parse_connect_execute(execute: &Entity) -> Result<ConnectExecute, ProtocolError> {
    if execute.entity_type != TYPE_EXECUTE {
        return Err(ProtocolError::Invalid(format!(
            "expected {}, got {}",
            TYPE_EXECUTE, execute.entity_type
        )));
    }

    let value: ciborium::Value = ciborium::from_reader(execute.data.as_slice())
        .map_err(|e| ProtocolError::Invalid(e.to_string()))?;
    let map = value
        .as_map()
        .ok_or_else(|| ProtocolError::Invalid("execute data must be a map".into()))?;

    let mut request_id = None;
    let mut uri = None;
    let mut operation = None;
    let mut params_value = None;

    for (k, v) in map {
        match k.as_text() {
            Some("request_id") => request_id = v.as_text().map(|s| s.to_string()),
            Some("uri") => uri = v.as_text().map(|s| s.to_string()),
            Some("operation") => operation = v.as_text().map(|s| s.to_string()),
            Some("params") => params_value = Some(v),
            _ => {}
        }
    }

    let request_id = request_id.ok_or(ProtocolError::MissingField("request_id"))?;
    let uri = uri.ok_or(ProtocolError::MissingField("uri"))?;
    let operation = operation.ok_or(ProtocolError::MissingField("operation"))?;
    let _ = params_value;
    // ⛔ **RAW SLICE for `params`.** The `Value` walk above is fine for
    // `request_id` / `uri` / `operation` — text scalars survive a decode — but
    // an entity's `data` does not: §5.4 byte fidelity forbids the
    // decode+re-encode `decode_entity_from_value` performs, which additionally
    // keeps the wire's `content_hash` and so hands back a **self-inconsistent**
    // entity whenever the sender's bytes were not what ciborium would emit.
    let params_raw = entity_wire::cbor_map_field_raw(&execute.data, "params")
        .ok_or(ProtocolError::MissingField("params"))?;
    let params = entity_wire::decode_entity(params_raw)
        .map_err(|e| ProtocolError::Invalid(e.to_string()))?;

    Ok(ConnectExecute {
        request_id,
        uri,
        operation,
        params,
    })
}

// `decode_entity_from_value` is deliberately gone rather than left unused. It
// rebuilt an entity's `data` with `ciborium::into_writer` while keeping the
// wire's `content_hash` verbatim — a §5.4 violation that also produced a
// self-inconsistent entity, so the defect surfaced downstream as
// `hash_mismatch` about the entity rather than as "your peer rewrote my
// bytes". Both callers (`parse_connect_execute`, `parse_execute_response`)
// take the raw slice now. A helper that exists is a helper the next
// decode-an-inline-entity site will reach for.

/// Build an EXECUTE entity for a connect operation (§4.1).
///
/// The params entity is embedded as a nested CBOR map in the EXECUTE data.
///
/// ⛔ **`format` is the connection's active `content_hash_format`** (§4.5a item
/// 1: the EXECUTE framing is wire surface), and **the floor for `authenticate`**,
/// which crosses before one is negotiated (item 1b). Never the home by default:
/// a home that negotiated down authored this root at its home, and a responder
/// judging §4.7 step 4 refuses that `authenticate` `400 invalid_request`.
pub fn build_connect_execute(
    request_id: &str,
    operation: &str,
    params_entity: &Entity,
    format: u8,
) -> Result<Entity, ProtocolError> {
    build_connect_execute_at(CONNECT_PATH, request_id, operation, params_entity, format)
}

/// [`build_connect_execute`] with the `uri` spelled explicitly.
///
/// §4.3 permits both a peer-relative `system/protocol/connect` and a fully
/// qualified `/{peer_id}/system/protocol/connect`; the handshake uses the
/// former (the initiator does not yet know the responder's peer-id) and an
/// established client uses the latter. Both address the same handler, so any
/// rule about connect operations has to answer both — this exists so a test can
/// drive the qualified spelling that `build_connect_execute` cannot produce.
///
/// The ECF key order below is fixed by encoded **key** length, so it is
/// unaffected by the `uri` value's length.
pub fn build_connect_execute_at(
    uri: &str,
    request_id: &str,
    operation: &str,
    params_entity: &Entity,
    format: u8,
) -> Result<Entity, ProtocolError> {
    let params_encoded = entity_wire::encode_entity(params_entity);

    // Build EXECUTE data as manually-constructed CBOR.
    // ECF key ordering (by encoded key byte length, then lexicographic):
    //   "uri"        (3 chars) -> 4 encoded bytes
    //   "params"     (6 chars) -> 7 encoded bytes
    //   "operation"  (9 chars) -> 10 encoded bytes
    //   "request_id" (10 chars) -> 11 encoded bytes
    let mut data = Vec::new();
    data.push(0xA4); // map(4)

    // "uri"
    entity_ecf::encode_cbor_text(&mut data, "uri");
    entity_ecf::encode_cbor_text(&mut data, uri);

    // "params"
    entity_ecf::encode_cbor_text(&mut data, "params");
    data.extend_from_slice(&params_encoded);

    // "operation"
    entity_ecf::encode_cbor_text(&mut data, "operation");
    entity_ecf::encode_cbor_text(&mut data, operation);

    // "request_id"
    entity_ecf::encode_cbor_text(&mut data, "request_id");
    entity_ecf::encode_cbor_text(&mut data, request_id);

    Entity::new_with_format(TYPE_EXECUTE, data, format)
        .map_err(|e| ProtocolError::Invalid(e.to_string()))
}

/// Build the **responder's first frame** — `hello` at the root, the proof and
/// its signature in `included` (§4.1, §4.4, 0.8.3.26).
///
/// ⛔ **Its root is not an EXECUTE and not a response** (§4.1). *"It answers no
/// request and receives no response"*, so there is no `request_id` and nothing
/// correlates it; this is the one position in the protocol where a third root
/// type crosses the wire.
///
/// ⛔ **Every entity here is authored at the ECFv1-SHA-256 floor** (§4.5a item
/// 1a). There is no negotiated active format yet — the frame *is* what the
/// initiator negotiates from — so the value every party must read first is
/// pinned, exactly as the identity entity is. `HelloData::to_entity` and
/// `session_proof::author` each pin their own; this function does not have to
/// remember to, which is the `0.8.3.24` lesson applied (*a claim that holds by
/// coincidence of a default reads exactly like one that holds by
/// construction*).
/// ⛔ **`channel` is K-1's value and it is a PARAMETER, not a constant here.**
/// `ecs` is the only binding this seat serves today, and hard-coding it in the
/// builder is exactly how a second binding would ship a proof naming the first
/// — the shape `0.8.3.24` taught us (*a claim that holds by coincidence of a
/// default reads exactly like one that holds by construction*). The caller
/// holds the live session and knows which binding produced the value.
pub fn build_responder_first_frame(
    keypair: &IdentityKeypair,
    binding: &[u8; 32],
    hello: &HelloData,
    channel: &str,
) -> Result<Envelope, ProtocolError> {
    let hello_entity = hello.to_entity()?;
    let (peer_entity, proof_entity, sig_entity) = crate::session_proof::author(
        keypair,
        crate::session_proof::SessionRole::Responder,
        binding,
        channel,
        // K-2: the responder's declaration is the `hello` this frame is rooted
        // at, so the proof covers the very bytes it travels with.
        &hello_entity,
    )?;
    let mut envelope = Envelope::new(hello_entity);
    envelope.include(peer_entity);
    envelope.include(proof_entity);
    envelope.include(sig_entity);
    Ok(envelope)
}

/// Build an `authenticate` EXECUTE envelope with the initiator's session proof
/// (§4.6, §3.8, 0.8.3.26).
///
/// ⛔ **The signature targets the PROOF, not the authenticate entity `[MUST]`
/// (§4.6 step 2).** *"a `system/signature` in `included` whose `target` is the
/// proof's content hash"* — so `authenticate` itself is unsigned, and that is
/// sound rather than a gap: the declaration crosses *inside* the session, where
/// *"altering it fails the AEAD"*, and §4.6 says so in terms — *"It signs no
/// declaration: every declaration crosses inside the session … and the only
/// bytes sent before the keys, the offer, are in `h`."*
///
/// ⚠ **Pre-`.26` this signed the authenticate entity and echoed a nonce.** A
/// peer that kept signing the declaration would still interoperate — the extra
/// signature is an undeclared `included` member and MUST-ignore ([ADR-0002]) —
/// but it would also keep the nonce's bookkeeping alive for no benefit, and
/// §4.6 step 2 locates the signature it verifies **by its `target`**, so a
/// second signature whose target is the declaration is a signature no
/// counterpart looks for.
///
/// ⛔ **Authored at the floor, not at the active format** (§4.5a item 1b; §4.7:
/// *"one in a supported non-floor format is `400 invalid_request` at step 4"*).
/// This took an `active_format` argument when `authenticate` was the
/// handshake's third frame and a format had already been negotiated; under
/// §4.1 it is the *first* thing the initiator says, so there is nothing to
/// negotiate from and the floor is the rule.
/// ⛔ **`channel` is K-1's value** — see
/// [`build_responder_first_frame`] on why it is a parameter.
pub fn build_authenticate_envelope(
    keypair: &IdentityKeypair,
    binding: &[u8; 32],
    protocols: &[String],
    hash_formats: &[String],
    key_types: &[String],
    channel: &str,
) -> Result<Envelope, ProtocolError> {
    build_authenticate_envelope_with_grant(
        keypair,
        binding,
        protocols,
        hash_formats,
        key_types,
        channel,
        None,
    )
}

/// The initiator's capability for the responder, carried in `authenticate`
/// (§3.8 `grant`; core §4.4, *Both ends grant by one rule*).
///
/// `token` is the minted `system/capability/token`; `carried` is what the
/// responder needs to verify it — its signature, at least. The `grant` member
/// itself is the bare record `{token: system/hash}`; the entities ride in
/// `included`.
pub struct AuthenticateGrant {
    pub token: Entity,
    pub carried: Vec<Entity>,
}

/// [`build_authenticate_envelope`], carrying `grant` when there is one.
///
/// ⛔ **A serving peer that dials sends `grant` with at least its floor**
/// (core §4.4, `0.8.3.26`; arch A-25i-3 ruled it binds every kernel, and that
/// SIGNALING §6.5 (b)'s post-handshake delivery does not release one). The
/// member is inside the params entity, so K-2's proof covers it.
pub fn build_authenticate_envelope_with_grant(
    keypair: &IdentityKeypair,
    binding: &[u8; 32],
    protocols: &[String],
    hash_formats: &[String],
    key_types: &[String],
    channel: &str,
    grant: Option<&AuthenticateGrant>,
) -> Result<Envelope, ProtocolError> {
    let peer_id = keypair.peer_id();
    let key_type_label = keypair.key_type().label();

    // §3.8's `authenticate`: five required members and the three optional ones
    // — the two arrays we advertise, and `grant` when this peer serves.
    let mut entries = vec![
        (
            entity_ecf::text("key_type"),
            entity_ecf::text(key_type_label),
        ),
        (
            entity_ecf::text("peer_id"),
            entity_ecf::text(peer_id.as_str()),
        ),
        (
            entity_ecf::text("public_key"),
            entity_ecf::Value::Bytes(keypair.public_key_bytes().to_vec()),
        ),
        (
            entity_ecf::text("timestamp"),
            entity_ecf::uinteger(hello_timestamp_now()),
        ),
    ];
    entries.push((
        entity_ecf::text("protocols"),
        entity_ecf::Value::Array(protocols.iter().map(entity_ecf::text).collect()),
    ));
    // Optional arrays: **absent, never `[]`** (`AGENTS.md`) — for an optional
    // array absent and empty are the same fact, so absent is the encoding, and
    // emitting the key would change this entity's content hash against go's and
    // py's for the same declaration.
    if !hash_formats.is_empty() {
        entries.push((
            entity_ecf::text("hash_formats"),
            entity_ecf::Value::Array(hash_formats.iter().map(entity_ecf::text).collect()),
        ));
    }
    if !key_types.is_empty() {
        entries.push((
            entity_ecf::text("key_types"),
            entity_ecf::Value::Array(key_types.iter().map(entity_ecf::text).collect()),
        ));
    }
    if let Some(g) = grant {
        // A bare record, never an entity wrapper (§3.8 types it as a struct).
        entries.push((
            entity_ecf::text("grant"),
            entity_ecf::Value::Map(vec![(
                entity_ecf::text("token"),
                entity_ecf::Value::Bytes(g.token.content_hash.to_bytes().to_vec()),
            )]),
        ));
    }

    let auth_entity = Entity::new_with_format(
        TYPE_AUTHENTICATE,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(entries)),
        entity_hash::HASH_ALGORITHM_SHA256,
    )
    .map_err(|e| ProtocolError::Invalid(e.to_string()))?;

    let (peer_entity, proof_entity, sig_entity) = crate::session_proof::author(
        keypair,
        crate::session_proof::SessionRole::Initiator,
        binding,
        channel,
        // K-2: the initiator's declaration is the `authenticate` PARAMS entity
        // — the responder checks the proof against `req.Params`, as go does.
        &auth_entity,
    )?;

    // ⛔ **The ROOT too, not only `params`** (§4.7 step 4 judges the
    // `authenticate`, and the root is the EXECUTE). The params were floor and
    // the root was `Entity::new`'s home, so a SHA-384 home's every dial was
    // refused at step 4 by a responder that judged it (G-22d-1).
    let exec_entity = build_connect_execute(
        "connect-authenticate",
        "authenticate",
        &auth_entity,
        entity_hash::HASH_ALGORITHM_SHA256,
    )?;
    let mut envelope = Envelope::new(exec_entity);
    envelope.include(auth_entity);
    envelope.include(peer_entity);
    envelope.include(proof_entity);
    envelope.include(sig_entity);
    if let Some(g) = grant {
        envelope.include(g.token.clone());
        for e in &g.carried {
            envelope.include(e.clone());
        }
    }
    Ok(envelope)
}

// ---------------------------------------------------------------------------
// §4.6 / §4.7 connect-error contract tests
// ---------------------------------------------------------------------------

/// The §4.7 MUST-emit `(status, code)` contract for the §4.6 failures, one test
/// per numbered step, **re-pointed at `authenticate` by `0.8.3.26`**.
///
/// ⭐ **Every negotiation row in this module used to be driven through
/// `process_hello` and now drives `process_authenticate`, and that is not a
/// mechanical port.** §4.1 deleted the initiator's `hello`, so §4.6 step 0 —
/// *"`protocols` absent or empty … none in common … no common hash format … a
/// key type either side cannot verify, **including `authenticate.key_type`
/// itself**"* — reads the initiator's declarations off `authenticate`, and §4.7
/// says so: *"Steps 4–7 are §4.6 step 0; `authenticate` then runs §4.6 steps
/// 1–3."* A port that left these on a frame the responder no longer receives
/// would have left four gates enforcing nothing, with **every row still green**.
///
/// Every row here was verified by mutation: reverting the step it names to the
/// pre-fix error reddens exactly that row.
///
/// **Why these are hand-built rather than driven through
/// [`build_authenticate_envelope`]:** each probe must vary exactly ONE field
/// and leave every other field the shape a real authenticate carries. A helper
/// that derives `peer_id` and `public_key` from the same keypair cannot express
/// "these two disagree", which is the entire content of step 3 — and one that
/// signs the proof it authors cannot express a reflected or replayed proof,
/// which is the entire content of step 1.
/// **K-2's axis**, as the three states a received proof can be in.
///
/// ⚠ **`Absent` is a real state and not a malformed one**: it is what a
/// peer built to the landed `0.8.3.26` text sends, and such a peer is still
/// conformant over a secure binding until the fold. Collapsing it into
/// `Naming(zero)` would make the transition row measure a mismatch instead.
#[cfg(test)]
#[derive(Clone, Copy)]
enum Declarations {
    /// The declaration this envelope actually carries — correct.
    Covering,
    /// Another declaration's hash: the altered-declaration attack.
    Naming(Hash),
    /// No `declarations` member at all: a peer built before K-2.
    Absent,
}

#[cfg(test)]
impl Declarations {
    fn value(self, covering: &Entity) -> Option<Hash> {
        match self {
            Declarations::Covering => {
                Some(crate::session_proof::declarations_hash(covering).unwrap())
            }
            Declarations::Naming(h) => Some(h),
            Declarations::Absent => None,
        }
    }
}

#[cfg(test)]
mod connect_error_contract_tests {
    use super::*;
    use crate::session_proof::SessionRole;
    use entity_crypto::Keypair;
    use entity_types::TYPE_SIGNATURE;

    const FMT: u8 = entity_hash::HASH_ALGORITHM_SHA256;

    /// This session's `h`. ⚠ **A fixture constant, and that is sound because
    /// `h` is not a secret** — §4.6: *"`h` is computable from wire bytes … What
    /// makes a proof unreplayable is that it is valid only received under its
    /// own session's keys."* The session layer's own vectors
    /// (`core/session/tests`) are what pin `h`'s derivation; this module pins
    /// what the handshake does with it.
    const BINDING: [u8; 32] = [0x5au8; 32];
    /// A different session's `h` — the replay axis.
    const OTHER_BINDING: [u8; 32] = [0xa5u8; 32];

    fn kp(seed: u8) -> IdentityKeypair {
        IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32]))
    }

    /// A responder on an established session, ready for `authenticate`.
    ///
    /// ⛔ **There is no hello leg to drive any more**, which is why every probe
    /// below is one function call instead of two. A responder's first act was
    /// its own first frame; by the time `process_authenticate` runs there is
    /// nothing left of the handshake but this.
    fn responder() -> Connection {
        let mut conn = Connection::for_session(kp(1).peer_id(), BINDING, true);
        conn.set_local_advertisement(FMT, KeyType::Ed25519.label());
        conn
    }

    /// A hand-assembled `authenticate` envelope with every hostile axis exposed
    /// independently. `sign_with` is the key that actually signs the **proof**;
    /// `peer_id` and `public_key` are what the declaration *claims*;
    /// `proof_role`, `proof_binding` and `proof_peer_id` are what the proof
    /// claims. A conformant probe for step N varies only the field step N reads.
    struct Authenticate<'a> {
        peer_id: String,
        public_key: Vec<u8>,
        sign_with: &'a IdentityKeypair,
        /// §4.6 step 1's anti-reflection axis. `Initiator` is correct.
        proof_role: SessionRole,
        /// §4.6 step 1's anti-replay axis. `BINDING` is correct.
        proof_binding: &'a [u8],
        /// §4.6 step 1's anti-impersonation axis. `None` means *the same value
        /// the declaration claims*, which is correct.
        proof_peer_id: Option<String>,
        /// **K-1's axis** — what the proof says its binding value came from.
        /// `Some("ecs")` is correct; `None` is the pre-K-1 peer, which a secure
        /// binding still accepts until the fold.
        proof_channel: Option<String>,
        /// **K-2's axis** — see [`Declarations`].
        proof_declarations: Declarations,
        corrupt_sig: bool,
        protocols: Vec<String>,
        hash_formats: Vec<String>,
        key_types: Vec<String>,
        /// The format the `authenticate` entity is authored under. The floor is
        /// correct (§4.5a item 1b).
        format: u8,
        /// **§4.4's optional `grant` axis** (keystone G-K30-2). `None` emits no
        /// key, which is what this seat's own initiator does; a `Some` emits
        /// the value verbatim, so a row can write the envelope form or a zero
        /// token.
        grant: Option<entity_ecf::Value>,
        /// Members written verbatim over whatever the axes above wrote — a
        /// value of the wrong type, which the typed axes cannot spell.
        raw: Vec<(&'static str, entity_ecf::Value)>,
    }

    impl<'a> Authenticate<'a> {
        /// Every axis correct, for the key `remote` holds.
        fn good(remote: &'a IdentityKeypair) -> Self {
            Authenticate {
                peer_id: remote.peer_id().as_str().to_string(),
                public_key: remote.public_key_bytes(),
                sign_with: remote,
                proof_role: SessionRole::Initiator,
                proof_binding: &BINDING,
                proof_peer_id: None,
                proof_channel: Some(crate::channel::CHANNEL_ECS.to_string()),
                proof_declarations: Declarations::Covering,
                corrupt_sig: false,
                protocols: vec!["entity-core/1.0".to_string()],
                hash_formats: vec!["ecfv1-sha256".to_string()],
                key_types: vec!["ed25519".to_string(), "ed448".to_string()],
                format: FMT,
                grant: None,
                raw: vec![],
            }
        }

        fn declaration(&self) -> Entity {
            let mut entries = vec![
                (
                    entity_ecf::text("key_type"),
                    entity_ecf::text(self.sign_with.key_type().label()),
                ),
                (entity_ecf::text("peer_id"), entity_ecf::text(&self.peer_id)),
                (
                    entity_ecf::text("public_key"),
                    entity_ecf::Value::Bytes(self.public_key.clone()),
                ),
                (
                    entity_ecf::text("timestamp"),
                    entity_ecf::uinteger(hello_timestamp_now()),
                ),
            ];
            if !self.protocols.is_empty() {
                entries.push((
                    entity_ecf::text("protocols"),
                    entity_ecf::Value::Array(self.protocols.iter().map(entity_ecf::text).collect()),
                ));
            }
            if !self.hash_formats.is_empty() {
                entries.push((
                    entity_ecf::text("hash_formats"),
                    entity_ecf::Value::Array(
                        self.hash_formats.iter().map(entity_ecf::text).collect(),
                    ),
                ));
            }
            if !self.key_types.is_empty() {
                entries.push((
                    entity_ecf::text("key_types"),
                    entity_ecf::Value::Array(self.key_types.iter().map(entity_ecf::text).collect()),
                ));
            }
            if let Some(ref g) = self.grant {
                entries.push((entity_ecf::text("grant"), g.clone()));
            }
            for (k, v) in &self.raw {
                entries.retain(|(key, _)| key.as_text() != Some(k));
                entries.push((entity_ecf::text(*k), v.clone()));
            }
            Entity::new_with_format(
                TYPE_AUTHENTICATE,
                entity_ecf::to_ecf(&entity_ecf::Value::Map(entries)),
                self.format,
            )
            .unwrap()
        }

        fn envelope(&self) -> Envelope {
            let auth_entity = self.declaration();

            // The proof — built by hand for the same reason the declaration is:
            // `session_proof::author` cannot express a reflected role or a
            // foreign binding, which are two of step 1's three axes.
            let proof_entity = crate::session_proof::SessionProofData {
                role: self.proof_role,
                peer_id: self
                    .proof_peer_id
                    .clone()
                    .unwrap_or_else(|| self.peer_id.clone()),
                binding: self.proof_binding.to_vec(),
                channel: self.proof_channel.clone(),
                // K-2: `Covering` recomputes over the declaration this envelope
                // carries, the way a verifier does — so a row that alters
                // `protocols` moves the hash without the fixture saying so.
                declarations: self.proof_declarations.value(&auth_entity),
            }
            .to_entity()
            .unwrap();

            // ⛔ **The signature targets the PROOF** (§4.6 step 2). Pre-`.26`
            // it targeted the declaration; a probe that kept the old target
            // would fail `find_signature_for` and read as an *absent* signature
            // — one code for a different fact.
            let mut sig_bytes = self.sign_with.sign(&proof_entity.content_hash.to_bytes());
            if self.corrupt_sig {
                sig_bytes[0] ^= 0xFF;
            }
            let identity = self.sign_with.peer_entity().unwrap();
            let sig_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("signature"),
                    entity_ecf::Value::Bytes(sig_bytes.to_vec()),
                ),
                (
                    entity_ecf::text("signer"),
                    entity_ecf::Value::Bytes(identity.content_hash.to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("target"),
                    entity_ecf::Value::Bytes(proof_entity.content_hash.to_bytes().to_vec()),
                ),
            ]));
            let sig_entity = Entity::new_with_format(TYPE_SIGNATURE, sig_data, FMT).unwrap();

            let exec = build_connect_execute(
                "connect-authenticate",
                "authenticate",
                &auth_entity,
                entity_hash::HASH_ALGORITHM_SHA256,
            )
            .unwrap();
            let mut envelope = Envelope::new(exec);
            envelope.include(auth_entity);
            envelope.include(identity);
            envelope.include(proof_entity);
            envelope.include(sig_entity);
            envelope
        }
    }

    /// Drive one `authenticate` against a fresh responder and return the wire
    /// `(status, code)` pair.
    fn pair_for(envelope: &Envelope) -> (u32, String) {
        let err = responder()
            .process_authenticate(envelope)
            .expect_err("this input must be refused");
        (
            err.wire_status_code(),
            err.wire_error_code().unwrap_or("<no registry code>").into(),
        )
    }

    // ======================================================================
    // K-1 and K-2 — the channel proposal's two new proof members (DRAFT 4 §3,
    // ruled 2026-10-15), on the RESPONDER's leg.
    //
    // ⛔ **Both are §4.6 step 1, so both are `401 authentication_failed`** —
    // *"a session proof with no `channel`, or one naming a binding other than
    // the one the session runs, is a failed proof"*, and K-2's mismatch is the
    // same. Cross-impl: go's `session_authenticate_other_channel_401` and
    // `session_authenticate_other_declarations_401`.
    //
    // ⚠ **Each row varies ONE member with the other two step-1 axes correct**,
    // which is this fixture's whole discipline: a verifier that dropped either
    // check would pass every other row in this module.
    // ======================================================================

    /// ⛔ **K-1 — a proof naming another binding is refused, from the first
    /// build.** No conformant peer sends one, so this arm has no transition.
    #[test]
    fn a_proof_naming_another_channel_binding_is_401() {
        let remote = kp(2);
        let mut a = Authenticate::good(&remote);
        a.proof_channel = Some(crate::channel::CHANNEL_PLAIN.to_string());
        assert_eq!(
            pair_for(&a.envelope()),
            (401, "authentication_failed".to_string()),
            "K-1: the session runs over `ecs` and the proof says `plain`. Accepting it \
             would let the signature rest on two bindings' 32-byte values never colliding \
             — the assumption K-1 exists to remove"
        );
    }

    /// ⛔ **K-2 — a proof covering ANOTHER declaration is refused**, which is
    /// the altered-declaration attack: `protocols`, `hash_formats`, `key_types`,
    /// `skew_ms` and `once_max_ms` rested on C-1 alone before this.
    #[test]
    fn a_proof_covering_another_declaration_is_401() {
        let remote = kp(2);
        let mut a = Authenticate::good(&remote);
        a.proof_declarations =
            Declarations::Naming(Hash::compute(TYPE_AUTHENTICATE, b"some other authenticate"));
        assert_eq!(
            pair_for(&a.envelope()),
            (401, "authentication_failed".to_string()),
            "K-2: the proof must name the content hash of the `authenticate` it arrived \
             with (§4.6 step 1 as amended)"
        );
    }

    /// ⛔ **THE FOLD LANDED AND THE TOLERANCE IS INVERTED: OVER `ecs` TOO, A
    /// PROOF WITH NEITHER MEMBER IS `401` `[MUST]`** (§4.6 step 1 as folded —
    /// *"A proof with no `channel` or no `declarations` fails this step, on every
    /// binding"*; `0.8.3.29` §1.1).
    ///
    /// ⭐ **The dated tolerance paid for itself, and that is worth one line.**
    /// This row was `over_ecs_a_proof_with_neither_member_is_still_accepted_until_the_fold`,
    /// written as a single test whose comment said *"at the fold it flips to a
    /// refusal, and it is written as one test so the flip is one edit with one
    /// name — rather than a silence that nobody finds."* The fold landed, the
    /// row went red on the first run, and the flip was that one edit. A
    /// transition expressed as a **tolerated-`Ok` assertion** is findable; the
    /// same transition expressed as a missing row is not.
    ///
    /// ⚠ **Both members are driven, separately, because `verify` has two arms**
    /// and one `None` arm left behind would pass a row that only varies the
    /// other.
    #[test]
    fn over_ecs_a_proof_with_neither_member_is_401_since_the_fold() {
        let remote = kp(9);

        // Neither member: the shape a peer at `0.8.3.26` sends.
        let mut a = Authenticate::good(&remote);
        a.proof_channel = None;
        a.proof_declarations = Declarations::Absent;
        let conn = responder();
        assert_eq!(conn.channel, crate::channel::CHANNEL_ECS);
        assert_eq!(
            pair_for(&a.envelope()),
            (401, "authentication_failed".to_string()),
            "a secure binding no longer excuses an absent K-1/K-2: the wire break is \
             deliberate and a `0.8.3.26` peer does not interoperate"
        );

        // K-1 alone absent, over `ecs`.
        let mut a = Authenticate::good(&remote);
        a.proof_channel = None;
        assert_eq!(
            pair_for(&a.envelope()),
            (401, "authentication_failed".to_string()),
            "K-1 absent over a secure binding is refused too"
        );

        // K-2 alone absent, over `ecs`.
        let mut a = Authenticate::good(&remote);
        a.proof_declarations = Declarations::Absent;
        assert_eq!(
            pair_for(&a.envelope()),
            (401, "authentication_failed".to_string()),
            "K-2 absent over a secure binding is refused too"
        );

        // ⭐ **The control**: over `ecs`, a proof carrying both members still
        // authenticates — so the three rows above measure absence and not the
        // switch having broken the handshake outright.
        let mut conn = responder();
        conn.process_authenticate(&Authenticate::good(&remote).envelope())
            .expect("control: with K-1 and K-2 present, an `ecs` session authenticates");
    }

    /// ⛔ **OVER A BINDING THAT IS NOT SECURE, ABSENCE IS REFUSED FROM THE
    /// FIRST BUILD** (channel §4.4 rule 5: a `plain` peer carries K-1, K-2 and
    /// the sibling's §3a from its first build, because *"`plain` without them is
    /// a session whose responses and replay bound rest on nothing"*).
    ///
    /// ⚠ **This seat does not serve `plain`** (§5: `ecs` is the floor and
    /// `tls13`/`plain` are a MAY we declined), so this row drives the verifier
    /// directly by naming the session's binding. **It is still worth having:**
    /// the trigger is a property of `verify`, and if this seat ever builds
    /// `plain` the rule must already be right rather than discovered then.
    #[test]
    fn over_a_binding_that_is_not_secure_absence_is_refused_now() {
        let remote = kp(9);
        let mut conn = responder();
        conn.channel = crate::channel::CHANNEL_PLAIN.to_string();

        let mut a = Authenticate::good(&remote);
        a.proof_channel = None;
        let err = conn
            .process_authenticate(&a.envelope())
            .expect_err("K-1's absence is refused over a binding that is not secure");
        assert_eq!(err.wire_status_code(), 401, "{err:?}");

        let mut conn = responder();
        conn.channel = crate::channel::CHANNEL_PLAIN.to_string();
        let mut a = Authenticate::good(&remote);
        a.proof_channel = Some(crate::channel::CHANNEL_PLAIN.to_string());
        a.proof_declarations = Declarations::Absent;
        let err = conn
            .process_authenticate(&a.envelope())
            .expect_err("K-2's absence likewise");
        assert_eq!(err.wire_status_code(), 401, "{err:?}");

        // ⭐ **The control**: over the same non-secure binding, a proof carrying
        // BOTH members verifies — so the two rows above measure absence and not
        // the binding name.
        let mut conn = responder();
        conn.channel = crate::channel::CHANNEL_PLAIN.to_string();
        let mut a = Authenticate::good(&remote);
        a.proof_channel = Some(crate::channel::CHANNEL_PLAIN.to_string());
        conn.process_authenticate(&a.envelope())
            .expect("control: with K-1 and K-2 present, a `plain` session authenticates");
    }

    /// ⛔ **keystone G-K30-2 — `authenticate.grant` IS A BARE RECORD
    /// `{token}`, AND A PRESENT ONE THAT IS NOT IS `400 invalid_request`
    /// `[MUST]`** (§3.8; NTS §2.8 *a named `type_ref` is never wrapped*;
    /// §4.7 step 4).
    ///
    /// ⛔ **MEASURED HERE AS GO'S OWN DEFECT.** `AuthenticateData::from_entity`
    /// read a malformed `grant` **as absent**, with the comment *"`grant` is
    /// optional, and the responder's own grant does not depend on it"* — so an
    /// envelope-form `grant` established a session, which is exactly what
    /// keystone found at go (*"an envelope decoded to a zero token, go read it
    /// as no grant, and the session established"*). `optional: true` is about
    /// **absence**: §4.7 step 4 refuses *"any declared field not of its
    /// declared type"*, and a present-but-wrong field is that.
    ///
    /// ⚠ **Four shapes, because *read it as nothing* has four doors**: the
    /// envelope wrapper, a map with no `token`, a `token` that is not a
    /// `system/hash`, and a `token` of bytes that do not decode as one
    /// (`h''`, `-41-A` Z-i). ⛔ **The all-zero token is NOT one of them**
    /// (Z-h): it decodes, nothing resolves it, so it establishes — a control
    /// below. This row refused it until `-41-A` (G-I-3).
    #[test]
    fn a_present_authenticate_grant_is_a_bare_record_or_400() {
        let remote = kp(2);
        let token = Hash::compute("system/capability", b"a token");

        let shapes: Vec<(&str, entity_ecf::Value)> = vec![
            (
                "the ENVELOPE form — the one four of keystone's five servers took",
                entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("content_hash"),
                        entity_ecf::Value::Bytes(token.to_bytes().to_vec()),
                    ),
                    (entity_ecf::text("data"), entity_ecf::Value::Map(vec![])),
                    (
                        entity_ecf::text("type"),
                        entity_ecf::text("system/capability/grant"),
                    ),
                ]),
            ),
            (
                "a map with no `token`",
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("capability"),
                    entity_ecf::Value::Bytes(token.to_bytes().to_vec()),
                )]),
            ),
            (
                "a `token` that is not a `system/hash`",
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("token"),
                    entity_ecf::text(token.to_string()),
                )]),
            ),
            (
                "a `token` of bytes that do not decode as a `system/hash` (Z-i)",
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("token"),
                    entity_ecf::Value::Bytes(vec![]),
                )]),
            ),
        ];
        for (why, shape) in shapes {
            let mut a = Authenticate::good(&remote);
            a.grant = Some(shape);
            assert_eq!(
                pair_for(&a.envelope()),
                (400, "invalid_request".to_string()),
                "{why}: a present `grant` that is not `{{token: system/hash}}` is refused                  at §4.7 step 4, never read as absent"
            );
        }

        // ⭐ **Two controls, and both are needed.** The first: a well-formed
        // bare record establishes — otherwise this row passes against a peer
        // that refuses every `grant`. The second: NO `grant` key establishes —
        // which is what this seat's own initiator sends, so a row that only
        // drove refusals could have broken our own handshake.
        let mut a = Authenticate::good(&remote);
        a.grant = Some(entity_ecf::Value::Map(vec![(
            entity_ecf::text("token"),
            entity_ecf::Value::Bytes(token.to_bytes().to_vec()),
        )]));
        let mut conn = responder();
        conn.process_authenticate(&a.envelope())
            .expect("control: a bare record `{token}` is the declared shape");

        let mut conn = responder();
        conn.process_authenticate(&Authenticate::good(&remote).envelope())
            .expect("control: an absent `grant` is absent — `optional: true` means this");

        // ⛔ Z-h: the `ZERO_HASH` token decodes and nothing resolves it, so it
        // establishes; the grant confers nothing.
        let mut a = Authenticate::good(&remote);
        a.grant = Some(entity_ecf::Value::Map(vec![(
            entity_ecf::text("token"),
            entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
        )]));
        let mut conn = responder();
        conn.process_authenticate(&a.envelope())
            .expect("Z-h: a `ZERO_HASH` `grant.token` establishes (`-41-A`, CSF-14)");
    }

    /// ⛔ **`-41-A` Z6 with §4.7 step 4: a declaration of the WRONG TYPE is
    /// `400 invalid_request`, never an empty or absent one.** `str_array` read
    /// a non-array `hash_formats` / `key_types` / `protocols` as `[]` and
    /// dropped non-text elements, and a non-text `key_type` read as absent
    /// (`"ed25519"`). `[]` is a present value that intersects nothing (Z-j),
    /// so a type error borrowed a value's meaning. **Controls:** the good
    /// declaration establishes, and so does each list member null (absent,
    /// §1.3) — `key_types` and `hash_formats` absent take §4.5's defaults.
    #[test]
    fn a_mistyped_declaration_is_400_not_an_empty_one() {
        let remote = kp(2);
        let shapes: Vec<(&'static str, entity_ecf::Value)> = vec![
            ("hash_formats", entity_ecf::text("ecfv1-sha256")),
            (
                "hash_formats",
                entity_ecf::Value::Array(vec![
                    entity_ecf::text("ecfv1-sha256"),
                    entity_ecf::integer(0),
                ]),
            ),
            ("key_types", entity_ecf::integer(7)),
            ("protocols", entity_ecf::Value::Map(vec![])),
            ("key_type", entity_ecf::integer(0)),
        ];
        for (key, value) in shapes {
            let mut a = Authenticate::good(&remote);
            a.raw = vec![(key, value.clone())];
            assert_eq!(
                pair_for(&a.envelope()),
                (400, "invalid_request".to_string()),
                "`{key}: {value:?}` is not of its declared type (§4.7 step 4)"
            );
        }
        let mut conn = responder();
        conn.process_authenticate(&Authenticate::good(&remote).envelope())
            .expect("control: the well-typed declaration establishes");
        for key in ["hash_formats", "key_types"] {
            let mut a = Authenticate::good(&remote);
            a.raw = vec![(key, entity_ecf::Value::Null)];
            let mut conn = responder();
            conn.process_authenticate(&a.envelope())
                .unwrap_or_else(|e| panic!("control: `{key}: null` is absent (§1.3): {e}"));
        }
    }

    /// §4.7's proof-signature row — an `authenticate` whose proof signature does
    /// not verify.
    ///
    /// A well-formed proof over the right `h` whose signature bytes are
    /// corrupted, so the responder REACHES step 2 and fails it rather than
    /// short-circuiting on an absent signature.
    ///
    /// Mutation: restoring `ProtocolError::InvalidSignature` here yields
    /// `(403, "invalid_signature")` — the pre-v7.61 spelling at the
    /// *authorization* status. Both halves of the pair are wrong.
    #[test]
    fn invalid_proof_signature_is_401_authentication_failed() {
        let remote = kp(2);
        let mut a = Authenticate::good(&remote);
        a.corrupt_sig = true;
        assert_eq!(
            pair_for(&a.envelope()),
            (401, "authentication_failed".to_string()),
            "§4.7's *Session binding, or absent or invalid proof signature* row: a §4.6 \
             step-2 proof-of-possession failure is 401, and `invalid_signature` is the \
             superseded pre-v7.61 spelling"
        );
    }

    /// The absent-signature half. §4.6 step 2: *"An **absent** signature and an
    /// **invalid** one are both **401 `authentication_failed`**"* — one code for
    /// two inputs, deliberately.
    ///
    /// Mutation: restoring `ProtocolError::MissingSignature` yields
    /// `(403, "missing_signature")`, a code §4.7 does not list at a status §4.6
    /// forbids.
    #[test]
    fn absent_proof_signature_is_401_authentication_failed() {
        let remote = kp(2);
        let full = Authenticate::good(&remote).envelope();
        // The same envelope minus the signature entity — the ONLY difference
        // from the passing handshake.
        let mut stripped = Envelope::new(full.root.clone());
        for (_, e) in full.included.iter() {
            if e.entity_type != TYPE_SIGNATURE {
                stripped.include(e.clone());
            }
        }
        assert_eq!(
            pair_for(&stripped),
            (401, "authentication_failed".to_string())
        );
    }

    /// ⛔ **The absent-PROOF half, which is a third input and had no row until
    /// `.26`.** §4.6 step 2 names an absent signature; an envelope with a valid
    /// signature over *nothing the responder can find* is the shape a peer that
    /// kept signing the declaration produces, and it must land on the same code
    /// rather than on a `MissingEntity`-flavoured 403.
    #[test]
    fn an_authenticate_with_no_proof_at_all_is_401_authentication_failed() {
        let remote = kp(2);
        let full = Authenticate::good(&remote).envelope();
        let mut stripped = Envelope::new(full.root.clone());
        for (_, e) in full.included.iter() {
            if e.entity_type != crate::session_proof::TYPE_SESSION_PROOF {
                stripped.include(e.clone());
            }
        }
        assert_eq!(
            pair_for(&stripped),
            (401, "authentication_failed".to_string()),
            "an `authenticate` carrying no session-proof proves nothing; §4.6 gives the \
             absent case the same code as the invalid one"
        );
    }

    /// ⛔ **TWO session-proofs is 401 at step 1 — a verifier that picks one has
    /// let the SENDER choose which proof is checked** (B C-5, ruled
    /// 2026-10-13).
    ///
    /// The envelope carries the remote's own valid proof **and** a second one
    /// authored by another key, valid for *that* key: each proof, examined
    /// alone, verifies. §4.6's three expectations are all about the key in
    /// `authenticate.public_key`, so the count is part of step 1 and not a
    /// well-formedness nicety.
    ///
    /// ⚠ **`.values().find(..)` answered whichever proof it reached first, and
    /// `included` is a `HashMap`** — so the old code accepted this envelope
    /// whenever iteration happened to reach the remote's own proof first.
    /// `entity-core-go`'s `session_authenticate_two_proofs_401` failed **two
    /// runs in three** against one unchanged binary, and a single green run
    /// would have read as a pass. The loop below is the determinism half: a
    /// regression to `find` reddens it in expectation rather than reliably, and
    /// a flaky gate is the shape that let this ship.
    #[test]
    fn two_session_proofs_are_refused_whichever_one_iteration_reaches_first() {
        let remote = kp(2);
        let stranger = kp(7);
        assert_ne!(
            remote.peer_id().as_str(),
            stranger.peer_id().as_str(),
            "fixture precondition: the second proof must be another key's"
        );

        for attempt in 0..32 {
            let good = Authenticate::good(&remote).envelope();
            // A SECOND proof, authored properly for the stranger's key over the
            // same `h` — so it is valid in its own right, which is what makes
            // picking one unsound rather than merely sloppy.
            let (stranger_identity, stranger_proof, stranger_sig) = crate::session_proof::author(
                &stranger,
                SessionRole::Initiator,
                &BINDING,
                crate::channel::CHANNEL_ECS,
                good.included
                    .values()
                    .find(|e| e.entity_type == TYPE_AUTHENTICATE)
                    .expect("the good envelope carries its declaration"),
            )
            .expect("the stranger can author a proof for its own key");
            let mut envelope = Envelope::new(good.root.clone());
            for (_, e) in good.included.iter() {
                envelope.include(e.clone());
            }
            envelope.include(stranger_identity);
            envelope.include(stranger_proof);
            envelope.include(stranger_sig);

            assert_eq!(
                pair_for(&envelope),
                (401, "authentication_failed".to_string()),
                "attempt {attempt}: §4.6 verifies the proof for THIS key, so an \
                 `authenticate` carrying two valid proofs is refused on the count — \
                 never on whichever one a `HashMap` walk reached first"
            );
        }
    }

    /// ⭐ **§4.6 step 1's three axes, each driven ALONE with the other two
    /// correct** — and this is the test the nonce never had.
    ///
    /// ⛔ **Each field has one job and a verifier that drops one passes every
    /// vector for the two it kept** (§4.6): `role` defeats reflection,
    /// `binding` defeats replay onto another session, `peer_id` defeats a claim
    /// by another key. So three rows, not one, and each one is the *only*
    /// defect in its envelope.
    ///
    /// Mutation: deleting any single comparison inside `session_proof::verify`
    /// reddens exactly one row here and leaves the other two green — which is
    /// the property that makes this a step-1 suite rather than a step-1 test.
    #[test]
    fn each_session_proof_axis_refuses_alone() {
        let remote = kp(2);
        let other = kp(8);

        // (a) REFLECTION — the responder's own proof, replayed back at it. An
        // active party that completes each half of §4.0's `NN` handshake itself
        // holds a valid proof from each end; `role` is the whole defence.
        let mut a = Authenticate::good(&remote);
        a.proof_role = SessionRole::Responder;
        assert_eq!(
            pair_for(&a.envelope()),
            (401, "authentication_failed".to_string()),
            "§4.6 step 1: a proof whose `role` is the counterpart's is a REFLECTED proof"
        );

        // (b) REPLAY onto another session — a proof over a different `h`, with
        // a perfectly valid signature over it.
        let mut a = Authenticate::good(&remote);
        a.proof_binding = &OTHER_BINDING;
        assert_eq!(
            pair_for(&a.envelope()),
            (401, "authentication_failed".to_string()),
            "§4.6 step 1: `binding` is compared against THIS peer's own `h`, never \
             against a value read from the frame — `h` is not a secret, so a binding \
             taken from anywhere else is a value the sender chose"
        );

        // (c) A CLAIM BY ANOTHER KEY — the proof names a different peer than
        // the declaration does, and is signed by the key that declaration
        // presents. Without `peer_id` in the proof, a proof minted for one
        // identity would authenticate another.
        let mut a = Authenticate::good(&remote);
        a.proof_peer_id = Some(other.peer_id().as_str().to_string());
        assert_eq!(
            pair_for(&a.envelope()),
            (401, "authentication_failed".to_string()),
            "§4.6 step 1: the proof's `peer_id` MUST be `authenticate.peer_id`"
        );
    }

    /// §4.7's `identity_mismatch` row — `peer_id` not derived from
    /// `public_key`, isolated.
    ///
    /// The signature is made by the key whose `public_key` is presented, so
    /// step 2 PASSES on its own terms and the only thing left to reject is the
    /// identity binding. That makes this row a step-3 discriminator under every
    /// reading of §4.6's ordering — which is what a conformance row for step 3
    /// has to be.
    ///
    /// Mutation: deleting the `verify_public_key_bytes` guard establishes the
    /// connection under a peer_id whose key the caller never proved, and this
    /// row goes red on the `expect_err`.
    #[test]
    fn peer_id_not_derived_from_public_key_is_401_identity_mismatch() {
        let claimed = kp(2); // the identity the declaration presents
        let actual = kp(3); // the key actually held and actually signing
        let claimed_pid = claimed.peer_id().as_str().to_string();
        let mut a = Authenticate::good(&actual);
        a.peer_id = claimed_pid.clone();
        a.public_key = actual.public_key_bytes();
        // The proof names what the declaration names, so step 1 passes and
        // step 3 is the sole ground.
        a.proof_peer_id = Some(claimed_pid);
        assert_eq!(
            pair_for(&a.envelope()),
            (401, "identity_mismatch".to_string()),
            "§4.6 step 3: possession of the presented key is proven, but that key does \
             not derive the claimed peer_id — grants resolve by peer_id, so this is the \
             check that stops a caller acting under another peer's identity"
        );
    }

    /// The step-2 / step-3 ORDERING pin, and the reason it is written down.
    ///
    /// core-go's `connect_authenticate_identity_mismatch` builds its probe by
    /// signing with the key whose `peer_id` is claimed while presenting a
    /// DIFFERENT key's `public_key`. Under §4.6's numbered order that input
    /// fails **step 2** — `verify(authenticate.public_key, hash, sig)` is false
    /// — and never reaches step 3. core-go answers `identity_mismatch` because
    /// its implementation runs the identity binding first.
    ///
    /// So the probe discriminates check ORDER, not the presence of step 3, and
    /// §4.6 pins order only for *"step 0 before step 3"*. Both seats implement
    /// three real checks; they disagree about which fires first. Routed as a
    /// spec question rather than converged on — `docs/SPEC-AMBIGUITIES.md`.
    ///
    /// This row exists so the reading is deliberate and one edit flips it.
    #[test]
    fn authenticate_signing_key_mismatch_is_step_2() {
        let claimed = kp(2);
        let other = kp(3);
        let mut a = Authenticate::good(&claimed);
        // Signs with the CLAIMED key while presenting the OTHER key — so the
        // signature cannot verify against `public_key`.
        a.public_key = other.public_key_bytes();
        assert_eq!(
            pair_for(&a.envelope()),
            (401, "authentication_failed".to_string()),
            "§4.6 runs step 2 (verify against authenticate.public_key) before step 3; \
             this input fails step 2. The status is 401 under BOTH readings — only the \
             code is at stake."
        );
    }

    /// The control for the whole suite: the well-formed `authenticate` still
    /// establishes. A guard that refuses everything would make every row above
    /// pass.
    #[test]
    fn a_well_formed_authenticate_still_establishes() {
        let remote = kp(2);
        let mut conn = responder();
        let (pid, _) = conn
            .process_authenticate(&Authenticate::good(&remote).envelope())
            .expect("a valid authenticate must establish the connection");
        assert_eq!(pid, remote.peer_id());
        assert!(conn.is_established());
        assert_eq!(
            conn.remote_identity_hash,
            Some(remote.peer_entity().unwrap().content_hash),
            "§1.8 / §4.5a item 4: the grantee reference is the AUTHORED identity hash \
             read off the verified signature, never re-derived locally"
        );
    }

    /// ⛔ **`build_authenticate_envelope` produces something this responder
    /// accepts — the round-trip control, and it is not redundant with the row
    /// above.** The hand-built fixture is what makes the hostile axes
    /// expressible; it is also a second encoder, and a second encoder that
    /// agrees with the decoder proves only that the two agree. This row drives
    /// the **shipping** builder, which is the one a go or py responder reads.
    #[test]
    fn the_shipping_builder_produces_an_acceptable_authenticate() {
        let remote = kp(9);
        let mut conn = responder();
        let env = build_authenticate_envelope(
            &remote,
            &BINDING,
            &default_advertised_protocols(),
            &default_advertised_hash_formats(FMT),
            &default_advertised_key_types(),
            crate::channel::CHANNEL_ECS,
        )
        .expect("build");
        let (pid, _) = conn
            .process_authenticate(&env)
            .expect("the authenticate this peer SENDS must be one it would accept");
        assert_eq!(pid, remote.peer_id());

        // And it is authored at the floor, whatever the home format (§4.5a item
        // 1b) — the `0.8.3.24` shape, measured rather than assumed.
        let params = crate::decode_execute_fields(&env.root.data).unwrap();
        let _ = params;
        let auth = env
            .included
            .values()
            .find(|e| e.entity_type == TYPE_AUTHENTICATE)
            .unwrap();
        assert_eq!(
            auth.content_hash.format_code(),
            entity_hash::HASH_ALGORITHM_SHA256,
            "§4.5a item 1b: `authenticate` is authored at the floor"
        );
    }

    /// ⛔ **The two retired codes are unreachable from this surface `[MUST]`
    /// (§4.7 *Retired*, 0.8.3.26).** *"Implementations MUST NOT emit either."*
    ///
    /// ⚠ **This row is cheap and it is the one a reader will doubt, so it is
    /// written as a sweep rather than as two assertions.** Every hostile axis
    /// this module can express is driven, and none of them may produce
    /// `invalid_nonce` or `connection_sequence_error`. A targeted
    /// `assert_ne!(code, "invalid_nonce")` on one input would pass on a tree
    /// that still emitted it from any of the other eleven.
    ///
    /// The structural half is elsewhere and is stronger: `ProtocolError` has no
    /// variant for either code, and
    /// `core/handler/tests/status_code_vocabulary.rs` freezes the set of
    /// spellings this tree emits.
    #[test]
    fn no_refusal_on_this_surface_emits_a_retired_code() {
        let remote = kp(2);
        let other = kp(8);
        let other_pid = other.peer_id();
        let probes: Vec<(&str, Envelope)> = {
            let mut v = Vec::new();
            let mut a = Authenticate::good(&remote);
            a.corrupt_sig = true;
            v.push(("corrupt proof signature", a.envelope()));
            let mut a = Authenticate::good(&remote);
            a.proof_role = SessionRole::Responder;
            v.push(("reflected proof", a.envelope()));
            let mut a = Authenticate::good(&remote);
            a.proof_binding = &OTHER_BINDING;
            v.push(("proof from another session", a.envelope()));
            let mut a = Authenticate::good(&remote);
            a.proof_peer_id = Some(other_pid.as_str().to_string());
            v.push(("proof naming another peer", a.envelope()));
            let mut a = Authenticate::good(&remote);
            a.protocols = vec![];
            v.push(("no protocols", a.envelope()));
            let mut a = Authenticate::good(&remote);
            a.protocols = vec!["entity-core/99.0".to_string()];
            v.push(("disjoint protocols", a.envelope()));
            let mut a = Authenticate::good(&remote);
            a.hash_formats = vec!["ecfv1-whirlpool".to_string()];
            v.push(("no shared hash format", a.envelope()));
            let mut a = Authenticate::good(&remote);
            a.key_types = vec!["ed448".to_string()];
            v.push(("accept-set excludes us", a.envelope()));
            let mut a = Authenticate::good(&remote);
            a.public_key = other.public_key_bytes();
            v.push(("signing key mismatch", a.envelope()));
            let mut a = Authenticate::good(&remote);
            a.format = entity_hash::HASH_ALGORITHM_SHA384;
            v.push(("authored above the floor", a.envelope()));
            v
        };
        for (label, env) in &probes {
            let (status, code) = pair_for(env);
            assert!(
                code != "invalid_nonce" && code != "connection_sequence_error",
                "{label}: §4.7 retires both codes and MUST NOT emit either; got \
                 ({status}, {code:?})"
            );
        }
        assert_eq!(
            probes.len(),
            10,
            "the sweep covers every axis this module has"
        );
    }

    /// §4.5 / §4.6 step 0 — the `protocols` intersection MUST be non-empty, and
    /// the three ways of getting that wrong are separated.
    ///
    /// ⭐ **Moved from `hello` to `authenticate` by `.26`**, and the three rows
    /// are kept verbatim because the ruling behind each is unchanged:
    ///
    /// - *disjoint* is the defect row. Mutation: delete the guard → the
    ///   handshake proceeds.
    /// - *overlapping* separates an **intersection** from an equality or a
    ///   first-entry compare. A peer written as `initiator == responder` passes
    ///   the disjoint row and fails here — and would refuse every future peer
    ///   advertising a superset, which is the shape §4.5 exists to permit.
    /// - *omitted* is FM-2e. `protocols` is the one negotiated field with **no
    ///   default**, so absence is *malformed* rather than *unconstrained*
    ///   (0.8.2.4, folding SA-PY-31 against the reading two seats had shipped).
    #[test]
    fn authenticate_protocols_intersection_is_enforced_and_the_empty_set_is_malformed() {
        let remote = kp(2);

        let mut a = Authenticate::good(&remote);
        a.protocols = vec!["entity-core/99.0".to_string()];
        assert_eq!(
            pair_for(&a.envelope()),
            (400, "incompatible_protocol".to_string()),
            "§4.5: the intersection is empty, so the responder speaks no version this \
             initiator does, and §4.4 requires it to say so with a coded response"
        );

        let mut a = Authenticate::good(&remote);
        a.protocols = vec![
            "entity-core/99.0".to_string(),
            "entity-core/1.0".to_string(),
        ];
        responder().process_authenticate(&a.envelope()).expect(
            "a NON-EMPTY intersection is compatible — §4.5 negotiates by \
                     intersection, not by set equality and not on the first entry",
        );

        let mut a = Authenticate::good(&remote);
        a.protocols = vec![];
        assert_eq!(
            pair_for(&a.envelope()),
            (400, "invalid_request".to_string()),
            "§4.5 (0.8.2.4): `protocols` is required with no default, so an absent or \
             empty list is malformed — `400 invalid_request`, NOT \
             `incompatible_protocol`, which can only be told to a caller that named a \
             version"
        );
    }
}

// ---------------------------------------------------------------------------
// §4.7 refusal ORDER on `authenticate`, and the initiator's own list
// ---------------------------------------------------------------------------

/// The §4.7 **order** `0.8.3.10` made total, re-pointed at `authenticate` by
/// `0.8.3.26`, plus the `0.8.3.14` / `0.8.3.16` rows and §4.7's initiator list.
///
/// These are deliberately kept apart from `connect_error_contract_tests` above,
/// which drives one failure at a time. **The order can only be measured by an
/// input that fails TWO steps at once** — §4.7 says so itself: *"A conformance
/// check asserting a negotiation row — rather than this order — MUST present a
/// declaration that fails that dimension only."* Every probe below is
/// doubly-failing on purpose.
#[cfg(test)]
mod connect_refusal_order_tests {
    use super::*;
    use crate::session_proof::SessionRole;
    use entity_crypto::Keypair;

    const FLOOR: u8 = entity_hash::HASH_ALGORITHM_SHA256;
    const BINDING: [u8; 32] = [0x5au8; 32];

    fn kp(seed: u8) -> IdentityKeypair {
        IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32]))
    }

    fn responder() -> Connection {
        let mut conn = Connection::for_session(kp(1).peer_id(), BINDING, true);
        conn.set_local_advertisement(FLOOR, KeyType::Ed25519.label());
        conn
    }

    /// An `authenticate` declaration built from raw map entries, so a probe can
    /// author the shapes the shipping builder deliberately cannot — an absent
    /// `timestamp`, a wrongly-typed one, an unrecognised `peer_id`.
    ///
    /// ⚠ **A test that can only build conformant input cannot measure a
    /// required-member check.** That is precisely how `hello.timestamp` went
    /// missing: every rust test drove `HelloData`, whose `Option` made the
    /// omission representable and invisible at once.
    struct RawAuth {
        peer_id: String,
        public_key: Vec<u8>,
        key_type: String,
        protocols: Option<entity_ecf::Value>,
        timestamp: Option<entity_ecf::Value>,
        hash_formats: Option<entity_ecf::Value>,
        key_types: Option<entity_ecf::Value>,
        format: u8,
    }

    impl RawAuth {
        fn good(remote: &IdentityKeypair) -> Self {
            RawAuth {
                peer_id: remote.peer_id().as_str().to_string(),
                public_key: remote.public_key_bytes(),
                key_type: remote.key_type().label().to_string(),
                protocols: Some(entity_ecf::Value::Array(vec![entity_ecf::text(
                    "entity-core/1.0",
                )])),
                timestamp: Some(entity_ecf::uinteger(hello_timestamp_now())),
                hash_formats: Some(entity_ecf::Value::Array(vec![entity_ecf::text(
                    "ecfv1-sha256",
                )])),
                key_types: Some(entity_ecf::Value::Array(vec![
                    entity_ecf::text("ed25519"),
                    entity_ecf::text(remote.key_type().label()),
                ])),
                format: FLOOR,
            }
        }

        /// Signed by `signer`'s key over the proof, with the proof naming
        /// `self.peer_id`.
        fn envelope(&self, signer: &IdentityKeypair) -> Envelope {
            let mut entries = vec![
                (
                    entity_ecf::text("key_type"),
                    entity_ecf::text(&self.key_type),
                ),
                (entity_ecf::text("peer_id"), entity_ecf::text(&self.peer_id)),
                (
                    entity_ecf::text("public_key"),
                    entity_ecf::Value::Bytes(self.public_key.clone()),
                ),
            ];
            for (k, v) in [
                ("protocols", &self.protocols),
                ("timestamp", &self.timestamp),
                ("hash_formats", &self.hash_formats),
                ("key_types", &self.key_types),
            ] {
                if let Some(v) = v {
                    entries.push((entity_ecf::text(k), v.clone()));
                }
            }
            let auth_entity = Entity::new_with_format(
                TYPE_AUTHENTICATE,
                entity_ecf::to_ecf(&entity_ecf::Value::Map(entries)),
                self.format,
            )
            .unwrap();

            let proof = crate::session_proof::SessionProofData {
                role: SessionRole::Initiator,
                peer_id: self.peer_id.clone(),
                binding: BINDING.to_vec(),
                channel: Some(crate::channel::CHANNEL_ECS.to_string()),
                declarations: Some(crate::session_proof::declarations_hash(&auth_entity).unwrap()),
            }
            .to_entity()
            .unwrap();
            let identity = signer.peer_entity().unwrap();
            let sig = entity_types::SignatureData {
                target: proof.content_hash,
                signer: identity.content_hash,
                signature: signer.sign(&proof.content_hash.to_bytes()),
            };
            let sig_entity = Entity::new_with_format(
                entity_entity::TYPE_SIGNATURE,
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("signature"),
                        entity_ecf::Value::Bytes(sig.signature.clone()),
                    ),
                    (
                        entity_ecf::text("signer"),
                        entity_ecf::Value::Bytes(sig.signer.to_bytes().to_vec()),
                    ),
                    (
                        entity_ecf::text("target"),
                        entity_ecf::Value::Bytes(sig.target.to_bytes().to_vec()),
                    ),
                ])),
                FLOOR,
            )
            .unwrap();

            let exec = build_connect_execute(
                "order-probe",
                "authenticate",
                &auth_entity,
                entity_hash::HASH_ALGORITHM_SHA256,
            )
            .unwrap();
            let mut env = Envelope::new(exec);
            env.include(auth_entity);
            env.include(identity);
            env.include(proof);
            env.include(sig_entity);
            env
        }
    }

    /// Drive one `authenticate` and return the wire `(status, code)` pair, or
    /// `Ok(())` when it is accepted.
    fn auth_pair(raw: &RawAuth, signer: &IdentityKeypair) -> Result<(), (u32, String)> {
        responder()
            .process_authenticate(&raw.envelope(signer))
            .map(|_| ())
            .map_err(|e| {
                (
                    e.wire_status_code(),
                    e.wire_error_code().unwrap_or("<no registry code>").into(),
                )
            })
    }

    /// §4.7 refusal order, steps 4 → 5 → 6 → 7 `[MUST]` (0.8.3.5; ordered
    /// 0.8.3.10; re-pointed at `authenticate` by 0.8.3.26).
    ///
    /// ⚠ **This tree answered step 7 FIRST once, and every row here was
    /// wrong.** §4.7's own words for why the order exists: two conformant
    /// responders must never answer `incompatible_hash_format` and
    /// `unsupported_key_type` to the same doubly-failing input, *"in a table
    /// clients key off"*.
    #[test]
    fn authenticate_refusals_follow_the_4_7_order() {
        let remote = kp(2);

        // 5 before 6: no shared protocol AND no shared hash format.
        let mut r = RawAuth::good(&remote);
        r.protocols = Some(entity_ecf::Value::Array(vec![entity_ecf::text(
            "entity-core/99.0",
        )]));
        r.hash_formats = Some(entity_ecf::Value::Array(vec![entity_ecf::text(
            "ecfv1-whirlpool",
        )]));
        assert_eq!(
            auth_pair(&r, &remote).unwrap_err(),
            (400, "incompatible_protocol".to_string()),
            "step 5 precedes step 6: every other declared field is DEFINED by the \
             protocol version, so it is evaluated only once a version is shared"
        );

        // 5 before 7: no shared protocol AND an accept-set that excludes us.
        let mut r = RawAuth::good(&remote);
        r.protocols = Some(entity_ecf::Value::Array(vec![entity_ecf::text(
            "entity-core/99.0",
        )]));
        r.key_types = Some(entity_ecf::Value::Array(vec![entity_ecf::text("ed448")]));
        assert_eq!(
            auth_pair(&r, &remote).unwrap_err(),
            (400, "incompatible_protocol".to_string()),
            "step 5 precedes step 7 (the accept-set half)"
        );

        // 6 before 7: no shared hash format AND an accept-set that excludes us.
        // Neither step depends on the other, which is exactly why the order is
        // pinned rather than left free (0.8.3.10).
        let mut r = RawAuth::good(&remote);
        r.hash_formats = Some(entity_ecf::Value::Array(vec![entity_ecf::text(
            "ecfv1-whirlpool",
        )]));
        r.key_types = Some(entity_ecf::Value::Array(vec![entity_ecf::text("ed448")]));
        assert_eq!(
            auth_pair(&r, &remote).unwrap_err(),
            (400, "incompatible_hash_format".to_string()),
            "step 6 precedes step 7, by the table's row order and nothing else"
        );

        // 4 before everything: a structurally broken declaration that ALSO
        // fails steps 5, 6 and 7.
        let mut r = RawAuth::good(&remote);
        r.timestamp = None;
        r.protocols = Some(entity_ecf::Value::Array(vec![entity_ecf::text(
            "entity-core/99.0",
        )]));
        r.hash_formats = Some(entity_ecf::Value::Array(vec![entity_ecf::text(
            "ecfv1-whirlpool",
        )]));
        r.key_types = Some(entity_ecf::Value::Array(vec![entity_ecf::text("ed448")]));
        assert_eq!(
            auth_pair(&r, &remote).unwrap_err(),
            (400, "invalid_request".to_string()),
            "structure is step 4 and outranks all three negotiation rows"
        );

        // The control: the same declaration, unbroken, is ACCEPTED. Without it
        // every row above is satisfied by a responder that refuses everything.
        assert!(
            auth_pair(&RawAuth::good(&remote), &remote).is_ok(),
            "control: a declaration acceptable in every dimension must be accepted"
        );
    }

    /// §4.7 step 4 `[MUST]` (§4.5a item 1b) — **`authenticate` is authored at
    /// the floor**, and a *supported* non-floor format is `400 invalid_request`.
    ///
    /// There is no active `content_hash_format` until this very exchange selects
    /// one, so the value every party must read first cannot itself depend on the
    /// negotiation — the same reasoning that pins the `system/peer` identity
    /// entity to the floor (§4.5a item 1a). An UNSUPPORTED format is a different
    /// input: the pre-admission row at step 1.
    #[test]
    fn an_authenticate_authored_above_the_floor_is_invalid_request() {
        let remote = kp(3);
        let mut r = RawAuth::good(&remote);
        r.format = entity_hash::HASH_ALGORITHM_SHA384;
        r.hash_formats = Some(entity_ecf::Value::Array(vec![
            entity_ecf::text("ecfv1-sha384"),
            entity_ecf::text("ecfv1-sha256"),
        ]));
        // SHA-384 is a format this responder supports — nothing about the
        // FORMAT is unsupported here. It is still refused, because
        // `authenticate` is pinned to the floor regardless.
        assert_eq!(
            auth_pair(&r, &remote).unwrap_err(),
            (400, "invalid_request".to_string()),
            "§4.5a item 1b: an `authenticate` in a SUPPORTED non-floor format is step \
             4 — the remedy is 're-author at the floor', not 'advertise another format'"
        );

        // Control: a floor-authored declaration advertising SHA-384 first is
        // accepted, and the connection negotiates UP. The pin is on the FRAME,
        // never on the connection.
        let mut conn = responder();
        conn.set_local_advertisement(entity_hash::HASH_ALGORITHM_SHA384, KeyType::Ed25519.label());
        r.format = FLOOR;
        conn.process_authenticate(&r.envelope(&remote))
            .expect("control: the floor-authored declaration is accepted");
        assert_eq!(
            conn.active_hash_format,
            entity_hash::HASH_ALGORITHM_SHA384,
            "and the connection still negotiates UP to SHA-384 — pinning the frame does \
             not pin the connection"
        );
    }

    /// §4.7 step 7 `[MUST]` (0.8.3.16, `X-6`) — a `peer_id` whose declared FORM
    /// §1.5 does not admit is **`400 unsupported_key_type`**, and
    /// `invalid_request` only if it does not decode.
    ///
    /// ⭐ **The rows are unchanged and the surface moved.** §1.5 binds *"wherever
    /// a peer-id is presented: in a `peer_id` field (§4.6, §4.7 step 7)"*, and
    /// `authenticate.peer_id` is now the only `peer_id` field the responder
    /// reads — so the whole of `X-6`'s sweep lands here. ⚠ Before `.26` this
    /// site was *"sound only by ORDERING"*: `process_hello` refused the form
    /// first and §4.6 step 3's second half required the two to agree, so nothing
    /// non-canonical reached the authenticate path in practice. **That ordering
    /// is gone, and the check is now the only thing standing** — which is
    /// exactly the hazard the old comment named: *a guarantee that holds by
    /// coincidence of ordering reads exactly like one that holds by
    /// construction.*
    #[test]
    fn an_authenticate_peer_id_form_this_peer_does_not_implement_is_unsupported_key_type() {
        let remote = kp(4);
        let digest = remote.peer_id().decode().unwrap().digest;

        // An Ed25519 peer-id re-spelled with hash_type 0x02 — unallocated. The
        // key type (0x01) is supported, which is the point: a diagnostic naming
        // the key type would send the operator after the wrong field.
        let mut r = RawAuth::good(&remote);
        r.peer_id =
            entity_crypto::synthesize_peer_id_for_fixture(KeyType::Ed25519.byte(), 0x02, &digest)
                .as_str()
                .to_string();
        assert_eq!(
            auth_pair(&r, &remote).unwrap_err(),
            (400, "unsupported_key_type".to_string()),
            "0.8.3.16: an unallocated `hash_type` in a `peer_id` is a KEY-TYPE fact at \
             step 7, not structure at step 4"
        );

        // An ALLOCATED hash_type the declared key type does not accept: Ed448
        // in identity form (§1.5 pins Ed448 to SHA-256-form).
        let mut r = RawAuth::good(&remote);
        r.peer_id =
            entity_crypto::synthesize_peer_id_for_fixture(KeyType::Ed448.byte(), 0x00, &digest)
                .as_str()
                .to_string();
        assert_eq!(
            auth_pair(&r, &remote).unwrap_err(),
            (400, "unsupported_key_type".to_string()),
            "an allocated `hash_type` the `key_type` does not accept is the same fact \
             and the same code"
        );

        // The discriminator: a value that does not decode AS a peer-id is
        // structure. Without this row the test is satisfied by a peer that
        // answers `unsupported_key_type` to every malformed peer-id, which
        // inverts 0.8.3.16's own exception.
        let mut r = RawAuth::good(&remote);
        r.peer_id = "0O0O-not-base58-at-all".to_string();
        assert_eq!(
            auth_pair(&r, &remote).unwrap_err(),
            (400, "invalid_request".to_string()),
            "0.8.3.16: `invalid_request` ONLY if it does not decode"
        );

        // `C-16` / `X-6` on the exact wire value go measured: `Base58(01 00 ‖
        // 33 B)` — an Ed25519 identity-form prefix with a **33-byte** digest
        // where the declared form fixes 32.
        //
        // ⚠ **Three seats, three answers, and no vector until `C-16`.** go
        // completed the handshake on this input (`766d51c`), py completes it
        // too, and we refused it at step 4. The value is one byte away from
        // valid and every same-side round-trip in the cohort passed, because no
        // seat constructs one.
        let mut r = RawAuth::good(&remote);
        r.peer_id = entity_crypto::synthesize_peer_id_for_fixture(
            KeyType::Ed25519.byte(),
            0x00,
            &[9u8; 33],
        )
        .as_str()
        .to_string();
        assert_eq!(
            auth_pair(&r, &remote).unwrap_err(),
            (400, "unsupported_key_type".to_string()),
            "§4.7 step 7: a 33-byte Ed25519 digest DECODES (§7.4 checks Base58, the \
             varints and non-emptiness, not the form), so it is a peer-id-shaped value \
             in a form §1.5 does not admit — never `invalid_request`"
        );
    }

    /// §4.7 step 4 — **`authenticate.timestamp` is a required unsigned
    /// integer**, and its VALUE is never a reason to refuse.
    ///
    /// ⭐ **This is `0.8.3.22`'s rule arriving at its new home.** `.26` moved
    /// `timestamp` onto `authenticate` as a required member, so the four rows
    /// `hello` earned transfer verbatim — and the reason to re-take them rather
    /// than trust the port is the one `0.8.3.22` itself taught: *the enumeration
    /// in the handler was a membership snapshot instead of §3.8.*
    ///
    /// ⛔ **Row 3 is the one a skew check silently fails.** §4.6 Hardening: *"a
    /// peer MUST NOT refuse a declaration for its value, including for clock
    /// skew, and it is not an anti-replay input."* The anti-replay mechanism is
    /// the session (§4.0, §4.2a) — and under `.26` it is no longer the nonce
    /// either, so a freshness window here has even less to recommend it.
    #[test]
    fn authenticate_timestamp_is_a_required_unsigned_integer() {
        let remote = kp(2);

        // Row 1 — absent.
        let mut r = RawAuth::good(&remote);
        r.timestamp = None;
        assert_eq!(
            auth_pair(&r, &remote).unwrap_err(),
            (400, "invalid_request".to_string()),
            "§3.8 declares `timestamp` without `optional: true`, so absent is §4.7 step 4"
        );

        // Row 2 — present and not an unsigned integer.
        let mut r = RawAuth::good(&remote);
        r.timestamp = Some(entity_ecf::text("1700000000000"));
        assert_eq!(
            auth_pair(&r, &remote).unwrap_err(),
            (400, "invalid_request".to_string()),
            "step 4 covers `any declared field not of its declared type`, not only absence"
        );

        // Row 2b — a NEGATIVE integer is also not an unsigned one. Separate
        // from row 2 because it decodes as an integer and only fails at the
        // signedness, which an `as_integer()`-only check would admit.
        let mut r = RawAuth::good(&remote);
        r.timestamp = Some(entity_ecf::integer(-1));
        assert_eq!(
            auth_pair(&r, &remote).unwrap_err(),
            (400, "invalid_request".to_string()),
            "`unsigned` is part of the declared type"
        );

        // Row 3 — a year-stale timestamp is ACCEPTED.
        let mut r = RawAuth::good(&remote);
        r.timestamp = Some(entity_ecf::uinteger(
            hello_timestamp_now().saturating_sub(365 * 24 * 60 * 60 * 1000),
        ));
        assert!(
            auth_pair(&r, &remote).is_ok(),
            "a stale timestamp is informational and MUST be accepted (§4.6 Hardening)"
        );

        // Row 4 — zero, the other value a presence check can confuse with
        // absence. go's own note: a bare `uint64` struct field collapses the
        // two, which is why presence is read from the params map.
        let mut r = RawAuth::good(&remote);
        r.timestamp = Some(entity_ecf::uinteger(0));
        assert!(
            auth_pair(&r, &remote).is_ok(),
            "0 is a present unsigned integer, not an absent member"
        );
    }

    // --- The initiator's side: §4.7's ordered list on the first frame ---

    /// A responder's first frame, with every axis independently breakable.
    struct FirstFrame<'a> {
        /// The peer whose `system/peer` and key go in the frame.
        peer: &'a IdentityKeypair,
        /// Who signs the proof. `None` means `peer`.
        sign_with: Option<&'a IdentityKeypair>,
        role: SessionRole,
        binding: Vec<u8>,
        /// What the PROOF claims. `None` means `peer`'s own id.
        proof_peer_id: Option<String>,
        /// What the HELLO claims. `None` means `peer`'s own id.
        hello_peer_id: Option<String>,
        protocols: Vec<String>,
        hash_formats: Vec<String>,
        /// **K-1's axis on the INITIATOR's leg.** `Some("ecs")` is correct;
        /// `None` is a responder built to the landed text, which a secure
        /// binding accepts until the fold; `Some("plain")` is a proof naming
        /// another binding, refused from the first build.
        proof_channel: Option<String>,
        /// **K-2's axis on the initiator's leg** — see [`Declarations`].
        proof_declarations: Declarations,
        omit_proof: bool,
        omit_peer_entity: bool,
        root_is_hello: bool,
    }

    impl<'a> FirstFrame<'a> {
        fn good(peer: &'a IdentityKeypair) -> Self {
            FirstFrame {
                peer,
                sign_with: None,
                role: SessionRole::Responder,
                binding: BINDING.to_vec(),
                proof_peer_id: None,
                hello_peer_id: None,
                protocols: vec!["entity-core/1.0".to_string()],
                hash_formats: vec!["ecfv1-sha256".to_string()],
                proof_channel: Some(crate::channel::CHANNEL_ECS.to_string()),
                proof_declarations: Declarations::Covering,
                omit_proof: false,
                omit_peer_entity: false,
                root_is_hello: true,
            }
        }

        fn envelope(&self) -> Envelope {
            let own = self.peer.peer_id().as_str().to_string();
            let hello = HelloData {
                skew_ms: None,
                peer_id: self.hello_peer_id.clone().unwrap_or_else(|| own.clone()),
                protocols: self.protocols.clone(),
                hash_formats: self.hash_formats.clone(),
                key_types: vec!["ed25519".to_string()],
                timestamp: hello_timestamp_now(),
            };
            let hello_entity = hello.to_entity().unwrap();
            let root = if self.root_is_hello {
                hello_entity.clone()
            } else {
                // The pre-`.26` shape: an EXECUTE_RESPONSE carrying the hello.
                crate::build_execute_response("x", 200, hello_entity.clone())
                    .unwrap()
                    .root
            };
            let signer = self.sign_with.unwrap_or(self.peer);
            let peer_entity = self.peer.peer_entity().unwrap();
            let proof = crate::session_proof::SessionProofData {
                role: self.role,
                peer_id: self.proof_peer_id.clone().unwrap_or(own),
                binding: self.binding.clone(),
                channel: self.proof_channel.clone(),
                // K-2: the responder's declaration is its `hello`, whatever
                // root the frame uses — the pre-`.26` shape wrapped the same
                // hello in an EXECUTE_RESPONSE, and the proof covers the hello
                // either way.
                declarations: self.proof_declarations.value(&hello_entity),
            }
            .to_entity()
            .unwrap();
            let sig_entity = Entity::new_with_format(
                entity_entity::TYPE_SIGNATURE,
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("signature"),
                        entity_ecf::Value::Bytes(signer.sign(&proof.content_hash.to_bytes())),
                    ),
                    (
                        entity_ecf::text("signer"),
                        entity_ecf::Value::Bytes(
                            signer
                                .peer_entity()
                                .unwrap()
                                .content_hash
                                .to_bytes()
                                .to_vec(),
                        ),
                    ),
                    (
                        entity_ecf::text("target"),
                        entity_ecf::Value::Bytes(proof.content_hash.to_bytes().to_vec()),
                    ),
                ])),
                FLOOR,
            )
            .unwrap();

            let mut env = Envelope::new(root);
            if !self.omit_peer_entity {
                env.include(peer_entity);
            }
            if !self.omit_proof {
                env.include(proof);
            }
            env.include(sig_entity);
            env
        }
    }

    fn initiator() -> Connection {
        let mut conn = Connection::for_session(kp(1).peer_id(), BINDING, false);
        conn.set_local_advertisement(FLOOR, KeyType::Ed25519.label());
        conn
    }

    /// ⭐ **§4.7's initiator list, every axis driven alone `[MUST]`
    /// (0.8.3.26).** *"The initiator authenticates the responder before it
    /// identifies itself."*
    ///
    /// ⛔ **No conformance vector reaches any of this, at any seat, and that is
    /// a fact about the harness rather than the rule**: every probe in the
    /// cohort dials, so no initiator is ever under test. `C-8` needs a
    /// responder-side harness and nobody has one. So this test drives the
    /// predicate directly, which is the honest thing a same-side suite can do
    /// — and it is the only gate the rule has.
    ///
    /// ⚠ **The control is load-bearing.** Every row is an `is_err`, so a
    /// `verify_responder_first_frame` that refused everything would pass all of
    /// them; the first assertion is the one that stops that.
    #[test]
    fn the_initiator_checks_every_axis_of_the_responders_first_frame() {
        let them = kp(20);
        let imposter = kp(21);
        let their_pid = them.peer_id().as_str().to_string();

        // The control, first: a correct frame is accepted, and it binds the
        // identity the initiator will carry for the rest of the session.
        let hello = initiator()
            .verify_responder_first_frame(&FirstFrame::good(&them).envelope(), None)
            .expect("control: a correct first frame MUST be accepted");
        assert_eq!(hello.peer_id, their_pid);

        let mut conn = initiator();
        conn.verify_responder_first_frame(&FirstFrame::good(&them).envelope(), None)
            .unwrap();
        assert_eq!(
            conn.remote_identity_hash,
            Some(them.peer_entity().unwrap().content_hash),
            "the identity hash is read off the verified signature, not re-derived"
        );
        assert_eq!(conn.state, ConnectionState::AwaitingAuthenticate);

        // And the dialed-peer check: §4.7's *"the proof's `peer_id` is the peer
        // it dialed"*.
        assert!(
            initiator()
                .verify_responder_first_frame(&FirstFrame::good(&them).envelope(), Some(&their_pid))
                .is_ok(),
            "dialing the peer that answers is accepted"
        );
        assert!(
            initiator()
                .verify_responder_first_frame(
                    &FirstFrame::good(&them).envelope(),
                    Some(imposter.peer_id().as_str())
                )
                .is_err(),
            "§4.7: *a dial names a peer* — a responder that proves a key the caller did \
             not choose is refused, and a discovery dial is the deliberate `None` case"
        );

        // Each hostile axis, alone.
        type Build<'a> = Box<dyn Fn() -> FirstFrame<'a> + 'a>;
        let cases: Vec<(&str, Build)> = vec![
            (
                "the root is not a hello (the pre-`.26` EXECUTE_RESPONSE shape)",
                Box::new(|| {
                    let mut f = FirstFrame::good(&them);
                    f.root_is_hello = false;
                    f
                }),
            ),
            (
                "no session-proof",
                Box::new(|| {
                    let mut f = FirstFrame::good(&them);
                    f.omit_proof = true;
                    f
                }),
            ),
            (
                "no system/peer",
                Box::new(|| {
                    let mut f = FirstFrame::good(&them);
                    f.omit_peer_entity = true;
                    f
                }),
            ),
            (
                "K-1: the proof names `plain` and this session runs over `ecs`",
                Box::new(|| {
                    let mut f = FirstFrame::good(&them);
                    f.proof_channel = Some(crate::channel::CHANNEL_PLAIN.to_string());
                    f
                }),
            ),
            (
                "K-2: the proof covers a declaration other than the hello it arrived with",
                Box::new(|| {
                    let mut f = FirstFrame::good(&them);
                    f.proof_declarations =
                        Declarations::Naming(Hash::compute(TYPE_HELLO, b"another hello"));
                    f
                }),
            ),
            (
                "a REFLECTED proof — role `initiator` on the responder's leg",
                Box::new(|| {
                    let mut f = FirstFrame::good(&them);
                    f.role = SessionRole::Initiator;
                    f
                }),
            ),
            (
                "a proof over ANOTHER session's h",
                Box::new(|| {
                    let mut f = FirstFrame::good(&them);
                    f.binding = vec![0xa5u8; 32];
                    f
                }),
            ),
            (
                "the proof names a peer the included system/peer does not derive",
                Box::new(|| {
                    let mut f = FirstFrame::good(&them);
                    f.proof_peer_id = Some(imposter.peer_id().as_str().to_string());
                    f
                }),
            ),
            (
                "the signature is by a key that is not the included system/peer's",
                Box::new(|| {
                    let mut f = FirstFrame::good(&them);
                    f.sign_with = Some(&imposter);
                    f
                }),
            ),
            (
                "the hello's peer_id disagrees with the proof's",
                Box::new(|| {
                    let mut f = FirstFrame::good(&them);
                    f.hello_peer_id = Some(imposter.peer_id().as_str().to_string());
                    f
                }),
            ),
            (
                "no shared protocol version",
                Box::new(|| {
                    let mut f = FirstFrame::good(&them);
                    f.protocols = vec!["entity-core/99.0".to_string()];
                    f
                }),
            ),
            (
                "no shared hash format",
                Box::new(|| {
                    let mut f = FirstFrame::good(&them);
                    f.hash_formats = vec!["ecfv1-whirlpool".to_string()];
                    f
                }),
            ),
        ];
        for (label, build) in &cases {
            assert!(
                initiator()
                    .verify_responder_first_frame(&build().envelope(), None)
                    .is_err(),
                "{label}: §4.7 — *any failure ends the session with no frame*, and the \
                 initiator MUST NOT identify itself to a responder it has not \
                 authenticated"
            );
        }
        assert_eq!(
            cases.len(),
            12,
            "every axis §4.7 enumerates has a row — 10 until 2026-10-15, then K-1 and \
             K-2 (the channel proposal's two new proof members), which §4.7's check of \
             the responder's proof now carries as well"
        );
    }

    /// ⭐ **`C-8` / `X-4` — the initiator checks the responder `hello`'s
    /// `peer_id` FORM, and the predicate reads §1.5's TABLES rather than local
    /// support.**
    ///
    /// ⛔ **This is `AGENTS.md`'s §1.5 two-questions rule.** Refusing an
    /// *allocated* declared-form id here — which is what the obvious
    /// implementation, `classify_form`, would do — would make us unable to
    /// complete a handshake with a conformant ML-DSA-65 peer, while go and py
    /// completed it.
    #[test]
    fn a_non_canonical_response_hello_peer_id_fails_the_handshake() {
        let ok = kp(11).peer_id().as_str().to_string();
        assert!(
            check_response_hello_peer_id(&ok).is_ok(),
            "a canonical Ed25519 identity-form peer-id is accepted"
        );

        let mldsa = entity_crypto::synthesize_peer_id_for_fixture(0x03, 0x01, &[0x5au8; 32])
            .as_str()
            .to_string();
        assert!(
            check_response_hello_peer_id(&mldsa).is_ok(),
            "the initiator's check is §1.5's FORM question, not a local-support one"
        );

        for (label, bad) in [
            (
                "the SHA-256 spelling of an Ed25519 key — not a peer-id since 0.8.3.21",
                entity_crypto::legacy_sha256_peer_id_fixture(&[0x11u8; 32])
                    .as_str()
                    .to_string(),
            ),
            (
                "a wrong-length digest under a declared form (X-6's value)",
                entity_crypto::synthesize_peer_id_for_fixture(0x01, 0x00, &[0x22u8; 33])
                    .as_str()
                    .to_string(),
            ),
            (
                "a Reserved key_type",
                entity_crypto::synthesize_peer_id_for_fixture(0x04, 0x00, &[0x33u8; 32])
                    .as_str()
                    .to_string(),
            ),
            ("not a peer-id at all", "hello-i-am-a-peer".to_string()),
            ("empty", String::new()),
        ] {
            assert!(
                check_response_hello_peer_id(&bad).is_err(),
                "{label}: the initiator MUST treat the handshake as failed"
            );
        }
    }

    /// The sender half: what we put on the wire carries every §3.8 member, and
    /// carries **no retired one**.
    ///
    /// Driven over the ENCODED entity rather than over the struct, because
    /// `0.8.3.22`'s defect was in `to_entity`'s `if let Some(ts)` — the struct
    /// held the right intent at every site and the key never reached the map.
    #[test]
    fn an_emitted_hello_carries_3_8s_members_and_no_nonce() {
        let conn = {
            let mut c = Connection::for_session(kp(2).peer_id(), BINDING, true);
            c.set_local_advertisement(FLOOR, KeyType::Ed25519.label());
            c
        };
        let entity = conn.own_hello().to_entity().unwrap();
        let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
        let map = value.as_map().unwrap().clone();
        let key = |k: &str| map.iter().find(|(mk, _)| mk.as_text() == Some(k));

        // ⛔ The retired member, and this is the assertion `R-NONCE-1` was
        // opened for: the declarations retired `nonce` and the ENCODER kept
        // emitting it, which no same-side round-trip could see because our own
        // decoder ignored it.
        assert!(
            key("nonce").is_none(),
            "§3.8 declares no `nonce` and §4.7 retires the mechanism (0.8.3.26) — an \
             undeclared extra member is MUST-ignore on the wire ([ADR-0002]), which is \
             exactly why emitting one is invisible until a counterparty compares the \
             served type"
        );
        for retired in ["compression", "encryption"] {
            assert!(key(retired).is_none(), "`{retired}` is not a §3.8 member");
        }

        for required in ["peer_id", "protocols", "timestamp"] {
            assert!(
                key(required).is_some(),
                "§3.8 declares `{required}` without `optional: true`"
            );
        }
        let n = key("timestamp")
            .unwrap()
            .1
            .as_integer()
            .and_then(|i| u64::try_from(i).ok())
            .expect("an unsigned integer, so a go/py peer admits it");
        assert!(
            n > 1_600_000_000_000,
            "a plausible ms-epoch value, not a placeholder: got {n}"
        );

        // Round-trips through our own strict parser.
        assert_eq!(HelloData::from_entity(&entity).unwrap().timestamp, n);

        // And the whole first frame is at the floor (§4.5a item 1a).
        let frame = build_responder_first_frame(
            &kp(2),
            &BINDING,
            &conn.own_hello(),
            crate::channel::CHANNEL_ECS,
        )
        .expect("build");
        assert_eq!(
            frame.root.entity_type, TYPE_HELLO,
            "§4.1: the root IS the hello"
        );
        assert_eq!(
            frame.root.content_hash.format_code(),
            FLOOR,
            "§4.5a item 1a: the first frame is authored at the floor"
        );
        for e in frame.included.values() {
            assert_eq!(
                e.content_hash.format_code(),
                FLOOR,
                "every included entity too — {}",
                e.entity_type
            );
        }
    }
}

/// ⛔ **§4.7 STEP 4 ON A CONNECT EXECUTE: IT CARRIES NONE OF `author`,
/// `capability`, `audience`, `expires_at`, AND NO `once: true` `[MUST]`**
/// (`0.8.3.29`; D-6, D-7, D-13; §4.2a is the sender's half).
///
/// > *"Each binds a request to an author, and a connect operation has no author
/// > and no signature, so on one they are claims nobody signed; honouring one
/// > and ignoring it answer one input two ways."*
///
/// ⛔ **IT RUNS AFTER STEP 2's `501` AND STEP 3's `409`, AND THAT ORDERING IS
/// THE RULE'S OWN SENTENCE:** *"Because this step follows steps 2 and 3, an
/// unimplemented operation is still `501` and a second `authenticate` still
/// `409`, whatever these members hold."* So this is called **below** the
/// unimplemented-operation refusal and below the state arms, never above them.
///
/// ⚠ **`once` is not in the list** (`0.8.3.40`): it left the core, so on a
/// connect EXECUTE as anywhere it is an unknown member, ignored (§2.10) — a
/// connect carrying `once: true` is answered as one without it.
///
/// ⚠ **`audience` is in the list, which is the part that does not follow from
/// the others.** §4.2a requires `audience` *with `author`*, so a reader could
/// conclude an `audience` alone is harmless. It is not: it is a claim about the
/// receiver on a frame nobody signed, and go served one as the session's own
/// until D-6 was built.
pub fn connect_execute_member_refusal(
    fields: &crate::ExecuteFields,
) -> Option<crate::carried::StepRefusal> {
    let offending = if fields.author.is_some() {
        "author"
    } else if fields.capability.is_some() {
        "capability"
    } else if fields.audience.is_some() {
        "audience"
    } else if fields.expires_at.is_some() {
        "expires_at"
    } else {
        return None;
    };
    Some((
        400,
        "invalid_request",
        format!(
            "a connect EXECUTE carries none of `author`, `capability`, `audience` and \
             `expires_at`, and this one carries `{offending}` — it is \
             the session's own operation, with no author and no signature, so each of \
             those is a claim nobody signed (§4.2a, §4.7 step 4; 0.8.3.29)"
        ),
    ))
}

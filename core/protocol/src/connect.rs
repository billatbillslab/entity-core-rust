//! Connection handshake logic (§4).
//!
//! Per spec §4.1, handshake messages are EXECUTE/EXECUTE_RESPONSE:
//! - Hello: EXECUTE targeting system/protocol/connect, operation "hello"
//! - Authenticate: EXECUTE targeting system/protocol/connect, operation "authenticate"
//!
//! The hello/authenticate data is the params entity inside the EXECUTE.

use entity_crypto::{verify_for_key_type, IdentityKeypair, KeyType, PeerId};
use entity_entity::{Entity, Envelope, TYPE_SIGNATURE};
use entity_hash::Hash;
use entity_types::{SignatureData, TYPE_AUTHENTICATE, TYPE_EXECUTE, TYPE_HELLO};

use crate::ProtocolError;

/// Connection path — sole pre-authorized path (§4.2).
pub const CONNECT_PATH: &str = "system/protocol/connect";

/// Nonce size in bytes for handshake challenge (§4.3).
const NONCE_SIZE: usize = 32;

/// Connection state machine (§4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// Waiting for hello.
    AwaitingHello,
    /// Hello received, waiting for authenticate.
    AwaitingAuthenticate,
    /// Fully connected.
    Established,
}

/// Parsed hello entity data.
#[derive(Debug, Clone)]
pub struct HelloData {
    pub peer_id: String,
    pub nonce: Vec<u8>,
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
        let mut nonce = None;
        let mut protocols = Vec::new();
        let mut hash_formats: Option<Vec<String>> = None;
        let mut key_types: Option<Vec<String>> = None;
        let mut timestamp = None;
        let mut skew_ms: Option<u64> = None;

        let str_array = |v: &ciborium::Value| -> Vec<String> {
            v.as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_text().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default()
        };

        for (k, v) in map {
            match k.as_text() {
                Some("peer_id") => peer_id = v.as_text().map(|s| s.to_string()),
                Some("nonce") => nonce = v.as_bytes().map(|b| b.to_vec()),
                Some("protocols") => protocols = str_array(v),
                Some("hash_formats") => hash_formats = Some(str_array(v)),
                Some("key_types") => key_types = Some(str_array(v)),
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
            nonce: nonce.ok_or(ProtocolError::InvalidRequest(
                "hello.nonce is required and MUST be a byte string (§4.7 step 4)",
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
        let mut entries = vec![
            (
                entity_ecf::text("nonce"),
                entity_ecf::Value::Bytes(self.nonce.clone()),
            ),
            (entity_ecf::text("peer_id"), entity_ecf::text(&self.peer_id)),
        ];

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

/// Parsed authenticate entity data.
#[derive(Debug, Clone)]
pub struct AuthenticateData {
    pub peer_id: String,
    pub public_key: Vec<u8>,
    pub nonce: Vec<u8>,
    pub key_type: String,
}

impl AuthenticateData {
    /// Parse authenticate data from an entity.
    pub fn from_entity(entity: &Entity) -> Result<Self, ProtocolError> {
        if entity.entity_type != TYPE_AUTHENTICATE {
            return Err(ProtocolError::Invalid(format!(
                "expected {}, got {}",
                TYPE_AUTHENTICATE, entity.entity_type
            )));
        }

        let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice())
            .map_err(|e| ProtocolError::Invalid(e.to_string()))?;
        let map = value
            .as_map()
            .ok_or_else(|| ProtocolError::Invalid("authenticate data must be a map".into()))?;

        let mut peer_id = None;
        let mut public_key = None;
        let mut nonce = None;
        let mut key_type = None;

        for (k, v) in map {
            match k.as_text() {
                Some("peer_id") => peer_id = v.as_text().map(|s| s.to_string()),
                Some("public_key") => public_key = v.as_bytes().map(|b| b.to_vec()),
                Some("nonce") => nonce = v.as_bytes().map(|b| b.to_vec()),
                Some("key_type") => key_type = v.as_text().map(|s| s.to_string()),
                _ => {}
            }
        }

        // §4.7 step 4 — structure, `400 invalid_request`. See the identical
        // block in `HelloData::from_entity` for why these are not
        // `MissingField`. **The `nonce` member is the load-bearing one
        // (0.8.3.14):** an absent `nonce` field matches both step 4 and the
        // `invalid_nonce` row, and the revision rules it structure — *"An absent
        // `nonce` field is structure, step 4"* — so it is `400 invalid_request`
        // and NOT `401 invalid_nonce`. A nonce that is PRESENT and wrong is the
        // §4.6 step-1 comparison, which keeps `401 invalid_nonce`.
        Ok(AuthenticateData {
            peer_id: peer_id.ok_or(ProtocolError::InvalidRequest(
                "authenticate.peer_id is required (§4.7 step 4)",
            ))?,
            public_key: public_key.ok_or(ProtocolError::InvalidRequest(
                "authenticate.public_key is required (§4.7 step 4)",
            ))?,
            nonce: nonce.ok_or(ProtocolError::InvalidRequest(
                "authenticate.nonce is required and MUST be a byte string — absent is \
                 structure, step 4, not the invalid_nonce row (§4.7; 0.8.3.14)",
            ))?,
            key_type: key_type.unwrap_or_else(|| "ed25519".to_string()),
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
pub const CONNECT_OPERATIONS: &[&str] = &["authenticate", "hello", "ping"];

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
    /// The challenge this peer ISSUED in its hello response — the value an
    /// inbound `authenticate` must echo (§4.6 step 1).
    ///
    /// ⚠ **Empty means consumed, and that is the whole single-use mechanism
    /// `[MUST]` (§4.6 Hardening; 0.8.3.14).** *"Every admitted `authenticate` on
    /// a connection holding a live nonce consumes it, whether it is accepted or
    /// refused at any later step"* — one proof attempt per issued challenge — and
    /// *"a connection whose nonce is consumed without establishing is dead to the
    /// handshake."* `process_authenticate` therefore clears this field on
    /// admission, before any step that can refuse, so the refusal paths cannot
    /// forget to. A live nonce is `!local_nonce.is_empty()`; use
    /// [`Connection::has_live_nonce`] rather than re-spelling that test.
    ///
    /// **A nonce does not expire by time.** A responder that bounds a half-open
    /// connection's lifetime does so by closing the connection (§4.10), never by
    /// invalidating the nonce on a connection it keeps open — so nothing but
    /// consumption clears this.
    pub local_nonce: Vec<u8>,
    pub remote_nonce: Option<Vec<u8>>,
    /// The remote's **authored** identity `content_hash` — the `signer`
    /// field of the verified authenticate signature (§4.6). This is the
    /// canonical grantee reference per V7 §1.8: the responder MUST use this
    /// authored hash and MUST NOT re-derive the remote identity under its
    /// own format. Set in `process_authenticate`.
    pub remote_identity_hash: Option<Hash>,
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
    pub fn new(local_peer_id: PeerId) -> Self {
        let mut nonce = vec![0u8; NONCE_SIZE];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
        Self {
            state: ConnectionState::AwaitingHello,
            local_peer_id,
            remote_peer_id: None,
            remote_public_key: None,
            local_nonce: nonce,
            remote_nonce: None,
            remote_identity_hash: None,
            local_hash_formats: default_advertised_hash_formats(entity_hash::HASH_ALGORITHM_SHA256),
            local_key_types: default_advertised_key_types(),
            local_protocols: default_advertised_protocols(),
            local_key_type: KeyType::Ed25519.label().to_string(),
            active_hash_format: entity_hash::HASH_ALGORITHM_SHA256,
        }
    }

    /// Configure this connection's advertised negotiation surface from the
    /// peer's home authoring format and own identity `key_type` (§4.5).
    /// Sets `active_hash_format` to `home_format` as the pre-negotiation
    /// default — overwritten once hello negotiation resolves the active
    /// value. Call immediately after [`Connection::new`].
    pub fn set_local_advertisement(&mut self, home_format: u8, own_key_type: &str) {
        self.local_hash_formats = default_advertised_hash_formats(home_format);
        self.local_key_types = default_advertised_key_types();
        self.local_key_type = own_key_type.to_string();
        self.active_hash_format = home_format;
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

    /// Does this connection hold a **live issued nonce** (§4.6 step 1's
    /// no-live-nonce arm; 0.8.3.14)?
    ///
    /// False in exactly two situations, and §4.7 gives both the same answer —
    /// `401 invalid_nonce`, refused by the connection's **state**, ahead of §4.6
    /// step 0: none has been issued yet (pre-hello), or the issued one has been
    /// consumed by an earlier `authenticate` that did not establish.
    pub fn has_live_nonce(&self) -> bool {
        !self.local_nonce.is_empty()
    }

    /// Check if a URI targets the connection path (pre-authorized).
    pub fn is_connect_path(uri: &str) -> bool {
        let path = entity_entity::EntityUri::normalize_path(uri);
        path == CONNECT_PATH || path.starts_with(&format!("{}/", CONNECT_PATH))
    }

    /// Process a hello EXECUTE from the remote peer (§4.1).
    ///
    /// The envelope root must be an EXECUTE entity targeting system/protocol/connect
    /// with operation "hello". The hello data is in the params entity.
    ///
    /// Returns (our_hello_response, request_id).
    pub fn process_hello(
        &mut self,
        envelope: &Envelope,
    ) -> Result<(HelloData, String), ProtocolError> {
        if self.state != ConnectionState::AwaitingHello {
            return Err(ProtocolError::ConnectionError(
                "unexpected hello: not in AwaitingHello state".into(),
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
        if exec.operation != "hello" {
            return Err(ProtocolError::Invalid(format!(
                "expected operation hello, got {}",
                exec.operation
            )));
        }

        // Parse hello data from the params entity
        let hello = HelloData::from_entity(&exec.params)?;

        // ------------------------------------------------------------------
        // §4.7 refusal order, steps 4 → 5 → 6 → 7 `[MUST]` (0.8.3.5, ordered
        // 0.8.3.10, completed 0.8.3.14). The sequence below IS the order, and
        // the only reason it reads like a list of unrelated gates is that each
        // step is the first point at which the responder can know its fact:
        //
        //   4. structure      — a required field absent or not of its type; a
        //                       `peer_id` that does not decode AS a peer-id; a
        //                       `hello` authored under a supported non-floor
        //                       format                   → 400 invalid_request
        //   5. `protocols`    — non-empty, no intersection
        //                                            → 400 incompatible_protocol
        //   6. `hash_formats` — empty intersection → 400 incompatible_hash_format
        //   7. key types      — the key type the `peer_id` encodes, its
        //                       `hash_type` FORM (0.8.3.16), and the `key_types`
        //                       accept-set        → 400 unsupported_key_type
        //
        // ⚠ **The key-type gate used to run FIRST, here, and that was the
        // defect 0.8.3.10 names.** Steps 6 and 7 are ordered although neither
        // depends on the other, precisely so that two conformant responders
        // cannot answer `incompatible_hash_format` and `unsupported_key_type` to
        // the same doubly-failing hello — a cross-peer divergence in a table
        // clients key error handling off. Reordering this block is a wire-
        // observable change; it is pinned by
        // `hello_refusals_follow_the_4_7_order` below.
        // ------------------------------------------------------------------

        // Step 4 — structure. The hello entity's own authoring format: there is
        // no active `content_hash_format` yet, so **both legs of `hello` are
        // authored at the floor** `[MUST]` (§4.5a item 1a's reasoning, pinned
        // for `hello` by 0.8.3.14 and §4.7's `unsupported_content_hash_format`
        // paragraph). A format we do not support at all is the *pre-admission*
        // row at step 1 and never reaches here (ingest refuses it); a SUPPORTED
        // non-floor format is this step.
        let hello_format = exec.params.content_hash.format_code();
        if hello_format != entity_hash::HASH_ALGORITHM_SHA256 {
            return Err(ProtocolError::InvalidRequest(
                "hello MUST be authored under the floor content_hash_format \
                 ECFv1-SHA-256 (0x00) — there is no negotiated active format yet \
                 (§4.5a, §4.7 step 4; 0.8.3.14)",
            ));
        }

        // Step 4 — structure, continued: does `peer_id` decode AS a peer-id?
        // This is the ONLY peer-id failure that is structure; the form facts
        // below are step 7 (0.8.3.16: *"`invalid_request` only if it does not
        // decode"*).
        let remote_pid = PeerId::from(hello.peer_id.as_str());
        let decoded_pid = remote_pid.decode().map_err(|_| {
            ProtocolError::InvalidRequest(
                "hello.peer_id does not decode as a peer-id (§4.7 step 4)",
            )
        })?;

        // §4.5 `protocols` negotiation — the intersection MUST be non-empty
        // (§4.5's table), and §4.4 requires the refusal to be an explicit coded
        // response: "The initiator does not need to infer negotiation failure
        // from silence." Empty intersection → `400 incompatible_protocol`
        // (§4.7 row 1).
        //
        // This ran nowhere until FM-2. We parsed `hello.protocols`, echoed a
        // hardcoded set back, and validated only key_type / hash_formats /
        // key_types — so a peer speaking no version we support completed the
        // handshake and discovered it at its first EXECUTE, as some other
        // failure. Ruled 2026-09-01: the trigger is normative today (offer only
        // `entity-core/99.0`) and the row is a gap in all three trees, not the
        // aspirational multi-version surface it reads as. **The row needs no
        // spec change** — §4.5 already requires this check, so this is landed
        // text, not FM-2's DRAFT.
        //
        // Ordered here — step 5, after structure and **ahead of both
        // `hash_formats` and the key types** — by §4.7's refusal order
        // (0.8.3.10): *"Every other hello field — the key type `peer_id`
        // encodes, the `hash_formats` identifiers, the `key_types` vocabulary —
        // is defined by the protocol version, so it is evaluated only once a
        // version is shared."* When this comment first said "nothing pins it",
        // nothing did; 0.8.3.5 pinned it and 0.8.3.10 ordered the two
        // negotiation rows beneath it.
        //
        // FM-2e (0.8.2.4, normative): the absent/empty arm is refused FIRST,
        // and with a different code. §4.5 — "A hello carrying no `protocols`
        // field, or an empty list, MUST be rejected with `400 invalid_request`
        // — it is a malformed request, not a version incompatibility." The
        // order between these two `if`s is the whole ruling: run the
        // intersection first and an empty set fails it, which reports
        // `incompatible_protocol` to a caller that named no version and points
        // it at the wrong remedy (change your version, rather than send the
        // field). Absent and empty are one input here because the encoder omits
        // the key for an empty list (`HelloData::to_entity`) and the decoder
        // yields `vec![]` for an absent one — the same rule this repo already
        // applies to optional arrays, arriving at a REQUIRED one.
        if hello.protocols.is_empty() {
            return Err(ProtocolError::InvalidRequest(
                "hello.protocols is required and MUST be a non-empty set of §8.4 protocol \
                 version identifiers (§4.5)",
            ));
        }
        if !protocols_compatible(&hello.protocols, &self.local_protocols) {
            return Err(ProtocolError::IncompatibleProtocol);
        }

        // §4.5 hash_formats negotiation (single active value). The active
        // `content_hash_format` is the first entry in the **initiator's**
        // (remote's) order that we also support. Empty intersection →
        // `400 incompatible_hash_format` (§4.7).
        let active = negotiate_active_format(&hello.hash_formats, &self.local_hash_formats)
            .ok_or(ProtocolError::IncompatibleHashFormat)?;
        self.active_hash_format = active;

        // ------------------------------------------------------------------
        // Step 7 — key types. Two facts, one code (`400 unsupported_key_type`),
        // and §4.7 puts them both here: *"the key type the hello's `peer_id`
        // encodes, and the `key_types` accept-set (§4.5 mutual verifiability). A
        // strict peer's refusal of a non-canonical `peer_id` **form** (§4.6 step
        // 3) is a key-type fact and is ordered here, with its own code."*
        // ------------------------------------------------------------------

        // 7a — the FORM the presented `peer_id` declares. v7.66 §4.4 surface 6
        // routes an unsupported key_type to the dedicated variant so the wire
        // response carries the `400 unsupported_key_type` registry entry rather
        // than the generic catch-all (what AGILITY-UNKNOWN-1 fails on at the
        // cross-impl boundary).
        //
        // **`hash_type` is `unsupported_key_type`, not `invalid_request`
        // `[MUST]` (0.8.3.16).** A `peer_id` naming an unallocated `hash_type`
        // (`0x02+`), or an allocated one its `key_type` does not accept, decodes
        // perfectly well — it is an *address* in a form this peer does not
        // implement, and the caller's remedy is to present another form, not to
        // fix a malformed frame. `classify_form` is the one place that table
        // lives (`entity_crypto`).
        //
        // ⛔ **A WRONG-LENGTH digest is the same fact, and this site had it the
        // other way round `[MUST]` (`X-6`).** It read *"the value does not
        // decode as a peer-id of the form it declares, so it is step 4
        // structure"* and answered `400 invalid_request`. §7.4 settles it:
        // `decode_peer_id` returns does-not-decode **only** for invalid Base58,
        // a malformed varint or an empty digest, and says so in terms — *"It
        // does NOT check the form: `is_canonical_peer_id` (§5.2) does that."*
        // A 33-byte Ed25519 digest decodes. What is wrong with it is that it is
        // in a form §1.5 does not admit, which §4.7 step 7 names explicitly:
        // *"A `peer_id` in a form §1.5 does not admit is a key-type fact and is
        // refused here, with the same code."* So all three rejecting variants
        // are **step 7**, and the only `invalid_request` left on this surface is
        // a value `decode_peer_id` cannot decode at all — refused above, before
        // we reach here.
        //
        // ⚠ **go completed the handshake on this input** (`Base58(01 00 ‖ 33
        // B)`, go `766d51c`) and we refused it at the wrong step, so the cohort
        // disagreed two ways at once on one value and no vector covered it
        // until `C-16`. Gated by `wrong_length_hello_peer_id_is_step_7`.
        //
        // ⭐ **0.8.3.21 widened what reaches the `UnsupportedHashType` arm, and
        // not one line here changed.** §1.5 now admits one `hash_type` per
        // `key_type`, so the SHA-256 form of an Ed25519 key is no longer a
        // peer-id and lands on that arm — *"a `peer_id` in a form §1.5 does not
        // admit is a key-type fact and is refused here, with the same code"*
        // (§4.7 step 7). That the unit cost this site nothing is the payoff of
        // keeping the form table in `classify_form`: the handshake refusal, the
        // `peers` predicate and `validate_absolute_path` all consult one table,
        // so a change to §1.5 lands in one place and cannot be half-applied.
        match decoded_pid.classify_form() {
            entity_crypto::PeerIdForm::Supported => {}
            entity_crypto::PeerIdForm::UnsupportedKeyType(b) => {
                return Err(ProtocolError::UnsupportedKeyType(b));
            }
            entity_crypto::PeerIdForm::UnsupportedHashType(ht) => {
                return Err(ProtocolError::UnsupportedHashType(ht));
            }
            entity_crypto::PeerIdForm::MalformedDigest { .. } => {
                // Step 7, `400 unsupported_key_type` — the digest length is
                // part of the form §1.5 declares for the `key_type`, so a
                // contradiction is a key-type fact, not a structural one (X-6).
                return Err(ProtocolError::UnsupportedKeyType(decoded_pid.key_type));
            }
        }

        // 7b — §4.5 key_types accept-set, mutual verifiability: our own
        // identity `key_type` MUST appear in the initiator's advertised
        // set, else we cannot be verified by them → `400 unsupported_key_type`
        // (the canonical earliest reject point per §4.5). The symmetric
        // direction (our advertised set covering the initiator's key_type)
        // is enforced at authenticate / peer_id decode as defense-in-depth.
        if !hello.key_types.iter().any(|k| k == &self.local_key_type) {
            let own_byte = KeyType::from_label(&self.local_key_type)
                .map(|k| k.byte())
                .unwrap_or(0xFE);
            return Err(ProtocolError::UnsupportedKeyType(own_byte));
        }

        self.remote_peer_id = Some(remote_pid);
        self.remote_nonce = Some(hello.nonce.clone());
        self.state = ConnectionState::AwaitingAuthenticate;

        // Build our hello response, advertising our negotiation surface.
        Ok((
            HelloData {
                // ⛔ **S-8's declared `S`, and declaring it is the MUST** —
                // *"declared in its documentation and its `hello`
                // (`skew_ms`)"*. The value is `RECOMMENDED_SKEW_MS`, which is
                // the same constant `Clocks::now()` verifies against, so what
                // we advertise is what we enforce. ⚠ **A second literal here
                // would be a declaration that drifts from the predicate**,
                // which is the shape this tree pays for twice.
                skew_ms: Some(entity_capability::RECOMMENDED_SKEW_MS),
                peer_id: self.local_peer_id.as_str().to_string(),
                nonce: self.local_nonce.clone(),
                // The field the gate above reads, not a second hardcoded copy:
                // a responder that rejects against one set and advertises
                // another tells the initiator to retry with a version it will
                // refuse again.
                protocols: self.local_protocols.clone(),
                hash_formats: self.local_hash_formats.clone(),
                key_types: self.local_key_types.clone(),
                // ⚠ **The RESPONSE leg carries it too, and that is a reading
                // with a degree of freedom in it.** §4.7 step 4 is written as
                // the responder's refusal of the *initiator's* hello, so it
                // does not literally reach this entity — but §3.8 declares
                // `timestamp` on the `hello` type without `optional: true`,
                // and both legs are `hello` entities, so the required-member
                // rule reaches both. Emitting it is conformant under either
                // reading; `from_entity` *refusing* a response that omits it
                // is only conformant under this one.
                //
                // Measured before taking it, not assumed: `entity-core-go`
                // (`core/types/protocol.go` `Timestamp uint64` with no
                // `omitempty`) and `entity-core-py` (`handlers/connect.py`)
                // both emit the member on both legs, so the strict reading
                // costs this cohort nothing today. Routed to arch for
                // confirmation all the same — a reading nobody confirmed is
                // the thing that silently diverges.
                timestamp: hello_timestamp_now(),
            },
            exec.request_id,
        ))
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
        // §4.6 step 1's **no-live-nonce arm, evaluated BEFORE step 0**
        // `[MUST]` (§4.6 step 1; §4.7 *"`authenticate`'s state is its nonce"*;
        // 0.8.3.10, extended to the consumed case by 0.8.3.14).
        //
        // This is a **state** refusal, not a comparison of content: a connection
        // holding no live issued nonce has no value of any field that makes this
        // frame runnable, and §4.7's order puts state ahead of structure and
        // ahead of §4.6's numbered steps. So it answers `401 invalid_nonce`
        // whatever else the frame carries — an unsupported `key_type`, an absent
        // `nonce` field, a bad signature. A nonce **mismatch** is the opposite
        // kind of fact (a live nonce exists and the presented one differs) and
        // keeps its place after step 0, below.
        //
        // Reached in two shapes: pre-hello (never issued) and post-consumption (an
        // earlier `authenticate` spent it without establishing). `connection.rs`
        // intercepts the pre-hello and post-Established shapes earlier for the
        // bare-frame reasons documented there; this arm is what makes the state
        // machine answer correctly on its own, and it is the only thing that
        // answers the post-consumption shape at all.
        if !self.has_live_nonce() {
            return Err(ProtocolError::InvalidNonce(
                "no live issued nonce on this connection — hello must precede \
                 authenticate, and the issued nonce is single-use (§4.6 step 1 / \
                 Hardening; 0.8.3.14)",
            ));
        }

        // ⛔ **Consume the nonce HERE — on admission, before anything that can
        // refuse `[MUST]` (§4.6 Hardening; 0.8.3.14).** *"Every admitted
        // `authenticate` on a connection holding a live nonce consumes it,
        // whether it is accepted or refused at any later step."* One proof
        // attempt per issued challenge; after this line the connection is dead
        // to the handshake unless this call establishes it — a second
        // `authenticate` takes the state arm above (`401 invalid_nonce`) and a
        // second `hello` is `409 connection_sequence_error` (the out-of-order
        // row, `connection.rs`).
        //
        // **Placed ahead of the structure parse deliberately, and it is a
        // cross-impl agreement rather than a free choice.** A structurally
        // malformed authenticate arriving with a live nonce spends it: the frame
        // was admitted, and the caller's remedy is to reconnect, not to retry on
        // the same challenge. `entity-core-go` landed the same placement with
        // driven vectors (`core/protocol/connect.go` `handleAuthenticate`,
        // `TestRev3_Case{10,11,12,14}`), and the alternative is observable — a
        // peer that consumed only on a proof attempt would ACCEPT the retry that
        // go answers `401 invalid_nonce`. Writing the two differently is a
        // divergence no same-side test can see.
        let issued_nonce = std::mem::take(&mut self.local_nonce);

        // §4.7 step 4 — structure. Parse authenticate data from the params
        // entity; an absent or wrongly-typed required field is `400
        // invalid_request` (see `AuthenticateData::from_entity`).
        let auth_data = AuthenticateData::from_entity(&exec.params)?;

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
        let decoded_pid = claimed_pid
            .decode()
            .map_err(|e| ProtocolError::Invalid(format!("authenticate peer_id decode: {e}")))?;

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

        // Step 1 — nonce echo (§4.6 step 1, §4.7 row 6 → 401 `invalid_nonce`).
        // Replay resistance: the proof is bound to THIS connection's challenge.
        // Compared against the challenge captured and consumed on admission
        // above — `self.local_nonce` is already empty by now, which is the point.
        if auth_data.nonce != issued_nonce {
            return Err(ProtocolError::InvalidNonce(
                "authenticate nonce does not echo the nonce issued in this connection's hello",
            ));
        }

        // Step 2 — proof of possession (§4.6 step 2, §4.7 row 7 → 401
        // `authentication_failed`). The signature targets the params
        // (authenticate) entity, NOT the EXECUTE root. §4.6: "An **absent**
        // signature and an **invalid** signature MUST both be rejected with
        // status 401 `authentication_failed`" — so the two share one code here
        // rather than surfacing `missing_signature` / `invalid_signature`. The
        // pre-v7.61 spelling `invalid_signature` is superseded for this failure
        // (§4.7) and MUST NOT be emitted on the connect path; it stays the §5.2
        // capability-chain code, where 403 is correct.
        let params_hash = exec.params.content_hash;
        let sig_entity = envelope.find_signature_for(&params_hash).ok_or(
            ProtocolError::AuthenticationFailed("no signature found for the authenticate entity"),
        )?;
        let sig_data = SignatureData::from_entity(sig_entity).map_err(|_| {
            ProtocolError::AuthenticationFailed("malformed authenticate signature entity")
        })?;

        // v7.67 Phase 2 (MATRIX-M2): dispatch signature verification on the
        // remote's key_type, decoded from its presented peer_id wire-prefix,
        // rather than assuming Ed25519. `public_key` length is validated by
        // `verify_for_key_type` against the decoded scheme. §4.6 step 2 says to
        // verify against `authenticate.public_key` — the FIELD, not the key of
        // whatever identity the envelope happens to carry as `signature.signer`.
        // That distinction is what makes step 2 and step 3 separate checks.
        verify_for_key_type(
            remote_key_type,
            pub_key,
            &params_hash.to_bytes(),
            &sig_data.signature,
        )
        .map_err(|_| {
            ProtocolError::AuthenticationFailed(
                "authenticate signature does not verify against authenticate.public_key",
            )
        })?;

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

        // Step 3, second half — §4.6's "The responder MUST also verify
        // `authenticate.peer_id == hello.peer_id` for the same connection (the
        // connection's claimed identity does not change mid-handshake;
        // combined with step 3 this binds the whole handshake to one key)."
        // §4.7 row 8 names this failure with the SAME code, so it is one check
        // in two halves, not two rows. `remote_peer_id` is set by
        // `process_hello` and cannot be `None` in `AwaitingAuthenticate`; the
        // `if let` is total-function hygiene, not a permissive fallback.
        if let Some(hello_pid) = self.remote_peer_id.as_ref() {
            if hello_pid.as_str() != auth_data.peer_id.as_str() {
                return Err(ProtocolError::IdentityMismatch(
                    "authenticate peer_id does not match the peer_id presented in hello",
                ));
            }
        }

        self.state = ConnectionState::Established;
        let remote_pid = PeerId::from(auth_data.peer_id.as_str());
        self.remote_peer_id = Some(remote_pid.clone());
        self.remote_public_key = Some(pub_key.to_vec());
        // V7 §1.8 / §4.6: the canonical reference to the remote's identity
        // is the authored `content_hash` it presented as `signature.signer`
        // (just used to verify the authenticate signature). Capture it so
        // the connect handler uses it directly as the cap `grantee` rather
        // than re-deriving the identity entity under the local format.
        self.remote_identity_hash = Some(sig_data.signer);

        Ok((remote_pid, exec.request_id))
    }
}

// ---------------------------------------------------------------------------
// EXECUTE helpers for connect operations
// ---------------------------------------------------------------------------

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
pub fn build_connect_execute(
    request_id: &str,
    operation: &str,
    params_entity: &Entity,
) -> Result<Entity, ProtocolError> {
    build_connect_execute_at(CONNECT_PATH, request_id, operation, params_entity)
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

    Entity::new(TYPE_EXECUTE, data).map_err(|e| ProtocolError::Invalid(e.to_string()))
}

/// Build an authenticate EXECUTE envelope with signature (§4.6).
///
/// The authenticate entity is wrapped in an EXECUTE targeting system/protocol/connect
/// with operation "authenticate". The signature targets the authenticate entity.
pub fn build_authenticate_envelope(
    keypair: &IdentityKeypair,
    remote_nonce: &[u8],
    active_format: u8,
) -> Result<Envelope, ProtocolError> {
    let peer_id = keypair.peer_id();
    let key_type_label = keypair.key_type().label();

    // Build authenticate entity
    let auth_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("key_type"),
            entity_ecf::text(key_type_label),
        ),
        (
            entity_ecf::text("nonce"),
            entity_ecf::Value::Bytes(remote_nonce.to_vec()),
        ),
        (
            entity_ecf::text("peer_id"),
            entity_ecf::text(peer_id.as_str()),
        ),
        (
            entity_ecf::text("public_key"),
            entity_ecf::Value::Bytes(keypair.public_key_bytes().to_vec()),
        ),
    ]));

    // §4.5a: author every entity transmitted on this connection under the
    // negotiated active `content_hash_format`.
    let auth_entity = Entity::new_with_format(TYPE_AUTHENTICATE, auth_data, active_format)
        .map_err(|e| ProtocolError::Invalid(e.to_string()))?;

    // The identity entity is the ONE exception to the line above: §4.5a item
    // 1a pins `system/peer` to the ECFv1-SHA-256 floor unconditionally, so the
    // `signature.signer` reference is the same bytes on every connection in
    // the network rather than merely within this one.
    let identity = keypair
        .peer_entity()
        .map_err(|e| ProtocolError::Invalid(e.to_string()))?;
    let identity_hash = identity.content_hash;

    // Sign the authenticate entity's content hash
    let sig_bytes = keypair.sign(&auth_entity.content_hash.to_bytes());

    // Build signature entity
    let sig_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("algorithm"),
            entity_ecf::text(key_type_label),
        ),
        (
            entity_ecf::text("signature"),
            entity_ecf::Value::Bytes(sig_bytes.to_vec()),
        ),
        (
            entity_ecf::text("signer"),
            entity_ecf::Value::Bytes(identity_hash.to_bytes().to_vec()),
        ),
        (
            entity_ecf::text("target"),
            entity_ecf::Value::Bytes(auth_entity.content_hash.to_bytes().to_vec()),
        ),
    ]));
    let sig_entity = Entity::new_with_format(TYPE_SIGNATURE, sig_data, active_format)
        .map_err(|e| ProtocolError::Invalid(e.to_string()))?;

    // Wrap authenticate entity in an EXECUTE
    let exec_entity = build_connect_execute("connect-authenticate", "authenticate", &auth_entity)?;

    // Envelope: root = EXECUTE, included = [auth_entity, identity, signature]
    let mut envelope = Envelope::new(exec_entity);
    envelope.include(auth_entity);
    envelope.include(identity);
    envelope.include(sig_entity);

    Ok(envelope)
}

// ---------------------------------------------------------------------------
// §4.6 / §4.7 connect-error contract tests
// ---------------------------------------------------------------------------

/// The V7 §4.7 MUST-emit `(status, code)` contract for the §4.6
/// proof-of-possession failures, one test per numbered step.
///
/// Every row here was verified by mutation: reverting the step it names to the
/// pre-fix error reddens exactly that row. Before this suite existed the peer
/// answered `403 invalid_signature` for steps 2 AND 3 and `400
/// authentication_failed` for step 1 — three wrong pairs and two rows collapsed
/// onto one code, which §4.7 forbids in as many words.
///
/// **Why these are hand-built rather than driven through
/// [`build_authenticate_envelope`]:** each probe must vary exactly ONE field
/// and leave every other field the shape a real authenticate carries. A helper
/// that derives `peer_id` and `public_key` from the same keypair cannot express
/// "these two disagree", which is the entire content of step 3.
#[cfg(test)]
mod connect_error_contract_tests {
    use super::*;
    use entity_crypto::Keypair;

    const FMT: u8 = entity_hash::HASH_ALGORITHM_SHA256;

    fn kp(seed: u8) -> IdentityKeypair {
        IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32]))
    }

    /// A hand-assembled authenticate envelope with every hostile axis exposed
    /// independently. `sign_with` is the key that actually signs; `peer_id` and
    /// `public_key` are what the authenticate *claims*. A conformant probe for
    /// step N varies only the field step N reads.
    struct Authenticate<'a> {
        peer_id: &'a str,
        public_key: Vec<u8>,
        nonce: &'a [u8],
        sign_with: &'a IdentityKeypair,
        corrupt_sig: bool,
    }

    impl Authenticate<'_> {
        fn envelope(&self) -> Envelope {
            let auth_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("key_type"),
                    entity_ecf::text(self.sign_with.key_type().label()),
                ),
                (
                    entity_ecf::text("nonce"),
                    entity_ecf::Value::Bytes(self.nonce.to_vec()),
                ),
                (entity_ecf::text("peer_id"), entity_ecf::text(self.peer_id)),
                (
                    entity_ecf::text("public_key"),
                    entity_ecf::Value::Bytes(self.public_key.clone()),
                ),
            ]));
            let auth_entity = Entity::new_with_format(TYPE_AUTHENTICATE, auth_data, FMT).unwrap();

            let mut sig_bytes = self.sign_with.sign(&auth_entity.content_hash.to_bytes());
            if self.corrupt_sig {
                sig_bytes[0] ^= 0xFF;
            }
            let identity = self.sign_with.peer_entity().unwrap();
            let sig_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("algorithm"),
                    entity_ecf::text(self.sign_with.key_type().label()),
                ),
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
                    entity_ecf::Value::Bytes(auth_entity.content_hash.to_bytes().to_vec()),
                ),
            ]));
            let sig_entity = Entity::new_with_format(TYPE_SIGNATURE, sig_data, FMT).unwrap();

            let exec = build_connect_execute("connect-authenticate", "authenticate", &auth_entity)
                .unwrap();
            let mut envelope = Envelope::new(exec);
            envelope.include(auth_entity);
            envelope.include(identity);
            envelope.include(sig_entity);
            envelope
        }
    }

    /// Drive a connection to `AwaitingAuthenticate` with `remote` as the hello
    /// identity, then run `auth` through step 0-3. Returns the wire pair.
    fn pair_for(
        remote: &IdentityKeypair,
        build: impl Fn(&Connection) -> Envelope,
    ) -> (u32, String) {
        let mut conn = Connection::new(kp(1).peer_id());
        let hello = HelloData {
            skew_ms: None,
            peer_id: remote.peer_id().as_str().to_string(),
            nonce: vec![42u8; 32],
            protocols: vec!["entity-core/1.0".to_string()],
            hash_formats: vec![],
            key_types: vec![remote.key_type().label().to_string()],
            timestamp: hello_timestamp_now(),
        };
        let hello_exec =
            build_connect_execute("test-hello", "hello", &hello.to_entity().unwrap()).unwrap();
        conn.process_hello(&Envelope::new(hello_exec))
            .expect("hello leg must succeed — the probe measures the authenticate leg");

        let envelope = build(&conn);
        let err = conn
            .process_authenticate(&envelope)
            .expect_err("this input must be refused");
        (
            err.wire_status_code(),
            err.wire_error_code().unwrap_or("<no registry code>").into(),
        )
    }

    /// §4.7 row 7 — an authenticate whose signature does not verify.
    ///
    /// This is core-go's `connect_authenticate_bad_signature` input exactly:
    /// a well-formed authenticate over the correct nonce whose signature bytes
    /// are corrupted, so the responder REACHES step 2 and fails it rather than
    /// short-circuiting on an absent signature.
    ///
    /// Mutation: restoring `ProtocolError::InvalidSignature` here yields
    /// `(403, "invalid_signature")` — the pre-v7.61 spelling at the
    /// *authorization* status. Both halves of the pair are wrong and the test
    /// fails on both.
    #[test]
    fn invalid_authenticate_signature_is_401_authentication_failed() {
        let remote = kp(2);
        let (status, code) = pair_for(&remote, |conn| {
            Authenticate {
                peer_id: remote.peer_id().as_str(),
                public_key: remote.public_key_bytes(),
                nonce: &conn.local_nonce,
                sign_with: &remote,
                corrupt_sig: true,
            }
            .envelope()
        });
        assert_eq!(
            (status, code.as_str()),
            (401, "authentication_failed"),
            "§4.7 row 7: an invalid authenticate signature is a §4.6 step-2 \
             proof-of-possession failure — 401, and `invalid_signature` is the \
             superseded pre-v7.61 spelling"
        );
    }

    /// §4.7 row 7, the absent-signature half. §4.6 step 2: "An **absent**
    /// signature and an **invalid** signature MUST both be rejected with status
    /// 401 `authentication_failed`" — one code for two inputs, deliberately.
    ///
    /// Mutation: restoring `ProtocolError::MissingSignature` yields
    /// `(403, "missing_signature")`, which is a code §4.7 does not list at a
    /// status §4.6 forbids.
    #[test]
    fn absent_authenticate_signature_is_401_authentication_failed() {
        let remote = kp(2);
        let (status, code) = pair_for(&remote, |conn| {
            let full = Authenticate {
                peer_id: remote.peer_id().as_str(),
                public_key: remote.public_key_bytes(),
                nonce: &conn.local_nonce,
                sign_with: &remote,
                corrupt_sig: false,
            }
            .envelope();
            // Same envelope minus the signature entity — the ONLY difference
            // from the passing handshake.
            let mut stripped = Envelope::new(full.root.clone());
            for (_, e) in full.included.iter() {
                if e.entity_type != TYPE_SIGNATURE {
                    stripped.include(e.clone());
                }
            }
            stripped
        });
        assert_eq!((status, code.as_str()), (401, "authentication_failed"));
    }

    /// §4.7 row 8 — `peer_id` not derived from `public_key`, isolated.
    ///
    /// **This is the input core-go's row-8 probe should carry and does not.**
    /// The signature is made by the key whose `public_key` is presented, so
    /// step 2 PASSES on its own terms (`verify(public_key, hash, sig)` holds)
    /// and the only thing left to reject is the identity binding. That makes
    /// this row a step-3 discriminator under every reading of §4.6's ordering —
    /// which is what a conformance row for step 3 has to be.
    ///
    /// Mutation: deleting the `verify_public_key_bytes` guard establishes the
    /// connection under a peer_id whose key the caller never proved, and this
    /// row goes red on the `expect_err`.
    #[test]
    fn peer_id_not_derived_from_public_key_is_401_identity_mismatch() {
        let claimed = kp(2); // the identity presented in hello + authenticate
        let actual = kp(3); // the key actually held and actually signing
        let (status, code) = pair_for(&claimed, |conn| {
            Authenticate {
                peer_id: claimed.peer_id().as_str(),
                public_key: actual.public_key_bytes(),
                nonce: &conn.local_nonce,
                // Signs with `actual`, whose public_key is the one presented —
                // so step 2 is satisfied and step 3 is the sole ground.
                sign_with: &actual,
                corrupt_sig: false,
            }
            .envelope()
        });
        assert_eq!(
            (status, code.as_str()),
            (401, "identity_mismatch"),
            "§4.6 step 3: possession of the presented key is proven, but that \
             key does not derive the claimed peer_id — grants resolve by \
             peer_id, so this is the check that stops a caller acting under \
             another peer's identity"
        );
    }

    /// §4.7 row 8, second half — §4.6's "The responder MUST **also** verify
    /// `authenticate.peer_id == hello.peer_id` for the same connection."
    ///
    /// A fully self-consistent authenticate (peer_id derives from public_key,
    /// signature verifies) that names a DIFFERENT peer than the hello did.
    /// Every per-entity check passes; only the cross-frame binding fails. This
    /// check did not exist before this commit — the handshake could change its
    /// claimed identity between hello and authenticate.
    ///
    /// Mutation: deleting the hello/authenticate comparison makes this the
    /// only red row, and it establishes the connection under `switched`.
    #[test]
    fn authenticate_peer_id_disagreeing_with_hello_is_401_identity_mismatch() {
        let hello_identity = kp(2);
        let switched = kp(4); // internally consistent, but not who said hello
        let (status, code) = pair_for(&hello_identity, |conn| {
            Authenticate {
                peer_id: switched.peer_id().as_str(),
                public_key: switched.public_key_bytes(),
                nonce: &conn.local_nonce,
                sign_with: &switched,
                corrupt_sig: false,
            }
            .envelope()
        });
        assert_eq!(
            (status, code.as_str()),
            (401, "identity_mismatch"),
            "§4.6: the connection's claimed identity does not change \
             mid-handshake"
        );
    }

    /// §4.7 row 6 — a nonce that does not echo the one this connection issued.
    ///
    /// Not routed to us (go's wire row 6 covers only the *pre-hello* case, which
    /// FM-1 already landed), but §4.6's status sentence names three failures —
    /// "nonce mismatch, absent/invalid signature, identity mismatch" — so the
    /// boundary is all three, not the two that were measured.
    ///
    /// Mutation: restoring `ProtocolError::ConnectionError` yields
    /// `(400, "authentication_failed")`: a wrong status AND the wrong one of
    /// the two 401 codes.
    #[test]
    fn wrong_authenticate_nonce_is_401_invalid_nonce() {
        let remote = kp(2);
        let (status, code) = pair_for(&remote, |_conn| {
            Authenticate {
                peer_id: remote.peer_id().as_str(),
                public_key: remote.public_key_bytes(),
                // A well-formed 32-byte nonce that is simply not ours.
                nonce: &[7u8; 32],
                sign_with: &remote,
                corrupt_sig: false,
            }
            .envelope()
        });
        assert_eq!((status, code.as_str()), (401, "invalid_nonce"));
    }

    /// The step-2 / step-3 ORDERING pin, and the reason it is written down.
    ///
    /// core-go's `connect_authenticate_identity_mismatch` builds its probe by
    /// signing with the key whose `peer_id` is claimed while presenting a
    /// DIFFERENT key's `public_key`. Under §4.6's numbered order that input
    /// fails **step 2** — `verify(authenticate.public_key, hash, sig)` is false,
    /// because the signature was made by another key — and never reaches step 3.
    /// core-go answers `identity_mismatch` because its implementation runs the
    /// identity binding *before* the nonce and signature checks.
    ///
    /// So the probe discriminates check ORDER, not the presence of step 3, and
    /// §4.6 pins order only for "step 0 before step 3". Both seats implement
    /// three real checks; they disagree about which fires first. Routed as a
    /// spec question rather than converged on — see
    /// `docs/SPEC-AMBIGUITIES.md` (2026-09-01, §4.6 step ordering).
    ///
    /// This row exists so the reading is deliberate and one edit flips it: if
    /// arch rules that step 3 precedes step 2, this assertion — and only this
    /// assertion — changes to `identity_mismatch`.
    #[test]
    fn authenticate_signing_key_mismatch_is_step_2() {
        let claimed = kp(2);
        let other = kp(3);
        let (status, code) = pair_for(&claimed, |conn| {
            Authenticate {
                peer_id: claimed.peer_id().as_str(),
                public_key: other.public_key_bytes(),
                nonce: &conn.local_nonce,
                // Signs with the CLAIMED key while presenting the OTHER key —
                // so the signature cannot verify against `public_key`.
                sign_with: &claimed,
                corrupt_sig: false,
            }
            .envelope()
        });
        assert_eq!(
            (status, code.as_str()),
            (401, "authentication_failed"),
            "§4.6 runs step 2 (verify against authenticate.public_key) before \
             step 3; this input fails step 2. The status is 401 under BOTH \
             readings — only the code is at stake."
        );
    }

    /// The control for the whole suite: the well-formed handshake still
    /// establishes. Four new rejection paths landed in one function, and a
    /// guard that refuses everything would make every row above pass.
    #[test]
    fn a_well_formed_authenticate_still_establishes() {
        let remote = kp(2);
        let mut conn = Connection::new(kp(1).peer_id());
        let hello = HelloData {
            skew_ms: None,
            peer_id: remote.peer_id().as_str().to_string(),
            nonce: vec![42u8; 32],
            protocols: vec!["entity-core/1.0".to_string()],
            hash_formats: vec![],
            key_types: vec![remote.key_type().label().to_string()],
            timestamp: hello_timestamp_now(),
        };
        let hello_exec =
            build_connect_execute("test-hello", "hello", &hello.to_entity().unwrap()).unwrap();
        conn.process_hello(&Envelope::new(hello_exec)).unwrap();

        let auth = Authenticate {
            peer_id: remote.peer_id().as_str(),
            public_key: remote.public_key_bytes(),
            nonce: &conn.local_nonce,
            sign_with: &remote,
            corrupt_sig: false,
        }
        .envelope();
        let (pid, _) = conn
            .process_authenticate(&auth)
            .expect("a valid authenticate must still establish the connection");
        assert_eq!(pid, remote.peer_id());
        assert!(conn.is_established());
    }

    /// §4.5 / §4.7 row 1 (FM-2) — the `protocols` intersection MUST be
    /// non-empty, and the three ways of getting that wrong are separated.
    ///
    /// The gap this closes: `process_hello` parsed `hello.protocols` and
    /// checked nothing, so a peer speaking only `entity-core/99.0` completed
    /// the handshake and failed at its first EXECUTE as something else. Arch
    /// ruled it a live gap in all three trees on 2026-09-01 and noted the row
    /// needs **no spec change** — §4.5's table already says
    /// *"Intersection, must be non-empty"*.
    ///
    /// **Three rows, because "reject a disjoint set" has three near-misses and
    /// only the first is what a one-row test measures:**
    ///
    /// - *disjoint* is the defect row. Mutation: delete the guard → `(0, "")`,
    ///   the handshake proceeds.
    /// - *overlapping* is the row that separates an **intersection** from an
    ///   equality or a first-entry compare. A peer written as
    ///   `initiator == responder` or `initiator[0] == responder[0]` passes the
    ///   disjoint row and fails here — and it would refuse every future peer
    ///   that advertises a superset, which is the shape §4.5 exists to permit.
    /// - *omitted* is FM-2e, and it is the row that changed sides. `protocols`
    ///   is the one negotiated field with **no default** (§4.5's table leaves
    ///   that column `—` where `hash_formats` and `key_types` have one). We
    ///   read that as "absence is not a claim to contradict" and accepted it;
    ///   0.8.2.4 ruled the opposite — with no default there is no floor to fall
    ///   back to, so absence is *malformed* rather than *unconstrained*. The row
    ///   still discriminates, just between two codes instead of between accept
    ///   and reject, which is the sharper test: `invalid_request` for a caller
    ///   that named nothing, `incompatible_protocol` only for one that named a
    ///   version we do not speak.
    #[test]
    fn hello_protocols_intersection_is_enforced_and_the_empty_set_is_malformed() {
        fn outcome(offered: &[&str]) -> Result<HelloData, (u32, String)> {
            let remote = kp(2);
            let mut conn = Connection::new(kp(1).peer_id());
            let hello = HelloData {
                skew_ms: None,
                peer_id: remote.peer_id().as_str().to_string(),
                nonce: vec![42u8; 32],
                protocols: offered.iter().map(|s| s.to_string()).collect(),
                hash_formats: vec![],
                key_types: vec![remote.key_type().label().to_string()],
                timestamp: hello_timestamp_now(),
            };
            let exec =
                build_connect_execute("row1-hello", "hello", &hello.to_entity().unwrap()).unwrap();
            conn.process_hello(&Envelope::new(exec))
                .map(|(response, _)| response)
                .map_err(|e| {
                    (
                        e.wire_status_code(),
                        e.wire_error_code().unwrap_or("<no registry code>").into(),
                    )
                })
        }

        assert_eq!(
            outcome(&["entity-core/99.0"]).err(),
            Some((400, "incompatible_protocol".to_string())),
            "§4.5: the intersection is empty, so the responder speaks no version \
             this initiator does. §4.4 requires it to say so with a coded \
             response — 'The initiator does not need to infer negotiation \
             failure from silence'"
        );

        let response = outcome(&["entity-core/99.0", "entity-core/1.0"]).expect(
            "a NON-EMPTY intersection is compatible — §4.5 negotiates by \
                     intersection, not by set equality and not on the first entry",
        );

        // The echo reads the same field the gate did. A responder that rejects
        // against one set and advertises another tells the initiator to retry
        // with a version it will refuse again.
        assert_eq!(
            response.protocols,
            default_advertised_protocols(),
            "the hello response MUST advertise the set the gate is evaluated \
             against; this row fails if the echo goes back to a hardcoded literal"
        );

        // FM-2e, and this row asserted the OPPOSITE until 0.8.2.4 folded
        // SA-PY-31 against the reading two seats had shipped. It is kept as a
        // discrimination between the two codes rather than rewritten to a bare
        // `is_err()`: the defect the ruling forecloses is not "the empty set is
        // accepted", it is "the empty set is answered `incompatible_protocol`",
        // which is a pair §4.7 assigns to a different input and points the
        // caller at the wrong remedy. Both mutations are red here — dropping
        // the guard yields `Ok`, and folding it into `protocols_compatible`
        // (the one-line "fix") yields `incompatible_protocol`.
        assert_eq!(
            outcome(&[]).err(),
            Some((400, "invalid_request".to_string())),
            "§4.5 (0.8.2.4): `protocols` is Required with no default, so an \
             absent or empty list is a malformed hello — `400 invalid_request`, \
             NOT `incompatible_protocol`, which can only be told to a caller \
             that named a version"
        );
    }
}

// ---------------------------------------------------------------------------
// §4.7 refusal ORDER + the 0.8.3.14 / 0.8.3.16 rows
// ---------------------------------------------------------------------------

/// The rows `0.8.3.14` and `0.8.3.16` added to the connect surface, and the
/// §4.7 **order** `0.8.3.10` made total.
///
/// These are deliberately kept apart from `connect_error_contract_tests` above,
/// which drives one failure at a time. **The order can only be measured by an
/// input that fails TWO steps at once** — §4.7 says so itself: *"A conformance
/// check asserting a negotiation row — rather than this order — MUST present a
/// hello that fails that dimension only … a check of the order presents the
/// doubly-failing input deliberately."* Every probe below is doubly-failing on
/// purpose, and each one was ANSWERED DIFFERENTLY by this tree before 0.8.3.10.
#[cfg(test)]
mod connect_refusal_order_tests {
    use super::*;
    use entity_crypto::Keypair;

    const FLOOR: u8 = entity_hash::HASH_ALGORITHM_SHA256;

    fn kp(seed: u8) -> IdentityKeypair {
        IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32]))
    }

    /// A responder whose hello leg is about to be driven.
    fn responder() -> Connection {
        let mut conn = Connection::new(kp(1).peer_id());
        conn.set_local_advertisement(FLOOR, KeyType::Ed25519.label());
        conn
    }

    /// Drive one hello and return the wire `(status, code)` pair, or `Ok(())`
    /// when the hello is accepted.
    fn hello_pair(
        conn: &mut Connection,
        hello: &HelloData,
        format: u8,
    ) -> Result<(), (u32, String)> {
        let entity = {
            let built = hello.to_entity().unwrap();
            // Re-author at `format` so the floor rule is drivable: `to_entity`
            // emits the floor, which is the conformant shape.
            //
            // ⚠ That sentence used to read *"always emits the floor"* and was
            // true only by coincidence — `to_entity` called `Entity::new`,
            // which reads the process HOME format, so it emitted the floor
            // exactly as long as the home happened to be the floor. It is now
            // true by construction (`0.8.3.24`; see `HelloData::to_entity`),
            // and the re-author here is what makes the non-floor arm reachable
            // at all.
            Entity::new_with_format(built.entity_type.as_str(), built.data, format).unwrap()
        };
        let exec = build_connect_execute("order-probe", "hello", &entity).unwrap();
        conn.process_hello(&Envelope::new(exec))
            .map(|_| ())
            .map_err(|e| {
                (
                    e.wire_status_code(),
                    e.wire_error_code().unwrap_or("<no registry code>").into(),
                )
            })
    }

    /// A hello that is acceptable in every dimension, which each probe then
    /// breaks along exactly the axes it is measuring.
    fn good_hello(remote: &IdentityKeypair) -> HelloData {
        HelloData {
            skew_ms: None,
            peer_id: remote.peer_id().as_str().to_string(),
            nonce: vec![9u8; 32],
            protocols: vec!["entity-core/1.0".to_string()],
            hash_formats: vec!["ecfv1-sha256".to_string()],
            key_types: vec!["ed25519".to_string(), remote.key_type().label().to_string()],
            timestamp: hello_timestamp_now(),
        }
    }

    /// §4.7 refusal order, steps 5 → 6 → 7 `[MUST]` (0.8.3.5; ordered 0.8.3.10).
    ///
    /// ⚠ **This tree answered step 7 FIRST, and every row here was wrong.** The
    /// `peer_id` key-type gate ran ahead of `protocols`, so a hello failing both
    /// its protocol version and its key type was answered `unsupported_key_type`
    /// — telling a caller to change its key when the two peers share no protocol
    /// version at all, and diverging from a responder that evaluates in the
    /// table's order. §4.7's own words for why the order exists: *"Leaving them
    /// free lets one conformant responder answer `incompatible_hash_format` and
    /// another `unsupported_key_type` to the same hello — the cross-peer
    /// divergence §4.6's step order is pinned to prevent, in a table clients key
    /// off."*
    #[test]
    fn hello_refusals_follow_the_4_7_order() {
        let remote = kp(2);

        // 5 before 6: no shared protocol AND no shared hash format.
        let mut h = good_hello(&remote);
        h.protocols = vec!["entity-core/99.0".to_string()];
        h.hash_formats = vec!["ecfv1-whirlpool".to_string()];
        assert_eq!(
            hello_pair(&mut responder(), &h, FLOOR).unwrap_err(),
            (400, "incompatible_protocol".to_string()),
            "step 5 precedes step 6: every other hello field is DEFINED by the \
             protocol version, so it is evaluated only once a version is shared"
        );

        // 5 before 7: no shared protocol AND an accept-set that excludes us.
        let mut h = good_hello(&remote);
        h.protocols = vec!["entity-core/99.0".to_string()];
        h.key_types = vec!["ed448".to_string()];
        assert_eq!(
            hello_pair(&mut responder(), &h, FLOOR).unwrap_err(),
            (400, "incompatible_protocol".to_string()),
            "step 5 precedes step 7 (the accept-set half)"
        );

        // ⛔ **5 before 7, the half that actually measures the reorder.** The
        // probe above fails step 7 at the ACCEPT-SET, which already ran below
        // `protocols` before 0.8.3.10 — so it passed under the wrong order too.
        // The gate that ran FIRST was the one on the key type the `peer_id`
        // ENCODES, so that is the axis a doubly-failing input has to break: a
        // `peer_id` whose `key_type` byte this peer does not implement, in a
        // hello that also shares no protocol version. Old order →
        // `unsupported_key_type`; new order → `incompatible_protocol`.
        let digest = remote.peer_id().decode().unwrap().digest;
        let unknown_kt = entity_crypto::synthesize_peer_id_for_fixture(0x7F, 0x00, &digest);
        let mut h = good_hello(&remote);
        h.peer_id = unknown_kt.as_str().to_string();
        h.protocols = vec!["entity-core/99.0".to_string()];
        assert_eq!(
            hello_pair(&mut responder(), &h, FLOOR).unwrap_err(),
            (400, "incompatible_protocol".to_string()),
            "step 5 precedes step 7: the `peer_id`'s own key type is a field \
             DEFINED by the protocol version, so it is not evaluated until a \
             version is shared. This is the exact pair that was \
             `unsupported_key_type` before the reorder"
        );

        // And the same input WITHOUT the protocol failure still reaches step 7,
        // so the reorder did not simply delete the gate.
        let mut h = good_hello(&remote);
        h.peer_id = unknown_kt.as_str().to_string();
        assert_eq!(
            hello_pair(&mut responder(), &h, FLOOR).unwrap_err(),
            (400, "unsupported_key_type".to_string()),
            "control: with a shared protocol version, the key type the `peer_id` \
             encodes is still refused — at step 7, where it belongs"
        );

        // 6 before 7: no shared hash format AND an accept-set that excludes us.
        // Neither step depends on the other, which is exactly why the order is
        // pinned rather than left free (0.8.3.10).
        let mut h = good_hello(&remote);
        h.hash_formats = vec!["ecfv1-whirlpool".to_string()];
        h.key_types = vec!["ed448".to_string()];
        assert_eq!(
            hello_pair(&mut responder(), &h, FLOOR).unwrap_err(),
            (400, "incompatible_hash_format".to_string()),
            "step 6 precedes step 7, by the table's row order and nothing else"
        );

        // 4 before everything: a structurally broken hello that ALSO fails
        // steps 5, 6 and 7.
        let mut h = good_hello(&remote);
        h.protocols = vec![];
        h.hash_formats = vec!["ecfv1-whirlpool".to_string()];
        h.key_types = vec!["ed448".to_string()];
        assert_eq!(
            hello_pair(&mut responder(), &h, FLOOR).unwrap_err(),
            (400, "invalid_request".to_string()),
            "structure is step 4 and outranks all three negotiation rows"
        );

        // The control: the same hello, unbroken, is ACCEPTED. Without it every
        // row above is satisfied by a responder that refuses every hello.
        assert!(
            hello_pair(&mut responder(), &good_hello(&remote), FLOOR).is_ok(),
            "control: a hello acceptable in every dimension must be accepted"
        );
    }

    /// §4.7 step 4 `[MUST]` (0.8.3.14) — **both legs of `hello` are authored at
    /// the floor**, and a *supported* non-floor format is `400 invalid_request`.
    ///
    /// There is no active `content_hash_format` until this very exchange selects
    /// one, so the value every party must read first cannot itself depend on the
    /// negotiation — the same reasoning that pins the `system/peer` identity
    /// entity to the floor (§4.5a item 1a). An UNSUPPORTED format is a different
    /// input: it is the pre-admission row at step 1
    /// (`unsupported_content_hash_format`) and never reaches this function.
    #[test]
    fn a_hello_authored_above_the_floor_is_invalid_request() {
        let remote = kp(3);
        let mut conn = responder();
        conn.set_local_advertisement(entity_hash::HASH_ALGORITHM_SHA384, KeyType::Ed25519.label());
        let mut h = good_hello(&remote);
        h.hash_formats = vec!["ecfv1-sha384".to_string(), "ecfv1-sha256".to_string()];

        // SHA-384 is a format this responder supports and advertises first — so
        // nothing about the FORMAT is unsupported here. It is still refused,
        // because `hello` is pinned to the floor regardless.
        assert_eq!(
            hello_pair(&mut conn, &h, entity_hash::HASH_ALGORITHM_SHA384).unwrap_err(),
            (400, "invalid_request".to_string()),
            "0.8.3.14: a `hello` in a SUPPORTED non-floor format is step 4, not \
             step 1 — the remedy is 're-author at the floor', not 'advertise \
             another format'"
        );

        // Control: the same peer, the same advertised preference for SHA-384,
        // and a floor-authored hello — accepted, and the negotiated active
        // format is SHA-384. The pin is on the HELLO, never on the connection.
        assert!(
            hello_pair(&mut conn, &h, FLOOR).is_ok(),
            "control: the floor-authored hello is accepted"
        );
        assert_eq!(
            conn.active_hash_format,
            entity_hash::HASH_ALGORITHM_SHA384,
            "and the connection still negotiates UP to SHA-384 — pinning the \
             hello does not pin the connection"
        );
    }

    /// §4.7 step 7 `[MUST]` (0.8.3.16) — a `peer_id` declaring a `hash_type`
    /// this peer does not implement is **`400 unsupported_key_type`**, and
    /// `invalid_request` only if it does not decode.
    ///
    /// 0.8.3.16's rule is that an **address** — a value the protocol dispatches
    /// on or dereferences — is refused with the table's unsupported code for the
    /// code it names, not with the malformed-request catch-all. This tree
    /// answered `invalid_request` for every `hash_type` fault, because
    /// `PeerId::validate` collapsed it into `InvalidPeerId` and the connect path
    /// mapped that to the catch-all.
    #[test]
    fn a_peer_id_hash_type_this_peer_does_not_implement_is_unsupported_key_type() {
        let remote = kp(4);
        let digest = remote.peer_id().decode().unwrap().digest;

        // An Ed25519 peer-id re-spelled with hash_type 0x02 — unallocated. The
        // key type (0x01) is supported, which is the point: a diagnostic naming
        // the key type would send the operator after the wrong field.
        let reserved_ht =
            entity_crypto::synthesize_peer_id_for_fixture(KeyType::Ed25519.byte(), 0x02, &digest);
        let mut h = good_hello(&remote);
        h.peer_id = reserved_ht.as_str().to_string();
        assert_eq!(
            hello_pair(&mut responder(), &h, FLOOR).unwrap_err(),
            (400, "unsupported_key_type".to_string()),
            "0.8.3.16: an unallocated `hash_type` in a `peer_id` is a KEY-TYPE \
             fact at step 7, not structure at step 4"
        );

        // An ALLOCATED hash_type the declared key type does not accept: Ed448 in
        // identity form (§1.5 pins Ed448 to SHA-256-form — its 57-byte key does
        // not fit the identity shape). Same code: it is a form we do not
        // implement.
        let wrong_pair_ht =
            entity_crypto::synthesize_peer_id_for_fixture(KeyType::Ed448.byte(), 0x00, &digest);
        let mut h = good_hello(&remote);
        h.peer_id = wrong_pair_ht.as_str().to_string();
        h.key_types = vec!["ed25519".to_string()];
        assert_eq!(
            hello_pair(&mut responder(), &h, FLOOR).unwrap_err(),
            (400, "unsupported_key_type".to_string()),
            "an allocated `hash_type` the `key_type` does not accept is the same \
             fact and the same code"
        );

        // The discriminator: a value that does not decode AS a peer-id is
        // structure. Without this row the test is satisfied by a peer that
        // answers `unsupported_key_type` to every malformed peer-id, which
        // inverts 0.8.3.16's own exception.
        let mut h = good_hello(&remote);
        h.peer_id = "0O0O-not-base58-at-all".to_string();
        assert_eq!(
            hello_pair(&mut responder(), &h, FLOOR).unwrap_err(),
            (400, "invalid_request".to_string()),
            "0.8.3.16: `invalid_request` ONLY if it does not decode"
        );

        // And a peer-id that decodes, in a form we implement, whose DIGEST
        // length contradicts that form: **step 7, the same code** (X-6). The
        // digest length is part of the form §1.5 declares for the `key_type`,
        // and §7.4's `decode_peer_id` deliberately does not test it — so there
        // is nothing structurally wrong with the value, only its form.
        let short_digest =
            entity_crypto::synthesize_peer_id_for_fixture(KeyType::Ed25519.byte(), 0x00, &[1u8; 8]);
        let mut h = good_hello(&remote);
        h.peer_id = short_digest.as_str().to_string();
        assert_eq!(
            hello_pair(&mut responder(), &h, FLOOR).unwrap_err(),
            (400, "unsupported_key_type".to_string()),
            "a digest length contradicting the declared form is a KEY-TYPE fact at step 7 \
             (X-6) — this row asserted `invalid_request` and that was the defect"
        );
    }

    /// ⭐ **`C-8` / `X-4` — the INITIATOR checks the response `hello`'s
    /// `peer_id` form `[MUST]`.**
    ///
    /// ⚠ **No conformance vector reaches this, at any seat, and that is a fact
    /// about the harness rather than the rule**: every probe in the cohort
    /// dials, so no initiator is ever under test. `C-8` needs a responder-side
    /// harness and nobody has one — *authored, not yet exercised*. So this test
    /// drives the predicate directly, which is the honest thing a same-side
    /// suite can do here, and it is the only gate the rule has.
    ///
    /// ⛔ **Both of this repo's initiators checked NOTHING — not the form, and
    /// not that the value decodes** — so the bare-garbage row below is not a
    /// hypothetical: a responder could hand us any text string and we would
    /// carry it as a remote identity, and every later identity comparison
    /// against it is undefined. `0.8.3.24`: *"A rule only one end of a
    /// handshake checks lets two permissive peers agree on a defect."*
    #[test]
    fn a_non_canonical_response_hello_peer_id_fails_the_handshake() {
        let ok = kp(11).peer_id().as_str().to_string();
        assert!(
            check_response_hello_peer_id(&ok).is_ok(),
            "a canonical Ed25519 identity-form peer-id is accepted"
        );

        // A declared-form ML-DSA-65 responder id: a peer-id on every peer
        // (`X-5`), even though we cannot verify the algorithm. This row is here
        // because the obvious implementation of this check — `classify_form` —
        // would reject it and refuse a conformant responder.
        let mldsa = entity_crypto::synthesize_peer_id_for_fixture(0x03, 0x01, &[0x5au8; 32])
            .as_str()
            .to_string();
        assert!(
            check_response_hello_peer_id(&mldsa).is_ok(),
            "the initiator's check is §1.5's FORM question, not a local-support one — \
             refusing an allocated declared-form id here would make us unable to \
             complete a handshake with a conformant ML-DSA-65 peer"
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
                "{label}: the initiator MUST treat the handshake as failed — it recorded \
                 this as a remote identity before X-4"
            );
        }
    }

    /// `C-16` / `X-6` on the exact wire value go measured: a `hello` whose
    /// `peer_id` is `Base58(01 00 ‖ 33 B)` — an Ed25519 identity-form prefix
    /// with a **33-byte** digest where the declared form fixes 32.
    ///
    /// ⚠ **Three seats, three answers, and no vector until `C-16`.** go
    /// **completed the handshake** on this input (`766d51c`), py completes it
    /// too (go's `-e` §3 measured `200`), and we refused it at step 4 with
    /// `invalid_request`. The value is one byte away from valid and every
    /// same-side round-trip in the cohort passed, because no seat constructs
    /// one: only a hostile or buggy initiator does, and nothing was probing it.
    #[test]
    fn wrong_length_hello_peer_id_is_step_7() {
        let remote = kp(7);
        let thirty_three = [9u8; 33];
        let pid = entity_crypto::synthesize_peer_id_for_fixture(
            KeyType::Ed25519.byte(),
            0x00,
            &thirty_three,
        );
        let mut h = good_hello(&remote);
        h.peer_id = pid.as_str().to_string();

        assert_eq!(
            hello_pair(&mut responder(), &h, FLOOR).unwrap_err(),
            (400, "unsupported_key_type".to_string()),
            "§4.7 step 7: a 33-byte Ed25519 digest DECODES (§7.4 checks Base58, the varints \
             and non-emptiness, not the form), so it is a peer-id-shaped value in a form \
             §1.5 does not admit — never `invalid_request`, and never admitted"
        );
    }

    /// §4.7 step 4 `[MUST]` (0.8.3.14) — an **absent `nonce` field** is
    /// structure, `400 invalid_request`, and specifically NOT the
    /// `401 invalid_nonce` row it also matches.
    ///
    /// Two rows of §4.7 reach this one input and the revision picks step 4,
    /// because the remedies differ: *send the field* versus *reconnect and
    /// answer the challenge you were issued*. What this tree emitted was neither
    /// — `MissingField` carries no registry entry, so it surfaced as the CALL
    /// SITE's default code, which on the authenticate path is
    /// `authentication_failed`: the pair `(400, authentication_failed)`, in no
    /// row of the table, telling a caller its credentials failed when they were
    /// never examined.
    #[test]
    fn an_absent_nonce_field_is_structure_not_the_invalid_nonce_row() {
        let remote = kp(5);
        let mut conn = responder();
        let h = good_hello(&remote);
        hello_pair(&mut conn, &h, FLOOR).expect("the hello leg must succeed");

        // An authenticate with every field but `nonce`.
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("key_type"),
                entity_ecf::text(KeyType::Ed25519.label()),
            ),
            (
                entity_ecf::text("peer_id"),
                entity_ecf::text(remote.peer_id().as_str()),
            ),
            (
                entity_ecf::text("public_key"),
                entity_ecf::Value::Bytes(remote.public_key_bytes()),
            ),
        ]));
        let auth_entity = Entity::new_with_format(TYPE_AUTHENTICATE, data, FLOOR).unwrap();
        let exec = build_connect_execute("no-nonce-field", "authenticate", &auth_entity).unwrap();
        let err = conn
            .process_authenticate(&Envelope::new(exec))
            .expect_err("an authenticate with no nonce field must be refused");
        assert_eq!(
            (
                err.wire_status_code(),
                err.wire_error_code().unwrap_or("<no registry code>")
            ),
            (400, "invalid_request"),
            "0.8.3.14: *'An absent `nonce` field is structure, step 4'* — and \
             not `(400, authentication_failed)`, which is the pair this tree \
             emitted and which appears in no row of §4.7"
        );
    }

    /// §4.6 Hardening `[MUST]` (0.8.3.14) — **an admitted `authenticate`
    /// consumes the live nonce whether it is accepted or refused**, and the
    /// no-live-nonce arm then answers `401 invalid_nonce` **before** step 0.
    ///
    /// One proof attempt per issued challenge. The second `authenticate` below
    /// is byte-for-byte VALID — correct nonce, correct signature, correct
    /// identity binding — and must still be refused, which is the only way to
    /// see that the first refusal spent the challenge. Before this landed, a
    /// caller could grind signature attempts against one issued nonce
    /// indefinitely, on a connection the responder was holding open for it.
    ///
    /// The ordering half is in the same test because the two are one mechanism:
    /// the refusal must be `401 invalid_nonce` and NOT step 0's
    /// `unsupported_key_type`, even when the retry also carries an unsupported
    /// key type — a connection with no live nonce has no value of any field that
    /// makes the frame runnable, so **state precedes content** (§4.7).
    #[test]
    fn a_refused_authenticate_consumes_the_nonce_and_the_retry_is_invalid_nonce() {
        let remote = kp(6);
        let mut conn = responder();
        hello_pair(&mut conn, &good_hello(&remote), FLOOR).expect("the hello leg must succeed");
        let issued = conn.local_nonce.clone();
        assert!(
            conn.has_live_nonce(),
            "the hello response issued a challenge"
        );

        // Attempt 1: refused at §4.6 step 1 — a nonce that is PRESENT and wrong.
        let wrong =
            build_authenticate_envelope(&remote, &[0xABu8; 32], FLOOR).expect("authenticate");
        let err = conn
            .process_authenticate(&wrong)
            .expect_err("a mismatched nonce is refused");
        assert_eq!(
            (
                err.wire_status_code(),
                err.wire_error_code().unwrap_or("<none>")
            ),
            (401, "invalid_nonce"),
            "a live nonce exists and the presented one differs — §4.6 step 1's \
             COMPARISON arm, which keeps its place after step 0"
        );
        assert!(
            !conn.has_live_nonce(),
            "0.8.3.14: the refused attempt CONSUMED the challenge — this is the \
             assertion the mechanism rests on"
        );

        // Attempt 2: a perfectly valid authenticate against the issued nonce.
        // It must still be refused, by STATE.
        let valid = build_authenticate_envelope(&remote, &issued, FLOOR).expect("authenticate");
        let err = conn
            .process_authenticate(&valid)
            .expect_err("the challenge is spent; a second proof attempt is refused");
        assert_eq!(
            (
                err.wire_status_code(),
                err.wire_error_code().unwrap_or("<none>")
            ),
            (401, "invalid_nonce"),
            "one proof attempt per issued challenge. A VALID authenticate is \
             refused here, which is what distinguishes consumption from a \
             comparison that happens to fail"
        );
        assert_ne!(
            conn.state,
            ConnectionState::Established,
            "and the connection is dead to the handshake — the caller reconnects"
        );

        // The control, and it is the half a mutation survives on: the FIRST
        // authenticate on a freshly-issued challenge establishes. Consuming the
        // nonce one step too early — before the state arm, or at `hello` —
        // satisfies every row above and breaks every handshake.
        let mut fresh = responder();
        hello_pair(&mut fresh, &good_hello(&remote), FLOOR).expect("hello");
        let nonce = fresh.local_nonce.clone();
        let good = build_authenticate_envelope(&remote, &nonce, FLOOR).expect("authenticate");
        fresh
            .process_authenticate(&good)
            .expect("control: the first attempt on a live challenge establishes");
        assert_eq!(fresh.state, ConnectionState::Established);
    }

    // --- §4.7 step 4: `hello.timestamp` (§3.8, §4.6; 0.8.3.22) ---

    /// Build a hello entity from raw map entries, so a probe can author the
    /// shapes `HelloData::to_entity` deliberately cannot — an absent
    /// `timestamp`, or one that is not an unsigned integer.
    ///
    /// ⚠ **A test that can only build conformant input cannot measure a
    /// required-member check.** That is precisely how this member went
    /// missing: every rust test drove `HelloData`, whose `Option` made the
    /// omission representable and invisible at once.
    fn hello_entity_with_timestamp(
        remote: &IdentityKeypair,
        timestamp: Option<entity_ecf::Value>,
    ) -> Entity {
        let mut entries = vec![
            (
                entity_ecf::text("nonce"),
                entity_ecf::Value::Bytes(vec![9u8; 32]),
            ),
            (
                entity_ecf::text("peer_id"),
                entity_ecf::text(remote.peer_id().as_str()),
            ),
            (
                entity_ecf::text("protocols"),
                entity_ecf::Value::Array(vec![entity_ecf::text("entity-core/1.0")]),
            ),
            (
                entity_ecf::text("hash_formats"),
                entity_ecf::Value::Array(vec![entity_ecf::text("ecfv1-sha256")]),
            ),
            (
                entity_ecf::text("key_types"),
                entity_ecf::Value::Array(vec![
                    entity_ecf::text("ed25519"),
                    entity_ecf::text(remote.key_type().label()),
                ]),
            ),
        ];
        if let Some(ts) = timestamp {
            entries.push((entity_ecf::text("timestamp"), ts));
        }
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(entries));
        Entity::new(TYPE_HELLO, data).unwrap()
    }

    fn drive_hello(conn: &mut Connection, entity: &Entity) -> Result<(), (u32, String)> {
        let exec = build_connect_execute("ts-probe", "hello", entity).unwrap();
        conn.process_hello(&Envelope::new(exec))
            .map(|_| ())
            .map_err(|e| {
                (
                    e.wire_status_code(),
                    e.wire_error_code().unwrap_or("<no registry code>").into(),
                )
            })
    }

    /// ⭐ **The responder half of `0.8.3.22`** — and the half that keeps this
    /// cohort honest, not just this peer conformant.
    ///
    /// `entity-browser-rust` found the sender half live: a real browser
    /// dialling a real `entity-core-go` peer, refused `400 invalid_request` at
    /// `hello` because rust emitted no `timestamp`
    /// (`ROUTING-2026-10-02-a-entity-core-rust-every-rust-peer-is-refused-by-go-at-hello-and-rust-is-the-only-seat-of-three-that-omits-the-member`).
    ///
    /// ⛔ **Fixing only the sender would have left the blind spot in place.**
    /// rust↔rust passed in both directions *because* our responder did not
    /// enforce the member either — a missing required member is invisible to a
    /// cohort uniformly permissive about it. The three rows are go's own cases,
    /// taken as offered.
    #[test]
    fn hello_timestamp_is_a_required_unsigned_integer() {
        let remote = kp(2);

        // Row 1 — absent. The live shape: rust's own hello until this commit.
        assert_eq!(
            drive_hello(
                &mut responder(),
                &hello_entity_with_timestamp(&remote, None)
            )
            .unwrap_err(),
            (400, "invalid_request".to_string()),
            "§3.8 declares `timestamp` without `optional: true`, so absent is \
             §4.7 step 4 — the exact input go @ 0d70141 refuses and every \
             core-rust peer was sending"
        );

        // Row 2 — present and not an unsigned integer.
        assert_eq!(
            drive_hello(
                &mut responder(),
                &hello_entity_with_timestamp(&remote, Some(entity_ecf::text("1700000000000")))
            )
            .unwrap_err(),
            (400, "invalid_request".to_string()),
            "step 4 covers `any declared field not of its declared type`, not \
             only absence"
        );

        // Row 2b — a NEGATIVE integer is also not an unsigned one. Separate
        // from row 2 because it decodes as an integer and only fails at the
        // signedness, which a `as_integer()`-only check would admit.
        assert_eq!(
            drive_hello(
                &mut responder(),
                &hello_entity_with_timestamp(&remote, Some(entity_ecf::integer(-1)))
            )
            .unwrap_err(),
            (400, "invalid_request".to_string()),
            "`unsigned` is part of the declared type"
        );

        // ⛔ Row 3 — **a year-stale timestamp is ACCEPTED**, and this is the
        // row a skew check silently fails. §4.6: *"a responder MUST NOT refuse
        // a `hello` for its value, including for clock skew, and it is not an
        // anti-replay input."* The anti-replay mechanism is the nonce. A
        // responder that grows a freshness window here breaks every peer with
        // a wrong clock and buys nothing.
        let stale = hello_timestamp_now().saturating_sub(365 * 24 * 60 * 60 * 1000);
        drive_hello(
            &mut responder(),
            &hello_entity_with_timestamp(&remote, Some(entity_ecf::uinteger(stale))),
        )
        .expect("a stale timestamp is informational and MUST be accepted (§4.6)");

        // Row 4 — zero, the other value a presence check can confuse with
        // absence. go's own note: a bare `uint64` struct field collapses the
        // two, which is why go reads presence from the params map.
        drive_hello(
            &mut responder(),
            &hello_entity_with_timestamp(&remote, Some(entity_ecf::uinteger(0))),
        )
        .expect("0 is a present unsigned integer, not an absent member");
    }

    /// The sender half: what we put on the wire actually carries the member.
    ///
    /// Driven over the ENCODED entity rather than over the struct, because the
    /// defect was in `to_entity`'s `if let Some(ts)` — the struct held the
    /// right intent on paper at every site and the key never reached the map.
    #[test]
    fn an_emitted_hello_carries_the_timestamp_member() {
        let remote = kp(2);
        let entity = good_hello(&remote).to_entity().unwrap();
        let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
        let ts = value
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("timestamp"))
            .map(|(_, v)| v.clone())
            .expect("every hello we emit carries `timestamp` (§3.8, 0.8.3.22)");
        let n = ts
            .as_integer()
            .and_then(|i| u64::try_from(i).ok())
            .expect("and it is an unsigned integer, so a go/py responder admits it");
        assert!(
            n > 1_600_000_000_000,
            "a plausible ms-epoch value, not a placeholder: got {n}"
        );

        // Round-trips through our own strict parser — the symmetry go's
        // responder measures when a rust peer dials it.
        assert_eq!(HelloData::from_entity(&entity).unwrap().timestamp, n);
    }
}

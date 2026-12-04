//! Per-connection handshake + message loop.

use std::collections::HashMap;
use std::sync::Arc;

use crate::transport::Connection as TransportConnection;
use crate::{PeerError, PeerShared};
use entity_entity::{EntityUri, Envelope};
use entity_handler::{
    ExecuteFn, ExecuteOptions, HandlerContext, HandlerError, STATUS_AUTH_FAILED,
    STATUS_BAD_REQUEST, STATUS_CONFLICT, STATUS_FORBIDDEN, STATUS_INTERNAL_ERROR, STATUS_NOT_FOUND,
    STATUS_NOT_SUPPORTED, STATUS_PAYLOAD_TOO_LARGE, STATUS_RATE_LIMITED,
};
use entity_protocol::{
    build_error_response, build_execute_response, build_execute_response_with_included, Connection,
};
use entity_wire::{
    decode_envelope, encode_envelope, read_frame, write_frame, DEFAULT_MAX_FRAME_SIZE,
};

/// Put a **§4.11 pre-admission refusal** on the wire (0.8.2.25).
///
/// A pre-admission refusal is the refusal of an inbound frame *before it becomes
/// an admitted request*, so §4.9(c)'s deliver-or-signal rule — scoped to *"every
/// request the peer admits"* — reaches none of them, and §4.11 states the
/// obligation separately:
///
/// > A peer that refuses a frame pre-admission **MUST** put a coded
/// > EXECUTE_RESPONSE on the wire, correlated by `request_id` where the id is
/// > available and otherwise as a best-effort coded frame carrying no
/// > correlation. Whether the peer closes afterwards is its own choice.
///
/// # ⛔ One function, because the class had FIVE homes and FOUR strengths
///
/// That is the finding 0.8.2.25 is built on: §4.6 forbade the bare close, §5.2a
/// forbade the drop *and* the close, §4.10(a) permitted the close, §3.3
/// **required** it with no coded frame at all, and the framing arm was stated
/// nowhere — three of them giving the same reason in nearly the same words, none
/// cross-referencing another, and three independent implementations producing
/// three different caller-observable answers to one input. **Patching the
/// instances is what produced the divergence**, so the emission lives here once
/// and every arm calls it. A `match` arm that hand-rolls its own refusal is a
/// second copy, and a second copy is how the four strengths happened.
///
/// # The code belongs to the CAUSE, not to the class
///
/// Callers pass `(status, code)`; this function has no opinion on them and must
/// not acquire one. §4.11 is explicit that a single code for the class *"would
/// answer an honest caller under the wrong reason and send them to the wrong
/// layer"* — `413` says shrink the payload, `400 invalid_request` says fix the
/// bytes, `400 hash_mismatch` says re-key the `included` map, `401` says
/// re-authenticate. Four remedies.
///
/// # Best-effort, and the failure mode is deliberate
///
/// Goes out through the serial writer channel like every other response on this
/// connection — the socket is owned by the writer task. A closed channel means
/// the writer is already gone, i.e. the connection is over, and there is nothing
/// to answer to; a failure to *build* the envelope likewise leaves nothing to
/// send. Both are swallowed on purpose: this is the best-effort half of §4.11,
/// and a refusal that panicked while refusing would be worse than the drop it
/// replaces.
/// ⛔ **§3a's ONE SIGNER at this seat — every response that crosses a wire goes
/// through here `[MUST]`** (carried-request proposal DRAFT 3 §3a, ruled
/// 2026-10-15).
///
/// > *"Every EXECUTE_RESPONSE is signed by its responder, with a
/// > `system/signature` over the response's content hash in `included` … and
/// > carries `request`, the content hash of the EXECUTE it answers."*
///
/// ⭐ **The bypasses are the defect, not the signing.** go built §3a at its
/// dispatcher and then found **five** reply paths that never reached it — its
/// `503 session_closing` and four the connection reader builds itself — and
/// over `plain` a caller discards every one of them, so each was a wait run out
/// to its deadline rather than an answer. `every_response_this_peer_sends_is_signed`
/// is the sweep that keeps this function's callers the whole set.
///
/// `request` is `Some` wherever the frame being answered could be named, and
/// `None` in exactly two cases (F112, F114): §4.11's uncorrelated refusal, and
/// a refusal of a root that did not decode, which carries `request_id` alone.
///
/// ⚠ **Best-effort on failure, like the rest of the refusal path.** A signing
/// failure would mean the keypair could not sign its own bytes; answering
/// unsigned is strictly better than answering nothing, and the counterpart's
/// own §3a test is what decides what to do with it.
///
/// ⛔ **`format` is the connection's active `content_hash_format`, the floor
/// before negotiation** (§4.5a items 1 and 1b). It was the home — a SHA-384
/// home negotiated down to SHA-256 signed every response at `0x01` (go `-22-d`,
/// `response_framing_under_the_active_format`, G-22d-1). Read it off the
/// `Connection` / `AuthenticatedSession`, never `default_hash_format()`; the one
/// home caller is `http`, which negotiates nothing.
pub(crate) fn sign_outbound_response(
    shared: &PeerShared,
    resp: Envelope,
    request: Option<entity_hash::Hash>,
    format: u8,
) -> Envelope {
    match entity_protocol::sign_response(
        &shared.keypair,
        shared.identity_hash,
        resp.clone(),
        request,
        format,
    ) {
        Ok(signed) => signed,
        Err(e) => {
            tracing::warn!(error = %e, "§3a: could not sign a response; sending it unsigned");
            resp
        }
    }
}

/// ⛔ **THE `request` VALUE A RESPONDER MAY ISSUE — the ENVELOPE's name, and
/// `None` wherever §3a cannot establish it** (carried-request DRAFT 6 §3a,
/// `entity-core-protocol` `96de1da`).
///
/// One line of indirection on purpose: every naming site in this crate goes
/// through here, so *what the name is* is decided in `entity_wire` and *that
/// every site asks for it the same way* is visible in one grep.
///
/// ⛔ **THIS WITHDRAWS F117, WHICH THIS TREE SHIPPED THE DAY BEFORE
/// (`b858d60`).** DRAFT 4 named a refused frame by **the root's recomputed
/// hash**, *"whatever it is refused for"*. DRAFT 6 withdraws that: the root's
/// hash **does not cover `included`**, and `included` carries what decides the
/// answer — the author's signature and the signatures on its capability chain.
/// **Two envelopes with one root can earn different answers** (F120), so the
/// name must be the envelope's.
///
/// ⭐ **The attack F117's rule left open, which is why this is not churn.** Over
/// `plain`, or through a carrier on any binding, someone writes a copy of the
/// caller's request R with the author's signature altered. The responder's
/// signed `401` names the same root, so under F117 it names R — it arrives
/// first, the caller accepts it, and discards R's real answer as already
/// answered. **The caller reads *refused* for a request that ran.**
///
/// ⚠ **`None` is now the common case among refusals, and `None` means the
/// refusal ENDS NOTHING.** Every shape that fails §3a's test can be made from an
/// honest request by anyone on the path, so naming one is handing an on-path
/// party the power to end a wait it could not answer. A caller treats a no-name
/// refusal as information; the request stays outstanding to its deadline
/// (`recv_timeout`). **That is the safety half, and it is deliberately more
/// expensive for a broken sender** (§12c names the cost).
///
/// ⚠ **The `request_id`-only match is GONE with it** — see
/// [`entity_protocol::ResponseRejection::NoName`]. Nothing is matched by
/// `request_id` alone, because a `request_id` is bound to nothing the responder
/// judged.
pub(crate) fn established_name(envelope: &entity_entity::Envelope) -> Option<entity_hash::Hash> {
    entity_wire::established_envelope_name(envelope)
}

/// [`established_name`] for a frame whose envelope did not decode.
///
/// ⛔ **Always `None`, and it is a function rather than a literal so the rule
/// has a home.** A frame that did not decode is one of F118's/F121's shapes — a
/// non-canonical envelope, an undefined wrapper key, a mis-keyed `included`
/// entry, a hash that does not bind or a format we do not run — and §3a gives
/// **every one of them no name**. Before DRAFT 6 this site answered
/// `no_name_for_undecoded_frame()`, which is exactly the value an on-path party
/// could reproduce from an honest request.
///
/// ⚠ **Kept as a named call at each such site instead of deleting the argument**
/// so that a reader sees a decision was made, and so the sites stay greppable
/// against the next revision. A bare `None` at four call sites is indis-
/// tinguishable from an argument nobody thought about.
pub(crate) fn no_name_for_undecoded_frame() -> Option<entity_hash::Hash> {
    None
}

/// ⛔ **A RESPONSE IS NEVER ANSWERED — a frame whose ROOT TYPE is an
/// EXECUTE_RESPONSE is DISCARDED AND COUNTED, whatever it failed `[MUST]`**
/// (§3.3; §6.5's *"A frame whose root type is
/// `system/protocol/execute/response` and that fails any arm above is DISCARDED
/// and counted, never answered"*; `0.8.3.29` §1.1).
///
/// ⛔ **This seat answered them, and go's validator is what said so**
/// (`session_fold_response_never_answered`: *"the next frame (400
/// hash_mismatch) does not answer the follow-up — a response was answered"*).
/// Every §4.11 refusal site emitted a coded frame on the frame's own cause
/// without ever asking what the frame's root was — so a response-typed frame
/// that failed the boundary drew a coded EXECUTE_RESPONSE **back at its
/// sender**.
///
/// ⭐ **Why that is worth a rule rather than a tidy-up: it is an amplifier and
/// a loop.** Two peers each answering the other's refusal exchange frames until
/// one closes; and a third party can forge a response-typed frame from either
/// peer's address and get a signed refusal sent to the other. Neither needs any
/// authority, because the boundary is below authority.
///
/// ⚠ **Best-effort on the ROOT TYPE, and the direction of the uncertainty is
/// stated:** `decode_envelope_root` walks extents and reads one field, so it
/// survives the causes that defeat the full decoder — but a frame broken badly
/// enough that no root type is readable is not *known* to be a response, and is
/// answered. §3.3 scopes its rule to a frame *"that decodes as CBOR, whose root
/// `type` is `system/protocol/execute/response`"*, so that is the same line.
fn discard_rather_than_answer(shared: &PeerShared, frame: &[u8], why: &str) -> bool {
    let is_response = entity_wire::decode_envelope_root(frame)
        .map(|root| root.entity_type == entity_types::TYPE_EXECUTE_RESPONSE)
        .unwrap_or(false);
    if is_response {
        let n = shared
            .discarded_response_frames
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        tracing::warn!(
            discarded_total = n,
            cause = %why,
            "§3.3: a response-typed frame failed the receive boundary — DISCARDED and              counted, never answered. A peer receiving these is being probed"
        );
    }
    is_response
}

#[allow(clippy::too_many_arguments)]
fn send_preadmission_refusal(
    resp_tx: &tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    shared: &PeerShared,
    request: Option<entity_hash::Hash>,
    request_id: &str,
    status: u32,
    code: &str,
    message: &str,
    format: u8,
) {
    if let Ok(resp) = build_error_response(request_id, status, code, message) {
        // §3a: a refusal is a response, and is signed like any other.
        let signed = sign_outbound_response(shared, resp, request, format);
        let _ = resp_tx.send(encode_envelope(&signed));
    }
}

/// The §4.11 refusal for the **pre-`Established`** phase, written straight at
/// the socket (0.8.2.25).
///
/// Same obligation, different plumbing, and the difference is why this exists as
/// a second function rather than a second copy of the emission. The serial
/// writer task — and therefore `resp_tx` — is only created once the handshake
/// completes, so the two hello/authenticate frame reads have nothing to send
/// through and must write the half they own directly. Everything a caller
/// decides is still `(status, code)`.
///
/// ⚠ **The handshake frames are in the class.** §4.11's table lists the
/// connect-auth arm as a member (§4.6: *"a bare close is non-conformant"*), and
/// a frame that does not decode at all is the same class one step earlier — the
/// initiator is mid-handshake, so a silent EOF reads to it as *"this peer is
/// down"* rather than *"your hello was malformed"*. Both of these sites
/// bare-closed until 0.8.2.25.
///
/// Arm (f) does not arise here: pre-`Established` there are no admitted requests
/// to destroy, so the caller closes afterwards and §4.11 leaves that to it.
///
/// ⛔ **Then it closes the refused session, and the write is inside that
/// session's deadline** (0.8.4 §4.2; go `-03-a` R-03a-1) — `decided` is when
/// the refusal was decided, and `preauth::close_refused` counts from it.
#[allow(clippy::too_many_arguments)]
async fn write_preadmission_refusal(
    writer: &mut crate::session_link::SessionWriter,
    reader: &mut crate::session_link::SessionReader,
    slot: &crate::preauth::PreauthSlot,
    decided: web_time::Instant,
    shared: &PeerShared,
    request: Option<entity_hash::Hash>,
    request_id: &str,
    status: u32,
    code: &str,
    message: &str,
    format: u8,
) {
    let frame = build_error_response(request_id, status, code, message)
        .ok()
        // §3a, on the pre-establishment half too. ⚠ **This is one of the four
        // reader-level paths go found unsigned**: a counterpart mid-handshake
        // that discards it learns nothing until its own deadline, which is
        // exactly the silence §4.11 exists to remove.
        .map(|resp| encode_envelope(&sign_outbound_response(shared, resp, request, format)));
    crate::preauth::close_refused(writer, reader, slot, decided, frame.as_deref()).await;
}

/// The `(status, code)` §4.11 assigns a [`entity_wire::WireError`] arising at a
/// frame read or an envelope decode — the class's two mechanical arms.
///
/// Shared by the handshake sites and the message loop so the two phases cannot
/// answer the same bytes differently, which is the intra-implementation form of
/// the very divergence §4.11 was written to close. `IncludedKeyMismatch` is
/// deliberately **absent**: §5.2a's arm is only reachable post-handshake and
/// carries a real `request_id`, so it is answered at its own site with the
/// correlation this function cannot supply.
fn preadmission_disposition(e: &entity_wire::WireError) -> (u32, &'static str) {
    match e {
        // §4.10(a). Detected at the length prefix — nothing was buffered.
        entity_wire::WireError::FrameTooLarge { .. } => {
            (STATUS_PAYLOAD_TOO_LARGE, "payload_too_large")
        }
        // §4.11 arm (5a) — the **tag-policy** row (0.8.2.26 `DR-3`).
        //
        // ⚠ This arm is what the comment below used to deny. Pre-`.26` §4.11's
        // framing row read *"un-parseable, truncated or **non-canonical**
        // CBOR"* and then forbade `non_canonical_ecf` on it by name, so one
        // input satisfied two MUSTs incompatibly: a tag on a data field is
        // non-canonical, is detected at decode, and never becomes an Envelope.
        // `.26` partitions them instead of ranking them — **bytes that do not
        // decode at all** are the framing arm, **bytes that decode and carry a
        // forbidden tag** are §6.3's — and says the second *"is a
        // pre-admission refusal governed by this section's frame obligation
        // like any other member"*, which is why it routes through this same
        // function and not through a private emission.
        entity_wire::WireError::CborTag { .. } => (STATUS_BAD_REQUEST, "non_canonical_ecf"),
        // The rest of the same class — non-minimal integer, indefinite length,
        // keys out of §1.3 order, duplicate key, non-shortest float (§1.11; ECF
        // §9.2; 0.8.2.27, 0.8.3.23). The tag arm above was the only member this
        // tree refused until 0.8.3.23; these have been required since 0.8.2.27.
        entity_wire::WireError::NonCanonicalEcf { .. } => (STATUS_BAD_REQUEST, "non_canonical_ecf"),
        // ⛔ **A format code we do not run is its OWN code** (core §1.2;
        // carried-request DRAFT 7 `put` step 1). Until DRAFT 7 this reached the
        // `_` arm below as a flattened `CborDecode` and was answered
        // `invalid_request` — the right family, the wrong remedy, and §4.11's
        // rule is that this still counts as the wrong code. *Measured* at this
        // seat, not inherited from go's report: go had the neighbouring
        // non-minimal-varint shape wrong and this one right, and we were the
        // other way round.
        //
        // ⚠ **No width check on a code we do not run.** A reserved code's width
        // in the §1.2 table is an earmark that may be withdrawn, and `0x09` /
        // `0x0A`–`0x1F` have no width at all — so `0x02` with a 32-byte digest
        // is this code, not a length complaint. See `entity_wire::hash_from_wire`.
        entity_wire::WireError::UnsupportedContentHashFormat { .. } => {
            (STATUS_BAD_REQUEST, "unsupported_content_hash_format")
        }
        // §3.1's closed wrapper (F121). `invalid_request`, which is also the `_`
        // arm's answer — named explicitly because the variant exists to make the
        // REASON assertable, and a reader should not have to confirm that the
        // fallthrough happens to be right.
        entity_wire::WireError::ClosedWrapper { .. } => (STATUS_BAD_REQUEST, "invalid_request"),
        // ⛔ **§6.5's *Validate root entity hash* → `400 hash_mismatch`**
        // (`0.8.3.29`). It is a BOUNDARY cause now, so it reaches this
        // function; before the fold it was judged in `verify_request` and so
        // answered **after member types**, which meant a frame failing both
        // got `invalid_request`.
        //
        // ⚠ **Named rather than left to the `_` arm, and the `_` arm is why**:
        // it answers `invalid_request`, which is the right family and the
        // wrong code. §4.11: *a code merely in the right family is still the
        // wrong code, because the code selects the remedy.* The remedy here is
        // *recompute your root's hash*, not *your frame is broken*.
        entity_wire::WireError::RootHashMismatch { .. } => (STATUS_BAD_REQUEST, "hash_mismatch"),
        // §4.11's framing row, and the code is `invalid_request` **because the
        // bytes did not decode** — not merely because nothing else matched.
        // The neighbouring code `non_canonical_ecf` is the arm directly above:
        // `ENTITY-CBOR-ENCODING` §6.3 defines it for CBOR tag-policy
        // violations, and *"your bytes are truncated"* is not *"re-encode
        // without the tag."* The code selects the caller's remedy, so a code in
        // the right family is still the wrong code.
        _ => (STATUS_BAD_REQUEST, "invalid_request"),
    }
}

/// Handle a single connection: handshake then message loop.
///
/// Accepts any transport's Connection (TCP, WebSocket, memory, etc.).
/// The wire codec (read_frame/write_frame) works over any AsyncRead/AsyncWrite.
#[tracing::instrument(
    level = "debug",
    skip_all,
    fields(transport = conn.transport_type, remote = %conn.remote_addr),
)]
pub async fn handle_connection(
    conn: TransportConnection,
    shared: Arc<PeerShared>,
) -> Result<(), PeerError> {
    // §6.7.1's accept-side path starts here: the transport source of this
    // connection, captured before the halves are split out. It is scoped around
    // each dispatch below and is visible ONLY to `system/network`'s
    // observe-address — see `entity_network::accept_source` for why it is not a
    // HandlerContext field.
    #[cfg(feature = "network")]
    let accept_source_addr = conn.remote_addr.clone();
    // ── §4.0: the channel, before anything is a frame ──────────────────────
    //
    // ⛔ **Every connection begins with a channel, and this listener serves
    // whichever registered binding the first three bytes open** (§4.0's
    // contract; §4.0a's registry and the one document per binding under
    // `specs/channels/`; citation re-pointed at `0.8.3.29` §1.12 — it read
    // *"§4.0, 0.8.3.26"*).
    //
    // ⚠ **This comment used to say the listener served `ecs` and nothing
    // else, and that a second binding "would be a second listener".** It is
    // one listener: `0x16` is a TLS record and `"ECS"`/`"ECP"` differ at the
    // third byte, so the binding is readable off the stream and go's
    // `session.Accept` does exactly this. What a second *listener* would buy
    // is nothing, and it would make an address's binding a deployment fact
    // rather than a protocol one.
    //
    // ⚠ **And *"nothing crosses it in the clear"* is a fact about `ecs`, not
    // about the protocol** (`0.8.3.27`). §4.0a registers `plain` (C-0 and C-5
    // only). What still holds everywhere is the shape of the choice: an
    // address names its binding and **absent means `ecs`**, *"no bytes are
    // exchanged to choose a binding"* so a downgrade needs a forged address,
    // and *"a binding that is not secure is never a fallback"*.
    //
    // ⛔ **`plain` is served only because the operator said so** (§4.4 rule
    // 3) — `Accepting` carries that consent from the config and is the only
    // thing that can. `tls13` is secure and defaults on, matching go.
    //
    // ⛔ **A failure here closes with no byte** (§4.0): the opening is
    // pre-everything, and there is no key under which an answer could be
    // authenticated. That includes *"not an `ECS` 0x01 stream"* — which is
    // what a pre-`.26` peer dialling us now looks like, and `CH-R6`'s
    // four-byte check is the mirror of this at an old listener.
    //
    // ⛔ **§4.10 (e), (f) and (g) run from here — every byte of the session's
    // input from its first, the binding's exchange included** (`0.8.3.27`).
    // The slot is (e)'s; `decide_by` is (f)'s; the gauge counts (g) beneath the
    // binding, and the binding's exchange is part of what it counts. Each ends
    // the session with no byte. `crate::preauth` says what each declares.
    let source = crate::preauth::source_key(&conn.remote_addr);
    if !shared.handshake_rate.admit(&source) {
        return Err(PeerError::ConnectionError(format!(
            "§4.10(h): past the handshakes begun per second (from {source}); ended with no byte"
        )));
    }
    let slot = shared.preauth_slots.admit();
    let gauge = crate::preauth::PreauthGauge::armed();
    let decide_by = web_time::Instant::now() + crate::preauth::PRE_AUTH_DECISION_DEADLINE;
    let counted: Box<dyn tokio::io::AsyncRead + Unpin + Send> =
        Box::new(crate::preauth::Counted::new(conn.reader, gauge.clone()));
    let link = crate::preauth::within(
        &slot,
        decide_by,
        crate::session_link::respond_any_counted(
            counted,
            conn.writer,
            shared.config.accepting(),
            gauge.clone(),
        ),
    )
    .await??;
    let (mut reader, mut writer, binding) = (link.reader, link.writer, link.binding);

    // §4.1: a responder is never in `AwaitingHello` — it speaks first.
    //
    // ⛔ **The channel comes from the handshake that ran, never from a
    // literal** (K-1). `respond_any` returns it, so a listener serving three
    // bindings cannot author a proof naming the wrong one.
    let mut conn =
        Connection::for_session_on(shared.keypair.peer_id(), binding, true, link.channel);
    // §4.5: advertise this peer's negotiation surface (home format
    // preference order + key_type accept-set + own key_type for the
    // mutual-verifiability gate). `process_authenticate` resolves the active
    // `content_hash_format` from this against the initiator's declarations.
    conn.set_local_advertisement(
        shared.config.home_hash_format,
        shared.keypair.key_type().label(),
    );

    // --- §4.1: the responder's FIRST FRAME, unsolicited ---
    //
    // ⭐ **This write is the whole of `R-FLOW-1` on this side `[MUST]` (§4.1,
    // 0.8.3.26).** *"Immediately after `M2` the responder sends its first
    // frame — not an EXECUTE, and not a response — whose root is its `hello`
    // and whose `included` carries its `system/peer`, its `session-proof`
    // (`role: "responder"`) and the signature over it."* Pre-`.26` this
    // function's next act was a `read_frame` awaiting the initiator's `hello`
    // EXECUTE; the inversion is that the responder now identifies itself before
    // it has heard a word, and §4.7 makes the initiator authenticate it *"before
    // it identifies itself"*.
    //
    // ⚠ **It answers no request, so there is no `request_id` and no refusal
    // path.** A negotiation failure is the responder's refusal of
    // `authenticate` (§4.6 step 0), *"coded and explicit"* — which is why §4.6
    // step 0 and §4.7 steps 4–7 moved onto `authenticate` rather than staying
    // where a `hello` used to arrive.
    let first_frame = entity_protocol::build_responder_first_frame(
        &shared.keypair,
        &binding,
        &conn.own_hello(),
        // K-1: the binding this value came from. `conn.channel` is this peer's
        // own name for it, set by `Connection::for_session` — read from the
        // connection rather than written as a literal here, so a second binding
        // cannot ship a proof naming the first.
        &conn.channel,
    )
    .map_err(|e| PeerError::ConnectionError(format!("build the first frame: {}", e)))?;
    crate::preauth::within(
        &slot,
        decide_by,
        write_frame(&mut writer, &encode_envelope(&first_frame)),
    )
    .await?
    .map_err(|e| PeerError::ConnectionError(format!("write the first frame: {}", e)))?;

    // --- §4.6: receive authenticate → send the grant ---
    tracing::debug!("awaiting remote authenticate");
    // ⛔ **`-41-B` G1 (DRAFT 5, 6): before establishment only an
    // `authenticate` — by its `uri` and `operation` — is answered.** A frame
    // this read refuses (its size past §4.10(a), or bytes cut off mid-frame) is
    // refused before its `uri` and `operation` can be read, so it ends the
    // session with **no byte: no frame and no `CLOSE`**. This arm answered a
    // coded §4.11 refusal and a `CLOSE`; a `CLOSE` is a byte.
    let frame = match crate::preauth::within(
        &slot,
        decide_by,
        read_frame(&mut reader, DEFAULT_MAX_FRAME_SIZE),
    )
    .await?
    {
        Ok(f) => f,
        Err(e) => {
            return Err(PeerError::ConnectionError(format!(
                "read authenticate: {e} (ended with no byte, -41-B G1)"
            )));
        }
    };
    // ⛔ **§4.10(g), judged where the first frame ends** (`-42-A` DRAFT 6, go's
    // R-02d-1): every byte from the session's first through the `authenticate`'s
    // last and the protection after it in the unit its binding reads whole —
    // `ecs`'s message, `tls13`'s record, `plain`'s message — and none of what
    // that unit carries after it. Past the bound the session ends with no byte,
    // whatever the frame, and before anything reads its `uri`.
    //
    // ⚠ **A frame that is not an `authenticate` ends with no byte either way**,
    // so judging here, before the frame is classified, changes no answer for
    // one — and it is the only place the count is exact: nothing past this
    // unit has been read (the reader asks for a message only when the frame
    // still wants bytes), which is also DRAFT 6 §4.2's hold.
    let counted_bytes = crate::preauth::counted_through_the_authenticate(&gauge, &reader);
    if counted_bytes > crate::preauth::PRE_ESTABLISHMENT_BYTE_BOUND {
        return Err(PeerError::ConnectionError(format!(
            "§4.10(g): {counted_bytes} bytes before establishment through the first frame, past \
             {}; ended with no byte",
            crate::preauth::PRE_ESTABLISHMENT_BYTE_BOUND
        )));
    }
    // Decided from here on: no later byte counts, and a refusal's drain is not
    // (g)'s (DRAFT 5 K-02b-4).
    gauge.disarm();
    let auth_envelope = match decode_envelope(&frame) {
        Ok(e) => e,
        // ⛔ G1 (DRAFT 6): a frame past §4.10(d)'s nesting bound ends the
        // session with no byte, WHATEVER the frame — depth is judged before
        // `uri` and `operation` can be read, so a coded answer would depend on
        // how far a decoder had got. Every other frame that fails the
        // boundary is answered only if it is an `authenticate` (§4.11's scope
        // sentence; G1-c), read leniently off the raw bytes.
        Err(e)
            if entity_wire::is_nesting_bound_error(&e)
                || !raw_frame_is_authenticate(&frame, shared.keypair.peer_id().as_str()) =>
        {
            return Err(PeerError::ConnectionError(format!(
                "decode the first frame: {e} (not an answerable authenticate; ended with no \
                 byte, -41-B G1)"
            )));
        }
        Err(e) => {
            let (status, code) = preadmission_disposition(&e);
            // The frame arrived whole and did not decode as an envelope, so
            // the root cannot be named either (§3a, F114's second half: a
            // refusal names what it can, and here that is nothing).
            let decided = web_time::Instant::now();
            write_preadmission_refusal(
                &mut writer,
                &mut reader,
                &slot,
                decided,
                &shared,
                no_name_for_undecoded_frame(),
                "",
                status,
                code,
                &e.to_string(),
                conn.active_hash_format,
            )
            .await;
            return Err(PeerError::ConnectionError(format!(
                "decode authenticate: {}",
                e
            )));
        }
    };

    // ⛔ **Every pre-establishment refusal below is *answered, then drained and
    // closed* `[MUST]` (§4.2, §4.6; 0.8.3.26).** §4.2: *"A refused
    // `authenticate` is answered, then the responder drains and closes."* The
    // close is §4.0 step 2's `CLOSE`, not a dropped socket: a responder that
    // answers and drops reaches the counterparty as step 4's **truncation**,
    // whose outstanding requests fail `connection_broken` *"outcome unknown"*
    // rather than the *"not admitted"* §4.0's *What a caller learns* promises.
    //
    // ⚠ **It is sound to send `CLOSE` immediately here and only here**: nothing
    // has been admitted on this session yet — §4.2 admits only `authenticate`
    // and this frame was refused — so `CLOSE`'s assertion *"I hold no admitted,
    // unanswered request"* is true by construction. In the message loop it is
    // not, which is why the writer task sends it only once the response channel
    // has drained.
    //
    // ⛔ **And the drain is a DRAIN, ended only by DRAFT 6 §4.2's closed list**
    // (`preauth::close_refused`). This returned straight after `CLOSE`, so the
    // transport closed with the initiator's input unread and the kernel reset
    // it — go's R-02f-1, P4-b's teeth: *"connection reset by peer"* on the
    // probe's next write, at `ecs` and `tls13`.
    //
    // ⛔ **The refusal's write is inside the refused session's deadline**,
    // counted from the decision (0.8.4 §4.2; go `-03-a` R-03a-1): it was an
    // untimed `write_frame` here, before `close_refused` started the clock, so
    // an initiator that never read held the session open without end.
    //
    // ⛔ **§3a applies to these too** (carried-request DRAFT 3): a refused
    // `authenticate` is answered with a **signed** response naming the
    // `authenticate` it refuses. The inbound root has decoded by this point, so
    // there is always a request to name — unlike the two reader arms above.
    macro_rules! refuse_and_close {
        ($writer:expr, $refusal:expr) => {{
            let decided = web_time::Instant::now();
            // F117: the recomputed hash of the `authenticate` being refused.
            // §4.5a: the floor until `authenticate`'s step 6 negotiates.
            let signed = sign_outbound_response(
                &shared,
                $refusal,
                established_name(&auth_envelope),
                conn.active_hash_format,
            );
            let frame = encode_envelope(&signed);
            crate::preauth::close_refused($writer, &mut reader, &slot, decided, Some(&frame)).await;
        }};
    }

    // ⛔ **G1 (`-41-B` DRAFT 5): a frame that is not an `authenticate`, by its
    // `uri` and `operation`, ends the session with NO BYTE** — an authored
    // EXECUTE at a non-connect path, an EXECUTE_RESPONSE root, a connect whose
    // operation is not text, an implemented connect operation other than
    // `authenticate`, and an unimplemented one. That last settles `A-R14-1`
    // (`docs/SPEC-AMBIGUITIES.md`: §4.7 step 2's *"in any state"* `501`
    // against §4.2's silence) the way G1 rules it: before establishment only
    // an `authenticate` is answered. CE-1's three rungs, member types and the
    // `501` row below now judge only an `authenticate`.
    if !envelope_is_authenticate(&auth_envelope, shared.keypair.peer_id().as_str()) {
        return Err(PeerError::ConnectionError(
            "a frame that is not `authenticate` before establishment: ended with no byte \
             (§4.2, -41-B G1)"
                .into(),
        ));
    }

    // CE-1 (§4.2 / §5.2a, restated by 0.8.2.5): a frame that is not a connect
    // EXECUTE at all. FIRST, because it is the only one of these that looks at
    // the URI's AUTHORITY — the checks below read a re-qualified path and so
    // read `entity://{them}/system/protocol/connect` as our own connect
    // surface.
    if let Some(refusal) =
        pre_establishment_execute_refusal(&auth_envelope, shared.keypair.peer_id().as_str())
    {
        refuse_and_close!(&mut writer, refusal);
        return Err(PeerError::ConnectionError(
            "EXECUTE where authenticate was expected: the connection is not established".into(),
        ));
    }
    // ⛔ **§4.7 STEP 1a — MEMBER TYPES, BEFORE ESTABLISHMENT TOO `[MUST]`**
    // (`0.8.3.29`, D-1): *"Before establishment, a frame is an `authenticate`
    // when its `uri` and `operation` say so; every other member is judged by
    // member types, and an `authenticate` refused there is refused as this
    // section refuses an `authenticate`."*
    //
    // ⛔ **THIS WAS THE HOLE, AND ONLY GO'S VALIDATOR SAW IT.** The step was
    // wired into `dispatch_request_on_session`, which runs **exclusively
    // post-`Established`** — so the pre-establishment `authenticate`, the one
    // frame every session begins with, was never typed. go's
    // `session_amend_d1_authenticate_member_types` says it in one line: *"an
    // authenticate before establishment, audience: 1: answered 200, want 400
    // invalid_request (200 means the member was never judged)"* — a mistyped
    // `audience` on an `authenticate` **established the session**.
    //
    // ⚠ **Our own gate could not have caught it**, and that is the lesson
    // rather than the bug: `fold_refusal_order.rs` drives frames over an
    // ESTABLISHED session, because that is what a harness with a
    // `RemoteConnection` can do. The pre-establishment leg has one frame and no
    // caller to answer with, so every row we can write for it is a handshake
    // row — and the handshake rows all carry well-typed members, because they
    // are about the proof.
    //
    // ⚠ **Ordered at 1a: after CE-1 above** (which decides whether this is a
    // connect EXECUTE at all, reading the URI's authority) **and before step
    // 2's `501`**. Refused the way this section refuses an `authenticate`:
    // answered with a signed response naming it, then drained and closed.
    if let Some(msg) = entity_protocol::member_types::member_types_refusal(&auth_envelope.root) {
        tracing::warn!(
            error = %msg,
            "member types refused a member of the pre-establishment authenticate              (§4.7 step 1a; D-1)"
        );
        let refusal = build_error_response(
            // D-8: the empty string where no `request_id` was read.
            &entity_wire::cbor_map_get_text(&auth_envelope.root.data, "request_id")
                .unwrap_or_default(),
            STATUS_BAD_REQUEST,
            "invalid_request",
            &msg,
        )
        .unwrap_or_else(|_| Envelope::new(auth_envelope.root.clone()));
        refuse_and_close!(&mut writer, refusal);
        return Err(PeerError::ConnectionError(format!(
            "authenticate refused at member types (§4.7 step 1a): {msg}"
        )));
    }

    // ⛔ **The handshake is one write scope, committed before its answer
    // leaves** (-K: the minted token *"is recorded before the response is
    // sent"*; `PLAN-2026-11-18-a` step 1). Its record, the session entity, the
    // connected status and the grant's retention all land together or not at
    // all, and a commit that failed is the `500` / `507` a failed record is:
    // no token is delivered. Unscoped, a deferred store sent the token with
    // its record still queued.
    let (built, kept) = entity_store::scope::run(async {
        build_authenticate_response_envelope(&auth_envelope, &mut conn, &shared).await
    })
    .await;
    let auth_response = match built.and_then(|env| kept.map(|()| env).map_err(PeerError::from)) {
        Ok(env) => env,
        Err(e) => {
            // ⛔ **The default is `invalid_request`, not
            // `authentication_failed` `[MUST]` (§4.7; 0.8.2.5).** A §4.6
            // step 1/2/3 failure carries its OWN code
            // (`authentication_failed`, `identity_mismatch`) and never
            // reaches this default; what reaches it is a frame the
            // responder could not act on as a request, which §4.7 puts in
            // the `invalid_request` class — *"those name what specifically
            // went wrong in a handshake the responder understood; this
            // names a request it could not take as one."*
            //
            // ⚠ **`authentication_failed` here produced `(400,
            // authentication_failed)`, a pair in NO row of §4.7**, telling
            // a caller its credentials failed about a frame whose
            // credentials were never examined. The status comes from the
            // error (400) and the code from this argument, so the two
            // halves came from different places and neither was checked
            // against the table.
            let err_env = handshake_error_envelope(&auth_envelope, &e, "invalid_request");
            refuse_and_close!(&mut writer, err_env);
            return Err(PeerError::ConnectionError(format!(
                "process authenticate: {}",
                e
            )));
        }
    };
    // ⛔ **The `authenticate` response is a response too `[MUST]`** (§3a; go's
    // `session_authenticate_response_signed_names_its_request`): signed by the
    // responder whose session proof the initiator has just verified, and naming
    // the `authenticate` it answers.
    //
    // ⚠ **It already carries a signature — over the GRANT — and that is not
    // this one.** §4.4's response puts a `system/signature` over the capability
    // token in `included`; §3a's targets the response ROOT. A verifier looking
    // for the second and finding only the first reads the response as unsigned,
    // which is why `verify_response` matches on `target == root.content_hash`
    // and not merely on *a signature is present*.
    // §4.5a item 1: negotiated by now (step 6), so the active format.
    let auth_response = sign_outbound_response(
        &shared,
        auth_response,
        established_name(&auth_envelope),
        conn.active_hash_format,
    );
    let auth_frame = encode_envelope(&auth_response);
    write_frame(&mut writer, &auth_frame)
        .await
        .map_err(|e| PeerError::ConnectionError(format!("write auth response: {}", e)))?;
    // Established: its initiator is authenticated, so it leaves (e).
    drop(slot);

    // `remote_peer_id` is now populated on conn after authenticate.
    let remote_peer_id = conn
        .remote_peer_id
        .clone()
        .expect("remote_peer_id set after process_authenticate");
    // The remote's authored identity hash — guaranteed Some after
    // `process_authenticate`. Hoisted to the loop scope: both the reentry
    // endpoint (below) and the §6.5 reentry-grant intercept (in the message
    // loop) need it.
    let remote_identity_hash = conn
        .remote_identity_hash
        .expect("remote identity hash set after authenticate");
    // §4.2a's *"the session already carries both peers' authenticated
    // identities"*, captured once at establishment so every dispatch on this
    // connection can answer `connect:renew` (§4.4). ⚠ **Captured here rather
    // than re-read per request, and that is the honest shape**: these four
    // values are fixed for the life of the session — `authenticate` is the only
    // thing that sets them and a second `authenticate` is `409`.
    let mut authenticated_session =
        AuthenticatedSession::of(&conn).expect("the session identity is set after authenticate");
    authenticated_session.handshake_source = source;
    // §4.5a item 1: every frame this session sends from here on is authored
    // under what the handshake negotiated — fixed for the session's life.
    let active_format = authenticated_session.active_hash_format;
    tracing::info!("handshake complete with {}", remote_peer_id);

    // --- Message loop ---
    //
    // V7 §4.8 (v7.48) — inbound frame processing concurrency invariant.
    // The inbound frame reader MUST NOT block on outbound dispatch on the
    // same connection. Dispatch is spawned; the writer half lives in its
    // own task and serializes outbound frames through an mpsc channel.
    // Concurrency is bounded by a semaphore (MAY clause).
    tracing::debug!(remote_peer = %remote_peer_id, "entering message loop");

    let (resp_tx, mut resp_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();

    // Writer task: drains the response channel and writes frames serially.
    let writer_peer_id = remote_peer_id.clone();
    crate::runtime::spawn(async move {
        while let Some(frame) = resp_rx.recv().await {
            tracing::trace!(remote_peer = %writer_peer_id, response_size = frame.len(), "sending response");
            if let Err(e) = write_frame(&mut writer, &frame).await {
                tracing::warn!(remote_peer = %writer_peer_id, error = %e, "writer task: write failed; closing");
                return;
            }
        }
        // ⛔ **§4.0's CLOSE, and this is the step 2 the channel's draining
        // IS** (§4.0: *"When it holds no admitted, unanswered request, it
        // sends `CLOSE`"*). The loop above ends when every sender is dropped,
        // which happens when the reader loop has exited and every spawned
        // dispatch has answered — so *no admitted, unanswered request* is not
        // an assertion here, it is the loop condition.
        //
        // ⛔ **Without this every session this peer ended reached the
        // counterparty as §4.0 step 4's TRUNCATION**, whose outstanding
        // requests fail `connection_broken` *"outcome unknown"* instead of the
        // *"not admitted"* a clean close states. ⚠ `SessionWriter::send_close`
        // existed with **no caller** — which is `entity-core-py`'s `D-3`,
        // measured at their seat by go's
        // `session_close_answers_admitted_then_closes` (*"after answering, the
        // peer did not send its own CLOSE (EOF)"*) and found here by reading
        // their packet rather than by our own gate. An unreferenced method is
        // invisible to `make test` and to clippy alike (it is `pub`).
        //
        // ⚠ **AFTER the drain, never before.** `CLOSE` asserts *"I hold no
        // admitted, unanswered request"*, and sending it with responses still
        // to come is a false statement — and §4.0 step 3 tells the other end
        // its outstanding requests were *not admitted*, which would then be a
        // lie about work this peer is still doing.
        if let Err(e) = writer.send_close().await {
            tracing::debug!(
                remote_peer = %writer_peer_id,
                error = %e,
                "writer task: the transport was already gone before CLOSE — a \
                 truncation this end did not choose"
            );
        }
    });

    // Bound dispatch concurrency. The §4.8 MAY clause permits this; the
    // bound keeps a flood of inbound EXECUTEs from spawning unbounded
    // dispatch tasks. The number is intentionally generous — the goal is
    // backpressure, not serialization.
    let dispatch_sem = Arc::new(tokio::sync::Semaphore::new(64));

    // --- §6.11(b) reentry endpoint over this accepted connection ---
    //
    // GUIDE-CONFORMANCE §7a / V7 §6.11(b): a handler dispatching back to the
    // peer that dialed us must reuse THIS socket — that peer may run no
    // listener (the validator's B-role-no-listener case). Register a
    // bidirectional endpoint sharing the serial writer channel (`resp_tx`)
    // and a demux table (`reentry_pending`); the read loop below routes
    // inbound EXECUTE_RESPONSE frames into that table. `get_or_connect`
    // falls back to this endpoint when the peer has no dialable transport.
    let reentry_pending = crate::remote::new_pending();
    // Held as the concrete type as well as the trait object: the teardown below
    // must tell *this* endpoint its connection is over, which is an inherent
    // call. `RemoteEndpoint` deliberately grows no teardown method — nothing
    // outside the loop that owns a connection may declare it finished.
    let mut reentry_concrete: Option<Arc<crate::remote::InboundReentryEndpoint>> = None;
    let reentry_endpoint: Option<Arc<dyn crate::remote::RemoteEndpoint>> = {
        // `remote_identity_hash` hoisted above (guaranteed Some after auth).
        // Placeholder connection cap (never read on the reentry path —
        // dispatch always supplies the explicit §7a.2a cap). Prefer the
        // connection cap we just minted; fall back to our identity entity.
        let placeholder_cap = match auth_response
            .included
            .values()
            .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
        {
            Some(c) => Some(c.clone()),
            None => shared.keypair.peer_entity().ok(),
        };
        match placeholder_cap {
            Some(cap) => {
                let concrete = Arc::new(crate::remote::InboundReentryEndpoint::new(
                    remote_peer_id.to_string(),
                    remote_identity_hash,
                    cap,
                    resp_tx.clone(),
                    reentry_pending.clone(),
                    active_format,
                ));
                let endpoint: Arc<dyn crate::remote::RemoteEndpoint> = concrete.clone();
                reentry_concrete = Some(concrete);
                shared
                    .remote
                    .register_inbound(remote_peer_id.as_str(), endpoint.clone());

                // ⛔ **§5.0 `[MUST]` (`EXTENSION-NETWORK` 1.12) — the accepting
                // end runs the keepalive loop too.** *"A peer MUST run §5.4's
                // keepalive loop on every established connection it holds open on
                // a full-duplex transport — inbound or outbound, whichever side
                // dialed it."* This is the only accepted-side binding, and it is
                // registered here, which makes here the one place the obligation
                // can be discharged.
                //
                // **One call site covers both accepted paths**, and that is worth
                // saying because the census arch sent named two: a plain TCP/WS
                // accept reaches `handle_connection` from `server::run`, and a
                // §10.3 traversed (punched) connection reaches it from
                // `remote::serve_traversed_connection`, which spawns
                // `handle_connection` and then waits for exactly the
                // `register_inbound` above. So spawning in
                // `serve_traversed_connection` as well would spawn a SECOND loop
                // on the same binding — duplicate pings are conformant (§5.0) but
                // the second loop is not a second obligation discharged.
                //
                // The punched case is the one that needs it most: §10.3
                // obligation 2 — *"a punched NAT mapping expires after
                // seconds-to-minutes of silence and the hole closes … an idle
                // punched connection therefore dies silently, presenting as a
                // 'worked, then dropped' bug that a same-host test never
                // reproduces."*
                crate::keepalive::spawn_keepalive(
                    &shared,
                    remote_peer_id.as_str().to_string(),
                    &endpoint,
                    crate::keepalive::Role::Accepted,
                );
                Some(endpoint)
            }
            None => {
                tracing::warn!(
                    remote_peer = %remote_peer_id,
                    "reentry: could not build endpoint cap; reentry disabled for this connection"
                );
                None
            }
        }
    };
    // Tear down the reentry endpoint whenever this connection loop exits
    // (clean EOF, read error, or task abort). Two responsibilities:
    //   1. `connection_over()` — drop the endpoint's writer handle, so a
    //      reentry dispatch arriving AFTER the loop ends fails at once instead
    //      of at the request deadline, and the socket's write half is released
    //      (that handle is what keeps the writer task, and the write half it
    //      owns, alive).
    //   2. Clear `reentry_pending` so any in-flight reentry caller resolves
    //      immediately with a connection error. Mirrors the dialer-side
    //      `spawn_reader_loop`, which marks and clears in the same order and
    //      covers the same two cases.
    //
    // **It deliberately does NOT deregister the endpoint any more**, and that
    // reversal is the fix, not an omission. This teardown is the acceptor's
    // half of a §6.5 link — the offerer rule decides which side dials, so one
    // vanished counterpart is a dead `RemoteConnection` on one browser and a
    // dead accepted connection on the other. Deregistering here evicted the
    // binding, and `demote_peer_on_transport_error` fires only while the failed
    // endpoint is *still* bound: the eviction disarmed the demotion the next
    // dispatch was about to trigger, and with the registration gone
    // `get_or_connect` then missed the inbound fallback and failed at
    // resolution, with no endpoint to demote either. Nothing ever wrote
    // `suspect`. Measured in `entity-browser-rust`'s `make e2e-webrtc-vanish`:
    // the acceptor half never noticed at all while the dialer half noticed in
    // 0.5s — bimodal by handshake role.
    //
    // Leaving it registered is safe because it now fails fast: the next
    // dispatch gets a transport error, the §A1 seam evicts and demotes, and the
    // one after that re-establishes. `register_inbound` is an unconditional
    // insert, so a reconnect from the same peer replaces it — which is also why
    // dropping the old `Arc::ptr_eq` teardown check costs nothing: the state is
    // now per-endpoint, so an older connection's teardown cannot touch a newer
    // connection the way a map removal could.
    //
    // Stated cost: a peer that dialed us, went away, and is never dispatched at
    // again leaves one endpoint husk in the registry until it reconnects. It
    // holds no channel and no socket — see `connection_over` — and it is the
    // same bargain the outbound pool already makes with a dead
    // `RemoteConnection`.
    struct ReentryGuard {
        endpoint: Option<Arc<crate::remote::InboundReentryEndpoint>>,
        pending: crate::remote::Pending,
    }
    impl Drop for ReentryGuard {
        fn drop(&mut self) {
            // Mark first, then clear — the two halves must not leave a gap for
            // a caller that lands between them.
            if let Some(ep) = &self.endpoint {
                ep.connection_over();
            }
            self.pending.lock().unwrap().clear();
        }
    }
    // §6.5 mutual minting: keep a handle to the reentry endpoint so the message
    // loop's `reentry-grant` intercept can install the reciprocal capability the
    // dialer mints for us.
    let reentry_ep_handle = reentry_endpoint;
    // §5.4 activity: the message loop stamps this endpoint on every frame it
    // answers, which is what lets the accepted-side keepalive loop observe an
    // inbound ping it served. The CONCRETE type, because `note_activity` is
    // inherent — `RemoteEndpoint` grows no setter, by the same rule as
    // `connection_over`: nothing outside the loop that owns a connection gets to
    // declare facts about it.
    let reentry_activity_handle = reentry_concrete.clone();
    let _reentry_guard = ReentryGuard {
        endpoint: reentry_concrete,
        pending: reentry_pending.clone(),
    };

    loop {
        let frame = match read_frame(&mut reader, DEFAULT_MAX_FRAME_SIZE).await {
            Ok(f) => f,
            Err(entity_wire::WireError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                tracing::debug!(remote_peer = %remote_peer_id, "remote disconnected (EOF)");
                return Ok(()); // Clean disconnect
            }
            // ⛔ **§4.11 pre-admission refusal, the two arms that DESYNC the
            // stream** (0.8.2.25). Both owe a coded frame before the close;
            // what they cannot have is the `continue` the decode arm below
            // gets, because in each case the bytes the length prefix promised
            // were never consumed and the next read would land mid-frame.
            //
            // Until 0.8.2.25 both of these were a bare `Err` — a **bare
            // close**, which §4.11 names as one of the class's two distinct
            // non-conformances: it is indistinguishable from a network fault,
            // so the caller cannot tell a defect in its own request from a
            // defect in the path, and the two remedies are opposite.
            //
            // The code is the CAUSE's, never the class's: an oversize frame is
            // §4.10(a)'s `413 payload_too_large` and a truncated one is the
            // framing arm's `400 invalid_request`. `413` on a truncated frame
            // would send an honest caller to shrink a payload that was the
            // right size, and that is the mistake §4.11 exists to forbid.
            // A genuine transport break — reset, broken pipe, TLS failure. NOT a
            // §4.11 member: the class is about frames *this peer refuses*, and
            // there is no refusal here and nobody left to answer. Kept as its own
            // arm rather than folded into the refusal below, because answering a
            // dead socket with `400 invalid_request` would blame the caller's
            // bytes for the network's failure — and would swallow the error the
            // caller of `handle_connection` uses to distinguish the two.
            Err(entity_wire::WireError::Io(e)) => {
                return Err(PeerError::ConnectionError(format!("read frame: {}", e)));
            }
            Err(e) => {
                let (status, code) = preadmission_disposition(&e);
                tracing::warn!(
                    remote_peer = %remote_peer_id,
                    error = %e,
                    status, code,
                    "pre-admission refusal at the frame read (§4.11)"
                );
                // Uncorrelated by construction, for BOTH arms. The oversize arm
                // refuses at the length prefix, so the body — and the
                // `request_id` inside it — was never read; the truncated arm
                // never got a whole body to look in. §4.11 provides for exactly
                // this with its *"otherwise a best-effort coded frame carrying no
                // correlation"*.
                send_preadmission_refusal(
                    &resp_tx,
                    &shared,
                    // No body was read, so there is no root to name either
                    // (§3a's uncorrelated case, like the correlation).
                    None,
                    "",
                    status,
                    code,
                    &e.to_string(),
                    active_format,
                );
                return Ok(());
            }
        };

        tracing::trace!(remote_peer = %remote_peer_id, frame_size = frame.len(), "received frame");

        let envelope = match decode_envelope(&frame) {
            Ok(e) => {
                // GUIDE-INSPECTABILITY v1.2 §2.1 #5 wire-recv hook —
                // success path with the envelope's request_id.
                let req_id = extract_request_id(&e).unwrap_or_default();
                fire_wire_hooks(
                    &shared,
                    crate::WireDirection::Recv,
                    &req_id,
                    &frame,
                    remote_peer_id.as_str(),
                );
                e
            }
            Err(e) => {
                // §2.1 #5 wire-recv hook — failure path. Per spec "every
                // inbound frame" — malformed frames fire with empty
                // request_id. This is the F-CIMP-7-class observability
                // case (bytes-on-wire diverged from expected shape) the
                // wire recorder exists to catch.
                fire_wire_hooks(
                    &shared,
                    crate::WireDirection::Recv,
                    "",
                    &frame,
                    remote_peer_id.as_str(),
                );

                // ⛔ **A mis-keyed `included` map is ANSWERED, not dropped**
                // (§5.2a decode-boundary corollary + §4.1, 0.8.2.23).
                //
                // Every other decode failure lands in the `continue` below and
                // that is right: un-parseable bytes carry no `request_id`, so
                // there is nothing to address a refusal to. This one is
                // different and was being treated the same. The envelope is
                // structurally *fine* — the root decodes, the request_id is
                // sitting in it — and only the `included` keying is wrong, so
                // §4.1's "every EXECUTE receives a response" binds and §5.2a
                // names the answer.
                //
                // What we shipped instead was a **silent drop**: no response, no
                // close, the caller blocked until its own timeout. That is
                // fail-closed and unobservable, which is the weaker of the two
                // dispositions core-go's `ROUTING-2026-09-13-f` finding (1) asks
                // arch to choose between — their peer at least closes the
                // connection. A caller cannot tell a refusal from a lost frame,
                // and no conformance vector can score a peer that answers
                // nothing.
                //
                // The connection stays up deliberately. The far side sent one
                // bad envelope, not a bad stream; tearing down a multiplexed
                // connection would take every unrelated in-flight request with
                // it, and §5.2a's corollary contemplates a coded answer
                // precisely so it need not.
                // ⭐ **Recover the `request_id` for EVERY arm whose frame
                // decoded, not just this one** (§4.11; §4.1).
                //
                // §4.11 allows an uncorrelated refusal only *"where the id is
                // unavailable."* For the three arms whose bytes **do** decode
                // — a mis-keyed `included` map, a CBOR tag, and the rest of
                // the non-canonical class — the id is sitting in the root and
                // is therefore available, so an uncorrelated answer is a
                // choice rather than a necessity. A caller correlates by
                // `request_id`; an uncorrelated refusal is invisible to it and
                // it blocks to its own §6.11(c) deadline exactly as if we had
                // dropped the frame. **That is the silent-drop defect
                // `0.8.2.25` closed, re-entering through the correlation
                // field** — measured here by
                // `a_non_canonical_params_frame_is_refused_non_canonical_ecf`,
                // which timed out against a peer that answered with an empty
                // id.
                //
                // Root-only decode: the part of the envelope that is not in
                // question. Nothing but `request_id` is read from it —
                // `decode_envelope_root` says why at its own definition, and
                // it deliberately does not run the canonical walk, so it still
                // reads a frame this loop just refused as non-canonical.
                // Genuinely undecodable bytes yield `""`, which is §4.11's
                // best-effort uncorrelated frame and the behaviour below is
                // unchanged for them.
                // ⛔ **STRUCTURALLY, and that is load-bearing: this recovery
                // used `ciborium::from_reader` and the refused frame could
                // DEFEAT it.** An unassigned simple value anywhere in the root
                // `data` — including deep inside `params.data`, which is where a
                // merge leaf carries one — is a ciborium decode error, so the id
                // came back empty, the refusal went out uncorrelated, and the
                // caller blocked to its own §6.11(c) deadline. The coded frame
                // was emitted and was invisible, which is the silent drop
                // `0.8.2.25` closed re-entering through the correlation field —
                // the hazard the comment above names, realised.
                //
                // ⚠ **Measured both ways.** go saw 20 s of silence on `0xE0`
                // (`merge_p6_unassigned_simple_refused`); reproduced here, where
                // `undefined` recovered its id and `0xE0` did not. **The input
                // that defeats the decoder is the input being refused**, so the
                // recovery must not share the decoder's failure modes.
                // `cbor_map_get_text` walks extents and decodes only the one
                // value — see its doc comment.
                let recovered_request_id = entity_wire::decode_envelope_root(&frame)
                    .ok()
                    .and_then(|root| entity_wire::cbor_map_get_text(&root.data, "request_id"))
                    .unwrap_or_default();

                // ⛔ **BEFORE ANY ARM BELOW: a response is never answered**
                // (§3.3, §6.5; `0.8.3.29` §1.1). Placed here rather than in
                // each arm because *"the emission is one function now"* and the
                // arms differ only in `(status, code)` — a per-arm check is the
                // five-sites-four-strengths shape §4.11 exists to close, and
                // the next arm anyone adds would miss it.
                //
                // ⚠ **It is above the `IncludedKeyMismatch` arm deliberately.**
                // That arm is the one with a recoverable `request_id` and the
                // most reason to answer, so if the check sat below it, a
                // mis-keyed RESPONSE would still be answered — which is the
                // exact input go's row drives.
                if discard_rather_than_answer(&shared, &frame, &e.to_string()) {
                    continue;
                }

                if let entity_wire::WireError::IncludedKeyMismatch { .. } = e {
                    let request_id = recovered_request_id;
                    tracing::warn!(
                        remote_peer = %remote_peer_id,
                        request_id = %request_id,
                        error = %e,
                        "refusing envelope: included entry filed under a foreign hash (§1.8)"
                    );
                    // Through `send_preadmission_refusal` like every other arm of
                    // the class (0.8.2.25). This arm predates §4.11 and had its
                    // own inlined emission; §4.11's whole finding is that the
                    // class was specified five times at four strengths because
                    // each instance answered locally, so the emission is one
                    // function now and the arms differ only in `(status, code)`.
                    send_preadmission_refusal(
                        &resp_tx,
                        &shared,
                        // ⛔ **The root decoded here**, so §3a names it — by the
                        // hash RECOMPUTED over the bytes received, never the
                        // carried `content_hash`, which on this very path is
                        // the value that did not bind (F112).
                        no_name_for_undecoded_frame(),
                        &request_id,
                        STATUS_BAD_REQUEST,
                        "hash_mismatch",
                        &e.to_string(),
                        active_format,
                    );
                    continue;
                }

                // ⛔ **§4.11's framing arm — the SILENT DROP this seat shipped**
                // (0.8.2.25). The comment above used to end here with *"every
                // other decode failure lands in the `continue` below and that is
                // right: un-parseable bytes carry no `request_id`, so there is
                // nothing to address a refusal to."* The premise is true and the
                // conclusion does not follow. §4.11 answers it directly: where
                // the id is unavailable the refusal goes out as a **best-effort
                // coded frame carrying no correlation** — an uncorrelated answer
                // is worth strictly more than none, because a drop is
                // unobservable to the caller until its own §6.11(c) deadline and
                // unobservable to every instrument forever.
                //
                // This was the *silent* half of the three-way split arch measured
                // across the ground-up seats: go bare-closed, we dropped, py
                // answered. §4.11 makes the drop and the bare close two distinct
                // non-conformances rather than one, and ours was the weaker of
                // the two precisely because nothing surfaces it.
                //
                // The code comes from `preadmission_disposition`, which reads the
                // **cause** rather than the arm: `invalid_request` where the
                // bytes did not decode, and **`non_canonical_ecf` where they did
                // and carried a CBOR tag** (§4.11 arm (5a), 0.8.2.26 `DR-3` —
                // that arm reaches here too, because a tagged frame is consumed
                // whole and is therefore `(a1)`-shaped). Specifically **not**
                // `hash_mismatch` (that is the arm three blocks up — nothing on
                // the framing path was ever hashed): *"your bytes are
                // truncated"* is not *"re-key the map"* and is not *"re-encode
                // without the tag"* either.
                //
                // ⚠ The connection SURVIVES, and that is arm (f) of
                // `CORE-PREADMISSION-REFUSAL-1` — the arm nothing else implies.
                // The frame was read WHOLE (the length prefix was honoured and
                // `len` bytes were consumed), so the stream is still synchronized
                // on the next boundary; only the payload is garbage. Tearing the
                // connection down here would fail every unrelated **admitted**
                // request in flight on this multiplexed connection, which §4.9(c)
                // forbids for each of them independently. Contrast the two
                // `read_frame` arms above, which close because the stream there
                // is genuinely desynchronized.
                let (status, code) = preadmission_disposition(&e);
                tracing::warn!(
                    remote_peer = %remote_peer_id,
                    request_id = %recovered_request_id,
                    error = %e,
                    status,
                    code,
                    "refusing frame at admission (§4.11)"
                );
                send_preadmission_refusal(
                    &resp_tx,
                    &shared,
                    // ⚠ **`request` only where the ROOT itself decoded**, which
                    // the non-canonical class does and the framing class does
                    // not. Where it did not, this is F114's id-only refusal:
                    // signed, carrying `request_id` and no `request`, and the
                    // caller decides whether one outstanding request owns that
                    // id.
                    no_name_for_undecoded_frame(),
                    // Correlated when the frame decoded far enough to carry an
                    // id — the non-canonical class always does — and `""`, the
                    // best-effort uncorrelated frame, when it did not.
                    &recovered_request_id,
                    status,
                    code,
                    &format!("frame is not admissible ECF: {e}"),
                    active_format,
                );
                continue;
            }
        };

        // §6.11(b) reentry: an inbound EXECUTE_RESPONSE is the reply to an
        // outbound EXECUTE this peer originated back over the accepted
        // connection (via InboundReentryEndpoint). Route it to the waiting
        // dispatcher instead of treating it as a request (which would error).
        if envelope.root.entity_type == entity_types::TYPE_EXECUTE_RESPONSE {
            match entity_protocol::parse_execute_response(&envelope) {
                Ok(resp) => {
                    let rid = resp.request_id.clone();
                    let sender = reentry_pending.lock().unwrap().remove(&rid);
                    match sender {
                        Some(entry) => {
                            // ⛔ **§3a's caller test on the ACCEPT side's
                            // reentry direction** — this peer originated the
                            // request, so it is the caller here and owes the
                            // same check. ⚠ A seat that verified only on its
                            // dialed connections would hear a forged answer to
                            // every request it originated over a connection it
                            // accepted, which §4.1's symmetry makes an ordinary
                            // thing to do.
                            let responder = authenticated_session
                                .remote_identity
                                .clone()
                                .unwrap_or_else(|| {
                                    entity_entity::Entity::new("system/peer", vec![0xa0])
                                        .expect("empty peer entity")
                                });
                            // ⛔ **No binding arm any more** (`0.8.3.29` §1.1):
                            // the switch is thrown, so the channel's security
                            // no longer decides whether an unsigned, unnamed
                            // response is heard. `is_secure` is not consulted
                            // here at all.
                            match entity_protocol::verify_response(
                                &envelope,
                                &responder,
                                entry.request,
                            ) {
                                Ok(()) => {
                                    let _ = entry.tx.send(resp);
                                }
                                // ⛔ **The id-only arm is deleted here too**
                                // (carried-request DRAFT 6 §3a). §4.1 makes the
                                // session symmetric, so the reentry direction
                                // is a caller like any other and owes the same
                                // test. ⚠ **A rule removed on one direction and
                                // left on the other is the asymmetry go's PASS 7
                                // multi-peer suite is built to find** — this
                                // direction is the one that carries a relayed
                                // request. A no-name refusal now falls through:
                                // discarded, and the request stays outstanding.
                                Err(why) => {
                                    tracing::warn!(
                                        remote_peer = %remote_peer_id,
                                        request_id = %rid,
                                        reason = ?why,
                                        "§3a: response discarded; the request stays \
                                         outstanding (reentry direction)"
                                    );
                                    reentry_pending.lock().unwrap().insert(rid.clone(), entry);
                                }
                            }
                        }
                        None => tracing::warn!(
                            remote_peer = %remote_peer_id,
                            request_id = %rid,
                            "reentry: EXECUTE_RESPONSE with no pending waiter — dropped"
                        ),
                    }
                }
                Err(e) => tracing::warn!(
                    remote_peer = %remote_peer_id,
                    error = %e,
                    "reentry: failed to parse inbound EXECUTE_RESPONSE — dropped"
                ),
            }
            continue;
        }

        // §6.5 mutual minting: an inbound `reentry-grant` connect-EXECUTE carries
        // the reciprocal capability the dialer minted FOR us (granter = the
        // dialer, grantee = us). Intercept it before generic dispatch — like the
        // EXECUTE_RESPONSE branch above — and install it on our reentry endpoint,
        // giving this acceptor authority to originate back over this same §6.5
        // channel. Self-verifying (the enclosed cap's granter must be the peer we
        // authenticated); the narrow connection grant never has to authorize it.
        // Normative text: `PROPOSAL-SYMMETRIC-REENTRY-MUTUAL-MINTING` in
        // `entity-system-architecture`. (Our in-tree copy of that name is the
        // implementation record — dev history, not part of the source mirror.)
        if envelope.root.entity_type == entity_types::TYPE_EXECUTE {
            if let Ok(fields) = entity_protocol::decode_execute_fields(&envelope.root.data) {
                if fields.operation == "reentry-grant" {
                    accept_reentry_grant(
                        &envelope,
                        remote_peer_id.as_str(),
                        remote_identity_hash,
                        reentry_ep_handle.as_ref(),
                    );
                    continue;
                }
            }
        }

        // ⛔ **§3.3 / §4.11 arm (b) — a root that is neither EXECUTE nor
        // EXECUTE_RESPONSE is REFUSED, and the refusal is coded** (0.8.2.25).
        //
        // §3.3 is the sentence that moved: it used to read *"a frame whose root
        // entity is neither EXECUTE nor EXECUTE_RESPONSE is invalid and the peer
        // MUST close the connection"* — a bare close **mandated**, with no coded
        // frame anywhere in it — and 0.8.2.25 rewrites it to *"MUST answer `400
        // invalid_request` before closing"*, with §4.11 as its normative home and
        // the close demoted to the peer's own choice.
        //
        // We had **no gate here at all**, which is a third disposition again: a
        // third-typed root fell through to `dispatch_request`, where
        // `decode_execute_fields` fails on a root carrying no `uri`/`operation`
        // and the answer comes back as whatever the verification path happens to
        // mint. A code that is *merely in the right family* is still wrong —
        // §4.11's own words for the adjacent arm — and arm (b) of
        // `CORE-PREADMISSION-REFUSAL-1` reads the decoded `code` key.
        //
        // Placement is load-bearing: **after** the EXECUTE_RESPONSE reentry
        // branch and the `reentry-grant` intercept, both of which `continue` out
        // above, so the three admissible shapes on an established connection are
        // exactly the ones already consumed. It is also **before** dispatch, so
        // no third-typed root ever reaches verification.
        //
        // The connection survives, for the same reason and with the same
        // authority as the framing arm above: this frame decoded WHOLE, so the
        // stream is synchronized and §4.9(c) forbids spending the in-flight
        // admitted requests on it.
        if envelope.root.entity_type != entity_types::TYPE_EXECUTE {
            tracing::warn!(
                remote_peer = %remote_peer_id,
                root_type = %envelope.root.entity_type,
                "refusing frame whose root is neither EXECUTE nor EXECUTE_RESPONSE (§3.3)"
            );
            // Best-effort correlation: the root DID decode here, unlike the
            // framing arm, so a `request_id` may be sitting in it and a
            // correlated refusal is worth more to the caller than an
            // uncorrelated one. §4.11 asks for the id "where it is available".
            let request_id = extract_request_id(&envelope).unwrap_or_default();
            send_preadmission_refusal(
                &resp_tx,
                &shared,
                // F117: the recomputed hash, which for a root whose hash bound
                // IS the carried value — but computed, not read, so this site
                // does not become the one exception.
                established_name(&envelope),
                &request_id,
                STATUS_BAD_REQUEST,
                "invalid_request",
                &format!(
                    "root entity is `{}`, which is neither EXECUTE nor EXECUTE_RESPONSE",
                    envelope.root.entity_type
                ),
                active_format,
            );
            continue;
        }

        // Spawn dispatch — the §4.8 invariant fix. Each frame's handler runs
        // concurrently with subsequent reads; the writer task serializes
        // responses back onto the wire.
        let shared_task = shared.clone();
        let resp_tx_task = resp_tx.clone();
        let sem_task = dispatch_sem.clone();
        let remote_peer_id_task = remote_peer_id.clone();
        // Cloned per request because the dispatch is spawned (§4.8's
        // concurrency invariant): the loop may not hold a borrow across it.
        let session_task = authenticated_session.clone();
        // §5.4 activity stamp for the accepted-side keepalive loop. Cloned per
        // frame because the dispatch is spawned; `None` when reentry is disabled
        // for this connection, in which case no loop was spawned either.
        let reentry_activity = reentry_activity_handle.clone();

        // ⭐ **1.15 ①'s trigger: the initiator pinged us, so it serves inbound
        // requests on this connection and our loop may now probe it**
        // (`EXTENSION-NETWORK` §5.0 — *"by core's inbound-dispatch signal, or
        // by sending a `connect:ping` of its own, since every end that
        // implements this extension serves pings"*).
        //
        // ⚠ **Only a `connect:ping` counts — read the operation, not the mere
        // arrival of a frame.** An ordinary inbound EXECUTE proves the
        // initiator *sends* requests, which every client does; the question is
        // whether it *serves* them, and answering it from "we got a frame"
        // would un-gate exactly the client-style initiators §4.1 protects.
        //
        // Set BEFORE the dispatch rather than after it, and deliberately: the
        // fact being recorded is that the counterpart **sent** a ping, which is
        // what demonstrates it runs a keepalive loop and therefore reads
        // inbound EXECUTEs. Whether our own answer is a pong or a refusal says
        // nothing about the counterpart.
        if let Some(ep) = reentry_activity_handle.as_ref() {
            if let Ok(fields) = entity_protocol::decode_execute_fields(&envelope.root.data) {
                // ⚠ `strip_peer_prefix` over the normalized URI, **not**
                // `extract_handler_path` alone. §4.3 permits both spellings and
                // an established counterpart sends the FULLY QUALIFIED one
                // (`/{pid}/system/protocol/connect`), which does not compare
                // equal to the bare `CONNECT_PATH`. Measured the same way the
                // dialer-side pong arm in `remote.rs` records: without the
                // strip, this arm never fires and
                // `a12_keepalive_runs_on_the_accepted_connection_too` never
                // reaches `disconnected` — the gate stays shut forever and the
                // accepted-side loop silently never pings anyone.
                let bare =
                    EntityUri::strip_peer_prefix(EntityUri::extract_handler_path(&fields.uri));
                if fields.operation == "ping" && bare == entity_protocol::CONNECT_PATH {
                    ep.note_initiator_serves_inbound();
                }
            }
        }
        // Only the network feature reads it; without that feature there is no
        // observe-address responder to reflect anything.
        #[cfg(feature = "network")]
        let accept_source_task = accept_source_addr.clone();
        crate::runtime::spawn(async move {
            let _permit = match sem_task.acquire_owned().await {
                Ok(p) => p,
                Err(_) => return, // semaphore closed → shutting down
            };
            let dispatch = dispatch_request_on_session(
                &envelope,
                shared_task.clone(),
                Some(remote_peer_id_task.as_str()),
                Some(&session_task),
            );
            // Scoped per request, not per connection: the source belongs to the
            // connection the request arrived on, which is exactly the fact
            // §6.7.1 reflects.
            #[cfg(feature = "network")]
            let response_envelope =
                entity_network::accept_source::scope(accept_source_task.clone(), dispatch).await;
            #[cfg(not(feature = "network"))]
            let response_envelope = dispatch.await;
            // ⛔ **§3a / F117 — A ROOT WHOSE HASH THE RESPONDER CAN COMPUTE IS
            // NAMED BY THAT HASH, WHATEVER IT WAS REFUSED FOR `[MUST]`**
            // (carried-request DRAFT 4 §3a, ruled 2026-10-15; it **withdraws**
            // DRAFT 3's reading, which turned on how far the frame decoded).
            //
            // > *"A root whose content hash the responder can compute, under the
            // > format received, is named by that hash, whatever it is refused
            // > for: its encoding, its hash, fields that do not type as an
            // > EXECUTE, a required member missing."*
            //
            // ⚠ **Why F117 is the better rule, in arch's words: a response
            // names its request by the strongest name its responder holds.**
            // The hash matches exactly the bytes the author sent and needs no
            // *exactly one outstanding id* test, so it is one rule instead of a
            // judgement about how far a frame got. The `request_id`-only arm
            // survives for a root nobody can hash, and **only there**.
            //
            // ⚠ **RECOMPUTED, never the carried `content_hash` field.** On the
            // path where this matters the frame was refused *because* a hash did
            // not bind, so the carried value is precisely the one not to trust.
            // Equal for a frame that passed the receive boundary; different for
            // the one case the rule exists for.
            //
            // ⭐ **This line was written three ways in one day and the history is
            // the point.** It named the carried hash; then go's validator row
            // (DRAFT 3's reading) made it name nothing for a root that does not
            // type as an EXECUTE; then F117 withdrew that reading and asked for
            // the recomputed hash in every case a hash exists. **A row measured
            // us against a reading arch then withdrew** — which is why the
            // citation here is the draft and the ruling, not the row that was
            // green on the day.
            let request = established_name(&envelope);
            let response_envelope =
                sign_outbound_response(&shared_task, response_envelope, request, active_format);
            let response_frame = encode_envelope(&response_envelope);
            // §2.1 #5 wire-send hook. Fires before pushing the frame onto
            // the writer channel — the envelope is in scope so request_id
            // is recoverable.
            let send_req_id = extract_request_id(&response_envelope).unwrap_or_default();
            fire_wire_hooks(
                &shared_task,
                crate::WireDirection::Send,
                &send_req_id,
                &response_frame,
                remote_peer_id_task.as_str(),
            );
            if resp_tx_task.send(response_frame).is_err() {
                tracing::debug!(remote_peer = %remote_peer_id_task, "writer task gone; dropping response");
            } else if let Some(ep) = reentry_activity.as_ref() {
                // §5.4 `[MUST]` — *"Any successful message exchange in the last
                // `interval_ms` suppresses the ping and resets the missed counter
                // — **including an inbound keepalive ping this peer answered**"*.
                // Recorded after the frame is on the writer channel, i.e. only
                // for an exchange that actually completed from this end.
                //
                // Without it the accepted-side loop (spawned above) has no way to
                // observe the counterpart's pings and both ends ping every
                // interval forever — conformant but twice the idle cost §5.0
                // budgets, and §5.4's suppression clause is a MUST on the
                // counting, not a performance note.
                ep.note_activity();
            }
        });
    }
}

/// Build the hello-response envelope for a received hello EXECUTE.
///
/// Used by both the stream transports (TCP / WS / memory) inside
/// [`handle_connection`] and by the HTTP-live transport via
/// [`dispatch_session_envelope`]. Mutates `conn.state` from
/// `AwaitingHello` to `AwaitingAuthenticate` on success.
/// §4.2 / §4.6 step 1 / §4.7 row 6 (FM-1) — the pre-hello `authenticate`
/// refusal, in ONE place because both transports had the same defect.
///
/// §4.2's third pre-authorization rule + §5.2a — a **non-connect** EXECUTE
/// arriving before the connection is established is **401
/// `authentication_failed`**; the same frame naming a **foreign namespace** is
/// **400 `invalid_request`**.
///
/// **Call this only in a pre-`Established` state.** Unlike
/// [`unknown_connect_operation_refusal`] it is emphatically *not*
/// state-independent — hoisting it above a state match would refuse every
/// legitimate authenticated EXECUTE on an established connection with a 401.
/// The rule's own subject is "arriving before the handshake completes."
///
/// **It was ruled at 0.8.1 and every one of the three ground-up seats missed
/// it for two releases.** We answered `400 handshake_failed`: the frame is not
/// a connect frame, so none of the three refusals below claim it, and it fell
/// through to `build_hello_response_envelope`, failed there as a non-hello, and
/// exited via `handshake_error_envelope`'s catch-all. go answered `403
/// connection_required` and py `403 capability_denied` — the blanket 403 that
/// §4.2's F32 amendment *retired* at 0.8.1, replacing it with the auth/authz
/// discriminator. The input carries no verified signer at all, so §5.2a makes
/// it **auth-class**: 403 asserts an authorization decision was made about an
/// authenticated caller, which is simply false about this frame.
///
/// `0.8.2.5` restates the rule as a note under §4.7 — a pointer, not a second
/// registry — because §4.7 is the table an implementer is reading when the
/// input arrives, and the rule is written in the vocabulary of
/// *pre-authorization*, which is not reachable from the vocabulary of
/// *connection state*. That note also names `connection_required` and
/// `handshake_failed` non-conformant outright; see
/// [`handshake_error_envelope`] for the second half of that sweep.
///
/// **Address before authentication, and the order is the load-bearing part.**
/// A foreign-namespace EXECUTE is refused *as an address* — §6.5 step 3 calls
/// that "a gate, not an ordering preference" and says it "never becomes an
/// authorization question", and §4.7's `invalid_request` paragraph names "an
/// EXECUTE naming a foreign namespace (§1.4)" as a member of its class on this
/// very surface. So the peer check runs first and answers `400
/// invalid_request`; only an EXECUTE addressed to *us* reaches the 401. Both
/// codes are reachable from this one function on purpose: a test that varies
/// only the namespace is what distinguishes this fix from a blanket relabel of
/// the catch-all, which would answer 401 for both.
///
/// The peer check also has to precede the connect-path check rather than follow
/// it, and that is the escalation shape `dispatch_request`'s §1.4 gate is
/// commented against: `extract_handler_path` drops the authority from
/// `entity://{them}/system/protocol/connect` and `qualify_path` re-attaches
/// **ours**, so a foreign-qualified connect URI reads as our own connect
/// surface to every helper below. Ours is the only pre-`Established` check that
/// looks at the authority, so it is the only place that can refuse it.
fn pre_establishment_execute_refusal(envelope: &Envelope, local_pid: &str) -> Option<Envelope> {
    let fields = entity_protocol::decode_execute_fields(&envelope.root.data).ok()?;

    let target_peer = EntityUri::extract_peer(&fields.uri, local_pid);

    // ⛔ **§6.5's pre-establishment ladder has THREE rungs and `invalid_path` is
    // the FIRST** (0.8.3.24 — P-5; the branch is drawn in §6.5's tree):
    //
    // ```
    // +- Connection not established?
    // |   +- path fails validate_absolute_path (§5.4) → 400 invalid_path
    // |   +- foreign namespace (§1.4)                 → 400 invalid_request
    // |   +- otherwise                                → 401 authentication_failed
    // ```
    //
    // This function had rungs 2 and 3 and not rung 1, so **both** of go's P-5
    // reds are this one omission answered from the wrong rung: a non-canonical
    // peer segment fell to rung 2 (`400 invalid_request`) and a non-peer first
    // segment fell all the way to rung 3 (`401 authentication_failed`).
    //
    // ⚠ **The order is wire-observable, exactly as §4.7's refusal order is**: an
    // input that fails two rungs is answered by the first, so moving this below
    // the namespace check would leave red #1 red while looking like a fix.
    //
    // ⚠ **Validate `qualify_path(uri)` and NOT
    // `qualify_path(extract_handler_path(uri))`** — the latter is what the
    // established path below used to do, and it *strips the authority and
    // re-attaches ours*, so `entity://{non-canonical}/system/tree` reads as
    // `/{us}/system/tree` and validates clean. `qualify_path` preserves the
    // authority, which is the whole point here: the segment under scrutiny IS
    // the authority. `check_path_peer_id_form` is the second call because §1.5's
    // form table lives in `entity-crypto`, which `entity-entity` cannot depend
    // on without a cycle — and it is the one that catches a 46-Base58-character
    // value that `EntityUri::is_peer_id` accepts on SHAPE while §1.5 rejects on
    // FORM. That shape/form gap is why red #1 presented as a namespace error.
    let addressed_path = EntityUri::qualify_path(&fields.uri, local_pid);
    if let Err(msg) = EntityUri::validate_path_input(EntityUri::extract_handler_path(&fields.uri))
        .and_then(|()| EntityUri::validate_absolute_path(&addressed_path))
        .and_then(|()| entity_crypto::check_path_peer_id_form(&addressed_path))
    {
        return Some(
            build_error_response(
                &fields.request_id,
                STATUS_BAD_REQUEST,
                "invalid_path",
                &format!(
                    "{msg} (§6.5's pre-establishment ladder rung 1: the address is \
                     evaluated before authentication, §4.7)"
                ),
            )
            .unwrap_or_else(|_| Envelope::new(envelope.root.clone())),
        );
    }

    if target_peer != local_pid {
        return Some(
            build_error_response(
                &fields.request_id,
                STATUS_BAD_REQUEST,
                "invalid_request",
                &format!(
                    "handler uri targets peer {}, which is not this peer (§1.4; §4.7's \
                     invalid_request class names the foreign namespace)",
                    target_peer
                ),
            )
            .unwrap_or_else(|_| Envelope::new(envelope.root.clone())),
        );
    }

    // Our own connect surface — §4.7's rows own every refusal on it, including
    // the three helpers below. This is the sole reason this function returns
    // `None` for anything addressed to us.
    if EntityUri::qualify_path(EntityUri::extract_handler_path(&fields.uri), local_pid)
        == format!("/{}/{}", local_pid, entity_protocol::CONNECT_PATH)
    {
        return None;
    }

    Some(
        build_error_response(
            &fields.request_id,
            STATUS_AUTH_FAILED,
            "authentication_failed",
            "EXECUTE on a non-connect path before the connection is established: no \
             handshake has run, so the request carries no verified signer (§4.2 \
             pre-authorization rule 3; §5.2a auth-class; §4.7's 0.8.2.5 note)",
        )
        .unwrap_or_else(|_| Envelope::new(envelope.root.clone())),
    )
}

// ⛔ **`prehello_authenticate_refusal` IS DELETED `[MUST]` (§4.7 *Retired*,
// 0.8.3.26).** It answered `401 invalid_nonce` to an `authenticate` arriving
// before any nonce had been issued — and under §4.1 there is no such frame: the
// responder sends its first frame immediately after `M2`, so the very first
// thing it reads is the `authenticate` it is waiting for. The state the helper
// discriminated no longer exists, and the code it emitted is one a peer MUST
// NOT emit.
//
// ⚠ **Worth one paragraph because it was a GOOD fix and it is still gone.** It
// existed because both entry points dispatched on `conn.state` and never looked
// at the frame's operation, so a pre-hello `authenticate` was handed to the
// hello path and exited as `400 handshake_failed` — a pair in no row of §4.7.
// The lesson it taught survives the deletion and is the reason
// `unknown_connect_operation_refusal` and
// `implemented_connect_operation_other_than` both read the OPERATION ahead of
// any state match: *dispatch-on-state was the defect; the code string was the
// symptom.*

/// §4.7's unimplemented-connect-operation row — **501 `unsupported_operation`**.
///
/// Returns `Some` when this frame is a connect-path EXECUTE naming an operation
/// outside [`entity_protocol::CONNECT_OPERATIONS`]. State-independent by
/// construction, which is the whole point: arch's ruling is *"a name the
/// responder does not implement, **in any state**"*, so this runs ahead of every
/// state match rather than inside one — the same shape, and the same reason, as
/// [`prehello_authenticate_refusal`] one function up.
///
/// **The two helpers are disjoint and the order between them is immaterial:**
/// `authenticate` is a known operation, so this never fires on FM-1's input.
///
/// We emitted **`400 handshake_failed`** — the same code-with-no-corpus-entry
/// FM-1 found on the neighbouring row, reached the same way: the frame was
/// handed to the hello path, failed there as a non-hello, and exited through
/// `handshake_error_envelope`'s catch-all. Wrong under *every* reading of §4.7.
///
/// **The value settled at `501 unsupported_operation`, and the trail is worth
/// one paragraph because this row moved twice.** §4.7's original row (0.8.2.3)
/// named an unknown connect operation `connection_sequence_error`; arch ruled it
/// two failures on 2026-09-01 and we landed the name half as **`400
/// invalid_request`**; `0.8.3.10` then **corrected the code to `501`** and
/// `0.8.2.30` gave the reason: the connect handler IS registered at this path and
/// the named operation is not implemented, which is §3.3's 501 row — and `400
/// invalid_request` names a remedy (*fix your request*) that a well-formed call
/// does not have. It is not out of order either: *"it exists in no state"*, which
/// is why this helper is state-independent.
///
/// **This is step 2 of §4.7's refusal order — ahead of state and structure** —
/// so it runs before every state match, which is where it already was for a
/// different reason.
///
/// The `501` is the one piece of `0.8.3.10` that was never held: arch's hold on
/// the connect **reorder** (`ROUTING-2026-10-01-d` §2.1) explicitly exempted it,
/// and the hold is lifted anyway (`-e` §0).
///
/// `local_pid` is taken rather than assumed because a connect EXECUTE reaches
/// this in **two spellings**, and the peer-relative one is only the handshake's.
/// Pre-hello the initiator does not know our peer-id so it sends
/// `system/protocol/connect`; post-Established a client sends the fully
/// qualified `/{pid}/system/protocol/connect` (§4.3 permits either). Testing
/// with `Connection::is_connect_path` — which only strips an `entity://`
/// scheme — matches the first and **silently misses the second**, so the
/// post-Established arm would have refused nothing at all. Found by probing
/// whether a real `ping` reached this function, not by reading it.
/// ⛔ **`-41-B` G1: before establishment, is this frame an `authenticate`?**
/// By its `uri` and `operation` (§4.7 step 1a), and nothing else: an EXECUTE
/// root whose handler path is this peer's connect surface and whose operation
/// is the text `authenticate`. The authority is not judged here — CE-1's
/// rungs answer an `authenticate` addressed to another namespace — because
/// the question is what the frame is, not whether it is well addressed.
fn envelope_is_authenticate(envelope: &Envelope, local_pid: &str) -> bool {
    if envelope.root.entity_type != entity_types::TYPE_EXECUTE {
        return false;
    }
    execute_data_names_authenticate(&envelope.root.data, local_pid)
}

/// The one statement of *"its `uri` and `operation` say `authenticate`"*, for
/// both predicates above and below.
fn execute_data_names_authenticate(data: &[u8], local_pid: &str) -> bool {
    let Ok(fields) = entity_protocol::decode_execute_fields(data) else {
        return false;
    };
    let qualified =
        EntityUri::qualify_path(EntityUri::extract_handler_path(&fields.uri), local_pid);
    qualified == format!("/{}/{}", local_pid, entity_protocol::CONNECT_PATH)
        && fields.operation == "authenticate"
}

/// [`envelope_is_authenticate`] over a frame that did not decode as an
/// envelope — a wrapper defect (§3.1), a non-canonical encoding — read
/// leniently, because G1-c answers such a frame (`400 invalid_request`, no
/// `request`) only when it is an `authenticate`, and ends every other with no
/// byte. Bytes that do not parse as CBOR, a root that is not an entity
/// wrapper, or a `data` that is not a map: not an `authenticate`.
fn raw_frame_is_authenticate(frame: &[u8], local_pid: &str) -> bool {
    let Ok(v) = ciborium::from_reader::<ciborium::Value, _>(frame) else {
        return false;
    };
    let field = |m: &ciborium::Value, k: &str| {
        m.as_map()
            .and_then(|m| m.iter().find(|(key, _)| key.as_text() == Some(k)))
            .map(|(_, v)| v.clone())
    };
    let Some(root) = field(&v, "root") else {
        return false;
    };
    if field(&root, "type").as_ref().and_then(|t| t.as_text()) != Some(entity_types::TYPE_EXECUTE) {
        return false;
    }
    let data = match field(&root, "data") {
        Some(ciborium::Value::Bytes(b)) => b,
        Some(m @ ciborium::Value::Map(_)) => {
            let mut out = Vec::new();
            if ciborium::into_writer(&m, &mut out).is_err() {
                return false;
            }
            out
        }
        _ => return false,
    };
    execute_data_names_authenticate(&data, local_pid)
}

fn unknown_connect_operation_refusal(envelope: &Envelope, local_pid: &str) -> Option<Envelope> {
    let fields = entity_protocol::decode_execute_fields(&envelope.root.data).ok()?;
    let qualified =
        EntityUri::qualify_path(EntityUri::extract_handler_path(&fields.uri), local_pid);
    if qualified != format!("/{}/{}", local_pid, entity_protocol::CONNECT_PATH)
        || entity_protocol::CONNECT_OPERATIONS.contains(&fields.operation.as_str())
    {
        return None;
    }
    Some(
        build_error_response(
            &fields.request_id,
            STATUS_NOT_SUPPORTED,
            "unsupported_operation",
            &format!(
                "system/protocol/connect implements no operation {:?} — in any state \
                 (§4.7 unimplemented-connect-operation row, §3.3's 501 row; 0.8.3.10)",
                fields.operation
            ),
        )
        .unwrap_or_else(|_| Envelope::new(envelope.root.clone())),
    )
}

/// §6.5 mutual minting: validate an inbound `reentry-grant` and install the
/// reciprocal capability on our acceptor endpoint, giving us originating
/// authority back over this connection. Best-effort — a malformed or
/// mis-granted frame is logged and dropped, leaving us without originating
/// authority (the pre-mutual-minting state), never breaking the connection.
/// Normative text: `PROPOSAL-SYMMETRIC-REENTRY-MUTUAL-MINTING` in
/// `entity-system-architecture`.
fn accept_reentry_grant(
    envelope: &Envelope,
    remote_peer_id: &str,
    remote_identity_hash: entity_hash::Hash,
    endpoint: Option<&Arc<dyn crate::remote::RemoteEndpoint>>,
) {
    let endpoint = match endpoint {
        Some(ep) => ep,
        None => return, // reentry disabled for this connection — nothing to hold it
    };
    // ⛔ **The reciprocal cap is the one THE ROOT NAMES** (F160's third
    // spelling, go `-20-a` §3) — not the first `system/capability/token` in
    // `included`, which is a first match in content-hash order over a map
    // anyone on the path can write. `reentry_grant_cap` is the one function
    // that answers *which cap does this grant frame carry*, and the minting
    // ledger asks it too; its doc carries the finding.
    let cap = match crate::remote::reentry_grant_cap(envelope) {
        Some(c) => c,
        None => {
            tracing::warn!(
                remote_peer = %remote_peer_id,
                "§6.5 reentry-grant: the root names no capability token — dropped"
            );
            return;
        }
    };
    // Structural integrity: the claimed content hash must recompute (a
    // substituted entity would otherwise index under the wrong hash).
    if cap.validate().is_err() {
        tracing::warn!(
            remote_peer = %remote_peer_id,
            "§6.5 reentry-grant: capability failed hash validation — dropped"
        );
        return;
    }
    // The grant MUST be authored (granter) by the peer we authenticated. A cap
    // with any other granter is useless anyway — the far side verifies
    // `granter == its own identity` at use-time — but rejecting here keeps the
    // authority we store honest and attributable.
    match entity_capability::CapabilityToken::from_entity(&cap) {
        Ok(token) => match token.granter {
            entity_capability::Granter::Single(g) if g == remote_identity_hash => {}
            _ => {
                tracing::warn!(
                    remote_peer = %remote_peer_id,
                    "§6.5 reentry-grant: granter is not the connected peer — dropped"
                );
                return;
            }
        },
        Err(e) => {
            tracing::warn!(
                remote_peer = %remote_peer_id,
                error = %e,
                "§6.5 reentry-grant: capability decode failed — dropped"
            );
            return;
        }
    }
    // Fail-fast on the granter signature, here at acceptance, instead of letting
    // the far side's chain walk be the only thing that ever checks it. An
    // unverifiable grant can authorize nothing, so installing it only trades this
    // named local drop for a `403 missing_signature` one dispatch later — at the
    // cross-peer seam, where it is hardest to attribute. Same three checks the
    // §5.5 walk runs on a single-sig root link (signature present for this
    // target, signer == granter, signature verifies under the granter's key),
    // and nothing more: the grantee/attenuation legs of the walk need entities
    // this frame does not carry.
    if let Err(reason) = verify_grant_signature(envelope, &cap, remote_identity_hash) {
        tracing::warn!(
            remote_peer = %remote_peer_id,
            reason = %reason,
            "§6.5 reentry-grant: granter signature did not verify — dropped"
        );
        return;
    }
    // ⛔ **SIGNALING step 1: the cap is kept WITH its proof, and every wield
    // carries it** (go `-20-e` §1, GR-20e-1). The proof is the granter identity
    // and the granter's signatures over the cap **that verify** — a decoy in
    // the grant frame is not carried on. This replaces the by-reference wield
    // (arch `cbe9dff`), which kept the cap alone and relied on the granter
    // resolving the rest from the ledger it minted into.
    let mut proof = HashMap::new();
    if let Some(granter_entity) = envelope.included.get(&remote_identity_hash) {
        if let Ok(granter) = entity_types::PeerData::from_entity(granter_entity) {
            for sig_entity in entity_entity::signatures_by_signer(
                envelope.included.values(),
                &cap.content_hash,
                &remote_identity_hash,
            ) {
                if entity_types::SignatureData::from_entity(sig_entity)
                    .is_ok_and(|sig| entity_handler::signature_verifies(&granter, &sig))
                {
                    proof.insert(sig_entity.content_hash, sig_entity.clone());
                }
            }
        }
        proof.insert(remote_identity_hash, granter_entity.clone());
    }
    endpoint.set_originating_capability(cap, proof);
    tracing::info!(
        remote_peer = %remote_peer_id,
        "§6.5: accepted reciprocal reentry grant — this acceptor may now originate"
    );
}

/// The single-sig signature leg of the §5.5 chain walk, run at grant-acceptance
/// time on the reciprocal cap. Returns the reason on failure so the caller logs
/// something attributable. Deliberately not `verify_capability_chain`: that also
/// resolves the *grantee* identity out of `included`, and the grantee here is
/// **us** — our own identity entity is not in a grant the dialer authored, so
/// the full walk would reject every well-formed grant.
fn verify_grant_signature(
    envelope: &Envelope,
    cap: &entity_entity::Entity,
    granter_hash: entity_hash::Hash,
) -> Result<(), &'static str> {
    let granter_entity = envelope
        .included
        .get(&granter_hash)
        .ok_or("granter identity entity absent from included")?;
    let granter = entity_types::PeerData::from_entity(granter_entity)
        .map_err(|_| "granter identity decode failed")?;
    entity_crypto::KeyType::from_label(&granter.key_type).map_err(|_| "unallocated key_type")?;

    // ⛔ **ANY signature over the capability BY ITS GRANTER that verifies
    // `[MUST]`** (F159, `0.8.3.29`) — a fifth site, beyond the four arch's §2
    // names, found by sweeping the locator rather than the list. This ran at
    // **grant acceptance** on the reciprocal capability: a decoy signature
    // over the cap, sorting below the genuine one, made this peer reject a
    // grant a counterpart had correctly issued it, and the symptom is a
    // handshake that completes with no authority rather than a refusal
    // anybody reads.
    if !entity_handler::any_signature_verifies(
        envelope.included.values(),
        &cap.content_hash,
        &granter_hash,
        &granter,
    ) {
        return Err("no signature over the capability by its granter verifies");
    }
    Ok(())
}

/// The §4.4 initial-scope assembly: the grants this peer issues a counterpart
/// that dials **in** — the resolver's answer (EXTENSION-ROLE §4.7) or the static
/// floor, unioned with any matching `system/capability/policy/{peer}` entry.
///
/// **One assembly, two callers** (arch ruling 2026-08-05, EXTENSION-SIGNALING
/// §6.5 (b) *Contents*): the §6.6 handshake below, and the §6.5 (b) reciprocal
/// mint (through [`mint_or_reuse_handshake_token`], -P). The reciprocal grant
/// is *the grant the minting peer would issue this counterpart as an inbound
/// dialer* — the assembled set, **not** the flat `default_connection_grants`
/// floor. Minting the bare floor while an inbound dialer receives the assembled
/// set gives the establishment whose justification is *symmetry* asymmetric
/// authority; both impls shipped that defect and `entity-core-go` measured it.
///
/// The mirror is symmetric **construction**, not identical grant sets: each peer
/// runs its own assembly against the counterpart, so A→B and B→A differ exactly
/// as A's and B's policy tables differ. That is correct — authority is
/// target-owned. There is no separate reciprocal-narrowing pass: the §4.4 union
/// happens here, once, in the one policy table.
///
/// A second copy of this logic is how the two directions drifted apart in the
/// first place, so the extraction is the fix as much as the call site is.
/// The §4.4 assembly's answer: the grants, **and the lifetime the matched
/// policy gives them**.
///
/// ⛔ **One value, because the two are one decision (S-7 rev 10).** *"Authority
/// a stranger can obtain expires"* — and which it is depends on the very policy
/// lookup the grants come from, so returning the grants alone sent the mint
/// looking the entry up a second time, or guessing. The lifetime is
/// `Option<u64>` and **`None` is a real answer**: a key the operator named in
/// an entry that sets no `ttl_ms` holds authority here with no `expires_at` at
/// all.
pub(crate) struct InboundGrant {
    pub(crate) grants: Vec<entity_capability::GrantEntry>,
    /// The `expires_at` to stamp, or `None` for *no `expires_at` on the wire*.
    pub(crate) expires_at: Option<u64>,
}

/// ⛔ `Err` when the policy entry could not be READ — never the floor alone,
/// which would be another key's grants and lifetime.
pub(crate) async fn assemble_inbound_grants(
    shared: &Arc<PeerShared>,
    grantee_hash: &entity_hash::Hash,
    remote_peer_id: &entity_crypto::PeerId,
    now_ms: u64,
) -> Result<InboundGrant, entity_store::StoreError> {
    // Resolver-first, static fallback. Matches the recognize-on-attestation
    // handoff §7 / Go's reference.
    let static_fallback = || {
        if shared.config.debug_open_grants {
            tracing::warn!("using debug open grants — all operations permitted");
            entity_capability::debug_open_grants()
        } else {
            entity_capability::default_connection_grants()
        }
    };
    // ⛔ An installed `GrantResolver` wins; else the peer's own §4.7
    // resolver, whose failed read REFUSES the handshake (`Err`, `500
    // storage_error`) — never the static fallback (step 5 (d2)).
    let resolved = if let Some(resolver) = shared.grant_resolver.as_ref() {
        resolver(remote_peer_id, grantee_hash)
    } else if let Some(resolver) = shared.policy_grant_resolver.as_ref() {
        resolver(*grantee_hash).await?
    } else {
        None
    };
    let mut grants = match resolved {
        Some(g) => {
            tracing::debug!(
                grant_count = g.len(),
                "grant resolver returned connection grants"
            );
            g
        }
        None => static_fallback(),
    };
    // ⛔ **The floor's seam strip is DELETED — revision 11 withdrew the seam
    // rule** (`entity-core-protocol` `42ee763`). The floor grants what the
    // operator's posture says it grants, seam handler names included; nothing
    // here reads a handler name. What bounds a mint at a caller's request is
    // S-15, and the handshake mint is not one of those: it is this peer's own
    // act under its own policy.
    // V7.62 §4.4 policy-table consultation: union the SHOULD floor with
    // any matched `system/capability/policy/{peer_pattern}` entry for
    // the connecting peer. Conditional on the capability handler being
    // registered (no-op when absent — backward-compat for peers without
    // the §6.2 handler).
    //
    // ⛔ **And the matched entry decides the LIFETIME — the floor alone sets
    // none** (§4.4 `[MUST]`, 0.8.3.26): *"A token the handshake or `renew`
    // mints under a policy entry — `default` included — carries that entry's
    // `ttl_ms` …; with no `ttl_ms`, no `expires_at`. … What the floor alone
    // grants is minted as above."* S-7 rev 10's *"a key no entry names …
    // carries `expires_at`"* did not survive the fold (rev 15 S-6), and this
    // seat kept it: a floor-only token expired in 24 h here and never at go or
    // py (go R-30q-1). What bounds the records a stranger can cause is §5.1's
    // record drop, not this lifetime.
    let mut expires_at = None;
    if shared
        .handler_registry
        .get(&format!("/{}/system/capability", shared.peer_id))
        .is_some()
    {
        if let Some(matched) =
            lookup_capability_policy(shared, grantee_hash, remote_peer_id.as_str()).await?
        {
            expires_at = handshake_mint_expiry(now_ms, &matched);
            // ⛔ **No seam strip and no `exact` branch here any more** —
            // revision 11 withdrew the rule that made a `default`-matched
            // entry's grants different from an exact-matched entry's. An entry
            // grants what it says it grants. `matched.exact` still decides the
            // **lifetime** above (S-15 / landed §5.6's `ttl_ms`), which is a
            // different question and the only one left that asks it.
            tracing::debug!(
                added = matched.grants.len(),
                exact = matched.exact,
                "§4.4 union: policy entry added grants to initial scope"
            );
            grants.extend(matched.grants);
        }
    }
    // §3 advertisement discipline: a peer MUST NOT grant authority it does not
    // advertise it serves (arch ruling 2026-08-05). Applied here, once, so the
    // §6.6 handshake and the §6.5 (b) reciprocal mint filter identically.
    //
    // Skipped under `debug_open_grants`, which is documented as bypassing all
    // authorization scoping — its wildcard handler scope is covered by no
    // single registered handler, so filtering would empty it. A posture that
    // already says "never use in production" does not get a second, subtler
    // production-only guarantee layered under it.
    if shared.config.debug_open_grants {
        return Ok(InboundGrant { grants, expires_at });
    }
    let advertised = advertised_served_scope(shared);
    // ⚠ **A dropped entry is a grant the operator wrote and the counterpart
    // never gets**, so it is a `warn!` naming the entry, never a count at
    // `debug!` (`K-24`, `entity-browser-rust`: every `Share` they authored
    // named several handlers in one entry, was a subset of no single
    // advertised entry, and authorized nothing, invisibly). The rule is
    // right — §5.6 covers a child grant by *some* parent grant, and the
    // ruling imports that relation — so the remedy is one entry per handler.
    grants.retain(|entry| {
        let covered =
            entity_capability::advertisement_covers(&advertised, entry, shared.peer_id.as_str());
        if !covered {
            tracing::warn!(
                remote = %remote_peer_id.as_str(),
                handlers = ?entry.handlers.include,
                operations = ?entry.operations.include,
                resources = ?entry.resources.include,
                "§3 advertisement filter dropped a grant entry no single advertised \
                 handler covers; an entry naming several handlers must be split, one per handler"
            );
        }
        covered
    });
    Ok(InboundGrant { grants, expires_at })
}

/// ⛔ **THE HANDSHAKE MINT'S LIFETIME, from the entry that matched `[MUST]`**
/// (§4.4, 0.8.3.26): *"A token the handshake or `renew` mints under a policy
/// entry — `default` included — carries that entry's `ttl_ms` (§5.6's rules,
/// `0` included); with no `ttl_ms`, no `expires_at`."*
///
/// ⚠ **S-7 rev 10's split is WITHDRAWN** — *"a key that no policy entry names
/// … carries `expires_at`"* and *"a key matched only by `default` always gets
/// one: the lesser of `default`'s `ttl_ms` and the peer's own value"*. The fold
/// (rev 15 S-6) kept neither, and this seat ran both until go's R-30q-1.
///
/// ⚠ **Rev 9's blanket MUST expired the operator's own remote authority**, and
/// through it every durable remote installation — a continuation's cross-peer
/// dispatch chain, a compute subgraph's installation grant, a role derived by a
/// remote administrator. Landed §6.9a.2 makes the handshake's policy grant
/// *"the path by which a remote peer receives authority over the local peer's
/// namespace"*, so when that grant died, so did everything rooted in it. **The
/// threat the MUST answered was a free identity's, and a key the operator named
/// is not free.**
///
/// ⚠ **No new field.** `ttl_ms` is landed §3.6's existing ceiling on tokens
/// minted under the entry; rev 10 extends its reach from the `request` path to
/// the handshake. A seat whose mint ignores `ttl_ms` today now reads it.
/// ⛔ **May R3a reuse a cached handshake token, given the lifetime policy gives
/// NOW?**
///
/// Three arms, and each one is a defect if it is missing:
///
/// - **no lifetime due, none on the token** → reuse. The operator named this
///   key in an entry with no `ttl_ms`; the token is durable and stays.
/// - **a lifetime due and the token has none, or the other way round** → mint
///   fresh. The operator moved the key between the named and the free tier, and
///   the token is from the old regime.
/// - **both present** → reuse only while **more than half remains** and **no
///   more than all of it**. The lower bound makes a reconnect extend authority
///   rather than hand back a token about to die; ⚠ **the upper bound is what
///   makes a SHORTENED `ttl_ms` take effect at the next handshake** instead of
///   whenever the old token happens to age out.
fn lifetime_agrees(cached: Option<u64>, due: Option<u64>, now_ms: u64) -> bool {
    match (cached, due) {
        (None, None) => true,
        (Some(cached_expiry), Some(due_expiry)) => {
            let full = due_expiry.saturating_sub(now_ms);
            let remaining = cached_expiry.saturating_sub(now_ms);
            remaining * 2 > full && remaining <= full
        }
        _ => false,
    }
}

fn handshake_mint_expiry(now_ms: u64, matched: &MatchedPolicy) -> Option<u64> {
    // §4.4: the matched entry's `ttl_ms`, `default` included — with none, no
    // `expires_at`. `matched.exact` no longer asks anything here (go R-30q-1).
    let from_ttl = matched.ttl_ms.map(|ttl| now_ms.saturating_add(ttl));
    // ⛔ **THE ENTRY'S OWN `expires_at` CAPS THIS MINT WHILE THE ENTRY IS LIVE,
    // AND ONLY THEN, AND ONLY WHEN `ttl_ms` SET A LIFETIME TO CAP** (B C-9 as
    // ruled 2026-10-13; go `-10-13-e` §1, `-10-14-a` §4).
    //
    // ⭐ **Two of go's rows contradict each other under any simpler rule, and
    // only this composition satisfies both.** Each condition below is
    // load-bearing for one of them, which is why none is defensive:
    //
    // | row | the entry | wants |
    // |---|---|---|
    // | `handshake_token_lifetime_is_the_entry_s` | named, **no `ttl_ms`**, `expires_at` ≈ now + 24 h (configured by an ordinary connection grant) | **no `expires_at` at all** |
    // | `c9_dead_entry_keeps_ttl_not_expiry`, its positive control | named, `ttl_ms` 1 h, `expires_at` = now + 3 min (configured under a short-lived token) | expires **≤ now + 3 min** |
    // | the same row, once the configurer is revoked | the same entry, now **dead** | expires at **now + 1 h** — C-9: *"it does not make the token expire on arrival"* |
    //
    // So `None` stays `None` (S-6 is exhaustive there, and an absolute instant
    // must not manufacture a lifetime the entry declined to set); `Some` takes
    // the lesser of the two; and a dead entry's instant is in the **past**, so
    // capping by it would hand back a token that is born expired.
    //
    // ⚠ **This replaces a deliberate, filed departure, and the departure was
    // half right.** The previous reading was *"the entry's `expires_at` never
    // bounds the handshake mint"* — taken because S-6 specifies this mint's
    // lifetime completely and go's first row went red the other way. It was
    // right about that row and wrong about the second. **The discriminator is
    // not WHICH SITE but WHETHER `ttl_ms` SET A LIFETIME TO BOUND**, which
    // neither seat guessed: both of us reached for a site-shaped rule for a
    // condition-shaped one. Routed to arch at the time; C-9 is the answer.
    match (from_ttl, matched.live) {
        (Some(t), true) => Some(match matched.expires_at {
            Some(entry_exp) => t.min(entry_exp),
            None => t,
        }),
        (other, _) => other,
    }
}

/// The **advertised served-scope** this peer filters its §4.4 assembly
/// against: one grant entry per registered handler, naming that handler with
/// the other three axes unconstrained.
///
/// **The unexpressed axes are unconstrained, not empty.** A handler manifest
/// says which handler and (here) which operations; it says nothing about
/// resources or peers. Reading an unexpressed axis as *empty* would make the
/// §4.4 floor filter itself away — its first entry carries
/// `resources: [system/type/*, system/handler/*]` — so *unconstrained* is the
/// only reading under which the ruling has a fixed point.
///
/// ⛔ **AND `*` IS NOT THE UNCONSTRAINED SPELLING ON THE RESOURCE AXIS —
/// `/*/*` IS.** `canonicalize` turns a bare `*` into `/{local_peer_id}/*`, so
/// an advertised `resources: ["*"]` says *any path in MY namespace*, and the
/// subset test then **drops every grant entry that names a foreign-namespace
/// resource** — `/*/*`, or `entity://{peer}/…`. That is a narrowing of an axis
/// this function's own contract calls unconstrained, and it drops the grant
/// silently: the counterpart is handed a token missing the entry and nothing
/// says so.
///
/// ⚠ **It was invisible until rev 10, and the thing that exposed it is in
/// another file.** Through rev 9 the seam gate asked the tree who the operator
/// had named, so a dropped `system/validate/*` entry changed no verdict. Rev
/// 10's gate reads the **token**, and `entity-core-go`'s harness writes its
/// four seam entries with `resources: ["*", "/*/*"]` — so on the old spelling
/// every one of them was dropped here and the harness's token named no seam.
/// A whole category would have gone red for a reason neither seat would have
/// looked for. Measured at this seat (`advertisement_covers` probe); routed.
///
/// **`operations` is `*` deliberately, and it is the one place we did not
/// build to our own reading.** Our interface entities *do* express an
/// operations list, so constraining that axis is the more faithful reading of
/// "MUST NOT grant authority it does not advertise it serves". `entity-core-go`
/// (`advertisedServedScope`, `core/peer/peer.go`) advertises `*` and routes the
/// per-handler narrowing through a handler-declared `MaxScope` instead. The
/// filter only ever *drops*, so a stricter reading here would hand a
/// counterpart strictly less authority than a Go peer in the same
/// configuration — an observable cross-impl divergence in grant contents, for a
/// question arch has not ruled on. Converged and routed rather than shipped.
///
/// Evaluated at assembly time, which is the only time the assembly exists: a
/// handler registered a second later was not advertised when the grant was
/// authored, and the grant is not retroactively widened.
fn advertised_served_scope(shared: &Arc<PeerShared>) -> Vec<entity_capability::GrantEntry> {
    let qualified_prefix = format!("/{}/", shared.peer_id);
    shared
        .handler_registry
        .patterns()
        .into_iter()
        .map(|pattern| {
            // Registry keys are peer-qualified (`/{peer_id}/system/tree`);
            // grant handler scopes are bare (`system/tree`) and canonicalize
            // to the qualified form. Compare in the bare frame so both sides
            // canonicalize under `local_peer_id` identically.
            let bare = pattern
                .strip_prefix(&qualified_prefix)
                .unwrap_or(&pattern)
                .to_string();
            entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec![bare]),
                // `/*/*`, not `*` — see this function's doc. `*` canonicalizes
                // to this peer's own namespace and would drop every grant entry
                // naming a foreign-namespace resource.
                resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
                operations: entity_capability::IdScope::new(vec!["*".into()]),
                // ⛔ **And `None` is not the unconstrained spelling on the
                // PEERS axis either.** In a real grant, absent `peers` means
                // *no cross-peer authority*, so the subset test correctly
                // refuses a child claiming `peers: ["*"]` under it. In an
                // **advertisement** that reading is the empty-axis mistake this
                // doc warns about one paragraph up: it dropped every grant
                // entry that expressed dimension 4 at all. Both halves of the
                // same bug, and the resource half alone does not fix it.
                peers: Some(entity_capability::IdScope::all()),
                constraints: None,
                allowances: None,
            }
        })
        .collect()
}

/// ⭐ **What an established session knows about its authenticated peer** —
/// §4.2a's *"the session already carries both peers' authenticated
/// identities"*, made a value.
///
/// ⛔ **This exists because `connect:renew` carries no `author` and no
/// `capability`** (§4.4, §4.2a). `authenticate` can read its caller's identity
/// out of the frame it just verified; `renew` has no such frame, and the only
/// honest source is the session. Passing these four as a struct rather than
/// reaching for `ctx` or a frame field is what makes that unmistakable at the
/// call site — and `AGENTS.md`'s §6.8 rule is the same shape one level up:
/// *reading the propagated value as an authority is the defect the rule
/// prevents.*
#[derive(Debug, Clone)]
pub(crate) struct AuthenticatedSession {
    /// The authenticated remote `peer_id`.
    pub(crate) remote_peer_id: entity_crypto::PeerId,
    /// The remote's **authored** identity `content_hash` — the `signature.signer`
    /// verified at `authenticate`, never a re-derivation (§1.8, §4.5a item 4).
    pub(crate) remote_identity_hash: entity_hash::Hash,
    /// The remote's public key, as presented. Recorded on the session entity.
    pub(crate) remote_public_key: Option<Vec<u8>>,
    /// The remote's **verified `system/peer` entity** — §3a's caller-side
    /// input, kept rather than re-derived (see
    /// [`entity_protocol::Connection::remote_identity`]).
    pub(crate) remote_identity: Option<entity_entity::Entity>,
    /// The connection's negotiated active `content_hash_format` (§4.5a).
    pub(crate) active_hash_format: u8,
    /// **The name of the channel binding this session runs over** (§4.3).
    ///
    /// ⛔ **The dispatcher reads it for exactly one thing: whether the binding
    /// is SECURE** (channel §3's three readers — here it is the sibling's
    /// §4.2a). A request whose author is this session's peer needs no
    /// `expires_at` over a secure binding and MUST carry one otherwise.
    pub(crate) channel: String,
    /// What a `connect:renew` on this session counts against under §4.10(h):
    /// the accepted transport's source (`preauth::source_key`). Empty on a
    /// dialed session, which observed no source; the total still applies.
    pub(crate) handshake_source: String,
}

impl AuthenticatedSession {
    /// The two facts §4.2a's rules read about a session, and no more.
    pub(crate) fn facts(&self) -> entity_protocol::carried::SessionFacts<'_> {
        entity_protocol::carried::SessionFacts {
            remote_identity_hash: self.remote_identity_hash,
            channel: &self.channel,
        }
    }

    /// Read it off a connection that has completed `authenticate`.
    ///
    /// `None` before establishment — which is not a degraded mode but the
    /// §4.2 rule: *"Before establishment the responder accepts only
    /// `authenticate` and what is pipelined behind it. Anything else ends the
    /// session with no frame."*
    pub(crate) fn of(conn: &Connection) -> Option<Self> {
        Some(AuthenticatedSession {
            remote_peer_id: conn.remote_peer_id.clone()?,
            remote_identity_hash: conn.remote_identity_hash?,
            remote_public_key: conn.remote_public_key.clone(),
            remote_identity: conn.remote_identity.clone(),
            active_hash_format: conn.active_hash_format,
            channel: conn.channel.clone(),
            handshake_source: String::new(),
        })
    }
}

/// Build the authenticate-response envelope for a received authenticate
/// EXECUTE.
///
/// Per spec §4.4, the response carries an EXECUTE_RESPONSE whose
/// `result` is a `system/capability/grant` and whose `included` map
/// has the capability token entity + local identity + capability
/// signature. The capability is built from the configured grant
/// resolver (EXTENSION-ROLE §4.7 initial-grant policy) with a static
/// fallback (debug_open_grants in dev, otherwise default_connection_
/// grants).
///
/// Mutates `conn.state` from `AwaitingAuthenticate` to `Established`
/// on success and sets `conn.remote_peer_id` + `conn.remote_public_key`.
pub(crate) async fn build_authenticate_response_envelope(
    auth_envelope: &Envelope,
    conn: &mut Connection,
    shared: &Arc<PeerShared>,
) -> Result<Envelope, PeerError> {
    let (remote_peer_id, auth_request_id) = conn
        .process_authenticate(auth_envelope)
        .map_err(PeerError::Protocol)?;

    tracing::info!("authenticated remote peer: {}", remote_peer_id);

    // `process_authenticate` has just set every field this reads, so the
    // `ok_or` is total-function hygiene rather than a permissive fallback.
    let session = AuthenticatedSession::of(conn).ok_or_else(|| {
        PeerError::ConnectionError(
            "process_authenticate returned Ok without setting the session identity".into(),
        )
    })?;
    build_connection_grant_response(&auth_request_id, &session, shared).await
}

/// ⭐ **What the `authenticate` exchange delivers — the one body, shared with
/// `connect:renew`** (§4.4, `0.8.3.26`).
///
/// §4.4 does not describe `renew`'s result, it *identifies* it: *"It returns
/// what the `authenticate` exchange would deliver now."* So this is one
/// function with two callers rather than two functions that agree, and the
/// difference between them is only **who proved what**:
///
/// - `authenticate` runs §4.6 steps 1–3 first and then calls this;
/// - `renew` calls it alone, *"on an established session only, with no `author`
///   and no `capability` — it is the session's own operation"* (§4.2a). The
///   session already carries both peers' authenticated identities, which is
///   precisely the exemption §4.2 exists to provide.
///
/// ⛔ **"Would deliver NOW" is the whole of why `renew` exists, and it falls
/// out of sharing this body rather than being implemented.** §4.2: *"The
/// authenticate exchange delivers the granter's current grant for that identity
/// **under its current policy**."* Every freshness rule this function already
/// obeys — `now_ms` from `F` and never the raw wall clock, the three R3a reuse
/// guards, `lifetime_agrees` against what policy gives *now* — is therefore
/// `renew`'s semantics too. A second implementation would have had to restate
/// all of them, and the one it forgot would be the defect: an operator
/// narrowing a policy entry's `ttl_ms` and a holder calling `renew` would get
/// the old lifetime back.
///
/// `remote_peer_id` and `conn.remote_identity_hash` are the authenticated
/// identity — read from the connection, never from the calling frame, because
/// `renew` carries no `author` to read one from.
///
/// ⛔ **Every read here is one that may wait and fail, and a failed one is
/// `PeerError::Storage`** (`500 storage_error`, nothing minted): the policy
/// entry (read as absent, a named key fell to `default` — other grants, other
/// lifetime), the session row and the token it would reuse, and that token's
/// revocation marker (read as absent, a revoked token was handed back).
/// ⛔ **The one live handshake token this peer holds out to `grantee_hash`:
/// reused when it may be, else minted fresh, and the token it replaces
/// revoked** (§4.2's reuse conditions; post-`0.8.3.33` -P DRAFT 2 §4).
///
/// **Both ends of a handshake deliver one, so both call this** (-P DRAFT 2:
/// *"a token the dialing peer delivers to the peer it dials is a handshake
/// token that peer holds"*): `authenticate` and `renew` at the dialed end
/// ([`build_connection_grant_response`]), and the §6.5 reciprocal grant at the
/// dialing end. One slot — the `PeerSession`'s `minted_capability` — so a
/// dialer and a dialed end reuse each other's token rather than revoking the
/// one a reverse-direction session is using (go `-24-a` §1.1).
///
/// ⚠ The reads that decide reuse fail closed: a slot, marker or record that
/// could not be READ is the caller's storage refusal, never *absent*.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn mint_or_reuse_handshake_token(
    shared: &Arc<PeerShared>,
    grantee_hash: entity_hash::Hash,
    remote_peer_id: &str,
    remote_public_key: Option<Vec<u8>>,
    active_format: u8,
    inbound: InboundGrant,
    now_ms: u64,
) -> Result<entity_entity::Entity, PeerError> {
    let InboundGrant {
        grants,
        expires_at: policy_expiry,
    } = inbound;
    // §4.5a item 1a: the granter is the identity, authored at the floor.
    let local_identity = shared
        .keypair
        .peer_entity()
        .map_err(|e| PeerError::ConnectionError(format!("build identity: {}", e)))?;
    let session_path = format!(
        "/{}/{}",
        shared.peer_id,
        crate::session_entity::PeerSession::relative_path(&grantee_hash)
    );
    // ⛔ **B1: the slot is held from this read to the commit of its write**
    // (post-`0.8.3.39` -B §4.2, "in the same step"). Two authenticates for one
    // identity each read the same prior and revoked only it, and both fresh
    // tokens stayed live (go's `B1-a`, 2 honored of 6). `crate::session_slot`.
    let _slot = crate::session_slot::lock(&session_path).await;
    // The slot's bytes as read, kept so a mint that fails after writing the
    // slot can put it back exactly (`-29-h`: both or neither).
    let prior_slot = shared.tree.load(&session_path).await?;
    let existing_session = prior_slot.clone().and_then(|e| {
        match crate::session_entity::PeerSession::from_entity(&e) {
            Ok(s) => Some(s),
            Err(err) => {
                tracing::warn!(
                    path = %session_path,
                    error = %err,
                    "R6: existing session entity failed to decode; minting fresh"
                );
                None
            }
        }
    });
    // The token the session would reuse, and its revocation marker, are read
    // here, before the reuse decision, so a failed read refuses rather than
    // reading as *no token* or *not revoked*.
    let minted_cap = match existing_session
        .as_ref()
        .and_then(|session| session.minted_capability.as_ref())
    {
        Some(minted) => shared.content_store.load(&minted.hash).await?,
        None => None,
    };
    let minted_cap_marked = match minted_cap.as_ref() {
        Some(cap_entity) => {
            shared
                .location_index
                .probe(&entity_hash::revocation_marker_path(
                    shared.peer_id.as_str(),
                    &cap_entity.content_hash,
                ))
                .await?
        }
        None => false,
    };
    // -K §4.2's *its issuance record is held*, read before the reuse decision
    // like the marker: a record that could not be read is `500`, never *not
    // held* (which would mint fresh over a failed read).
    let minted_cap_recorded = match minted_cap.as_ref() {
        Some(cap_entity) => {
            entity_handler::holds_issuance_record_async(
                shared.peer_id.as_str(),
                &cap_entity.content_hash,
                shared.location_index.as_ref(),
            )
            .await?
        }
        None => false,
    };
    // -P: the token this mint would replace, kept past the reuse test below.
    let prior_cap = minted_cap.clone();
    let reused_cap_entity = minted_cap.and_then(|cap_entity| {
        if !cap_is_live(&cap_entity, now_ms) {
            return None;
        }
        // ⛔ **R3a's REUSE MEETS THE EXPIRY RULE, and three things have to be
        // true `[MUST]`** (rev 9 A-25, taken as a property by rev 10: *"a
        // handshake never returns a capability that is revoked, or not valid now
        // on this peer's clock"*; go's trap T-2, which it hit and routed):
        //
        // 1. **a token a marker names is never handed back.** A holder that
        //    revokes its own handshake token by case (a) and reconnects used to
        //    get the same one back — the revocation was real, bound, and
        //    bypassed;
        // 2. **never one minted under a clock since set back**, which is not
        //    valid now;
        // 3. **and the lifetime must still be the one policy gives NOW** — see
        //    `lifetime_agrees` below.
        let cached = entity_capability::CapabilityToken::from_entity(&cap_entity).ok()?;
        // …a `created_at` ahead of now means the clock was set back since: the
        // token is not yet valid and `cap_is_live` above cannot see it (that
        // reads `not_before`, which a mint does not set). go's R9-3, third
        // guard.
        if cached.created_at > now_ms {
            tracing::debug!(
                path = %session_path,
                "the minted token is stamped ahead of this peer's F — the clock \
                 was set back since; minting fresh"
            );
            return None;
        }
        // ⛔ **A TOKEN REUSED ACROSS HANDSHAKES MUST MATCH THE CURRENT LIFETIME**
        // (go's note from building rev 10, and the reason it is a rule rather
        // than a nicety): without the upper clause, **shortening an entry's
        // `ttl_ms` would not take effect until the old token aged out** — the
        // operator narrows the entry and the peer keeps handing back the long
        // token. Without the lower clause a reconnect hands back a token about
        // to die rather than extending the holder's authority.
        if !lifetime_agrees(cached.expires_at, policy_expiry, now_ms) {
            tracing::debug!(
                path = %session_path,
                "the minted token's lifetime is not the one policy gives now; minting fresh"
            );
            return None;
        }
        if minted_cap_marked {
            tracing::debug!(
                token = %cap_entity.content_hash,
                "the minted token this session would reuse is revoked; minting fresh"
            );
            return None;
        }
        // §4.5a item 5: a cap chain has a self-consistent content_hash_format
        // and does not cross format boundaries. A cached cap minted under a
        // format other than this connection's active format MUST NOT be
        // reused — mint fresh under the active format.
        if cap_entity.content_hash.algorithm != active_format {
            tracing::debug!(
                path = %session_path,
                cached = cap_entity.content_hash.algorithm,
                active = active_format,
                "R6/§4.5a: cached cap format != connection active; minting fresh"
            );
            return None;
        }
        // -K §4.2: *"A granter MAY return a previously minted token only if it
        // is unexpired, unrevoked, its issuance record is held (§5.1), …"* — a
        // token minted before the record existed, or whose record was dropped,
        // is never handed back: it would be refused the moment it was used.
        if !minted_cap_recorded {
            tracing::debug!(
                token = %cap_entity.content_hash,
                "the minted token this session would reuse has no issuance record; minting fresh"
            );
            return None;
        }
        let cached_token = entity_capability::CapabilityToken::from_entity(&cap_entity).ok()?;
        // Grants-changed check (§9.1 R6-e — mint fresh + overwrite).
        if cached_token.grants != grants {
            tracing::debug!(
                path = %session_path,
                "R6: cached session grants differ from current; minting fresh"
            );
            return None;
        }
        tracing::debug!(
            grantee = %remote_peer_id,
            token = %cap_entity.content_hash,
            "R6: reusing minted cap via session entity"
        );
        Some(cap_entity)
    });

    let cap_entity = if let Some(entity) = reused_cap_entity {
        entity
    } else {
        // ⛔ **AUTHORITY A STRANGER CAN OBTAIN EXPIRES, AND A NAMED KEY'S
        // LIFETIME IS ITS POLICY ENTRY'S `[MUST]`** (S-7 rev 9, scoped rev 10).
        // *"Then every record a free identity can cause expires, and the store
        // is bounded by the rate the peer admits times the lifetimes it
        // issues."* This one field is what replaced the quota, `charged_to`,
        // the `429` and the whole chosen set — and `handshake_mint_expiry` is
        // where the scoping lives, so that the operator's own remote authority
        // survives its own handshake.
        let mut cap_token = entity_capability::CapabilityToken {
            minted_under: None,
            grants,
            granter: entity_capability::Granter::Single(local_identity.content_hash),
            grantee: grantee_hash,
            parent: None,
            created_at: now_ms,
            expires_at: policy_expiry,
            not_before: None,
            delegation_caveats: None,
            // -K §3.6: a runtime mint draws its own nonce (Amendments 2–4).
            nonce: Some(entity_capability::Nonce::fresh()),
        };
        let mut cap_entity = cap_token
            .to_entity_with_format(active_format)
            .map_err(|e| PeerError::ConnectionError(format!("build cap token: {}", e)))?;
        // ⛔ **A candidate a marker names is never handed out, and the loop
        // REDRAWS THE NONCE** (-K Amendments 2–4; go's T-2, G-20c-1 item 4).
        // Every runtime mint carries a fresh 16-byte nonce, so a collision with
        // a revoked token is a CSPRNG failure, not a clock coincidence: the
        // loop draws again rather than stepping `created_at` (a clock that
        // can be set back was the only thing the old step varied). Eight
        // attempts is a bound, not a retry loop.
        //
        // ⛔ **And the bound REFUSES** (G-20c-1 item 4, -K Amendment 3): a
        // candidate still marked after the last attempt is never returned —
        // `500 internal_error`. The loop this replaced fell out of its eighth
        // attempt and recorded and signed that candidate, already revoked.
        let mut attempts = 0;
        loop {
            // ⛔ A marker that could not be read is `500`, never *not revoked*:
            // handing out a token a marker may name is the defect this loop
            // exists for.
            let revoked = shared
                .location_index
                .probe(&entity_hash::revocation_marker_path(
                    shared.peer_id.as_str(),
                    &cap_entity.content_hash,
                ))
                .await?;
            if !revoked {
                break;
            }
            attempts += 1;
            if attempts > 8 {
                return Err(PeerError::NoUnrevokedCandidate);
            }
            cap_token.nonce = Some(entity_capability::Nonce::fresh());
            cap_entity = cap_token
                .to_entity_with_format(active_format)
                .map_err(|e| PeerError::ConnectionError(format!("build cap token: {}", e)))?;
        }
        // ⛔ -K §5.1 / §4.2: *"The token it mints, at `authenticate` or
        // `renew`, is recorded before the response is sent."* The record holds
        // the token in the content store too, so future session-entity hits
        // resolve. **A record that does not land fails the handshake**: no
        // token is delivered (`500 storage_error` / `507 storage_full`).
        entity_handler::record_issuance_async(
            shared.peer_id.as_str(),
            &cap_entity,
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
        )
        .await?;
        // Build the minted-cap reference (root cap ⇒ chain length 1).
        let minted_ref = crate::session_entity::CapabilityRef {
            hash: cap_entity.content_hash,
            chain: vec![cap_entity.content_hash],
        };
        // Preserve any pre-existing held_capability from an earlier
        // outbound dial to this peer (§9.1 R6-a — one entity per peer,
        // two cap fields, populated from whichever direction handshook).
        let session_to_write = match existing_session {
            Some(prior) => prior.with_minted(minted_ref, now_ms),
            None => crate::session_entity::PeerSession::new_minted(
                remote_peer_id.to_string(),
                grantee_hash,
                remote_public_key,
                minted_ref,
                now_ms,
                None,
            ),
        };
        match shared
            .tree
            .put_async(&session_path, session_to_write.to_entity())
            .await
        {
            Ok((_, entity_store::WriteOutcome::Committed)) => {}
            Ok((_, entity_store::WriteOutcome::Halted(cascade))) => tracing::warn!(
                path = %session_path,
                halted = ?cascade.consumers_halted.iter().chain(&cascade.consumers_errored)
                    .map(|h| h.consumer_name.as_str()).collect::<Vec<_>>(),
                "R6: the session entity is bound, and a consumer halted"
            ),
            // ⛔ -P: the slot is what names the one live token. A slot that
            // was not written leaves the new token live and unnamed — the next
            // mint could not revoke it — so the mint fails, nothing delivered.
            Err(e) => {
                tracing::warn!(
                    path = %session_path,
                    error = %e,
                    "-P: the session slot naming the minted token was not written; \
                     refusing to deliver a token no slot names"
                );
                // `-29-h`: a failed step leaves the state before it — the fresh
                // token's record goes too (a recorded, unrevoked token is one
                // this peer MAY return later), and nothing was revoked yet.
                let _ = entity_handler::drop_issuance_record_async(
                    shared.peer_id.as_str(),
                    &cap_entity.content_hash,
                    shared.pipeline.as_ref(),
                )
                .await;
                return Err(PeerError::ConnectionError(format!(
                    "the handshake token's slot was not written: {e}"
                )));
            }
        }
        // ⛔ **-P: A TOKEN A FRESH MINT REPLACES IS REVOKED `[MUST]`**
        // (post-`0.8.3.33` -P DRAFT 2 §4, arch `-24-a` §2.2). Nothing ended the
        // replaced token, and a handshake token with no `ttl_ms` has no
        // `expires_at`: after the operator narrowed a remote's entry and then
        // withdrew it as CAP-4 says (revoking the token the slot named), the
        // remote presented the one before and was admitted, wide. Revoked as
        // the new one is recorded, the slot names the one live token, so CAP-4's
        // withdrawal ends everything outstanding. An expired or already-revoked
        // prior owes no marker. ⚠ A marker that does not land fails the mint:
        // a token is never delivered beside a live one it replaced.
        //
        // ⛔ **And it is the LAST write, undone with the rest on failure**
        // (`-29-h`, K-29b-2: *"in the same step"* is both or neither). It ran
        // between the record and the slot, so a slot write that failed left
        // the remote's live token REVOKED and the fresh record bound — a
        // refused `renew` changing the remote's authority. Now: record, slot,
        // then this; a marker that does not land puts the slot back as it was
        // read and drops the fresh record. go (`553644cd`) and py (`-30-a`
        // §2) had the same order and fixed it the same way.
        if let Some(prior) = prior_cap.as_ref() {
            if prior.content_hash != cap_entity.content_hash
                && cap_is_live(prior, now_ms)
                && !minted_cap_marked
            {
                let prior_expiry = entity_capability::CapabilityToken::from_entity(prior)
                    .ok()
                    .and_then(|t| t.expires_at);
                if let Err(e) = entity_handler::write_revocation_marker_async(
                    shared.peer_id.as_str(),
                    &prior.content_hash,
                    local_identity.content_hash,
                    prior_expiry,
                    now_ms,
                    shared.content_store.as_ref(),
                    shared.pipeline.as_ref(),
                )
                .await
                {
                    let _ = match prior_slot.clone() {
                        Some(before) => shared
                            .tree
                            .put_async(&session_path, before)
                            .await
                            .map(|_| ()),
                        None => shared.tree.remove_async(&session_path).await.map(|_| ()),
                    };
                    let _ = entity_handler::drop_issuance_record_async(
                        shared.peer_id.as_str(),
                        &cap_entity.content_hash,
                        shared.pipeline.as_ref(),
                    )
                    .await;
                    return Err(e.into());
                }
                tracing::debug!(
                    grantee = %remote_peer_id,
                    replaced = %prior.content_hash,
                    by = %cap_entity.content_hash,
                    "-P: revoked the handshake token this mint replaces"
                );
            }
        }

        // ⛔ B1: committed before the slot is released — a deferred store's
        // pending write is invisible to the next holder, which would read the
        // prior again. A commit that fails delivers nothing (`507`/`500`).
        entity_store::scope::commit_now().await?;
        cap_entity
    };

    // Amendment 12 §A3: `connected` on establish (§6.2), responder side —
    // written as the connection capability is granted (cap-reuse and
    // fresh-mint paths both land here). The dialer's mirror write is in
    // remote.rs `get_or_connect` / lib.rs `connect_to`. No `connection`
    // path ref: the responder records no system/connection entity (it
    // holds no dialable address for the remote — ruling C establish
    // writes are dialer-side).

    Ok(cap_entity)
}

pub(crate) async fn build_connection_grant_response(
    request_id: &str,
    session: &AuthenticatedSession,
    shared: &Arc<PeerShared>,
) -> Result<Envelope, PeerError> {
    let auth_request_id = request_id.to_string();
    let AuthenticatedSession {
        remote_peer_id,
        remote_identity_hash,
        remote_public_key,
        remote_identity: _,
        active_hash_format,
        channel: _,
        handshake_source: _,
    } = session;
    let remote_peer_id = remote_peer_id.clone();

    // §4.5a item 1a: the local identity is authored at the ECFv1-SHA-256 floor
    // whatever the active format — the one exception to item 1's
    // author-under-the-active-format rule. The granter reference we mint is
    // therefore the same bytes the remote derives from our peer-id, on this
    // connection and every other.
    let active_format = *active_hash_format;
    let local_identity = shared
        .keypair
        .peer_entity()
        .map_err(|e| PeerError::ConnectionError(format!("build identity: {}", e)))?;

    // V7 §1.8 (v7.69): the cap `grantee` is the remote's **authored**
    // identity `content_hash` — the `signature.signer` we just verified in
    // `process_authenticate` — NOT a re-derivation under our local format.
    // Re-deriving would manufacture a second content_hash for one identity
    // and break the `grantee == author` equality on a cross-format
    // connection (the precise §1.8 violation v7.69 names). Under §4.5a the
    // active format is one value for the connection, so the authored remote
    // identity is already in `active_format`.
    let grantee_hash = *remote_identity_hash;

    // ⛔ **S-9's `401 peer_revoked` gate at `authenticate` is DELETED** —
    // revision 12 withdrew S-9 entirely. Revision 14's §1.12 puts it in the
    // threat model instead, under *Not provided*: *"protection from a stolen
    // identity key — to whoever dials its `peer_id` or verifies its signatures
    // the thief IS that peer (P-1 authenticates it), until each counterparty's
    // operator withdraws what its policy and tokens grant that identity."*
    //
    // So `authenticate` asks §4.7's four questions and nothing about the key's
    // standing. What bounds a stolen key is the operator's policy entry and
    // `revoke` of the tokens it holds.

    // ⛔ **A MINT STAMPS BY THE CLOCK ITS VALIDITY IS JUDGED ON `[MUST]`**
    // (S-8; go's trap T-1, which it hit building rev 9).
    //
    // `F`, not the raw wall clock — `entity_capability::wall_clock_ms()` is the
    // wall clock **through the declared seam's offset**, which is what §5.5's
    // predicate reads. ⚠ **Invisible until a seam moves `F`, and then it is a
    // live defect**: with `expires_at` now mandatory below, a token minted at
    // raw-wall-clock `t` on a peer whose `F` is ten years ahead is **already
    // expired** the moment it is used, and the renewal that would fix it
    // re-issues the same already-expired token. go measured exactly that.
    let now_ms = entity_capability::wall_clock_ms();

    // Connection grants — the §4.4 assembly, shared with the §6.5 (b)
    // reciprocal mint (see `assemble_inbound_grants`), which also answers what
    // lifetime the matched policy gives them (S-7 rev 10). **Assembled after
    // `now_ms`**, because the lifetime is a function of it.
    let InboundGrant {
        grants,
        expires_at: policy_expiry,
    } = assemble_inbound_grants(shared, &grantee_hash, &remote_peer_id, now_ms).await?;

    // R6 (PROPOSAL §9 rulings) — session+capability as tree entity.
    //
    // Granter side: I'm being dialed. After authenticating remote, I
    // mint (or reuse, per R3a) the connection-handshake cap and record
    // it as `minted_capability` on
    // `/{local_peer_id}/system/peer/session/{remote_peer_id}`.
    //
    // Flow: probe the session path; on hit with `minted_capability`
    // pointing to a live cap whose grants match what we'd grant now,
    // reuse the cap entity. Otherwise mint fresh + write/update the
    // session entity (preserving any pre-existing `held_capability`
    // from a prior outbound dial to this peer).
    //
    // §9.1 R6-a (reconciliation with §7.1 #2, load-bearing):
    // `minted_capability` is granter bookkeeping (R3a idempotency
    // anchor), NOT a back-delivery cap. Back-direction delivery uses
    // `deliver_token`, unchanged.
    // v7.64 §1.4: path-segment is hex of remote's `system/peer` content_hash.
    // -P: one slot and one rule for every handshake token this peer delivers
    // to a remote, at either end of the handshake.
    let cap_entity = mint_or_reuse_handshake_token(
        shared,
        grantee_hash,
        remote_peer_id.as_str(),
        remote_public_key.clone(),
        active_format,
        InboundGrant {
            grants,
            expires_at: policy_expiry,
        },
        now_ms,
    )
    .await?;

    crate::liveness::write_connected_status(
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
        shared.peer_id.as_str(),
        remote_peer_id.as_str(),
        &grantee_hash,
        None,
    )
    .await;

    let cap_sig_bytes = shared.keypair.sign(&cap_entity.content_hash.to_bytes());
    let cap_sig_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("signature"),
            entity_ecf::Value::Bytes(cap_sig_bytes),
        ),
        (
            entity_ecf::text("signer"),
            entity_ecf::Value::Bytes(local_identity.content_hash.to_bytes().to_vec()),
        ),
        (
            entity_ecf::text("target"),
            entity_ecf::Value::Bytes(cap_entity.content_hash.to_bytes().to_vec()),
        ),
    ]));
    let cap_sig_entity = entity_entity::Entity::new_with_format(
        entity_entity::TYPE_SIGNATURE,
        cap_sig_data,
        active_format,
    )
    .map_err(|e| PeerError::ConnectionError(format!("build cap sig: {}", e)))?;

    // ⛔ **OUR OWN signature over the token we just minted is KEPT here, as
    // our own act, through `keep`** (post-`0.8.3.30` C §2 item 3c; companion
    // item 20's NETWORK §6.6 row: *"a granter that mints a capability it
    // expects to be presented back keeps its own signature over it at its own
    // pointer, through `keep`, until the capability expires or is revoked"*).
    //
    // ⚠ **Without it, a revoke of this token that does not CARRY it is cached
    // rather than bound**: the store holding the link is no use if the
    // signature over it is nowhere. The token is referenced by the session
    // entity, not bound itself, so it is RETAINED — until its `expires_at`,
    // which ends the retention by itself (`retain_until`).
    let cap_expiry = entity_capability::CapabilityToken::from_entity(&cap_entity)
        .ok()
        .and_then(|t| t.expires_at);
    shared.retentions.retain_until(
        &entity_store::effect_at("connection/grant", &cap_entity.content_hash.to_hex()),
        cap_entity.content_hash,
        cap_expiry,
    );
    if let Err(refusal) = entity_handler::keep_with_identity_async(
        &cap_sig_entity,
        &local_identity,
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
        &shared.retentions,
    )
    .await
    {
        tracing::warn!(error = %refusal.message(), "connection grant signature was not kept");
    }

    let grant_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("token"),
        entity_ecf::Value::Bytes(cap_entity.content_hash.to_bytes().to_vec()),
    )]));
    let grant_entity = entity_entity::Entity::new_with_format(
        entity_types::TYPE_CAP_GRANT,
        grant_data,
        active_format,
    )
    .map_err(|e| PeerError::ConnectionError(format!("build grant: {}", e)))?;

    let mut auth_response = build_execute_response(&auth_request_id, 200, grant_entity)
        .map_err(|e| PeerError::ConnectionError(format!("build auth response: {}", e)))?;
    auth_response.include(cap_entity);
    auth_response.include(local_identity);
    auth_response.include(cap_sig_entity);

    Ok(auth_response)
}

/// Decide whether a cap-token entity is still live at `now_ms`.
/// Treats decode failure or absent token as not-live (forces a fresh
/// mint). `expires_at == None` ⇒ no expiry ⇒ live. `not_before` is
/// respected: a token whose `not_before` is in the future is treated
/// as not-live (would be rejected on use anyway).
fn cap_is_live(entity: &entity_entity::Entity, now_ms: u64) -> bool {
    if entity.entity_type != entity_types::TYPE_CAP_TOKEN {
        return false;
    }
    let token = match entity_capability::CapabilityToken::from_entity(entity) {
        Ok(t) => t,
        Err(_) => return false,
    };
    if let Some(expires_at) = token.expires_at {
        if now_ms >= expires_at {
            return false;
        }
    }
    if let Some(not_before) = token.not_before {
        if now_ms < not_before {
            return false;
        }
    }
    true
}

/// One-envelope-in, one-envelope-out router that routes by the
/// session's [`Connection`] state. This is the entry point for
/// request/response transports (HTTP) where each request is a
/// separate POST and the session is correlated by an out-of-band ID
/// (e.g., `X-Entity-Session`).
///
/// - `AwaitingHello` → [`build_hello_response_envelope`]
/// - `AwaitingAuthenticate` → [`build_authenticate_response_envelope`]
/// - `Established` → [`dispatch_request`] (the standard
///   post-handshake dispatch path TCP / WS also use)
///
/// Handshake errors are converted to error response envelopes so the
/// HTTP layer still returns a wire-decodable body; the caller decides
/// whether to evict the session (e.g., on auth failure).
#[cfg(all(feature = "http-live", not(target_arch = "wasm32")))]
pub(crate) async fn dispatch_session_envelope(
    envelope: &Envelope,
    conn: &mut Connection,
    shared: Arc<PeerShared>,
) -> Envelope {
    use entity_protocol::ConnectionState;
    // ⛔ **A REFUSAL THAT READ NO `request_id` CARRIES THE EMPTY STRING
    // `[MUST]`** (§3.3, `0.8.3.29` D-8) — present, and `""`. It was
    // `"unknown"`, which is a `request_id` no sender wrote and which §3.2 now
    // forbids a sender from writing at all (`request_id: ""` is the refusal's
    // value and keeps that one meaning, so a conformant caller can tell a
    // refusal that read nothing from one that read its id).
    let request_id = extract_request_id(envelope).unwrap_or_default();
    // §4.7 row 10 (FM-2): hoisted OUT of the state match, not repeated inside
    // its arms — the refusal is on the operation's name, which no state makes
    // implemented. Covers `Established` too, where the connect intercept in
    // `dispatch_request` would otherwise hand an unknown name to generic §5.2
    // verification and report `401 authentication_failed` for a caller that had
    // just authenticated. The TCP path checks at both of its frame reads.
    if let Some(refusal) =
        unknown_connect_operation_refusal(envelope, shared.keypair.peer_id().as_str())
    {
        return refusal;
    }
    match conn.state {
        // ⛔ **The `http` binding has NO §4.0 story, and this arm is a FENCE
        // rather than a flow `[MUST]` (§4.0, 0.8.3.26).** §4.0 requires *"an
        // ordered, reliable byte stream"* and names `EXTENSION-NETWORK` as the
        // definition of each binding *"including `http`"* — and
        // EXTENSION-NETWORK §6.5.2's `http` conventions say how a **session
        // identity** threads across stateless POSTs and nothing about how the
        // two flights do. There is no `h` to bind a proof to, so `authenticate`
        // cannot be built or verified on this transport at all.
        //
        // ⚠ **Fenced, not invented.** `AGENTS.md`: *"No protocol design. No new
        // primitives, wire messages … Log ambiguities and route upstream — don't
        // invent a mechanism."* Carrying flight 1 in the first POST body is the
        // obvious design and it would be **our** design on a cross-impl
        // surface. `A-R14-2` in `docs/SPEC-AMBIGUITIES.md` is the ask; until it
        // is ruled this transport refuses its handshake instead of completing a
        // pre-`.26` one, because a plaintext handshake that still works is the
        // *"protection that can be negotiated off"* §4.0 deletes.
        //
        // ⚠ EXTENSION-NETWORK is itself still pre-`.26` here — §6.5.2's profile
        // carries `nonce_required: bool` and glosses it *"true for a live
        // session (§4.0)"* — so the companion names a mechanism core retired.
        // That is part of the same ask.
        ConnectionState::AwaitingHello | ConnectionState::AwaitingAuthenticate => {
            build_error_response(
                &request_id,
                STATUS_NOT_SUPPORTED,
                "unsupported_operation",
                "this peer's `http` binding cannot run the §4.0 session exchange: §4.0 \
                 requires an ordered reliable byte stream and EXTENSION-NETWORK §6.5.2 \
                 does not define how the flights cross stateless POSTs (A-R14-2). Dial \
                 over tcp, websocket or a reliable ordered data channel.",
            )
            .unwrap_or_else(|_| Envelope::new(envelope.root.clone()))
        }
        ConnectionState::Established => {
            let session_peer_id = conn.remote_peer_id.as_ref().map(|p| p.as_str().to_string());
            // §4.2a — the session's own identity, so `connect:renew` has one to
            // read. Built here because this is where the session state lives.
            let session = AuthenticatedSession::of(conn);
            return dispatch_request_on_session(
                envelope,
                shared,
                session_peer_id.as_deref(),
                session.as_ref(),
            )
            .await;
        }
    }
}

/// Dispatch a request: verify -> resolve handler -> dispatch -> build response.
#[tracing::instrument(
    level = "debug",
    skip_all,
    fields(
        entity_type = %envelope.root.entity_type,
        request_id = tracing::field::Empty,
        status = tracing::field::Empty,
    ),
)]
// ⛔ **`envelope_signature_lookup` IS GONE WITH THE SEAM GATE'S TREE READS**
// (§7, rev 10 ruling A-33). It built the `(target, signer)` lookup
// `TreeOperatorChoices::signature_for` wants, for this layer's one caller — the
// seam gate's multi-granter arm. Rev 10's gate reads the root's grants and
// makes no tree read at all, so the peer layer no longer asks the question.
//
// ⚠ **The lookup itself still matters, and it lives at the other caller**:
// `revoke`'s withdrawal condition needs *"holds the root's group or has itself
// signed the root"*, and reading only the §3.5 pointer deadlocks it on a root's
// first use (see `TreeOperatorChoices::signature_for`'s field doc).
// `extensions/capability` builds it there, over the request in hand.

// ⛔ **`signature_ingest_scope` is DELETED with the bound it applied** (S-10
// rev 9; §5's removal rule). It asked *"is this inbound EXECUTE's chain rooted
// at an operator-chosen grantee, so may its `included` be bound?"* — and the
// chosen set is withdrawn. **Carrying a thing persists nothing, for every
// caller**, so there is nothing left to decide at unwrap: the call site passes
// `IngestScope::RequestScoped` unconditionally.
//
// ⚠ **This is where a seat can silently keep the old behaviour**, because the
// old code reads as a safety check rather than as a grant: a peer that kept it
// would still bind a policy-named caller's carriage, and go's
// `carriage_operator_chain_signatures_bound_nowhere` is the row that sees it.

/// The verification-failure response, extracted verbatim so both the first
/// attempt and the §7a.2a supplied retry produce byte-identical errors.
fn verification_error_response(
    envelope: &Envelope,
    request_id: &str,
    e: entity_protocol::ProtocolError,
) -> Envelope {
    let status = e.wire_status_code();
    // v7.66 §4.4 surface 6: registry-entry codes win over the
    // generic verification_failed default. AGILITY-UNKNOWN-1 +
    // FORMAT-CODE-INTERPRETATION-1 + CAP-FREEZE-1 assert on the
    // dedicated codes returned via `wire_error_code()`.
    //
    // ⛔ **`_or_default`, not `.unwrap_or("verification_failed")`** (§3.3,
    // 0.8.3.24). This line was the status-BLIND default, and it is the line
    // that put `verification_failed` on seven different 403s — the code §3.3
    // forbids on an authorization path. The default now follows the status;
    // see `ProtocolError::wire_error_code_or_default`.
    let code = e.wire_error_code_or_default();
    tracing::warn!(request_id = %request_id, status = status, error = %e, "request verification failed");
    build_error_response(request_id, status, code, &e.to_string())
        .unwrap_or_else(|_| Envelope::new(envelope.root.clone()))
}

/// A verification step whose reads this peer could not do: the storage pair
/// (`500 storage_error` / `507 storage_full`, `store_refusal`), never the
/// refusal an unread link or pointer would have produced.
fn storage_refusal_response(
    request_id: &str,
    envelope: &Envelope,
    e: &entity_store::StoreError,
    step: &str,
) -> Envelope {
    let (status, code) = entity_handler::store_refusal(e);
    tracing::error!(request_id = %request_id, step = %step, error = %e, "request verification could not read its state");
    build_error_response(request_id, status, code, &format!("{step}: {e}"))
        .unwrap_or_else(|_| Envelope::new(envelope.root.clone()))
}

/// Dispatch one post-established EXECUTE, with what the session knows about
/// its authenticated peer.
///
/// ⛔ **The `session` parameter exists for exactly one operation:
/// `connect:renew`**
/// (§4.4). Every other post-established dispatch reads its caller's identity
/// out of the frame it verified; `renew` *"carries no `author` and no
/// `capability` — it is the session's own operation"* (§4.2a), so the session
/// is the only place its identity can come from.
///
/// ⚠ **`None` is not a degraded mode and is not served a `renew`.** It means
/// the caller had no session identity to give — a synthetic in-process
/// dispatch — and `renew` then answers `500 internal_error` rather than
/// §3.3's `501`: we **do** implement the operation, so claiming otherwise
/// would be a false statement to a caller about this peer's contract, and §4.7
/// pins `unsupported_operation` to *"an operation name the responder does not
/// implement"*.
pub(crate) async fn dispatch_request_on_session(
    envelope: &Envelope,
    shared: Arc<PeerShared>,
    session_peer_id: Option<&str>,
    session: Option<&AuthenticatedSession>,
) -> Envelope {
    // ⛔ **The answer is output, and a write is kept before anything leaves the
    // peer** (`PLAN-2026-11-17-b` §1). The dispatch runs in a write scope, which
    // commits before the answer goes back. A commit that failed is §3.3's
    // `507 storage_full` / `500 storage_error`: nothing it wrote landed, and no
    // other reader saw it. This replaces K-40's reply wait, which sat outside the
    // commit and answered `500` for a write that was already visible.
    let (response, kept) = entity_store::scope::run(dispatch_request_unsaved(
        envelope,
        shared,
        session_peer_id,
        session,
        false,
    ))
    .await;
    match kept {
        Ok(()) => response,
        Err(e) => {
            let request_id = extract_request_id(envelope).unwrap_or_default();
            let (status, code) = entity_handler::store_refusal(&e);
            tracing::warn!(request_id = %request_id, error = %e, "the dispatch's commit failed: nothing it wrote landed");
            build_error_response(
                &request_id,
                status,
                code,
                &format!("the write was not kept: {e}"),
            )
            // ⛔ Never `response` (K-53 a): that is the success the failed
            // commit made false. The refusal sites' own fallback.
            .unwrap_or_else(|_| Envelope::new(envelope.root.clone()))
        }
    }
}

/// ⛔ **Carried admission's dispatch** (`EXTENSION-INBOX` §3.2a step 5): the
/// carried EXECUTE runs through **this** dispatcher — every step of §5.2's
/// `verify_request` order and its own `expires_at` — as its
/// author's request, and **never** a second verification written for it
/// (`AGENTS.md`: one rule, every statement).
///
/// What differs from a request on a session is only what §4.2a says differs:
/// it arrived on no session, so it is **carried** (it runs under its own
/// `capability`; no session grant exists to lend) and **unprotected** (the
/// structure step requires its `expires_at`, whoever deposited it), its
/// `audience` is judged as on a session, and it may not target the connect
/// path, which is a session's own exchange.
///
/// ⚠ **No write scope of its own.** It runs inside the depositing `receive`'s
/// scope, so the admission record and whatever the dispatch writes
/// synchronously commit with the receive, before the depositor is answered. A
/// request naming `deliver_to` (every admitted one does, §3.2a step 1) runs its
/// handler in a spawned task, which is its own root, exactly as a direct one.
pub(crate) async fn dispatch_carried(envelope: &Envelope, shared: Arc<PeerShared>) -> Envelope {
    dispatch_request_unsaved(envelope, shared, None, None, true).await
}

/// [`dispatch_request_on_session`]'s dispatch, inside its write scope; or,
/// with `carried`, [`dispatch_carried`]'s, inside its depositor's.
async fn dispatch_request_unsaved(
    envelope: &Envelope,
    shared: Arc<PeerShared>,
    session_peer_id: Option<&str>,
    session: Option<&AuthenticatedSession>,
    carried: bool,
) -> Envelope {
    // Extract request_id for error responses
    // ⛔ **A REFUSAL THAT READ NO `request_id` CARRIES THE EMPTY STRING
    // `[MUST]`** (§3.3, `0.8.3.29` D-8) — present, and `""`. It was
    // `"unknown"`, which is a `request_id` no sender wrote and which §3.2 now
    // forbids a sender from writing at all (`request_id: ""` is the refusal's
    // value and keeps that one meaning, so a conformant caller can tell a
    // refusal that read nothing from one that read its id).
    let request_id = extract_request_id(envelope).unwrap_or_default();
    tracing::Span::current().record("request_id", request_id.as_str());

    tracing::debug!(
        request_id = %request_id,
        entity_type = %envelope.root.entity_type,
        included_count = envelope.included.len(),
        "received request"
    );

    // Trace-level dump of EXECUTE fields for debugging
    if tracing::enabled!(tracing::Level::TRACE) {
        if let Ok(val) = ciborium::from_reader::<ciborium::Value, _>(envelope.root.data.as_slice())
        {
            if let Some(map) = val.as_map() {
                let keys: Vec<&str> = map.iter().filter_map(|(k, _)| k.as_text()).collect();
                tracing::trace!(
                    request_id = %request_id,
                    fields = ?keys,
                    "EXECUTE data fields"
                );
            }
        }
    }

    // ⛔ **§4.0 *Close* STEP 1 — AND IT IS ABOVE MEMBER TYPES, NOT BELOW
    // `[MUST]`** (§5.2's order ladder, `0.8.3.27`).
    //
    // > *"+- Session closing?   (§4.0 Close (1))
    // >  |   → 503 session_closing, named (§3.3); nothing in the request is
    // >        judged; a request_id read best-effort MAY ride in it (§4.11)"*
    //
    // and §5.2's prose: *"On a session that is closing, `503 session_closing`
    // (§4.0) refuses every request that passed the boundary, **before anything
    // in it is read**."*
    //
    // ⛔ **THE PLACEMENT IS THE RULE, AND ONE STEP EITHER WAY IS A DIFFERENT
    // ANSWER TO ONE INPUT.** The ladder puts it after *session not
    // established* and before *member types*, so an EXECUTE whose `uri` is not
    // text is `400 invalid_request` on an open session and **`503
    // session_closing`** on a closing one — §5.2's floor row states exactly
    // that pair. Below member types it would answer `400` for a closing
    // session; above the established check it would answer `503` to an
    // `authenticate` that §4.2 admits.
    //
    // ⚠ **`dispatch_request_on_session` runs post-Established only** (the
    // pre-Established `authenticate` never reaches here, as the `renew` note
    // above says), so *session not established* is satisfied by construction
    // and this is the first step in the ladder that applies.
    //
    // ⚠ **NAMED, which is the opposite disposition from the drain's.** §3.3's
    // *"the drain's `503 session_closing` may read none"* is about a refusal
    // that read no `request_id`; here the frame decoded and `build_error_
    // response` names its envelope. *"Nothing in the request is judged"* bounds
    // what we may READ, not what we may NAME.
    //
    // ⚠ **A response-typed frame never reaches this**: the receive boundary
    // above discards and counts it (§6.5), so this cannot swallow the response
    // §4.0 step 2 promises we *"still deliver to our caller"* while closing.
    if shared
        .session_closing
        .load(std::sync::atomic::Ordering::Acquire)
    {
        tracing::debug!(
            request_id = %request_id,
            "§4.0 Close step 1: not admitting — 503 session_closing"
        );
        return build_error_response(
            &request_id,
            entity_handler::STATUS_UNAVAILABLE,
            "session_closing",
            "this peer has stopped admitting and is closing this session; the request was \
             NOT admitted and may be sent again as a new request (§4.0 Close step 1, §4.2a)",
        )
        .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
    }

    // ⛔ **§5.2'S FIRST STEP — MEMBER TYPES — AND IT IS AHEAD OF THE CONNECT
    // CARVE-OUT, NOT BEHIND IT `[MUST]`** (§5.2's order; §4.7 **step 1a**,
    // *"here too"*, `0.8.3.29`).
    //
    // §4.7 numbers it 1a: after pre-admission and **before** step 2's `501` and
    // step 3's `409`. *"No later step can read a member it cannot type, and
    // every EXECUTE path shares this one rule."* So a second `authenticate`
    // carrying `resource: {targets: 5}` is `400 invalid_request` here, not
    // `409` below — and an ordinary EXECUTE is typed before the address gate,
    // which cannot gate a `uri` that is not text.
    //
    // ⚠ **This is the step this tree did not have.** What typed `execute.data`
    // was `decode_execute_fields`, whose misses are *silent and not refusals*:
    // a wrongly-typed `uri` read as absent, a wrongly-typed `resource` read as
    // *no resource*, `targets: []` and `request_id: ""` admitted. §5.2 is
    // explicit that this is the requirement and not a floor, because a floor
    // *"lets `resource: {targets: 5}` be `400 invalid_request` at one peer and
    // something else at another."*
    //
    // ⚠ **Named, because every refusal from member types on names its
    // envelope** (§3.3) — `build_error_response` does that; the unnamed
    // refusals are the receive boundary's, above this function.
    if let Some(msg) = entity_protocol::member_types::member_types_refusal(&envelope.root) {
        tracing::warn!(
            request_id = %request_id,
            error = %msg,
            "member types refused a declared member of execute.data (§5.2 step 1; §4.7 step 1a)"
        );
        return build_error_response(&request_id, STATUS_BAD_REQUEST, "invalid_request", &msg)
            .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
    }

    // RT-6 (§4.6, bucket-B): a second `authenticate` on an established session.
    // `dispatch_request` only ever runs post-Established (the pre-Established
    // `authenticate` in `handle_connection` never reaches here), so ANY
    // envelope arriving here targeting the connect handler's `authenticate`
    // operation is definitionally a second one — reject it before generic
    // verification, not after.
    //
    // ⛔ **The CODE changed and the reason is the retirement `[MUST]` (§4.2,
    // §4.7 *Retired*, 0.8.3.26).** This answered `401 invalid_nonce` —
    // *"handshake nonce already consumed on this connection"* — and both halves
    // are now wrong: the nonce does not exist, and `invalid_nonce` is a code a
    // peer MUST NOT emit. §4.2 names the replacement in terms: *"A second
    // `authenticate` is **409 `connection_already_established`**"* — which is
    // the arm directly below, so the two operations now share one answer.
    //
    // ⚠ **This site was the LAST live emission of a retired code and it was
    // reached by the vocabulary gate, not by the handshake rewrite.** The flow
    // inversion took out `prehello_authenticate_refusal`, the state arm in
    // `process_authenticate` and `out_of_order_connect_operation_refusal`;
    // `status_code_vocabulary.rs` is what reported that `connection_sequence_error`
    // was gone and `invalid_nonce` was *not*, on a tree where every handshake
    // test was green. A code-hygiene gate is the only instrument that sees a
    // refusal path nobody re-read.
    //
    // This MUST run pre-verification: the oracle's replay resends the bare
    // connect-EXECUTE shape (`uri`/`operation`/`request_id` only, no
    // `author`/`capability`), which `verify_request_with_ctx` would otherwise
    // reject first with `401 authentication_failed` (missing author) — silently
    // masking it as a generic auth failure and never reaching a
    // post-verification special case (confirmed on the wire by
    // `entity-core-go` `docs/validation/reports/`
    // `2026-07-27-0.8.1-bucketB-revalidation-after-sibling-fixes.md`; a
    // same-side test using a fully-authenticated EXECUTE didn't catch this
    // because it never exercises the bare-shape path). `decode_execute_fields`
    // only requires `uri`/`operation`/`request_id` (mandatory), so it
    // succeeds regardless of whether `author`/`capability` are present.
    if let Ok(fields) = entity_protocol::decode_execute_fields(&envelope.root.data) {
        let local_pid = shared.keypair.peer_id();
        let bare_path = EntityUri::extract_handler_path(&fields.uri);
        let handler_path = EntityUri::qualify_path(bare_path, local_pid.as_str());
        if handler_path == format!("/{}/{}", local_pid.as_str(), entity_protocol::CONNECT_PATH) {
            // ⛔ **A carried request never reaches the connect handler**
            // (§4.2a: the connect operations are a session's own; a carried
            // request arrived on none). `400 invalid_request`, ahead of every
            // connect arm — otherwise a carried `authenticate` would be
            // answered `409 connection_already_established` about a session
            // it was never on.
            if carried {
                return build_error_response(
                    &fields.request_id,
                    STATUS_BAD_REQUEST,
                    "invalid_request",
                    "a carried EXECUTE cannot target system/protocol/connect: the connect \
                     operations are a session's own, and a carried request arrived on none \
                     (§4.2a; EXTENSION-INBOX §3.2a step 5)",
                )
                .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
            }
            // §4.7's two post-established connect rows. Both are reached only
            // here — `dispatch_request` runs exclusively post-Established, so
            // the state is implied by the call site rather than re-tested.
            match fields.operation.as_str() {
                "authenticate" => {
                    return build_error_response(
                        &fields.request_id,
                        STATUS_CONFLICT,
                        "connection_already_established",
                        "a second `authenticate` on an established session is a state \
                         conflict (§4.2; §4.7 retires `invalid_nonce`, 0.8.3.26)",
                    )
                    .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
                }
                // §4.7 row 9 → **409 `connection_already_established`**. A
                // second `hello` on an established connection is a sequence /
                // state conflict, not an authentication failure: the caller IS
                // authenticated, and it is asking to redo a handshake that
                // already completed. Without this arm the frame fell through to
                // generic §5.2 verification, which rejected the bare connect-
                // EXECUTE shape (no `author`) as `401 authentication_failed` —
                // a wrong status AND a wrong code, and one that reads to the
                // caller as "your credentials failed" when they did not.
                //
                // Scope: this arm fires on `hello` only. §4.7's row 10 was
                // routed as spec-issue 2026-09-01-b and RULED on 2026-09-01 —
                // it is two failures, and the unknown-operation half is the
                // `_` arm below, not this one.
                "hello" => {
                    return build_error_response(
                        &fields.request_id,
                        STATUS_CONFLICT,
                        "connection_already_established",
                        "the connection handshake has already completed on this connection",
                    )
                    .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
                }
                // §4.7 row 10, unknown-operation half — **400 `invalid_request`**
                // (`unknown_connect_operation_refusal`, which owns the reasoning
                // and the DRAFT-status caveat).
                //
                // The `_` arm previously fell through to generic §5.2
                // verification, where the bare connect-EXECUTE shape carries no
                // `author` — so an unimplemented operation name was reported as
                // `401 authentication_failed`, the same wrong-class answer row 9
                // was fixed for one arm over.
                //
                // **`ping` is still not a membership arm here**, and it is now
                // SERVED here rather than falling through to verification.
                //
                // Membership is decided in exactly one place — the helper reads
                // `CONNECT_OPERATIONS`, which is the list `bootstrap_handler`
                // advertises. Naming `ping` as a `match` arm beside `hello` /
                // `authenticate` would key the refusal on *"not hello and not
                // authenticate"* in one place and on `CONNECT_OPERATIONS` in
                // another, and the two drift the first time an operation is
                // added. Measured: with a `"ping" => {}` arm here, mutating the
                // helper's membership test to `matches!(op, "hello" |
                // "authenticate")` is **unobservable**.
                //
                // So: the helper refuses, or the operation is advertised and we
                // answer it. The `match` below is a SERVING table, not a second
                // membership test — it never decides refusal, and its fallback
                // is §3.3's 501 row, which is the honest answer for an operation
                // we advertise and do not implement.
                //
                // **Pre-verification (0.8.2.6 §4.2 Q2, ruled 2026-09-03).** We
                // shipped this after `verify_request`, reading §5.1 (*"every
                // authenticated EXECUTE MUST include `author` and
                // `capability`"*) as the general rule and §4.2 as its exception.
                // It is the other way round: §3.3 line 773 excepts the
                // connection path with **no state qualifier**, and §5.1 is
                // scoped to *authenticated* EXECUTE — the class that exception
                // defines. An unauthenticated post-handshake `ping` MUST be
                // served. `dispatch_request` runs exclusively post-`Established`
                // on both transports (TCP via `handle_connection`, http-live via
                // `dispatch_session_envelope`'s `Established` arm), so the
                // pre-`Established` out-of-order rows are unaffected — they are
                // refused before the frame ever reaches this function.
                //
                // What it cost us while we had it backwards: core-go's
                // `pingServedOnceEstablished` applicability control pings
                // unauthenticated, we answered non-200, and their §4.7 409 row
                // recorded `served=false` and **skipped** against us — a scored
                // row silently disabled by our own reading.
                _ => {
                    if let Some(refusal) =
                        unknown_connect_operation_refusal(envelope, local_pid.as_str())
                    {
                        return refusal;
                    }
                    // ⛔ **§4.7 STEP 4 — and it is BELOW the `501` above and
                    // below the `409` arms, deliberately `[MUST]`**
                    // (`0.8.3.29`; D-6, D-13). *"Because this step follows
                    // steps 2 and 3, an unimplemented operation is still `501`
                    // and a second `authenticate` still `409`, whatever these
                    // members hold."*
                    //
                    // ⚠ **The `authenticate` and `hello` arms above return
                    // their `409` before reaching here, which is what makes
                    // the order right rather than a comment claiming it is.**
                    if let Some((status, code, message)) =
                        entity_protocol::connect_execute_member_refusal(&fields)
                    {
                        tracing::warn!(
                            request_id = %fields.request_id,
                            operation = %fields.operation,
                            "a connect EXECUTE carries a member that binds a request to an \
                             author (§4.7 step 4; D-6)"
                        );
                        return build_error_response(&fields.request_id, status, code, &message)
                            .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
                    }
                    return match fields.operation.as_str() {
                        "ping" => build_pong_response(envelope, &fields.request_id),
                        // ⭐ **`connect:renew` — §4.4 (`0.8.3.26`).** *"On an
                        // established session only, with no `author` and no
                        // `capability` — it is the session's own operation
                        // (§4.2a). It returns what the `authenticate` exchange
                        // would deliver now."*
                        //
                        // ⚠ **"On an established session only" is satisfied by
                        // the CALL SITE, not by a check here**, and that is
                        // worth stating because the check a reader looks for is
                        // absent: `dispatch_request` runs exclusively
                        // post-`Established` on every transport (the same
                        // property the two §4.7 arms above rely on), and §4.2
                        // ends the session with no frame for anything but
                        // `authenticate` before it. There is no state for a
                        // pre-established `renew` to be refused *in*.
                        //
                        // It delivers **what policy gives now** by sharing
                        // `authenticate`'s body rather than restating it —
                        // `now_ms` from `F`, the three R3a reuse guards and
                        // `lifetime_agrees` all come along. See
                        // `build_connection_grant_response`.
                        //
                        // ⛔ **§4.10(h): it *"counts against"* the handshakes
                        // begun per second, and past them is `429
                        // rate_limited`** (`0.8.3.29`). This comment used to
                        // call (h) *"the per-session budget"* every EXECUTE
                        // passes — which is not what (h) bounds, and is how
                        // (h) read as built while nothing enforced it.
                        "renew" => match session {
                            Some(s) if !shared.handshake_rate.admit(&s.handshake_source) => {
                                build_error_response(
                                    &fields.request_id,
                                    STATUS_RATE_LIMITED,
                                    "rate_limited",
                                    "connect:renew past the handshakes begun per second \
                                     (§4.10(h))",
                                )
                                .unwrap_or_else(|_| Envelope::new(envelope.root.clone()))
                            }
                            Some(s) => {
                                // The response must answer THIS request, so the
                                // request_id is the caller's, not a minted one.
                                match build_connection_grant_response(
                                    &fields.request_id,
                                    s,
                                    &shared,
                                )
                                .await
                                {
                                    Ok(env) => env,
                                    Err(e) => {
                                        tracing::warn!(
                                            request_id = %fields.request_id,
                                            error = %e,
                                            "connect:renew could not assemble the grant"
                                        );
                                        // -K §5.1: a record that did not land is
                                        // the storage pair, never `internal_error`.
                                        let (status, code) = match &e {
                                            PeerError::Storage(se) => {
                                                entity_handler::store_refusal(se)
                                            }
                                            _ => (STATUS_INTERNAL_ERROR, "internal_error"),
                                        };
                                        build_error_response(
                                            &fields.request_id,
                                            status,
                                            code,
                                            &format!("connect:renew: {e}"),
                                        )
                                        .unwrap_or_else(|_| Envelope::new(envelope.root.clone()))
                                    }
                                }
                            }
                            // ⛔ **NOT `501`.** We implement `renew` and
                            // advertise it; `unsupported_operation` is pinned by
                            // §4.7 to *"an operation name the responder does not
                            // implement"*, so emitting it here would tell the
                            // caller a false thing about this peer's contract.
                            // Reaching this arm means a dispatch was plumbed
                            // without its session identity, which is our bug.
                            None => build_error_response(
                                &fields.request_id,
                                STATUS_INTERNAL_ERROR,
                                "internal_error",
                                "connect:renew needs this session's authenticated identity \
                                 (§4.2a) and this dispatch carried none",
                            )
                            .unwrap_or_else(|_| Envelope::new(envelope.root.clone())),
                        },
                        other => build_error_response(
                            &fields.request_id,
                            STATUS_NOT_SUPPORTED,
                            "unsupported_operation",
                            &format!(
                                "system/protocol/connect advertises {:?} and this peer does \
                                 not implement it (§3.3 501 row)",
                                other
                            ),
                        )
                        .unwrap_or_else(|_| Envelope::new(envelope.root.clone())),
                    };
                }
            }
        }
    }

    // ⭐ **§6.5's ADDRESS GATE, and it precedes `verify_request` in EVERY
    // connection state `[MUST]` (`X-2`).** The chain is one gate shared by both
    // states, sitting between the connect carve-out above and verification
    // below:
    //
    // ```
    // +- URI = system/protocol/connect?   (ANY state)  → Connection handler
    // +- The address, in EVERY connection state:
    // |   +- Canonicalize URI path (§1.4, §5.4)
    // |   +- validate_absolute_path fails (§5.4)  → 400 invalid_path
    // |   +- peer_id != local_peer_id (§1.4)      → 400 invalid_request
    // +- Connection not established?               → 401 authentication_failed
    // +- Otherwise: verify_request → admit targets → resolve handler → …
    // ```
    //
    // ⛔ **This block used to sit BELOW `verify_request`, and under that order
    // the gate was unreachable for exactly the inputs it exists to catch.** Any
    // request whose capability is independently refusable gets an authorization
    // verdict first — and a misrouted request is the *typical* case, because its
    // capability names the peer it was meant for, so the grant fails §5.6
    // attenuation inside `verify_request`. Measured: a foreign-namespace EXECUTE
    // carrying an unreadable grant was answered `403 capability_denied`, and one
    // with a bad signature `401 authentication_failed`. Both name a remedy —
    // authenticate, obtain authority — that **cannot make the request succeed at
    // any authentication state**, because the address is wrong. go's three
    // `*_address_first` rows measured all three of ours red.
    //
    // ⚠ **We transcribed §6.5's pseudocode faithfully and the pseudocode was
    // the outlier.** Every prose home said address-first — §6.5's own note
    // (*"refused **as an address** and never becomes an authorization
    // question"*), §4.7 (*"Authentication state cannot change the answer, so
    // evaluating it first can only mislead"*), and the proposal that drew §4.7's
    // table, which claimed *"address-first is the order the pipeline already
    // has"* — a sentence true of the prose and never of the chain. We held the
    // reorder for the ruling rather than diverging from the drawn ladder, and
    // argued for it; arch ruled address-first and §6.5's chain moves.
    //
    // ⛔ **Canonicalization computes the DISPATCH PATH and must not rewrite
    // `execute.data.uri`**, which `verify_request` hashes (§5.2 step 1). Hence
    // `qualify_path` into a local, and the envelope is untouched.
    //
    // `fields.uri` rather than `verified.uri`: the same bytes, decoded before
    // verification instead of after. `verify_request` does not rewrite the URI,
    // so hoisting the gate cannot change which address it reads — only when.
    //
    // `check_path_peer_id_form` is a second call because §1.5's form table lives
    // in `entity-crypto`, which `entity-entity` cannot depend on without a
    // cycle — and it is the one that matters here, because
    // `EntityUri::is_peer_id` accepts any 46 Base58 characters on **shape**
    // while §1.5 rejects a non-declared form. That shape/form gap is why this
    // input used to present as a namespace error rather than a path error.
    //
    // ⚠ **A frame whose EXECUTE data does not decode has no address to
    // evaluate**, so it falls through to `verify_request` and is refused there
    // — the `if let` is that fact, not a permissive fallback.
    if let Ok(fields) = entity_protocol::decode_execute_fields(&envelope.root.data) {
        let local_pid = shared.keypair.peer_id();

        // Rung 1 — `validate_absolute_path` plus §1.5's form clause on the
        // first segment. ⛔ `qualify_path(&fields.uri, ..)` and NOT
        // `qualify_path(extract_handler_path(..), ..)`: the latter *strips the
        // authority and re-attaches ours*, so `entity://{non-canonical}/…`
        // would validate clean. The segment under scrutiny IS the authority.
        let addressed_path = EntityUri::qualify_path(&fields.uri, local_pid.as_str());
        if let Err(msg) = EntityUri::validate_absolute_path(&addressed_path)
            .and_then(|()| entity_crypto::check_path_peer_id_form(&addressed_path))
        {
            tracing::warn!(
                request_id = %fields.request_id,
                uri = %fields.uri,
                error = %msg,
                "inbound EXECUTE address fails validate_absolute_path (§6.5's address gate)"
            );
            return build_error_response(
                &fields.request_id,
                STATUS_BAD_REQUEST,
                "invalid_path",
                &format!("{msg} (§6.5: the address precedes verification in every state)"),
            )
            .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
        }

        // Rung 2 — §1.4's inbound-dispatch routing gate. An EXECUTE whose
        // HANDLER URI names a peer that is not us is refused *as an address*,
        // `400 invalid_request`.
        //
        // ⛔ Not `404 handler_not_found` (§6.2 — false: we HAVE the handler, we
        // are refusing the address) and not `403 capability_denied` (§5.2a's
        // pre-dispatch row — there is no authorization verdict here; since
        // `X-2`, not an authentication one either).
        //
        // The shape §6.5 forbids, and which this repo shipped before the gate
        // existed, is a privilege escalation and not merely a wrong status:
        // `extract_handler_path` drops the authority from
        // `entity://{them}/system/tree`, `qualify_path` re-attaches OURS, the
        // request runs against our handler, and Dimension 4 *allows* it
        // outright whenever the presented grant carries a matching `peers`
        // scope. Measured live by `entity-core-go`: foreign handler uri → 200,
        // local control → 200, on all three ground-up impls.
        //
        // Scope: the handler uri only, NOT the resource target. A
        // `system/tree:put` at `entity://{local}/system/tree` carrying
        // `targets: ["/{them}/…"]` is §1.4's universal-address-space slot — a
        // LOCAL write into the region our own store holds for them — and stays
        // conformant. That is the `resources` dimension; this is the address.
        //
        // Inbound only. `make_execute_fn` (§1.4 internal dispatch) returns at
        // its own `is_remote` branch, so a handler's follow-mirror sub-dispatch
        // never routes through here.
        let target_peer = EntityUri::extract_peer(&fields.uri, local_pid.as_str());
        if target_peer != local_pid.as_str() {
            tracing::warn!(
                request_id = %fields.request_id,
                uri = %fields.uri,
                target_peer = %target_peer,
                "inbound EXECUTE targets a foreign namespace — refused as an address, \
                 ahead of verification"
            );
            return build_error_response(
                &fields.request_id,
                STATUS_BAD_REQUEST,
                "invalid_request",
                &format!(
                    "handler uri targets peer {}, which is not this peer",
                    target_peer
                ),
            )
            .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
        }

        // Rung 3 — §4.2a's `audience`, the THIRD address row and the last thing
        // before authorship (§6.5, 0.8.3.26). An authored EXECUTE that does not
        // name this peer as its audience is `400 invalid_request`, ahead of
        // authorship and ahead of the signature.
        //
        // ⭐ **This is what makes a request valid at ONE peer.** `audience` is
        // inside the signed entity, so a request lifted off its session and
        // replayed at another peer no longer verifies there — the signature
        // covers the receiver's name. Without the row the signature covered
        // everything *except* who the request was for, which is why go measured
        // `session_request_audience_other_400` at `200` here: we were executing
        // requests addressed to other peers, correctly signed, on our own
        // session.
        //
        // ⛔ **ABSENT COUNTS AS WRONG, and that is the whole of the rule's
        // force.** A request naming no receiver is valid at every peer, which is
        // the property §4.2a exists to destroy — so the comparison is against
        // `Some(local)` and an absent `audience` on an authored EXECUTE takes
        // the same `400 invalid_request`. go's gate is the same shape
        // (`execData.Audience != string(d.LocalPeerID)` under
        // `!execData.Author.IsZero()`, core/protocol/execute.go), so a peer that
        // treated absent as permissible would be refused by every go responder
        // the moment it dispatched — and would read as interop-clean here.
        //
        // Gated on `session.is_some()` and on `author` being present, for the
        // two reasons §4.2a gives: a connect-path EXECUTE carries neither field
        // (and has already returned above), and §4.2a is a rule about what a
        // *session* carries — an http-poll request has no session to be lifted
        // off.
        // ⚠ **A carried request is judged here too** (`carried`): it is
        // the request §4.2a's rule exists for, lifted off its author's session
        // and presented by someone else. Carried admission's step 1 refuses it
        // first, answering the depositor; this is the same rule on the road
        // that executes it, so a caller of `dispatch_carried` that skipped step
        // 1 still cannot run a request addressed elsewhere.
        if (session.is_some() || carried)
            && fields.author.is_some()
            && fields.audience.as_deref() != Some(local_pid.as_str())
        {
            tracing::warn!(
                request_id = %fields.request_id,
                audience = ?fields.audience,
                "inbound authored EXECUTE does not name this peer as its audience — \
                 refused as an address, ahead of authorship and the signature"
            );
            return build_error_response(
                &fields.request_id,
                STATUS_BAD_REQUEST,
                "invalid_request",
                &format!(
                    "audience {:?} is not this peer; a signed request names its \
                     receiver (§4.2a, 0.8.3.26)",
                    fields.audience.as_deref().unwrap_or("")
                ),
            )
            .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
        }

        // ⛔ **§4.2a IS REPLACED, AND `401 not_session_author` IS DELETED
        // `[MUST]`** (carried-request proposal DRAFT 3 §3, ruled 2026-10-15).
        //
        // > *"A session carries frames. An EXECUTE on a session either targets
        // > `system/protocol/connect` with no `author` (the session's own
        // > operations), or carries `author`, `capability`, `audience` and a
        // > signature, and is verified on them (§5.2), **whoever sent it**."*
        //
        // ⭐ **What stood here refused a stranger's request outright.** The rule
        // arrived as hardening at revision 3 and became load-bearing at
        // revision 13, when the session became the core's only replay defence —
        // and it cost the relay's last hop, left a peer without INBOX unable to
        // receive any relayed request, made nothing carried by hand or stored
        // executable, and needed two sessions for two identities. go measured
        // **nine** multi-peer failures with §4.2a as their single cause.
        //
        // ⛔ **What replaces it is the STRUCTURE step, in the same position:
        // after the address gate, before the signature.** An *unprotected*
        // request — one this channel cannot protect — MUST carry the expiry its
        // author signed, and is `400 invalid_request` without one. It needs no
        // signature to judge, which is why it is here and not later.
        //
        // ⚠ **The authority half of §4.2a did NOT need building, and that is
        // worth writing down rather than assuming.** *"A carried request runs
        // under its own `capability` and nothing else — the carrying session's
        // grant, the floor and the policy entry for the session's peer never
        // apply to it"* (M-2, the confused deputy `not_session_author`
        // prevented by accident). At this seat the authority a request runs
        // under is **only** the `capability` it names, and `verify_request`
        // checks `grantee == author`, so a carried request presenting the
        // carrier's grant fails the chain step: there is no session-grant
        // fallback to remove. The gate for it is
        // `carried_request_never_lends_the_carriers_authority`, which asserts
        // the refusal rather than trusting the absence of a code path.
        //
        // ⚠ **The unauthored arm is still not here**: an EXECUTE with no
        // `author` whose target is not the connect path fails §5.2's signature
        // step, so it is `401 authentication_failed` (B C-14) — unchanged by
        // this replacement.
        //
        // ⛔ **A request carried admission dispatches is unprotected by
        // construction**, whoever deposited it — the depositor's session is
        // not the request's, so it is never read here
        // (`carried_admission_structure_refusal`).
        let structure = if carried {
            entity_protocol::carried::carried_admission_structure_refusal(fields.expires_at)
        } else {
            fields.author.and_then(|author| {
                entity_protocol::carried::structure_refusal(
                    author,
                    fields.expires_at,
                    session.map(|s| s.facts()).as_ref(),
                )
            })
        };
        if let Some((status, code, message)) = structure {
            tracing::warn!(
                request_id = %fields.request_id,
                carried,
                "inbound authored EXECUTE is unprotected and carries no `expires_at` \
                 (§4.2a as replaced)"
            );
            return build_error_response(&fields.request_id, status, code, &message)
                .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
        }
    }

    // Verify the request. §5.2's revocation step is **unconditional** under
    // S-7: `supports_revocation` and its `false` arm are deleted, because the
    // opt-out let a peer accept a `revoke` with `200` and never apply it.
    // Every peer checks every link.
    let pid_string = shared.keypair.peer_id().as_str().to_string();
    // rev 6 (#13): the frame carries the peer-id AND this peer's own
    // `system/peer` hash — M6 compares `audience` against the hash.
    let store = shared.content_store.clone();
    let li = shared.location_index.clone();
    // ⛔ **§5.5 M4 COUNTS WHAT THE REQUEST CARRIES, AND NOTHING ELSE** (`-41-B`
    // G7 DRAFT 5, its multi-signature arm DRAFT 7). This dispatcher used to
    // hand the walk a §3.5 INVARIANT POINTER lookup (F159, `0.8.3.29`), so a
    // co-signature some signer had `keep`-ed here counted toward `threshold`
    // without being presented — measured as go's
    // `multisig_signature_kept_at_responder_not_carried_403` answering `200`.
    // G7: *"the signatures over its links are read from the request's
    // `included`, and from nowhere else"* — this peer's own co-signature
    // included; a client carries it like any other. **The pointer lookup
    // stays only for stored authority** (§6.8 row 2,
    // `entity_protocol::standing`), which verifies what was persisted.
    //
    // ⛔ **The walk reads through a [`entity_store::ReadAhead`]** (step 5):
    // `entity_protocol`'s verification walk is synchronous, so it runs under
    // `entity_store::read_ahead` from here — every issuance record it asks
    // for is read with the reads that wait, and the walk runs again over
    // them. ⛔ **A read that fails is `500 storage_error`** (the read-ahead's
    // `Err`), never a root with no record.
    let verify_pass = |env: &Envelope, _ra: &entity_store::ReadAhead<'_>| {
        // -K §5.5: a root this peer signed owes its issuance record, read as
        // its own step after revocation (DRAFT 3; the record step below).
        let verify_ctx = entity_protocol::VerifyContext::new(entity_protocol::LocalPeer::new(
            &pid_string,
            shared.identity_hash,
            entity_protocol::Issuance::Records,
        ))
        // ⛔ **THE AUTHOR'S DEADLINE STEP — this is the wire boundary, so this is
        // where it is judged** (carried-request DRAFT 3 §3, F110). Inside
        // verification, after the signature and before the chain; `with_...` rather
        // than a default so the callers that judge no deadline say so by not
        // asking, instead of by a condition read far from the step.
        //
        // ⚠ **Judged for every authored request that carries one, not only for a
        // carried one.** The deadline is the author's statement about its own
        // request; nothing makes it conditional on who sent it. What IS conditional
        // is whether the field may be *absent* — that is the structure step above.
        .with_author_deadline(entity_capability::Clocks::now());
        entity_protocol::verify_request_staged(env, &verify_ctx)
    };
    let no_carried = HashMap::new();
    // Q1 phase (2), the half the first pass missed: the REVOCATION resolver
    // needs the supplied triple too, not just the verification envelope.
    //
    // `verify_request_with_ctx` runs two walks over the same leaf. The first
    // reads `envelope.included` directly; the second is `is_revoked`, which
    // re-walks the chain through THIS closure — and on an unresolvable chain
    // it returns `true` (verify.rs, "Err(_) => return true"), i.e. a cap we
    // cannot resolve is reported REVOKED. Augmenting only the envelope
    // therefore turns a references-only frame into `403 capability_revoked`:
    // the chain verifies, and then the revocation walk cannot see the cap we
    // ourselves minted, because it lives in the minted ledger and was never
    // written to our content store.
    //
    // Measured, not theorised: entity-core-go flipped its sender and V3
    // direction B went 200 -> 403 `capability revoked`, bisected against the
    // same node with the flip as the only variable.
    //
    // Seeded here rather than inside the retry so BOTH attempts share one
    // resolver. That does not weaken the additive property: this map is read
    // only by the revocation walk, the first verification attempt still sees
    // the unaugmented envelope, and the entities added are exactly the ones
    // we minted AND delivered under the cap this frame names.
    //
    // The frame's root `capability` field IS the reference (§6.5 Carriage), so
    // it is the ledger's resolution key. Resolving by the *session* peer-id
    // alone — which is what this did until arch's 2026-08-07 ruling — holds only
    // while the wielder is the very peer we delivered to, and resolves nothing
    // the moment the cap is wielded by a delegate.
    let wielded_cap = entity_protocol::decode_execute_fields(&envelope.root.data)
        .ok()
        .and_then(|f| f.capability);
    let mut included_for_resolve = envelope.included.clone();
    if let Some(bundle) = shared
        .minted_reentry_grants
        .lock()
        .unwrap()
        .supply(wielded_cap.as_ref(), session_peer_id)
    {
        for e in bundle {
            included_for_resolve.entry(e.content_hash).or_insert(e);
        }
    }
    // The §5.1 / §7.7 reads, as one view. `capability_path_for` is GONE: S-7
    // deletes the path-binding mechanism outright (*"a missing or rebound path
    // is not evidence either way"*), and it was unsound in both directions —
    // a renewal that rebound the path revoked every delegation through the old
    // token, and rebinding it undid a revocation.
    // The view is built over a read-ahead at the discharge below (step 5): the
    // revocation walk reads ahead what it asks for, as the verify does.
    // Q1 phase (2) — the references-only wielding path.
    //
    // The ruled shape lets an acceptor wield our §6.5 (b) reciprocal grant by
    // *reference*: it sends the §7a.2a triple as hashes and we, the granter,
    // resolve them. Rust's chain walk resolves from `envelope.included` only
    // (`verify::verify_capability_chain`), so a references-only frame fails
    // here — and, per `entity-core-go`'s finding, it fails as
    // `missing_signature` at the chain walk rather than as a missing cap,
    // because a sender that merely drops the supporting set still inlines the
    // cap itself. That partial shape is what any impl flipping by "stop
    // attaching the chain" will actually emit, so the receiver has to supply
    // whatever is missing rather than assume the whole triple is.
    //
    // Retry-on-failure rather than pre-augment, and that ordering is the
    // additive property: an envelope carrying the currently-shipped inlined
    // chain verifies on the first attempt and never reaches this path, so
    // landing this ahead of the flag day cannot move the shipped shape. Only a
    // frame that would otherwise have been **rejected** gets a second look, and
    // it gets it against entities we ourselves minted and delivered to this
    // exact peer — never a general store lookup (see
    // `PeerShared::minted_reentry_grants`). Nothing here can make a forged
    // signature verify; it can only stop us from demanding our own entities back.
    let supplied_envelope;
    let mut envelope: &Envelope = envelope;
    // ⛔ **STAGED, because rev 7 G-1 puts SCOPE between the chain step and the
    // validity/revocation steps `[MUST]`.** `verify_request_staged` returns the
    // chain verdict plus a [`PendingChecks`]; `check_permission` runs below,
    // and the pending half is discharged immediately after it. Discharging here
    // would answer `capability_expired` to a request the grant never covered.
    let (verified, pending_checks) =
        match entity_store::read_ahead(store.as_ref(), li.as_ref(), &no_carried, |ra| {
            verify_pass(envelope, ra)
        })
        .await
        {
            Err(e) => return storage_refusal_response(&request_id, envelope, &e, "verification"),
            Ok(Ok(v)) => v,
            Ok(Err(first_err)) => {
                let supply = shared
                    .minted_reentry_grants
                    .lock()
                    .unwrap()
                    .supply(wielded_cap.as_ref(), session_peer_id)
                    .filter(|bundle| {
                        // Only worth a retry if the bundle actually adds something
                        // the envelope did not already carry.
                        bundle
                            .iter()
                            .any(|e| !envelope.included.contains_key(&e.content_hash))
                    });
                match supply {
                    Some(bundle) => {
                        let mut augmented = envelope.clone();
                        for e in bundle {
                            augmented
                                .included
                                .entry(e.content_hash)
                                .or_insert_with(|| e.clone());
                        }
                        supplied_envelope = augmented;
                        envelope = &supplied_envelope;
                        match entity_store::read_ahead(
                            store.as_ref(),
                            li.as_ref(),
                            &no_carried,
                            |ra| verify_pass(envelope, ra),
                        )
                        .await
                        {
                            Err(e) => {
                                return storage_refusal_response(
                                    &request_id,
                                    envelope,
                                    &e,
                                    "verification",
                                )
                            }
                            Ok(Ok(v)) => {
                                tracing::debug!(
                                    request_id = %request_id,
                                    remote_peer = ?session_peer_id,
                                    "§7a.2a: supplied the reentry grant we minted for this peer — \
                                     references-only wielding verified"
                                );
                                v
                            }
                            Ok(Err(e)) => {
                                return verification_error_response(envelope, &request_id, e)
                            }
                        }
                    }
                    None => return verification_error_response(envelope, &request_id, first_err),
                }
            }
        };

    // V7 §6.5: envelope.included signature ingestion. Runs after
    // verify_request (included entities structurally validated) and
    // BEFORE handler resolution. Universal across kernel / substrate /
    // identity / extension ops; substrate handlers can rely on
    // signatures being bound at canonical V7 paths by the time they run.
    // 0.8.3.18: the EXECUTE's own signature — `target == root.content_hash` —
    // is consumed by `verify_request` above and is NOT bound here.
    //
    // ⛔ **ON AN INBOUND EXECUTE, CARRYING PERSISTS NOTHING — FOR EVERY CALLER
    // `[MUST]`** (S-10 rev 9). This is the inbound-EXECUTE call site; the
    // solicited surfaces (`remote.rs`'s connect response, the
    // `EXECUTE_RESPONSE` path below) are the caller's own decision and are
    // ingested as landed.
    //
    // ⚠ **A fresh identity on the floor could sign N targets of its choosing,
    // carry them on a floor `type:get`, and get N permanent bindings** — the
    // published root moved N times, and nothing able to remove them. Open here
    // since `0.8.3.18`, for every caller, and it also undid revision 6's
    // held-group fix: the attacker whose withdrawal rev 6 refused had its
    // signature on its own root bound right here at unwrap.
    //
    // ⚠ **Revisions 7 and 8 scoped this by WHOSE chain it was; rev 9 does not
    // ask.** The verified signatures are still visible for this dispatch
    // through `ctx.included`. ⛔ **And no operation binds them either** (post-
    // `0.8.3.30` C §2 item 3: rev 9's *"an operation that binds an entity binds
    // the verified signatures carried over it"* is removed): a party that needs
    // one later keeps it through `system/signature:keep`.
    //
    // ⛔ **So there is no call here at all.** A request-scoped ingest wrote
    // nothing and could fail only on I/O — which it then reported as
    // `500 ingest_io_error`, a code defined in no specification and visible to
    // `status_code_vocabulary.rs` only once its seventh carrier (the bare
    // `(status, code)` tuple) existed. The call is gone with the effect it no
    // longer had.

    // ⛔ **BOTH S-9 WIRE SITES ARE DELETED — revision 12 withdrew S-9**: the
    // carried-`system/peer/revocation` ingest that ran here after signature
    // ingest and before the author check, and the `403 peer_revoked` on a
    // request authored by a revoked key.
    //
    // ⚠ **The ingest's POSITION was the interesting part and it is worth
    // recording once.** It had to sit *after* signature ingest, because the
    // self-signature resolved through the §3.5 pointer that ingest binds, and
    // *before* the author check, so a revocation delivered in the same envelope
    // as the revoked key's own request took effect on that request. Two
    // orderings, each load-bearing, neither visible from the item's text. **A
    // rule whose correctness is a position in a sequence needs the position
    // written down** — that generalizes past S-9 and is why this comment stays.

    // Check for deliver_to early for logging purposes
    let has_deliver_to = extract_deliver_to(&envelope.root).is_some();
    let has_deliver_token = extract_deliver_token(&envelope.root).is_some();
    tracing::debug!(
        request_id = %verified.request_id,
        uri = %verified.uri,
        operation = %verified.operation,
        author = %verified.author_hash,
        deliver_to = has_deliver_to,
        deliver_token = has_deliver_token,
        "request verified"
    );

    let local_pid = shared.keypair.peer_id();

    // §6.5's address gate — both rungs — now runs BEFORE `verify_request`
    // (`X-2`); see the block above the verification call. Nothing re-tests the
    // address here: a second copy of a routing concept is a fork nobody sees
    // until a peer does, and the hoisted gate reads the same `fields.uri` bytes
    // `verified.uri` carries.

    // V1: Validate and qualify handler path (R12)
    let bare_path = EntityUri::extract_handler_path(&verified.uri);

    // Pre-qualify validation: reject ./, ../, empty segments
    if let Err(msg) = EntityUri::validate_path_input(bare_path) {
        return build_error_response(
            &verified.request_id,
            STATUS_BAD_REQUEST,
            "invalid_path",
            &msg,
        )
        .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
    }

    let handler_path_owned = EntityUri::qualify_path(bare_path, local_pid.as_str());
    let handler_path = handler_path_owned.as_str();

    // Post-qualify validation: verify absolute path structure, then §1.5's
    // form clause on the first segment (0.8.3.21 — *"a segment that decodes as
    // a peer-id in a form §1.5 does not admit names no peer"*). Both are
    // `400 invalid_path`; the second is a separate call only because the §1.5
    // table lives in `entity-crypto`, which `entity-entity` cannot depend on
    // without a cycle. See `entity_crypto::check_path_peer_id_form`.
    if let Err(msg) = EntityUri::validate_absolute_path(handler_path)
        .and_then(|()| entity_crypto::check_path_peer_id_form(handler_path))
    {
        return build_error_response(
            &verified.request_id,
            STATUS_BAD_REQUEST,
            "invalid_path",
            &msg,
        )
        .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
    }
    // ⛔ **RESOURCE ADMISSION — AND IT NOW PRECEDES HANDLER RESOLUTION AND
    // SCOPE `[MUST]`** (§6.5's chain and §5.2's order, `0.8.3.29`; F157).
    //
    // §5.2: *"Resource admission precedes both because an inadmissible path is
    // a fault in the caller's own bytes: its answer depends on nothing the
    // caller is or holds, so it is the same for every caller and reveals
    // nothing about authority or existence."*
    //
    // ⛔ **THREE DEFECTS IN ONE BLOCK, and only the first is F157's own.**
    //
    // 1. **`exclude` was never admitted at all.** The loop read `rt.targets`
    //    and nothing else, so an `exclude` entry with an empty segment, a null
    //    byte, or an unmatchable form was admitted — and an unmatchable one
    //    then covers no target (`matches_pattern` is false on `NEVER_MATCH`),
    //    so the request ran **wider than it asked to**. F156's sentinel arm in
    //    `effective_targets` is the same input seen from the other side.
    // 2. **It ran `validate_absolute_path`, whose peer-id test is not an
    //    admission rule** — the ruling says so explicitly, *because an entry
    //    may be a pattern*. Guarded here by `!qualified.contains('*')`, which
    //    is narrower than go's defect but the same mistake: `exclude:
    //    ["/*/secret"]` was never reached only because `exclude` was not
    //    admitted at all, and `targets: ["/not-a-peer-id/x"]` was refused
    //    `400` where the fold admits it and lets scope answer.
    // 3. ⛔ **The code was `invalid_resource_path`, WHICH IS DEFINED IN NO
    //    SPECIFICATION.** §6.5 says this step is `400 invalid_path`. Grepped
    //    across `entity-core-protocol/specs/` and
    //    `entity-system-architecture/` — no home, in either. That is the third
    //    undefined code found in this tree in two days (`peer_revoked`,
    //    `missing_signature`), and `AGENTS.md`'s rule is that *every `code` we
    //    emit owes a definition in a specification*. Routed with this build.
    //
    // ⚠ **The entry is judged AS WRITTEN, before qualification**, which is what
    // the ruling says and what makes a pattern entry judgeable at all. The
    // qualification below is for the *subject*, not for the admission.
    let resource_target = match extract_resource_target(&envelope.root) {
        Some(mut rt) => {
            let pid = shared.keypair.peer_id();
            if let Err(msg) = entity_capability::admit_resource_target(&rt, pid.as_str()) {
                tracing::warn!(
                    request_id = %verified.request_id,
                    error = %msg,
                    "resource admission refused an entry of targets or exclude (§6.5; F157)"
                );
                return build_error_response(
                    &verified.request_id,
                    STATUS_BAD_REQUEST,
                    "invalid_path",
                    &msg,
                )
                .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
            }
            let qualified_targets: Vec<String> = rt
                .targets
                .iter()
                .map(|t| EntityUri::qualify_path(t, pid.as_str()))
                .collect();
            rt.targets = qualified_targets;
            // §5.2 subject rule (0.8.2.20): narrow `targets` to the EFFECTIVE
            // set here, at the one boundary every inbound EXECUTE crosses, so
            // no handler downstream can be handed a target the authorizer
            // skipped. `effective_targets` is the same function
            // `check_resource_scope` iterates and the same one
            // `require_single_resource_path` calls — applying it twice is a
            // no-op (it is idempotent), and applying it HERE is what makes the
            // rule structural instead of an obligation re-discharged at ~20
            // handlers with no gate. `exclude` is deliberately KEPT: §5.2's
            // pattern arm reads the caller's exclude to decide whether a
            // wildcard target may overlap a grant exclude, so dropping it here
            // would silently delete that check — the shape core-go hit from
            // the other direction when its normalizer rebuilt the struct
            // without the field.
            //
            // 0.8.2.21 made `effective_targets` return the RAW survivor rather
            // than the canonical one. That is a no-op **at this boundary and
            // only here**, because the loop above already replaced every entry
            // with `qualify_path`'s output — so "raw" and "canonical" are the
            // same string by the time this line runs. The handler still sees
            // absolute targets; what changed is that the narrowing no longer
            // *performs* the qualification, it inherits it.
            //
            // ⛔ **But the projection MUST NOT be lossy about its own EMPTINESS
            // `[MUST]` (§3.3, 0.8.2.24 — N6), and THIS is the site where that
            // bites, not the handler.** Narrowing `targets:[P] exclude:[P]` to
            // `[]` destroys the one fact N6 turns into a branch: downstream it is
            // then indistinguishable from a caller who sent no `resource` at all,
            // and the handler takes the ABSENT-CASE behaviour — on `system/tree:get`
            // the §4.10 listing arm, in answer to a request for one excluded path.
            //
            // **Measured, and it is why a handler-only fix is not implementable
            // here:** with `core/tree` already splitting the two empties, a wire
            // EXECUTE carrying `targets:[qA] exclude:[qA]` still answered `200` —
            // the handler's `SelfExcluded` arm was **unreachable**, because this
            // line had already erased its input. 0.8.2.20's structural boundary
            // narrowing and 0.8.2.24's two-empties split are the same field read
            // twice, and the first silently deletes the second unless the empty
            // case is exempted here. Any seat that adopted the boundary narrowing
            // has this; a seat that only ever narrowed inside the handler does not.
            //
            // So: narrow when narrowing leaves something, keep the pair when it
            // would not. The effective set is identical either way —
            // `effective_targets` is idempotent and is what both
            // `check_resource_scope` and `entity_handler::single_effective_target`
            // call — so nothing downstream computes a different subject. What
            // changes is only that the handler can still tell WHICH empty it has.
            //
            // ⚠ The residual, stated rather than implied: in the all-excluded case
            // a NON-conformant handler indexing `targets[0]` sees the excluded
            // path. That is the `F68`/`CP-12a` shape this boundary exists to
            // prevent — and it is bounded to the one case where the only
            // conformant answer is a refusal, which every consumer of the single
            // derivation now gives without reading a target at all. Narrowing to
            // `[]` does not close it either: a handler willing to index
            // `targets[0]` unguarded would read `targets[0]` of an empty vec and
            // panic, or fall through to an absent-case it was never asked for.
            // The enforcement is `entity_handler::single_effective_target`, and
            // this line is defence in depth for the arity cases above it.
            //
            // Pinned END TO END by `core/peer/tests/two_empties_vector.rs`, which
            // crosses a real socket — the in-process rows in `core/tree` cannot
            // see this line at all.
            let effective = entity_capability::effective_targets(Some(&rt), pid.as_str());
            if !effective.is_empty() {
                rt.targets = effective;
            }
            Some(rt)
        }
        None => None,
    };

    // ⛔ **HANDLER RESOLUTION — AFTER RESOURCE ADMISSION AND BEFORE SCOPE
    // `[MUST]`** (§6.5's chain; §5.2's order, `0.8.3.29`).
    //
    // §5.2: *"Handler resolution precedes scope because `check_permission`
    // takes the resolved handler as input."* The `404` therefore sits between
    // admission's `400` and scope's `403`, and both edges are normative.
    //
    // ⚠ **The handlers-dimension check below used to run HERE, ahead of this
    // `404`**, which answered `403 capability_denied` to a request naming a
    // path with no handler at all. It reads as the more conservative order and
    // is the wrong one: the fold puts `404` first.
    // Resolve handler. ⛔ A manifest this peer could not READ is
    // `500 storage_error` at this step, never a shorter prefix's handler.
    let resolved = match entity_handler::load_resolved_handler(
        handler_path,
        shared.content_store.as_ref(),
        shared.location_index.as_ref(),
        &shared.handler_registry,
    )
    .await
    {
        Ok(Some(r)) => r,
        Err(e) => {
            let (status, code) = entity_handler::store_refusal(&e);
            return build_error_response(
                &verified.request_id,
                status,
                code,
                &format!("handler resolution for {handler_path}: {e}"),
            )
            .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
        }
        Ok(None) => {
            tracing::warn!(
                request_id = %verified.request_id,
                handler_path = %handler_path,
                "no handler found for path"
            );
            return build_error_response(
                &verified.request_id,
                STATUS_NOT_FOUND,
                "handler_not_found",
                &format!("no handler for path: {}", handler_path),
            )
            .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
        }
    };

    tracing::debug!(
        request_id = %verified.request_id,
        handler = %resolved_handler_name(&resolved),
        pattern = %resolved.pattern,
        suffix = %resolved.suffix,
        operation = %verified.operation,
        compiled = resolved.handler.is_some(),
        "handler resolved"
    );

    // EXTENSION-NETWORK §5.1 keepalive is NOT handled here any more. It used
    // to sit at this point — signature+capability VERIFIED, then exempted from
    // the handler-scope grant check below — on the reading that §4.2's
    // pre-authorization was scoped to the pre-`Established` states. Arch ruled
    // the other way on 2026-09-03 (0.8.2.6 §4.2 Q2) and the intercept moved
    // ahead of `verify_request`, into the connect block near the top of this
    // function. Every connect-path row this function owns is now decided in
    // that one block, before verification; nothing about the connect surface
    // is reachable from here.
    //
    // RT-6's `authenticate` intercept has run pre-verification since 0.8.1 —
    // see the comment there for why (the oracle's replay shape fails generic
    // verification before ever reaching a post-verification check). The ping
    // move is the same lesson arriving at the neighbouring operation.
    // ⛔ **The case-(b) bypass of the handler- and operation-scope checks is
    // DELETED with case (b)** (revision 12). A `revoke` is authorized by an
    // ordinary capability covering `system/capability:revoke`, whose
    // `resources` must also cover the marker path it writes (revision 13's
    // F94, checked in the handler because the target is in `params`).
    //
    // ⚠ **The lesson the bypass taught is about layers, not about case (b).**
    // Both this seat and `entity-core-go` measured
    // `security.revocation_by_granter_without_revoke_cap` as `403
    // capability_denied`, and **the symptom is identical whether the predicate
    // was never written or ran correctly and was overruled one layer up.** A
    // verdict established in `verify_request` and then re-decided by the
    // dispatcher needs a bit that crosses the layer, or the lower layer's work
    // is invisible.
    // ⛔ **THE SCOPE STEP, AND IT NOW RUNS AFTER HANDLER RESOLUTION `[MUST]`**
    // (§5.2's order, `0.8.3.29`). This is the `handlers` dimension; the other
    // three are `check_permission` below, and both are the one *scope* step.
    //
    // ⚠ **It was ABOVE the `404`, and the planted input is the one go's trap
    // warns about:** *"an order row has to drive the input a wrongly placed
    // earlier check would refuse"* (keystone G-K32-1/-2). A request naming a
    // path with **no handler** that the caller's `handlers` scope also does not
    // cover was answered `403 capability_denied` here; the fold says `404
    // handler_not_found`. A row asserting only that an out-of-scope request is
    // `403` passes under either order, which is why this moved on the text
    // rather than on a failing row.
    //
    // ⛔ **The subject is the RESOLVED HANDLER'S PATTERN, never the request
    // path** (§5.2: `matches_scope(handler_pattern, grant.handlers, …)`). This
    // matched `handler_path`, so a request at `system/inbox/x` needed a grant
    // naming `system/inbox/*` here and `system/inbox` at `check_permission`
    // below — and the deliver token named both, a two-handler token §3.6a
    // forbids (arch `ROUTING-2026-11-07-b` Q4). The path is the RESOURCE
    // dimension's subject, not this one's.
    let handler_authorized = verified.capability.grants.iter().any(|grant| {
        entity_capability::matches_scope(
            &resolved.pattern,
            &grant.handlers.include,
            &grant.handlers.exclude,
            local_pid.as_str(),
        )
    });
    if !handler_authorized {
        tracing::warn!(
            request_id = %verified.request_id,
            handler_path = %handler_path,
            operation = %verified.operation,
            "handler scope authorization denied"
        );
        // v1.19 canonical 403 code: `capability_denied` (V7 §3.3 line 736).
        // WB-27 v1.20 §3.10.3: bind a `rejected`-variant marker when this is
        // a chain dispatch; mirror via ErrorData.rejected_marker.
        return build_capability_denied_response(
            &shared,
            envelope,
            &verified.request_id,
            &verified.author_hash,
            handler_path,
            "capability does not grant access to this handler",
        )
        .await;
    }
    let params = extract_params_entity(&envelope.root);

    if let Some(ref rt) = resource_target {
        tracing::debug!(
            request_id = %verified.request_id,
            targets = ?rt.targets,
            "resource target"
        );
    }
    tracing::trace!(
        request_id = %verified.request_id,
        params_type = %params.entity_type,
        params_hash = %params.content_hash,
        params_size = params.data.len(),
        "params entity"
    );

    // Check permission (§5.4) — capability must authorize this operation+handler+resource.
    // Returns the matching grant so handlers can inspect constraints.
    //
    // PR-8 (§5.5): the cap's peer-relative resource patterns canonicalize
    // against the *granter's* namespace, not the verifier's. Resolve the leaf
    // cap's granter peer_id from `envelope.included` (guaranteed present —
    // `verify_request` validated the chain). A foreign-granted bare-`*` cap
    // thus canonicalizes to the granter's namespace and cannot reach this
    // peer's resources. Fail-closed (deny) if the granter is unresolvable.
    let local_pid = shared.keypair.peer_id();
    // The union of the STORED `system/handler`'s `constraint_keys` and the
    // COMPILED handler's — both are the peer's own statement, never the
    // request's. Hoisted out of the call because rev 6's shape predicate below
    // borrows it.
    let declared_keys = {
        let mut keys = entity_capability::declared_constraint_keys(resolved.manifest.as_ref());
        if let Some(h) = resolved.handler.as_ref() {
            for k in h.constraint_keys() {
                if !keys.iter().any(|existing| existing == k) {
                    keys.push((*k).to_string());
                }
            }
        }
        keys
    };
    let constraint_shape = |key: &str, value: &ciborium::Value| -> bool {
        match resolved.handler.as_ref() {
            Some(h) => h.constraint_value_understood(key, value),
            // No compiled handler: an entity-native dispatch, which enforces no
            // constraint value at all. Fail closed — the entry contributes
            // nothing and takes nothing from its siblings.
            None => false,
        }
    };
    let matching_grant = match entity_capability::resolve_granter_peer_id(
        &verified.capability.granter,
        local_pid.as_str(),
        |h| envelope.included.get(h),
    ) {
        Some(granter_peer_id) => entity_capability::check_permission_with_grant(
            &verified.operation,
            &resolved.pattern,
            // §5.2: `target_peer = extract_peer(execute.data.uri, local)` — NOT
            // `local`. Passing `local` here made a grant scoped
            // `peers: {include: [local]}` — or absent, which defaults to the
            // same — authorize a dispatch into a FOREIGN namespace, since the
            // dimension then compared local against local and always matched.
            //
            // This MUST read `verified.uri`, not `handler_path`: `handler_path`
            // is `extract_handler_path` + `qualify_path`, and the first of those
            // *strips* the authority from an `entity://{peer}/...` URI so the
            // second re-qualifies it to the local peer. Deriving the target peer
            // from it would reconstruct the very escalation this fixes, and
            // would do it invisibly — the absolute-path form `/{peer}/...`
            // survives that round-trip, so only the `entity://` form would leak.
            &EntityUri::extract_peer(&verified.uri, local_pid.as_str()),
            resource_target.as_ref(),
            &verified.capability,
            local_pid.as_str(),
            &granter_peer_id,
            // ⛔ **S-13: the declaration comes from the peer's own two
            // sources, never from a manifest in the request.** A caller that
            // could declare which of its own constraint keys the handler
            // enforces would declare them all enforced, which restores the
            // fail-open the item closes.
            //
            // The **union** of (1) the STORED `system/handler`
            // (`resolved.manifest`, tree-loaded by `resolve_handler`, not
            // anything the envelope carried) and (2) the compiled handler's
            // own `constraint_keys()`.
            //
            // ⚠ **Both are needed, and the second was the measured gap.** A
            // compiled built-in resolved from the registry has **no tree
            // manifest** (`manifest: None`), so the stored source alone
            // declared nothing for `system/query` — which has enforced
            // `max_results` and `type_scope` since QUERY §5.5 — and four of
            // go's `query.deleg_*` rows went red on grants that were correct.
            // A union, not a precedence: both are the peer's own statement and
            // they should agree, so a union fails toward availability rather
            // than silently narrowing a grant the handler does honour.
            // ⛔ **S-13 rev 6: the declaration is the key names AND the
            // handler's own shape predicate.** *"A handler that declares a key
            // whose value is structured declares that it understands every
            // field of that value"* — and only the handler knows the shape, so
            // `constraint_shape` is the handler's method, not a table here.
            // Passing the names alone is the fail-open rev 6 closed:
            // `system/compute`'s value is a map and `type_scope`'s is an
            // id-scope, and an unknown field inside either was admitted at
            // **every** seat.
            entity_capability::ConstraintDeclaration::new(&declared_keys, &constraint_shape),
        ),
        None => None,
    };
    if matching_grant.is_none() {
        tracing::warn!(
            request_id = %verified.request_id,
            handler = %resolved_handler_name(&resolved),
            operation = %verified.operation,
            resource = ?resource_target.as_ref().map(|r| &r.targets),
            "operation permission denied"
        );
        // v1.19 canonical 403 code + WB-27 v1.20 marker bind for chain dispatches.
        return build_capability_denied_response(
            &shared,
            envelope,
            &verified.request_id,
            &verified.author_hash,
            handler_path,
            "capability does not grant permission for this operation",
        )
        .await;
    }

    // ⛔ **STEPS 3 and 4 OF §5.2'S ORDER, here and nowhere else `[MUST]`**
    // (rev 7 G-1): validity, then revocation of every link and key — **after**
    // the scope check above.
    //
    // *"Scope precedes validity for the reason landed §6.5 puts permission
    // before operation-existence: the answer to a request the grant does not
    // cover is the grant's refusal, whatever else is true of the capability."*
    // Before this, an **expired, out-of-scope** capability answered
    // `capability_expired` here and `capability_denied` at a seat that ordered
    // it the other way — go's `authz_expired_out_of_scope_denied`.
    //
    // ⛔ **No longer skipped for anything** — case (b) is deleted (revision
    // 12), so there is no request whose `capability` is the revoke *target*
    // rather than an authority. Every dispatch discharges validity and
    // revocation here.
    //
    // ⛔ The revocation walk reads ahead (step 5): a link or a marker this peer
    // could not READ is `500 storage_error`, never `capability_revoked` (an
    // unresolvable link) and never an unbound marker.
    let discharged = {
        let empty = HashMap::new();
        entity_store::read_ahead(
            shared.content_store.as_ref(),
            shared.location_index.as_ref(),
            &empty,
            |ra| {
                pending_checks.discharge(
                    &crate::revocation::PeerRevocationView::new(&pid_string, ra)
                        .with_included(&included_for_resolve),
                )
            },
        )
        .await
    };
    let record_step = match discharged {
        Err(e) => return storage_refusal_response(&request_id, envelope, &e, "revocation"),
        Ok(Err(e)) => return verification_error_response(envelope, &request_id, e),
        Ok(Ok(step)) => step,
    };

    // ⛔ **-K's ISSUANCE RECORD — ITS OWN STEP, IMMEDIATELY AFTER REVOCATION
    // `[MUST]`** (post-`0.8.3.33` -K DRAFT 3 §3.3, §6.5's pinned order: *"→
    // revocation of every link → **the issuance record** (`403
    // capability_denied`)"*; keystone F277/F278/F279).
    //
    // DRAFT 2 read the record inside the chain step and pinned *revoked* back
    // over it. That moved two other answers by record state the caller cannot
    // see: an expired chain whose root's record was dropped answered
    // `capability_denied` (F277), and an out-of-scope revoked root answered
    // `capability_denied` with its record and `capability_revoked` without
    // (F278). Here no earlier step's code depends on the record.
    //
    // ⚠ **Its OWN read-ahead, after the revocation read-ahead answered**
    // (Amendment 5: *"a step never reached reads nothing, so its store failure
    // is never seen"*). Folded into the pass above, the record read would be
    // fetched in the same batch as the markers, and a record read that failed
    // would answer `500` to a request a marker refuses. A record this peer
    // could not READ is `500 storage_error`, never *not held*.
    let recorded = {
        let empty = HashMap::new();
        entity_store::read_ahead(
            shared.content_store.as_ref(),
            shared.location_index.as_ref(),
            &empty,
            |ra| {
                record_step
                    .discharge_record(&crate::revocation::PeerRevocationView::new(&pid_string, ra))
            },
        )
        .await
    };
    match recorded {
        Err(e) => return storage_refusal_response(&request_id, envelope, &e, "issuance record"),
        Ok(Err(e)) => return verification_error_response(envelope, &request_id, e),
        Ok(Ok(())) => {}
    }

    // ⛔ **THE WIRE-ENTRY SEAM GATE IS DELETED — revision 11 withdrew the rule**
    // (`entity-core-protocol` `42ee763`: *"a token grants what it grants: the
    // conformance-handler restriction is withdrawn"*). A `system/validate/`
    // operation is now authorized *"like any other"* with no second clause: the
    // four §5.2 dimensions and nothing else. Revision 14 §0.2 is the principle
    // — *"nothing here decides by who a party is"*.
    //
    // ⚠ **Do not reinstate this on the argument that `elapse`/`discard` raise
    // `R` past every deadline.** That machinery is withdrawn too (revision 12
    // deleted F/R/D), so the hazard the gate was built for no longer exists.

    // Extract bounds from the EXECUTE entity (§5.9)
    let bounds = extract_bounds(&envelope.root);

    // Build context and dispatch
    let included: HashMap<entity_hash::Hash, entity_entity::Entity> = envelope
        .included
        .iter()
        .map(|(h, e)| (*h, e.clone()))
        .collect();
    // Load + validate handler grant from tree (§6.8, §6.9, §S2/§S3). See
    // `load_local_handler_grant` for the full check ladder: granter equality,
    // signature verification, temporal validity. A failed check yields
    // `(None, None)`, which engages the §7.1 fail-closed path on entity-
    // native dispatch and drops any compiled-handler authority claim from a
    // transferred subtree.
    //
    // Loaded BEFORE `make_execute_fn` because it is also the §5.2 resource
    // ceiling for any sub-dispatch this handler performs (D1) — the handler
    // about to run is the deputy.
    let bare_pattern = entity_entity::EntityUri::strip_peer_prefix(&resolved.pattern);
    // ⛔ A grant this peer could not READ is `500 storage_error` at this
    // step, never `403 permission_denied` for a grant that is bound.
    let (handler_grant, handler_grant_hash, grant_refusal) = match load_local_handler_grant(
        bare_pattern,
        shared.location_index.as_ref(),
        shared.content_store.as_ref(),
        local_pid.as_str(),
        shared.identity_hash,
        shared.keypair.key_type(),
        &shared.keypair.public_key_bytes(),
    )
    .await
    {
        Ok(loaded) => loaded,
        Err(e) => {
            let (status, code) = entity_handler::store_refusal(&e);
            return build_error_response(
                &verified.request_id,
                status,
                code,
                &format!("the handler grant for {}: {e}", resolved.pattern),
            )
            .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
        }
    };

    // ⛔ **No grant, no dispatch — for a COMPILED handler too `[MUST]` (§6.8
    // dispatch-time grant validation; 0.8.3.13).**
    //
    // §6.8 says *"Before invoking a handler, the dispatcher MUST verify the
    // handler's grant entity"* and *"A grant that fails any check is treated
    // identically to a missing grant: dispatch MUST return 403
    // `permission_denied`"*, with **no native-handler exception** — §6.8's
    // *"All handlers have grants"* is unqualified and §6.9 already requires the
    // bootstrap ones to exist after initialization.
    //
    // **What this tree did instead was not a branch, which is why it read as
    // fine.** Nothing here tested the grant: the context builder attached one
    // `if let Some(g)`, and a compiled handler ran either way with
    // `ctx.handler_grant == None`. The only enforcement was inside
    // `dispatch_tree_only_handler` — i.e. entity-native handlers failed closed
    // and compiled ones failed OPEN, which is precisely the branch on handler
    // shape §6.6's uniformity rule forbids ("Fail-closed on missing grant …
    // regardless of which evaluator the resolution branch would have invoked").
    //
    // ⚠ **`None` here covers TWO facts, and both are this refusal.**
    // `load_local_handler_grant` returns `None` for a grant that is **missing**
    // AND for one that **fails validation** — decode failure, a multi-sig or
    // non-local granter, a temporal failure. §6.8 collapses them deliberately:
    // *"treated identically to a missing grant."* So this single arm is the whole
    // of §6.8's four numbered checks, and the reason the checks live in that
    // function rather than here.
    //
    // **Ordered after `check_permission` `[MUST]` (§6.5; 0.8.3.13).** The
    // capability checks above — handler scope and the matching grant — have both
    // already run and refused with `capability_denied`. Running this first would
    // let a caller with no authorization over the path read `permission_denied`
    // against `capability_denied` and learn the state of the operator's grant for
    // a handler it may not touch: the same oracle §6.5's ordering closes for
    // `501`. And because the grant is validated before the handler step, a
    // request that fails both this and the body check below is
    // `permission_denied`, never `501`.
    //
    // Safe to make fail-closed because `PeerBuilder::build` seeds a grant for
    // **every** pattern in `handler_registry.patterns()` (§6.9 step 6) — there is
    // no `ManifestProvider`-style carve-out here, so no registered handler is
    // reachable without one. A handler registered later goes through
    // `system/handler:register`, which creates its grant.
    // ⛔ **THE ONE DECLARED ABSENCE, NARROWED TO AN EMPTY GRANT SCOPE
    // `[MUST]`** (§6.8, §6.1, §6.2; `0.8.3.29`). *"Dispatch with no grant is
    // only for a compiled handler whose `requested_scope` and `internal_scope`
    // are each absent or empty. A grant that is present and fails a check is
    // `403 permission_denied` for every handler."*
    //
    // Three conditions, all of them: the grant is **missing** rather than
    // broken (`GrantRefusal::Missing` is the location-index entry's absence and
    // nothing else), the handler is **compiled** (an entity-native one always
    // has a grant — its `parent` is how revoking the registering token reaches
    // it, S-15 rule 3), and it **declares no scope** — no stored manifest
    // `requested_scope`, and an `internal_scope` that is absent or empty.
    //
    // ⚠ **Unreachable for a handler this peer registered, and built anyway.**
    // `PeerBuilder::build` seeds a grant for every pattern in
    // `handler_registry.patterns()` — an EMPTY one where the handler declares
    // no scope — so `Missing` means the binding was removed or the peer's
    // store predates the pattern. We seed; go's `grantAbsenceDeclared`
    // dispatches. Both end with a handler holding no authority and an empty
    // serve bound, which is the rule's effect; this arm is what makes the two
    // agree on the input where our seeding did not run.
    let declares_no_scope = resolved.handler.is_some()
        // The stored `system/handler`'s own declaration, read from the
        // manifest entity's bytes. ⚠ **A compiled built-in has no manifest at
        // all** (`manifest: None`) — the S-13 gap, which reddened four of go's
        // `query.deleg_*` rows — so "no manifest" is "declares nothing here",
        // not "cannot tell".
        && resolved
            .manifest
            .as_ref()
            .and_then(|m| entity_wire::cbor_map_field_raw(&m.data, "requested_scope"))
            .is_none()
        && resolved
            .handler
            .as_ref()
            .and_then(|h| h.internal_scope())
            .is_none_or(|s| s.is_empty());
    if handler_grant.is_none()
        && matches!(grant_refusal, GrantRefusal::Missing)
        && declares_no_scope
    {
        tracing::debug!(
            request_id = %verified.request_id,
            pattern = %resolved.pattern,
            "compiled handler declares no scope and has no grant bound — dispatched with \
             no authority (§6.8; 0.8.3.29)"
        );
    } else if handler_grant.is_none() {
        tracing::warn!(
            request_id = %verified.request_id,
            pattern = %resolved.pattern,
            "handler grant missing or invalid — refusing dispatch (§6.8; 0.8.3.13)"
        );
        // ⛔ **S-15 rule 3's codes reach the wire here, and only here** —
        // `GrantRefusal::code()` carries K-38's `capability_revoked` /
        // `capability_expired` for a `parent` failure and §6.8's
        // `permission_denied` for the structural checks. See `GrantRefusal` for
        // F99, which is arch's open question about exactly this split.
        return build_error_response(
            &verified.request_id,
            STATUS_FORBIDDEN,
            grant_refusal.code(),
            &match grant_refusal {
                // Reached when the binding is absent and the handler does
                // NOT declare an empty scope — an entity-native handler, or a
                // compiled one that declares something. The carve-out above
                // took the declared-absence case.
                GrantRefusal::Missing | GrantRefusal::Structural => format!(
                    "the handler at {} has no valid grant at \
                     system/capability/grants/{{pattern}} — a handler is not \
                     dispatched without its own authority (§6.8; 0.8.3.13), and the one \
                     declared absence is a COMPILED handler whose grant scope is empty \
                     (0.8.3.29)",
                    resolved.pattern
                ),
                GrantRefusal::ParentRevoked => format!(
                    "the grant for the handler at {} records the registrant's token as its \
                     `parent`, and that token is revoked or no longer resolves — revoking \
                     the caller's token revokes what it minted (S-15 rule 3)",
                    resolved.pattern
                ),
                GrantRefusal::ParentExpired => format!(
                    "the grant for the handler at {} records the registrant's token as its \
                     `parent`, and that token is outside its validity interval — a \
                     one-hour token no longer leaves a permanent handler (S-15 rule 3)",
                    resolved.pattern
                ),
                GrantRefusal::RootUnrecorded => format!(
                    "the grant for the handler at {} records the registrant's token as its \
                     `parent`, and that chain's root has no issuance record here (-K §5.5, \
                     -41-C F9)",
                    resolved.pattern
                ),
            },
        )
        .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
    }

    let execute_fn = make_execute_fn(
        shared.clone(),
        Some(verified.author_hash),
        included.clone(),
        bounds.clone(),
        // V7 §6.8 / proposal §6.2: original caller's verified capability is the
        // attribution context for any sub-dispatches the handler performs.
        Some(verified.capability.clone()),
        DispatchCeiling::Handler(handler_grant.clone().map(Box::new)),
    );

    // The `deliver_to` branch below builds a second `execute_fn` for the
    // delivery, and needs these two after the context builder has consumed
    // them. Cloned only when a `deliver_to` is actually present, so the
    // synchronous path pays nothing.
    let (delivery_attribution, delivery_included) = if has_deliver_to {
        (Some(verified.capability.clone()), included.clone())
    } else {
        (None, HashMap::new())
    };

    // ⛔ **OPERATION-EXISTENCE, before the handler runs `[MUST]`** (§5.2's
    // order, §6.5's chain: operation-existence is the last step before the
    // handler). Our refusal is the compiled handler's own declaration, read
    // here rather than as `HandlerError::NotSupported` from inside `handle()`.
    // (It was placed ahead of §4.2b's `once` step; `once` left the core at
    // `0.8.3.40`, and the step with it.)
    //
    // ⚠ **Compiled handlers only, deliberately.** `Handler::operations()` is
    // the compiled handler's own declaration; an entity-native handler's
    // operation set lives in its stored manifest and its *"no runnable body"*
    // arm already answers `501` inside `dispatch_tree_only_handler`. Reaching
    // past `operations()` for a manifest here would duplicate that decision in
    // a second place, which is the fork §6.6's uniformity rule warns about —
    // so this arm narrows what it claims rather than guessing.
    //
    // ⚠ **This does NOT pre-empt `check_permission`**, which has already run
    // above: §6.5's confidentiality property is that `501` is reachable only
    // after scope passes, *"so it leaks nothing"*. Moving it earlier than this
    // point would re-open the operation-set oracle `0.8.2.30` closed.
    if let Some(h) = resolved.handler.as_ref() {
        if !h.operations().contains(&verified.operation.as_str()) {
            tracing::warn!(
                request_id = %verified.request_id,
                operation = %verified.operation,
                handler = %resolved_handler_name(&resolved),
                "the resolved handler does not implement this operation — §6.2's 501"
            );
            return build_error_response(
                &verified.request_id,
                STATUS_NOT_SUPPORTED,
                "unsupported_operation",
                &format!(
                    "the handler at {} does not implement {:?} (§6.2)",
                    resolved.pattern, verified.operation
                ),
            )
            .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
        }
    }

    let mut builder = HandlerContext::builder(envelope.root.clone(), params)
        // §6.8 row 1's PRINCIPAL and the attribution field are the same value
        // on exactly this one dispatch kind, and different values on the other
        // two — `make_execute_fn` propagates `caller_capability` unchanged down
        // a sub-dispatch chain for history attribution, and a peer-root
        // dispatch's capability is *"informational, not a security
        // assertion"*. They are set separately here so that *"never a
        // propagated one"* (§6.8 row 1) is a property of the producer rather
        // than a rule each consumer has to re-derive from the dispatch kind.
        .principal_capability(verified.capability.clone())
        .caller_capability(verified.capability)
        .pattern(resolved.pattern.clone())
        .suffix(resolved.suffix.clone())
        .author(verified.author_hash)
        .request_id(verified.request_id.clone())
        .operation(verified.operation.clone())
        .execute_fn(execute_fn.clone())
        // EXTENSION-INBOX §3.2a step 5 — a `receive` given a carried request
        // executes it through this dispatcher, on this road and the
        // in-process one alike.
        .admit_carried(crate::carried_admission::make_admit_carried_fn(
            shared.clone(),
        ))
        .included(included)
        .capability_hash(verified.capability_hash)
        // S-7 case (b) — the handler needs the verdict to choose between a
        // marker and a withdrawal, and to know it took no capability check.
        // PROPOSAL-CONVERGENT-MIRRORING §2.3 D4: this is the inbound wire
        // dispatch entry — receiver-local ops use this signal to refuse
        // cross-peer invocation.
        .is_external(true);
    // RELAY §2.2: the placement identity for a relay :put is the authenticated
    // connection peer, not the wire-author. Threaded from the verified
    // handshake `remote_peer_id`.
    if let Some(sp) = session_peer_id {
        builder = builder.session_peer_id(sp);
    }
    if let Some(g) = handler_grant {
        // §6.3 `serve_bound` / `ctx.serve_bound` (0.8.3.2, 0.8.3.3): the
        // manifest's `max_scope` when this handler declares one, else its own
        // grant. Built here rather than at the access sites because only the
        // dispatcher holds the manifest, and *"never absent"* is only true if
        // the same place that proves the grant also publishes the bound — the
        // refusal above guarantees `g` exists, so the bound does too.
        builder = builder.serve_bound(entity_capability::ServeBound::from_manifest_or_declared(
            resolved.manifest.as_ref(),
            resolved.handler.as_ref().and_then(|h| h.max_scope()),
            &g,
        ));
        builder = builder.handler_grant(g);
    }
    if let Some(rt) = resource_target {
        builder = builder.resource_target(rt);
    }
    if let Some(mg) = matching_grant {
        builder = builder.matching_grant(mg);
    }
    if let Some(hgh) = handler_grant_hash {
        builder = builder.handler_grant_hash(hgh);
    }
    if let Some(b) = bounds {
        builder = builder.bounds(b);
    }
    let ctx = builder.build();

    // --- Async delivery detection (INBOX spec §4.5) ---
    // If deliver_to is present, validate deliver_token and return 202 immediately.
    // Process the handler asynchronously and deliver the result to the inbox.
    if let Some(deliver_to) = extract_deliver_to(&envelope.root) {
        // INBOX spec §2.3: deliver_token MUST be present when deliver_to is present
        let deliver_token_hash = match extract_deliver_token(&envelope.root) {
            Some(h) if h != entity_hash::Hash::zero() => h,
            _ => {
                tracing::warn!(
                    request_id = %verified.request_id,
                    "deliver_to present but deliver_token missing"
                );
                return build_error_response(
                    &verified.request_id,
                    STATUS_BAD_REQUEST,
                    "missing_deliver_token",
                    "deliver_to field present but deliver_token is missing",
                )
                .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
            }
        };

        // deliver_token entity must be in included
        if !envelope
            .included
            .iter()
            .any(|(h, _)| *h == deliver_token_hash)
        {
            tracing::warn!(
                request_id = %verified.request_id,
                deliver_token = %deliver_token_hash,
                "deliver_token entity not in envelope included"
            );
            return build_error_response(
                &verified.request_id,
                STATUS_BAD_REQUEST,
                "missing_deliver_token",
                "deliver_token entity not in envelope included",
            )
            .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
        }

        tracing::debug!(
            request_id = %verified.request_id,
            deliver_uri = %deliver_to.uri,
            deliver_operation = %deliver_to.operation,
            "async delivery: returning 202, processing in background"
        );

        // ⛔ **The delivery back to the caller is authorized by the caller's own
        // `deliver_token` and by nothing else** — see [`delivery_leg`]. A token
        // that does not decode falls back to the serving handler's
        // `execute_fn`, which denies; it never widens.
        let (delivery_auth, delivery_execute_fn) = delivery_leg(
            envelope,
            &shared,
            &deliver_token_hash,
            Some(verified.author_hash),
            delivery_attribution,
            delivery_included,
        );
        let delivery_execute_fn = delivery_execute_fn.unwrap_or_else(|| execute_fn.clone());

        // Spawn async processing task
        let request_id_owned = verified.request_id.clone();
        let handler_name = resolved_handler_name(&resolved).to_string();
        let shared_for_delivery = shared.clone();
        crate::runtime::spawn(async move {
            process_async_delivery(
                ctx,
                &deliver_to,
                &execute_fn,
                &delivery_execute_fn,
                &request_id_owned,
                &handler_name,
                shared_for_delivery,
                delivery_auth,
            )
            .await;
        });

        // Return 202 immediately (EXTENSION-INBOX §4.5).
        return build_202_response(&verified.request_id)
            .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
    }

    // --- Synchronous dispatch (normal path) ---
    tracing::debug!(
        request_id = %verified.request_id,
        handler = %resolved_handler_name(&resolved),
        operation = %verified.operation,
        compiled = resolved.handler.is_some(),
        "dispatching to handler"
    );

    // Build the target URI once — used for both dispatch hook events.
    // pattern + suffix matches v1.2 §2.1 #3's `target_uri` field.
    let target_uri = if ctx.suffix.is_empty() {
        ctx.pattern.clone()
    } else if ctx.pattern.ends_with('/') || ctx.suffix.starts_with('/') {
        format!("{}{}", ctx.pattern, ctx.suffix)
    } else {
        format!("{}/{}", ctx.pattern, ctx.suffix)
    };

    // GUIDE-INSPECTABILITY v1.2 §2.1 #3 entry hook. Fires at the
    // dispatcher↔handler-body boundary, before the handler is invoked.
    // Covers both compiled and entity-native dispatch paths because both
    // converge through this match.
    //
    // Hot-path bypass: inline `is_empty()` check avoids the per-dispatch
    // String/clone overhead when no hooks are registered — the common
    // production case.
    if !shared.dispatch_hooks.is_empty() {
        fire_dispatch_hooks(
            &shared,
            &crate::DispatchEvent {
                target_uri: target_uri.clone(),
                operation: ctx.operation.clone(),
                params_hash: ctx.params.content_hash,
                request_id: ctx.request_id.clone(),
                timestamp_ms: dispatch_event_timestamp_ms(),
                phase: crate::DispatchPhase::Entry,
            },
        );
    }

    // V7 §6.5 — compiled handlers in the registry take priority over tree-walked
    // entity-native handlers. resolve_handler already encoded this priority:
    //   - resolved.handler = Some → compiled implementation, dispatch directly.
    //   - resolved.handler = None → tree-only manifest, route entity-native via
    //                               compute evaluator (V7 §6.6, PROPOSAL §1).
    let handler_result = match &resolved.handler {
        Some(handler) => handler.handle(&ctx).await,
        None => {
            #[cfg(feature = "compute")]
            {
                dispatch_tree_only_handler(&resolved, &ctx, shared.clone()).await
            }
            #[cfg(not(feature = "compute"))]
            {
                // Tree-only manifest, compute feature disabled — this build has
                // no evaluator, so the resolved handler has **no runnable body**,
                // which is `501 unsupported_operation` after `check_permission`
                // and the grant check (0.8.3.13), exactly as the
                // no-`expression_path` arm inside `dispatch_tree_only_handler` is.
                //
                // It was `HandlerError::Internal`, i.e. a **500** with no code: a
                // cfg-gated evaluator reported as *the peer broke* rather than
                // *this peer does not implement that*, and the two send a caller
                // in opposite directions (retry versus do not). The gated and
                // ungated builds now answer the same pair for the same input,
                // which is what `make features` exists to keep true.
                let _ = (&shared,);
                Ok(entity_handler::HandlerResult::error(
                    STATUS_NOT_SUPPORTED,
                    make_error_response_entity(
                        "unsupported_operation",
                        &format!(
                            "the handler at {} resolved to a tree-only manifest and \
                             this build carries no expression evaluator — no \
                             runnable body (§6.5, §3.3's 501 row; 0.8.3.13)",
                            resolved.pattern
                        ),
                    ),
                ))
            }
        }
    };

    // §2.1 #3 exit hook. Fires immediately after the handler returns,
    // before response construction. `response_hash` is the result-entity
    // content hash on success; `Hash::zero()` on Err (no result entity
    // produced yet).
    let (exit_status, exit_response_hash) = match &handler_result {
        Ok(r) => (r.status, r.result.content_hash),
        Err(e) => (handler_error_slot(e).0, entity_hash::Hash::zero()),
    };
    if !shared.dispatch_hooks.is_empty() {
        fire_dispatch_hooks(
            &shared,
            &crate::DispatchEvent {
                target_uri,
                operation: ctx.operation.clone(),
                params_hash: ctx.params.content_hash,
                request_id: ctx.request_id.clone(),
                timestamp_ms: dispatch_event_timestamp_ms(),
                phase: crate::DispatchPhase::Exit {
                    status: exit_status,
                    response_hash: exit_response_hash,
                },
            },
        );
    }

    match handler_result {
        Ok(result) => {
            tracing::debug!(
                request_id = %verified.request_id,
                handler = %resolved_handler_name(&resolved),
                operation = %verified.operation,
                status = result.status,
                result_type = %result.result.entity_type,
                included_count = result.included.len(),
                "handler completed"
            );
            build_execute_response_with_included(
                &verified.request_id,
                result.status,
                result.result,
                result.included,
            )
            .unwrap_or_else(|_| Envelope::new(envelope.root.clone()))
        }
        Err(e) => {
            tracing::warn!(
                request_id = %verified.request_id,
                handler = %resolved_handler_name(&resolved),
                operation = %verified.operation,
                error = %e,
                "handler error"
            );
            // §3.3's status + code slots. One inventory — see
            // `handler_error_slot`, which the two dispatch-hook exit records
            // below also read, so the status a hook observes and the status the
            // caller receives cannot drift apart.
            let (status, code) = handler_error_slot(&e);
            build_error_response(&verified.request_id, status, code, &e.to_string())
                .unwrap_or_else(|_| Envelope::new(envelope.root.clone()))
        }
    }
}

/// Stable display name for a resolved handler — used in tracing / log fields.
/// Compiled handlers report `Handler::name()`; tree-only manifests fall back
/// to the matched pattern (e.g., `system/validate/entity-native/multi`).
fn resolved_handler_name(resolved: &entity_handler::ResolvedHandler) -> &str {
    resolved
        .handler
        .as_ref()
        .map(|h| h.name())
        .unwrap_or(resolved.pattern.as_str())
}

/// Wall-clock timestamp in Unix milliseconds for `DispatchEvent.timestamp_ms`.
/// Mirrors `extensions/continuation::capture_failure_timestamp_ms`; uses
/// `web_time` so the timestamp is consistent native/wasm32.
fn dispatch_event_timestamp_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Fire all registered dispatch hooks in order. Each closure receives the
/// event by reference; per security audit §2 the hook MUST snapshot any
/// fields it retains. Rust's borrow checker enforces non-retention of the
/// `&DispatchEvent` itself.
///
/// Hot-path bypass: callers wrap construction of the `DispatchEvent` so
/// when `dispatch_hooks` is empty the only work is this one branch +
/// the unconditional event-struct construction (which the optimizer is
/// likely to elide if no hook reads it). For a fully zero-cost bypass,
/// inline the `is_empty()` check at the call site before building the
/// event — see the dispatch sites in `dispatch_request` and
/// `make_execute_fn` for the pattern.
fn fire_dispatch_hooks(shared: &Arc<PeerShared>, event: &crate::DispatchEvent) {
    if shared.dispatch_hooks.is_empty() {
        return;
    }
    for (_name, hook) in &shared.dispatch_hooks {
        hook(event);
    }
}

/// Fire all registered wire hooks. Skips the hot-path overhead (frame
/// clone, timestamp call) entirely when no hooks are registered — the
/// common case in production.
///
/// `request_id` is supplied by the caller — passed empty when the
/// envelope hasn't been (successfully) decoded yet (handshake frames,
/// frames that fail `decode_envelope`). Per GUIDE-INSPECTABILITY v1.2
/// §2.1 #5 "every inbound / outbound frame" — malformed-frame
/// observation is the wire recorder's reason for existing (F-CIMP-7
/// class: bytes-on-the-wire diverged from expected shape).
fn fire_wire_hooks(
    shared: &Arc<PeerShared>,
    direction: crate::WireDirection,
    request_id: &str,
    frame: &[u8],
    peer_address: &str,
) {
    if shared.wire_hooks.is_empty() {
        return;
    }
    let event = crate::WireEvent {
        direction,
        request_id: request_id.to_string(),
        frame_bytes: frame.to_vec(),
        peer_address: peer_address.to_string(),
        timestamp_ms: dispatch_event_timestamp_ms(),
    };
    for (_name, hook) in &shared.wire_hooks {
        hook(&event);
    }
}

/// Process an async delivery: execute handler, wrap result, deliver to inbox.
/// Per INBOX spec §4.1 and §4.5.
/// If deliver_to targets a remote peer, uses outbound connection to deliver.
/// `delivery_auth` is the caller's `deliver_token` and the entities its chain
/// needs (signature + granter identity) — the authority for the delivery leg.
///
/// ⛔ **`execute_fn` and `delivery_execute_fn` are two authorities and must stay
/// two parameters.** `execute_fn` runs the originating handler, with that
/// handler's own grant as its ceiling; `delivery_execute_fn` routes the *result*
/// to the inbox, with the caller's `deliver_token` as its ceiling (INBOX §4.1;
/// arch 2026-10-13 §2). One `execute_fn` for both is what made go's
/// `convergence.async_delivered_A` red once `system/tree`'s grant went empty.
///
/// `delivery_auth` is `None` only for a D1 handler-initiated `deliver_to`, which
/// carries no token; there the two parameters are the same fn and the deputy's
/// own grant is the ceiling for both halves.
#[allow(clippy::too_many_arguments)]
async fn process_async_delivery(
    ctx: HandlerContext,
    deliver_to: &DeliverySpec,
    execute_fn: &ExecuteFn,
    delivery_execute_fn: &ExecuteFn,
    original_request_id: &str,
    handler_name: &str,
    shared: std::sync::Arc<PeerShared>,
    delivery_auth: Option<(
        entity_entity::Entity,
        HashMap<entity_hash::Hash, entity_entity::Entity>,
    )>,
) {
    // Execute the handler via execute_fn (internal dispatch).
    // We re-dispatch to the same handler+operation with the same params.
    // This skips wire auth, which is appropriate since we already verified
    // the original request before spawning this task.
    let handler_path = ctx.pattern.clone();
    let operation = ctx.operation.clone();
    let params = ctx.params.clone();
    let opts = ExecuteOptions {
        resource: ctx.resource_target.clone(),
        request_id: Some(ctx.request_id.clone()),
        ..Default::default()
    };
    let result = execute_fn(handler_path, operation, params, opts).await;

    let (status, result_entity) = match result {
        Ok(r) => {
            tracing::debug!(
                request_id = %original_request_id,
                handler = %handler_name,
                status = r.status,
                "async delivery: handler completed"
            );
            (r.status, r.result)
        }
        Err(e) => {
            tracing::warn!(
                request_id = %original_request_id,
                handler = %handler_name,
                error = %e,
                "async delivery: handler error, dropping delivery"
            );
            return;
        }
    };

    deliver_result(
        status,
        result_entity,
        deliver_to,
        delivery_execute_fn,
        original_request_id,
        shared,
        delivery_auth,
    )
    .await;
}

/// ⭐ **The delivery leg, given the result** — wrap `(status, result)` as a
/// `system/inbox/delivery` (INBOX §2.1) and deliver it to `deliver_to` under
/// `delivery_execute_fn` / `delivery_auth` (the caller's `deliver_token`),
/// locally or over the wire.
///
/// ⛔ **One function for a handler's result and for a carried request's
/// refusal** (`EXTENSION-INBOX` §3.2a step 5, v5.13: *"a refusal is a
/// response"*, delivered *"as a `system/inbox/delivery` whose `status` is the
/// refusal's and whose `result` is its `system/protocol/error"`*). Two
/// constructions of one delivery would drift the first time either changed.
#[allow(clippy::too_many_arguments)]
async fn deliver_result(
    status: u32,
    result_entity: entity_entity::Entity,
    deliver_to: &DeliverySpec,
    delivery_execute_fn: &ExecuteFn,
    original_request_id: &str,
    shared: std::sync::Arc<PeerShared>,
    delivery_auth: Option<(
        entity_entity::Entity,
        HashMap<entity_hash::Hash, entity_entity::Entity>,
    )>,
) {
    // Build InboxDeliveryData entity (INBOX spec §2.1)
    // The result field carries the handler's result as a full inline entity
    // {content_hash, data, type} — preserving entity identity through the
    // delivery chain. Embedded directly as a CBOR map (not wrapped in a byte
    // string) to match Go's cbor.RawMessage semantics.
    // NOTE: Spec says "primitive/any" for result — spec gap on whether this
    // should be the inline entity or just data. Using inline entity because
    // downstream continuations need type+hash for entity operations (tree.put).
    let result_data_val: entity_ecf::Value =
        ciborium::from_reader(result_entity.data.as_slice()).unwrap_or(entity_ecf::Value::Null);
    let result_inline = entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("content_hash"),
            entity_ecf::Value::Bytes(result_entity.content_hash.to_bytes().to_vec()),
        ),
        (entity_ecf::text("data"), result_data_val),
        (
            entity_ecf::text("type"),
            entity_ecf::text(&result_entity.entity_type),
        ),
    ]);
    let delivery_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("original_request_id"),
            entity_ecf::text(original_request_id),
        ),
        (entity_ecf::text("result"), result_inline),
        (
            entity_ecf::text("status"),
            entity_ecf::integer(status as i64),
        ),
    ]));
    let delivery_entity =
        match entity_entity::Entity::new(entity_types::TYPE_INBOX_DELIVERY, delivery_data) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(
                    request_id = %original_request_id,
                    error = %e,
                    "async delivery: failed to build delivery entity"
                );
                return;
            }
        };

    // Check if deliver_to targets a remote peer
    let local_pid = shared.keypair.peer_id();
    let is_remote = crate::remote::is_remote_uri(&deliver_to.uri, local_pid.as_str());

    if is_remote {
        // Remote delivery: resolve address, connect, send authenticated EXECUTE
        tracing::debug!(
            request_id = %original_request_id,
            deliver_uri = %deliver_to.uri,
            "async delivery: remote delivery"
        );

        let remote_peer_id = match crate::remote::extract_peer_id_from_uri(&deliver_to.uri) {
            Some(pid) => pid,
            None => {
                tracing::warn!(
                    request_id = %original_request_id,
                    deliver_uri = %deliver_to.uri,
                    "async delivery: cannot extract peer_id from remote URI"
                );
                return;
            }
        };

        // List what transport profiles we have for debugging. Per
        // §6.5 Amendment 2 + V7 §1.4 v7.64, profiles live at
        // `/{local}/system/peer/transport/{peer_id_hex}/{profile-id}` —
        // narrow the prefix to the remote peer's slot. Identity-form PIDs
        // derive the hex locally; SHA-256-form (Ed448 canonical) recovers
        // it from the cached session entity (v7.67 Phase 2). This block is
        // diagnostics-only — `get_or_connect` below re-resolves through the
        // same path — so a miss here just skips the debug log, never aborts.
        let remote_hex = match crate::remote::load_peer_id_hex(
            &remote_peer_id,
            shared.content_store.as_ref(),
            shared.location_index.as_ref(),
            local_pid.as_str(),
        )
        .await
        {
            Ok(Some(h)) => h,
            // Diagnostics only (above): `get_or_connect` re-resolves and
            // answers a failed read itself.
            Err(e) => {
                tracing::warn!(
                    request_id = %original_request_id,
                    remote_peer = %remote_peer_id,
                    error = %e,
                    "async delivery: the remote's {{peer_id_hex}} could not be read"
                );
                String::new()
            }
            Ok(None) => {
                tracing::debug!(
                    request_id = %original_request_id,
                    remote_peer = %remote_peer_id,
                    "async delivery: no cached {{peer_id_hex}} for remote yet; get_or_connect will surface the resolution error"
                );
                String::new()
            }
        };
        let transport_prefix = format!(
            "/{}/system/peer/transport/{}/",
            local_pid.as_str(),
            remote_hex
        );
        // A diagnostic only: what `get_or_connect` resolves from is its own read.
        match entity_store::scan_all(shared.location_index.as_ref(), &transport_prefix).await {
            Ok(transport_entries) => tracing::debug!(
                request_id = %original_request_id,
                remote_peer = %remote_peer_id,
                transport_entries = transport_entries.len(),
                transport_paths = ?transport_entries.iter().map(|e| &e.path).collect::<Vec<_>>(),
                "async delivery: resolving transport address"
            ),
            Err(e) => tracing::debug!(
                request_id = %original_request_id,
                remote_peer = %remote_peer_id,
                error = %e,
                "async delivery: the transport entries could not be listed"
            ),
        }

        let conn: std::sync::Arc<dyn crate::remote::RemoteEndpoint> =
            match crate::remote::get_or_connect(
                &shared.remote,
                &remote_peer_id,
                &shared.keypair,
                shared.content_store.as_ref(),
                shared.pipeline.as_ref(),
                local_pid.as_str(),
                shared.connector.as_ref(),
                shared.config.home_hash_format,
                Some(shared.clone()),
            )
            .await
            {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(
                        request_id = %original_request_id,
                        remote_peer = %remote_peer_id,
                        error = %e,
                        "async delivery: remote connection failed"
                    );
                    return;
                }
            };

        // Class G / F-WB28: connection is multiplexed; concurrent dispatches
        // proceed without serializing on per-connection state. No outer lock.

        // Send the delivery as an authenticated EXECUTE to the remote inbox
        let resource = entity_capability::ResourceTarget {
            targets: vec![deliver_to.uri.clone()],
            exclude: vec![],
        };

        // Taxonomy row 2: the delivery authors under the caller's `deliver_token`
        // (granter = the caller, grantee = us, scoped to `system/inbox receive`
        // at exactly this `deliver_to` URI), carrying that token's own chain —
        // never under the connection grant, which does not cover `system/inbox`
        // and may not exist at all on a §6.11(b) return path.
        let no_chain = std::collections::HashMap::new();
        let (dispatch_cap, chain_bundle) = match delivery_auth {
            Some((ref token, ref bundle)) => (Some(token), bundle),
            None => (None, &no_chain),
        };
        match crate::remote::send_execute(
            conn.as_ref(),
            &shared.keypair,
            &deliver_to.uri,
            &deliver_to.operation,
            &delivery_entity,
            Some(&resource),
            None, // delivery dispatch — no nested deliver_to
            dispatch_cap,
            chain_bundle,
            None, // async delivery of a finished result — no chain bounds
        )
        .await
        {
            Ok(resp) => {
                tracing::debug!(
                    request_id = %original_request_id,
                    remote_peer = %remote_peer_id,
                    status = resp.status,
                    "async delivery: remote delivery completed"
                );
            }
            Err(e @ PeerError::NoOriginatingAuthority(_)) => {
                // Refused before sending — the connection is live; keep it.
                tracing::warn!(
                    request_id = %original_request_id,
                    remote_peer = %remote_peer_id,
                    error = %e,
                    "async delivery: refused locally, nothing sent"
                );
            }
            Err(e) => {
                tracing::warn!(
                    request_id = %original_request_id,
                    remote_peer = %remote_peer_id,
                    error = %e,
                    "async delivery: remote delivery failed, removing pooled connection"
                );
                // §8.2 direct-send seam: same §A1 demotion as the §10-step-1
                // dispatch site (guarded eviction + suspect write).
                // A spawned delivery is a root: its suspect write is a scope.
                let ((), _kept) = entity_store::scope::run(async {
                    crate::liveness::demote_peer_on_transport_error(
                        &shared,
                        &remote_peer_id,
                        &conn,
                        &e.to_string(),
                    )
                    .await
                })
                .await;
            }
        }
    } else if let Some((token, bundle)) = delivery_auth {
        // ⛔ **Local delivery presents the caller's `deliver_token` to this
        // peer's dispatch chain** (DRAFT 2 §2.4, INBOX §4.3 as replaced): a
        // token this peer did not root, that has expired or been revoked, or
        // that does not cover the inbox the uri resolves to is refused here, as
        // it would be at a remote inbox's peer.
        tracing::debug!(
            request_id = %original_request_id,
            deliver_uri = %deliver_to.uri,
            deliver_operation = %deliver_to.operation,
            "async delivery: local delivery, presenting the deliver token"
        );
        let resource = entity_capability::ResourceTarget {
            targets: vec![deliver_to.uri.clone()],
            exclude: vec![],
        };
        match crate::local_arrival::dispatch_local_presenting(
            &shared,
            &format!("dlv-{}", original_request_id),
            &deliver_to.uri,
            &deliver_to.operation,
            &delivery_entity,
            Some(&resource),
            &token,
            &bundle,
        )
        .await
        {
            Ok(r) if r.status < 400 => tracing::debug!(
                request_id = %original_request_id,
                status = r.status,
                "async delivery: inbox delivery completed"
            ),
            Ok(r) => tracing::warn!(
                request_id = %original_request_id,
                status = r.status,
                "async delivery: the local inbox refused the delivery on arrival"
            ),
            Err(e) => tracing::warn!(
                request_id = %original_request_id,
                error = %e,
                "async delivery: inbox delivery failed"
            ),
        }
    } else {
        // ⚠ **No deliver token: a handler-initiated `deliver_to`** (D1), the
        // peer's own act. A wire EXECUTE naming `deliver_to` carries its token
        // (`missing_deliver_token` otherwise), so no caller reaches this arm.
        // It dispatches under `delivery_execute_fn` as before.
        let opts = ExecuteOptions {
            resource: Some(entity_capability::ResourceTarget {
                targets: vec![deliver_to.uri.clone()],
                exclude: vec![],
            }),
            request_id: Some(format!("dlv-{}", original_request_id)),
            ..Default::default()
        };

        tracing::debug!(
            request_id = %original_request_id,
            deliver_uri = %deliver_to.uri,
            deliver_operation = %deliver_to.operation,
            "async delivery: local delivery to inbox"
        );

        match delivery_execute_fn(
            "system/inbox".to_string(),
            deliver_to.operation.clone(),
            delivery_entity,
            opts,
        )
        .await
        {
            Ok(r) => {
                tracing::debug!(
                    request_id = %original_request_id,
                    status = r.status,
                    "async delivery: inbox delivery completed"
                );
            }
            Err(e) => {
                tracing::warn!(
                    request_id = %original_request_id,
                    error = %e,
                    "async delivery: inbox delivery failed"
                );
            }
        }
    }
}

/// ⛔ **The delivery leg's AUTHORITY: the caller's own `deliver_token`, and
/// nothing else** — granter = the caller (it owns the inbox), grantee = us
/// (INBOX §4.1; arch ruling 2026-10-13 §2 row 1). Returns the token with the
/// entities its chain needs (its signature and the granter identity), so the
/// delivery dispatch can author under it, and the `execute_fn` whose ceiling it
/// is — `None` when the token does not decode, which the caller answers by
/// denying, never by widening.
///
/// ⛔ **The delivery dispatch's §5.2 ceiling is the `deliver_token`, NOT the
/// serving handler's grant.** `deliver_to` rides on an ordinary EXECUTE, so
/// *any* handler can be the deliverer — and since revision 14 deleted the
/// default self-grant, `system/tree` (which declares nothing) holds no grant at
/// all. Routing the delivery through the serving handler's `execute_fn`
/// therefore hit `DispatchCeiling::Handler(None)` and refused
/// `capability_denied` after the 202 had already been answered: go's
/// `convergence.async_delivered_A`. The token is the tighter and correct
/// ceiling — it covers `system/inbox receive` at exactly this `deliver_to` URI
/// and nothing else — so this is not a widening.
///
/// ⚠ **Two callers, one leg**: a request's handler result (the `deliver_to`
/// branch of the dispatch) and a carried request's refusal
/// ([`deliver_carried_refusal`]). The second has no verified capability to
/// attribute, so `attribution` is `None` there.
#[allow(clippy::type_complexity)]
fn delivery_leg(
    envelope: &Envelope,
    shared: &Arc<PeerShared>,
    deliver_token_hash: &entity_hash::Hash,
    author: Option<entity_hash::Hash>,
    attribution: Option<entity_capability::CapabilityToken>,
    delivery_included: HashMap<entity_hash::Hash, entity_entity::Entity>,
) -> (
    Option<(
        entity_entity::Entity,
        HashMap<entity_hash::Hash, entity_entity::Entity>,
    )>,
    Option<ExecuteFn>,
) {
    let delivery_auth: Option<(entity_entity::Entity, HashMap<entity_hash::Hash, _>)> = envelope
        .included
        .get(deliver_token_hash)
        .cloned()
        .map(|token| {
            let mut bundle: HashMap<entity_hash::Hash, entity_entity::Entity> = HashMap::new();
            if let Ok(fields) = entity_capability::CapabilityToken::from_entity(&token) {
                if let entity_capability::Granter::Single(granter) = fields.granter {
                    if let Some(id) = envelope.included.get(&granter) {
                        bundle.insert(id.content_hash, id.clone());
                    }
                    // ⛔ **EVERY signature over the token by its granter
                    // travels, not the first one found `[MUST]`** (F159,
                    // `0.8.3.29`). A carriage site rather than a verifying one,
                    // and the same defect: this took the first signature by
                    // **target alone**, so a decoy sorting below the genuine
                    // one was what the bundle carried, and the delivery
                    // dispatch then refused a `deliver_to` the caller had
                    // authorized properly. Scoped to the granter as well, so a
                    // decoy by another signer does not ride along at all.
                    for sig in entity_entity::signatures_by_signer(
                        envelope.included.values(),
                        deliver_token_hash,
                        &granter,
                    ) {
                        bundle.insert(sig.content_hash, sig.clone());
                    }
                }
            }
            (token, bundle)
        });
    let delivery_execute_fn = delivery_auth.as_ref().and_then(|(token, bundle)| {
        let parsed = entity_capability::CapabilityToken::from_entity(token).ok()?;
        let mut chain = delivery_included;
        chain.extend(bundle.iter().map(|(h, e)| (*h, e.clone())));
        Some(make_execute_fn(
            shared.clone(),
            author,
            chain,
            // A finished result's delivery is its own dispatch: §5.9's TTL is
            // not decremented across it.
            None,
            attribution,
            DispatchCeiling::Handler(Some(Box::new(parsed))),
        ))
    });
    (delivery_auth, delivery_execute_fn)
}

/// ⛔ **A refusal of a carried request is a RESPONSE `[MUST]`** (`EXTENSION-
/// INBOX` §3.2a step 5, v5.13): a step of `verify_request` that refuses the
/// EXECUTE is delivered **once**, by its `deliver_to`, as a
/// `system/inbox/delivery` whose `status` is the refusal's and whose `result`
/// is its `system/protocol/error` — the author receives a carried request's
/// response *"by `deliver_to`"* (core §4.2a), never on the depositor's session.
///
/// *Once* is the admission record's: inbox step 3 refuses the same carried
/// entity again before it reaches here.
///
/// ⚠ **Under the EXECUTE's own `deliver_token`, never the depositor's
/// authority.** One that is absent, not in `included` or undecodable cannot
/// authorize the delivery, and the refusal is then reported and **not sent
/// another way** — that is the request's `400 missing_deliver_token`, which
/// cannot be delivered for the reason it names.
///
/// Spawned: a remote `deliver_to` dials, and the depositor's `receive` is not
/// held on it. A spawned task is its own write root, like
/// [`process_async_delivery`].
pub(crate) fn deliver_carried_refusal(
    envelope: &Envelope,
    status: u32,
    error: entity_entity::Entity,
    shared: Arc<PeerShared>,
) {
    let request_id = extract_request_id(envelope).unwrap_or_default();
    let Some(deliver_to) = extract_deliver_to(&envelope.root) else {
        // Inbox step 1 refuses a carried EXECUTE with no `deliver_to`.
        tracing::warn!(request_id = %request_id, status, "carried refusal: no deliver_to, nothing delivered");
        return;
    };
    let token_hash = match extract_deliver_token(&envelope.root) {
        Some(h) if h != entity_hash::Hash::zero() && envelope.included.contains_key(&h) => h,
        _ => {
            tracing::warn!(
                request_id = %request_id,
                status,
                deliver_uri = %deliver_to.uri,
                "carried refusal NOT delivered: the EXECUTE carries no deliver_token to \
                 deliver it under (EXTENSION-INBOX §3.2a step 5)"
            );
            return;
        }
    };
    let author = entity_protocol::decode_execute_fields(&envelope.root.data)
        .ok()
        .and_then(|f| f.author);
    let included: HashMap<entity_hash::Hash, entity_entity::Entity> = envelope
        .included
        .iter()
        .map(|(h, e)| (*h, e.clone()))
        .collect();
    let (delivery_auth, delivery_execute_fn) =
        delivery_leg(envelope, &shared, &token_hash, author, None, included);
    let Some(delivery_execute_fn) = delivery_execute_fn else {
        tracing::warn!(
            request_id = %request_id,
            status,
            "carried refusal NOT delivered: its deliver_token does not decode"
        );
        return;
    };
    crate::runtime::spawn(async move {
        deliver_result(
            status,
            error,
            &deliver_to,
            &delivery_execute_fn,
            &request_id,
            shared,
            delivery_auth,
        )
        .await;
    });
}

/// Build a 202 Accepted response for async delivery acknowledgement (INBOX spec §4.5).
pub fn build_202_response(request_id: &str) -> Result<Envelope, entity_protocol::ProtocolError> {
    // `Entity::new`, as `entity_protocol`'s `null_result_entity` is, so the
    // two stay one value off the SHA-256 home format too (V7 §1.2). This was
    // a hand-built entity hashed at the floor, equal to it only by default.
    let null_entity = entity_entity::Entity::new("primitive/null", vec![0xf6]) // CBOR null
        .map_err(|e| entity_protocol::ProtocolError::Invalid(e.to_string()))?;
    build_execute_response_with_included(request_id, 202, null_entity, HashMap::new())
}

/// Build an ExecuteFn closure for handler-to-handler dispatch.
///
/// The closure captures PeerShared and resolves + dispatches to handlers.
/// Internal dispatch inherits the parent's author/capability context.
/// Dispatch a tree-only handler — `resolved.handler` is `None`, but the tree
/// has a `system/handler` manifest at `resolved.pattern`. Per V7 §6.6 the
/// manifest's `expression_path` field is the entity-native dispatch target.
///
/// §7.1 fail-closed: handler grant MUST be **present** before invoking the
/// evaluator — otherwise the expression would run with no capability ceiling.
/// Presence is the check; **emptiness is not** — §6.8 blesses the empty grant
/// (a pure-functional handler needs no impure authority, and an empty scope
/// covers nothing, so every impure op fails its own per-op check). §6.1's
/// "and non-empty" is the defect, ruled so in
/// `PROPOSAL-CAPABILITY-EMPTY-GRANTS-AND-POLICY-WITHDRAWAL` §1 — see the
/// guard's own comment below, which this once contradicted.
///
/// If the manifest has no `expression_path`, dispatch fails 404 — the manifest
/// is malformed (per V7 §3.7 `expression_path` is the only entry point an
/// installed-but-uncompiled handler has).
#[cfg(feature = "compute")]
async fn dispatch_tree_only_handler(
    resolved: &entity_handler::ResolvedHandler,
    ctx: &HandlerContext,
    shared: Arc<PeerShared>,
) -> Result<entity_handler::HandlerResult, HandlerError> {
    let manifest = match resolved.manifest.as_ref() {
        Some(m) => m,
        None => {
            // Defensive: resolve_handler only returns handler=None when manifest
            // was found in the tree, so this branch shouldn't be reachable.
            return Ok(entity_handler::HandlerResult::error(
                STATUS_NOT_FOUND,
                make_error_response_entity(
                    "handler_not_found",
                    &format!("No handler manifest at {}", resolved.pattern),
                ),
            ));
        }
    };

    let expression_path = match entity_compute::extract_expression_path(manifest) {
        Some(p) => p,
        None => {
            // ⛔ **A resolved handler with no runnable body is `501
            // unsupported_operation`, NOT `404` `[MUST]` (0.8.3.13; §6.5's order
            // note).** The handler RESOLVED — the manifest is at this pattern and
            // the tree walk found it — so `404 handler_not_found` states
            // something false about the tree, and it states it *about a path the
            // caller is authorized for*. The honest fact is that this peer
            // implements no body for the resolved handler, which is §3.3's 501
            // row.
            //
            // **And the 404 was a pre-permission existence oracle, which is the
            // reason the revision moved it rather than merely relabelling it.**
            // §6.5: *"An implementation MUST NOT answer `501` to a request whose
            // operation `check_permission` would refuse"*, and this site is
            // already past both `check_permission` and the handler-grant
            // validation above — *"a resolved handler with no runnable body
            // answers `501` after both checks, never `404`."* `0.8.2.30` closed
            // the same leak for operation-existence; this is the body-existence
            // half of it.
            //
            // *(`404` stays correct one arm up, and for the opposite reason: no
            // manifest resolved at all is §6.6's `return null → 404`.)*
            return Ok(entity_handler::HandlerResult::error(
                STATUS_NOT_SUPPORTED,
                make_error_response_entity(
                    "unsupported_operation",
                    &format!(
                        "the handler at {} resolved but has no runnable body — no \
                         expression_path and no compiled implementation (§6.5, \
                         §3.3's 501 row; 0.8.3.13)",
                        resolved.pattern
                    ),
                ),
            ));
        }
    };

    // §7.1 (CRITICAL): handler grant MUST be present (and validated by
    // load_local_handler_grant) before invoking the evaluator. Without this,
    // the expression would run with no capability ceiling — equivalent to
    // escalation.
    //
    // §S3: empty `grants` is valid — a pure-functional handler (no impure
    // authority) is a registered handler. The expression runs; per-op
    // capability checks (lookup/tree, apply, store) fail naturally because
    // an empty scope covers nothing. Distinct from a missing/invalid grant,
    // which is fail-closed here.
    let grant = match ctx.handler_grant.as_ref() {
        Some(g) => g,
        None => {
            // **`permission_denied`, not `capability_denied` `[MUST]` (§6.8
            // dispatch-time grant validation; 0.8.3.6 → 0.8.3.13; §6.6 item 2
            // as corrected by 0.8.3.17).** The two 403 codes were one code
            // until 0.8.3.13 split them by WHOSE authority failed: this is the
            // HANDLER's own grant absent or failing §6.8 validation, which is a
            // fact about the operator's installation and nothing about the
            // caller. `capability_denied` is the caller's code, and emitting it
            // here told a correctly-authorized caller that its capability was
            // the problem.
            //
            // §6.6 item 2 names both in one sentence now: *"A handler whose own
            // grant is missing or fails §6.8 validation is refused `403
            // permission_denied` (§6.8), and a request whose caller's capability
            // does not cover it is refused `403 capability_denied`."*
            return Ok(entity_handler::HandlerResult::error(
                STATUS_FORBIDDEN,
                make_error_response_entity(
                    "permission_denied",
                    &format!(
                        "the handler at {} has no valid grant at \
                         system/capability/grants/{{pattern}} (§6.8; 0.8.3.13)",
                        resolved.pattern
                    ),
                ),
            ));
        }
    };

    // PROPOSAL §4 (E3): bare-primitive results from the evaluator are wrapped
    // at the dispatch boundary using the operation's declared output_type.
    // Look up the type from the handler's interface entity now so the unwrap
    // path can apply it. Defaults to `primitive/any` when absent.
    // ⛔ An interface this peer could not READ is `500 storage_error`, never
    // `primitive/any`: the output type decides how the result is wrapped.
    let output_type = match lookup_operation_output_type(
        manifest,
        &ctx.operation,
        shared.content_store.as_ref(),
        shared.location_index.as_ref(),
        shared.keypair.peer_id().as_str(),
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            return Ok(entity_handler::store_refusal_result(
                &e,
                "entity-native dispatch: the handler's interface",
            ))
        }
    };

    tracing::debug!(
        pattern = %resolved.pattern,
        expression_path = %expression_path,
        output_type = ?output_type,
        "entity-native dispatch"
    );

    // ⛔ The awaited form (K-59): this caller is async, and the synchronous
    // dispatch read an unreadable expression body as absent.
    entity_compute::dispatch_entity_native_async(
        &expression_path,
        grant,
        shared.content_store.clone(),
        shared.pipeline.clone(),
        shared.keypair.peer_id().as_str(),
        ctx,
        output_type.as_deref(),
    )
    .await
}

/// Look up `operations[op].output_type` on the handler's interface entity.
/// Returns `Ok(None)` when the manifest has no interface ref, the interface
/// entity is missing, or the operation/output_type field isn't declared, and
/// `Err` when the interface is held and could not be read.
#[cfg(feature = "compute")]
async fn lookup_operation_output_type(
    manifest: &entity_entity::Entity,
    operation: &str,
    content_store: &dyn entity_store::ContentStore,
    location_index: &dyn entity_store::LocationIndex,
    local_peer_id: &str,
) -> Result<Option<String>, entity_store::StoreError> {
    use entity_ecf::ValueExt;
    let Some(qualified) = (|| {
        let data: ciborium::Value = ciborium::from_reader(manifest.data.as_slice()).ok()?;
        let interface_path = data.get("interface").and_then(|v| v.as_text())?;
        Some(if interface_path.starts_with('/') {
            interface_path.to_string()
        } else {
            format!("/{}/{}", local_peer_id, interface_path)
        })
    })() else {
        return Ok(None);
    };
    let Some(iface_hash) = location_index.lookup(&qualified).await? else {
        return Ok(None);
    };
    let Some(iface) = content_store.load(&iface_hash).await? else {
        return Ok(None);
    };
    Ok((|| {
        let iface_data: ciborium::Value = ciborium::from_reader(iface.data.as_slice()).ok()?;
        let operations = iface_data.get("operations")?;
        let op_spec = operations.get(operation)?;
        op_spec
            .get("output_type")
            .and_then(|v| v.as_text())
            .map(String::from)
    })())
}

/// Build a minimal error entity for entity-native dispatch fail-closed paths.
///
/// Deliberately NOT `#[cfg(feature = "compute")]`: §5.2's resource-dimension
/// denial on the in-process path (D1) builds its 403 body with this, and that
/// check is a security invariant of the dispatch core, not of the compute
/// extension. Gating it would have made the guard compile away for any build
/// without `compute` — the feature-gate hazard where a cfg'd symbol reads as an
/// absent surface.
/// The §3.3 status + `code` slot a `HandlerError` variant lands in — **one
/// inventory, read by every site that answers a handler error**.
///
///   `InvalidParams` → 400 `invalid_params`  (the caller sent malformed data;
///                                            a DEFINED specific 400 code)
///   `NotSupported`  → 501 `unsupported_operation`  (§3.3's 501 row default)
///   `Internal`      → 500 `internal_error`         (§3.3's 500 row default)
///
/// **This is the peer's whole generic 500/501 surface.** Every handler in the
/// workspace that returns `HandlerError::{Internal, NotSupported}` is answered
/// from here, so a minted spelling in this function is a minted spelling on
/// every extension at once. It emitted `handler_error` and `not_supported`
/// until 0.8.2.7, both codes in no spec code set.
///
/// **Extracted because there were THREE copies of this match and only one of
/// them carried the codes** — the other two mapped the status alone for the
/// dispatch-hook exit record. That is the *"a closed set that decides behaviour
/// belongs in one constant, read by every site"* rule from `AGENTS.md`, and the
/// split is precisely why arch's cohort census missed this site: it censused
/// the `STATUS_INTERNAL_ERROR` spelling and the code here is neither `internal`
/// nor near that constant. A second copy is what silently absorbs a mutation.
///
/// §3.3's 500 row is stated in the spec (§3b) as **not oracle-drivable** — a
/// conformant peer cannot be made to fail internally on demand over the wire —
/// so no cross-impl check will ever reach this. `handler_error_slot_is_the_one
/// _inventory` in `lib.rs` is the only instrument the row will ever have.
pub(crate) fn handler_error_slot(e: &HandlerError) -> (u32, &'static str) {
    match e {
        HandlerError::InvalidParams(_) => (STATUS_BAD_REQUEST, "invalid_params"),
        HandlerError::NotSupported(_) => (STATUS_NOT_SUPPORTED, "unsupported_operation"),
        HandlerError::Internal(_) => (STATUS_INTERNAL_ERROR, "internal_error"),
    }
}

/// ⛔ **One error shape: `entity_handler::error_entity`'s `system/protocol/error`.**
/// This used to be a private copy that wrote `compute/error`, which
/// `decode_error_entity` does not read — so every sub-dispatch refusal built
/// here reached its caller with the code EMPTY (`status=403 ` in
/// `revision:pull`'s `502`; `entity-browser-rust`, `K-27` §6.1).
fn make_error_response_entity(code: &str, message: &str) -> entity_entity::Entity {
    entity_handler::error_entity(code, message)
}

/// Path under which `create_handler_grant` binds a handler grant in the tree
/// (`system/capability/grants/{pattern}`). The grant's signature lives
/// separately at the §3.5 invariant-pointer path `system/signature/{grant_hash}`
/// (v7.74 §3.4 CONVERGENT ruling; see [`entity_hash::invariant_signature_path`])
/// — looked up from the grant's content hash at dispatch, not from the pattern.
fn handler_grant_path(local_pid: &str, bare_pattern: &str) -> String {
    format!("/{}/system/capability/grants/{}", local_pid, bare_pattern)
}

/// Load and validate a handler grant from the tree.
///
/// V7 §6.2 + §6.8 + spec-gap-handler-grant-authority §S2/§S3 enforcement:
///
/// - **§S2(a) granter equality.** Cross-peer subtree transfer (revision pull,
///   manual import) drags foreign-issued grants along; we MUST NOT honor
///   them. Direct equality check on `granter` against the local peer's
///   identity hash.
/// - **§S2(b) signature verification.** The signature entity is stored at a
///   sibling tree path by `create_handler_grant` and verified here against
///   the local peer's pubkey. Without this, an attacker with path-write
///   capability could craft a grant carrying `granter = local_identity_hash`
///   that was never actually issued by the peer.
/// - **§S2(c) temporal validity.** `not_before` and `expires_at` are
///   honored — grants in the future or past are rejected.
/// - **§S3 empty grants are valid.** A pure-functional handler may have no
///   impure authority; per-op cap checks fail naturally for impure ops.
///   This function neither asserts nor rejects on `grants.is_empty()` — that
///   policy lives one level up at the dispatch site.
///
/// On any check failure, returns `(None, None)` and logs at warn level so
/// the dispatcher fails closed: entity-native dispatch returns 403, compiled
/// handlers receive `None` in `HandlerContext.handler_grant`.
/// ⛔ **K-38's code, when the refusal is the grant's `parent` rather than the
/// grant itself** (S-15 rule 3).
///
/// ⚠ **This exists because §6.8 and K-38 disagree and arch has not ruled —
/// keystone's F99.** §6.8: *"A grant that fails any check is treated identically
/// to a missing grant: dispatch MUST return 403 `permission_denied`."* K-38:
/// after the registering token is revoked the handler's next operation is **403
/// `capability_revoked`**, and after it expires **403 `capability_expired`**.
/// Revision 14 carries no §6.8 edit.
///
/// go and all five M1 peers follow K-38 for a `parent` failure and keep §6.8's
/// code for the structural checks; so do we, and go's
/// `s15_register_token_revoked_handler_refused` is what made the difference
/// observable — it measured our `permission_denied` and wanted
/// `capability_revoked`. **The refusal was right and only the code was wrong,
/// which is the expensive half: every security property held and the only thing
/// broken was the branch a caller takes.**
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrantRefusal {
    /// ⛔ **NOTHING IS BOUND at `system/capability/grants/{pattern}`** — the one
    /// absence `0.8.3.29` makes normal for a **compiled** handler that declares
    /// no scope (§6.8, §6.1, §6.2: *"dispatch with no grant is only for a
    /// compiled handler whose `requested_scope` and `internal_scope` are each
    /// absent or empty"*).
    ///
    /// ⚠ **Separated from [`Self::Structural`] because the fold narrows the
    /// carve-out to THIS cause.** *"A grant that is present and fails a check
    /// is `403 permission_denied` for every handler."* Collapsing the two
    /// would either refuse a conformant no-scope handler or admit one whose
    /// grant is bound and broken, and the second is the fail-open direction.
    Missing,
    /// §6.8's remaining checks — undecodable, foreign granter, bad signature,
    /// or the grant's own interval. `permission_denied`, for every handler.
    Structural,
    /// S-15 rule 3: the grant's `parent` is revoked or does not resolve.
    ParentRevoked,
    /// S-15 rule 3: the grant's `parent` is outside its validity interval —
    /// or, `-41-C` F9 DRAFT 5, any persisted link above it is.
    ParentExpired,
    /// `-41-C` F9 DRAFT 5: the persisted chain's root has no issuance record
    /// here (-K §5.5 root trust). A dropped record is not revocation.
    RootUnrecorded,
}

impl GrantRefusal {
    /// ⛔ **ALL THREE ARE `permission_denied`** — revision 15 ruling 2 /
    /// keystone F99 (landed core §6.8; go `-10-13-a` §2 row 2).
    ///
    /// §6.6 item 2 splits the two 403 codes by **whose authority failed**, and
    /// every arm here is the *executing handler's own* grant — so the parent's
    /// own code is the wrong half of that split, however accurately it describes
    /// what went wrong. go's row says it in the refusal text: *"the handler
    /// outlives the token that authorized it."*
    ///
    /// ⚠ **This reverses `b3a8b45`, which split them FOR K-38, and the reversal
    /// is narrow — do not re-collapse the other site.** F99's wording as go
    /// relays it: *"the parent-link codes still apply when the **caller's**
    /// presented chain fails (§5.2 steps 4–5)."* That is a different function.
    /// The variants stay distinct because the **message** is operator-facing and
    /// may say which half refused; only the code is one value.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Missing
            | Self::Structural
            | Self::ParentRevoked
            | Self::ParentExpired
            | Self::RootUnrecorded => "permission_denied",
        }
    }
}

/// ⛔ **A standing capability a principal armed — a continuation's
/// `dispatch_capability` — verifies in THIS peer's frame before it is §6.8 row
/// 1's principal on a local dispatch** (class 3; CONTINUATION §4.2, §4.3).
/// The chain's links and their granters' identities come from `included`,
/// then the store (install persisted them, §3.2 step 5); signatures through
/// the §3.5 pointer, where install kept them. Then the chain's own validity
/// and this peer's revocation markers, at every link. A failure answers the
/// code the wire boundary's `verify_request` gives for the same capability
/// (`capability_expired`, `capability_not_yet_valid`, `capability_revoked`,
/// else `capability_denied`) — the code selects the arming principal's remedy.
///
/// ⛔ The walks are synchronous (`collect_authority_chain`,
/// `verify_capability_chain`, `is_revoked`), so they run under
/// `entity_store::read_ahead` (step 5): **`Err` when a link, an identity, a
/// pointer, a record or a marker could not be READ** — the caller's `500
/// storage_error`, never `capability_denied` / `capability_revoked`.
pub(crate) async fn standing_principal_verifies(
    shared: &PeerShared,
    cap: &entity_entity::Entity,
    included: &HashMap<entity_hash::Hash, entity_entity::Entity>,
) -> Result<Result<(), &'static str>, entity_store::StoreError> {
    // ⛔ ONE statement of the rule, in `core/protocol`, so the subscription
    // engine's load re-decision (A-67 §14.1) asks the same predicate.
    let pid = shared.keypair.peer_id().as_str().to_string();
    entity_protocol::stored_capability_verifies(
        &pid,
        shared.identity_hash,
        shared.content_store.as_ref(),
        shared.location_index.as_ref(),
        cap,
        included,
    )
    .await
}

/// A handler's §6.3 serve bound **as the dispatcher computes it** — the
/// manifest's `max_scope`, else the compiled handler's, else its own validated
/// grant (`ServeBound::from_manifest_or_declared`) — for a site that must apply
/// ANOTHER handler's bound than the one running.
///
/// ⛔ **The one such site is a remote `keep`'s reach check** (`POST-0.8.3.31-A`
/// DRAFT 2 §2.4): it is exactly the check a `system/tree:get` of P would pass,
/// so the bound is `system/tree`'s, never the signature handler's own (which
/// is empty). `None` — no handler resolves, or its grant is missing or fails
/// validation — is a bound that **cannot be read**, and the caller refuses on
/// it; it is never "no ceiling".
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_serve_bound(
    bare_pattern: &str,
    registry: &entity_handler::HandlerRegistry,
    content_store: &dyn entity_store::ContentStore,
    location_index: &dyn entity_store::LocationIndex,
    local_pid: &str,
    local_identity_hash: entity_hash::Hash,
    local_key_type: entity_crypto::KeyType,
    local_pubkey: &[u8],
) -> Result<Option<entity_capability::ServeBound>, entity_store::StoreError> {
    // ⛔ K-59: through the reads that fail. An unreadable manifest read as
    // absent resolved the compiled handler alone, and the bound became its
    // compiled `max_scope` rather than the operator's manifest.
    let Some(resolved) = entity_handler::load_resolved_handler(
        &format!("/{local_pid}/{bare_pattern}"),
        content_store,
        location_index,
        registry,
    )
    .await?
    else {
        return Ok(None);
    };
    let (grant, _, _) = load_local_handler_grant(
        bare_pattern,
        location_index,
        content_store,
        local_pid,
        local_identity_hash,
        local_key_type,
        local_pubkey,
    )
    .await?;
    Ok(grant.map(|grant| {
        entity_capability::ServeBound::from_manifest_or_declared(
            resolved.manifest.as_ref(),
            resolved.handler.as_ref().and_then(|h| h.max_scope()),
            &grant,
        )
    }))
}

/// What [`judge_local_handler_grant`] decides on, read before it runs: the
/// grant, the entity at its §3.5 pointer, and its `minted_under` link.
#[derive(Default)]
struct GrantReads {
    /// `None` is *nothing bound at the grant path* — `GrantRefusal::Missing`.
    cap_hash: Option<entity_hash::Hash>,
    cap_entity: Option<entity_entity::Entity>,
    sig_hash: Option<entity_hash::Hash>,
    sig_entity: Option<entity_entity::Entity>,
    /// ⛔ **`-41-C` F9: the persisted chain from the grant's `minted_under`
    /// up**, judged by `entity_protocol::persisted_chain_async` — the one
    /// statement of what that check re-reads. `Some` exactly when the grant
    /// names one.
    minted_under_chain: Option<entity_protocol::PersistedChain>,
}

/// The `minted_under` a grant entity names, if it decodes.
fn grant_minted_under(cap_entity: Option<&entity_entity::Entity>) -> Option<entity_hash::Hash> {
    cap_entity
        .and_then(|e| entity_capability::CapabilityToken::from_entity(e).ok())
        .and_then(|t| t.minted_under)
}

/// The handler grant at `system/capability/grants/{pattern}`, judged by §6.8's
/// ladder ([`judge_local_handler_grant`]). ⛔ **`Err` when any of its reads
/// failed** — the grant, its pointer, its `minted_under` link — which the
/// dispatcher answers `500 storage_error` at the grant step: read as absent, a
/// bound grant was `403 permission_denied` and its `minted_under` was
/// `capability_revoked`.
async fn load_local_handler_grant(
    bare_pattern: &str,
    location_index: &dyn entity_store::LocationIndex,
    content_store: &dyn entity_store::ContentStore,
    local_pid: &str,
    local_identity_hash: entity_hash::Hash,
    local_key_type: entity_crypto::KeyType,
    local_pubkey: &[u8],
) -> Result<
    (
        Option<entity_capability::CapabilityToken>,
        Option<entity_hash::Hash>,
        GrantRefusal,
    ),
    entity_store::StoreError,
> {
    let grant_path = handler_grant_path(local_pid, bare_pattern);
    let mut reads = GrantReads::default();
    if let Some(cap_hash) = location_index.lookup(&grant_path).await? {
        reads.cap_hash = Some(cap_hash);
        reads.cap_entity = content_store.load(&cap_hash).await?;
        reads.sig_hash = location_index
            .lookup(&entity_hash::invariant_signature_path(local_pid, &cap_hash))
            .await?;
        if let Some(sig_hash) = reads.sig_hash {
            reads.sig_entity = content_store.load(&sig_hash).await?;
        }
        if let Some(parent) = grant_minted_under(reads.cap_entity.as_ref()) {
            reads.minted_under_chain = Some(
                entity_protocol::persisted_chain_async(
                    &parent,
                    &entity_protocol::DurableRevocationView {
                        local_peer_id: local_pid,
                        content_store,
                        location_index,
                    },
                )
                .await?,
            );
        }
    }
    Ok(judge_local_handler_grant(
        &grant_path,
        reads,
        local_pid,
        local_identity_hash,
        local_key_type,
        local_pubkey,
    ))
}

/// §6.8's check ladder over a handler grant already read ([`GrantReads`]).
#[allow(clippy::too_many_arguments)]
fn judge_local_handler_grant(
    grant_path: &str,
    mut reads: GrantReads,
    local_pid: &str,
    local_identity_hash: entity_hash::Hash,
    local_key_type: entity_crypto::KeyType,
    local_pubkey: &[u8],
) -> (
    Option<entity_capability::CapabilityToken>,
    Option<entity_hash::Hash>,
    GrantRefusal,
) {
    // ⛔ **`Missing` is *nothing bound at the location index*, and nothing
    // else** (`0.8.3.29` §6.8/§6.1/§6.2). The index entry gone is the one
    // absence the fold makes normal for a compiled handler declaring no scope;
    // an index entry whose entity is not in the store is a **broken** binding,
    // which is `Structural` — the grant was bound and the peer cannot read it.
    let cap_hash = match reads.cap_hash {
        Some(h) => h,
        None => return (None, None, GrantRefusal::Missing),
    };
    let cap_entity = match reads.cap_entity.take() {
        Some(e) => e,
        None => return (None, None, GrantRefusal::Structural),
    };
    let token = match entity_capability::CapabilityToken::from_entity(&cap_entity) {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(grant_path = %grant_path, error = %e, "handler grant decode failed");
            return (None, None, GrantRefusal::Structural);
        }
    };

    // §S2(a): granter equality. Cheapest check, runs first.
    // Handler self-grants are always single-sig; multi-sig granters are
    // unexpected here (handler bootstrap doesn't issue multi-sig caps).
    let token_granter_single = match &token.granter {
        entity_capability::Granter::Single(h) => *h,
        entity_capability::Granter::Multi(_) => {
            tracing::warn!(
                grant_path = %grant_path,
                "handler grant rejected: multi-sig granter on handler self-grant"
            );
            return (None, None, GrantRefusal::Structural);
        }
    };
    if token_granter_single != local_identity_hash {
        tracing::warn!(
            grant_path = %grant_path,
            granter = %token_granter_single,
            local = %local_identity_hash,
            "handler grant rejected: granter is not the local peer (§S2)"
        );
        return (None, None, GrantRefusal::Structural);
    }

    // §S2(c): temporal validity — **through S-8's one predicate** (§5.5).
    //
    // ⚠ **`created_at` is NOT informational, which is what this comment used
    // to say.** §5.5's `start` is `not_before` *if present else `created_at`*,
    // so a grant with no `not_before` was being validated against no start at
    // all here. Four spellings of expiry is the defect S-8 names; this was one
    // of them.
    let clocks = entity_capability::Clocks::now();
    let verdict = entity_capability::capability_validity(
        token.created_at,
        token.not_before,
        token.expires_at,
        &clocks,
    );
    if !verdict.is_valid() {
        tracing::warn!(
            grant_path = %grant_path,
            verdict = ?verdict,
            f_ms = clocks.f_ms,
            "handler grant rejected: outside its validity interval (§S2, §5.5)"
        );
        return (None, None, GrantRefusal::Structural);
    }

    // §S2(b): signature verification. v7.74 §3.4: the sig is bound at the
    // §3.5 invariant-pointer path `system/signature/{grant_hash}`, keyed by
    // this grant's content hash — without it we can't distinguish a
    // peer-issued grant from one a path-write attacker forged.
    let sig_path = entity_hash::invariant_signature_path(local_pid, &cap_hash);
    let sig_hash = match reads.sig_hash {
        Some(h) => h,
        None => {
            tracing::warn!(
                grant_path = %grant_path, sig_path = %sig_path,
                "handler grant rejected: signature missing (§S2)"
            );
            return (None, None, GrantRefusal::Structural);
        }
    };
    let sig_entity = match reads.sig_entity.take() {
        Some(e) => e,
        None => {
            tracing::warn!(
                grant_path = %grant_path, sig_hash = %sig_hash,
                "handler grant rejected: signature entity missing from store (§S2)"
            );
            return (None, None, GrantRefusal::Structural);
        }
    };
    // ⛔ **At the pointer the fields locate nothing and the math judges**
    // (post-`0.8.3.30` C §2 item 2; §6.2 / §6.9a's own-grant checks *"read the
    // peer's own pointer and fail closed"*). This compared `target ==
    // cap_hash` and `signer == local identity hash` before verifying — two
    // comparisons against fields outside the signed bytes, which can only
    // refuse a genuine signature (a relabel of our own) and never admit a
    // false one. The path names us and the grant; the bytes verify over the
    // grant's hash under our key, or the grant is refused.
    let local_signer = entity_types::PeerData {
        public_key: local_pubkey.to_vec(),
        key_type: local_key_type.label().to_string(),
    };
    if !entity_handler::pointer_signature_verifies(&sig_entity, &cap_hash, &local_signer) {
        tracing::warn!(
            grant_path = %grant_path,
            "handler grant rejected: the entity at its pointer does not verify over it (§S2)"
        );
        return (None, None, GrantRefusal::Structural);
    }

    // ⛔ **S-15 RULE 3 — DISPATCH READS THE GRANT'S `parent` FROM DURABLE
    // STATE, BEFORE THE GRANT'S OWN INTERVAL `[MUST]`** (revision 14: *"It
    // records the presented capability's content hash as `parent`, and whatever
    // reads it — dispatch reading a handler's grant, a mint reading a policy
    // entry — checks that link's validity and revocation (S-7, S-8). **Revoking
    // the caller's token revokes what it minted.**"*).
    //
    // > *"Dispatch reads a handler grant's `parent` from durable state, before
    // > the grant's own interval. Revoked or unresolvable → `403
    // > capability_revoked`. Expired → `403 capability_expired`."* (go
    // > `-10-12-a` §2.2, following K-38, as keystone's M1 does.)
    //
    // ⚠ **`parent` IS NOT A §5.5 LINK HERE and must not be linkage-checked** —
    // keystone's §3.3.1, which asks arch to say so in the text: *"A handler
    // grant's granter is the local peer and its `parent`'s grantee is the
    // caller, so §5.5 linkage over it would always fail. None of the five runs
    // linkage there. One sentence (*'`parent` here is not a §5.5 link; no
    // linkage is checked across it'*) stops the next implementer from 'fixing'
    // it."* So this reads validity and revocation and nothing else.
    //
    // ⚠ **`403 capability_revoked` / `capability_expired` here CONTRADICT
    // landed §6.8**, which says *"A grant that fails any check is treated
    // identically to a missing grant: dispatch MUST return 403
    // `permission_denied`"* — and revision 14 carries no §6.8 edit. That is
    // keystone's **F99**, open at arch. We follow K-38's codes for a `parent`
    // failure and keep §6.8's `permission_denied` for the structural checks
    // above, which is what go and all five M1 peers do. **If arch rules for
    // §6.8, the two arms below collapse into the `(None, None)` path.**
    //
    // ⚠ **Durable state, NOT the request's view.** The caller's token is
    // persisted by `register` (S-10's *"a handler that stores authority for
    // later persists exactly what verifying it later needs"*), and reading it
    // from the request's `included` would let a later caller carry a fresh copy
    // of a revoked parent and re-animate the handler.
    // ⛔ **B C-10: rule 3's link is `minted_under`, and this reader is the
    // reason the rename needed a refusal beside it.** A grant this peer minted
    // because a caller asked carries no `parent` at all now, so a verifier that
    // walked it as a chain sees a root token signed by this peer — which is why
    // a presented capability carrying `minted_under` is refused at every link
    // (`verify_capability_chain_structure`).
    // ⛔ **S-15 rule 3 / `-41-C` F9: a grant carrying `minted_under` lives
    // only while the persisted chain it names does** — still held, no link
    // revoked, every link inside its interval, the root recorded. All four
    // are `permission_denied` (`GrantRefusal::code`); the variant is the log.
    if let Some(parent_hash) = token.minted_under {
        use entity_protocol::PersistedChain;
        let refusal = match reads.minted_under_chain {
            Some(PersistedChain::Live) => None,
            Some(PersistedChain::OutsideInterval) => Some(GrantRefusal::ParentExpired),
            Some(PersistedChain::RootUnrecorded) => Some(GrantRefusal::RootUnrecorded),
            Some(PersistedChain::NotHeld | PersistedChain::Revoked) | None => {
                Some(GrantRefusal::ParentRevoked)
            }
        };
        if let Some(refusal) = refusal {
            tracing::warn!(
                grant_path = %grant_path,
                minted_under = %parent_hash,
                chain = ?reads.minted_under_chain,
                "handler grant rejected: the persisted chain its `minted_under` names is \
                 not live — revoking or expiring the caller's token ends what it minted \
                 (S-15 rule 3, B C-10, -41-C F9)"
            );
            return (None, None, refusal);
        }
    }

    (Some(token), Some(cap_hash), GrantRefusal::Structural)
}

/// Who is dispatching, and therefore what bounds §5.2's resource dimension on
/// the in-process branch (PROPOSAL-DISPATCH-AUTHORIZATION-FRAME D1).
///
/// This is a three-state fact and collapsing it to `Option<CapabilityToken>`
/// gets it wrong in one direction or the other: `None` has to mean *deny* for a
/// grantless handler and *allow* for the peer's own SDK entry points, which are
/// opposite answers to the same value.
#[derive(Clone)]
pub enum DispatchCeiling {
    /// The peer itself is dispatching — `Peer::execute_with_options`, the
    /// engine, the network link. The local peer is the root authority over its
    /// own namespace and presents no capability to itself, exactly as the wire
    /// path expects a *caller* to and an owner not to. There is no deputy to
    /// attenuate against, so the dimension does not bind.
    PeerRoot,
    /// A handler is dispatching. Its own grant is the ceiling. `None` is a
    /// handler holding no valid grant, which denies every resource-carrying
    /// sub-dispatch — a dispatcher that can prove no authority over any
    /// resource naming one is the escalation, not a special case.
    Handler(Option<Box<entity_capability::CapabilityToken>>),
}

/// §1.4 *"The enforcement point, and the authority it runs against"*
/// (PD-2, **as corrected at 0.8.2.19**): may this locally-originated
/// sub-dispatch **leave the peer**?
///
/// **ONE GATE AND ONE EXEMPTION.** The executing handler's grant decides, on
/// all four dimensions (§6.8). A valid credential minted **by the target peer**
/// relaxes **Dimension 4 (`peers`) and only Dimension 4**, to the peers that
/// credential covers. *The target answers **where**; the handler's grant still
/// answers **what**.*
///
/// **This function used to be two arms, and that was a confused-deputy hole
/// (F67).** The presented arm verified a target-minted credential on its own
/// four dimensions and `return true`d **before the handler grant was ever
/// consulted**. Because the credential arrives as a caller-supplied param — the
/// §7a.1 scaffold reads it straight out of `params` — a caller holding a copy of
/// any `target → this peer` capability could steer **any** handler on this peer
/// past its own grant. The caller cannot wield the credential itself (the leaf
/// `grantee` is us), which is precisely what makes it a confused deputy, with
/// the ceiling that was supposed to bound it removed by name. `entity-core-
/// keystone` found it; go, py and this tree had all implemented the identical
/// bypass, and two of the three (this one included) had written design prose
/// defending it. The prose is gone with the branch.
///
/// **The structure is the fix, not the condition.** The credential check is a
/// **predicate that produces a bit** ([`presented_credential_relaxes_peers`]),
/// never an authorizer, and the bit feeds one call to
/// [`entity_capability::check_permission_relax_peers`]. There is no code path
/// by which a credential authorizes alone: reinstating F67 requires adding a
/// new early return, which is exactly what
/// `a_target_minted_credential_does_not_lift_a_handler_grant_that_does_not_cover_the_op`
/// exists to redden.
///
/// **`PeerRoot` is out of scope by the provenance test, not by exemption**
/// (§1.4, restated 0.8.2.19). The test is *does this dispatch spend a handler's
/// grant, or the peer's own root authority?* A peer originating as itself has no
/// delegated authority to confine and could mint any grant the check would test
/// against, so a sender-side check constrains nothing there. **This is not the
/// "no caller was on the stack" exemption the spec forbids** — an autonomous
/// origination that spends a handler's grant (a timer, a continuation advance, a
/// subscription delivery) is IN scope and must arrive here as
/// `Handler(..)`. See `docs/status/` for the one class in this tree still
/// classified `PeerRoot` against that rule (subscription delivery) and why it is
/// routed rather than flipped unilaterally.
///
/// **Disjoint from §6.2's confused-deputy prohibition, not an exception to it.**
/// That rule forbids re-spending the *propagated caller capability* at a target
/// the caller chose. A target-minted credential is a different object with a
/// different granter — but that only answers the second half of §6.8, and the
/// first half (*the decision is made on the executing handler's grant*) is the
/// operative one, which is why the relaxation is scoped to Dimension 4.
/// `parent_caller_capability` is deliberately **not** a candidate here.
///
/// **Both candidate sources are target-minted.** `opts.capability` is the
/// explicit one (a continuation's scoped `dispatch_capability`). The session's
/// `held_capability` is the standing one — *"the cap remote granted me at
/// handshake"* (`session_entity`, R6-a), granter = target, grantee = local by
/// construction. Both are verified on their own terms rather than trusted for
/// their provenance; a capability failing any check **relaxes nothing** and the
/// handler grant gates unrelaxed.
///
/// Framing note, and it is the half that is easy to get backwards — §1.4 now
/// pins it **per arm** (0.8.2.19 / E3). A presented credential is evaluated
/// **end to end in the target's frame**: it was minted by the target, so its
/// `resources` canonicalize against the target's peer id (§5.5a / PR-8's
/// per-link granter frame) and an absent `peers` defaults to
/// `{include: [target]}` — which is what makes an ordinary handshake cap, naming
/// no peers at all, cover a dispatch *at the peer that issued it*. The same
/// argument is passed to the chain walk, where it decides §5.5's root-trust rule
/// rather than a canonicalization; using our own peer id there rejects every
/// target-issued credential outright. **The handler grant is the opposite and
/// generalizing the credential's frame to it is E3's named failure:** the grant
/// is local, so both sides canonicalize in the LOCAL frame — canonicalize its
/// `handlers` pattern against the target and Dimension 1 never matches for any
/// foreign target, refusing even a handler legitimately scoped
/// `peers: {include: [target]}`. Both directions were measured, not reasoned.
/// ⛔ **THE GATE'S INPUTS, SO THAT *ONE GATE* CAN MEAN ONE FUNCTION `[MUST]`**
/// (§1.4 PD-2; arch `ROUTING-2026-10-19-b` §1's *"no outbound sub-dispatch by
/// any path that does not reach the gate"*).
///
/// ⭐ **Extracted because the RELAY forwarder is an outbound sub-dispatch and
/// could not reach the gate.** It holds the transport pieces — a store, a
/// location index, a local peer id — and no `PeerShared`, and the gate took a
/// `&PeerShared`. So the forwarder sent its hop through `send_execute`
/// directly and PD-2 never ran on it (go's `R-1`, and `G-M-5` at go's own
/// seat).
///
/// ⚠ **The alternative was a second copy of the check, and that is the one
/// move this must not be.** §1.4's own margin records what happened the last
/// time this function had two paths through it (F67): the *structure* is the
/// fix. The three fields below are everything the gate and its credential
/// predicate ever read off `PeerShared` — checked by deleting the parameter
/// and letting the compiler enumerate — so this is a narrowing of one
/// function's inputs, not a fork of its logic.
pub(crate) struct OutboundGate<'a> {
    /// This peer's identity hash — what a presented credential's leaf
    /// `grantee` must resolve to.
    pub identity_hash: entity_hash::Hash,
    pub content_store: &'a dyn entity_store::ContentStore,
    pub location_index: &'a dyn entity_store::LocationIndex,
}

impl<'a> From<&'a PeerShared> for OutboundGate<'a> {
    fn from(shared: &'a PeerShared) -> Self {
        Self {
            identity_hash: shared.identity_hash,
            content_store: shared.content_store.as_ref(),
            location_index: shared.location_index.as_ref(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
///
/// ⛔ **`Err` when the standing credential could not be READ** (the target's
/// session row or the grant it holds): the caller refuses `500 storage_error`,
/// never `403` for a credential that is held.
pub(crate) async fn outbound_sub_dispatch_authorized(
    shared: &OutboundGate<'_>,
    ceiling: &DispatchCeiling,
    presented: Option<&entity_entity::Entity>,
    included: &HashMap<entity_hash::Hash, entity_entity::Entity>,
    handler_pattern: &str,
    operation: &str,
    target_peer: &str,
    resource: Option<&entity_capability::ResourceTarget>,
    local_pid: &str,
) -> Result<bool, entity_store::StoreError> {
    // --- The exemption bit: does a target-minted credential relax Dim 4? ----
    //
    // The target's identity hash is derived, never read off the connection:
    // §1.4 rejects keying this on "the connection the request arrived on"
    // because that makes an authority question turn on a transport predicate.
    // `load_peer_id_hex` derives it from the PeerID itself for identity-form
    // PIDs and falls back to state we already hold for SHA-256-form ones.
    let target_identity_hex = crate::remote::load_peer_id_hex(
        target_peer,
        shared.content_store,
        shared.location_index,
        local_pid,
    )
    .await?;

    let mut candidates: Vec<entity_entity::Entity> = Vec::new();
    if let Some(cap) = presented {
        candidates.push(cap.clone());
    }
    // The standing handshake credential, if this peer holds one for the target.
    if let Some(ref hex) = target_identity_hex {
        let session_path = format!("/{}/system/peer/session/{}", local_pid, hex);
        let held_ref = match shared.location_index.lookup(&session_path).await? {
            Some(h) => shared
                .content_store
                .load(&h)
                .await?
                .and_then(|e| crate::session_entity::PeerSession::from_entity(&e).ok())
                .and_then(|s| s.held_capability),
            None => None,
        };
        if let Some(c) = held_ref {
            if let Some(held) = shared.content_store.load(&c.hash).await? {
                candidates.push(held);
            }
        }
    }

    // A bit, not a verdict. Nothing below consults `candidates` again.
    let mut relax_peers = false;
    for cand in &candidates {
        if presented_credential_relaxes_peers(shared, cand, included, target_peer).await? {
            relax_peers = true;
            break;
        }
    }

    // --- The gate: the executing handler's grant ---------------------------
    Ok(match ceiling {
        // Out of scope by the §1.4 provenance test — this dispatch spends the
        // peer's own root authority, not a handler's grant. See the doc comment;
        // this is NOT the "nobody was on the stack" exemption the spec forbids.
        DispatchCeiling::PeerRoot => true,
        DispatchCeiling::Handler(Some(grant)) => {
            if relax_peers {
                // Dimensions 1-3 unconditional, Dimension 4 relaxed to the
                // target. What the credential itself covers is the target's to
                // judge on arrival (-I), never ours.
                entity_capability::check_permission_relax_peers(
                    operation,
                    handler_pattern,
                    resource,
                    grant,
                    local_pid,
                )
            } else {
                entity_capability::check_permission(
                    operation,
                    handler_pattern,
                    target_peer,
                    resource,
                    grant,
                    local_pid,
                )
            }
        }
        // **A credential is not a grant** (§9.1, 0.8.2.19). With no handler grant
        // there is nothing to supply Dimensions 1-3, so a valid target-minted
        // credential does not rescue this: `relax_peers` is deliberately not read
        // on this arm. Fail-closed, as on the local branch.
        DispatchCeiling::Handler(None) => false,
    })
}

/// §1.4's presented-credential verifications (0.8.2.19). Every one already
/// existed in this tree; this is a composition, not new machinery.
///
/// **This is a predicate, not an authorizer.** Its `true` means exactly *"§1.4's
/// one exemption applies: Dimension 4 of the executing handler's grant is
/// relaxed to the peers this credential covers."* It never means *authorized* —
/// see [`outbound_sub_dispatch_authorized`] for what F67 was and why the return
/// type is the fix.
///
/// Returns `false` — *"not presented authority"*, never an error — for any
/// failure, because §1.4's disposition for a credential failing any of these is
/// that it **relaxes nothing and the handler grant gates unrelaxed**, not that
/// the dispatch is refused outright.
///
/// ⛔ **`Err` is a chain link that could not be READ** — the caller refuses
/// `500 storage_error`; it is never a credential that relaxes nothing.
#[allow(clippy::too_many_arguments)]
async fn presented_credential_relaxes_peers(
    shared: &OutboundGate<'_>,
    cap_entity: &entity_entity::Entity,
    included: &HashMap<entity_hash::Hash, entity_entity::Entity>,
    target_peer: &str,
) -> Result<bool, entity_store::StoreError> {
    // (a) The authority `granter`-roots at the TARGET peer (§3.6).
    //
    // §1.4 says *"granter resolves to the target peer's identity"*, and read at
    // the LEAF that sentence forbids attenuation — which is the one narrowing
    // move the chain model exists for. A peer handed a broad connection grant by
    // the target and re-attenuating it to a single operation before spending it
    // presents a leaf whose granter is ITSELF; that is strictly safer than
    // spending the root, and the leaf-equality reading refuses exactly it. Our
    // own `follow(Continuation)` standing leg is that shape
    // (`mint_cross_peer_chain_capability` — re-attenuate the handshake grant),
    // and it is what measured the difference: leaf-equality reddened it while
    // the reentry row stayed green, because that row's cap happens to be a root.
    //
    // The property that actually holds is about the chain's ROOT, and the
    // enforcing construct is named rather than described: §5.5 root-trust in
    // `verify_capability_chain` below, whose `local_peer_id` argument is passed
    // as `target_peer` — a single-sig root whose granter is not the target
    // fails `NotLocalPeer`, and a multi-sig root the target did not sign fails
    // M6. So (a) is not a separate check here; it is the frame argument at (c),
    // and moving that argument back to our own peer id is what would silently
    // remove it.
    //
    // The target's derived identity hex is still load-bearing one frame up: it
    // is how the standing handshake credential is located, so an underivable
    // target identity yields no session candidate at all.

    // (b) `grantee` resolves to the LOCAL peer's identity — inside
    // `entity_protocol::minted_for`, with (c) and (c2).

    // (c) The chain's STRUCTURE verifies: signatures, linkage, attenuation
    //     (§5.5) — and nothing about the credential's own validity.
    //
    // ⛔ **-I (post-`0.8.3.33`, DRAFT 1; go `-16-i` §1): the sender MUST NOT
    // refuse on the credential's `handlers`, `operations`, `peers` or
    // `resources`, its expiry, or its revocation.** The target decides those
    // on arrival. This arm used to run `verify_capability_chain` (structure
    // AND validity), `is_revoked` in the target's frame, and a full
    // `check_permission` of the credential's own four dimensions; all three
    // judgments are the target's, and the last refused go's V4a pair
    // (`…_target_minted_unreadable_{peers,constraints}_is_sent`) at the
    // sender. What stays: chain structure, a single-sig root whose granter is
    // the target (the frame argument below, plus (c2)), and the leaf grantee
    // is us ((b) above). The executing handler's grant still decides all four
    // dimensions — this predicate only relaxes the fourth.
    //
    // ⚠ **-K's issuance record is the TARGET'S, so it is not read here** (-K
    // §3.2 *"where root trust is relaxed, the record check goes with it"*):
    // this chain is verified in the target's frame, and the target checks its
    // own record on arrival.
    //
    // The chain is walked against the same sources the outbound bundler uses —
    // the presented entity itself, the parent envelope's `included`, then the
    // local store — so a chain that will travel with the EXECUTE is a chain that
    // verifies here.
    //
    // `collect_chain_bundle`'s resolver is synchronous, so the links it asks
    // for are loaded first (`load_for_sync_walk`). ⛔ **A link that could not be
    // READ is `Err`** — the caller's `500 storage_error` — never a chain that
    // does not resolve (which relaxes nothing and leaves the gate unrelaxed).
    //
    // step 5: the pointer half (`locate`) is the index's synchronous `get`,
    // which step 5 keeps; a pointer it cannot read is a missing signature, so
    // the bundle fails and the credential relaxes nothing (fail-closed).
    #[allow(clippy::disallowed_methods)]
    let walked = entity_store::load_for_sync_walk(shared.content_store, included, |resolve| {
        entity_protocol::collect_chain_bundle(
            &cap_entity.content_hash,
            |h| {
                if h == &cap_entity.content_hash {
                    return Some(cap_entity.clone());
                }
                resolve(h)
            },
            |p| shared.location_index.get(p),
        )
    })
    .await?;
    let mut bundle = match walked {
        Ok(b) => b.into_iter().collect::<std::collections::BTreeMap<_, _>>(),
        Err(_) => return Ok(false),
    };
    // Verify against the SAME set the far side will: `collect_chain_bundle`
    // finds a detached §5.5 signature only through the location index, and a
    // §7a.2a signature rides in-band — it is in `included` and bound at no
    // local path. The outbound branch merges `included` into `chain_bundle`
    // for exactly this reason (V7 §3.3 v7.51), so verifying without the merge
    // measures a bundle that never travels: `MissingSignature` here on a
    // capability the recipient verifies fine. Bundle entries win on collision —
    // the chain walk's own resolution is authoritative for the links.
    for (h, ent) in included.iter() {
        bundle.entry(*h).or_insert_with(|| ent.clone());
    }
    // The GRANTER'S frame, not ours — see the framing note on the caller, and
    // note this argument decides more than canonicalization here. §5.5's
    // root-trust rule is *"the single-sig root's granter must be the local
    // peer"*, which is correct for a capability rooted in OUR authority and
    // exactly wrong for one the target minted: passing our own peer id rejects
    // every target-issued credential with `NotLocalPeer`, which is the shape
    // this arm exists to accept. Revocation qualifies its §5.1 marker paths the
    // same way, so a marker we hold for the target's namespace (V7 §1.4
    // Category A — a mirrored foreign subtree) is the one consulted; the
    // authoritative check still runs at the target on receipt.
    //
    // ⚠ **The frame needs the target's identity HASH too now (rev 6 #13),
    // because M6 is a hash compare.** It is resolved from the bundle the far
    // side will verify against — a `system/peer` whose derived `peer_id` is
    // the target's — and **a bundle that carries none fails closed**: the
    // zero sentinel matches no `audience`, so a multi-granter root minted by a
    // target whose identity we cannot see is refused here. That is the right
    // direction for this arm, which exists to accept *single-sig*
    // target-minted credentials; a multi-sig one gets its own check at (c2).
    //
    // ⛔ **EVERY CANDIDATE IS TRIED** (F160), and (c2)'s single-signature root
    // (0.8.2.19 E3): both inside the one predicate `subscribe` asks too
    // (deliver-token DRAFT 2 §2). It decides from the bytes alone.
    bundle
        .entry(cap_entity.content_hash)
        .or_insert_with(|| cap_entity.clone());
    Ok(entity_protocol::minted_for(
        &cap_entity.content_hash,
        &bundle,
        target_peer,
        &shared.identity_hash,
    ))
}

/// `ceiling` bounds §5.2's resource dimension for sub-dispatches made through
/// the returned `execute_fn` — see [`DispatchCeiling`] and the check on the
/// local branch below.
pub fn make_execute_fn(
    shared: Arc<PeerShared>,
    author: Option<entity_hash::Hash>,
    included: HashMap<entity_hash::Hash, entity_entity::Entity>,
    parent_bounds: Option<entity_handler::Bounds>,
    parent_caller_capability: Option<entity_capability::CapabilityToken>,
    ceiling: DispatchCeiling,
) -> ExecuteFn {
    Arc::new(
        move |handler_path: String,
              operation: String,
              params: entity_entity::Entity,
              opts: ExecuteOptions| {
            let shared = shared.clone();
            let author = author;
            let mut included = included.clone();
            let parent_bounds = parent_bounds.clone();
            // §6.13(b) seam: fold any explicit `opts.included` authority chain
            // into the dispatch's included set at a single point so BOTH the
            // remote branch (merged into the outbound envelope's `included` via
            // `chain_bundle`) and the local branch (threaded into the child
            // context's `included`) carry it. Used when the chain rides in-band
            // (GUIDE-CONFORMANCE §7a.2a) rather than in the local store, where
            // `collect_chain_bundle` cannot reach it. Content-addressed dedup —
            // entries already present are not duplicated; empty for ordinary
            // dispatch (no behavior change).
            for ent in &opts.included {
                included
                    .entry(ent.content_hash)
                    .or_insert_with(|| ent.clone());
            }
            // V7 §6.8 / proposal §6.2: caller_capability propagates unchanged through
            // sub-dispatch chains so history transitions record the original external
            // caller, not the intermediate handler.
            let parent_caller_capability = parent_caller_capability.clone();
            let ceiling = ceiling.clone();
            Box::pin(async move {
                // ⛔ **A local root runs in a write scope** (`entity_store::scope`):
                // what it writes is kept before its result is handed out, and a
                // commit that failed is §3.3's `507`/`500` — nothing landed. A
                // sub-dispatch joins its caller's scope; a spawned task is its own root.
                let (out, kept) = entity_store::scope::run(async move {
                let local_pid = shared.keypair.peer_id();

                // ⛔ **The address is decided BEFORE local-versus-outbound**
                // (post-`0.8.3.30` D §2 item 1 / §4, F195). `is_remote_uri`
                // reads any non-empty `entity://` authority as a remote peer
                // and checks no peer_id shape, so `entity://X/…` with a
                // malformed `X` went down the outbound branch and failed as an
                // internal error, while `entity:///x` fell through as LOCAL —
                // the local branch strips the authority — and was dispatched.
                // One parser now: a uri `dispatch_path` refuses is `400
                // invalid_path` and nothing is dispatched. §1.5's form clause
                // rides with it, as on the inbound gate.
                if let Err(msg) = EntityUri::dispatch_path(&handler_path, local_pid.as_str())
                    .and_then(|p| entity_crypto::check_path_peer_id_form(&p))
                {
                    tracing::warn!(handler_path = %handler_path, error = %msg, "internal dispatch: address refused");
                    return Ok(entity_handler::HandlerResult::error(
                        entity_handler::STATUS_BAD_REQUEST,
                        entity_handler::error_entity(
                            "invalid_path",
                            &format!("{msg} (D: an address names a peer or is refused)"),
                        ),
                    ));
                }
                let is_remote = crate::remote::is_remote_uri(&handler_path, local_pid.as_str());

                tracing::debug!(
                    handler_path = %handler_path,
                    operation = %operation,
                    params_type = %params.entity_type,
                    remote = is_remote,
                    "internal dispatch"
                );

                // --- Remote dispatch: send EXECUTE to remote peer ---
                if is_remote {
                    let remote_peer_id = crate::remote::extract_peer_id_from_uri(&handler_path)
                        .ok_or_else(|| {
                            HandlerError::Internal(format!(
                                "cannot extract peer_id from remote URI: {}",
                                handler_path
                            ))
                        })?;

                    // EXTENSION-CONTINUATION §3.6 step 5 / §4.2 case 3 / §4.3:
                    // a continuation dispatch carries its scoped
                    // `dispatch_capability` (opts.capability) as the EXECUTE
                    // capability — never a silent fallback to the broad
                    // connection grant (V7 §6.8 — the cross-peer silent-
                    // escalation Amendment-2's recipe step 2 forbids). Its full
                    // authority chain (persisted locally at install, §3.2 step 5)
                    // is bundled into the dispatched envelope's `included` so the
                    // verifying peer can validate it to a root it recognizes
                    // (§4.3 chain transport — the general V7 §3.1/§3.2 rule
                    // places only the leaf). Ordinary internal dispatch (no
                    // opts.capability) is unchanged: None + empty bundle.
                    let empty_bundle = std::collections::HashMap::new();
                    // Chain resolution reads the **in-band** authority first,
                    // then the local store. §3.2 step 5 persists an installed
                    // chain locally, and a store-only resolver serves every
                    // such dispatch correctly — but GUIDE-CONFORMANCE §7a.2a
                    // hands the chain to the dispatcher *in params* (cap +
                    // granter identity + signature), and those entities are
                    // deliberately not in this peer's store. Resolving only
                    // against the store made §4.3's MUST unsatisfiable on that
                    // path: the bundler could not reach a chain it was
                    // physically holding, and every reentrant dispatch-outbound
                    // died at `chain_unreachable` → 502 (core-go's
                    // `origination.dispatch_outbound_reentry`, established
                    // 2026-08-14-e; ours, introduced with the §4.3 fail-closed
                    // at deb5127).
                    //
                    // Reading them here is transport assembly, not an authority
                    // decision: `included` is exactly what would have travelled
                    // to B anyway (it is merged into `chain_bundle` below), and
                    // B verifies every signature and link itself (V7 §5.5).
                    //
                    // ORDERING, and it is load-bearing: this block runs BEFORE
                    // the PD-2 outbound check below, not after. §4.3's
                    // `chain_unreachable` is a statement about a chain the
                    // dispatcher physically cannot assemble, and it must keep
                    // its precedence — a cap whose granter identity resolves
                    // nowhere also fails PD-2's presented arm (it cannot be
                    // shown to be target-minted), so running PD-2 first turns
                    // every §4.3 refusal into a 403 and silently retires the
                    // control that proves the fail-closed still bites
                    // (`unresolvable_granter_identity_still_fails_the_bundle`).
                    // Both refusals happen before the dial either way.
                    //
                    // `collect_chain_bundle`'s resolver is synchronous, so the
                    // links it asks for are loaded first (`load_for_sync_walk`):
                    // `included`, then the store. ⛔ **A link that could not be
                    // READ is `500 storage_error`**, nothing sent — never §4.3's
                    // `chain_unreachable`, which names a chain that is not held.
                    //
                    // step 5: the pointer half (`locate`) is the index's
                    // synchronous `get`, which step 5 keeps; a signature pointer
                    // it cannot read fails the bundle (`chain_unreachable`,
                    // nothing sent).
                    #[allow(clippy::disallowed_methods)]
                    let (dispatch_cap, mut chain_bundle) = match opts.capability.as_ref() {
                        Some(cap) => match entity_store::load_for_sync_walk(
                            shared.content_store.as_ref(),
                            &included,
                            |resolve| {
                                entity_protocol::collect_chain_bundle(
                                    &cap.content_hash,
                                    |h| {
                                        if &cap.content_hash == h {
                                            return Some(cap.clone());
                                        }
                                        resolve(h)
                                    },
                                    |p| shared.location_index.get(p),
                                )
                            },
                        )
                        .await
                        {
                            Err(e) => {
                                return Ok(entity_handler::store_refusal_result(
                                    &e,
                                    "remote dispatch: the dispatch capability's chain",
                                ))
                            }
                            Ok(walked) => match walked {
                            Ok(bundle) => (Some(cap), bundle),
                            Err(e) => {
                                // EXTENSION-CONTINUATION v1.22 §4.3: a bundler
                                // that cannot resolve a chain link — or the
                                // `system/peer` identity of any granter or
                                // grantee in it — MUST fail HERE with
                                // `chain_unreachable` rather than dispatch an
                                // incomplete bundle. The prior behaviour sent
                                // the leaf alone and let B fail closed; that is
                                // not an escalation, but it is non-conformant
                                // and it moved a defect the dispatcher can see
                                // (and name) into a 401 on the far side that
                                // reads as the target's problem.
                                tracing::warn!(
                                    cap = %cap.content_hash,
                                    error = %e,
                                    "continuation dispatch: authority chain or a \
                                     granter/grantee identity is unresolvable; \
                                     refusing to dispatch an incomplete bundle"
                                );
                                return Err(HandlerError::Internal(
                                    "chain_unreachable".to_string(),
                                ));
                            }
                            },
                        },
                        None => (None, empty_bundle),
                    };

                    // §1.4 "The enforcement point, and the authority it runs
                    // against" (0.8.2.17 — PD-2). BEFORE the dial, not merely
                    // before the send: a sub-dispatch the peer may not make is
                    // not a reason to open a connection to the peer it may not
                    // reach. `handler_pattern` is the requested handler with the
                    // peer prefix stripped — the same bare form a grant's
                    // `handlers` scope is written in, so both sides canonicalize
                    // into one frame.
                    //
                    // This replaces the reasoning the old code carried at the
                    // local branch: *"the remote branch sends an EXECUTE that the
                    // receiving peer authorizes through its own dispatch_request
                    // check, so the dimension binds there already."* It does not.
                    // The far peer authorizes against what it granted US; it
                    // cannot see whether our handler was steered into asking, and
                    // Dimension 4 is the ceiling on exactly that.
                    let bare_handler = entity_entity::EntityUri::strip_peer_prefix(
                        entity_entity::EntityUri::extract_handler_path(&handler_path),
                    );
                    let authorized = match outbound_sub_dispatch_authorized(
                        &OutboundGate::from(shared.as_ref()),
                        &ceiling,
                        opts.capability.as_ref(),
                        &included,
                        bare_handler,
                        &operation,
                        &remote_peer_id,
                        opts.resource.as_ref(),
                        local_pid.as_str(),
                    )
                    .await
                    {
                        Ok(authorized) => authorized,
                        Err(e) => {
                            return Ok(entity_handler::store_refusal_result(
                                &e,
                                "outbound sub-dispatch: the standing credential",
                            ))
                        }
                    };
                    if !authorized {
                        tracing::warn!(
                            handler_path = %handler_path,
                            operation = %operation,
                            target_peer = %remote_peer_id,
                            "outbound sub-dispatch denied: the executing handler's \
                             grant does not authorize it, and a target-minted \
                             credential relaxes Dimension 4 only (§1.4 PD-2, \
                             0.8.2.19)"
                        );
                        return Ok(entity_handler::HandlerResult::error(
                            STATUS_FORBIDDEN,
                            make_error_response_entity(
                                "capability_denied",
                                &format!(
                                    "no authority to sub-dispatch {} at peer {}",
                                    operation, remote_peer_id
                                ),
                            ),
                        ));
                    }

                    let conn: std::sync::Arc<dyn crate::remote::RemoteEndpoint> =
                        crate::remote::get_or_connect(
                            &shared.remote,
                            &remote_peer_id,
                            &shared.keypair,
                            shared.content_store.as_ref(),
                            shared.pipeline.as_ref(),
                            local_pid.as_str(),
                            shared.connector.as_ref(),
                            shared.config.home_hash_format,
                            // §6.11(b): if this connection has to be freshly
                            // dialed, give its reader a reentry dispatch context
                            // so deliveries the remote pushes back reach us.
                            Some(shared.clone()),
                        )
                        .await
                        .map_err(|e| {
                            HandlerError::Internal(format!(
                                "remote connection to {}: {}",
                                remote_peer_id, e
                            ))
                        })?;

                    // Class G / F-WB28: multiplexed connection — no per-conn lock.
                    // Concurrent dispatches proceed via per-request oneshot demux.

                    let resource = opts.resource.as_ref();

                    // Per CONTINUATION §3.5 step 4 + INBOX §4.5: if deliver_to is set,
                    // include it on the wire EXECUTE so the remote peer handles delivery
                    // asynchronously (returns 202, delivers result to inbox directly).
                    // generate_internal_deliver_token is implementation-defined (§8.4).
                    // We generate a scoped token after handshake since INBOX §5.1
                    // requires grantee = remote peer identity.
                    // ⛔ CONTINUATION §3.6a `[MUST]`: the token lives no
                    // longer than the dispatch window — the earliest
                    // `expires_at` on the chain of the capability this
                    // dispatch runs under — and an ended window mints
                    // nothing (go 11-06-b §3 row 4).
                    let deliver_to_params = if let Some(ref dt) = opts.deliver_to {
                        // ⛔ A link that cannot be READ is `500 storage_error`:
                        // read as absent it answered `None`, which here is a
                        // token with NO end — the opposite of the window.
                        let window_end = match opts.capability.as_ref() {
                            Some(cap) => match entity_handler::load_earliest_chain_expiry(
                                &cap.content_hash,
                                shared.content_store.as_ref(),
                            )
                            .await
                            {
                                Ok(end) => end,
                                Err(e) => {
                                    return Ok(entity_handler::store_refusal_result(
                                        &e,
                                        "remote dispatch: the dispatch window's chain",
                                    ))
                                }
                            },
                            None => None,
                        };
                        // ⛔ -K §5.1: the deliver token is a root this peer
                        // signs and the remote presents back here, so it is
                        // recorded before it leaves; a record that does not
                        // land delivers no token (the sync fallback below).
                        let minted = match crate::remote::generate_result_deliver_token(
                            &shared.keypair,
                            conn.remote_identity_hash(),
                            &dt.uri,
                            &dt.operation,
                            window_end,
                        ) {
                            Ok(p) => entity_handler::record_issuance_async(
                                shared.peer_id.as_str(),
                                &p.deliver_token,
                                shared.content_store.as_ref(),
                                shared.pipeline.as_ref(),
                            )
                            .await
                            .map(|()| p)
                            .map_err(PeerError::from),
                            Err(e) => Err(e),
                        };
                        match minted {
                            Ok(p) => Some(p),
                            Err(e) => {
                                tracing::warn!(
                                    deliver_uri = %dt.uri,
                                    error = %e,
                                    "internal dispatch: failed to generate deliver_token, falling back to sync"
                                );
                                None
                            }
                        }
                    } else {
                        None
                    };

                    // V7 §3.3 v7.51: request-side envelope-`included` preservation.
                    // When an internal sub-dispatch is forwarded to a remote peer,
                    // the parent envelope's `included` map MUST travel with the
                    // forwarded EXECUTE — otherwise downstream continuations
                    // (e.g. EXTENSION-CONTINUATION `deref_included` over an
                    // `include_payload`-bundled entity) cannot resolve hash refs
                    // the parent put there. Merge into the existing extra-included
                    // bundle (envelope.include dedupes on hash, so capability-chain
                    // entries already present are not duplicated).
                    for (h, ent) in included.iter() {
                        chain_bundle.entry(*h).or_insert_with(|| ent.clone());
                    }

                    // §3.11 / bounds-propagation Delta 1: the cross-peer EXECUTE
                    // MUST carry `system/bounds` (chain_id/chain_depth/ttl/budget)
                    // — the pre-fix remote branch dropped them, so a cross-peer
                    // continuation chain had nothing accumulating. Same child
                    // bounds the local branch installs: explicit `opts.bounds`
                    // override (a continuation advance passes its §3.6-step-6
                    // bounds here, chain_depth already incremented), else the
                    // decremented parent bounds (§5.9), else none.
                    let wire_bounds = match opts.bounds.clone() {
                        Some(b) => Some(b),
                        None => match parent_bounds {
                            Some(ref pb) => Some(pb.decrement().map_err(|_| {
                                HandlerError::Internal("ttl_exhausted".to_string())
                            })?),
                            None => None,
                        },
                    };

                    let resp = match crate::remote::send_execute(
                        conn.as_ref(),
                        &shared.keypair,
                        &handler_path,
                        &operation,
                        &params,
                        resource,
                        deliver_to_params.as_ref(),
                        dispatch_cap,
                        &chain_bundle,
                        wire_bounds.as_ref(),
                    )
                    .await
                    {
                        Ok(r) => r,
                        // ⛔ Refused before sending: the connection is live and
                        // nothing crossed it, so there is nothing to demote.
                        Err(e @ PeerError::NoOriginatingAuthority(_)) => {
                            return Err(HandlerError::Internal(format!(
                                "remote execute to {}: {}",
                                remote_peer_id, e
                            )));
                        }
                        // ⛔ This peer's store refused the commit `dispatch_raw`
                        // makes before the frame (K-56): nothing crossed and the
                        // connection is fine. §3.3's `507`/`500`, never a
                        // transport error that demotes a live peer.
                        Err(PeerError::Storage(e)) => {
                            return Ok(entity_handler::store_refusal_result(
                                &e,
                                "the write was not kept",
                            ));
                        }
                        Err(e) => {
                            // Transport error on a connection we believed active
                            // (§10 step 1): evict the dead conn from the pool AND
                            // demote peer liveness to suspect (Amendment 12 §A1),
                            // idempotently under the no-clobber guard.
                            crate::liveness::demote_peer_on_transport_error(
                                &shared,
                                &remote_peer_id,
                                &conn,
                                &e.to_string(),
                            )
                            .await;
                            return Err(HandlerError::Internal(format!(
                                "remote execute to {}: {}",
                                remote_peer_id, e
                            )));
                        }
                    };

                    // §6.5 envelope-signature ingestion over **any received
                    // envelope carrying an `included` map** (0.8.2.19 / E4).
                    //
                    // D7 (0.8.2.18) extended ingestion from the inbound EXECUTE
                    // to the connect/authenticate response — the *initial-grant*
                    // carrier — and left the **runtime** one unbound. §6.2 says
                    // which carrier is the deliberate one: the capability
                    // handler is *"the runtime entry point for in-band
                    // capability management, while §4.4 covers initial-grant
                    // delivery"*, and its `request`/`delegate` result envelope
                    // carries the same three entities — the issued token, its
                    // signature at the §3.5 invariant-pointer path, and the
                    // granter identity. An `EXECUTE_RESPONSE` is neither an
                    // inbound EXECUTE nor a connect response, so nothing here
                    // reached it.
                    //
                    // So a peer that goes and ACQUIRES a target-minted credential
                    // in order to make a presented-authority sub-dispatch
                    // acquired it with its signature bound at no path — the
                    // identical defect the connect-response ingest closed one
                    // surface earlier, and invisible for the same reason: the
                    // far side verifies against its own store, where its own
                    // signature is bound.
                    //
                    // Best-effort, matching the connect-response site: a
                    // conflict is logged, not propagated. A `signature_path_
                    // conflict` on a *response* has no envelope to reject — the
                    // request already succeeded at the far peer — and turning it
                    // into a dispatch error would fail a call whose result is
                    // valid.
                    if !resp.included.is_empty() {
                        let ingest_set: std::collections::BTreeMap<
                            entity_hash::Hash,
                            entity_entity::Entity,
                        > = resp.included.iter().map(|(h, e)| (*h, e.clone())).collect();
                        if let Err(e) = crate::ingest::ingest_envelope_signatures_async(
                            // 0.8.3.18 reaches the response carrier too — "the
                            // request's, or the response's".
                            Some(resp.root_content_hash),
                            &ingest_set,
                            shared.content_store.as_ref(),
                            shared.pipeline.as_ref(),
                            &shared.retentions,
                        )
                        .await
                        {
                            tracing::warn!(
                                remote_peer = %remote_peer_id,
                                error = %e,
                                "EXECUTE_RESPONSE signature ingestion failed; a \
                                 capability issued in this response may not verify \
                                 locally (§6.5, 0.8.2.19)"
                            );
                        }
                    }

                    tracing::debug!(
                        handler_path = %handler_path,
                        remote_peer = %remote_peer_id,
                        status = resp.status,
                        has_deliver_to = opts.deliver_to.is_some(),
                        "internal dispatch: remote completed"
                    );

                    return Ok(entity_handler::HandlerResult {
                        status: resp.status,
                        result: resp.result,
                        // PROPOSAL §2: thread envelope.included from the
                        // remote response back into the HandlerResult so
                        // internal callers see the same subtree an external
                        // caller would have seen.
                        included: resp.included,
                    });
                }

                // --- Local dispatch ---
                // V1: Normalize, validate, and qualify handler path (R12)
                let bare = EntityUri::extract_handler_path(&handler_path);
                EntityUri::validate_path_input(bare).map_err(HandlerError::InvalidParams)?;
                let qualified = EntityUri::qualify_path(bare, local_pid.as_str());
                EntityUri::validate_absolute_path(&qualified)
                    .map_err(HandlerError::InvalidParams)?;

                // Resolve handler
                //
                // R2 (INBOX §3.6 option 3): local-dispatch
                // missing-handler returns the same shape as the wire-dispatch
                // missing-handler path at `dispatch_envelope` (see line ~485) —
                // 404 sync `HandlerResult` carrying a `system/protocol/error`
                // entity with `code: "handler_not_found"`. Previously this site
                // produced `Err(HandlerError::Internal("no handler for: <path>"))`,
                // which the SDK boundary flattened to `SdkError::HandlerError(_)`
                // — losing both the 404 status and the substrate code. The
                // VERIFICATION-R2 memo confirmed the wire path was conformant;
                // this aligns the local path so internal callers (SDK
                // `dispatch_execute`, recursive sub-dispatch) see the same
                // 4xx-bearing HandlerResult an external caller would.
                let resolved = match entity_handler::load_resolved_handler(
                    &qualified,
                    shared.content_store.as_ref(),
                    shared.location_index.as_ref(),
                    &shared.handler_registry,
                )
                .await
                {
                    Ok(Some(r)) => r,
                    Err(e) => {
                        return Ok(entity_handler::store_refusal_result(
                            &e,
                            &format!("internal dispatch: handler resolution for {handler_path}"),
                        ))
                    }
                    Ok(None) => {
                        tracing::warn!(handler_path = %handler_path, "internal dispatch: no handler found");
                        return Ok(entity_handler::HandlerResult::error(
                            entity_handler::STATUS_NOT_FOUND,
                            entity_handler::error_entity(
                                "handler_not_found",
                                &format!("no handler for path: {}", handler_path),
                            ),
                        ));
                    }
                };

                tracing::debug!(
                    handler = %resolved_handler_name(&resolved),
                    pattern = %resolved.pattern,
                    operation = %operation,
                    compiled = resolved.handler.is_some(),
                    "internal dispatch: handler resolved"
                );

                // Build a synthetic EXECUTE entity for the child context.
                // Per spec §3.4, params is an inline entity {content_hash, data, type}
                // — **spliced by `encode_entity`, which embeds `data` raw**
                // (§5.4). The `ciborium::from_reader` + `to_ecf` form this
                // replaces re-encoded the caller's params on every in-process
                // sub-dispatch, so an entity riding in params (a `tree:merge`
                // `source_envelope`, a §7a.2a reentry capability) was rewritten
                // once per hop. `extract_params_entity` is the matching read
                // half; the two are a pair and neither alone is enough.
                let execute_data = entity_wire::cbor_map_set_raw(
                    &entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                        (entity_ecf::text("operation"), entity_ecf::text(&operation)),
                        (entity_ecf::text("request_id"), entity_ecf::text("internal")),
                        (entity_ecf::text("uri"), entity_ecf::text(&handler_path)),
                    ])),
                    "params",
                    &entity_wire::encode_entity(&params),
                )
                .map_err(|e| HandlerError::Internal(e.to_string()))?;
                let execute = entity_entity::Entity::new(entity_types::TYPE_EXECUTE, execute_data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;

                // V2: Qualify and validate resource targets (R12)
                let resource_target = match opts.resource {
                    Some(mut rt) => {
                        let pid = shared.keypair.peer_id();
                        let mut qualified = Vec::with_capacity(rt.targets.len());
                        for t in &rt.targets {
                            EntityUri::validate_path_input(t)
                                .map_err(HandlerError::InvalidParams)?;
                            let q = EntityUri::qualify_path(t, pid.as_str());
                            if !q.contains('*') {
                                EntityUri::validate_absolute_path(&q)
                                    .map_err(HandlerError::InvalidParams)?;
                            }
                            qualified.push(q);
                        }
                        rt.targets = qualified;
                        // §5.2 subject rule (0.8.2.20) — the same narrowing the
                        // boundary has always applied here, because the effective
                        // set is a property of the REQUEST, not of whether a
                        // capability was checked: a reduction that lived only in
                        // the authorizer would give the same request a different
                        // arity answer depending on whether one was presented.
                        // It is the second of the two layers
                        // `the_dispatch_boundary_hands_the_handler_only_the_effective_targets`
                        // exists to observe, and it is unchanged.
                        //
                        // ⛔ **But the projection MUST NOT be lossy about its own
                        // EMPTINESS `[MUST]` (§3.3, 0.8.2.24 — N6).** Narrowing
                        // `targets:[P] exclude:[P]` to `[]` destroys the one fact
                        // N6 turns into a branch: it is then indistinguishable
                        // from a caller who named nothing, and the handler takes
                        // the ABSENT-CASE behaviour — on `tree:get`, a listing of
                        // the tree in answer to a request for one excluded path.
                        //
                        // **This seam and the INBOUND WIRE one are the same
                        // defect, and both are exempted identically.** A first
                        // pass here claimed the wire path was safe because
                        // `extract_resource_target` returns the raw pair — that
                        // read stopped one statement short. `dispatch_request`
                        // narrows again immediately after qualifying, and the
                        // wire vector proved it: with `core/tree`'s split already
                        // landed, a real EXECUTE carrying `targets:[qA]
                        // exclude:[qA]` still answered `200`, because the
                        // handler's `SelfExcluded` arm was unreachable. The two
                        // sites are kept in step deliberately; a seam that
                        // narrows and one that does not is how the same request
                        // gets two answers depending on which door it came in.
                        //
                        // So: narrow when narrowing leaves something, and leave
                        // the pair intact when it would not. The effective set is
                        // identical either way — `effective_targets` is what both
                        // `check_resource_scope` and
                        // `entity_handler::single_effective_target` call, and it
                        // is idempotent — so nothing downstream computes a
                        // different subject. What changes is only that the
                        // handler can still tell WHICH empty it has.
                        //
                        // ⚠ The residual is the same one stated at the inbound
                        // site, and is bounded the same way: a non-conformant
                        // consumer indexing `targets[0]` sees the excluded path,
                        // in the one case whose only conformant answer is a
                        // refusal. `entity_handler::single_effective_target` is
                        // the enforcement; this is defence in depth for the
                        // arity cases.
                        let effective =
                            entity_capability::effective_targets(Some(&rt), pid.as_str());
                        if !effective.is_empty() {
                            rt.targets = effective;
                        }
                        Some(rt)
                    }
                    None => None,
                };

                // §5.2 resource dimension — D1 of PROPOSAL-DISPATCH-AUTHORIZATION-FRAME.
                //
                // The conditional in §5.2's pseudocode is `resource_target is not
                // null`. It is a test on the FIELD, not on the door: there is no
                // wire-entry predicate and no `is_sub_dispatch` flag anywhere in
                // §5.2, so an in-process sub-dispatch carrying a resource is
                // checked exactly like a wire dispatch carrying one. This branch
                // previously ran NO capability check of any dimension.
                //
                // The ceiling is the DISPATCHING handler's grant — the deputy's
                // own authority — not the child's install grant (that is
                // `child_handler_grant` below, which authorizes the callee to
                // exist, never the caller to reach a path). This is the
                // confused-deputy shape: a handler granted `app/*` that
                // sub-dispatches `system/handler:register` with a
                // caller-influenced resource target must not install at `pwn`.
                // §6.2 assigns `register`/`unregister`'s install-path
                // authorization to this check and to nothing else, and `register`
                // ALWAYS carries a resource (§3.2 path-as-resource) — so a path
                // that skips it leaves handler installation authorized by nothing.
                //
                // Scoped to the local branch: the remote branch runs its own
                // four-dimension check at `outbound_sub_dispatch_authorized`
                // (§1.4, 0.8.2.17 — PD-2), which binds Dimension 4 as well and
                // has a second authority arm this one does not need. This
                // paragraph used to read *"the receiving peer authorizes through
                // its own dispatch_request check, so the dimension binds there
                // already"* — that is the reasoning PD-2 withdraws. The far peer
                // authorizes against what it granted us; it cannot see that our
                // handler was steered into asking.
                //
                // Fail-closed when the deputy holds no grant at all: a dispatch
                // that names a resource while its dispatcher can prove no
                // authority over any resource is the escalation, not a special
                // case. (§6.8 empty grants stay valid — an empty `grants` array
                // is a present grant that covers nothing, and it correctly denies
                // here rather than being absent.)
                //
                // ⛔ **And the check is UNCONDITIONAL, which is `RZ-2`.** This
                // was `if let Some(rt) = resource_target { … }` — a dispatch
                // naming no resource ran **no check of any dimension**, not
                // even `handlers` and `operations`. §5.2's conditional is on
                // the RESOURCE DIMENSION alone (*"when `resource` is present"*);
                // `handlers`, `operations` and `peers` are unconditional, and
                // `check_permission` already skips the resource dimension for a
                // `None` target. Measured before the fix in
                // `rz_level2_sub_dispatch_gap.rs`: both capabilities covering
                // nothing, and the access authorized anyway — *"bounded by
                // nothing"*, which is what this function's own comment had said
                // in prose and routed as a design question.
                //
                // The control that says this is a real gate rather than a
                // gate-shaped no-op is the resource row beside it: one field is
                // the difference, and under the old code it was the difference
                // between "checked against the deputy's grant" and "checked
                // against nothing".
                {
                    let target_peer = EntityUri::extract_peer(&qualified, local_pid.as_str());
                    let allowed = match ceiling {
                        // The peer dispatching in its own namespace as root.
                        DispatchCeiling::PeerRoot => true,
                        DispatchCeiling::Handler(Some(ref grant)) => {
                            entity_capability::check_permission(
                                &operation,
                                &resolved.pattern,
                                &target_peer,
                                resource_target.as_ref(),
                                grant,
                                local_pid.as_str(),
                            )
                        }
                        DispatchCeiling::Handler(None) => false,
                    };
                    if !allowed {
                        tracing::warn!(
                            handler_path = %qualified,
                            operation = %operation,
                            targets = ?resource_target.as_ref().map(|rt| &rt.targets),
                            "sub-dispatch denied: §5.2 resource dimension"
                        );
                        return Ok(entity_handler::HandlerResult::error(
                            STATUS_FORBIDDEN,
                            make_error_response_entity(
                                "capability_denied",
                                &format!(
                                    "capability does not grant {} on {}{}",
                                    operation,
                                    qualified,
                                    if resource_target.is_some() {
                                        " for the requested resource"
                                    } else {
                                        ""
                                    }
                                ),
                            ),
                        ));
                    }
                }
                // ⛔ **The sub-dispatch seam gate is DELETED with the rule**
                // (revision 11). This was go's "door 2" and ours; both seats
                // built it, and revision 11 withdrew the premise eleven days
                // later. §5.2's four dimensions are the whole check on this
                // path again.

                // Ruling 9 / F1: `{step_index}` is the originating request ID,
                // and a CONSTANT SENTINEL IS NOT CONFORMANT. This default was
                // the literal `"internal"`, so every handler-to-handler
                // dispatch shared one id and every marker they produced
                // collided at `.../{chain}/internal/...`. A dispatch that has
                // no id needs a real one, not a name for the category.
                // (Callers that can name the dispatch better still should —
                // `ExecuteOptions::request_id`.)
                let request_id = opts
                    .request_id
                    .unwrap_or_else(|| format!("internal-{:016x}", rand::random::<u64>()));

                // Bounds: explicit override from opts, or decrement parent bounds (§5.9)
                let child_bounds = if let Some(b) = opts.bounds {
                    Some(b)
                } else if let Some(ref pb) = parent_bounds {
                    match pb.decrement() {
                        Ok(b) => Some(b),
                        Err(_) => {
                            return Err(HandlerError::Internal("ttl_exhausted".to_string()));
                        }
                    }
                } else {
                    None
                };

                // Load + validate child handler's grant from tree (§6.8, §S2/§S3).
                // Same check ladder as the wire dispatch path —
                // see load_local_handler_grant.
                //
                // Loaded before `child_execute_fn` because the child is the
                // deputy for anything IT sub-dispatches, so this is the §5.2
                // resource ceiling one level down (D1).
                let child_bare = entity_entity::EntityUri::strip_peer_prefix(&resolved.pattern);
                let (child_handler_grant, child_grant_hash, _) = match load_local_handler_grant(
                    child_bare,
                    shared.location_index.as_ref(),
                    shared.content_store.as_ref(),
                    local_pid.as_str(),
                    shared.identity_hash,
                    shared.keypair.key_type(),
                    &shared.keypair.public_key_bytes(),
                )
                .await
                {
                    Ok(loaded) => loaded,
                    Err(e) => {
                        return Ok(entity_handler::store_refusal_result(
                            &e,
                            &format!("internal dispatch: the handler grant for {}", resolved.pattern),
                        ))
                    }
                };

                // ⛔ **The child is not dispatched without its own grant either
                // `[MUST]` (§6.8; 0.8.3.13).** §6.8's context-propagation rule
                // says the handler grant is *"freshly resolved for the child
                // handler … Each handler in the chain gets its own grant"*, and
                // dispatch-time grant validation is scoped to *"before invoking a
                // handler"* — which this is. Landing the refusal only on the wire
                // path would leave the identical fall-through one function away,
                // reachable by any handler that sub-dispatches, and §6.6's
                // uniformity rule is explicit that the resolve → check → invoke
                // path does not branch on how the request entered.
                //
                // `HandlerResult::error` rather than an `Err`: the SDK boundary
                // flattens `HandlerError` and loses both the status and the code
                // (the R2 lesson recorded at the missing-handler arm above), and a
                // 403 whose code does not survive is a 403 nobody can key off.
                if child_handler_grant.is_none() {
                    tracing::warn!(
                        pattern = %resolved.pattern,
                        operation = %operation,
                        "internal dispatch: child handler grant missing or invalid \
                         — refusing (§6.8; 0.8.3.13)"
                    );
                    return Ok(entity_handler::HandlerResult::error(
                        entity_handler::STATUS_FORBIDDEN,
                        entity_handler::error_entity(
                            "permission_denied",
                            &format!(
                                "the handler at {} has no valid grant at \
                                 system/capability/grants/{{pattern}} — a handler \
                                 is not dispatched without its own authority \
                                 (§6.8; 0.8.3.13)",
                                resolved.pattern
                            ),
                        ),
                    ));
                }

                // The child is the deputy for anything IT sub-dispatches, and for
                // the spawned delivery re-dispatch further down — both need this
                // after `child_handler_grant` is moved into the context builder.
                let delivery_ceiling_grant = child_handler_grant.clone();

                // Build child context — params entity passed directly (already parsed)
                let child_execute_fn = make_execute_fn(
                    shared.clone(),
                    author,
                    included.clone(),
                    child_bounds.clone(),
                    parent_caller_capability.clone(),
                    DispatchCeiling::Handler(child_handler_grant.clone().map(Box::new)),
                );

                let log_name = resolved_handler_name(&resolved).to_string();

                // V7 §6.8 / proposal §6.2: caller_capability propagates from the
                // outer dispatch context so history records the original external
                // caller. Internal dispatch — matching_grant intentionally absent
                // (no capability constraints); capability_hash intentionally
                // absent (this is sub-dispatch, not a fresh caller-attributable
                // request).
                // ⛔ **A locally-armed principal arrives with NO ENVELOPE, so
                // the dispatcher owes its granter entity to the frame
                // resolver.** PR-8 canonicalizes a capability's `resources`
                // patterns against **its own granter's** namespace, and
                // `resolve_granter_peer_id` resolves that from `included` and
                // fails closed when it cannot — correctly, because guessing
                // `local` is the V1' escalation. On the wire the granter rides
                // in the envelope; a continuation's `dispatch_capability` has
                // no envelope at all, so without this the standing principal
                // every `0.8.3.1` row-1 check reads would be **unresolvable**
                // and refuse every advance. This is the same shape as
                // `ingest_envelope_signatures`: the consumer's contract names
                // material, and something local has to produce it.
                //
                // Resolved from the content store, which is the authority for
                // what a hash means here — not substituted with the local peer
                // id, so a granter this peer has never seen still fails closed.
                // ⛔ **`opts.capability` IS §6.8 row 1's standing principal on
                // the local branch, and reading it only on the remote branch
                // was `RZ-1`.** §6.8 names the two shapes a principal takes —
                // *"the caller's verified capability … or a standing
                // capability a principal armed for this handler (an
                // installation grant; a continuation's `dispatch_capability`)"*
                // — and `EXTENSION-CONTINUATION` 1.26 §3.6b says the advance's
                // Level 2 is `check_caller_path` with `dispatch_capability` as
                // that standing principal. This closure read the field at
                // `outbound_sub_dispatch_authorized` and nowhere else, so a
                // LOCAL advance exercised no principal at all: measured in
                // `rz_level2_sub_dispatch_gap.rs` as a principal covering
                // nothing passing against a ceiling covering everything.
                //
                // **Set, never inherited** — per-dispatch, like
                // `reactive_trigger` and unlike `caller_capability`. A child
                // armed with no standing capability has no principal, which is
                // §6.8 row 2, not an inherited one.
                //
                // A decode failure logs and yields `None`, which **denies** at
                // every row-1 site rather than widening — the access still has
                // to find a principal it does not have.
                //
                // ⛔ **And a STANDING capability is verified before it is a
                // principal — and one that does not verify REFUSES** (class 3,
                // go 11-06-b §3 row 3; CONTINUATION §4.2: *"the dispatch layer
                // verifies it through standard capability verification"*).
                // This decoded it and used it: an installer holding only
                // `install` + `advance` stored a self-authored `/*/*` cap,
                // `check_creator_authority` found it in its own chain, and
                // every advance spent it at a handler it had no grant for.
                // ⚠ **Not "no principal"**: an unarmed access is §6.8 row 2,
                // the handler's own behalf, which a wide ceiling admits — so
                // dropping a failed capability WIDENS the access it was armed
                // to bound (measured: `rz_level2_sub_dispatch_gap` 403 → 200).
                if let Some(cap_entity) = opts.capability.as_ref() {
                    let verdict = match standing_principal_verifies(&shared, cap_entity, &included)
                        .await
                    {
                        Ok(v) => v,
                        Err(e) => {
                            return Ok(entity_handler::store_refusal_result(
                                &e,
                                "internal dispatch: the standing capability's chain",
                            ))
                        }
                    };
                    if let Err(code) = verdict {
                        tracing::warn!(
                            pattern = %resolved.pattern,
                            operation = %operation,
                            "internal dispatch: the standing capability does not verify \
                             (signatures, local root, validity, revocation) — refusing"
                        );
                        return Ok(entity_handler::HandlerResult::error(
                            entity_handler::STATUS_FORBIDDEN,
                            entity_handler::error_entity(
                                code,
                                "the standing capability armed for this dispatch does not \
                                 verify in this peer's frame — signatures, local root, \
                                 validity and revocation (EXTENSION-CONTINUATION §4.2)",
                            ),
                        ));
                    }
                }
                let principal_token = opts.capability.as_ref().and_then(|cap_entity| {
                    match entity_capability::CapabilityToken::from_entity(cap_entity) {
                        Ok(t) => Some(t),
                        Err(e) => {
                            tracing::warn!(
                                pattern = %resolved.pattern,
                                operation = %operation,
                                error = %e,
                                "internal dispatch: opts.capability does not decode as a \
                                 capability — this access has no §6.8 row-1 principal"
                            );
                            None
                        }
                    }
                });

                let mut child_included = included.clone();
                if let Some(h) = principal_token
                    .as_ref()
                    .and_then(|t: &entity_capability::CapabilityToken| t.granter.as_single())
                {
                    if !child_included.contains_key(h) {
                        match shared.content_store.load(h).await {
                            Ok(Some(e)) => {
                                child_included.insert(*h, e);
                            }
                            Ok(None) => {}
                            // The principal's identity, held and unreadable, is
                            // not a principal without one.
                            Err(e) => {
                                return Ok(entity_handler::store_refusal_result(
                                    &e,
                                    "internal dispatch: the principal's granter identity",
                                ))
                            }
                        }
                    }
                }

                let mut builder = HandlerContext::builder(execute, params)
                    .pattern(resolved.pattern.clone())
                    .suffix(resolved.suffix.clone())
                    .request_id(request_id.clone())
                    .operation(operation.clone())
                    .execute_fn(child_execute_fn)
                    // EXTENSION-INBOX §3.2a step 5 on the in-process road: a
                    // carried request deposited by a local `receive` (a Mode S
                    // poller passing an entry to its own inbox, RELAY §3.2) is
                    // executed by the same dispatcher as one from the wire.
                    .admit_carried(crate::carried_admission::make_admit_carried_fn(
                        shared.clone(),
                    ))
                    .included(child_included);
                if let Some(g) = child_handler_grant {
                    // §6.3 `serve_bound` for the CHILD — its own manifest's
                    // `max_scope`, else its own grant (0.8.3.2 / 0.8.3.3).
                    // `resolved` is the child's resolution, so `max_scope` is
                    // read off the handler that is about to run, never
                    // inherited from the dispatcher.
                    builder = builder.serve_bound(
                        entity_capability::ServeBound::from_manifest_or_declared(
                            resolved.manifest.as_ref(),
                            resolved.handler.as_ref().and_then(|h| h.max_scope()),
                            &g,
                        ),
                    );
                    builder = builder.handler_grant(g);
                }
                if let Some(c) = parent_caller_capability.clone() {
                    builder = builder.caller_capability(c);
                }
                if let Some(t) = principal_token {
                    builder = builder.principal_capability(t);
                }
                // §6.8's third row: a peer-root dispatch is the peer acting as
                // tree owner and takes NO Level-2 check. The ceiling is the one
                // place that distinguishes it from a handler's sub-dispatch, so
                // the bit is read from there rather than re-derived.
                builder = builder.peer_root(matches!(ceiling, DispatchCeiling::PeerRoot));
                if let Some(rt) = resource_target {
                    builder = builder.resource_target(rt);
                }
                if let Some(a) = author {
                    builder = builder.author(a);
                }
                if let Some(hgh) = child_grant_hash {
                    builder = builder.handler_grant_hash(hgh);
                }
                if let Some(b) = child_bounds {
                    builder = builder.bounds(b);
                }
                // Standing-model O1: the reactive-delivery-trigger classification
                // is declared per-dispatch by the caller (e.g. the inbox route)
                // and threaded onto the child context here — never inherited from
                // the parent, mirroring `is_external`. A bare internal dispatch
                // leaves it false.
                builder = builder.reactive_trigger(opts.reactive_trigger);
                let ctx = builder.build();

                // EXTENSION-INBOX §4.3 (v5.6, PROPOSAL-CONTENT-INGEST-PASS-THROUGH
                // D1): handler-initiated sub-dispatch with deliver_to
                // MUST follow the same async-spawning semantics as a wire-entry
                // EXECUTE with deliver_to, regardless of whether the target URI is
                // local or remote. Prior to this codification, the local-local
                // case silently dropped deliver_to, breaking any continuation
                // chain whose middle step targeted a local URI.
                //
                // The remote branch above (`if is_remote`) already packs
                // deliver_to into the wire EXECUTE; the wire-entry path on the
                // far side spawns async. The local-local case is what this
                // branch handles.
                if let Some(ref dt) = opts.deliver_to {
                    // ExecuteOptions carries entity_handler::DeliverySpec;
                    // process_async_delivery expects connection::DeliverySpec.
                    // Same shape, distinct types — bridge by field-wise copy.
                    let dt = DeliverySpec {
                        uri: dt.uri.clone(),
                        operation: dt.operation.clone(),
                    };
                    let request_id_for_delivery = request_id.clone();
                    let log_name_for_delivery = log_name.clone();
                    let shared_for_delivery = shared.clone();
                    // Build a fresh execute_fn for the spawned task —
                    // process_async_delivery re-dispatches via it. The ctx already
                    // owns its own execute_fn for any sub-dispatch the handler
                    // initiates; this one is for the delivery routing.
                    let delivery_execute_fn = make_execute_fn(
                        shared.clone(),
                        author,
                        included.clone(),
                        None, // bounds reset for the spawned re-dispatch
                        parent_caller_capability.clone(),
                        // Same deputy, so the same §5.2 ceiling (D1).
                        DispatchCeiling::Handler(delivery_ceiling_grant.map(Box::new)),
                    );

                    tracing::debug!(
                        handler = %log_name,
                        operation = %operation,
                        request_id = %request_id,
                        deliver_uri = %dt.uri,
                        deliver_operation = %dt.operation,
                        "internal dispatch: deliver_to set, spawning async delivery (D1)"
                    );

                    crate::runtime::spawn(async move {
                        process_async_delivery(
                            ctx,
                            &dt,
                            &delivery_execute_fn,
                            // Same fn for both: a D1 handler-initiated
                            // `deliver_to` carries no `deliver_token`, so there
                            // is no second authority to route the delivery on —
                            // the deputy's own grant is the ceiling for both
                            // halves, which is what D1 says.
                            &delivery_execute_fn,
                            &request_id_for_delivery,
                            &log_name_for_delivery,
                            shared_for_delivery,
                            // No row-2 token to pass: a handler-initiated
                            // `deliver_to` (D1) carries no `deliver_token` —
                            // `ExecuteOptions` has no field for one — so this
                            // branch dispatches exactly as it did before. Local
                            // delivery is unaffected (no wire authority is
                            // involved); a D1 delivery whose target is REMOTE
                            // still has no row-2 authority and fails closed at
                            // the far side, unchanged. Threading the token
                            // through `ExecuteOptions` is the fix, and it is a
                            // handler-API change, not this one.
                            None,
                        )
                        .await;
                    });

                    // Return 202 Accepted synchronously. The handler runs in the
                    // spawned task; its result routes to deliver_to.uri via inbox.
                    let accepted = entity_entity::Entity::new(
                        "primitive/null",
                        vec![0xf6], // CBOR null
                    )
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                    return Ok(entity_handler::HandlerResult {
                        status: 202,
                        result: accepted,
                        included: std::collections::HashMap::new(),
                    });
                }

                // GUIDE-INSPECTABILITY v1.2 §2.1 #3 — internal dispatch is its own
                // dispatcher↔handler-body boundary (peer.execute() / handler-to-
                // handler dispatch). Fire entry + exit hooks symmetric to the wire
                // dispatch site in dispatch_request.
                let internal_target_uri = if ctx.suffix.is_empty() {
                    ctx.pattern.clone()
                } else if ctx.pattern.ends_with('/') || ctx.suffix.starts_with('/') {
                    format!("{}{}", ctx.pattern, ctx.suffix)
                } else {
                    format!("{}/{}", ctx.pattern, ctx.suffix)
                };
                if !shared.dispatch_hooks.is_empty() {
                    fire_dispatch_hooks(
                        &shared,
                        &crate::DispatchEvent {
                            target_uri: internal_target_uri.clone(),
                            operation: ctx.operation.clone(),
                            params_hash: ctx.params.content_hash,
                            request_id: ctx.request_id.clone(),
                            timestamp_ms: dispatch_event_timestamp_ms(),
                            phase: crate::DispatchPhase::Entry,
                        },
                    );
                }

                // V7 §6.5: compiled handlers take priority; tree-only manifests fall
                // back to entity-native dispatch through the compute evaluator.
                let result = match &resolved.handler {
                    Some(handler) => handler.handle(&ctx).await,
                    None => {
                        #[cfg(feature = "compute")]
                        {
                            dispatch_tree_only_handler(&resolved, &ctx, shared.clone()).await
                        }
                        #[cfg(not(feature = "compute"))]
                        {
                            // Same rule on the internal sub-dispatch path — see
                            // the wire site above. 0.8.3.13: no runnable body is
                            // `501`, never a 500.
                            Ok(entity_handler::HandlerResult::error(
                                STATUS_NOT_SUPPORTED,
                                make_error_response_entity(
                                    "unsupported_operation",
                                    &format!(
                                        "the handler at {} resolved to a tree-only \
                                         manifest and this build carries no \
                                         expression evaluator — no runnable body \
                                         (§6.5, §3.3's 501 row; 0.8.3.13)",
                                        resolved.pattern
                                    ),
                                ),
                            ))
                        }
                    }
                };

                let (internal_status, internal_response_hash) = match &result {
                    Ok(r) => (r.status, r.result.content_hash),
                    Err(e) => (handler_error_slot(e).0, entity_hash::Hash::zero()),
                };
                if !shared.dispatch_hooks.is_empty() {
                    fire_dispatch_hooks(
                        &shared,
                        &crate::DispatchEvent {
                            target_uri: internal_target_uri,
                            operation: ctx.operation.clone(),
                            params_hash: ctx.params.content_hash,
                            request_id: ctx.request_id.clone(),
                            timestamp_ms: dispatch_event_timestamp_ms(),
                            phase: crate::DispatchPhase::Exit {
                                status: internal_status,
                                response_hash: internal_response_hash,
                            },
                        },
                    );
                }

                match &result {
                    Ok(r) => tracing::debug!(
                        handler = %log_name,
                        operation = %operation,
                        request_id = %request_id,
                        status = r.status,
                        result_type = %r.result.entity_type,
                        "internal dispatch: completed"
                    ),
                    Err(e) => tracing::warn!(
                        handler = %log_name,
                        operation = %operation,
                        request_id = %request_id,
                        error = %e,
                        "internal dispatch: handler error"
                    ),
                }
                result
            }).await;
                match kept {
                    Ok(()) => out,
                    Err(e) => Ok(entity_handler::store_refusal_result(
                        &e,
                        "the write was not kept",
                    )),
                }
            })
        },
    )
}

/// Extract the params entity from an EXECUTE entity's data (§3.4).
/// Params is an inline entity map {content_hash, data, type}.
/// Answer a §5.1 keepalive ping with a `system/network/pong` (§5.3):
/// echo the ping's `timestamp`/`sequence`, add the responder's clock as
/// `server_time`. Malformed params (missing/non-uint fields) get 400 —
/// a conforming pinger always sends both §5.2 fields.
pub(crate) fn build_pong_response(envelope: &Envelope, request_id: &str) -> Envelope {
    let params = extract_params_entity(&envelope.root);
    let decoded: Option<(u64, u64)> = (|| {
        let value: ciborium::Value = ciborium::from_reader(params.data.as_slice()).ok()?;
        let map = value.into_map().ok()?;
        let field = |key: &str| -> Option<u64> {
            map.iter().find_map(|(k, v)| match (k, v) {
                (ciborium::Value::Text(t), ciborium::Value::Integer(i)) if t == key => {
                    u64::try_from(*i).ok()
                }
                _ => None,
            })
        };
        Some((field("timestamp")?, field("sequence")?))
    })();
    let Some((timestamp, sequence)) = decoded else {
        return build_error_response(
            request_id,
            STATUS_BAD_REQUEST,
            "invalid_params",
            "ping params must carry uint timestamp + sequence (§5.2)",
        )
        .unwrap_or_else(|_| Envelope::new(envelope.root.clone()));
    };
    let server_time = crate::liveness::now_ms();
    // Alphabetic key order (ECF determinism): sequence, server_time,
    // timestamp.
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("sequence"),
            entity_ecf::Value::Integer(sequence.into()),
        ),
        (
            entity_ecf::text("server_time"),
            entity_ecf::Value::Integer(server_time.into()),
        ),
        (
            entity_ecf::text("timestamp"),
            entity_ecf::Value::Integer(timestamp.into()),
        ),
    ]));
    match entity_entity::Entity::new("system/network/pong", data) {
        Ok(pong) => build_execute_response(request_id, 200, pong)
            .unwrap_or_else(|_| Envelope::new(envelope.root.clone())),
        Err(e) => build_error_response(
            request_id,
            500,
            "internal_error",
            &format!("pong construction: {}", e),
        )
        .unwrap_or_else(|_| Envelope::new(envelope.root.clone())),
    }
}

fn extract_params_entity(execute: &entity_entity::Entity) -> entity_entity::Entity {
    let default = || {
        entity_entity::Entity::new(
            "primitive/null",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap_or_else(|_| entity_entity::Entity {
            entity_type: "primitive/null".to_string(),
            data: vec![0xf6], // CBOR null
            content_hash: entity_hash::Hash::zero(),
        })
    };

    // ⛔ **RAW SLICE, not a decoded `Value`.** This is the dispatch boundary
    // every handler's `ctx.params` comes through, and it used to rebuild
    // `data` with `entity_ecf::to_ecf(ev)` — a full decode + ECF re-encode of
    // the caller's params payload. §5.4 byte fidelity forbids that for an
    // entity's `data`, and params routinely *carries* entities: `tree:merge`'s
    // `source_envelope`, and GUIDE-CONFORMANCE §7a.2a's in-band reentry
    // capability / granter / signature, which `cbor_map_field_raw`'s own doc
    // comment says "MUST round-trip without a decode+re-encode cycle".
    //
    // ⚠ **This is why a handler-side fix alone is dead code**, and it is the
    // same shape as `0.8.2.24` N6: `to_ecf` sorts map keys, normalizes
    // non-minimal integer and length encodings, folds indefinite-length items
    // to definite and **drops tags**, so by the time a handler read
    // `ctx.params.data` the bytes had already been rewritten. An in-process row
    // that builds `HandlerContext` by hand cannot see it — the boundary is not
    // in the picture. `core/tree`'s merge rows are the floor;
    // `params_data_survives_the_dispatch_boundary_byte_for_byte` is the row
    // that crosses the socket.
    //
    // `decode_entity_parts` rather than `decode_entity`: §3.4's inline params
    // entity is written `{content_hash, data, type}` by every producer here,
    // but a `content_hash` is not load-bearing for dispatch and a peer that
    // omits it should still be served.
    let Some(params_raw) = entity_wire::cbor_map_field_raw(&execute.data, "params") else {
        return default();
    };
    match entity_wire::decode_entity_parts(params_raw) {
        Ok((entity_type, entity_data)) => {
            entity_entity::Entity::new(&entity_type, entity_data).unwrap_or_else(|_| default())
        }
        Err(_) => default(),
    }
}

/// Extract resource target from an EXECUTE entity's data (best-effort).
fn extract_resource_target(
    execute: &entity_entity::Entity,
) -> Option<entity_capability::ResourceTarget> {
    let value: ciborium::Value = ciborium::from_reader(execute.data.as_slice()).ok()?;
    let map = value.as_map()?;
    for (k, v) in map {
        if k.as_text() == Some("resource") {
            let resource_map = v.as_map()?;
            let mut targets = Vec::new();
            let mut exclude = Vec::new();
            for (rk, rv) in resource_map {
                match rk.as_text() {
                    Some("targets") => {
                        if let Some(arr) = rv.as_array() {
                            for item in arr {
                                if let Some(s) = item.as_text() {
                                    targets.push(s.to_string());
                                }
                            }
                        }
                    }
                    Some("exclude") => {
                        if let Some(arr) = rv.as_array() {
                            for item in arr {
                                if let Some(s) = item.as_text() {
                                    exclude.push(s.to_string());
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            if !targets.is_empty() {
                return Some(entity_capability::ResourceTarget { targets, exclude });
            }
        }
    }
    None
}

/// A delivery specification (per spec §3.11: system/delivery-spec).
#[derive(Debug, Clone)]
pub struct DeliverySpec {
    pub uri: String,
    pub operation: String,
}

// ---------------------------------------------------------------------------
// WB-27 / Class B — dispatcher-side `rejected` chain-error marker
//
// EXTENSION-CONTINUATION v1.20 §3.10.3: when the dispatcher refuses an inbound
// EXECUTE on cap-check AND that EXECUTE is a chain dispatch (Bounds.chain_id
// present per §3.10.3 scope), the dispatcher MUST bind a `rejected`-variant
// marker at the v1.20 path scheme + return ErrorData.rejected_marker as the
// mirror pointer per §3.10.4.
//
// Authority per §3.10.7: behavioral, not mechanism. Rust realizes the named
// `core/chain-errors` component-owned authority via direct local-store ops
// (the dispatcher's local-write surface doesn't traverse a cap-check). Same
// runtime mechanism as the continuation engine's `write_lost_error_marker`.
// ---------------------------------------------------------------------------

/// Build a `403 capability_denied` response envelope, binding the rejected-
/// variant chain-error marker on the way out when this is a chain dispatch.
/// Returns the response envelope; the marker hash (when bound) rides on
/// `ErrorData.rejected_marker` per v1.20 §3.10.4.
async fn build_capability_denied_response(
    shared: &PeerShared,
    envelope: &Envelope,
    request_id: &str,
    author_hash: &entity_hash::Hash,
    handler_path: &str,
    message: &str,
) -> Envelope {
    let marker_hash =
        try_bind_rejected_marker(shared, envelope, request_id, author_hash, handler_path).await;
    entity_protocol::build_error_response_with_marker(
        request_id,
        STATUS_FORBIDDEN,
        "capability_denied",
        message,
        marker_hash,
    )
    .unwrap_or_else(|_| Envelope::new(envelope.root.clone()))
}

/// CONTINUATION v1.23 §3.4 A.1 self-collection, run from the dispatcher's
/// marker-bind path and throttled to once a minute per peer.
///
/// Best-effort and non-reactive: it removes observations out of this peer's own
/// tree under its own authority, and can never affect a dispatch.
///
/// Feature-gated on `continuation`, which is where the sweep lives — a build
/// without it still binds `rejected` markers and has no collector for them.
/// That is a real gap and it is stated rather than hidden: the sweep cannot be
/// lifted into a shared crate without adding an extension-to-extension edge the
/// crate DAG forbids (`AGENTS.md` — only four such edges are permitted), and
/// `network`, which is what pulls the reactive stack in, already implies
/// `continuation`. A `--no-default-features` peer that dispatches chains and
/// denies caps is the exposed configuration.
pub(crate) async fn maybe_collect_chain_error_markers(shared: &PeerShared) {
    #[cfg(feature = "continuation")]
    {
        use std::sync::atomic::Ordering;

        let now_ms = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        const THROTTLE_MS: u64 = 60_000;

        // Claim the window before sweeping, so concurrent denials on different
        // connections do not each pay for a scan.
        let last = shared.last_marker_collect_ms.load(Ordering::Relaxed);
        if last != 0 && now_ms.saturating_sub(last) < THROTTLE_MS {
            return;
        }
        if shared
            .last_marker_collect_ms
            .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return; // another dispatch took this window
        }

        // ⛔ An unreadable retention config skips the sweep (step 4): read as
        // absent it fell back to the 24 h default, and an operator's `0` (keep
        // forever) was collected.
        let retention = match entity_continuation::retention_from_config_async(
            shared.content_store.as_ref(),
            shared.location_index.as_ref(),
            shared.peer_id.as_str(),
        )
        .await
        {
            Ok(configured) => {
                configured.unwrap_or(entity_continuation::DEFAULT_MARKER_RETENTION_MS)
            }
            Err(e) => {
                tracing::error!(error = %e, "chain-error marker sweep skipped: its retention config could not be read");
                return;
            }
        };
        let collected = match entity_continuation::collect_expired_markers_async(
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
            shared.peer_id.as_str(),
            retention,
            now_ms,
        )
        .await
        {
            Ok(collected) => collected,
            Err(e) => {
                tracing::error!(error = %e, "chain-error marker sweep stopped on a store failure");
                0
            }
        };
        if collected > 0 {
            tracing::debug!(
                collected,
                retention_ms = retention,
                "v1.23 §3.4 A.1: dispatcher collected expired chain-error marker(s)"
            );
        }
    }
    #[cfg(not(feature = "continuation"))]
    let _ = shared;
}

/// Bind a rejected-variant marker when the rejected EXECUTE is a chain
/// dispatch. Returns `None` when the EXECUTE doesn't carry a `chain_id`
/// (per §3.10.3 scope — ordinary 403s have no marker) or when the bind
/// itself fails (logged via `tracing::warn!` per §3.10.8).
async fn try_bind_rejected_marker(
    shared: &PeerShared,
    envelope: &Envelope,
    request_id: &str,
    author_hash: &entity_hash::Hash,
    handler_path: &str,
) -> Option<entity_hash::Hash> {
    let bounds = extract_bounds(&envelope.root)?;
    let chain_id = bounds.chain_id?;
    if chain_id.is_empty() {
        return None;
    }
    // CONTINUATION v1.23 §3.4 A.1: the binder is the collector, and this is a
    // binder. Before the bind, for the reason the continuation handler sweeps
    // before its own (a marker whose ORIGINATION timestamp already predates the
    // window must not be removed by the call that wrote it).
    //
    // Not deferrable to the continuation handler's sweep: that one runs on
    // continuation *advance*, and the peer this matters most for is one being
    // hammered with denied chain dispatches — caller-driven, unbounded, and
    // quite possibly never advancing a continuation of its own.
    maybe_collect_chain_error_markers(shared).await;
    // §3.10.6 timestamp-capture discipline: captured at failure-origination
    // (here — the dispatcher's cap-rejection IS the failure observation).
    let timestamp = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let requesting_peer_id = resolve_author_peer_id(envelope, author_hash);

    // Both coordinates come off the wire, and this marker is bound precisely
    // BECAUSE the sender's cap check failed — an unauthorized caller reaches
    // here by construction, so nothing upstream vetted these. Sanitize before
    // either value names a path segment (§1.4 / round-2 ruling 1). Sanitized
    // once, ahead of the body, so a marker's recorded coordinate always
    // matches where it is actually bound.
    //
    // The PATH gets the sanitized form; the BODY keeps the original
    // (§3.10.6's pinned schema, round-2 ruling 2). That split is what makes
    // collapsing lossless: an operator reading the marker that exists to
    // observe a hostile failure can still answer "what did the attacker
    // send?", which hashing the coordinate could not.
    let chain_id_segment = entity_entity::sanitize_path_segment(
        &chain_id,
        entity_entity::SENTINEL_UNSPECIFIED_CHAIN_ID,
    );
    let step_index_segment = entity_entity::sanitize_path_segment(
        request_id,
        entity_entity::SENTINEL_UNSPECIFIED_STEP_INDEX,
    );

    // §3.10.6 body fields (rejected kind): reason, timestamp, chain_id,
    // step_index, requesting_peer_id, attempted_uri. `chain_id` and
    // `step_index` hold the ORIGINALS — the body is the record, the path is
    // an index.
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("attempted_uri"),
            entity_ecf::text(handler_path),
        ),
        (entity_ecf::text("chain_id"), entity_ecf::text(&chain_id)),
        (
            entity_ecf::text("reason"),
            entity_ecf::text("capability_denied"),
        ),
        (
            entity_ecf::text("requesting_peer_id"),
            entity_ecf::text(&requesting_peer_id),
        ),
        (entity_ecf::text("step_index"), entity_ecf::text(request_id)),
        (
            entity_ecf::text("timestamp"),
            entity_ecf::integer(timestamp as i64),
        ),
    ]));
    let entity = match entity_entity::Entity::new("system/runtime/chain-error-lost", data) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(error = %e, "WB-27: rejected-marker entity build FAILED");
            return None;
        }
    };
    let marker_hash = entity.content_hash;
    let marker_path = format!(
        "/{}/system/runtime/chain-errors/rejected/{}/{}/capability_denied/{}",
        shared.peer_id.as_str(),
        chain_id_segment,
        step_index_segment,
        marker_hash.to_hex(),
    );
    match shared.content_store.put(entity) {
        Ok(h) => {
            let cascade = shared
                .pipeline
                .set_async(&marker_path, h, entity_store::ExecutionContext::default())
                .await;
            if !cascade.binding_committed {
                // §3.10.8 bind failure visibility: a marker that did not bind
                // is not named in the response.
                tracing::warn!(path = %marker_path, "WB-27: rejected-marker bind REFUSED");
                return None;
            }
            Some(marker_hash)
        }
        Err(e) => {
            // §3.10.8 bind failure visibility.
            tracing::warn!(
                path = %marker_path,
                error = %e,
                "WB-27: rejected-marker store put FAILED",
            );
            None
        }
    }
}

/// Look up the author's peer_id (base58) from envelope.included by author
/// content hash. Falls back to the hash's hex form when the identity isn't
/// in the envelope — marker is informational so a fallback is fine.
fn resolve_author_peer_id(envelope: &Envelope, author_hash: &entity_hash::Hash) -> String {
    if let Some(identity) = envelope.find_included(author_hash) {
        if let Ok(v) = ciborium::from_reader::<ciborium::Value, _>(identity.data.as_slice()) {
            if let Some(map) = v.as_map() {
                for (k, val) in map {
                    if k.as_text() == Some("peer_id") {
                        if let Some(s) = val.as_text() {
                            return s.to_string();
                        }
                    }
                }
            }
        }
    }
    author_hash.to_hex()
}

/// Extract bounds from an EXECUTE entity's data (§3.11, §5.9).
///
/// Bounds is an inline entity at the `bounds` key with type `system/bounds`
/// and data containing optional ttl, budget, chain_id, visited.
pub fn extract_bounds(execute: &entity_entity::Entity) -> Option<entity_handler::Bounds> {
    let value: ciborium::Value = ciborium::from_reader(execute.data.as_slice()).ok()?;
    let map = value.as_map()?;
    for (k, v) in map {
        if k.as_text() == Some("bounds") {
            // Bounds is an inline entity {type, data, content_hash}
            // We want the data field decoded as a map
            let bounds_map = v.as_map()?;
            // Find the data field — it's CBOR bytes containing the bounds map
            for (bk, bv) in bounds_map {
                if bk.as_text() == Some("data") {
                    let data_bytes = bv.as_bytes()?;
                    let data_value: ciborium::Value =
                        ciborium::from_reader(data_bytes.as_slice()).ok()?;
                    return decode_bounds_data(&data_value);
                }
            }
            // Fallback: maybe bounds is encoded directly as a map (not inline entity)
            return decode_bounds_data(v);
        }
    }
    None
}

fn decode_bounds_data(value: &ciborium::Value) -> Option<entity_handler::Bounds> {
    let map = value.as_map()?;
    let mut bounds = entity_handler::Bounds::default();
    for (k, v) in map {
        match k.as_text() {
            Some("ttl") => {
                if let Some(i) = v.as_integer() {
                    bounds.ttl = u64::try_from(i).ok();
                }
            }
            Some("budget") => {
                if let Some(i) = v.as_integer() {
                    bounds.budget = u64::try_from(i).ok();
                }
            }
            Some("cascade_depth") => {
                if let Some(i) = v.as_integer() {
                    bounds.cascade_depth = u64::try_from(i).ok();
                }
            }
            Some("chain_depth") => {
                // Causal continuation-advancement depth, inherited across the
                // peer boundary (PROPOSAL-CONTINUATION-BOUNDS-PROPAGATION §4;
                // the §3.11 wire field beside cascade_depth). The receiver
                // initializes its local chain from this value.
                if let Some(i) = v.as_integer() {
                    bounds.chain_depth = u64::try_from(i).ok();
                }
            }
            Some("chain_id") => {
                if let Some(s) = v.as_text() {
                    bounds.chain_id = Some(s.to_string());
                }
            }
            Some("parent_chain_id") => {
                if let Some(s) = v.as_text() {
                    bounds.parent_chain_id = Some(s.to_string());
                }
            }
            Some("visited") => {
                if let Some(arr) = v.as_array() {
                    bounds.visited = arr
                        .iter()
                        .filter_map(|x| x.as_text().map(|s| s.to_string()))
                        .collect();
                }
            }
            _ => {}
        }
    }
    Some(bounds)
}

/// Extract deliver_to from an EXECUTE entity's data (§3.2).
pub fn extract_deliver_to(execute: &entity_entity::Entity) -> Option<DeliverySpec> {
    let value: ciborium::Value = ciborium::from_reader(execute.data.as_slice()).ok()?;
    let map = value.as_map()?;
    for (k, v) in map {
        if k.as_text() == Some("deliver_to") {
            let dt_map = v.as_map()?;
            let mut uri = None;
            let mut operation = "receive".to_string(); // default per spec
            for (dk, dv) in dt_map {
                match dk.as_text() {
                    Some("uri") => uri = dv.as_text().map(|s| s.to_string()),
                    Some("operation") => {
                        if let Some(s) = dv.as_text() {
                            operation = s.to_string();
                        }
                    }
                    _ => {}
                }
            }
            if let Some(uri) = uri {
                return Some(DeliverySpec { uri, operation });
            }
        }
    }
    None
}

/// Extract deliver_token hash from an EXECUTE entity's data (INBOX spec §2.3).
pub fn extract_deliver_token(execute: &entity_entity::Entity) -> Option<entity_hash::Hash> {
    let value: ciborium::Value = ciborium::from_reader(execute.data.as_slice()).ok()?;
    let map = value.as_map()?;
    for (k, v) in map {
        if k.as_text() == Some("deliver_token") {
            let bytes = v.as_bytes()?;
            return entity_hash::Hash::from_bytes(bytes).ok();
        }
    }
    None
}

/// V7 §4.4 v7.64 dual-form policy-table consultation at handshake time.
/// Resolution order: (1) hex form `system/capability/policy/{caller_peer_hex}`,
/// (2) Base58 form `system/capability/policy/{caller_peer_id_base58}`, (3)
/// `system/capability/policy/default`. The Base58 form is the V7 §3.6
/// v7.65 lazy-canonicalization site — operator may pre-configure a policy
/// using a pasted Base58 handle before any handshake with that peer; the
/// dual-form mechanism resolves it at handshake time when the pubkey
/// becomes available.
///
/// On a Base58-form hit the handler canonicalizes the entry (writes hex,
/// deletes Base58 — V7 §3.6 v7.65 §1117: idempotent via the v7.64
/// self-healing dual-form policy machinery, whose semantic narrows to
/// legacy-decode under v7.65). The `remote_peer_id_base58` passed here is
/// the canonical-form Base58 derived from the now-known pubkey per §1.5
/// v7.65 (Ed25519 → identity-multihash).
///
/// Closeout F8: fallback segment was `*` in v7.62; renamed to the literal
/// `default` to remove the glyph collision with `*`-as-glob.
/// The policy entry the §4.4 assembly matched, and **which form matched it**.
///
/// ⛔ **The form is load-bearing twice over, and rev 10 is why.** An entry that
/// **names** the key (the hex or the §3.6 v7.65 Base58 form) is the operator's
/// decision about *this* party: it sets the handshake token's lifetime, which
/// may be none, and it is the only entry that may name a `system/validate/`
/// seam. The `default` entry names nobody — it is the fallback for every caller
/// without a more specific one — so it gets neither privilege.
pub(crate) struct MatchedPolicy {
    pub(crate) grants: Vec<entity_capability::GrantEntry>,
    /// Landed §3.6's ceiling on tokens minted under the entry, which rev 10
    /// extends from the `request` path to the handshake. `None` is *"this entry
    /// sets no lifetime"*, which for a named key means the token has no
    /// `expires_at` at all.
    pub(crate) ttl_ms: Option<u64>,
    /// ⛔ **S-15: the entry's own `expires_at`** — *"its token's `expires_at` is
    /// no later than the entry's"*. A fourth ceiling beside `ttl_ms`, and an
    /// absolute instant rather than a duration. **Bounds the mint only while
    /// `live`** — see [`handshake_mint_expiry`].
    pub(crate) expires_at: Option<u64>,
    /// `true` for the hex or Base58 form — an entry that names this key.
    pub(crate) exact: bool,
    /// ⛔ **B C-9 / revision 15 ruling 1 (F98): a DEAD entry still MATCHES.**
    /// Expired, or its `parent` expired or revoked. It contributes no grants and
    /// its `expires_at` stops bounding the mint, but it is still an entry — so
    /// it **suppresses `default`** and its `ttl_ms` still sets the lifetime.
    ///
    /// ⚠ **`false` is not the same as no entry, and that is the whole rule.**
    /// This used to be `return None`, which fell through to `default` — a
    /// revoked entry widened the token to whatever the peer-wide fallback
    /// grants, which is the opposite of what revoking it was for.
    pub(crate) live: bool,
}

/// ⛔ **An entry that cannot be READ is `Err`, never "no entry at this form"**:
/// the lookup falls through form by form, so a failed read of the hex entry
/// matched the Base58 one or `default` instead — another entry's grants, and
/// `default`'s lifetime for a key the operator named.
async fn lookup_capability_policy(
    shared: &Arc<PeerShared>,
    remote_identity_hash: &entity_hash::Hash,
    remote_peer_id_base58: &str,
) -> Result<Option<MatchedPolicy>, entity_store::StoreError> {
    let remote_hex = remote_identity_hash.to_hex();
    let by_hex = format!(
        "/{}/system/capability/policy/{}",
        shared.peer_id, remote_hex
    );
    if let Some(g) = decode_policy_grants_at(shared, &by_hex).await? {
        return Ok(Some(g));
    }
    let by_b58 = format!(
        "/{}/system/capability/policy/{}",
        shared.peer_id, remote_peer_id_base58
    );
    if let Some(g) = decode_policy_grants_at(shared, &by_b58).await? {
        // V7 §3.6 v7.65 lazy-canonicalization event: rebind under
        // canonical hex form. Idempotent + self-healing — concurrent
        // handshakes race to the same end state.
        if let Some(h) = shared.location_index.lookup(&by_b58).await? {
            // Self-healing: a rebind that did not land leaves the Base58 entry
            // in place and is retried on the next handshake, so its cascades
            // are not this lookup's answer.
            let _ = shared
                .pipeline
                .set_async(&by_hex, h, entity_store::ExecutionContext::default())
                .await;
            let _ = shared
                .pipeline
                .remove_async(&by_b58, entity_store::ExecutionContext::default())
                .await;
            tracing::debug!(
                from = %by_b58,
                to = %by_hex,
                "V7 §3.6 v7.65: canonicalized pending-canonicalization \
                 Base58-form policy entry to canonical hex form"
            );
        }
        return Ok(Some(g));
    }
    let by_default = format!(
        "/{}/system/capability/policy/{}",
        shared.peer_id,
        entity_capability::POLICY_FALLBACK_SEGMENT
    );
    Ok(decode_policy_grants_at(shared, &by_default)
        .await?
        .map(|p| MatchedPolicy { exact: false, ..p }))
}

/// Decode the entry at `path`. Returned with `exact: true`; the one `default`
/// call site overrides it, so a new lookup form cannot silently inherit the
/// named-key privileges by forgetting to set the flag.
///
/// `Ok(None)` is *no entry here* (unbound, not held, not a policy entry, or
/// one that does not decode); `Err` is an entry that could not be READ.
async fn decode_policy_grants_at(
    shared: &Arc<PeerShared>,
    path: &str,
) -> Result<Option<MatchedPolicy>, entity_store::StoreError> {
    let Some(h) = shared.location_index.lookup(path).await? else {
        return Ok(None);
    };
    let Some(entity) = shared.content_store.load(&h).await? else {
        return Ok(None);
    };
    decode_policy_entry(shared, path, &entity).await
}

/// The decode and liveness half of [`decode_policy_grants_at`], over an entry
/// already read. ⛔ **`Err` when the `minted_under` walk could not READ a link
/// or a marker** — never a dead entry (which grants nothing) nor a live one.
async fn decode_policy_entry(
    shared: &Arc<PeerShared>,
    path: &str,
    entity: &entity_entity::Entity,
) -> Result<Option<MatchedPolicy>, entity_store::StoreError> {
    if entity.entity_type != entity_types::TYPE_CAP_POLICY_ENTRY {
        return Ok(None);
    }
    let Ok(val) = ciborium::de::from_reader::<ciborium::Value, _>(entity.data.as_slice()) else {
        return Ok(None);
    };
    let Some(map) = val.as_map() else {
        return Ok(None);
    };
    let mut grants = None;
    let mut ttl_ms = None;
    let mut expires_at: Option<u64> = None;
    let mut minted_under: Option<entity_hash::Hash> = None;
    // B C-9: set `false` by either liveness test below. **Both must run** — an
    // entry can be expired *and* parent-revoked, and the flag is the same
    // either way, so neither test short-circuits the other.
    let mut live = true;
    for (k, v) in map {
        match k.as_text() {
            Some("grants") => {
                let Some(arr) = v.as_array() else {
                    return Ok(None);
                };
                let mut out = Vec::with_capacity(arr.len());
                for entry in arr {
                    let Ok(g) = entity_capability::decode_grant_entry(entry) else {
                        return Ok(None);
                    };
                    out.push(g);
                }
                grants = Some(out);
            }
            Some("ttl_ms") => ttl_ms = entity_capability::decode_ttl_ms(v),
            Some("expires_at") => {
                expires_at = v.as_integer().and_then(|i| u64::try_from(i).ok());
            }
            // B C-10: the entry's rule-3 link is `minted_under`.
            Some("minted_under") => {
                minted_under = v
                    .as_bytes()
                    .and_then(|b| entity_hash::Hash::from_bytes(b).ok());
            }
            _ => {}
        }
    }

    // ⛔ **S-15'S ENTRY-LIVENESS RULE HAS A SECOND READER AND THIS IS IT
    // `[MUST]`** (revision 14: *"A mint under an entry — **`request`, the
    // handshake, `renew`** — refuses an expired or revoked entry as no
    // entry"*).
    //
    // ⛔ **THE SWEEP IS THE FINDING, NOT THE RULE.** The rule was built in
    // `extensions/capability`'s `read_policy_entry`, which is `request`'s
    // reader — and the **handshake** has its own decoder right here, with its
    // own `MatchedPolicy`. go's
    // `s15_configure_token_revoked_entry_mints_nothing` is what found the
    // second one: *"after the configuring token was revoked, the identity's
    // handshake token still carries the entry's grant — the entry outlives the
    // token that wrote it."*
    //
    // ⭐ **This is `AGENTS.md`'s own ratified discipline landing on us again:**
    // *"A routed pointer is a starting point, not the boundary — derive the
    // boundary from the normative sentence, then sweep it."* The sentence names
    // **three** readers and we built one. The grep that would have found it in
    // the same edit: `TYPE_CAP_POLICY_ENTRY` — two decoders, two files.
    if let Some(exp) = expires_at {
        if !entity_capability::capability_validity(
            0,
            None,
            Some(exp),
            &entity_capability::Clocks::now(),
        )
        .is_valid()
        {
            tracing::debug!(
                path = %path,
                "handshake: policy entry is past its own `expires_at` — it still \
                 MATCHES and grants nothing (B C-9 / revision 15 ruling 1)"
            );
            live = false;
        }
    }
    if let Some(m) = minted_under {
        // Durable state, read ahead: a link or a marker that could not be
        // READ is `Err` (the handshake's `500 storage_error`), never dead.
        let view = entity_protocol::DurableRevocationView {
            local_peer_id: shared.peer_id.as_str(),
            content_store: shared.content_store.as_ref(),
            location_index: shared.location_index.as_ref(),
        };
        if !shared.content_store.has(&m) || view.is_revoked_async(&m).await? {
            tracing::debug!(
                path = %path,
                minted_under = %m,
                "handshake: policy entry's `minted_under` is revoked or unresolvable — \
                 it still MATCHES and grants nothing (B C-9 / revision 15 ruling 1; \
                 S-15 rule 3, B C-10)"
            );
            live = false;
        }
    }

    // ⛔ **A dead entry's grants are DROPPED, not returned and filtered
    // downstream.** The caller unions `matched.grants` into the floor without
    // re-checking liveness, so emptying here is what makes *"its grants
    // contribute nothing"* true at the only place that can see the flag.
    let grants = match (live, grants) {
        (false, _) => Vec::new(),
        (true, Some(g)) => g,
        (true, None) => return Ok(None),
    };
    Ok(Some(MatchedPolicy {
        grants,
        ttl_ms,
        expires_at,
        exact: true,
        live,
    }))
}

/// Build an EXECUTE_RESPONSE error envelope for a handshake-phase
/// failure, routing the structured inner `ProtocolError` (when present)
/// through `wire_error_code()` so the wire surface matches the V7 §4.7
/// error registry (e.g., `400 unsupported_key_type` for v7.66 §4.4
/// surface 6) rather than collapsing to the generic `default_code`
/// catch-all. `default_code` is used when the error has no registry
/// entry — a malformed `hello`, for instance.
///
/// **That residual code is `invalid_request`, and it used to be
/// `handshake_failed` (0.8.2.5).** The note 0.8.2.5 added under §4.7 says
/// flatly *"Implementations MUST NOT emit `connection_required` or
/// `handshake_failed`"* — the justification it gives is that both are "minted
/// codes in no spec code set", which is a property of the code wherever it is
/// emitted, not of the one input the note was written about. The precedent it
/// cites is `invalid_signature`, a spelling §4.7 retired everywhere rather
/// than at one site. So the sweep is the whole call-site set, not just CE-1's.
///
/// `invalid_request` is the positive rule for what is left: §4.7 defines it as
/// *"a well-formed frame whose content the responder cannot act on as a
/// request"* and §3.3 names it the default 400 code. A `hello` whose params
/// are not a hello is exactly that.
///
/// **This retired a control, and the retirement is the point rather than a
/// side effect.** `prehello_authenticate_is_invalid_nonce_on_both_transports`
/// rows 5+6 pinned this default to `handshake_failed` precisely so that
/// "fixing" a §4.7 row by relabelling the catch-all would go red. That
/// discriminator is gone — the catch-all and row 10 now share a code because
/// the ruling says they are the same class — so the rows were rewritten to
/// assert what still discriminates: the residual is `(400, invalid_request)`
/// and specifically not row 6's `(401, invalid_nonce)`, not the out-of-order
/// row's `(409, connection_sequence_error)`, and not CE-1's `(401,
/// authentication_failed)`. Written down rather than quietly dropped, per the
/// charter entry on a control a re-route can retire without touching it.
fn handshake_error_envelope(inbound: &Envelope, err: &PeerError, default_code: &str) -> Envelope {
    // D-8: the empty string, never a minted spelling. See the two sites in
    // `dispatch_request_on_session`.
    let request_id = extract_request_id(inbound).unwrap_or_default();
    let (status, code, message) = match err {
        PeerError::Protocol(pe) => (
            pe.wire_status_code(),
            pe.wire_error_code().unwrap_or(default_code).to_string(),
            pe.to_string(),
        ),
        PeerError::ConnectionError(s) | PeerError::BuildError(s) => {
            (STATUS_BAD_REQUEST, default_code.to_string(), s.clone())
        }
        PeerError::Storage(e) => {
            let (status, code) = entity_handler::store_refusal(e);
            (status, code.to_string(), e.to_string())
        }
        // ⚠ **§4.0 step 3's two dispositions are CALLER-side facts and cannot
        // reach here**, and the arm is written out rather than swept into a
        // `_ =>` so that saying so is a decision somebody made. This function
        // builds the refusal *this* peer sends for a handshake it would not
        // complete; `NotAdmitted` / `ConnectionBroken` are what a request of
        // OURS learns when a session ended under it, with nobody left to
        // answer. Mapped to the 503 family for honesty if one ever does
        // arrive — never to a `400`, which would blame the caller's bytes for
        // a session that ended.
        PeerError::NotAdmitted(s) | PeerError::ConnectionBroken(s) => (
            entity_handler::STATUS_UNAVAILABLE,
            "service_unavailable".to_string(),
            s.clone(),
        ),
        // Caller-side too: OUR outbound dispatch refused before sending. It
        // cannot arise building a handshake refusal; if it ever does, it is an
        // authority failure, not the caller's bytes.
        PeerError::NoOriginatingAuthority(s) => {
            (STATUS_FORBIDDEN, "capability_denied".to_string(), s.clone())
        }
        // This peer could mint no unrevoked token: its failure, §3.3's `500`.
        PeerError::NoUnrevokedCandidate => (
            STATUS_INTERNAL_ERROR,
            "internal_error".to_string(),
            err.to_string(),
        ),
    };
    build_error_response(&request_id, status, &code, &message)
        .unwrap_or_else(|_| Envelope::new(inbound.root.clone()))
}

/// Extract request_id from an EXECUTE entity's data (best-effort).
fn extract_request_id(envelope: &Envelope) -> Option<String> {
    let value: ciborium::Value = ciborium::from_reader(envelope.root.data.as_slice()).ok()?;
    let map = value.as_map()?;
    for (k, v) in map {
        if k.as_text() == Some("request_id") {
            return v.as_text().map(|s| s.to_string());
        }
    }
    None
}

#[cfg(test)]
mod reentry_grant_tests {
    use super::*;
    use entity_crypto::{IdentityKeypair, Keypair};

    const FMT: u8 = 0x00;

    fn kp(seed: u8) -> IdentityKeypair {
        IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32]))
    }

    fn identity_hash(kp: &IdentityKeypair) -> entity_hash::Hash {
        kp.peer_entity().unwrap().content_hash
    }

    /// These four are acceptance-side (signature) tests, so the grant *set* is
    /// not what they measure — the floor stands in for whatever
    /// `assemble_inbound_grants` would return on a live dialer. The Contents
    /// ruling is measured on the wire instead, by
    /// `test_s65_reciprocal_grant_is_the_assembled_inbound_grant`.
    fn grant_from(dialer: &IdentityKeypair, grantee: entity_hash::Hash) -> Envelope {
        crate::remote::tests::build_reentry_grant_envelope(
            dialer,
            grantee,
            FMT,
            crate::connection::InboundGrant {
                grants: entity_capability::default_connection_grants(),
                expires_at: Some(
                    entity_capability::wall_clock_ms() + entity_capability::HANDSHAKE_TOKEN_TTL_MS,
                ),
            },
        )
        .unwrap()
    }

    fn cap_of(envelope: &Envelope) -> entity_entity::Entity {
        envelope
            .included
            .values()
            .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
            .expect("grant carries its capability")
            .clone()
    }

    /// The producer's own frame satisfies the acceptance check — the pin that
    /// keeps `build_reentry_grant_envelope` and this verifier from drifting
    /// apart (they are the two halves of one cross-peer contract, and only a
    /// test that runs both catches a divergence before a live channel does).
    #[test]
    fn a_well_formed_grant_passes_acceptance() {
        let dialer = kp(70);
        let acceptor = kp(71);
        let envelope = grant_from(&dialer, identity_hash(&acceptor));
        let cap = cap_of(&envelope);
        assert!(verify_grant_signature(&envelope, &cap, identity_hash(&dialer)).is_ok());
    }

    /// A grant whose signature was stripped is refused at acceptance instead of
    /// being installed and failing `403 missing_signature` at first originate.
    #[test]
    fn a_grant_stripped_of_its_signature_is_refused() {
        let dialer = kp(72);
        let acceptor = kp(73);
        let mut envelope = grant_from(&dialer, identity_hash(&acceptor));
        let cap = cap_of(&envelope);
        envelope
            .included
            .retain(|_, e| e.entity_type != entity_entity::TYPE_SIGNATURE);
        assert!(verify_grant_signature(&envelope, &cap, identity_hash(&dialer)).is_err());
    }

    /// A signature that is well-formed and correctly targeted but signs under a
    /// key that is not the granter's does not verify. This is the case the
    /// structural checks (hash validation, granter == the authenticated peer)
    /// cannot see: the cap names the right granter and the signature names the
    /// right target — only the cryptography disagrees.
    #[test]
    fn a_grant_signed_by_someone_else_is_refused() {
        let dialer = kp(74);
        let acceptor = kp(75);
        let impostor = kp(76);
        let envelope = grant_from(&dialer, identity_hash(&acceptor));
        let cap = cap_of(&envelope);

        // Re-sign the same cap with the impostor's key, still claiming the
        // dialer as `signer` — the shape a forged grant would take.
        let sig_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("signature"),
                entity_ecf::Value::Bytes(impostor.sign(&cap.content_hash.to_bytes())),
            ),
            (
                entity_ecf::text("signer"),
                entity_ecf::Value::Bytes(identity_hash(&dialer).to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("target"),
                entity_ecf::Value::Bytes(cap.content_hash.to_bytes().to_vec()),
            ),
        ]));
        let forged =
            entity_entity::Entity::new_with_format(entity_entity::TYPE_SIGNATURE, sig_data, FMT)
                .unwrap();
        let mut forged_envelope = envelope.clone();
        forged_envelope
            .included
            .retain(|_, e| e.entity_type != entity_entity::TYPE_SIGNATURE);
        forged_envelope.include(forged);

        assert!(verify_grant_signature(&forged_envelope, &cap, identity_hash(&dialer)).is_err());
    }

    /// A grant from a peer other than the one we authenticated fails the signer
    /// leg — the local mirror of the `granter == connected peer` structural
    /// check, at the signature level.
    #[test]
    fn a_grant_attributed_to_another_peer_is_refused() {
        let dialer = kp(77);
        let acceptor = kp(78);
        let stranger = kp(79);
        let envelope = grant_from(&dialer, identity_hash(&acceptor));
        let cap = cap_of(&envelope);
        assert!(verify_grant_signature(&envelope, &cap, identity_hash(&stranger)).is_err());
    }

    /// ⛔ **F159 at grant acceptance — a FIFTH site, beyond the four arch's
    /// ruling names** (`0.8.3.29`).
    ///
    /// This leg looked the signature up by **target alone** and then compared
    /// the signer, so one planted signature over the reciprocal capability
    /// made this peer reject a grant its counterpart had issued correctly.
    /// ⚠ **The symptom is not a refusal anybody reads**: the handshake
    /// completes and the session simply carries no authority, so the next
    /// request fails `403` somewhere else entirely.
    ///
    /// Two decoy shapes, as F159 requires: one by a stranger (defeats a
    /// by-target lookup), one naming the granter with bytes that verify
    /// against nothing (defeats a by-signer lookup). Both land below the
    /// genuine signature in `BTreeMap` order often enough that the row asserts
    /// it rather than hoping — see the `f159_*` suite in `core/protocol`.
    #[test]
    fn a_grant_with_decoy_signatures_over_it_is_still_accepted() {
        let dialer = kp(80);
        let acceptor = kp(81);
        let stranger = kp(82);
        let envelope = grant_from(&dialer, identity_hash(&acceptor));
        let cap = cap_of(&envelope);
        let granter = identity_hash(&dialer);

        let mut with_decoys = envelope.clone();
        for salt in 0u8..16 {
            // (a) a stranger's genuine signature over the same target.
            let by_stranger = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("signature"),
                    entity_ecf::Value::Bytes(stranger.sign(&cap.content_hash.to_bytes())),
                ),
                (
                    entity_ecf::text("signer"),
                    entity_ecf::Value::Bytes(identity_hash(&stranger).to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("target"),
                    entity_ecf::Value::Bytes(cap.content_hash.to_bytes().to_vec()),
                ),
            ]));
            // (b) junk naming the real granter.
            let mut junk = vec![0x5au8; 64];
            junk[0] = salt;
            let naming_granter = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("signature"),
                    entity_ecf::Value::Bytes(junk),
                ),
                (
                    entity_ecf::text("signer"),
                    entity_ecf::Value::Bytes(granter.to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("target"),
                    entity_ecf::Value::Bytes(cap.content_hash.to_bytes().to_vec()),
                ),
            ]));
            if salt == 0 {
                with_decoys.include(
                    entity_entity::Entity::new_with_format(
                        entity_entity::TYPE_SIGNATURE,
                        by_stranger,
                        FMT,
                    )
                    .unwrap(),
                );
            }
            with_decoys.include(
                entity_entity::Entity::new_with_format(
                    entity_entity::TYPE_SIGNATURE,
                    naming_granter,
                    FMT,
                )
                .unwrap(),
            );
        }

        assert!(
            verify_grant_signature(&with_decoys, &cap, granter).is_ok(),
            "F159: any signature over the capability by its granter that verifies \
             suffices. A first-match lookup refuses a correctly issued grant here, and \
             the refusal is silent — the session establishes with no authority."
        );
    }

    /// ⛔ **A ROW THAT CALLS THE CHECKED FUNCTION DIRECTLY CANNOT WITNESS THE
    /// CALL SITE** (`AGENTS.md`, earned last session on R-1). The four rows
    /// above drive `verify_grant_signature`; the defect below is in **which
    /// entity reaches it**, so these two drive `accept_reentry_grant` and
    /// assert on what lands on the endpoint — the only thing this frame
    /// produces that nothing else does.
    #[derive(Default)]
    struct RecordingEndpoint {
        installed: std::sync::Mutex<Option<entity_entity::Entity>>,
        proof: std::sync::Mutex<HashMap<entity_hash::Hash, entity_entity::Entity>>,
    }

    impl crate::remote::RemoteEndpoint for RecordingEndpoint {
        fn active_hash_format(&self) -> u8 {
            entity_hash::default_hash_format()
        }
        fn remote_peer_id(&self) -> &str {
            "recording"
        }
        fn remote_identity_hash(&self) -> entity_hash::Hash {
            entity_hash::Hash::compute("system/peer", b"recording")
        }
        fn capability(&self) -> &entity_entity::Entity {
            unreachable!("acceptance installs an originating cap; it reads none")
        }
        fn set_originating_capability(
            &self,
            cap: entity_entity::Entity,
            proof: HashMap<entity_hash::Hash, entity_entity::Entity>,
        ) {
            *self.installed.lock().unwrap() = Some(cap);
            *self.proof.lock().unwrap() = proof;
        }
        fn auth_included(&self) -> &HashMap<entity_hash::Hash, entity_entity::Entity> {
            unreachable!("not dispatched through in these rows")
        }
        fn next_request_id(&self) -> String {
            "req-recording".to_string()
        }
        fn transport_type(&self) -> &'static str {
            "recording"
        }
        fn dispatch_raw<'a>(
            &'a self,
            _request_id: String,
            _frame: Vec<u8>,
        ) -> crate::remote::DispatchFuture<'a> {
            Box::pin(async { Err(crate::PeerError::ConnectionError("recording".into())) })
        }
    }

    /// A well-formed capability token by a granter who is **not** the peer we
    /// authenticated, built to sort BELOW `below` in content-hash order so it
    /// is what a first match over `included` returns. `created_at` is the
    /// search space; sixteen tries has always been enough, and the row asserts
    /// the precondition rather than hoping for it.
    fn decoy_cap_sorting_below(
        impostor: &IdentityKeypair,
        grantee: entity_hash::Hash,
        below: entity_hash::Hash,
    ) -> entity_entity::Entity {
        let impostor_identity = impostor.peer_entity().unwrap();
        for nonce in 0u64..4096 {
            let token = entity_capability::CapabilityToken {
                minted_under: None,
                grants: entity_capability::default_connection_grants(),
                granter: entity_capability::Granter::Single(impostor_identity.content_hash),
                grantee,
                parent: None,
                created_at: 1_700_000_000_000 + nonce,
                expires_at: None,
                not_before: None,
                delegation_caveats: None,
                nonce: None,
            };
            let entity = token.to_entity_with_format(FMT).unwrap();
            if entity.content_hash < below {
                return entity;
            }
        }
        panic!("no decoy sorted below the honest cap in 4096 tries");
    }

    /// ⛔ **F160's THIRD SPELLING — THE CAP IS THE ONE THE ROOT NAMES** (go
    /// `-20-a` §2–§3, R-20-1; the same line go removed from `AcceptReentryGrant`
    /// and py still has).
    ///
    /// `included` is outside anything the author signed, and ours is a
    /// `BTreeMap` iterated in content-hash order — so a planted token that
    /// sorts first is chosen **deterministically**, not half the time as in a
    /// randomised-map language. It then fails the granter leg, and the honest
    /// grant goes down with it: the acceptor keeps no originating authority
    /// and the symptom appears later, somewhere else, as a `403`.
    #[test]
    fn the_reentry_cap_installed_is_the_one_the_root_names_not_the_first_in_included() {
        let dialer = kp(83);
        let acceptor = kp(84);
        let impostor = kp(85);
        let mut envelope = grant_from(&dialer, identity_hash(&acceptor));
        let honest = crate::remote::reentry_grant_cap(&envelope).expect("the root names its cap");

        let decoy =
            decoy_cap_sorting_below(&impostor, identity_hash(&acceptor), honest.content_hash);
        envelope.include(decoy.clone());

        // The precondition, asserted and not hoped for: the expression this
        // fix deleted returns the decoy on this input.
        assert_eq!(
            envelope
                .included
                .values()
                .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
                .unwrap()
                .content_hash,
            decoy.content_hash,
            "the planted token sorts first, so a by-type first match picks it"
        );

        let recorder = Arc::new(RecordingEndpoint::default());
        let endpoint: Arc<dyn crate::remote::RemoteEndpoint> = recorder.clone();
        accept_reentry_grant(
            &envelope,
            dialer.peer_id().as_str(),
            identity_hash(&dialer),
            Some(&endpoint),
        );

        let installed = recorder.installed.lock().unwrap().clone();
        assert_eq!(
            installed.map(|c| c.content_hash),
            Some(honest.content_hash),
            "the root named the honest cap, so that is what is installed — picking by \
             type out of `included` installs nothing at all here, because the decoy \
             fails the granter leg and takes the grant with it"
        );
    }

    /// The other half of the same rule: **a root that names no capability is
    /// refused, and nothing is picked out of `included` in its place.** Before
    /// the fix this frame installed the honest cap purely because it was in
    /// the map — an authority accepted from a frame whose author never named
    /// it.
    #[test]
    fn a_reentry_grant_whose_root_names_no_cap_installs_nothing() {
        let dialer = kp(86);
        let acceptor = kp(87);
        let source = grant_from(&dialer, identity_hash(&acceptor));

        // Same supporting set, a root whose `params` is not a capability.
        let not_a_cap = entity_entity::Entity::new_with_format(
            "system/peer-id",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
            FMT,
        )
        .unwrap();
        let exec = entity_protocol::build_connect_execute(
            "connect-reentry-grant",
            "reentry-grant",
            &not_a_cap,
            entity_hash::default_hash_format(),
        )
        .unwrap();
        let mut envelope = Envelope::new(exec);
        for e in source.included.values() {
            envelope.include(e.clone());
        }
        assert!(
            envelope
                .included
                .values()
                .any(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN),
            "the precondition: a perfectly good cap IS in `included`"
        );

        let recorder = Arc::new(RecordingEndpoint::default());
        let endpoint: Arc<dyn crate::remote::RemoteEndpoint> = recorder.clone();
        accept_reentry_grant(
            &envelope,
            dialer.peer_id().as_str(),
            identity_hash(&dialer),
            Some(&endpoint),
        );

        assert!(
            recorder.installed.lock().unwrap().is_none(),
            "nothing is picked out of `included` in place of what the root did not name"
        );
    }
}

#[cfg(test)]
mod marker_injection_tests {
    // Test code keeps the index's synchronous reads and writes, which step 5 keeps.
    #![allow(clippy::disallowed_methods)]
    use super::*;

    /// Ruling 13 / the `security.marker_path_injection_contained` probe.
    ///
    /// Go found a tree node literally named `..` in Rust's marker tree, put
    /// there by an unauthorized peer, and confirmed it with `probe-peer`
    /// before reporting
    /// (`entity-core-go` `docs/validation/reports/`
    /// `2026-07-16-marker-path-injection-cohort.md`). This drives the same
    /// shape at the binding site.
    ///
    /// What makes this sharp rather than an input-validation nit: the
    /// rejected marker is bound BECAUSE the sender's cap check failed, so an
    /// unauthorized caller reaches this site by construction. No capability
    /// is required to choose where the entity lands.
    ///
    /// The escape is NOT the leading-`../` form `clean_path` rejects — these
    /// values land in the MIDDLE of the path, where a normalizer resolves the
    /// interior `..` and walks the marker back OUT of the sink. So the
    /// assertion is on the CLEANED path: `sink/{X}/..` is inside the sink by
    /// string prefix while naming somewhere else.
    #[tokio::test]
    async fn rejected_marker_contains_wire_supplied_coordinates() {
        let peer = crate::PeerBuilder::new()
            .keypair(entity_crypto::Keypair::from_seed([0x9c; 32]))
            .build()
            .unwrap();
        let shared = peer.shared();
        let local_pid = shared.peer_id.as_str().to_string();

        // The probe's exact hostile values, in both wire-supplied coordinates.
        let hostile = "../../../../authority/keys";
        let bounds_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("chain_id"),
            entity_ecf::text(hostile),
        )]));
        let bounds_entity =
            entity_entity::Entity::new("system/execution-bounds", bounds_data).unwrap();
        let execute_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("bounds"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("data"),
                    entity_ecf::Value::Bytes(bounds_entity.data.clone()),
                ),
                (
                    entity_ecf::text("type"),
                    entity_ecf::text("system/execution-bounds"),
                ),
            ]),
        )]));
        let root = entity_entity::Entity::new("system/execute", execute_data).unwrap();
        let envelope = Envelope::new(root);
        let author = entity_hash::Hash::compute("test", b"unauthorized-peer");

        let bound = try_bind_rejected_marker(
            &shared,
            &envelope,
            hostile, // request_id -> {step_index}
            &author,
            "system/capability",
        )
        .await;
        assert!(bound.is_some(), "a chain dispatch's 403 MUST bind a marker");

        let sink = format!("/{}/system/runtime/chain-errors/", local_pid);
        let paths: Vec<String> = shared
            .location_index
            .list(&sink)
            .into_iter()
            .map(|e| e.path)
            .collect();
        assert_eq!(paths.len(), 1, "expected exactly one marker: {:?}", paths);

        // The load-bearing assertion: contained under CLEANING, not merely
        // prefixed. Pre-fix this bound at `.../rejected/../../../../authority/keys/...`,
        // which cleans out of the sink entirely.
        let cleaned = EntityUri::clean_path(&paths[0]);
        assert!(
            cleaned.starts_with(&sink),
            "MARKER PATH INJECTION: a wire-supplied coordinate escaped the \
             chain-errors sink.\n  bound at:    {}\n  resolves to: {}",
            paths[0],
            cleaned,
        );
        // And no node named `..` anywhere in it — the shape probe-peer sees.
        assert!(
            !cleaned.split('/').any(|seg| seg == ".." || seg == "."),
            "a dot token survived as a path segment: {}",
            cleaned,
        );

        // Round-2 ruling 1: the hostile coordinates COLLAPSE to their
        // per-coordinate sentinels rather than hashing to a fresh node each.
        assert!(
            cleaned.contains(entity_entity::SENTINEL_UNSPECIFIED_CHAIN_ID),
            "hostile chain_id must collapse to its sentinel: {cleaned}"
        );
        assert!(
            cleaned.contains(entity_entity::SENTINEL_UNSPECIFIED_STEP_INDEX),
            "hostile step_index must collapse to its sentinel: {cleaned}"
        );

        // Round-2 ruling 2, and the reason collapsing is lossless: the BODY
        // recovers what the path collapsed. Without this the operator reading
        // the marker that exists to observe a hostile failure cannot answer
        // "what did the attacker send?" — which is exactly the one-way loss
        // that got the hashing rule reversed.
        let marker = shared
            .content_store
            .load(&bound.unwrap())
            .await
            .unwrap()
            .expect("marker entity missing from the store");
        let body: ciborium::Value = ciborium::from_reader(marker.data.as_slice()).unwrap();
        let field = |key: &str| -> Option<String> {
            match &body {
                ciborium::Value::Map(m) => m.iter().find_map(|(k, v)| match (k, v) {
                    (ciborium::Value::Text(t), ciborium::Value::Text(s)) if t == key => {
                        Some(s.clone())
                    }
                    _ => None,
                }),
                _ => None,
            }
        };
        assert_eq!(
            field("chain_id").as_deref(),
            Some(hostile),
            "the body MUST carry the original chain_id verbatim"
        );
        assert_eq!(
            field("step_index").as_deref(),
            Some(hostile),
            "the body MUST carry the original step_index (request id) verbatim"
        );

        // §3.10.6's registry, asserted as a set. The registry exists so that
        // equivalent markers hash-equal cross-impl; a field renamed here
        // silently breaks the §3.10.4 mirror-pointer walk against Go and
        // Python, and NO same-seat test would notice — every seat only ever
        // reads its own markers. Go shipped four divergent names for exactly
        // that reason. This is the assertion that would have caught it.
        let names: std::collections::BTreeSet<String> = match &body {
            ciborium::Value::Map(m) => m
                .iter()
                .filter_map(|(k, _)| match k {
                    ciborium::Value::Text(t) => Some(t.clone()),
                    _ => None,
                })
                .collect(),
            _ => panic!("marker body is not a CBOR map"),
        };
        let reserved: std::collections::BTreeSet<String> = [
            // Reserved across both kinds.
            "reason",
            "timestamp",
            "chain_id",
            "step_index",
            // Reserved on the `rejected` kind.
            "requesting_peer_id",
            "attempted_uri",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            names, reserved,
            "rejected-marker body drifted from the §3.10.6 registry"
        );
    }
}

#[cfg(test)]
mod handler_grant_persisted_chain_tests {
    use super::*;

    /// ⛔ **`-41-C` F9 DRAFT 5: the dispatch check of a grant carrying
    /// `minted_under` re-reads the PERSISTED CHAIN's mutable facts** — every
    /// link's validity interval and the root's issuance record, besides
    /// revocation. This read only the `minted_under` link's own interval, so a
    /// handler outlived an expired ancestor and a dropped root record. Driven
    /// through `load_local_handler_grant`, the reads, over a peer's store: a
    /// row on the judge alone could not see what the loader never read.
    /// **Control:** a live, recorded chain admits the grant.
    ///
    /// ⛔ **The fourth arm is a RE-TAKEN row** (go `-20-c` §3 item 4): a held
    /// `minted_under` that does not DECODE refuses the grant, never passes
    /// unjudged. It drove `judge_local_handler_grant` with the link in hand;
    /// that judgment now lives in `entity_protocol::persisted_chain_async`,
    /// so the row drives the read.
    #[tokio::test]
    async fn a_minted_under_grant_re_reads_every_link_and_the_root_record() {
        let kp = entity_crypto::Keypair::from_seed([0x5e; 32]);
        let now = entity_capability::wall_clock_ms();
        for (label, root_expires, record, garble, want) in [
            ("CONTROL", None, true, false, None),
            (
                "an expired root above `minted_under`",
                // An hour past: beyond the skew tolerance S.
                Some(now - 3_600_000),
                true,
                false,
                Some(GrantRefusal::ParentExpired),
            ),
            (
                "a root whose issuance record was dropped",
                None,
                false,
                false,
                Some(GrantRefusal::RootUnrecorded),
            ),
            (
                "a `minted_under` link that does not decode",
                None,
                true,
                true,
                Some(GrantRefusal::ParentRevoked),
            ),
        ] {
            let peer = crate::PeerBuilder::new()
                .keypair(entity_crypto::Keypair::from_seed([0x5e; 32]))
                .build()
                .unwrap();
            let shared = peer.shared();
            let pid = shared.peer_id.as_str().to_string();
            let identity = shared.identity_hash;
            let token = |parent: Option<entity_hash::Hash>,
                         minted_under: Option<entity_hash::Hash>,
                         expires_at: Option<u64>| {
                entity_capability::CapabilityToken {
                    minted_under,
                    grants: vec![],
                    granter: entity_capability::Granter::Single(identity),
                    grantee: identity,
                    parent,
                    created_at: now - 7_200_000,
                    expires_at,
                    not_before: None,
                    delegation_caveats: None,
                    nonce: None,
                }
                .to_entity()
                .unwrap()
            };
            let root = token(None, None, root_expires);
            let link = if garble {
                // A map with no `granter`: held, and not a token.
                entity_entity::Entity::new("system/capability/token", vec![0xa0]).unwrap()
            } else {
                token(Some(root.content_hash), None, None)
            };
            let grant = token(None, Some(link.content_hash), None);
            let sig = entity_types::SignatureData {
                target: grant.content_hash,
                signer: identity,
                signature: kp.sign(&grant.content_hash.to_bytes()).to_vec(),
            }
            .to_entity()
            .unwrap();
            if record {
                entity_handler::record_issuance_async(
                    &pid,
                    &root,
                    shared.content_store.as_ref(),
                    shared.pipeline.as_ref(),
                )
                .await
                .unwrap();
            } else {
                shared.content_store.put(root.clone()).unwrap();
            }
            shared.content_store.put(link.clone()).unwrap();
            let gh = shared.content_store.put(grant.clone()).unwrap();
            let bound = shared
                .pipeline
                .set_async(
                    &handler_grant_path(&pid, "app/f9"),
                    gh,
                    entity_store::EmitContext::default(),
                )
                .await;
            entity_handler::refused_as_store_error(&bound, "the grant binds").unwrap();
            // The grant's signature, through `keep` — the one road to a §3.5
            // pointer (`signature_bind_sites.rs`), its target now held.
            let local_identity = shared.content_store.load(&identity).await.unwrap().unwrap();
            entity_handler::keep_with_identity_async(
                &sig,
                &local_identity,
                shared.content_store.as_ref(),
                shared.pipeline.as_ref(),
                &shared.retentions,
            )
            .await
            .expect("the grant's signature is kept");

            let (admitted, _, refusal) = load_local_handler_grant(
                "app/f9",
                shared.location_index.as_ref(),
                shared.content_store.as_ref(),
                &pid,
                identity,
                entity_crypto::KeyType::Ed25519,
                &kp.public_key_bytes(),
            )
            .await
            .unwrap();
            match want {
                None => assert!(admitted.is_some(), "{label}: refused {refusal:?}"),
                Some(w) => {
                    assert!(admitted.is_none(), "{label}: admitted");
                    assert_eq!(refusal, w, "{label}");
                    assert_eq!(refusal.code(), "permission_denied", "{label}");
                }
            }
        }
    }
}

#[cfg(test)]
mod pre_establishment_ladder_tests {
    use super::*;

    // ⛔ **§6.5's pre-establishment ladder is ORDERED and the order is
    // wire-observable** (0.8.3.24 — P-5):
    //
    // ```text
    // +- path fails validate_absolute_path (§5.4) → 400 invalid_path
    // +- foreign namespace (§1.4)                 → 400 invalid_request
    // +- otherwise                                → 401 authentication_failed
    // ```
    //
    // ⚠ **Both of go's P-5 reds were ONE missing rung answered from the wrong
    // one**, which is why they are gated together here rather than as two
    // unrelated codes: `pre_establishment_execute_refusal` had rungs 2 and 3
    // and no rung 1, so a non-canonical peer segment fell to rung 2 (`400
    // invalid_request`) and a non-peer first segment fell all the way to rung 3
    // (`401 authentication_failed`). An input that fails two rungs is answered
    // by the first, so a fix that adds rung 1 *below* the namespace check
    // leaves red #1 red while looking correct — the `ordered` row is the one
    // that catches that.
    //
    // ⚠ **The shape/form gap is why these presented as namespace and auth
    // errors rather than as path errors.** `EntityUri::is_peer_id` accepts any
    // 46 Base58 characters, so a non-canonical spelling passes it and
    // `extract_peer` returns it as a *foreign* peer; only §1.5's form table
    // (`entity_crypto::check_path_peer_id_form`) rejects it. A test that varied
    // only well-formed peer-ids could never have found this.

    /// `A_SHA` — the SHA-256 spelling of an Ed25519 key, pinned in
    /// `core/capability`. 46 Base58 characters, so `is_peer_id` accepts it on
    /// shape; §1.5 rejects it on form.
    const NON_CANONICAL_PEER: &str = "2KMCSpFu3JwJeo1rPZ5gvGjLZjGtquTFT962uonUEUinA7";

    fn execute_envelope(uri: &str) -> Envelope {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("operation"), entity_ecf::text("get")),
            (entity_ecf::text("request_id"), entity_ecf::text("rid-1")),
            (entity_ecf::text("uri"), entity_ecf::text(uri)),
        ]));
        Envelope::new(
            entity_entity::Entity::new(entity_types::TYPE_EXECUTE, data).expect("execute entity"),
        )
    }

    /// `(status, code)` of the refusal, or `None` when the frame is passed
    /// through (our own connect surface).
    ///
    /// Reads the code off the error entity's own `data`, via
    /// `parse_execute_response` — the `result` field is typed `core/entity` so
    /// it carries the `{type, data, content_hash}` wrapper, and the `code` lives
    /// inside that `data` rather than beside `status`.
    fn refusal(uri: &str, local_pid: &str) -> Option<(u32, String)> {
        let env = pre_establishment_execute_refusal(&execute_envelope(uri), local_pid)?;
        let parsed = entity_protocol::parse_execute_response(&env).expect("response parses");
        let value: ciborium::Value =
            ciborium::from_reader(parsed.result.data.as_slice()).unwrap_or(ciborium::Value::Null);
        let code = value
            .as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("code")))
            .and_then(|(_, v)| v.as_text())
            .unwrap_or_default()
            .to_string();
        Some((parsed.status, code))
    }

    fn local() -> String {
        entity_crypto::Keypair::from_seed([0x5a; 32])
            .peer_id()
            .to_string()
    }

    /// ⛔ **Rung 1 — go's red #2**: a first segment that is not a peer-id at all
    /// is `400 invalid_path`, not the `401 authentication_failed` it used to
    /// fall through to.
    #[test]
    fn a_non_peer_first_segment_is_invalid_path_not_401() {
        let pid = local();
        for uri in [
            "/notapeer/system/tree",
            "/x/system/tree",
            "entity:///system/tree",
        ] {
            let got = refusal(uri, &pid);
            assert_eq!(
                got.as_ref().map(|(s, c)| (*s, c.as_str())),
                Some((400, "invalid_path")),
                "{uri}: §6.5 rung 1 — a first segment that is not a peer-id fails \
                 validate_absolute_path. Got {got:?}"
            );
        }
    }

    /// ⛔ **Rung 1 — go's red #1**: a peer segment that decodes as a peer-id in
    /// a form §1.5 does not admit is `400 invalid_path`, not the `400
    /// invalid_request` rung 2 was answering.
    #[test]
    fn a_non_canonical_peer_segment_is_invalid_path_not_invalid_request() {
        let pid = local();
        for uri in [
            format!("/{NON_CANONICAL_PEER}/system/tree"),
            format!("entity://{NON_CANONICAL_PEER}/system/tree"),
        ] {
            let got = refusal(&uri, &pid);
            assert_eq!(
                got.as_ref().map(|(s, c)| (*s, c.as_str())),
                Some((400, "invalid_path")),
                "{uri}: §1.5 — 'as the first segment of an absolute path … it fails \
                 validate_absolute_path (§5.4), 400 invalid_path'. `is_peer_id` accepts \
                 this on SHAPE, so rung 2 claimed it as a foreign namespace. Got {got:?}"
            );
        }
    }

    /// ⭐ **The ORDER, which is the property a per-code fix does not give.** A
    /// well-formed foreign peer-id reaches rung 2 and a non-canonical one does
    /// not — so rung 1 is genuinely above rung 2 rather than merely present.
    #[test]
    fn rung_one_precedes_rung_two_and_rung_two_still_fires() {
        let pid = local();
        let foreign = entity_crypto::Keypair::from_seed([0x77; 32])
            .peer_id()
            .to_string();

        assert_eq!(
            refusal(&format!("/{foreign}/system/tree"), &pid)
                .as_ref()
                .map(|(s, c)| (*s, c.as_str())),
            Some((400, "invalid_request")),
            "rung 2 still fires for a WELL-FORMED foreign namespace — if this became \
             `invalid_path`, rung 1 would be over-firing and the §1.4 gate would be dead"
        );
        assert_eq!(
            refusal(&format!("/{NON_CANONICAL_PEER}/system/tree"), &pid)
                .as_ref()
                .map(|(s, c)| (*s, c.as_str())),
            Some((400, "invalid_path")),
            "and the non-canonical one is answered by rung 1, above it"
        );
    }

    /// Rung 3 survives: a well-formed local address on a non-connect path is
    /// still `401 authentication_failed`. Without this the two rows above pass
    /// for a peer that answers `invalid_path` to everything.
    #[test]
    fn rung_three_still_answers_401_for_a_well_formed_local_address() {
        let pid = local();
        for uri in [
            format!("/{pid}/system/tree"),
            "system/tree".to_string(),
            format!("entity://{pid}/system/tree"),
        ] {
            let got = refusal(&uri, &pid);
            assert_eq!(
                got.as_ref().map(|(s, c)| (*s, c.as_str())),
                Some((401, "authentication_failed")),
                "{uri}: rung 3 — addressed to us, well-formed, non-connect, no handshake. \
                 Got {got:?}"
            );
        }
    }

    /// ⛔ **And our own connect surface is still passed through**, which rung 1
    /// must not swallow: §4.2 makes `system/protocol/connect` reachable in any
    /// connection state, and if this returned a refusal no peer could ever
    /// handshake. The positive control for the whole file.
    #[test]
    fn our_own_connect_surface_is_never_refused_here() {
        let pid = local();
        for uri in [
            format!("/{pid}/system/protocol/connect"),
            "system/protocol/connect".to_string(),
            format!("entity://{pid}/system/protocol/connect"),
        ] {
            assert!(
                pre_establishment_execute_refusal(&execute_envelope(&uri), &pid).is_none(),
                "{uri}: our own connect surface MUST pass through — a refusal here makes \
                 the peer unreachable"
            );
        }
    }

    /// A FOREIGN-qualified connect URI is still refused, and that is a security
    /// property rather than a code preference: `extract_handler_path` drops the
    /// authority and `qualify_path` re-attaches ours, so without a check that
    /// reads the authority this frame reads as our own connect surface.
    #[test]
    fn a_foreign_qualified_connect_uri_is_still_refused() {
        let pid = local();
        let foreign = entity_crypto::Keypair::from_seed([0x77; 32])
            .peer_id()
            .to_string();
        let got = refusal(&format!("entity://{foreign}/system/protocol/connect"), &pid);
        assert_eq!(
            got.as_ref().map(|(s, c)| (*s, c.as_str())),
            Some((400, "invalid_request")),
            "a foreign-qualified connect URI is refused as an address, not served as our \
             own connect surface. Got {got:?}"
        );
    }
}

#[cfg(test)]
mod revision_15_and_b_c9_tests {
    use super::*;

    fn entry(
        ttl_ms: Option<u64>,
        expires_at: Option<u64>,
        exact: bool,
        live: bool,
    ) -> MatchedPolicy {
        MatchedPolicy {
            grants: Vec::new(),
            ttl_ms,
            expires_at,
            exact,
            live,
        }
    }

    /// ⛔ **Revision 15 ruling 2 / keystone F99: the executing handler's own
    /// grant refuses `permission_denied`, whatever failed about it.**
    ///
    /// go's row: *"after the registering token was revoked the handler answered
    /// 403/`capability_revoked`, want 403 `permission_denied` (§6.8: the
    /// handler's own grant failed)."* ⚠ **Nothing in this tree went red when
    /// that code was wrong** — `GrantRefusal::code` had no test at all, and the
    /// split it carried was deliberate (`b3a8b45`, for K-38), so a reader could
    /// not tell the intended value from the stale one. This is that test.
    #[test]
    fn a_handler_grant_refusal_is_permission_denied_whichever_half_failed() {
        for refusal in [
            GrantRefusal::Structural,
            GrantRefusal::ParentRevoked,
            GrantRefusal::ParentExpired,
            GrantRefusal::RootUnrecorded,
        ] {
            assert_eq!(
                refusal.code(),
                "permission_denied",
                "§6.6 item 2 splits the two 403 codes by WHOSE authority failed, and \
                 every arm of {refusal:?} is the executing handler's OWN grant \
                 (revision 15 ruling 2 / F99). The parent-link codes belong to the \
                 CALLER's presented chain, which is a different function — do not \
                 collapse that one."
            );
        }
    }

    /// ⛔ **B C-9's three rows, which contradict each other under any simpler
    /// rule.** Each case here is one of go's, and each fails a different
    /// plausible simplification:
    ///
    /// - drop the `live` guard → the dead case is born expired;
    /// - cap a `None` lifetime → the no-`ttl_ms` case invents one;
    /// - never cap → the live case outlives its entry.
    #[test]
    fn the_entrys_expires_at_caps_the_handshake_mint_only_while_it_is_live() {
        let now = 1_000_000_u64;
        let three_min = now + 180_000;
        let one_hour = 3_600_000_u64;

        // go `handshake_token_lifetime_is_the_entry_s`: named, no `ttl_ms`, and
        // an `expires_at` 24 h out. **No `expires_at` at all** — an absolute
        // instant must not manufacture a lifetime the entry declined to set
        // (S-6 is exhaustive for this case).
        assert_eq!(
            handshake_mint_expiry(now, &entry(None, Some(now + 86_400_000), true, true)),
            None,
            "a named key under an entry that sets no `ttl_ms` gets a token with no \
             `expires_at`, even though the entry itself expires (S-6)"
        );

        // go `c9_dead_entry_keeps_ttl_not_expiry`, positive control: LIVE entry,
        // `ttl_ms` 1 h, entry expires in 3 min → the lesser of the two.
        assert_eq!(
            handshake_mint_expiry(now, &entry(Some(one_hour), Some(three_min), true, true)),
            Some(three_min),
            "while the entry lives its token expires no later than the entry does \
             (S-15), so a 1 h `ttl_ms` under a 3 min entry yields 3 min"
        );

        // The same row after the configurer is revoked: DEAD entry. `ttl_ms`
        // still sets the lifetime; the past instant does NOT cap it.
        assert_eq!(
            handshake_mint_expiry(now, &entry(Some(one_hour), Some(three_min), true, false)),
            Some(now + one_hour),
            "a dead entry keeps its `ttl_ms` and its `expires_at` stops bounding the \
             mint — C-9: *it does not make the token expire on arrival*. Capping here \
             would hand back a token born expired"
        );

        // A dead entry that set no `ttl_ms` still grants a durable token: the
        // `live` flag governs the CAP, not whether a lifetime exists.
        assert_eq!(
            handshake_mint_expiry(now, &entry(None, Some(three_min), true, false)),
            None,
            "liveness decides whether `expires_at` caps; it does not manufacture a \
             lifetime `ttl_ms` never set"
        );

        // ⛔ **`default` takes its own `ttl_ms` exactly, and none without one**
        // (§4.4 `[MUST]`, 0.8.3.26: *"under a policy entry — `default`
        // included — carries that entry's `ttl_ms` …; with no `ttl_ms`, no
        // `expires_at`"*). Re-taken, not ported: this pair pinned S-7 rev 10's
        // *"`default` always gets one, the lesser of its and the peer's own"*,
        // which the fold withdrew (go R-30q-1). **Mutation:** restore the
        // `exact` split; both asserts go red.
        assert_eq!(
            handshake_mint_expiry(now, &entry(None, None, false, true)),
            None,
            "a key matched only by a `default` with no `ttl_ms` gets no `expires_at`"
        );
        let two_days = 2 * 86_400_000_u64;
        assert_eq!(
            handshake_mint_expiry(now, &entry(Some(two_days), None, false, true)),
            Some(now + two_days),
            "`default`'s `ttl_ms` is the lifetime, not capped by a value of this peer's"
        );
    }
}

#[cfg(test)]
mod connect_renew_tests {
    // Rows build fixtures with the synchronous writes until step 5 deletes them
    #![allow(clippy::disallowed_methods)]
    use super::*;

    /// A peer that serves, plus the authenticated session of a remote that
    /// dialled it.
    ///
    /// ⚠ **`AuthenticatedSession` is built by hand here rather than by driving
    /// a handshake, and the test says so.** What is under test is the serving
    /// path for `renew` — *"it returns what the `authenticate` exchange would
    /// deliver now"* — and the handshake's own job (proving the identity in
    /// that struct) is gated elsewhere. Synthesising the struct is what lets
    /// this drive `renew` against a session whose policy then **changes**,
    /// which is the property §4.2's *"under its current policy"* names.
    fn peer_and_session(
        local_seed: u8,
        remote_seed: u8,
    ) -> (Arc<PeerShared>, AuthenticatedSession) {
        let peer = crate::PeerBuilder::new()
            .keypair(entity_crypto::Keypair::from_seed([local_seed; 32]))
            .build()
            .expect("the serving peer builds");
        let shared = peer.shared();
        let remote = entity_crypto::IdentityKeypair::from(entity_crypto::Keypair::from_seed(
            [remote_seed; 32],
        ));
        let session = AuthenticatedSession {
            remote_peer_id: remote.peer_id(),
            remote_identity_hash: remote.peer_entity().expect("remote identity").content_hash,
            remote_public_key: Some(remote.public_key_bytes()),
            remote_identity: remote.peer_entity().ok(),
            active_hash_format: entity_hash::HASH_ALGORITHM_SHA256,
            channel: entity_protocol::channel::CHANNEL_ECS.to_string(),
            handshake_source: String::new(),
        };
        (shared, session)
    }

    /// A `connect:renew` EXECUTE as §4.4 specifies it: **no `author` and no
    /// `capability`**, empty params (§3.8's closing line).
    fn renew_envelope(request_id: &str) -> Envelope {
        let params = entity_entity::Entity::new_with_format(
            "core/entity",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .expect("empty params");
        Envelope::new(
            entity_protocol::build_connect_execute(
                request_id,
                "renew",
                &params,
                entity_hash::default_hash_format(),
            )
            .expect("connect execute"),
        )
    }

    fn status_and_code(env: &Envelope) -> (u32, String) {
        let parsed = entity_protocol::parse_execute_response(env).expect("a response");
        let value: ciborium::Value =
            ciborium::from_reader(parsed.result.data.as_slice()).unwrap_or(ciborium::Value::Null);
        let code = value
            .as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("code")))
            .and_then(|(_, v)| v.as_text())
            .unwrap_or_default()
            .to_string();
        (parsed.status, code)
    }

    /// ⛔ **`renew` is in the ONE inventory, so it is advertised and
    /// dispatchable by the same list** — which is what go's
    /// `handlers.handler_connect_operations_match` measures (*"missing required
    /// operations [renew] (has [authenticate hello ping])"*).
    ///
    /// ⚠ **The assertion is on `CONNECT_OPERATIONS`, not on the manifest
    /// separately**, and deliberately: `bootstrap_handler` publishes that same
    /// const, so one list cannot drift from the other. Asserting the manifest
    /// here as well would test the import, not the contract.
    #[test]
    fn renew_is_in_the_advertised_and_dispatchable_inventory() {
        assert!(
            entity_protocol::CONNECT_OPERATIONS.contains(&"renew"),
            "§4.4 defines `connect:renew` and go counts it as a REQUIRED connect \
             operation — it is advertised through this one const"
        );
        // And the §4.7 membership helpers read that const, so `renew` is not
        // refused as an unknown name.
        for op in entity_protocol::CONNECT_OPERATIONS {
            assert!(
                !op.is_empty(),
                "an empty operation name would make the membership test accept \
                 an absent `operation` field"
            );
        }
    }

    /// ⭐ **`renew` answers `200` with a `system/capability/grant`, carrying
    /// the token, the granter identity and the signature** (§4.4) — and it does
    /// it with **no `author` and no `capability`** in the request (§4.2a).
    #[tokio::test]
    /// ⛔ **§4.10(h): a `connect:renew` past the handshakes begun per second is
    /// `429 rate_limited`** (`0.8.3.29`), counted against the session's source.
    /// Red while (h) was read as *"the per-session budget"*: every renew was
    /// answered `200`.
    async fn a_renew_past_h_is_429_rate_limited() {
        let (shared, mut session) = peer_and_session(0xd5, 0xd6);
        session.handshake_source = "198.51.100.77".to_string();
        let answered = loop {
            let second = crate::preauth::HandshakeRate::now_second();
            while shared
                .handshake_rate
                .admit_at(second, &session.handshake_source)
            {}
            let response = dispatch_request_on_session(
                &renew_envelope("renew-h"),
                shared.clone(),
                None,
                Some(&session),
            )
            .await;
            if crate::preauth::HandshakeRate::now_second() == second {
                break response;
            }
        };
        assert_eq!(
            status_and_code(&answered),
            (429, "rate_limited".to_string()),
            "§4.10(h): renew counts against the handshake rate"
        );
    }

    #[tokio::test]
    async fn renew_delivers_a_grant_on_a_request_carrying_no_author_and_no_capability() {
        let (shared, session) = peer_and_session(0xd1, 0xd2);
        let env = renew_envelope("renew-1");

        // The request really does carry neither — if it did, this test would be
        // measuring an authenticated dispatch instead.
        let fields = entity_protocol::decode_execute_fields(&env.root.data).expect("fields");
        assert!(
            fields.author.is_none() && fields.capability.is_none(),
            "§4.4: `renew` carries no `author` and no `capability` — it is the \
             session's own operation (§4.2a)"
        );

        let response =
            dispatch_request_on_session(&env, shared.clone(), None, Some(&session)).await;
        let parsed = entity_protocol::parse_execute_response(&response).expect("a response");
        assert_eq!(
            parsed.status,
            200,
            "`renew` returns what the authenticate exchange would deliver: {:?}",
            status_and_code(&response)
        );
        assert_eq!(
            parsed.result.entity_type,
            entity_types::TYPE_CAP_GRANT,
            "§4.4: `result` is an entity of type `system/capability/grant`"
        );
        // And it answers THIS request.
        assert_eq!(parsed.request_id, "renew-1");

        // §4.4's `included`: the token entity, the granter identity and the
        // capability signature.
        let types: Vec<&str> = response
            .included
            .values()
            .map(|e| e.entity_type.as_str())
            .collect();
        for required in [
            entity_types::TYPE_CAP_TOKEN,
            entity_types::TYPE_PEER,
            entity_entity::TYPE_SIGNATURE,
        ] {
            assert!(
                types.contains(&required),
                "§4.4: the token entity, granter identity and capability \
                 signature are in `included`; got {types:?} (missing {required})"
            );
        }

        // The grant's `token` names the included token entity.
        let grant: ciborium::Value =
            ciborium::from_reader(parsed.result.data.as_slice()).expect("grant data");
        let token_bytes = grant
            .as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("token")))
            .and_then(|(_, v)| v.as_bytes())
            .expect("`result.data.token` is the token's content hash");
        assert!(
            response
                .included
                .values()
                .any(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN
                    && e.content_hash.to_bytes().to_vec() == *token_bytes),
            "`result.data.token` must name the token entity actually carried"
        );
    }

    /// ⭐ **The grantee is the SESSION's authenticated identity, not anything
    /// in the frame** (§4.2a).
    ///
    /// ⚠ **This is the check that a `renew` implementation can get wrong while
    /// passing every other row here.** A `renew` request carries no `author`,
    /// so there is nothing to read — but a peer that reached for *some* default
    /// (its own identity, the last authenticated peer, a `peers` scope) would
    /// still mint a syntactically perfect grant. Measured by minting for two
    /// different sessions on one peer and requiring two different grantees.
    #[tokio::test]
    async fn the_grant_is_minted_for_the_sessions_peer_and_not_for_a_default() {
        let (shared, session_a) = peer_and_session(0xd3, 0xd4);
        let (_other, session_b) = peer_and_session(0xd3, 0xd5);
        assert_ne!(
            session_a.remote_identity_hash, session_b.remote_identity_hash,
            "the two sessions must name different peers for this to measure anything"
        );

        let grantee_of = |env: &Envelope| -> entity_hash::Hash {
            let token = env
                .included
                .values()
                .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
                .expect("a token");
            entity_capability::CapabilityToken::from_entity(token)
                .expect("the token decodes")
                .grantee
        };

        let a = dispatch_request_on_session(
            &renew_envelope("renew-a"),
            shared.clone(),
            None,
            Some(&session_a),
        )
        .await;
        let b = dispatch_request_on_session(
            &renew_envelope("renew-b"),
            shared.clone(),
            None,
            Some(&session_b),
        )
        .await;

        assert_eq!(
            grantee_of(&a),
            session_a.remote_identity_hash,
            "the grantee is the session's authenticated identity (§4.2a)"
        );
        assert_eq!(grantee_of(&b), session_b.remote_identity_hash);
        assert_ne!(
            grantee_of(&a),
            grantee_of(&b),
            "two sessions on one peer MUST renew to two different grantees — a \
             peer defaulting the grantee would pass every other row in this file"
        );
    }

    /// ⛔ **A `renew` with no session identity is `500 internal_error`, and
    /// NOT §3.3's `501`.**
    ///
    /// §4.7 pins `unsupported_operation` to *"a well-formed operation name the
    /// responder does not implement"*. We implement `renew` and advertise it,
    /// so answering `501` would tell the caller a false thing about this peer's
    /// contract — and it would do it for a plumbing bug on our side. ⚠ The
    /// honest signal is that *we* are broken, which is what `500` says.
    #[tokio::test]
    async fn a_renew_dispatched_without_a_session_is_an_internal_error_not_a_501() {
        let (shared, _session) = peer_and_session(0xd6, 0xd7);
        let response =
            dispatch_request_on_session(&renew_envelope("renew-none"), shared, None, None).await;
        let (status, code) = status_and_code(&response);
        assert_eq!(
            (status, code.as_str()),
            (500, "internal_error"),
            "an unplumbed session is our defect, not an unimplemented operation \
             — `501 unsupported_operation` would be a false claim about this \
             peer's contract (§4.7)"
        );
    }

    /// ⭐ **`renew` and `authenticate` deliver the same thing because they ARE
    /// the same body** — §4.4: *"It returns what the `authenticate` exchange
    /// would deliver now."*
    ///
    /// ⚠ **The assertion is on the GRANTS, not on the token's content hash.**
    /// Two mints at different `created_at` values are different entities by
    /// construction, so comparing hashes would measure the clock. What §4.4
    /// identifies is the *authority* delivered.
    #[tokio::test]
    async fn renew_delivers_the_same_authority_the_authenticate_exchange_would() {
        let (shared, session) = peer_and_session(0xd8, 0xd9);

        let grants_of = |env: &Envelope| -> Vec<entity_capability::GrantEntry> {
            let token = env
                .included
                .values()
                .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
                .expect("a token");
            entity_capability::CapabilityToken::from_entity(token)
                .expect("the token decodes")
                .grants
        };

        // Once through the serving path...
        let via_renew = dispatch_request_on_session(
            &renew_envelope("renew-same"),
            shared.clone(),
            None,
            Some(&session),
        )
        .await;
        // ...and once through the shared body `authenticate` calls, directly.
        let via_authenticate = build_connection_grant_response("auth-same", &session, &shared)
            .await
            .expect("the authenticate body builds a grant");

        assert_eq!(
            grants_of(&via_renew),
            grants_of(&via_authenticate),
            "§4.4 identifies `renew`'s result with `authenticate`'s rather than \
             describing it — they share one body, and a second implementation \
             is what would make them drift"
        );
    }

    /// ⭐ **"Would deliver NOW" — a `renew` after the policy changed delivers
    /// the NEW grant** (§4.2: *"the granter's current grant for that identity
    /// under its current policy"*).
    ///
    /// ⚠ **This is the row that makes `renew` worth having**, and the one a
    /// re-implementation would fail: without it, `renew` is a cache read.
    /// Measured by widening the peer's policy entry for this identity between
    /// two calls and requiring the second to be strictly larger.
    #[tokio::test]
    async fn a_renew_after_the_policy_widened_delivers_the_wider_grant() {
        let (shared, session) = peer_and_session(0xda, 0xdb);

        let entry_count = |env: &Envelope| -> usize {
            let token = env
                .included
                .values()
                .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
                .expect("a token");
            entity_capability::CapabilityToken::from_entity(token)
                .expect("the token decodes")
                .grants
                .len()
        };

        // ⚠ §4.4's policy union is conditional on the `system/capability`
        // handler being registered — *"a no-op against an empty/absent table"*.
        // Asserted rather than assumed, so a builder change cannot turn this
        // row into a silent pass.
        assert!(
            shared
                .handler_registry
                .get(&format!("/{}/system/capability", shared.peer_id))
                .is_some(),
            "§6.2 makes the capability handler a MUST, and §4.4's policy union              reads it — without it this row would measure nothing"
        );

        let before = dispatch_request_on_session(
            &renew_envelope("renew-before"),
            shared.clone(),
            None,
            Some(&session),
        )
        .await;
        let floor = entry_count(&before);

        // Widen this identity's policy entry: §4.4's union is floor ∪ the
        // matched entry's grants, so an added entry MUST show up.
        //
        // ⚠ Written straight into the tree, following
        // `tests/rev10_scoped_expiry_and_seam_root.rs`'s `bind_policy` — the
        // seed-policy builder runs at `build()` and this row needs the entry to
        // appear *between* two dispatches.
        let segment = session.remote_identity_hash.to_hex();
        // ⚠ **`system/tree` and NOT `system/validate/echo`, and the reason is
        // a live hazard rather than taste.** §3's advertisement discipline
        // filters `assemble_inbound_grants`'s output — *"a peer MUST NOT grant
        // authority it does not advertise it serves"* — so an entry naming a
        // handler this peer does not serve is **silently dropped**, and this
        // row would then pass `floor == floor` for a reason that has nothing to
        // do with `renew`. `AGENTS.md` carries the same trap as a measured
        // finding: the §3 filter *"silently dropped every operator entry naming
        // a foreign-namespace resource"*. The floor already grants
        // `system/tree:get`, so `put` is a real widening.
        let added = [entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
            resources: entity_capability::PathScope::new(vec!["system/type/*".into()]),
            operations: entity_capability::IdScope::new(vec!["put".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }];
        let arr: Vec<entity_ecf::Value> = added
            .iter()
            .map(entity_capability::encode_grant_entry)
            .collect::<Result<_, _>>()
            .expect("the grant encodes");
        let entry = entity_entity::Entity::new(
            entity_types::TYPE_CAP_POLICY_ENTRY,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (entity_ecf::text("grants"), entity_ecf::Value::Array(arr)),
                (entity_ecf::text("peer_pattern"), entity_ecf::text(&segment)),
            ])),
        )
        .expect("the policy entry encodes");
        let entry_hash = shared.content_store.put(entry).expect("stored");
        shared.location_index.set(
            &format!("/{}/system/capability/policy/{}", shared.peer_id, segment),
            entry_hash,
        );

        // The entry must actually be findable, or this row measures nothing.
        let matched = lookup_capability_policy(
            &shared,
            &session.remote_identity_hash,
            session.remote_peer_id.as_str(),
        )
        .await
        .expect("the policy entry reads")
        .expect("the policy entry just written is findable by its hex segment");
        assert_eq!(matched.grants.len(), 1, "the entry carries the added grant");

        let after = dispatch_request_on_session(
            &renew_envelope("renew-after"),
            shared.clone(),
            None,
            Some(&session),
        )
        .await;

        assert!(
            entry_count(&after) > floor,
            "§4.2: `renew` delivers the grant under the granter's CURRENT policy. \
             Before the policy widened the token carried {floor} entries; after, \
             {}. A `renew` that re-served the handshake's token would read \
             identically on both calls — which is the whole defect this row \
             exists for",
            entry_count(&after)
        );
    }
}

#[cfg(test)]
mod sub_dispatch_error_shape_tests {
    /// `K-27` §6.1: a refusal this file builds must carry a code its caller
    /// can read. **Mutation RUN:** restore the `compute/error` type and the
    /// decode answers `None`.
    #[test]
    fn a_sub_dispatch_refusal_carries_a_code_decode_error_entity_reads() {
        let e = super::make_error_response_entity("capability_denied", "no authority");
        assert_eq!(
            entity_handler::decode_error_entity(&e),
            Some((
                Some("capability_denied".to_string()),
                Some("no authority".to_string())
            ))
        );
    }
}

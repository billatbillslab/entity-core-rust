//! §4.2a as the carried-request proposal replaces it, and §5.2's refusal order
//! around it (`PROPOSAL-POST-0.8.3.26-A-REQUEST-CARRIED-BY-ANOTHER-IS-VERIFIED-ON-ITS-OWN-AND-THE-CORE-KEEPS-NO-REQUEST-STATE`,
//! DRAFT 3, ruled 2026-10-15).
//!
//! ## What replaced what
//!
//! ⛔ **`0.8.3.26`'s *"a session carries only frames its authenticated peer
//! authored"* and `401 not_session_author` are GONE.** A session carries any
//! authored request, and verifies it on its own signature, `audience` and
//! capability chain, *whoever sent it*. That rule was hardening at revision 3
//! and became load-bearing at revision 13, when the session became the core's
//! only replay defence; it cost the relay's last hop, a peer without INBOX
//! receiving no relayed request, nothing carried by hand running at all, and
//! two sessions for two identities.
//!
//! ⛔ **What replaces it is the author's own signed deadline.** A request a
//! channel cannot protect protects itself: it carries `expires_at`, and within
//! it the request may be presented again at its `audience` — which the core
//! states as a thing it **does not provide**, rather than pretending otherwise.
//!
//! ## CARRIED and UNPROTECTED are two words (F111)
//!
//! They were one reading, and collapsing them refused an author's own session
//! grant over `plain`:
//!
//! - **carried** — the author is not the session's peer. It governs
//!   **authority**: such a request runs under its own `capability` and nothing
//!   else, never the carrying session's grant, the floor, or the policy entry
//!   for the session's peer. *The confused deputy `not_session_author`
//!   prevented by accident.*
//! - **unprotected** — carried, **or** any authored request on a binding that
//!   is not secure. It governs **`expires_at`**, and nothing else.
//!
//! A request whose author **is** the session's peer runs under that session's
//! grant on every binding, `plain` included.
//!
//! ## The order §5.2 now runs (F110)
//!
//! ```text
//! address gate (400) → STRUCTURE (400) → signature (401) → THE AUTHOR'S
//! DEADLINE (403 request_expired) → chain → scope → validity → revocation →
//! … every refusal before the handler … → THE `once` STEP (501/409/503) →
//! the handler
//! ```
//!
//! ⛔ **The deadline comes AFTER the signature** because `expires_at` is the
//! author's only once the signature says the author wrote it: *"a request that
//! is both forged and expired is a forgery first."*
//!
//! ⛔ **The `once` step comes LAST**, after every refusal that could stop the
//! handler: §3.3 makes every `501` reachable only after `check_permission`, and
//! a record written for a request that is then refused would make a later `409`
//! say *"it was admitted"* when it was not.
//!
//! ⚠ **Structure needs no signature to judge**, so it is first — and that is
//! what lets *"an unprotected request with no `expires_at`"* be one code at
//! every seat.

use entity_hash::Hash;

/// A refusal one of these steps produces: `(status, code, message)`.
///
/// ⚠ **The code is a `&'static str` because every one of them is a literal
/// this tree's code-hygiene gate can see** (`status_code_vocabulary.rs` freezes
/// the spellings; `AGENTS.md`: *a code-hygiene grep MUST follow the `CODE_*`
/// constant hop, so the cheapest correct thing is not to add one*).
pub type StepRefusal = (u32, &'static str, String);

/// What the receiver knows about the session a request arrived on — the two
/// facts §4.2a's rules read, and no more.
#[derive(Debug, Clone, Copy)]
pub struct SessionFacts<'a> {
    /// The authenticated peer's identity hash (§4.6's verified `signer`).
    pub remote_identity_hash: Hash,
    /// The name of the channel binding this session runs over (§4.3).
    pub channel: &'a str,
}

impl SessionFacts<'_> {
    /// Does this session's binding provide C-1 to C-4 (channel §3)?
    pub fn is_secure(&self) -> bool {
        crate::channel::is_secure(self.channel)
    }
}

/// Is this authored request **carried** — authored by someone other than the
/// session's peer (§4.2a)?
///
/// ⛔ **This is the AUTHORITY question and not the expiry one.** A carried
/// request runs under its own capability only; see [`is_unprotected`] for the
/// expiry rule, which is deliberately a different predicate (F111).
///
/// A connection that is **not** a session carries no authenticated peer at all,
/// so every authored request on it is carried.
pub fn is_carried(author: Hash, session: Option<&SessionFacts<'_>>) -> bool {
    match session {
        None => true,
        Some(s) => author != s.remote_identity_hash,
    }
}

/// Is this authored request **unprotected** — must it carry the expiry its
/// author signed (§4.2a, DRAFT 2)?
///
/// Carried, **or** on a session whose binding is not secure. *"The receiver
/// knows its own binding, so this needs no field."*
pub fn is_unprotected(author: Hash, session: Option<&SessionFacts<'_>>) -> bool {
    match session {
        None => true,
        Some(s) => author != s.remote_identity_hash || !s.is_secure(),
    }
}

/// **The STRUCTURE step for an authored request** — an unprotected request
/// with no `expires_at` is `400 invalid_request` (§3's order, F110).
///
/// It needs no signature to judge, which is why it comes before the signature
/// step: *a request that fails it is refused at the same step everywhere.*
pub fn structure_refusal(
    author: Hash,
    expires_at: Option<u64>,
    session: Option<&SessionFacts<'_>>,
) -> Option<StepRefusal> {
    // ⛔ **ON A SESSION ONLY, and this scoping is go's** (`RequestStructureRefusal`:
    // *"It applies on a session only. The pre-session path keeps the landed
    // behaviour until it is deleted … it has no binding for the rule to
    // read."*).
    //
    // ⚠ **[`is_unprotected`] still answers `true` off a session, and the two
    // are not in conflict.** The predicate states the fact — nothing protected
    // that request — while the *refusal* is a wire contract two seats have to
    // agree on, and a seat that refused here while go admitted would be red on
    // every row driven over a connection that is not a session (go's own
    // POST-per-request path among them). The divergence is recorded rather than
    // resolved locally: the proposal's §8 says a POSTed request **is** a
    // carried request, which reads as *refuse*, and go reads it as *wait for
    // the fold*.
    let session = session?;
    if expires_at.is_some() || !is_unprotected(author, Some(session)) {
        return None;
    }
    let why = if author == session.remote_identity_hash {
        format!("the session's binding {:?} is not secure", session.channel)
    } else {
        "its author is not this session's peer".to_string()
    };
    Some(unprotected_without_expiry(&why))
}

/// **The STRUCTURE step for a request CARRIED ADMISSION dispatches**
/// (`EXTENSION-INBOX` §3.2a step 5, §9.1: *"a carried EXECUTE with no
/// `expires_at` of its own `400 invalid_request`"*).
///
/// ⛔ **There is no session to read, and none is needed: such a request is
/// unprotected by construction.** It arrived as content, not on its author's
/// session, so no channel protects it — even when the depositor IS its author,
/// which is go's `inbox_carried_no_inner_expires_at_is_not_executed` (the
/// author deposits its own request, and the answer is still `400`). Reading the
/// depositor's session here would call that request protected, which is the
/// one reading §4.2a's *"a request the channel cannot protect protects itself"*
/// excludes.
///
/// ⚠ **One refusal, two callers.** The refusal itself is
/// [`unprotected_without_expiry`], which [`structure_refusal`] answers too, so
/// the rule is stated once and the two roads differ only in how they know the
/// request is unprotected.
pub fn carried_admission_structure_refusal(expires_at: Option<u64>) -> Option<StepRefusal> {
    if expires_at.is_some() {
        return None;
    }
    Some(unprotected_without_expiry(
        "it was deposited by carried admission, so no channel carried it",
    ))
}

/// §4.2a's one refusal for an unprotected request with no `expires_at`: `400
/// invalid_request`, saying why the request was unprotected.
fn unprotected_without_expiry(why: &str) -> StepRefusal {
    (
        400,
        "invalid_request",
        format!(
            "an unprotected request MUST carry `expires_at`: {why}. The expiry is the only \
             bound on its replay, and a request the channel cannot protect protects itself \
             (carried-request DRAFT 3 §3, §4.2a)"
        ),
    )
}

/// **The AUTHOR'S DEADLINE step** — a request at or past `expires_at + S` is
/// `403 request_expired`, judged by §5.5's one validity predicate, whatever
/// carried it.
///
/// ⛔ **It runs immediately after the signature and before the chain** (F110).
/// A request both forged and expired is a forgery first (`401`); an expired,
/// validly signed request outside its capability is `403 request_expired` and
/// not `403 capability_denied` — which is go's
/// `session_order_expired_outside_capability_403_request_expired`.
///
/// ⚠ **`request_expired` is its own code, not `capability_expired`** (Q-2): the
/// author's deadline and the capability's lifetime are different facts with
/// different owners, and the caller's remedy differs — re-sign, against ask for
/// a new capability.
pub fn deadline_refusal(
    expires_at: Option<u64>,
    clocks: &entity_capability::Clocks,
) -> Option<StepRefusal> {
    let exp = expires_at?;
    if entity_capability::capability_validity(0, None, Some(exp), clocks).is_valid() {
        return None;
    }
    Some((
        403,
        "request_expired",
        format!(
            "request expired: expires_at {} + S {} ≤ now {} — the author's signed deadline \
             has passed (carried-request DRAFT 3 §3)",
            exp, clocks.s_ms, clocks.f_ms
        ),
    ))
}

/// **§6's structural refusals for `once`**, which sit with §3's other structure
/// refusals — before the signature and before the capability.
///
/// ⛔ **These fire whether or not this peer offers `once`.** A `once` request
/// with no key (`author`) or no deadline (`expires_at`) is malformed on its
/// face, and go's `session_once_without_expires_at_400` reads `400
/// invalid_request` from every peer, including one whose answer to an otherwise
/// well-formed `once` is `501`.
///
/// `offers_once_max_ms` is this peer's declared longest lifetime, `None` when
/// it does not offer `once` — in which case item 4's arm cannot apply, because
/// there is no bound to exceed.
pub fn once_structural_refusal(
    once: Option<bool>,
    author: Option<Hash>,
    expires_at: Option<u64>,
    offers_once_max_ms: Option<u64>,
    now_ms: u64,
) -> Option<StepRefusal> {
    if once != Some(true) {
        return None;
    }
    if author.is_none() {
        return Some((
            400,
            "invalid_request",
            "`once` on an EXECUTE with no `author` has no key: the record is \
             `(author, request_id)` (§4.2b item 1, keystone O-7)"
                .to_string(),
        ));
    }
    let Some(exp) = expires_at else {
        return Some((
            400,
            "invalid_request",
            "`once` requires `expires_at`: the record's lifetime is the author's signed \
             deadline and there is nothing else to bound it (§4.2b item 1)"
                .to_string(),
        ));
    };
    if let Some(max) = offers_once_max_ms {
        if exp > now_ms && exp - now_ms > max {
            return Some((
                400,
                "invalid_request",
                format!(
                    "`expires_at` is {} ms ahead; this peer accepts `once` requests up to {} \
                     ms (§4.2b item 4)",
                    exp - now_ms,
                    max
                ),
            ));
        }
    }
    None
}

/// **The `once` STEP at a peer that does not offer `once`** — `501
/// once_unsupported`, and the request is **not executed** (§4.2b item 2).
///
/// ⛔ **LAST, after `check_permission`** (F110, and §3.3's one-line rule that
/// every `501` follows it). go's
/// `session_order_once_outside_capability_403_not_501` is the row: a `once`
/// request outside its capability answers the capability's `401`/`403`, never
/// this.
///
/// ⛔ **It MUST NOT execute the request as if the field were absent** — *"an
/// ignored `once` is a guarantee the author was told it had."* That is why the
/// field is core and not an extension's: an unknown field is MUST-ignore
/// ([ADR-0002]), so only a core field can oblige a refusal.
pub fn once_unsupported_refusal(once: Option<bool>, offers_once: bool) -> Option<StepRefusal> {
    if once != Some(true) || offers_once {
        return None;
    }
    Some((
        501,
        "once_unsupported",
        "this peer does not offer `once`; it refuses rather than run the request without \
         the guarantee its author asked for (§4.2b item 2)"
            .to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(seed: u8) -> Hash {
        Hash::compute("system/peer", &[seed])
    }

    fn session<'a>(peer: Hash, channel: &'a str) -> SessionFacts<'a> {
        SessionFacts {
            remote_identity_hash: peer,
            channel,
        }
    }

    /// ⛔ **F111 — the two words, and the row that would have caught reading
    /// them as one.**
    #[test]
    fn carried_and_unprotected_are_different_questions() {
        let peer = h(1);
        let stranger = h(2);
        let ecs = session(peer, crate::channel::CHANNEL_ECS);
        let plain = session(peer, crate::channel::CHANNEL_PLAIN);

        // The author IS the session's peer: never carried, on any binding. This
        // is the half F111 names — one reading refused such a request's own
        // session grant over `plain`.
        assert!(!is_carried(peer, Some(&ecs)));
        assert!(!is_carried(peer, Some(&plain)));

        // …but over `plain` it IS unprotected, so it owes an `expires_at`.
        assert!(!is_unprotected(peer, Some(&ecs)));
        assert!(is_unprotected(peer, Some(&plain)));

        // A stranger's request is both, on every binding.
        assert!(is_carried(stranger, Some(&ecs)));
        assert!(is_unprotected(stranger, Some(&ecs)));

        // No session at all: both, because only a session can protect anything.
        assert!(is_carried(peer, None));
        assert!(is_unprotected(peer, None));
    }

    #[test]
    fn the_structure_step_refuses_an_unprotected_request_with_no_deadline() {
        let peer = h(1);
        let ecs = session(peer, crate::channel::CHANNEL_ECS);

        // Own session, secure binding, no deadline → no refusal.
        assert!(structure_refusal(peer, None, Some(&ecs)).is_none());
        // ⛔ **No session: no refusal, matching go** — see the function's note
        // on why the predicate and the refusal differ here on purpose.
        assert!(structure_refusal(h(2), None, None).is_none());
        // Carried, no deadline → 400.
        let (st, code, _) = structure_refusal(h(2), None, Some(&ecs)).expect("refused");
        assert_eq!((st, code), (400, "invalid_request"));
        // Carried WITH a deadline → no refusal.
        assert!(structure_refusal(h(2), Some(1), Some(&ecs)).is_none());
    }

    /// ⛔ **The `once` structural arms fire at a peer that does not offer
    /// `once`** — go reads `400` for a `once` request with no `expires_at` from
    /// every peer, and the `501` is a different step.
    #[test]
    fn once_without_a_deadline_is_400_even_where_once_is_not_offered() {
        let (st, code, _) =
            once_structural_refusal(Some(true), Some(h(1)), None, None, 1_000).expect("refused");
        assert_eq!((st, code), (400, "invalid_request"));

        let (st, code, _) =
            once_structural_refusal(Some(true), None, Some(5_000), None, 1_000).expect("refused");
        assert_eq!(
            (st, code),
            (400, "invalid_request"),
            "`once` with no author has no record key"
        );

        // Well-formed: the structural step passes it through, and the `once`
        // step is what refuses at a peer that does not offer the guarantee.
        assert!(
            once_structural_refusal(Some(true), Some(h(1)), Some(5_000), None, 1_000).is_none()
        );
        let (st, code, _) = once_unsupported_refusal(Some(true), false).expect("refused");
        assert_eq!((st, code), (501, "once_unsupported"));
        assert!(
            once_unsupported_refusal(None, false).is_none(),
            "a request that did not ask for `once` is never touched by its step"
        );
        assert!(
            once_unsupported_refusal(Some(false), false).is_none(),
            "`once: false` is *the author did not ask*, not *the author asked for no*"
        );
    }

    /// ⚠ **Item 4's bound only applies where there IS a bound.** A peer that
    /// does not offer `once` has no longest lifetime, so a far-future
    /// `expires_at` is not its `400` to make — its answer is the `501`.
    #[test]
    fn the_longest_lifetime_arm_needs_a_declared_lifetime() {
        assert!(
            once_structural_refusal(Some(true), Some(h(1)), Some(10_000_000), None, 1_000)
                .is_none()
        );
        let (st, _, _) =
            once_structural_refusal(Some(true), Some(h(1)), Some(10_000_000), Some(3_000), 1_000)
                .expect("refused");
        assert_eq!(st, 400);
    }
}

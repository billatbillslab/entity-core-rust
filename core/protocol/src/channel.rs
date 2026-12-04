//! §4.0a — the **channel binding registry**, and the one predicate the core
//! reads off it (channel proposal DRAFT 4 §3, §4.0a).
//!
//! A channel binding provides the §4.0 contract with one concrete protocol. It
//! protects and delimits transport messages; **layer S owns what is inside
//! them** — the plaintext `type ‖ body`, `DATA`, `CLOSE` and the close rules
//! stay in core on every binding (DRAFT 2, go CH-1). A binding never reads the
//! type or the body, and **authenticates no identity** (§3: *"Whatever
//! authentication it carries of its own is never an input to §4.6"*).
//!
//! ⛔ **A session is named by its binding, never by negotiation** (§4.3). The
//! name reaches two places that matter here: the session proof carries it
//! (K-1), and `system/connection.parameters.channel` records it.
//!
//! ⛔ **`is_secure` is the ONLY question the core asks about a binding, and it
//! has exactly three readers** (DRAFT 3 §3, DRAFT 4): the carried-request
//! sibling's §4.2a (a request on its author's own session needs no
//! `expires_at` only over a secure binding), what a received `CLOSE` proves,
//! and §1.12's rows P-2, P-3 and P-5. **A change that adds a fourth reader says
//! so and why** (design contract DC-3).
//!
//! ⚠ **An unregistered name is NOT secure, and that is the fail-closed
//! direction**: every authored request on such a session must then protect
//! itself with its author's `expires_at`. Same as go's `session.Secure`.
//!
//! ## What this seat implements
//!
//! ⭐ **All three, as of 2026-10-19.** `ecs` is the floor every peer implements
//! (§5); `tls13` and `plain` are both served here —
//! `core/peer/src/tls13/` and `entity_session::plain`, reached through
//! `session_link::respond_any` (one listener, the binding read off the first
//! three bytes) and `session_link::initiate_on`.
//!
//! ⚠ **This said *"`ecs` only, and that is conformant… rust declined `tls13`,
//! and that stands"*, and the election was REVERSED by the operator.** It was
//! conformant — `tls13` is *"theirs only if they choose it"* (§10 step 5) and
//! `plain` is a MAY — and it was also invisible: go's
//! `scripts/validate-complete.sh` read *"go both; python plain; rust neither
//! yet"*, so its PASS 6 and PASS 8 printed **NOT RUN** for us on every run
//! while all four of our `make` verbs stayed green. ⛔ **A capability nobody
//! serves has no failing row, here or anywhere** — which is why a declined
//! option is a standing claim to re-read, not a closed question.
//!
//! **`plain` is served only when the operator says so** (`--accept-plain`,
//! §4.4 rule 3); **`tls13` is on by default** (`--accept-tls13`, as at go).
//! ⛔ **A binding is chosen by NAME on the dial side too** —
//! `plain://host:port` / `tls13://host:port`, absent meaning `ecs`
//! (`session_link::split_dial_address`) — and **never as a fallback**.

/// `ecs` — today's Noise-based exchange, moved verbatim into
/// `ENTITY-SECURE-CHANNEL-ECS.md` (§4.1). The floor, and the only secure
/// binding a browser peer can complete (§5).
pub const CHANNEL_ECS: &str = "ecs";

/// `tls13` — TLS 1.3 under §4.2's constraints, binding value from the RFC 9266
/// exporter. Registered, not implemented here.
pub const CHANNEL_TLS13: &str = "tls13";

/// `plain` — the session with no channel protection (§4.4). Registered;
/// **never a default and never a fallback**, and a responder answers it only by
/// its operator's configuration.
pub const CHANNEL_PLAIN: &str = "plain";

/// Is the binding named `name` a **secure** binding — one that provides C-1 to
/// C-4 as well as C-0 and C-5 (§3)?
///
/// ⛔ **An unregistered name answers `false`.** A name this core does not know
/// is a channel whose guarantees it cannot assume, and *not secure* is the arm
/// that asks every request to carry its own expiry.
pub fn is_secure(name: &str) -> bool {
    matches!(name, CHANNEL_ECS | CHANNEL_TLS13)
}

/// Is the binding named `name` registered at all (§4.0a)?
///
/// Used where a value is being *recorded* rather than trusted —
/// `system/connection.parameters.channel` — so an unknown name is visible as
/// unknown instead of silently reading as the floor.
pub fn is_registered(name: &str) -> bool {
    matches!(name, CHANNEL_ECS | CHANNEL_TLS13 | CHANNEL_PLAIN)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⛔ **The fail-closed direction, which is the whole reason this is a
    /// function and not a `!= "plain"`.**
    #[test]
    fn an_unregistered_binding_is_not_secure() {
        assert!(!is_secure("quic-noise"));
        assert!(!is_secure(""));
        assert!(!is_secure("ECS"), "the name is exact, not case-folded");
        assert!(!is_registered("quic-noise"));
    }

    #[test]
    fn the_two_secure_bindings_are_ecs_and_tls13_and_plain_is_registered() {
        assert!(is_secure(CHANNEL_ECS));
        assert!(is_secure(CHANNEL_TLS13));
        assert!(
            !is_secure(CHANNEL_PLAIN),
            "§4.4: `plain` provides C-0 and C-5 only"
        );
        assert!(is_registered(CHANNEL_PLAIN));
    }
}

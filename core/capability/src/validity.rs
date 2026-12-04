//! ⛔ **S-8 — ONE validity predicate, on the verifier's clock `[MUST]`**
//! (post-`0.8.3.25`; §5.5, §5.6, §5.7, §6.2).
//!
//! > **Validity `[MUST]`.** A time-bounded statement with interval
//! > `[start, end)` on its issuer's clock is valid at a verifier iff
//! > **`start < end ∧ start − S ≤ F ∧ max(F, R) < end + S`**, with `F` the
//! > validity clock, `R` the discard record and `S` the verifier's declared
//! > skew.
//!
//! **The defects it replaces.** There were **four** expiry rules: §5.5
//! `expires_at < t → DENY`, §5.6 *"expired when `now_ms() >= expires_at`"*,
//! §6.2's `expires_at + δ < t → DENY` with a deployment `δ` (W7 Knob 3), and
//! S-5's request deadline. *"Two verifiers that apply different inequalities
//! to the same instant disagree on whether a request is authorized."*
//! **W7 Knob 3's `δ` is deleted — `S` is that tolerance**, declared once and
//! bounded by `S_MAX`.
//!
//! ⚠ **The inequalities are strict/non-strict in a particular pattern and it
//! is not symmetric.** `start − S ≤ F` (non-strict: at exactly `start − S` the
//! statement has started) and `max(F, R) < end + S` (strict: at exactly
//! `end + S` it is expired). K-24 pins both boundaries, and
//! `the_predicate_boundaries_are_where_s8_puts_them` is where that lands —
//! an implementation that flips either reads as correct and disagrees with
//! every other seat on exactly one millisecond.
//!
//! **`start < end` keeps CAP-6 rule 2**: `ttl_ms: 0` is an empty interval,
//! valid at **no** instant. A predicate written only as two bounds admits it.

/// `S_MAX` — the protocol constant bounding a verifier's declared skew
/// (S-5: *"`S` ≤ `S_MAX` = 300 s, a protocol constant"*).
pub const S_MAX_MS: u64 = 300_000;

/// `W_DEFAULT` — a request's default lifetime when it carries no
/// `expires_at` (S-5: *"**`W_DEFAULT` = 300 s is a protocol constant**"*).
///
/// Here rather than in `core/protocol` because it is the same *kind* of fact
/// as [`S_MAX_MS`] and because §5.5's predicate is what consumes the deadline
/// it produces.
pub const W_DEFAULT_MS: u64 = 300_000;

/// The RECOMMENDED declared skew (S-5: *"RECOMMENDED … `S` = 30 s"*).
pub const RECOMMENDED_SKEW_MS: u64 = 30_000;

/// The three clock values §5.5's predicate reads (S-5 rev 5).
///
/// ⭐ **`R`, not `D`, is in the predicate — and revision 5 exists largely
/// because revision 4 had it the other way round.** `D` advances toward the
/// wall clock *whether or not anything is discarded*, so after a forward step
/// it overshoots true time by up to `(ρ − 1)` × the step's duration and every
/// request is refused for that long **after the clock is corrected**. What
/// safety needs is a monotone bound on **what was actually discarded**: that
/// is `R`. K-21 asserted the `D` behaviour, *"so a correct implementation
/// failed it"*.
///
/// ⚠ **`D` is deliberately absent from this struct.** It gates discards and
/// decides nothing about validity, so a field for it here would be an
/// invitation to put it back in the predicate.
#[derive(Debug, Clone, Copy)]
pub struct Clocks {
    /// `F` — **the receiver's wall clock**, ideally from an authenticated
    /// source (§1.12). It follows the wall clock both ways, through steps,
    /// suspends and restarts. A peer stamps `created_at`, `issued_at` and
    /// `expires_at` from `F`, *"so it stamps and verifies on one clock"*.
    pub f_ms: u64,
    /// `R` — **the discard record: durable, never decreasing.** The highest
    /// `end + S_MAX` of every record, marker, withdrawal and floor the peer has
    /// **actually discarded**.
    ///
    /// *"Every discarded item has `end + S_MAX ≤ R`, and `R` never decreases,
    /// so every discarded item is expired at every later instant **whatever
    /// `F` does**."* That is what makes at-most-once and revocation
    /// clock-independent.
    ///
    /// ⚠ **This tree discards nothing yet, so `R` is its initial value.** §5
    /// says so explicitly: *"A seat that builds records before it builds
    /// discards loses nothing — keeping everything is safe under every
    /// reading."* The initial value is *"the implementation's build time or
    /// later, never 0"*; a peer that discarded nothing serves normally the
    /// moment a wrong clock is corrected, which is the availability property
    /// revision 5 was written to restore.
    pub r_ms: u64,
    /// `S` — the verifier's **declared** skew tolerance, `≤ S_MAX_MS`.
    pub s_ms: u64,
}

impl Clocks {
    /// `F` from the wall clock, `R` at its floor, `S` at the recommendation.
    pub fn now() -> Self {
        Self {
            f_ms: wall_clock_ms(),
            r_ms: discard_record_floor_ms(),
            s_ms: RECOMMENDED_SKEW_MS,
        }
    }

    /// Explicit values, for the declared clock seam the check set drives
    /// (K-21, K-24: *"through the declared clock seam"*).
    pub fn at(f_ms: u64, r_ms: u64, s_ms: u64) -> Self {
        Self {
            f_ms,
            r_ms,
            // A declaration above the protocol constant is not a declaration.
            s_ms: s_ms.min(S_MAX_MS),
        }
    }

    /// `max(F, R)` — the value the **expired** side reads.
    pub fn expiry_clock(&self) -> u64 {
        self.f_ms.max(self.r_ms)
    }
}

/// How a time-bounded statement stands against the predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validity {
    Valid,
    /// Below `start − S`. `403 capability_not_yet_valid`; for a request,
    /// `401 stale_request`.
    NotYetValid,
    /// At or past `end + S`. `403 capability_expired`; for a request,
    /// `401 stale_request`.
    Expired,
    /// `start >= end` — an empty interval, valid at no instant (CAP-6 rule 2,
    /// `ttl_ms: 0`).
    EmptyInterval,
}

impl Validity {
    pub fn is_valid(self) -> bool {
        matches!(self, Validity::Valid)
    }
}

/// §5.5's predicate, and the only implementation of it.
///
/// `end` is `None` for a statement with no end (*"absent: no end"*), which is
/// then valid for ever once started.
pub fn validity(start_ms: u64, end_ms: Option<u64>, clocks: &Clocks) -> Validity {
    // `start < end` — checked first, because an empty interval is invalid at
    // every instant and so has no "not yet"/"expired" answer to give.
    if let Some(end) = end_ms {
        if start_ms >= end {
            return Validity::EmptyInterval;
        }
    }
    // `start − S ≤ F`. Saturating, so a `start` below `S` cannot wrap into the
    // far future and make a long-valid statement look unstarted.
    if clocks.f_ms < start_ms.saturating_sub(clocks.s_ms) {
        return Validity::NotYetValid;
    }
    // `max(F, R) < end + S`.
    if let Some(end) = end_ms {
        if clocks.expiry_clock() >= end.saturating_add(clocks.s_ms) {
            return Validity::Expired;
        }
    }
    Validity::Valid
}

/// §5.5 for a capability or link: *"`start = not_before` if present else
/// `created_at`, and `end = expires_at` (absent: no end)"*.
pub fn capability_validity(
    created_at_ms: u64,
    not_before_ms: Option<u64>,
    expires_at_ms: Option<u64>,
    clocks: &Clocks,
) -> Validity {
    validity(
        not_before_ms.unwrap_or(created_at_ms),
        expires_at_ms,
        clocks,
    )
}

/// ⛔ **S-8 / §5.7 — a link whose `created_at` is later than `F + S` is
/// REFUSED `[MUST]`.**
///
/// **The defect this closes.** §5.7's `child_ttl = child.data.expires_at -
/// child.data.created_at` measured a delegated lifetime against a
/// `created_at` the **delegator writes**, and nothing refused a future-dated
/// one — so *"a delegate sets `created_at = expires_at − max_delegation_ttl`
/// and gets any lifetime it likes."*
///
/// **From first principles:** *"A bound is a bound only if the party it
/// constrains cannot choose the clock it is measured on."*
pub fn link_is_future_dated(created_at_ms: u64, clocks: &Clocks) -> bool {
    created_at_ms > clocks.f_ms.saturating_add(clocks.s_ms)
}

/// §5.7's `child_ttl`, measured from **`min(created_at, F + S)`** (S-8).
///
/// Clamping the *measurement origin* — rather than refusing — is what makes
/// the TTL caveat enforceable against a delegator whose clock is merely
/// early: a `created_at` the future-dating rule admits can still be ahead of
/// `F`, and measuring from it would hand back the difference as extra
/// lifetime.
pub fn child_ttl_ms(created_at_ms: u64, expires_at_ms: u64, clocks: &Clocks) -> u64 {
    let origin = created_at_ms.min(clocks.f_ms.saturating_add(clocks.s_ms));
    expires_at_ms.saturating_sub(origin)
}

/// `F` — the wall clock, in milliseconds since the Unix epoch.
///
/// `web_time` rather than `std::time`, because `SystemTime::now()` panics on
/// `wasm32-unknown-unknown`.
pub fn wall_clock_ms() -> u64 {
    let base = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    seam::apply_f_offset(base)
}

/// ⛔ **THE DECLARED CLOCK SEAM (rev 6 #8, tightened by rev 7 R-3).**
///
/// > *"K-21 and K-24 are driven through these four and a restart, and through
/// > nothing else. Until a seat builds them, its K-17, K-21 and K-24 are **not
/// > driven**: unit tests are evidence for the seat, and never satisfaction for
/// > the row."*
///
/// Four operations, and each models something a peer genuinely cannot tell
/// apart from the outside:
///
/// - **`step {delta_ms}`** moves `F` by a signed amount and **leaves the
///   monotonic clock alone** — that models a clock step *and* a suspend alike,
///   which a peer cannot distinguish;
/// - **`elapse {ms}`** advances the monotonic clock **and** `F` together, which
///   is time passing;
/// - **`read`** returns `{f, r, d}` in milliseconds;
/// - **`discard`** runs one discard pass now under the current `D`.
///
/// ⛔ **Three further `[MUST]`s from rev 7 R-3, *"because 'off by default' is
/// not a property the wire can show"*:** with conformance mode off every
/// operation under `system/validate/` answers **`404 handler_not_found`**; with
/// it on, a seam operation needs a capability covering `system/validate/*`
/// which **neither the floor nor the `default` entry may cover**; and a peer
/// loads the seams only over state it is prepared to discard.
///
/// ⚠ **The state below is inert in a production build and that is NOT the
/// enforcement.** These are process-wide atomics that nothing moves unless a
/// seam handler is registered, and registration is the `--validate` opt-in — so
/// the testable form of *"never in a production build"* is the `404`, which is
/// where it is enforced. Deliberately **not** `#[cfg(feature)]`-gated: a
/// cfg-gated symbol here would make `make features` the only gate that can see
/// it, and that lane never compiles the tests.
pub mod seam {
    use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

    /// Added to the wall clock to produce `F`. Signed: a step may go backwards.
    static F_OFFSET_MS: AtomicI64 = AtomicI64::new(0);
    /// Added to the monotonic clock. `elapse` moves this with `F`; `step` does
    /// not, which is the whole difference between the two operations.
    static MONO_OFFSET_MS: AtomicU64 = AtomicU64::new(0);
    /// `R` — **never decreasing**, as S-5 requires. Zero means *"the floor"*.
    static R_OVERRIDE_MS: AtomicU64 = AtomicU64::new(0);
    /// `D` — the discard guard. Gates discards, decides nothing about validity.
    static D_MS: AtomicU64 = AtomicU64::new(0);

    pub(super) fn apply_f_offset(base: u64) -> u64 {
        let off = F_OFFSET_MS.load(Ordering::Relaxed);
        if off >= 0 {
            base.saturating_add(off as u64)
        } else {
            base.saturating_sub(off.unsigned_abs())
        }
    }

    pub(super) fn r_override_ms() -> u64 {
        R_OVERRIDE_MS.load(Ordering::Relaxed)
    }

    /// A clock step **or a suspend** — `F` moves, the monotonic clock does not.
    pub fn step(delta_ms: i64) {
        F_OFFSET_MS.fetch_add(delta_ms, Ordering::Relaxed);
    }

    /// Time passing — the monotonic clock and `F` move together.
    pub fn elapse(ms: u64) {
        MONO_OFFSET_MS.fetch_add(ms, Ordering::Relaxed);
        F_OFFSET_MS.fetch_add(ms as i64, Ordering::Relaxed);
    }

    /// `{f, r, d}` in milliseconds.
    pub fn read() -> (u64, u64, u64) {
        (
            super::wall_clock_ms(),
            super::discard_record_floor_ms(),
            d_ms(),
        )
    }

    /// `D`, which advances with the monotonic clock once it has started.
    ///
    /// ⚠ **`D` does not move at start and does not count a suspend** (K-21),
    /// which is exactly why it is the monotonic offset and not `F`: a `step`
    /// leaves it alone.
    pub fn d_ms() -> u64 {
        let started = D_MS.load(Ordering::Relaxed);
        if started == 0 {
            return 0;
        }
        started.saturating_add(MONO_OFFSET_MS.load(Ordering::Relaxed))
    }

    /// Run one discard pass under the current `D`, and return
    /// `{discarded, r}`.
    ///
    /// ⚠ **This tree discards NOTHING yet, so `discarded` is always 0 and `R`
    /// does not move** — and saying so is the point. §5 permits it outright: *"A
    /// seat that builds records before it builds discards loses nothing —
    /// keeping everything is safe under every reading."* So the seam is
    /// **present and honest** rather than absent: a validator driving K-21's
    /// discard rows gets `discarded: 0` and can see that this peer keeps
    /// everything, instead of a `404` it has to interpret.
    pub fn discard() -> (u64, u64) {
        // Start `D` on the first pass — *"`D` … does not move at start"*.
        let _ = D_MS.compare_exchange(
            0,
            super::wall_clock_ms(),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
        (0, super::discard_record_floor_ms())
    }

    /// Raise `R`. Monotone by construction: a lower value is ignored, because
    /// *"`R` never decreases"* is what makes revocation clock-independent.
    pub fn raise_r(to_ms: u64) {
        let _ = R_OVERRIDE_MS.fetch_max(to_ms, Ordering::Relaxed);
    }

    /// Reset every seam value. For a test that must not leak into the next.
    pub fn reset() {
        F_OFFSET_MS.store(0, Ordering::Relaxed);
        MONO_OFFSET_MS.store(0, Ordering::Relaxed);
        R_OVERRIDE_MS.store(0, Ordering::Relaxed);
        D_MS.store(0, Ordering::Relaxed);
    }
}

/// `R`'s initial value — *"the implementation's build time or later, never
/// 0"* (S-5).
///
/// ⚠ **Never 0, and the reason is a live failure mode:** `R` sits on the
/// *expired* side of the predicate, so an `R` of 0 is correct-by-accident
/// only while nothing has been discarded. The floor is what makes a first
/// boot with no real-time clock fail closed instead of honouring everything
/// — and it is also why *"a peer does not mint or sign a time-bounded
/// statement while `F < R`"*: its clock is then provably behind what it has
/// already given up.
///
/// Pinned to a constant rather than read from the binary's mtime: a build-time
/// value baked into the artifact is reproducible, which an mtime is not.
pub fn discard_record_floor_ms() -> u64 {
    // 2026-10-01T00:00:00Z — this tree's post-`0.8.3.25` build epoch. Raised
    // deliberately, in a commit, never silently.
    const FLOOR: u64 = 1_759_276_800_000;
    // `max`, never the override alone: *"`R` never decreases"*, and the floor
    // is the thing that makes a first boot with no real-time clock fail closed.
    FLOOR.max(seam::r_override_ms())
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 30_000;

    fn at(f: u64) -> Clocks {
        Clocks::at(f, 0, S)
    }

    /// ⭐ **K-24's boundaries, both of them.** *"at a declared `S`,
    /// `F = end + S − 1` → valid, `F = end + S` → expired, `F = start − S − 1`
    /// → not yet valid"*.
    ///
    /// An implementation that flips either inequality reads as correct and
    /// disagrees with every other seat on exactly one millisecond — which is
    /// the class §5.5 pins the predicate to prevent.
    #[test]
    fn the_predicate_boundaries_are_where_s8_puts_them() {
        let start = 1_000_000;
        let end = 2_000_000;

        // The expired side is STRICT: `max(F, R) < end + S`.
        assert_eq!(
            validity(start, Some(end), &at(end + S - 1)),
            Validity::Valid,
            "one millisecond before `end + S` it is still valid"
        );
        assert_eq!(
            validity(start, Some(end), &at(end + S)),
            Validity::Expired,
            "at exactly `end + S` it is expired — `<`, not `<=`"
        );

        // The started side is NON-STRICT: `start − S ≤ F`.
        assert_eq!(
            validity(start, Some(end), &at(start - S)),
            Validity::Valid,
            "at exactly `start − S` it has started — `≤`, not `<`"
        );
        assert_eq!(
            validity(start, Some(end), &at(start - S - 1)),
            Validity::NotYetValid,
            "one millisecond earlier it has not"
        );
    }

    /// CAP-6 rule 2 — `ttl_ms: 0` is an empty interval, valid at **no**
    /// instant. A predicate written as two independent bounds admits it right
    /// in the middle of its own window.
    #[test]
    fn an_empty_interval_is_valid_at_no_instant() {
        assert_eq!(
            validity(1_000_000, Some(1_000_000), &at(1_000_000)),
            Validity::EmptyInterval,
            "`start < end` is a term of the predicate, not a sanity check"
        );
        // Including inside the skew window on either side, where the two
        // bounds alone would both pass.
        assert_eq!(
            validity(1_000_000, Some(1_000_000), &at(1_000_000 - S)),
            Validity::EmptyInterval
        );
    }

    /// ⭐ **`R` is on the EXPIRED side, and that is the whole safety
    /// argument.** *"A replay finds its record, or finds itself expired on
    /// `R`. A revoked capability finds its marker, or finds itself expired on
    /// `R`."*
    #[test]
    fn r_makes_a_backward_clock_step_fail_closed() {
        let start = 1_000_000;
        let end = 2_000_000;

        // The wall clock is set back to before the statement's end, but the
        // peer has already discarded state whose end was past it.
        let stepped_back = Clocks::at(start + 1, end + S + 1, S);
        assert_eq!(
            validity(start, Some(end), &stepped_back),
            Validity::Expired,
            "`max(F, R)` — a backward step cannot revive something whose record was \
             given up. This is what makes at-most-once and revocation independent of \
             the clock."
        );

        // CONTROL: with nothing discarded (`R` at its floor, below `end`), the
        // same backward step serves normally — which is the availability
        // property revision 5 restored by taking `D` OUT of the predicate.
        let nothing_discarded = Clocks::at(start + 1, 0, S);
        assert_eq!(
            validity(start, Some(end), &nothing_discarded),
            Validity::Valid,
            "*A peer that discarded nothing serves normally the moment the clock is \
             corrected* — which is false if `D` is in the predicate instead of `R`"
        );
    }

    #[test]
    fn a_statement_with_no_end_is_valid_for_ever_once_started() {
        assert_eq!(validity(1_000, None, &at(1_000_000)), Validity::Valid);
        assert_eq!(validity(1_000_000, None, &at(1_000)), Validity::NotYetValid);
    }

    /// `not_before` wins over `created_at` as `start` (§5.5).
    #[test]
    fn not_before_is_the_start_when_present() {
        // created_at long past, not_before in the future.
        assert_eq!(
            capability_validity(1_000, Some(9_000_000), Some(10_000_000), &at(1_000_000)),
            Validity::NotYetValid
        );
        // Without `not_before` the same token has started.
        assert_eq!(
            capability_validity(1_000, None, Some(10_000_000), &at(1_000_000)),
            Validity::Valid
        );
    }

    /// ⛔ **S-8's future-dating refusal, and the attack it closes.** A
    /// delegate that writes `created_at = expires_at − max_delegation_ttl`
    /// gets any lifetime it likes, because the bound was measured against a
    /// clock the constrained party chose.
    #[test]
    fn a_future_dated_link_is_refused_and_its_ttl_is_measured_from_f_plus_s() {
        let clocks = at(1_000_000);
        assert!(!link_is_future_dated(1_000_000, &clocks), "now is fine");
        assert!(
            !link_is_future_dated(1_000_000 + S, &clocks),
            "`F + S` is the boundary and is admitted — a clock merely early is not \
             an attack"
        );
        assert!(
            link_is_future_dated(1_000_000 + S + 1, &clocks),
            "past `F + S` is refused"
        );

        // The TTL measurement: a `created_at` ahead of `F` does not buy
        // lifetime, because the origin is clamped to `F + S`.
        let expires = 1_000_000 + S + 3_600_000;
        assert_eq!(
            child_ttl_ms(1_000_000 + S, expires, &clocks),
            3_600_000,
            "measured from `min(created_at, F + S)`"
        );
        assert_eq!(
            child_ttl_ms(0, expires, &clocks),
            expires,
            "a `created_at` in the PAST is used as-is — clamping it would shorten the \
             measured TTL and refuse links the caveat permits"
        );
    }

    /// A declared `S` above the protocol constant is not a declaration.
    #[test]
    fn a_declared_skew_is_bounded_by_s_max() {
        let c = Clocks::at(0, 0, S_MAX_MS * 10);
        assert_eq!(
            c.s_ms, S_MAX_MS,
            "`S ≤ S_MAX = 300 s` is a protocol constant, so a deployment cannot widen \
             its own tolerance past it — which is what W7 Knob 3's unbounded `δ` let a \
             deployment do"
        );
    }

    /// `R`'s floor is never 0 (S-5).
    #[test]
    fn the_discard_record_floor_is_never_zero() {
        assert!(
            discard_record_floor_ms() > 0,
            "*A first value is the implementation's build time or later, never 0* — an \
             `R` of 0 is correct only by accident, while nothing has been discarded"
        );
    }
}

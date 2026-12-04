//! ⛔ **A handoff moves the function: the holders of a function under a
//! quorum are the heads of its rotation roads** (IDENTITY repair set §7.12,
//! cut G). A **root** is a statement whose `attesting` is Q and that confers F
//! (an `identity-cert` or an `identity-rotation-recovery`); from a statement
//! S a **next step** is a handoff whose `target_cert` is S, found through the
//! `attesting` index (its `attesting` is S's `attested`, §4.3). A statement
//! **counts** where `identity_verify_link` passes for it and it is not ended;
//! it is a **link** where it has a next step for which `identity_verify_link`
//! passes, **ended or not**; a counted statement that is no link is a
//! **holder** (§7.12 rule 1 as amended, §7.15 rule 2). Bounded by `max_depth`.
//!
//! ⛔ **Nothing revives** (§7.14 item 1). An ended next step stopped counting,
//! so a recovery or retirement of a handoff left the cert it rotated with no
//! counted next step, and the key that handed off held again — the function
//! back to the thief when that key was the leak. ⛔ **And the walk counted what
//! the verifier refused** (§7.15 rule 1): its list was admissible and live, so
//! the anchor's revocation of a handoff (step 3) and a handoff to a confined
//! key (step 4a) still moved the function.
//!
//! ⛔ **Every reader whose subject is "who holds F under Q now" reads this
//! set, and no other** (rule 2): §6.0a phase 2 and phase 4
//! ([`crate::ops::configure`]), the arrival and local-create mint
//! ([`IdentityHandler::apply_cap_effects`](crate::handler::IdentityHandler)),
//! `walk_cert_chain_to_current_controller` (the `identity-resolved`
//! resolver), and `identity_anchor_for`'s certified check. Each looked up
//! `attesting == Q` and so never saw a handoff, whose `attesting` is the old
//! key: after a graceful roll the new key held no cap, was not the resolved
//! controller and was not anchored, while the old key kept all three.
//! `resolve_controller_for_grants` is the mint's own condition here (the cap
//! is minted only for a holder under `trusts_quorum`), so it reads this set
//! through the mint. Gate: `holder_lookup_sites` in `tests.rs`.

use std::collections::HashSet;

use entity_attestation::{AttestationData, DEFAULT_MAX_DEPTH};
use entity_hash::Hash;

use crate::kinds::{
    KIND_IDENTITY_CERT, KIND_IDENTITY_ROTATION_HANDOFF, KIND_IDENTITY_ROTATION_RECOVERY,
};
use crate::lifecycle::{ended_under, lifecycle_bindings};
use crate::validation::{identity_confers_function, identity_verify_link, IdentityCtx};

/// One statement on a road: its hash and body.
pub(crate) type Statement = (Hash, AttestationData);

/// One head: the statement that makes its `attested` key a holder now, and
/// its road back to the root, head first.
pub(crate) struct Holder {
    pub(crate) head: Statement,
    pub(crate) road: Vec<Statement>,
}

/// One walk's result: its heads, and every counted statement on a road.
#[derive(Default)]
pub(crate) struct Roads {
    pub(crate) heads: Vec<Holder>,
    /// Heads and links, in walk order.
    pub(crate) counted: Vec<Statement>,
}

impl Roads {
    /// Some head's `attested` is `key`.
    pub(crate) fn holds(&self, key: &Hash) -> bool {
        self.heads.iter().any(|h| h.head.1.attested == *key)
    }

    /// The holder whose head is `h`.
    pub(crate) fn head(&self, h: &Hash) -> Option<&Holder> {
        self.heads.iter().find(|x| x.head.0 == *h)
    }

    /// `h` is on a road, as a head or a link.
    pub(crate) fn is_counted(&self, h: &Hash) -> bool {
        self.counted.iter().any(|(c, _)| c == h)
    }

    /// Some statement on a road is attested by `key`: a link's key still
    /// signs what it signed (§4.3), so its certs keep verifying.
    pub(crate) fn on_road(&self, key: &Hash) -> bool {
        self.counted.iter().any(|(_, a)| a.attested == *key)
    }

    /// ⛔ **§7.10 amended: the bound is the holder's ROAD, not one statement.**
    /// For each head whose key is `key`, the earliest `expires_at` on its road
    /// (a link that expires fails the chain, so the key stops holding then);
    /// across several heads of one key, the latest of those, and a road with
    /// none imposes none; and no later than `record` (§7.6 rule 2). For a cert
    /// or a recovery the road is the statement itself; for a handoff it
    /// includes the cert it rotated.
    pub(crate) fn cap_expiry(&self, key: &Hash, record: Option<u64>) -> Option<u64> {
        let mut bound: Option<u64> = None;
        for h in self.heads.iter().filter(|h| h.head.1.attested == *key) {
            match h.road.iter().filter_map(|(_, a)| a.expires_at).min() {
                None => {
                    bound = None;
                    break;
                }
                Some(t) => bound = Some(bound.map_or(t, |b| b.max(t))),
            }
        }
        match (bound, record) {
            (Some(c), Some(r)) => Some(c.min(r)),
            (c, r) => c.or(r),
        }
    }
}

/// The handoffs of `s`: `attesting` is `s`'s `attested` and `target_cert` is
/// `s` — through the `attesting` index (§7.12 rule 2's `find_attestations_by`,
/// never `_targeting`, which matches on `attested`).
pub(crate) fn next_steps(s: &Statement, ctx: &IdentityCtx) -> Vec<Statement> {
    if s.1.attested == Hash::zero() {
        return Vec::new();
    }
    entity_attestation::find_attestations_by(
        &s.1.attested,
        |a| {
            a.kind() == Some(KIND_IDENTITY_ROTATION_HANDOFF)
                && crate::lifecycle::target_cert_of(a) == Some(s.0)
        },
        &ctx.attestation_ctx(),
    )
}

/// The rotation roads of `function` under `quorum_id`. A statement is a
/// **step** where `step` accepts it, ended or not, and **counts** where it is a
/// step and not `ended`: a counted statement with a step after it is a link,
/// and the walk goes on only into a counted one. A road longer than
/// `max_depth` yields no holder: a head past the bound is not known to be one.
pub(crate) fn rotation_roads(
    quorum_id: &Hash,
    function: &str,
    step: &dyn Fn(&Hash, &AttestationData) -> bool,
    ended: &dyn Fn(&Hash, &AttestationData) -> bool,
    ctx: &IdentityCtx,
) -> Roads {
    let mut out = Roads::default();
    if *quorum_id == Hash::zero() {
        return out;
    }
    let roots = entity_attestation::find_attestations_by(
        quorum_id,
        |a| {
            matches!(
                a.kind(),
                Some(KIND_IDENTITY_CERT | KIND_IDENTITY_ROTATION_RECOVERY)
            ) && identity_confers_function(a, function, ctx)
        },
        &ctx.attestation_ctx(),
    );
    let mut seen: HashSet<Hash> = HashSet::new();
    #[allow(clippy::type_complexity)]
    fn walk(
        road: Vec<Statement>,
        out: &mut Roads,
        seen: &mut HashSet<Hash>,
        step: &dyn Fn(&Hash, &AttestationData) -> bool,
        ended: &dyn Fn(&Hash, &AttestationData) -> bool,
        ctx: &IdentityCtx,
    ) {
        let s = road[0].clone();
        out.counted.push(s.clone());
        let steps: Vec<Statement> = next_steps(&s, ctx)
            .into_iter()
            .filter(|(h, a)| step(h, a))
            .collect();
        if steps.is_empty() {
            out.heads.push(Holder { head: s, road });
            return;
        }
        if road.len() >= DEFAULT_MAX_DEPTH {
            return;
        }
        for n in steps {
            if ended(&n.0, &n.1) {
                continue;
            }
            // Two counted handoffs of one statement are two holders (rule 4).
            if !seen.insert(n.0) {
                continue;
            }
            let mut r = Vec::with_capacity(road.len() + 1);
            r.push(n);
            r.extend(road.iter().cloned());
            walk(r, out, seen, step, ended, ctx);
        }
    }
    for root in roots {
        if seen.contains(&root.0) || !step(&root.0, &root.1) || ended(&root.0, &root.1) {
            continue;
        }
        seen.insert(root.0);
        walk(vec![root], &mut out, &mut seen, step, ended, ctx);
    }
    out
}

/// ⛔ **The one count every "who holds `controller` under Q now" reader
/// uses**: [`identity_verify_link`] — steps 1–4a, so what the verifier refuses
/// no road counts (§7.15 rules 1–2) — and item 55's bindings; ended under Q
/// (item 57) decides only whether the walk goes on. Run with the reader's
/// `ctx`, inside the resolution bound, which is thread-local and so rides
/// every nested call (go `-10-i` §1's resolver case). One walk is one
/// top-level verification (§7.15, *Cost*).
pub(crate) fn controller_holders(quorum_id: &Hash, ctx: &IdentityCtx) -> Roads {
    crate::validation::in_verification_scope(|| {
        rotation_roads(
            quorum_id,
            "controller",
            &|h, a| identity_verify_link(h, a, ctx).is_ok() && lifecycle_bindings(a, ctx).is_ok(),
            &|h, _| ended_under(h, quorum_id, ctx),
            ctx,
        )
    })
}

/// The keys an ending of `s` ends as holders (§3.6 `identity_is_ended`;
/// repair set §7.11 rule 2 amended): `s`'s own `attested` first, then every
/// key a handoff descending from `s` names. A handoff counts here when
/// identity's `admissible` holds for it and item 55 binds it; it is ended, so
/// liveness is not asked.
pub(crate) fn descendant_keys(s: &Statement, ctx: &IdentityCtx) -> Vec<Hash> {
    let mut keys = vec![s.1.attested];
    let mut seen: HashSet<Hash> = HashSet::from([s.0]);
    let mut frontier = vec![s.clone()];
    for _ in 0..DEFAULT_MAX_DEPTH {
        if frontier.is_empty() {
            break;
        }
        let mut next = Vec::new();
        for f in &frontier {
            for n in next_steps(f, ctx) {
                if seen.contains(&n.0)
                    || !crate::validation::identity_statement_verified(&n.0, &n.1, ctx)
                    || lifecycle_bindings(&n.1, ctx).is_err()
                {
                    continue;
                }
                seen.insert(n.0);
                if !keys.contains(&n.1.attested) {
                    keys.push(n.1.attested);
                }
                next.push(n);
            }
        }
        frontier = next;
    }
    keys
}

/// The root of `s`'s road: `s` itself unless it is a handoff, else its
/// `target_cert`'s root. `None` when a target is not found or the road is
/// longer than `max_depth`.
pub(crate) fn road_root(s: &Statement, ctx: &IdentityCtx) -> Option<Statement> {
    road_of(s, ctx).and_then(|r| r.last().cloned())
}

/// `s`'s road back to its root, `s` first: each handoff's `target_cert`, until
/// a statement that is not a handoff. `None` as for [`road_root`].
pub(crate) fn road_of(s: &Statement, ctx: &IdentityCtx) -> Option<Vec<Statement>> {
    let mut road = vec![s.clone()];
    for _ in 0..=DEFAULT_MAX_DEPTH {
        let cur = road.last().expect("non-empty");
        if cur.1.kind() != Some(KIND_IDENTITY_ROTATION_HANDOFF) {
            return Some(road);
        }
        let next = crate::lifecycle::lifecycle_target(&cur.1, ctx)
            .ok()
            .flatten()?;
        road.push(next);
    }
    None
}

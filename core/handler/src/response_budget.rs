//! The frame budget a bulk response is built under — the `deferred` proposal
//! (`PROPOSAL-A-RESPONSE-THAT-STOPS-AT-THE-FRAME-BUDGET-DEFERS-THE-REST-AND-MISSING-STAYS-TERMINAL`,
//! DRAFT 2), D-1, D-2 and D-5.
//!
//! ⛔ **One rule, every responder.** `system/content` `get` and `system/revision`
//! `fetch-entities` both place their requested entities through
//! [`plan`]; neither restates the predicate.
//!
//! The caller of `plan` owns the other half of D-1: a hash this responder
//! does not serve (not held, not admitted, not in the snapshot) is `missing`
//! and is never placed, at every budget (`DEFER-TERMINAL`).

/// Default frame budget for a bulk response, in bytes: the 16 MiB maximum
/// frame (core §4.10 (a), `entity_wire::DEFAULT_MAX_FRAME_SIZE`) less a 64 KiB
/// margin for the response envelope and its signature. The hash lists are not
/// in the margin: [`plan`] costs them per request.
pub const DEFAULT_RESPONSE_FRAME_BUDGET: u64 = (16 * 1024 * 1024) - (64 * 1024);

/// The code an operation answers, with `502`, when it fails as a whole because
/// an entity it needs is `too_large` (the `deferred` proposal DRAFT 3, D-5): a
/// `pull`, a content-closure fetch. Distinct from every code a caller retries,
/// because it is not retried on this connection. A responder never answers it
/// as a status: it lists the hash in `too_large` inside a `200`.
pub const CODE_ENTITY_TOO_LARGE: &str = "entity_too_large";

/// What one `system/hash` costs in a result list: a 33-byte bstr and its
/// 2-byte header.
pub const HASH_LIST_ENTRY_COST: u64 = 35;

/// What an entity costs in the response's `included` map, from its header
/// alone, so it is known before the body is read: 33 (the hash key) + 32
/// (entry framing and map overhead) + the type + the data.
pub fn included_entry_cost(header: &entity_store::Header) -> u64 {
    65u64
        .saturating_add(header.entity_type.len() as u64)
        .saturating_add(header.size)
}

/// Where a served entity goes in the response ([`plan`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// In `included`, and its hash in `found`.
    Include,
    /// In `deferred`: it fits a response, and not this one (D-1).
    Defer,
    /// In `missing` and `too_large`: no response on this connection can carry
    /// it (D-5). Not asked for again on it.
    TooLarge,
}

/// Place every requested hash of one response, in request order.
///
/// `served[i]` is the cost ([`included_entry_cost`]) of the i-th requested
/// hash, or `None` when this responder does not serve it — not held, not
/// admitted, not in the snapshot — which is `missing` at every budget and is
/// never placed (`DEFER-TERMINAL`). The answer is index for index.
///
/// The lists are costed exactly before anything is placed: one entry per
/// requested hash, since each lands in exactly one of `found`, `missing` or
/// `deferred`, and one more per `too_large`. So a list never grows a response
/// past the budget after its entities are placed, and nothing is reserved that
/// will not be written.
///
/// - **Too large** when it cannot fit even alone: in a response naming only it
///   (D-5). Said at every position, and it does not fill the response. ⚠ Never
///   judged against this request's lists: `too_large` tells the caller not to
///   ask again, and a response crowded by a long request is a reason to defer.
/// - **Defer** once one entity has not fitted, and every later one too:
///   `found` is a prefix of what the request served, so a re-ask for
///   `deferred` resumes it in order.
/// - **Include** otherwise. The first entity placed is included or too large,
///   so a response makes progress (D-2) — unless the request's own lists leave
///   no room for an entity that fits alone, which only a request whose hash
///   list is near the frame budget in size can do. A caller sizes its requests
///   to its own budget (`EXTENSION-CONTENT` §7.1).
pub fn plan(frame_budget: u64, served: &[Option<u64>]) -> Vec<Option<Placement>> {
    let too_large = |cost: u64| cost.saturating_add(2 * HASH_LIST_ENTRY_COST) > frame_budget;
    let entries = served.len() + served.iter().flatten().filter(|c| too_large(**c)).count();
    let mut used = (entries as u64).saturating_mul(HASH_LIST_ENTRY_COST);
    let mut full = false;
    served
        .iter()
        .map(|cost| {
            let cost = (*cost)?;
            Some(if too_large(cost) {
                Placement::TooLarge
            } else if full || used.saturating_add(cost) > frame_budget {
                full = true;
                Placement::Defer
            } else {
                used = used.saturating_add(cost);
                Placement::Include
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use Placement::*;

    const E: u64 = HASH_LIST_ENTRY_COST;

    /// D-1, D-2, D-5 at the boundary.
    #[test]
    fn plan_includes_a_prefix_defers_the_rest_and_says_too_large_anywhere() {
        // Five requested, one not served, one too large: six list entries.
        let limit = 6 * E + 100;
        let alone_max = limit - 2 * E;
        assert_eq!(
            plan(
                limit,
                &[Some(alone_max + 1), None, Some(60), Some(60), Some(1)]
            ),
            vec![
                Some(TooLarge),
                None,
                Some(Include),
                Some(Defer),
                Some(Defer)
            ],
            "a later, smaller one is not reordered in"
        );
        assert_eq!(
            // Three requested, one too large: four entries, 170 bytes of room.
            plan(limit, &[Some(100), Some(100), Some(alone_max + 1)]),
            vec![Some(Include), Some(Defer), Some(TooLarge)],
            "too large is said after the response is full too"
        );
        assert_eq!(
            plan(5 * E + 100, &[Some(100), None, None, None, None]),
            vec![Some(Include), None, None, None, None],
            "fits beside the exact lists: progress"
        );
    }

    /// ⚠ An entity that fits alone and is crowded out by a long request's lists
    /// is deferred, never too large.
    #[test]
    fn plan_never_calls_an_entity_too_large_because_the_lists_are_long() {
        let limit = 10 * E;
        let cost = limit - 2 * E;
        let placed = plan(limit, &[Some(cost); 9]);
        assert!(placed.iter().all(|p| *p == Some(Defer)), "{placed:?}");
    }
}

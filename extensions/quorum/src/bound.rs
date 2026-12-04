//! ⛔ **The resolution bound spans every hop** (companion DRAFT 11 item 29;
//! QUORUM §5.2).
//!
//! §5.2's depth and its set of resolutions IN PROGRESS are carried through
//! every registered verifier (item 26), resolver and liveness check reached
//! within one top-level call. The hop is the danger: a member slot resolves
//! through IDENTITY, which verifies a controller cert as a quorum's statement,
//! which resolves THAT quorum's members — and a per-invocation `visited` set
//! restarts at every such hop, so a cyclic identity recursed until the stack
//! died (go's peer did, on one unsigned attestation).
//!
//! **The bound is thread-local, scoped to the outermost resolution on the
//! stack.** Every hop is a synchronous call (no `.await` between a reader and
//! the resolutions it causes), so the call stack IS the top-level call, and a
//! nested context cannot restart the bound by being built fresh — which is the
//! defect item 29 fixes, made unrepresentable instead of remembered.
//!
//! - *Visited* means **in progress**: a member resolved again after it
//!   finished is not a cycle (a diamond is not a cycle).
//! - A slot whose resolution meets one in progress, or exceeds
//!   [`MAX_RESOLVER_DEPTH`], or resolves to nothing, **contributes no signer**
//!   and the rest of the set resolves — never an error at the set, which would
//!   give one member a veto over the update that removes it.
//! - A finished resolution is reused within the top-level call **unless** it
//!   met a resolution in progress or the depth bound: its answer then depends
//!   on the stack it ran under.

use std::cell::RefCell;
use std::collections::HashMap;

use entity_hash::Hash;

use crate::resolver::MAX_RESOLVER_DEPTH;

#[derive(Default)]
struct Bound {
    /// Resolutions in progress, outermost first, each with whether it met a
    /// resolution in progress or the depth bound (its answer is stack-bound).
    stack: Vec<(Hash, Option<u64>, bool)>,
    /// Finished, stack-independent resolutions: `(member, as_of) → peer`.
    memo: HashMap<(Hash, Option<u64>), Option<Hash>>,
}

thread_local! {
    static BOUND: RefCell<Bound> = RefCell::new(Bound::default());
}

/// What a member slot's resolution came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotOutcome {
    /// The member resolved to this signer.
    Resolved(Hash),
    /// The resolver found nothing for the member.
    Unresolved,
    /// The member's resolution was already in progress (a cycle).
    Cycle,
    /// The resolution would exceed `MAX_RESOLVER_DEPTH`.
    DepthExceeded,
}

/// Resolve one member slot under the bound. `resolve` runs at most once, and
/// only when the slot is neither in progress nor past the depth bound.
pub fn resolve_member(
    member: Hash,
    as_of: Option<u64>,
    resolve: impl FnOnce() -> Option<Hash>,
) -> SlotOutcome {
    enum Enter {
        Memo(Option<Hash>),
        Void(SlotOutcome),
        Run,
    }
    let enter = BOUND.with(|b| {
        let mut b = b.borrow_mut();
        if let Some(hit) = b.memo.get(&(member, as_of)) {
            return Enter::Memo(*hit);
        }
        let in_progress = b.stack.iter().any(|(m, _, _)| *m == member);
        let too_deep = b.stack.len() >= MAX_RESOLVER_DEPTH;
        if in_progress || too_deep {
            // Every resolution now on the stack answers under this void.
            for frame in b.stack.iter_mut() {
                frame.2 = true;
            }
            return Enter::Void(if in_progress {
                SlotOutcome::Cycle
            } else {
                SlotOutcome::DepthExceeded
            });
        }
        b.stack.push((member, as_of, false));
        Enter::Run
    });
    let result = match enter {
        Enter::Memo(r) => r,
        Enter::Void(v) => return v,
        Enter::Run => {
            // Pop even if `resolve` panics, so a caught panic cannot leave the
            // thread holding a frame that voids every later resolution.
            struct Frame;
            impl Drop for Frame {
                fn drop(&mut self) {
                    BOUND.with(|b| {
                        b.borrow_mut().stack.pop();
                    });
                }
            }
            let (r, tainted) = {
                let _frame = Frame;
                let r = resolve();
                let tainted = BOUND.with(|b| b.borrow().stack.last().is_some_and(|f| f.2));
                (r, tainted)
            };
            BOUND.with(|b| {
                let mut b = b.borrow_mut();
                if b.stack.is_empty() {
                    // The outermost resolution ended: nothing it learned
                    // outlives its top-level call.
                    b.memo.clear();
                } else if !tainted {
                    b.memo.insert((member, as_of), r);
                }
            });
            r
        }
    };
    match result {
        Some(h) => SlotOutcome::Resolved(h),
        None => SlotOutcome::Unresolved,
    }
}

#[cfg(test)]
pub(crate) fn depth() -> usize {
    BOUND.with(|b| b.borrow().stack.len())
}

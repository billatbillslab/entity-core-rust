//! The §3.2 cascade depth, carried by the write rather than counted by the
//! dispatcher (PLAN-2026-11-18-a step 4).
//!
//! ⛔ **A depth counter shared by every write is a sum of unrelated writes once
//! a consumer can wait.** It was one `Mutex<u32>` on the dispatcher, incremented
//! around each Phase-1 run. That measured *this* cascade only while every
//! cascade was one synchronous call stack. With a consumer that awaits a disk
//! read, a second write starts while the first is suspended inside its hooks,
//! reads the first one's depth as its own, and 32 concurrent writes refuse each
//! other `409 cascade_depth_exceeded` at depth 1.
//!
//! So the depth is the cascade's: installed for the duration of a synchronous
//! hook run ([`enter`]), and per poll for an awaited one ([`AtDepth`]), exactly
//! as `scope` installs the write scope. A write reads its parent's depth from
//! what is installed on the thread polling it, and a task the cascade spawns
//! starts at 0 — it is not inside the cascade's call, so it is not inside its
//! depth either.
//!
//! Keyed by dispatcher, so a cascade that dispatches into a second peer in the
//! same process (a local cross-peer dispatch) does not hand that peer its own
//! depth. Across peers the bound is the chain accumulator's, not this one's.

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

thread_local! {
    static DEPTHS: RefCell<Vec<(usize, u32)>> = const { RefCell::new(Vec::new()) };
}

/// The depth of the cascade being run on this thread for `dispatcher`, or 0
/// outside any.
pub(crate) fn current(dispatcher: usize) -> u32 {
    DEPTHS.with(|d| {
        d.borrow()
            .iter()
            .find(|(id, _)| *id == dispatcher)
            .map_or(0, |(_, depth)| *depth)
    })
}

/// Installs `depth` for `dispatcher` until dropped, then restores what was
/// installed before. Drops on unwind too, so a panicking hook leaves no depth
/// behind.
pub(crate) struct Entered {
    dispatcher: usize,
    previous: Option<u32>,
}

pub(crate) fn enter(dispatcher: usize, depth: u32) -> Entered {
    let previous = DEPTHS.with(|d| {
        let mut d = d.borrow_mut();
        match d.iter_mut().find(|(id, _)| *id == dispatcher) {
            Some(slot) => Some(std::mem::replace(&mut slot.1, depth)),
            None => {
                d.push((dispatcher, depth));
                None
            }
        }
    });
    Entered {
        dispatcher,
        previous,
    }
}

impl Drop for Entered {
    fn drop(&mut self) {
        // `try_with`: a guard dropped while the thread-local is torn down
        // (thread exit) has nothing left to restore.
        let _ = DEPTHS.try_with(|d| {
            let mut d = d.borrow_mut();
            let at = d.iter().position(|(id, _)| *id == self.dispatcher);
            match (at, self.previous) {
                (Some(i), Some(previous)) => d[i].1 = previous,
                (Some(i), None) => {
                    d.swap_remove(i);
                }
                (None, _) => {}
            }
        });
    }
}

/// `fut`, polled with `depth` installed for `dispatcher`: an awaited Phase-1
/// run, whose consumers' own writes nest one level below it on whichever thread
/// polls it.
pub(crate) struct AtDepth<F> {
    dispatcher: usize,
    depth: u32,
    fut: F,
}

pub(crate) fn at_depth<F: Future>(dispatcher: usize, depth: u32, fut: F) -> AtDepth<F> {
    AtDepth {
        dispatcher,
        depth,
        fut,
    }
}

impl<F: Future> Future for AtDepth<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        // SAFETY: `fut` is structurally pinned and never moved; the other
        // fields are `Copy` and only read.
        let this = unsafe { self.get_unchecked_mut() };
        let _installed = enter(this.dispatcher, this.depth);
        unsafe { Pin::new_unchecked(&mut this.fut) }.poll(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_depth_is_restored_when_its_run_ends_and_is_per_dispatcher() {
        assert_eq!(current(1), 0);
        {
            let _a = enter(1, 1);
            {
                let _b = enter(1, 2);
                let _other = enter(2, 7);
                assert_eq!((current(1), current(2)), (2, 7));
            }
            assert_eq!((current(1), current(2)), (1, 0));
        }
        assert_eq!(current(1), 0);
    }

    #[test]
    fn an_awaited_run_carries_its_depth_only_while_it_is_polled() {
        let fut = at_depth(9, 3, async { current(9) });
        assert_eq!(current(9), 0, "nothing installed before the poll");
        assert_eq!(futures::executor::block_on(fut), 3);
        assert_eq!(current(9), 0, "nothing left after it");
    }
}

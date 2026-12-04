//! `rm <path>` — remove the entity at a path, and say what happened.
//!
//! Awaits `PeerBinding::remove_entity_awaited` on the dispatcher's spawn and
//! streams *removed*, *nothing there* or the failure. A binding that does not
//! report the outcome (the trait default) prints `rm: <path>` as before.
//!
//! Factored per guide §8.1 four-layer model: `rm_op` is the typed
//! verb-op (fire-and-forget, for non-shell consumers); `rm_op_awaited` is
//! the one `rm` calls; `rm` is the verb-parser. Alias expansion happens at
//! the dispatcher tier — `rm` receives an already-expanded path arg.

use tokio::sync::mpsc;

use crate::binding::PeerBinding;
use crate::path;
use crate::result::{ShellError, StreamChunk, VerbOutput};
use crate::runtime::BoxFuture;
use crate::shell::Shell;

fn check_target(target: &str) -> Result<(), ShellError> {
    if path::peer_id_of(target).is_none() {
        return Err(ShellError::usage(format!(
            "rm: invalid path '{}' (expected /<peer_id>/...)",
            target
        )));
    }
    Ok(())
}

/// Verb-op (§8.1). Remove the entity at `target` (an absolute path —
/// already alias-expanded by the dispatcher) without waiting for the
/// outcome. The shell's `rm` uses [`rm_op_awaited`].
pub fn rm_op(binding: &dyn PeerBinding, target: &str) -> Result<VerbOutput, ShellError> {
    check_target(target)?;
    binding.remove_entity(binding.peer_id(), target);
    Ok(VerbOutput::Message(format!("rm: {}", target)))
}

/// [`rm_op`] that **waits for the remove and reports it** (entity-browser-rust
/// `B-170`). The fire-and-forget form printed `rm: <path>` whatever happened,
/// so a shell bound to peer A told `rm @primary/…` (primary B) removed nothing
/// from A's tree and looked as if it had. ⛔ *Nothing there* is a not-found
/// failure, as `cat`'s is: a script, or a test, must be able to tell.
pub fn rm_op_awaited<S>(
    binding: &dyn PeerBinding,
    target: &str,
    spawn: S,
) -> Result<VerbOutput, ShellError>
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    check_target(target)?;
    let (tx, rx) = mpsc::channel::<StreamChunk>(4);
    let _ = tx.try_send(StreamChunk::Dispatched(format!("→ rm {target}")));
    let remove = binding.remove_entity_awaited(binding.peer_id(), target);
    let path = target.to_string();
    spawn(Box::pin(async move {
        let chunk = match remove.await {
            Ok(Some(true)) => StreamChunk::Complete(format!("rm: removed {path}")),
            Ok(Some(false)) => {
                StreamChunk::Failed(ShellError::not_found(format!("rm: nothing there: {path}")))
            }
            Ok(None) => StreamChunk::Complete(format!("rm: {path}")),
            Err(e) => StreamChunk::Failed(ShellError::dispatch(format!("✗ rm {path}: {e}"))),
        };
        let _ = tx.send(chunk).await;
    }));
    Ok(VerbOutput::Lines(rx))
}

/// Verb-parser (§8.1). Resolves the path arg against the shell's
/// working directory, then calls [`rm_op_awaited`].
pub fn rm<S>(
    shell: &Shell,
    args: &[&str],
    binding: &dyn PeerBinding,
    spawn: S,
) -> Result<VerbOutput, ShellError>
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    let target_arg = args
        .first()
        .ok_or_else(|| ShellError::usage("rm: usage: rm <path>"))?;
    let target = path::resolve(shell.wd(), target_arg);
    rm_op_awaited(binding, &target, spawn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::{EntityRead, TreeListingEntry};
    use std::cell::RefCell;
    use std::collections::HashSet;

    /// A binding over a set of bound paths, per peer: `remove_entity_awaited`
    /// answers whether one was there. `reports: false` leaves the trait
    /// default (fire-and-forget, outcome not reported).
    struct StubBinding {
        bound: String,
        held: RefCell<HashSet<(String, String)>>,
        removed: RefCell<Vec<String>>,
        reports: bool,
        fails: bool,
    }

    impl StubBinding {
        fn new(bound: &str, held: &[(&str, &str)]) -> Self {
            Self {
                bound: bound.into(),
                held: RefCell::new(
                    held.iter()
                        .map(|(p, q)| (p.to_string(), q.to_string()))
                        .collect(),
                ),
                removed: RefCell::new(Vec::new()),
                reports: true,
                fails: false,
            }
        }
    }

    impl PeerBinding for StubBinding {
        fn peer_id(&self) -> &str {
            &self.bound
        }
        fn primary_peer_id(&self) -> String {
            self.bound.clone()
        }
        fn peer_ids(&self) -> Vec<String> {
            vec![self.bound.clone()]
        }
        fn connected_peers(&self) -> Vec<String> {
            Vec::new()
        }
        fn peer_label(&self, _pid: &str) -> Option<String> {
            None
        }
        fn tree_listing(&self, _pid: &str, _prefix: &str) -> Vec<TreeListingEntry> {
            Vec::new()
        }
        fn get_entity(&self, _pid: &str, _path: &str) -> Option<EntityRead> {
            None
        }
        fn remove_entity(&self, _pid: &str, path: &str) {
            self.removed.borrow_mut().push(path.to_string());
        }
        fn remove_entity_awaited(
            &self,
            pid: &str,
            path: &str,
        ) -> BoxFuture<'static, Result<Option<bool>, String>> {
            if !self.reports {
                self.remove_entity(pid, path);
                return Box::pin(async { Ok(None) });
            }
            if self.fails {
                return Box::pin(async { Err("store refused".to_string()) });
            }
            self.removed.borrow_mut().push(path.to_string());
            let was = self
                .held
                .borrow_mut()
                .remove(&(pid.to_string(), path.to_string()));
            Box::pin(async move { Ok(Some(was)) })
        }
    }

    /// Run `rm` with a spawn that drives the producer to the end, then drain.
    fn rm_streamed(binding: &dyn PeerBinding, arg: &str) -> Result<Vec<String>, ShellError> {
        let shell = Shell::with_wd(binding.peer_id(), format!("/{}/", binding.peer_id()));
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        match rm(&shell, &[arg], binding, |f| rt.block_on(f))? {
            VerbOutput::Lines(mut rx) => {
                let mut out = Vec::new();
                while let Ok(c) = rx.try_recv() {
                    out.push(match c {
                        StreamChunk::Dispatched(t)
                        | StreamChunk::Line(t)
                        | StreamChunk::Complete(t) => t,
                        StreamChunk::Failed(e) => format!("FAILED {:?} {}", e.code, e.message),
                    });
                }
                Ok(out)
            }
            other => panic!("expected a stream, got {other:?}"),
        }
    }

    #[test]
    fn missing_arg_returns_usage() {
        let b = StubBinding::new("alice", &[]);
        let shell = Shell::with_wd("alice", "/alice/");
        let err = rm(&shell, &[], &b, |_| {}).unwrap_err();
        assert_eq!(err.code, crate::result::ErrorCode::Usage);
    }

    #[test]
    fn a_bound_entity_is_removed_and_says_so() {
        let b = StubBinding::new("alice", &[("alice", "/alice/notes/today")]);
        let rows = rm_streamed(&b, "notes/today").unwrap();
        assert_eq!(
            rows,
            ["→ rm /alice/notes/today", "rm: removed /alice/notes/today"]
        );
        assert!(b.held.borrow().is_empty());
    }

    /// ⛔ `B-170`: a shell bound to alice, told to remove a path under bob,
    /// removes nothing from alice's tree — and must SAY so, not print
    /// `rm: <path>` as if it had (entity-browser-rust Phase 26.9).
    #[test]
    fn nothing_there_is_a_not_found_failure_not_a_success() {
        let b = StubBinding::new("alice", &[("bob", "/bob/themes/ghost")]);
        let rows = rm_streamed(&b, "/bob/themes/ghost").unwrap();
        assert_eq!(rows[0], "→ rm /bob/themes/ghost");
        assert_eq!(
            rows[1],
            "FAILED NotFound rm: nothing there: /bob/themes/ghost"
        );
        assert_eq!(b.held.borrow().len(), 1, "bob's entity is untouched");
    }

    #[test]
    fn a_failed_remove_is_reported() {
        let mut b = StubBinding::new("alice", &[("alice", "/alice/x")]);
        b.fails = true;
        let rows = rm_streamed(&b, "x").unwrap();
        assert_eq!(rows[1], "FAILED Dispatch ✗ rm /alice/x: store refused");
    }

    /// A binding that does not report the outcome (the trait default) still
    /// removes, and prints what `rm` always printed.
    #[test]
    fn a_binding_that_does_not_report_keeps_the_old_message() {
        let mut b = StubBinding::new("alice", &[]);
        b.reports = false;
        let rows = rm_streamed(&b, "notes/today").unwrap();
        assert_eq!(rows, ["→ rm /alice/notes/today", "rm: /alice/notes/today"]);
        assert_eq!(b.removed.borrow().as_slice(), &["/alice/notes/today"]);
    }

    #[test]
    fn rm_op_removes_at_resolved_target() {
        let b = StubBinding::new("alice", &[]);
        let result = rm_op(&b, "/alice/notes/today").unwrap();
        assert!(matches!(result, VerbOutput::Message(ref m) if m == "rm: /alice/notes/today"));
        assert_eq!(b.removed.borrow().as_slice(), &["/alice/notes/today"]);
    }

    #[test]
    fn an_unqualified_target_is_a_usage_error() {
        let b = StubBinding::new("alice", &[]);
        let err = rm_op_awaited(&b, "notes", |_| {}).unwrap_err();
        assert_eq!(err.code, crate::result::ErrorCode::Usage);
    }
}

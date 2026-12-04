//! `put <path> <type> [<json-body>]` — write an entity into the tree.
//!
//! Renamed from `set` per `GUIDE-SHELL-FRAMING.md` §4.5 (cross-impl
//! 9-core convergence with `EXTENSION-TREE` primitive ops). Awaits
//! `PeerBinding::put_entity_awaited` on the dispatcher's spawn and streams
//! *kept*, or the failure; a binding that does not report the outcome (the
//! trait default) prints `put: <path> (type=…)` as before. JSON parsing of
//! the optional body is the embedding's concern — see the trait docs.
//!
//! Factored per guide §8.1 four-layer model: `put_op` is the typed
//! verb-op (fire-and-forget, for non-shell consumers); `put_op_awaited` is
//! the one `put` calls; `put` is the verb-parser. Alias expansion happens at
//! the dispatcher tier — `put` receives an already-expanded path arg.

use tokio::sync::mpsc;

use crate::binding::PeerBinding;
use crate::path;
use crate::result::{ShellError, StreamChunk, VerbOutput};
use crate::runtime::BoxFuture;
use crate::shell::Shell;

fn check_target(target: &str) -> Result<(), ShellError> {
    if path::peer_id_of(target).is_none() {
        return Err(ShellError::usage(format!(
            "put: invalid path '{}' (expected /<peer_id>/...)",
            target
        )));
    }
    Ok(())
}

/// Verb-op (§8.1). Write a `type_name`-typed entity at `target` (an
/// absolute path — already alias-expanded by the dispatcher), with an
/// optional CBOR body parsed by the embedding.
pub fn put_op(
    binding: &dyn PeerBinding,
    target: &str,
    type_name: &str,
    params_text: Option<String>,
) -> Result<VerbOutput, ShellError> {
    check_target(target)?;
    binding
        .put_entity(binding.peer_id(), target, type_name, params_text)
        .map_err(|e| ShellError::dispatch(format!("put: {}", e)))?;
    Ok(VerbOutput::Message(format!(
        "put: {} (type={})",
        target, type_name
    )))
}

/// [`put_op`] that **waits for the write and reports it** (entity-browser-rust
/// `B-176`). The fire-and-forget form printed `put: <path>` whatever happened,
/// as `rm` did before `B-170`.
pub fn put_op_awaited<S>(
    binding: &dyn PeerBinding,
    target: &str,
    type_name: &str,
    params_text: Option<String>,
    spawn: S,
) -> Result<VerbOutput, ShellError>
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    check_target(target)?;
    let (tx, rx) = mpsc::channel::<StreamChunk>(4);
    let _ = tx.try_send(StreamChunk::Dispatched(format!("→ put {target}")));
    let writing = binding.put_entity_awaited(binding.peer_id(), target, type_name, params_text);
    let (path, type_name) = (target.to_string(), type_name.to_string());
    spawn(Box::pin(async move {
        let chunk = match writing.await {
            Ok(true) => StreamChunk::Complete(format!("put: kept {path} (type={type_name})")),
            Ok(false) => StreamChunk::Complete(format!("put: {path} (type={type_name})")),
            Err(e) => StreamChunk::Failed(ShellError::dispatch(format!("put: {e}"))),
        };
        let _ = tx.send(chunk).await;
    }));
    Ok(VerbOutput::Lines(rx))
}

/// Verb-parser (§8.1). Resolves the path arg against the shell's
/// working directory, joins any trailing args into a JSON body, then
/// calls [`put_op_awaited`].
pub fn put<S>(
    shell: &Shell,
    args: &[&str],
    binding: &dyn PeerBinding,
    spawn: S,
) -> Result<VerbOutput, ShellError>
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    if args.len() < 2 {
        return Err(ShellError::usage(
            "put: usage: put <path> <type> [<json-body>]",
        ));
    }
    let path_arg = args[0];
    let type_name = args[1];
    let target = path::resolve(shell.wd(), path_arg);
    let params_text = if args.len() > 2 {
        let joined = args[2..].join(" ");
        if joined.trim().is_empty() {
            None
        } else {
            Some(joined)
        }
    } else {
        None
    };
    put_op_awaited(binding, &target, type_name, params_text, spawn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::{EntityRead, TreeListingEntry};
    use std::cell::RefCell;

    struct StubBinding {
        bound: String,
        writes: RefCell<Vec<(String, String, Option<String>)>>,
        err: Option<String>,
        /// `false` leaves the trait default (dispatched, not reported).
        reports: bool,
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
        fn put_entity(
            &self,
            _pid: &str,
            path: &str,
            entity_type: &str,
            params_text: Option<String>,
        ) -> Result<(), String> {
            if let Some(e) = &self.err {
                return Err(e.clone());
            }
            self.writes
                .borrow_mut()
                .push((path.to_string(), entity_type.to_string(), params_text));
            Ok(())
        }
        fn put_entity_awaited(
            &self,
            pid: &str,
            path: &str,
            entity_type: &str,
            params_text: Option<String>,
        ) -> BoxFuture<'static, Result<bool, String>> {
            let done = self.put_entity(pid, path, entity_type, params_text);
            let reports = self.reports;
            Box::pin(async move { done.map(|()| reports) })
        }
    }

    /// Run `put` with a spawn that drives the producer to the end, then drain.
    fn put_streamed(binding: &dyn PeerBinding, args: &[&str]) -> Result<Vec<String>, ShellError> {
        let shell = Shell::with_wd(binding.peer_id(), format!("/{}/", binding.peer_id()));
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        match put(&shell, args, binding, |f| rt.block_on(f))? {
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

    fn stub(err: Option<&str>, reports: bool) -> StubBinding {
        StubBinding {
            bound: "alice".into(),
            writes: RefCell::new(Vec::new()),
            err: err.map(str::to_string),
            reports,
        }
    }

    #[test]
    fn too_few_args_returns_usage() {
        let b = stub(None, false);
        let shell = Shell::with_wd("alice", "/alice/");
        let err = put(&shell, &["only-path"], &b, |_| {}).unwrap_err();
        assert_eq!(err.code, crate::result::ErrorCode::Usage);
    }

    /// ⭐ `B-176`: a binding that reports says *kept*; the default (no report)
    /// keeps the old line, so an embedding that never implemented the awaited
    /// form reads exactly as before.
    #[test]
    fn a_reporting_binding_says_kept_and_the_default_says_what_it_did_before() {
        let b = stub(None, true);
        let out = put_streamed(&b, &["notes/today", "app/note"]).unwrap();
        assert_eq!(
            out,
            vec![
                "→ put /alice/notes/today",
                "put: kept /alice/notes/today (type=app/note)"
            ]
        );
        let writes = b.writes.borrow();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, "/alice/notes/today");
        assert_eq!(writes[0].1, "app/note");
        assert!(writes[0].2.is_none());

        let d = stub(None, false);
        let out = put_streamed(&d, &["notes/today", "app/note"]).unwrap();
        assert_eq!(out[1], "put: /alice/notes/today (type=app/note)");
    }

    #[test]
    fn forwards_json_body_to_binding() {
        let b = stub(None, true);
        put_streamed(&b, &["x", "t", "{\"k\":1}"]).unwrap();
        let writes = b.writes.borrow();
        assert_eq!(writes[0].2.as_deref(), Some("{\"k\":1}"));
    }

    /// A refused or failed write is a dispatch failure in the stream, never a
    /// *kept* line, on both the reporting and the default road.
    #[test]
    fn binding_error_becomes_a_dispatch_failure() {
        for reports in [true, false] {
            let b = stub(Some("bad cbor"), reports);
            let out = put_streamed(&b, &["x", "t"]).unwrap();
            assert!(
                out[1].starts_with("FAILED Dispatch"),
                "reports={reports}: {out:?}"
            );
            assert!(out[1].contains("bad cbor"), "reports={reports}: {out:?}");
        }
    }

    #[test]
    fn put_op_writes_at_resolved_target() {
        let b = stub(None, false);
        put_op(&b, "/alice/notes/today", "app/note", None).unwrap();
        let writes = b.writes.borrow();
        assert_eq!(writes[0].0, "/alice/notes/today");
        assert_eq!(writes[0].1, "app/note");
    }
}

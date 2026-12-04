//! `cat` — print the entity at a path.
//!
//! Reads via `PeerBinding::get_entity`, and when that misses on an entity
//! that is bound (a body on disk), awaits `PeerBinding::load_entity` and
//! streams the answer; formats the body with
//! `crate::format::entity_data` (CBOR pretty-print with hex fallback);
//! returns an `EntityView` carrying path, type, byte length, and body.
//!
//! Factored per guide §8.1 four-layer model: `cat_op` is the typed
//! verb-op (reusable by non-shell consumers), `cat` is the thin
//! verb-parser that resolves args against shell state and calls the
//! op. Alias expansion happens at the dispatcher tier — verb-parsers
//! receive already-expanded path arguments.

use tokio::sync::mpsc;

use crate::binding::PeerBinding;
use crate::format;
use crate::path;
use crate::result::{EntityView, ShellError, StreamChunk, VerbOutput};
use crate::runtime::BoxFuture;
use crate::shell::Shell;

/// Verb-op (§8.1). Read the entity at `target` (an absolute path —
/// already alias-expanded by the dispatcher) and produce an
/// `EntityView`. Reusable from non-shell consumers (palette forms,
/// admin panels) without going through the verb-parser.
pub fn cat_op(binding: &dyn PeerBinding, target: &str) -> Result<VerbOutput, ShellError> {
    let Some(entity) = binding.get_entity(binding.peer_id(), target) else {
        // ⛔ Bound but not readable synchronously (a large body kept on disk) is
        // not "not found": say what is there.
        if let Some((entity_type, size)) = binding.entity_header(binding.peer_id(), target) {
            return Ok(VerbOutput::Entity(EntityView {
                path: target.to_string(),
                entity_type,
                byte_len: size as usize,
                body: format!("({size} bytes, kept on disk: too large for cat to read here)"),
            }));
        }
        return Err(ShellError::not_found(format!("cat: not found: {}", target)));
    };
    let body = format::entity_data(&entity.data);
    Ok(VerbOutput::Entity(EntityView {
        path: target.to_string(),
        entity_type: entity.entity_type,
        byte_len: entity.data.len(),
        body,
    }))
}

/// Verb-parser (§8.1). Parses the path arg (already alias-expanded by
/// the dispatcher), resolves it against the shell's working directory,
/// and calls `cat_op`.
pub fn cat<S>(
    shell: &Shell,
    args: &[&str],
    binding: &dyn PeerBinding,
    spawn: S,
) -> Result<VerbOutput, ShellError>
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    let path_arg = args
        .first()
        .ok_or_else(|| ShellError::usage("cat: missing path argument"))?;
    let target = path::resolve(shell.wd(), path_arg);
    cat_op_awaited(binding, &target, spawn)
}

/// [`cat_op`] that **waits for a body on disk** rather than describing it.
///
/// A synchronous hit answers at once, as `cat_op` does. A miss on an entity
/// that is bound ([`PeerBinding::entity_header`]) awaits
/// [`PeerBinding::load_entity`] on `spawn` and streams what [`cat_op`] would
/// have shown: the `path  type=… bytes=…` row, then the body's lines. Since core
/// step 5 (e) every body is on disk after a boot, so this is the ordinary road,
/// not the large-body exception it was.
pub fn cat_op_awaited<S>(
    binding: &dyn PeerBinding,
    target: &str,
    spawn: S,
) -> Result<VerbOutput, ShellError>
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    if binding.get_entity(binding.peer_id(), target).is_some() {
        return cat_op(binding, target);
    }
    let Some((entity_type, size)) = binding.entity_header(binding.peer_id(), target) else {
        return Err(ShellError::not_found(format!("cat: not found: {}", target)));
    };
    // Sized for a body of a few hundred lines without the producer parking;
    // past that it waits for the embedding to drain, which is correct.
    let (tx, rx) = mpsc::channel::<StreamChunk>(256);
    let _ = tx.try_send(StreamChunk::Dispatched(format!(
        "→ cat {target} (reading from disk)"
    )));
    let load = binding.load_entity(binding.peer_id(), target);
    let path = target.to_string();
    spawn(Box::pin(async move {
        match load.await {
            Ok(Some(entity)) => {
                let header = format!(
                    "{path}  type={} bytes={}",
                    entity.entity_type,
                    entity.data.len()
                );
                let _ = tx.send(StreamChunk::Line(header)).await;
                for line in format::entity_data(&entity.data).lines() {
                    let _ = tx.send(StreamChunk::Line(line.to_string())).await;
                }
                let _ = tx
                    .send(StreamChunk::Complete("← read from disk".into()))
                    .await;
            }
            // Gone between the header and the read, or a binding with no
            // awaited read: say what is bound, as `cat_op` does.
            Ok(None) => {
                let _ = tx
                    .send(StreamChunk::Complete(format!(
                        "{path}  type={entity_type} bytes={size} (kept on disk; this binding cannot read it here)"
                    )))
                    .await;
            }
            Err(e) => {
                let _ = tx
                    .send(StreamChunk::Failed(ShellError::dispatch(format!(
                        "✗ cat {path}: bound, and could not be read: {e}"
                    ))))
                    .await;
            }
        }
    }));
    Ok(VerbOutput::Lines(rx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::{EntityRead, TreeListingEntry};

    struct StubBinding {
        bound: String,
        entities: Vec<(String, EntityRead)>,
    }

    /// Holds one entity it cannot read synchronously (its body is on disk).
    struct OnDisk;

    impl PeerBinding for OnDisk {
        fn peer_id(&self) -> &str {
            "alice"
        }
        fn primary_peer_id(&self) -> String {
            "alice".into()
        }
        fn peer_ids(&self) -> Vec<String> {
            vec!["alice".into()]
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
        fn entity_header(&self, _pid: &str, path: &str) -> Option<(String, u64)> {
            (path == "/alice/big").then(|| ("app/app-save".to_string(), 70_000))
        }
    }

    /// Holds the same entity on disk, and its awaited read returns it.
    struct OnDiskReadable;

    impl PeerBinding for OnDiskReadable {
        fn peer_id(&self) -> &str {
            "alice"
        }
        fn primary_peer_id(&self) -> String {
            "alice".into()
        }
        fn peer_ids(&self) -> Vec<String> {
            vec!["alice".into()]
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
        fn entity_header(&self, _pid: &str, path: &str) -> Option<(String, u64)> {
            (path == "/alice/note").then(|| ("app/note".to_string(), 8))
        }
        fn load_entity(
            &self,
            _pid: &str,
            path: &str,
        ) -> BoxFuture<'static, Result<Option<EntityRead>, String>> {
            let read = (path == "/alice/note").then(|| EntityRead {
                entity_type: "app/note".into(),
                data: cbor_text("hello"),
                content_hash: String::new(),
            });
            Box::pin(async move { Ok(read) })
        }
    }

    /// Run `cat` with a spawn that drives the producer to the end, then drain.
    fn cat_streamed(binding: &dyn PeerBinding, arg: &str) -> Result<Vec<StreamChunk>, ShellError> {
        let shell = Shell::with_wd("alice", "/alice/");
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        match cat(&shell, &[arg], binding, |f| rt.block_on(f))? {
            VerbOutput::Lines(mut rx) => {
                let mut out = Vec::new();
                while let Ok(c) = rx.try_recv() {
                    out.push(c);
                }
                Ok(out)
            }
            other => panic!("expected a stream for a body on disk, got {other:?}"),
        }
    }

    fn texts(chunks: &[StreamChunk]) -> Vec<String> {
        chunks
            .iter()
            .map(|c| match c {
                StreamChunk::Dispatched(t) | StreamChunk::Line(t) | StreamChunk::Complete(t) => {
                    t.clone()
                }
                StreamChunk::Failed(e) => format!("FAILED {}", e.message),
            })
            .collect()
    }

    /// ⛔ A body on disk is READ by `cat`, small or large (core step 5 (e):
    /// every body is on disk after a boot). Earned by an 18-byte note that
    /// printed *"too large for cat to read here"* (entity-browser-rust
    /// `frontend_idb_peer_lifecycle`, 2026-11-19).
    #[test]
    fn a_body_on_disk_is_read_with_an_await_not_called_too_large() {
        let rows = texts(&cat_streamed(&OnDiskReadable, "note").expect("bound"));
        assert!(
            rows.iter()
                .any(|r| r == "/alice/note  type=app/note bytes=6"),
            "{rows:?}"
        );
        assert!(
            rows.iter().any(|r| r.contains("\"hello\"")),
            "the body is printed: {rows:?}"
        );
        assert!(!rows.iter().any(|r| r.contains("too large")), "{rows:?}");
    }

    /// ⛔ A held entity a binding cannot read at all is described, never
    /// "not found" — the default `load_entity` is the synchronous read.
    #[test]
    fn a_held_entity_that_cannot_be_read_here_is_described_not_missing() {
        let rows = texts(&cat_streamed(&OnDisk, "big").expect("held"));
        let last = rows.last().expect("a final row");
        assert!(
            last.contains("type=app/app-save bytes=70000") && last.contains("kept on disk"),
            "{rows:?}"
        );
        let shell = Shell::with_wd("alice", "/alice/");
        let err = cat(&shell, &["absent"], &OnDisk, |_| {}).unwrap_err();
        assert_eq!(err.code, crate::result::ErrorCode::NotFound);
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
        fn get_entity(&self, _pid: &str, path: &str) -> Option<EntityRead> {
            self.entities
                .iter()
                .find(|(p, _)| p == path)
                .map(|(_, e)| e.clone())
        }
    }

    fn cbor_text(s: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        ciborium::into_writer(&ciborium::Value::Text(s.into()), &mut bytes).unwrap();
        bytes
    }

    #[test]
    fn returns_entity_with_formatted_body() {
        let b = StubBinding {
            bound: "alice".into(),
            entities: vec![(
                "/alice/note".into(),
                EntityRead {
                    entity_type: "app/note".into(),
                    data: cbor_text("hello"),
                    content_hash: String::new(),
                },
            )],
        };
        let shell = Shell::with_wd("alice", "/alice/");
        match cat(&shell, &["note"], &b, |_| {}).unwrap() {
            VerbOutput::Entity(view) => {
                assert_eq!(view.path, "/alice/note");
                assert_eq!(view.entity_type, "app/note");
                assert!(view.byte_len > 0);
                assert!(view.body.contains("\"hello\""));
            }
            other => panic!("unexpected variant: {:?}", other),
        }
    }

    #[test]
    fn missing_path_returns_usage() {
        let b = StubBinding {
            bound: "alice".into(),
            entities: Vec::new(),
        };
        let shell = Shell::with_wd("alice", "/alice/");
        let err = cat(&shell, &[], &b, |_| {}).unwrap_err();
        assert_eq!(err.code, crate::result::ErrorCode::Usage);
    }

    #[test]
    fn missing_entity_returns_not_found() {
        let b = StubBinding {
            bound: "alice".into(),
            entities: Vec::new(),
        };
        let shell = Shell::with_wd("alice", "/alice/");
        let err = cat(&shell, &["nothing"], &b, |_| {}).unwrap_err();
        assert_eq!(err.code, crate::result::ErrorCode::NotFound);
    }

    #[test]
    fn cat_op_with_resolved_path_returns_entity() {
        let b = StubBinding {
            bound: "alice".into(),
            entities: vec![(
                "/alice/note".into(),
                EntityRead {
                    entity_type: "app/note".into(),
                    data: cbor_text("hello"),
                    content_hash: String::new(),
                },
            )],
        };
        match cat_op(&b, "/alice/note").unwrap() {
            VerbOutput::Entity(view) => {
                assert_eq!(view.path, "/alice/note");
                assert_eq!(view.entity_type, "app/note");
            }
            other => panic!("unexpected variant: {:?}", other),
        }
    }
}

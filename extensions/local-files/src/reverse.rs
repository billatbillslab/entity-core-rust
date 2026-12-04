//! Reverse write (DOMAIN-LOCAL-FILES §5).
//!
//! Tree → filesystem. Implemented as a consumer of the peer's tree-change
//! broadcast (`TreeChangeEvent`). The §10.1 MUST pins observable behavior
//! (reverse-write fires for tree changes within configured root prefixes),
//! not subscription wiring — the global-event-stream filter form satisfies
//! the MUST per §5.1's flexibility note. The blob-hash circuit breaker
//! (§5.5) prevents the watcher→tree→reverse-write→watcher loop.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use entity_content::{
    blob_chunk_size, blob_chunking, blob_hash_of, reassemble_async, reassemble_stream_async,
};
use entity_entity::EntityUri;
use entity_hash::Hash;
use entity_store::{ChangeType, TreeChangeEvent};
use tokio::sync::broadcast;

use crate::handler::LocalFilesHandler;
use crate::types::file_record_content;

const RECENT_WRITE_WINDOW: Duration = Duration::from_secs(5);
/// L4 streaming cutoff per DOMAIN-LOCAL-FILES v1.3 §5.3 (RECOMMENDED 64 MiB).
const STREAMING_THRESHOLD: u64 = 64 * 1024 * 1024;

/// Wire the reverse-write loop. Subscribes to `events`, filters down to
/// changes inside configured root prefixes owned by this peer, and
/// writes the corresponding file to disk.
pub fn start_reverse_write(
    handler: Arc<LocalFilesHandler>,
    events: broadcast::Receiver<TreeChangeEvent>,
) {
    let tracker = Arc::new(ReverseTracker::default());
    tokio::spawn(async move {
        reverse_write_loop(handler, events, tracker).await;
    });
}

async fn reverse_write_loop(
    handler: Arc<LocalFilesHandler>,
    mut events: broadcast::Receiver<TreeChangeEvent>,
    tracker: Arc<ReverseTracker>,
) {
    loop {
        match events.recv().await {
            Ok(evt) => {
                if let Err(e) = process_event(&handler, &evt, &tracker).await {
                    tracing::trace!(error = %e, path = %evt.path, "reverse write skipped");
                }
            }
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

async fn process_event(
    handler: &LocalFilesHandler,
    evt: &TreeChangeEvent,
    tracker: &ReverseTracker,
) -> Result<(), String> {
    // Only react to changes inside the local peer's namespace.
    let bare = EntityUri::strip_peer_prefix(&evt.path);
    if bare.starts_with("system/") {
        return Ok(());
    }
    let root = match handler.find_root_mapping(bare) {
        Some(r) => r,
        None => return Ok(()),
    };
    if root.read_only {
        return Ok(());
    }
    if tracker.is_recently_written(bare) {
        return Ok(());
    }

    let relative = bare
        .strip_prefix(&root.prefix)
        .ok_or_else(|| "prefix mismatch".to_string())?;

    // v1.3 §8.3 callsite MUST: reverse-write and reverse-delete route
    // through resolve_fs_path_relative, applying both parent-traversal
    // and leaf-symlink defenses. Go's L5 audit (commit `ba21372`) found
    // these paths bypassing the resolver entirely — Rust had the same
    // bug. Reverse-write is the more critical defense surface (input is
    // incoming sync content, not a local user action).
    let fs_path = match crate::config::resolve_fs_path_relative(&root, relative) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(path = %evt.path, error = %e, "reverse write rejected by path defense");
            return Ok(());
        }
    };

    match evt.change_type {
        ChangeType::Deleted => {
            // Reverse-delete also goes through the resolver. NotFound is
            // benign here — sync may have produced a delete for a path
            // we don't have on disk.
            match std::fs::remove_file(&fs_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    tracing::warn!(path = %fs_path.display(), error = %e, "reverse delete failed");
                }
            }
            handler.stat_cache.forget(&fs_path);
            Ok(())
        }
        ChangeType::Created | ChangeType::Modified => {
            let writer = evt
                .context
                .as_ref()
                .and_then(|c| c.writer.as_ref())
                .and_then(|w| w.get::<entity_handler::WriterSnapshot>());
            reverse_write_file(
                handler,
                &root.fs_root,
                &fs_path,
                evt.hash,
                writer,
                tracker,
                bare,
            )
            .await
        }
    }
}

/// ⛔ `Err` when the file entity or its blob is held and could not be read —
/// never *not arrived yet*: the loop logs the skip.
///
/// ⛔ **The writer chose the hash, so the blob is admitted for the WRITER,
/// never by being held** (binding-admission Amendment 4 §16.1, A-67 §15.5's
/// rule by another road): the blob and every chunk it lists must be supplied
/// in the tree write that placed the binding, or bound in `system/content`
/// and gettable there by its principal — [`admit_content_blob`], the
/// content-mode `write`'s own predicate. Otherwise nothing is written and the
/// file waits for its bytes. **No writer admits nothing**: a binding no
/// request placed (bootstrap, a hook's own write) never reaches the disk here.
///
/// ⚠ Not built: §16.1's own-record arm (a chunk this handler's record for a
/// path in the same root references). Without it, copying a synced file to
/// another path in the root needs the blob supplied or bound.
///
/// [`admit_content_blob`]: crate::operations::admit_content_blob
#[allow(clippy::too_many_arguments)]
async fn reverse_write_file(
    handler: &LocalFilesHandler,
    _root_fs: &std::path::Path,
    fs_path: &std::path::Path,
    file_entity_hash: Hash,
    writer: Option<&entity_handler::WriterSnapshot>,
    tracker: &ReverseTracker,
    bare_path: &str,
) -> Result<(), String> {
    let entity = match handler.content_store.load(&file_entity_hash).await {
        Ok(Some(e)) => e,
        Ok(None) => return Ok(()),
        Err(e) => return Err(format!("the file entity could not be read: {e}")),
    };
    // The bound record is F-2's `app/files/file` (L-1); a v1.5 peer's
    // `local/files/file` is read too, so its bytes still reach the disk. Any
    // other type is not a file record (F-8), and nothing is written.
    let Some((content, size)) = file_record_content(&entity) else {
        return Ok(());
    };
    let Some(writer) = writer else {
        tracing::debug!(path = %bare_path, "reverse write: no writer, nothing admitted (§16.1)");
        return Ok(());
    };
    if let Err(refused) = crate::operations::admit_content_blob(
        handler,
        crate::operations::Admitted::Writer(writer),
        content,
    )
    .await
    {
        if refused.status == entity_handler::STATUS_INTERNAL_ERROR {
            return Err(format!(
                "the blob's admission could not be read (status {})",
                refused.status
            ));
        }
        tracing::debug!(
            path = %bare_path,
            status = refused.status,
            "reverse write: the blob is not admitted for its writer; nothing written (§16.1)"
        );
        return Ok(());
    }

    // v1.3 Amendment 3 §5.3 + §5.5 MUST — fetch the incoming blob entity
    // EARLY: the circuit-breaker recompute chunks at ITS parameters, never
    // this peer's default, or mixed-default peers rewrite identical content.
    let incoming_blob = match handler.content_store.load(&content).await {
        Ok(Some(b)) => b,
        Ok(None) => return Ok(()), // Blob not yet arrived; await next sync delivery.
        Err(e) => return Err(format!("the incoming blob could not be read: {e}")),
    };

    // §5.5 circuit breaker — if the on-disk content already matches the
    // incoming blob hash, the write is a no-op.
    //
    // Fast path: consult the L7 stat-cache first. A cached blob_hash
    // matching the incoming hash skips the rechunk entirely — replaces
    // the full file read + FastCDC scan with a single stat call. This
    // is the hot-path optimization the spec text calls out as
    // performance-critical for sync-driven deployments under edit
    // churn. The recently-written tracker is still in place as a
    // belt-and-suspenders short-circuit ahead of even the cache probe.
    if let Ok(md) = std::fs::symlink_metadata(fs_path) {
        let probed = handler.stat_cache.probe(fs_path, &md);
        // ⛔ **A cached hash that differs settles *differs* only when it was
        // chunked the way the incoming blob was** (C4). The cache holds a blob
        // of the disk's bytes under whatever chunking made it — the local
        // default after a `write`, the bound blob's after an unchanged read —
        // and the same bytes under fixed chunking are another hash. Taking
        // that for a change rewrote the file (go's CS-6, red here).
        let settled_differs = match probed {
            crate::stat_cache::ProbeResult::Hit(cached) if cached != content => {
                let declared = blob_chunking(&incoming_blob)
                    .and_then(|c| blob_chunk_size(&incoming_blob).map(|s| (c, s)));
                declared.ok()
                    == Some(
                        crate::bound::chunking_of(handler.content_store.as_ref(), &cached).await,
                    )
            }
            _ => false,
        };
        match probed {
            crate::stat_cache::ProbeResult::Hit(cached) if cached == content => {
                // Cached blob matches incoming — no work to do, skip
                // the rechunk + reassemble path entirely.
                return Ok(());
            }
            crate::stat_cache::ProbeResult::Hit(_) if settled_differs => {
                // The same chunking, another blob: definitely a write.
                // Fall through to reassemble + write; the new hash will
                // be cached after the write.
            }
            crate::stat_cache::ProbeResult::Hit(_)
            | crate::stat_cache::ProbeResult::Miss
            | crate::stat_cache::ProbeResult::RacyMiss => {
                // Fall back to the rechunk circuit breaker, at the incoming
                // blob's own parameters. ⛔ Any failure is *differs* and the
                // write goes ahead (C3).
                if let Ok(current_hash) = current_disk_blob_hash(fs_path, &incoming_blob) {
                    if current_hash == content {
                        // Cache the result for next time so we hit fast.
                        handler.stat_cache.record(fs_path, &md, current_hash);
                        return Ok(());
                    }
                }
            }
        }
    }

    // L4 SHOULD: stream reassembly + write for blobs above the 64 MiB
    // threshold. Pulls one chunk at a time from the store and writes
    // through atomic_write_stream, keeping resident memory at one
    // chunk-payload instead of materializing the full blob. The
    // recently-written tracker still serializes the per-path
    // window-suppression.
    if let Some(parent) = fs_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
    }
    let total_size = size;
    if total_size >= STREAMING_THRESHOLD {
        let (mut file, tmp_path) =
            crate::atomic::open_stream_tmp(fs_path).map_err(|e| format!("write (stream): {e}"))?;
        let filled = reassemble_stream_async(&handler.content_store, &content, &mut file)
            .await
            .map(|_| ())
            .map_err(|e| std::io::Error::other(e.to_string()));
        crate::atomic::finish_stream_tmp(fs_path, file, &tmp_path, filled)
            .map_err(|e| format!("write (stream): {e}"))?;
    } else {
        let bytes = reassemble_async(&handler.content_store, &content)
            .await
            .map_err(|e| format!("reassemble: {e}"))?;
        crate::atomic::atomic_write(fs_path, &bytes).map_err(|e| format!("write: {e}"))?;
    }
    tracker.mark_written(bare_path);
    // Update the stat-cache with the post-write state: the next reverse
    // event for this path hits the cache fast-path. Stat after the
    // rename so dev/ino/mtime match what subsequent probes will see.
    if let Ok(md) = std::fs::symlink_metadata(fs_path) {
        handler.stat_cache.record(fs_path, &md, content);
    }
    Ok(())
}

/// Recompute the on-disk file's blob hash for the §5.5 circuit breaker, at
/// the **incoming blob's** `chunking` and `chunk_size` (v1.3 Amendment 3; the
/// chunk-size proposal's C4 — this used FastCDC whatever `chunking` said).
///
/// ⛔ **An `Err` is *differs*, and the caller writes** (C3): the parameters
/// are the blob author's claim, and a value this peer cannot chunk at — a
/// size outside the chunker's domain (C1), an unknown `chunking`, a missing
/// field — must never drop the person's write. Nothing is stored: the
/// recompute hashes, so a remote blob naming a one-byte size cannot make this
/// peer persist a chunk per byte of the local file.
fn current_disk_blob_hash(
    fs_path: &std::path::Path,
    incoming_blob: &entity_entity::Entity,
) -> Result<Hash, String> {
    let chunking = blob_chunking(incoming_blob).map_err(|e| format!("chunking: {e}"))?;
    let chunk_size = blob_chunk_size(incoming_blob).map_err(|e| format!("chunk_size: {e}"))?;
    let raw = std::fs::read(fs_path).map_err(|e| format!("read: {e}"))?;
    blob_hash_of(&raw, chunking, chunk_size).map_err(|e| format!("blob: {e}"))
}

#[derive(Default)]
struct ReverseTracker {
    written: Mutex<HashMap<String, Instant>>,
}

impl ReverseTracker {
    fn mark_written(&self, path: &str) {
        self.written
            .lock()
            .unwrap()
            .insert(path.to_string(), Instant::now());
    }

    fn is_recently_written(&self, path: &str) -> bool {
        let mut map = self.written.lock().unwrap();
        if let Some(when) = map.get(path) {
            if when.elapsed() <= RECENT_WRITE_WINDOW {
                return true;
            }
            map.remove(path);
        }
        false
    }
}

// keep PathBuf in use (silences lint when only fs::Path is otherwise used)
#[allow(dead_code)]
fn _path_buf_used(_p: PathBuf) {}

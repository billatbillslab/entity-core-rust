//! Op handlers — read, write, list, delete, watch
//! (DOMAIN-LOCAL-FILES v1.2 §4).

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

use entity_content::{
    blob_chunk_hashes_async, create_blob_fastcdc, create_blob_fastcdc_stream, reassemble_async,
    reassemble_stream_async,
};
use entity_entity::Entity;
use entity_handler::{HandlerContext, HandlerResult};
use entity_hash::Hash;
use entity_types::CONTENT_MIN_CHUNK_SIZE;

use crate::bound::LOCAL_DEFAULT;
use crate::config::{matches_exclude, matches_include, resolve_fs_path};
use crate::handler::{bad_request, forbidden, not_found, resource_bare_path, LocalFilesHandler};
use crate::types::{
    AppFileData, DeletedData, DirectoryData, DirectoryEntryData, FileData, WatchRequestData,
    WatcherConfigData, WriteRequestData,
};

/// v3.6 §3.5 — 1 MiB default per A2 cutover (was 4 MiB in v3.5).
pub(crate) const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024;
/// L4 streaming-vs-buffered cutoff per DOMAIN-LOCAL-FILES v1.3 §4.3 /
/// §5.3 (RECOMMENDED 64 MiB). Files above this size use the streaming
/// chunker / reassembler to keep memory bounded; below, the buffered
/// path stays for lower latency on small files.
const STREAMING_THRESHOLD: u64 = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// read (§4.1)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_read(h: &LocalFilesHandler, ctx: &HandlerContext) -> HandlerResult {
    let tree_path = match resource_bare_path(ctx, &h.local_peer_id) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let root = match h.find_root_mapping(&tree_path) {
        Some(r) => r,
        None => {
            return not_found(
                "no_root_mapping",
                &format!("no root mapping for {tree_path}"),
            )
        }
    };
    let (fs_path, relative) = match resolve_fs_path(&root, &tree_path) {
        Ok(v) => v,
        Err(e) => return forbidden("path_traversal_rejected", &e),
    };

    // v1.3 C-2 — blocking fs + CPU chunker offloaded to tokio's
    // blocking pool so the async worker isn't pinned for the read +
    // FastCDC pass. For a 1 GB file this is the difference between
    // "this worker is unavailable for ~1 second" and "this worker
    // stays available; the heavy work runs on a blocking thread."
    let cs = h.content_store.clone();
    let fs_path_for_blocking = fs_path.clone();
    let blob_and_metadata = tokio::task::spawn_blocking(
        move || -> Result<(entity_hash::Hash, std::fs::Metadata, u64), (u32, String, String)> {
            let metadata = match std::fs::symlink_metadata(&fs_path_for_blocking) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err((
                        404,
                        "file_not_found".into(),
                        format!("file not found: {}", fs_path_for_blocking.display()),
                    ))
                }
                Err(e) => return Err((400, "io_error".into(), format!("stat: {e}"))),
            };
            if metadata.is_dir() {
                return Err((
                    400,
                    "use_list_for_directories".into(),
                    "use list operation for directories".into(),
                ));
            }
            let size = metadata.len();
            // L4 SHOULD: stream chunks for large files to keep memory bounded.
            // Cross-impl gate (CONTENT v3.5 §3.6.5): the streaming and
            // buffered chunkers produce byte-identical chunks (verified by
            // `fastcdc_stream_produces_byte_identical_chunks_to_buffered`).
            let blob_hash = if size >= STREAMING_THRESHOLD {
                let file = std::fs::File::open(&fs_path_for_blocking)
                    .map_err(|e| (400, "io_error".to_string(), format!("open: {e}")))?;
                let reader = std::io::BufReader::with_capacity(1 << 20, file);
                create_blob_fastcdc_stream(&cs, reader, DEFAULT_CHUNK_SIZE).map_err(|e| {
                    (
                        400,
                        "internal_error".to_string(),
                        format!("build blob (stream): {e}"),
                    )
                })?
            } else {
                let raw = std::fs::read(&fs_path_for_blocking)
                    .map_err(|e| (400, "io_error".to_string(), format!("read: {e}")))?;
                create_blob_fastcdc(&cs, &raw, DEFAULT_CHUNK_SIZE).map_err(|e| {
                    (
                        400,
                        "internal_error".to_string(),
                        format!("build blob: {e}"),
                    )
                })?
            };
            Ok((blob_hash, metadata, size))
        },
    )
    .await
    .map_err(|e| (500, "join_error".to_string(), format!("blocking task: {e}")));

    let (blob_hash, metadata, raw_len) = match blob_and_metadata {
        Ok(Ok(v)) => v,
        Ok(Err((404, code, msg))) => return not_found(&code, &msg),
        Ok(Err((403, code, msg))) => return forbidden(&code, &msg),
        Ok(Err((_status, code, msg))) => return bad_request(&code, &msg),
        Err((_status, code, msg)) => return bad_request(&code, &msg),
    };

    let modified_at = file_mtime_ms(&metadata);
    let media_type = guess_media_type(&relative);
    // The RESULT keeps v1.5's `local/files/file`; the path binds F-2's record.
    let file_data = FileData {
        path: relative,
        size: raw_len,
        modified_at,
        content: blob_hash,
        media_type,
        written: false,
    };
    let file_entity = match file_data.to_entity() {
        Ok(e) => e,
        Err(e) => return bad_request("internal_error", &format!("create file entity: {e}")),
    };
    // L-1: nobody declared a media type for bytes read off a disk, and the
    // disk's time is taken only when the bytes are new (L-2).
    let record = AppFileData {
        content: blob_hash,
        size: raw_len,
        media_type: None,
        modified_at,
    };
    let named = match bind_unless_unchanged(h, &tree_path, &fs_path, &record, LOCAL_DEFAULT).await {
        Ok(named) => named,
        Err(refused) => return refused,
    };
    // Descriptor publication — gated per-root (§2.5) and only when the
    // media-type is known (§4.1). Publishes a `system/content/descriptor`
    // at the canonical dual-level path per CONTENT v3.5 §5.3. Auxiliary to
    // the read result, so a storage hiccup here is logged, not fatal to the
    // read (the file entity + included blob are already persisted).
    if root.publish_descriptors {
        if let Some(media_type) = file_data.media_type.as_deref() {
            if let Err(e) = publish_descriptor(h, blob_hash, media_type).await {
                tracing::warn!("descriptor publish failed for {tree_path}: {e}");
            }
        }
    }
    // Cache the post-read state — subsequent reverse-write / watcher
    // events for this path hit the L7 fast-path.
    h.stat_cache.record(&fs_path, &metadata, named);

    let included = match build_included(h, blob_hash, raw_len).await {
        Ok(map) => map,
        Err(refused) => return *refused,
    };

    HandlerResult::ok_with_included(file_entity, included)
}

// ---------------------------------------------------------------------------
// write (§4.3)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_write(h: &LocalFilesHandler, ctx: &HandlerContext) -> HandlerResult {
    let tree_path = match resource_bare_path(ctx, &h.local_peer_id) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let root = match h.find_root_mapping(&tree_path) {
        Some(r) => r,
        None => {
            return not_found(
                "no_root_mapping",
                &format!("no root mapping for {tree_path}"),
            )
        }
    };
    if root.read_only {
        return forbidden("read_only_root", "root mapping is read-only");
    }
    let (fs_path, relative) = match resolve_fs_path(&root, &tree_path) {
        Ok(v) => v,
        Err(e) => return forbidden("path_traversal_rejected", &e),
    };

    let params = match WriteRequestData::from_params(&ctx.params) {
        Ok(p) => p,
        Err(e) => return bad_request("invalid_params", &format!("decode: {e}")),
    };
    // §3.2 presence rule: "exactly one of bytes / content MUST be present".
    // Present, not non-empty — an empty `bytes` is the canonical empty-file
    // write. Filed back to architecture as a spec pseudocode bug: §4.3 line
    // 407's `len(params.bytes) > 0` rejects valid empty-file writes.
    let has_bytes = params.bytes.is_some();
    let has_content = params.content.is_some();
    match (has_bytes, has_content) {
        (true, true) => {
            return bad_request(
                "invalid_params",
                "ambiguous_input: exactly one of bytes / content must be set",
            )
        }
        (false, false) => {
            return bad_request(
                "invalid_params",
                "missing_input: exactly one of bytes / content must be set",
            )
        }
        _ => {}
    }

    // ⛔ A-67 §15.5: a content-mode `write` reassembles a blob the caller NAMES,
    // so the blob and every chunk it lists are admitted by core `-L` before
    // anything is read for the disk, persisted, or written. Held admits
    // nothing.
    if let Some(bh) = params.content {
        if let Err(refused) = admit_content_blob(h, Admitted::Request(ctx), bh).await {
            return refused;
        }
    }

    // v1.3 C-2 — chunking + reassembly + disk write run in spawn_blocking.
    // The bytes-mode and content-mode branches have different CPU
    // profiles (bytes: chunk new content; content: pull chunks from
    // store + concat), but both end with a synchronous disk write that
    // must not block the async runtime.
    let cs = h.content_store.clone();
    let fs_path_for_blocking = fs_path.clone();
    let create_dirs = params.create_dirs;
    let mut bytes = params.bytes.clone();
    let content_hash = params.content;

    // ⛔ K-59: a content-mode write below the streaming threshold reads its blob
    // HERE, where a read can wait and fail, not in the blocking closure, where
    // a held and unreadable chunk was `400 internal_error` ("decode blob"). A
    // chunk the store holds and cannot read is `500 storage_error`. Above the
    // threshold the blob is streamed to disk from the blocking writer (native
    // only), through the same awaited reads; every other outcome is the
    // closure's, as before.
    let mut preloaded = false;
    if bytes.is_none() {
        if let Some(bh) = content_hash {
            let unreadable = |hash: entity_hash::Hash, why: String| {
                entity_handler::HandlerResult::error(
                    entity_handler::STATUS_INTERNAL_ERROR,
                    entity_handler::error_entity(
                        "storage_error",
                        &format!("content {hash} is held and could not be read: {why}"),
                    ),
                )
            };
            match entity_content::blob_chunk_hashes_async(&cs, &bh).await {
                Ok((total, _)) if total < STREAMING_THRESHOLD => {
                    match entity_content::reassemble_async(&cs, &bh).await {
                        Ok(raw) => {
                            bytes = Some(raw);
                            preloaded = true;
                        }
                        Err(entity_content::VerifyError::Unreadable(hash, why)) => {
                            return unreadable(hash, why)
                        }
                        Err(_) => {}
                    }
                }
                Err(entity_content::VerifyError::Unreadable(hash, why)) => {
                    return unreadable(hash, why)
                }
                _ => {}
            }
        }
    }

    // The blocking closure reads through the awaited reassembler too, driven on
    // this runtime: native only, where a blocking thread may `block_on`.
    let rt = tokio::runtime::Handle::current();
    let result = tokio::task::spawn_blocking(
        move || -> Result<(entity_hash::Hash, u64), (u32, String, String)> {
            if let (true, Some(raw), Some(bh)) = (preloaded, bytes.as_ref(), content_hash) {
                // Content-mode, read above: the blob is held as it is.
                write_bytes_to_disk(&fs_path_for_blocking, raw, create_dirs)
                    .map_err(|e| (400, "io_error".to_string(), e))?;
                return Ok((bh, raw.len() as u64));
            }
            if let Some(raw) = bytes {
                // Bytes-mode: caller already materialized the payload in
                // memory (bounded by transport frame max per spec L1, ~16
                // MiB default). No streaming benefit on chunker side; the
                // disk write goes through atomic_write either way.
                let bh = create_blob_fastcdc(&cs, &raw, DEFAULT_CHUNK_SIZE).map_err(|e| {
                    (
                        400,
                        "internal_error".to_string(),
                        format!("build blob: {e}"),
                    )
                })?;
                write_bytes_to_disk(&fs_path_for_blocking, &raw, create_dirs)
                    .map_err(|e| (400, "io_error".to_string(), e))?;
                let len = raw.len() as u64;
                Ok((bh, len))
            } else {
                let bh = content_hash.unwrap();
                if !cs.has(&bh) {
                    return Err((
                        404,
                        "content_not_found".into(),
                        "blob not found in content store".into(),
                    ));
                }
                // Decode total_size from the blob manifest WITHOUT
                // materializing chunks — pays one blob-decode upfront to
                // route between streaming and buffered reassembly.
                let (total_size, _chunk_hashes) = rt
                    .block_on(blob_chunk_hashes_async(&cs, &bh))
                    .map_err(|e| {
                        (
                            400,
                            "internal_error".to_string(),
                            format!("decode blob: {e}"),
                        )
                    })?;
                // L4: stream reassembly + write for blobs above the
                // threshold. The streaming reassembler pulls one chunk at
                // a time and writes through, never materializing the full
                // payload. Combined with atomic_write_stream (below), the
                // dedup-mode write path stays bounded at one-chunk-resident
                // for arbitrarily large files.
                if total_size >= STREAMING_THRESHOLD {
                    if create_dirs {
                        if let Some(parent) = fs_path_for_blocking.parent() {
                            std::fs::create_dir_all(parent).map_err(|e| {
                                (400, "io_error".to_string(), format!("mkdir: {e}"))
                            })?;
                        }
                    }
                    crate::atomic::atomic_write_stream(&fs_path_for_blocking, |w| {
                        rt.block_on(reassemble_stream_async(&cs, &bh, w))
                            .map(|_| ())
                            .map_err(|e| std::io::Error::other(e.to_string()))
                    })
                    .map_err(|e| (400, "io_error".to_string(), format!("write (stream): {e}")))?;
                } else {
                    let raw = rt.block_on(reassemble_async(&cs, &bh)).map_err(|e| {
                        (
                            400,
                            "internal_error".to_string(),
                            format!("reassemble: {e}"),
                        )
                    })?;
                    write_bytes_to_disk(&fs_path_for_blocking, &raw, create_dirs)
                        .map_err(|e| (400, "io_error".to_string(), e))?;
                }
                Ok((bh, total_size))
            }
        },
    )
    .await;
    let (blob_hash, raw_bytes_len) = match result {
        Ok(Ok(v)) => v,
        Ok(Err((404, code, msg))) => return not_found(&code, &msg),
        Ok(Err((_status, code, msg))) => return bad_request(&code, &msg),
        Err(e) => return bad_request("join_error", &format!("blocking task: {e}")),
    };

    // Re-stat for the post-write metadata; this stat call is small and
    // tolerable on the async worker.
    let post_metadata = fs::symlink_metadata(&fs_path).ok();
    let (size, modified_at) = match &post_metadata {
        Some(m) => (m.len(), file_mtime_ms(m)),
        None => (raw_bytes_len, None),
    };
    // An empty `media_type` declares nothing.
    let declared = params.media_type.clone().filter(|m| !m.is_empty());
    let file_data = FileData {
        path: relative.clone(),
        size,
        modified_at,
        content: blob_hash,
        media_type: declared.clone().or_else(|| guess_media_type(&relative)),
        written: true,
    };
    let file_entity = match file_data.to_entity() {
        Ok(e) => e,
        Err(e) => return bad_request("internal_error", &format!("create file entity: {e}")),
    };
    // L-1: the path binds F-2's record, with the media type only as declared;
    // L-2: a save of the bytes already bound binds nothing. A content-mode
    // blob was chunked as its author chose, so it is compared as such.
    let built_under = match content_hash {
        Some(bh) => crate::bound::chunking_of(h.content_store.as_ref(), &bh).await,
        None => LOCAL_DEFAULT,
    };
    let record = AppFileData {
        content: blob_hash,
        size,
        media_type: declared,
        modified_at,
    };
    let named = match bind_unless_unchanged(h, &tree_path, &fs_path, &record, built_under).await {
        Ok(named) => named,
        Err(refused) => return refused,
    };
    // L7 cache update: record the post-write state so the watcher
    // event we're about to fire for our own write hits the cache
    // fast-path instead of triggering a redundant rechunk.
    if let Some(md) = &post_metadata {
        h.stat_cache.record(&fs_path, md, named);
    }

    let included = match build_included(h, blob_hash, size).await {
        Ok(map) => map,
        Err(refused) => return *refused,
    };

    HandlerResult::ok_with_included(file_entity, included)
}

// ---------------------------------------------------------------------------
// list (§4.2)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_list(h: &LocalFilesHandler, ctx: &HandlerContext) -> HandlerResult {
    let mut tree_path = match resource_bare_path(ctx, &h.local_peer_id) {
        Ok(p) => p,
        Err(r) => return r,
    };
    // Normalize: ensure trailing slash so resolve gives an empty relative for
    // root listings ("local/files/shared/" → "").
    if !tree_path.ends_with('/') {
        tree_path.push('/');
    }
    let root = match h.find_root_mapping(&tree_path) {
        Some(r) => r,
        None => {
            return not_found(
                "no_root_mapping",
                &format!("no root mapping for {tree_path}"),
            )
        }
    };
    let (fs_path, relative) = match resolve_fs_path(&root, &tree_path) {
        Ok(v) => v,
        Err(e) => return forbidden("path_traversal_rejected", &e),
    };
    // v1.3 C-2 — read_dir + per-entry stat run in spawn_blocking.
    // Directory enumeration on a huge dir + per-entry metadata calls
    // add up; offloading keeps the async worker free.
    let fs_path_for_blocking = fs_path.clone();
    let tree_path_for_blocking = tree_path.clone();
    let exclude = root.exclude.clone();
    let include = root.include.clone();
    let listing = tokio::task::spawn_blocking(
        move || -> Result<Vec<DirectoryEntryData>, (u32, String, String)> {
            let read_dir = std::fs::read_dir(&fs_path_for_blocking).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    (
                        404,
                        "directory_not_found".to_string(),
                        format!("directory not found: {}", fs_path_for_blocking.display()),
                    )
                } else {
                    (400, "io_error".to_string(), format!("readdir: {e}"))
                }
            })?;
            let mut children: Vec<DirectoryEntryData> = Vec::new();
            for entry in read_dir.flatten() {
                let name = match entry.file_name().into_string() {
                    Ok(n) => n,
                    Err(_) => continue,
                };
                if matches_exclude(&name, &exclude) {
                    continue;
                }
                let file_type = match entry.file_type() {
                    Ok(ft) => ft,
                    Err(_) => continue,
                };
                let is_dir = file_type.is_dir();
                if !is_dir && !matches_include(&name, &include) {
                    continue;
                }
                let metadata = entry.metadata().ok();
                let size = metadata.as_ref().filter(|_| !is_dir).map(|m| m.len());
                let modified_at = metadata.as_ref().and_then(file_mtime_ms);
                let entry_type = if is_dir {
                    "directory"
                } else if file_type.is_symlink() {
                    "symlink"
                } else {
                    "file"
                };
                children.push(DirectoryEntryData {
                    name: name.clone(),
                    entity_path: format!("{tree_path_for_blocking}{name}"),
                    entry_type: entry_type.to_string(),
                    size,
                    modified_at,
                });
            }
            Ok(children)
        },
    )
    .await;
    let children = match listing {
        Ok(Ok(c)) => c,
        Ok(Err((404, code, msg))) => return not_found(&code, &msg),
        Ok(Err((_status, code, msg))) => return bad_request(&code, &msg),
        Err(e) => return bad_request("join_error", &format!("blocking task: {e}")),
    };

    let dir_data = DirectoryData {
        path: relative,
        children,
        modified_at: None,
    };
    let dir_entity = match dir_data.to_entity() {
        Ok(e) => e,
        Err(e) => return bad_request("internal_error", &format!("create directory entity: {e}")),
    };
    HandlerResult::ok(dir_entity)
}

// ---------------------------------------------------------------------------
// delete (§4.4)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_delete(h: &LocalFilesHandler, ctx: &HandlerContext) -> HandlerResult {
    let tree_path = match resource_bare_path(ctx, &h.local_peer_id) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let root = match h.find_root_mapping(&tree_path) {
        Some(r) => r,
        None => {
            return not_found(
                "no_root_mapping",
                &format!("no root mapping for {tree_path}"),
            )
        }
    };
    if root.read_only {
        return forbidden("read_only_root", "root mapping is read-only");
    }
    let (fs_path, relative) = match resolve_fs_path(&root, &tree_path) {
        Ok(v) => v,
        Err(e) => return forbidden("path_traversal_rejected", &e),
    };

    // Single call: collapse exists()→remove_file TOCTOU. Map NotFound to
    // existed=false; any other error surfaces as io_error.
    let existed = match fs::remove_file(&fs_path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return bad_request("io_error", &format!("delete: {e}")),
    };
    let qualified = h.qualified(&tree_path);
    // ⛔ An unbind that did not land is not a delete: the file is gone from
    // disk, its binding is not, and the answer says so with the pair.
    if let Err(cascade) = h.writes().unbind(&qualified).await {
        return crate::writes::refused(&cascade, "local/files delete: the unbind");
    }

    let deleted = DeletedData {
        path: relative,
        existed,
    };
    let entity = match deleted.to_entity() {
        Ok(e) => e,
        Err(e) => return bad_request("internal_error", &format!("create deleted entity: {e}")),
    };
    HandlerResult::ok(entity)
}

// ---------------------------------------------------------------------------
// watch (§4.5)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_watch(h: &LocalFilesHandler, ctx: &HandlerContext) -> HandlerResult {
    let params = match WatchRequestData::from_params(&ctx.params) {
        Ok(p) => p,
        Err(e) => return bad_request("invalid_params", &format!("decode: {e}")),
    };
    let root_name = params.root_name.clone();
    let action = params.action.as_deref().unwrap_or("start");

    {
        let roots = h.roots.read().unwrap();
        if !roots.contains_key(&root_name) {
            return not_found(
                "root_mapping_not_found",
                &format!("no root mapping named: {root_name}"),
            );
        }
    }

    let watcher_path = format!(
        "/{}/{}{}/{}",
        h.local_peer_id,
        crate::handler::CONFIG_PATH_PREFIX,
        "watch",
        root_name
    );

    if action == "stop" {
        let removed = h.watchers.write().unwrap().remove(&root_name);
        match removed {
            Some(w) => w.stop(),
            None => {
                return not_found(
                    "watcher_not_found",
                    &format!("no active watcher for: {root_name}"),
                )
            }
        }
        let wc = WatcherConfigData {
            root_name: root_name.clone(),
            status: "stopped".into(),
            debounce_ms: None,
            error_message: None,
        };
        let entity = match wc.to_entity() {
            Ok(e) => e,
            Err(e) => return bad_request("internal_error", &format!("create watcher config: {e}")),
        };
        if let Err(refused) = persist_at(h, &watcher_path, &entity).await {
            return refused;
        }
        return HandlerResult::ok(entity);
    }

    let debounce_ms = params.debounce_ms.unwrap_or(2000);
    let root = match h.roots.read().unwrap().get(&root_name).cloned() {
        Some(r) => r,
        None => {
            return not_found(
                "root_mapping_not_found",
                &format!("no root mapping named: {root_name}"),
            )
        }
    };
    let watcher_result = crate::watcher::Watcher::start_writes(
        root,
        debounce_ms,
        h.content_store.clone(),
        h.writes(),
        h.local_peer_id.clone(),
        h.stat_cache.clone(),
    )
    .await;
    let watcher = match watcher_result {
        Ok(w) => w,
        Err(e) => {
            let err_msg = format!("{e}");
            let wc = WatcherConfigData {
                root_name: root_name.clone(),
                status: "error".into(),
                debounce_ms: None,
                error_message: Some(err_msg.clone()),
            };
            if let Ok(entity) = wc.to_entity() {
                let _ = persist_at(h, &watcher_path, &entity).await;
            }
            return bad_request("watcher_error", &format!("start watcher: {err_msg}"));
        }
    };
    {
        let mut ws = h.watchers.write().unwrap();
        if let Some(old) = ws.remove(&root_name) {
            old.stop();
        }
        ws.insert(root_name.clone(), watcher);
    }

    let wc = WatcherConfigData {
        root_name: root_name.clone(),
        status: "active".into(),
        debounce_ms: Some(debounce_ms),
        error_message: None,
    };
    let entity = match wc.to_entity() {
        Ok(e) => e,
        Err(e) => return bad_request("internal_error", &format!("create watcher config: {e}")),
    };
    if let Err(refused) = persist_at(h, &watcher_path, &entity).await {
        return refused;
    }
    HandlerResult::ok(entity)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The content namespace a content-mode `write` admits from: `system/content`,
/// the one this handler's own grant names (go's G-22a-4 reading of A-67
/// §15.5's `{namespace}`; the request names none).
/// Whose admission [`admit_content_blob`] judges: the live request's, or
/// the writer of a tree binding, judged after it (binding-admission §16.1).
#[derive(Clone, Copy)]
pub(crate) enum Admitted<'a> {
    Request(&'a HandlerContext),
    Writer(&'a entity_handler::WriterSnapshot),
}

impl<'a> Admitted<'a> {
    fn supplied(self, h: &Hash) -> Option<&'a Entity> {
        match self {
            Admitted::Request(ctx) => ctx.supplied(h),
            Admitted::Writer(writer) => writer.supplied(h),
        }
    }
}

fn content_namespace(h: &LocalFilesHandler) -> String {
    format!("/{}/system/content", h.local_peer_id)
}

/// ⛔ **A-67 §15.5 at DOMAIN-LOCAL-FILES §4.3 content mode: the blob `blob`
/// names, and every chunk it lists, is admitted only by core `-L` Amendment 5
/// item 3** — never by this peer holding it, since the store holds blobs for
/// every principal at once and a `write` would otherwise copy any of them into
/// a file the caller can read.
///
/// Each hash admits when it is:
/// - **supplied** in this request's `included`, under the hash the peer
///   computes ([`HandlerContext::supplied`]); or
/// - **bound and readable** in `system/content`: bound at
///   `{namespace}/{hex(H)}` with the principal's `get` of that leaf passing
///   in `system/content`'s frame, under `system/content`'s serve bound —
///   [`entity_content::admit_content_leaf`], the same function CONTENT's own
///   `get` calls.
///
/// A chunk rides on nothing: a chunk hash is what the blob's AUTHOR wrote,
/// so it admits by the same two arms and never by being listed in an admitted
/// blob (`-L` Amendment 5 item 4).
///
/// Anything else is **`404 content_not_found`**, the answer for a blob not
/// held, so the refusal says nothing about what this peer holds (L2). A
/// SUPPLIED entity of the wrong type — a blob that is not a
/// `system/content/blob`, a listed chunk that is not a `system/content/chunk`
/// — is **`400 invalid_params`**: the caller sent the bytes, so naming the
/// type discloses nothing (A-67 §15.6); named and not supplied, a wrong type is
/// the not-held answer. **Every refusal is decided before anything persists**;
/// only once every hash is admitted is each supplied entity stored, so the
/// reassembly that follows reads exactly the admitted hashes.
///
/// ⛔ A bound hash the store holds and cannot read stays `500 storage_error`
/// (K-59), never `404`.
pub(crate) async fn admit_content_blob(
    h: &LocalFilesHandler,
    who: Admitted<'_>,
    blob: Hash,
) -> Result<(), HandlerResult> {
    use entity_content::Admission;
    use entity_types::{TYPE_CONTENT_BLOB, TYPE_CONTENT_CHUNK};

    let namespace = content_namespace(h);
    let ceiling = entity_content::content_serve_bound();
    let not_held = || not_found("content_not_found", "blob not found in content store");
    let wrong_type = |what: &str| bad_request("invalid_params", what);
    let unreadable = |hash: &Hash, why: String| {
        HandlerResult::error(
            entity_handler::STATUS_INTERNAL_ERROR,
            entity_handler::error_entity(
                "storage_error",
                &format!("content {hash} is held and could not be read: {why}"),
            ),
        )
    };
    let bound = |hash: Hash| {
        let namespace = namespace.clone();
        let ceiling = ceiling.clone();
        async move {
            let index = Some(h.location_index.as_ref());
            match who {
                Admitted::Request(ctx) => {
                    entity_content::admit_content_leaf(
                        ctx,
                        index,
                        &h.local_peer_id,
                        &namespace,
                        &hash,
                        Some(&ceiling),
                    )
                    .await
                }
                Admitted::Writer(writer) => {
                    entity_content::admit_content_leaf_for_writer(
                        writer,
                        index,
                        &h.local_peer_id,
                        &namespace,
                        &hash,
                        Some(&ceiling),
                    )
                    .await
                }
            }
            .map(|a| a == Admission::Bound)
        }
    };

    let mut to_persist: Vec<Entity> = Vec::new();
    let blob_entity = if let Some(supplied) = who.supplied(&blob) {
        if supplied.entity_type != TYPE_CONTENT_BLOB
            || entity_content::blob_entity_chunk_hashes(supplied).is_err()
        {
            return Err(wrong_type("content does not name a system/content/blob"));
        }
        to_persist.push(supplied.clone());
        supplied.clone()
    } else {
        if !bound(blob).await? {
            return Err(not_held());
        }
        match h.content_store.load(&blob).await {
            Ok(Some(e)) if e.entity_type == TYPE_CONTENT_BLOB => e,
            Ok(_) => return Err(not_held()),
            Err(e) => return Err(unreadable(&blob, e.to_string())),
        }
    };
    let chunks = match entity_content::blob_entity_chunk_hashes(&blob_entity) {
        Ok((_, chunks)) => chunks,
        Err(_) => return Err(not_held()),
    };
    for chunk in chunks {
        if let Some(supplied) = who.supplied(&chunk) {
            if supplied.entity_type != TYPE_CONTENT_CHUNK {
                return Err(wrong_type("a listed chunk is not a system/content/chunk"));
            }
            to_persist.push(supplied.clone());
            continue;
        }
        if !bound(chunk).await? {
            return Err(not_held());
        }
        match h.content_store.header(&chunk) {
            Some(header) if header.entity_type == TYPE_CONTENT_CHUNK => {}
            _ => return Err(not_held()),
        }
    }
    for entity in to_persist {
        h.content_store.put(entity).map_err(|e| {
            entity_handler::store_refusal_result(&e, "local/files: storing supplied content")
        })?;
    }
    Ok(())
}

/// Bind `record` at the qualified `bare_tree_path` (L-1) unless the file at
/// `fs_path` is the bytes the record already bound there names (L-2,
/// [`crate::bound::unchanged`]). `Ok` is the blob the path names now, which
/// is what the stat cache records. `Err` is the answer: a store failure as
/// before (`storage_error`), a binding that did not land as its refusal's own
/// pair.
async fn bind_unless_unchanged(
    h: &LocalFilesHandler,
    bare_tree_path: &str,
    fs_path: &Path,
    record: &AppFileData,
    built_under: crate::bound::Chunking,
) -> Result<Hash, HandlerResult> {
    let qualified = h.qualified(bare_tree_path);
    if let Some(bound) = crate::bound::unchanged(
        h.location_index.as_ref(),
        h.content_store.as_ref(),
        &qualified,
        fs_path,
        record.content,
        built_under,
    )
    .await
    {
        return Ok(bound);
    }
    let entity = record
        .to_entity()
        .map_err(|e| bad_request("internal_error", &format!("create file record: {e}")))?;
    persist_at(h, &qualified, &entity).await?;
    Ok(record.content)
}

/// Publish a `system/content/descriptor` over `blob_hash` per CONTENT
/// v3.5 §2.4 / §5.3 (DOMAIN-LOCAL-FILES §4.1 `publish_descriptor`). The
/// descriptor body carries `content = blob_hash`; it is bound at the
/// canonical dual-level path
/// `/{local_peer}/system/content/descriptor/{B_hex}/{D_hex}` where `B_hex`
/// is the blob hash and `D_hex` the descriptor's own content hash. The
/// path embeds the blob hash that the body also carries — CONTENT §5.3's
/// MUST integrity check gates the consumer side against path corruption.
async fn publish_descriptor(
    h: &LocalFilesHandler,
    blob_hash: Hash,
    media_type: &str,
) -> Result<(), String> {
    use ciborium::Value;
    use entity_ecf::{text, to_ecf};

    let data = to_ecf(&Value::Map(vec![
        (text("content"), crate::types::hash_to_record(&blob_hash)),
        (text("media_type"), text(media_type)),
    ]));
    let descriptor = Entity::new(entity_types::TYPE_CONTENT_DESCRIPTOR, data)
        .map_err(|e| format!("create descriptor entity: {e}"))?;
    let d_hash = h
        .content_store
        .put(descriptor)
        .map_err(|e| format!("store descriptor entity: {e}"))?;
    let path = format!(
        "/{}/system/content/descriptor/{}/{}",
        h.local_peer_id,
        blob_hash.to_hex(),
        d_hash.to_hex()
    );
    h.writes()
        .bind(&path, d_hash)
        .await
        .map_err(|_| format!("the descriptor binding at {path} did not land"))
}

/// Store `entity` and bind it at `qualified_path` (see [`bind_unless_unchanged`]).
async fn persist_at(
    h: &LocalFilesHandler,
    qualified_path: &str,
    entity: &Entity,
) -> Result<(), HandlerResult> {
    let hash = h
        .content_store
        .put(entity.clone())
        .map_err(|e| bad_request("storage_error", &format!("store entity: {e}")))?;
    h.writes()
        .bind(qualified_path, hash)
        .await
        .map_err(|cascade| crate::writes::refused(&cascade, "local/files: the binding"))
}

fn write_bytes_to_disk(fs_path: &Path, data: &[u8], create_dirs: bool) -> Result<(), String> {
    if create_dirs {
        if let Some(parent) = fs_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
        }
    }
    crate::atomic::atomic_write(fs_path, data).map_err(|e| format!("write: {e}"))
}

fn file_mtime_ms(metadata: &fs::Metadata) -> Option<u64> {
    metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
}

fn guess_media_type(relative_path: &str) -> Option<String> {
    let path = Path::new(relative_path);
    mime_guess::from_path(path)
        .first()
        .map(|m| m.essence_str().to_string())
}

/// Build the `included` map for a read/write response per §4.3:
/// always include the blob; include chunks too when `total_size ≤
/// MIN_CHUNK_SIZE` (64 KiB).
///
/// ⛔ `Err` is the refusal: a blob or chunk this peer HOLDS and could not
/// read is `500 storage_error` / `507` (core §3.3), never `400` and never a
/// chunk silently left out of a result that promises it.
async fn build_included(
    h: &LocalFilesHandler,
    blob_hash: Hash,
    total_size: u64,
) -> Result<HashMap<Hash, Entity>, Box<HandlerResult>> {
    let refused = |e: &entity_store::StoreError| {
        Box::new(entity_handler::store_refusal_result(
            e,
            "local/files: the file's blob",
        ))
    };
    let mut included: HashMap<Hash, Entity> = HashMap::new();
    let blob = match h.content_store.load(&blob_hash).await {
        Ok(Some(b)) => b,
        Ok(None) => {
            return Err(Box::new(bad_request(
                "internal_error",
                "blob missing from store after put",
            )))
        }
        Err(e) => return Err(refused(&e)),
    };
    included.insert(blob_hash, blob);
    if total_size <= CONTENT_MIN_CHUNK_SIZE {
        let (_size, chunk_hashes) =
            match blob_chunk_hashes_async(&h.content_store, &blob_hash).await {
                Ok(v) => v,
                Err(entity_content::VerifyError::Unreadable(hash, why)) => {
                    return Err(Box::new(HandlerResult::error(
                        entity_handler::STATUS_INTERNAL_ERROR,
                        entity_handler::error_entity(
                            "storage_error",
                            &format!("local/files: the file's blob {hash}: {why}"),
                        ),
                    )))
                }
                Err(e) => {
                    return Err(Box::new(bad_request(
                        "internal_error",
                        &format!("decode blob chunks: {e}"),
                    )))
                }
            };
        for ch in chunk_hashes {
            match h.content_store.load(&ch).await {
                Ok(Some(ent)) => {
                    included.insert(ch, ent);
                }
                Ok(None) => {}
                Err(e) => return Err(refused(&e)),
            }
        }
    }
    Ok(included)
}

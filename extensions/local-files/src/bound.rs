//! L-2 / F-3 — unchanged bytes are not a write (DOMAIN-LOCAL-FILES v1.6
//! DRAFT 4 §11a L-2, APP-CONVENTION-FILES F-3).
//!
//! ⛔ **Every road that binds a file record asks [`unchanged`] first** — a
//! `read`, a `write` and the watcher's flush. A record bound again for bytes
//! it already names is a change to every replica, and versioning over the
//! folder records it.
//!
//! The comparison chunks at the **bound blob's own** `chunking` and
//! `chunk_size`, never this peer's default, or a peer with another default
//! sees a change in every file it re-reads. A bound blob this peer does not
//! hold (a follower binds a merged record before its bytes arrive, F-14) is
//! compared at the local default, which is right whenever its writer used it
//! and otherwise re-indexes, as before L-2. That fallback matches go and is
//! open at arch as G-25d-3.

use std::path::Path;

use entity_content::{blob_chunk_size, blob_chunking, blob_hash_of};
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex};
use entity_types::{CONTENT_CHUNKING_FASTCDC, TYPE_CONTENT_BLOB};

use crate::types::file_record_content;

/// How a blob was chunked: `(chunking, chunk_size)`.
pub(crate) type Chunking = (u64, u64);

/// The chunking this peer builds at (`DEFAULT_CHUNK_SIZE`, FastCDC).
pub(crate) const LOCAL_DEFAULT: Chunking = (
    CONTENT_CHUNKING_FASTCDC,
    crate::operations::DEFAULT_CHUNK_SIZE as u64,
);

/// The chunking `blob` declares, or [`LOCAL_DEFAULT`] where this peer does
/// not hold it or it does not say.
pub(crate) async fn chunking_of(cs: &dyn ContentStore, blob: &Hash) -> Chunking {
    match cs.load(blob).await {
        Ok(Some(e)) if e.entity_type == TYPE_CONTENT_BLOB => {
            match (blob_chunking(&e), blob_chunk_size(&e)) {
                (Ok(c), Ok(s)) if s != 0 => (c, s),
                _ => LOCAL_DEFAULT,
            }
        }
        _ => LOCAL_DEFAULT,
    }
}

/// The blob of the file record bound at `qualified`, if one is.
async fn bound_content(
    index: &dyn LocationIndex,
    cs: &dyn ContentStore,
    qualified: &str,
) -> Option<Hash> {
    let record = index.lookup(qualified).await.ok()??;
    let entity = cs.load(&record).await.ok()??;
    file_record_content(&entity).map(|(content, _)| content)
}

/// L-2: the file at `fs_path`, whose blob at `built_under` is `built`, is the
/// bytes the record bound at `qualified` already names. `Some(content)` is
/// that bound blob, and nothing is to be bound; `None` binds.
///
/// The disk is read again only when the bound blob was chunked otherwise
/// than `built` was. ⛔ Any failure there is *changed* (the chunk-size
/// proposal's C3): the path is bound, as it was before L-2.
pub(crate) async fn unchanged(
    index: &dyn LocationIndex,
    cs: &dyn ContentStore,
    qualified: &str,
    fs_path: &Path,
    built: Hash,
    built_under: Chunking,
) -> Option<Hash> {
    let bound = bound_content(index, cs, qualified).await?;
    if bound == built {
        return Some(bound);
    }
    let (chunking, chunk_size) = chunking_of(cs, &bound).await;
    if (chunking, chunk_size) == built_under {
        return None;
    }
    let path = fs_path.to_path_buf();
    let rehashed = tokio::task::spawn_blocking(move || {
        let raw = std::fs::read(&path).ok()?;
        blob_hash_of(&raw, chunking, chunk_size).ok()
    })
    .await
    .ok()??;
    (rehashed == bound).then_some(bound)
}

//! Content verification + reassembly (EXTENSION-CONTENT §3.3 + §3.4).
//!
//! `verify_content` checks blob completeness — every chunk present,
//! non-empty, and total size matches the blob's declaration. Each
//! chunk's entity hash is already verified at receive time per entity
//! fidelity (V7 §1.8), so this is the post-receipt invariant check.
//!
//! `reassemble` concatenates the chunk payloads in blob-declared
//! order. The fast path is `Vec<u8>`; callers streaming to a sink can
//! wrap this and stop allocating.

use std::sync::Arc;

use ciborium::Value;
use entity_ecf::ValueExt;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::ContentStore;
use entity_types::TYPE_CONTENT_BLOB;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("blob not in content store: {0}")]
    BlobMissing(Hash),
    #[error("entity is not a system/content/blob")]
    NotABlob,
    #[error("blob decode failed: {0}")]
    BadBlob(String),
    #[error("chunk missing: {0}")]
    ChunkMissing(Hash),
    #[error("chunk has empty payload: {0}")]
    EmptyChunk(Hash),
    #[error("total size mismatch — blob declares {declared}, actual {actual}")]
    SizeMismatch { declared: u64, actual: u64 },
    /// ⛔ K-41: the store HOLDS this hash and could not produce it — a read
    /// that failed, or bytes that do not re-hash (quarantined). Not
    /// `ChunkMissing`/`BlobMissing`: an incomplete upload is fetched again, an
    /// unreadable one is core §3.3's `storage_error`.
    #[error("held and could not be read: {0}: {1}")]
    Unreadable(Hash, String),
}

/// `load`, with a held-and-unreadable body as [`VerifyError::Unreadable`] and
/// an absent one as `missing`.
async fn load_or(
    store: &Arc<dyn ContentStore>,
    hash: &Hash,
    missing: VerifyError,
) -> Result<Entity, VerifyError> {
    match store.load(hash).await {
        Ok(Some(entity)) => Ok(entity),
        Ok(None) => Err(missing),
        Err(e) => Err(VerifyError::Unreadable(*hash, e.to_string())),
    }
}

/// Verify a blob's chunks are all present, non-empty, and total size
/// matches the manifest's `total_size`. Returns Ok(()) on success.
///
/// A synchronous read: a held body that cannot be read is `ChunkMissing` here.
/// An async caller uses [`verify_content_async`].
// step 5 deletes: kept for the public sync API (no in-tree production caller;
// `verify_content_async` is the waiting form).
#[allow(clippy::disallowed_methods)]
pub fn verify_content(store: &Arc<dyn ContentStore>, blob_hash: &Hash) -> Result<(), VerifyError> {
    let (declared, chunk_hashes) = decode_blob(store, blob_hash)?;
    let mut actual: u64 = 0;
    for ch in &chunk_hashes {
        let chunk = store.get(ch).ok_or(VerifyError::ChunkMissing(*ch))?;
        let payload_len = chunk_payload_len(&chunk)
            .map_err(|e| VerifyError::BadBlob(format!("chunk decode: {}", e)))?;
        if payload_len == 0 {
            return Err(VerifyError::EmptyChunk(*ch));
        }
        actual = actual.saturating_add(payload_len as u64);
    }
    if actual != declared {
        return Err(VerifyError::SizeMismatch { declared, actual });
    }
    Ok(())
}

/// [`verify_content`] for a caller that can await: the blob entity and each
/// chunk are read with `ContentStore::load`, and ⛔ a held body that cannot be
/// read is [`VerifyError::Unreadable`], never `ChunkMissing` — an incomplete
/// upload is fetched again, an unreadable one is `storage_error` (K-41).
pub async fn verify_content_async(
    store: &Arc<dyn ContentStore>,
    blob_hash: &Hash,
) -> Result<(), VerifyError> {
    let (declared, chunk_hashes) = decode_blob_async(store, blob_hash).await?;
    let mut actual: u64 = 0;
    for ch in &chunk_hashes {
        let chunk = load_or(store, ch, VerifyError::ChunkMissing(*ch)).await?;
        let payload_len = chunk_payload_len(&chunk)
            .map_err(|e| VerifyError::BadBlob(format!("chunk decode: {}", e)))?;
        if payload_len == 0 {
            return Err(VerifyError::EmptyChunk(*ch));
        }
        actual = actual.saturating_add(payload_len as u64);
    }
    if actual != declared {
        return Err(VerifyError::SizeMismatch { declared, actual });
    }
    Ok(())
}

/// Reassemble a blob's content as a contiguous `Vec<u8>` by walking
/// `chunks` in order and appending each chunk's payload. Errors mirror
/// `verify_content`.
///
/// Public reassembly entry point pinned by SDK-EXTENSION-OPERATIONS §11
/// (per-impl Reassemble location pinning) — Rust's pin is
/// this function at `extensions/content/src/lib.rs`. Pure local helper
/// over a complete closure (no protocol surface; cap discipline is
/// guarded by [`crate::ensure_closure`]).
// step 5 deletes: kept for `entity-local-files` (`operations`, `reverse`);
// `reassemble_async` is the waiting form.
#[allow(clippy::disallowed_methods)]
pub fn reassemble(store: &Arc<dyn ContentStore>, blob_hash: &Hash) -> Result<Vec<u8>, VerifyError> {
    let (total_size, chunk_hashes) = decode_blob(store, blob_hash)?;
    let mut out: Vec<u8> = Vec::with_capacity(total_size as usize);
    for ch in &chunk_hashes {
        let chunk = store.get(ch).ok_or(VerifyError::ChunkMissing(*ch))?;
        let payload = chunk_payload_bytes(&chunk)
            .map_err(|e| VerifyError::BadBlob(format!("chunk decode: {}", e)))?;
        out.extend_from_slice(&payload);
    }
    Ok(out)
}

/// [`reassemble`] for a caller that can await: the blob entity and each chunk
/// are read with `ContentStore::load`, so what the store keeps on disk is read
/// rather than reported missing (`DESIGN-2026-11-15-b`).
///
/// ⛔ **The blob entity too** (`B-153` M1): a manifest is ~35 bytes per chunk,
/// so past ~1,870 chunks (a ~1.8 GiB file at the default chunk size) it is
/// itself over the large-body line and cold, and a sync read of it said
/// `BlobMissing` for a file the store holds.
pub async fn reassemble_async(
    store: &Arc<dyn ContentStore>,
    blob_hash: &Hash,
) -> Result<Vec<u8>, VerifyError> {
    let (total_size, chunk_hashes) = decode_blob_async(store, blob_hash).await?;
    let mut out: Vec<u8> = Vec::with_capacity(total_size as usize);
    for ch in &chunk_hashes {
        let chunk = load_or(store, ch, VerifyError::ChunkMissing(*ch)).await?;
        let payload = chunk_payload_bytes(&chunk)
            .map_err(|e| VerifyError::BadBlob(format!("chunk decode: {}", e)))?;
        out.extend_from_slice(&payload);
    }
    Ok(out)
}

/// Streaming variant of [`reassemble`] per DOMAIN-LOCAL-FILES v1.3 §5.3
/// L4 SHOULD. Walks the chunk list in order, fetching one chunk at a
/// time from the store and writing its payload to the caller's sink.
/// Steady-state memory: one chunk-payload (worst case `max_size`); the
/// full reassembled buffer is never materialized.
///
/// `writer` MUST handle the write durably (e.g., be a temp-file in an
/// atomic-write sequence) — this function does not buffer for atomicity.
// step 5 deletes: kept for `entity-local-files` (`operations`, `reverse`);
// `reassemble_stream_async` is the waiting form.
#[allow(clippy::disallowed_methods)]
pub fn reassemble_stream<W: std::io::Write>(
    store: &Arc<dyn ContentStore>,
    blob_hash: &Hash,
    mut writer: W,
) -> Result<u64, VerifyError> {
    let (_total_size, chunk_hashes) = decode_blob(store, blob_hash)?;
    let mut written: u64 = 0;
    for ch in &chunk_hashes {
        let chunk = store.get(ch).ok_or(VerifyError::ChunkMissing(*ch))?;
        let payload = chunk_payload_bytes(&chunk)
            .map_err(|e| VerifyError::BadBlob(format!("chunk decode: {}", e)))?;
        writer
            .write_all(&payload)
            .map_err(|e| VerifyError::BadBlob(format!("write: {e}")))?;
        written += payload.len() as u64;
    }
    Ok(written)
}

/// [`reassemble_stream`] for a caller that can await: the blob entity and each
/// chunk are read with `ContentStore::load`, one chunk at a time, and a held
/// body that cannot be read is [`VerifyError::Unreadable`], never
/// `ChunkMissing` (K-41).
pub async fn reassemble_stream_async<W: std::io::Write>(
    store: &Arc<dyn ContentStore>,
    blob_hash: &Hash,
    mut writer: W,
) -> Result<u64, VerifyError> {
    let (_total_size, chunk_hashes) = decode_blob_async(store, blob_hash).await?;
    let mut written: u64 = 0;
    for ch in &chunk_hashes {
        let chunk = load_or(store, ch, VerifyError::ChunkMissing(*ch)).await?;
        let payload = chunk_payload_bytes(&chunk)
            .map_err(|e| VerifyError::BadBlob(format!("chunk decode: {}", e)))?;
        writer
            .write_all(&payload)
            .map_err(|e| VerifyError::BadBlob(format!("write: {e}")))?;
        written += payload.len() as u64;
    }
    Ok(written)
}

/// Decode a blob entity to `(total_size, chunk_hashes_in_order)` from
/// the content store. Public so downstream handlers (e.g.,
/// `local/files`) can enumerate a blob's chunks for inline-include
/// without re-implementing the wire decode.
pub fn blob_chunk_hashes(
    store: &Arc<dyn ContentStore>,
    blob_hash: &Hash,
) -> Result<(u64, Vec<Hash>), VerifyError> {
    decode_blob(store, blob_hash)
}

/// [`blob_chunk_hashes`] for a caller that can await: the blob entity is read
/// with `ContentStore::load`, so a manifest the store keeps on disk (a large
/// file's: ~35 bytes per chunk) is read rather than reported `BlobMissing`.
/// An async caller should use this one.
pub async fn blob_chunk_hashes_async(
    store: &Arc<dyn ContentStore>,
    blob_hash: &Hash,
) -> Result<(u64, Vec<Hash>), VerifyError> {
    decode_blob_async(store, blob_hash).await
}

/// Read the `chunk_size` field off a `system/content/blob` entity
/// (CONTENT v3.5 §3.5 — recorded per-blob at chunking time).
///
/// Used by consumers that need to chunk additional bytes against the
/// same parameters as the blob — notably the DOMAIN-LOCAL-FILES v1.3
/// §5.5 circuit-breaker recompute, which MUST chunk the on-disk file
/// with the incoming blob's `chunk_size` (not the consumer's local
/// default) to preserve "same bytes ⇒ same blob hash" across peers
/// running different chunk-size defaults.
pub fn blob_chunk_size(blob_entity: &Entity) -> Result<u64, VerifyError> {
    if blob_entity.entity_type != TYPE_CONTENT_BLOB {
        return Err(VerifyError::NotABlob);
    }
    let v: Value = ciborium::from_reader(blob_entity.data.as_slice())
        .map_err(|e| VerifyError::BadBlob(format!("cbor: {}", e)))?;
    v.get("chunk_size")
        .and_then(value_to_u64)
        .ok_or_else(|| VerifyError::BadBlob("missing chunk_size".into()))
}

/// Decode a blob entity to `(total_size, chunk_hashes_in_order)`. A synchronous
/// read: a manifest the store keeps on disk is `BlobMissing` here, so an async
/// caller uses [`decode_blob_async`].
// step 5 deletes: the read under the sync `verify_content`, `reassemble`,
// `reassemble_stream` and `blob_chunk_hashes`, kept for `entity-local-files`.
#[allow(clippy::disallowed_methods)]
fn decode_blob(
    store: &Arc<dyn ContentStore>,
    blob_hash: &Hash,
) -> Result<(u64, Vec<Hash>), VerifyError> {
    let blob = store
        .get(blob_hash)
        .ok_or(VerifyError::BlobMissing(*blob_hash))?;
    decode_blob_entity(&blob)
}

/// [`decode_blob`], reading the blob entity with `load`.
async fn decode_blob_async(
    store: &Arc<dyn ContentStore>,
    blob_hash: &Hash,
) -> Result<(u64, Vec<Hash>), VerifyError> {
    let blob = load_or(store, blob_hash, VerifyError::BlobMissing(*blob_hash)).await?;
    decode_blob_entity(&blob)
}

fn decode_blob_entity(blob: &Entity) -> Result<(u64, Vec<Hash>), VerifyError> {
    if blob.entity_type != TYPE_CONTENT_BLOB {
        return Err(VerifyError::NotABlob);
    }
    let v: Value = ciborium::from_reader(blob.data.as_slice())
        .map_err(|e| VerifyError::BadBlob(format!("cbor: {}", e)))?;
    let total_size = v
        .get("total_size")
        .and_then(value_to_u64)
        .ok_or_else(|| VerifyError::BadBlob("missing total_size".into()))?;
    let chunks_arr = v
        .get("chunks")
        .and_then(|v| v.as_array().cloned())
        .ok_or_else(|| VerifyError::BadBlob("missing chunks".into()))?;
    let mut hashes: Vec<Hash> = Vec::with_capacity(chunks_arr.len());
    for entry in &chunks_arr {
        hashes.push(decode_hash_record(entry)?);
    }
    Ok((total_size, hashes))
}

/// Decode a 33-byte `system/hash` bstr (algorithm || digest) per
/// ENTITY-NATIVE-TYPE-SYSTEM §4.5.
fn decode_hash_record(value: &Value) -> Result<Hash, VerifyError> {
    let bytes = value
        .as_bytes()
        .ok_or_else(|| VerifyError::BadBlob("hash entry not a bstr".into()))?;
    Hash::from_bytes(bytes).map_err(|e| VerifyError::BadBlob(e.to_string()))
}

fn chunk_payload_len(chunk: &Entity) -> Result<usize, String> {
    let v: Value =
        ciborium::from_reader(chunk.data.as_slice()).map_err(|e| format!("cbor: {}", e))?;
    Ok(v.get("payload")
        .and_then(|v| v.as_bytes().cloned())
        .map(|b| b.len())
        .unwrap_or(0))
}

fn chunk_payload_bytes(chunk: &Entity) -> Result<Vec<u8>, String> {
    let v: Value =
        ciborium::from_reader(chunk.data.as_slice()).map_err(|e| format!("cbor: {}", e))?;
    Ok(v.get("payload")
        .and_then(|v| v.as_bytes().cloned())
        .unwrap_or_default())
}

fn value_to_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Integer(i) => (*i).try_into().ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunker::{create_blob_fastcdc, create_blob_fixed};
    use entity_store::MemoryContentStore;

    fn store() -> Arc<dyn ContentStore> {
        Arc::new(MemoryContentStore::new())
    }

    #[tokio::test]
    async fn fixed_round_trip_reassembles_to_input() {
        let s = store();
        let raw: Vec<u8> = (0..10_000).map(|i| (i & 0xFF) as u8).collect();
        let h = create_blob_fixed(&s, &raw, 4096).unwrap();
        verify_content_async(&s, &h).await.unwrap();
        let back = reassemble_async(&s, &h).await.unwrap();
        assert_eq!(back, raw);
    }

    #[tokio::test]
    async fn fastcdc_round_trip_reassembles_to_input() {
        let s = store();
        let mut rng_state: u64 = 0xC0FFEE;
        let mut raw = vec![0u8; 1 << 16];
        for b in &mut raw {
            rng_state = rng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (rng_state >> 24) as u8;
        }
        let h = create_blob_fastcdc(&s, &raw, 4096).unwrap();
        verify_content_async(&s, &h).await.unwrap();
        let back = reassemble_async(&s, &h).await.unwrap();
        assert_eq!(back, raw);
    }

    #[tokio::test]
    async fn blob_chunk_size_reads_field_from_manifest() {
        // v1.3 Amendment 3 §5.5: the circuit-breaker recompute reads
        // chunk_size off the incoming blob entity. Prove the accessor
        // returns the value used at chunking time.
        let s = store();
        let raw = vec![0xAAu8; 32 * 1024]; // 32 KiB
        let target_a: usize = 4096;
        let target_b: usize = 8192;
        let blob_a_hash = crate::chunker::create_blob_fastcdc(&s, &raw, target_a).unwrap();
        let blob_b_hash = crate::chunker::create_blob_fastcdc(&s, &raw, target_b).unwrap();
        let blob_a = s.load(&blob_a_hash).await.unwrap().unwrap();
        let blob_b = s.load(&blob_b_hash).await.unwrap().unwrap();
        assert_eq!(blob_chunk_size(&blob_a).unwrap() as usize, target_a);
        assert_eq!(blob_chunk_size(&blob_b).unwrap() as usize, target_b);
    }

    #[tokio::test]
    async fn verify_detects_missing_chunk() {
        let s = store();
        let raw = vec![0xAAu8; 8192];
        let h = create_blob_fixed(&s, &raw, 4096).unwrap();
        // Yank the first chunk back out.
        let blob = s.load(&h).await.unwrap().unwrap();
        let v: Value = ciborium::from_reader(blob.data.as_slice()).unwrap();
        let arr = v.get("chunks").unwrap().as_array().unwrap().clone();
        let first_chunk_hash = decode_hash_record(&arr[0]).unwrap();
        s.remove(&first_chunk_hash);
        let err = verify_content_async(&s, &h).await.unwrap_err();
        matches!(err, VerifyError::ChunkMissing(_));
    }

    /// ⛔ K-41 for the waiting form: a chunk that is held and cannot be read is
    /// `Unreadable`, and an absent one is still `ChunkMissing` — the sync form
    /// answers both `ChunkMissing`, which re-fetches what is held.
    #[tokio::test]
    async fn verify_content_async_names_an_unreadable_chunk_not_a_missing_one() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let s: Arc<dyn ContentStore> = cold.clone();
        let raw = vec![0xAAu8; 8192];
        let h = create_blob_fixed(&s, &raw, 4096).unwrap();
        verify_content_async(&s, &h).await.unwrap();
        let (_, chunks) = blob_chunk_hashes_async(&s, &h).await.unwrap();
        cold.make_unreadable(chunks[0]);
        assert!(
            matches!(verify_content_async(&s, &h).await, Err(VerifyError::Unreadable(c, _)) if c == chunks[0]),
            "an unreadable chunk is not a missing one"
        );
        let mut sink = Vec::new();
        assert!(matches!(
            reassemble_stream_async(&s, &h, &mut sink).await,
            Err(VerifyError::Unreadable(..))
        ));
        s.remove(&chunks[1]);
        cold.make_unreadable(h);
        assert!(matches!(
            verify_content_async(&s, &h).await,
            Err(VerifyError::Unreadable(b, _)) if b == h
        ));
    }
}

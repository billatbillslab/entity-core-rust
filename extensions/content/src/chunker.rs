//! Fixed-size and FastCDC chunkers (EXTENSION-CONTENT §3.2 + §3.6).
//!
//! Both algorithms produce identical entity shapes:
//!
//! - Chunks: `system/content/chunk` with a single `payload: bytes` field.
//! - Blob:   `system/content/blob` with `total_size`, `chunk_size`,
//!   `chunking`, `chunks: [system/hash]`.
//!
//! The `chunking` discriminator is `0` for fixed-size and `1` for
//! FastCDC/NC2 — the §2.1 standardized identifiers. Two implementations
//! using the same algorithm + chunk size produce byte-identical chunks
//! and the same blob hash; this is the cross-impl conformance gate
//! (§3.7 — Conformance classification).

use std::sync::Arc;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, StoreError};
use entity_types::{
    CONTENT_CHUNKING_FASTCDC, CONTENT_CHUNKING_FIXED, TYPE_CONTENT_BLOB, TYPE_CONTENT_CHUNK,
};
use thiserror::Error;

use crate::fastcdc::{find_boundary, CdcParams};

#[derive(Debug, Error)]
pub enum ChunkerError {
    #[error("invalid parameter: {0}")]
    Invalid(&'static str),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("entity construction failed: {0}")]
    Entity(String),
}

/// Fixed-size chunker (§3.2). Splits `raw` at every `chunk_size` bytes
/// and writes chunk + blob entities into `store`. Returns the blob hash.
///
/// `chunk_size` MUST be > 0. The final chunk MAY be smaller than
/// `chunk_size`; that's the only exception to §10.1's `MIN_CHUNK_SIZE`
/// rule (final-chunk exception).
pub fn create_blob_fixed(
    store: &Arc<dyn ContentStore>,
    raw: &[u8],
    chunk_size: usize,
) -> Result<Hash, ChunkerError> {
    chunk_fixed(raw, chunk_size, &mut |e| Ok(store.put(e)?))
}

/// ⛔ C1: the domain is `chunk_size ≥ 1`, and outside it this refuses.
fn chunk_fixed(raw: &[u8], chunk_size: usize, sink: &mut Sink<'_>) -> Result<Hash, ChunkerError> {
    if chunk_size == 0 {
        return Err(ChunkerError::Invalid("chunk_size must be > 0"));
    }
    let mut chunks: Vec<Hash> = Vec::new();
    let mut offset = 0;
    while offset < raw.len() {
        let end = (offset + chunk_size).min(raw.len());
        chunks.push(sink(chunk_entity(&raw[offset..end])?)?);
        offset = end;
    }
    sink(blob_entity(
        raw.len() as u64,
        chunk_size as u64,
        CONTENT_CHUNKING_FIXED,
        &chunks,
    )?)
}

/// Where a chunker's entities go: the store, or nowhere ([`blob_hash_of`]).
type Sink<'a> = dyn FnMut(Entity) -> Result<Hash, ChunkerError> + 'a;

/// ⭐ **The blob hash `raw` would have at `chunking` / `chunk_size`, with
/// nothing stored** — for a reader that chunks bytes again to compare them
/// with a blob (CONTENT §3.3; LOCAL-FILES §5.5's circuit breaker).
///
/// Both parameters are the blob author's claim (the chunk-size proposal's
/// C2), so this is where they are judged: an unknown `chunking`, or a size
/// outside the chunker's domain (C1), is an error. ⛔ **A caller comparing
/// MUST read that error as *differs*** (C3), never as *equal* and never as a
/// reason to drop what it guards. Storing nothing is the other half: a remote
/// blob naming a one-byte size must not make this peer persist a chunk per
/// byte of a local file.
pub fn blob_hash_of(raw: &[u8], chunking: u64, chunk_size: u64) -> Result<Hash, ChunkerError> {
    let size = usize::try_from(chunk_size)
        .map_err(|_| ChunkerError::Invalid("chunk_size does not fit this host"))?;
    let mut discard = |e: Entity| Ok(e.content_hash);
    match chunking {
        CONTENT_CHUNKING_FIXED => chunk_fixed(raw, size, &mut discard),
        CONTENT_CHUNKING_FASTCDC => chunk_fastcdc(raw, size, &mut discard),
        _ => Err(ChunkerError::Invalid("unknown chunking")),
    }
}

/// FastCDC/NC2 chunker (§3.6). Derives params from `target_size` via
/// §3.6.2, finds content-defined boundaries via §3.6.3, writes chunks
/// and the manifest blob. Returns the blob hash.
///
/// `target_size` MUST be > 0.
pub fn create_blob_fastcdc(
    store: &Arc<dyn ContentStore>,
    raw: &[u8],
    target_size: usize,
) -> Result<Hash, ChunkerError> {
    chunk_fastcdc(raw, target_size, &mut |e| Ok(store.put(e)?))
}

fn chunk_fastcdc(
    raw: &[u8],
    target_size: usize,
    sink: &mut Sink<'_>,
) -> Result<Hash, ChunkerError> {
    let params = CdcParams::from_target(target_size).map_err(ChunkerError::Invalid)?;
    let mut chunks: Vec<Hash> = Vec::new();
    let mut offset = 0;
    while offset < raw.len() {
        let remaining = raw.len() - offset;
        let end = if remaining <= params.min_size {
            // Final piece: too small to split further.
            offset + remaining
        } else {
            find_boundary(raw, offset, &params)
        };
        chunks.push(sink(chunk_entity(&raw[offset..end])?)?);
        offset = end;
    }
    sink(blob_entity(
        raw.len() as u64,
        target_size as u64,
        CONTENT_CHUNKING_FASTCDC,
        &chunks,
    )?)
}

/// The streaming chunker's read size, at most.
const STREAM_READ_BYTES: usize = 4 * 1024 * 1024;

/// Streaming FastCDC/NC2 chunker (§3.6 + DOMAIN-LOCAL-FILES v1.3 §4.3 L4 SHOULD).
///
/// Reads from `reader` in `max_size`-sized windows, emits chunks to
/// `store` as they're found. **Produces byte-identical chunk boundaries
/// as `create_blob_fastcdc` on the same input** (cross-impl gate
/// CONTENT v3.5 §3.6.5) — it is [`FastCdcChunker`] over a `Read`.
///
/// Steady-state memory: `max_size` bytes (2 MiB for the v3.6 1 MiB default
/// target). A 10 GB file streams through this with constant ~8 MiB
/// resident, vs the buffered variant's 10 GB. Closes the C-3 OOM hole
/// while preserving the cross-impl wire shape.
///
/// `target_size` MUST be > 0.
pub fn create_blob_fastcdc_stream<R: std::io::Read>(
    store: &Arc<dyn ContentStore>,
    mut reader: R,
    target_size: usize,
) -> Result<Hash, ChunkerError> {
    let mut chunker = FastCdcChunker::new(target_size)?;
    // The read buffer is bounded separately from the window (C1: never
    // allocate without bound): an in-domain target can name a window far
    // larger than any file, and a boundary does not depend on read sizes.
    let mut window = vec![0u8; chunker.window_bytes().min(STREAM_READ_BYTES)];
    let mut eof = false;
    loop {
        while !eof && chunker.wants_more() {
            match reader.read(&mut window) {
                Ok(0) => eof = true,
                Ok(n) => chunker.push(&window[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(ChunkerError::Entity(format!("read: {e}"))),
            }
        }
        match chunker.next_chunk(eof)? {
            Some(chunk) => {
                store.put(chunk)?;
            }
            None if eof => break,
            None => {}
        }
    }
    Ok(store.put(chunker.blob()?)?)
}

/// ⭐ **FastCDC/NC2 (§3.6) one piece at a time: bytes in as they are read,
/// chunk entities out as soon as their boundary is certain.**
///
/// For a caller whose bytes arrive asynchronously (a browser `File` read in
/// slices), which a `std::io::Read` cannot express. It holds at most
/// `max_size` plus one pushed piece, so a file of any size costs a few MiB.
///
/// **Byte-identical to [`create_blob_fastcdc`]** on the same bytes, however
/// they are split into pushes: a boundary depends only on the bytes in
/// `[offset + min_size, offset + max_size)`, so it is cut only once `max_size`
/// bytes are buffered, or at the end of the input.
///
/// ```text
/// push(..) while wants_more() · next_chunk(eof) until None · blob()
/// ```
pub struct FastCdcChunker {
    params: CdcParams,
    target_size: usize,
    buf: Vec<u8>,
    total_size: u64,
    chunks: Vec<Hash>,
}

impl FastCdcChunker {
    /// `target_size` MUST be > 0.
    pub fn new(target_size: usize) -> Result<Self, ChunkerError> {
        let params = CdcParams::from_target(target_size).map_err(ChunkerError::Invalid)?;
        Ok(Self {
            buf: Vec::new(),
            params,
            target_size,
            total_size: 0,
            chunks: Vec::new(),
        })
    }

    /// The largest push that never grows the buffer: the largest chunk this
    /// chunker can cut.
    pub fn window_bytes(&self) -> usize {
        self.params.max_size
    }

    /// Fewer bytes are buffered than the next cut needs.
    pub fn wants_more(&self) -> bool {
        self.buf.len() < self.params.max_size
    }

    /// Bytes buffered and not yet cut.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Append the next bytes of the input.
    ///
    /// The buffer grows to exactly what an input under one window needs (a
    /// small file costs its own size), and once an input reaches a window it is
    /// sized ONCE for a full window plus a push of up to [`Self::window_bytes`],
    /// so no later push reallocates, and so copies, it.
    pub fn push(&mut self, bytes: &[u8]) {
        let needed = self.buf.len() + bytes.len();
        if needed > self.buf.capacity() {
            let room = if needed < self.params.max_size {
                needed
            } else {
                needed.max(2 * self.params.max_size)
            };
            self.buf.reserve_exact(room - self.buf.len());
        }
        self.buf.extend_from_slice(bytes);
    }

    /// The next chunk entity, when its boundary is certain: `max_size` bytes
    /// are buffered, or `eof` says no more are coming. `None` means push more
    /// (or, at `eof`, that every chunk has been cut).
    pub fn next_chunk(&mut self, eof: bool) -> Result<Option<Entity>, ChunkerError> {
        if self.buf.is_empty() || (!eof && self.wants_more()) {
            return Ok(None);
        }
        let end = if self.buf.len() <= self.params.min_size {
            // Final piece: too small to split further.
            self.buf.len()
        } else {
            find_boundary(&self.buf, 0, &self.params)
        };
        let chunk = chunk_entity(&self.buf[..end])?;
        self.buf.drain(..end);
        self.chunks.push(chunk.content_hash);
        self.total_size += end as u64;
        Ok(Some(chunk))
    }

    /// Bytes cut into chunks so far.
    pub fn total_size(&self) -> u64 {
        self.total_size
    }

    /// The `system/content/blob` manifest over every chunk cut. Call after
    /// `next_chunk(true)` has returned `None`; bytes still buffered are an error,
    /// because a manifest that leaves them out names a different file.
    pub fn blob(&self) -> Result<Entity, ChunkerError> {
        if !self.buf.is_empty() {
            return Err(ChunkerError::Invalid(
                "blob() with bytes not yet cut into chunks",
            ));
        }
        blob_entity(
            self.total_size,
            self.target_size as u64,
            CONTENT_CHUNKING_FASTCDC,
            &self.chunks,
        )
    }
}

/// A `system/content/chunk` entity over `payload`: the ECF of
/// `{payload: <bstr>}`, written straight from the slice. (Building the `Value`
/// first held the payload twice: its own copy and the encoding.)
fn chunk_entity(payload: &[u8]) -> Result<Entity, ChunkerError> {
    let mut data = Vec::with_capacity(payload.len() + 18);
    entity_ecf::encode_head(&mut data, 5 << 5, 1);
    entity_ecf::encode_cbor_text(&mut data, "payload");
    entity_ecf::encode_cbor_bstr(&mut data, payload);
    Entity::new(TYPE_CONTENT_CHUNK, data).map_err(|e| ChunkerError::Entity(e.to_string()))
}

/// The `system/content/blob` manifest entity.
fn blob_entity(
    total_size: u64,
    chunk_size: u64,
    chunking: u64,
    chunks: &[Hash],
) -> Result<Entity, ChunkerError> {
    let chunks_arr = ciborium::Value::Array(chunks.iter().map(hash_to_bstr).collect::<Vec<_>>());
    let data = entity_ecf::to_ecf(&ciborium::Value::Map(vec![
        (
            entity_ecf::text("total_size"),
            ciborium::Value::Integer(total_size.into()),
        ),
        (
            entity_ecf::text("chunk_size"),
            ciborium::Value::Integer(chunk_size.into()),
        ),
        (
            entity_ecf::text("chunking"),
            ciborium::Value::Integer(chunking.into()),
        ),
        (entity_ecf::text("chunks"), chunks_arr),
    ]));
    Entity::new(TYPE_CONTENT_BLOB, data).map_err(|e| ChunkerError::Entity(e.to_string()))
}

/// Render a `Hash` as a 33-byte CBOR bstr (`algorithm || digest`) — the
/// canonical wire form per ENTITY-NATIVE-TYPE-SYSTEM §4.5 (`system/hash`
/// extends `primitive/bytes`). §2.8 "named type → flat record" does NOT
/// apply here because `system/hash` carries the explicit bstr-extension
/// exception. Same shape used inline (`{type: system/hash, data: bstr}`),
/// in single fields (`FileData.content`), and in array elements
/// (`ContentBlobData.chunks`).
fn hash_to_bstr(h: &Hash) -> ciborium::Value {
    ciborium::Value::Bytes(h.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use entity_store::MemoryContentStore;

    fn store() -> Arc<dyn ContentStore> {
        Arc::new(MemoryContentStore::new())
    }

    #[tokio::test]
    async fn fixed_size_round_trip_single_chunk() {
        let s = store();
        let raw = b"hello world".to_vec();
        let blob_hash = create_blob_fixed(&s, &raw, 1024).unwrap();
        let blob = s.load(&blob_hash).await.unwrap().expect("blob present");
        assert_eq!(blob.entity_type, TYPE_CONTENT_BLOB);
    }

    #[tokio::test]
    async fn fixed_size_multi_chunk_matches_chunk_count() {
        let s = store();
        let raw = vec![0xAB; 10_000];
        let blob_hash = create_blob_fixed(&s, &raw, 4096).unwrap();
        let blob = s.load(&blob_hash).await.unwrap().unwrap();
        let v: ciborium::Value = ciborium::from_reader(blob.data.as_slice()).unwrap();
        let m = v.as_map().unwrap();
        let chunks = m
            .iter()
            .find(|(k, _)| k.as_text() == Some("chunks"))
            .map(|(_, v)| v.as_array().unwrap().clone())
            .unwrap();
        // ceil(10000 / 4096) = 3
        assert_eq!(chunks.len(), 3);
    }

    #[test]
    fn fixed_size_dedupes_identical_chunks() {
        let s = store();
        // Two identical 4 KiB blocks back-to-back — should dedupe to a
        // single chunk entity in the store.
        let raw: Vec<u8> = (0..2)
            .flat_map(|_| std::iter::repeat_n(0xCD, 4096))
            .collect();
        let before_len = s.len();
        create_blob_fixed(&s, &raw, 4096).unwrap();
        let after_len = s.len();
        // 1 blob + 1 chunk (deduped) = 2 entities added
        assert_eq!(after_len - before_len, 2);
    }

    #[tokio::test]
    async fn fastcdc_smaller_than_min_produces_single_chunk() {
        let s = store();
        // 4 MiB target → min = 1 MiB. A 1 KiB input falls into the
        // short-final-chunk path immediately.
        let raw = vec![0u8; 1024];
        let blob_hash = create_blob_fastcdc(&s, &raw, 4 * 1024 * 1024).unwrap();
        let blob = s.load(&blob_hash).await.unwrap().unwrap();
        let v: ciborium::Value = ciborium::from_reader(blob.data.as_slice()).unwrap();
        let m = v.as_map().unwrap();
        let chunks = m
            .iter()
            .find(|(k, _)| k.as_text() == Some("chunks"))
            .map(|(_, v)| v.as_array().unwrap().clone())
            .unwrap();
        assert_eq!(chunks.len(), 1);
    }

    #[tokio::test]
    async fn fastcdc_stream_produces_byte_identical_chunks_to_buffered() {
        // L4 cross-impl conformance: the streaming chunker MUST produce
        // byte-identical chunks to the buffered chunker on the same
        // input (DOMAIN-LOCAL-FILES v1.3 L4 + CONTENT v3.5 §3.6.5).
        // If this diverges, blob hashes diverge between large-file
        // writes (which use stream) and small-file writes (which use
        // buffer), breaking cross-handler dedup.
        let mut rng: u64 = 0x1234_5678;
        let mut raw = vec![0u8; 1 << 18]; // 256 KiB
        for b in &mut raw {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (rng >> 24) as u8;
        }
        let target = 4096;

        let s1 = store();
        let buffered_hash = create_blob_fastcdc(&s1, &raw, target).unwrap();

        let s2 = store();
        let stream_hash =
            create_blob_fastcdc_stream(&s2, std::io::Cursor::new(&raw), target).unwrap();

        assert_eq!(
            buffered_hash, stream_hash,
            "stream + buffered chunkers must produce identical blob hashes"
        );

        // Verify chunk-list identity too (paranoia: same hash could
        // hide divergent chunk counts if blob shape were different).
        let blob_buf = s1.load(&buffered_hash).await.unwrap().unwrap();
        let blob_stream = s2.load(&stream_hash).await.unwrap().unwrap();
        assert_eq!(blob_buf.data, blob_stream.data, "blob data byte-identical");
    }

    /// ⭐ The incremental chunker cuts the buffered chunker's chunks however the
    /// input is split into pushes — the property that keeps a file uploaded in
    /// slices the same file (same blob hash) as one chunked whole.
    #[test]
    fn fastcdc_chunker_is_byte_identical_to_buffered_for_any_push_split() {
        let noise = |len: usize, mut rng: u64| -> Vec<u8> {
            (0..len)
                .map(|_| {
                    rng = rng
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    (rng >> 24) as u8
                })
                .collect()
        };
        let target = 4096;
        let max = CdcParams::from_target(target).unwrap().max_size;
        let min = CdcParams::from_target(target).unwrap().min_size;
        // Empty, under min, exactly min, exactly max, max + 1, many chunks,
        // and a long run of one byte (every cut forced at max).
        let inputs: Vec<Vec<u8>> = vec![
            Vec::new(),
            noise(100, 1),
            noise(min, 2),
            noise(max, 3),
            noise(max + 1, 4),
            noise(1 << 18, 5),
            vec![0xAB; 5 * max + 17],
        ];
        for raw in &inputs {
            let s1 = store();
            let buffered = create_blob_fastcdc(&s1, raw, target).unwrap();
            for split in [1usize, 7, 1000, max - 1, max, max + 3, 1 << 20] {
                let s2 = store();
                let mut chunker = FastCdcChunker::new(target).unwrap();
                let mut at = 0;
                loop {
                    while at < raw.len() && chunker.wants_more() {
                        let end = (at + split).min(raw.len());
                        chunker.push(&raw[at..end]);
                        at = end;
                    }
                    let eof = at == raw.len();
                    match chunker.next_chunk(eof).unwrap() {
                        Some(chunk) => {
                            assert!(
                                chunker.buffered() < max + split,
                                "holds at most max + one push"
                            );
                            s2.put(chunk).unwrap();
                        }
                        None if eof => break,
                        None => {}
                    }
                }
                assert_eq!(chunker.total_size(), raw.len() as u64);
                let blob = chunker.blob().unwrap();
                assert_eq!(
                    blob.content_hash,
                    buffered,
                    "len {} split {split}: the incremental chunker cut a different file",
                    raw.len()
                );
                assert_eq!(
                    s1.len(),
                    s2.len() + 1,
                    "len {} split {split}: same chunks",
                    raw.len()
                );
            }
        }
    }

    /// The chunk body is written by hand; it must be the ECF `to_ecf` writes,
    /// at every bstr head width, or chunk hashes stop matching other seats'.
    #[test]
    fn a_chunk_body_is_the_ecf_of_its_payload() {
        for len in [0usize, 1, 23, 24, 255, 256, 65_535, 65_536, (1 << 20) + 3] {
            let payload = vec![0x5au8; len];
            let want = entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
                entity_ecf::text("payload"),
                ciborium::Value::Bytes(payload.clone()),
            )]));
            assert_eq!(chunk_entity(&payload).unwrap().data, want, "len {len}");
        }
    }

    #[test]
    fn fastcdc_chunker_refuses_a_manifest_over_bytes_not_yet_cut() {
        let mut chunker = FastCdcChunker::new(4096).unwrap();
        chunker.push(&[1, 2, 3]);
        assert!(
            chunker.next_chunk(false).unwrap().is_none(),
            "not certain before eof"
        );
        assert!(
            chunker.blob().is_err(),
            "a manifest without the buffered bytes names a different file"
        );
        assert!(chunker.next_chunk(true).unwrap().is_some());
        assert!(chunker.blob().is_ok());
    }

    #[tokio::test]
    async fn fastcdc_edit_stability_property() {
        // Inserting a single byte in the middle of a large pseudo-random
        // stream MUST leave most chunks before and after the edit
        // boundary intact (that's the FastCDC value proposition). Use a
        // small target_size so we get multiple chunks from a modest
        // input.
        let s = store();
        let mut rng_state: u64 = 0xDEAD_BEEF;
        let mut raw = vec![0u8; 1 << 17]; // 128 KiB
        for b in &mut raw {
            // Tiny LCG — deterministic, good enough for a test fixture
            rng_state = rng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (rng_state >> 24) as u8;
        }

        let target = 4096;
        let blob_a_hash = create_blob_fastcdc(&s, &raw, target).unwrap();
        let blob_a = s.load(&blob_a_hash).await.unwrap().unwrap();
        let chunks_a = chunks_of(&blob_a);

        // Insert one byte in the middle.
        let mut raw_edit = raw.clone();
        raw_edit.insert(raw.len() / 2, 0xFF);
        let blob_b_hash = create_blob_fastcdc(&s, &raw_edit, target).unwrap();
        let blob_b = s.load(&blob_b_hash).await.unwrap().unwrap();
        let chunks_b = chunks_of(&blob_b);

        // The first chunk MUST be byte-identical (boundary is content-
        // defined, edit is far past the first chunk's range).
        assert_eq!(
            chunks_a[0], chunks_b[0],
            "FastCDC failed edit-stability for the first chunk"
        );
        // At least one chunk near the end MUST also be byte-identical.
        let last_a = chunks_a.last().unwrap();
        assert!(
            chunks_b.contains(last_a) || chunks_b[chunks_b.len() - 1] == *last_a,
            "FastCDC failed edit-stability — no shared chunk near the end"
        );
    }

    fn chunks_of(blob: &Entity) -> Vec<Vec<u8>> {
        let v: ciborium::Value = ciborium::from_reader(blob.data.as_slice()).unwrap();
        let m = v.as_map().unwrap();
        let arr = m
            .iter()
            .find(|(k, _)| k.as_text() == Some("chunks"))
            .map(|(_, v)| v.as_array().unwrap().clone())
            .unwrap();
        // Each entry is a 33-byte bstr (algorithm || digest); strip the
        // algorithm prefix and return the digest portion.
        arr.iter()
            .map(|entry| {
                let bytes = entry.as_bytes().unwrap();
                bytes[1..].to_vec()
            })
            .collect()
    }
}

#[cfg(test)]
mod domain_tests {
    use super::*;

    /// CS-1/CS-2 at the store-free hash a comparison uses: each refusal is an
    /// error, and an unknown `chunking` is one too.
    #[test]
    fn blob_hash_of_refuses_what_no_chunker_can_compute() {
        let raw = vec![7u8; 1000];
        assert!(
            blob_hash_of(&raw, CONTENT_CHUNKING_FIXED, 0).is_err(),
            "CS-2"
        );
        for t in [0u64, 1, 2, 3, 1 << 62, u64::MAX] {
            assert!(
                blob_hash_of(&raw, CONTENT_CHUNKING_FASTCDC, t).is_err(),
                "CS-1 {t}"
            );
        }
        assert!(blob_hash_of(&raw, 2, 4096).is_err(), "unknown chunking");
        // And it agrees with the storing chunkers where they can run.
        let s: Arc<dyn ContentStore> = Arc::new(entity_store::MemoryContentStore::new());
        assert_eq!(
            blob_hash_of(&raw, CONTENT_CHUNKING_FIXED, 100).unwrap(),
            create_blob_fixed(&s, &raw, 100).unwrap()
        );
        assert_eq!(
            blob_hash_of(&raw, CONTENT_CHUNKING_FASTCDC, 64).unwrap(),
            create_blob_fastcdc(&s, &raw, 64).unwrap()
        );
    }
}

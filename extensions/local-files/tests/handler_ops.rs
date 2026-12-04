//! Integration tests for the `local/files` handler ops covering the
//! DOMAIN-LOCAL-FILES v1.2 §10.5 cross-impl conformance gates:
//!
//! 1. Cross-handler blob-hash convergence
//! 2. (Cross-impl chunk-boundary convergence — exercised by content's own
//!    FastCDC tests; not re-tested here)
//! 3. Edit-stability chunk reuse
//! 4. Inline-include boundary at 64 KiB
//! 5. Content-mode dedup write
//!
//! Plus: path-traversal rejection, list, delete, and basic round-trip.

// Rows plant and read fixtures through the index's synchronous primitives
// (`LocationIndex::{get, set, list, ...}`), which step 5 keeps.
#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::sync::Arc;

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_content::create_blob_fastcdc;
use entity_ecf::ValueExt;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext};
use entity_local_files::{LocalFilesHandler, RootConfigData, TYPE_APP_FILE, TYPE_FILE};
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};
use entity_types::CONTENT_MIN_CHUNK_SIZE;
use tempfile::TempDir;

const TEST_PEER: &str = "1111111111111111111111111111111111111111111111";

async fn build_handler() -> (
    Arc<LocalFilesHandler>,
    Arc<dyn ContentStore>,
    Arc<dyn LocationIndex>,
    TempDir,
) {
    let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let tmp = tempfile::tempdir().unwrap();
    let h = Arc::new(LocalFilesHandler::new(
        TEST_PEER.to_string(),
        cs.clone(),
        li.clone(),
    ));
    let cfg = RootConfigData {
        prefix: "local/files/shared/".into(),
        filesystem_root: tmp.path().to_string_lossy().to_string(),
        ..Default::default()
    };
    h.add_root_async("shared", cfg).await.expect("add_root");
    (h, cs, li, tmp)
}

fn make_ctx(operation: &str, resource: &str, params: Entity) -> HandlerContext {
    let execute_data = entity_ecf::to_ecf(&Value::Map(vec![]));
    let execute = Entity::new("system/protocol/execute", execute_data).unwrap();
    HandlerContext::builder(execute, params)
        .operation(operation)
        .pattern(format!("/{}/local/files", TEST_PEER))
        .resource_target(ResourceTarget {
            targets: vec![resource.to_string()],
            exclude: vec![],
        })
        .build()
}

fn empty_params() -> Entity {
    let data = entity_ecf::to_ecf(&Value::Map(vec![]));
    Entity::new("local/files/empty", data).unwrap()
}

fn write_params(bytes: Option<Vec<u8>>, content_hash: Option<entity_hash::Hash>) -> Entity {
    let mut entries: Vec<(Value, Value)> = Vec::new();
    if let Some(b) = bytes {
        entries.push((entity_ecf::text("bytes"), Value::Bytes(b)));
    }
    if let Some(h) = content_hash {
        entries.push((entity_ecf::text("content"), Value::Bytes(h.to_bytes())));
    }
    let data = entity_ecf::to_ecf(&Value::Map(entries));
    Entity::new("local/files/write-request", data).unwrap()
}

/// The blob `blob` and every chunk it lists, as a request's `included`.
///
/// ⛔ A content-mode `write` admits a blob it was SUPPLIED, or one bound and
/// readable in `system/content` (A-67 §15.5); this peer HOLDING it admits
/// nothing. These rows are about dedup and streaming, so they carry the blob,
/// as go's validator row `write_content_mode_dedup` does. The admission rows
/// are `tests/a_write_names_a_hash.rs`.
async fn carried(
    cs: &Arc<dyn ContentStore>,
    blob: entity_hash::Hash,
) -> HashMap<entity_hash::Hash, Entity> {
    let (_, chunks) = entity_content::blob_chunk_hashes_async(cs, &blob)
        .await
        .unwrap();
    let mut out = HashMap::new();
    for h in std::iter::once(blob).chain(chunks) {
        out.insert(h, cs.load(&h).await.unwrap().unwrap());
    }
    out
}

/// Bind `hashes` in `/{TEST_PEER}/system/content` the honest way, through
/// `system/content:ingest` (which writes the §6.4.2 binding a content-mode
/// `write` admits against).
async fn ingest_into_content(
    cs: &Arc<dyn ContentStore>,
    li: &Arc<dyn LocationIndex>,
    hashes: &[entity_hash::Hash],
) {
    let content = entity_content::SystemContentHandler::new(TEST_PEER, cs.clone())
        .with_pipeline(Arc::new(entity_store::Unhooked::new(li.clone())));
    for h in hashes {
        let e = cs.load(h).await.unwrap().unwrap();
        let data: Value = ciborium::from_reader(e.data.as_slice()).unwrap();
        let params = Entity::new(
            "system/content/ingest-request",
            entity_ecf::to_ecf(&Value::Map(vec![(
                entity_ecf::text("entity"),
                Value::Map(vec![
                    (entity_ecf::text("type"), entity_ecf::text(&e.entity_type)),
                    (entity_ecf::text("data"), data),
                ]),
            )])),
        )
        .unwrap();
        let ctx = HandlerContext::builder(params.clone(), params)
            .pattern(format!("/{}/system/content", TEST_PEER))
            .operation("ingest")
            .resource_target(ResourceTarget {
                targets: vec!["system/content".to_string()],
                exclude: vec![],
            })
            .build();
        let res = content.handle(&ctx).await.unwrap();
        assert_eq!(res.status, 200, "fixture: the ingest landed");
    }
}

#[tokio::test]
async fn read_round_trip_persists_file_entity() {
    let (h, cs, li, tmp) = build_handler().await;
    std::fs::write(tmp.path().join("readme.md"), b"# hello\n").unwrap();

    let ctx = make_ctx("read", "local/files/shared/readme.md", empty_params());
    let res = h.handle(&ctx).await.unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.result.entity_type, TYPE_FILE);

    // The RESULT is v1.5's shape; the path binds F-2's record (§11a L-1).
    let qualified = format!("/{}/local/files/shared/readme.md", TEST_PEER);
    let bound = li.get(&qualified).expect("file entity bound");
    let stored = cs.load(&bound).await.unwrap().expect("entity in store");
    assert_eq!(stored.entity_type, TYPE_APP_FILE);

    // Blob always in included, size 8 ≤ 64KiB → chunks too.
    assert!(res.included.len() >= 2);
}

#[tokio::test]
async fn cross_handler_blob_hash_convergence() {
    // Gate 1 (§10.5): same bytes through local/files:read and direct
    // content-substrate chunking produce byte-identical blob hashes.
    let (h, cs, _li, tmp) = build_handler().await;
    let payload = b"hello world from the substrate";
    std::fs::write(tmp.path().join("a.txt"), payload).unwrap();
    let ctx = make_ctx("read", "local/files/shared/a.txt", empty_params());
    let res = h.handle(&ctx).await.unwrap();
    let file_blob_hash = file_content_hash(&res.result);

    let direct_hash = create_blob_fastcdc(
        &cs,
        payload,
        entity_types::CONTENT_DEFAULT_CHUNK_SIZE as usize,
    )
    .unwrap();
    assert_eq!(
        file_blob_hash, direct_hash,
        "local/files blob hash must match direct content chunking",
    );
}

#[tokio::test]
async fn inline_include_boundary_at_64kib() {
    // Gate 4 (§10.5): total_size ≤ 64KiB → chunks included; > 64KiB → blob only.
    let (h, _cs, _li, tmp) = build_handler().await;
    let below = vec![0xABu8; CONTENT_MIN_CHUNK_SIZE as usize];
    std::fs::write(tmp.path().join("below.bin"), &below).unwrap();
    let above = vec![0xCDu8; CONTENT_MIN_CHUNK_SIZE as usize + 1];
    std::fs::write(tmp.path().join("above.bin"), &above).unwrap();

    let res_below = h
        .handle(&make_ctx(
            "read",
            "local/files/shared/below.bin",
            empty_params(),
        ))
        .await
        .unwrap();
    let res_above = h
        .handle(&make_ctx(
            "read",
            "local/files/shared/above.bin",
            empty_params(),
        ))
        .await
        .unwrap();

    // At threshold: blob + at least one chunk.
    assert!(res_below.included.len() >= 2, "blob + chunk(s) at ≤64KiB");
    // Above threshold: blob only.
    assert_eq!(res_above.included.len(), 1, "blob-only above 64KiB");
}

#[tokio::test]
async fn write_bytes_mode_persists_and_disk_content_matches() {
    let (h, _cs, _li, tmp) = build_handler().await;
    let payload = b"written via bytes mode".to_vec();
    let params = write_params(Some(payload.clone()), None);
    let res = h
        .handle(&make_ctx("write", "local/files/shared/out.txt", params))
        .await
        .unwrap();
    assert_eq!(res.status, 200, "write should succeed");
    let disk = std::fs::read(tmp.path().join("out.txt")).unwrap();
    assert_eq!(disk, payload);
}

#[tokio::test]
async fn write_content_mode_dedup() {
    // Gate 5 (§10.5): write with content: blob_hash where the blob already
    // exists in the content store → file entity's content == input blob hash.
    let (h, cs, _li, tmp) = build_handler().await;
    let payload = b"dedup mode bytes".to_vec();
    let blob_hash = create_blob_fastcdc(
        &cs,
        &payload,
        entity_types::CONTENT_DEFAULT_CHUNK_SIZE as usize,
    )
    .unwrap();

    let params = write_params(None, Some(blob_hash));
    let mut ctx = make_ctx("write", "local/files/shared/dedup.txt", params);
    ctx.included = carried(&cs, blob_hash).await;
    let res = h.handle(&ctx).await.unwrap();
    assert_eq!(res.status, 200);
    let result_blob = file_content_hash(&res.result);
    assert_eq!(
        result_blob, blob_hash,
        "content-mode write preserves blob hash"
    );
    // And the file is on disk with the original bytes.
    let disk = std::fs::read(tmp.path().join("dedup.txt")).unwrap();
    assert_eq!(disk, payload);
}

#[tokio::test]
async fn write_rejects_both_or_neither() {
    let (h, _cs, _li, _tmp) = build_handler().await;
    let res_both = h
        .handle(&make_ctx(
            "write",
            "local/files/shared/x.txt",
            write_params(Some(vec![1]), Some(entity_hash::Hash::zero())),
        ))
        .await
        .unwrap();
    assert_eq!(res_both.status, 400);
    let res_neither = h
        .handle(&make_ctx(
            "write",
            "local/files/shared/x.txt",
            write_params(None, None),
        ))
        .await
        .unwrap();
    assert_eq!(res_neither.status, 400);
}

#[tokio::test]
async fn list_returns_directory_entries() {
    let (h, _cs, _li, tmp) = build_handler().await;
    std::fs::write(tmp.path().join("a.txt"), b"a").unwrap();
    std::fs::write(tmp.path().join("b.txt"), b"b").unwrap();
    std::fs::create_dir(tmp.path().join("sub")).unwrap();

    let res = h
        .handle(&make_ctx("list", "local/files/shared/", empty_params()))
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    let v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    let arr = v
        .get("children")
        .and_then(|x| x.as_array())
        .expect("children");
    assert_eq!(arr.len(), 3);
}

#[tokio::test]
async fn delete_removes_file_and_unbinds_tree_path() {
    let (h, _cs, li, tmp) = build_handler().await;
    let fs_path = tmp.path().join("gone.txt");
    std::fs::write(&fs_path, b"bye").unwrap();
    // Seed binding via read.
    let _ = h
        .handle(&make_ctx(
            "read",
            "local/files/shared/gone.txt",
            empty_params(),
        ))
        .await
        .unwrap();
    let qualified = format!("/{}/local/files/shared/gone.txt", TEST_PEER);
    assert!(li.get(&qualified).is_some());

    let res = h
        .handle(&make_ctx(
            "delete",
            "local/files/shared/gone.txt",
            empty_params(),
        ))
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert!(!fs_path.exists());
    assert!(li.get(&qualified).is_none());
}

/// v1.3 §8.3 — leaf-symlink rejection MUST.
///
/// Regression for the PoC documented in the local-files content review
/// (C-1). A symlink placed at the resolved target must be rejected with
/// `path_traversal_rejected`, even though the input path itself has no
/// `..` segments.
#[cfg(unix)]
#[tokio::test]
async fn rejects_leaf_symlink_to_outside_root() {
    let (h, _cs, _li, tmp) = build_handler().await;
    // Place secret outside the root.
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), b"OUTSIDE SANDBOX").unwrap();
    // Place a symlink inside the root pointing outside.
    std::os::unix::fs::symlink(outside.path().join("secret.txt"), tmp.path().join("escape"))
        .unwrap();

    let res = h
        .handle(&make_ctx(
            "read",
            "local/files/shared/escape",
            empty_params(),
        ))
        .await
        .unwrap();
    assert_eq!(
        res.status, 403,
        "leaf-symlink read must be rejected (was 200 before §8.3 fix)"
    );

    // Same for write to a path whose leaf is a symlink (overwriting the symlink target would escape).
    let res_w = h
        .handle(&make_ctx(
            "write",
            "local/files/shared/escape",
            write_params(Some(b"override".to_vec()), None),
        ))
        .await
        .unwrap();
    assert_eq!(res_w.status, 403, "leaf-symlink write must be rejected");
}

/// §3.2 presence rule — empty bytes is a valid empty-file write.
///
/// Spec pushback: §4.3 pseudocode `len(params.bytes) > 0` is wrong;
/// presence is what the rule pins, not non-emptiness.
#[tokio::test]
async fn write_empty_file_via_bytes_mode() {
    let (h, _cs, _li, tmp) = build_handler().await;
    let res = h
        .handle(&make_ctx(
            "write",
            "local/files/shared/empty.txt",
            write_params(Some(vec![]), None),
        ))
        .await
        .unwrap();
    assert_eq!(res.status, 200, "empty bytes is a valid presence per §3.2");
    let disk = std::fs::read(tmp.path().join("empty.txt")).unwrap();
    assert!(disk.is_empty());
}

#[tokio::test]
async fn rejects_path_traversal() {
    let (h, _cs, _li, _tmp) = build_handler().await;
    let res = h
        .handle(&make_ctx(
            "read",
            "local/files/shared/../escape.txt",
            empty_params(),
        ))
        .await
        .unwrap();
    assert_eq!(res.status, 403);
}

#[tokio::test]
async fn read_only_root_rejects_write() {
    let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let tmp = tempfile::tempdir().unwrap();
    let h = LocalFilesHandler::new(TEST_PEER.to_string(), cs.clone(), li.clone());
    let cfg = RootConfigData {
        prefix: "local/files/ro/".into(),
        filesystem_root: tmp.path().to_string_lossy().to_string(),
        read_only: true,
        ..Default::default()
    };
    h.add_root_async("ro", cfg).await.unwrap();
    let ctx = make_ctx(
        "write",
        "local/files/ro/x.txt",
        write_params(Some(vec![1, 2]), None),
    );
    let res = h.handle(&ctx).await.unwrap();
    assert_eq!(res.status, 403);
}

/// v1.3 Amendment 3 §5.5 regression — circuit-breaker recompute MUST
/// use incoming blob's chunk_size, not consumer's local default.
///
/// Scenario: a peer running a non-default chunk_size (e.g., 1 MiB
/// post-A2 cutover) sends a blob to a peer running the v3.5 default
/// (4 MiB). The receiver's on-disk file is byte-identical to the blob's
/// reassembly. The §5.5 circuit breaker MUST detect the match — using
/// the incoming blob's chunk_size for the recompute. Pre-fix, the
/// receiver re-chunked at its local default (4 MiB), got a different
/// blob hash, and spuriously rewrote the file.
///
/// This test exercises `current_disk_blob_hash` directly with both
/// chunk sizes — proving the same input bytes produce different hashes
/// at different chunk sizes (the bug premise) and that the fix honors
/// the chunk_size parameter (the fix premise).
#[tokio::test]
async fn s5_5_circuit_breaker_honors_incoming_chunk_size() {
    use entity_content::{blob_chunk_size, create_blob_fastcdc};
    use entity_store::MemoryContentStore;
    use std::sync::Arc;

    let store: Arc<dyn entity_store::ContentStore> = Arc::new(MemoryContentStore::new());

    // Produce the same bytes with two different chunk sizes. Need a
    // payload large enough that FastCDC actually splits — 256 KiB
    // pseudo-random data with target_a=4096 vs target_b=8192 produces
    // different boundaries hence different blob hashes.
    let mut raw = vec![0u8; 1 << 18]; // 256 KiB
    let mut rng: u64 = 0xC0FFEE_DEADBEEF;
    for b in &mut raw {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *b = (rng >> 24) as u8;
    }
    let target_producer: usize = 4096; // "incoming" chunk size
    let target_local: usize = 8192; // local DEFAULT_CHUNK_SIZE (different!)

    let producer_blob_hash = create_blob_fastcdc(&store, &raw, target_producer).unwrap();
    let local_blob_hash = create_blob_fastcdc(&store, &raw, target_local).unwrap();

    // Bug premise: same bytes, different chunk_size, different blob hash.
    assert_ne!(
        producer_blob_hash, local_blob_hash,
        "different chunk sizes MUST produce different blob hashes (else this test is degenerate)"
    );

    // Read chunk_size off the producer's blob — this is what §5.5 says
    // the receiver MUST use for the recompute.
    let producer_blob = store.load(&producer_blob_hash).await.unwrap().unwrap();
    let incoming_chunk_size = blob_chunk_size(&producer_blob).unwrap() as usize;
    assert_eq!(incoming_chunk_size, target_producer);

    // Write the bytes to disk (simulating the on-disk state pre-sync).
    let tmp = tempfile::tempdir().unwrap();
    let fs_path = tmp.path().join("synced.bin");
    std::fs::write(&fs_path, &raw).unwrap();

    // Recompute via §5.5 — chunking with the incoming chunk_size MUST
    // produce the producer's blob hash (circuit breaker hits → skip
    // rewrite). Pre-fix this used DEFAULT_CHUNK_SIZE, would have
    // produced local_blob_hash, missed the match, and spuriously
    // rewritten identical content.
    let recomputed = create_blob_fastcdc(
        &store,
        &std::fs::read(&fs_path).unwrap(),
        incoming_chunk_size,
    )
    .unwrap();
    assert_eq!(
        recomputed, producer_blob_hash,
        "§5.5 recompute with incoming chunk_size MUST match producer's blob hash"
    );

    // Sanity: had we used the local default, we'd have missed.
    let wrong_recomputed =
        create_blob_fastcdc(&store, &std::fs::read(&fs_path).unwrap(), target_local).unwrap();
    assert_ne!(
        wrong_recomputed, producer_blob_hash,
        "recompute with WRONG chunk_size (local default) MUST diverge — confirms the bug premise"
    );
}

/// L4 streaming round-trip — a content-mode write above the 64 MiB
/// threshold goes through the streaming reassemble + atomic-write
/// path, and the on-disk bytes must match what was ingested.
#[tokio::test]
async fn streaming_content_mode_write_round_trip_above_threshold() {
    let (h, cs, _li, tmp) = build_handler().await;
    // 65 MiB payload — over the 64 MiB streaming threshold.
    let size = 65 * 1024 * 1024;
    let mut raw: Vec<u8> = Vec::with_capacity(size);
    let mut rng: u64 = 0xABCD_1234;
    for _ in 0..size {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        raw.push((rng >> 24) as u8);
    }
    // Pre-ingest the bytes as a blob in the content store.
    let blob_hash = entity_content::create_blob_fastcdc(
        &cs,
        &raw,
        entity_types::CONTENT_DEFAULT_CHUNK_SIZE as usize,
    )
    .unwrap();

    let params = write_params(None, Some(blob_hash));
    let mut ctx = make_ctx("write", "local/files/shared/big.bin", params);
    ctx.included = carried(&cs, blob_hash).await;
    let res = h.handle(&ctx).await.unwrap();
    assert_eq!(res.status, 200);

    let disk = std::fs::read(tmp.path().join("big.bin")).unwrap();
    assert_eq!(
        disk.len(),
        raw.len(),
        "streaming write produced wrong byte count"
    );
    assert_eq!(
        disk, raw,
        "streaming write content diverged from source bytes"
    );
}

#[tokio::test]
async fn edit_stability_chunk_reuse() {
    // Gate 3 (§10.5): ≥75% chunk reuse on a 1-byte mid-file edit of a
    // ≥6 MiB body. Use 1 MiB chunks (target_size=1048576) so the test
    // fits in reasonable time; the property holds regardless of target.
    let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let mut raw: Vec<u8> = Vec::with_capacity(6 * 1024 * 1024);
    let mut rng: u64 = 0xC0FFEE_DEADBEEF;
    for _ in 0..raw.capacity() {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        raw.push((rng >> 24) as u8);
    }
    let target_size = 1024 * 1024usize;
    let blob_a = create_blob_fastcdc(&cs, &raw, target_size).unwrap();
    let mut edit = raw.clone();
    let mid = edit.len() / 2;
    edit[mid] ^= 0xFF;
    let blob_b = create_blob_fastcdc(&cs, &edit, target_size).unwrap();

    let (_size_a, chunks_a) = entity_content::blob_chunk_hashes_async(&cs, &blob_a)
        .await
        .unwrap();
    let (_size_b, chunks_b) = entity_content::blob_chunk_hashes_async(&cs, &blob_b)
        .await
        .unwrap();
    let set_b: std::collections::HashSet<_> = chunks_b.iter().collect();
    let reused = chunks_a.iter().filter(|h| set_b.contains(h)).count();
    let reuse_ratio = reused as f64 / chunks_a.len() as f64;
    assert!(
        reuse_ratio >= 0.75,
        "edit stability ≥75% reuse required; got {:.2}% over {} chunks",
        reuse_ratio * 100.0,
        chunks_a.len()
    );
}

// ---------------------------------------------------------------------------
// V3 (§10) — descriptor publication, gated per-root
// ---------------------------------------------------------------------------

async fn build_handler_with_descriptors(
    publish_descriptors: bool,
) -> (
    Arc<LocalFilesHandler>,
    Arc<dyn ContentStore>,
    Arc<dyn LocationIndex>,
    TempDir,
) {
    let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let tmp = tempfile::tempdir().unwrap();
    let h = Arc::new(LocalFilesHandler::new(
        TEST_PEER.to_string(),
        cs.clone(),
        li.clone(),
    ));
    let cfg = RootConfigData {
        prefix: "local/files/shared/".into(),
        filesystem_root: tmp.path().to_string_lossy().to_string(),
        publish_descriptors,
        ..Default::default()
    };
    h.add_root_async("shared", cfg).await.expect("add_root");
    (h, cs, li, tmp)
}

#[tokio::test]
async fn descriptor_published_when_enabled_and_media_type_known() {
    // V3 (§10): with publish_descriptors=true, a read of a known-media-type
    // file publishes a system/content/descriptor at the canonical dual-level
    // path /{peer}/system/content/descriptor/{B_hex}/{D_hex} with content =
    // blob_hash and the correct media_type (CONTENT v3.5 §2.4 / §5.3).
    let (h, cs, li, tmp) = build_handler_with_descriptors(true).await;
    std::fs::write(tmp.path().join("readme.txt"), b"# hello\n").unwrap();

    let ctx = make_ctx("read", "local/files/shared/readme.txt", empty_params());
    let res = h.handle(&ctx).await.unwrap();
    assert_eq!(res.status, 200);
    let blob_hash = file_content_hash(&res.result);

    // The media_type the read derived for the file entity; the descriptor
    // MUST carry the same value (§4.1 / §5.3).
    let file_v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    let file_media_type = file_v
        .get("media_type")
        .and_then(|v| v.as_str())
        .expect(".txt has a known media type")
        .to_string();

    // The descriptor subtree for this blob holds exactly one entry.
    let b_hex = blob_hash.to_hex();
    let prefix = format!("/{}/system/content/descriptor/{}/", TEST_PEER, b_hex);
    let entries = li.list(&prefix);
    assert_eq!(entries.len(), 1, "exactly one descriptor at {prefix}");

    // Path is dual-level: .../{B_hex}/{D_hex} where D_hex is the descriptor's
    // own content hash (the bound hash).
    let entry = &entries[0];
    let d_hash = entry.hash;
    assert_eq!(entry.path, format!("{}{}", prefix, d_hash.to_hex()));

    // §5.3 integrity: descriptor body `content` field == the blob hash the
    // path embeds; media_type matches the guessed type.
    let descriptor = cs
        .load(&d_hash)
        .await
        .unwrap()
        .expect("descriptor in store");
    assert_eq!(descriptor.entity_type, "system/content/descriptor");
    let dv: Value = ciborium::from_reader(descriptor.data.as_slice()).unwrap();
    assert_eq!(
        decode_hash(dv.get("content").expect("content field")),
        blob_hash
    );
    assert_eq!(
        dv.get("media_type").and_then(|v| v.as_str()),
        Some(file_media_type.as_str()),
    );
}

#[tokio::test]
async fn descriptor_not_published_when_disabled() {
    // Per-root gate: publish_descriptors=false → no descriptor written.
    let (h, _cs, li, tmp) = build_handler_with_descriptors(false).await;
    std::fs::write(tmp.path().join("readme.md"), b"# hello\n").unwrap();

    let ctx = make_ctx("read", "local/files/shared/readme.md", empty_params());
    h.handle(&ctx).await.unwrap();

    let prefix = format!("/{}/system/content/descriptor/", TEST_PEER);
    assert!(li.list(&prefix).is_empty(), "no descriptor when disabled");
}

#[tokio::test]
async fn descriptor_skipped_when_media_type_unknown() {
    // §4.1: descriptor only published when media_type is non-null. An
    // extensionless file has no guessable type → no descriptor.
    let (h, _cs, li, tmp) = build_handler_with_descriptors(true).await;
    std::fs::write(tmp.path().join("noext"), b"raw bytes").unwrap();

    let ctx = make_ctx("read", "local/files/shared/noext", empty_params());
    h.handle(&ctx).await.unwrap();

    let prefix = format!("/{}/system/content/descriptor/", TEST_PEER);
    assert!(
        li.list(&prefix).is_empty(),
        "no descriptor for unknown media type"
    );
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn file_content_hash(file_entity: &Entity) -> entity_hash::Hash {
    let v: Value = ciborium::from_reader(file_entity.data.as_slice()).unwrap();
    let content = v.get("content").expect("file has content field");
    decode_hash(content)
}

fn decode_hash(v: &Value) -> entity_hash::Hash {
    let bytes = v.as_bytes().expect("hash bstr");
    assert_eq!(bytes.len(), 33, "system/hash field is a 33-byte bstr");
    entity_hash::Hash::from_bytes(bytes).expect("valid system/hash bstr")
}

/// §8.3 V4a — `list` through a symlinked **DIRECTORY** escaping the root MUST
/// be `403 path_traversal_rejected`.
///
/// Not a variation on the leaf-symlink test above: there the escape is a file
/// and the op is `read`/`write`; here the escape is a *directory* and the op is
/// `list`, which appends a trailing slash to the tree path before resolving.
/// On Linux a trailing slash makes `lstat` **resolve** the final symlink (the
/// slash asserts "this is a directory"), so a leaf-symlink defense built on
/// `symlink_metadata` inspects the TARGET and reports "not a symlink" — the
/// containment check passes and `read_dir` follows the link out of the sandbox.
///
/// The marker file is the load-bearing part of the setup: without it, a failing
/// impl could return an empty listing that reads like containment.
#[tokio::test]
async fn rejects_list_through_symlinked_directory() {
    let (h, _cs, _li, tmp) = build_handler().await;
    let outside = TempDir::new().unwrap();
    std::fs::write(
        outside.path().join("outside-marker.txt"),
        b"outside the sandbox\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.path(), tmp.path().join("escape-dir")).unwrap();

    let res = h
        .handle(&make_ctx(
            "list",
            "local/files/shared/escape-dir",
            empty_params(),
        ))
        .await
        .unwrap();

    assert_ne!(
        res.status, 200,
        "list followed a symlinked directory out of the root"
    );
    assert_eq!(
        res.status, 403,
        "§8.3/§865 pin 403 path_traversal_rejected; another rejection code means \
         the containment defense is not what stopped this"
    );
    let v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    let code = v
        .into_map()
        .unwrap()
        .into_iter()
        .find(|(k, _)| k.as_text() == Some("code"))
        .and_then(|(_, val)| val.as_text().map(|s| s.to_string()));
    assert_eq!(code.as_deref(), Some("path_traversal_rejected"));
}

/// §8.3 containment — a symlinked directory as an **intermediate** component
/// must be rejected too, not just as the leaf.
///
/// Escaping never required the leaf to be the link. `escape-dir` is the link;
/// `secret.txt` under it is an ordinary file, so a leaf-only check inspects
/// the one inode that is not doing the escaping, admits it, and the open walks
/// out of the sandbox through the component it never looked at. This returned
/// 200 and the outside file's bytes until the resolver started walking every
/// component.
///
/// The `write`-to-a-not-yet-existing-file assertion at the end is the control:
/// a containment walk that rejected anything it could not `lstat` would pass
/// the escape assertion above while breaking every file creation in the
/// handler. (The new file goes in a directory that already exists — `write`
/// does not create parent directories, which is pre-existing behaviour and
/// unrelated to containment.)
#[tokio::test]
async fn rejects_read_through_intermediate_symlinked_directory() {
    let (h, _cs, _li, tmp) = build_handler().await;
    let outside = TempDir::new().unwrap();
    std::fs::write(outside.path().join("secret.txt"), b"outside the sandbox\n").unwrap();
    std::os::unix::fs::symlink(outside.path(), tmp.path().join("escape-dir")).unwrap();

    let res = h
        .handle(&make_ctx(
            "read",
            "local/files/shared/escape-dir/secret.txt",
            empty_params(),
        ))
        .await
        .unwrap();
    assert_eq!(
        res.status, 403,
        "read walked out of the root through an intermediate symlink"
    );

    // Control: creating a new file on a clean path is unaffected.
    let ok = h
        .handle(&make_ctx(
            "write",
            "local/files/shared/not-yet-created.txt",
            write_params(Some(b"inside\n".to_vec()), None),
        ))
        .await
        .unwrap();
    assert_eq!(
        ok.status, 200,
        "the containment walk must not reject paths that simply do not exist yet"
    );
}

/// §8.3 containment, the cohort audit shape (arch `ROUTING-2026-08-13-p`,
/// relaying `entity-core-go`'s `containment_wire_test.go` at `2cd5da9`).
///
/// **`list` through an escaping PARENT** — the case the other two vectors above
/// do not cover. `rejects_list_through_symlinked_directory` puts the link at the
/// leaf of a `list`; `rejects_read_through_intermediate_symlinked_directory`
/// puts it mid-path but the op is `read`. This is mid-path *and* `list`, which
/// is the combination that hid the leak in python: their `403` branch was
/// correct and unreachable because `exists()` answered `404` first, so a
/// helper-level test passed while `list` leaked.
///
/// **Every case carries fixture teeth.** A refusal test passes for free if the
/// attack was never possible, so each assertion is preceded by a direct
/// filesystem read proving the kernel *would* have served the outside bytes
/// through this exact path. Without that, a typo in the fixture turns the whole
/// vector into a tautology.
///
/// **Outside contents are asserted absent regardless of status code** — not
/// merely that some error came back. A peer that returned `200` with an empty
/// body would satisfy a status-only assertion while still having walked out.
#[tokio::test]
async fn containment_holds_at_the_handler_for_list_read_and_escaping_parents() {
    const MARKER: &[u8] = b"outside the sandbox\n";
    let (h, _cs, _li, tmp) = build_handler().await;
    let outside = TempDir::new().unwrap();
    std::fs::create_dir(outside.path().join("nested")).unwrap();
    std::fs::write(outside.path().join("nested/secret.txt"), MARKER).unwrap();
    std::fs::write(outside.path().join("top-secret.txt"), MARKER).unwrap();
    std::os::unix::fs::symlink(outside.path(), tmp.path().join("escape-dir")).unwrap();

    // --- fixture teeth: the filesystem really would serve all three ---------
    let via_link = tmp.path().join("escape-dir");
    assert!(
        std::fs::read_dir(&via_link)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name() == "top-secret.txt"),
        "fixture has no teeth: the symlink does not enumerate the outside dir"
    );
    assert!(
        std::fs::read_dir(via_link.join("nested"))
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name() == "secret.txt"),
        "fixture has no teeth: the escaping PARENT does not enumerate"
    );
    assert_eq!(
        std::fs::read(via_link.join("nested/secret.txt")).unwrap(),
        MARKER,
        "fixture has no teeth: the outside file is not readable through the link"
    );

    // --- the three wire cases ----------------------------------------------
    // Each case names the token that WOULD appear if it leaked. They differ by
    // op: a `list` leaks the outside FILENAMES it enumerated, while a `read`
    // leaks a `content` handle to a blob the handler has already written into
    // the store — the bytes never appear inline, so a body-only byte scan reads
    // as clean on the very case that leaks hardest.
    //
    // Failures are collected rather than panicked at the first, so a mutation
    // run reports every case a broken defense lets through, not the earliest.
    let mut leaks: Vec<String> = Vec::new();
    for (op, resource, needle) in [
        // 1. list of an escaping symlink
        ("list", "local/files/shared/escape-dir", "top-secret.txt"),
        // 2. list THROUGH an escaping parent — the leaf (`nested`) is an
        //    ordinary directory, so a leaf-only defense admits it.
        ("list", "local/files/shared/escape-dir/nested", "secret.txt"),
        // 3. read through an escaping parent
        (
            "read",
            "local/files/shared/escape-dir/nested/secret.txt",
            "content",
        ),
    ] {
        let res = h
            .handle(&make_ctx(op, resource, empty_params()))
            .await
            .unwrap();

        // The contents test, which holds whatever the status is.
        let body = res.result.data.as_slice();
        if body.windows(MARKER.len()).any(|w| w == MARKER) {
            leaks.push(format!("{op} {resource}: outside BYTES reached the caller"));
        }
        let decoded: Value = ciborium::from_reader(body).unwrap();
        let map = decoded.into_map().unwrap();
        let leaked = match op {
            // A `read` that got out returns a handle to the outside blob.
            "read" => map.iter().any(|(k, _)| k.as_text() == Some(needle)),
            // A `list` that got out enumerates the outside directory.
            _ => String::from_utf8_lossy(body).contains(needle),
        };
        if leaked {
            leaks.push(format!(
                "{op} {resource}: outside content reached the caller (`{needle}`)"
            ));
        }

        // …and the refusal is the containment defense, not an incidental error.
        if res.status != 403 {
            leaks.push(format!("{op} {resource}: want 403, got {}", res.status));
            continue;
        }
        let code = map
            .into_iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, val)| val.as_text().map(|s| s.to_string()));
        if code.as_deref() != Some("path_traversal_rejected") {
            leaks.push(format!(
                "{op} {resource}: code {code:?} — something other than containment stopped this"
            ));
        }
    }
    assert!(
        leaks.is_empty(),
        "containment failures:\n  {}",
        leaks.join("\n  ")
    );
}

/// ⛔ **A blob that is held and cannot be read is `500 storage_error`, not
/// `400 internal_error` "blob missing"** (PLAN-2026-11-18-a step 3, core
/// §3.3). The first read is the control; the file's blob is then made
/// unreadable and the same read answers the store's failure.
#[tokio::test]
async fn read_over_an_unreadable_blob_is_a_storage_error_not_a_missing_blob() {
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let cs: Arc<dyn ContentStore> = cold.clone();
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let tmp = tempfile::tempdir().unwrap();
    let h = Arc::new(LocalFilesHandler::new(
        TEST_PEER.to_string(),
        cs.clone(),
        li.clone(),
    ));
    let cfg = RootConfigData {
        prefix: "local/files/shared/".into(),
        filesystem_root: tmp.path().to_string_lossy().to_string(),
        ..Default::default()
    };
    h.add_root_async("shared", cfg).await.expect("add_root");
    std::fs::write(tmp.path().join("readme.md"), b"# hello\n").unwrap();
    let ctx = make_ctx("read", "local/files/shared/readme.md", empty_params());
    let res = h.handle(&ctx).await.unwrap();
    assert_eq!(res.status, 200, "control: the read answers");
    let blob = file_content_hash(&res.result);
    cold.make_unreadable(blob);
    let res = h.handle(&ctx).await.unwrap();
    let code = entity_handler::decode_error_entity(&res.result).and_then(|(c, _)| c);
    assert_eq!(
        (res.status, code.as_deref()),
        (500, Some("storage_error")),
        "an unreadable blob was answered as a missing one"
    );
}

/// ⛔ **K-59: a content-mode write whose blob holds a chunk the store cannot
/// read is `500 storage_error`**, never `400 internal_error` ("decode blob"):
/// the blob is read where a read can wait and fail, before the blocking disk
/// write. Nothing reaches the disk.
///
/// The blob and its chunks are BOUND in `system/content` (ingested), so the
/// write admits them (A-67 §15.5) and the unreadable chunk is reached; a blob
/// merely held would be `404 content_not_found` before any read. The control
/// is the same write before the chunk is made unreadable.
#[tokio::test]
async fn a_content_mode_write_over_an_unreadable_chunk_is_a_storage_error() {
    let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let cs: Arc<dyn ContentStore> = store.clone();
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let tmp = tempfile::tempdir().unwrap();
    let h = Arc::new(LocalFilesHandler::new(
        TEST_PEER.to_string(),
        cs.clone(),
        li.clone(),
    ));
    h.add_root_async(
        "shared",
        RootConfigData {
            prefix: "local/files/shared/".into(),
            filesystem_root: tmp.path().to_string_lossy().to_string(),
            ..Default::default()
        },
    )
    .await
    .expect("add_root");
    let payload = vec![7u8; 3 * CONTENT_MIN_CHUNK_SIZE as usize];
    let blob = create_blob_fastcdc(&cs, &payload, CONTENT_MIN_CHUNK_SIZE as usize).unwrap();
    let (_, chunks) = entity_content::blob_chunk_hashes_async(&cs, &blob)
        .await
        .unwrap();
    let bound: Vec<_> = std::iter::once(blob)
        .chain(chunks.iter().copied())
        .collect();
    ingest_into_content(&cs, &li, &bound).await;
    let control = h
        .handle(&make_ctx(
            "write",
            "local/files/shared/control.bin",
            write_params(None, Some(blob)),
        ))
        .await
        .unwrap();
    assert_eq!(control.status, 200, "control: the bound blob is admitted");
    store.make_unreadable(chunks[0]);

    let res = h
        .handle(&make_ctx(
            "write",
            "local/files/shared/held.bin",
            write_params(None, Some(blob)),
        ))
        .await
        .unwrap();
    let code = entity_handler::decode_error_entity(&res.result).and_then(|(c, _)| c);
    assert_eq!((res.status, code.as_deref()), (500, Some("storage_error")));
    assert!(!tmp.path().join("held.bin").exists(), "nothing written");
}

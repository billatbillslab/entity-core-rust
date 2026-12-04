//! ⛔ **A tree write of a file entity names a blob by hash, and the reverse
//! write admits it for the WRITER, never by being held** (binding-admission
//! Amendment 4 §16.1; arch
//! `ROUTING-2026-11-23-a-entity-core-go-PASS-9-IS-IN-THE-FORMAT-QUESTIONS-ARE-ONE-RULE-IN-CORE-O-AND-TWO-HOLES-OUR-RELEASE-LINE-LEFT-OUT-CLOSE-BEFORE-THE-TAG`
//! §3, A-23a-4).
//!
//! DOMAIN-LOCAL-FILES §5.2–§5.3: a `system/tree:put` of a `local/files/file`
//! under a mapped prefix makes the reverse write reassemble `data.content`
//! and write it to disk. Before this, the writer chose the hash and the
//! handler read it from the store, so a `put` grant on a mapped prefix was a
//! read of every blob this peer holds. Now the blob and every chunk it lists
//! must be **supplied** in that write, or **bound** at
//! `/{peer}/system/content/{hex(H)}` and gettable there by the write's
//! principal — `admit_content_blob`, the content-mode `write`'s own predicate
//! (`a_write_names_a_hash.rs`). Otherwise the disk is not touched.
//!
//! Every row drives the road the rule names: `TreeHandler::handle` (`put`) as
//! a wire caller under a least grant → the notifying pipeline → its broadcast
//! → `start_reverse_write`. A refusal is an ABSENCE on disk, so each refusal
//! row ends with a **barrier**: a supplied write to another path in the same
//! root, which the one consumer loop handles after the refused event. When the
//! barrier's file lands, the refused event has been handled.

#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use entity_capability::{
    CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ResourceTarget, ServeBound,
};
use entity_content::{create_blob_fastcdc, SystemContentHandler};
use entity_ecf::{cbor_map, text};
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext};
use entity_hash::Hash;
use entity_local_files::{
    start_reverse_write, AppFileData, FileData, LocalFilesHandler, RootConfigData,
};
use entity_store::{
    ContentStore, ExecutionContext, LocationIndex, MemoryContentStore, MemoryLocationIndex,
    NotifyingLocationIndex, TreeChangeEvent, WritePipeline,
};
use entity_tree::TreeHandler;
use entity_types::CONTENT_MIN_CHUNK_SIZE;
use tempfile::TempDir;
use tokio::sync::broadcast;

fn hex(h: &Hash) -> String {
    h.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// A payload of several chunks, so a chunk can be refused while its blob is
/// admitted. `seed` keeps two payloads' chunks apart.
fn payload(seed: u64) -> Vec<u8> {
    let mut raw = Vec::with_capacity(4 * CONTENT_MIN_CHUNK_SIZE as usize);
    let mut rng: u64 = seed;
    for _ in 0..raw.capacity() {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        raw.push((rng >> 24) as u8);
    }
    raw
}

/// The blob over `raw` and every entity it is made of (blob first), built in
/// a scratch store so the rig's store holds none of them until a row says so.
async fn blob_of(raw: &[u8]) -> (Hash, Vec<Entity>) {
    let scratch: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let blob = create_blob_fastcdc(&scratch, raw, CONTENT_MIN_CHUNK_SIZE as usize).unwrap();
    let blob_entity = scratch.load(&blob).await.unwrap().unwrap();
    let (_, chunks) = entity_content::blob_entity_chunk_hashes(&blob_entity).unwrap();
    assert!(chunks.len() >= 2, "fixture: the blob has several chunks");
    let mut all = vec![blob_entity];
    for c in chunks {
        all.push(scratch.load(&c).await.unwrap().unwrap());
    }
    (blob, all)
}

fn file_entity(name: &str, blob: Hash, size: usize) -> Entity {
    FileData {
        path: name.to_string(),
        size: size as u64,
        modified_at: None,
        content: blob,
        media_type: None,
        written: false,
    }
    .to_entity()
    .unwrap()
}

const BEFORE: &[u8] = b"what the disk held before the write";

struct Rig {
    peer: String,
    files: Arc<LocalFilesHandler>,
    granter: Entity,
    cs: Arc<dyn ContentStore>,
    pipeline: Arc<NotifyingLocationIndex>,
    tree: TreeHandler,
    content: SystemContentHandler,
    tmp: TempDir,
    barriers: std::sync::atomic::AtomicU64,
}

impl Rig {
    async fn new() -> Self {
        let kp = entity_crypto::Keypair::generate();
        let peer = kp.peer_id().to_string();
        let granter = kp.peer_entity().unwrap();
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let inner: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let (tx, rx) = broadcast::channel::<TreeChangeEvent>(256);
        let pipeline = Arc::new(NotifyingLocationIndex::new(
            inner,
            Arc::new(move |e| {
                let _ = tx.send(e);
            }),
        ));
        let tmp = tempfile::tempdir().unwrap();
        let files = Arc::new(
            LocalFilesHandler::new(peer.clone(), cs.clone(), pipeline.clone())
                .with_pipeline(pipeline.clone()),
        );
        files
            .add_root_async(
                "shared",
                RootConfigData {
                    prefix: "local/files/shared/".into(),
                    filesystem_root: tmp.path().to_string_lossy().to_string(),
                    ..Default::default()
                },
            )
            .await
            .expect("add_root");
        start_reverse_write(files.clone(), rx);
        let tree = TreeHandler::new(cs.clone(), pipeline.clone(), peer.clone());
        let content = SystemContentHandler::new(&peer, cs.clone()).with_pipeline(pipeline.clone());
        Rig {
            peer,
            files,
            granter,
            cs,
            pipeline,
            tree,
            content,
            tmp,
            barriers: Default::default(),
        }
    }

    fn leaf(&self, h: &Hash) -> String {
        format!("/{}/system/content/{}", self.peer, hex(h))
    }

    fn tree_path(&self, file: &str) -> String {
        format!("/{}/local/files/shared/{file}", self.peer)
    }

    /// Held, and bound nowhere: what any other road leaves in the store.
    fn hold(&self, entities: &[Entity]) {
        for e in entities {
            self.cs.put(e.clone()).unwrap();
        }
    }

    /// The honest road into `system/content`: `ingest`, which stores the
    /// entity and writes the §6.4.2 binding the reverse write admits against.
    async fn ingest(&self, entities: &[Entity]) {
        for e in entities {
            let data: Value = ciborium::from_reader(e.data.as_slice()).unwrap();
            let params = Entity::new(
                "system/content/ingest-request",
                entity_ecf::to_ecf(&cbor_map! {
                    "entity" => cbor_map! { "type" => text(&e.entity_type), "data" => data }
                }),
            )
            .unwrap();
            let ctx = HandlerContext::builder(params.clone(), params)
                .pattern(format!("/{}/system/content", self.peer))
                .operation("ingest")
                .request_id("seed")
                .resource_target(ResourceTarget {
                    targets: vec!["system/content".to_string()],
                    exclude: vec![],
                })
                .build();
            let res = self.content.handle(&ctx).await.unwrap();
            assert_eq!(res.status, 200, "fixture: the ingest landed");
            assert_eq!(
                self.pipeline
                    .lookup(&self.leaf(&e.content_hash))
                    .await
                    .unwrap(),
                Some(e.content_hash),
                "fixture: ingest bound the leaf the reverse write computes"
            );
        }
    }

    /// A least grant: `put` under this root, and `system/content get` on the
    /// namespace minus the leaves of `excluded`.
    fn caller(&self, excluded: &[&Hash]) -> CapabilityToken {
        CapabilityToken {
            minted_under: None,
            grants: vec![
                GrantEntry {
                    readable: true,
                    handlers: PathScope::new(vec!["system/tree".into()]),
                    resources: PathScope::new(vec![format!("/{}/local/files/shared/*", self.peer)]),
                    operations: IdScope::new(vec!["put".into()]),
                    peers: None,
                    constraints: None,
                    allowances: None,
                },
                GrantEntry {
                    readable: true,
                    handlers: PathScope::new(vec!["system/content".into()]),
                    resources: PathScope::with_exclude(
                        vec![format!("/{}/system/content/*", self.peer)],
                        excluded.iter().map(|h| self.leaf(h)).collect(),
                    ),
                    operations: IdScope::new(vec!["get".into()]),
                    peers: None,
                    constraints: None,
                    allowances: None,
                },
            ],
            granter: Granter::single(self.granter.content_hash),
            grantee: Hash::compute("system/peer", &[1, 2, 3]),
            parent: None,
            created_at: 1,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
    }

    /// A `system/tree:put` of a file entity naming `blob` at `file`, as
    /// `caller`, carrying `supplied` keyed by whatever key each pair gives.
    async fn put(
        &self,
        caller: &CapabilityToken,
        file: &str,
        blob: Hash,
        size: usize,
        supplied: &[(Hash, Entity)],
    ) {
        self.put_record(caller, file, file_entity(file, blob, size), supplied)
            .await
    }

    /// [`Rig::put`] of the file record `doc`, whichever shape it is.
    async fn put_record(
        &self,
        caller: &CapabilityToken,
        file: &str,
        doc: Entity,
        supplied: &[(Hash, Entity)],
    ) {
        let doc_data: Value = ciborium::from_reader(doc.data.as_slice()).unwrap();
        let params = Entity::new(
            "system/tree/put-params",
            entity_ecf::to_ecf(&cbor_map! {
                "entity" => cbor_map! {
                    "type" => text(&doc.entity_type),
                    "data" => doc_data,
                    "content_hash" => Value::Bytes(doc.content_hash.to_bytes()),
                }
            }),
        )
        .unwrap();
        let own = CapabilityToken {
            grants: entity_capability::unrestricted_handler_scope(),
            ..caller.clone()
        };
        let mut included: HashMap<Hash, Entity> = HashMap::new();
        included.insert(self.granter.content_hash, self.granter.clone());
        for (k, e) in supplied {
            included.insert(*k, e.clone());
        }
        let ctx = HandlerContext::builder(params.clone(), params)
            .pattern(format!("/{}/system/tree", self.peer))
            .operation("put")
            .request_id("put")
            .resource_target(ResourceTarget {
                targets: vec![self.tree_path(file)],
                exclude: vec![],
            })
            .principal_capability(caller.clone())
            .caller_capability(caller.clone())
            .serve_bound(ServeBound::for_handler(self.tree.max_scope(), &own))
            .handler_grant(own)
            .included(included)
            .is_external(true)
            .build();
        let res = self.tree.handle(&ctx).await.unwrap();
        assert_eq!(
            res.status, 200,
            "fixture: the tree write lands — the refusal under test is the disk's"
        );
        assert_eq!(
            self.pipeline.lookup(&self.tree_path(file)).await.unwrap(),
            Some(doc.content_hash),
            "fixture: the file entity is bound where the reverse write reads it"
        );
    }

    fn plant(&self, file: &str) {
        std::fs::write(self.tmp.path().join(file), BEFORE).unwrap();
    }

    fn on_disk(&self, file: &str) -> Option<Vec<u8>> {
        std::fs::read(self.tmp.path().join(file)).ok()
    }

    /// Wait for `file` to hold `want`, or fail after a bound.
    async fn lands(&self, file: &str, want: &[u8]) {
        for _ in 0..200 {
            if self.on_disk(file).as_deref() == Some(want) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{file} never received the admitted bytes");
    }

    /// ⛔ **The barrier**: a supplied write to a fresh path. The consumer loop
    /// handles events in order, so once this lands every earlier event has
    /// been handled, and an absence on disk is an answer, not a race.
    async fn barrier(&self) {
        let n = self
            .barriers
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let raw = payload(0xBA22_1E00 + n);
        let (blob, all) = blob_of(&raw).await;
        let supplied: Vec<(Hash, Entity)> =
            all.iter().map(|e| (e.content_hash, e.clone())).collect();
        let name = format!("barrier-{n}.bin");
        self.put(&self.caller(&[]), &name, blob, raw.len(), &supplied)
            .await;
        self.lands(&name, &raw).await;
    }

    async fn unchanged(&self, file: &str) {
        self.barrier().await;
        assert_eq!(
            self.on_disk(file).as_deref(),
            Some(BEFORE),
            "⛔ the reverse write put bytes the writer could not read on disk at {file}"
        );
    }
}

/// ⛔ **The hole: a blob this peer HOLDS, neither supplied nor bound, is not
/// written.** The disk keeps what it had.
///
/// **Mutation:** delete the `admit_content_blob` call in `reverse_write_file`
/// — the held blob lands and this goes red.
#[tokio::test]
async fn a_held_blob_the_writer_neither_supplied_nor_may_read_leaves_the_disk_unchanged() {
    let rig = Rig::new().await;
    let raw = payload(0x5EED_0001);
    let (blob, all) = blob_of(&raw).await;
    rig.hold(&all);
    rig.plant("a.bin");
    rig.put(&rig.caller(&[]), "a.bin", blob, raw.len(), &[])
        .await;
    rig.unchanged("a.bin").await;
}

/// ⛔ **Bound, and the leaf excluded from the writer's `get`**: not written.
/// The binding exists, so only the principal's check refuses it.
///
/// **Mutation:** in `admit_content_leaf_for_writer`, set `refused = None` —
/// the bound blob lands and this goes red.
#[tokio::test]
async fn a_bound_blob_whose_leaf_the_writer_may_not_get_leaves_the_disk_unchanged() {
    let rig = Rig::new().await;
    let raw = payload(0x5EED_0002);
    let (blob, all) = blob_of(&raw).await;
    rig.ingest(&all).await;
    rig.plant("b.bin");
    rig.put(&rig.caller(&[&blob]), "b.bin", blob, raw.len(), &[])
        .await;
    rig.unchanged("b.bin").await;
}

/// ⛔ **The blob is readable and ONE chunk is not**: not written. A chunk
/// admits nothing by riding inside an admitted blob.
///
/// **Mutation:** skip the chunk loop in `admit_content_blob` — this goes red.
#[tokio::test]
async fn a_readable_blob_with_one_chunk_the_writer_may_not_get_leaves_the_disk_unchanged() {
    let rig = Rig::new().await;
    let raw = payload(0x5EED_0003);
    let (blob, all) = blob_of(&raw).await;
    rig.ingest(&all).await;
    rig.plant("c.bin");
    let chunk = all[1].content_hash;
    rig.put(&rig.caller(&[&chunk]), "c.bin", blob, raw.len(), &[])
        .await;
    rig.unchanged("c.bin").await;
}

/// ⛔ **A supply filed under another key supplies nothing**: the map key is
/// only the writer's claim, and the peer computes the hash. The attack: hold
/// the real blob, and file a FORGED blob (another payload's, with its chunks
/// supplied honestly) under the real blob's key. Were the key believed, the
/// forgery would admit, and the reassembly — which reads the hash the file
/// entity names — would write the REAL held bytes.
///
/// **Mutation:** make `WriterSnapshot::supplied` read `included.get(h)` with
/// no hash filter — the real bytes land and this goes red.
#[tokio::test]
async fn a_supply_filed_under_another_key_admits_nothing() {
    let rig = Rig::new().await;
    let raw = payload(0x5EED_0004);
    let (blob, all) = blob_of(&raw).await;
    rig.hold(&all);
    let (_, forged) = blob_of(&payload(0xF0F0_0004)).await;
    let mut supplied: Vec<(Hash, Entity)> = vec![(blob, forged[0].clone())];
    for c in &forged[1..] {
        supplied.push((c.content_hash, c.clone()));
    }
    rig.plant("d.bin");
    rig.put(&rig.caller(&[]), "d.bin", blob, raw.len(), &supplied)
        .await;
    rig.unchanged("d.bin").await;
}

/// ⛔ **No writer admits nothing.** A binding no request placed — bootstrap,
/// an engine, a hook's own write — carries no `ExecutionContext::writer`, so a
/// held AND bound blob is still not written for it.
///
/// **Mutation:** in `reverse_write_file`, skip the admission when `writer` is
/// `None` instead of returning — this goes red.
#[tokio::test]
async fn a_binding_no_writer_placed_leaves_the_disk_unchanged() {
    let rig = Rig::new().await;
    let raw = payload(0x5EED_0005);
    let (blob, all) = blob_of(&raw).await;
    rig.ingest(&all).await;
    let doc = file_entity("e.bin", blob, raw.len());
    let doc_hash = rig.cs.put(doc).unwrap();
    rig.plant("e.bin");
    let cr = rig
        .pipeline
        .set_async(
            &rig.tree_path("e.bin"),
            doc_hash,
            ExecutionContext::default(),
        )
        .await;
    assert!(cr.binding_committed, "fixture: the binding lands");
    rig.unchanged("e.bin").await;
}

/// A consumer whose OWN write names a blob: on a write at `trigger`, it binds
/// `entity` at `target`, through the pipeline, under the context it was
/// handed — as a hook writing on its own behalf does.
struct WritesOnItsOwnBehalf {
    pipeline: Arc<NotifyingLocationIndex>,
    trigger: String,
    target: String,
    entity: Hash,
}

impl entity_store::SyncTreeHook for WritesOnItsOwnBehalf {
    fn name(&self) -> &str {
        "test/writes-on-its-own-behalf"
    }

    fn handler_pattern(&self) -> &str {
        "test/hook"
    }

    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        ctx: &'a mut ExecutionContext,
    ) -> entity_store::PipelineFuture<'a, Result<(), entity_store::CascadeHalt>> {
        Box::pin(async move {
            if event.path == self.trigger {
                let cr = self
                    .pipeline
                    .set_async(&self.target, self.entity, ctx.clone())
                    .await;
                assert!(cr.binding_committed, "fixture: the hook's binding lands");
            }
            Ok(())
        })
    }
}

/// ⛔ **A hook's own write is not its trigger's writer.** The writer may read
/// the blob, and a consumer of the writer's binding writes a second file
/// naming it, under the context the dispatcher handed it: the dispatcher
/// clears `writer` for every consumer, so the second file is not written.
///
/// **Mutation:** in `Attribution::to_consumer`, keep `ctx.writer` instead of
/// taking it — the hook's file lands and this goes red.
#[tokio::test]
async fn a_hooks_own_write_does_not_inherit_its_triggers_writer() {
    let rig = Rig::new().await;
    let raw = payload(0x5EED_0008);
    let (blob, all) = blob_of(&raw).await;
    rig.ingest(&all).await;
    let doc_hash = rig
        .cs
        .put(file_entity("hooked.bin", blob, raw.len()))
        .unwrap();
    rig.pipeline.register_hook(Arc::new(WritesOnItsOwnBehalf {
        pipeline: rig.pipeline.clone(),
        trigger: rig.tree_path("trigger.bin"),
        target: rig.tree_path("hooked.bin"),
        entity: doc_hash,
    }));
    rig.plant("hooked.bin");
    // The trigger itself names the same readable blob, and is written: the
    // writer could read it, so only the clearing refuses the hook's copy.
    rig.put(&rig.caller(&[]), "trigger.bin", blob, raw.len(), &[])
        .await;
    rig.lands("trigger.bin", &raw).await;
    rig.unchanged("hooked.bin").await;
}

/// **Controls, one per arm:** the same write with its admission present is
/// written — supplied in the write; or bound and gettable by the writer. So no
/// refusal above comes from an earlier step.
///
/// **Mutation:** make `WriterSnapshot::supplied` answer `None` — the supplied
/// arm goes red; the barrier of every refusal row goes red with it.
#[tokio::test]
async fn a_blob_the_writer_supplied_or_may_read_is_written() {
    let rig = Rig::new().await;

    let raw = payload(0x5EED_0006);
    let (blob, all) = blob_of(&raw).await;
    let supplied: Vec<(Hash, Entity)> = all.iter().map(|e| (e.content_hash, e.clone())).collect();
    rig.plant("supplied.bin");
    rig.put(&rig.caller(&[]), "supplied.bin", blob, raw.len(), &supplied)
        .await;
    rig.lands("supplied.bin", &raw).await;

    let raw = payload(0x5EED_0007);
    let (blob, all) = blob_of(&raw).await;
    rig.ingest(&all).await;
    rig.plant("bound.bin");
    rig.put(&rig.caller(&[]), "bound.bin", blob, raw.len(), &[])
        .await;
    rig.lands("bound.bin", &raw).await;
}

/// **The record a peer binds since L-1 reaches the disk too** (§11a L-1, F-2).
/// Every row above puts v1.5's `local/files/file`, which a peer that has not
/// built L-1 still binds; this one puts F-2's `app/files/file`.
///
/// **Mutation:** make `file_record_content` answer `None` for
/// `TYPE_APP_FILE` — the bytes never land and this goes red.
#[tokio::test]
async fn an_app_files_file_record_is_written_to_disk() {
    let rig = Rig::new().await;
    let raw = payload(0x5EED_00A1);
    let (blob, all) = blob_of(&raw).await;
    let supplied: Vec<(Hash, Entity)> = all.iter().map(|e| (e.content_hash, e.clone())).collect();
    let doc = AppFileData {
        content: blob,
        size: raw.len() as u64,
        media_type: None,
        modified_at: Some(1_700_000_000_000),
    }
    .to_entity()
    .unwrap();
    rig.plant("app.bin");
    rig.put_record(&rig.caller(&[]), "app.bin", doc, &supplied)
        .await;
    rig.lands("app.bin", &raw).await;
}

// ---------------------------------------------------------------------------
// The chunk-size proposal (`entity-system-architecture`
// `PROPOSAL-A-CHUNK-SIZE-IS-THE-SENDER-S-CLAIM-A-CHUNKER-REFUSES-WHAT-IT-CANNOT-COMPUTE-AND-A-RECOMPUTE-THAT-CANNOT-RUN-ANSWERS-DIFFERS`,
// DRAFT 1) at the reverse write's §5.5 circuit breaker: a blob's `chunking`
// and `chunk_size` are its author's claim, and the recompute that reads them
// answers *differs* whenever it cannot chunk at them (C3), at the blob's own
// `chunking` (C4), storing nothing.
// ---------------------------------------------------------------------------

/// A blob over the chunks of `all` (from [`blob_of`]) that CLAIMS `chunking`
/// and `chunk_size`. Reassembly reads only the chunk list (CONTENT §3.3), so
/// it reassembles to the same bytes whatever it claims.
fn claiming(all: &[Entity], total: usize, chunking: u64, chunk_size: u64) -> Entity {
    let (_, chunks) = entity_content::blob_entity_chunk_hashes(&all[0]).unwrap();
    Entity::new(
        entity_types::TYPE_CONTENT_BLOB,
        entity_ecf::to_ecf(&cbor_map! {
            "total_size" => Value::Integer((total as u64).into()),
            "chunk_size" => Value::Integer(chunk_size.into()),
            "chunking" => Value::Integer(chunking.into()),
            "chunks" => Value::Array(chunks.iter().map(|h| Value::Bytes(h.to_bytes())).collect()),
        }),
    )
    .unwrap()
}

fn supplied_with(blob: &Entity, all: &[Entity]) -> Vec<(Hash, Entity)> {
    std::iter::once(blob.clone())
        .chain(all[1..].iter().cloned())
        .map(|e| (e.content_hash, e))
        .collect()
}

/// ⛔ **CS-3: a blob of different bytes claiming a size no chunker can run at
/// is WRITTEN.** The file holds B; the remote binds B′ claiming FastCDC at 0,
/// 1, 2 and 3 (below C1's domain) and at `2^62` (above it). The recompute
/// cannot run, so it answers *differs*, and the person's file gets B′. This is
/// the row that fails quietly: py dropped the write here (CS-3), with the peer
/// up and the file stale.
#[tokio::test]
async fn cs_3_a_size_the_recompute_cannot_chunk_at_answers_differs_and_the_write_lands() {
    let rig = Rig::new().await;
    for (i, size) in [0u64, 1, 2, 3, 1 << 62].into_iter().enumerate() {
        let file = format!("cs3-{i}.bin");
        rig.plant(&file);
        let raw = payload(0xC5_3000 + i as u64);
        let (_, all) = blob_of(&raw).await;
        let blob = claiming(
            &all,
            raw.len(),
            entity_types::CONTENT_CHUNKING_FASTCDC,
            size,
        );
        rig.put(
            &rig.caller(&[]),
            &file,
            blob.content_hash,
            raw.len(),
            &supplied_with(&blob, &all),
        )
        .await;
        rig.lands(&file, &raw).await;
    }
}

/// CS-4 (control): the blob is of the file's OWN bytes, claiming size 0. The
/// file holds B afterwards whether the handler writes or skips — *differs* can
/// cost a write, never an edit.
#[tokio::test]
async fn cs_4_a_blob_of_the_file_s_own_bytes_claiming_size_zero_leaves_the_bytes() {
    let rig = Rig::new().await;
    let raw = payload(0xC5_4000);
    std::fs::write(rig.tmp.path().join("cs4.bin"), &raw).unwrap();
    let (_, all) = blob_of(&raw).await;
    let blob = claiming(&all, raw.len(), entity_types::CONTENT_CHUNKING_FASTCDC, 0);
    rig.put(
        &rig.caller(&[]),
        "cs4.bin",
        blob.content_hash,
        raw.len(),
        &supplied_with(&blob, &all),
    )
    .await;
    rig.barrier().await;
    assert_eq!(rig.on_disk("cs4.bin").as_deref(), Some(raw.as_slice()));
}

/// ⛔ **CS-6 (C4): a FIXED-SIZE blob of the file's own bytes is SKIPPED.**
///
/// The recompute chunked with FastCDC whatever `chunking` said, so a fixed
/// blob never matched and identical bytes were rewritten. The skip is seen as
/// the file's inode: the reverse write replaces a file by rename, so a write
/// gives it a new one.
///
/// **Mutation:** recompute with `CONTENT_CHUNKING_FASTCDC` in place of the
/// blob's `chunking` in `current_disk_blob_hash` — the file is rewritten and
/// this goes red.
#[cfg(unix)]
#[tokio::test]
async fn cs_6_a_fixed_size_blob_of_the_file_s_own_bytes_is_skipped() {
    use std::os::unix::fs::MetadataExt;
    let rig = Rig::new().await;
    let raw = payload(0xC5_6000);
    let path = rig.tmp.path().join("cs6.bin");
    std::fs::write(&path, &raw).unwrap();
    let before = std::fs::metadata(&path).unwrap().ino();

    let scratch: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let h =
        entity_content::create_blob_fixed(&scratch, &raw, CONTENT_MIN_CHUNK_SIZE as usize).unwrap();
    let blob = scratch.load(&h).await.unwrap().unwrap();
    let (_, chunks) = entity_content::blob_entity_chunk_hashes(&blob).unwrap();
    let mut supplied = vec![(h, blob)];
    for c in chunks {
        supplied.push((c, scratch.load(&c).await.unwrap().unwrap()));
    }
    rig.put(&rig.caller(&[]), "cs6.bin", h, raw.len(), &supplied)
        .await;
    rig.barrier().await;
    assert_eq!(rig.on_disk("cs6.bin").as_deref(), Some(raw.as_slice()));
    assert_eq!(
        std::fs::metadata(&path).unwrap().ino(),
        before,
        "C4: a fixed-size blob of the file's own bytes matches when the recompute \
         chunks at the blob's `chunking` — the file was rewritten instead"
    );
}

/// ⛔ **CS-6 with the stat cache WARM** — go's row, which was red here while
/// the cold row above was green. The file is saved through the handler's own
/// `write`, so the cache holds its blob under the LOCAL default; the remote
/// blob is the same bytes under fixed chunking. A cached hash that differs is
/// *differs* only under the incoming blob's own chunking, so this is skipped.
///
/// **Mutation:** make `settled_differs` true for every differing hit in
/// `reverse_write_file` — the file is rewritten and this goes red.
#[cfg(unix)]
#[tokio::test]
async fn cs_6_a_warm_stat_cache_under_another_chunking_does_not_settle_differs() {
    use std::os::unix::fs::MetadataExt;
    let rig = Rig::new().await;
    let raw = payload(0xC5_6001);
    let params = Entity::new(
        "local/files/write-request",
        entity_ecf::to_ecf(&cbor_map! { "bytes" => Value::Bytes(raw.clone()) }),
    )
    .unwrap();
    let ctx = HandlerContext::builder(params.clone(), params)
        .pattern(format!("/{}/local/files", rig.peer))
        .operation("write")
        .resource_target(ResourceTarget {
            targets: vec!["local/files/shared/cs6w.bin".to_string()],
            exclude: vec![],
        })
        .build();
    assert_eq!(
        rig.files.handle(&ctx).await.unwrap().status,
        200,
        "fixture: the save"
    );
    let path = rig.tmp.path().join("cs6w.bin");
    // The save's own tree write reaches the reverse write first; let it pass.
    rig.barrier().await;
    let before = std::fs::metadata(&path).unwrap().ino();

    let scratch: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let h =
        entity_content::create_blob_fixed(&scratch, &raw, CONTENT_MIN_CHUNK_SIZE as usize).unwrap();
    let blob = scratch.load(&h).await.unwrap().unwrap();
    let (_, chunks) = entity_content::blob_entity_chunk_hashes(&blob).unwrap();
    let mut supplied = vec![(h, blob)];
    for c in chunks {
        supplied.push((c, scratch.load(&c).await.unwrap().unwrap()));
    }
    rig.put(&rig.caller(&[]), "cs6w.bin", h, raw.len(), &supplied)
        .await;
    rig.barrier().await;
    assert_eq!(rig.on_disk("cs6w.bin").as_deref(), Some(raw.as_slice()));
    assert_eq!(
        std::fs::metadata(&path).unwrap().ino(),
        before,
        "C4: a cached blob of the same bytes under the local default was read as a change, \
         and the file was rewritten"
    );
}

/// ⛔ **The recompute STORES NOTHING.** A remote blob claiming FastCDC at 4 —
/// inside C1's domain — made this peer chunk the local file at 4 and persist
/// every chunk, a few bytes each: one remote entity, a store grown by the
/// file's size in tiny entities. The first chunk that recompute would cut must
/// not be in the store afterwards.
#[tokio::test]
async fn the_circuit_breaker_recompute_hashes_and_stores_no_chunk() {
    let rig = Rig::new().await;
    let on_disk = payload(0xC5_7000);
    std::fs::write(rig.tmp.path().join("tiny.bin"), &on_disk).unwrap();
    let scratch: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let at_4 = create_blob_fastcdc(&scratch, &on_disk, 4).unwrap();
    let (_, tiny_chunks) =
        entity_content::blob_entity_chunk_hashes(&scratch.load(&at_4).await.unwrap().unwrap())
            .unwrap();

    let raw = payload(0xC5_7001);
    let (_, all) = blob_of(&raw).await;
    let blob = claiming(&all, raw.len(), entity_types::CONTENT_CHUNKING_FASTCDC, 4);
    rig.put(
        &rig.caller(&[]),
        "tiny.bin",
        blob.content_hash,
        raw.len(),
        &supplied_with(&blob, &all),
    )
    .await;
    rig.lands("tiny.bin", &raw).await;
    assert!(
        rig.cs.load(&tiny_chunks[0]).await.unwrap().is_none(),
        "the circuit breaker's recompute persisted a chunk of the local file"
    );
}

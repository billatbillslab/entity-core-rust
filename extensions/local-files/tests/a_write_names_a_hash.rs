//! ⛔ **A content-mode `write` names a blob by hash, and the hash admits
//! nothing by being held** (A-67 §15.5; core `-L` Amendment 5 items 3 and 4;
//! arch `ROUTING-2026-11-22-a-entity-core-go-A-GRANT-MEANS-WHAT-IT-SAYS-ALL-NINE-AND-RUSTS-SIXTEEN-RULED-AND-THREE-HOLES-CLOSE-BEFORE-THE-FREEZE`
//! §3 R-21d-2; go's reading G-22a-4 and its row
//! `local_files.write_content_mode_held_not_admitted`).
//!
//! DOMAIN-LOCAL-FILES §4.3 content mode reassembles `content: H` from the
//! store into a file on disk. Before this, a caller holding `write` could put
//! ANY blob this peer holds into a file it can read. Now the blob and every
//! chunk it lists admit only when **supplied** in `included`, or **bound** at
//! `/{peer}/system/content/{hex(H)}` with the principal's `get` of that leaf
//! passing in `system/content`'s frame. Anything else is `404
//! content_not_found`, the not-held answer, and nothing is written or
//! persisted.
//!
//! Every row drives `Handler::handle` as the dispatcher calls it: a real
//! principal (a least grant — `system/content get` on the namespace, never
//! `*` on `*`), the principal's granter carried for PR-8's frame, and
//! `local/files`' serve bound computed the way the dispatcher computes it (no
//! `max_scope`, so its own grant). Each refusal row asserts the DISK and the
//! STORE, and each has a control that the same request with the one missing
//! admission present answers `200`, so no refusal comes from an earlier step.

#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::sync::Arc;

use ciborium::Value;
use entity_capability::{
    CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ResourceTarget, ServeBound,
};
use entity_content::{create_blob_fastcdc, SystemContentHandler};
use entity_ecf::{cbor_map, text};
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult};
use entity_hash::Hash;
use entity_local_files::{LocalFilesHandler, RootConfigData};
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};
use entity_types::CONTENT_MIN_CHUNK_SIZE;
use tempfile::TempDir;

fn hex(h: &Hash) -> String {
    h.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// A payload of several chunks, so a chunk can be refused while the blob is
/// admitted.
fn payload() -> Vec<u8> {
    let mut raw = Vec::with_capacity(4 * CONTENT_MIN_CHUNK_SIZE as usize);
    let mut rng: u64 = 0x5EED_1505;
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

fn note(tag: &str) -> Entity {
    Entity::new(
        "system/validate/note",
        entity_ecf::to_ecf(&cbor_map! { "note" => text(tag) }),
    )
    .unwrap()
}

struct Rig {
    peer: String,
    granter: Entity,
    cs: Arc<dyn ContentStore>,
    li: Arc<dyn LocationIndex>,
    files: LocalFilesHandler,
    content: SystemContentHandler,
    tmp: TempDir,
}

impl Rig {
    async fn new() -> Self {
        let kp = entity_crypto::Keypair::generate();
        let peer = kp.peer_id().to_string();
        let granter = kp.peer_entity().unwrap();
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let tmp = tempfile::tempdir().unwrap();
        let files = LocalFilesHandler::new(peer.clone(), cs.clone(), li.clone());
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
        let content = SystemContentHandler::new(&peer, cs.clone())
            .with_pipeline(Arc::new(entity_store::Unhooked::new(li.clone())));
        Rig {
            peer,
            granter,
            cs,
            li,
            files,
            content,
            tmp,
        }
    }

    fn leaf(&self, h: &Hash) -> String {
        format!("/{}/system/content/{}", self.peer, hex(h))
    }

    /// Held, and bound nowhere: what any other road leaves in the store.
    fn hold(&self, entities: &[Entity]) {
        for e in entities {
            self.cs.put(e.clone()).unwrap();
        }
    }

    /// The honest road into `system/content`: `ingest`, which stores the
    /// entity and writes the §6.4.2 binding this write admits against.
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
                self.li.lookup(&self.leaf(&e.content_hash)).await.unwrap(),
                Some(e.content_hash),
                "fixture: ingest bound the leaf this file computes"
            );
        }
    }

    /// A least grant: `write` on this root, and `system/content get` on the
    /// namespace minus the leaves of `excluded`.
    fn caller(&self, excluded: &[&Hash]) -> CapabilityToken {
        CapabilityToken {
            minted_under: None,
            grants: vec![
                GrantEntry {
                    readable: true,
                    handlers: PathScope::new(vec!["local/files".into()]),
                    resources: PathScope::new(vec![format!("/{}/local/files/shared/*", self.peer)]),
                    operations: IdScope::new(vec!["write".into()]),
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

    /// A content-mode `write` of `blob` to `file`, as `caller`, carrying
    /// `supplied`, through the entry point the dispatcher calls.
    async fn write(
        &self,
        caller: &CapabilityToken,
        file: &str,
        blob: Hash,
        supplied: &[Entity],
    ) -> HandlerResult {
        let params = Entity::new(
            "local/files/write-request",
            entity_ecf::to_ecf(&cbor_map! { "content" => Value::Bytes(blob.to_bytes()) }),
        )
        .unwrap();
        // The bound the dispatcher computes: `local/files` declares no
        // `max_scope`, so its own grant.
        let own_grant = CapabilityToken {
            grants: self.files.internal_scope().unwrap(),
            ..caller.clone()
        };
        let serve_bound = ServeBound::for_handler(self.files.max_scope(), &own_grant);
        let mut included: HashMap<Hash, Entity> = HashMap::new();
        included.insert(self.granter.content_hash, self.granter.clone());
        for e in supplied {
            included.insert(e.content_hash, e.clone());
        }
        let ctx = HandlerContext::builder(params.clone(), params)
            .pattern(format!("/{}/local/files", self.peer))
            .operation("write")
            .request_id("write")
            .resource_target(ResourceTarget {
                targets: vec![format!("local/files/shared/{file}")],
                exclude: vec![],
            })
            .principal_capability(caller.clone())
            .caller_capability(caller.clone())
            .serve_bound(serve_bound)
            .included(included)
            .is_external(true)
            .build();
        self.files.handle(&ctx).await.unwrap()
    }

    fn on_disk(&self, file: &str) -> Option<Vec<u8>> {
        std::fs::read(self.tmp.path().join(file)).ok()
    }
}

fn pair(res: &HandlerResult) -> (u32, Option<String>) {
    let code = entity_handler::decode_error_entity(&res.result).and_then(|(c, _)| c);
    (res.status, code)
}

fn not_held() -> (u32, Option<String>) {
    (404, Some("content_not_found".to_string()))
}

/// ⛔ **The hole: a blob this peer HOLDS, neither supplied nor bound in
/// `system/content`, is not held to this caller** — `404 content_not_found`,
/// no file, byte-identical to the answer for a blob this peer never held (a
/// second fresh peer, the L2 instrument). go's
/// `write_content_mode_held_not_admitted`.
///
/// **Mutation:** delete the `admit_content_blob` call in `handle_write` — the
/// blob is reassembled from the store and written (`200`, file on disk).
#[tokio::test]
async fn a_held_blob_neither_supplied_nor_bound_is_not_held_and_nothing_is_written() {
    let rig = Rig::new().await;
    let raw = payload();
    let (blob, entities) = blob_of(&raw).await;
    rig.hold(&entities);
    let caller = rig.caller(&[]);

    let res = rig.write(&caller, "leak.bin", blob, &[]).await;
    assert_eq!(pair(&res), not_held(), "a held blob admitted by being held");
    assert_eq!(rig.on_disk("leak.bin"), None, "nothing written");

    // L2: the same request at a peer that never held the blob.
    let fresh = Rig::new().await;
    let unheld = fresh.write(&fresh.caller(&[]), "leak.bin", blob, &[]).await;
    assert_eq!(
        (res.status, res.result.content_hash),
        (unheld.status, unheld.result.content_hash),
        "held-not-admitted must answer byte-identically to not held"
    );
}

/// **Supplied admits**: nothing held here, the request carries the blob and
/// every chunk → `200`, the file holds the bytes, and the store now holds what
/// was supplied (the file entity names a blob this peer holds).
///
/// **Mutation:** make `ctx.supplied` find nothing in `admit_content_blob`
/// (`None`) — `404 content_not_found`.
#[tokio::test]
async fn a_supplied_blob_and_its_chunks_are_written() {
    let rig = Rig::new().await;
    let raw = payload();
    let (blob, entities) = blob_of(&raw).await;
    assert!(!rig.cs.has(&blob), "fixture: nothing held");

    let res = rig
        .write(&rig.caller(&[]), "carried.bin", blob, &entities)
        .await;
    assert_eq!(pair(&res), (200, None));
    assert_eq!(rig.on_disk("carried.bin").as_deref(), Some(raw.as_slice()));
    for e in &entities {
        assert!(rig.cs.has(&e.content_hash), "supplied content persisted");
    }
}

/// **Bound and readable admits**: ingested into `system/content`, nothing
/// carried, a principal whose grant covers the namespace → `200`.
///
/// This is also the CONTROL for every bound-refusal row below: the same rig,
/// the same request, with only the refused leaf readable.
///
/// **Mutations:** (a) answer the binding arm as never admitting — `404`;
/// (b) read the principal under `local/files`' own serve bound
/// (`ctx.serve_bound`) instead of `system/content`'s — `404`, since that bound
/// names `system/content` exactly and no content leaf (G-22a-4's point).
#[tokio::test]
async fn a_blob_bound_and_readable_in_system_content_is_written() {
    let rig = Rig::new().await;
    let raw = payload();
    let (blob, entities) = blob_of(&raw).await;
    rig.ingest(&entities).await;

    let res = rig.write(&rig.caller(&[]), "bound.bin", blob, &[]).await;
    assert_eq!(pair(&res), (200, None));
    assert_eq!(rig.on_disk("bound.bin").as_deref(), Some(raw.as_slice()));
}

/// ⛔ **Bound, but the principal's grant excludes the BLOB's leaf** → not held,
/// nothing written, byte-identical to a peer that never held it.
///
/// **Mutation:** delete the `check_caller_path_under` block in
/// `entity_content::admit_content_leaf` — `200`, the file is written.
#[tokio::test]
async fn a_bound_blob_whose_leaf_the_grant_excludes_is_not_held() {
    let rig = Rig::new().await;
    let raw = payload();
    let (blob, entities) = blob_of(&raw).await;
    rig.ingest(&entities).await;

    let res = rig
        .write(&rig.caller(&[&blob]), "excluded.bin", blob, &[])
        .await;
    assert_eq!(pair(&res), not_held());
    assert_eq!(rig.on_disk("excluded.bin"), None, "nothing written");

    let fresh = Rig::new().await;
    let unheld = fresh
        .write(&fresh.caller(&[]), "excluded.bin", blob, &[])
        .await;
    assert_eq!(
        (res.status, res.result.content_hash),
        (unheld.status, unheld.result.content_hash),
        "excluded must answer byte-identically to not held"
    );
}

/// ⛔ **A chunk admits on its own, never by riding in an admitted blob** (`-L`
/// Amendment 5 item 4): blob readable, one listed chunk's leaf excluded → not
/// held, nothing written. Also: the blob supplied but that chunk neither
/// supplied nor readable → not held, and nothing the request supplied was
/// persisted.
///
/// **Mutation:** skip the chunk admission loop in `admit_content_blob` —
/// `200`, the file is written.
#[tokio::test]
async fn a_listed_chunk_the_grant_excludes_is_not_held_even_under_an_admitted_blob() {
    let rig = Rig::new().await;
    let raw = payload();
    let (blob, entities) = blob_of(&raw).await;
    rig.ingest(&entities).await;
    let chunk = entities[1].content_hash;

    let res = rig
        .write(&rig.caller(&[&chunk]), "chunk.bin", blob, &[])
        .await;
    assert_eq!(pair(&res), not_held());
    assert_eq!(rig.on_disk("chunk.bin"), None, "nothing written");

    // The blob carried, one chunk only held (bound nowhere): still not held,
    // and the carried blob was not kept.
    let rig = Rig::new().await;
    rig.hold(&entities[1..]);
    let res = rig
        .write(&rig.caller(&[]), "chunk.bin", blob, &entities[..1])
        .await;
    assert_eq!(pair(&res), not_held());
    assert_eq!(rig.on_disk("chunk.bin"), None, "nothing written");
    assert!(
        !rig.cs.has(&blob),
        "a refused write persisted what it carried"
    );
}

/// ⛔ **A supplied entity of the wrong type is `400 invalid_params`, decided
/// at admission, before anything persists** (A-67 §15.6; go `ca7d40b5`): a
/// listed chunk that is not a `system/content/chunk`, and a named blob that is
/// not a `system/content/blob`. The CONTROL is the same wrong-type entity
/// NAMED and not supplied (bound, so it is not refused for being unbound):
/// that is the not-held answer, because a type answer would confirm a held
/// entity.
///
/// **Mutations:** delete the chunk type check in `admit_content_blob` — the
/// note is persisted and reassembled as if it were a chunk (`200`, a file of
/// garbage); delete both halves of the blob type check — `404`, the type
/// answer lost.
#[tokio::test]
async fn a_supplied_entity_of_the_wrong_type_is_invalid_params_and_nothing_persists() {
    let rig = Rig::new().await;
    let fake_chunk = note("not a chunk");
    let blob = Entity::new(
        entity_types::TYPE_CONTENT_BLOB,
        entity_ecf::to_ecf(&cbor_map! {
            "chunk_size" => Value::Integer(CONTENT_MIN_CHUNK_SIZE.into()),
            "chunks" => Value::Array(vec![Value::Bytes(fake_chunk.content_hash.to_bytes())]),
            "total_size" => Value::Integer((fake_chunk.data.len() as u64).into())
        }),
    )
    .unwrap();
    let supplied = [blob.clone(), fake_chunk.clone()];

    let res = rig
        .write(&rig.caller(&[]), "typed.bin", blob.content_hash, &supplied)
        .await;
    assert_eq!(
        pair(&res),
        (400, Some("invalid_params".to_string())),
        "a supplied non-chunk"
    );
    assert_eq!(rig.on_disk("typed.bin"), None, "nothing written");
    assert!(
        !rig.cs.has(&blob.content_hash) && !rig.cs.has(&fake_chunk.content_hash),
        "a refused write persisted what it carried"
    );

    // A supplied non-blob named as the content.
    let res = rig
        .write(
            &rig.caller(&[]),
            "typed.bin",
            fake_chunk.content_hash,
            std::slice::from_ref(&fake_chunk),
        )
        .await;
    assert_eq!(
        pair(&res),
        (400, Some("invalid_params".to_string())),
        "a supplied non-blob"
    );
    assert!(!rig.cs.has(&fake_chunk.content_hash), "nothing persisted");

    // Control: the same non-blob bound and readable, NAMED and not supplied,
    // is the not-held answer, never a type answer.
    rig.ingest(std::slice::from_ref(&fake_chunk)).await;
    let res = rig
        .write(&rig.caller(&[]), "typed.bin", fake_chunk.content_hash, &[])
        .await;
    assert_eq!(pair(&res), not_held());
}

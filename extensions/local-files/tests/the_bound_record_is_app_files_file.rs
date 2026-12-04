//! DOMAIN-LOCAL-FILES v1.6 DRAFT 4 §11a **L-1** and **L-2**, with
//! APP-CONVENTION-FILES **F-2** and **F-3**, on the `read` and `write` roads
//! (the watcher's flush has its own row in `watcher.rs`).
//!
//! - **L-1:** the path binds an `app/files/file` — `{content, size,
//!   ?media_type, ?modified_at}`, a media type only as declared — while the
//!   operation's RESULT keeps v1.5's `local/files/file`.
//! - **L-2:** a read or a save of the bytes the bound record already names
//!   rebinds nothing, compared under the **bound blob's own** chunking. Every
//!   row has its control: changed bytes rebind, so a row cannot pass on a
//!   handler that never binds.
//!
//! go's validator rows: `local_files.bound_record_is_app_files_file`,
//! `local_files.unchanged_bytes_not_rebound`.

// Rows plant and read fixtures through the index's synchronous primitives.
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_content::{blob_hash_of, create_blob_fastcdc};
use entity_ecf::text;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext};
use entity_hash::Hash;
use entity_local_files::{AppFileData, LocalFilesHandler, RootConfigData, TYPE_FILE};
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};
use entity_types::{CONTENT_CHUNKING_FASTCDC, CONTENT_MIN_CHUNK_SIZE};
use tempfile::TempDir;

const PEER: &str = "1111111111111111111111111111111111111111111111";

struct Rig {
    h: Arc<LocalFilesHandler>,
    cs: Arc<dyn ContentStore>,
    li: Arc<dyn LocationIndex>,
    tmp: TempDir,
}

impl Rig {
    async fn new() -> Self {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let tmp = tempfile::tempdir().unwrap();
        let h = Arc::new(LocalFilesHandler::new(
            PEER.to_string(),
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
        Rig { h, cs, li, tmp }
    }

    fn qualified(name: &str) -> String {
        format!("/{PEER}/local/files/shared/{name}")
    }

    async fn run(&self, op: &str, name: &str, params: Entity) -> Entity {
        let execute = Entity::new(
            "system/protocol/execute",
            entity_ecf::to_ecf(&Value::Map(vec![])),
        )
        .unwrap();
        let ctx = HandlerContext::builder(execute, params)
            .operation(op)
            .pattern(format!("/{PEER}/local/files"))
            .resource_target(ResourceTarget {
                targets: vec![format!("local/files/shared/{name}")],
                exclude: vec![],
            })
            .build();
        let res = self.h.handle(&ctx).await.unwrap();
        assert_eq!(res.status, 200, "{op} {name}");
        res.result
    }

    async fn read(&self, name: &str) -> Entity {
        let empty =
            Entity::new("local/files/empty", entity_ecf::to_ecf(&Value::Map(vec![]))).unwrap();
        self.run("read", name, empty).await
    }

    async fn write(&self, name: &str, bytes: &[u8], media_type: Option<&str>) -> Entity {
        let mut m = vec![(text("bytes"), Value::Bytes(bytes.to_vec()))];
        if let Some(mt) = media_type {
            m.push((text("media_type"), text(mt)));
        }
        let params = Entity::new(
            "local/files/write-request",
            entity_ecf::to_ecf(&Value::Map(m)),
        )
        .unwrap();
        self.run("write", name, params).await
    }

    fn bound(&self, name: &str) -> Hash {
        self.li
            .get(&Self::qualified(name))
            .expect("the path is bound")
    }

    async fn bound_record(&self, name: &str) -> (Entity, Value) {
        let e = self.cs.load(&self.bound(name)).await.unwrap().unwrap();
        let v: Value = ciborium::from_reader(e.data.as_slice()).unwrap();
        (e, v)
    }

    fn set_mtime(&self, name: &str, secs: u64) {
        std::fs::File::options()
            .write(true)
            .open(self.tmp.path().join(name))
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(secs))
            .unwrap();
    }
}

fn members(v: &Value) -> Vec<String> {
    let mut out: Vec<String> = v
        .as_map()
        .unwrap()
        .iter()
        .map(|(k, _)| k.as_text().unwrap().to_string())
        .collect();
    out.sort();
    out
}

/// L-1 on `read`: a `.md` file binds an `app/files/file` with F-2's members
/// only — no `path`, no `written`, and no `media_type`, since an extension
/// guess is not a declaration — while the result is still `local/files/file`.
#[tokio::test]
async fn a_read_binds_app_files_file_with_no_guessed_media_type() {
    let rig = Rig::new().await;
    std::fs::write(rig.tmp.path().join("readme.md"), b"# hello\n").unwrap();
    rig.set_mtime("readme.md", 1_700_000_000);

    let result = rig.read("readme.md").await;
    assert_eq!(
        result.entity_type, TYPE_FILE,
        "the read RESULT keeps v1.5's shape"
    );

    let (e, v) = rig.bound_record("readme.md").await;
    let rec = AppFileData::from_entity(&e).expect("L-1: the path binds an app/files/file");
    assert_eq!(members(&v), ["content", "modified_at", "size"]);
    assert_eq!(rec.size, 8);
    assert_eq!(
        rec.modified_at,
        Some(1_700_000_000_000),
        "the disk's time, at first index"
    );
}

/// L-1 on `write`: a media type is bound only where the writer declared it.
#[tokio::test]
async fn a_write_binds_the_declared_media_type_and_never_a_guess() {
    let rig = Rig::new().await;

    rig.write("undeclared.txt", b"plain", None).await;
    let (e, v) = rig.bound_record("undeclared.txt").await;
    AppFileData::from_entity(&e).expect("L-1: the write binds an app/files/file");
    assert_eq!(
        members(&v),
        ["content", "modified_at", "size"],
        "nothing declared, nothing bound"
    );

    rig.write("declared.txt", b"plain", Some("text/x-declared"))
        .await;
    let (e, _) = rig.bound_record("declared.txt").await;
    let rec = AppFileData::from_entity(&e).unwrap();
    assert_eq!(rec.media_type.as_deref(), Some("text/x-declared"));
}

/// L-2 on `write` (go's `unchanged_bytes_not_rebound`): a second save of the
/// same bytes under a new disk time binds nothing. Control: changed bytes do.
///
/// ⚠ The first record is bound by a read under a disk time years old, so a
/// save that rebinds is a different record. Two saves a millisecond apart
/// bind byte-identical records, and the row was green with L-2 deleted.
#[tokio::test]
async fn a_save_of_unchanged_bytes_rebinds_nothing() {
    let rig = Rig::new().await;
    std::fs::write(rig.tmp.path().join("doc.txt"), b"the same bytes").unwrap();
    rig.set_mtime("doc.txt", 1_600_000_000);
    rig.read("doc.txt").await;
    let before = rig.bound("doc.txt");

    rig.write("doc.txt", b"the same bytes", None).await;
    assert_eq!(
        rig.bound("doc.txt"),
        before,
        "L-2: a save of unchanged bytes rebound the path"
    );

    rig.write("doc.txt", b"changed bytes", None).await;
    assert_ne!(
        rig.bound("doc.txt"),
        before,
        "control: a save of changed bytes rebinds"
    );
}

/// L-2 on `read`: re-reading a file whose disk time moved and whose bytes did
/// not binds nothing. Control: an edit on disk rebinds at the next read.
#[tokio::test]
async fn a_reread_of_unchanged_bytes_rebinds_nothing() {
    let rig = Rig::new().await;
    std::fs::write(rig.tmp.path().join("a.txt"), b"on disk").unwrap();
    rig.set_mtime("a.txt", 1_600_000_000);
    rig.read("a.txt").await;
    let before = rig.bound("a.txt");

    rig.set_mtime("a.txt", 1_600_000_500);
    rig.read("a.txt").await;
    assert_eq!(
        rig.bound("a.txt"),
        before,
        "L-2: a re-read of unchanged bytes rebound the path"
    );

    std::fs::write(rig.tmp.path().join("a.txt"), b"edited on disk").unwrap();
    rig.read("a.txt").await;
    assert_ne!(rig.bound("a.txt"), before, "control: edited bytes rebind");
}

/// ⛔ **F-3's comparison chunks with the bound blob's OWN parameters.** The
/// bound record names a blob chunked at 64 KiB (another peer's default); this
/// peer's 1 MiB default makes a different blob of the same bytes (asserted,
/// so the row cannot pass by coincidence). A read of those bytes rebinds
/// nothing. Control: one changed byte rebinds.
#[tokio::test]
async fn unchanged_is_judged_under_the_bound_blobs_chunking_not_the_local_default() {
    let rig = Rig::new().await;
    let mut raw = Vec::with_capacity(512 * 1024);
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    while raw.len() < 512 * 1024 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        raw.push((x >> 24) as u8);
    }
    let other = create_blob_fastcdc(&rig.cs, &raw, CONTENT_MIN_CHUNK_SIZE as usize).unwrap();
    assert_ne!(
        blob_hash_of(&raw, CONTENT_CHUNKING_FASTCDC, 1024 * 1024).unwrap(),
        other,
        "fixture: the local default makes another blob of the same bytes"
    );
    std::fs::write(rig.tmp.path().join("big.bin"), &raw).unwrap();
    let record = AppFileData {
        content: other,
        size: raw.len() as u64,
        media_type: None,
        modified_at: Some(1),
    }
    .to_entity()
    .unwrap();
    let planted = rig.cs.put(record).unwrap();
    rig.li.set(&Rig::qualified("big.bin"), planted);

    rig.read("big.bin").await;
    assert_eq!(
        rig.bound("big.bin"),
        planted,
        "L-2: the same bytes were compared at the local default and rebound"
    );

    raw[1000] ^= 0xFF;
    std::fs::write(rig.tmp.path().join("big.bin"), &raw).unwrap();
    rig.read("big.bin").await;
    assert_ne!(
        rig.bound("big.bin"),
        planted,
        "control: changed bytes rebind"
    );
}

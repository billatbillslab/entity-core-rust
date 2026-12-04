//! ⛔ **A listing that cannot wait answers a cold body as ABSENT** (arch
//! `ANALYSIS-2026-11-19-f` F-3, routed as G-20c-2). `StoreAccess::list_entities`
//! is synchronous: it reads each body through `body_copy::read_held`, which is
//! `None` *"for this frame while it is read"*, and drops the entry. After a
//! browser boot every body is cold, so the worker host's subscription snapshot
//! (`build_initial_snapshot`) seeded a mirror that lacked held entities, and
//! `WorkerProxy::cache_slots` then reported them absent — the default-overwrite
//! browser-rust's AP96 guard exists to stop.
//!
//! Two rows. (1) The SDK half, behaviourally: over a store whose cold bodies
//! wait, the synchronous listing drops the entry and `list_entities_async`
//! keeps it. (2) ⚠ **The host half is a grep**, because the worker host is
//! wasm32-only and its subscribe needs a Worker global no lane provides: the
//! set of non-test sources calling the synchronous `list_entities` is closed
//! here, each with the reason it is not a snapshot a mirror trusts; the host
//! is not in it. A new caller owes a line here, or calls the awaited form.

#![cfg(not(target_arch = "wasm32"))]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use entity_entity::Entity;
use entity_sdk::PeerContextBuilder;
use entity_store::testing::ColdBodiesStore;

/// Non-test sources allowed to call the synchronous `list_entities`, and why.
const SYNC_CALLERS: &[(&str, &str)] = &[(
    "bindings/godot/src/peer_node.rs",
    "a native peer (memory or SQLite), whose bodies answer at once; no mirror \
     is seeded from it",
)];

#[tokio::test(flavor = "current_thread")]
async fn the_awaited_listing_keeps_a_cold_body_the_synchronous_one_drops() {
    let store = Arc::new(ColdBodiesStore::new());
    let ctx = PeerContextBuilder::new()
        .generate_keypair()
        .content_store(store.clone())
        .build()
        .expect("peer");
    let prefix = format!("/{}/app/snapshot/", ctx.peer_id());
    let e = Entity::new(
        "app/snapshot/item",
        entity_ecf::to_ecf(&entity_ecf::text("cold after a boot")),
    )
    .unwrap();
    ctx.store()
        .put_async(&format!("{prefix}x"), e.clone())
        .await
        .unwrap();
    store.make_all_cold();
    store.set_loads_wait_once(true);

    assert!(
        ctx.store().list_entities(&prefix).is_empty(),
        "control: the synchronous listing drops a body still being read"
    );
    store.set_loads_wait_once(true);
    let listed = ctx
        .store()
        .list_entities_async(&prefix)
        .await
        .expect("listing");
    assert_eq!(
        listed,
        vec![(format!("{prefix}x"), e)],
        "the awaited listing dropped a held, cold entity"
    );
}

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            let name = path.file_name().unwrap().to_string_lossy();
            if name != "target" && name != "tests" && !name.starts_with('.') {
                sources(&path, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// How many calls of `.list_entities(..)` in `text` are NOT awaited. The
/// text is the file with `//` comments and every whitespace removed, so the
/// match survives `rustfmt` splitting a chain across lines.
fn sync_calls(text: &str) -> (usize, usize) {
    let flat: String = text
        .lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let (mut sync, mut awaited) = (0, 0);
    let needle = ".list_entities(";
    let mut rest = flat.as_str();
    while let Some(i) = rest.find(needle) {
        let after = &rest[i + needle.len()..];
        let close = after.find(')').unwrap_or(after.len());
        if after[close..].starts_with(").await") {
            awaited += 1;
        } else {
            sync += 1;
        }
        rest = &after[close..];
    }
    (sync, awaited)
}

#[test]
fn the_synchronous_listing_has_a_closed_set_of_callers_and_the_worker_snapshot_is_not_one() {
    let root = workspace();
    let mut files = Vec::new();
    for top in ["bindings", "core", "extensions", "cmd"] {
        if root.join(top).is_dir() {
            sources(&root.join(top), &mut files);
        }
    }
    let mut found = Vec::new();
    let mut awaited_total = 0;
    for file in &files {
        let rel = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .to_string();
        let (sync, awaited) = sync_calls(&std::fs::read_to_string(file).unwrap());
        awaited_total += awaited;
        if sync > 0 {
            found.push(rel);
        }
    }
    found.sort();
    // Positive control: the scan sees the awaited shape (the SDK's owned
    // listings, `OwnedReads::list_entities(..).await`).
    assert!(
        awaited_total >= 2,
        "the scan found {awaited_total} awaited listings: it no longer sees the shape"
    );
    let allowed: Vec<String> = SYNC_CALLERS.iter().map(|(p, _)| p.to_string()).collect();
    assert_eq!(
        found, allowed,
        "a synchronous `list_entities` caller is not on the closed list: it answers a \
         cold body as absent. Call `list_entities_async`, or add the file with the \
         reason it is not a snapshot anyone trusts"
    );
    let host = std::fs::read_to_string(root.join("bindings/wasm-worker-host/src/lib.rs")).unwrap();
    assert!(
        host.contains(".list_entities_async("),
        "the worker snapshot no longer reads through the awaited listing"
    );
}

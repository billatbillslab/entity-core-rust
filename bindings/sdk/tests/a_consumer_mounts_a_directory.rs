//! **A consumer puts a directory on a peer through the SDK** —
//! `PeerContext::{add_local_root, start_local_watcher}`.
//!
//! ## Why these verbs exist
//!
//! `entity-sdk` declared a `local-files` feature — a 1:1 pass-through to
//! `entity-peer/local-files`, sitting in the manifest beside `inbox`, `query`
//! and `revision` — and carried **no local-files surface at all**. So a
//! consumer could turn the extension on through the SDK and still have no road
//! to it: the handler is `Arc<LocalFilesHandler>` behind
//! `Peer::local_files_handler()`, which is the kernel road, gated by
//! `kernel-access` and explicitly not for production consumers.
//!
//! Found building `entity-browser-rust`'s desktop backend (B) through the SDK
//! rather than `PeerBuilder` (`B-124`: *the desktop IS its native peer*). B
//! mounts the person's share folder, so **disk is the whole reason that peer
//! exists** — and the only way to reach it was the one the SDK's own
//! escape-hatch note says to add a verb instead of taking.
//!
//! ## What each row would catch
//!
//! - **the mount** — an `add_local_root` that does not reach the handler.
//!   A mounted root **binds its config entity in the tree**
//!   (`add_root_async`: *"the mapping is then not added, so the in-memory
//!   roots never name a config the tree does not hold"*), so the tree read is
//!   evidence the mount happened rather than evidence the call returned.
//!   Falsified by replacing the body with `Ok(())`: the config entity is
//!   absent.
//! - **the refusal** — an error the verb swallows. Two roots whose prefixes
//!   overlap is the handler's own refusal (`insert_root`), and it must arrive
//!   as an `Err` naming the overlap, not as a silent success. A verb that
//!   `.ok()`s its handler call passes the mount row and reds here.
//! - **the watcher, both ways** — `start_local_watcher` awaits the seed flush,
//!   so after it returns **every file already under the root is bound**: that
//!   makes the positive row deterministic rather than a sleep. And an
//!   unmounted root name must be `Err` — the handler's answer, propagated.
//!
//! ⛔ **What is NOT here, and the reason is the finding:** no
//! `start_reverse_write` verb. `Peer::start_engines` already starts it
//! (`core/peer/src/lib.rs`, the `DOMAIN-LOCAL-FILES §5 reverse write` block,
//! unconditional under the feature — which is in `entity-peer`'s DEFAULT set).
//! Tree → disk is therefore live on any peer with the extension the moment
//! `start_engines` is called, and a verb for it would have been a second
//! reverse writer on one handler. The extension's own
//! `a_tree_write_names_a_hash.rs` covers that direction.

use entity_peer::local_files::RootConfigData;
use entity_sdk::PeerContextBuilder;

const ROOT: &str = "shared";
const PREFIX: &str = "local/files/shared/";

fn cfg(dir: &std::path::Path, prefix: &str) -> RootConfigData {
    RootConfigData {
        prefix: prefix.to_string(),
        filesystem_root: dir.to_string_lossy().into_owned(),
        // The ceiling a connected peer's grant is drawn from, not a
        // permission — the same posture the desktop backend mounts with.
        read_only: false,
        ..Default::default()
    }
}

#[tokio::test]
async fn add_local_root_mounts_a_root_the_tree_then_holds() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let ctx = PeerContextBuilder::new()
        .generate_keypair()
        .build()
        .expect("a peer with the local-files extension");
    ctx.start_engines();

    ctx.add_local_root(ROOT, cfg(dir.path(), PREFIX))
        .await
        .expect("the root mounts");

    let path = format!("/{}/system/config/local/files/{}", ctx.peer_id(), ROOT);
    let entity = ctx.get(&path).await.expect("the config path reads").expect(
        "a mounted root binds its root-config entity in the tree; absent means \
             `add_local_root` never reached the handler",
    );

    assert_eq!(
        entity.entity_type, "local/files/root-config",
        "something else is bound at the root's config path"
    );
}

#[tokio::test]
async fn an_overlapping_prefix_is_refused_through_the_verb() {
    let first = tempfile::tempdir().expect("a temp dir");
    let second = tempfile::tempdir().expect("a second temp dir");
    let ctx = PeerContextBuilder::new()
        .generate_keypair()
        .build()
        .expect("a peer with the local-files extension");
    ctx.start_engines();

    ctx.add_local_root(ROOT, cfg(first.path(), PREFIX))
        .await
        .expect("the first root mounts");

    // The same prefix again under a different name: `insert_root` refuses an
    // overlap, and that refusal is the person's directory not being silently
    // shadowed by another one.
    let refused = ctx
        .add_local_root("other", cfg(second.path(), PREFIX))
        .await
        .expect_err("an overlapping prefix must be refused, not accepted");

    let why = refused.to_string();
    assert!(
        why.contains("overlap"),
        "the handler's own refusal did not survive the verb: {why}"
    );
}

#[tokio::test]
async fn start_local_watcher_seeds_the_tree_from_disk_and_refuses_an_unmounted_root() {
    let dir = tempfile::tempdir().expect("a temp dir");
    std::fs::write(dir.path().join("notes.md"), b"from disk").expect("a file on disk");

    let ctx = PeerContextBuilder::new()
        .generate_keypair()
        .build()
        .expect("a peer with the local-files extension");
    ctx.start_engines();

    // An unmounted name first: the handler refuses, and a verb that dropped
    // the error would pass this with `Ok(())`.
    let refused = ctx
        .start_local_watcher("no-such-root", 20)
        .await
        .expect_err("watching a root that was never mounted must refuse");
    assert!(
        refused.to_string().contains("no-such-root"),
        "the refusal did not name the root asked for: {refused}"
    );

    ctx.add_local_root(ROOT, cfg(dir.path(), PREFIX))
        .await
        .expect("the root mounts");

    // ⭐ Awaited, not slept on: `start_watcher`'s doc — *"the watcher's seed
    // flush — every file already under the root — binds through the pipeline
    // before this returns."*
    ctx.start_local_watcher(ROOT, 20)
        .await
        .expect("the watcher starts on a mounted root");

    let path = format!("/{}/{}notes.md", ctx.peer_id(), PREFIX);
    let entity = ctx.get(&path).await.expect("the file's path reads").expect(
        "the file already on disk was not bound by the seed flush; \
             `start_local_watcher` did not reach the handler",
    );

    // ⭐ **`app/files/file`, not `local/files/file`** — measured here, and the
    // distinction is the convention's: the watcher's flush binds the
    // `APP-CONVENTION-FILES` record (`AppFileData`), while `local/files/file`
    // (`FileData`, the older shape carrying its own `path`) is still accepted
    // on the READ side — `types.rs`'s blob-and-size decode takes either. A
    // consumer reading what a watcher bound wants the app tag.
    assert_eq!(
        entity.entity_type, "app/files/file",
        "the seed flush bound something that is not a file record"
    );
}

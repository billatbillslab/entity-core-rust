//! **Every registered handler's manifest names exactly the operations it
//! implements** (`K-21`, found by `entity-browser-rust`).
//!
//! `bootstrap_handler` writes `system/handler/{pattern}` from an op list, and
//! the extension sites in `PeerBuilder::build` spelled that list by hand beside
//! a handler whose `operations()` already said it. Two drifted with every row
//! green: `system/continuation` advertised no `install` (the only way to put a
//! continuation into a tree) and `system/revision` no `fetch-diff` or `pull`.
//! A consumer reading `discover_handlers` was told those ops did not exist.
//!
//! This walks the registry rather than a list of names, so a handler added
//! later is covered without anyone remembering to add it here.
// Rows build fixtures with the synchronous writes until step 5 deletes them
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeSet;

use entity_crypto::Keypair;
use entity_peer::PeerBuilder;

#[tokio::test]
async fn every_registered_handlers_manifest_lists_exactly_its_operations() {
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x21; 32]))
        .build()
        .expect("peer builds");
    let pid = peer.peer_id().to_string();
    let registry = peer.handler_registry();

    let mut drift = Vec::new();
    let mut checked = 0;
    for pattern in registry.patterns() {
        let handler = registry.get(&pattern).expect("a listed pattern resolves");
        let bare = pattern
            .strip_prefix(&format!("/{pid}/"))
            .unwrap_or(&pattern)
            .to_string();
        let manifest_path = format!("/{pid}/system/handler/{bare}");
        let Some(manifest) = peer.tree().load(&manifest_path).await.unwrap() else {
            drift.push(format!(
                "{bare}: registered, and no manifest at {manifest_path}"
            ));
            continue;
        };
        let advertised = manifest_operations(&manifest.data);
        let implemented: BTreeSet<String> =
            handler.operations().iter().map(|s| s.to_string()).collect();
        if advertised != implemented {
            drift.push(format!(
                "{bare}: manifest lacks {:?}, advertises unimplemented {:?}",
                implemented.difference(&advertised).collect::<Vec<_>>(),
                advertised.difference(&implemented).collect::<Vec<_>>(),
            ));
        }
        checked += 1;
    }
    assert!(
        checked >= 20,
        "walked only {checked} handlers; the build changed shape"
    );
    assert!(
        drift.is_empty(),
        "{} of {checked} drifted:\n{}",
        drift.len(),
        drift.join("\n")
    );
}

fn manifest_operations(data: &[u8]) -> BTreeSet<String> {
    let value: ciborium::Value = ciborium::from_reader(data).expect("manifest decodes");
    let ops = value
        .as_map()
        .expect("manifest is a map")
        .iter()
        .find(|(k, _)| k.as_text() == Some("operations"))
        .map(|(_, v)| v)
        .expect("manifest has operations");
    ops.as_map()
        .expect("operations is a map (§3.12)")
        .iter()
        .filter_map(|(k, _)| k.as_text().map(String::from))
        .collect()
}

/// ⭐ **The two populations are one SET** (`K-21`a, `entity-browser-rust`'s
/// suggestion). The op comparison above only runs where both sides agree a
/// handler exists; a manifest with no handler, or a handler with no manifest,
/// is invisible to it by construction.
///
/// Joined on the manifest's **binding path**, which is the registration path
/// (`GUIDE-EXTENSION-DEVELOPMENT` §4.9), never on its `pattern` field: that
/// field MAY carry an advertisement-only glob (`system/content/*`,
/// `system/type/constraint/*`) the dispatcher does not read (core §6.6).
#[test]
fn every_manifest_names_a_registered_handler_and_every_handler_has_one() {
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x21; 32]))
        .build()
        .expect("peer builds");
    let pid = peer.peer_id().to_string();
    let qualified = format!("/{pid}/");
    let manifest_root = format!("/{pid}/system/handler/");

    let manifests: BTreeSet<String> = peer
        .shared()
        .location_index
        .list(&manifest_root)
        .into_iter()
        .filter_map(|e| e.path.strip_prefix(&manifest_root).map(String::from))
        .collect();
    let registered: BTreeSet<String> = peer
        .handler_registry()
        .patterns()
        .into_iter()
        .map(|p| p.strip_prefix(&qualified).unwrap_or(&p).to_string())
        .collect();

    // Advertised and answered by the session, not the dispatcher: `connect`
    // frames are handled on the connection (§4.7), so no registry entry exists.
    let session_answered: BTreeSet<String> = ["system/protocol/connect".to_string()].into();

    let unregistered: Vec<_> = manifests
        .difference(&registered)
        .filter(|m| !session_answered.contains(*m))
        .collect();
    let unadvertised: Vec<_> = registered.difference(&manifests).collect();
    assert!(
        manifests.len() >= 20,
        "read only {} manifests under {manifest_root}; the walk missed them",
        manifests.len()
    );
    assert!(
        unregistered.is_empty() && unadvertised.is_empty(),
        "of {} manifests and {} handlers: advertised with no handler {unregistered:?}, \
         dispatchable with no manifest {unadvertised:?}",
        manifests.len(),
        registered.len()
    );
    for s in &session_answered {
        assert!(
            manifests.contains(s),
            "{s} is no longer advertised; drop the exception"
        );
    }
}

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

use std::collections::BTreeSet;

use entity_crypto::Keypair;
use entity_peer::PeerBuilder;

#[test]
fn every_registered_handlers_manifest_lists_exactly_its_operations() {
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
        let Some(manifest) = peer.tree().get(&manifest_path) else {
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

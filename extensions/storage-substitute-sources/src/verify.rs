//! Signature + hash verification helpers (§2.4 trust contract).
//!
//! Substitute entries MUST be signed by their `source_peer_id`; unsigned
//! entries are rejected at chain-enumeration time. Hash verification on
//! fetched bytes is the consumer's defense regardless of substrate
//! consultation.

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex, StoreError};
use entity_types::PeerData;

/// Verify a substitute entry's signature against its claimed `source_peer_id`.
///
/// ⛔ **The source's invariant pointer, and the bytes decide** (companion
/// DRAFT 8 items 1, 19; core C §2 item 2). The entity at
/// `/{source_peer_id}/system/signature/{hex(entry)}` is the source's signature
/// over the entry exactly when its bytes verify over `entry_hash` under the
/// source's key, dispatched from its `key_type`. No field is compared.
///
/// This used to scan every peer's pointer for a path ending in the entry's
/// hex, take the FIRST signature naming the source (F159's shape), and verify
/// it Ed25519-only. The consultation carries nothing, so the configuring party
/// keeps the source's signature through `keep` (item 19) and this reads it.
///
/// ⛔ **`Err` when the source's identity, its pointer or the signature at it
/// could not be read** — never *unsigned*: a dropped entry changes which
/// source the chain consults.
pub async fn verify_entry_signature_against(
    entry_hash: &Hash,
    source_peer_id: &Hash,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
) -> Result<bool, StoreError> {
    let Some(source) = content_store
        .load(source_peer_id)
        .await?
        .and_then(|e| PeerData::from_entity(&e).ok())
    else {
        return Ok(false);
    };
    let Some(pid) = source.canonical_peer_id() else {
        return Ok(false);
    };
    Ok(
        entity_handler::load_at_pointer(location_index, content_store, &pid, entry_hash)
            .await?
            .is_some_and(|e| entity_handler::pointer_signature_verifies(&e, entry_hash, &source)),
    )
}

/// Verify a fetched entity's computed `(type, data)` hash matches the
/// requested hash.
///
/// Used after a convention handler returns the fetched entity as its
/// `result` — per §2.2 / §5.1 of the proposal, hash-mismatch discards the
/// entity silently (NOT persisted) and advances to the next chain entry.
///
/// Recomputed under the format `expected` declares (V7 §1.8), never the
/// SHA-256 floor: a floor-only recompute can never equal a SHA-384 hash, so
/// every substitute fetch on a SHA-384 peer was discarded as a mismatch.
pub fn entity_hash_matches(expected: &Hash, entity: &Entity) -> bool {
    Hash::validate(&entity.entity_type, &entity.data, expected).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use entity_hash::{HASH_ALGORITHM_SHA256, HASH_ALGORITHM_SHA384};

    #[test]
    fn a_fetched_entity_matches_under_the_format_its_requested_hash_declares() {
        for format in [HASH_ALGORITHM_SHA256, HASH_ALGORITHM_SHA384] {
            let e = Entity::new_with_format("test/blob", vec![0x41], format).unwrap();
            assert!(
                entity_hash_matches(&e.content_hash, &e),
                "format {format:#04x}"
            );

            let other = Entity::new_with_format("test/blob", vec![0x42], format).unwrap();
            assert!(
                !entity_hash_matches(&e.content_hash, &other),
                "format {format:#04x}"
            );
        }
    }
}

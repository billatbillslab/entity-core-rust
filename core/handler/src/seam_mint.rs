//! ⛔ **A ROOT THIS PEER MINTS NAMES A SEAM ONLY FOR A KEY THE OPERATOR
//! NAMED** — the exactness question, in one spelling (§7 rev 10; `A-R10-1`).
//!
//! §7's seam gate admits a chain whose **root** names a `system/validate/`
//! handler, on the argument that a child is a subset of its parent and so only
//! the root says what this peer issued
//! (`entity_protocol::seam_chain_allowed`). That makes **every root a peer
//! mints part of the gate**, which is `entity-core-go`'s finding from building
//! the clause: it listed every granter construction in its peer code and found
//! five doors, of which `capability:request` was the one all three seats had
//! (`ROUTING-2026-10-10-a` §2.2).
//!
//! The rule is the smallest one that closes them: **an exact-match policy
//! entry is the operator's decision about this party.** The `default` entry
//! names nobody and neither does the §4.4 floor, so neither may carry a seam
//! into a root.
//!
//! ⚠ **This module is the exactness question ALONE, deliberately.** Two richer
//! policy lookups exist and neither is replaced: `extensions/capability`'s
//! `lookup_policy_entry` needs the entry's `grants` as a mint ceiling and its
//! `ttl_ms` as a temporal one and lazily canonicalizes a Base58 entry;
//! `core/peer`'s `lookup_capability_policy` needs the same pair at the
//! handshake. A mint site that needs only *did the operator name this key*
//! would otherwise open-code a third answer — and the failure mode of three
//! spellings is that they agree by coincidence and each reads as correct on
//! its own, which is the class this tree has already paid for twice. ⭐ **A
//! fourth caller takes this one.**

use entity_capability::GrantEntry;
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex};

/// ⛔ **Did the OPERATOR name this key — an exact-match policy entry, never
/// `default`?**
///
/// Both exact forms count, because both are an entry the operator wrote about
/// one key: the canonical hex of the identity-entity hash, and the
/// pre-canonicalization Base58 PeerID form (§3.6 v7.65, the affordance for an
/// operator who pasted a handle before knowing the public key). This reads
/// them; it does not canonicalize, because a predicate is not the place for a
/// write and the two richer lookups do it on their own paths.
///
/// ⚠ **`default` is excluded by construction, not by a flag** — it is simply
/// never one of the two paths consulted. The go-side defect that shape avoids:
/// a lookup returning `exact: true` by default, where a new form inherits the
/// named-key privileges by forgetting to clear it.
pub fn operator_named_key(
    local_peer_id: &str,
    key: &Hash,
    location_index: &dyn LocationIndex,
    content_store: &dyn ContentStore,
) -> bool {
    let entry_at = |segment: &str| -> bool {
        let path = format!("/{}/system/capability/policy/{}", local_peer_id, segment);
        location_index
            .get(&path)
            .and_then(|h| content_store.get(&h))
            .is_some_and(|e| e.entity_type == entity_types::TYPE_CAP_POLICY_ENTRY)
    };
    if entry_at(&key.to_hex()) {
        return true;
    }
    // The Base58 form, derived from the key's own `system/peer` entity per §1.5
    // — a pure function of `(public_key, key_type)`. Absent or not a peer
    // entity: there is no Base58 form to look for, which is not a match.
    let Some(b58) = content_store
        .get(key)
        .filter(|e| e.entity_type == entity_crypto::TYPE_PEER)
        .and_then(|e| entity_types::PeerData::from_entity(&e).ok())
        .and_then(|d| d.canonical_peer_id())
    else {
        return false;
    };
    entry_at(&b58)
}

/// The grants a root this peer mints may carry for `parties` — unchanged when
/// every party is one the operator named (or this peer itself), and with every
/// `system/validate/` handler name stripped otherwise.
///
/// ⛔ **EVERY party, which is why this takes a slice.** A role-derived root has
/// two: the key whose authority wrote the grants (the definition's author) and
/// the key that will hold them (the assignee). Checking only the holder lets a
/// stranger's role definition smuggle a seam name into an operator-named key's
/// token; checking only the author lets a named administrator hand one to
/// anybody. The conjunction is what `entity-core-go` built for its role door,
/// and the two questions are genuinely different.
///
/// ⚠ **An entry stripped to nothing is DROPPED, not emptied** — see
/// `entity_capability::without_seam_names`. A role naming only a seam
/// therefore derives a token that grants nothing, which is a valid, present
/// grant covering nothing (§6.8) and is the same outcome as go's. It is logged
/// at the call site rather than refused, because the other assignees of the
/// same cascade are unaffected.
pub fn grants_for_minted_root(
    local_peer_id: &str,
    local_identity: &Hash,
    parties: &[Hash],
    grants: Vec<GrantEntry>,
    location_index: &dyn LocationIndex,
    content_store: &dyn ContentStore,
) -> Vec<GrantEntry> {
    let all_named = parties.iter().all(|p| {
        p == local_identity || operator_named_key(local_peer_id, p, location_index, content_store)
    });
    if all_named {
        grants
    } else {
        entity_capability::without_seam_names(grants)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entity_capability::{IdScope, PathScope};
    use entity_crypto::Keypair;
    use entity_ecf::{text, to_ecf, Value};
    use entity_entity::Entity;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

    const PEER: &str = "2Kpeer";

    fn seam_grant() -> Vec<GrantEntry> {
        vec![
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/query".into()]),
                resources: PathScope::new(vec!["/*/*".into()]),
                operations: IdScope::all(),
                peers: None,
                constraints: None,
                allowances: None,
            },
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/validate/clock".into()]),
                resources: PathScope::new(vec!["/*/*".into()]),
                operations: IdScope::all(),
                peers: None,
                constraints: None,
                allowances: None,
            },
        ]
    }

    fn bind_entry(li: &MemoryLocationIndex, cs: &MemoryContentStore, segment: &str) {
        let entity = Entity::new(
            entity_types::TYPE_CAP_POLICY_ENTRY,
            to_ecf(&Value::Map(vec![(text("peer_pattern"), text(segment))])),
        )
        .unwrap();
        let h = cs.put(entity).unwrap();
        li.set(
            &format!("/{}/system/capability/policy/{}", PEER, segment),
            h,
        );
    }

    fn key_in(cs: &MemoryContentStore, seed: u8) -> Hash {
        let id = Keypair::from_seed([seed; 32]).peer_entity().unwrap();
        let h = id.content_hash;
        cs.put(id).unwrap();
        h
    }

    fn names_seam(grants: &[GrantEntry]) -> bool {
        grants.iter().any(|g| {
            g.handlers
                .include
                .iter()
                .any(|p| p.starts_with(entity_capability::SEAMS_PREFIX))
        })
    }

    /// ⛔ **`default` is not a name.** The row that says the predicate reads
    /// the two exact forms and nothing else — a peer with a `default` entry is
    /// every open-access peer, so a lookup that fell through to it would make
    /// the strip unreachable in exactly the posture the seams run in.
    #[test]
    fn a_default_entry_names_nobody() {
        let cs = MemoryContentStore::new();
        let li = MemoryLocationIndex::new();
        let key = key_in(&cs, 0x11);
        bind_entry(&li, &cs, "default");
        assert!(!operator_named_key(PEER, &key, &li, &cs));
        assert!(!names_seam(&grants_for_minted_root(
            PEER,
            &key_in(&cs, 0x99),
            &[key],
            seam_grant(),
            &li,
            &cs
        )));
    }

    /// Both exact forms are the operator naming one key.
    #[test]
    fn either_exact_form_is_the_operator_naming_the_key() {
        let cs = MemoryContentStore::new();
        let li = MemoryLocationIndex::new();
        let hex_key = key_in(&cs, 0x21);
        bind_entry(&li, &cs, &hex_key.to_hex());
        assert!(operator_named_key(PEER, &hex_key, &li, &cs));

        let b58_key = key_in(&cs, 0x22);
        let b58 = entity_types::PeerData::from_entity(&cs.get(&b58_key).unwrap())
            .unwrap()
            .canonical_peer_id()
            .unwrap();
        bind_entry(&li, &cs, &b58);
        assert!(
            operator_named_key(PEER, &b58_key, &li, &cs),
            "§3.6 v7.65: an operator may name a key by its Base58 PeerID before \
             the public key is known, and that entry is still the operator naming it"
        );
    }

    /// ⛔ **The conjunction: one unnamed party strips.** The discriminating
    /// pair — both named keeps the seam, one of the two unnamed drops it —
    /// because a row driving only the all-named case passes for a predicate
    /// that never strips, and a row driving only the none-named case passes
    /// for one that always does.
    #[test]
    fn one_unnamed_party_is_enough_to_strip() {
        let cs = MemoryContentStore::new();
        let li = MemoryLocationIndex::new();
        let me = key_in(&cs, 0x30);
        let named = key_in(&cs, 0x31);
        let stranger = key_in(&cs, 0x32);
        bind_entry(&li, &cs, &named.to_hex());

        assert!(names_seam(&grants_for_minted_root(
            PEER,
            &me,
            &[named, me],
            seam_grant(),
            &li,
            &cs
        )));
        assert!(!names_seam(&grants_for_minted_root(
            PEER,
            &me,
            &[named, stranger],
            seam_grant(),
            &li,
            &cs
        )));
        let stripped =
            grants_for_minted_root(PEER, &me, &[stranger, stranger], seam_grant(), &li, &cs);
        assert_eq!(
            stripped.len(),
            1,
            "the strip is per-NAME: the ordinary entry survives and only the \
             seam-only entry is dropped"
        );
    }
}

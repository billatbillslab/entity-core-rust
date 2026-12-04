//! `system/capability` — the pure parts an application composes a
//! **withdrawal** from (`entity-browser-rust` `B-164`).
//!
//! ## Why a withdrawal is two operations
//!
//! Narrowing a policy entry (`configure`) ends nothing already issued. A token
//! minted under the old entry is honoured until it expires — `request` step 4:
//! *the entry's `ttl_ms` is the withdrawal latency for tokens already issued* —
//! and a handshake token's lifetime is its entry's `ttl_ms`, or none (§4.4), so
//! without one it is honoured indefinitely. Ending it is `revoke`: one marker per token, after which the
//! handshake and `connect:renew` refuse to hand that token back and mint fresh
//! under the policy as it now stands.
//!
//! **What to revoke is the caller's decision**, because only the caller knows
//! which grants it withdrew. Revoking every token a grantee holds would end
//! authority some other mechanism (ROLE, a delegation, a second share) gave
//! them. So this module supplies the rule, not the sweep:
//! [`carries_withdrawn_authority`] — and the dispatches stay the caller's, so
//! the same code runs on every arm: `system/tree:get` on [`issued_prefix`]
//! (decoded by [`crate::sdk::decode_tree_listing`]), `system/tree:get` per
//! record, then `system/capability:revoke` with [`revoke_params`], presenting
//! the capability at [`owner_capability_path`].
//!
//! ⛔ **Read the issued records through the TREE, not `system/query`.** The
//! tree listing scans the location index to the end and answers `500` on a
//! failed read; `query:find` answers from secondary indexes. A revocation
//! sweep that misses a token because an index was cold is a grant that
//! outlives its withdrawal and reports success.

use entity_capability::{advertisement_covers, CapabilityToken, GrantEntry};
use entity_entity::Entity;
use entity_hash::Hash;

use crate::SdkError;

pub use entity_hash::ISSUED_PREFIX;

/// `/{local_peer_id}/system/capability/issued/` — where every root this peer
/// signed is recorded before it leaves the peer (-K §5.1). A listing of it is
/// the population a withdrawal sweeps.
pub fn issued_prefix(local_peer_id: &str) -> String {
    format!("/{local_peer_id}/{ISSUED_PREFIX}")
}

/// `/{local_peer_id}/system/sdk/owner-self-cap` — where the SDK keeps this
/// peer's owner capability. **`revoke` needs it PRESENTED**: its resource is
/// the marker it writes, checked against the caller's own grant (§6.8 row 1,
/// S-7), and a plain local dispatch carries no principal, so it answers `403`.
/// Read it by dispatch (`system/tree:get`) and pass it as
/// `ExecuteOptions::capability`, which is the same on every arm.
pub fn owner_capability_path(local_peer_id: &str) -> String {
    format!("/{local_peer_id}/{}", crate::sdk::OWNER_SELF_CAP_PATH)
}

/// `system/capability:revoke`'s params: `{token, reason?}`.
pub fn revoke_params(token: &Hash, reason: Option<&str>) -> Result<Entity, SdkError> {
    let mut map = vec![(
        ciborium::Value::Text("token".into()),
        ciborium::Value::Bytes(token.to_bytes().to_vec()),
    )];
    if let Some(reason) = reason {
        map.push((
            ciborium::Value::Text("reason".into()),
            ciborium::Value::Text(reason.into()),
        ));
    }
    let data = entity_ecf::to_ecf(&ciborium::Value::Map(map));
    Entity::new(entity_types::TYPE_CAP_REVOKE_REQUEST, data)
        .map_err(|e| SdkError::HandlerError(format!("revoke params: {e}")))
}

/// Is `token` still something a holder can spend here — a root (`parent:
/// None`, which is what an issuance record holds) that has not expired at
/// `now_ms`? An expired token needs no marker: nothing honours it.
pub fn is_live_root(token: &CapabilityToken, now_ms: u64) -> bool {
    token.parent.is_none() && token.expires_at.is_none_or(|at| at > now_ms)
}

/// ⭐ **The withdrawal rule.** Does `token` carry authority that was
/// `withdrawn` and that the entry as it now stands (`kept`) does not give?
///
/// A grant of the token counts as withdrawn authority when some single
/// `withdrawn` entry covers it **and** no `kept` entry does — the same
/// four-axis relation the handshake's advertisement filter uses to decide what
/// a policy entry contributes ([`advertisement_covers`]), so a token minted
/// from an entry (identical grants) and one `request`ed from it (attenuated
/// grants) are both found.
///
/// ⚠ **`true` means revoke, and a revoke takes the whole token**, including
/// what the holder still has a right to. That is recoverable by design: after
/// the marker, `connect:renew` mints what policy gives *now*. A token none of
/// whose grants were withdrawn is never touched, which is the line between a
/// withdrawal and *"revoke everything they hold"*.
pub fn carries_withdrawn_authority(
    token: &CapabilityToken,
    withdrawn: &[GrantEntry],
    kept: &[GrantEntry],
    local_peer_id: &str,
) -> bool {
    !withdrawn.is_empty()
        && token.grants.iter().any(|g| {
            advertisement_covers(withdrawn, g, local_peer_id)
                && !advertisement_covers(kept, g, local_peer_id)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use entity_capability::{Granter, PathScope};

    const PID: &str = "local";

    fn grant(handler: &str, resource: &str) -> GrantEntry {
        GrantEntry {
            readable: true,
            handlers: PathScope::new(vec![handler.into()]),
            resources: PathScope::new(vec![resource.into()]),
            operations: entity_capability::IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }
    }

    fn token(
        grants: Vec<GrantEntry>,
        parent: Option<Hash>,
        expires_at: Option<u64>,
    ) -> CapabilityToken {
        CapabilityToken {
            grants,
            granter: Granter::Single(Hash::zero()),
            grantee: Hash::zero(),
            parent,
            minted_under: None,
            created_at: 0,
            expires_at,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
    }

    #[test]
    fn a_token_minted_from_a_withdrawn_grant_is_found() {
        let holiday = grant("system/tree", "/local/files/holiday/*");
        let t = token(vec![holiday.clone()], None, None);
        assert!(carries_withdrawn_authority(&t, &[holiday], &[], PID));
    }

    #[test]
    fn a_token_whose_grant_is_still_given_is_not_touched() {
        let work = grant("system/tree", "/local/files/work/*");
        let t = token(vec![work.clone()], None, None);
        assert!(
            !carries_withdrawn_authority(
                &t,
                std::slice::from_ref(&work),
                std::slice::from_ref(&work),
                PID
            ),
            "a grant the entry still gives is not withdrawn authority"
        );
    }

    #[test]
    fn a_token_carrying_none_of_the_withdrawn_grants_is_not_touched() {
        let holiday = grant("system/tree", "/local/files/holiday/*");
        let work = grant("system/tree", "/local/files/work/*");
        let t = token(vec![work], None, None);
        assert!(
            !carries_withdrawn_authority(&t, &[holiday], &[], PID),
            "a withdrawal is not *revoke everything they hold*"
        );
    }

    #[test]
    fn an_attenuated_grant_under_a_withdrawn_one_is_found() {
        let holiday = grant("system/tree", "/local/files/holiday/*");
        let one_file = grant("system/tree", "/local/files/holiday/notes.md");
        let t = token(vec![one_file], None, None);
        assert!(
            carries_withdrawn_authority(&t, &[holiday], &[], PID),
            "a token `request`ed from the entry is narrower than it and still ends with it"
        );
    }

    #[test]
    fn nothing_withdrawn_revokes_nothing() {
        let t = token(vec![grant("system/tree", "/local/*")], None, None);
        assert!(!carries_withdrawn_authority(&t, &[], &[], PID));
    }

    #[test]
    fn only_an_unexpired_root_is_live() {
        assert!(is_live_root(&token(vec![], None, None), 10));
        assert!(is_live_root(&token(vec![], None, Some(11)), 10));
        assert!(
            !is_live_root(&token(vec![], None, Some(10)), 10),
            "expired at now"
        );
        assert!(
            !is_live_root(&token(vec![], Some(Hash::zero()), None), 10),
            "a child is not recorded"
        );
    }

    #[test]
    fn revoke_params_carry_the_token_and_decode_as_the_handler_reads_them() {
        let h = Hash::compute("test", b"t");
        let e = revoke_params(&h, Some("withdrawn")).unwrap();
        assert_eq!(e.entity_type, entity_types::TYPE_CAP_REVOKE_REQUEST);
        let v: ciborium::Value = ciborium::from_reader(e.data.as_slice()).unwrap();
        let map = v.as_map().unwrap();
        let token = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("token"))
            .unwrap();
        assert_eq!(
            token.1.as_bytes().unwrap().as_slice(),
            h.to_bytes().as_slice()
        );
    }
}

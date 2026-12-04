//! ⛔ **A controller cap is ended by what it was minted under, and this peer
//! can name every one it granted** (IDENTITY repair set §7.9, cut E E-2; core
//! §6.2 CAP-4). Each cap `issue_peer_to_controller_cap` mints is also bound at
//! `system/identity/granted-controller-caps/{hex(link)}/{hex(cap)}` —
//! `…/own/{hex(cap)}` for a record the peer wrote as its own act — where the
//! link is the `minted_under` of the record it was minted from (rule 1). Both
//! cascades read that, never the slots alone (rule 2): §6.4 by grantee
//! ([`IdentityHandler::revoke_peer_to_controller_cap`]), §7.6 item 4 by link,
//! whichever record is bound now ([`IdentityHandler::cascade_peer_config_link`]).
//! Replacing `peer_config` revokes nothing (rule 3). A marked cap leaves the
//! index.
//!
//! ⛔ **This walked `peer-to-controller/` and matched caps to the CURRENT
//! record by field** (cut D D-4). A later configure binds over the slot, so a
//! replaced record's cap was never found: P1 configures (K1), P2 configures
//! (K1′ over K1), P1 is revoked, and K1 stood forever with no `expires_at` —
//! py's measured escape, live here (`r79_a_replaced_records_cap_…`).
//!
//! The trigger is a revocation marker bound in this peer's namespace: the
//! presented chain is rooted here (core §5.5 *Root trust*), so every marker
//! that can end a link is bound here. Expiry needs no cascade: each cap
//! expires no later than its record, and the record no later than its link.
//! A store does not drop unheld content, so a replaced record's link still
//! resolves from the content store and is judged, not presumed revoked (go
//! `-09-g` §2's over-revocation warning, from the storage side).

use std::sync::Arc;

use entity_capability::CapabilityToken;
use entity_hash::Hash;
use entity_store::{CascadeHalt, ExecutionContext, SyncTreeHook, TreeChangeEvent};

use crate::handler::IdentityHandler;

/// Rule 1's index: one binding per granted, unmarked controller cap.
const GRANTED_PREFIX: &str = "system/identity/granted-controller-caps/";
/// The link segment of a cap minted from a record the peer wrote as its own act.
const OWN_SEGMENT: &str = "own";

/// One entry of rule 1's index.
pub(crate) struct GrantedCap {
    path: String,
    /// The `minted_under` of the record the cap was minted from; `None` for
    /// the peer's own record.
    pub(crate) link: Option<Hash>,
    pub(crate) cap: Hash,
}

fn parse_hex_hash(seg: &str) -> Option<Hash> {
    if !seg.len().is_multiple_of(2) || !seg.is_ascii() {
        return None;
    }
    let bytes = (0..seg.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&seg[i..i + 2], 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    Hash::from_bytes(&bytes).ok()
}

impl IdentityHandler {
    /// Where rule 1 names `cap`, minted under `link`.
    pub(crate) fn granted_cap_path(&self, link: Option<&Hash>, cap: &Hash) -> String {
        let link = link.map_or_else(|| OWN_SEGMENT.to_string(), entity_attestation::hex_segment);
        self.qualify(&format!(
            "{GRANTED_PREFIX}{link}/{}",
            entity_attestation::hex_segment(cap)
        ))
    }

    /// Every controller cap this peer granted and has not marked (rule 1).
    pub(crate) fn granted_controller_caps(&self) -> Vec<GrantedCap> {
        let prefix = self.qualify(GRANTED_PREFIX);
        self.location_index
            .list(&prefix)
            .into_iter()
            .filter_map(|entry| {
                let seg = entry.path.strip_prefix(&prefix)?.split('/').next()?;
                let link = match seg {
                    OWN_SEGMENT => None,
                    hex => Some(parse_hex_hash(hex)?),
                };
                Some(GrantedCap {
                    path: entry.path.clone(),
                    link,
                    cap: entry.hash,
                })
            })
            .collect()
    }

    /// Is `cap` revoked by a marker in this namespace?
    pub(crate) fn cap_marked(&self, cap: &Hash) -> bool {
        self.location_index
            .get(&entity_hash::revocation_marker_path(
                &self.local_peer_id,
                cap,
            ))
            .is_some()
    }

    /// The grantee of an indexed cap, read from the token.
    // step 4: under the §6.4 / §7.6 item 4 cascade, which the arrival pass
    // and `PeerConfigLinkCascade` (a `SyncTreeHook`) run synchronously.
    // ⚠ A cap that fails to read has no grantee here and is not marked by the
    // grantee walk until this read can wait and refuse.
    #[allow(clippy::disallowed_methods)]
    pub(crate) fn granted_cap_grantee(&self, g: &GrantedCap) -> Option<Hash> {
        self.content_store
            .get(&g.cap)
            .and_then(|e| CapabilityToken::from_entity(&e).ok())
            .map(|t| t.grantee)
    }

    /// Mark `cap` (S-7: a marker, never an unbind alone) unless it already is.
    /// **This peer is the revoker** (rev 8 R-h): the cascade is its own.
    pub(crate) fn mark_controller_cap(&self, cap: &Hash) {
        if self.cap_marked(cap) {
            return;
        }
        entity_handler::write_revocation_marker(
            &self.local_peer_id,
            cap,
            self.identity_hash,
            entity_handler::earliest_chain_expiry(cap, self.content_store.as_ref()),
            web_time::SystemTime::now()
                .duration_since(web_time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            self.content_store.as_ref(),
            self.location_index.as_ref(),
        );
    }

    /// Mark an indexed cap; a marked entry leaves the index.
    pub(crate) fn retire_granted_cap(&self, g: &GrantedCap) {
        self.mark_controller_cap(&g.cap);
        self.location_index.remove(&g.path);
    }

    /// ⛔ **§7.6 item 4 by link, through rule 1's index, to a fixed point**
    /// (§7.9 rule 2). Every indexed cap whose link no longer holds — revoked,
    /// below a revoked link, or unresolvable (core §5.1, §5.5) — is marked,
    /// whichever record is bound now. A marker written here can end another
    /// entry's link (a record minted under a controller cap), so the pass
    /// repeats until it marks nothing; it does not rely on the hook re-entering.
    pub(crate) fn cascade_peer_config_link(&self) {
        let view = entity_protocol::DurableRevocationView {
            local_peer_id: &self.local_peer_id,
            content_store: self.content_store.as_ref(),
            location_index: self.location_index.as_ref(),
        };
        loop {
            let mut marked = false;
            for g in self.granted_controller_caps() {
                if self.cap_marked(&g.cap) {
                    self.location_index.remove(&g.path);
                    continue;
                }
                let Some(link) = g.link else { continue };
                if entity_protocol::stored_authority_live(None, Some(link), &view) {
                    continue;
                }
                self.retire_granted_cap(&g);
                marked = true;
            }
            if !marked {
                return;
            }
        }
    }
}

/// The tree hook that runs [`IdentityHandler::cascade_peer_config_link`] on a
/// revocation marker bound in this peer's namespace. Every other write
/// returns on a string prefix test, before any read (the hot-path rule).
pub struct PeerConfigLinkCascade {
    identity: Arc<IdentityHandler>,
    revocations: String,
    pattern: String,
}

impl PeerConfigLinkCascade {
    pub fn new(identity: Arc<IdentityHandler>) -> Self {
        let revocations = identity.qualify(entity_hash::REVOCATIONS_PREFIX);
        let pattern = identity.qualify("system/identity");
        Self {
            identity,
            revocations,
            pattern,
        }
    }
}

impl SyncTreeHook for PeerConfigLinkCascade {
    fn on_tree_change(
        &self,
        event: &TreeChangeEvent,
        _ctx: &mut ExecutionContext,
    ) -> Result<(), CascadeHalt> {
        if event.new_hash.is_some() && event.path.starts_with(&self.revocations) {
            self.identity.cascade_peer_config_link();
        }
        Ok(())
    }

    fn name(&self) -> &str {
        "identity/peer-config-link-cascade"
    }

    fn handler_pattern(&self) -> &str {
        &self.pattern
    }
}

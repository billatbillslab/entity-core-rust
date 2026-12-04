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
use entity_store::{
    CascadeHalt, ExecutionContext, PipelineFuture, StoreError, SyncTreeHook, TreeChangeEvent,
};

use crate::handler::IdentityHandler;
use crate::road::{on_the_sync_road, Road, Unfinished};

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
    /// ⛔ **A listing that fails is an `Err`, never an empty index**: read as
    /// empty, every cascade below marked nothing and reported done.
    pub(crate) async fn granted_controller_caps_on(
        &self,
        road: Road,
    ) -> Result<Vec<GrantedCap>, StoreError> {
        let prefix = self.qualify(GRANTED_PREFIX);
        let entries = self.listing_on(road, &prefix).await?;
        Ok(entries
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
            .collect())
    }

    /// Is `cap` revoked by a marker in this namespace?
    pub(crate) async fn cap_marked_on(&self, road: Road, cap: &Hash) -> Result<bool, StoreError> {
        let path = entity_hash::revocation_marker_path(&self.local_peer_id, cap);
        Ok(self.binding_on(road, &path).await?.is_some())
    }

    /// The grantee of an indexed cap, read from the token. `Ok(None)` for a
    /// cap not held or not a token; ⛔ **`Err` for one held and unreadable**
    /// — the grantee walk cannot tell whether it is the revoked key's, so the
    /// sweep reports it rather than passing it by (§6.7.6 item 3).
    pub(crate) async fn granted_cap_grantee_on(
        &self,
        road: Road,
        cap: &Hash,
    ) -> Result<Option<Hash>, StoreError> {
        Ok(self
            .body_on(road, cap)
            .await?
            .and_then(|e| CapabilityToken::from_entity(&e).ok())
            .map(|t| t.grantee))
    }

    /// Mark `cap` (S-7: a marker, never an unbind alone), idempotently.
    /// **This peer is the revoker** (rev 8 R-h): the cascade is its own.
    /// `Err` is a marker that did not land: the cap is NOT revoked.
    pub(crate) async fn mark_controller_cap_on(
        &self,
        road: Road,
        cap: &Hash,
    ) -> Result<(), StoreError> {
        let pipeline = self.pipeline_on(road);
        entity_handler::write_revocation_marker_async(
            &self.local_peer_id,
            cap,
            self.identity_hash,
            self.marker_expiry_on(road, cap).await,
            web_time::SystemTime::now()
                .duration_since(web_time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            self.content_store.as_ref(),
            pipeline.as_ref(),
        )
        .await
    }

    /// The marker's `expires_at`: the earliest on `cap`'s chain. ⚠ **A link
    /// that cannot be read gives `None` — a PERMANENT marker**, the direction
    /// `write_revocation_marker` documents as safe (a marker that expires too
    /// early resurrects the cap); refusing to mark would leave it live.
    // step 5: calls a synchronous form (K-63).
    #[allow(clippy::disallowed_methods)]
    async fn marker_expiry_on(&self, road: Road, cap: &Hash) -> Option<u64> {
        match road {
            Road::Awaited => {
                entity_handler::load_earliest_chain_expiry(cap, self.content_store.as_ref())
                    .await
                    .unwrap_or(None)
            }
            Road::Sync => entity_handler::earliest_chain_expiry(cap, self.content_store.as_ref()),
        }
    }

    /// Mark an indexed cap; a marked entry leaves the index — ⛔ **only after
    /// its marker landed**: an unbound unmarked cap is one no sweep finds.
    pub(crate) async fn retire_granted_cap_on(
        &self,
        road: Road,
        g: &GrantedCap,
    ) -> Result<(), StoreError> {
        self.mark_controller_cap_on(road, &g.cap).await?;
        self.unbind_on(road, &g.path).await
    }

    /// ⛔ **§7.6 item 4 by link, through rule 1's index, to a fixed point**
    /// (§7.9 rule 2). Every indexed cap whose link no longer holds — revoked,
    /// below a revoked link, or unresolvable (core §5.1, §5.5) — is marked,
    /// whichever record is bound now. A marker written here can end another
    /// entry's link (a record minted under a controller cap), so the pass
    /// repeats until it marks nothing; it does not rely on the hook re-entering.
    ///
    /// ⛔ **A cap whose state cannot be read is reported, not passed by**
    /// (§6.7.6 item 3; PLAN-2026-11-18-a step 4): every cap that CAN be read
    /// is still judged and marked, and the `Err` names the rest. The index
    /// read was `list` and the marker read `get`, so a failed read was *no
    /// cap* / *not marked*, and the cascade reported success over caps it
    /// never looked at.
    pub(crate) async fn cascade_peer_config_link_on(&self, road: Road) -> Result<(), StoreError> {
        let view = entity_protocol::DurableRevocationView {
            local_peer_id: &self.local_peer_id,
            content_store: self.content_store.as_ref(),
            location_index: self.location_index.as_ref(),
        };
        let mut unfinished = Unfinished::default();
        loop {
            let granted = match self.granted_controller_caps_on(road).await {
                Ok(g) => g,
                Err(e) => {
                    unfinished.note("the granted-controller-cap index", e);
                    break;
                }
            };
            let mut marked = false;
            for g in granted {
                match self.cap_marked_on(road, &g.cap).await {
                    Ok(true) => {
                        if let Err(e) = self.unbind_on(road, &g.path).await {
                            unfinished.note(format!("unindexing marked cap {}", g.cap), e);
                        }
                        continue;
                    }
                    Ok(false) => {}
                    Err(e) => {
                        unfinished.note(format!("whether cap {} is marked", g.cap), e);
                        continue;
                    }
                }
                let Some(link) = g.link else { continue };
                if entity_protocol::stored_authority_live(None, Some(link), &view) {
                    continue;
                }
                match self.retire_granted_cap_on(road, &g).await {
                    Ok(()) => marked = true,
                    Err(e) => unfinished.note(format!("the marker for cap {}", g.cap), e),
                }
            }
            if !marked {
                break;
            }
        }
        unfinished.finish("identity: the §7.6 item 4 cascade")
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

impl PeerConfigLinkCascade {
    /// A revocation marker bound in this peer's namespace: the one write the
    /// cascade answers. A string test, before any read (the hot-path rule).
    fn fires(&self, event: &TreeChangeEvent) -> bool {
        event.new_hash.is_some() && event.path.starts_with(&self.revocations)
    }
}

/// A cascade that could not read what it sweeps: an ERRORED halt, so the
/// write that fired it answers `207` naming this consumer (§2.7A), never `Ok`.
/// The binding stays (a halt never reverses one).
fn cascade_halt(e: &StoreError) -> CascadeHalt {
    let (status, code) = entity_handler::store_refusal(e);
    CascadeHalt {
        consumer_name: CONSUMER.to_string(),
        error_code: status,
        wire_code: code.to_string(),
        error_message: e.to_string(),
        is_error: true,
    }
}

const CONSUMER: &str = "identity/peer-config-link-cascade";

impl SyncTreeHook for PeerConfigLinkCascade {
    // step 5 deletes: the synchronous form, for the synchronous write road.
    fn on_tree_change(
        &self,
        event: &TreeChangeEvent,
        _ctx: &mut ExecutionContext,
    ) -> Result<(), CascadeHalt> {
        if !self.fires(event) {
            return Ok(());
        }
        on_the_sync_road(self.identity.cascade_peer_config_link_on(Road::Sync))
            .map_err(|e| cascade_halt(&e))
    }

    /// ⛔ **The awaited form reads through `scan` / `lookup` / `load` and
    /// marks through the awaited write**; a cap it could not read halts the
    /// write `500 storage_error` naming it, after every readable cap is
    /// marked.
    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        _ctx: &'a mut ExecutionContext,
    ) -> PipelineFuture<'a, Result<(), CascadeHalt>> {
        Box::pin(async move {
            if !self.fires(event) {
                return Ok(());
            }
            self.identity
                .cascade_peer_config_link_on(Road::Awaited)
                .await
                .map_err(|e| cascade_halt(&e))
        })
    }

    fn name(&self) -> &str {
        CONSUMER
    }

    fn handler_pattern(&self) -> &str {
        &self.pattern
    }
}

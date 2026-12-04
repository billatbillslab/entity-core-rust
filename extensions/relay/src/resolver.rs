//! §3.5 inbox-relay resolution seam (the MX-record lookup).
//!
//! The §6.2.1 Mode-F→Mode-S fallback needs to know *where* to store mail for an
//! unreachable destination. §3.5 answers this with a published, signed
//! `system/peer/inbox-relay` declaration served always-on by REGISTRY. Looking
//! it up is a cross-peer resolution that belongs to the wiring layer (REGISTRY
//! integration lives in `core/peer`), so the relay handler depends only on this
//! trait — mirroring Go's `InboxRelayResolver` interface + `NopInboxRelayResolver`
//! default.
//!
//! **Trust:** the declaration is self-certifying (signed by the destination's
//! key, §4). A resolver implementation MUST verify the signature against the
//! destination peer-id before returning it (fail-closed on mismatch) — an
//! untrusted holder cannot redirect a victim's mail. The `Nop` default returns
//! nothing, so the handler takes the default convention or surfaces
//! `no_inbox_relay`.

use std::sync::Arc;

use entity_crypto::{KeyType, PeerId};
use entity_store::{ContentStore, LocationIndex, StoreError};

use crate::data::InboxRelayData;
use crate::inbox_relay_path;

/// Resolves a destination's §3.5 inbox-relay declaration. Implemented over
/// REGISTRY (the always-on home) in `core/peer`; the default is a no-op.
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait InboxRelayResolver: Send + Sync {
    /// Return `destination`'s verified inbox-relay declaration, `Ok(None)` if
    /// it declared none or the declaration does not verify (fail-closed), and
    /// ⛔ **`Err` when this peer could not READ it** — which the caller answers
    /// `500 storage_error`, never by falling back to the default convention:
    /// a fallback on a failed read is mail placed where the destination did
    /// not say (PLAN-2026-11-17-c stage 1).
    async fn resolve(&self, destination: &str) -> Result<Option<InboxRelayData>, StoreError>;
}

/// Default resolver: resolves nothing. With it, the handler relies on the
/// default-convention fallback (namespace = destination peer-id) unless that is
/// disabled, in which case `:forward` surfaces `no_inbox_relay`/502.
pub struct NopInboxRelayResolver;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl InboxRelayResolver for NopInboxRelayResolver {
    async fn resolve(&self, _destination: &str) -> Result<Option<InboxRelayData>, StoreError> {
        Ok(None)
    }
}

/// Tree-backed §3.5 inbox-relay resolver — reads the declaration from the
/// local peer's tree and applies the **forged-redirection defense** (§3.5 /
/// V7 §5.2): the declaration is returned only if its invariant-pointer
/// signature verifies against the *destination peer's own* key. An attacker
/// who plants a declaration signed by any other key cannot redirect a victim's
/// mail — `resolve` falls closed (returns `None`) on any failure, never a
/// silently-trusted declaration. Mirrors Go's `TreeInboxRelayResolver`.
///
/// **v1 simplification (matches Go):** the canonical primary holder per §3.5 is
/// REGISTRY (always-on); v1 reads the peer's own tree (where the cohort fixture
/// publishes the declaration + its signature). Production wiring would chain
/// through REGISTRY before this local-tree fallback. The lookup *shape* — path
/// resolve → fetch decl → fetch signature → derive key from peer-id → verify —
/// is identical regardless of authority origin.
pub struct TreeInboxRelayResolver {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    /// The namespace lookups are anchored under (all `LocationIndex` paths are
    /// absolute: `/{local_peer_id}/...`).
    local_peer_id: String,
}

impl TreeInboxRelayResolver {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        local_peer_id: String,
    ) -> Self {
        Self {
            content_store,
            location_index,
            local_peer_id,
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl InboxRelayResolver for TreeInboxRelayResolver {
    async fn resolve(&self, destination: &str) -> Result<Option<InboxRelayData>, StoreError> {
        if destination.is_empty() {
            return Ok(None);
        }

        // 1) Resolve the declaration at the peer-local form
        //    /{local_peer_id}/system/peer/inbox-relay/{destination}.
        let decl_path = format!("/{}/{}", self.local_peer_id, inbox_relay_path(destination));
        // A failed read is `Err`; an unbound path or a body not held is none.
        let Some(decl_hash) = self.location_index.lookup(&decl_path).await? else {
            return Ok(None);
        };
        let Some(decl_entity) = self.content_store.load(&decl_hash).await? else {
            return Ok(None);
        };

        // 2) Decode + type-check (from_entity enforces TYPE_PEER_INBOX_RELAY).
        let Ok(decl) = InboxRelayData::from_entity(&decl_entity) else {
            return Ok(None);
        };

        // 3) The destination's (public_key, key_type), from its peer-id
        //    (v7.64 identity-multihash form is self-describing). SHA-256-form
        //    peer-ids carry no embedded key → fall closed (the common cohort
        //    case is identity-form).
        let Some((public_key, key_type_byte)) = PeerId::from(destination).derive_public_key()
        else {
            return Ok(None);
        };
        let Ok(key_type) = KeyType::from_byte(key_type_byte) else {
            return Ok(None);
        };
        let signer = entity_types::PeerData {
            public_key,
            key_type: key_type.label().to_string(),
        };

        // 4) ⛔ **The DESTINATION's pointer, and only it** (companion DRAFT 8
        //    items 10, 21; C §2 item 2). This read the LOCAL namespace first —
        //    the slot that claims *this* peer signed the declaration (the
        //    peer-relative mistake companion item 19 corrects for SUBSTITUTE) —
        //    and then compared `target` and `signer` before verifying. At a
        //    pointer the path names the signer and the target; nothing in the
        //    entity is compared, and the bytes verify over the declaration's
        //    hash under the destination's key, or the declaration is unsigned
        //    here.
        let Some(sig_entity) = entity_handler::load_at_pointer(
            self.location_index.as_ref(),
            self.content_store.as_ref(),
            destination,
            &decl_hash,
        )
        .await?
        else {
            return Ok(None);
        };
        if !entity_handler::pointer_signature_verifies(&sig_entity, &decl_hash, &signer) {
            return Ok(None);
        }

        Ok(Some(decl))
    }
}

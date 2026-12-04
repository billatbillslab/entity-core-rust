//! ⛔ **A STORED capability verifies in THIS peer's frame before anything
//! wields it** — the ONE statement of that rule, for every road that arms a
//! capability it did not receive on this request.
//!
//! Two roads ask it, and before this module it was stated once, in `core/peer`
//! (`standing_principal_verifies`), where an extension could not reach it:
//!
//! 1. **A standing principal on a local dispatch** — a continuation's
//!    `dispatch_capability` (class 3; CONTINUATION §4.2, §4.3).
//! 2. **A subscription re-armed at load** (A-67 DRAFT 3 Amendment 2 §14.1:
//!    *"The capability must be held, decode, verify and be live, as at
//!    delivery"*) — `entity_subscription::engine::Engine::load_async`.
//!
//! ⚠ **A rule restated is a rule that will drift** (`AGENTS.md`, *one value,
//! every consumer — and one rule, every statement*), so the second road calls
//! this rather than spelling a second verifier.

use std::collections::{BTreeMap, HashMap};

use entity_entity::Entity;
use entity_hash::Hash;

use crate::verify::{
    collect_authority_chain, is_revoked, verify_capability_chain, Issuance, IssuanceStep,
    LocalPeer, ReadAheadRevocationView, RevocationView,
};
use crate::ProtocolError;

/// §5.1's view for a stored capability: the capability itself, then durable
/// state, then `included` — store-first, so a locally-bound marker or identity
/// wins over anything a request supplies.
struct StandingView<'a, 'c> {
    durable: ReadAheadRevocationView<'a, 'c>,
    included: &'a HashMap<Hash, Entity>,
    cap: &'a Entity,
}

impl RevocationView for StandingView<'_, '_> {
    fn resolve(&self, h: &Hash) -> Option<Entity> {
        if *h == self.cap.content_hash {
            return Some(self.cap.clone());
        }
        self.durable
            .resolve(h)
            .or_else(|| self.included.get(h).cloned())
    }

    fn locate(&self, path: &str) -> Option<Hash> {
        self.durable.locate(path)
    }

    fn local_peer_id(&self) -> &str {
        self.durable.local_peer_id()
    }
}

/// ⛔ **Does a stored capability verify in this peer's frame?** Its chain's
/// links and their granters' identities come from `included`, then the store;
/// signatures through the §3.5 pointer, where `keep` put them. Then every
/// link's validity (S-8) and this peer's revocation markers at every link
/// (§5.1), and the -K issuance record of a root this peer signed.
///
/// `Ok(Err(code))` is a refusal, its code the one the wire boundary's
/// `verify_request` gives for the same capability (`capability_expired`,
/// `capability_not_yet_valid`, `capability_revoked`, else
/// `capability_denied`): the code selects the arming principal's remedy.
///
/// ⛔ The walks are synchronous, so they run under `entity_store::read_ahead`:
/// **`Err` when a link, an identity, a pointer, a record or a marker could not
/// be READ** — the caller's `500 storage_error` (or a refused boot), never
/// `capability_denied` / `capability_revoked`.
pub async fn stored_capability_verifies(
    local_peer_id: &str,
    local_identity: Hash,
    content_store: &dyn entity_store::ContentStore,
    location_index: &dyn entity_store::LocationIndex,
    cap: &Entity,
    included: &HashMap<Hash, Entity>,
) -> Result<Result<(), &'static str>, entity_store::StoreError> {
    let empty = HashMap::new();
    let step = match entity_store::read_ahead(content_store, location_index, &empty, |ra| {
        standing_pass(local_peer_id, local_identity, cap, included, ra)
    })
    .await?
    {
        Ok(step) => step,
        Err(code) => return Ok(Err(code)),
    };
    // ⛔ -K DRAFT 3: the root's issuance record is its own step, AFTER validity
    // and revocation have answered, and through its own read — a step never
    // reached reads nothing (Amendment 5). The wire dispatcher runs it the same way.
    entity_store::read_ahead(content_store, location_index, &empty, |ra| {
        step.discharge_record(&ReadAheadRevocationView::new(local_peer_id, ra))
            .map_err(|_| "capability_denied")
    })
    .await
}

/// One pass of [`stored_capability_verifies`] over what has been read ahead.
/// Free of side effects: it runs once per pass.
fn standing_pass(
    pid: &str,
    local_identity: Hash,
    cap: &Entity,
    included: &HashMap<Hash, Entity>,
    ra: &entity_store::ReadAhead<'_>,
) -> Result<IssuanceStep, &'static str> {
    // `included`, then the store — the order this read had over `get`.
    let resolve = |h: &Hash| -> Option<Entity> {
        if *h == cap.content_hash {
            return Some(cap.clone());
        }
        included.get(h).cloned().or_else(|| ra.entity(h))
    };
    let Ok(chain) = collect_authority_chain(&cap.content_hash, resolve) else {
        return Err("capability_denied");
    };
    let mut bundle: BTreeMap<Hash, Entity> =
        included.iter().map(|(h, e)| (*h, e.clone())).collect();
    for (link, fields) in &chain {
        bundle.insert(link.content_hash, link.clone());
        if let Some(g) = fields.granter.as_single() {
            if let Some(identity) = resolve(g) {
                // The single-sig path reads a link's signature from the bundle
                // alone: carry the granter's, from its §3.5 pointer.
                if let Some(sig) = entity_types::PeerData::from_entity(&identity)
                    .ok()
                    .and_then(|p| p.canonical_peer_id())
                    .and_then(|gpid| {
                        ra.locate(&entity_hash::invariant_signature_path(
                            &gpid,
                            &link.content_hash,
                        ))
                    })
                    .and_then(|h| ra.entity(&h))
                {
                    bundle.insert(sig.content_hash, sig);
                }
                bundle.insert(*g, identity);
            }
        }
    }
    let signature_from_pointer = |target: &Hash, signer: &Hash| -> Option<Entity> {
        let identity = ra.entity(signer)?;
        let signer_pid = entity_types::PeerData::from_entity(&identity)
            .ok()?
            .canonical_peer_id()?;
        let h = ra.locate(&entity_hash::invariant_signature_path(&signer_pid, target))?;
        ra.entity(&h)
    };
    // -K §5.5: a standing principal rooted here owes this peer's record. The
    // chain step returns that obligation; the caller discharges it after
    // revocation (DRAFT 3).
    let durable = || ReadAheadRevocationView::new(pid, ra);
    let step = verify_capability_chain(
        &cap.content_hash,
        &bundle,
        &LocalPeer::new(pid, local_identity, Issuance::Records)
            .with_signature_lookup(&signature_from_pointer),
    )
    .map_err(|e| match e {
        // The temporal family keeps its own code (as `verify_request`
        // answers it); every structural failure is the authorization
        // refusal — never a handshake code like `unresolvable_grantee`,
        // whose 401 meaning this 403 would contradict.
        ProtocolError::CapabilityExpired => "capability_expired",
        ProtocolError::CapabilityNotYetValid => "capability_not_yet_valid",
        ProtocolError::CapabilityRevoked => "capability_revoked",
        _ => "capability_denied",
    })?;
    let view = StandingView {
        durable: durable(),
        included,
        cap,
    };
    if is_revoked(&cap.content_hash, &view) {
        return Err("capability_revoked");
    }
    Ok(step)
}

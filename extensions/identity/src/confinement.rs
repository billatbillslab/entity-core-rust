//! ⛔ **IDENTITY §9.2, as ruled: confinement of the controllers that are NOT
//! the handle** (identity repair set §7.1, companion DRAFT 18; go R-G-05h-2).
//!
//! Built literally, §9.2 refused the three-key default's own public agent
//! certs and every handoff of its handle, because there the controller IS
//! the public handle (§4.1's table, §4.3, §5.1). The ruling scopes it:
//!
//! - **The set:** keys a controller statement attests that is **not
//!   handle-bearing** (item 60), issued by **this reader's own anchor** (item
//!   55: `trusts_quorum`) — else any quorum certifies the victim's handle key
//!   as its internal controller and the victim's public statements are
//!   refused — or by a key already in the set (a sub-controller, or a
//!   rotation of one). **Liveness is not asked**: an ended controller stays,
//!   so two readers either side of a retirement's arrival agree.
//! - **The rule:** an attestation bound under `system/identity/public/` whose
//!   **entitled signers** (the counted ones, not every signature beside it)
//!   include a key in the set is refused.
//! - **Where it binds:** where the reader holds the cert — the identity's
//!   own agents. A contact holds no internal cert and no anchor of its own
//!   here, so its set is empty: a cost, stated by the ruling.
//!
//! A revocation is not judged here: it is not an identity kind, and §7.4
//! keeps every revocation bound until it verifies (go's reading, routed to
//! arch in go `-05-i`).

use std::collections::HashSet;

use entity_attestation::AttestationData;
use entity_hash::Hash;

use crate::lifecycle::{agent_anchor, handle_bearing, LifecycleRefusal};
use crate::paths::path_public_cert;
use crate::validation::{identity_confers_function, IdentityCtx};

/// The confined keys at this reader: empty where it holds no anchor.
pub(crate) fn confined_keys(ctx: &IdentityCtx) -> HashSet<Hash> {
    let mut set = HashSet::new();
    let Some(anchor) = agent_anchor(ctx) else {
        return set;
    };
    let actx = ctx.attestation_ctx();
    let mut issuers = vec![anchor];
    let mut walked = HashSet::from([anchor]);
    while let Some(issuer) = issuers.pop() {
        for (h, a) in entity_attestation::find_attestations_by(
            &issuer,
            |a| identity_confers_function(a, "controller", ctx),
            &actx,
        ) {
            // Every candidate is judged; none is selected first. Math only:
            // confinement refuses, and an ended key confers nothing anyway.
            if handle_bearing(&h, &a, ctx)
                || !entity_attestation::verify_attestation_signature(&h, &a, &actx)
            {
                continue;
            }
            set.insert(a.attested);
            if walked.insert(a.attested) {
                issuers.push(a.attested);
            }
        }
    }
    set
}

/// §9.2's refusal for the statement `h`, bound or about to be judged: `Err`
/// when it is bound under `public/` and a confined key is one of its entitled
/// signers.
pub(crate) fn confinement_applies(
    h: &Hash,
    att: &AttestationData,
    ctx: &IdentityCtx,
) -> Result<(), LifecycleRefusal> {
    let public = format!("/{}/{}", ctx.local_peer_id, path_public_cert(h));
    if ctx.location_index.get(&public) != Some(*h) {
        return Ok(());
    }
    let confined = confined_keys(ctx);
    if confined.is_empty() {
        return Ok(());
    }
    let entitled =
        crate::sync_keeper::identity_entitled_signers_arriving(att, ctx, &HashSet::new());
    if entitled.iter().any(|s| confined.contains(s)) {
        return Err(LifecycleRefusal::NotVerified(
            "a public statement whose entitled signer is a controller that is not the handle (§9.2)"
                .into(),
        ));
    }
    Ok(())
}

//! ⛔ **Carried admission's dispatch** — `EXTENSION-INBOX` §3.2a step 5, the
//! half of carried admission only the dispatcher can do (`R-RELAY-TERM-1`).
//!
//! > *"Dispatch the EXECUTE as its author's, verified as the core verifies a
//! > carried request: every step of `ENTITY-CORE-PROTOCOL.md` §5.2's
//! > `verify_request` order, its own `expires_at` and, if it carries `once`,
//! > §4.2b's at-most-once step included. It runs under its own `capability`
//! > and never under the depositor's. Its response is delivered by the
//! > EXECUTE's `deliver_to`, never on the depositor's session, **and a refusal
//! > is a response `[MUST]`**."*
//!
//! Steps 1–4 (the signatures, the audience, the deadline and horizon, the
//! admission record) are the inbox's, in `entity_inbox`, and answer the
//! depositor. This is what they hand over: the request itself, run through
//! [`crate::connection::dispatch_carried`] — **the** dispatcher, not a second
//! verification written for carried requests — and, when a step of that
//! dispatch refuses it, the refusal delivered to its `deliver_to`.
//!
//! ⚠ **Before this existed the inbox FILED a carried request and answered
//! `200`**: mailbox mode, the request never executed, and every row that
//! deposited one read green on the status. go's
//! `relay_destination_a_relay_it_granted_receive_delivers` is the row that saw
//! it, because it asserts the carried put's **binding**, not the receive's
//! status.

use std::sync::Arc;

use entity_entity::Envelope;
use entity_handler::AdmitCarriedFn;

use crate::connection::{deliver_carried_refusal, dispatch_carried};
use crate::PeerShared;

/// The [`AdmitCarriedFn`] the dispatcher sets on every handler context it
/// builds, over this peer's `shared` state.
pub(crate) fn make_admit_carried_fn(shared: Arc<PeerShared>) -> AdmitCarriedFn {
    Arc::new(move |envelope: Envelope| {
        let shared = shared.clone();
        Box::pin(async move { admit(envelope, shared).await })
    })
}

/// Run the carried EXECUTE; deliver a refusal to its `deliver_to`. Returns the
/// status the dispatch answered — `202` for a request that reached its handler
/// (it names `deliver_to`, so its result goes there asynchronously), the
/// refusal's otherwise.
async fn admit(envelope: Envelope, shared: Arc<PeerShared>) -> u32 {
    let response = dispatch_carried(&envelope, shared.clone()).await;
    let parsed = match entity_protocol::parse_execute_response(&response) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "carried admission: the dispatch's answer does not parse");
            return entity_handler::STATUS_INTERNAL_ERROR;
        }
    };
    // ⛔ **Anything at or above 400 is a step refusing the request BEFORE its
    // handler.** A request that reaches its handler names `deliver_to` (inbox
    // step 1), so the dispatcher answers it `202` and delivers the handler's own
    // result — a handler's `4xx` included — by `process_async_delivery`. So a
    // synchronous refusal here is never a second copy of a delivered one.
    if parsed.status >= 400 {
        tracing::debug!(
            request_id = %parsed.request_id,
            status = parsed.status,
            "carried admission: the carried EXECUTE was refused at dispatch; delivering \
             the refusal to its deliver_to (EXTENSION-INBOX §3.2a step 5)"
        );
        deliver_carried_refusal(&envelope, parsed.status, parsed.result, shared);
    }
    parsed.status
}

//! ⛔ **A local arrival is judged by the inbound dispatcher** (deliver-token
//! DRAFT 2 §2.4): see [`dispatch_local_presenting`].
//!
//! Its own module for the reason [`crate::carried_admission`] is one: it
//! re-enters [`dispatch_carried`] from the dispatcher's own `deliver_to` road,
//! and a boxed `dyn Future` can name that recursion only outside the module
//! that defines it.

use std::collections::HashMap;
use std::sync::Arc;

use entity_handler::HandlerError;

use crate::connection::dispatch_carried;
use crate::PeerShared;

type Answer = Result<entity_protocol::ParsedResponse, HandlerError>;

/// [`dispatch_local_presenting`]'s future.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) type LocalArrival<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Answer> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
pub(crate) type LocalArrival<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Answer> + 'a>>;

/// How long a local arrival's self-authored request is signed to live. It is
/// dispatched at once; the deadline only satisfies the structure step, which a
/// request on no session owes (§4.2a as replaced).
const LOCAL_ARRIVAL_LIFETIME_MS: u64 = 60_000;

/// ⛔ **A DELIVERY INTO A LOCAL INBOX PRESENTS ITS DELIVER TOKEN, AND THIS
/// PEER'S DISPATCH CHAIN JUDGES IT AS ANY ARRIVAL `[MUST]`** (deliver-token
/// DRAFT 2 §2.4; INBOX §4.3 as DRAFT 2 replaces it; arch `-24-c` G-24a-1).
///
/// The delivery is authored here — `author` this peer (the token's leaf
/// grantee), `capability` the token, `audience` this peer — with the token's
/// chain bundled, and run through [`dispatch_carried`]: **the** inbound §5.2
/// order, not a second verification written for local deliveries. So chain,
/// root trust, the -K record, coverage of the RESOLVED handler in each link's
/// granter frame (§5.5a), expiry and revocation are all asked, and a refusal
/// carries the code that step answers.
///
/// ⚠ **What stood on both local roads asked less.** The subscription engine
/// dispatched under `PeerRoot` with no token at all, so a remote subscriber's
/// self-minted token drove another principal's continuation on every change.
/// The async `deliver_to` road used the token as a ceiling — its scope, read as
/// the deputy's grant, with no root, lifetime or marker asked — so a caller's
/// self-rooted token covering another principal's local inbox delivered there.
///
/// The caller's own grant (a subscription handler's, a serving handler's)
/// confines what it may *send*; it never authorizes this arrival.
///
/// ⚠ **A named boxed future, not an `async fn`, because this closes a cycle**:
/// the dispatcher's `deliver_to` road reaches this function and it re-enters
/// the dispatcher, so an inferred future type would be defined in terms of
/// itself. `AdmitCarriedFn` breaks carried admission's cycle the same way.
#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_local_presenting<'a>(
    shared: &'a Arc<PeerShared>,
    request_id: &'a str,
    uri: &'a str,
    operation: &'a str,
    params: &'a entity_entity::Entity,
    resource: Option<&'a entity_capability::ResourceTarget>,
    token: &'a entity_entity::Entity,
    included: &'a HashMap<entity_hash::Hash, entity_entity::Entity>,
) -> LocalArrival<'a> {
    Box::pin(async move {
        let leaf = token.content_hash;
        // The chain travels as it would on the wire (§4.3 chain transport): what
        // `included` holds, then the store. A chain that does not assemble is
        // dispatched as it is, and the chain step refuses it.
        #[allow(clippy::disallowed_methods)]
        let walked =
            entity_store::load_for_sync_walk(shared.content_store.as_ref(), included, |resolve| {
                entity_protocol::collect_chain_bundle(
                    &leaf,
                    |h| {
                        if *h == leaf {
                            return Some(token.clone());
                        }
                        resolve(h)
                    },
                    |p| shared.location_index.get(p),
                )
            })
            .await
            .map_err(|e| {
                HandlerError::Internal(format!("local arrival: the deliver token's chain: {e}"))
            })?;
        let mut bundle: HashMap<entity_hash::Hash, entity_entity::Entity> = included.clone();
        if let Ok(chain) = walked {
            bundle.extend(chain);
        }
        let local_pid = shared.keypair.peer_id();
        let terms = crate::remote::AuthoredTerms {
            expires_at: Some(entity_capability::Clocks::now().f_ms + LOCAL_ARRIVAL_LIFETIME_MS),
            once: None,
        };
        let envelope = crate::remote::build_authenticated_execute_with(
            &shared.keypair,
            token,
            &HashMap::new(),
            &bundle,
            request_id,
            uri,
            local_pid.as_str(),
            operation,
            params,
            resource,
            None,
            None,
            terms,
            shared.config.home_hash_format,
        )
        .map_err(|e| HandlerError::Internal(format!("local arrival: authoring: {e}")))?;
        // A spawned delivery is its own write root (as `process_async_delivery`);
        // inside a caller's scope this joins it.
        let (response, kept) =
            entity_store::scope::run(dispatch_carried(&envelope, shared.clone())).await;
        kept.map_err(|e| {
            HandlerError::Internal(format!("local arrival: the write was not kept: {e}"))
        })?;
        entity_protocol::parse_execute_response(&response)
            .map_err(|e| HandlerError::Internal(format!("local arrival: the answer: {e}")))
    })
}

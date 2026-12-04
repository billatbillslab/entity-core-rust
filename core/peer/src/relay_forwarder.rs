//! `PeerRelayForwarder` — the live wiring of EXTENSION-RELAY's `RelayForwarder`
//! seam (§3.1.1, §6.2.1) over `core/peer`'s outbound connection pool.
//!
//! The RELAY handler owns the relay *logic* (ttl decrement, terminal-vs-
//! intermediate decision, §6.2.1 fallback); this type is the injected
//! transport that actually delivers a hop. Installing it flips the relay from
//! the conservative Mode-S-only posture (every destination "unreachable" →
//! fallback) to live Mode-F delivery, falling back only when the next hop
//! genuinely can't be reached.
//!
//! **§3.1.1 raw-frame is the central invariant.** At the terminal hop the
//! relay writes the opaque inner envelope's bytes **verbatim** into the
//! destination's inbound frame — exactly the bytes a direct connection would
//! have carried. We never decode-then-re-encode the inner: a decode/re-encode
//! round-trip is byte-identical only for ECF-canonical inputs and §3.1.1
//! promises *exactness*, and the inner MAY be opaque-to-us (e.g. encrypted).
//! The destination verifies the inner envelope's own signature + capability
//! chain (§5.1) and needs no RELAY extension installed merely to receive — so
//! the relay must NOT re-sign or re-wrap. We read just the inner's embedded
//! `request_id` (to demux the destination's EXECUTE_RESPONSE), never its
//! payload, and we send `inner.data` byte-for-byte.
//!
//! This deliberately diverges from the decode-then-redispatch model the Go
//! reference + shared validator still implement (the relay re-signs the inner
//! under its own identity). §3.1.1 ratified raw-frame as correct and resolved
//! the divergence in raw-frame's favor; see `docs/SPEC-AMBIGUITIES.md`
//! (RELAY §3.1.1 terminal-hop).

use std::collections::HashMap;
use std::sync::Arc;

use entity_crypto::IdentityKeypair;
use entity_ecf::Value;
use entity_entity::Entity;
use entity_relay::data::ForwardRequest;
use entity_relay::forwarder::{ForwardCtx, ForwardOutcome, RelayForwarder};
use entity_store::ContentStore;
use entity_wire::decode_envelope;

use crate::remote::{get_or_connect_granting, send_execute, RemoteState};
use crate::transport::Connector;

/// Live Mode-F delivery over the peer's connection pool. Holds its own
/// outbound pool (the peer mints a fresh `RemoteState` per `shared()`
/// snapshot, so there is no single canonical pool to borrow) and the
/// resolution surface `get_or_connect` needs — the same content store /
/// location index the peer uses, so published transport profiles
/// (`system/peer/transport/...`) resolve identically.
pub struct PeerRelayForwarder {
    pool: RemoteState,
    keypair: IdentityKeypair,
    content_store: Arc<dyn ContentStore>,
    /// The peer's write pipeline (its location index): the dial's writes —
    /// the held grant's kept signature — go through it (step 5).
    location_index: Arc<dyn entity_store::WritePipeline>,
    connector: Arc<dyn Connector>,
    local_peer_id: String,
    home_format: u8,
    /// ⛔ **This peer's identity hash — PD-2's `grantee` test, and a ZERO HERE
    /// REFUSES EVERY PRESENTED CREDENTIAL.** `presented_credential_relaxes_
    /// peers` tests `token.grantee == identity_hash`, so an unset value makes
    /// the gate look implemented and deny everything a next hop granted.
    ///
    /// ⚠ **go shipped exactly that**: `peer.New` left
    /// `Dispatcher.LocalIdentityHash` zero in every library-built peer (only
    /// its `cmd/entity-peer` set it), and gate peers were unaffected — so the
    /// harness could not see it either. Named here because this field is the
    /// same hazard at this seat.
    identity_hash: entity_hash::Hash,
    /// ⛔ **The peer this forwarder dials AS, held weakly and bound at engine
    /// start** ([`Self::bind_shared`]) — read by the next-hop dial's
    /// `authenticate.grant` mint and by nothing else (core §4.4; go `-25-s`:
    /// the relay hop is a dial, and no connection is exempt). Weak because
    /// the peer's registry holds this forwarder, so a strong reference is a
    /// cycle; unbound or dropped, the dial goes without a grant, as before.
    grant_from: std::sync::RwLock<std::sync::Weak<crate::PeerShared>>,
}

impl PeerRelayForwarder {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        keypair: IdentityKeypair,
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn entity_store::WritePipeline>,
        connector: Arc<dyn Connector>,
        local_peer_id: String,
        home_format: u8,
        identity_hash: entity_hash::Hash,
    ) -> Self {
        Self {
            pool: RemoteState::new(),
            keypair,
            content_store,
            location_index,
            connector,
            local_peer_id,
            home_format,
            identity_hash,
            grant_from: std::sync::RwLock::new(std::sync::Weak::new()),
        }
    }

    /// Bind the peer this forwarder's dials mint their `authenticate.grant`
    /// from. Called once, at engine start (`Peer::start_engines`).
    pub(crate) fn bind_shared(&self, shared: &Arc<crate::PeerShared>) {
        *self.grant_from.write().unwrap() = Arc::downgrade(shared);
    }
}

impl PeerRelayForwarder {
    /// ⛔ **The v1.6 terminal hop — a `system/inbox:receive` THIS relay
    /// authors `[MUST]`** (`EXTENSION-RELAY` §3.1.1; `R-RELAY-TERM-1`).
    ///
    /// > *"The terminal relay delivers the inner envelope as the content of a
    /// > `system/inbox:receive` request it authors, to the inbox path in the
    /// > destination's inbox-relay declaration (§3.5), under the capability the
    /// > destination granted it. The inner envelope's bytes travel unaltered in
    /// > that request's `included` map, keyed by `envelope_inner`; the relay
    /// > never decodes them."*
    ///
    /// So `params` is the inner `system/envelope` entity as received — its
    /// `data` the inner bytes, byte for byte — and the same entity rides in
    /// `included` under its own hash. The destination's carried admission
    /// decodes it there (`EXTENSION-INBOX` §3.2a), and verifies the request
    /// on its author's signature, never on this relay's session.
    ///
    /// ⚠ **Every refusal is this hop's answer**, unlike an intermediate hop's
    /// `401`/`403`-only reading: the receive's refusals are steps 1–4 of the
    /// destination's admission, all about this deposit — a relay it granted no
    /// `receive` is `403 capability_denied` (§3.5), a replay `409`. The inner
    /// request's own answer goes to its `deliver_to`, never back here.
    async fn deliver_carried(
        &self,
        ctx: &ForwardCtx<'_>,
        conn: &dyn crate::remote::RemoteEndpoint,
        inbox: &str,
    ) -> ForwardOutcome {
        // The declared path, absolute in the destination's namespace (§1.4):
        // a peer-relative one is the destination's own.
        let target = if inbox.starts_with('/') {
            inbox.to_string()
        } else {
            format!("/{}/{}", ctx.destination, inbox)
        };
        let resource = entity_capability::ResourceTarget {
            targets: vec![target],
            exclude: vec![],
        };
        let mut included = HashMap::new();
        included.insert(ctx.inner.content_hash, ctx.inner.clone());
        match send_execute(
            conn,
            &self.keypair,
            &format!("/{}/system/inbox", ctx.destination),
            "receive",
            ctx.inner,
            Some(&resource),
            None,
            None,
            &included,
            None,
        )
        .await
        {
            Ok(resp) if resp.status >= 400 => ForwardOutcome::Refused {
                status: resp.status,
                // ⚠ Read off the answer, never minted; §3.3's default for the
                // status only when the body carries none (a non-conformant
                // destination).
                code: response_code(&resp).unwrap_or_else(|| {
                    match resp.status {
                        400 => "invalid_request",
                        401 => "authentication_failed",
                        403 => "capability_denied",
                        _ => "internal_error",
                    }
                    .to_string()
                }),
                message: format!(
                    "the destination {} refused this relay's carried delivery with {} \
                     (EXTENSION-RELAY v1.6 §3.1.1, EXTENSION-INBOX §3.2a)",
                    ctx.destination, resp.status
                ),
            },
            Ok(_) => ForwardOutcome::Forwarded {
                next_hop: ctx.next_hop.to_string(),
            },
            Err(e) => {
                // As the raw terminal hop: plain eviction, no liveness
                // demotion (Amendment 12 §A1 ruling E), and the §6.2.1
                // fallback owns the failure.
                self.pool.remove(ctx.next_hop);
                tracing::debug!(
                    destination = %ctx.destination,
                    error = %e,
                    "relay carried terminal delivery failed mid-flight; taking §6.2.1 fallback"
                );
                ForwardOutcome::Unreachable
            }
        }
    }
}

/// ⛔ **§1.4 PD-2 ON A RELAY HOP — THE ONE GATE, REACHED FROM HERE TOO
/// `[MUST]`** (`EXTENSION-RELAY` **1.8** §3.1.1; arch `ROUTING-2026-10-19-b`
/// §1, carried by `-19-c`).
///
/// > *"the intermediate hop forwards under the capability the next relay
/// > granted it — whatever that relay's policy delivered when this relay
/// > connected (`ENTITY-CORE-PROTOCOL.md` §4.4), or issued since."*
///
/// and the `[MUST]` arch ruled: *"no refusal for want of a credential the
/// dispatcher has not yet connected to receive, and **no outbound
/// sub-dispatch by any path that does not reach the gate**."*
///
/// ⛔ **THIS FORWARDER WAS THAT PATH.** `send_execute` /`dispatch_raw` go
/// straight at the wire, so neither hop ever met `outbound_sub_dispatch_
/// authorized` — the relay's own grant bounded nothing, on any dimension. go
/// had it at `ForwardToNextHop` (`G-M-5`) and py had the mirror defect
/// (checking *before* connecting, so only `peers: ["*"]` got through).
///
/// ⭐ **Called AFTER the connect and BEFORE the send, and both halves are the
/// ruling.** The grant that relaxes Dimension 4 is the one the next hop
/// *delivered on connect* — `outbound_sub_dispatch_authorized` finds it by
/// reading this peer's `system/peer/session/{hex}` entity, which
/// `get_or_connect` has just written — so gating before the dial would refuse
/// every hop whose authority arrives with the handshake. **That is why this
/// is not simply routed through the generic pre-dial gate in
/// `connection.rs`:** that one runs before `get_or_connect` by design (a
/// sub-dispatch the peer may not make is not a reason to open a socket), and
/// for a relay the credential does not exist until the socket is open.
///
/// ⚠ **The terminal hop is gated too, and arch's packets name only the
/// intermediate one.** go found the same thing building `G-M-5`: *"the
/// carried `system/inbox:receive` the relay authors spends the relay's grant
/// just the same."* Here the terminal hop is raw-frame rather than a
/// relay-authored `inbox:receive` (our filed §3.1.1 divergence), and it is
/// still this peer sending bytes at a foreign peer under a handler's
/// authority — which is what PD-2's scope test asks. Gating one and not the
/// other would leave the last hop ungated, which is the hop that touches the
/// destination.
async fn hop_authorized(
    ctx: &ForwardCtx<'_>,
    gate: &crate::connection::OutboundGate<'_>,
    local_peer_id: &str,
    handler_pattern: &str,
    operation: &str,
) -> Result<bool, entity_store::StoreError> {
    crate::connection::outbound_sub_dispatch_authorized(
        gate,
        // ⛔ **`Handler`, never `PeerRoot`** (§1.4's provenance test: *"does
        // this dispatch spend a handler's grant, or the peer's own root
        // authority?"*). A relay forwarding on someone else's behalf is the
        // textbook deputy; classifying it `PeerRoot` would exempt the class
        // the dimension exists for. `None` therefore denies, which is PD-2's
        // own disposition for a grantless dispatcher.
        &crate::connection::DispatchCeiling::Handler(ctx.handler_grant.cloned().map(Box::new)),
        // No explicitly presented credential on this path: the standing
        // handshake grant is what the gate looks up for itself, from the
        // session entity `get_or_connect` wrote a moment ago.
        None,
        &HashMap::new(),
        handler_pattern,
        operation,
        ctx.next_hop,
        // ⚠ **No `resource`.** A relay forward names no resource in the
        // target's namespace — the inner envelope is opaque (§9) and its
        // resources are the destination's business, verified there on the
        // originator's own authority (RELAY §5.1). Passing one read out of
        // the inner would be the relay reading what §9 forbids it to read.
        None,
        local_peer_id,
    )
    .await
}

/// The `code` a refusal's `result` carries (§3.3's error shape), or `None`.
///
/// ⚠ **Read, not minted.** §3.3 pairs a status with a code and `AGENTS.md`'s
/// rule is to assert the pair; a relay that invented the code for a refusal it
/// is passing back would make the originator's remedy depend on *this* peer's
/// guess about the next hop's reason. The caller supplies §3.3's default for
/// the status when a body carries none.
fn response_code(resp: &entity_protocol::ParsedResponse) -> Option<String> {
    let v: Value = ciborium::from_reader(resp.result.data.as_slice()).ok()?;
    v.as_map()?.iter().find_map(|(k, val)| {
        (k.as_text() == Some("code"))
            .then(|| val.as_text().map(|s| s.to_string()))
            .flatten()
    })
}

/// Read the `request_id` embedded in the inner envelope's root EXECUTE — the
/// demux key for the destination's EXECUTE_RESPONSE. Reads only this routing
/// field; the inner bytes are still delivered verbatim (§3.1.1). Returns
/// `None` if the inner is not a decodable `{root, included}` envelope whose
/// root carries a `request_id` (e.g. malformed, or opaque/encrypted to us).
fn extract_request_id(inner: &Entity) -> Option<String> {
    let env = decode_envelope(&inner.data).ok()?;
    let v: Value = ciborium::from_reader(env.root.data.as_slice()).ok()?;
    let map = v.as_map()?;
    map.iter().find_map(|(k, val)| {
        if k.as_text() == Some("request_id") {
            val.as_text().map(|s| s.to_string())
        } else {
            None
        }
    })
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl RelayForwarder for PeerRelayForwarder {
    async fn forward(&self, ctx: ForwardCtx<'_>) -> ForwardOutcome {
        // Resolve a connection to the next hop. Terminal hop: next_hop ==
        // destination, so this is a connection to the destination itself.
        // Intermediate hop: next_hop is the next RELAY peer. A connect/dial
        // failure is exactly the §6.2.1 "unreachable" trigger.
        let grant_from = self.grant_from.read().unwrap().upgrade();
        let conn = match get_or_connect_granting(
            &self.pool,
            ctx.next_hop,
            &self.keypair,
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            &self.local_peer_id,
            self.connector.as_ref(),
            self.home_format,
            // ⛔ Never a reentry delivery target — next-hop connections are
            // pure request/response forwards, and the reader stays
            // response-only. The peer is passed for the dial's
            // `authenticate.grant` alone (core §4.4).
            grant_from,
        )
        .await
        {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(
                    next_hop = %ctx.next_hop,
                    error = %e,
                    "relay forward: next hop unreachable; taking §6.2.1 fallback"
                );
                return ForwardOutcome::Unreachable;
            }
        };

        // ⛔ **§1.4 PD-2 — THE GATE, AND IT RUNS HERE: AFTER THE CONNECT, ON
        // EVERY HOP, BEFORE A BYTE OF THE FORWARD GOES OUT `[MUST]`.** See
        // `hop_authorized` for the ruling, why the order is connect-then-gate,
        // and why the terminal hop is gated too.
        let gate = crate::connection::OutboundGate {
            identity_hash: self.identity_hash,
            content_store: self.content_store.as_ref(),
            location_index: self.location_index.as_ref(),
        };
        // Dimension 1's pattern is the **peer-relative path of the target
        // uri** (§1.4, `0.8.2.18`) — the bare form a grant's `handlers` scope
        // is written in. `system/relay` for a hop onward; the terminal hop
        // writes the inner envelope at the destination's own inbound
        // entrypoint, which is `system/protocol` ground rather than a named
        // handler of ours, so it is gated on the same relay pattern that
        // authorizes the operation being performed.
        //
        // ⛔ **The carried terminal hop is a different outbound operation**
        // (v1.6 §3.1.1): a `system/inbox:receive` this relay authors at the
        // destination's declared inbox, so it is gated as one.
        let (pattern, operation) = match (ctx.is_terminal, ctx.carried_inbox) {
            (true, Some(_)) => ("system/inbox", "receive"),
            _ => ("system/relay", "forward"),
        };
        // ⛔ A standing credential this peer could not READ is `500
        // storage_error`, never the `403` below for a grant that is held.
        let authorized =
            match hop_authorized(&ctx, &gate, &self.local_peer_id, pattern, operation).await {
                Ok(authorized) => authorized,
                Err(e) => {
                    let (status, code) = entity_handler::store_refusal(&e);
                    return ForwardOutcome::Refused {
                        status,
                        code: code.to_string(),
                        message: format!("relay hop: the standing credential: {e}"),
                    };
                }
            };
        if !authorized {
            tracing::warn!(
                next_hop = %ctx.next_hop,
                destination = %ctx.destination,
                terminal = ctx.is_terminal,
                "relay hop refused at this peer's own PD-2 gate: system/relay's grant does \
                 not authorize it and the grant this hop delivered on connect relaxes \
                 Dimension 4 only (§1.4 PD-2; EXTENSION-RELAY 1.8 §3.1.1)"
            );
            // ⚠ **`Refused`, never `Unreachable`** — 1.8: *"A refused hop is
            // not an unreachable one"*, so no §6.2.1 store. This is the
            // *refuse at its own gate after connecting* shape, which go's
            // `relay_hop_refused_*` row accepts alongside send-and-relay-back.
            return ForwardOutcome::Refused {
                status: 403,
                code: "capability_denied".to_string(),
                message: format!(
                    "no authority to forward to {} (§1.4 PD-2; EXTENSION-RELAY 1.8 §3.1.1)",
                    ctx.next_hop
                ),
            };
        }

        if let (true, Some(inbox)) = (ctx.is_terminal, ctx.carried_inbox) {
            return self.deliver_carried(&ctx, conn.as_ref(), inbox).await;
        }

        if ctx.is_terminal {
            // §3.1.1 terminal hop — raw-frame. Write the inner envelope's
            // bytes verbatim as a normal inbound EXECUTE to the destination.
            let Some(request_id) = extract_request_id(ctx.inner) else {
                // No correlatable request_id → we can't demux the response,
                // and an inner we can't even read the routing of is not a
                // deliverable v1 envelope. Fall back rather than blindly
                // writing bytes we can't confirm landed.
                tracing::warn!(
                    destination = %ctx.destination,
                    "relay terminal hop: inner envelope has no readable request_id; \
                     taking §6.2.1 fallback"
                );
                return ForwardOutcome::Unreachable;
            };

            match conn.dispatch_raw(request_id, ctx.inner.data.clone()).await {
                // ⚠ **The TERMINAL hop keeps the transparency reading, and
                // that is a deliberate asymmetry with the intermediate hop
                // below.** Here the response is the **inner** request's own
                // answer, from the destination to the author (§5.1): an
                // auth/permission rejection in it is between those two and
                // the relay must not read it as its own refusal. The hop
                // itself succeeded — the bytes landed and were processed —
                // and that is what `Forwarded` asserts.
                //
                // ⛔ **The intermediate hop is the opposite case and had the
                // same code**: there the response is the *next relay's*
                // answer to *this relay's* `system/relay:forward`, so its
                // `403` is about this hop and reporting it `200 forwarded` is
                // a false statement. See that arm.
                Ok(_resp) => ForwardOutcome::Forwarded {
                    next_hop: ctx.next_hop.to_string(),
                },
                Err(e) => {
                    // Amendment 12 §A1 ruling E (pinned normative): the RELAY
                    // terminal-hop forward MUST NOT demote peer liveness — a
                    // store-and-forward target is not "a connection believed
                    // active," and Mode-S fallback owns this path's failure
                    // semantics. Plain pool eviction only; no suspect write.
                    self.pool.remove(ctx.next_hop);
                    tracing::debug!(
                        destination = %ctx.destination,
                        error = %e,
                        "relay terminal delivery failed mid-flight; taking §6.2.1 fallback"
                    );
                    ForwardOutcome::Unreachable
                }
            }
        } else {
            // Intermediate hop (§3.1.1) — forward the (ttl-decremented)
            // forward-request to `next`'s RELAY, carrying the opaque inner
            // verbatim in the outbound `included` set so the next relay can
            // address + forward it. The handler already popped the source-route
            // head into `ctx.onward_route` (= route[1:]); we set `route' =
            // onward_route` and `next_hop' = onward_route[0]` (or None). When
            // `onward_route` is empty (a bare `next_hop` hop, or a table-routed
            // forward), both drop via omitempty and the next relay resolves
            // afresh from its own next_hop/table — exactly the cohort's pop-head
            // shape (cross-impl trap #3: next_hop' MUST be populated so a
            // downstream receiver reading next_hop first still resolves).
            let onward_route = ctx.onward_route.to_vec();
            let next_hop_prime = onward_route.first().cloned();
            let fr = ForwardRequest {
                destination: ctx.destination.to_string(),
                route: (!onward_route.is_empty()).then_some(onward_route),
                next_hop: next_hop_prime,
                ttl_hops: ctx.ttl_hops,
                // §3.1 v1.3 — carried onward unchanged. A relay MUST NOT extend
                // the originator's deadline, and dropping it here would erase
                // the bound one hop in: the next relay would fall back to Mode S
                // with no deadline at all.
                expires_at: ctx.expires_at,
                envelope_inner: ctx.inner.content_hash,
            };
            let fr_entity = match fr.to_entity() {
                Ok(e) => e,
                Err(e) => {
                    tracing::warn!(error = %e, "relay intermediate hop: encode forward-request failed");
                    return ForwardOutcome::Unreachable;
                }
            };
            let uri = format!("/{}/system/relay", ctx.next_hop);
            let mut included = HashMap::new();
            included.insert(ctx.inner.content_hash, ctx.inner.clone());

            match send_execute(
                conn.as_ref(),
                &self.keypair,
                &uri,
                "forward",
                &fr_entity,
                None,
                None,
                None,
                &included,
                None,
            )
            .await
            {
                // ⛔ **THE NEXT HOP'S REFUSAL IS THIS HOP'S ANSWER, AND IT WAS
                // REPORTED `200 forwarded` `[MUST]`** (`EXTENSION-RELAY` 1.8
                // §3.1.1; go `R-1`, confirmed against this tree by
                // `relay.relay_hop_refused_by_the_next_relay_is_403_not_
                // fallback`).
                //
                // ⭐ **A remote refusal decodes as a RESPONSE, not as an
                // error** — which is exactly why `Ok(_resp) => Forwarded`
                // looked right and was wrong. The old arm discarded the
                // status entirely. The response here is the next relay's
                // answer to **our** `system/relay:forward`, so its `403` is a
                // statement about this hop; an originator told `200
                // forwarded` believes a message was accepted that nobody took.
                // go found the identical defect in itself while building
                // `G-M-5` and says so: *"`_, err = ForwardToNextHop(...)`
                // threw the response away."*
                //
                // ⛔ **`401`/`403` ONLY, and the narrowing is go's, measured.**
                // *"Fixed for `401`/`403` only — what it met further down is
                // unruled (go `-19-f` §3 item 5), and returning every status
                // reddens the route rows."* A next hop's `502 no_route` or
                // `400` is about the path **beyond** this hop, and relaying it
                // verbatim makes a multi-hop route's failure read as a refusal
                // of the first hop.
                Ok(resp) if resp.status == 401 || resp.status == 403 => {
                    ForwardOutcome::Refused {
                        status: resp.status,
                        // ⚠ **The code is read off the answer, not minted.**
                        // A hop that refuses for want of a `relay-forward`
                        // grant says `capability_denied` (1.8 §3.1.1) and one
                        // that refuses the authentication says its own; we
                        // relay what it said and fall back to §3.3's
                        // defaults when the body carries none.
                        code: response_code(&resp).unwrap_or_else(|| {
                            if resp.status == 401 {
                                "authentication_failed".to_string()
                            } else {
                                "capability_denied".to_string()
                            }
                        }),
                        message: format!(
                            "the next relay {} refused this hop with {} (EXTENSION-RELAY 1.8 \
                             §3.1.1 — a refused hop is not an unreachable one)",
                            ctx.next_hop, resp.status
                        ),
                    }
                }
                Ok(_resp) => ForwardOutcome::Forwarded {
                    next_hop: ctx.next_hop.to_string(),
                },
                Err(e) => {
                    self.pool.remove(ctx.next_hop);
                    tracing::debug!(
                        next_hop = %ctx.next_hop,
                        error = %e,
                        "relay intermediate forward failed; taking §6.2.1 fallback"
                    );
                    ForwardOutcome::Unreachable
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    // Rows build fixtures with the synchronous writes until step 5 deletes them
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_store::{LocationIndex, MemoryContentStore, MemoryLocationIndex};

    /// Poll a future once: every store these rows build answers without waiting.
    fn now<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        match f
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("a memory store's read pended"),
        }
    }

    fn grant_entry(handlers: &[&str], operations: &[&str]) -> entity_capability::GrantEntry {
        entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(
                handlers.iter().map(|s| s.to_string()).collect(),
            ),
            resources: entity_capability::PathScope::new(vec!["*".to_string()]),
            operations: entity_capability::IdScope::new(
                operations.iter().map(|s| s.to_string()).collect(),
            ),
            peers: None,
            constraints: None,
            allowances: None,
        }
    }

    fn token(grants: Vec<entity_capability::GrantEntry>) -> entity_capability::CapabilityToken {
        entity_capability::CapabilityToken {
            minted_under: None,
            grants,
            granter: entity_capability::Granter::Single(entity_hash::Hash::zero()),
            grantee: entity_hash::Hash::zero(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
    }

    /// ⛔ **THE RELAY HOP REACHES THE GATE, AND A GRANTLESS RELAY IS REFUSED
    /// `[MUST]`** (§1.4 PD-2; `EXTENSION-RELAY` **1.8** §3.1.1; go `R-1`,
    /// `G-M-5`).
    ///
    /// > *"A credential is not a grant — with no handler grant there is nothing
    /// > to supply Dimensions 1-3 and the sub-dispatch is refused."*
    ///
    /// ⛔ **WHAT THIS MEASURED WHEN IT WAS WRITTEN: nothing, because there was
    /// no call.** `PeerRelayForwarder::forward` went to `send_execute` /
    /// `dispatch_raw` directly, so the relay's own grant bounded neither hop on
    /// any dimension — the *"no outbound sub-dispatch by any path that does not
    /// reach the gate"* half of arch's `[MUST]`.
    ///
    /// ⭐ **This row is the STRUCTURAL claim, deliberately, and it says so
    /// rather than implying wider coverage.** `hop_authorized` hands straight
    /// to `connection::outbound_sub_dispatch_authorized`, which is the one gate
    /// — its four-dimension behaviour, the presented-credential relaxation and
    /// F67's no-early-return structure are measured where that function lives
    /// (`pd2_multi_granter_root.rs`,
    /// `a_target_minted_credential_does_not_lift_a_handler_grant_that_does_not_cover_the_op`).
    /// What could not be measured anywhere was *that the relay arrives there*,
    /// and that is what the three arms below pin.
    ///
    /// ⚠ **Both hops, because arch's packets name only the intermediate one.**
    /// go found the same at its own seat: *"the carried `system/inbox:receive`
    /// the relay authors spends the relay's grant just the same."*
    #[test]
    fn a_relay_hop_is_decided_by_the_gate_and_a_grantless_relay_is_refused() {
        let cs = MemoryContentStore::new();
        let li = MemoryLocationIndex::new();
        let gate = crate::connection::OutboundGate {
            identity_hash: entity_hash::Hash::compute("system/peer", b"this peer"),
            content_store: &cs,
            location_index: &li,
        };
        let inner = Entity::new(entity_types::TYPE_ENVELOPE, vec![0x80]).unwrap();
        let local = "z6MkLocalRelay";

        let ctx_with =
            |grant: Option<&entity_capability::CapabilityToken>, is_terminal: bool| -> bool {
                let ctx = ForwardCtx {
                    destination: "z6MkDest",
                    next_hop: if is_terminal {
                        "z6MkDest"
                    } else {
                        "z6MkNextRelay"
                    },
                    is_terminal,
                    ttl_hops: 3,
                    onward_route: &[],
                    expires_at: None,
                    inner: &inner,
                    handler_grant: grant,
                    carried_inbox: None,
                };
                now(hop_authorized(
                    &ctx,
                    &gate,
                    local,
                    "system/relay",
                    "forward",
                ))
                .expect("a memory store reads")
            };

        for terminal in [false, true] {
            let which = if terminal { "terminal" } else { "intermediate" };

            // ── A grantless relay is refused, on both hops. ──
            assert!(
                !ctx_with(None, terminal),
                "§1.4 PD-2 ({which} hop): a credential is not a grant, so a dispatcher \
                 that can prove no authority over any resource is refused — this is the \
                 arm py shipped by accident (an EMPTY own grant) and paid eleven rounds \
                 for, and the arm that stays correct"
            );

            // ── A grant for someone else's handler is refused: Dimension 1
            // binds. Without this arm the row above is satisfied by a gate that
            // reads nothing but `is_some()`. ──
            assert!(
                !ctx_with(
                    Some(&token(vec![grant_entry(&["system/tree"], &["get"])])),
                    terminal
                ),
                "§1.4 PD-2 ({which} hop): Dimension 1 is the handler pattern — a grant \
                 over `system/tree` does not authorize a `system/relay` forward"
            );

            // ── The relay's own declared grant, with `peers: None`, is refused
            // at a FOREIGN target until a credential relaxes Dimension 4. ──
            assert!(
                !ctx_with(
                    Some(&token(vec![grant_entry(&["system/relay"], &["forward"])])),
                    terminal
                ),
                "⛔ ({which} hop) `peers: None` means NO CROSS-PEER AUTHORITY (§3.6, \
                 `AGENTS.md`), so the relay's own grant alone does not reach the next \
                 hop. Dimension 4 is relaxed per hop by the credential that hop \
                 delivered on connect — which is arch's admitted row, and why this \
                 fixture (no session entity in the store) must refuse. A gate that \
                 passed here would make the next hop's policy decorative"
            );
        }
    }

    /// ⛔ **THE RELAY'S DECLARED GRANT COVERS WHAT THE GATE WILL ASK OF IT.**
    ///
    /// ⚠ **This is the half that is easy to get backwards, and py got it
    /// backwards in the safe-looking direction.** Routing the forward through
    /// the gate is only half a fix: if `system/relay`'s own `internal_scope`
    /// does not name `forward`, the gate refuses **every** hop and the relay
    /// looks implemented while delivering nothing. Revision 14 made a handler
    /// that declares nothing get an **empty** grant, so the omission is silent.
    ///
    /// Asserted on the handler's own declaration rather than on a dispatch, so
    /// it fails at the declaration — which is where the defect would be.
    #[test]
    fn the_relay_declares_the_grant_its_own_forward_needs() {
        use entity_handler::Handler as _;
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let handler = entity_relay::RelayHandler::new(cs, li, "z6MkLocalRelay".to_string());
        let scope = handler.internal_scope().expect(
            "⛔ `system/relay` declares an own grant — revision 14's fallback is \
                     the EMPTY grant, which refuses every hop at the gate",
        );

        assert!(
            scope.iter().any(|g| {
                g.handlers.include.iter().any(|h| h == "system/relay")
                    && g.operations.include.iter().any(|o| o == "forward")
            }),
            "the declared grant covers `system/relay`:`forward` on Dimensions 1 and 2 — \
             without it the gate refuses the hop it was wired to authorize"
        );
        assert!(
            scope.iter().all(|g| g.peers.is_none()),
            "⛔ and it declares NO `peers`: the relay holds no standing cross-peer \
             authority, and Dimension 4 is relaxed per hop by the next hop's own grant \
             (arch's admitted row). A `/*/*` here would be blanket reach wearing a \
             declaration"
        );
    }

    /// ⛔ **THE GATE CALL IS IN `forward` ITSELF, AND IT RUNS *AFTER* THE
    /// CONNECT `[MUST]`** (§1.4 PD-2; `EXTENSION-RELAY` **1.8** §3.1.1; arch
    /// `ROUTING-2026-10-19-b` §1, carried by `-19-c`).
    ///
    /// ⭐ **This row exists because the two unit rows above could not see the
    /// call site, and that is the same defect one layer up.** They invoke
    /// `hop_authorized` directly, so deleting the `if !hop_authorized(..)`
    /// from `forward` leaves both of them **green** — a test path that does not
    /// reach the gate, measuring a gate nobody is obliged to call. Found by
    /// running that exact mutation; this row is what it owed.
    ///
    /// ⛔ **AND THE DISPOSITION IS WHAT PINS THE ORDER.** The next hop here is
    /// a live peer with a published profile, so the dial SUCCEEDS; the relay
    /// then holds no grant, so the gate refuses. Three outcomes are
    /// distinguishable and only one is conformant:
    ///
    /// - `Refused` → connected, then gated. **The ruling.**
    /// - `Unreachable` → the gate ran *before* the dial, or the dial failed.
    ///   This is py's defect — *"your gate runs before the connection exists,
    ///   so only `peers: [\"*\"]` gets through"* — and under 1.8 it is also a
    ///   §6.2.1 store the refusal must not trigger.
    /// - `Forwarded` → no gate at all. Ours, before this.
    #[tokio::test]
    async fn the_forward_connects_first_and_then_meets_the_gate() {
        use crate::transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};

        let registry = MemoryTransportRegistry::new();

        // ── The next hop: a real peer, listening. The dial must SUCCEED, or
        // this row cannot tell *gated* from *unreachable*. ──
        let next = crate::PeerBuilder::new()
            .identity_keypair(IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed(
                [0xc4; 32],
            )))
            .build()
            .unwrap();
        let next_pid = next.peer_id().to_string();
        let listener = MemoryListener::bind(next_pid.clone(), registry.clone()).unwrap();
        let next_shared = next.shared();
        next.start_engines(&next_shared);
        // `crate::runtime::spawn` returns `()` on wasm32 and a `JoinHandle`
        // natively; this lane is native-only and the handle is not needed —
        // the task ends when the registry drops.
        crate::runtime::spawn(async move {
            let _ = crate::server::run(listener, next_shared).await;
        });
        tokio::task::yield_now().await;

        // ── This relay's own resolution surface, with the next hop's profile
        // published where `get_or_connect` reads it. ──
        let relay_kp = IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0xc5; 32]));
        let local_pid = relay_kp.peer_id().to_string();
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        // v7.64 §1.4: the path segment is the hex of the remote's
        // `system/peer` content hash — derived, never read off the wire.
        let next_hex = IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0xc4; 32]))
            .peer_entity()
            .unwrap()
            .content_hash
            .to_hex();
        let profile = crate::transport_profile::TcpProfileData::for_local_listener(
            &next_pid,
            format!("memory://{next_pid}"),
            1_000,
        );
        let hash = cs.put(profile.to_entity()).unwrap();
        li.set(
            &format!("/{local_pid}/system/peer/transport/{next_hex}/primary"),
            hash,
        );

        let forwarder = PeerRelayForwarder::new(
            relay_kp.clone_identity(),
            cs.clone(),
            entity_store::Unhooked::over(li.clone()),
            Arc::new(MemoryConnector::new(registry.clone())),
            local_pid.clone(),
            entity_hash::HASH_ALGORITHM_SHA256,
            relay_kp.peer_entity().unwrap().content_hash,
        );

        let inner = Entity::new(entity_types::TYPE_ENVELOPE, vec![0x80]).unwrap();
        let outcome = forwarder
            .forward(ForwardCtx {
                destination: "z6MkSomeDestination",
                next_hop: &next_pid,
                is_terminal: false,
                ttl_hops: 3,
                onward_route: &[],
                expires_at: None,
                inner: &inner,
                // No grant: PD-2's *"a credential is not a grant"* arm.
                handler_grant: None,
                carried_inbox: None,
            })
            .await;

        match outcome {
            ForwardOutcome::Refused {
                status,
                code,
                message,
            } => {
                assert_eq!(
                    (status, code.as_str()),
                    (403, "capability_denied"),
                    "assert the PAIR — §1.4 PD-2's own code, and 1.8 §5.4's"
                );
                // ⛔ **WHICH SITE REFUSED, and this assertion is the row's
                // teeth rather than decoration.** 1.8 accepts either shape
                // from a *caller's* point of view — *"It may either send the
                // forward and pass the refusal back, or refuse at its own gate
                // after connecting"* — so `(403, capability_denied)` alone
                // CANNOT tell them apart, and the claim here is specifically
                // that OUR gate ran.
                //
                // ⚠ **Measured, not assumed: deleting the `if
                // !hop_authorized(..)` from `forward` left this row green
                // without it.** With the gate gone the hop reaches the next
                // peer, whose own grant to us does not cover
                // `system/relay:forward`, so its `403` comes back through the
                // propagation arm wearing the same status and code. One
                // mutation, two indistinguishable routes — exactly the
                // *a gate is only as wide as the shapes in it* failure, in a
                // test.
                assert!(
                    message.contains("PD-2"),
                    "⛔ the refusal must come from THIS peer's gate. A `(403, \
                     capability_denied)` that travelled back from the next hop is the \
                     same pair by a different route, and it is what this row reads as a \
                     pass when the gate call is deleted. Got: {message}"
                );
                assert!(
                    !message.contains("the next relay"),
                    "and specifically not the propagation arm's diagnostic: {message}"
                );
            }
            ForwardOutcome::Unreachable => panic!(
                "⛔ `Unreachable` means the gate ran BEFORE the dial, or the dial failed.                  The next hop is a live listening peer with a published profile, so this                  is the gate-before-connect defect — and under 1.8 it would also take                  the §6.2.1 store on a refusal"
            ),
            ForwardOutcome::Forwarded { .. } => panic!(
                "⛔ `Forwarded` means the hop never met the gate at all — the defect go                  named as `R-1` and fixed in itself as `G-M-5`"
            ),
        }
    }

    /// ⛔ **AN UNREACHABLE HOP IS `Unreachable`, NOT A GATE REFUSAL — AND THE
    /// ORDER IS WHAT MAKES THAT TRUE `[MUST]`** (`EXTENSION-RELAY` 1.8 §3.1.1
    /// and §6.2.1; py's **`SA-PY-98`**, `ROUTING-2026-10-20-a` §3).
    ///
    /// ⭐ **py routed this as a collision between two rulings, and it is a real
    /// one — but it is a collision for a relay whose gate lives in the KERNEL,
    /// not for one that owns its own dial.** Their argument, which we accept:
    ///
    /// > *"PD-2 may not refuse until it has connected … The hop cannot be
    /// > reached, so no credential exists, so the unrelaxed gate denies …
    /// > the relay sees a **refusal**, and §6.2.1 does not fire. But the hop
    /// > **was** unreachable, which is §6.2.1's trigger."*
    ///
    /// ⚠ **Their framing is the sharp part and it generalises past the relay:**
    /// *"the ordering makes **authorized** depend on **reachable**"*, so one
    /// transport failure reaches two predicates that demand opposite answers —
    /// and *"moving the gate behind the connection reintroduces the
    /// conflation in the kernel, where the relay cannot see it."*
    ///
    /// ⭐ **This tree is structurally clear of it, and this row is what makes
    /// that a measurement instead of an accident of statement order.** Our
    /// forwarder dials **explicitly** and returns `Unreachable` on the connect
    /// error *before* the gate is reached, so the two facts never pass through
    /// one predicate. The row drives the discriminating input: a next hop with
    /// no profile and no listener, with `handler_grant: None` — a ceiling that
    /// WOULD deny. `Refused` here would mean the gate had answered a transport
    /// question.
    ///
    /// ⚠ **Reported to arch as evidence rather than as a position on the
    /// ruling.** Whichever of py's three options arch takes, a forwarder that
    /// owns its dial can keep the facts apart; what we cannot speak to is a
    /// peer whose relay dispatches through the kernel, which is the shape py
    /// and go both have.
    #[tokio::test]
    async fn an_unreachable_hop_is_unreachable_and_not_a_gate_refusal() {
        use crate::transport::{MemoryConnector, MemoryTransportRegistry};

        // A registry with nothing bound in it: no listener, and no published
        // profile either, so `get_or_connect` cannot resolve OR dial.
        let registry = MemoryTransportRegistry::new();
        let relay_kp = IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0xc7; 32]));
        let local_pid = relay_kp.peer_id().to_string();
        let forwarder = PeerRelayForwarder::new(
            relay_kp.clone_identity(),
            Arc::new(MemoryContentStore::new()),
            entity_store::Unhooked::over(Arc::new(MemoryLocationIndex::new())),
            Arc::new(MemoryConnector::new(registry)),
            local_pid,
            entity_hash::HASH_ALGORITHM_SHA256,
            relay_kp.peer_entity().unwrap().content_hash,
        );

        let inner = Entity::new(entity_types::TYPE_ENVELOPE, vec![0x80]).unwrap();
        let outcome = forwarder
            .forward(ForwardCtx {
                destination: "z6MkNobodyHome",
                next_hop: "z6MkNobodyHome",
                is_terminal: false,
                ttl_hops: 3,
                onward_route: &[],
                expires_at: None,
                inner: &inner,
                // ⛔ **The discriminator: a ceiling that WOULD deny.** With a
                // grant this row would pass under either ordering, because a
                // reachable-and-authorized hop and an unreachable one differ
                // for an unrelated reason.
                handler_grant: None,
                carried_inbox: None,
            })
            .await;

        assert_eq!(
            outcome,
            ForwardOutcome::Unreachable,
            "⛔ SA-PY-98: a hop that could not be reached is §6.2.1's trigger, and the \
             gate must not have answered. `Refused` here would be an authorization gate \
             reporting a transport failure — the caller then gets `403 capability_denied` \
             *for a hop nobody was able to ask*, and the §6.2.1 store that was owed never \
             happens"
        );
    }

    /// The `authenticate` a relay's next-hop dial sends, read off the wire by
    /// a bare responder bound where the hop's profile points. `bound`: whether
    /// the forwarder was given the peer it dials as ([`PeerRelayForwarder::
    /// bind_shared`]). Returns the frame, the relay's peer id and the
    /// responder's identity.
    async fn the_authenticate_a_relay_hop_sends(
        bound: bool,
    ) -> (entity_entity::Envelope, String, Entity) {
        use crate::transport::{
            Listener, MemoryConnector, MemoryListener, MemoryTransportRegistry,
        };
        use entity_protocol::{
            build_responder_first_frame, default_advertised_hash_formats,
            default_advertised_key_types, default_advertised_protocols, hello_timestamp_now,
            HelloData,
        };
        use entity_wire::{encode_envelope, read_frame, write_frame};

        let registry = MemoryTransportRegistry::new();
        let next_kp = IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0xd4; 32]));
        let next_pid = next_kp.peer_id().to_string();
        let next_identity = next_kp.peer_entity().unwrap();
        let listener = MemoryListener::bind(next_pid.clone(), registry.clone()).unwrap();
        let responder = tokio::spawn(async move {
            let conn = listener.accept().await.expect("the relay dials the hop");
            let link = crate::session_link::respond_any(
                conn.reader,
                conn.writer,
                crate::session_link::Accepting {
                    plain: false,
                    tls13: false,
                },
            )
            .await
            .expect("the responder establishes");
            let hello = HelloData {
                peer_id: next_kp.peer_id().to_string(),
                protocols: default_advertised_protocols(),
                hash_formats: default_advertised_hash_formats(entity_hash::HASH_ALGORITHM_SHA256),
                key_types: default_advertised_key_types(),
                timestamp: hello_timestamp_now(),
                skew_ms: None,
            };
            let first =
                build_responder_first_frame(&next_kp, &link.binding, &hello, link.channel).unwrap();
            let (mut reader, mut writer) = (link.reader, link.writer);
            write_frame(&mut writer, &encode_envelope(&first))
                .await
                .unwrap();
            let bytes = read_frame(&mut reader, 1 << 24)
                .await
                .expect("the relay sends authenticate");
            decode_envelope(&bytes).expect("authenticate decodes")
        });

        // The relay: a real peer (its floor is what the grant carries), and a
        // forwarder over its stores with the hop's profile published.
        let relay_seed = [0xd5; 32];
        let relay = crate::PeerBuilder::new()
            .keypair(entity_crypto::Keypair::from_seed(relay_seed))
            .build()
            .unwrap();
        let shared = relay.shared();
        let local_pid = shared.peer_id.to_string();
        let profile = crate::transport_profile::TcpProfileData::for_local_listener(
            &next_pid,
            format!("memory://{next_pid}"),
            1_000,
        );
        let hash = shared.content_store.put(profile.to_entity()).unwrap();
        shared.pipeline.set(
            &format!(
                "/{local_pid}/system/peer/transport/{}/primary",
                next_identity.content_hash.to_hex()
            ),
            hash,
        );
        let forwarder = PeerRelayForwarder::new(
            IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed(relay_seed)),
            shared.content_store.clone(),
            shared.pipeline.clone(),
            Arc::new(MemoryConnector::new(registry.clone())),
            local_pid.clone(),
            entity_hash::HASH_ALGORITHM_SHA256,
            shared.identity_hash,
        );
        if bound {
            forwarder.bind_shared(&shared);
        }

        let inner = Entity::new(entity_types::TYPE_ENVELOPE, vec![0x80]).unwrap();
        let forward = tokio::spawn(async move {
            // The responder never answers authenticate; the outcome is not
            // the subject, the bytes the dial sent are.
            let _ = forwarder
                .forward(ForwardCtx {
                    destination: &next_pid,
                    next_hop: &next_pid,
                    is_terminal: false,
                    ttl_hops: 3,
                    onward_route: &[],
                    expires_at: None,
                    inner: &inner,
                    handler_grant: None,
                    carried_inbox: None,
                })
                .await;
        });
        let auth = tokio::time::timeout(std::time::Duration::from_secs(20), responder)
            .await
            .expect("the responder reads authenticate in time")
            .expect("join");
        forward.abort();
        (auth, local_pid, next_identity)
    }

    fn grant_of(auth: &entity_entity::Envelope) -> Option<entity_hash::Hash> {
        let params = auth
            .included
            .values()
            .find(|e| e.entity_type == entity_types::TYPE_AUTHENTICATE)
            .expect("authenticate params ride in included");
        entity_protocol::AuthenticateData::from_entity(params)
            .expect("the declaration decodes")
            .grant
    }

    /// ⛔ **G-25r-4: the relay hop is a dial, and it sends `authenticate.grant`**
    /// (core §4.4, *"a serving peer that dials sends `grant`"*; go `-25-s`:
    /// the capability system has no exempt connections). Driven through the
    /// real `forward`, so the row witnesses the forwarder's call site, not the
    /// mint. The grant verifies as the relay's, for the hop, from
    /// `authenticate`'s bytes alone (`minted_for`). **Mutation:** pass `None`
    /// for `grant_from` in `forward` — no grant, and this goes red.
    #[tokio::test]
    async fn g25r4_a_relay_hop_s_dial_carries_the_relay_s_grant() {
        let (auth, relay_pid, hop_identity) = the_authenticate_a_relay_hop_sends(true).await;
        let token = grant_of(&auth).expect(
            "core §4.4: the relay's next-hop dial is a dial, and sends `grant` — none carried",
        );
        let mut bundle = auth.included.clone();
        bundle.insert(hop_identity.content_hash, hop_identity.clone());
        assert!(
            entity_protocol::minted_for(&token, &bundle, &relay_pid, &hop_identity.content_hash),
            "the carried grant verifies as the relay's, for the hop"
        );
    }

    /// Control: a forwarder never bound to its peer has nothing to mint from,
    /// and its dial sends no `grant` — so the row above is the binding's.
    #[tokio::test]
    async fn an_unbound_forwarder_s_dial_sends_no_grant() {
        let (auth, _, _) = the_authenticate_a_relay_hop_sends(false).await;
        assert_eq!(grant_of(&auth), None);
    }
}

#![cfg(target_arch = "wasm32")]
// ⛔ **No `state.borrow()` is held across an `.await`.** `run_worker`'s
// onmessage `spawn_local`s every request independently, so a concurrent
// `borrow_mut()` (Init/CreatePeer/SetMetadata/Subscribe/RegisterBackendPeer)
// landing while a borrowing op was parked on a cold read panicked the worker.
// Every dispatched op takes an owning SDK future, drops the borrow, then
// awaits; `clippy::await_holding_refcell_ref` (denied by `make lint`'s wasm
// lane) is the enforcement point.
//! Library that hosts an entity-core peer SDK inside a dedicated Web Worker.
//!
//! # Usage
//!
//! Consumers ship a tiny wasm binary that depends on this crate and calls
//! [`run_worker`] with the set of handler factories compiled into their
//! binary:
//!
//! ```ignore
//! // consumer's wasm binary main entry (wasm-bindgen):
//! #[wasm_bindgen(start)]
//! pub fn worker_main() {
//!     entity_wasm_worker_host::run_worker(my_app::handler_factories());
//! }
//! ```
//!
//! Init parameters (persisted keypairs, primary peer id, handler selection)
//! arrive over the wire via `Request::Init`, not as `run_worker` args.
//! The worker boots, awaits the first postMessage, applies `InitParams`,
//! posts `Response::Ready`. Subsequent Requests are accepted only after
//! Ready.
//!
//! # What to pass for `handler_factories` (Phase 3.0 pilots)
//!
//! **Most consumers should pass `Vec::new()`.** The SDK's bootstrap
//! handlers — `system/tree`, `system/handler`, `system/protocol/connect`,
//! `system/type`, `system/capability` — are registered automatically by
//! `EntitySDK::builder().build()`. The factory list is only needed when
//! a consumer wants to expose a *custom* handler beyond the bootstrap set.
//!
//! A custom handler is a [`HandlerFactory::with_install`]: its closure
//! registers the handler on the Init primary through
//! `PeerContext::register_handler`, and it runs only when the main thread
//! names its pattern in `init.handlers`. A consumer with no custom handler
//! passes an empty Vec and an empty `init.handlers`.
//!
//! # Phase 1 implementation status
//!
//! The dispatch loop, init handshake, and the most-used L1 arms
//! (`Get`, `Put`, `List`, `Has`, `Remove`) are fully implemented. The
//! remaining arms return `WireError { kind: Unknown, message: "<op> not yet
//! wired in Phase 1" }` — the wire works, but actual SDK dispatch is
//! TODO. The egui Phase 3 integration + Phase 1 checkpoint validation
//! surface which arms need to ship next.
//!
//! Subscriptions are sketched: a `Request::Subscribe` registers an L1
//! callback with the SDK that re-emits events as `Event::Change`. The
//! initial `Event::Snapshot` derivation (list+fetch under the prefix) is
//! TODO — Phase 1 ships an empty initial snapshot, which exercises the
//! proxy's `snapshot_received` gate without requiring a fully populated
//! prefix.
//!
//! # Library, not binary
//!
//! Consumers do not fork this crate. They supply only the handler
//! factories their app needs; the dispatch logic stays here.

use entity_crypto::Keypair;
use entity_peer::{DispatchEvent, DispatchPhase, PeerConfig, WireEvent};
use entity_sdk::{ChangeType, EntitySDK, PeerContextBuilder, PeerMetadata, TreeChangeEvent};
use entity_wasm_worker_protocol::{
    conversions::ConversionError, BindingKind, CasFailure, CasFailureKind, ConnectPeerOk,
    CreatePeerOk, Event, InitParams, InspectFact, Request, RequestId, Response, SubId, WireCaps,
    WireDirection, WireEntity, WireError, WireErrorKind, WireExecuteOptions, WireHandlerInfo,
    WireHandlerResult, WireHash, WireListingEntry, WireMemoryStats, WirePeerMetadata,
    WireQueryResults, WireStoreMemory, WireTypeInfo, WireWebRtcConfig, PROTOCOL_VERSION,
};
use js_sys::Uint8Array;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use web_sys::{DedicatedWorkerGlobalScope, MessageEvent, MessagePort};

// ---------------------------------------------------------------------------
// Public API surface
// ---------------------------------------------------------------------------

/// Handler factory the consumer supplies at worker init. The `Init` flow
/// matches `init.handlers` names against the factory list; a missing factory
/// fails Init with an actionable error.
///
/// **A factory with an [`install`](Self::install) registers an app-defined
/// handler** on the Init primary, after the SDK is built and before `Ready`:
/// the closure is handed the primary's `PeerContext` and its peer id, and
/// calls `PeerContext::register_handler` itself — the handler's types live in
/// the consumer's crate, so the host never names them. The returned
/// [`RegisteredHandler`](entity_sdk::register_handler::RegisteredHandler) is
/// held for the Worker's lifetime (dropping it unregisters). A factory with no
/// `install` is validated by name only, as before.
///
/// ⚠ **Primary only.** Additional and dynamically-created peers are not
/// offered the factory list.
pub struct HandlerFactory {
    pub pattern: String,
    pub install: Option<HandlerInstall>,
}

/// What a [`HandlerFactory`] runs to register its handler: given the Init
/// primary's context and peer id, register and return the handle. `Err` is
/// logged and Init continues — the peer is up without that handler.
pub type HandlerInstall = Box<
    dyn Fn(
        Arc<entity_sdk::PeerContext>,
        String,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                Output = Result<entity_sdk::register_handler::RegisteredHandler, String>,
            >,
        >,
    >,
>;

impl HandlerFactory {
    /// A factory validated by name only — registers nothing.
    pub fn named(pattern: impl Into<String>) -> Self {
        Self {
            pattern: pattern.into(),
            install: None,
        }
    }

    /// A factory that registers its handler on the Init primary.
    pub fn with_install(pattern: impl Into<String>, install: HandlerInstall) -> Self {
        Self {
            pattern: pattern.into(),
            install: Some(install),
        }
    }
}

/// Library entry point. Consumer's wasm binary calls this from its
/// `#[wasm_bindgen(start)]` function.
///
/// Returns once the `onmessage` handler is installed. The JS event loop
/// keeps the worker alive — Rust ownership of the closures lives in the
/// `WorkerState` we leak into the handler.
pub fn run_worker(factories: Vec<HandlerFactory>) {
    let factory_map: HashMap<String, HandlerFactory> = factories
        .into_iter()
        .map(|f| (f.pattern.clone(), f))
        .collect();

    let state = Rc::new(RefCell::new(WorkerState {
        sdk: None,
        factories: factory_map,
        installed_handlers: Vec::new(),
        subscriptions: HashMap::new(),
        pending_control_port: None,
        control_client: None,
        inspect_enabled: HashMap::new(),
        webrtc: None,
    }));

    let global = js_sys::global()
        .dyn_into::<DedicatedWorkerGlobalScope>()
        .expect("run_worker must be called from a DedicatedWorkerGlobalScope context");

    install_onmessage(state, global);
}

// ---------------------------------------------------------------------------
// Worker state
// ---------------------------------------------------------------------------

struct WorkerState {
    /// `None` until `Request::Init` completes; `Some` thereafter.
    sdk: Option<EntitySDK>,
    /// Consumer-supplied factory map: matched against `InitParams::handlers`,
    /// and a requested factory's `install` runs on the Init primary.
    factories: HashMap<String, HandlerFactory>,
    /// The app-defined handlers `Init` registered, held for the Worker's
    /// lifetime — dropping a `RegisteredHandler` unregisters it.
    installed_handlers: Vec<entity_sdk::register_handler::RegisteredHandler>,
    /// Live L1 subscriptions keyed by our protocol's `SubId`. Dropping the
    /// `L1SubscriptionHandle` cancels the SDK-side subscription; we drop
    /// it when `Request::Unsubscribe` arrives.
    subscriptions: HashMap<SubId, entity_sdk::subscription::L1SubscriptionHandle>,
    /// Control port for cross-Worker MessagePort transport, captured
    /// from the FIRST inbound message's `event.ports()` (delivered
    /// alongside the Init request by `WebTransport::with_control_port`).
    /// `handle_init` reads-and-clears this to wire the
    /// `MessagePortConnector` + `MessagePortListener` for the SDK.
    /// `None` means the Worker boots without cross-Worker transport
    /// (legacy path — WS-only connector).
    pending_control_port: Option<MessagePort>,
    /// `ControlPortClient` retained after Init, so `handle_create_peer`
    /// can bind a `MessagePortListener` and build a per-peer connector
    /// for dynamically-created peers. `None` when the Worker boots
    /// without a control port.
    control_client: Option<std::rc::Rc<entity_peer::transport::ControlPortClient>>,
    /// Per-peer marshal-on-off flag for the inspect-hook plumbing
    /// (PROTOCOL v9, inspect-worker-arm design §4.3).
    /// Default-off — installed alongside each peer's substrate hooks so
    /// the closure can early-return when no sink is attached on the
    /// main-thread side. Consumers flip it via `Request::SetInspectEnabled`.
    /// Keys are local peer ids (primary + additional + dynamic).
    inspect_enabled: HashMap<String, Arc<AtomicBool>>,
    /// Worker-level WebRTC provisioning from `InitParams.webrtc` (PROTOCOL
    /// v11). Retained after Init so `handle_create_peer` can install an
    /// establisher on a peer created later — the per-peer enable flag rides
    /// `Request::CreatePeer` and this is the config it names.
    webrtc: Option<WireWebRtcConfig>,
}

// ---------------------------------------------------------------------------
// onmessage plumbing
// ---------------------------------------------------------------------------

fn install_onmessage(state: Rc<RefCell<WorkerState>>, global: DedicatedWorkerGlobalScope) {
    let onmessage = {
        let state = state.clone();
        let global = global.clone();
        Closure::wrap(Box::new(move |evt: MessageEvent| {
            // Cross-Worker transport: the main-thread proxy may transfer
            // a control port alongside the Init message. Capture it
            // before dispatching the request body so handle_init can
            // pick it up.
            if let Ok(port) = evt.ports().get(0).dyn_into::<MessagePort>() {
                state.borrow_mut().pending_control_port = Some(port);
            }

            let bytes = match evt.data().dyn_into::<Uint8Array>() {
                Ok(arr) => arr.to_vec(),
                Err(_) => {
                    web_sys::console::warn_1(&JsValue::from_str(
                        "wasm-worker-host: ignoring non-Uint8Array message from main thread",
                    ));
                    return;
                }
            };
            let request: Request = match ciborium::from_reader(bytes.as_slice()) {
                Ok(r) => r,
                Err(e) => {
                    web_sys::console::error_1(&JsValue::from_str(&format!(
                        "wasm-worker-host: failed to decode Request: {e}"
                    )));
                    return;
                }
            };
            let state = state.clone();
            let global = global.clone();
            wasm_bindgen_futures::spawn_local(async move {
                let response = dispatch(state, request, &global).await;
                send_response(&global, &response);
            });
        }) as Box<dyn FnMut(MessageEvent)>)
    };
    global.set_onmessage(Some(onmessage.as_ref().unchecked_ref()));
    // The closure must outlive the function — `forget` leaks it to JS-land.
    // The worker tab dies when the closure dies anyway (no other Rust
    // ownership keeps it alive).
    onmessage.forget();
}

fn send_response(global: &DedicatedWorkerGlobalScope, response: &Response) {
    let mut buf = Vec::new();
    if let Err(e) = ciborium::into_writer(response, &mut buf) {
        web_sys::console::error_1(&JsValue::from_str(&format!(
            "wasm-worker-host: CBOR encode of Response failed: {e}"
        )));
        return;
    }
    let arr = Uint8Array::new_with_length(buf.len() as u32);
    arr.copy_from(&buf);
    if let Err(e) = global.post_message(&arr) {
        web_sys::console::error_1(&JsValue::from_str(&format!(
            "wasm-worker-host: postMessage(response) failed: {e:?}"
        )));
    }
}

fn send_event(global: &DedicatedWorkerGlobalScope, event: &Event) {
    let mut buf = Vec::new();
    if let Err(e) = ciborium::into_writer(event, &mut buf) {
        web_sys::console::error_1(&JsValue::from_str(&format!(
            "wasm-worker-host: CBOR encode of Event failed: {e}"
        )));
        return;
    }
    let arr = Uint8Array::new_with_length(buf.len() as u32);
    arr.copy_from(&buf);
    if let Err(e) = global.post_message(&arr) {
        web_sys::console::error_1(&JsValue::from_str(&format!(
            "wasm-worker-host: postMessage(event) failed: {e:?}"
        )));
    }
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

async fn dispatch(
    state: Rc<RefCell<WorkerState>>,
    request: Request,
    global: &DedicatedWorkerGlobalScope,
) -> Response {
    match request {
        Request::Init { request_id, params } => handle_init(state, request_id, params).await,
        Request::Get {
            request_id,
            peer_id,
            path,
        } => handle_get(state, request_id, peer_id, path).await,
        Request::Put {
            request_id,
            peer_id,
            path,
            entity,
        } => handle_put(state, request_id, peer_id, path, entity).await,
        Request::List {
            request_id,
            peer_id,
            prefix,
        } => handle_list(state, request_id, peer_id, prefix).await,
        Request::Has {
            request_id,
            peer_id,
            path,
        } => handle_has(state, request_id, peer_id, path).await,
        Request::Remove {
            request_id,
            peer_id,
            path,
        } => handle_remove(state, request_id, peer_id, path).await,
        Request::RemoveCas {
            request_id,
            peer_id,
            path,
            expected,
        } => handle_remove_cas(state, request_id, peer_id, path, expected).await,
        Request::ContentGet {
            request_id,
            peer_id,
            hash,
        } => handle_content_get(state, request_id, peer_id, hash).await,
        Request::ContentPut {
            request_id,
            peer_id,
            entity,
        } => handle_content_put(state, request_id, peer_id, entity).await,
        Request::ContentHas {
            request_id,
            peer_id,
            hash,
        } => handle_content_has(state, request_id, peer_id, hash),
        Request::Subscribe {
            request_id,
            sub_id,
            peer_id,
            prefix,
        } => handle_subscribe(state, request_id, sub_id, peer_id, prefix, global.clone()).await,
        Request::Unsubscribe { request_id, sub_id } => {
            handle_unsubscribe(state, request_id, sub_id)
        }

        Request::PutCas {
            request_id,
            peer_id,
            path,
            entity,
            expected,
        } => handle_put_cas(state, request_id, peer_id, path, entity, expected).await,
        Request::Execute {
            request_id,
            peer_id,
            handler,
            operation,
            params,
            opts,
        } => handle_execute(state, request_id, peer_id, handler, operation, params, opts).await,
        Request::Query {
            request_id,
            peer_id,
            expression,
        } => handle_query(state, request_id, peer_id, expression).await,
        Request::Count {
            request_id,
            peer_id,
            expression,
        } => handle_count(state, request_id, peer_id, expression).await,
        Request::EntityCount {
            request_id,
            peer_id,
        } => handle_entity_count(state, request_id, peer_id),
        Request::PathCount {
            request_id,
            peer_id,
        } => handle_path_count(state, request_id, peer_id),
        Request::InboxList { request_id, .. } => Response::InboxList {
            request_id,
            result: Err(not_yet_wired("inbox_list")),
        },
        Request::InboxGet { request_id, .. } => Response::InboxGet {
            request_id,
            result: Err(not_yet_wired("inbox_get")),
        },
        Request::DiscoverHandlers {
            request_id,
            peer_id,
        } => handle_discover_handlers(state, request_id, peer_id).await,
        Request::DiscoverTypes {
            request_id,
            peer_id,
        } => handle_discover_types(state, request_id, peer_id).await,
        Request::RegisterBackendPeer {
            request_id,
            peer_id,
            label,
            listen_addresses,
        } => handle_register_backend_peer(state, request_id, peer_id, label, listen_addresses),
        Request::CreatePeer {
            request_id,
            label,
            webrtc_enabled,
        } => handle_create_peer(state, request_id, label, webrtc_enabled),
        Request::DeletePeer {
            request_id,
            peer_id,
        } => handle_delete_peer(state, request_id, peer_id),
        Request::SetMetadata {
            request_id,
            peer_id,
            metadata,
        } => handle_set_metadata(state, request_id, peer_id, metadata),
        Request::ConnectPeer {
            request_id,
            peer_id,
            address,
        } => handle_connect_peer(state, request_id, peer_id, address).await,
        Request::DisconnectPeer {
            request_id,
            peer_id,
            remote_peer_id,
        } => handle_disconnect_peer(state, request_id, peer_id, remote_peer_id),
        Request::RenewPeer {
            request_id,
            peer_id,
            remote_peer_id,
        } => handle_renew_peer(state, request_id, peer_id, remote_peer_id).await,
        Request::SetInspectEnabled {
            request_id,
            peer_id,
            enabled,
        } => handle_set_inspect_enabled(state, request_id, peer_id, enabled),
        Request::MemoryStats { request_id } => handle_memory_stats(state, request_id),
    }
}

fn not_yet_wired(op: &str) -> WireError {
    WireError {
        kind: WireErrorKind::Unknown,
        message: format!(
            "wasm-worker-host: '{op}' not yet wired in Phase 1. Implement in dispatch(). See \
             bindings/wasm-worker-host/src/lib.rs."
        ),
        detail: None,
    }
}

// ---------------------------------------------------------------------------
// Inspect-hook marshal layer (PROTOCOL v9)
//
// The closures below convert in-process substrate hook
// events (DispatchEvent / WireEvent / TreeChangeEvent) into the
// `InspectFact` wire shape, gate on the per-peer enabled flag, and
// post `Event::Inspect { peer_id, fact }` back to main.
//
// Why captured-`global` works on wasm32 despite the Send + Sync bound on
// hook fns: wasm-bindgen flags JsValue (and the web_sys wrappers
// erected on top of it) as Send + Sync on wasm32-unknown-unknown — the
// target has no real threads, so the bound is vacuously satisfied.
// Same trick `handle_subscribe` already uses for its `Event::Change`
// callback.
// ---------------------------------------------------------------------------

fn marshal_dispatch(ev: &DispatchEvent) -> InspectFact {
    let status = match &ev.phase {
        DispatchPhase::Entry => 0,
        DispatchPhase::Exit { status, .. } => *status,
    };
    InspectFact::Dispatch {
        request_id: ev.request_id.clone(),
        handler_uri: ev.target_uri.clone(),
        operation: ev.operation.clone(),
        status,
        // Substrate doesn't track entry→exit elapsed without state, and
        // the chain_id isn't surfaced on DispatchEvent. v9 ships None
        // for both; marshal layer absorbs any field churn here.
        elapsed_micros: None,
        chain_id: None,
    }
}

fn marshal_wire(ev: &WireEvent) -> InspectFact {
    let direction = match ev.direction {
        entity_peer::WireDirection::Recv => WireDirection::Inbound,
        entity_peer::WireDirection::Send => WireDirection::Outbound,
    };
    let frame_kind = match direction {
        // V7.9 post-handshake frames are EXECUTE / EXECUTE_RESPONSE only.
        WireDirection::Inbound => "execute".to_string(),
        WireDirection::Outbound => "execute_response".to_string(),
    };
    InspectFact::Wire {
        direction,
        peer_remote: if ev.peer_address.is_empty() {
            None
        } else {
            Some(ev.peer_address.clone())
        },
        frame_kind,
        bytes: ev.frame_bytes.len() as u32,
        request_id: if ev.request_id.is_empty() {
            None
        } else {
            Some(ev.request_id.clone())
        },
    }
}

fn marshal_binding(ev: &TreeChangeEvent) -> InspectFact {
    let kind = match ev.change_type {
        ChangeType::Created | ChangeType::Modified => BindingKind::Put,
        ChangeType::Deleted => BindingKind::Remove,
    };
    InspectFact::Binding {
        kind,
        path: ev.path.clone(),
        // entity_type would require a content-store lookup; intentionally
        // skipped per design §4.3 wire-chatter discipline.
        entity_type: None,
        content_hash: ev.new_hash.as_ref().map(|h| h.to_hex()),
        is_new: matches!(ev.change_type, ChangeType::Created),
    }
}

/// Install the three default-off inspect hooks on a PeerContextBuilder.
/// The closures capture `peer_id`, the enabled flag, and the worker's
/// global handle; they early-return when disabled to keep idle peers
/// zero-cost.
///
/// Returns the builder for chaining. The caller is responsible for
/// stashing `enabled` in `WorkerState::inspect_enabled` keyed by the
/// peer_id so `handle_set_inspect_enabled` can toggle it later.
fn install_inspect_hooks_on_builder(
    builder: PeerContextBuilder,
    peer_id: String,
    enabled: Arc<AtomicBool>,
    global: web_sys::DedicatedWorkerGlobalScope,
) -> PeerContextBuilder {
    let dispatch_pid = peer_id.clone();
    let dispatch_flag = enabled.clone();
    let dispatch_global = global.clone();
    let wire_pid = peer_id.clone();
    let wire_flag = enabled.clone();
    let wire_global = global.clone();
    let binding_pid = peer_id;
    let binding_flag = enabled;
    let binding_global = global;

    builder
        .with_dispatch_hook("worker/inspect-default", move |ev| {
            if !dispatch_flag.load(Ordering::Relaxed) {
                return;
            }
            send_event(
                &dispatch_global,
                &Event::Inspect {
                    peer_id: dispatch_pid.clone(),
                    fact: marshal_dispatch(ev),
                },
            );
        })
        .with_wire_hook("worker/inspect-default", move |ev| {
            if !wire_flag.load(Ordering::Relaxed) {
                return;
            }
            send_event(
                &wire_global,
                &Event::Inspect {
                    peer_id: wire_pid.clone(),
                    fact: marshal_wire(ev),
                },
            );
        })
        .with_binding_hook("worker/inspect-default", move |ev| {
            if !binding_flag.load(Ordering::Relaxed) {
                return;
            }
            send_event(
                &binding_global,
                &Event::Inspect {
                    peer_id: binding_pid.clone(),
                    fact: marshal_binding(ev),
                },
            );
        })
}

// ---------------------------------------------------------------------------
// Cross-Worker connector + listener binding (shared by handle_init + handle_create_peer)
// ---------------------------------------------------------------------------

/// Build the outbound `Connector` for a peer hosted in this Worker.
/// Each peer gets its own connector so its `MessagePortConnector`
/// can carry the source peer-id on `OpenChannel` (lets the broker
/// install one handler per port instead of per peer — see
/// `wasm-worker-proxy/src/broker.rs` lifecycle notes).
///
/// - If a control client is present: `MultiConnector` with
///   `xworker://` (per-peer `MessagePortConnector`) +
///   `ws://`/`wss://` (shared `BrowserWebSocketConnector`).
/// - Otherwise: plain `BrowserWebSocketConnector` (legacy path).
fn build_per_peer_connector(
    control_client: Option<&std::rc::Rc<entity_peer::transport::ControlPortClient>>,
    source_peer_id: &str,
) -> Arc<dyn entity_peer::transport::Connector> {
    match control_client {
        Some(client) => {
            let xworker: Arc<dyn entity_peer::transport::Connector> = Arc::new(
                entity_peer::transport::MessagePortConnector::new(client.clone(), source_peer_id),
            );
            let ws: Arc<dyn entity_peer::transport::Connector> =
                Arc::new(entity_peer::transport::BrowserWebSocketConnector);
            let multi = entity_peer::transport::MultiConnector::new()
                .with("xworker", xworker)
                .with("ws", ws.clone())
                .with("wss", ws);
            Arc::new(multi)
        }
        None => Arc::new(entity_peer::transport::BrowserWebSocketConnector),
    }
}

/// Default §6.5 carrier poll interval when `WireWebRtcConfig` names none.
///
/// The carrier is polled for the counterpart's offer/answer/candidates, so
/// this is load on the operator's signaling node, once per interval per
/// in-flight negotiation. 250ms is slow enough not to hammer a shared node and
/// fast enough that a negotiation is not dominated by poll latency.
const DEFAULT_WEBRTC_POLL_INTERVAL_MS: u64 = 250;

/// Default ceiling for one §6.5 negotiation when the config names none.
///
/// A **ceiling**, never a grant: §10.3's deadline belongs to the caller, and
/// `BrowserWebRtcEstablisher` takes the smaller of this and `ctx.remaining()`.
/// Raising it cannot make a dispatch wait longer than the dispatch allows.
const DEFAULT_WEBRTC_MAX_DEADLINE_MS: u64 = 15_000;

/// Build the §6.5 establisher for one peer, or say why it cannot be built.
///
/// # Why this can fail, and why that is reported rather than skipped
///
/// The Worker arm reaches `RTCPeerConnection` through the broker on the main
/// thread, which means it needs a control port. A peer asked to enable WebRTC
/// in a Worker that booted without one has no path to a `RTCPeerConnection` at
/// all — and the failure would otherwise be invisible: the peer builds fine,
/// dispatches fine, and simply never establishes anything. That is the same
/// silent-success shape as the v6 Subscribe bug, so an explicit
/// `webrtc_enabled: true` that cannot be honoured is an Init/CreatePeer error,
/// not a warning and not a no-op.
///
/// `carrier_keypair` is the peer's own identity, rebuilt from the same seed
/// the peer was built from: the carrier authenticates to the signaling node
/// **as this peer**, which is what makes the §6.1 coordination attributable.
fn build_webrtc_establisher(
    cfg: &WireWebRtcConfig,
    carrier_keypair: entity_crypto::IdentityKeypair,
    self_peer_id: &str,
    connector: Arc<dyn entity_peer::transport::Connector>,
    control_client: Option<&std::rc::Rc<entity_peer::transport::ControlPortClient>>,
    home_format: u8,
) -> Result<Arc<dyn entity_peer::live_establish::LiveEstablish>, String> {
    let control = control_client.ok_or_else(|| {
        format!(
            "peer '{self_peer_id}' requested webrtc_enabled but this Worker booted \
             without a control port; the §6.5 Worker arm reaches RTCPeerConnection \
             through the main-thread broker and has no path without one"
        )
    })?;

    let carrier = entity_peer::carrier::PeerCarrier::new(
        cfg.node_peer_id.clone(),
        cfg.node_addr.clone(),
        carrier_keypair,
        connector,
        home_format,
    );

    // Structurally parallel types across a deliberately decoupled crate
    // boundary — the worker-protocol crate is a serializable shadow and
    // `core/peer` must not depend on it — so the conversion happens here,
    // once, at the boundary that owns both.
    let ice_servers = cfg
        .ice_servers
        .iter()
        .map(|s| entity_peer::transport::WireIceServer {
            urls: s.urls.clone(),
            username: s.username.clone(),
            credential: s.credential.clone(),
        })
        .collect();

    Ok(Arc::new(
        entity_peer::worker_webrtc::BrowserWebRtcEstablisher::new(
            carrier,
            self_peer_id,
            control.clone(),
            cfg.poll_interval_ms
                .unwrap_or(DEFAULT_WEBRTC_POLL_INTERVAL_MS),
            cfg.max_deadline_ms
                .unwrap_or(DEFAULT_WEBRTC_MAX_DEADLINE_MS),
            // **Require.** The browser leg verifies §6.3 before any SDP reaches
            // `setRemoteDescription`, which is the whole of §7.4's discharge for
            // this substrate.
            //
            // This waited on a premise that was never true. The comment here
            // used to say it flips "when Go's deposit side lands" — but
            // `entity-core-go` has **no §6.5 deposit path at all** (their
            // correction, 2026-08-04, verified in their tree: every §6.5 payload
            // they construct is in `cmd/webrtc-vectors`, and every carrier
            // deposit they make is §6.1). There was no second implementation
            // coming. A §6.5 counterpart is always another peer running *this*
            // crate, and this crate has sealed its deposits since `d70f245`.
            //
            // So the tolerant variant was protecting nothing here and costing
            // the actual guarantee. What `Require` refuses is a build of this
            // crate older than the flip — which is exactly the mixed-build case
            // worth refusing **loudly**, since the alternative is silently
            // feeding unverified SDP to a browser's ICE stack.
            //
            // For `entity-browser-rust`: a `VerificationUnavailable` on this
            // path means the two ends are on different builds of this crate, not
            // a NAT problem. Reverting this one line to
            // `AllowUnverifiedPreContainer` restores the old behaviour if a rig
            // needs it mid-debug.
            entity_peer::worker_webrtc::VerificationPolicy::Require,
            ice_servers,
        ),
    ))
}

/// Bind a `MessagePortListener` for `peer_id` against the given
/// control client, start the peer's engines, and spawn its accept
/// loop. No-op if the peer is missing from the SDK. Engines start is
/// idempotent.
fn bind_xworker_listener(
    sdk: &EntitySDK,
    peer_id: &str,
    control: std::rc::Rc<entity_peer::transport::ControlPortClient>,
) {
    let Some(ctx) = sdk.peer(peer_id) else {
        web_sys::console::warn_1(&JsValue::from_str(&format!(
            "wasm-worker-host: bind_xworker_listener: no peer {} in SDK",
            peer_id
        )));
        return;
    };
    ctx.start_engines();
    let listener = entity_peer::transport::MessagePortListener::bind(peer_id.to_string(), control);
    let serve = ctx.serve(listener);
    let pid_for_log = peer_id.to_string();
    wasm_bindgen_futures::spawn_local(async move {
        if let Err(e) = serve.await {
            web_sys::console::error_1(&JsValue::from_str(&format!(
                "wasm-worker-host: xworker accept loop for {} exited: {e}",
                pid_for_log
            )));
        }
    });
}

// ---------------------------------------------------------------------------
// handle_init
// ---------------------------------------------------------------------------

async fn handle_init(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    params: InitParams,
) -> Response {
    // Inspect-hook plumbing (PROTOCOL v9): every peer this Worker hosts
    // gets a default-off enabled flag stashed in state under its peer id;
    // the substrate hooks installed below capture the flag and the
    // worker's global handle so they can post `Event::Inspect` once
    // marshalling is flipped on via `Request::SetInspectEnabled`.
    let global_for_hooks = match js_sys::global().dyn_into::<web_sys::DedicatedWorkerGlobalScope>()
    {
        Ok(g) => g,
        Err(_) => {
            return Response::Init {
                request_id,
                result: Some(WireError {
                    kind: WireErrorKind::Unknown,
                    message: "handle_init called outside DedicatedWorkerGlobalScope".into(),
                    detail: None,
                }),
            };
        }
    };
    // Reject double-init.
    if state.borrow().sdk.is_some() {
        return Response::Init {
            request_id,
            result: Some(WireError {
                kind: WireErrorKind::InvalidParams,
                message: "Init can only be called once; SDK already constructed".into(),
                detail: None,
            }),
        };
    }

    // Validate keypair seed length on primary peer.
    let primary_seed: [u8; 32] = match params.primary_peer.keypair_seed.clone().try_into() {
        Ok(s) => s,
        Err(_) => {
            return Response::Init {
                request_id,
                result: Some(WireError {
                    kind: WireErrorKind::InvalidParams,
                    message: "primary_peer.keypair_seed must be 32 bytes".into(),
                    detail: None,
                }),
            };
        }
    };
    let primary_keypair = Keypair::from_seed(primary_seed);
    // Derive the primary's peer-id pre-build so we can wire its
    // per-peer connector (which needs the source peer-id baked in for
    // OpenChannel.from_peer).
    let primary_pid = primary_keypair.peer_id().to_string();

    // Cross-Worker control plane:
    // - If the main thread transferred a control port alongside this
    //   Init message, build a shared `ControlPortClient` that backs a
    //   PER-PEER `MessagePortConnector` for each local peer. Each peer
    //   also binds a `MessagePortListener` for inbound demux.
    // - Otherwise the Worker boots WS-only (legacy path).
    let control_port = state.borrow_mut().pending_control_port.take();
    let control_client: Option<std::rc::Rc<entity_peer::transport::ControlPortClient>> =
        control_port.map(entity_peer::transport::ControlPortClient::new);

    let primary_connector = build_per_peer_connector(control_client.as_ref(), &primary_pid);

    // PROTOCOL v12: the peers that actually got a §6.5 establisher, reported on
    // `Ready`. Accumulated at the install sites rather than recomputed from
    // `webrtc_enabled` afterwards — a report derived from the request instead
    // of from the outcome would agree with the request by construction and
    // could never contradict it, which is the one thing it exists to do.
    let mut webrtc_installed: Vec<String> = Vec::new();

    // Build the SDK with the primary peer's keypair. Apply `.opfs(root)` if
    // the consumer requested durable storage; build_async() awaits OPFS
    // handle acquisition when applicable and is a sync passthrough when
    // not — safe to call unconditionally on wasm32.
    //
    // The connector MUST be wired here — Request::ConnectPeer dispatches
    // through the primary peer's PeerShared.connector, which is None by
    // default. Additional peers get it via `create_peer` below; the
    // primary peer used to silently default to None, surfacing as
    // "no connector configured" from `Peer::connect_to` (the bug fixed
    // here).
    let primary_inspect_enabled = Arc::new(AtomicBool::new(false));
    let primary_inspect_enabled_for_hooks = primary_inspect_enabled.clone();
    let primary_pid_for_hooks = primary_pid.clone();
    let global_for_primary_hooks = global_for_hooks.clone();

    let mut builder = EntitySDK::builder()
        .keypair(primary_keypair)
        // ⛔ browser-rust `B-163`: every Worker peer ran `debug_open_grants:
        // true` from the first release until 2026-11-18. Enforced, as core
        // `I-1` made `PeerManager` (`a46471c`): a debug posture is the
        // operator's choice, never this host's default.
        .config(PeerConfig::default())
        .connector(primary_connector)
        .with_dispatch_hook("worker/inspect-default", move |ev| {
            if !primary_inspect_enabled_for_hooks.load(Ordering::Relaxed) {
                return;
            }
            send_event(
                &global_for_primary_hooks,
                &Event::Inspect {
                    peer_id: primary_pid_for_hooks.clone(),
                    fact: marshal_dispatch(ev),
                },
            );
        });
    {
        let flag = primary_inspect_enabled.clone();
        let pid = primary_pid.clone();
        let global = global_for_hooks.clone();
        builder = builder.with_wire_hook("worker/inspect-default", move |ev| {
            if !flag.load(Ordering::Relaxed) {
                return;
            }
            send_event(
                &global,
                &Event::Inspect {
                    peer_id: pid.clone(),
                    fact: marshal_wire(ev),
                },
            );
        });
    }
    {
        let flag = primary_inspect_enabled.clone();
        let pid = primary_pid.clone();
        let global = global_for_hooks.clone();
        builder = builder.with_binding_hook("worker/inspect-default", move |ev| {
            if !flag.load(Ordering::Relaxed) {
                return;
            }
            send_event(
                &global,
                &Event::Inspect {
                    peer_id: pid.clone(),
                    fact: marshal_binding(ev),
                },
            );
        });
    }
    if let Some(root) = params.opfs_root.as_deref() {
        builder = builder.opfs(root);
    }

    // PROTOCOL v11 — the §6.5 establisher at the primary peer's §10.3 seam.
    //
    // Gated on the peer's OWN `webrtc_enabled`, not on `params.webrtc.is_some()`:
    // config present with nothing enabled is legal and inert. The config is the
    // capability; the flag is the decision.
    if params.primary_peer.webrtc_enabled {
        let Some(cfg) = params.webrtc.as_ref() else {
            return Response::Init {
                request_id,
                result: Some(WireError {
                    kind: WireErrorKind::InvalidParams,
                    message: format!(
                        "primary peer '{primary_pid}' has webrtc_enabled but InitParams.webrtc \
                         is absent; there is no signaling node to provision it against"
                    ),
                    detail: None,
                }),
            };
        };
        // The carrier authenticates to the node as this peer, so it needs the
        // peer's identity — rebuilt from the same seed rather than shared,
        // since the original was moved into the builder.
        match build_webrtc_establisher(
            cfg,
            Keypair::from_seed(primary_seed).into(),
            &primary_pid,
            build_per_peer_connector(control_client.as_ref(), &primary_pid),
            control_client.as_ref(),
            PeerConfig::default().home_hash_format,
        ) {
            Ok(seam) => {
                builder = builder.with_live_establish(seam);
                webrtc_installed.push(primary_pid.clone());
            }
            Err(message) => {
                return Response::Init {
                    request_id,
                    result: Some(WireError {
                        kind: WireErrorKind::InvalidParams,
                        message,
                        detail: None,
                    }),
                };
            }
        }
    }

    let mut sdk = match builder.build_async().await {
        Ok(sdk) => sdk,
        Err(e) => {
            return Response::Init {
                request_id,
                result: Some(WireError {
                    kind: WireErrorKind::Unknown,
                    message: format!("SDK build failed: {e}"),
                    detail: None,
                }),
            };
        }
    };

    // Sanity check that the derived primary_pid matches what the SDK
    // ended up using — if they ever diverge the per-peer connector's
    // source-id is wrong. Should be impossible (PeerId derivation is
    // deterministic from the keypair) but cheap insurance.
    debug_assert_eq!(primary_pid, sdk.default_peer_id());

    // Set primary peer metadata.
    sdk.set_metadata(
        &primary_pid,
        PeerMetadata {
            label: params.primary_peer.label.clone(),
            persisted: true,
            ..PeerMetadata::default()
        },
    );

    // Track the primary peer's inspect flag so SetInspectEnabled can
    // toggle it later. (Stashed in state after additional peers are
    // built — a single borrow_mut covers both.)
    let mut new_inspect_flags: HashMap<String, Arc<AtomicBool>> = HashMap::new();
    new_inspect_flags.insert(primary_pid.clone(), primary_inspect_enabled);

    // Add additional peers — each with its own per-peer connector so
    // the `MessagePortConnector` carries that peer's source id on
    // `OpenChannel.from_peer`. We build via PeerContextBuilder so we
    // can install the per-peer inspect hooks before `insert_peer`
    // takes ownership (per the SDK doc on insert_peer's intended use
    // case — multi-peer hosts wanting builder customization).
    let mut additional_peer_ids: Vec<String> = Vec::new();
    for pp in params.additional_peers {
        let seed: [u8; 32] = match pp.keypair_seed.try_into() {
            Ok(s) => s,
            Err(_) => {
                return Response::Init {
                    request_id,
                    result: Some(WireError {
                        kind: WireErrorKind::InvalidParams,
                        message: format!(
                            "additional peer '{}' keypair_seed must be 32 bytes",
                            pp.peer_id
                        ),
                        detail: None,
                    }),
                };
            }
        };
        let kp = Keypair::from_seed(seed);
        let pp_pid = kp.peer_id().to_string();
        let pp_connector = build_per_peer_connector(control_client.as_ref(), &pp_pid);
        let pp_flag = Arc::new(AtomicBool::new(false));
        let pp_builder = PeerContextBuilder::new()
            .keypair(kp)
            // ⛔ browser-rust `B-163` — enforced, as the primary above.
            .config(PeerConfig::default())
            .connector(pp_connector);
        let mut pp_builder = install_inspect_hooks_on_builder(
            pp_builder,
            pp_pid.clone(),
            pp_flag.clone(),
            global_for_hooks.clone(),
        );
        // PROTOCOL v11 — same per-peer gate as the primary. An additional peer
        // enables WebRTC at its own listing or not at all; it never inherits.
        if pp.webrtc_enabled {
            let Some(cfg) = params.webrtc.as_ref() else {
                return Response::Init {
                    request_id,
                    result: Some(WireError {
                        kind: WireErrorKind::InvalidParams,
                        message: format!(
                            "additional peer '{}' has webrtc_enabled but InitParams.webrtc \
                             is absent; there is no signaling node to provision it against",
                            pp.peer_id
                        ),
                        detail: None,
                    }),
                };
            };
            match build_webrtc_establisher(
                cfg,
                Keypair::from_seed(seed).into(),
                &pp_pid,
                build_per_peer_connector(control_client.as_ref(), &pp_pid),
                control_client.as_ref(),
                PeerConfig::default().home_hash_format,
            ) {
                Ok(seam) => {
                    pp_builder = pp_builder.with_live_establish(seam);
                    webrtc_installed.push(pp_pid.clone());
                }
                Err(message) => {
                    return Response::Init {
                        request_id,
                        result: Some(WireError {
                            kind: WireErrorKind::InvalidParams,
                            message,
                            detail: None,
                        }),
                    };
                }
            }
        }
        let ctx = match pp_builder.build() {
            Ok(c) => c,
            Err(e) => {
                return Response::Init {
                    request_id,
                    result: Some(WireError {
                        kind: WireErrorKind::Unknown,
                        message: format!("additional peer '{}' build failed: {e}", pp.peer_id),
                        detail: None,
                    }),
                };
            }
        };
        let metadata = PeerMetadata {
            label: pp.label,
            persisted: true,
            ..PeerMetadata::default()
        };
        match sdk.insert_peer_with_metadata(ctx, metadata) {
            Ok(pid) => {
                debug_assert_eq!(pid, pp_pid);
                new_inspect_flags.insert(pid.clone(), pp_flag);
                additional_peer_ids.push(pid);
            }
            Err(e) => {
                return Response::Init {
                    request_id,
                    result: Some(WireError {
                        kind: WireErrorKind::Unknown,
                        message: format!("additional peer '{}' insert failed: {e}", pp.peer_id),
                        detail: None,
                    }),
                };
            }
        }
    }

    // Cross-Worker transport: if a control port was wired above, bind
    // a `MessagePortListener` for EACH peer hosted in this Worker
    // (primary + additional). The shared `ControlPortClient` demuxes
    // incoming channels by `to_peer` to the matching listener, so
    // every peer is independently reachable via `xworker://<peer-id>`.
    //
    // Engines are started per peer before the accept loop spawns;
    // `start_engines` is idempotent. Connection-handler tasks live
    // for the lifetime of the Worker (no abort handle on
    // `spawn_local` — Worker termination owns task lifecycle).
    if let Some(control) = control_client.as_ref() {
        let mut pids_to_bind: Vec<String> = Vec::with_capacity(1 + additional_peer_ids.len());
        pids_to_bind.push(primary_pid.clone());
        pids_to_bind.extend(additional_peer_ids.iter().cloned());
        for pid in pids_to_bind {
            bind_xworker_listener(&sdk, &pid, control.clone());
        }
    }

    // Stash the control client on state so `handle_create_peer` can
    // build a per-peer connector + xworker listener for dynamically-
    // created peers. Also seed the per-peer inspect flags (primary +
    // additionals) so `handle_set_inspect_enabled` can toggle them.
    {
        let mut st = state.borrow_mut();
        st.control_client = control_client.clone();
        st.inspect_enabled.extend(new_inspect_flags);
        // PROTOCOL v11: retained so a peer created later can be provisioned
        // against the same signaling node this Worker was initialized with.
        st.webrtc = params.webrtc.clone();
    }

    // Handler registration. `params.handlers` selects which compiled-in
    // factories this instance registers (R7): every requested pattern must
    // have a factory, and a factory with an `install` registers its handler
    // on the primary now, before `Ready`, so no request reaches a peer that
    // advertises less than it was asked to serve.
    {
        let st_borrow = state.borrow();
        for requested in &params.handlers {
            if !st_borrow.factories.contains_key(&requested.pattern) {
                return Response::Init {
                    request_id,
                    result: Some(WireError {
                        kind: WireErrorKind::InvalidParams,
                        message: format!(
                            "requested handler '{}' has no factory in this worker binary",
                            requested.pattern
                        ),
                        detail: None,
                    }),
                };
            }
        }
    }
    if let Some(primary_ctx) = sdk.peer_arc(&primary_pid) {
        for requested in &params.handlers {
            // The owning future is built under the borrow and awaited after it.
            let fut = {
                let st = state.borrow();
                st.factories
                    .get(&requested.pattern)
                    .and_then(|f| f.install.as_ref())
                    .map(|install| install(primary_ctx.clone(), primary_pid.clone()))
            };
            let Some(fut) = fut else { continue };
            match fut.await {
                Ok(handle) => {
                    web_sys::console::info_1(&JsValue::from_str(&format!(
                        "wasm-worker-host: app handler '{}' registered on {primary_pid}",
                        requested.pattern
                    )));
                    state.borrow_mut().installed_handlers.push(handle);
                }
                Err(e) => web_sys::console::warn_1(&JsValue::from_str(&format!(
                    "wasm-worker-host: app handler '{}' did not register on {primary_pid} — the peer is up without it: {e}",
                    requested.pattern
                ))),
            }
        }
    }

    // Commit the SDK to state.
    state.borrow_mut().sdk = Some(sdk);

    // Post Ready. Per the protocol-version handshake (R1), the proxy
    // verifies PROTOCOL_VERSION matches; we always report our own.
    // `actual_capabilities` reports which optional kernel features
    // actually came up — reaching this branch means build_async()
    // succeeded, so if `opfs_root` was requested it is wired (failure
    // would have returned Response::Init with an error and never
    // reached here). See PROTOCOL_VERSION v8 docstring.
    Response::Ready {
        request_id,
        protocol_version: PROTOCOL_VERSION,
        sdk_version: env!("CARGO_PKG_VERSION").to_string(),
        actual_capabilities: Some(WireCaps {
            opfs_active: params.opfs_root.is_some(),
            webrtc_peers: webrtc_installed,
        }),
    }
}

// ---------------------------------------------------------------------------
// Per-method handlers
// ---------------------------------------------------------------------------
//
// Each handler:
//   1. Looks up the peer_context by peer_id (returns NotFound error if missing).
//   2. Calls the corresponding SDK method.
//   3. Maps the SDK result to the protocol Response variant via the
//      `conversions` feature on `wasm-worker-protocol`.
//
// The `dispatch_borrow!` shape (manual today; macro-able if it shows up
// >5 times) carefully manages the RefCell borrow: extract the owning
// future while holding the borrow, drop the borrow, then await. This
// avoids RefMut-across-await issues.

async fn handle_get(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    path: String,
) -> Response {
    let fut = {
        let st = state.borrow();
        let sdk = match st.sdk.as_ref() {
            Some(s) => s,
            None => {
                return Response::Get {
                    request_id,
                    result: Err(sdk_not_initialized()),
                }
            }
        };
        let peer_ctx = match sdk.peer(&peer_id) {
            Some(p) => p,
            None => {
                return Response::Get {
                    request_id,
                    result: Err(peer_not_found(&peer_id)),
                }
            }
        };
        // An owning future: the borrow is dropped before the await, so a
        // concurrent `borrow_mut` (Init, CreatePeer, …) does not panic.
        peer_ctx.get(&path)
    };
    let result = fut.await;
    match result {
        Ok(opt) => Response::Get {
            request_id,
            result: Ok(opt.map(WireEntity::from)),
        },
        Err(e) => Response::Get {
            request_id,
            result: Err(WireError::from(e)),
        },
    }
}

async fn handle_put(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    path: String,
    entity: WireEntity,
) -> Response {
    // Convert wire entity → SDK entity at the boundary.
    let sdk_entity = match entity_entity::Entity::try_from(entity) {
        Ok(e) => e,
        Err(e) => {
            return Response::Put {
                request_id,
                result: Err(conversion_error("put.entity", &e)),
            }
        }
    };

    let fut = {
        let st = state.borrow();
        let sdk = match st.sdk.as_ref() {
            Some(s) => s,
            None => {
                return Response::Put {
                    request_id,
                    result: Err(sdk_not_initialized()),
                }
            }
        };
        let peer_ctx = match sdk.peer(&peer_id) {
            Some(p) => p,
            None => {
                return Response::Put {
                    request_id,
                    result: Err(peer_not_found(&peer_id)),
                }
            }
        };
        // SDK's put returns `impl Future + 'static`. We can extract and drop the borrow.
        peer_ctx.put(path, sdk_entity)
    };
    let result = fut.await;
    match result {
        Ok((hash, entity_sdk::WriteOutcome::Committed)) => Response::Put {
            request_id,
            result: Ok(WireHash::from(hash)),
        },
        // Step 4: the SDK reports a `207` as a write that landed. The worker
        // wire carries a hash or an error, so a halt stays an error here, as
        // it was, saying what happened (a wire change would bump
        // `PROTOCOL_VERSION`).
        Ok((hash, entity_sdk::WriteOutcome::Halted(cascade))) => Response::Put {
            request_id,
            result: Err(WireError::from(entity_sdk::SdkError::TreeError(format!(
                "written as {hash}, and a consumer halted: {:?}",
                cascade
                    .consumers_halted
                    .iter()
                    .map(|h| h.consumer_name.as_str())
                    .collect::<Vec<_>>()
            )))),
        },
        Err(e) => Response::Put {
            request_id,
            result: Err(WireError::from(e)),
        },
    }
}

/// `PutCas`: the SDK's [`put_cas`](entity_sdk::PeerContext::put_cas), which
/// sends `expected_hash` and lets the kernel check it under the write (core
/// §3.9). **The zero hash is *expect absent*** — the wire field is not
/// optional, and zero is the kernel's own spelling. It was `not_yet_wired`:
/// the proxy sent `expected` and nothing executed it (`entity-browser-rust`
/// B-178).
///
/// A refusal is the inner `Err(CasFailure)`. Its `actual` is read **after**
/// the refusal, so it is what the path holds now — the re-read hint, not part
/// of the check, which the kernel already made.
async fn handle_put_cas(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    path: String,
    entity: WireEntity,
    expected: WireHash,
) -> Response {
    let fail = |e: WireError| Response::PutCas {
        request_id,
        result: Err(e),
    };
    let sdk_entity = match entity_entity::Entity::try_from(entity) {
        Ok(e) => e,
        Err(e) => return fail(conversion_error("put_cas.entity", &e)),
    };
    let expected = match entity_hash::Hash::try_from(expected) {
        Ok(h) => h,
        Err(e) => return fail(conversion_error("put_cas.expected", &e)),
    };
    let fut = {
        let st = state.borrow();
        let Some(sdk) = st.sdk.as_ref() else {
            return fail(sdk_not_initialized());
        };
        let Some(peer_ctx) = sdk.peer(&peer_id) else {
            return fail(peer_not_found(&peer_id));
        };
        peer_ctx.put_cas(
            path.clone(),
            sdk_entity,
            (!expected.is_zero()).then_some(expected),
        )
    };
    match fut.await {
        Ok((hash, entity_sdk::WriteOutcome::Committed)) => Response::PutCas {
            request_id,
            result: Ok(Ok(WireHash::from(hash))),
        },
        // As `handle_put`: the wire has no halted arm, so a halt is an error
        // that says the binding landed.
        Ok((hash, entity_sdk::WriteOutcome::Halted(cascade))) => {
            fail(WireError::from(entity_sdk::SdkError::TreeError(format!(
                "written as {hash}, and a consumer halted: {:?}",
                cascade
                    .consumers_halted
                    .iter()
                    .map(|h| h.consumer_name.as_str())
                    .collect::<Vec<_>>()
            ))))
        }
        Err(entity_sdk::SdkError::Conflict { .. }) => {
            let now = {
                let st = state.borrow();
                st.sdk
                    .as_ref()
                    .and_then(|s| s.peer(&peer_id))
                    .map(|p| p.get(&path))
            };
            let actual = match now {
                Some(get) => match get.await {
                    Ok(e) => e.map(|e| WireHash::from(e.content_hash)),
                    Err(e) => return fail(WireError::from(e)),
                },
                None => return fail(peer_not_found(&peer_id)),
            };
            let kind = if actual.is_some() {
                CasFailureKind::Mismatch
            } else {
                CasFailureKind::NotFound
            };
            Response::PutCas {
                request_id,
                result: Ok(Err(CasFailure { kind, actual })),
            }
        }
        Err(e) => fail(WireError::from(e)),
    }
}

async fn handle_list(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    prefix: String,
) -> Response {
    let fut = {
        let st = state.borrow();
        let sdk = match st.sdk.as_ref() {
            Some(s) => s,
            None => {
                return Response::List {
                    request_id,
                    result: Err(sdk_not_initialized()),
                }
            }
        };
        let peer_ctx = match sdk.peer(&peer_id) {
            Some(p) => p,
            None => {
                return Response::List {
                    request_id,
                    result: Err(peer_not_found(&peer_id)),
                }
            }
        };
        peer_ctx.list(&prefix)
    };
    let result = fut.await;
    match result {
        Ok(entries) => Response::List {
            request_id,
            // SDK's ListingEntry is `{ name, hash: Option<Hash> }`. Wire's
            // `WireListingEntry` requires a content_hash, so we filter out
            // hashless entries (directory-shaped listings). The proxy
            // wants the rooted path, so prepend the prefix.
            // Phase 1.x: extend WireListingEntry to mirror the SDK's
            // optional-hash shape exactly, with a PROTOCOL_VERSION bump.
            result: Ok(entries
                .into_iter()
                .filter_map(|e| {
                    e.hash.map(|h| {
                        let full = if prefix.ends_with('/') {
                            format!("{prefix}{}", e.name)
                        } else {
                            format!("{prefix}/{}", e.name)
                        };
                        WireListingEntry {
                            path: full,
                            content_hash: WireHash::from(h),
                        }
                    })
                })
                .collect()),
        },
        Err(e) => Response::List {
            request_id,
            result: Err(WireError::from(e)),
        },
    }
}

async fn handle_has(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    path: String,
) -> Response {
    let fut = {
        let st = state.borrow();
        let sdk = match st.sdk.as_ref() {
            Some(s) => s,
            None => {
                return Response::Has {
                    request_id,
                    result: Err(sdk_not_initialized()),
                }
            }
        };
        let peer_ctx = match sdk.peer(&peer_id) {
            Some(p) => p,
            None => {
                return Response::Has {
                    request_id,
                    result: Err(peer_not_found(&peer_id)),
                }
            }
        };
        peer_ctx.has(&path)
    };
    let result = fut.await;
    match result {
        Ok(b) => Response::Has {
            request_id,
            result: Ok(b),
        },
        Err(e) => Response::Has {
            request_id,
            result: Err(WireError::from(e)),
        },
    }
}

// ---------------------------------------------------------------------------
// Content-addressed store (v13+)
//
// These three are SYNCHRONOUS, unlike every tree handler above: they go
// through `StoreAccess` (L0), which is sync by construction — no dispatch, no
// capability check, no future to await. So there is no `state.borrow()` held
// across an await here, and the borrow-discipline comment at the top of this
// file does not apply to them.
//
// ⛔ A content put binds no path. Nothing fires a subscription, nothing bumps
// `generation`, and no Change event reaches the consumer's cache mirror — by
// design, because there is no key for one to be about.
// ---------------------------------------------------------------------------

/// Decode a wire hash, or say which field was malformed. Shared by the two
/// hash-keyed content verbs so one bad-length payload cannot produce two
/// different messages.
fn content_hash_arg(hash: &WireHash) -> Result<entity_hash::Hash, WireError> {
    entity_hash::Hash::try_from(hash).map_err(|e| conversion_error("hash", &e))
}

/// ⛔ Awaited (entity-browser-rust `B-72`): `get_by_hash` is the synchronous
/// read, which answers `None` for a held body still on disk, and since the
/// store keeps every body cold after a boot that `None` reached the consumer as
/// *the store does not hold it* for bytes it holds. `load` reads it; `Err` is
/// a held entity that could not be read, never absence.
async fn handle_content_get(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    hash: WireHash,
) -> Response {
    let hash = match content_hash_arg(&hash) {
        Ok(h) => h,
        Err(e) => {
            return Response::ContentGet {
                request_id,
                result: Err(e),
            }
        }
    };
    let lookup = {
        let st = state.borrow();
        let Some(sdk) = st.sdk.as_ref() else {
            return Response::ContentGet {
                request_id,
                result: Err(sdk_not_initialized()),
            };
        };
        let Some(peer_ctx) = sdk.peer(&peer_id) else {
            return Response::ContentGet {
                request_id,
                result: Err(peer_not_found(&peer_id)),
            };
        };
        // Owned: the borrow is dropped before the await, as in `handle_get`.
        peer_ctx.store().content_lookup()
    };
    match lookup.load(&hash).await {
        Ok(found) => Response::ContentGet {
            request_id,
            result: Ok(found.map(WireEntity::from)),
        },
        Err(e) => Response::ContentGet {
            request_id,
            result: Err(WireError {
                kind: WireErrorKind::Unknown,
                message: format!("the content entity is held and could not be read: {e}"),
                detail: None,
            }),
        },
    }
}

async fn handle_content_put(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    entity: WireEntity,
) -> Response {
    let entity = match entity_entity::Entity::try_from(entity) {
        Ok(e) => e,
        Err(e) => {
            return Response::ContentPut {
                request_id,
                result: Err(conversion_error("entity", &e)),
            }
        }
    };
    let fut = {
        let st = state.borrow();
        let Some(sdk) = st.sdk.as_ref() else {
            return Response::ContentPut {
                request_id,
                result: Err(sdk_not_initialized()),
            };
        };
        let Some(peer_ctx) = sdk.peer(&peer_id) else {
            return Response::ContentPut {
                request_id,
                result: Err(peer_not_found(&peer_id)),
            };
        };
        // Kept before it is answered (K-55): the awaited content put, its owning
        // future taken out from under the state borrow before it is awaited.
        peer_ctx.store().put_content_async(entity)
    };
    match fut.await {
        Ok(h) => Response::ContentPut {
            request_id,
            result: Ok(WireHash::from(h)),
        },
        Err(e) => Response::ContentPut {
            request_id,
            result: Err(WireError::from(e)),
        },
    }
}

fn handle_content_has(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    hash: WireHash,
) -> Response {
    let hash = match content_hash_arg(&hash) {
        Ok(h) => h,
        Err(e) => {
            return Response::ContentHas {
                request_id,
                result: Err(e),
            }
        }
    };
    let st = state.borrow();
    let Some(sdk) = st.sdk.as_ref() else {
        return Response::ContentHas {
            request_id,
            result: Err(sdk_not_initialized()),
        };
    };
    let Some(peer_ctx) = sdk.peer(&peer_id) else {
        return Response::ContentHas {
            request_id,
            result: Err(peer_not_found(&peer_id)),
        };
    };
    Response::ContentHas {
        request_id,
        result: Ok(peer_ctx.store().has_content(&hash)),
    }
}

/// `RemoveCas`: the SDK's [`remove_cas`](entity_sdk::PeerContext::remove_cas),
/// the kernel checking `expected_hash` under the removal. A refusal is
/// `Ok(Some(CasFailure))`, its `actual` read after the refusal as
/// [`handle_put_cas`] does: the re-read hint, not part of the check.
async fn handle_remove_cas(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    path: String,
    expected: WireHash,
) -> Response {
    let fail = |e: WireError| Response::RemoveCas {
        request_id,
        result: Err(e),
    };
    let expected = match entity_hash::Hash::try_from(expected) {
        Ok(h) => h,
        Err(e) => return fail(conversion_error("remove_cas.expected", &e)),
    };
    let fut = {
        let st = state.borrow();
        let Some(sdk) = st.sdk.as_ref() else {
            return fail(sdk_not_initialized());
        };
        let Some(peer_ctx) = sdk.peer(&peer_id) else {
            return fail(peer_not_found(&peer_id));
        };
        peer_ctx.remove_cas(&path, expected)
    };
    match fut.await {
        Ok(()) => Response::RemoveCas {
            request_id,
            result: Ok(None),
        },
        Err(entity_sdk::SdkError::Conflict { .. }) => {
            let now = {
                let st = state.borrow();
                st.sdk
                    .as_ref()
                    .and_then(|s| s.peer(&peer_id))
                    .map(|p| p.get(&path))
            };
            let actual = match now {
                Some(get) => match get.await {
                    Ok(e) => e.map(|e| WireHash::from(e.content_hash)),
                    Err(e) => return fail(WireError::from(e)),
                },
                None => return fail(peer_not_found(&peer_id)),
            };
            let kind = if actual.is_some() {
                CasFailureKind::Mismatch
            } else {
                CasFailureKind::NotFound
            };
            Response::RemoveCas {
                request_id,
                result: Ok(Some(CasFailure { kind, actual })),
            }
        }
        Err(e) => fail(WireError::from(e)),
    }
}

async fn handle_remove(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    path: String,
) -> Response {
    let fut = {
        let st = state.borrow();
        let sdk = match st.sdk.as_ref() {
            Some(s) => s,
            None => {
                return Response::Remove {
                    request_id,
                    result: Err(sdk_not_initialized()),
                }
            }
        };
        let peer_ctx = match sdk.peer(&peer_id) {
            Some(p) => p,
            None => {
                return Response::Remove {
                    request_id,
                    result: Err(peer_not_found(&peer_id)),
                }
            }
        };
        peer_ctx.remove(&path)
    };
    let result = fut.await;
    match result {
        Ok(b) => Response::Remove {
            request_id,
            result: Ok(b),
        },
        Err(e) => Response::Remove {
            request_id,
            result: Err(WireError::from(e)),
        },
    }
}

async fn handle_execute(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    handler: String,
    operation: String,
    params: WireEntity,
    opts: WireExecuteOptions,
) -> Response {
    // `resource_*` and (v18) `capability` cross; the other ExecuteOptions
    // fields are not modeled (`conversions.rs`, `WireExecuteOptions`).
    let sdk_params = match entity_entity::Entity::try_from(params) {
        Ok(e) => e,
        Err(e) => {
            return Response::Execute {
                request_id,
                result: Err(conversion_error("execute.params", &e)),
            };
        }
    };
    let sdk_opts = match entity_handler::ExecuteOptions::try_from(opts) {
        Ok(o) => o,
        Err(e) => {
            return Response::Execute {
                request_id,
                result: Err(conversion_error("execute.opts", &e)),
            };
        }
    };

    let fut = {
        let st = state.borrow();
        let sdk = match st.sdk.as_ref() {
            Some(s) => s,
            None => {
                return Response::Execute {
                    request_id,
                    result: Err(sdk_not_initialized()),
                }
            }
        };
        let peer_ctx = match sdk.peer(&peer_id) {
            Some(p) => p,
            None => {
                return Response::Execute {
                    request_id,
                    result: Err(peer_not_found(&peer_id)),
                }
            }
        };
        // PeerContext::execute returns an owning future; extract and drop the
        // borrow before awaiting (matches handle_put's pattern).
        peer_ctx.execute(handler, operation, sdk_params, sdk_opts)
    };
    let result = fut.await;
    match result {
        Ok(hr) => Response::Execute {
            request_id,
            result: Ok(WireHandlerResult::from(hr)),
        },
        Err(e) => Response::Execute {
            request_id,
            result: Err(WireError::from(e)),
        },
    }
}

async fn handle_query(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    expression: WireEntity,
) -> Response {
    let sdk_expression = match entity_entity::Entity::try_from(expression) {
        Ok(e) => e,
        Err(e) => {
            return Response::Query {
                request_id,
                result: Err(conversion_error("query.expression", &e)),
            };
        }
    };
    let fut = {
        let st = state.borrow();
        let sdk = match st.sdk.as_ref() {
            Some(s) => s,
            None => {
                return Response::Query {
                    request_id,
                    result: Err(sdk_not_initialized()),
                }
            }
        };
        let peer_ctx = match sdk.peer(&peer_id) {
            Some(p) => p,
            None => {
                return Response::Query {
                    request_id,
                    result: Err(peer_not_found(&peer_id)),
                }
            }
        };
        peer_ctx.query(sdk_expression)
    };
    let result = fut.await;
    match result {
        Ok(q) => Response::Query {
            request_id,
            result: Ok(WireQueryResults::from(q)),
        },
        Err(e) => Response::Query {
            request_id,
            result: Err(WireError::from(e)),
        },
    }
}

async fn handle_count(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    expression: WireEntity,
) -> Response {
    let sdk_expression = match entity_entity::Entity::try_from(expression) {
        Ok(e) => e,
        Err(e) => {
            return Response::Count {
                request_id,
                result: Err(conversion_error("count.expression", &e)),
            };
        }
    };
    let fut = {
        let st = state.borrow();
        let sdk = match st.sdk.as_ref() {
            Some(s) => s,
            None => {
                return Response::Count {
                    request_id,
                    result: Err(sdk_not_initialized()),
                }
            }
        };
        let peer_ctx = match sdk.peer(&peer_id) {
            Some(p) => p,
            None => {
                return Response::Count {
                    request_id,
                    result: Err(peer_not_found(&peer_id)),
                }
            }
        };
        peer_ctx.count(sdk_expression)
    };
    let result = fut.await;
    match result {
        Ok(n) => Response::Count {
            request_id,
            result: Ok(n),
        },
        Err(e) => Response::Count {
            request_id,
            result: Err(WireError::from(e)),
        },
    }
}

async fn handle_discover_handlers(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
) -> Response {
    let read = {
        let st = state.borrow();
        let sdk = match st.sdk.as_ref() {
            Some(s) => s,
            None => {
                return Response::DiscoverHandlers {
                    request_id,
                    result: Err(sdk_not_initialized()),
                }
            }
        };
        let peer_ctx = match sdk.peer(&peer_id) {
            Some(p) => p,
            None => {
                return Response::DiscoverHandlers {
                    request_id,
                    result: Err(peer_not_found(&peer_id)),
                }
            }
        };
        // ⭐ `discover_handler_bindings`, NOT `discover_handlers` — the latter is a
        // projection that drops the binding path, and the binding is the key a
        // dispatch resolves through (core §6.6). Filling the wire from the
        // projection is what made the Worker arm unable to answer *is X installed*
        // while the Direct arm could (`K-29`, `entity-browser-rust`). The sort order
        // is the SDK's: by binding.
        // An owning future: the state borrow ends before the read waits. A
        // manifest that cannot be read is an error on the wire, never a handler
        // missing from it (K-57).
        peer_ctx.discover_handler_bindings()
    };
    Response::DiscoverHandlers {
        request_id,
        result: read
            .await
            .map(|list| list.into_iter().map(WireHandlerInfo::from).collect())
            .map_err(WireError::from),
    }
}

async fn handle_discover_types(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
) -> Response {
    let read = {
        let st = state.borrow();
        let sdk = match st.sdk.as_ref() {
            Some(s) => s,
            None => {
                return Response::DiscoverTypes {
                    request_id,
                    result: Err(sdk_not_initialized()),
                }
            }
        };
        let peer_ctx = match sdk.peer(&peer_id) {
            Some(p) => p,
            None => {
                return Response::DiscoverTypes {
                    request_id,
                    result: Err(peer_not_found(&peer_id)),
                }
            }
        };
        peer_ctx.discover_types()
    };
    Response::DiscoverTypes {
        request_id,
        result: read
            .await
            .map(|list| list.into_iter().map(WireTypeInfo::from).collect())
            .map_err(WireError::from),
    }
}

fn handle_entity_count(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
) -> Response {
    let st = state.borrow();
    let sdk = match st.sdk.as_ref() {
        Some(s) => s,
        None => {
            return Response::EntityCount {
                request_id,
                result: Err(sdk_not_initialized()),
            }
        }
    };
    let peer_ctx = match sdk.peer(&peer_id) {
        Some(p) => p,
        None => {
            return Response::EntityCount {
                request_id,
                result: Err(peer_not_found(&peer_id)),
            }
        }
    };
    Response::EntityCount {
        request_id,
        result: Ok(peer_ctx.entity_count() as u64),
    }
}

fn handle_path_count(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
) -> Response {
    let st = state.borrow();
    let sdk = match st.sdk.as_ref() {
        Some(s) => s,
        None => {
            return Response::PathCount {
                request_id,
                result: Err(sdk_not_initialized()),
            }
        }
    };
    let peer_ctx = match sdk.peer(&peer_id) {
        Some(p) => p,
        None => {
            return Response::PathCount {
                request_id,
                result: Err(peer_not_found(&peer_id)),
            }
        }
    };
    Response::PathCount {
        request_id,
        result: Ok(peer_ctx.path_count() as u64),
    }
}

fn handle_create_peer(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    label: Option<String>,
    webrtc_enabled: bool,
) -> Response {
    // Generate keypair inside the worker — `getrandom`'s `js` feature
    // is enabled, so this works in the browser. Seed bytes round-trip to
    // the consumer for localStorage persistence (the host doesn't keep
    // them; the peer rebuilds from the seed on next Init).
    let keypair = Keypair::generate();
    let seed = keypair.secret_key_bytes();
    // Derive peer-id pre-create so we can bake it into the per-peer
    // MessagePortConnector (OpenChannel.from_peer needs the source id).
    let new_pid = keypair.peer_id().to_string();

    // ⛔ browser-rust `B-163` — enforced, as the primary in `init`.
    let config = PeerConfig::default();

    let control_client = state.borrow().control_client.clone();
    let connector = build_per_peer_connector(control_client.as_ref(), &new_pid);

    // Inspect-hook plumbing — default-off flag installed alongside the
    // new peer's substrate hooks (PROTOCOL v9). Built via
    // PeerContextBuilder + insert_peer so the per-peer hooks are wired
    // before SDK ownership.
    let global_for_hooks = match js_sys::global().dyn_into::<web_sys::DedicatedWorkerGlobalScope>()
    {
        Ok(g) => g,
        Err(_) => {
            return Response::CreatePeer {
                request_id,
                result: Err(WireError {
                    kind: WireErrorKind::Unknown,
                    message: "handle_create_peer called outside DedicatedWorkerGlobalScope".into(),
                    detail: None,
                }),
            };
        }
    };
    let flag = Arc::new(AtomicBool::new(false));
    let builder = PeerContextBuilder::new()
        .keypair(keypair)
        .config(config)
        .connector(connector.clone());
    let mut builder =
        install_inspect_hooks_on_builder(builder, new_pid.clone(), flag.clone(), global_for_hooks);

    // PROTOCOL v11 — a peer created after Init opts in at ITS creation. This
    // is the third and last build site, and the reason `webrtc_enabled` rides
    // `Request::CreatePeer` rather than living only on `PersistedPeer`:
    // without it, a dynamically-created peer could only ever inherit, which is
    // the silent-default shape the per-peer flag exists to prevent.
    if webrtc_enabled {
        let cfg = state.borrow().webrtc.clone();
        let Some(cfg) = cfg else {
            return Response::CreatePeer {
                request_id,
                result: Err(WireError {
                    kind: WireErrorKind::InvalidParams,
                    message: "CreatePeer requested webrtc_enabled but this Worker was \
                              initialized without InitParams.webrtc; there is no signaling \
                              node to provision it against"
                        .into(),
                    detail: None,
                }),
            };
        };
        match build_webrtc_establisher(
            &cfg,
            Keypair::from_seed(seed).into(),
            &new_pid,
            connector,
            control_client.as_ref(),
            PeerConfig::default().home_hash_format,
        ) {
            Ok(seam) => builder = builder.with_live_establish(seam),
            Err(message) => {
                return Response::CreatePeer {
                    request_id,
                    result: Err(WireError {
                        kind: WireErrorKind::InvalidParams,
                        message,
                        detail: None,
                    }),
                };
            }
        }
    }

    let ctx = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            return Response::CreatePeer {
                request_id,
                result: Err(WireError {
                    kind: WireErrorKind::Unknown,
                    message: format!("create_peer build failed: {e}"),
                    detail: None,
                }),
            };
        }
    };

    let metadata = PeerMetadata {
        label: label.clone(),
        persisted: true,
        ..PeerMetadata::default()
    };

    let peer_id = {
        let mut st = state.borrow_mut();
        let sdk = match st.sdk.as_mut() {
            Some(s) => s,
            None => {
                return Response::CreatePeer {
                    request_id,
                    result: Err(sdk_not_initialized()),
                };
            }
        };

        let pid = match sdk.insert_peer_with_metadata(ctx, metadata.clone()) {
            Ok(id) => id,
            Err(e) => {
                return Response::CreatePeer {
                    request_id,
                    result: Err(WireError {
                        kind: WireErrorKind::Unknown,
                        message: format!("create_peer insert failed: {e}"),
                        detail: None,
                    }),
                };
            }
        };
        debug_assert_eq!(pid, new_pid);

        // Bind an xworker listener for the new peer if we have a control
        // client. Reuses the same `ControlPortClient`/port handler as the
        // primary — no new port-handler installation, no risk of the
        // shared-port-lifecycle bug from the earlier per-peer-closure
        // shape.
        if let Some(control) = control_client {
            bind_xworker_listener(sdk, &pid, control);
        }
        pid
    };
    state
        .borrow_mut()
        .inspect_enabled
        .insert(peer_id.clone(), flag);

    Response::CreatePeer {
        request_id,
        result: Ok(CreatePeerOk {
            peer_id,
            keypair_seed: seed.to_vec(),
            metadata: WirePeerMetadata::from(metadata),
            // v12. True only on the path that actually installed a seam: the
            // `Err` arm above returns before here, so this cannot report an
            // install that did not happen.
            webrtc_active: webrtc_enabled,
        }),
    }
}

fn handle_delete_peer(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
) -> Response {
    // Snapshot control_client before borrowing mut for sdk access —
    // need it after remove_peer to unregister the listener.
    let control = state.borrow().control_client.clone();

    let mut st = state.borrow_mut();
    let sdk = match st.sdk.as_mut() {
        Some(s) => s,
        None => {
            return Response::DeletePeer {
                request_id,
                result: Some(sdk_not_initialized()),
            }
        }
    };
    let removed = sdk.remove_peer(&peer_id);

    // Unregister the xworker listener ONLY if remove_peer succeeded.
    // remove_peer returns false for "not found" (no listener to clean
    // up anyway) or "is the primary peer" (peer is still alive and
    // must remain xworker-reachable). Doing this in either order has
    // tradeoffs:
    // - unregister-then-remove risks silently killing the primary's
    //   reachability on a failed delete (the primary stays alive but
    //   stops accepting xworker connections).
    // - remove-then-unregister means a racing inbound channel for the
    //   peer arrives at a listener whose SDK side is already gone, so
    //   handle_connection fails the handshake — but that's a clean,
    //   observable failure (remote sees error) rather than silent
    //   capability loss for an unrelated peer.
    if removed {
        if let Some(c) = control {
            c.unregister_listener(&peer_id);
        }
        st.inspect_enabled.remove(&peer_id);
    }

    Response::DeletePeer {
        request_id,
        result: if removed {
            None
        } else {
            Some(WireError {
                kind: WireErrorKind::NotFound,
                message: format!("delete_peer: '{peer_id}' not found or is the primary peer"),
                detail: None,
            })
        },
    }
}

fn handle_set_metadata(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    metadata: WirePeerMetadata,
) -> Response {
    let mut st = state.borrow_mut();
    let sdk = match st.sdk.as_mut() {
        Some(s) => s,
        None => {
            return Response::SetMetadata {
                request_id,
                result: Some(sdk_not_initialized()),
            }
        }
    };
    if sdk.peer(&peer_id).is_none() {
        return Response::SetMetadata {
            request_id,
            result: Some(peer_not_found(&peer_id)),
        };
    }
    sdk.set_metadata(&peer_id, PeerMetadata::from(metadata));
    Response::SetMetadata {
        request_id,
        result: None,
    }
}

async fn handle_connect_peer(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    address: String,
) -> Response {
    // `PeerContext::connect_to` returns an owned future, so the borrow on
    // WorkerState drops before we await on the network. It dials through the
    // kernel's `remote::connect_and_pool`, the SAME primitive `Peer::connect_to`
    // runs, so the four post-handshake writes land (most importantly the
    // Amendment 12 §A3 `system/peer/status=connected` liveness surface and §5
    // keepalive), the §6.11(b) reentry dispatch is kept, and the endpoint is
    // rebound. (A hand-rolled `perform_connect_with_dispatch` + `remote.insert`
    // here once dropped all four.)
    let connect = {
        let st = state.borrow();
        let sdk = match st.sdk.as_ref() {
            Some(s) => s,
            None => {
                return Response::ConnectPeer {
                    request_id,
                    result: Err(sdk_not_initialized()),
                };
            }
        };
        let peer_ctx = match sdk.peer(&peer_id) {
            Some(p) => p,
            None => {
                return Response::ConnectPeer {
                    request_id,
                    result: Err(peer_not_found(&peer_id)),
                };
            }
        };
        peer_ctx.connect_to(&address)
    };
    let remote_peer_id = match connect.await {
        Ok(id) => id,
        Err(e) => {
            return Response::ConnectPeer {
                request_id,
                result: Err(WireError {
                    kind: WireErrorKind::Unknown,
                    message: format!("connect to {address}: {e}"),
                    detail: None,
                }),
            };
        }
    };

    Response::ConnectPeer {
        request_id,
        result: Ok(ConnectPeerOk { remote_peer_id }),
    }
}

/// Evict the pooled outbound connection `peer_id → remote_peer_id`, so the
/// next dial re-handshakes fresh (adopting any grant authored since). Purely
/// local + synchronous — `RemoteState::remove` drops the pool entry; the last
/// `Arc` drop closes the socket. Absent entry = success (idempotent).
fn handle_disconnect_peer(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    remote_peer_id: String,
) -> Response {
    let st = state.borrow();
    let sdk = match st.sdk.as_ref() {
        Some(s) => s,
        None => {
            return Response::DisconnectPeer {
                request_id,
                result: Some(sdk_not_initialized()),
            };
        }
    };
    let peer_ctx = match sdk.peer(&peer_id) {
        Some(p) => p,
        None => {
            return Response::DisconnectPeer {
                request_id,
                result: Some(peer_not_found(&peer_id)),
            };
        }
    };
    peer_ctx.disconnect(&remote_peer_id);
    Response::DisconnectPeer {
        request_id,
        result: None,
    }
}

/// `connect:renew` over the pooled connection `peer_id → remote_peer_id` — the
/// Worker twin of `PeerContext::renew`, whose owned future lets the borrow
/// drop before the await, as `handle_connect_peer` does.
async fn handle_renew_peer(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    remote_peer_id: String,
) -> Response {
    let renew = {
        let st = state.borrow();
        let Some(sdk) = st.sdk.as_ref() else {
            return Response::RenewPeer {
                request_id,
                result: Err(sdk_not_initialized()),
            };
        };
        let Some(peer_ctx) = sdk.peer(&peer_id) else {
            return Response::RenewPeer {
                request_id,
                result: Err(peer_not_found(&peer_id)),
            };
        };
        peer_ctx.renew(&remote_peer_id)
    };
    let result = renew.await.map(|h| h.to_hex()).map_err(|e| WireError {
        kind: WireErrorKind::Unknown,
        message: format!("renew {remote_peer_id}: {e}"),
        detail: None,
    });
    Response::RenewPeer { request_id, result }
}

/// What this worker holds: its own WebAssembly heap (the page's figure does not
/// include it) and each OPFS store's figures. Answered before `Init` completes
/// too, with no stores, so the Monitor can show the heap of a worker still booting.
fn handle_memory_stats(state: Rc<RefCell<WorkerState>>, request_id: RequestId) -> Response {
    let wasm_bytes = wasm_bindgen::memory()
        .unchecked_into::<js_sys::WebAssembly::Memory>()
        .buffer()
        .unchecked_into::<js_sys::ArrayBuffer>()
        .byte_length() as u64;
    let st = state.borrow();
    let stores = st
        .sdk
        .as_ref()
        .map(|sdk| {
            sdk.peer_ids()
                .into_iter()
                .filter_map(|id| {
                    let h = sdk.peer(id)?.opfs_health()?;
                    // The wire keeps its names (no shape change): since step
                    // 5 (e) every body is held on disk, so `held_large_*`
                    // carries the store's `held_*`.
                    Some(WireStoreMemory {
                        peer_id: id.to_string(),
                        resident_bytes: h.store.resident_bytes,
                        held_large_count: h.store.held_count as u64,
                        held_large_bytes: h.store.held_bytes,
                        disk_reads: h.store.disk_reads,
                        disk_read_errors: h.store.disk_read_errors,
                        journal_bytes: h.journal_bytes,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Response::MemoryStats {
        request_id,
        result: Ok(WireMemoryStats { wasm_bytes, stores }),
    }
}

fn handle_set_inspect_enabled(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    enabled: bool,
) -> Response {
    let st = state.borrow();
    match st.inspect_enabled.get(&peer_id) {
        Some(flag) => {
            flag.store(enabled, Ordering::Relaxed);
            Response::SetInspectEnabled {
                request_id,
                result: None,
            }
        }
        None => Response::SetInspectEnabled {
            request_id,
            result: Some(peer_not_found(&peer_id)),
        },
    }
}

fn handle_register_backend_peer(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    peer_id: String,
    label: Option<String>,
    listen_addresses: Vec<String>,
) -> Response {
    let mut st = state.borrow_mut();
    let sdk = match st.sdk.as_mut() {
        Some(s) => s,
        None => {
            return Response::RegisterBackendPeer {
                request_id,
                result: Some(sdk_not_initialized()),
            }
        }
    };
    let ok = sdk.register_backend_peer(
        peer_id,
        PeerMetadata {
            listen_addresses,
            label,
            ..PeerMetadata::default()
        },
    );
    Response::RegisterBackendPeer {
        request_id,
        result: if ok {
            None
        } else {
            Some(WireError {
                kind: WireErrorKind::InvalidParams,
                message: "peer_id already exists".into(),
                detail: None,
            })
        },
    }
}

// ---------------------------------------------------------------------------
// Subscriptions
// ---------------------------------------------------------------------------

async fn handle_subscribe(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    sub_id: SubId,
    peer_id: String,
    prefix: String,
    global: DedicatedWorkerGlobalScope,
) -> Response {
    // Each peer has its own L1 subscription engine — a callback registered
    // on peer A only fires for writes through peer A's dispatch. The
    // wire's `peer_id` (v6+) selects the target peer; v5 proxies sending
    // an empty string fall back to default_peer_id with a tracing warning.
    //
    // Change events carry the post-write entity. L1SubscriptionEvent.new_hash
    // is Some on create/update, None on delete. L0 store access is sync;
    // ContentLookup is the documented clone-friendly handle for this exact
    // use case (see StoreAccess::content_lookup docs). Look up by hash, not
    // path — avoids the path→hash race where the path may have moved on by
    // the time the callback runs.

    // ⛔ **Every `Change` routed before the `Snapshot` is sent is HELD, then
    // sent after it, in order** (G-20c-2 F-3). The snapshot now waits for each
    // body (below), so writes can land while it is read; the proxy drops a
    // `Change` that arrives before the `Snapshot`, so sending them as they
    // fire would lose any the snapshot's scan had already passed. Replayed
    // after it, they end at the latest state.
    let held: Arc<Mutex<Option<Vec<Event>>>> = Arc::new(Mutex::new(Some(Vec::new())));

    // Resolve peer + start the subscribe future. Borrow released before await.
    let (subscribe_future, target_peer_id) = {
        let st = state.borrow();
        let sdk = match st.sdk.as_ref() {
            Some(s) => s,
            None => {
                return Response::Subscribe {
                    request_id,
                    result: Some(sdk_not_initialized()),
                }
            }
        };
        // v5→v6 backcompat: empty peer_id from old proxy → default peer.
        // The version handshake (R1) catches this at boot, but the
        // fall-through here keeps us robust if the handshake is bypassed.
        let target_peer_id = if peer_id.is_empty() {
            web_sys::console::warn_1(&JsValue::from_str(
                "wasm-worker-host: Subscribe received without peer_id (pre-v6 proxy?); \
                 falling back to default_peer_id",
            ));
            sdk.default_peer_id().to_string()
        } else {
            peer_id
        };
        let peer_ctx = match sdk.peer(&target_peer_id) {
            Some(p) => p,
            None => {
                return Response::Subscribe {
                    request_id,
                    result: Some(peer_not_found(&target_peer_id)),
                }
            }
        };

        let global_for_cb = global.clone();
        let held_for_cb = held.clone();
        let lookup = peer_ctx.store().content_lookup();
        let callback = move |evt: entity_sdk::subscription::L1SubscriptionEvent| {
            // An `event`-level notification (A-67 §14.1) names no path, so it
            // is no `Change` a cache can apply; shipping one would read as a
            // delete. Dropped, and said.
            let Some(path) = evt.path else {
                web_sys::console::warn_1(&JsValue::from_str(
                    "wasm-worker-host: an event-only notification names no path \
                     (the subscriber holds no tree get over the pattern); not a Change",
                ));
                return;
            };
            let new_entity = evt
                .new_hash
                .as_ref()
                .and_then(|h| lookup.get_by_hash(h))
                .map(WireEntity::from);
            if evt.new_hash.is_some() && new_entity.is_none() {
                // The cascade just stored this hash; lookup miss is unexpected.
                // Ship None as the safest fallback and warn — the proxy will
                // treat it as a delete, which is wrong but bounded.
                web_sys::console::warn_1(&JsValue::from_str(&format!(
                    "wasm-worker-host: subscription callback could not resolve new_hash for path '{}'",
                    path
                )));
            }
            let event = Event::Change {
                sub_id,
                path,
                new_entity,
            };
            // Held while the snapshot is read (below); sent after it.
            if let Some(held) = lock_held(&held_for_cb).as_mut() {
                held.push(event);
                return;
            }
            send_event(&global_for_cb, &event);
        };

        // Wire `prefix` (descendant intent) → SDK `pattern` (wildcard).
        // The SDK's `subscribe(pattern, ...)` exact-matches the literal
        // pattern unless it ends in `/*` (see extensions/subscription/src/
        // engine.rs:pattern_matches). A wire prefix like `/peer/` would
        // only fire on writes to that exact path — never on descendants.
        // Convert here so descendant intent is honored.
        let pattern = prefix_to_pattern(&prefix);
        let fut = peer_ctx.subscribe(pattern, callback);
        (fut, target_peer_id)
    };

    // Resolve the subscribe future BEFORE snapshotting — seeded ordering
    // (`on_prefix_change_seeded`).
    //
    // Mechanism (verified against bindings/sdk/src/subscription.rs):
    // `peer_ctx.subscribe()` installs the delivery handler synchronously
    // when the future is *created* (the prologue's `register_handler`),
    // but the subscription engine only starts ROUTING tree-change events
    // to it once the `system/subscription:subscribe` EXECUTE — which runs
    // inside this awaited future — completes. So events can begin flowing
    // partway through this await.
    //
    // Why snapshot-after-await has no lost-write window: any write the
    // engine routes (necessarily at/after the moment routing turns on,
    // which is during this await) is also visible to the
    // `build_initial_snapshot` list scan below, because that scan runs
    // strictly after the await resolves. So every such write is in the
    // snapshot; the duplicate live `Change` for it arrives before the
    // `Snapshot` and is dropped by the proxy (snapshot_received==false,
    // proxy lib.rs:416) — harmless, the snapshot carries the value, and
    // the callback contract is idempotent. The OLD order (snapshot before
    // await) lost writes that landed after the pre-await scan but before
    // routing turned on: in neither the snapshot nor the (not-yet-routed)
    // event stream.
    let handle = match subscribe_future.await {
        Ok(h) => h,
        Err(e) => {
            return Response::Subscribe {
                request_id,
                result: Some(WireError::from(e)),
            }
        }
    };

    state.borrow_mut().subscriptions.insert(sub_id, handle);

    // Snapshot uses the L0 store scan over the raw prefix (no /* needed).
    // It waits for every body; a write landing meanwhile is held (above).
    let snapshot_entries =
        match build_initial_snapshot(state.clone(), &target_peer_id, &prefix).await {
            Ok(entries) => entries,
            Err(e) => {
                // A short snapshot is a mirror that answers ABSENT for what it
                // could not read: refuse the subscribe instead.
                state.borrow_mut().subscriptions.remove(&sub_id);
                return Response::Subscribe {
                    request_id,
                    result: Some(WireError {
                        // A store read that failed, as `SdkError::TreeError` maps.
                        kind: WireErrorKind::TreeError,
                        message: format!("the snapshot of {prefix} could not be read: {e}"),
                        detail: None,
                    }),
                };
            }
        };

    // Ship Snapshot first (invariant #1: snapshot before any Change), then
    // every Change held while it was read. Then ack the Subscribe Request.
    // The proxy unblocks when it sees the Response, but the demultiplexer
    // will have already routed the Snapshot Event by then because both
    // messages travel the same postMessage channel in order.
    send_event(
        &global,
        &Event::Snapshot {
            sub_id,
            entries: snapshot_entries,
        },
    );
    let held_changes = lock_held(&held).take().unwrap_or_default();
    for change in &held_changes {
        send_event(&global, change);
    }

    Response::Subscribe {
        request_id,
        result: None,
    }
}

/// The `Change` events a subscription holds until its snapshot is sent.
fn lock_held(held: &Mutex<Option<Vec<Event>>>) -> std::sync::MutexGuard<'_, Option<Vec<Event>>> {
    held.lock().unwrap_or_else(|e| e.into_inner())
}

/// Build the initial snapshot for a subscription. Thin wrapper around
/// `StoreAccess::list_entities_async` — the SDK owns the "snapshot a subtree"
/// primitive (see decision §4.4 in WORKER-MODE-LIVING-DOC.md).
///
/// ⛔ **The listing that WAITS for each body** (G-20c-2 F-3). The synchronous
/// `list_entities` answers `None` for a body still being read and dropped the
/// entry, and after a boot every body is cold: a *seeded* mirror lacked held
/// entities, and `WorkerProxy::cache_slots` then reported them **absent** — the
/// default-overwrite AP96 exists to stop. A body that cannot be read is `Err`,
/// never a shorter snapshot. Gate: `bindings/sdk/tests/snapshot_listing_sites.rs`.
async fn build_initial_snapshot(
    state: Rc<RefCell<WorkerState>>,
    peer_id: &str,
    prefix: &str,
) -> Result<Vec<(String, WireEntity)>, String> {
    // Owned, so no `RefCell` borrow is held across the reads below.
    let peer_ctx = {
        let st = state.borrow();
        let Some(sdk) = st.sdk.as_ref() else {
            return Ok(Vec::new());
        };
        match sdk.peer_arc(peer_id) {
            Some(p) => p,
            None => return Ok(Vec::new()),
        }
    };
    let entries = peer_ctx
        .store()
        .list_entities_async(prefix)
        .await
        .map_err(|e| e.to_string())?;
    Ok(entries
        .into_iter()
        .map(|(path, e)| (path, WireEntity::from(e)))
        .collect())
}

fn handle_unsubscribe(
    state: Rc<RefCell<WorkerState>>,
    request_id: RequestId,
    sub_id: SubId,
) -> Response {
    // Removing the handle from the map drops it, which cancels the
    // SDK-side subscription.
    state.borrow_mut().subscriptions.remove(&sub_id);
    Response::Unsubscribe {
        request_id,
        result: None,
    }
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

/// Translate a wire-protocol subscription `prefix` into the SDK's
/// pattern syntax. The SDK matches patterns literally unless they end
/// in `/*` (descendant match) or are the universal `*`.
///
/// Convention (Unix-style):
///   - trailing slash → "watch everything under this subtree"
///     `/peer/foo/` → `/peer/foo/*` (descendants)
///   - no trailing slash → "watch this exact path"
///     `/peer/foo/state` → `/peer/foo/state` (literal)
///
/// This matters because the descendant pattern `/peer/foo/state/*`
/// matches only things under that path — never writes to the path
/// itself. Leaf-entity subscriptions (e.g. a window watching its own
/// state record) need exact-match semantics or they silently miss
/// every notification.
///
/// Idempotent on already-wildcarded inputs (`/*` suffix or universal `*`).
fn prefix_to_pattern(prefix: &str) -> String {
    if prefix == "*" || prefix.ends_with("/*") {
        return prefix.to_string();
    }
    if prefix.ends_with('/') {
        format!("{prefix}*")
    } else {
        prefix.to_string()
    }
}

fn sdk_not_initialized() -> WireError {
    WireError {
        kind: WireErrorKind::InvalidParams,
        message: "Request received before Init completed — proxy/host out of sync".into(),
        detail: None,
    }
}

fn peer_not_found(peer_id: &str) -> WireError {
    WireError {
        kind: WireErrorKind::NotFound,
        message: format!("no peer with id '{peer_id}' in this worker's SDK"),
        detail: None,
    }
}

fn conversion_error(field: &str, e: &ConversionError) -> WireError {
    WireError {
        kind: WireErrorKind::InvalidParams,
        message: format!("wire conversion failed for {field}: {e}"),
        detail: None,
    }
}

// CasFailure is constructed by the host when put_cas finds a conflict.
// Phase 1.x: actually wire CAS through `peer_ctx.put_cas`.
#[allow(dead_code)]
fn _cas_failure_placeholder() -> CasFailure {
    CasFailure {
        kind: CasFailureKind::NotFound,
        actual: None,
    }
}

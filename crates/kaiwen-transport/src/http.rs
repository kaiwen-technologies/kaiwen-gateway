//! HTTP `/health`, `/ready`, and pre-upgrade WebSocket rejection router (`GW2.1`).
//!
//! Mirrors the exact Core and disabled-ingress HTTP semantics of Python
//! `kaiwen_gateway.server.app` (`v0.1.0b2`). Never reports `200 ready` in `GW2.1` because
//! no authorized ingress transport is implemented yet (`503 ingress_disabled` fail-closed).

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use http::{header, HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::Full;
use kaiwen_core::config::CoreConfig;
use kaiwen_core::draining::{InstanceDrainCoordinator, InstanceDrainState};
use serde::Serialize;
use tokio::sync::Notify;

use crate::events_ws::EventsWebSocketIngress;
use crate::media_ws::SyntheticMediaWebSocketIngress;
use crate::ws::SyntheticWebSocketIngress;

/// Shared process-local HTTP state backed directly by authoritative `kaiwen-core` state.
///
/// Does not duplicate `AdmissionController` or `InstanceDrainCoordinator` state machines.
pub struct GatewayHttpState {
    config: CoreConfig,
    coordinator: Arc<InstanceDrainCoordinator>,
    synthetic_ws_ingress: Option<Arc<SyntheticWebSocketIngress>>,
    events_ws_ingress: Option<Arc<EventsWebSocketIngress>>,
    media_ws_ingress: Option<Arc<SyntheticMediaWebSocketIngress>>,
    started: AtomicBool,
    startup_failed: AtomicBool,
    shutting_down: AtomicBool,
    stopped: AtomicBool,
    shutdown_failed: AtomicBool,
    registered_http_connections: AtomicUsize,
    connection_registered: Notify,
    http_teardown_started: AtomicBool,
    http_teardown_notify: Notify,
}

impl GatewayHttpState {
    /// Construct initial pre-startup HTTP state (`started = false`, WebSocket ingress disabled).
    #[must_use]
    pub fn new(config: CoreConfig, coordinator: Arc<InstanceDrainCoordinator>) -> Self {
        Self {
            config,
            coordinator,
            synthetic_ws_ingress: None,
            events_ws_ingress: None,
            media_ws_ingress: None,
            started: AtomicBool::new(false),
            startup_failed: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            shutdown_failed: AtomicBool::new(false),
            registered_http_connections: AtomicUsize::new(0),
            connection_registered: Notify::new(),
            http_teardown_started: AtomicBool::new(false),
            http_teardown_notify: Notify::new(),
        }
    }

    /// Construct initial pre-startup HTTP state with opt-in experimental `GW2.2-B` synthetic
    /// WebSocket ingress enabled on `/ws/synthetic/v1`.
    #[must_use]
    pub fn with_synthetic_ws_ingress(
        config: CoreConfig,
        coordinator: Arc<InstanceDrainCoordinator>,
        ingress: Arc<SyntheticWebSocketIngress>,
    ) -> Self {
        Self {
            synthetic_ws_ingress: Some(ingress),
            ..Self::new(config, coordinator)
        }
    }

    /// Optional opt-in experimental `GW2.2-B` synthetic WebSocket ingress controller.
    #[must_use]
    pub fn synthetic_ws_ingress(&self) -> Option<&Arc<SyntheticWebSocketIngress>> {
        self.synthetic_ws_ingress.as_ref()
    }

    /// Attach opt-in live `/ws/events/v1` WebSocket ingress controller.
    #[must_use]
    pub fn with_events_ws_ingress(mut self, ingress: Arc<EventsWebSocketIngress>) -> Self {
        self.events_ws_ingress = Some(ingress);
        self
    }

    /// Optional opt-in live `/ws/events/v1` WebSocket ingress controller.
    #[must_use]
    pub fn events_ws_ingress(&self) -> Option<&Arc<EventsWebSocketIngress>> {
        self.events_ws_ingress.as_ref()
    }

    /// Attach opt-in live `/ws/synthetic-media/v1` WebSocket ingress controller.
    #[must_use]
    pub fn with_media_ws_ingress(mut self, ingress: Arc<SyntheticMediaWebSocketIngress>) -> Self {
        self.media_ws_ingress = Some(ingress);
        self
    }

    /// Optional opt-in live `/ws/synthetic-media/v1` WebSocket ingress controller.
    #[must_use]
    pub fn media_ws_ingress(&self) -> Option<&Arc<SyntheticMediaWebSocketIngress>> {
        self.media_ws_ingress.as_ref()
    }

    /// Return `true` if any live WebSocket ingress route is enabled on this state.
    #[must_use]
    pub fn has_any_ws_ingress(&self) -> bool {
        self.synthetic_ws_ingress.is_some()
            || self.events_ws_ingress.is_some()
            || self.media_ws_ingress.is_some()
    }

    /// Immutable Core configuration.
    #[must_use]
    pub const fn config(&self) -> &CoreConfig {
        &self.config
    }

    /// Reference to the authoritative [`InstanceDrainCoordinator`].
    #[must_use]
    pub const fn coordinator(&self) -> &Arc<InstanceDrainCoordinator> {
        &self.coordinator
    }

    /// Mark server startup complete (`/health` transitions `503 starting` -> `200 ok`).
    pub fn mark_started(&self) {
        self.started.store(true, Ordering::Release);
    }

    /// Mark startup failed permanently (`/ready` returns `503 startup_failed`).
    pub fn mark_startup_failed(&self) {
        self.started.store(false, Ordering::Release);
        self.startup_failed.store(true, Ordering::Release);
        self.shutting_down.store(true, Ordering::Release);
        self.stopped.store(true, Ordering::Release);
    }

    /// Mark shutdown initiated. Call alongside coordinator drain transition so `/ready`
    /// truthfully reports `draining` rather than transiently reporting `stopped`.
    pub fn mark_shutting_down(&self) {
        self.shutting_down.store(true, Ordering::Release);
    }

    /// Mark clean shutdown completed (`/ready` returns `503 stopped`).
    pub fn mark_stopped(&self) {
        self.shutting_down.store(true, Ordering::Release);
        self.stopped.store(true, Ordering::Release);
    }

    /// Mark shutdown failed or unresolved (`/ready` returns `503 stopped`).
    pub fn mark_shutdown_failed(&self) {
        self.shutting_down.store(true, Ordering::Release);
        self.shutdown_failed.store(true, Ordering::Release);
    }

    /// Return `true` if `started` flag is set.
    #[must_use]
    pub fn is_started(&self) -> bool {
        self.started.load(Ordering::Acquire)
    }

    /// Return `true` if `shutting_down`, `stopped`, or `shutdown_failed` is set.
    #[must_use]
    pub fn is_terminating_or_stopped(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
            || self.stopped.load(Ordering::Acquire)
            || self.shutdown_failed.load(Ordering::Acquire)
    }

    /// Record that an accepted TCP socket has been registered in the HTTP server's managed
    /// `GracefulShutdown` + `JoinSet` inventory and wake any observers.
    pub(crate) fn notify_http_connection_registered(&self) {
        self.registered_http_connections
            .fetch_add(1, Ordering::AcqRel);
        self.connection_registered.notify_waiters();
    }

    /// Total number of accepted HTTP connections registered in the server's managed task inventory.
    #[must_use]
    pub fn registered_http_connections(&self) -> usize {
        self.registered_http_connections.load(Ordering::Acquire)
    }

    /// Await deterministically until at least `min_count` accepted HTTP connections have been
    /// registered in the server's managed `GracefulShutdown` + `JoinSet` inventory.
    pub async fn wait_for_registered_http_connections(&self, min_count: usize) {
        loop {
            let notified = self.connection_registered.notified();
            if self.registered_http_connections.load(Ordering::Acquire) >= min_count {
                return;
            }
            notified.await;
        }
    }

    /// Record that the server has entered bounded HTTP connection teardown.
    ///
    /// **Observability precision (`GW2.1`):** This marker is set on both normal shutdown
    /// (after `begin_drain()` succeeds) and fail-closed shutdown (when `begin_drain()` fails,
    /// e.g. poisoned `L1`), so it indicates entry into HTTP teardown only and does **not** by
    /// itself imply successful Core admission-gate closure. Inspect `coordinator.state()` or
    /// `ShutdownOutcome` to verify whether Core drain initiation succeeded.
    pub(crate) fn mark_http_teardown_started(&self) {
        self.http_teardown_started.store(true, Ordering::Release);
        self.http_teardown_notify.notify_waiters();
    }

    /// Await deterministically until the server has entered bounded HTTP connection teardown.
    ///
    /// Indicates entry into HTTP teardown only (set on both normal and `begin_drain()`-error
    /// fail-closed paths); inspect `coordinator.state()` or `ShutdownOutcome` to confirm Core
    /// admission-gate status.
    pub async fn wait_for_http_teardown_started(&self) {
        loop {
            let notified = self.http_teardown_notify.notified();
            if self.http_teardown_started.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}

#[derive(Serialize)]
struct HealthBody<'a> {
    status: &'static str,
    instance: &'a str,
}

#[derive(Serialize)]
struct ReadyUnavailableBody {
    status: &'static str,
    reason: &'static str,
}

#[derive(Serialize)]
struct ReadyOkBody<'a> {
    status: &'static str,
    ingress_mode: &'static str,
    instance: &'a str,
}

/// Inspect all `Upgrade` headers per RFC 9110 §7.8 (supporting comma-separated protocol lists
/// and repeated headers) for any `websocket` token (ASCII case-insensitive).
pub(crate) fn has_websocket_upgrade_header(headers: &HeaderMap) -> bool {
    headers.get_all(header::UPGRADE).iter().any(|value| {
        value.to_str().is_ok_and(|raw| {
            raw.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("websocket"))
        })
    })
}

/// Route a single `GW2.1` HTTP request (`/health`, `/ready`, pre-upgrade WS rejection).
///
/// Zero permissive CORS, zero proxy-header trust, zero WebSocket routes.
#[must_use]
pub fn handle_http_request<B>(
    state: &GatewayHttpState,
    request: &Request<B>,
) -> Response<Full<Bytes>> {
    if has_websocket_upgrade_header(request.headers()) {
        return text_response(StatusCode::FORBIDDEN, "WebSocket ingress not enabled");
    }

    match request.uri().path() {
        "/health" => match *request.method() {
            Method::GET | Method::HEAD => {
                let mut resp = health_response(state);
                if *request.method() == Method::HEAD {
                    *resp.body_mut() = Full::new(Bytes::new());
                }
                resp
            }
            _ => text_response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed"),
        },
        "/ready" => match *request.method() {
            Method::GET | Method::HEAD => {
                let mut resp = readiness_response(state);
                if *request.method() == Method::HEAD {
                    *resp.body_mut() = Full::new(Bytes::new());
                }
                resp
            }
            _ => text_response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed"),
        },
        _ => text_response(StatusCode::NOT_FOUND, "Not Found"),
    }
}

fn health_response(state: &GatewayHttpState) -> Response<Full<Bytes>> {
    let instance = state.config.instance_name();
    if !state.started.load(Ordering::Acquire) {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &HealthBody {
                status: "starting",
                instance,
            },
        );
    }
    json_response(
        StatusCode::OK,
        &HealthBody {
            status: "ok",
            instance,
        },
    )
}

fn readiness_response(state: &GatewayHttpState) -> Response<Full<Bytes>> {
    // 1. Startup failure.
    if state.startup_failed.load(Ordering::Acquire) {
        return unavailable("startup_failed");
    }
    // 2. Not started.
    if !state.started.load(Ordering::Acquire) {
        return unavailable("not_started");
    }
    // 3. Stopped or shutdown failure.
    if state.stopped.load(Ordering::Acquire) || state.shutdown_failed.load(Ordering::Acquire) {
        return unavailable("stopped");
    }
    // 4. Draining / shutting down (fail closed if coordinator lock poisoned).
    let Ok(coord_state) = state.coordinator.state() else {
        return unavailable("stopped");
    };
    if state.shutting_down.load(Ordering::Acquire) || coord_state != InstanceDrainState::Accepting {
        let reason = if coord_state == InstanceDrainState::Draining
            || (state.shutting_down.load(Ordering::Acquire)
                && coord_state == InstanceDrainState::Accepting)
        {
            "draining"
        } else {
            "stopped"
        };
        return unavailable(reason);
    }
    // 5. Global admission capacity exhaustion (fail closed if L2 poisoned).
    match state.coordinator.admission_snapshot() {
        Ok(snap) if snap.available_capacity == 0 => return unavailable("capacity_exceeded"),
        Ok(_) => {}
        Err(_) => return unavailable("stopped"),
    }
    // 6. Opt-in experimental GW2.2-B synthetic WebSocket ingress readiness.
    if let Some(ingress) = &state.synthetic_ws_ingress {
        // Fail closed if active-call registry lock is poisoned.
        if ingress.active_calls().len().is_err() {
            return unavailable("stopped");
        }
        return json_response(
            StatusCode::OK,
            &ReadyOkBody {
                status: "ready",
                ingress_mode: "synthetic",
                instance: state.config.instance_name(),
            },
        );
    }
    // Ingress disabled by default: preserve GW2.1 fail-closed `ingress_disabled`.
    unavailable("ingress_disabled")
}

fn unavailable(reason: &'static str) -> Response<Full<Bytes>> {
    json_response(
        StatusCode::SERVICE_UNAVAILABLE,
        &ReadyUnavailableBody {
            status: "unavailable",
            reason,
        },
    )
}

fn json_response<T: Serialize>(status: StatusCode, payload: &T) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| {
        b"{\"status\":\"unavailable\",\"reason\":\"serialization_error\"}".to_vec()
    });
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn text_response(status: StatusCode, message: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from_static(message.as_bytes())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

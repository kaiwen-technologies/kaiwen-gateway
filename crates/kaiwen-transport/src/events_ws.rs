//! Live loopback WebSocket endpoint for `/ws/events/v1` (`WP-29`–`WP-36`).
//!
//! Connects [`EventsSessionStateMachine`] to `LoopbackHttpServer` with:
//! - Forbidden query-parameter rejection (`token`, `access_token`, `authorization` -> `403`)
//! - RFC 6455 opening-handshake validation & `Authorization: Bearer <token>` verification
//! - Authoritative `InstanceDrainCoordinator::admit_principal_connection()` + `PrincipalConnectionSupervisor`
//! - Tenant-isolated in-memory broadcast broker ([`InMemoryEventsBroker`])
//! - Bounded outbound queue + rate limiting + exact frozen close codes (`1000`/`1007`/`1008`/`1009`/`1011`)
//! - Graceful shutdown propagation and zero residual leases on drain.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{header, Method, Request, Response, StatusCode, Version};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use kaiwen_core::draining::{InstanceDrainCoordinator, InstanceDrainState};
use kaiwen_core::error::CoreError;
use kaiwen_core::identity::{
    resolve_verified_principal_context, ConnectionId, PrincipalAuthorizationPort, PrincipalId,
    ProviderAuthenticatorPort, ProviderPrincipal, TenantPrincipalBinding,
    UntrustedConnectionClaims,
};
use kaiwen_core::lifecycle::TerminalReason;
use kaiwen_core::supervisor::{CleanupOutcome, WorkerExitStatus};
use serde_json::Value;
use tokio::sync::{broadcast, Notify};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::events_protocol::{
    validate_events_query_params, EventsAction, EventsSessionStateMachine, GlobalEventsQueueBudget,
    EVENTS_WS_PATH, MAX_EVENTS_FRAME_BYTES,
};
use crate::handshake::compute_sec_websocket_accept;
use crate::tokens::{SyntheticTokenVerifier, VerifiedSyntheticToken};
use crate::ws::{SignalFlag, SocketDropTracker};

/// Default bounded capacity of the in-memory broadcast bus.
pub const DEFAULT_EVENTS_BROKER_CAPACITY: usize = 256;

/// Tenant-scoped event message published into [`InMemoryEventsBroker`].
#[derive(Debug, Clone)]
pub struct BroadcastEvent {
    /// Owning tenant ID (strictly isolated — never delivered to another tenant).
    pub tenant_id: String,
    /// Exact validated event topic.
    pub topic: String,
    /// JSON event envelope payload.
    pub envelope: Value,
}

/// Process-local tenant-isolated in-memory event bus for live `/ws/events/v1` sessions.
#[derive(Clone)]
pub struct InMemoryEventsBroker {
    tx: broadcast::Sender<BroadcastEvent>,
}

impl InMemoryEventsBroker {
    /// Construct a new bounded in-memory events broker.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
    }

    /// Publish an event to matching subscribers in `tenant_id`.
    ///
    /// Returns the number of active channel receivers notified (`0` if no subscribers).
    #[must_use]
    pub fn publish(
        &self,
        tenant_id: impl Into<String>,
        topic: impl Into<String>,
        envelope: Value,
    ) -> usize {
        let evt = BroadcastEvent {
            tenant_id: tenant_id.into(),
            topic: topic.into(),
            envelope,
        };
        self.tx.send(evt).unwrap_or(0)
    }

    /// Subscribe to the broadcast bus.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<BroadcastEvent> {
        self.tx.subscribe()
    }
}

impl Default for InMemoryEventsBroker {
    fn default() -> Self {
        Self::new(DEFAULT_EVENTS_BROKER_CAPACITY)
    }
}

struct RequestScopedEventsPorts<'a> {
    expected_connection_id: &'a ConnectionId,
    verified: &'a VerifiedSyntheticToken,
}

impl ProviderAuthenticatorPort for RequestScopedEventsPorts<'_> {
    fn authenticate_provider(
        &self,
        connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<ProviderPrincipal, CoreError> {
        if connection_id != self.expected_connection_id {
            return Err(CoreError::IdentityAuthorization {
                reason: "connection_id mismatch in events authenticator",
            });
        }
        Ok(ProviderPrincipal::new(self.verified.provider_id().clone()))
    }
}

impl PrincipalAuthorizationPort for RequestScopedEventsPorts<'_> {
    fn authorize_principal(
        &self,
        principal: &ProviderPrincipal,
        connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<TenantPrincipalBinding, CoreError> {
        if connection_id != self.expected_connection_id {
            return Err(CoreError::IdentityAuthorization {
                reason: "connection_id mismatch in events authorizer",
            });
        }
        if principal.provider_id() != self.verified.provider_id() {
            return Err(CoreError::IdentityAuthorization {
                reason: "provider mismatch in events authorizer",
            });
        }
        let pid = PrincipalId::new(self.verified.call_id().as_str())?;
        Ok(TenantPrincipalBinding::new(
            self.verified.provider_id().clone(),
            self.verified.tenant_id().clone(),
            pid,
            self.verified.allowed_scopes().clone(),
        ))
    }
}

/// Opt-in live `/ws/events/v1` WebSocket ingress controller.
pub struct EventsWebSocketIngress {
    verifier: Arc<SyntheticTokenVerifier>,
    broker: InMemoryEventsBroker,
    global_budget: Arc<GlobalEventsQueueBudget>,
    idle_timeout: Duration,
    ws_tasks_in_flight: Arc<AtomicUsize>,
    ws_tasks_notify: Arc<Notify>,
    shutdown_notify: Arc<Notify>,
    next_conn_seq: AtomicU64,
}

impl EventsWebSocketIngress {
    /// Create a new live `/ws/events/v1` ingress controller backed by `verifier` and `broker`.
    #[must_use]
    pub fn new(verifier: Arc<SyntheticTokenVerifier>, broker: InMemoryEventsBroker) -> Self {
        Self {
            verifier,
            broker,
            global_budget: Arc::new(GlobalEventsQueueBudget::default()),
            idle_timeout: Duration::from_secs(60),
            ws_tasks_in_flight: Arc::new(AtomicUsize::new(0)),
            ws_tasks_notify: Arc::new(Notify::new()),
            shutdown_notify: Arc::new(Notify::new()),
            next_conn_seq: AtomicU64::new(1),
        }
    }

    /// Reference to the backing [`InMemoryEventsBroker`].
    #[must_use]
    pub const fn broker(&self) -> &InMemoryEventsBroker {
        &self.broker
    }

    /// Reference to the shared [`GlobalEventsQueueBudget`].
    #[must_use]
    pub const fn global_budget(&self) -> &Arc<GlobalEventsQueueBudget> {
        &self.global_budget
    }

    /// Notify all active Events WebSocket sessions to begin graceful shutdown.
    pub fn notify_shutdown(&self) {
        self.shutdown_notify.notify_waiters();
    }

    /// Wait until all spawned Events WebSocket session tasks have exited.
    pub async fn wait_all_sessions_finished(&self) {
        loop {
            let notified = self.ws_tasks_notify.notified();
            if self.ws_tasks_in_flight.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }

    /// Handle an HTTP upgrade request targeting `/ws/events/v1`.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn handle_upgrade_request(
        self: &Arc<Self>,
        mut req: Request<Incoming>,
        coordinator: &Arc<InstanceDrainCoordinator>,
        socket_tracker: &Arc<SocketDropTracker>,
        conn_abort: &Arc<SignalFlag>,
    ) -> Response<Full<Bytes>> {
        if req.uri().path() != EVENTS_WS_PATH {
            return plain_response(StatusCode::NOT_FOUND, "Not Found");
        }
        if *req.method() != Method::GET || req.version() != Version::HTTP_11 {
            return plain_response(
                StatusCode::BAD_REQUEST,
                "Invalid WebSocket upgrade method/version",
            );
        }
        if validate_events_query_params(req.uri().query()).is_err() {
            return plain_response(
                StatusCode::FORBIDDEN,
                "Credential query parameters are forbidden",
            );
        }
        let Some(ws_key) = req
            .headers()
            .get("sec-websocket-key")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
        else {
            return plain_response(StatusCode::BAD_REQUEST, "Missing Sec-WebSocket-Key");
        };
        if req
            .headers()
            .get("sec-websocket-version")
            .and_then(|v| v.to_str().ok())
            != Some("13")
        {
            return plain_response(StatusCode::BAD_REQUEST, "Unsupported Sec-WebSocket-Version");
        }

        if coordinator.state().ok() != Some(InstanceDrainState::Accepting) {
            return plain_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Instance is draining or stopped",
            );
        }

        let Some(raw_token) = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| {
                s.strip_prefix("Bearer ")
                    .or_else(|| s.strip_prefix("bearer "))
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
        else {
            return plain_response(StatusCode::UNAUTHORIZED, "Missing or invalid Bearer token");
        };

        let Ok(verified_tok) = self.verifier.verify_token(&raw_token, true) else {
            return plain_response(StatusCode::UNAUTHORIZED, "Events authentication failed");
        };
        if !verified_tok
            .allowed_scopes()
            .iter()
            .any(|s| s.as_str() == "events.subscribe")
        {
            return plain_response(
                StatusCode::FORBIDDEN,
                "Missing required events.subscribe scope",
            );
        }

        let seq = self.next_conn_seq.fetch_add(1, Ordering::Relaxed);
        let Ok(conn_id) = ConnectionId::new(format!("conn_evt_{seq:016x}")) else {
            return plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Invalid connection id");
        };

        let ports = RequestScopedEventsPorts {
            expected_connection_id: &conn_id,
            verified: &verified_tok,
        };
        let Ok(verified_ctx) =
            resolve_verified_principal_context(&ports, &ports, conn_id.clone(), None)
        else {
            return plain_response(StatusCode::FORBIDDEN, "Principal authorization failed");
        };

        let cid_str = verified_ctx.connection_id().as_str().to_owned();
        let tid_str = verified_ctx.tenant_id().as_str().to_owned();
        let pid_str = verified_ctx.principal_id().as_str().to_owned();
        let scopes: Vec<String> = verified_ctx
            .allowed_scopes()
            .iter()
            .map(|s| s.as_str().to_owned())
            .collect();

        let Ok(supervisor) = coordinator.admit_principal_connection(verified_ctx, None) else {
            return plain_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Admission capacity exceeded",
            );
        };

        let drop_trk = Arc::clone(socket_tracker);
        let abort_flag = Arc::clone(conn_abort);
        if supervisor
            .register_cleanup(move || {
                abort_flag.trigger();
                if drop_trk.is_dropped() {
                    CleanupOutcome::ConfirmedClean
                } else {
                    CleanupOutcome::FailedResourceUnresolved
                }
            })
            .is_err()
        {
            let _ = supervisor.close(TerminalReason::StartupFailed);
            let _ = coordinator.retire_reconciled_principal_connection(&supervisor);
            return plain_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Cleanup registration failed",
            );
        }

        let Ok(mut guards) = coordinator.start_workers_for_principal(&supervisor, 1) else {
            let _ = supervisor.close(TerminalReason::StartupFailed);
            let _ = coordinator.retire_reconciled_principal_connection(&supervisor);
            return plain_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Worker registration failed",
            );
        };
        let Some(worker_guard) = guards.pop() else {
            let _ = supervisor.close(TerminalReason::StartupFailed);
            let _ = coordinator.retire_reconciled_principal_connection(&supervisor);
            return plain_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Worker registration failed",
            );
        };

        let accept_key = compute_sec_websocket_accept(&ws_key);
        let on_upgrade = hyper::upgrade::on(&mut req);

        let broker_rx = self.broker.subscribe();
        let global_budget = Arc::clone(&self.global_budget);
        let shutdown_notify = Arc::clone(&self.shutdown_notify);
        let tasks_count = Arc::clone(&self.ws_tasks_in_flight);
        let tasks_notify = Arc::clone(&self.ws_tasks_notify);
        let coord_clone = Arc::clone(coordinator);
        let idle_timeout = self.idle_timeout;

        tasks_count.fetch_add(1, Ordering::AcqRel);
        tokio::spawn(async move {
            struct TaskGuard {
                count: Arc<AtomicUsize>,
                notify: Arc<Notify>,
            }
            impl Drop for TaskGuard {
                fn drop(&mut self) {
                    if self.count.fetch_sub(1, Ordering::AcqRel) == 1 {
                        self.notify.notify_waiters();
                    }
                }
            }
            let _task_guard = TaskGuard {
                count: tasks_count,
                notify: tasks_notify,
            };

            let reason = match tokio::time::timeout(Duration::from_secs(5), on_upgrade).await {
                Ok(Ok(upgraded)) => {
                    let mut ws_cfg = WebSocketConfig::default();
                    ws_cfg.max_frame_size = Some(MAX_EVENTS_FRAME_BYTES + 1024);
                    ws_cfg.max_message_size = Some(MAX_EVENTS_FRAME_BYTES + 1024);
                    let mut ws = WebSocketStream::from_raw_socket(
                        TokioIo::new(upgraded),
                        Role::Server,
                        Some(ws_cfg),
                    )
                    .await;
                    run_events_session(
                        &mut ws,
                        cid_str,
                        tid_str,
                        pid_str,
                        scopes,
                        broker_rx,
                        global_budget,
                        shutdown_notify,
                        idle_timeout,
                    )
                    .await
                }
                _ => TerminalReason::StartupFailed,
            };

            let _ = worker_guard.finish(WorkerExitStatus::Normal);
            let _ = tokio::task::spawn_blocking(move || {
                let _ = supervisor.close(reason);
                let _ = coord_clone.retire_reconciled_principal_connection(&supervisor);
            })
            .await;
        });

        Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::UPGRADE, "websocket")
            .header(header::CONNECTION, "Upgrade")
            .header("Sec-WebSocket-Accept", accept_key)
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| {
                plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Upgrade build error")
            })
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_events_session<S>(
    ws: &mut WebSocketStream<S>,
    connection_id: String,
    tenant_id: String,
    principal_id: String,
    allowed_scopes: Vec<String>,
    mut broker_rx: broadcast::Receiver<BroadcastEvent>,
    global_budget: Arc<GlobalEventsQueueBudget>,
    shutdown_notify: Arc<Notify>,
    idle_timeout: Duration,
) -> TerminalReason
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut sm = EventsSessionStateMachine::new(
        connection_id,
        tenant_id,
        principal_id,
        allowed_scopes,
        now_unix_secs(),
        global_budget,
    );

    if ws
        .send(Message::Text(sm.session_ready_frame().into()))
        .await
        .is_err()
    {
        return TerminalReason::Normal;
    }

    loop {
        let idle = tokio::time::sleep(idle_timeout);
        tokio::pin!(idle);

        tokio::select! {
            () = shutdown_notify.notified() => {
                let _ = send_close(ws, 1000, "Server shutting down").await;
                return TerminalReason::Cancelled;
            }
            () = &mut idle => {
                let _ = send_close(ws, 1000, "Idle timeout").await;
                return TerminalReason::Normal;
            }
            evt_res = broker_rx.recv() => {
                match evt_res {
                    Ok(evt) => {
                        match sm.enqueue_delivery(&evt.tenant_id, &evt.topic, &evt.envelope) {
                            Ok(Some(err_frame)) => {
                                if ws.send(Message::Text(err_frame.into())).await.is_err() {
                                    return TerminalReason::Normal;
                                }
                            }
                            Ok(None) => {
                                while let Some(frame) = sm.pop_delivery() {
                                    if ws.send(Message::Text(frame.into())).await.is_err() {
                                        return TerminalReason::Normal;
                                    }
                                }
                            }
                            Err(EventsAction::Close { code, reason, .. }) => {
                                let _ = send_close(ws, code, reason).await;
                                return TerminalReason::Normal;
                            }
                            Err(EventsAction::SendJson(_)) => {}
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let _ = send_close(ws, 1008, "Slow consumer lagged").await;
                        return TerminalReason::Normal;
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        let _ = send_close(ws, 1008, "Events broker closed").await;
                        return TerminalReason::Cancelled;
                    }
                }
            }
            frame_opt = ws.next() => {
                let Some(Ok(msg)) = frame_opt else {
                    return TerminalReason::Normal;
                };
                match msg {
                    Message::Text(txt) => {
                        let act = sm.handle_client_frame(txt.as_bytes(), now_unix_secs(), |_, _, _| true);
                        match act {
                            EventsAction::SendJson(resp) => {
                                if ws.send(Message::Text(resp.into())).await.is_err() {
                                    return TerminalReason::Normal;
                                }
                            }
                            EventsAction::Close { code, reason, preceding_error } => {
                                if let Some(err_txt) = preceding_error {
                                    let _ = ws.send(Message::Text(err_txt.into())).await;
                                }
                                let _ = send_close(ws, code, reason).await;
                                return TerminalReason::Normal;
                            }
                        }
                    }
                    Message::Binary(bin) => {
                        let act = sm.handle_client_frame(&bin, now_unix_secs(), |_, _, _| true);
                        match act {
                            EventsAction::SendJson(resp) => {
                                if ws.send(Message::Text(resp.into())).await.is_err() {
                                    return TerminalReason::Normal;
                                }
                            }
                            EventsAction::Close { code, reason, preceding_error } => {
                                if let Some(err_txt) = preceding_error {
                                    let _ = ws.send(Message::Text(err_txt.into())).await;
                                }
                                let _ = send_close(ws, code, reason).await;
                                return TerminalReason::Normal;
                            }
                        }
                    }
                    Message::Ping(payload) => {
                        let _ = ws.send(Message::Pong(payload)).await;
                    }
                    Message::Pong(_) | Message::Frame(_) => {}
                    Message::Close(_) => {
                        return TerminalReason::Normal;
                    }
                }
            }
        }
    }
}

async fn send_close<S>(
    ws: &mut WebSocketStream<S>,
    code: u16,
    reason: &'static str,
) -> Result<(), ()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let frame = CloseFrame {
        code: CloseCode::from(code),
        reason: reason.into(),
    };
    tokio::time::timeout(Duration::from_secs(1), ws.close(Some(frame)))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn plain_response(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

//! Live loopback WebSocket endpoint for `/ws/events/v1` (`WP-29`–`WP-36`).
//!
//! Connects [`EventsSessionStateMachine`] to `LoopbackHttpServer` with:
//! - Strict RFC 6455 `Upgrade: websocket` + `Connection: Upgrade` + `Sec-WebSocket-Key/Version` checks
//! - Forbidden query-parameter rejection (`token`, `access_token`, `authorization` -> `403`)
//! - `Authorization: Bearer <token>` verification + canonical colon-delimited Events/Notifications
//!   scope enforcement (matching Python `broker.py`: `events:subscribe`, `events:subscribe:wildcard`,
//!   `events:subscribe:<topic>`, `events:admin`, `notifications:subscribe:tenant`, etc.)
//! - Mandatory `kaiwen_events::notifications::ChainedNotificationsTopicAuthorizer` +
//!   `kaiwen_events::broker::is_subscription_authorized` on every live `events.subscribe` command
//!   (optional host policy can only restrict further, never bypass recipient isolation)
//! - Authoritative `InstanceDrainCoordinator::admit_principal_connection()` + `PrincipalConnectionSupervisor`
//! - Per-tenant isolated in-memory broadcast broker ([`InMemoryEventsBroker`]) so one tenant's
//!   burst cannot lag or disconnect another tenant
//! - Latched `SignalFlag` shutdown, `post_101_committed` rollback distinction, socket-drop proof,
//!   bounded write timeouts, and exact frozen close codes (`1000`/`1007`/`1008`/`1009`/`1011`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{header, HeaderMap, Method, Request, Response, StatusCode, Version};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use kaiwen_core::draining::{InstanceDrainCoordinator, InstanceDrainState};
use kaiwen_core::error::CoreError;
use kaiwen_core::identity::{
    resolve_verified_principal_context, ConnectionId, PrincipalAuthorizationPort, PrincipalId,
    ProviderAuthenticatorPort, ProviderPrincipal, ScopeSet, TenantPrincipalBinding,
    UntrustedConnectionClaims, VerifiedPrincipalContext,
};
use kaiwen_core::lifecycle::TerminalReason;
use kaiwen_core::supervisor::{CleanupOutcome, WorkerExitStatus};
use kaiwen_events::broker::{is_subscription_authorized, EventTopicAuthorizerPort};
use kaiwen_events::notifications::ChainedNotificationsTopicAuthorizer;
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
use crate::http::has_websocket_upgrade_header;
use crate::tokens::{SyntheticTokenVerifier, VerifiedSyntheticToken};
use crate::ws::{SignalFlag, SocketDropTracker};

/// Default bounded capacity per tenant channel in [`InMemoryEventsBroker`].
pub const DEFAULT_EVENTS_BROKER_CAPACITY: usize = 256;
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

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

/// RAII per-tenant subscription handle that atomically evicts empty tenant channels on `Drop`
/// (`WP-13`), preventing unbounded broker metadata retention under unique-tenant churn.
pub struct TenantSubscription {
    tenant_id: String,
    channels: Arc<Mutex<HashMap<String, broadcast::Sender<BroadcastEvent>>>>,
    rx: Option<broadcast::Receiver<BroadcastEvent>>,
}

impl TenantSubscription {
    /// Receive the next tenant-scoped broadcast event.
    ///
    /// # Errors
    /// Propagates [`broadcast::error::RecvError`] (`Lagged` or `Closed`).
    pub async fn recv(&mut self) -> Result<BroadcastEvent, broadcast::error::RecvError> {
        match self.rx.as_mut() {
            Some(rx) => rx.recv().await,
            None => Err(broadcast::error::RecvError::Closed),
        }
    }
}

impl Drop for TenantSubscription {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.channels.lock() {
            drop(self.rx.take());
            if let Some(tx) = guard.get(&self.tenant_id) {
                if tx.receiver_count() == 0 {
                    guard.remove(&self.tenant_id);
                }
            }
        }
    }
}

/// Process-local per-tenant isolated in-memory event bus for live `/ws/events/v1` sessions.
///
/// Each tenant owns its own bounded `broadcast::Sender` so bursts in Tenant A cannot cause
/// `RecvError::Lagged` or disconnects in Tenant B. Empty tenant channels are evicted atomically
/// when the last [`TenantSubscription`] for that tenant drops (`WP-13`).
#[derive(Clone)]
pub struct InMemoryEventsBroker {
    capacity: usize,
    channels: Arc<Mutex<HashMap<String, broadcast::Sender<BroadcastEvent>>>>,
}

impl InMemoryEventsBroker {
    /// Construct a new per-tenant bounded in-memory events broker.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(16),
            channels: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Number of currently tracked non-empty tenant broadcast channels (`0` when all subscribers drop).
    #[must_use]
    pub fn active_tenant_channels(&self) -> usize {
        self.channels.lock().map_or(0, |g| g.len())
    }

    /// Publish an event strictly to subscribers of `tenant_id`.
    #[must_use]
    pub fn publish(
        &self,
        tenant_id: impl Into<String>,
        topic: impl Into<String>,
        envelope: Value,
    ) -> usize {
        let tid = tenant_id.into();
        let sender = {
            let Ok(guard) = self.channels.lock() else {
                return 0;
            };
            guard.get(&tid).cloned()
        };
        let Some(tx) = sender else {
            return 0;
        };
        let evt = BroadcastEvent {
            tenant_id: tid,
            topic: topic.into(),
            envelope,
        };
        tx.send(evt).unwrap_or(0)
    }

    /// Subscribe strictly to the broadcast channel for `tenant_id`, returning an RAII
    /// [`TenantSubscription`] that evicts the channel when the last subscriber disconnects.
    #[must_use]
    pub fn subscribe_tenant(&self, tenant_id: &str) -> TenantSubscription {
        let rx = if let Ok(mut guard) = self.channels.lock() {
            let tx = guard
                .entry(tenant_id.to_owned())
                .or_insert_with(|| broadcast::channel(self.capacity).0);
            tx.subscribe()
        } else {
            broadcast::channel(16).1
        };
        TenantSubscription {
            tenant_id: tenant_id.to_owned(),
            channels: Arc::clone(&self.channels),
            rx: Some(rx),
        }
    }
}

impl Default for InMemoryEventsBroker {
    fn default() -> Self {
        Self::new(DEFAULT_EVENTS_BROKER_CAPACITY)
    }
}

pub(crate) fn has_connection_upgrade_header(headers: &HeaderMap) -> bool {
    headers.get_all(header::CONNECTION).iter().any(|value| {
        value.to_str().is_ok_and(|raw| {
            raw.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        })
    })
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

fn has_any_events_subscribe_scope(scopes: &ScopeSet) -> bool {
    scopes.iter().any(|s| {
        let raw = s.as_str();
        matches!(
            raw,
            "events:admin"
                | "events:subscribe"
                | "events:subscribe:wildcard"
                | "notifications:subscribe:tenant"
                | "notifications:subscribe:self"
                | "notifications:subscribe"
        ) || raw.starts_with("events:subscribe:")
    })
}

/// Opt-in live `/ws/events/v1` WebSocket ingress controller.
pub struct EventsWebSocketIngress {
    verifier: Arc<SyntheticTokenVerifier>,
    broker: InMemoryEventsBroker,
    topic_authorizer: Arc<ChainedNotificationsTopicAuthorizer>,
    global_budget: Arc<GlobalEventsQueueBudget>,
    idle_timeout: Duration,
    ws_tasks_in_flight: Arc<AtomicUsize>,
    ws_tasks_notify: Arc<Notify>,
    shutdown_flag: Arc<SignalFlag>,
    next_conn_seq: AtomicU64,
}

impl EventsWebSocketIngress {
    /// Create a new live `/ws/events/v1` ingress controller backed by `verifier` and `broker`,
    /// enforcing mandatory `NotificationsTopicAuthorizer` recipient isolation.
    #[must_use]
    pub fn new(verifier: Arc<SyntheticTokenVerifier>, broker: InMemoryEventsBroker) -> Self {
        Self::with_topic_authorizer(verifier, broker, None)
    }

    /// Create a new live `/ws/events/v1` ingress controller with an optional additional host
    /// topic authorizer wrapped inside [`ChainedNotificationsTopicAuthorizer`] (can only restrict
    /// further; can never bypass mandatory recipient isolation).
    #[must_use]
    pub fn with_topic_authorizer(
        verifier: Arc<SyntheticTokenVerifier>,
        broker: InMemoryEventsBroker,
        additional_authorizer: Option<Arc<dyn EventTopicAuthorizerPort>>,
    ) -> Self {
        Self {
            verifier,
            broker,
            topic_authorizer: Arc::new(ChainedNotificationsTopicAuthorizer::new(
                additional_authorizer,
            )),
            global_budget: Arc::new(GlobalEventsQueueBudget::default()),
            idle_timeout: Duration::from_secs(60),
            ws_tasks_in_flight: Arc::new(AtomicUsize::new(0)),
            ws_tasks_notify: Arc::new(Notify::new()),
            shutdown_flag: Arc::new(SignalFlag::new()),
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

    /// Latch shutdown signal and wake all active Events WebSocket sessions (never lost).
    pub fn notify_shutdown(&self) {
        self.shutdown_flag.trigger();
    }

    /// Wait up to `timeout` for all spawned Events WebSocket session tasks to finish;
    /// returns the count of still-remaining tasks (`0` on clean exit).
    pub async fn wait_sessions_finished_timeout(&self, timeout: Duration) -> usize {
        let _ = tokio::time::timeout(timeout, async {
            loop {
                let notified = self.ws_tasks_notify.notified();
                if self.ws_tasks_in_flight.load(Ordering::Acquire) == 0 {
                    return;
                }
                notified.await;
            }
        })
        .await;
        self.ws_tasks_in_flight.load(Ordering::Acquire)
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
        if *req.method() != Method::GET
            || req.version() != Version::HTTP_11
            || !has_websocket_upgrade_header(req.headers())
            || !has_connection_upgrade_header(req.headers())
        {
            return plain_response(
                StatusCode::BAD_REQUEST,
                "Invalid RFC 6455 WebSocket upgrade headers",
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
        if !has_any_events_subscribe_scope(verified_tok.allowed_scopes()) {
            return plain_response(
                StatusCode::FORBIDDEN,
                "Missing required events:subscribe scope",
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
        let authz_ctx = verified_ctx.clone();

        let Ok(supervisor) = coordinator.admit_principal_connection(verified_ctx, None) else {
            return plain_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Admission capacity exceeded",
            );
        };

        // Distinguish pre-101 rollback (no WebSocket handed off yet) from post-101 socket ownership.
        let post_101_committed = Arc::new(AtomicBool::new(false));
        let post_101_cb = Arc::clone(&post_101_committed);
        let drop_trk = Arc::clone(socket_tracker);
        let abort_flag = Arc::clone(conn_abort);
        if supervisor
            .register_cleanup(move || {
                if !post_101_cb.load(Ordering::Acquire) {
                    return CleanupOutcome::ConfirmedClean;
                }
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

        post_101_committed.store(true, Ordering::Release);
        let accept_key = compute_sec_websocket_accept(&ws_key);
        let on_upgrade = hyper::upgrade::on(&mut req);

        let broker_rx = self.broker.subscribe_tenant(&tid_str);
        let topic_authorizer = Arc::clone(&self.topic_authorizer);
        let global_budget = Arc::clone(&self.global_budget);
        let shutdown_flag = Arc::clone(&self.shutdown_flag);
        let tasks_count = Arc::clone(&self.ws_tasks_in_flight);
        let tasks_notify = Arc::clone(&self.ws_tasks_notify);
        let coord_clone = Arc::clone(coordinator);
        let task_tracker = Arc::clone(socket_tracker);
        let task_abort = Arc::clone(conn_abort);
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

            let upgrade_res = tokio::select! {
                () = shutdown_flag.wait() => None,
                res = tokio::time::timeout(Duration::from_secs(5), on_upgrade) => Some(res),
            };

            let reason = match upgrade_res {
                Some(Ok(Ok(upgraded))) => {
                    let mut ws_cfg = WebSocketConfig::default();
                    ws_cfg.max_frame_size = Some(MAX_EVENTS_FRAME_BYTES + 1024);
                    ws_cfg.max_message_size = Some(MAX_EVENTS_FRAME_BYTES + 1024);
                    let mut ws = WebSocketStream::from_raw_socket(
                        TokioIo::new(upgraded),
                        Role::Server,
                        Some(ws_cfg),
                    )
                    .await;
                    let r = run_events_session(
                        &mut ws,
                        cid_str,
                        tid_str,
                        pid_str,
                        scopes,
                        authz_ctx,
                        topic_authorizer,
                        broker_rx,
                        global_budget,
                        shutdown_flag,
                        idle_timeout,
                    )
                    .await;
                    drop(ws);
                    r
                }
                None => {
                    task_abort.trigger();
                    let _ = task_tracker
                        .wait_dropped_timeout(Duration::from_millis(250))
                        .await;
                    TerminalReason::Cancelled
                }
                Some(_) => {
                    task_abort.trigger();
                    let _ = task_tracker
                        .wait_dropped_timeout(Duration::from_millis(250))
                        .await;
                    TerminalReason::StartupFailed
                }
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
    authz_ctx: VerifiedPrincipalContext,
    topic_authorizer: Arc<ChainedNotificationsTopicAuthorizer>,
    mut broker_rx: TenantSubscription,
    global_budget: Arc<GlobalEventsQueueBudget>,
    shutdown_flag: Arc<SignalFlag>,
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

    if send_text_bounded(ws, sm.session_ready_frame())
        .await
        .is_err()
    {
        return TerminalReason::Normal;
    }

    let idle = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle);

    loop {
        tokio::select! {
            () = shutdown_flag.wait() => {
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
                                if send_text_bounded(ws, err_frame).await.is_err() {
                                    return TerminalReason::Normal;
                                }
                            }
                            Ok(None) => {
                                while let Some(frame) = sm.pop_delivery() {
                                    if send_text_bounded(ws, frame).await.is_err() {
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
                idle.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                match msg {
                    Message::Text(txt) => {
                        let act = sm.handle_client_frame(
                            txt.as_bytes(),
                            now_unix_secs(),
                            |_, _, pat| {
                                is_subscription_authorized(&authz_ctx, pat)
                                    && topic_authorizer.authorize_subscribe(&authz_ctx, pat).is_ok()
                            },
                        );
                        match act {
                            EventsAction::SendJson(resp) => {
                                if send_text_bounded(ws, resp).await.is_err() {
                                    return TerminalReason::Normal;
                                }
                            }
                            EventsAction::Close { code, reason, preceding_error } => {
                                if let Some(err_txt) = preceding_error {
                                    let _ = send_text_bounded(ws, err_txt).await;
                                }
                                let _ = send_close(ws, code, reason).await;
                                return TerminalReason::Normal;
                            }
                        }
                    }
                    Message::Binary(bin) => {
                        let act = sm.handle_client_frame(&bin, now_unix_secs(), |_, _, pat| {
                            is_subscription_authorized(&authz_ctx, pat)
                                && topic_authorizer.authorize_subscribe(&authz_ctx, pat).is_ok()
                        });
                        match act {
                            EventsAction::SendJson(resp) => {
                                if send_text_bounded(ws, resp).await.is_err() {
                                    return TerminalReason::Normal;
                                }
                            }
                            EventsAction::Close { code, reason, preceding_error } => {
                                if let Some(err_txt) = preceding_error {
                                    let _ = send_text_bounded(ws, err_txt).await;
                                }
                                let _ = send_close(ws, code, reason).await;
                                return TerminalReason::Normal;
                            }
                        }
                    }
                    Message::Ping(payload) => {
                        let _ = tokio::time::timeout(WS_WRITE_TIMEOUT, ws.send(Message::Pong(payload))).await;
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

async fn send_text_bounded<S>(ws: &mut WebSocketStream<S>, text: String) -> Result<(), ()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tokio::time::timeout(WS_WRITE_TIMEOUT, ws.send(Message::Text(text.into())))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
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

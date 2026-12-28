//! Live loopback WebSocket endpoint for `/ws/synthetic-media/v1` (`WP-37`–`WP-44`).
//!
//! Connects [`SyntheticMediaSessionStateMachine`] to `LoopbackHttpServer` reusing:
//! - `SyntheticTokenVerifier` (`Authorization: Bearer`, replay protection, `voice.stream` scope)
//! - Authoritative `InstanceDrainCoordinator::admit_connection()` + `ConnectionSupervisor`
//! - `ActiveCallRegistry` exclusivity on `(tenant_id, call_id)` (released strictly in cleanup)
//! - Exact `640`-byte PCM16LE binary frames (`1003` on wrong size, `1008` before `call.start`/after `call.end`)
//! - Strict `call.interrupt` turn fencing + stale-turn idempotency + lossless-drain `call.end`.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{header, Method, Request, Response, StatusCode, Version};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use kaiwen_core::draining::{InstanceDrainCoordinator, InstanceDrainState};
use kaiwen_core::error::CoreError;
use kaiwen_core::identity::{
    resolve_verified_connection_context, CallAuthorizationPort, ConnectionId,
    ProviderAuthenticatorPort, ProviderPrincipal, TenantCallBinding, UntrustedConnectionClaims,
};
use kaiwen_core::lifecycle::TerminalReason;
use kaiwen_core::supervisor::{CleanupOutcome, WorkerExitStatus};
use tokio::sync::Notify;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::active_calls::ActiveCallRegistry;
use crate::events_protocol::validate_events_query_params;
use crate::handshake::compute_sec_websocket_accept;
use crate::media_protocol::{
    MediaAction, SyntheticMediaSessionStateMachine, MAX_MEDIA_CONTROL_FRAME_BYTES,
    SYNTHETIC_MEDIA_WS_PATH,
};
use crate::tokens::{SyntheticTokenVerifier, VerifiedSyntheticToken, REQUIRED_SYNTHETIC_SCOPE};
use crate::ws::{SignalFlag, SocketDropTracker};

struct RequestScopedMediaPorts<'a> {
    expected_connection_id: &'a ConnectionId,
    verified: &'a VerifiedSyntheticToken,
}

impl ProviderAuthenticatorPort for RequestScopedMediaPorts<'_> {
    fn authenticate_provider(
        &self,
        connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<ProviderPrincipal, CoreError> {
        if connection_id != self.expected_connection_id {
            return Err(CoreError::IdentityAuthorization {
                reason: "connection_id mismatch in media authenticator",
            });
        }
        Ok(ProviderPrincipal::new(self.verified.provider_id().clone()))
    }
}

impl CallAuthorizationPort for RequestScopedMediaPorts<'_> {
    fn authorize_call(
        &self,
        principal: &ProviderPrincipal,
        connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<TenantCallBinding, CoreError> {
        if connection_id != self.expected_connection_id {
            return Err(CoreError::IdentityAuthorization {
                reason: "connection_id mismatch in media authorizer",
            });
        }
        if principal.provider_id() != self.verified.provider_id() {
            return Err(CoreError::IdentityAuthorization {
                reason: "provider mismatch in media authorizer",
            });
        }
        Ok(TenantCallBinding::new(
            self.verified.provider_id().clone(),
            self.verified.tenant_id().clone(),
            self.verified.call_id().clone(),
            self.verified.allowed_scopes().clone(),
            self.verified.provider_call_ref().cloned(),
        ))
    }
}

/// Opt-in live `/ws/synthetic-media/v1` WebSocket ingress controller.
pub struct SyntheticMediaWebSocketIngress {
    verifier: Arc<SyntheticTokenVerifier>,
    active_calls: Arc<ActiveCallRegistry>,
    idle_timeout: Duration,
    ws_tasks_in_flight: Arc<AtomicUsize>,
    ws_tasks_notify: Arc<Notify>,
    shutdown_notify: Arc<Notify>,
    next_conn_seq: AtomicU64,
}

impl SyntheticMediaWebSocketIngress {
    /// Construct a new live `/ws/synthetic-media/v1` ingress controller.
    #[must_use]
    pub fn new(
        verifier: Arc<SyntheticTokenVerifier>,
        active_calls: Arc<ActiveCallRegistry>,
    ) -> Self {
        Self {
            verifier,
            active_calls,
            idle_timeout: Duration::from_secs(60),
            ws_tasks_in_flight: Arc::new(AtomicUsize::new(0)),
            ws_tasks_notify: Arc::new(Notify::new()),
            shutdown_notify: Arc::new(Notify::new()),
            next_conn_seq: AtomicU64::new(1),
        }
    }

    /// Reference to the shared [`ActiveCallRegistry`].
    #[must_use]
    pub const fn active_calls(&self) -> &Arc<ActiveCallRegistry> {
        &self.active_calls
    }

    /// Signal all active media WebSocket sessions to close cleanly for server shutdown.
    pub fn notify_shutdown(&self) {
        self.shutdown_notify.notify_waiters();
    }

    /// Wait until all spawned media WebSocket tasks have finished.
    pub async fn wait_all_sessions_finished(&self) {
        loop {
            let notified = self.ws_tasks_notify.notified();
            if self.ws_tasks_in_flight.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }

    /// Handle an HTTP upgrade request targeting `/ws/synthetic-media/v1`.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn handle_upgrade_request(
        self: &Arc<Self>,
        mut req: Request<Incoming>,
        coordinator: &Arc<InstanceDrainCoordinator>,
        socket_tracker: &Arc<SocketDropTracker>,
        conn_abort: &Arc<SignalFlag>,
    ) -> Response<Full<Bytes>> {
        if req.uri().path() != SYNTHETIC_MEDIA_WS_PATH {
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
            return plain_response(StatusCode::UNAUTHORIZED, "Media authentication failed");
        };
        if !verified_tok
            .allowed_scopes()
            .iter()
            .any(|s| s.as_str() == REQUIRED_SYNTHETIC_SCOPE)
        {
            return plain_response(StatusCode::FORBIDDEN, "Missing required voice.stream scope");
        }

        let seq = self.next_conn_seq.fetch_add(1, Ordering::Relaxed);
        let Ok(conn_id) = ConnectionId::new(format!("conn_syn_media_{seq:016x}")) else {
            return plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Invalid connection id");
        };

        let ports = RequestScopedMediaPorts {
            expected_connection_id: &conn_id,
            verified: &verified_tok,
        };
        let Ok(verified_ctx) =
            resolve_verified_connection_context(&ports, &ports, conn_id.clone(), None)
        else {
            return plain_response(StatusCode::FORBIDDEN, "Call authorization failed");
        };

        let cid_str = verified_ctx.connection_id().as_str().to_owned();
        let tid_str = verified_ctx.tenant_id().as_str().to_owned();
        let call_str = verified_ctx.call_id().as_str().to_owned();
        let tenant_id_owned = verified_ctx.tenant_id().clone();
        let call_id_owned = verified_ctx.call_id().clone();
        let scopes: Vec<String> = verified_ctx
            .allowed_scopes()
            .iter()
            .map(|s| s.as_str().to_owned())
            .collect();

        let Ok(supervisor) = coordinator.admit_connection(verified_ctx, None) else {
            return plain_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Admission capacity exceeded",
            );
        };

        let Ok(call_reservation) =
            self.active_calls
                .acquire(tenant_id_owned, call_id_owned, conn_id)
        else {
            let _ = supervisor.close(TerminalReason::Normal);
            let _ = coordinator.retire_reconciled_connection(&supervisor);
            return plain_response(StatusCode::CONFLICT, "Call session already active");
        };

        let active_calls_ref = Arc::clone(&self.active_calls);
        let drop_trk = Arc::clone(socket_tracker);
        let abort_flag = Arc::clone(conn_abort);
        if supervisor
            .register_cleanup(move || {
                abort_flag.trigger();
                let _ = active_calls_ref.release(&call_reservation);
                if drop_trk.is_dropped() {
                    CleanupOutcome::ConfirmedClean
                } else {
                    CleanupOutcome::FailedResourceUnresolved
                }
            })
            .is_err()
        {
            let _ = supervisor.close(TerminalReason::StartupFailed);
            let _ = coordinator.retire_reconciled_connection(&supervisor);
            return plain_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Cleanup registration failed",
            );
        }

        let Ok(mut guards) = coordinator.start_workers_for_call(&supervisor, 1) else {
            let _ = supervisor.close(TerminalReason::StartupFailed);
            let _ = coordinator.retire_reconciled_connection(&supervisor);
            return plain_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Worker registration failed",
            );
        };
        let Some(worker_guard) = guards.pop() else {
            let _ = supervisor.close(TerminalReason::StartupFailed);
            let _ = coordinator.retire_reconciled_connection(&supervisor);
            return plain_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Worker registration failed",
            );
        };

        let accept_key = compute_sec_websocket_accept(&ws_key);
        let on_upgrade = hyper::upgrade::on(&mut req);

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
                    ws_cfg.max_frame_size = Some(MAX_MEDIA_CONTROL_FRAME_BYTES + 1024);
                    ws_cfg.max_message_size = Some(MAX_MEDIA_CONTROL_FRAME_BYTES + 1024);
                    let mut ws = WebSocketStream::from_raw_socket(
                        TokioIo::new(upgraded),
                        Role::Server,
                        Some(ws_cfg),
                    )
                    .await;
                    run_media_session(
                        &mut ws,
                        cid_str,
                        tid_str,
                        call_str,
                        scopes,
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
                let _ = coord_clone.retire_reconciled_connection(&supervisor);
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

async fn run_media_session<S>(
    ws: &mut WebSocketStream<S>,
    connection_id: String,
    tenant_id: String,
    call_id: String,
    allowed_scopes: Vec<String>,
    shutdown_notify: Arc<Notify>,
    idle_timeout: Duration,
) -> TerminalReason
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut sm =
        SyntheticMediaSessionStateMachine::new(connection_id, tenant_id, call_id, allowed_scopes);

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
            frame_opt = ws.next() => {
                let Some(Ok(msg)) = frame_opt else {
                    return TerminalReason::Normal;
                };
                match msg {
                    Message::Binary(bin) => {
                        match sm.handle_binary_frame(&bin) {
                            MediaAction::AudioQueued { .. } => {
                                if let Some(frame) = sm.pop_inbound_audio() {
                                    if ws.send(Message::Binary(frame.payload.into())).await.is_err() {
                                        return TerminalReason::Normal;
                                    }
                                }
                            }
                            MediaAction::BackpressureFull => {
                                let _ = send_close(ws, 1008, "Inbound media backpressure queue full").await;
                                return TerminalReason::Normal;
                            }
                            MediaAction::Close { code, reason } => {
                                let _ = send_close(ws, code, reason).await;
                                return TerminalReason::Normal;
                            }
                            MediaAction::SendText(_) | MediaAction::SendTextAndClose { .. } => {}
                        }
                    }
                    Message::Text(txt) => {
                        match sm.handle_text_frame(&txt, true) {
                            MediaAction::SendText(resp) => {
                                if ws.send(Message::Text(resp.into())).await.is_err() {
                                    return TerminalReason::Normal;
                                }
                            }
                            MediaAction::SendTextAndClose { text, code, reason } => {
                                let _ = ws.send(Message::Text(text.into())).await;
                                let _ = send_close(ws, code, reason).await;
                                return TerminalReason::Normal;
                            }
                            MediaAction::Close { code, reason } => {
                                let _ = send_close(ws, code, reason).await;
                                return TerminalReason::Normal;
                            }
                            MediaAction::AudioQueued { .. } | MediaAction::BackpressureFull => {}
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

fn plain_response(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

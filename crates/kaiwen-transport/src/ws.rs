//! Experimental `GW2.2-B`/`GW2.2-C` loopback-only live WebSocket transport (`/ws/synthetic/v1`).
//!
//! Implements the transactional resource ownership boundary separating `GW2.2-A` pure
//! pre-upgrade authorization from Core admission, instance-local active-call reservation,
//! supervised `WorkerGuard` ownership, executable OS-socket drop proof (`TrackedTcpStream`),
//! runtime resource semaphores, minimum RFC 6455 control-frame handling, and the `GW2.2-C`
//! typed JSON synthetic application control protocol (`session.ready`, `session.ping`/`session.pong`,
//! `session.end`, `call.start`/`call.started`, and `call.end`/`call.ended`).

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{header, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use kaiwen_core::draining::InstanceDrainCoordinator;
use kaiwen_core::error::CoreError;
use kaiwen_core::hooks::{AuthorizedConnectionView, ConnectionKind, DisconnectEvent, HookRegistry};
use kaiwen_core::identity::{ConnectionId, VerifiedConnectionContext};
use kaiwen_core::lifecycle::{ConnectionState, TerminalReason};
use kaiwen_core::supervisor::{
    CleanupOutcome, ConnectionSupervisor, WorkerExitStatus, WorkerGuard,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::WebSocketStream;

use crate::active_calls::ActiveCallRegistry;
use crate::auth::SyntheticPreUpgradeAuthenticator;
use crate::error::TransportError;
use crate::handshake::HandshakePolicy;
use crate::protocol::{
    parse_client_frame, truncate_close_reason, ProtocolAction, SyntheticSessionStateMachine,
};

/// Default maximum WebSocket frame payload size (`64 KiB`, matches Python `/ws/synthetic/v1`).
pub const DEFAULT_MAX_WS_FRAME_SIZE: usize = 64 * 1024;
/// Default maximum reassembled WebSocket message size (`64 KiB`).
pub const DEFAULT_MAX_WS_MESSAGE_SIZE: usize = 64 * 1024;
/// Default WebSocket write buffer size (`16 KiB`).
pub const DEFAULT_WS_WRITE_BUFFER_SIZE: usize = 16 * 1024;
/// Default maximum queued WebSocket write buffer size (`64 KiB`, bounded backpressure).
pub const DEFAULT_MAX_WS_WRITE_BUFFER_SIZE: usize = 64 * 1024;
/// Default bounded timeout for awaiting `hyper::upgrade::OnUpgrade` after HTTP `101`.
pub const DEFAULT_WS_UPGRADE_TIMEOUT: Duration = Duration::from_secs(5);
/// Default WebSocket idle read timeout (`60s`, matches Python `/ws/synthetic/v1`).
pub const DEFAULT_WS_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Default bounded deadline for sending a WebSocket control frame (`Pong`).
pub const DEFAULT_WS_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Default bounded deadline for attempting a WebSocket `Close` frame on exit.
pub const DEFAULT_WS_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
/// Default bounded wait for `TrackedTcpStream` drop confirmation if upgrade fails/cancels early.
pub const DEFAULT_UNRESOLVED_SOCKET_WAIT: Duration = Duration::from_millis(250);

/// Validated, finite runtime bounds for live `GW2.2-B` WebSocket sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebSocketSessionLimits {
    /// Maximum single RFC 6455 frame payload bytes (`1..=1_048_576`).
    pub max_frame_size: usize,
    /// Maximum reassembled RFC 6455 message bytes (`>= max_frame_size`, `<= 1_048_576`).
    pub max_message_size: usize,
    /// Target write buffer flush threshold in bytes.
    pub write_buffer_size: usize,
    /// Hard upper bound on queued outbound WebSocket write buffer bytes.
    pub max_write_buffer_size: usize,
    /// Bounded deadline to await `hyper::upgrade::OnUpgrade` completion.
    pub upgrade_timeout: Duration,
    /// Bounded idle read deadline before closing the WebSocket normally (`1000`).
    pub idle_timeout: Duration,
    /// Bounded deadline for sending a single outbound control frame.
    pub write_timeout: Duration,
    /// Bounded deadline for sending a WebSocket `Close` frame on shutdown/error.
    pub close_timeout: Duration,
    /// Bounded wait for `TrackedTcpStream` drop proof when upgrade fails or is cancelled early.
    pub unresolved_socket_wait: Duration,
}

impl Default for WebSocketSessionLimits {
    fn default() -> Self {
        Self {
            max_frame_size: DEFAULT_MAX_WS_FRAME_SIZE,
            max_message_size: DEFAULT_MAX_WS_MESSAGE_SIZE,
            write_buffer_size: DEFAULT_WS_WRITE_BUFFER_SIZE,
            max_write_buffer_size: DEFAULT_MAX_WS_WRITE_BUFFER_SIZE,
            upgrade_timeout: DEFAULT_WS_UPGRADE_TIMEOUT,
            idle_timeout: DEFAULT_WS_IDLE_TIMEOUT,
            write_timeout: DEFAULT_WS_WRITE_TIMEOUT,
            close_timeout: DEFAULT_WS_CLOSE_TIMEOUT,
            unresolved_socket_wait: DEFAULT_UNRESOLVED_SOCKET_WAIT,
        }
    }
}

impl WebSocketSessionLimits {
    /// Validate that all WebSocket session limits are strictly positive and within safe bounds.
    ///
    /// # Errors
    /// Returns [`TransportError::InvalidSecurityConfig`] if any limit is zero or out of range.
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.max_frame_size == 0 || self.max_frame_size > 1_048_576 {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "max_frame_size must be between 1 and 1,048,576 bytes",
            });
        }
        if self.max_message_size < self.max_frame_size || self.max_message_size > 1_048_576 {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "max_message_size must be >= max_frame_size and <= 1,048,576 bytes",
            });
        }
        if self.write_buffer_size == 0 || self.max_write_buffer_size <= self.write_buffer_size {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "write_buffer_size must be >= 1 and strictly < max_write_buffer_size",
            });
        }
        if self.max_write_buffer_size > 1_048_576 {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "max_write_buffer_size must be <= 1,048,576 bytes",
            });
        }
        if self.upgrade_timeout.is_zero() || self.upgrade_timeout > Duration::from_secs(60) {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "upgrade_timeout must be > 0s and <= 60s",
            });
        }
        if self.idle_timeout.is_zero() || self.idle_timeout > Duration::from_secs(3600) {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "idle_timeout must be > 0s and <= 3600s",
            });
        }
        if self.write_timeout.is_zero() || self.write_timeout > Duration::from_secs(60) {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "write_timeout must be > 0s and <= 60s",
            });
        }
        if self.close_timeout.is_zero() || self.close_timeout > Duration::from_secs(10) {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "close_timeout must be > 0s and <= 10s",
            });
        }
        if self.unresolved_socket_wait.is_zero()
            || self.unresolved_socket_wait > Duration::from_secs(10)
        {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "unresolved_socket_wait must be > 0s and <= 10s",
            });
        }
        Ok(())
    }

    fn to_tungstenite_config(self) -> WebSocketConfig {
        WebSocketConfig::default()
            .max_frame_size(Some(self.max_frame_size))
            .max_message_size(Some(self.max_message_size))
            .write_buffer_size(self.write_buffer_size)
            .max_write_buffer_size(self.max_write_buffer_size)
    }
}

/// Executable proof of whether an accepted OS [`TcpStream`] has actually been dropped.
///
/// Dropping `hyper::upgrade::OnUpgrade`, expiring a timeout, or aborting a task does **not**
/// set `dropped = true`. Only dropping the [`TrackedTcpStream`] that owns the OS socket does.
#[derive(Debug, Default)]
pub struct SocketDropTracker {
    dropped: AtomicBool,
    notify: Notify,
}

impl SocketDropTracker {
    /// Construct a new live-socket tracker (`is_dropped() == false`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return `true` iff the underlying [`TrackedTcpStream`] has actually been dropped.
    #[must_use]
    pub fn is_dropped(&self) -> bool {
        self.dropped.load(Ordering::Acquire)
    }

    /// Mark the underlying socket dropped and wake any cleanup/termination observers.
    pub(crate) fn mark_dropped(&self) {
        if !self.dropped.swap(true, Ordering::AcqRel) {
            self.notify.notify_waiters();
        }
    }

    /// Await boundedly until the underlying [`TrackedTcpStream`] is dropped.
    ///
    /// Returns `true` iff socket drop was confirmed before `timeout` expired.
    pub async fn wait_dropped_timeout(&self, timeout: Duration) -> bool {
        if self.is_dropped() {
            return true;
        }
        let _ = tokio::time::timeout(timeout, async {
            loop {
                let notified = self.notify.notified();
                if self.is_dropped() {
                    return;
                }
                notified.await;
                if self.is_dropped() {
                    return;
                }
            }
        })
        .await;
        self.is_dropped()
    }
}

/// Race-free one-shot async signal (`AtomicBool` + `Notify`) with zero lost wakeups.
#[derive(Debug, Default)]
pub(crate) struct SignalFlag {
    triggered: AtomicBool,
    notify: Notify,
}

impl SignalFlag {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn trigger(&self) {
        if !self.triggered.swap(true, Ordering::AcqRel) {
            self.notify.notify_waiters();
        }
    }

    pub(crate) async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            if self.triggered.load(Ordering::Acquire) {
                return;
            }
            notified.await;
            if self.triggered.load(Ordering::Acquire) {
                return;
            }
        }
    }
}

/// Zero-unsafe [`TcpStream`] wrapper that couples:
/// 1. Executable OS-socket drop proof ([`SocketDropTracker`]), and
/// 2. Runtime HTTP/WS TCP connection semaphore permit ownership (`OwnedSemaphorePermit`).
///
/// Because Hyper moves `TrackedTcpStream` inside `hyper::upgrade::Upgraded` on HTTP `101`,
/// both the connection semaphore permit and the drop proof automatically follow the live TCP
/// socket across the HTTP-to-WebSocket upgrade boundary.
pub(crate) struct TrackedTcpStream {
    inner: Option<TcpStream>,
    tracker: Arc<SocketDropTracker>,
    conn_permit: Option<OwnedSemaphorePermit>,
}

impl TrackedTcpStream {
    pub(crate) fn new(
        inner: TcpStream,
        tracker: Arc<SocketDropTracker>,
        conn_permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        Self {
            inner: Some(inner),
            tracker,
            conn_permit,
        }
    }
}

impl Drop for TrackedTcpStream {
    fn drop(&mut self) {
        // Explicitly close the OS TCP socket and release the connection permit BEFORE
        // publishing `tracker.mark_dropped()`, so cross-thread observers never see
        // `is_dropped() == true` while the OS fd or semaphore permit is still held.
        drop(self.inner.take());
        drop(self.conn_permit.take());
        self.tracker.mark_dropped();
    }
}

impl AsyncRead for TrackedTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(stream) = self.get_mut().inner.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TrackedTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(stream) = self.get_mut().inner.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "socket already dropped",
            )));
        };
        Pin::new(stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(stream) = self.get_mut().inner.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(stream) = self.get_mut().inner.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(stream).poll_shutdown(cx)
    }
}

/// Opt-in experimental `GW2.2-B` live WebSocket ingress controller for `/ws/synthetic/v1`.
///
/// Owns runtime resource semaphores, in-flight blocking auth tracking, tracked WebSocket
/// session task accounting, and the transactional admission/upgrade pipeline.
pub struct SyntheticWebSocketIngress {
    policy: HandshakePolicy,
    authenticator: Arc<SyntheticPreUpgradeAuthenticator>,
    active_calls: Arc<ActiveCallRegistry>,
    hooks: Arc<HookRegistry>,
    ws_limits: WebSocketSessionLimits,
    http_conn_semaphore: Arc<Semaphore>,
    pending_handshake_semaphore: Arc<Semaphore>,
    auth_op_semaphore: Arc<Semaphore>,
    teardown_op_semaphore: Arc<Semaphore>,
    in_flight_auth_ops: Arc<AtomicUsize>,
    in_flight_auth_notify: Arc<Notify>,
    in_flight_teardown_ops: Arc<AtomicUsize>,
    in_flight_teardown_notify: Arc<Notify>,
    ws_tasks_in_flight: Arc<AtomicUsize>,
    ws_tasks_notify: Arc<Notify>,
    shutdown_notify: Arc<Notify>,
    next_conn_seq: AtomicU64,
}

impl SyntheticWebSocketIngress {
    /// Construct a validated opt-in `GW2.2-B` synthetic WebSocket ingress controller.
    ///
    /// Enforces authoritative configuration consistency across `policy`, `authenticator`,
    /// `ReplayCache`, `ActiveCallRegistry`, `HookRegistry`, and `ws_limits` before startup.
    ///
    /// # Errors
    /// Returns [`TransportError::IngressDisabled`] or [`TransportError::InvalidSecurityConfig`]
    /// if ingress policy, component consistency, or session limits fail fail-closed validation.
    pub fn new(
        policy: HandshakePolicy,
        authenticator: Arc<SyntheticPreUpgradeAuthenticator>,
        active_calls: Arc<ActiveCallRegistry>,
        hooks: Arc<HookRegistry>,
        ws_limits: WebSocketSessionLimits,
    ) -> Result<Self, TransportError> {
        if !policy.synthetic_ingress_enabled {
            return Err(TransportError::IngressDisabled {
                reason: "synthetic_ingress_enabled must be true for live synthetic WS ingress",
            });
        }
        if !policy.enforce_call_exclusivity || !policy.enforce_replay_protection {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "synthetic ingress requires enforce_call_exclusivity and enforce_replay_protection",
            });
        }
        policy.limits.validate()?;
        ws_limits.validate()?;

        // Authoritative security configuration consistency checks (P1-C).
        if *authenticator.policy() != policy {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "authenticator HandshakePolicy does not match authoritative ingress policy",
            });
        }
        let replay_cap = authenticator
            .verifier()
            .replay_cache()
            .map(|c| c.max_entries());
        if replay_cap != Some(policy.limits.max_replay_cache_entries) {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "verifier ReplayCache capacity does not match policy.limits.max_replay_cache_entries",
            });
        }
        if active_calls.max_reservations() != policy.limits.max_active_call_reservations {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "ActiveCallRegistry capacity does not match policy.limits.max_active_call_reservations",
            });
        }
        if !Arc::ptr_eq(authenticator.hooks(), &hooks) {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "authenticator and ingress must share the same authoritative HookRegistry",
            });
        }

        let http_conn_semaphore = Arc::new(Semaphore::new(
            policy.limits.max_concurrent_http_connections,
        ));
        let pending_handshake_semaphore =
            Arc::new(Semaphore::new(policy.limits.max_pending_handshakes));
        let auth_op_semaphore =
            Arc::new(Semaphore::new(policy.limits.max_concurrent_auth_operations));
        // Pre-reserved per-session teardown permit pool (deadlock-free on shutdown, bounds
        // concurrent/queued blocking `supervisor.close` + `on_disconnect` callbacks).
        let teardown_op_semaphore =
            Arc::new(Semaphore::new(policy.limits.max_concurrent_auth_operations));

        Ok(Self {
            policy,
            authenticator,
            active_calls,
            hooks,
            ws_limits,
            http_conn_semaphore,
            pending_handshake_semaphore,
            auth_op_semaphore,
            teardown_op_semaphore,
            in_flight_auth_ops: Arc::new(AtomicUsize::new(0)),
            in_flight_auth_notify: Arc::new(Notify::new()),
            in_flight_teardown_ops: Arc::new(AtomicUsize::new(0)),
            in_flight_teardown_notify: Arc::new(Notify::new()),
            ws_tasks_in_flight: Arc::new(AtomicUsize::new(0)),
            ws_tasks_notify: Arc::new(Notify::new()),
            shutdown_notify: Arc::new(Notify::new()),
            next_conn_seq: AtomicU64::new(1),
        })
    }

    /// Reference to the validated ingress policy.
    #[must_use]
    pub const fn policy(&self) -> &HandshakePolicy {
        &self.policy
    }

    /// Reference to the validated WebSocket session limits.
    #[must_use]
    pub const fn ws_limits(&self) -> &WebSocketSessionLimits {
        &self.ws_limits
    }

    /// Reference to the process-local active-call registry.
    #[must_use]
    pub const fn active_calls(&self) -> &Arc<ActiveCallRegistry> {
        &self.active_calls
    }

    /// Current number of blocking authentication or admission operations still running.
    #[must_use]
    pub fn in_flight_auth_operations(&self) -> usize {
        self.in_flight_auth_ops.load(Ordering::Acquire)
    }

    /// Current number of blocking session teardown/disconnect operations still queued or running.
    #[must_use]
    pub fn in_flight_teardown_operations(&self) -> usize {
        self.in_flight_teardown_ops.load(Ordering::Acquire)
    }

    /// Current number of live supervised WebSocket session tasks still running.
    #[must_use]
    pub fn active_ws_tasks(&self) -> usize {
        self.ws_tasks_in_flight.load(Ordering::Acquire)
    }

    /// Available permits in the runtime HTTP/WS TCP connection semaphore.
    #[must_use]
    pub fn available_http_connection_permits(&self) -> usize {
        self.http_conn_semaphore.available_permits()
    }

    /// Available permits in the runtime pending WebSocket handshake semaphore.
    #[must_use]
    pub fn available_pending_handshake_permits(&self) -> usize {
        self.pending_handshake_semaphore.available_permits()
    }

    /// Available permits in the runtime concurrent authentication/admission semaphore.
    #[must_use]
    pub fn available_auth_operation_permits(&self) -> usize {
        self.auth_op_semaphore.available_permits()
    }

    /// Available permits in the pre-reserved session teardown/disconnect semaphore.
    #[must_use]
    pub fn available_teardown_operation_permits(&self) -> usize {
        self.teardown_op_semaphore.available_permits()
    }

    /// Try to acquire an HTTP/WS TCP connection permit on `accept()` (non-blocking, fail-closed).
    pub(crate) fn try_acquire_http_conn_permit(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.http_conn_semaphore)
            .try_acquire_owned()
            .ok()
    }

    /// Notify all live WebSocket session tasks that server shutdown/drain has started.
    pub(crate) fn notify_shutdown(&self) {
        self.shutdown_notify.notify_waiters();
    }

    /// Boundedly wait for any outstanding blocking auth/admission operations, blocking teardown
    /// operations, and live WebSocket session tasks to finish during server shutdown.
    ///
    /// Returns `(remaining_auth_ops, remaining_teardown_ops, remaining_ws_tasks)`.
    pub(crate) async fn wait_for_in_flight_work(&self, timeout: Duration) -> (usize, usize, usize) {
        let _ = tokio::time::timeout(timeout, async {
            loop {
                let auth_rem = self.in_flight_auth_ops.load(Ordering::Acquire);
                let td_rem = self.in_flight_teardown_ops.load(Ordering::Acquire);
                let ws_rem = self.ws_tasks_in_flight.load(Ordering::Acquire);
                if auth_rem == 0 && td_rem == 0 && ws_rem == 0 {
                    return;
                }
                let auth_notified = self.in_flight_auth_notify.notified();
                let td_notified = self.in_flight_teardown_notify.notified();
                let ws_notified = self.ws_tasks_notify.notified();
                if self.in_flight_auth_ops.load(Ordering::Acquire) == 0
                    && self.in_flight_teardown_ops.load(Ordering::Acquire) == 0
                    && self.ws_tasks_in_flight.load(Ordering::Acquire) == 0
                {
                    return;
                }
                tokio::select! {
                    () = auth_notified => {}
                    () = td_notified => {}
                    () = ws_notified => {}
                }
            }
        })
        .await;
        (
            self.in_flight_auth_ops.load(Ordering::Acquire),
            self.in_flight_teardown_ops.load(Ordering::Acquire),
            self.ws_tasks_in_flight.load(Ordering::Acquire),
        )
    }

    /// Generate a fresh host-assigned `ConnectionId` (`conn_syn_<16-hex>`).
    fn next_connection_id(&self) -> Result<ConnectionId, TransportError> {
        let seq = self.next_conn_seq.fetch_add(1, Ordering::Relaxed);
        ConnectionId::new(format!("conn_syn_{seq:016x}")).map_err(TransportError::from)
    }

    /// Execute the complete 11-step transactional `/ws/synthetic/v1` pre-upgrade and live
    /// session handoff on an incoming Hyper HTTP/1.1 request.
    ///
    /// Never accepts caller-constructed or cloned authorization results; authorization is
    /// executed directly on the live request inside this private boundary.
    pub(crate) async fn handle_upgrade_request(
        self: &Arc<Self>,
        mut request: Request<Incoming>,
        coordinator: &Arc<InstanceDrainCoordinator>,
        socket_tracker: Arc<SocketDropTracker>,
        conn_abort: Arc<SignalFlag>,
    ) -> Response<Full<Bytes>> {
        // Only `/ws/synthetic/v1` is authorized in GW2.2-B. Deferred routes stay fail-closed.
        if request.uri().path() != "/ws/synthetic/v1" {
            return plain_text_response(StatusCode::FORBIDDEN, "WebSocket route disabled");
        }

        // Runtime bound: pending opening handshakes (fail-closed on saturation, no unbounded queue).
        let Ok(handshake_permit) =
            Arc::clone(&self.pending_handshake_semaphore).try_acquire_owned()
        else {
            return plain_text_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Pending handshake capacity exceeded",
            );
        };

        // Runtime bound: concurrent authentication operations (permit moves into spawn_blocking
        // so it is retained until blocking host callbacks actually exit).
        let Ok(auth_permit) = Arc::clone(&self.auth_op_semaphore).try_acquire_owned() else {
            return plain_text_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Authentication concurrency capacity exceeded",
            );
        };

        // Extract Hyper's OnUpgrade handle before moving only the request head into spawn_blocking.
        let on_upgrade = hyper::upgrade::on(&mut request);
        let head_req = clone_request_head(&request);

        let Ok(connection_id) = self.next_connection_id() else {
            return plain_text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Connection identity allocation failed",
            );
        };

        // Step 1-2: Run GW2.2-A pre-upgrade authorization off Tokio worker threads, bounded by
        // `auth_deadline` and `auth_op_semaphore`. On success, `AuthOpOutput` carries the same
        // `auth_permit` and unbroken `in_flight_auth_ops` `CounterGuard` directly into Steps 3-7
        // (zero counter gap and guaranteed permit-before-counter drop order on timeout or panic).
        let AuthOpOutput {
            authorized,
            auth_permit,
            counter: admit_counter_guard,
        } = match self
            .run_bounded_pre_upgrade_auth(head_req, connection_id, coordinator, auth_permit)
            .await
        {
            Ok(out) => out,
            Err(resp) => return resp,
        };

        // Pre-reserve this session's dedicated teardown/disconnect permit BEFORE Core admission
        // (P1-A): guarantees bounded blocking `on_disconnect` work with zero shutdown deadlock.
        let Ok(teardown_permit) = Arc::clone(&self.teardown_op_semaphore).try_acquire_owned()
        else {
            drop(auth_permit);
            drop(admit_counter_guard);
            return plain_text_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Teardown concurrency capacity exceeded",
            );
        };

        let verified_context = authorized.verified_context;
        let sec_websocket_accept = authorized.sec_websocket_accept;

        // Steps 3-7 (transactional admission, active-call reservation, cleanup registration,
        // `on_connected`, and `start_workers_for_call`) run in a bounded, tracked blocking task
        // holding `auth_permit`, `teardown_permit`, and `admit_counter_guard` until completion
        // (including if `PreparedSession::drop` rolls back an abandoned upgrade on cancellation).
        let ingress = Arc::clone(self);
        let coord_for_admit = Arc::clone(coordinator);
        let tracker_for_cleanup = Arc::clone(&socket_tracker);
        let ctx_for_admit = verified_context.clone();

        let admit_res = tokio::task::spawn_blocking(move || {
            // Bind `admit_counter_guard` first so on any early `Err` return, `auth_permit` and
            // `teardown_permit` drop BEFORE `admit_counter_guard` decrements `in_flight_auth_ops`.
            admit_and_prepare_session(
                &ingress,
                &coord_for_admit,
                &ctx_for_admit,
                &tracker_for_cleanup,
                admit_counter_guard,
                auth_permit,
                teardown_permit,
            )
        })
        .await;

        let mut prepared = match admit_res {
            Ok(Ok(prepared)) => prepared,
            Ok(Err(err)) => return map_transport_error_to_http(&err),
            Err(_join_err) => {
                return plain_text_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Session admission task failed",
                );
            }
        };

        // Step 8: Commit `PreparedSession`, construct `SessionCleanupGuard` synchronously BEFORE
        // `tokio::spawn`, and return HTTP `101 Switching Protocols`.
        self.spawn_committed_session(
            &mut prepared,
            Arc::clone(coordinator),
            on_upgrade,
            handshake_permit,
            socket_tracker,
            conn_abort,
            verified_context,
        );

        Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::UPGRADE, "websocket")
            .header(header::CONNECTION, "Upgrade")
            .header(header::SEC_WEBSOCKET_ACCEPT, sec_websocket_accept)
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| {
                plain_text_response(StatusCode::INTERNAL_SERVER_ERROR, "Upgrade response error")
            })
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_committed_session(
        &self,
        prepared: &mut PreparedSession,
        coordinator: Arc<InstanceDrainCoordinator>,
        on_upgrade: OnUpgrade,
        handshake_permit: OwnedSemaphorePermit,
        socket_tracker: Arc<SocketDropTracker>,
        conn_abort: Arc<SignalFlag>,
        verified_context: VerifiedConnectionContext,
    ) {
        let ws_task_guard = CounterGuard::increment(
            Arc::clone(&self.ws_tasks_in_flight),
            Arc::clone(&self.ws_tasks_notify),
        );
        let (supervisor, worker_guard, teardown_permit) = prepared.commit_for_101();
        let cleanup_guard = SessionCleanupGuard::new(
            supervisor,
            coordinator,
            verified_context,
            Arc::clone(&self.hooks),
            teardown_permit,
            Arc::clone(&self.in_flight_teardown_ops),
            Arc::clone(&self.in_flight_teardown_notify),
        );
        let session_args = WsSessionArgs {
            on_upgrade,
            handshake_permit,
            socket_tracker,
            conn_abort,
            worker_guard,
            ws_limits: self.ws_limits,
            shutdown_notify: Arc::clone(&self.shutdown_notify),
            cleanup_guard,
            ws_task_guard,
        };
        tokio::spawn(async move {
            run_supervised_ws_session(session_args).await;
        });
    }

    async fn run_bounded_pre_upgrade_auth(
        &self,
        head_req: Request<()>,
        connection_id: ConnectionId,
        coordinator: &Arc<InstanceDrainCoordinator>,
        auth_permit: OwnedSemaphorePermit,
    ) -> Result<AuthOpOutput, Response<Full<Bytes>>> {
        let auth_guard = CounterGuard::increment(
            Arc::clone(&self.in_flight_auth_ops),
            Arc::clone(&self.in_flight_auth_notify),
        );
        let authenticator = Arc::clone(&self.authenticator);
        let coord_for_auth = Arc::clone(coordinator);

        // Because `authorize_pre_upgrade` acquires zero leases/reservations (Option A), returning
        // `503` on `auth_deadline` guarantees a late authorization result can never acquire Core
        // admission. Binding `counter` before `permit` AND returning `AuthOpOutput` (with
        // `auth_permit` declared before `counter`) guarantees `auth_permit` ALWAYS returns to
        // `auth_op_semaphore` before `in_flight_auth_ops` decrements — on `Err`, panic unwind,
        // or detached late `Ok` after `auth_deadline`.
        let auth_task = tokio::task::spawn_blocking(move || {
            let counter = auth_guard;
            let permit = auth_permit;
            match authenticator.authorize_pre_upgrade(&head_req, &connection_id, &coord_for_auth) {
                Ok(authorized) => Ok(AuthOpOutput {
                    authorized,
                    auth_permit: permit,
                    counter,
                }),
                Err(err) => {
                    drop(permit);
                    drop(counter);
                    Err(err)
                }
            }
        });

        match tokio::time::timeout(self.policy.limits.auth_deadline, auth_task).await {
            Ok(Ok(Ok(out))) => Ok(out),
            Ok(Ok(Err(err))) => Err(map_transport_error_to_http(&err)),
            Ok(Err(_join_err)) => Err(plain_text_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Authentication task failed",
            )),
            Err(_elapsed) => Err(plain_text_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Authentication deadline exceeded",
            )),
        }
    }
}

/// Output of `run_bounded_pre_upgrade_auth` preserving strict permit-before-counter drop order
/// even when Tokio drops a detached `Ok(...)` return value after `auth_deadline` expires.
struct AuthOpOutput {
    authorized: crate::auth::AuthorizedSyntheticUpgrade,
    auth_permit: OwnedSemaphorePermit,
    counter: CounterGuard,
}

impl fmt::Debug for SyntheticWebSocketIngress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyntheticWebSocketIngress")
            .field("policy", &self.policy)
            .field("ws_limits", &self.ws_limits)
            .field("active_calls", &self.active_calls)
            .field("in_flight_auth_ops", &self.in_flight_auth_operations())
            .field(
                "in_flight_teardown_ops",
                &self.in_flight_teardown_operations(),
            )
            .field("active_ws_tasks", &self.active_ws_tasks())
            .finish_non_exhaustive()
    }
}

/// RAII-guarded prepared pre-101 session.
///
/// Holds `_auth_permit`, `teardown_permit`, and `_admit_counter_guard` until either:
/// - `commit_for_101()` hands ownership cleanly to `WsSessionArgs` / `SessionCleanupGuard`, OR
/// - `Drop` executes rollback (`worker_guard.finish`, `supervisor.close`, `on_disconnect`) on
///   the blocking thread if `handle_upgrade_request` was cancelled before Step 8, retaining all
///   permits and counters until rollback + `on_disconnect` complete.
struct PreparedSession {
    supervisor: Option<Arc<ConnectionSupervisor>>,
    worker_guard: Option<WorkerGuard>,
    post_101_committed: Arc<AtomicBool>,
    coordinator: Arc<InstanceDrainCoordinator>,
    verified_context: VerifiedConnectionContext,
    hooks: Arc<HookRegistry>,
    // Drop order (top-to-bottom): rollback finishes in `Drop::drop` while all permits and
    // counter guard are alive, then permits return to semaphores BEFORE `_admit_counter_guard`
    // decrements `in_flight_auth_ops` and wakes observers.
    teardown_permit: Option<OwnedSemaphorePermit>,
    _auth_permit: OwnedSemaphorePermit,
    _admit_counter_guard: CounterGuard,
}

impl PreparedSession {
    fn commit_for_101(&mut self) -> (Arc<ConnectionSupervisor>, WorkerGuard, OwnedSemaphorePermit) {
        self.post_101_committed.store(true, Ordering::Release);
        let supervisor = self
            .supervisor
            .take()
            .expect("PreparedSession supervisor present before commit");
        let worker_guard = self
            .worker_guard
            .take()
            .expect("PreparedSession worker_guard present before commit");
        let teardown_permit = self
            .teardown_permit
            .take()
            .expect("PreparedSession teardown_permit present before commit");
        (supervisor, worker_guard, teardown_permit)
    }
}

impl Drop for PreparedSession {
    fn drop(&mut self) {
        if let Some(worker_guard) = self.worker_guard.take() {
            let _ = worker_guard.finish(WorkerExitStatus::Cancelled);
        }
        if let Some(supervisor) = self.supervisor.take() {
            // `post_101_committed` remains `false`, so cleanup knows HTTP 101 was never sent.
            // `_auth_permit`, `teardown_permit`, and `_admit_counter_guard` remain held until
            // rollback and `on_disconnect` complete.
            if let Ok(closed_outcome) = supervisor.close(TerminalReason::Cancelled) {
                let disconnect_event = DisconnectEvent::new(
                    self.verified_context.connection_id(),
                    ConnectionKind::Call,
                    &closed_outcome,
                );
                let _ = self.hooks.run_on_disconnect(&disconnect_event);
                let _ = self.coordinator.retire_reconciled_connection(&supervisor);
            }
        }
    }
}

/// Steps 3–7 of the transactional pre-upgrade chain, executed off Tokio worker threads.
///
/// Holds `auth_permit`, `teardown_permit`, and `admit_counter_guard` for the entire duration
/// (and transfers them into `PreparedSession` on `Ok`, or drops them after rollback on `Err`).
fn admit_and_prepare_session(
    ingress: &SyntheticWebSocketIngress,
    coordinator: &Arc<InstanceDrainCoordinator>,
    verified_context: &VerifiedConnectionContext,
    socket_tracker: &Arc<SocketDropTracker>,
    admit_counter_guard: CounterGuard,
    auth_permit: OwnedSemaphorePermit,
    teardown_permit: OwnedSemaphorePermit,
) -> Result<PreparedSession, TransportError> {
    // Step 3: Atomic Core admission under L1 -> L2.
    let supervisor = coordinator.admit_connection(verified_context.clone(), None)?;

    // Step 4: Instance-local active-call reservation.
    let reservation = match ingress.active_calls.acquire(
        verified_context.tenant_id().clone(),
        verified_context.call_id().clone(),
        verified_context.connection_id().clone(),
    ) {
        Ok(res) => res,
        Err(err) => {
            if !rollback_supervisor_checked(
                coordinator,
                &supervisor,
                TerminalReason::AdmissionRejected,
            ) {
                return Err(TransportError::StartupFailed {
                    reason: "active-call collision rollback left unresolved resources",
                });
            }
            return Err(err);
        }
    };

    // Step 5: Register single cleanup callback owning `ActiveCallReservation`.
    // `post_101_committed` starts `false` (pre-101) and is set `true` ONLY when `PreparedSession`
    // commits to spawning `run_supervised_ws_session` for HTTP 101. Consequently:
    // - If `begin_drain()` races during Steps 5-7 before HTTP 101, cleanup sees
    //   `!post_101_committed` and cleanly releases `ActiveCallReservation` without stranding
    //   an un-upgraded connection as `Unresolved`.
    // - Once `post_101_committed == true`, cleanup requires executable
    //   `socket_tracker.is_dropped() == true` before releasing `ActiveCallReservation`.
    let post_101_committed = Arc::new(AtomicBool::new(false));
    let calls_for_cleanup = Arc::clone(&ingress.active_calls);
    let post_101_for_cleanup = Arc::clone(&post_101_committed);
    let tracker_for_cleanup = Arc::clone(socket_tracker);

    let reservation_for_cleanup = reservation.clone();
    let reg_res = supervisor.register_cleanup(move || {
        let verified_no_live_ws_socket =
            !post_101_for_cleanup.load(Ordering::Acquire) || tracker_for_cleanup.is_dropped();
        if !verified_no_live_ws_socket {
            return CleanupOutcome::FailedResourceUnresolved;
        }
        match calls_for_cleanup.release(&reservation_for_cleanup) {
            Ok(_) => CleanupOutcome::ConfirmedClean,
            Err(_) => CleanupOutcome::FailedResourceUnresolved,
        }
    });

    if let Err(core_err) = reg_res {
        let released = ingress.active_calls.release(&reservation).is_ok();
        let rolled_back =
            rollback_supervisor_checked(coordinator, &supervisor, TerminalReason::StartupFailed);
        if !released || !rolled_back {
            return Err(TransportError::StartupFailed {
                reason: "cleanup registration rollback left unresolved resources",
            });
        }
        return Err(TransportError::from(core_err));
    }

    // Step 6: Veto-only `on_connected` hook.
    let connected_view = AuthorizedConnectionView::Call(verified_context);
    if let Err(core_err) = ingress.hooks.run_on_connected(&connected_view) {
        if !rollback_supervisor_checked(coordinator, &supervisor, TerminalReason::Cancelled) {
            return Err(TransportError::StartupFailed {
                reason: "post-admission hook rollback left unresolved resources",
            });
        }
        return Err(TransportError::from(core_err));
    }

    // Step 7: Supervised worker registration (enforces Gate G against concurrent `begin_drain`).
    let mut guards = match coordinator.start_workers_for_call(&supervisor, 1) {
        Ok(g) => g,
        Err(core_err) => {
            if !rollback_supervisor_checked(coordinator, &supervisor, TerminalReason::Cancelled) {
                return Err(TransportError::StartupFailed {
                    reason: "worker registration rollback left unresolved resources",
                });
            }
            return Err(TransportError::from(core_err));
        }
    };

    let Some(worker_guard) = guards.pop() else {
        let _ =
            rollback_supervisor_checked(coordinator, &supervisor, TerminalReason::StartupFailed);
        return Err(TransportError::StartupFailed {
            reason: "coordinator returned zero worker guards",
        });
    };

    Ok(PreparedSession {
        supervisor: Some(supervisor),
        worker_guard: Some(worker_guard),
        teardown_permit: Some(teardown_permit),
        post_101_committed,
        coordinator: Arc::clone(coordinator),
        verified_context: verified_context.clone(),
        hooks: Arc::clone(&ingress.hooks),
        _auth_permit: auth_permit,
        _admit_counter_guard: admit_counter_guard,
    })
}

/// Close a supervisor on pre-101 rollback, retire if cleanly closed, and return `true` iff clean.
fn rollback_supervisor_checked(
    coordinator: &InstanceDrainCoordinator,
    supervisor: &Arc<ConnectionSupervisor>,
    reason: TerminalReason,
) -> bool {
    match supervisor.close(reason) {
        Ok(outcome) => {
            let _ = coordinator.retire_reconciled_connection(supervisor);
            outcome.state() == ConnectionState::Closed
        }
        Err(_) => false,
    }
}

/// Arguments moved synchronously into `tokio::spawn(run_supervised_ws_session(...))`.
///
/// **Explicit Rust struct field drop order (top-to-bottom):**
/// `on_upgrade`, `handshake_permit`, and `worker_guard` drop FIRST, then `cleanup_guard`
/// increments `in_flight_teardown_ops` and submits tracked blocking cleanup, and ONLY THEN
/// `ws_task_guard` decrements `ws_tasks_in_flight` — eliminating any `(0, 0, 0)` handoff gap
/// on pre-first-poll task abort (P1-B).
struct WsSessionArgs {
    on_upgrade: OnUpgrade,
    handshake_permit: OwnedSemaphorePermit,
    socket_tracker: Arc<SocketDropTracker>,
    conn_abort: Arc<SignalFlag>,
    worker_guard: WorkerGuard,
    ws_limits: WebSocketSessionLimits,
    shutdown_notify: Arc<Notify>,
    cleanup_guard: SessionCleanupGuard,
    ws_task_guard: CounterGuard,
}

/// Cancellation- and panic-safe blocking cleanup owner constructed BEFORE `tokio::spawn` (P1-B).
///
/// Tracks every blocking `supervisor.close` + `on_disconnect` operation in
/// `in_flight_teardown_ops` BEFORE handing it to `spawn_blocking`, and retains the pre-reserved
/// `teardown_permit` until `supervisor.close` and `on_disconnect` actually finish.
struct SessionCleanupGuard {
    supervisor: Option<Arc<ConnectionSupervisor>>,
    coordinator: Option<Arc<InstanceDrainCoordinator>>,
    verified_context: Option<VerifiedConnectionContext>,
    hooks: Option<Arc<HookRegistry>>,
    teardown_permit: Option<OwnedSemaphorePermit>,
    in_flight_teardown_ops: Arc<AtomicUsize>,
    in_flight_teardown_notify: Arc<Notify>,
}

impl SessionCleanupGuard {
    fn new(
        supervisor: Arc<ConnectionSupervisor>,
        coordinator: Arc<InstanceDrainCoordinator>,
        verified_context: VerifiedConnectionContext,
        hooks: Arc<HookRegistry>,
        teardown_permit: OwnedSemaphorePermit,
        in_flight_teardown_ops: Arc<AtomicUsize>,
        in_flight_teardown_notify: Arc<Notify>,
    ) -> Self {
        Self {
            supervisor: Some(supervisor),
            coordinator: Some(coordinator),
            verified_context: Some(verified_context),
            hooks: Some(hooks),
            teardown_permit: Some(teardown_permit),
            in_flight_teardown_ops,
            in_flight_teardown_notify,
        }
    }

    fn verified_context(&self) -> Option<&VerifiedConnectionContext> {
        self.verified_context.as_ref()
    }

    /// Disarm `Drop` and submit tracked blocking cleanup (`supervisor.close` + `on_disconnect`
    /// + targeted coordinator retirement when cleanly closed).
    ///
    /// Increments `in_flight_teardown_ops` synchronously BEFORE `spawn_blocking`, so even if the
    /// caller cancels `.await` on the returned `JoinHandle`, the counter and `teardown_permit`
    /// stay held until the blocking closure finishes.
    fn dispatch_blocking_cleanup(
        &mut self,
        reason: TerminalReason,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let supervisor = self.supervisor.take()?;
        let coordinator = self.coordinator.take()?;
        let verified_context = self.verified_context.take()?;
        let hooks = self.hooks.take()?;
        let teardown_permit = self.teardown_permit.take()?;
        let teardown_counter = CounterGuard::increment(
            Arc::clone(&self.in_flight_teardown_ops),
            Arc::clone(&self.in_flight_teardown_notify),
        );
        Some(tokio::task::spawn_blocking(move || {
            // Local reverse-drop order: `_permit` drops BEFORE `_counter`, so semaphore permits
            // are guaranteed visible to observers the instant `in_flight_teardown_ops` reaches 0.
            let _counter = teardown_counter;
            let _permit = teardown_permit;
            if let Ok(closed_outcome) = supervisor.close(reason) {
                let disconnect_event = DisconnectEvent::new(
                    verified_context.connection_id(),
                    ConnectionKind::Call,
                    &closed_outcome,
                );
                let _ = hooks.run_on_disconnect(&disconnect_event);
                let _ = coordinator.retire_reconciled_connection(&supervisor);
            }
        }))
    }
}

impl Drop for SessionCleanupGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.dispatch_blocking_cleanup(TerminalReason::WorkerFailed) {
            drop(handle);
        }
    }
}

/// Steps 9–11: Single supervised session task owning `OnUpgrade` -> `WebSocketStream` ->
/// verified `TrackedTcpStream` drop -> `WorkerGuard::finish` -> tracked `supervisor.close` ->
/// `on_disconnect`.
async fn run_supervised_ws_session(args: WsSessionArgs) {
    // Local reverse-drop order (bottom-to-top): `ws`, `on_upgrade`, and `worker_guard` drop
    // FIRST, then `cleanup_guard` increments `in_flight_teardown_ops` and submits tracked
    // blocking cleanup, and `_ws_task_guard` decrements `ws_tasks_in_flight` LAST — zero
    // `(0, 0, 0)` accounting gap on panic or cancellation!
    let _ws_task_guard = args.ws_task_guard;
    let mut cleanup_guard = args.cleanup_guard;
    let on_upgrade = args.on_upgrade;
    let handshake_permit = args.handshake_permit;
    let socket_tracker = args.socket_tracker;
    let conn_abort = args.conn_abort;
    let worker_guard = args.worker_guard;
    let ws_limits = args.ws_limits;
    let shutdown_notify = args.shutdown_notify;

    let cancel_token = worker_guard.cancellation_token();

    // Phase A: Await Hyper HTTP 101 upgrade handoff, bounded by `upgrade_timeout` and
    // cancellation. Dropping `on_upgrade` does NOT prove socket termination!
    let upgrade_result = await_upgrade_bounded(
        on_upgrade,
        ws_limits.upgrade_timeout,
        &cancel_token,
        &shutdown_notify,
    )
    .await;

    // Release pending-handshake permit once upgrade completes or aborts.
    drop(handshake_permit);

    let (exit_status, terminal_reason) = match upgrade_result {
        UpgradeOutcome::Upgraded(upgraded) => {
            let ws_config = ws_limits.to_tungstenite_config();
            let mut ws = WebSocketStream::from_raw_socket(
                TokioIo::new(upgraded),
                Role::Server,
                Some(ws_config),
            )
            .await;

            let Some(verified_ctx) = cleanup_guard.verified_context().cloned() else {
                drop(ws);
                return;
            };
            let (status, reason) = drive_ws_control_loop(
                &mut ws,
                &verified_ctx,
                ws_limits,
                &cancel_token,
                &shutdown_notify,
            )
            .await;

            // Explicitly drop `WebSocketStream` (which owns `TrackedTcpStream`) BEFORE
            // checking `socket_tracker.is_dropped()` and calling `worker_guard.finish(...)`.
            drop(ws);

            if socket_tracker.is_dropped() {
                (status, reason)
            } else {
                // Defensive fail-closed: never claim confirmed clean if socket drop wasn't observed.
                (WorkerExitStatus::Failed, TerminalReason::Timeout)
            }
        }
        UpgradeOutcome::Cancelled | UpgradeOutcome::Failed | UpgradeOutcome::TimedOut => {
            // Request the HTTP/1.1 connection task to drop its `TrackedTcpStream` (race-free
            // SignalFlag) and wait boundedly for executable OS-socket drop proof.
            conn_abort.trigger();
            let dropped = socket_tracker
                .wait_dropped_timeout(ws_limits.unresolved_socket_wait)
                .await;
            if dropped {
                match upgrade_result {
                    UpgradeOutcome::Cancelled | UpgradeOutcome::Failed => {
                        // Client closed TCP or drain cancelled before upgrade completed, AND
                        // `TrackedTcpStream` drop is confirmed: close cleanly without marking
                        // the server instance unresolved.
                        (WorkerExitStatus::Cancelled, TerminalReason::Cancelled)
                    }
                    UpgradeOutcome::TimedOut | UpgradeOutcome::Upgraded(_) => {
                        (WorkerExitStatus::Failed, TerminalReason::Timeout)
                    }
                }
            } else {
                // Socket NOT proven dropped: cleanup will see `is_dropped() == false`, retain
                // both ActiveCallReservation and Core capacity lease, and record Failed/Unresolved.
                (WorkerExitStatus::Failed, TerminalReason::Timeout)
            }
        }
    };

    // Step 10: Complete worker obligation ONLY AFTER transport drop verification.
    let _ = worker_guard.finish(exit_status);

    // Step 11: Dispatch tracked blocking `supervisor.close(...)` + `on_disconnect` hook.
    if let Some(handle) = cleanup_guard.dispatch_blocking_cleanup(terminal_reason) {
        let _ = handle.await;
    }
}

enum UpgradeOutcome {
    Upgraded(hyper::upgrade::Upgraded),
    Cancelled,
    TimedOut,
    Failed,
}

async fn await_upgrade_bounded(
    on_upgrade: OnUpgrade,
    timeout: Duration,
    cancel_token: &kaiwen_core::supervisor::CancellationToken,
    shutdown_notify: &Notify,
) -> UpgradeOutcome {
    if cancel_token.is_cancelled() {
        return UpgradeOutcome::Cancelled;
    }

    let sleep = tokio::time::sleep(timeout);
    tokio::pin!(sleep);
    tokio::pin!(on_upgrade);
    let mut cancel_poll = tokio::time::interval(Duration::from_millis(10));
    cancel_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            res = &mut on_upgrade => {
                return match res {
                    Ok(upgraded) => UpgradeOutcome::Upgraded(upgraded),
                    Err(_) => UpgradeOutcome::Failed,
                };
            }
            () = &mut sleep => {
                return UpgradeOutcome::TimedOut;
            }
            () = shutdown_notify.notified() => {
                if cancel_token.is_cancelled() {
                    return UpgradeOutcome::Cancelled;
                }
            }
            _ = cancel_poll.tick() => {
                if cancel_token.is_cancelled() {
                    return UpgradeOutcome::Cancelled;
                }
            }
        }
    }
}

/// Supervised `/ws/synthetic/v1` WebSocket frame & application control protocol loop (`GW2.2-C`).
///
/// Emits `session.ready` immediately after live upgrade (only if not already cancelled), then
/// drives RFC 6455 control frames (`Ping`/`Pong`/`Close`, binary `1003`, oversized `1009`,
/// invalid UTF-8 `1007`, protocol error `1002`) alongside the typed `GW2.2-C` synthetic JSON
/// control protocol (`session.ping`/`session.pong`, `session.end`, `call.start`/`call.started`,
/// `call.end`/`call.ended`).
async fn drive_ws_control_loop(
    ws: &mut WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    verified_context: &VerifiedConnectionContext,
    limits: WebSocketSessionLimits,
    cancel_token: &kaiwen_core::supervisor::CancellationToken,
    shutdown_notify: &Notify,
) -> (WorkerExitStatus, TerminalReason) {
    let mut state_machine = SyntheticSessionStateMachine::new();

    // Never emit `session.ready` if cancellation/drain already occurred before loop entry.
    if cancel_token.is_cancelled() {
        send_bounded_close(
            ws,
            CloseCode::Normal,
            "Server shutting down",
            limits.close_timeout,
        )
        .await;
        return (WorkerExitStatus::Cancelled, TerminalReason::Cancelled);
    }

    // Emit authoritative `session.ready` immediately after authentication, admission, and upgrade.
    let Ok(ready_json) = state_machine.emit_session_ready(verified_context) else {
        send_bounded_close(
            ws,
            CloseCode::Error,
            "Internal server error",
            limits.close_timeout,
        )
        .await;
        return (WorkerExitStatus::Normal, TerminalReason::Normal);
    };
    if !send_bounded_text(ws, ready_json, limits.write_timeout).await {
        return (WorkerExitStatus::Normal, TerminalReason::Normal);
    }

    let mut idle_deadline = tokio::time::Instant::now() + limits.idle_timeout;
    let mut cancel_poll = tokio::time::interval(Duration::from_millis(10));
    cancel_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if cancel_token.is_cancelled() {
            state_machine.on_transport_closed();
            send_bounded_close(
                ws,
                CloseCode::Normal,
                "Server shutting down",
                limits.close_timeout,
            )
            .await;
            return (WorkerExitStatus::Cancelled, TerminalReason::Cancelled);
        }

        let idle_sleep = tokio::time::sleep_until(idle_deadline);
        tokio::pin!(idle_sleep);

        tokio::select! {
            maybe_msg = ws.next() => {
                if let Some(exit) = handle_inbound_ws_message(
                    ws,
                    maybe_msg,
                    verified_context,
                    &mut state_machine,
                    limits,
                    &mut idle_deadline,
                )
                .await
                {
                    return exit;
                }
            }
            () = &mut idle_sleep => {
                state_machine.on_transport_closed();
                send_bounded_close(ws, CloseCode::Normal, "Session idle timeout", limits.close_timeout).await;
                return (WorkerExitStatus::Normal, TerminalReason::Normal);
            }
            () = shutdown_notify.notified() => {
                if cancel_token.is_cancelled() {
                    state_machine.on_transport_closed();
                    send_bounded_close(ws, CloseCode::Normal, "Server shutting down", limits.close_timeout).await;
                    return (WorkerExitStatus::Cancelled, TerminalReason::Cancelled);
                }
            }
            _ = cancel_poll.tick() => {
                if cancel_token.is_cancelled() {
                    state_machine.on_transport_closed();
                    send_bounded_close(ws, CloseCode::Normal, "Server shutting down", limits.close_timeout).await;
                    return (WorkerExitStatus::Cancelled, TerminalReason::Cancelled);
                }
            }
        }
    }
}

async fn handle_inbound_ws_message(
    ws: &mut WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    maybe_msg: Option<Result<Message, WsError>>,
    verified_context: &VerifiedConnectionContext,
    state_machine: &mut SyntheticSessionStateMachine,
    limits: WebSocketSessionLimits,
    idle_deadline: &mut tokio::time::Instant,
) -> Option<(WorkerExitStatus, TerminalReason)> {
    match maybe_msg {
        Some(Ok(Message::Ping(payload))) => {
            *idle_deadline = tokio::time::Instant::now() + limits.idle_timeout;
            let send_res =
                tokio::time::timeout(limits.write_timeout, ws.send(Message::Pong(payload))).await;
            if !matches!(send_res, Ok(Ok(()))) {
                state_machine.on_transport_closed();
                return Some((WorkerExitStatus::Normal, TerminalReason::Normal));
            }
            None
        }
        Some(Ok(Message::Pong(_) | Message::Frame(_))) => {
            *idle_deadline = tokio::time::Instant::now() + limits.idle_timeout;
            None
        }
        Some(Ok(Message::Close(_))) => {
            state_machine.on_transport_closed();
            send_bounded_close(
                ws,
                CloseCode::Normal,
                "Normal closure",
                limits.close_timeout,
            )
            .await;
            Some((WorkerExitStatus::Normal, TerminalReason::Normal))
        }
        Some(Ok(Message::Binary(_))) => {
            state_machine.on_transport_closed();
            send_bounded_close(
                ws,
                CloseCode::Unsupported,
                "Binary frames not supported",
                limits.close_timeout,
            )
            .await;
            Some((WorkerExitStatus::Normal, TerminalReason::Normal))
        }
        Some(Ok(Message::Text(text))) => {
            *idle_deadline = tokio::time::Instant::now() + limits.idle_timeout;
            let action = parse_client_frame(text.as_str(), verified_context)
                .and_then(|frame| state_machine.handle_client_frame(frame, verified_context));
            match action {
                Ok(ProtocolAction::SendText(reply_json)) => {
                    if !send_bounded_text(ws, reply_json, limits.write_timeout).await {
                        state_machine.on_transport_closed();
                        return Some((WorkerExitStatus::Normal, TerminalReason::Normal));
                    }
                    None
                }
                Ok(ProtocolAction::CloseSession { code, reason }) => {
                    send_bounded_close(ws, code, reason, limits.close_timeout).await;
                    Some((WorkerExitStatus::Normal, TerminalReason::Normal))
                }
                Err(proto_err) => {
                    state_machine.on_transport_closed();
                    send_bounded_close(
                        ws,
                        proto_err.close_code(),
                        proto_err.close_reason(),
                        limits.close_timeout,
                    )
                    .await;
                    Some((WorkerExitStatus::Normal, TerminalReason::Normal))
                }
            }
        }
        Some(Err(err)) => {
            state_machine.on_transport_closed();
            let close_pair = match err {
                WsError::Capacity(_) => {
                    Some((CloseCode::Size, "Message size exceeds maximum limit"))
                }
                WsError::Utf8(_) => Some((CloseCode::Invalid, "Invalid UTF-8 payload")),
                WsError::Protocol(_) => Some((CloseCode::Protocol, "Protocol error")),
                _ => None,
            };
            if let Some((code, reason)) = close_pair {
                send_bounded_close(ws, code, reason, limits.close_timeout).await;
            }
            Some((WorkerExitStatus::Normal, TerminalReason::Normal))
        }
        None => {
            state_machine.on_transport_closed();
            Some((WorkerExitStatus::Normal, TerminalReason::Normal))
        }
    }
}

async fn send_bounded_text(
    ws: &mut WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    text: String,
    timeout: Duration,
) -> bool {
    matches!(
        tokio::time::timeout(timeout, ws.send(Message::Text(text.into()))).await,
        Ok(Ok(()))
    )
}

async fn send_bounded_close(
    ws: &mut WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    code: CloseCode,
    reason: &str,
    timeout: Duration,
) {
    let bounded = truncate_close_reason(reason);
    let frame = CloseFrame {
        code,
        reason: bounded.into(),
    };
    let _ = tokio::time::timeout(timeout, ws.close(Some(frame))).await;
}

/// Clone only the immutable HTTP request head (method, URI, version, headers) without body.
fn clone_request_head<B>(request: &Request<B>) -> Request<()> {
    let mut builder = Request::builder()
        .method(request.method().clone())
        .uri(request.uri().clone())
        .version(request.version());
    if let Some(headers) = builder.headers_mut() {
        *headers = request.headers().clone();
    }
    builder.body(()).unwrap_or_else(|_| Request::new(()))
}

/// Map secret-safe [`TransportError`] into pre-upgrade HTTP status codes per `GW2_2_WEBSOCKET_DESIGN.md`.
pub(crate) fn map_transport_error_to_http(err: &TransportError) -> Response<Full<Bytes>> {
    match err {
        TransportError::HandshakeRejected { status_code, .. } => {
            let status = StatusCode::from_u16(*status_code).unwrap_or(StatusCode::BAD_REQUEST);
            plain_text_response(status, "Opening handshake rejected")
        }
        TransportError::IngressDisabled { .. }
        | TransportError::ForbiddenQueryCredential
        | TransportError::AuthenticationFailed { .. }
        | TransportError::TokenReplayed
        | TransportError::ActiveCallConflict => {
            plain_text_response(StatusCode::FORBIDDEN, "WebSocket connection forbidden")
        }
        TransportError::ReplayCacheExhausted
        | TransportError::ActiveCallCapacityExceeded
        | TransportError::InternalSecurityStatePoisoned { .. }
        | TransportError::StartupFailed { .. }
        | TransportError::AlreadyTerminated
        | TransportError::InvalidSecurityConfig { .. }
        | TransportError::NonLoopbackBind { .. }
        | TransportError::InvalidPort { .. }
        | TransportError::BindFailed { .. }
        | TransportError::ServeFailed { .. }
        | TransportError::SignalInstallFailed { .. } => {
            plain_text_response(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable")
        }
        TransportError::Core(core_err) => match core_err {
            CoreError::HookVetoed {
                reason: "hook_panicked",
                ..
            } => plain_text_response(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable"),
            CoreError::IdentityAuthorization { .. } | CoreError::HookVetoed { .. } => {
                plain_text_response(StatusCode::FORBIDDEN, "WebSocket connection forbidden")
            }
            _ => plain_text_response(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable"),
        },
    }
}

fn plain_text_response(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from_static(body.as_bytes()))))
}

/// RAII atomic counter guard that decrements and notifies waiters even on task panic/unwind.
struct CounterGuard {
    counter: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl CounterGuard {
    fn increment(counter: Arc<AtomicUsize>, notify: Arc<Notify>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self { counter, notify }
    }
}

impl Drop for CounterGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
        self.notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use hmac::{Hmac, KeyInit, Mac};
    use kaiwen_core::config::CoreConfig;
    use kaiwen_core::draining::DrainPolicy;
    use kaiwen_core::hooks::{ConnectionHook, HookName};
    use kaiwen_core::lifecycle::LifecyclePolicy;
    use sha2::Sha256;
    use std::sync::Barrier;

    use crate::limits::TransportResourceLimits;
    use crate::replay::ReplayCache;
    use crate::tokens::{Clock, SyntheticTokenVerifier};

    const UNIT_SECRET: &[u8] = b"gw22b-r1-unit-fault-injection-secret-01234";

    struct UnitClock;
    impl Clock for UnitClock {
        fn now_unix_seconds(&self) -> f64 {
            1_700_000_050.0
        }
    }

    struct BlockingDisconnectHook {
        entered: Arc<Barrier>,
        release: Arc<Barrier>,
    }
    impl ConnectionHook for BlockingDisconnectHook {
        fn on_disconnect(&self, _event: &DisconnectEvent<'_>) {
            self.entered.wait();
            self.release.wait();
        }
    }

    fn make_unit_ingress(
        hooks: Arc<HookRegistry>,
        max_auth: usize,
    ) -> (
        Arc<InstanceDrainCoordinator>,
        Arc<SyntheticWebSocketIngress>,
    ) {
        let coord = Arc::new(InstanceDrainCoordinator::from_config(
            &CoreConfig::default(),
            DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
            LifecyclePolicy::default(),
        ));
        let limits = TransportResourceLimits {
            max_concurrent_auth_operations: max_auth,
            ..TransportResourceLimits::default()
        };
        let policy = HandshakePolicy {
            synthetic_ingress_enabled: true,
            enforce_call_exclusivity: true,
            enforce_replay_protection: true,
            limits,
        };
        let replay = Arc::new(ReplayCache::new(limits.max_replay_cache_entries).unwrap());
        let verifier = Arc::new(
            SyntheticTokenVerifier::new(UNIT_SECRET.to_vec(), Some(replay), Arc::new(UnitClock))
                .unwrap(),
        );
        let auth = Arc::new(
            SyntheticPreUpgradeAuthenticator::new(policy, verifier, Arc::clone(&hooks)).unwrap(),
        );
        let active_calls =
            Arc::new(ActiveCallRegistry::new(limits.max_active_call_reservations).unwrap());
        let ingress = Arc::new(
            SyntheticWebSocketIngress::new(
                policy,
                auth,
                active_calls,
                hooks,
                WebSocketSessionLimits::default(),
            )
            .unwrap(),
        );
        (coord, ingress)
    }

    fn unit_verified_context(
        ingress: &SyntheticWebSocketIngress,
        coord: &InstanceDrainCoordinator,
        call: &str,
        jti: &str,
    ) -> VerifiedConnectionContext {
        let payload = format!(
            r#"{{"pvd":"p","tnt":"t-unit","cll":"{call}","scp":["voice.stream"],"iat":1700000000,"exp":1700000300,"jti":"{jti}"}}"#
        );
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
        let mut mac = Hmac::<Sha256>::new_from_slice(UNIT_SECRET).unwrap();
        mac.update(payload_b64.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        let tok = format!("{payload_b64}.{sig_b64}");
        let req = Request::builder()
            .method("GET")
            .uri("/ws/synthetic/v1")
            .version(http::Version::HTTP_11)
            .header(header::UPGRADE, "websocket")
            .header(header::CONNECTION, "Upgrade")
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(())
            .unwrap();
        ingress
            .authenticator
            .authorize_pre_upgrade(
                &req,
                &ConnectionId::new(format!("conn-{jti}")).unwrap(),
                coord,
            )
            .unwrap()
            .verified_context
    }

    /// P1-B + P2: Dropping a future holding `SessionCleanupGuard` BEFORE its first poll (or
    /// unwinding via panic) must still submit tracked blocking cleanup in `in_flight_teardown_ops`
    /// and retain `teardown_permit` until `on_disconnect` completes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gw22b_r1_p1b_abort_before_first_poll_tracks_blocking_cleanup() {
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let hooks = Arc::new(HookRegistry::new());
        hooks
            .register(
                HookName::new("unit-blk-disc").unwrap(),
                Arc::new(BlockingDisconnectHook {
                    entered: Arc::clone(&entered),
                    release: Arc::clone(&release),
                }),
            )
            .unwrap();

        let (coord, ingress) = make_unit_ingress(hooks, 1);
        let ctx = unit_verified_context(&ingress, &coord, "c-prepoll", "j-prepoll");
        let tracker = Arc::new(SocketDropTracker::new());
        let auth_permit = Arc::clone(&ingress.auth_op_semaphore)
            .try_acquire_owned()
            .unwrap();
        let td_permit = Arc::clone(&ingress.teardown_op_semaphore)
            .try_acquire_owned()
            .unwrap();
        let admit_guard = CounterGuard::increment(
            Arc::clone(&ingress.in_flight_auth_ops),
            Arc::clone(&ingress.in_flight_auth_notify),
        );
        let mut prepared = admit_and_prepare_session(
            &ingress,
            &coord,
            &ctx,
            &tracker,
            admit_guard,
            auth_permit,
            td_permit,
        )
        .unwrap();
        let (supervisor, worker_guard, teardown_permit) = prepared.commit_for_101();
        drop(prepared);

        // Simulate socket dropped before unpolled `run_supervised_ws_session(args)` is dropped.
        tracker.mark_dropped();
        let cleanup_guard = SessionCleanupGuard::new(
            supervisor,
            Arc::clone(&coord),
            ctx,
            Arc::clone(&ingress.hooks),
            teardown_permit,
            Arc::clone(&ingress.in_flight_teardown_ops),
            Arc::clone(&ingress.in_flight_teardown_notify),
        );
        let ws_task_guard = CounterGuard::increment(
            Arc::clone(&ingress.ws_tasks_in_flight),
            Arc::clone(&ingress.ws_tasks_notify),
        );
        let handshake_permit = Arc::clone(&ingress.pending_handshake_semaphore)
            .try_acquire_owned()
            .unwrap();
        let mut dummy_req = Request::new(());
        let on_upgrade = hyper::upgrade::on(&mut dummy_req);
        let session_args = WsSessionArgs {
            on_upgrade,
            handshake_permit,
            socket_tracker: tracker,
            conn_abort: Arc::new(SignalFlag::new()),
            worker_guard,
            ws_limits: ingress.ws_limits,
            shutdown_notify: Arc::clone(&ingress.shutdown_notify),
            cleanup_guard,
            ws_task_guard,
        };

        // Construct the actual production `run_supervised_ws_session` future and drop it WITHOUT
        // ever polling it (exact pre-first-poll cancellation model exercising `WsSessionArgs`!).
        let unpolled = run_supervised_ws_session(session_args);
        drop(unpolled);

        // Wait until `on_disconnect` is running on the blocking pool.
        tokio::task::spawn_blocking(move || entered.wait())
            .await
            .unwrap();

        // While `on_disconnect` is blocked, `in_flight_teardown_ops == 1`, `teardown_permit == 0`,
        // and `wait_for_in_flight_work` MUST report remaining teardown work!
        assert_eq!(ingress.in_flight_teardown_operations(), 1);
        assert_eq!(ingress.available_teardown_operation_permits(), 0);
        assert_eq!(
            ingress
                .wait_for_in_flight_work(Duration::from_millis(20))
                .await,
            (0, 1, 0)
        );

        // Release `on_disconnect`: counters return to 0 and permit returns to 1.
        tokio::task::spawn_blocking(move || release.wait())
            .await
            .unwrap();
        assert_eq!(
            ingress
                .wait_for_in_flight_work(Duration::from_secs(2))
                .await,
            (0, 0, 0)
        );
        assert_eq!(ingress.available_teardown_operation_permits(), 1);
        assert_eq!(coord.admission_snapshot().unwrap().active_connections, 0);
        assert_eq!(ingress.active_calls().len().unwrap(), 0);
    }

    /// P2 fault injection on the actual transport `admit_and_prepare_session` + `commit_for_101`
    /// + `SessionCleanupGuard` path: if `SocketDropTracker` is NOT dropped when cleanup runs
    /// post-101, BOTH the Core capacity lease and `ActiveCallReservation` remain retained.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gw22b_r1_p2_post_101_unconfirmed_socket_retains_lease_and_call() {
        let hooks = Arc::new(HookRegistry::new());
        let (coord, ingress) = make_unit_ingress(hooks, 2);
        let ctx = unit_verified_context(&ingress, &coord, "c-unconf", "j-unconf");
        let tracker = Arc::new(SocketDropTracker::new());

        let auth_permit = Arc::clone(&ingress.auth_op_semaphore)
            .try_acquire_owned()
            .unwrap();
        let td_permit = Arc::clone(&ingress.teardown_op_semaphore)
            .try_acquire_owned()
            .unwrap();
        let admit_guard = CounterGuard::increment(
            Arc::clone(&ingress.in_flight_auth_ops),
            Arc::clone(&ingress.in_flight_auth_notify),
        );
        let mut prepared = admit_and_prepare_session(
            &ingress,
            &coord,
            &ctx,
            &tracker,
            admit_guard,
            auth_permit,
            td_permit,
        )
        .unwrap();
        let (supervisor, worker_guard, teardown_permit) = prepared.commit_for_101();
        drop(prepared);

        // Simulate session task panic while `tracker.is_dropped() == false` (socket still live!).
        let cleanup_guard = SessionCleanupGuard::new(
            supervisor,
            Arc::clone(&coord),
            ctx.clone(),
            Arc::clone(&ingress.hooks),
            teardown_permit,
            Arc::clone(&ingress.in_flight_teardown_ops),
            Arc::clone(&ingress.in_flight_teardown_notify),
        );
        let handle = tokio::spawn(async move {
            let _cg = cleanup_guard;
            let _wg = worker_guard;
            panic!("intentional session task panic before socket drop");
        });
        assert!(handle.await.is_err());

        // Tracked blocking cleanup finishes, but because `tracker.is_dropped() == false`, BOTH
        // Core capacity lease and ActiveCallReservation MUST remain retained!
        assert_eq!(
            ingress
                .wait_for_in_flight_work(Duration::from_secs(2))
                .await,
            (0, 0, 0)
        );
        assert_eq!(coord.admission_snapshot().unwrap().active_connections, 1);
        assert_eq!(ingress.active_calls().len().unwrap(), 1);
        assert_eq!(
            ingress.active_calls().acquire(
                ctx.tenant_id().clone(),
                ctx.call_id().clone(),
                ConnectionId::new("conn-hijack-p2").unwrap(),
            ),
            Err(TransportError::ActiveCallConflict)
        );
    }
}

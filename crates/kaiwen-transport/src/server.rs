//! Loopback HTTP server lifecycle and honest `kaiwen-core` drain bridge (`GW2.1`).
//!
//! Bridges Tokio async HTTP serving (`hyper` HTTP/1.1 + `hyper-util` graceful shutdown) to
//! synchronous `kaiwen_core::draining::InstanceDrainCoordinator::drain()` via
//! `tokio::task::spawn_blocking`.
//!
//! ## Shutdown & Admission Linearization (`GW2.1-R2`)
//!
//! 1. The authoritative admission-closing linearization point is
//!    `InstanceDrainCoordinator::begin_drain()` acquiring `L1` and transitioning
//!    `Accepting -> Draining` (and setting `draining_flag = true`).
//! 2. Upon shutdown trigger, the server marks HTTP state `shutting_down`, drops the TCP
//!    listener, and calls `coordinator.begin_drain(None)` **synchronously** (bounded in-memory
//!    `L1` lock acquisition with zero sleeps, zero I/O, and zero callbacks) **before** entering HTTP
//!    teardown. Consequently, there is no synchronization-timeout polling loop that can expire
//!    and allow HTTP teardown to proceed while Core remains `Accepting`.
//! 3. All potentially blocking Core drain phases (`PendingDrain::finish()`: telemetry, grace
//!    period, force-close lanes, cleanup callbacks) are immediately offloaded to
//!    `tokio::task::spawn_blocking` and awaited to completion; in-flight drain tasks and
//!    unresolved Core resources are never abandoned.
//! 4. Shutdown trigger (`ShutdownHandle::trigger()` / `SIGTERM`) and Core `L1` acquisition
//!    are **not** atomically simultaneous (an async accept-loop wakeup hop exists), and
//!    uncooperative synchronous cleanup callbacks cannot be forcibly preempted by Tokio.
//! 5. **Caller & Cancellation Contract:** Orderly shutdown is guaranteed only when the caller
//!    drives `serve_until_shutdown(...).await` (or `serve_with_policies(...).await`) to
//!    completion via [`ShutdownHandle`]. Externally cancelling or dropping the async server
//!    future (for example via `JoinHandle::abort()` or `tokio::select!` dropping the future)
//!    bypasses normal awaited teardown and does **not** guarantee orderly drain completion;
//!    callers and future `GW2.2` adapters must trigger [`ShutdownHandle`] and await the server
//!    future rather than dropping it.
//! 6. Current `GW2.1` HTTP tasks do **not** own `kaiwen-core` admission `WorkerGuard`s;
//!    future WebSocket task-lifetime fidelity belongs to `GW2.2`.

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use kaiwen_core::draining::{DrainReport, InstanceDrainState};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinSet;

use crate::bind::LoopbackBindTarget;
use crate::error::TransportError;
use crate::events_protocol::EVENTS_WS_PATH;
use crate::handshake::SYNTHETIC_WS_PATH;
use crate::http::{handle_http_request, has_websocket_upgrade_header, GatewayHttpState};
use crate::limits::DEFAULT_MAX_HANDSHAKE_HEADERS;
use crate::media_protocol::SYNTHETIC_MEDIA_WS_PATH;
use crate::ws::{SignalFlag, SocketDropTracker, TrackedTcpStream};

/// Default bounded grace window for in-flight HTTP/1.1 connections after shutdown is triggered.
pub const DEFAULT_HTTP_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Default bounded reconciliation window for awaiting aborted HTTP tasks after timeout.
pub const DEFAULT_HTTP_ABORT_RECONCILE_TIMEOUT: Duration = Duration::from_millis(500);

/// Default per-connection HTTP/1.1 header-read timeout (prevents slowloris / partial-header stalls).
pub const DEFAULT_HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded backoff and fail-closed policy for `TcpListener::accept()` errors (`GW2.1-R1 P2-B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptErrorPolicy {
    /// Initial backoff delay after the first persistent accept error.
    pub initial_backoff: Duration,
    /// Upper cap on exponential backoff delay.
    pub max_backoff: Duration,
    /// Consecutive persistent accept errors before the server fails closed and drains Core.
    pub max_consecutive_persistent_errors: usize,
}

impl Default for AcceptErrorPolicy {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(200),
            max_consecutive_persistent_errors: 8,
        }
    }
}

/// Decision produced by [`AcceptErrorTracker`] for an `accept()` I/O error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptErrorDecision {
    /// Per-connection transient error (`ConnectionReset`, `ConnectionAborted`, `BrokenPipe`,
    /// `Interrupted`, `WouldBlock`); retry immediately without counting toward failure threshold.
    ContinueImmediate,
    /// Persistent or resource-exhaustion error; sleep for the bounded duration (interruptible
    /// by shutdown) before retrying.
    Backoff(Duration),
    /// Persistent error threshold reached; mark server failed, drop listener, drain Core, and
    /// return [`TransportError::ServeFailed`].
    FailClosed,
}

/// Stateful tracker implementing [`AcceptErrorPolicy`].
#[derive(Debug, Clone)]
pub struct AcceptErrorTracker {
    policy: AcceptErrorPolicy,
    consecutive_persistent: usize,
}

impl AcceptErrorTracker {
    /// Construct a new tracker from `policy`.
    #[must_use]
    pub const fn new(policy: AcceptErrorPolicy) -> Self {
        Self {
            policy,
            consecutive_persistent: 0,
        }
    }

    /// Reset persistent error streak after a successful `accept()`.
    pub fn on_success(&mut self) {
        self.consecutive_persistent = 0;
    }

    /// Classify an `accept()` I/O error and return the next bounded action.
    #[must_use]
    pub fn on_error(&mut self, err: &io::Error) -> AcceptErrorDecision {
        if is_transient_accept_error(err) {
            return AcceptErrorDecision::ContinueImmediate;
        }
        self.consecutive_persistent = self.consecutive_persistent.saturating_add(1);
        if self.consecutive_persistent >= self.policy.max_consecutive_persistent_errors.max(1) {
            return AcceptErrorDecision::FailClosed;
        }
        let shift = u32::try_from(self.consecutive_persistent.saturating_sub(1)).unwrap_or(16);
        let factor = 1_u32.checked_shl(shift.min(16)).unwrap_or(u32::MAX);
        let delay = self
            .policy
            .initial_backoff
            .saturating_mul(factor)
            .min(self.policy.max_backoff);
        AcceptErrorDecision::Backoff(delay)
    }

    /// Current consecutive persistent error count.
    #[must_use]
    pub const fn consecutive_persistent_errors(&self) -> usize {
        self.consecutive_persistent
    }
}

/// Returns `true` for per-connection transient `accept()` errors that do not indicate listener
/// or OS resource exhaustion.
#[must_use]
pub fn is_transient_accept_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}

/// Truthful summary of HTTP connection task teardown and abort reconciliation (`GW2.1-R1 P2-A`).
///
/// Distinguishes cancellation requested (`tasks_aborted`) from confirmed task completion
/// (`tasks_reconciled`) and any tasks still unconfirmed when the reconciliation deadline expired
/// (`tasks_unreconciled`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HttpTeardownReport {
    /// `true` if `GracefulShutdown` exceeded `http_shutdown_timeout` and `abort_all()` was issued.
    pub graceful_timed_out: bool,
    /// Number of HTTP connection tasks that had cancellation requested via `abort_all()`.
    pub tasks_aborted: usize,
    /// Number of HTTP connection tasks confirmed terminated via `JoinSet::join_next().await`.
    pub tasks_reconciled: usize,
    /// Number of HTTP connection tasks still not confirmed terminated when reconciliation ended.
    pub tasks_unreconciled: usize,
}

/// Idempotent, cloneable shutdown trigger shared between OS signal handlers, tests, and the
/// HTTP listener loop.
#[derive(Clone, Default)]
pub struct ShutdownHandle {
    triggered: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl ShutdownHandle {
    /// Construct a new untriggered shutdown handle.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Trigger shutdown idempotently. Safe to call multiple times from concurrent tasks/signals;
    /// never cancels an already running `coordinator.drain()`.
    pub fn trigger(&self) {
        if !self.triggered.swap(true, Ordering::AcqRel) {
            self.notify.notify_waiters();
        }
    }

    /// Return `true` if shutdown has been triggered.
    #[must_use]
    pub fn is_triggered(&self) -> bool {
        self.triggered.load(Ordering::Acquire)
    }

    /// Await until `trigger()` has been called.
    pub async fn wait(&self) {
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

/// Truthful outcome of shutting down a [`LoopbackHttpServer`].
#[derive(Debug, Clone)]
pub enum ShutdownOutcome {
    /// HTTP listener stopped, all HTTP tasks reconciled (`tasks_unreconciled == 0`), and
    /// `InstanceDrainCoordinator::drain()` completed with zero unresolved connections and zero
    /// remaining active leases.
    Clean {
        /// Immutable drain summary from `kaiwen-core`.
        report: DrainReport,
        /// Truthful HTTP task teardown and abort-reconciliation summary.
        http_teardown: HttpTeardownReport,
    },
    /// HTTP listener stopped and `coordinator.drain()` completed, but unresolved connections
    /// or active leases remained. Must NEVER be reported as clean exit code `0`.
    Unresolved {
        /// Immutable drain summary from `kaiwen-core`.
        report: DrainReport,
        /// Truthful HTTP task teardown and abort-reconciliation summary.
        http_teardown: HttpTeardownReport,
    },
    /// `coordinator.drain()` returned an error (for example, poisoned admission state),
    /// the blocking drain task failed, or aborted HTTP tasks did not reconcile within timeout.
    DrainFailed {
        /// Sanitized static reason.
        reason: &'static str,
    },
}

impl ShutdownOutcome {
    /// Recommended process exit code: `0` strictly for [`Self::Clean`], `1` otherwise.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::Clean { .. } => 0,
            Self::Unresolved { .. } | Self::DrainFailed { .. } => 1,
        }
    }
}

/// Bound, loopback-only experimental `GW2.1` HTTP server.
pub struct LoopbackHttpServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    state: Arc<GatewayHttpState>,
}

impl LoopbackHttpServer {
    /// Bind a loopback-only TCP listener and verify coordinator/lifecycle state is `Accepting`.
    ///
    /// # Errors
    /// - [`TransportError::AlreadyTerminated`] if the instance is already draining/stopped.
    /// - [`TransportError::BindFailed`] if the OS TCP bind fails (for example, port in use).
    pub async fn bind(
        target: LoopbackBindTarget,
        state: Arc<GatewayHttpState>,
    ) -> Result<Self, TransportError> {
        if state.is_terminating_or_stopped() {
            return Err(TransportError::AlreadyTerminated);
        }
        let coord_state = state.coordinator().state()?;
        if coord_state != InstanceDrainState::Accepting {
            return Err(TransportError::AlreadyTerminated);
        }

        let listener = TcpListener::bind(target.socket_addr()).await.map_err(|_| {
            state.mark_startup_failed();
            TransportError::BindFailed {
                reason: "unable to bind loopback TCP address (port may already be in use)",
            }
        })?;
        let local_addr = listener.local_addr().map_err(|_| {
            state.mark_startup_failed();
            TransportError::BindFailed {
                reason: "unable to inspect bound loopback socket address",
            }
        })?;

        Ok(Self {
            listener,
            local_addr,
            state,
        })
    }

    /// Actual bound loopback socket address (useful when bound with ephemeral port `0` in tests).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Reference to the shared HTTP state.
    #[must_use]
    pub const fn state(&self) -> &Arc<GatewayHttpState> {
        &self.state
    }

    /// Serve HTTP `/health` and `/ready` until `shutdown` is triggered, using default timeouts
    /// and [`AcceptErrorPolicy::default`].
    ///
    /// # Errors
    /// Returns [`TransportError::ServeFailed`] if persistent TCP `accept()` errors exceed policy.
    pub async fn serve_until_shutdown(
        self,
        shutdown: ShutdownHandle,
    ) -> Result<ShutdownOutcome, TransportError> {
        self.serve_until_shutdown_with_timeout(shutdown, DEFAULT_HTTP_SHUTDOWN_TIMEOUT)
            .await
    }

    /// Serve HTTP `/health` and `/ready` until `shutdown` is triggered, with an explicit
    /// `http_shutdown_timeout` and default abort-reconciliation timeout and accept-error policy.
    ///
    /// # Errors
    /// Returns [`TransportError::ServeFailed`] if persistent TCP `accept()` errors exceed policy.
    pub async fn serve_until_shutdown_with_timeout(
        self,
        shutdown: ShutdownHandle,
        http_shutdown_timeout: Duration,
    ) -> Result<ShutdownOutcome, TransportError> {
        self.serve_with_policies(
            shutdown,
            http_shutdown_timeout,
            DEFAULT_HTTP_ABORT_RECONCILE_TIMEOUT,
            AcceptErrorPolicy::default(),
        )
        .await
    }

    /// Serve HTTP `/health` and `/ready` with explicit shutdown, reconciliation, and accept-error
    /// policies.
    ///
    /// # Errors
    /// Returns [`TransportError::ServeFailed`] if persistent TCP `accept()` errors exceed policy
    /// (after marking HTTP state failed and draining `kaiwen-core`).
    pub async fn serve_with_policies(
        self,
        shutdown: ShutdownHandle,
        http_shutdown_timeout: Duration,
        http_abort_reconcile_timeout: Duration,
        accept_error_policy: AcceptErrorPolicy,
    ) -> Result<ShutdownOutcome, TransportError> {
        let state = Arc::clone(&self.state);
        state.mark_started();

        let graceful = GracefulShutdown::new();
        let upgradeable = UpgradeableHttpTracker::new();
        let mut conn_tasks: JoinSet<()> = JoinSet::new();
        let mut accept_tracker = AcceptErrorTracker::new(accept_error_policy);
        let mut accept_failed_closed = false;

        // Accept loop: terminates immediately on `shutdown` or persistent accept failure.
        loop {
            tokio::select! {
                () = shutdown.wait() => {
                    state.mark_shutting_down();
                    break;
                }
                accept_res = self.listener.accept() => {
                    while conn_tasks.try_join_next().is_some() {}

                    match accept_res {
                        Ok((stream, _peer)) => {
                            accept_tracker.on_success();
                            spawn_http_connection(
                                stream,
                                &state,
                                &graceful,
                                &upgradeable,
                                &mut conn_tasks,
                            );
                        }
                        Err(err) => match accept_tracker.on_error(&err) {
                            AcceptErrorDecision::ContinueImmediate => {}
                            AcceptErrorDecision::Backoff(delay) => {
                                tokio::select! {
                                    () = shutdown.wait() => {
                                        state.mark_shutting_down();
                                        break;
                                    }
                                    () = tokio::time::sleep(delay) => {}
                                }
                            }
                            AcceptErrorDecision::FailClosed => {
                                state.mark_shutdown_failed();
                                accept_failed_closed = true;
                                break;
                            }
                        },
                    }
                }
            }
        }

        // Stop accepting new TCP connections immediately.
        drop(self.listener);

        let outcome = finalize_shutdown(
            &state,
            graceful,
            upgradeable,
            conn_tasks,
            http_shutdown_timeout,
            http_abort_reconcile_timeout,
        )
        .await;

        if accept_failed_closed {
            return Err(TransportError::ServeFailed {
                reason: "persistent TCP accept failure threshold exceeded",
            });
        }
        Ok(outcome)
    }
}

fn spawn_http_connection(
    stream: TcpStream,
    state: &Arc<GatewayHttpState>,
    graceful: &GracefulShutdown,
    upgradeable: &UpgradeableHttpTracker,
    conn_tasks: &mut JoinSet<()>,
) {
    // Enforce runtime HTTP/WS TCP connection concurrency bound when synthetic ingress is enabled.
    // The permit attaches to `TrackedTcpStream` so it follows actual OS-socket ownership across
    // HTTP-to-WebSocket upgrades and is released only when the socket is dropped.
    let conn_permit = if let Some(ingress) = state.synthetic_ws_ingress() {
        let Some(permit) = ingress.try_acquire_http_conn_permit() else {
            drop(stream);
            return;
        };
        Some(permit)
    } else {
        None
    };

    let socket_tracker = Arc::new(SocketDropTracker::new());
    let conn_abort = Arc::new(SignalFlag::new());
    let tracked = TrackedTcpStream::new(stream, Arc::clone(&socket_tracker), conn_permit);
    let io = TokioIo::new(tracked);

    let req_state = Arc::clone(state);
    let req_tracker = Arc::clone(&socket_tracker);
    let req_abort = Arc::clone(&conn_abort);
    let service = service_fn(move |req: hyper::Request<Incoming>| {
        let st = Arc::clone(&req_state);
        let trk = Arc::clone(&req_tracker);
        let abt = Arc::clone(&req_abort);
        async move {
            let path = req.uri().path();
            if path == EVENTS_WS_PATH {
                if let Some(ingress) = st.events_ws_ingress() {
                    let resp = ingress.handle_upgrade_request(req, st.coordinator(), &trk, &abt);
                    return Ok::<_, Infallible>(resp);
                }
            } else if path == SYNTHETIC_MEDIA_WS_PATH {
                if let Some(ingress) = st.media_ws_ingress() {
                    let resp = ingress.handle_upgrade_request(req, st.coordinator(), &trk, &abt);
                    return Ok::<_, Infallible>(resp);
                }
            }
            if let Some(ingress) = st.synthetic_ws_ingress() {
                if has_websocket_upgrade_header(req.headers()) || path == SYNTHETIC_WS_PATH {
                    let resp = ingress
                        .handle_upgrade_request(req, st.coordinator(), trk, abt)
                        .await;
                    return Ok::<_, Infallible>(resp);
                }
            }
            Ok::<_, Infallible>(handle_http_request(&st, &req))
        }
    });

    let max_headers = state
        .synthetic_ws_ingress()
        .map_or(DEFAULT_MAX_HANDSHAKE_HEADERS, |i| {
            i.policy().limits.max_handshake_headers
        });

    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(DEFAULT_HTTP_HEADER_READ_TIMEOUT)
        .max_headers(max_headers);

    if state.has_any_ws_ingress() {
        let conn = builder.serve_connection(io, service).with_upgrades();
        let shut = Arc::clone(&upgradeable.shutdown);
        let active = Arc::clone(&upgradeable.active);
        let done = Arc::clone(&upgradeable.done);
        active.fetch_add(1, Ordering::AcqRel);
        conn_tasks.spawn(async move {
            struct ActiveGuard {
                active: Arc<std::sync::atomic::AtomicUsize>,
                done: Arc<Notify>,
            }
            impl Drop for ActiveGuard {
                fn drop(&mut self) {
                    if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
                        self.done.notify_waiters();
                    }
                }
            }
            let _guard = ActiveGuard { active, done };
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => {}
                () = conn_abort.wait() => {}
                () = shut.wait() => {
                    conn.as_mut().graceful_shutdown();
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        () = conn_abort.wait() => {}
                    }
                }
            }
        });
    } else {
        let conn = builder.serve_connection(io, service);
        let fut = graceful.watch(conn);
        conn_tasks.spawn(async move {
            let _ = fut.await;
        });
    }
    // Notify observers ONLY after the socket is registered in both graceful tracking and `JoinSet`.
    state.notify_http_connection_registered();
}

/// Tracks upgradeable HTTP/1.1 connections for graceful shutdown without `unsafe` or lost wakeups.
#[derive(Clone, Default)]
struct UpgradeableHttpTracker {
    shutdown: Arc<SignalFlag>,
    active: Arc<std::sync::atomic::AtomicUsize>,
    done: Arc<Notify>,
}

impl UpgradeableHttpTracker {
    fn new() -> Self {
        Self::default()
    }

    async fn shutdown_and_wait(&self) {
        self.shutdown.trigger();
        loop {
            let notified = self.done.notified();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

/// Core shutdown finalization shared by normal shutdown and persistent-accept fail-closed paths:
///
/// 1. Calls `coordinator.begin_drain(None)` **synchronously** under `L1` (bounded in-memory,
///    zero sleeps/callbacks) so Core Call/Principal admission and Gate G worker startup are
///    authoritatively closed **before** HTTP teardown begins (no polling timeout bypass).
/// 2. Offloads potentially blocking `PendingDrain::finish()` to `tokio::task::spawn_blocking`.
/// 3. Marks HTTP teardown started and runs bounded `graceful.shutdown()` + `JoinSet::join_next()`
///    reconciliation (`P2-A`).
/// 4. Awaits `drain_task` to completion and classifies [`ShutdownOutcome`] truthfully.
async fn finalize_shutdown(
    state: &Arc<GatewayHttpState>,
    graceful: GracefulShutdown,
    upgradeable: UpgradeableHttpTracker,
    conn_tasks: JoinSet<()>,
    http_shutdown_timeout: Duration,
    http_abort_reconcile_timeout: Duration,
) -> ShutdownOutcome {
    finalize_shutdown_with_runner(
        state,
        graceful,
        upgradeable,
        conn_tasks,
        http_shutdown_timeout,
        http_abort_reconcile_timeout,
        |pending| tokio::task::spawn_blocking(move || pending.finish()),
    )
    .await
}

#[allow(clippy::too_many_lines)]
async fn finalize_shutdown_with_runner<F>(
    state: &Arc<GatewayHttpState>,
    graceful: GracefulShutdown,
    upgradeable: UpgradeableHttpTracker,
    mut conn_tasks: JoinSet<()>,
    http_shutdown_timeout: Duration,
    http_abort_reconcile_timeout: Duration,
    spawn_finish: F,
) -> ShutdownOutcome
where
    F: FnOnce(
        kaiwen_core::draining::PendingDrain,
    ) -> tokio::task::JoinHandle<Result<DrainReport, kaiwen_core::error::CoreError>>,
{
    let graceful_all = async move {
        graceful.shutdown().await;
        upgradeable.shutdown_and_wait().await;
    };

    // 1. Synchronously close authoritative Core admission under L1 BEFORE HTTP teardown.
    //    If L1 is poisoned, fail closed immediately while still tearing down HTTP sockets.
    let pending_drain = match state.coordinator().begin_drain(None) {
        Ok(pending) => pending,
        Err(_core_err) => {
            state.mark_shutdown_failed();
            state.mark_http_teardown_started();
            let _ = reconcile_http_tasks(
                graceful_all,
                &mut conn_tasks,
                http_shutdown_timeout,
                http_abort_reconcile_timeout,
            )
            .await;
            return ShutdownOutcome::DrainFailed {
                reason: "core coordinator drain initiation failed",
            };
        }
    };

    // 2. Notify live WebSocket tasks of shutdown immediately and offload potentially blocking
    //    drain execution off Tokio executor threads.
    if let Some(ingress) = state.synthetic_ws_ingress() {
        ingress.notify_shutdown();
    }
    if let Some(ingress) = state.events_ws_ingress() {
        ingress.notify_shutdown();
    }
    if let Some(ingress) = state.media_ws_ingress() {
        ingress.notify_shutdown();
    }
    let drain_task = spawn_finish(pending_drain);

    // 3. Bounded HTTP graceful teardown + explicit abort reconciliation (P2-A).
    state.mark_http_teardown_started();
    let http_teardown = reconcile_http_tasks(
        graceful_all,
        &mut conn_tasks,
        http_shutdown_timeout,
        http_abort_reconcile_timeout,
    )
    .await;

    // 4. Await authoritative Core drain completion (never abandon an in-flight drain task).
    let drain_join = drain_task.await;

    // 5. Verify zero remaining in-flight blocking auth/admission ops, blocking teardown ops,
    //    or live WebSocket tasks before allowing `ShutdownOutcome::Clean`.
    let (rem_auth, rem_teardown, rem_ws_syn) = if let Some(ingress) = state.synthetic_ws_ingress() {
        ingress
            .wait_for_in_flight_work(http_abort_reconcile_timeout)
            .await
    } else {
        (0, 0, 0)
    };
    let rem_ws_events = if let Some(ingress) = state.events_ws_ingress() {
        ingress
            .wait_sessions_finished_timeout(http_abort_reconcile_timeout)
            .await
    } else {
        0
    };
    let rem_ws_media = if let Some(ingress) = state.media_ws_ingress() {
        ingress
            .wait_sessions_finished_timeout(http_abort_reconcile_timeout)
            .await
    } else {
        0
    };
    let rem_ws = rem_ws_syn + rem_ws_events + rem_ws_media;

    if http_teardown.tasks_unreconciled > 0 {
        state.mark_shutdown_failed();
        return ShutdownOutcome::DrainFailed {
            reason: "aborted HTTP tasks did not reconcile within bounded timeout",
        };
    }

    if rem_auth > 0 || rem_teardown > 0 || rem_ws > 0 {
        state.mark_shutdown_failed();
        return ShutdownOutcome::DrainFailed {
            reason: "in-flight blocking lifecycle or WebSocket tasks did not complete within bounded timeout",
        };
    }

    // 6. Verify transport resource inventories (active calls + HTTP/handshake permits + events
    //    queue budget) match a truly clean shutdown before publishing `ShutdownOutcome::Clean`.
    let synthetic_clean = state.synthetic_ws_ingress().is_none_or(|ingress| {
        let limits = ingress.policy().limits;
        ingress.active_calls().len() == Ok(0)
            && ingress.available_http_connection_permits() == limits.max_concurrent_http_connections
            && ingress.available_pending_handshake_permits() == limits.max_pending_handshakes
            && ingress.available_auth_operation_permits() == limits.max_concurrent_auth_operations
            && ingress.available_teardown_operation_permits()
                == limits.max_concurrent_auth_operations
    });
    let events_clean = state.events_ws_ingress().is_none_or(|ingress| {
        ingress.global_budget().used_bytes() == 0 && ingress.broker().active_tenant_channels() == 0
    });
    let media_clean = state
        .media_ws_ingress()
        .is_none_or(|ingress| ingress.active_calls().len() == Ok(0));
    let transport_clean = synthetic_clean && events_clean && media_clean;

    match drain_join {
        Ok(Ok(report)) => {
            if report.unresolved_connections == 0
                && report.failed_reconciled_before_drain == 0
                && report.active_leases_remaining == 0
                && transport_clean
            {
                state.mark_stopped();
                ShutdownOutcome::Clean {
                    report,
                    http_teardown,
                }
            } else {
                state.mark_shutdown_failed();
                ShutdownOutcome::Unresolved {
                    report,
                    http_teardown,
                }
            }
        }
        Ok(Err(_core_err)) => {
            state.mark_shutdown_failed();
            ShutdownOutcome::DrainFailed {
                reason: "core coordinator drain returned an error",
            }
        }
        Err(_join_err) => {
            state.mark_shutdown_failed();
            ShutdownOutcome::DrainFailed {
                reason: "blocking drain task failed to complete",
            }
        }
    }
}

/// Perform bounded `graceful_shutdown_fut` followed by bounded `JoinSet::join_next()` reconciliation
/// so requested cancellation (`abort_all`) is never misrepresented as confirmed completion.
pub async fn reconcile_http_tasks(
    graceful_shutdown_fut: impl std::future::Future<Output = ()>,
    conn_tasks: &mut JoinSet<()>,
    http_shutdown_timeout: Duration,
    http_abort_reconcile_timeout: Duration,
) -> HttpTeardownReport {
    let mut report = HttpTeardownReport::default();

    if tokio::time::timeout(http_shutdown_timeout, graceful_shutdown_fut)
        .await
        .is_err()
    {
        report.graceful_timed_out = true;
        report.tasks_aborted = conn_tasks.len();
        conn_tasks.abort_all();
    }

    let _ = tokio::time::timeout(http_abort_reconcile_timeout, async {
        while conn_tasks.join_next().await.is_some() {
            report.tasks_reconciled = report.tasks_reconciled.saturating_add(1);
        }
    })
    .await;

    report.tasks_unreconciled = conn_tasks.len();
    report
}

/// Synchronously installed OS shutdown signal listener.
///
/// Always call [`OsShutdownSignal::install`] **before** announcing readiness / `LISTENING`
/// so a `SIGTERM` arriving immediately after startup is never lost to a registration race.
pub struct OsShutdownSignal {
    #[cfg(unix)]
    sigterm: tokio::signal::unix::Signal,
}

impl OsShutdownSignal {
    /// Install OS termination signal handlers synchronously on the current Tokio runtime.
    ///
    /// On Unix, registers `SIGTERM` immediately and returns an error if registration fails.
    ///
    /// # Errors
    /// Returns [`TransportError::SignalInstallFailed`] if OS signal registration fails.
    pub fn install() -> Result<Self, TransportError> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let sigterm = signal(SignalKind::terminate()).map_err(|_| {
                TransportError::SignalInstallFailed {
                    reason: "unable to register POSIX SIGTERM handler",
                }
            })?;
            Ok(Self { sigterm })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {})
        }
    }

    /// Await an OS termination signal (`SIGTERM` or `SIGINT` on Unix; `Ctrl-C` on Windows)
    /// or programmatic `shutdown` trigger, and ensure `shutdown.trigger()` is called.
    pub async fn wait_and_trigger(self, shutdown: ShutdownHandle) {
        #[cfg(unix)]
        {
            let mut sigterm = self.sigterm;
            let ctrl_c = tokio::signal::ctrl_c();
            tokio::select! {
                _ = ctrl_c => {}
                _ = sigterm.recv() => {}
                () = shutdown.wait() => {}
            }
        }
        #[cfg(not(unix))]
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                () = shutdown.wait() => {}
            }
        }
        shutdown.trigger();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaiwen_core::config::CoreConfig;
    use kaiwen_core::draining::{DrainPolicy, InstanceDrainCoordinator};
    use kaiwen_core::error::CoreError;
    use kaiwen_core::identity::{
        resolve_verified_connection_context, resolve_verified_principal_context,
        CallAuthorizationPort, CallId, ConnectionId, PrincipalAuthorizationPort, PrincipalId,
        ProviderAuthenticatorPort, ProviderId, ProviderPrincipal, ScopeSet, TenantCallBinding,
        TenantId, TenantPrincipalBinding, UntrustedConnectionClaims,
    };
    use kaiwen_core::lifecycle::LifecyclePolicy;
    use std::sync::Barrier;

    struct DummyAuth;
    impl ProviderAuthenticatorPort for DummyAuth {
        fn authenticate_provider(
            &self,
            _connection_id: &ConnectionId,
            _claims: &UntrustedConnectionClaims,
        ) -> Result<ProviderPrincipal, CoreError> {
            Ok(ProviderPrincipal::new(ProviderId::new("prov-r2")?))
        }
    }
    struct DummyCallAuth;
    impl CallAuthorizationPort for DummyCallAuth {
        fn authorize_call(
            &self,
            principal: &ProviderPrincipal,
            _connection_id: &ConnectionId,
            _claims: &UntrustedConnectionClaims,
        ) -> Result<TenantCallBinding, CoreError> {
            Ok(TenantCallBinding::new(
                principal.provider_id().clone(),
                TenantId::new("tenant-r2")?,
                CallId::new("call-r2")?,
                ScopeSet::from_strs(["voice:connect"], "allowed_scopes")?,
                None,
            ))
        }
    }
    struct DummyPrincipalAuth;
    impl PrincipalAuthorizationPort for DummyPrincipalAuth {
        fn authorize_principal(
            &self,
            principal: &ProviderPrincipal,
            _connection_id: &ConnectionId,
            _claims: &UntrustedConnectionClaims,
        ) -> Result<TenantPrincipalBinding, CoreError> {
            Ok(TenantPrincipalBinding::new(
                principal.provider_id().clone(),
                TenantId::new("tenant-r2")?,
                PrincipalId::new("user-r2")?,
                ScopeSet::from_strs(["events:subscribe"], "allowed_scopes")?,
            ))
        }
    }

    fn call_ctx(conn_id: &str) -> kaiwen_core::identity::VerifiedConnectionContext {
        resolve_verified_connection_context(
            &DummyAuth,
            &DummyCallAuth,
            ConnectionId::new(conn_id).unwrap(),
            Some(&UntrustedConnectionClaims::default()),
        )
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gw21_r2_delayed_blocking_drain_finish_still_closes_admission_before_http_teardown() {
        let config = CoreConfig::default();
        let coord = Arc::new(InstanceDrainCoordinator::from_config(
            &config,
            DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
            LifecyclePolicy::default(),
        ));
        let existing_sup = coord
            .admit_connection(call_ctx("conn-r2-existing"), None)
            .unwrap();

        let state = Arc::new(GatewayHttpState::new(config, Arc::clone(&coord)));
        state.mark_started();
        state.mark_shutting_down();

        // Controlled barrier holds `PendingDrain::finish()` on `spawn_blocking` so blocking drain
        // execution is deliberately delayed well past any short timeout.
        let delay_enter = Arc::new(Barrier::new(2));
        let delay_release = Arc::new(Barrier::new(2));
        let (de, dr) = (Arc::clone(&delay_enter), Arc::clone(&delay_release));

        let st_shutdown = Arc::clone(&state);
        let shutdown_task = tokio::spawn(async move {
            finalize_shutdown_with_runner(
                &st_shutdown,
                GracefulShutdown::new(),
                UpgradeableHttpTracker::new(),
                JoinSet::new(),
                Duration::from_millis(50),
                Duration::from_millis(100),
                move |pending| {
                    tokio::task::spawn_blocking(move || {
                        de.wait();
                        dr.wait();
                        pending.finish()
                    })
                },
            )
            .await
        });

        // 1. Synchronize deterministically once blocking drain is held AND HTTP teardown started.
        tokio::task::spawn_blocking(move || delay_enter.wait())
            .await
            .unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            state.wait_for_http_teardown_started(),
        )
        .await
        .expect("HTTP teardown must start after synchronous begin_drain");

        // 2. Even while `pending.finish()` is still blocked on the barrier, Core admission and
        //    Gate G worker startup MUST ALREADY be authoritatively closed (`Draining`)!
        assert_eq!(coord.state(), Ok(InstanceDrainState::Draining));
        assert_eq!(
            coord
                .admit_connection(call_ctx("conn-r2-call-rejected"), None)
                .err(),
            Some(CoreError::InstanceDraining)
        );
        assert_eq!(
            coord
                .admit_principal_connection(
                    resolve_verified_principal_context(
                        &DummyAuth,
                        &DummyPrincipalAuth,
                        ConnectionId::new("conn-r2-principal-rejected").unwrap(),
                        Some(&UntrustedConnectionClaims::default()),
                    )
                    .unwrap(),
                    None,
                )
                .err(),
            Some(CoreError::InstanceDraining)
        );
        assert_eq!(
            coord.start_workers_for_call(&existing_sup, 1).err(),
            Some(CoreError::InstanceDraining)
        );

        // 3. Shutdown must NOT abandon the delayed in-flight drain task.
        assert!(!shutdown_task.is_finished());

        // 4. Release the delayed drain task and verify clean, truthful completion.
        tokio::task::spawn_blocking(move || delay_release.wait())
            .await
            .unwrap();
        let outcome = tokio::time::timeout(Duration::from_secs(2), shutdown_task)
            .await
            .expect("shutdown must complete once delayed drain finishes")
            .unwrap();
        let ShutdownOutcome::Clean { report, .. } = outcome else {
            panic!("expected Clean shutdown outcome, got {outcome:?}");
        };
        assert_eq!(report.initial_connections, 1);
        assert_eq!(report.force_closed, 1);
        assert_eq!(report.unresolved_connections, 0);
        assert_eq!(report.active_leases_remaining, 0);
        assert_eq!(coord.state(), Ok(InstanceDrainState::Stopped));
    }

    #[tokio::test]
    async fn adr0014_reconciled_historical_failure_prevents_silent_clean_shutdown() {
        use kaiwen_core::draining::{DrainPolicy, InstanceDrainCoordinator, InstanceDrainState};
        use kaiwen_core::lifecycle::{LifecyclePolicy, TerminalReason};
        use kaiwen_core::supervisor::CleanupOutcome;

        let config = CoreConfig::default();
        let coord = Arc::new(InstanceDrainCoordinator::from_config(
            &config,
            DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
            LifecyclePolicy::default(),
        ));
        let sup = coord
            .admit_connection(call_ctx("conn-adr0014-fail-clean"), None)
            .unwrap();
        sup.register_cleanup(|| CleanupOutcome::FailedButResourceVerified)
            .unwrap();
        sup.close(TerminalReason::StartupFailed).unwrap();

        // Compact the physically reconciled Failed/ConfirmedClean supervisor before drain.
        assert_eq!(coord.retire_reconciled_connection(&sup), Ok(true));
        assert_eq!(coord.managed_connection_count(), Ok(0));
        assert_eq!(coord.failed_reconciled_retired_count(), Ok(1));

        let state = Arc::new(GatewayHttpState::new(config, Arc::clone(&coord)));
        state.mark_started();
        state.mark_shutting_down();

        let outcome = finalize_shutdown_with_runner(
            &state,
            GracefulShutdown::new(),
            UpgradeableHttpTracker::new(),
            JoinSet::new(),
            Duration::from_millis(50),
            Duration::from_millis(100),
            |pending| tokio::task::spawn_blocking(move || pending.finish()),
        )
        .await;

        assert_eq!(outcome.exit_code(), 1);
        let ShutdownOutcome::Unresolved { report, .. } = outcome else {
            panic!("expected Unresolved outcome when failed_reconciled_before_drain > 0, got {outcome:?}");
        };
        assert_eq!(report.initial_connections, 0);
        assert_eq!(report.unresolved_connections, 0);
        assert_eq!(report.active_leases_remaining, 0);
        assert_eq!(report.failed_reconciled_before_drain, 1);
        assert_eq!(coord.state(), Ok(InstanceDrainState::Stopped));
    }
}

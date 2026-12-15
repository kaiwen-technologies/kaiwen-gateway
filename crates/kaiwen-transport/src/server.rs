//! Loopback HTTP server lifecycle and honest `kaiwen-core` drain bridge (`GW2.1`).
//!
//! Bridges Tokio async HTTP serving (`hyper` HTTP/1.1 + `hyper-util` graceful shutdown) to
//! synchronous `kaiwen_core::draining::InstanceDrainCoordinator::drain()` via
//! `tokio::task::spawn_blocking`, bounding HTTP teardown so stalled TCP clients can never
//! prevent `coordinator.drain()` from executing.

use std::convert::Infallible;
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
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::JoinSet;

use crate::bind::LoopbackBindTarget;
use crate::error::TransportError;
use crate::http::{handle_http_request, GatewayHttpState};

/// Default bounded grace window for in-flight HTTP/1.1 connections after shutdown is triggered.
pub const DEFAULT_HTTP_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Default per-connection HTTP/1.1 header-read timeout (prevents slowloris / partial-header stalls).
pub const DEFAULT_HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);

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
    /// HTTP listener stopped and `InstanceDrainCoordinator::drain()` completed with zero
    /// unresolved connections and zero remaining active leases.
    Clean {
        /// Immutable drain summary from `kaiwen-core`.
        report: DrainReport,
    },
    /// HTTP listener stopped and `coordinator.drain()` completed, but unresolved connections
    /// or active leases remained. Must NEVER be reported as clean exit code `0`.
    Unresolved {
        /// Immutable drain summary from `kaiwen-core`.
        report: DrainReport,
    },
    /// `coordinator.drain()` returned an error (for example, poisoned admission state) or
    /// the blocking drain task failed.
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

    /// Serve HTTP `/health` and `/ready` until `shutdown` is triggered, using
    /// [`DEFAULT_HTTP_SHUTDOWN_TIMEOUT`] for bounded HTTP connection teardown before running
    /// `InstanceDrainCoordinator::drain(None)` via `tokio::task::spawn_blocking`.
    ///
    /// # Errors
    /// Returns [`TransportError::ServeFailed`] only if an unrecoverable pre-shutdown error occurs.
    pub async fn serve_until_shutdown(
        self,
        shutdown: ShutdownHandle,
    ) -> Result<ShutdownOutcome, TransportError> {
        self.serve_until_shutdown_with_timeout(shutdown, DEFAULT_HTTP_SHUTDOWN_TIMEOUT)
            .await
    }

    /// Serve HTTP `/health` and `/ready` until `shutdown` is triggered, then bound HTTP
    /// connection teardown by `http_shutdown_timeout` (aborting straggler HTTP tasks if the
    /// deadline expires) before executing `InstanceDrainCoordinator::drain(None)` on
    /// `tokio::task::spawn_blocking`.
    ///
    /// # Errors
    /// Returns [`TransportError::ServeFailed`] only if an unrecoverable pre-shutdown error occurs.
    pub async fn serve_until_shutdown_with_timeout(
        self,
        shutdown: ShutdownHandle,
        http_shutdown_timeout: Duration,
    ) -> Result<ShutdownOutcome, TransportError> {
        let state = Arc::clone(&self.state);
        state.mark_started();

        let graceful = GracefulShutdown::new();
        let mut conn_tasks: JoinSet<()> = JoinSet::new();

        // Accept loop: terminates immediately once `shutdown` is triggered.
        loop {
            tokio::select! {
                () = shutdown.wait() => {
                    state.mark_shutting_down();
                    break;
                }
                accept_res = self.listener.accept() => {
                    // Reclaim finished connection tasks to keep JoinSet bounded.
                    while conn_tasks.try_join_next().is_some() {}

                    let Ok((stream, _peer)) = accept_res else {
                        continue;
                    };
                    let io = TokioIo::new(stream);
                    let req_state = Arc::clone(&state);
                    let service = service_fn(move |req: hyper::Request<Incoming>| {
                        let st = Arc::clone(&req_state);
                        async move { Ok::<_, Infallible>(handle_http_request(&st, &req)) }
                    });

                    let mut builder = http1::Builder::new();
                    builder
                        .timer(TokioTimer::new())
                        .header_read_timeout(DEFAULT_HTTP_HEADER_READ_TIMEOUT);

                    let conn = builder.serve_connection(io, service);
                    let fut = graceful.watch(conn);
                    conn_tasks.spawn(async move {
                        let _ = fut.await;
                    });
                }
            }
        }

        // Drop listener so the TCP port is released promptly and no further connections are queued.
        drop(self.listener);

        // Bounded HTTP teardown: wait up to `http_shutdown_timeout` for in-flight HTTP/1.1
        // connections to finish gracefully, then abort stragglers so slow/partial clients can
        // NEVER prevent `coordinator.drain()` from running.
        if tokio::time::timeout(http_shutdown_timeout, graceful.shutdown())
            .await
            .is_err()
        {
            conn_tasks.abort_all();
        }
        while conn_tasks.try_join_next().is_some() {}

        // Offload synchronous `InstanceDrainCoordinator::drain(None)` to `spawn_blocking` so
        // blocking cleanup callbacks never starve the Tokio runtime.
        let coord = Arc::clone(state.coordinator());
        let drain_join = tokio::task::spawn_blocking(move || coord.drain(None)).await;

        let outcome = match drain_join {
            Ok(Ok(report)) => {
                if report.unresolved_connections == 0 && report.active_leases_remaining == 0 {
                    state.mark_stopped();
                    ShutdownOutcome::Clean { report }
                } else {
                    state.mark_shutdown_failed();
                    ShutdownOutcome::Unresolved { report }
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
        };

        Ok(outcome)
    }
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

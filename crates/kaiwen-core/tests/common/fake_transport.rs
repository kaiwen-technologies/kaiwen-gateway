//! In-process deterministic fake transport harness (`GW1.4`, Gates I & J).
//!
//! Strictly dev/test-only: zero HTTP, WebSocket, Tokio, or external broker dependencies.
//! Exercises real `kaiwen-core` identity resolution, veto-only `HookRegistry`,
//! `InstanceDrainCoordinator`, `ConnectionSupervisor` / `PrincipalConnectionSupervisor`,
//! `WorkerGuard` ownership, and `CoreTelemetrySnapshot` end-to-end.
//!
//! This harness validates the Rust Core integration contract only; it does NOT claim
//! real network socket behavior or production transport readiness (`GW2`+).

#![allow(dead_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Barrier, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use kaiwen_core::draining::InstanceDrainCoordinator;
use kaiwen_core::error::CoreError;
use kaiwen_core::hooks::{
    AuthorizedConnectionView, ConnectionKind, DisconnectEvent, HookRegistry, PreConnectView,
};
use kaiwen_core::identity::{
    resolve_verified_connection_context, resolve_verified_principal_context, CallAuthorizationPort,
    ConnectionId, PrincipalAuthorizationPort, ProviderAuthenticatorPort, UntrustedConnectionClaims,
};
use kaiwen_core::lifecycle::{
    ConnectionOutcome, ConnectionState, LifecyclePolicy, TerminalReason, TerminationConfirmation,
};
use kaiwen_core::supervisor::{
    CleanupOutcome, ConnectionSupervisor, PrincipalConnectionSupervisor,
    ResourceAccountingSnapshot, WorkerExitStatus, WorkerGuard,
};

pub const WATCHDOG: Duration = Duration::from_secs(5);

/// Scripted commands delivered to a simulated fake-transport worker thread.
pub enum WorkerCommand {
    /// Simulate exchanging one payload/frame and report acknowledgement.
    Exchange(String),
    /// Finish normally with `WorkerExitStatus::Normal`.
    CompleteNormal,
    /// Fail with `WorkerExitStatus::Failed`.
    FailWorker,
    /// Ignore cancellation until `release` barrier is crossed (signals `entered` first for
    /// deterministic test synchronization; simulates late worker exit).
    BlockUntilBarrier {
        entered: Arc<Barrier>,
        release: Arc<Barrier>,
    },
}

/// Scripted untrusted connection request entering Step 1 of the Gate I pipeline.
pub struct SimulatedConnectRequest {
    pub connection_id: String,
    pub kind: ConnectionKind,
    pub claims: Option<UntrustedConnectionClaims>,
    pub supervisor_policy: Option<LifecyclePolicy>,
    /// Optional cleanup callbacks registered immediately after admission (for rollback/cleanup tests).
    pub pre_registered_cleanups: Vec<Box<dyn FnOnce() -> CleanupOutcome + Send + 'static>>,
}

impl SimulatedConnectRequest {
    pub fn call(connection_id: &str, claims: Option<UntrustedConnectionClaims>) -> Self {
        Self {
            connection_id: connection_id.to_owned(),
            kind: ConnectionKind::Call,
            claims,
            supervisor_policy: None,
            pre_registered_cleanups: Vec::new(),
        }
    }

    pub fn principal(connection_id: &str, claims: Option<UntrustedConnectionClaims>) -> Self {
        Self {
            connection_id: connection_id.to_owned(),
            kind: ConnectionKind::Principal,
            claims,
            supervisor_policy: None,
            pre_registered_cleanups: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub enum ManagedSessionSupervisor {
    Call(Arc<ConnectionSupervisor>),
    Principal(Arc<PrincipalConnectionSupervisor>),
}

impl ManagedSessionSupervisor {
    pub fn connection_id(&self) -> &ConnectionId {
        match self {
            Self::Call(s) => s.connection_id(),
            Self::Principal(s) => s.connection_id(),
        }
    }

    pub fn kind(&self) -> ConnectionKind {
        match self {
            Self::Call(_) => ConnectionKind::Call,
            Self::Principal(_) => ConnectionKind::Principal,
        }
    }

    pub fn close(&self, reason: TerminalReason) -> Result<ConnectionOutcome, CoreError> {
        match self {
            Self::Call(s) => s.close(reason),
            Self::Principal(s) => s.close(reason),
        }
    }

    pub fn outcome(&self) -> Result<Option<ConnectionOutcome>, CoreError> {
        match self {
            Self::Call(s) => s.outcome(),
            Self::Principal(s) => s.outcome(),
        }
    }

    pub fn register_cleanup<F>(&self, callback: F) -> Result<(), CoreError>
    where
        F: FnOnce() -> CleanupOutcome + Send + 'static,
    {
        match self {
            Self::Call(s) => s.register_cleanup(callback),
            Self::Principal(s) => s.register_cleanup(callback),
        }
    }

    pub fn accounting(&self) -> Result<ResourceAccountingSnapshot, CoreError> {
        match self {
            Self::Call(s) => s.accounting(),
            Self::Principal(s) => s.accounting(),
        }
    }
}

/// Explicit post-admission rollback classification (`GW1.4 R1/R2`).
pub enum RollbackStatus {
    /// Supervisor reached `Closed` + `ConfirmedClean` and released its admission lease cleanly.
    ReleasedClean(ConnectionOutcome),
    /// Supervisor recorded a logical `Failed` outcome (e.g. `FailedButResourceVerified`), but
    /// resource termination was `ConfirmedClean` and the admission lease was released cleanly.
    ReleasedWithFailedOutcome(ConnectionOutcome),
    /// Rollback ran, but resources remain unresolved or the admission lease is still conservatively
    /// retained. Preserves direct supervisor access; callers may also recover via
    /// `InstanceDrainCoordinator::request_external_isolation_handoff`.
    UnresolvedRetained {
        outcome: ConnectionOutcome,
        supervisor: ManagedSessionSupervisor,
    },
    /// Rollback itself failed (e.g. poisoned supervisor lock); error is never silently discarded.
    RollbackFailed {
        error: CoreError,
        supervisor: ManagedSessionSupervisor,
    },
}

/// Detailed failure returned by [`FakeTransportHarness::connect_detailed`].
pub struct ConnectFailure {
    pub error: CoreError,
    pub rollback: Option<RollbackStatus>,
}

/// Handle to one live simulated session whose worker thread directly owns its `WorkerGuard`.
pub struct FakeSessionHandle {
    supervisor: ManagedSessionSupervisor,
    hooks: Arc<HookRegistry>,
    cmd_tx: Sender<WorkerCommand>,
    exchanged_rx: Mutex<Receiver<String>>,
    worker_thread: Mutex<Option<JoinHandle<()>>>,
    disconnect_notified: Arc<AtomicBool>,
}

impl FakeSessionHandle {
    pub fn supervisor(&self) -> &ManagedSessionSupervisor {
        &self.supervisor
    }

    pub fn send_exchange(&self, payload: &str) -> String {
        self.cmd_tx
            .send(WorkerCommand::Exchange(payload.to_owned()))
            .expect("worker command channel open");
        self.exchanged_rx
            .lock()
            .unwrap()
            .recv_timeout(WATCHDOG)
            .expect("worker echo within watchdog")
    }

    pub fn command(&self, cmd: WorkerCommand) {
        self.cmd_tx.send(cmd).expect("worker command channel open");
    }

    /// Close the session and notify `on_disconnect` at most once after terminal outcome.
    pub fn close(&self, reason: TerminalReason) -> Result<ConnectionOutcome, CoreError> {
        let outcome = self.supervisor.close(reason)?;
        self.notify_disconnect_once(&outcome);
        Ok(outcome)
    }

    /// Observe an already-terminated outcome (e.g. after coordinator `drain()`) and fire
    /// `on_disconnect` at most once.
    pub fn notify_disconnect_if_terminated(&self) -> Option<ConnectionOutcome> {
        if let Ok(Some(outcome)) = self.supervisor.outcome() {
            self.notify_disconnect_once(&outcome);
            return Some(outcome);
        }
        None
    }

    fn notify_disconnect_once(&self, outcome: &ConnectionOutcome) {
        if !self.disconnect_notified.swap(true, Ordering::AcqRel) {
            let event = DisconnectEvent::new(
                self.supervisor.connection_id(),
                self.supervisor.kind(),
                outcome,
            );
            let _ = self.hooks.run_on_disconnect(&event);
        }
    }

    /// Explicitly join the owned simulated worker thread (zero detached threads).
    pub fn join_worker(&self) {
        if let Some(handle) = self.worker_thread.lock().unwrap().take() {
            handle.join().expect("fake transport worker thread joined");
        }
    }
}

/// Deterministic in-process fake transport orchestrator enforcing Gate I & Gate J.
pub struct FakeTransportHarness {
    coordinator: Arc<InstanceDrainCoordinator>,
    hooks: Arc<HookRegistry>,
    authenticator: Arc<dyn ProviderAuthenticatorPort + Send + Sync>,
    call_authorizer: Arc<dyn CallAuthorizationPort + Send + Sync>,
    principal_authorizer: Arc<dyn PrincipalAuthorizationPort + Send + Sync>,
    sessions: Mutex<Vec<Arc<FakeSessionHandle>>>,
    /// Optional controlled synchronization pause invoked right before inserting a newly spawned
    /// session into `sessions` (used to test connect/drain registration races deterministically).
    before_session_register_pause: Option<(Arc<Barrier>, Arc<Barrier>)>,
}

impl FakeTransportHarness {
    pub fn new(
        coordinator: Arc<InstanceDrainCoordinator>,
        hooks: Arc<HookRegistry>,
        authenticator: Arc<dyn ProviderAuthenticatorPort + Send + Sync>,
        call_authorizer: Arc<dyn CallAuthorizationPort + Send + Sync>,
        principal_authorizer: Arc<dyn PrincipalAuthorizationPort + Send + Sync>,
    ) -> Self {
        Self {
            coordinator,
            hooks,
            authenticator,
            call_authorizer,
            principal_authorizer,
            sessions: Mutex::new(Vec::new()),
            before_session_register_pause: None,
        }
    }

    pub fn with_before_session_register_pause(
        mut self,
        entered: Arc<Barrier>,
        release: Arc<Barrier>,
    ) -> Self {
        self.before_session_register_pause = Some((entered, release));
        self
    }

    pub fn coordinator(&self) -> &Arc<InstanceDrainCoordinator> {
        &self.coordinator
    }

    pub fn hooks(&self) -> &Arc<HookRegistry> {
        &self.hooks
    }

    /// Execute the exact 10-step Gate I connection pipeline for Call or Principal connections.
    pub fn connect(
        &self,
        request: SimulatedConnectRequest,
    ) -> Result<Arc<FakeSessionHandle>, CoreError> {
        self.connect_detailed(request).map_err(|f| f.error)
    }

    /// Execute the exact 10-step Gate I pipeline, returning explicit [`RollbackStatus`] on any
    /// post-admission failure so rollback outcomes and errors are never silently discarded.
    pub fn connect_detailed(
        &self,
        request: SimulatedConnectRequest,
    ) -> Result<Arc<FakeSessionHandle>, ConnectFailure> {
        let pre_err = |error: CoreError| ConnectFailure {
            error,
            rollback: None,
        };
        let conn_id = ConnectionId::new(&request.connection_id).map_err(pre_err)?;
        let pre_view =
            PreConnectView::from_untrusted(&conn_id, request.kind, request.claims.as_ref());
        self.hooks.run_before_connect(&pre_view).map_err(pre_err)?;

        match request.kind {
            ConnectionKind::Call => self.connect_call_detailed(conn_id, request),
            ConnectionKind::Principal => self.connect_principal_detailed(conn_id, request),
        }
    }

    fn connect_call_detailed(
        &self,
        conn_id: ConnectionId,
        request: SimulatedConnectRequest,
    ) -> Result<Arc<FakeSessionHandle>, ConnectFailure> {
        let pre_err = |error: CoreError| ConnectFailure {
            error,
            rollback: None,
        };
        let verified = resolve_verified_connection_context(
            self.authenticator.as_ref(),
            self.call_authorizer.as_ref(),
            conn_id,
            request.claims.as_ref(),
        )
        .map_err(pre_err)?;
        let auth_view = AuthorizedConnectionView::Call(&verified);
        self.hooks
            .run_after_authorize(&auth_view)
            .map_err(pre_err)?;

        let verified_for_hook = verified.clone();
        let sup = self
            .coordinator
            .admit_connection(verified, request.supervisor_policy)
            .map_err(pre_err)?;
        for cb in request.pre_registered_cleanups {
            if let Err(cb_err) = sup.register_cleanup(cb) {
                let rollback = Self::rollback_admitted_session(
                    ManagedSessionSupervisor::Call(Arc::clone(&sup)),
                    &self.hooks,
                );
                return Err(ConnectFailure {
                    error: cb_err,
                    rollback: Some(rollback),
                });
            }
        }
        let connected_view = AuthorizedConnectionView::Call(&verified_for_hook);
        if let Err(veto_err) = self.hooks.run_on_connected(&connected_view) {
            let rollback = Self::rollback_admitted_session(
                ManagedSessionSupervisor::Call(Arc::clone(&sup)),
                &self.hooks,
            );
            return Err(ConnectFailure {
                error: veto_err,
                rollback: Some(rollback),
            });
        }
        let mut guards = match self.coordinator.start_workers_for_call(&sup, 1) {
            Ok(g) => g,
            Err(start_err) => {
                let rollback = Self::rollback_admitted_session(
                    ManagedSessionSupervisor::Call(Arc::clone(&sup)),
                    &self.hooks,
                );
                return Err(ConnectFailure {
                    error: start_err,
                    rollback: Some(rollback),
                });
            }
        };
        let guard = guards.pop().expect("requested 1 worker guard");
        Ok(self.spawn_managed_session(ManagedSessionSupervisor::Call(sup), guard))
    }

    fn connect_principal_detailed(
        &self,
        conn_id: ConnectionId,
        request: SimulatedConnectRequest,
    ) -> Result<Arc<FakeSessionHandle>, ConnectFailure> {
        let pre_err = |error: CoreError| ConnectFailure {
            error,
            rollback: None,
        };
        let verified = resolve_verified_principal_context(
            self.authenticator.as_ref(),
            self.principal_authorizer.as_ref(),
            conn_id,
            request.claims.as_ref(),
        )
        .map_err(pre_err)?;
        let auth_view = AuthorizedConnectionView::Principal(&verified);
        self.hooks
            .run_after_authorize(&auth_view)
            .map_err(pre_err)?;

        let verified_for_hook = verified.clone();
        let sup = self
            .coordinator
            .admit_principal_connection(verified, request.supervisor_policy)
            .map_err(pre_err)?;
        for cb in request.pre_registered_cleanups {
            if let Err(cb_err) = sup.register_cleanup(cb) {
                let rollback = Self::rollback_admitted_session(
                    ManagedSessionSupervisor::Principal(Arc::clone(&sup)),
                    &self.hooks,
                );
                return Err(ConnectFailure {
                    error: cb_err,
                    rollback: Some(rollback),
                });
            }
        }
        let connected_view = AuthorizedConnectionView::Principal(&verified_for_hook);
        if let Err(veto_err) = self.hooks.run_on_connected(&connected_view) {
            let rollback = Self::rollback_admitted_session(
                ManagedSessionSupervisor::Principal(Arc::clone(&sup)),
                &self.hooks,
            );
            return Err(ConnectFailure {
                error: veto_err,
                rollback: Some(rollback),
            });
        }
        let mut guards = match self.coordinator.start_workers_for_principal(&sup, 1) {
            Ok(g) => g,
            Err(start_err) => {
                let rollback = Self::rollback_admitted_session(
                    ManagedSessionSupervisor::Principal(Arc::clone(&sup)),
                    &self.hooks,
                );
                return Err(ConnectFailure {
                    error: start_err,
                    rollback: Some(rollback),
                });
            }
        };
        let guard = guards.pop().expect("requested 1 worker guard");
        Ok(self.spawn_managed_session(ManagedSessionSupervisor::Principal(sup), guard))
    }

    fn rollback_admitted_session(
        sup: ManagedSessionSupervisor,
        hooks: &HookRegistry,
    ) -> RollbackStatus {
        match sup.close(TerminalReason::Cancelled) {
            Ok(outcome) => {
                let event = DisconnectEvent::new(sup.connection_id(), sup.kind(), &outcome);
                let _ = hooks.run_on_disconnect(&event);
                let lease_released = sup.accounting().is_ok_and(|acc| !acc.lease_active);
                let confirmed_clean =
                    outcome.termination_confirmation() == TerminationConfirmation::ConfirmedClean;
                if lease_released && confirmed_clean {
                    if outcome.state() == ConnectionState::Closed {
                        RollbackStatus::ReleasedClean(outcome)
                    } else {
                        RollbackStatus::ReleasedWithFailedOutcome(outcome)
                    }
                } else {
                    RollbackStatus::UnresolvedRetained {
                        outcome,
                        supervisor: sup,
                    }
                }
            }
            Err(error) => RollbackStatus::RollbackFailed {
                error,
                supervisor: sup,
            },
        }
    }

    fn spawn_managed_session(
        &self,
        supervisor: ManagedSessionSupervisor,
        worker_guard: WorkerGuard,
    ) -> Arc<FakeSessionHandle> {
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCommand>();
        let (ack_tx, ack_rx) = mpsc::channel::<String>();

        // Gate J: Worker thread directly owns `worker_guard` and calls `finish(...)` ONLY upon
        // actual simulated worker termination.
        let handle = thread::spawn(move || {
            let token = worker_guard.cancellation_token();
            loop {
                if token.is_cancelled() {
                    let _ = worker_guard.finish(WorkerExitStatus::Cancelled);
                    return;
                }
                match cmd_rx.recv_timeout(Duration::from_millis(5)) {
                    Ok(WorkerCommand::Exchange(msg)) => {
                        let _ = ack_tx.send(format!("echo:{msg}"));
                    }
                    Ok(WorkerCommand::CompleteNormal) => {
                        let _ = worker_guard.finish(WorkerExitStatus::Normal);
                        return;
                    }
                    Ok(WorkerCommand::FailWorker) => {
                        let _ = worker_guard.finish(WorkerExitStatus::Failed);
                        return;
                    }
                    Ok(WorkerCommand::BlockUntilBarrier { entered, release }) => {
                        // Signal deterministic entry, then ignore cancellation until `release`.
                        entered.wait();
                        release.wait();
                        let status = if token.is_cancelled() {
                            WorkerExitStatus::Cancelled
                        } else {
                            WorkerExitStatus::Normal
                        };
                        let _ = worker_guard.finish(status);
                        return;
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => {
                        let _ = worker_guard.finish(WorkerExitStatus::Cancelled);
                        return;
                    }
                }
            }
        });

        let session = Arc::new(FakeSessionHandle {
            supervisor,
            hooks: Arc::clone(&self.hooks),
            cmd_tx,
            exchanged_rx: Mutex::new(ack_rx),
            worker_thread: Mutex::new(Some(handle)),
            disconnect_notified: Arc::new(AtomicBool::new(false)),
        });

        // Optional deterministic test pause right before registering into `sessions`.
        if let Some((entered, release)) = &self.before_session_register_pause {
            entered.wait();
            release.wait();
        }

        // Register under `sessions` lock, then drop lock before post-registration reconciliation.
        {
            self.sessions.lock().unwrap().push(Arc::clone(&session));
        }

        // P2-C: Post-registration terminal-outcome reconciliation strictly outside all locks.
        // If `drain()` raced and terminated this connection before it entered `sessions`, this
        // guarantees `on_disconnect` is not lost while `AtomicBool::swap` preserves at-most-once.
        let _ = session.notify_disconnect_if_terminated();
        session
    }

    /// Drain the coordinator and fire `on_disconnect` at most once for every terminated session.
    pub fn drain(&self) -> Result<kaiwen_core::draining::DrainReport, CoreError> {
        let report = self.coordinator.drain(None)?;
        let sessions = self.sessions.lock().unwrap().clone();
        for s in sessions {
            let _ = s.notify_disconnect_if_terminated();
        }
        Ok(report)
    }

    /// Join all spawned simulated worker threads cleanly before test exit.
    pub fn join_all_workers(&self) {
        let sessions = self.sessions.lock().unwrap().clone();
        for s in sessions {
            s.join_worker();
        }
    }
}

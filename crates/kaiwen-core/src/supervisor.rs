//! Framework-independent connection supervision and termination-gated lease ownership (`GW1.3-B1`).
//!
//! Built strictly on pure `std` (`Arc`, `Mutex`, `Condvar`, `AtomicBool`, `Instant`, `Duration`,
//! `panic::catch_unwind`) with `#![forbid(unsafe_code)]` and zero external runtime crates (`D10`).
//!
//! # Concurrency & Resource Budget
//! - `kaiwen-core::supervisor` does **not** spawn OS threads internally; it never imposes an
//!   unbounded thread-per-connection architecture.
//! - Workers bind to single-ownership, non-`Clone` [`WorkerGuard`] handles (capped at
//!   [`MAX_SUPERVISED_WORKERS_PER_CONNECTION`]) and observe cooperative cancellation through
//!   [`CancellationToken`]. Execution may live on bounded pools, deterministic `std::thread`
//!   test harnesses, or future GW2 async transport adapters.
//! - `std::thread::JoinHandle::join()` has no bounded timeout and dropping a `JoinHandle` does
//!   not stop a thread. This module never claims forced preemption of arbitrary blocking code or
//!   unconditional bounded completion of synchronous blocking cleanup callbacks.
//!
//! # Termination-Gated Lease Ownership
//! A capacity lease held by a supervisor is released **at most once** and **only** when:
//! 1. **ALL** registered worker-termination obligations (`outstanding_workers == 0`) **AND**
//!    **ALL** registered cleanup obligations (`outstanding_cleanups == 0 && unresolved_cleanups == 0`)
//!    have been discharged; **or**
//! 2. An explicitly validated [`ExternalIsolationBoundary`] assumes responsibility via
//!    `confirm_external_isolation_handoff`.
//!
//! # Acyclic Ownership & Lock Discipline
//! - External supervisor handles and [`WorkerGuard`]s hold `Arc<SupervisorInner>`.
//!   `SupervisorInner` never holds supervisor handles or `WorkerGuard`s (zero reference cycles).
//! - Lock hierarchy (`L2` `AdmissionController` -> `L3` `SupervisorInner`): `L3` is always
//!   released **before** calling `AdmissionController::acquire*` or `AdmissionLease::release()`,
//!   and **before** invoking any cleanup callback or blocking on external work.

use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::admission::{AdmissionController, AdmissionLease, PrincipalAdmissionLease};
use crate::error::CoreError;
use crate::identity::{
    ConnectionId, TenantId, VerifiedConnectionContext, VerifiedPrincipalContext,
};
use crate::lifecycle::{
    ConnectionLifecycleStateMachine, ConnectionOutcome, ConnectionState, LifecyclePolicy,
    TerminalReason, TerminationConfirmation,
};

/// Upper bound on supervised workers registered per connection.
pub const MAX_SUPERVISED_WORKERS_PER_CONNECTION: usize = 64;

/// Upper bound on LIFO cleanup callbacks registered per connection.
pub const MAX_CLEANUP_RESOURCES_PER_CONNECTION: usize = 64;

/// Maximum length of an [`ExternalIsolationBoundary`] identifier.
pub const MAX_ISOLATION_BOUNDARY_ID_LENGTH: usize = 64;

type CleanupCallback = Box<dyn FnOnce() -> CleanupOutcome + Send + 'static>;

/// Cooperative cancellation signal shared between a supervisor and its registered workers.
///
/// Signals cooperative shutdown only; never claims forced preemption of blocking OS threads.
#[derive(Clone)]
pub struct CancellationToken {
    flag: Arc<AtomicBool>,
    signal: Arc<(Mutex<bool>, Condvar)>,
}

impl CancellationToken {
    fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            signal: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    /// Return `true` if cooperative cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    /// Block the calling thread until cancellation is requested.
    pub fn wait_cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let (lock, cvar) = &*self.signal;
        if let Ok(mut guard) = lock.lock() {
            while !*guard {
                match cvar.wait(guard) {
                    Ok(next) => guard = next,
                    Err(_) => break,
                }
            }
        }
    }

    /// Block until cancellation is requested or `timeout` elapses.
    ///
    /// Returns `true` if cancellation was observed, `false` if the wait timed out.
    #[must_use]
    pub fn wait_cancelled_timeout(&self, timeout: Duration) -> bool {
        if self.is_cancelled() {
            return true;
        }
        let deadline = Instant::now().checked_add(timeout);
        let (lock, cvar) = &*self.signal;
        if let Ok(mut guard) = lock.lock() {
            while !*guard {
                if let Some(dl) = deadline {
                    let remaining = dl.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return false;
                    }
                    match cvar.wait_timeout(guard, remaining) {
                        Ok((next, _)) => guard = next,
                        Err(_) => return self.is_cancelled(),
                    }
                } else {
                    match cvar.wait(guard) {
                        Ok(next) => guard = next,
                        Err(_) => return self.is_cancelled(),
                    }
                }
            }
            return true;
        }
        self.is_cancelled()
    }

    fn cancel(&self) {
        self.flag.store(true, Ordering::Release);
        let (lock, cvar) = &*self.signal;
        if let Ok(mut guard) = lock.lock() {
            *guard = true;
            cvar.notify_all();
        }
    }
}

impl fmt::Debug for CancellationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellationToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

/// Terminal exit classification reported by a supervised worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WorkerExitStatus {
    /// Worker completed its work normally.
    Normal,
    /// Worker exited cleanly in response to cooperative cancellation.
    Cancelled,
    /// Worker encountered an application or transport error, or dropped its [`WorkerGuard`]
    /// without explicit completion while not unwinding.
    Failed,
    /// Worker unwound/panicked while holding its [`WorkerGuard`].
    Panicked,
}

/// Explicit classification returned by a registered LIFO cleanup callback.
///
/// Distinguishes callback success/error from verified resource termination so capacity leases
/// are never released prematurely when an external resource remains unresolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CleanupOutcome {
    /// Cleanup succeeded and confirmed the owned resource is terminated/released.
    ConfirmedClean,
    /// Cleanup returned an error, but resource termination was independently verified
    /// (records `Failed`/`CleanupFailed` outcome while discharging the resource obligation).
    FailedButResourceVerified,
    /// Cleanup returned an error and resource termination remains unresolved
    /// (retains capacity lease unless an explicit external isolation boundary assumes ownership).
    FailedResourceUnresolved,
}

/// Validated identifier for an external isolation boundary assuming responsibility for
/// unresolved resources (for example, an external process reaper or host isolation boundary).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ExternalIsolationBoundary {
    id: String,
}

impl ExternalIsolationBoundary {
    /// Construct a validated [`ExternalIsolationBoundary`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if `boundary_id` is empty, exceeds
    /// [`MAX_ISOLATION_BOUNDARY_ID_LENGTH`], or contains non-ASCII/control characters.
    pub fn new(boundary_id: &str) -> Result<Self, CoreError> {
        if boundary_id.is_empty() || boundary_id.len() > MAX_ISOLATION_BOUNDARY_ID_LENGTH {
            return Err(CoreError::ConnectionLifecycle {
                reason: "external isolation boundary_id must be 1..=64 ASCII characters",
            });
        }
        if !boundary_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err(CoreError::ConnectionLifecycle {
                reason: "external isolation boundary_id contains invalid characters",
            });
        }
        Ok(Self {
            id: boundary_id.to_owned(),
        })
    }

    /// Return the canonical boundary identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.id
    }
}

impl fmt::Debug for ExternalIsolationBoundary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalIsolationBoundary")
            .field("id", &self.id)
            .finish()
    }
}

/// Execution phase of a supervisor's LIFO cleanup sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CleanupPhase {
    /// Teardown cleanup has not yet started.
    NotStarted,
    /// Single-flight teardown cleanup is currently running.
    InProgress,
    /// Single-flight teardown cleanup has finished.
    Completed,
}

/// Live resource and obligation accounting snapshot for a supervised connection.
///
/// Separate from historical immutable [`ConnectionOutcome`]: if a late worker exits after a
/// `Failed`/`Timeout` outcome was recorded, this snapshot updates truthfully without rewriting
/// historical terminal state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceAccountingSnapshot {
    /// Total workers registered with this supervisor.
    pub registered_workers: usize,
    /// Workers that have reported completion.
    pub completed_workers: usize,
    /// Workers still running or not yet confirmed exited.
    pub outstanding_workers: usize,
    /// Workers that exited with `Failed` or `Panicked`.
    pub failed_workers: usize,
    /// Total LIFO cleanup callbacks registered.
    pub registered_cleanups: usize,
    /// Cleanup callbacks that finished executing.
    pub completed_cleanups: usize,
    /// Cleanup callbacks not yet finished (pending or currently executing).
    pub outstanding_cleanups: usize,
    /// Cleanup obligations that failed unresolved, panicked, or were skipped after timeout.
    pub unresolved_cleanups: usize,
    /// Execution phase of the LIFO cleanup sequence.
    pub cleanup_phase: CleanupPhase,
    /// Whether an explicit external isolation boundary assumed unresolved obligations.
    pub external_isolation_confirmed: bool,
    /// Whether the capacity lease is currently still held active.
    pub lease_active: bool,
    /// Whether the capacity lease has been confirmed released at most once.
    pub lease_released: bool,
}

enum ManagedLease {
    Call(AdmissionLease),
    Principal(PrincipalAdmissionLease),
}

impl ManagedLease {
    fn release(&self) -> Result<bool, CoreError> {
        match self {
            Self::Call(lease) => lease.release(),
            Self::Principal(lease) => lease.release(),
        }
    }

    fn is_active(&self) -> bool {
        match self {
            Self::Call(lease) => lease.is_active(),
            Self::Principal(lease) => lease.is_active(),
        }
    }
}

struct SupervisorState {
    lifecycle: ConnectionLifecycleStateMachine,
    lease: Option<ManagedLease>,
    lease_released: bool,
    registered_workers: usize,
    completed_workers: usize,
    outstanding_workers: usize,
    failed_workers: usize,
    cleanups: Vec<CleanupCallback>,
    registered_cleanups: usize,
    completed_cleanups: usize,
    outstanding_cleanups: usize,
    unresolved_cleanups: usize,
    cleanup_phase: CleanupPhase,
    external_isolation_confirmed: bool,
}

impl SupervisorState {
    fn new(lifecycle: ConnectionLifecycleStateMachine, lease: Option<ManagedLease>) -> Self {
        Self {
            lifecycle,
            lease,
            lease_released: false,
            registered_workers: 0,
            completed_workers: 0,
            outstanding_workers: 0,
            failed_workers: 0,
            cleanups: Vec::new(),
            registered_cleanups: 0,
            completed_cleanups: 0,
            outstanding_cleanups: 0,
            unresolved_cleanups: 0,
            cleanup_phase: CleanupPhase::NotStarted,
            external_isolation_confirmed: false,
        }
    }

    fn resources_confirmed_clean(&self) -> bool {
        self.outstanding_workers == 0
            && self.cleanup_phase == CleanupPhase::Completed
            && self.outstanding_cleanups == 0
            && self.unresolved_cleanups == 0
    }

    fn can_release_lease(&self) -> bool {
        self.external_isolation_confirmed || self.resources_confirmed_clean()
    }

    fn accounting_snapshot(&self) -> ResourceAccountingSnapshot {
        let lease_active = self.lease.as_ref().is_some_and(ManagedLease::is_active);
        ResourceAccountingSnapshot {
            registered_workers: self.registered_workers,
            completed_workers: self.completed_workers,
            outstanding_workers: self.outstanding_workers,
            failed_workers: self.failed_workers,
            registered_cleanups: self.registered_cleanups,
            completed_cleanups: self.completed_cleanups,
            outstanding_cleanups: self.outstanding_cleanups,
            unresolved_cleanups: self.unresolved_cleanups,
            cleanup_phase: self.cleanup_phase,
            external_isolation_confirmed: self.external_isolation_confirmed,
            lease_active,
            lease_released: self.lease_released,
        }
    }
}

struct SupervisorInner {
    policy: LifecyclePolicy,
    cancellation: CancellationToken,
    state: Mutex<SupervisorState>,
    condvar: Condvar,
}

impl SupervisorInner {
    fn new(
        policy: LifecyclePolicy,
        lifecycle: ConnectionLifecycleStateMachine,
        lease: Option<ManagedLease>,
    ) -> Self {
        Self {
            policy,
            cancellation: CancellationToken::new(),
            state: Mutex::new(SupervisorState::new(lifecycle, lease)),
            condvar: Condvar::new(),
        }
    }

    /// Release a lease taken out of `SupervisorState` while `L3` is NOT held, preserving the
    /// strict `L2 -> L3` lock hierarchy (never acquiring `L2` while holding `L3`).
    fn release_lease_outside_lock(&self, lease: ManagedLease) -> Result<bool, CoreError> {
        match lease.release() {
            Ok(released) => {
                if let Ok(mut guard) = self.state.lock() {
                    guard.lease_released = true;
                    self.condvar.notify_all();
                }
                Ok(released)
            }
            Err(err) => {
                // Fail closed: restore lease into state if L3 is still unpoisoned so accounting
                // accurately reflects that release did not succeed.
                if let Ok(mut guard) = self.state.lock() {
                    guard.lease = Some(lease);
                    self.condvar.notify_all();
                }
                Err(err)
            }
        }
    }

    fn record_worker_exit(&self, status: WorkerExitStatus) -> Result<(), CoreError> {
        let should_cancel_siblings = matches!(
            status,
            WorkerExitStatus::Failed | WorkerExitStatus::Panicked
        );

        let lease_to_release = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::ConnectionLifecycle {
                    reason: "supervisor state lock is poisoned",
                })?;

            guard.completed_workers = guard.completed_workers.saturating_add(1);
            guard.outstanding_workers = guard.outstanding_workers.saturating_sub(1);
            if should_cancel_siblings {
                guard.failed_workers = guard.failed_workers.saturating_add(1);
            }

            // Wake any teardown or observer waiting on worker completion.
            self.condvar.notify_all();

            // Late-exit lease release: ONLY if teardown already concluded and ALL cleanup
            // obligations are discharged (never if cleanup is still running or unresolved!).
            if guard.can_release_lease() && !guard.lease_released {
                guard.lease.take()
            } else {
                None
            }
        };

        if should_cancel_siblings {
            self.cancellation.cancel();
        }

        if let Some(lease) = lease_to_release {
            let _ = self.release_lease_outside_lock(lease)?;
        }

        Ok(())
    }

    fn register_cleanup(&self, callback: CleanupCallback) -> Result<(), CoreError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::ConnectionLifecycle {
                reason: "supervisor state lock is poisoned",
            })?;

        let state = guard.lifecycle.state();
        if !matches!(state, ConnectionState::Admitted | ConnectionState::Active) {
            return Err(CoreError::ConnectionLifecycle {
                reason: "cleanup resources can only be registered in ADMITTED or ACTIVE state",
            });
        }
        if guard.registered_cleanups >= MAX_CLEANUP_RESOURCES_PER_CONNECTION {
            return Err(CoreError::ConnectionLifecycle {
                reason: "maximum cleanup resources per connection exceeded",
            });
        }

        guard.cleanups.push(callback);
        guard.registered_cleanups += 1;
        guard.outstanding_cleanups += 1;
        Ok(())
    }

    fn start_workers(self: &Arc<Self>, count: usize) -> Result<Vec<WorkerGuard>, CoreError> {
        if count == 0 || count > MAX_SUPERVISED_WORKERS_PER_CONNECTION {
            return Err(CoreError::ConnectionLifecycle {
                reason: "worker count must be between 1 and MAX_SUPERVISED_WORKERS_PER_CONNECTION",
            });
        }

        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::ConnectionLifecycle {
                reason: "supervisor state lock is poisoned",
            })?;

        if guard.lifecycle.state() != ConnectionState::Admitted {
            return Err(CoreError::InvalidConnectionTransition {
                from: guard.lifecycle.state().as_str(),
                to: ConnectionState::Active.as_str(),
            });
        }

        guard.lifecycle.transition(ConnectionState::Active)?;
        guard.registered_workers = count;
        guard.outstanding_workers = count;

        let mut handles = Vec::with_capacity(count);
        for worker_index in 0..count {
            handles.push(WorkerGuard {
                worker_index,
                inner: Arc::clone(self),
                finished: false,
            });
        }
        Ok(handles)
    }

    fn close(&self, reason: TerminalReason) -> Result<ConnectionOutcome, CoreError> {
        enum CloseAction {
            ReturnExisting(ConnectionOutcome),
            WaitForInFlight,
            ExecuteTeardown(Vec<CleanupCallback>),
        }

        let action = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::ConnectionLifecycle {
                    reason: "supervisor state lock is poisoned",
                })?;

            if let Some(outcome) = guard.lifecycle.outcome() {
                CloseAction::ReturnExisting(outcome.clone())
            } else {
                match guard.lifecycle.state() {
                    ConnectionState::New | ConnectionState::Authenticating => {
                        let effective_reason = if reason == TerminalReason::Normal {
                            TerminalReason::Cancelled
                        } else {
                            reason
                        };
                        let outcome = guard
                            .lifecycle
                            .terminate(
                                ConnectionState::Rejected,
                                effective_reason,
                                TerminationConfirmation::NotApplicable,
                            )?
                            .clone();
                        self.condvar.notify_all();
                        CloseAction::ReturnExisting(outcome)
                    }
                    ConnectionState::Closing => CloseAction::WaitForInFlight,
                    ConnectionState::Admitted | ConnectionState::Active => {
                        guard.lifecycle.transition(ConnectionState::Closing)?;
                        guard.cleanup_phase = CleanupPhase::InProgress;
                        let cleanups = std::mem::take(&mut guard.cleanups);
                        CloseAction::ExecuteTeardown(cleanups)
                    }
                    ConnectionState::Closed
                    | ConnectionState::Failed
                    | ConnectionState::Rejected => {
                        return Err(CoreError::ConnectionLifecycle {
                            reason: "terminal state missing ConnectionOutcome",
                        });
                    }
                }
            }
        };

        match action {
            CloseAction::ReturnExisting(outcome) => Ok(outcome),
            CloseAction::WaitForInFlight => self.wait_closed(),
            CloseAction::ExecuteTeardown(cleanups) => self.execute_teardown(reason, cleanups),
        }
    }

    fn execute_teardown(
        &self,
        requested_reason: TerminalReason,
        cleanups: Vec<CleanupCallback>,
    ) -> Result<ConnectionOutcome, CoreError> {
        let deadline = Instant::now().checked_add(self.policy.cleanup_timeout());

        // 1. Request cooperative cancellation outside all locks.
        self.cancellation.cancel();

        // 2. Bounded observation wait for cooperative worker completion.
        let workers_timed_out = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::ConnectionLifecycle {
                    reason: "supervisor state lock is poisoned",
                })?;
            while guard.outstanding_workers > 0 {
                if let Some(dl) = deadline {
                    let remaining = dl.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    guard = self
                        .condvar
                        .wait_timeout(guard, remaining)
                        .map_err(|_| CoreError::ConnectionLifecycle {
                            reason: "supervisor state lock is poisoned",
                        })?
                        .0;
                } else {
                    guard =
                        self.condvar
                            .wait(guard)
                            .map_err(|_| CoreError::ConnectionLifecycle {
                                reason: "supervisor state lock is poisoned",
                            })?;
                }
            }
            guard.outstanding_workers > 0
        };

        // 3. Execute LIFO cleanup callbacks strictly outside all internal locks.
        let (cleanup_failed, cleanup_timed_out) = self.run_lifo_cleanups(cleanups, deadline)?;

        // 4. Mark cleanup completed and extract lease BEFORE finalizing terminal outcome
        //    (P1-3: never record Closed/ConfirmedClean if L2 lease release fails closed!).
        let lease_to_release = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::ConnectionLifecycle {
                    reason: "supervisor state lock is poisoned",
                })?;
            guard.cleanup_phase = CleanupPhase::Completed;
            if guard.can_release_lease() && !guard.lease_released {
                guard.lease.take()
            } else {
                None
            }
        };

        // 5. Release capacity lease outside L3 (prevents L3 -> L2 lock inversion).
        let lease_release_error = match lease_to_release {
            Some(lease) => self.release_lease_outside_lock(lease).err(),
            None => None,
        };

        // 6. Finalize immutable terminal outcome under L3 and wake single-flight waiters.
        //    P1-2: pass `resources_confirmed_clean` (NOT `external_isolation_confirmed`) so
        //    external handoff releases capacity without falsely recording ConfirmedClean.
        let outcome = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::ConnectionLifecycle {
                    reason: "supervisor state lock is poisoned",
                })?;
            let resources_clean =
                guard.resources_confirmed_clean() && lease_release_error.is_none();
            let (terminal_state, final_reason, confirmation) = classify_terminal_outcome(
                resources_clean,
                cleanup_failed || lease_release_error.is_some(),
                workers_timed_out || cleanup_timed_out,
                guard.failed_workers,
                requested_reason,
            );
            let outcome = guard
                .lifecycle
                .terminate(terminal_state, final_reason, confirmation)?
                .clone();
            self.condvar.notify_all();
            outcome
        };

        if let Some(err) = lease_release_error {
            return Err(err);
        }

        Ok(outcome)
    }

    fn run_lifo_cleanups(
        &self,
        cleanups: Vec<CleanupCallback>,
        deadline: Option<Instant>,
    ) -> Result<(bool, bool), CoreError> {
        let mut cleanup_failed = false;
        let mut cleanup_timed_out = false;
        let mut remaining_callbacks = cleanups.len();

        for callback in cleanups.into_iter().rev() {
            if deadline.is_some_and(|dl| Instant::now() >= dl) {
                cleanup_timed_out = true;
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|_| CoreError::ConnectionLifecycle {
                        reason: "supervisor state lock is poisoned",
                    })?;
                guard.unresolved_cleanups = guard
                    .unresolved_cleanups
                    .saturating_add(remaining_callbacks);
                break;
            }

            remaining_callbacks -= 1;

            let cb_result = catch_unwind(AssertUnwindSafe(callback));
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::ConnectionLifecycle {
                    reason: "supervisor state lock is poisoned",
                })?;
            guard.completed_cleanups = guard.completed_cleanups.saturating_add(1);
            guard.outstanding_cleanups = guard.outstanding_cleanups.saturating_sub(1);

            match cb_result {
                Ok(CleanupOutcome::ConfirmedClean) => {}
                Ok(CleanupOutcome::FailedButResourceVerified) => {
                    cleanup_failed = true;
                }
                Ok(CleanupOutcome::FailedResourceUnresolved) | Err(_) => {
                    cleanup_failed = true;
                    guard.unresolved_cleanups = guard.unresolved_cleanups.saturating_add(1);
                }
            }
        }

        Ok((cleanup_failed, cleanup_timed_out))
    }

    fn wait_closed(&self) -> Result<ConnectionOutcome, CoreError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::ConnectionLifecycle {
                reason: "supervisor state lock is poisoned",
            })?;
        while !guard.lifecycle.is_terminal() {
            guard = self
                .condvar
                .wait(guard)
                .map_err(|_| CoreError::ConnectionLifecycle {
                    reason: "supervisor state lock is poisoned",
                })?;
        }
        guard
            .lifecycle
            .outcome()
            .cloned()
            .ok_or(CoreError::ConnectionLifecycle {
                reason: "terminal state missing ConnectionOutcome",
            })
    }

    fn wait_closed_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Option<ConnectionOutcome>, CoreError> {
        let deadline = Instant::now().checked_add(timeout);
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::ConnectionLifecycle {
                reason: "supervisor state lock is poisoned",
            })?;
        while !guard.lifecycle.is_terminal() {
            if let Some(dl) = deadline {
                let remaining = dl.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(None);
                }
                guard = self
                    .condvar
                    .wait_timeout(guard, remaining)
                    .map_err(|_| CoreError::ConnectionLifecycle {
                        reason: "supervisor state lock is poisoned",
                    })?
                    .0;
            } else {
                guard = self
                    .condvar
                    .wait(guard)
                    .map_err(|_| CoreError::ConnectionLifecycle {
                        reason: "supervisor state lock is poisoned",
                    })?;
            }
        }
        Ok(guard.lifecycle.outcome().cloned())
    }

    fn confirm_external_isolation_handoff(
        &self,
        _boundary: &ExternalIsolationBoundary,
    ) -> Result<bool, CoreError> {
        let lease_to_release = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::ConnectionLifecycle {
                    reason: "supervisor state lock is poisoned",
                })?;
            let state = guard.lifecycle.state();
            if !matches!(state, ConnectionState::Closing | ConnectionState::Failed) {
                return Err(CoreError::ConnectionLifecycle {
                    reason:
                        "external isolation handoff is only valid during CLOSING or FAILED state",
                });
            }
            guard.external_isolation_confirmed = true;
            if guard.lease_released {
                None
            } else {
                guard.lease.take()
            }
        };

        if let Some(lease) = lease_to_release {
            self.release_lease_outside_lock(lease)
        } else {
            Ok(false)
        }
    }

    fn state(&self) -> Result<ConnectionState, CoreError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::ConnectionLifecycle {
                reason: "supervisor state lock is poisoned",
            })?;
        Ok(guard.lifecycle.state())
    }

    fn outcome(&self) -> Result<Option<ConnectionOutcome>, CoreError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::ConnectionLifecycle {
                reason: "supervisor state lock is poisoned",
            })?;
        Ok(guard.lifecycle.outcome().cloned())
    }

    fn accounting(&self) -> Result<ResourceAccountingSnapshot, CoreError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::ConnectionLifecycle {
                reason: "supervisor state lock is poisoned",
            })?;
        Ok(guard.accounting_snapshot())
    }
}

/// Single-ownership completion guard for one supervised worker.
///
/// Intentionally does **not** implement `Clone`. Holds an `Arc<SupervisorInner>` so dropping
/// the external supervisor handle while a worker is still live never prematurely drops or
/// releases the capacity lease.
pub struct WorkerGuard {
    worker_index: usize,
    inner: Arc<SupervisorInner>,
    finished: bool,
}

impl WorkerGuard {
    /// Zero-based index of this worker within its connection supervisor.
    #[must_use]
    pub const fn worker_index(&self) -> usize {
        self.worker_index
    }

    /// Cooperative cancellation token shared with sibling workers and the supervisor.
    #[must_use]
    pub fn cancellation_token(&self) -> CancellationToken {
        self.inner.cancellation.clone()
    }

    /// Explicitly report worker completion and discharge this worker's termination obligation.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] or [`CoreError::AdmissionStatePoisoned`] if
    /// internal supervisor or admission locks are poisoned.
    pub fn finish(mut self, status: WorkerExitStatus) -> Result<(), CoreError> {
        self.finished = true;
        self.inner.record_worker_exit(status)
    }
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.finished = true;
            let status = if std::thread::panicking() {
                WorkerExitStatus::Panicked
            } else {
                WorkerExitStatus::Failed
            };
            // Never panic inside Drop.
            let _ = self.inner.record_worker_exit(status);
        }
    }
}

impl fmt::Debug for WorkerGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerGuard")
            .field("worker_index", &self.worker_index)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

/// Framework-independent supervisor for a verified call-scoped connection (`GW1.3-B1`).
///
/// # Caller Retention Contract for Unresolved Cleanups
/// While workers are running, live [`WorkerGuard`] handles keep the underlying `SupervisorInner`
/// and capacity lease alive even if this handle is dropped. Once `outstanding_workers == 0` and
/// no teardown is in progress, if `unresolved_cleanups > 0`, callers (such as
/// `InstanceDrainCoordinator` in `GW1.3-B2`) MUST retain this supervisor handle until an
/// [`ExternalIsolationBoundary`] handoff occurs so `AdmissionLease::drop()` does not release the
/// unresolved slot prematurely.
pub struct ConnectionSupervisor {
    context: VerifiedConnectionContext,
    inner: Arc<SupervisorInner>,
}

impl ConnectionSupervisor {
    /// Create a new supervisor in [`ConnectionState::New`].
    #[must_use]
    pub fn new(context: VerifiedConnectionContext, policy: LifecyclePolicy) -> Self {
        Self {
            context,
            inner: Arc::new(SupervisorInner::new(
                policy,
                ConnectionLifecycleStateMachine::new(),
                None,
            )),
        }
    }

    /// Construct a supervisor already in [`ConnectionState::Admitted`] owning `lease`.
    ///
    /// Intended for atomic coordinator-owned admission transactions (`GW1.3-B2`).
    #[must_use]
    pub fn from_admitted_lease(lease: AdmissionLease, policy: LifecyclePolicy) -> Self {
        let context = lease.context().clone();
        let mut sm = ConnectionLifecycleStateMachine::new();
        let _ = sm.transition(ConnectionState::Authenticating);
        let _ = sm.transition(ConnectionState::Admitted);
        Self {
            context,
            inner: Arc::new(SupervisorInner::new(
                policy,
                sm,
                Some(ManagedLease::Call(lease)),
            )),
        }
    }

    /// Canonical connection identifier.
    #[must_use]
    pub fn connection_id(&self) -> &ConnectionId {
        self.context.connection_id()
    }

    /// Canonical tenant identifier.
    #[must_use]
    pub fn tenant_id(&self) -> &TenantId {
        self.context.tenant_id()
    }

    /// Configured lifecycle policy.
    #[must_use]
    pub fn policy(&self) -> LifecyclePolicy {
        self.inner.policy
    }

    /// Cooperative cancellation token for this connection.
    #[must_use]
    pub fn cancellation_token(&self) -> CancellationToken {
        self.inner.cancellation.clone()
    }

    /// Transition `NEW -> AUTHENTICATING` and acquire an [`AdmissionLease`] from `controller`.
    ///
    /// `L3` is released before acquiring `L2` (`controller.acquire`), preserving strict lock
    /// ordering. Returns `Ok(true)` if admitted, `Ok(false)` if rejected due to capacity or
    /// duplicate `connection_id`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidConnectionTransition`] if not in `NEW`, or
    /// [`CoreError::AdmissionStatePoisoned`] / [`CoreError::ConnectionLifecycle`] on lock poison.
    pub fn admit(&self, controller: &AdmissionController) -> Result<bool, CoreError> {
        {
            let mut guard =
                self.inner
                    .state
                    .lock()
                    .map_err(|_| CoreError::ConnectionLifecycle {
                        reason: "supervisor state lock is poisoned",
                    })?;
            if guard.lifecycle.state() != ConnectionState::New {
                return Err(CoreError::InvalidConnectionTransition {
                    from: guard.lifecycle.state().as_str(),
                    to: ConnectionState::Authenticating.as_str(),
                });
            }
            guard
                .lifecycle
                .transition(ConnectionState::Authenticating)?;
        }

        // Acquire L2 strictly outside L3.
        let acquire_result = controller.acquire(self.context.clone());

        // P1-1: Verify state is still AUTHENTICATING before storing lease; if close() raced and
        // moved state to REJECTED, keep lease out of state, drop L3 first, and release outside L3.
        let mut raced_lease: Option<AdmissionLease> = None;
        let outcome = {
            let mut guard =
                self.inner
                    .state
                    .lock()
                    .map_err(|_| CoreError::ConnectionLifecycle {
                        reason: "supervisor state lock is poisoned",
                    })?;

            match acquire_result {
                Ok(lease) => {
                    if guard.lifecycle.state() == ConnectionState::Authenticating {
                        guard.lifecycle.transition(ConnectionState::Admitted)?;
                        guard.lease = Some(ManagedLease::Call(lease));
                        Ok(true)
                    } else {
                        raced_lease = Some(lease);
                        Ok(false)
                    }
                }
                Err(
                    CoreError::DuplicateConnectionAdmission
                    | CoreError::GlobalCapacityExceeded { .. }
                    | CoreError::TenantCapacityExceeded { .. },
                ) => {
                    if guard.lifecycle.state() == ConnectionState::Authenticating {
                        guard.lifecycle.terminate(
                            ConnectionState::Rejected,
                            TerminalReason::AdmissionRejected,
                            TerminationConfirmation::NotApplicable,
                        )?;
                        self.inner.condvar.notify_all();
                    }
                    Ok(false)
                }
                Err(err) => {
                    if guard.lifecycle.state() == ConnectionState::Authenticating {
                        let _ = guard.lifecycle.terminate(
                            ConnectionState::Rejected,
                            TerminalReason::StartupFailed,
                            TerminationConfirmation::UnverifiedOrUnresolved,
                        );
                        self.inner.condvar.notify_all();
                    }
                    Err(err)
                }
            }
        };

        if let Some(lease) = raced_lease {
            let _ = lease.release()?;
        }

        outcome
    }

    /// Register a LIFO cleanup callback owned by this connection (`ADMITTED` or `ACTIVE` only).
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if not in `ADMITTED`/`ACTIVE`, capacity
    /// exceeds [`MAX_CLEANUP_RESOURCES_PER_CONNECTION`], or lock is poisoned.
    pub fn register_cleanup<F>(&self, callback: F) -> Result<(), CoreError>
    where
        F: FnOnce() -> CleanupOutcome + Send + 'static,
    {
        self.inner.register_cleanup(Box::new(callback))
    }

    /// Transition `ADMITTED -> ACTIVE` and issue `count` single-ownership [`WorkerGuard`] handles.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidConnectionTransition`] if not `ADMITTED`, or
    /// [`CoreError::ConnectionLifecycle`] if `count` is out of bounds or lock is poisoned.
    pub fn start_workers(&self, count: usize) -> Result<Vec<WorkerGuard>, CoreError> {
        self.inner.start_workers(count)
    }

    /// Idempotently close this connection, request cooperative worker cancellation, run LIFO
    /// cleanup, and release the capacity lease only if all worker and cleanup obligations are
    /// discharged.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] or [`CoreError::AdmissionStatePoisoned`] if
    /// supervisor or admission locks are poisoned.
    pub fn close(&self, reason: TerminalReason) -> Result<ConnectionOutcome, CoreError> {
        self.inner.close(reason)
    }

    /// Block until this connection reaches a terminal state and return its immutable outcome.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if the supervisor lock is poisoned.
    pub fn wait_closed(&self) -> Result<ConnectionOutcome, CoreError> {
        self.inner.wait_closed()
    }

    /// Bounded observation wait for terminal completion without modifying state or detaching
    /// threads. Returns `Ok(None)` if teardown is still in progress when `timeout` expires.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if the supervisor lock is poisoned.
    pub fn wait_closed_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Option<ConnectionOutcome>, CoreError> {
        self.inner.wait_closed_timeout(timeout)
    }

    /// Explicitly hand off unresolved obligations to a validated external isolation boundary and
    /// release the retained lease at most once, without rewriting historical [`ConnectionOutcome`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if not in `CLOSING`/`FAILED` or lock poisoned,
    /// or [`CoreError::AdmissionStatePoisoned`] if admission release fails.
    pub fn confirm_external_isolation_handoff(
        &self,
        boundary: &ExternalIsolationBoundary,
    ) -> Result<bool, CoreError> {
        self.inner.confirm_external_isolation_handoff(boundary)
    }

    /// Current lifecycle state.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if the supervisor lock is poisoned.
    pub fn state(&self) -> Result<ConnectionState, CoreError> {
        self.inner.state()
    }

    /// Immutable terminal outcome, if reached.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if the supervisor lock is poisoned.
    pub fn outcome(&self) -> Result<Option<ConnectionOutcome>, CoreError> {
        self.inner.outcome()
    }

    /// Live resource and obligation accounting snapshot.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if the supervisor lock is poisoned.
    pub fn accounting(&self) -> Result<ResourceAccountingSnapshot, CoreError> {
        self.inner.accounting()
    }
}

impl fmt::Debug for ConnectionSupervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.inner.state() {
            Ok(state) => f
                .debug_struct("ConnectionSupervisor")
                .field("state", &state.as_str())
                .finish_non_exhaustive(),
            Err(_) => f
                .debug_struct("ConnectionSupervisor")
                .field("poisoned", &true)
                .finish_non_exhaustive(),
        }
    }
}

/// Framework-independent supervisor for a verified non-call principal connection (`GW1.3-B1`).
///
/// See [`ConnectionSupervisor`] for the caller retention contract when `unresolved_cleanups > 0`.
pub struct PrincipalConnectionSupervisor {
    context: VerifiedPrincipalContext,
    inner: Arc<SupervisorInner>,
}

impl PrincipalConnectionSupervisor {
    /// Create a new principal supervisor in [`ConnectionState::New`].
    #[must_use]
    pub fn new(context: VerifiedPrincipalContext, policy: LifecyclePolicy) -> Self {
        Self {
            context,
            inner: Arc::new(SupervisorInner::new(
                policy,
                ConnectionLifecycleStateMachine::new(),
                None,
            )),
        }
    }

    /// Construct a principal supervisor already in [`ConnectionState::Admitted`] owning `lease`.
    #[must_use]
    pub fn from_admitted_lease(lease: PrincipalAdmissionLease, policy: LifecyclePolicy) -> Self {
        let context = lease.context().clone();
        let mut sm = ConnectionLifecycleStateMachine::new();
        let _ = sm.transition(ConnectionState::Authenticating);
        let _ = sm.transition(ConnectionState::Admitted);
        Self {
            context,
            inner: Arc::new(SupervisorInner::new(
                policy,
                sm,
                Some(ManagedLease::Principal(lease)),
            )),
        }
    }

    /// Canonical connection identifier.
    #[must_use]
    pub fn connection_id(&self) -> &ConnectionId {
        self.context.connection_id()
    }

    /// Canonical tenant identifier.
    #[must_use]
    pub fn tenant_id(&self) -> &TenantId {
        self.context.tenant_id()
    }

    /// Configured lifecycle policy.
    #[must_use]
    pub fn policy(&self) -> LifecyclePolicy {
        self.inner.policy
    }

    /// Cooperative cancellation token for this principal connection.
    #[must_use]
    pub fn cancellation_token(&self) -> CancellationToken {
        self.inner.cancellation.clone()
    }

    /// Transition `NEW -> AUTHENTICATING` and acquire a [`PrincipalAdmissionLease`] from
    /// `controller` (outside `L3`).
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidConnectionTransition`] if not `NEW`, or
    /// [`CoreError::AdmissionStatePoisoned`] / [`CoreError::ConnectionLifecycle`] on lock poison.
    pub fn admit(&self, controller: &AdmissionController) -> Result<bool, CoreError> {
        {
            let mut guard =
                self.inner
                    .state
                    .lock()
                    .map_err(|_| CoreError::ConnectionLifecycle {
                        reason: "supervisor state lock is poisoned",
                    })?;
            if guard.lifecycle.state() != ConnectionState::New {
                return Err(CoreError::InvalidConnectionTransition {
                    from: guard.lifecycle.state().as_str(),
                    to: ConnectionState::Authenticating.as_str(),
                });
            }
            guard
                .lifecycle
                .transition(ConnectionState::Authenticating)?;
        }

        let acquire_result = controller.acquire_principal(self.context.clone());

        let mut raced_lease: Option<PrincipalAdmissionLease> = None;
        let outcome = {
            let mut guard =
                self.inner
                    .state
                    .lock()
                    .map_err(|_| CoreError::ConnectionLifecycle {
                        reason: "supervisor state lock is poisoned",
                    })?;

            match acquire_result {
                Ok(lease) => {
                    if guard.lifecycle.state() == ConnectionState::Authenticating {
                        guard.lifecycle.transition(ConnectionState::Admitted)?;
                        guard.lease = Some(ManagedLease::Principal(lease));
                        Ok(true)
                    } else {
                        raced_lease = Some(lease);
                        Ok(false)
                    }
                }
                Err(
                    CoreError::DuplicateConnectionAdmission
                    | CoreError::GlobalCapacityExceeded { .. }
                    | CoreError::TenantCapacityExceeded { .. },
                ) => {
                    if guard.lifecycle.state() == ConnectionState::Authenticating {
                        guard.lifecycle.terminate(
                            ConnectionState::Rejected,
                            TerminalReason::AdmissionRejected,
                            TerminationConfirmation::NotApplicable,
                        )?;
                        self.inner.condvar.notify_all();
                    }
                    Ok(false)
                }
                Err(err) => {
                    if guard.lifecycle.state() == ConnectionState::Authenticating {
                        let _ = guard.lifecycle.terminate(
                            ConnectionState::Rejected,
                            TerminalReason::StartupFailed,
                            TerminationConfirmation::UnverifiedOrUnresolved,
                        );
                        self.inner.condvar.notify_all();
                    }
                    Err(err)
                }
            }
        };

        if let Some(lease) = raced_lease {
            let _ = lease.release()?;
        }

        outcome
    }

    /// Register a LIFO cleanup callback (`ADMITTED` or `ACTIVE` only).
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if invalid state, limit exceeded, or poisoned.
    pub fn register_cleanup<F>(&self, callback: F) -> Result<(), CoreError>
    where
        F: FnOnce() -> CleanupOutcome + Send + 'static,
    {
        self.inner.register_cleanup(Box::new(callback))
    }

    /// Transition `ADMITTED -> ACTIVE` and issue `count` single-ownership [`WorkerGuard`] handles.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidConnectionTransition`] or [`CoreError::ConnectionLifecycle`].
    pub fn start_workers(&self, count: usize) -> Result<Vec<WorkerGuard>, CoreError> {
        self.inner.start_workers(count)
    }

    /// Idempotently close this principal connection.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] or [`CoreError::AdmissionStatePoisoned`].
    pub fn close(&self, reason: TerminalReason) -> Result<ConnectionOutcome, CoreError> {
        self.inner.close(reason)
    }

    /// Block until terminal state and return immutable [`ConnectionOutcome`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if lock is poisoned.
    pub fn wait_closed(&self) -> Result<ConnectionOutcome, CoreError> {
        self.inner.wait_closed()
    }

    /// Bounded observation wait for terminal completion without mutating state.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if lock is poisoned.
    pub fn wait_closed_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Option<ConnectionOutcome>, CoreError> {
        self.inner.wait_closed_timeout(timeout)
    }

    /// Explicitly hand off unresolved obligations to a validated [`ExternalIsolationBoundary`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] or [`CoreError::AdmissionStatePoisoned`].
    pub fn confirm_external_isolation_handoff(
        &self,
        boundary: &ExternalIsolationBoundary,
    ) -> Result<bool, CoreError> {
        self.inner.confirm_external_isolation_handoff(boundary)
    }

    /// Current lifecycle state.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if lock is poisoned.
    pub fn state(&self) -> Result<ConnectionState, CoreError> {
        self.inner.state()
    }

    /// Immutable terminal outcome, if reached.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if lock is poisoned.
    pub fn outcome(&self) -> Result<Option<ConnectionOutcome>, CoreError> {
        self.inner.outcome()
    }

    /// Live resource and obligation accounting snapshot.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if lock is poisoned.
    pub fn accounting(&self) -> Result<ResourceAccountingSnapshot, CoreError> {
        self.inner.accounting()
    }
}

impl fmt::Debug for PrincipalConnectionSupervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.inner.state() {
            Ok(state) => f
                .debug_struct("PrincipalConnectionSupervisor")
                .field("state", &state.as_str())
                .finish_non_exhaustive(),
            Err(_) => f
                .debug_struct("PrincipalConnectionSupervisor")
                .field("poisoned", &true)
                .finish_non_exhaustive(),
        }
    }
}

const fn classify_terminal_outcome(
    all_discharged: bool,
    cleanup_failed: bool,
    timed_out: bool,
    failed_workers: usize,
    requested_reason: TerminalReason,
) -> (ConnectionState, TerminalReason, TerminationConfirmation) {
    let has_failed_workers = failed_workers > 0;
    if all_discharged {
        let (state, reason) = if cleanup_failed {
            (ConnectionState::Failed, TerminalReason::CleanupFailed)
        } else if timed_out {
            (ConnectionState::Failed, TerminalReason::Timeout)
        } else if has_failed_workers {
            (ConnectionState::Failed, TerminalReason::WorkerFailed)
        } else if matches!(
            requested_reason,
            TerminalReason::WorkerFailed
                | TerminalReason::StartupFailed
                | TerminalReason::Timeout
                | TerminalReason::CleanupFailed
        ) {
            (ConnectionState::Failed, requested_reason)
        } else {
            (ConnectionState::Closed, requested_reason)
        };
        (state, reason, TerminationConfirmation::ConfirmedClean)
    } else {
        let reason = if timed_out {
            TerminalReason::Timeout
        } else if cleanup_failed {
            TerminalReason::CleanupFailed
        } else if has_failed_workers {
            TerminalReason::WorkerFailed
        } else {
            requested_reason
        };
        (
            ConnectionState::Failed,
            reason,
            TerminationConfirmation::UnverifiedOrUnresolved,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{
        resolve_verified_connection_context, CallAuthorizationPort, CallId, ConnectionId,
        ProviderAuthenticatorPort, ProviderId, ProviderPrincipal, ScopeSet, TenantCallBinding,
        TenantId, UntrustedConnectionClaims,
    };

    struct StaticAuth;
    impl ProviderAuthenticatorPort for StaticAuth {
        fn authenticate_provider(
            &self,
            _connection_id: &ConnectionId,
            _claims: &UntrustedConnectionClaims,
        ) -> Result<ProviderPrincipal, CoreError> {
            Ok(ProviderPrincipal::new(ProviderId::new("provider-sup")?))
        }
    }

    struct StaticAuthorizer;
    impl CallAuthorizationPort for StaticAuthorizer {
        fn authorize_call(
            &self,
            principal: &ProviderPrincipal,
            _connection_id: &ConnectionId,
            _claims: &UntrustedConnectionClaims,
        ) -> Result<TenantCallBinding, CoreError> {
            Ok(TenantCallBinding::new(
                principal.provider_id().clone(),
                TenantId::new("tenant-poison")?,
                CallId::new("call-poison")?,
                ScopeSet::from_strs(["voice:connect"], "allowed_scopes")?,
                None,
            ))
        }
    }

    fn make_ctx(conn_id: &str) -> VerifiedConnectionContext {
        let claims = UntrustedConnectionClaims::default();
        resolve_verified_connection_context(
            &StaticAuth,
            &StaticAuthorizer,
            ConnectionId::new(conn_id).expect("valid conn"),
            Some(&claims),
        )
        .expect("verified context")
    }

    #[test]
    fn poisoned_supervisor_lock_fails_closed_without_falsely_releasing() {
        let controller = AdmissionController::with_limits(5, 2).expect("limits");
        let supervisor =
            ConnectionSupervisor::new(make_ctx("conn-sup-poison"), LifecyclePolicy::default());
        assert_eq!(supervisor.admit(&controller), Ok(true));

        let inner_clone = Arc::clone(&supervisor.inner);
        let handle = std::thread::spawn(move || {
            let _guard = inner_clone.state.lock().expect("unpoisoned");
            panic!("intentional panic while holding supervisor lock");
        });
        assert!(handle.join().is_err());

        // Every supervisor operation must fail closed.
        assert!(matches!(
            supervisor.state(),
            Err(CoreError::ConnectionLifecycle { .. })
        ));
        assert!(matches!(
            supervisor.accounting(),
            Err(CoreError::ConnectionLifecycle { .. })
        ));
        assert!(matches!(
            supervisor.close(TerminalReason::Normal),
            Err(CoreError::ConnectionLifecycle { .. })
        ));
        assert!(matches!(
            supervisor.wait_closed_timeout(Duration::from_millis(5)),
            Err(CoreError::ConnectionLifecycle { .. })
        ));

        // Lease must still be active in the AdmissionController (never falsely released).
        assert_eq!(
            controller.snapshot().expect("snapshot").active_connections,
            1
        );

        let dbg = format!("{supervisor:?}");
        assert!(dbg.contains("poisoned: true"));
        assert!(!dbg.contains("conn-sup-poison"));
        assert!(!dbg.contains("tenant-poison"));
    }
}

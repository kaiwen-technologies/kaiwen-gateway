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
//! # Termination-Gated Lease Ownership & Durable Unresolved Quarantine (`P1-A` / `P1-C`)
//! A capacity lease held by a supervisor is released **at most once** and **only** when:
//! 1. **ALL** registered worker-termination obligations (`outstanding_workers == 0`) **AND**
//!    **ALL** registered cleanup obligations (`outstanding_cleanups == 0 && unresolved_cleanups == 0`)
//!    have been discharged; **or**
//! 2. A host-controlled [`ExternalIsolationAuthorizer`] explicitly approves an isolation handoff.
//!
//! - **Durable Unresolved Quarantine (`P1-A`):** If the final supervisor handle is dropped while
//!   unresolved worker/cleanup obligations remain (or if `L3` was poisoned), `SupervisorInner::drop`
//!   marks the lease **quarantined** in its owning [`AdmissionController`] instance before
//!   `AdmissionLease::drop` runs. Capacity remains reserved and observable via
//!   `AdmissionController::quarantined_connections()` until released via
//!   [`release_quarantined_connection`] with an approved [`ExternalIsolationAuthorizer`].
//! - **Synchronized Outcome Publication (`P1-C`):** `ConnectionState::Closed` with
//!   `TerminationConfirmation::ConfirmedClean` is published **only after** `L2` lease release has
//!   reached [`LeaseReleaseState::Released`] (never while [`LeaseReleaseState::ReleaseInProgress`]).
//!
//! # Trust Model for External Isolation (`P1-B`)
//! [`ExternalIsolationBoundary`] is a syntactically validated identifier only and confers **no**
//! release authority on its own. Releasing an unresolved or quarantined lease requires passing a
//! host-controlled [`ExternalIsolationAuthorizer`] whose returned [`ExternalIsolationDecision`]
//! matches the exact `connection_id` and `boundary`. Consistent with `GW1.2` identity ports, this
//! prevents accidental authority laundering by arbitrary callers holding a boundary string; a
//! malicious host with full in-process control over the `ExternalIsolationAuthorizer`
//! implementation is outside Rust's type-system guarantee.
//!
//! # Acyclic Ownership & Lock Discipline
//! - External supervisor handles and [`WorkerGuard`]s hold `Arc<SupervisorInner>`.
//!   `SupervisorInner` never holds supervisor handles or `WorkerGuard`s (zero reference cycles).
//! - Lock hierarchy (`L2` `AdmissionController` -> `L3` `SupervisorInner`): `L3` is always
//!   released **before** calling `AdmissionController::acquire*`, `AdmissionLease::release()`,
//!   `ExternalIsolationAuthorizer::authorize_isolation_handoff()`, or any user cleanup callback.

use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[cfg(feature = "experimental-ffi-supervisor")]
use crate::admission::FfiPilotLease;
use crate::admission::{
    AdmissionController, AdmissionLease, LeaseReservationId, PrincipalAdmissionLease,
};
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
    /// (retains capacity lease unless an approved external isolation handoff assumes ownership).
    FailedResourceUnresolved,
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

/// Precise release lifecycle state of the capacity lease owned by a supervisor (`P1-C` / `P1-D`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LeaseReleaseState {
    /// No capacity lease was ever acquired (for example, rejected prior to admission).
    NoneAcquired,
    /// Capacity lease is currently held active inside the supervisor.
    Retained,
    /// Capacity lease has been extracted from `L3` and `L2` `release()` is currently in flight.
    ReleaseInProgress,
    /// `L2` `release()` returned `Ok(true)` for the expected active reservation; release is verified.
    Released,
    /// `L2` `release()` returned `Ok(false)` (stale or mismatched generation; reservation was not
    /// present as expected). Never treated as verified `ConfirmedClean`.
    StaleOrMismatched,
    /// `L2` `release()` returned `Err(_)` (for example, poisoned `AdmissionController`); lease
    /// remains retained.
    ReleaseFailed,
}

/// Syntactically validated identifier for an external isolation boundary.
///
/// **Security note (`P1-B`):** Constructing an `ExternalIsolationBoundary` validates identifier
/// syntax ONLY and confers **zero** authority to release unresolved capacity. Handoffs MUST go
/// through a host-controlled [`ExternalIsolationAuthorizer`].
///
/// ```compile_fail
/// use kaiwen_core::supervisor::{ConnectionSupervisor, ExternalIsolationBoundary};
/// fn forge_handoff(sup: &ConnectionSupervisor) {
///     let forged = ExternalIsolationBoundary::new("forged-reaper").unwrap();
///     let _ = sup.confirm_external_isolation_handoff(&forged);
/// }
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ExternalIsolationBoundary {
    id: String,
}

impl ExternalIsolationBoundary {
    /// Construct a syntactically validated [`ExternalIsolationBoundary`] identifier.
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

/// Read-only context presented to an [`ExternalIsolationAuthorizer`] when evaluating whether an
/// external isolation boundary has verified assumption of unresolved obligations (`P1-B` / `P2`).
pub struct IsolationHandoffRequest<'a> {
    connection_id: &'a ConnectionId,
    tenant_id: &'a TenantId,
    boundary: &'a ExternalIsolationBoundary,
    reservation_id: LeaseReservationId,
    accounting: Option<ResourceAccountingSnapshot>,
}

impl<'a> IsolationHandoffRequest<'a> {
    /// Target connection identifier.
    #[must_use]
    pub const fn connection_id(&self) -> &'a ConnectionId {
        self.connection_id
    }

    /// Target tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &'a TenantId {
        self.tenant_id
    }

    /// Proposed external isolation boundary identifier.
    #[must_use]
    pub const fn boundary(&self) -> &'a ExternalIsolationBoundary {
        self.boundary
    }

    /// Exact opaque reservation identity (controller + generation) bound to this request (`P2`).
    #[must_use]
    pub const fn reservation_id(&self) -> LeaseReservationId {
        self.reservation_id
    }

    /// Live supervisor resource accounting snapshot if invoked through an active supervisor handle,
    /// or `None` when releasing a post-drop quarantined slot in [`AdmissionController`].
    #[must_use]
    pub const fn accounting(&self) -> Option<ResourceAccountingSnapshot> {
        self.accounting
    }
}

impl fmt::Debug for IsolationHandoffRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IsolationHandoffRequest")
            .field("boundary", &self.boundary)
            .field("reservation_id", &self.reservation_id)
            .field("has_accounting", &self.accounting.is_some())
            .finish_non_exhaustive()
    }
}

/// Approved decision returned by a host-controlled [`ExternalIsolationAuthorizer`].
///
/// Binds approval to the exact `(boundary, connection_id, reservation_id)` triple so a cached
/// or cross-controller decision cannot authorize a different reservation reusing the same
/// `ConnectionId` (`P2`).
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalIsolationDecision {
    boundary: ExternalIsolationBoundary,
    connection_id: ConnectionId,
    reservation_id: LeaseReservationId,
}

impl ExternalIsolationDecision {
    /// Construct an approval decision for `(boundary, connection_id, reservation_id)` inside an
    /// [`ExternalIsolationAuthorizer`] implementation.
    #[must_use]
    pub fn approve(
        boundary: ExternalIsolationBoundary,
        connection_id: ConnectionId,
        reservation_id: LeaseReservationId,
    ) -> Self {
        Self {
            boundary,
            connection_id,
            reservation_id,
        }
    }

    /// Approved boundary identifier.
    #[must_use]
    pub const fn boundary(&self) -> &ExternalIsolationBoundary {
        &self.boundary
    }

    /// Approved connection identifier.
    #[must_use]
    pub const fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// Approved opaque reservation identity (`P2`).
    #[must_use]
    pub const fn reservation_id(&self) -> LeaseReservationId {
        self.reservation_id
    }
}

impl fmt::Debug for ExternalIsolationDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalIsolationDecision")
            .field("boundary", &self.boundary)
            .field("reservation_id", &self.reservation_id)
            .finish_non_exhaustive()
    }
}

/// Host-controlled security port authorizing assumption of unresolved obligations by an external
/// isolation boundary (`P1-B`).
///
/// Invoked strictly outside all internal admission and supervisor locks. Returning `Err(...)`
/// denies the handoff fail-closed, keeping capacity reserved and unresolved accounting intact.
pub trait ExternalIsolationAuthorizer {
    /// Authorize external isolation handoff for `request` or return a typed error to deny.
    ///
    /// # Errors
    /// Returns [`CoreError::IdentityAuthorization`] (or another typed [`CoreError`]) if the
    /// boundary is not trusted or has not verified assumption of the unresolved resources.
    fn authorize_isolation_handoff(
        &self,
        request: &IsolationHandoffRequest<'_>,
    ) -> Result<ExternalIsolationDecision, CoreError>;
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
    /// Precise capacity lease release state (`P1-C`).
    pub lease_release_state: LeaseReleaseState,
    /// Whether an approved external isolation boundary assumed unresolved obligations.
    pub external_isolation_confirmed: bool,
    /// Whether the capacity lease is currently still held active (retained, in-flight, or failed).
    pub lease_active: bool,
    /// Whether `L2` lease release has been confirmed complete at most once.
    pub lease_released: bool,
}

enum ManagedLease {
    Call(AdmissionLease),
    Principal(PrincipalAdmissionLease),
    #[cfg(feature = "experimental-ffi-supervisor")]
    FfiPilot(FfiPilotLease),
}

impl ManagedLease {
    fn release(&self) -> Result<bool, CoreError> {
        match self {
            Self::Call(lease) => lease.release(),
            Self::Principal(lease) => lease.release(),
            #[cfg(feature = "experimental-ffi-supervisor")]
            Self::FfiPilot(lease) => lease.release(),
        }
    }

    fn quarantine_unresolved(&self) {
        match self {
            Self::Call(lease) => lease.quarantine_unresolved(),
            Self::Principal(lease) => lease.quarantine_unresolved(),
            #[cfg(feature = "experimental-ffi-supervisor")]
            Self::FfiPilot(lease) => lease.quarantine_unresolved(),
        }
    }

    fn reservation_id(&self) -> LeaseReservationId {
        match self {
            Self::Call(lease) => lease.reservation_id(),
            Self::Principal(lease) => lease.reservation_id(),
            #[cfg(feature = "experimental-ffi-supervisor")]
            Self::FfiPilot(lease) => lease.reservation_id(),
        }
    }
}

struct SupervisorState {
    lifecycle: ConnectionLifecycleStateMachine,
    lease: Option<ManagedLease>,
    lease_release_state: LeaseReleaseState,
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
    #[cfg(feature = "experimental-ffi-supervisor")]
    pending_close_reason: Option<TerminalReason>,
    #[cfg(feature = "experimental-ffi-supervisor")]
    recorded_cleanup_failed: bool,
    #[cfg(feature = "experimental-ffi-supervisor")]
    teardown_finalizing: bool,
}

impl SupervisorState {
    fn new(lifecycle: ConnectionLifecycleStateMachine, lease: Option<ManagedLease>) -> Self {
        let lease_release_state = if lease.is_some() {
            LeaseReleaseState::Retained
        } else {
            LeaseReleaseState::NoneAcquired
        };
        Self {
            lifecycle,
            lease,
            lease_release_state,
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
            #[cfg(feature = "experimental-ffi-supervisor")]
            pending_close_reason: None,
            #[cfg(feature = "experimental-ffi-supervisor")]
            recorded_cleanup_failed: false,
            #[cfg(feature = "experimental-ffi-supervisor")]
            teardown_finalizing: false,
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

    fn has_unresolved_obligations(&self) -> bool {
        self.outstanding_workers > 0
            || self.outstanding_cleanups > 0
            || self.unresolved_cleanups > 0
            || self.cleanup_phase == CleanupPhase::InProgress
            || self.lease_release_state == LeaseReleaseState::ReleaseFailed
    }

    /// Extract the lease for `L2` release at most once, marking `LeaseReleaseState::ReleaseInProgress`
    /// atomically under `L3`.
    fn take_lease_for_release(&mut self) -> Option<ManagedLease> {
        if !self.can_release_lease() {
            return None;
        }
        if matches!(
            self.lease_release_state,
            LeaseReleaseState::Retained | LeaseReleaseState::ReleaseFailed
        ) {
            if let Some(lease) = self.lease.take() {
                self.lease_release_state = LeaseReleaseState::ReleaseInProgress;
                return Some(lease);
            }
        }
        None
    }

    fn accounting_snapshot(&self) -> ResourceAccountingSnapshot {
        let lease_active = matches!(
            self.lease_release_state,
            LeaseReleaseState::Retained
                | LeaseReleaseState::ReleaseInProgress
                | LeaseReleaseState::ReleaseFailed
        );
        let lease_released = self.lease_release_state == LeaseReleaseState::Released;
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
            lease_release_state: self.lease_release_state,
            external_isolation_confirmed: self.external_isolation_confirmed,
            lease_active,
            lease_released,
        }
    }
}

struct SupervisorInner {
    policy: LifecyclePolicy,
    cancellation: CancellationToken,
    coordinator_draining: Option<Arc<AtomicBool>>,
    state: Mutex<SupervisorState>,
    condvar: Condvar,
    #[cfg(test)]
    before_lease_release_hook: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl Drop for SupervisorInner {
    fn drop(&mut self) {
        // P1-A: If the final reference to SupervisorInner is dropped while unresolved worker or
        // cleanup obligations remain (or while L3 is poisoned), quarantine the lease in its owning
        // AdmissionController BEFORE ManagedLease drops so RAII Drop cannot silently free capacity.
        match self.state.get_mut() {
            Ok(state) => {
                if !state.external_isolation_confirmed && state.has_unresolved_obligations() {
                    if let Some(lease) = state.lease.as_ref() {
                        lease.quarantine_unresolved();
                    }
                }
            }
            Err(poisoned) => {
                // Fail-closed on poisoned L3: never silently release capacity when supervisor
                // accounting state was poisoned by a panic.
                let state = poisoned.into_inner();
                if let Some(lease) = state.lease.as_ref() {
                    lease.quarantine_unresolved();
                }
            }
        }
    }
}

impl SupervisorInner {
    fn new(
        policy: LifecyclePolicy,
        lifecycle: ConnectionLifecycleStateMachine,
        lease: Option<ManagedLease>,
    ) -> Self {
        Self::new_with_drain_flag(policy, lifecycle, lease, None)
    }

    fn new_with_drain_flag(
        policy: LifecyclePolicy,
        lifecycle: ConnectionLifecycleStateMachine,
        lease: Option<ManagedLease>,
        coordinator_draining: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self {
            policy,
            cancellation: CancellationToken::new(),
            coordinator_draining,
            state: Mutex::new(SupervisorState::new(lifecycle, lease)),
            condvar: Condvar::new(),
            #[cfg(test)]
            before_lease_release_hook: Mutex::new(None),
        }
    }

    #[cfg(test)]
    fn set_before_lease_release_hook<F>(&self, hook: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.before_lease_release_hook.lock() {
            *guard = Some(Box::new(hook));
        }
    }

    /// Release a lease extracted under `L3` while `L3` is NOT held, preserving the strict
    /// `L2 -> L3` lock hierarchy, then update `LeaseReleaseState` and notify waiters (`P1-C`).
    fn release_lease_outside_lock(&self, lease: ManagedLease) -> Result<bool, CoreError> {
        #[cfg(test)]
        {
            let hook = self
                .before_lease_release_hook
                .lock()
                .ok()
                .and_then(|mut g| g.take());
            if let Some(cb) = hook {
                cb();
            }
        }

        match lease.release() {
            Ok(true) => {
                if let Ok(mut guard) = self.state.lock() {
                    guard.lease_release_state = LeaseReleaseState::Released;
                    self.condvar.notify_all();
                }
                Ok(true)
            }
            Ok(false) => {
                // P1-D companion: `take_lease_for_release()` only extracts a lease expected to
                // be active in L2. Receiving `Ok(false)` indicates a stale or mismatched
                // reservation; NEVER treat it as verified `Released` / `ConfirmedClean`.
                if let Ok(mut guard) = self.state.lock() {
                    guard.lease_release_state = LeaseReleaseState::StaleOrMismatched;
                    self.condvar.notify_all();
                }
                Err(CoreError::InvalidLease {
                    reason:
                        "expected active admission lease was stale or already released in controller",
                })
            }
            Err(err) => {
                // Fail closed: restore lease and record ReleaseFailed so teardown never observes
                // ConfirmedClean and accounting accurately reflects the retained slot.
                if let Ok(mut guard) = self.state.lock() {
                    guard.lease = Some(lease);
                    guard.lease_release_state = LeaseReleaseState::ReleaseFailed;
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
            guard.take_lease_for_release()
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
        // Gate G: Once cancellation has been requested OR the owning InstanceDrainCoordinator has
        // entered Draining/Stopped (even during grace_period before Phase 2a fan-out), refuse to
        // start new workers on this supervisor.
        if self.cancellation.is_cancelled()
            || self
                .coordinator_draining
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            return Err(CoreError::InstanceDraining);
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

        // 4. Mark cleanup completed and extract lease (if ready) BEFORE finalizing outcome.
        let lease_to_release = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::ConnectionLifecycle {
                    reason: "supervisor state lock is poisoned",
                })?;
            guard.cleanup_phase = CleanupPhase::Completed;
            guard.take_lease_for_release()
        };

        // 5. Release capacity lease outside L3 (prevents L3 -> L2 lock inversion).
        let lease_release_error = match lease_to_release {
            Some(lease) => self.release_lease_outside_lock(lease).err(),
            None => None,
        };

        // 6. P1-C: Synchronize outcome publication with ANY concurrent in-flight L2 release
        //    (for example, from a final worker or external isolation handoff), releasing L3 while
        //    waiting so we never publish Closed/ConfirmedClean while ReleaseInProgress!
        let outcome = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::ConnectionLifecycle {
                    reason: "supervisor state lock is poisoned",
                })?;

            while guard.lease_release_state == LeaseReleaseState::ReleaseInProgress {
                guard = self
                    .condvar
                    .wait(guard)
                    .map_err(|_| CoreError::ConnectionLifecycle {
                        reason: "supervisor state lock is poisoned",
                    })?;
            }

            let lease_confirmed_released = matches!(
                guard.lease_release_state,
                LeaseReleaseState::Released | LeaseReleaseState::NoneAcquired
            );
            let lease_failed = lease_release_error.is_some()
                || matches!(
                    guard.lease_release_state,
                    LeaseReleaseState::ReleaseFailed | LeaseReleaseState::StaleOrMismatched
                );

            // P1-2 & P1-C: `ConfirmedClean` requires BOTH all resources clean AND verified L2
            // lease release completion (never granted merely because external isolation ran or
            // while release is pending/failed).
            let resources_clean =
                guard.resources_confirmed_clean() && lease_confirmed_released && !lease_failed;
            let (terminal_state, final_reason, confirmation) = classify_terminal_outcome(
                resources_clean,
                cleanup_failed || lease_failed,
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

    fn request_external_isolation_handoff(
        &self,
        connection_id: &ConnectionId,
        tenant_id: &TenantId,
        authorizer: &dyn ExternalIsolationAuthorizer,
        boundary: &ExternalIsolationBoundary,
    ) -> Result<bool, CoreError> {
        // 1. Validate phase and snapshot accounting + exact reservation_id under L3, then drop L3.
        let (accounting, expected_reservation) = {
            let guard = self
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
            let Some(lease) = guard.lease.as_ref() else {
                // Lease already released or never acquired (idempotent no-op).
                return Ok(false);
            };
            (guard.accounting_snapshot(), lease.reservation_id())
        };

        // 2. Invoke host-controlled authorizer strictly outside all internal locks (P1-B / P2).
        let request = IsolationHandoffRequest {
            connection_id,
            tenant_id,
            boundary,
            reservation_id: expected_reservation,
            accounting: Some(accounting),
        };
        let decision = authorizer.authorize_isolation_handoff(&request)?;
        if decision.boundary() != boundary
            || decision.connection_id() != connection_id
            || decision.reservation_id() != expected_reservation
        {
            return Err(CoreError::IdentityAuthorization {
                reason:
                    "external isolation decision does not match requested boundary, connection_id, or reservation_id",
            });
        }

        // 3. Record confirmed external isolation and extract lease at most once under L3.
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
            // Verify reservation still matches before confirming handoff.
            let matches_reservation = guard
                .lease
                .as_ref()
                .is_some_and(|l| l.reservation_id() == expected_reservation);
            if !matches_reservation {
                return Ok(false);
            }
            guard.external_isolation_confirmed = true;
            guard.take_lease_for_release()
        };

        // 4. Release lease strictly outside L3.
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

/// Release an instance-scoped quarantined connection slot in `controller` after obtaining
/// explicit authorization from a host-controlled [`ExternalIsolationAuthorizer`] (`P1-A` + `P1-B`).
///
/// Invokes `authorizer` strictly outside `L2`. Returns `Ok(false)` if `connection_id` is not
/// currently quarantined, or `Ok(true)` if the quarantined slot was released.
///
/// # Errors
/// Returns [`CoreError::AdmissionStatePoisoned`] if `controller` is poisoned, or
/// [`CoreError::IdentityAuthorization`] / the authorizer's error if handoff is denied or mismatched.
pub fn release_quarantined_connection(
    controller: &AdmissionController,
    connection_id: &ConnectionId,
    authorizer: &dyn ExternalIsolationAuthorizer,
    boundary: &ExternalIsolationBoundary,
) -> Result<bool, CoreError> {
    let Some((expected_reservation, tenant_id)) = controller.quarantined_entry(connection_id)?
    else {
        return Ok(false);
    };

    let request = IsolationHandoffRequest {
        connection_id,
        tenant_id: &tenant_id,
        boundary,
        reservation_id: expected_reservation,
        accounting: None,
    };
    let decision = authorizer.authorize_isolation_handoff(&request)?;
    if decision.boundary() != boundary
        || decision.connection_id() != connection_id
        || decision.reservation_id() != expected_reservation
    {
        return Err(CoreError::IdentityAuthorization {
            reason:
                "external isolation decision does not match requested boundary, connection_id, or reservation_id",
        });
    }

    controller.release_quarantined_connection_by_token(connection_id, expected_reservation)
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
/// If dropped while unresolved worker or cleanup obligations remain (or while `L3` is poisoned),
/// its capacity lease is automatically quarantined in its owning [`AdmissionController`] instance
/// rather than released via RAII `Drop` (`P1-A`).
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

    /// Construct a supervisor already in [`ConnectionState::Admitted`] owning `lease`, after
    /// verifying against the issuing [`AdmissionController`] (`L2`) that `lease` still holds an
    /// active reservation for its exact generation (`P1-D`).
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidLease`] if `lease` has already been released or its generation
    /// is stale, or [`CoreError::AdmissionStatePoisoned`] if the issuing controller is poisoned.
    pub fn from_admitted_lease(
        lease: AdmissionLease,
        policy: LifecyclePolicy,
    ) -> Result<Self, CoreError> {
        Self::from_admitted_lease_with_drain_flag(lease, policy, None)
    }

    pub(crate) fn from_admitted_lease_with_drain_flag(
        lease: AdmissionLease,
        policy: LifecyclePolicy,
        coordinator_draining: Option<Arc<AtomicBool>>,
    ) -> Result<Self, CoreError> {
        if !lease.verify_active_in_controller()? {
            return Err(CoreError::InvalidLease {
                reason: "cannot construct supervisor from an inactive or stale admission lease",
            });
        }
        let context = lease.context().clone();
        let mut sm = ConnectionLifecycleStateMachine::new();
        let _ = sm.transition(ConnectionState::Authenticating);
        let _ = sm.transition(ConnectionState::Admitted);
        Ok(Self {
            context,
            inner: Arc::new(SupervisorInner::new_with_drain_flag(
                policy,
                sm,
                Some(ManagedLease::Call(lease)),
                coordinator_draining,
            )),
        })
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

    /// Trigger cooperative cancellation without running teardown (used by drain Phase 2a fan-out).
    pub(crate) fn request_cancellation(&self) {
        self.inner.cancellation.cancel();
    }

    /// Transition `NEW -> AUTHENTICATING` and acquire an [`AdmissionLease`] from `controller`.
    ///
    /// `L3` is released before acquiring `L2` (`controller.acquire`), preserving strict lock
    /// ordering. Returns `Ok(true)` if admitted, `Ok(false)` if rejected due to capacity,
    /// duplicate `connection_id`, or concurrent `close()`.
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
                        guard.lease_release_state = LeaseReleaseState::Retained;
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

    /// Request an authorized external isolation handoff through a host-controlled
    /// [`ExternalIsolationAuthorizer`] (`P1-B`).
    ///
    /// Invokes `authorizer` strictly outside `L3`. If denied or mismatched, leaves capacity
    /// reserved and unresolved accounting intact. Never rewrites historical [`ConnectionOutcome`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if not in `CLOSING`/`FAILED` or lock poisoned,
    /// [`CoreError::IdentityAuthorization`] (or authorizer error) if denied, or
    /// [`CoreError::AdmissionStatePoisoned`] if `L2` release fails.
    pub fn request_external_isolation_handoff(
        &self,
        authorizer: &dyn ExternalIsolationAuthorizer,
        boundary: &ExternalIsolationBoundary,
    ) -> Result<bool, CoreError> {
        self.inner.request_external_isolation_handoff(
            self.context.connection_id(),
            self.context.tenant_id(),
            authorizer,
            boundary,
        )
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
/// Automatically quarantines unresolved or poisoned leases in its owning [`AdmissionController`]
/// instance if dropped before obligations are discharged (`P1-A`).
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

    /// Construct a principal supervisor already in [`ConnectionState::Admitted`] owning `lease`,
    /// after verifying against the issuing [`AdmissionController`] (`L2`) that `lease` still
    /// holds an active reservation for its exact generation (`P1-D`).
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidLease`] if `lease` has already been released or its generation
    /// is stale, or [`CoreError::AdmissionStatePoisoned`] if the issuing controller is poisoned.
    pub fn from_admitted_lease(
        lease: PrincipalAdmissionLease,
        policy: LifecyclePolicy,
    ) -> Result<Self, CoreError> {
        Self::from_admitted_lease_with_drain_flag(lease, policy, None)
    }

    pub(crate) fn from_admitted_lease_with_drain_flag(
        lease: PrincipalAdmissionLease,
        policy: LifecyclePolicy,
        coordinator_draining: Option<Arc<AtomicBool>>,
    ) -> Result<Self, CoreError> {
        if !lease.verify_active_in_controller()? {
            return Err(CoreError::InvalidLease {
                reason: "cannot construct supervisor from an inactive or stale admission lease",
            });
        }
        let context = lease.context().clone();
        let mut sm = ConnectionLifecycleStateMachine::new();
        let _ = sm.transition(ConnectionState::Authenticating);
        let _ = sm.transition(ConnectionState::Admitted);
        Ok(Self {
            context,
            inner: Arc::new(SupervisorInner::new_with_drain_flag(
                policy,
                sm,
                Some(ManagedLease::Principal(lease)),
                coordinator_draining,
            )),
        })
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

    /// Trigger cooperative cancellation without running teardown (used by drain Phase 2a fan-out).
    pub(crate) fn request_cancellation(&self) {
        self.inner.cancellation.cancel();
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
                        guard.lease_release_state = LeaseReleaseState::Retained;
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

    /// Request an authorized external isolation handoff through a host-controlled
    /// [`ExternalIsolationAuthorizer`] (`P1-B`).
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`], [`CoreError::IdentityAuthorization`], or
    /// [`CoreError::AdmissionStatePoisoned`].
    pub fn request_external_isolation_handoff(
        &self,
        authorizer: &dyn ExternalIsolationAuthorizer,
        boundary: &ExternalIsolationBoundary,
    ) -> Result<bool, CoreError> {
        self.inner.request_external_isolation_handoff(
            self.context.connection_id(),
            self.context.tenant_id(),
            authorizer,
            boundary,
        )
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
    resources_confirmed_clean: bool,
    cleanup_failed: bool,
    timed_out: bool,
    failed_workers: usize,
    requested_reason: TerminalReason,
) -> (ConnectionState, TerminalReason, TerminationConfirmation) {
    let has_failed_workers = failed_workers > 0;
    if resources_confirmed_clean {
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

/// Callback-free opaque worker token for the isolated experimental FFI supervisor pilot (`GW2.8`).
///
/// # Termination Attestation Invariant
/// Dropping an uncompleted `FfiPilotWorkerToken` **never** calls `record_worker_exit` and
/// **never** decrements `outstanding_workers`. It only signals cooperative cancellation so
/// siblings can wind down while the unresolved worker obligation keeps the capacity lease
/// retained (and quarantined on final supervisor drop).
#[cfg(feature = "experimental-ffi-supervisor")]
#[doc(hidden)]
pub struct FfiPilotWorkerToken {
    inner: Arc<SupervisorInner>,
    worker_index: usize,
    completed: AtomicBool,
}

#[cfg(feature = "experimental-ffi-supervisor")]
impl FfiPilotWorkerToken {
    /// Zero-based registration index of this worker within its supervisor.
    #[must_use]
    pub const fn worker_index(&self) -> usize {
        self.worker_index
    }

    /// Lock-free check of whether this worker has explicitly attested completion.
    #[must_use]
    pub fn is_completed(&self) -> bool {
        self.completed.load(Ordering::Acquire)
    }

    fn complete_with(&self, status: WorkerExitStatus) -> Result<bool, CoreError> {
        if self
            .completed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(false);
        }
        self.inner.record_worker_exit(status)?;
        Ok(true)
    }

    /// Explicitly attest clean normal worker completion (idempotent; returns `false` if already completed).
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if the supervisor state lock is poisoned, or
    /// [`CoreError::AdmissionStatePoisoned`] if a triggered lease release fails.
    pub fn complete_ok(&self) -> Result<bool, CoreError> {
        self.complete_with(WorkerExitStatus::Normal)
    }

    /// Explicitly attest cooperative worker cancellation completion (idempotent).
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if the supervisor state lock is poisoned, or
    /// [`CoreError::AdmissionStatePoisoned`] if a triggered lease release fails.
    pub fn complete_cancelled(&self) -> Result<bool, CoreError> {
        self.complete_with(WorkerExitStatus::Cancelled)
    }

    /// Explicitly attest worker failure (cancels cooperative siblings; idempotent).
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if the supervisor state lock is poisoned, or
    /// [`CoreError::AdmissionStatePoisoned`] if a triggered lease release fails.
    pub fn complete_failed(&self) -> Result<bool, CoreError> {
        self.complete_with(WorkerExitStatus::Failed)
    }
}

#[cfg(feature = "experimental-ffi-supervisor")]
impl Drop for FfiPilotWorkerToken {
    fn drop(&mut self) {
        if !self.completed.load(Ordering::Acquire) {
            // CRITICAL: NEVER decrement `outstanding_workers` or fabricate worker exit on drop!
            // Only signal cooperative cancellation so siblings can wind down.
            self.inner.cancellation.cancel();
        }
    }
}

#[cfg(feature = "experimental-ffi-supervisor")]
impl fmt::Debug for FfiPilotWorkerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPilotWorkerToken")
            .field("worker_index", &self.worker_index)
            .field("completed", &self.completed.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "experimental-ffi-supervisor")]
fn build_ffi_pilot_inner(
    lease: FfiPilotLease,
    policy: LifecyclePolicy,
    coordinator_draining: Option<Arc<AtomicBool>>,
) -> Result<(ConnectionId, Arc<SupervisorInner>), CoreError> {
    if !lease.verify_active_in_controller()? {
        return Err(CoreError::InvalidLease {
            reason: "cannot construct FFI pilot supervisor from a released or stale lease",
        });
    }
    let connection_id = lease.connection_id().clone();
    let mut sm = ConnectionLifecycleStateMachine::new();
    sm.transition(ConnectionState::Authenticating)?;
    sm.transition(ConnectionState::Admitted)?;
    Ok((
        connection_id,
        Arc::new(SupervisorInner::new_with_drain_flag(
            policy,
            sm,
            Some(ManagedLease::FfiPilot(lease)),
            coordinator_draining,
        )),
    ))
}

#[cfg(feature = "experimental-ffi-supervisor")]
impl SupervisorInner {
    fn ffi_register_worker(self: &Arc<Self>) -> Result<FfiPilotWorkerToken, CoreError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::ConnectionLifecycle {
                reason: "supervisor state lock is poisoned",
            })?;
        // Gate G: reject worker registration immediately once coordinator enters Draining,
        // even during grace_period before Phase 2a cancellation fan-out.
        if self
            .coordinator_draining
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            return Err(CoreError::InstanceDraining);
        }
        let current = guard.lifecycle.state();
        if !matches!(current, ConnectionState::Admitted | ConnectionState::Active) {
            return Err(CoreError::ConnectionLifecycle {
                reason: "workers may only be registered while supervisor is ADMITTED or ACTIVE",
            });
        }
        if self.cancellation.is_cancelled() {
            return Err(CoreError::ConnectionLifecycle {
                reason: "cannot register worker after cancellation has been requested",
            });
        }
        if guard.registered_workers >= MAX_SUPERVISED_WORKERS_PER_CONNECTION {
            return Err(CoreError::ConnectionLifecycle {
                reason: "maximum supervised workers per connection exceeded",
            });
        }
        if current == ConnectionState::Admitted {
            guard.lifecycle.transition(ConnectionState::Active)?;
        }
        let worker_index = guard.registered_workers;
        guard.registered_workers = guard.registered_workers.saturating_add(1);
        guard.outstanding_workers = guard.outstanding_workers.saturating_add(1);
        drop(guard);
        Ok(FfiPilotWorkerToken {
            inner: Arc::clone(self),
            worker_index,
            completed: AtomicBool::new(false),
        })
    }

    fn ffi_register_cleanup_obligation(&self) -> Result<(), CoreError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::ConnectionLifecycle {
                reason: "supervisor state lock is poisoned",
            })?;
        let current = guard.lifecycle.state();
        if !matches!(current, ConnectionState::Admitted | ConnectionState::Active) {
            return Err(CoreError::ConnectionLifecycle {
                reason:
                    "cleanup obligations may only be registered while supervisor is ADMITTED or ACTIVE",
            });
        }
        if guard.registered_cleanups >= MAX_CLEANUP_RESOURCES_PER_CONNECTION {
            return Err(CoreError::ConnectionLifecycle {
                reason: "maximum cleanup obligations per connection exceeded",
            });
        }
        guard.registered_cleanups = guard.registered_cleanups.saturating_add(1);
        guard.outstanding_cleanups = guard.outstanding_cleanups.saturating_add(1);
        Ok(())
    }

    fn ffi_begin_close(&self, reason: TerminalReason) -> Result<bool, CoreError> {
        let transitioned = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::ConnectionLifecycle {
                    reason: "supervisor state lock is poisoned",
                })?;
            if guard.lifecycle.is_terminal() || guard.lifecycle.state() == ConnectionState::Closing
            {
                return Ok(false);
            }
            guard.lifecycle.transition(ConnectionState::Closing)?;
            guard.cleanup_phase = CleanupPhase::InProgress;
            guard.pending_close_reason = Some(reason);
            true
        };
        if transitioned {
            self.cancellation.cancel();
        }
        Ok(transitioned)
    }

    fn ffi_record_cleanup_result(&self, outcome: CleanupOutcome) -> Result<(), CoreError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::ConnectionLifecycle {
                reason: "supervisor state lock is poisoned",
            })?;
        if guard.lifecycle.state() != ConnectionState::Closing
            || guard.cleanup_phase != CleanupPhase::InProgress
        {
            return Err(CoreError::ConnectionLifecycle {
                reason:
                    "cleanup results may only be recorded during CLOSING before teardown finalization",
            });
        }
        if guard.outstanding_cleanups == 0 {
            return Err(CoreError::ConnectionLifecycle {
                reason: "no outstanding registered cleanup obligations to record",
            });
        }
        guard.outstanding_cleanups = guard.outstanding_cleanups.saturating_sub(1);
        guard.completed_cleanups = guard.completed_cleanups.saturating_add(1);
        match outcome {
            CleanupOutcome::ConfirmedClean => {}
            CleanupOutcome::FailedButResourceVerified => {
                guard.recorded_cleanup_failed = true;
            }
            CleanupOutcome::FailedResourceUnresolved => {
                guard.recorded_cleanup_failed = true;
                guard.unresolved_cleanups = guard.unresolved_cleanups.saturating_add(1);
            }
        }
        Ok(())
    }

    fn ffi_wait_workers_until(&self, deadline: Option<Instant>) -> Result<bool, CoreError> {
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
                guard = self
                    .condvar
                    .wait(guard)
                    .map_err(|_| CoreError::ConnectionLifecycle {
                        reason: "supervisor state lock is poisoned",
                    })?;
            }
        }
        Ok(guard.outstanding_workers > 0)
    }

    fn ffi_close(&self, requested_reason: TerminalReason) -> Result<ConnectionOutcome, CoreError> {
        // 1. Single-flight claim for callback-free teardown finalization.
        let (is_initiator, effective_reason) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::ConnectionLifecycle {
                    reason: "supervisor state lock is poisoned",
                })?;
            if let Some(outcome) = guard.lifecycle.outcome() {
                return Ok(outcome.clone());
            }
            if guard.lifecycle.state() != ConnectionState::Closing {
                guard.lifecycle.transition(ConnectionState::Closing)?;
                guard.cleanup_phase = CleanupPhase::InProgress;
                guard.pending_close_reason = Some(requested_reason);
            }
            if guard.teardown_finalizing {
                (false, requested_reason)
            } else {
                guard.teardown_finalizing = true;
                let reason = guard.pending_close_reason.unwrap_or(requested_reason);
                (true, reason)
            }
        };

        self.cancellation.cancel();

        if !is_initiator {
            return self.wait_closed();
        }

        // 2. Wait for cooperative worker exits up to bounded cleanup_timeout.
        let deadline = Instant::now().checked_add(self.policy.cleanup_timeout());
        let workers_timed_out = self.ffi_wait_workers_until(deadline)?;

        // 3. Fold any unreported cleanup obligations into unresolved_cleanups (NEVER fabricate ConfirmedClean!).
        let (cleanup_failed, lease_to_release) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::ConnectionLifecycle {
                    reason: "supervisor state lock is poisoned",
                })?;
            if guard.outstanding_cleanups > 0 {
                let unreported = guard.outstanding_cleanups;
                guard.unresolved_cleanups = guard.unresolved_cleanups.saturating_add(unreported);
                guard.outstanding_cleanups = 0;
                guard.recorded_cleanup_failed = true;
            }
            guard.cleanup_phase = CleanupPhase::Completed;
            (
                guard.recorded_cleanup_failed,
                guard.take_lease_for_release(),
            )
        };

        // 4. Release L2 lease strictly outside L3.
        let lease_release_error = match lease_to_release {
            Some(lease) => self.release_lease_outside_lock(lease).err(),
            None => None,
        };

        // 5. Synchronize outcome publication with any concurrent in-flight L2 release (`P1-C`).
        let outcome = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::ConnectionLifecycle {
                    reason: "supervisor state lock is poisoned",
                })?;
            while guard.lease_release_state == LeaseReleaseState::ReleaseInProgress {
                guard = self
                    .condvar
                    .wait(guard)
                    .map_err(|_| CoreError::ConnectionLifecycle {
                        reason: "supervisor state lock is poisoned",
                    })?;
            }
            let lease_confirmed_released = matches!(
                guard.lease_release_state,
                LeaseReleaseState::Released | LeaseReleaseState::NoneAcquired
            );
            let lease_failed = lease_release_error.is_some()
                || matches!(
                    guard.lease_release_state,
                    LeaseReleaseState::ReleaseFailed | LeaseReleaseState::StaleOrMismatched
                );
            let resources_clean =
                guard.resources_confirmed_clean() && lease_confirmed_released && !lease_failed;
            let (terminal_state, final_reason, confirmation) = classify_terminal_outcome(
                resources_clean,
                cleanup_failed || lease_failed,
                workers_timed_out,
                guard.failed_workers,
                effective_reason,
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

    fn try_state_nonblocking(&self) -> Result<Option<ConnectionState>, CoreError> {
        match self.state.try_lock() {
            Ok(guard) => Ok(Some(guard.lifecycle.state())),
            Err(std::sync::TryLockError::WouldBlock) => Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => Err(CoreError::ConnectionLifecycle {
                reason: "supervisor state lock is poisoned",
            }),
        }
    }

    fn is_cleanly_closed_and_released(&self) -> Result<bool, CoreError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::ConnectionLifecycle {
                reason: "supervisor state lock is poisoned",
            })?;
        let Some(outcome) = guard.lifecycle.outcome() else {
            return Ok(false);
        };
        let acc = guard.accounting_snapshot();
        Ok(outcome.state() == ConnectionState::Closed
            && outcome.termination_confirmation() == TerminationConfirmation::ConfirmedClean
            && acc.lease_release_state == LeaseReleaseState::Released
            && !acc.lease_active
            && acc.outstanding_workers == 0
            && acc.outstanding_cleanups == 0
            && acc.unresolved_cleanups == 0)
    }

    fn is_reconciled_failed_and_released(&self) -> Result<bool, CoreError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::ConnectionLifecycle {
                reason: "supervisor state lock is poisoned",
            })?;
        let Some(outcome) = guard.lifecycle.outcome() else {
            return Ok(false);
        };
        let acc = guard.accounting_snapshot();
        Ok(outcome.state() == ConnectionState::Failed
            && outcome.termination_confirmation() == TerminationConfirmation::ConfirmedClean
            && acc.lease_release_state == LeaseReleaseState::Released
            && !acc.lease_active
            && acc.outstanding_workers == 0
            && acc.outstanding_cleanups == 0
            && acc.unresolved_cleanups == 0)
    }
}

/// Crate-internal handle linking an [`FfiPilotConnectionSupervisor`] /
/// [`FfiPilotPrincipalSupervisor`] into [`crate::draining::InstanceDrainCoordinator`] (`GW2.9`).
#[cfg(feature = "experimental-ffi-drain")]
#[derive(Clone)]
pub(crate) struct FfiManagedHandle {
    connection_id: ConnectionId,
    inner: Arc<SupervisorInner>,
}

#[cfg(feature = "experimental-ffi-drain")]
impl FfiManagedHandle {
    pub(crate) fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    pub(crate) fn request_cancellation(&self) {
        self.inner.cancellation.cancel();
    }

    pub(crate) fn close(&self, reason: TerminalReason) -> Result<ConnectionOutcome, CoreError> {
        self.inner.ffi_close(reason)
    }

    pub(crate) fn wait_closed_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Option<ConnectionOutcome>, CoreError> {
        self.inner.wait_closed_timeout(timeout)
    }

    pub(crate) fn outcome(&self) -> Result<Option<ConnectionOutcome>, CoreError> {
        self.inner.outcome()
    }

    pub(crate) fn accounting(&self) -> Result<ResourceAccountingSnapshot, CoreError> {
        self.inner.accounting()
    }
}

/// Narrowly scoped callback-free call supervisor for the isolated experimental FFI pilot (`GW2.8`).
///
/// # Security Authority Invariant
/// Never constructs or exposes [`VerifiedConnectionContext`], never stores foreign callbacks,
/// and never exposes `ExternalIsolationDecision` bypasses.
#[cfg(feature = "experimental-ffi-supervisor")]
#[doc(hidden)]
pub struct FfiPilotConnectionSupervisor {
    connection_id: ConnectionId,
    inner: Arc<SupervisorInner>,
}

#[cfg(feature = "experimental-ffi-supervisor")]
impl FfiPilotConnectionSupervisor {
    /// Construct from an active [`FfiPilotLease`] after verifying liveness in `L2` (`P1-D`).
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidLease`] or [`CoreError::AdmissionStatePoisoned`].
    pub fn from_admitted_lease(
        lease: FfiPilotLease,
        policy: LifecyclePolicy,
    ) -> Result<Self, CoreError> {
        let (connection_id, inner) = build_ffi_pilot_inner(lease, policy, None)?;
        Ok(Self {
            connection_id,
            inner,
        })
    }

    #[cfg(feature = "experimental-ffi-drain")]
    pub(crate) fn from_admitted_lease_with_drain_flag(
        lease: FfiPilotLease,
        policy: LifecyclePolicy,
        coordinator_draining: Arc<AtomicBool>,
    ) -> Result<Self, CoreError> {
        let (connection_id, inner) =
            build_ffi_pilot_inner(lease, policy, Some(coordinator_draining))?;
        Ok(Self {
            connection_id,
            inner,
        })
    }

    #[cfg(feature = "experimental-ffi-drain")]
    pub(crate) fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    #[cfg(feature = "experimental-ffi-drain")]
    pub(crate) fn managed_handle(&self) -> FfiManagedHandle {
        FfiManagedHandle {
            connection_id: self.connection_id.clone(),
            inner: Arc::clone(&self.inner),
        }
    }

    #[cfg(feature = "experimental-ffi-drain")]
    pub(crate) fn matches_handle(&self, other: &FfiManagedHandle) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Register a supervised worker and return its single-ownership completion token.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if not `ADMITTED`/`ACTIVE`, cancelled, or over limit.
    pub fn register_worker(&self) -> Result<FfiPilotWorkerToken, CoreError> {
        self.inner.ffi_register_worker()
    }

    /// Register a count-only cleanup obligation (callback-free).
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if not `ADMITTED`/`ACTIVE` or over limit.
    pub fn register_cleanup_obligation(&self) -> Result<(), CoreError> {
        self.inner.ffi_register_cleanup_obligation()
    }

    /// Begin cooperative close (`ADMITTED`/`ACTIVE` -> `CLOSING`), signalling cancellation.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if poisoned.
    pub fn begin_close(&self, reason: TerminalReason) -> Result<bool, CoreError> {
        self.inner.ffi_begin_close(reason)
    }

    /// Record the outcome of one registered cleanup obligation during `CLOSING`.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if not `CLOSING` or no obligations remain.
    pub fn record_cleanup_result(&self, outcome: CleanupOutcome) -> Result<(), CoreError> {
        self.inner.ffi_record_cleanup_result(outcome)
    }

    /// Execute single-flight teardown finalization, waiting up to `cleanup_timeout` for workers.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] or [`CoreError::AdmissionStatePoisoned`].
    pub fn close(&self, reason: TerminalReason) -> Result<ConnectionOutcome, CoreError> {
        self.inner.ffi_close(reason)
    }

    /// Current lifecycle state.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if poisoned.
    pub fn state(&self) -> Result<ConnectionState, CoreError> {
        self.inner.state()
    }

    /// Non-blocking state probe for lock-safe diagnostics (`__repr__`).
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if poisoned.
    pub fn try_state_nonblocking(&self) -> Result<Option<ConnectionState>, CoreError> {
        self.inner.try_state_nonblocking()
    }

    /// Recorded immutable terminal outcome, if terminal.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if poisoned.
    pub fn outcome(&self) -> Result<Option<ConnectionOutcome>, CoreError> {
        self.inner.outcome()
    }

    /// Live resource and obligation accounting snapshot.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if poisoned.
    pub fn accounting(&self) -> Result<ResourceAccountingSnapshot, CoreError> {
        self.inner.accounting()
    }

    /// Lock-free check of whether cooperative cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancellation.is_cancelled()
    }

    /// Whether this supervisor reached `Closed / ConfirmedClean` with verified lease release.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if poisoned.
    pub fn is_cleanly_closed_and_released(&self) -> Result<bool, CoreError> {
        self.inner.is_cleanly_closed_and_released()
    }

    /// Whether this supervisor reached `Failed / ConfirmedClean` with verified lease release.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if poisoned.
    pub fn is_reconciled_failed_and_released(&self) -> Result<bool, CoreError> {
        self.inner.is_reconciled_failed_and_released()
    }
}

#[cfg(feature = "experimental-ffi-supervisor")]
impl fmt::Debug for FfiPilotConnectionSupervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPilotConnectionSupervisor")
            .field("cancelled", &self.is_cancelled())
            .finish_non_exhaustive()
    }
}

/// Narrowly scoped callback-free principal supervisor for the isolated experimental FFI pilot (`GW2.8`).
#[cfg(feature = "experimental-ffi-supervisor")]
#[doc(hidden)]
pub struct FfiPilotPrincipalSupervisor {
    connection_id: ConnectionId,
    inner: Arc<SupervisorInner>,
}

#[cfg(feature = "experimental-ffi-supervisor")]
impl FfiPilotPrincipalSupervisor {
    /// Construct from an active principal [`FfiPilotLease`] after verifying liveness in `L2`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidLease`] or [`CoreError::AdmissionStatePoisoned`].
    pub fn from_admitted_lease(
        lease: FfiPilotLease,
        policy: LifecyclePolicy,
    ) -> Result<Self, CoreError> {
        let (connection_id, inner) = build_ffi_pilot_inner(lease, policy, None)?;
        Ok(Self {
            connection_id,
            inner,
        })
    }

    #[cfg(feature = "experimental-ffi-drain")]
    pub(crate) fn from_admitted_lease_with_drain_flag(
        lease: FfiPilotLease,
        policy: LifecyclePolicy,
        coordinator_draining: Arc<AtomicBool>,
    ) -> Result<Self, CoreError> {
        let (connection_id, inner) =
            build_ffi_pilot_inner(lease, policy, Some(coordinator_draining))?;
        Ok(Self {
            connection_id,
            inner,
        })
    }

    #[cfg(feature = "experimental-ffi-drain")]
    pub(crate) fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    #[cfg(feature = "experimental-ffi-drain")]
    pub(crate) fn managed_handle(&self) -> FfiManagedHandle {
        FfiManagedHandle {
            connection_id: self.connection_id.clone(),
            inner: Arc::clone(&self.inner),
        }
    }

    #[cfg(feature = "experimental-ffi-drain")]
    pub(crate) fn matches_handle(&self, other: &FfiManagedHandle) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Register a supervised worker and return its single-ownership completion token.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if not `ADMITTED`/`ACTIVE`, cancelled, or over limit.
    pub fn register_worker(&self) -> Result<FfiPilotWorkerToken, CoreError> {
        self.inner.ffi_register_worker()
    }

    /// Register a count-only cleanup obligation (callback-free).
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if not `ADMITTED`/`ACTIVE` or over limit.
    pub fn register_cleanup_obligation(&self) -> Result<(), CoreError> {
        self.inner.ffi_register_cleanup_obligation()
    }

    /// Begin cooperative close (`ADMITTED`/`ACTIVE` -> `CLOSING`), signalling cancellation.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if poisoned.
    pub fn begin_close(&self, reason: TerminalReason) -> Result<bool, CoreError> {
        self.inner.ffi_begin_close(reason)
    }

    /// Record the outcome of one registered cleanup obligation during `CLOSING`.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if not `CLOSING` or no obligations remain.
    pub fn record_cleanup_result(&self, outcome: CleanupOutcome) -> Result<(), CoreError> {
        self.inner.ffi_record_cleanup_result(outcome)
    }

    /// Execute single-flight teardown finalization, waiting up to `cleanup_timeout` for workers.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] or [`CoreError::AdmissionStatePoisoned`].
    pub fn close(&self, reason: TerminalReason) -> Result<ConnectionOutcome, CoreError> {
        self.inner.ffi_close(reason)
    }

    /// Current lifecycle state.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if poisoned.
    pub fn state(&self) -> Result<ConnectionState, CoreError> {
        self.inner.state()
    }

    /// Non-blocking state probe for lock-safe diagnostics (`__repr__`).
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if poisoned.
    pub fn try_state_nonblocking(&self) -> Result<Option<ConnectionState>, CoreError> {
        self.inner.try_state_nonblocking()
    }

    /// Recorded immutable terminal outcome, if terminal.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if poisoned.
    pub fn outcome(&self) -> Result<Option<ConnectionOutcome>, CoreError> {
        self.inner.outcome()
    }

    /// Live resource and obligation accounting snapshot.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if poisoned.
    pub fn accounting(&self) -> Result<ResourceAccountingSnapshot, CoreError> {
        self.inner.accounting()
    }

    /// Lock-free check of whether cooperative cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancellation.is_cancelled()
    }

    /// Whether this supervisor reached `Closed / ConfirmedClean` with verified lease release.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if poisoned.
    pub fn is_cleanly_closed_and_released(&self) -> Result<bool, CoreError> {
        self.inner.is_cleanly_closed_and_released()
    }

    /// Whether this supervisor reached `Failed / ConfirmedClean` with verified lease release.
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if poisoned.
    pub fn is_reconciled_failed_and_released(&self) -> Result<bool, CoreError> {
        self.inner.is_reconciled_failed_and_released()
    }
}

#[cfg(feature = "experimental-ffi-supervisor")]
impl fmt::Debug for FfiPilotPrincipalSupervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPilotPrincipalSupervisor")
            .field("cancelled", &self.is_cancelled())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;

    use super::*;
    use crate::identity::{
        resolve_verified_connection_context, resolve_verified_principal_context,
        CallAuthorizationPort, CallId, ConnectionId, PrincipalAuthorizationPort, PrincipalId,
        ProviderAuthenticatorPort, ProviderId, ProviderPrincipal, ScopeSet, TenantCallBinding,
        TenantId, TenantPrincipalBinding, UntrustedConnectionClaims,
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

    impl PrincipalAuthorizationPort for StaticAuthorizer {
        fn authorize_principal(
            &self,
            principal: &ProviderPrincipal,
            _connection_id: &ConnectionId,
            _claims: &UntrustedConnectionClaims,
        ) -> Result<TenantPrincipalBinding, CoreError> {
            Ok(TenantPrincipalBinding::new(
                principal.provider_id().clone(),
                TenantId::new("tenant-poison")?,
                PrincipalId::new("principal-poison")?,
                ScopeSet::from_strs(["events:subscribe"], "allowed_scopes")?,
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

    fn make_principal_ctx(conn_id: &str) -> VerifiedPrincipalContext {
        let claims = UntrustedConnectionClaims::default();
        resolve_verified_principal_context(
            &StaticAuth,
            &StaticAuthorizer,
            ConnectionId::new(conn_id).expect("valid conn"),
            Some(&claims),
        )
        .expect("verified principal context")
    }

    #[test]
    fn poisoned_supervisor_lock_fails_closed_and_quarantines_on_drop() {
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

        assert!(matches!(
            supervisor.state(),
            Err(CoreError::ConnectionLifecycle { .. })
        ));
        assert!(matches!(
            supervisor.close(TerminalReason::Normal),
            Err(CoreError::ConnectionLifecycle { .. })
        ));
        assert_eq!(
            controller.snapshot().expect("snapshot").active_connections,
            1
        );

        let dbg = format!("{supervisor:?}");
        assert!(dbg.contains("poisoned: true"));
        assert!(!dbg.contains("conn-sup-poison"));

        // P1-A: Dropping a poisoned supervisor quarantines its lease instead of releasing it!
        drop(supervisor);
        assert_eq!(
            controller.snapshot().expect("snapshot").active_connections,
            1
        );
        assert_eq!(controller.quarantined_connections(), Ok(1));
    }

    #[test]
    fn p1_c_closed_cannot_be_observed_while_l2_release_is_in_flight_call_and_principal() {
        // Test BOTH ConnectionSupervisor and PrincipalConnectionSupervisor.
        let controller = Arc::new(AdmissionController::with_limits(4, 2).expect("limits"));

        // 1. Call supervisor: pause deterministically between L3 extraction and L2 release.
        let sup = Arc::new(ConnectionSupervisor::new(
            make_ctx("conn-p1c-call"),
            LifecyclePolicy::default(),
        ));
        assert_eq!(sup.admit(&controller), Ok(true));
        let entered = Arc::new(Barrier::new(2));
        let proceed = Arc::new(Barrier::new(2));
        let e1 = Arc::clone(&entered);
        let p1 = Arc::clone(&proceed);
        sup.inner.set_before_lease_release_hook(move || {
            e1.wait();
            p1.wait();
        });

        let sup_close = Arc::clone(&sup);
        let close_handle = std::thread::spawn(move || sup_close.close(TerminalReason::Normal));

        // Wait until lease has been extracted from L3 and L2 release is paused in-flight.
        entered.wait();
        assert_eq!(sup.state(), Ok(ConnectionState::Closing));
        assert_eq!(sup.outcome(), Ok(None));
        assert_eq!(
            sup.accounting().unwrap().lease_release_state,
            LeaseReleaseState::ReleaseInProgress
        );
        assert!(sup.accounting().unwrap().lease_active);
        assert!(!sup.accounting().unwrap().lease_released);
        assert_eq!(sup.wait_closed_timeout(Duration::from_millis(15)), Ok(None));
        assert_eq!(controller.snapshot().unwrap().active_connections, 1);

        // Allow L2 release to complete -> NOW Closed / ConfirmedClean is published!
        proceed.wait();
        let outcome = close_handle.join().unwrap().expect("close ok");
        assert_eq!(outcome.state(), ConnectionState::Closed);
        assert_eq!(
            outcome.termination_confirmation(),
            TerminationConfirmation::ConfirmedClean
        );
        assert_eq!(
            sup.accounting().unwrap().lease_release_state,
            LeaseReleaseState::Released
        );
        assert_eq!(controller.snapshot().unwrap().active_connections, 0);

        // 2. Principal supervisor: same deterministic pause, plus L2 poison -> NO false ConfirmedClean!
        let p_ctrl = Arc::new(AdmissionController::with_limits(4, 2).expect("limits"));
        let p_sup = Arc::new(PrincipalConnectionSupervisor::new(
            make_principal_ctx("conn-p1c-principal"),
            LifecyclePolicy::default(),
        ));
        assert_eq!(p_sup.admit(&p_ctrl), Ok(true));

        let p_entered = Arc::new(Barrier::new(2));
        let p_proceed = Arc::new(Barrier::new(2));
        let pe = Arc::clone(&p_entered);
        let pp = Arc::clone(&p_proceed);
        p_sup.inner.set_before_lease_release_hook(move || {
            pe.wait();
            pp.wait();
        });

        let p_sup_close = Arc::clone(&p_sup);
        let p_close_handle = std::thread::spawn(move || p_sup_close.close(TerminalReason::Normal));

        p_entered.wait();
        assert_eq!(p_sup.state(), Ok(ConnectionState::Closing));
        assert_eq!(p_sup.outcome(), Ok(None));
        assert_eq!(
            p_sup.accounting().unwrap().lease_release_state,
            LeaseReleaseState::ReleaseInProgress
        );

        // Poison L2 BEFORE letting lease.release() run!
        p_ctrl.poison_lock_for_test();
        p_proceed.wait();

        let err = p_close_handle.join().unwrap().unwrap_err();
        assert_eq!(err, CoreError::AdmissionStatePoisoned);

        // Outcome MUST be Failed + UnverifiedOrUnresolved (NEVER Closed / ConfirmedClean!).
        let failed_outcome = p_sup.outcome().unwrap().expect("terminal outcome recorded");
        assert_eq!(failed_outcome.state(), ConnectionState::Failed);
        assert_eq!(failed_outcome.reason(), TerminalReason::CleanupFailed);
        assert_eq!(
            failed_outcome.termination_confirmation(),
            TerminationConfirmation::UnverifiedOrUnresolved
        );
        assert_eq!(
            p_sup.accounting().unwrap().lease_release_state,
            LeaseReleaseState::ReleaseFailed
        );
        assert!(p_sup.accounting().unwrap().lease_active);
        assert!(!p_sup.accounting().unwrap().lease_released);
    }

    #[test]
    fn p1_d_companion_stale_release_ok_false_never_records_closed_confirmed_clean() {
        let controller = AdmissionController::with_limits(4, 2).expect("limits");
        let lease = controller
            .acquire(make_ctx("conn-stale-rel"))
            .expect("acquire");
        // Release the lease BEFORE constructing an internal supervisor state directly to simulate
        // a stale/already-gone reservation in L2 when release_lease_outside_lock runs.
        assert_eq!(lease.release(), Ok(true));

        // Public from_admitted_lease MUST reject it outright.
        assert!(matches!(
            ConnectionSupervisor::from_admitted_lease(lease, LifecyclePolicy::default()),
            Err(CoreError::InvalidLease { .. })
        ));

        // Now verify release_lease_outside_lock directly against a stale lease inside SupervisorInner.
        let lease2 = controller
            .acquire(make_ctx("conn-stale-rel-2"))
            .expect("acquire 2");
        assert_eq!(lease2.release(), Ok(true));
        let mut sm = ConnectionLifecycleStateMachine::new();
        sm.transition(ConnectionState::Authenticating).unwrap();
        sm.transition(ConnectionState::Admitted).unwrap();
        let inner = SupervisorInner::new(
            LifecyclePolicy::default(),
            sm,
            Some(ManagedLease::Call(lease2)),
        );

        let err = inner.close(TerminalReason::Normal).unwrap_err();
        assert!(matches!(err, CoreError::InvalidLease { .. }));

        // Outcome MUST be Failed + UnverifiedOrUnresolved + StaleOrMismatched (NEVER Closed!).
        let outcome = inner.outcome().unwrap().expect("terminal outcome");
        assert_eq!(outcome.state(), ConnectionState::Failed);
        assert_eq!(outcome.reason(), TerminalReason::CleanupFailed);
        assert_eq!(
            outcome.termination_confirmation(),
            TerminationConfirmation::UnverifiedOrUnresolved
        );
        assert_eq!(
            inner.accounting().unwrap().lease_release_state,
            LeaseReleaseState::StaleOrMismatched
        );
        assert!(!inner.accounting().unwrap().lease_released);
    }
}

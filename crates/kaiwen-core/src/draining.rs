//! Instance-scoped connection draining, admission linearization, and lifecycle coordination (`GW1.3-B2`).
//!
//! Mirrors Python `kaiwen_gateway.core.draining` with pure `std` primitives (`Arc`, `Mutex`,
//! `Condvar`, `HashMap`, `VecDeque`, `std::thread::scope`) and zero external runtime crates (`D10`).
//!
//! # Mandatory Design Gates Enforced
//! - **Gate E (Existing Controller Ownership):** [`InstanceDrainCoordinator::with_controller`] is
//!   fallible and rejects any [`AdmissionController`] that already holds active or quarantined
//!   leases (or is poisoned). The coordinator owns its controller by value and never exposes raw
//!   acquisition handles.
//! - **Gate F (Honest Pure-`std` Drain Execution):** Phase 1 performs bounded observation waits
//!   up to `grace_period`. Phase 2 performs non-blocking cancellation fan-out across ALL remaining
//!   unclosed candidates, then closes them via bounded `std::thread::scope` lanes (capped at
//!   [`MAX_DRAIN_CLOSE_LANES`], strictly joined before `drain()` returns — zero detached threads).
//!   If one supervisor's synchronous cleanup callback blocks indefinitely, other lanes continue
//!   closing all remaining connections, and `wait_stopped_timeout()` provides bounded observation
//!   (`Ok(None)` while in progress) without falsely declaring `STOPPED`.
//! - **Gate G (Worker Startup vs. Drain Linearization):** [`InstanceDrainCoordinator::start_workers_for_call`]
//!   and [`InstanceDrainCoordinator::start_workers_for_principal`] check `InstanceDrainState::Accepting`
//!   under `L1` before starting workers under `L3`, preventing unmanaged worker startup after
//!   `Accepting -> Draining`.
//! - **Strict Lock Hierarchy (`L1 -> L2 -> L3`):**
//!   - `L1`: `InstanceDrainCoordinator` state lock (short O(1) critical sections only).
//!   - `L2`: owned `AdmissionController` state lock.
//!   - `L3`: `ConnectionSupervisor` / `PrincipalConnectionSupervisor` state lock.
//!
//!   No callbacks, telemetry sinks, or blocking waits execute while `L1`, `L2`, or `L3` are held.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::admission::{AdmissionController, AdmissionSnapshot};
use crate::config::CoreConfig;
use crate::error::CoreError;
use crate::identity::{
    ConnectionId, TenantId, VerifiedConnectionContext, VerifiedPrincipalContext,
};
use crate::lifecycle::{
    ConnectionOutcome, ConnectionState, LifecyclePolicy, TerminalReason, TerminationConfirmation,
};
use crate::supervisor::{
    release_quarantined_connection, ConnectionSupervisor, ExternalIsolationAuthorizer,
    ExternalIsolationBoundary, LeaseReleaseState, PrincipalConnectionSupervisor, WorkerGuard,
};
#[cfg(feature = "experimental-ffi-drain")]
use crate::supervisor::{
    FfiManagedHandle, FfiPilotConnectionSupervisor, FfiPilotPrincipalSupervisor,
};
use crate::telemetry::{
    CoreTelemetrySnapshot, NoopTelemetrySink, ReadinessReason, ReadinessStatus, TelemetryEvent,
    TelemetrySink, TerminalOutcomeBreakdown,
};

/// Default graceful drain period in seconds, aligned with Python `DrainPolicy.grace_period`.
pub const DEFAULT_GRACE_PERIOD_SECONDS: f64 = 10.0;

/// Default force-close timeout in seconds, aligned with Python `DrainPolicy.force_close_timeout`.
pub const DEFAULT_FORCE_CLOSE_TIMEOUT_SECONDS: f64 = 5.0;

/// Bounded number of scoped helper lanes used during Phase 2 force-close (`Gate F`).
/// Strictly joined by `std::thread::scope` before `drain()` returns (zero detached threads).
pub const MAX_DRAIN_CLOSE_LANES: usize = 4;

/// Guarded states representing the lifecycle of an [`InstanceDrainCoordinator`], aligned with
/// Python `InstanceDrainState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InstanceDrainState {
    /// Actively accepting new managed connections and worker starts.
    Accepting,
    /// Rejecting new admissions and draining existing managed connections.
    Draining,
    /// Terminal stopped state after orchestrated drain has concluded.
    Stopped,
}

const ALLOWED_FROM_ACCEPTING: &[InstanceDrainState] =
    &[InstanceDrainState::Draining, InstanceDrainState::Stopped];
const ALLOWED_FROM_DRAINING: &[InstanceDrainState] = &[InstanceDrainState::Stopped];
const ALLOWED_FROM_STOPPED: &[InstanceDrainState] = &[];

impl InstanceDrainState {
    /// Canonical wire/diagnostic string matching Python `InstanceDrainState.value`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepting => "ACCEPTING",
            Self::Draining => "DRAINING",
            Self::Stopped => "STOPPED",
        }
    }

    /// Return `true` if `Accepting`.
    #[must_use]
    pub const fn is_accepting(self) -> bool {
        matches!(self, Self::Accepting)
    }

    /// Return `true` if `Draining`.
    #[must_use]
    pub const fn is_draining(self) -> bool {
        matches!(self, Self::Draining)
    }

    /// Return `true` if `Stopped`.
    #[must_use]
    pub const fn is_stopped(self) -> bool {
        matches!(self, Self::Stopped)
    }

    /// Return `true` if terminal (`Stopped`).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Stopped)
    }

    /// Exact allowed one-step transitions matching Python `_ALLOWED_DRAIN_TRANSITIONS`.
    #[must_use]
    pub const fn allowed_transitions(self) -> &'static [Self] {
        match self {
            Self::Accepting => ALLOWED_FROM_ACCEPTING,
            Self::Draining => ALLOWED_FROM_DRAINING,
            Self::Stopped => ALLOWED_FROM_STOPPED,
        }
    }

    /// Return `true` if transitioning directly from `self` to `target` is permitted.
    #[must_use]
    pub fn can_transition_to(self, target: Self) -> bool {
        self.allowed_transitions().contains(&target)
    }
}

impl fmt::Display for InstanceDrainState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated timeout policy governing instance draining phases, aligned with Python `DrainPolicy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrainPolicy {
    grace_period: Duration,
    force_close_timeout: Duration,
}

impl DrainPolicy {
    /// Construct a validated [`DrainPolicy`] (`grace_period >= 0`, `force_close_timeout > 0`).
    ///
    /// # Errors
    /// Returns [`CoreError::Configuration`] if `force_close_timeout` is zero.
    pub fn new(grace_period: Duration, force_close_timeout: Duration) -> Result<Self, CoreError> {
        if force_close_timeout.is_zero() {
            return Err(CoreError::config_field(
                "force_close_timeout",
                "must be strictly positive",
            ));
        }
        Ok(Self {
            grace_period,
            force_close_timeout,
        })
    }

    /// Construct a validated [`DrainPolicy`] from floating-point seconds, matching Python bounds.
    ///
    /// # Errors
    /// Returns [`CoreError::Configuration`] if `grace_period` is negative/non-finite or
    /// `force_close_timeout` is non-positive/non-finite or exceeds `Duration` bounds.
    pub fn from_seconds(grace_seconds: f64, force_close_seconds: f64) -> Result<Self, CoreError> {
        if !grace_seconds.is_finite() || grace_seconds < 0.0 {
            return Err(CoreError::config_field(
                "grace_period",
                "must be a non-negative finite number",
            ));
        }
        let grace_period = Duration::try_from_secs_f64(grace_seconds).map_err(|_| {
            CoreError::config_field("grace_period", "exceeds representable Duration bounds")
        })?;

        if !force_close_seconds.is_finite() || force_close_seconds <= 0.0 {
            return Err(CoreError::config_field(
                "force_close_timeout",
                "must be a strictly positive finite number",
            ));
        }
        let force_close_timeout =
            Duration::try_from_secs_f64(force_close_seconds).map_err(|_| {
                CoreError::config_field(
                    "force_close_timeout",
                    "exceeds representable Duration bounds",
                )
            })?;

        Self::new(grace_period, force_close_timeout)
    }

    /// Configured graceful drain period.
    #[must_use]
    pub const fn grace_period(&self) -> Duration {
        self.grace_period
    }

    /// Configured force-close observation timeout.
    #[must_use]
    pub const fn force_close_timeout(&self) -> Duration {
        self.force_close_timeout
    }
}

impl Default for DrainPolicy {
    fn default() -> Self {
        Self {
            grace_period: Duration::from_secs(10),
            force_close_timeout: Duration::from_secs(5),
        }
    }
}

/// Fixed upper bound for retained secret-safe historical failure summaries (Tier 3, ADR-0014).
pub const MAX_HISTORICAL_FAILURE_SUMMARIES: usize = 256;

/// Secret-safe, bounded-cardinality summary of a compacted `Failed/ConfirmedClean` supervisor.
///
/// Contains zero identity labels (`connection_id`, `tenant_id`, `call_id`, `principal_id`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HistoricalFailureSummary {
    /// Terminal connection state (`ConnectionState::Failed`).
    pub state: ConnectionState,
    /// Canonical terminal reason.
    pub reason: TerminalReason,
    /// Verified termination confirmation (`TerminationConfirmation::ConfirmedClean`).
    pub confirmation: TerminationConfirmation,
}

/// Immutable, secret-safe historical summary of an executed instance drain (`GW1.3-B2`).
///
/// Guarantees exact conservative cohort partition:
/// `initial_connections == graceful_completions + force_closed + unresolved_connections`.
///
/// Historical reports never change after creation; live capacity changes (such as late worker
/// exits or authorized quarantine recovery) are observed separately via
/// [`InstanceDrainCoordinator::admission_snapshot`], [`InstanceDrainCoordinator::telemetry_snapshot`],
/// and [`InstanceDrainCoordinator::current_unresolved_connections`].
#[derive(Clone, Copy, PartialEq)]
pub struct DrainReport {
    /// Managed connections present when draining began.
    pub initial_connections: usize,
    /// Connections that reached `CLOSED` + `ConfirmedClean` + verified lease release in Phase 1.
    pub graceful_completions: usize,
    /// Connections that reached `CLOSED` + `ConfirmedClean` + verified lease release in Phase 2.
    pub force_closed: usize,
    /// Orthogonal count of cohort connections whose terminal state was `FAILED`.
    pub failed_outcomes: usize,
    /// Cohort connections in `FAILED`, non-terminal, unverified termination, or active lease.
    pub unresolved_connections: usize,
    /// Physically reconciled `Failed/ConfirmedClean` supervisors compacted into bounded Tier 2/3
    /// accounting prior to `begin_drain()` (ADR-0014). Preserves Option A shutdown semantics so
    /// historical operational failures are never silently converted into `ShutdownOutcome::Clean`.
    pub failed_reconciled_before_drain: u64,
    /// Active leases remaining in the owned `AdmissionController` at drain completion.
    pub active_leases_remaining: usize,
    /// Quarantined leases observed in the owned `AdmissionController` at drain completion.
    pub quarantined_leases_remaining: usize,
    /// Whether either Phase 1 (`grace_period`) or Phase 2 (`force_close_timeout`) expired.
    pub deadline_exceeded: bool,
    /// Terminal drain state (`STOPPED`).
    pub final_state: InstanceDrainState,
    /// Monotonic elapsed seconds of the orchestrated drain.
    pub duration_seconds: f64,
}

impl fmt::Display for DrainReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DrainReport(final_state='{}', initial={}, graceful={}, force_closed={}, failed={}, unresolved={}, failed_reconciled_before_drain={}, active_leases={}, quarantined={}, deadline_exceeded={})",
            self.final_state.as_str(),
            self.initial_connections,
            self.graceful_completions,
            self.force_closed,
            self.failed_outcomes,
            self.unresolved_connections,
            self.failed_reconciled_before_drain,
            self.active_leases_remaining,
            self.quarantined_leases_remaining,
            self.deadline_exceeded
        )
    }
}

impl fmt::Debug for DrainReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Clone)]
enum ManagedSupervisor {
    Call(Arc<ConnectionSupervisor>),
    Principal(Arc<PrincipalConnectionSupervisor>),
    #[cfg(feature = "experimental-ffi-drain")]
    FfiCall(FfiManagedHandle),
    #[cfg(feature = "experimental-ffi-drain")]
    FfiPrincipal(FfiManagedHandle),
}

impl ManagedSupervisor {
    fn connection_id(&self) -> &ConnectionId {
        match self {
            Self::Call(sup) => sup.connection_id(),
            Self::Principal(sup) => sup.connection_id(),
            #[cfg(feature = "experimental-ffi-drain")]
            Self::FfiCall(sup) | Self::FfiPrincipal(sup) => sup.connection_id(),
        }
    }

    fn request_cancellation(&self) {
        match self {
            Self::Call(sup) => sup.request_cancellation(),
            Self::Principal(sup) => sup.request_cancellation(),
            #[cfg(feature = "experimental-ffi-drain")]
            Self::FfiCall(sup) | Self::FfiPrincipal(sup) => sup.request_cancellation(),
        }
    }

    fn close(&self, reason: TerminalReason) -> Result<ConnectionOutcome, CoreError> {
        match self {
            Self::Call(sup) => sup.close(reason),
            Self::Principal(sup) => sup.close(reason),
            #[cfg(feature = "experimental-ffi-drain")]
            Self::FfiCall(sup) | Self::FfiPrincipal(sup) => sup.close(reason),
        }
    }

    fn wait_closed_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Option<ConnectionOutcome>, CoreError> {
        match self {
            Self::Call(sup) => sup.wait_closed_timeout(timeout),
            Self::Principal(sup) => sup.wait_closed_timeout(timeout),
            #[cfg(feature = "experimental-ffi-drain")]
            Self::FfiCall(sup) | Self::FfiPrincipal(sup) => sup.wait_closed_timeout(timeout),
        }
    }

    fn outcome(&self) -> Result<Option<ConnectionOutcome>, CoreError> {
        match self {
            Self::Call(sup) => sup.outcome(),
            Self::Principal(sup) => sup.outcome(),
            #[cfg(feature = "experimental-ffi-drain")]
            Self::FfiCall(sup) | Self::FfiPrincipal(sup) => sup.outcome(),
        }
    }

    fn is_cleanly_closed_and_released(&self) -> bool {
        let Ok(Some(outcome)) = self.outcome() else {
            return false;
        };
        let Ok(acc) = self.accounting() else {
            return false;
        };
        outcome.state() == ConnectionState::Closed
            && outcome.termination_confirmation() == TerminationConfirmation::ConfirmedClean
            && acc.lease_release_state == LeaseReleaseState::Released
            && !acc.lease_active
    }

    fn is_reconciled_failed_and_released(&self) -> bool {
        let Ok(Some(outcome)) = self.outcome() else {
            return false;
        };
        let Ok(acc) = self.accounting() else {
            return false;
        };
        outcome.state() == ConnectionState::Failed
            && outcome.termination_confirmation() == TerminationConfirmation::ConfirmedClean
            && acc.lease_release_state == LeaseReleaseState::Released
            && !acc.lease_active
            && acc.outstanding_workers == 0
            && acc.outstanding_cleanups == 0
            && acc.unresolved_cleanups == 0
    }

    fn is_failed(&self) -> bool {
        matches!(self.outcome(), Ok(Some(o)) if o.state() == ConnectionState::Failed)
    }

    fn accounting(&self) -> Result<crate::supervisor::ResourceAccountingSnapshot, CoreError> {
        match self {
            Self::Call(sup) => sup.accounting(),
            Self::Principal(sup) => sup.accounting(),
            #[cfg(feature = "experimental-ffi-drain")]
            Self::FfiCall(sup) | Self::FfiPrincipal(sup) => sup.accounting(),
        }
    }

    fn request_external_isolation_handoff(
        &self,
        authorizer: &dyn ExternalIsolationAuthorizer,
        boundary: &ExternalIsolationBoundary,
    ) -> Result<bool, CoreError> {
        match self {
            Self::Call(sup) => sup.request_external_isolation_handoff(authorizer, boundary),
            Self::Principal(sup) => sup.request_external_isolation_handoff(authorizer, boundary),
            #[cfg(feature = "experimental-ffi-drain")]
            Self::FfiCall(_) | Self::FfiPrincipal(_) => Err(CoreError::IdentityAuthorization {
                reason: "external isolation handoff is not supported for FFI pilot supervisors",
            }),
        }
    }

    fn is_live_unresolved(&self, drain_state: InstanceDrainState) -> bool {
        match (self.outcome(), self.accounting()) {
            (Ok(Some(outcome)), Ok(acc)) => {
                acc.lease_active
                    || acc.outstanding_workers > 0
                    || acc.outstanding_cleanups > 0
                    || (!acc.external_isolation_confirmed
                        && (outcome.state() != ConnectionState::Closed
                            || outcome.termination_confirmation()
                                != TerminationConfirmation::ConfirmedClean
                            || acc.unresolved_cleanups > 0))
            }
            (Ok(None), Ok(acc)) => {
                if drain_state == InstanceDrainState::Accepting {
                    acc.unresolved_cleanups > 0
                } else {
                    acc.lease_active
                        || acc.outstanding_workers > 0
                        || acc.outstanding_cleanups > 0
                        || acc.unresolved_cleanups > 0
                }
            }
            (Err(_), _) | (_, Err(_)) => true,
        }
    }
}

struct ManagedEntry {
    supervisor: ManagedSupervisor,
    telemetry_recorded: bool,
}

#[derive(Default)]
struct TelemetryCounters {
    admissions_accepted: u64,
    admissions_rejected_duplicate: u64,
    admissions_rejected_global_limit: u64,
    admissions_rejected_tenant_limit: u64,
    admissions_rejected_draining: u64,
    admissions_failed_poisoned: u64,
    closed_total: u64,
    failed_total: u64,
    rejected_total: u64,
    confirmed_clean_total: u64,
    unverified_termination_total: u64,
    quarantined_recovered_total: u64,
    managed_isolation_recovered_total: u64,
    terminal_outcomes: TerminalOutcomeBreakdown,
}

struct DrainCoordinatorState {
    drain_state: InstanceDrainState,
    supervisors: HashMap<ConnectionId, ManagedEntry>,
    retired_supervisors_total: u64,
    failed_reconciled_retired_total: u64,
    historical_failure_summaries: VecDeque<HistoricalFailureSummary>,
    dropped_historical_failure_summaries: u64,
    report: Option<DrainReport>,
    drain_error: Option<CoreError>,
    counters: TelemetryCounters,
}

impl DrainCoordinatorState {
    fn new() -> Self {
        Self {
            drain_state: InstanceDrainState::Accepting,
            supervisors: HashMap::new(),
            retired_supervisors_total: 0,
            failed_reconciled_retired_total: 0,
            historical_failure_summaries: VecDeque::new(),
            dropped_historical_failure_summaries: 0,
            report: None,
            drain_error: None,
            counters: TelemetryCounters::default(),
        }
    }

    fn record_reconciled_failure_compaction(&mut self, outcome: &ConnectionOutcome) {
        self.failed_reconciled_retired_total =
            self.failed_reconciled_retired_total.saturating_add(1);
        if self.historical_failure_summaries.len() >= MAX_HISTORICAL_FAILURE_SUMMARIES {
            let _ = self.historical_failure_summaries.pop_front();
            self.dropped_historical_failure_summaries =
                self.dropped_historical_failure_summaries.saturating_add(1);
        }
        self.historical_failure_summaries
            .push_back(HistoricalFailureSummary {
                state: outcome.state(),
                reason: outcome.reason(),
                confirmation: outcome.termination_confirmation(),
            });
    }

    fn transition_to(&mut self, target: InstanceDrainState) -> Result<(), CoreError> {
        if !self.drain_state.can_transition_to(target) {
            return Err(CoreError::InvalidDrainTransition {
                from: self.drain_state.as_str(),
                to: target.as_str(),
            });
        }
        self.drain_state = target;
        Ok(())
    }
}

/// Instance-scoped coordinator owning an [`AdmissionController`], linearizing admission and
/// worker startup against graceful draining, and providing bounded-cardinality telemetry and
/// truthful readiness (`GW1.3-B2`).
pub struct InstanceDrainCoordinator {
    controller: AdmissionController,
    policy: DrainPolicy,
    supervisor_policy: LifecyclePolicy,
    telemetry_sink: Arc<dyn TelemetrySink>,
    draining_flag: Arc<AtomicBool>,
    state: Mutex<DrainCoordinatorState>,
    stopped_cvar: Condvar,
}

struct DrainExecutionGuard<'a> {
    coordinator: &'a InstanceDrainCoordinator,
    armed: bool,
}

impl<'a> DrainExecutionGuard<'a> {
    const fn new(coordinator: &'a InstanceDrainCoordinator) -> Self {
        Self {
            coordinator,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for DrainExecutionGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.coordinator
                .abort_incomplete_drain("drain execution aborted unexpectedly");
        }
    }
}

enum PendingDrainAction {
    ReturnCompleted(Result<DrainReport, CoreError>),
    WaitForInFlight,
    Execute(DrainPolicy, Vec<ManagedSupervisor>, u64),
}

/// Owned, RAII handle representing a single-flight drain whose authoritative
/// `Accepting -> Draining` admission-closing transition has already completed under `L1`.
///
/// Calling [`PendingDrain::finish`] executes the potentially blocking drain phases (telemetry,
/// grace period, force-close lanes, and `STOPPED` publication), making it safe to initiate
/// admission closure synchronously and offload [`PendingDrain::finish`] to a blocking worker
/// pool without any polling/synchronization timeout race.
///
/// If a `PendingDrain` owning the active drain execution is dropped without calling
/// [`PendingDrain::finish`], its `Drop` implementation transitions `Draining -> Stopped` with
/// [`CoreError::DrainFailed`] and wakes all single-flight waiters. Abandoning an
/// execution-owning `PendingDrain` is strictly a **fail-closed drain failure**, NOT successful
/// resource termination: admitted leases are not prematurely released and no clean
/// [`DrainReport`] is fabricated. Dropping a secondary `WaitForInFlight` `PendingDrain`
/// safely no-ops without cancelling or invalidating the primary execution.
pub struct PendingDrain {
    coordinator: Arc<InstanceDrainCoordinator>,
    action: Option<PendingDrainAction>,
}

impl PendingDrain {
    /// Execute the remaining potentially blocking drain phases and return the immutable
    /// [`DrainReport`].
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] (or the underlying admission-poisoning error) if
    /// drain orchestration fails.
    pub fn finish(mut self) -> Result<DrainReport, CoreError> {
        let Some(action) = self.action.take() else {
            return Err(CoreError::DrainFailed {
                reason: "pending drain handle already consumed",
            });
        };
        self.coordinator.complete_drain_action(action)
    }
}

impl Drop for PendingDrain {
    fn drop(&mut self) {
        if matches!(
            self.action.take(),
            Some(PendingDrainAction::Execute(_, _, _))
        ) {
            self.coordinator
                .abort_incomplete_drain("pending drain handle dropped before finish()");
        }
    }
}

impl fmt::Debug for PendingDrain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingDrain")
            .field("active", &self.action.is_some())
            .finish_non_exhaustive()
    }
}

impl InstanceDrainCoordinator {
    /// Construct a coordinator owning a fresh [`AdmissionController`] sized from `config`.
    #[must_use]
    pub fn from_config(
        config: &CoreConfig,
        policy: DrainPolicy,
        supervisor_policy: LifecyclePolicy,
    ) -> Self {
        Self {
            controller: AdmissionController::from_config(config),
            policy,
            supervisor_policy,
            telemetry_sink: Arc::new(NoopTelemetrySink),
            draining_flag: Arc::new(AtomicBool::new(false)),
            state: Mutex::new(DrainCoordinatorState::new()),
            stopped_cvar: Condvar::new(),
        }
    }

    /// Construct a coordinator taking ownership of an existing [`AdmissionController`] (`Gate E`).
    ///
    /// Fails closed if `controller` is poisoned or already holds any active or quarantined leases
    /// outside coordinator management.
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if `controller` is poisoned, or
    /// [`CoreError::Configuration`] if `controller` has non-zero active or quarantined leases.
    pub fn with_controller(
        controller: AdmissionController,
        policy: DrainPolicy,
        supervisor_policy: LifecyclePolicy,
    ) -> Result<Self, CoreError> {
        let snap = controller.snapshot()?;
        let quarantined = controller.quarantined_connections()?;
        if snap.active_connections != 0 || quarantined != 0 {
            return Err(CoreError::config_field(
                "controller",
                "AdmissionController must have zero active or quarantined leases before coordinator transfer",
            ));
        }
        Ok(Self {
            controller,
            policy,
            supervisor_policy,
            telemetry_sink: Arc::new(NoopTelemetrySink),
            draining_flag: Arc::new(AtomicBool::new(false)),
            state: Mutex::new(DrainCoordinatorState::new()),
            stopped_cvar: Condvar::new(),
        })
    }

    /// Attach a custom pure-`std` [`TelemetrySink`] (builder helper).
    #[must_use]
    pub fn with_telemetry_sink(mut self, sink: Arc<dyn TelemetrySink>) -> Self {
        self.telemetry_sink = sink;
        self
    }

    /// Configured default drain policy.
    #[must_use]
    pub const fn policy(&self) -> DrainPolicy {
        self.policy
    }

    /// Configured default per-connection lifecycle policy.
    #[must_use]
    pub const fn supervisor_policy(&self) -> LifecyclePolicy {
        self.supervisor_policy
    }

    /// Current drain state.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned.
    pub fn state(&self) -> Result<InstanceDrainState, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
            reason: "coordinator state lock is poisoned",
        })?;
        Ok(guard.drain_state)
    }

    /// Read-only capacity snapshot from the coordinator-owned [`AdmissionController`].
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if `L2` is poisoned.
    pub fn admission_snapshot(&self) -> Result<AdmissionSnapshot, CoreError> {
        self.controller.snapshot()
    }

    /// Read-only count of active connections for `tenant_id`.
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if `L2` is poisoned.
    pub fn active_connections_for_tenant(&self, tenant_id: &TenantId) -> Result<usize, CoreError> {
        self.controller.active_connections_for_tenant(tenant_id)
    }

    /// Return `true` if `connection_id` currently holds an active lease in the owned controller.
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if `L2` is poisoned.
    pub fn has_active_connection(&self, connection_id: &ConnectionId) -> Result<bool, CoreError> {
        self.controller.has_active_connection(connection_id)
    }

    /// Read-only count of quarantined leases in the owned [`AdmissionController`].
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if `L2` is poisoned.
    pub fn quarantined_connections(&self) -> Result<usize, CoreError> {
        self.controller.quarantined_connections()
    }

    /// Return `true` if `connection_id` is currently quarantined in the owned controller.
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if `L2` is poisoned.
    pub fn is_quarantined_connection(
        &self,
        connection_id: &ConnectionId,
    ) -> Result<bool, CoreError> {
        self.controller.is_quarantined_connection(connection_id)
    }

    /// Return immutable historical [`DrainReport`] once `STOPPED`, or `None` while accepting/draining.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned.
    pub fn report(&self) -> Result<Option<DrainReport>, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
            reason: "coordinator state lock is poisoned",
        })?;
        Ok(guard.report)
    }

    /// Invoke the configured [`TelemetrySink`] strictly outside all internal locks (`L1`/`L2`/`L3`).
    ///
    /// Best-effort telemetry policy (`P1-A`): any panic raised by a user-supplied sink is isolated
    /// via `catch_unwind` so telemetry failures can never abort admission, pruning, quarantine
    /// recovery, or drain completion, nor cause divergent drain outcomes across concurrent or
    /// subsequent callers.
    fn emit_telemetry(&self, event: TelemetryEvent) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            self.telemetry_sink.record(event);
        }));
    }

    /// Live count of managed supervisors currently unresolved.
    ///
    /// State-aware semantics (`P2`):
    /// - While `ACCEPTING`, healthy non-terminal connections are normal active traffic and are not
    ///   counted as unresolved; only connections with failed/unverified terminal outcomes, active
    ///   unresolved cleanup obligations, or poisoned supervisor state are counted.
    /// - While `DRAINING` or `STOPPED`, any non-terminal supervisor still holding an active lease,
    ///   outstanding worker, or pending/blocked cleanup is counted alongside failed, unverified,
    ///   or poisoned supervisors.
    /// - Updates dynamically as non-terminal connections complete or unresolved obligations are
    ///   discharged via authorized external isolation handoffs (while conservatively retaining
    ///   connections whose immutable terminal outcome is `FAILED` without confirmed isolation;
    ///   late worker exits update live admission capacity separately) without mutating any
    ///   historical [`DrainReport`].
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned.
    pub fn current_unresolved_connections(&self) -> Result<usize, CoreError> {
        // Snapshot drain state and supervisor arcs under L1, then inspect L3 strictly outside L1.
        let (drain_state, supervisors): (InstanceDrainState, Vec<ManagedSupervisor>) = {
            let guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
                reason: "coordinator state lock is poisoned",
            })?;
            let sups = guard
                .supervisors
                .values()
                .map(|entry| entry.supervisor.clone())
                .collect();
            (guard.drain_state, sups)
        };
        Ok(supervisors
            .iter()
            .filter(|s| s.is_live_unresolved(drain_state))
            .count())
    }

    /// Atomically admit a verified call-scoped connection under `L1 -> L2` linearization.
    ///
    /// Once `drain()` has transitioned the coordinator to `DRAINING` or `STOPPED`, returns
    /// `Err(CoreError::InstanceDraining)` with zero capacity allocation.
    ///
    /// # Errors
    /// Returns [`CoreError::InstanceDraining`], [`CoreError::DuplicateConnectionAdmission`],
    /// [`CoreError::GlobalCapacityExceeded`], [`CoreError::TenantCapacityExceeded`],
    /// [`CoreError::AdmissionStatePoisoned`], or [`CoreError::DrainFailed`].
    pub fn admit_connection(
        &self,
        context: VerifiedConnectionContext,
        supervisor_policy: Option<LifecyclePolicy>,
    ) -> Result<Arc<ConnectionSupervisor>, CoreError> {
        let effective_policy = supervisor_policy.unwrap_or(self.supervisor_policy);
        let conn_id = context.connection_id().clone();

        let (result, pruned_event, event) = {
            let mut guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
                reason: "coordinator state lock is poisoned",
            })?;

            if guard.drain_state == InstanceDrainState::Accepting {
                let pruned_ev = Self::prune_if_cleanly_closed(&mut guard, &conn_id);

                if let std::collections::hash_map::Entry::Vacant(slot) =
                    guard.supervisors.entry(conn_id)
                {
                    // L1 -> L2 atomic reservation.
                    match self.controller.acquire(context) {
                        Ok(lease) => {
                            match ConnectionSupervisor::from_admitted_lease_with_drain_flag(
                                lease,
                                effective_policy,
                                Some(Arc::clone(&self.draining_flag)),
                            ) {
                                Ok(sup) => {
                                    let sup_arc = Arc::new(sup);
                                    slot.insert(ManagedEntry {
                                        supervisor: ManagedSupervisor::Call(Arc::clone(&sup_arc)),
                                        telemetry_recorded: false,
                                    });
                                    guard.counters.admissions_accepted += 1;
                                    (Ok(sup_arc), pruned_ev, TelemetryEvent::AdmissionAccepted)
                                }
                                Err(err) => {
                                    let ev = record_admission_error(&mut guard.counters, &err);
                                    (Err(err), pruned_ev, ev)
                                }
                            }
                        }
                        Err(err) => {
                            let ev = record_admission_error(&mut guard.counters, &err);
                            (Err(err), pruned_ev, ev)
                        }
                    }
                } else {
                    guard.counters.admissions_rejected_duplicate += 1;
                    (
                        Err(CoreError::DuplicateConnectionAdmission),
                        pruned_ev,
                        TelemetryEvent::AdmissionRejectedDuplicate,
                    )
                }
            } else {
                guard.counters.admissions_rejected_draining += 1;
                (
                    Err(CoreError::InstanceDraining),
                    None,
                    TelemetryEvent::AdmissionRejectedDraining,
                )
            }
        };

        // Emit telemetry strictly outside L1 and L2 (best-effort, panic-isolated).
        if let Some(ev) = pruned_event {
            self.emit_telemetry(ev);
        }
        self.emit_telemetry(event);
        result
    }

    /// Atomically admit a verified non-call principal connection under `L1 -> L2` linearization.
    ///
    /// # Errors
    /// Returns [`CoreError::InstanceDraining`], [`CoreError::DuplicateConnectionAdmission`],
    /// [`CoreError::GlobalCapacityExceeded`], [`CoreError::TenantCapacityExceeded`],
    /// [`CoreError::AdmissionStatePoisoned`], or [`CoreError::DrainFailed`].
    pub fn admit_principal_connection(
        &self,
        context: VerifiedPrincipalContext,
        supervisor_policy: Option<LifecyclePolicy>,
    ) -> Result<Arc<PrincipalConnectionSupervisor>, CoreError> {
        let effective_policy = supervisor_policy.unwrap_or(self.supervisor_policy);
        let conn_id = context.connection_id().clone();

        let (result, pruned_event, event) = {
            let mut guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
                reason: "coordinator state lock is poisoned",
            })?;

            if guard.drain_state == InstanceDrainState::Accepting {
                let pruned_ev = Self::prune_if_cleanly_closed(&mut guard, &conn_id);

                if let std::collections::hash_map::Entry::Vacant(slot) =
                    guard.supervisors.entry(conn_id)
                {
                    match self.controller.acquire_principal(context) {
                        Ok(lease) => {
                            match PrincipalConnectionSupervisor::from_admitted_lease_with_drain_flag(
                                lease,
                                effective_policy,
                                Some(Arc::clone(&self.draining_flag)),
                            ) {
                                Ok(sup) => {
                                    let sup_arc = Arc::new(sup);
                                    slot.insert(ManagedEntry {
                                        supervisor: ManagedSupervisor::Principal(Arc::clone(
                                            &sup_arc,
                                        )),
                                        telemetry_recorded: false,
                                    });
                                    guard.counters.admissions_accepted += 1;
                                    (Ok(sup_arc), pruned_ev, TelemetryEvent::AdmissionAccepted)
                                }
                                Err(err) => {
                                    let ev = record_admission_error(&mut guard.counters, &err);
                                    (Err(err), pruned_ev, ev)
                                }
                            }
                        }
                        Err(err) => {
                            let ev = record_admission_error(&mut guard.counters, &err);
                            (Err(err), pruned_ev, ev)
                        }
                    }
                } else {
                    guard.counters.admissions_rejected_duplicate += 1;
                    (
                        Err(CoreError::DuplicateConnectionAdmission),
                        pruned_ev,
                        TelemetryEvent::AdmissionRejectedDuplicate,
                    )
                }
            } else {
                guard.counters.admissions_rejected_draining += 1;
                (
                    Err(CoreError::InstanceDraining),
                    None,
                    TelemetryEvent::AdmissionRejectedDraining,
                )
            }
        };

        if let Some(ev) = pruned_event {
            self.emit_telemetry(ev);
        }
        self.emit_telemetry(event);
        result
    }

    /// Coordinator-linearized worker startup for a managed call supervisor (`Gate G`).
    ///
    /// Acquires `L1` to verify `InstanceDrainState::Accepting` and that `supervisor` is managed
    /// by this coordinator, then starts workers under `L3` (`L1 -> L3`). Rejects with
    /// [`CoreError::InstanceDraining`] if `drain()` has already begun.
    ///
    /// # Errors
    /// Returns [`CoreError::InstanceDraining`], [`CoreError::ConnectionLifecycle`],
    /// [`CoreError::InvalidConnectionTransition`], or [`CoreError::DrainFailed`].
    pub fn start_workers_for_call(
        &self,
        supervisor: &Arc<ConnectionSupervisor>,
        count: usize,
    ) -> Result<Vec<WorkerGuard>, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
            reason: "coordinator state lock is poisoned",
        })?;
        if guard.drain_state != InstanceDrainState::Accepting {
            return Err(CoreError::InstanceDraining);
        }
        let is_managed = guard
            .supervisors
            .get(supervisor.connection_id())
            .is_some_and(
                |entry| matches!(&entry.supervisor, ManagedSupervisor::Call(s) if Arc::ptr_eq(s, supervisor)),
            );
        if !is_managed {
            return Err(CoreError::ConnectionLifecycle {
                reason: "supervisor is not managed by this InstanceDrainCoordinator",
            });
        }
        // L1 -> L3 (O(1) state transition and guard allocation; zero callbacks or waits).
        supervisor.start_workers(count)
    }

    /// Coordinator-linearized worker startup for a managed principal supervisor (`Gate G`).
    ///
    /// # Errors
    /// Returns [`CoreError::InstanceDraining`], [`CoreError::ConnectionLifecycle`],
    /// [`CoreError::InvalidConnectionTransition`], or [`CoreError::DrainFailed`].
    pub fn start_workers_for_principal(
        &self,
        supervisor: &Arc<PrincipalConnectionSupervisor>,
        count: usize,
    ) -> Result<Vec<WorkerGuard>, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
            reason: "coordinator state lock is poisoned",
        })?;
        if guard.drain_state != InstanceDrainState::Accepting {
            return Err(CoreError::InstanceDraining);
        }
        let is_managed = guard
            .supervisors
            .get(supervisor.connection_id())
            .is_some_and(
                |entry| matches!(&entry.supervisor, ManagedSupervisor::Principal(s) if Arc::ptr_eq(s, supervisor)),
            );
        if !is_managed {
            return Err(CoreError::ConnectionLifecycle {
                reason: "principal supervisor is not managed by this InstanceDrainCoordinator",
            });
        }
        supervisor.start_workers(count)
    }

    /// Current number of supervisors retained in coordinator inventory (live, closing,
    /// unresolved, or not-yet-retired). Distinct from lifetime `admissions_accepted`.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned.
    pub fn managed_connection_count(&self) -> Result<usize, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
            reason: "coordinator state lock is poisoned",
        })?;
        Ok(guard.supervisors.len())
    }

    /// Cumulative number of cleanly closed supervisors retired from coordinator inventory.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned.
    pub fn retired_connection_count(&self) -> Result<u64, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
            reason: "coordinator state lock is poisoned",
        })?;
        Ok(guard.retired_supervisors_total)
    }

    /// Targeted `O(1)` retirement of a specific managed call supervisor when cleanly closed.
    ///
    /// Retires the entry from coordinator inventory **only** when ALL of the following hold:
    /// 1. The coordinator is still in [`InstanceDrainState::Accepting`] (never hides an entry from
    ///    an in-flight or completed drain snapshot).
    /// 2. The entry stored under `supervisor.connection_id()` matches the exact `Arc` instance
    ///    (`Arc::ptr_eq`), preventing stale or foreign handles from retiring a newer supervisor.
    /// 3. `supervisor.is_cleanly_closed_and_released()` is `true` (`Closed` + `ConfirmedClean` +
    ///    verified lease release + zero unresolved obligations).
    ///
    /// Terminal telemetry is recorded at most once under `L1` and emitted to [`TelemetrySink`]
    /// strictly **after** releasing `L1`.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned.
    pub fn retire_closed_connection(
        &self,
        supervisor: &Arc<ConnectionSupervisor>,
    ) -> Result<bool, CoreError> {
        self.retire_if_matching(supervisor.connection_id(), false, |managed| {
            matches!(managed, ManagedSupervisor::Call(current) if Arc::ptr_eq(current, supervisor))
        })
    }

    /// Targeted `O(1)` retirement of a specific managed principal supervisor when cleanly closed.
    ///
    /// Enforces the exact same eligibility, ownership-identity (`Arc::ptr_eq`), drain-linearization,
    /// and lock-free telemetry emission invariants as [`Self::retire_closed_connection`].
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned.
    pub fn retire_closed_principal_connection(
        &self,
        supervisor: &Arc<PrincipalConnectionSupervisor>,
    ) -> Result<bool, CoreError> {
        self.retire_if_matching(supervisor.connection_id(), false, |managed| {
            matches!(managed, ManagedSupervisor::Principal(current) if Arc::ptr_eq(current, supervisor))
        })
    }

    /// Targeted `O(1)` compaction of a physically reconciled call supervisor (`Closed/ConfirmedClean`
    /// OR `Failed/ConfirmedClean` with verified lease release and zero remaining worker/cleanup
    /// obligations) while `Accepting` (ADR-0014).
    ///
    /// Physically unresolved supervisors (`Failed/Unverified`, active lease, outstanding workers,
    /// unresolved cleanups, or poisoned locks) are NEVER retired.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned.
    pub fn retire_reconciled_connection(
        &self,
        supervisor: &Arc<ConnectionSupervisor>,
    ) -> Result<bool, CoreError> {
        self.retire_if_matching(supervisor.connection_id(), true, |managed| {
            matches!(managed, ManagedSupervisor::Call(current) if Arc::ptr_eq(current, supervisor))
        })
    }

    /// Targeted `O(1)` compaction of a physically reconciled principal supervisor (`Closed/ConfirmedClean`
    /// OR `Failed/ConfirmedClean` with verified lease release) while `Accepting` (ADR-0014).
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned.
    pub fn retire_reconciled_principal_connection(
        &self,
        supervisor: &Arc<PrincipalConnectionSupervisor>,
    ) -> Result<bool, CoreError> {
        self.retire_if_matching(supervisor.connection_id(), true, |managed| {
            matches!(managed, ManagedSupervisor::Principal(current) if Arc::ptr_eq(current, supervisor))
        })
    }

    /// Return the monotonic count of physically reconciled `Failed/ConfirmedClean` supervisors
    /// compacted into bounded Tier 2/3 accounting (ADR-0014).
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned.
    pub fn failed_reconciled_retired_count(&self) -> Result<u64, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
            reason: "coordinator state lock is poisoned",
        })?;
        Ok(guard.failed_reconciled_retired_total)
    }

    /// Return a cloned snapshot of retained Tier 3 secret-safe historical failure summaries
    /// (bounded at [`MAX_HISTORICAL_FAILURE_SUMMARIES`]).
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned.
    pub fn historical_failure_summaries(&self) -> Result<Vec<HistoricalFailureSummary>, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
            reason: "coordinator state lock is poisoned",
        })?;
        Ok(guard.historical_failure_summaries.iter().copied().collect())
    }

    /// Return the number of Tier 3 diagnostic failure summaries evicted due to the fixed ring bound.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned.
    pub fn dropped_historical_failure_summaries(&self) -> Result<u64, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
            reason: "coordinator state lock is poisoned",
        })?;
        Ok(guard.dropped_historical_failure_summaries)
    }

    /// Prune all physically reconciled supervisors (`Closed/ConfirmedClean` and
    /// `Failed/ConfirmedClean` with verified lease release) while `Accepting` (ADR-0014).
    ///
    /// Physically unresolved supervisors are NEVER pruned.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned.
    pub fn prune_reconciled_connections(&self) -> Result<usize, CoreError> {
        let (pruned, events) = {
            let mut guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
                reason: "coordinator state lock is poisoned",
            })?;
            if guard.drain_state != InstanceDrainState::Accepting {
                return Ok(0);
            }
            let mut events = Vec::new();
            let mut closed_ids = Vec::new();
            let mut failed_reconciled: Vec<(ConnectionId, ConnectionOutcome)> = Vec::new();
            let DrainCoordinatorState {
                supervisors,
                counters,
                ..
            } = &mut *guard;
            for (conn_id, entry) in supervisors.iter_mut() {
                if let Ok(Some(outcome)) = entry.supervisor.outcome() {
                    if !entry.telemetry_recorded {
                        record_terminal_outcome(counters, &outcome);
                        entry.telemetry_recorded = true;
                        events.push(TelemetryEvent::ConnectionTerminated {
                            state: outcome.state(),
                            reason: outcome.reason(),
                            confirmation: outcome.termination_confirmation(),
                        });
                    }
                    if entry.supervisor.is_cleanly_closed_and_released() {
                        closed_ids.push(conn_id.clone());
                    } else if entry.supervisor.is_reconciled_failed_and_released() {
                        failed_reconciled.push((conn_id.clone(), outcome));
                    }
                }
            }
            let closed_count = closed_ids.len();
            for id in closed_ids {
                guard.supervisors.remove(&id);
            }
            guard.retired_supervisors_total = guard
                .retired_supervisors_total
                .saturating_add(u64::try_from(closed_count).unwrap_or(u64::MAX));

            let failed_count = failed_reconciled.len();
            for (id, outcome) in failed_reconciled {
                if guard.supervisors.remove(&id).is_some() {
                    guard.record_reconciled_failure_compaction(&outcome);
                }
            }
            (closed_count.saturating_add(failed_count), events)
        };

        for ev in events {
            self.emit_telemetry(ev);
        }
        Ok(pruned)
    }

    fn retire_if_matching<F>(
        &self,
        conn_id: &ConnectionId,
        allow_reconciled_failed: bool,
        matches_instance: F,
    ) -> Result<bool, CoreError>
    where
        F: FnOnce(&ManagedSupervisor) -> bool,
    {
        let (retired, event) = {
            let mut guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
                reason: "coordinator state lock is poisoned",
            })?;
            if guard.drain_state != InstanceDrainState::Accepting {
                return Ok(false);
            }
            let retirement_kind = guard.supervisors.get(conn_id).and_then(|entry| {
                if !matches_instance(&entry.supervisor) {
                    return None;
                }
                let outcome = entry.supervisor.outcome().ok().flatten()?;
                if entry.supervisor.is_cleanly_closed_and_released() {
                    Some((true, outcome)) // cleanly closed
                } else if allow_reconciled_failed
                    && entry.supervisor.is_reconciled_failed_and_released()
                {
                    Some((false, outcome)) // reconciled failed
                } else {
                    None
                }
            });
            let Some((is_clean_closed, outcome)) = retirement_kind else {
                return Ok(false);
            };
            let mut emitted = None;
            if let Some(mut entry) = guard.supervisors.remove(conn_id) {
                if !entry.telemetry_recorded {
                    record_terminal_outcome(&mut guard.counters, &outcome);
                    entry.telemetry_recorded = true;
                    emitted = Some(TelemetryEvent::ConnectionTerminated {
                        state: outcome.state(),
                        reason: outcome.reason(),
                        confirmation: outcome.termination_confirmation(),
                    });
                }
                if is_clean_closed {
                    guard.retired_supervisors_total =
                        guard.retired_supervisors_total.saturating_add(1);
                } else {
                    guard.record_reconciled_failure_compaction(&outcome);
                }
                (true, emitted)
            } else {
                (false, None)
            }
        };

        if let Some(ev) = event {
            self.emit_telemetry(ev);
        }
        Ok(retired)
    }

    /// Prune cleanly `Closed` + `ConfirmedClean` + released supervisors from coordinator inventory
    /// while `Accepting` (keeps memory bounded and records terminal telemetry at most once).
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned.
    pub fn prune_closed_connections(&self) -> Result<usize, CoreError> {
        let (pruned, events) = {
            let mut guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
                reason: "coordinator state lock is poisoned",
            })?;
            if guard.drain_state != InstanceDrainState::Accepting {
                return Ok(0);
            }
            let mut events = Vec::new();
            let mut to_remove = Vec::new();
            let DrainCoordinatorState {
                supervisors,
                counters,
                ..
            } = &mut *guard;
            for (conn_id, entry) in supervisors.iter_mut() {
                if let Ok(Some(outcome)) = entry.supervisor.outcome() {
                    if !entry.telemetry_recorded {
                        record_terminal_outcome(counters, &outcome);
                        entry.telemetry_recorded = true;
                        events.push(TelemetryEvent::ConnectionTerminated {
                            state: outcome.state(),
                            reason: outcome.reason(),
                            confirmation: outcome.termination_confirmation(),
                        });
                    }
                    if entry.supervisor.is_cleanly_closed_and_released() {
                        to_remove.push(conn_id.clone());
                    }
                }
            }
            let count = to_remove.len();
            for id in to_remove {
                guard.supervisors.remove(&id);
            }
            guard.retired_supervisors_total = guard
                .retired_supervisors_total
                .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
            (count, events)
        };

        for ev in events {
            self.emit_telemetry(ev);
        }
        Ok(pruned)
    }

    fn prune_if_cleanly_closed(
        guard: &mut DrainCoordinatorState,
        conn_id: &ConnectionId,
    ) -> Option<TelemetryEvent> {
        let should_prune = guard
            .supervisors
            .get(conn_id)
            .is_some_and(|entry| entry.supervisor.is_cleanly_closed_and_released());
        let mut emitted = None;
        if should_prune {
            if let Some(entry) = guard.supervisors.get_mut(conn_id) {
                if !entry.telemetry_recorded {
                    if let Ok(Some(outcome)) = entry.supervisor.outcome() {
                        record_terminal_outcome(&mut guard.counters, &outcome);
                        entry.telemetry_recorded = true;
                        emitted = Some(TelemetryEvent::ConnectionTerminated {
                            state: outcome.state(),
                            reason: outcome.reason(),
                            confirmation: outcome.termination_confirmation(),
                        });
                    }
                }
            }
            if guard.supervisors.remove(conn_id).is_some() {
                guard.retired_supervisors_total = guard.retired_supervisors_total.saturating_add(1);
            }
        }
        emitted
    }

    fn abort_incomplete_drain(&self, reason: &'static str) {
        if let Ok(mut guard) = self.state.lock() {
            if guard.drain_state != InstanceDrainState::Stopped {
                guard.drain_error = Some(CoreError::DrainFailed { reason });
                guard.drain_state = InstanceDrainState::Stopped;
                self.stopped_cvar.notify_all();
            }
        }
    }

    fn prepare_drain_action(
        &self,
        policy: Option<DrainPolicy>,
    ) -> Result<PendingDrainAction, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
            reason: "coordinator state lock is poisoned",
        })?;

        match guard.drain_state {
            InstanceDrainState::Stopped => {
                if let Some(err) = guard.drain_error.clone() {
                    Ok(PendingDrainAction::ReturnCompleted(Err(err)))
                } else if let Some(report) = guard.report {
                    Ok(PendingDrainAction::ReturnCompleted(Ok(report)))
                } else {
                    Ok(PendingDrainAction::ReturnCompleted(Err(
                        CoreError::DrainFailed {
                            reason: "coordinator reached STOPPED without DrainReport",
                        },
                    )))
                }
            }
            InstanceDrainState::Draining => Ok(PendingDrainAction::WaitForInFlight),
            InstanceDrainState::Accepting => {
                guard.transition_to(InstanceDrainState::Draining)?;
                // P1-2: Signal Gate G drain flag atomically under L1 so direct
                // `sup.start_workers()` fails immediately even during grace_period.
                self.draining_flag.store(true, Ordering::Release);
                let active_policy = policy.unwrap_or(self.policy);
                let snapshot: Vec<ManagedSupervisor> = guard
                    .supervisors
                    .values()
                    .map(|e| e.supervisor.clone())
                    .collect();
                let failed_reconciled_before_drain = guard.failed_reconciled_retired_total;
                Ok(PendingDrainAction::Execute(
                    active_policy,
                    snapshot,
                    failed_reconciled_before_drain,
                ))
            }
        }
    }

    fn complete_drain_action(&self, action: PendingDrainAction) -> Result<DrainReport, CoreError> {
        match action {
            PendingDrainAction::ReturnCompleted(res) => res,
            PendingDrainAction::WaitForInFlight => self.wait_stopped(),
            PendingDrainAction::Execute(
                active_policy,
                initial_supervisors,
                failed_reconciled_before_drain,
            ) => {
                // RAII unwind guard ensures any unexpected non-telemetry panic inside
                // execute_drain transitions Draining -> Stopped, records DrainFailed, and wakes
                // all single-flight waiters.
                let mut exec_guard = DrainExecutionGuard::new(self);
                self.emit_telemetry(TelemetryEvent::DrainStateChanged {
                    state: InstanceDrainState::Draining,
                });
                match self.execute_drain(
                    active_policy,
                    &initial_supervisors,
                    failed_reconciled_before_drain,
                ) {
                    Ok(report) => {
                        exec_guard.disarm();
                        Ok(report)
                    }
                    Err(err) => {
                        // P1-B: Propagate the exact drain failure (e.g. AdmissionStatePoisoned)
                        // coherently to the initiator and all concurrent/subsequent waiters.
                        let transitioned_to_stopped = if let Ok(mut guard) = self.state.lock() {
                            if guard.drain_state == InstanceDrainState::Stopped {
                                false
                            } else {
                                guard.drain_error = Some(err.clone());
                                guard.drain_state = InstanceDrainState::Stopped;
                                self.stopped_cvar.notify_all();
                                true
                            }
                        } else {
                            false
                        };
                        exec_guard.disarm();
                        if transitioned_to_stopped {
                            self.emit_telemetry(TelemetryEvent::DrainStateChanged {
                                state: InstanceDrainState::Stopped,
                            });
                        }
                        Err(err)
                    }
                }
            }
        }
    }

    /// Synchronously initiate single-flight draining under `L1` (`Accepting -> Draining` +
    /// `draining_flag = true`), closing Call/Principal admission and Gate G worker startup
    /// immediately without executing any blocking sleeps, telemetry, or cleanup callbacks.
    ///
    /// Callers MUST invoke [`PendingDrain::finish`] (for example on `spawn_blocking`) to execute
    /// the potentially blocking drain phases and publish the immutable [`DrainReport`].
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned.
    pub fn begin_drain(
        self: &Arc<Self>,
        policy: Option<DrainPolicy>,
    ) -> Result<PendingDrain, CoreError> {
        let action = self.prepare_drain_action(policy)?;
        Ok(PendingDrain {
            coordinator: Arc::clone(self),
            action: Some(action),
        })
    }

    /// Initiate single-flight graceful draining and bounded-lane cooperative force-close (`Gate F`).
    ///
    /// Idempotent: concurrent or repeated callers share the single drain execution and receive
    /// the identical immutable [`DrainReport`].
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned or drain
    /// orchestration itself failed.
    pub fn drain(&self, policy: Option<DrainPolicy>) -> Result<DrainReport, CoreError> {
        let action = self.prepare_drain_action(policy)?;
        self.complete_drain_action(action)
    }

    fn run_force_close_lanes(
        unclosed_candidates: Vec<ManagedSupervisor>,
        force_close_timeout: Duration,
    ) -> bool {
        if unclosed_candidates.is_empty() {
            return false;
        }
        for sup in &unclosed_candidates {
            sup.request_cancellation();
        }
        let force_deadline = Instant::now().checked_add(force_close_timeout);
        let lane_count = unclosed_candidates.len().min(MAX_DRAIN_CLOSE_LANES);
        if lane_count == 1 {
            let _ = unclosed_candidates[0].close(TerminalReason::Cancelled);
        } else {
            let queue = Mutex::new(VecDeque::from(unclosed_candidates));
            std::thread::scope(|scope| {
                for _ in 0..lane_count {
                    scope.spawn(|| loop {
                        let next = queue.lock().ok().and_then(|mut q| q.pop_front());
                        let Some(sup) = next else {
                            break;
                        };
                        let _ = sup.close(TerminalReason::Cancelled);
                    });
                }
            });
        }
        force_deadline.is_some_and(|dl| Instant::now() >= dl)
    }

    fn run_graceful_phase(
        initial_supervisors: &[ManagedSupervisor],
        start: Instant,
        grace_period: Duration,
    ) -> (HashSet<ConnectionId>, bool) {
        let mut graceful_ids: HashSet<ConnectionId> = HashSet::new();
        let mut pending: Vec<ManagedSupervisor> = Vec::new();
        for sup in initial_supervisors {
            if sup.is_cleanly_closed_and_released() {
                graceful_ids.insert(sup.connection_id().clone());
            } else {
                pending.push(sup.clone());
            }
        }

        let mut deadline_exceeded = false;
        if !pending.is_empty() && !grace_period.is_zero() {
            let grace_deadline = start.checked_add(grace_period);
            for sup in &pending {
                let remaining = grace_deadline.map_or(Duration::MAX, |dl| {
                    dl.saturating_duration_since(Instant::now())
                });
                if remaining.is_zero() {
                    deadline_exceeded = true;
                    break;
                }
                if let Ok(None) = sup.wait_closed_timeout(remaining) {
                    deadline_exceeded = true;
                }
            }
        }

        for sup in &pending {
            if sup.is_cleanly_closed_and_released() {
                graceful_ids.insert(sup.connection_id().clone());
            }
        }

        (graceful_ids, deadline_exceeded)
    }

    fn execute_drain(
        &self,
        policy: DrainPolicy,
        initial_supervisors: &[ManagedSupervisor],
        failed_reconciled_before_drain: u64,
    ) -> Result<DrainReport, CoreError> {
        let start = Instant::now();
        let initial_count = initial_supervisors.len();
        let (graceful_ids, mut deadline_exceeded) =
            Self::run_graceful_phase(initial_supervisors, start, policy.grace_period());

        let graceful_completions = graceful_ids.len();
        let unclosed_candidates: Vec<ManagedSupervisor> = initial_supervisors
            .iter()
            .filter(|s| !graceful_ids.contains(s.connection_id()))
            .cloned()
            .collect();

        if Self::run_force_close_lanes(unclosed_candidates, policy.force_close_timeout()) {
            deadline_exceeded = true;
        }

        // Phase 3: Conservative cohort accounting (exact mathematical partition).
        let mut force_closed = 0usize;
        let mut unresolved_connections = 0usize;
        let mut failed_outcomes = 0usize;

        for sup in initial_supervisors {
            if sup.is_failed() {
                failed_outcomes += 1;
            }
            if graceful_ids.contains(sup.connection_id()) {
                continue;
            }
            if sup.is_cleanly_closed_and_released() {
                force_closed += 1;
            } else {
                unresolved_connections += 1;
            }
        }

        // P1-B: Fail closed if the owned AdmissionController lock (L2) is poisoned; never
        // fabricate active or quarantined lease totals from fallback defaults.
        let active_leases_remaining = self.controller.snapshot()?.active_connections;
        let quarantined_leases_remaining = self.controller.quarantined_connections()?;
        let duration_seconds = start.elapsed().as_secs_f64();

        let report = DrainReport {
            initial_connections: initial_count,
            graceful_completions,
            force_closed,
            failed_outcomes,
            unresolved_connections,
            failed_reconciled_before_drain,
            active_leases_remaining,
            quarantined_leases_remaining,
            deadline_exceeded,
            final_state: InstanceDrainState::Stopped,
            duration_seconds,
        };

        // Record terminal telemetry at most once per managed supervisor, transition to STOPPED,
        // store immutable report, and wake all single-flight drain waiters.
        let mut terminal_events = Vec::new();
        {
            let mut guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
                reason: "coordinator state lock is poisoned",
            })?;
            let DrainCoordinatorState {
                supervisors,
                counters,
                ..
            } = &mut *guard;
            for entry in supervisors.values_mut() {
                if !entry.telemetry_recorded {
                    if let Ok(Some(outcome)) = entry.supervisor.outcome() {
                        record_terminal_outcome(counters, &outcome);
                        entry.telemetry_recorded = true;
                        terminal_events.push(TelemetryEvent::ConnectionTerminated {
                            state: outcome.state(),
                            reason: outcome.reason(),
                            confirmation: outcome.termination_confirmation(),
                        });
                    }
                }
            }
            guard.transition_to(InstanceDrainState::Stopped)?;
            guard.report = Some(report);
            self.stopped_cvar.notify_all();
        }

        for ev in terminal_events {
            self.emit_telemetry(ev);
        }
        self.emit_telemetry(TelemetryEvent::DrainStateChanged {
            state: InstanceDrainState::Stopped,
        });

        Ok(report)
    }

    /// Block until the coordinator reaches `STOPPED` and return the immutable [`DrainReport`].
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned or drain failed.
    pub fn wait_stopped(&self) -> Result<DrainReport, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
            reason: "coordinator state lock is poisoned",
        })?;
        while guard.drain_state != InstanceDrainState::Stopped {
            guard = self
                .stopped_cvar
                .wait(guard)
                .map_err(|_| CoreError::DrainFailed {
                    reason: "coordinator state lock is poisoned",
                })?;
        }
        if let Some(err) = guard.drain_error.clone() {
            return Err(err);
        }
        guard.report.ok_or(CoreError::DrainFailed {
            reason: "coordinator reached STOPPED without DrainReport",
        })
    }

    /// Bounded observation wait for `STOPPED` without detaching threads or mutating state.
    ///
    /// Returns `Ok(None)` if draining is still in progress when `timeout` elapses (`Gate F`).
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if the coordinator lock is poisoned or drain failed.
    pub fn wait_stopped_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Option<DrainReport>, CoreError> {
        let deadline = Instant::now().checked_add(timeout);
        let mut guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
            reason: "coordinator state lock is poisoned",
        })?;
        while guard.drain_state != InstanceDrainState::Stopped {
            if let Some(dl) = deadline {
                let remaining = dl.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(None);
                }
                guard = self
                    .stopped_cvar
                    .wait_timeout(guard, remaining)
                    .map_err(|_| CoreError::DrainFailed {
                        reason: "coordinator state lock is poisoned",
                    })?
                    .0;
            } else {
                guard = self
                    .stopped_cvar
                    .wait(guard)
                    .map_err(|_| CoreError::DrainFailed {
                        reason: "coordinator state lock is poisoned",
                    })?;
            }
        }
        if let Some(err) = guard.drain_error.clone() {
            return Err(err);
        }
        Ok(guard.report)
    }

    /// Release a quarantined connection slot inside the coordinator-owned [`AdmissionController`]
    /// through a host-controlled [`ExternalIsolationAuthorizer`].
    ///
    /// Executes strictly outside `L1` and `L2`. Updates live quarantine telemetry without
    /// modifying any historical [`DrainReport`].
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`], [`CoreError::IdentityAuthorization`], or
    /// the authorizer's error if denied/mismatched.
    pub fn release_quarantined_connection(
        &self,
        connection_id: &ConnectionId,
        authorizer: &dyn ExternalIsolationAuthorizer,
        boundary: &ExternalIsolationBoundary,
    ) -> Result<bool, CoreError> {
        let released =
            release_quarantined_connection(&self.controller, connection_id, authorizer, boundary)?;
        if released {
            if let Ok(mut guard) = self.state.lock() {
                guard.counters.quarantined_recovered_total += 1;
            }
            self.emit_telemetry(TelemetryEvent::QuarantinedConnectionRecovered);
        }
        Ok(released)
    }

    /// Authorize and execute an external isolation handoff for a connection managed by this
    /// coordinator (whether still held by a live unresolved supervisor or already quarantined in
    /// the owned [`AdmissionController`]).
    ///
    /// Executes strictly outside `L1`, `L2`, and `L3`, preserves exact reservation-generation
    /// binding and [`ExternalIsolationAuthorizer`] authority, never converts `FAILED` into
    /// `CLOSED`, and never mutates any historical [`DrainReport`] or double-counts terminal
    /// outcomes.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if `L1` is poisoned, [`CoreError::AdmissionStatePoisoned`]
    /// if `L2` is poisoned, [`CoreError::IdentityAuthorization`] if the authorizer denies or
    /// mismatches, or [`CoreError::ConnectionLifecycle`] if the supervisor is not in `CLOSING` or
    /// `FAILED` state (or `L3` is poisoned).
    pub fn request_external_isolation_handoff(
        &self,
        connection_id: &ConnectionId,
        authorizer: &dyn ExternalIsolationAuthorizer,
        boundary: &ExternalIsolationBoundary,
    ) -> Result<bool, CoreError> {
        // Snapshot the managed supervisor Arc under L1, then drop L1 before invoking L3/authorizer.
        let managed = {
            let guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
                reason: "coordinator state lock is poisoned",
            })?;
            guard
                .supervisors
                .get(connection_id)
                .map(|entry| entry.supervisor.clone())
        };

        if let Some(sup) = managed {
            let released = sup.request_external_isolation_handoff(authorizer, boundary)?;
            if released {
                if let Ok(mut guard) = self.state.lock() {
                    guard.counters.managed_isolation_recovered_total += 1;
                }
                self.emit_telemetry(TelemetryEvent::ManagedIsolationRecovered);
                return Ok(true);
            }
        }

        // Fall back to quarantined-lease recovery in the owned AdmissionController.
        self.release_quarantined_connection(connection_id, authorizer, boundary)
    }

    /// Return a bounded-cardinality [`CoreTelemetrySnapshot`] (`G17`).
    ///
    /// Refreshes any newly terminated managed supervisors' terminal counters at most once each
    /// before constructing the snapshot.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] or [`CoreError::AdmissionStatePoisoned`] on lock poison.
    pub fn telemetry_snapshot(&self) -> Result<CoreTelemetrySnapshot, CoreError> {
        let (drain_state, managed_supervisors, supervisors, counters_snapshot, pending_events) = {
            let mut guard = self.state.lock().map_err(|_| CoreError::DrainFailed {
                reason: "coordinator state lock is poisoned",
            })?;
            let mut events = Vec::new();
            {
                let DrainCoordinatorState {
                    supervisors,
                    counters,
                    ..
                } = &mut *guard;
                for entry in supervisors.values_mut() {
                    if !entry.telemetry_recorded {
                        if let Ok(Some(outcome)) = entry.supervisor.outcome() {
                            record_terminal_outcome(counters, &outcome);
                            entry.telemetry_recorded = true;
                            events.push(TelemetryEvent::ConnectionTerminated {
                                state: outcome.state(),
                                reason: outcome.reason(),
                                confirmation: outcome.termination_confirmation(),
                            });
                        }
                    }
                }
            }
            let sups: Vec<ManagedSupervisor> = guard
                .supervisors
                .values()
                .map(|e| e.supervisor.clone())
                .collect();
            let c = &guard.counters;
            let copied = (
                c.admissions_accepted,
                c.admissions_rejected_duplicate,
                c.admissions_rejected_global_limit,
                c.admissions_rejected_tenant_limit,
                c.admissions_rejected_draining,
                c.admissions_failed_poisoned,
                c.closed_total,
                c.failed_total,
                c.rejected_total,
                c.confirmed_clean_total,
                c.unverified_termination_total,
                c.quarantined_recovered_total,
                c.managed_isolation_recovered_total,
                c.terminal_outcomes,
                guard.failed_reconciled_retired_total,
                guard.dropped_historical_failure_summaries,
            );
            (
                guard.drain_state,
                guard.supervisors.len(),
                sups,
                copied,
                events,
            )
        };

        for ev in pending_events {
            self.emit_telemetry(ev);
        }

        // Read L2 and L3 strictly outside L1 (single L2 lock via snapshot_with_quarantined).
        let (admission, quarantined_connections) = self.controller.snapshot_with_quarantined()?;
        let unresolved_connections = supervisors
            .iter()
            .filter(|s| s.is_live_unresolved(drain_state))
            .count();

        Ok(CoreTelemetrySnapshot {
            admissions_accepted: counters_snapshot.0,
            admissions_rejected_duplicate: counters_snapshot.1,
            admissions_rejected_global_limit: counters_snapshot.2,
            admissions_rejected_tenant_limit: counters_snapshot.3,
            admissions_rejected_draining: counters_snapshot.4,
            admissions_failed_poisoned: counters_snapshot.5,
            active_connections: admission.active_connections,
            available_capacity: admission.available_capacity,
            max_concurrent_connections: admission.max_concurrent_connections,
            max_connections_per_tenant: admission.max_connections_per_tenant,
            active_tenants: admission.active_tenants,
            quarantined_connections,
            managed_supervisors,
            unresolved_connections,
            closed_total: counters_snapshot.6,
            failed_total: counters_snapshot.7,
            rejected_total: counters_snapshot.8,
            confirmed_clean_total: counters_snapshot.9,
            unverified_termination_total: counters_snapshot.10,
            quarantined_recovered_total: counters_snapshot.11,
            managed_isolation_recovered_total: counters_snapshot.12,
            failed_reconciled_retired_total: counters_snapshot.14,
            dropped_historical_failure_summaries: counters_snapshot.15,
            terminal_outcomes: counters_snapshot.13,
            drain_state,
        })
    }

    /// Evaluate truthful process-local readiness strictly from measured Core state (`G17`).
    #[must_use]
    pub fn readiness(&self) -> ReadinessStatus {
        let Ok(drain_state) = self.state() else {
            return ReadinessStatus::NotReady(ReadinessReason::CoordinatorPoisoned);
        };
        match drain_state {
            InstanceDrainState::Draining => {
                return ReadinessStatus::NotReady(ReadinessReason::Draining);
            }
            InstanceDrainState::Stopped => {
                return ReadinessStatus::NotReady(ReadinessReason::Stopped);
            }
            InstanceDrainState::Accepting => {}
        }
        match self.controller.snapshot() {
            Ok(snap) => {
                if snap.available_capacity == 0 {
                    ReadinessStatus::NotReady(ReadinessReason::GlobalCapacityExhausted)
                } else {
                    ReadinessStatus::Ready
                }
            }
            Err(_) => ReadinessStatus::NotReady(ReadinessReason::AdmissionPoisoned),
        }
    }

    /// Non-blocking drain state probe for lock-safe diagnostics (`__repr__`).
    #[cfg(feature = "experimental-ffi-drain")]
    pub(crate) fn try_state_nonblocking(&self) -> Result<Option<InstanceDrainState>, CoreError> {
        match self.state.try_lock() {
            Ok(guard) => Ok(Some(guard.drain_state)),
            Err(std::sync::TryLockError::WouldBlock) => Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => Err(CoreError::DrainFailed {
                reason: "coordinator state lock is poisoned",
            }),
        }
    }
}

/// Narrowly scoped two-stage pending drain handle for the isolated experimental FFI pilot (`GW2.9`).
///
/// Dropping an unconsumed `FfiPilotPendingDrain` transitions the coordinator fail-closed to
/// `STOPPED` with `DrainFailed` and wakes waiters without prematurely releasing active leases.
#[cfg(feature = "experimental-ffi-drain")]
#[doc(hidden)]
pub struct FfiPilotPendingDrain {
    inner: PendingDrain,
}

#[cfg(feature = "experimental-ffi-drain")]
impl FfiPilotPendingDrain {
    /// Execute blocking Phase 1/2 drain to completion and return the immutable [`DrainReport`].
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] or [`CoreError::AdmissionStatePoisoned`] on failure.
    pub fn finish(self) -> Result<DrainReport, CoreError> {
        self.inner.finish()
    }
}

#[cfg(feature = "experimental-ffi-drain")]
impl fmt::Debug for FfiPilotPendingDrain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPilotPendingDrain")
            .finish_non_exhaustive()
    }
}

/// Owned, `Copy`, tear-free coordinator observability snapshot (`WP-11`).
///
/// Captured using exactly one `L1` and one `L2` lock acquisition (eliminating 9 redundant lock
/// acquisitions and preventing torn reads across readiness, admission, telemetry, and retirement
/// counters).
#[cfg(feature = "experimental-ffi-drain")]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoherentCoordinatorSnapshot {
    /// Readiness derived atomically from `(drain_state, available_capacity)`.
    pub readiness: ReadinessStatus,
    /// Full bounded-cardinality Core telemetry snapshot (`G17` + ADR-0014).
    pub telemetry: CoreTelemetrySnapshot,
    /// Cumulative cleanly closed retired supervisor count.
    pub retired_closed_connections: u64,
}

/// Narrowly scoped callback-free `InstanceDrainCoordinator` for the isolated experimental FFI
/// pilot (`GW2.9`).
///
/// Preserves Gates E/F/G, `L1 -> L2 -> L3` lock hierarchy, and ADR-0014 bounded historical
/// failure accounting without ever constructing or exposing `Verified*Context` or callbacks.
#[cfg(feature = "experimental-ffi-drain")]
#[doc(hidden)]
pub struct FfiPilotDrainCoordinator {
    inner: Arc<InstanceDrainCoordinator>,
}

#[cfg(feature = "experimental-ffi-drain")]
impl FfiPilotDrainCoordinator {
    /// Construct a fresh coordinator owning a clean [`AdmissionController`] (`Gate E`).
    ///
    /// # Errors
    /// Returns [`CoreError::Configuration`] or [`CoreError::AdmissionStatePoisoned`].
    pub fn with_limits(
        max_concurrent_connections: usize,
        max_connections_per_tenant: usize,
        policy: DrainPolicy,
        supervisor_policy: LifecyclePolicy,
    ) -> Result<Self, CoreError> {
        let controller = AdmissionController::with_limits(
            max_concurrent_connections,
            max_connections_per_tenant,
        )?;
        let inner =
            InstanceDrainCoordinator::with_controller(controller, policy, supervisor_policy)?;
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    fn admit_ffi_inner<T>(
        &self,
        connection_id: ConnectionId,
        tenant_id: &TenantId,
        supervisor_policy: Option<LifecyclePolicy>,
        is_principal: bool,
        build: impl FnOnce(
            crate::admission::FfiPilotLease,
            LifecyclePolicy,
            Arc<AtomicBool>,
        ) -> Result<(T, ManagedSupervisor), CoreError>,
    ) -> Result<T, CoreError> {
        let effective_policy = supervisor_policy.unwrap_or(self.inner.supervisor_policy);
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| CoreError::DrainFailed {
                reason: "coordinator state lock is poisoned",
            })?;
        if guard.drain_state != InstanceDrainState::Accepting {
            guard.counters.admissions_rejected_draining = guard
                .counters
                .admissions_rejected_draining
                .saturating_add(1);
            return Err(CoreError::InstanceDraining);
        }
        // Reuse cleanly closed slot if prior supervisor already released its lease.
        let _ = InstanceDrainCoordinator::prune_if_cleanly_closed(&mut guard, &connection_id);
        if guard.supervisors.contains_key(&connection_id) {
            record_admission_error(
                &mut guard.counters,
                &CoreError::DuplicateConnectionAdmission,
            );
            return Err(CoreError::DuplicateConnectionAdmission);
        }
        let lease = match self
            .inner
            .controller
            .acquire_for_ffi_pilot(connection_id.clone(), tenant_id)
        {
            Ok(lease) => lease,
            Err(err) => {
                record_admission_error(&mut guard.counters, &err);
                return Err(err);
            }
        };
        let (sup, managed) = build(
            lease,
            effective_policy,
            Arc::clone(&self.inner.draining_flag),
        )?;
        let _ = is_principal;
        guard.supervisors.insert(
            connection_id,
            ManagedEntry {
                supervisor: managed,
                telemetry_recorded: false,
            },
        );
        guard.counters.admissions_accepted = guard.counters.admissions_accepted.saturating_add(1);
        Ok(sup)
    }

    /// Atomically admit a call-scoped FFI pilot supervisor under `L1 -> L2` (`Gate G`).
    ///
    /// # Errors
    /// Returns [`CoreError::InstanceDraining`], admission capacity/duplicate errors, or poison error.
    pub fn admit_call(
        &self,
        connection_id: ConnectionId,
        tenant_id: &TenantId,
        supervisor_policy: Option<LifecyclePolicy>,
    ) -> Result<FfiPilotConnectionSupervisor, CoreError> {
        self.admit_ffi_inner(
            connection_id,
            tenant_id,
            supervisor_policy,
            false,
            |lease, policy, flag| {
                let sup = FfiPilotConnectionSupervisor::from_admitted_lease_with_drain_flag(
                    lease, policy, flag,
                )?;
                let managed = ManagedSupervisor::FfiCall(sup.managed_handle());
                Ok((sup, managed))
            },
        )
    }

    /// Atomically admit a principal-scoped FFI pilot supervisor under `L1 -> L2` (`Gate G`).
    ///
    /// # Errors
    /// Returns [`CoreError::InstanceDraining`], admission capacity/duplicate errors, or poison error.
    pub fn admit_principal(
        &self,
        connection_id: ConnectionId,
        tenant_id: &TenantId,
        supervisor_policy: Option<LifecyclePolicy>,
    ) -> Result<FfiPilotPrincipalSupervisor, CoreError> {
        self.admit_ffi_inner(
            connection_id,
            tenant_id,
            supervisor_policy,
            true,
            |lease, policy, flag| {
                let sup = FfiPilotPrincipalSupervisor::from_admitted_lease_with_drain_flag(
                    lease, policy, flag,
                )?;
                let managed = ManagedSupervisor::FfiPrincipal(sup.managed_handle());
                Ok((sup, managed))
            },
        )
    }

    /// Targeted `O(1)` retirement of a cleanly closed call supervisor (`Closed/ConfirmedClean`).
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned.
    pub fn retire_closed_connection(
        &self,
        supervisor: &FfiPilotConnectionSupervisor,
    ) -> Result<bool, CoreError> {
        self.inner
            .retire_if_matching(supervisor.connection_id(), false, |managed| {
                matches!(managed, ManagedSupervisor::FfiCall(h) if supervisor.matches_handle(h))
            })
    }

    /// Targeted `O(1)` retirement of a cleanly closed principal supervisor (`Closed/ConfirmedClean`).
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned.
    pub fn retire_closed_principal_connection(
        &self,
        supervisor: &FfiPilotPrincipalSupervisor,
    ) -> Result<bool, CoreError> {
        self.inner
            .retire_if_matching(supervisor.connection_id(), false, |managed| {
                matches!(managed, ManagedSupervisor::FfiPrincipal(h) if supervisor.matches_handle(h))
            })
    }

    /// Targeted `O(1)` ADR-0014 compaction of a reconciled call supervisor (`Closed` or `Failed`
    /// with `ConfirmedClean` + verified lease release + zero unresolved obligations).
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned.
    pub fn retire_reconciled_connection(
        &self,
        supervisor: &FfiPilotConnectionSupervisor,
    ) -> Result<bool, CoreError> {
        self.inner
            .retire_if_matching(supervisor.connection_id(), true, |managed| {
                matches!(managed, ManagedSupervisor::FfiCall(h) if supervisor.matches_handle(h))
            })
    }

    /// Targeted `O(1)` ADR-0014 compaction of a reconciled principal supervisor.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned.
    pub fn retire_reconciled_principal_connection(
        &self,
        supervisor: &FfiPilotPrincipalSupervisor,
    ) -> Result<bool, CoreError> {
        self.inner
            .retire_if_matching(supervisor.connection_id(), true, |managed| {
                matches!(managed, ManagedSupervisor::FfiPrincipal(h) if supervisor.matches_handle(h))
            })
    }

    /// Batch retirement of cleanly closed supervisors (`Closed/ConfirmedClean`).
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned.
    pub fn prune_closed_connections(&self) -> Result<usize, CoreError> {
        self.inner.prune_closed_connections()
    }

    /// Batch ADR-0014 compaction of reconciled `Closed/ConfirmedClean` and `Failed/ConfirmedClean`
    /// supervisors while `Accepting`.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned.
    pub fn prune_reconciled_connections(&self) -> Result<usize, CoreError> {
        self.inner.prune_reconciled_connections()
    }

    /// Synchronously transition `Accepting -> Draining` and return a two-stage [`FfiPilotPendingDrain`].
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned or prior drain failed.
    pub fn begin_drain(
        &self,
        policy_override: Option<DrainPolicy>,
    ) -> Result<FfiPilotPendingDrain, CoreError> {
        let pending = Arc::clone(&self.inner).begin_drain(policy_override)?;
        Ok(FfiPilotPendingDrain { inner: pending })
    }

    /// Execute full two-phase drain synchronously and return the immutable [`DrainReport`].
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] or [`CoreError::AdmissionStatePoisoned`].
    pub fn drain(&self, policy_override: Option<DrainPolicy>) -> Result<DrainReport, CoreError> {
        self.inner.drain(policy_override)
    }

    /// Block until `STOPPED` and return the immutable [`DrainReport`].
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned or drain failed.
    pub fn wait_stopped(&self) -> Result<DrainReport, CoreError> {
        self.inner.wait_stopped()
    }

    /// Bounded wait for `STOPPED` (`Ok(None)` if still draining when `timeout` expires).
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned or drain failed.
    pub fn wait_stopped_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Option<DrainReport>, CoreError> {
        self.inner.wait_stopped_timeout(timeout)
    }

    /// Current drain state.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned.
    pub fn state(&self) -> Result<InstanceDrainState, CoreError> {
        self.inner.state()
    }

    /// Non-blocking drain state probe for lock-safe `__repr__`.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned.
    pub fn try_state_nonblocking(&self) -> Result<Option<InstanceDrainState>, CoreError> {
        self.inner.try_state_nonblocking()
    }

    /// Process-local readiness evaluation (`G17`).
    #[must_use]
    pub fn readiness(&self) -> ReadinessStatus {
        self.inner.readiness()
    }

    /// Stored historical [`DrainReport`] once `STOPPED`.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned.
    pub fn report(&self) -> Result<Option<DrainReport>, CoreError> {
        self.inner.report()
    }

    /// Live [`AdmissionSnapshot`] of the owned controller.
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if poisoned.
    pub fn admission_snapshot(&self) -> Result<AdmissionSnapshot, CoreError> {
        self.inner.admission_snapshot()
    }

    /// Bounded-cardinality [`CoreTelemetrySnapshot`] (`G17` + ADR-0014).
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] or [`CoreError::AdmissionStatePoisoned`].
    pub fn telemetry_snapshot(&self) -> Result<CoreTelemetrySnapshot, CoreError> {
        self.inner.telemetry_snapshot()
    }

    /// Tear-free coherent snapshot captured in exactly one `L1` + one `L2` lock acquisition (`WP-11`).
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] or [`CoreError::AdmissionStatePoisoned`].
    #[allow(clippy::too_many_lines)]
    pub fn coherent_snapshot(&self) -> Result<CoherentCoordinatorSnapshot, CoreError> {
        let (
            drain_state,
            managed_supervisors,
            retired_closed_connections,
            supervisors,
            counters_snapshot,
            pending_events,
        ) = {
            let mut guard = self
                .inner
                .state
                .lock()
                .map_err(|_| CoreError::DrainFailed {
                    reason: "coordinator state lock is poisoned",
                })?;
            let mut events = Vec::new();
            {
                let DrainCoordinatorState {
                    supervisors,
                    counters,
                    ..
                } = &mut *guard;
                for entry in supervisors.values_mut() {
                    if !entry.telemetry_recorded {
                        if let Ok(Some(outcome)) = entry.supervisor.outcome() {
                            record_terminal_outcome(counters, &outcome);
                            entry.telemetry_recorded = true;
                            events.push(TelemetryEvent::ConnectionTerminated {
                                state: outcome.state(),
                                reason: outcome.reason(),
                                confirmation: outcome.termination_confirmation(),
                            });
                        }
                    }
                }
            }
            let sups: Vec<ManagedSupervisor> = guard
                .supervisors
                .values()
                .map(|e| e.supervisor.clone())
                .collect();
            let c = &guard.counters;
            let copied = (
                c.admissions_accepted,
                c.admissions_rejected_duplicate,
                c.admissions_rejected_global_limit,
                c.admissions_rejected_tenant_limit,
                c.admissions_rejected_draining,
                c.admissions_failed_poisoned,
                c.closed_total,
                c.failed_total,
                c.rejected_total,
                c.confirmed_clean_total,
                c.unverified_termination_total,
                c.quarantined_recovered_total,
                c.managed_isolation_recovered_total,
                c.terminal_outcomes,
                guard.failed_reconciled_retired_total,
                guard.dropped_historical_failure_summaries,
            );
            (
                guard.drain_state,
                guard.supervisors.len(),
                guard.retired_supervisors_total,
                sups,
                copied,
                events,
            )
        };

        for ev in pending_events {
            self.inner.emit_telemetry(ev);
        }

        let (admission, quarantined_connections) =
            self.inner.controller.snapshot_with_quarantined()?;
        let unresolved_connections = supervisors
            .iter()
            .filter(|s| s.is_live_unresolved(drain_state))
            .count();

        let readiness = match drain_state {
            InstanceDrainState::Draining => ReadinessStatus::NotReady(ReadinessReason::Draining),
            InstanceDrainState::Stopped => ReadinessStatus::NotReady(ReadinessReason::Stopped),
            InstanceDrainState::Accepting => {
                if admission.available_capacity == 0 {
                    ReadinessStatus::NotReady(ReadinessReason::GlobalCapacityExhausted)
                } else {
                    ReadinessStatus::Ready
                }
            }
        };

        let telemetry = CoreTelemetrySnapshot {
            admissions_accepted: counters_snapshot.0,
            admissions_rejected_duplicate: counters_snapshot.1,
            admissions_rejected_global_limit: counters_snapshot.2,
            admissions_rejected_tenant_limit: counters_snapshot.3,
            admissions_rejected_draining: counters_snapshot.4,
            admissions_failed_poisoned: counters_snapshot.5,
            active_connections: admission.active_connections,
            available_capacity: admission.available_capacity,
            max_concurrent_connections: admission.max_concurrent_connections,
            max_connections_per_tenant: admission.max_connections_per_tenant,
            active_tenants: admission.active_tenants,
            quarantined_connections,
            managed_supervisors,
            unresolved_connections,
            closed_total: counters_snapshot.6,
            failed_total: counters_snapshot.7,
            rejected_total: counters_snapshot.8,
            confirmed_clean_total: counters_snapshot.9,
            unverified_termination_total: counters_snapshot.10,
            quarantined_recovered_total: counters_snapshot.11,
            managed_isolation_recovered_total: counters_snapshot.12,
            failed_reconciled_retired_total: counters_snapshot.14,
            dropped_historical_failure_summaries: counters_snapshot.15,
            terminal_outcomes: counters_snapshot.13,
            drain_state,
        };

        Ok(CoherentCoordinatorSnapshot {
            readiness,
            telemetry,
            retired_closed_connections,
        })
    }

    /// Count of supervisors currently retained in Tier 1 inventory.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned.
    pub fn managed_connection_count(&self) -> Result<usize, CoreError> {
        self.inner.managed_connection_count()
    }

    /// Cumulative cleanly closed retired count.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned.
    pub fn retired_connection_count(&self) -> Result<u64, CoreError> {
        self.inner.retired_connection_count()
    }

    /// Cumulative ADR-0014 Tier 2 compacted `Failed/ConfirmedClean` count.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned.
    pub fn failed_reconciled_retired_count(&self) -> Result<u64, CoreError> {
        self.inner.failed_reconciled_retired_count()
    }

    /// Snapshot of ADR-0014 Tier 3 secret-safe historical failure summaries (`<= 256`).
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned.
    pub fn historical_failure_summaries(&self) -> Result<Vec<HistoricalFailureSummary>, CoreError> {
        self.inner.historical_failure_summaries()
    }

    /// Count of Tier 3 historical failure summaries evicted due to the 256-entry cap.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned.
    pub fn dropped_historical_failure_summaries(&self) -> Result<u64, CoreError> {
        self.inner.dropped_historical_failure_summaries()
    }

    /// Live count of physically unresolved connections.
    ///
    /// # Errors
    /// Returns [`CoreError::DrainFailed`] if poisoned.
    pub fn current_unresolved_connections(&self) -> Result<usize, CoreError> {
        self.inner.current_unresolved_connections()
    }
}

#[cfg(feature = "experimental-ffi-drain")]
impl fmt::Debug for FfiPilotDrainCoordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPilotDrainCoordinator")
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for InstanceDrainCoordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.state.lock() {
            Ok(guard) => f
                .debug_struct("InstanceDrainCoordinator")
                .field("state", &guard.drain_state.as_str())
                .field("managed", &guard.supervisors.len())
                .finish_non_exhaustive(),
            Err(_) => f
                .debug_struct("InstanceDrainCoordinator")
                .field("poisoned", &true)
                .finish_non_exhaustive(),
        }
    }
}

fn record_admission_error(counters: &mut TelemetryCounters, err: &CoreError) -> TelemetryEvent {
    match err {
        CoreError::DuplicateConnectionAdmission => {
            counters.admissions_rejected_duplicate =
                counters.admissions_rejected_duplicate.saturating_add(1);
            TelemetryEvent::AdmissionRejectedDuplicate
        }
        CoreError::GlobalCapacityExceeded { .. } => {
            counters.admissions_rejected_global_limit =
                counters.admissions_rejected_global_limit.saturating_add(1);
            TelemetryEvent::AdmissionRejectedGlobalLimit
        }
        CoreError::TenantCapacityExceeded { .. } => {
            counters.admissions_rejected_tenant_limit =
                counters.admissions_rejected_tenant_limit.saturating_add(1);
            TelemetryEvent::AdmissionRejectedTenantLimit
        }
        CoreError::InstanceDraining => {
            counters.admissions_rejected_draining =
                counters.admissions_rejected_draining.saturating_add(1);
            TelemetryEvent::AdmissionRejectedDraining
        }
        _ => {
            counters.admissions_failed_poisoned =
                counters.admissions_failed_poisoned.saturating_add(1);
            TelemetryEvent::AdmissionFailedPoisoned
        }
    }
}

fn record_terminal_outcome(counters: &mut TelemetryCounters, outcome: &ConnectionOutcome) {
    match outcome.state() {
        ConnectionState::Closed => counters.closed_total = counters.closed_total.saturating_add(1),
        ConnectionState::Failed => counters.failed_total = counters.failed_total.saturating_add(1),
        ConnectionState::Rejected => {
            counters.rejected_total = counters.rejected_total.saturating_add(1);
        }
        _ => {}
    }
    match outcome.termination_confirmation() {
        TerminationConfirmation::ConfirmedClean => {
            counters.confirmed_clean_total = counters.confirmed_clean_total.saturating_add(1);
        }
        TerminationConfirmation::UnverifiedOrUnresolved => {
            counters.unverified_termination_total =
                counters.unverified_termination_total.saturating_add(1);
        }
        TerminationConfirmation::NotApplicable => {}
    }
    counters.terminal_outcomes.record(
        outcome.state(),
        outcome.reason(),
        outcome.termination_confirmation(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poisoned_coordinator_fails_closed_and_reports_not_ready() {
        let coord = Arc::new(InstanceDrainCoordinator::from_config(
            &CoreConfig::default(),
            DrainPolicy::default(),
            LifecyclePolicy::default(),
        ));
        let c_clone = Arc::clone(&coord);
        let handle = std::thread::spawn(move || {
            let _guard = c_clone.state.lock().expect("unpoisoned");
            panic!("intentional panic while holding L1 coordinator lock");
        });
        assert!(handle.join().is_err());

        assert!(matches!(coord.state(), Err(CoreError::DrainFailed { .. })));
        assert!(matches!(
            coord.drain(None),
            Err(CoreError::DrainFailed { .. })
        ));
        assert!(matches!(
            coord.telemetry_snapshot(),
            Err(CoreError::DrainFailed { .. })
        ));
        assert_eq!(
            coord.readiness(),
            ReadinessStatus::NotReady(ReadinessReason::CoordinatorPoisoned)
        );
        let dbg = format!("{coord:?}");
        assert!(dbg.contains("poisoned: true"));
    }

    #[test]
    fn poisoned_owned_admission_controller_rejected_by_with_controller_and_readiness() {
        let poisoned_ctrl = AdmissionController::with_limits(4, 2).expect("limits");
        poisoned_ctrl.poison_lock_for_test();
        assert_eq!(
            InstanceDrainCoordinator::with_controller(
                poisoned_ctrl,
                DrainPolicy::default(),
                LifecyclePolicy::default(),
            )
            .unwrap_err(),
            CoreError::AdmissionStatePoisoned
        );

        let coord = InstanceDrainCoordinator::from_config(
            &CoreConfig::default(),
            DrainPolicy::default(),
            LifecyclePolicy::default(),
        );
        coord.controller.poison_lock_for_test();
        assert_eq!(
            coord.readiness(),
            ReadinessStatus::NotReady(ReadinessReason::AdmissionPoisoned)
        );
    }

    struct P1bAuth;
    impl crate::identity::ProviderAuthenticatorPort for P1bAuth {
        fn authenticate_provider(
            &self,
            _connection_id: &ConnectionId,
            _claims: &crate::identity::UntrustedConnectionClaims,
        ) -> Result<crate::identity::ProviderPrincipal, CoreError> {
            Ok(crate::identity::ProviderPrincipal::new(
                crate::identity::ProviderId::new("prov-p1b")?,
            ))
        }
    }
    struct P1bCallAuth;
    impl crate::identity::CallAuthorizationPort for P1bCallAuth {
        fn authorize_call(
            &self,
            principal: &crate::identity::ProviderPrincipal,
            _connection_id: &ConnectionId,
            _claims: &crate::identity::UntrustedConnectionClaims,
        ) -> Result<crate::identity::TenantCallBinding, CoreError> {
            Ok(crate::identity::TenantCallBinding::new(
                principal.provider_id().clone(),
                TenantId::new("tenant-p1b")?,
                crate::identity::CallId::new("call-p1b")?,
                crate::identity::ScopeSet::from_strs(["voice:connect"], "allowed_scopes")?,
                None,
            ))
        }
    }
    struct P1bPrinAuth;
    impl crate::identity::PrincipalAuthorizationPort for P1bPrinAuth {
        fn authorize_principal(
            &self,
            principal: &crate::identity::ProviderPrincipal,
            _connection_id: &ConnectionId,
            _claims: &crate::identity::UntrustedConnectionClaims,
        ) -> Result<crate::identity::TenantPrincipalBinding, CoreError> {
            Ok(crate::identity::TenantPrincipalBinding::new(
                principal.provider_id().clone(),
                TenantId::new("tenant-p1b")?,
                crate::identity::PrincipalId::new("user-p1b")?,
                crate::identity::ScopeSet::from_strs(["events:subscribe"], "allowed_scopes")?,
            ))
        }
    }

    #[test]
    fn p1_b_poisoned_admission_controller_during_drain_fails_closed_and_wakes_waiters() {
        use std::sync::Barrier;

        use crate::identity::{
            resolve_verified_connection_context, resolve_verified_principal_context,
            UntrustedConnectionClaims,
        };
        use crate::supervisor::CleanupOutcome;

        let coord = Arc::new(InstanceDrainCoordinator::from_config(
            &CoreConfig::default(),
            DrainPolicy::from_seconds(0.0, 2.0).expect("policy"),
            LifecyclePolicy::default(),
        ));

        let claims = UntrustedConnectionClaims::default();
        let c_ctx = resolve_verified_connection_context(
            &P1bAuth,
            &P1bCallAuth,
            ConnectionId::new("conn-p1b-call").unwrap(),
            Some(&claims),
        )
        .unwrap();
        let p_ctx = resolve_verified_principal_context(
            &P1bAuth,
            &P1bPrinAuth,
            ConnectionId::new("conn-p1b-prin").unwrap(),
            Some(&claims),
        )
        .unwrap();

        let sup_call = coord.admit_connection(c_ctx, None).expect("admit call");
        let _sup_prin = coord
            .admit_principal_connection(p_ctx, None)
            .expect("admit principal");

        let cb_entered = Arc::new(Barrier::new(2));
        let cb_release = Arc::new(Barrier::new(2));
        let ce = Arc::clone(&cb_entered);
        let cr = Arc::clone(&cb_release);
        sup_call
            .register_cleanup(move || {
                ce.wait();
                cr.wait();
                CleanupOutcome::ConfirmedClean
            })
            .unwrap();

        let c_drain = Arc::clone(&coord);
        let drain_thread = std::thread::spawn(move || c_drain.drain(None));

        // Pause inside cleanup callback (strictly outside L1/L2/L3).
        cb_entered.wait();

        // Spawn concurrent waiters while drain is in flight.
        let c_wait1 = Arc::clone(&coord);
        let wait_thread = std::thread::spawn(move || c_wait1.wait_stopped());
        let c_wait2 = Arc::clone(&coord);
        let concurrent_drain_thread = std::thread::spawn(move || c_wait2.drain(None));

        // Poison the owned AdmissionController (L2) mid-drain.
        coord.controller.poison_lock_for_test();

        // Release the cleanup callback so execute_drain reaches Phase 3 accounting.
        cb_release.wait();

        // Initiator and ALL concurrent waiters must observe AdmissionStatePoisoned (no fabricated report!).
        assert_eq!(
            drain_thread.join().expect("drain joined"),
            Err(CoreError::AdmissionStatePoisoned)
        );
        assert_eq!(
            wait_thread.join().expect("wait joined"),
            Err(CoreError::AdmissionStatePoisoned)
        );
        assert_eq!(
            concurrent_drain_thread
                .join()
                .expect("concurrent drain joined"),
            Err(CoreError::AdmissionStatePoisoned)
        );

        // Coordinator reached Stopped with drain_error and NO fabricated DrainReport.
        assert_eq!(coord.state(), Ok(InstanceDrainState::Stopped));
        assert_eq!(coord.report(), Ok(None));
        assert_eq!(coord.drain(None), Err(CoreError::AdmissionStatePoisoned));
        assert_eq!(coord.wait_stopped(), Err(CoreError::AdmissionStatePoisoned));
        assert_eq!(
            coord.wait_stopped_timeout(Duration::from_secs(1)),
            Err(CoreError::AdmissionStatePoisoned)
        );
        assert_eq!(
            coord.telemetry_snapshot(),
            Err(CoreError::AdmissionStatePoisoned)
        );
    }

    #[test]
    fn begin_drain_closes_admission_synchronously_and_drop_guard_wakes_waiters() {
        let cfg = CoreConfig::default();
        let coord = Arc::new(InstanceDrainCoordinator::from_config(
            &cfg,
            DrainPolicy::from_seconds(0.0, 1.0).expect("valid policy"),
            LifecyclePolicy::default(),
        ));

        // 1. begin_drain flips Accepting -> Draining immediately under L1 before finish() runs.
        let pending = coord.begin_drain(None).expect("begin_drain succeeds");
        assert_eq!(coord.state(), Ok(InstanceDrainState::Draining));
        assert!(coord.draining_flag.load(Ordering::Acquire));

        // 2. Concurrent waiter blocks while pending is live, then wakes cleanly with DrainFailed
        //    if PendingDrain is dropped without calling finish().
        let coord_wait = Arc::clone(&coord);
        let waiter = std::thread::spawn(move || coord_wait.wait_stopped());
        assert_eq!(
            coord.wait_stopped_timeout(Duration::from_millis(15)),
            Ok(None)
        );
        drop(pending);

        let wait_res = waiter.join().expect("waiter joined");
        assert!(matches!(wait_res, Err(CoreError::DrainFailed { .. })));
        assert_eq!(coord.state(), Ok(InstanceDrainState::Stopped));
        assert!(matches!(
            coord.drain(None),
            Err(CoreError::DrainFailed { .. })
        ));
    }
}

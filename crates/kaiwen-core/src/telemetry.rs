//! Bounded-cardinality Core telemetry and truthful process-local readiness (`G17`, `GW1.3-B2`).
//!
//! Built strictly on pure `std` with zero external runtime dependencies (`D10` Option 1).
//!
//! # Cardinality & Privacy Invariants
//! - Zero raw identity labels: `tenant_id`, `connection_id`, `call_id`, and `principal_id` NEVER
//!   appear in [`CoreTelemetrySnapshot`], [`TelemetryEvent`], or [`ReadinessStatus`].
//! - All events and reasons belong to small, finite Rust enums.
//! - Readiness reflects **only** conditions actually measured by Core (drain state, capacity
//!   exhaustion, and lock poison state); it never invents module-startup or external broker
//!   health evidence.

use std::fmt;

use crate::draining::InstanceDrainState;
use crate::lifecycle::{ConnectionState, TerminalReason, TerminationConfirmation};

/// Number of terminal [`ConnectionState`] variants (`Closed`, `Failed`, `Rejected`).
pub const TERMINAL_STATE_COUNT: usize = 3;

/// Number of [`TerminalReason`] variants (`Normal`, `Cancelled`, `AdmissionRejected`,
/// `StartupFailed`, `WorkerFailed`, `Timeout`, `CleanupFailed`).
pub const TERMINAL_REASON_COUNT: usize = 7;

/// Number of [`TerminationConfirmation`] variants (`NotApplicable`, `ConfirmedClean`,
/// `UnverifiedOrUnresolved`).
pub const TERMINATION_CONFIRMATION_COUNT: usize = 3;

/// Exact fixed cardinality of [`TerminalOutcomeBreakdown`] (`3 × 7 × 3 = 63` finite enum slots).
pub const TERMINAL_BREAKDOWN_SLOTS: usize =
    TERMINAL_STATE_COUNT * TERMINAL_REASON_COUNT * TERMINATION_CONFIRMATION_COUNT;

const TERMINAL_STATES: [ConnectionState; TERMINAL_STATE_COUNT] = [
    ConnectionState::Closed,
    ConnectionState::Failed,
    ConnectionState::Rejected,
];

const TERMINAL_REASONS: [TerminalReason; TERMINAL_REASON_COUNT] = [
    TerminalReason::Normal,
    TerminalReason::Cancelled,
    TerminalReason::AdmissionRejected,
    TerminalReason::StartupFailed,
    TerminalReason::WorkerFailed,
    TerminalReason::Timeout,
    TerminalReason::CleanupFailed,
];

const TERMINATION_CONFIRMATIONS: [TerminationConfirmation; TERMINATION_CONFIRMATION_COUNT] = [
    TerminationConfirmation::NotApplicable,
    TerminationConfirmation::ConfirmedClean,
    TerminationConfirmation::UnverifiedOrUnresolved,
];

/// One non-zero terminal outcome bucket returned by [`TerminalOutcomeBreakdown::non_zero_entries`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TerminalOutcomeEntry {
    /// Terminal lifecycle state (`CLOSED`, `FAILED`, or `REJECTED`).
    pub state: ConnectionState,
    /// Canonical terminal reason.
    pub reason: TerminalReason,
    /// Confirmed vs. unverified termination status.
    pub confirmation: TerminationConfirmation,
    /// Cumulative count of unique managed connections that terminated with this exact triple.
    pub count: u64,
}

/// Fixed-size, stack-allocated cumulative breakdown of terminal connection outcomes keyed strictly
/// by the finite `ConnectionState × TerminalReason × TerminationConfirmation` product (`G17`).
///
/// Backed by a fixed `[u64; 63]` array (`3` terminal states × `7` reasons × `3` confirmations):
/// zero heap allocation, zero `HashMap` growth, and zero identity labels.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TerminalOutcomeBreakdown {
    counts: [u64; TERMINAL_BREAKDOWN_SLOTS],
}

impl Default for TerminalOutcomeBreakdown {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalOutcomeBreakdown {
    /// Construct a zeroed [`TerminalOutcomeBreakdown`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            counts: [0; TERMINAL_BREAKDOWN_SLOTS],
        }
    }

    const fn terminal_state_index(state: ConnectionState) -> Option<usize> {
        match state {
            ConnectionState::Closed => Some(0),
            ConnectionState::Failed => Some(1),
            ConnectionState::Rejected => Some(2),
            ConnectionState::New
            | ConnectionState::Authenticating
            | ConnectionState::Admitted
            | ConnectionState::Active
            | ConnectionState::Closing => None,
        }
    }

    const fn reason_index(reason: TerminalReason) -> usize {
        match reason {
            TerminalReason::Normal => 0,
            TerminalReason::Cancelled => 1,
            TerminalReason::AdmissionRejected => 2,
            TerminalReason::StartupFailed => 3,
            TerminalReason::WorkerFailed => 4,
            TerminalReason::Timeout => 5,
            TerminalReason::CleanupFailed => 6,
        }
    }

    const fn confirmation_index(confirmation: TerminationConfirmation) -> usize {
        match confirmation {
            TerminationConfirmation::NotApplicable => 0,
            TerminationConfirmation::ConfirmedClean => 1,
            TerminationConfirmation::UnverifiedOrUnresolved => 2,
        }
    }

    const fn slot_index(
        state: ConnectionState,
        reason: TerminalReason,
        confirmation: TerminationConfirmation,
    ) -> Option<usize> {
        let Some(state_idx) = Self::terminal_state_index(state) else {
            return None;
        };
        let reason_idx = Self::reason_index(reason);
        let conf_idx = Self::confirmation_index(confirmation);
        Some(
            (state_idx * TERMINAL_REASON_COUNT + reason_idx) * TERMINATION_CONFIRMATION_COUNT
                + conf_idx,
        )
    }

    pub(crate) fn record(
        &mut self,
        state: ConnectionState,
        reason: TerminalReason,
        confirmation: TerminationConfirmation,
    ) {
        if let Some(idx) = Self::slot_index(state, reason, confirmation) {
            self.counts[idx] = self.counts[idx].saturating_add(1);
        }
    }

    /// Return the cumulative count for one exact `(state, reason, confirmation)` triple.
    ///
    /// Returns `0` for non-terminal states or triples not yet observed.
    #[must_use]
    pub const fn count(
        &self,
        state: ConnectionState,
        reason: TerminalReason,
        confirmation: TerminationConfirmation,
    ) -> u64 {
        match Self::slot_index(state, reason, confirmation) {
            Some(idx) => self.counts[idx],
            None => 0,
        }
    }

    /// Return the cumulative sum across all 63 finite terminal outcome slots.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.counts.iter().copied().fold(0u64, u64::saturating_add)
    }

    /// Return the cumulative count for one terminal [`ConnectionState`] across all reasons and
    /// confirmation values (`0` for non-terminal states).
    #[must_use]
    pub fn count_by_state(&self, state: ConnectionState) -> u64 {
        let Some(state_idx) = Self::terminal_state_index(state) else {
            return 0;
        };
        let start = state_idx * TERMINAL_REASON_COUNT * TERMINATION_CONFIRMATION_COUNT;
        let end = start + TERMINAL_REASON_COUNT * TERMINATION_CONFIRMATION_COUNT;
        self.counts[start..end]
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add)
    }

    /// Return the cumulative count for one [`TerminalReason`] across all terminal states and
    /// confirmation values.
    #[must_use]
    pub fn count_by_reason(&self, reason: TerminalReason) -> u64 {
        let reason_idx = Self::reason_index(reason);
        let mut total = 0u64;
        for state_idx in 0..TERMINAL_STATE_COUNT {
            let base =
                (state_idx * TERMINAL_REASON_COUNT + reason_idx) * TERMINATION_CONFIRMATION_COUNT;
            for conf_idx in 0..TERMINATION_CONFIRMATION_COUNT {
                total = total.saturating_add(self.counts[base + conf_idx]);
            }
        }
        total
    }

    /// Return the cumulative count for one [`TerminationConfirmation`] across all terminal states
    /// and reasons.
    #[must_use]
    pub fn count_by_confirmation(&self, confirmation: TerminationConfirmation) -> u64 {
        let conf_idx = Self::confirmation_index(confirmation);
        let mut total = 0u64;
        for state_idx in 0..TERMINAL_STATE_COUNT {
            for reason_idx in 0..TERMINAL_REASON_COUNT {
                let idx = (state_idx * TERMINAL_REASON_COUNT + reason_idx)
                    * TERMINATION_CONFIRMATION_COUNT
                    + conf_idx;
                total = total.saturating_add(self.counts[idx]);
            }
        }
        total
    }

    /// Return all non-zero terminal outcome buckets in deterministic canonical enum order.
    #[must_use]
    pub fn non_zero_entries(&self) -> Vec<TerminalOutcomeEntry> {
        let mut entries = Vec::new();
        for (state_idx, &state) in TERMINAL_STATES.iter().enumerate() {
            for (reason_idx, &reason) in TERMINAL_REASONS.iter().enumerate() {
                for (conf_idx, &confirmation) in TERMINATION_CONFIRMATIONS.iter().enumerate() {
                    let idx = (state_idx * TERMINAL_REASON_COUNT + reason_idx)
                        * TERMINATION_CONFIRMATION_COUNT
                        + conf_idx;
                    let count = self.counts[idx];
                    if count > 0 {
                        entries.push(TerminalOutcomeEntry {
                            state,
                            reason,
                            confirmation,
                            count,
                        });
                    }
                }
            }
        }
        entries
    }
}

impl fmt::Debug for TerminalOutcomeBreakdown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminalOutcomeBreakdown")
            .field("total", &self.total())
            .field("entries", &self.non_zero_entries())
            .finish()
    }
}

/// Finite set of bounded-cardinality Core telemetry events emitted to a [`TelemetrySink`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TelemetryEvent {
    /// A call or principal connection was atomically admitted.
    AdmissionAccepted,
    /// Admission rejected due to duplicate active `connection_id`.
    AdmissionRejectedDuplicate,
    /// Admission rejected due to global concurrent connection ceiling.
    AdmissionRejectedGlobalLimit,
    /// Admission rejected due to per-tenant concurrent connection ceiling.
    AdmissionRejectedTenantLimit,
    /// Admission or worker startup rejected because instance is `DRAINING` or `STOPPED`.
    AdmissionRejectedDraining,
    /// Admission failed closed due to poisoned internal state.
    AdmissionFailedPoisoned,
    /// A managed connection reached a terminal outcome (recorded at most once per connection).
    ConnectionTerminated {
        /// Terminal lifecycle state (`CLOSED`, `FAILED`, or `REJECTED`).
        state: ConnectionState,
        /// Canonical terminal reason.
        reason: TerminalReason,
        /// Confirmed vs. unverified termination status.
        confirmation: TerminationConfirmation,
    },
    /// Instance drain state transitioned.
    DrainStateChanged {
        /// New canonical drain state.
        state: InstanceDrainState,
    },
    /// A quarantined capacity slot was released via an authorized external isolation handoff.
    QuarantinedConnectionRecovered,
    /// An unresolved managed supervisor's active lease was released via an authorized external
    /// isolation handoff (distinct from dropped/quarantined lease recovery).
    ManagedIsolationRecovered,
}

/// Pure-`std` telemetry sink port for observing bounded-cardinality Core events (`G17`).
///
/// Implementations MUST NOT block indefinitely or acquire coordinator/admission locks
/// re-entrantly; [`crate::draining::InstanceDrainCoordinator`] invokes sinks strictly outside
/// all internal locks using best-effort panic isolation (`catch_unwind`) so sink failures never
/// abort drain completion or cause divergent drain outcomes across callers.
pub trait TelemetrySink: Send + Sync {
    /// Record one bounded-cardinality [`TelemetryEvent`].
    fn record(&self, event: TelemetryEvent);
}

/// Default zero-overhead no-op [`TelemetrySink`].
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopTelemetrySink;

impl TelemetrySink for NoopTelemetrySink {
    fn record(&self, _event: TelemetryEvent) {}
}

/// Immutable, bounded-cardinality snapshot of Core admission, lifecycle, and drain telemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreTelemetrySnapshot {
    /// Total connections admitted (call + principal combined).
    pub admissions_accepted: u64,
    /// Admissions rejected due to duplicate `connection_id`.
    pub admissions_rejected_duplicate: u64,
    /// Admissions rejected due to global capacity ceiling.
    pub admissions_rejected_global_limit: u64,
    /// Admissions rejected due to per-tenant capacity ceiling.
    pub admissions_rejected_tenant_limit: u64,
    /// Admissions rejected because the instance was `DRAINING` or `STOPPED`.
    pub admissions_rejected_draining: u64,
    /// Admissions failed closed due to poisoned state.
    pub admissions_failed_poisoned: u64,
    /// Live count of active capacity leases in the owned `AdmissionController`.
    pub active_connections: usize,
    /// Remaining global capacity (`max_concurrent_connections - active_connections`).
    pub available_capacity: usize,
    /// Configured global concurrent connection ceiling.
    pub max_concurrent_connections: usize,
    /// Configured per-tenant concurrent connection ceiling.
    pub max_connections_per_tenant: usize,
    /// Distinct tenants currently holding at least one active lease.
    pub active_tenants: usize,
    /// Active leases quarantined due to unresolved drop or poisoned supervisor state.
    pub quarantined_connections: usize,
    /// Connections currently tracked in coordinator inventory.
    pub managed_supervisors: usize,
    /// Managed connections currently unresolved (state-aware: during `ACCEPTING`, excludes
    /// healthy non-terminal traffic; during `DRAINING`/`STOPPED`, includes non-terminal
    /// connections with live leases, workers, or pending/blocked cleanups alongside failed,
    /// unverified, or poisoned supervisors).
    pub unresolved_connections: usize,
    /// Monotonic count of managed connections that terminated in `CLOSED` (at most once each).
    pub closed_total: u64,
    /// Monotonic count of managed connections that terminated in `FAILED` (at most once each).
    pub failed_total: u64,
    /// Monotonic count of managed connections that terminated in `REJECTED` (at most once each).
    pub rejected_total: u64,
    /// Monotonic count of managed connections confirmed cleanly terminated (`ConfirmedClean`).
    pub confirmed_clean_total: u64,
    /// Monotonic count of managed connections terminated with `UnverifiedOrUnresolved`.
    pub unverified_termination_total: u64,
    /// Monotonic count of quarantined capacity slots recovered via authorized isolation handoff.
    pub quarantined_recovered_total: u64,
    /// Monotonic count of unresolved managed supervisors whose active leases were released via
    /// authorized external isolation handoff (distinct from quarantined-lease recovery).
    pub managed_isolation_recovered_total: u64,
    /// Monotonic count of physically reconciled `Failed/ConfirmedClean` supervisors compacted out
    /// of live coordinator inventory into bounded Tier 2/3 accounting (ADR-0014).
    pub failed_reconciled_retired_total: u64,
    /// Monotonic count of Tier 3 diagnostic failure summaries evicted once the fixed ring bound
    /// (`MAX_HISTORICAL_FAILURE_SUMMARIES`) was exceeded.
    pub dropped_historical_failure_summaries: u64,
    /// Bounded cumulative breakdown of terminal connection outcomes keyed by the finite
    /// `ConnectionState × TerminalReason × TerminationConfirmation` product (`63` fixed slots).
    pub terminal_outcomes: TerminalOutcomeBreakdown,
    /// Current instance drain state.
    pub drain_state: InstanceDrainState,
}

/// Finite reason why Core reports [`ReadinessStatus::NotReady`].
///
/// Reflects ONLY conditions actually measured by Core; never invents module-startup or external
/// broker health claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReadinessReason {
    /// Instance is actively draining existing connections and rejecting new admissions.
    Draining,
    /// Instance has stopped and concluded draining.
    Stopped,
    /// Process-local global concurrent connection capacity is exhausted (`available_capacity == 0`).
    GlobalCapacityExhausted,
    /// Owned `AdmissionController` state lock is poisoned (fail closed).
    AdmissionPoisoned,
    /// Coordinator state lock is poisoned (fail closed).
    CoordinatorPoisoned,
}

impl ReadinessReason {
    /// Canonical diagnostic string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draining => "draining",
            Self::Stopped => "stopped",
            Self::GlobalCapacityExhausted => "global_capacity_exhausted",
            Self::AdmissionPoisoned => "admission_poisoned",
            Self::CoordinatorPoisoned => "coordinator_poisoned",
        }
    }
}

impl fmt::Display for ReadinessReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Truthful process-local readiness evaluation derived strictly from Core state (`G17`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReadinessStatus {
    /// Instance is `ACCEPTING`, unpoisoned, and has available global connection capacity.
    Ready,
    /// Instance is not ready to accept new connections for the specified measured reason.
    NotReady(ReadinessReason),
}

impl ReadinessStatus {
    /// Return `true` if [`Self::Ready`].
    #[must_use]
    pub const fn is_ready(self) -> bool {
        matches!(self, Self::Ready)
    }
}

impl fmt::Display for ReadinessStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ready => f.write_str("ready"),
            Self::NotReady(reason) => write!(f, "not_ready:{reason}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_outcome_breakdown_enforces_exact_63_slot_bound_and_queries() {
        assert_eq!(TERMINAL_BREAKDOWN_SLOTS, 63);
        let mut breakdown = TerminalOutcomeBreakdown::new();
        assert_eq!(breakdown.total(), 0);
        assert_eq!(breakdown.non_zero_entries(), []);

        // Non-terminal states are ignored and always query as 0.
        breakdown.record(
            ConnectionState::Active,
            TerminalReason::Normal,
            TerminationConfirmation::ConfirmedClean,
        );
        assert_eq!(
            breakdown.count(
                ConnectionState::Active,
                TerminalReason::Normal,
                TerminationConfirmation::ConfirmedClean,
            ),
            0
        );
        assert_eq!(breakdown.count_by_state(ConnectionState::Active), 0);
        assert_eq!(breakdown.total(), 0);

        breakdown.record(
            ConnectionState::Closed,
            TerminalReason::Normal,
            TerminationConfirmation::ConfirmedClean,
        );
        breakdown.record(
            ConnectionState::Closed,
            TerminalReason::Cancelled,
            TerminationConfirmation::ConfirmedClean,
        );
        breakdown.record(
            ConnectionState::Failed,
            TerminalReason::Timeout,
            TerminationConfirmation::UnverifiedOrUnresolved,
        );
        breakdown.record(
            ConnectionState::Rejected,
            TerminalReason::AdmissionRejected,
            TerminationConfirmation::NotApplicable,
        );

        assert_eq!(breakdown.total(), 4);
        assert_eq!(breakdown.count_by_state(ConnectionState::Closed), 2);
        assert_eq!(breakdown.count_by_state(ConnectionState::Failed), 1);
        assert_eq!(breakdown.count_by_state(ConnectionState::Rejected), 1);
        assert_eq!(breakdown.count_by_reason(TerminalReason::Normal), 1);
        assert_eq!(breakdown.count_by_reason(TerminalReason::Cancelled), 1);
        assert_eq!(breakdown.count_by_reason(TerminalReason::Timeout), 1);
        assert_eq!(
            breakdown.count_by_reason(TerminalReason::AdmissionRejected),
            1
        );
        assert_eq!(
            breakdown.count_by_confirmation(TerminationConfirmation::ConfirmedClean),
            2
        );
        assert_eq!(
            breakdown.count_by_confirmation(TerminationConfirmation::UnverifiedOrUnresolved),
            1
        );
        assert_eq!(
            breakdown.count_by_confirmation(TerminationConfirmation::NotApplicable),
            1
        );

        let entries = breakdown.non_zero_entries();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].state, ConnectionState::Closed);
        assert_eq!(entries[0].reason, TerminalReason::Normal);
        assert_eq!(entries[3].state, ConnectionState::Rejected);
        assert_eq!(entries[3].reason, TerminalReason::AdmissionRejected);
    }
}

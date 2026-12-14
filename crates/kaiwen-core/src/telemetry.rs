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

//! Deterministic, framework-independent connection lifecycle state-machine foundation (`GW1.3-A`).
//!
//! Mirrors the state-machine and policy contracts of Python `kaiwen_gateway.core.lifecycle`
//! without worker spawning, thread ownership, timed cleanup, or `ConnectionSupervisor` task
//! execution (all of which belong to `GW1.3-B` after review of the corrected termination and
//! accounting contracts).
//!
//! # Key Safety Distinction (`GW1.3-A` -> `GW1.3-B`)
//! Logical lifecycle termination ([`ConnectionState::is_terminal`]) is explicitly distinguished
//! from confirmed worker/resource termination ([`TerminationConfirmation`]):
//! - [`ConnectionState::Closed`] may ONLY be recorded when termination is confirmed clean
//!   ([`TerminationConfirmation::ConfirmedClean`]).
//! - Any unverified or timed-out termination ([`TerminationConfirmation::UnverifiedOrUnresolved`])
//!   MUST be recorded as [`ConnectionState::Failed`], never [`ConnectionState::Closed`].

use std::fmt;
use std::time::Duration;

use crate::error::CoreError;

/// Default startup timeout in seconds, aligned with Python `LifecyclePolicy.startup_timeout`.
pub const DEFAULT_STARTUP_TIMEOUT_SECONDS: f64 = 5.0;

/// Default cleanup timeout in seconds, aligned with Python `LifecyclePolicy.cleanup_timeout`.
pub const DEFAULT_CLEANUP_TIMEOUT_SECONDS: f64 = 5.0;

/// Guarded connection lifecycle states aligned with Python `ConnectionState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnectionState {
    /// Newly created logical connection before authentication/admission.
    New,
    /// Authentication and admission capacity acquisition in progress.
    Authenticating,
    /// Capacity lease acquired; workers not yet started.
    Admitted,
    /// Connection active and processing traffic.
    Active,
    /// Teardown in progress.
    Closing,
    /// Terminal clean closure with confirmed worker/resource termination.
    Closed,
    /// Terminal rejection prior to entering `Admitted` / `Active`.
    Rejected,
    /// Terminal failure (startup failure, worker failure, timeout, cleanup failure, or
    /// unverified termination).
    Failed,
}

const ALLOWED_FROM_NEW: &[ConnectionState] =
    &[ConnectionState::Authenticating, ConnectionState::Rejected];
const ALLOWED_FROM_AUTHENTICATING: &[ConnectionState] =
    &[ConnectionState::Admitted, ConnectionState::Rejected];
const ALLOWED_FROM_ADMITTED: &[ConnectionState] =
    &[ConnectionState::Active, ConnectionState::Closing];
const ALLOWED_FROM_ACTIVE: &[ConnectionState] = &[ConnectionState::Closing];
const ALLOWED_FROM_CLOSING: &[ConnectionState] =
    &[ConnectionState::Closed, ConnectionState::Failed];
const ALLOWED_FROM_TERMINAL: &[ConnectionState] = &[];

impl ConnectionState {
    /// All canonical connection states in definition order.
    pub const ALL: &'static [Self] = &[
        Self::New,
        Self::Authenticating,
        Self::Admitted,
        Self::Active,
        Self::Closing,
        Self::Closed,
        Self::Rejected,
        Self::Failed,
    ];

    /// Canonical wire/diagnostic string matching Python `ConnectionState.value`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "NEW",
            Self::Authenticating => "AUTHENTICATING",
            Self::Admitted => "ADMITTED",
            Self::Active => "ACTIVE",
            Self::Closing => "CLOSING",
            Self::Closed => "CLOSED",
            Self::Rejected => "REJECTED",
            Self::Failed => "FAILED",
        }
    }

    /// Return `true` if this state is terminal (`CLOSED`, `FAILED`, or `REJECTED`).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Closed | Self::Failed | Self::Rejected)
    }

    /// Return `true` if this state represents an actively running connection (`ACTIVE`).
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Return the exact set of states reachable from `self` in one step.
    #[must_use]
    pub const fn allowed_transitions(self) -> &'static [Self] {
        match self {
            Self::New => ALLOWED_FROM_NEW,
            Self::Authenticating => ALLOWED_FROM_AUTHENTICATING,
            Self::Admitted => ALLOWED_FROM_ADMITTED,
            Self::Active => ALLOWED_FROM_ACTIVE,
            Self::Closing => ALLOWED_FROM_CLOSING,
            Self::Closed | Self::Failed | Self::Rejected => ALLOWED_FROM_TERMINAL,
        }
    }

    /// Return `true` if transitioning directly from `self` to `target` is permitted.
    #[must_use]
    pub fn can_transition_to(self, target: Self) -> bool {
        self.allowed_transitions().contains(&target)
    }
}

impl fmt::Display for ConnectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical classification for how a connection lifecycle terminated, aligned with Python
/// `TerminalReason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TerminalReason {
    /// Normal graceful closure.
    Normal,
    /// Cooperative cancellation requested.
    Cancelled,
    /// Rejected due to admission capacity or duplicate connection ID.
    AdmissionRejected,
    /// Startup or initialization failed.
    StartupFailed,
    /// Supervised worker failed with an unhandled error.
    WorkerFailed,
    /// Lifecycle startup or cleanup deadline expired.
    Timeout,
    /// Teardown cleanup failed.
    CleanupFailed,
}

impl TerminalReason {
    /// All canonical terminal reasons in definition order.
    pub const ALL: &'static [Self] = &[
        Self::Normal,
        Self::Cancelled,
        Self::AdmissionRejected,
        Self::StartupFailed,
        Self::WorkerFailed,
        Self::Timeout,
        Self::CleanupFailed,
    ];

    /// Canonical wire/diagnostic string matching Python `TerminalReason.value`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Cancelled => "cancelled",
            Self::AdmissionRejected => "admission_rejected",
            Self::StartupFailed => "startup_failed",
            Self::WorkerFailed => "worker_failed",
            Self::Timeout => "timeout",
            Self::CleanupFailed => "cleanup_failed",
        }
    }

    /// Fixed, secret-safe summary aligned with Python `_SAFE_REASON_SUMMARIES`.
    #[must_use]
    pub const fn safe_summary(self) -> &'static str {
        match self {
            Self::Normal => "Normal connection closure",
            Self::Cancelled => "Connection was cancelled",
            Self::AdmissionRejected => "Admission capacity rejected",
            Self::StartupFailed => "Connection startup failed",
            Self::WorkerFailed => "Worker task execution failed",
            Self::Timeout => "Lifecycle deadline expired",
            Self::CleanupFailed => "Teardown cleanup failed",
        }
    }
}

impl fmt::Display for TerminalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Distinguishes logical lifecycle termination from confirmed worker/resource termination.
///
/// This explicit marker prevents `GW1.3-B` supervisors from ever reporting a connection as
/// [`ConnectionState::Closed`] when a worker thread or blocking resource could not be confirmed
/// stopped within a deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TerminationConfirmation {
    /// No workers or managed resources were ever started (valid for [`ConnectionState::Rejected`]).
    NotApplicable,
    /// All workers, cleanup resources, and capacity leases were confirmed terminated/released.
    ConfirmedClean,
    /// One or more workers or resources could not be confirmed stopped (for example, deadline
    /// expired or cleanup failed). Cannot be paired with [`ConnectionState::Closed`].
    UnverifiedOrUnresolved,
}

impl TerminationConfirmation {
    /// Canonical diagnostic string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotApplicable => "not_applicable",
            Self::ConfirmedClean => "confirmed_clean",
            Self::UnverifiedOrUnresolved => "unverified_or_unresolved",
        }
    }

    /// Return `true` if all associated workers/resources are confirmed stopped or none existed.
    #[must_use]
    pub const fn is_confirmed_terminated(self) -> bool {
        matches!(self, Self::NotApplicable | Self::ConfirmedClean)
    }
}

/// Immutable, secret-safe terminal outcome for a terminated connection lifecycle.
///
/// Guarantees:
/// - `state` is always terminal (`CLOSED`, `FAILED`, or `REJECTED`).
/// - `error_summary` is strictly bound to [`TerminalReason::safe_summary`] and never carries raw
///   credentials, identifiers, or exception strings.
/// - `ConnectionState::Closed` requires [`TerminationConfirmation::ConfirmedClean`].
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectionOutcome {
    state: ConnectionState,
    reason: TerminalReason,
    error_summary: &'static str,
    termination_confirmation: TerminationConfirmation,
}

impl ConnectionOutcome {
    /// Construct a validated terminal [`ConnectionOutcome`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConnectionLifecycle`] if `state` is non-terminal or if
    /// `termination_confirmation` violates the state's confirmation contract (for example,
    /// pairing `ConnectionState::Closed` with `UnverifiedOrUnresolved`).
    pub fn new(
        state: ConnectionState,
        reason: TerminalReason,
        termination_confirmation: TerminationConfirmation,
    ) -> Result<Self, CoreError> {
        if !state.is_terminal() {
            return Err(CoreError::ConnectionLifecycle {
                reason: "ConnectionOutcome requires a terminal ConnectionState",
            });
        }
        if state == ConnectionState::Closed
            && termination_confirmation != TerminationConfirmation::ConfirmedClean
        {
            return Err(CoreError::ConnectionLifecycle {
                reason: "CLOSED outcome requires ConfirmedClean worker and resource termination",
            });
        }
        if state == ConnectionState::Rejected
            && termination_confirmation == TerminationConfirmation::ConfirmedClean
        {
            return Err(CoreError::ConnectionLifecycle {
                reason: "REJECTED outcome occurs prior to active supervision; use NotApplicable or UnverifiedOrUnresolved",
            });
        }

        Ok(Self {
            state,
            reason,
            error_summary: reason.safe_summary(),
            termination_confirmation,
        })
    }

    /// Terminal lifecycle state (`CLOSED`, `FAILED`, or `REJECTED`).
    #[must_use]
    pub const fn state(&self) -> ConnectionState {
        self.state
    }

    /// Canonical terminal reason.
    #[must_use]
    pub const fn reason(&self) -> TerminalReason {
        self.reason
    }

    /// Fixed, secret-safe canonical summary string.
    #[must_use]
    pub const fn error_summary(&self) -> &'static str {
        self.error_summary
    }

    /// Explicit confirmation status of underlying worker and resource termination.
    #[must_use]
    pub const fn termination_confirmation(&self) -> TerminationConfirmation {
        self.termination_confirmation
    }
}

impl fmt::Display for ConnectionOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ConnectionOutcome(state='{}', reason='{}', termination='{}')",
            self.state.as_str(),
            self.reason.as_str(),
            self.termination_confirmation.as_str()
        )
    }
}

impl fmt::Debug for ConnectionOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Delegate Debug to Display to keep output strictly bounded and secret-safe.
        fmt::Display::fmt(self, f)
    }
}

/// Validated timeout policy for connection lifecycle phases, aligned with Python `LifecyclePolicy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LifecyclePolicy {
    startup_timeout: Duration,
    cleanup_timeout: Duration,
}

impl LifecyclePolicy {
    /// Construct a validated [`LifecyclePolicy`] from strictly positive [`Duration`] values.
    ///
    /// # Errors
    /// Returns [`CoreError::Configuration`] if either duration is zero.
    pub fn new(startup_timeout: Duration, cleanup_timeout: Duration) -> Result<Self, CoreError> {
        if startup_timeout.is_zero() {
            return Err(CoreError::config_field(
                "startup_timeout",
                "must be a strictly positive finite duration",
            ));
        }
        if cleanup_timeout.is_zero() {
            return Err(CoreError::config_field(
                "cleanup_timeout",
                "must be a strictly positive finite duration",
            ));
        }
        Ok(Self {
            startup_timeout,
            cleanup_timeout,
        })
    }

    /// Construct a validated [`LifecyclePolicy`] from floating-point seconds, matching Python's
    /// finite strictly-positive validation rules.
    ///
    /// # Errors
    /// Returns [`CoreError::Configuration`] if either value is non-finite, non-positive, or
    /// exceeds representable [`Duration`] bounds.
    pub fn from_seconds(startup_seconds: f64, cleanup_seconds: f64) -> Result<Self, CoreError> {
        let startup_timeout = validate_timeout_seconds("startup_timeout", startup_seconds)?;
        let cleanup_timeout = validate_timeout_seconds("cleanup_timeout", cleanup_seconds)?;
        Self::new(startup_timeout, cleanup_timeout)
    }

    /// Configured startup timeout.
    #[must_use]
    pub const fn startup_timeout(&self) -> Duration {
        self.startup_timeout
    }

    /// Configured cleanup timeout.
    #[must_use]
    pub const fn cleanup_timeout(&self) -> Duration {
        self.cleanup_timeout
    }
}

impl Default for LifecyclePolicy {
    fn default() -> Self {
        Self {
            startup_timeout: Duration::from_secs(5),
            cleanup_timeout: Duration::from_secs(5),
        }
    }
}

fn validate_timeout_seconds(field_name: &'static str, value: f64) -> Result<Duration, CoreError> {
    if !value.is_finite() || value <= 0.0 {
        return Err(CoreError::config_field(
            field_name,
            "must be a strictly positive finite number",
        ));
    }
    Duration::try_from_secs_f64(value).map_err(|_| {
        CoreError::config_field(field_name, "timeout exceeds representable Duration bounds")
    })
}

/// Deterministic, pure in-memory connection lifecycle state machine (`GW1.3-A`).
///
/// Enforces the exact Python `_ALLOWED_TRANSITIONS` matrix, terminal-state immutability, and
/// atomic pairing of terminal states with validated [`ConnectionOutcome`] values.
/// Does **not** spawn workers, own threads, or execute cleanup callbacks (`GW1.3-B`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionLifecycleStateMachine {
    state: ConnectionState,
    outcome: Option<ConnectionOutcome>,
}

impl ConnectionLifecycleStateMachine {
    /// Create a new state machine in [`ConnectionState::New`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: ConnectionState::New,
            outcome: None,
        }
    }

    /// Return the current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> ConnectionState {
        self.state
    }

    /// Return the immutable terminal outcome if the state machine has terminated.
    #[must_use]
    pub const fn outcome(&self) -> Option<&ConnectionOutcome> {
        self.outcome.as_ref()
    }

    /// Return `true` if the state machine is in a terminal state (`CLOSED`, `FAILED`, `REJECTED`).
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        self.state.is_terminal()
    }

    /// Transition to a non-terminal target state (`AUTHENTICATING`, `ADMITTED`, `ACTIVE`, `CLOSING`).
    ///
    /// Terminal transitions must use [`Self::terminate`] so a validated [`ConnectionOutcome`] is
    /// recorded atomically.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidConnectionTransition`] if `target` is not permitted from the
    /// current state, or [`CoreError::ConnectionLifecycle`] if `target` is terminal.
    pub fn transition(&mut self, target: ConnectionState) -> Result<(), CoreError> {
        if !self.state.can_transition_to(target) {
            return Err(CoreError::InvalidConnectionTransition {
                from: self.state.as_str(),
                to: target.as_str(),
            });
        }
        if target.is_terminal() {
            return Err(CoreError::ConnectionLifecycle {
                reason:
                    "terminal transitions must use terminate() with a validated ConnectionOutcome",
            });
        }
        self.state = target;
        Ok(())
    }

    /// Atomically transition to a terminal state (`CLOSED`, `FAILED`, or `REJECTED`) and record
    /// its immutable [`ConnectionOutcome`].
    ///
    /// Once terminal, all further transitions or termination attempts fail with
    /// [`CoreError::InvalidConnectionTransition`].
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidConnectionTransition`] if `target` is not permitted from the
    /// current state, or [`CoreError::ConnectionLifecycle`] if the outcome arguments are invalid.
    pub fn terminate(
        &mut self,
        target: ConnectionState,
        reason: TerminalReason,
        confirmation: TerminationConfirmation,
    ) -> Result<&ConnectionOutcome, CoreError> {
        if !self.state.can_transition_to(target) {
            return Err(CoreError::InvalidConnectionTransition {
                from: self.state.as_str(),
                to: target.as_str(),
            });
        }
        let outcome = ConnectionOutcome::new(target, reason, confirmation)?;
        self.state = target;
        Ok(self.outcome.insert(outcome))
    }
}

impl Default for ConnectionLifecycleStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

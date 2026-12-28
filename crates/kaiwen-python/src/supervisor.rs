//! Isolated experimental stateful PyO3/ABI3 `ConnectionSupervisor` pilot (`GW2.8`).
//!
//! # Security, Ownership & GIL Discipline
//! - Callback-free: stores ZERO `Py<PyAny>` references in Rust (safe across `Py_FinalizeEx`).
//! - Never constructs or exposes `VerifiedConnectionContext` / `VerifiedPrincipalContext`.
//! - Never exposes `ExternalIsolationDecision` bypasses.
//! - Consumes/transfers exclusive ownership of `FfiPilotLease` out of `_NativeAdmissionController`
//!   so the lease cannot be double-used or prematurely released around the supervisor.
//! - All mutex/condvar operations (including bounded `cleanup_timeout` waits in `close()`) run
//!   strictly under `py.detach(...)` inside `run_guarded(...)`.
//! - `__repr__` uses non-blocking `try_state_nonblocking()` and emits zero identity fields.

use kaiwen_core::error::CoreError;
use kaiwen_core::lifecycle::{
    ConnectionOutcome, ConnectionState, LifecyclePolicy, TerminalReason, TerminationConfirmation,
};
use kaiwen_core::supervisor::{
    CleanupOutcome, CleanupPhase, FfiPilotConnectionSupervisor, FfiPilotPrincipalSupervisor,
    FfiPilotWorkerToken, LeaseReleaseState, ResourceAccountingSnapshot,
};
use pyo3::create_exception;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyFloat, PyInt};

use crate::admission::{_NativeLeaseHandle, take_owned_pilot_lease, NativeAdmissionError};
use crate::{core_error_to_py, extract_bounded_str, run_guarded, NativeValidationError};

/// Experimental stateful supervisor contract version verified by the Python facade.
pub const EXPERIMENTAL_SUPERVISOR_CONTRACT_VERSION: &str = "0.1-experimental";

create_exception!(
    _kaiwen_gateway_native,
    NativeSupervisorError,
    pyo3::exceptions::PyException,
    "Structured stateful supervisor failure carrying `(error_kind, detail)`."
);

pub(crate) fn supervisor_error_to_py(err: CoreError) -> PyErr {
    match err {
        CoreError::Configuration {
            field_name,
            message,
        } => NativeValidationError::new_err(("Configuration", field_name, message)),
        CoreError::InvalidConnectionTransition { from, to } => NativeSupervisorError::new_err((
            "InvalidConnectionTransition",
            (from.to_owned(), to.to_owned()),
        )),
        CoreError::ConnectionLifecycle { reason } => {
            NativeSupervisorError::new_err(("ConnectionLifecycle", reason.to_owned()))
        }
        CoreError::InstanceDraining => NativeSupervisorError::new_err(("InstanceDraining", ())),
        CoreError::InvalidLease { reason } => {
            NativeAdmissionError::new_err(("InvalidLease", reason.to_owned()))
        }
        CoreError::AdmissionStatePoisoned => {
            NativeAdmissionError::new_err(("AdmissionStatePoisoned", ()))
        }
        other => core_error_to_py(other),
    }
}

pub(crate) fn extract_positive_finite_seconds(
    obj: &Bound<'_, PyAny>,
    field_name: &'static str,
) -> PyResult<f64> {
    if obj.is_instance_of::<PyBool>()
        || !(obj.is_instance_of::<PyInt>() || obj.is_instance_of::<PyFloat>())
    {
        return Err(NativeValidationError::new_err((
            "Configuration",
            Some(field_name),
            format!("{field_name} must be a positive finite number (not bool)"),
        )));
    }
    let val: f64 = obj.extract().map_err(|_| {
        NativeValidationError::new_err((
            "Configuration",
            Some(field_name),
            format!("{field_name} must be a positive finite number"),
        ))
    })?;
    if !val.is_finite() || val <= 0.0 {
        return Err(NativeValidationError::new_err((
            "Configuration",
            Some(field_name),
            format!("{field_name} must be a positive finite number"),
        )));
    }
    Ok(val)
}

pub(crate) fn parse_terminal_reason(obj: &Bound<'_, PyAny>) -> PyResult<TerminalReason> {
    let raw = extract_bounded_str(
        obj,
        64,
        "ConnectionLifecycle",
        Some("reason"),
        "reason must be a str",
        "reason exceeds maximum length",
        "reason must be valid UTF-8",
    )?;
    match raw {
        "normal" => Ok(TerminalReason::Normal),
        "cancelled" => Ok(TerminalReason::Cancelled),
        "admission_rejected" => Ok(TerminalReason::AdmissionRejected),
        "startup_failed" => Ok(TerminalReason::StartupFailed),
        "worker_failed" => Ok(TerminalReason::WorkerFailed),
        "timeout" => Ok(TerminalReason::Timeout),
        "cleanup_failed" => Ok(TerminalReason::CleanupFailed),
        _ => Err(NativeSupervisorError::new_err((
            "ConnectionLifecycle",
            "unsupported TerminalReason value".to_owned(),
        ))),
    }
}

pub(crate) fn parse_cleanup_outcome(obj: &Bound<'_, PyAny>) -> PyResult<CleanupOutcome> {
    let raw = extract_bounded_str(
        obj,
        64,
        "ConnectionLifecycle",
        Some("outcome"),
        "outcome must be a str",
        "outcome exceeds maximum length",
        "outcome must be valid UTF-8",
    )?;
    match raw {
        "confirmed_clean" => Ok(CleanupOutcome::ConfirmedClean),
        "failed_but_resource_verified" => Ok(CleanupOutcome::FailedButResourceVerified),
        "failed_resource_unresolved" => Ok(CleanupOutcome::FailedResourceUnresolved),
        _ => Err(NativeSupervisorError::new_err((
            "ConnectionLifecycle",
            "unsupported CleanupOutcome value".to_owned(),
        ))),
    }
}

pub(crate) fn confirmation_as_str(c: TerminationConfirmation) -> &'static str {
    match c {
        TerminationConfirmation::NotApplicable => "not_applicable",
        TerminationConfirmation::ConfirmedClean => "confirmed_clean",
        TerminationConfirmation::UnverifiedOrUnresolved => "unverified_or_unresolved",
    }
}

fn cleanup_phase_as_str(p: CleanupPhase) -> &'static str {
    match p {
        CleanupPhase::NotStarted => "not_started",
        CleanupPhase::InProgress => "in_progress",
        CleanupPhase::Completed => "completed",
    }
}

fn lease_release_state_as_str(s: LeaseReleaseState) -> &'static str {
    match s {
        LeaseReleaseState::NoneAcquired => "none_acquired",
        LeaseReleaseState::Retained => "retained",
        LeaseReleaseState::ReleaseInProgress => "release_in_progress",
        LeaseReleaseState::Released => "released",
        LeaseReleaseState::ReleaseFailed => "release_failed",
        LeaseReleaseState::StaleOrMismatched => "stale_or_mismatched",
    }
}

pub(crate) fn outcome_to_tuple(
    outcome: &ConnectionOutcome,
) -> (&'static str, &'static str, &'static str, &'static str) {
    (
        outcome.state().as_str(),
        outcome.reason().as_str(),
        confirmation_as_str(outcome.termination_confirmation()),
        outcome.error_summary(),
    )
}

type AccountingTuple = (
    (usize, usize, usize, usize),
    (usize, usize, usize, usize),
    (&'static str, &'static str),
    (bool, bool, bool),
);

fn accounting_to_tuple(acc: ResourceAccountingSnapshot) -> AccountingTuple {
    (
        (
            acc.registered_workers,
            acc.completed_workers,
            acc.outstanding_workers,
            acc.failed_workers,
        ),
        (
            acc.registered_cleanups,
            acc.completed_cleanups,
            acc.outstanding_cleanups,
            acc.unresolved_cleanups,
        ),
        (
            cleanup_phase_as_str(acc.cleanup_phase),
            lease_release_state_as_str(acc.lease_release_state),
        ),
        (
            acc.external_isolation_confirmed,
            acc.lease_active,
            acc.lease_released,
        ),
    )
}

fn format_supervisor_repr(
    class_name: &str,
    probe: Result<Option<ConnectionState>, CoreError>,
) -> String {
    match probe {
        Ok(Some(state)) => format!("{class_name}(state='{}')", state.as_str()),
        Ok(None) => format!("{class_name}(state='<busy>')"),
        Err(_) => format!("{class_name}(poisoned=True)"),
    }
}

/// Opaque frozen Python handle representing one supervised worker obligation.
///
/// Dropping this handle without calling `complete_ok()` / `complete_cancelled()` /
/// `complete_failed()` **never** attests worker termination and **never** releases capacity.
#[pyclass(frozen, module = "_kaiwen_gateway_native")]
pub struct _NativeWorkerHandle {
    token: FfiPilotWorkerToken,
}

impl _NativeWorkerHandle {
    pub(crate) fn from_token(token: FfiPilotWorkerToken) -> Self {
        Self { token }
    }
}

#[pymethods]
impl _NativeWorkerHandle {
    #[getter]
    fn worker_index(&self) -> usize {
        self.token.worker_index()
    }

    #[getter]
    fn is_completed(&self) -> bool {
        self.token.is_completed()
    }

    fn complete_ok(&self, py: Python<'_>) -> PyResult<bool> {
        run_guarded(|| py.detach(|| self.token.complete_ok().map_err(supervisor_error_to_py)))
    }

    fn complete_cancelled(&self, py: Python<'_>) -> PyResult<bool> {
        run_guarded(|| {
            py.detach(|| {
                self.token
                    .complete_cancelled()
                    .map_err(supervisor_error_to_py)
            })
        })
    }

    fn complete_failed(&self, py: Python<'_>) -> PyResult<bool> {
        run_guarded(|| py.detach(|| self.token.complete_failed().map_err(supervisor_error_to_py)))
    }

    fn __repr__(&self) -> String {
        let status = if self.token.is_completed() {
            "completed"
        } else {
            "active"
        };
        format!(
            "_NativeWorkerHandle(index={}, status='{status}')",
            self.token.worker_index()
        )
    }
}

/// Experimental isolated callback-free call-scoped `ConnectionSupervisor` backed by `kaiwen-core`.
#[pyclass(frozen, module = "_kaiwen_gateway_native")]
pub struct _NativeConnectionSupervisor {
    inner: FfiPilotConnectionSupervisor,
}

impl _NativeConnectionSupervisor {
    pub(crate) fn from_pilot(inner: FfiPilotConnectionSupervisor) -> Self {
        Self { inner }
    }

    pub(crate) fn pilot(&self) -> &FfiPilotConnectionSupervisor {
        &self.inner
    }
}

#[pymethods]
impl _NativeConnectionSupervisor {
    #[new]
    fn new(
        py: Python<'_>,
        lease_handle: PyRef<'_, _NativeLeaseHandle>,
        startup_timeout: &Bound<'_, PyAny>,
        cleanup_timeout: &Bound<'_, PyAny>,
    ) -> PyResult<Self> {
        run_guarded(|| {
            // Validate policy BEFORE consuming/transferring lease ownership.
            let startup_s = extract_positive_finite_seconds(startup_timeout, "startup_timeout")?;
            let cleanup_s = extract_positive_finite_seconds(cleanup_timeout, "cleanup_timeout")?;
            let policy = LifecyclePolicy::from_seconds(startup_s, cleanup_s)
                .map_err(supervisor_error_to_py)?;
            let handle_ref = &*lease_handle;
            py.detach(|| {
                let lease = take_owned_pilot_lease(handle_ref, false)?;
                let inner = FfiPilotConnectionSupervisor::from_admitted_lease(lease, policy)
                    .map_err(supervisor_error_to_py)?;
                Ok(Self { inner })
            })
        })
    }

    fn register_worker(&self, py: Python<'_>) -> PyResult<_NativeWorkerHandle> {
        run_guarded(|| {
            py.detach(|| {
                let token = self
                    .inner
                    .register_worker()
                    .map_err(supervisor_error_to_py)?;
                Ok(_NativeWorkerHandle { token })
            })
        })
    }

    fn register_cleanup_obligation(&self, py: Python<'_>) -> PyResult<()> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .register_cleanup_obligation()
                    .map_err(supervisor_error_to_py)
            })
        })
    }

    fn begin_close(&self, py: Python<'_>, reason: &Bound<'_, PyAny>) -> PyResult<bool> {
        run_guarded(|| {
            let parsed = parse_terminal_reason(reason)?;
            py.detach(|| {
                self.inner
                    .begin_close(parsed)
                    .map_err(supervisor_error_to_py)
            })
        })
    }

    fn record_cleanup_result(&self, py: Python<'_>, outcome: &Bound<'_, PyAny>) -> PyResult<()> {
        run_guarded(|| {
            let parsed = parse_cleanup_outcome(outcome)?;
            py.detach(|| {
                self.inner
                    .record_cleanup_result(parsed)
                    .map_err(supervisor_error_to_py)
            })
        })
    }

    fn close(
        &self,
        py: Python<'_>,
        reason: &Bound<'_, PyAny>,
    ) -> PyResult<(&'static str, &'static str, &'static str, &'static str)> {
        run_guarded(|| {
            let parsed = parse_terminal_reason(reason)?;
            py.detach(|| {
                let outcome = self.inner.close(parsed).map_err(supervisor_error_to_py)?;
                Ok(outcome_to_tuple(&outcome))
            })
        })
    }

    #[getter]
    fn state(&self, py: Python<'_>) -> PyResult<&'static str> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .state()
                    .map(ConnectionState::as_str)
                    .map_err(supervisor_error_to_py)
            })
        })
    }

    #[getter]
    fn is_terminal(&self, py: Python<'_>) -> PyResult<bool> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .state()
                    .map(ConnectionState::is_terminal)
                    .map_err(supervisor_error_to_py)
            })
        })
    }

    #[getter]
    fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled()
    }

    #[getter]
    fn terminal_outcome(
        &self,
        py: Python<'_>,
    ) -> PyResult<Option<(&'static str, &'static str, &'static str, &'static str)>> {
        run_guarded(|| {
            py.detach(|| {
                let opt = self.inner.outcome().map_err(supervisor_error_to_py)?;
                Ok(opt.as_ref().map(outcome_to_tuple))
            })
        })
    }

    #[getter]
    fn active_workers(&self, py: Python<'_>) -> PyResult<usize> {
        run_guarded(|| {
            py.detach(|| {
                let acc = self.inner.accounting().map_err(supervisor_error_to_py)?;
                Ok(acc.outstanding_workers)
            })
        })
    }

    #[getter]
    fn lease_active(&self, py: Python<'_>) -> PyResult<bool> {
        run_guarded(|| {
            py.detach(|| {
                let acc = self.inner.accounting().map_err(supervisor_error_to_py)?;
                Ok(acc.lease_active)
            })
        })
    }

    #[getter]
    fn is_cleanly_closed_and_released(&self, py: Python<'_>) -> PyResult<bool> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .is_cleanly_closed_and_released()
                    .map_err(supervisor_error_to_py)
            })
        })
    }

    #[getter]
    fn is_reconciled_failed_and_released(&self, py: Python<'_>) -> PyResult<bool> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .is_reconciled_failed_and_released()
                    .map_err(supervisor_error_to_py)
            })
        })
    }

    fn accounting(&self, py: Python<'_>) -> PyResult<AccountingTuple> {
        run_guarded(|| {
            py.detach(|| {
                let acc = self.inner.accounting().map_err(supervisor_error_to_py)?;
                Ok(accounting_to_tuple(acc))
            })
        })
    }

    fn __repr__(&self) -> String {
        format_supervisor_repr(
            "_NativeConnectionSupervisor",
            self.inner.try_state_nonblocking(),
        )
    }
}

/// Experimental isolated callback-free principal-scoped `ConnectionSupervisor` backed by `kaiwen-core`.
#[pyclass(frozen, module = "_kaiwen_gateway_native")]
pub struct _NativePrincipalSupervisor {
    inner: FfiPilotPrincipalSupervisor,
}

impl _NativePrincipalSupervisor {
    pub(crate) fn from_pilot(inner: FfiPilotPrincipalSupervisor) -> Self {
        Self { inner }
    }

    pub(crate) fn pilot(&self) -> &FfiPilotPrincipalSupervisor {
        &self.inner
    }
}

#[pymethods]
impl _NativePrincipalSupervisor {
    #[new]
    fn new(
        py: Python<'_>,
        lease_handle: PyRef<'_, _NativeLeaseHandle>,
        startup_timeout: &Bound<'_, PyAny>,
        cleanup_timeout: &Bound<'_, PyAny>,
    ) -> PyResult<Self> {
        run_guarded(|| {
            let startup_s = extract_positive_finite_seconds(startup_timeout, "startup_timeout")?;
            let cleanup_s = extract_positive_finite_seconds(cleanup_timeout, "cleanup_timeout")?;
            let policy = LifecyclePolicy::from_seconds(startup_s, cleanup_s)
                .map_err(supervisor_error_to_py)?;
            let handle_ref = &*lease_handle;
            py.detach(|| {
                let lease = take_owned_pilot_lease(handle_ref, true)?;
                let inner = FfiPilotPrincipalSupervisor::from_admitted_lease(lease, policy)
                    .map_err(supervisor_error_to_py)?;
                Ok(Self { inner })
            })
        })
    }

    fn register_worker(&self, py: Python<'_>) -> PyResult<_NativeWorkerHandle> {
        run_guarded(|| {
            py.detach(|| {
                let token = self
                    .inner
                    .register_worker()
                    .map_err(supervisor_error_to_py)?;
                Ok(_NativeWorkerHandle { token })
            })
        })
    }

    fn register_cleanup_obligation(&self, py: Python<'_>) -> PyResult<()> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .register_cleanup_obligation()
                    .map_err(supervisor_error_to_py)
            })
        })
    }

    fn begin_close(&self, py: Python<'_>, reason: &Bound<'_, PyAny>) -> PyResult<bool> {
        run_guarded(|| {
            let parsed = parse_terminal_reason(reason)?;
            py.detach(|| {
                self.inner
                    .begin_close(parsed)
                    .map_err(supervisor_error_to_py)
            })
        })
    }

    fn record_cleanup_result(&self, py: Python<'_>, outcome: &Bound<'_, PyAny>) -> PyResult<()> {
        run_guarded(|| {
            let parsed = parse_cleanup_outcome(outcome)?;
            py.detach(|| {
                self.inner
                    .record_cleanup_result(parsed)
                    .map_err(supervisor_error_to_py)
            })
        })
    }

    fn close(
        &self,
        py: Python<'_>,
        reason: &Bound<'_, PyAny>,
    ) -> PyResult<(&'static str, &'static str, &'static str, &'static str)> {
        run_guarded(|| {
            let parsed = parse_terminal_reason(reason)?;
            py.detach(|| {
                let outcome = self.inner.close(parsed).map_err(supervisor_error_to_py)?;
                Ok(outcome_to_tuple(&outcome))
            })
        })
    }

    #[getter]
    fn state(&self, py: Python<'_>) -> PyResult<&'static str> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .state()
                    .map(ConnectionState::as_str)
                    .map_err(supervisor_error_to_py)
            })
        })
    }

    #[getter]
    fn is_terminal(&self, py: Python<'_>) -> PyResult<bool> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .state()
                    .map(ConnectionState::is_terminal)
                    .map_err(supervisor_error_to_py)
            })
        })
    }

    #[getter]
    fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled()
    }

    #[getter]
    fn terminal_outcome(
        &self,
        py: Python<'_>,
    ) -> PyResult<Option<(&'static str, &'static str, &'static str, &'static str)>> {
        run_guarded(|| {
            py.detach(|| {
                let opt = self.inner.outcome().map_err(supervisor_error_to_py)?;
                Ok(opt.as_ref().map(outcome_to_tuple))
            })
        })
    }

    #[getter]
    fn active_workers(&self, py: Python<'_>) -> PyResult<usize> {
        run_guarded(|| {
            py.detach(|| {
                let acc = self.inner.accounting().map_err(supervisor_error_to_py)?;
                Ok(acc.outstanding_workers)
            })
        })
    }

    #[getter]
    fn lease_active(&self, py: Python<'_>) -> PyResult<bool> {
        run_guarded(|| {
            py.detach(|| {
                let acc = self.inner.accounting().map_err(supervisor_error_to_py)?;
                Ok(acc.lease_active)
            })
        })
    }

    #[getter]
    fn is_cleanly_closed_and_released(&self, py: Python<'_>) -> PyResult<bool> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .is_cleanly_closed_and_released()
                    .map_err(supervisor_error_to_py)
            })
        })
    }

    #[getter]
    fn is_reconciled_failed_and_released(&self, py: Python<'_>) -> PyResult<bool> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .is_reconciled_failed_and_released()
                    .map_err(supervisor_error_to_py)
            })
        })
    }

    fn accounting(&self, py: Python<'_>) -> PyResult<AccountingTuple> {
        run_guarded(|| {
            py.detach(|| {
                let acc = self.inner.accounting().map_err(supervisor_error_to_py)?;
                Ok(accounting_to_tuple(acc))
            })
        })
    }

    fn __repr__(&self) -> String {
        format_supervisor_repr(
            "_NativePrincipalSupervisor",
            self.inner.try_state_nonblocking(),
        )
    }
}

/// Register the isolated experimental supervisor pilot types on `_kaiwen_gateway_native`.
pub(crate) fn register_supervisor_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add(
        "EXPERIMENTAL_SUPERVISOR_CONTRACT_VERSION",
        EXPERIMENTAL_SUPERVISOR_CONTRACT_VERSION,
    )?;
    m.add(
        "NativeSupervisorError",
        m.py().get_type::<NativeSupervisorError>(),
    )?;
    m.add_class::<_NativeWorkerHandle>()?;
    m.add_class::<_NativeConnectionSupervisor>()?;
    m.add_class::<_NativePrincipalSupervisor>()?;
    Ok(())
}

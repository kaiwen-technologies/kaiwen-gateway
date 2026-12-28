//! Isolated experimental stateful PyO3/ABI3 `InstanceDrainCoordinator` pilot (`GW2.9`).
//!
//! # Security, Ownership & GIL Discipline
//! - Callback-free: stores ZERO `Py<PyAny>` references in Rust (safe across `Py_FinalizeEx`).
//! - Preserves Gates E/F/G, `L1 -> L2 -> L3` lock hierarchy, and ADR-0014 bounded failure
//!   accounting without ever constructing or exposing `Verified*Context` or `ExternalIsolation*`.
//! - All blocking operations (`drain()`, `pending.finish()`, `wait_stopped*()`, and mutex-guarded
//!   methods) execute under `py.detach(...)` inside `run_guarded(...)`.
//! - `_NativePendingDrain::finish()` drops its inner `MutexGuard` BEFORE calling blocking
//!   `pending.finish()`, so concurrent callers never contend on the handle mutex during drain.
//! - `__repr__` uses non-blocking `try_state_nonblocking()` and emits zero identity fields.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use kaiwen_core::draining::{
    DrainPolicy, DrainReport, FfiPilotDrainCoordinator, FfiPilotPendingDrain,
    HistoricalFailureSummary, InstanceDrainState,
};
use kaiwen_core::error::CoreError;
use kaiwen_core::lifecycle::LifecyclePolicy;
use kaiwen_core::telemetry::{CoreTelemetrySnapshot, ReadinessReason, ReadinessStatus};
use pyo3::create_exception;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyFloat, PyInt};

use crate::admission::{
    admission_error_to_py, extract_canonical_connection_id, extract_canonical_tenant_id,
    extract_positive_usize_arg,
};
use crate::supervisor::{
    _NativeConnectionSupervisor, _NativePrincipalSupervisor, confirmation_as_str,
    extract_positive_finite_seconds, supervisor_error_to_py,
};
use crate::{run_guarded, NativeValidationError};

/// Experimental stateful drain coordinator contract version verified by the Python facade.
pub const EXPERIMENTAL_DRAIN_CONTRACT_VERSION: &str = "0.1-experimental";

create_exception!(
    _kaiwen_gateway_native,
    NativeDrainError,
    pyo3::exceptions::PyException,
    "Structured stateful drain coordinator failure carrying `(error_kind, detail)`."
);

pub(crate) fn drain_error_to_py(err: CoreError) -> PyErr {
    match err {
        CoreError::DrainFailed { reason } => {
            NativeDrainError::new_err(("DrainFailed", reason.to_owned()))
        }
        CoreError::InvalidDrainTransition { from, to } => {
            NativeDrainError::new_err(("InvalidDrainTransition", (from.to_owned(), to.to_owned())))
        }
        CoreError::InstanceDraining => NativeDrainError::new_err(("InstanceDraining", ())),
        CoreError::DuplicateConnectionAdmission
        | CoreError::GlobalCapacityExceeded { .. }
        | CoreError::TenantCapacityExceeded { .. }
        | CoreError::InvalidLease { .. }
        | CoreError::AdmissionStatePoisoned => admission_error_to_py(err),
        other => supervisor_error_to_py(other),
    }
}

pub(crate) fn extract_non_negative_finite_seconds(
    obj: &Bound<'_, PyAny>,
    field_name: &'static str,
) -> PyResult<f64> {
    if obj.is_instance_of::<PyBool>()
        || !(obj.is_instance_of::<PyInt>() || obj.is_instance_of::<PyFloat>())
    {
        return Err(NativeValidationError::new_err((
            "Configuration",
            Some(field_name),
            format!("{field_name} must be a non-negative finite number (not bool)"),
        )));
    }
    let val: f64 = obj.extract().map_err(|_| {
        NativeValidationError::new_err((
            "Configuration",
            Some(field_name),
            format!("{field_name} must be a non-negative finite number"),
        ))
    })?;
    if !val.is_finite() || val < 0.0 {
        return Err(NativeValidationError::new_err((
            "Configuration",
            Some(field_name),
            format!("{field_name} must be a non-negative finite number"),
        )));
    }
    Ok(val)
}

pub(crate) fn parse_optional_drain_policy(
    grace_period: Option<&Bound<'_, PyAny>>,
    force_close_timeout: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<DrainPolicy>> {
    match (grace_period, force_close_timeout) {
        (None, None) => Ok(None),
        (Some(gp), Some(fc)) => {
            let gp_s = extract_non_negative_finite_seconds(gp, "grace_period")?;
            let fc_s = extract_positive_finite_seconds(fc, "force_close_timeout")?;
            let policy = DrainPolicy::from_seconds(gp_s, fc_s).map_err(drain_error_to_py)?;
            Ok(Some(policy))
        }
        _ => Err(NativeValidationError::new_err((
            "Configuration",
            Some("drain_policy"),
            "grace_period and force_close_timeout must either both be provided or both be None"
                .to_owned(),
        ))),
    }
}

pub(crate) fn parse_optional_lifecycle_policy(
    startup_timeout: Option<&Bound<'_, PyAny>>,
    cleanup_timeout: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<LifecyclePolicy>> {
    match (startup_timeout, cleanup_timeout) {
        (None, None) => Ok(None),
        (Some(st), Some(ct)) => {
            let st_s = extract_positive_finite_seconds(st, "startup_timeout")?;
            let ct_s = extract_positive_finite_seconds(ct, "cleanup_timeout")?;
            let policy = LifecyclePolicy::from_seconds(st_s, ct_s).map_err(drain_error_to_py)?;
            Ok(Some(policy))
        }
        _ => Err(NativeValidationError::new_err((
            "Configuration",
            Some("supervisor_policy"),
            "startup_timeout and cleanup_timeout must either both be provided or both be None"
                .to_owned(),
        ))),
    }
}

pub(crate) type DrainReportTuple = (
    usize,
    usize,
    usize,
    usize,
    usize,
    u64,
    usize,
    usize,
    bool,
    f64,
    &'static str,
);

pub(crate) fn drain_report_to_tuple(r: DrainReport) -> DrainReportTuple {
    (
        r.initial_connections,
        r.graceful_completions,
        r.force_closed,
        r.failed_outcomes,
        r.unresolved_connections,
        r.failed_reconciled_before_drain,
        r.active_leases_remaining,
        r.quarantined_leases_remaining,
        r.deadline_exceeded,
        r.duration_seconds,
        r.final_state.as_str(),
    )
}

pub(crate) fn readiness_to_tuple(status: ReadinessStatus) -> (bool, Option<&'static str>) {
    match status {
        ReadinessStatus::Ready => (true, None),
        ReadinessStatus::NotReady(reason) => {
            let label = match reason {
                ReadinessReason::Draining => "draining",
                ReadinessReason::Stopped => "stopped",
                ReadinessReason::GlobalCapacityExhausted => "global_capacity_exhausted",
                ReadinessReason::AdmissionPoisoned => "admission_poisoned",
                ReadinessReason::CoordinatorPoisoned => "coordinator_poisoned",
            };
            (false, Some(label))
        }
    }
}

pub(crate) type TelemetryTuple = (
    (u64, u64, u64, u64, u64, u64),
    (usize, usize, usize, usize, usize, usize, usize),
    (u64, u64, u64, u64, u64, u64, u64, u64, u64),
    &'static str,
    Vec<(&'static str, &'static str, &'static str, u64)>,
);

pub(crate) fn telemetry_to_tuple(s: CoreTelemetrySnapshot) -> TelemetryTuple {
    let outcomes = s
        .terminal_outcomes
        .non_zero_entries()
        .into_iter()
        .map(|entry| {
            (
                entry.state.as_str(),
                entry.reason.as_str(),
                confirmation_as_str(entry.confirmation),
                entry.count,
            )
        })
        .collect();
    (
        (
            s.admissions_accepted,
            s.admissions_rejected_global_limit,
            s.admissions_rejected_tenant_limit,
            s.admissions_rejected_duplicate,
            s.admissions_rejected_draining,
            s.admissions_failed_poisoned,
        ),
        (
            s.active_connections,
            s.available_capacity,
            s.max_concurrent_connections,
            s.active_tenants,
            s.quarantined_connections,
            s.managed_supervisors,
            s.unresolved_connections,
        ),
        (
            s.closed_total,
            s.failed_total,
            s.rejected_total,
            s.confirmed_clean_total,
            s.unverified_termination_total,
            s.quarantined_recovered_total,
            s.managed_isolation_recovered_total,
            s.failed_reconciled_retired_total,
            s.dropped_historical_failure_summaries,
        ),
        s.drain_state.as_str(),
        outcomes,
    )
}

pub(crate) fn summary_to_tuple(
    s: HistoricalFailureSummary,
) -> (&'static str, &'static str, &'static str) {
    (
        s.state.as_str(),
        s.reason.as_str(),
        confirmation_as_str(s.confirmation),
    )
}

/// Opaque frozen two-stage pending drain handle (`GW2.9`).
///
/// Dropping an unconsumed `_NativePendingDrain` fails closed to `STOPPED` (`DrainFailed`)
/// without prematurely releasing active capacity leases.
#[pyclass(frozen, module = "_kaiwen_gateway_native")]
pub struct _NativePendingDrain {
    pending: Mutex<Option<FfiPilotPendingDrain>>,
    consumed: AtomicBool,
}

impl _NativePendingDrain {
    pub(crate) fn from_pilot(pending: FfiPilotPendingDrain) -> Self {
        Self {
            pending: Mutex::new(Some(pending)),
            consumed: AtomicBool::new(false),
        }
    }
}

#[pymethods]
impl _NativePendingDrain {
    #[getter]
    fn is_consumed(&self) -> bool {
        self.consumed.load(Ordering::Acquire)
    }

    /// Execute blocking Phase 1/2 drain to completion with GIL detached.
    fn finish(&self, py: Python<'_>) -> PyResult<DrainReportTuple> {
        run_guarded(|| {
            py.detach(|| {
                let pending = {
                    let mut guard = self.pending.lock().map_err(|_| {
                        NativeDrainError::new_err((
                            "DrainFailed",
                            "pending drain handle lock is poisoned".to_owned(),
                        ))
                    })?;
                    let taken = guard.take();
                    if taken.is_some() {
                        self.consumed.store(true, Ordering::Release);
                    }
                    taken
                };
                // Handle lock is strictly dropped BEFORE blocking drain execution.
                let Some(handle) = pending else {
                    return Err(NativeDrainError::new_err((
                        "DrainFailed",
                        "pending drain handle already consumed".to_owned(),
                    )));
                };
                let report = handle.finish().map_err(drain_error_to_py)?;
                Ok(drain_report_to_tuple(report))
            })
        })
    }

    fn __repr__(&self) -> String {
        let status = if self.consumed.load(Ordering::Acquire) {
            "consumed"
        } else {
            "pending"
        };
        format!("_NativePendingDrain(status='{status}')")
    }
}

/// Experimental isolated callback-free `InstanceDrainCoordinator` backed by `kaiwen-core`.
#[pyclass(frozen, module = "_kaiwen_gateway_native")]
pub struct _NativeDrainCoordinator {
    inner: FfiPilotDrainCoordinator,
}

#[pymethods]
impl _NativeDrainCoordinator {
    #[new]
    fn new(
        max_concurrent_connections: &Bound<'_, PyAny>,
        max_connections_per_tenant: &Bound<'_, PyAny>,
        grace_period: &Bound<'_, PyAny>,
        force_close_timeout: &Bound<'_, PyAny>,
        startup_timeout: &Bound<'_, PyAny>,
        cleanup_timeout: &Bound<'_, PyAny>,
    ) -> PyResult<Self> {
        run_guarded(|| {
            let max_global = extract_positive_usize_arg(
                max_concurrent_connections,
                "max_concurrent_connections",
            )?;
            let max_tenant = extract_positive_usize_arg(
                max_connections_per_tenant,
                "max_connections_per_tenant",
            )?;
            let gp_s = extract_non_negative_finite_seconds(grace_period, "grace_period")?;
            let fc_s = extract_positive_finite_seconds(force_close_timeout, "force_close_timeout")?;
            let st_s = extract_positive_finite_seconds(startup_timeout, "startup_timeout")?;
            let ct_s = extract_positive_finite_seconds(cleanup_timeout, "cleanup_timeout")?;
            let policy = DrainPolicy::from_seconds(gp_s, fc_s).map_err(drain_error_to_py)?;
            let sup_policy =
                LifecyclePolicy::from_seconds(st_s, ct_s).map_err(drain_error_to_py)?;
            let inner =
                FfiPilotDrainCoordinator::with_limits(max_global, max_tenant, policy, sup_policy)
                    .map_err(drain_error_to_py)?;
            Ok(Self { inner })
        })
    }

    #[pyo3(signature = (connection_id, tenant_id, startup_timeout=None, cleanup_timeout=None))]
    fn admit_call(
        &self,
        py: Python<'_>,
        connection_id: &Bound<'_, PyAny>,
        tenant_id: &Bound<'_, PyAny>,
        startup_timeout: Option<&Bound<'_, PyAny>>,
        cleanup_timeout: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<_NativeConnectionSupervisor> {
        run_guarded(|| {
            let cid = extract_canonical_connection_id(connection_id)?;
            let tid = extract_canonical_tenant_id(tenant_id)?;
            let sup_policy = parse_optional_lifecycle_policy(startup_timeout, cleanup_timeout)?;
            py.detach(|| {
                let sup = self
                    .inner
                    .admit_call(cid, &tid, sup_policy)
                    .map_err(drain_error_to_py)?;
                Ok(_NativeConnectionSupervisor::from_pilot(sup))
            })
        })
    }

    #[pyo3(signature = (connection_id, tenant_id, startup_timeout=None, cleanup_timeout=None))]
    fn admit_principal(
        &self,
        py: Python<'_>,
        connection_id: &Bound<'_, PyAny>,
        tenant_id: &Bound<'_, PyAny>,
        startup_timeout: Option<&Bound<'_, PyAny>>,
        cleanup_timeout: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<_NativePrincipalSupervisor> {
        run_guarded(|| {
            let cid = extract_canonical_connection_id(connection_id)?;
            let tid = extract_canonical_tenant_id(tenant_id)?;
            let sup_policy = parse_optional_lifecycle_policy(startup_timeout, cleanup_timeout)?;
            py.detach(|| {
                let sup = self
                    .inner
                    .admit_principal(cid, &tid, sup_policy)
                    .map_err(drain_error_to_py)?;
                Ok(_NativePrincipalSupervisor::from_pilot(sup))
            })
        })
    }

    fn retire_closed_connection(
        &self,
        py: Python<'_>,
        supervisor: PyRef<'_, _NativeConnectionSupervisor>,
    ) -> PyResult<bool> {
        let pilot = supervisor.pilot();
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .retire_closed_connection(pilot)
                    .map_err(drain_error_to_py)
            })
        })
    }

    fn retire_closed_principal_connection(
        &self,
        py: Python<'_>,
        supervisor: PyRef<'_, _NativePrincipalSupervisor>,
    ) -> PyResult<bool> {
        let pilot = supervisor.pilot();
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .retire_closed_principal_connection(pilot)
                    .map_err(drain_error_to_py)
            })
        })
    }

    fn retire_reconciled_connection(
        &self,
        py: Python<'_>,
        supervisor: PyRef<'_, _NativeConnectionSupervisor>,
    ) -> PyResult<bool> {
        let pilot = supervisor.pilot();
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .retire_reconciled_connection(pilot)
                    .map_err(drain_error_to_py)
            })
        })
    }

    fn retire_reconciled_principal_connection(
        &self,
        py: Python<'_>,
        supervisor: PyRef<'_, _NativePrincipalSupervisor>,
    ) -> PyResult<bool> {
        let pilot = supervisor.pilot();
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .retire_reconciled_principal_connection(pilot)
                    .map_err(drain_error_to_py)
            })
        })
    }

    fn prune_closed_connections(&self, py: Python<'_>) -> PyResult<usize> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .prune_closed_connections()
                    .map_err(drain_error_to_py)
            })
        })
    }

    fn prune_reconciled_connections(&self, py: Python<'_>) -> PyResult<usize> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .prune_reconciled_connections()
                    .map_err(drain_error_to_py)
            })
        })
    }

    #[pyo3(signature = (grace_period=None, force_close_timeout=None))]
    fn begin_drain(
        &self,
        py: Python<'_>,
        grace_period: Option<&Bound<'_, PyAny>>,
        force_close_timeout: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<_NativePendingDrain> {
        run_guarded(|| {
            let policy_override = parse_optional_drain_policy(grace_period, force_close_timeout)?;
            py.detach(|| {
                let pending = self
                    .inner
                    .begin_drain(policy_override)
                    .map_err(drain_error_to_py)?;
                Ok(_NativePendingDrain {
                    pending: Mutex::new(Some(pending)),
                    consumed: AtomicBool::new(false),
                })
            })
        })
    }

    #[pyo3(signature = (grace_period=None, force_close_timeout=None))]
    fn drain(
        &self,
        py: Python<'_>,
        grace_period: Option<&Bound<'_, PyAny>>,
        force_close_timeout: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<DrainReportTuple> {
        run_guarded(|| {
            let policy_override = parse_optional_drain_policy(grace_period, force_close_timeout)?;
            py.detach(|| {
                let report = self
                    .inner
                    .drain(policy_override)
                    .map_err(drain_error_to_py)?;
                Ok(drain_report_to_tuple(report))
            })
        })
    }

    fn wait_stopped(&self, py: Python<'_>) -> PyResult<DrainReportTuple> {
        run_guarded(|| {
            py.detach(|| {
                let report = self.inner.wait_stopped().map_err(drain_error_to_py)?;
                Ok(drain_report_to_tuple(report))
            })
        })
    }

    fn wait_stopped_timeout(
        &self,
        py: Python<'_>,
        timeout: &Bound<'_, PyAny>,
    ) -> PyResult<Option<DrainReportTuple>> {
        run_guarded(|| {
            let secs = extract_non_negative_finite_seconds(timeout, "timeout")?;
            let dur = Duration::try_from_secs_f64(secs).map_err(|_| {
                NativeValidationError::new_err((
                    "Configuration",
                    Some("timeout"),
                    "timeout exceeds supported duration bounds".to_owned(),
                ))
            })?;
            py.detach(|| {
                let opt = self
                    .inner
                    .wait_stopped_timeout(dur)
                    .map_err(drain_error_to_py)?;
                Ok(opt.map(drain_report_to_tuple))
            })
        })
    }

    #[getter]
    fn state(&self, py: Python<'_>) -> PyResult<&'static str> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .state()
                    .map(InstanceDrainState::as_str)
                    .map_err(drain_error_to_py)
            })
        })
    }

    fn readiness(&self, py: Python<'_>) -> PyResult<(bool, Option<&'static str>)> {
        run_guarded(|| py.detach(|| Ok(readiness_to_tuple(self.inner.readiness()))))
    }

    #[getter]
    fn report(&self, py: Python<'_>) -> PyResult<Option<DrainReportTuple>> {
        run_guarded(|| {
            py.detach(|| {
                let opt = self.inner.report().map_err(drain_error_to_py)?;
                Ok(opt.map(drain_report_to_tuple))
            })
        })
    }

    fn admission_snapshot(&self, py: Python<'_>) -> PyResult<(usize, usize, usize, usize, usize)> {
        run_guarded(|| {
            py.detach(|| {
                let s = self.inner.admission_snapshot().map_err(drain_error_to_py)?;
                Ok((
                    s.active_connections,
                    s.available_capacity,
                    s.max_concurrent_connections,
                    s.max_connections_per_tenant,
                    s.active_tenants,
                ))
            })
        })
    }

    fn telemetry_snapshot(&self, py: Python<'_>) -> PyResult<TelemetryTuple> {
        run_guarded(|| {
            py.detach(|| {
                let s = self.inner.telemetry_snapshot().map_err(drain_error_to_py)?;
                Ok(telemetry_to_tuple(s))
            })
        })
    }

    #[getter]
    fn managed_connection_count(&self, py: Python<'_>) -> PyResult<usize> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .managed_connection_count()
                    .map_err(drain_error_to_py)
            })
        })
    }

    #[getter]
    fn retired_connection_count(&self, py: Python<'_>) -> PyResult<u64> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .retired_connection_count()
                    .map_err(drain_error_to_py)
            })
        })
    }

    #[getter]
    fn failed_reconciled_retired_count(&self, py: Python<'_>) -> PyResult<u64> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .failed_reconciled_retired_count()
                    .map_err(drain_error_to_py)
            })
        })
    }

    fn historical_failure_summaries(
        &self,
        py: Python<'_>,
    ) -> PyResult<Vec<(&'static str, &'static str, &'static str)>> {
        run_guarded(|| {
            py.detach(|| {
                let items = self
                    .inner
                    .historical_failure_summaries()
                    .map_err(drain_error_to_py)?;
                Ok(items.into_iter().map(summary_to_tuple).collect())
            })
        })
    }

    #[getter]
    fn dropped_historical_failure_summaries(&self, py: Python<'_>) -> PyResult<u64> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .dropped_historical_failure_summaries()
                    .map_err(drain_error_to_py)
            })
        })
    }

    #[getter]
    fn current_unresolved_connections(&self, py: Python<'_>) -> PyResult<usize> {
        run_guarded(|| {
            py.detach(|| {
                self.inner
                    .current_unresolved_connections()
                    .map_err(drain_error_to_py)
            })
        })
    }

    fn __repr__(&self) -> String {
        match self.inner.try_state_nonblocking() {
            Ok(Some(st)) => format!("_NativeDrainCoordinator(state='{}')", st.as_str()),
            Ok(None) => "_NativeDrainCoordinator(state='<busy>')".to_owned(),
            Err(_) => "_NativeDrainCoordinator(poisoned=True)".to_owned(),
        }
    }
}

/// Register the isolated experimental drain coordinator pilot types on `_kaiwen_gateway_native`.
pub(crate) fn register_draining_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add(
        "EXPERIMENTAL_DRAIN_CONTRACT_VERSION",
        EXPERIMENTAL_DRAIN_CONTRACT_VERSION,
    )?;
    m.add("NativeDrainError", m.py().get_type::<NativeDrainError>())?;
    m.add_class::<_NativePendingDrain>()?;
    m.add_class::<_NativeDrainCoordinator>()?;
    Ok(())
}

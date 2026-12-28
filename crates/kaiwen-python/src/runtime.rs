//! Integrated experimental native Gateway runtime (`GW2.10` / `WP-23`–`WP-30`).
//!
//! Unifies `FfiPilotDrainCoordinator` (Admission + Supervisor + Drain + ADR-0014 bounded
//! failure accounting) and descriptor-only `ModuleRegistry` behind a single authoritative
//! native owner with coarse-grained FFI operations that amortize Python<->Rust boundary
//! crossings:
//! - `admit_and_start_call` / `admit_and_start_principal`: 1 FFI crossing instead of `1 + W + C`
//! - `close_and_compact_call` / `close_and_compact_principal`: 1 FFI crossing instead of `3 + C`
//! - `coherent_snapshot`: 1 FFI crossing instead of 7+ independent calls
//!
//! Preserves zero `Py<PyAny>`, zero callbacks, zero `Verified*Context`, zero hand-written
//! `unsafe`, `py.detach(...)` on all blocking/mutex operations, and secret-safe `__repr__`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use kaiwen_core::draining::{
    CoherentCoordinatorSnapshot, DrainPolicy, FfiPilotDrainCoordinator, InstanceDrainState,
};
use kaiwen_core::lifecycle::LifecyclePolicy;
use kaiwen_core::registry::{ModuleDescriptor, ModuleRegistry};
use kaiwen_core::supervisor::{
    CleanupOutcome, FfiPilotWorkerToken, MAX_CLEANUP_RESOURCES_PER_CONNECTION,
    MAX_SUPERVISED_WORKERS_PER_CONNECTION,
};
use kaiwen_core::telemetry::{CoreTelemetrySnapshot, ReadinessStatus};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyByteArray, PyBytes, PyInt, PySequence, PyString};

use crate::admission::{
    extract_canonical_connection_id, extract_canonical_tenant_id, extract_positive_usize_arg,
};
use crate::draining::{
    _NativePendingDrain, drain_error_to_py, drain_report_to_tuple,
    extract_non_negative_finite_seconds, parse_optional_drain_policy,
    parse_optional_lifecycle_policy, readiness_to_tuple, summary_to_tuple, telemetry_to_tuple,
    DrainReportTuple, TelemetryTuple,
};
use crate::supervisor::{
    _NativeConnectionSupervisor, _NativePrincipalSupervisor, _NativeWorkerHandle,
    confirmation_as_str, extract_positive_finite_seconds, outcome_to_tuple, parse_cleanup_outcome,
    parse_terminal_reason, supervisor_error_to_py,
};
use crate::{core_error_to_py, extract_bounded_str, run_guarded, NativeValidationError};

/// Integrated experimental native runtime contract version verified by Python facade.
pub const EXPERIMENTAL_RUNTIME_CONTRACT_VERSION: &str = "0.1-experimental";

fn extract_bounded_count(
    obj: &Bound<'_, PyAny>,
    field_name: &'static str,
    max_val: usize,
) -> PyResult<usize> {
    if obj.is_instance_of::<PyBool>() || !obj.is_instance_of::<PyInt>() {
        return Err(NativeValidationError::new_err((
            "Configuration",
            Some(field_name),
            format!("{field_name} must be a non-negative int (not bool)"),
        )));
    }
    let val: i128 = obj.extract().map_err(|_| {
        NativeValidationError::new_err((
            "Configuration",
            Some(field_name),
            format!("{field_name} is out of integer bounds"),
        ))
    })?;
    if val < 0 || val > max_val as i128 {
        return Err(NativeValidationError::new_err((
            "Configuration",
            Some(field_name),
            format!("{field_name} must be between 0 and {max_val}"),
        )));
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Ok(val as usize)
}

fn parse_cleanup_outcomes_list(
    outcomes: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<CleanupOutcome>> {
    let Some(obj) = outcomes else {
        return Ok(Vec::new());
    };
    if obj.is_instance_of::<PyString>()
        || obj.is_instance_of::<PyBytes>()
        || obj.is_instance_of::<PyByteArray>()
    {
        return Err(NativeValidationError::new_err((
            "Configuration",
            Some("cleanup_outcomes"),
            "cleanup_outcomes must be a sequence of CleanupOutcome values, not str/bytes"
                .to_owned(),
        )));
    }
    let seq = obj.cast::<PySequence>().map_err(|_| {
        NativeValidationError::new_err((
            "Configuration",
            Some("cleanup_outcomes"),
            "cleanup_outcomes must be a sequence of CleanupOutcome strings".to_owned(),
        ))
    })?;
    let len = seq.len()?;
    if len > MAX_CLEANUP_RESOURCES_PER_CONNECTION {
        return Err(NativeValidationError::new_err((
            "Configuration",
            Some("cleanup_outcomes"),
            format!(
                "cleanup_outcomes length exceeds maximum of {MAX_CLEANUP_RESOURCES_PER_CONNECTION}"
            ),
        )));
    }
    let mut parsed = Vec::with_capacity(len);
    for idx in 0..len {
        let item = seq.get_item(idx)?;
        parsed.push(parse_cleanup_outcome(&item)?);
    }
    Ok(parsed)
}

type CloseAndCompactTuple = (
    (&'static str, &'static str, &'static str, &'static str),
    bool,
);

type CoherentSnapshotTuple = (
    (bool, Option<&'static str>),
    (usize, usize, usize, usize, usize),
    TelemetryTuple,
    (usize, usize, u64, u64, u64),
);

/// Owned, immutable, frozen `#[pyclass]` snapshot (`WP-11`–`WP-13`).
///
/// Holds copied value data with zero borrowed references into `_NativeGatewayRuntime`,
/// survives runtime mutation, drain, and destruction, and provides O(1) flat getters without
/// Python dataclass allocation overhead.
#[pyclass(frozen, eq, module = "_kaiwen_gateway_native")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct _NativeCoherentSnapshot {
    readiness: ReadinessStatus,
    telemetry: CoreTelemetrySnapshot,
    retired_closed_connections: u64,
    module_count: usize,
}

impl _NativeCoherentSnapshot {
    fn from_coherent(snap: CoherentCoordinatorSnapshot, module_count: usize) -> Self {
        Self {
            readiness: snap.readiness,
            telemetry: snap.telemetry,
            retired_closed_connections: snap.retired_closed_connections,
            module_count,
        }
    }
}

#[pymethods]
impl _NativeCoherentSnapshot {
    #[getter]
    fn ready(&self) -> bool {
        readiness_to_tuple(self.readiness).0
    }

    #[getter]
    fn readiness_reason(&self) -> Option<&'static str> {
        readiness_to_tuple(self.readiness).1
    }

    #[getter]
    fn drain_state(&self) -> &'static str {
        self.telemetry.drain_state.as_str()
    }

    #[getter]
    fn active_connections(&self) -> usize {
        self.telemetry.active_connections
    }

    #[getter]
    fn available_capacity(&self) -> usize {
        self.telemetry.available_capacity
    }

    #[getter]
    fn max_concurrent_connections(&self) -> usize {
        self.telemetry.max_concurrent_connections
    }

    #[getter]
    fn max_connections_per_tenant(&self) -> usize {
        self.telemetry.max_connections_per_tenant
    }

    #[getter]
    fn active_tenants(&self) -> usize {
        self.telemetry.active_tenants
    }

    #[getter]
    fn module_count(&self) -> usize {
        self.module_count
    }

    #[getter]
    fn managed_connections(&self) -> usize {
        self.telemetry.managed_supervisors
    }

    #[getter]
    fn retired_closed_connections(&self) -> u64 {
        self.retired_closed_connections
    }

    #[getter]
    fn failed_reconciled_retired_connections(&self) -> u64 {
        self.telemetry.failed_reconciled_retired_total
    }

    #[getter]
    fn dropped_historical_failure_summaries(&self) -> u64 {
        self.telemetry.dropped_historical_failure_summaries
    }

    #[getter]
    fn admissions_accepted(&self) -> u64 {
        self.telemetry.admissions_accepted
    }

    #[getter]
    fn admissions_rejected_global(&self) -> u64 {
        self.telemetry.admissions_rejected_global_limit
    }

    #[getter]
    fn admissions_rejected_tenant(&self) -> u64 {
        self.telemetry.admissions_rejected_tenant_limit
    }

    #[getter]
    fn admissions_rejected_duplicate(&self) -> u64 {
        self.telemetry.admissions_rejected_duplicate
    }

    #[getter]
    fn admissions_rejected_draining(&self) -> u64 {
        self.telemetry.admissions_rejected_draining
    }

    #[getter]
    fn admissions_failed_poisoned(&self) -> u64 {
        self.telemetry.admissions_failed_poisoned
    }

    #[getter]
    fn quarantined_connections(&self) -> usize {
        self.telemetry.quarantined_connections
    }

    #[getter]
    fn unresolved_connections(&self) -> usize {
        self.telemetry.unresolved_connections
    }

    #[getter]
    fn closed_total(&self) -> u64 {
        self.telemetry.closed_total
    }

    #[getter]
    fn failed_total(&self) -> u64 {
        self.telemetry.failed_total
    }

    #[getter]
    fn rejected_total(&self) -> u64 {
        self.telemetry.rejected_total
    }

    #[getter]
    fn confirmed_clean_total(&self) -> u64 {
        self.telemetry.confirmed_clean_total
    }

    #[getter]
    fn unverified_termination_total(&self) -> u64 {
        self.telemetry.unverified_termination_total
    }

    /// Lazily materialize non-zero terminal outcome buckets only when requested.
    fn terminal_outcomes_tuple(&self) -> Vec<(&'static str, &'static str, &'static str, u64)> {
        self.telemetry
            .terminal_outcomes
            .non_zero_entries()
            .into_iter()
            .map(|e| {
                (
                    e.state.as_str(),
                    e.reason.as_str(),
                    confirmation_as_str(e.confirmation),
                    e.count,
                )
            })
            .collect()
    }

    fn __repr__(&self) -> String {
        format!(
            "_NativeCoherentSnapshot(ready={}, drain_state='{}', active={}, managed={}, modules={})",
            self.ready(),
            self.drain_state(),
            self.active_connections(),
            self.managed_connections(),
            self.module_count,
        )
    }
}

/// Single authoritative experimental native runtime owning Coordinator + ModuleRegistry.
#[pyclass(frozen, module = "_kaiwen_gateway_native")]
pub struct _NativeGatewayRuntime {
    coordinator: FfiPilotDrainCoordinator,
    registry: Mutex<ModuleRegistry>,
    module_count: AtomicUsize,
}

#[pymethods]
impl _NativeGatewayRuntime {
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
            let coordinator =
                FfiPilotDrainCoordinator::with_limits(max_global, max_tenant, policy, sup_policy)
                    .map_err(drain_error_to_py)?;
            Ok(Self {
                coordinator,
                registry: Mutex::new(ModuleRegistry::new()),
                module_count: AtomicUsize::new(0),
            })
        })
    }

    /// Register a descriptor-only module in the runtime's owned `ModuleRegistry`.
    fn register_module(
        &self,
        py: Python<'_>,
        module_id: &Bound<'_, PyAny>,
        contract_version: &Bound<'_, PyAny>,
        description: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        run_guarded(|| {
            let mid_raw = extract_bounded_str(
                module_id,
                64,
                "InvalidModuleId",
                Some("module_id"),
                "module_id must be a str",
                "module_id exceeds maximum length",
                "module_id must be valid UTF-8",
            )?;
            let cv_raw = extract_bounded_str(
                contract_version,
                64,
                "UnsupportedContractVersion",
                Some("contract_version"),
                "contract_version must be a str",
                "contract_version exceeds maximum length",
                "contract_version must be valid UTF-8",
            )?;
            let desc_raw = extract_bounded_str(
                description,
                256,
                "InvalidModuleDescriptor",
                Some("description"),
                "description must be a str",
                "description exceeds maximum length",
                "description must be valid UTF-8",
            )?;
            let descriptor =
                ModuleDescriptor::new(mid_raw, cv_raw, desc_raw).map_err(core_error_to_py)?;
            py.detach(|| {
                let mut reg = self.registry.lock().map_err(|_| {
                    NativeValidationError::new_err((
                        "ModuleRegistryStatePoisoned",
                        None::<&str>,
                        "module registry lock is poisoned".to_owned(),
                    ))
                })?;
                reg.register(descriptor).map_err(core_error_to_py)?;
                self.module_count.store(reg.len(), Ordering::Release);
                Ok(())
            })
        })
    }

    /// Return deterministically ordered registered module IDs.
    fn module_ids(&self, py: Python<'_>) -> PyResult<Vec<String>> {
        run_guarded(|| {
            py.detach(|| {
                let reg = self.registry.lock().map_err(|_| {
                    NativeValidationError::new_err((
                        "ModuleRegistryStatePoisoned",
                        None::<&str>,
                        "module registry lock is poisoned".to_owned(),
                    ))
                })?;
                Ok(reg
                    .module_ids()
                    .into_iter()
                    .map(|id| id.as_str().to_owned())
                    .collect())
            })
        })
    }

    /// Coarse-grained single-FFI-crossing call admission + worker/cleanup registration (`WP-24`).
    #[pyo3(signature = (connection_id, tenant_id, worker_count=None, cleanup_obligations=None, startup_timeout=None, cleanup_timeout=None))]
    #[allow(clippy::too_many_arguments)]
    fn admit_and_start_call(
        &self,
        py: Python<'_>,
        connection_id: &Bound<'_, PyAny>,
        tenant_id: &Bound<'_, PyAny>,
        worker_count: Option<&Bound<'_, PyAny>>,
        cleanup_obligations: Option<&Bound<'_, PyAny>>,
        startup_timeout: Option<&Bound<'_, PyAny>>,
        cleanup_timeout: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<(_NativeConnectionSupervisor, Vec<_NativeWorkerHandle>)> {
        run_guarded(|| {
            let cid = extract_canonical_connection_id(connection_id)?;
            let tid = extract_canonical_tenant_id(tenant_id)?;
            let w_cnt = match worker_count {
                Some(obj) => extract_bounded_count(
                    obj,
                    "worker_count",
                    MAX_SUPERVISED_WORKERS_PER_CONNECTION,
                )?,
                None => 0,
            };
            let c_cnt = match cleanup_obligations {
                Some(obj) => extract_bounded_count(
                    obj,
                    "cleanup_obligations",
                    MAX_CLEANUP_RESOURCES_PER_CONNECTION,
                )?,
                None => 0,
            };
            let sup_policy = parse_optional_lifecycle_policy(startup_timeout, cleanup_timeout)?;
            py.detach(|| {
                let sup = self
                    .coordinator
                    .admit_call(cid, &tid, sup_policy)
                    .map_err(drain_error_to_py)?;
                let mut raw_tokens: Vec<FfiPilotWorkerToken> = Vec::with_capacity(w_cnt);
                for _ in 0..w_cnt {
                    match sup.register_worker() {
                        Ok(tok) => raw_tokens.push(tok),
                        Err(err) => {
                            // P0 rollback: complete all never-handed-out tokens BEFORE close()
                            // so close() never blocks for cleanup_timeout or quarantines capacity.
                            for tok in &raw_tokens {
                                let _ = tok.complete_cancelled();
                            }
                            let _ =
                                sup.close(kaiwen_core::lifecycle::TerminalReason::StartupFailed);
                            let _ = self.coordinator.retire_reconciled_connection(&sup);
                            return Err(supervisor_error_to_py(err));
                        }
                    }
                }
                for registered_cleanups in 0..c_cnt {
                    if let Err(err) = sup.register_cleanup_obligation() {
                        // P1 rollback: discharge all never-started tokens & obligations cleanly.
                        for tok in &raw_tokens {
                            let _ = tok.complete_cancelled();
                        }
                        if registered_cleanups > 0 {
                            let _ = sup
                                .begin_close(kaiwen_core::lifecycle::TerminalReason::StartupFailed);
                            for _ in 0..registered_cleanups {
                                let _ = sup.record_cleanup_result(CleanupOutcome::ConfirmedClean);
                            }
                        }
                        let _ = sup.close(kaiwen_core::lifecycle::TerminalReason::StartupFailed);
                        let _ = self.coordinator.retire_reconciled_connection(&sup);
                        return Err(supervisor_error_to_py(err));
                    }
                }
                let workers = raw_tokens
                    .into_iter()
                    .map(_NativeWorkerHandle::from_token)
                    .collect();
                Ok((_NativeConnectionSupervisor::from_pilot(sup), workers))
            })
        })
    }

    /// Coarse-grained single-FFI-crossing principal admission + worker/cleanup registration (`WP-24`).
    #[pyo3(signature = (connection_id, tenant_id, worker_count=None, cleanup_obligations=None, startup_timeout=None, cleanup_timeout=None))]
    #[allow(clippy::too_many_arguments)]
    fn admit_and_start_principal(
        &self,
        py: Python<'_>,
        connection_id: &Bound<'_, PyAny>,
        tenant_id: &Bound<'_, PyAny>,
        worker_count: Option<&Bound<'_, PyAny>>,
        cleanup_obligations: Option<&Bound<'_, PyAny>>,
        startup_timeout: Option<&Bound<'_, PyAny>>,
        cleanup_timeout: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<(_NativePrincipalSupervisor, Vec<_NativeWorkerHandle>)> {
        run_guarded(|| {
            let cid = extract_canonical_connection_id(connection_id)?;
            let tid = extract_canonical_tenant_id(tenant_id)?;
            let w_cnt = match worker_count {
                Some(obj) => extract_bounded_count(
                    obj,
                    "worker_count",
                    MAX_SUPERVISED_WORKERS_PER_CONNECTION,
                )?,
                None => 0,
            };
            let c_cnt = match cleanup_obligations {
                Some(obj) => extract_bounded_count(
                    obj,
                    "cleanup_obligations",
                    MAX_CLEANUP_RESOURCES_PER_CONNECTION,
                )?,
                None => 0,
            };
            let sup_policy = parse_optional_lifecycle_policy(startup_timeout, cleanup_timeout)?;
            py.detach(|| {
                let sup = self
                    .coordinator
                    .admit_principal(cid, &tid, sup_policy)
                    .map_err(drain_error_to_py)?;
                let mut raw_tokens: Vec<FfiPilotWorkerToken> = Vec::with_capacity(w_cnt);
                for _ in 0..w_cnt {
                    match sup.register_worker() {
                        Ok(tok) => raw_tokens.push(tok),
                        Err(err) => {
                            for tok in &raw_tokens {
                                let _ = tok.complete_cancelled();
                            }
                            let _ =
                                sup.close(kaiwen_core::lifecycle::TerminalReason::StartupFailed);
                            let _ = self
                                .coordinator
                                .retire_reconciled_principal_connection(&sup);
                            return Err(supervisor_error_to_py(err));
                        }
                    }
                }
                for registered_cleanups in 0..c_cnt {
                    if let Err(err) = sup.register_cleanup_obligation() {
                        for tok in &raw_tokens {
                            let _ = tok.complete_cancelled();
                        }
                        if registered_cleanups > 0 {
                            let _ = sup
                                .begin_close(kaiwen_core::lifecycle::TerminalReason::StartupFailed);
                            for _ in 0..registered_cleanups {
                                let _ = sup.record_cleanup_result(CleanupOutcome::ConfirmedClean);
                            }
                        }
                        let _ = sup.close(kaiwen_core::lifecycle::TerminalReason::StartupFailed);
                        let _ = self
                            .coordinator
                            .retire_reconciled_principal_connection(&sup);
                        return Err(supervisor_error_to_py(err));
                    }
                }
                let workers = raw_tokens
                    .into_iter()
                    .map(_NativeWorkerHandle::from_token)
                    .collect();
                Ok((_NativePrincipalSupervisor::from_pilot(sup), workers))
            })
        })
    }

    /// Coarse-grained single-FFI-crossing call close + cleanup recording + ADR-0014 compaction.
    #[pyo3(signature = (supervisor, reason, cleanup_outcomes=None))]
    fn close_and_compact_call(
        &self,
        py: Python<'_>,
        supervisor: PyRef<'_, _NativeConnectionSupervisor>,
        reason: &Bound<'_, PyAny>,
        cleanup_outcomes: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<CloseAndCompactTuple> {
        run_guarded(|| {
            let parsed_reason = parse_terminal_reason(reason)?;
            let parsed_cleanups = parse_cleanup_outcomes_list(cleanup_outcomes)?;
            let pilot = supervisor.pilot();
            py.detach(|| {
                if !parsed_cleanups.is_empty() {
                    // P1 pre-check: reject excess outcomes BEFORE mutating supervisor to CLOSING.
                    let acc = pilot.accounting().map_err(supervisor_error_to_py)?;
                    if parsed_cleanups.len() > acc.outstanding_cleanups {
                        return Err(supervisor_error_to_py(
                            kaiwen_core::error::CoreError::ConnectionLifecycle {
                                reason: "cleanup_outcomes count exceeds outstanding registered cleanup obligations",
                            },
                        ));
                    }
                    pilot
                        .begin_close(parsed_reason)
                        .map_err(supervisor_error_to_py)?;
                    for co in parsed_cleanups {
                        pilot
                            .record_cleanup_result(co)
                            .map_err(supervisor_error_to_py)?;
                    }
                }
                let outcome = pilot.close(parsed_reason).map_err(supervisor_error_to_py)?;
                let compacted = self
                    .coordinator
                    .retire_reconciled_connection(pilot)
                    .map_err(drain_error_to_py)?;
                Ok((outcome_to_tuple(&outcome), compacted))
            })
        })
    }

    /// Coarse-grained single-FFI-crossing principal close + cleanup recording + ADR-0014 compaction.
    #[pyo3(signature = (supervisor, reason, cleanup_outcomes=None))]
    fn close_and_compact_principal(
        &self,
        py: Python<'_>,
        supervisor: PyRef<'_, _NativePrincipalSupervisor>,
        reason: &Bound<'_, PyAny>,
        cleanup_outcomes: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<CloseAndCompactTuple> {
        run_guarded(|| {
            let parsed_reason = parse_terminal_reason(reason)?;
            let parsed_cleanups = parse_cleanup_outcomes_list(cleanup_outcomes)?;
            let pilot = supervisor.pilot();
            py.detach(|| {
                if !parsed_cleanups.is_empty() {
                    let acc = pilot.accounting().map_err(supervisor_error_to_py)?;
                    if parsed_cleanups.len() > acc.outstanding_cleanups {
                        return Err(supervisor_error_to_py(
                            kaiwen_core::error::CoreError::ConnectionLifecycle {
                                reason: "cleanup_outcomes count exceeds outstanding registered cleanup obligations",
                            },
                        ));
                    }
                    pilot
                        .begin_close(parsed_reason)
                        .map_err(supervisor_error_to_py)?;
                    for co in parsed_cleanups {
                        pilot
                            .record_cleanup_result(co)
                            .map_err(supervisor_error_to_py)?;
                    }
                }
                let outcome = pilot.close(parsed_reason).map_err(supervisor_error_to_py)?;
                let compacted = self
                    .coordinator
                    .retire_reconciled_principal_connection(pilot)
                    .map_err(drain_error_to_py)?;
                Ok((outcome_to_tuple(&outcome), compacted))
            })
        })
    }

    /// Batch ADR-0014 compaction of reconciled supervisors.
    fn prune_reconciled_connections(&self, py: Python<'_>) -> PyResult<usize> {
        run_guarded(|| {
            py.detach(|| {
                self.coordinator
                    .prune_reconciled_connections()
                    .map_err(drain_error_to_py)
            })
        })
    }

    /// Single-FFI-crossing tear-free coherent observability snapshot (`WP-11` / `WP-24`).
    fn coherent_snapshot(&self, py: Python<'_>) -> PyResult<CoherentSnapshotTuple> {
        run_guarded(|| {
            py.detach(|| {
                let snap = self
                    .coordinator
                    .coherent_snapshot()
                    .map_err(drain_error_to_py)?;
                let module_count = self.module_count.load(Ordering::Acquire);
                let tel = snap.telemetry;
                Ok((
                    readiness_to_tuple(snap.readiness),
                    (
                        tel.active_connections,
                        tel.available_capacity,
                        tel.max_concurrent_connections,
                        tel.max_connections_per_tenant,
                        tel.active_tenants,
                    ),
                    telemetry_to_tuple(tel),
                    (
                        module_count,
                        tel.managed_supervisors,
                        snap.retired_closed_connections,
                        tel.failed_reconciled_retired_total,
                        tel.dropped_historical_failure_summaries,
                    ),
                ))
            })
        })
    }

    /// Zero-dataclass-allocation frozen `#[pyclass]` coherent snapshot (`WP-11`–`WP-13`).
    fn coherent_snapshot_fast(&self, py: Python<'_>) -> PyResult<_NativeCoherentSnapshot> {
        run_guarded(|| {
            py.detach(|| {
                let snap = self
                    .coordinator
                    .coherent_snapshot()
                    .map_err(drain_error_to_py)?;
                let module_count = self.module_count.load(Ordering::Acquire);
                Ok(_NativeCoherentSnapshot::from_coherent(snap, module_count))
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
                    .coordinator
                    .historical_failure_summaries()
                    .map_err(drain_error_to_py)?;
                Ok(items.into_iter().map(summary_to_tuple).collect())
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
                    .coordinator
                    .begin_drain(policy_override)
                    .map_err(drain_error_to_py)?;
                Ok(_NativePendingDrain::from_pilot(pending))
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
                    .coordinator
                    .drain(policy_override)
                    .map_err(drain_error_to_py)?;
                Ok(drain_report_to_tuple(report))
            })
        })
    }

    #[getter]
    fn state(&self, py: Python<'_>) -> PyResult<&'static str> {
        run_guarded(|| {
            py.detach(|| {
                self.coordinator
                    .state()
                    .map(InstanceDrainState::as_str)
                    .map_err(drain_error_to_py)
            })
        })
    }

    fn __repr__(&self) -> String {
        match self.coordinator.try_state_nonblocking() {
            Ok(Some(st)) => format!("_NativeGatewayRuntime(state='{}')", st.as_str()),
            Ok(None) => "_NativeGatewayRuntime(state='<busy>')".to_owned(),
            Err(_) => "_NativeGatewayRuntime(poisoned=True)".to_owned(),
        }
    }
}

/// Register the integrated experimental native runtime on `_kaiwen_gateway_native`.
pub(crate) fn register_runtime_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add(
        "EXPERIMENTAL_RUNTIME_CONTRACT_VERSION",
        EXPERIMENTAL_RUNTIME_CONTRACT_VERSION,
    )?;
    m.add_class::<_NativeCoherentSnapshot>()?;
    m.add_class::<_NativeGatewayRuntime>()?;
    Ok(())
}

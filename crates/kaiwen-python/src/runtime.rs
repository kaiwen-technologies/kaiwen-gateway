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

use std::sync::Mutex;

use kaiwen_core::draining::{DrainPolicy, FfiPilotDrainCoordinator, InstanceDrainState};
use kaiwen_core::lifecycle::LifecyclePolicy;
use kaiwen_core::registry::{ModuleDescriptor, ModuleRegistry};
use kaiwen_core::supervisor::{
    CleanupOutcome, FfiPilotWorkerToken, MAX_CLEANUP_RESOURCES_PER_CONNECTION,
    MAX_SUPERVISED_WORKERS_PER_CONNECTION,
};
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
    extract_positive_finite_seconds, outcome_to_tuple, parse_cleanup_outcome,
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

/// Single authoritative experimental native runtime owning Coordinator + ModuleRegistry.
#[pyclass(frozen, module = "_kaiwen_gateway_native")]
pub struct _NativeGatewayRuntime {
    coordinator: FfiPilotDrainCoordinator,
    registry: Mutex<ModuleRegistry>,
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
                reg.register(descriptor)
                    .map(|_| ())
                    .map_err(core_error_to_py)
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

    /// Single-FFI-crossing coherent observability snapshot across all subsystems (`WP-24`).
    fn coherent_snapshot(&self, py: Python<'_>) -> PyResult<CoherentSnapshotTuple> {
        run_guarded(|| {
            py.detach(|| {
                let readiness = readiness_to_tuple(self.coordinator.readiness());
                let adm = self
                    .coordinator
                    .admission_snapshot()
                    .map_err(drain_error_to_py)?;
                let tel = self
                    .coordinator
                    .telemetry_snapshot()
                    .map_err(drain_error_to_py)?;
                let managed = self
                    .coordinator
                    .managed_connection_count()
                    .map_err(drain_error_to_py)?;
                let retired = self
                    .coordinator
                    .retired_connection_count()
                    .map_err(drain_error_to_py)?;
                let failed_reconciled = self
                    .coordinator
                    .failed_reconciled_retired_count()
                    .map_err(drain_error_to_py)?;
                let dropped = self
                    .coordinator
                    .dropped_historical_failure_summaries()
                    .map_err(drain_error_to_py)?;
                let module_count = self
                    .registry
                    .lock()
                    .map_err(|_| {
                        NativeValidationError::new_err((
                            "ModuleRegistryStatePoisoned",
                            None::<&str>,
                            "module registry lock is poisoned".to_owned(),
                        ))
                    })?
                    .len();
                Ok((
                    readiness,
                    (
                        adm.active_connections,
                        adm.available_capacity,
                        adm.max_concurrent_connections,
                        adm.max_connections_per_tenant,
                        adm.active_tenants,
                    ),
                    telemetry_to_tuple(tel),
                    (module_count, managed, retired, failed_reconciled, dropped),
                ))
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
    m.add_class::<_NativeGatewayRuntime>()?;
    Ok(())
}

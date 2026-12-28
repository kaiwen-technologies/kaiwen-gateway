//! Isolated experimental stateful PyO3/ABI3 admission bindings (`GW2.5`).
//!
//! # Ownership & Lock-Ordering Contract
//! - `NativeAdmissionState` holds zero `Py<PyAny>` references (safe across `Py_FinalizeEx`).
//! - Owned `FfiPilotLease` instances are retained inside the controller's bounded
//!   `owned_leases: HashMap<u64, OwnedPilotLease>` map (`len <= max_concurrent_connections`),
//!   keyed by monotonic per-controller `lease_token`. Dropping a Python `_NativeLeaseHandle`
//!   never prematurely releases capacity.
//! - Strict lock hierarchy: `bridge: Mutex<BridgeState>` -> `core.inner.state: Mutex<AdmissionState>`.
//!   Never reversed; zero Python objects are touched while holding any Rust lock.
//! - Blocking lock operations run under `py.detach(...)` inside `run_guarded(...)`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use kaiwen_core::admission::{AdmissionController, FfiPilotLease};
use kaiwen_core::error::CoreError;
use kaiwen_core::identity::{ConnectionId, TenantId, MAX_IDENTITY_LENGTH};
use pyo3::create_exception;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyInt};

use crate::{core_error_to_py, extract_bounded_str, run_guarded, NativeValidationError};

/// Experimental stateful admission contract version verified by the Python facade.
pub const EXPERIMENTAL_ADMISSION_CONTRACT_VERSION: &str = "0.1-experimental";

static NEXT_NATIVE_CONTROLLER_ID: AtomicU64 = AtomicU64::new(1);

create_exception!(
    _kaiwen_gateway_native,
    NativeAdmissionError,
    pyo3::exceptions::PyException,
    "Structured stateful admission failure carrying `(error_kind, detail)`."
);

struct OwnedPilotLease {
    lease: FfiPilotLease,
    is_principal: bool,
}

struct BridgeState {
    closed: bool,
    owned_leases: HashMap<u64, OwnedPilotLease>,
}

struct NativeAdmissionState {
    controller_id: u64,
    core: AdmissionController,
    bridge: Mutex<BridgeState>,
}

pub(crate) fn admission_error_to_py(err: CoreError) -> PyErr {
    match err {
        CoreError::Configuration {
            field_name,
            message,
        } => NativeValidationError::new_err(("Configuration", field_name, message)),
        CoreError::InvalidIdentity { field_name, reason } => {
            NativeValidationError::new_err(("InvalidIdentity", Some(field_name), reason.to_owned()))
        }
        CoreError::DuplicateConnectionAdmission => {
            NativeAdmissionError::new_err(("DuplicateConnectionAdmission", ()))
        }
        CoreError::GlobalCapacityExceeded { limit, current } => {
            NativeAdmissionError::new_err(("GlobalCapacityExceeded", (limit, current)))
        }
        CoreError::TenantCapacityExceeded { limit, current } => {
            NativeAdmissionError::new_err(("TenantCapacityExceeded", (limit, current)))
        }
        CoreError::InvalidLease { reason } => {
            NativeAdmissionError::new_err(("InvalidLease", reason.to_owned()))
        }
        CoreError::AdmissionStatePoisoned => {
            NativeAdmissionError::new_err(("AdmissionStatePoisoned", ()))
        }
        other => core_error_to_py(other),
    }
}

pub(crate) fn extract_positive_usize_arg(
    obj: &Bound<'_, PyAny>,
    field_name: &'static str,
) -> PyResult<usize> {
    if obj.is_instance_of::<PyBool>() || !obj.is_instance_of::<PyInt>() {
        return Err(NativeValidationError::new_err((
            "Configuration",
            Some(field_name),
            format!("{field_name} must be an int (not bool)"),
        )));
    }
    let val: i128 = obj.extract().map_err(|_| {
        NativeValidationError::new_err((
            "Configuration",
            Some(field_name),
            format!("{field_name} is out of supported integer bounds"),
        ))
    })?;
    if val <= 0 || val > usize::MAX as i128 {
        return Err(NativeValidationError::new_err((
            "Configuration",
            Some(field_name),
            format!("{field_name} must be a positive integer"),
        )));
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Ok(val as usize)
}

pub(crate) fn extract_canonical_connection_id(obj: &Bound<'_, PyAny>) -> PyResult<ConnectionId> {
    let raw = extract_bounded_str(
        obj,
        MAX_IDENTITY_LENGTH,
        "InvalidIdentity",
        Some("connection_id"),
        "must be a str",
        "exceeds maximum length of 64 characters",
        "must be valid UTF-8",
    )?;
    ConnectionId::new(raw).map_err(admission_error_to_py)
}

pub(crate) fn extract_canonical_tenant_id(obj: &Bound<'_, PyAny>) -> PyResult<TenantId> {
    let raw = extract_bounded_str(
        obj,
        MAX_IDENTITY_LENGTH,
        "InvalidIdentity",
        Some("tenant_id"),
        "must be a str",
        "exceeds maximum length of 64 characters",
        "must be valid UTF-8",
    )?;
    TenantId::new(raw).map_err(admission_error_to_py)
}

fn release_owned_token(
    state: &NativeAdmissionState,
    controller_id: u64,
    lease_token: u64,
    expected_principal: Option<bool>,
) -> Result<bool, PyErr> {
    if state.controller_id != controller_id {
        return Err(NativeAdmissionError::new_err((
            "InvalidLease",
            "cannot release a lease issued by a different AdmissionController".to_owned(),
        )));
    }
    let mut guard = state
        .bridge
        .lock()
        .map_err(|_| NativeAdmissionError::new_err(("AdmissionStatePoisoned", ())))?;
    let Some(owned) = guard.owned_leases.get(&lease_token) else {
        // Still probe core lock health via snapshot so poisoned core fails closed.
        state.core.snapshot().map_err(admission_error_to_py)?;
        return Ok(false);
    };
    if let Some(exp_p) = expected_principal {
        if owned.is_principal != exp_p {
            return Err(NativeAdmissionError::new_err((
                "InvalidLease",
                "lease kind mismatch (call vs principal)".to_owned(),
            )));
        }
    }
    // Poison-safe ordering: call core release BEFORE removing from owned_leases.
    let released = state
        .core
        .release_ffi_pilot_lease(&owned.lease)
        .map_err(admission_error_to_py)?;
    guard.owned_leases.remove(&lease_token);
    Ok(released)
}

/// Transfer exclusive ownership of an active [`FfiPilotLease`] out of the admission bridge into
/// an experimental stateful supervisor (`GW2.8`).
///
/// Enforces:
/// - Lease must still be owned by the controller (rejects already-released or already-transferred).
/// - Call vs. principal kind must match `expected_principal` (does not consume on mismatch).
/// - Live `L2` controller check (`is_active_ffi_pilot_lease`) before removing from `owned_leases`.
/// - `bridge` lock is released before returning so caller never holds `bridge` across `L3`.
pub(crate) fn take_owned_pilot_lease(
    handle: &_NativeLeaseHandle,
    expected_principal: bool,
) -> PyResult<FfiPilotLease> {
    let mut guard = handle
        .state
        .bridge
        .lock()
        .map_err(|_| NativeAdmissionError::new_err(("AdmissionStatePoisoned", ())))?;
    let Some(owned) = guard.owned_leases.get(&handle.lease_token) else {
        // Still probe core lock health so poisoned core fails closed.
        handle
            .state
            .core
            .snapshot()
            .map_err(admission_error_to_py)?;
        return Err(NativeAdmissionError::new_err((
            "InvalidLease",
            "lease is already released or already transferred to a supervisor".to_owned(),
        )));
    };
    if owned.is_principal != expected_principal {
        return Err(NativeAdmissionError::new_err((
            "InvalidLease",
            "lease kind mismatch (call vs principal)".to_owned(),
        )));
    }
    let active = handle
        .state
        .core
        .is_active_ffi_pilot_lease(&owned.lease)
        .map_err(admission_error_to_py)?;
    if !active {
        return Err(NativeAdmissionError::new_err((
            "InvalidLease",
            "lease is no longer active in its issuing AdmissionController".to_owned(),
        )));
    }
    let Some(removed) = guard.owned_leases.remove(&handle.lease_token) else {
        return Err(NativeAdmissionError::new_err((
            "InvalidLease",
            "lease is already released or already transferred to a supervisor".to_owned(),
        )));
    };
    Ok(removed.lease)
}

/// Opaque frozen Python handle referencing a controller-owned native reservation.
///
/// Dropping this handle does NOT release the underlying capacity reservation; explicit
/// `release()` remains authoritative.
#[pyclass(frozen, module = "_kaiwen_gateway_native")]
pub struct _NativeLeaseHandle {
    state: Arc<NativeAdmissionState>,
    controller_id: u64,
    lease_token: u64,
    is_principal: bool,
}

#[pymethods]
impl _NativeLeaseHandle {
    /// Return whether this handle represents a principal (non-call) lease.
    #[getter]
    fn is_principal(&self) -> bool {
        self.is_principal
    }

    /// Return the opaque monotonic per-controller generation token.
    #[getter]
    fn lease_token(&self) -> u64 {
        self.lease_token
    }

    /// Return whether this reservation is currently active in its issuing controller.
    #[getter]
    fn is_active(&self, py: Python<'_>) -> PyResult<bool> {
        run_guarded(|| {
            py.detach(|| {
                let guard =
                    self.state.bridge.lock().map_err(|_| {
                        NativeAdmissionError::new_err(("AdmissionStatePoisoned", ()))
                    })?;
                let Some(owned) = guard.owned_leases.get(&self.lease_token) else {
                    self.state.core.snapshot().map_err(admission_error_to_py)?;
                    return Ok(false);
                };
                self.state
                    .core
                    .is_active_ffi_pilot_lease(&owned.lease)
                    .map_err(admission_error_to_py)
            })
        })
    }

    /// Explicitly release this reservation once (idempotent).
    fn release(&self, py: Python<'_>) -> PyResult<bool> {
        run_guarded(|| {
            py.detach(|| {
                release_owned_token(&self.state, self.controller_id, self.lease_token, None)
            })
        })
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let status = match self.is_active(py) {
            Ok(true) => "active",
            Ok(false) => "released",
            Err(_) => "poisoned",
        };
        let kind = if self.is_principal {
            "principal"
        } else {
            "call"
        };
        Ok(format!(
            "_NativeLeaseHandle(kind='{kind}', status='{status}')"
        ))
    }
}

/// Experimental isolated native `AdmissionController` backed by `kaiwen-core`.
#[pyclass(frozen, module = "_kaiwen_gateway_native")]
pub struct _NativeAdmissionController {
    state: Arc<NativeAdmissionState>,
}

#[pymethods]
impl _NativeAdmissionController {
    #[new]
    fn new(
        max_concurrent_connections: &Bound<'_, PyAny>,
        max_connections_per_tenant: &Bound<'_, PyAny>,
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
            let core = AdmissionController::with_limits(max_global, max_tenant)
                .map_err(admission_error_to_py)?;
            let controller_id = NEXT_NATIVE_CONTROLLER_ID.fetch_add(1, Ordering::Relaxed);
            Ok(Self {
                state: Arc::new(NativeAdmissionState {
                    controller_id,
                    core,
                    bridge: Mutex::new(BridgeState {
                        closed: false,
                        owned_leases: HashMap::new(),
                    }),
                }),
            })
        })
    }

    #[getter]
    fn max_concurrent_connections(&self) -> usize {
        self.state.core.max_concurrent_connections()
    }

    #[getter]
    fn max_connections_per_tenant(&self) -> usize {
        self.state.core.max_connections_per_tenant()
    }

    #[getter]
    fn is_closed(&self, py: Python<'_>) -> PyResult<bool> {
        run_guarded(|| {
            py.detach(|| {
                let guard =
                    self.state.bridge.lock().map_err(|_| {
                        NativeAdmissionError::new_err(("AdmissionStatePoisoned", ()))
                    })?;
                Ok(guard.closed)
            })
        })
    }

    /// Explicitly close this controller so future acquisitions fail closed.
    ///
    /// Active reservations are NOT silently invalidated; they remain explicitly releasable.
    fn close(&self, py: Python<'_>) -> PyResult<()> {
        run_guarded(|| {
            py.detach(|| {
                let mut guard =
                    self.state.bridge.lock().map_err(|_| {
                        NativeAdmissionError::new_err(("AdmissionStatePoisoned", ()))
                    })?;
                guard.closed = true;
                Ok(())
            })
        })
    }

    fn acquire(
        &self,
        py: Python<'_>,
        connection_id: &Bound<'_, PyAny>,
        tenant_id: &Bound<'_, PyAny>,
    ) -> PyResult<_NativeLeaseHandle> {
        self.acquire_inner(py, connection_id, tenant_id, false)
    }

    fn acquire_principal(
        &self,
        py: Python<'_>,
        connection_id: &Bound<'_, PyAny>,
        tenant_id: &Bound<'_, PyAny>,
    ) -> PyResult<_NativeLeaseHandle> {
        self.acquire_inner(py, connection_id, tenant_id, true)
    }

    fn release_lease(
        &self,
        py: Python<'_>,
        handle: PyRef<'_, _NativeLeaseHandle>,
    ) -> PyResult<bool> {
        let controller_id = handle.controller_id;
        let lease_token = handle.lease_token;
        run_guarded(|| {
            py.detach(|| release_owned_token(&self.state, controller_id, lease_token, Some(false)))
        })
    }

    fn release_principal_lease(
        &self,
        py: Python<'_>,
        handle: PyRef<'_, _NativeLeaseHandle>,
    ) -> PyResult<bool> {
        let controller_id = handle.controller_id;
        let lease_token = handle.lease_token;
        run_guarded(|| {
            py.detach(|| release_owned_token(&self.state, controller_id, lease_token, Some(true)))
        })
    }

    /// Return `(active_connections, available_capacity, max_concurrent_connections,
    /// max_connections_per_tenant, active_tenants)`.
    fn snapshot(&self, py: Python<'_>) -> PyResult<(usize, usize, usize, usize, usize)> {
        run_guarded(|| {
            py.detach(|| {
                let _guard =
                    self.state.bridge.lock().map_err(|_| {
                        NativeAdmissionError::new_err(("AdmissionStatePoisoned", ()))
                    })?;
                let snap = self.state.core.snapshot().map_err(admission_error_to_py)?;
                Ok((
                    snap.active_connections,
                    snap.available_capacity,
                    snap.max_concurrent_connections,
                    snap.max_connections_per_tenant,
                    snap.active_tenants,
                ))
            })
        })
    }

    /// Return the number of retained controller-owned lease objects (for qualification reconciliation).
    fn owned_lease_count(&self, py: Python<'_>) -> PyResult<usize> {
        run_guarded(|| {
            py.detach(|| {
                let guard =
                    self.state.bridge.lock().map_err(|_| {
                        NativeAdmissionError::new_err(("AdmissionStatePoisoned", ()))
                    })?;
                Ok(guard.owned_leases.len())
            })
        })
    }

    /// Return the number of quarantined capacity slots retained due to unresolved obligations (`P1-A`).
    fn quarantined_connections(&self, py: Python<'_>) -> PyResult<usize> {
        run_guarded(|| {
            py.detach(|| {
                let _guard =
                    self.state.bridge.lock().map_err(|_| {
                        NativeAdmissionError::new_err(("AdmissionStatePoisoned", ()))
                    })?;
                self.state
                    .core
                    .quarantined_connections()
                    .map_err(admission_error_to_py)
            })
        })
    }

    /// Return whether `connection_id` is currently held in a quarantined capacity slot (`P1-A`).
    fn is_quarantined_connection(
        &self,
        py: Python<'_>,
        connection_id: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        run_guarded(|| {
            let parsed = extract_canonical_connection_id(connection_id).ok();
            py.detach(|| {
                let _guard =
                    self.state.bridge.lock().map_err(|_| {
                        NativeAdmissionError::new_err(("AdmissionStatePoisoned", ()))
                    })?;
                self.state.core.snapshot().map_err(admission_error_to_py)?;
                let Some(cid) = parsed else {
                    return Ok(false);
                };
                self.state
                    .core
                    .is_quarantined_connection(&cid)
                    .map_err(admission_error_to_py)
            })
        })
    }

    fn active_connections_for_tenant(
        &self,
        py: Python<'_>,
        tenant_id: &Bound<'_, PyAny>,
    ) -> PyResult<usize> {
        run_guarded(|| {
            let parsed = extract_canonical_tenant_id(tenant_id).ok();
            py.detach(|| {
                let _guard =
                    self.state.bridge.lock().map_err(|_| {
                        NativeAdmissionError::new_err(("AdmissionStatePoisoned", ()))
                    })?;
                // Always verify core lock health first (poison fails closed even for unknown IDs).
                self.state.core.snapshot().map_err(admission_error_to_py)?;
                let Some(tid) = parsed else {
                    return Ok(0);
                };
                self.state
                    .core
                    .active_connections_for_tenant(&tid)
                    .map_err(admission_error_to_py)
            })
        })
    }

    fn has_active_connection(
        &self,
        py: Python<'_>,
        connection_id: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        run_guarded(|| {
            let parsed = extract_canonical_connection_id(connection_id).ok();
            py.detach(|| {
                let _guard =
                    self.state.bridge.lock().map_err(|_| {
                        NativeAdmissionError::new_err(("AdmissionStatePoisoned", ()))
                    })?;
                self.state.core.snapshot().map_err(admission_error_to_py)?;
                let Some(cid) = parsed else {
                    return Ok(false);
                };
                self.state
                    .core
                    .has_active_connection(&cid)
                    .map_err(admission_error_to_py)
            })
        })
    }

    fn is_active_lease(
        &self,
        py: Python<'_>,
        handle: PyRef<'_, _NativeLeaseHandle>,
    ) -> PyResult<bool> {
        let controller_id = handle.controller_id;
        let lease_token = handle.lease_token;
        run_guarded(|| {
            py.detach(|| {
                let guard =
                    self.state.bridge.lock().map_err(|_| {
                        NativeAdmissionError::new_err(("AdmissionStatePoisoned", ()))
                    })?;
                self.state.core.snapshot().map_err(admission_error_to_py)?;
                if self.state.controller_id != controller_id {
                    return Ok(false);
                }
                let Some(owned) = guard.owned_leases.get(&lease_token) else {
                    return Ok(false);
                };
                self.state
                    .core
                    .is_active_ffi_pilot_lease(&owned.lease)
                    .map_err(admission_error_to_py)
            })
        })
    }

    /// Test-only mutex poison injector (NEVER compiled into default or release wheels).
    #[cfg(feature = "test-panic-hook")]
    fn _test_poison_bridge(&self) -> PyResult<()> {
        let st = Arc::clone(&self.state);
        let _ = std::thread::spawn(move || {
            let _guard = st.bridge.lock().expect("lock unpoisoned");
            panic!("intentional test-only bridge mutex poison");
        })
        .join();
        Ok(())
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        match self.snapshot(py) {
            Ok((active, _, max_g, max_t, tenants)) => {
                let closed = self.is_closed(py).unwrap_or(false);
                Ok(format!(
                    "_NativeAdmissionController(active={active}/{max_g}, per_tenant_limit={max_t}, active_tenants={tenants}, closed={closed})"
                ))
            }
            Err(_) => Ok("_NativeAdmissionController(poisoned=True)".to_owned()),
        }
    }
}

impl _NativeAdmissionController {
    fn acquire_inner(
        &self,
        py: Python<'_>,
        connection_id: &Bound<'_, PyAny>,
        tenant_id: &Bound<'_, PyAny>,
        is_principal: bool,
    ) -> PyResult<_NativeLeaseHandle> {
        run_guarded(|| {
            let cid = extract_canonical_connection_id(connection_id)?;
            let tid = extract_canonical_tenant_id(tenant_id)?;
            let (controller_id, lease_token) = py.detach(|| {
                let mut guard =
                    self.state.bridge.lock().map_err(|_| {
                        NativeAdmissionError::new_err(("AdmissionStatePoisoned", ()))
                    })?;
                if guard.closed {
                    return Err(NativeAdmissionError::new_err((
                        "ControllerClosed",
                        "AdmissionController is closed and cannot admit new connections".to_owned(),
                    )));
                }
                let lease = self
                    .state
                    .core
                    .acquire_for_ffi_pilot(cid, &tid)
                    .map_err(admission_error_to_py)?;
                let token = lease.token_raw();
                guard.owned_leases.insert(
                    token,
                    OwnedPilotLease {
                        lease,
                        is_principal,
                    },
                );
                Ok::<(u64, u64), PyErr>((self.state.controller_id, token))
            })?;
            Ok(_NativeLeaseHandle {
                state: Arc::clone(&self.state),
                controller_id,
                lease_token,
                is_principal,
            })
        })
    }
}

/// Register experimental stateful admission types and constants into `_kaiwen_gateway_native`.
pub fn register_admission_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add(
        "EXPERIMENTAL_ADMISSION_CONTRACT_VERSION",
        EXPERIMENTAL_ADMISSION_CONTRACT_VERSION,
    )?;
    m.add(
        "NativeAdmissionError",
        m.py().get_type::<NativeAdmissionError>(),
    )?;
    m.add_class::<_NativeAdmissionController>()?;
    m.add_class::<_NativeLeaseHandle>()?;
    Ok(())
}

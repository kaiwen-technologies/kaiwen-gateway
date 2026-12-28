//! Isolated experimental descriptor-oriented PyO3/ABI3 `ModuleRegistry` bindings (`GW2.6`).
//!
//! # Ownership & Isolation Contract
//! - Holds ONLY `kaiwen_core::registry::ModuleRegistry` (`Vec<ModuleDescriptor>` +
//!   `BTreeMap<ModuleId, usize>`). Zero `Py<PyAny>`, zero executable `GatewayModule` objects,
//!   zero Python callbacks, zero background threads. Safe across `Py_FinalizeEx`.
//! - Strictly append-only matching `kaiwen-core` and Python `ModuleRegistry` (no invented
//!   `unregister`/`remove`/`replace` operations).
//! - All input strings are length-checked in O(1) via `extract_bounded_str` while holding the GIL,
//!   then all lock + Core operations execute inside `run_guarded(|| py.detach(|| ...))`.
//! - Returned snapshots are owned copies; mutating Python inputs or outputs cannot alter Rust state.

use std::sync::Mutex;

use kaiwen_core::error::CoreError;
use kaiwen_core::registry::{ModuleDescriptor, ModuleRegistry, MAX_DESCRIPTION_LENGTH};
use pyo3::create_exception;
use pyo3::prelude::*;

use crate::{core_error_to_py, extract_bounded_str, run_guarded};

/// Experimental descriptor-oriented registry contract version verified by the Python facade.
pub const EXPERIMENTAL_REGISTRY_CONTRACT_VERSION: &str = "0.1-experimental";

const MAX_MODULE_ID_CHARS: usize = 64;
const MAX_CONTRACT_VERSION_CHARS: usize = 64;

create_exception!(
    _kaiwen_gateway_native,
    NativeRegistryError,
    pyo3::exceptions::PyException,
    "Structured stateful descriptor registry failure carrying `(error_kind, detail)`."
);

struct RegistryBridgeState {
    closed: bool,
    core: ModuleRegistry,
}

fn registry_error_to_py(err: CoreError) -> PyErr {
    match err {
        CoreError::InvalidModuleId { reason } => {
            NativeRegistryError::new_err(("InvalidModuleId", reason.to_owned()))
        }
        CoreError::InvalidModuleDescriptor { reason } => {
            NativeRegistryError::new_err(("InvalidModuleDescriptor", reason))
        }
        CoreError::UnsupportedContractVersion { module_id, .. } => {
            NativeRegistryError::new_err(("UnsupportedContractVersion", module_id))
        }
        CoreError::DuplicateModule { module_id } => {
            NativeRegistryError::new_err(("DuplicateModule", module_id))
        }
        CoreError::ModuleNotRegistered { module_id } => {
            NativeRegistryError::new_err(("ModuleNotRegistered", module_id))
        }
        other => core_error_to_py(other),
    }
}

fn descriptor_to_tuple(desc: &ModuleDescriptor) -> (String, String, String) {
    (
        desc.module_id().as_str().to_owned(),
        desc.contract_version().to_owned(),
        desc.description().to_owned(),
    )
}

fn ensure_open(guard: &RegistryBridgeState) -> PyResult<()> {
    if guard.closed {
        return Err(NativeRegistryError::new_err((
            "RegistryClosed",
            "ModuleRegistry is closed and no longer accepts operations".to_owned(),
        )));
    }
    Ok(())
}

fn ensure_open_precheck(state: &Mutex<RegistryBridgeState>) -> PyResult<()> {
    let guard = state
        .lock()
        .map_err(|_| NativeRegistryError::new_err(("RegistryStatePoisoned", ())))?;
    ensure_open(&guard)
}

/// Experimental isolated descriptor-oriented native `ModuleRegistry` backed by `kaiwen-core`.
#[pyclass(frozen, module = "_kaiwen_gateway_native")]
pub struct _NativeModuleRegistry {
    state: Mutex<RegistryBridgeState>,
}

#[pymethods]
impl _NativeModuleRegistry {
    #[new]
    fn new() -> Self {
        Self {
            state: Mutex::new(RegistryBridgeState {
                closed: false,
                core: ModuleRegistry::new(),
            }),
        }
    }

    #[getter]
    fn is_closed(&self, py: Python<'_>) -> PyResult<bool> {
        run_guarded(|| {
            py.detach(|| {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| NativeRegistryError::new_err(("RegistryStatePoisoned", ())))?;
                Ok(guard.closed)
            })
        })
    }

    /// Explicitly close this registry (idempotent), releasing retained descriptors.
    fn close(&self, py: Python<'_>) -> PyResult<()> {
        run_guarded(|| {
            py.detach(|| {
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|_| NativeRegistryError::new_err(("RegistryStatePoisoned", ())))?;
                guard.closed = true;
                guard.core = ModuleRegistry::new();
                Ok(())
            })
        })
    }

    fn register(
        &self,
        py: Python<'_>,
        module_id: &Bound<'_, PyAny>,
        contract_version: &Bound<'_, PyAny>,
        description: &Bound<'_, PyAny>,
    ) -> PyResult<(String, String, String)> {
        run_guarded(|| {
            py.detach(|| ensure_open_precheck(&self.state))?;
            let mid = extract_bounded_str(
                module_id,
                MAX_MODULE_ID_CHARS,
                "InvalidModuleId",
                None,
                "module_id must be a str",
                "module_id exceeds maximum length of 64 characters",
                "module_id must be valid UTF-8",
            )?
            .to_owned();
            let cv = extract_bounded_str(
                contract_version,
                MAX_CONTRACT_VERSION_CHARS,
                "InvalidModuleDescriptor",
                None,
                "contract_version must be a str",
                "contract_version exceeds maximum length of 64 characters",
                "contract_version must be valid UTF-8",
            )?
            .to_owned();
            let desc_s = extract_bounded_str(
                description,
                MAX_DESCRIPTION_LENGTH,
                "InvalidModuleDescriptor",
                None,
                "description must be a str",
                "description exceeds maximum length of 256 characters",
                "description must be valid UTF-8",
            )?
            .to_owned();

            py.detach(|| {
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|_| NativeRegistryError::new_err(("RegistryStatePoisoned", ())))?;
                ensure_open(&guard)?;
                let descriptor =
                    ModuleDescriptor::new(&mid, &cv, &desc_s).map_err(registry_error_to_py)?;
                let stored = guard
                    .core
                    .register(descriptor)
                    .map_err(registry_error_to_py)?;
                Ok(descriptor_to_tuple(stored))
            })
        })
    }

    fn get(
        &self,
        py: Python<'_>,
        module_id: &Bound<'_, PyAny>,
    ) -> PyResult<(String, String, String)> {
        run_guarded(|| {
            py.detach(|| ensure_open_precheck(&self.state))?;
            let mid = extract_bounded_str(
                module_id,
                MAX_MODULE_ID_CHARS,
                "InvalidModuleId",
                None,
                "module_id must be a str",
                "module_id exceeds maximum length of 64 characters",
                "module_id must be valid UTF-8",
            )?
            .to_owned();
            py.detach(|| {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| NativeRegistryError::new_err(("RegistryStatePoisoned", ())))?;
                ensure_open(&guard)?;
                let stored = guard.core.get(&mid).map_err(registry_error_to_py)?;
                Ok(descriptor_to_tuple(stored))
            })
        })
    }

    fn find(
        &self,
        py: Python<'_>,
        module_id: &Bound<'_, PyAny>,
    ) -> PyResult<Option<(String, String, String)>> {
        run_guarded(|| {
            py.detach(|| ensure_open_precheck(&self.state))?;
            let mid = extract_bounded_str(
                module_id,
                MAX_MODULE_ID_CHARS,
                "InvalidModuleId",
                None,
                "module_id must be a str",
                "module_id exceeds maximum length of 64 characters",
                "module_id must be valid UTF-8",
            )?
            .to_owned();
            py.detach(|| {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| NativeRegistryError::new_err(("RegistryStatePoisoned", ())))?;
                ensure_open(&guard)?;
                let found = guard.core.find(&mid).map_err(registry_error_to_py)?;
                Ok(found.map(descriptor_to_tuple))
            })
        })
    }

    fn contains(&self, py: Python<'_>, module_id: &Bound<'_, PyAny>) -> PyResult<bool> {
        run_guarded(|| {
            py.detach(|| ensure_open_precheck(&self.state))?;
            let mid = extract_bounded_str(
                module_id,
                MAX_MODULE_ID_CHARS,
                "InvalidModuleId",
                None,
                "module_id must be a str",
                "module_id exceeds maximum length of 64 characters",
                "module_id must be valid UTF-8",
            )?
            .to_owned();
            py.detach(|| {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| NativeRegistryError::new_err(("RegistryStatePoisoned", ())))?;
                ensure_open(&guard)?;
                guard.core.contains(&mid).map_err(registry_error_to_py)
            })
        })
    }

    /// Non-throwing membership check for Python `__contains__`, still failing closed when closed/poisoned.
    fn contains_non_throwing(
        &self,
        py: Python<'_>,
        module_id: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        run_guarded(|| {
            let parsed = extract_bounded_str(
                module_id,
                MAX_MODULE_ID_CHARS,
                "InvalidModuleId",
                None,
                "module_id must be a str",
                "module_id exceeds maximum length of 64 characters",
                "module_id must be valid UTF-8",
            )
            .ok()
            .map(str::to_owned);
            py.detach(|| {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| NativeRegistryError::new_err(("RegistryStatePoisoned", ())))?;
                ensure_open(&guard)?;
                let Some(mid) = parsed else {
                    return Ok(false);
                };
                Ok(guard.core.contains(&mid).unwrap_or(false))
            })
        })
    }

    fn module_ids(&self, py: Python<'_>) -> PyResult<Vec<String>> {
        run_guarded(|| {
            py.detach(|| {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| NativeRegistryError::new_err(("RegistryStatePoisoned", ())))?;
                ensure_open(&guard)?;
                Ok(guard
                    .core
                    .module_ids()
                    .into_iter()
                    .map(|id| id.as_str().to_owned())
                    .collect())
            })
        })
    }

    fn descriptors(&self, py: Python<'_>) -> PyResult<Vec<(String, String, String)>> {
        run_guarded(|| {
            py.detach(|| {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| NativeRegistryError::new_err(("RegistryStatePoisoned", ())))?;
                ensure_open(&guard)?;
                Ok(guard
                    .core
                    .descriptors()
                    .iter()
                    .map(descriptor_to_tuple)
                    .collect())
            })
        })
    }

    fn len(&self, py: Python<'_>) -> PyResult<usize> {
        run_guarded(|| {
            py.detach(|| {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| NativeRegistryError::new_err(("RegistryStatePoisoned", ())))?;
                ensure_open(&guard)?;
                Ok(guard.core.len())
            })
        })
    }

    fn is_empty(&self, py: Python<'_>) -> PyResult<bool> {
        run_guarded(|| {
            py.detach(|| {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| NativeRegistryError::new_err(("RegistryStatePoisoned", ())))?;
                ensure_open(&guard)?;
                Ok(guard.core.is_empty())
            })
        })
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        run_guarded(|| {
            py.detach(|| match self.state.lock() {
                Ok(guard) => {
                    let closed = guard.closed;
                    let count = guard.core.len();
                    Ok(format!(
                        "_NativeModuleRegistry(count={count}, closed={closed})"
                    ))
                }
                Err(_) => Ok("_NativeModuleRegistry(poisoned=True)".to_owned()),
            })
        })
    }
}

/// Register experimental descriptor-oriented registry types into `_kaiwen_gateway_native`.
pub fn register_registry_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add(
        "EXPERIMENTAL_REGISTRY_CONTRACT_VERSION",
        EXPERIMENTAL_REGISTRY_CONTRACT_VERSION,
    )?;
    m.add(
        "NativeRegistryError",
        m.py().get_type::<NativeRegistryError>(),
    )?;
    m.add_class::<_NativeModuleRegistry>()?;
    Ok(())
}

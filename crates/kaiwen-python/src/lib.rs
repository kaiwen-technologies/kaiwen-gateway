//! Opt-in PyO3/ABI3 Python bindings for `kaiwen-core` (`GW2.3`–`GW2.8`).
//!
//! # Safety and Scope Boundaries
//! - `crates/kaiwen-core` and `crates/kaiwen-transport` retain `#![forbid(unsafe_code)]`.
//! - This binding crate enforces `#![deny(unsafe_code)]` with **zero hand-written `unsafe` blocks**;
//!   only PyO3 `#[pymodule]` / `#[pyfunction]` / `#[pyclass]` procedural macro expansions emit
//!   CPython C-API glue.
//! - Exposes stateless Core validators plus isolated experimental stateful pilots
//!   (`_NativeAdmissionController`, descriptor-only `_NativeModuleRegistry`, and callback-free
//!   `_NativeConnectionSupervisor` / `_NativePrincipalSupervisor`).
//!   No Python callbacks, transport ownership, replay caches, token verification, background
//!   threads, network I/O, or global mutable registries.
//! - Every Rust entry point wraps core execution in `std::panic::catch_unwind` to prevent
//!   unwinding across the CPython FFI boundary (note: `catch_unwind` handles unwind-capable
//!   panics only, not abort-mode panics or OS allocation/process failures).

#![deny(unsafe_code)]
#![warn(missing_docs)]

mod admission;
mod draining;
mod registry;
mod runtime;
mod supervisor;

use std::collections::BTreeMap;
use std::panic::{self, AssertUnwindSafe};

use kaiwen_core::config::{
    ConfigValue, CoreConfig, EventsIngressMode, IngressMode, MAX_INSTANCE_NAME_LENGTH,
};
use kaiwen_core::error::CoreError;
use kaiwen_core::identity::{
    CallId, ConnectionId, PermissionScope, PrincipalId, ProviderCallRef, ProviderId, ScopeSet,
    TenantId, MAX_ALLOWED_SCOPES, MAX_IDENTITY_LENGTH, MAX_PROVIDER_CALL_REF_LENGTH,
    MAX_SCOPE_LENGTH,
};
use kaiwen_core::registry::{
    validate_contract_version as core_validate_contract_version, ModuleId,
};
use kaiwen_core::{CORE_CONTRACT_VERSION, CRATE_VERSION};
use pyo3::create_exception;
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{
    PyBool, PyByteArray, PyBytes, PyDict, PyFrozenSet, PyInt, PyIterator, PyMapping, PyString,
};

/// Native binding contract version verified by the Python backend loader.
pub const BINDING_CONTRACT_VERSION: &str = "1.0";

/// CPython stable ABI target compiled into this extension.
pub const NATIVE_ABI_TARGET: &str = "abi3-py311";

/// Hard pre-allocation character ceiling for any string accepted across the FFI boundary.
const MAX_FFI_STRING_CHARS: usize = 4096;

/// Hard pre-allocation entry ceiling for configuration mappings accepted across the FFI boundary.
const MAX_FFI_MAPPING_ENTRIES: usize = 64;

create_exception!(
    _kaiwen_gateway_native,
    NativeValidationError,
    pyo3::exceptions::PyException,
    "Structured validation failure carrying `(error_kind, field_name, reason)`."
);

/// Convert a [`CoreError`] into a structured [`NativeValidationError`] Python exception.
fn core_error_to_py(err: CoreError) -> PyErr {
    match err {
        CoreError::Configuration {
            field_name,
            message,
        } => NativeValidationError::new_err(("Configuration", field_name, message)),
        CoreError::InvalidIdentity { field_name, reason } => {
            NativeValidationError::new_err(("InvalidIdentity", Some(field_name), reason.to_owned()))
        }
        CoreError::InvalidScope { field_name, reason } => {
            NativeValidationError::new_err(("InvalidScope", Some(field_name), reason.to_owned()))
        }
        CoreError::InvalidModuleId { reason } => {
            NativeValidationError::new_err(("InvalidModuleId", None::<&str>, reason.to_owned()))
        }
        CoreError::InvalidModuleDescriptor { reason } => {
            NativeValidationError::new_err(("InvalidModuleDescriptor", None::<&str>, reason))
        }
        CoreError::UnsupportedContractVersion { .. } => NativeValidationError::new_err((
            "UnsupportedContractVersion",
            None::<&str>,
            "Unsupported contract_version".to_owned(),
        )),
        other => NativeValidationError::new_err(("CoreError", None::<&str>, other.to_string())),
    }
}

/// Run a fallible Rust validation closure inside `catch_unwind` so unwind-capable Rust panics
/// never cross the FFI boundary and never leak raw panic payloads.
fn run_guarded<T, F>(f: F) -> PyResult<T>
where
    F: FnOnce() -> PyResult<T>,
{
    match panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(_) => Err(PyRuntimeError::new_err(
            "kaiwen native backend internal panic",
        )),
    }
}

/// Inspect a Python object as a bounded `str` BEFORE UTF-8 encoding or cloning into Rust memory.
///
/// Checks `PyString::len()` (O(1) CPython cached code-point length) before invoking `to_str()`,
/// preventing unbounded allocation on huge Python strings and translating lone surrogates cleanly
/// into the expected validation error rather than leaking `UnicodeEncodeError`.
fn extract_bounded_str<'py>(
    obj: &'py Bound<'py, PyAny>,
    max_chars: usize,
    error_kind: &'static str,
    field_name: Option<&'static str>,
    type_reason: &'static str,
    len_reason: &'static str,
    unicode_reason: &'static str,
) -> PyResult<&'py str> {
    let Ok(py_str) = obj.cast::<PyString>() else {
        return Err(NativeValidationError::new_err((
            error_kind,
            field_name,
            type_reason.to_owned(),
        )));
    };
    let char_len = py_str.len()?;
    if char_len > max_chars {
        return Err(NativeValidationError::new_err((
            error_kind,
            field_name,
            len_reason.to_owned(),
        )));
    }
    py_str.to_str().map_err(|_| {
        NativeValidationError::new_err((error_kind, field_name, unicode_reason.to_owned()))
    })
}

/// Extract a bounded canonical identity string (`1..=64` ASCII chars) before calling `kaiwen-core`.
fn extract_identity_str<'py>(
    obj: &'py Bound<'py, PyAny>,
    field_name: &'static str,
) -> PyResult<&'py str> {
    extract_bounded_str(
        obj,
        MAX_IDENTITY_LENGTH,
        "InvalidIdentity",
        Some(field_name),
        "value must be a str",
        "value exceeds maximum length of 64 characters",
        "value must contain valid UTF-8 printable ASCII characters",
    )
}

/// Convert a Python `PyAny` value into [`ConfigValue`] with strict `bool` vs `int` separation,
/// pre-allocation string bounds, and overflow-safe out-of-range integer handling.
fn py_to_config_value(obj: &Bound<'_, PyAny>) -> PyResult<ConfigValue> {
    if obj.is_instance_of::<PyBool>() {
        return Ok(ConfigValue::Bool(obj.extract::<bool>()?));
    }
    if obj.is_instance_of::<PyInt>() {
        if let Ok(v) = obj.extract::<i64>() {
            return Ok(ConfigValue::Int(v));
        }
        // Arbitrary-precision Python int outside i64 range: preserve sign so `kaiwen-core`
        // emits an out-of-range `CoreError::Configuration` rather than `OverflowError`.
        let is_negative = obj.lt(0i64).unwrap_or(false);
        return Ok(ConfigValue::Int(if is_negative {
            i64::MIN
        } else {
            i64::MAX
        }));
    }
    if let Ok(py_str) = obj.cast::<PyString>() {
        if py_str.len()? > MAX_FFI_STRING_CHARS {
            // Bounded oversized string marker rejected by `kaiwen-core` length validation.
            return Ok(ConfigValue::Str("a".repeat(MAX_INSTANCE_NAME_LENGTH + 1)));
        }
        return match py_str.to_str() {
            Ok(s) => Ok(ConfigValue::Str(s.to_owned())),
            Err(_) => Ok(ConfigValue::Unsupported),
        };
    }
    Ok(ConfigValue::Unsupported)
}

fn core_config_to_tuple(cfg: &CoreConfig) -> (String, u32, u32, &'static str, &'static str) {
    (
        cfg.instance_name().to_owned(),
        cfg.max_concurrent_connections(),
        cfg.max_connections_per_tenant(),
        cfg.ingress_mode().as_str(),
        cfg.events_ingress_mode().as_str(),
    )
}

#[pyfunction]
fn validate_tenant_id(value: &Bound<'_, PyAny>) -> PyResult<String> {
    run_guarded(|| {
        let s = extract_identity_str(value, "tenant_id")?;
        TenantId::new(s)
            .map(|id| id.as_str().to_owned())
            .map_err(core_error_to_py)
    })
}

#[pyfunction]
fn validate_connection_id(value: &Bound<'_, PyAny>) -> PyResult<String> {
    run_guarded(|| {
        let s = extract_identity_str(value, "connection_id")?;
        ConnectionId::new(s)
            .map(|id| id.as_str().to_owned())
            .map_err(core_error_to_py)
    })
}

#[pyfunction]
fn validate_call_id(value: &Bound<'_, PyAny>) -> PyResult<String> {
    run_guarded(|| {
        let s = extract_identity_str(value, "call_id")?;
        CallId::new(s)
            .map(|id| id.as_str().to_owned())
            .map_err(core_error_to_py)
    })
}

#[pyfunction]
fn validate_principal_id(value: &Bound<'_, PyAny>) -> PyResult<String> {
    run_guarded(|| {
        let s = extract_identity_str(value, "principal_id")?;
        PrincipalId::new(s)
            .map(|id| id.as_str().to_owned())
            .map_err(core_error_to_py)
    })
}

#[pyfunction]
fn validate_provider_id(value: &Bound<'_, PyAny>) -> PyResult<String> {
    run_guarded(|| {
        let s = extract_identity_str(value, "provider_id")?;
        ProviderId::new(s)
            .map(|id| id.as_str().to_owned())
            .map_err(core_error_to_py)
    })
}

#[pyfunction]
fn validate_provider_call_ref(value: &Bound<'_, PyAny>) -> PyResult<Option<String>> {
    run_guarded(|| {
        if value.is_none() {
            return Ok(None);
        }
        let s = extract_bounded_str(
            value,
            MAX_PROVIDER_CALL_REF_LENGTH,
            "InvalidIdentity",
            Some("provider_call_ref"),
            "provider_call_ref must be a str or None",
            "provider_call_ref exceeds maximum length of 128 characters",
            "provider_call_ref must contain valid UTF-8 printable ASCII characters",
        )?;
        ProviderCallRef::new(s)
            .map(|r| Some(r.as_str().to_owned()))
            .map_err(core_error_to_py)
    })
}

#[pyfunction]
fn validate_module_id(value: &Bound<'_, PyAny>) -> PyResult<String> {
    run_guarded(|| {
        let s = extract_bounded_str(
            value,
            64,
            "InvalidModuleId",
            None,
            "module_id must be a str",
            "module_id must match ^[a-z][a-z0-9_]{0,63}$ (up to 64 characters)",
            "module_id must contain valid UTF-8 lowercase ASCII characters",
        )?;
        ModuleId::new(s)
            .map(|id| id.as_str().to_owned())
            .map_err(core_error_to_py)
    })
}

#[pyfunction]
fn validate_scope(value: &Bound<'_, PyAny>) -> PyResult<String> {
    run_guarded(|| {
        let s = extract_bounded_str(
            value,
            MAX_SCOPE_LENGTH,
            "InvalidScope",
            Some("allowed_scopes"),
            "scope must be a str",
            "scope exceeds maximum length of 64 characters",
            "scope must contain valid UTF-8 lowercase ASCII characters",
        )?;
        PermissionScope::new(s)
            .map(|sc| sc.as_str().to_owned())
            .map_err(core_error_to_py)
    })
}

#[pyfunction]
fn validate_scopes<'py>(
    py: Python<'py>,
    values: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyFrozenSet>> {
    run_guarded(|| {
        if values.is_instance_of::<PyString>()
            || values.is_instance_of::<PyBytes>()
            || values.is_instance_of::<PyByteArray>()
            || values.is_instance_of::<PyDict>()
            || values.cast::<PyMapping>().is_ok()
        {
            return Err(NativeValidationError::new_err((
                "InvalidScope",
                Some("allowed_scopes"),
                "scopes must be an iterable of scope strings, not a str, bytes, or mapping"
                    .to_owned(),
            )));
        }
        let Ok(iter) = PyIterator::from_object(values) else {
            return Err(NativeValidationError::new_err((
                "InvalidScope",
                Some("allowed_scopes"),
                "scopes must be an iterable of scope strings".to_owned(),
            )));
        };

        let mut raw_items: Vec<String> = Vec::new();
        for item_res in iter {
            let Ok(item) = item_res else {
                return Err(NativeValidationError::new_err((
                    "InvalidScope",
                    Some("allowed_scopes"),
                    "failed while iterating scopes".to_owned(),
                )));
            };
            if raw_items.len() >= MAX_ALLOWED_SCOPES {
                return Err(NativeValidationError::new_err((
                    "InvalidScope",
                    Some("allowed_scopes"),
                    format!("at most {MAX_ALLOWED_SCOPES} scopes are allowed"),
                )));
            }
            let s = extract_bounded_str(
                &item,
                MAX_SCOPE_LENGTH,
                "InvalidScope",
                Some("allowed_scopes"),
                "each scope must be a str",
                "scope exceeds maximum length of 64 characters",
                "scope must contain valid UTF-8 lowercase ASCII characters",
            )?;
            raw_items.push(s.to_owned());
        }

        let scope_set = ScopeSet::from_strs(raw_items.iter().map(String::as_str), "allowed_scopes")
            .map_err(core_error_to_py)?;
        let py_items: Vec<Bound<'py, PyString>> = scope_set
            .iter()
            .map(|sc| PyString::new(py, sc.as_str()))
            .collect();
        PyFrozenSet::new(py, &py_items)
    })
}

#[pyfunction]
fn validate_contract_version(value: &Bound<'_, PyAny>) -> PyResult<String> {
    run_guarded(|| {
        let Ok(py_str) = value.cast::<PyString>() else {
            return Err(NativeValidationError::new_err((
                "InvalidModuleDescriptor",
                None::<&str>,
                "contract_version must be a non-empty str".to_owned(),
            )));
        };
        if py_str.len()? > MAX_FFI_STRING_CHARS {
            return Err(NativeValidationError::new_err((
                "UnsupportedContractVersion",
                None::<&str>,
                "Unsupported contract_version".to_owned(),
            )));
        }
        let Ok(s) = py_str.to_str() else {
            return Err(NativeValidationError::new_err((
                "UnsupportedContractVersion",
                None::<&str>,
                "Unsupported contract_version".to_owned(),
            )));
        };
        core_validate_contract_version(s, None).map_err(core_error_to_py)?;
        Ok(s.to_owned())
    })
}

#[pyfunction]
fn validate_core_config_fields(
    instance_name: &Bound<'_, PyAny>,
    max_concurrent_connections: &Bound<'_, PyAny>,
    max_connections_per_tenant: &Bound<'_, PyAny>,
    ingress_mode: &Bound<'_, PyAny>,
    events_ingress_mode: &Bound<'_, PyAny>,
) -> PyResult<(String, u32, u32, &'static str, &'static str)> {
    run_guarded(|| {
        let mut entries = BTreeMap::new();
        entries.insert(
            "instance_name".to_owned(),
            py_to_config_value(instance_name)?,
        );
        entries.insert(
            "max_concurrent_connections".to_owned(),
            py_to_config_value(max_concurrent_connections)?,
        );
        entries.insert(
            "max_connections_per_tenant".to_owned(),
            py_to_config_value(max_connections_per_tenant)?,
        );
        entries.insert("ingress_mode".to_owned(), py_to_config_value(ingress_mode)?);
        entries.insert(
            "events_ingress_mode".to_owned(),
            py_to_config_value(events_ingress_mode)?,
        );
        let cfg = CoreConfig::from_mapping(&entries).map_err(core_error_to_py)?;
        Ok(core_config_to_tuple(&cfg))
    })
}

#[pyfunction]
fn validate_core_config_mapping(
    data: &Bound<'_, PyAny>,
) -> PyResult<(String, u32, u32, &'static str, &'static str)> {
    run_guarded(|| {
        let Ok(mapping) = data.cast::<PyMapping>() else {
            return Err(NativeValidationError::new_err((
                "Configuration",
                None::<&str>,
                "CoreConfig.from_mapping expects a mapping".to_owned(),
            )));
        };
        let len = mapping.len()?;
        if len > MAX_FFI_MAPPING_ENTRIES {
            return Err(NativeValidationError::new_err((
                "Configuration",
                None::<&str>,
                format!(
                    "Configuration mapping exceeds maximum permitted entries ({MAX_FFI_MAPPING_ENTRIES})"
                ),
            )));
        }
        let items = mapping.items()?;
        if items.len() > MAX_FFI_MAPPING_ENTRIES {
            return Err(NativeValidationError::new_err((
                "Configuration",
                None::<&str>,
                format!(
                    "Configuration mapping exceeds maximum permitted entries ({MAX_FFI_MAPPING_ENTRIES})"
                ),
            )));
        }
        let mut entries = BTreeMap::new();
        for pair in items.iter() {
            if entries.len() >= MAX_FFI_MAPPING_ENTRIES {
                return Err(NativeValidationError::new_err((
                    "Configuration",
                    None::<&str>,
                    format!(
                        "Configuration mapping exceeds maximum permitted entries ({MAX_FFI_MAPPING_ENTRIES})"
                    ),
                )));
            }
            let key_obj = pair.get_item(0)?;
            let val_obj = pair.get_item(1)?;
            let key = extract_bounded_str(
                &key_obj,
                MAX_FFI_STRING_CHARS,
                "Configuration",
                None,
                "Configuration mapping keys must be str",
                "Configuration mapping key exceeds maximum length",
                "Configuration mapping key must be valid UTF-8",
            )?;
            entries.insert(key.to_owned(), py_to_config_value(&val_obj)?);
        }
        let cfg = CoreConfig::from_mapping(&entries).map_err(core_error_to_py)?;
        Ok(core_config_to_tuple(&cfg))
    })
}

/// Test-only panic containment hook (NEVER compiled into default or release builds).
#[cfg(feature = "test-panic-hook")]
#[pyfunction]
fn _test_trigger_panic() -> PyResult<()> {
    run_guarded(|| {
        panic!("simulated-secret-payload-must-never-leak");
    })
}

/// Private native Python module `_kaiwen_gateway_native` (GW2.3-A).
///
/// Importing this module has zero side effects (no network listeners, no threads, no I/O).
#[pymodule]
fn _kaiwen_gateway_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("BINDING_CONTRACT_VERSION", BINDING_CONTRACT_VERSION)?;
    m.add("CORE_CONTRACT_VERSION", CORE_CONTRACT_VERSION)?;
    m.add("CRATE_VERSION", CRATE_VERSION)?;
    m.add("NATIVE_ABI_TARGET", NATIVE_ABI_TARGET)?;
    m.add("MAX_FFI_STRING_CHARS", MAX_FFI_STRING_CHARS)?;
    m.add("MAX_FFI_MAPPING_ENTRIES", MAX_FFI_MAPPING_ENTRIES)?;
    m.add(
        "NativeValidationError",
        m.py().get_type::<NativeValidationError>(),
    )?;
    m.add_function(wrap_pyfunction!(validate_tenant_id, m)?)?;
    m.add_function(wrap_pyfunction!(validate_connection_id, m)?)?;
    m.add_function(wrap_pyfunction!(validate_call_id, m)?)?;
    m.add_function(wrap_pyfunction!(validate_principal_id, m)?)?;
    m.add_function(wrap_pyfunction!(validate_provider_id, m)?)?;
    m.add_function(wrap_pyfunction!(validate_provider_call_ref, m)?)?;
    m.add_function(wrap_pyfunction!(validate_module_id, m)?)?;
    m.add_function(wrap_pyfunction!(validate_scope, m)?)?;
    m.add_function(wrap_pyfunction!(validate_scopes, m)?)?;
    m.add_function(wrap_pyfunction!(validate_contract_version, m)?)?;
    m.add_function(wrap_pyfunction!(validate_core_config_fields, m)?)?;
    m.add_function(wrap_pyfunction!(validate_core_config_mapping, m)?)?;
    #[cfg(feature = "test-panic-hook")]
    m.add_function(wrap_pyfunction!(_test_trigger_panic, m)?)?;
    admission::register_admission_module(m)?;
    registry::register_registry_module(m)?;
    supervisor::register_supervisor_module(m)?;
    draining::register_draining_module(m)?;
    runtime::register_runtime_module(m)?;
    let _ = (IngressMode::Disabled, EventsIngressMode::Disabled);
    Ok(())
}

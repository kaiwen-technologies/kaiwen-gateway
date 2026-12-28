"""Explicit stateless backend selection for Gateway Core validators (GW2.3-A).

The default backend is always pure Python (`"python"`). Native Rust execution
(`"native"`) is strictly opt-in, loads the optional companion extension
``_kaiwen_gateway_native``, verifies exact contract/ABI compatibility, and
fails closed without silent fallback or cross-backend retry.
"""

from __future__ import annotations

import importlib
import importlib.metadata
import itertools
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Final, Literal

from kaiwen_gateway.core.config import CoreConfig, validate_core_config
from kaiwen_gateway.core.contracts import (
    CORE_CONTRACT_VERSION,
    SUPPORTED_CONTRACT_VERSIONS,
    validate_contract_version,
    validate_module_id,
)
from kaiwen_gateway.core.exceptions import (
    CoreConfigurationError,
    CoreError,
    InvalidIdentityError,
    InvalidModuleDescriptorError,
    InvalidModuleIdError,
    InvalidScopeError,
    UnsupportedContractVersionError,
)
from kaiwen_gateway.core.identity import (
    MAX_ALLOWED_SCOPES,
    CallId,
    ConnectionId,
    PermissionScope,
    PrincipalId,
    ProviderId,
    TenantId,
    validate_call_id,
    validate_connection_id,
    validate_principal_id,
    validate_provider_call_ref,
    validate_provider_id,
    validate_scope,
    validate_scopes,
    validate_tenant_id,
)

BackendName = Literal["python", "native"]
AvailabilityStatus = Literal["available", "unavailable", "incompatible", "load_error"]

BACKEND_PYTHON: Final[str] = "python"
BACKEND_NATIVE: Final[str] = "native"
SUPPORTED_BACKENDS: Final[frozenset[str]] = frozenset({BACKEND_PYTHON, BACKEND_NATIVE})

NATIVE_PACKAGE_NAME: Final[str] = "kaiwen-gateway-native"
NATIVE_MODULE_NAME: Final[str] = "_kaiwen_gateway_native"
EXPECTED_BINDING_CONTRACT_VERSION: Final[str] = "1.0"
EXPECTED_CORE_CONTRACT_VERSION: Final[str] = CORE_CONTRACT_VERSION
EXPECTED_NATIVE_ABI_TARGET: Final[str] = "abi3-py311"

_REQUIRED_NATIVE_SYMBOLS: Final[tuple[str, ...]] = (
    "BINDING_CONTRACT_VERSION",
    "CORE_CONTRACT_VERSION",
    "CRATE_VERSION",
    "NATIVE_ABI_TARGET",
    "NativeValidationError",
    "validate_tenant_id",
    "validate_connection_id",
    "validate_call_id",
    "validate_principal_id",
    "validate_provider_id",
    "validate_provider_call_ref",
    "validate_module_id",
    "validate_scope",
    "validate_scopes",
    "validate_contract_version",
    "validate_core_config_fields",
    "validate_core_config_mapping",
)


class NativeBackendError(CoreError):
    """Base error for explicit native backend selection, loading, or compatibility failures."""


class NativeBackendUnavailableError(NativeBackendError):
    """Raised when `backend="native"` is requested but `_kaiwen_gateway_native` is not installed."""


class NativeBackendIncompatibleError(NativeBackendError):
    """Raised when the installed native extension violates binding or Core contract compatibility."""


class NativeBackendLoadError(NativeBackendError):
    """Raised when the native extension fails to import, initialize, or export required symbols."""


@dataclass(frozen=True, slots=True)
class BackendInfo:
    """Bounded, secret-safe diagnostic snapshot describing Core validation backend state."""

    requested_backend: str
    selected_backend: str
    native_available: bool
    native_package_version: str | None
    native_crate_version: str | None
    binding_contract_version: str | None
    core_contract_version: str
    availability_status: AvailabilityStatus


def _default_module_loader() -> Any:
    return importlib.import_module(NATIVE_MODULE_NAME)


def _installed_native_package_version() -> str | None:
    try:
        return importlib.metadata.version(NATIVE_PACKAGE_NAME)
    except importlib.metadata.PackageNotFoundError:
        return None


def _validate_backend_name(backend: object) -> BackendName:
    if not isinstance(backend, str) or backend not in SUPPORTED_BACKENDS:
        raise CoreConfigurationError(
            "Unsupported validation backend; allowed values are ['native', 'python']",
            field_name="backend",
        )
    if backend == BACKEND_NATIVE:
        return "native"
    return "python"


def _load_and_verify_native_module(
    module_loader: Callable[[], Any],
) -> tuple[Any, str, str]:
    """Import `_kaiwen_gateway_native`, verify required symbols and contract versions."""
    try:
        mod = module_loader()
    except ModuleNotFoundError as exc:
        # Distinguish the companion module itself being absent vs a transitive loader error.
        if exc.name in (None, NATIVE_MODULE_NAME):
            raise NativeBackendUnavailableError(
                "Native validation backend requested but optional companion package "
                "'kaiwen-gateway-native' (_kaiwen_gateway_native) is not installed"
            ) from None
        raise NativeBackendLoadError(
            "Native validation backend failed to initialize due to a missing runtime dependency"
        ) from None
    except ImportError:
        raise NativeBackendLoadError(
            "Native validation backend failed to import or initialize"
        ) from None
    except Exception:
        raise NativeBackendLoadError(
            "Native validation backend raised an unexpected error during initialization"
        ) from None

    missing = [name for name in _REQUIRED_NATIVE_SYMBOLS if not hasattr(mod, name)]
    if missing:
        raise NativeBackendLoadError(
            f"Native validation backend is missing required symbol(s): {', '.join(missing[:8])}"
        )

    binding_ver = getattr(mod, "BINDING_CONTRACT_VERSION", None)
    core_ver = getattr(mod, "CORE_CONTRACT_VERSION", None)
    crate_ver = getattr(mod, "CRATE_VERSION", None)
    abi_target = getattr(mod, "NATIVE_ABI_TARGET", None)
    err_cls = getattr(mod, "NativeValidationError", None)

    if not (isinstance(err_cls, type) and issubclass(err_cls, BaseException)):
        raise NativeBackendLoadError(
            "Native validation backend exported an invalid NativeValidationError type"
        )
    if binding_ver != EXPECTED_BINDING_CONTRACT_VERSION:
        raise NativeBackendIncompatibleError(
            f"Incompatible native binding contract version: expected "
            f"{EXPECTED_BINDING_CONTRACT_VERSION!r}, got {binding_ver!r}"
        )
    if core_ver != EXPECTED_CORE_CONTRACT_VERSION:
        raise NativeBackendIncompatibleError(
            f"Incompatible native Core contract version: expected "
            f"{EXPECTED_CORE_CONTRACT_VERSION!r}, got {core_ver!r}"
        )
    if abi_target != EXPECTED_NATIVE_ABI_TARGET:
        raise NativeBackendIncompatibleError(
            f"Incompatible native ABI target: expected "
            f"{EXPECTED_NATIVE_ABI_TARGET!r}, got {abi_target!r}"
        )
    if not isinstance(crate_ver, str) or not crate_ver:
        raise NativeBackendIncompatibleError("Native extension reported an invalid CRATE_VERSION")

    return mod, binding_ver, crate_ver


def get_backend_info(
    backend: BackendName = "python",
    *,
    _module_loader: Callable[[], Any] | None = None,
) -> BackendInfo:
    """Inspect backend availability and compatibility without leaking secrets or paths."""
    requested = _validate_backend_name(backend)
    loader = _module_loader or _default_module_loader
    pkg_version = _installed_native_package_version()

    try:
        _, binding_ver, crate_ver = _load_and_verify_native_module(loader)
        status: AvailabilityStatus = "available"
        native_ok = True
    except NativeBackendUnavailableError:
        binding_ver = None
        crate_ver = None
        status = "unavailable"
        native_ok = False
    except NativeBackendIncompatibleError:
        binding_ver = None
        crate_ver = None
        status = "incompatible"
        native_ok = False
    except NativeBackendLoadError:
        binding_ver = None
        crate_ver = None
        status = "load_error"
        native_ok = False

    selected = requested if (requested == "python" or native_ok) else "unavailable"
    return BackendInfo(
        requested_backend=requested,
        selected_backend=selected,
        native_available=native_ok,
        native_package_version=pkg_version,
        native_crate_version=crate_ver,
        binding_contract_version=binding_ver,
        core_contract_version=CORE_CONTRACT_VERSION,
        availability_status=status,
    )


def _translate_native_error(
    exc: BaseException,
    *,
    field_name_override: str | None = None,
    module_id_for_error: Any = None,
    contract_version_for_error: Any = None,
) -> CoreError:
    """Translate `_kaiwen_gateway_native.NativeValidationError` to the exact Python CoreError."""
    args = getattr(exc, "args", ())
    if not isinstance(args, tuple) or len(args) != 3:
        return CoreError("Native validation failed with malformed error payload")
    kind, field_name, reason = args
    reason_str = reason if isinstance(reason, str) else "Validation failed"
    effective_field = (
        field_name_override
        if field_name_override is not None
        else (field_name if isinstance(field_name, str) else None)
    )

    if kind == "Configuration":
        return CoreConfigurationError(reason_str, field_name=effective_field)
    if kind == "InvalidIdentity":
        return InvalidIdentityError(effective_field or "identity", reason_str)
    if kind == "InvalidScope":
        return InvalidScopeError(reason_str, field_name=effective_field or "allowed_scopes")
    if kind == "InvalidModuleId":
        return InvalidModuleIdError(module_id_for_error, reason_str)
    if kind == "InvalidModuleDescriptor":
        return InvalidModuleDescriptorError(reason_str)
    if kind == "UnsupportedContractVersion":
        return UnsupportedContractVersionError(
            contract_version_for_error,
            SUPPORTED_CONTRACT_VERSIONS,
            module_id=module_id_for_error if isinstance(module_id_for_error, str) else None,
        )
    return CoreError(reason_str)


class CoreValidationBackend:
    """Immutable stateless validator facade bound to either `"python"` or `"native"`."""

    __slots__ = ("_backend", "_native_mod", "_native_err_type")

    def __init__(self, backend: BackendName, native_mod: Any | None = None) -> None:
        self._backend: BackendName = backend
        self._native_mod: Any | None = native_mod
        self._native_err_type: type[BaseException] | None = (
            getattr(native_mod, "NativeValidationError", None) if native_mod is not None else None
        )

    @property
    def backend_name(self) -> BackendName:
        """Return the immutable backend identifier (`"python"` or `"native"`)."""
        return self._backend

    def _call_native(
        self,
        fn_name: str,
        *args: Any,
        field_name_override: str | None = None,
        module_id_for_error: Any = None,
        contract_version_for_error: Any = None,
    ) -> Any:
        assert self._native_mod is not None
        assert self._native_err_type is not None
        fn = getattr(self._native_mod, fn_name)
        try:
            return fn(*args)
        except self._native_err_type as exc:
            translated = _translate_native_error(
                exc,
                field_name_override=field_name_override,
                module_id_for_error=module_id_for_error,
                contract_version_for_error=contract_version_for_error,
            )
            raise translated from None

    def validate_tenant_id(self, tenant_id: object) -> str:
        if self._backend == "python":
            return validate_tenant_id(tenant_id)
        raw = tenant_id.value if isinstance(tenant_id, TenantId) else tenant_id
        result: str = self._call_native("validate_tenant_id", raw)
        return result

    def validate_connection_id(self, connection_id: object) -> str:
        if self._backend == "python":
            return validate_connection_id(connection_id)
        raw = connection_id.value if isinstance(connection_id, ConnectionId) else connection_id
        result: str = self._call_native("validate_connection_id", raw)
        return result

    def validate_call_id(self, call_id: object) -> str:
        if self._backend == "python":
            return validate_call_id(call_id)
        raw = call_id.value if isinstance(call_id, CallId) else call_id
        result: str = self._call_native("validate_call_id", raw)
        return result

    def validate_principal_id(self, principal_id: object) -> str:
        if self._backend == "python":
            return validate_principal_id(principal_id)
        raw = principal_id.value if isinstance(principal_id, PrincipalId) else principal_id
        result: str = self._call_native("validate_principal_id", raw)
        return result

    def validate_provider_id(self, provider_id: object) -> str:
        if self._backend == "python":
            return validate_provider_id(provider_id)
        raw = provider_id.value if isinstance(provider_id, ProviderId) else provider_id
        result: str = self._call_native("validate_provider_id", raw)
        return result

    def validate_provider_call_ref(self, provider_call_ref: object) -> str | None:
        if self._backend == "python":
            return validate_provider_call_ref(provider_call_ref)
        result: str | None = self._call_native("validate_provider_call_ref", provider_call_ref)
        return result

    def validate_module_id(self, module_id: object) -> str:
        if self._backend == "python":
            return validate_module_id(module_id)
        result: str = self._call_native(
            "validate_module_id", module_id, module_id_for_error=module_id
        )
        return result

    def validate_scope(self, scope: object, *, field_name: str = "allowed_scopes") -> str:
        if self._backend == "python":
            return validate_scope(scope, field_name=field_name)
        raw = scope.value if isinstance(scope, PermissionScope) else scope
        result: str = self._call_native("validate_scope", raw, field_name_override=field_name)
        return result

    def validate_scopes(
        self, scopes: object, *, field_name: str = "allowed_scopes"
    ) -> frozenset[str]:
        if self._backend == "python":
            return validate_scopes(scopes, field_name=field_name)
        if isinstance(scopes, (str, bytes, bytearray, Mapping)) or not isinstance(scopes, Iterable):
            raise InvalidScopeError(
                "scopes must be an iterable of scope strings",
                field_name=field_name,
            )
        # Preserve Python's bounded iteration + exception sanitization (no __cause__ leak)
        # and unwrap `PermissionScope` dataclasses losslessly before crossing FFI.
        iter_failed = False
        bounded_raw: list[object] = []
        try:
            for item in itertools.islice(scopes, MAX_ALLOWED_SCOPES + 1):
                bounded_raw.append(item.value if isinstance(item, PermissionScope) else item)
        except Exception:
            iter_failed = True
        if iter_failed:
            raise InvalidScopeError("failed while iterating scopes", field_name=field_name)
        if len(bounded_raw) > MAX_ALLOWED_SCOPES:
            raise InvalidScopeError(
                f"at most {MAX_ALLOWED_SCOPES} scopes are allowed",
                field_name=field_name,
            )
        result: frozenset[str] = self._call_native(
            "validate_scopes", bounded_raw, field_name_override=field_name
        )
        return result

    def validate_contract_version(
        self, contract_version: object, *, module_id: str | None = None
    ) -> str:
        if self._backend == "python":
            return validate_contract_version(contract_version, module_id=module_id)
        result: str = self._call_native(
            "validate_contract_version",
            contract_version,
            module_id_for_error=module_id,
            contract_version_for_error=contract_version,
        )
        return result

    def validate_core_config(self, config: object) -> CoreConfig:
        if self._backend == "python":
            return validate_core_config(config)
        if not isinstance(config, CoreConfig):
            raise CoreConfigurationError(
                f"Expected CoreConfig instance, got {type(config).__name__}"
            )
        self._call_native(
            "validate_core_config_fields",
            config.instance_name,
            config.max_concurrent_connections,
            config.max_connections_per_tenant,
            config.ingress_mode,
            config.events_ingress_mode,
        )
        return config

    def core_config_from_mapping(self, data: object) -> CoreConfig:
        if self._backend == "python":
            if not isinstance(data, Mapping):
                raise CoreConfigurationError("CoreConfig.from_mapping expects a mapping")
            return CoreConfig.from_mapping(data)
        inst, max_conn, max_tenant, ingress, events = self._call_native(
            "validate_core_config_mapping", data
        )
        return CoreConfig(
            instance_name=inst,
            max_concurrent_connections=max_conn,
            max_connections_per_tenant=max_tenant,
            ingress_mode=ingress,
            events_ingress_mode=events,
        )


def get_validation_backend(
    backend: BackendName = "python",
    *,
    _module_loader: Callable[[], Any] | None = None,
) -> CoreValidationBackend:
    """Return an immutable stateless validator backend (`"python"` default, `"native"` opt-in).

    Never silently falls back to Python when `"native"` is requested.
    """
    selected = _validate_backend_name(backend)
    if selected == "python":
        return CoreValidationBackend("python", None)
    loader = _module_loader or _default_module_loader
    mod, _, _ = _load_and_verify_native_module(loader)
    return CoreValidationBackend("native", mod)


EXPERIMENTAL_RUNTIME_CONTRACT_VERSION_EXPECTED: Final[str] = "0.1-experimental"

CAPABILITY_STATELESS_VALIDATORS: Final[str] = "stateless_validators"
CAPABILITY_EXPERIMENTAL_RUNTIME: Final[str] = "experimental_runtime"
CAPABILITY_STATEFUL_ADMISSION: Final[str] = "stateful_admission"
CAPABILITY_STATEFUL_SUPERVISOR: Final[str] = "stateful_supervisor"
CAPABILITY_STATEFUL_DRAINING: Final[str] = "stateful_draining"
CAPABILITY_DESCRIPTOR_REGISTRY: Final[str] = "descriptor_registry"
CAPABILITY_EXECUTABLE_MODULE_LIFECYCLE: Final[str] = "executable_module_lifecycle"
CAPABILITY_ASGI_GATEWAY_APP: Final[str] = "asgi_gateway_app"
CAPABILITY_SYNTHETIC_WS_INGRESS: Final[str] = "synthetic_ws_ingress"
CAPABILITY_SYNTHETIC_MEDIA_INGRESS: Final[str] = "synthetic_media_ingress"
CAPABILITY_EVENTS_INGRESS: Final[str] = "events_ingress"
CAPABILITY_NOTIFICATIONS: Final[str] = "notifications"
CAPABILITY_PRODUCTION_AUTH_PORTS: Final[str] = "production_auth_ports"
CAPABILITY_AI_PROVIDER_ADAPTERS: Final[str] = "ai_provider_adapters"

_EXPERIMENTAL_CAPABILITY_KEYS: Final[tuple[str, ...]] = (
    CAPABILITY_EXPERIMENTAL_RUNTIME,
    CAPABILITY_STATEFUL_ADMISSION,
    CAPABILITY_STATEFUL_SUPERVISOR,
    CAPABILITY_STATEFUL_DRAINING,
    CAPABILITY_DESCRIPTOR_REGISTRY,
)
_PYTHON_ONLY_CAPABILITY_KEYS: Final[tuple[str, ...]] = (
    CAPABILITY_EXECUTABLE_MODULE_LIFECYCLE,
    CAPABILITY_ASGI_GATEWAY_APP,
    CAPABILITY_SYNTHETIC_WS_INGRESS,
    CAPABILITY_SYNTHETIC_MEDIA_INGRESS,
    CAPABILITY_EVENTS_INGRESS,
    CAPABILITY_NOTIFICATIONS,
    CAPABILITY_PRODUCTION_AUTH_PORTS,
    CAPABILITY_AI_PROVIDER_ADAPTERS,
)


class NativeCapabilityStatus(StrEnum):
    """Per-capability native FFI support status (read-only diagnostic; never auto-selects)."""

    SUPPORTED = "supported"
    EXPERIMENTAL = "experimental"
    UNSUPPORTED = "unsupported"
    UNAVAILABLE = "unavailable"
    INCOMPATIBLE = "incompatible"
    LOAD_ERROR = "load_error"


@dataclass(frozen=True, slots=True)
class BackendCapabilities:
    """Immutable, secret-safe capability matrix for the optional native companion (`WP-19`)."""

    companion_installed: bool
    companion_compatible: bool
    availability_status: AvailabilityStatus
    experimental_runtime_available: bool
    experimental_runtime_contract_version: str | None
    native_package_version: str | None
    native_crate_version: str | None
    binding_contract_version: str | None
    core_contract_version: str
    capabilities: Mapping[str, NativeCapabilityStatus]

    def status_for(self, capability: str) -> NativeCapabilityStatus:
        """Return status for a capability key; fail closed as UNSUPPORTED for unknown keys."""
        return self.capabilities.get(capability, NativeCapabilityStatus.UNSUPPORTED)

    def supports(self, capability: str, *, allow_experimental: bool = False) -> bool:
        """Return True only when the capability is supported (or experimental if explicitly opted in)."""
        status = self.status_for(capability)
        if status is NativeCapabilityStatus.SUPPORTED:
            return True
        return allow_experimental and status is NativeCapabilityStatus.EXPERIMENTAL


def probe_native_capabilities(
    *,
    _module_loader: Callable[[], Any] | None = None,
) -> BackendCapabilities:
    """Read-only probe of installed native companion capabilities (`WP-19`).

    Never auto-selects a backend, never silently falls back to Python, and never mutates
    global runtime state.
    """
    loader = _module_loader or _default_module_loader
    pkg_ver = _installed_native_package_version()
    caps: dict[str, NativeCapabilityStatus] = {
        k: NativeCapabilityStatus.UNSUPPORTED for k in _PYTHON_ONLY_CAPABILITY_KEYS
    }
    try:
        mod, binding_ver, crate_ver = _load_and_verify_native_module(loader)
    except NativeBackendUnavailableError:
        caps[CAPABILITY_STATELESS_VALIDATORS] = NativeCapabilityStatus.UNAVAILABLE
        for k in _EXPERIMENTAL_CAPABILITY_KEYS:
            caps[k] = NativeCapabilityStatus.UNAVAILABLE
        return BackendCapabilities(
            companion_installed=False,
            companion_compatible=False,
            availability_status="unavailable",
            experimental_runtime_available=False,
            experimental_runtime_contract_version=None,
            native_package_version=None,
            native_crate_version=None,
            binding_contract_version=None,
            core_contract_version=EXPECTED_CORE_CONTRACT_VERSION,
            capabilities=MappingProxyType(caps),
        )
    except NativeBackendIncompatibleError:
        caps[CAPABILITY_STATELESS_VALIDATORS] = NativeCapabilityStatus.INCOMPATIBLE
        for k in _EXPERIMENTAL_CAPABILITY_KEYS:
            caps[k] = NativeCapabilityStatus.INCOMPATIBLE
        return BackendCapabilities(
            companion_installed=True,
            companion_compatible=False,
            availability_status="incompatible",
            experimental_runtime_available=False,
            experimental_runtime_contract_version=None,
            native_package_version=pkg_ver,
            native_crate_version=None,
            binding_contract_version=None,
            core_contract_version=EXPECTED_CORE_CONTRACT_VERSION,
            capabilities=MappingProxyType(caps),
        )
    except NativeBackendLoadError:
        caps[CAPABILITY_STATELESS_VALIDATORS] = NativeCapabilityStatus.LOAD_ERROR
        for k in _EXPERIMENTAL_CAPABILITY_KEYS:
            caps[k] = NativeCapabilityStatus.LOAD_ERROR
        return BackendCapabilities(
            companion_installed=pkg_ver is not None,
            companion_compatible=False,
            availability_status="load_error",
            experimental_runtime_available=False,
            experimental_runtime_contract_version=None,
            native_package_version=pkg_ver,
            native_crate_version=None,
            binding_contract_version=None,
            core_contract_version=EXPECTED_CORE_CONTRACT_VERSION,
            capabilities=MappingProxyType(caps),
        )

    caps[CAPABILITY_STATELESS_VALIDATORS] = NativeCapabilityStatus.SUPPORTED
    exp_ver_raw = getattr(mod, "EXPERIMENTAL_RUNTIME_CONTRACT_VERSION", None)
    exp_ver = exp_ver_raw if isinstance(exp_ver_raw, str) else None
    has_rt = hasattr(mod, "_NativeGatewayRuntime")
    if exp_ver == EXPERIMENTAL_RUNTIME_CONTRACT_VERSION_EXPECTED and has_rt:
        exp_available = True
        exp_status = NativeCapabilityStatus.EXPERIMENTAL
    elif exp_ver is not None:
        exp_available = False
        exp_status = NativeCapabilityStatus.INCOMPATIBLE
    else:
        exp_available = False
        exp_status = NativeCapabilityStatus.UNAVAILABLE

    for k in _EXPERIMENTAL_CAPABILITY_KEYS:
        caps[k] = exp_status

    return BackendCapabilities(
        companion_installed=True,
        companion_compatible=True,
        availability_status="available",
        experimental_runtime_available=exp_available,
        experimental_runtime_contract_version=exp_ver,
        native_package_version=pkg_ver,
        native_crate_version=crate_ver,
        binding_contract_version=binding_ver,
        core_contract_version=EXPECTED_CORE_CONTRACT_VERSION,
        capabilities=MappingProxyType(caps),
    )


__all__ = [
    "AvailabilityStatus",
    "BACKEND_NATIVE",
    "BACKEND_PYTHON",
    "BackendCapabilities",
    "BackendInfo",
    "BackendName",
    "CAPABILITY_AI_PROVIDER_ADAPTERS",
    "CAPABILITY_ASGI_GATEWAY_APP",
    "CAPABILITY_DESCRIPTOR_REGISTRY",
    "CAPABILITY_EVENTS_INGRESS",
    "CAPABILITY_EXECUTABLE_MODULE_LIFECYCLE",
    "CAPABILITY_EXPERIMENTAL_RUNTIME",
    "CAPABILITY_NOTIFICATIONS",
    "CAPABILITY_PRODUCTION_AUTH_PORTS",
    "CAPABILITY_STATEFUL_ADMISSION",
    "CAPABILITY_STATEFUL_DRAINING",
    "CAPABILITY_STATEFUL_SUPERVISOR",
    "CAPABILITY_STATELESS_VALIDATORS",
    "CAPABILITY_SYNTHETIC_MEDIA_INGRESS",
    "CAPABILITY_SYNTHETIC_WS_INGRESS",
    "CoreValidationBackend",
    "EXPECTED_BINDING_CONTRACT_VERSION",
    "EXPECTED_CORE_CONTRACT_VERSION",
    "EXPECTED_NATIVE_ABI_TARGET",
    "EXPERIMENTAL_RUNTIME_CONTRACT_VERSION_EXPECTED",
    "NATIVE_MODULE_NAME",
    "NATIVE_PACKAGE_NAME",
    "NativeBackendError",
    "NativeBackendIncompatibleError",
    "NativeBackendLoadError",
    "NativeBackendUnavailableError",
    "NativeCapabilityStatus",
    "SUPPORTED_BACKENDS",
    "get_backend_info",
    "get_validation_backend",
    "probe_native_capabilities",
]

"""Isolated experimental descriptor-oriented ModuleRegistry facade (GW2.6).

Scope & Boundaries:
- Descriptor-only experimental registry. Does NOT register executable ``GatewayModule``
  objects, callbacks, or plugin lifecycle hooks, and is NOT connected to live Gateway dispatch.
- Existing ``kaiwen_gateway.core.registry.ModuleRegistry`` remains untouched and authoritative.
- Backend selection is explicit (``"python"`` default, ``"native"`` opt-in) and immutable for
  the lifetime of a registry. ``"auto"`` is rejected and silent fallback is forbidden.
- Strictly append-only (matching ``kaiwen-core`` and Python ``ModuleRegistry``): no invented
  ``unregister``/``remove``/``replace`` methods.
"""

from __future__ import annotations

import importlib
from collections.abc import Iterator, Mapping
from types import MappingProxyType, TracebackType
from typing import Any, Final, Literal

from kaiwen_gateway.core.backend import (
    NativeBackendLoadError,
    NativeBackendUnavailableError,
)
from kaiwen_gateway.core.contracts import (
    SUPPORTED_CONTRACT_VERSIONS,
    ModuleDescriptor,
    validate_module_descriptor,
    validate_module_id,
)
from kaiwen_gateway.core.exceptions import (
    DuplicateModuleError,
    InvalidModuleDescriptorError,
    InvalidModuleIdError,
    ModuleNotRegisteredError,
    ModuleRegistryClosedError,
    ModuleRegistryStatePoisonedError,
    UnsupportedContractVersionError,
)

EXPERIMENTAL_REGISTRY_CONTRACT_VERSION: Final[str] = "0.1-experimental"
RegistryBackendName = Literal["python", "native"]


def _load_native_registry_module() -> Any:
    try:
        mod = importlib.import_module("_kaiwen_gateway_native")
    except ModuleNotFoundError as exc:
        if exc.name == "_kaiwen_gateway_native":
            raise NativeBackendUnavailableError(
                "Experimental native descriptor registry requested, but '_kaiwen_gateway_native' "
                "is not installed. Pure-Python default backend remains available via backend='python'."
            ) from None
        raise NativeBackendUnavailableError(
            f"Native extension dependency failed to import ({exc.name})"
        ) from None
    except ImportError as exc:
        raise NativeBackendUnavailableError(
            f"Native extension failed to load: {type(exc).__name__}"
        ) from None

    ver = getattr(mod, "EXPERIMENTAL_REGISTRY_CONTRACT_VERSION", None)
    if ver != EXPERIMENTAL_REGISTRY_CONTRACT_VERSION:
        raise NativeBackendLoadError(
            f"Native registry contract version mismatch: expected "
            f"{EXPERIMENTAL_REGISTRY_CONTRACT_VERSION!r}, got {ver!r}"
        )
    for attr in ("_NativeModuleRegistry", "NativeRegistryError"):
        if not hasattr(mod, attr):
            raise NativeBackendLoadError(
                f"Native extension missing required experimental registry symbol {attr!r}"
            )
    return mod


def _translate_native_registry_error(
    exc: Exception,
    *,
    raw_module_id: object = None,
    raw_contract_version: object = None,
) -> Exception:
    exc_name = type(exc).__name__
    if exc_name == "NativeValidationError" and len(exc.args) == 3:
        kind, _field, reason = exc.args
        if kind == "InvalidModuleId":
            return InvalidModuleIdError(raw_module_id, str(reason))
        if kind == "InvalidModuleDescriptor":
            return InvalidModuleDescriptorError(str(reason))
    if exc_name == "NativeRegistryError" and len(exc.args) == 2:
        kind, detail = exc.args
        if kind == "InvalidModuleId":
            return InvalidModuleIdError(raw_module_id, str(detail))
        if kind == "InvalidModuleDescriptor":
            return InvalidModuleDescriptorError(str(detail))
        if kind == "UnsupportedContractVersion":
            return UnsupportedContractVersionError(
                raw_contract_version,
                SUPPORTED_CONTRACT_VERSIONS,
                module_id=detail if isinstance(detail, str) else None,
            )
        if kind == "DuplicateModule":
            return DuplicateModuleError(str(detail))
        if kind == "ModuleNotRegistered":
            return ModuleNotRegisteredError(str(detail))
        if kind == "RegistryClosed":
            return ModuleRegistryClosedError(str(detail))
        if kind == "RegistryStatePoisoned":
            return ModuleRegistryStatePoisonedError()
    return exc


class NativeDescriptorRegistry:
    """Isolated experimental append-only descriptor registry supporting ``'python'`` or ``'native'``."""

    __slots__ = ("_backend_name", "_native", "_py_entries", "_py_closed")

    def __init__(self, *, backend: RegistryBackendName = "python") -> None:
        if backend not in ("python", "native"):
            raise ValueError(
                f"Unsupported experimental registry backend {backend!r}; expected 'python' or 'native'"
            )
        self._backend_name: RegistryBackendName = backend
        self._py_entries: dict[str, ModuleDescriptor] = {}
        self._py_closed: bool = False
        if backend == "native":
            mod = _load_native_registry_module()
            self._native: Any = mod._NativeModuleRegistry()
        else:
            self._native = None

    @property
    def backend_name(self) -> RegistryBackendName:
        return self._backend_name

    @property
    def is_closed(self) -> bool:
        if self._native is not None:
            try:
                return bool(self._native.is_closed)
            except Exception as exc:
                raise _translate_native_registry_error(exc) from None
        return self._py_closed

    def close(self) -> None:
        """Explicitly close this registry (idempotent) and release retained descriptors."""
        if self._native is not None:
            try:
                self._native.close()
            except Exception as exc:
                raise _translate_native_registry_error(exc) from None
        else:
            self._py_closed = True
            self._py_entries.clear()

    def __enter__(self) -> NativeDescriptorRegistry:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def _ensure_py_open(self) -> None:
        if self._py_closed:
            raise ModuleRegistryClosedError(
                "ModuleRegistry is closed and no longer accepts operations"
            )

    def register(self, descriptor: ModuleDescriptor) -> ModuleDescriptor:
        if not isinstance(descriptor, ModuleDescriptor):
            raise InvalidModuleDescriptorError(
                f"descriptor must be a ModuleDescriptor instance, got {type(descriptor).__name__}"
            )
        if self._native is not None:
            try:
                mid, cv, desc_s = self._native.register(
                    descriptor.module_id,
                    descriptor.contract_version,
                    descriptor.description,
                )
            except Exception as exc:
                raise _translate_native_registry_error(
                    exc,
                    raw_module_id=descriptor.module_id,
                    raw_contract_version=descriptor.contract_version,
                ) from None
            return ModuleDescriptor(module_id=mid, contract_version=cv, description=desc_s)

        self._ensure_py_open()
        validate_module_descriptor(descriptor)
        if descriptor.module_id in self._py_entries:
            raise DuplicateModuleError(descriptor.module_id)
        owned = ModuleDescriptor(
            module_id=descriptor.module_id,
            contract_version=descriptor.contract_version,
            description=descriptor.description,
        )
        self._py_entries[owned.module_id] = owned
        return owned

    def get(self, module_id: str) -> ModuleDescriptor:
        if self._native is not None:
            try:
                mid, cv, desc_s = self._native.get(module_id)
            except Exception as exc:
                raise _translate_native_registry_error(exc, raw_module_id=module_id) from None
            return ModuleDescriptor(module_id=mid, contract_version=cv, description=desc_s)

        self._ensure_py_open()
        canonical = validate_module_id(module_id)
        if canonical not in self._py_entries:
            raise ModuleNotRegisteredError(canonical)
        return self._py_entries[canonical]

    def find(self, module_id: str) -> ModuleDescriptor | None:
        if self._native is not None:
            try:
                res = self._native.find(module_id)
            except Exception as exc:
                raise _translate_native_registry_error(exc, raw_module_id=module_id) from None
            if res is None:
                return None
            mid, cv, desc_s = res
            return ModuleDescriptor(module_id=mid, contract_version=cv, description=desc_s)

        self._ensure_py_open()
        canonical = validate_module_id(module_id)
        return self._py_entries.get(canonical)

    def contains(self, module_id: str) -> bool:
        if self._native is not None:
            try:
                return bool(self._native.contains(module_id))
            except Exception as exc:
                raise _translate_native_registry_error(exc, raw_module_id=module_id) from None

        self._ensure_py_open()
        canonical = validate_module_id(module_id)
        return canonical in self._py_entries

    def __contains__(self, module_id: object) -> bool:
        if self._native is not None:
            try:
                return bool(self._native.contains_non_throwing(module_id))
            except Exception as exc:
                raise _translate_native_registry_error(exc, raw_module_id=module_id) from None

        self._ensure_py_open()
        return isinstance(module_id, str) and module_id in self._py_entries

    def module_ids(self) -> tuple[str, ...]:
        if self._native is not None:
            try:
                return tuple(str(x) for x in self._native.module_ids())
            except Exception as exc:
                raise _translate_native_registry_error(exc) from None

        self._ensure_py_open()
        return tuple(self._py_entries.keys())

    def descriptors(self) -> tuple[ModuleDescriptor, ...]:
        if self._native is not None:
            try:
                rows = self._native.descriptors()
            except Exception as exc:
                raise _translate_native_registry_error(exc) from None
            return tuple(
                ModuleDescriptor(module_id=mid, contract_version=cv, description=desc_s)
                for mid, cv, desc_s in rows
            )

        self._ensure_py_open()
        return tuple(self._py_entries.values())

    def as_mapping(self) -> Mapping[str, ModuleDescriptor]:
        return MappingProxyType({d.module_id: d for d in self.descriptors()})

    def __len__(self) -> int:
        if self._native is not None:
            try:
                return int(self._native.len())
            except Exception as exc:
                raise _translate_native_registry_error(exc) from None

        self._ensure_py_open()
        return len(self._py_entries)

    def __iter__(self) -> Iterator[str]:
        return iter(self.module_ids())

    def __repr__(self) -> str:
        try:
            closed = self.is_closed
            count = 0 if closed else len(self)
            return (
                f"NativeDescriptorRegistry(backend={self._backend_name!r}, "
                f"count={count}, closed={closed})"
            )
        except ModuleRegistryStatePoisonedError:
            return f"NativeDescriptorRegistry(backend={self._backend_name!r}, poisoned=True)"


def create_experimental_descriptor_registry(
    *, backend: RegistryBackendName = "python"
) -> NativeDescriptorRegistry:
    """Explicit opt-in factory for experimental descriptor-only registries (default: ``'python'``)."""
    return NativeDescriptorRegistry(backend=backend)


__all__ = [
    "EXPERIMENTAL_REGISTRY_CONTRACT_VERSION",
    "NativeDescriptorRegistry",
    "RegistryBackendName",
    "create_experimental_descriptor_registry",
]

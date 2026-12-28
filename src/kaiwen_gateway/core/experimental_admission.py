"""Isolated experimental stateful native AdmissionController facade (GW2.5).

Scope & Security Boundaries:
- Experimental opt-in facade ONLY. NOT integrated into live Gateway ASGI/WebSocket ingress.
- Pure Python ``AdmissionController`` (``kaiwen_gateway.core.admission``) remains the
  default, authoritative runtime implementation.
- Backend selection is explicit (``"python"`` default, ``"native"`` opt-in) and immutable
  for the lifetime of a controller. ``"auto"`` is rejected and silent fallback is forbidden.
- Synchronous native FFI operations are wrapped in ``async def`` for API parity with
  ``AdmissionController``; they execute synchronously on the calling event-loop thread
  without background worker threads or hidden executors.
- Dropping a Python ``NativeAdmissionLease`` reference NEVER prematurely releases capacity;
  explicit ``release()`` remains authoritative.
"""

from __future__ import annotations

import asyncio
import importlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from types import TracebackType
from typing import Any, Final, Literal, overload

from kaiwen_gateway.core.admission import (
    AdmissionController,
    AdmissionSnapshot,
)
from kaiwen_gateway.core.backend import (
    NativeBackendLoadError,
    NativeBackendUnavailableError,
    _translate_native_error,
)
from kaiwen_gateway.core.config import CoreConfig
from kaiwen_gateway.core.exceptions import (
    AdmissionControllerClosedError,
    AdmissionStatePoisonedError,
    CoreConfigurationError,
    DuplicateConnectionAdmissionError,
    GlobalCapacityExceededError,
    InvalidLeaseError,
    TenantCapacityExceededError,
)
from kaiwen_gateway.core.identity import (
    ConnectionId,
    TenantId,
    VerifiedConnectionContext,
    VerifiedPrincipalContext,
)

EXPERIMENTAL_ADMISSION_CONTRACT_VERSION: Final[str] = "0.1-experimental"
AdmissionBackendName = Literal["python", "native"]


def _load_native_admission_module() -> Any:
    """Load and verify the private native extension for experimental stateful admission."""
    try:
        mod = importlib.import_module("_kaiwen_gateway_native")
    except ModuleNotFoundError as exc:
        if exc.name == "_kaiwen_gateway_native":
            raise NativeBackendUnavailableError(
                "Experimental native admission backend requested, but '_kaiwen_gateway_native' "
                "is not installed. Pure-Python default backend remains available via backend='python'."
            ) from None
        raise NativeBackendUnavailableError(
            f"Native extension dependency failed to import ({exc.name})"
        ) from None
    except ImportError as exc:
        raise NativeBackendUnavailableError(
            f"Native extension failed to load: {type(exc).__name__}"
        ) from None

    ver = getattr(mod, "EXPERIMENTAL_ADMISSION_CONTRACT_VERSION", None)
    if ver != EXPERIMENTAL_ADMISSION_CONTRACT_VERSION:
        raise NativeBackendLoadError(
            f"Native admission contract version mismatch: expected "
            f"{EXPERIMENTAL_ADMISSION_CONTRACT_VERSION!r}, got {ver!r}"
        )
    for attr in ("_NativeAdmissionController", "_NativeLeaseHandle", "NativeAdmissionError"):
        if not hasattr(mod, attr):
            raise NativeBackendLoadError(
                f"Native extension missing required experimental admission symbol {attr!r}"
            )
    return mod


def _translate_native_admission_error(
    exc: Exception,
    *,
    connection_id: str | None = None,
    tenant_id: str | None = None,
) -> Exception:
    """Translate `_kaiwen_gateway_native.NativeAdmissionError` or `NativeValidationError`."""
    exc_type_name = type(exc).__name__
    if exc_type_name == "NativeValidationError":
        return _translate_native_error(exc)
    if exc_type_name == "NativeAdmissionError" and len(exc.args) == 2:
        kind, detail = exc.args
        if kind == "DuplicateConnectionAdmission":
            return DuplicateConnectionAdmissionError(connection_id or "")
        if kind == "GlobalCapacityExceeded" and isinstance(detail, tuple) and len(detail) == 2:
            return GlobalCapacityExceededError(limit=int(detail[0]), current=int(detail[1]))
        if kind == "TenantCapacityExceeded" and isinstance(detail, tuple) and len(detail) == 2:
            return TenantCapacityExceededError(
                tenant_id=tenant_id or "",
                limit=int(detail[0]),
                current=int(detail[1]),
            )
        if kind == "InvalidLease":
            return InvalidLeaseError(str(detail))
        if kind == "ControllerClosed":
            return AdmissionControllerClosedError(str(detail))
        if kind == "AdmissionStatePoisoned":
            return AdmissionStatePoisonedError()
    return exc


class NativeAdmissionLease:
    """Python facade lease handle backed by a controller-owned Rust `FfiPilotLease`.

    Dropping this Python object does NOT release capacity; explicit ``await lease.release()``
    (or ``async with``) remains authoritative.
    """

    __slots__ = ("_controller", "_context", "_handle", "__weakref__")

    def __init__(
        self,
        *,
        controller: NativeAdmissionController,
        context: VerifiedConnectionContext,
        handle: Any,
    ) -> None:
        self._controller = controller
        self._context = context
        self._handle = handle

    @property
    def backend_name(self) -> Literal["native"]:
        return "native"

    @property
    def controller(self) -> NativeAdmissionController:
        return self._controller

    @property
    def context(self) -> VerifiedConnectionContext:
        return self._context

    @property
    def connection_id(self) -> str:
        return self._context.connection_id

    @property
    def tenant_id(self) -> str:
        return self._context.tenant_id

    @property
    def provider_id(self) -> str:
        return self._context.provider_id

    @property
    def call_id(self) -> str:
        return self._context.call_id

    @property
    def lease_token(self) -> int:
        return int(self._handle.lease_token)

    @property
    def is_active(self) -> bool:
        try:
            return bool(self._handle.is_active)
        except Exception as exc:
            raise _translate_native_admission_error(exc) from None

    async def release(self) -> bool:
        """Explicitly release this call reservation once (idempotent)."""
        self._controller._check_loop()
        try:
            return bool(self._handle.release())
        except Exception as exc:
            raise _translate_native_admission_error(exc) from None

    async def __aenter__(self) -> NativeAdmissionLease:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.release()

    def __repr__(self) -> str:
        try:
            status = "active" if self.is_active else "released"
        except AdmissionStatePoisonedError:
            status = "poisoned"
        return f"NativeAdmissionLease(status={status!r})"


class NativePrincipalAdmissionLease:
    """Python facade principal lease handle backed by a controller-owned Rust `FfiPilotLease`."""

    __slots__ = ("_controller", "_context", "_handle", "__weakref__")

    def __init__(
        self,
        *,
        controller: NativeAdmissionController,
        context: VerifiedPrincipalContext,
        handle: Any,
    ) -> None:
        self._controller = controller
        self._context = context
        self._handle = handle

    @property
    def backend_name(self) -> Literal["native"]:
        return "native"

    @property
    def controller(self) -> NativeAdmissionController:
        return self._controller

    @property
    def context(self) -> VerifiedPrincipalContext:
        return self._context

    @property
    def connection_id(self) -> str:
        return self._context.connection_id

    @property
    def tenant_id(self) -> str:
        return self._context.tenant_id

    @property
    def provider_id(self) -> str:
        return self._context.provider_id

    @property
    def principal_id(self) -> str:
        return self._context.principal_id

    @property
    def lease_token(self) -> int:
        return int(self._handle.lease_token)

    @property
    def is_active(self) -> bool:
        try:
            return bool(self._handle.is_active)
        except Exception as exc:
            raise _translate_native_admission_error(exc) from None

    async def release(self) -> bool:
        """Explicitly release this principal reservation once (idempotent)."""
        self._controller._check_loop()
        try:
            return bool(self._handle.release())
        except Exception as exc:
            raise _translate_native_admission_error(exc) from None

    async def __aenter__(self) -> NativePrincipalAdmissionLease:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.release()

    def __repr__(self) -> str:
        try:
            status = "active" if self.is_active else "released"
        except AdmissionStatePoisonedError:
            status = "poisoned"
        return f"NativePrincipalAdmissionLease(status={status!r})"


class NativeAdmissionController:
    """Isolated experimental native AdmissionController facade backed by `kaiwen-core`.

    Note on async parity: ``acquire``, ``acquire_principal``, and ``release`` are ``async def``
    for interface parity with ``AdmissionController`` and enforce single-event-loop affinity via
    ``_check_loop()``, but execute synchronous Rust mutex operations on the calling thread
    without background executors.
    """

    __slots__ = ("_native", "_bound_loop")

    def __init__(
        self,
        config: CoreConfig | None = None,
        *,
        max_concurrent_connections: int | None = None,
        max_connections_per_tenant: int | None = None,
    ) -> None:
        if config is not None:
            if not isinstance(config, CoreConfig):
                raise TypeError(
                    f"config must be a CoreConfig instance or None, got {type(config).__name__}"
                )
            if max_concurrent_connections is not None or max_connections_per_tenant is not None:
                raise CoreConfigurationError(
                    "Cannot specify explicit capacity override arguments "
                    "(max_concurrent_connections, max_connections_per_tenant) "
                    "when a CoreConfig instance is provided."
                )
            max_global: Any = config.max_concurrent_connections
            max_tenant: Any = config.max_connections_per_tenant
        else:
            default_cfg = CoreConfig()
            max_global = (
                default_cfg.max_concurrent_connections
                if max_concurrent_connections is None
                else max_concurrent_connections
            )
            max_tenant = (
                default_cfg.max_connections_per_tenant
                if max_connections_per_tenant is None
                else max_connections_per_tenant
            )

        mod = _load_native_admission_module()
        try:
            self._native = mod._NativeAdmissionController(max_global, max_tenant)
        except Exception as exc:
            raise _translate_native_admission_error(exc) from None
        self._bound_loop: asyncio.AbstractEventLoop | None = None

    @property
    def backend_name(self) -> Literal["native"]:
        return "native"

    @property
    def max_concurrent_connections(self) -> int:
        return int(self._native.max_concurrent_connections)

    @property
    def max_connections_per_tenant(self) -> int:
        return int(self._native.max_connections_per_tenant)

    @property
    def is_closed(self) -> bool:
        try:
            return bool(self._native.is_closed)
        except Exception as exc:
            raise _translate_native_admission_error(exc) from None

    def _check_loop(self) -> None:
        """Enforce single-event-loop affinity matching Python AdmissionController."""
        loop = asyncio.get_running_loop()
        if self._bound_loop is None:
            self._bound_loop = loop
        elif self._bound_loop is not loop:
            raise RuntimeError(
                "NativeAdmissionController is bound to a different asyncio event loop; "
                "it is not safe to use concurrently across multiple event loops."
            )

    def close(self) -> None:
        """Explicitly close this controller; future acquisitions fail closed.

        Active leases remain explicitly releasable and are NOT silently invalidated.
        """
        try:
            self._native.close()
        except Exception as exc:
            raise _translate_native_admission_error(exc) from None

    async def acquire(self, context: VerifiedConnectionContext) -> NativeAdmissionLease:
        self._check_loop()
        if not isinstance(context, VerifiedConnectionContext):
            raise TypeError(
                f"context must be a VerifiedConnectionContext instance, got {type(context).__name__}"
            )
        try:
            handle = self._native.acquire(context.connection_id, context.tenant_id)
        except Exception as exc:
            raise _translate_native_admission_error(
                exc,
                connection_id=context.connection_id,
                tenant_id=context.tenant_id,
            ) from None
        return NativeAdmissionLease(controller=self, context=context, handle=handle)

    async def acquire_principal(
        self, context: VerifiedPrincipalContext
    ) -> NativePrincipalAdmissionLease:
        self._check_loop()
        if not isinstance(context, VerifiedPrincipalContext):
            raise TypeError(
                f"context must be a VerifiedPrincipalContext instance, got {type(context).__name__}"
            )
        try:
            handle = self._native.acquire_principal(context.connection_id, context.tenant_id)
        except Exception as exc:
            raise _translate_native_admission_error(
                exc,
                connection_id=context.connection_id,
                tenant_id=context.tenant_id,
            ) from None
        return NativePrincipalAdmissionLease(controller=self, context=context, handle=handle)

    @asynccontextmanager
    async def admit(
        self, context: VerifiedConnectionContext
    ) -> AsyncIterator[NativeAdmissionLease]:
        lease = await self.acquire(context)
        try:
            yield lease
        finally:
            await lease.release()

    @asynccontextmanager
    async def admit_principal(
        self, context: VerifiedPrincipalContext
    ) -> AsyncIterator[NativePrincipalAdmissionLease]:
        lease = await self.acquire_principal(context)
        try:
            yield lease
        finally:
            await lease.release()

    async def release(self, lease: NativeAdmissionLease | NativePrincipalAdmissionLease) -> bool:
        """Explicitly release a native lease through this controller, rejecting foreign or mixed-backend leases."""
        self._check_loop()
        if isinstance(lease, NativeAdmissionLease):
            try:
                return bool(self._native.release_lease(lease._handle))
            except Exception as exc:
                raise _translate_native_admission_error(exc) from None
        if isinstance(lease, NativePrincipalAdmissionLease):
            try:
                return bool(self._native.release_principal_lease(lease._handle))
            except Exception as exc:
                raise _translate_native_admission_error(exc) from None
        raise InvalidLeaseError(
            f"NativeAdmissionController only accepts NativeAdmissionLease / "
            f"NativePrincipalAdmissionLease instances, got {type(lease).__name__}"
        )

    def snapshot(self) -> AdmissionSnapshot:
        try:
            active, avail, max_g, max_t, tenants = self._native.snapshot()
        except Exception as exc:
            raise _translate_native_admission_error(exc) from None
        return AdmissionSnapshot(
            active_connections=int(active),
            available_capacity=int(avail),
            max_concurrent_connections=int(max_g),
            max_connections_per_tenant=int(max_t),
            active_tenants=int(tenants),
        )

    def owned_lease_count(self) -> int:
        """Return the number of retained controller-owned native lease objects."""
        try:
            return int(self._native.owned_lease_count())
        except Exception as exc:
            raise _translate_native_admission_error(exc) from None

    def active_connections_for_tenant(self, tenant_id: str | TenantId) -> int:
        raw = tenant_id.value if isinstance(tenant_id, TenantId) else tenant_id
        try:
            return int(self._native.active_connections_for_tenant(raw))
        except Exception as exc:
            raise _translate_native_admission_error(exc) from None

    def has_active_connection(self, connection_id: str | ConnectionId) -> bool:
        raw = connection_id.value if isinstance(connection_id, ConnectionId) else connection_id
        try:
            return bool(self._native.has_active_connection(raw))
        except Exception as exc:
            raise _translate_native_admission_error(exc) from None

    def is_active_lease(self, lease: object) -> bool:
        if not isinstance(lease, (NativeAdmissionLease, NativePrincipalAdmissionLease)):
            return False
        try:
            return bool(self._native.is_active_lease(lease._handle))
        except Exception as exc:
            raise _translate_native_admission_error(exc) from None

    def quarantined_connections(self) -> int:
        """Return the number of quarantined capacity slots retained due to unresolved obligations."""
        try:
            return int(self._native.quarantined_connections())
        except Exception as exc:
            raise _translate_native_admission_error(exc) from None

    def is_quarantined_connection(self, connection_id: str) -> bool:
        """Return whether ``connection_id`` is currently held in a quarantined capacity slot."""
        try:
            return bool(self._native.is_quarantined_connection(connection_id))
        except Exception as exc:
            raise _translate_native_admission_error(exc) from None

    def __repr__(self) -> str:
        try:
            snap = self.snapshot()
            closed = self.is_closed
            return (
                f"NativeAdmissionController("
                f"active={snap.active_connections}/{snap.max_concurrent_connections}, "
                f"per_tenant_limit={snap.max_connections_per_tenant}, "
                f"active_tenants={snap.active_tenants}, closed={closed})"
            )
        except AdmissionStatePoisonedError:
            return "NativeAdmissionController(poisoned=True)"


@overload
def create_experimental_admission_controller(
    config: CoreConfig | None = None,
    *,
    backend: Literal["python"] = "python",
    max_concurrent_connections: int | None = None,
    max_connections_per_tenant: int | None = None,
) -> AdmissionController: ...


@overload
def create_experimental_admission_controller(
    config: CoreConfig | None = None,
    *,
    backend: Literal["native"],
    max_concurrent_connections: int | None = None,
    max_connections_per_tenant: int | None = None,
) -> NativeAdmissionController: ...


def create_experimental_admission_controller(
    config: CoreConfig | None = None,
    *,
    backend: AdmissionBackendName = "python",
    max_concurrent_connections: int | None = None,
    max_connections_per_tenant: int | None = None,
) -> AdmissionController | NativeAdmissionController:
    """Explicit opt-in factory for experimental admission backends (default: ``'python'``).

    Never accepts ``'auto'`` and never silently falls back from ``'native'`` to ``'python'``.
    """
    if backend == "python":
        return AdmissionController(
            config,
            max_concurrent_connections=max_concurrent_connections,
            max_connections_per_tenant=max_connections_per_tenant,
        )
    if backend == "native":
        return NativeAdmissionController(
            config,
            max_concurrent_connections=max_concurrent_connections,
            max_connections_per_tenant=max_connections_per_tenant,
        )
    raise ValueError(
        f"Unsupported experimental admission backend {backend!r}; expected 'python' or 'native'"
    )


__all__ = [
    "EXPERIMENTAL_ADMISSION_CONTRACT_VERSION",
    "AdmissionBackendName",
    "NativeAdmissionController",
    "NativeAdmissionLease",
    "NativePrincipalAdmissionLease",
    "create_experimental_admission_controller",
]

"""Isolated experimental stateful ConnectionSupervisor facade backed by `kaiwen-core` (`GW2.8`).

This module is strictly opt-in and does NOT modify the authoritative pure-Python
``kaiwen_gateway.core.lifecycle`` or live Gateway ingress paths:

- Callback-free: zero Python callbacks are registered in Rust and zero ``Py<PyAny>``
  references are stored across the FFI boundary.
- Consumes exclusive lease ownership from ``NativeAdmissionLease`` /
  ``NativePrincipalAdmissionLease`` upon construction so a lease cannot be double-used
  or released around the supervisor.
- Dropping a ``WorkerHandle`` without explicit completion NEVER attests worker
  termination and NEVER releases capacity.
- All blocking Rust waits (including bounded ``cleanup_timeout`` in ``close()``)
  release the GIL via ``py.detach(...)``.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal

from kaiwen_gateway.core.backend import NativeBackendUnavailableError
from kaiwen_gateway.core.exceptions import (
    AdmissionStatePoisonedError,
    ConnectionLifecycleError,
    CoreConfigurationError,
    InstanceDrainingError,
    InvalidConnectionTransitionError,
    InvalidLeaseError,
)
from kaiwen_gateway.core.experimental_admission import (
    NativeAdmissionLease,
    NativePrincipalAdmissionLease,
)
from kaiwen_gateway.core.lifecycle import (
    ConnectionState,
    LifecyclePolicy,
    TerminalReason,
)

EXPERIMENTAL_SUPERVISOR_CONTRACT_VERSION = "0.1-experimental"
SupervisorBackendName = Literal["native"]


class TerminationConfirmation(StrEnum):
    """Rust-core verification level for resource/worker termination at close."""

    NOT_APPLICABLE = "not_applicable"
    CONFIRMED_CLEAN = "confirmed_clean"
    UNVERIFIED_OR_UNRESOLVED = "unverified_or_unresolved"


class CleanupOutcome(StrEnum):
    """Explicit callback-free cleanup outcome recorded during ``CLOSING``."""

    CONFIRMED_CLEAN = "confirmed_clean"
    FAILED_BUT_RESOURCE_VERIFIED = "failed_but_resource_verified"
    FAILED_RESOURCE_UNRESOLVED = "failed_resource_unresolved"


@dataclass(frozen=True, slots=True)
class TerminalOutcome:
    """Immutable, secret-safe terminal lifecycle outcome."""

    state: ConnectionState
    reason: TerminalReason
    termination_confirmation: TerminationConfirmation
    error_summary: str

    def __repr__(self) -> str:
        return (
            f"TerminalOutcome(state={self.state.value!r}, reason={self.reason.value!r}, "
            f"termination_confirmation={self.termination_confirmation.value!r})"
        )


@dataclass(frozen=True, slots=True)
class SupervisorAccountingSnapshot:
    """Live resource and obligation accounting snapshot for an experimental supervisor."""

    registered_workers: int
    completed_workers: int
    outstanding_workers: int
    failed_workers: int
    registered_cleanups: int
    completed_cleanups: int
    outstanding_cleanups: int
    unresolved_cleanups: int
    cleanup_phase: str
    lease_release_state: str
    external_isolation_confirmed: bool
    lease_active: bool
    lease_released: bool


def _load_native_supervisor_module() -> Any:
    try:
        import _kaiwen_gateway_native as native_mod  # type: ignore[import-not-found]
    except Exception as exc:
        raise NativeBackendUnavailableError(
            "Optional native companion package 'kaiwen-gateway-native' is not installed "
            "or failed to load."
        ) from exc

    contract = getattr(native_mod, "EXPERIMENTAL_SUPERVISOR_CONTRACT_VERSION", None)
    if contract != EXPERIMENTAL_SUPERVISOR_CONTRACT_VERSION:
        raise NativeBackendUnavailableError(
            "Installed native companion package does not match experimental supervisor "
            f"contract version {EXPERIMENTAL_SUPERVISOR_CONTRACT_VERSION!r} (got {contract!r})."
        )
    return native_mod


def _translate_native_supervisor_error(exc: Exception) -> Exception:
    exc_type = type(exc).__name__
    args = exc.args
    if exc_type == "NativeValidationError" and len(args) >= 3:
        kind, _field, message = args[0], args[1], args[2]
        if kind == "Configuration":
            return CoreConfigurationError(str(message))
        return ValueError(str(message))
    if exc_type == "NativeAdmissionError" and len(args) >= 2:
        kind, detail = args[0], args[1]
        if kind == "InvalidLease":
            return InvalidLeaseError(str(detail))
        if kind == "AdmissionStatePoisoned":
            return AdmissionStatePoisonedError()
    if exc_type == "NativeSupervisorError" and len(args) >= 2:
        kind, detail = args[0], args[1]
        if kind == "InvalidConnectionTransition" and isinstance(detail, tuple) and len(detail) == 2:
            return InvalidConnectionTransitionError(str(detail[0]), str(detail[1]))
        if kind == "ConnectionLifecycle":
            return ConnectionLifecycleError(str(detail))
        if kind == "InstanceDraining":
            return InstanceDrainingError()
    return exc


def _tuple_to_outcome(raw: tuple[str, str, str, str]) -> TerminalOutcome:
    return TerminalOutcome(
        state=ConnectionState(raw[0]),
        reason=TerminalReason(raw[1]),
        termination_confirmation=TerminationConfirmation(raw[2]),
        error_summary=raw[3],
    )


def _tuple_to_accounting(
    raw: tuple[
        tuple[int, int, int, int],
        tuple[int, int, int, int],
        tuple[str, str],
        tuple[bool, bool, bool],
    ],
) -> SupervisorAccountingSnapshot:
    workers, cleanups, phases, flags = raw
    return SupervisorAccountingSnapshot(
        registered_workers=workers[0],
        completed_workers=workers[1],
        outstanding_workers=workers[2],
        failed_workers=workers[3],
        registered_cleanups=cleanups[0],
        completed_cleanups=cleanups[1],
        outstanding_cleanups=cleanups[2],
        unresolved_cleanups=cleanups[3],
        cleanup_phase=phases[0],
        lease_release_state=phases[1],
        external_isolation_confirmed=flags[0],
        lease_active=flags[1],
        lease_released=flags[2],
    )


class WorkerHandle:
    """Single-ownership worker completion token backed by `kaiwen-core`.

    Dropping this handle without calling ``complete_ok()``, ``complete_cancelled()``,
    or ``complete_failed()`` NEVER attests worker termination and NEVER releases capacity.
    """

    __slots__ = ("_native",)

    def __init__(self, native_handle: Any) -> None:
        self._native = native_handle

    @property
    def worker_index(self) -> int:
        return int(self._native.worker_index)

    @property
    def is_completed(self) -> bool:
        return bool(self._native.is_completed)

    def complete_ok(self) -> bool:
        try:
            return bool(self._native.complete_ok())
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None

    def complete_cancelled(self) -> bool:
        try:
            return bool(self._native.complete_cancelled())
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None

    def complete_failed(self) -> bool:
        try:
            return bool(self._native.complete_failed())
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None

    def __repr__(self) -> str:
        status = "completed" if self.is_completed else "active"
        return f"WorkerHandle(index={self.worker_index}, status={status!r})"


class _BaseNativeSupervisor:
    __slots__ = ("_native",)

    def __init__(self, native_supervisor: Any) -> None:
        self._native = native_supervisor

    @property
    def backend_name(self) -> Literal["native"]:
        return "native"

    @property
    def state(self) -> ConnectionState:
        try:
            return ConnectionState(str(self._native.state))
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None

    @property
    def is_terminal(self) -> bool:
        try:
            return bool(self._native.is_terminal)
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None

    @property
    def is_cancelled(self) -> bool:
        return bool(self._native.is_cancelled)

    @property
    def terminal_outcome(self) -> TerminalOutcome | None:
        try:
            raw = self._native.terminal_outcome
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None
        return None if raw is None else _tuple_to_outcome(raw)

    @property
    def active_workers(self) -> int:
        try:
            return int(self._native.active_workers)
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None

    @property
    def lease_active(self) -> bool:
        try:
            return bool(self._native.lease_active)
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None

    @property
    def is_cleanly_closed_and_released(self) -> bool:
        try:
            return bool(self._native.is_cleanly_closed_and_released)
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None

    @property
    def is_reconciled_failed_and_released(self) -> bool:
        try:
            return bool(self._native.is_reconciled_failed_and_released)
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None

    def accounting(self) -> SupervisorAccountingSnapshot:
        try:
            return _tuple_to_accounting(self._native.accounting())
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None

    def register_worker(self) -> WorkerHandle:
        try:
            return WorkerHandle(self._native.register_worker())
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None

    def register_cleanup_obligation(self) -> None:
        try:
            self._native.register_cleanup_obligation()
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None

    def begin_close(self, reason: TerminalReason = TerminalReason.NORMAL) -> bool:
        if not isinstance(reason, TerminalReason):
            raise TypeError(f"reason must be a TerminalReason, got {type(reason).__name__}")
        try:
            return bool(self._native.begin_close(reason.value))
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None

    def record_cleanup_result(self, outcome: CleanupOutcome) -> None:
        if not isinstance(outcome, CleanupOutcome):
            raise TypeError(f"outcome must be a CleanupOutcome, got {type(outcome).__name__}")
        try:
            self._native.record_cleanup_result(outcome.value)
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None

    def close(self, reason: TerminalReason = TerminalReason.NORMAL) -> TerminalOutcome:
        if not isinstance(reason, TerminalReason):
            raise TypeError(f"reason must be a TerminalReason, got {type(reason).__name__}")
        try:
            return _tuple_to_outcome(self._native.close(reason.value))
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None

    def __repr__(self) -> str:
        return repr(self._native)


class NativeConnectionSupervisor(_BaseNativeSupervisor):
    """Isolated experimental callback-free call-scoped ConnectionSupervisor."""

    __slots__ = ()

    def __init__(
        self,
        lease: NativeAdmissionLease,
        *,
        policy: LifecyclePolicy | None = None,
    ) -> None:
        if not isinstance(lease, NativeAdmissionLease):
            raise TypeError(f"lease must be a NativeAdmissionLease, got {type(lease).__name__}")
        effective_policy = LifecyclePolicy() if policy is None else policy
        if not isinstance(effective_policy, LifecyclePolicy):
            raise TypeError(
                f"policy must be a LifecyclePolicy or None, got {type(effective_policy).__name__}"
            )
        mod = _load_native_supervisor_module()
        try:
            native = mod._NativeConnectionSupervisor(
                lease._handle,
                effective_policy.startup_timeout,
                effective_policy.cleanup_timeout,
            )
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None
        super().__init__(native)

    @classmethod
    def _from_native(cls, native_supervisor: Any) -> NativeConnectionSupervisor:
        obj = cls.__new__(cls)
        _BaseNativeSupervisor.__init__(obj, native_supervisor)
        return obj


class NativePrincipalSupervisor(_BaseNativeSupervisor):
    """Isolated experimental callback-free principal-scoped ConnectionSupervisor."""

    __slots__ = ()

    def __init__(
        self,
        lease: NativePrincipalAdmissionLease,
        *,
        policy: LifecyclePolicy | None = None,
    ) -> None:
        if not isinstance(lease, NativePrincipalAdmissionLease):
            raise TypeError(
                f"lease must be a NativePrincipalAdmissionLease, got {type(lease).__name__}"
            )
        effective_policy = LifecyclePolicy() if policy is None else policy
        if not isinstance(effective_policy, LifecyclePolicy):
            raise TypeError(
                f"policy must be a LifecyclePolicy or None, got {type(effective_policy).__name__}"
            )
        mod = _load_native_supervisor_module()
        try:
            native = mod._NativePrincipalSupervisor(
                lease._handle,
                effective_policy.startup_timeout,
                effective_policy.cleanup_timeout,
            )
        except Exception as exc:
            raise _translate_native_supervisor_error(exc) from None
        super().__init__(native)

    @classmethod
    def _from_native(cls, native_supervisor: Any) -> NativePrincipalSupervisor:
        obj = cls.__new__(cls)
        _BaseNativeSupervisor.__init__(obj, native_supervisor)
        return obj


__all__ = [
    "EXPERIMENTAL_SUPERVISOR_CONTRACT_VERSION",
    "CleanupOutcome",
    "NativeConnectionSupervisor",
    "NativePrincipalSupervisor",
    "SupervisorAccountingSnapshot",
    "SupervisorBackendName",
    "TerminalOutcome",
    "TerminationConfirmation",
    "WorkerHandle",
]

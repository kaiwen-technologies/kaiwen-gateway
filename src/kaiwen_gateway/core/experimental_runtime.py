"""Integrated experimental native Gateway runtime (`GW2.10` / `WP-23`–`WP-30`).

Unifies ``FfiPilotDrainCoordinator`` (Admission + Supervisor + Drain + ADR-0014 bounded
failure accounting) and descriptor-only ``ModuleRegistry`` under a single authoritative
native owner with coarse-grained FFI operations that amortize Python<->Rust crossings:

- ``admit_and_start_call`` / ``admit_and_start_principal``: 1 FFI crossing instead of ``1 + W + C``.
- ``close_and_compact_call`` / ``close_and_compact_principal``: 1 FFI crossing instead of ``3 + C``.
- ``coherent_snapshot``: 1 FFI crossing instead of 7+ independent calls.

Pure Python ``kaiwen-gateway==0.1.0b2`` remains the default and authoritative runtime.
``backend="auto"`` is forbidden and silent fallback is never performed.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

from kaiwen_gateway.core.admission import AdmissionSnapshot
from kaiwen_gateway.core.backend import NativeBackendUnavailableError
from kaiwen_gateway.core.config import CoreConfig
from kaiwen_gateway.core.contracts import ModuleDescriptor
from kaiwen_gateway.core.draining import DrainPolicy, InstanceDrainState
from kaiwen_gateway.core.exceptions import (
    CoreConfigurationError,
    DuplicateModuleError,
    InvalidModuleDescriptorError,
    InvalidModuleIdError,
    ModuleRegistryStatePoisonedError,
    UnsupportedContractVersionError,
)
from kaiwen_gateway.core.experimental_draining import (
    CoreTelemetrySnapshot,
    HistoricalFailureSummary,
    NativeDrainReport,
    NativePendingDrain,
    ReadinessResult,
    _translate_native_drain_error,
    _tuple_to_drain_report,
    _tuple_to_telemetry,
)
from kaiwen_gateway.core.experimental_supervisor import (
    CleanupOutcome,
    NativeConnectionSupervisor,
    NativePrincipalSupervisor,
    TerminalOutcome,
    TerminationConfirmation,
    WorkerHandle,
    _tuple_to_outcome,
)
from kaiwen_gateway.core.identity import (
    VerifiedConnectionContext,
    VerifiedPrincipalContext,
)
from kaiwen_gateway.core.lifecycle import (
    ConnectionState,
    LifecyclePolicy,
    TerminalReason,
)

EXPERIMENTAL_RUNTIME_CONTRACT_VERSION = "0.1-experimental"
RuntimeBackendName = Literal["native"]


@dataclass(frozen=True, slots=True)
class CoherentRuntimeSnapshot:
    """Single-crossing coherent observability snapshot across all native subsystems."""

    readiness: ReadinessResult
    admission: AdmissionSnapshot
    telemetry: CoreTelemetrySnapshot
    module_count: int
    managed_connections: int
    retired_closed_connections: int
    failed_reconciled_retired_connections: int
    dropped_historical_failure_summaries: int


def _load_native_runtime_module() -> Any:
    try:
        import _kaiwen_gateway_native as native_mod  # type: ignore[import-not-found]
    except Exception as exc:
        raise NativeBackendUnavailableError(
            "Optional native companion package 'kaiwen-gateway-native' is not installed "
            "or failed to load."
        ) from exc

    contract = getattr(native_mod, "EXPERIMENTAL_RUNTIME_CONTRACT_VERSION", None)
    if contract != EXPERIMENTAL_RUNTIME_CONTRACT_VERSION:
        raise NativeBackendUnavailableError(
            "Installed native companion package does not match experimental runtime "
            f"contract version {EXPERIMENTAL_RUNTIME_CONTRACT_VERSION!r} (got {contract!r})."
        )
    return native_mod


def _translate_runtime_error(
    exc: Exception,
    *,
    connection_id: str = "",
    tenant_id: str = "",
    module_id: str = "",
) -> Exception:
    exc_type = type(exc).__name__
    args = exc.args
    if exc_type == "NativeValidationError" and len(args) >= 3:
        kind, _field, message = args[0], args[1], args[2]
        if kind == "InvalidModuleId":
            return InvalidModuleIdError(str(message))
        if kind == "InvalidModuleDescriptor":
            return InvalidModuleDescriptorError(str(message))
        if kind == "UnsupportedContractVersion":
            return UnsupportedContractVersionError(str(message), frozenset({"1.0"}))
        if kind == "ModuleRegistryStatePoisoned":
            return ModuleRegistryStatePoisonedError(str(message))
        if kind == "CoreError" and "already registered" in str(message).lower():
            return DuplicateModuleError(module_id or "unknown")
    return _translate_native_drain_error(exc, connection_id=connection_id, tenant_id=tenant_id)


class NativeGatewayRuntime:
    """Single authoritative experimental native runtime (Admission + Supervisor + Drain + Registry)."""

    __slots__ = ("_native",)

    def __init__(
        self,
        config: CoreConfig | None = None,
        *,
        max_concurrent_connections: int | None = None,
        max_connections_per_tenant: int | None = None,
        drain_policy: DrainPolicy | None = None,
        supervisor_policy: LifecyclePolicy | None = None,
    ) -> None:
        if config is not None:
            if not isinstance(config, CoreConfig):
                raise TypeError(
                    f"config must be a CoreConfig instance or None, got {type(config).__name__}"
                )
            if max_concurrent_connections is not None or max_connections_per_tenant is not None:
                raise CoreConfigurationError(
                    "Cannot specify explicit capacity overrides when a CoreConfig is provided."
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

        effective_drain = DrainPolicy() if drain_policy is None else drain_policy
        if not isinstance(effective_drain, DrainPolicy):
            raise TypeError(
                f"drain_policy must be a DrainPolicy or None, got {type(effective_drain).__name__}"
            )
        effective_sup = LifecyclePolicy() if supervisor_policy is None else supervisor_policy
        if not isinstance(effective_sup, LifecyclePolicy):
            raise TypeError(
                "supervisor_policy must be a LifecyclePolicy or None, "
                f"got {type(effective_sup).__name__}"
            )

        mod = _load_native_runtime_module()
        try:
            self._native = mod._NativeGatewayRuntime(
                max_global,
                max_tenant,
                effective_drain.grace_period,
                effective_drain.force_close_timeout,
                effective_sup.startup_timeout,
                effective_sup.cleanup_timeout,
            )
        except Exception as exc:
            raise _translate_runtime_error(exc) from None

    @property
    def backend_name(self) -> Literal["native"]:
        return "native"

    @property
    def state(self) -> InstanceDrainState:
        try:
            return InstanceDrainState(str(self._native.state))
        except Exception as exc:
            raise _translate_runtime_error(exc) from None

    def register_module(self, descriptor: ModuleDescriptor) -> None:
        if not isinstance(descriptor, ModuleDescriptor):
            raise TypeError(
                f"descriptor must be a ModuleDescriptor, got {type(descriptor).__name__}"
            )
        try:
            self._native.register_module(
                descriptor.module_id,
                descriptor.contract_version,
                descriptor.description,
            )
        except Exception as exc:
            raise _translate_runtime_error(exc, module_id=descriptor.module_id) from None

    def module_ids(self) -> tuple[str, ...]:
        try:
            return tuple(str(mid) for mid in self._native.module_ids())
        except Exception as exc:
            raise _translate_runtime_error(exc) from None

    def admit_and_start_call(
        self,
        context: VerifiedConnectionContext,
        *,
        worker_count: int = 0,
        cleanup_obligations: int = 0,
        supervisor_policy: LifecyclePolicy | None = None,
    ) -> tuple[NativeConnectionSupervisor, tuple[WorkerHandle, ...]]:
        if not isinstance(context, VerifiedConnectionContext):
            raise TypeError(
                f"context must be a VerifiedConnectionContext, got {type(context).__name__}"
            )
        if supervisor_policy is not None and not isinstance(supervisor_policy, LifecyclePolicy):
            raise TypeError(
                "supervisor_policy must be a LifecyclePolicy or None, "
                f"got {type(supervisor_policy).__name__}"
            )
        st = None if supervisor_policy is None else supervisor_policy.startup_timeout
        ct = None if supervisor_policy is None else supervisor_policy.cleanup_timeout
        try:
            native_sup, native_workers = self._native.admit_and_start_call(
                context.connection_id,
                context.tenant_id,
                worker_count,
                cleanup_obligations,
                st,
                ct,
            )
        except Exception as exc:
            raise _translate_runtime_error(
                exc, connection_id=context.connection_id, tenant_id=context.tenant_id
            ) from None
        return (
            NativeConnectionSupervisor._from_native(native_sup),
            tuple(WorkerHandle(w) for w in native_workers),
        )

    def admit_and_start_principal(
        self,
        context: VerifiedPrincipalContext,
        *,
        worker_count: int = 0,
        cleanup_obligations: int = 0,
        supervisor_policy: LifecyclePolicy | None = None,
    ) -> tuple[NativePrincipalSupervisor, tuple[WorkerHandle, ...]]:
        if not isinstance(context, VerifiedPrincipalContext):
            raise TypeError(
                f"context must be a VerifiedPrincipalContext, got {type(context).__name__}"
            )
        if supervisor_policy is not None and not isinstance(supervisor_policy, LifecyclePolicy):
            raise TypeError(
                "supervisor_policy must be a LifecyclePolicy or None, "
                f"got {type(supervisor_policy).__name__}"
            )
        st = None if supervisor_policy is None else supervisor_policy.startup_timeout
        ct = None if supervisor_policy is None else supervisor_policy.cleanup_timeout
        try:
            native_sup, native_workers = self._native.admit_and_start_principal(
                context.connection_id,
                context.tenant_id,
                worker_count,
                cleanup_obligations,
                st,
                ct,
            )
        except Exception as exc:
            raise _translate_runtime_error(
                exc, connection_id=context.connection_id, tenant_id=context.tenant_id
            ) from None
        return (
            NativePrincipalSupervisor._from_native(native_sup),
            tuple(WorkerHandle(w) for w in native_workers),
        )

    @staticmethod
    def _validate_cleanup_outcomes(
        cleanup_outcomes: Sequence[CleanupOutcome] | None,
    ) -> list[str] | None:
        if cleanup_outcomes is None:
            return None
        if isinstance(cleanup_outcomes, (str, bytes, bytearray)):
            raise TypeError("cleanup_outcomes must be a sequence of CleanupOutcome, not str/bytes")
        if len(cleanup_outcomes) > 64:
            raise CoreConfigurationError(
                "cleanup_outcomes length exceeds maximum of 64",
                field_name="cleanup_outcomes",
            )
        validated: list[str] = []
        for co in cleanup_outcomes:
            if not isinstance(co, CleanupOutcome):
                raise TypeError(
                    f"cleanup_outcomes items must be CleanupOutcome, got {type(co).__name__}"
                )
            validated.append(co.value)
        return validated

    def close_and_compact_call(
        self,
        supervisor: NativeConnectionSupervisor,
        reason: TerminalReason = TerminalReason.NORMAL,
        *,
        cleanup_outcomes: Sequence[CleanupOutcome] | None = None,
    ) -> tuple[TerminalOutcome, bool]:
        if not isinstance(supervisor, NativeConnectionSupervisor):
            raise TypeError(
                f"supervisor must be a NativeConnectionSupervisor, got {type(supervisor).__name__}"
            )
        if not isinstance(reason, TerminalReason):
            raise TypeError(f"reason must be a TerminalReason, got {type(reason).__name__}")
        raw_cleanups = self._validate_cleanup_outcomes(cleanup_outcomes)
        try:
            raw_outcome, compacted = self._native.close_and_compact_call(
                supervisor._native, reason.value, raw_cleanups
            )
        except Exception as exc:
            raise _translate_runtime_error(exc) from None
        return (_tuple_to_outcome(raw_outcome), bool(compacted))

    def close_and_compact_principal(
        self,
        supervisor: NativePrincipalSupervisor,
        reason: TerminalReason = TerminalReason.NORMAL,
        *,
        cleanup_outcomes: Sequence[CleanupOutcome] | None = None,
    ) -> tuple[TerminalOutcome, bool]:
        if not isinstance(supervisor, NativePrincipalSupervisor):
            raise TypeError(
                f"supervisor must be a NativePrincipalSupervisor, got {type(supervisor).__name__}"
            )
        if not isinstance(reason, TerminalReason):
            raise TypeError(f"reason must be a TerminalReason, got {type(reason).__name__}")
        raw_cleanups = self._validate_cleanup_outcomes(cleanup_outcomes)
        try:
            raw_outcome, compacted = self._native.close_and_compact_principal(
                supervisor._native, reason.value, raw_cleanups
            )
        except Exception as exc:
            raise _translate_runtime_error(exc) from None
        return (_tuple_to_outcome(raw_outcome), bool(compacted))

    def prune_reconciled_connections(self) -> int:
        try:
            return int(self._native.prune_reconciled_connections())
        except Exception as exc:
            raise _translate_runtime_error(exc) from None

    def coherent_snapshot(self) -> CoherentRuntimeSnapshot:
        try:
            raw_ready, raw_adm, raw_tel, counts = self._native.coherent_snapshot()
        except Exception as exc:
            raise _translate_runtime_error(exc) from None
        ready, ready_reason = raw_ready
        active, avail, max_g, max_t, tenants = raw_adm
        mod_cnt, managed, retired, failed_ret, dropped = counts
        return CoherentRuntimeSnapshot(
            readiness=ReadinessResult(
                ready=bool(ready), reason=None if ready_reason is None else str(ready_reason)
            ),
            admission=AdmissionSnapshot(
                active_connections=int(active),
                available_capacity=int(avail),
                max_concurrent_connections=int(max_g),
                max_connections_per_tenant=int(max_t),
                active_tenants=int(tenants),
            ),
            telemetry=_tuple_to_telemetry(raw_tel),
            module_count=int(mod_cnt),
            managed_connections=int(managed),
            retired_closed_connections=int(retired),
            failed_reconciled_retired_connections=int(failed_ret),
            dropped_historical_failure_summaries=int(dropped),
        )

    def coherent_snapshot_fast(self) -> Any:
        """Return an owned, immutable frozen native snapshot (`_NativeCoherentSnapshot`).

        Avoids nested Python dataclass reconstruction on hot observability paths while
        preserving full snapshot immutability, survival after runtime drain/destruction,
        structural equality, and secret-safe ``__repr__``.
        """
        try:
            return self._native.coherent_snapshot_fast()
        except Exception as exc:
            raise _translate_runtime_error(exc) from None

    def historical_failure_summaries(self) -> tuple[HistoricalFailureSummary, ...]:
        try:
            items = self._native.historical_failure_summaries()
            return tuple(
                HistoricalFailureSummary(
                    state=ConnectionState(str(st)),
                    reason=TerminalReason(str(rsn)),
                    confirmation=TerminationConfirmation(str(conf)),
                )
                for st, rsn, conf in items
            )
        except Exception as exc:
            raise _translate_runtime_error(exc) from None

    def begin_drain(self, policy: DrainPolicy | None = None) -> NativePendingDrain:
        if policy is not None and not isinstance(policy, DrainPolicy):
            raise TypeError(f"policy must be a DrainPolicy or None, got {type(policy).__name__}")
        gp = None if policy is None else policy.grace_period
        fc = None if policy is None else policy.force_close_timeout
        try:
            return NativePendingDrain(self._native.begin_drain(gp, fc))
        except Exception as exc:
            raise _translate_runtime_error(exc) from None

    def drain(self, policy: DrainPolicy | None = None) -> NativeDrainReport:
        if policy is not None and not isinstance(policy, DrainPolicy):
            raise TypeError(f"policy must be a DrainPolicy or None, got {type(policy).__name__}")
        gp = None if policy is None else policy.grace_period
        fc = None if policy is None else policy.force_close_timeout
        try:
            return _tuple_to_drain_report(self._native.drain(gp, fc))
        except Exception as exc:
            raise _translate_runtime_error(exc) from None

    def __repr__(self) -> str:
        return repr(self._native)


__all__ = [
    "EXPERIMENTAL_RUNTIME_CONTRACT_VERSION",
    "CoherentRuntimeSnapshot",
    "NativeGatewayRuntime",
    "RuntimeBackendName",
]

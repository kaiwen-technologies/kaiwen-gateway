"""Isolated experimental stateful InstanceDrainCoordinator facade backed by `kaiwen-core` (`GW2.9`).

This module is strictly opt-in and does NOT modify the authoritative pure-Python
``kaiwen_gateway.core.draining`` or live Gateway ASGI/WebSocket ingress paths:

- Callback-free: zero Python callbacks are registered in Rust and zero ``Py<PyAny>``
  references are stored across the FFI boundary.
- Preserves Gates E, F, and G plus ADR-0014 bounded historical failure accounting.
- Two-stage ``begin_drain()`` / ``PendingDrain.finish()`` and ``drain()`` release the GIL
  via ``py.detach(...)`` during blocking waits.
- All ``__repr__`` outputs are non-blocking and secret-safe (zero identity labels).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from kaiwen_gateway.core.admission import AdmissionSnapshot
from kaiwen_gateway.core.backend import NativeBackendUnavailableError
from kaiwen_gateway.core.config import CoreConfig
from kaiwen_gateway.core.draining import DrainPolicy, InstanceDrainState
from kaiwen_gateway.core.exceptions import (
    AdmissionStatePoisonedError,
    ConnectionLifecycleError,
    CoreConfigurationError,
    DrainError,
    DuplicateConnectionAdmissionError,
    GlobalCapacityExceededError,
    InstanceDrainingError,
    InvalidConnectionTransitionError,
    InvalidDrainTransitionError,
    InvalidIdentityError,
    InvalidLeaseError,
    TenantCapacityExceededError,
)
from kaiwen_gateway.core.experimental_supervisor import (
    NativeConnectionSupervisor,
    NativePrincipalSupervisor,
    TerminationConfirmation,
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

EXPERIMENTAL_DRAIN_CONTRACT_VERSION = "0.1-experimental"
DrainBackendName = Literal["native"]


@dataclass(frozen=True, slots=True)
class NativeDrainReport:
    """Immutable, secret-safe summary of a completed native instance drain (ADR-0014 aware)."""

    initial_connections: int
    graceful_completions: int
    force_closed: int
    failed_outcomes: int
    unresolved_connections: int
    failed_reconciled_before_drain: int
    active_leases_remaining: int
    quarantined_leases_remaining: int
    deadline_exceeded: bool
    duration_seconds: float
    final_state: InstanceDrainState


@dataclass(frozen=True, slots=True)
class HistoricalFailureSummary:
    """Secret-safe Tier 3 summary of a compacted ``Failed/ConfirmedClean`` supervisor."""

    state: ConnectionState
    reason: TerminalReason
    confirmation: TerminationConfirmation


@dataclass(frozen=True, slots=True)
class TerminalOutcomeEntry:
    """Bounded-cardinality terminal outcome count entry (G17)."""

    state: ConnectionState
    reason: TerminalReason
    confirmation: TerminationConfirmation
    count: int


@dataclass(frozen=True, slots=True)
class ReadinessResult:
    """Process-local readiness status evaluated strictly from measured Core state."""

    ready: bool
    reason: str | None


@dataclass(frozen=True, slots=True)
class CoreTelemetrySnapshot:
    """Bounded-cardinality Core telemetry snapshot (G17 + ADR-0014)."""

    admissions_accepted: int
    admissions_rejected_global: int
    admissions_rejected_tenant: int
    admissions_rejected_duplicate: int
    admissions_rejected_draining: int
    admissions_rejected_other: int
    active_connections: int
    available_capacity: int
    max_concurrent_connections: int
    active_tenants: int
    quarantined_connections: int
    managed_supervisors: int
    unresolved_connections: int
    closed_total: int
    failed_total: int
    rejected_total: int
    confirmed_clean_total: int
    unverified_termination_total: int
    quarantined_recovered_total: int
    managed_isolation_recovered_total: int
    failed_reconciled_retired_total: int
    dropped_historical_failure_summaries: int
    drain_state: InstanceDrainState
    terminal_outcomes: tuple[TerminalOutcomeEntry, ...]


def _load_native_draining_module() -> Any:
    try:
        import _kaiwen_gateway_native as native_mod  # type: ignore[import-not-found]
    except Exception as exc:
        raise NativeBackendUnavailableError(
            "Optional native companion package 'kaiwen-gateway-native' is not installed "
            "or failed to load."
        ) from exc

    contract = getattr(native_mod, "EXPERIMENTAL_DRAIN_CONTRACT_VERSION", None)
    if contract != EXPERIMENTAL_DRAIN_CONTRACT_VERSION:
        raise NativeBackendUnavailableError(
            "Installed native companion package does not match experimental drain "
            f"contract version {EXPERIMENTAL_DRAIN_CONTRACT_VERSION!r} (got {contract!r})."
        )
    return native_mod


def _translate_native_drain_error(
    exc: Exception,
    *,
    connection_id: str = "",
    tenant_id: str = "",
) -> Exception:
    exc_type = type(exc).__name__
    args = exc.args
    if exc_type == "NativeValidationError" and len(args) >= 3:
        kind, field_name, message = args[0], args[1], args[2]
        if kind == "Configuration":
            return CoreConfigurationError(str(message), field_name=field_name)
        if kind == "InvalidIdentity":
            return InvalidIdentityError(
                field_name=str(field_name or "identity"), reason=str(message)
            )
        return ValueError(str(message))
    if exc_type == "NativeAdmissionError" and len(args) >= 2:
        kind, detail = args[0], args[1]
        if kind == "DuplicateConnectionAdmission":
            return DuplicateConnectionAdmissionError(connection_id)
        if kind == "GlobalCapacityExceeded" and isinstance(detail, tuple) and len(detail) == 2:
            return GlobalCapacityExceededError(limit=int(detail[0]), current=int(detail[1]))
        if kind == "TenantCapacityExceeded" and isinstance(detail, tuple) and len(detail) == 2:
            return TenantCapacityExceededError(
                tenant_id=tenant_id, limit=int(detail[0]), current=int(detail[1])
            )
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
    if exc_type == "NativeDrainError" and len(args) >= 2:
        kind, detail = args[0], args[1]
        if kind == "DrainFailed":
            return DrainError(str(detail))
        if kind == "InvalidDrainTransition" and isinstance(detail, tuple) and len(detail) == 2:
            return InvalidDrainTransitionError(str(detail[0]), str(detail[1]))
        if kind == "InstanceDraining":
            return InstanceDrainingError()
    return exc


def _tuple_to_drain_report(raw: tuple[Any, ...]) -> NativeDrainReport:
    return NativeDrainReport(
        initial_connections=int(raw[0]),
        graceful_completions=int(raw[1]),
        force_closed=int(raw[2]),
        failed_outcomes=int(raw[3]),
        unresolved_connections=int(raw[4]),
        failed_reconciled_before_drain=int(raw[5]),
        active_leases_remaining=int(raw[6]),
        quarantined_leases_remaining=int(raw[7]),
        deadline_exceeded=bool(raw[8]),
        duration_seconds=float(raw[9]),
        final_state=InstanceDrainState(str(raw[10])),
    )


def _tuple_to_telemetry(raw: tuple[Any, ...]) -> CoreTelemetrySnapshot:
    adm, live, term, drain_state, outcomes = raw
    return CoreTelemetrySnapshot(
        admissions_accepted=int(adm[0]),
        admissions_rejected_global=int(adm[1]),
        admissions_rejected_tenant=int(adm[2]),
        admissions_rejected_duplicate=int(adm[3]),
        admissions_rejected_draining=int(adm[4]),
        admissions_rejected_other=int(adm[5]),
        active_connections=int(live[0]),
        available_capacity=int(live[1]),
        max_concurrent_connections=int(live[2]),
        active_tenants=int(live[3]),
        quarantined_connections=int(live[4]),
        managed_supervisors=int(live[5]),
        unresolved_connections=int(live[6]),
        closed_total=int(term[0]),
        failed_total=int(term[1]),
        rejected_total=int(term[2]),
        confirmed_clean_total=int(term[3]),
        unverified_termination_total=int(term[4]),
        quarantined_recovered_total=int(term[5]),
        managed_isolation_recovered_total=int(term[6]),
        failed_reconciled_retired_total=int(term[7]),
        dropped_historical_failure_summaries=int(term[8]),
        drain_state=InstanceDrainState(str(drain_state)),
        terminal_outcomes=tuple(
            TerminalOutcomeEntry(
                state=ConnectionState(str(st)),
                reason=TerminalReason(str(rsn)),
                confirmation=TerminationConfirmation(str(conf)),
                count=int(cnt),
            )
            for st, rsn, conf, cnt in outcomes
        ),
    )


class NativePendingDrain:
    """Two-stage pending drain handle returned by ``NativeDrainCoordinator.begin_drain()``."""

    __slots__ = ("_native",)

    def __init__(self, native_pending: Any) -> None:
        self._native = native_pending

    @property
    def is_consumed(self) -> bool:
        return bool(self._native.is_consumed)

    def finish(self) -> NativeDrainReport:
        """Execute blocking Phase 1/2 drain to completion (GIL detached during waits)."""
        try:
            return _tuple_to_drain_report(self._native.finish())
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    def __repr__(self) -> str:
        return repr(self._native)


class NativeDrainCoordinator:
    """Isolated experimental callback-free InstanceDrainCoordinator backed by `kaiwen-core`."""

    __slots__ = ("_native",)

    def __init__(
        self,
        config: CoreConfig | None = None,
        *,
        max_concurrent_connections: int | None = None,
        max_connections_per_tenant: int | None = None,
        policy: DrainPolicy | None = None,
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

        effective_policy = DrainPolicy() if policy is None else policy
        if not isinstance(effective_policy, DrainPolicy):
            raise TypeError(
                f"policy must be a DrainPolicy or None, got {type(effective_policy).__name__}"
            )
        effective_sup_policy = LifecyclePolicy() if supervisor_policy is None else supervisor_policy
        if not isinstance(effective_sup_policy, LifecyclePolicy):
            raise TypeError(
                "supervisor_policy must be a LifecyclePolicy or None, "
                f"got {type(effective_sup_policy).__name__}"
            )

        mod = _load_native_draining_module()
        try:
            self._native = mod._NativeDrainCoordinator(
                max_global,
                max_tenant,
                effective_policy.grace_period,
                effective_policy.force_close_timeout,
                effective_sup_policy.startup_timeout,
                effective_sup_policy.cleanup_timeout,
            )
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    @property
    def backend_name(self) -> Literal["native"]:
        return "native"

    def admit_call(
        self,
        context: VerifiedConnectionContext,
        *,
        supervisor_policy: LifecyclePolicy | None = None,
    ) -> NativeConnectionSupervisor:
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
            native_sup = self._native.admit_call(context.connection_id, context.tenant_id, st, ct)
        except Exception as exc:
            raise _translate_native_drain_error(
                exc, connection_id=context.connection_id, tenant_id=context.tenant_id
            ) from None
        return NativeConnectionSupervisor._from_native(native_sup)

    def admit_principal(
        self,
        context: VerifiedPrincipalContext,
        *,
        supervisor_policy: LifecyclePolicy | None = None,
    ) -> NativePrincipalSupervisor:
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
            native_sup = self._native.admit_principal(
                context.connection_id, context.tenant_id, st, ct
            )
        except Exception as exc:
            raise _translate_native_drain_error(
                exc, connection_id=context.connection_id, tenant_id=context.tenant_id
            ) from None
        return NativePrincipalSupervisor._from_native(native_sup)

    def retire_closed_connection(self, supervisor: NativeConnectionSupervisor) -> bool:
        if not isinstance(supervisor, NativeConnectionSupervisor):
            raise TypeError(
                f"supervisor must be a NativeConnectionSupervisor, got {type(supervisor).__name__}"
            )
        try:
            return bool(self._native.retire_closed_connection(supervisor._native))
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    def retire_closed_principal_connection(self, supervisor: NativePrincipalSupervisor) -> bool:
        if not isinstance(supervisor, NativePrincipalSupervisor):
            raise TypeError(
                f"supervisor must be a NativePrincipalSupervisor, got {type(supervisor).__name__}"
            )
        try:
            return bool(self._native.retire_closed_principal_connection(supervisor._native))
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    def retire_reconciled_connection(self, supervisor: NativeConnectionSupervisor) -> bool:
        if not isinstance(supervisor, NativeConnectionSupervisor):
            raise TypeError(
                f"supervisor must be a NativeConnectionSupervisor, got {type(supervisor).__name__}"
            )
        try:
            return bool(self._native.retire_reconciled_connection(supervisor._native))
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    def retire_reconciled_principal_connection(self, supervisor: NativePrincipalSupervisor) -> bool:
        if not isinstance(supervisor, NativePrincipalSupervisor):
            raise TypeError(
                f"supervisor must be a NativePrincipalSupervisor, got {type(supervisor).__name__}"
            )
        try:
            return bool(self._native.retire_reconciled_principal_connection(supervisor._native))
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    def prune_closed_connections(self) -> int:
        try:
            return int(self._native.prune_closed_connections())
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    def prune_reconciled_connections(self) -> int:
        try:
            return int(self._native.prune_reconciled_connections())
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    def begin_drain(self, policy: DrainPolicy | None = None) -> NativePendingDrain:
        if policy is not None and not isinstance(policy, DrainPolicy):
            raise TypeError(f"policy must be a DrainPolicy or None, got {type(policy).__name__}")
        gp = None if policy is None else policy.grace_period
        fc = None if policy is None else policy.force_close_timeout
        try:
            return NativePendingDrain(self._native.begin_drain(gp, fc))
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    def drain(self, policy: DrainPolicy | None = None) -> NativeDrainReport:
        if policy is not None and not isinstance(policy, DrainPolicy):
            raise TypeError(f"policy must be a DrainPolicy or None, got {type(policy).__name__}")
        gp = None if policy is None else policy.grace_period
        fc = None if policy is None else policy.force_close_timeout
        try:
            return _tuple_to_drain_report(self._native.drain(gp, fc))
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    def wait_stopped(self) -> NativeDrainReport:
        try:
            return _tuple_to_drain_report(self._native.wait_stopped())
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    def wait_stopped_timeout(self, timeout: float) -> NativeDrainReport | None:
        try:
            raw = self._native.wait_stopped_timeout(timeout)
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None
        return None if raw is None else _tuple_to_drain_report(raw)

    @property
    def state(self) -> InstanceDrainState:
        try:
            return InstanceDrainState(str(self._native.state))
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    def readiness(self) -> ReadinessResult:
        try:
            ready, reason = self._native.readiness()
            return ReadinessResult(
                ready=bool(ready), reason=None if reason is None else str(reason)
            )
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    @property
    def report(self) -> NativeDrainReport | None:
        try:
            raw = self._native.report
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None
        return None if raw is None else _tuple_to_drain_report(raw)

    def admission_snapshot(self) -> AdmissionSnapshot:
        try:
            active, avail, max_g, max_t, tenants = self._native.admission_snapshot()
            return AdmissionSnapshot(
                active_connections=int(active),
                available_capacity=int(avail),
                max_concurrent_connections=int(max_g),
                max_connections_per_tenant=int(max_t),
                active_tenants=int(tenants),
            )
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    def telemetry_snapshot(self) -> CoreTelemetrySnapshot:
        try:
            return _tuple_to_telemetry(self._native.telemetry_snapshot())
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    @property
    def managed_connection_count(self) -> int:
        try:
            return int(self._native.managed_connection_count)
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    @property
    def retired_connection_count(self) -> int:
        try:
            return int(self._native.retired_connection_count)
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    @property
    def failed_reconciled_retired_count(self) -> int:
        try:
            return int(self._native.failed_reconciled_retired_count)
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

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
            raise _translate_native_drain_error(exc) from None

    @property
    def dropped_historical_failure_summaries(self) -> int:
        try:
            return int(self._native.dropped_historical_failure_summaries)
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    @property
    def current_unresolved_connections(self) -> int:
        try:
            return int(self._native.current_unresolved_connections)
        except Exception as exc:
            raise _translate_native_drain_error(exc) from None

    def __repr__(self) -> str:
        return repr(self._native)


__all__ = [
    "EXPERIMENTAL_DRAIN_CONTRACT_VERSION",
    "CoreTelemetrySnapshot",
    "DrainBackendName",
    "HistoricalFailureSummary",
    "NativeDrainCoordinator",
    "NativeDrainReport",
    "NativePendingDrain",
    "ReadinessResult",
    "TerminalOutcomeEntry",
]

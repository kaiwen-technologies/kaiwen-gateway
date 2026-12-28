"""Isolated experimental single-owner native Gateway composition (`WP-20`–`WP-23`).

Strictly opt-in and completely separate from the authoritative pure-Python
``create_gateway_app()``, ``gateway_lifespan()``, and ``GatewayCore``:
- Single authoritative owner: creates and exclusively owns one ``NativeGatewayRuntime``
  (no split-brain Python admission/drain controllers).
- Immutable backend selection (``backend="native"`` only; ``"auto"`` and silent fallback
  to Python are strictly forbidden).
- Fail-closed authority boundary: rejects any unsupported / Python-only capability
  (live ASGI ingress, executable ``GatewayModule`` hooks, ``EventsModule``,
  ``NotificationsModule``, ``/ws/synthetic-media/v1``, production auth/provider ports)
  before allocating any native resources.
- Safe partial-initialization rollback: if descriptor registration fails mid-init, drains
  and discards the newly allocated native runtime before propagating the original error.
- Deterministic, idempotent ``shutdown()`` preserving ADR-0014 Option A failure honesty.
"""

from __future__ import annotations

import itertools
import uuid
from collections.abc import Iterable, Mapping, Sequence
from enum import StrEnum
from types import TracebackType
from typing import Any, Final, Literal

from kaiwen_gateway.core.backend import (
    CAPABILITY_AI_PROVIDER_ADAPTERS,
    CAPABILITY_EVENTS_INGRESS,
    CAPABILITY_EXECUTABLE_MODULE_LIFECYCLE,
    CAPABILITY_NOTIFICATIONS,
    CAPABILITY_PRODUCTION_AUTH_PORTS,
    CAPABILITY_SYNTHETIC_MEDIA_INGRESS,
    CAPABILITY_SYNTHETIC_WS_INGRESS,
)
from kaiwen_gateway.core.config import (
    EVENTS_INGRESS_MODE_DISABLED,
    INGRESS_MODE_DISABLED,
    CoreConfig,
    validate_core_config,
)
from kaiwen_gateway.core.contracts import ModuleDescriptor
from kaiwen_gateway.core.draining import DrainPolicy, InstanceDrainState
from kaiwen_gateway.core.exceptions import (
    CoreConfigurationError,
    CoreError,
    DuplicateModuleError,
)
from kaiwen_gateway.core.experimental_draining import (
    HistoricalFailureSummary,
    NativeDrainReport,
)
from kaiwen_gateway.core.experimental_runtime import (
    CoherentRuntimeSnapshot,
    NativeGatewayRuntime,
)
from kaiwen_gateway.core.experimental_supervisor import (
    CleanupOutcome,
    NativeConnectionSupervisor,
    NativePrincipalSupervisor,
    TerminalOutcome,
    WorkerHandle,
)
from kaiwen_gateway.core.identity import (
    VerifiedConnectionContext,
    VerifiedPrincipalContext,
)
from kaiwen_gateway.core.lifecycle import LifecyclePolicy, TerminalReason

MAX_COMPOSED_MODULES: Final[int] = 64


class ExperimentalCompositionState(StrEnum):
    """Lifecycle states of an isolated ``ExperimentalNativeGatewayComposition``."""

    INITIALIZED = "initialized"
    DRAINING = "draining"
    STOPPED = "stopped"
    FAILED = "failed"


class UnsupportedNativeCapabilityError(CoreConfigurationError):
    """Raised fail-closed when an experimental native composition requests an unsupported capability."""

    def __init__(
        self,
        message: str,
        *,
        capability: str,
        field_name: str | None = None,
    ) -> None:
        self.capability: str = capability
        super().__init__(message, field_name=field_name)


class ExperimentalCompositionError(CoreError):
    """Raised for invalid lifecycle operations or non-clean shutdown of experimental composition."""


def _validate_descriptors(descriptors: Iterable[ModuleDescriptor]) -> tuple[ModuleDescriptor, ...]:
    if isinstance(descriptors, (str, bytes, bytearray, Mapping)):
        raise CoreConfigurationError(
            "module_descriptors must be an iterable of ModuleDescriptor instances",
            field_name="module_descriptors",
        )
    bounded = list(itertools.islice(descriptors, MAX_COMPOSED_MODULES + 1))
    if len(bounded) > MAX_COMPOSED_MODULES:
        raise CoreConfigurationError(
            f"module_descriptors exceeds maximum of {MAX_COMPOSED_MODULES} entries",
            field_name="module_descriptors",
        )
    seen: set[str] = set()
    for desc in bounded:
        if not isinstance(desc, ModuleDescriptor):
            raise TypeError(
                f"module_descriptors items must be ModuleDescriptor, got {type(desc).__name__}"
            )
        if desc.module_id in seen:
            raise DuplicateModuleError(desc.module_id)
        seen.add(desc.module_id)
    return tuple(bounded)


class ExperimentalNativeGatewayComposition:
    """Single-owner experimental native Gateway composition root (`WP-20`–`WP-22`)."""

    __slots__ = (
        "_instance_id",
        "_backend",
        "_config",
        "_drain_policy",
        "_supervisor_policy",
        "_runtime",
        "_state",
        "_drain_report",
        "_shutdown_error",
    )

    def __init__(
        self,
        config: CoreConfig | None = None,
        *,
        backend: Literal["native"] = "native",
        module_descriptors: Iterable[ModuleDescriptor] = (),
        drain_policy: DrainPolicy | None = None,
        supervisor_policy: LifecyclePolicy | None = None,
        # Explicit fail-closed guards for Python-only / unsupported capabilities (WP-21):
        modules: object = None,
        authenticator: object = None,
        authorizer: object = None,
        synthetic_auth_bridge: object = None,
        enable_synthetic_media: bool = False,
        ai_media_port_factory: object = None,
        enable_events: bool = False,
        enable_notifications: bool = False,
    ) -> None:
        # 1. Immutable explicit opt-in backend validation (no "auto", no silent fallback).
        if backend != "native":
            raise CoreConfigurationError(
                f"ExperimentalNativeGatewayComposition requires backend='native', got {backend!r}",
                field_name="backend",
            )

        # 2. Fail-closed upfront capability validation BEFORE any native allocation.
        if modules is not None:
            raise UnsupportedNativeCapabilityError(
                "Executable GatewayModule lifecycle hooks are Python-only; "
                "use module_descriptors for descriptor-only registration.",
                capability=CAPABILITY_EXECUTABLE_MODULE_LIFECYCLE,
                field_name="modules",
            )
        if authenticator is not None or authorizer is not None:
            raise UnsupportedNativeCapabilityError(
                "Production ProviderAuthenticatorPort / CallAuthorizationPort are Python-only "
                "and are not executed across the experimental FFI boundary.",
                capability=CAPABILITY_PRODUCTION_AUTH_PORTS,
                field_name="authenticator" if authenticator is not None else "authorizer",
            )
        if synthetic_auth_bridge is not None:
            raise UnsupportedNativeCapabilityError(
                "Live synthetic WebSocket auth bridge is not hosted inside the FFI composition.",
                capability=CAPABILITY_SYNTHETIC_WS_INGRESS,
                field_name="synthetic_auth_bridge",
            )
        if enable_synthetic_media or ai_media_port_factory is not None:
            raise UnsupportedNativeCapabilityError(
                "Synthetic media ingress and AI provider adapters are Python-only.",
                capability=(
                    CAPABILITY_AI_PROVIDER_ADAPTERS
                    if ai_media_port_factory is not None
                    else CAPABILITY_SYNTHETIC_MEDIA_INGRESS
                ),
                field_name="ai_media_port_factory"
                if ai_media_port_factory is not None
                else "enable_synthetic_media",
            )
        if enable_events:
            raise UnsupportedNativeCapabilityError(
                "EventsModule and /ws/events/v1 ingress are Python-only.",
                capability=CAPABILITY_EVENTS_INGRESS,
                field_name="enable_events",
            )
        if enable_notifications:
            raise UnsupportedNativeCapabilityError(
                "NotificationsModule is Python-only.",
                capability=CAPABILITY_NOTIFICATIONS,
                field_name="enable_notifications",
            )

        effective_config = CoreConfig() if config is None else validate_core_config(config)
        if effective_config.ingress_mode != INGRESS_MODE_DISABLED:
            raise UnsupportedNativeCapabilityError(
                "Experimental native composition requires ingress_mode='disabled'.",
                capability=CAPABILITY_SYNTHETIC_WS_INGRESS,
                field_name="ingress_mode",
            )
        if effective_config.events_ingress_mode != EVENTS_INGRESS_MODE_DISABLED:
            raise UnsupportedNativeCapabilityError(
                "Experimental native composition requires events_ingress_mode='disabled'.",
                capability=CAPABILITY_EVENTS_INGRESS,
                field_name="events_ingress_mode",
            )

        effective_drain = DrainPolicy() if drain_policy is None else drain_policy
        if not isinstance(effective_drain, DrainPolicy):
            raise TypeError(
                f"drain_policy must be a DrainPolicy or None, got {type(drain_policy).__name__}"
            )
        effective_sup = LifecyclePolicy() if supervisor_policy is None else supervisor_policy
        if not isinstance(effective_sup, LifecyclePolicy):
            raise TypeError(
                "supervisor_policy must be a LifecyclePolicy or None, "
                f"got {type(supervisor_policy).__name__}"
            )
        validated_descriptors = _validate_descriptors(module_descriptors)

        # 3. Single-owner native allocation with deterministic partial-init rollback (WP-20/23).
        runtime = NativeGatewayRuntime(
            config=effective_config,
            drain_policy=effective_drain,
            supervisor_policy=effective_sup,
        )
        try:
            for desc in validated_descriptors:
                runtime.register_module(desc)
        except Exception:
            try:
                runtime.drain(DrainPolicy(grace_period=0.0, force_close_timeout=0.05))
            except Exception:
                pass
            raise

        self._instance_id: str = uuid.uuid4().hex[:12]
        self._backend: Literal["native"] = "native"
        self._config: CoreConfig = effective_config
        self._drain_policy: DrainPolicy = effective_drain
        self._supervisor_policy: LifecyclePolicy = effective_sup
        self._runtime: NativeGatewayRuntime = runtime
        self._state: ExperimentalCompositionState = ExperimentalCompositionState.INITIALIZED
        self._drain_report: NativeDrainReport | None = None
        self._shutdown_error: str | None = None

    @property
    def instance_id(self) -> str:
        return self._instance_id

    @property
    def backend_name(self) -> Literal["native"]:
        return self._backend

    @property
    def config(self) -> CoreConfig:
        return self._config

    @property
    def state(self) -> ExperimentalCompositionState:
        return self._state

    @property
    def runtime_state(self) -> InstanceDrainState:
        return self._runtime.state

    @property
    def drain_report(self) -> NativeDrainReport | None:
        return self._drain_report

    def module_ids(self) -> tuple[str, ...]:
        return self._runtime.module_ids()

    def _require_initialized(self) -> None:
        if self._state is not ExperimentalCompositionState.INITIALIZED:
            raise ExperimentalCompositionError(
                f"ExperimentalNativeGatewayComposition is not accepting work (state={self._state.value})"
            )

    def admit_and_start_call(
        self,
        context: VerifiedConnectionContext,
        *,
        worker_count: int = 0,
        cleanup_obligations: int = 0,
        supervisor_policy: LifecyclePolicy | None = None,
    ) -> tuple[NativeConnectionSupervisor, tuple[WorkerHandle, ...]]:
        self._require_initialized()
        return self._runtime.admit_and_start_call(
            context,
            worker_count=worker_count,
            cleanup_obligations=cleanup_obligations,
            supervisor_policy=supervisor_policy,
        )

    def admit_and_start_principal(
        self,
        context: VerifiedPrincipalContext,
        *,
        worker_count: int = 0,
        cleanup_obligations: int = 0,
        supervisor_policy: LifecyclePolicy | None = None,
    ) -> tuple[NativePrincipalSupervisor, tuple[WorkerHandle, ...]]:
        self._require_initialized()
        return self._runtime.admit_and_start_principal(
            context,
            worker_count=worker_count,
            cleanup_obligations=cleanup_obligations,
            supervisor_policy=supervisor_policy,
        )

    def close_and_compact_call(
        self,
        supervisor: NativeConnectionSupervisor,
        reason: TerminalReason = TerminalReason.NORMAL,
        *,
        cleanup_outcomes: Sequence[CleanupOutcome] | None = None,
    ) -> tuple[TerminalOutcome, bool]:
        return self._runtime.close_and_compact_call(
            supervisor, reason, cleanup_outcomes=cleanup_outcomes
        )

    def close_and_compact_principal(
        self,
        supervisor: NativePrincipalSupervisor,
        reason: TerminalReason = TerminalReason.NORMAL,
        *,
        cleanup_outcomes: Sequence[CleanupOutcome] | None = None,
    ) -> tuple[TerminalOutcome, bool]:
        return self._runtime.close_and_compact_principal(
            supervisor, reason, cleanup_outcomes=cleanup_outcomes
        )

    def prune_reconciled_connections(self) -> int:
        return self._runtime.prune_reconciled_connections()

    def coherent_snapshot(self) -> CoherentRuntimeSnapshot:
        return self._runtime.coherent_snapshot()

    def coherent_snapshot_fast(self) -> Any:
        return self._runtime.coherent_snapshot_fast()

    def historical_failure_summaries(self) -> tuple[HistoricalFailureSummary, ...]:
        return self._runtime.historical_failure_summaries()

    def shutdown(self, policy: DrainPolicy | None = None) -> NativeDrainReport:
        """Deterministic, idempotent shutdown preserving ADR-0014 Option A failure honesty."""
        if policy is not None and not isinstance(policy, DrainPolicy):
            raise TypeError(
                f"policy must be a DrainPolicy or None, got {type(policy).__name__}"
            )
        if self._state is ExperimentalCompositionState.STOPPED and self._drain_report is not None:
            return self._drain_report
        if self._state is ExperimentalCompositionState.FAILED:
            raise ExperimentalCompositionError(
                self._shutdown_error or "ExperimentalNativeGatewayComposition shutdown failed"
            )
        self._state = ExperimentalCompositionState.DRAINING
        try:
            report = self._runtime.drain(self._drain_policy if policy is None else policy)
        except Exception as exc:
            self._state = ExperimentalCompositionState.FAILED
            self._shutdown_error = f"Native runtime drain failed: {type(exc).__name__}"
            raise ExperimentalCompositionError(self._shutdown_error) from exc

        self._drain_report = report
        if (
            report.final_state == InstanceDrainState.STOPPED
            and report.unresolved_connections == 0
            and report.active_leases_remaining == 0
            and report.failed_reconciled_before_drain == 0
        ):
            self._state = ExperimentalCompositionState.STOPPED
            return report

        self._state = ExperimentalCompositionState.FAILED
        self._shutdown_error = (
            "Shutdown completed with unresolved or historical failures "
            f"(unresolved={report.unresolved_connections}, "
            f"active_leases={report.active_leases_remaining}, "
            f"failed_reconciled_before_drain={report.failed_reconciled_before_drain})"
        )
        raise ExperimentalCompositionError(self._shutdown_error)

    def close(self) -> NativeDrainReport:
        return self.shutdown()

    def __enter__(self) -> ExperimentalNativeGatewayComposition:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if exc_type is not None:
            try:
                self.shutdown()
            except Exception:
                pass
            return
        self.shutdown()

    def __repr__(self) -> str:
        return (
            f"ExperimentalNativeGatewayComposition("
            f"instance_id={self._instance_id!r}, backend={self._backend!r}, "
            f"state={self._state.value!r})"
        )


def compose_experimental_native_gateway(
    config: CoreConfig | None = None,
    *,
    backend: Literal["native"] = "native",
    module_descriptors: Iterable[ModuleDescriptor] = (),
    drain_policy: DrainPolicy | None = None,
    supervisor_policy: LifecyclePolicy | None = None,
    modules: object = None,
    authenticator: object = None,
    authorizer: object = None,
    synthetic_auth_bridge: object = None,
    enable_synthetic_media: bool = False,
    ai_media_port_factory: object = None,
    enable_events: bool = False,
    enable_notifications: bool = False,
) -> ExperimentalNativeGatewayComposition:
    """Explicit opt-in factory for ``ExperimentalNativeGatewayComposition``."""
    return ExperimentalNativeGatewayComposition(
        config,
        backend=backend,
        module_descriptors=module_descriptors,
        drain_policy=drain_policy,
        supervisor_policy=supervisor_policy,
        modules=modules,
        authenticator=authenticator,
        authorizer=authorizer,
        synthetic_auth_bridge=synthetic_auth_bridge,
        enable_synthetic_media=enable_synthetic_media,
        ai_media_port_factory=ai_media_port_factory,
        enable_events=enable_events,
        enable_notifications=enable_notifications,
    )


__all__ = [
    "MAX_COMPOSED_MODULES",
    "ExperimentalCompositionError",
    "ExperimentalCompositionState",
    "ExperimentalNativeGatewayComposition",
    "UnsupportedNativeCapabilityError",
    "compose_experimental_native_gateway",
]

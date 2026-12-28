"""WP-19 / WP-20 / WP-21 / WP-23 Experimental Gateway Composition & Capability Tests."""

from __future__ import annotations

import types

import pytest

from kaiwen_gateway.core.backend import (
    CAPABILITY_ASGI_GATEWAY_APP,
    CAPABILITY_EVENTS_INGRESS,
    CAPABILITY_EXPERIMENTAL_RUNTIME,
    CAPABILITY_NOTIFICATIONS,
    CAPABILITY_PRODUCTION_AUTH_PORTS,
    CAPABILITY_STATELESS_VALIDATORS,
    NativeCapabilityStatus,
    probe_native_capabilities,
)
from kaiwen_gateway.core.config import CoreConfig
from kaiwen_gateway.core.contracts import ModuleDescriptor
from kaiwen_gateway.core.draining import DrainPolicy
from kaiwen_gateway.core.exceptions import (
    CoreConfigurationError,
    DuplicateModuleError,
    InvalidModuleDescriptorError,
)
from kaiwen_gateway.core.experimental_composition import (
    ExperimentalCompositionError,
    ExperimentalCompositionState,
    ExperimentalNativeGatewayComposition,
    UnsupportedNativeCapabilityError,
    compose_experimental_native_gateway,
)
from kaiwen_gateway.core.experimental_supervisor import CleanupOutcome
from kaiwen_gateway.core.identity import (
    ProviderPrincipal,
    TenantCallBinding,
    VerifiedConnectionContext,
    bind_verified_connection_context,
)
from kaiwen_gateway.core.lifecycle import LifecyclePolicy, TerminalReason

try:
    import _kaiwen_gateway_native as _native_mod  # type: ignore[import-not-found]

    _HAS_NATIVE_RT = hasattr(_native_mod, "_NativeGatewayRuntime")
except Exception:
    _native_mod = None
    _HAS_NATIVE_RT = False


def _ctx(cid: str, tid: str = "t-comp") -> VerifiedConnectionContext:
    p = ProviderPrincipal(provider_id="synthetic")
    b = TenantCallBinding(
        authorized_provider_id="synthetic",
        tenant_id=tid,
        call_id=f"call-{cid}",
        allowed_scopes=frozenset({"voice.stream"}),
    )
    return bind_verified_connection_context(principal=p, binding=b, connection_id=cid)


def test_wp19_capability_probe_distinguishes_missing_incompatible_and_python_only() -> None:
    def _missing_loader() -> object:
        raise ModuleNotFoundError("No module named '_kaiwen_gateway_native'")

    caps_missing = probe_native_capabilities(_module_loader=_missing_loader)
    assert caps_missing.companion_installed is False
    assert caps_missing.availability_status == "unavailable"
    assert (
        caps_missing.status_for(CAPABILITY_STATELESS_VALIDATORS)
        is NativeCapabilityStatus.UNAVAILABLE
    )
    assert (
        caps_missing.status_for(CAPABILITY_EXPERIMENTAL_RUNTIME)
        is NativeCapabilityStatus.UNAVAILABLE
    )
    assert (
        caps_missing.status_for(CAPABILITY_ASGI_GATEWAY_APP) is NativeCapabilityStatus.UNSUPPORTED
    )
    assert caps_missing.status_for("unknown_future_cap") is NativeCapabilityStatus.UNSUPPORTED
    assert caps_missing.supports(CAPABILITY_STATELESS_VALIDATORS) is False

    def _incompatible_loader() -> object:
        attrs: dict[str, object] = {
            "BINDING_CONTRACT_VERSION": "99.0",
            "CORE_CONTRACT_VERSION": "1.0",
            "NATIVE_ABI_TARGET": "abi3-py311",
            "CRATE_VERSION": "0.1.0",
            "NativeValidationError": Exception,
        }
        for sym in (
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
        ):
            attrs[sym] = lambda *a: None
        return types.SimpleNamespace(**attrs)

    caps_incompat = probe_native_capabilities(_module_loader=_incompatible_loader)
    assert caps_incompat.companion_installed is True
    assert caps_incompat.companion_compatible is False
    assert caps_incompat.availability_status == "incompatible"
    assert (
        caps_incompat.status_for(CAPABILITY_EXPERIMENTAL_RUNTIME)
        is NativeCapabilityStatus.INCOMPATIBLE
    )


def test_wp21_composition_fails_closed_on_forbidden_backends_and_unsupported_capabilities() -> None:
    with pytest.raises(CoreConfigurationError):
        compose_experimental_native_gateway(backend="auto")  # type: ignore[arg-type]
    with pytest.raises(CoreConfigurationError):
        compose_experimental_native_gateway(backend="python")  # type: ignore[arg-type]

    with pytest.raises(UnsupportedNativeCapabilityError) as e_mod:
        compose_experimental_native_gateway(modules=[object()])
    assert e_mod.value.capability == "executable_module_lifecycle"

    with pytest.raises(UnsupportedNativeCapabilityError) as e_auth:
        compose_experimental_native_gateway(authenticator=object())
    assert e_auth.value.capability == CAPABILITY_PRODUCTION_AUTH_PORTS

    with pytest.raises(UnsupportedNativeCapabilityError) as e_authz:
        compose_experimental_native_gateway(authorizer=object())
    assert e_authz.value.capability == CAPABILITY_PRODUCTION_AUTH_PORTS

    with pytest.raises(UnsupportedNativeCapabilityError):
        compose_experimental_native_gateway(synthetic_auth_bridge=object())

    with pytest.raises(UnsupportedNativeCapabilityError):
        compose_experimental_native_gateway(enable_synthetic_media=True)

    with pytest.raises(UnsupportedNativeCapabilityError):
        compose_experimental_native_gateway(ai_media_port_factory=object())

    with pytest.raises(UnsupportedNativeCapabilityError) as e_ev:
        compose_experimental_native_gateway(enable_events=True)
    assert e_ev.value.capability == CAPABILITY_EVENTS_INGRESS

    with pytest.raises(UnsupportedNativeCapabilityError) as e_notif:
        compose_experimental_native_gateway(enable_notifications=True)
    assert e_notif.value.capability == CAPABILITY_NOTIFICATIONS

    with pytest.raises(UnsupportedNativeCapabilityError):
        compose_experimental_native_gateway(CoreConfig(ingress_mode="synthetic"))
    with pytest.raises(UnsupportedNativeCapabilityError):
        compose_experimental_native_gateway(CoreConfig(events_ingress_mode="authenticated"))


@pytest.mark.skipif(not _HAS_NATIVE_RT, reason="kaiwen-gateway-native not installed")
def test_wp20_wp23_composition_single_owner_lifecycle_rollback_and_honest_shutdown() -> None:
    caps = probe_native_capabilities()
    assert caps.companion_installed is True
    assert caps.companion_compatible is True
    assert caps.experimental_runtime_available is True
    assert caps.supports(CAPABILITY_STATELESS_VALIDATORS) is True
    assert caps.supports(CAPABILITY_EXPERIMENTAL_RUNTIME, allow_experimental=False) is False
    assert caps.supports(CAPABILITY_EXPERIMENTAL_RUNTIME, allow_experimental=True) is True
    assert caps.supports(CAPABILITY_ASGI_GATEWAY_APP, allow_experimental=True) is False

    # Partial-init rollback: duplicate descriptor rejected before allocation
    with pytest.raises(DuplicateModuleError):
        compose_experimental_native_gateway(
            module_descriptors=[
                ModuleDescriptor(module_id="voice", description="v1", contract_version="1.0"),
                ModuleDescriptor(module_id="voice", description="v2", contract_version="1.0"),
            ]
        )

    # Partial-init rollback: lone surrogate rejected by Rust UTF-8 hardening triggers native drain rollback
    with pytest.raises(InvalidModuleDescriptorError):
        compose_experimental_native_gateway(
            module_descriptors=[
                ModuleDescriptor(module_id="voice", description="ok", contract_version="1.0"),
                ModuleDescriptor(module_id="events", description="\ud800", contract_version="1.0"),
            ]
        )

    # Clean single-owner lifecycle + idempotent shutdown
    with ExperimentalNativeGatewayComposition(
        CoreConfig(max_concurrent_connections=8, max_connections_per_tenant=4),
        module_descriptors=[
            ModuleDescriptor(module_id="voice", description="voice", contract_version="1.0"),
        ],
        drain_policy=DrainPolicy(grace_period=0.05, force_close_timeout=0.3),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.2),
    ) as comp:
        assert comp.backend_name == "native"
        assert str(comp.state) == ExperimentalCompositionState.INITIALIZED.value
        assert comp.module_ids() == ("voice",)
        sup, ws = comp.admit_and_start_call(_ctx("comp-1", "t1"), worker_count=1)
        ws[0].complete_ok()
        out, compacted = comp.close_and_compact_call(sup, TerminalReason.NORMAL)
        assert compacted is True
        snap = comp.coherent_snapshot_fast()
        assert snap.active_connections == 0 and snap.retired_closed_connections == 1
        assert "comp-1" not in repr(comp)

        # Invalid shutdown policy must fail BEFORE transitioning state out of INITIALIZED
        with pytest.raises(TypeError):
            comp.shutdown(policy="not-a-policy")  # type: ignore[arg-type]
        assert comp.state is ExperimentalCompositionState.INITIALIZED

    assert str(comp.state) == ExperimentalCompositionState.STOPPED.value
    rep1 = comp.shutdown()
    rep2 = comp.shutdown()
    assert rep1 == rep2

    # Post-shutdown admission rejected
    with pytest.raises(ExperimentalCompositionError):
        comp.admit_and_start_call(_ctx("comp-after-stop", "t1"))

    # ADR-0014 Option A honesty: historical reconciled failure -> shutdown raises ExperimentalCompositionError
    comp_fail = compose_experimental_native_gateway(
        drain_policy=DrainPolicy(grace_period=0.05, force_close_timeout=0.3),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.2),
    )
    sf, wsf = comp_fail.admit_and_start_call(
        _ctx("comp-fail-clean", "t1"), worker_count=1, cleanup_obligations=1
    )
    wsf[0].complete_ok()
    comp_fail.close_and_compact_call(
        sf, TerminalReason.NORMAL, cleanup_outcomes=[CleanupOutcome.FAILED_BUT_RESOURCE_VERIFIED]
    )
    with pytest.raises(ExperimentalCompositionError):
        comp_fail.shutdown()
    assert comp_fail.state is ExperimentalCompositionState.FAILED
    assert comp_fail.drain_report is not None
    assert comp_fail.drain_report.failed_reconciled_before_drain == 1

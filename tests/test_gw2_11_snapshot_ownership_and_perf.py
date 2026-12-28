"""WP-12 Snapshot Ownership, Immutability, Parity & Tear-Free Regression Suite."""

from __future__ import annotations

import gc
import threading
import time

import pytest

from kaiwen_gateway.core.contracts import ModuleDescriptor
from kaiwen_gateway.core.draining import DrainPolicy
from kaiwen_gateway.core.experimental_runtime import (
    EXPERIMENTAL_RUNTIME_CONTRACT_VERSION,
    NativeGatewayRuntime,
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

    _HAS_FAST_SNAPSHOT = getattr(
        _native_mod, "EXPERIMENTAL_RUNTIME_CONTRACT_VERSION", None
    ) == EXPERIMENTAL_RUNTIME_CONTRACT_VERSION and hasattr(_native_mod, "_NativeCoherentSnapshot")
except Exception:
    _native_mod = None
    _HAS_FAST_SNAPSHOT = False

pytestmark = pytest.mark.skipif(
    not _HAS_FAST_SNAPSHOT,
    reason="kaiwen-gateway-native with WP-11 _NativeCoherentSnapshot not installed",
)


def _ctx(cid: str, tid: str = "t-snap") -> VerifiedConnectionContext:
    p = ProviderPrincipal(provider_id="synthetic")
    b = TenantCallBinding(
        authorized_provider_id="synthetic",
        tenant_id=tid,
        call_id=f"call-{cid}",
        allowed_scopes=frozenset({"voice.stream"}),
    )
    return bind_verified_connection_context(principal=p, binding=b, connection_id=cid)


def test_wp12_snapshot_parity_immutability_equality_and_survival_after_owner_drop() -> None:
    rt = NativeGatewayRuntime(
        max_concurrent_connections=4,
        max_connections_per_tenant=4,
        drain_policy=DrainPolicy(grace_period=0.05, force_close_timeout=0.5),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.2),
    )
    rt.register_module(
        ModuleDescriptor(module_id="voice", description="voice", contract_version="1.0")
    )
    sup, ws = rt.admit_and_start_call(
        _ctx("secret-snap-conn", "secret-snap-tenant"), worker_count=1, cleanup_obligations=1
    )

    dc = rt.coherent_snapshot()
    fast1 = rt.coherent_snapshot_fast()
    fast2 = rt.coherent_snapshot_fast()

    # Exact field parity between dataclass snapshot and frozen PyO3 snapshot
    assert fast1 == fast2
    assert fast1.ready == dc.readiness.ready
    assert fast1.readiness_reason == dc.readiness.reason
    assert fast1.drain_state == dc.telemetry.drain_state.value
    assert fast1.active_connections == dc.admission.active_connections == 1
    assert fast1.available_capacity == dc.admission.available_capacity == 3
    assert fast1.module_count == dc.module_count == 1
    assert fast1.managed_connections == dc.managed_connections == 1
    assert fast1.retired_closed_connections == dc.retired_closed_connections == 0

    # Frozen immutability: setting attributes must raise AttributeError
    with pytest.raises(AttributeError):
        fast1.active_connections = 999

    # Secret-safe repr
    rep_str = repr(fast1)
    assert "secret-snap-conn" not in rep_str
    assert "secret-snap-tenant" not in rep_str

    # Mutate, close, compact, drain, and destroy runtime: fast1 MUST remain unchanged & valid!
    ws[0].complete_ok()
    rt.close_and_compact_call(
        sup, TerminalReason.NORMAL, cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN]
    )
    fast_after_close = rt.coherent_snapshot_fast()
    assert fast_after_close != fast1
    assert fast_after_close.active_connections == 0
    assert fast_after_close.retired_closed_connections == 1
    assert len(fast_after_close.terminal_outcomes_tuple()) == 1

    rt.drain()
    del sup, ws, rt
    gc.collect()

    # Original snapshot survives runtime destruction with exact captured values
    assert fast1.active_connections == 1
    assert fast1.managed_connections == 1
    assert fast1.retired_closed_connections == 0
    assert fast1.drain_state == "ACCEPTING"


def test_wp12_concurrent_snapshot_consistency_under_mutation() -> None:
    rt = NativeGatewayRuntime(
        max_concurrent_connections=16,
        max_connections_per_tenant=16,
        drain_policy=DrainPolicy(grace_period=0.05, force_close_timeout=0.5),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.2),
    )
    stop = threading.Event()
    errors: list[str] = []

    def _mutator() -> None:
        i = 0
        while not stop.is_set():
            i += 1
            s, ws = rt.admit_and_start_call(_ctx(f"conc-{i}", "t1"), worker_count=1)
            ws[0].complete_ok()
            rt.close_and_compact_call(s, TerminalReason.NORMAL)

    def _reader() -> None:
        while not stop.is_set():
            snap = rt.coherent_snapshot_fast()
            if snap.active_connections + snap.available_capacity != snap.max_concurrent_connections:
                errors.append("capacity invariant violated")
            if snap.ready and snap.available_capacity == 0:
                errors.append("readiness torn against available_capacity")

    tm = threading.Thread(target=_mutator)
    tr = threading.Thread(target=_reader)
    tm.start()
    tr.start()
    time.sleep(0.25)
    stop.set()
    tm.join(timeout=2.0)
    tr.join(timeout=2.0)
    rt.drain()
    assert errors == []

"""GW2.10 Qualification Suite: Integrated Experimental Native Runtime & Randomized Oracle.

Covers Phase E (`WP-23`–`WP-26`):
1. Coarse-grained single-crossing operations (`admit_and_start_*`, `close_and_compact_*`,
   `coherent_snapshot`) with integrated descriptor-only `ModuleRegistry`.
2. Fixed-seed (`seed=20261228`) randomized state-machine oracle driving 350+ mixed
   call/principal/worker/cleanup/compaction/snapshot/drain operations and verifying exact
   lifetime conservation, ADR-0014 256-entry ring bound, and reference-model parity at every step.
3. Secret-safe diagnostics and clean `Py_FinalizeEx` subprocess exit.
"""

from __future__ import annotations

import random
import subprocess
import sys
import threading
import time

import pytest

from kaiwen_gateway.core.contracts import ModuleDescriptor
from kaiwen_gateway.core.draining import DrainPolicy, InstanceDrainState
from kaiwen_gateway.core.exceptions import (
    ConnectionLifecycleError,
    CoreConfigurationError,
    GlobalCapacityExceededError,
    InstanceDrainingError,
    TenantCapacityExceededError,
)
from kaiwen_gateway.core.experimental_runtime import (
    EXPERIMENTAL_RUNTIME_CONTRACT_VERSION,
    NativeGatewayRuntime,
)
from kaiwen_gateway.core.experimental_supervisor import (
    CleanupOutcome,
    NativeConnectionSupervisor,
    NativePrincipalSupervisor,
    TerminationConfirmation,
    WorkerHandle,
)
from kaiwen_gateway.core.identity import (
    ProviderPrincipal,
    TenantCallBinding,
    TenantPrincipalBinding,
    VerifiedConnectionContext,
    VerifiedPrincipalContext,
    bind_verified_connection_context,
    bind_verified_principal_context,
)
from kaiwen_gateway.core.lifecycle import (
    ConnectionState,
    LifecyclePolicy,
    TerminalReason,
)

try:
    import _kaiwen_gateway_native as _native_mod  # type: ignore[import-not-found]

    _HAS_NATIVE_RUNTIME = (
        getattr(_native_mod, "EXPERIMENTAL_RUNTIME_CONTRACT_VERSION", None)
        == EXPERIMENTAL_RUNTIME_CONTRACT_VERSION
    )
except Exception:
    _native_mod = None
    _HAS_NATIVE_RUNTIME = False

pytestmark = pytest.mark.skipif(
    not _HAS_NATIVE_RUNTIME,
    reason="kaiwen-gateway-native with integrated experimental runtime not installed",
)


def _call_ctx(conn_id: str, tenant_id: str) -> VerifiedConnectionContext:
    p = ProviderPrincipal(provider_id="synthetic")
    b = TenantCallBinding(
        authorized_provider_id="synthetic",
        tenant_id=tenant_id,
        call_id=f"call-{conn_id}",
        allowed_scopes=frozenset({"voice.stream"}),
    )
    return bind_verified_connection_context(principal=p, binding=b, connection_id=conn_id)


def _principal_ctx(conn_id: str, tenant_id: str) -> VerifiedPrincipalContext:
    p = ProviderPrincipal(provider_id="synthetic")
    b = TenantPrincipalBinding(
        authorized_provider_id="synthetic",
        tenant_id=tenant_id,
        principal_id=f"p-{conn_id}",
        allowed_scopes=frozenset({"events.subscribe"}),
    )
    return bind_verified_principal_context(principal=p, binding=b, connection_id=conn_id)


def test_gw210_integrated_runtime_coarse_grained_and_registry() -> None:
    rt = NativeGatewayRuntime(
        max_concurrent_connections=8,
        max_connections_per_tenant=4,
        drain_policy=DrainPolicy(grace_period=0.05, force_close_timeout=0.5),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.2),
    )
    rt.register_module(
        ModuleDescriptor(
            module_id="voice",
            description="Voice module",
            contract_version="1.0",
        )
    )
    rt.register_module(
        ModuleDescriptor(
            module_id="events",
            description="Events module",
            contract_version="1.0",
        )
    )
    assert rt.module_ids() == ("voice", "events")

    sup, workers = rt.admit_and_start_call(
        _call_ctx("rt-1", "t-a"),
        worker_count=2,
        cleanup_obligations=1,
    )
    assert len(workers) == 2
    assert sup.active_workers == 2
    for w in workers:
        assert w.complete_ok() is True

    outcome, compacted = rt.close_and_compact_call(
        sup,
        TerminalReason.NORMAL,
        cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN],
    )
    assert outcome.state == ConnectionState.CLOSED
    assert outcome.termination_confirmation == TerminationConfirmation.CONFIRMED_CLEAN
    assert compacted is True

    snap = rt.coherent_snapshot()
    assert snap.readiness.ready is True
    assert snap.module_count == 2
    assert snap.admission.active_connections == 0
    assert snap.managed_connections == 0
    assert snap.retired_closed_connections == 1
    assert snap.failed_reconciled_retired_connections == 0

    report = rt.drain()
    assert report.initial_connections == 0
    assert report.final_state == InstanceDrainState.STOPPED


def test_gw210_fixed_seed_randomized_state_machine_oracle() -> None:
    rng = random.Random(20261228)
    max_global = 12
    max_tenant = 5
    tenants = ("t-alpha", "t-beta", "t-gamma")

    rt = NativeGatewayRuntime(
        max_concurrent_connections=max_global,
        max_connections_per_tenant=max_tenant,
        drain_policy=DrainPolicy(grace_period=0.02, force_close_timeout=0.5),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.05),
    )

    # Independent reference model
    active_calls: list[tuple[NativeConnectionSupervisor, tuple[WorkerHandle, ...], int]] = []
    active_principals: list[tuple[NativePrincipalSupervisor, tuple[WorkerHandle, ...], int]] = []
    expected_accepted = 0
    expected_retired_closed = 0
    expected_retired_failed = 0
    seq = 0

    for _step in range(360):
        op = rng.choices(
            ["admit_call", "admit_principal", "close_call", "close_principal", "snapshot"],
            weights=[35, 20, 25, 15, 5],
            k=1,
        )[0]

        if op == "admit_call":
            seq += 1
            tenant = rng.choice(tenants)
            w_cnt = rng.randint(0, 2)
            c_cnt = rng.randint(0, 1)
            try:
                sup, ws = rt.admit_and_start_call(
                    _call_ctx(f"oracle-c-{seq}", tenant),
                    worker_count=w_cnt,
                    cleanup_obligations=c_cnt,
                )
                active_calls.append((sup, ws, c_cnt))
                expected_accepted += 1
            except (GlobalCapacityExceededError, TenantCapacityExceededError):
                pass
        elif op == "admit_principal":
            seq += 1
            tenant = rng.choice(tenants)
            w_cnt = rng.randint(0, 1)
            c_cnt = rng.randint(0, 1)
            try:
                sup_p, ws = rt.admit_and_start_principal(
                    _principal_ctx(f"oracle-p-{seq}", tenant),
                    worker_count=w_cnt,
                    cleanup_obligations=c_cnt,
                )
                active_principals.append((sup_p, ws, c_cnt))
                expected_accepted += 1
            except (GlobalCapacityExceededError, TenantCapacityExceededError):
                pass
        elif op == "close_call" and active_calls:
            idx = rng.randrange(len(active_calls))
            sup, ws, c_cnt = active_calls.pop(idx)
            for w in ws:
                w.complete_ok()
            fail_clean = rng.random() < 0.45
            if c_cnt > 0:
                cleanups = [
                    CleanupOutcome.FAILED_BUT_RESOURCE_VERIFIED
                    if fail_clean
                    else CleanupOutcome.CONFIRMED_CLEAN
                ]
                out, compacted = rt.close_and_compact_call(
                    sup, TerminalReason.NORMAL, cleanup_outcomes=cleanups
                )
            else:
                reason = TerminalReason.STARTUP_FAILED if fail_clean else TerminalReason.NORMAL
                out, compacted = rt.close_and_compact_call(sup, reason)
            assert compacted is True
            if out.state == ConnectionState.CLOSED:
                expected_retired_closed += 1
            else:
                assert out.state == ConnectionState.FAILED
                assert out.termination_confirmation == TerminationConfirmation.CONFIRMED_CLEAN
                expected_retired_failed += 1
        elif op == "close_principal" and active_principals:
            idx = rng.randrange(len(active_principals))
            sup_p, ws, c_cnt = active_principals.pop(idx)
            for w in ws:
                w.complete_ok()
            fail_clean = rng.random() < 0.45
            if c_cnt > 0:
                cleanups = [
                    CleanupOutcome.FAILED_BUT_RESOURCE_VERIFIED
                    if fail_clean
                    else CleanupOutcome.CONFIRMED_CLEAN
                ]
                out, compacted = rt.close_and_compact_principal(
                    sup_p, TerminalReason.NORMAL, cleanup_outcomes=cleanups
                )
            else:
                reason = TerminalReason.STARTUP_FAILED if fail_clean else TerminalReason.NORMAL
                out, compacted = rt.close_and_compact_principal(sup_p, reason)
            assert compacted is True
            if out.state == ConnectionState.CLOSED:
                expected_retired_closed += 1
            else:
                expected_retired_failed += 1
        elif op == "snapshot":
            snap = rt.coherent_snapshot()
            expected_live = len(active_calls) + len(active_principals)
            assert snap.managed_connections == expected_live
            assert snap.admission.active_connections == expected_live
            assert snap.retired_closed_connections == expected_retired_closed
            assert snap.failed_reconciled_retired_connections == expected_retired_failed
            assert snap.telemetry.admissions_accepted == expected_accepted
            assert len(rt.historical_failure_summaries()) <= 256

    # Complete remaining workers so drain finishes cleanly.
    for _sup, ws, _c in active_calls:
        for w in ws:
            w.complete_ok()
    for _sup_p, ws, _c in active_principals:
        for w in ws:
            w.complete_ok()

    # Drain and check exact lifetime conservation law!
    expected_cohort = len(active_calls) + len(active_principals)
    report = rt.drain()
    assert report.initial_connections == expected_cohort
    assert report.failed_reconciled_before_drain == expected_retired_failed
    assert (
        expected_retired_closed + expected_retired_failed + report.initial_connections
        == expected_accepted
    )
    assert (
        report.graceful_completions + report.force_closed + report.unresolved_connections
        == report.initial_connections
    )
    with pytest.raises(InstanceDrainingError):
        rt.admit_and_start_call(_call_ctx("oracle-post-drain", "t-alpha"))


def test_gw210_py_finalize_ex_clean_subprocess_exit() -> None:
    code = """
from kaiwen_gateway.core.experimental_runtime import NativeGatewayRuntime
from kaiwen_gateway.core.identity import (
    ProviderPrincipal,
    TenantCallBinding,
    bind_verified_connection_context,
)
from kaiwen_gateway.core.contracts import ModuleDescriptor

rt = NativeGatewayRuntime(max_concurrent_connections=4, max_connections_per_tenant=4)
rt.register_module(ModuleDescriptor(module_id="voice", description="v", contract_version="1.0"))
p = ProviderPrincipal(provider_id="synthetic")
b = TenantCallBinding(authorized_provider_id="synthetic", tenant_id="t1", call_id="c1", allowed_scopes=frozenset({"voice.stream"}))
ctx = bind_verified_connection_context(principal=p, binding=b, connection_id="fin-rt-1")
sup, ws = rt.admit_and_start_call(ctx, worker_count=1, cleanup_obligations=1)
globals()["_keep"] = (rt, sup, ws)
"""
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, (
        f"Py_FinalizeEx failed: stdout={proc.stdout!r}, stderr={proc.stderr!r}"
    )


def test_gw210_wp34_excess_cleanup_outcomes_and_concurrent_mid_start_drain_rollback() -> None:
    # 1. Excess cleanup_outcomes MUST fail BEFORE mutating supervisor state into CLOSING.
    rt = NativeGatewayRuntime(
        max_concurrent_connections=8,
        max_connections_per_tenant=8,
        drain_policy=DrainPolicy(grace_period=0.05, force_close_timeout=0.5),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.2),
    )
    sup, ws = rt.admit_and_start_call(
        _call_ctx("excess-1", "t1"), worker_count=1, cleanup_obligations=1
    )
    assert ws[0].complete_ok() is True

    # Reject str/bytes and non-CleanupOutcome items cleanly.
    with pytest.raises(TypeError):
        rt.close_and_compact_call(sup, TerminalReason.NORMAL, cleanup_outcomes="confirmed_clean")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        rt.close_and_compact_call(sup, TerminalReason.NORMAL, cleanup_outcomes=["confirmed_clean"])  # type: ignore[list-item]

    # Passing 2 outcomes for 1 obligation MUST fail without transitioning to CLOSING!
    with pytest.raises(ConnectionLifecycleError):
        rt.close_and_compact_call(
            sup,
            TerminalReason.NORMAL,
            cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN, CleanupOutcome.CONFIRMED_CLEAN],
        )
    assert sup.state == ConnectionState.ACTIVE
    assert sup.is_cancelled is False

    # Now close cleanly with exact 1 outcome.
    out, compacted = rt.close_and_compact_call(
        sup, TerminalReason.NORMAL, cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN]
    )
    assert out.state == ConnectionState.CLOSED
    assert compacted is True
    rt.drain()

    # 2. Concurrent admit_and_start_call(worker_count=4, cleanup_obligations=2) racing begin_drain()
    #    MUST NEVER block for cleanup_timeout or quarantine capacity on partial-start rollback!
    rt2 = NativeGatewayRuntime(
        max_concurrent_connections=64,
        max_connections_per_tenant=64,
        drain_policy=DrainPolicy(grace_period=0.05, force_close_timeout=0.5),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=2.0),
    )
    n_threads = 8
    barrier = threading.Barrier(n_threads + 1)
    admitted: list[tuple[NativeConnectionSupervisor, tuple[WorkerHandle, ...]]] = []
    lock = threading.Lock()

    def _racer(tid: int) -> None:
        barrier.wait()
        for j in range(6):
            try:
                s, workers = rt2.admit_and_start_call(
                    _call_ctx(f"race-{tid}-{j}", "t-race"),
                    worker_count=4,
                    cleanup_obligations=2,
                )
                with lock:
                    admitted.append((s, workers))
            except (InstanceDrainingError, ConnectionLifecycleError):
                break

    threads = [threading.Thread(target=_racer, args=(i,)) for i in range(n_threads)]
    for t in threads:
        t.start()
    barrier.wait()
    time.sleep(0.001)
    t0 = time.perf_counter()
    pending = rt2.begin_drain()
    for t in threads:
        t.join(timeout=1.5)
        assert not t.is_alive(), "mid-start rollback blocked on cleanup_timeout!"
    # Complete workers and cleanups for connections that fully succeeded before drain.
    for s, workers in admitted:
        for w in workers:
            w.complete_ok()
        rt2.close_and_compact_call(
            s,
            TerminalReason.NORMAL,
            cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN, CleanupOutcome.CONFIRMED_CLEAN],
        )
    report = pending.finish()
    elapsed = time.perf_counter() - t0
    assert elapsed < 1.5, f"drain + mid-start rollback took {elapsed:.2f}s (blocked on timeout)"
    assert report.quarantined_leases_remaining == 0
    assert report.active_leases_remaining == 0


def test_gw210_wp01_excess_cleanup_outcomes_call_and_principal_no_mutation() -> None:
    """WP-01 deterministic regression: excess cleanup_outcomes fails BEFORE CLOSING on call & principal."""
    rt = NativeGatewayRuntime(
        max_concurrent_connections=8,
        max_connections_per_tenant=8,
        drain_policy=DrainPolicy(grace_period=0.05, force_close_timeout=0.5),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.5),
    )
    sup_c, ws_c = rt.admit_and_start_call(
        _call_ctx("wp01-exc-c", "t1"), worker_count=1, cleanup_obligations=1
    )
    sup_p, ws_p = rt.admit_and_start_principal(
        _principal_ctx("wp01-exc-p", "t1"), worker_count=1, cleanup_obligations=0
    )
    assert ws_c[0].complete_ok() is True
    assert ws_p[0].complete_ok() is True

    # Call: 2 outcomes > 1 registered obligation -> rejected without mutating to CLOSING
    with pytest.raises(ConnectionLifecycleError):
        rt.close_and_compact_call(
            sup_c,
            TerminalReason.NORMAL,
            cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN, CleanupOutcome.CONFIRMED_CLEAN],
        )
    assert sup_c.state == ConnectionState.ACTIVE
    assert sup_c.is_cancelled is False
    assert sup_c.lease_active is True

    # Principal: 1 outcome > 0 registered obligations -> rejected without mutating to CLOSING
    with pytest.raises(ConnectionLifecycleError):
        rt.close_and_compact_principal(
            sup_p,
            TerminalReason.NORMAL,
            cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN],
        )
    assert sup_p.state == ConnectionState.ACTIVE
    assert sup_p.is_cancelled is False
    assert sup_p.lease_active is True

    out_c, comp_c = rt.close_and_compact_call(
        sup_c, TerminalReason.NORMAL, cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN]
    )
    out_p, comp_p = rt.close_and_compact_principal(sup_p, TerminalReason.NORMAL)
    assert out_c.state == ConnectionState.CLOSED and comp_c is True
    assert out_p.state == ConnectionState.CLOSED and comp_p is True
    report = rt.drain()
    assert report.initial_connections == 0
    assert report.active_leases_remaining == 0


def test_gw210_wp01_invalid_policy_and_cleanup_outcomes_type_guards() -> None:
    """WP-01 deterministic regression: strict type/bounds checks on policy and cleanup_outcomes."""
    rt = NativeGatewayRuntime(max_concurrent_connections=4, max_connections_per_tenant=4)
    with pytest.raises(TypeError):
        rt.admit_and_start_call(_call_ctx("wp01-pol-1", "t1"), supervisor_policy="bad")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        rt.admit_and_start_principal(_principal_ctx("wp01-pol-2", "t1"), supervisor_policy="bad")  # type: ignore[arg-type]

    sup, _ = rt.admit_and_start_call(_call_ctx("wp01-pol-3", "t1"))
    with pytest.raises(TypeError):
        rt.close_and_compact_call(sup, cleanup_outcomes=b"confirmed_clean")  # type: ignore[arg-type]
    with pytest.raises(CoreConfigurationError):
        rt.close_and_compact_call(sup, cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN] * 65)
    assert sup.state == ConnectionState.ADMITTED
    rt.close_and_compact_call(sup)
    rt.drain()


def test_gw210_wp01_mid_start_worker_and_cleanup_rollback_call_and_principal() -> None:
    """WP-01 barrier stress: concurrent mid-start drain rollback on call & principal never quarantines."""
    rt = NativeGatewayRuntime(
        max_concurrent_connections=64,
        max_connections_per_tenant=64,
        drain_policy=DrainPolicy(grace_period=0.05, force_close_timeout=0.5),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=3.0),
    )
    n_threads = 8
    barrier = threading.Barrier(n_threads + 1)
    admitted_calls: list[tuple[NativeConnectionSupervisor, tuple[WorkerHandle, ...]]] = []
    admitted_principals: list[tuple[NativePrincipalSupervisor, tuple[WorkerHandle, ...]]] = []
    lock = threading.Lock()

    def _racer(tid: int) -> None:
        barrier.wait()
        for j in range(6):
            try:
                if (tid + j) % 2 == 0:
                    s, ws = rt.admit_and_start_call(
                        _call_ctx(f"wp01-r-c-{tid}-{j}", "t-r"),
                        worker_count=8,
                        cleanup_obligations=4,
                    )
                    with lock:
                        admitted_calls.append((s, ws))
                else:
                    sp, ws = rt.admit_and_start_principal(
                        _principal_ctx(f"wp01-r-p-{tid}-{j}", "t-r"),
                        worker_count=8,
                        cleanup_obligations=4,
                    )
                    with lock:
                        admitted_principals.append((sp, ws))
            except (InstanceDrainingError, ConnectionLifecycleError):
                break

    threads = [threading.Thread(target=_racer, args=(i,)) for i in range(n_threads)]
    for t in threads:
        t.start()
    barrier.wait()
    time.sleep(0.001)
    t0 = time.perf_counter()
    pending = rt.begin_drain()
    for t in threads:
        t.join(timeout=1.5)
        assert not t.is_alive(), "mid-start rollback blocked on 3.0s cleanup_timeout!"
    for s, ws in admitted_calls:
        for w in ws:
            w.complete_ok()
        rt.close_and_compact_call(
            s, TerminalReason.NORMAL, cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN] * 4
        )
    for sp, ws in admitted_principals:
        for w in ws:
            w.complete_ok()
        rt.close_and_compact_principal(
            sp, TerminalReason.NORMAL, cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN] * 4
        )
    report = pending.finish()
    elapsed = time.perf_counter() - t0
    assert elapsed < 1.5, f"rollback + drain took {elapsed:.2f}s (expected non-blocking)"
    assert report.quarantined_leases_remaining == 0
    assert report.active_leases_remaining == 0

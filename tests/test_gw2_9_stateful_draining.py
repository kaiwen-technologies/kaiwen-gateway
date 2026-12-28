"""GW2.9 Qualification Suite: Isolated Experimental Stateful InstanceDrainCoordinator Pilot.

Covers all Phase D (`WP-18`–`WP-22`) security, ownership, concurrency, and FFI invariants:
1. Gate G rejection of ``register_worker()`` after ``begin_drain()`` during ``grace_period``.
2. Concurrent ``admit_call`` / ``admit_principal`` vs. ``begin_drain()`` barrier linearization
   and exact cohort/lifetime conservation.
3. GIL detachment during blocking ``pending.finish()`` + unconsumed ``NativePendingDrain`` drop
   fail-closed semantics.
4. ADR-0014 2,000-cycle ``Failed/ConfirmedClean`` compaction, 256-entry ring cap,
   ``failed_reconciled_before_drain`` preservation, and physically unresolved non-retirement.
5. ``Py_FinalizeEx`` clean subprocess exit, secret-safe diagnostics, and cross-coordinator
   ``Arc::ptr_eq`` isolation.
"""

from __future__ import annotations

import gc
import subprocess
import sys
import threading
import time
from typing import Any

import pytest

from kaiwen_gateway.core.draining import DrainPolicy, InstanceDrainState
from kaiwen_gateway.core.exceptions import (
    DrainError,
    InstanceDrainingError,
)
from kaiwen_gateway.core.experimental_draining import (
    EXPERIMENTAL_DRAIN_CONTRACT_VERSION,
    NativeDrainCoordinator,
)
from kaiwen_gateway.core.experimental_supervisor import (
    CleanupOutcome,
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

    _HAS_NATIVE_DRAIN = (
        getattr(_native_mod, "EXPERIMENTAL_DRAIN_CONTRACT_VERSION", None)
        == EXPERIMENTAL_DRAIN_CONTRACT_VERSION
    )
except Exception:
    _native_mod = None
    _HAS_NATIVE_DRAIN = False

pytestmark = pytest.mark.skipif(
    not _HAS_NATIVE_DRAIN,
    reason="kaiwen-gateway-native with experimental drain coordinator pilot not installed",
)


def _call_ctx(conn_id: str, tenant_id: str = "tenant-drain") -> VerifiedConnectionContext:
    principal = ProviderPrincipal(provider_id="synthetic")
    binding = TenantCallBinding(
        authorized_provider_id="synthetic",
        tenant_id=tenant_id,
        call_id=f"call-{conn_id}",
        allowed_scopes=frozenset({"voice.stream"}),
    )
    return bind_verified_connection_context(
        principal=principal,
        binding=binding,
        connection_id=conn_id,
    )


def _principal_ctx(conn_id: str, tenant_id: str = "tenant-drain") -> VerifiedPrincipalContext:
    principal = ProviderPrincipal(provider_id="synthetic")
    binding = TenantPrincipalBinding(
        authorized_provider_id="synthetic",
        tenant_id=tenant_id,
        principal_id=f"principal-{conn_id}",
        allowed_scopes=frozenset({"events.subscribe"}),
    )
    return bind_verified_principal_context(
        principal=principal,
        binding=binding,
        connection_id=conn_id,
    )


def test_gw29_gate_g_rejects_register_worker_and_admission_during_grace_period() -> None:
    coord = NativeDrainCoordinator(
        max_concurrent_connections=8,
        max_connections_per_tenant=8,
        policy=DrainPolicy(grace_period=2.0, force_close_timeout=1.0),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.5),
    )
    assert str(coord.state) == InstanceDrainState.ACCEPTING.value
    assert coord.readiness().ready is True

    call_sup = coord.admit_call(_call_ctx("gate-g-call"))
    principal_sup = coord.admit_principal(_principal_ctx("gate-g-principal"))

    # Synchronously transition Accepting -> Draining BEFORE Phase 2a cancellation fan-out.
    pending = coord.begin_drain(DrainPolicy(grace_period=2.0, force_close_timeout=1.0))
    assert str(coord.state) == InstanceDrainState.DRAINING.value
    assert coord.readiness().ready is False
    assert coord.readiness().reason == "draining"
    assert call_sup.is_cancelled is False
    assert principal_sup.is_cancelled is False

    # Gate G: worker registration on already-admitted supervisors MUST fail with InstanceDrainingError!
    with pytest.raises(InstanceDrainingError):
        call_sup.register_worker()
    with pytest.raises(InstanceDrainingError):
        principal_sup.register_worker()

    # New admissions MUST also fail closed with zero capacity mutation.
    with pytest.raises(InstanceDrainingError):
        coord.admit_call(_call_ctx("gate-g-late-call"))
    with pytest.raises(InstanceDrainingError):
        coord.admit_principal(_principal_ctx("gate-g-late-principal"))

    # Close both cleanly so pending.finish() completes immediately.
    call_sup.close(TerminalReason.NORMAL)
    principal_sup.close(TerminalReason.NORMAL)
    report = pending.finish()
    assert pending.is_consumed is True
    assert report.initial_connections == 2
    assert report.graceful_completions == 2
    assert report.unresolved_connections == 0
    assert report.active_leases_remaining == 0
    assert report.final_state == InstanceDrainState.STOPPED

    # Re-calling finish() on a consumed handle fails closed.
    with pytest.raises(DrainError):
        pending.finish()


def test_gw29_concurrent_admit_vs_begin_drain_linearization() -> None:
    coord = NativeDrainCoordinator(
        max_concurrent_connections=64,
        max_connections_per_tenant=64,
        policy=DrainPolicy(grace_period=0.05, force_close_timeout=0.5),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.2),
    )

    n_threads = 12
    barrier = threading.Barrier(n_threads + 1)
    admitted_count = 0
    rejected_draining = 0
    lock = threading.Lock()

    def _admitter(idx: int) -> None:
        nonlocal admitted_count, rejected_draining
        barrier.wait()
        for j in range(4):
            cid = f"lin-{idx}-{j}"
            try:
                if (idx + j) % 2 == 0:
                    coord.admit_call(_call_ctx(cid, "tenant-lin"))
                else:
                    coord.admit_principal(_principal_ctx(cid, "tenant-lin"))
                with lock:
                    admitted_count += 1
            except InstanceDrainingError:
                with lock:
                    rejected_draining += 1

    threads = [threading.Thread(target=_admitter, args=(i,)) for i in range(n_threads)]
    for t in threads:
        t.start()

    barrier.wait()
    time.sleep(0.002)
    report = coord.drain()

    for t in threads:
        t.join(timeout=2.0)
        assert not t.is_alive()

    telemetry = coord.telemetry_snapshot()
    assert report.initial_connections == admitted_count
    assert telemetry.admissions_accepted == admitted_count
    assert telemetry.admissions_rejected_draining == rejected_draining
    assert (
        report.graceful_completions + report.force_closed + report.unresolved_connections
        == report.initial_connections
    )
    assert report.active_leases_remaining == 0
    assert report.final_state == InstanceDrainState.STOPPED


def test_gw29_gil_detachment_during_pending_finish_and_unconsumed_drop_fail_closed() -> None:
    # Part 1: GIL detachment during blocking pending.finish()
    coord = NativeDrainCoordinator(
        max_concurrent_connections=8,
        max_connections_per_tenant=8,
        policy=DrainPolicy(grace_period=2.0, force_close_timeout=1.0),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.5),
    )
    sup = coord.admit_call(_call_ctx("gil-drain-1"))
    worker = sup.register_worker()
    pending = coord.begin_drain(DrainPolicy(grace_period=2.0, force_close_timeout=1.0))

    result: list[Any] = []
    t0 = time.perf_counter()
    t = threading.Thread(target=lambda: result.append(pending.finish()))
    t.start()

    time.sleep(0.03)
    _ = repr(coord)
    _ = repr(pending)
    assert worker.complete_ok() is True
    sup.close(TerminalReason.NORMAL)

    t.join(timeout=2.0)
    elapsed = time.perf_counter() - t0
    assert not t.is_alive(), "pending.finish() deadlocked instead of detaching GIL"
    assert elapsed < 1.0, f"pending.finish() took {elapsed:.3f}s (expected fast wakeup)"
    assert len(result) == 1
    assert result[0].graceful_completions == 1
    assert result[0].deadline_exceeded is False

    # Part 2: Dropping an unconsumed NativePendingDrain fails closed without freeing active leases!
    coord2 = NativeDrainCoordinator(
        max_concurrent_connections=4,
        max_connections_per_tenant=4,
        policy=DrainPolicy(grace_period=0.5, force_close_timeout=0.5),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.2),
    )
    _active_sup = coord2.admit_call(_call_ctx("drop-pending-1"))
    pending2 = coord2.begin_drain()
    del pending2
    gc.collect()

    assert coord2.state == InstanceDrainState.STOPPED
    assert coord2.admission_snapshot().active_connections == 1
    with pytest.raises(DrainError):
        coord2.drain()


def test_gw29_adr0014_2000_cycle_failed_confirmed_clean_compaction_and_unresolved_guard() -> None:
    coord = NativeDrainCoordinator(
        max_concurrent_connections=8,
        max_connections_per_tenant=8,
        policy=DrainPolicy(grace_period=0.05, force_close_timeout=0.2),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.1),
    )

    total = 2_000
    for i in range(total):
        sup = coord.admit_call(_call_ctx(f"adr14-{i}", "tenant-adr14"))
        sup.register_cleanup_obligation()
        assert sup.begin_close(TerminalReason.NORMAL) is True
        sup.record_cleanup_result(CleanupOutcome.FAILED_BUT_RESOURCE_VERIFIED)
        out = sup.close(TerminalReason.NORMAL)
        assert out.state == ConnectionState.FAILED
        assert coord.retire_reconciled_connection(sup) is True
        assert coord.retire_reconciled_connection(sup) is False

    assert coord.managed_connection_count == 0
    assert coord.failed_reconciled_retired_count == total
    summaries = coord.historical_failure_summaries()
    assert len(summaries) == 256
    assert coord.dropped_historical_failure_summaries == total - 256
    assert coord.admission_snapshot().active_connections == 0

    # Physically unresolved failure MUST NEVER be compacted!
    unres = coord.admit_call(_call_ctx("adr14-unres", "tenant-adr14"))
    unres.register_cleanup_obligation()
    unres.begin_close(TerminalReason.NORMAL)
    unres.record_cleanup_result(CleanupOutcome.FAILED_RESOURCE_UNRESOLVED)
    unres.close(TerminalReason.NORMAL)
    assert coord.retire_reconciled_connection(unres) is False
    assert coord.prune_reconciled_connections() == 0
    assert coord.managed_connection_count == 1

    # Drain preserves failed_reconciled_before_drain == 2000 AND unresolved_connections == 1!
    report = coord.drain()
    assert report.initial_connections == 1
    assert report.unresolved_connections == 1
    assert report.active_leases_remaining == 1
    assert report.failed_reconciled_before_drain == total


def test_gw29_py_finalize_ex_secret_safe_diagnostics_and_cross_coordinator_isolation() -> None:
    secret_conn = "secret-drain-conn-777"
    secret_tenant = "secret-drain-tenant-abc"
    coord_a = NativeDrainCoordinator(max_concurrent_connections=4, max_connections_per_tenant=4)
    coord_b = NativeDrainCoordinator(max_concurrent_connections=4, max_connections_per_tenant=4)

    sup_b = coord_b.admit_call(_call_ctx(secret_conn, secret_tenant))
    sup_b.close(TerminalReason.NORMAL)
    # Cross-coordinator Arc::ptr_eq check rejects retiring sup_b through coord_a.
    assert coord_a.retire_closed_connection(sup_b) is False
    assert coord_a.retire_reconciled_connection(sup_b) is False
    assert coord_b.retire_closed_connection(sup_b) is True

    report_a = coord_a.drain()
    telemetry_a = coord_a.telemetry_snapshot()
    for text in (repr(coord_a), repr(report_a), repr(telemetry_a)):
        assert secret_conn not in text
        assert secret_tenant not in text

    # Py_FinalizeEx clean subprocess exit with live coordinator, supervisor, and unconsumed pending drain.
    code = """
from kaiwen_gateway.core.draining import DrainPolicy
from kaiwen_gateway.core.experimental_draining import NativeDrainCoordinator
from kaiwen_gateway.core.identity import (
    ProviderPrincipal,
    TenantCallBinding,
    bind_verified_connection_context,
)

coord = NativeDrainCoordinator(
    max_concurrent_connections=4,
    max_connections_per_tenant=4,
    policy=DrainPolicy(grace_period=0.5, force_close_timeout=0.5),
)
p = ProviderPrincipal(provider_id="synthetic")
b = TenantCallBinding(authorized_provider_id="synthetic", tenant_id="t1", call_id="c1", allowed_scopes=frozenset({"voice.stream"}))
ctx = bind_verified_connection_context(principal=p, binding=b, connection_id="fin-drain-1")
sup = coord.admit_call(ctx)
w = sup.register_worker()
pending = coord.begin_drain()
globals()["_keep"] = (coord, sup, w, pending)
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

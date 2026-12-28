"""GW2.8 Qualification Suite: Isolated Experimental Stateful ConnectionSupervisor Pilot.

Covers all Phase C (`WP-10`–`WP-17`) security, ownership, concurrency, and FFI invariants:
1. Lease transfer exclusivity, double-use rejection, call/principal kind mismatch, and
   prevention of premature lease release around the supervisor.
2. Abandoned ``WorkerHandle`` never attests termination and never releases capacity;
   dropping the supervisor quarantines the slot in the issuing ``NativeAdmissionController``.
3. Unresolved cleanup quarantine on drop, unreported cleanup obligation fail-closed folding,
   anti-fabrication guards on ``record_cleanup_result``, and ``FAILED_BUT_RESOURCE_VERIFIED``
   reconciled release contrast.
4. Cross-controller isolation and secret-safe ``__repr__`` (zero identity leakage).
5. GIL detachment under contended blocking ``close()`` + ``Py_FinalizeEx`` clean subprocess exit.
6. Multi-worker cooperative lifecycle parity (normal, cancelled, failed siblings, principal).
"""

from __future__ import annotations

import asyncio
import gc
import subprocess
import sys
import threading
import time
from typing import Any

import pytest

from kaiwen_gateway.core.exceptions import (
    ConnectionLifecycleError,
    InvalidLeaseError,
)
from kaiwen_gateway.core.experimental_admission import (
    NativeAdmissionController,
)
from kaiwen_gateway.core.experimental_supervisor import (
    EXPERIMENTAL_SUPERVISOR_CONTRACT_VERSION,
    CleanupOutcome,
    NativeConnectionSupervisor,
    NativePrincipalSupervisor,
    TerminationConfirmation,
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

    _HAS_NATIVE_SUPERVISOR = (
        getattr(_native_mod, "EXPERIMENTAL_SUPERVISOR_CONTRACT_VERSION", None)
        == EXPERIMENTAL_SUPERVISOR_CONTRACT_VERSION
    )
except Exception:
    _native_mod = None
    _HAS_NATIVE_SUPERVISOR = False

pytestmark = pytest.mark.skipif(
    not _HAS_NATIVE_SUPERVISOR,
    reason="kaiwen-gateway-native with experimental supervisor pilot not installed",
)


def _call_ctx(conn_id: str, tenant_id: str = "tenant-sup") -> VerifiedConnectionContext:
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


def _principal_ctx(conn_id: str, tenant_id: str = "tenant-sup") -> VerifiedPrincipalContext:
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


def test_gw28_lease_transfer_exclusivity_and_bypass_rejection() -> None:
    async def _run() -> None:
        ctrl = NativeAdmissionController(max_concurrent_connections=4, max_connections_per_tenant=4)
        call_lease = await ctrl.acquire(_call_ctx("conn-transfer-1"))
        principal_lease = await ctrl.acquire_principal(_principal_ctx("conn-transfer-p1"))

        # Kind mismatch fails closed WITHOUT consuming the lease.
        with pytest.raises(TypeError):
            NativeConnectionSupervisor(principal_lease)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            NativePrincipalSupervisor(call_lease)  # type: ignore[arg-type]
        assert call_lease.is_active
        assert principal_lease.is_active

        # Raw native handle kind mismatch also fails closed without consuming.
        with pytest.raises(_native_mod.NativeAdmissionError):
            _native_mod._NativeConnectionSupervisor(principal_lease._handle, 1.0, 1.0)
        assert principal_lease.is_active

        # Transfer call lease into NativeConnectionSupervisor.
        sup = NativeConnectionSupervisor(call_lease, policy=LifecyclePolicy(1.0, 0.2))
        assert sup.state == ConnectionState.ADMITTED
        assert sup.lease_active is True
        assert ctrl.snapshot().active_connections == 2

        # Original lease handle is now detached: cannot construct a second supervisor or release.
        assert not bool(call_lease.is_active)
        assert await call_lease.release() is False
        assert await ctrl.release(call_lease) is False
        assert ctrl.snapshot().active_connections == 2
        with pytest.raises(InvalidLeaseError):
            NativeConnectionSupervisor(call_lease)

        # Already-released lease cannot construct a supervisor.
        assert await principal_lease.release() is True
        with pytest.raises(InvalidLeaseError):
            NativePrincipalSupervisor(principal_lease)

        # Clean close releases the supervisor's lease.
        outcome = sup.close(TerminalReason.NORMAL)
        assert outcome.state == ConnectionState.CLOSED
        assert outcome.reason == TerminalReason.NORMAL
        assert outcome.termination_confirmation == TerminationConfirmation.CONFIRMED_CLEAN
        assert sup.is_cleanly_closed_and_released is True
        assert not bool(sup.lease_active)
        assert ctrl.snapshot().active_connections == 0
        assert ctrl.quarantined_connections() == 0

    asyncio.run(_run())


def test_gw28_abandoned_worker_never_attests_termination_and_quarantines_on_drop() -> None:
    async def _run() -> None:
        ctrl = NativeAdmissionController(max_concurrent_connections=4, max_connections_per_tenant=4)
        lease = await ctrl.acquire(_call_ctx("conn-abandoned-worker"))
        sup = NativeConnectionSupervisor(lease, policy=LifecyclePolicy(1.0, 0.05))

        worker = sup.register_worker()
        assert sup.state == ConnectionState.ACTIVE
        assert sup.active_workers == 1
        assert worker.worker_index == 0
        assert worker.is_completed is False

        # Drop WorkerHandle without calling complete_*() -> MUST NOT decrement outstanding_workers!
        del worker
        gc.collect()

        assert sup.active_workers == 1
        assert sup.is_cancelled is True
        assert sup.lease_active is True

        # Close times out because worker never attested termination; lease stays retained!
        outcome = sup.close(TerminalReason.NORMAL)
        assert outcome.state == ConnectionState.FAILED
        assert outcome.reason == TerminalReason.TIMEOUT
        assert outcome.termination_confirmation == TerminationConfirmation.UNVERIFIED_OR_UNRESOLVED
        assert sup.is_cleanly_closed_and_released is False
        assert sup.is_reconciled_failed_and_released is False
        assert sup.lease_active is True
        assert ctrl.snapshot().active_connections == 1

        # Dropping the supervisor with unresolved worker MUST quarantine capacity (P1-A)!
        del sup
        gc.collect()
        assert ctrl.quarantined_connections() == 1
        assert ctrl.is_quarantined_connection("conn-abandoned-worker") is True
        assert ctrl.snapshot().active_connections == 1

    asyncio.run(_run())


def test_gw28_cleanup_accounting_anti_fabrication_and_quarantine_vs_reconciled() -> None:
    async def _run() -> None:
        ctrl = NativeAdmissionController(max_concurrent_connections=4, max_connections_per_tenant=4)

        # Case 1: Anti-fabrication & unresolved cleanup quarantine
        lease1 = await ctrl.acquire(_call_ctx("conn-cleanup-unres"))
        sup1 = NativeConnectionSupervisor(lease1, policy=LifecyclePolicy(1.0, 0.2))
        # Cannot record cleanup outside CLOSING or with 0 obligations
        with pytest.raises(ConnectionLifecycleError):
            sup1.record_cleanup_result(CleanupOutcome.CONFIRMED_CLEAN)
        sup1.register_cleanup_obligation()
        assert sup1.begin_close(TerminalReason.NORMAL) is True
        assert sup1.begin_close(TerminalReason.NORMAL) is False  # idempotent
        sup1.record_cleanup_result(CleanupOutcome.FAILED_RESOURCE_UNRESOLVED)
        # Second record exceeds registered count -> rejected
        with pytest.raises(ConnectionLifecycleError):
            sup1.record_cleanup_result(CleanupOutcome.CONFIRMED_CLEAN)

        out1 = sup1.close(TerminalReason.NORMAL)
        assert out1.state == ConnectionState.FAILED
        assert out1.reason == TerminalReason.CLEANUP_FAILED
        assert out1.termination_confirmation == TerminationConfirmation.UNVERIFIED_OR_UNRESOLVED
        assert sup1.lease_active is True
        del sup1
        gc.collect()
        assert ctrl.quarantined_connections() == 1
        assert ctrl.is_quarantined_connection("conn-cleanup-unres") is True

        # Case 2: Unreported cleanup obligation folds into unresolved_cleanups (never ConfirmedClean)
        lease2 = await ctrl.acquire(_call_ctx("conn-cleanup-unreported"))
        sup2 = NativeConnectionSupervisor(lease2, policy=LifecyclePolicy(1.0, 0.2))
        sup2.register_cleanup_obligation()
        out2 = sup2.close(TerminalReason.NORMAL)
        assert out2.state == ConnectionState.FAILED
        assert out2.termination_confirmation == TerminationConfirmation.UNVERIFIED_OR_UNRESOLVED
        assert sup2.accounting().unresolved_cleanups == 1
        assert sup2.lease_active is True
        del sup2
        gc.collect()
        assert ctrl.quarantined_connections() == 2

        # Case 3: FAILED_BUT_RESOURCE_VERIFIED releases lease cleanly (no quarantine!)
        lease3 = await ctrl.acquire(_call_ctx("conn-cleanup-verified-fail"))
        sup3 = NativeConnectionSupervisor(lease3, policy=LifecyclePolicy(1.0, 0.2))
        sup3.register_cleanup_obligation()
        assert sup3.begin_close(TerminalReason.NORMAL) is True
        sup3.record_cleanup_result(CleanupOutcome.FAILED_BUT_RESOURCE_VERIFIED)
        out3 = sup3.close(TerminalReason.NORMAL)
        assert out3.state == ConnectionState.FAILED
        assert out3.termination_confirmation == TerminationConfirmation.CONFIRMED_CLEAN
        assert sup3.is_reconciled_failed_and_released is True
        assert sup3.lease_active is False
        assert ctrl.quarantined_connections() == 2
        assert ctrl.is_quarantined_connection("conn-cleanup-verified-fail") is False

    asyncio.run(_run())


def test_gw28_cross_controller_isolation_and_secret_safe_repr() -> None:
    async def _run() -> None:
        ctrl_a = NativeAdmissionController(
            max_concurrent_connections=4, max_connections_per_tenant=4
        )
        ctrl_b = NativeAdmissionController(
            max_concurrent_connections=4, max_connections_per_tenant=4
        )

        secret_conn = "secret-conn-id-999"
        secret_tenant = "secret-tenant-xyz"
        lease_a = await ctrl_a.acquire(_call_ctx(secret_conn, secret_tenant))
        lease_b = await ctrl_b.acquire(_call_ctx(secret_conn, secret_tenant))

        sup_a = NativeConnectionSupervisor(lease_a, policy=LifecyclePolicy(1.0, 0.2))
        worker_a = sup_a.register_worker()

        # Secret-safe repr must never leak connection_id or tenant_id.
        for text in (repr(sup_a), repr(worker_a)):
            assert secret_conn not in text
            assert secret_tenant not in text

        assert worker_a.complete_ok() is True
        assert worker_a.complete_ok() is False  # idempotent
        sup_a.close(TerminalReason.NORMAL)

        # Closing sup_a releases ctrl_a only; ctrl_b remains unaffected.
        assert ctrl_a.snapshot().active_connections == 0
        assert ctrl_b.snapshot().active_connections == 1
        assert await lease_b.release() is True
        assert ctrl_b.snapshot().active_connections == 0

    asyncio.run(_run())


def test_gw28_gil_detachment_under_contended_close_and_principal_parity() -> None:
    async def _run() -> None:
        ctrl = NativeAdmissionController(max_concurrent_connections=4, max_connections_per_tenant=4)
        lease = await ctrl.acquire_principal(_principal_ctx("conn-gil-principal"))
        sup = NativePrincipalSupervisor(lease, policy=LifecyclePolicy(1.0, 0.8))

        w1 = sup.register_worker()
        w2 = sup.register_worker()
        assert sup.active_workers == 2

        close_result: list[Any] = []

        def _closer() -> None:
            close_result.append(sup.close(TerminalReason.NORMAL))

        t0 = time.perf_counter()
        t = threading.Thread(target=_closer)
        t.start()

        # Wait until close() has entered CLOSING and is blocked in Rust condvar.wait_timeout.
        deadline = time.perf_counter() + 0.5
        while not sup.is_cancelled and time.perf_counter() < deadline:
            time.sleep(0.005)
        assert sup.is_cancelled is True

        # Non-blocking __repr__ while close() is active must never deadlock.
        _ = repr(sup)

        # Pure-Python work + worker completion while close() waits -> proves GIL is detached!
        _ = sum(i * i for i in range(1000))
        assert w1.complete_cancelled() is True
        assert w2.complete_ok() is True

        t.join(timeout=1.0)
        elapsed = time.perf_counter() - t0
        assert not t.is_alive(), "close() deadlocked instead of detaching GIL"
        assert elapsed < 0.5, (
            f"close() took {elapsed:.3f}s (expected fast wakeup, not 0.8s timeout)"
        )
        assert len(close_result) == 1
        outcome = close_result[0]
        assert outcome.state == ConnectionState.CLOSED
        assert outcome.termination_confirmation == TerminationConfirmation.CONFIRMED_CLEAN
        assert sup.is_cleanly_closed_and_released is True
        assert ctrl.snapshot().active_connections == 0

    asyncio.run(_run())


def test_gw28_py_finalize_ex_clean_subprocess_exit() -> None:
    code = """
import asyncio
from kaiwen_gateway.core.experimental_admission import NativeAdmissionController
from kaiwen_gateway.core.experimental_supervisor import (
    CleanupOutcome,
    NativeConnectionSupervisor,
)
from kaiwen_gateway.core.identity import (
    ProviderPrincipal,
    TenantCallBinding,
    bind_verified_connection_context,
)
from kaiwen_gateway.core.lifecycle import LifecyclePolicy, TerminalReason

async def main():
    ctrl = NativeAdmissionController(max_concurrent_connections=4, max_connections_per_tenant=4)
    p = ProviderPrincipal(provider_id="synthetic")
    b1 = TenantCallBinding(authorized_provider_id="synthetic", tenant_id="t1", call_id="c1", allowed_scopes=frozenset({"voice.stream"}))
    ctx1 = bind_verified_connection_context(principal=p, binding=b1, connection_id="fin-1")
    lease1 = await ctrl.acquire(ctx1)
    sup1 = NativeConnectionSupervisor(lease1, policy=LifecyclePolicy(1.0, 0.05))
    _w1 = sup1.register_worker()  # intentionally left alive at Py_FinalizeEx
    b2 = TenantCallBinding(authorized_provider_id="synthetic", tenant_id="t1", call_id="c2", allowed_scopes=frozenset({"voice.stream"}))
    ctx2 = bind_verified_connection_context(principal=p, binding=b2, connection_id="fin-2")
    lease2 = await ctrl.acquire(ctx2)
    sup2 = NativeConnectionSupervisor(lease2, policy=LifecyclePolicy(1.0, 0.05))
    sup2.register_cleanup_obligation()
    sup2.begin_close(TerminalReason.NORMAL)
    sup2.record_cleanup_result(CleanupOutcome.FAILED_RESOURCE_UNRESOLVED)
    sup2.close(TerminalReason.NORMAL)
    # Intentionally leave ctrl, sup1, _w1, sup2 alive at interpreter exit!
    globals()["_keep"] = (ctrl, sup1, _w1, sup2)

asyncio.run(main())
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

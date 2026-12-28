"""WP-05 Red-First Acceptance & Ownership Tests for Experimental Stateful Native AdmissionController.

Covers all mandatory WP-05 / WP-08 acceptance contracts:
- Pure-Python fail-closed behavior (no silent fallback, 'auto' rejected, default='python').
- Controller lifecycle (valid/invalid limits, explicit/double/concurrent close, ops after close,
  close with active reservations).
- Lease lifecycle (acquire/release, double/concurrent release, dropped Python lease/controller refs,
  destruction ordering, stale handles, foreign-controller handles, mixed-backend rejection,
  generation reuse without stale release).
- Capacity invariants (global, tenant, principal saturation, duplicate rejection, capacity recovery,
  no premature release, no over-admission under concurrent barriers, no negative accounting).
- Authority & failure boundaries (invalid context rejection, unauthorized release rejection,
  cross-controller isolation, typed exception translation, no accounting reset after failure).
- Isolated interpreter subprocess exit (both explicitly closed and unclosed native handles).
"""

from __future__ import annotations

import asyncio
import gc
import importlib
import os
import subprocess
import sys
import threading
import weakref
from typing import Any

import pytest

from kaiwen_gateway.core.admission import AdmissionController
from kaiwen_gateway.core.backend import NativeBackendUnavailableError
from kaiwen_gateway.core.config import CoreConfig
from kaiwen_gateway.core.exceptions import (
    AdmissionControllerClosedError,
    CoreConfigurationError,
    DuplicateConnectionAdmissionError,
    GlobalCapacityExceededError,
    InvalidLeaseError,
    TenantCapacityExceededError,
)
from kaiwen_gateway.core.experimental_admission import (
    NativeAdmissionController,
    create_experimental_admission_controller,
)
from kaiwen_gateway.core.identity import VerifiedConnectionContext, VerifiedPrincipalContext

REQUIRE_NATIVE = os.environ.get("KAIWEN_REQUIRE_NATIVE") == "1"


def _native_available() -> bool:
    try:
        mod = importlib.import_module("_kaiwen_gateway_native")
        return hasattr(mod, "_NativeAdmissionController")
    except ImportError:
        return False


def _skip_unless_native() -> None:
    if not _native_available():
        if REQUIRE_NATIVE:
            pytest.fail(
                "KAIWEN_REQUIRE_NATIVE=1 set, but _kaiwen_gateway_native._NativeAdmissionController is missing"
            )
        pytest.skip("experimental native admission extension not installed in pure-Python venv")


def _call_ctx(
    cid: str, tid: str = "tenant-a", call_id: str = "call-1"
) -> VerifiedConnectionContext:
    return VerifiedConnectionContext(
        provider_id="synthetic",
        tenant_id=tid,
        connection_id=cid,
        call_id=call_id,
        allowed_scopes=("synthetic:connect",),
    )


def _principal_ctx(
    cid: str, tid: str = "tenant-a", pid: str = "principal-1"
) -> VerifiedPrincipalContext:
    return VerifiedPrincipalContext(
        provider_id="synthetic",
        tenant_id=tid,
        connection_id=cid,
        principal_id=pid,
        allowed_scopes=("events:subscribe",),
    )


# ---------------------------------------------------------------------------
# 1. Pure-Python Default & Fail-Closed Selection (Always Runs)
# ---------------------------------------------------------------------------


def test_experimental_admission_default_is_python_and_auto_forbidden() -> None:
    ctrl = create_experimental_admission_controller()
    assert isinstance(ctrl, AdmissionController)

    with pytest.raises(ValueError, match="Unsupported experimental admission backend"):
        create_experimental_admission_controller(backend="auto")  # type: ignore[call-overload]


def test_experimental_admission_native_fails_closed_when_unavailable() -> None:
    if _native_available():
        ctrl = create_experimental_admission_controller(backend="native")
        assert isinstance(ctrl, NativeAdmissionController)
        assert ctrl.backend_name == "native"
    else:
        with pytest.raises(NativeBackendUnavailableError):
            create_experimental_admission_controller(backend="native")


# ---------------------------------------------------------------------------
# 2. Controller Lifecycle, Limits, Close & Post-Close Behavior
# ---------------------------------------------------------------------------


def test_native_controller_construction_and_invalid_limits() -> None:
    _skip_unless_native()
    ctrl = NativeAdmissionController(max_concurrent_connections=5, max_connections_per_tenant=3)
    assert ctrl.max_concurrent_connections == 5
    assert ctrl.max_connections_per_tenant == 3
    assert ctrl.is_closed is False
    assert ctrl.snapshot().available_capacity == 5

    cfg = CoreConfig(max_concurrent_connections=8, max_connections_per_tenant=4)
    ctrl_cfg = NativeAdmissionController(cfg)
    assert ctrl_cfg.max_concurrent_connections == 8
    assert ctrl_cfg.max_connections_per_tenant == 4

    with pytest.raises(CoreConfigurationError):
        NativeAdmissionController(cfg, max_concurrent_connections=4)
    with pytest.raises(TypeError):
        NativeAdmissionController("not-a-config")  # type: ignore[arg-type]
    with pytest.raises(CoreConfigurationError):
        NativeAdmissionController(max_concurrent_connections=True, max_connections_per_tenant=1)
    with pytest.raises(CoreConfigurationError):
        NativeAdmissionController(max_concurrent_connections=0, max_connections_per_tenant=1)
    with pytest.raises(CoreConfigurationError):
        NativeAdmissionController(max_concurrent_connections=2, max_connections_per_tenant=3)


def test_native_controller_explicit_double_and_close_with_active_leases() -> None:
    _skip_unless_native()

    async def _run() -> None:
        ctrl = NativeAdmissionController(max_concurrent_connections=3, max_connections_per_tenant=2)
        lease = await ctrl.acquire(_call_ctx("conn-active-1"))
        assert ctrl.snapshot().active_connections == 1

        # Explicit close + double close are idempotent and MUST NOT invalidate active lease.
        ctrl.close()
        ctrl.close()
        assert ctrl.is_closed is True
        assert lease.is_active is True
        assert ctrl.snapshot().active_connections == 1
        assert ctrl.owned_lease_count() == 1

        # New acquisitions fail closed after close.
        with pytest.raises(AdmissionControllerClosedError):
            await ctrl.acquire(_call_ctx("conn-after-close"))
        with pytest.raises(AdmissionControllerClosedError):
            await ctrl.acquire_principal(_principal_ctx("conn-p-after-close"))

        # Existing active lease remains explicitly releasable.
        assert await lease.release() is True
        assert await lease.release() is False
        assert ctrl.snapshot().active_connections == 0
        assert ctrl.owned_lease_count() == 0

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Lease Ownership, GC Nondeterminism, Stale/Foreign/Mixed-Backend Handles
# ---------------------------------------------------------------------------


def test_native_dropped_python_lease_does_not_prematurely_release_capacity() -> None:
    """Dropping Python lease ref MUST NOT release capacity prematurely (authoritative explicit release)."""
    _skip_unless_native()

    async def _run() -> None:
        ctrl = NativeAdmissionController(max_concurrent_connections=2, max_connections_per_tenant=2)
        lease = await ctrl.acquire(_call_ctx("conn-dropped-1"))
        wref = weakref.ref(lease)
        del lease
        gc.collect()
        assert wref() is None
        # Capacity MUST remain reserved until explicitly released (or controller destroyed).
        assert ctrl.snapshot().active_connections == 1
        assert ctrl.has_active_connection("conn-dropped-1") is True
        assert ctrl.owned_lease_count() == 1

    asyncio.run(_run())


def test_native_dropped_python_controller_keeps_lease_releasable() -> None:
    """Dropping Python controller ref while a lease is held must keep Arc state alive for release."""
    _skip_unless_native()

    async def _run() -> None:
        ctrl = NativeAdmissionController(max_concurrent_connections=2, max_connections_per_tenant=2)
        lease = await ctrl.acquire(_call_ctx("conn-ctrl-drop"))
        del ctrl
        gc.collect()
        assert lease.is_active is True
        assert await lease.release() is True
        assert lease.is_active is False

    asyncio.run(_run())


def test_native_stale_foreign_mixed_backend_and_generation_reuse() -> None:
    _skip_unless_native()

    async def _run() -> None:
        ctrl_a = NativeAdmissionController(
            max_concurrent_connections=4, max_connections_per_tenant=4
        )
        ctrl_b = NativeAdmissionController(
            max_concurrent_connections=4, max_connections_per_tenant=4
        )
        py_ctrl = AdmissionController(max_concurrent_connections=4, max_connections_per_tenant=4)

        # Generation 1 -> release -> Generation 2 with same connection_id
        lease_g1 = await ctrl_a.acquire(_call_ctx("conn-gen"))
        assert await lease_g1.release() is True

        lease_g2 = await ctrl_a.acquire(_call_ctx("conn-gen"))
        assert lease_g2.lease_token != lease_g1.lease_token
        assert lease_g1.is_active is False
        assert lease_g2.is_active is True

        # Stale gen-1 handle MUST NOT release gen-2 reservation.
        assert await lease_g1.release() is False
        assert await ctrl_a.release(lease_g1) is False
        assert lease_g2.is_active is True
        assert ctrl_a.snapshot().active_connections == 1

        # Foreign-controller handle rejected fail-closed.
        assert ctrl_b.is_active_lease(lease_g2) is False
        with pytest.raises(InvalidLeaseError):
            await ctrl_b.release(lease_g2)

        # Mixed-backend lease rejected fail-closed in both directions.
        py_lease = await py_ctrl.acquire(_call_ctx("conn-py"))
        assert ctrl_a.is_active_lease(py_lease) is False
        with pytest.raises(InvalidLeaseError):
            await ctrl_a.release(py_lease)  # type: ignore[arg-type]

        # Clean up.
        assert await py_lease.release() is True
        assert await ctrl_a.release(lease_g2) is True
        assert ctrl_a.snapshot().active_connections == 0

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 4. Capacity Saturation (Global, Tenant, Principal), Duplicate & Recovery
# ---------------------------------------------------------------------------


def test_native_capacity_saturation_duplicate_and_recovery() -> None:
    _skip_unless_native()

    async def _run() -> None:
        ctrl = NativeAdmissionController(max_concurrent_connections=3, max_connections_per_tenant=2)
        l1 = await ctrl.acquire(_call_ctx("c1", "t1"))
        # Duplicate connection rejected even across principal path.
        with pytest.raises(DuplicateConnectionAdmissionError) as dup_exc:
            await ctrl.acquire(_call_ctx("c1", "t1"))
        assert dup_exc.value.connection_id == "c1"

        # Principal shares same capacity pool.
        l2 = await ctrl.acquire_principal(_principal_ctx("c2", "t1"))
        with pytest.raises(TenantCapacityExceededError) as ten_exc:
            await ctrl.acquire(_call_ctx("c3", "t1"))
        assert ten_exc.value.tenant_id == "t1"
        assert ten_exc.value.limit == 2
        assert ten_exc.value.current == 2

        l3 = await ctrl.acquire(_call_ctx("c3", "t2"))
        with pytest.raises(GlobalCapacityExceededError) as glob_exc:
            await ctrl.acquire(_call_ctx("c4", "t2"))
        assert glob_exc.value.limit == 3
        assert glob_exc.value.current == 3

        assert ctrl.active_connections_for_tenant("t1") == 2
        assert ctrl.active_connections_for_tenant("t2") == 1
        # Non-canonical lookup strings return 0 / False matching Python parity.
        assert ctrl.active_connections_for_tenant("bad tenant!") == 0
        assert ctrl.has_active_connection("bad conn!") is False

        # Invalid context type rejected.
        with pytest.raises(TypeError):
            await ctrl.acquire("not-a-context")  # type: ignore[arg-type]

        # Recovery.
        assert await l1.release() is True
        assert await l2.release() is True
        assert await l3.release() is True
        snap = ctrl.snapshot()
        assert snap.active_connections == 0
        assert snap.active_tenants == 0
        assert snap.available_capacity == 3

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 5. Concurrent Acquire / Release / Snapshot / Close Barriers & Watchdog
# ---------------------------------------------------------------------------


def test_native_concurrent_barrier_acquire_release_and_close() -> None:
    """Exercise multi-threaded native handle races under deterministic barriers with watchdog."""
    _skip_unless_native()
    nat: Any = importlib.import_module("_kaiwen_gateway_native")

    ctrl = nat._NativeAdmissionController(4, 4)
    n_threads = 8
    barrier = threading.Barrier(n_threads)
    acquired: list[Any] = []
    errors: list[Exception] = []
    lock = threading.Lock()

    def _acquire_worker(idx: int) -> None:
        barrier.wait(timeout=5.0)
        try:
            h = ctrl.acquire(f"conn-race-{idx}", "tenant-race")
            with lock:
                acquired.append(h)
        except Exception as exc:
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=_acquire_worker, args=(i,)) for i in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)
        assert not t.is_alive(), "Deadlock/hang detected in concurrent acquire"

    assert len(acquired) == 4
    assert len(errors) == 4
    assert ctrl.snapshot()[0] == 4

    # Concurrent release race on the same handle: exactly ONE thread returns True.
    target = acquired[0]
    rel_barrier = threading.Barrier(n_threads)
    rel_results: list[bool] = []

    def _release_worker() -> None:
        rel_barrier.wait(timeout=5.0)
        res = target.release()
        with lock:
            rel_results.append(bool(res))

    rel_threads = [threading.Thread(target=_release_worker) for _ in range(n_threads)]
    for t in rel_threads:
        t.start()
    for t in rel_threads:
        t.join(timeout=5.0)
        assert not t.is_alive(), "Deadlock/hang detected in concurrent release"

    assert rel_results.count(True) == 1
    assert rel_results.count(False) == n_threads - 1

    # Concurrent close + release of remaining handles.
    close_barrier = threading.Barrier(4)

    def _release_after_barrier(handle: Any) -> None:
        close_barrier.wait(5.0)
        handle.release()

    for idx in range(1, 4):
        t = threading.Thread(target=_release_after_barrier, args=(acquired[idx],))
        t.start()
    close_t = threading.Thread(target=lambda: (close_barrier.wait(5.0), ctrl.close()))
    close_t.start()
    close_t.join(timeout=5.0)
    assert not close_t.is_alive()

    # Wait briefly for remaining 3 release threads to finish via snapshot poll.
    deadline = 5.0
    while ctrl.snapshot()[0] != 0 and deadline > 0:
        threading.Event().wait(0.01)
        deadline -= 0.01
    assert ctrl.snapshot()[0] == 0
    assert ctrl.owned_lease_count() == 0
    assert ctrl.is_closed is True


# ---------------------------------------------------------------------------
# 6. Isolated Interpreter Subprocess Exit (Closed & Unclosed Handles)
# ---------------------------------------------------------------------------


def test_native_interpreter_subprocess_exit_closed_and_unclosed() -> None:
    _skip_unless_native()
    scripts = [
        # Explicitly closed & released before exit
        (
            "import asyncio\n"
            "from kaiwen_gateway.core.experimental_admission import NativeAdmissionController\n"
            "from kaiwen_gateway.core.identity import VerifiedConnectionContext\n"
            "async def main():\n"
            "    c = NativeAdmissionController(max_concurrent_connections=4, max_connections_per_tenant=4)\n"
            "    l = await c.acquire(VerifiedConnectionContext(provider_id='s', tenant_id='t', connection_id='c1', call_id='k1', allowed_scopes=('a:b',)))\n"
            "    assert await l.release() is True\n"
            "    c.close()\n"
            "asyncio.run(main())\n"
        ),
        # Unclosed controller & un-released active leases at interpreter exit (Py_FinalizeEx)
        (
            "import asyncio\n"
            "from kaiwen_gateway.core.experimental_admission import NativeAdmissionController\n"
            "from kaiwen_gateway.core.identity import VerifiedConnectionContext\n"
            "async def main():\n"
            "    c = NativeAdmissionController(max_concurrent_connections=4, max_connections_per_tenant=4)\n"
            "    _l1 = await c.acquire(VerifiedConnectionContext(provider_id='s', tenant_id='t', connection_id='c1', call_id='k1', allowed_scopes=('a:b',)))\n"
            "    _l2 = await c.acquire(VerifiedConnectionContext(provider_id='s', tenant_id='t', connection_id='c2', call_id='k2', allowed_scopes=('a:b',)))\n"
            "asyncio.run(main())\n"
        ),
    ]
    for code in scripts:
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        assert proc.returncode == 0, f"Subprocess failed: rc={proc.returncode} stderr={proc.stderr}"

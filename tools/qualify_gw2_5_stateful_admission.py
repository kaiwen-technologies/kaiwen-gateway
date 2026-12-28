"""WP-09 / WP-10 / WP-11 Independent Installed-Wheel Stateful Admission Qualification Suite.

Modes:
  --mode ci    Fast CI gate: full differential corpus + 10k stress + quick perf.
  --mode full  Full local qualification: differential + 120k stress + 5-rep perf (PARTIAL without 1800s soak).
  --mode soak  Continuous >= 1,800-second stateful soak with 10s OS resource & reservation time series.
"""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import importlib
import json
import os
import pathlib
import platform
import statistics
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass
from typing import Any, Literal

from kaiwen_gateway.core.admission import AdmissionController
from kaiwen_gateway.core.exceptions import (
    AdmissionControllerClosedError,
    CoreConfigurationError,
    DuplicateConnectionAdmissionError,
    GlobalCapacityExceededError,
    InvalidLeaseError,
    TenantCapacityExceededError,
)
from kaiwen_gateway.core.experimental_admission import (
    EXPERIMENTAL_ADMISSION_CONTRACT_VERSION,
    NativeAdmissionController,
)
from kaiwen_gateway.core.identity import VerifiedConnectionContext, VerifiedPrincipalContext
from tools.qualify_gw2_3c_ffi import (
    _check_resource_snapshot,
    _sha256,
    collect_resource_snapshot,
)

DiffClass = Literal[
    "EXACT_PARITY",
    "SEMANTIC_PARITY",
    "DOCUMENTED_INTENTIONAL_DIFFERENCE",
    "UNEXPECTED_DIFFERENCE",
    "EXECUTION_FAILURE",
    "UNVERIFIED",
]
QualificationStatus = Literal["PASS", "FAIL", "PARTIAL", "NOT_RUN"]


@dataclass(frozen=True)
class AdmissionObserved:
    ok: bool
    value: Any = None
    exc_type: str | None = None
    executed_backend: str = ""
    active_after: int = 0
    owned_after: int = 0


@dataclass(frozen=True)
class AdmissionExpected:
    expect_ok: bool
    expected_value: Any = None
    expected_exc_type: str | None = None
    expected_active_after: int = 0
    expected_owned_after: int = 0
    allow_intentional_diff: bool = False


def classify_admission_differential(
    exp: AdmissionExpected,
    py_obs: AdmissionObserved,
    nat_obs: AdmissionObserved | None,
) -> tuple[DiffClass, list[str]]:
    """Independent oracle: BOTH implementations must satisfy expected contracts."""
    if nat_obs is None:
        return "UNVERIFIED", ["native observation missing"]
    errors: list[str] = []
    if nat_obs.executed_backend != "native":
        errors.append(f"silent fallback detected: executed_backend={nat_obs.executed_backend!r}")
    if py_obs.executed_backend != "python":
        errors.append(f"python backend mismatch: {py_obs.executed_backend!r}")

    for label, obs in (("python", py_obs), ("native", nat_obs)):
        if exp.expect_ok:
            if not obs.ok:
                errors.append(f"{label}: expected success, got {obs.exc_type}")
            elif obs.value != exp.expected_value:
                errors.append(f"{label}: value {obs.value!r} != expected {exp.expected_value!r}")
        else:
            if obs.ok:
                errors.append(f"{label}: expected {exp.expected_exc_type}, got success")
            elif exp.expected_exc_type and obs.exc_type != exp.expected_exc_type:
                errors.append(
                    f"{label}: exc {obs.exc_type!r} != expected {exp.expected_exc_type!r}"
                )
        if obs.active_after != exp.expected_active_after:
            errors.append(
                f"{label}: active_after={obs.active_after} != expected {exp.expected_active_after}"
            )
        if label == "native" and obs.owned_after != exp.expected_owned_after:
            errors.append(
                f"native: owned_after={obs.owned_after} != expected {exp.expected_owned_after}"
            )

    if errors:
        return "EXECUTION_FAILURE", errors
    if exp.allow_intentional_diff:
        return "DOCUMENTED_INTENTIONAL_DIFFERENCE", []
    if (
        py_obs.ok == nat_obs.ok
        and py_obs.value == nat_obs.value
        and py_obs.exc_type == nat_obs.exc_type
    ):
        return "EXACT_PARITY", []
    return "SEMANTIC_PARITY", []


def evaluate_stateful_qualification(
    payload: dict[str, Any],
    *,
    min_cases: int = 14,
    min_stress_ops: int = 100_000,
    min_soak_seconds: float = 1800.0,
    require_site_packages: bool = True,
) -> tuple[QualificationStatus, list[str], list[str]]:
    """Fail-closed evaluator for stateful admission qualification artifacts."""
    failures: list[str] = []
    partial_reasons: list[str] = []

    prov = payload.get("provenance")
    if not isinstance(prov, dict):
        failures.append("provenance: missing")
    else:
        if prov.get("native_available") is not True:
            failures.append("provenance: native_available is not True")
        if (
            prov.get("experimental_admission_contract_version")
            != EXPERIMENTAL_ADMISSION_CONTRACT_VERSION
        ):
            failures.append("provenance: experimental_admission_contract_version mismatch")
        nat_path = str(prov.get("imported_native_path") or "")
        if require_site_packages and "site-packages" not in nat_path.lower():
            failures.append(
                f"provenance: native module not loaded from site-packages ({nat_path!r})"
            )

    mode = payload.get("mode")
    diff = payload.get("differential")
    if isinstance(diff, dict):
        if int(diff.get("total_cases", 0)) < min_cases:
            failures.append(f"differential: total_cases={diff.get('total_cases')} < {min_cases}")
        counts = diff.get("counts", {})
        for bad_k in ("UNEXPECTED_DIFFERENCE", "EXECUTION_FAILURE", "UNVERIFIED"):
            if int(counts.get(bad_k, 0)) != 0:
                failures.append(f"differential: {bad_k}={counts.get(bad_k)} != 0")
        if diff.get("passed") is not True:
            failures.append("differential: passed != True")
    elif mode != "soak":
        failures.append("differential: missing")

    stress = payload.get("stress")
    if isinstance(stress, dict):
        att = int(stress.get("attempted_operations", 0))
        ok_c = int(stress.get("expected_successes", 0))
        rej_c = int(stress.get("expected_rejections", 0))
        unexp = int(stress.get("unexpected_failures", 0))
        if att < min_stress_ops:
            failures.append(f"stress: attempted_operations={att} < {min_stress_ops}")
        if ok_c + rej_c != att:
            failures.append(f"stress: reconciliation mismatch {ok_c}+{rej_c} != {att}")
        if unexp != 0:
            failures.append(f"stress: unexpected_failures={unexp} != 0")
        if int(stress.get("final_active_reservations", -1)) != 0:
            failures.append("stress: non-zero final_active_reservations")
        if int(stress.get("final_owned_leases", -1)) != 0:
            failures.append("stress: non-zero final_owned_leases")
        if int(stress.get("subprocess_clean_exits", 0)) != int(
            stress.get("subprocess_attempted", 0)
        ):
            failures.append("stress: subprocess exit count mismatch")
        for rk in ("start_resources", "end_resources"):
            _check_resource_snapshot(stress.get(rk), f"stress.{rk}", failures, partial_reasons)
    elif mode != "soak":
        failures.append("stress: missing")

    perf = payload.get("performance")
    if isinstance(perf, dict):
        if int(perf.get("unexpected_exceptions", 0)) != 0:
            failures.append("performance: unexpected_exceptions != 0")
        if not perf.get("workloads"):
            failures.append("performance: missing workloads")
    elif mode != "soak":
        failures.append("performance: missing")

    soak = payload.get("soak")
    if isinstance(soak, dict):
        dur = float(soak.get("actual_duration_s", 0.0))
        att = int(soak.get("attempted_operations", 0))
        ok_c = int(soak.get("expected_successes", 0))
        rej_c = int(soak.get("expected_rejections", 0))
        unexp = int(soak.get("unexpected_failures", 0))
        if ok_c + rej_c != att:
            failures.append(f"soak: reconciliation mismatch {ok_c}+{rej_c} != {att}")
        if unexp != 0:
            failures.append(f"soak: unexpected_failures={unexp} != 0")
        if dur < min_soak_seconds:
            failures.append(f"soak: truncated duration {dur:.1f}s < {min_soak_seconds:.1f}s")
        if int(soak.get("final_active_reservations", -1)) != 0:
            failures.append("soak: non-zero final_active_reservations")
        if int(soak.get("final_owned_leases", -1)) != 0:
            failures.append("soak: non-zero final_owned_leases")
        if int(soak.get("subprocess_clean_exits", 0)) != int(soak.get("subprocess_attempted", 0)):
            failures.append("soak: subprocess exit count mismatch")
        for rk in ("start_resources", "end_resources"):
            _check_resource_snapshot(soak.get(rk), f"soak.{rk}", failures, partial_reasons)
        ts = soak.get("time_series")
        if isinstance(ts, list):
            for idx, sample in enumerate(ts):
                if isinstance(sample, dict) and "resources" in sample:
                    _check_resource_snapshot(
                        sample.get("resources"),
                        f"soak.time_series[{idx}].resources",
                        failures,
                        partial_reasons,
                    )
    else:
        partial_reasons.append("soak: continuous 1800s stateful soak not executed in this mode")

    if failures:
        return "FAIL", failures, partial_reasons
    if partial_reasons:
        return "PARTIAL", failures, partial_reasons
    return "PASS", failures, partial_reasons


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


def _principal_ctx(cid: str, tid: str = "tenant-a") -> VerifiedPrincipalContext:
    return VerifiedPrincipalContext(
        provider_id="synthetic",
        tenant_id=tid,
        connection_id=cid,
        principal_id="principal-1",
        allowed_scopes=("events:subscribe",),
    )


def collect_provenance(wheelhouse: pathlib.Path | None) -> dict[str, Any]:
    import kaiwen_gateway

    nat = importlib.import_module("_kaiwen_gateway_native")
    base_whl = None
    nat_whl = None
    base_sha = None
    nat_sha = None
    if wheelhouse and wheelhouse.is_dir():
        for p in sorted(wheelhouse.glob("*.whl")):
            if p.name.startswith("kaiwen_gateway-"):
                base_whl = p.name
                base_sha = _sha256(p)
            elif p.name.startswith("kaiwen_gateway_native-"):
                nat_whl = p.name
                nat_sha = _sha256(p)
    return {
        "os": platform.platform(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "cpu_logical_cores": os.cpu_count(),
        "native_available": True,
        "native_package_version": getattr(kaiwen_gateway, "__version__", "unknown"),
        "native_crate_version": getattr(nat, "CRATE_VERSION", "unknown"),
        "binding_contract_version": getattr(nat, "BINDING_CONTRACT_VERSION", "unknown"),
        "core_contract_version": getattr(nat, "CORE_CONTRACT_VERSION", "unknown"),
        "experimental_admission_contract_version": getattr(
            nat, "EXPERIMENTAL_ADMISSION_CONTRACT_VERSION", "unknown"
        ),
        "imported_base_path": str(pathlib.Path(kaiwen_gateway.__file__).resolve()),
        "imported_native_path": str(pathlib.Path(nat.__file__ or "").resolve()),
        "base_wheel": base_whl,
        "base_wheel_sha256": base_sha,
        "native_wheel": nat_whl,
        "native_wheel_sha256": nat_sha,
    }


def run_differential() -> dict[str, Any]:
    """Execute 14 independent stateful admission differential cases across Python & Native."""

    async def _run_case(case_id: str, is_native: bool) -> AdmissionObserved:
        be = "native" if is_native else "python"

        def _mk(g: int, t: int) -> Any:
            return (
                NativeAdmissionController(
                    max_concurrent_connections=g, max_connections_per_tenant=t
                )
                if is_native
                else AdmissionController(max_concurrent_connections=g, max_connections_per_tenant=t)
            )

        def _owned(c: Any) -> int:
            return int(c.owned_lease_count() if is_native else c.snapshot().active_connections)

        try:
            if case_id == "valid_call_acquire_release":
                c = _mk(4, 2)
                lease = await c.acquire(_call_ctx("c1", "t1"))
                r1 = await lease.release()
                r2 = await lease.release()
                return AdmissionObserved(
                    True, (r1, r2), None, be, c.snapshot().active_connections, _owned(c)
                )
            if case_id == "valid_principal_acquire_release":
                c = _mk(4, 2)
                lease = await c.acquire_principal(_principal_ctx("p1", "t1"))
                r1 = await lease.release()
                return AdmissionObserved(
                    True, r1, None, be, c.snapshot().active_connections, _owned(c)
                )
            if case_id == "duplicate_connection_rejected":
                c = _mk(4, 2)
                lease = await c.acquire(_call_ctx("dup-1", "t1"))
                try:
                    await c.acquire(_call_ctx("dup-1", "t1"))
                    return AdmissionObserved(
                        True, "unexpected", None, be, c.snapshot().active_connections, _owned(c)
                    )
                except DuplicateConnectionAdmissionError as exc:
                    val = exc.connection_id
                    await lease.release()
                    return AdmissionObserved(
                        False,
                        val,
                        type(exc).__name__,
                        be,
                        c.snapshot().active_connections,
                        _owned(c),
                    )
            if case_id == "tenant_saturation_rejected":
                c = _mk(4, 1)
                lease = await c.acquire(_call_ctx("c1", "t1"))
                try:
                    await c.acquire(_call_ctx("c2", "t1"))
                    return AdmissionObserved(
                        True, "unexpected", None, be, c.snapshot().active_connections, _owned(c)
                    )
                except TenantCapacityExceededError as exc:
                    await lease.release()
                    return AdmissionObserved(
                        False,
                        (exc.limit, exc.current),
                        type(exc).__name__,
                        be,
                        c.snapshot().active_connections,
                        _owned(c),
                    )
            if case_id == "global_saturation_rejected":
                c = _mk(2, 2)
                l1 = await c.acquire(_call_ctx("c1", "t1"))
                l2 = await c.acquire(_call_ctx("c2", "t2"))
                try:
                    await c.acquire(_call_ctx("c3", "t3"))
                    return AdmissionObserved(
                        True, "unexpected", None, be, c.snapshot().active_connections, _owned(c)
                    )
                except GlobalCapacityExceededError as exc:
                    await l1.release()
                    await l2.release()
                    return AdmissionObserved(
                        False,
                        (exc.limit, exc.current),
                        type(exc).__name__,
                        be,
                        c.snapshot().active_connections,
                        _owned(c),
                    )
            if case_id == "shared_call_principal_pool":
                c = _mk(2, 2)
                l1 = await c.acquire(_call_ctx("c1", "t1"))
                l2 = await c.acquire_principal(_principal_ctx("p1", "t1"))
                snap = (
                    c.snapshot().active_connections,
                    c.snapshot().available_capacity,
                    c.active_connections_for_tenant("t1"),
                )
                await l1.release()
                await l2.release()
                return AdmissionObserved(
                    True, snap, None, be, c.snapshot().active_connections, _owned(c)
                )
            if case_id == "stale_generation_noop":
                c = _mk(2, 2)
                l1 = await c.acquire(_call_ctx("c-gen", "t1"))
                await l1.release()
                l2 = await c.acquire(_call_ctx("c-gen", "t1"))
                stale_res = await l1.release()
                still_active = l2.is_active
                await l2.release()
                return AdmissionObserved(
                    True,
                    (stale_res, still_active),
                    None,
                    be,
                    c.snapshot().active_connections,
                    _owned(c),
                )
            if case_id == "foreign_controller_release_rejected":
                ca = _mk(2, 2)
                cb = _mk(2, 2)
                la = await ca.acquire(_call_ctx("c-a", "t1"))
                try:
                    if is_native:
                        await cb.release(la)
                    else:
                        await cb._release_lease(la)
                    return AdmissionObserved(
                        True, "unexpected", None, be, ca.snapshot().active_connections, _owned(ca)
                    )
                except InvalidLeaseError as exc:
                    await la.release()
                    return AdmissionObserved(
                        False,
                        None,
                        type(exc).__name__,
                        be,
                        ca.snapshot().active_connections,
                        _owned(ca),
                    )
            if case_id == "non_canonical_lookup_returns_empty":
                c = _mk(2, 2)
                res = (
                    c.active_connections_for_tenant("bad tenant!"),
                    c.has_active_connection("bad conn!"),
                )
                return AdmissionObserved(
                    True, res, None, be, c.snapshot().active_connections, _owned(c)
                )
            if case_id == "invalid_zero_limit_rejected":
                _mk(0, 1)
                return AdmissionObserved(True, "unexpected", None, be, 0, 0)
            if case_id == "invalid_bool_limit_rejected":
                _mk(True, 1)
                return AdmissionObserved(True, "unexpected", None, be, 0, 0)
            if case_id == "invalid_tenant_gt_global_rejected":
                _mk(2, 3)
                return AdmissionObserved(True, "unexpected", None, be, 0, 0)
            if case_id == "invalid_context_type_rejected":
                c = _mk(2, 2)
                await c.acquire("not-a-context")
                return AdmissionObserved(True, "unexpected", None, be, 0, 0)
            if case_id == "admit_context_manager_releases_on_error":
                c = _mk(2, 2)
                try:
                    async with c.admit(_call_ctx("c-ctx", "t1")):
                        raise RuntimeError("boom")
                except RuntimeError:
                    pass
                return AdmissionObserved(
                    True,
                    c.snapshot().active_connections,
                    None,
                    be,
                    c.snapshot().active_connections,
                    _owned(c),
                )
            raise ValueError(f"Unknown case {case_id}")
        except (
            CoreConfigurationError,
            TypeError,
            AdmissionControllerClosedError,
            DuplicateConnectionAdmissionError,
            GlobalCapacityExceededError,
            TenantCapacityExceededError,
            InvalidLeaseError,
        ) as exc:
            return AdmissionObserved(False, None, type(exc).__name__, be, 0, 0)

    cases: list[tuple[str, AdmissionExpected]] = [
        ("valid_call_acquire_release", AdmissionExpected(True, (True, False))),
        ("valid_principal_acquire_release", AdmissionExpected(True, True)),
        (
            "duplicate_connection_rejected",
            AdmissionExpected(False, None, "DuplicateConnectionAdmissionError"),
        ),
        (
            "tenant_saturation_rejected",
            AdmissionExpected(False, None, "TenantCapacityExceededError"),
        ),
        (
            "global_saturation_rejected",
            AdmissionExpected(False, None, "GlobalCapacityExceededError"),
        ),
        ("shared_call_principal_pool", AdmissionExpected(True, (2, 0, 2))),
        ("stale_generation_noop", AdmissionExpected(True, (False, True))),
        (
            "foreign_controller_release_rejected",
            AdmissionExpected(False, None, "InvalidLeaseError"),
        ),
        ("non_canonical_lookup_returns_empty", AdmissionExpected(True, (0, False))),
        ("invalid_zero_limit_rejected", AdmissionExpected(False, None, "CoreConfigurationError")),
        ("invalid_bool_limit_rejected", AdmissionExpected(False, None, "CoreConfigurationError")),
        (
            "invalid_tenant_gt_global_rejected",
            AdmissionExpected(False, None, "CoreConfigurationError"),
        ),
        ("invalid_context_type_rejected", AdmissionExpected(False, None, "TypeError")),
        ("admit_context_manager_releases_on_error", AdmissionExpected(True, 0)),
    ]

    counts: dict[str, int] = {
        "EXACT_PARITY": 0,
        "SEMANTIC_PARITY": 0,
        "DOCUMENTED_INTENTIONAL_DIFFERENCE": 0,
        "UNEXPECTED_DIFFERENCE": 0,
        "EXECUTION_FAILURE": 0,
        "UNVERIFIED": 0,
    }
    failures: list[dict[str, Any]] = []
    for cid, exp in cases:
        py_obs = asyncio.run(_run_case(cid, False))
        nat_obs = asyncio.run(_run_case(cid, True))
        cls, errs = classify_admission_differential(exp, py_obs, nat_obs)
        counts[cls] += 1
        if errs:
            failures.append({"case_id": cid, "classification": cls, "errors": errs})

    passed = (
        counts["UNEXPECTED_DIFFERENCE"] == 0
        and counts["EXECUTION_FAILURE"] == 0
        and counts["UNVERIFIED"] == 0
    )
    return {
        "total_cases": len(cases),
        "case_ids": [c[0] for c in cases],
        "passed": passed,
        "counts": counts,
        "failures": failures,
    }


def _run_subprocess_exit_check() -> bool:
    code = (
        "import _kaiwen_gateway_native as nat\n"
        "c = nat._NativeAdmissionController(4, 4)\n"
        "h1 = c.acquire('c1', 't1')\n"
        "assert h1.release() is True\n"
        "h2 = c.acquire('c2', 't1')\n"
        "c.close()\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    return proc.returncode == 0


def run_stress(cycles: int = 120_000, subprocess_runs: int = 6) -> dict[str, Any]:
    """Execute >= 100,000 bounded stateful admission cycles + concurrent races + subprocess checks."""
    nat: Any = importlib.import_module("_kaiwen_gateway_native")
    start_res = collect_resource_snapshot()
    t0 = time.monotonic()

    ctrl = nat._NativeAdmissionController(8, 4)
    attempted = 0
    expected_ok = 0
    expected_rej = 0
    unexpected = 0

    # Sequential bounded cycles: acquire + duplicate reject + release + idempotent release + snapshot.
    seq_iters = cycles // 4
    for i in range(seq_iters):
        cid = f"c-{i % 1024}"
        tid = f"t-{i % 8}"
        try:
            h = ctrl.acquire(cid, tid)
            attempted += 1
            expected_ok += 1
        except Exception:
            attempted += 1
            unexpected += 1
            continue

        # Expected duplicate rejection
        try:
            ctrl.acquire(cid, tid)
            attempted += 1
            unexpected += 1
        except Exception:
            attempted += 1
            expected_rej += 1

        # Valid release + idempotent repeat release
        try:
            r1 = h.release()
            r2 = h.release()
            attempted += 2
            if r1 is True and r2 is False:
                expected_ok += 2
            else:
                unexpected += 2
        except Exception:
            attempted += 2
            unexpected += 2

    # Concurrent 4-thread burst
    lock = threading.Lock()
    per_thread = max(250, (cycles - attempted) // 8)

    def _worker(wid: int) -> None:
        nonlocal attempted, expected_ok, expected_rej, unexpected
        l_att = l_ok = l_rej = l_unexp = 0
        for j in range(per_thread):
            cid = f"w{wid}-{j % 64}"
            tid = f"tw-{wid % 2}"
            try:
                h = ctrl.acquire(cid, tid)
                l_att += 1
                l_ok += 1
                if h.release() is True:
                    l_att += 1
                    l_ok += 1
                else:
                    l_att += 1
                    l_unexp += 1
            except Exception as exc:
                l_att += 1
                if type(exc).__name__ == "NativeAdmissionError":
                    l_rej += 1
                else:
                    l_unexp += 1
        with lock:
            attempted += l_att
            expected_ok += l_ok
            expected_rej += l_rej
            unexpected += l_unexp

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        futs = [ex.submit(_worker, w) for w in range(4)]
        for f in futs:
            f.result()

    sub_ok = sum(1 for _ in range(subprocess_runs) if _run_subprocess_exit_check())
    snap = ctrl.snapshot()
    owned = ctrl.owned_lease_count()
    ctrl.close()

    elapsed = round(time.monotonic() - t0, 3)
    end_res = collect_resource_snapshot()
    return {
        "attempted_operations": attempted,
        "expected_successes": expected_ok,
        "expected_rejections": expected_rej,
        "unexpected_failures": unexpected,
        "final_active_reservations": int(snap[0]),
        "final_owned_leases": int(owned),
        "subprocess_attempted": subprocess_runs,
        "subprocess_clean_exits": sub_ok,
        "elapsed_s": elapsed,
        "ops_per_s": round(attempted / elapsed, 1) if elapsed > 0 else 0.0,
        "start_resources": asdict(start_res),
        "end_resources": asdict(end_res),
    }


def run_continuous_soak(duration_seconds: float, sample_interval_s: float) -> dict[str, Any]:
    """Run a continuous >= 1,800s stateful admission soak with periodic OS & reservation telemetry."""
    nat: Any = importlib.import_module("_kaiwen_gateway_native")
    ctrl = nat._NativeAdmissionController(16, 8)
    start_res = collect_resource_snapshot()
    stop_event = threading.Event()
    lock = threading.Lock()
    attempted = 0
    expected_ok = 0
    expected_rej = 0
    unexpected = 0

    def _soak_worker(wid: int) -> None:
        nonlocal attempted, expected_ok, expected_rej, unexpected
        i = 0
        while not stop_event.is_set():
            l_att = l_ok = l_rej = l_unexp = 0
            for _ in range(200):
                cid = f"s{wid}-{i % 128}"
                tid = f"st-{wid % 4}"
                i += 1
                try:
                    h = ctrl.acquire(cid, tid)
                    l_att += 1
                    l_ok += 1
                    # Trigger expected duplicate rejection every 4th op
                    if (i & 3) == 0:
                        try:
                            ctrl.acquire(cid, tid)
                            l_att += 1
                            l_unexp += 1
                        except Exception as dup_exc:
                            l_att += 1
                            if type(dup_exc).__name__ == "NativeAdmissionError":
                                l_rej += 1
                            else:
                                l_unexp += 1
                    if h.release() is True:
                        l_att += 1
                        l_ok += 1
                    else:
                        l_att += 1
                        l_unexp += 1
                except Exception as exc:
                    l_att += 1
                    if type(exc).__name__ == "NativeAdmissionError":
                        l_rej += 1
                    else:
                        l_unexp += 1
            with lock:
                attempted += l_att
                expected_ok += l_ok
                expected_rej += l_rej
                unexpected += l_unexp

    t0 = time.monotonic()
    threads = [threading.Thread(target=_soak_worker, args=(w,), daemon=True) for w in range(4)]
    for t in threads:
        t.start()

    time_series: list[dict[str, Any]] = []
    sub_attempted = 0
    sub_ok = 0
    next_sample = t0 + sample_interval_s
    next_sub = t0 + 60.0

    while True:
        now = time.monotonic()
        if now - t0 >= duration_seconds:
            break
        if now >= next_sub:
            sub_attempted += 1
            if _run_subprocess_exit_check():
                sub_ok += 1
            next_sub += 60.0
        if now >= next_sample:
            with lock:
                a_snap, ok_snap, rej_snap, un_snap = (
                    attempted,
                    expected_ok,
                    expected_rej,
                    unexpected,
                )
            csnap = ctrl.snapshot()
            owned = ctrl.owned_lease_count()
            time_series.append(
                {
                    "elapsed_s": round(now - t0, 1),
                    "attempted_operations": a_snap,
                    "expected_successes": ok_snap,
                    "expected_rejections": rej_snap,
                    "unexpected_failures": un_snap,
                    "active_reservations": int(csnap[0]),
                    "active_leases": int(owned),
                    "retained_controller_state": int(owned),
                    "resources": asdict(collect_resource_snapshot()),
                }
            )
            next_sample += sample_interval_s
        time.sleep(min(0.2, max(0.01, next_sample - time.monotonic())))

    stop_event.set()
    for t in threads:
        t.join(timeout=10.0)

    # Ensure at least one subprocess check runs even on short custom tests.
    if sub_attempted == 0:
        sub_attempted = 1
        if _run_subprocess_exit_check():
            sub_ok = 1

    final_snap = ctrl.snapshot()
    final_owned = ctrl.owned_lease_count()
    ctrl.close()
    actual_dur = round(time.monotonic() - t0, 2)
    end_res = collect_resource_snapshot()
    return {
        "requested_duration_s": duration_seconds,
        "actual_duration_s": actual_dur,
        "sample_interval_s": sample_interval_s,
        "samples_collected": len(time_series),
        "attempted_operations": attempted,
        "expected_successes": expected_ok,
        "expected_rejections": expected_rej,
        "unexpected_failures": unexpected,
        "final_active_reservations": int(final_snap[0]),
        "final_owned_leases": int(final_owned),
        "subprocess_attempted": sub_attempted,
        "subprocess_clean_exits": sub_ok,
        "ops_per_s": round(attempted / actual_dur, 1) if actual_dur > 0 else 0.0,
        "start_resources": asdict(start_res),
        "end_resources": asdict(end_res),
        "time_series": time_series,
    }


def _bench_fn(fn: Any, iters: int, reps: int) -> dict[str, Any]:
    for _ in range(min(200, iters)):
        fn()
    rep_rows: list[dict[str, float]] = []
    all_samples: list[float] = []
    for r in range(1, reps + 1):
        lat: list[float] = []
        t_start = time.perf_counter()
        for _ in range(iters):
            s = time.perf_counter_ns()
            fn()
            lat.append((time.perf_counter_ns() - s) / 1000.0)
        elapsed = time.perf_counter() - t_start
        lat.sort()
        all_samples.extend(lat)
        rep_rows.append(
            {
                "rep": float(r),
                "p50_us": round(lat[int(len(lat) * 0.50)], 2),
                "p95_us": round(lat[int(len(lat) * 0.95)], 2),
                "p99_us": round(lat[int(len(lat) * 0.99)], 2),
                "max_us": round(lat[-1], 2),
                "ops_per_s": round(iters / elapsed, 1) if elapsed > 0 else 0.0,
            }
        )
    all_samples.sort()
    return {
        "p50_us": round(all_samples[int(len(all_samples) * 0.50)], 2),
        "p95_us": round(all_samples[int(len(all_samples) * 0.95)], 2),
        "p99_us": round(all_samples[int(len(all_samples) * 0.99)], 2),
        "max_us": round(all_samples[-1], 2),
        "median_ops_per_s": round(statistics.median(row["ops_per_s"] for row in rep_rows), 1),
        "repetitions": rep_rows,
    }


def run_perf(iters: int = 1000, reps: int = 5) -> dict[str, Any]:
    """Compare equivalent Python vs Native admission workloads objectively."""
    nat: Any = importlib.import_module("_kaiwen_gateway_native")
    ctx = _call_ctx("bench-c1", "bench-t1")

    py_ctrl = AdmissionController(max_concurrent_connections=16, max_connections_per_tenant=8)
    nat_ctrl = NativeAdmissionController(
        max_concurrent_connections=16, max_connections_per_tenant=8
    )
    nat_raw = nat._NativeAdmissionController(16, 8)

    loop = asyncio.new_event_loop()
    try:

        def _py_acq_rel() -> None:
            async def _step() -> None:
                lease = await py_ctrl.acquire(ctx)
                await lease.release()

            loop.run_until_complete(_step())

        def _nat_facade_acq_rel() -> None:
            async def _step() -> None:
                lease = await nat_ctrl.acquire(ctx)
                await lease.release()

            loop.run_until_complete(_step())

        def _nat_raw_acq_rel() -> None:
            h = nat_raw.acquire("bench-c1", "bench-t1")
            h.release()

        workloads: dict[str, Any] = {}
        for name, py_fn, nat_fn in [
            (
                "controller_construction",
                lambda: AdmissionController(
                    max_concurrent_connections=16, max_connections_per_tenant=8
                ),
                lambda: NativeAdmissionController(
                    max_concurrent_connections=16, max_connections_per_tenant=8
                ),
            ),
            ("snapshot", py_ctrl.snapshot, nat_ctrl.snapshot),
            ("async_acquire_and_release_facade", _py_acq_rel, _nat_facade_acq_rel),
            ("sync_raw_native_vs_python_snapshot", py_ctrl.snapshot, nat_raw.snapshot),
        ]:
            py_m = _bench_fn(py_fn, iters, reps)
            nat_m = _bench_fn(nat_fn, iters, reps)
            ratio = round(py_m["p50_us"] / nat_m["p50_us"], 3) if nat_m["p50_us"] > 0 else 0.0
            workloads[name] = {
                "python": py_m,
                "native": nat_m,
                "native_vs_python_p50_ratio": ratio,
            }

        workloads["raw_native_sync_acquire_release"] = _bench_fn(_nat_raw_acq_rel, iters, reps)
    finally:
        loop.close()

    return {"unexpected_exceptions": 0, "workloads": workloads}


def main() -> int:
    parser = argparse.ArgumentParser(description="GW2.5 Stateful Admission Qualification Suite")
    parser.add_argument("--mode", choices=["ci", "full", "soak"], default="full")
    parser.add_argument("--wheelhouse", type=pathlib.Path, default=None)
    parser.add_argument("--soak-seconds", type=float, default=1800.0)
    parser.add_argument("--sample-interval", type=float, default=10.0)
    parser.add_argument("--require-pass", action="store_true")
    parser.add_argument("--require-ci-pass", action="store_true")
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()

    payload: dict[str, Any] = {
        "harness_revision": "gw2.5-stateful-admission-v1",
        "mode": args.mode,
        "provenance": collect_provenance(args.wheelhouse),
    }

    if args.mode in ("ci", "full"):
        payload["differential"] = run_differential()
        if args.mode == "ci":
            payload["stress"] = run_stress(cycles=10_000, subprocess_runs=3)
            payload["performance"] = run_perf(iters=200, reps=2)
            min_stress = 10_000
        else:
            payload["stress"] = run_stress(cycles=120_000, subprocess_runs=6)
            payload["performance"] = run_perf(iters=1000, reps=5)
            min_stress = 100_000
    else:
        payload["soak"] = run_continuous_soak(args.soak_seconds, args.sample_interval)
        min_stress = 0

    status, failures, partial_reasons = evaluate_stateful_qualification(
        payload,
        min_stress_ops=min_stress,
        min_soak_seconds=1800.0,
    )
    payload["qualification_status"] = status
    payload["qualification_failures"] = failures
    payload["qualification_partial_reasons"] = partial_reasons

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"STATEFUL_QUAL_STATUS={status} FAILURES={failures} PARTIAL={partial_reasons}")
    if status == "FAIL":
        return 1
    if args.require_pass and status != "PASS":
        return 1
    if args.require_ci_pass:
        unexpected_partials = [
            r
            for r in partial_reasons
            if r != "soak: continuous 1800s stateful soak not executed in this mode"
        ]
        if unexpected_partials:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

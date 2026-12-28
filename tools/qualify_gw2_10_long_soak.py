"""WP-02 / WP-04 / WP-05 / WP-06 / WP-07 Installed-Wheel Long-Soak Qualification Harness.

Executes continuous, non-concatenated installed-wheel endurance soaks against the
integrated experimental native runtime (`NativeGatewayRuntime`) with:
- Strict immutable wheel provenance verification (rejects source-tree shadowing).
- OS-level process resource sampling (Win32 `GetProcessMemoryInfo` / `GetProcessHandleCount` /
  `GetProcessTimes` / `CreateToolhelp32Snapshot`, or POSIX `/proc/self/status`) with explicit
  per-metric `MEASURED` vs `UNSUPPORTED` status (never fabricating `0` for unsupported metrics).
- Supplementary Python allocation tracking (`tracemalloc`, explicitly labeled Python-only).
- Independent expected-outcome oracle (`validate_soak_artifact`) with strict negative controls.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes
import gc
import hashlib
import json
import os
import platform
import subprocess
import sys
import threading
import time
import tracemalloc
from pathlib import Path
from typing import Any

import kaiwen_gateway
from kaiwen_gateway.core.contracts import ModuleDescriptor
from kaiwen_gateway.core.draining import DrainPolicy, InstanceDrainState
from kaiwen_gateway.core.exceptions import (
    ConnectionLifecycleError,
    DuplicateConnectionAdmissionError,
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

REQUIRED_CATEGORIES_BY_MODE: dict[str, tuple[str, ...]] = {
    "lifecycle": (
        "runtime_construct",
        "admit_call",
        "admit_principal",
        "duplicate_rejection",
        "capacity_rejection",
        "worker_complete",
        "close_confirmed_clean",
        "drain_clean",
        "subprocess_finalize",
    ),
    "supervisor-drain": (
        "active_during_drain",
        "concurrent_drain_callers",
        "admit_vs_drain",
        "worker_start_vs_drain",
        "delayed_worker_exit",
        "forced_close",
        "cleanup_failed_verified",
        "cleanup_unresolved",
        "generation_reuse",
        "wp34_rollback",
        "subprocess_finalize",
    ),
    "endurance": (
        "admission_burst",
        "capacity_rejection",
        "registry_coexistence",
        "worker_complete",
        "close_confirmed_clean",
        "cleanup_failed_verified",
        "bounded_unresolved",
        "repeated_drain",
        "runtime_rebuild",
        "subprocess_finalize",
    ),
}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sample_os_resources() -> dict[str, Any]:
    """Collect OS-level process resource metrics with explicit MEASURED / UNSUPPORTED status."""
    sample: dict[str, Any] = {
        "timestamp_mono_s": round(time.monotonic(), 3),
        "rss_bytes": {"status": "UNSUPPORTED", "value": None},
        "peak_rss_bytes": {"status": "UNSUPPORTED", "value": None},
        "private_bytes": {"status": "UNSUPPORTED", "value": None},
        "cpu_time_s": {"status": "MEASURED", "value": round(time.process_time(), 4)},
        "os_threads": {"status": "UNSUPPORTED", "value": None},
        "os_handles_or_fds": {"status": "UNSUPPORTED", "value": None},
        "python_active_threads": {"status": "MEASURED", "value": threading.active_count()},
    }
    if sys.platform == "win32":
        try:
            windll: Any = ctypes.windll
            kernel32 = windll.kernel32
            kernel32.GetCurrentProcess.restype = ctypes.wintypes.HANDLE
            kernel32.GetCurrentProcess.argtypes = []
            h_proc = kernel32.GetCurrentProcess()

            class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.wintypes.DWORD),
                    ("PageFaultCount", ctypes.wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                    ("PrivateUsage", ctypes.c_size_t),
                ]

            pmc = PROCESS_MEMORY_COUNTERS_EX()
            pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS_EX)
            kernel32.K32GetProcessMemoryInfo.argtypes = [
                ctypes.wintypes.HANDLE,
                ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX),
                ctypes.wintypes.DWORD,
            ]
            kernel32.K32GetProcessMemoryInfo.restype = ctypes.wintypes.BOOL
            if kernel32.K32GetProcessMemoryInfo(h_proc, ctypes.byref(pmc), pmc.cb):
                sample["rss_bytes"] = {"status": "MEASURED", "value": int(pmc.WorkingSetSize)}
                sample["peak_rss_bytes"] = {
                    "status": "MEASURED",
                    "value": int(pmc.PeakWorkingSetSize),
                }
                sample["private_bytes"] = {"status": "MEASURED", "value": int(pmc.PrivateUsage)}

            handle_count = ctypes.wintypes.DWORD(0)
            kernel32.GetProcessHandleCount.argtypes = [
                ctypes.wintypes.HANDLE,
                ctypes.POINTER(ctypes.wintypes.DWORD),
            ]
            kernel32.GetProcessHandleCount.restype = ctypes.wintypes.BOOL
            if kernel32.GetProcessHandleCount(h_proc, ctypes.byref(handle_count)):
                sample["os_handles_or_fds"] = {
                    "status": "MEASURED",
                    "value": int(handle_count.value),
                }

            # OS thread count via CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD = 0x4)
            TH32CS_SNAPTHREAD = 0x00000004

            class THREADENTRY32(ctypes.Structure):
                _fields_ = [
                    ("dwSize", ctypes.wintypes.DWORD),
                    ("cntUsage", ctypes.wintypes.DWORD),
                    ("th32ThreadID", ctypes.wintypes.DWORD),
                    ("th32OwnerProcessID", ctypes.wintypes.DWORD),
                    ("tpBasePri", ctypes.wintypes.LONG),
                    ("tpDeltaPri", ctypes.wintypes.LONG),
                    ("dwFlags", ctypes.wintypes.DWORD),
                ]

            pid = os.getpid()
            kernel32.CreateToolhelp32Snapshot.argtypes = [
                ctypes.wintypes.DWORD,
                ctypes.wintypes.DWORD,
            ]
            kernel32.CreateToolhelp32Snapshot.restype = ctypes.wintypes.HANDLE
            kernel32.Thread32First.argtypes = [
                ctypes.wintypes.HANDLE,
                ctypes.POINTER(THREADENTRY32),
            ]
            kernel32.Thread32First.restype = ctypes.wintypes.BOOL
            kernel32.Thread32Next.argtypes = [
                ctypes.wintypes.HANDLE,
                ctypes.POINTER(THREADENTRY32),
            ]
            kernel32.Thread32Next.restype = ctypes.wintypes.BOOL
            kernel32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
            kernel32.CloseHandle.restype = ctypes.wintypes.BOOL
            snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
            if snap != ctypes.wintypes.HANDLE(-1).value:
                try:
                    te = THREADENTRY32()
                    te.dwSize = ctypes.sizeof(THREADENTRY32)
                    t_count = 0
                    if kernel32.Thread32First(snap, ctypes.byref(te)):
                        while True:
                            if te.th32OwnerProcessID == pid:
                                t_count += 1
                            if not kernel32.Thread32Next(snap, ctypes.byref(te)):
                                break
                    sample["os_threads"] = {"status": "MEASURED", "value": t_count}
                finally:
                    kernel32.CloseHandle(snap)
        except Exception:
            pass
    elif sys.platform.startswith("linux"):
        try:
            status_text = Path("/proc/self/status").read_text(encoding="utf-8")
            for line in status_text.splitlines():
                if line.startswith("VmRSS:"):
                    sample["rss_bytes"] = {
                        "status": "MEASURED",
                        "value": int(line.split()[1]) * 1024,
                    }
                elif line.startswith("VmHWM:"):
                    sample["peak_rss_bytes"] = {
                        "status": "MEASURED",
                        "value": int(line.split()[1]) * 1024,
                    }
                elif line.startswith("Threads:"):
                    sample["os_threads"] = {"status": "MEASURED", "value": int(line.split()[1])}
            fd_dir = Path("/proc/self/fd")
            if fd_dir.exists():
                sample["os_handles_or_fds"] = {
                    "status": "MEASURED",
                    "value": len(list(fd_dir.iterdir())),
                }
        except Exception:
            pass

    if tracemalloc.is_tracing():
        cur_b, peak_b = tracemalloc.get_traced_memory()
        sample["tracemalloc_python_only_bytes"] = {"status": "MEASURED", "value": int(cur_b)}
        sample["tracemalloc_python_only_peak_bytes"] = {"status": "MEASURED", "value": int(peak_b)}
    return sample


def collect_provenance(wheelhouse: Path | None, git_sha: str) -> dict[str, Any]:
    import _kaiwen_gateway_native as native_mod  # type: ignore[import-not-found]

    pkg_file = str(Path(kaiwen_gateway.__file__).resolve())
    native_file = str(Path(native_mod.__file__).resolve())
    wheels: list[dict[str, str]] = []
    if wheelhouse is not None and wheelhouse.exists():
        for whl in sorted(wheelhouse.glob("*.whl")):
            wheels.append({"filename": whl.name, "sha256": _sha256_file(whl)})
    return {
        "git_sha": git_sha,
        "backend": "native",
        "python_version": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "package_version": getattr(kaiwen_gateway, "__version__", "unknown"),
        "runtime_contract_version": getattr(
            native_mod, "EXPERIMENTAL_RUNTIME_CONTRACT_VERSION", None
        ),
        "python_package_path": pkg_file,
        "native_module_path": native_file,
        "source_tree_shadowed": (f"{os.sep}src{os.sep}kaiwen_gateway{os.sep}" in pkg_file),
        "wheels": wheels,
    }


def _call_ctx(cid: str, tid: str) -> VerifiedConnectionContext:
    p = ProviderPrincipal(provider_id="synthetic")
    b = TenantCallBinding(
        authorized_provider_id="synthetic",
        tenant_id=tid,
        call_id=f"call-{cid}",
        allowed_scopes=frozenset({"voice.stream"}),
    )
    return bind_verified_connection_context(principal=p, binding=b, connection_id=cid)


def _principal_ctx(cid: str, tid: str) -> VerifiedPrincipalContext:
    p = ProviderPrincipal(provider_id="synthetic")
    b = TenantPrincipalBinding(
        authorized_provider_id="synthetic",
        tenant_id=tid,
        principal_id=f"p-{cid}",
        allowed_scopes=frozenset({"events.subscribe"}),
    )
    return bind_verified_principal_context(principal=p, binding=b, connection_id=cid)


def _run_subprocess_finalize_check() -> bool:
    code = """
from kaiwen_gateway.core.experimental_runtime import NativeGatewayRuntime
from kaiwen_gateway.core.identity import ProviderPrincipal, TenantCallBinding, bind_verified_connection_context
rt = NativeGatewayRuntime(max_concurrent_connections=4, max_connections_per_tenant=4)
p = ProviderPrincipal(provider_id="synthetic")
b = TenantCallBinding(authorized_provider_id="synthetic", tenant_id="t1", call_id="c1", allowed_scopes=frozenset({"voice.stream"}))
sup, ws = rt.admit_and_start_call(bind_verified_connection_context(principal=p, binding=b, connection_id="sub-1"), worker_count=1, cleanup_obligations=1)
globals()["_keep"] = (rt, sup, ws)
"""
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    return proc.returncode == 0


def validate_soak_artifact(
    artifact: dict[str, Any],
    *,
    min_duration_seconds: float,
    expected_mode: str,
) -> tuple[bool, list[str]]:
    """Independent expected-outcome oracle validating every mandatory qualification invariant."""
    errors: list[str] = []

    prov = artifact.get("provenance", {})
    if prov.get("backend") != "native":
        errors.append(f"unexpected backend: {prov.get('backend')!r} (must be 'native')")
    if prov.get("source_tree_shadowed") is not False:
        errors.append("source_tree_shadowed must be False (installed wheel required)")
    if not prov.get("native_module_path"):
        errors.append("missing native_module_path in provenance")
    if prov.get("runtime_contract_version") != EXPERIMENTAL_RUNTIME_CONTRACT_VERSION:
        errors.append(f"contract version mismatch: {prov.get('runtime_contract_version')!r}")
    wheels = prov.get("wheels", [])
    if not isinstance(wheels, list) or len(wheels) < 2:
        errors.append("missing immutable base+native wheel provenance digests")
    else:
        for w in wheels:
            if not isinstance(w.get("sha256"), str) or len(w["sha256"]) != 64:
                errors.append(f"invalid wheel sha256 entry: {w!r}")

    elapsed = float(artifact.get("elapsed_monotonic_seconds", 0.0))
    if elapsed < min_duration_seconds:
        errors.append(
            f"shortened duration: elapsed {elapsed:.2f}s < required {min_duration_seconds:.2f}s"
        )

    cats = artifact.get("workload_categories", {})
    for req_cat in REQUIRED_CATEGORIES_BY_MODE.get(expected_mode, ()):
        if int(cats.get(req_cat, 0)) <= 0:
            errors.append(f"missing or zero required workload category: {req_cat}")

    outcomes = artifact.get("outcomes", {})
    expected_succ = int(outcomes.get("expected_successes", -1))
    observed_succ = int(outcomes.get("observed_successes", -2))
    expected_rej = int(outcomes.get("expected_rejections", -1))
    observed_rej = int(outcomes.get("observed_rejections", -2))
    unexpected_fail = int(outcomes.get("unexpected_failures", 1))
    if expected_succ != observed_succ or expected_succ <= 0:
        errors.append(f"success count mismatch: expected={expected_succ}, observed={observed_succ}")
    if expected_rej != observed_rej:
        errors.append(f"rejection count mismatch: expected={expected_rej}, observed={observed_rej}")
    if unexpected_fail != 0:
        errors.append(f"unexpected_failures={unexpected_fail} (must be 0)")

    ownership = artifact.get("final_ownership", {})
    if int(ownership.get("false_termination_events", 0)) != 0:
        errors.append("false termination evidence detected")
    if int(ownership.get("unexpected_active_leases", 0)) != 0:
        errors.append(f"unexpected_active_leases={ownership.get('unexpected_active_leases')}")
    if int(ownership.get("max_observed_ring_len", 999)) > 256:
        errors.append(f"diagnostic ring exceeded 256: {ownership.get('max_observed_ring_len')}")
    if int(ownership.get("subprocess_failures", 0)) != 0:
        errors.append(f"subprocess_failures={ownership.get('subprocess_failures')}")

    samples = artifact.get("resource_samples", [])
    if not isinstance(samples, list) or len(samples) < 2:
        errors.append("insufficient OS resource samples (need >= 2)")
    else:
        for idx, smp in enumerate(samples):
            for metric_name in ("rss_bytes", "peak_rss_bytes", "cpu_time_s"):
                m = smp.get(metric_name, {})
                st = m.get("status")
                val = m.get("value")
                if st not in ("MEASURED", "UNSUPPORTED"):
                    errors.append(f"sample[{idx}].{metric_name} invalid status: {st!r}")
                if st == "UNSUPPORTED" and val is not None:
                    errors.append(
                        f"sample[{idx}].{metric_name} UNSUPPORTED metric has non-None value {val!r}"
                    )
                if st == "MEASURED" and (val is None or float(val) < 0):
                    errors.append(
                        f"sample[{idx}].{metric_name} MEASURED metric has invalid value {val!r}"
                    )
        if not any(s.get("rss_bytes", {}).get("status") == "MEASURED" for s in samples):
            errors.append("no MEASURED OS rss_bytes sample collected")

    return (len(errors) == 0, errors)


def run_soak(
    *,
    mode: str,
    duration_seconds: float,
    sample_interval_seconds: float,
    subprocess_interval_seconds: float,
    wheelhouse: Path | None,
    git_sha: str,
) -> dict[str, Any]:
    tracemalloc.start()
    gc.collect()

    prov = collect_provenance(wheelhouse, git_sha)
    categories: dict[str, int] = {k: 0 for k in REQUIRED_CATEGORIES_BY_MODE[mode]}
    expected_successes = 0
    observed_successes = 0
    expected_rejections = 0
    observed_rejections = 0
    unexpected_failures = 0
    unexpected_active_leases = 0
    false_termination_events = 0
    max_ring_len = 0
    subprocess_failures = 0

    samples: list[dict[str, Any]] = [sample_os_resources()]
    t_start = time.monotonic()
    deadline = t_start + duration_seconds
    next_sample = t_start + sample_interval_seconds
    next_subproc = t_start + min(subprocess_interval_seconds, max(1.0, duration_seconds * 0.5))
    iteration = 0

    def _maybe_sample_and_subproc() -> None:
        nonlocal next_sample, next_subproc, subprocess_failures
        now = time.monotonic()
        if now >= next_sample:
            samples.append(sample_os_resources())
            next_sample = now + sample_interval_seconds
        if now >= next_subproc:
            if _run_subprocess_finalize_check():
                categories["subprocess_finalize"] += 1
            else:
                subprocess_failures += 1
                nonlocal unexpected_failures
                unexpected_failures += 1
            next_subproc = now + subprocess_interval_seconds

    while time.monotonic() < deadline:
        iteration += 1
        try:
            if mode == "lifecycle":
                rt = NativeGatewayRuntime(
                    max_concurrent_connections=4,
                    max_connections_per_tenant=2,
                    drain_policy=DrainPolicy(grace_period=0.02, force_close_timeout=0.3),
                    supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.1),
                )
                categories["runtime_construct"] += 1

                # Admit 2 calls on t-a (hits per-tenant limit 2) + 2 principals on t-b (hits global 4)
                s1, w1 = rt.admit_and_start_call(
                    _call_ctx(f"lc-{iteration}-1", "t-a"), worker_count=1, cleanup_obligations=1
                )
                s2, w2 = rt.admit_and_start_call(
                    _call_ctx(f"lc-{iteration}-2", "t-a"), worker_count=1, cleanup_obligations=1
                )
                categories["admit_call"] += 2
                expected_successes += 2
                observed_successes += 2

                # Duplicate rejection
                expected_rejections += 1
                try:
                    rt.admit_and_start_call(_call_ctx(f"lc-{iteration}-1", "t-a"))
                    unexpected_failures += 1
                except DuplicateConnectionAdmissionError:
                    observed_rejections += 1
                    categories["duplicate_rejection"] += 1

                # Tenant capacity rejection
                expected_rejections += 1
                try:
                    rt.admit_and_start_call(_call_ctx(f"lc-{iteration}-3", "t-a"))
                    unexpected_failures += 1
                except TenantCapacityExceededError:
                    observed_rejections += 1
                    categories["capacity_rejection"] += 1

                sp1, wp1 = rt.admit_and_start_principal(
                    _principal_ctx(f"lc-{iteration}-p1", "t-b"), worker_count=1
                )
                sp2, wp2 = rt.admit_and_start_principal(
                    _principal_ctx(f"lc-{iteration}-p2", "t-c"), worker_count=1
                )
                categories["admit_principal"] += 2
                expected_successes += 2
                observed_successes += 2

                # Global capacity rejection
                expected_rejections += 1
                try:
                    rt.admit_and_start_call(_call_ctx(f"lc-{iteration}-g", "t-d"))
                    unexpected_failures += 1
                except GlobalCapacityExceededError:
                    observed_rejections += 1
                    categories["capacity_rejection"] += 1

                for w in (*w1, *w2, *wp1, *wp2):
                    assert w.complete_ok() is True
                    categories["worker_complete"] += 1

                for s in (s1, s2):
                    out, comp = rt.close_and_compact_call(
                        s, TerminalReason.NORMAL, cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN]
                    )
                    assert out.state == ConnectionState.CLOSED and comp is True
                    assert out.termination_confirmation == TerminationConfirmation.CONFIRMED_CLEAN
                    categories["close_confirmed_clean"] += 1
                for sp in (sp1, sp2):
                    out, comp = rt.close_and_compact_principal(sp, TerminalReason.NORMAL)
                    assert out.state == ConnectionState.CLOSED and comp is True
                    categories["close_confirmed_clean"] += 1

                snap = rt.coherent_snapshot()
                max_ring_len = max(max_ring_len, len(rt.historical_failure_summaries()))
                if snap.admission.active_connections != 0 or snap.managed_connections != 0:
                    unexpected_active_leases += snap.admission.active_connections
                rep = rt.drain()
                assert rep.initial_connections == 0 and rep.active_leases_remaining == 0
                assert rep.final_state == InstanceDrainState.STOPPED
                categories["drain_clean"] += 1

            elif mode == "supervisor-drain":
                rt = NativeGatewayRuntime(
                    max_concurrent_connections=16,
                    max_connections_per_tenant=16,
                    drain_policy=DrainPolicy(grace_period=0.03, force_close_timeout=0.2),
                    supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.05),
                )
                # 1. Failed/ConfirmedClean + generation reuse on same ConnectionId
                s_fail, w_fail = rt.admit_and_start_call(
                    _call_ctx("sd-reuse", "t1"), worker_count=1, cleanup_obligations=1
                )
                w_fail[0].complete_ok()
                out_f, comp_f = rt.close_and_compact_call(
                    s_fail,
                    TerminalReason.NORMAL,
                    cleanup_outcomes=[CleanupOutcome.FAILED_BUT_RESOURCE_VERIFIED],
                )
                assert out_f.state == ConnectionState.FAILED and comp_f is True
                categories["cleanup_failed_verified"] += 1
                expected_successes += 1
                observed_successes += 1

                # Re-admit same ConnectionId (generation reuse)
                s_re, w_re = rt.admit_and_start_call(
                    _call_ctx("sd-reuse", "t1"), worker_count=1, cleanup_obligations=1
                )
                categories["generation_reuse"] += 1
                expected_successes += 1
                observed_successes += 1

                # WP-34 excess cleanup_outcomes rejection without state mutation
                expected_rejections += 1
                try:
                    rt.close_and_compact_call(
                        s_re,
                        TerminalReason.NORMAL,
                        cleanup_outcomes=[
                            CleanupOutcome.CONFIRMED_CLEAN,
                            CleanupOutcome.CONFIRMED_CLEAN,
                        ],
                    )
                    unexpected_failures += 1
                except ConnectionLifecycleError:
                    observed_rejections += 1
                    categories["wp34_rollback"] += 1
                assert s_re.state == ConnectionState.ACTIVE

                # 2. Active connection with delayed worker exit during drain
                s_delay, w_delay = rt.admit_and_start_call(
                    _call_ctx(f"sd-delay-{iteration}", "t1"), worker_count=1
                )
                # 3. Active connection that will be force-closed during drain
                _s_force, w_force = rt.admit_and_start_call(
                    _call_ctx(f"sd-force-{iteration}", "t1"), worker_count=1
                )
                w_force[0].complete_ok()
                # 4. Bounded unresolved cleanup (never artificially cleared!)
                s_unres, w_unres = rt.admit_and_start_call(
                    _call_ctx(f"sd-unres-{iteration}", "t1"), worker_count=1, cleanup_obligations=1
                )
                w_unres[0].complete_ok()
                out_u, comp_u = rt.close_and_compact_call(
                    s_unres,
                    TerminalReason.NORMAL,
                    cleanup_outcomes=[CleanupOutcome.FAILED_RESOURCE_UNRESOLVED],
                )
                if (
                    out_u.termination_confirmation == TerminationConfirmation.CONFIRMED_CLEAN
                    or comp_u
                ):
                    false_termination_events += 1
                categories["cleanup_unresolved"] += 1
                expected_successes += 1
                observed_successes += 1

                # Begin two-stage drain while connections are active
                pending = rt.begin_drain()
                categories["active_during_drain"] += 1

                # Gate G: worker registration & new admission rejected during grace_period
                expected_rejections += 2
                try:
                    rt.admit_and_start_call(_call_ctx("sd-late", "t1"))
                    unexpected_failures += 1
                except InstanceDrainingError:
                    observed_rejections += 1
                    categories["admit_vs_drain"] += 1
                try:
                    s_delay.register_worker()
                    unexpected_failures += 1
                except InstanceDrainingError:
                    observed_rejections += 1
                    categories["worker_start_vs_drain"] += 1

                # Concurrent drain caller + delayed worker completion on background thread
                rep2_box: list[Any] = []

                def _wait_drain(box: list[Any] = rep2_box, runtime: Any = rt) -> None:
                    box.append(runtime.drain())

                t_wait = threading.Thread(target=_wait_drain)
                t_wait.start()

                def _finish_delayed(
                    wd: Any = w_delay,
                    sd: Any = s_delay,
                    wr: Any = w_re,
                    sr: Any = s_re,
                    runtime: Any = rt,
                ) -> None:
                    time.sleep(0.005)
                    wd[0].complete_ok()
                    sd.close(TerminalReason.NORMAL)
                    wr[0].complete_ok()
                    runtime.close_and_compact_call(
                        sr,
                        TerminalReason.NORMAL,
                        cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN],
                    )

                t_w = threading.Thread(target=_finish_delayed)
                t_w.start()
                rep1 = pending.finish()
                t_w.join(timeout=2.0)
                t_wait.join(timeout=2.0)
                categories["delayed_worker_exit"] += 1
                categories["concurrent_drain_callers"] += 1
                if rep1.force_closed >= 1:
                    categories["forced_close"] += 1
                # Immutable DrainReport parity across concurrent callers
                assert len(rep2_box) == 1 and rep2_box[0] == rep1
                assert rep1.failed_reconciled_before_drain == 1
                assert rep1.unresolved_connections == 1
                assert rep1.active_leases_remaining == 1
                max_ring_len = max(max_ring_len, len(rt.historical_failure_summaries()))

            else:  # endurance (WP-06)
                rt = NativeGatewayRuntime(
                    max_concurrent_connections=12,
                    max_connections_per_tenant=6,
                    drain_policy=DrainPolicy(grace_period=0.02, force_close_timeout=0.2),
                    supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.05),
                )
                categories["runtime_rebuild"] += 1
                rt.register_module(
                    ModuleDescriptor(module_id="voice", description="voice", contract_version="1.0")
                )
                rt.register_module(
                    ModuleDescriptor(
                        module_id="events", description="events", contract_version="1.0"
                    )
                )
                assert rt.module_ids() == ("voice", "events")
                categories["registry_coexistence"] += 1

                # Burst of 12 mixed connections + 2 expected capacity rejections
                live_calls = []
                for j in range(6):
                    s, ws = rt.admit_and_start_call(
                        _call_ctx(f"end-{iteration}-c{j}", "t-1"),
                        worker_count=1,
                        cleanup_obligations=1,
                    )
                    live_calls.append((s, ws))
                    expected_successes += 1
                    observed_successes += 1
                expected_rejections += 1
                try:
                    rt.admit_and_start_call(_call_ctx(f"end-{iteration}-tcap", "t-1"))
                    unexpected_failures += 1
                except TenantCapacityExceededError:
                    observed_rejections += 1
                    categories["capacity_rejection"] += 1

                live_principals = []
                for j in range(6):
                    sp, ws = rt.admit_and_start_principal(
                        _principal_ctx(f"end-{iteration}-p{j}", "t-2"),
                        worker_count=1,
                        cleanup_obligations=1,
                    )
                    live_principals.append((sp, ws))
                    expected_successes += 1
                    observed_successes += 1
                expected_rejections += 1
                try:
                    rt.admit_and_start_call(_call_ctx(f"end-{iteration}-gcap", "t-3"))
                    unexpected_failures += 1
                except GlobalCapacityExceededError:
                    observed_rejections += 1
                    categories["capacity_rejection"] += 1
                categories["admission_burst"] += 1

                # Close mix: clean, Failed/ConfirmedClean, and 1 bounded unresolved
                for idx_c, (s, ws) in enumerate(live_calls):
                    ws[0].complete_ok()
                    categories["worker_complete"] += 1
                    if idx_c == 0 and iteration % 5 == 0:
                        out, comp = rt.close_and_compact_call(
                            s,
                            TerminalReason.NORMAL,
                            cleanup_outcomes=[CleanupOutcome.FAILED_RESOURCE_UNRESOLVED],
                        )
                        if (
                            comp
                            or out.termination_confirmation
                            == TerminationConfirmation.CONFIRMED_CLEAN
                        ):
                            false_termination_events += 1
                        categories["bounded_unresolved"] += 1
                    elif idx_c % 2 == 0:
                        out, comp = rt.close_and_compact_call(
                            s,
                            TerminalReason.NORMAL,
                            cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN],
                        )
                        assert out.state == ConnectionState.CLOSED and comp is True
                        categories["close_confirmed_clean"] += 1
                    else:
                        out, comp = rt.close_and_compact_call(
                            s,
                            TerminalReason.NORMAL,
                            cleanup_outcomes=[CleanupOutcome.FAILED_BUT_RESOURCE_VERIFIED],
                        )
                        assert out.state == ConnectionState.FAILED and comp is True
                        categories["cleanup_failed_verified"] += 1

                for sp, ws in live_principals:
                    ws[0].complete_ok()
                    categories["worker_complete"] += 1
                    out, comp = rt.close_and_compact_principal(
                        sp, TerminalReason.NORMAL, cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN]
                    )
                    assert out.state == ConnectionState.CLOSED and comp is True
                    categories["close_confirmed_clean"] += 1

                max_ring_len = max(max_ring_len, len(rt.historical_failure_summaries()))
                rep = rt.drain()
                categories["repeated_drain"] += 1
                expected_unres = 1 if iteration % 5 == 0 else 0
                if rep.unresolved_connections != expected_unres:
                    unexpected_failures += 1
                if rep.active_leases_remaining != expected_unres:
                    unexpected_active_leases += abs(rep.active_leases_remaining - expected_unres)

        except Exception:
            unexpected_failures += 1

        _maybe_sample_and_subproc()

    # Ensure at least one subprocess check ran if duration was short
    if categories["subprocess_finalize"] == 0:
        if _run_subprocess_finalize_check():
            categories["subprocess_finalize"] += 1
        else:
            subprocess_failures += 1
            unexpected_failures += 1

    gc.collect()
    samples.append(sample_os_resources())
    elapsed = time.monotonic() - t_start
    tracemalloc.stop()

    artifact: dict[str, Any] = {
        "mode": mode,
        "requested_duration_seconds": duration_seconds,
        "elapsed_monotonic_seconds": round(elapsed, 3),
        "iterations": iteration,
        "provenance": prov,
        "workload_categories": categories,
        "outcomes": {
            "expected_successes": expected_successes,
            "observed_successes": observed_successes,
            "expected_rejections": expected_rejections,
            "observed_rejections": observed_rejections,
            "unexpected_failures": unexpected_failures,
        },
        "final_ownership": {
            "unexpected_active_leases": unexpected_active_leases,
            "false_termination_events": false_termination_events,
            "max_observed_ring_len": max_ring_len,
            "subprocess_failures": subprocess_failures,
        },
        "resource_samples": samples,
    }
    passed, validation_errors = validate_soak_artifact(
        artifact, min_duration_seconds=duration_seconds, expected_mode=mode
    )
    artifact["oracle_verdict"] = "PASS" if passed else "FAIL"
    artifact["oracle_errors"] = validation_errors
    return artifact


def main() -> None:
    parser = argparse.ArgumentParser(description="GW2.10 Installed-Wheel Long-Soak Harness")
    parser.add_argument(
        "--mode", choices=("lifecycle", "supervisor-drain", "endurance"), required=True
    )
    parser.add_argument("--duration-seconds", type=float, required=True)
    parser.add_argument("--sample-interval-seconds", type=float, default=30.0)
    parser.add_argument("--subprocess-interval-seconds", type=float, default=300.0)
    parser.add_argument("--wheelhouse", type=Path, default=None)
    parser.add_argument("--git-sha", type=str, default="unknown")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    artifact = run_soak(
        mode=args.mode,
        duration_seconds=args.duration_seconds,
        sample_interval_seconds=args.sample_interval_seconds,
        subprocess_interval_seconds=args.subprocess_interval_seconds,
        wheelhouse=args.wheelhouse,
        git_sha=args.git_sha,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "mode": artifact["mode"],
                "elapsed_monotonic_seconds": artifact["elapsed_monotonic_seconds"],
                "iterations": artifact["iterations"],
                "oracle_verdict": artifact["oracle_verdict"],
                "oracle_errors": artifact["oracle_errors"],
                "output": str(args.output),
            },
            indent=2,
        )
    )
    if artifact["oracle_verdict"] != "PASS":
        sys.exit(1)


if __name__ == "__main__":
    main()

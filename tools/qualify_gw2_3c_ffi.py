"""GW2.3-C R1 Independent FFI Compatibility, Stress, Continuous Soak & Performance Qualification.

Executes against an actual installed `kaiwen-gateway-native` (`_kaiwen_gateway_native`)
wheel inside `site-packages` — never mocks or repo-checkout copies.

Modes:
- `ci`: Full differential corpus + provenance + bounded 10k stress + quick perf (fast CI gate).
- `full`: Full differential corpus + 160,000-op stress + controlled multi-rep & GC perf study.
- `soak`: Continuous mixed-workload stateless soak (>= 1,800 s) with periodic OS telemetry.

Machine-readable exit semantics:
- `PASS` (exit 0): All mandatory differential, provenance, stress, perf, resource, and soak gates passed.
- `PARTIAL` (exit 0 in `ci`/`full` when soak is intentionally omitted; non-zero if `--require-pass`):
  Executed stages passed with zero failures, but one or more full-qualification obligations (e.g.
  1,800 s continuous soak or unsupported OS metric) were not run.
- `FAIL` (exit 1): Any unexpected difference, execution failure, unverified case, missing/duplicate
  case, broken provenance, failed resource measurement, or unexpected stress/perf/soak error.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import ctypes.wintypes
import gc
import hashlib
import json
import os
import pathlib
import platform
import random
import statistics
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from typing import Any, Literal

from kaiwen_gateway.core import (
    CallId,
    ConnectionId,
    CoreConfig,
    CoreConfigurationError,
    InvalidIdentityError,
    InvalidScopeError,
    PermissionScope,
    PrincipalId,
    ProviderId,
    TenantId,
    UnsupportedContractVersionError,
)
from kaiwen_gateway.core.backend import (
    CoreValidationBackend,
    get_backend_info,
    get_validation_backend,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
GW0_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "gw0_golden_v1.json"

QualificationStatus = Literal["PASS", "FAIL", "PARTIAL", "NOT_RUN"]
ResourceStatus = Literal["measured", "unsupported", "failed"]


class _LyingMapping(Mapping[str, Any]):
    """Custom Mapping whose __len__ lies (returns 1) while yielding N keys."""

    def __init__(self, count: int) -> None:
        self._data = {f"k{i}": i for i in range(count)}

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __iter__(self) -> Any:
        return iter(self._data)

    def __len__(self) -> int:
        return 1


@dataclass(frozen=True)
class ResourceSnapshot:
    """Explicit OS & Python resource snapshot; never fabricates 0.0 on unavailable/failed reads."""

    status: ResourceStatus
    current_rss_mb: float | None
    peak_rss_mb: float | None
    os_threads: int | None
    python_threads: int
    handles_or_fds: int | None
    cpu_seconds: float | None
    error_detail: str | None = None
    metric_statuses: dict[str, ResourceStatus] | None = None


@dataclass(frozen=True)
class ObservedOutcome:
    ok: bool
    value: Any = None
    exc_type: str | None = None
    exc_msg: str | None = None
    field_name: str | None = None
    module_id: Any = None
    cause_is_none: bool = True
    executed_backend: str = ""


@dataclass(frozen=True)
class ExpectedOutcome:
    expect_ok: bool
    expected_value: Any = None
    expected_exc_type: str | None = None
    expected_field_name: str | None = None
    expected_module_id: Any = None
    forbid_substrings: tuple[str, ...] = ()
    allow_intentional_msg_diff: bool = False


def _sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_resource_snapshot() -> ResourceSnapshot:
    """Collect OS RSS, peak RSS, OS thread count, handle/FD count, and CPU time honestly."""
    py_threads = threading.active_count()
    cpu_s = round(time.process_time(), 4)
    if sys.platform == "win32":
        try:

            class _PMC(ctypes.Structure):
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
                ]

            class _THREADENTRY32(ctypes.Structure):
                _fields_ = [
                    ("dwSize", ctypes.wintypes.DWORD),
                    ("cntUsage", ctypes.wintypes.DWORD),
                    ("th32ThreadID", ctypes.wintypes.DWORD),
                    ("th32OwnerProcessID", ctypes.wintypes.DWORD),
                    ("tpBasePri", ctypes.wintypes.LONG),
                    ("tpDeltaPri", ctypes.wintypes.LONG),
                    ("dwFlags", ctypes.wintypes.DWORD),
                ]

            k32 = ctypes.windll.kernel32
            psapi = ctypes.windll.psapi
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            k32.GetCurrentProcessId.restype = ctypes.wintypes.DWORD
            psapi.GetProcessMemoryInfo.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(_PMC),
                ctypes.wintypes.DWORD,
            ]
            psapi.GetProcessMemoryInfo.restype = ctypes.wintypes.BOOL
            k32.GetProcessHandleCount.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.wintypes.DWORD),
            ]
            k32.GetProcessHandleCount.restype = ctypes.wintypes.BOOL

            handle = k32.GetCurrentProcess()
            pmc = _PMC()
            pmc.cb = ctypes.sizeof(_PMC)
            if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
                return ResourceSnapshot(
                    status="failed",
                    current_rss_mb=None,
                    peak_rss_mb=None,
                    os_threads=None,
                    python_threads=py_threads,
                    handles_or_fds=None,
                    cpu_seconds=cpu_s,
                    error_detail="GetProcessMemoryInfo returned FALSE",
                )
            rss_mb = round(pmc.WorkingSetSize / (1024 * 1024), 3)
            peak_mb = round(pmc.PeakWorkingSetSize / (1024 * 1024), 3)

            hcount = ctypes.wintypes.DWORD(0)
            handles = (
                int(hcount.value)
                if k32.GetProcessHandleCount(handle, ctypes.byref(hcount))
                else None
            )

            # Enumerate OS threads for current process via Toolhelp32 snapshot.
            os_thr: int | None = None
            k32.CreateToolhelp32Snapshot.argtypes = [
                ctypes.wintypes.DWORD,
                ctypes.wintypes.DWORD,
            ]
            k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
            k32.Thread32First.argtypes = [ctypes.c_void_p, ctypes.POINTER(_THREADENTRY32)]
            k32.Thread32First.restype = ctypes.wintypes.BOOL
            k32.Thread32Next.argtypes = [ctypes.c_void_p, ctypes.POINTER(_THREADENTRY32)]
            k32.Thread32Next.restype = ctypes.wintypes.BOOL
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.CloseHandle.restype = ctypes.wintypes.BOOL

            pid = int(k32.GetCurrentProcessId())
            snap = k32.CreateToolhelp32Snapshot(0x00000004, 0)  # TH32CS_SNAPTHREAD
            if snap and snap != ctypes.c_void_p(-1).value:
                try:
                    te = _THREADENTRY32()
                    te.dwSize = ctypes.sizeof(_THREADENTRY32)
                    cnt = 0
                    if k32.Thread32First(snap, ctypes.byref(te)):
                        while True:
                            if int(te.th32OwnerProcessID) == pid:
                                cnt += 1
                            if not k32.Thread32Next(snap, ctypes.byref(te)):
                                break
                    os_thr = cnt
                finally:
                    k32.CloseHandle(snap)

            metric_statuses: dict[str, ResourceStatus] = {
                "current_rss_mb": "measured",
                "peak_rss_mb": "measured",
                "os_threads": "measured" if os_thr is not None else "failed",
                "python_threads": "measured",
                "handles_or_fds": "measured" if handles is not None else "failed",
                "cpu_seconds": "measured",
            }
            overall_status: ResourceStatus = (
                "failed" if "failed" in metric_statuses.values() else "measured"
            )
            return ResourceSnapshot(
                status=overall_status,
                current_rss_mb=rss_mb,
                peak_rss_mb=peak_mb,
                os_threads=os_thr,
                python_threads=py_threads,
                handles_or_fds=handles,
                cpu_seconds=cpu_s,
                error_detail=(
                    None
                    if overall_status == "measured"
                    else "one or more individual Windows OS resource counters failed to read"
                ),
                metric_statuses=metric_statuses,
            )
        except Exception as exc:
            return ResourceSnapshot(
                status="failed",
                current_rss_mb=None,
                peak_rss_mb=None,
                os_threads=None,
                python_threads=py_threads,
                handles_or_fds=None,
                cpu_seconds=cpu_s,
                error_detail=f"{type(exc).__name__}: {exc}",
            )
    else:
        try:
            import resource

            ru = resource.getrusage(resource.RUSAGE_SELF)
            divisor = (1024 * 1024) if sys.platform == "darwin" else 1024
            peak_mb = round(ru.ru_maxrss / divisor, 3)
            cur_rss: float | None = None
            os_thr_posix: int | None = None
            fds: int | None = None
            proc_status = pathlib.Path("/proc/self/status")
            if proc_status.exists():
                for line in proc_status.read_text(encoding="utf-8").splitlines():
                    if line.startswith("VmRSS:"):
                        cur_rss = round(int(line.split()[1]) / 1024.0, 3)
                    elif line.startswith("Threads:"):
                        os_thr_posix = int(line.split()[1])
            proc_fd = pathlib.Path("/proc/self/fd")
            if proc_fd.exists():
                fds = len(list(proc_fd.iterdir()))
            metric_statuses_posix: dict[str, ResourceStatus] = {
                "current_rss_mb": "measured" if cur_rss is not None else "unsupported",
                "peak_rss_mb": "measured",
                "os_threads": "measured" if os_thr_posix is not None else "unsupported",
                "python_threads": "measured",
                "handles_or_fds": "measured" if fds is not None else "unsupported",
                "cpu_seconds": "measured",
            }
            overall_posix: ResourceStatus = (
                "unsupported" if "unsupported" in metric_statuses_posix.values() else "measured"
            )
            return ResourceSnapshot(
                status=overall_posix,
                current_rss_mb=cur_rss,
                peak_rss_mb=peak_mb,
                os_threads=os_thr_posix,
                python_threads=py_threads,
                handles_or_fds=fds,
                cpu_seconds=cpu_s,
                error_detail=(
                    None
                    if overall_posix == "measured"
                    else "one or more POSIX /proc resource metrics unavailable on host"
                ),
                metric_statuses=metric_statuses_posix,
            )
        except Exception as exc:
            return ResourceSnapshot(
                status="failed",
                current_rss_mb=None,
                peak_rss_mb=None,
                os_threads=None,
                python_threads=py_threads,
                handles_or_fds=None,
                cpu_seconds=cpu_s,
                error_detail=f"{type(exc).__name__}: {exc}",
            )


def evaluate_endpoint(
    obs: ObservedOutcome | None, exp: ExpectedOutcome, *, expected_backend: str
) -> list[str]:
    """Validate a single backend's outcome independently against `exp`."""
    if obs is None:
        return [f"{expected_backend}: missing outcome (unverified)"]
    if obs.executed_backend != expected_backend:
        return [
            f"{expected_backend}: unexpected backend {obs.executed_backend!r} "
            f"(possible silent fallback)"
        ]
    errs: list[str] = []
    if exp.expect_ok:
        if not obs.ok:
            errs.append(
                f"{expected_backend}: expected success but raised {obs.exc_type}({obs.exc_msg!r})"
            )
        elif type(obs.value) is not type(exp.expected_value) or obs.value != exp.expected_value:
            errs.append(
                f"{expected_backend}: expected value {exp.expected_value!r} "
                f"({type(exp.expected_value).__name__}), got {obs.value!r} "
                f"({type(obs.value).__name__})"
            )
    else:
        if obs.ok:
            errs.append(
                f"{expected_backend}: expected {exp.expected_exc_type} but succeeded with {obs.value!r}"
            )
        else:
            if exp.expected_exc_type is not None and obs.exc_type != exp.expected_exc_type:
                errs.append(
                    f"{expected_backend}: expected exc {exp.expected_exc_type}, got {obs.exc_type}"
                )
            if exp.expected_field_name is not None and obs.field_name != exp.expected_field_name:
                errs.append(
                    f"{expected_backend}: expected field_name={exp.expected_field_name!r}, "
                    f"got {obs.field_name!r}"
                )
            if exp.expected_module_id is not None and obs.module_id != exp.expected_module_id:
                errs.append(
                    f"{expected_backend}: expected module_id={exp.expected_module_id!r}, "
                    f"got {obs.module_id!r}"
                )
            if not obs.cause_is_none:
                errs.append(f"{expected_backend}: exception leaked non-None __cause__")
            for forbidden in exp.forbid_substrings:
                if obs.exc_msg and forbidden in obs.exc_msg:
                    errs.append(
                        f"{expected_backend}: error message leaked forbidden secret {forbidden!r}"
                    )
    return errs


def classify_differential(
    exp: ExpectedOutcome,
    py_obs: ObservedOutcome | None,
    nat_obs: ObservedOutcome | None,
) -> tuple[str, list[str]]:
    """Classify Python vs Native strictly AFTER independent expected-outcome validation."""
    if py_obs is None or nat_obs is None:
        return "UNVERIFIED", ["missing backend observation"]

    py_errs = evaluate_endpoint(py_obs, exp, expected_backend="python")
    nat_errs = evaluate_endpoint(nat_obs, exp, expected_backend="native")
    if py_errs or nat_errs:
        return "EXECUTION_FAILURE", py_errs + nat_errs

    if exp.expect_ok:
        if py_obs.value == nat_obs.value:
            return "EXACT_PARITY", []
        return "UNEXPECTED_DIFFERENCE", [
            f"value mismatch: py={py_obs.value!r} nat={nat_obs.value!r}"
        ]

    if py_obs.exc_type != nat_obs.exc_type or py_obs.field_name != nat_obs.field_name:
        return "UNEXPECTED_DIFFERENCE", ["exception class/field mismatch"]
    if py_obs.exc_msg == nat_obs.exc_msg:
        return "EXACT_PARITY", []
    if exp.allow_intentional_msg_diff:
        return "DOCUMENTED_INTENTIONAL_DIFFERENCE", []
    return "SEMANTIC_PARITY", []


def _check_resource_snapshot(
    rs: Any,
    label: str,
    failures: list[str],
    partial_reasons: list[str],
) -> None:
    """Fail-closed validation of an OS ResourceSnapshot dict including per-metric statuses."""
    if not isinstance(rs, dict):
        failures.append(f"{label}: missing or invalid resource snapshot")
        return
    status = rs.get("status")
    if status == "unsupported":
        partial_reasons.append(f"{label}: unsupported on host")
        return
    if status != "measured":
        failures.append(f"{label}: non-measured resource status ({status!r})")
        return
    # Verify required measured numeric fields are non-None (never silently missing).
    for field in ("current_rss_mb", "peak_rss_mb", "os_threads", "handles_or_fds", "cpu_seconds"):
        if rs.get(field) is None:
            failures.append(f"{label}: status='measured' but {field} is None")
    metric_statuses = rs.get("metric_statuses")
    if isinstance(metric_statuses, dict):
        for metric_name, m_status in metric_statuses.items():
            if m_status == "measured":
                continue
            if m_status == "unsupported":
                partial_reasons.append(f"{label}.{metric_name}: unsupported on host")
            else:
                failures.append(f"{label}.{metric_name}: non-measured status ({m_status!r})")


def evaluate_qualification_result(
    payload: dict[str, Any],
    *,
    min_expected_cases: int = 71,
    min_stress_ops: int = 160_000,
    min_soak_seconds: float = 1800.0,
    require_site_packages: bool = True,
) -> tuple[QualificationStatus, list[str], list[str]]:
    """Evaluate complete qualification report -> (PASS|PARTIAL|FAIL, failures, partial_reasons)."""
    failures: list[str] = []
    partial_reasons: list[str] = []

    # 1. Provenance checks.
    prov = payload.get("provenance")
    if not isinstance(prov, dict):
        failures.append("provenance: missing")
    else:
        if prov.get("native_available") is not True:
            failures.append("provenance: native_available is not True")
        nat_path = str(prov.get("imported_native_path") or "")
        if require_site_packages and "site-packages" not in nat_path.lower():
            failures.append(
                f"provenance: native module not loaded from site-packages ({nat_path!r})"
            )

    # 2. Differential checks.
    diff = payload.get("differential")
    if isinstance(diff, dict):
        case_ids = diff.get("case_ids", [])
        if len(case_ids) != len(set(case_ids)):
            failures.append("differential: duplicate case_ids detected")
        if int(diff.get("total_cases", 0)) < min_expected_cases:
            failures.append(
                f"differential: total_cases={diff.get('total_cases')} < {min_expected_cases}"
            )
        if int(diff.get("gw0_negative_vectors_replayed", 0)) < 4:
            failures.append("differential: missing frozen GW0 negative identity vectors")
        counts = diff.get("counts", {})
        for bad_k in ("UNEXPECTED_DIFFERENCE", "EXECUTION_FAILURE", "UNVERIFIED"):
            if int(counts.get(bad_k, 0)) != 0:
                failures.append(f"differential: {bad_k}={counts.get(bad_k)} != 0")
        if diff.get("passed") is not True:
            failures.append("differential: passed != True")
    elif payload.get("mode") != "soak":
        failures.append("differential: missing mandatory differential results")

    # 3. Stress checks.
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
        if int(stress.get("subprocess_clean_exits", 0)) != int(
            stress.get("subprocess_attempted", 0)
        ):
            failures.append("stress: subprocess exit count mismatch")
        for res_key in ("start_resources", "end_resources"):
            _check_resource_snapshot(
                stress.get(res_key), f"stress.{res_key}", failures, partial_reasons
            )
    elif payload.get("mode") != "soak":
        failures.append("stress: missing mandatory stress results")

    # 4. Performance checks.
    perf = payload.get("performance")
    if isinstance(perf, dict):
        if int(perf.get("unexpected_exceptions", 0)) != 0:
            failures.append("performance: unexpected_exceptions != 0")
        if not perf.get("workloads"):
            failures.append("performance: missing workload measurements")
    elif payload.get("mode") != "soak":
        failures.append("performance: missing mandatory performance results")

    # 5. Continuous soak checks.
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
        if int(soak.get("subprocess_clean_exits", 0)) != int(soak.get("subprocess_attempted", 0)):
            failures.append("soak: subprocess exit count mismatch")
        if dur < min_soak_seconds:
            failures.append(f"soak: truncated duration {dur:.1f}s < {min_soak_seconds:.1f}s")
        for res_key in ("start_resources", "end_resources"):
            _check_resource_snapshot(
                soak.get(res_key), f"soak.{res_key}", failures, partial_reasons
            )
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
        partial_reasons.append("soak: continuous 1800s soak not executed in this mode")

    if failures:
        return "FAIL", failures, partial_reasons
    if partial_reasons:
        return "PARTIAL", failures, partial_reasons
    return "PASS", failures, partial_reasons


def _make_tenant_call(v: Any) -> Callable[[CoreValidationBackend], Any]:
    def _call(b: CoreValidationBackend) -> Any:
        return b.validate_tenant_id(v)

    return _call


def _bind_be(
    fn: Callable[[CoreValidationBackend], Any], be: CoreValidationBackend
) -> Callable[[], Any]:
    def _call() -> Any:
        return fn(be)

    return _call


def _observe(
    be: CoreValidationBackend, fn: Callable[[CoreValidationBackend], Any]
) -> ObservedOutcome:
    try:
        val = fn(be)
        return ObservedOutcome(ok=True, value=val, executed_backend=be.backend_name)
    except Exception as exc:
        return ObservedOutcome(
            ok=False,
            exc_type=type(exc).__name__,
            exc_msg=str(exc),
            field_name=getattr(exc, "field_name", None),
            module_id=getattr(exc, "module_id", None),
            cause_is_none=exc.__cause__ is None,
            executed_backend=be.backend_name,
        )


def build_differential_corpus() -> tuple[
    list[tuple[str, Callable[[CoreValidationBackend], Any], ExpectedOutcome]], int
]:
    """Build deterministic corpus reusing complete frozen GW0 vectors + FFI edge cases."""
    gw0 = json.loads(GW0_FIXTURE.read_text(encoding="utf-8"))
    gw0_defaults = gw0["core_defaults"]
    expected_default_cfg = CoreConfig(
        instance_name=gw0_defaults["instance_name"],
        max_concurrent_connections=gw0_defaults["max_concurrent_connections"],
        max_connections_per_tenant=gw0_defaults["max_connections_per_tenant"],
        ingress_mode=gw0_defaults["ingress_mode"],
        events_ingress_mode=gw0_defaults["events_ingress_mode"],
    )

    cases: list[tuple[str, Callable[[CoreValidationBackend], Any], ExpectedOutcome]] = []

    id_64 = "a" + "Z0._:-" * 10 + "xyz"
    ref_128 = "r" + "0123456789._:/-a" * 7 + "0123456789abcde"
    assert len(id_64) == 64
    assert len(ref_128) == 128

    cases.extend(
        [
            (
                "valid_tenant_simple",
                lambda b: b.validate_tenant_id("tenant-1"),
                ExpectedOutcome(True, "tenant-1"),
            ),
            (
                "valid_tenant_64",
                lambda b: b.validate_tenant_id(id_64),
                ExpectedOutcome(True, id_64),
            ),
            (
                "valid_tenant_dataclass",
                lambda b: b.validate_tenant_id(TenantId("t_wrap")),
                ExpectedOutcome(True, "t_wrap"),
            ),
            (
                "valid_conn_dataclass",
                lambda b: b.validate_connection_id(ConnectionId("c_wrap")),
                ExpectedOutcome(True, "c_wrap"),
            ),
            (
                "valid_call_dataclass",
                lambda b: b.validate_call_id(CallId("call:1")),
                ExpectedOutcome(True, "call:1"),
            ),
            (
                "valid_principal_dataclass",
                lambda b: b.validate_principal_id(PrincipalId("usr.1")),
                ExpectedOutcome(True, "usr.1"),
            ),
            (
                "valid_provider_dataclass",
                lambda b: b.validate_provider_id(ProviderId("prov-1")),
                ExpectedOutcome(True, "prov-1"),
            ),
            (
                "valid_provider_ref_none",
                lambda b: b.validate_provider_call_ref(None),
                ExpectedOutcome(True, None),
            ),
            (
                "valid_provider_ref_128",
                lambda b: b.validate_provider_call_ref(ref_128),
                ExpectedOutcome(True, ref_128),
            ),
            (
                "valid_module_id_64",
                lambda b: b.validate_module_id("m" + "a1_" * 21),
                ExpectedOutcome(True, "m" + "a1_" * 21),
            ),
            (
                "valid_scope_dataclass",
                lambda b: b.validate_scope(PermissionScope("voice.stream")),
                ExpectedOutcome(True, "voice.stream"),
            ),
            (
                "valid_scopes_64_boundary",
                lambda b: b.validate_scopes([f"s.{i}" for i in range(64)]),
                ExpectedOutcome(True, frozenset(f"s.{i}" for i in range(64))),
            ),
            (
                "valid_scopes_dedup",
                lambda b: b.validate_scopes(["b.x", "a.y", "b.x"]),
                ExpectedOutcome(True, frozenset({"a.y", "b.x"})),
            ),
            (
                "valid_contract_version",
                lambda b: b.validate_contract_version("1.0"),
                ExpectedOutcome(True, "1.0"),
            ),
            (
                "valid_config_gw0_defaults",
                lambda b: b.core_config_from_mapping({}),
                ExpectedOutcome(True, expected_default_cfg),
            ),
            (
                "valid_config_max_bounds",
                lambda b: b.core_config_from_mapping(
                    {
                        "instance_name": "a" * 64,
                        "max_concurrent_connections": 10_000,
                        "max_connections_per_tenant": 10_000,
                        "ingress_mode": "synthetic",
                        "events_ingress_mode": "authenticated",
                    }
                ),
                ExpectedOutcome(
                    True,
                    CoreConfig(
                        instance_name="a" * 64,
                        max_concurrent_connections=10_000,
                        max_connections_per_tenant=10_000,
                        ingress_mode="synthetic",
                        events_ingress_mode="authenticated",
                    ),
                ),
            ),
        ]
    )

    neg_vectors = gw0["negative_vectors"]["invalid_identities"]
    assert isinstance(neg_vectors, list) and len(neg_vectors) == 4, (
        f"Expected 4 frozen GW0 negative identity vectors, got {len(neg_vectors)}"
    )
    for idx, val in enumerate(neg_vectors):
        cases.append(
            (
                f"gw0_invalid_identity_{idx}",
                _make_tenant_call(val),
                ExpectedOutcome(
                    False,
                    expected_exc_type="InvalidIdentityError",
                    expected_field_name="tenant_id",
                    forbid_substrings=(val,) if isinstance(val, str) and len(val) >= 4 else (),
                ),
            )
        )

    cases.extend(
        [
            (
                "inv_tenant_65",
                lambda b: b.validate_tenant_id("a" * 65),
                ExpectedOutcome(
                    False, expected_exc_type="InvalidIdentityError", expected_field_name="tenant_id"
                ),
            ),
            (
                "inv_tenant_100k",
                lambda b: b.validate_tenant_id("s" * 100_000),
                ExpectedOutcome(
                    False, expected_exc_type="InvalidIdentityError", expected_field_name="tenant_id"
                ),
            ),
            (
                "inv_tenant_lone_surrogate",
                lambda b: b.validate_tenant_id("abc\ud800secret"),
                ExpectedOutcome(
                    False,
                    expected_exc_type="InvalidIdentityError",
                    expected_field_name="tenant_id",
                    forbid_substrings=("secret",),
                ),
            ),
            (
                "inv_tenant_embedded_nul",
                lambda b: b.validate_tenant_id("abc\x00secret"),
                ExpectedOutcome(
                    False,
                    expected_exc_type="InvalidIdentityError",
                    expected_field_name="tenant_id",
                    forbid_substrings=("secret",),
                ),
            ),
            (
                "inv_tenant_trailing_newline",
                lambda b: b.validate_tenant_id("tenant1\n"),
                ExpectedOutcome(
                    False, expected_exc_type="InvalidIdentityError", expected_field_name="tenant_id"
                ),
            ),
            (
                "inv_tenant_unicode",
                lambda b: b.validate_tenant_id("ténant_secret"),
                ExpectedOutcome(
                    False,
                    expected_exc_type="InvalidIdentityError",
                    expected_field_name="tenant_id",
                    forbid_substrings=("secret",),
                ),
            ),
            (
                "inv_tenant_non_str",
                lambda b: b.validate_tenant_id(12345),
                ExpectedOutcome(
                    False, expected_exc_type="InvalidIdentityError", expected_field_name="tenant_id"
                ),
            ),
            (
                "inv_provider_ref_129",
                lambda b: b.validate_provider_call_ref("r" * 129),
                ExpectedOutcome(
                    False,
                    expected_exc_type="InvalidIdentityError",
                    expected_field_name="provider_call_ref",
                ),
            ),
            (
                "inv_module_id_upper",
                lambda b: b.validate_module_id("BadMod"),
                ExpectedOutcome(
                    False, expected_exc_type="InvalidModuleIdError", expected_module_id="BadMod"
                ),
            ),
            (
                "inv_scope_custom_field",
                lambda b: b.validate_scope("BAD", field_name="my_scopes"),
                ExpectedOutcome(
                    False, expected_exc_type="InvalidScopeError", expected_field_name="my_scopes"
                ),
            ),
            (
                "inv_scopes_65_dups",
                lambda b: b.validate_scopes(["a.s"] * 65),
                ExpectedOutcome(
                    False,
                    expected_exc_type="InvalidScopeError",
                    expected_field_name="allowed_scopes",
                ),
            ),
            (
                "inv_scopes_str",
                lambda b: b.validate_scopes("a.s"),
                ExpectedOutcome(
                    False,
                    expected_exc_type="InvalidScopeError",
                    expected_field_name="allowed_scopes",
                ),
            ),
            (
                "inv_scopes_dict",
                lambda b: b.validate_scopes({"a.s": 1}),
                ExpectedOutcome(
                    False,
                    expected_exc_type="InvalidScopeError",
                    expected_field_name="allowed_scopes",
                ),
            ),
            (
                "inv_contract_empty",
                lambda b: b.validate_contract_version("   "),
                ExpectedOutcome(False, expected_exc_type="InvalidModuleDescriptorError"),
            ),
            (
                "inv_contract_whitespace",
                lambda b: b.validate_contract_version(" 1.0 "),
                ExpectedOutcome(False, expected_exc_type="InvalidModuleDescriptorError"),
            ),
            (
                "inv_contract_unsupported",
                lambda b: b.validate_contract_version("2.0", module_id="voice"),
                ExpectedOutcome(
                    False,
                    expected_exc_type="UnsupportedContractVersionError",
                    expected_module_id="voice",
                ),
            ),
            (
                "inv_contract_oversized",
                lambda b: b.validate_contract_version("x" * 5000, module_id="m1"),
                ExpectedOutcome(
                    False,
                    expected_exc_type="UnsupportedContractVersionError",
                    expected_module_id="m1",
                ),
            ),
            (
                "inv_contract_surrogate",
                lambda b: b.validate_contract_version("a\ud800b", module_id="m2"),
                ExpectedOutcome(
                    False,
                    expected_exc_type="UnsupportedContractVersionError",
                    expected_module_id="m2",
                ),
            ),
            (
                "inv_config_bool_as_int",
                lambda b: b.core_config_from_mapping({"max_concurrent_connections": True}),
                ExpectedOutcome(
                    False,
                    expected_exc_type="CoreConfigurationError",
                    expected_field_name="max_concurrent_connections",
                ),
            ),
            (
                "inv_config_huge_int_pos",
                lambda b: b.core_config_from_mapping({"max_concurrent_connections": 10**40}),
                ExpectedOutcome(
                    False,
                    expected_exc_type="CoreConfigurationError",
                    expected_field_name="max_concurrent_connections",
                ),
            ),
            (
                "inv_config_huge_int_neg",
                lambda b: b.core_config_from_mapping({"max_concurrent_connections": -(10**40)}),
                ExpectedOutcome(
                    False,
                    expected_exc_type="CoreConfigurationError",
                    expected_field_name="max_concurrent_connections",
                ),
            ),
            (
                "inv_config_tenant_gt_global",
                lambda b: b.core_config_from_mapping(
                    {"max_concurrent_connections": 5, "max_connections_per_tenant": 6}
                ),
                ExpectedOutcome(
                    False,
                    expected_exc_type="CoreConfigurationError",
                    expected_field_name="max_connections_per_tenant",
                ),
            ),
            (
                "inv_config_unknown_key",
                lambda b: b.core_config_from_mapping({"secret_unknown_key": 1}),
                ExpectedOutcome(
                    False,
                    expected_exc_type="CoreConfigurationError",
                    allow_intentional_msg_diff=True,
                ),
            ),
            (
                "inv_config_lying_mapping",
                lambda b: b.core_config_from_mapping(_LyingMapping(70)),
                ExpectedOutcome(
                    False,
                    expected_exc_type="CoreConfigurationError",
                    allow_intentional_msg_diff=True,
                ),
            ),
            (
                "inv_config_not_mapping",
                lambda b: b.core_config_from_mapping(["not", "a", "map"]),
                ExpectedOutcome(False, expected_exc_type="CoreConfigurationError"),
            ),
            (
                "inv_validate_core_config_type",
                lambda b: b.validate_core_config("not-a-config"),
                ExpectedOutcome(False, expected_exc_type="CoreConfigurationError"),
            ),
        ]
    )

    rng = random.Random(20261225)
    alphabet_id = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-"
    for i in range(15):
        length = rng.randint(1, 64)
        s = rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") + "".join(
            rng.choice(alphabet_id) for _ in range(length - 1)
        )
        cases.append((f"gen_valid_id_{i}", _make_tenant_call(s), ExpectedOutcome(True, s)))
    for i in range(10):
        s = " " + "".join(rng.choice(alphabet_id) for _ in range(rng.randint(1, 20)))
        cases.append(
            (
                f"gen_inv_leading_ws_{i}",
                _make_tenant_call(s),
                ExpectedOutcome(
                    False, expected_exc_type="InvalidIdentityError", expected_field_name="tenant_id"
                ),
            )
        )

    return cases, len(neg_vectors)


def collect_provenance(wheelhouse: pathlib.Path | None) -> dict[str, Any]:
    import _kaiwen_gateway_native as nat  # type: ignore[import-not-found]

    import kaiwen_gateway

    info = get_backend_info("native")
    base_whl = native_whl = base_sha = native_sha = None
    if wheelhouse is not None and wheelhouse.exists():
        b_list = sorted(wheelhouse.glob("kaiwen_gateway-0.1.0b2-*.whl"))
        n_list = sorted(wheelhouse.glob("kaiwen_gateway_native-0.1.0b2-*.whl"))
        if len(b_list) == 1:
            base_whl = b_list[0].name
            base_sha = _sha256(b_list[0])
        if len(n_list) == 1:
            native_whl = n_list[0].name
            native_sha = _sha256(n_list[0])

    return {
        "os": platform.platform(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "cpu_logical_cores": os.cpu_count(),
        "native_available": info.native_available,
        "native_package_version": info.native_package_version,
        "native_crate_version": info.native_crate_version,
        "binding_contract_version": info.binding_contract_version,
        "core_contract_version": info.core_contract_version,
        "imported_base_path": str(pathlib.Path(kaiwen_gateway.__file__).resolve()),
        "imported_native_path": str(pathlib.Path(nat.__file__).resolve()),
        "base_wheel": base_whl,
        "base_wheel_sha256": base_sha,
        "native_wheel": native_whl,
        "native_wheel_sha256": native_sha,
    }


def run_stress(
    nat_be: CoreValidationBackend,
    *,
    seq_ops: int = 120_000,
    thread_ops_per_worker: int = 5_000,
    subprocess_runs: int = 10,
) -> dict[str, Any]:
    start_res = collect_resource_snapshot()
    t0 = time.perf_counter()

    attempted = expected_ok = expected_rej = unexpected = 0
    id_64 = "t" + "a" * 63
    scopes_8 = [f"s.{i}" for i in range(8)]
    valid_map = {"instance_name": "stress-1", "max_concurrent_connections": 50}
    for i in range(seq_ops):
        attempted += 1
        mod = i % 6
        try:
            if mod == 0:
                assert nat_be.validate_tenant_id(id_64) == id_64
                expected_ok += 1
            elif mod == 1:
                assert nat_be.validate_scopes(scopes_8) == frozenset(scopes_8)
                expected_ok += 1
            elif mod == 2:
                cfg = nat_be.core_config_from_mapping(valid_map)
                assert cfg.instance_name == "stress-1"
                expected_ok += 1
            elif mod == 3:
                try:
                    nat_be.validate_tenant_id("bad\x00id")
                    unexpected += 1
                except InvalidIdentityError:
                    expected_rej += 1
            elif mod == 4:
                try:
                    nat_be.core_config_from_mapping({"max_concurrent_connections": True})
                    unexpected += 1
                except CoreConfigurationError:
                    expected_rej += 1
            else:
                try:
                    nat_be.validate_contract_version("9.9", module_id="m")
                    unexpected += 1
                except UnsupportedContractVersionError:
                    expected_rej += 1
        except Exception:
            unexpected += 1

    def _worker(tid: int) -> tuple[int, int, int]:
        ok_c = rej_c = unexp_c = 0
        for j in range(thread_ops_per_worker):
            if j % 5 == 0:
                try:
                    nat_be.validate_scope("BAD_SCOPE")
                    unexp_c += 1
                except InvalidScopeError:
                    rej_c += 1
            else:
                expected_val = f"c-{tid}-{j}"
                if nat_be.validate_connection_id(expected_val) == expected_val:
                    ok_c += 1
                else:
                    unexp_c += 1
        return ok_c, rej_c, unexp_c

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(_worker, tid) for tid in range(8)]
        for fut in futs:
            ok_c, rej_c, unexp_c = fut.result()
            attempted += ok_c + rej_c + unexp_c
            expected_ok += ok_c
            expected_rej += rej_c
            unexpected += unexp_c

    sub_script = (
        "from kaiwen_gateway.core.backend import get_validation_backend; "
        "be = get_validation_backend('native'); "
        "assert be.validate_tenant_id('sub-1') == 'sub-1'"
    )
    sub_ok = 0
    for _ in range(subprocess_runs):
        proc = subprocess.run(
            [sys.executable, "-c", sub_script],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0:
            sub_ok += 1
        else:
            unexpected += 1

    elapsed = time.perf_counter() - t0
    end_res = collect_resource_snapshot()
    return {
        "attempted_operations": attempted,
        "expected_successes": expected_ok,
        "expected_rejections": expected_rej,
        "unexpected_failures": unexpected,
        "subprocess_attempted": subprocess_runs,
        "subprocess_clean_exits": sub_ok,
        "elapsed_s": round(elapsed, 3),
        "ops_per_s": round(attempted / elapsed, 1),
        "start_resources": asdict(start_res),
        "end_resources": asdict(end_res),
    }


def _bench_validated(
    fn: Callable[[], Any],
    *,
    expect_exc: type[BaseException] | None,
    iters: int = 2000,
    reps: int = 5,
    disable_gc: bool = False,
) -> tuple[dict[str, Any], int]:
    """Run controlled repetitions validating every call; unexpected exceptions invalidate."""
    unexp = 0
    for _ in range(200):
        try:
            fn()
            if expect_exc is not None:
                unexp += 1
        except BaseException as exc:
            if expect_exc is None or not isinstance(exc, expect_exc):
                unexp += 1

    rep_rows: list[dict[str, float]] = []
    all_samples: list[float] = []
    was_gc = gc.isenabled()
    try:
        if disable_gc:
            gc.disable()
        for r in range(reps):
            samples: list[float] = []
            t_start = time.perf_counter()
            for _ in range(iters):
                t0 = time.perf_counter_ns()
                try:
                    fn()
                    if expect_exc is not None:
                        unexp += 1
                except BaseException as exc:
                    if expect_exc is None or not isinstance(exc, expect_exc):
                        unexp += 1
                samples.append((time.perf_counter_ns() - t0) / 1000.0)
            elapsed = time.perf_counter() - t_start
            samples.sort()
            all_samples.extend(samples)
            n = len(samples)
            rep_rows.append(
                {
                    "rep": float(r + 1),
                    "p50_us": round(samples[int(0.50 * n)], 3),
                    "p95_us": round(samples[int(0.95 * n)], 3),
                    "p99_us": round(samples[int(0.99 * n)], 3),
                    "max_us": round(samples[-1], 3),
                    "ops_per_s": round(iters / elapsed, 1),
                }
            )
    finally:
        if disable_gc and was_gc:
            gc.enable()

    all_samples.sort()
    n_all = len(all_samples)
    summary = {
        "p50_us": round(all_samples[int(0.50 * n_all)], 3),
        "p95_us": round(all_samples[int(0.95 * n_all)], 3),
        "p99_us": round(all_samples[int(0.99 * n_all)], 3),
        "max_us": round(all_samples[-1], 3),
        "median_ops_per_s": round(statistics.median([row["ops_per_s"] for row in rep_rows]), 1),
        "repetitions": rep_rows,
    }
    return summary, unexp


def run_perf(
    py_be: CoreValidationBackend,
    nat_be: CoreValidationBackend,
    *,
    iters: int = 2000,
    reps: int = 5,
) -> dict[str, Any]:
    id_64 = "t" + "a" * 63
    scopes_32 = [f"scope.item.{i}" for i in range(32)]
    scopes_64 = [f"scope.item.{i}" for i in range(64)]
    cfg_map = {
        "instance_name": "edge-prod-01",
        "max_concurrent_connections": 500,
        "max_connections_per_tenant": 50,
        "ingress_mode": "synthetic",
        "events_ingress_mode": "authenticated",
    }
    cfg_obj = CoreConfig.from_mapping(cfg_map)

    workloads: list[
        tuple[str, Callable[[CoreValidationBackend], Any], type[BaseException] | None]
    ] = [
        ("validate_tenant_id_small_valid", lambda b: b.validate_tenant_id("tenant-1"), None),
        ("validate_tenant_id_64_valid", lambda b: b.validate_tenant_id(id_64), None),
        (
            "validate_tenant_id_invalid_oversized",
            lambda b: b.validate_tenant_id("a" * 5000),
            InvalidIdentityError,
        ),
        ("validate_scopes_32_valid", lambda b: b.validate_scopes(scopes_32), None),
        ("validate_scopes_64_valid", lambda b: b.validate_scopes(scopes_64), None),
        (
            "core_config_from_mapping_full_valid",
            lambda b: b.core_config_from_mapping(cfg_map),
            None,
        ),
        (
            "core_config_from_mapping_invalid_bool",
            lambda b: b.core_config_from_mapping({"max_concurrent_connections": True}),
            CoreConfigurationError,
        ),
        ("validate_core_config_instance", lambda b: b.validate_core_config(cfg_obj), None),
    ]

    out_workloads: dict[str, Any] = {}
    total_unexp = 0
    for name, fn, exp_exc in workloads:
        py_m, u1 = _bench_validated(_bind_be(fn, py_be), expect_exc=exp_exc, iters=iters, reps=reps)
        nat_m, u2 = _bench_validated(
            _bind_be(fn, nat_be), expect_exc=exp_exc, iters=iters, reps=reps
        )
        total_unexp += u1 + u2
        ratio = round(py_m["p50_us"] / nat_m["p50_us"], 3) if nat_m["p50_us"] > 0 else 0.0
        entry: dict[str, Any] = {
            "python": py_m,
            "native": nat_m,
            "native_vs_python_p50_ratio": ratio,
        }
        # Controlled GC-disabled comparison for the two high-variance workloads (WP-05).
        if name in ("validate_scopes_64_valid", "validate_tenant_id_invalid_oversized"):
            py_nogc, u3 = _bench_validated(
                _bind_be(fn, py_be), expect_exc=exp_exc, iters=iters, reps=reps, disable_gc=True
            )
            nat_nogc, u4 = _bench_validated(
                _bind_be(fn, nat_be), expect_exc=exp_exc, iters=iters, reps=reps, disable_gc=True
            )
            total_unexp += u3 + u4
            entry["gc_disabled_comparison"] = {
                "python_p50_p99_us": [py_nogc["p50_us"], py_nogc["p99_us"]],
                "native_p50_p99_us": [nat_nogc["p50_us"], nat_nogc["p99_us"]],
            }
        out_workloads[name] = entry

    # Concurrent 4-thread throughput comparison.
    def _conc(be: CoreValidationBackend) -> float:
        def _w(tid: int) -> None:
            for j in range(iters):
                be.validate_tenant_id(f"t-{tid}-{j}")

        t0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(_w, range(4)))
        return round((4 * iters) / (time.perf_counter() - t0), 1)

    return {
        "unexpected_exceptions": total_unexp,
        "workloads": out_workloads,
        "concurrent_4_threads_ops_per_s": {
            "python": _conc(py_be),
            "native": _conc(nat_be),
        },
    }


def run_continuous_soak(
    nat_be: CoreValidationBackend,
    *,
    duration_seconds: float = 1800.0,
    sample_interval_s: float = 10.0,
) -> dict[str, Any]:
    """WP-04: Continuous mixed-workload stateless soak with 10-second periodic OS telemetry."""
    start_res = collect_resource_snapshot()
    t0 = time.monotonic()
    next_sample = t0 + sample_interval_s
    next_subproc = t0 + 60.0

    attempted = expected_ok = expected_rej = unexpected = 0
    sub_attempted = sub_ok = 0
    time_series: list[dict[str, Any]] = []

    id_64 = "t" + "b" * 63
    scopes_32 = [f"soak.scope.{i}" for i in range(32)]
    cfg_map = {
        "instance_name": "soak-gw",
        "max_concurrent_connections": 200,
        "max_connections_per_tenant": 40,
        "ingress_mode": "synthetic",
    }
    sub_script = (
        "from kaiwen_gateway.core.backend import get_validation_backend; "
        "be = get_validation_backend('native'); "
        "assert be.validate_tenant_id('soak-sub') == 'soak-sub'"
    )

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)
    try:
        iteration = 0
        while True:
            now = time.monotonic()
            if now - t0 >= duration_seconds:
                break

            # Execute a bounded batch of 500 mixed operations before checking monotonic clock.
            for _ in range(500):
                attempted += 1
                mod = iteration % 8
                iteration += 1
                try:
                    if mod == 0:
                        assert nat_be.validate_tenant_id("t-small") == "t-small"
                        expected_ok += 1
                    elif mod == 1:
                        assert nat_be.validate_tenant_id(id_64) == id_64
                        expected_ok += 1
                    elif mod == 2:
                        assert nat_be.validate_scopes(scopes_32) == frozenset(scopes_32)
                        expected_ok += 1
                    elif mod == 3:
                        cfg = nat_be.core_config_from_mapping(cfg_map)
                        assert cfg.instance_name == "soak-gw"
                        expected_ok += 1
                    elif mod == 4:
                        try:
                            nat_be.validate_tenant_id("bad\x00soak")
                            unexpected += 1
                        except InvalidIdentityError:
                            expected_rej += 1
                    elif mod == 5:
                        try:
                            nat_be.validate_tenant_id("x" * 5000)
                            unexpected += 1
                        except InvalidIdentityError:
                            expected_rej += 1
                    elif mod == 6:
                        try:
                            nat_be.core_config_from_mapping({"max_concurrent_connections": True})
                            unexpected += 1
                        except CoreConfigurationError:
                            expected_rej += 1
                    else:
                        try:
                            nat_be.validate_contract_version("9.9", module_id="soak")
                            unexpected += 1
                        except UnsupportedContractVersionError:
                            expected_rej += 1
                except Exception:
                    unexpected += 1

            # Periodic 4-thread concurrent burst (400 calls).
            def _burst(tid: int) -> tuple[int, int]:
                ok_b = unexp_b = 0
                for j in range(100):
                    val = f"soak-c-{tid}-{j}"
                    if nat_be.validate_connection_id(val) == val:
                        ok_b += 1
                    else:
                        unexp_b += 1
                return ok_b, unexp_b

            for fut in [pool.submit(_burst, tid) for tid in range(4)]:
                ok_b, unexp_b = fut.result()
                attempted += ok_b + unexp_b
                expected_ok += ok_b
                unexpected += unexp_b

            now = time.monotonic()
            if now >= next_subproc:
                sub_attempted += 1
                proc = subprocess.run(
                    [sys.executable, "-c", sub_script],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if proc.returncode == 0:
                    sub_ok += 1
                else:
                    unexpected += 1
                next_subproc = now + 60.0

            if now >= next_sample:
                snap = collect_resource_snapshot()
                time_series.append(
                    {
                        "elapsed_s": round(now - t0, 2),
                        "attempted_operations": attempted,
                        "expected_successes": expected_ok,
                        "expected_rejections": expected_rej,
                        "unexpected_failures": unexpected,
                        "resources": asdict(snap),
                    }
                )
                next_sample += sample_interval_s
    finally:
        pool.shutdown(wait=True)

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
        "subprocess_attempted": sub_attempted,
        "subprocess_clean_exits": sub_ok,
        "ops_per_s": round(attempted / actual_dur, 1) if actual_dur > 0 else 0.0,
        "start_resources": asdict(start_res),
        "end_resources": asdict(end_res),
        "time_series": time_series,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="GW2.3-C R1 independent FFI qualification suite")
    parser.add_argument("--mode", choices=["ci", "full", "soak"], default="full")
    parser.add_argument("--wheelhouse", type=pathlib.Path, default=None)
    parser.add_argument("--soak-seconds", type=float, default=1800.0)
    parser.add_argument("--sample-interval", type=float, default=10.0)
    parser.add_argument("--require-pass", action="store_true")
    parser.add_argument("--require-ci-pass", action="store_true")
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()

    info = get_backend_info("native")
    if not info.native_available:
        raise RuntimeError(
            f"GW2.3-C requires an installed native extension; got {info.availability_status!r}"
        )

    py_be = get_validation_backend("python")
    nat_be = get_validation_backend("native")
    provenance = collect_provenance(args.wheelhouse)

    payload: dict[str, Any] = {
        "harness_revision": "gw2.3c-r1-integrity",
        "mode": args.mode,
        "provenance": provenance,
    }

    if args.mode in ("ci", "full"):
        corpus, gw0_neg_count = build_differential_corpus()
        counts: dict[str, int] = {
            "EXACT_PARITY": 0,
            "SEMANTIC_PARITY": 0,
            "DOCUMENTED_INTENTIONAL_DIFFERENCE": 0,
            "UNEXPECTED_DIFFERENCE": 0,
            "EXECUTION_FAILURE": 0,
            "UNVERIFIED": 0,
        }
        diff_rows: list[dict[str, Any]] = []
        for case_id, fn, exp in corpus:
            py_obs = _observe(py_be, fn)
            nat_obs = _observe(nat_be, fn)
            cls, errs = classify_differential(exp, py_obs, nat_obs)
            counts[cls] += 1
            diff_rows.append(
                {
                    "case_id": case_id,
                    "classification": cls,
                    "errors": errs,
                    "python_ok": py_obs.ok,
                    "native_ok": nat_obs.ok,
                    "python_exc": py_obs.exc_type,
                    "native_exc": nat_obs.exc_type,
                }
            )
        diff_passed = (
            counts["UNEXPECTED_DIFFERENCE"] == 0
            and counts["EXECUTION_FAILURE"] == 0
            and counts["UNVERIFIED"] == 0
        )
        payload["differential"] = {
            "total_cases": len(corpus),
            "gw0_negative_vectors_replayed": gw0_neg_count,
            "case_ids": [c[0] for c in corpus],
            "passed": diff_passed,
            "counts": counts,
            "failures": [r for r in diff_rows if r["errors"]],
        }

        if args.mode == "ci":
            payload["stress"] = run_stress(
                nat_be, seq_ops=6_000, thread_ops_per_worker=500, subprocess_runs=3
            )
            payload["performance"] = run_perf(py_be, nat_be, iters=300, reps=2)
            min_stress = 10_000
        else:
            payload["stress"] = run_stress(
                nat_be, seq_ops=120_000, thread_ops_per_worker=5_000, subprocess_runs=10
            )
            payload["performance"] = run_perf(py_be, nat_be, iters=2000, reps=5)
            min_stress = 160_000
    else:
        payload["soak"] = run_continuous_soak(
            nat_be, duration_seconds=args.soak_seconds, sample_interval_s=args.sample_interval
        )
        min_stress = 0

    status, failures, partial_reasons = evaluate_qualification_result(
        payload,
        min_stress_ops=min_stress,
        min_soak_seconds=1800.0,
    )
    payload["qualification_status"] = status
    payload["qualification_failures"] = failures
    payload["qualification_partial_reasons"] = partial_reasons

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"QUALIFICATION_STATUS={status} FAILURES={failures} PARTIAL={partial_reasons}")
    if status == "FAIL":
        return 1
    if args.require_pass and status != "PASS":
        return 1
    if args.require_ci_pass:
        unexpected_partials = [
            r
            for r in partial_reasons
            if r != "soak: continuous 1800s soak not executed in this mode"
        ]
        if unexpected_partials:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

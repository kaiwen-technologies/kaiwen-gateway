"""Reproducible GW2.2-D resource-bound, performance, stress, and continuous soak harness (R1 Hardened).

Measures the release-mode Rust ``gw2_2d_qual_server`` (1-worker and 2-worker) and the
authoritative Python ``v0.1.0b2`` ``uvicorn`` ASGI runtime over real loopback TCP/WebSocket
connections with equivalent HMAC-SHA256 authentication, replay protection, and active-call
exclusivity. Zero external dependencies beyond the repository's existing environment.

R1 Correctness Guarantees:
- Strict reusable validators verify every ``session.ready``, ``session.pong``,
  ``call.started``, ``call.ended``, and ``session.end`` close code (1000).
- Explicit ``evaluate_qualification_status`` returns ``QUALIFIED``, ``PARTIALLY_QUALIFIED``,
  or ``FAILED`` and exits non-zero on any failure while preserving the JSON diagnostic artifact.
- Continuous soak samples OS resources (RSS, peak RSS, CPU%, threads, handles/FDs) and
  Rust internal inventories every 10 seconds and reconciles all attempted/completed/expected/failed counts.

Usage:
    uv run --no-sync python tools/benchmark_gw2_2d.py --mode all --soak-seconds 1800
    uv run --no-sync python tools/benchmark_gw2_2d.py --mode resources
    uv run --no-sync python tools/benchmark_gw2_2d.py --mode perf --repetitions 3
    uv run --no-sync python tools/benchmark_gw2_2d.py --mode stress --lifecycle-cycles 1000
    uv run --no-sync python tools/benchmark_gw2_2d.py --mode soak --soak-seconds 1800
"""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import json
import math
import os
import platform
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import websockets
from websockets.exceptions import ConnectionClosed

from kaiwen_gateway.transports.synthetic.tokens import SyntheticTokenVerifier

REPO_ROOT = Path(__file__).resolve().parent.parent
QUAL_SECRET = "gw22d-benchmark-loopback-secret-0123456789abcdef"
DEFAULT_OUTPUT = REPO_ROOT / "docs" / "planning" / "artifacts" / "gw2_2d_benchmark_results.json"

READY_KEYS: set[str] = {
    "event",
    "protocol_version",
    "connection_id",
    "tenant_id",
    "call_id",
    "allowed_scopes",
}


# ---------------------------------------------------------------------------
# P1-B Strict Reusable Wire-Protocol Validators
# ---------------------------------------------------------------------------


def validate_session_ready(
    payload: Any, *, expected_tenant: str, expected_call: str
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError(f"session.ready must be a JSON object, got {type(payload).__name__}")
    if set(payload.keys()) != READY_KEYS:
        raise ValueError(f"session.ready keys mismatch: {sorted(payload.keys())}")
    if payload["event"] != "session.ready":
        raise ValueError(f"expected session.ready, got {payload['event']!r}")
    if payload["protocol_version"] != "v1":
        raise ValueError(f"unexpected protocol_version={payload['protocol_version']!r}")
    cid = payload["connection_id"]
    if not isinstance(cid, str) or not cid.startswith("conn_syn_"):
        raise ValueError(f"invalid connection_id={cid!r}")
    if payload["tenant_id"] != expected_tenant or payload["call_id"] != expected_call:
        raise ValueError(
            f"session.ready identity mismatch: tenant={payload['tenant_id']!r}, call={payload['call_id']!r}"
        )
    if payload["allowed_scopes"] != ["voice.stream"]:
        raise ValueError(f"unexpected allowed_scopes={payload['allowed_scopes']!r}")
    return payload


def validate_session_pong(payload: Any, *, expected_seq: int | None = None) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError(f"session.pong must be a JSON object, got {type(payload).__name__}")
    expected_keys = {"event"} if expected_seq is None else {"event", "seq"}
    if set(payload.keys()) != expected_keys:
        raise ValueError(f"session.pong keys mismatch: {sorted(payload.keys())}")
    if payload["event"] != "session.pong":
        raise ValueError(f"expected session.pong, got {payload['event']!r}")
    if expected_seq is not None and (
        payload.get("seq") != expected_seq or type(payload.get("seq")) is not int
    ):
        raise ValueError(
            f"session.pong seq mismatch: got {payload.get('seq')!r}, expected {expected_seq}"
        )
    return payload


def validate_call_started(
    payload: Any, *, expected_call: str, expected_stream_id: str | None = None
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError(f"call.started must be a JSON object, got {type(payload).__name__}")
    expected_keys = (
        {"event", "call_id", "state"}
        if expected_stream_id is None
        else {"event", "call_id", "state", "stream_id"}
    )
    if set(payload.keys()) != expected_keys:
        raise ValueError(f"call.started keys mismatch: {sorted(payload.keys())}")
    if payload["event"] != "call.started":
        raise ValueError(f"expected call.started, got {payload['event']!r}")
    if payload["call_id"] != expected_call or payload["state"] != "connected":
        raise ValueError(f"call.started mismatch: {payload!r}")
    if expected_stream_id is not None and payload.get("stream_id") != expected_stream_id:
        raise ValueError(f"call.started stream_id mismatch: {payload.get('stream_id')!r}")
    return payload


def validate_call_ended(
    payload: Any,
    *,
    expected_call: str,
    expected_reason: str = "caller_hangup",
    expected_code: int | None = None,
    expected_idempotent: bool | None = None,
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError(f"call.ended must be a JSON object, got {type(payload).__name__}")
    expected_keys = {"event", "call_id", "state", "reason"}
    if expected_code is not None:
        expected_keys.add("code")
    if expected_idempotent is not None:
        expected_keys.add("idempotent")
    if set(payload.keys()) != expected_keys:
        raise ValueError(f"call.ended keys mismatch: {sorted(payload.keys())}")
    if payload["event"] != "call.ended":
        raise ValueError(f"expected call.ended, got {payload['event']!r}")
    if (
        payload["call_id"] != expected_call
        or payload["state"] != "disconnected"
        or payload["reason"] != expected_reason
    ):
        raise ValueError(f"call.ended mismatch: {payload!r}")
    if expected_code is not None and payload.get("code") != expected_code:
        raise ValueError(f"call.ended code mismatch: {payload.get('code')!r}")
    if expected_idempotent is not None and payload.get("idempotent") is not expected_idempotent:
        raise ValueError(f"call.ended idempotent mismatch: {payload.get('idempotent')!r}")
    return payload


async def send_session_end_and_verify_close(ws: Any) -> None:
    """Send session.end and assert the server actually closes with RFC 6455 1000."""
    await ws.send('{"event":"session.end"}')
    try:
        unexpected = await asyncio.wait_for(ws.recv(), timeout=3.0)
    except ConnectionClosed as cc:
        code = cc.rcvd.code if cc.rcvd else None
        if code != 1000:
            raise ValueError(f"session.end closed with code={code}, expected 1000") from cc
        return
    raise ValueError(f"session.end returned unexpected frame instead of close 1000: {unexpected!r}")


def _check_clean_internal(
    inv: dict[str, Any] | None,
    expected_limits: tuple[int, int, int, int],
    label: str,
    *,
    check_managed_zero: bool = True,
) -> list[str]:
    if inv is None:
        return [f"{label}: missing internal inventory"]
    max_http, max_hs, max_auth, max_td = expected_limits
    errs: list[str] = []
    for k in (
        "active_calls",
        "active_leases",
        "active_ws_tasks",
        "in_flight_auth_ops",
        "in_flight_teardown_ops",
    ):
        if inv.get(k) != 0:
            errs.append(f"{label}: {k}={inv.get(k)} != 0")
    if check_managed_zero and "managed_supervisors" in inv and inv.get("managed_supervisors") != 0:
        errs.append(f"{label}: managed_supervisors={inv.get('managed_supervisors')} != 0")
    if inv.get("available_http_permits") != max_http:
        errs.append(
            f"{label}: available_http_permits={inv.get('available_http_permits')} != {max_http}"
        )
    if inv.get("available_handshake_permits") != max_hs:
        errs.append(
            f"{label}: available_handshake_permits={inv.get('available_handshake_permits')} != {max_hs}"
        )
    if inv.get("available_auth_permits") != max_auth:
        errs.append(
            f"{label}: available_auth_permits={inv.get('available_auth_permits')} != {max_auth}"
        )
    if inv.get("available_teardown_permits") != max_td:
        errs.append(
            f"{label}: available_teardown_permits={inv.get('available_teardown_permits')} != {max_td}"
        )
    return errs


def _check_clean_shutdown(
    shut: dict[str, Any] | None, expected_limits: tuple[int, int, int, int], label: str
) -> list[str]:
    if not isinstance(shut, dict):
        return [f"{label}: missing shutdown metrics"]
    errs = _check_clean_internal(shut, expected_limits, label, check_managed_zero=False)
    if (
        "managed_supervisors" in shut
        and "initial_connections" in shut
        and shut.get("managed_supervisors") != shut.get("initial_connections")
    ):
        errs.append(
            f"{label}: managed_supervisors={shut.get('managed_supervisors')} != "
            f"initial_connections={shut.get('initial_connections')}"
        )
    if "retired_supervisors" in shut or "lifetime_admissions" in shut:
        retired = shut.get("retired_supervisors")
        initial = shut.get("initial_connections")
        lifetime = shut.get("lifetime_admissions")
        if (
            not isinstance(retired, int)
            or isinstance(retired, bool)
            or not isinstance(initial, int)
            or isinstance(initial, bool)
            or not isinstance(lifetime, int)
            or isinstance(lifetime, bool)
        ):
            errs.append(
                f"{label}: conservation metrics unavailable/non-integer "
                f"(retired={retired!r}, initial={initial!r}, lifetime={lifetime!r})"
            )
        elif retired + initial != lifetime:
            errs.append(
                f"{label}: conservation violation retired_supervisors({retired}) + "
                f"initial_connections({initial}) != lifetime_admissions({lifetime})"
            )
    if shut.get("status") != "clean":
        errs.append(f"{label}: status={shut.get('status')!r} != 'clean'")
    if shut.get("unresolved_connections") != 0:
        errs.append(f"{label}: unresolved_connections={shut.get('unresolved_connections')} != 0")
    if shut.get("http_unreconciled") != 0:
        errs.append(f"{label}: http_unreconciled={shut.get('http_unreconciled')} != 0")
    if shut.get("exit_code") != 0:
        errs.append(f"{label}: exit_code={shut.get('exit_code')} != 0")
    return errs


def evaluate_qualification_status(
    report: dict[str, Any], *, expected_limits: tuple[int, int, int, int] = (128, 64, 64, 64)
) -> tuple[str, list[str]]:
    """Evaluate report invariants strictly. Returns (QUALIFIED|PARTIALLY_QUALIFIED|FAILED, reasons)."""
    failures: list[str] = []
    partial_reasons: list[str] = []

    rb = report.get("resource_bounds")
    if isinstance(rb, dict) and "rust" in rb:
        rust_rb = rb["rust"]
        for lvl in rust_rb.get("levels", []):
            n = lvl.get("concurrency")
            failures.extend(
                _check_clean_internal(
                    lvl.get("post_cleanup_internal"), expected_limits, f"rb(N={n})"
                )
            )
            if n == 64 and lvl.get("saturation_65th_rejected") is not True:
                failures.append("rb(N=64): saturation_65th_rejected was not True")
        failures.extend(
            _check_clean_shutdown(rust_rb.get("shutdown"), expected_limits, "rb.shutdown")
        )
    if isinstance(rb, dict) and "python" in rb:
        py_rb = rb["python"]
        for lvl in py_rb.get("levels", []):
            if lvl.get("concurrency") == 64 and lvl.get("saturation_65th_rejected") is not True:
                failures.append("rb.python(N=64): saturation_65th_rejected was not True")
        py_shut = py_rb.get("shutdown")
        if isinstance(py_shut, dict) and py_shut.get("exit_code") != 0:
            failures.append(f"rb.python.shutdown: exit_code={py_shut.get('exit_code')} != 0")

    perf = report.get("performance")
    if isinstance(perf, dict):
        for target_key, target_data in perf.items():
            for rep in target_data.get("repetitions", []):
                if rep.get("errors", 0) != 0:
                    failures.append(
                        f"perf.{target_key}.rep{rep.get('repetition')}: errors={rep.get('errors')}"
                    )
                if target_key.startswith("rust"):
                    failures.extend(
                        _check_clean_shutdown(
                            rep.get("shutdown_under_8_active"),
                            expected_limits,
                            f"perf.{target_key}.rep{rep.get('repetition')}.shutdown",
                        )
                    )

    ss = report.get("stress_and_soak")
    if isinstance(ss, dict):
        lc = ss.get("lifecycle_stress")
        if isinstance(lc, dict):
            if lc.get("failed_cycles", 0) != 0:
                failures.append(f"lifecycle_stress: failed_cycles={lc.get('failed_cycles')}")
            if lc.get("completed_cycles", 0) < lc.get("target_cycles", 1000):
                failures.append(
                    f"lifecycle_stress: completed={lc.get('completed_cycles')} < target={lc.get('target_cycles')}"
                )
            failures.extend(
                _check_clean_internal(
                    lc.get("post_cycles_internal"), expected_limits, "lifecycle_stress"
                )
            )
        sr = ss.get("slow_reader_writer")
        if isinstance(sr, dict) and not sr.get("passed", False):
            failures.append(f"slow_reader_writer: failed ({sr})")
        sk = ss.get("bounded_soak")
        if isinstance(sk, dict):
            if sk.get("unexpected_errors", 0) != 0:
                failures.append(f"soak: unexpected_errors={sk.get('unexpected_errors')}")
            if (
                "attempted_operations" in sk
                and "accounted_operations" in sk
                and sk.get("attempted_operations") != sk.get("accounted_operations")
            ):
                failures.append(
                    f"soak: attempted={sk.get('attempted_operations')} != "
                    f"accounted={sk.get('accounted_operations')}"
                )
            failures.extend(
                _check_clean_internal(sk.get("post_soak_internal"), expected_limits, "soak.post")
            )
            actual_s = float(sk.get("actual_completed_seconds", 0.0))
            target_s = float(sk.get("requested_target_minutes", 30)) * 60.0
            if actual_s < target_s - 1.0:
                partial_reasons.append(
                    f"soak duration {actual_s:.1f}s < required {target_s:.0f}s (30 minutes)"
                )
        if "shutdown" in ss:
            failures.extend(
                _check_clean_shutdown(ss.get("shutdown"), expected_limits, "stress.shutdown")
            )

    if failures:
        return "FAILED", failures
    if partial_reasons:
        return "PARTIALLY_QUALIFIED", partial_reasons
    return "QUALIFIED", []


# ---------------------------------------------------------------------------
# Cross-platform Process Resource Sampling (Zero External Dependencies)
# ---------------------------------------------------------------------------


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("PageFaultCount", ctypes.c_uint32),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


class _FileTime(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


class _ProcessEntry32(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_uint32),
        ("cntUsage", ctypes.c_uint32),
        ("th32ProcessID", ctypes.c_uint32),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", ctypes.c_uint32),
        ("cntThreads", ctypes.c_uint32),
        ("th32ParentProcessID", ctypes.c_uint32),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", ctypes.c_uint32),
        ("szExeFile", ctypes.c_char * 260),
    ]


def _win32_thread_count(pid: int, kernel32: Any) -> int | None:
    TH32CS_SNAPPROCESS = 0x00000002
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap in (0, -1, ctypes.c_void_p(-1).value):
        return None
    try:
        entry = _ProcessEntry32()
        entry.dwSize = ctypes.sizeof(_ProcessEntry32)
        if kernel32.Process32First(snap, ctypes.byref(entry)):
            while True:
                if entry.th32ProcessID == pid:
                    return int(entry.cntThreads)
                if not kernel32.Process32Next(snap, ctypes.byref(entry)):
                    break
        return None
    finally:
        kernel32.CloseHandle(snap)


def sample_process_resources(pid: int) -> dict[str, Any]:
    """Sample RSS, peak RSS, CPU time, thread count, and handle/FD count for a running PID."""
    windll: Any = getattr(ctypes, "windll", None)
    if sys.platform == "win32" and windll is not None:
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        PROCESS_VM_READ = 0x0010
        kernel32 = windll.kernel32
        psapi = windll.psapi
        handle = kernel32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid
        )
        if not handle:
            return {"error": "open_process_failed"}
        try:
            pmc = _ProcessMemoryCounters()
            pmc.cb = ctypes.sizeof(_ProcessMemoryCounters)
            rss_mb: float | None = None
            peak_rss_mb: float | None = None
            if psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
                rss_mb = round(pmc.WorkingSetSize / (1024 * 1024), 3)
                peak_rss_mb = round(pmc.PeakWorkingSetSize / (1024 * 1024), 3)

            c_time, e_time, k_time, u_time = _FileTime(), _FileTime(), _FileTime(), _FileTime()
            cpu_s: float | None = None
            if kernel32.GetProcessTimes(
                handle,
                ctypes.byref(c_time),
                ctypes.byref(e_time),
                ctypes.byref(k_time),
                ctypes.byref(u_time),
            ):
                k_val = (k_time.dwHighDateTime << 32) | k_time.dwLowDateTime
                u_val = (u_time.dwHighDateTime << 32) | u_time.dwLowDateTime
                cpu_s = round((k_val + u_val) / 10_000_000.0, 4)

            handles = ctypes.c_uint32(0)
            handle_count: int | None = None
            if kernel32.GetProcessHandleCount(handle, ctypes.byref(handles)):
                handle_count = int(handles.value)

            return {
                "pid": pid,
                "rss_mb": rss_mb,
                "peak_rss_mb": peak_rss_mb,
                "cpu_seconds": cpu_s,
                "threads": _win32_thread_count(pid, kernel32),
                "handles_or_fds": handle_count,
            }
        finally:
            kernel32.CloseHandle(handle)

    status_path = Path(f"/proc/{pid}/status")
    rss_mb = None
    peak_rss_mb = None
    threads: int | None = None
    if status_path.exists():
        for line in status_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                rss_mb = round(int(line.split()[1]) / 1024.0, 3)
            elif line.startswith("VmHWM:"):
                peak_rss_mb = round(int(line.split()[1]) / 1024.0, 3)
            elif line.startswith("Threads:"):
                threads = int(line.split()[1])
    fd_dir = Path(f"/proc/{pid}/fd")
    fds: int | None = len(list(fd_dir.iterdir())) if fd_dir.exists() else None
    return {
        "pid": pid,
        "rss_mb": rss_mb,
        "peak_rss_mb": peak_rss_mb,
        "cpu_seconds": None,
        "threads": threads,
        "handles_or_fds": fds,
    }


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return round(sorted_vals[idx], 3)


def summarize_ms(samples_ms: list[float], elapsed_s: float | None = None) -> dict[str, Any]:
    ordered = sorted(samples_ms)
    out: dict[str, Any] = {
        "samples": len(ordered),
        "p50_ms": _percentile(ordered, 50.0),
        "p95_ms": _percentile(ordered, 95.0),
        "p99_ms": _percentile(ordered, 99.0),
        "max_ms": round(ordered[-1], 3) if ordered else 0.0,
    }
    if elapsed_s is not None and elapsed_s > 0:
        out["elapsed_s"] = round(elapsed_s, 4)
        out["ops_per_s"] = round(len(ordered) / elapsed_s, 2)
    return out


# ---------------------------------------------------------------------------
# Server Process Helpers
# ---------------------------------------------------------------------------


def _find_rust_release_binary() -> Path:
    suffix = ".exe" if os.name == "nt" else ""
    release_bin = REPO_ROOT / "target" / "release" / "examples" / f"gw2_2d_qual_server{suffix}"
    if not release_bin.exists():
        raise FileNotFoundError(
            f"Release binary not found at {release_bin}. Run: "
            "cargo build --release --example gw2_2d_qual_server --locked"
        )
    return release_bin


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def start_python_server(
    port: int, *, max_conns: int = 64, max_per_tenant: int = 64
) -> tuple[subprocess.Popen[str], int]:
    code = f"""
import asyncio, os, sys, threading, uvicorn
from kaiwen_gateway.core.config import CoreConfig
from kaiwen_gateway.server.app import create_gateway_app
from kaiwen_gateway.transports.synthetic.auth import SyntheticAuthBridge
from kaiwen_gateway.transports.synthetic.tokens import SyntheticTokenVerifier

verifier = SyntheticTokenVerifier(
    {QUAL_SECRET!r},
    enable_replay_protection=True,
    max_replay_entries=500_000,
)
bridge = SyntheticAuthBridge(verifier=verifier, enforce_call_exclusivity=True)
cfg = CoreConfig(
    instance_name="gw22d-py-bench",
    max_concurrent_connections={max_conns},
    max_connections_per_tenant={max_per_tenant},
    ingress_mode="synthetic",
)
app = create_gateway_app(config=cfg, synthetic_auth_bridge=bridge)
config = uvicorn.Config(app, host="127.0.0.1", port={port}, log_level="error", ws="websockets")
server = uvicorn.Server(config)

def _watch_stdin():
    for line in sys.stdin:
        if line.strip() == "SHUTDOWN":
            server.should_exit = True
            break

threading.Thread(target=_watch_stdin, daemon=True).start()
print(f"PY_PID {{os.getpid()}}", flush=True)
asyncio.run(server.serve())
"""
    proc = subprocess.Popen(
        [sys.executable, "-c", code],
        cwd=str(REPO_ROOT),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if line.startswith("PY_PID "):
            return proc, int(line.strip().split(" ", 1)[1])
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"Python server exited early: {err}")
    raise TimeoutError("Python server did not print PY_PID")


def start_rust_server(
    *,
    max_conns: int = 64,
    max_per_tenant: int = 64,
    max_http: int = 128,
    max_handshakes: int = 64,
    max_auth: int = 64,
    replay_cap: int = 500_000,
    idle_timeout_ms: int = 30_000,
    worker_threads: int = 2,
    drain_grace_ms: int = 500,
) -> tuple[subprocess.Popen[str], str]:
    binary = _find_rust_release_binary()
    env = os.environ.copy()
    env.update(
        {
            "KAIWEN_QUAL_SECRET": QUAL_SECRET,
            "KAIWEN_QUAL_MAX_CONNECTIONS": str(max_conns),
            "KAIWEN_QUAL_MAX_PER_TENANT": str(max_per_tenant),
            "KAIWEN_QUAL_MAX_HTTP": str(max_http),
            "KAIWEN_QUAL_MAX_HANDSHAKES": str(max_handshakes),
            "KAIWEN_QUAL_MAX_AUTH": str(max_auth),
            "KAIWEN_QUAL_REPLAY_CAP": str(replay_cap),
            "KAIWEN_QUAL_IDLE_TIMEOUT_MS": str(idle_timeout_ms),
            "KAIWEN_QUAL_WORKER_THREADS": str(worker_threads),
            "KAIWEN_QUAL_DRAIN_GRACE_MS": str(drain_grace_ms),
        }
    )
    proc = subprocess.Popen(
        [str(binary)],
        cwd=str(REPO_ROOT),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    assert proc.stdout is not None
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if line.startswith("LISTENING "):
            return proc, line.strip().split(" ", 1)[1]
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"Rust server exited early: {err}")
    raise TimeoutError("Rust server did not print LISTENING")


def query_rust_metrics(proc: subprocess.Popen[str]) -> dict[str, Any]:
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write("METRICS\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    if line.startswith("METRICS "):
        parsed: dict[str, Any] = json.loads(line.strip().split(" ", 1)[1])
        return parsed
    return {"raw": line.strip()}


def stop_rust_server(proc: subprocess.Popen[str]) -> dict[str, Any]:
    t0 = time.perf_counter()
    assert proc.stdin is not None and proc.stdout is not None
    try:
        proc.stdin.write("SHUTDOWN\n")
        proc.stdin.flush()
    except OSError:
        pass
    shut_metrics: dict[str, Any] = {}
    while True:
        line = proc.stdout.readline()
        if not line:
            break
        if line.startswith("SHUTDOWN_METRICS "):
            shut_metrics = json.loads(line.strip().split(" ", 1)[1])
            break
    try:
        rc = proc.wait(timeout=8.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = -1
    shut_metrics["process_exit_wall_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
    shut_metrics["exit_code"] = rc
    return shut_metrics


def stop_python_server(proc: subprocess.Popen[str]) -> dict[str, Any]:
    t0 = time.perf_counter()
    if proc.stdin and not proc.stdin.closed:
        try:
            proc.stdin.write("SHUTDOWN\n")
            proc.stdin.flush()
        except OSError:
            pass
    try:
        rc = proc.wait(timeout=8.0)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            rc = proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = -1
    return {
        "process_exit_wall_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        "exit_code": rc,
    }


async def wait_http_ready(addr: str, timeout_s: float = 10.0) -> None:
    host, port_s = addr.rsplit(":", 1)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            reader, writer = await asyncio.open_connection(host, int(port_s))
            writer.write(
                f"GET /ready HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n".encode()
            )
            await writer.drain()
            data = await asyncio.wait_for(reader.read(4096), timeout=1.0)
            writer.close()
            await writer.wait_closed()
            if b"200 OK" in data:
                return
        except OSError:
            pass
        await asyncio.sleep(0.05)
    raise TimeoutError(f"Server at {addr} not ready")


# ---------------------------------------------------------------------------
# §7 Resource-Bound Qualification (1, 8, 16, 32, 64 Simultaneous Sessions)
# ---------------------------------------------------------------------------


async def run_resource_bounds(target: str, *, rust_workers: int = 2) -> dict[str, Any]:
    levels = [1, 8, 16, 32, 64]
    issuer = SyntheticTokenVerifier(QUAL_SECRET, enable_replay_protection=False)

    if target == "rust":
        proc, addr = start_rust_server(
            max_conns=64,
            max_per_tenant=64,
            max_http=128,
            max_handshakes=64,
            max_auth=64,
            worker_threads=rust_workers,
        )
        target_pid = proc.pid
    else:
        port = _pick_free_port()
        addr = f"127.0.0.1:{port}"
        proc, target_pid = start_python_server(port, max_conns=64, max_per_tenant=64)

    try:
        await wait_http_ready(addr)
        baseline_os = sample_process_resources(target_pid)
        baseline_internal = query_rust_metrics(proc) if target == "rust" else None

        level_results: list[dict[str, Any]] = []
        uri = f"ws://{addr}/ws/synthetic/v1"
        seq_id = 0

        for n in levels:
            sockets: list[Any] = []
            for i in range(n):
                seq_id += 1
                tenant = f"t-res-{i % 4}"
                call_id = f"c-res-{seq_id}"
                tok = issuer.issue_token(
                    provider_id="synthetic",
                    tenant_id=tenant,
                    call_id=call_id,
                    allowed_scopes=["voice.stream"],
                )
                ws = await websockets.connect(
                    uri, additional_headers={"Authorization": f"Bearer {tok}"}, open_timeout=5.0
                )
                validate_session_ready(
                    json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                    expected_tenant=tenant,
                    expected_call=call_id,
                )
                await ws.send('{"event":"call.start"}')
                validate_call_started(
                    json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                    expected_call=call_id,
                )
                sockets.append(ws)

            steady_os = sample_process_resources(target_pid)
            steady_internal = query_rust_metrics(proc) if target == "rust" else None

            saturation_rejected = None
            if n == 64:
                seq_id += 1
                tok_extra = issuer.issue_token(
                    provider_id="synthetic",
                    tenant_id="t-res-overflow",
                    call_id=f"c-res-{seq_id}",
                    allowed_scopes=["voice.stream"],
                )
                try:
                    async with websockets.connect(
                        uri,
                        additional_headers={"Authorization": f"Bearer {tok_extra}"},
                        open_timeout=3.0,
                    ):
                        saturation_rejected = False
                except Exception as exc:
                    status_code = getattr(getattr(exc, "response", None), "status_code", None)
                    saturation_rejected = status_code in (403, 503)

            for ws in sockets:
                await send_session_end_and_verify_close(ws)
            await asyncio.sleep(0.25)

            post_os = sample_process_resources(target_pid)
            post_internal = query_rust_metrics(proc) if target == "rust" else None

            level_results.append(
                {
                    "concurrency": n,
                    "steady_os": steady_os,
                    "steady_internal": steady_internal,
                    "post_cleanup_os": post_os,
                    "post_cleanup_internal": post_internal,
                    "saturation_65th_rejected": saturation_rejected,
                }
            )

        shutdown_info = stop_rust_server(proc) if target == "rust" else stop_python_server(proc)
        return {
            "target": target,
            "server_pid": target_pid,
            "baseline_os": baseline_os,
            "baseline_internal": baseline_internal,
            "levels": level_results,
            "shutdown": shutdown_info,
        }
    except Exception:
        proc.kill()
        raise


# ---------------------------------------------------------------------------
# §8 Performance Benchmarks (3 Repetitions, Strict Response Validation)
# ---------------------------------------------------------------------------


async def run_perf_target(
    target: str, *, repetitions: int = 3, rust_workers: int = 2
) -> dict[str, Any]:
    issuer = SyntheticTokenVerifier(QUAL_SECRET, enable_replay_protection=False)
    rep_results: list[dict[str, Any]] = []

    for rep in range(repetitions):
        if target == "rust":
            proc, addr = start_rust_server(
                max_conns=64,
                max_per_tenant=64,
                max_http=128,
                max_handshakes=64,
                max_auth=64,
                worker_threads=rust_workers,
            )
            target_pid = proc.pid
        else:
            port = _pick_free_port()
            addr = f"127.0.0.1:{port}"
            proc, target_pid = start_python_server(port, max_conns=64, max_per_tenant=64)

        try:
            await wait_http_ready(addr)
            uri = f"ws://{addr}/ws/synthetic/v1"
            idle_os = sample_process_resources(target_pid)

            # Warm-up (10 strictly validated lifecycles).
            for w in range(10):
                w_call = f"c-warm-{rep}-{w}"
                tok = issuer.issue_token(
                    provider_id="synthetic",
                    tenant_id="t-warm",
                    call_id=w_call,
                    allowed_scopes=["voice.stream"],
                )
                async with websockets.connect(
                    uri, additional_headers={"Authorization": f"Bearer {tok}"}, open_timeout=5.0
                ) as ws:
                    validate_session_ready(
                        json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                        expected_tenant="t-warm",
                        expected_call=w_call,
                    )
                    await ws.send('{"event":"session.ping","seq":1}')
                    validate_session_pong(
                        json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)), expected_seq=1
                    )
                    await send_session_end_and_verify_close(ws)

            # 1. Connection establishment + call.start/call.end RTT (50 strictly validated cycles).
            connect_ready_ms: list[float] = []
            call_start_ms: list[float] = []
            call_end_ms: list[float] = []
            errors = 0
            t_conn_start = time.perf_counter()
            for i in range(50):
                tenant = f"t-perf-{i % 4}"
                call_id = f"c-perf-{rep}-{i}"
                tok = issuer.issue_token(
                    provider_id="synthetic",
                    tenant_id=tenant,
                    call_id=call_id,
                    allowed_scopes=["voice.stream"],
                )
                t0 = time.perf_counter()
                try:
                    async with websockets.connect(
                        uri, additional_headers={"Authorization": f"Bearer {tok}"}, open_timeout=5.0
                    ) as ws:
                        ready_raw = await asyncio.wait_for(ws.recv(), timeout=3.0)
                        connect_ready_ms.append((time.perf_counter() - t0) * 1000.0)
                        validate_session_ready(
                            json.loads(ready_raw), expected_tenant=tenant, expected_call=call_id
                        )

                        ts = time.perf_counter()
                        await ws.send('{"event":"call.start","stream_id":"st-bench"}')
                        started_raw = await asyncio.wait_for(ws.recv(), timeout=3.0)
                        call_start_ms.append((time.perf_counter() - ts) * 1000.0)
                        validate_call_started(
                            json.loads(started_raw),
                            expected_call=call_id,
                            expected_stream_id="st-bench",
                        )

                        te = time.perf_counter()
                        await ws.send('{"event":"call.end","reason":"bench_done","code":200}')
                        ended_raw = await asyncio.wait_for(ws.recv(), timeout=3.0)
                        call_end_ms.append((time.perf_counter() - te) * 1000.0)
                        validate_call_ended(
                            json.loads(ended_raw),
                            expected_call=call_id,
                            expected_reason="bench_done",
                            expected_code=200,
                        )

                        await send_session_end_and_verify_close(ws)
                except Exception:
                    errors += 1
            conn_elapsed = time.perf_counter() - t_conn_start

            # 2. Sequential session.ping / session.pong RTT (300 strictly validated pings).
            ping_ms: list[float] = []
            ping_call = f"c-ping-{rep}"
            tok_ping = issuer.issue_token(
                provider_id="synthetic",
                tenant_id="t-ping",
                call_id=ping_call,
                allowed_scopes=["voice.stream"],
            )
            t_ping_start = time.perf_counter()
            async with websockets.connect(
                uri, additional_headers={"Authorization": f"Bearer {tok_ping}"}, open_timeout=5.0
            ) as ws_p:
                validate_session_ready(
                    json.loads(await asyncio.wait_for(ws_p.recv(), timeout=3.0)),
                    expected_tenant="t-ping",
                    expected_call=ping_call,
                )
                for seq in range(300):
                    tp = time.perf_counter()
                    await ws_p.send(f'{{"event":"session.ping","seq":{seq}}}')
                    pong_raw = await asyncio.wait_for(ws_p.recv(), timeout=3.0)
                    ping_ms.append((time.perf_counter() - tp) * 1000.0)
                    validate_session_pong(json.loads(pong_raw), expected_seq=seq)
                await send_session_end_and_verify_close(ws_p)
            ping_elapsed = time.perf_counter() - t_ping_start

            # 3. Shutdown under 8 active calls.
            active_ws: list[Any] = []
            for k in range(8):
                sh_tenant = f"t-sh-{k % 4}"
                sh_call = f"c-sh-{rep}-{k}"
                tok_s = issuer.issue_token(
                    provider_id="synthetic",
                    tenant_id=sh_tenant,
                    call_id=sh_call,
                    allowed_scopes=["voice.stream"],
                )
                ws_s = await websockets.connect(
                    uri, additional_headers={"Authorization": f"Bearer {tok_s}"}, open_timeout=5.0
                )
                validate_session_ready(
                    json.loads(await asyncio.wait_for(ws_s.recv(), timeout=3.0)),
                    expected_tenant=sh_tenant,
                    expected_call=sh_call,
                )
                await ws_s.send('{"event":"call.start"}')
                validate_call_started(
                    json.loads(await asyncio.wait_for(ws_s.recv(), timeout=3.0)),
                    expected_call=sh_call,
                )
                active_ws.append(ws_s)

            active_os = sample_process_resources(target_pid)
            shutdown_info = stop_rust_server(proc) if target == "rust" else stop_python_server(proc)
            for ws_s in active_ws:
                try:
                    await ws_s.close()
                except Exception:
                    pass

            rep_results.append(
                {
                    "repetition": rep + 1,
                    "server_pid": target_pid,
                    "idle_os": idle_os,
                    "active_8_os": active_os,
                    "connect_to_ready": summarize_ms(connect_ready_ms, conn_elapsed),
                    "call_start_rtt": summarize_ms(call_start_ms),
                    "call_end_rtt": summarize_ms(call_end_ms),
                    "ping_pong_rtt": summarize_ms(ping_ms, ping_elapsed),
                    "errors": errors,
                    "shutdown_under_8_active": shutdown_info,
                }
            )
        except Exception:
            proc.kill()
            raise

    return {
        "target": target,
        "worker_threads": rust_workers if target == "rust" else 1,
        "repetitions": rep_results,
    }


# ---------------------------------------------------------------------------
# §9 Stress (1,000 Cycles + Slow Reader/Writer) & Full Continuous Soak (10s Telemetry)
# ---------------------------------------------------------------------------


async def run_slow_reader_writer_scenario(
    uri: str, issuer: SyntheticTokenVerifier
) -> dict[str, Any]:
    """Exercise a slow-writing (fragmented delayed) and slow-reading client alongside normal traffic."""
    # Slow writer: split valid JSON across 2 fragments with 150ms delay -> server reassembles & responds.
    sw_tok = issuer.issue_token(
        provider_id="synthetic",
        tenant_id="t-slow",
        call_id="c-slow-writer",
        allowed_scopes=["voice.stream"],
    )
    async with websockets.connect(
        uri, additional_headers={"Authorization": f"Bearer {sw_tok}"}, open_timeout=5.0
    ) as ws_w:
        validate_session_ready(
            json.loads(await asyncio.wait_for(ws_w.recv(), timeout=3.0)),
            expected_tenant="t-slow",
            expected_call="c-slow-writer",
        )

        async def _slow_chunks() -> Any:
            yield '{"event":"session.ping",'
            await asyncio.sleep(0.15)
            yield '"seq":77}'

        await ws_w.send(_slow_chunks())
        validate_session_pong(
            json.loads(await asyncio.wait_for(ws_w.recv(), timeout=3.0)), expected_seq=77
        )
        await send_session_end_and_verify_close(ws_w)

    # Slow reader: send 16 pipelined pings before draining responses after 150ms pause.
    sr_tok = issuer.issue_token(
        provider_id="synthetic",
        tenant_id="t-slow",
        call_id="c-slow-reader",
        allowed_scopes=["voice.stream"],
    )
    async with websockets.connect(
        uri, additional_headers={"Authorization": f"Bearer {sr_tok}"}, open_timeout=5.0
    ) as ws_r:
        validate_session_ready(
            json.loads(await asyncio.wait_for(ws_r.recv(), timeout=3.0)),
            expected_tenant="t-slow",
            expected_call="c-slow-reader",
        )
        for s in range(16):
            await ws_r.send(f'{{"event":"session.ping","seq":{s}}}')
        await asyncio.sleep(0.15)
        for s in range(16):
            validate_session_pong(
                json.loads(await asyncio.wait_for(ws_r.recv(), timeout=3.0)), expected_seq=s
            )
        await send_session_end_and_verify_close(ws_r)

    return {"passed": True, "slow_writer_ok": True, "slow_reader_16_pipelined_ok": True}


async def run_rust_stress_and_soak(
    *,
    run_stress: bool = True,
    run_soak: bool = True,
    lifecycle_cycles: int = 1000,
    soak_seconds: int = 1800,
    sample_interval_s: float = 10.0,
) -> dict[str, Any]:
    issuer = SyntheticTokenVerifier(QUAL_SECRET, enable_replay_protection=False)
    proc, addr = start_rust_server(
        max_conns=64,
        max_per_tenant=64,
        max_http=128,
        max_handshakes=64,
        max_auth=64,
        replay_cap=500_000,
        idle_timeout_ms=2_000,
    )
    try:
        await wait_http_ready(addr)
        uri = f"ws://{addr}/ws/synthetic/v1"
        start_os = sample_process_resources(proc.pid)
        out: dict[str, Any] = {"server_pid": proc.pid, "start_os": start_os}

        if run_stress:
            completed = 0
            failed = 0
            counter_lock = asyncio.Lock()
            next_id = 0
            t0 = time.perf_counter()

            async def lifecycle_worker() -> None:
                nonlocal completed, failed, next_id
                while True:
                    async with counter_lock:
                        if next_id >= lifecycle_cycles:
                            return
                        cid = next_id
                        next_id += 1
                    tenant = f"t-stress-{cid % 8}"
                    call_id = f"c-stress-{cid}"
                    tok = issuer.issue_token(
                        provider_id="synthetic",
                        tenant_id=tenant,
                        call_id=call_id,
                        allowed_scopes=["voice.stream"],
                    )
                    try:
                        async with websockets.connect(
                            uri,
                            additional_headers={"Authorization": f"Bearer {tok}"},
                            open_timeout=5.0,
                        ) as ws:
                            validate_session_ready(
                                json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                                expected_tenant=tenant,
                                expected_call=call_id,
                            )
                            await ws.send('{"event":"call.start"}')
                            validate_call_started(
                                json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                                expected_call=call_id,
                            )
                            await ws.send('{"event":"session.ping","seq":1}')
                            validate_session_pong(
                                json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                                expected_seq=1,
                            )
                            await ws.send('{"event":"call.end","reason":"stress_ok"}')
                            validate_call_ended(
                                json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                                expected_call=call_id,
                                expected_reason="stress_ok",
                            )
                            await send_session_end_and_verify_close(ws)
                        completed += 1
                    except Exception:
                        failed += 1

            await asyncio.gather(*(lifecycle_worker() for _ in range(16)))
            cycles_elapsed = time.perf_counter() - t0
            await asyncio.sleep(0.25)
            out["lifecycle_stress"] = {
                "target_cycles": lifecycle_cycles,
                "completed_cycles": completed,
                "failed_cycles": failed,
                "elapsed_s": round(cycles_elapsed, 3),
                "cycles_per_s": round(completed / cycles_elapsed, 2) if cycles_elapsed > 0 else 0.0,
                "post_cycles_internal": query_rust_metrics(proc),
                "post_cycles_os": sample_process_resources(proc.pid),
            }
            out["slow_reader_writer"] = await run_slow_reader_writer_scenario(uri, issuer)

        if run_soak:
            soak_attempted = 0
            soak_valid = 0
            soak_invalid_rejected = 0
            soak_abrupt = 0
            soak_idle_expired = 0
            soak_unexpected_errors = 0
            soak_id = 0
            soak_start = time.monotonic()
            soak_deadline = soak_start + soak_seconds
            time_series: list[dict[str, Any]] = []
            sampler_stop = asyncio.Event()

            async def periodic_sampler() -> None:
                prev_cpu = sample_process_resources(proc.pid).get("cpu_seconds")
                prev_t = time.monotonic()
                while not sampler_stop.is_set():
                    try:
                        await asyncio.wait_for(sampler_stop.wait(), timeout=sample_interval_s)
                        break
                    except TimeoutError:
                        pass
                    now_t = time.monotonic()
                    os_snap = sample_process_resources(proc.pid)
                    int_snap = query_rust_metrics(proc)
                    cur_cpu = os_snap.get("cpu_seconds")
                    cpu_pct: float | None = None
                    if isinstance(cur_cpu, (int, float)) and isinstance(prev_cpu, (int, float)):
                        dt = now_t - prev_t
                        if dt > 0:
                            cpu_pct = round(((cur_cpu - prev_cpu) / dt) * 100.0, 2)
                    prev_cpu = cur_cpu
                    prev_t = now_t
                    time_series.append(
                        {
                            "elapsed_s": round(now_t - soak_start, 1),
                            "rss_mb": os_snap.get("rss_mb"),
                            "peak_rss_mb": os_snap.get("peak_rss_mb"),
                            "cpu_pct": cpu_pct,
                            "threads": os_snap.get("threads"),
                            "handles_or_fds": os_snap.get("handles_or_fds"),
                            "active_leases": int_snap.get("active_leases"),
                            "active_calls": int_snap.get("active_calls"),
                            "active_ws_tasks": int_snap.get("active_ws_tasks"),
                            "managed_supervisors": int_snap.get("managed_supervisors"),
                            "lifetime_admissions": int_snap.get("lifetime_admissions"),
                            "retired_supervisors": int_snap.get("retired_supervisors"),
                            "unresolved_connections": int_snap.get("unresolved_connections"),
                            "in_flight_auth_ops": int_snap.get("in_flight_auth_ops"),
                            "in_flight_teardown_ops": int_snap.get("in_flight_teardown_ops"),
                            "available_http_permits": int_snap.get("available_http_permits"),
                            "available_teardown_permits": int_snap.get(
                                "available_teardown_permits"
                            ),
                        }
                    )

            async def soak_worker(worker_idx: int) -> None:
                nonlocal soak_attempted, soak_valid, soak_invalid_rejected, soak_abrupt
                nonlocal soak_idle_expired, soak_unexpected_errors, soak_id
                while time.monotonic() < soak_deadline:
                    soak_id += 1
                    cid = soak_id
                    soak_attempted += 1
                    tenant = f"t-soak-{worker_idx % 4}"
                    call_id = f"c-soak-{cid}"
                    tok = issuer.issue_token(
                        provider_id="synthetic",
                        tenant_id=tenant,
                        call_id=call_id,
                        allowed_scopes=["voice.stream"],
                        ttl_seconds=30.0,
                    )
                    mode = cid % 10
                    try:
                        if mode == 9 and (soak_deadline - time.monotonic()) > 3.5:
                            async with websockets.connect(
                                uri,
                                additional_headers={"Authorization": f"Bearer {tok}"},
                                open_timeout=5.0,
                            ) as ws:
                                validate_session_ready(
                                    json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                                    expected_tenant=tenant,
                                    expected_call=call_id,
                                )
                                try:
                                    _ = await asyncio.wait_for(ws.recv(), timeout=4.0)
                                    soak_unexpected_errors += 1
                                except ConnectionClosed as cc:
                                    if cc.rcvd and cc.rcvd.code == 1000:
                                        soak_idle_expired += 1
                                    else:
                                        soak_unexpected_errors += 1
                        elif mode == 8:
                            async with websockets.connect(
                                uri,
                                additional_headers={"Authorization": f"Bearer {tok}"},
                                open_timeout=5.0,
                            ) as ws:
                                validate_session_ready(
                                    json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                                    expected_tenant=tenant,
                                    expected_call=call_id,
                                )
                                await ws.send('{"event":"session.ping","seq":1,"seq":2}')
                                try:
                                    _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                                    soak_unexpected_errors += 1
                                except ConnectionClosed as cc:
                                    if cc.rcvd and cc.rcvd.code == 1007:
                                        soak_invalid_rejected += 1
                                    else:
                                        soak_unexpected_errors += 1
                        elif mode == 7:
                            ws = await websockets.connect(
                                uri,
                                additional_headers={"Authorization": f"Bearer {tok}"},
                                open_timeout=5.0,
                            )
                            validate_session_ready(
                                json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                                expected_tenant=tenant,
                                expected_call=call_id,
                            )
                            await ws.send('{"event":"call.start"}')
                            validate_call_started(
                                json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                                expected_call=call_id,
                            )
                            ws.transport.close()
                            soak_abrupt += 1
                        else:
                            async with websockets.connect(
                                uri,
                                additional_headers={"Authorization": f"Bearer {tok}"},
                                open_timeout=5.0,
                            ) as ws:
                                validate_session_ready(
                                    json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                                    expected_tenant=tenant,
                                    expected_call=call_id,
                                )
                                await ws.send('{"event":"call.start"}')
                                validate_call_started(
                                    json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                                    expected_call=call_id,
                                )
                                await ws.send('{"event":"session.ping","seq":42}')
                                validate_session_pong(
                                    json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                                    expected_seq=42,
                                )
                                await ws.send('{"event":"call.end"}')
                                validate_call_ended(
                                    json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                                    expected_call=call_id,
                                    expected_reason="caller_hangup",
                                )
                                await send_session_end_and_verify_close(ws)
                            soak_valid += 1
                    except Exception:
                        soak_unexpected_errors += 1
                    # Brief pacing so 8 workers stay bounded well under replay cache ceiling over 30m.
                    await asyncio.sleep(0.08)

            sampler_task = asyncio.create_task(periodic_sampler())
            await asyncio.gather(*(soak_worker(w) for w in range(8)))
            sampler_stop.set()
            await sampler_task
            actual_soak_s = round(time.monotonic() - soak_start, 2)
            await asyncio.sleep(0.5)

            accounted = (
                soak_valid
                + soak_invalid_rejected
                + soak_abrupt
                + soak_idle_expired
                + soak_unexpected_errors
            )
            out["bounded_soak"] = {
                "requested_target_minutes": 30,
                "actual_completed_seconds": actual_soak_s,
                "full_30m_soak_status": "completed" if actual_soak_s >= 1799.0 else "pending",
                "attempted_operations": soak_attempted,
                "accounted_operations": accounted,
                "valid_cycles": soak_valid,
                "invalid_rejected_1007": soak_invalid_rejected,
                "abrupt_disconnects": soak_abrupt,
                "idle_expired_1000": soak_idle_expired,
                "unexpected_errors": soak_unexpected_errors,
                "time_series_interval_s": sample_interval_s,
                "time_series_samples": len(time_series),
                "time_series": time_series,
                "post_soak_internal": query_rust_metrics(proc),
                "post_soak_os": sample_process_resources(proc.pid),
            }

        out["shutdown"] = stop_rust_server(proc)
        return out
    except Exception:
        proc.kill()
        raise


async def main_async(args: argparse.Namespace) -> dict[str, Any]:
    env_manifest = {
        "harness_revision": "gw2.2d-r2-bounded-retirement",
        "os": platform.platform(),
        "python_version": sys.version.split()[0],
        "cpu_logical_cores": os.cpu_count(),
        "websockets_version": str(getattr(websockets, "__version__", "unknown")),
        "rust_binary": str(_find_rust_release_binary()),
        "rust_build_profile": "release",
        "python_server": "uvicorn (single worker, ws=websockets)",
        "mode": args.mode,
    }
    report: dict[str, Any] = {"environment": env_manifest}

    if args.mode in ("all", "resources"):
        print(
            "[resources] Running Rust & Python resource-bound qualification (1, 8, 16, 32, 64)...",
            flush=True,
        )
        report["resource_bounds"] = {
            "rust": await run_resource_bounds("rust", rust_workers=2),
            "python": await run_resource_bounds("python"),
        }

    if args.mode in ("all", "perf"):
        print(
            f"[perf] Running Rust (2w & 1w) & Python (1w) performance ({args.repetitions} reps)...",
            flush=True,
        )
        report["performance"] = {
            "rust_2w": await run_perf_target("rust", repetitions=args.repetitions, rust_workers=2),
            "rust_1w": await run_perf_target("rust", repetitions=args.repetitions, rust_workers=1),
            "python_1w": await run_perf_target("python", repetitions=args.repetitions),
        }

    if args.mode in ("all", "stress", "soak"):
        run_stress = args.mode in ("all", "stress")
        run_soak = args.mode in ("all", "soak")
        print(
            f"[stress/soak] run_stress={run_stress} ({args.lifecycle_cycles} cycles), "
            f"run_soak={run_soak} ({args.soak_seconds}s)...",
            flush=True,
        )
        report["stress_and_soak"] = await run_rust_stress_and_soak(
            run_stress=run_stress,
            run_soak=run_soak,
            lifecycle_cycles=args.lifecycle_cycles,
            soak_seconds=args.soak_seconds,
            sample_interval_s=args.sample_interval,
        )

    qual_status, reasons = evaluate_qualification_status(report)
    report["qualification_status"] = qual_status
    report["qualification_notes"] = reasons

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="GW2.2-D R1 benchmark, resource, stress & soak harness"
    )
    parser.add_argument(
        "--mode",
        choices=("all", "resources", "perf", "stress", "soak"),
        default="all",
    )
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--lifecycle-cycles", type=int, default=1000)
    parser.add_argument("--soak-seconds", type=int, default=1800)
    parser.add_argument("--sample-interval", type=float, default=10.0)
    parser.add_argument("--output", type=str, default=str(DEFAULT_OUTPUT))
    args = parser.parse_args()

    report = asyncio.run(main_async(args))
    status = report["qualification_status"]
    print(f"QUALIFICATION_STATUS={status} notes={report['qualification_notes']}", flush=True)
    return 1 if status == "FAILED" else 0


if __name__ == "__main__":
    raise SystemExit(main())

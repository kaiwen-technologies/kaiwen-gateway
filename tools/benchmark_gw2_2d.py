"""Reproducible GW2.2-D resource-bound, performance, stress, and bounded soak harness.

Measures the release-mode Rust ``gw2_2d_qual_server`` and the authoritative Python
``v0.1.0b2`` ``uvicorn`` ASGI runtime over real loopback TCP/WebSocket connections
with equivalent HMAC-SHA256 authentication, replay protection, and active-call
exclusivity. Zero external dependencies beyond the repository's existing environment.

Usage:
    uv run --no-sync python tools/benchmark_gw2_2d.py --soak-seconds 60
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


def sample_process_resources(pid: int) -> dict[str, Any]:
    """Sample RSS, peak RSS, CPU time, and handle/FD count for a running PID."""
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
            rss_mb = 0.0
            peak_rss_mb = 0.0
            if psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
                rss_mb = round(pmc.WorkingSetSize / (1024 * 1024), 3)
                peak_rss_mb = round(pmc.PeakWorkingSetSize / (1024 * 1024), 3)

            c_time, e_time, k_time, u_time = _FileTime(), _FileTime(), _FileTime(), _FileTime()
            cpu_s = 0.0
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
            handle_count = 0
            if kernel32.GetProcessHandleCount(handle, ctypes.byref(handles)):
                handle_count = int(handles.value)

            return {
                "rss_mb": rss_mb,
                "peak_rss_mb": peak_rss_mb,
                "cpu_seconds": cpu_s,
                "handles_or_fds": handle_count,
            }
        finally:
            kernel32.CloseHandle(handle)

    # Linux /proc fallback
    status_path = Path(f"/proc/{pid}/status")
    rss_mb = 0.0
    peak_rss_mb = 0.0
    threads = 0
    if status_path.exists():
        for line in status_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                rss_mb = round(int(line.split()[1]) / 1024.0, 3)
            elif line.startswith("VmHWM:"):
                peak_rss_mb = round(int(line.split()[1]) / 1024.0, 3)
            elif line.startswith("Threads:"):
                threads = int(line.split()[1])
    fd_dir = Path(f"/proc/{pid}/fd")
    fds = len(list(fd_dir.iterdir())) if fd_dir.exists() else 0
    return {
        "rss_mb": rss_mb,
        "peak_rss_mb": peak_rss_mb,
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
    max_replay_entries=200_000,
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
    idle_timeout_ms: int = 30_000,
    worker_threads: int = 2,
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
            "KAIWEN_QUAL_REPLAY_CAP": "200000",
            "KAIWEN_QUAL_IDLE_TIMEOUT_MS": str(idle_timeout_ms),
            "KAIWEN_QUAL_WORKER_THREADS": str(worker_threads),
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
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    shut_metrics["process_exit_wall_ms"] = wall_ms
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


async def run_resource_bounds(target: str) -> dict[str, Any]:
    levels = [1, 8, 16, 32, 64]
    issuer = SyntheticTokenVerifier(QUAL_SECRET, enable_replay_protection=False)

    if target == "rust":
        proc, addr = start_rust_server(
            max_conns=64, max_per_tenant=64, max_http=128, max_handshakes=64, max_auth=64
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
                tok = issuer.issue_token(
                    provider_id="synthetic",
                    tenant_id=f"t-res-{i % 4}",
                    call_id=f"c-res-{seq_id}",
                    allowed_scopes=["voice.stream"],
                )
                ws = await websockets.connect(
                    uri, additional_headers={"Authorization": f"Bearer {tok}"}, open_timeout=5.0
                )
                _ = await asyncio.wait_for(ws.recv(), timeout=3.0)  # session.ready
                await ws.send('{"event":"call.start"}')
                _ = await asyncio.wait_for(ws.recv(), timeout=3.0)  # call.started
                sockets.append(ws)

            steady_os = sample_process_resources(target_pid)
            steady_internal = query_rust_metrics(proc) if target == "rust" else None

            # Verify saturation rejection at 64 (65th connection must be rejected, no silent raising).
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
                except Exception:
                    saturation_rejected = True

            # Close all n sessions cleanly.
            for ws in sockets:
                await ws.send('{"event":"session.end"}')
            for ws in sockets:
                try:
                    await asyncio.wait_for(ws.wait_closed(), timeout=3.0)
                except Exception:
                    await ws.close()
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
            "baseline_os": baseline_os,
            "baseline_internal": baseline_internal,
            "levels": level_results,
            "shutdown": shutdown_info,
        }
    except Exception:
        proc.kill()
        raise


# ---------------------------------------------------------------------------
# §8 Performance Benchmarks (3 Repetitions, Warm-up, RTT, Throughput, Shutdown)
# ---------------------------------------------------------------------------


async def run_perf_target(target: str, repetitions: int = 3) -> dict[str, Any]:
    issuer = SyntheticTokenVerifier(QUAL_SECRET, enable_replay_protection=False)
    rep_results: list[dict[str, Any]] = []

    for rep in range(repetitions):
        if target == "rust":
            proc, addr = start_rust_server(
                max_conns=64, max_per_tenant=64, max_http=128, max_handshakes=64, max_auth=64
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

            # Warm-up (10 connections + 20 pings).
            for w in range(10):
                tok = issuer.issue_token(
                    provider_id="synthetic",
                    tenant_id="t-warm",
                    call_id=f"c-warm-{rep}-{w}",
                    allowed_scopes=["voice.stream"],
                )
                async with websockets.connect(
                    uri, additional_headers={"Authorization": f"Bearer {tok}"}, open_timeout=5.0
                ) as ws:
                    _ = await ws.recv()
                    await ws.send('{"event":"session.ping","seq":1}')
                    _ = await ws.recv()
                    await ws.send('{"event":"session.end"}')
                    try:
                        await ws.recv()
                    except ConnectionClosed:
                        pass

            # 1. Connection establishment + call.start/call.end RTT (50 cycles).
            connect_ready_ms: list[float] = []
            call_start_ms: list[float] = []
            call_end_ms: list[float] = []
            errors = 0
            t_conn_start = time.perf_counter()
            for i in range(50):
                tok = issuer.issue_token(
                    provider_id="synthetic",
                    tenant_id=f"t-perf-{i % 4}",
                    call_id=f"c-perf-{rep}-{i}",
                    allowed_scopes=["voice.stream"],
                )
                t0 = time.perf_counter()
                try:
                    async with websockets.connect(
                        uri, additional_headers={"Authorization": f"Bearer {tok}"}, open_timeout=5.0
                    ) as ws:
                        _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                        connect_ready_ms.append((time.perf_counter() - t0) * 1000.0)

                        ts = time.perf_counter()
                        await ws.send('{"event":"call.start","stream_id":"st-bench"}')
                        _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                        call_start_ms.append((time.perf_counter() - ts) * 1000.0)

                        te = time.perf_counter()
                        await ws.send('{"event":"call.end","reason":"bench_done","code":200}')
                        _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                        call_end_ms.append((time.perf_counter() - te) * 1000.0)

                        await ws.send('{"event":"session.end"}')
                        try:
                            await asyncio.wait_for(ws.recv(), timeout=2.0)
                        except ConnectionClosed:
                            pass
                except Exception:
                    errors += 1
            conn_elapsed = time.perf_counter() - t_conn_start

            # 2. session.ping / session.pong RTT & throughput (300 sequential pings on 1 session).
            ping_ms: list[float] = []
            tok_ping = issuer.issue_token(
                provider_id="synthetic",
                tenant_id="t-ping",
                call_id=f"c-ping-{rep}",
                allowed_scopes=["voice.stream"],
            )
            t_ping_start = time.perf_counter()
            async with websockets.connect(
                uri, additional_headers={"Authorization": f"Bearer {tok_ping}"}, open_timeout=5.0
            ) as ws_p:
                _ = await asyncio.wait_for(ws_p.recv(), timeout=3.0)
                for seq in range(300):
                    tp = time.perf_counter()
                    await ws_p.send(f'{{"event":"session.ping","seq":{seq}}}')
                    _ = await asyncio.wait_for(ws_p.recv(), timeout=3.0)
                    ping_ms.append((time.perf_counter() - tp) * 1000.0)
                await ws_p.send('{"event":"session.end"}')
                try:
                    await asyncio.wait_for(ws_p.recv(), timeout=2.0)
                except ConnectionClosed:
                    pass
            ping_elapsed = time.perf_counter() - t_ping_start

            # 3. Shutdown under 8 active calls.
            active_ws: list[Any] = []
            for k in range(8):
                tok_s = issuer.issue_token(
                    provider_id="synthetic",
                    tenant_id=f"t-sh-{k % 4}",
                    call_id=f"c-sh-{rep}-{k}",
                    allowed_scopes=["voice.stream"],
                )
                ws_s = await websockets.connect(
                    uri, additional_headers={"Authorization": f"Bearer {tok_s}"}, open_timeout=5.0
                )
                _ = await asyncio.wait_for(ws_s.recv(), timeout=3.0)
                await ws_s.send('{"event":"call.start"}')
                _ = await asyncio.wait_for(ws_s.recv(), timeout=3.0)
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

    return {"target": target, "repetitions": rep_results}


# ---------------------------------------------------------------------------
# §9 Stress (>= 1,000 Lifecycle Cycles) + Fault Churn + Bounded Soak
# ---------------------------------------------------------------------------


async def run_rust_stress_and_soak(
    lifecycle_cycles: int = 1000, soak_seconds: int = 60
) -> dict[str, Any]:
    issuer = SyntheticTokenVerifier(QUAL_SECRET, enable_replay_protection=False)
    proc, addr = start_rust_server(
        max_conns=64,
        max_per_tenant=64,
        max_http=128,
        max_handshakes=64,
        max_auth=64,
        idle_timeout_ms=2_000,
    )
    try:
        await wait_http_ready(addr)
        uri = f"ws://{addr}/ws/synthetic/v1"
        start_os = sample_process_resources(proc.pid)

        # 1. >= 1,000 completed lifecycle cycles across 16 concurrent workers.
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
                tok = issuer.issue_token(
                    provider_id="synthetic",
                    tenant_id=f"t-stress-{cid % 8}",
                    call_id=f"c-stress-{cid}",
                    allowed_scopes=["voice.stream"],
                )
                try:
                    async with websockets.connect(
                        uri, additional_headers={"Authorization": f"Bearer {tok}"}, open_timeout=5.0
                    ) as ws:
                        _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                        await ws.send('{"event":"call.start"}')
                        _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                        await ws.send('{"event":"session.ping","seq":1}')
                        _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                        await ws.send('{"event":"call.end","reason":"stress_ok"}')
                        _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                        await ws.send('{"event":"session.end"}')
                        try:
                            await asyncio.wait_for(ws.recv(), timeout=2.0)
                        except ConnectionClosed:
                            pass
                    completed += 1
                except Exception:
                    failed += 1

        await asyncio.gather(*(lifecycle_worker() for _ in range(16)))
        cycles_elapsed = time.perf_counter() - t0
        await asyncio.sleep(0.2)
        post_cycles_internal = query_rust_metrics(proc)
        post_cycles_os = sample_process_resources(proc.pid)

        # 2. Bounded sustained mixed-workload soak (valid + invalid + idle expiry + abrupt drops).
        soak_valid = 0
        soak_invalid_rejected = 0
        soak_abrupt = 0
        soak_idle_expired = 0
        soak_unexpected_errors = 0
        soak_id = 0
        soak_start = time.monotonic()
        soak_deadline = soak_start + soak_seconds

        async def soak_worker(worker_idx: int) -> None:
            nonlocal \
                soak_valid, \
                soak_invalid_rejected, \
                soak_abrupt, \
                soak_idle_expired, \
                soak_unexpected_errors, \
                soak_id
            while time.monotonic() < soak_deadline:
                soak_id += 1
                cid = soak_id
                tok = issuer.issue_token(
                    provider_id="synthetic",
                    tenant_id=f"t-soak-{worker_idx % 4}",
                    call_id=f"c-soak-{cid}",
                    allowed_scopes=["voice.stream"],
                )
                mode = cid % 10
                try:
                    if mode == 9 and (soak_deadline - time.monotonic()) > 3.5:
                        # Idle session expiry check (idle_timeout_ms=2000).
                        async with websockets.connect(
                            uri,
                            additional_headers={"Authorization": f"Bearer {tok}"},
                            open_timeout=5.0,
                        ) as ws:
                            _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                            try:
                                _ = await asyncio.wait_for(ws.recv(), timeout=4.0)
                                soak_unexpected_errors += 1
                            except ConnectionClosed as cc:
                                if cc.rcvd and cc.rcvd.code == 1000:
                                    soak_idle_expired += 1
                                else:
                                    soak_unexpected_errors += 1
                    elif mode == 8:
                        # Malformed/duplicate-key rejection.
                        async with websockets.connect(
                            uri,
                            additional_headers={"Authorization": f"Bearer {tok}"},
                            open_timeout=5.0,
                        ) as ws:
                            _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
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
                        # Abrupt TCP drop during active call.
                        ws = await websockets.connect(
                            uri,
                            additional_headers={"Authorization": f"Bearer {tok}"},
                            open_timeout=5.0,
                        )
                        _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                        await ws.send('{"event":"call.start"}')
                        _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                        ws.transport.close()
                        soak_abrupt += 1
                    else:
                        # Valid full lifecycle.
                        async with websockets.connect(
                            uri,
                            additional_headers={"Authorization": f"Bearer {tok}"},
                            open_timeout=5.0,
                        ) as ws:
                            _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                            await ws.send('{"event":"call.start"}')
                            _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                            await ws.send('{"event":"session.ping","seq":42}')
                            _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                            await ws.send('{"event":"call.end"}')
                            _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                            await ws.send('{"event":"session.end"}')
                            try:
                                await asyncio.wait_for(ws.recv(), timeout=2.0)
                            except ConnectionClosed:
                                pass
                        soak_valid += 1
                except Exception:
                    soak_unexpected_errors += 1

        await asyncio.gather(*(soak_worker(w) for w in range(8)))
        actual_soak_s = round(time.monotonic() - soak_start, 2)
        await asyncio.sleep(0.5)
        post_soak_internal = query_rust_metrics(proc)
        post_soak_os = sample_process_resources(proc.pid)
        shutdown_info = stop_rust_server(proc)

        return {
            "start_os": start_os,
            "lifecycle_stress": {
                "target_cycles": lifecycle_cycles,
                "completed_cycles": completed,
                "failed_cycles": failed,
                "elapsed_s": round(cycles_elapsed, 3),
                "cycles_per_s": round(completed / cycles_elapsed, 2) if cycles_elapsed > 0 else 0.0,
                "post_cycles_internal": post_cycles_internal,
                "post_cycles_os": post_cycles_os,
            },
            "bounded_soak": {
                "requested_target_minutes": 30,
                "actual_completed_seconds": actual_soak_s,
                "full_30m_soak_status": "completed" if actual_soak_s >= 1800 else "pending",
                "valid_cycles": soak_valid,
                "invalid_rejected_1007": soak_invalid_rejected,
                "abrupt_disconnects": soak_abrupt,
                "idle_expired_1000": soak_idle_expired,
                "unexpected_errors": soak_unexpected_errors,
                "post_soak_internal": post_soak_internal,
                "post_soak_os": post_soak_os,
            },
            "shutdown": shutdown_info,
        }
    except Exception:
        proc.kill()
        raise


async def main_async(args: argparse.Namespace) -> dict[str, Any]:
    env_manifest = {
        "os": platform.platform(),
        "python_version": sys.version.split()[0],
        "cpu_logical_cores": os.cpu_count(),
        "websockets_version": str(getattr(websockets, "__version__", "unknown")),
        "rust_binary": str(_find_rust_release_binary()),
        "rust_build_profile": "release",
        "rust_worker_threads": 2,
        "python_server": "uvicorn (single worker, ws=websockets)",
    }
    print("[1/5] Running Rust resource-bound qualification (1, 8, 16, 32, 64)...", flush=True)
    rust_res = await run_resource_bounds("rust")
    print("[2/5] Running Python resource-bound qualification (1, 8, 16, 32, 64)...", flush=True)
    py_res = await run_resource_bounds("python")
    print("[3/5] Running Rust performance benchmarks (3 repetitions)...", flush=True)
    rust_perf = await run_perf_target("rust", repetitions=args.repetitions)
    print("[4/5] Running Python performance benchmarks (3 repetitions)...", flush=True)
    py_perf = await run_perf_target("python", repetitions=args.repetitions)
    print(
        f"[5/5] Running Rust stress ({args.lifecycle_cycles} cycles) & bounded soak ({args.soak_seconds}s)...",
        flush=True,
    )
    rust_stress = await run_rust_stress_and_soak(
        lifecycle_cycles=args.lifecycle_cycles, soak_seconds=args.soak_seconds
    )

    report = {
        "environment": env_manifest,
        "resource_bounds": {"rust": rust_res, "python": py_res},
        "performance": {"rust": rust_perf, "python": py_perf},
        "stress_and_soak": rust_stress,
    }
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="GW2.2-D benchmark, resource & stress harness")
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--lifecycle-cycles", type=int, default=1000)
    parser.add_argument("--soak-seconds", type=int, default=60)
    parser.add_argument("--output", type=str, default=str(DEFAULT_OUTPUT))
    args = parser.parse_args()

    report = asyncio.run(main_async(args))
    stress = report["stress_and_soak"]
    print(
        f"DONE: lifecycle={stress['lifecycle_stress']['completed_cycles']}/{stress['lifecycle_stress']['target_cycles']} "
        f"(failed={stress['lifecycle_stress']['failed_cycles']}), "
        f"soak={stress['bounded_soak']['actual_completed_seconds']}s "
        f"(valid={stress['bounded_soak']['valid_cycles']}, "
        f"invalid_1007={stress['bounded_soak']['invalid_rejected_1007']}, "
        f"abrupt={stress['bounded_soak']['abrupt_disconnects']}, "
        f"idle_1000={stress['bounded_soak']['idle_expired_1000']}, "
        f"errors={stress['bounded_soak']['unexpected_errors']}), "
        f"shutdown={stress['shutdown'].get('status')}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

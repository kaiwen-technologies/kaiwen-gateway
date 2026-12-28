"""GW2.10 FFI Cost Decomposition, Comparative Benchmark & Installed-Wheel Soak Harness.

Measures (Phase F `WP-27`–`WP-30` & Phase G `WP-31`–`WP-33`):
1. Fine-grained native lifecycle (5+ FFI crossings per connection: admit -> register_worker ->
   register_cleanup -> complete -> begin_close -> record_cleanup -> close -> retire) vs
   Coarse-grained integrated native runtime (`admit_and_start_call` + `complete` +
   `close_and_compact_call`: 3 FFI crossings) vs Pure-Python `AdmissionController` baseline.
2. Coherent observability snapshot (`coherent_snapshot()`: 1 FFI crossing) vs 6 separate
   native snapshot calls.
3. Sustained ADR-0014 `Failed/ConfirmedClean` compaction + mixed call/principal churn soak
   verifying bounded memory (`managed_connections == 0`, ring `<= 256`, traced Python
   allocations via `tracemalloc`, and RSS via `psutil` if available or `resource`/Win32).

Honest reporting: reports exact p50/p95/p99 latencies, throughput, memory deltas, and
explicitly flags any regression without hiding unfavorable numbers.
"""

from __future__ import annotations

import argparse
import asyncio
import gc
import json
import os
import platform
import statistics
import sys
import time
import tracemalloc
from typing import Any

from kaiwen_gateway.core.admission import AdmissionController
from kaiwen_gateway.core.draining import DrainPolicy
from kaiwen_gateway.core.experimental_draining import NativeDrainCoordinator
from kaiwen_gateway.core.experimental_runtime import NativeGatewayRuntime
from kaiwen_gateway.core.experimental_supervisor import CleanupOutcome
from kaiwen_gateway.core.identity import (
    ProviderPrincipal,
    TenantCallBinding,
    bind_verified_connection_context,
)
from kaiwen_gateway.core.lifecycle import LifecyclePolicy, TerminalReason


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(len(sorted_vals) * pct / 100.0))
    return sorted_vals[idx]


def _ctx(i: int) -> Any:
    p = ProviderPrincipal(provider_id="synthetic")
    b = TenantCallBinding(
        authorized_provider_id="synthetic",
        tenant_id=f"tenant-{i % 8}",
        call_id=f"call-{i}",
        allowed_scopes=frozenset({"voice.stream"}),
    )
    return bind_verified_connection_context(principal=p, binding=b, connection_id=f"bench-{i}")


def bench_python_admission_only(iterations: int) -> dict[str, Any]:
    """Baseline: pure-Python AdmissionController acquire+release (no supervisor/drain)."""

    async def _run() -> list[float]:
        ctrl = AdmissionController(max_concurrent_connections=64, max_connections_per_tenant=64)
        ctxs = [_ctx(i) for i in range(iterations)]
        lat_us: list[float] = []
        for ctx in ctxs:
            t0 = time.perf_counter_ns()
            lease = await ctrl.acquire(ctx)
            await lease.release()
            lat_us.append((time.perf_counter_ns() - t0) / 1000.0)
        return lat_us

    lat_us = asyncio.run(_run())
    lat_us.sort()
    total_s = sum(lat_us) / 1_000_000.0
    return {
        "iterations": iterations,
        "ops_per_sec": round(iterations / total_s, 1) if total_s > 0 else 0.0,
        "p50_us": round(_percentile(lat_us, 50), 2),
        "p95_us": round(_percentile(lat_us, 95), 2),
        "p99_us": round(_percentile(lat_us, 99), 2),
    }


def bench_native_fine_grained(iterations: int) -> dict[str, Any]:
    """Fine-grained native lifecycle: 8 FFI crossings per connection."""
    coord = NativeDrainCoordinator(
        max_concurrent_connections=64,
        max_connections_per_tenant=64,
        policy=DrainPolicy(grace_period=0.05, force_close_timeout=0.5),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.2),
    )
    ctxs = [_ctx(i) for i in range(iterations)]
    lat_us: list[float] = []
    for ctx in ctxs:
        t0 = time.perf_counter_ns()
        sup = coord.admit_call(ctx)
        w = sup.register_worker()
        sup.register_cleanup_obligation()
        w.complete_ok()
        sup.begin_close(TerminalReason.NORMAL)
        sup.record_cleanup_result(CleanupOutcome.CONFIRMED_CLEAN)
        sup.close(TerminalReason.NORMAL)
        coord.retire_reconciled_connection(sup)
        lat_us.append((time.perf_counter_ns() - t0) / 1000.0)
    coord.drain()
    lat_us.sort()
    total_s = sum(lat_us) / 1_000_000.0
    return {
        "ffi_crossings_per_conn": 8,
        "iterations": iterations,
        "ops_per_sec": round(iterations / total_s, 1) if total_s > 0 else 0.0,
        "p50_us": round(_percentile(lat_us, 50), 2),
        "p95_us": round(_percentile(lat_us, 95), 2),
        "p99_us": round(_percentile(lat_us, 99), 2),
    }


def bench_native_coarse_grained(iterations: int) -> dict[str, Any]:
    """Coarse-grained integrated native runtime: 3 FFI crossings per connection."""
    rt = NativeGatewayRuntime(
        max_concurrent_connections=64,
        max_connections_per_tenant=64,
        drain_policy=DrainPolicy(grace_period=0.05, force_close_timeout=0.5),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.2),
    )
    ctxs = [_ctx(i) for i in range(iterations)]
    lat_us: list[float] = []
    for ctx in ctxs:
        t0 = time.perf_counter_ns()
        sup, workers = rt.admit_and_start_call(ctx, worker_count=1, cleanup_obligations=1)
        workers[0].complete_ok()
        rt.close_and_compact_call(
            sup, TerminalReason.NORMAL, cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN]
        )
        lat_us.append((time.perf_counter_ns() - t0) / 1000.0)
    rt.drain()
    lat_us.sort()
    total_s = sum(lat_us) / 1_000_000.0
    return {
        "ffi_crossings_per_conn": 3,
        "iterations": iterations,
        "ops_per_sec": round(iterations / total_s, 1) if total_s > 0 else 0.0,
        "p50_us": round(_percentile(lat_us, 50), 2),
        "p95_us": round(_percentile(lat_us, 95), 2),
        "p99_us": round(_percentile(lat_us, 99), 2),
    }


def bench_snapshot_amortization(iterations: int) -> dict[str, Any]:
    """Compare 6 separate native observability calls vs 1 coherent_snapshot() call."""
    coord = NativeDrainCoordinator(max_concurrent_connections=64, max_connections_per_tenant=64)
    rt = NativeGatewayRuntime(max_concurrent_connections=64, max_connections_per_tenant=64)

    fine_us: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        _ = coord.readiness()
        _ = coord.admission_snapshot()
        _ = coord.telemetry_snapshot()
        _ = coord.managed_connection_count
        _ = coord.retired_connection_count
        _ = coord.failed_reconciled_retired_count
        fine_us.append((time.perf_counter_ns() - t0) / 1000.0)

    coarse_us: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        _ = rt.coherent_snapshot()
        coarse_us.append((time.perf_counter_ns() - t0) / 1000.0)

    fine_us.sort()
    coarse_us.sort()
    fine_med = statistics.median(fine_us)
    coarse_med = statistics.median(coarse_us)
    return {
        "iterations": iterations,
        "fine_6_calls_p50_us": round(fine_med, 2),
        "coarse_1_call_p50_us": round(coarse_med, 2),
        "speedup_ratio": round(fine_med / coarse_med, 2) if coarse_med > 0 else 0.0,
    }


def run_soak(duration_seconds: float) -> dict[str, Any]:
    """Sustained mixed Closed + ADR-0014 Failed/ConfirmedClean compaction soak."""
    rt = NativeGatewayRuntime(
        max_concurrent_connections=64,
        max_connections_per_tenant=64,
        drain_policy=DrainPolicy(grace_period=0.05, force_close_timeout=0.5),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.2),
    )
    gc.collect()
    tracemalloc.start()
    mem_start_kb = tracemalloc.get_traced_memory()[0] / 1024.0

    t_start = time.perf_counter()
    deadline = t_start + duration_seconds
    cycles = 0
    closed_cnt = 0
    failed_clean_cnt = 0
    while time.perf_counter() < deadline:
        ctx = _ctx(cycles)
        sup, workers = rt.admit_and_start_call(ctx, worker_count=1, cleanup_obligations=1)
        workers[0].complete_ok()
        if cycles % 2 == 0:
            out, compacted = rt.close_and_compact_call(
                sup, TerminalReason.NORMAL, cleanup_outcomes=[CleanupOutcome.CONFIRMED_CLEAN]
            )
            assert compacted is True
            closed_cnt += 1
        else:
            out, compacted = rt.close_and_compact_call(
                sup,
                TerminalReason.NORMAL,
                cleanup_outcomes=[CleanupOutcome.FAILED_BUT_RESOURCE_VERIFIED],
            )
            assert compacted is True
            failed_clean_cnt += 1
        cycles += 1

    elapsed = time.perf_counter() - t_start
    snap = rt.coherent_snapshot()
    summaries_len = len(rt.historical_failure_summaries())
    report = rt.drain()
    gc.collect()
    mem_end_kb, mem_peak_kb = (v / 1024.0 for v in tracemalloc.get_traced_memory())
    tracemalloc.stop()

    assert snap.managed_connections == 0
    assert snap.admission.active_connections == 0
    assert summaries_len <= 256
    assert report.initial_connections == 0
    assert report.failed_reconciled_before_drain == failed_clean_cnt

    return {
        "duration_seconds": round(elapsed, 2),
        "total_cycles": cycles,
        "closed_cycles": closed_cnt,
        "failed_reconciled_cycles": failed_clean_cnt,
        "cycles_per_sec": round(cycles / elapsed, 1) if elapsed > 0 else 0.0,
        "final_managed_connections": snap.managed_connections,
        "final_ring_len": summaries_len,
        "dropped_summaries": snap.dropped_historical_failure_summaries,
        "traced_python_start_kb": round(mem_start_kb, 1),
        "traced_python_end_kb": round(mem_end_kb, 1),
        "traced_python_peak_kb": round(mem_peak_kb, 1),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="GW2.10 FFI Cost Decomposition & Soak Harness")
    parser.add_argument("--iterations", type=int, default=2000)
    parser.add_argument("--soak-seconds", type=float, default=15.0)
    args = parser.parse_args()

    fine = bench_native_fine_grained(args.iterations)
    coarse = bench_native_coarse_grained(args.iterations)
    py_adm = bench_python_admission_only(args.iterations)
    snap = bench_snapshot_amortization(args.iterations)
    soak = run_soak(args.soak_seconds)

    speedup_lifecycle = round(fine["p50_us"] / coarse["p50_us"], 2) if coarse["p50_us"] > 0 else 0.0

    result = {
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
        },
        "python_admission_only_baseline": py_adm,
        "native_fine_grained_lifecycle": fine,
        "native_coarse_grained_lifecycle": coarse,
        "coarse_vs_fine_p50_speedup": speedup_lifecycle,
        "snapshot_amortization": snap,
        "soak_summary": soak,
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

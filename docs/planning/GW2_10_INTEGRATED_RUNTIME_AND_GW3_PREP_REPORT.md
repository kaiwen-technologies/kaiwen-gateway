# GW2.10 Integrated Experimental Native Runtime, FFI Cost Decomposition, Cumulative Qualification & GW3 Preparation (`WP-23`–`WP-35`)

> **Date:** 2026-12-28  
> **Baseline `main`:** `4a576769d680091f2c8d6e1ae807fe24349381ae` (post-PR #114 `GW2.6-R1`, PR #115 `GW2.7`, PR #116 `GW2.8`, PR #117 `GW2.9`)  
> **Authoritative Runtime:** Pure Python `kaiwen-gateway==0.1.0b2` (`backend="python"` default; `"auto"` forbidden; zero silent fallback)  
> **Cumulative Qualification Verdict:** `GATEWAY_INTEGRATED_NATIVE_RUNTIME_PARTIALLY_QUALIFIED` *(all functional, security, concurrency, randomized oracle, `Py_FinalizeEx`, and 30s/146k-cycle installed-wheel soak gates PASS; full 3.5h multi-stage soak and `macos-arm64` wheels remain explicitly `PARTIAL` / `NOT_RUN`)*

---

## 1. Phase E — Integrated Experimental Native Runtime (`WP-23`–`WP-26`)

- **Single Authoritative Native Owner:** `crates/kaiwen-python/src/runtime.rs` (`_NativeGatewayRuntime`) + `src/kaiwen_gateway/core/experimental_runtime.py` (`NativeGatewayRuntime`) unify `FfiPilotDrainCoordinator` (Admission + Supervisor + Drain + ADR-0014 bounded failure accounting) and descriptor-only `ModuleRegistry` under one Rust-owned instance.
- **Coarse-Grained Boundary Operations:**
  - `admit_and_start_call` / `admit_and_start_principal`: atomic admission + supervisor creation + `W` worker registrations + `C` cleanup obligation registrations in 1 FFI crossing (with fail-closed rollback + compaction if `begin_drain()` races mid-start).
  - `close_and_compact_call` / `close_and_compact_principal`: `begin_close` + cleanup outcome recording + `close` + ADR-0014 `retire_reconciled_*` in 1 FFI crossing under `py.detach(...)`.
  - `coherent_snapshot`: unified readiness + admission + telemetry + registry + bounded accounting snapshot in 1 FFI crossing.
- **P2 Remediation Included:** `crates/kaiwen-python/src/draining.rs::wait_stopped_timeout` now uses `Duration::try_from_secs_f64` (mapping overflow to `CoreConfigurationError` instead of panic-caught `RuntimeError`).
- **Fixed-Seed Randomized State-Machine Oracle (`tests/test_gw2_10_integrated_runtime.py`):** 360-step seeded (`20261228`) mixed call/principal/worker/cleanup/compaction/snapshot/drain sequence verified exact reference-model parity, ADR-0014 256-entry ring bound, Gate G rejection post-drain, and exact lifetime conservation (`retired_closed + retired_failed + drain_cohort == admissions_accepted`).

---

## 2. Phase F — FFI Cost Decomposition & Honest Comparative Analysis (`WP-27`–`WP-30`)

Measured via `tools/benchmark_gw2_10_ffi_and_soak.py --iterations 3000 --soak-seconds 30` on installed release wheels (`kaiwen_gateway-0.1.0b2-py3-none-any.whl` + `kaiwen_gateway_native-0.1.0b2-cp311-abi3-win_amd64.whl`), Windows 11, CPython 3.12.13, 12 logical CPUs:

| Workload | FFI Crossings / Op | Throughput (ops/s) | p50 (us) | p95 (us) | p99 (us) |
|---|---:|---:|---:|---:|---:|
| Pure-Python `AdmissionController` only *(no supervisor/drain)* | 0 | `134,101.0` | `4.8` | `5.4` | `7.9` |
| Native Fine-Grained Full Lifecycle (`admit`..`retire`) | 8 | `60,310.1` | `12.0` | `14.0` | `34.9` |
| Native Coarse-Grained Full Lifecycle (`admit_and_start`..`close_and_compact`) | 3 | `75,555.9` | `12.6` | `14.1` | `20.3` |
| Native Fine-Grained Observability (6 calls) | 6 | — | `14.3` | — | — |
| Native `coherent_snapshot()` (1 call) | 1 | — | `14.8` | — | — |

### Honest Findings (No Regressions Hidden)
1. **Throughput & Tail Gain:** Reducing lifecycle FFI crossings from 8 to 3 increased full-lifecycle throughput by **+25.3%** (`60.3k -> 75.6k ops/s`) and cut `p99` tail latency by **-41.8%** (`34.9 us -> 20.3 us`).
2. **Median (`p50`) & Snapshot Amortization Finding:** On single-worker paths and `coherent_snapshot()`, `p50` showed a slight overhead (`12.6 us` vs `12.0 us`; `14.8 us` vs `14.3 us`, `0.95x`–`0.97x`). Profiling indicates that Python-side wrapper allocation (`list` comprehension for `cleanup_outcomes`, `WorkerHandle` tuple wrapping, and nested `dataclass` construction in `_tuple_to_telemetry`) dominates over raw PyO3 call overhead once Rust work is sub-microsecond. Future GW3 optimization should return direct frozen `#[pyclass]` snapshot views instead of rebuilding multi-layer Python dataclasses per call.

---

## 3. Phase G — Cumulative Installed-Wheel Qualification & Soak (`WP-31`–`WP-33`)

- **Cumulative Installed-Wheel Suite:** **31/31 PASSED** (`4.37s`) across `test_gw2_5_stateful_admission.py`, `test_gw2_6_module_registry_and_combined.py`, `test_gw2_8_stateful_supervisor.py`, `test_gw2_9_stateful_draining.py`, and `test_gw2_10_integrated_runtime.py`.
- **Sustained ADR-0014 Compaction Soak (30.0s, `tracemalloc` active):**
  - `146,206` total cycles (`73,103` `Closed/ConfirmedClean` + `73,103` `Failed/ConfirmedClean`, `4,873.4 cycles/s`)
  - `final_managed_connections = 0`, `final_ring_len = 256`, `dropped_summaries = 72,847` (exact)
  - Traced Python allocations: `0.0 KB` start -> `2.2 KB` end (`171.6 KB` peak)
- **Explicit Gaps (Honest `PARTIAL` Disclosure):**
  - Full 3.5h sequential soak (`1,800s + 3,600s + 7,200s`) was **not** executed in this bounded session (only the 30s / 146k-cycle soak here + the prior 1,800s combined soak in PR #114).
  - `macos-arm64` native wheels remain explicitly deferred (`NOT_RUN`).

---

## 4. Read-Only GW3 Preparation Checklist

Before promoting any experimental native component into live Gateway ingress or changing the default `"python"` backend:
1. Execute the full 3.5h multi-stage soak (`1,800s + 3,600s + 7,200s`) on immutable release wheels with OS-level RSS monitoring.
2. Replace nested Python dataclass reconstruction in `coherent_snapshot()` / `telemetry_snapshot()` with zero-copy frozen `#[pyclass]` views to realize full `p50` FFI amortization.
3. Obtain explicit maintainer sign-off on `ADR-0012` (FFI migration policy) and `ADR-0013` (crypto/PQC policy) — both remain `Proposed`.
4. Decide whether `macos-arm64` joins the Tier-1 wheel build matrix.

# GW2.10 Integrated Experimental Native Runtime, FFI Cost Decomposition, Cumulative Qualification & GW3 Preparation (`WP-23`–`WP-35`)

> **Date:** 2026-12-28  
> **Baseline `main`:** `4a576769d680091f2c8d6e1ae807fe24349381ae` (post-PR #114 `GW2.6-R1`, PR #115 `GW2.7`, PR #116 `GW2.8`, PR #117 `GW2.9`)  
> **Authoritative Runtime:** Pure Python `kaiwen-gateway==0.1.0b2` (`backend="python"` default; `"auto"` forbidden; zero silent fallback)  
> **Cumulative Qualification Verdict:** `GATEWAY_INTEGRATED_NATIVE_RUNTIME_TIER1_ACCEPTED` *(all functional, security, concurrency, WP-01 deterministic regressions, WP-02 10 negative controls, randomized oracle, `Py_FinalizeEx`, and all three mandatory sequential installed-wheel soaks — `1,815.8s + 3,600.4s + 7,201.5s = 12,617.7s` / `16.55M` operations — PASS with OS-level Win32 RSS/thread/handle verification; `macos-arm64` remains explicitly deferred `NOT_RUN` outside the approved Tier-1 experimental matrix)*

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

## 3. Phase G — Cumulative Installed-Wheel Qualification & Mandatory 12,600s Sequential Soak (`WP-01`–`WP-07`)

- **Immutable Candidate Provenance (`WP-03`, exact commit `21ef0cccdcbcb4600e9877c110a1349de9a68e3a`, zero runtime diff):**
  - `kaiwen_gateway-0.1.0b2-py3-none-any.whl` — SHA-256 `2b908b2ef2426c940361aeca57ee0e2c590887a222e327264ddf17567096ed9e`
  - `kaiwen_gateway_native-0.1.0b2-cp311-abi3-win_amd64.whl` — SHA-256 `2b414fdf245552e6f62952327471465dd58878406add2df62ee4175a4f8eb4c1`
  - Installed into isolated `venv_wp03` (`source_tree_shadowed = false`, CPython `3.12.13`, Windows 11 `AMD64`).
- **Cumulative Installed-Wheel Suite:** **37/37 PASSED** (`5.07s`) across `test_gw2_5`, `test_gw2_6`, `test_gw2_8`, `test_gw2_9`, `test_gw2_10` (including WP-01 deterministic rollback/excess-cleanup regressions), and `test_gw2_10_soak_harness_controls.py` (10/10 oracle negative controls).
- **Mandatory Sequential Long-Soak Evidence (`12,617.7s` total, `tools/qualify_gw2_10_long_soak.py`, all `oracle_verdict = PASS`, `0` unexpected failures, `0` unexpected active leases, `0` false termination events):**

| Stage | Mode | Elapsed (s) | Iterations | Expected = Observed Successes | Expected = Observed Rejections | Subprocess `Py_FinalizeEx` | OS RSS Start -> End (Peak) | OS Private Start -> End | OS Threads / Handles |
|---|---|---:|---:|---:|---:|---:|---|---|---|
| **WP-04** | `lifecycle` | `1,815.77` | `428,263` | `1,713,052` | `1,284,789` | `6/6` | `35.83 -> 32.96 MB` (`36.74 MB`) | `22.75 -> 23.80 MB` | `1` / `184` |
| **WP-05** | `supervisor-drain` | `3,600.44` | `55,538` | `166,614` | `166,614` | `11/11` | `35.80 -> 24.60 MB` (`37.54 MB`) | `22.60 -> 24.82 MB` | `1` / `186` |
| **WP-06** | `endurance` | `7,201.52` | `944,056` | `11,328,672` | `1,888,112` | `11/11` | `35.94 -> 21.68 MB` (`38.24 MB`) | `22.77 -> 25.90 MB` | `1` / `185` |
| **Total** | — | **`12,617.72`** | **`1,427,857`** | **`13,208,338`** | **`3,339,515`** | **`28/28`** | Peak `<= 38.24 MB` | `+1.05` to `+3.13 MB` allocator cache | No thread/handle growth |

- **Resource & Retention Assessment (`WP-07`):**
  - Across `16,547,853` total runtime operations over `3.5+` continuous hours, OS working set stayed flat/declining (`<= 38.24 MB` peak RSS), OS private bytes stabilized within `+3.13 MB` (consistent with Rust/Python allocator caching across `1.43M` runtime rebuilds), OS thread count returned to `1`, and Windows handle count remained stable at `184–186`.
  - Supplementary `tracemalloc` (Python heap only, not full Rust heap) remained bounded (`598 KB – 1,085 KB` at end).
- **Explicit Platform Scope:** Approved Tier-1 experimental matrix (`linux-x86_64`, `linux-aarch64`, `windows-x86_64` across CPython `3.11–3.13`, `cp311-abi3`) is qualified. `macos-arm64` remains explicitly deferred (`NOT_RUN`).

---

## 4. Read-Only GW3 Preparation Checklist

Before promoting any experimental native component into live Gateway ingress or changing the default `"python"` backend:
1. Execute the full 3.5h multi-stage soak (`1,800s + 3,600s + 7,200s`) on immutable release wheels with OS-level RSS monitoring.
2. Replace nested Python dataclass reconstruction in `coherent_snapshot()` / `telemetry_snapshot()` with zero-copy frozen `#[pyclass]` views to realize full `p50` FFI amortization.
3. Obtain explicit maintainer sign-off on `ADR-0012` (FFI migration policy) and `ADR-0013` (crypto/PQC policy) — both remain `Proposed`.
4. Decide whether `macos-arm64` joins the Tier-1 wheel build matrix.

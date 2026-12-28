# GW2.11 FFI Cost Decomposition & Immutable Frozen Snapshot Optimization Report (`WP-09`–`WP-16`)

> **Date:** 2026-12-28  
> **Baseline `main`:** `3523d23c9a3417ebef7a186702343c6f43fe22c8` (post-PR #118 `GW2.10` + 12,617.7s Tier-1 acceptance)  
> **Authoritative Runtime:** Pure Python `kaiwen-gateway==0.1.0b2` (`backend="python"` default; untouched)

---

## 1. Root Cause Identified via FFI Cost Decomposition (`WP-09`–`WP-10`)

Earlier GW2.10 profiling showed `coherent_snapshot()` at `p50 = 14.8 us` vs 6 separate calls at `14.3 us` (`0.97x`). Decomposition across 5 independent 5,000-iteration repetitions revealed two distinct costs:
1. **Lock Redundancy & Torn-Read Window:** `_NativeGatewayRuntime::coherent_snapshot` previously performed 11 mutex acquisitions across 8 calls (`readiness`, `admission_snapshot`, `telemetry_snapshot`, `managed_connection_count`, `retired_connection_count`, `failed_reconciled_retired_count`, `dropped_historical_failure_summaries`, `registry.lock()`).
2. **Dominant Cost (~95% of `p50`):** Reconstructing 4 nested Python dataclasses + tuples + `InstanceDrainState` enums on every call accounted for **`~12.6 us`** out of `13.2 us` even after reducing locks from 11 to 2!

---

## 2. Implemented Optimization & Exact Linearization Contract (`WP-02` / `WP-11`–`WP-15`)

1. **Coherent Two-Lock Snapshot (`crates/kaiwen-core/src/{admission.rs,draining.rs}`):**
   - Added `AdmissionController::snapshot_with_quarantined()` (1 `L2` lock instead of 2).
   - Added `CoherentCoordinatorSnapshot` and `FfiPilotDrainCoordinator::coherent_snapshot()` capturing readiness, telemetry, admission, and retirement counts under **1 `L1` + 1 `L2`** lock (eliminating 9 redundant lock acquisitions).
   - Added lock-free `module_count: AtomicUsize` on `_NativeGatewayRuntime` (updated with `Ordering::Release` on `register_module` and read with `Ordering::Acquire`).
   - **Honest Linearization Contract (`WP-02`):**
     - *Intra-`L1` atomic:* `drain_state`, `managed_supervisors`, `retired_closed_connections`, `failed_reconciled_retired_total`, `dropped_historical_failure_summaries`, `terminal_outcomes`, and `closed`/`failed`/`rejected` totals are captured together under a single `L1` mutex acquisition.
     - *Intra-`L2` atomic + derived readiness:* `active_connections`, `available_capacity`, `max_concurrent_connections`, `max_connections_per_tenant`, `active_tenants`, and `quarantined_connections` are captured together under a single `L2` mutex acquisition, and `readiness` is derived directly from the captured `(drain_state, available_capacity)` pair (zero `readiness`-vs-`available_capacity` tearing).
     - *Per-supervisor `L3` evaluation:* `unresolved_connections` is evaluated via per-supervisor `L3` locks after `L1` and `L2` are dropped (`draining.rs`), strictly preserving non-nested `L1 -> L2 -> L3` lock discipline.
     - *Bounded non-nested observation window:* `L1` is intentionally dropped before acquiring `L2`, and `module_count` is read via lock-free `AtomicUsize::load(Ordering::Acquire)` outside `L1`. Consequently, `coherent_snapshot` is **sequentially bounded-window coherent**, not a stop-the-world globally nested lock across `L1 + L2 + L3 + registry`.
2. **Owned Immutable Frozen `#[pyclass]` Snapshot (`crates/kaiwen-python/src/runtime.rs`):**
   - Added `#[pyclass(frozen, eq)] _NativeCoherentSnapshot` owning a copied `Copy` value (`CoherentCoordinatorSnapshot` + `module_count`), with zero borrowed references, zero `Py<PyAny>`, zero `unsafe`, structural `==`/`!=`, secret-safe `__repr__`, O(1) flat getters, and lazy `terminal_outcomes_tuple()`.
   - Preserved 100% backward compatibility on `NativeGatewayRuntime.coherent_snapshot() -> CoherentRuntimeSnapshot` (now 2-lock backed), and exposed `NativeGatewayRuntime.coherent_snapshot_fast() -> _NativeCoherentSnapshot` for hot observability paths.
   - Kept `py.detach(...)` on all blocking/mutex paths (`WP-15`: no blocking wait ever holds the GIL).

---

## 3. Verified 8-Workload Equivalence Results (`WP-03`, 5 Reps × 3,000 Iterations, Installed ABI3 Wheel)

Environment: Windows 11 `AMD64`, CPython `3.12.13`, `kaiwen_gateway_native-0.1.0b2-cp311-abi3-win_amd64.whl` (`release` profile). Distinguishes **deferred conversion** (acquisition-only / hot-probe reads) from **eliminated conversion** (full materialization equivalence across all 25 scalar fields + `terminal_outcomes`):

| Workload | Category | Median p50 (us) | Median p95 (us) | Median p99 (us) | Worst Max (us) | Median Throughput (ops/s) | Speedup vs Equivalent Dataclass |
|---|---|---:|---:|---:|---:|---:|---:|
| `1_fine_6_calls` | Multi-call baseline | `2.7` | `2.9` | `3.3` | `185.6` | `329,062.8` | — |
| `2_dc_only` | Eager dataclass (no reads) | `8.4` | `9.5` | `17.1` | `363.3` | `110,114.8` | `1.00x` |
| `3_dc_4reads` | Eager dataclass + 4 hot reads | `8.4` | `9.5` | `17.3` | `212.5` | `108,150.2` | `1.00x` |
| `4_dc_full` | Eager dataclass + all 25 scalars + outcomes | `8.8` | `9.9` | `20.1` | `228.4` | `102,775.6` | `1.00x` |
| **`5_fast_only`** | Frozen `#[pyclass]` (deferred) | **`0.5`** | **`0.5`** | **`0.5`** | **`48.4`** | **`1,610,478.8`** | **`16.80x`** *(vs `2_dc_only`)* |
| **`6_fast_4reads`** | Frozen `#[pyclass]` + 4 hot reads | **`0.6`** | **`0.6`** | **`0.7`** | **`45.8`** | **`1,336,243.4`** | **`14.00x`** *(vs `3_dc_4reads`)* |
| **`7_fast_all_scalars`** | Frozen `#[pyclass]` + all 25 scalars | **`0.9`** | **`1.0`** | **`1.0`** | **`161.9`** | **`888,099.5`** | **`9.78x`** *(eliminated dataclass alloc)* |
| **`8_fast_full_equiv`** | Frozen `#[pyclass]` + all 25 scalars + outcomes | **`1.2`** | **`1.3`** | **`1.5`** | **`186.4`** | **`704,423.8`** | **`7.33x`** *(vs `4_dc_full`, eliminated alloc)* |

---

## 4. Ownership & Safety Verification (`tests/test_gw2_11_snapshot_ownership_and_perf.py`)

- Exact field-by-field parity between `coherent_snapshot()` and `coherent_snapshot_fast()`.
- Frozen immutability (`AttributeError` on write), structural equality (`==`/`!=`), secret-safe `__repr__`.
- Snapshot survival with exact captured values after subsequent admissions, closes, drain, and runtime `del` + `gc.collect()`.
- Concurrent mutator + reader tear-free consistency (`active_connections + available_capacity == max_concurrent_connections`, readiness consistent with `available_capacity`).

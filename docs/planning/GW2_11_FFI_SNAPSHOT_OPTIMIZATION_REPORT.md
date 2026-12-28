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

## 2. Implemented Optimization (`WP-11`–`WP-15`)

1. **Single-Lock Coherent Snapshot (`crates/kaiwen-core/src/{admission.rs,draining.rs}`):**
   - Added `AdmissionController::snapshot_with_quarantined()` (1 `L2` lock instead of 2).
   - Added `CoherentCoordinatorSnapshot` and `FfiPilotDrainCoordinator::coherent_snapshot()` capturing readiness, telemetry, admission, and retirement counts under exactly **1 `L1` + 1 `L2`** lock (eliminating 9 redundant lock acquisitions and preventing torn reads).
   - Added lock-free `module_count: AtomicUsize` on `_NativeGatewayRuntime` (updated with `Ordering::Release` on `register_module`).
2. **Owned Immutable Frozen `#[pyclass]` Snapshot (`crates/kaiwen-python/src/runtime.rs`):**
   - Added `#[pyclass(frozen, eq)] _NativeCoherentSnapshot` owning a copied `Copy` value (`CoherentCoordinatorSnapshot` + `module_count`), with zero borrowed references, zero `Py<PyAny>`, zero `unsafe`, structural `==`/`!=`, secret-safe `__repr__`, O(1) flat getters, and lazy `terminal_outcomes_tuple()`.
   - Preserved 100% backward compatibility on `NativeGatewayRuntime.coherent_snapshot() -> CoherentRuntimeSnapshot` (now tear-free and 2-lock backed), and exposed `NativeGatewayRuntime.coherent_snapshot_fast() -> _NativeCoherentSnapshot` for hot observability paths.
   - Kept `py.detach(...)` on all blocking/mutex paths (`WP-15`: no blocking wait ever holds the GIL).

---

## 3. Verified Before/After Performance Results (5 Reps × 5,000 Iterations, Installed ABI3 Wheel)

Environment: Windows 11 `AMD64`, CPython `3.12.13`, `kaiwen_gateway_native-0.1.0b2-cp311-abi3-win_amd64.whl` (`release` profile):

| Workload | Median p50 (us) | Median p95 (us) | Median p99 (us) | Worst Max (us) | Median Throughput (ops/s) | Speedup vs `fine_6_calls` (p50) |
|---|---:|---:|---:|---:|---:|---:|
| `fine_6_calls` (6 separate native calls) | `12.8` | `19.4` | `33.3` | `590.6` | `71,502.9` | `1.00x` |
| `coherent_snapshot()` (2-lock, eager Python dataclasses) | `13.2` | `19.1` | `53.7` | `1,657.2` | `66,079.5` | `0.97x` *(dataclass alloc dominates)* |
| **`coherent_snapshot_fast()` (2-lock, frozen `#[pyclass]`)** | **`0.6`** | **`0.8`** | **`0.9`** | **`79.1`** | **`1,513,546.2`** | **`21.33x`** *(22.0x vs dataclass)* |
| **`coherent_snapshot_fast()` + 4 hot field reads** | **`1.1`** | **`1.3`** | **`2.3`** | **`912.4`** | **`649,595.3`** | **`11.64x`** |

---

## 4. Ownership & Safety Verification (`tests/test_gw2_11_snapshot_ownership_and_perf.py`)

- Exact field-by-field parity between `coherent_snapshot()` and `coherent_snapshot_fast()`.
- Frozen immutability (`AttributeError` on write), structural equality (`==`/`!=`), secret-safe `__repr__`.
- Snapshot survival with exact captured values after subsequent admissions, closes, drain, and runtime `del` + `gc.collect()`.
- Concurrent mutator + reader tear-free consistency (`active_connections + available_capacity == max_concurrent_connections`, readiness consistent with `available_capacity`).

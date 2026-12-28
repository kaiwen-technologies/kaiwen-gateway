# KAIWEN GATEWAY — Experimental Stateful Native `AdmissionController` Pilot Report (`GW2.5`)

> **Status:** `EXPERIMENTAL PILOT — ISOLATED FROM LIVE GATEWAY INGRESS`  
> **Scope:** Isolated opt-in stateful native `AdmissionController` (`crates/kaiwen-python/src/admission.rs` + `src/kaiwen_gateway/core/experimental_admission.py`). Pure Python `kaiwen_gateway.core.admission.AdmissionController` remains the default authoritative runtime (`backend="python"`). `ADR-0012` / `ADR-0013` remain `Proposed`.  
> **Baseline `main`:** `155f679e389cf1b7434d35ce2a757afec05c80e1` (`PR #112` — `GW2.4-R1` merged, 10/10 post-merge CI PASS).

---

## 1. Security Authority Boundary (`FfiPilotLease`)

- **Threat Prevented:** In `crates/kaiwen-core/src/admission.rs`, `AdmissionLease::context()` exposes `&VerifiedConnectionContext` (which derives `Clone`). Returning `AdmissionLease` from a feature-gated FFI bridge would allow any crate under Cargo workspace feature unification to clone a forged `VerifiedConnectionContext`.
- **Implemented Defense:** `crates/kaiwen-core` adds a default-off feature `experimental-ffi-admission = []` exposing only `#[doc(hidden)] FfiPilotLease` (non-`Clone`, holds ONLY `inner: Arc<AdmissionInner>`, `connection_id`, `token`, `released: AtomicBool`) and `acquire_for_ffi_pilot(&self, connection_id: ConnectionId, tenant_id: &TenantId)`.
  - **Never** constructs, returns, or exposes `VerifiedConnectionContext` or `VerifiedPrincipalContext`.
  - All 4 `compile_fail` doctests in `kaiwen-core` continue to pass under workspace feature unification.
  - `kaiwen-core` preserves `#![forbid(unsafe_code)]` and zero external runtime dependencies.
  - Isolated from live Gateway ASGI/WebSocket ingress; token verification, authentication, replay protection, and active-call exclusivity remain untouched.

---

## 2. Ownership, Lifecycle & GIL Lock Ordering

- **Controller-Owned Bounded Lease Map (`NativeAdmissionState`):**
  - Holds `controller_id: u64` (monotonic `AtomicU64`), `core: AdmissionController`, and `bridge: Mutex<BridgeState>` (`closed: bool`, `owned_leases: HashMap<u64, OwnedPilotLease>`). Zero `Py<PyAny>` stored in Rust.
  - `owned_leases.len()` is strictly bounded by `max_concurrent_connections`. Zero process-global mutable registries.
  - Python `_NativeLeaseHandle` (`#[pyclass(frozen)]`) holds only `(Arc<NativeAdmissionState>, controller_id, lease_token, is_principal)` with **no `Drop` release**: dropping a Python lease reference NEVER prematurely releases capacity.
  - Explicit `release()` uses poison-safe ordering: `owned_leases.get(&token)` -> `core.release_ffi_pilot_lease(&owned.lease)?` -> `owned_leases.remove(&token)` only on `Ok(...)`.
  - Explicit `close()` sets `closed = true` idempotently, rejects future acquisitions with `AdmissionControllerClosedError`, and leaves existing active leases explicitly releasable (never silently invalidating live reservations).
- **Strict Lock Hierarchy & GIL Discipline:** `bridge: Mutex<BridgeState>` -> `core.inner.state: Mutex<AdmissionState>`. Bounded Python inputs are extracted while holding the GIL, then lock + Core execution runs inside `run_guarded(|| py.detach(|| ...))`. Zero Python C-API calls occur while holding any Rust lock.
- **Python Facade (`src/kaiwen_gateway/core/experimental_admission.py`):** Explicit `backend="python"` default, `"native"` opt-in, `"auto"` rejected, zero silent fallback, immutable backend per controller, `_check_loop()` single-event-loop affinity (honestly documented as synchronous FFI wrapped in `async def` for API parity, with no hidden background executors).

---

## 3. Installed-Wheel Provenance & Qualification Results

- **Installed Wheels (`venv_gw25`, `site-packages` verified, Python `3.12.13`, Windows 11 `AMD64`, 12 logical cores):**
  - `kaiwen_gateway-0.1.0b2-py3-none-any.whl`: SHA-256 `33f6584517077f765948c62163581e2437c379ba1dd618a121f511691653d3f1`
  - `kaiwen_gateway_native-0.1.0b2-cp311-abi3-win_amd64.whl`: SHA-256 `391f7044b9bdbaa52ec69c0ec482b72723e53291e21f4a43a48ecf31ddbf83a0`
- **Acceptance & Negative-Control Tests (`KAIWEN_REQUIRE_NATIVE=1`):** **`20 / 20` PASSED** (`tests/test_gw2_5_stateful_admission.py`, `tests/test_gw2_5_admission_oracle.py`, `tests/test_gw2_3a_native_backend.py`).
- **Independent Differential Conformance (`docs/planning/artifacts/gw2_5_stateful_admission_qualification.json`):**
  - **`14 / 14` `EXACT_PARITY`**, `0 UNEXPECTED_DIFFERENCE`, `0 EXECUTION_FAILURE`, `0 UNVERIFIED`.
- **Stateful Stress Qualification (`gw2_5_stateful_admission_qualification.json`):**
  - `attempted_operations = 122,000` (`expected_successes = 92,000` + `expected_rejections = 30,000`, `unexpected_failures = 0`), `final_active_reservations = 0`, `final_owned_leases = 0`, `6 / 6` clean subprocess exits, `42,657.3 ops/s` (`2.86 s`), all 6 per-metric OS resource counters `status = "measured"`.
- **Continuous 1,800-Second Stateful Soak (`docs/planning/artifacts/gw2_5_stateful_admission_soak_1800s.json`):**
  - **`STATEFUL_QUAL_STATUS=PASS`** (`failures = []`, `partial = []`)
  - `actual_duration_s = 1800.0`, `samples_collected = 179` (`10.0 s` interval)
  - `attempted_operations = 598,553,550` (`expected_successes = 532,047,600` + `expected_rejections = 66,505,950`, `unexpected_failures = 0`), sustained **`332,529.8 ops/s`** across 4 concurrent threads
  - `final_active_reservations = 0`, `final_owned_leases = 0`, **`29 / 29`** clean `Py_FinalizeEx` subprocess exits
  - **Bounded OS Resource Observations (179 samples, all 6 per-metric counters `status = "measured"`):**
    - RSS: `32.301 MB` (start) -> `32.469 MB` (first) -> `22.211 MB` (mid) -> `19.152 MB` (last) -> `19.242 MB` (end); `peak_max = 33.418 MB` (no unbounded RSS growth observed across the measured 30-minute window).
    - Threads: `os_threads` `6 -> 5..10 -> 1`; `python_threads` `1 -> 5 -> 1`.
    - Handles: `195 -> 195..205 -> 191`.
    - CPU Time: `0.3438 s -> 1228.5938 s`.

---

## 4. Objective Performance Qualification (5 Reps × 1,000 Iters)

Negative speedups are reported transparently; isolated admission measurements do not claim whole-Gateway acceleration:

| Workload | Python p50 / p95 / p99 (`us`) | Native p50 / p95 / p99 (`us`) | Native/Python p50 Ratio |
| :--- | :---: | :---: | :---: |
| `controller_construction` | **`3.5 / 4.3 / 10.1`** (`41.6k/s`) | `6.1 / 7.2 / 20.3` (`29.4k/s`) | **`0.574x` (slower — `CoreConfig` + FFI + `Arc<Mutex>` alloc)** |
| `snapshot` (Python dataclass facade) | **`1.3 / 1.6 / 2.9`** (`115.3k/s`) | `1.8 / 2.2 / 3.5` (`49.0k/s`) | **`0.722x` (slower — FFI crossing + dataclass rebuild)** |
| `async_acquire_and_release_facade` | `51.2 / 164.1 / 9420.8` (`3.4k/s`) | **`49.2 / 141.6 / 5556.3`** (`5.5k/s`) | **`1.041x` (asyncio loop scheduling dominates both)** |
| `sync_raw_native_vs_python_snapshot` | `1.4 / 1.6 / 2.1` (`191.8k/s`) | **`0.4 / 0.4 / 0.5`** (`1,547.7k/s`) | **`3.500x` faster (raw native tuple)** |
| `raw_native_sync_acquire_release` | — | **`1.6 / 1.9 / 2.4`** (`171.3k/s`) | *(raw sync FFI baseline)* |

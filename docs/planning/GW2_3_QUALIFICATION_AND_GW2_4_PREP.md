# KAIWEN GATEWAY — GW2.3-C R1 Compatibility Qualification, Performance Variance & GW2.4 Prep

> **Status:** `GW2.3-C R1 QUALIFIED` *(Experimental stateless native integration scope only — **GW2 as a whole remains `In progress`**; not production certification)*  
> **Approved Experimental Tier-1 Native Platforms:** Linux `manylinux_2_28` `x86_64`, Linux `manylinux_2_28` `aarch64`, Windows `win_amd64` (`x86_64`) across CPython `3.11`, `3.12`, `3.13` (single `cp311-abi3` wheel reused per platform).  
> **Explicitly Deferred Platforms:** `macos-arm64` (isolated in manual `workflow_dispatch` `.github/workflows/native-ci-macos-experimental.yml` due to runner unavailability), `macos-x86_64`, `windows-arm64`.  
> **Verified `main` Baseline:** `d12a5a7ff0ccb41b8790d2b0e40acd9d7190d977` (`PR #110` — `GW2.3-B` merged, 10/10 post-merge CI PASS: Native `51938926017`, Rust `51938926026`, Fast `51938925998`).

---

## 1. Installed-Wheel Provenance & Harness Integrity (R1-A & R1-B)

All local qualification runs executed against the immutable installed wheels in an isolated offline virtualenv (verified via `site-packages` import paths and SHA-256 digests in both artifacts):

- **Host Environment:** `Windows-11-10.0.26300-SP0` (`AMD64`), `12` logical cores, `Python 3.12.13`.
- **Base Wheel:** `kaiwen_gateway-0.1.0b2-py3-none-any.whl` (`264,376` B, SHA-256 `e0b7552d612e83128e750c7c1bc96e152c1ac928a5202a5f4a66be0640a27dcd`), imported from `...\venv_gw23c\Lib\site-packages\kaiwen_gateway\__init__.py`.
- **Native Wheel:** `kaiwen_gateway_native-0.1.0b2-cp311-abi3-win_amd64.whl` (`136,669` B, SHA-256 `2bccf436aaf0375b19bec9f0d953845131cc016182f2e821c681591a11a4b79e`), imported from `...\venv_gw23c\Lib\site-packages\_kaiwen_gateway_native.pyd` (`native_package_version="0.1.0b2"`, `native_crate_version="0.1.0-alpha.0"`, `binding_contract_version="1.0"`, `core_contract_version="1.0"`).
- **CI Wheel Digests (`PR #110` / `.github/workflows/native-ci.yml`):**
  - `linux-x86_64`: `kaiwen_gateway_native-0.1.0b2-cp311-abi3-manylinux_2_28_x86_64.whl` (`249,954` B, SHA-256 `857c418320a040a5da6d7bc03e26c9c79d4374bdf5af077a93944fab43ae5c64`)
  - `linux-aarch64`: `kaiwen_gateway_native-0.1.0b2-cp311-abi3-manylinux_2_28_aarch64.whl` (`240,206` B, SHA-256 `e89b476953a4d7b25cf76042206c8606244f502ba84d90a2a2ec3f90ec3a9c52`)
  - `windows-x86_64`: `kaiwen_gateway_native-0.1.0b2-cp311-abi3-win_amd64.whl` (`136,375` B, SHA-256 `e3bc5ca549246af2ca667ae8031f82545b890bad8bc49d92db5735fd119b26a7`)
- **R1-A OS Resource Accounting:** `tools/qualify_gw2_3c_ffi.py` captures real OS-level metrics (`ResourceSnapshot`: `status="measured"|"unsupported"|"failed"`, `current_rss_mb`, `peak_rss_mb`, `os_threads`, `python_threads`, `handles_or_fds`, `cpu_seconds`) via Windows `psapi.GetProcessMemoryInfo` / `CreateToolhelp32Snapshot` / `GetProcessHandleCount` / `time.process_time()` and Linux `/proc/self/status` + `/proc/self/fd`. Measurement failures never fabricate `0.0`; non-`"measured"` statuses fail closed (`"unsupported"` -> `PARTIAL`, `"failed"` or any unknown status -> `FAIL`).
- **R1-B Qualification Status Evaluator:** `evaluate_qualification_result()` computes explicit `PASS` / `PARTIAL` / `FAIL` across differential, stress, soak (including `min_soak_seconds=1800.0`, subprocess exit count, and `time_series` resource status), performance, and provenance gates (`NOT_RUN` is reserved for unexecuted platforms such as deferred `macos-arm64`). `--require-pass` enforces exit code `0` strictly for `PASS`, while `--require-ci-pass` fails on any `FAIL` or any unexpected `PARTIAL` (such as unsupported OS resources) while truthfully emitting `PARTIAL` when the 1,800s soak is omitted in CI.
- **CI Integration:** `.github/workflows/native-ci.yml` runs `tools/qualify_gw2_3c_ffi.py --mode ci --wheelhouse wheelhouse --require-ci-pass --output "qual-artifacts/gw2_3c_${{ matrix.label }}_py${PYVER}.json"` across all 3 approved platforms (`linux-x86_64`, `linux-aarch64`, `windows-x86_64`) and CPython `3.11`, `3.12`, `3.13`, uploading machine-readable JSON evidence artifacts.

---

## 2. Independent Differential Conformance (`docs/planning/artifacts/gw2_3c_r1_qualification.json`)

*(Historical preliminary artifact `docs/planning/artifacts/gw2_3c_ffi_qualification.json` is preserved untouched for audit traceability.)*

- **Independent Oracle Validation (`71 / 71` cases, including all 4 frozen GW0 negative identity vectors, `passed = true`):**
  - `EXACT_PARITY`: **56**
  - `SEMANTIC_PARITY`: **13**
  - `DOCUMENTED_INTENTIONAL_DIFFERENCE`: **2** (`inv_config_unknown_key` and `inv_config_lying_mapping`: Rust omits raw unknown key names for secret safety)
  - `UNEXPECTED_DIFFERENCE`: **0** | `EXECUTION_FAILURE`: **0** | `UNVERIFIED`: **0**
- **Oracle & Evaluator Negative Controls (`tests/test_gw2_3c_qualification_oracle.py`):** **`11 / 11` PASSED**, proving that matching wrong values, matching exceptions when success is expected, wrong exception class, missing native execution, silent fallback, truncation, `bool`-as-`int` coercion, incorrect normalization, partial scope output, secret leaks / non-`None` `__cause__`, `"failed"` or unknown (`"unavailable"`) OS resource snapshots, truncated soak durations (`< 1800s`), soak subprocess exit mismatches, non-zero soak unexpected failures, and time-series resource failures all fail qualification.

---

## 3. Stress & Continuous 1,800-Second Stateless FFI Soak (`docs/planning/artifacts/gw2_3c_r1_soak_1800s.json`)

### 3.1 Burst Stress Qualification (`--mode full`, `gw2_3c_r1_qualification.json`)
- **Attempted Operations:** **`160,000`** (`120,000` sequential mixed valid/invalid/boundary + `40,000` 8-thread concurrent `ThreadPoolExecutor` calls)
- **Accounting:** `expected_successes = 92,000`, `expected_rejections = 68,000`, **`unexpected_failures = 0`**
- **Subprocess Lifecycle (`Py_FinalizeEx`):** **`10 / 10`** clean exits (`rc = 0`)
- **Throughput & OS Resources (`status = "measured"`):** `31,433.5 ops/s` (`5.09 s` elapsed); `start_rss = 35.426 MB` -> `end_rss = 35.816 MB` (`peak = 36.188 MB`); `os_threads = 7` -> `7` (`python_threads = 1` -> `1`); `handles = 192` -> `211`; `cpu_seconds = 0.5625 s` -> `1.5156 s`.

### 3.2 Continuous 1,800-Second (30-Minute) Stateless FFI Soak (`--mode soak --soak-seconds 1800 --sample-interval 10.0 --require-pass`)
- **Qualification Verdict:** **`QUALIFICATION_STATUS=PASS`** (`failures = []`, `partial = []`)
- **Duration & Sampling:** `requested_duration_s = 1800.0`, **`actual_duration_s = 1800.31`**, `sample_interval_s = 10.0`, **`samples_collected = 180`**
- **Exact Operation Reconciliation:**
  - `attempted_operations`: **`409,901,400`**
  - `expected_successes`: **`296,039,900`**
  - `expected_rejections`: **`113,861,500`** (`296,039,900 + 113,861,500 == 409,901,400`)
  - `unexpected_failures`: **`0`**
  - Sustained Throughput: **`227,683.8 ops/s`** across 4 concurrent worker threads + periodic subprocess lifecycle checks
- **Subprocess Lifecycle (`Py_FinalizeEx`):** **`30 / 30`** clean exits (`rc = 0`)
- **OS-Level Resource Stability Over 180 Samples (`status = "measured"` on every sample):**
  - **RSS:** `start = 35.297 MB` -> `sample[0] = 35.922 MB` -> `mid (900s, sample[89]) = 32.559 MB` -> `sample[179] = 34.121 MB` -> `end = 34.062 MB` (range `31.984–36.879 MB`, `peak_max = 37.613 MB`, net drift **`-1.235 MB`** — no unbounded RSS growth observed across the 180-sample, 1,800.31s window).
  - **Threads:** `os_threads`: `start = 7`, steady-state during 4-worker soak `5–11`, `end = 1`; `python_threads`: `start = 1`, steady-state `5`, `end = 1` (bounded thread count returning to baseline at completion; clearly distinguishes OS thread count from Python `threading.active_count()`).
  - **OS Handles:** `start = 192`, steady-state `197–205`, `end = 193` (`+1` net — bounded handle count with no sustained upward trend observed over the 30-minute window).
  - **CPU Time:** `start = 0.2812 s` -> `end = 1736.0625 s`.
- *(Scope boundary: This 1,800-second soak certifies the **stateless** PyO3/ABI3 validation bindings only. It does NOT claim stateful Gateway lifecycle, async runtime, or network transport soak coverage.)*

---

## 4. Controlled Performance Variance & Batching Evaluation (`gw2_3c_r1_qualification.json`)

5 repetitions × 2,000 iterations after 200-call warm-up on the installed `--release` `cp311-abi3` wheel (`unexpected_exceptions = 0`). Negative speedups are reported objectively without hiding FFI boundary crossing or exception translation costs:

| Workload | Python p50 / p95 / p99 (`us`) & Median `ops/s` | Native p50 / p95 / p99 (`us`) & Median `ops/s` | Native/Python p50 Ratio |
| :--- | :---: | :---: | :---: |
| `validate_tenant_id` (small valid) | `2.0 / 2.1 / 2.3` (`433.4k/s`) | **`0.7 / 1.0 / 1.1`** (`1,039.4k/s`) | **`2.857x` faster** |
| `validate_tenant_id` (64-char valid) | `7.9 / 8.5 / 10.7` (`115.2k/s`) | **`0.9 / 1.0 / 1.1`** (`840.9k/s`) | **`8.778x` faster** |
| `validate_tenant_id` (5000-char invalid) | **`2.7 / 2.9 / 3.3`** (`322.5k/s`) | `3.7 / 4.6 / 110.1` (`164.6k/s`) | **`0.730x` (slower — exception translation + `PyErr` allocation)** |
| `validate_scopes` (32 valid) | `70.3 / 80.7 / 151.0` (`13.2k/s`) | **`18.4 / 20.6 / 38.5`** (`49.4k/s`) | **`3.821x` faster** |
| `validate_scopes` (64 valid) | `139.9 / 169.6 / 242.4` (`7.0k/s`) | **`31.9 / 33.7 / 64.7`** (`29.7k/s`) | **`4.386x` faster** |
| `core_config_from_mapping` (full 5 keys) | **`2.5 / 5.3 / 5.6`** (`343.8k/s`) | `2.8 / 3.2 / 6.0` (`304.5k/s`) | **`0.893x` (slower — dict->Rust marshalling + `CoreConfig` re-init)** |
| `core_config_from_mapping` (invalid bool) | `3.3 / 3.9 / 6.3` (`265.6k/s`) | **`1.8 / 3.1 / 53.6`** (`318.2k/s`) | **`1.833x` faster** |
| `validate_core_config` (instance) | **`1.3 / 1.4 / 1.5`** (`649.2k/s`) | `2.0 / 2.1 / 2.3` (`443.9k/s`) | **`0.650x` (slower — 5-field FFI crossing cost)** |
| **4-Thread Concurrent Throughput** | `513,198.8 ops/s` | **`1,187,102.1 ops/s`** | **`2.313x` faster** |

### 4.1 GC-Disabled Tail-Latency Variance Analysis
To isolate whether p99/max spikes stemmed from CPython cyclic GC versus OS scheduler jitter or PyO3 exception allocation, two representative workloads were re-measured with `gc.disable()`:
- **`validate_scopes_64_valid`:**
  - GC-enabled: Python `p50=139.9 / p99=242.4 us` vs Native `p50=31.9 / p99=64.7 us`.
  - GC-disabled: Python `p50=140.7 / p99=242.9 us` vs Native `p50=32.0 / p99=54.5 us`.
  - **Finding:** Disabling GC reduced Native p99 modestly (`64.7 -> 54.5 us`), while p50 remained identical (`31.9` vs `32.0 us`). The dominant tail jitter on Windows is OS scheduling preemption rather than cyclic GC pauses.
- **`validate_tenant_id_invalid_oversized` (5,000-char rejection path):**
  - GC-enabled: Python `p50=2.7 / p99=3.3 us` vs Native `p50=3.7 / p99=110.1 us`.
  - GC-disabled: Python `p50=2.5 / p99=3.1 us` vs Native `p50=5.8 / p99=89.2 us`.
  - **Finding:** Even with GC disabled, Native rejection p99 remains `89.2 us` vs Python `3.1 us`. This confirms the tail cost is inherent to crossing FFI + constructing `NativeValidationError` + translating to Python `InvalidIdentityError` (`with_traceback` / `__cause__ = None`) on the error path, not GC pressure.

### 4.2 Read-Only Evaluation of Batching (No Public Batch API Added)
- **Observation:** Single-field calls (`validate_core_config`, `core_config_from_mapping`) execute in `1.3–2.5 us` in pure Python, where fixed PyO3 FFI entry/exit overhead (`~0.7–1.0 us`) plus attribute extraction erases Rust's per-character advantage. Conversely, multi-item or longer-string operations (`validate_tenant_id` 64-char at `8.78x`, `validate_scopes` 64-item at `4.39x`) already amortize the FFI crossing cleanly.
- **Recommendation:** Do **not** add speculative public batch APIs (`validate_identifiers_batch(...)`, etc.) in `GW2.3`. `validate_scopes` already provides natural batching where callers validate collections, and introducing new public batch signatures would expand the `v0.1.0b2` API surface without demonstrated caller demand. Re-evaluate only if a future `GW3`/`GW4` hot path demonstrates per-item FFI overhead as a real bottleneck in end-to-end profiles.

---

## 5. Deferred Core Policy Proposal & GW2.4 Read-Only Preparation

- **Deferred Core Failure-Accounting (`Failed/ConfirmedClean`):** Existing GW1.3-B2 retention behavior is preserved untouched in `GW2.3`. A dedicated, source-audited decision packet is prepared in `GW2.4` (`docs/planning/GW2_4_DEFERRED_CORE_FAILURE_ACCOUNTING.md`).
- **Stateful FFI Architecture Preparation:** **No stateful FFI is implemented in `GW2.3`.** A dedicated ownership, GIL/lock-ordering, `Py_FinalizeEx`, and red-first acceptance decision packet is prepared in `GW2.4` (`docs/planning/GW2_4_STATEFUL_FFI_DECISION_PACKET.md`).

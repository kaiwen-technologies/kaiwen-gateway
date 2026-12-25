# KAIWEN GATEWAY — GW2.3-C Compatibility Qualification, Deferred Core Proposal & GW2.4 Read-Only Prep

> **Status:** `DRAFT — AWAITING FINAL MAINTAINER ACCEPTANCE` *(GW2.3 is NOT marked fully complete)*  
> **Verdict:** `GATEWAY_GW2_3_PARTIALLY_QUALIFIED` *(Linux x86_64, Linux aarch64, and Windows x86_64 ABI3 Py3.11–3.13 CI all PASS; `macos-arm64` GitHub Actions runner unavailable/queued during this session — reported truthfully as `NOT_RUN`)*  
> **Verified `main` Baseline:** `053d91334f091a98ebe2e61d0c6f1f44f4013d6b` (`PR #109` — `GW2.3-A` merged, 7/7 post-merge CI PASS)  
> **Packaging Draft PR (`GW2.3-B`):** `PR #110` (`08688f354d1976fc3cc62dd505f370207f41fa15`, `OPEN`, `Draft` — held open pending `macos-arm64` runner availability)

---

## 1. GW2.3-C Independent Differential Conformance (`docs/planning/artifacts/gw2_3c_ffi_qualification.json`)

Executed against the real installed `kaiwen-gateway==0.1.0b2` (`py3-none-any`) + `kaiwen-gateway-native==0.1.0b2` (`cp311-abi3-win_amd64`, `136,669` B) wheels inside an isolated offline virtualenv (`Python 3.12.13`, Windows 11 x86_64, 12 logical cores).

- **Independent Oracle Validation (`67 / 67` cases, `passed = true`):**
  - `EXACT_PARITY`: **52**
  - `SEMANTIC_PARITY`: **13**
  - `DOCUMENTED_INTENTIONAL_DIFFERENCE`: **2** (`inv_config_unknown_key` and `inv_config_lying_mapping`: Rust omits raw unknown key names for secret-safety)
  - `UNEXPECTED_DIFFERENCE`: **0** | `EXECUTION_FAILURE`: **0** | `UNVERIFIED`: **0**
- **Oracle Negative Controls (`tests/test_gw2_3c_qualification_oracle.py`):** **`10 / 10` PASSED** (proves matching exceptions when success expected, matching wrong values, wrong exception class, missing native execution, silent fallback, truncation, bool-as-int coercion, incorrect normalization, partial scope output, and secret leak / non-`None` `__cause__` all fail qualification).

---

## 2. Extended FFI Stress Qualification (§18)

- **Attempted Operations:** **`160,000`** (`120,000` sequential mixed valid/invalid/boundary + `40,000` 8-thread concurrent `ThreadPoolExecutor` calls)
- **Accounting:** `expected_successes = 92,000`, `expected_rejections = 68,000`, **`unexpected_failures = 0`**
- **Subprocess Lifecycle (`Py_FinalizeEx`):** **`10 / 10`** clean exits (`rc = 0`)
- **Throughput & Resource Profile:** `43,075.5 ops/s` (`3.714 s` elapsed), `threads_active = 1` post-run, `start_rss_mb = 29.082 MB` -> `end_rss_mb = 29.672 MB` -> `peak_rss_mb = 29.707 MB` (`+0.59 MB` across 160,000 FFI calls + thread pool).
- *(Scope note: Stateless FFI stress qualification proves stateless binding safety only — it does NOT claim stateful Gateway lifecycle safety.)*

---

## 3. Objective FFI Performance Measurements (§19)

5 repetitions × 2,000 iterations after 200-call warm-up (`Python 3.12.13`, Windows 11, `--release` `cp311-abi3` wheel). Negative speedups are reported objectively without hiding FFI boundary overhead:

| Workload | Python p50 / p95 / p99 (`us`) | Native p50 / p95 / p99 (`us`) | Native/Python p50 Ratio |
| :--- | :---: | :---: | :---: |
| `validate_tenant_id` (small valid) | `1.4 / 1.6 / 2.8` (`572.8k/s`) | **`0.7 / 0.8 / 1.1`** (`1.25M/s`) | **`2.00x` faster** |
| `validate_tenant_id` (64-char valid) | `5.1 / 7.6 / 18.9` (`161.4k/s`) | **`0.6 / 1.0 / 1.6`** (`1.32M/s`) | **`8.50x` faster** |
| `validate_tenant_id` (5000-char invalid) | `1.4 / 3.4 / 7.0` (`446.5k/s`) | `1.7 / 4.1 / 63.4` (`285.2k/s`) | **`0.82x` (slower — exception translation overhead)** |
| `validate_scopes` (32 valid) | `52.9 / 109.9 / 208.4` (`16.2k/s`) | **`17.5 / 19.9 / 31.1`** (`54.4k/s`) | **`3.02x` faster** |
| `validate_scopes` (64 valid) | `163.0 / 195.7 / 290.0` (`5.8k/s`) | **`32.7 / 37.1 / 63.8`** (`29.7k/s`) | **`4.99x` faster** |
| `core_config_from_mapping` (full 5 keys) | `5.8 / 6.3 / 9.1` (`158.2k/s`) | `6.9 / 7.4 / 9.7` (`132.1k/s`) | **`0.84x` (slower — dict->BTreeMap + `CoreConfig` re-init)** |
| `core_config_from_mapping` (invalid bool) | `7.3 / 7.6 / 8.3` (`130.6k/s`) | **`4.7 / 5.2 / 104.6`** (`144.6k/s`) | **`1.55x` faster** |
| `validate_core_config` (instance) | `1.6 / 1.7 / 1.8` (`536.0k/s`) | `2.0 / 2.3 / 2.6` (`426.1k/s`) | **`0.80x` (slower — 5-field FFI crossing cost)** |

---

## 4. Deferred Core Policy Proposal — `Failed/ConfirmedClean` Retention (§22, Read-Only)

> **Status:** Architecture proposal only — **NOT implemented in GW2.3**. Existing GW1.3-B2 retention behavior is preserved untouched.

### Problem Statement
- **Failure Paths Producing `Failed/ConfirmedClean`:** (1) `CleanupOutcome::FailedButResourceVerified` in `ConnectionSupervisor::close()`, (2) `ws.rs` `UpgradeOutcome::TimedOut` when `TrackedTcpStream` drop is confirmed (`dropped == true`).
- **Retention Behavior:** Capacity leases (`L2`) and active-call reservations are released immediately, but `InstanceDrainCoordinator` intentionally retains the `Arc<ConnectionSupervisor>` in `guard.supervisors` because `is_live_unresolved()` and `DrainReport.{failed_outcomes, unresolved_connections}` require non-`Closed` outcomes to remain visible until `drain()`.
- **Operational Risk:** In a long-lived production daemon experiencing sustained repeated `Failed/ConfirmedClean` events without restart, `guard.supervisors` can grow proportionally to lifetime operational failures (no current cap exists on retained `Failed/ConfirmedClean` entries).

### Proposed Bounded Historical-Failure Accounting Alternative (Future GW3/GW8 ADR)
1. **Separate Physical Resource Ownership from Historical Failure Records:**
   - Keep `guard.supervisors` strictly for live connections and **physically unresolved** connections (`lease_active || outstanding_workers > 0 || outstanding_cleanups > 0 || unresolved_cleanups > 0 || confirmation != ConfirmedClean`).
   - Move `Failed/ConfirmedClean` (physically reconciled, zero remaining resource obligations) to a bounded cumulative counter (`failed_reconciled_retired_total: u64` + existing `[u64; 63]` `TerminalOutcomeBreakdown`).
2. **Preserve Truthful Drain & Readiness Semantics (Do NOT Redefine `Clean` Silently):**
   - `DrainReport` gains additive `failed_reconciled_before_drain: u64` (or includes it in `failed_outcomes` while keeping `unresolved_connections` strictly for live unresolved obligations).
   - Readiness and `ShutdownOutcome` policy must explicitly decide whether past physically-reconciled failures degrade readiness permanently or trigger an alertable counter without holding heap objects.
3. **Migration & Regression Risks:** Changing `is_live_unresolved()` affects existing GW1.3-B2 and GW2.2-D R2 tests; requires explicit maintainer ADR approval before any Core code change.

---

## 5. Optional GW2.4 Read-Only Preparation — Stateful FFI & Broader Migration (§23)

> **Status:** Read-only preparation — **NO stateful FFI implemented**.

- **Safest Next Candidate (`GW2.4`):** Pure-Rust `AdmissionController` (bounded integer/map accounting, no callbacks, no background threads, explicit `close()`/`__exit__` lease release) OR `ModuleRegistry` (pure in-memory descriptor validation).
- **High-Risk Boundaries Requiring Explicit ADRs Before Migration:**
  1. **Live `ConnectionSupervisor` / `InstanceDrainCoordinator`:** Blocking `wait_closed_timeout` and `drain()` MUST release the GIL (`py.allow_threads`) and prevent deadlock if Python cleanup/hook callbacks re-acquire the GIL while `L1`/`L3` locks are held.
  2. **Replay Cache & Token Verification:** Holds secret key material (`SecretBox`/zeroize), wall-clock monotonicity, and cross-instance consistency (`GW3` Redis).
  3. **Interpreter Shutdown (`Py_FinalizeEx`):** Any long-lived Rust object holding `Py<PyAny>` callbacks MUST implement deterministic `close()` teardown prior to interpreter exit (never rely on Rust `Drop` acquiring the GIL during shutdown).
  4. **Rollback & Coexistence:** Keep `backend="python"` as default; never mix Python and Native stateful registries for the same gateway instance.

# KAIWEN GATEWAY — GW2.3-C Compatibility Qualification, Deferred Core Proposal & GW2.4 Read-Only Prep

> **Status:** `DRAFT — AWAITING FINAL MAINTAINER ACCEPTANCE` *(GW2.3 is NOT marked fully complete)*  
> **Verdict:** `GATEWAY_GW2_3_PARTIALLY_QUALIFIED` *(Linux x86_64, Linux aarch64, and Windows x86_64 ABI3 Py3.11–3.13 CI all PASS; `macos-arm64` GitHub Actions runner unavailable/queued during this session — reported truthfully as `NOT_RUN`)*  
> **Verified `main` Baseline:** `053d91334f091a98ebe2e61d0c6f1f44f4013d6b` (`PR #109` — `GW2.3-A` merged, 7/7 post-merge CI PASS)  
> **Packaging Draft PR (`GW2.3-B`):** `PR #110` (`08688f354d1976fc3cc62dd505f370207f41fa15`, `OPEN`, `Draft` — held open pending `macos-arm64` runner availability)

---

## 1. GW2.3-C Independent Differential Conformance (`docs/planning/artifacts/gw2_3c_ffi_qualification.json`)

Executed against the real installed `kaiwen-gateway==0.1.0b2` (`py3-none-any`) + `kaiwen-gateway-native==0.1.0b2` (`cp311-abi3-win_amd64`, `136,669` B) wheels inside an isolated offline virtualenv (`Python 3.12.13`, Windows 11 x86_64, 12 logical cores).

- **Independent Oracle Validation (`71 / 71` cases, including all 4 frozen GW0 negative identity vectors, `passed = true`):**
  - `EXACT_PARITY`: **56**
  - `SEMANTIC_PARITY`: **13**
  - `DOCUMENTED_INTENTIONAL_DIFFERENCE`: **2** (`inv_config_unknown_key` and `inv_config_lying_mapping`: Rust omits raw unknown key names for secret-safety)
  - `UNEXPECTED_DIFFERENCE`: **0** | `EXECUTION_FAILURE`: **0** | `UNVERIFIED`: **0**
- **Oracle Negative Controls (`tests/test_gw2_3c_qualification_oracle.py`):** **`10 / 10` PASSED** (proves matching exceptions when success expected, matching wrong values, wrong exception class, missing native execution, silent fallback, truncation, bool-as-int coercion, incorrect normalization, partial scope output, and secret leak / non-`None` `__cause__` all fail qualification).

---

## 2. Extended FFI Stress Qualification (§18)

- **Attempted Operations:** **`160,000`** (`120,000` sequential mixed valid/invalid/boundary + `40,000` 8-thread concurrent `ThreadPoolExecutor` calls)
- **Accounting:** `expected_successes = 92,000`, `expected_rejections = 68,000`, **`unexpected_failures = 0`**
- **Subprocess Lifecycle (`Py_FinalizeEx`):** **`10 / 10`** clean exits (`rc = 0`)
- **Throughput & Resource Profile:** `22,302.2 ops/s` (`7.174 s` elapsed), `threads_active = 1` post-run, `start_rss_mb = 29.180 MB` -> `end_rss_mb = 29.762 MB` -> `peak_rss_mb = 29.797 MB` (`+0.582 MB` across 160,000 FFI calls + thread pool).
- *(Scope note: Stateless FFI stress qualification proves stateless binding safety only — it does NOT claim stateful Gateway lifecycle safety.)*

---

## 3. Objective FFI Performance Measurements (§19)

5 repetitions × 2,000 iterations after 200-call warm-up (`Python 3.12.13`, Windows 11, `--release` `cp311-abi3` wheel). Negative speedups are reported objectively without hiding FFI boundary overhead:

| Workload | Python p50 / p95 / p99 (`us`) | Native p50 / p95 / p99 (`us`) | Native/Python p50 Ratio |
| :--- | :---: | :---: | :---: |
| `validate_tenant_id` (small valid) | `2.7 / 3.1 / 4.2` (`86.4k/s`) | **`1.1 / 1.2 / 1.5`** (`179.9k/s`) | **`2.455x` faster** |
| `validate_tenant_id` (64-char valid) | `9.3 / 10.3 / 19.6` (`28.2k/s`) | **`0.9 / 1.0 / 1.2`** (`261.7k/s`) | **`10.333x` faster** |
| `validate_tenant_id` (5000-char invalid) | `2.9 / 3.4 / 5.0` (`87.8k/s`) | `4.3 / 6.8 / 132.8` (`40.4k/s`) | **`0.674x` (slower — exception translation overhead)** |
| `validate_scopes` (32 valid) | `89.9 / 181.1 / 5683.2` (`3.3k/s`) | **`18.9 / 21.0 / 98.8`** (`17.3k/s`) | **`4.757x` faster** |
| `validate_scopes` (64 valid) | `179.3 / 2170.3 / 3886.9` (`2.7k/s`) | **`34.8 / 41.6 / 926.1`** (`18.3k/s`) | **`5.152x` faster** |
| `core_config_from_mapping` (full 5 keys) | `6.4 / 7.2 / 9.9` (`108.0k/s`) | `7.6 / 8.5 / 13.0` (`93.9k/s`) | **`0.842x` (slower — dict->BTreeMap + `CoreConfig` re-init)** |
| `core_config_from_mapping` (invalid bool) | `8.1 / 9.0 / 13.7` (`109.1k/s`) | **`5.3 / 7.9 / 124.7`** (`120.8k/s`) | **`1.528x` faster** |
| `validate_core_config` (instance) | `1.7 / 1.9 / 2.1` (`488.4k/s`) | `2.2 / 2.5 / 2.9` (`378.6k/s`) | **`0.773x` (slower — 5-field FFI crossing cost)** |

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

# KAIWEN GATEWAY — GW2.2-D R2 Qualification & Bounded Supervisor Retirement Report

**Qualification Verdict:** `GATEWAY_GW2_2_D_R2_READY_FOR_FINAL_ACCEPTANCE` *(Merged into `main` via `PR #107` at `936473a3b537649340c92aa8d3e296012e3a2c39`, closing `GW2.2` within its experimental synthetic transport pilot scope)*  
**Pre-Merge `main` Baseline:** `522eb81222ef045ded704e001f78096010e4b5c5` (`PR #105` — `GW2.2-D R1` merged & 7/7 post-merge CI verified: Rust CI `51701999576`, Fast CI `51701999612`)  
**Merged PR:** `PR #107` (`fix/gw2-2d-bounded-supervisor-retirement`, final reviewed HEAD `ccc9ec730a9aa9c2b06383a77eff0799c10eebec`, squash-merged at `936473a3b537649340c92aa8d3e296012e3a2c39`)  
**Harness Revision:** `gw2.2d-r2-bounded-retirement`  
**Authoritative Production Baseline:** Python `kaiwen-gateway==0.1.0b2` (unmodified)  
**Independent Adversarial Code Review:** `APPROVE` (`0` P0, `0` P1, `2` non-blocking P2 diagnostic notes)

---

## 1. Executive Summary & Root-Cause Resolution

GW2.2-D R1 (`PR #105`, merged at `522eb81222ef045ded704e001f78096010e4b5c5`) escalated a long-lived memory-retention finding observed during the 1,800-second soak:

- **Root Cause:** `InstanceDrainCoordinator` (`crates/kaiwen-core/src/draining.rs`) only pruned cleanly closed supervisors inside `admit_connection()` on exact `ConnectionId` reuse (`prune_if_cleanly_closed`). Because every synthetic WebSocket session mints a unique `conn_syn_*` ID and `crates/kaiwen-transport/src/ws.rs` never notified the coordinator after `supervisor.close(...)`, cleanly closed `Arc<ConnectionSupervisor>` entries accumulated linearly (`O(lifetime_admissions)`) until `drain()`.
- **Red-First Reproduction:** `gw22d_r2_completed_ws_sessions_do_not_accumulate_in_coordinator` (`crates/kaiwen-transport/tests/gw2_2d_qualification.rs`) failed pre-fix with `left: 20, right: 0` on `report.initial_connections`.
- **Minimal Bounded `O(1)` Remediation:**
  - `crates/kaiwen-core/src/draining.rs`: Added `retire_closed_connection(&self, supervisor: &Arc<ConnectionSupervisor>) -> Result<bool, CoreError>`, `retire_closed_principal_connection(&self, supervisor: &Arc<PrincipalConnectionSupervisor>) -> Result<bool, CoreError>`, `managed_connection_count()`, and `retired_connection_count()`. Enforces `Accepting`-only retirement, exact `Arc::ptr_eq` identity match, `is_cleanly_closed_and_released()` (`Closed` + `ConfirmedClean` + verified lease release), at-most-once terminal telemetry under `L1`, and `TelemetrySink::record` strictly after releasing `L1`.
  - `crates/kaiwen-transport/src/ws.rs`: Calls `coordinator.retire_closed_connection(&supervisor)` immediately after `supervisor.close(...)` (and `hooks.run_on_disconnect`) on all normal, rollback, cancellation, and cleanup-guard teardown paths while teardown permits/counters remain held.
- **Verified Impact (Full 1,800-Second Mixed-Workload Soak):**
  - `managed_supervisors` stayed strictly bounded (`min=3`, `med=5`, `max=8` across 8 soak workers; `0` post-soak; `shutdown.initial_connections = 0` vs R1's `48,189`).
  - Exact conservation law verified: `lifetime_admissions (47,412) == retired_supervisors (47,412) == attempted_operations (47,412) == accounted_operations (47,412)` with `0` unexpected errors and `0` unresolved connections.
  - Post-soak RSS dropped **`-56.9%`** (`27.344 MB -> 11.777 MB`), peak RSS dropped **`-62.2%`** (`31.348 MB -> 11.855 MB`), median soak RSS dropped **`-53.2%`** (`20.641 MB -> 9.660 MB`), and post-soak idle drain duration dropped **`-90.7%`** (`133.89 ms -> 12.48 ms`).

---

## 2. Provenance & Preserved R1 vs. Regenerated R2 Artifacts

All R1 qualification artifacts from `PR #105` (`522eb812`) are preserved completely unmodified. Authoritative R2 measurements were generated separately under `docs/planning/artifacts/gw2_2d_r2_*.json`:

- **Preserved R1 Artifacts (unmodified):**
  - `docs/planning/GW2_2_D_QUALIFICATION_REPORT.md`
  - `docs/planning/artifacts/gw2_2d_differential_results.json`
  - `docs/planning/artifacts/gw2_2d_r1_resources.json`
  - `docs/planning/artifacts/gw2_2d_r1_perf.json`
  - `docs/planning/artifacts/gw2_2d_r1_stress.json`
  - `docs/planning/artifacts/gw2_2d_r1_soak_1800s.json`
- **Authoritative R2 Artifacts (post-fix `gw2.2d-r2-bounded-retirement`):**
  - `docs/planning/artifacts/gw2_2d_r2_differential_results.json` *(54/54 live cases, `qualification_passed=true`)*
  - `docs/planning/artifacts/gw2_2d_r2_resources.json` *(`1, 8, 16, 32, 64` sessions + 65th rejection, `QUALIFIED`)*
  - `docs/planning/artifacts/gw2_2d_r2_perf.json` *(Rust 2w, Rust 1w, Python 1w; 3 reps, `QUALIFIED`)*
  - `docs/planning/artifacts/gw2_2d_r2_stress.json` *(1,000 cycles + slow-reader/writer, `QUALIFIED`)*
  - `docs/planning/artifacts/gw2_2d_r2_soak_1800s.json` *(1,800.06 s continuous soak, 179 10-second telemetry samples, `QUALIFIED`)*

### Host & Toolchain Manifest
- **OS:** `Windows-11-10.0.26300-SP0` (x86_64) | **CPU:** `12` logical cores | **Python:** `3.12.13` (`uv`), `uvicorn` single worker (`ws=websockets`), `websockets 15.0.1`
- **Rust:** `--release` build (`target/release/examples/gw2_2d_qual_server.exe`), `#![forbid(unsafe_code)]`, `kaiwen-core` 0 external runtime dependencies, `Cargo.toml`/`Cargo.lock`/`deny.toml` unchanged.

### Exact Reproduction Commands
```powershell
cargo build --release --example gw2_2d_qual_server --locked
cargo test -p kaiwen-core --test gw2_2d_r2_supervisor_retirement --locked
cargo test -p kaiwen-transport --test gw2_2d_qualification --locked
uv run --no-sync pytest tests/test_gw2_2d_qualification_tools.py -v
uv run --no-sync python tools/qualify_gw2_2d_differential.py --output docs/planning/artifacts/gw2_2d_r2_differential_results.json
uv run --no-sync python tools/benchmark_gw2_2d.py --mode resources --output docs/planning/artifacts/gw2_2d_r2_resources.json
uv run --no-sync python tools/benchmark_gw2_2d.py --mode perf --repetitions 3 --output docs/planning/artifacts/gw2_2d_r2_perf.json
uv run --no-sync python tools/benchmark_gw2_2d.py --mode stress --lifecycle-cycles 1000 --output docs/planning/artifacts/gw2_2d_r2_stress.json
uv run --no-sync python tools/benchmark_gw2_2d.py --mode soak --soak-seconds 1800 --sample-interval 10.0 --output docs/planning/artifacts/gw2_2d_r2_soak_1800s.json
```

---

## 3. Concurrency, Ownership & Telemetry Regression Suite

Added `crates/kaiwen-core/tests/gw2_2d_r2_supervisor_retirement.rs` (5 deterministic tests, including the §4 repeated `Failed/ConfirmedClean` retention test) and `gw22d_r2_completed_ws_sessions_do_not_accumulate_in_coordinator` in `crates/kaiwen-transport/tests/gw2_2d_qualification.rs`:

1. **`r2_retirement_weak_destruction_1000_sequential_and_telemetry_at_most_once`**: 500 Call + 500 Principal sequential lifecycles; proves `Weak::strong_count() == 0` after retirement, `managed_connection_count() == 0`, `retired_connection_count() == 1000`, `ConnectionTerminated` emitted strictly once per connection, and re-entrant `TelemetrySink::record` querying coordinator state does not deadlock (`L1` dropped before sink invocation).
2. **`r2_stale_and_foreign_handles_cannot_retire_newer_or_other_supervisors`**: Proves stale/foreign `Arc` handles (including same `ConnectionId` after reuse and handles from another coordinator) return `Ok(false)` via `Arc::ptr_eq`.
3. **`r2_unresolved_failed_and_active_supervisors_never_retired_and_isolation_preserved`**: Proves active, `Failed/ConfirmedClean`, and `Failed/Unverified` supervisors are never retired, remain visible in `current_unresolved_connections()` and `drain()`, and preserve `request_external_isolation_handoff`.
4. **`r2_retirement_racing_with_begin_drain_preserves_exact_conservation_and_telemetry`**: Multi-threaded barrier race between concurrent `retire_closed_connection` and `begin_drain()` proving exact conservation (`retired_connection_count() + drain_report.initial_connections == admissions_accepted`) and strictly-once terminal telemetry.
5. **`gw22d_r2_completed_ws_sessions_do_not_accumulate_in_coordinator`**: Live WebSocket integration test verifying 20 completed synthetic sessions retire immediately and leave `drain_report.initial_connections == 0`.

---

## 4. Post-Fix Differential Conformance & Negative Controls

- **Oracle Negative Controls (`tests/test_gw2_2d_qualification_tools.py`):** **`9 / 9` PASSED** (including `test_p2_2_conservation_invariant_negative_controls_and_r1_compat`).
- **Cross-Implementation Differential (`gw2_2d_r2_differential_results.json`):** **`qualification_passed = true` (`54 / 54`)**:
  - `EXACT_PARITY`: **28** | `SEMANTIC_PARITY`: **13** | `INTENTIONAL_HARDENING`: **9** | `DOCUMENTED_TRANSPORT_DIFFERENCE`: **4**
  - `UNEXPECTED_DIVERGENCE`: **0** | `ORACLE_FAILURE`: **0** | `UNVERIFIED`: **0**

---

## 5. R1 vs. R2 Soak, Stress, Resource-Bounds & Performance Comparison

### A. Full 1,800-Second Continuous Mixed-Workload Soak (R1 vs. R2)

| Metric | R1 (`gw2_2d_r1_soak_1800s.json`) | R2 (`gw2_2d_r2_soak_1800s.json`) | Delta / Outcome |
| :--- | ---: | ---: | :--- |
| Duration (`full_30m_soak_status`) | `1,800.09 s` (`completed`) | `1,800.06 s` (`completed`) | Full 30-minute continuous run |
| Operations (`attempted == accounted`) | `48,189 / 48,189` | `47,412 / 47,412` | Exact reconciliation (`0` errors) |
| Workload breakdown (`valid / 1007 / abrupt / idle`) | `33,756 / 4,819 / 4,819 / 4,795` | `33,201 / 4,741 / 4,741 / 4,729` | Identical mixed-workload distribution |
| `managed_supervisors` (min / med / max during soak) | *unbounded (grew to 48,189)* | **`3 / 5 / 8`** | Strictly bounded by 8 soak workers |
| `managed_supervisors` post-soak / `initial_connections` | `48,189` | **`0`** | **-100%** unbounded retention eliminated |
| `lifetime_admissions` / `retired_supervisors` | *not exposed in R1* | **`47,412 / 47,412`** | Exact 1:1 retirement conservation |
| Start RSS -> Median RSS -> Post-Soak RSS | `5.57 -> 20.641 -> 27.344 MB` | **`5.594 -> 9.660 -> 11.777 MB`** | **`-53.2%`** median, **`-56.9%`** post-soak |
| Peak RSS | `31.348 MB` | **`11.855 MB`** | **`-62.2%`** (`-19.49 MB`) |
| RSS trajectory (`first / Q1 / mid / Q3 / last`) | `7.84 / 19.09 / 20.64 / 23.50 / 26.74 MB` | **`7.26 / 9.10 / 9.68 / 11.20 / 11.37 MB`** | Plateaus (`+0.18 MB` in final 7.5 min) |
| Threads (min / max / post-soak) | `19 / 23 / 19` | **`11 / 14 / 12`** | Strictly bounded |
| OS Handles (min / max / post-soak) | `91 / 95 / 87` | **`83 / 87 / 79`** | Zero FD/socket leak |
| Post-soak internal drain (`total_shutdown_ms` / wall) | `133.89 ms` / `257.91 ms` | **`12.48 ms`** / **`100.40 ms`** | **`-90.7%`** drain latency (**10.7x faster**) |
| Final 6-Inventory Shutdown | `clean` (`rc=0`, `0` unresolved) | **`clean`** (`rc=0`, `0` unresolved) | All 6 inventories exact `0` / restored |

*(Measured observation on residual R2 RSS trajectory `7.26 -> 11.20 -> 11.37 MB`, post-soak `11.777 MB`: supervisor retention is directly proven `0` post-soak via `managed_supervisors = 0` and `Weak::strong_count() == 0` regression tests. Because the soak did not instrument per-subsystem heap attribution, this report does **not** conclusively attribute the remaining `+2.68 MB` working-set delta between Q1 (`9.10 MB`) and post-soak (`11.78 MB`) to a single cause; bounded `ReplayCache` occupancy and OS/allocator arena retention are plausible but unverified hypotheses.)*

### B. 1,000-Cycle Stress & Resource Bounds (`gw2_2d_r2_stress.json`, `gw2_2d_r2_resources.json`)
- **Stress (`1,000` cycles + slow-reader/writer):** `1,000 / 1,000` (`377.28 cycles/s`, `0` failed), `slow_reader_writer.passed = true`; post-cycles RSS **`7.27 MB`** (vs R1 `8.42 MB`), peak **`9.242 MB`** (vs R1 `10.23 MB`), `managed_supervisors = 0`, `lifetime_admissions = 1000`, `retired_supervisors = 1000`; shutdown `initial_connections = 0`, `lifetime_admissions = 1002`, `retired_supervisors = 1002`, `total_shutdown_ms = 0.161 ms` (vs R1 `0.78 ms`).
- **Resource Bounds (`1, 8, 16, 32, 64` + 65th rejected):** Rust steady `N=64` RSS `14.676 MB` (`managed_supervisors = 64`), post-cleanup `6.453 MB` (`managed_supervisors = 0`, `retired_supervisors = 121`, `lifetime_admissions = 121`), 65th rejected `true` on both Rust and Python; shutdown `initial_connections = 0`, `total_shutdown_ms = 0.194 ms`, `QUALIFIED`.

### C. Post-Fix Performance (3 Repetitions, Single-Host Pilot Evidence — `gw2_2d_r2_perf.json`)

| Metric (median of 3 reps; max = worst-of-3) | R2 Rust 2w | R2 Rust 1w (matched) | R2 Python 1w |
| :--- | :--- | :--- | :--- |
| Connect -> `session.ready` p50/p95/p99/max | `1.401 / 3.627 / 26.066 / 139.952 ms` (`306.2/s`) | `1.471 / 2.394 / 3.674 / 11.722 ms` (`374.6/s`) | `2.835 / 3.822 / 4.091 / 4.732 ms` (`199.3/s`) |
| `call.start` RTT p50/p95/p99/max | `0.236 / 0.319 / 0.339 / 0.358 ms` | `0.249 / 0.321 / 0.469 / 0.504 ms` | `0.505 / 0.661 / 0.871 / 1.085 ms` |
| `call.end` RTT p50/p95/p99/max | `0.210 / 0.285 / 0.306 / 0.445 ms` | `0.213 / 0.260 / 0.310 / 0.470 ms` | `0.461 / 0.543 / 0.622 / 0.776 ms` |
| `session.ping` RTT p50/p95/p99/max | `0.181 / 0.230 / 0.289 / 0.371 ms` (`4,959.8/s`) | `0.186 / 0.243 / 0.324 / 2.108 ms` (`4,762.8/s`) | `0.376 / 0.486 / 0.617 / 10.242 ms` (`2,580.5/s`) |
| Idle / Active-8 RSS | `5.57 / 7.08 MB` | `5.54 / 7.05 MB` | `37.00 / 40.83 MB` |
| Shutdown under 8 active (wall) | `512.9 ms` (`initial=8, retired=61, clean`) | `520.3 ms` (`initial=8, retired=61, clean`) | `184.9 ms` (`rc=0`, uvicorn cancel) |

*(Every Rust shutdown under 8 active connections verified `lifetime_admissions = 69`, `retired_supervisors = 61`, `initial_connections = 8`, `managed_supervisors = 8`, `force_closed = 8`, `status = "clean"` — proving all 61 completed sessions retired while all 8 active sessions were faithfully drained.)*

---

## 6. Failed-but-Resource-Verified Retention Boundary, Closed P2 Diagnostics & Perf Outlier Check

### A. Failed-but-Resource-Verified Retention (§4 Audit)
- **Scope of Bounded `O(1)` Retirement:** Targeted retirement applies strictly to **`Closed/ConfirmedClean` + lease-released** connections (which covers 100% of normal closes, protocol rejections `1007`/`1008`/`1009`, abrupt client disconnects, idle timeouts, and pre-upgrade cancellations).
- **Intentional Retention of `Failed/ConfirmedClean`:** Deterministic regression test `r2_repeated_failed_but_resource_verified_retains_entries_per_core_contract_while_releasing_leases` (`crates/kaiwen-core/tests/gw2_2d_r2_supervisor_retirement.rs`, `5/5` passed) verifies that repeated `CleanupOutcome::FailedButResourceVerified` outcomes (and `ws.rs` `UpgradeOutcome::TimedOut` with verified socket drop) release capacity leases immediately (`active_connections == 0`, `quarantined_connections == 0`), but remain intentionally retained in `guard.supervisors` as required by the accepted GW1.3-B2 Core contract (`is_live_unresolved`, `telemetry_snapshot().unresolved_connections`, `DrainReport.failed_outcomes`, `DrainReport.unresolved_connections`, `ShutdownOutcome::Unresolved`).
- **Operational Implication:** Broadening retirement to `Failed/ConfirmedClean` would silently alter accepted GW1.3-B2 unresolved/drain semantics and is therefore **not** performed here. Long-lived production daemons experiencing repeated `Failed/ConfirmedClean` outcomes will retain those entries until drain/restart; changing that policy requires an explicit future maintainer decision / ADR defining a bounded historical-failure accounting model.

### B. Closed P2 Diagnostics & Evidence Validity
- **P2-1 (`gw2_2d_qual_server.rs`):** Added `managed_supervisors`, `lifetime_admissions`, and `retired_supervisors` to `ShutdownOutcome::Unresolved` and switched `METRICS` + shutdown JSON serialization to `Option` (`.ok()`), ensuring unavailable/poisoned metrics serialize as JSON `null` rather than fabricated `0` or `usize::MAX`.
- **P2-2 (`tools/benchmark_gw2_2d.py` & `tests/test_gw2_2d_qualification_tools.py`):** Strengthened `_check_clean_shutdown` to verify `retired_supervisors + initial_connections == lifetime_admissions` (and reject `None`/non-integer values) whenever R2 conservation fields are present, while preserving historical R1 artifact compatibility. Added `test_p2_2_conservation_invariant_negative_controls_and_r1_compat` (`9/9` negative controls PASS). All **8/8** stored R1 and R2 JSON artifacts re-evaluated **`QUALIFIED` (`notes=[]`)**.
- **Evidence Validity:** Because these final updates touched only qualification-server JSON formatting, the Python evaluator, and unit tests (zero changes to `kaiwen-core` or `kaiwen-transport/src/` runtime behavior), all five stored R2 qualification artifacts remain directly applicable and unmodified.

### C. Controlled Two-Worker Connection-Latency Outlier Re-Check
- To inspect the single `139.952 ms` max / `26.066 ms` p99 spike in rep 2 of `rust_2w` in `gw2_2d_r2_perf.json` (without overwriting the stored artifact), a controlled 3-repetition re-run was executed on the same host:
  - `rust_2w` controlled re-check median: `p50=1.806 ms`, `p95=2.213 ms`, `p99=2.248 ms`, `max=3.823 ms` (`326.5/s`).
  - `rust_1w` controlled re-check median: `p50=1.914 ms`, `p95=3.687 ms`, `p99=3.985 ms`, `max=5.797 ms` (`289.9/s`).
  - `python_1w` controlled re-check median: `p50=3.216 ms`, `p95=4.178 ms`, `p99=5.308 ms`, `max=5.765 ms` (`172.6/s`).
- The single rep-2 spike did not reproduce under controlled repetition; no default worker-count changes or retrospective thresholds were introduced.

### D. Remaining Known Pilot Limitations
- Single-host Windows loopback measurements (real Linux `SIGTERM` validated in Linux CI); process-local replay and active-call registries; experimental opt-in synthetic transport only (Python `v0.1.0b2` remains the authoritative production baseline); `GW2.3` FFI/packaging and `ADR-0012`/`ADR-0013` remain `Proposed` and unstarted.

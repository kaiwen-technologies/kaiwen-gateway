# KAIWEN GATEWAY — GW2.2-D R1 Qualification Evidence Report

**Qualification Verdict:** `GATEWAY_GW2_2_D_R1_READY_FOR_FINAL_ACCEPTANCE` *(with 1 escalated long-lived memory-retention finding in `InstanceDrainCoordinator` documented in §6 for follow-up before long-running production deployment)*  
**Baseline `main` SHA:** `852cadbca042d31771b1d5de8a7a01889ea0d343` (`PR #104` — `GW2.2-C` merged & 7/7 post-merge CI verified)  
**Branch / Draft PR:** `feat/gw2-2d-qualification` — PR #105 (`OPEN`, Draft, **NOT merged**)  
**Harness Revision:** `gw2.2d-r1-oracle-hardened`  
**Authoritative Production Baseline:** Python `kaiwen-gateway==0.1.0b2` (unmodified)

---

## 1. Provenance & Evidence Artifacts

Preliminary measurements from initial PR #105 HEAD `12b284500089a9a1b8dee17dd2b77bf41cff0463` are preserved unmodified for auditability; authoritative R1 measurements were regenerated using the oracle-hardened harness:

- **Preliminary (retained, `12b2845`):**
  - `docs/planning/artifacts/gw2_2d_preliminary_differential_results.json`
  - `docs/planning/artifacts/gw2_2d_preliminary_benchmark_results.json` *(60.0 s soak)*
- **Authoritative R1 (oracle-hardened):**
  - `docs/planning/artifacts/gw2_2d_differential_results.json` *(54 live cases, per-endpoint oracle validation)*
  - `docs/planning/artifacts/gw2_2d_r1_resources.json` *(`1, 8, 16, 32, 64` sessions + 65th rejection)*
  - `docs/planning/artifacts/gw2_2d_r1_perf.json` *(Rust 2-worker, matched Rust 1-worker, Python 1-worker; 3 reps)*
  - `docs/planning/artifacts/gw2_2d_r1_stress.json` *(1,000 validated cycles + slow-reader/slow-writer)*
  - `docs/planning/artifacts/gw2_2d_r1_soak_1800s.json` *(1,800.09 s continuous soak, 179 10-second telemetry samples)*

### Host & Toolchain Manifest
- **OS:** `Windows-11-10.0.26300-SP0` (x86_64) | **CPU:** `12th Gen Intel(R) Core(TM) i5-12450H` (8C/12T) | **RAM:** `15.74 GiB`
- **Rust:** `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, `--release` build (`target/release/examples/gw2_2d_qual_server.exe`)
- **Python:** `Python 3.12.13` (`uv`), `uvicorn 0.54.0` (single worker, `ws="websockets"`), `websockets 15.0.1`

### Exact Reproduction Commands
```powershell
cargo build --release --example gw2_2d_qual_server --locked
uv run --no-sync pytest tests/test_gw2_2d_qualification_tools.py -v
uv run --no-sync python tools/qualify_gw2_2d_differential.py
uv run --no-sync python tools/benchmark_gw2_2d.py --mode resources --output docs/planning/artifacts/gw2_2d_r1_resources.json
uv run --no-sync python tools/benchmark_gw2_2d.py --mode perf --repetitions 3 --output docs/planning/artifacts/gw2_2d_r1_perf.json
uv run --no-sync python tools/benchmark_gw2_2d.py --mode stress --lifecycle-cycles 1000 --output docs/planning/artifacts/gw2_2d_r1_stress.json
uv run --no-sync python tools/benchmark_gw2_2d.py --mode soak --soak-seconds 1800 --sample-interval 10.0 --output docs/planning/artifacts/gw2_2d_r1_soak_1800s.json
cargo test -p kaiwen-transport --test gw2_2d_qualification --locked
```

---

## 2. R1 Oracle Hardening & Negative-Control Results (`tests/test_gw2_2d_qualification_tools.py`)

Before fixing `tools/qualify_gw2_2d_differential.py` and `tools/benchmark_gw2_2d.py`, red-first reproduction confirmed that the preliminary `_classify()` returned `EXACT_PARITY` when both endpoints identically failed (`upgraded=False, http_status=500, error='TimeoutError'`).

After remediation, all **8/8** deterministic negative-control tests pass:
1. `test_p1a_matching_timeouts_never_classify_as_parity` -> **PASS** (`ORACLE_FAILURE`)
2. `test_p1a_matching_unexpected_upgrade_failure_and_wrong_http_status_fail_oracle` (`403`/`500`/`None`) -> **PASS** (`ORACLE_FAILURE`)
3. `test_p1a_matching_wrong_message_or_missing_response_fail_oracle` (wrong event, redundant `connection_id` key, omitted response) -> **PASS** (`ORACLE_FAILURE`)
4. `test_p1a_matching_wrong_close_code_and_security_violation_fail_oracle` -> **PASS** (`ORACLE_FAILURE`)
5. `test_p1a_matching_false_exclusivity_and_wrong_expected_diff_fail_oracle` -> **PASS** (`ORACLE_FAILURE`)
6. `test_p1c_collision_rejection_classifier_rejects_arbitrary_exceptions` (only `HTTP 403` passes; `500`/`503`/`TimeoutError`/`ConnectionRefusedError` rejected) -> **PASS**
7. `test_p1b_strict_response_validators_reject_invalid_frames` (`session.ready`/`session.pong`/`call.started`/`call.ended`) -> **PASS**
8. `test_p1b_qualification_evaluator_fails_on_errors_leaks_and_marks_short_soak_partial` (`QUALIFIED` vs `PARTIALLY_QUALIFIED` vs `FAILED`) -> **PASS**

---

## 3. Corrected Cross-Implementation Differential Conformance (54 Live Cases)

Every endpoint is independently validated against its explicit `ExpectedEndpointOutcome` (upgrade, HTTP status, exact JSON key sets, field values/types, `close_initiator`, `server_close_code`, and `extra` causality assertions) BEFORE differential classification.

| Classification | Count | Notes |
| :--- | ---: | :--- |
| `EXACT_PARITY` | **28** | Oracle-verified identical wire JSON, key sets, close initiator, close code & reason |
| `SEMANTIC_PARITY` | **13** | Oracle-verified identical wire JSON & close codes (`1007`/`1009`); sanitized reason phrasing differs |
| `INTENTIONAL_HARDENING` | **9** | Both Python and Rust independently matched their explicit contracts (Rust `1007` hardening) |
| `DOCUMENTED_TRANSPORT_DIFFERENCE` | **4** | Both Python and Rust independently matched their explicit contracts (`-0`, `10^400`) |
| `UNEXPECTED_DIVERGENCE` | **0** | Zero unexpected divergences |
| `ORACLE_FAILURE` | **0** | Zero oracle failures |
| `UNVERIFIED` | **0** | All 54 corpus cases executed and verified |

- **P1-C Active-Call Exclusivity (`valid_logical_call_end_retains_exclusivity`):** Verified on both Python and Rust that same-call reconnect while WS remains open after logical `call.end` fails strictly with **`http_403`**, original `session.end` closes with `1000`, and a **fresh single-use token** succeeds after transport teardown (`EXACT_PARITY`).

---

## 4. Previous Preliminary vs. Regenerated R1 Performance (3 Repetitions)

`p50`, `p95`, `p99`, and `ops/s` report median across 3 repetitions; `max` reports worst-of-3 maximum (`0` errors across all runs). Single-host pilot data only — not universal claims or production SLAs. Rust `2-worker` and matched Rust `1-worker` are reported alongside single-worker Python `uvicorn`.

| Metric | Prelim Rust 2w (`12b2845`) | R1 Rust 2w (validated) | R1 Rust 1w (matched) | R1 Python 1w (validated) |
| :--- | :--- | :--- | :--- | :--- |
| Connect -> `session.ready` p50/p95/p99/max | `1.461 / 1.834 / 2.011 / 4.800 ms` (`410.9/s`) | `1.534 / 1.875 / 3.977 / 6.685 ms` (`374.7/s`) | `1.520 / 1.864 / 2.734 / 6.576 ms` (`372.4/s`) | `3.003 / 4.191 / 4.505 / 10.504 ms` (`175.5/s`) |
| `call.start` RTT p50/p95/p99/max | `0.195 / 0.318 / 0.337 / 0.488 ms` | `0.209 / 0.315 / 0.365 / 0.532 ms` | `0.218 / 0.336 / 0.398 / 0.526 ms` | `0.572 / 0.814 / 1.216 / 4.561 ms` |
| `call.end` RTT p50/p95/p99/max | `0.176 / 0.279 / 0.289 / 0.303 ms` | `0.194 / 0.280 / 0.362 / 0.574 ms` | `0.204 / 0.301 / 0.306 / 0.356 ms` | `0.516 / 0.701 / 0.825 / 1.520 ms` |
| `session.ping` RTT p50/p95/p99/max | `0.121 / 0.212 / 0.248 / 0.424 ms` (`6,759.6/s`) | `0.179 / 0.247 / 0.266 / 2.167 ms` (`4,937.4/s`) | `0.177 / 0.249 / 0.310 / 2.304 ms` (`4,994.1/s`) | `0.417 / 0.521 / 0.576 / 1.355 ms` (`2,259.7/s`) |
| Idle / Active-8 RSS | `5.55 / 7.11 MB` | `5.54 / 7.11 MB` | `5.51 / 7.07 MB` | `36.92 / 40.70 MB` |
| Shutdown under 8 active (wall) | `534.9 ms` *(500 ms grace)* | `530.1 ms` *(500 ms grace, Clean)* | `528.5 ms` *(500 ms grace, Clean)* | `247.1 ms` *(uvicorn cancel, rc=0)* |

*(Note: Shutdown timings reflect differing policies — Rust enforces a 500 ms cooperative drain grace before forced closure; Python `uvicorn` cancels immediately on `should_exit` — and are not directly comparable as identical workloads.)*

---

## 5. Resource-Bound Qualification (`1, 8, 16, 32, 64` Sessions, Configured Ceiling = 64)

| Concurrency (`N`) | Rust Steady RSS / Thr / Hdl | Rust Post-Cleanup RSS / Thr / Hdl | Python Steady RSS / Thr / Hdl | Python Post-Cleanup RSS / Thr / Hdl |
| ---: | :---: | :---: | :---: | :---: |
| Baseline (`0`) | `5.57 MB / 6 / 72` | — | `36.85 MB / 6 / 179` | — |
| `1` | `6.03 MB / 7 / 74` | `6.05 MB / 7 / 73` | `37.18 MB / 6 / 182` | `37.20 MB / 6 / 181` |
| `8` | `7.03 MB / 7 / 81` | `6.04 MB / 7 / 73` | `38.78 MB / 6 / 203` | `38.80 MB / 6 / 195` |
| `16` | `8.13 MB / 7 / 89` | `6.12 MB / 7 / 73` | `42.02 MB / 6 / 243` | `42.10 MB / 6 / 227` |
| `32` | `10.35 MB / 7 / 106` | `6.37 MB / 7 / 73` | `43.87 MB / 6 / 275` | `43.91 MB / 6 / 243` |
| `64` (+65th rej.) | `14.77 MB / 8 / 140` | `6.69 MB / 8 / 74` | `52.19 MB / 6 / 385` | `52.33 MB / 6 / 321` |

- **65th connection saturation rejection:** `True` (HTTP `403`/`503`) on both Rust (`pid=27244`, Clean shutdown in `3.60 ms`) and Python (`pid=14276`, `rc=0` in `231.1 ms`).
- **Rust post-cleanup internal inventories (all 5 levels):** Exact `0` active leases/calls/WS tasks/auth/teardown ops and full permits (`128/64/64/64`).

---

## 6. Stress & Full 1,800-Second (30-Minute) Continuous Soak Evidence

### A. 1,000-Cycle Stress & Slow-Reader/Slow-Writer (`gw2_2d_r1_stress.json`)
- **Lifecycle Stress:** **`1,000 / 1,000`** strictly validated cycles (`failed=0`) in `2.422 s` (`412.89 cycles/s`); post-cycles all 6 internal inventories `0`/restored, RSS `8.42 MB` (peak `10.23 MB`).
- **Slow-Writer / Slow-Reader:** `passed=True` (150 ms delayed 2-fragment JSON reassembly + 16 pipelined pings drained after 150 ms pause).
- **Shutdown:** `status="clean"`, `initial_connections=1002`, `total_shutdown_ms=0.78 ms`, `exit_code=0`.

### B. Full 1,800.09-Second (30-Minute) Continuous Mixed-Workload Soak (`gw2_2d_r1_soak_1800s.json`)
- **Duration:** **`1,800.09 s`** continuous single-process run (`pid=4236`, `full_30m_soak_status="completed"`).
- **Exact Operation Reconciliation (`attempted == accounted`):**
  - `attempted_operations`: **`48,189`** | `accounted_operations`: **`48,189`**
  - `valid_cycles` (strictly validated): **`33,756`**
  - `invalid_rejected_1007` (duplicate keys): **`4,819`**
  - `abrupt_disconnects` (verified `session.ready` + `call.started` pre-drop): **`4,819`**
  - `idle_expired_1000` (2 s idle timeout): **`4,795`**
  - `unexpected_errors`: **`0`**
- **10-Second Periodic Telemetry Summary (`179` samples):**
  - `rss_mb`: min `7.84 MB`, median `20.64 MB`, max `31.22 MB` (overall peak `31.35 MB`, post-soak `27.34 MB`)
  - `cpu_pct`: median `4.06%`, max `8.11%` (cumulative `76.08 s` CPU over `1,800 s` wall)
  - `threads`: min `19`, max `23` (post-soak `19` — completely flat)
  - `handles_or_fds`: min `91`, max `95` (post-soak `87` — completely flat, zero FD/socket leak)
  - `active_leases` / `active_calls` / `active_ws_tasks` during soak: `4–8` (across 8 soak workers); post-soak: **`0 / 0 / 0`**; permits restored **`128 / 64 / 64 / 64`**.
- **Final 6-Inventory Shutdown:** `status="clean"`, `unresolved_connections=0`, `http_unreconciled=0`, `active_calls=0`, `active_leases=0`, `active_ws_tasks=0`, `in_flight_auth_ops=0`, `in_flight_teardown_ops=0`, permits `128/64/64/64`, `initial_connections=48189`, `total_shutdown_ms=133.89 ms`, `process_exit_wall_ms=257.91 ms`, `exit_code=0`.

### C. Escalated Finding from 30-Minute Soak (Honest Root-Cause Disclosure)
- **Observation:** While OS handles (`87`), threads (`19`), active leases (`0`), active calls (`0`), and permits (`128/64/64/64`) remained strictly bounded and returned to zero, Rust RSS rose from `5.57 MB` baseline to `27.34 MB` post-soak (`peak 31.35 MB`) across `48,189` lifetime connections (`~450 bytes/connection`), and `shutdown.initial_connections` reported `48,189` (`total_shutdown_ms=133.89 ms` on an idle post-soak server).
- **Root Cause:** `InstanceDrainCoordinator` (`crates/kaiwen-core/src/draining.rs`) retains completed `Arc<ConnectionSupervisor>` entries in its managed map for the lifetime of the coordinator until `drain()` executes.
- **Disposition:** Per GW2.2-D scope rules (no production runtime redesign in a qualification PR), this is **not** hidden or misattributed to OS allocator retention. It is explicitly escalated as a **P1-for-long-lived-daemons / bounded follow-up item** to prune `ConfirmedClean` closed supervisors from `InstanceDrainCoordinator` (while preserving cumulative telemetry counters and quarantine retention for unresolved supervisors) prior to long-running production deployment.

---

## 7. GW2.2-D Requirement Traceability Matrix

| Requirement | Test / Workload ID | Source File | Environment | Evidence / Result | Status | Remaining Limitation |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| Differential valid/invalid/numeric/security (54 cases) | `qualify_gw2_2d_differential` | `tools/qualify_gw2_2d_differential.py` | Win11 loopback | `28 EXACT`, `13 SEMANTIC`, `9 HARDENING`, `4 TRANSPORT_DIFF`, `0 ORACLE_FAILURE` | **PASS** | Single-host loopback |
| Oracle negative controls (P1-A/B/C) | `test_gw2_2d_qualification_tools` | `tests/test_gw2_2d_qualification_tools.py` | Win11 + Linux CI | `8/8` negative controls passed | **PASS** | None |
| Concurrent replay & active-call collision | `gw22d_concurrent_replay_collision_invalid_and_capacity_stress` | `crates/kaiwen-transport/tests/gw2_2d_qualification.rs` | Win11 + Linux CI | 16-way replay -> 1 winner; 12-way collision -> 1 winner | **PASS** | Process-local replay/call registries |
| Tenant & global capacity saturation | `gw22d_concurrent_replay_collision_invalid_and_capacity_stress`, `--mode resources` | `gw2_2d_qualification.rs`, `benchmark_gw2_2d.py` | Win11 + Linux CI | `max_per_tenant=2`, `max_conns=4`, `65th` rejected at `N=64` | **PASS** | Configured pilot ceiling |
| Pending handshake & HTTP saturation | `gw22b_live_ws_runtime_bounds_*` *(accepted GW2.2-B regression)* | `crates/kaiwen-transport/tests/gw2_2b_live_websocket.rs` | Win11 + Linux CI | HTTP/handshake/auth semaphore saturation returns `503` | **PASS** | Existing GW2.2-B coverage |
| Blocking auth/admission/disconnect & mid-op disconnect | `gw22b_r1_p1a_*`, `gw22b_p0_*`, `gw22b_p1_*` *(accepted GW2.2-B R1)* | `crates/kaiwen-transport/tests/gw2_2b_live_websocket.rs` | Win11 + Linux CI | Bounded blocking permits + clean rollback | **PASS** | Pilot teardown-capacity coupling |
| Slow readers & slow writers | `run_slow_reader_writer_scenario` (`--mode stress`) | `tools/benchmark_gw2_2d.py` | Win11 loopback | 150 ms delayed fragments + 16 pipelined pings `passed=True` | **PASS** | Synthetic loopback pacing |
| Fragmented, oversized & invalid UTF-8 | `valid_fragmented_text_frame`, `inv_oversized_65537_bytes`, `inv_raw_invalid_utf8` | `tools/qualify_gw2_2d_differential.py` | Win11 loopback | Reassembled / `1009` / `1007` verified on both runtimes | **PASS** | None |
| Resource bounds (`1, 8, 16, 32, 64`) | `--mode resources` | `tools/benchmark_gw2_2d.py` | Win11 loopback | RSS/peak/threads/handles & all 6 internal inventories restored | **PASS** | Single-host Windows |
| Performance (3 reps, 1w & 2w) | `--mode perf --repetitions 3` | `tools/benchmark_gw2_2d.py` | Win11 loopback | Rust 2w, Rust 1w, Python 1w measured (`0` errors) | **PASS** | Single-host pilot evidence |
| Stress (`>= 1,000` lifecycle cycles) | `--mode stress --lifecycle-cycles 1000` | `tools/benchmark_gw2_2d.py` | Win11 loopback | `1,000/1,000` (`412.9/s`, `0` failed, Clean shutdown) | **PASS** | None |
| Full 30-minute continuous soak | `--mode soak --soak-seconds 1800` | `tools/benchmark_gw2_2d.py` | Win11 loopback | `1,800.09 s`, `48,189/48,189` accounted, `0` errors, Clean shutdown | **PASS** | Escalated `InstanceDrainCoordinator` lifetime entry retention (~450 B/conn) |
| Mixed shutdown, 6 inventories & unresolved | `gw22d_mixed_state_shutdown_*`, `gw22d_subprocess_*`, `gw22b_live_ws_socket_drop_*` | `gw2_2d_qualification.rs`, `gw2_2b_live_websocket.rs` | Win11 + Linux CI | All 6 Clean inventories verified; unresolved -> non-Clean | **PASS** | None |
| Real Linux OS-process `SIGTERM` | `gw21_linux_sigterm_*`, `gw22b_linux_sigterm_*` *(accepted GW2.1/GW2.2-B)* | `gw2_1_http_server.rs`, `gw2_2b_live_websocket.rs` | Linux `ubuntu-latest` CI | Real `SIGTERM` exits `0` Clean | **PASS** | Windows OS-signal parity not claimed |

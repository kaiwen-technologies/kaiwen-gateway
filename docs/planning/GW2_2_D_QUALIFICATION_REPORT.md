# KAIWEN GATEWAY — GW2.2-D Qualification Evidence Report

**Qualification Verdict:** `GATEWAY_GW2_2_D_PARTIALLY_QUALIFIED` *(all mandatory correctness, differential, stress-cycle, resource-bound, performance, and 6-inventory shutdown gates passed; full 30-minute continuous soak remains Pending due to session wall-clock execution budget — 60.0 s bounded soak completed with 0 errors)*  
**Baseline `main` SHA:** `852cadbca042d31771b1d5de8a7a01889ea0d343` (`PR #104` — `GW2.2-C` merged & 7/7 post-merge CI verified)  
**Branch:** `feat/gw2-2d-qualification`  
**Authoritative Production Baseline:** Python `kaiwen-gateway==0.1.0b2` (unmodified)  
**Qualification Plan:** `docs/planning/GW2_2_D_QUALIFICATION_PLAN.md`  
**Machine-Readable Artifacts:**
- Differential conformance: `docs/planning/artifacts/gw2_2d_differential_results.json`
- Resource, performance, stress & soak: `docs/planning/artifacts/gw2_2d_benchmark_results.json`

---

## 1. Environment Manifest & Reproduction Commands

- **Host OS:** `Windows-11-10.0.26300-SP0` (x86_64)
- **CPU:** `12th Gen Intel(R) Core(TM) i5-12450H` (8 physical cores, 12 logical processors)
- **Memory:** `15.74 GiB` RAM
- **Rust Toolchain:** `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, `cargo 1.99.1 (5f94df478 2026-08-27)`
- **Rust Build Profile:** `release` (`target/release/examples/gw2_2d_qual_server`), `2` Tokio worker threads
- **Python Runtime:** `Python 3.12.13` (`uv`-managed), `uvicorn 0.54.0` (single worker, `ws="websockets"`), `websockets 15.0.1`
- **Shared Security Configuration (both runtimes):** Loopback-only (`127.0.0.1`), HMAC-SHA256 bearer auth, single-use replay protection enabled, active-call exclusivity enabled, explicit capacity limits (`max_concurrent_connections=64`, `max_connections_per_tenant=64`, Rust `max_http=128`, `max_handshakes=64`, `max_auth=64`).

### Reproduction Commands
```powershell
cargo build --release --example gw2_2d_qual_server --locked
uv run --no-sync python tools/qualify_gw2_2d_differential.py
uv run --no-sync python tools/benchmark_gw2_2d.py --repetitions 3 --lifecycle-cycles 1000 --soak-seconds 60
cargo test -p kaiwen-transport --test gw2_2d_qualification --locked
```

---

## 2. Cross-Implementation Differential Conformance Matrix (54 Cases)

Executed live against Python `uvicorn` (`/ws/synthetic/v1`) and release-mode Rust `gw2_2d_qual_server` (`/ws/synthetic/v1`) over real loopback TCP/WebSocket connections (`tools/qualify_gw2_2d_differential.py`).

| Classification | Count | Summary |
| :--- | ---: | :--- |
| `EXACT_PARITY` | **28** | Identical normalized wire JSON, exact key sets, close codes, and close reasons |
| `SEMANTIC_PARITY` | **13** | Identical wire JSON & close codes (`1007`/`1009`); sanitized close-reason phrasing differs |
| `INTENTIONAL_HARDENING` | **9** | Pre-declared Rust security hardening (`1007`): duplicate root/nested keys, nesting depth `> 16`, identity spoofing on `session.ping`/`session.end` |
| `DOCUMENTED_TRANSPORT_DIFFERENCE` | **4** | Pre-declared `serde_json` numeric boundaries (`1007`): `-0` in `seq`/`code`, `10^400` in `metadata`/ignored fields |
| `UNEXPECTED_DIVERGENCE` | **0** | Zero unexpected divergences |
| `UNVERIFIED` | **0** | All 54 corpus cases executed |

- **Raw invalid UTF-8 text frame (`inv_raw_invalid_utf8`):** Both Python and Rust closed with RFC 6455 `1007` (`SEMANTIC_PARITY`; Python empty reason vs Rust `"Invalid UTF-8 payload"`).
- **Oversized 65,537-byte text frame (`inv_oversized_65537_bytes`):** Both Python and Rust closed with RFC 6455 `1009` (`SEMANTIC_PARITY`).
- **Logical `call.end` ownership (`valid_logical_call_end_retains_exclusivity`):** Both Python and Rust rejected a duplicate `(tenant_id, call_id)` connection while the WebSocket remained open after logical `call.end`, and both permitted reconnection after transport closure (`EXACT_PARITY`).
- **Secret-safety:** Zero occurrences of HMAC secrets or raw untrusted payloads in any close reason.

---

## 3. Resource-Bound Qualification (`1, 8, 16, 32, 64` Simultaneous Sessions)

Measured with explicit matching capacity limits (`max_conns=64`, `max_per_tenant=64`, `max_http=128`, `max_auth=64`). No limits were raised to hide saturation; the 65th concurrent session was rejected (`saturation_65th_rejected=true`) on both runtimes.

| Concurrency (`N`) | Rust Steady RSS / Peak (MB) | Rust Post-Cleanup RSS (MB) | Rust Handles (Steady -> Post) | Python Steady RSS / Peak (MB) | Python Post-Cleanup RSS (MB) | Python Handles (Steady -> Post) |
| ---: | ---: | ---: | :---: | ---: | ---: | :---: |
| Baseline (`0`) | `5.55 / 5.55` | — | `70` | `37.22 / 37.22` | — | `179` |
| `1` | `6.03 / 6.03` | `5.91` | `74 -> 73` | `37.54 / 37.54` | `37.55` | `182 -> 181` |
| `8` | `7.03 / 7.03` | `6.08` | `81 -> 76` | `39.10 / 39.10` | `39.12` | `203 -> 195` |
| `16` | `8.21 / 8.21` | `6.20` | `92 -> 76` | `42.42 / 42.42` | `42.55` | `243 -> 227` |
| `32` | `10.42 / 10.42` | `6.45` | `109 -> 78` | `44.35 / 44.35` | `44.43` | `275 -> 243` |
| `64` (+65th rej.) | `14.86 / 14.86` | `6.81` | `144 -> 79` | `52.47 / 52.47` | `52.82` | `385 -> 321` |

- **Rust Internal Inventories at Post-Cleanup (all 5 levels):** `active_leases=0`, `active_calls=0`, `active_ws_tasks=0`, `in_flight_auth_ops=0`, `in_flight_teardown_ops=0`, `available_http_permits=128`, `available_handshake_permits=64`, `available_auth_permits=64`, `available_teardown_permits=64`.
- **Memory Interpretation:** Both Rust (`5.55 -> 6.81 MB`, `+1.26 MB` allocator high-water retention across 121 sessions) and Python (`37.22 -> 52.82 MB`, CPython arena retention) retain allocator working-set pages after burst cleanup; neither demonstrates a resource leak when verified alongside bounded handle return and zero internal lease/call retention.

---

## 4. Python-vs-Rust Performance Benchmark (3 Repetitions: Median p50/p95/p99, Worst-of-3 Max)

Single-host loopback comparison (`Windows-11`, `i5-12450H`, release-mode Rust `2` Tokio workers vs single-worker Python `uvicorn`, warm-up + `3` repetitions, `0` errors across all repetitions). `p50`, `p95`, `p99`, and `ops/s` report the median across the 3 repetitions; `max` reports the worst-case maximum across all 3 repetitions. These are single-host pilot measurements, not universal claims or production SLAs.

| Metric | Rust (Release) p50 / p95 / p99 / max | Python (`uvicorn`) p50 / p95 / p99 / max |
| :--- | :--- | :--- |
| Connect -> `session.ready` (50/rep) | `1.461 / 1.834 / 2.011 / 4.800 ms` (`410.9 ops/s`) | `3.047 / 4.163 / 5.157 / 5.232 ms` (`190.8 ops/s`) |
| `call.start` -> `call.started` RTT (50/rep) | `0.195 / 0.318 / 0.337 / 0.488 ms` | `0.530 / 0.781 / 0.851 / 0.956 ms` |
| `call.end` -> `call.ended` RTT (50/rep) | `0.176 / 0.279 / 0.289 / 0.303 ms` | `0.490 / 0.689 / 0.964 / 1.022 ms` |
| `session.ping` -> `session.pong` RTT (300/rep) | `0.121 / 0.212 / 0.248 / 0.424 ms` (`6,759.6 msgs/s`) | `0.393 / 0.513 / 0.594 / 1.405 ms` (`2,457.1 msgs/s`) |
| Idle / Active-8 RSS | `5.55 MB / 7.11 MB` | `37.11 MB / 41.38 MB` |
| Shutdown under 8 active calls (wall) | `534.9 ms` *(includes `500 ms` configured drain grace; `status="clean"`, `force_closed=8`)* | `214.5 ms` *(uvicorn immediate cancellation, `exit_code=0`)* |

---

## 5. Stress, Bounded Soak & Shutdown Qualification

### A. Stress & Bounded Soak (`tools/benchmark_gw2_2d.py`, Release Rust)
- **Lifecycle Stress:** **`1,000 / 1,000`** completed cycles (`failed=0`) in `2.185 s` (`457.68 cycles/s`); post-cycles RSS `8.84 MB` (peak `10.67 MB`), all 6 internal inventories `0`/restored.
- **Bounded Mixed Soak:** **`60.0 s`** actual continuous execution (**3,534** mixed sessions: `2,604` valid full lifecycles, `353` duplicate-key `1007` rejections, `353` abrupt TCP disconnects during active calls, `224` idle-timeout `1000` expiries, **`0` unexpected errors**).
  - Post-soak RSS: `13.57 MB` (peak `14.33 MB`, `101` handles), all 6 internal inventories `0`/restored.
  - Final shutdown across `4,534` lifetime connections: `status="clean"`, `total_shutdown_ms=3.70 ms`, `process_exit_wall_ms=11.60 ms`, `exit_code=0`.
- **30-Minute Soak Disposition:** **Pending.** The 60.0 s run proves bounded stability across 4,534 cumulative sessions, but does **not** substitute for a full 30-minute continuous soak. Full 30-minute soak execution remains pending under an explicit manual/overnight invocation (`uv run --no-sync python tools/benchmark_gw2_2d.py --soak-seconds 1800`).

### B. Deterministic Rust Auth, Admission & 6-Inventory Shutdown Suite (`crates/kaiwen-transport/tests/gw2_2d_qualification.rs`)
- `gw22d_concurrent_replay_collision_invalid_and_capacity_stress`: 16-way concurrent same-token replay storm (`1` winner, `15` rejected), 12-way concurrent active-call collision (`1` winner, `11` rejected), invalid signature & expired token rejections (`0` upgrades), tenant (`max_per_tenant=2`) and global (`max_conns=4`) saturation enforcement, followed by 6-inventory `ShutdownOutcome::Clean`.
- `gw22d_mixed_state_shutdown_and_six_clean_inventories`: Simultaneous idle WS + active `Connected` call + logically ended `Disconnected` call with open WS + raw partial HTTP header socket + repeated shutdown triggers -> `ShutdownOutcome::Clean` with all 6 inventories restored.
- `gw22d_subprocess_qual_server_clean_shutdown_all_inventories`: Cross-platform subprocess test verifying `LISTENING`, live `METRICS` (`active_leases=1`, `active_calls=1`, `active_ws_tasks=1`), and `SHUTDOWN_METRICS` (`status="clean"`, all 6 inventories `0`/restored, `exit_code=0`).
- **Linux OS-Process `SIGTERM` Evidence:** Preserved and executed in GitHub Actions `ubuntu-latest` CI via `gw2_1_http_server` and `gw2_2b_live_websocket` Unix-only `SIGTERM` subprocess tests (Windows OS-signal parity is not claimed).

---

## 6. Known Limitations & Remaining Pending Items
1. **30-Minute Continuous Soak:** Pending (60.0 s bounded soak completed; full 1,800 s soak requires manual/overnight run).
2. **Pilot Capacity Coupling:** Preserved as accepted in `GW2.2-B` R1 (`live_sessions + in_flight_teardowns <= max_concurrent_auth_operations`).
3. **Scope Boundaries:** Single-host loopback only; no TLS, OIDC, KMS, PQC, Events/Notifications WS, Voice media frames, or PyO3/FFI Python runtime migration (`GW2.3+`).

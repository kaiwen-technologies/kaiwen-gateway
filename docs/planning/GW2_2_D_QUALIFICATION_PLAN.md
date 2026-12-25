# KAIWEN GATEWAY — GW2.2-D Qualification Plan

**Status:** Active Qualification Plan (defined prior to benchmark & harness execution)  
**Baseline `main` SHA:** `852cadbca042d31771b1d5de8a7a01889ea0d343` (`PR #104` — `GW2.2-C` merged & 7/7 post-merge CI verified)  
**Target Branch:** `feat/gw2-2d-qualification`  
**Authoritative Production Baseline:** Python `kaiwen-gateway==0.1.0b2` (unmodified)  
**Candidate Under Qualification:** Rust `kaiwen-core` + `kaiwen-transport` (`GW2.1` + `GW2.2-A/B/C`)

---

## 1. Qualification Objective & Principles

`GW2.2-D` is a bounded evidence and qualification phase. It evaluates whether the accepted `GW2.2` Rust WebSocket transport (`/ws/synthetic/v1`) behaves correctly, predictably, and within its documented resource bounds compared to the authoritative Python `v0.1.0b2` synthetic endpoint.

- No speculative redesign, no feature expansion, no modifications to the authoritative Python runtime or frozen `GW0` fixtures, and zero new crate or Python dependencies.
- Performance measurements are recorded objectively as engineering evidence; thresholds are **not** chosen retroactively to make measured results pass.
- Any unexecuted duration (such as a full 30-minute wall-clock soak if outside session execution budget) is explicitly reported as pending rather than substituted with a smoke test or extrapolated.

---

## 2. Recorded Host Environment Manifest

- **OS:** `Windows-11-10.0.26300-SP0` (x86_64)
- **CPU:** `12th Gen Intel(R) Core(TM) i5-12450H` (8 physical cores, 12 logical processors)
- **RAM:** `15.74 GiB`
- **Rust Toolchain:** `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, `cargo 1.99.1 (5f94df478 2026-08-27)`
- **Python Runtime:** `Python 3.12.13` (`uv`-managed), `uvicorn 0.54.0`, `websockets 15.0.1`
- **CI Cross-Platform Evidence:** GitHub Actions `ubuntu-latest` (including real Linux OS-process `SIGTERM` tests) and `windows-latest`

---

## 3. Pre-Declared Expected Differences (Defined Before Execution)

The differential harness (`tools/qualify_gw2_2d_differential.py`) compares live Python (`uvicorn` ASGI app) and live Rust (`kaiwen-transport` loopback server) over real loopback TCP/WebSocket connections. Only legitimately non-deterministic fields (`connection_id`, timestamps) are normalized.

Expected non-parity classifications declared **prior** to execution:

| Category | Cases Declared Expected Before Execution | Expected Python Behavior | Expected Rust Behavior |
| :--- | :--- | :--- | :--- |
| `INTENTIONAL_HARDENING` | Duplicate root JSON keys | Last key wins (`json.loads`) | Close `1007` (duplicate key rejected) |
| `INTENTIONAL_HARDENING` | Duplicate nested JSON keys (e.g., inside `metadata`) | Last key wins (`json.loads`) | Close `1007` (duplicate key rejected) |
| `INTENTIONAL_HARDENING` | Excessive JSON nesting (`> 16`) | Accepted if within Python recursion limit | Close `1007` (depth limit `16`) |
| `INTENTIONAL_HARDENING` | Identity spoofing (`call_id`/`tenant_id`/`provider_id`/`connection_id`/`allowed_scopes`) on `session.ping` or `session.end` | Ignored on `session.*` (only checked on `call.*` where applicable) | Close `1007` across all 4 client events |
| `INTENTIONAL_HARDENING` | Identity spoofing (`provider_id`, `connection_id`, `allowed_scopes`) on `call.start`/`call.end` | Ignored if not checked by Python endpoint | Close `1007` (authority fields immutable) |
| `DOCUMENTED_TRANSPORT_DIFFERENCE` | JSON `-0` in integer-only fields (`seq`, `code`) | Parsed as `int(0)` (accepted) | `serde_json` parses `-0` as `f64(-0.0)` -> Close `1007` |
| `DOCUMENTED_TRANSPORT_DIFFERENCE` | Integer literal overflowing `f64` (`10^400`) in `metadata` or ignored field | Accepted (arbitrary-precision `int`) | `serde_json` rejects `> f64::MAX` -> Close `1007` |
| `DOCUMENTED_TRANSPORT_DIFFERENCE` | Raw invalid UTF-8 text frame or protocol-layer oversized frame (`> 64 KiB`) | Starlette/uvicorn/websockets framing error (`1007`/`1009`) | `tungstenite` framing error (`1007`/`1009`/`1002` or protocol close) |
| `SEMANTIC_PARITY` | Close-reason phrasing differences with identical close codes, or `session.ready` `connection_id` value | Host-assigned `conn_syn_*`, Python reason phrasing | Host-assigned `conn_syn_*`, sanitized Rust reason phrasing |

Any difference **not** in the table above is classified as `UNEXPECTED_DIVERGENCE` and must be investigated and dispositioned.

---

## 4. Workloads & Test Suites

### A. Cross-Implementation Differential Conformance (`tools/qualify_gw2_2d_differential.py`)
- Launches both live Python ASGI (`/ws/synthetic/v1` via `uvicorn` on `127.0.0.1:<ephemeral>`) and live Rust release-mode `gw2_2d_qual_server` on `127.0.0.1:<ephemeral>` with equivalent secrets, replay protection, and capacities.
- Exercises valid protocol cases, invalid protocol cases, numeric boundary cases, security hardening cases, oversized/fragmented/binary/raw-invalid-UTF-8 cases.
- Outputs machine-readable JSON (`docs/planning/artifacts/gw2_2d_differential_results.json`) and a human-readable summary matrix in the qualification report.

### B. Deterministic Rust Qualification Suite (`crates/kaiwen-transport/tests/gw2_2d_qualification.rs`)
- **Authentication & Admission Stress:** Concurrent valid auth, invalid signatures, expired tokens, concurrent same-token replay races, active-call collisions, tenant/global capacity exhaustion, pending-handshake saturation, HTTP socket saturation, blocking auth/admission/disconnect callbacks, and client disconnect mid-auth/admission — using deterministic barriers and bounded watchdogs.
- **Shutdown & 6-Inventory Ownership Qualification:** Idle sessions, active calls, logically ended calls with open WebSockets, pending HTTP headers, pending upgrades, in-flight auth/admission, blocking disconnect callbacks, unconfirmed socket termination, multiple simultaneous sessions, repeated shutdown triggers, and verifying all 6 Clean shutdown inventories (plus non-Clean on unresolved resources).

### C. Resource-Bound Qualification (`tools/benchmark_gw2_2d.py --mode resources`)
- Controlled concurrency levels: **`1, 8, 16, 32, 64`** simultaneous sessions with explicit matching server capacity configuration (`max_concurrent_connections=64`, `max_connections_per_tenant=64`, `max_concurrent_http_connections=128`, `max_concurrent_auth_operations=64` — preserving the accepted `GW2.2-B` R1 teardown-capacity coupling; no silent limit raising).
- Records baseline, steady-state, peak, and post-cleanup RSS, peak RSS, CPU time, thread count, handle/FD count, and Rust active HTTP/WS/lease/call/auth/teardown inventories.
- Explicitly distinguishes allocator high-water retention, bounded caches, and long-lived map retention from leaks.

### D. Performance Benchmarking (`tools/benchmark_gw2_2d.py --mode perf --repetitions 3`)
- Release-mode Rust (`cargo build --release --example gw2_2d_qual_server --locked`, both `2-worker` and matched `1-worker`) vs documented Python `uvicorn` runtime (`1-worker`, loopback, HMAC-SHA256 synthetic auth + replay protection enabled on both).
- Warm-up phase + **3 measured repetitions** per principal workload with strict response validation on every frame:
  1. Connection establishment: TCP-to-WS upgrade + auth + time to `session.ready`, success rate.
  2. Application protocol RTT & throughput: `session.ping`/`session.pong`, `call.start`/`call.started`, `call.end`/`call.ended` (p50, p95, p99, max, ops/s, error/timeout rates).
  3. Resource efficiency: idle RSS, active-8 RSS, CPU consumption.
  4. Shutdown latency: trigger-to-exit under 8 active calls (reported separately per runtime due to differing drain-grace vs immediate-cancellation policies).

### E. Stress & Full 30-Minute Continuous Soak Qualification (`tools/benchmark_gw2_2d.py --mode stress` / `--mode soak --soak-seconds 1800`)
- **Lifecycle Stress:** `>= 1,000` strictly validated `connect -> auth -> session.ready -> call.start -> ping -> call.end -> session.end (1000)` cycles across 16 concurrent workers, plus slow-reader (16 pipelined pings) & slow-writer (delayed fragmented JSON) stress.
- **Full 30-Minute Continuous Soak:** Real sustained `>= 1,800 s` mixed-workload soak (valid lifecycles + duplicate-key `1007` rejections + abrupt TCP disconnects + idle-timeout `1000` expiries) with 10-second periodic OS and internal-inventory telemetry, exact attempted/accounted reconciliation, zero unexpected errors, and 6-inventory Clean shutdown.

---

## 5. Mandatory Pass/Fail Acceptance Criteria

- **Correctness Gates (Hard Fail on Violation):**
  - Zero unexpected authorization successes.
  - Zero duplicate active-call ownership.
  - Zero resource-limit violations.
  - Zero demonstrated leaked leases or reservations in confirmed-clean scenarios.
  - Zero false `ShutdownOutcome::Clean` classifications.
  - Zero unexplained `UNEXPECTED_DIVERGENCE` items in the differential corpus.
  - Zero unresolved P0/P1 findings.
  - All Rust (`fmt`, `clippy`, `test`, `audit`, `deny`), Python (`pytest`, `ruff`, `mypy`), and 7/7 exact-HEAD GitHub Actions CI jobs passing.
- **Performance Gates:** Reported objectively as empirical evidence (no retroactive thresholds).

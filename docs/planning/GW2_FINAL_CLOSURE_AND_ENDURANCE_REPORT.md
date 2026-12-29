# Kaiwen Gateway — GW2 Final Closure & Real-Network Endurance Report

> **Milestone:** `GW2` — Transport & Python Migration (`G04`, `G18`, `G21`/`G23` loopback TLS 1.3 & `X25519MLKEM768`)  
> **Verdict:** **`GW2 EXPERIMENTAL RUST PILOT COMPLETE — QUALIFIED FOR GW3 ENTRY`**  
> **Authoritative Default Runtime:** Pure Python `kaiwen-gateway==0.1.0b2` (`dependencies = []`, `backend="python"` default, `"auto"` forbidden, zero silent fallback) remains unmodified and authoritative for production deployments.  
> **Not Production Certification:** Full production certification requires `GW8` Gate D sign-off.  
> **Verified Baseline Commit (`origin/main`):** `5a6b35cbb208148a21929ee8aad6682c211c7b19`  
> **Frozen Immutable Qualification Binary:** `gw2_network_qual` (`--release --features tls-rustls-pq`, Windows `x86_64`)  
> **Frozen Binary SHA-256:** `020A0384C4B8C5B9683CE756AFE5F3ECB1683D0D7F4E256ADE9916DA19CC8381`  
> **Date:** 2026-12-29

---

## 1. Executive Summary

All frozen `GW2` functional deliverables and all three mandatory continuous multi-hour real-network endurance workloads (`9,000.08s` = `2.5` hours continuous loopback execution on a single frozen immutable release binary) have passed their strict qualification oracle with **`0` unexpected failures**, **`0` leaked leases/calls/channels/bytes**, **`0` non-PQ violations**, **`100%` clean shutdown**, and **flat OS memory/thread/handle profiles**.

Earlier qualification attempts caught two real harness/environment issues that were diagnosed with evidence, recorded transparently below, fixed via protected PRs (`#128`, `#129`), and re-qualified in full without weakening any oracle check:
1. **`WP-32 v1` (initial 3,600s run on `b38ffda`):** `244,672` successes, `81,555` rejections, `13` unexpected failures (`pass: false`), `0` residual leases/calls, `clean_shutdown: true`. Root cause: `5ms` loop sleep generated `~91` new TCP sockets/s against Windows's `16,384` dynamic port pool (`49152–65535`) with 120s `TIME_WAIT` (`5,216` sockets still in `TIME_WAIT` 60s after exit). Fixed in PR `#128` (`f26826d`) with `TIME_WAIT`-safe pacing (~34 sockets/s), 5s per-operation timeouts, and structured `unexpected_failure_samples` diagnostics.
2. **`WP-34 v1/v2` (initial 1,800s `tls-pq` runs):** `v1` hung due to missing client/server I/O timeouts; `v2` completed `48,577 / 48,577` (`100%`) `X25519MLKEM768` handshakes with `2` `tls io: Err(Elapsed(()))` timeouts (`seq=236`, `seq=37040`). Root cause: missing `tls.flush().await` after `tls.write_all()` in `gw2_network_qual.rs` `tls-pq` mode (`tokio-rustls` can buffer ciphertext across a transient `Poll::Pending`). Fixed in PR `#129` (`5a6b35c`).

---

## 2. Merged GW2 Pull Request Lineage (All Protected Squash Merges, 10/10 CI Each)

| Slice / PR | Scope | Exact Merge SHA |
| --- | --- | --- |
| `GW2.0`–`GW2.10` (`PR #99`–`#118`) | Architecture, Hyper HTTP/WS server, synthetic WS control, PyO3 ABI3 native FFI (`linux-x86_64`, `linux-aarch64`, `windows-x86_64`), stateful `AdmissionController`, `ModuleRegistry`, `ConnectionSupervisor`, `InstanceDrainCoordinator`, `ADR-0014` bounded failure accounting, integrated `NativeGatewayRuntime` | Merged through `3523d23` |
| `PR #119` (`GW2.11`) | Snapshot optimization (`16.80x` acquisition, `14.00x` 4-field probe, `7.33x` full materialization; honest `L1`/`L2`/`L3` linearization) | `de2eb07f558ce274952b37679ae9ef554c4e7a26` |
| `PR #120` (`GW2.12`) | Experimental composition root (`probe_native_capabilities`, single-owner `ExperimentalNativeGatewayComposition`, 11 fail-closed guards, 100k 5-seed oracle) | `e73fd3f30ad7ab085ef4544da76a2714bec582df` |
| `PR #122` (`D10`) | Narrow `BSD-3-Clause` license amendment in `deny.toml` (`all-features = true`, `ignore = []` preserved) | `9ebd299960d7209037d5961a76c31c3f018852b8` |
| `PR #123` (`GW2-REQ-05`) | Standalone experimental Rust CLI (`crates/kaiwen-server` / `kaiwen-gateway-rs`: `check-config`, `serve`, `demo`, `doctor`) | `2375d81d91438b15b9317f852db10db79be930af` |
| `PR #124` (`GW2-REQ-08`) | Experimental loopback TLS 1.3 (`tls-rustls`) + `X25519MLKEM768` hybrid PQ (`tls-rustls-pq`, fail-closed downgrade rejection) | `97d6a3b421e88f4559380f57589ad2bc93e2ef3b` |
| `PR #125` | Live `/ws/events/v1` and `/ws/synthetic-media/v1` WebSocket routes in `LoopbackHttpServer` (all 9 adversarial review findings remediated) | `c2929f4f177d42cb387d5b91679966d592305a2a` |
| `PR #126` | `--worker-threads <1..=64>` resource optimization (`2.62 MiB` binary; idle private memory `1.46 -> 0.91 MB`, threads `16 -> 5`, handles `92 -> 73` at 1 worker) | `3614719a1e951bb8ffef7f58bd255a68e0b09e2a` |
| `PR #127` | `WP-13` P1 RAII empty-tenant channel eviction in `InMemoryEventsBroker`, `P2-1` pinned client idle timer, `gw2_network_qual.rs` qualification harness | `b38ffda1943754d9bc5e7e613153b109087cd729` |
| `PR #128` | `gw2_network_qual.rs` per-op 5s I/O timeouts, structured failure diagnostics, Windows `TIME_WAIT`-safe pacing | `f26826d547e4e26375418b19a45c87f956016a89` |
| `PR #129` | `gw2_network_qual.rs` `tokio-rustls` `flush().await` fix in `tls-pq` mode | `5a6b35cbb208148a21929ee8aad6682c211c7b19` |

---

## 3. Mandatory Multi-Hour Continuous Real-Network Endurance Results (`WP-32`, `WP-34`, `WP-36`)

All three workloads executed **sequentially** (zero CPU/port contention) on the exact same frozen immutable binary (`5a6b35cbb208148a21929ee8aad6682c211c7b19`, SHA-256 `020A0384C4B8C5B9683CE756AFE5F3ECB1683D0D7F4E256ADE9916DA19CC8381`). Negative controls (`--mode negative-controls`) verified **6/6 PASS** (`shortened_duration_rejected`, `unexpected_failure_rejected`, `residual_lease_rejected`, `missing_pq_group_rejected`, `residual_tenant_channel_rejected`, `valid_run_accepted`).

| Workload | Duration (Req / Actual) | Expected Success | Expected Rejection | Unexpected Failure | Ownership & Security Invariants | OS Memory / Threads / Handles (60s -> End) | Oracle Verdict |
| --- | :---: | :---: | :---: | :---: | --- | --- | :---: |
| **WP-34** (`tls-pq` `X25519MLKEM768` Hybrid TLS 1.3) | `1,800s` / **`1,800.01s`** (60 samples) | `48,690` (`48,690` client & `48,690` server `X25519MLKEM768`) | `9,738` (classical downgrade & plaintext rejected) | **`0`** | `non_pq_violations: 0`, `final_handshake_permits: 32/32`, `clean_shutdown: true` | WS `9.28 -> 8.68 MB`, Priv `2.51 -> 2.65 MB`, Threads `14 -> 14`, Handles `110 -> 110` (30 OS samples) | **PASS** |
| **WP-32** (`network` `/ws/synthetic/v1` + `/health`) | `3,600s` / **`3,600.01s`** (120 samples) | `90,990` | `30,330` (replayed token & `?token=` query param rejected) | **`0`** | `final_active_leases: 0`, `final_active_calls: 0`, `managed_supervisors: 0`, `clean_shutdown: true` | WS `8.31 -> 9.53 MB`, Priv `2.74 -> 4.32 MB`, Threads `16 -> 16`, Handles `109 -> 109` (60 OS samples) | **PASS** |
| **WP-36** (`mixed` `/ws/events/v1` + `/ws/synthetic-media/v1`) | `3,600s` / **`3,600.06s`** (120 samples) | `114,908` (`57,454` unique-tenant Events + `57,454` Media / `229,816` PCM16LE frames) | `5,745` (forged `tenant_id` closed `1008 Policy`) | **`0`** | `final_active_leases: 0`, `final_active_calls: 0`, `final_global_event_bytes: 0`, `final_tenant_channels: 0`, `clean_shutdown: true` | WS `8.39 -> 9.95 MB`, Priv `3.01 -> 4.40 MB`, Threads `16 -> 16`, Handles `109 -> 112` (60 OS samples) | **PASS** |

*Note on steady-state Private Memory in WP-32 (`2.74 -> 4.32 MB`) and WP-36 (`3.01 -> 4.40 MB`):* Both runs use `ReplayCache::with_default_capacity()` (bounded 10,000-entry JTI cache with 120s token TTL), which warms up during the first 120s and remains bounded thereafter. All OS thread counts and handle counts remained flat across 60 samples per 3,600s run.

---

## 4. Real Loopback Network Performance Baseline (`WP-18` vs `WP-19`/`WP-26`/`WP-27`)

Measured on Windows `x86_64` loopback (`127.0.0.1`), 500 live TCP/WebSocket roundtrips:

| Workload | Python `v0.1.0b2` (Uvicorn/Starlette) | Rust `kaiwen-transport` (`--release`) | Relative Comparison |
| --- | --- | --- | --- |
| `/ws/synthetic/v1` ping-pong RTT | `p50 = 462.0 us`, `p95 = 636.7 us`, `p99 = 758.6 us`, `2,107.0 msgs/s` | `p50 = 137.7 us`, `p95 = 188.4 us`, `p99 = 291.8 us`, `6,771.2 msgs/s` | **`3.36x`** lower p50 latency, **`3.21x`** throughput |
| `/ws/events/v1` live event delivery RTT | — | `p50 = 77.7 us`, `p95 = 131.3 us`, `p99 = 332.4 us`, `11,280.3 events/s` | Real loopback live broker delivery |
| `/ws/synthetic-media/v1` 640B PCM16LE RTT | — | `p50 = 126.3 us`, `p95 = 174.3 us`, `p99 = 230.3 us`, `7,621.1 frames/s` (`4.88 MB/s`) | Zero-JSON binary hot path |
| Classical TLS 1.3 handshake (`secp384r1`) | — | `p50 = 6.12 ms`, `p95 = 7.09 ms` | Loopback TLS 1.3 baseline |
| Hybrid PQ TLS 1.3 handshake (`X25519MLKEM768`) | — | `p50 = 7.03 ms`, `p95 = 7.53 ms` | `+0.91 ms` hybrid PQ overhead |

---

## 5. Frozen GW2 Requirement Traceability Matrix (`WP-45`)

| Frozen Requirement | Status | Verification Evidence |
| --- | :---: | --- |
| `G04` HTTP + WebSocket Server & Endpoints (`/health`, `/ready`, `/ws/synthetic/v1`, `/ws/synthetic-media/v1`, `/ws/events/v1`) | **Complete** | `crates/kaiwen-transport` (`PR #100`–`#105`, `#125`, `#127`), `WP-32`/`WP-36` 3,600s endurance PASS |
| `G04` Standalone CLI (`check-config`, `serve`, `demo`, `doctor`, `--worker-threads`) | **Complete** | `crates/kaiwen-server` (`PR #123`, `PR #126`) |
| `G18` Python Facade / ABI3 Native Companion Wheel CI (Py3.11–3.13, `linux-x86_64`, `linux-aarch64`, `windows-x86_64`; `macos-arm64` deferred) | **Complete** | `crates/kaiwen-python`, `.github/workflows/ci.yml` 10/10 jobs PASS, pure-Python `dependencies = []` preserved |
| `G18` Fail-Closed Opt-In Backend Selection (`backend="python"` default; `"auto"` forbidden; zero silent fallback) | **Complete** | `kaiwen_gateway.core.experimental_composition` (`PR #120`), 11 fail-closed guards + 100k 5-seed oracle |
| `G21`/`G23` Loopback TLS 1.3 + `X25519MLKEM768` Hybrid PQ + Fail-Closed Downgrade Rejection | **Complete** | `tls-rustls` / `tls-rustls-pq` (`PR #124`), `WP-34` 1,800s endurance (`48,690/48,690` `X25519MLKEM768`, `0` violations) |
| Zero Handwritten `unsafe`, Zero External Runtime Deps in `kaiwen-core`, `cargo-audit`/`cargo-deny` Clean | **Complete** | `#![forbid(unsafe_code)]` workspace-wide; `deny.toml` `all-features = true`, `ignore = []`; 10/10 CI |

---

## 6. ADR Reconciliation (`WP-46`)

- **`ADR-0011`** (Rust Core Substrate & Workspace): **Accepted** — intact; `kaiwen-core` retains zero external runtime dependencies.
- **`ADR-0012`** (Python/Rust Compatibility & FFI Migration): **Remains `Proposed`** for broader production/transport FFI migration; scoped `GW2.3`–`GW2.12` opt-in experimental companion packaging and composition boundaries are satisfied without altering the pure-Python `v0.1.0b2` default.
- **`ADR-0013`** (Cryptographic Policy & PQC Readiness): **Remains `Proposed`** pending full `GW5`/`GW8` scope; `GW2` loopback `rustls`/`aws-lc-rs` `X25519MLKEM768` interop & `PQ-required` fail-closed evidence is now complete (`WP-34`). No overclaims (hybrid KEX is NOT post-quantum authentication, NOT E2EE, NOT FIPS certification).
- **`ADR-0014`** (Bounded Historical Failure Accounting): **Implemented** (`GW2.7`), preserving exact conservation laws and strict memory bounds.
- **Unrelated PRs Preserved Untouched:** Draft PR `#84` (`52d8f5d`) and PR `#106` (`1bc18ea`).

# GW2 Closure Audit & Authoritative GW3 Read-Only Preparation Report (`WP-38`–`WP-42`)

> **Date:** 2026-12-28  
> **Verified `origin/main`:** `3523d23c9a3417ebef7a186702343c6f43fe22c8` (PR #118 `GW2.10` + 12,617.7s Tier-1 soak merged & verified)  
> **Local Stacked Candidate Branches (Ready to Push Upon `gh auth refresh`):**  
> - `feat/gw2-11-snapshot-ffi-opt` (`8397eba77e86446baededca6528ac8749365f2f6`, independent review `APPROVE`)  
> - `feat/gw2-12-experimental-composition` (Phase C experimental composition + WP-32 100k state-machine oracle + this audit)

---

## 1. `WP-38` — Original Frozen GW2 Scope Traceability Matrix

| Req ID | Authoritative Source | Implementation Location | Backend | Evidence | Status | Remaining Limitation |
|---|---|---|---|---|---|---|
| **GW2-REQ-01** (`G04` HTTP `/health`, `/ready`, loopback bind, `SIGTERM`) | `ROADMAP_GW0_GW8.md` §1; `GW2_1_HTTP_AND_SIGTERM_CONTRACT.md` | `crates/kaiwen-transport/src/{http,server,bind}.rs` | Standalone Rust | `gw2_1_http_and_process_shutdown` (`10/10` PASS); Linux CI `SIGTERM` test | **PARTIAL** | Core/disabled `/ready` + `/ws/synthetic/v1` only; Events/Notifications `/ready` deferred to `GW3`; Python `#75` `SIGTERM` deferred to `GW8`. |
| **GW2-REQ-02** (`G04` WS `/ws/synthetic/v1` auth, replay, active-call exclusivity) | `ROADMAP_GW0_GW8.md` §1; `GW2_0_TRANSPORT_AND_FFI_COMPATIBILITY_MATRIX.md` §4 | `crates/kaiwen-transport/src/{handshake,ws,protocol,limits,tokens,auth,replay,active_calls}.rs` | Standalone Rust | `kaiwen-transport` `54/54` PASS; live loopback differential `54/54` PASS; R2 1,800s soak | **PASS** *(standalone pilot)* | Standalone Rust transport only (not wired into Python ASGI/CLI); process-local replay/exclusivity. |
| **GW2-REQ-03** (`G04` WS `/ws/synthetic-media/v1` & `/ws/events/v1`) | `ROADMAP_GW0_GW8.md` §1 | Fail-closed `403` in Rust; Python authoritative | Python authoritative | Verified fail-closed `403` in `gw2_2b_live_websocket.rs` | **NOT_RUN** *(deferred)* | `/ws/events/v1` deferred to `GW3`; `/ws/synthetic-media/v1` deferred to `GW4`. |
| **GW2-REQ-04** (`G04` HTTP/2, REST, SSE, gRPC, HTTP/3) | `FEATURE_GROUPS_G01_G24.md` §1 (`G04`) | HTTP/1.1 + WS only | Standalone Rust | N/A | **NOT_APPLICABLE** *(GW2 pilot)* / **PARTIAL** *(full G04)* | HTTP/2, REST, SSE, gRPC, HTTP/3 not implemented in Rust transport. |
| **GW2-REQ-05** (`G18` Standalone Rust CLI: `check-config`, `demo`, `doctor`) | `ROADMAP_GW0_GW8.md` §1 | Python `src/kaiwen_gateway/server/cli.py` only | Python authoritative | Python CLI tests only | **NOT_RUN** | No standalone Rust CLI binary (`crates/kaiwen-server`) created. |
| **GW2-REQ-06** (`G18` Python FFI & Experimental Integrated Native Runtime) | `ADR-0012`; `GW2_3`–`GW2_12` | `crates/kaiwen-python/src/{lib,admission,registry,supervisor,draining,runtime}.rs` + `core/{backend,experimental_*}.py` | Opt-in Native (`abi3-py311`) | `GW2.10` `12,617.7s` (`16.55M` ops) sequential soak PASS; `GW2.11` `21.3x` frozen snapshot; `GW2.12` composition + capability probe; `WP-32` `100,000`-op oracle PASS | **PASS** *(isolated experimental opt-in)* | Experimental opt-in only; `ADR-0012` remains `Proposed` (only scoped Phase C amendment added); not wired into `create_gateway_app()`. |
| **GW2-REQ-07** (`G18` Companion Wheel Packaging & Cross-Platform CI) | `ADR-0012` (`D02` Option A) | `python/kaiwen-gateway-native`; `.github/workflows/native-ci.yml` | `cp311-abi3` + `py3-none-any` | 3-OS × Py3.11–3.13 Tier-1 CI green across PRs #114–#118 | **PARTIAL** | `macos-arm64` explicitly deferred (`NOT_RUN`); `publish = false`. |
| **GW2-REQ-08** (`G21`/`G23` TLS 1.3 & `X25519MLKEM768` PQC) | `ROADMAP_GW0_GW8.md` §2; `ADR-0013` | None (loopback plaintext dev enforced) | Neither | Loopback bind guard tests | **NOT_RUN** *(blocked by `ADR-0013`)* | `ADR-0013` remains `Proposed`; zero TLS/PQC crates added. |
| **GW2-REQ-09** (Reproducible Benchmarks & Rollback Drills) | `GW2_0_IMPLEMENTATION_SLICE_PLAN.md` | `tools/benchmark_gw2_2d.py`, `tools/benchmark_gw2_10_ffi_and_soak.py` | Both | `GW2.10` & `GW2.11` 5-rep benchmarks + `12,617.7s` soak + `backend="python"` rollback | **PASS** *(experimental scope)* | 3,600s real loopback network endurance (`WP-31`) remains `NOT_RUN` in this session (standalone R2 1,800s soak previously completed in PR #107). |
| **GW2-REQ-10** (`ADR-0014` Bounded `Failed/ConfirmedClean` Accounting) | `ADR-0014` | `crates/kaiwen-core/src/draining.rs`, `crates/kaiwen-transport/src/{server,ws}.rs` | Rust Core + Native FFI | PR #115 merged; `GW2.10` `2.83M` compacted failures in `WP-06` (`ring <= 256`) | **PASS** | Option A implemented; 3-way `ShutdownOutcome` (Option B) not adopted. |

---

## 2. `WP-39` — Honest GW2 Closure Decision

**Decision: DO NOT CLOSE ORIGINAL FROZEN `GW2` YET.**
- **Experimental Native Runtime Tier-1 Qualification (`GW2.10`–`GW2.12`):** **ACCEPTED / COMPLETE** (`12,617.7s` sequential soak PASS, `21.3x` frozen snapshot optimization, single-owner experimental composition + capability probe, `100,000`-op randomized oracle PASS).
- **Original Frozen `GW2` Closure Blockers:**
  1. `GW2-REQ-05`: Standalone Rust CLI (`check-config`, `demo`, `doctor`) is `NOT_RUN`.
  2. `GW2-REQ-08`: `G21`/`G23` TLS 1.3 + `X25519MLKEM768` is `NOT_RUN` (blocked by `ADR-0013` remaining `Proposed`).
  3. `GW2-REQ-03`: `/ws/events/v1` & `/ws/synthetic-media/v1` remain intentionally deferred to `GW3`/`GW4`.
  4. `WP-31`: Full `3,600s` loopback network endurance was not re-run in this session (`NOT_RUN` here; prior `1,800s` standalone soak exists from PR #107).

---

## 3. `WP-40`–`WP-42` — Authoritative GW3 Read-Only Preparation (No Unauthorized GW3 Coding)

Because original `GW2` is not yet closed and `ADR-0011` requires explicit maintainer authorization before starting `GW3` / creating `crates/kaiwen-events`, **zero GW3 implementation code was written** (complying strictly with `WP-42` Gates 1 & 7).

### Recommended First Maintainer-Authorized Slice (`GW3.1`)
- **Target Crate:** `crates/kaiwen-events` (`#![forbid(unsafe_code)]`, pure `std` + `kaiwen-core`, zero Redis/TLS/PQC/AEAD crates).
- **Scope (`G06`/`G07`/`G10` Domain & In-Memory Foundation):**
  1. `EventEnvelope` (`v1`) & `NotificationEnvelope` (`notifications.v1`) with strict `65,536 B` / depth `16` and `49,152 B` / depth `15` validators.
  2. Canonical `derive_recipient_topic()` verified against all 3 `tests/fixtures/gw0_golden_v1.json` SHA-256 vectors + mandatory fail-closed `NotificationsTopicAuthorizer`.
  3. Typed hexagonal ports + zero-dependency `InMemoryEventBroker` (`128` count / `1 MiB` per-conn cap, `32 MiB` global cap, `32` max subscriptions/conn, slow-consumer `disconnect`).
- **Explicit Exclusions (Blocked Until Separate Decisions):** Redis client crate (`D10` audit -> `GW3.2`), `G21` AEAD encryption & Redis TLS (`ADR-0013`), and any changes to authoritative Python `v0.1.0b2`.

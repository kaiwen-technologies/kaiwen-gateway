# Kaiwen Gateway — Proposed Transition Roadmap (`GW0`–`GW8`) & `GW1` Pilot Proposal

> **Status:** `GW0 Complete` (`PR #90` / `47f59a6`) · **`GW1 Pilot Complete`** (`GW1.1` `PR #91` / `607da3c`, `GW1.2` `PR #92` / `967163f`, `GW1.3` `PR #93`/`#94`/`#95`/`#96` / `b7ccb5f`, `GW1.4` `PR #97` / `d74b19c`) · **`GW2 Experimental Rust Pilot Complete`** (`PR #99`–`#129` through `5a6b35c`; all 5 frozen routes, standalone CLI, Py3.11–3.13 ABI3 companion wheel CI on `linux-x86_64`/`linux-aarch64`/`windows-x86_64` with `macos-arm64` deferred, loopback TLS 1.3 + `X25519MLKEM768` hybrid PQ, and all three continuous multi-hour endurance workloads `WP-32` 3,600s / `WP-34` 1,800s / `WP-36` 3,600s PASS with `0` unexpected failures; see [`GW2_FINAL_CLOSURE_AND_ENDURANCE_REPORT.md`](./GW2_FINAL_CLOSURE_AND_ENDURANCE_REPORT.md); Python `v0.1.0b2` remains authoritative default runtime; `ADR-0012`/`ADR-0013` remain `Proposed`) · **`GW3`–`GW8` `Not started`**
> **Authoritative Runtime Baseline:** Python `kaiwen-gateway==0.1.0b2` (`MAINTENANCE — INTEGRATION PENDING`)
> **Authoritative Frozen Source:** Original Development Notebook (`2026-12-10`, SHA-256 `12b0305be2ce27ae22b141646f621b3984ac919065f41d050cc4f362450f8af6`, §6 & §9)

This roadmap preserves the **exact frozen `GW0`–`GW8` phase sequence** from the `2026-12-10` development notebook. **Completing a phase never automatically authorizes starting the next phase.**

---

## 1. Frozen Phase Sequence (`GW0`–`GW8`, Notebook §6)

| Phase | Frozen Phase Identity & Scope (Notebook §6) | Status | Primary `Gxx` Coverage | Mandatory Exit Gate & Rollback Rule |
| --- | --- | --- | :---: | --- |
| **GW0** | **Baseline, documentation, ADRs, benchmarks, threat model and external review:** freeze Python baseline; reconcile docs/ADRs/feature matrix; run Python tests; inventory public symbols/fixtures; benchmark reproducibly; threat model; audit external source/license & dependency DAG; triage `#68`/`#75`/`#76` | `Complete` (PR `#90` / `47f59a6a4999187d6dd0bc3df1167f0e3bdec2ab`) | `G01`–`G24` planning, `G16`, `G24` | Verified `main` SHA & CI; `__all__`/endpoint/CLI snapshots; versioned golden fixtures; reproducible Python baseline; 22-repo audit (`Reuse Authorized: NO`); `ADR-0011`–`0013` drafted; **zero Rust behavior change**. |
| **GW1** | **Rust Core pilot:** `G01`/`G02`/`G03`/`G15`/`G16`/`G17` with fake transport; test lifecycle, scopes, limits, cancellation, wire compatibility, and zero mandatory infra | `Complete` (`GW1.1` `PR #91`, `GW1.2` `PR #92`, `GW1.3` `PR #93`–`#96`, `GW1.4` `PR #97` / `d74b19cde2c3040804c7afe29beb33ff268f46b1`; `78/78` Rust tests, `7/7` CI; Python `v0.1.0b2` remains default runtime) | `G01`, `G02`, `G03`, `G15`, `G16`, `G17` | Deterministic lifecycle/tenant policy/quota/cancellation/drain & golden fixture parity; zero mandatory services; Rust isolated behind feature flag/test harness while **Python remains default**. |
| **GW2** | **Transport and Python migration:** Axum/Tower HTTP+WS server, existing endpoints, CLI (`check-config`/`demo`, conditional `doctor`), Python facade/FFI compatibility and wheel CI | `Complete (Experimental Rust Pilot)` *(merged `PR #99`–`#129` through `5a6b35c`: all 5 frozen routes, standalone `kaiwen-gateway-rs` CLI, Py3.11–3.13 ABI3 wheel CI on `linux-x86_64`/`linux-aarch64`/`windows-x86_64` with `macos-arm64` deferred, opt-in `NativeGatewayRuntime` + fail-closed `ExperimentalNativeGatewayComposition`, loopback TLS 1.3 + `X25519MLKEM768` hybrid PQ, and 2.5h continuous real-network endurance `WP-32`/`WP-34`/`WP-36` PASS with `0` unexpected failures; see [`GW2_FINAL_CLOSURE_AND_ENDURANCE_REPORT.md`](./GW2_FINAL_CLOSURE_AND_ENDURANCE_REPORT.md); Python `v0.1.0b2` remains default runtime; not production certification; `ADR-0012`/`ADR-0013` remain `Proposed`)* | `G04`, `G18` | Existing route/protocol parity (`/health`, `/ready`, `/ws/synthetic/v1`, `/ws/synthetic-media/v1`, `/ws/events/v1`), Python 3.11–3.13 wheel CI, ABI/FFI ownership; keep pure-Python package & verified rollback path until accepted. |
| **GW3** | **Events, Notifications, brokers and realtime recovery:** local/Redis, multi-process live tests, recipient isolation, no false client receipt, reconnect and cursor recovery, Gateway-side Agent event bridge | `In progress (GW3.1 Local Substrate Complete)` *(`crates/kaiwen-events` implements `G06`/`G07`/`G08`/`G10` with zero new external crates, exact `gw0_golden_v1.json` SHA-256 parity, fail-closed `NotificationsTopicAuthorizer`, 100k 5-seed oracle, 1,800s `129M`-op endurance PASS, and `WP-75` independent `APPROVE`; see [`GW3_EVENTS_AND_NOTIFICATIONS_DESIGN.md`](./GW3_EVENTS_AND_NOTIFICATIONS_DESIGN.md); optional feature-flagged distributed Redis Pub/Sub & Streams adapter `GW3.2` deferred pending separate D10 review; Python `v0.1.0b2` remains default runtime)* | `G06`, `G07`, `G08`, `G10` | Multi-process live Redis Pub/Sub & Streams parity, mandatory recipient isolation, `XPENDING`/`XAUTOCLAIM`/DLQ, WS cursor/gap recovery; preserve `v0.1.0b2` semantics with feature-flagged fallback. |
| **GW4** | **Voice and media parity/integration:** binary framing, interruption, turn fencing, mixed workloads, live approved providers and Speech/Agent integration, optional LiveKit bridge; no invented Verimor spec | `Not started` | `G11`, `G12` | Passes `RealtimeAdapterConformanceSuite`, 20 ms paced PCM16LE + in-flight interruption + mixed Voice+Events workloads; zero event-bus/JSON on hot path; keep Python adapters until real parity. |
| **GW5** | **Authentication, API Gateway, reverse proxy and webhooks:** OIDC resource-server validation, provider-specific auth, signed webhooks/retry/recovery, safe reverse proxy and routing, policy gates; optional external IdP (no login DB built in) | `Not started` | `G02`, `G05`, `G09` | OIDC/JWKS rejection & rotation tests, constant-time HMAC webhook/replay/SSRF tests, bounded idempotent retries, declarative route rollback; no custom login DB or forced proxy deployment. |
| **GW6** | **AI provider and Agent protocol adapters:** normalized provider streaming, rate/usage, optional MCP/A2A proxy, no Agent execution duplication; reference app integration | `Not started` | `G13`, `G14` | Provider capability negotiation, streaming cancellation/usage isolation, MCP/A2A auth & audit boundary, host approval delegation; zero Agent loop/task-state duplication. |
| **GW7** | **SDK, CLI, bindings and deployment:** TS browser/server, native Python parity, C ABI pilot then .NET/C++, mobile network SDK, OCI/self-hosted deploy, docs and examples; native mobile/other languages only on demonstrated demand | `Not started` | `G18`, `G19` | Cross-language conformance, C ABI ownership/cancellation tests (if requested), platform wheel/binary matrix, OCI health/drain demos. |
| **GW8** | **Production qualification and release governance:** reproducible p50/p95/p99, throughput, CPU/RSS, allocations, mixed media/events under fault, sustained load, cross-tenant/auth negative tests, crash/retry/drain/restore, Linux `SIGTERM` (`#75`), dependency/license/SBOM, independent audit | `Not started` | `G20` + `G21`–`G24` | Apples-to-apples Python vs Rust report, parser fuzzing, SBOM, Linux `SIGTERM` closure, proven rollback/restore, independent security review; **production-ready only after explicit Gate D sign-off**. |

---

## 2. Cross-Cutting Security Rollout (`G21`–`G24`, Notebook §9)

Security and cryptography requirements (`G21`–`G24`) integrate across `GW0`–`GW8` without altering phase identities:

| Phase | Cross-Cutting `G21`–`G24` Security Milestone (Notebook §9) |
| --- | --- |
| **GW0** | Threat model, data classification, cryptographic inventory, public schema/FFI compatibility inventory, and acceptance targets. |
| **GW1** | Cryptographic policy, identity, and secret-provider port traits (`G21`/`G22`/`G23`). |
| **GW2** | TLS 1.3 transport profile, candidate `rustls`/`aws-lc-rs` `X25519MLKEM768` interop & `PQ-required` fail-closed testing, and Python compatibility (`G21`/`G23`). |
| **GW3** | Selective encryption & recovery for justified sensitive durable records (preserving at-least-once delivery semantics; zero unconsented payload broadcast) (`G21`/`G22`). |
| **GW4** | Media hot-path safety, zero raw-audio persistence default (`SEC-006`), no double-encryption per frame (`G21`/`G22`). |
| **GW5** | OIDC/JWKS validation, constant-time webhook HMAC/replay/SSRF, optional external KMS/OpenBao adapter (`G21`/`G22`). |
| **GW6** | AI data-egress controls and Agent tool-proposal vs authorization boundary (`G22`). |
| **GW7** | SDK conformance, C ABI memory/cancellation safety, and artifact signing/provenance candidates (`G23`/`G24`). |
| **GW8** | Independent security verification, parser fuzzing, SBOM/license audit, TLS/KMS failure & rotation drills (`G24`). |

---

## 3. Rollback & Coexistence Invariants

1. **Python stays the default runtime** until a phase passes both functional parity and apples-to-apples performance/reliability gates.
2. **Feature-flagged / shadow execution:** Rust components enter behind explicit opt-in flags so any regression reverts immediately to Python `v0.1.0b2`.
3. **Zero silent wire or API drift:** Package version (`0.1.0b2`), `CORE_CONTRACT_VERSION` (`"1.0"`), `SEMANTIC_CONTRACT_VERSION` (`"1.0"`), and WebSocket wire versions (`/ws/synthetic/v1`, `/ws/synthetic-media/v1`, `/ws/events/v1`, `notifications.v1`) remain independent and unchanged unless explicitly updated by accepted ADR.
4. **No premature scaffolding:** Do not create empty speculative crates before their owning phase is authorized.

---

## 4. Bounded `GW1` Rust Core Pilot Proposal (`G01`/`G02`/`G03`/`G15`/`G16`/`G17` + Fake Transport)

**Prerequisite decisions before starting `GW1`:** Maintainer acceptance of [`ADR-0011`](../decisions/0011-rust-core-substrate-and-workspace.md) (and `D01`, `D03`, `D04`, `D05`). Python FFI binding and Axum HTTP/WS migration belong strictly in **`GW2`** (requiring `ADR-0012` / `D02`).

| Slice | Title | Bounded Scope (Strictly Within Frozen `GW1`) | Acceptance Criteria |
| --- | --- | --- | --- |
| **GW1.1** | Rust Workspace & CI Hygiene (`G01`, `G24`) — **Complete** (`PR #91` / `607da3c`) | Add `Cargo.toml` workspace root, `crates/kaiwen-core`, `rust-toolchain.toml`, and additive CI (`cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, `cargo-audit`, `cargo-deny`). | Zero changes to `pyproject.toml` `dependencies = []`; existing Python 3.11–3.13 CI 4/4 stays green; Rust checks pass on Linux & Windows. |
| **GW1.2** | Core Domain, Config & Identity/Secret Ports (`G01`, `G02`, `G16`) — **Complete** (`PR #92` / `967163f`) | Port `CoreConfig` fail-closed validation, immutable identity/scope/binding types (`ProviderId`, `TenantId`, `ConnectionId`, `CallId`, `PrincipalId`, `PermissionScope`, `VerifiedConnectionContext`, `VerifiedPrincipalContext`), and secret/crypto policy port traits to `crates/kaiwen-core` (keeping transport-layer synthetic HMAC bearer token signing out of Core). | Passes shared `tests/fixtures/gw0_golden_v1.json` negative & positive vectors with 100% parity against `tests/test_core_identity.py` and `tests/test_core_composition.py`. |
| **GW1.3** | Admission, Lifecycle State Machine & Drain (`G03`, `G17`) — **Complete** (`GW1.3-A` `PR #93` / `33d9494`, `GW1.3-B1` `PR #94` / `d73826c`, `GW1.3-B2` `PR #95` / `f5819c9`) | Port `AdmissionController` (atomic global/per-tenant ceilings, duplicate rejection, idempotent release), `ConnectionSupervisor` / `PrincipalConnectionSupervisor` termination-gated lease ownership, `InstanceDrainCoordinator` (`DrainReport`), and bounded-cardinality telemetry (`TerminalOutcomeBreakdown` `[u64; 63]`) & truthful `ReadinessStatus` to `crates/kaiwen-core`. | Passes concurrency, over-capacity, double-release, cancellation, drain-race, telemetry panic isolation, poisoned-accounting, and G17 breakdown tests (`61/61` Rust tests, `7/7` CI). *Contract completion only; network transport and production readiness belong to `GW2`–`GW8`.* |
| **GW1.4** | Veto-Only Hooks & Fake Transport Harness (`G15`, `G16`) — **Complete** (`PR #97` / `d74b19c`) | Implement typed, bounded, veto-only lifecycle hooks (`before_connect`, `after_authorize`, `on_connected`, `on_disconnect`) and an in-process fake transport harness validating `GW1` contracts with zero mandatory external services. | Veto-only negative tests confirm hooks can never weaken mandatory auth; fake transport exercises full connect -> active -> cancel/drain lifecycle with `WorkerGuard` fidelity, explicit 4-way `RollbackStatus`, separated managed/quarantine recovery, `12/12` applicable GW1 golden vectors, `78/78` Rust tests, and `7/7` post-merge CI. *Pilot contract completion only; real transport & FFI belong to `GW2`.* |

### Explicit `GW1` Non-Goals
- No Axum/Tower HTTP/WS server or `PyO3`/`maturin` Python FFI bridge (deferred to **`GW2`**).
- No Events/Notifications brokers or Redis adapters (deferred to **`GW3`**).
- No Voice binary media pumps or OpenAI/LiveKit adapters (deferred to **`GW4`**).
- No OIDC/reverse proxy/webhooks (deferred to **`GW5`**).
- No PyPI release, version bump, or replacement of the default Python runtime.

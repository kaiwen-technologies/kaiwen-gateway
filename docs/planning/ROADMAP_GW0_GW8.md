# Kaiwen Gateway — Proposed Transition Roadmap (`GW0`–`GW8`) & `GW1` Pilot Proposal

> **Status:** `PROPOSED — PLANNING ONLY` (Requires explicit maintainer acceptance per phase)
> **Authoritative Runtime Baseline:** Python `kaiwen-gateway==0.1.0b2` (`MAINTENANCE — INTEGRATION PENDING`)
> **Source:** Original Development Notebook (`2026-12-10`, SHA-256 `12b0305be2ce27ae22b141646f621b3984ac919065f41d050cc4f362450f8af6`, §6)

This roadmap defines the proposed **GW0–GW8** phased transition from the current pure-Python `v0.1.0b2` baseline to an optional/progressive Rust core substrate. **Completing a phase never automatically authorizes starting the next phase.**

---

## 1. Phase Overview (`GW0`–`GW8`)

| Phase | Scope | Status | Primary `Gxx` Coverage | Mandatory Exit Gate |
| --- | --- | --- | --- | --- |
| **GW0** | Documentation reconciliation, live baseline audit, compatibility contract inventory, threat model, reference register, Proposed ADRs (`0011`–`0013`), and GW1 pilot plan | `Ready for Maintainer Review` *(docs & evidence only)* | G01–G24 planning, G20, G24 | Exact `main` SHA & tests verified; contradiction table & public API inventory complete; `ADR-0011`..`0013` drafted as `Proposed`; zero runtime/dependency/release changes. |
| **GW1** | Bounded Rust Core Pilot: minimal workspace (`kaiwen-core` + optional FFI spike), Core config/identity/admission/drain parity, fake transport contract, golden-fixture parity harness | `Not started` *(requires `ADR-0011` & `ADR-0012` acceptance)* | G01, G03, G04, G13, G14, G15, G17, G20 | Python baseline untouched & default; Rust core passes identical golden & negative-security fixtures; zero regressions on Python 3.11–3.13 CI; clean rollback verified. |
| **GW2** | Voice Media Plane Parity: binary PCM16LE framing, bidirectional pumps, turn fencing, interruption, synthetic media WS & OpenAI adapter parity/conformance | `Not started` | G05, G16, G19 | Passes `RealtimeAdapterConformanceSuite` + 20 ms paced multi-session + in-flight interruption; apples-to-apples Python vs Rust benchmark on identical hardware. |
| **GW3** | Events & Notifications Parity: `/ws/events/v1`, `InMemoryEventBroker`, optional Redis Pub/Sub & Streams, recipient isolation, durable worker & crash recovery | `Not started` | G02, G06, G07, G11, G12 | Two-OS-process live Redis integration, competing workers, `XPENDING`/`XAUTOCLAIM`, DLQ quarantine, mandatory recipient isolation parity, and Redis outage isolation. |
| **GW4** | Security, Cryptography & ABI Hardening: TLS 1.3 / candidate hybrid PQ interop matrix (`ADR-0013`), AEAD/HMAC primitives, optional KMS/keystore boundary, Python wheel/ABI policy | `Not started` | G04, G08, G14, G15, G21–G24 | Interop & `PQ-required` fail-closed tests; `cargo-audit` / `cargo-deny` / SBOM / fuzzing green; zero secret leakage; explicit wheel/fallback decision executed. |
| **GW5** | Combined Multi-Process Qualification & Reliability Closure: mixed Voice+Events+Notifications soak, Linux `SIGTERM` active-workload shutdown (`#75`), `#76` readiness decision, Python vs Rust comparative report | `Not started` | G12, G13, G16, G17, G20, G21–G24 | Apples-to-apples latency/RSS/jitter/recovery report; zero unresolved P0/P1 findings; rollback drill verified under load. |
| **GW6** | Operations & Cross-Product Integration Pilots (A/B/C), Webhooks, Client Sync/Resync, Agent/MCP Proposal Boundary | `Not started` | G02, G08, G09, G10, G11, G18 | Pilots A (Workspace note sync), B (Agent -> Dashboard notification), C (Voice + isolated Redis outage) pass with disconnect/duplicate/missing-cursor/cross-tenant negative tests. |
| **GW7** | Conditional External Integrations & Additional SDKs: Verimor (if `OPEN-001`/`002` resolved), SIP/WebRTC adapters, external notification channels (if approved), TS/mobile clients | `Not started` | G07, G09, G10, G14, G23 | Each external integration gated by authoritative provider spec, license audit, security review, and dedicated ADR. |
| **GW8** | Production-Readiness Qualification & Release Governance (`Gate D` equivalent) | `Not started` | G16, G20, G24 | Separate deployment-specific SLO, legal/privacy (KVKK/GDPR), incident-response, key-rotation, and signed-artifact supply-chain sign-off. |

---

## 2. Rollback & Coexistence Invariants

Across `GW1`–`GW5`, the following guardrails are mandatory:
1. **Python stays the default runtime** until a phase passes both functional parity and apples-to-apples performance/reliability gates.
2. **Feature-flagged / shadow execution:** Rust components are introduced behind explicit opt-in configuration flags so any regression reverts instantaneously to the verified Python implementation.
3. **Zero silent wire or API drift:** Package version (`0.1.0b2`), `CORE_CONTRACT_VERSION` (`"1.0"`), `SEMANTIC_CONTRACT_VERSION` (`"1.0"`), and WebSocket wire versions (`/ws/synthetic-media/v1`, `/ws/events/v1`, `notifications.v1`) remain independent and unchanged unless explicitly updated by accepted ADR.
4. **No premature crates or services:** Do not scaffold speculative crates (`kaiwen-sip`, `kaiwen-kms`, `kaiwen-crypto`, etc.) before their owning phase is authorized.

---

## 3. Bounded `GW1` Rust Core Pilot Proposal (For Maintainer Approval)

**Prerequisite decisions before starting `GW1`:** Maintainer acceptance of [`ADR-0011`](../decisions/0011-rust-core-substrate-and-workspace.md) and [`ADR-0012`](../decisions/0012-python-rust-compatibility-and-ffi-migration.md) (specifically Open Decisions `D01`–`D05` in [`GW0_BASELINE_AND_EVIDENCE_REPORT.md`](GW0_BASELINE_AND_EVIDENCE_REPORT.md)).

### Proposed Issue / PR Decomposition

| Slice | Title | Bounded Scope | Acceptance Criteria |
| --- | --- | --- | --- |
| **GW1.1** | Rust Workspace & CI Hygiene | Add `Cargo.toml` workspace root, `crates/kaiwen-core`, `rust-toolchain.toml`, `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, `cargo-audit`, `cargo-deny` as an **additive** CI job (never weakening existing Python 3.11–3.13 jobs). | Zero changes to `pyproject.toml` `dependencies = []`; existing Python CI 4/4 stays green; Rust checks pass on Linux & Windows. |
| **GW1.2** | Core Domain, Config & Identity Parity | Port `CoreConfig` validation (fail-closed defaults) and immutable identity/binding/scope types (`ProviderId`, `TenantId`, `ConnectionId`, `CallId`, `PrincipalId`, `PermissionScope`, `VerifiedConnectionContext`, `VerifiedPrincipalContext`) to `crates/kaiwen-core` (keeping transport-layer synthetic HMAC bearer token signing in the transport/adapter layer, not Core). | Passes shared JSON golden fixture suite (valid + control-char/invalid-scope/cross-tenant negative vectors) with 100% parity against Python `tests/test_core_identity.py` and `tests/test_core_composition.py`. |
| **GW1.3** | Admission, Connection State Machine & Drain Parity | Port `AdmissionController` (global/per-tenant atomic ceilings, duplicate rejection, idempotent release), `ConnectionSupervisor` state transitions, and `InstanceDrainCoordinator` (`DrainReport`) to `crates/kaiwen-core`. | Passes concurrency, over-capacity, double-release, and drain-race property/unit tests matching Python `tests/test_core_admission.py`, `test_core_lifecycle.py`, `test_core_draining.py`. |
| **GW1.4** | Optional FFI Bridge Spike (`crates/kaiwen-py`) & Parity Harness | Minimal `PyO3` / `maturin` spike exposing selected Core primitives behind an opt-in experimental flag/extra, plus a comparative parity & overhead micro-benchmark harness. | Pure-Python default path works with **zero** Rust toolchain or native wheel installed; FFI error mapping, GIL release, and cancellation behavior verified; overhead measured honestly. |

### Explicit `GW1` Non-Goals
- No Voice media pumps or OpenAI adapters (deferred to `GW2`).
- No `/ws/events/v1`, Redis Pub/Sub/Streams, or Notifications workers (deferred to `GW3`).
- No TLS/PQ termination or KMS integration (deferred to `GW4`).
- No PyPI release, version bump, or replacement of the default Python runtime.

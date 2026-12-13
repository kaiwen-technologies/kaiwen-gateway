# Kaiwen Gateway — Proposed Rust Core Architecture & Cross-Product Boundaries

> **Status:** `PROPOSED — NOT IMPLEMENTED OR ACCEPTED`
> **Related Proposed ADRs:** [`ADR-0011`](../decisions/0011-rust-core-substrate-and-workspace.md), [`ADR-0012`](../decisions/0012-python-rust-compatibility-and-ffi-migration.md), [`ADR-0013`](../decisions/0013-cryptographic-policy-and-pqc-readiness.md)
> **Preserved Accepted ADRs:** [`ADR-0001`](../decisions/0001-modular-monolith.md)–[`ADR-0003`](../decisions/0003-library-and-server.md), [`ADR-0005`](../decisions/0005-v0-1-0a1-pypi-publishing-recovery.md)–[`ADR-0007`](../decisions/0007-notifications-module-architecture.md) (plus Proposed/implemented [`ADR-0004`](../decisions/0004-synthetic-binary-websocket-media.md), [`ADR-0008`](../decisions/0008-realtime-semantic-tool-side-channel.md), [`ADR-0009`](../decisions/0009-gpt-live-responses-delegation.md))

This document summarizes the **proposed** Rust-centered target architecture derived from the frozen `2026-12-10` development notebook (§2, §5, §7, §11) while strictly preserving Kaiwen Gateway's accepted modular-monolith and hexagonal invariants.

---

## 1. Architectural Invariants Preserved from Accepted ADRs

Regardless of implementation language (Python today, optional Rust substrate if `ADR-0011` is accepted):

1. **Modular Monolith (`ADR-0001`):** One repository and one deployable Gateway process by default; no premature microservice split.
2. **Hexagonal Architecture (`ADR-0002`):** Inward dependency direction only. Core defines typed domain models and ports; transports, brokers, and external providers live in outer adapters.
3. **Library + Server (`ADR-0003`):** Embeddable core plus optional runnable server and CLI — never two diverging implementations.
4. **Media / Control / Events Plane Isolation (`ADR-0004`, `ADR-0006`, `ADR-0007`, `ADR-0008`):**
   - High-frequency raw PCM16LE audio (`VoiceBridgeSession`) **never** traverses a generic event bus, persistent queue, or JSON serialization layer.
   - Semantic/tool proposals (`ADR-0008`) travel on a bounded, non-blocking side channel that never stalls audio pumps.
   - Events (`/ws/events/v1`) and Notifications (`notifications.r.<hash>`) share bounded queues and fail-closed authorization, with mandatory recipient isolation enforced unconditionally when Notifications is enabled.
5. **Fail-Closed Security:** Verify identity, scopes, origin/ticket, and admission **before** allocating upstream AI sessions or broker subscriptions. Hooks and host extensions may tighten or veto policy, never weaken mandatory isolation.

---

## 2. Proposed Plane Separation & Workspace Layout (Target — Not Yet Created)

If `ADR-0011` is accepted, Rust code would be introduced incrementally without creating empty speculative crates:

```text
Proposed Workspace (introduced incrementally per GW1–GW4):
├── crates/
│   ├── kaiwen-core/          # GW1: Config, identity, scopes, admission, lifecycle, drain, telemetry traits (no HTTP/Redis/provider deps)
│   ├── kaiwen-voice/         # GW2: AudioFrame, bounded pumps, turn fencing, semantic side channel, adapter traits
│   ├── kaiwen-events/        # GW3: EventEnvelope, topic/wildcard auth, bounded fan-out, Notifications domain/isolation, Redis adapter behind feature flag
│   ├── kaiwen-server/        # GW2–GW4: Axum/Tower HTTP+WS ingress, TLS/rustls boundary, CLI binary
│   └── kaiwen-py/            # GW1/GW4: Optional PyO3/maturin bridge preserving `kaiwen_gateway` Python API
└── src/kaiwen_gateway/       # Authoritative Python v0.1.0b2 implementation (default until parity + rollback gates pass)
```

**Design constraints on the proposed workspace:**
- `kaiwen-core` has **zero** dependency on `axum`, `hyper`, `redis`, `openai`, or `pyo3`.
- Async runtime (`tokio`) is owned by the server/bridge boundary, with explicit cancellation tokens and bounded channels (`mpsc` with byte + count accounting) mirroring Python's `1 MiB`/connection and `32 MiB` global budgets.
- No `unsafe` code in `kaiwen-core`, `kaiwen-voice`, or `kaiwen-events` (`#![forbid(unsafe_code)]` where feasible; FFI boundary isolated strictly to `kaiwen-py`).

---

## 3. Python / Rust Compatibility & Migration Trade-Offs

The current published package (`kaiwen-gateway==0.1.0b2`) has **`dependencies = []`** and ships as a pure-Python wheel (`py3-none-any`). Introducing Rust creates an explicit packaging decision (tracked in [`ADR-0012`](../decisions/0012-python-rust-compatibility-and-ffi-migration.md) and Open Decision `D02`):

| Option | Distribution Model | Pros | Trade-Offs / Risks |
| --- | --- | --- | --- |
| **Option A (Dual-Wheel / Optional Native Extra)** | Keep `kaiwen-gateway` pure-Python (`dependencies = []`) and publish an optional native acceleration package (e.g., `kaiwen-gateway[native]` / `kaiwen-gateway-native`) | Preserves 100% pure-Python fallback & zero-dependency core; zero install breakage on unsupported platforms | Two implementations to maintain during transition; parity drift risk |
| **Option B (Platform Wheels + Pure-Python Fallback)** | Build `maturin` platform wheels for Linux/Windows/macOS x86_64/arm64 with sdist/pure-Python fallback | Single `pip install kaiwen-gateway` UX | Complex CI wheel matrix; sdist builds require Rust toolchain unless pure-Python fallback is maintained |
| **Option C (Standalone Rust Binary + Thin Python Client)** | Run Rust `kaiwen-gateway` as a sidecar/service; Python library becomes a thin typed client/SDK | Cleanest process/runtime isolation; zero GIL/FFI boundary issues | Breaks in-process embeddable library model (`ADR-0003`) for Python hosts |

**GW0 stance:** Do not commit to Option A, B, or C without maintainer approval of `ADR-0012`.

---

## 4. Cross-Product Ownership Boundaries (`Operations`, `Agent`, `Memory`, `Speech`)

From the frozen `2026-12-10` notebook (§11), Kaiwen Gateway must remain a **scoped communication transport and policy-enforcing resource server**, never a system of record for product data:

| System | Authoritative Ownership | Must NOT Be Duplicated in Gateway |
| --- | --- | --- |
| **Kaiwen Gateway** | Ingress auth/tickets, tenant/recipient isolation, admission/quotas, media pumps & turn fencing, Events fan-out & Streams durability, Notifications dispatch, sanitized telemetry | Business task/project state, user password store, agent reasoning loop, tool approval/execution, durable recordings, centralized encryption for other products |
| **Kaiwen Agent** | Agent reasoning loop, session memory orchestration, MCP/function tool registry, tool authorization, human-in-the-loop approvals, execution/run state | Gateway only transports `ToolCallRequested` proposals and `ToolResult` responses (`ADR-0008`/`0009`); **a model tool call is never authorization** |
| **Kaiwen Memory** | Encrypted durable records, vector/search indexes, retention, deletion, backups, and its own encryption key boundaries | Gateway does not persist raw prompts, emails, reports, or transcripts in shared events |
| **Kaiwen Speech** | Local/remote STT/TTS inference and explicitly consented optional audio recording | Gateway defaults to **zero audio/transcript persistence (`SEC-006`)** |
| **Kaiwen Operations / Host App** | Authoritative projects, runs, tasks, reports, user consent, notification inbox/read state, OAuth connector token refresh & reconciliation | Gateway events carry stable `event_id`, `correlation_id`, `causation_id`, and scoped **references** only — never raw private emails, credentials, or report bodies by default |

### Proposed Integration Pilots (`GW6` — Not Started)
- **Pilot A (Workspace Sync):** Two clients edit a workspace note; host app owns authoritative DB + version/cursor; Gateway delivers change notifications and signals explicit resync on cursor gap.
- **Pilot B (Agent -> Dashboard):** Agent emits a scoped run/approval event -> Gateway enforces tenant/recipient isolation -> authorized dashboard receives notification reference.
- **Pilot C (Voice + Isolated Redis Outage):** Active Voice session continues cleanly through Speech/Agent boundary while Redis Events backend experiences temporary outage and reconnects.

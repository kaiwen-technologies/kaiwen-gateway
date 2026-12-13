# ADR-0011: Rust Core Substrate, Workspace Layout, and Plane Separation

- **Status:** Accepted (phased, opt-in Rust core architecture accepted 2026-12-13; **`GW1.1` only authorized**; `GW1.2`–`GW8` and downstream packaging/FFI/TLS/PQ designs remain conditional on separate authorizations and `ADR-0012`/`ADR-0013`)
- **Date:** 2026-12-13 (Accepted 2026-12-13 for phased architecture & `GW1.1` scope)
- **Decision owners:** Kaiwen Gateway maintainers (Decisions `D01`, `D03`, `D04`, `D05`, `D10`)
- **Related requirements:** `FR-CORE-001`–`007`, `FR-VOICE-001`–`006`, `NFR-PERF-004`, `NFR-PERF-006`, `ADR-0001`, `ADR-0002`, `ADR-0003`, `ADR-0006`, `ADR-0007`, `ADR-0008`
- **Supersedes:** None (preserves `ADR-0001`–`ADR-0007`; `ADR-0010` is reserved by open Draft PR `#84`)

## Context and problem

Kaiwen Gateway `v0.1.0b2` is a verified pure-Python experimental beta (`dependencies = []`, Python 3.11–3.13) covering Gateway Core, Voice (`VoiceBridgeSession`, `LIVE_VERIFIED` OpenAI Realtime & GPT-Live adapters), Events (`E1`–`E4`, `/ws/events/v1`, optional `[redis]` Pub/Sub & Streams), and Notifications (`N0`–`N4`, mandatory recipient isolation, durable delivery & recovery).

Empirical M5 synthetic qualification on `v0.1.0b2` documented a concrete single-threaded `asyncio` scaling boundary: at 100 concurrent synthetic calls (5,000 PCM16LE frames/sec), media integrity remains 100% (0% loss), but median p95 echo RTT reaches ~2,045 ms due to single-threaded event-loop transit backlog. Additionally, long-term roadmap goals (`G01`–`G24`) envision predictable low-jitter media pumping, stronger memory/concurrency isolation, native TLS/hybrid-PQ readiness, and eventual cross-language embedding.

At the same time, rewriting the platform prematurely or breaking `v0.1.0b2` contracts, zero-dependency Python ergonomics, or accepted hexagonal boundaries would create severe regression and maintenance risk.

## Decision

Adopt a **phased, opt-in Rust core substrate** (`GW1`–`GW8`) governed by the following non-negotiable rules:

1. **Preserve Accepted Architecture (`ADR-0001`–`0003`):** Remain a **Modular Monolith** with **Hexagonal Architecture** (inward dependencies only) and **Library + Server** reuse. Do not split into microservices or separate repositories (`kaiwen-security`, `kaiwen-crypto`, etc.).
2. **Incremental Workspace Introduction (Aligned to Frozen `GW1`–`GW7`):** Introduce Rust crates only when their owning phase is authorized — never scaffold empty speculative crates:
   - `GW1` (`G01`/`G02`/`G03`/`G15`/`G16`/`G17`): `crates/kaiwen-core` (contracts, config, immutable identity, scopes, admission, lifecycle state machine, drain coordinator, veto-only hooks, telemetry traits; zero HTTP/Redis/provider/PyO3 deps) + fake transport test harness.
   - `GW2` (`G04`/`G18`): `crates/kaiwen-server` (Axum/Tower HTTP+WS ingress, TLS/rustls boundary, CLI) + optional `crates/kaiwen-py` Python FFI bridge.
   - `GW3` (`G06`/`G07`/`G08`/`G10`): `crates/kaiwen-events` (Events & Notifications domain, mandatory recipient isolation, optional Redis feature, cursor/gap recovery).
   - `GW4` (`G11`/`G12`): `crates/kaiwen-voice` (binary PCM16LE framing, bounded pumps, turn fencing, interruption, optional LiveKit adapter).
   - `GW5` (`G02`/`G05`/`G09`) & `GW6` (`G13`/`G14`): Optional OIDC/proxy/webhooks and AI/Agent protocol adapters only when separately authorized.
3. **Strict Plane Separation:** Raw high-frequency Voice media frames **never** traverse a generic event bus, persistent queue, or JSON serialization layer. Semantic/tool proposals (`ADR-0008`/`0009`) remain on a bounded non-blocking side channel.
4. **Python Remains Default Until Parity & Rollback Gates Pass:** Every Rust slice is introduced behind explicit opt-in flags/extras and verified against identical golden fixtures, negative security tests, and apples-to-apples benchmarks on the same hardware before any default switch is proposed.
5. **Memory Safety Discipline:** Target `#![forbid(unsafe_code)]` in `kaiwen-core`, `kaiwen-voice`, and `kaiwen-events`; confine any necessary FFI `unsafe` code strictly to `crates/kaiwen-py`.

## Alternatives considered

1. **Stay Pure Python Indefinitely (Multi-Process Uvicorn Workers Only):**
   - *Pros:* Zero Rust toolchain/packaging complexity; preserves pure-Python simplicity.
   - *Cons:* Higher per-worker memory footprint, GIL/asyncio event-loop jitter under dense mixed Voice+Events workloads, weaker native TLS/PQ control, harder cross-language SDK reuse.
2. **Clean-Sheet Rust Rewrite Replacing Python Immediately:**
   - *Pros:* Fast architectural reset without Python compatibility baggage.
   - *Cons:* Unacceptable risk to verified `v0.1.0b2` behavior, breaks existing Python library consumers and tests, violates incremental milestone discipline (`AGENTS.md` §2.1).
3. **Go or C++ Core:**
   - *Pros:* Mature networking ecosystems.
   - *Cons:* Go GC pauses and cgo FFI overhead complicate Python embedding and real-time audio pacing; C++ increases memory-safety risk on untrusted ingress parsers.

## Consequences and trade-offs

- **Positive:** Preserves all accepted `v0.1.0b2` contracts and security invariants while enabling bounded, measurable evaluation of Rust performance, memory usage, and concurrency safety.
- **Negative:** Dual-language CI, review surface, and temporary parity maintenance during `GW1`–`GW8`.
- **Neutral / Guardrail:** No Rust performance speedup is assumed or advertised until apples-to-apples benchmarks on identical fixtures and hardware prove it.

## Validation / acceptance evidence

- **GW0 (Complete — PR #90 / `47f59a6a4999187d6dd0bc3df1167f0e3bdec2ab`):** Contradiction audit, public API inventory (`432` `__all__` symbols across 11 modules), golden compatibility fixtures, reproducible Python baseline, 22-repo audit, and frozen scope concordance test recorded in [`docs/planning/GW0_BASELINE_AND_EVIDENCE_REPORT.md`](../planning/GW0_BASELINE_AND_EVIDENCE_REPORT.md).
- **Recorded Maintainer Decisions (`2026-12-13`):**
  - `D01` (`ACCEPT`): Phased, opt-in Rust core architecture accepted; only **`GW1.1`** implementation authorized.
  - `D03` (`ACCEPT`): Minimal Cargo workspace + `crates/kaiwen-core` only; fake transport harness belongs to `GW1.4`; no speculative crates.
  - `D04` (`ACCEPT WITH PRECISION`): Preserve byte-exact binary framing and specified cryptographic derivations, normative wire schemas/limits/close codes/observable behavior, and semantic typed API/exception compatibility; do not require arbitrary JSON object serialization to be byte-for-byte identical unless a canonical format is explicitly specified.
  - `D05` (`ACCEPT`): Pure Python remains default; any future shadow path must avoid duplicate externally visible effects; runtime fallback must be tested before activation.
  - `D10` (`CONDITIONAL ACCEPT`): Only minimal dependencies necessary for an authorized slice after exact-version, license, advisory, transitive dependency, and platform review (`GW1.1` uses **zero** external Rust runtime crates).
- **GW1.1 (Authorized):** Minimal Cargo workspace, `crates/kaiwen-core` with `#![forbid(unsafe_code)]`, `rust-toolchain.toml`, `deny.toml`, additive Linux & Windows Rust CI (`fmt`, `clippy -D warnings`, `test`, `cargo-audit`, `cargo-deny`), and zero regressions on Python 3.11–3.13 CI 4/4. `GW1.2`–`GW8` remain conditional on separate maintainer authorizations.

## Reconsideration triggers

- Maintainer rejects Rust packaging/toolchain maintenance cost (`ADR-0012` / `D01`–`D02`).
- Apples-to-apples `GW1`/`GW2`/`GW4` benchmarks show FFI overhead negates Rust gains for Python-embedded hosts.
- Multi-process Python deployment proves sufficient for all real operational workloads.

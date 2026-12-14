# Kaiwen Gateway — Rust Core Transition Planning (`GW0`–`GW8`)

> **Status:** `PROPOSED — PLANNING ONLY` (Not implemented, not accepted as runtime baseline)
> **Authoritative Runtime Baseline:** Python `kaiwen-gateway==0.1.0b2` (`MAINTENANCE — INTEGRATION PENDING`)
> **Verified `main` Baseline SHA:** `c72296e33e707f37db2d86cbfb421f2ef5bcdad5`
> **Planning Scope Source:** Original Development Notebook (`2026-12-10`, SHA-256 `12b0305be2ce27ae22b141646f621b3984ac919065f41d050cc4f362450f8af6`)
> **Last Updated:** 2026-12-13

This directory contains the **proposed** engineering planning artifacts, threat model, external reference register, and **GW0** baseline evidence for a potential phased transition of Kaiwen Gateway toward a Rust core substrate (`G01`–`G24` feature scope, `GW0`–`GW8` roadmap).

**Nothing in `docs/planning/` claims that Rust runtime components, hybrid post-quantum TLS, multi-language SDKs, or external notification channels are implemented, accepted, or shipped.** The published Python experimental beta (`v0.1.0b2`) and existing accepted ADRs remain authoritative until maintainers explicitly accept proposed ADRs and authorize each bounded implementation milestone.

---

## 1. Source-of-Truth Precedence

When any planning note conflicts with checked-in repository policy or code, the higher tier wins and the conflict must be escalated explicitly rather than silently resolved:

| Tier | Sources | Authority |
| --- | --- | --- |
| **Tier 1 (Binding Policy & Requirements)** | User-approved task scope, [`AGENTS.md`](../../AGENTS.md), [`SECURITY.md`](../../SECURITY.md), [`docs/REQUIREMENTS.md`](../REQUIREMENTS.md) | Governing operating rules, security invariants, V1 + Events/Notifications requirements and acceptance gates (`AGENTS.md` §1). |
| **Tier 2 (Accepted Architecture & Active Baseline)** | Accepted ADRs ([`ADR-0001`](../decisions/0001-modular-monolith.md)–[`ADR-0003`](../decisions/0003-library-and-server.md), [`ADR-0005`](../decisions/0005-v0-1-0a1-pypi-publishing-recovery.md)–[`ADR-0007`](../decisions/0007-notifications-module-architecture.md)), [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md), [`docs/PUBLIC_API_AND_COMPATIBILITY.md`](../PUBLIC_API_AND_COMPATIBILITY.md), [`ROADMAP.md`](../../ROADMAP.md), [`CHANGELOG.md`](../../CHANGELOG.md), and live `src/` & `tests/` *(authoritative for observed runtime behavior)* | Accepted architectural boundaries, verified milestone status, and actual implemented Python `v0.1.0b2` behavior. |
| **Tier 3 (Proposed Implementation on `main`)** | [`ADR-0004`](../decisions/0004-synthetic-binary-websocket-media.md), [`ADR-0008`](../decisions/0008-realtime-semantic-tool-side-channel.md), [`ADR-0009`](../decisions/0009-gpt-live-responses-delegation.md), and open Draft PR `#84` (reserving `ADR-0010`) | Merged or in-flight Python capabilities marked `Status: Proposed` awaiting formal maintainer acceptance / live verification. |
| **Tier 4 (Frozen Planning Scope)** | Original Development Notebook (`2026-12-10`, SHA-256 `12b0305be2ce27ae22b141646f621b3984ac919065f41d050cc4f362450f8af6`) and this `docs/planning/` set | Frozen `G01`–`G24` planning scope and `GW0`–`GW8` phase structure; **non-authoritative** until approved via ADR/milestone sign-off. |
| **Tier 5 (External References)** | External repositories, RFCs, standards, and crates listed in [`EXTERNAL_REFERENCE_REGISTER.md`](EXTERNAL_REFERENCE_REGISTER.md) | Study/pattern references only; no license clearance or code-copying permission implied. |

---

## 2. Document Index

| Document | Purpose | Status |
| --- | --- | --- |
| [`GW0_BASELINE_AND_EVIDENCE_REPORT.md`](GW0_BASELINE_AND_EVIDENCE_REPORT.md) | Verified `main` baseline, source-vs-repo contradiction table, public API/CLI/ASGI/wire inventory, local test/build evidence, `#68`/`#75`/`#76` dispositions, Draft PR `#84` interaction, and Decisions `D01`–`D14` | GW0 Complete (`PR #90` / `47f59a6`) |
| [`GW1_1_RUST_DEPENDENCY_INVENTORY.md`](GW1_1_RUST_DEPENDENCY_INVENTORY.md) | `GW1.1` Rust crate dependency inventory (`0` external runtime crates), pinned toolchain, and supply-chain CI tools (`D10`) | `GW1.1` Complete (`PR #91` / `607da3c`) |
| [`GW1_2_CORE_PARITY_AND_DEPENDENCIES.md`](GW1_2_CORE_PARITY_AND_DEPENDENCIES.md) | `GW1.2` Rust Core domain/config/identity/registry parity matrix and dev-only `serde_json` dependency inventory (`D10` Option 1) | `GW1.2` (`In progress`) |
| [`FEATURE_GROUPS_G01_G24.md`](FEATURE_GROUPS_G01_G24.md) | Complete frozen `G01`–`G20` + `G21`–`G24` feature matrix mapped to `GW0`–`GW8`, current Python `v0.1.0b2` parity, ownership boundaries, and required evidence | `Proposed` |
| [`ROADMAP_GW0_GW8.md`](ROADMAP_GW0_GW8.md) | Phased `GW0`–`GW8` transition roadmap, exit gates, rollback rules, and bounded `GW1` Rust Core pilot proposal | `Proposed` |
| [`RUST_ARCHITECTURE_PROPOSAL.md`](RUST_ARCHITECTURE_PROPOSAL.md) | Proposed Rust modular monolith / hexagonal architecture, plane separation, Python/FFI compatibility options, and Operations/Agent/Memory/Speech ownership boundaries | `Proposed` |
| [`SECURITY_AND_CRYPTO_THREAT_MODEL.md`](SECURITY_AND_CRYPTO_THREAT_MODEL.md) | `G21`–`G24` threat model, trust boundaries, TLS 1.3 + candidate hybrid PQ profile, AEAD/envelope encryption, supply-chain gates, and Handbook dependency | `Proposed` |
| [`EXTERNAL_REFERENCE_REGISTER.md`](EXTERNAL_REFERENCE_REGISTER.md) | Audit ledger for candidate external reference projects and crates (study/adapter/defer classification; not license clearance) | `Proposed` |

---

## 3. Associated Proposed ADRs

To avoid colliding with open Draft PR `#84` (`feat/conversation-guidance`, which introduces `docs/decisions/0010-mid-session-conversation-guidance.md`), the Rust transition proposals are numbered starting at **`ADR-0011`**:

| ADR | Title | Status |
| --- | --- | --- |
| `ADR-0010` *(Reserved)* | Mid-session conversation guidance (open Draft PR `#84`) | Reserved — not modified here |
| [`ADR-0011`](../decisions/0011-rust-core-substrate-and-workspace.md) | Rust Core Substrate, Workspace Layout, and Plane Separation | `Accepted` *(phased architecture & `GW1.1` only; `GW1.2`–`GW8` conditional)* |
| [`ADR-0012`](../decisions/0012-python-rust-compatibility-and-ffi-migration.md) | Python/Rust Public Compatibility, Versioning, and FFI Migration Strategy | `Proposed` |
| [`ADR-0013`](../decisions/0013-cryptographic-policy-and-pqc-readiness.md) | Cryptographic Policy, TLS/Hybrid-PQ Readiness, and Secret Ownership Boundaries | `Proposed` |

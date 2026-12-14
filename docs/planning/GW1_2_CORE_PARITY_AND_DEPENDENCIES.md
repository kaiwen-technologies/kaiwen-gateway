# Kaiwen Gateway — GW1.2 Core Domain, Parity & Dependency Inventory

> **Status:** `GW1.2 — Core Domain, Config & Identity` (Draft PR review pending)
> **Date:** `2026-12-14`
> **Governing Decisions:** `ADR-0011` (`Accepted` phased opt-in Rust core), `D04`, `D05`, **`D10` Option 1** (`0` external runtime crates; dev-only `serde_json`)

---

## 1. Rust Module & Python Parity Matrix

| Rust Module (`crates/kaiwen-core/src/`) | Python Authority (`src/kaiwen_gateway/core/`) | Parity Level | Documented Differences / Boundaries |
| --- | --- | --- | --- |
| `config.rs` (`CoreConfig`, `IngressMode`, `EventsIngressMode`, `ConfigValue`, `validate_core_config`) | `config.py` | **Semantic + Normative Parity** | Immutable private fields; defaults (`"default"`, `25`, `10`, `"disabled"`, `"disabled"`); `MAX_CONFIGURED_CONNECTIONS = 10_000`; `from_mapping` rejects unknown keys, invalid types, and `Bool` passed as integer. |
| `identity.rs` (`ProviderId`, `TenantId`, `ConnectionId`, `CallId`, `PrincipalId`, `ProviderCallRef`, `PermissionScope`, `ScopeSet`, `UntrustedConnectionClaims`, `ProviderPrincipal`, `TenantCallBinding`, `TenantPrincipalBinding`, `VerifiedConnectionContext`, `VerifiedPrincipalContext`, `bind_*`, `resolve_*`, auth ports) | `identity.py` | **Semantic Parity + Strengthened Rust Boundary** | Exact ASCII/length/scope (`<= 64`) rules without normalization; **`VerifiedConnectionContext` and `VerifiedPrincipalContext` omit unrestricted public constructors** (private fields; minted only via `bind_*` / `resolve_*`). Sync port traits in `GW1.2` (no async runtime in Core). Structural validation is **not** cryptographic authentication. |
| `registry.rs` (`ModuleId`, `ModuleDescriptor`, `validate_contract_version`, `ModuleRegistry`, `MAX_COMPOSED_MODULES = 64`) | `contracts.py`, `registry.py`, `composition.py` | **Semantic Parity** | Exact lowercase module ID & `CORE_CONTRACT_VERSION = "1.0"` validation; deterministic registration order; atomic duplicate rejection; **`MAX_COMPOSED_MODULES = 64` is NOT enforced inside `ModuleRegistry::register()`** (matches Python `GatewayCore` vs `ModuleRegistry` separation). No runtime `startup`/`shutdown` orchestration in `GW1.2`. |
| `security.rs` (`SecretRef`, `SecretProviderPort`, `TlsPolicyProfile`, `CryptoPolicyPort`) | `G02` / `G21` (`ADR-0013`, `Proposed`) | **Pure Port Traits Only** | Redacted `SecretRef` + read-only policy traits only; **zero** TLS, PQC, encryption, KMS, or token verification implementation. |
| `error.rs` (`CoreError`) | `exceptions.py` | **Semantic Parity (Secret-Safe)** | Pure `std::error::Error` (no `thiserror`); raw invalid identity/scope/claim inputs are never echoed in `Display` or `Debug`. |

---

## 2. Rust Dependency Inventory (`D10` Option 1)

### Runtime `[dependencies]`
- **Count:** **`0`** external crates (pure `std`, `#![forbid(unsafe_code)]`, `publish = false`).

### Dev-Only `[dev-dependencies]` (Direct & Compiled Transitive Graph)
| Crate | Exact Pinned Version | Relation | License (SPDX) | Advisory Status (`cargo audit`) |
| --- | :---: | :---: | :---: | :---: |
| `serde_json` | `=1.0.157` | Direct (`[dev-dependencies]` only) | `MIT OR Apache-2.0` | `0` vulnerabilities |
| `itoa` | `1.0.19` | Transitive (dev) | `MIT OR Apache-2.0` | `0` vulnerabilities |
| `memchr` | `2.8.4` | Transitive (dev) | `Unlicense OR MIT` | `0` vulnerabilities |
| `serde_core` | `1.0.230` | Transitive (dev) | `MIT OR Apache-2.0` | `0` vulnerabilities |
| `zmij` | `1.0.23` | Transitive (dev) | `MIT` | `0` vulnerabilities |

*(Additional uncompiled optional lockfile entries in `Cargo.lock` — `serde 1.0.230`, `serde_derive 1.0.230`, `proc-macro2 1.0.107`, `quote 1.0.47`, `syn 3.0.10`, `unicode-ident 1.0.27` — are all `MIT OR Apache-2.0` / `Unicode-3.0`, verified by `cargo audit` and `cargo deny check`.)*

---

## 3. Parity Verification Evidence

- Direct Rust replay of [`tests/fixtures/gw0_golden_v1.json`](../../tests/fixtures/gw0_golden_v1.json) in [`crates/kaiwen-core/tests/gw0_golden_parity.rs`](../../crates/kaiwen-core/tests/gw0_golden_parity.rs) (`9` integration tests + `3` library unit tests = `12` Rust tests passing).
- Covers: config defaults/unknown keys/bool-as-int/bounds, canonical ASCII/length/control-char identity & scope rejection, secret-safe `Display`/`Debug` redaction, provider-binding mismatches, cross-tenant/cross-scope/cross-principal/untrusted-claim escalation rejection, authenticate-before-authorize port ordering, deterministic `ModuleRegistry` ordering & atomic duplicate rejection, unrestricted `ModuleRegistry` vs `MAX_COMPOSED_MODULES = 64` parity, and redacted `SecretRef` / `CryptoPolicyPort`.

# Kaiwen Gateway — GW1.1 Rust Dependency & Supply-Chain Inventory

> **Status:** `GW1.1 — Rust Workspace & CI Hygiene` (Draft PR review pending)
> **Date:** `2026-12-13`
> **Governing Decisions:** `ADR-0011` (`Accepted` for phased opt-in Rust core & `GW1.1`), `D01`, `D03`, `D04`, `D05`, `D10`

---

## 1. Runtime & Build Crate Dependencies (`crates/kaiwen-core`)

| Crate | Exact Version | License (SPDX) | Transitive Dependencies | Advisory Status | Platform Support | Authorization (`D10`) |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| *(None — pure `std`)* | `N/A` | `N/A` | `0` | Clean (`cargo audit` 0 vulnerabilities) | Linux, Windows, macOS | **0 external Rust crates adopted in `GW1.1`** |

- **`crates/kaiwen-core`** enforces `#![forbid(unsafe_code)]`, `publish = false`, and has **zero** external runtime or dev crate dependencies in `GW1.1`.
- **Zero third-party source code** from [`EXTERNAL_REFERENCE_REGISTER.md`](EXTERNAL_REFERENCE_REGISTER.md) has been copied or adopted.

---

## 2. Pinned Toolchain & CI Security Tools

| Tool / Action | Exact Pin | License / Governance | Purpose |
| --- | --- | --- | --- |
| Rust toolchain (`rust-toolchain.toml`) | `1.99.1` (`rustfmt`, `clippy`, `minimal`) | Dual `MIT / Apache-2.0` | Deterministic formatting, lints, and compilation across Linux & Windows |
| `actions/checkout` | `d23441a48e516b6c34aea4fa41551a30e30af803` (`v6.1.0`) | `MIT` | Least-privilege repo checkout (`persist-credentials: false`) |
| `taiki-e/install-action` | `062d82859d20a0f57c83c675991076a8024f2d02` (`v2`) | Dual `Apache-2.0 / MIT` | Installs prebuilt `cargo-audit` and `cargo-deny` binaries in `rust-ci.yml` |
| `cargo-audit` / `cargo-deny` | `cargo-audit@0.23.0`, `cargo-deny@0.22.3` (via `rust-ci.yml` + [`deny.toml`](../../deny.toml)) | Dual `Apache-2.0 / MIT` | RustSec advisory check + SPDX allowlist (`MIT`, `Apache-2.0`, `ISC`, `Unicode-3.0`) + wildcard/source bans |

---

## 3. Python Package Isolation Confirmation

- `pyproject.toml` (`dependencies = []`), `uv.lock`, `src/kaiwen_gateway/`, and `.github/workflows/ci.yml` are **completely unchanged**.
- Pure-Python `kaiwen-gateway==0.1.0b2` remains the default package and runtime.

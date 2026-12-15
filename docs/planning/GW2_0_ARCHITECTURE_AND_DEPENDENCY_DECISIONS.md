# GW2.0 — Architecture, Distribution (`D02`), Dependency (`D10`) & TLS/PQC (`ADR-0013`) Decision Package

- **Status:** Proposed Decision Package (`GW2.0` documentation-only Draft PR; **no runtime code, no new dependencies, no new crates, no ADR status changes**)
- **Verified Baseline:** `main` at `b53ec6339a7d63edc748c6e39da774318834a3e4` (`GW1` Rust Core Pilot Closed & Verified: PR `#97` `d74b19c`, PR `#98` `b53ec63`; `78/78` Rust tests, `7/7` CI)
- **Authoritative Runtime:** Python `kaiwen-gateway==0.1.0b2` (`dependencies = []`, `py3-none-any`, Python `3.11`–`3.13`)
- **Pinned Rust Toolchain:** `1.99.1` (`rust-toolchain.toml`, `#![forbid(unsafe_code)]`)
- **Related Proposed ADRs (Remain `Proposed`):** [`ADR-0012`](../decisions/0012-python-rust-compatibility-and-ffi-migration.md), [`ADR-0013`](../decisions/0013-cryptographic-policy-and-pqc-readiness.md)

> **Governance Rule:** This document prepares decisions for explicit maintainer sign-off prior to authorizing `GW2.1`. Neither `ADR-0012` nor `ADR-0013` is marked `Accepted` here.

---

## 1. Decision `D02` — Python/Rust Distribution Topology (`ADR-0012`)

### 1.1 Evaluated Alternatives

- **Option A (Provisional Preferred Direction — Recommended):** Pure-Python default (`kaiwen-gateway`, `py3-none-any`, `dependencies = []`) + separately published optional native distribution (e.g. `kaiwen-gateway-native` exposing private native module `_kaiwen_gateway_native`, wired via `kaiwen-gateway[native]`).
- **Option B:** Platform-specific binary wheels published directly under `kaiwen-gateway` (with pure-Python sdist/wheel fallback).
- **Option C:** Standalone Rust server binary (`kaiwen-gateway-server`) + thin Python HTTP/WS client SDK (revisiting `ADR-0003` in-process embedding).

### 1.2 Comprehensive Comparison Matrix

| Dimension | Option A: Pure-Python Default + Optional Native Package (**Recommended**) | Option B: Platform Wheels Under `kaiwen-gateway` | Option C: Standalone Rust Binary + Thin Python SDK |
| :--- | :--- | :--- | :--- |
| **`v0.1.0b2` backward compatibility** | **Highest.** Zero change to default `pip install kaiwen-gateway` or `create_gateway_app()`. | Medium. Platform wheel install alters runtime codepath by default unless feature-gated. | **Breaking** for in-process ASGI/Python embedding (`ADR-0003` ports). |
| **Preserves `dependencies = []`** | **Yes.** Base `kaiwen-gateway` stays zero-dependency; `[native]` is an optional extra. | **Yes** for pure-Python metadata, but ties base release cadence to native wheel builds. | **No** for thin SDK if HTTP/WS client libs become mandatory, or requires out-of-process daemon. |
| **Pure-Python `py3-none-any` wheel** | **Always available** on every platform, OS, and architecture. | Complex on PyPI: mixing platform wheels and `py3-none-any` under one package can silently pick pure-Python on mismatched tags or fail source builds. | Pure-Python SDK only; server is non-Python binary. |
| **Package naming & namespace collision** | Clean separation: distribution `kaiwen-gateway-native` installs private module `_kaiwen_gateway_native` (zero collision with `kaiwen_gateway.*`). | Single distribution `kaiwen-gateway`; risk of stale `.so`/`.pyd` shadowing pure-Python modules on editable/partial upgrades. | Separate binary distribution; no Python module collision. |
| **`[native]` extra requires separate package?** | **Yes.** `kaiwen-gateway[native]` pins a tightly bounded version range of `kaiwen-gateway-native` (e.g. exact matching minor/core-ABI version). | No separate package, but cannot opt out of native binary download on supported platforms. | N/A (separate binary). |
| **Install/import when native wheel unavailable** | `pip install kaiwen-gateway` always succeeds; `pip install kaiwen-gateway[native]` fails cleanly if no wheel & no Rust toolchain (never silently corrupts base install). | `pip` falls back to sdist -> triggers Rust compilation if `maturin` build-backend is declared, breaking users without `rustc`. | Server binary unavailable on unsupported OS/arch. |
| **Python 3.11 / 3.12 / 3.13 support** | Full support. `PyO3` `abi3-py311` candidate yields one wheel per platform for CPython 3.11–3.13 (note: free-threaded `3.13t` and PyPy do **not** share CPython `abi3` and require separate builds or pure-Python fallback). | Same ABI3 caveats, but failure blocks base `kaiwen-gateway` release on new Python versions. | Independent of Python ABI. |
| **Linux x86_64 / Windows amd64 / macOS arm64** | Native wheels built per platform in CI for `kaiwen-gateway-native`; unsupported platforms (e.g. Alpine musl, ARMv7, BSD) still run pure-Python `kaiwen-gateway`. | Every base release blocked until all platform wheels succeed. | Requires cross-platform binary release pipeline. |
| **Rust toolchain on source install** | Required **only** if building `kaiwen-gateway-native` from sdist; never required for `kaiwen-gateway`. | Required whenever pip selects sdist for `kaiwen-gateway`. | Required to build Rust binary from source. |
| **Upgrade, uninstall, rollback & version skew** | Instant rollback via `KAIWEN_GATEWAY_BACKEND=python` or `pip uninstall kaiwen-gateway-native`. Startup checks `NATIVE_ABI_VERSION` + `CORE_CONTRACT_VERSION` to reject version skew fail-closed. | Rollback requires downgrading the entire `kaiwen-gateway` package. | Requires managing two independent processes/versions. |
| **Reproducible build & supply chain** | `kaiwen-gateway` retains existing pure-Python OIDC Trusted Publishing; `kaiwen-gateway-native` adds `Cargo.lock` + `cargo-audit` + `cargo-deny` + pinned `maturin` wheel provenance. | Couples pure-Python and native supply chains in one release artifact. | Separate Rust binary provenance pipeline. |

### 1.3 Deterministic Opt-In Backend Selector & Failure Policy

Proposed environment/config selector: `KAIWEN_GATEWAY_BACKEND` (or explicit `backend=` parameter):
- **`python` (default):** Always uses authoritative Python `v0.1.0b2` implementation; never imports `_kaiwen_gateway_native`.
- **`native` (explicit opt-in):** Requires `_kaiwen_gateway_native` to be installed and ABI/contract-compatible. **Fails closed** if missing or incompatible (never silently downgrades when operator explicitly requested `native`).
- **`auto` (future opt-in, disabled by default in `GW2`):** Only permitted if maintainer explicitly approves in `GW2.4`+; selects `native` if pre-startup compatibility check passes, otherwise `python` **before** startup.

**Strict Differentiation of 4 Failure Modes:**

| Failure Mode | Required Behavior | Silent Fallback Permitted? |
| :--- | :--- | :---: |
| **1. Native backend unavailable before startup** | Under `python`: ignored. Under `native`: fail closed at startup (`ServerDependencyError` / exit `1`). Under future `auto`: log explicit notice and select `python` before admitting any connection. | Only under explicit `auto` pre-startup |
| **2. Explicit `native` opt-in with incompatible ABI/version** | **Fail closed immediately** (`CoreConfigurationError` / exit `1`); report expected vs. actual `CORE_CONTRACT_VERSION` and `NATIVE_ABI_VERSION`. | **NO** |
| **3. Native backend runtime failure after acquiring resources** | **Fail closed.** Never silently switch live connections to Python or abandon active leases/workers; transition instance to draining/stopped and surface truthful error/unresolved accounting. | **NO** |
| **4. Security-critical failure** (auth, authz, hook veto, lock poison, TLS policy) | **Fail closed always.** Never retry or fall back to Python to bypass a rejected security check. | **NO** |

### 1.4 Recommendation & Trade-Offs (`D02`)
- **Recommendation:** Accept **Option A** (pure-Python default `kaiwen-gateway` + optional `kaiwen-gateway-native` distribution via `[native]` extra, `PyO3` `abi3-py311` + `maturin` evaluated in `GW2.3`).
- **Trade-Off:** Requires maintaining two PyPI package names and an explicit runtime ABI compatibility check, in exchange for zero risk to `v0.1.0b2` pure-Python users, instant rollback, and independent CI cadence.
- **Rollback Condition:** If `kaiwen-gateway-native` wheel CI or FFI maintenance proves unviable, `kaiwen-gateway` remains untouched and Option C (standalone Rust server sidecar) remains cleanly available without breaking Python callers.

---

## 2. Decision `D10` — Rust Runtime Dependency & Crate Topology Audit

> **Invariant:** `crates/kaiwen-core` MUST remain **pure `std` with `0` external runtime dependencies** and `#![forbid(unsafe_code)]`. All async, HTTP/WS, serialization, FFI, and TLS crates belong strictly in separate downstream workspace crates only when their owning slice is authorized.

### 2.1 Candidate Crate Inventory (Verified Against Pinned Toolchain `1.99.1` & `deny.toml`)

`deny.toml` currently allows: `MIT`, `Apache-2.0`, `ISC`, `Unicode-3.0`; denies wildcards and unknown registries.

| Crate | Verified Stable Candidate | Required Features (Minimal) | MSRV vs. `1.99.1` | License vs. `deny.toml` | Native Build Reqs / OS Notes | Transitive Footprint & Startup Impact | Known Advisories | Needed in `GW2.1`? |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- | :---: | :---: |
| **`tokio`** | `1.54.x` (`1.54.1`/`1.54.2`) | `rt-multi-thread`, `net`, `signal`, `sync`, `time`, `macros` | `1.85.0` (OK) | `MIT` (OK) | Pure Rust (`windows-sys` on Win, `mio`/`libc` on Unix) | Moderate (~15–20 transitives); sub-ms runtime init | None open in latest | **Yes** (`kaiwen-transport`) |
| **`axum`** | `0.8.9` | `http1`, `tokio`, `json` (`ws` added in `GW2.2`) | `1.80.0` (OK) | `MIT` (OK) | Pure Rust (`hyper 1.x`, `http 1.x`, `matchit`) | Moderate (~40–55 transitives incl. `hyper`/`tower`) | None open in latest | **Yes** (`kaiwen-transport`) |
| **`tower`** | `0.5.3` | `util` (minimal service traits) | `1.64.0` (OK) | `MIT` (OK) | Pure Rust | Small (already pulled by `axum`) | None open in latest | **Yes** (via `axum`) |
| **`tower-http`** | `0.7.1` | `limit` (only when body/upgrade limits needed) | `1.65.0` (OK) | `MIT` (OK) | Pure Rust | Small (~5–10 transitives) | None open in latest | **Optional** (defer to `GW2.2` if unneeded in `GW2.1`) |
| **`serde`** | `1.0.230` | `derive` (transport JSON DTOs only) | `1.31+` (OK) | `MIT OR Apache-2.0` (OK) | Pure Rust (`proc-macro`) | Small (`serde_derive`, `syn`, `quote`, `proc-macro2`) | None open in latest | **Yes** (`kaiwen-transport`) |
| **`serde_json`** | `1.0.157` | `std` (already dev-audited in `Cargo.lock`) | `1.71.0` (OK) | `MIT OR Apache-2.0` (OK) | Pure Rust | Tiny (4 transitives already in `Cargo.lock`) | None open (`0` in CI) | **Yes** (`kaiwen-transport`) |
| **`pyo3`** | `0.30.1` | `extension-module`, `abi3-py311` | `1.85.0` (OK) | `MIT OR Apache-2.0` (OK) | Python headers/import lib on Windows; CPython 3.11+ limited ABI (not free-threaded `3.13t`/PyPy) | Medium (`proc-macro` + Python link) | None open in latest | **No** (defer to `GW2.3` after `D02`) |
| **`maturin`** | `1.8.3` | Build tool only (not a runtime crate) | Recent stable (OK) | `MIT OR Apache-2.0` (OK) | Build-time wheel packager for Linux/Windows/macOS | Zero runtime footprint | None open in latest | **No** (defer to `GW2.3` after `D02`) |
| **`rustls`** | `0.23.49` | `std`, `tls12` (conditional), `aws_lc_rs` or `ring` | `1.71.0` (OK) | `Apache-2.0 OR ISC OR MIT` (OK) | Depends on chosen crypto provider | Medium (~15–25 transitives) | None open in latest | **No** (defer to TLS slice after `ADR-0013`) |
| **`aws-lc-rs`** | `1.18.0` / `1.19.0` | `aws-lc-sys` (for `X25519MLKEM768`) | Modern stable (OK) | **`ISC AND (Apache-2.0 OR ISC)` + OpenSSL/BSD-3-Clause in `aws-lc-sys` -> requires `deny.toml` review!** | **Heavy native build:** C compiler + CMake + NASM (Windows) / Perl on some targets | Significant build-time & binary size (~2–4 MB) | Track via `cargo-audit` | **No** (defer to TLS slice after `ADR-0013`) |

### 2.2 Recommended Workspace Crate Topology (Not Created in `GW2.0`)

Compare `crates/kaiwen-transport` vs. `crates/kaiwen-server`:
- **Recommended:** **`crates/kaiwen-transport`** (library crate containing HTTP/WS routers, readiness mapping, `WorkerGuard`-bound async session runner, and signal-driven graceful shutdown), with an optional thin `[[bin]]` or future `crates/kaiwen-server` binary wrapper only when standalone CLI execution is authorized, and **`crates/kaiwen-py`** (`cdylib` FFI crate) only in `GW2.3` after `D02` sign-off.
- **Strict Dependency Direction (Acyclic):**
  - `crates/kaiwen-core` -> **0 external runtime dependencies** (`std` only)
  - `crates/kaiwen-transport` -> depends on `kaiwen-core` + approved `tokio`/`axum`/`serde`/`serde_json`
  - `crates/kaiwen-py` (future `GW2.3`) -> depends on `kaiwen-core` (+ `kaiwen-transport` if exposing native server) + `pyo3`
- **No speculative crates created during `GW2.0`.**

---

## 3. `ADR-0013` / `D06` / `D07` — TLS & Post-Quantum Security Boundary

### 3.1 Six Explicit Deployment & Cryptography Tiers

| Tier | Scope | Allowed in `GW2.1`? | Required Gate / ADR |
| :--- | :--- | :---: | :--- |
| **1. Loopback-only plaintext dev** (`127.0.0.1`, `localhost`, `::1`) | Local development & CI testing, mirroring Python `cli.py::_is_loopback()` fail-closed bind restriction | **Yes** | `GW2.1` authorization (zero TLS crates) |
| **2. Reverse-proxy TLS termination** | Gateway binds loopback/private interface behind trusted TLS-terminating proxy | **Loopback only** in `GW2.1` | Non-loopback bind requires explicit security review + proxy trust config |
| **3. Direct Gateway TLS termination** (TLS 1.3 default) | Gateway terminates TLS directly via `rustls` | **No** | Separate `ADR-0013` acceptance + `D10` `rustls`/provider audit |
| **4. Outbound TLS clients** | Upstream AI/Redis/webhook TLS connections | **No** (`GW3`–`GW5`) | `ADR-0013` + owning phase authorization |
| **5. Optional hybrid-PQ negotiation** (`X25519MLKEM768`) | Opportunistic hybrid KEX with classical TLS 1.3 fallback | **No** | `ADR-0013` + `aws-lc-rs` cross-OS CI build & interop proof |
| **6. `PQ-required` fail-closed profile** | Handshake MUST fail if peer cannot negotiate hybrid KEX | **No** | `ADR-0013` + negative downgrade-rejection CI tests |

### 3.2 Hard Security Guardrails
- **Non-loopback plaintext listening MUST NOT be enabled** in `GW2.1` merely for convenience; mirror Python `cli.py`'s strict `_is_loopback(host)` rejection (exit code `1`).
- **Zero synthetic TLS/PQC claims:** Never claim hybrid-PQ is post-quantum authentication, E2EE, or FIPS certification.
- **No `rustls`, `aws-lc-rs`, or KMS crates** added in `GW2.0` or `GW2.1`. `ADR-0013` remains `Proposed` until a dedicated TLS slice is explicitly approved.

---

## 4. Open Questions Requiring Explicit Maintainer Sign-Off

1. **`D02` (`ADR-0012`):** Approve **Option A** (`kaiwen-gateway` pure-Python default + separate `kaiwen-gateway-native` via `[native]` extra, `KAIWEN_GATEWAY_BACKEND=python` default, fail-closed on explicit `native` mismatch)?
2. **`D10` (`GW2.1` Crate Set):** Approve `crates/kaiwen-transport` (keeping `crates/kaiwen-core` pure `std`) with minimal `tokio 1.54.x`, `axum 0.8.9`, `tower 0.5.3`, `serde 1.0.230`, `serde_json 1.0.157`?
3. **`ADR-0013` (`D06`/`D07`):** Confirm `GW2.1` and `GW2.2` remain strictly **loopback-only local HTTP/WS** (matching Python `cli.py`), deferring `rustls` / `aws-lc-rs` / `deny.toml` license review to a separate TLS slice?
4. **Proposed `ADR-0012` / `ADR-0013` Amendments:** Neither ADR requires structural rewriting before `GW2.1` if Option A and loopback-only `GW2.1` are approved; formal `Proposed -> Accepted` transition requires explicit maintainer authorization after `D02` / `D06` / `D07` sign-off.

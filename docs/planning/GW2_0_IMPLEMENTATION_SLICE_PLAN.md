# GW2.0 — Proposed Staged `GW2` Implementation Slice Plan & Acceptance Gates

- **Status:** Active Provisional Work-Package Plan (`GW2.0` & `GW2.1` Pilot Complete; **`GW2` phase itself remains INCOMPLETE**; `GW2.2` design prepared, **not yet authorized for implementation**)
- **Frozen Roadmap Phase:** `GW2 — Transport and Python migration` (`G04`, `G18` in [`ROADMAP_GW0_GW8.md`](ROADMAP_GW0_GW8.md))
- **Important Naming Note:** `GW2.0`–`GW2.4` below are **provisional work-package slices** inside the frozen `GW2` phase, NOT new top-level roadmap phases.

---

## 1. Dependency-Ordered Provisional Work Packages

| Slice | Title | Entry Prerequisites (Must Be Signed Off First) | Bounded Scope | Mandatory Acceptance Gates | Rollback Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`GW2.0`** *(Complete — PR #99 / `47c5307`)* | Architecture, FFI & Transport Decision Gate | `GW1` Pilot Closed (`PR #98` / `b53ec63`) | Documentation-only audit, `D02` / `D10` / `ADR-0013` decision matrices, HTTP/readiness & 5-endpoint parity contracts, `WorkerGuard` + `SIGTERM` design. | Independent architecture/security review `APPROVE`, 7/7 CI green, zero code/dependency changes. | Doc-only revert. |
| **`GW2.1`** *(Complete Pilot — PR #100 / `3d6b41c`)* | Loopback-Only Rust HTTP Server, Health/Readiness & `SIGTERM` Pilot | Bounded **`D10`** approval of direct `hyper`/`hyper-util`/`tokio`/`serde` graph ([`GW2_1_HYPER_DEPENDENCY_DECISION.md`](GW2_1_HYPER_DEPENDENCY_DECISION.md), keeping `kaiwen-core` pure `std` and `deny.toml` unchanged) + loopback-only **`ADR-0013`** boundary | Created `crates/kaiwen-transport`; implemented `/health`, Core/disabled `/ready` branches (fail-closed `503 ingress_disabled`), RFC 9110 §7.8 `Upgrade: websocket` `403` rejection, loopback-only bind enforcement, two-stage `InstanceDrainCoordinator::begin_drain()` / `PendingDrain::finish()` shutdown gate, bounded HTTP abort reconciliation, bounded accept-error policy, and live POSIX `SIGTERM` subprocess suite. | Live Linux `SIGTERM` subprocess tests with watchdogs, Windows Rust CI, HTTP `/health` & `/ready` golden parity, `cargo-audit`/`cargo-deny` clean (92 Windows / 93 Linux Rust tests; 7/7 post-merge CI PASS). | Pure-Python `v0.1.0b2` remains untouched default. |
| **`GW2.2`** *(Design Prepared — Not Yet Authorized)* | Authenticated WebSocket Transport Foundation & Route Parity | `GW2.1` merged & verified + separate **`D10`** WebSocket crate approval ([`GW2_2_WEBSOCKET_DESIGN.md`](GW2_2_WEBSOCKET_DESIGN.md)) | Add approved direct-Hyper WebSocket crate (recommended: `tokio-tungstenite 0.30.0`, `MIT`, MSRV `1.85`, via `hyper::upgrade::on`); implement pre-upgrade auth/authz, veto-only `HookRegistry`, `InstanceDrainCoordinator::admit_*`, `WorkerGuard`-owned split reader/writer tasks, close codes (`1000`/`1003`/`1007`/`1008`/`1009`/`1011`), frame-size/depth limits, and initial `/ws/synthetic/v1` parity (deferred routes fail closed). | Real TCP/WS client integration tests, concurrent connect + `SIGTERM` drain races, uncooperative task lease retention, `on_connected` 4-way rollback, G17 breakdown parity, zero leaked tasks/leases. | Feature-flagged; Python ASGI transport untouched. |
| **`GW2.3`** | Python/Native Facade & FFI/Wheel Integration | Maintainer acceptance of **`ADR-0012` / `D02`** (Option A) + `D10` audit of `pyo3` (`0.30.1`, `abi3-py311`) & `maturin` (`1.8.3`) | Create `crates/kaiwen-py` (`_kaiwen_gateway_native` / `kaiwen-gateway-native` distribution); implement `KAIWEN_GATEWAY_BACKEND=python\|native` selector (default `python`), `NATIVE_ABI_VERSION` fail-closed check, GIL-safe `PyInstanceDrainCoordinator` / `PyHookRegistry` bindings, and typed `CoreError` -> Python exception mapping. | Clean-wheel smoke tests for Python 3.11–3.13 (both base `py3-none-any` with `dependencies = []` and `[native]` extra) on Linux/Windows/macOS, GIL deadlock/re-entrancy tests, panic-at-FFI negative tests. | `KAIWEN_GATEWAY_BACKEND=python` or `pip uninstall kaiwen-gateway-native`. |
| **`GW2.4`** | Remaining `GW2` Transport Compatibility, Benchmarks & Rollback Proof | `GW2.1`–`GW2.3` merged & verified; separate `ADR-0013` decision if direct TLS (`rustls`/`aws-lc-rs`) is requested | Complete CLI (`check-config`/`demo`) parity checks, cross-platform wheel & binary CI qualification, reproducible apples-to-apples Python `v0.1.0b2` vs. Rust HTTP/WS benchmark, and documented rollback drills. | Reproducible benchmark report (no fabricated SLAs), full Python + Rust conformance green, independent security review before any `GW2` closure. | Python `v0.1.0b2` stays default until explicit maintainer promotion. |

---

## 2. Explicit `GW2` Non-Goals (Preserving Frozen `GW3`–`GW8` Boundaries)

- **No `GW3` Events/Notifications broker migration** (Redis Pub/Sub, Redis Streams `XREADGROUP`/`XPENDING`/`XAUTOCLAIM`/DLQ, `NotificationsDurableWorker` stay in Python `v0.1.0b2` until `GW3`).
- **No `GW4` Voice media hot-path or OpenAI/LiveKit adapter migration** (`VoiceBridgeSession` and AI media adapters stay in Python until `GW4`).
- **No `GW5` OIDC/JWKS, reverse proxy, or signed webhooks**; **no `GW6` Agent/MCP/A2A proxy**.
- **No `ADR-0013` direct TLS / `aws-lc-rs` / PQC / KMS implementation** in `GW2.1`–`GW2.2`.
- **No PyPI publication, version bump, or replacement of Python `v0.1.0b2` as default runtime.**

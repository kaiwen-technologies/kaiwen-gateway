# GW2.0 — Proposed Staged `GW2` Implementation Slice Plan & Acceptance Gates

- **Status:** Proposed Provisional Work-Package Plan (`GW2.0` design-only; **NO slice implemented or authorized beyond `GW2.0`**)
- **Frozen Roadmap Phase:** `GW2 — Transport and Python migration` (`G04`, `G18` in [`ROADMAP_GW0_GW8.md`](ROADMAP_GW0_GW8.md))
- **Important Naming Note:** `GW2.0`–`GW2.4` below are **provisional work-package slices** inside the frozen `GW2` phase, NOT new top-level roadmap phases.

---

## 1. Dependency-Ordered Provisional Work Packages

| Slice | Title | Entry Prerequisites (Must Be Signed Off First) | Bounded Scope | Mandatory Acceptance Gates | Rollback Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`GW2.0`** *(Current)* | Architecture, FFI & Transport Decision Gate | `GW1` Pilot Closed (`PR #98` / `b53ec63`) | Documentation-only audit, `D02` / `D10` / `ADR-0013` decision matrices, HTTP/readiness & 5-endpoint parity contracts, `WorkerGuard` + `SIGTERM` design. | Independent architecture/security review `APPROVE`, 7/7 CI green, zero code/dependency changes. | Doc-only revert. |
| **`GW2.1`** | Loopback-Only Rust HTTP Server, Health/Readiness & `SIGTERM` Pilot | Maintainer sign-off on **`D10`** (`tokio`/`axum`/`tower`/`serde`/`serde_json` in new `crates/kaiwen-transport`, keeping `kaiwen-core` pure `std`) + loopback-only **`ADR-0013`** boundary | Create `crates/kaiwen-transport`; implement `/health`, all Core/disabled `/ready` branches (fail-closed `503 ingress_disabled` by default), `UpgradeRejectionMiddleware` (`403`), loopback-only bind enforcement, and 7-stage `SIGTERM` graceful drain via `spawn_blocking`. | Live Linux `SIGTERM` process-level drain tests (`#75` foundation), Windows `ctrl_c` tests, HTTP `/health` & `/ready` golden parity tests, `cargo-audit`/`cargo-deny` clean, `kaiwen-core` remains `0` runtime deps. | Pure-Python `v0.1.0b2` remains untouched default. |
| **`GW2.2`** | Authenticated WebSocket Transport Foundation & Route Parity | `GW2.1` merged & verified | Add `axum` `ws` feature; implement authenticated WS handshake, `PreConnectView` -> `resolve_verified_*` -> `HookRegistry` -> `InstanceDrainCoordinator::admit_*` -> `WorkerGuard`-owned Tokio tasks, close codes (`1000`/`1007`/`1008`/`1009`), frame-size/depth limits, and initial `/ws/synthetic/v1` parity (plus transport shells for `/ws/synthetic-media/v1` and `/ws/events/v1` without migrating `GW3` brokers or `GW4` Voice media). | Real TCP/WS client integration tests, concurrent connect + `SIGTERM` drain races, uncooperative task lease retention, `on_connected` 4-way rollback, G17 breakdown parity, zero leaked tasks/leases. | Feature-flagged; Python ASGI transport untouched. |
| **`GW2.3`** | Python/Native Facade & FFI/Wheel Integration | Maintainer acceptance of **`ADR-0012` / `D02`** (Option A) + `D10` audit of `pyo3` (`0.30.1`, `abi3-py311`) & `maturin` (`1.8.3`) | Create `crates/kaiwen-py` (`_kaiwen_gateway_native` / `kaiwen-gateway-native` distribution); implement `KAIWEN_GATEWAY_BACKEND=python\|native` selector (default `python`), `NATIVE_ABI_VERSION` fail-closed check, GIL-safe `PyInstanceDrainCoordinator` / `PyHookRegistry` bindings, and typed `CoreError` -> Python exception mapping. | Clean-wheel smoke tests for Python 3.11–3.13 (both base `py3-none-any` with `dependencies = []` and `[native]` extra) on Linux/Windows/macOS, GIL deadlock/re-entrancy tests, panic-at-FFI negative tests. | `KAIWEN_GATEWAY_BACKEND=python` or `pip uninstall kaiwen-gateway-native`. |
| **`GW2.4`** | Remaining `GW2` Transport Compatibility, Benchmarks & Rollback Proof | `GW2.1`–`GW2.3` merged & verified; separate `ADR-0013` decision if direct TLS (`rustls`/`aws-lc-rs`) is requested | Complete CLI (`check-config`/`demo`) parity checks, cross-platform wheel & binary CI qualification, reproducible apples-to-apples Python `v0.1.0b2` vs. Rust HTTP/WS benchmark, and documented rollback drills. | Reproducible benchmark report (no fabricated SLAs), full Python + Rust conformance green, independent security review before any `GW2` closure. | Python `v0.1.0b2` stays default until explicit maintainer promotion. |

---

## 2. Explicit `GW2` Non-Goals (Preserving Frozen `GW3`–`GW8` Boundaries)

- **No `GW3` Events/Notifications broker migration** (Redis Pub/Sub, Redis Streams `XREADGROUP`/`XPENDING`/`XAUTOCLAIM`/DLQ, `NotificationsDurableWorker` stay in Python `v0.1.0b2` until `GW3`).
- **No `GW4` Voice media hot-path or OpenAI/LiveKit adapter migration** (`VoiceBridgeSession` and AI media adapters stay in Python until `GW4`).
- **No `GW5` OIDC/JWKS, reverse proxy, or signed webhooks**; **no `GW6` Agent/MCP/A2A proxy**.
- **No `ADR-0013` direct TLS / `aws-lc-rs` / PQC / KMS implementation** in `GW2.1`–`GW2.2`.
- **No PyPI publication, version bump, or replacement of Python `v0.1.0b2` as default runtime.**

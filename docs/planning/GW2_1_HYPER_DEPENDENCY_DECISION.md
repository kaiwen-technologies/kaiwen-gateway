# GW2.1 D10 Dependency & Transport Stack Decision Record (Direct `hyper` vs. `axum`)

- **Status:** **Bounded `D10` Maintainer Approval Recorded for `GW2.1` HTTP-Only Pilot** (PR #100 merged at `3d6b41ce25ee31f7cf6d69a51bf7dc504adc592e`)
- **Scope Limit:** This approval covers **only** the locked 33-crate `GW2.1` HTTP-only dependency graph (`tokio`, `hyper`, `hyper-util`, `http`, `http-body-util`, `bytes`, `serde`, `serde_json`). It does **not** approve future WebSocket (`GW2.2`), FFI (`GW2.3`), TLS/PQC/KMS (`ADR-0013`), or routing (`axum`/`tower`) dependencies, does **not** accept `ADR-0012`/`ADR-0013`, does **not** weaken `deny.toml`, and keeps `crates/kaiwen-core` at **0 external runtime dependencies**.

---

## 1. Why `axum` / `tower` Was Not Selected for `GW2.1`

1. **`matchit` License-Policy Conflict:** The initial `axum 0.8.9` prototype pulled in transitive `matchit 0.8.4`, whose SPDX expression is `MIT AND BSD-3-Clause` (an `AND` obligation requiring `BSD-3-Clause` compliance). The repository's existing `deny.toml` license allowlist permits strictly `["MIT", "Apache-2.0", "ISC", "Unicode-3.0"]`. Retaining `axum` would have required weakening `deny.toml` without maintainer approval.
2. **Unbounded Graceful Shutdown in `axum::serve`:** `axum::serve(...).with_graceful_shutdown(...)` waits unboundedly for in-flight TCP connections (including clients sending incomplete HTTP/1.1 headers) without exposing per-connection `header_read_timeout` or bounded `JoinSet` task abort reconciliation.
3. **Unnecessary Transitive Surface for Two Static Routes:** `GW2.1` serves only `GET /health`, `GET /ready`, and pre-routing HTTP `Upgrade: websocket` `403` rejection. Removing `axum` and `tower` eliminated 12+ unnecessary crates (`axum`, `axum-core`, `matchit`, `tower`, `tower-layer`, `tower-service`, `serde_path_to_error`, `mime`, `percent-encoding`, `sync_wrapper`, `futures-task`, `futures-util`, `slab`).

---

## 2. Selected `GW2.1` Direct Dependencies & Locked Transitive Graph

- **`crates/kaiwen-core`:** **0 external runtime dependencies** (pure `std`, `#![forbid(unsafe_code)]`, dev-only `serde_json` unchanged).
- **`crates/kaiwen-transport` direct dependencies (pinned in `Cargo.lock`):**
  - `kaiwen-core = { path = "../kaiwen-core", version = "=0.1.0-alpha.0" }`
  - `tokio = "1.54.2"` (`macros, net, rt-multi-thread, signal, sync, time`)
  - `hyper = "1.13.1"` (`http1, server`)
  - `hyper-util = "0.1.22"` (`http1, server-graceful, tokio`)
  - `http = "1.6.0"`
  - `http-body-util = "0.1.5"`
  - `bytes = "1.12.2"`
  - `serde = "1.0.230"` (`derive`)
  - `serde_json = "1.0.157"`
- **Supply-Chain Verification:** All 33 locked external crates originate solely from `crates.io-index`, contain zero wildcards, zero duplicate crate versions, zero security advisories (`cargo audit`), and 100% comply with the unchanged `deny.toml` allowlist (`MIT`, `Apache-2.0`, `Unicode-3.0`).

---

## 3. Why Direct `hyper` / `hyper-util` Is Sufficient for `GW2.1`

- Explicit HTTP/1.1 `header_read_timeout` (`5s` default) prevents slowloris / partial-header stalls.
- Direct ownership of `hyper_util::server::graceful::GracefulShutdown` + `tokio::task::JoinSet` enables bounded `http_shutdown_timeout` (`2s` default), explicit `abort_all()`, and bounded `join_next()` reconciliation (`HttpTeardownReport`).
- Zero permissive CORS, zero proxy-header trust, zero HTTP/2 surface, and zero WebSocket upgrade handlers.

---

## 4. Decisions to Revisit Before `GW2.2` (WebSocket Ingress)

Before authorizing `GW2.2` WebSocket implementation, maintainers must separately review under `D10` and `ADR-0013`:
1. **WebSocket Crate Selection:** Evaluate `hyper-tungstenite` / `tokio-tungstenite` vs. `fastwebsockets` (checking `unsafe` policy, SPDX licenses against `deny.toml`, close-code/frame-limit parity, and `WorkerGuard` task-lifetime binding).
2. **Routing Ergonomics (`hyper` vs. `axum`):** Decide whether `GW2.2` stays on direct `hyper`/`hyper-util` (zero `deny.toml` change) or explicitly authorizes adding `BSD-3-Clause` to `deny.toml` for `axum`/`matchit`.
3. **TLS / PQC / KMS (`ADR-0013`):** Remains deferred and `Proposed` until explicit maintainer decision.

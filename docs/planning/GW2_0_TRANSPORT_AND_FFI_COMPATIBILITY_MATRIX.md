# GW2.0 — Python/Rust FFI Ownership, HTTP/Readiness Parity, `WorkerGuard`/`SIGTERM` & Endpoint Migration Matrix

- **Status:** Proposed Engineering Contract (`GW2.0` documentation-only; **not implemented**)
- **Verified Authoritative Python Sources:**
  - `src/kaiwen_gateway/server/app.py`
  - `src/kaiwen_gateway/server/lifespan.py`
  - `src/kaiwen_gateway/server/cli.py`
  - `src/kaiwen_gateway/transports/synthetic/{endpoint,media_endpoint,auth,protocol,media_protocol,tokens}.py`
  - `src/kaiwen_gateway/transports/events/{endpoint,protocol}.py`
- **Verified Rust Core Sources (`main` @ `b53ec63`):** `crates/kaiwen-core/src/{admission,draining,error,hooks,identity,lifecycle,supervisor,telemetry}.rs`

---

## 1. FFI Ownership & Python Integration Contract (`crates/kaiwen-py` — Future `GW2.3`)

### 1.1 Ownership & Lifecycle Boundaries

```
Python Process (GIL-managed)                   Rust Native Extension (_kaiwen_gateway_native)
──────────────────────────────────────────     ───────────────────────────────────────────────
PyInstanceDrainCoordinator (#[pyclass])  ───►  Arc<InstanceDrainCoordinator>  (owns L1 + L2)
PyHookRegistry (#[pyclass])              ───►  Arc<HookRegistry>              (owns hook list)
PyConnectionSupervisor (#[pyclass])      ───►  Arc<ConnectionSupervisor>      (owns L3 + lease)
Python async task / WS handler           ◄───  PyWorkerGuard (RAII handle; finish() required)
                                               Tokio Runtime (in kaiwen-transport, if native WS)
```

| Concern | Authoritative Contract |
| :--- | :--- |
| **Coordinator ownership** | **Rust owns** `Arc<InstanceDrainCoordinator>` (and its owned `AdmissionController`). Python holds a lightweight `#[pyclass]` handle (`PyInstanceDrainCoordinator`) cloning the `Arc`. |
| **Session & task handle ownership** | In pure-Core FFI mode, Python owns the `PyConnectionSupervisor` / `PyWorkerGuard` wrappers; in native-transport mode, **Rust Tokio tasks** own `WorkerGuard` directly and Python receives only read-only snapshots/events. |
| **`WorkerGuard` -> Tokio task / socket** | Every spawned Tokio session task moves its `WorkerGuard` into the task future and calls `guard.finish(WorkerExitStatus)` only upon actual task/socket completion (never on `JoinHandle::abort()` call alone). |
| **Cross-language cancellation** | Rust `CancellationToken` bridges cleanly to `tokio_util::sync::CancellationToken` (or `tokio::sync::Notify`) and exposes `is_cancelled()` / async wait to Python without polling loops. |
| **`close()`, `Drop`, GC & interpreter shutdown** | In `kaiwen-core`, `WorkerGuard::drop` without explicit `finish()` records `WorkerExitStatus::Failed` (outside Rust unwinding) or `WorkerExitStatus::Panicked` (during unwinding). In `GW2.3`, `PyWorkerGuard` MUST explicitly decide whether GC-dropped guards follow `WorkerExitStatus::Failed` or require an explicit unresolved/quarantine marker so an abandoned Python task never silently looks clean. During Python interpreter shutdown (`Py_IsFinalizing()`), Rust callbacks skip Python re-entry rather than crashing on a torn-down interpreter. |
| **Typed error mapping** | Exhaustive deterministic mapping of all 22 `CoreError` variants -> existing Python exceptions (`Configuration -> CoreConfigurationError`, `IdentityAuthorization -> IdentityAuthorizationError`, `DuplicateConnectionAdmission -> DuplicateConnectionAdmissionError`, `GlobalCapacityExceeded -> GlobalCapacityExceededError`, `TenantCapacityExceeded -> TenantCapacityExceededError`, `InstanceDraining -> InstanceDrainingError`, `AdmissionStatePoisoned`/`DrainFailed` -> `DrainError`, etc.), plus an explicit `GW2.3` decision for new Rust-only variants (`HookRegistration`, `HookVetoed`, `HookRegistryPoisoned`) which have no existing class in `core/exceptions.py`, preserving secret-safe messages. |
| **Workspace `unsafe_code` boundary** | Root `Cargo.toml` enforces `[workspace.lints.rust] unsafe_code = "forbid"`. Because `PyO3` proc-macros expand to `unsafe` FFI glue, `crates/kaiwen-py` (`GW2.3`) will require a tightly scoped crate-level `unsafe_code` override while keeping `crates/kaiwen-core` and `crates/kaiwen-transport` strictly `#![forbid(unsafe_code)]`. |
| **Panic boundary** | Every `#[pyfunction]` / `#[pymethods]` entry wraps Rust execution in `std::panic::catch_unwind` (via PyO3 `PanicException` / mapped `RuntimeError`). Honest limitation: `panic=abort` or native segfaults terminate the process and cannot be caught across FFI. |
| **GIL & lock hierarchy (`L1 -> L2 -> L3`)** | **Never acquire the Python GIL while holding `L1`, `L2`, `L3`, or `HookRegistry` locks.** Always snapshot/drop Rust locks first, then attach GIL (`Python::with_gil`) to invoke Python callbacks (`TelemetrySink`, `ConnectionHook`, `ExternalIsolationAuthorizer`). Release the GIL (`py.allow_threads`) around blocking Rust waits (`wait_stopped_timeout`, `drain`) while noting that releasing the GIL does **not** make a blocking call `asyncio`-non-blocking (must run on `asyncio.to_thread` / dedicated executor). |
| **Import & compatibility check** | On import, validate `NATIVE_ABI_VERSION` and `CORE_CONTRACT_VERSION == "1.0"`. Missing/incompatible native binary fails closed under `KAIWEN_GATEWAY_BACKEND=native`. |
| **API vs. wire compatibility** | Python `__all__` signatures and exception types maintain **typed semantic parity**; WebSocket frames, close codes, JSON schemas, limits, and `derive_recipient_topic` digests maintain **byte/schema-exact parity**. |

### 1.2 FFI Error & State Transition Flow

```
Python call ─► [Validate args under GIL] ─► [Release GIL if blocking] ─► Rust Core (L1/L2/L3)
                                                                              │
            ┌────────────────────── Ok(val) ◄─────────────────────────────────┤
            ▼                                                                 ▼ Err(CoreError) / Panic
   [Re-attach GIL]                                                    [Drop all Rust locks]
   Return PyObject                                                    [Re-attach GIL]
                                                                      Map to typed Python Exception
                                                                      (Zero raw secrets; zero unwind)
```

---

## 2. Exact Python HTTP & Readiness Parity Inventory (`app.py`, `lifespan.py`, `cli.py`)

> **Critical Rule:** `InstanceDrainCoordinator::readiness()` alone is **NOT** equivalent to Python's HTTP `/ready` contract. During a health-only `GW2.1` pilot with no authorized ingress enabled, `/ready` **MUST** return `503 {"status": "unavailable", "reason": "ingress_disabled"}` (fail-closed), matching `app.py:240-243`.

### 2.1 `/health` Contract (`app.py:110-122`)

| Condition | HTTP Status | Exact JSON Payload | `GW2.1` Target? |
| :--- | :---: | :--- | :---: |
| `not state.started` | `503` | `{"status": "starting", "instance": "<instance_name>"}` | **Yes** |
| `state.started` | `200` | `{"status": "ok", "instance": "<instance_name>"}` | **Yes** |

### 2.2 `/ready` Ordered Evaluation Contract (`app.py:125-243`)

| Precedence | Condition (Exact Python Order) | HTTP Status | Exact JSON Payload | `GW2.1` Target? |
| :---: | :--- | :---: | :--- | :---: |
| 1 | `startup_failed == True` | `503` | `{"status": "unavailable", "reason": "startup_failed"}` | **Yes** |
| 2 | `started == False` | `503` | `{"status": "unavailable", "reason": "not_started"}` | **Yes** |
| 3 | `stopped == True` or `shutdown_failed == True` | `503` | `{"status": "unavailable", "reason": "stopped"}` | **Yes** |
| 4 | `shutting_down == True` or `coordinator.state != ACCEPTING` | `503` | `{"status": "unavailable", "reason": "draining" \| "stopped"}` | **Yes** |
| 5 | `controller.snapshot().available_capacity <= 0` | `503` | `{"status": "unavailable", "reason": "capacity_exceeded"}` | **Yes** |
| 6 | `voice_enabled` and `synthetic_auth_bridge` missing / weak (`!enforce_call_exclusivity` or `!enable_replay_protection`) | `503` | `{"status": "unavailable", "reason": "synthetic_ingress_misconfigured"}` | `GW2.2` |
| 7 | `events_enabled` and module not started/closed, or `!broker.is_healthy` | `503` | `{"status": "unavailable", "reason": "events_not_started" \| "events_backend_unavailable"}` | `GW2.2` / `GW3` |
| 8 | `enable_notifications` and module not started/closed, or `events_topic_authorizer is None` | `503` | `{"status": "unavailable", "reason": "notifications_not_started" \| "notifications_misconfigured"}` | `GW3` |
| 9 | Enabled ingress combination (`voice`, `events`, or both) | `200` | `{"status": "ready", "ingress_mode": ..., ["events_ingress_mode": "authenticated",] "instance": "<instance_name>"}` | `GW2.2` |
| 10 | Default (no ingress enabled — fail-closed) | `503` | `{"status": "unavailable", "reason": "ingress_disabled"}` | **Yes** |

### 2.3 Pre-Upgrade Rejection & CLI Rules (`app.py:76-107, 246-259`, `cli.py:39-293`)
- **HTTP `Upgrade: websocket` when disabled:** `403 text/plain` body `"WebSocket ingress not enabled"`.
- **Unaccepted WS route when disabled:** Close with code `1008`, reason `"WebSocket ingress not enabled"`.
- **CLI `serve` rules:** Default `127.0.0.1:8000`, `ws_max_size=65536` (`1024..=16_777_216`), `port` in `1..=65535`, strict `_is_loopback(host)` enforcement (rejects `0.0.0.0` / non-loopback with exit code `1`), `check-config` requires zero optional deps, exit `0` on success / `1` on config, bind, or dependency error.
- **Lifespan ordering (`lifespan.py:88-206`):** Startup runs modules in registration order before `started = True` (rollback on failure -> permanent `stopped = True`); shutdown drains active connections **first**, and stops modules in reverse order **only** if `drain_resolved` (`unresolved_connections == 0 && active_leases_remaining == 0`).

---

## 3. Real Transport `WorkerGuard` & Linux `SIGTERM` Shutdown Contract

### 3.1 Async Runtime Ownership & Blocking Safety
1. **Handshake -> Managed Connection:** Only after HTTP upgrade + pre-auth `before_connect` + authoritative auth/authz (`resolve_verified_*`) + `after_authorize` + `InstanceDrainCoordinator::admit_*` + `on_connected` (with 4-way `RollbackStatus` on failure) does a WebSocket session spawn its Tokio task.
2. **`WorkerGuard` Allocation & Termination Fidelity:** `start_workers_for_call` / `start_workers_for_principal` allocates one `WorkerGuard` per spawned Tokio task (e.g. reader/writer pump). The task moves `WorkerGuard` by value and calls `guard.finish(WorkerExitStatus)` in an explicit exit path (never solely when a parent calls `JoinHandle::abort()`).
   - **Critical Invariant:** `tokio::task::JoinHandle::abort()` only schedules cancellation at the next `.await` point; it is **NOT** proof of termination. Capacity is released only after the task actually drops/finishes and all cleanup callbacks complete.
3. **Never Block Tokio Executor Threads:** `InstanceDrainCoordinator::drain()` and synchronous supervisor cleanup callbacks MUST NOT execute directly on Tokio async worker threads. Execute `drain()` inside `tokio::task::spawn_blocking` (or a dedicated OS shutdown coordinator thread) while async tasks observe cancellation via an async bridge (`CancellationToken` -> `tokio::sync::Notify`) and bounded status polls via `wait_stopped_timeout()`.
4. **Unresolved Resources & Isolation Recovery:** If a task or synchronous cleanup refuses to terminate within `force_close_timeout`, the lease remains conservatively retained/quarantined, `DrainReport` records `unresolved_connections > 0`, and recovery occurs strictly via `InstanceDrainCoordinator::request_external_isolation_handoff` (separating `managed_isolation_recovered_total` from `quarantined_recovered_total`).
5. **Disconnect Notifications & Telemetry:** `AtomicBool::swap(true, AcqRel)` + post-registration terminal-outcome reconciliation guarantees at-most-once `on_disconnect` strictly outside all locks; `CoreTelemetrySnapshot` (`[u64; 63]` `TerminalOutcomeBreakdown`) stays bounded with zero identity labels.

### 3.2 Seven-Stage Process Shutdown Sequence (`SIGTERM` / `SIGINT`)

| Stage | Action (Linux `SIGTERM` / `SIGINT`) |
| :---: | :--- |
| **1. Signal observation** | `tokio::signal::unix::signal(SignalKind::terminate())` + `tokio::signal::ctrl_c()` observe shutdown initiation (distinct from completion!). |
| **2. Readiness & admission closure** | Initiate `InstanceDrainCoordinator::drain()` (`Accepting -> Draining` under `L1`) atomically with setting `shutting_down = true` (avoiding the transient `"stopped"` window in `app.py:150` if `shutting_down` were set while `coordinator.state == Accepting`), so `/ready` immediately returns `503 {"status": "unavailable", "reason": "draining"}`. |
| **3. Listener closure** | Stop accepting new TCP/HTTP connections (`axum::serve(...).with_graceful_shutdown(...)`); any in-flight WS admissions already fail closed with `1008` / `InstanceDraining`. |
| **4. Cooperative cancellation** | Phase 1 observes `grace_period`; Phase 2 fans out cooperative cancellation to all remaining Tokio session tasks via `CancellationToken` bridge. |
| **5. Drain execution & bounded observation** | `spawn_blocking` runs `drain()` while async watchdog can inspect `wait_stopped_timeout()` without detaching threads or falsely reporting `STOPPED`. |
| **6. Resource resolution / truthful reporting** | Record immutable `DrainReport`. If `unresolved_connections == 0 && active_leases_remaining == 0`, stop dependent modules in reverse order; otherwise skip module teardown underneath live workers (matching `lifespan.py:144-205`) and log truthful unresolved count. |
| **7. Exit status** | Exit `0` ONLY on clean `STOPPED` with `unresolved_connections == 0 && active_leases_remaining == 0 && drain_error.is_none()`; exit non-zero (`1`) on drain failure or unresolved shutdown resources. |

- **Windows / macOS Signal Behavior:**
  - **macOS:** Supports `SIGTERM` and `SIGINT` identically to Linux via `tokio::signal::unix`.
  - **Windows:** No POSIX `SIGTERM`; uses `tokio::signal::ctrl_c()` / `ctrl_break()` / `ctrl_close()` (`tokio::signal::windows`), while noting that `taskkill /F` or `TerminateProcess` bypasses graceful shutdown completely (process-level `SIGTERM` qualification `#75` remains a Linux CI gate).

---

## 4. Frozen 5-Endpoint Migration Matrix

| Route | Python Owning Module | Auth & Authz | Handshake & Close Codes | Frames & Payload Limits | Backpressure & Rate Limits | Required State Ownership | Rust Core Integration Points | Current Fixture Coverage | Missing Test Vectors | Target Slice |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| **`/health`** | `server/app.py` | None (liveness) | HTTP `200` (`ok`) / `503` (`starting`) | JSON `{"status", "instance"}` | Lightweight non-blocking | `app.state.started`, `CoreConfig` | `CoreConfig` | Endpoint path in `gw0_golden_v1.json` | HTTP status/payload golden vectors | **`GW2.1`** |
| **`/ready`** | `server/app.py` | None (readiness) | HTTP `200` (`ready`) / `503` (10 ordered `reason` strings; default `ingress_disabled`) | JSON `{"status", "reason"\|"ingress_mode", ...}` | Lightweight non-blocking | `started`, `startup_failed`, `stopped`, `shutdown_failed`, `shutting_down`, `drain_coordinator`, module readiness | `InstanceDrainCoordinator`, `AdmissionController`, `ReadinessStatus` | Endpoint path in `gw0_golden_v1.json` | All 10 `/ready` branch golden vectors | **`GW2.1`** (Core/disabled) + **`GW2.2`** (ingress) |
| **`/ws/synthetic/v1`** | `transports/synthetic/endpoint.py` | `Authorization: Bearer <HMAC-SHA256>` via `SyntheticAuthBridge` (call exclusivity + replay protection) + scope `voice.stream` | Unaccepted/policy close `1008`; normal `1000`; protocol error `1007`/`1008`; oversized `1009` | JSON text frames (`session.ready`, `session.ping`/`pong`, `session.end`); `ws_max_size=65536`; idle `60s` | Single-session control loop; host-assigned `conn_syn_<hex>` | `SyntheticAuthBridge`, `ConnectionSupervisor` | `resolve_verified_connection_context`, `HookRegistry`, `InstanceDrainCoordinator::admit_connection`, `WorkerGuard` | Path + `synthetic_protocol_version="v1"` | Wire handshake/close/ping-pong vectors | **`GW2.2`** |
| **`/ws/synthetic-media/v1`** | `transports/synthetic/media_endpoint.py` + `modules/voice` | Same `SyntheticAuthBridge` + scope `voice.stream` | Same `1008`/`1000`/`1007`/`1009` | JSON control + binary `PCM16LE` (`640` B / 20 ms @ 16 kHz); idle `60s`, drain/send/backpressure `2s` | Bounded media queue + turn fencing (`VoiceBridgeSession`) | `VoiceBridgeSession` + `AIRealtimeMediaPort` (Voice module stays Python until `GW4`!) | Transport shell only in `GW2`; Voice media bridge stays in **`GW4`** | Path + `pcm16le_20ms_16khz_bytes=640` | Transport shell vs. `GW4` media parity | **`GW2.2`** (shell) / **`GW4`** (Voice) |
| **`/ws/events/v1`** | `transports/events/endpoint.py` + `modules/events` | `Authorization: Bearer` OR `?ticket=` + `Origin` allowlist + replay cache; query `token`/`access_token`/`authorization` forbidden (`1008`) | `1008` policy/auth/rate-limit, `1009` oversized (`>65536` B), `1007` invalid JSON/depth (`>16`), `1000` normal | JSON text (`events.subscribe`, `events.unsubscribe`, `session.ping`; `events.publish` rejected); `65536` B max, depth `16`; idle `60s`, send `5s` | Control rate limit `20/s` burst `40`, max `3` violations; slow-consumer policy | `EventsModule` + `NotificationsTopicAuthorizer` (broker stays Python until `GW3`!) | `resolve_verified_principal_context`, `HookRegistry`, `admit_principal_connection`, `WorkerGuard` | Path + limits + rejected cmds + topic vectors | WS handshake, Origin, ticket replay, close-code vectors | **`GW2.2`** (shell) / **`GW3`** (Events/Notif) |

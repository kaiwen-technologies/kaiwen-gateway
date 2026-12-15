# GW2.1 Executable HTTP & Process `SIGTERM` Compatibility Contract

- **Status:** **`GW2.1` Loopback HTTP & Process-Shutdown Pilot Complete** (PR #100 merged at `3d6b41ce25ee31f7cf6d69a51bf7dc504adc592e`; **GW2 phase itself remains INCOMPLETE**; `ADR-0012` / `D02` and `ADR-0013` remain `Proposed`)
- **Authoritative Python Baseline:** `kaiwen-gateway==0.1.0b2` (`src/kaiwen_gateway/server/{app,lifespan,cli}.py`)
- **Executable Fixture:** [`tests/fixtures/gw2_1_http_contract_v1.json`](../../tests/fixtures/gw2_1_http_contract_v1.json) (frozen `tests/fixtures/gw0_golden_v1.json` remains unmodified)
- **Bounded D10 Approval Record:** [`GW2_1_HYPER_DEPENDENCY_DECISION.md`](./GW2_1_HYPER_DEPENDENCY_DECISION.md)
- **Merged Evidence:**
  - PR #100 squash-merge commit on `main`: `3d6b41ce25ee31f7cf6d69a51bf7dc504adc592e`
  - Post-merge Rust CI (3/3 PASS): `https://github.com/kaiwen-technologies/kaiwen-gateway/actions/runs/49616273210`
  - Post-merge Python Fast CI (4/4 PASS): `https://github.com/kaiwen-technologies/kaiwen-gateway/actions/runs/49616273438`
  - Final Rust test inventory: **92 tests on Windows / 93 tests on Linux** (`kaiwen-core`: 81 tests including 4 compile-fail doctests; `kaiwen-transport`: 11 Windows / 12 Linux including live POSIX `SIGTERM` subprocess suite)
- **Next Design Package (Not Yet Authorized for Implementation):** [`GW2_2_WEBSOCKET_DESIGN.md`](./GW2_2_WEBSOCKET_DESIGN.md)

---

## 1. HTTP Endpoint Parity Scope (`GW2.1` vs. Deferred)

| Surface | `GW2.1` Implemented Behavior | Deferred (`GW2.2` / `GW3` / `GW4`) |
| :--- | :--- | :--- |
| `GET /health` | `503 {"status":"starting","instance":"<name>"}` before startup; `200 {"status":"ok","instance":"<name>"}` after startup. | N/A (exact parity) |
| `GET /ready` | Exact Python precedence for Core/disabled branches: `startup_failed` -> `not_started` -> `stopped`/`shutdown_failed` -> `draining`/`stopped` -> `capacity_exceeded` -> **`ingress_disabled` (`503`)**. Never returns `200 ready` without authorized ingress. | `synthetic_ingress_misconfigured`, `events_not_started`, `events_backend_unavailable`, `notifications_not_started`, `notifications_misconfigured`, `200 ready` |
| HTTP `Upgrade: websocket` | Rejected pre-routing with `403` `text/plain; charset=utf-8` `"WebSocket ingress not enabled"` across all `Upgrade` headers and comma-separated tokens (RFC 9110 §7.8). | Authenticated WS upgrades (`/ws/synthetic/v1`, `/ws/synthetic-media/v1`, `/ws/events/v1`) |
| Unknown routes | `404 Not Found` (zero permissive CORS, zero proxy-header trust). | N/A |
| Bind validation | Strict IPv4/IPv6 loopback (`127.0.0.1`, `::1`, or hostname whose **every** resolved `SocketAddr` is loopback); rejects `0.0.0.0`, `::`, LAN/WAN IPs, invalid ports (`0` rejected in CLI mode). | Direct TLS / non-loopback proxy trust (`ADR-0013`) |

---

## 2. Shutdown Linearization, HTTP Task Reconciliation & Accept-Error Policy (`GW2.1-R2`)

1. **Two-Stage Core Drain & Shutdown Linearization (`P1` / `GW2.1-R2`):**
   - Authoritative admission-closing linearization point: `InstanceDrainCoordinator::begin_drain()` acquiring `L1` and transitioning `Accepting -> Draining` (and setting `draining_flag = true`).
   - Upon shutdown trigger, `LoopbackHttpServer` marks HTTP state `shutting_down`, drops the `TcpListener`, calls `coordinator.begin_drain(None)` **synchronously** (bounded in-memory `L1` transition + supervisor snapshot with zero sleeps, zero I/O, and zero callbacks), and **then** offloads `PendingDrain::finish()` to `tokio::task::spawn_blocking` before entering bounded HTTP teardown.
   - Because admission closure happens synchronously under `L1` prior to HTTP teardown, there is **no** synchronization-timeout polling loop that can expire and allow HTTP teardown to proceed while Core remains `Accepting`. If `L1` is poisoned, `begin_drain()` fails closed immediately while still tearing down HTTP sockets and returning `ShutdownOutcome::DrainFailed`.
   - `PendingDrain` carries an RAII `Drop` guard so dropping an unconsumed drain handle transitions `Draining -> Stopped` with `DrainFailed` and wakes all single-flight waiters. `finalize_shutdown` always awaits the spawned `PendingDrain::finish()` task to completion (never abandoning in-flight drain work or unresolved Core resources).
   - **Honesty boundary:** Signal receipt / `ShutdownHandle::trigger()` and Core `L1` acquisition are **not** atomically simultaneous (an async accept-loop wakeup hop exists), and uncooperative synchronous cleanup callbacks cannot be forcibly preempted by Tokio.
2. **HTTP Task Cancellation & Reconciliation (`P2-A`):**
   - `GracefulShutdown::shutdown()` is bounded by `http_shutdown_timeout` (default `2s`). On expiry, `JoinSet::abort_all()` requests cancellation, and `reconcile_http_tasks()` awaits `JoinSet::join_next()` up to `http_abort_reconcile_timeout` (default `500ms`), reporting `HttpTeardownReport { graceful_timed_out, tasks_aborted, tasks_reconciled, tasks_unreconciled }`.
   - Requested cancellation (`tasks_aborted`) is never misrepresented as confirmed completion (`tasks_reconciled`). If `tasks_unreconciled > 0`, shutdown fails closed with `ShutdownOutcome::DrainFailed` (exit code `1`), never `Clean`.
   - **Scope boundary:** Current `GW2.1` HTTP tasks do **not** own `kaiwen-core` admission `WorkerGuard`s (WebSocket task-lifetime fidelity belongs to `GW2.2`). Uncooperative synchronous cleanup callbacks cannot be forcibly preempted by Tokio.
3. **Persistent TCP `accept()` Error Policy (`P2-B`):**
   - Transient per-connection errors (`ConnectionReset`, `ConnectionAborted`, `BrokenPipe`, `Interrupted`, `WouldBlock`) retry immediately without incrementing persistent error counts.
   - Persistent / resource-exhaustion errors (e.g., `EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM`/`PermissionDenied`) apply shutdown-interruptible exponential backoff (`10ms` -> `200ms` cap) and fail closed after `max_consecutive_persistent_errors` (default `8`), marking HTTP state `shutdown_failed`, dropping the listener, draining `kaiwen-core`, and returning `TransportError::ServeFailed`.
   - OS-level global FD-table exhaustion (`EMFILE`) is validated via deterministic fault-injection unit tests of `AcceptErrorTracker` rather than exhausting the CI runner's process/host file descriptor limits.

---

## 3. Process-Level Shutdown Verification & Platform Honesty (`P2-C`)

| Test Category | Platform Executed | Mechanism Verified | Limitations / Honesty |
| :--- | :--- | :--- | :--- |
| **Programmatic `ShutdownHandle` tests** | Linux & Windows CI | In-process `ShutdownHandle::trigger()`, double-trigger idempotency, stalled partial HTTP client bounded teardown, Core admission closure during HTTP teardown, blocked cleanup on `spawn_blocking` | Exercises in-process shutdown trigger, not OS signal delivery |
| **Cross-platform subprocess failure tests** | Linux & Windows CI | Real `gw2_1_test_server` binary exit code `1` for `non-loopback` and `startup-failure`, wrapped in finite watchdog + RAII `WatchedChild` cleanup | Does not test OS `SIGTERM` or Windows `Ctrl-C` |
| **Real POSIX `SIGTERM` subprocess tests** | Linux (`ubuntu-latest`) CI | Spawns `gw2_1_test_server` (`OsShutdownSignal::install()` before `LISTENING`), probes live `/health` (`200`) & `/ready` (`503 ingress_disabled`), sends real `kill -TERM <pid>`, verifies exit code `0` (`default`, `active-worker`) and `1` (`unresolved-cleanup`) under finite stdout/exit watchdogs with RAII child kill-on-drop | Linux/Unix only (`#[cfg(unix)]`) |
| **Windows console `Ctrl-C` signal** | Wired in `OsShutdownSignal` (`tokio::signal::ctrl_c()`) | **NOT** process-level validated in CI | Windows lacks POSIX `SIGTERM`; sending console `CTRL_C_EVENT` in non-interactive CI runners is unreliable and not claimed as validated. Forced `TerminateProcess` is explicitly distinguished from graceful shutdown. |

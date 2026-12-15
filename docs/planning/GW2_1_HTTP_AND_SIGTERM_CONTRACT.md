# GW2.1 Executable HTTP & Process `SIGTERM` Compatibility Contract

- **Status:** Experimental Draft Specification (`GW2.1` spike; **NOT** formal `D02`/`D10`/`ADR-0013` acceptance)
- **Authoritative Python Baseline:** `kaiwen-gateway==0.1.0b2` (`src/kaiwen_gateway/server/{app,lifespan,cli}.py`)
- **Executable Fixture:** [`tests/fixtures/gw2_1_http_contract_v1.json`](../../tests/fixtures/gw2_1_http_contract_v1.json) (frozen `tests/fixtures/gw0_golden_v1.json` remains unmodified)

---

## 1. HTTP Endpoint Parity Scope (`GW2.1` vs. Deferred)

| Surface | `GW2.1` Implemented Behavior | Deferred (`GW2.2` / `GW3` / `GW4`) |
| :--- | :--- | :--- |
| `GET /health` | `503 {"status":"starting","instance":"<name>"}` before startup; `200 {"status":"ok","instance":"<name>"}` after startup. | N/A (exact parity) |
| `GET /ready` | Exact Python precedence for Core/disabled branches: `startup_failed` -> `not_started` -> `stopped`/`shutdown_failed` -> `draining`/`stopped` -> `capacity_exceeded` -> **`ingress_disabled` (`503`)**. Never returns `200 ready` without authorized ingress. | `synthetic_ingress_misconfigured`, `events_not_started`, `events_backend_unavailable`, `notifications_not_started`, `notifications_misconfigured`, `200 ready` |
| HTTP `Upgrade: websocket` | Rejected pre-routing with `403` `text/plain` `"WebSocket ingress not enabled"`. | Authenticated WS upgrades (`/ws/synthetic/v1`, `/ws/synthetic-media/v1`, `/ws/events/v1`) |
| Unknown routes | `404 Not Found` (zero permissive CORS, zero proxy trust). | N/A |
| Bind validation | Strict IPv4/IPv6 loopback (`127.0.0.1`, `::1`, or hostname whose **every** resolved `SocketAddr` is loopback); rejects `0.0.0.0`, `::`, LAN/WAN IPs, invalid ports (`0` rejected in CLI mode). | Direct TLS / non-loopback proxy trust (`ADR-0013`) |

---

## 2. Process-Level `SIGTERM` & Shutdown Test Strategy

1. **Disposable Subprocess Harness:** `examples/gw2_1_test_server.rs` synchronously installs OS shutdown signal handlers (`OsShutdownSignal::install()`) before binding an ephemeral loopback port (`127.0.0.1:0`) and printing `LISTENING <addr>` on stdout, running real `tokio` + `hyper`/`hyper-util` (strictly within the existing `deny.toml` license allowlist without modifying `deny.toml`) + `kaiwen_core::draining::InstanceDrainCoordinator`.
2. **Linux `SIGTERM` Verification:** Integration tests spawn the compiled binary, verify live `/health` (`200`) and `/ready` (`503 ingress_disabled`), send real POSIX `SIGTERM` (`kill -TERM <pid>`), verify bounded HTTP teardown followed by coordinator drain via `spawn_blocking` (never starving Tokio workers or hanging on stalled TCP clients), and assert exit status:
   - **`0`:** Clean `STOPPED` with `unresolved_connections == 0 && active_leases_remaining == 0 && drain_error.is_none()`.
   - **`1`:** Startup failure, non-loopback bind rejection, port collision, drain error, or unresolved resources (`unresolved_connections > 0 || active_leases_remaining > 0`).
3. **Windows / macOS Honesty:** Windows lacks POSIX `SIGTERM`; Windows tests verify in-process `ShutdownHandle` + console signal integration and explicitly distinguish forced `TerminateProcess` from graceful `SIGTERM`. Permanently blocking cleanup tests execute in disposable subprocesses with finite watchdogs so CI threads are never stranded.

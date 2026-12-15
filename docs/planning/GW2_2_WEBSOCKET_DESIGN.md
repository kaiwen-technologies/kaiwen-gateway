# GW2.2 Design Package — Authenticated WebSocket Transport Foundation

- **Status:** **Design Proposal Only — NOT Authorized for Implementation** (requires separate maintainer sign-off on `D10` WebSocket dependency selection and `GW2.2` scope before modifying any Cargo manifest or Rust code)
- **Baseline:** `main` at `3d6b41ce25ee31f7cf6d69a51bf7dc504adc592e` (`GW2.1` loopback HTTP & process-shutdown pilot complete; `GW2` phase itself incomplete)
- **Authoritative Python References:**
  - `src/kaiwen_gateway/transports/synthetic/{endpoint,protocol,auth,tokens,adapter}.py`
  - `src/kaiwen_gateway/transports/events/{endpoint,protocol}.py`
  - `src/kaiwen_gateway/server/app.py`
- **Strict Non-Goals:** No `GW2.2` code implementation in this package; no `GW2.3` PyO3/FFI; no `GW3` Events/Notifications broker migration; no `GW4` Voice media hot-path migration; no `ADR-0013` TLS/PQC/KMS; no non-loopback listener exposure; Python `kaiwen-gateway==0.1.0b2` remains authoritative default.

---

## A. WebSocket Dependency Selection (`D10` Evaluation)

All candidates were queried live from `crates.io` (`cargo info`) against workspace MSRV (`1.85`), `deny.toml` license allowlist (`MIT`, `Apache-2.0`, `ISC`, `Unicode-3.0`), `#![forbid(unsafe_code)]`, and direct `hyper 1.13.1` + `hyper-util 0.1.22` integration. No `Cargo.toml` or `Cargo.lock` changes were made.

| Candidate | Version | License | `deny.toml` Compatible? | MSRV | Direct Hyper Integration | `unsafe` / Maintenance Assessment | Recommendation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`tokio-tungstenite`** (+ `tungstenite`) | `0.30.0` (`tungstenite 0.30.0`) | `MIT` (`tungstenite`: `MIT OR Apache-2.0`) | **YES** (zero `deny.toml` changes; transitive `sha1`, `data-encoding`, `utf-8`, `futures-util` are `MIT`/`Apache-2.0`) | `1.85` (exact workspace match) | Direct via `hyper::upgrade::on(req)` + `WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(WebSocketConfig))` + `tungstenite::handshake::derive_accept_key(key)` (~30 LOC RFC 6455 HTTP `101` response builder) | Pure safe Rust framing, mature `snapview` ecosystem, explicit `WebSocketConfig` max frame/message limits, zero TLS features enabled (`default-features = false, features = ["handshake"]`) | **RECOMMENDED** |
| **`hyper-tungstenite`** | `0.30.0` | **`BSD-2-Clause`** | **NO** (conflicts with existing `deny.toml` allowlist) | `unknown` | Wraps `hyper::upgrade::on` + `tokio-tungstenite` | Thin convenience wrapper (~150 LOC) not worth weakening `deny.toml` | **REJECTED** (license conflict) |
| **`fastwebsockets`** | `0.10.0` | `Apache-2.0` | **YES** (pending full transitive check of `simdutf8`, `base64`, `pin-project`) | `unknown` | `upgrade` feature integrates with `hyper`/`hyper-util` | Default `simd` feature relies on internal `unsafe` SIMD masking/UTF-8; reader/writer splitting requires `unstable-split` feature | **NOT RECOMMENDED** for initial pilot |

**Recommendation:** Approve `tokio-tungstenite = "0.30.0"` (`default-features = false, features = ["handshake"]`, plus `futures-util` for `StreamExt::split` / `SinkExt`) in `crates/kaiwen-transport` only, keeping `crates/kaiwen-core` at **0 external runtime dependencies** and `deny.toml` **100% unchanged**.

---

## B. Authentication Before Transport Acceptance

Grounded strictly in Python `synthetic/endpoint.py`, `synthetic/auth.py`, and `events/endpoint.py`:

### Ordered Admission & Handshake Pipeline (Fail-Closed at Every Step)
1. **Route & Enablement Check:** Verify ingress mode is enabled and security policy invariants hold (`enforce_call_exclusivity == true` and `enable_replay_protection == true`). Deferred routes (`/ws/synthetic-media/v1`, `/ws/events/v1`) remain fail-closed (`403` pre-upgrade or `404` when disabled).
2. **Coordinator Viability Pre-Check:** Reject immediately if `coordinator.state() != Accepting` or `state.is_terminating_or_stopped()` (note: authoritative linearization still occurs under `L1` at step 7).
3. **Credential Extraction & Query-Param Prohibition:**
   - Reject any request carrying forbidden query parameters (`token`, `access_token`, `authorization`) — never log query strings or raw tokens.
   - Extract `Authorization: Bearer <token>` header; reject missing, non-`Bearer `, or empty tokens.
   - Assign host-generated `ConnectionId` (`conn_syn_<16-hex>`); never trust client-supplied connection IDs.
4. **Veto-Only `before_connect` Hook (`HookRegistry`):** Construct read-only `PreConnectView` (redacted, zero raw credentials) and invoke `before_connect`. Any veto or panic aborts pre-upgrade with zero capacity allocated.
5. **Cryptographic Token Verification & Core Identity Resolution:**
   - Verify bearer token via configured provider-neutral verifier (fail-closed on expired, forged, malformed, or replayed token; single-use replay protection).
   - Resolve `VerifiedConnectionContext` via `kaiwen_core::identity::resolve_verified_connection_context(authenticator, authorizer, connection_id, untrusted_claims)` (enforcing authenticate-before-authorize).
   - Enforce required scope: `verified_context.require_scope("voice.stream")` for `/ws/synthetic/v1`.
6. **Veto-Only `on_authenticated` Hook:** Invoke with verified context view; any veto or panic aborts pre-upgrade with zero capacity allocated.
7. **Atomic Core Admission (`InstanceDrainCoordinator::admit_connection`):**
   - Acquires `L1 -> L2` atomically; enforces coordinator `Accepting` state, duplicate connection ID, global capacity, and per-tenant capacity.
8. **Active Call Exclusivity Registration:**
   - Register `(tenant_id, call_id) -> connection_id` atomically before completing HTTP `101`; on collision, close supervisor (`TerminalReason::StartupFailed`) so capacity lease releases cleanly.
9. **Veto-Only `on_connected` Hook (Post-Admission):**
   - If `on_connected` vetoes or panics, execute the exact GW1.4 4-way rollback (`RollbackStatus::CleanlyReleased | ReleasedWithFailedOutcome | RetainedUnresolved | RollbackError`), unregister active call, and never complete HTTP `101`.
10. **HTTP `101 Switching Protocols` Upgrade:**
    - Validate RFC 6455 headers (`Upgrade: websocket`, `Connection: Upgrade`, `Sec-WebSocket-Version: 13`, non-empty `Sec-WebSocket-Key`), compute `Sec-WebSocket-Accept`, return `101` response, and spawn upgrade handoff task.

### Pre-Handshake HTTP Rejection vs. Post-Upgrade WebSocket Close Codes
- **Pre-Upgrade Rejection (Preferred Security Boundary in Rust Hyper):**
  - Unlike Starlette/ASGI (which often calls `websocket.close(code=1008)` prior to `accept()`, translated by Uvicorn to HTTP `403`), direct `hyper` explicitly rejects **before** sending HTTP `101 Switching Protocols` with secret-safe HTTP status codes:
    - Disabled ingress / misconfigured policy / missing or invalid `Bearer` / replay / missing scope / call exclusivity collision / hook veto → HTTP `403 Forbidden` (or `401 Unauthorized` for missing/invalid auth if aligned in compatibility fixture; default `403` matches Uvicorn's pre-accept close behavior).
    - Coordinator draining / stopped / capacity exceeded → HTTP `503 Service Unavailable`.
    - Invalid RFC 6455 upgrade headers → HTTP `400 Bad Request` / `426 Upgrade Required`.
- **Post-Upgrade WebSocket Close Codes (Exact Python Parity):**
  - `1000` Normal Closure: `session.end` by client, `60s` idle timeout, or graceful server shutdown (`Server shutting down`).
  - `1003` Unsupported Data: inbound binary frame on text-only `/ws/synthetic/v1`.
  - `1007` Invalid Frame Payload Data: invalid UTF-8, invalid JSON, `NaN`/`Infinity` non-finite numbers, or malformed schema (`InvalidJsonError`, `InvalidMessageFormatError`).
  - `1008` Policy Violation: unsupported event name (`UnsupportedEventError`), invalid call state transition (`InvalidCallStateTransitionError`), unsupported operation (`UnsupportedOperationError`).
  - `1009` Message Too Big: frame exceeding `64 KiB` (`MAX_FRAME_SIZE_BYTES = 65_536`).
  - `1011` Internal Error: unexpected post-upgrade worker/lifecycle error.
  - All close reasons truncated to RFC 6455 §5.5 `<= 123` UTF-8 bytes and strictly secret-safe.

---

## C. Actual WebSocket Task & Socket Ownership

1. **Upgrade Ownership Transfer:** Before returning HTTP `101`, acquire `WorkerGuard`s via `coordinator.start_workers_for_call(&supervisor, 2)` (1 for reader task, 1 for writer task) — respecting Gate G (rejected immediately if `begin_drain()` has already flipped `draining_flag`). Transfer `hyper::upgrade::on(req)` + `WorkerGuard`s + `Arc<ConnectionSupervisor>` into the upgraded session task.
2. **Split Reader / Writer Task Lifecycle:**
   - Upon `hyper::upgrade::on(req).await` completing, wrap `TokioIo::new(upgraded)` in `WebSocketStream::from_raw_socket(..., Role::Server, Some(ws_config))` and split into `(ws_sink, ws_stream)`.
   - **Writer task** owns `ws_sink`, `writer_guard: WorkerGuard`, and `mpsc::Receiver<OutboundFrame>` (bounded channel). Enforces per-send timeout (`5s`). On `writer_guard.cancellation_token()` or channel close, sends bounded RFC 6455 close frame (`1000`, `1s` timeout), flushes/shuts down TCP half, and calls `writer_guard.finish(...)`.
   - **Reader task** owns `ws_stream`, `reader_guard: WorkerGuard`, and `mpsc::Sender<OutboundFrame>`. Races `ws_stream.next()` against `idle_timeout` (`60s`) and `reader_guard.cancellation_token()`. Validates frames, dispatches control events, and calls `reader_guard.finish(...)` on exit.
3. **No Lease Release on Abort Request Alone:**
   - `JoinSet::abort_all()` or `supervisor.request_cancellation()` NEVER releases an admission lease.
   - Admission leases are released **only** by `kaiwen-core`'s termination-gated `ConnectionSupervisor` after BOTH `WorkerGuard`s finish AND all registered cleanup callbacks (active-call unregistration, socket shutdown) report safe completion (or authorized `ExternalIsolationBoundary` handoff).
4. **Cleanup & At-Most-Once `on_disconnect`:**
   - Register cleanup callback on `ConnectionSupervisor` to unregister active call `(tenant_id, call_id)` and drop/close transport handles.
   - `on_disconnect` hook fires at most once per admitted connection, outside all Core locks (`L1`/`L2`/`L3`), matching GW1.4 Gate H/I.
5. **Bounded Queues & Backpressure:**
   - Outbound per-connection channel strictly bounded (`capacity = 32` control frames). If full or send exceeds `5s`, close connection cleanly (`1008`/`1000` backpressure policy) without unbounded heap growth.
6. **Shutdown Ordering:**
   - Preserves GW2.1-R2 invariant: `coordinator.begin_drain(None)` runs synchronously under `L1` **before** HTTP/WS teardown, immediately blocking new upgrades and Gate G worker starts, while `PendingDrain::finish()` on `spawn_blocking` cancels active WS `WorkerGuard`s, awaits graceful/force close, and reports any unresolved connections honestly (`exit_code == 1`).

---

## D. Initial Route Scope (`/ws/synthetic/v1` First)

- **Authorized First Route:** `/ws/synthetic/v1` (text-only JSON control protocol `v1`, matching `src/kaiwen_gateway/transports/synthetic/{protocol,endpoint}.py`):
  - Server → Client on connect: `{"event":"session.ready","protocol_version":"v1","connection_id":"...","tenant_id":"...","call_id":"...","allowed_scopes":[...]}`.
  - Client → Server supported events:
    - `session.ping` (optional `seq`: integer `0..=2_147_483_647`, rejecting booleans) → `session.pong` (echoing `seq` if present).
    - `session.end` → terminates synthetic call state, sends WS close `1000 "Session ended by client"`.
    - `call.start` (optional `stream_id <= 128` chars, optional `metadata <= 32` entries, keys `<= 64` chars, scalar values with string `<= 256` chars) → `call.started`.
    - `call.end` (optional `reason <= 128` chars, optional `code 0..=65535`) → `call.ended`.
  - Strict JSON parsing: reject `NaN`, `Infinity`, `-Infinity`, non-object payloads, missing/empty `event`, unknown events (`1008`), and binary frames (`1003`).
- **Explicitly Deferred Routes (Fail Closed in `GW2.2`):**
  - `/ws/synthetic-media/v1` (Voice media hot-path → `GW4`).
  - `/ws/events/v1` (Events broker / Notifications delivery → `GW3`).
  - Neither deferred route may pretend to be ready or accept upgrades in `GW2.2`.

---

## E. Resource & Security Limits (Initial Loopback-Only Pilot)

| Limit / Control | `GW2.2` Default | Enforcement Layer |
| :--- | :--- | :--- |
| Listener bind scope | Loopback-only (`127.0.0.1` / `::1`) | `LoopbackBindTarget` (`bind.rs`) |
| Max concurrent HTTP connections | `256` (configurable `Arc<Semaphore>`) | Accept loop (`server.rs`) |
| Max pending pre-upgrade handshakes | `64` (configurable `Arc<Semaphore>`) | Upgrade handler |
| HTTP header size & read timeout | `8 KiB` max headers, `5s` `header_read_timeout` | `hyper::server::conn::http1::Builder` |
| Max WebSocket frame & message size | `64 KiB` (`65_536` bytes) | `tungstenite::protocol::WebSocketConfig` + protocol validator |
| Max JSON nesting depth | `16` levels | Bounded JSON depth pre-check before/during `serde_json` |
| Session idle timeout | `60s` (`DEFAULT_IDLE_TIMEOUT_SECONDS`) | Reader task `tokio::time::timeout` |
| Per-frame write / close timeout | `5s` write, `1s` close frame | Writer task `tokio::time::timeout` |
| Outbound per-connection queue capacity | `32` frames (bounded `mpsc`) | Writer channel backpressure |
| Task cleanup reconciliation | `2s` graceful + `500ms` abort reconcile | `reconcile_http_tasks` + `ConnectionSupervisor` |
| Diagnostics & errors | Secret-safe static reasons; zero raw tokens, headers, or query params | `TransportError` + `CoreError` |

---

## F. Deterministic Acceptance Matrix (`GW2.2` Exit Gate)

| # | Scenario | Expected Verification |
| :--- | :--- | :--- |
| 1 | Valid authenticated `/ws/synthetic/v1` session | Receives `session.ready`, `session.ping`/`session.pong` (with `seq`), `call.start`/`call.started`, `call.end`/`call.ended`, `session.end` → close `1000`, lease released (`active_connections == 0`). |
| 2 | Invalid / missing / malformed credentials | Rejected pre-upgrade (`403`), zero capacity allocated, zero raw token in logs/errors. |
| 3 | Token replay | Second connect with same single-use token rejected pre-upgrade (`403`), zero capacity allocated. |
| 4 | Unauthorized tenant or missing `voice.stream` scope | Rejected pre-upgrade (`403`), zero capacity allocated. |
| 5 | Duplicate active `(tenant_id, call_id)` | Second concurrent connect rejected pre-upgrade (`403`), first session unaffected, zero leaked leases. |
| 6 | Global and per-tenant capacity exhaustion | Rejected pre-upgrade (`503`), `/ready` reflects `capacity_exceeded`, existing sessions unaffected. |
| 7 | Concurrent WS connect racing with `begin_drain()` | Deterministic barrier proves zero post-`Draining` admissions and zero post-`Draining` `WorkerGuard` starts. |
| 8 | Worker cancellation & cooperative shutdown | Active WS session receives close `1000`, both `WorkerGuard`s finish, lease released cleanly. |
| 9 | Failed cleanup & unresolved resource retention | `CleanupOutcome::FailedResourceUnresolved` retains lease, reports `ShutdownOutcome::Unresolved` (`exit_code == 1`), never `Clean`. |
| 10 | Malformed JSON, non-finite float, deep nesting, binary frame, oversized `> 64 KiB` frame | Exact close codes `1007`, `1003`, `1009` with RFC 6455 `<= 123`-byte secret-safe reasons. |
| 11 | `on_connected` veto / panic rollback & at-most-once `on_disconnect` | Pre-upgrade rejection, 4-way rollback verified, `on_disconnect` called at most once outside locks. |
| 12 | Real Linux POSIX `SIGTERM` with active WS session | Disposable subprocess with `WatchedChild` watchdog receives `kill -TERM <pid>`, closes active WS client (`1000`), drains Core cleanly, exits `0` (and exits `1` for unresolved cleanup). |

# GW2.2 Design Package — Authenticated WebSocket Transport Foundation

- **Status:** `GW2.2-A` Complete (`PR #102` / `d8a240196331cd5578ffd9c5a774428c59f7d787`) · `GW2.2-B` Complete (`PR #103` / `c8f6f9aa960c85919f6dd828f0781db1e2a343d7`) · **`GW2.2-C` Authorized (Experimental Draft)** · `GW2.2-D` Not started (`GW2.2` as a whole remains incomplete)
- **Baseline:** `main` at `c8f6f9aa960c85919f6dd828f0781db1e2a343d7` (`GW2.2-B` live loopback WebSocket transport & bounded blocking-work ownership merged; `GW2` phase itself incomplete)
- **Workspace Rust MSRV:** `1.99.1` (`Cargo.toml` `[workspace.package] rust-version = "1.99.1"`)
- **Authoritative Python References:**
  - `src/kaiwen_gateway/transports/synthetic/{endpoint,protocol,auth,tokens,adapter}.py`
  - `src/kaiwen_gateway/transports/events/{endpoint,protocol}.py`
  - `src/kaiwen_gateway/server/app.py`
- **Strict Non-Goals:** No live WebSocket ingress in `GW2.2-A`; no `GW2.3` PyO3/FFI; no `GW3` Events/Notifications broker migration; no `GW4` Voice media hot-path migration; no `ADR-0013` TLS/PQC/KMS; no non-loopback listener exposure; Python `kaiwen-gateway==0.1.0b2` remains authoritative default.

---

## 0. Provisional `GW2.2` Implementation Work Packages

*(Provisional work packages inside frozen roadmap phase `GW2 — Transport and Python migration`, NOT new top-level roadmap phases.)*

| Package | Title | Scope | Status |
| :--- | :--- | :--- | :--- |
| **`GW2.2-A`** | Authentication, Handshake & Security Foundation | Synthetic HMAC-SHA256 token verification, atomic bounded replay protection, `ProviderAuthenticatorPort`/`CallAuthorizationPort` adapters, instance-local `(tenant_id, call_id)` active-call exclusivity, pure RFC 6455 handshake validation, bounded resource limits, cross-language Python token fixtures. | **Complete** (`PR #102` / `d8a24019`) |
| **`GW2.2-B`** | WebSocket Transport & Supervised Resource Ownership | Minimal `tokio-tungstenite 0.30.0` (`default-features = false`, zero TLS) + `futures-util 0.3.34` (`sink`), HTTP `101` upgrade handoff, `TrackedTcpStream` OS-socket drop proof, bounded auth/admission & pre-reserved teardown permits, cancellation-safe `SessionCleanupGuard`, 6-inventory Clean shutdown gate, real TCP/WS & Linux `SIGTERM` integration. | **Complete** (`PR #103` / `c8f6f9aa`) |
| **`GW2.2-C`** | Synthetic Control Protocol Parity | Typed `/ws/synthetic/v1` text-only JSON control protocol (`session.ready`, `session.ping`/`session.pong`, `session.end`, `call.start`/`call.started`, `call.end`/`call.ended`), explicit `Idle`/`Connected`/`Disconnected` state machine, identity-claim validation, strict duplicate-key & depth-16 JSON parsing, exact close-code parity (`1000`/`1003`/`1007`/`1008`/`1009`/`1011`). | **Authorized (Experimental Draft)** |
| **`GW2.2-D`** | End-to-End Security, Lifecycle & Process Qualification | Cross-language security & conformance suite, sustained load/soak qualification, rollback/unresolved qualification, independent security review before `GW2.2` closure. | **Not yet authorized** |

---

## A. WebSocket Dependency Selection (`D10` Evaluation — Deferred to `GW2.2-B`)

No WebSocket framing crate is added to `Cargo.toml` in `GW2.2-A` (zero unused dependencies). For `GW2.2-B`, candidates were audited via `cargo info` against workspace MSRV (`1.99.1`), `deny.toml` (`MIT`, `Apache-2.0`, `ISC`, `Unicode-3.0`), `#![forbid(unsafe_code)]`, and direct `hyper 1.13.1` + `hyper-util 0.1.22`:

| Candidate | Version | License | `deny.toml` Compatible? | Crate MSRV | Direct Hyper Integration | Recommendation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`tokio-tungstenite`** (+ `tungstenite`) | `0.30.0` (`tungstenite 0.30.0`) | `MIT` (`tungstenite`: `MIT OR Apache-2.0`) | **YES** (conditional on full locked transitive audit in `GW2.2-B`) | `1.85` (`<= 1.99.1`) | Direct via `hyper::upgrade::on(req)` + `WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(WebSocketConfig))` | **PREFERRED for `GW2.2-B`** (`default-features = false, features = ["handshake"]`; evaluate minimal `futures-util` features `["sink"]` vs single-task direct polling) |
| **`hyper-tungstenite`** | `0.30.0` | **`BSD-2-Clause`** | **NO** (conflicts with `deny.toml`) | `unknown` | Wraps `hyper::upgrade::on` + `tokio-tungstenite` | **REJECTED** |
| **`fastwebsockets`** | `0.10.0` | `Apache-2.0` | Pending transitive audit | `unknown` | `upgrade` feature | **NOT RECOMMENDED** (default SIMD `unsafe`, `unstable-split`) |

*(Cryptographic dependencies for `GW2.2-A` token verification and RFC 6455 key acceptance are audited separately in [`GW2_2_A_CRYPTO_DEPENDENCY_DECISION.md`](./GW2_2_A_CRYPTO_DEPENDENCY_DECISION.md).)*

---

## B. Authentication & Handshake Validation Order (Fail-Closed)

### Ordered Pre-Upgrade Pipeline (Handshake Syntax BEFORE Token Consumption)
1. **Route & Ingress Enablement Check:** Verify target route (`/ws/synthetic/v1`) and ingress policy (`enforce_call_exclusivity == true`, `enable_replay_protection == true`). Deferred routes (`/ws/synthetic-media/v1`, `/ws/events/v1`) fail closed immediately.
2. **RFC 6455 Opening Handshake & Header Hygiene Validation (BEFORE Token Consumption or Admission):**
   - Require `GET` method and `HTTP/1.1`.
   - Enforce bounded header count/byte limits and reject duplicate/conflicting security-sensitive headers (`Authorization`, `Upgrade`, `Sec-WebSocket-Version`, `Sec-WebSocket-Key`).
   - Require `Upgrade` containing `websocket`, `Connection` containing `upgrade`, `Sec-WebSocket-Version: 13`, and canonical `Sec-WebSocket-Key` decoding to exactly 16 raw bytes.
   - Reject forbidden query-parameter credential carriers (`token`, `access_token`, `authorization`, including case-insensitive and percent-encoded forms) — **intentional security hardening** stricter than Python `/ws/synthetic/v1` (which did not explicitly reject query params on synthetic, though `/ws/events/v1` did).
   - **Invariant:** A malformed RFC 6455 handshake MUST NOT consume a valid single-use bearer token or allocate admission capacity.
3. **Coordinator Viability Pre-Check:** Reject immediately if `coordinator.state() != Accepting` or `state.is_terminating_or_stopped()` (authoritative linearization still enforced under `L1` at step 8).
4. **Credential Extraction & Host `ConnectionId` Assignment:**
   - Extract single `Authorization: Bearer <token>` header (bounded to `<= 4096` token bytes). Never place raw bearer credentials in `UntrustedConnectionClaims`, `PreConnectView`, logs, `Debug`, or `Display`.
   - Assign host-generated `ConnectionId` (`conn_syn_<16-hex>`).
5. **Veto-Only `before_connect` Hook (`HookRegistry::run_before_connect`):** Read-only `PreConnectView` (zero raw secrets). Any veto or panic aborts pre-upgrade with zero token consumption and zero capacity allocated.
6. **Authoritative Cryptographic Verification, Atomic Replay Consumption & Core Identity Resolution:**
   - Verify HMAC-SHA256 signature in constant time, decode payload, validate temporal bounds (`iat`, `exp`, `<= 3600s` lifespan, `30s` future skew), validate Core identity/scope fields, and atomically check-and-consume `token_id` in the process-local bounded `ReplayCache`.
   - Resolve `VerifiedConnectionContext` via `kaiwen_core::identity::resolve_verified_connection_context` using request-scoped `ProviderAuthenticatorPort` + `CallAuthorizationPort` derived from the **single** verified token result (verification/consumption cannot execute twice).
   - Enforce required scope `voice.stream`.
7. **Veto-Only `after_authorize` Hook (`HookRegistry::run_after_authorize`):** Read-only `AuthorizedConnectionView` of the verified context. Any veto or panic aborts pre-upgrade with zero capacity allocated. *(Note: uses the existing Rust Core `after_authorize` stage, NOT an invented `on_authenticated` API.)*
8. **Atomic Core Admission (`InstanceDrainCoordinator::admit_connection`):** Enforces coordinator `Accepting`, duplicate connection ID, global capacity, and per-tenant capacity under `L1 -> L2`.
9. **Instance-Local Active-Call Exclusivity (`ActiveCallRegistry::acquire`):** Atomically reserves `(tenant_id, call_id)` with owner + monotonic generation token. On collision, roll back supervisor before returning HTTP rejection.
10. **Veto-Only `on_connected` Hook (`HookRegistry::run_on_connected`):** If vetoed or panicked, execute transport-level supervisor rollback + conservative cleanup (retaining active-call reservation if termination remains unresolved; note GW1.4's `RollbackStatus` is a test-harness type, not an existing production transport API).
11. **HTTP `101 Switching Protocols` Upgrade (`GW2.2-B` only):** Live `GW2.2-A` server does NOT emit HTTP `101` — all WebSocket routes remain fail-closed (`403`).

### HTTP Rejection Codes vs. Post-Upgrade WebSocket Close Frames
- **Pre-Upgrade HTTP Rejections (before HTTP `101`; intentional security hardening vs. Starlette's pre-accept `websocket.close(1008)` which Uvicorn translates to HTTP `403`):**
  - Malformed RFC 6455 handshake / wrong method / invalid `Sec-WebSocket-Key` / duplicate conflicting headers → HTTP `400 Bad Request` (or `426 Upgrade Required` for missing upgrade tokens).
  - Disabled ingress / forbidden query credentials / invalid or replayed token / missing `voice.stream` scope / hook veto / active-call collision → HTTP `403 Forbidden` (secret-safe static body).
  - Coordinator draining / stopped / global or per-tenant admission capacity exceeded → HTTP `503 Service Unavailable` (note: single-tenant capacity exhaustion rejects that tenant's connection with `503` without marking global `/ready` unavailable; `/ready` reports `capacity_exceeded` only when global `available_capacity == 0`, matching Python `app.py`).
- **Post-Upgrade WebSocket Close Frames (`GW2.2-B/C`, exact Python parity):**
  - `1000` Normal Closure (`session.end`, `60s` idle timeout, graceful shutdown)
  - `1003` Unsupported Data (binary frame on text-only `/ws/synthetic/v1`)
  - `1007` Invalid Frame Payload Data (invalid UTF-8/JSON, non-finite numbers, malformed schema)
  - `1008` Policy Violation (unsupported event, invalid call state transition)
  - `1009` Message Too Big (`> 64 KiB`)
  - `1011` Internal Error
  - Close reason strictly truncated to `<= 123` UTF-8 bytes (RFC 6455 §5.5).

---

## C. Active-Call Exclusivity & Unresolved Termination Invariant

- Key: `(TenantId, CallId)` inside process-local bounded `ActiveCallRegistry`.
- Each reservation binds `(ConnectionId, generation: u64)`.
- **Stale cleanup protection:** Releasing a reservation requires matching `(tenant_id, call_id, connection_id, generation)`; a stale cleanup can never remove a newer reservation.
- **Unresolved retention:** Active-call ownership is released ONLY when supervisor cleanup confirms safe termination (or authorized `ExternalIsolationBoundary` handoff). A cancellation request alone NEVER releases active-call ownership, preventing an unresolved old connection and a new connection from simultaneously owning the same call.

---

## D. Initial Route Scope (`/ws/synthetic/v1` in `GW2.2-B/C`)

- First route: `/ws/synthetic/v1` (text-only JSON control protocol `v1`: `session.ready`, `session.ping`/`session.pong`, `session.end`, `call.start`/`call.started`, `call.end`/`call.ended`, `64 KiB` max frame, `60s` idle timeout, strict finite-float JSON).
- Deferred routes (`/ws/synthetic-media/v1`, `/ws/events/v1`) fail closed until `GW4`/`GW3`.

---

## E. Bounded Resource & Security Defaults (`GW2.2-A` `TransportResourceLimits`)

> **Implementation Precision Note (`GW2.2-A R1`):** `TransportResourceLimits` currently defines validated configuration bounds used by `handshake.rs`, `replay.rs`, and `active_calls.rs`. Runtime HTTP accept/handshake/auth semaphore enforcement and live HTTP `101` upgrade ownership are deferred to `GW2.2-B`. `auth_deadline` bounds async awaiting only and does not forcibly terminate blocking host hook callbacks. `ReplayCache` and `ActiveCallRegistry` are strictly process-local (not distributed). `tokens.rs` enforces intentionally stricter Rust parsing than Python where noted: canonical unpadded URL-safe Base64 (no trailing `=`), strict string-or-null `jti` (unlike Python's `str(raw_jti)` coercion), and process-local monotonic `high_water_now` replay temporal linearization. `SHA-1` is isolated strictly to RFC 6455 `Sec-WebSocket-Accept` derivation.
>
> **Pre-Upgrade Ownership Contract (`GW2.2-A R1 P1-B` — Option A Selected):** `GW2.2-A` separates verified pre-upgrade authorization (`SyntheticPreUpgradeAuthenticator::authorize_pre_upgrade` returning `AuthorizedSyntheticUpgrade` with **zero** capacity leases or active-call reservations) from transactional resource acquisition (`admit_connection`, `ActiveCallRegistry::acquire`, supervisor cleanup registration, `on_connected` rollback, `WorkerGuard`, and HTTP `101` handoff), which belongs to `GW2.2-B` where the live session task owns those resources. This prevents any public `GW2.2-A` result from silently dropping or losing resource ownership obligations.

| Parameter | Default | `GW2.2-A` Status |
| :--- | :--- | :--- |
| Max concurrent HTTP connections | `256` | Validated config bound (runtime semaphore deferred to `GW2.2-B`) |
| Max pending handshakes | `64` | Validated config bound (runtime semaphore deferred to `GW2.2-B`) |
| Max concurrent auth operations | `64` | Validated config bound (runtime semaphore deferred to `GW2.2-B`) |
| Replay cache capacity | `10_000` (valid `1..=1_000_000`) | Enforced in process-local `ReplayCache` (monotonic `high_water_now`, fails closed when full after pruning expired entries) |
| Active-call reservation capacity | `10_000` (valid `1..=1_000_000`) | Enforced in process-local `ActiveCallRegistry` (instance-ID + owner + generation bound, fails closed when full) |
| Max HTTP header & query bytes | `8_192` (`8 KiB`) | Enforced in `handshake.rs` |
| Max credential / token bytes | `4_096` (`4 KiB`) | Enforced in `handshake.rs` & `tokens.rs` |
| Auth deadline | `5s` | Validated config bound (does not forcibly preempt blocking host hooks) |
| Loopback bind policy | `127.0.0.1` / `::1` only | Enforced in `bind.rs` |

---

## F. Deterministic Acceptance Matrix (`GW2.2-B/C/D` Target)

Covers: valid authenticated session, invalid/forged credentials, single-use replay, unauthorized tenant/scope, duplicate active call, global & per-tenant capacity, concurrent connect + `begin_drain()`, worker cancellation, failed cleanup + unresolved active-call retention, malformed/oversized/binary frames, close-code parity, and real Linux `SIGTERM` with active WebSocket sessions.

---

## G. Recommended `GW2.2-B` WebSocket Session Ownership Design

### Architecture Comparison: Single Supervised Session Task vs. Split Reader/Writer Tasks

| Dimension | Option 1: Single Supervised Session Task (`tokio::select!`) | Option 2: Split Reader + Writer Tasks (`StreamExt::split`) |
| :--- | :--- | :--- |
| **`WorkerGuard` count & coordination** | **1 `WorkerGuard`** per WS session; single task owns the entire `WebSocketStream` directly (`&mut ws`) — zero `Arc<Mutex>` or channel-close coordination races. | 2 `WorkerGuard`s + bounded `mpsc` channel + `futures-util` `Sink` split lock (`BiLock`). |
| **Full-duplex & backpressure** | For `/ws/synthetic/v1` (strict request/response control protocol: `session.ready`, `ping -> pong`, `call.start -> call.started`, `call.end -> call.ended`), `tokio::select!` over `ws.next()`, `idle_timer`, `cancel_token`, and an optional small outbound queue (`VecDeque`, cap 32) handles full-duplex cleanly while bounding writes with `tokio::time::timeout(5s, ws.send(...))`. | Needed primarily for high-throughput asynchronous fan-out (e.g., `GW3` Events pub/sub broker push or `GW4` bidirectional Voice audio). |
| **Socket drop & termination fidelity** | **Strict & simple:** Dropping/closing `ws` happens inside the single task *before* calling `worker_guard.finish(...)`, guaranteeing the TCP socket is closed/dropped before the worker obligation completes. | Requires joining BOTH tasks before socket drop is guaranteed (since `BiLock` keeps the underlying `TokioIo<Upgraded>` alive until both halves drop). |
| **Extra dependencies** | Minimal (`tokio-tungstenite` + `futures-util` `sink` only). | Requires `futures-util` `alloc`/`sink` split machinery. |

**Recommendation for `GW2.2-B`:** Adopt **Option 1 — Single Supervised Session Task** for `/ws/synthetic/v1` (smallest ownership model satisfying full-duplex control framing, bounded backpressure, and strict socket-drop-before-`WorkerGuard::finish()` fidelity). Revisit split reader/writer only when `GW3` Events pub/sub push or `GW4` Voice streaming requires independent concurrent writers.

### `GW2.2-B` Ownership & Lifecycle Contract (Corrected Pre/Post-Upgrade Invariant)
1. **Transactional Admission & Upgrade Handoff (Private Ownership Boundary):**
   - `GW2.2-A`'s `SyntheticPreUpgradeAuthenticator::authorize_pre_upgrade` remains pure authorization (zero capacity leases or active-call reservations).
   - The live `/ws/synthetic/v1` ingress handler never accepts caller-constructed or cloned `AuthorizedSyntheticUpgrade` values; it executes `authorize_pre_upgrade` internally on the live Hyper request under bounded `pending_handshake` and `auth_op` semaphores, then acquires `ConnectionSupervisor` (`admit_connection`), reserves `(tenant_id, call_id)` in `ActiveCallRegistry`, registers supervisor cleanup, runs `on_connected` (rolling back explicitly without discarding errors on veto/panic), and starts `1` `WorkerGuard` via `coordinator.start_workers_for_call(&supervisor, 1)` **before** returning HTTP `101`.
   - **Mandatory `OnUpgrade` Termination Invariant:** Dropping `hyper::upgrade::OnUpgrade`, cancelling a future, expiring a timeout, or calling `JoinHandle::abort()` does **not** prove that Hyper has relinquished or closed the underlying OS TCP socket.
   - Every accepted TCP socket is wrapped in a zero-unsafe `TrackedTcpStream` carrying an `OwnedSemaphorePermit` (so HTTP TCP connection permits follow actual socket ownership across HTTP-to-WebSocket upgrades) and a `SocketDropTracker` (`AtomicBool` + `Notify`) that transitions to `dropped = true` **only** when the OS `TcpStream` is actually dropped.
   - If upgrade fails, times out, or is cancelled **before** `on_upgrade.await` completes, the session task drops `OnUpgrade`, signals connection teardown, and waits boundedly for `SocketDropTracker` to confirm actual socket drop. Only if `socket_tracker.is_dropped() == true` may cleanup release the `ActiveCallReservation` and return `CleanupOutcome::ConfirmedClean`. If `socket_tracker.is_dropped()` remains `false`, cleanup retains the `ActiveCallReservation` and returns `CleanupOutcome::FailedResourceUnresolved`, keeping the Core capacity lease retained and surfacing `ShutdownOutcome::Unresolved`.
2. **Socket Ownership & Termination Guarantee:**
   - The single supervised session task owns `WebSocketStream<TokioIo<Upgraded>>` (which owns `TrackedTcpStream`) directly.
   - On server-initiated exit (protocol/size error, idle timeout, or `cancellation_token`), the task attempts a **bounded best-effort** RFC 6455 `Close` frame (`close_timeout`) — without waiting indefinitely for a peer `Close` acknowledgment — then explicitly drops `WebSocketStream` (synchronously dropping `TcpStream` and the HTTP/WS connection permit BEFORE marking `SocketDropTracker::dropped = true`), verifies `socket_tracker.is_dropped() == true`, and **only then** calls `worker_guard.finish(...)` and dispatches tracked blocking `supervisor.close(...)` + `on_disconnect`.
   - A Tokio `JoinHandle::abort()` request is **never** treated as resource termination: `SessionCleanupGuard` is constructed synchronously **before** `tokio::spawn` inside `WsSessionArgs` (ordered after `on_upgrade`/`handshake_permit`/`worker_guard` and **before** `ws_task_guard`, so pre-first-poll abort and task panic increment `in_flight_teardown_ops` strictly before `ws_tasks_in_flight` decrements, with zero `(0, 0, 0)` shutdown-accounting gap), and capacity leases / active-call reservations remain held until `WorkerGuard::finish` AND verified cleanup callbacks complete (or an authorized `ExternalIsolationBoundary` handoff occurs).
3. **Bounded Blocking Lifecycle Work, Rollback & Unresolved Ownership (`GW2.2-B R1`):**
   - `auth_op_semaphore` (`max_concurrent_auth_operations`) bounds BOTH pre-upgrade authorization AND transactional admission (`admit_and_prepare_session` + `PreparedSession::drop` rollback) under one unbroken `in_flight_auth_ops` guard.
   - `teardown_op_semaphore` (sized to `max_concurrent_auth_operations`, default `64`) is **pre-reserved before Core admission** for every session and held inside `SessionCleanupGuard` until `supervisor.close` + `on_disconnect` actually exit — enforcing `live_sessions + in_flight_teardowns <= max_concurrent_auth_operations` with **zero shutdown deadlock** (note: configuring a small `max_concurrent_auth_operations` therefore also bounds total concurrent steady-state live WebSocket sessions).
   - `SyntheticWebSocketIngress::new` validates authoritative configuration consistency across `HandshakePolicy`, `SyntheticPreUpgradeAuthenticator`, `ReplayCache` capacity, `ActiveCallRegistry` capacity, shared `HookRegistry`, and `WebSocketSessionLimits` (`max_write_buffer_size > write_buffer_size`, matching `tungstenite-0.30.0`).
   - `ShutdownOutcome::Clean` requires all six inventories to be consistent: Core drain report (`unresolved == 0`, `active_leases == 0`), `active_calls == 0`, zero unreconciled HTTP tasks, zero in-flight auth/admission/teardown/WS tasks, and all HTTP/handshake/auth/teardown semaphore permits returned.
4. **GW2.2-C Synthetic Control Protocol (`protocol.rs`), Numeric Compatibility & Contract Precision:**
   - Emits `session.ready` immediately after authentication, admission, and actual WebSocket upgrade (never before upgrade, and never if cancellation/drain already occurred).
   - **Authoritative Server-Event JSON Key Sets (Exact Python & Rust Wire Parity):**
     - `session.ready`: `event`, `protocol_version`, `connection_id`, `tenant_id`, `call_id`, `allowed_scopes` (sorted).
     - `session.pong`: `event`, optional `seq` (omitted when absent; no `connection_id`).
     - `call.started`: `event`, `call_id`, `state`, optional `stream_id` (omitted when absent; no `connection_id`).
     - `call.ended`: `event`, `call_id`, `state`, `reason` (default `"caller_hangup"`), optional `code`, optional `idempotent` (`true` on duplicate `call.end`, omitted on initial `call.end`; no `connection_id`).
     - Zero JSON error frames; all errors close the WebSocket with RFC 6455 close codes (`1000`, `1003`, `1007`, `1008`, `1009`, `1011`) and `<= 123` UTF-8 byte static/sanitized reasons.
   - Logical `call.end` transitions the application state machine `Connected -> Disconnected` while keeping the WebSocket session open; physical Core capacity leases and `ActiveCallReservation` remain bound strictly to verified transport termination (`TrackedTcpStream` drop + `WorkerGuard::finish` + `supervisor.close`).
   - **Numeric Representation Compatibility (`serde_json` `i64`/`u64`/`f64` vs. Python arbitrary-precision `int`):**
     - Exact parity for all bounded integer fields (`seq` `0..=2147483647`, `code` `0..=65535`), finite floats, overflowing exponents (`1e999` -> `1007`), exponent-notated integers in integer-only fields (`1e2`/`1e0` -> `1007`), and exact `i64::MIN..=u64::MAX` integers inside `metadata`.
     - Documented `serde_json` parser differences (carried into the `GW2.2-D` differential matrix; zero wire-output corruption because `metadata` and ignored fields are not echoed on the wire):
       1. JSON literal `-0` in integer-only fields (`seq`, `code`): Python parses `-0` as `int(0)` (accepted); `serde_json` dispatches `-0` to `visit_f64(-0.0)` (rejected with `1007`).
       2. Integer literals outside `[i64::MIN, u64::MAX]` but within finite `f64` (e.g. `10^50`) in `metadata`: Python retains arbitrary-precision `int`; `serde_json` falls back to finite `f64` (`MetadataScalar::Float`, lossy beyond `2^53`, accepted with identical `call.started` wire output).
       3. Integer literals overflowing `f64` (e.g. `10^400`) in `metadata` or ignored fields: Python accepts up to `sys.get_int_max_str_digits()` (`4300`); `serde_json` rejects with `1007`.
   - **Contract Precision Classification:**
     - *Exact wire-message parity:* Server event JSON key sets, optional-field omission, state transitions, close codes (`1000`/`1003`/`1007`/`1008`/`1009`/`1011`), idempotent duplicate `call.end`.
     - *Equivalent semantic behavior:* Non-deterministic host-assigned `connection_id`, JSON key serialization order, whitespace formatting, sanitized close-reason phrasing.
     - *Intentional Rust security hardening:* (a) rejects duplicate JSON object keys at root and nested levels (`1007`), (b) enforces explicit JSON container nesting depth ceiling `16` (`1007`), (c) validates authority-bearing identity claims (`call_id`, `tenant_id`, `provider_id`, `connection_id`, `allowed_scopes`) across all four client events (`session.ping`, `session.end`, `call.start`, `call.end`), and (d) enforces canonical unpadded Base64url + strict string/null `jti` + monotonic replay clock in `tokens.rs`/`replay.rs`.
     - *Transport/parser implementation differences:* `serde_json` numeric bounds above (`-0`, `> f64::MAX` integers), Hyper/tungstenite vs Starlette/uvicorn HTTP header/framing error boundaries.
     - *Unverified behavior:* Cross-implementation live differential conformance, multi-session stress/soak, and performance benchmarking remain unverified until `GW2.2-D`.

---

## H. `GW2.2-B` WebSocket Dependency Decision (`D10`)

- **Approved minimal additions in `crates/kaiwen-transport/Cargo.toml` only (`kaiwen-core` remains zero external runtime dependencies):**
  - `tokio-tungstenite = { version = "0.30.0", default-features = false }` (MIT, MSRV `1.85`, zero TLS crates, zero `url`, zero `axum`/`tower`; dev-dependencies enable `features = ["handshake"]` solely for real loopback WebSocket client tests).
  - `futures-util = { version = "0.3.34", default-features = false, features = ["sink"] }` (MIT OR Apache-2.0, MSRV `1.71`, zero proc-macros, zero `bilock`).
- **Verification:** `cargo audit` clean (0 advisories); all 16 newly locked transitive crates satisfy unchanged `deny.toml` (`MIT`, `Apache-2.0`, `ISC`, `Unicode-3.0`); `#![forbid(unsafe_code)]` preserved workspace-wide.

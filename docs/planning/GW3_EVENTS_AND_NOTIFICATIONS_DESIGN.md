# Kaiwen Gateway — GW3 Architecture Design: Events, Brokers, Realtime Recovery & Notifications (`crates/kaiwen-events`)

> **Phase:** `GW3` (Frozen Notebook §6 & §9: `G06`, `G07`, `G08`, `G10`)
> **Prerequisite Gate:** Protected merge of **GW2 Final Closure** (including all three mandatory continuous real-network endurance workloads `WP-32` 3,600s, `WP-34` 1,800s, `WP-36` 3,600s).
> **Authoritative Runtime Baseline:** Pure Python `kaiwen-gateway==0.1.0b2` (`dependencies = []`, `backend="python"` default) remains untouched and authoritative.

---

## 1. Crate & Dependency Policy (`D10`)

- **New workspace member:** `crates/kaiwen-events` (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, `clippy::all = "deny"`, `clippy::pedantic = "warn"`).
- **Zero new external third-party crates added to `Cargo.lock` for GW3.1:**
  - `kaiwen-core` (workspace path dependency — immutable validated identities `TenantId`, `PrincipalId`, `ConnectionId`, `VerifiedPrincipalContext`, `PermissionScope`).
  - `serde` + `serde_json` (already in `Cargo.lock` and D10-approved in `GW2.1`) for canonical JSON envelope validation, depth/size enforcement, and golden fixture replay.
  - `sha2` (`0.11.3`, already in `Cargo.lock` and D10-approved in `GW2.2-A`) for canonical `derive_recipient_topic()` SHA-256 hex digest parity with Python `notifications/domain.py` and `tests/fixtures/gw0_golden_v1.json`.
- **Zero Redis/network/TLS runtime crates in GW3.1:** Optional distributed Redis Pub/Sub & Streams adapters belong behind an explicit `redis` feature flag after separate D10 audit; all hexagonal ports (`EventBrokerPort`, `DurableEventStorePort`, `NotificationPreferencePort`) are defined cleanly so local and distributed implementations share identical semantics.

---

## 2. Frozen Feature Coverage (`G06`, `G07`, `G08`, `G10`)

### 2.1 `G06` — Events Domain & Validation (`domain.rs`)
Exact parity with `src/kaiwen_gateway/modules/events/domain.py`:
- `EVENTS_PROTOCOL_VERSION = "v1"`
- `DEFAULT_MAX_EVENT_BYTES = 65_536` (64 KiB)
- `DEFAULT_MAX_JSON_DEPTH = 16`
- `DEFAULT_MAX_SUBSCRIPTIONS_PER_CONNECTION = 32`
- `DEFAULT_MAX_QUEUED_EVENTS_PER_CONNECTION = 128`
- `DEFAULT_MAX_QUEUED_BYTES_PER_CONNECTION = 1_048_576` (1 MiB)
- `DEFAULT_GLOBAL_QUEUED_BYTES_BUDGET = 33_554_432` (32 MiB)
- Strict ASCII character-class validators (no regex dependency required!):
  - `validate_event_id`: `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`
  - `validate_event_type`: `^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,4}$` (<= 96 chars)
  - `validate_topic`: `^[a-z0-9][a-z0-9._-]{0,127}$` (wildcards forbidden)
  - `validate_topic_pattern`: exact topic OR `<prefix>.*` (`^[a-z0-9][a-z0-9._-]{0,125}$`); bare `*` and mid-string `*` rejected
  - `validate_correlation_id`: optional `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`
  - `validate_utc_timestamp`: explicit UTC (`Z` or `+00:00`), strict ISO-8601 date/time validation
- `EventEnvelope`: immutable validated envelope with finite-JSON check (no NaN/Infinity), max depth check (object root at depth 1), UTF-8 byte length <= `max_event_bytes`, and pre-computed `serialized_bytes`.
- `SlowConsumerPolicy`: `DisconnectSlowConsumer` (default) | `DropOldest`.

### 2.2 `G07` — Brokers & Durable Store (`broker.rs`, `durable.rs`)
- **`EventTopicAuthorizerPort`** trait + fail-closed scope authorization (`_is_subscription_authorized` parity):
  - Exact topic `<t>`: requires `events:subscribe`, `events:admin`, or `events:subscribe:<t>` (or `notifications:subscribe:tenant` for `notifications.r.<token>`).
  - Wildcard `<prefix>.*`: denied for bare `events:subscribe`; requires `events:subscribe:wildcard`, `events:admin`, prefix-scoped `events:subscribe:<scope_prefix>.wildcard`, or `notifications:subscribe:tenant` for `notifications.r.*`.
- **`InMemoryEventBroker`** implementing `EventBrokerPort`:
  - Strict tenant isolation via `VerifiedPrincipalContext::tenant_id()`.
  - Single multiplexed bounded outbound queue per connection (`max_queued_events_per_connection`, `max_queued_bytes_per_connection`, `global_queued_bytes_budget`).
  - Conservation invariant: `global_queued_bytes == sum(conn.queued_bytes)` and `global_queued_events == sum(conn.queue.len())` at all times; closing a connection or dropping its subscription releases 100% of queued bytes and evicts empty tenant sets immediately (zero empty-tenant map retention).
  - Slow-consumer enforcement: `DisconnectSlowConsumer` marks connection closed and frees its bytes; `DropOldest` evicts oldest envelopes until budget fits (or drops current if single envelope exceeds per-connection/global cap).
  - Startup/shutdown lifecycle (`EventsModuleClosedError` when stopped/unstarted).
- **`InMemoryDurableEventStore`** implementing `DurableEventStorePort`:
  - Tenant+topic scoped append-only streams with bounded `max_stream_len` retention trimming (`StreamId` monotonic `<ms>-<seq>`).
  - Idempotent producer deduplication window (`idempotency_key` bounded LRU/FIFO per `(tenant_id, topic)` returning existing `StreamId` on duplicate).
  - Consumer groups (`create_group`, `read_group`, `ack`, `pending_summary`, `reclaim_pending` with `min_idle_ms` and `max_delivery_attempts` -> bounded `DeadLetterRecord` quarantine).
  - Cursor-based `replay(tenant_id, topic, from_id, limit)` returning explicit `ReplayOutcome::Events { records, next_cursor }` or `ReplayOutcome::GapDetected { earliest_retained_id }` when the requested cursor fell behind retention.

### 2.3 `G08` — Realtime Recovery (`recovery.rs`)
- Deterministic, clock-injected realtime session recovery state machine (no wall-clock flakes!):
  - **Heartbeat monitor:** tracks last inbound/outbound activity and pong deadline; transitions `Healthy -> HeartbeatMissed -> ReconnectRequired`.
  - **Jittered exponential backoff:** deterministic seedable PRNG (splitmix64, zero external crates) with `initial_backoff_ms`, `max_backoff_ms`, `max_attempts` cap.
  - **Resubscribe & Cursor/Gap Recovery:** tracks active `(topic_pattern, last_cursor)` per connection; on reconnect, replays missed events from `DurableEventStorePort::replay()` if cursor is within retention, or emits an explicit `RecoveryAction::ResyncRequired { topic, requested_cursor, earliest_available_cursor }` signal (never silently skips gaps).

### 2.4 `G10` — Notifications (`notifications.rs`)
Exact parity with `src/kaiwen_gateway/modules/notifications/{domain,auth,preferences}.py` and `ADR-0007`:
- `NOTIFICATIONS_SCHEMA_VERSION = "notifications.v1"`
- `DEFAULT_MAX_NOTIFICATION_BYTES = 49_152` (48 KiB), `DEFAULT_MAX_JSON_DEPTH = 15`.
- `RECIPIENT_TOPIC_PREFIX = "notifications.r."`, `RECIPIENT_TOPIC_HASH_HEX_LENGTH = 24`.
- **`derive_recipient_topic(tenant_id, recipient_id)`**:
  - Canonical input: `"{tenant_bytes.len()}:{tenant_bytes}:{recipient_bytes.len()}:{recipient_bytes}"` -> `SHA-256` lowercase hex `[..24]` -> `notifications.r.<24-hex>`.
  - Verified byte-for-byte against all 3 golden vectors in `tests/fixtures/gw0_golden_v1.json`:
    1. `("tenant-alpha", "user-001")` -> `"notifications.r.2b5778733f9e0044e37b1cc8"`
    2. `("tenant-beta",  "user-001")` -> `"notifications.r.cfb35aa46eb021ab7d470c85"`
    3. `("tenant-alpha", "user-002")` -> `"notifications.r.4433607b34db90e39462801d"`
- **Mandatory fail-closed `NotificationsTopicAuthorizer` & `ChainedNotificationsTopicAuthorizer`**:
  - Rejects `*`, `notifications.*`, `notifications.r.*` for non-admin principals.
  - Rejects cross-recipient `notifications.r.<other>` even when principal holds `events:subscribe` or `events:subscribe:wildcard`.
  - Permits self-subscription only when `topic == derive_recipient_topic(ctx.tenant_id, ctx.principal_id)` AND principal holds an explicit self-subscribe scope.
  - Additional host authorizer in `ChainedNotificationsTopicAuthorizer` can only further restrict, never bypass mandatory isolation.
- **Preferences & Quiet Hours (`NotificationPreference`, `evaluate_notification_preference`)**:
  - Authoritative promotional categories always override producer `is_promotional=false`.
  - Missing preference (`None`) allows only non-promotional `in_app` notifications.
  - Optional UTC quiet-hours window (`QuietHours { start_minute_utc, end_minute_utc }`) suppresses non-`Urgent` notifications during quiet hours (`Urgent` bypasses quiet hours).
- **6-Stage Notification Lifecycle (`NotificationStatus`)**:
  - `Created -> DurableAccepted -> PublishedLive -> DispatchedToBroker -> ClientAcknowledged` (+ `Expired`, `FilteredByPreference`, `DeadLettered`).
  - Honest receipt invariant: broker dispatch NEVER advances status to `ClientAcknowledged`.
- **Gateway-side Agent Event Bridge (`AgentEventBridge`)**:
  - Maps validated Gateway Agent lifecycle events (`agent.task.completed`, `agent.approval.requested`, `agent.run.failed`) into tenant-scoped `NotificationEnvelope`s without duplicating Agent execution/planning logic (`ADR-0007` boundary).

---

## 3. Qualification & Verification Plan (`WP-70`–`WP-76`)

1. **Golden Fixture Replay (`tests/gw3_golden_and_security.rs`):** Replay `tests/fixtures/gw0_golden_v1.json` directly against `crates/kaiwen-events` (recipient topic SHA-256 vectors, protected notification wildcards, frame byte/depth limits, invalid identities).
2. **Security & Negative Tests:** Cross-tenant publish/subscribe isolation, cross-recipient bypass attempts with permissive chained authorizer, wildcard smuggling (`*`, `notifications.*`, `notifications.r.*`), oversized frames, deep JSON (>16 / >15), NaN/Infinity rejection, false `ClientAcknowledged` rejection.
3. **100,000-Operation Deterministic State-Machine Oracle:** Multi-seed randomized `subscribe`, `publish`, `receive`, `unsubscribe`, `close_connection`, `append`, `read_group`, `ack`, `reclaim_pending`, `dlq`, `replay` verifying byte conservation (`global_queued_bytes == sum`), zero empty-tenant retention, and zero lost/corrupted durable records.
4. **1,800s Continuous Stateful GW3 Endurance (`WP-71`):** Multi-tenant high-churn broker + durable store + notification dispatch + recovery soak verifying flat RSS/Private memory, zero leaked bytes/channels/pending entries, and `0` unexpected failures.
5. **Independent Adversarial Review (`WP-75`) & 10/10 CI Verification (`WP-76`).**

---

## 4. Verified Qualification Evidence (`GW3.1` Local Substrate)

- **Zero New External Crates:** `Cargo.lock` adds only workspace member `kaiwen-events` referencing already-locked `kaiwen-core`, `serde`, `serde_json`, `sha2` (`0.11.3`). `#![forbid(unsafe_code)]` enforced.
- **Golden Fixture & Security Regression Suite (`tests/gw3_golden_and_security.rs`):** `6/6` PASS — replays all 3 SHA-256 `derive_recipient_topic()` golden vectors and protected wildcards from `tests/fixtures/gw0_golden_v1.json`, plus WP-75 P1/P2 regressions (same-tenant cross-principal `connection_id` reuse denial, independent global byte-budget enforcement preserving healthy cross-tenant subscribers, strict Gregorian calendar timestamp parsing, `expires_at > created_at`, `current_minute_utc < 1440`, `idempotency_key <= 128 B`).
- **100,000-Operation 5-Seed State-Machine Oracle (`tests/gw3_state_machine_oracle.rs`):** PASS (`1.35s`), exact byte conservation and `0` residual connections/subscriptions/tenants/bytes.
- **Continuous 1,800s Stateful Endurance (`WP-71`):** Frozen binary `gw3_endurance` (SHA-256 `1B71A763998A805475A5D21F0FD46D4CC4E9F0F0713B9AB5D90EB4B67B5ABB58`), `1,800.0s` (`60` samples), **`64,582,774` expected successes + `64,453,867` expected rejections (`129,036,641` total ops, `71,687 ops/s`)**, **`0` unexpected failures**, `0` residual connections/tenants/bytes/pending, `clean_shutdown: true`, flat OS footprint (`5.92 -> 6.07 MB` WS, `1.89 -> 2.00 MB` Private, `1` thread, `57` handles across 30 samples), `pass: true`.
- **Independent Adversarial Review (`WP-75`):** Initial review identified 2 P1 + 4 P2 findings; all remediated with regression tests; fresh independent re-review returned **`APPROVE`** (`0` P0, `0` P1, `0` P2).
- **Honest Scope Boundary:** `GW3.1` delivers the complete local `G06`/`G07`/`G08`/`G10` Rust substrate (`InMemoryEventBroker`, `InMemoryDurableEventStore`, `RealtimeRecoverySession`, `NotificationsTopicAuthorizer`, `AgentEventBridge`). Optional distributed Redis Pub/Sub & Streams adapters (`GW3.2`) remain deferred behind a future D10 dependency review; pure Python `kaiwen-gateway==0.1.0b2` remains the authoritative default runtime.

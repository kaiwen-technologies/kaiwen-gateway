# KAIWEN GATEWAY — GW2.4 Deferred Core Failure-Accounting Decision Packet (`Failed` + `ConfirmedClean`)

> **Status:** `DECISION PACKET — READ-ONLY (NO CORE REDESIGN IMPLEMENTED)`  
> **Scope:** Bounded source audit and ADR design alternatives for `ConnectionState::Failed` + `TerminationConfirmation::ConfirmedClean` retention in `crates/kaiwen-core`. Existing `GW1.3-B2` and `GW2.2-D R2` runtime behavior is preserved **untouched**.  
> **Audited Commit Baseline:** `b438c34afed406f4c95aa702fd711e7b652316ea` (`main`)

---

## 1. Exact Production Paths Producing `Failed` + `ConfirmedClean`

All supervisor terminal outcomes are classified in `classify_terminal_outcome` (`crates/kaiwen-core/src/supervisor.rs:1899-1940`), invoked from `SupervisorInner::execute_teardown` (`supervisor.rs:971-977`). `resources_confirmed_clean` (`supervisor.rs:970`) is `true` iff `guard.resources_confirmed_clean()` (`supervisor.rs:518-523`: `outstanding_workers == 0 && cleanup_phase == Completed && outstanding_cleanups == 0 && unresolved_cleanups == 0`) AND `lease_confirmed_released` (`Released | NoneAcquired`, `supervisor.rs:956-959`) AND `!lease_failed` (`supervisor.rs:960-964`).

When `resources_confirmed_clean == true`, **four Core branches** (`supervisor.rs:1907-1925`) produce `(ConnectionState::Failed, _, TerminationConfirmation::ConfirmedClean)`, including **three live `crates/kaiwen-transport/src/ws.rs` production paths**:

1. **`cleanup_failed == true` -> `(Failed, CleanupFailed, ConfirmedClean)` (`supervisor.rs:1908-1909`):**
   - **Core path:** A registered LIFO cleanup callback returns `CleanupOutcome::FailedButResourceVerified` (`supervisor.rs:1033-1035`), setting `cleanup_failed = true` without incrementing `guard.unresolved_cleanups`.
   - *(Transport note: `ws.rs:931-943` returns only `ConfirmedClean` or `FailedResourceUnresolved`, so this branch is triggered by Core API callers registering custom cleanup callbacks.)*
2. **`timed_out == true` -> `(Failed, Timeout, ConfirmedClean)` (`supervisor.rs:1910-1911`):**
   - **Core race path:** `workers_timed_out` becomes `true` when `cleanup_timeout` elapses with `outstanding_workers > 0` (`supervisor.rs:915`), and then the late worker completes (`record_worker_exit` decrements `outstanding_workers` to `0`, `supervisor.rs:701-716`) during `run_lifo_cleanups` before Step 4/6 checks `resources_confirmed_clean()` (`supervisor.rs:922-970`). All cleanups succeed and the lease releases cleanly, yet `timed_out == true` classifies the outcome as `(Failed, Timeout, ConfirmedClean)`.
3. **`failed_workers > 0` -> `(Failed, WorkerFailed, ConfirmedClean)` (`supervisor.rs:1912-1913`):**
   - **Core trigger:** Any `WorkerGuard::finish(WorkerExitStatus::Failed | Panicked)` (`supervisor.rs:1290-1293`) or un-finished `WorkerGuard::drop` (`supervisor.rs:1296-1307`) increments `guard.failed_workers` (`supervisor.rs:716-718`) while decrementing `outstanding_workers` to `0`.
   - **Live Transport Path A — Upgrade timeout with confirmed socket drop (`ws.rs:1188-1206`):** `UpgradeOutcome::TimedOut` (`ws.rs:1256`) triggers `conn_abort.trigger()`, `socket_tracker.wait_dropped_timeout(...)` returns `true`, returning `(WorkerExitStatus::Failed, TerminalReason::Timeout)` (`ws.rs:1203-1204`). `worker_guard.finish(WorkerExitStatus::Failed)` (`ws.rs:1215`) sets `failed_workers = 1`; cleanup sees `tracker.is_dropped() == true` (`ws.rs:933`) and releases `ActiveCallReservation` (`CleanupOutcome::ConfirmedClean`, `ws.rs:940`). *(Because `has_failed_workers` precedes `requested_reason` in `classify_terminal_outcome`, this produces `(Failed, WorkerFailed, ConfirmedClean)`.)*
   - **Live Transport Path B — Session task abort/panic after socket drop (`ws.rs:1082-1117`):** Dropping `run_supervised_ws_session` / `WsSessionArgs` drops `worker_guard` (`Failed | Panicked`), then `SessionCleanupGuard::drop` dispatches `supervisor.close(TerminalReason::WorkerFailed)` (`ws.rs:1115`). If `socket_tracker.is_dropped() == true`, cleanup returns `ConfirmedClean` -> `(Failed, WorkerFailed, ConfirmedClean)`.
   - **Live Transport Path C — Post-`drop(ws)` / `wait_dropped_timeout` race (`ws.rs:1185, 1210`):** If `TrackedTcpStream` finishes dropping before the blocking cleanup callback checks `tracker_for_cleanup.is_dropped()` (`ws.rs:933`), cleanup returns `ConfirmedClean` -> `(Failed, WorkerFailed, ConfirmedClean)`.
4. **`requested_reason` in `{WorkerFailed, StartupFailed, Timeout, CleanupFailed}` -> `(Failed, requested_reason, ConfirmedClean)` (`supervisor.rs:1914-1922`):**
   - **Core trigger:** Calling `supervisor.close(reason)` with one of those 4 failure reasons when `failed_workers == 0` and all resources/leases release cleanly.
   - **Live Transport Paths — Pre-101 rollback (`ws.rs:945-955`, `ws.rs:981-987`):** Cleanup registration failure or defensive zero-worker-guards rollback calls `rollback_supervisor_checked(coordinator, &supervisor, TerminalReason::StartupFailed)` -> `supervisor.close(TerminalReason::StartupFailed)` -> `(Failed, StartupFailed, ConfirmedClean)`. `retire_closed_connection` (`ws.rs:1010`) returns `Ok(false)` because `is_cleanly_closed_and_released()` requires `ConnectionState::Closed`.

---

## 2. Operational Retention Behavior & Unbounded Growth Hazard

There is **zero operational cap or eviction path** for retained `Failed/ConfirmedClean` entries in `DrainCoordinatorState.supervisors: HashMap<ConnectionId, ManagedEntry>` (`crates/kaiwen-core/src/draining.rs:394-403`):
- All three retirement/pruning paths gate removal strictly on `is_cleanly_closed_and_released()` (`draining.rs:321-332`), which requires `outcome.state() == ConnectionState::Closed` (`draining.rs:328`):
  1. `retire_if_matching` (`retire_closed_connection` / `retire_closed_principal_connection`, `draining.rs:1011-1027`): returns `Ok(false)`.
  2. `prune_closed_connections` (`draining.rs:1064-1096`): records terminal telemetry once (`1080-1088`), but does not remove the entry (`1090`).
  3. `prune_if_cleanly_closed` (`draining.rs:1111-1135`): does not remove a `Failed/ConfirmedClean` entry.
- **Operational Impact:** Even though `L2` capacity leases and `ActiveCallReservation`s are released immediately, `guard.supervisors` grows **unboundedly (`O(lifetime Failed/ConfirmedClean)`)** until `drain()` or process restart.

---

## 3. Exact Interaction Across Core & Transport Surfaces

| Surface | Exact Source Location | Exact Behavior When `Failed/ConfirmedClean` Entries Are Retained |
| :--- | :--- | :--- |
| **`is_live_unresolved()`** | `draining.rs:356-380` | Returns **`true`** in ALL drain states (`Accepting`, `Draining`, `Stopped`). Lines `362-366` check `(!acc.external_isolation_confirmed && (outcome.state() != ConnectionState::Closed \|\| ...))`. Because `guard.lease` is already `None`, `request_external_isolation_handoff` returns `Ok(false)` (`supervisor.rs:1126-1129`), so `is_live_unresolved` is **permanently `true`**. |
| **`telemetry_snapshot().unresolved_connections`** | `draining.rs:1648-1651, 1667` (`703-720`) | Counts every retained `Failed/ConfirmedClean` supervisor in `unresolved_connections` and `managed_supervisors`, alongside `failed_total`, `confirmed_clean_total`, and `terminal_outcomes`. |
| **`readiness()`** | `draining.rs:1682-1706` | **Unaffected** (returns `ReadinessStatus::Ready` while `Accepting` and `available_capacity > 0`). Because `Failed/ConfirmedClean` already released its `L2` lease, it does **not** degrade `readiness()` or HTTP `/ready`. |
| **`DrainReport`** | `draining.rs:1340-1399` | Every retained `Failed/ConfirmedClean` entry is snapshotted into `initial_supervisors` (`1173-1177`) and increments `initial_connections`, `failed_outcomes`, AND `unresolved_connections` (preserving `initial_connections == graceful_completions + force_closed + unresolved_connections`). |
| **`ShutdownOutcome::Unresolved`** | `crates/kaiwen-transport/src/server.rs:693-710` | `finalize_shutdown_with_runner` requires `report.unresolved_connections == 0 && report.active_leases_remaining == 0 && transport_clean` for `ShutdownOutcome::Clean`. Any single historical `Failed/ConfirmedClean` entry forces **`ShutdownOutcome::Unresolved`** -> **`exit_code() == 1`** (`server.rs:254-259`), even if all physical resources were cleanly released hours earlier. |

---

## 4. Bounded Historical-Failure Accounting Alternatives (For Future ADR)

> **Non-Negotiable Invariant:** No alternative may silently hide historical failures or silently flip `ShutdownOutcome::Unresolved` to `Clean` without an explicit maintainer ADR defining whether `ShutdownOutcome::Clean` means *"zero physically unresolved obligations at drain"* vs *"zero lifetime failures"*.

### Option 1 — Cumulative Counters (`failed_reconciled_retired_total: u64` + `TerminalOutcomeBreakdown [u64; 63]`)
- **Design:** Retire `Failed/ConfirmedClean` + verified-lease-released supervisors from `guard.supervisors` while `Accepting`, recording terminal telemetry once into `TerminalOutcomeBreakdown` and incrementing `failed_reconciled_retired_total: u64`. Expose `failed_reconciled_before_drain: u64` on `DrainReport` and `CoreTelemetrySnapshot`.
- **Pros:** Strict `O(1)` memory regardless of lifetime failure rate; zero heap allocation; reuses bounded-cardinality `G17` breakdown; exact conservation law (`retired_closed + retired_failed_reconciled + initial_connections == lifetime_admissions`).
- **Cons:** Loses per-`ConnectionId` forensic history for retired failures.
- **Migration Risk:** Changes `managed_connection_count()`, `current_unresolved_connections()`, `DrainReport.initial_connections`, and `DrainReport.unresolved_connections`; breaks existing `GW1.3-B2` and `GW2.2-D R2` retention tests until updated under an accepted ADR.

### Option 2 — Bounded Ring Summary (`VecDeque<HistoricalFailureRecord>` Capped at `MAX_HISTORICAL_FAILURE_SUMMARIES`) + Overflow Counter
- **Design:** Retire the heavy `Arc<ConnectionSupervisor>` on `Failed/ConfirmedClean` + lease release, pushing a compact secret-safe summary (`TerminalReason`, monotonic sequence, `ConnectionKind` — no raw untrusted claims or high-cardinality IDs in metrics) into a fixed-capacity ring (e.g., 256 entries) plus cumulative `failed_reconciled_total` and `dropped_failure_summaries_total`.
- **Pros:** Strict `O(1)` bounded memory while preserving recent diagnostic/forensic visibility for operators.
- **Cons:** Adds `recent_reconciled_failures()` API surface under `L1`; must strictly enforce `G17` secret/cardinality hygiene.
- **Migration Risk:** Same `DrainReport` / `is_live_unresolved()` / `ShutdownOutcome` contract migration surface as Option 1.

### Option 3 — Separate Unresolved Ownership Inventory (`live_supervisors` vs `physically_unresolved_supervisors` + Option 1/2 Counters)
- **Design:** Split `guard.supervisors` into (a) `live_supervisors` and (b) `physically_unresolved_supervisors` (entries with `lease_active || outstanding_workers > 0 || outstanding_cleanups > 0 || unresolved_cleanups > 0 || confirmation != ConfirmedClean`). Reconciled `Failed/ConfirmedClean` entries move out of both maps into Option 1/2 counters.
- **Pros:** Structurally enforces `live_supervisors.len() + physically_unresolved_supervisors.len() <= max_concurrent_connections` at all times (since physically unresolved entries hold their `L2` lease or quarantine slot); eliminates `O(N)` scans over historical failures during `telemetry_snapshot()` and `execute_drain()`; cleanly distinguishes *physical resource leak* from *historical operational failure*.
- **Cons:** Largest internal refactor of `draining.rs`; must preserve strict `L1 -> L2 -> L3` lock ordering across map transitions (e.g., late worker exit converting a physically unresolved entry to reconciled).
- **Migration Risk:** Highest concurrency regression surface; requires re-verifying all `GW1.3-B2` and `GW2.2-D R2` barrier tests.

### Option 4 — Generation-Aware Policy-Gated Retirement (`FailureRetentionPolicy::RetainUntilDrain` Default vs `RetireToCounters`)
- **Design:** Tag each `ManagedEntry` with `LeaseReservationId` (or monotonic `entry_seq`) and allow retiring `Failed/ConfirmedClean` entries only when `(Arc::ptr_eq, reservation_id)` match AND an explicit `FailureRetentionPolicy::RetireToCounters` is configured.
- **Pros:** Zero breaking change to default `GW1.3-B2` behavior (`RetainUntilDrain` remains default until ADR flips it); prevents `ConnectionId` reuse collisions; enables incremental validation.
- **Cons:** Doubles test matrix; unbounded growth persists under default policy until flipped; `ShutdownOutcome` semantics must still be explicitly defined under `RetireToCounters`.

---

## 5. Recommended ADR Direction (Deferred to Future GW3/GW8 ADR)

Combine **Option 3 + Option 1 (or Option 2)** behind an explicit maintainer ADR that:
1. Bounds in-memory supervisor maps strictly to `max_concurrent_connections` (physically live + physically unresolved obligations only).
2. Preserves full visibility of reconciled failures via `failed_reconciled_before_drain: u64` + `TerminalOutcomeBreakdown`.
3. Explicitly defines `ShutdownOutcome` classification (e.g., either `Clean` requires `unresolved_physical == 0 && failed_reconciled_before_drain == 0`, or introduces an explicit `ShutdownOutcome::CleanWithHistoricalFailures` variant so `Clean` is never silently redefined).

# GW2.7 Bounded Historical Failure Accounting Report (`ADR-0014` Option A)

> **Date:** 2026-12-28  
> **Baseline:** `main` at `44dee22681e50f5eb6786bbc448ebc4c8a7daf27` (post-PR #114 `GW2.6-R1`, 10/10 CI verified)  
> **Related ADR:** [`docs/decisions/0014-bounded-failed-confirmed-clean-accounting.md`](../decisions/0014-bounded-failed-confirmed-clean-accounting.md)  
> **Authoritative Runtime:** Pure Python `kaiwen-gateway==0.1.0b2` (`backend="python"` default; unchanged)

---

## 1. Problem Resolved

Prior to GW2.7, `ManagedSupervisor::is_cleanly_closed_and_released()` in `crates/kaiwen-core/src/draining.rs` retired only `(ConnectionState::Closed, _, TerminationConfirmation::ConfirmedClean)` entries. Connections that terminated with `(ConnectionState::Failed, _, TerminationConfirmation::ConfirmedClean)`—where all workers, cleanup obligations, and `L2` capacity leases were physically released—remained permanently retained in `DrainCoordinatorState.supervisors`, growing `O(lifetime Failed/ConfirmedClean)` until process drain.

---

## 2. Implemented Architecture (Option A — Compatibility-Preserving Three-Tier Separation)

1. **Tier 1 (Live & Physically Unresolved Ownership):**
   - `DrainCoordinatorState.supervisors` retains active/closing supervisors and physically unresolved supervisors (`lease_active || outstanding_workers > 0 || outstanding_cleanups > 0 || unresolved_cleanups > 0 || confirmation != ConfirmedClean || poisoned`).
   - Physically unresolved entries are **never** retired or compacted.
2. **Tier 2 (Bounded Historical Failure Counters):**
   - `failed_reconciled_retired_total: u64` (`saturating_add(1)`) on `DrainCoordinatorState`, exposed via `InstanceDrainCoordinator::failed_reconciled_retired_count()`, `CoreTelemetrySnapshot.failed_reconciled_retired_total`, and `DrainReport.failed_reconciled_before_drain`.
   - `TerminalOutcomeBreakdown [u64; 63]` continues to record exact-once terminal outcomes per connection.
3. **Tier 3 (Fixed-Capacity Secret-Safe Ring Buffer):**
   - `MAX_HISTORICAL_FAILURE_SUMMARIES = 256` (`VecDeque<HistoricalFailureSummary>`).
   - Stores strictly three finite enum fields (`ConnectionState`, `TerminalReason`, `TerminationConfirmation`) — zero identity labels, raw untrusted claims, tokens, or unbounded strings.
   - Overflow increments `dropped_historical_failure_summaries: u64` (`saturating_add(1)`), exposed via `InstanceDrainCoordinator::dropped_historical_failure_summaries()` and `CoreTelemetrySnapshot.dropped_historical_failure_summaries`.
4. **Backward Compatibility & Explicit Compaction API:**
   - Existing `retire_closed_connection`, `retire_closed_principal_connection`, and `prune_closed_connections` preserve strict `Closed/ConfirmedClean`-only semantics so all existing `GW1.3-B2` and `GW2.2-D R2` contracts remain intact.
   - New additive APIs: `retire_reconciled_connection`, `retire_reconciled_principal_connection`, and `prune_reconciled_connections` compact both `Closed/ConfirmedClean` and `Failed/ConfirmedClean` (physically released, zero unresolved obligations) while `InstanceDrainState::Accepting`.
   - All three live WebSocket retirement sites in `crates/kaiwen-transport/src/ws.rs` now call `retire_reconciled_connection`.
5. **No Silent Redefinition of `ShutdownOutcome::Clean` (Option A):**
   - `crates/kaiwen-transport/src/server.rs` requires `report.failed_reconciled_before_drain == 0` in addition to `report.unresolved_connections == 0 && report.active_leases_remaining == 0 && transport_clean` to publish `ShutdownOutcome::Clean`.
   - Historical reconciled failures therefore never silently masquerade as a zero-failure `Clean` shutdown (`exit_code() == 1`, `ShutdownOutcome::Unresolved` with `unresolved_connections == 0` and `failed_reconciled_before_drain > 0`).

---

## 3. Verified Invariants & Regression Coverage

- `crates/kaiwen-core/tests/gw2_7_bounded_failure_accounting.rs`:
  - 2,000-cycle `Failed/ConfirmedClean` churn: `managed_connection_count() == 0`, `Weak::strong_count() == 0`, `failed_reconciled_retired_count() == 2000`, `historical_failure_summaries().len() == 256`, `dropped_historical_failure_summaries() == 1744`, `available_capacity == max`.
  - Physically unresolved `Failed` entries (unresolved cleanup, active worker, `Unverified` confirmation) are never retired and stay in `managed_connection_count()`.
  - Stale/foreign handle rejection on `ConnectionId` reuse (`Arc::ptr_eq`).
  - Concurrent barrier retirement vs `begin_drain()` conservation law: `retired_closed + failed_reconciled_retired + drain_report.initial_connections == admissions_accepted`.
  - Exact-once idempotence and `ConnectionTerminated` telemetry emission.
  - Readiness independence (`ReadinessStatus::Ready` while `Accepting` and capacity > 0).
  - Principal supervisor compaction and `DrainReport` immutability after `begin_drain()`.
- `crates/kaiwen-transport/src/server.rs::adr0014_reconciled_historical_failure_prevents_silent_clean_shutdown`:
  - Confirms `ShutdownOutcome::Unresolved` (`exit_code() == 1`) with `unresolved_connections == 0`, `active_leases_remaining == 0`, and `failed_reconciled_before_drain == 1`.
- Existing `GW1.3-B2` and `GW2.2-D R2` suites pass unmodified.
- Zero external runtime dependencies added to `kaiwen-core`; `#![forbid(unsafe_code)]` preserved; Python runtime untouched.

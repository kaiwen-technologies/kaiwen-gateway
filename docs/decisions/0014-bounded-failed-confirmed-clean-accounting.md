# ADR-0014: Bounded Historical Accounting for `Failed` / `ConfirmedClean` Supervisors

> **Status:** `Implemented (GW2.7 — Option A Compatibility-Preserving Bounded Compaction)`  
> **Date:** 2026-12-28  
> **Related ADRs:** [`ADR-0011`](./0011-rust-core-substrate-and-workspace.md), [`ADR-0012`](./0012-python-rust-compatibility-and-ffi-migration.md) *(remains Proposed)*  
> **Source Audit:** [`docs/planning/GW2_4_DEFERRED_CORE_FAILURE_ACCOUNTING.md`](../planning/GW2_4_DEFERRED_CORE_FAILURE_ACCOUNTING.md)  
> **Implementation Report:** [`docs/planning/GW2_7_BOUNDED_FAILURE_ACCOUNTING_REPORT.md`](../planning/GW2_7_BOUNDED_FAILURE_ACCOUNTING_REPORT.md)

---

## 1. Context & Verified Reproduction

In `crates/kaiwen-core/src/draining.rs`, `ManagedSupervisor::is_cleanly_closed_and_released()` (`draining.rs:321–332`) strictly requires `outcome.state() == ConnectionState::Closed`. All three retirement/pruning paths (`retire_if_matching`, `prune_closed_connections`, `prune_if_cleanly_closed`) gate removal on this predicate.

Consequently, connections that terminate with **`(ConnectionState::Failed, _, TerminationConfirmation::ConfirmedClean)`** — where all workers, cleanups, `L2` capacity leases, and `ActiveCallReservation`s are physically released — remain permanently retained inside `DrainCoordinatorState.supervisors: HashMap<ConnectionId, ManagedEntry>` until `drain()` / process exit.

### Verified Existing Reproduction
- **Test:** `crates/kaiwen-core/tests/gw2_2d_r2_supervisor_retirement.rs::r2_repeated_failed_but_resource_verified_retains_entries_per_core_contract_while_releasing_leases` (lines `410–482`) and `r2_unresolved_failed_and_active_supervisors_never_retired_and_isolation_preserved` (lines `274–335`).
- **Measured Behavior:** Across 25 `FailedButResourceVerified` + 25 clean connections:
  - Physical capacity is immediately recovered (`active_connections == 0`, `quarantined_connections == 0`).
  - All 25 clean connections retire in `O(1)` (`retired_connection_count() == 25`).
  - All 25 `Failed/ConfirmedClean` entries remain retained (`managed_connection_count() == 25`, `telemetry_snapshot().unresolved_connections == 25`), grow proportionally `O(lifetime Failed/ConfirmedClean)` with zero operational cap, leave `readiness()` unaffected (`Ready`), and force `DrainReport { initial_connections: 25, failed_outcomes: 25, unresolved_connections: 25 }` -> `ShutdownOutcome::Unresolved` (`exit_code() == 1` in `crates/kaiwen-transport/src/server.rs:693–710`).
- **Live Production Paths Producing `Failed/ConfirmedClean`:** All 4 Core branches (`supervisor.rs:1907–1925`), including 3 live `crates/kaiwen-transport/src/ws.rs` paths (upgrade timeout with confirmed socket drop, session task abort/panic post-socket-drop, and pre-101 `StartupFailed` rollback).

---

## 2. Proposed Architecture: Three-Tier Ownership Separation

Separate three distinct operational concerns structurally:

1. **Live Physical Resource Ownership (`live_supervisors`):** Active/closing connections holding live leases or workers (`len <= max_concurrent_connections`).
2. **Physically Unresolved Recovery Obligations (`physically_unresolved_supervisors`):** Entries with `lease_active || outstanding_workers > 0 || outstanding_cleanups > 0 || unresolved_cleanups > 0 || confirmation != ConfirmedClean || poisoned` (bounded by `max_concurrent_connections` because unresolved obligations hold `L2` leases or quarantine slots). **NEVER retired by this ADR.**
3. **Bounded Historical Operational Failure Accounting:** Reconciled `Failed/ConfirmedClean` entries (verified zero workers, zero cleanups, `ConfirmedClean`, `LeaseReleaseState::Released`, `!lease_active`) retire from in-memory supervisor maps into bounded `O(1)` counters:
   - `failed_reconciled_retired_total: u64` (`saturating_add(1)`)
   - Existing bounded-cardinality `TerminalOutcomeBreakdown [u64; 63]` (`G17`)
   - Optional fixed-capacity secret-safe ring buffer (`VecDeque<HistoricalFailureRecord>`, e.g. 256 entries, zero raw untrusted claims or high-cardinality metric labels) + `dropped_failure_summaries_total: u64`.
   - Surfaced on `DrainReport` as additive `failed_reconciled_before_drain: u64`.

---

## 3. Proposed Mandatory Invariants

1. **Strict Memory Bound:** `live_supervisors.len() + physically_unresolved_supervisors.len() <= max_concurrent_connections` at all times.
2. **Exact Conservation Law:**
   - Lifetime: `retired_closed_total + failed_reconciled_retired_total + drain_report.initial_connections == admissions_accepted` (all counters standardized on `saturating_add(1)`).
   - Drain cohort (unchanged): `report.initial_connections == report.graceful_completions + report.force_closed + report.unresolved_connections`.
3. **Exact-Once Idempotence & Generation Safety:** Retirement requires `Arc::ptr_eq` + reservation identity; double-retire returns `Ok(false)` with zero duplicate `ConnectionTerminated` telemetry or counter increments.
4. **Concurrent Retirement vs `begin_drain()` Linearization:** Both acquire `L1`; once `Accepting -> Draining` occurs, retirement returns `Ok(false)` so the drain cohort is immutable. Telemetry emission runs strictly after releasing `L1`.
5. **Readiness Independence:** `readiness()` continues to reflect `drain_state` and `available_capacity` (`ReadinessStatus::Ready` while `Accepting` and capacity > 0).
6. **No Silent Redefinition of `ShutdownOutcome::Clean` (Maintainer Decision Required):**
   - **Option A (Strict Zero-Failure `Clean`):** `Clean` requires `unresolved_connections == 0 && failed_reconciled_before_drain == 0 && active_leases_remaining == 0 && transport_clean`.
   - **Option B (Explicit 3-Way Taxonomy — Recommended):** Introduce `ShutdownOutcome::CleanWithHistoricalFailures { report, http_teardown }` distinct from `Clean` (`0` physical unresolved AND `0` historical reconciled failures) and `Unresolved` (physical leaks / active leases / dirty transport), with an explicit maintainer-approved `exit_code()` policy.
   - **Option C (Policy-Gated Opt-In):** Default `FailureRetentionPolicy::RetainUntilDrain` preserving `GW1.3-B2` behavior until explicitly opted into `RetireReconciledToCounters`.

---

## 4. Red-First Regression Plan (Required Before Any Implementation)

1. **10,000-Cycle `Failed/ConfirmedClean` Churn Across All 4 Core Branches:** `managed_connection_count() == 0`, `Weak::strong_count() == 0`, `failed_reconciled_retired_total == 10_000`, `available_capacity == max`.
2. **Physically Unresolved Never Retired:** `Failed/Unverified`, active lease, non-zero `outstanding_workers`, non-zero `unresolved_cleanups`, and externally isolated-but-unverified entries all return `Ok(false)` and stay retained.
3. **Exact-Once Idempotence & Telemetry:** Double-retire, `retire` + `prune`, and `retire` + `drain` emit `ConnectionTerminated` and increment counters strictly once.
4. **Stale/Foreign Handle Rejection on Reused `ConnectionId`:** Stale gen-1 handle cannot retire gen-2 supervisor; foreign coordinator rejected.
5. **Concurrent Retirement vs `begin_drain()` Barrier Stress:** Exact conservation law across `N` concurrent threads racing `admit -> fail(ConfirmedClean) -> retire` against `begin_drain()`.
6. **Readiness Independence & `ShutdownOutcome` Contract Test:** Verify `readiness()` and exact ADR-chosen `ShutdownOutcome` + `exit_code()` for `failed_reconciled_before_drain > 0` vs `unresolved_connections > 0`.
7. **Counter Saturation & Lock Poisoning Fail-Closed:** `saturating_add` near `u64::MAX` never panics; poisoned `L1`/`L2` returns typed error without fabricating `DrainReport`.

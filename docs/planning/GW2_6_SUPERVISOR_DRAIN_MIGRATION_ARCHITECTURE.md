# KAIWEN GATEWAY — WP-19 Staged `ConnectionSupervisor` & `InstanceDrainCoordinator` Migration Architecture

> **Status:** `DECISION PACKET — READ-ONLY (NO SUPERVISOR OR DRAIN FFI IMPLEMENTED)`  
> **Scope:** Staged integration architecture, ownership invariants, GIL/lock/cancellation/`Py_FinalizeEx` hazard analysis, and red-first regression inventory for future native `ConnectionSupervisor` and `InstanceDrainCoordinator` FFI migration.  
> **Prerequisites:** `GW2.5` Experimental `AdmissionController` (`PR #113` merged at `2866678`), `GW2.6` Experimental `ModuleRegistry` (`Draft`), and explicit maintainer `ADR-0012` stateful amendment.

---

## 1. Why `ConnectionSupervisor` and `InstanceDrainCoordinator` MUST Be Coordinated (`Gate E`)

- **Rust Core Ownership (`crates/kaiwen-core/src/draining.rs:565–586`, `Gate E`):** `InstanceDrainCoordinator::with_controller` consumes `AdmissionController` **by value**, rejects any non-empty or quarantined controller, and never exposes raw `acquire()` handles afterward. All managed supervisors are created internally via `admit_connection` / `admit_principal_connection` with `Gate G` `draining_flag` worker-startup fencing.
- **Python Structural Mismatch (`src/kaiwen_gateway/core/draining.py:216–243`):** Python `InstanceDrainCoordinator` borrows an external `AdmissionController` by reference.
- **Architectural Rule:** Exposing `ConnectionSupervisor` independently of `InstanceDrainCoordinator` would break `Gate E` (`L1 -> L2` admission/drain linearization and `Gate G` worker-startup fencing) or force cross-backend mixing. Therefore, `ConnectionSupervisor` and `InstanceDrainCoordinator` **must be migrated as a single unified native lifecycle+drain subsystem**.

---

## 2. Concrete Staged Integration Sequence

| Stage | Bounded Scope | Prerequisite Gate | Default / Rollback |
| :--- | :--- | :--- | :--- |
| **Stage 0 (Merged)** | Stateless validators (`GW2.3`) | Complete | `backend="python"` default |
| **Stage 1 (Merged / Draft)** | Isolated `AdmissionController` (`PR #113`) & descriptor-only `ModuleRegistry` (`WP-14`–`17`) | Complete / Draft | `backend="python"` default |
| **Stage 2 (Proposed Next Stateful Subsystem — Callback-Free)** | Unified native `InstanceDrainCoordinator` owning `AdmissionController` by value (`Gate E`), returning native `ConnectionSupervisor`, `PrincipalConnectionSupervisor`, `WorkerGuard`, `CancellationToken`, and `PendingDrain`. **Python `asyncio.Task` workers and async cleanup coroutines remain orchestrated in the Python facade**, while Rust owns the authoritative state machine, `L1 -> L2 -> L3` linearization, `Gate G` `draining_flag`, `DrainReport`, and `readiness()`. **Zero `Py<PyAny>` stored in Rust.** | Stage 1 accepted; explicit `ADR-0012` amendment resolving timeout capacity-release (`lifecycle.py:23–29`) vs quarantine (`supervisor.rs:19–34`); all 10 red-first tests passing | `backend="python"` default; explicit opt-in `backend="native"` |
| **Stage 3 (Deferred — Only If Justified)** | Rust-invoked Python `TelemetrySink`, cleanup callbacks, or `ConnectionHook` adapters (requires `clear()`/`close()` pre-finalization hooks + `atexit` teardown + `PyErr` capture/clearing). | Stage 2 green + 100% `Py_FinalizeEx` subprocess callback stress | Opt-in only |

---

## 3. Proposed Stage 2 API Boundary & Ownership Invariants

- **Handle Mechanism:** `#[pyclass(frozen)]` wrappers around `Mutex<Option<Arc<T>>>` + monotonic `coordinator_id` / `LeaseReservationId`:
  - `NativeDrainCoordinator`: constructed via `from_config(...)` or `from_empty_controller(native_ctrl, ...)` (atomically `Option::take()`ing the standalone `NativeAdmissionController` so `Gate E` exclusive ownership is preserved). Exposes `admit_connection`, `admit_principal_connection`, `start_workers_for_call`, `retire_closed_connection`, `begin_drain`, `state`, `readiness`, `admission_snapshot`, `telemetry_snapshot`, `close`.
  - `NativeConnectionSupervisor` / `NativePrincipalConnectionSupervisor`: exposes `request_cancellation`, `is_cancelled`, `close(reason)` (executed off the `asyncio` event loop via `asyncio.to_thread` + `py.detach`), `wait_closed_timeout(timeout)`, `outcome`, `accounting`, `close_handle`. **Security authority:** never expose `ExternalIsolationDecision::approve` or raw string boundaries to untrusted Python callers.
  - `NativeWorkerGuard`: `Mutex<Option<WorkerGuard>>`; `finish(status)` consumes `Option::take()`; `Drop` records `Failed` without touching the GIL.
  - `NativePendingDrain`: `begin_drain()` runs synchronously on the event loop (`O(1)` under `L1`, immediately closing admission); `finish()` runs inside `asyncio.shield(asyncio.to_thread(pending.finish))` with `py.detach(...)` so event-loop coroutines continue running and external task cancellation cannot drop `PendingDrain` prematurely.

---

## 4. GIL, Lock Ordering, Cancellation & `Py_FinalizeEx` Hazard Controls

1. **GIL vs `Condvar` Deadlock:** Every blocking/waiting Rust method (`close`, `wait_closed_timeout`, `PendingDrain::finish`, `wait_stopped*`) MUST both release the GIL (`py.detach`) AND run off the `asyncio` event loop (`asyncio.to_thread`).
2. **Strict Lock Hierarchy:** Never acquire the GIL while holding `L1`, `L2`, or `L3`. Never invoke Python callbacks while holding any Rust lock.
3. **`asyncio.Task` Cancellation:** Shield `admit_connection` rollback and `PendingDrain::finish()` via `asyncio.shield(...)`; hold a strong reference to the single-flight drain task with an exception-consuming done-callback.
4. **`Py_FinalizeEx` & `std::thread::scope` (`MAX_DRAIN_CLOSE_LANES = 4`):** Stage 2 stores zero `Py<PyAny>` in Rust; require explicit async `drain()`/`close()` prior to shutdown and guard any `atexit` hook with `Py_IsInitialized()`.
5. **Panic & Lock Poisoning:** Wrap every FFI entry in `run_guarded` (`catch_unwind` -> sanitized `PyRuntimeError`); preserve fail-closed `L1`/`L2`/`L3` poison propagation without fabricating `DrainReport`.

---

## 5. Mandatory Red-First Regression Inventory (Before Any Stage 2 Implementation)

1. **`Gate E` Exclusive Transfer:** Reject non-empty/quarantined/poisoned/already-transferred `NativeAdmissionController`; invalidate standalone handle on transfer.
2. **`Gate G` Worker Startup vs `begin_drain()` Race:** Concurrent `start_workers_for_call` racing `begin_drain()` -> zero unmanaged workers started post-drain; `InstanceDrainingError` raised.
3. **Async Cancellation Shielding (`admit` & `drain`):** Cancelling external caller never leaves orphan leases or drops `PendingDrain`; repeated `drain()` returns identical immutable `DrainReport`.
4. **GIL + Event-Loop Deadlock Watchdog (5s):** Active Python `asyncio` workers keep progressing while `drain()` runs with `grace_period > 0` and force-close lanes active.
5. **Timeout Quarantine Parity:** Non-cooperative worker exceeding `cleanup_timeout` -> `FAILED`/`UnverifiedOrUnresolved`, `quarantined_leases_remaining == 1`, exact cohort partition.
6. **Stale / Foreign / Cross-Backend Rejection:** Python supervisor or foreign coordinator handle fails closed.
7. **Double `close()` / Double `retire()` / `WorkerGuard` Drop Accounting:** Idempotent close/retire; un-finished `WorkerGuard` drop records `Failed` once without touching GIL.
8. **`Py_FinalizeEx` Subprocess Suite:** Clean exit code `0` with active coordinator/supervisors/guards, abandoned `PendingDrain`, and cleanly drained coordinator.
9. **Panic Containment & `L1`/`L2`/`L3` Poisoning:** Sanitized `PyRuntimeError` on panic; poisoned `L2` mid-drain wakes waiters with `AdmissionStatePoisoned` and leaves `report() is None`.
10. **External Isolation Authority Boundary:** Python callers cannot forge `ExternalIsolationBoundary` strings to release quarantined capacity.

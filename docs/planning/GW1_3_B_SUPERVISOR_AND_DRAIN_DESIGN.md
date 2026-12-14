# GW1.3-B Proposed Design: Connection Supervision, Instance Draining & Telemetry

- **Status:** Proposed (GW1.3-A design deliverable; **not yet implemented**; requires separate maintainer authorization before GW1.3-B implementation)
- **Frozen Scope:** `G03` (Admission, quotas, concurrency, backpressure and drain) & `G17` (Observability, health, tracing and metrics)
- **Target Crate:** `crates/kaiwen-core` (`#![forbid(unsafe_code)]`, pure `std` preferred under `D10`)
- **Authoritative Python Baseline:** `src/kaiwen_gateway/core/admission.py`, `src/kaiwen_gateway/core/lifecycle.py`, `src/kaiwen_gateway/core/draining.py`, `src/kaiwen_gateway/core/module_lifecycle.py`

---

## 1. Fundamental Concurrency Reality & Non-Negotiable Constraints

Before implementing any Rust worker supervisor or drain coordinator, the design must account for OS-thread and executor reality:

1. **`std::thread::JoinHandle::join()` has no bounded timeout.** Calling `join()` on a non-cooperative OS thread blocks indefinitely.
2. **Dropping a `JoinHandle` detaches the thread; it does NOT terminate it.** A detached thread continues executing, holding memory, file descriptors, or external sessions.
3. **An `AtomicBool` / `Condvar` cancellation signal only requests cooperative cancellation.** A worker blocked on synchronous I/O, FFI, or a tight loop that ignores the signal will not stop when the flag flips.
4. **Adopting Tokio (or any async executor) later does NOT solve forced termination of blocking operations.** `tokio::task::JoinHandle::abort()` only cancels a future at `.await` yield points; it cannot forcibly terminate blocking syscalls, synchronous CPU loops, or `spawn_blocking` threads. No safe Rust executor automatically provides preemptive termination of arbitrary blocking code.

### Mandatory Invariants Derived from These Constraints

- **Never claim forced termination** of a non-cooperative worker thread or blocking task.
- **Never report a worker as stopped** solely because a wait deadline expired.
- **Never mark a connection `ConnectionState::Closed`** when worker or resource termination could not be established; it MUST transition to `ConnectionState::Failed` with `TerminationConfirmation::UnverifiedOrUnresolved`.
- **Never release capacity for a worker that still owns live resources** unless safe termination (or an explicitly documented external resource-isolation boundary) has been verified.
- **Never silently lose accounting on handle `Drop`:** dropping a supervisor handle while a worker is still live must not release its lease or erase it from unresolved tracking.
- **Never hold admission or drain locks** while executing user callbacks, joining threads, or waiting on external resources.
- **Never advertise synchronous user callbacks as strictly deadline-bounded** when they can block indefinitely.

---

## 2. Detailed GW1.3-B Design (11 Required Dimensions)

### 2.1 Worker Ownership & Cooperative Cancellation

- Each `ConnectionSupervisor` / `PrincipalConnectionSupervisor` owns a `CancellationToken` (`Arc<(Mutex<bool>, Condvar)>` + `Arc<AtomicBool>` fast-path) shared with its supervised workers.
- Workers are spawned via a supervised wrapper that:
  1. Checks the cancellation token cooperatively.
  2. Captures completion status (`Normal`, `Error`, `Panicked` via `std::panic::catch_unwind` on unwind-safe boundaries) into a shared `WorkerCompletionSlot` (`Arc<(Mutex<Option<WorkerExit>>, Condvar)>`).
  3. Signals completion on the `Condvar` and notifies the supervisor when exiting.
- The supervisor retains ownership of worker completion slots (never detaching them into untracked background threads).

### 2.2 Non-Cooperative Worker Handling

- When `close()` requests teardown, the supervisor triggers the cooperative `CancellationToken` and waits on the worker completion `Condvar` using `Condvar::wait_timeout_while` against a monotonic `Instant` deadline (`cleanup_timeout`).
- If a worker does not signal exit before the deadline:
  - The worker is explicitly recorded as **unresolved** (`unresolved_workers > 0`).
  - The supervisor does **not** claim the worker stopped.
  - The connection transitions to `ConnectionState::Failed` with `TerminalReason::Timeout` and `TerminationConfirmation::UnverifiedOrUnresolved`.
  - The supervisor retains the worker's completion slot in an unresolved registry so late exits can be observed and accounted for if the worker eventually terminates.

### 2.3 Bounded Observation vs. Blocking Cleanup & Guaranteed Termination

- `cleanup_timeout`, `grace_period`, and `force_close_timeout` are **bounded observation deadlines**, never preemptive kill deadlines.
- **No unconditional bounded `close()` / `drain()` duration claim:** When synchronous user cleanup callbacks execute on the teardown thread, a callback that blocks indefinitely (for example, on a synchronous socket/mutex/FFI call) will delay the teardown thread until it returns. This design does **not** claim unconditional wall-clock termination of blocking callbacks and does **not** spawn detached, untracked threads to simulate timeouts.
- **Explicit Three-Way Outcome Distinction:**
  1. **Completed cleanup (`ConfirmedClean` -> `ConnectionState::Closed`):** All cooperative workers signaled exit and all LIFO cleanup callbacks returned without error within the monotonic deadline, and the capacity lease was released.
  2. **Timed-out observation (`UnverifiedOrUnresolved` -> `ConnectionState::Failed` + `TerminalReason::Timeout`):** Either cooperative worker wait (`Condvar::wait_timeout_while`) expired before all workers exited, or the monotonic `Instant` deadline expired *between* LIFO cleanup callbacks (so remaining callbacks were skipped or not confirmed finished).
  3. **Blocked/unresolved cleanup:** A synchronous cleanup callback is still executing on the teardown thread. It is never falsely reported as terminated; the capacity lease remains retained and conservative unresolved accounting is preserved.
- **Implementable Mechanism & Testability:**
  - Cooperative worker waits use `Condvar::wait_timeout_while` bounded by monotonic `Instant` (deterministically testable with a `Barrier`-held worker that exits only after timeout).
  - Inter-callback deadline checks compare `Instant::now() >= deadline` before each LIFO callback (deterministically testable by advancing past a short deadline before a subsequent callback).
  - Blocking-callback behavior is tested with a `Barrier`-controlled callback to verify that single-flight observers never receive a false `Closed` / `ConfirmedClean` outcome and that the lease remains active until the callback actually unblocks.

### 2.4 Lease Ownership & Release After Actual Worker Termination

- **GW1.3-A vs. GW1.3-B Ownership Transition:**
  - In `GW1.3-A`, `AdmissionLease` / `PrincipalAdmissionLease` release on `Drop` because no workers exist yet.
  - In `GW1.3-B`, once workers are attached to a supervisor, the capacity lease MUST be held by a shared **termination-gated lease holder** (`Arc<Mutex<Option<AdmissionLease>>>` or worker-counted guard) rather than released unconditionally on supervisor handle drop or timeout.
- **Release Rule (Intentional Safety Improvement over Python):**
  - If all workers confirm exit and cleanup completes: release the lease and mark `ConnectionState::Closed` (`ConfirmedClean`).
  - If a worker fails to exit before `cleanup_timeout`: **retain the lease as active** (so `active_leases_remaining > 0` and the process cannot silently over-admit while live workers still consume resources), transition to `ConnectionState::Failed` (`UnverifiedOrUnresolved`), and release the lease only if/when the late-exiting worker's completion wrapper observes all workers finished.
  - Dropping the `ConnectionSupervisor` handle while workers are still active MUST NOT drop the lease; the worker wrapper holds a reference to the termination-gated lease until actual exit.

### 2.5 Explicit Unresolved Connection States & Conservative Accounting

- Preserve Python `DrainReport`'s exact mathematical partition invariant:
  `initial_connections == graceful_completions + force_closed + unresolved_connections`
- **Conservative classification:**
  - `graceful_completions`: connections that reached `ConnectionState::Closed` with `TerminationConfirmation::ConfirmedClean` and released lease during Phase 1 (`grace_period`).
  - `force_closed`: connections that reached `ConnectionState::Closed` with `TerminationConfirmation::ConfirmedClean` and released lease during Phase 2 (`force_close_timeout` via cooperative `TerminalReason::Cancelled`).
  - `unresolved_connections`: any connection in `ConnectionState::Failed`, non-terminal state, `UnverifiedOrUnresolved`, or still holding an active capacity lease.
  - `failed_outcomes`: orthogonal count of connections in `ConnectionState::Failed`.
  - `active_leases_remaining`: exact count of leases still active in `AdmissionController` at drain completion.

### 2.6 Single-Flight Close & Drain Semantics (Including Blocked Cleanup)

- **`ConnectionSupervisor::close(reason)`:**
  - Idempotent and single-flight: the first caller transitions `Admitted|Active -> Closing` under the supervisor lock, releases the lock, and runs teardown; concurrent callers wait on the supervisor's completion `Condvar` until the single teardown records its immutable `ConnectionOutcome`.
  - Calling `close()` in `New` or `Authenticating` transitions directly to `Rejected` (`NotApplicable`).
- **`InstanceDrainCoordinator::drain(policy)`:**
  - Idempotent and single-flight: the first caller transitions `Accepting -> Draining` under the drain lock, releases the lock, and executes the multi-phase drain; concurrent or subsequent callers wait on the coordinator's completion `Condvar` and receive the identical immutable `DrainReport`.
- **Behavior of Concurrent Single-Flight Callers When Cleanup Remains Blocked:**
  - If the underlying teardown thread is blocked inside a non-cooperative synchronous cleanup callback, concurrent callers of `close()` / `drain()` MUST NOT spawn a second teardown, MUST NOT detach untracked threads to fake a timeout, MUST NOT release the capacity lease, and MUST NOT receive a false `Closed` / `ConfirmedClean` outcome.
  - Standard `close()` / `drain()` callers wait on the single-flight completion `Condvar` until the teardown finishes.
  - Where a caller requires a bounded observation wait even while underlying teardown is blocked, GW1.3-B may expose an explicit bounded-wait observer (`wait_closed_timeout(Duration)` / `wait_stopped_timeout(Duration)`) that returns `Ok(Some(outcome_or_report))` if completed or `Ok(None)` (in-progress / unresolved observation) upon wait expiry — preserving single-flight ownership, active lease retention, and conservative unresolved accounting.

### 2.7 Atomic Admission / Drain Linearization & Lock Ordering (P1-Corrected)

#### Strict Global Lock Hierarchy (Deadlock-Free)

All GW1.3-B code obeys a single strict lock acquisition order:

1. **Level 1 (Outermost):** `InstanceDrainCoordinator` state lock (short O(1) critical sections only).
2. **Level 2 (Middle):** `AdmissionController` state lock (short O(1) `HashMap` check-and-reserve / release only; zero I/O, zero callbacks, zero waits).
3. **Level 3 (Leaf):** `ConnectionSupervisor` state lock (short O(1) state-machine transitions only).

No code path may acquire Level 1 while holding Level 2 or Level 3, and no code path may acquire Level 2 while holding Level 3.

#### Coherent Admission Linearization Point

`InstanceDrainCoordinator::admit_connection()` and `admit_principal_connection()` execute a single atomic admission transaction with **no window** between checking `Accepting` and reserving admission capacity:

1. **Pre-lock validation (zero locks held):** Validate all non-blocking inputs (`VerifiedConnectionContext` / `VerifiedPrincipalContext`, `LifecyclePolicy`).
2. **Acquire Level 1 (`InstanceDrainCoordinator` lock):**
   a. **Recheck drain state:** If `state != InstanceDrainState::Accepting`, drop Level 1 and return `Err(CoreError::InstanceDraining)` with zero capacity allocation and zero inventory mutation.
   b. **Check coordinator duplicate:** If `connection_id` is already present in `managed_supervisors`, drop Level 1 and return `Err(CoreError::DuplicateConnectionAdmission)`.
   c. **Acquire Level 2 (`AdmissionController` lock) and reserve capacity atomically:** Call `controller.acquire(context)` (or `acquire_principal(context)`). Because Level 2 performs only O(1) in-memory map checks and reservation, holding Level 1 across this call is strictly non-blocking and obeys `Level 1 -> Level 2`.
   d. **Release Level 2 immediately.** If `acquire*` returned an error (duplicate, global limit, tenant limit, or poisoned), drop Level 1 and return that error with zero inventory mutation and zero leaked lease.
   e. **Establish supervisor ownership before releasing Level 1:** Construct the `ConnectionSupervisor` / `PrincipalConnectionSupervisor` already owning the acquired lease (in `ConnectionState::Admitted`) and insert it into `managed_supervisors`.
3. **Release Level 1.**
4. **Post-lock execution (zero admission/drain locks held):** All worker spawning, external I/O, user cleanup callbacks, and `Condvar` waits happen strictly outside Level 1 and Level 2.

#### Rollback & Panic Guarantees

- **Error before insertion (steps 2a–2d):** No lease is acquired and no supervisor is inserted.
- **Panic inside transaction:** Mutexes poison fail-closed (`AdmissionStatePoisoned` / coordinator fail-closed) without silently resetting accounting; any in-flight lease not yet handed to a live worker is cleaned up only if the admission lock is unpoisoned (never mutating poisoned state).
- **Drain linearization:** `drain()` acquires Level 1, transitions `Accepting -> Draining`, snapshots `managed_supervisors` (which already contains every admitted supervisor with its owned lease), and releases Level 1 **before** waiting on Phase 1 (`grace_period`) or invoking Phase 2 (`close()`). Therefore, no admission can ever acquire a capacity lease after the instance transitions to `Draining`.

#### Mandatory Concurrency Race Regression Matrix (GW1.3-B)

All six scenarios MUST be implemented in GW1.3-B using deterministic `std::sync::Barrier` / controlled scheduling hooks (no timing-sensitive sleeps):

| # | Race Scenario | Required Deterministic Assertion |
| :--- | :--- | :--- |
| 1 | **Admission wins linearization before `drain()`** | Supervisor enters `Admitted` with owned lease, is included in `DrainReport.initial_connections`, and is drained/accounted in the cohort. |
| 2 | **`drain()` wins linearization before admission** | Subsequent `admit_connection()` / `admit_principal_connection()` returns `CoreError::InstanceDraining` with `0` allocated capacity and `0` managed supervisors added. |
| 3 | **Admission acquisition/construction fails** | Global/tenant/duplicate failure leaves `0` leaked leases in `AdmissionController` and `0` unmanaged supervisors in `InstanceDrainCoordinator`. |
| 4 | **Concurrent N-thread admission racing with `drain()`** | Every admitted connection is in the drain cohort; zero post-`Draining` capacity acquisitions occur; final `active_connections == 0` when workers cooperate. |
| 5 | **Cancellation or panic at each transaction boundary** | Pre-lock, mid-startup, and post-admit failures/panics preserve exact capacity accounting or fail closed on mutex poison without silent accounting drift. |
| 6 | **No locks held during callbacks or blocking waits** | User cleanup callbacks and active workers execute `controller.snapshot()` / concurrent `admit_connection()` without deadlocking, proving neither Level 1 nor Level 2 is held during callbacks or waits. |

### 2.8 LIFO Cleanup, Panics, Poison Handling & Callback Blocking

- Registered cleanup resources execute in strict **LIFO** (`reversed`) order after the cooperative worker wait completes, with **zero** admission, drain, or supervisor locks held.
- Each callback executes inside `std::panic::catch_unwind` (where unwind-safe); a panic or returned error marks the outcome `ConnectionState::Failed` + `TerminalReason::CleanupFailed` while still attempting remaining cleanup callbacks within the remaining monotonic deadline.
- **Explicit Blocking-Callback Contract:** Synchronous Rust cleanup callbacks invoked on the teardown thread cannot be forcibly preempted mid-call if they block indefinitely:
  - `cleanup_timeout` is enforced *between* LIFO cleanup callbacks (never mid-call inside a blocking callback).
  - No detached, untracked thread is spawned to simulate a timeout on a blocking callback.
  - While a callback remains blocked, the teardown is unresolved, the capacity lease is **not** released, and `ConnectionState::Closed` is **never** recorded.
- **Lock Poisoning:** Consistent with `GW1.3-A`, poisoned mutexes fail closed (`AdmissionStatePoisoned` / `Failed` / `Stopped`) without silently resetting accounting state.

### 2.9 Accurate Deadline Semantics

- All deadlines use monotonic `std::time::Instant` (`Instant::now() + duration`), never wall-clock `SystemTime`.
- Remaining time is computed via `deadline.saturating_duration_since(Instant::now())`.
- When `grace_period == Duration::ZERO`, Phase 1 skips waiting and proceeds immediately to Phase 2 (`force_close_timeout`), matching Python `DrainPolicy` (`grace_period >= 0.0`, `force_close_timeout > 0.0`).
- `DrainReport.deadline_exceeded` is set to `true` whenever either Phase 1 (`grace_period`) or Phase 2 (`force_close_timeout`) expires with unclosed connections remaining.

### 2.10 Bounded-Cardinality Telemetry & Truthful Readiness (`G17`)

- **`CoreTelemetrySnapshot`:** Immutable, zero high-cardinality labels (never keying metrics by `tenant_id`, `connection_id`, `call_id`, or `principal_id`):
  - Admission counters: `accepted`, `rejected_duplicate`, `rejected_global_limit`, `rejected_tenant_limit`, `rejected_draining`.
  - Capacity gauges: `active_connections`, `available_capacity`, `active_tenants`, `unresolved_workers`.
  - Lifecycle terminal counters keyed strictly by the finite `ConnectionState` × `TerminalReason` × `TerminationConfirmation` enums.
  - Drain state & latest `DrainReport` summary.
- **`TelemetrySink` trait:** Pure `std` trait with default no-op implementation; zero external metrics/tracing crates in `kaiwen-core`.
- **`ReadinessStatus`:** Truthful evaluation (`Ready` vs. `NotReady(ReadinessReason)` where `ReadinessReason` is a bounded enum: `Draining`, `Stopped`, `GlobalCapacityExhausted`, `AdmissionPoisoned`, `ModuleNotStarted`). Never claims external broker health that was not probed.

### 2.11 Future Async Transport Adapter Integration (GW1.4 / GW2)

- `kaiwen-core` remains framework-independent and runtime-agnostic (zero Tokio dependency).
- In GW2 (Axum / WebSocket transport), a thin async adapter crate (e.g., `kaiwen-transport` or `kaiwen-server`) will wrap `AdmissionController`, `ConnectionLifecycleStateMachine`, and `InstanceDrainCoordinator`:
  - Async tasks use `tokio_util::sync::CancellationToken` (or equivalent) bridged to `kaiwen-core`'s `TerminationConfirmation`.
  - Blocking/CPU work stays isolated on dedicated pools, and `kaiwen-core` state transitions remain fast O(1) operations that never block an async executor thread.

---

## 3. Python Parity vs. Intentional Safety Improvements

| Area | Authoritative Python Behavior (`core/*.py`) | Proposed Rust GW1.3-B Behavior | Classification |
| :--- | :--- | :--- | :--- |
| Admission check order | Duplicate -> Global -> Tenant -> Reserve | Identical (`GW1.3-A`) | **Exact Parity** |
| Shared call + principal pool | Single `AdmissionController` map & tenant counts | Identical (`GW1.3-A`) | **Exact Parity** |
| State transition matrix | 8 states, exact `_ALLOWED_TRANSITIONS` | Identical (`GW1.3-A`) | **Exact Parity** |
| `ConnectionOutcome` summaries | Fixed `_SAFE_REASON_SUMMARIES` | Identical (`GW1.3-A`) | **Exact Parity** |
| Lease release on non-cooperative worker timeout | Python releases lease after `cleanup_timeout` to avoid capacity deadlock, noting running tasks may temporarily exceed capacity | Rust retains lease until worker confirms exit (`active_leases_remaining > 0`, `UnverifiedOrUnresolved`), preventing silent over-admission while live workers still hold resources | **Intentional Safety Improvement** (requires maintainer confirmation in GW1.3-B) |
| `Closed` vs. unverified termination | Python already transitions timed-out cleanup to `FAILED` / `TIMEOUT` | Enforced at type/constructor level via `TerminationConfirmation::ConfirmedClean` required for `Closed` (`GW1.3-A`) | **Parity + Type-Level Enforcement** |
| `DrainReport` partition | `initial == graceful + force_closed + unresolved` | Identical conservative partition | **Exact Parity** |
| Error & `Debug` formatting | Python `DuplicateConnectionAdmissionError` / `TenantCapacityExceededError` include raw IDs | Rust omits raw `connection_id` and `tenant_id` from `CoreError` and `Debug` | **Intentional Safety Improvement** (secret-safe) |
| Concurrency model | Single-event-loop `asyncio.Lock` | Multi-thread safe `std::sync::Mutex` + `Condvar` + fail-closed poison handling | **Platform Adaptation** |

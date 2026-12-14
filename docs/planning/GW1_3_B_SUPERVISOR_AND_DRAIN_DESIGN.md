# GW1.3-B Proposed Design: Connection Supervision, Instance Draining & Telemetry

- **Status:** Complete (both bounded slices merged into `main`):
  - **GW1.3-B1 (Complete — merged in PR #94 / `d73826c9edc1f48972296252105ff699fb94069b`):** Worker supervision, cooperative cancellation, LIFO cleanup, durable drop-quarantine, host-authorized generation-bound external isolation, and synchronized termination-gated lease ownership (`crates/kaiwen-core/src/supervisor.rs`).
  - **GW1.3-B2 (Complete — merged in PR #95 / `f5819c9b40768a593a0872b071a316c6242c3583`):** `InstanceDrainCoordinator`, `DrainPolicy`, `DrainReport`, bounded-cardinality `CoreTelemetrySnapshot` (including fixed `[u64; 63]` `TerminalOutcomeBreakdown`), panic-isolated `TelemetrySink`, and truthful `ReadinessStatus` (`crates/kaiwen-core/src/draining.rs`, `crates/kaiwen-core/src/telemetry.rs`).
  - *Scope boundary:* Rust Core contract completion for `GW1.3` (`G03`/`G17`) does **not** establish production readiness or real network transport validation (`GW2`–`GW8`). No HTTP/WebSocket transport or production traffic runtime is implemented in `GW1.3`.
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

### 2.1 Worker Ownership, Resource Budget & Cooperative Cancellation

- **Runtime-Agnostic Worker Registration (Zero Unbounded Thread-Per-Connection Spawning):**
  - `kaiwen-core::supervisor` does **not** spawn OS threads internally (`std::thread::spawn` is used only in deterministic test harnesses, never as a default production architecture).
  - Instead, `ConnectionSupervisor` / `PrincipalConnectionSupervisor` own a cooperative `CancellationToken` (`Arc<(Mutex<bool>, Condvar)>` + `Arc<AtomicBool>` fast-path) and issue single-ownership, non-`Clone` `WorkerGuard` handles (bounded by `MAX_SUPERVISED_WORKERS_PER_CONNECTION = 64`).
  - Any execution substrate (deterministic test threads, bounded worker pools, or future GW2 async tasks) binds its worker execution to a `WorkerGuard` and reports explicit exit status (`Normal`, `Cancelled`, `Failed`, or automatic `Panicked` via `WorkerGuard::drop()` on unwind).
  - **Acyclic Ownership Graph:** External `ConnectionSupervisor` and each `WorkerGuard` hold `Arc<SupervisorInner>`. `SupervisorInner` never holds `ConnectionSupervisor` or `WorkerGuard`, eliminating reference cycles that could silently leak memory or prevent eventual release.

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

### 2.4 Termination-Gated Lease Ownership & Joint Obligation Release Contract (Corrected)

**Core Contract:** A capacity lease may be released **only** when **ALL** applicable worker-termination obligations **AND** **ALL** associated resource-cleanup obligations have been safely discharged, **or** when an explicitly validated external isolation boundary (`ExternalIsolationBoundary`) has assumed responsibility.

A worker's exit alone is **never** sufficient to release admission capacity if any registered cleanup callback or resource-termination obligation remains active, pending, or unresolved. Conversely, cleanup completion alone is **never** sufficient to release capacity while any worker remains live.

#### Precise Six-Case State & Release Matrix

Note that an error return from a callback is not automatically proof of a live resource, and a success return is not automatically proof that an external resource has terminated; callers must classify cleanup results explicitly via `CleanupOutcome`:

| # | Scenario | Worker / Cleanup Obligation State | Historical `ConnectionOutcome` | Capacity Lease Release Policy |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **Cleanup succeeded** (`CleanupOutcome::ConfirmedClean`) | Obligation discharged (`outstanding_cleanups` decremented). | `Closed` (`ConfirmedClean`) if all workers & cleanups clean (or `Failed` if a prior worker failed). | Released **at most once** once `outstanding_workers == 0 && outstanding_cleanups == 0 && unresolved_cleanups == 0`. |
| 2 | **Cleanup returned error, but resource termination independently verified** (`CleanupOutcome::FailedButResourceVerified`) | Resource obligation discharged (`unresolved_cleanups` NOT incremented). | `Failed` (`CleanupFailed`, `ConfirmedClean` if all workers exited). | Released **at most once** once `outstanding_workers == 0 && outstanding_cleanups == 0 && unresolved_cleanups == 0`. |
| 3 | **Cleanup is still running** (blocked synchronous callback) | `cleanup_in_progress == true`, `outstanding_cleanups > 0`. | Not yet finalized (in `Closing`). | **Retained active** even if the last worker exits while cleanup is blocked. |
| 4 | **Cleanup returned error and resources remain unresolved** (`CleanupOutcome::FailedResourceUnresolved`, callback panic, or skipped due to timeout) | `unresolved_cleanups > 0` (obligation NOT discharged). | `Failed` (`CleanupFailed` or `Timeout`, `UnverifiedOrUnresolved`). | **Retained active** until an explicit `ExternalIsolationBoundary` handoff assumes responsibility. |
| 5 | **Worker timed out, then exited later** | At timeout: `outstanding_workers > 0`. On late exit: `outstanding_workers` decrements to `0`. | Historical `Failed` / `Timeout` / `UnverifiedOrUnresolved` is **immutable** (never rewritten!). Separate `ResourceAccountingSnapshot` updates cleanly. | Retained at timeout. On late exit, released **only if** all cleanup obligations are ALSO discharged (`outstanding_cleanups == 0 && unresolved_cleanups == 0`). |
| 6 | **Supervisor handle dropped while obligations remain** | Live `WorkerGuard`s or active teardown thread still hold `Arc<SupervisorInner>`. If the final `SupervisorInner` drops while unresolved obligations remain (or `L3` is poisoned), `SupervisorInner::drop` quarantines the slot in its owning `AdmissionController`. | Preserved in shared state; quarantined slot observable via `AdmissionController::quarantined_connections()`. | **Not prematurely released** (`AdmissionLease::drop` skips quarantined records). Releasable only via `release_quarantined_connection` with a host-controlled `ExternalIsolationAuthorizer`. |

- **External isolation trust model (`P1-B` / `P2`):** `ExternalIsolationBoundary` is a Tier 1 validated identifier only and grants zero authority on its own. Handoffs require a host-controlled `ExternalIsolationAuthorizer` port returning a bound `ExternalIsolationDecision(boundary, connection_id, reservation_id)` where `reservation_id` (`LeaseReservationId`) binds both issuing `controller_id` and monotonic `token`. A malicious host with full in-process control over the authorizer implementation is outside Rust's type-system guarantee.
- **Synchronized outcome publication (`P1-C` / `P1-D`):** `LeaseReleaseState` (`NoneAcquired`, `Retained`, `ReleaseInProgress`, `Released`, `StaleOrMismatched`, `ReleaseFailed`) ensures `ConnectionState::Closed` / `TerminationConfirmation::ConfirmedClean` is never published while `L2` release is `ReleaseInProgress`, `StaleOrMismatched`, or `ReleaseFailed`.
- **At-most-once release under concurrency:** Lease release is serialized under `L3` (`take_lease_for_release()` transitions to `ReleaseInProgress` before dropping `L3` and invoking `AdmissionLease::release()` outside `L3`, preventing `L3 -> L2` lock inversion).
- **Fail-closed poison handling:** If internal state is poisoned, release fails closed (`CoreError::AdmissionStatePoisoned` / `CoreError::ConnectionLifecycle`) rather than falsely reporting successful release.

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
3. **Level 3 (Leaf):** `ConnectionSupervisor` state lock (short O(1) state-machine transitions and obligation accounting only).

No code path may acquire Level 1 while holding Level 2 or Level 3, and no code path may acquire Level 2 while holding Level 3. (In `supervisor.rs`, taking the `Option<ManagedLease>` out under Level 3 and releasing Level 3 *before* calling `lease.release()` ensures Level 3 is never held while acquiring Level 2.)

**Lock Contention Honesty (GW1.3-B2 Gate D):** A mutex acquisition can still wait under thread contention; short O(1) critical sections guarantee deadlock freedom and zero callback/I/O blocking under locks, not strict lock-free or hard real-time latency bounds.

#### Coordinator-Owned Non-Bypassable Admission Gate (GW1.3-B2 Gate B & Gate E)

- The drain admission guarantee applies strictly to coordinator-managed entrypoints.
- `InstanceDrainCoordinator` **owns** its `AdmissionController` instance (`from_config(&CoreConfig)`, `with_controller(AdmissionController, ...)`), exposing read-only inspection (`admission_snapshot()`, `quarantined_connections()`, `active_connections_for_tenant()`) rather than `&AdmissionController` or mutable acquisition handles.
- **Gate E (Existing Controller Ownership):** `InstanceDrainCoordinator::with_controller()` is **fallible** (`Result<Self, CoreError>`). It verifies `controller.snapshot()?.active_connections == 0 && controller.quarantined_connections()? == 0`, rejecting any pre-populated, quarantined, or poisoned `AdmissionController` fail-closed before taking ownership.
- **Gate F (Honest Pure-`std` Drain Execution):**
  - *Alternative 1 (Sequential `close()`):* Zero helper threads, but one blocked synchronous cleanup callback stalls cleanup of all other managed connections.
  - *Alternative 2 (Unbounded per-connection threads / detached timeout threads):* Rejected — violates bounded resource budgets and detaches untracked live threads.
  - *Selected Contract (Two-Pass Fan-Out + Bounded Scoped Lanes):*
    - **Phase 1 (`grace_period`):** Bounded observation waits (`wait_closed_timeout`) across pending supervisors up to the monotonic `grace_deadline`.
    - **Phase 2a (Non-Blocking Cancellation Fan-Out):** Immediately triggers `CancellationToken::cancel()` on **all** remaining unclosed candidates before invoking any `close()`.
    - **Phase 2b (Bounded `std::thread::scope` Lanes, `MAX_DRAIN_CLOSE_LANES = 4`):** Pulls remaining unclosed supervisors from a shared work queue across at most 4 scoped lanes (all strictly joined by `std::thread::scope` before `drain()` returns — **zero detached threads**). If one supervisor's synchronous cleanup callback blocks indefinitely, the remaining lanes continue closing and releasing all other connections. `drain()` never claims unconditional wall-clock completion when a synchronous callback blocks; concurrent callers share single-flight state, and `wait_stopped_timeout(Duration)` provides truthful bounded observation (`Ok(None)` while in progress).
- **Gate G (Worker Startup vs. Drain Linearization):**
  - `SupervisorInner::start_workers()` rechecks under `L3` that `state == Admitted && !cancellation.is_cancelled()`, rejecting post-cancellation worker startup with `CoreError::InstanceDraining`.
  - `InstanceDrainCoordinator::start_workers_for_call()` / `start_workers_for_principal()` linearize under `L1 -> L3` (checking `InstanceDrainState::Accepting` under `L1` before issuing `WorkerGuard`s under `L3`), ensuring zero unmanaged workers can start after `Accepting -> Draining`.
- `GW1.3-B2` separates immutable historical `DrainReport` snapshots from live `current_unresolved_connections()`, `current_active_leases()`, and `quarantined_connections()` counters so late worker exits or authorized quarantine recovery update live accounting without rewriting historical reports.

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

- **`CoreTelemetrySnapshot`:** Immutable, `Copy`, zero high-cardinality labels (never keying metrics by `tenant_id`, `connection_id`, `call_id`, or `principal_id`):
  - Admission counters: `admissions_accepted`, `admissions_rejected_duplicate`, `admissions_rejected_global_limit`, `admissions_rejected_tenant_limit`, `admissions_rejected_draining`, `admissions_failed_poisoned`.
  - Capacity & live-state gauges: `active_connections`, `available_capacity`, `max_concurrent_connections`, `max_connections_per_tenant`, `active_tenants`, `quarantined_connections`, `managed_supervisors`, and state-aware `unresolved_connections` (excluding healthy non-terminal traffic while `ACCEPTING`; including non-terminal connections with live leases, workers, or pending/blocked cleanups while `DRAINING`/`STOPPED`).
  - Aggregate terminal counters (`closed_total`, `failed_total`, `rejected_total`, `confirmed_clean_total`, `unverified_termination_total`, `quarantined_recovered_total`) **plus** queryable `terminal_outcomes: TerminalOutcomeBreakdown` backed by a fixed `[u64; 63]` enum-indexed array (`3` terminal `ConnectionState` × `7` `TerminalReason` × `3` `TerminationConfirmation` = `63` finite slots; zero heap allocation, zero `HashMap` growth, and exact once-per-managed-connection recording).
  - Current `drain_state` (with immutable historical `DrainReport` exposed separately via `InstanceDrainCoordinator::report()`).
- **`TelemetrySink` trait:** Pure `std` trait with default no-op implementation (`NoopTelemetrySink`); zero external metrics/tracing crates in `kaiwen-core`. Invoked strictly outside `L1`/`L2`/`L3` under best-effort panic isolation (`catch_unwind`) so sink panics never abort drain completion or cause divergent drain outcomes across callers.
- **`ReadinessStatus`:** Truthful process-local evaluation (`Ready` vs. `NotReady(ReadinessReason)` where `ReadinessReason` is the finite enum `Draining | Stopped | GlobalCapacityExhausted | AdmissionPoisoned | CoordinatorPoisoned`). Never claims module-startup or external broker health that Core did not measure.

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

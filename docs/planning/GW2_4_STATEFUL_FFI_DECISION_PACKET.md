# KAIWEN GATEWAY — GW2.4 Stateful FFI Architecture Decision Packet

> **Status:** `DECISION PACKET — READ-ONLY (NO STATEFUL FFI IMPLEMENTED)`  
> **Scope:** Source-audited architecture, safety, GIL/lock-ordering, `Py_FinalizeEx`, handle-mechanism, and red-first acceptance-test design for any future stateful Python-to-Rust FFI pilot (`crates/kaiwen-python`).  
> **Current Baseline:** `crates/kaiwen-python` (`pyo3 = "0.30.1"`, `abi3-py311`, `#![deny(unsafe_code)]`) exposes **stateless copy-in/copy-out validators only**. `backend="python"` remains default; `ADR-0012` remains `Proposed`.

---

## 1. Per-Component Stateful FFI Risk & Ownership Audit

### 1.1 `AdmissionController` (+ `AdmissionLease` / `PrincipalAdmissionLease`)
*Sources:* `crates/kaiwen-core/src/admission.rs`, `src/kaiwen_gateway/core/admission.py`

- **Ownership & `Drop`:** Rust `AdmissionController` wraps `Arc<AdmissionInner>`. Both leases hold `Arc<AdmissionInner>` + `LeaseToken(u64)` + `AtomicBool` and call `release_on_drop` in `Drop` (skipping release if `record.quarantined == true`, `admission.rs:240`). Python `AdmissionController` stores strong refs in `_active_leases` (creating a cycle `controller -> lease -> controller`) and has **no `__del__`**; dropping a Python lease ref does **not** release capacity (`admission.py:114-141`).
- **Explicit `close()` vs GC Nondeterminism:** Exposing Rust `AdmissionLease` directly with `Drop`-based release causes GC nondeterminism (unpredictable capacity release on refcount/cyclic GC). Explicit `release()` / `close()` + context managers MUST be authoritative; dropping an un-released handle must follow an explicitly documented, fail-safe contract and never silently violate supervisor quarantine.
- **`Py_FinalizeEx` Hazards:** **None** inside Rust `AdmissionInner` (pure Rust types only, zero `Py<PyAny>`).
- **GIL vs Lock Ordering (`L2`):** Short `O(1)` `std::sync::Mutex` critical sections with zero callbacks -> **zero reentrancy or deadlock hazard**. Wrapping contended acquisitions in `py.detach(...)` prevents stalling other Python threads.
- **Affinity, Generation, Security Authority:** Python enforces single-event-loop affinity (`_check_loop()`, `admission.py:296-305`) and `async` signatures; a native facade must preserve `_check_loop()` and single-backend consistency. Rust already has `NEXT_CONTROLLER_ID`, monotonic `LeaseToken(u64)`, `LeaseReservationId`, `Arc::ptr_eq` cross-controller checks, and fail-closed `AdmissionStatePoisoned`. **Security boundary note:** Rust `AdmissionController::acquire` requires `VerifiedConnectionContext` (`identity.rs:622-660`), whereas Python's `VerifiedConnectionContext` is a user-constructible dataclass (`admission.py:12-16`). Bridging requires a strictly scoped internal FFI path documented as carrying Python's existing trust boundary without exposing public Rust forging constructors.

### 1.2 `ModuleRegistry`
*Sources:* `crates/kaiwen-core/src/registry.rs`, `src/kaiwen_gateway/core/registry.py`

- **Ownership & `Py_FinalizeEx`:** Rust `ModuleRegistry` stores validated `ModuleDescriptor` metadata only (`Vec` + `BTreeMap`). Python `ModuleRegistry` stores live Python `GatewayModule` objects (`dict[str, tuple[ModuleDescriptor, GatewayModule]]`, `registry.py:36`) with async `startup()`/`shutdown()` hooks and returns those exact Python objects from `get()`/`find()`/`modules()`.
- **Verdict:** Bridging `ModuleRegistry` either splits state between Rust metadata and a Python dict (**violating single-source-of-truth**) or stores `Py<PyAny>` in Rust (introducing GC reference cycles and `Py_FinalizeEx` UAF/abort risk) for negligible gain over already-bridged stateless `validate_module_id` and `validate_contract_version`. **Low FFI value; do NOT prioritize.**

### 1.3 `ConnectionSupervisor` (+ `PrincipalConnectionSupervisor`, `WorkerGuard`)
*Sources:* `crates/kaiwen-core/src/supervisor.rs`, `src/kaiwen_gateway/core/lifecycle.py`

- **Ownership & `Drop` Divergence:** `WorkerGuard::drop` records `Failed|Panicked` and can release `L2`; `SupervisorInner::drop` acquires `L2` to quarantine unresolved leases (`supervisor.rs:591-614`). On `cleanup_timeout`, Python `lifecycle.py:23-29` **releases** capacity to avoid deadlock, whereas Rust `supervisor.rs:19-34` **retains/quarantines** capacity until resolved or externally isolated.
- **SEVERE `Py_FinalizeEx` & GIL Deadlock Hazards:**
  - `register_cleanup` stores `Box<dyn FnOnce() -> CleanupOutcome + Send + 'static>` (`supervisor.rs:72`). Bridging Python cleanup callbacks stores `Py<PyAny>` inside Rust `SupervisorState.cleanups`; surviving into `Py_FinalizeEx` causes UAF/abort.
  - `execute_teardown`, `wait_closed`, `wait_closed_timeout`, and `CancellationToken::wait_cancelled` block on `Condvar`. Calling them while holding the GIL **deadlocks** any Python worker/cleanup callback needing the GIL. Even with `py.detach(...)`, blocking the `asyncio` event loop thread starves every Python coroutine worker.
- **Security Authority:** Exposing `ExternalIsolationDecision::approve` (`supervisor.rs:344-354`) directly to Python callers would permit authority laundering to release quarantined capacity.

### 1.4 `InstanceDrainCoordinator` (+ `PendingDrain`, `TelemetrySink`)
*Sources:* `crates/kaiwen-core/src/draining.rs`, `src/kaiwen_gateway/core/draining.py`

- **Ownership & `Gate E` Mismatch:** Rust owns `AdmissionController` by value (`draining.rs:565-586`), whereas Python borrows an external `controller` by reference (`draining.py:216-243`). Dropping `PendingDrain` without `finish()` aborts the drain (`DrainFailed`).
- **SEVERE `Py_FinalizeEx` & GIL Deadlock Hazards:** Compounds all `ConnectionSupervisor` hazards plus `TelemetrySink` (`Py<PyAny>`) and `std::thread::scope` (`MAX_DRAIN_CLOSE_LANES = 4`, `draining.rs:1284-1295`) OS threads that would deadlock or abort if calling `Python::attach` during `Py_FinalizeEx` or while the GIL is held by `drain()`. Must run off the `asyncio` event loop with `asyncio.shield` so task cancellation cannot drop `PendingDrain`.

### 1.5 `HookRegistry` (`ConnectionHook`)
*Sources:* `crates/kaiwen-core/src/hooks.rs` *(no Python equivalent in `v0.1.0b2`)*

- **HIGH `Py_FinalizeEx` & Reentrancy Hazards:** `HookRegistry` (`MAX_REGISTERED_HOOKS = 32`) stores `Arc<dyn ConnectionHook>` and currently has **no `clear()` or `close()` method** (`hooks.rs:426-599`). Storing Python callbacks (`Py<PyAny>`) without deterministic pre-finalization teardown risks post-`Py_FinalizeEx` drop UB/abort. Python exceptions inside hooks must be caught, cleared (`PyErr` never left set), and mapped fail-closed to `HookDecision::Veto(HookVetoReason::HookPanicked)` without leaking exception strings.

---

## 2. Handle Mechanism Recommendation

**Recommended Mechanism:** **Instance-Scoped `#[pyclass(frozen)]` Wrapper Containing `Mutex<Option<Arc<T>>>` + Monotonic Generation Identity (`controller_id`, `LeaseToken(u64)`)** — NOT a process-global integer handle table and NOT a bare `Drop`-driven `#[pyclass]`.

| Criterion | Global Integer/Gen Handle Table (`static Mutex<SlotMap>`) | Bare `#[pyclass(Arc<T>)]` (Drop-driven) | **Recommended: `#[pyclass(frozen)]` + `Option<Arc<T>>` + Generation Token** |
| :--- | :--- | :--- | :--- |
| **Zero-Global-State Invariant** | Violates instance scoping (`admission.rs:6`) | Preserves instance scoping | **Preserves** instance scoping |
| **Explicit `close()` & Idempotency** | Supported via table removal | Hard to invalidate live refs on `close()` | **Exact:** `Option::take()` invalidates handle idempotently; post-close calls fail with deterministic stale-handle error |
| **Stale Handle & Cross-Controller Isolation** | Slot generation check | `Arc::ptr_eq` only | **Both:** `controller_id` + `LeaseToken(u64)` + `Arc::ptr_eq` + explicit closed flag |
| **`Py_FinalizeEx` Safety** | Dangerous: static table leaks `Arc`s past `Py_FinalizeEx` | Safe only if zero `Py<PyAny>`; ref-cycle leaks | **Safest:** no static roots; explicit `close()` drops inner `Arc` before shutdown |
| **Cross-Backend Mixing Prevention** | Runtime type tag required | Enforced by PyO3 `PyRef` | **Compile + runtime enforced:** rejects Python objects & foreign controllers fail-closed |
| **`abi3-py311` + `#![deny(unsafe_code)]`** | Supported | Supported | **Fully supported** in PyO3 `0.30.1` with zero `unsafe` |

---

## 3. Recommended Initial Bounded Stateful Pilot

**Safest (and ONLY Recommended) Initial Stateful Pilot:** **`AdmissionController` (+ `AdmissionLease` / `PrincipalAdmissionLease`) — Metadata/Capacity-Only Stateful Pilot.**

- **Why `AdmissionController` first:** Holds no `Py<PyAny>` in Rust (avoids `Py_FinalizeEx` UAF and Python-Rust GC-cycle leaks by construction), has no Python callbacks and no `Condvar` blocking (avoids GIL-vs-mutex callback reentrancy within the analyzed lock graph), reuses existing generation & cross-controller isolation (`LeaseReservationId`, `Arc::ptr_eq`, `AdmissionStatePoisoned`), and matches Python's `Duplicate -> Global -> Tenant` check order and shared call+principal pool.
- **Mandatory Pilot Guardrails:**
  1. Single-backend-per-instance consistency: a native `AdmissionController` produces only native leases and rejects Python leases (and vice versa) fail-closed.
  2. Preserve Python's `_check_loop()` single-event-loop affinity and `async` facade signatures.
  3. Keep `backend="python"` as default; never introduce `"auto"` or silent fallback.
  4. Require explicit maintainer ADR approval (`ADR-0012` stateful amendment) before writing any stateful FFI implementation.
- **Explicitly Deferred Past Initial Pilot:** `ModuleRegistry` (low value, split state), `HookRegistry` (`Py<PyAny>` + missing `clear()`), `ConnectionSupervisor` & `InstanceDrainCoordinator` (semantic timeout divergence, `Condvar` vs GIL deadlock, `std::thread::scope` vs `Py_FinalizeEx`, `ExternalIsolationAuthorizer` authority boundary).

---

## 4. Mandatory Red-First Acceptance Tests Required Before Any Stateful FFI Implementation

Every test class below MUST be written red-first and run in CI (including isolated subprocesses and multi-threaded stress) before merging any future stateful FFI PR:

1. **Double `close()` / Double `release()`:** Second `release()` returns `False` and decrements counters **exactly once**; second `close()` is idempotent.
2. **Concurrent `close()` / Concurrent `release()` & `acquire()`:** `N` OS threads and concurrent `asyncio` tasks racing `release()` on one lease -> **exact-once** `True`, exact `0` accounting, zero panics/deadlocks; concurrent `close()` fails all subsequent ops deterministically.
3. **Dropped Python Refs (GC Nondeterminism):** Acquire lease, `del lease; gc.collect()`, verify explicit documented behavior (zero UAF, exact counters); dropping controller while lease is held keeps `Arc<AdmissionInner>` alive until lease closes.
4. **Stale Handles & Cross-Controller / Cross-Backend Isolation:** Release gen-1 `conn-1` -> re-acquire gen-2 `conn-1` -> stale gen-1 `release()` returns `False` without touching gen-2; foreign controller lease raises `InvalidLeaseError`; mixing Python lease with Native controller fails closed; closed controller fails deterministically.
5. **Interpreter Exit (`Py_FinalizeEx`) Subprocess Test:** Isolated Python subprocesses leaving (a) unclosed native controllers/leases, (b) `atexit`-closed handles, and (c) (for future callback pilots) registered Python callbacks at exit -> clean exit code `0`, zero segfault/abort, bounded timeout.
6. **Callback Failure (Required Before Any Callback-Bearing Component):** Python callback raising `RuntimeError`/`ValueError`/`BaseException` -> Rust catches/clears `PyErr`, fails closed without leaking strings or poisoning Rust locks.
7. **Rust Panic Containment & Lock Poisoning:** Test-only panic hook (`#[cfg(feature = "test-panic-hook")]`) maps to sanitized `PyRuntimeError` (no abort, no secret leak); poisoned `L2` mutex fails all subsequent ops closed without resetting accounting or double-panicking on `Drop`.
8. **Async/Sync Cancellation:** Cancelling an `asyncio.Task` mid-`acquire`/`release`/`async with admit(...)` never falsely marks a lease released and leaves consistent retryable state.
9. **Unresolved Resource Ownership (Required Before `Supervisor`/`Coordinator` FFI):** Dropping a supervisor with unresolved obligations quarantines capacity; forged isolation boundary strings cannot release capacity without host-controlled `ExternalIsolationAuthorizer` matching `(boundary, connection_id, reservation_id)`.
10. **Shutdown Under Active Ops (GIL + Multi-Thread Deadlock Probe):** Active threads running `acquire`/`release`/`snapshot` (and future `drain()` while Python workers need the GIL) under a strict 5s wall-clock watchdog -> zero deadlocks, zero orphan OS threads, deterministic terminal state.

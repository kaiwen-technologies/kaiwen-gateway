# GW2.9 Experimental Stateful `InstanceDrainCoordinator` Pilot Report (`WP-18`–`WP-22`)

> **Date:** 2026-12-28  
> **Status:** Isolated Experimental Opt-In Pilot (Python `kaiwen-gateway==0.1.0b2` remains default & authoritative)

---

## 1. Architecture & Invariants Preserved

1. **Narrowly Scoped `#[doc(hidden)]` Core Bridge (`crates/kaiwen-core/src/draining.rs`):**
   - Gated behind default-off Cargo feature `experimental-ffi-drain = ["experimental-ffi-supervisor"]`.
   - Exposes `FfiPilotDrainCoordinator` and `FfiPilotPendingDrain` without ever constructing or exposing `VerifiedConnectionContext`, `VerifiedPrincipalContext`, or `ExternalIsolation*` bypasses.
   - **Gate E:** Constructs and owns a clean `AdmissionController` internally (`InstanceDrainCoordinator::with_controller`).
   - **Gate F:** Preserves Phase 1 bounded observation + Phase 2 non-blocking cancellation fan-out and bounded `std::thread::scope` force-close (`FfiManagedHandle::close` dispatches to `ffi_close` so unreported count-only cleanup obligations fold into `unresolved_cleanups`).
   - **Gate G:** `SupervisorInner::ffi_register_worker` checks `coordinator_draining` atomically before `cancellation`, immediately returning `CoreError::InstanceDraining` once `begin_drain()` flips the flag (even during `grace_period`).
   - **ADR-0014:** Exposes `retire_reconciled_*`, `prune_reconciled_connections`, `failed_reconciled_retired_count`, `historical_failure_summaries`, `dropped_historical_failure_summaries`, and `DrainReport.failed_reconciled_before_drain`.
2. **Callback-Free PyO3 Bindings (`crates/kaiwen-python/src/draining.rs`) & Python Facade (`src/kaiwen_gateway/core/experimental_draining.py`):**
   - Zero `Py<PyAny>` stored in Rust (verified clean across `Py_FinalizeEx`).
   - All blocking calls (`drain()`, `pending.finish()`, `wait_stopped*()`, and mutex-guarded methods) release the GIL via `py.detach(...)` inside `run_guarded(...)`.
   - `_NativePendingDrain::finish()` drops its handle mutex BEFORE invoking blocking `handle.finish()`, and dropping an unconsumed `_NativePendingDrain` fails closed to `STOPPED` (`DrainFailed`) without prematurely releasing active leases.
   - Lock-safe `__repr__` uses `try_state_nonblocking()` and emits zero identity labels.

---

## 2. Installed-Wheel Qualification Coverage (`tests/test_gw2_9_stateful_draining.py`)

- `test_gw29_gate_g_rejects_register_worker_and_admission_during_grace_period`
- `test_gw29_concurrent_admit_vs_begin_drain_linearization`
- `test_gw29_gil_detachment_during_pending_finish_and_unconsumed_drop_fail_closed`
- `test_gw29_adr0014_2000_cycle_failed_confirmed_clean_compaction_and_unresolved_guard`
- `test_gw29_py_finalize_ex_secret_safe_diagnostics_and_cross_coordinator_isolation`

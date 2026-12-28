# GW2.8 Experimental Stateful `ConnectionSupervisor` Pilot Report (`WP-10`–`WP-17`)

> **Date:** 2026-12-28  
> **Baseline:** Post-PR #115 (`GW2.7` Bounded Failure Accounting, `12353f89eb91ae035f561ed511193ab04b39e387`)  
> **Status:** Isolated Experimental Opt-In Pilot (Python `kaiwen-gateway==0.1.0b2` remains default & authoritative)

---

## 1. Architecture & Security Authority Boundaries

1. **Narrowly Scoped `#[doc(hidden)]` Core Bridge (`crates/kaiwen-core/src/supervisor.rs`):**
   - Gated behind default-off Cargo feature `experimental-ffi-supervisor = ["experimental-ffi-admission"]`.
   - Reuses `FfiPilotLease` via `ManagedLease::FfiPilot(FfiPilotLease)` without ever constructing or exposing `VerifiedConnectionContext`, `VerifiedPrincipalContext`, or `ExternalIsolationDecision`.
   - Preserves `#![forbid(unsafe_code)]`, zero external runtime dependencies in `kaiwen-core`, and `P1-A` / `P1-C` / `P1-D` lease quarantine and synchronized outcome publication invariants.
2. **Exclusive Lease Transfer (`crates/kaiwen-python/src/admission.rs::take_owned_pilot_lease`):**
   - Constructing `_NativeConnectionSupervisor` / `_NativePrincipalSupervisor` validates `LifecyclePolicy` first, then atomically transfers `FfiPilotLease` out of `_NativeAdmissionController`'s `owned_leases` map after verifying `is_principal` kind match and live `L2` activity.
   - Detached `_NativeLeaseHandle` cannot construct a second supervisor and cannot prematurely release capacity around the supervisor.
3. **Callback-Free Worker & Cleanup Accounting (`crates/kaiwen-python/src/supervisor.rs` + `src/kaiwen_gateway/core/experimental_supervisor.py`):**
   - Zero `Py<PyAny>` stored in Rust (verified clean across `Py_FinalizeEx`).
   - `WorkerHandle` (`FfiPilotWorkerToken`) `Drop` **never** decrements `outstanding_workers` and **never** attests worker exit; it only signals cooperative cancellation so abandoned handles keep the lease retained and quarantined on final supervisor drop.
   - Count-only `register_cleanup_obligation()` + `record_cleanup_result()` during `CLOSING` folds any unreported obligations into `unresolved_cleanups` at `close()`, preventing `ConfirmedClean` fabrication.
   - All Rust mutex/condvar waits (including `close()`'s bounded `cleanup_timeout`) execute under `py.detach(...)` inside `run_guarded(...)`.
   - `__repr__` uses non-blocking `try_state_nonblocking()` and emits zero identity labels (`connection_id`, `tenant_id`, `call_id`, `principal_id`).

---

## 2. Installed-Wheel Qualification Coverage (`tests/test_gw2_8_stateful_supervisor.py`)

- `test_gw28_lease_transfer_exclusivity_and_bypass_rejection`: verifies kind mismatch rejection without consumption, detached handle non-release, double-use rejection, released-lease rejection, and clean close release.
- `test_gw28_abandoned_worker_never_attests_termination_and_quarantines_on_drop`: verifies abandoned `WorkerHandle` keeps `active_workers == 1`, fails `close()` with `FAILED/TIMEOUT/UNVERIFIED_OR_UNRESOLVED`, retains lease, and triggers `P1-A` quarantine on supervisor drop.
- `test_gw28_cleanup_accounting_anti_fabrication_and_quarantine_vs_reconciled`: verifies anti-fabrication guards, `FAILED_RESOURCE_UNRESOLVED` quarantine, unreported obligation folding, and `FAILED_BUT_RESOURCE_VERIFIED` clean lease release.
- `test_gw28_cross_controller_isolation_and_secret_safe_repr`: verifies independent controllers with identical `connection_id` and zero secret/identity leakage in `repr(...)`.
- `test_gw28_gil_detachment_under_contended_close_and_principal_parity`: verifies GIL detachment during blocking `close()` wait, concurrent `repr()`, and principal supervisor parity.
- `test_gw28_py_finalize_ex_clean_subprocess_exit`: verifies clean interpreter exit (`returncode == 0`) with live native supervisors, workers, and quarantined leases.

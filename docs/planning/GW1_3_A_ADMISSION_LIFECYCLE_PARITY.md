# GW1.3-A Admission & Lifecycle Foundation Parity and Dependency Record

- **Status:** Complete — merged in `PR #93` (`33d949419b1639cf66efe877a388b905adea51e0`); downstream `GW1.3-B1` (`PR #94` / `d73826c9edc1f48972296252105ff699fb94069b`) and `GW1.3-B2` (`PR #95` / `f5819c9b40768a593a0872b071a316c6242c3583`) are also Complete.
- **Frozen Scope:** Bounded sub-slice `GW1.3-A` of `GW1.3` (`G03`, `G17`); `GW1.3-B` (`ConnectionSupervisor` execution, `InstanceDrainCoordinator`, `CoreTelemetrySnapshot`) is documented in [`GW1_3_B_SUPERVISOR_AND_DRAIN_DESIGN.md`](GW1_3_B_SUPERVISOR_AND_DRAIN_DESIGN.md)
- **D10 Policy:** Zero external Rust runtime dependencies (pure `std`); dev-only `serde_json = "=1.0.157"` unchanged; `#![forbid(unsafe_code)]` preserved

## Rust / Python Parity Matrix (GW1.3-A)

| Capability | Python Authority | Rust `kaiwen-core` (`GW1.3-A`) | Status / Notes |
| :--- | :--- | :--- | :--- |
| Global & per-tenant capacity ceilings | `AdmissionController` (`core/admission.py`) | `admission::AdmissionController` | Exact parity (`from_config`, `with_limits`, `Default`) |
| Shared call + principal capacity pool | `acquire()` + `acquire_principal()` | `acquire()` + `acquire_principal()` | Exact parity over one lock-protected pool |
| Atomic check order | Duplicate -> Global -> Tenant -> Reserve | Duplicate -> Global -> Tenant -> Reserve | Exact parity; zero mutation on rejection |
| Immutable capacity snapshot | `AdmissionSnapshot` | `admission::AdmissionSnapshot` | Exact parity (`active_connections`, `available_capacity`, `max_concurrent_connections`, `max_connections_per_tenant`, `active_tenants`) |
| Exactly-once idempotent release | `AdmissionLease.release()` / `PrincipalAdmissionLease.release()` | `AdmissionLease::release()` / `PrincipalAdmissionLease::release()` | Exact parity (`Ok(true)` first, `Ok(false)` subsequent) |
| Stale-lease isolation | Object identity (`active is lease`) | Monotonic `LeaseToken(u64)` | Equivalent safety; stale lease cannot release reused `connection_id` |
| Cross-controller lease rejection | `InvalidLeaseError` | `CoreError::InvalidLease` via `release_lease` / `release_principal_lease` | Exact parity; `is_active_lease` returns `Ok(false)` |
| Tenant-count pruning | Pop tenant key at count `0` | `HashMap::remove` at count `0` | Exact parity (bounded memory) |
| Lock poison handling | N/A (single-loop `asyncio.Lock`) | `CoreError::AdmissionStatePoisoned` | Fail-closed; never silently resets accounting state |
| Error & `Debug` secret safety | Raw IDs in some admission errors | Raw IDs omitted from `CoreError` and `Debug` | Intentional security improvement |
| `ConnectionState` & transition matrix | `ConnectionState` + `_ALLOWED_TRANSITIONS` (`core/lifecycle.py`) | `lifecycle::ConnectionState` + `ConnectionLifecycleStateMachine` | Exact 8-state matrix parity |
| `TerminalReason` & safe summaries | `TerminalReason` + `_SAFE_REASON_SUMMARIES` | `lifecycle::TerminalReason::safe_summary()` | Exact string parity |
| `ConnectionOutcome` immutability | `ConnectionOutcome` | `lifecycle::ConnectionOutcome` + `TerminationConfirmation` | Parity + explicit type-level distinction between logical terminal state and confirmed termination |
| `LifecyclePolicy` validation | `startup_timeout=5.0`, `cleanup_timeout=5.0`, finite `> 0` | `lifecycle::LifecyclePolicy::new` / `from_seconds` | Exact parity |
| Worker supervision & drain | `ConnectionSupervisor`, `InstanceDrainCoordinator` | **Not implemented in GW1.3-A** | Deferred to `GW1.3-B` per authorized slice boundary |

## Dependency Inventory (Unchanged from GW1.2)

- **Runtime `[dependencies]`:** None (`0` external crates).
- **Dev `[dev-dependencies]`:** `serde_json = "=1.0.157"` (transitives: `itoa 1.0.19`, `memchr 2.8.4`, `serde_core 1.0.230`, `zmij 1.0.23`; `0` advisories).

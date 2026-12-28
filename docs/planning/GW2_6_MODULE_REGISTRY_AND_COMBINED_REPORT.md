# KAIWEN GATEWAY — Experimental `ModuleRegistry` & Combined Stateful Native Qualification Report (`GW2.6`)

> **Status:** `DRAFT — AWAITING MAINTAINER ACCEPTANCE (UNMERGED)`  
> **Scope:** Isolated experimental descriptor-oriented `NativeDescriptorRegistry` (`WP-13`–`WP-16`), combined coexistence qualification with `NativeAdmissionController` + stateless validators (`WP-17`), proposed `ADR-0014` for bounded `Failed/ConfirmedClean` accounting (`WP-18`), and staged `ConnectionSupervisor`/`InstanceDrainCoordinator` migration decision packet (`WP-19`).  
> **Non-Production Boundary:** Pure Python `kaiwen-gateway==0.1.0b2` remains the default authoritative runtime (`backend="python"`). Neither `NativeAdmissionController` nor `NativeDescriptorRegistry` is wired into live Gateway ingress or dispatch. `ADR-0012`, `ADR-0013`, and `ADR-0014` remain `Proposed`.  
> **Verified `main` Baseline:** `2866678c777f1f6189007a3671e19705a5aee4ba` (`PR #113` — Experimental `AdmissionController` pilot merged, 10/10 post-merge CI PASS).

---

## 1. Descriptor-Oriented `ModuleRegistry` Architecture (`WP-13`–`WP-15`)

- **Rust Binding (`crates/kaiwen-python/src/registry.rs`):**
  - `#[pyclass(frozen)] _NativeModuleRegistry` wrapping `Mutex<RegistryBridgeState>` (`closed: bool`, `core: kaiwen_core::registry::ModuleRegistry`).
  - Zero `Py<PyAny>`, zero executable `GatewayModule` objects, zero Python callbacks, zero background threads, `#![deny(unsafe_code)]` with zero hand-written `unsafe`.
  - Exact 3-field `ModuleDescriptor` (`module_id`, `contract_version`, `description`) and strictly append-only semantics (no invented `unregister`/`remove`/`replace`).
  - Bounded O(1) length checks via `extract_bounded_str` (`module_id <= 64`, `contract_version <= 64`, `description <= 256`) while holding the GIL; all lock + Core operations run inside `run_guarded(|| py.detach(|| ...))`.
  - Preserves `module_id` in `NativeRegistryError("UnsupportedContractVersion", module_id)` and enforces fail-closed `RegistryClosed` / `RegistryStatePoisoned`.
- **Isolated Python Facade (`src/kaiwen_gateway/core/experimental_registry.py`):**
  - `NativeDescriptorRegistry(backend="python" | "native")` (`"python"` default, `"auto"` forbidden, zero silent fallback, immutable backend per instance).
  - Owned copy-in/copy-out snapshots (`tuple`, `MappingProxyType`) so mutating Python inputs or outputs cannot alter native registry state.
  - Non-throwing `__contains__` (`in`) on malformed/non-string IDs while still failing closed on closed/poisoned registries.

---

## 2. Installed-Wheel Provenance & Qualification Results (`WP-16` & `WP-17`)

- **Installed Wheels (`venv_gw26`, `site-packages` verified, Python `3.12.13`, Windows 11 `AMD64`, 12 logical cores):**
  - `kaiwen_gateway-0.1.0b2-py3-none-any.whl`: SHA-256 `7c1c80a2c2bbfee49ce9dbff2fd2cc9b7a2e58f456bce12b8b15f77cd90cc57c`
  - `kaiwen_gateway_native-0.1.0b2-cp311-abi3-win_amd64.whl`: SHA-256 `29423eb5b54151397c005ba625675e850989a6e6ffcba99e3e2efc307f4ea2b6`
- **Installed-Wheel Acceptance & Coexistence Tests (`KAIWEN_REQUIRE_NATIVE=1`):** **`27 / 27` PASSED** (`tests/test_gw2_3a_native_backend.py`, `tests/test_gw2_5_stateful_admission.py`, `tests/test_gw2_5_admission_oracle.py`, `tests/test_gw2_6_module_registry_and_combined.py`).
- **Independent Registry Differential (`docs/planning/artifacts/gw2_6_registry_qualification.json`):**
  - **`11 / 12` `EXACT_PARITY`**, **`1 / 12` `DOCUMENTED_INTENTIONAL_DIFFERENCE`** (Rust rejects lone UTF-16 surrogates `\ud800` in `description` as `InvalidModuleDescriptorError` while Python accepts them), **`0` `UNEXPECTED_DIFFERENCE`**.
- **Registry Stress (`gw2_6_registry_qualification.json`):**
  - `attempted_operations = 120,000` (`expected_successes = 90,004` + `expected_rejections = 29,996`, `unexpected_failures = 0`), `retained_descriptors_before_close = 16`, `170,697.0 ops/s` (`0.703 s`), all 6 per-metric OS counters `status = "measured"`.
- **Continuous 1,800-Second Combined Stateful Soak (`docs/planning/artifacts/gw2_6_combined_soak_1800s.json`):**
  - **`COMBINED_QUAL_STATUS=PASS`** (`failures = []`, `partial = []`)
  - `actual_duration_s = 1800.02`, `samples_collected = 179` (`10.0 s` interval)
  - `attempted_operations = 464,313,500` (`expected_successes = 371,450,800` + `expected_rejections = 92,862,700`, `unexpected_failures = 0`), sustained **`257,949.1 ops/s`** across 4 concurrent threads running Admission + Registry + Stateless validation concurrently
  - Separate state tracking: `final_admission_active_reservations = 0` (`max = 3` during soak), `final_registry_descriptor_count = 16` (`min = 16`, `max = 16`), **`29 / 29`** clean `Py_FinalizeEx` subprocess exits
  - **Bounded OS Resource Observations (179 samples, all 6 per-metric counters `status = "measured"`):**
    - RSS: `31.766 MB` (start) -> `31.926 MB` (first) -> `7.875 MB` (mid) -> `7.309 MB` (last) -> `7.363 MB` (end), `peak_max = 32.805 MB` (no unbounded RSS growth observed across the measured 30-minute window).
    - Threads: `os_threads` `7 -> 5..11 -> 2`; `python_threads` `1 -> 5 -> 1`.
    - Handles: `193 -> 193..203 -> 189`.
    - CPU Time: `0.5781 s -> 1397.6094 s`.

---

## 3. Objective `ModuleRegistry` Performance Results (5 Reps × 1,000 Iters)

All four workloads are slower across Python FFI than pure Python dict lookups due to owned-copy `String` marshalling and frozen `ModuleDescriptor` dataclass reconstruction; these negative ratios are reported transparently without weakening ownership semantics:

| Workload | Python p50 / p95 / p99 (`us`) | Native p50 / p95 / p99 (`us`) | Native/Python p50 Ratio |
| :--- | :---: | :---: | :---: |
| `registry_construction` | **`0.5 / 0.6 / 2.9`** (`649.1k/s`) | `2.3 / 3.9 / 34.5` (`193.1k/s`) | **`0.217x` (slower — FFI + Mutex/BTreeMap alloc)** |
| `lookup_get` | **`0.8 / 1.0 / 2.9`** (`725.7k/s`) | `2.6 / 3.6 / 45.4` (`168.0k/s`) | **`0.308x` (slower — FFI + String clone + dataclass rebuild)** |
| `duplicate_rejection` | **`5.4 / 10.3 / 69.1`** (`129.5k/s`) | `6.2 / 10.3 / 47.2` (`115.1k/s`) | **`0.871x` (slower — FFI exception translation)** |
| `snapshot_descriptors_16` | **`0.5 / 0.5 / 0.7`** (`1,350.3k/s`) | `20.6 / 59.1 / 324.6` (`34.1k/s`) | **`0.024x` (slower — 16×3 String clones + 16 dataclasses)** |

---

## 4. Deferred Core Failure Accounting (`WP-18`) & Supervisor/Drain Migration Prep (`WP-19`)

- **Proposed `ADR-0014` (Read-Only, NOT Implemented):** [`docs/decisions/0014-bounded-failed-confirmed-clean-accounting.md`](../decisions/0014-bounded-failed-confirmed-clean-accounting.md) — documents existing reproduction (`r2_repeated_failed_but_resource_verified_retains_entries_per_core_contract_while_releasing_leases`), three-tier ownership separation, overflow/idempotence/concurrency/readiness/`ShutdownOutcome` options (without silently redefining `Clean`), and 7 red-first regression tests.
- **Staged Supervisor/Drain Migration Architecture (Read-Only, NOT Implemented):** [`docs/planning/GW2_6_SUPERVISOR_DRAIN_MIGRATION_ARCHITECTURE.md`](./GW2_6_SUPERVISOR_DRAIN_MIGRATION_ARCHITECTURE.md) — explains `Gate E` coupling, callback-free Stage 2 design keeping `Py<PyAny>` out of Rust, GIL/`Condvar`/cancellation/`Py_FinalizeEx` mitigations, and 10 red-first regression tests.

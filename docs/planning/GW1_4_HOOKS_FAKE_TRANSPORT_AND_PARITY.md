# GW1.4 — Veto-Only Hooks, Fake Transport & Golden Parity (`G15`, `G16`)

- **Status:** **Complete** — merged in `PR #97` (`d74b19cde2c3040804c7afe29beb33ff268f46b1`); post-merge 7/7 CI verified (`Rust CI` `49414339855` + `Fast CI` `49414339838`); **GW1 Rust Core Pilot Closed** (`GW2`–`GW8` remain `Not started` pending separate maintainer authorization)
- **Verified Baseline:** `main` at `b7ccb5fbc850707b646c7bdc0ba1bfdd9bd11b3e` (`GW1.3` PR `#95` / `#96` Complete)
- **Frozen Scope:** `G15` (extension hook boundary), `G16` (security & secret-safe boundaries), and remaining `GW1` pilot exit criteria
- **Authoritative Runtime:** Python `kaiwen-gateway==0.1.0b2` remains the default runtime
- **D10 Policy:** Zero external Rust runtime dependencies (pure `std`, `#![forbid(unsafe_code)]`); dev-only `serde_json = "=1.0.157"` unchanged

---

## 1. Existing Python Behavior vs. New Rust Hook Functionality

Python `kaiwen-gateway==0.1.0b2` Core (`src/kaiwen_gateway/core/`) has **no** equivalent `ConnectionHook` / `HookRegistry` API. Therefore:
- `crates/kaiwen-core/src/hooks.rs` is explicitly classified as **new `GW1.4` Rust Core functionality (`G15`)**, NOT Python hook parity.
- Existing Python Core contracts (`config`, `identity`, `registry`, `admission`, `lifecycle`, `supervisor`, `draining`) remain authoritative for parity checks.

---

## 2. Design Gate H — Veto-Only Hook Authority & Trust Boundaries

| Stage | Invocation Point | Input | Return | Order | Failure / Panic Semantics |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `before_connect` | Step 2: after `ConnectionId` syntax validation, **before** auth & admission | `&PreConnectView` (sanitized metadata only: validated `connection_id`, `ConnectionKind`, boolean claim-presence flags, `claimed_scope_count`; **zero** raw tokens/secrets/claims) | `HookDecision` (`Continue` \| `Veto(HookVetoReason)`) | FIFO | Veto or `panic=unwind` fails closed (`CoreError::HookVetoed`); **0** capacity allocated |
| `after_authorize` | Step 6: **after** authoritative `resolve_verified_*`, **before** coordinator admission | `&AuthorizedConnectionView` (read-only borrow of `VerifiedConnectionContext` or `VerifiedPrincipalContext`) | `HookDecision` (`Continue` \| `Veto(HookVetoReason)`) | FIFO | Veto or `panic=unwind` fails closed (`CoreError::HookVetoed`); **0** capacity allocated |
| `on_connected` | Step 8: **after** `InstanceDrainCoordinator::admit_*`, **before** worker startup | `&AuthorizedConnectionView` (read-only borrow) | `HookDecision` (`Continue` \| `Veto(HookVetoReason)`) | FIFO | Veto or `panic=unwind` triggers mandatory rollback: close supervisor (`TerminalReason::Cancelled`), release/quarantine lease, notify `on_disconnect` once, **0** workers started |
| `on_disconnect` | Step 10: **after** terminal `ConnectionOutcome` & cleanup/lease accounting | `&DisconnectEvent` (read-only `connection_id`, `kind`, `&ConnectionOutcome`) | `()` (observational only) | LIFO | Panic isolated via `catch_unwind`; never vetoes cleanup, never skips remaining hooks, never alters lease accounting |

### Mandatory Security & Execution Invariants
1. **Veto-Only Authority:** `HookDecision` carries zero authority-bearing fields. Hooks cannot mint `VerifiedConnectionContext`/`VerifiedPrincipalContext` (enforced via `pub(crate)` constructors and compile-fail doctests), escalate scopes, alter tenant bindings, override failed authenticators/authorizers, or bypass coordinator admission/drain state.
2. **Trusted In-Process Extension & `on_connected` Side-Effect Boundary:** Hooks are trusted in-process host extensions. `on_connected` hooks MUST NOT spawn untracked external workers or resources that evade supervisor cleanup and lease accounting. Core cannot automatically roll back arbitrary unobserved host-side side effects; rollback governs Core-managed supervisors, registered LIFO cleanup callbacks, and coordinator-owned capacity leases.
3. **Explicit Rollback Classification & Separate Managed vs. Quarantine Recovery (`P1` / `P2-A` / `P2-B`):**
   - `RollbackStatus` strictly separates four outcomes:
     - `ReleasedClean(outcome)`: `Closed` + `ConfirmedClean` + lease released.
     - `ReleasedWithFailedOutcome(outcome)`: logical `Failed` (e.g. `FailedButResourceVerified`) + `ConfirmedClean` + lease released (not misclassified as unresolved).
     - `UnresolvedRetained { outcome, supervisor }`: resources unresolved or lease still conservatively retained.
     - `RollbackFailed { error, supervisor }`: rollback execution error (never silently discarded).
   - `InstanceDrainCoordinator::request_external_isolation_handoff(&conn_id, &authorizer, &boundary)` preserves exact reservation-generation binding and `ExternalIsolationAuthorizer` authority without exposing unrestricted admission handles:
     - Live managed supervisor recovery increments `managed_isolation_recovered_total` and emits `TelemetryEvent::ManagedIsolationRecovered` (leaving `quarantined_recovered_total` strictly for dropped/quarantined leases).
     - Quarantined-lease fallback increments `quarantined_recovered_total` and emits `TelemetryEvent::QuarantinedConnectionRecovered`.
4. **Bounded Instance-Local Registry:** `HookRegistry` has no global mutable state, enforces `1..=MAX_REGISTERED_HOOKS` (`32`), validates canonical lowercase ASCII `HookName` (`1..=64`), rejects duplicate names, and fails closed (`CoreError::HookRegistryPoisoned`) if its mutex is poisoned.
5. **Zero Locks Held During Callbacks:** `HookRegistry` clones `Arc<dyn ConnectionHook>` under its internal mutex, drops the lock immediately, and executes callbacks strictly outside `L1`, `L2`, `L3`, and the registry lock (re-entrancy safe).
6. **Honest Execution & Panic Limitations:**
   - `MAX_REGISTERED_HOOKS` bounds hook count, **not** synchronous callback execution time; a synchronous hook may block indefinitely.
   - `std::panic::catch_unwind` isolates Rust `panic=unwind` only; it does **not** intercept `panic=abort`, process termination, or native crashes.

---

## 3. Design Gates I & J — 10-Step Orchestration & Fake Transport Worker Fidelity

The dev/test-only `FakeTransportHarness` (`crates/kaiwen-core/tests/common/fake_transport.rs`) exercises real `kaiwen-core` modules with zero HTTP, WebSocket, Tokio, or external broker dependencies in exact order for both `Call` and `Principal` connections:

1. Receive untrusted `SimulatedConnectRequest`.
2. Validate `ConnectionId` and run `hooks.run_before_connect(&PreConnectView)`.
3. Authenticate provider via `ProviderAuthenticatorPort`.
4. Authorize tenant & scopes via `CallAuthorizationPort` / `PrincipalAuthorizationPort`.
5. Resolve `VerifiedConnectionContext` / `VerifiedPrincipalContext` via `resolve_verified_*`.
6. Run `hooks.run_after_authorize(&AuthorizedConnectionView)`.
7. Admit through `InstanceDrainCoordinator::admit_connection()` / `admit_principal_connection()` (always revalidating drain state and capacity after arbitrary hook callbacks).
8. Run `hooks.run_on_connected(&AuthorizedConnectionView)` with mandatory rollback on veto/panic.
9. Start simulated worker via coordinator-linearized `start_workers_for_call` / `start_workers_for_principal` (`Gate G`), rolling back if drain began concurrently.
10. Move `WorkerGuard` directly into the simulated worker thread; call `guard.finish(WorkerExitStatus)` **only** upon actual simulated worker termination; register the session and immediately run post-registration terminal-outcome reconciliation strictly outside all locks (`P2-C`); join all worker threads cleanly (zero detached threads).
   - *Disconnect notification guarantee:* `AtomicBool::swap` enforces **at-most-once** `on_disconnect` delivery under all concurrent `close()` / `drain()` / registration interleavings. Under cooperative execution where teardown reaches a terminal `ConnectionOutcome`, post-registration reconciliation ensures the notification is not lost across connect/drain races; non-cooperative blocking teardown or process crash before a terminal outcome does not fire `on_disconnect`.

> **Future `GW2`+ Runtime Adapter Requirement (`WorkerGuard` Fidelity):** Async/network adapters in `GW2`+ MUST bind each `WorkerGuard` to the actual underlying task/socket/resource lifetime and release it only when termination is observed, never prematurely on timeout or handle drop. A fake transport validates Core integration contracts, **not** real socket behavior or production readiness.

---

## 4. Design Gate K — `tests/fixtures/gw0_golden_v1.json` Inventory & Classification

`tests/fixtures/gw0_golden_v1.json` remains frozen and unmodified.

| Fixture Section | Vector / Entry Count | Classification | Coverage Status |
| :--- | :---: | :--- | :--- |
| `fixture_schema_version` (`"gw0.golden.v1"`) | 1 | Applicable to `GW1` | Covered (`GW1.2` + `GW1.4`) |
| `versions.core_contract_version` & `supported_contract_versions` | 2 | Applicable to `GW1` | Covered (`GW1.2` + `GW1.4`) |
| `core_defaults` (5 Core config fields) | 5 | Applicable to `GW1` | Covered (`GW1.2`, `GW1.3-A`, `GW1.4`) |
| `negative_vectors.invalid_identities` | 4 | Applicable to `GW1` | Covered (`GW1.2`) + **newly replayed through `FakeTransportHarness` in `GW1.4`** |
| `source_package_version` / `versions.package_version` (`0.1.0b2`) | 2 | Metadata / Python baseline | Verified as baseline reference; unchanged |
| `versions` (Voice/Events/Notifications/WS protocol versions) | 6 | Outside `GW1` (`GW2`–`GW4`) | Explicitly excluded from `GW1` |
| `cli` (`subcommands`, `version_output`) | 4 | Outside `GW1` (`GW2`) | Explicitly excluded from `GW1` |
| `endpoints` (5 HTTP/WS paths) | 5 | Outside `GW1` (`GW2`) | Explicitly excluded from `GW1` |
| `limits` (Events/Notifications/PCM16LE wire limits) | 5 | Outside `GW1` (`GW3`–`GW4`) | Explicitly excluded from `GW1` |
| `notifications_recipient_topic_vectors` | 3 | Outside `GW1` (`GW3`) | Explicitly excluded from `GW1` |
| `negative_vectors.protected_notification_wildcards` | 3 | Outside `GW1` (`GW3`) | Explicitly excluded from `GW1` |
| `negative_vectors.rejected_events_client_commands` | 2 | Outside `GW1` (`GW3`) | Explicitly excluded from `GW1` |
| `public_exports` (Python module `__all__` snapshots) | 11 modules | Python surface inventory (`GW2` FFI parity) | Preserved untouched; Rust Core intentionally makes `bind_verified_*` `pub(crate)` for `P1-A` provenance safety |

**Totals for `GW1`-Applicable Normative Vectors:** `12/12` passing directly in `GW1.4` (`gate_k_golden_fixture_inventory_classification_and_gw14_replay`: `1` schema version + `2` contract versions [`core_contract_version` + `supported_contract_versions`] + `5` Core defaults + `4` invalid identity negative vectors replayed through `FakeTransportHarness`), in addition to existing `GW1.2`/`GW1.3-A` coverage. Excluded `GW2`–`GW4` sections are explicitly not claimed as covered by `GW1`.

### Intentional Security Improvements vs. Python `v0.1.0b2`
- `bind_verified_connection_context` / `bind_verified_principal_context` are `pub(crate)` in Rust (enforcing authenticate-before-authorize provenance).
- `CoreError` and `Debug` omit raw unknown config keys, raw malformed identity inputs, raw `connection_id`, and raw `tenant_id`.
- Unresolved worker/cleanup obligations retain or quarantine admission leases rather than releasing capacity while live work may still run.
- `TerminalOutcomeBreakdown` provides a fixed `[u64; 63]` zero-allocation enum-indexed breakdown (`G17`).

---

## 5. GW1 Pilot Exit Checklist (Closed & Verified)

- [x] `GW1.1` Rust workspace, toolchain pinning, `#![forbid(unsafe_code)]`, additive CI (`PR #91` / `607da3c`)
- [x] `GW1.2` Core config, identity/scope/binding provenance, registry, security policy ports (`PR #92` / `967163f`)
- [x] `GW1.3` Admission, lifecycle state machine, termination-gated supervisor, drain coordinator, bounded G17 telemetry & truthful readiness (`PR #93`/`#94`/`#95`/`#96`)
- [x] `GW1.4` Veto-only hooks, fake transport harness, 22-scenario security/concurrency matrix, R1/R2 rollback & recovery consistency, and Gate K `12/12` applicable golden vectors (`PR #97` / `d74b19cde2c3040804c7afe29beb33ff268f46b1`; `78/78` Rust tests, `7/7` post-merge CI)
- [x] Zero mandatory external infrastructure (`0` runtime Rust crates, `0` required Redis/DB/brokers) — verified locally & via post-merge CI (`Rust CI` `49414339855`, `Fast CI` `49414339838`)

> **Accepted GW1 Pilot Limitations:** `GW1` establishes pure-`std` Rust Core contracts (`G01`/`G02`/`G03`/`G15`/`G16`/`G17`) with an in-process fake transport harness. It does **not** establish real HTTP/WebSocket transport behavior, Python FFI/ABI wheel packaging, Linux `SIGTERM` process draining (`#75`), or production readiness — all of which remain gated on `GW2`–`GW8`. Python `kaiwen-gateway==0.1.0b2` remains the authoritative default runtime.

### Remaining `GW2` Migration Prerequisites (Not Started — Requires Separate Authorization)
1. Maintainer decision on **`ADR-0012` / `D02`** (Python FFI / `PyO3` / `maturin` wheel ABI & pure-Python fallback distribution).
2. Maintainer decision on **`ADR-0013` / `D06` / `D07`** before any TLS/PQC/KMS runtime dependency.
3. Dependency review (`D10`) for async runtime & HTTP/WS server crates (`tokio`, `axum`, `tower`).
4. Real network transport parity (`/health`, `/ready`, `/ws/synthetic/v1`, `/ws/synthetic-media/v1`, `/ws/events/v1`) and Linux `SIGTERM` process verification (`#75`).

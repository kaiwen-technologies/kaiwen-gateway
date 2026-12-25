# KAIWEN GATEWAY — GW2.3 Native Python Integration, Packaging & D10 Decision Packet

> **Document Status:** `SCOPED GW2.3 DESIGN — APPROVED FOR GW2.3-A/B/C EXECUTION`  
> **Baseline `main`:** `936473a3b537649340c92aa8d3e296012e3a2c39` (`GW2.2` experimental synthetic transport pilot closed via `PR #107`)  
> **Authoritative Production Runtime:** Python `kaiwen-gateway==0.1.0b2` (`dependencies = []`, pure Python)  
> **Governance Status:** [`ADR-0012`](../decisions/0012-python-rust-compatibility-and-ffi-migration.md) (broader stateful/transport migration) and [`ADR-0013`](../decisions/0013-cryptographic-policy-and-pqc-readiness.md) remain **`Proposed`**. Scoped maintainer authorization covers **only** `D02` companion packaging (`kaiwen-gateway` pure Python + optional `kaiwen-gateway-native`), `D10` PyO3/Maturin category qualification (exact versions audited in WP-01), stateless `GW2.3-A/B/C` FFI, and explicit `python`/`native` backend selection (no `auto` mode).

---

## 1. Architectural Baseline & Alignment (§9)

GW2.3 introduces an **opt-in, stateless native Python binding boundary** on top of the verified `crates/kaiwen-core` crate without altering the existing pure-Python default runtime or public API (`src/kaiwen_gateway/`).

### Preserved Invariants
1. **Pure Python remains the default backend:** `pip install kaiwen-gateway` installs a zero-dependency pure-Python package (`dependencies = []`) on every Python 3.11+ platform with no Rust compiler or native binary required.
2. **Explicit opt-in native acceleration:** Native execution is never activated silently by mere installation unless explicitly selected (see §4).
3. **Dedicated binding crate (`crates/kaiwen-python`):** Isolates `PyO3` and any macro-generated FFI `unsafe` code from `crates/kaiwen-core` and `crates/kaiwen-transport`.
4. **Core purity preserved:** `crates/kaiwen-core` retains **0 external runtime dependencies** and **`#![forbid(unsafe_code)]`**; `crates/kaiwen-transport` retains **`#![forbid(unsafe_code)]`**.
5. **Zero import side effects:** Importing `kaiwen_gateway` or the optional native extension starts no network listeners, spawns no background threads/runtimes, requires no credentials, and performs no filesystem/network I/O.
6. **Independent versioning:** Package version (`0.1.0b2`), `CORE_CONTRACT_VERSION` (`"1.0"`), `SEMANTIC_CONTRACT_VERSION` (`"1.0"`), wire protocol versions, and Rust crate versions remain independently versioned per `ADR-0012`.

---

## 2. Packaging Architecture Comparison & Recommendation (§10)

### Candidate Architectures
- **Option A — Pure-Python `kaiwen-gateway` + Separate Optional Native Companion (`kaiwen-gateway-native`):**
  - `kaiwen-gateway` remains a pure-Python `py3-none-any` wheel built with `hatchling`, with an optional extra `native = ["kaiwen-gateway-native==<exact-or-compatible>"]`.
  - `kaiwen-gateway-native` is a separate `maturin`-built ABI3 (`cp311-abi3`) distribution providing the private native module `_kaiwen_gateway_native`.
- **Option B — Unified `kaiwen-gateway` Distribution with Platform Wheels + Pure-Python Fallback:**
  - Single PyPI package `kaiwen-gateway` publishes platform-specific ABI3 wheels (`win_amd64`, `manylinux`, `macosx_arm64`) plus a pure-Python `py3-none-any` wheel or sdist fallback.

### Structured 13-Dimension Evaluation

| Dimension | Option A: Separate Companion (`kaiwen-gateway-native`) | Option B: Unified Distribution |
| :--- | :--- | :--- |
| **1. Default install (`pip install kaiwen-gateway`)** | Always fetches tiny `py3-none-any` wheel; zero native code, zero C/Rust build risk. | Resolver prefers platform wheel over `py3-none-any` — silently installs native binary by default (violates explicit opt-in unless every wheel embeds pure-Python default). |
| **2. Optional extra resolution (`[native]`)** | Cleanly maps `kaiwen-gateway[native]` -> `kaiwen-gateway-native`. **Caveat:** an extras declaration alone does NOT guarantee installability on unsupported platforms; if no wheel matches and sdist is absent (or Rust is missing), `pip install kaiwen-gateway[native]` fails explicitly. | Extras cannot select a platform wheel of the same package; all users on supported platforms receive native binaries automatically. |
| **3. Unsupported platform behavior** | `pip install kaiwen-gateway` always succeeds (pure Python). `pip install kaiwen-gateway[native]` fails clearly at install time (no matching wheel) if sdist is omitted or Rust toolchain absent — never breaks pure-Python users. | If sdist requires `maturin`/Rust, unsupported platforms fail during `pip install kaiwen-gateway` unless a `py3-none-any` wheel is ALSO uploaded (which causes subtle resolver/hash-pinning friction with `uv`/`pip-compile`). |
| **4. Version synchronization** | Requires exact or tight-range pinning between `kaiwen-gateway` and `kaiwen-gateway-native` plus runtime ABI/contract version check at import. | Single version number; zero cross-package skew. |
| **5. Native module naming** | Private top-level module `_kaiwen_gateway_native` (avoids namespace-package collisions with `kaiwen_gateway/`). | Submodule `kaiwen_gateway._native` inside the same wheel. |
| **6. Import compatibility** | Identical public `kaiwen_gateway.*` API; facade imports `_kaiwen_gateway_native` lazily/optionally. | Identical public `kaiwen_gateway.*` API. |
| **7. Wheel size** | Pure-Python wheel stays `<100 KB`; native wheel (`~0.5–1.5 MB`) downloaded only by opt-in users. | Every supported-platform user downloads the larger native wheel even when using Python-only backend. |
| **8. ABI stability** | Single `cp311-abi3` wheel covers Python 3.11, 3.12, 3.13+ per OS/arch. | Same `cp311-abi3` advantage, but mixed `py3-none-any` + platform wheels complicates lockfile/hash workflows. |
| **9. Release complexity** | Two distributions to build/verify/publish on release, but pure-Python releases are never blocked by a native wheel build failure. | Single distribution, but any single-platform wheel failure blocks or degrades the entire `kaiwen-gateway` release. |
| **10. Supply-chain implications** | Strict blast-radius isolation: pure-Python users have zero Rust/native supply-chain exposure; native companion gets separate SBOM/audit/OIDC provenance. | Native binary supply chain is coupled to the primary package. |
| **11. Upgrade & downgrade behavior** | Explicit version pin (`kaiwen-gateway-native==X.Y.Z` or `>=X.Y.Z,<X.Y+1`) + runtime `NATIVE_CONTRACT_VERSION` check prevents mismatched partial upgrades. | Atomic single-package upgrade/downgrade. |
| **12. Offline / air-gapped installation** | Straightforward wheelhouse: mirror `py3-none-any` only, or add target-platform `kaiwen-gateway-native` wheel. | Requires mirroring per-platform wheels or `py3-none-any` explicitly. |
| **13. Source distribution (`sdist`) behavior** | `kaiwen-gateway` sdist stays pure `hatchling` (builds everywhere without Rust). `kaiwen-gateway-native` sdist is Rust/`maturin` (explicitly requires Rust `>=1.99.1` if built from source). | Unified sdist either forces Rust toolchain on all sdist builds or requires complex conditional build hooks. |

### Recommendation: **Option A (`kaiwen-gateway` pure Python + optional `kaiwen-gateway-native` companion)**
- **Rationale:** Option A is the only model that strictly preserves `ADR-0012` (`D02` Option A): zero-dependency pure-Python default (`hatchling`, `dependencies = []`), zero supply-chain or build-toolchain risk for pure-Python users, explicit opt-in via `pip install kaiwen-gateway[native]`, and clean failure semantics on unsupported platforms (pure Python always works; `[native]` fails fast with a clear missing-wheel error rather than silently compiling or breaking default installs).
- **Version-skew safeguard:** `kaiwen-gateway` pins `kaiwen-gateway-native` to an explicit compatible release range AND verifies `_kaiwen_gateway_native.NATIVE_ABI_CONTRACT == "1.0"` and `CORE_CONTRACT_VERSION == "1.0"` on load.

---

## 3. Proposed GW2.3-A — Stateless FFI Foundation (§11)

### Bounded Initial Surface (Stateless, Deterministic Only)
Bind **only** existing, verified stateless functions in `crates/kaiwen-core` — zero parallel business logic, zero stateful supervisors/drain coordinators/transport/replay caches, and **no token verification** (which involves secrets, clocks, replay state, and authorization authority and belongs in a separately reviewed slice):

| Python Public API (`kaiwen_gateway.core`) | Rust `kaiwen-core` Target | Input Types & Bounds | Return Type |
| :--- | :--- | :--- | :--- |
| `validate_tenant_id(value)` | `identity::TenantId::new` | `str \| TenantId` (`1..=64` ASCII, `IDENTITY_ID_PATTERN`) | `str` |
| `validate_connection_id(value)` | `identity::ConnectionId::new` | `str \| ConnectionId` (`1..=64` ASCII, `IDENTITY_ID_PATTERN`) | `str` |
| `validate_call_id(value)` | `identity::CallId::new` | `str \| CallId` (`1..=64` ASCII, `IDENTITY_ID_PATTERN`) | `str` |
| `validate_principal_id(value)` | `identity::PrincipalId::new` | `str \| PrincipalId` (`1..=64` ASCII, `IDENTITY_ID_PATTERN`) | `str` |
| `validate_provider_id(value)` | `identity::ProviderId::new` | `str \| ProviderId` (`1..=64` ASCII, `IDENTITY_ID_PATTERN`) | `str` |
| `validate_provider_call_ref(value)` | `identity::ProviderCallRef::new` | `str \| None` (`1..=128` ASCII, `PROVIDER_CALL_REF_PATTERN`) | `str \| None` |
| `validate_scope(value, *, field_name=...)` | `identity::PermissionScope::new` | `str \| PermissionScope` (`1..=64` ASCII, `SCOPE_NAME_PATTERN`) | `str` |
| `validate_scopes(values, *, field_name=...)` | `identity::ScopeSet::from_strs` | `Iterable[str \| PermissionScope]` (`<= 64` raw items, rejects `str`/`bytes`/`Mapping`) | `frozenset[str]` |
| `validate_module_id(value)` | `registry::ModuleId::new` | `str` (`1..=64` lowercase ASCII, `MODULE_ID_PATTERN`) | `str` |
| `validate_contract_version(version, *, module_id=None)` | `registry::validate_contract_version` | `str` (`{"1.0"}`; empty/whitespace -> `InvalidModuleDescriptorError`) | `str` |
| `validate_core_config(config)` / `CoreConfig.from_mapping(data)` | `config::validate_core_config` / `config::CoreConfig::from_mapping` | `CoreConfig` or `Mapping[str, object]` (known keys, `1..=10_000`, no `bool` as `int`) | `CoreConfig` |

### FFI Safety & Behavioral Contracts
- **Ownership Model:** Strictly copy-in / copy-out immutable primitives (`&str` -> validated `String` / `Vec<String>` / structured fields). Zero long-lived Rust heap objects or borrowed Python object references retained across calls.
- **Input Bounds (Pre-Allocation):** Inspect Python object type (`PyBool` rejected before `int` extraction!) and byte/sequence length BEFORE cloning into Rust heap allocations (`MAX_FFI_STRING_BYTES = 4096`, `MAX_FFI_MAPPING_ENTRIES = 64`, `MAX_ALLOWED_SCOPES = 64` with `islice(..., 65)`). Handle lone surrogates cleanly without leaking `UnicodeEncodeError`.
- **Exact Error Mapping:** Map `CoreError` variants deterministically to existing Python exception classes in `kaiwen_gateway.core.exceptions` (`CoreConfigurationError`, `InvalidIdentityError`, `InvalidScopeError`, `InvalidModuleIdError`, `UnsupportedContractVersionError`), preserving secret-safe messages (no raw unknown keys or caller-controlled secrets leaked).
- **Panic Containment:** Every `#[pyfunction]` wraps Rust execution in `std::panic::catch_unwind(AssertUnwindSafe(...))` and translates any unexpected panic into `RuntimeError("kaiwen native backend internal panic")` — **never unwind across FFI**.
- **GIL Policy:** Sub-microsecond stateless string/config validations run **with the GIL held** (releasing/reacquiring the GIL for nanosecond validations adds net overhead and risks dangling `&str` borrows); any future compute-heavy or blocking FFI call MUST extract owned Rust inputs first and release the GIL via `py.allow_threads(...)`.
- **Interpreter Shutdown & Thread Safety:** Zero global mutable state, zero background threads, zero `atexit` handles, and zero `Py<PyAny>` statics -> trivially safe across sub-interpreters, multi-threaded Python callers, and `Py_FinalizeEx` shutdown.

---

## 4. Native Backend Selection Contract (§12)

### Selection Modes (Explicit, Deterministic — No `auto` Mode in GW2.3)
1. **`python` (Default):** Pure-Python implementation. Always available; zero native imports attempted.
2. **`native` (Explicit Opt-In):** Requires `_kaiwen_gateway_native` to be installed, ABI-compatible, and initialized. Fails closed with a typed exception if unavailable, incompatible, or broken — **never silently falls back to Python**.

*(Note: Automatic backend selection (`auto`) is explicitly excluded from GW2.3.)*

### Strict 4-Way Failure Taxonomy
| Failure Category | Behavior in `python` | Behavior in `native` |
| :--- | :--- | :--- |
| **1. Native module unavailable (`ModuleNotFoundError`)** | N/A | Raise `NativeBackendUnavailableError` (fail closed) |
| **2. Native module incompatible (ABI / `CORE_CONTRACT_VERSION` mismatch)** | N/A | Raise `NativeBackendIncompatibleError` (fail closed) |
| **3. Native module initialization / missing symbol failure (`ImportError` / loader error)** | N/A | Raise `NativeBackendLoadError` (fail closed) |
| **4. Native execution failure (validation error or internal panic)** | N/A | Propagate exact Python `CoreError` subclass (or `RuntimeError` on panic) — **NEVER retry in Python** |

### Non-Negotiable Safety Rules
- **No silent cross-backend retry:** A failed or partially executed call MUST NEVER be silently retried on the other backend.
- **No security weakening via fallback:** Fallback may never downgrade validation strictness, exception types, or secret-redaction guarantees.
- **Bounded Diagnostic Interface:** Expose `get_backend_info() -> BackendInfo` (frozen dataclass with fixed fields: `requested_mode`, `active_backend`, `native_available`, `native_crate_version`, `core_contract_version`, `fallback_reason` — zero secrets, zero unbounded strings).

---

## 5. Proposed GW2.3-B — Native Packaging & CI Matrix (§13)

### Staged Platform Matrix
| Target | Classification | Build Tooling | CI Verification |
| :--- | :--- | :--- | :--- |
| **Linux `manylinux_2_28` `x86_64`** | **Tier 1 (Proposed Supported)** | `maturin` (`abi3-py311`) | Native build + import + differential tests (Py 3.11–3.13) |
| **Windows `x86_64` (`win_amd64`)** | **Tier 1 (Proposed Supported)** | `maturin` (`abi3-py311`) | Native build + import + differential tests (Py 3.11–3.13) |
| **Linux `manylinux_2_28` `aarch64`** | **Tier 1 (Proposed Supported)** | `maturin` (`zig`/cross or native ARM runner) | Native wheel build + smoke test on ARM64 runner |
| **macOS `arm64` (`macosx_11_0_arm64`)** | **Tier 1 (Proposed Supported)** | `maturin` (`abi3-py311`) on `macos-14`/`macos-15` | Native build + import + differential tests |
| **macOS `x86_64`** | **Evaluated / Deferred** | Legacy Intel macOS runners deprecated/costly | Pure-Python fallback supported; native wheel deferred unless explicitly requested |
| **Windows `arm64`** | **Evaluated / Deferred** | Limited CI runner / ecosystem coverage | Pure-Python fallback supported; native wheel deferred unless explicitly requested |

### Mandatory CI Gates (No Release Automation Until Approved)
- Pure-Python installation & clean-wheel smoke test (`pip install dist/kaiwen_gateway-*.whl`, zero Rust/native deps).
- Native companion installation & clean-wheel smoke test on Python **3.11, 3.12, and 3.13** verifying a **single `cp311-abi3` wheel** imports cleanly on all three minor versions.
- Unsupported-platform / missing-native negative test (verifies `python` mode succeeds and `native` mode raises `NativeBackendUnavailableError`).
- Reproducible `--locked` Cargo builds + `cargo-audit` + `cargo-deny` across the updated workspace lockfile.
- **No PyPI publishing or tag-triggered release automation** until maintainer explicitly approves after GW2.3-C qualification.

---

## 6. Proposed GW2.3-C — Compatibility Qualification & FFI Benchmark Plan (§14)

### Differential Conformance Suite (Independent Oracle)
Reuse frozen [`tests/fixtures/gw0_golden_v1.json`](../../tests/fixtures/gw0_golden_v1.json) and extend with FFI-specific edge cases. Every case validates **both** Python and Native independently against an explicit expected outcome before comparing them — **matching failures MUST NEVER count as parity**:
1. **Valid inputs:** All GW0 positive config, identity, scope, module-ID, and contract-version vectors.
2. **Invalid inputs:** All GW0 negative vectors (bad patterns, unknown config keys, out-of-range limits, `tenant > global`, invalid modes).
3. **Boundary values:** Exact max lengths (`64` for IDs/scopes/instance/module, `128` for `provider_call_ref`), `MAX_CONFIGURED_CONNECTIONS` (`10,000`), `MAX_ALLOWED_SCOPES` (`64`), empty collections.
4. **Unicode & encoding:** Non-ASCII lookalikes, NUL bytes (`\x00`), surrogate/invalid UTF-8 edge cases, trailing newlines (`\n`).
5. **Oversized inputs:** `>4096` byte strings, `>64` config keys, `>128` scopes (verify fast rejection without large Rust allocations).
6. **Exact exception mapping:** Verify exact Python exception class (`CoreConfigurationError`, `InvalidIdentityError`, etc.) and secret-safe message invariants.
7. **Repeated & concurrent invocation:** 10,000 repeated calls + multi-threaded `ThreadPoolExecutor` stress verifying zero memory growth, zero data races, and zero panics.
8. **Backend selection & lifecycle:** Native unavailable, simulated ABI/version mismatch, repeated `get_backend_info()`, and clean subprocess interpreter exit (`Py_FinalizeEx` exit code `0`).

### Bounded FFI Overhead Benchmark Plan
- Measure Python vs. Native (`crates/kaiwen-python`) wall-clock latency (`p50`/`p95`/`p99`) and throughput for:
  - Single-field `validate_tenant_id` (measures pure FFI boundary crossing cost),
  - Multi-element `validate_scopes` (1, 8, 32 scopes),
  - Full `validate_core_config` dictionary validation.
- **Honesty rule:** Do **not** claim native acceleration for stateless validators before measuring actual FFI boundary overhead (Python->Rust string/dict conversion may be slower than pure Python for trivial single-string regexes and faster for larger composite structures). Record exact crossover points objectively.

---

## 7. D10 Dependency & Security Decision Packet (§15)

> **Status:** Proposal only — **NO dependencies added to `Cargo.toml` or `pyproject.toml`.**

### Proposed Native Binding Stack (Exact Versions Audited in WP-01, Not Pre-Approved)
| Component | Role | Upstream Candidate Audited (`2026-12-25`) | License | Build vs. Runtime |
| :--- | :--- | :--- | :--- | :--- |
| **`pyo3`** | Rust-to-Python FFI bindings | `0.30.1` *(latest stable on crates.io, `yanked = false`, MSRV `1.85`; subject to full WP-01 lockfile, `cargo-audit`, and `cargo-deny` qualification)* | `MIT OR Apache-2.0` | Runtime dep of **`crates/kaiwen-python` ONLY** (`default-features = false, features = ["macros", "abi3-py311"]`; optional `extension-module` enabled only for wheel builds) |
| **`maturin`** | PEP 517 native wheel builder | `1.17.0` *(latest stable on PyPI, supports `extension-layout = "top-level"`)* | `MIT OR Apache-2.0` | **Build-time ONLY** (zero runtime footprint) |

### Transitive Dependency & Compatibility Profile
- **Expected `pyo3` transitive graph:** `pyo3-ffi`, `pyo3-macros`, `pyo3-macros-backend`, `pyo3-build-config`, `target-lexicon`, `proc-macro2`, `quote`, `syn`, `libc`, `memoffset`/`unindent`/`indoc`/`portable-atomic`/`once_cell` (minimal feature set). All expected under `MIT` / `Apache-2.0` / `Unicode-3.0`, compatible with existing `deny.toml` allowlist. Exact locked transitive audit (`cargo tree`, `cargo-audit`, `cargo-deny`) is mandatory in the GW2.3-A Draft PR before merge.
- **Rust MSRV:** Workspace is pinned to `rust-version = "1.99.1"` (`rust-toolchain.toml`), well above `pyo3 0.24.x` MSRV (`1.63+`).
- **Python ABI:** `abi3-py311` targets Python `3.11+` (`3.11`, `3.12`, `3.13`, and future `3.x` CPython releases).
- **Impact on `kaiwen-core` & `kaiwen-transport`:** **ZERO.** Neither crate depends on `pyo3`; `kaiwen-core` remains strictly 0 external runtime dependencies.

### Explicit `unsafe` Code Boundary Analysis (Critical Security Gate)
- **Cannot blindly inherit `#![forbid(unsafe_code)]` in `crates/kaiwen-python`:** PyO3's `#[pymodule]` / `#[pyfunction]` procedural macros expand into `extern "C"` CPython C-API calls (`pyo3-ffi`) that require `unsafe` blocks inside macro-generated code.
- **Required Workspace Boundary Policy (requires explicit maintainer D10 approval):**
  1. `crates/kaiwen-core`: **Retains `#![forbid(unsafe_code)]`** (zero unsafe code anywhere in Core).
  2. `crates/kaiwen-transport`: **Retains `#![forbid(unsafe_code)]`** (zero unsafe code anywhere in Transport).
  3. `crates/kaiwen-python`: Uses `#![deny(unsafe_code)]` with **zero hand-written `unsafe` blocks** (only PyO3 macro-generated FFI glue allowed via narrowly scoped macro expansion, audited via `cargo expand` and independent security review).
- **Supply-Chain Audit Requirements:** Every GW2.3 PR MUST pass `cargo-audit`, `cargo-deny`, locked `Cargo.lock` verification, `uv audit --locked` (when applicable), and clean-wheel smoke tests on Linux, Windows, and macOS.

---

## 8. Scoped GW2.3 Decisions Recorded & Remaining Future Decisions

1. **`D02` (Packaging — Scoped Approval):** Separate optional native companion distribution (`kaiwen-gateway` pure Python + optional `kaiwen-gateway-native`, module `_kaiwen_gateway_native`, crate `crates/kaiwen-python`). Broader `ADR-0012` remains `Proposed`.
2. **`D10` (Dependency Categories — Scoped Approval):** `pyo3` and `maturin` categories authorized within `crates/kaiwen-python` and companion build tooling; exact versions subject to WP-01 lockfile/advisory/license qualification. `#![forbid(unsafe_code)]` preserved in `kaiwen-core` and `kaiwen-transport`; zero hand-written `unsafe` in `crates/kaiwen-python`.
3. **Backend Selection (Scoped Approval):** `python` (default) and `native` (explicit fail-closed opt-in) only; **`auto` mode is excluded from GW2.3**.
4. **ABI Target:** CPython stable ABI (`abi3-py311`) with Python 3.11 minimum, validated via single-wheel multi-version tests.
5. **Deferred Future Decisions (Not Authorized in GW2.3):** Stateful FFI migration (`GW2.4+`), `ADR-0013` cryptographic/TLS policy, package publication/release, and `Failed/ConfirmedClean` Core failure-accounting policy (`GW3`/`GW8`).

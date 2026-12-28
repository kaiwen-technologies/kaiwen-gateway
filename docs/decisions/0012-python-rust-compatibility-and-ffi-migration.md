# ADR-0012: Python/Rust Public Compatibility, Versioning, and FFI Migration Strategy

- **Status:** Proposed (broader production/transport FFI migration remains `Proposed` and unimplemented; scoped `GW2.3` stateless Core FFI + `D02` separate optional companion packaging `kaiwen-gateway-native` authorized in [`GW2_3_NATIVE_FFI_AND_PACKAGING_DESIGN.md`](../planning/GW2_3_NATIVE_FFI_AND_PACKAGING_DESIGN.md); scoped Phase C experimental stateful composition (`WP-17`–`WP-21`) authorized as isolated opt-in only under Decision item 6 below)
- **Date:** 2026-12-13
- **Decision owners:** Kaiwen Gateway maintainers
- **Related requirements:** `FR-CORE-001`, `FR-CORE-005`, `ENG-001`–`006`, `G16`, `G18`, `G23`, `docs/PUBLIC_API_AND_COMPATIBILITY.md`, `ADR-0003`, `ADR-0011`
- **Supersedes:** None (extends `docs/PUBLIC_API_AND_COMPATIBILITY.md` only if accepted)

## Context and problem

`kaiwen-gateway==0.1.0b2` ships as a pure-Python wheel (`py3-none-any`) with **`dependencies = []`**, optional extras (`[server]`, `[redis]`, `[openai]`), Python `>=3.11` (`3.11`, `3.12`, `3.13` CI), `432` public `__all__` exports across 11 modules, and a zero-dependency CLI (`--version`, `check-config`).

If `ADR-0011` (Rust core substrate) is accepted, introducing native Rust code into a Python package raises concrete compatibility, ABI, distribution, and error-semantics questions:
1. How do we preserve `dependencies = []` and clean installs on environments without a Rust compiler?
2. Which surfaces require byte-identical wire parity vs typed semantic parity?
3. How do package versions, crate versions, Core contract versions, and wire protocol versions evolve independently?

## Decision

1. **Preserve Independent Version Dimensions:**
   Never conflate distribution versions with contract or wire versions. Maintain these independent identifiers:
   - Python package version (`kaiwen_gateway.__version__`, currently `0.1.0b2`)
   - Rust workspace/crate version (if `ADR-0011` accepted; independent of wire versions)
   - Core contract version (`CORE_CONTRACT_VERSION = "1.0"`)
   - Semantic side-channel contract version (`SEMANTIC_CONTRACT_VERSION = "1.0"`, `ADR-0008`)
   - Wire protocol versions (`/ws/synthetic/v1`, `/ws/synthetic-media/v1`, `/ws/events/v1`, `notifications.v1`)
2. **Parity Contract Tiers:**
   - **Byte/Schema-Exact Parity Required:** WebSocket wire frames (`/ws/synthetic-media/v1`, `/ws/events/v1`), `EventEnvelope` (`v1`), `NotificationEnvelope` (`notifications.v1`), `derive_recipient_topic()` SHA-256 hex digest, frame-size limits (`65,536` B / `49,152` B), JSON depth limits, close codes (`1000`/`1007`/`1008`/`1009`/`1011`), and CLI exit codes.
   - **Typed Semantic Parity Required:** Python `__all__` exception hierarchy (`CoreError`, `IdentityAuthorizationError`, `AdmissionCapacityExceededError`, etc.), fail-closed defaults, idempotent lease release, and `DrainReport` inspection semantics.
3. **Packaging & Fallback Policy (Maintainer Selection Required — Open Decision `D02`, Executed in `GW2`):**
   - **Recommended for `GW2`–`GW4` (Option A — Pure-Python Default + Optional Native Extra):** Keep `kaiwen-gateway` pure-Python with `dependencies = []` as the default fallback, and expose the Rust core via an opt-in native wheel/extra (e.g., `kaiwen-gateway[native]`) built with `PyO3` / `maturin` (ABI3 where feasible).
   - **Alternative (Option B — Platform Wheels + Pure-Python Fallback):** Publish platform wheels directly under `kaiwen-gateway` while retaining pure-Python fallback for sdist/unsupported targets.
   - **Alternative (Option C — Standalone Rust Binary + Thin Python SDK):** Decouple server binary from Python library (would require revisiting `ADR-0003` in-process embedding).
4. **Explicit FFI Boundary Rules (`crates/kaiwen-py`):**
   - Release the Python GIL around blocking or compute-intensive Rust operations; never block the `asyncio` event loop.
   - Map Rust typed errors deterministically to existing Python exception classes with zero secret leakage.
   - Define explicit ownership, cancellation, and `close()`/`drop` semantics; never panic across the FFI boundary.
5. **Cross-Language SDK Scope (`G18`, `GW7`):** No general TypeScript/Swift/Kotlin/C ABI SDK parity is promised in `GW1`–`GW6`; network clients follow stable wire protocols first, and native wrappers are evaluated in `GW7` only on demonstrated consumer demand.
6. **Scoped Experimental Stateful Runtime & Composition Boundary (Phase C / `WP-17`–`WP-21`):**
   - Authorizes an isolated, opt-in experimental Python composition root (`kaiwen_gateway.core.experimental_composition`) backed by a single owned `NativeGatewayRuntime` (`EXPERIMENTAL_RUNTIME_CONTRACT_VERSION = "0.1-experimental"`) plus a read-only capability probe (`probe_native_capabilities()`).
   - **Authoritative Default Preserved:** Pure-Python `kaiwen-gateway==0.1.0b2`, `GatewayCore`, `create_gateway_app()`, and `gateway_lifespan()` remain unmodified and authoritative for all production and ASGI ingress paths.
   - **Strict Selection & Fail-Closed Rules:** Native execution is strictly opt-in; `"auto"` backend selection and silent fallback to Python are forbidden; backend binding is immutable per composition instance. Any request for unsupported or Python-only capabilities (live ASGI ingress, executable `GatewayModule` lifecycle hooks, `EventsModule`, `NotificationsModule`, `/ws/synthetic-media/v1`, or production auth/provider ports) MUST fail closed at construction time.
   - **No Split-Brain Authority:** An experimental native composition instance owns exactly one `NativeGatewayRuntime` and refuses external Python `AdmissionController`, `InstanceDrainCoordinator`, or `GatewayCore` instances.
   - **Cryptographic Policy Untouched:** `ADR-0013` remains unchanged; no cryptographic token verification or transport TLS/auth terminates across the Python/Rust FFI boundary.

## Alternatives considered

1. **Require Rust Toolchain on `pip install` (No Pure-Python Fallback):** Rejected because it breaks zero-dependency pure-Python installs and unsupported OS/arch environments.
2. **Expose Untyped JSON-over-FFI for Every Call:** Rejected because serialization overhead would defeat latency goals on media and high-frequency event paths.

## Consequences and trade-offs

- **Positive:** Existing `v0.1.0b2` users and pure-Python environments experience zero breakage during `GW1`–`GW8`; rollback to pure Python is trivial.
- **Negative:** Maintaining golden-fixture parity tests across Python and Rust adds CI and engineering discipline cost.

## Validation / acceptance evidence

- **GW0:** Complete `__all__`, CLI, ASGI, and version inventory in [`docs/planning/GW0_BASELINE_AND_EVIDENCE_REPORT.md`](../planning/GW0_BASELINE_AND_EVIDENCE_REPORT.md); `tests/test_public_api_compatibility.py` passes.
- **GW2/GW7:** Automated cross-language golden fixture replay, Python 3.11–3.13 clean-wheel smoke tests (with and without native extra), and FFI overhead benchmarks.

## Reconsideration triggers

- Maintainer selects Option B or Option C over Option A in `D02`.
- Pure-Python fallback maintenance burden exceeds the value of dual runtime support after Rust achieves full `GW8` qualification.

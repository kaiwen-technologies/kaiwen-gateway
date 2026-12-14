# Kaiwen Gateway — GW0 Baseline, Contradiction Audit & Engineering Evidence Report

> **Status:** `GW0 — READY FOR MAINTAINER REVIEW` (Documentation & non-mutating engineering evidence only; **zero runtime, dependency, tag, or release changes**)
> **Date:** 2026-12-13
> **Repository:** `kaiwen-technologies/kaiwen-gateway`
> **Verified `main` Baseline SHA:** `c72296e33e707f37db2d86cbfb421f2ef5bcdad5`
> **Working Branch (Local Only):** `docs/gw0-rust-transition-planning`
> **Published Experimental Beta:** `v0.1.0b2` (tag commit `6865d2953689bb22fdbb46d055804ded757a44c9`; `PYPI_PUBLISH_AUTHORIZED=false` verified via GitHub API)
> **Original Notebook Attribution:** `KAIWEN_GATEWAY_ORIGINAL_2026-12-10.md` (`SHA-256: 12b0305be2ce27ae22b141646f621b3984ac919065f41d050cc4f362450f8af6`, verified locally)

---

## 1. Source-vs-Repository Contradiction Table

Before drafting planning documents, the live `kaiwen-technologies/kaiwen-gateway` repository (`origin/main` `c72296e33e707f37db2d86cbfb421f2ef5bcdad5`) was audited against the `2026-12-10` planning notebook and derived transfer notes:

| # | Topic | Planning Bundle / Historical Assumption | Verified Live Repository State (`c72296e`) | Resolution Applied in GW0 |
| --- | --- | --- | --- | --- |
| 1 | **Canonical GitHub Organization** | Older docs/links still reference `ImtheKaiwen/kaiwen-gateway` | Canonical org is `kaiwen-technologies/kaiwen-gateway` (activated in PR `#89` / `c72296e`) | All new `docs/planning/` and Proposed ADRs use `kaiwen-technologies/kaiwen-gateway`. |
| 2 | **ADR Numbering & `ADR-0004`/`0008`/`0009`/`0010`** | Transfer bundle anticipated `ADR-0008`/`0009` on `main` and suggested starting new Rust ADRs at `0010` | `main` has `Accepted` `ADR-0001`–`0003` and `ADR-0005`–`0007`, plus `Proposed` (implemented on `main`) `ADR-0004`, `ADR-0008` (PR `#82`), and `ADR-0009` (PR `#83`). Open Draft PR `#84` (`feat/conversation-guidance`) **already uses `docs/decisions/0010-mid-session-conversation-guidance.md` (`ADR-0010`, Proposed)** | Preserved exact ADR statuses per `AGENTS.md` §3.1; reserved `ADR-0010` for open Draft PR `#84`; numbered Rust transition Proposed ADRs as **`ADR-0011`**, **`ADR-0012`**, **`ADR-0013`**. |
| 3 | **Documentation Map ADR Range** | `README.md` Documentation Map still lists `ADR-0001` through `ADR-0007` | `docs/decisions/` now contains `0001`–`0009` on `main` | Updated `README.md` Documentation Map factually without relabeling `0008`/`0009` or `0011`–`0013` as `Accepted`. |
| 4 | **Version Dimensions in `PUBLIC_API_AND_COMPATIBILITY.md`** | §2 table lists 3 version dimensions (package, Core contract, synthetic WS) | Live code exposes **8** version constants across package, Core (`1.0`), Semantic (`1.0`), Synthetic WS (`v1`), Events (`v1`), and Notifications (`notifications.v1`) | Updated `docs/PUBLIC_API_AND_COMPATIBILITY.md` §2 table to document all live version constants accurately. |
| 5 | **CLI Subcommands** | Notebook mentions a potential `doctor` CLI command (`G18` / `GW2`) | Live CLI exposes `serve`, `check-config`, `demo` (`--media`), `--version`, `--help` — **no `doctor` command exists** | Recorded exact live CLI surface; kept `doctor` as a conditional `G18` / `GW2` proposal only. |
| 6 | **Published Beta vs Unreleased `main`** | `v0.1.0b2` was published at `6865d29` | `main` (`c72296e`) has 4 commits ahead of `v0.1.0b2` (`#78` docs, `#82` `ADR-0008` semantic side channel, `#83` `ADR-0009` GPT-Live Responses delegation, `#89` canonical org URLs) | Explicitly distinguished published `v0.1.0b2` from unreleased `main` (`ADR-0008`/`0009` mock-verified only). |

---

## 2. GW0 Compatibility Contract Inventory (Verified Live Code)

### 2.1 Packaging & Dependencies
- **Package:** `kaiwen-gateway==0.1.0b2` (Hatchling, `src/` layout, `py.typed`, MIT License)
- **Python:** `>=3.11` (CI matrix: `3.11`, `3.12`, `3.13`)
- **Base Runtime Dependencies:** `dependencies = []` (verified by isolated wheel install: `Installed 1 package in 36ms`)
- **Optional Extras:** `[server]` (`starlette>=0.40,<2`, `uvicorn>=0.30,<1`, `websockets>=13.0,<16`), `[redis]` (`redis>=5.0,<7`), `[openai]` (`websockets>=13.0,<16`)

### 2.2 Public Version Identifiers (Extracted from Live Modules)
| Identifier | Live Value |
| --- | --- |
| `kaiwen_gateway.__version__` | `"0.1.0b2"` |
| `kaiwen_gateway.core.CORE_CONTRACT_VERSION` | `"1.0"` (`SUPPORTED_CONTRACT_VERSIONS = frozenset({"1.0"})`) |
| `kaiwen_gateway.modules.voice.SEMANTIC_CONTRACT_VERSION` | `"1.0"` |
| `SYNTHETIC_PROTOCOL_VERSION` | `"v1"` |
| `SYNTHETIC_MEDIA_PROTOCOL_VERSION` | `"v1"` |
| `kaiwen_gateway.modules.events.EVENTS_PROTOCOL_VERSION` | `"v1"` |
| `kaiwen_gateway.transports.events.EVENTS_WS_PROTOCOL_VERSION` | `"v1"` (`EVENTS_WS_ENDPOINT_PATH = "/ws/events/v1"`) |
| `kaiwen_gateway.modules.notifications.NOTIFICATIONS_SCHEMA_VERSION` | `"notifications.v1"` |

### 2.3 Public `__all__` Symbol Inventory (`432` Total Symbols Across 11 Public Modules)

> **Scope caveat:** Enumerating all `432` public `__all__` symbols verifies **symbol-surface presence** only; it does **not** by itself prove complete behavioral compatibility. Behavioral parity requires golden fixture replay, negative security vectors, state-machine tests, and adapter conformance suites.
| Module | `__all__` Count |
| --- | :---: |
| `kaiwen_gateway` | 1 |
| `kaiwen_gateway.core` | 111 |
| `kaiwen_gateway.modules.voice` | 67 |
| `kaiwen_gateway.modules.events` | 76 |
| `kaiwen_gateway.modules.events.redis` | 28 |
| `kaiwen_gateway.modules.notifications` | 76 |
| `kaiwen_gateway.transports.events` | 33 |
| `kaiwen_gateway.server` | 12 |
| `kaiwen_gateway.testing` | 3 |
| `kaiwen_gateway.adapters.openai_realtime` | 12 |
| `kaiwen_gateway.adapters.openai_gpt_live` | 13 |

### 2.4 CLI Surface & Observed Exit Codes
- `kaiwen-gateway --version` -> `kaiwen-gateway 0.1.0b2` (exit `0`)
- `kaiwen-gateway --help` -> lists `serve`, `check-config`, `demo` (exit `0`)
- `kaiwen-gateway check-config` -> `Configuration valid:` (`instance_name: default`, `max_concurrent_connections: 25`, `max_connections_per_tenant: 10`, `ingress_mode: disabled`, exit `0`)

### 2.5 ASGI Default Routes (`create_gateway_app()`)
- `GET / HEAD /health` (liveness)
- `GET / HEAD /ready` (readiness, drain-aware)
- `WebSocketRoute /` and `WebSocketRoute /{path:path}` (fail-closed when `ingress_mode="disabled"` and `events_ingress_mode="disabled"`; mounted endpoints when enabled: `/ws/synthetic/v1`, `/ws/synthetic-media/v1`, `/ws/events/v1`)

### 2.6 Critical Security & Delivery Invariants (Must Be Preserved in Any Rust Parity)
- Auth & admission enforced **before** upstream AI session or broker allocation.
- Fail-closed defaults (`ingress_mode="disabled"`, `events_ingress_mode="disabled"`, `DenyAllProducerAuthorizer`, mandatory `NotificationsTopicAuthorizer` recipient isolation whenever `enable_notifications=True`).
- Bounded queues (`128` events, `1 MiB`/conn, `32 MiB` global byte budget), frame limits (`65,536` B Events/WS wire frame, `49,152` B inner `NotificationEnvelope`), JSON depth (`16` Events / `15` Notifications), close codes (`1000`/`1007`/`1008`/`1009`/`1011`).
- Honest delivery semantics: Pub/Sub is at-most-once live fan-out; Redis Streams is at-least-once with explicit post-dispatch `XACK`, `XPENDING`/`XAUTOCLAIM` recovery, and DLQ quarantine before `XACK`; neither is confirmed WebSocket client receipt.

---

## 3. Versioned Golden Compatibility Fixtures & Verification Tests (`GW0-R1`)

To establish a machine-checkable parity contract before any Rust implementation (`GW1`+), GW0-R1 adds versioned, sanitized golden compatibility fixtures and a deterministic replay suite:

- **Fixture Files:** [`tests/fixtures/gw0_golden_v1.json`](../../tests/fixtures/gw0_golden_v1.json) (`fixture_schema_version = "gw0.golden.v1"`, `17,432` bytes) and [`tests/fixtures/gw0_scope_concordance_v1.json`](../../tests/fixtures/gw0_scope_concordance_v1.json) (`concordance_schema_version = "gw0.scope_concordance.v1"`, verifying 24/24 `G01`–`G24` identities, 9/9 `GW0`–`GW8` phases, and `8/5/5/4 = 22` external-reference counts against the `2026-12-10` notebook SHA-256)
- **Verification Suite:** [`tests/test_gw0_golden_compatibility.py`](../../tests/test_gw0_golden_compatibility.py) (`7` deterministic tests)
- **Covered Surfaces:**
  1. All 9 version keys (8 scalar version constants plus `supported_contract_versions`) and all 5 HTTP/WebSocket endpoint paths (`/health`, `/ready`, `/ws/synthetic/v1`, `/ws/synthetic-media/v1`, `/ws/events/v1`).
  2. Exact `432`-symbol `__all__` parity across all 11 public modules.
  3. CLI subcommands (`serve`, `check-config`, `demo`) and `CoreConfig` fail-closed defaults + invalid configuration rejection (`CoreConfigurationError`).
  4. Immutable identity binding + negative control-character/empty-identity rejection (`InvalidIdentityError`).
  5. `AdmissionController` ceilings (`GlobalCapacityExceededError`), duplicate rejection (`DuplicateConnectionAdmissionError`), idempotent lease release, `ConnectionSupervisor` (`NEW` -> `ADMITTED` -> `ACTIVE` -> `CLOSED`), and `InstanceDrainCoordinator` (`DrainReport`: `0` unresolved, `0` leases remaining).
  6. Voice 20 ms 16 kHz PCM16LE 640-byte frame invariant, Events wire limits (`65,536` B, depth `16`) and rejected client commands (`events.publish`, unknown), Notifications `49,152` B / depth `15` limits, 3 golden `derive_recipient_topic()` SHA-256 vectors, protected wildcard detection, and `NotificationsTopicAuthorizer` cross-recipient denial.

---

## 4. Reproducible Python Performance Baseline (`GW0-R1`)

- **Harness:** [`tools/benchmark_gw0_baseline.py`](../../tools/benchmark_gw0_baseline.py) (`benchmark_schema_version = "gw0.baseline.v1"`, stdlib + `kaiwen_gateway` only, zero external network/Redis/AI dependencies)
- **Exact Command:** `uv run --no-sync python tools/benchmark_gw0_baseline.py`
- **Hardware & Environment:** `12th Gen Intel(R) Core(TM) i5-12450H` (8 cores / 12 logical processors), `15.74 GiB` RAM, `Windows-11-10.0.26300-SP0`, `CPython 3.12.13`, `uv 0.13.7`, `kaiwen-gateway==0.1.0b2` (executed on commit `bdff7e9e21d0f140deb2d464e245bd84ea35f727`)
- **Measurement Scope:** In-process synthetic Python reference workloads only. **Does not claim production SLAs, multi-host network latency, or Rust speedup.** Traced memory (`tracemalloc`) measures Python allocations only (`current = 421.52 KiB`, `peak = 630.15 KiB`), not total OS RSS.

| Workload (In-Process Synthetic) | Warmup | Samples | Elapsed (s) | Throughput (ops/s) | p50 (µs) | p95 (µs) | p99 (µs) | Max (µs) | Integrity |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `core_identity_and_admission` | 200 | 2000 | 0.3481 | 5,746.22 | 160.6 | 207.4 | 414.2 | 1,595.1 | 0 leaked leases |
| `events_inmemory_broker` | 100 | 1000 | 0.2780 | 3,596.90 | 267.3 | 314.1 | 448.2 | 777.4 | 100% delivered |
| `notifications_dispatcher_inmemory` *(with `NotificationsTopicAuthorizer`)* | 100 | 1000 | 0.9499 | 1,052.75 | 891.3 | 1,193.5 | 2,070.7 | 5,252.1 | 100% delivered |
| `voice_bridge_inprocess_1_session` *(640 B PCM16LE)* | — | 50 | 0.0179 | 2,789.20 | 274.7 | 337.8 | 729.6 | 729.6 | 100.0% |
| `voice_bridge_inprocess_5_sessions` *(5 × 50 × 640 B)* | — | 250 | 0.0664 | 3,764.56 | 1,203.3 | 1,288.9 | 2,328.6 | 2,340.8 | 100.0% |

---

## 5. Verification Evidence: Newly Executed vs Inherited Historical Evidence

### 5.1 Newly Executed in GW0 / GW0-R1 (`main` `c72296e` + branch `docs/gw0-rust-transition-planning`)

- **Host Environment:** `Microsoft Windows NT 10.0.26300.0`, `uv 0.13.7`, venv `CPython 3.12.13` (system `Python 3.13.5`), Docker CLI `28.3.0` (daemon inactive)

| Check | Exact Command | Outcome | Observed Result |
| --- | --- | :---: | --- |
| Lockfile integrity | `uv lock --check` | **PASS** | Resolved 27 packages cleanly |
| Dependency audit | `uv audit --locked --preview-features audit-command` | **PASS** | `Found no known vulnerabilities and no adverse project statuses in 26 packages` |
| Ruff lint | `uv run --no-sync ruff check .` | **PASS** | `All checks passed!` |
| Ruff format | `uv run --no-sync ruff format --check .` | **PASS** | All files formatted |
| Strict mypy | `uv run --no-sync mypy src tests tools` | **PASS** | Zero issues across `src`, `tests`, `tools` (including `test_gw0_golden_compatibility.py` & `benchmark_gw0_baseline.py`) |
| GW0 golden compatibility suite | `uv run --no-sync pytest -q tests/test_gw0_golden_compatibility.py` | **PASS** | `7 passed` (6 compatibility/contract tests + 1 frozen `G01`–`G24`/`GW0`–`GW8` concordance test) |
| Offline full pytest | `uv run --no-sync pytest -q` | **PASS** | `1242 passed, 24 skipped` (`1235` baseline + `7` GW0 tests; 22 opt-in `KAIWEN_TEST_REDIS_URL` skips + 2 synthetic echo failure-hook skips) |
| Wheel & sdist build | `uv build --out-dir <scratch>/gw0_dist` | **PASS** | Built `kaiwen_gateway-0.1.0b2.tar.gz` and `kaiwen_gateway-0.1.0b2-py3-none-any.whl` (no `tests/` or `tools/` leaked into wheel) |
| Isolated clean-wheel smoke | `uv run --isolated --no-project --with <wheel> python -c "..."` | **PASS** | `Installed 1 package in 36ms`; `CLEAN_WHEEL_CORE_OK 0.1.0b2` |
| External repo audit | Live GitHub REST API + `git ls-remote` (22 repos) | **PASS** | All 22 repos audited (`tensorzero` flagged `archived=True`; `novu`/`rustls`/`aws-lc-rs` flagged `NOASSERTION`; `openbao` flagged `MPL-2.0`; `0` third-party code copied) |

### 5.2 Not Executed in GW0-R1 (Explicitly Separated from Inherited Historical Evidence)

| Scenario | GW0-R1 Status | Inherited Historical Evidence / Tracking |
| --- | :---: | --- |
| Live Redis multi-process integration (`KAIWEN_TEST_REDIS_URL`) | **NOT RUN** (Docker daemon inactive locally) | Previously verified for `v0.1.0b2` in [`docs/GATEWAY_COMBINED_BETA_ACCEPTANCE_REPORT.md`](../GATEWAY_COMBINED_BETA_ACCEPTANCE_REPORT.md) (PR `#74`) |
| Linux OS-process `SIGTERM` active mixed-workload shutdown | **NOT RUN** (Windows host) | Tracked in open issue `#75` (`D09`) |
| Rust core parity / FFI / TLS PQ interop tests | **NOT RUN** (GW1+ not started) | Deferred pending maintainer acceptance of `ADR-0011`–`0013` |
| Live OpenAI API calls | **NOT RUN** (prohibited without paid-API auth) | Historical `M4-R3`/`M4-R4` `LIVE_VERIFIED` evidence for audio; `ADR-0008`/`0009` remain mock-verified only |

---

## 6. Open Issues (`#68`, `#75`, `#76`) & Draft PR `#84` Dispositions

| Item | Current State | Priority | GW0 Disposition & Target Phase |
| --- | --- | :---: | --- |
| **Issue `#68`** (`test_delay_simulation` Windows timer tick flake) | Open | P2 | **Retain as tracked Windows ~15.6 ms monotonic clock granularity limitation.** Do not weaken test assertions in GW0; address via deterministic clock/tolerance policy or cross-OS qualification in `GW8` (`D09`). |
| **Issue `#75`** (Linux OS-process `SIGTERM` shutdown with active mixed workloads) | Open | P1 | **Retain as unverified on Windows host.** ASGI active mixed-workload shutdown is verified (PR `#74`), but OS-level `SIGTERM` requires a Linux runner/container qualification gate in `GW8` before any production/stable claim (`D09`). |
| **Issue `#76`** (Passive idle Redis Pub/Sub readiness detection policy) | Open | P1/P2 | **Retain accepted experimental-beta Option A** (passive detection documented). Evaluate Option B (optional periodic health check) or Option C (cached readiness probe) in `GW3`/`GW8` only after maintainer decision (`D08`). |
| **Draft PR `#84`** (`feat/conversation-guidance`, `52d8f5d`) | Open Draft | Active | **Preserved untouched.** Adds `ConversationGuidancePort` and `docs/decisions/0010-mid-session-conversation-guidance.md` (`ADR-0010`, Proposed). GW0 explicitly reserved `ADR-0010` so PR `#84` merges cleanly without conflict; if merged, `GW4` Voice parity will include `ConversationGuidancePort` (`D14`). |

---

## 7. Open Decisions Register (`D01`–`D14` — Maintainer Dispositions as of `2026-12-13`)

| ID | Decision Required | Status (`2026-12-13`) | Disposition / Default Until Approved |
| --- | --- | :---: | --- |
| **D01** | Adopt `ADR-0011` phased, opt-in Rust core architecture and authorize `GW1.1`? | **ACCEPTED (`GW1.1` only)** | `ADR-0011` accepted for phased opt-in Rust core; only `GW1.1` authorized (`GW1.2`–`GW8` require separate authorization) |
| **D02** | Select Python packaging/fallback strategy (`ADR-0012`: Option A pure-Python + `[native]` extra vs Option B platform wheels vs Option C sidecar)? | **DEFERRED (`GW2`)** | Pure-Python default + optional native distribution is preferred direction; `ADR-0012` remains `Proposed`; final packaging/ABI feasibility belongs to `GW2` |
| **D03** | Approve `GW1` workspace (`crates/kaiwen-core`, no speculative crates; fake transport in `GW1.4`)? | **ACCEPTED** | Minimal Cargo workspace + `crates/kaiwen-core` only in `GW1.1`; fake transport belongs to `GW1.4` |
| **D04** | Confirm byte-exact vs typed-semantic parity boundary across `__all__`, CLI, and wire protocols? | **ACCEPTED WITH PRECISION** | Byte-exact binary framing & specified crypto derivations; normative wire schemas/limits/close codes/observable behavior; semantic typed API/exception compatibility; no arbitrary JSON byte-identity requirement unless canonical format specified |
| **D05** | Approve feature-flag shadowing and instant rollback criteria for `GW1`–`GW8`? | **ACCEPTED** | Pure Python remains default; any future shadow path must avoid duplicate externally visible effects; runtime fallback tested before activation |
| **D06** | Approve TLS 1.3 + candidate `rustls`/`aws-lc-rs` `X25519MLKEM768` (`PQ-required` fail-closed) profile (`ADR-0013`)? | **DEFERRED** | `ADR-0013` remains `Proposed`; no TLS/PQ implementation authorized in `GW1.1` |
| **D07** | Identify which (if any) durable Gateway data classes require AEAD/envelope encryption or optional KMS? | **DEFERRED** | Zero raw audio/transcript persistence; no KMS implementation authorized in `GW1.1` |
| **D08** | Decide `#76` idle Redis readiness policy (Option A vs B vs C)? | **DEFERRED** | Retain accepted beta Option A and track `#76` |
| **D09** | Decide Linux `SIGTERM` (`#75`) and Windows timer (`#68`) closure timing? | **DEFERRED** | Preserve existing beta policies and tracked issues `#68`/`#75` |
| **D10** | Authorize specific external Rust dependencies per slice (after exact-version/license/advisory/transitive/platform review)? | **CONDITIONAL ACCEPT** | Only minimal dependencies needed for `GW1.1` (currently **0 external runtime crates**); not blanket approval to adopt/copy reference repos |
| **D11** | Confirm cross-product ownership boundaries (IdP, Agent, Memory, Speech, Operations)? | **DEFERRED** | Preserve existing cross-product ownership boundaries |
| **D12** | Prioritize post-Python SDK targets (TS/mobile network clients vs native bindings)? | **DEFERRED** | Preserve Python primary; other SDKs deferred to `GW7` |
| **D13** | Explicit push/PR/merge/release authorization for each slice? | **PER-SLICE** | GW0 PR `#90` merged (`47f59a6`); `GW1.1` authorized as Draft PR only (no merge/release) |
| **D14** | Confirm acceptance status of `ADR-0008`/`0009` (`main`) and Draft PR `#84` (`ADR-0010`) before `GW4` Voice parity? | **DEFERRED** | Preserve PR `#84` and `ADR-0008`–`0010` untouched |

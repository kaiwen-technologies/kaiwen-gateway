# Kaiwen Gateway — External Reference & OSS Evaluation Register

> **Status:** `STUDY REGISTER ONLY — NO LICENSE CLEARANCE OR SOURCE ACQUISITION`
> **Audit Timestamp:** `2026-12-13` (live GitHub REST API + `git ls-remote` HEAD inspection)
> **Source:** Original Development Notebook (`2026-12-10`, SHA-256 `12b0305be2ce27ae22b141646f621b3984ac919065f41d050cc4f362450f8af6`, §3 & §9)
> **Zero-Copy Confirmation:** **Zero third-party source code has been copied, vendored, or imported from any candidate below.** Every entry currently has **`Reuse Authorized: NO`**. Before adopting any crate, adapter, or dependency in `GW1`+, engineers must pin an exact release/commit, audit root and subtree SPDX licenses + `NOTICE` obligations, run `cargo-audit`/`cargo-deny`, and obtain phase/ADR approval.

---

## 1. Classification Vocabulary & Exact Verified Count (`22` Repositories)

- **Architectural inspiration (`8`):** Study design patterns/specs only; no code or dependency adoption (`Agentgateway`, `Centrifugo`, `Novu`, `Envoy Gateway`, `Kong`, `Google API Defs`, `Standard Webhooks`, `CloudEvents`).
- **Dependency candidate (`5`):** Potential Rust/Python build or runtime dependency in a future phase after ADR + SPDX/subtree + advisory clearance (`Axum`, `rustls`, `aws-lc-rs`, `PyO3`, `maturin`).
- **Service adapter (`5`):** Optional external service integrated strictly over a network/API adapter boundary — never embedded in Core (`LiveKit`, `LiveKit SIP`, `NATS / JetStream`, `Keycloak`, `OpenBao`).
- **Deferred technology (`4`):** Explicitly deferred until a later phase and demonstrated consumer demand (`Pingora`, `str0m`, `TensorZero`, `SPIFFE / SPIRE`).

---

## 2. Verified External Repository Audit Ledger (`2026-12-13`, Frozen `G01`–`G24` Mapping)

| Candidate | Repository | Audited Branch & `HEAD` SHA | Root SPDX (GitHub) | Last Push / Status | Classification | Frozen Target Group(s) | Applicable Subtree & Maintenance / Security Notes | Reuse Authorized? |
| --- | --- | --- | --- | --- | --- | :---: | --- | :---: |
| **Axum** | `tokio-rs/axum` | `main` (`7b4c83c96fd5`) | `MIT` | `2026-12-13` (Active) | `Dependency candidate` | `G04`, `G05`, `G15` | `axum/` crate (`GW2` HTTP/WS server only; never in `kaiwen-core`); active Tokio ecosystem | **NO** |
| **Pingora** | `cloudflare/pingora` | `main` (`34bda86c92b4`) | `Apache-2.0` | `2026-12-07` (Active) | `Deferred technology` | `G05` | `pingora-proxy/` / `pingora-core/`; optional proxy spike only (`GW5`), never a second default HTTP stack | **NO** |
| **Agentgateway** | `agentgateway/agentgateway` | `main` (`4689b2f994e5`) | `Apache-2.0` | `2026-12-12` (Active) | `Architectural inspiration` | `G13`, `G14`, `G17` | MCP/A2A/LLM proxy patterns (`GW6`); Gateway carries tool proposals only, never executes tools | **NO** |
| **Centrifugo** | `centrifugal/centrifugo` | `master` (`2fb69a20f583`) | `Apache-2.0` | `2026-12-13` (Active) | `Architectural inspiration` | `G06`, `G08` | Reconnect cursor/history/recovery/presence design patterns (`GW3`); preserve `/ws/events/v1` | **NO** |
| **LiveKit** | `livekit/livekit` | `master` (`a8a97d4b0fa3`) | `Apache-2.0` | `2026-12-12` (Active) | `Service adapter` | `G12` | External WebRTC/SFU room service (`GW4`); **do not build SFU in Gateway Core** | **NO** |
| **LiveKit SIP** | `livekit/sip` | `main` (`dba93c8cf9c1`) | `Apache-2.0` | `2026-12-13` (Active) | `Service adapter` | `G12` | External SIP bridge (`GW4`); **do not build PBX/SIP stack in Core** | **NO** |
| **str0m** | `algesten/str0m` | `main` (`c4459022b398`) | `MIT` | `2026-12-13` (Active) | `Deferred technology` | `G12` | Sans-I/O Rust WebRTC; alternative spike only if embedded WebRTC media is justified by ADR (`GW4`) | **NO** |
| **NATS / JetStream** | `nats-io/nats-server` | `main` (`1d46c4915de5`) | `Apache-2.0` | `2026-12-13` (Active) | `Service adapter` | `G06`, `G07` | Optional broker backend (`GW3`+) **only after Redis parity** (`E3`/`E4`/`N3`) | **NO** |
| **Novu** | `novuhq/novu` | `next` (`3534dd7568de`) | **`NOASSERTION`** | `2026-12-13` (Active) | `Architectural inspiration` | `G10` | **License caution:** repo mixes open-source & enterprise subtrees; requires per-subtree audit before any adapter reuse | **NO** |
| **TensorZero** | `tensorzero/tensorzero` | `main` (`62eb8f63e8ec`) | `Apache-2.0` | `2026-06-11` (**`archived=True`**) | `Deferred technology` | `G13` | **Maintenance risk:** upstream repository is **archived**; reference historical protocol-translation patterns only, do not adopt as active dependency | **NO** |
| **Envoy Gateway** | `envoyproxy/gateway` | `main` (`1afc3f4a02ac`) | `Apache-2.0` | `2026-12-13` (Active) | `Architectural inspiration` | `G05`, `G15` | Declarative route/policy control-plane concepts (`GW5`); do not replace cloud/K8s ingress | **NO** |
| **Kong** | `Kong/kong` | `master` (`e329db8a35cc`) | `Apache-2.0` | `2026-11-23` (Active) | `Architectural inspiration` | `G05`, `G15` | Policy/middleware boundary lessons (`GW5`); avoid unbounded plugin marketplace | **NO** |
| **Keycloak** | `keycloak/keycloak` | `main` (`8e7f0ca5fe7f`) | `Apache-2.0` | `2026-12-13` (Active) | `Service adapter` | `G02`, `G22` | Optional external OIDC/SSO IdP (`GW5`); Gateway remains scoped resource server | **NO** |
| **Google API Defs** | `googleapis/googleapis` | `master` (`b958589b4265`) | `Apache-2.0` | `2026-12-11` (Active) | `Architectural inspiration` | `G04`, `G16` | Language-neutral Protobuf/gRPC schema conventions only until gRPC surface is approved | **NO** |
| **Standard Webhooks** | `standard-webhooks/standard-webhooks` | `main` (`d897a9ffdcbb`) | `Apache-2.0` | `2026-12-04` (Active) | `Architectural inspiration` | `G09`, `G16` | Interoperable HMAC-SHA256 webhook signature/timestamp/replay spec (`GW5`) | **NO** |
| **CloudEvents** | `cloudevents/spec` | `main` (`dc588a254d1d`) | `Apache-2.0` | `2026-12-10` (Active) | `Architectural inspiration` | `G06`, `G16` | External envelope mapping candidate only; preserve `EventEnvelope` (`v1`) compatibility | **NO** |
| **rustls** | `rustls/rustls` | `main` (`96b105bced9f`) | **`NOASSERTION`** | `2026-12-11` (Active) | `Dependency candidate` | `G02`, `G21` | Multi-license (`Apache-2.0 / ISC / MIT` in `rustls/`); verify exact `Cargo.toml` SPDX via `cargo-deny` in `GW2` | **NO** |
| **aws-lc-rs** | `aws/aws-lc-rs` | `main` (`e322e42f8a70`) | **`NOASSERTION`** | `2026-12-12` (Active) | `Dependency candidate` | `G21`, `G24` | Multi-license (`ISC` / `Apache-2.0` / OpenSSL legacy notices in `aws-lc-sys/`); native C/CMake/NASM build & `X25519MLKEM768` interop check (`GW2`); **no FIPS claim** | **NO** |
| **PyO3** | `PyO3/pyo3` | `main` (`0c932d0a1530`) | `Apache-2.0` | `2026-12-12` (Active) | `Dependency candidate` | `G18`, `G23` | Dual `MIT OR Apache-2.0`; Python 3.11–3.13 ABI3 & GIL-release audit required (`GW2`, `ADR-0012`) | **NO** |
| **maturin** | `PyO3/maturin` | `main` (`7483badcd155`) | `Apache-2.0` | `2026-12-13` (Active) | `Dependency candidate` | `G18`, `G23` | Dual `MIT OR Apache-2.0`; build-time wheel packaging tool gated by `ADR-0012` (`GW2`, `D02`) | **NO** |
| **OpenBao** | `openbao/openbao` | `main` (`ea9364914181`) | **`MPL-2.0`** | `2026-12-11` (Active) | `Service adapter` | `G21` | **Copyleft-file note (`MPL-2.0`):** external network KMS/transit service only (`GW5`), never linked into Gateway; optional, never mandatory locally | **NO** |
| **SPIFFE / SPIRE** | `spiffe/spire` | `main` (`d10326659eb6`) | `Apache-2.0` | `2026-12-12` (Active) | `Deferred technology` | `G02`, `G21`, `G22` | Optional workload mTLS identity for distributed multi-host deployments (`GW8` / `Gate D`) | **NO** |

### Non-Repository Standards & Checklists (Architectural Inspiration Only)
- **OWASP API Security Top 10 & OWASP GenAI** (`owasp.org`, `genai.owasp.org`) — `G22`/`G24` threat-model checklists (`Reuse Authorized: N/A — reference standard`).
- **NIST FIPS 203 / 204 / 205** (`csrc.nist.gov`) — `G21` algorithm naming & parameter reference only (**never implement homemade PQ primitives**).

---

## 3. Mandatory Adoption Gate (Per Candidate)

Before any candidate transitions from `Reuse Authorized: NO` to an actual dependency in `Cargo.toml` or `pyproject.toml`:
1. Pin exact upstream tag/commit and verify root **and** relevant subtree SPDX licenses + `NOTICE`/attribution obligations (`cargo-deny` / manual review for `NOASSERTION` or `MPL-2.0`).
2. Confirm upstream is actively maintained (do not adopt archived repositories such as `tensorzero/tensorzero` as runtime dependencies).
3. Run vulnerability/advisory checks (`cargo-audit` / `uv audit`) and inspect transitive dependency footprint.
4. Verify OS/architecture build compatibility across targeted platforms and obtain explicit phase/ADR approval.

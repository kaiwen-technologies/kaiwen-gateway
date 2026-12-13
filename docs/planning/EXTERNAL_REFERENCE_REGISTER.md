# Kaiwen Gateway — External Reference & OSS Evaluation Register

> **Status:** `STUDY REGISTER ONLY — NO LICENSE CLEARANCE OR SOURCE ACQUISITION`
> **Audit Timestamp:** `2026-12-13` (live GitHub REST API + `git ls-remote` HEAD inspection)
> **Source:** Original Development Notebook (`2026-12-10`, SHA-256 `12b0305be2ce27ae22b141646f621b3984ac919065f41d050cc4f362450f8af6`, §3 & §9)
> **Zero-Copy Confirmation:** **Zero third-party source code has been copied, vendored, or imported from any candidate below.** Every entry currently has **`Reuse Authorized: NO`**. Before adopting any crate, adapter, or dependency in `GW1`+, engineers must pin an exact release/commit, audit root and subtree SPDX licenses + `NOTICE` obligations, run `cargo-audit`/`cargo-deny`, and obtain phase/ADR approval.

---

## 1. Classification Vocabulary

- **Architectural inspiration:** Study design patterns/specs only; no code or dependency adoption.
- **Dependency candidate:** Potential Rust/Python build or runtime dependency in a future phase (requires ADR + SPDX/subtree + advisory clearance).
- **Service adapter:** Optional external service integrated strictly over network/API adapter boundary (never embedded in Core).
- **Deferred technology:** Explicitly deferred until a later phase (`GW6`–`GW7`) and demonstrated consumer demand.

---

## 2. Verified External Repository Audit Ledger (`2026-12-13`)

| Candidate | Repository | Audited Branch & `HEAD` SHA | Root SPDX (GitHub) | Last Push / Status | Classification | Target Group(s) | Applicable Subtree & Maintenance / Security Notes | Reuse Authorized? |
| --- | --- | --- | --- | --- | --- | :---: | --- | :---: |
| **Axum** | `tokio-rs/axum` | `main` (`7b4c83c96fd5`) | `MIT` | `2026-12-13` (Active) | `Dependency candidate` | G02, G03 | `axum/` crate (`GW2`/`GW3` server only; never in `kaiwen-core`); active Tokio ecosystem | **NO** |
| **Pingora** | `cloudflare/pingora` | `main` (`34bda86c92b4`) | `Apache-2.0` | `2026-12-07` (Active) | `Deferred technology` | G02, G19 | `pingora-proxy/` / `pingora-core/`; heavy proxy surface, do not turn Gateway into general L7 proxy | **NO** |
| **Agentgateway** | `agentgateway/agentgateway` | `main` (`4689b2f994e5`) | `Apache-2.0` | `2026-12-12` (Active) | `Architectural inspiration` | G08, G04, G13 | MCP/A2A/LLM proxy patterns only; Gateway carries tool proposals only, never executes tools | **NO** |
| **Centrifugo** | `centrifugal/centrifugo` | `master` (`2fb69a20f583`) | `Apache-2.0` | `2026-12-13` (Active) | `Architectural inspiration` | G06, G11, G14 | Reconnect cursor/history/recovery design patterns; preserve `/ws/events/v1` contract | **NO** |
| **LiveKit** | `livekit/livekit` | `master` (`a8a97d4b0fa3`) | `Apache-2.0` | `2026-12-12` (Active) | `Service adapter` | G09 | External SFU/room service (`GW7`); **do not build SFU in Gateway Core** | **NO** |
| **LiveKit SIP** | `livekit/sip` | `main` (`dba93c8cf9c1`) | `Apache-2.0` | `2026-12-13` (Active) | `Service adapter` | G09 | External SIP bridge (`GW7`); **do not build PBX/SIP stack in Core** | **NO** |
| **str0m** | `algesten/str0m` | `main` (`c4459022b398`) | `MIT` | `2026-12-13` (Active) | `Deferred technology` | G09 | Sans-I/O Rust WebRTC; spike only if embedded WebRTC media is approved by ADR (`GW7`) | **NO** |
| **NATS / JetStream** | `nats-io/nats-server` | `main` (`1d46c4915de5`) | `Apache-2.0` | `2026-12-13` (Active) | `Service adapter` | G06, G12 | Optional broker backend **after** Redis parity (`E3`/`E4`/`N3`) | **NO** |
| **Novu** | `novuhq/novu` | `next` (`3534dd7568de`) | **`NOASSERTION`** | `2026-12-13` (Active) | `Architectural inspiration` | G07 | **License caution:** repo mixes open-source & enterprise subtrees; requires per-subtree audit before any adapter reuse | **NO** |
| **TensorZero** | `tensorzero/tensorzero` | `main` (`62eb8f63e8ec`) | `Apache-2.0` | `2026-06-11` (**`archived=True`**) | `Deferred technology` | G08 | **Maintenance risk:** upstream repository is **archived**; reference historical protocol-translation patterns only, do not adopt as active dependency | **NO** |
| **Envoy Gateway** | `envoyproxy/gateway` | `main` (`1afc3f4a02ac`) | `Apache-2.0` | `2026-12-13` (Active) | `Architectural inspiration` | G02, G19 | Declarative route/policy control-plane concepts; do not replace cloud/K8s ingress | **NO** |
| **Kong** | `Kong/kong` | `master` (`e329db8a35cc`) | `Apache-2.0` | `2026-11-23` (Active) | `Architectural inspiration` | G02, G19 | Policy/plugin boundary lessons only; avoid unbounded plugin marketplace | **NO** |
| **Keycloak** | `keycloak/keycloak` | `main` (`8e7f0ca5fe7f`) | `Apache-2.0` | `2026-12-13` (Active) | `Service adapter` | G04 | Optional external OIDC/SSO IdP; Gateway remains scoped resource server | **NO** |
| **Google API Defs** | `googleapis/googleapis` | `master` (`b958589b4265`) | `Apache-2.0` | `2026-12-11` (Active) | `Architectural inspiration` | G02, G14 | Protobuf/gRPC schema conventions only until gRPC surface is approved | **NO** |
| **Standard Webhooks** | `standard-webhooks/standard-webhooks` | `main` (`d897a9ffdcbb`) | `Apache-2.0` | `2026-12-04` (Active) | `Architectural inspiration` | G10, G22 | Interoperable HMAC-SHA256 webhook signature/timestamp/replay spec (`GW6`) | **NO** |
| **CloudEvents** | `cloudevents/spec` | `main` (`dc588a254d1d`) | `Apache-2.0` | `2026-12-10` (Active) | `Architectural inspiration` | G06, G18 | External envelope mapping candidate only; preserve `EventEnvelope` (`v1`) | **NO** |
| **rustls** | `rustls/rustls` | `main` (`96b105bced9f`) | **`NOASSERTION`** | `2026-12-11` (Active) | `Dependency candidate` | G21 | Multi-license (`Apache-2.0 / ISC / MIT` in `rustls/`); verify exact `Cargo.toml` SPDX via `cargo-deny` in `GW4` | **NO** |
| **aws-lc-rs** | `aws/aws-lc-rs` | `main` (`e322e42f8a70`) | **`NOASSERTION`** | `2026-12-12` (Active) | `Dependency candidate` | G21, G22 | Multi-license (`ISC` / `Apache-2.0` / OpenSSL legacy notices in `aws-lc-sys/`); native C/CMake/NASM build & `X25519MLKEM768` interop check required; **no FIPS claim** | **NO** |
| **PyO3** | `PyO3/pyo3` | `main` (`0c932d0a1530`) | `Apache-2.0` | `2026-12-12` (Active) | `Dependency candidate` | G14 | Dual `MIT OR Apache-2.0`; Python 3.11–3.13 ABI3 & GIL-release audit required (`ADR-0012`) | **NO** |
| **maturin** | `PyO3/maturin` | `main` (`7483badcd155`) | `Apache-2.0` | `2026-12-13` (Active) | `Dependency candidate` | G14 | Dual `MIT OR Apache-2.0`; build-time wheel packaging tool gated by `ADR-0012` (`D02`) | **NO** |
| **OpenBao** | `openbao/openbao` | `main` (`ea9364914181`) | **`MPL-2.0`** | `2026-12-11` (Active) | `Service adapter` | G23 | **Copyleft-file note (`MPL-2.0`):** external network KMS/transit service only (`GW7`), never linked into Gateway; optional, never mandatory locally | **NO** |
| **SPIFFE / SPIRE** | `spiffe/spire` | `main` (`d10326659eb6`) | `Apache-2.0` | `2026-12-12` (Active) | `Deferred technology` | G21, G04 | Optional workload mTLS identity for distributed multi-host deployments (`Gate D`) | **NO** |

### Non-Repository Standards & Checklists (Architectural Inspiration Only)
- **OWASP API Security Top 10 & OWASP GenAI** (`owasp.org`, `genai.owasp.org`) — `G24` threat-model checklists (`Reuse Authorized: N/A — reference standard`).
- **NIST FIPS 203 / 204 / 205** (`csrc.nist.gov`) — `G21`/`G22` algorithm naming & parameter reference only (**never implement homemade PQ primitives**).

---

## 3. Mandatory Adoption Gate (Per Candidate)

Before any candidate transitions from `Reuse Authorized: NO` to an actual dependency in `Cargo.toml` or `pyproject.toml`:
1. Pin exact upstream tag/commit and verify root **and** relevant subtree SPDX licenses + `NOTICE`/attribution obligations (`cargo-deny` / manual review for `NOASSERTION` or `MPL-2.0`).
2. Confirm upstream is actively maintained (do not adopt archived repositories such as `tensorzero/tensorzero` as runtime dependencies).
3. Run vulnerability/advisory checks (`cargo-audit` / `uv audit`) and inspect transitive dependency footprint.
4. Verify OS/architecture build compatibility across targeted platforms and obtain explicit phase/ADR approval.

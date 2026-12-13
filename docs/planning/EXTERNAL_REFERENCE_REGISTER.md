# Kaiwen Gateway — External Reference & OSS Evaluation Register

> **Status:** `STUDY REGISTER ONLY — NO LICENSE CLEARANCE OR SOURCE ACQUISITION`
> **Source:** Original Development Notebook (`2026-12-10`, SHA-256 `12b0305be2ce27ae22b141646f621b3984ac919065f41d050cc4f362450f8af6`, §3 & §9)
> **Rule:** **No third-party source code is copied or vendored by this register.** Before adopting any crate, adapter, or dependency, engineers must pin an exact release/commit, audit root and subtree SPDX licenses + `NOTICE` obligations, check advisories, and obtain phase/ADR approval.

---

## 1. Core & Platform Reference Register (Notebook §3)

| Candidate | Repository / Spec | Target Feature Group(s) | Proposed Classification | What to Study / Evaluate | Guardrail / Non-Goal |
| --- | --- | :---: | --- | --- | --- |
| **Axum** | `tokio-rs/axum` | G02, G03 | `Dependency candidate` (GW2/GW3 server) | Rust HTTP/WS router, Tower middleware, Hyper integration | Keep completely out of `kaiwen-core` |
| **Pingora** | `cloudflare/pingora` | G02, G19 | `Deferred spike` | High-performance Rust proxy, connection pooling, load balancing | Not a mandatory dependency; do not turn Gateway into a general L7 reverse proxy |
| **Agentgateway** | `agentgateway/agentgateway` | G08, G04, G13 | `Reference pattern` / `Optional adapter` | Rust MCP/A2A/LLM proxy patterns, auth & observability | Gateway carries proposals only; Agent owns tool approvals |
| **Centrifugo** | `centrifugal/centrifugo` | G06, G11, G14 | `Reference pattern` | Reconnect cursors, history/recovery, presence, client SDK ergonomics | Study wire/recovery patterns only; preserve `/ws/events/v1` compatibility |
| **LiveKit / SIP** | `livekit/livekit`, `livekit/sip` | G09 | `Optional external service / adapter` (GW7) | Rooms, WebRTC/SFU, mobile clients, SIP bridge | **Do not build an SFU or PBX inside Gateway Core** |
| **str0m** | `algesten/str0m` | G09 | `Deferred spike` (GW7) | Rust Sans-I/O WebRTC engine | Prototype only if embedded WebRTC media is justified by an approved ADR |
| **NATS / JetStream** | `nats-io/nats-server` | G06, G12 | `Optional backend` (post-Redis parity) | Subject routing, at-least-once streams, request/reply, replay | **Redis parity (`E3`/`E4`/`N3`) first**; do not replace Redis by default |
| **Novu** | `novuhq/novu` | G07 | `Reference pattern` / `Optional adapter` (GW7) | Preference/template/multi-channel notification workflows | Audit subtree licensing carefully; app owns inbox/consent |
| **TensorZero** | `tensorzero/tensorzero` | G08 | `Reference pattern` / `Optional adapter` | Model protocol translation, inference routing, metrics | Do not build a general multi-LLM proxy in Core |
| **Envoy Gateway / Kong** | `envoyproxy/gateway`, `kong/kong` | G02, G19 | `Reference pattern` / `Interop` | Declarative routes, policy layering, control/data-plane split | Do not replace general Kubernetes/cloud ingress |
| **Keycloak** | `keycloak/keycloak` | G04 | `Optional external IdP` | OIDC, SSO, identity federation, JWKS | Gateway remains a resource server; never embed an IdP |
| **Google API Definitions** | `googleapis/googleapis` | G02, G14 | `Reference pattern` | Language-neutral Protobuf/gRPC API design conventions | Reference only until gRPC surface is approved |
| **Standard Webhooks** | `standard-webhooks/standard-webhooks` | G10, G22 | `Standard reference` (GW6) | Interoperable webhook signatures, timestamps, replay window | Adopt spec conventions for signed webhooks when GW6 is approved |
| **CloudEvents** | `cloudevents/spec` | G06, G18 | `Mapping candidate` | Vendor-neutral external event envelope | Optional external mapping only; preserve `EventEnvelope` (`v1`) compatibility |

---

## 2. Security, Cryptography & Bindings Reference Register (Notebook §9)

| Candidate | Source / Standard | Target Feature Group(s) | Proposed Classification | What to Study / Evaluate | Guardrail / Non-Goal |
| --- | --- | :---: | --- | --- | --- |
| **rustls + aws-lc-rs** | `rustls.dev` / `aws-lc-rs` | G21 | `Dependency candidate` (GW4) | TLS 1.3 defaults and `X25519MLKEM768` hybrid KEX support | Requires live target-OS/client interop testing; no FIPS claim |
| **PyO3 / maturin** | `PyO3/maturin` | G14 | `Tooling / binding candidate` (GW1/GW4) | Rust-to-Python extension modules, ABI3 wheels, GIL release | Packaging policy gated by `ADR-0012` (`D02`) |
| **OpenBao** | `openbao/openbao` | G23 | `Optional external KMS` (GW7) | Transit encryption / KEK-DEK lifecycle | Strictly optional; never mandatory for local dev/testing |
| **SPIFFE / SPIRE** | `spiffe/spire` | G21, G04 | `Optional service identity` | Workload mTLS identity for distributed deployments | Defer until distributed multi-host Gate D requires it |
| **OWASP API Top 10 & GenAI** | `owasp.org`, `genai.owasp.org` | G24 | `Threat-model checklist` | API auth/quota/SSRF and LLM/tool-injection threat vectors | Checklist input to negative test suites |
| **NIST FIPS 203 / 204 / 205** | `csrc.nist.gov` | G21, G22 | `Cryptographic standards` | ML-KEM / ML-DSA / SLH-DSA algorithm parameters & naming | Standards reference only — **never write homemade PQ crypto** |

---

## 3. Mandatory Adoption Gate (Per Candidate)

Before any candidate moves from `Reference pattern` / `Deferred spike` to an actual dependency in `Cargo.toml` or `pyproject.toml`:
1. Pin exact upstream tag/commit and verify root **and** relevant subtree SPDX licenses + `NOTICE`/attribution requirements.
2. Run vulnerability/advisory check (`cargo-audit` / `cargo-deny` / `uv audit`) and inspect transitive dependency footprint.
3. Verify OS/architecture support (Linux x86_64/arm64, Windows x86_64, macOS arm64 where targeted).
4. Document the bounded integration boundary and obtain explicit phase/ADR approval.

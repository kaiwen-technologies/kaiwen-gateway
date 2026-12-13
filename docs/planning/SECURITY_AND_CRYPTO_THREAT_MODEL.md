# Kaiwen Gateway — Proposed Security & Cryptography Threat Model (`G21`–`G24`)

> **Status:** `PROPOSED — NOT SECURITY CERTIFICATION OR IMPLEMENTATION ACCEPTANCE`
> **Authoritative Active Policy:** [`SECURITY.md`](../../SECURITY.md), [`docs/REQUIREMENTS.md`](../REQUIREMENTS.md) (`SEC-*`), [`AGENTS.md`](../../AGENTS.md) §5
> **Related Proposed ADR:** [`ADR-0013`](../decisions/0013-cryptographic-policy-and-pqc-readiness.md)
> **Source:** Original Development Notebook (`2026-12-10`, SHA-256 `12b0305be2ce27ae22b141646f621b3984ac919065f41d050cc4f362450f8af6`, §9–§10)

This document defines the **proposed** security and cryptography threat model preserving the exact frozen **`G21`–`G24`** identities from notebook §9. It does **not** claim that any proposed control is already implemented, audited, or FIPS/KVKK/GDPR certified.

---

## 1. Trust Boundaries & Data Classification

| Boundary | Trust Assumption | Mandatory Controls |
| --- | --- | --- |
| **Internet / Telephony / Browser Client -> Gateway Ingress** | **Untrusted** until verified | TLS/WSS termination, fail-closed auth (`Authorization: Bearer` or short-lived single-use `Origin`-checked ticket), issuer/audience/expiry/algorithm/scope checks, replay rejection, frame size & JSON depth caps, admission ceilings **before** upstream allocation. |
| **Gateway -> Upstream AI / Provider / IdP / Redis / KMS** | **Independent egress boundary** | Explicit egress allowlist (`wss://` default, loopback-only `ws://` for local test), DNS rebinding / SSRF controls, per-hop TLS & service identity (optional mTLS), server-owned credentials never leaked to clients. |
| **Gateway Event Bus / Streams -> Consuming Apps** | **Transport only (not system of record)** | Scoped references (`event_id`, `correlation_id`, `causation_id`, resource IDs) only. **Prohibited by default in shared events:** raw private emails, API keys, connector OAuth tokens, raw prompts, full report bodies, unconsented raw audio or transcripts. |
| **Cross-Product Crypto Ownership** | **Decentralized by domain owner** | Gateway does **not** centralize encryption for Agent, Memory, or Speech. Memory owns encrypted indexes/backups; Speech owns consented recordings; external IdP owns password hashing (Argon2id). |

---

## 2. `G21` — Cryptographic Policy & Key Management

All cryptographic operations MUST use reviewed, maintained libraries — **never homemade primitives or custom ratchets**.

- **Transport Security (`GW2`):** TLS 1.3 default where supported; scoped TLS 1.2 fallback only with a documented client-compatibility requirement. Optional mTLS / service identity for distributed profiles.
- **Candidate Hybrid Post-Quantum KEX (`GW2`):** `rustls` with `aws-lc-rs` provider supporting `X25519MLKEM768` (aligned with NIST FIPS 203), subject to live target-OS build and client/proxy interop testing.
  - **Mandatory Non-Claims:** Hybrid KEX is **NOT** post-quantum authentication (signatures), **NOT** end-to-end encryption (E2EE), **NOT** plaintext protection across TLS-terminating proxies or AI inference boundaries, and **NOT** FIPS 140-3 certification.
  - **Fail-Closed `PQ-required`:** If an operator configures a `PQ-required` profile and the peer cannot negotiate hybrid KEX, the handshake MUST fail closed with explicit downgrade telemetry.
- **AEAD & Integrity (`GW3`/`GW5`):** AES-256-GCM or ChaCha20-Poly1305 for justified application-storage/message protection (unique nonce per key, AAD binding schema version, tenant/scope metadata, and `key_id`). Avoid double-encrypting every live audio frame (`GW4`). Constant-time HMAC-SHA256 with timestamp & replay window for provider webhooks (`G09`/`GW5`). Plain SHA-256 checksums are not authentication; Argon2id belongs strictly to an external IdP.
- **Key Lifecycle, Envelope Encryption & Optional KMS (`GW1`/`GW5`):** Local OS keystore abstraction (Windows DPAPI/Credential Manager, Apple Keychain, Linux Secret Service where available) with fail-closed behavior if unavailable. Optional external OpenBao Transit / managed KMS (`KEK` wraps per-object/per-tenant `DEK`, rotation, rewrap, backup/restore drills) — **never mandatory for local dev/testing**.
- **True E2EE Boundary:** Optional future messaging module only using a vetted protocol (e.g., Signal PQXDH/MLS references, no invented ratchet); server-side AI inference inherently requires authorized plaintext at the inference boundary.

---

## 3. `G22` — Zero Trust, Abuse Resistance & Privacy

- **Strict Token & Scope Discipline (`GW1`/`GW5`):** Verify issuer, audience, expiry, algorithm (`none`/confusion rejected), scopes, and bounded JWKS refresh; **never accept an OIDC ID token as an access token**. Short-lived scoped WS tickets + `Origin` checks for browsers.
- **Authoritative Isolation (`GW1`/`GW3`/`GW6`):** Enforce tenant, topic, and recipient isolation at the authoritative boundary (`NotificationsTopicAuthorizer`). Gateway hooks (`G15`) may tighten or veto policy, **never weaken mandatory gates**.
- **Abuse & Egress Budgets (`GW1`/`GW5`):** Enforce rate, byte, connection, subscription, and CPU budgets (`1 MiB`/conn, `32 MiB` global baseline), load shedding, bounded timeouts, egress allowlists, and SSRF / DNS-rebinding protection.
- **Optional Distributed Identity:** External IdP (e.g., Keycloak) and optional workload identity (`SPIFFE`/`SPIRE`) for multi-service deployments — never embed an account/login database in Gateway Core.
- **Agent Boundary (`GW6`):** Encryption does not prevent prompt injection or an authenticated attacker; Agent independently authorizes tools, approvals, sandboxes, and model data egress.

---

## 4. `G23` — Evolvability & Extensibility

- **Small Stable Core:** Opt-in modules via feature flags and typed ports; compile-time/static registration first.
- **Independent Versioning & Contracts:** Keep Python/Rust package versions, Core contract versions, and wire schema versions independent, backed by versioned golden fixtures (`G16`) and explicit deprecation policy.
- **Safe Extension Boundary:** Prefer host-managed process/network adapters (MCP/HTTP/gRPC) over arbitrary native shared-library plugin loading.
- **Organization Handbook Standard:** Draft an organization-wide security/cryptography standard **separately** in the company Handbook. Do **not** create a `kaiwen-security` or `kaiwen-crypto` repository now; extract a shared Rust crate only if repeated stable code, at least two independent consumers, and explicit maintenance/security ownership justify it.

---

## 5. `G24` — Security Verification & Supply Chain

- **Pre-Implementation & CI Gates:** Threat model, data classification, and cryptographic inventory first (`GW0`). Existing Python controls (`uv lock --check`, `uv audit --locked`, SHA-pinned Actions, OIDC Trusted Publishing with `PYPI_PUBLISH_AUTHORIZED=false`) plus Rust gates (`cargo-audit`, `cargo-deny`, CycloneDX/SPDX SBOM, `cargo-fuzz`/property tests, candidate Sigstore signed provenance) starting in `GW1`/`GW8`.
- **Negative & Resilience Matrix (`GW1`–`GW8`):** Token rotation, rejected algorithms, replay, cross-tenant/cross-recipient leakage, malformed packet/SSRF/DoS, broker outage & reconnect, crash recovery with duplicate at-least-once delivery, TLS resumption replay policy (no early data for non-idempotent actions), KMS latency/outage, and key rotation/loss/restore drills.
- **Honesty Rule:** Passing automated scans and reviews is evidence of executed checks, never a guarantee of zero vulnerabilities.

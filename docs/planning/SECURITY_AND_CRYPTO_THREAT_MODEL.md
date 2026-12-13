# Kaiwen Gateway — Proposed Security & Cryptography Threat Model (`G21`–`G24`)

> **Status:** `PROPOSED — NOT SECURITY CERTIFICATION OR IMPLEMENTATION ACCEPTANCE`
> **Authoritative Active Policy:** [`SECURITY.md`](../../SECURITY.md), [`docs/REQUIREMENTS.md`](../REQUIREMENTS.md) (`SEC-*`), [`AGENTS.md`](../../AGENTS.md) §5
> **Related Proposed ADR:** [`ADR-0013`](../decisions/0013-cryptographic-policy-and-pqc-readiness.md)
> **Source:** Original Development Notebook (`2026-12-10`, SHA-256 `12b0305be2ce27ae22b141646f621b3984ac919065f41d050cc4f362450f8af6`, §9–§10)

This document defines the **proposed** security and cryptography threat model for the `G21`–`G24` scope. It does **not** claim that any proposed control is already implemented, audited, or FIPS/KVKK/GDPR certified.

---

## 1. Trust Boundaries & Data Classification

| Boundary | Trust Assumption | Mandatory Controls |
| --- | --- | --- |
| **Internet / Telephony / Browser Client -> Gateway Ingress** | **Untrusted** until verified | TLS/WSS termination, fail-closed auth (`Authorization: Bearer` or short-lived single-use `Origin`-checked ticket), issuer/audience/expiry/algorithm/scope checks, replay rejection, frame size & JSON depth caps, admission ceilings **before** upstream allocation. |
| **Gateway -> Upstream AI / Provider / IdP / Redis / KMS** | **Independent egress boundary** | Explicit egress allowlist (`wss://` default, loopback-only `ws://` for local test), DNS rebinding / SSRF controls, per-hop TLS & service identity (optional mTLS), server-owned credentials never leaked to clients. |
| **Gateway Event Bus / Streams -> Consuming Apps** | **Transport only (not system of record)** | Scoped references (`event_id`, `correlation_id`, `causation_id`, resource IDs) only. **Prohibited by default in shared events:** raw private emails, API keys, connector OAuth tokens, raw prompts, full report bodies, unconsented raw audio or transcripts. |
| **Cross-Product Crypto Ownership** | **Decentralized by domain owner** | Gateway does **not** centralize encryption for Agent, Memory, or Speech. Memory owns encrypted indexes/backups; Speech owns consented recordings; external IdP owns password hashing (Argon2id). |

---

## 2. Cryptographic Candidate Profiles (`G21`–`G23`)

All cryptographic operations MUST use reviewed, maintained libraries — **never homemade primitives or custom ratchets**.

### 2.1 Transport Security & Hybrid Post-Quantum Readiness (`G21`)
- **Baseline:** TLS 1.3 by default where supported; scoped TLS 1.2 fallback only with a documented client-compatibility requirement. Optional mTLS / SPIFFE service identity for selected distributed east-west hops.
- **Candidate Hybrid Key Agreement:** `rustls` with `aws-lc-rs` provider supporting `X25519MLKEM768` (X25519 + ML-KEM-768, aligned with NIST FIPS 203).
- **Mandatory Non-Claims:**
  1. Hybrid key exchange (`X25519MLKEM768`) protects confidentiality of key agreement against harvest-now-decrypt-later; it is **NOT** post-quantum authentication (signatures), **NOT** end-to-end encryption (E2EE), and **NOT** plaintext protection across TLS-terminating proxies or AI inference boundaries.
  2. Choosing `aws-lc-rs` does **NOT** establish FIPS 140-3 certification.
  3. An explicit `PQ-required` profile MUST **fail closed** if hybrid negotiation is unsupported — never silently downgrade.
- **Verification Gate:** Actual target-OS builds and client/proxy interop tests are mandatory before documenting hybrid PQ as supported.

### 2.2 Authenticated Encryption & Message Integrity (`G22`)
- **AEAD Candidates:** AES-256-GCM or ChaCha20-Poly1305 for justified application-storage or sensitive envelope payloads, requiring:
  - Strict unique-nonce policy (never reuse `(key, nonce)`),
  - Authenticated Associated Data (AAD) binding schema version, tenant/scope metadata, and `key_id`,
  - Key rotation support without silent downgrade.
- **Webhook Signatures:** Constant-time HMAC-SHA256 verification (aligned with Standard Webhooks where applicable), mandatory timestamp tolerance, bounded replay window, and dual-key rotation.
- **Hashing Boundary:** Plain SHA-256 checksums verify file/payload integrity only; they are **not** authentication. Password hashing (Argon2id) belongs strictly to an external IdP, never a new Gateway login database.

### 2.3 Envelope Encryption & Optional KMS (`G23`)
- **Envelope Pattern:** Separate Key Encryption Keys (KEK) from Data Encryption Keys (DEK) with explicit rotation, rewrap, and backup/restore drills.
- **Optional Providers:** Local OS keystore adapters (Windows DPAPI/Credential Manager, macOS Keychain, Linux Secret Service where available) or optional external KMS (e.g., OpenBao Transit).
- **Zero Mandatory Local Infra:** OpenBao or managed KMS MUST remain **optional**; local unit tests and core library usage must never require a running vault.
- **E2EE Boundary:** True client-to-client E2EE is a future messaging proposal not satisfied by TLS. Server-side AI inference inherently requires authorized plaintext at the inference boundary.

---

## 3. Abuse Controls, Reliability & Supply-Chain Security (`G24`)

1. **Token & Scope Discipline:** Strictly distinguish OAuth access tokens from OIDC ID tokens (never accept an ID token as an access token); handle JWKS rotation fail-closed; enforce tenant/recipient/topic authorization at the authoritative boundary (host hooks may veto/tighten, never weaken).
2. **Resource Budgets:** Enforce CPU, byte, connection, subscription, and queue budgets (`1 MiB`/conn, `32 MiB` global baseline), bounded timeouts, bounded retries with jitter, and no unbounded error/frame logging.
3. **Negative Verification Matrix (Mandatory in `GW1`–`GW5`):**
   - Token rotation, rejected `alg` (`none`, symmetric/asymmetric confusion), expired/replayed tickets, cross-tenant & cross-recipient access, wildcard escalation.
   - Redis broker outage & reconnect without weakening auth.
   - Crash recovery with duplicate at-least-once delivery.
   - Key rotation, key loss, and backup-restore failure modes.
4. **Rust & Python Supply-Chain Gates:**
   - Python: existing `uv lock --check`, `uv audit --locked`, SHA-pinned GitHub Actions, OIDC Trusted Publishing with `PYPI_PUBLISH_AUTHORIZED=false` default.
   - Rust (when `GW1` begins): `cargo-audit`, `cargo-deny` (licenses + advisories + duplicate-crate checks), CycloneDX/SPDX SBOM generation, parser fuzz/property tests (`cargo-fuzz` / `proptest`), and candidate signed provenance.
   - **Honesty rule:** Passing automated scans is evidence of executed checks, never a guarantee of zero vulnerabilities.

---

## 4. Organization Handbook Dependency

An organization-wide security and cryptography standard should be drafted **separately** in the company Handbook. Do **not** create a new `kaiwen-security` or `kaiwen-crypto` repository now; extract a shared Rust crate only if repeated stable code, at least two independent consumers, and explicit security/maintenance ownership justify it.

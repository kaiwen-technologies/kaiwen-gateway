# ADR-0013: Cryptographic Policy, TLS/Hybrid-PQ Readiness, and Secret Ownership Boundaries

- **Status:** Proposed (GW0 planning; maintainer acceptance pending; **not implemented**)
- **Date:** 2026-12-13
- **Decision owners:** Kaiwen Gateway maintainers
- **Related requirements:** `SEC-001`–`008`, `SEC-EVT-001`–`003`, `SECURITY.md`, `G21`–`G24`, `ADR-0011`
- **Supersedes:** None (complements [`SECURITY.md`](../../SECURITY.md) without weakening any active control)

## Context and problem

`v0.1.0b2` relies on upstream reverse proxies for server-side TLS termination (defaulting to loopback `127.0.0.1`), `websockets`/stdlib TLS for outbound OpenAI connections, transport-layer HMAC-SHA256 bearer tokens for synthetic endpoints (`transports/synthetic/tokens.py`), host-provided `EventsTicketVerifierPort` (with Gateway-owned `BoundedTicketReplayCache` / `RedisTicketReplayCache`) for `/ws/events/v1`, and zero raw audio/transcript persistence by default (`SEC-006`).

As Kaiwen Gateway plans for a potential Rust server/runtime (`ADR-0011`) and broader `G21`–`G24` security capabilities (TLS 1.3, candidate hybrid post-quantum key agreement, authenticated encryption for justified durable records, signed webhooks, and optional KMS/keystore adapters), the repository needs explicit cryptographic boundaries to prevent:
- Homemade cryptography or unreviewed primitives,
- Misleading security claims (e.g., conflating hybrid TLS KEX with post-quantum authentication, E2EE, or FIPS certification),
- Centralizing encryption keys for other products (Memory, Speech, Agent) inside Gateway, or
- Making external vaults (e.g., OpenBao) mandatory for local development and testing.

## Decision

1. **Transport Profile (`G21`, `GW2`):**
   - Default to **TLS 1.3** where Gateway terminates or initiates TLS; permit TLS 1.2 fallback only via explicit configuration for documented client compatibility.
   - Evaluate **`rustls` with `aws-lc-rs`** for hybrid post-quantum key agreement (`X25519MLKEM768`, aligned with NIST FIPS 203) in `GW2`, subject to live target-OS build and client/proxy interop testing.
   - Enforce **fail-closed `PQ-required`** behavior: if an operator configures a PQ-required profile and the peer cannot negotiate hybrid KEX, the handshake MUST fail rather than silently downgrade.
   - Explicitly document that hybrid KEX is **not** post-quantum authentication, **not** E2EE, **not** plaintext protection across TLS-terminating proxies or AI inference, and **not** FIPS certification.
2. **Application-Layer Primitives (`G21`, `G09`, `GW3`/`GW5`):**
   - Use only reviewed library implementations of **AES-256-GCM** or **ChaCha20-Poly1305** for any justified AEAD encryption, with unique-nonce enforcement and AAD binding version, tenant/scope, and `key_id`. Avoid double-encrypting live audio frames (`GW4`).
   - Use **constant-time HMAC-SHA256** with timestamp and bounded replay-window checks for provider webhook verification (`Standard Webhooks` where applicable, `G09`/`GW5`).
   - Never use plain SHA-256 digests as authentication, and never embed a user password store / Argon2id login database in Gateway (password hashing belongs strictly to an external IdP, `G22`).
3. **Envelope Encryption & Optional KMS (`G21`, `GW1`/`GW5`):**
   - Separate KEK and DEK lifecycles with explicit key rotation, rewrap, and restore testing whenever encrypted storage is justified.
   - Keep external KMS (e.g., OpenBao Transit) and OS keystores (Windows DPAPI/Credential Manager, macOS Keychain, Linux Secret Service) strictly **optional** behind typed ports (`GW1`); never require a running KMS for core library usage or unit tests.
   - Preserve **zero raw audio/transcript persistence by default (`SEC-006`)** and never centralize Agent, Memory, or Speech encryption inside Gateway.
4. **Zero Trust, Evolvability & Supply Chain (`G22`, `G23`, `G24`):**
   - Gate Rust additions on `cargo-audit`, `cargo-deny`, SBOM generation, and parser fuzz/property tests (`G24`) alongside existing Python `uv audit --locked` and OIDC Trusted Publishing controls.
   - Draft the organization-wide cryptography standard separately in the company Handbook (`G23`); do **not** create a separate `kaiwen-security` or `kaiwen-crypto` repository unless multiple independent consumers and dedicated maintenance ownership justify extraction.

## Alternatives considered

1. **Delegate All TLS & Cryptography Permanently to External Reverse Proxies Only:**
   - *Pros:* Smaller Gateway codebase.
   - *Cons:* Insufficient for direct Gateway egress TLS/mTLS control, signed webhook verification, and optional embedded/sidecar deployments requiring explicit `PQ-required` fail-closed policy.
2. **Create a Shared `kaiwen-crypto` Repository Immediately:**
   - *Pros:* Theoretical cross-repo reuse.
   - *Cons:* Premature abstraction before two stable consumers exist; increases cross-repo coupling and supply-chain maintenance overhead.

## Consequences and trade-offs

- **Positive:** Establishes crisp, auditable cryptographic boundaries and prevents overclaiming (PQ, E2EE, FIPS) before implementation begins.
- **Negative:** `aws-lc-rs` introduces native build-toolchain considerations (C/CMake/NASM on some platforms) that must be validated across Linux/Windows/macOS CI in `GW2`.

## Validation / acceptance evidence

- **GW0:** Threat model documented in [`docs/planning/SECURITY_AND_CRYPTO_THREAT_MODEL.md`](../planning/SECURITY_AND_CRYPTO_THREAT_MODEL.md) and Open Decisions `D06`–`D07` registered.
- **GW2 / GW5 / GW8 (Required upon acceptance):** Live TLS 1.3 / `X25519MLKEM768` interop test matrix & `PQ-required` fail-closed negative test (`GW2`), AEAD nonce/AAD tamper & constant-time webhook HMAC tests (`GW3`/`GW5`), and `cargo-audit`/`cargo-deny`/fuzzing/independent audit (`GW8`).

## Reconsideration triggers

- Target platform CI cannot reliably build or interop with `aws-lc-rs` (evaluate alternative reviewed rustls crypto providers).
- Maintainer approves an organization-wide Handbook cryptographic standard that supersedes specific algorithm profiles here.
- A concrete, approved customer requirement introduces true client-to-client E2EE messaging.

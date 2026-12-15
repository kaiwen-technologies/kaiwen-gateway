# GW2.2-A D10 Cryptographic Dependency Decision Record

- **Status:** Experimental `GW2.2-A` Scoped Dependency Audit (Draft PR candidate; **NOT** approval for `GW2.2-B` WebSocket framing, `GW2.3` FFI, or `ADR-0013` TLS/PQC/KMS)
- **Scope:** Narrowly scoped to synthetic bearer-token HMAC-SHA256 verification, URL-safe Base64 decoding, key zeroization, and RFC 6455 `Sec-WebSocket-Accept` SHA-1 derivation inside `crates/kaiwen-transport`.
- **Preserved Invariants:**
  - `crates/kaiwen-core`: **0 external runtime dependencies** (unchanged; dev-only `serde_json` unchanged).
  - `#![forbid(unsafe_code)]` preserved in all first-party crates.
  - `deny.toml` license allowlist (`MIT`, `Apache-2.0`, `ISC`, `Unicode-3.0`) **100% unchanged**.
  - Zero custom cryptographic primitives.
  - Zero unused WebSocket framing crates added in `GW2.2-A` (`tokio-tungstenite` deferred to `GW2.2-B`).

---

## Selected Direct Cryptographic Dependencies (`crates/kaiwen-transport`)

| Crate | Exact Version | Features | License | MSRV (`<= 1.99.1`) | Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`hmac`** | `0.13.0` | `features = ["zeroize"]` | `MIT OR Apache-2.0` | `1.85` | Constant-time HMAC-SHA256 verification via `Mac::verify_slice` (uses `digest 0.11.3` + `ctutils 0.4.9`, avoiding `subtle`'s `BSD-3-Clause`) |
| **`sha2`** | `0.11.3` | `default-features = false, features = ["zeroize"]` | `MIT OR Apache-2.0` | `1.88` | Pure Rust SHA-256 digest for HMAC-SHA256 |
| **`sha1`** | `0.11.0` | `default-features = false` | `MIT OR Apache-2.0` | `1.85` | RFC 6455 §1.3 `Sec-WebSocket-Accept` derivation only (never used for authentication or signatures) |
| **`base64`** | `0.23.1` | `default-features = false, features = ["alloc"]` | `MIT OR Apache-2.0` | `1.71.0` | URL-safe unpadded Base64 decoding for synthetic tokens & standard Base64 for RFC 6455 keys/accepts (`simd-unsafe` explicitly disabled) |
| **`zeroize`** | `1.9.2` | `default-features = false, features = ["alloc"]` | `Apache-2.0 OR MIT` | `1.85` | `Zeroizing<Vec<u8>>` zeroization of signing secret bytes on drop |

*(Note: Host-generated `ConnectionId` values for synthetic tests use deterministic/monotonic atomic counters or caller-provided IDs in `GW2.2-A`, avoiding any OS-RNG dependency until `GW2.2-B` evaluates `getrandom` if needed.)*

## Security & Supply-Chain Verification
- Every transitive crate in `Cargo.lock` must pass `cargo audit` (0 advisories) and `cargo deny check` (`advisories ok, bans ok, licenses ok, sources ok`) on `ubuntu-latest` without modifying `deny.toml`.
- `SHA-1` is strictly isolated to RFC 6455 `Sec-WebSocket-Accept` computation as mandated by the WebSocket specification and is never used for credentials, signing, or integrity protection.

# GW2.15 Experimental Loopback TLS 1.3 & `X25519MLKEM768` Hybrid PQ Qualification Report (`WP-16`–`WP-28`)

> **Date:** 2026-12-28  
> **Governance Status:** `ADR-0013` remains **`Proposed`** overall. Narrow `D10` `BSD-3-Clause` license amendment merged via PR #122 (`9ebd2999`). Experimental opt-in Cargo features `tls-rustls` and `tls-rustls-pq` in `crates/kaiwen-transport`.  
> **Authoritative Runtime:** Pure Python `kaiwen-gateway==0.1.0b2` (`backend="python"` default; untouched).

---

## 1. Qualified Library & Provider Selection (`WP-17`–`WP-20`)

- **Opt-in Cargo Features (`crates/kaiwen-transport/Cargo.toml`):**
  - `tls-rustls`: `rustls 0.23.49` (`ring`, `std`) + `tokio-rustls 0.26.6` (`ring`) + `rustls-pki-types 1.16.0` (classical TLS 1.3; `PqHybridRequired` fails closed at configuration time).
  - `tls-rustls-pq`: enables `rustls/aws_lc_rs` + `rustls/prefer-post-quantum` + `tokio-rustls/aws_lc_rs` (`aws-lc-rs 1.20.0`, `aws-lc-sys 0.48.0`) — restricts `CryptoProvider::kx_groups` solely to `rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768` under `TlsKeyExchangePolicy::PqHybridRequired`.
- **Zero Custom Crypto / Zero `unsafe`:** All cryptographic primitives live in maintained `rustls` / `ring` / `aws-lc-rs` crates; `#![forbid(unsafe_code)]` holds across all Gateway workspace crates, and `crates/kaiwen-core` retains **0** external runtime dependencies.
- **Native Toolchain (`WP-18`):** Qualified locally on Windows x86_64 with Visual Studio 2022 `cmake 3.31.6-msvc6` + MSVC, and in CI on `ubuntu-latest` + `windows-latest` with `cargo-audit` & `cargo-deny --all-features`.

---

## 2. Verified Security & Negotiation Evidence (`WP-21`–`WP-25`)

All tests in `crates/kaiwen-transport/tests/tls_loopback_qualification.rs` PASS:
1. **`tls13_classical_loopback_handshake_and_wss_upgrade_succeed`:** Strict `TLSv1_3`, real `rcgen` X.509 cert verification (`RootCertStore`, zero `accept_invalid_certs`), and live WebSocket-over-TLS 1.3 (`wss://`) upgrade & frame roundtrip.
2. **`tls13_client_rejects_untrusted_certificate_and_san_mismatch`:** Rejects untrusted CA and hostname/SAN mismatch (`example.com` vs `localhost`).
3. **`tls13_stalled_handshake_times_out_saturation_bounds_and_plaintext_rejected`:** Enforces bounded pending-handshake semaphore (`max_pending_handshakes`), bounded handshake deadline (`80 ms`), permit release on exit, and plaintext HTTP rejection.
4. **`tls13_pq_hybrid_x25519mlkem768_negotiates_and_rejects_classical_downgrade`** (`--features tls-rustls-pq`):
   - **Actual negotiated group verified on BOTH client and server:** `conn.negotiated_key_exchange_group()` == `Some(NamedGroup::X25519MLKEM768)` (`pq_hybrid_negotiated == true`).
   - **Zero silent classical downgrade:** Classical-only (`X25519`) client connecting to `PqHybridRequired` server is strictly rejected on both client and server.
5. **`tls13_pq_required_fails_closed_without_pq_feature`** (`--features tls-rustls` without `tls-rustls-pq`): Strictly fails closed with `TransportError::InvalidSecurityConfig`.

---

## 3. Anti-Overclaiming & Scope Boundaries (`ADR-0013`)

- Hybrid `X25519MLKEM768` provides post-quantum key-exchange protection against harvest-now-decrypt-later on the loopback TLS 1.3 hop only.
- It is **not** post-quantum authentication (certificates remain classical X.509), **not** end-to-end encryption across downstream proxies/AI providers, **not** FIPS certification, and **not** production certificate/KMS infrastructure.

# D10 Narrow License-Policy Amendment: `BSD-3-Clause` (`WP-12`–`WP-15`)

> **Date:** 2026-12-28  
> **Authorization:** Scoped Maintainer Decision `D10` (`BSD-3-Clause` permissive license addition only)  
> **Scope:** `deny.toml` `[licenses].allow` only; all other supply-chain, advisory, wildcard, source, and `all-features = true` controls remain strictly enforced.

---

## 1. Verified License Evidence (`WP-12`)

Both maintained Rust TLS 1.3 / hybrid post-quantum (`X25519MLKEM768`) provider paths transitively depend on `BSD-3-Clause` crates:

| Crate | Verified Version | Verified SPDX Expression | Purpose |
|---|---:|---|---|
| `subtle` | `2.6.1` | `BSD-3-Clause` | Constant-time primitives (transitive dependency of `rustls 0.23.x`) |
| `aws-lc-sys` | `0.48.0` | `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)` | Native AWS-LC cryptographic primitives for `aws-lc-rs` (`X25519MLKEM768`) |

## 2. Obligations & Preserved Controls (`WP-13`–`WP-14`)

- **Permissive Obligations:** `BSD-3-Clause` requires retaining copyright notices, conditions, and disclaimer in source/binary redistributions and prohibits unauthorized endorsement.
- **Strictly Preserved Controls in `deny.toml`:**
  - `[graph] all-features = true` (unchanged)
  - `[advisories] ignore = []` (zero ignored RUSTSEC advisories)
  - `[bans] wildcards = "deny"` (unchanged)
  - `[sources] unknown-registry = "deny"`, `unknown-git = "deny"` (unchanged)
  - Unapproved licenses (copyleft, GPL/LGPL/MPL, OpenSSL, unknown licenses) remain strictly rejected.
- **Non-Authorization:** This amendment does **not** authorize arbitrary new dependencies, production TLS rollout, KMS, or weakening CI checks.

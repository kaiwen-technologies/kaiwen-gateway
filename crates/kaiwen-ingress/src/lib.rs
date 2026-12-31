//! Kaiwen Gateway `GW5` — Resource-Server Auth (`G02`), Declarative Ingress/Routing (`G05`),
//! and Signed Webhooks / SSRF / Bounded Retry & DLQ (`G09`).
//!
//! - Zero new external third-party crates (reuses `base64`, `hmac`, `sha2`, `serde`, `serde_json`,
//!   `zeroize`, and `kaiwen-core`).
//! - `#![forbid(unsafe_code)]`.
//! - No embedded user login/password database (`G02`/`G22`: external `IdP` owns login/MFA).
//! - Rejects OIDC ID tokens used as access tokens; rejects `alg=none` & algorithm confusion.
//! - Never retries non-idempotent requests without an explicit idempotency key (`G05`).
//! - Constant-time HMAC-SHA256 Standard Webhooks verification, replay cache & SSRF guard (`G09`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod auth;
pub mod error;
pub mod routing;
pub mod webhooks;

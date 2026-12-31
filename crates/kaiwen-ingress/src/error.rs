//! Typed, secret-safe error definitions for `kaiwen-ingress` (`G02`, `G05`, `G09`).

use std::fmt;

/// Typed error returned by `GW5` authentication, routing, and webhook operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngressError {
    /// JWT/OIDC, JWKS, or API-key authentication failed (secret-safe static reason).
    AuthFailed {
        /// Static diagnostic reason.
        reason: &'static str,
    },
    /// Token or API key was valid structurally but lacked required scope or was revoked.
    AccessDenied {
        /// Static diagnostic reason.
        reason: &'static str,
    },
    /// Declarative route table or configuration failed validation.
    InvalidConfig {
        /// Static diagnostic reason.
        reason: &'static str,
    },
    /// Target URL failed SSRF / egress allowlist verification.
    SsrfBlocked {
        /// Static diagnostic reason.
        reason: &'static str,
    },
    /// Upstream circuit breaker is currently open (fail-fast load shedding).
    CircuitOpen,
    /// Webhook signature invalid, timestamp out of window, or `webhook-id` replayed.
    WebhookRejected {
        /// Static diagnostic reason.
        reason: &'static str,
    },
    /// Retry attempted on a non-idempotent request without an `Idempotency-Key`.
    NonIdempotentRetryDenied,
    /// Internal synchronization lock was poisoned (fail-closed).
    InternalStatePoisoned,
}

impl fmt::Display for IngressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthFailed { reason } => write!(f, "authentication failed: {reason}"),
            Self::AccessDenied { reason } => write!(f, "access denied: {reason}"),
            Self::InvalidConfig { reason } => write!(f, "invalid ingress config: {reason}"),
            Self::SsrfBlocked { reason } => write!(f, "SSRF egress blocked: {reason}"),
            Self::CircuitOpen => write!(f, "upstream circuit breaker is open"),
            Self::WebhookRejected { reason } => write!(f, "webhook rejected: {reason}"),
            Self::NonIdempotentRetryDenied => {
                write!(
                    f,
                    "retry denied for non-idempotent request without idempotency key"
                )
            }
            Self::InternalStatePoisoned => write!(f, "ingress internal state lock poisoned"),
        }
    }
}

impl std::error::Error for IngressError {}

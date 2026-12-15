//! Secret-safe typed error taxonomy for `kaiwen-transport` (`GW2.1`).

use std::error::Error;
use std::fmt;

use kaiwen_core::error::CoreError;

/// Unified secret-safe error type for `kaiwen-transport`.
#[derive(Clone, PartialEq, Eq)]
pub enum TransportError {
    /// Requested bind host is empty, unresolvable, or resolves to any non-loopback IP.
    NonLoopbackBind {
        /// Sanitized static reason omitting raw untrusted input.
        reason: &'static str,
    },
    /// Requested TCP port is invalid (`0` is rejected on public CLI bind validation).
    InvalidPort {
        /// Sanitized static reason.
        reason: &'static str,
    },
    /// OS TCP listener bind failed (for example, port already occupied or permission denied).
    BindFailed {
        /// Sanitized static reason.
        reason: &'static str,
    },
    /// Server startup failed before transitioning to serving state.
    StartupFailed {
        /// Sanitized static reason.
        reason: &'static str,
    },
    /// Attempted to start a server whose coordinator or lifecycle state is already terminated.
    AlreadyTerminated,
    /// Server HTTP loop terminated with an unexpected transport I/O error.
    ServeFailed {
        /// Sanitized static reason.
        reason: &'static str,
    },
    /// OS termination signal handler installation failed before server startup.
    SignalInstallFailed {
        /// Sanitized static reason.
        reason: &'static str,
    },
    /// Security or resource-limit configuration is invalid.
    InvalidSecurityConfig {
        /// Sanitized static reason.
        reason: &'static str,
    },
    /// WebSocket ingress is disabled or security policy is misconfigured for the target route.
    IngressDisabled {
        /// Sanitized static reason.
        reason: &'static str,
    },
    /// Opening HTTP handshake violated RFC 6455, header hygiene, or bounded size limits.
    HandshakeRejected {
        /// Suggested pre-upgrade HTTP status code (`400`, `403`, `405`, `426`, `431`).
        status_code: u16,
        /// Sanitized static reason (omits raw headers/URLs/tokens).
        reason: &'static str,
    },
    /// Request query string contained a forbidden credential carrier key.
    ForbiddenQueryCredential,
    /// Bearer token failed cryptographic, temporal, or schema verification.
    AuthenticationFailed {
        /// Sanitized static reason (omits raw token, secret, and signature).
        reason: &'static str,
    },
    /// Single-use synthetic token was already consumed (replay detected).
    TokenReplayed,
    /// Process-local replay cache is full after pruning expired entries (fail-closed).
    ReplayCacheExhausted,
    /// `(tenant_id, call_id)` already has an active exclusive owner.
    ActiveCallConflict,
    /// Instance-local active-call registry is at capacity (fail-closed).
    ActiveCallCapacityExceeded,
    /// Internal security state lock (replay cache or active-call registry) is poisoned.
    InternalSecurityStatePoisoned {
        /// Sanitized static reason.
        reason: &'static str,
    },
    /// Underlying `kaiwen-core` error.
    Core(CoreError),
}

impl From<CoreError> for TransportError {
    fn from(value: CoreError) -> Self {
        Self::Core(value)
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackBind { reason } => {
                write!(f, "Loopback bind validation rejected: {reason}")
            }
            Self::InvalidPort { reason } => write!(f, "Invalid TCP port: {reason}"),
            Self::BindFailed { reason } => write!(f, "TCP listener bind failed: {reason}"),
            Self::StartupFailed { reason } => write!(f, "Server startup failed: {reason}"),
            Self::AlreadyTerminated => {
                write!(
                    f,
                    "Cannot start server on an already stopped, draining, or terminating instance"
                )
            }
            Self::ServeFailed { reason } => write!(f, "HTTP server runtime error: {reason}"),
            Self::SignalInstallFailed { reason } => {
                write!(f, "OS shutdown signal registration failed: {reason}")
            }
            Self::InvalidSecurityConfig { reason } => {
                write!(f, "Invalid transport security configuration: {reason}")
            }
            Self::IngressDisabled { reason } => write!(f, "WebSocket ingress disabled: {reason}"),
            Self::HandshakeRejected {
                status_code,
                reason,
            } => write!(
                f,
                "Opening handshake rejected (HTTP {status_code}): {reason}"
            ),
            Self::ForbiddenQueryCredential => {
                write!(f, "Query-parameter credential carriers are forbidden")
            }
            Self::AuthenticationFailed { reason } => {
                write!(f, "Synthetic token authentication failed: {reason}")
            }
            Self::TokenReplayed => {
                write!(
                    f,
                    "Synthetic token has already been consumed (replay detected)"
                )
            }
            Self::ReplayCacheExhausted => {
                write!(f, "Token replay cache capacity exceeded")
            }
            Self::ActiveCallConflict => {
                write!(
                    f,
                    "Active call session already exists for this tenant and call"
                )
            }
            Self::ActiveCallCapacityExceeded => {
                write!(f, "Active call registry capacity exceeded")
            }
            Self::InternalSecurityStatePoisoned { reason } => {
                write!(f, "Internal transport security state poisoned: {reason}")
            }
            Self::Core(err) => write!(f, "Core error: {err}"),
        }
    }
}

impl fmt::Debug for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TransportError({self})")
    }
}

impl Error for TransportError {}

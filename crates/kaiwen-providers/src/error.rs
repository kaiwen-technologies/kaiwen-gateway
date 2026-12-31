//! Typed, secret-safe error definitions for `kaiwen-providers` (`G13`, `G14`).

use std::fmt;

/// Typed error returned by `GW6` provider-gateway and Agent-bridge operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderError {
    /// Configuration or request validation failed (static reason, zero secrets).
    InvalidConfig {
        /// Static diagnostic reason.
        reason: &'static str,
    },
    /// No registered endpoint satisfies the requested capability.
    CapabilityUnsupported {
        /// Static capability name.
        capability: &'static str,
    },
    /// Per-tenant or per-provider request/token quota exceeded.
    QuotaExceeded {
        /// Static quota dimension.
        dimension: &'static str,
    },
    /// Failover requested after stream state was already committed to an endpoint.
    FailoverAfterCommitDenied,
    /// Streaming session is already cancelled or closed.
    SessionClosed,
    /// Tool proposal rejected because it belongs to a stale/inactive turn.
    StaleTurnToolCall {
        /// Turn carried by the proposal or decision.
        proposed_turn: u64,
        /// Currently active turn.
        active_turn: u64,
    },
    /// Tool dispatch rejected because authorization was missing, denied, or mismatched.
    ToolAuthorizationDenied {
        /// Static diagnostic reason.
        reason: &'static str,
    },
    /// Data-egress filter rejected outbound payload.
    EgressBlocked {
        /// Static diagnostic reason.
        reason: &'static str,
    },
    /// MCP/A2A proxy target rejected by allowlist, scheme, or scope policy.
    ProxyPolicyDenied {
        /// Static diagnostic reason.
        reason: &'static str,
    },
    /// Active turn counter is at `u64::MAX` and cannot advance without replay risk.
    TurnCounterExhausted,
    /// Proposal tenant does not match the owning single-tenant session.
    TenantMismatch,
    /// Internal synchronization lock was poisoned (fail-closed).
    InternalStatePoisoned,
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { reason } => write!(f, "invalid provider config: {reason}"),
            Self::CapabilityUnsupported { capability } => {
                write!(f, "no endpoint supports required capability: {capability}")
            }
            Self::QuotaExceeded { dimension } => write!(f, "quota exceeded: {dimension}"),
            Self::FailoverAfterCommitDenied => {
                write!(f, "failover denied after streaming response committed")
            }
            Self::SessionClosed => write!(f, "provider streaming session is closed"),
            Self::StaleTurnToolCall {
                proposed_turn,
                active_turn,
            } => write!(
                f,
                "stale turn tool call rejected (proposed={proposed_turn}, active={active_turn})"
            ),
            Self::ToolAuthorizationDenied { reason } => {
                write!(f, "tool authorization denied: {reason}")
            }
            Self::EgressBlocked { reason } => write!(f, "data egress blocked: {reason}"),
            Self::ProxyPolicyDenied { reason } => write!(f, "proxy policy denied: {reason}"),
            Self::TurnCounterExhausted => {
                write!(f, "active turn counter exhausted at u64::MAX")
            }
            Self::TenantMismatch => {
                write!(
                    f,
                    "proposal tenant does not match owning bridge session tenant"
                )
            }
            Self::InternalStatePoisoned => write!(f, "provider internal state lock poisoned"),
        }
    }
}

impl std::error::Error for ProviderError {}

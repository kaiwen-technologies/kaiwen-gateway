//! Explicit bounded resource and security defaults for `GW2.2-A` transport security foundation.
//!
//! All limits are finite, validated, and fail closed. A timeout on awaiting work does **not**
//! imply forced termination of an uncooperative synchronous callback.

use std::time::Duration;

use crate::error::TransportError;

/// Default maximum concurrent HTTP connections accepted by the server.
pub const DEFAULT_MAX_CONCURRENT_HTTP_CONNECTIONS: usize = 256;
/// Default maximum concurrent pending WebSocket opening handshakes.
pub const DEFAULT_MAX_PENDING_HANDSHAKES: usize = 64;
/// Default maximum concurrent authentication operations (bounded; no detached blocking jobs).
pub const DEFAULT_MAX_CONCURRENT_AUTH_OPERATIONS: usize = 64;
/// Default process-local replay cache capacity (matches Python `MAX_REPLAY_CACHE_SIZE`).
pub const DEFAULT_MAX_REPLAY_CACHE_ENTRIES: usize = 10_000;
/// Maximum allowed configured replay cache capacity (matches Python `1_000_000`).
pub const MAX_CONFIGURED_REPLAY_CACHE_ENTRIES: usize = 1_000_000;
/// Default process-local active-call reservation capacity.
pub const DEFAULT_MAX_ACTIVE_CALL_RESERVATIONS: usize = 10_000;
/// Default maximum cumulative HTTP header bytes inspected during handshake validation (`8 KiB`).
pub const DEFAULT_MAX_HANDSHAKE_HEADER_BYTES: usize = 8 * 1024;
/// Default maximum HTTP header count inspected during handshake validation.
pub const DEFAULT_MAX_HANDSHAKE_HEADERS: usize = 64;
/// Default maximum bearer credential / synthetic token bytes (`4 KiB`, matches Python).
pub const DEFAULT_MAX_CREDENTIAL_BYTES: usize = 4096;
/// Default bounded await deadline for authentication operations.
pub const DEFAULT_AUTH_DEADLINE: Duration = Duration::from_secs(5);

/// Validated, immutable resource and security bounds for transport handshake and authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportResourceLimits {
    /// Maximum concurrent HTTP connections.
    pub max_concurrent_http_connections: usize,
    /// Maximum concurrent pending opening handshakes.
    pub max_pending_handshakes: usize,
    /// Maximum concurrent authentication operations.
    pub max_concurrent_auth_operations: usize,
    /// Maximum entries retained in the process-local replay cache.
    pub max_replay_cache_entries: usize,
    /// Maximum active `(tenant_id, call_id)` reservations retained in the registry.
    pub max_active_call_reservations: usize,
    /// Maximum total HTTP header bytes permitted during handshake validation.
    pub max_handshake_header_bytes: usize,
    /// Maximum HTTP header count permitted during handshake validation.
    pub max_handshake_headers: usize,
    /// Maximum bearer token byte length permitted (`<= 4096`).
    pub max_credential_bytes: usize,
    /// Bounded await deadline for authentication work (does not preempt blocking callbacks).
    pub auth_deadline: Duration,
}

impl Default for TransportResourceLimits {
    fn default() -> Self {
        Self {
            max_concurrent_http_connections: DEFAULT_MAX_CONCURRENT_HTTP_CONNECTIONS,
            max_pending_handshakes: DEFAULT_MAX_PENDING_HANDSHAKES,
            max_concurrent_auth_operations: DEFAULT_MAX_CONCURRENT_AUTH_OPERATIONS,
            max_replay_cache_entries: DEFAULT_MAX_REPLAY_CACHE_ENTRIES,
            max_active_call_reservations: DEFAULT_MAX_ACTIVE_CALL_RESERVATIONS,
            max_handshake_header_bytes: DEFAULT_MAX_HANDSHAKE_HEADER_BYTES,
            max_handshake_headers: DEFAULT_MAX_HANDSHAKE_HEADERS,
            max_credential_bytes: DEFAULT_MAX_CREDENTIAL_BYTES,
            auth_deadline: DEFAULT_AUTH_DEADLINE,
        }
    }
}

impl TransportResourceLimits {
    /// Validate that all configured limits are strictly positive and within safe upper bounds.
    ///
    /// # Errors
    /// Returns [`TransportError::InvalidSecurityConfig`] if any limit is zero or out of range.
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.max_concurrent_http_connections == 0 {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "max_concurrent_http_connections must be >= 1",
            });
        }
        if self.max_pending_handshakes == 0 {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "max_pending_handshakes must be >= 1",
            });
        }
        if self.max_concurrent_auth_operations == 0 {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "max_concurrent_auth_operations must be >= 1",
            });
        }
        if self.max_replay_cache_entries == 0
            || self.max_replay_cache_entries > MAX_CONFIGURED_REPLAY_CACHE_ENTRIES
        {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "max_replay_cache_entries must be between 1 and 1,000,000",
            });
        }
        if self.max_active_call_reservations == 0
            || self.max_active_call_reservations > MAX_CONFIGURED_REPLAY_CACHE_ENTRIES
        {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "max_active_call_reservations must be between 1 and 1,000,000",
            });
        }
        if self.max_handshake_header_bytes < 256 || self.max_handshake_header_bytes > 65_536 {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "max_handshake_header_bytes must be between 256 and 65,536",
            });
        }
        if self.max_handshake_headers == 0 || self.max_handshake_headers > 256 {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "max_handshake_headers must be between 1 and 256",
            });
        }
        if self.max_credential_bytes == 0
            || self.max_credential_bytes > DEFAULT_MAX_CREDENTIAL_BYTES
        {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "max_credential_bytes must be between 1 and 4,096",
            });
        }
        if self.auth_deadline.is_zero() || self.auth_deadline > Duration::from_secs(60) {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "auth_deadline must be > 0s and <= 60s",
            });
        }
        Ok(())
    }
}

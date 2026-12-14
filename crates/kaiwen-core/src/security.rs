//! Minimal provider-neutral security & cryptographic-policy port traits (`G02`, `G21`).
//!
//! **GW1.2 scope boundary:** Defines pure traits and redacted value types ONLY.
//! No encryption, key storage, KMS client, TLS/PQ handshake, or token verification
//! is implemented in `kaiwen-core` (`ADR-0013` remains `Proposed`).

use std::fmt;

use crate::error::CoreError;

/// Maximum canonical length for a [`SecretRef`] identifier (`64`).
pub const MAX_SECRET_REF_LENGTH: usize = 64;

/// Opaque, validated reference to a server-owned secret managed by an outer adapter.
///
/// Never stores raw secret material; `Debug` redacts the reference name.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretRef(String);

impl SecretRef {
    /// Validate and construct an opaque [`SecretRef`] (`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,63}$`).
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidIdentity`] if `reference` is empty, oversized, or non-ASCII.
    pub fn new(reference: impl Into<String>) -> Result<Self, CoreError> {
        let raw = reference.into();
        if raw.is_empty() {
            return Err(CoreError::InvalidIdentity {
                field_name: "secret_ref",
                reason: "must not be empty",
            });
        }
        if raw.len() > MAX_SECRET_REF_LENGTH {
            return Err(CoreError::InvalidIdentity {
                field_name: "secret_ref",
                reason: "exceeds maximum length of 64 characters",
            });
        }
        let bytes = raw.as_bytes();
        if !bytes[0].is_ascii_alphanumeric()
            || !bytes[1..]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
        {
            return Err(CoreError::InvalidIdentity {
                field_name: "secret_ref",
                reason: "must match ^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,63}$",
            });
        }
        Ok(Self(raw))
    }

    /// Borrow the validated secret reference identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretRef(<redacted-secret-ref>)")
    }
}

/// Declarative transport cryptographic policy profile (`ADR-0013`, `Proposed`).
///
/// Expressing a policy profile in Core does **not** implement TLS or PQ key exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsPolicyProfile {
    /// Standard TLS 1.3 default where supported.
    #[default]
    Tls13Default,
    /// Prefer hybrid PQ KEX (`X25519MLKEM768`) when supported by peer; record downgrade telemetry.
    Tls13HybridPqPreferred,
    /// Fail closed if hybrid PQ KEX cannot be negotiated.
    Tls13HybridPqRequired,
}

/// Provider-neutral port for querying whether a named server-owned secret is available.
///
/// Concrete secret providers (env, OS keystore, optional OpenBao/KMS) belong in outer adapters.
pub trait SecretProviderPort {
    /// Returns `true` if `secret_ref` is provisioned in the configured server-side store.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the underlying secret store is unavailable (fail-closed).
    fn has_secret(&self, secret_ref: &SecretRef) -> Result<bool, CoreError>;
}

/// Provider-neutral port exposing the active deployment's cryptographic policy metadata.
pub trait CryptoPolicyPort {
    /// Active transport TLS policy profile for this Gateway instance.
    fn tls_policy_profile(&self) -> TlsPolicyProfile;

    /// Returns `true` if hybrid-PQ-to-classical TLS 1.3 downgrade must fail closed
    /// (plaintext fallback is always prohibited regardless of profile).
    fn fail_closed_on_downgrade(&self) -> bool {
        matches!(
            self.tls_policy_profile(),
            TlsPolicyProfile::Tls13HybridPqRequired
        )
    }
}

//! Cryptographic HMAC-SHA256 synthetic bearer-token verification (`GW2.2-A`).
//!
//! Mirrors the exact wire format and bounds of Python
//! `kaiwen_gateway.transports.synthetic.tokens.SyntheticTokenVerifier` (`v0.1.0b2`):
//! - Wire format: `<payload_b64>.<sig_b64>` (URL-safe unpadded Base64).
//! - Signature: `HMAC-SHA256(secret_key, payload_b64.as_bytes())`, verified in constant time
//!   via `hmac::Mac::verify_slice` (`digest 0.11.3` + `ctutils 0.4.9`).
//! - Secret key bytes are held in [`zeroize::Zeroizing<Vec<u8>>`] and redacted in all `Debug`,
//!   `Display`, and error outputs.
//! - Does **not** provide a production token issuance service.

use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use kaiwen_core::identity::{CallId, ProviderCallRef, ProviderId, ScopeSet, TenantId};
use serde_json::Value;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::TransportError;
use crate::replay::ReplayCache;

type HmacSha256 = Hmac<Sha256>;

/// Minimum configured signing secret length in bytes (matches Python `MIN_SECRET_KEY_BYTES`).
pub const MIN_SECRET_KEY_BYTES: usize = 16;
/// Maximum permitted synthetic token byte length (matches Python `MAX_TOKEN_LENGTH_BYTES`).
pub const MAX_TOKEN_LENGTH_BYTES: usize = 4096;
/// Maximum permitted token lifespan `exp - iat` in seconds (matches Python `MAX_TOKEN_LIFESPAN_SECONDS`).
pub const MAX_TOKEN_LIFESPAN_SECONDS: f64 = 3600.0;
/// Maximum permitted future clock skew in seconds (matches Python `MAX_FUTURE_SKEW_SECONDS`).
pub const MAX_FUTURE_SKEW_SECONDS: f64 = 30.0;
/// Default token TTL in seconds where applicable (matches Python `DEFAULT_TOKEN_TTL_SECONDS`).
pub const DEFAULT_TOKEN_TTL_SECONDS: f64 = 300.0;
/// Required permission scope for `/ws/synthetic/v1` (matches Python `REQUIRED_SYNTHETIC_SCOPE`).
pub const REQUIRED_SYNTHETIC_SCOPE: &str = "voice.stream";

/// Deterministic clock abstraction for token temporal verification.
pub trait Clock: Send + Sync {
    /// Current UNIX timestamp in seconds.
    fn now_unix_seconds(&self) -> f64;
}

/// System wall clock returning `SystemTime::now()` as UNIX seconds.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_seconds(&self) -> f64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64())
    }
}

/// Deterministic fixed clock for reproducible security tests.
#[derive(Debug, Clone, Copy)]
pub struct FixedClock(pub f64);

impl Clock for FixedClock {
    fn now_unix_seconds(&self) -> f64 {
        self.0
    }
}

/// Immutable, validated claims extracted from a cryptographically verified synthetic bearer token.
///
/// `Debug` redacts `token_id` and `provider_call_ref` so token material is never leaked in logs.
#[derive(Clone, PartialEq)]
pub struct VerifiedSyntheticToken {
    provider_id: ProviderId,
    tenant_id: TenantId,
    call_id: CallId,
    allowed_scopes: ScopeSet,
    provider_call_ref: Option<ProviderCallRef>,
    issued_at: f64,
    expires_at: f64,
    token_id: String,
}

impl VerifiedSyntheticToken {
    /// Verified provider identifier.
    #[must_use]
    pub const fn provider_id(&self) -> &ProviderId {
        &self.provider_id
    }

    /// Verified tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Verified call identifier.
    #[must_use]
    pub const fn call_id(&self) -> &CallId {
        &self.call_id
    }

    /// Verified immutable scope set.
    #[must_use]
    pub const fn allowed_scopes(&self) -> &ScopeSet {
        &self.allowed_scopes
    }

    /// Optional verified provider call reference.
    #[must_use]
    pub const fn provider_call_ref(&self) -> Option<&ProviderCallRef> {
        self.provider_call_ref.as_ref()
    }

    /// Token issued-at UNIX timestamp (seconds).
    #[must_use]
    pub const fn issued_at(&self) -> f64 {
        self.issued_at
    }

    /// Token expires-at UNIX timestamp (seconds).
    #[must_use]
    pub const fn expires_at(&self) -> f64 {
        self.expires_at
    }

    /// Token unique identifier (`jti`, or signature fallback matching Python).
    #[must_use]
    pub fn token_id(&self) -> &str {
        &self.token_id
    }
}

impl fmt::Debug for VerifiedSyntheticToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedSyntheticToken")
            .field("provider_id", &self.provider_id.as_str())
            .field("tenant_id", &self.tenant_id.as_str())
            .field("call_id", &self.call_id.as_str())
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("token_id", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Cryptographic verifier for Python-compatible synthetic HMAC-SHA256 bearer tokens.
pub struct SyntheticTokenVerifier {
    secret_key: Zeroizing<Vec<u8>>,
    replay_cache: Option<Arc<ReplayCache>>,
    clock: Arc<dyn Clock>,
}

impl SyntheticTokenVerifier {
    /// Construct a verifier with an explicit signing secret (`>= 16` bytes), optional
    /// process-local [`ReplayCache`], and deterministic [`Clock`].
    ///
    /// Never generates an implicit production secret.
    ///
    /// # Errors
    /// Returns [`TransportError::InvalidSecurityConfig`] if `secret_key.len() < 16`.
    pub fn new(
        secret_key: impl Into<Vec<u8>>,
        replay_cache: Option<Arc<ReplayCache>>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, TransportError> {
        let key_bytes = Zeroizing::new(secret_key.into());
        if key_bytes.len() < MIN_SECRET_KEY_BYTES {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "synthetic signing secret key must be at least 16 bytes",
            });
        }
        Ok(Self {
            secret_key: key_bytes,
            replay_cache,
            clock,
        })
    }

    /// Return `true` if replay protection is enabled on this verifier.
    #[must_use]
    pub const fn replay_protection_enabled(&self) -> bool {
        self.replay_cache.is_some()
    }

    /// Reference to the underlying process-local [`ReplayCache`], if configured.
    #[must_use]
    pub fn replay_cache(&self) -> Option<&Arc<ReplayCache>> {
        self.replay_cache.as_ref()
    }

    /// Verify a raw synthetic bearer token in constant time, validate all temporal, identity,
    /// and scope fields, and (if replay protection is enabled and `consume` is `true`) atomically
    /// check-and-consume `token_id`.
    ///
    /// Invalid signatures, malformed payloads, expired/future tokens, and invalid identity fields
    /// are rejected **before** touching the replay cache so forged tokens can never consume valid
    /// `token_id`s.
    ///
    /// # Errors
    /// - [`TransportError::AuthenticationFailed`] on malformed, oversized, forged, expired,
    ///   future-issued, or schema-invalid tokens (secret-safe static reason).
    /// - [`TransportError::TokenReplayed`] if `token_id` was already consumed.
    /// - [`TransportError::ReplayCacheExhausted`] if replay cache is full after pruning.
    pub fn verify_token(
        &self,
        raw_token: &str,
        consume: bool,
    ) -> Result<VerifiedSyntheticToken, TransportError> {
        if raw_token.is_empty() {
            return Err(TransportError::AuthenticationFailed {
                reason: "synthetic token must be non-empty",
            });
        }
        if raw_token.len() > MAX_TOKEN_LENGTH_BYTES {
            return Err(TransportError::AuthenticationFailed {
                reason: "synthetic token exceeds maximum length of 4096 bytes",
            });
        }

        let mut parts = raw_token.split('.');
        let (Some(payload_b64), Some(sig_b64), None) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(TransportError::AuthenticationFailed {
                reason: "malformed synthetic token structure",
            });
        };

        if payload_b64.is_empty() || sig_b64.is_empty() {
            return Err(TransportError::AuthenticationFailed {
                reason: "malformed synthetic token segments",
            });
        }

        // Decode signature segment strictly as canonical unpadded URL-safe Base64 (rejects
        // trailing `=` padding and non-canonical trailing bits so no-jti tokens cannot be
        // malleated to bypass single-use replay protection).
        let actual_sig = URL_SAFE_NO_PAD.decode(sig_b64.as_bytes()).map_err(|_| {
            TransportError::AuthenticationFailed {
                reason: "malformed synthetic token signature encoding",
            }
        })?;

        // Constant-time HMAC-SHA256 verification over the ASCII payload_b64 segment.
        let mut mac = HmacSha256::new_from_slice(&self.secret_key).map_err(|_| {
            TransportError::InvalidSecurityConfig {
                reason: "failed to initialize HMAC-SHA256 verifier",
            }
        })?;
        mac.update(payload_b64.as_bytes());
        mac.verify_slice(&actual_sig)
            .map_err(|_| TransportError::AuthenticationFailed {
                reason: "synthetic token signature verification failed",
            })?;

        // Decode payload JSON strictly after constant-time signature verification succeeds.
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64.as_bytes())
            .map_err(|_| TransportError::AuthenticationFailed {
                reason: "malformed synthetic token payload encoding",
            })?;
        let payload_val: Value = serde_json::from_slice(&payload_bytes).map_err(|_| {
            TransportError::AuthenticationFailed {
                reason: "malformed synthetic token JSON payload",
            }
        })?;
        let obj = payload_val
            .as_object()
            .ok_or(TransportError::AuthenticationFailed {
                reason: "synthetic token payload must be a JSON object",
            })?;

        // Temporal fields (`iat`, `exp`): strict finite numbers (rejecting booleans/strings).
        let iat = extract_finite_timestamp(obj.get("iat"))?;
        let exp = extract_finite_timestamp(obj.get("exp"))?;
        let now = self.clock.now_unix_seconds();
        if !now.is_finite() {
            return Err(TransportError::AuthenticationFailed {
                reason: "verifier clock returned non-finite timestamp",
            });
        }
        if iat > exp {
            return Err(TransportError::AuthenticationFailed {
                reason: "synthetic token iat cannot be after exp",
            });
        }
        if exp - iat > MAX_TOKEN_LIFESPAN_SECONDS {
            return Err(TransportError::AuthenticationFailed {
                reason: "synthetic token lifespan exceeds 3600 seconds",
            });
        }
        if now < iat - MAX_FUTURE_SKEW_SECONDS {
            return Err(TransportError::AuthenticationFailed {
                reason: "synthetic token issued in the future beyond clock skew",
            });
        }
        if now > exp {
            return Err(TransportError::AuthenticationFailed {
                reason: "synthetic token has expired",
            });
        }

        // Core identity and scope validation BEFORE replay consumption.
        // Derive canonical fallback token_id from verified signature bytes (defense-in-depth).
        let canonical_sig_id = URL_SAFE_NO_PAD.encode(&actual_sig);
        let verified = parse_verified_claims(obj, &canonical_sig_id, iat, exp)?;

        // Atomic single-use replay check-and-consume linearized with live clock sampling under
        // the replay cache mutex (strictly AFTER signature & field validation).
        if consume {
            if let Some(cache) = &self.replay_cache {
                cache.check_and_consume_with_clock(
                    &verified.token_id,
                    iat,
                    exp,
                    self.clock.as_ref(),
                )?;
            }
        }

        Ok(verified)
    }
}

fn parse_verified_claims(
    obj: &serde_json::Map<String, Value>,
    sig_b64: &str,
    issued_at: f64,
    expires_at: f64,
) -> Result<VerifiedSyntheticToken, TransportError> {
    let pvd_raw =
        obj.get("pvd")
            .and_then(Value::as_str)
            .ok_or(TransportError::AuthenticationFailed {
                reason: "synthetic token missing valid pvd field",
            })?;
    let tnt_raw =
        obj.get("tnt")
            .and_then(Value::as_str)
            .ok_or(TransportError::AuthenticationFailed {
                reason: "synthetic token missing valid tnt field",
            })?;
    let cll_raw =
        obj.get("cll")
            .and_then(Value::as_str)
            .ok_or(TransportError::AuthenticationFailed {
                reason: "synthetic token missing valid cll field",
            })?;
    let scp_arr =
        obj.get("scp")
            .and_then(Value::as_array)
            .ok_or(TransportError::AuthenticationFailed {
                reason: "synthetic token missing valid scp array",
            })?;
    let mut scope_strs = Vec::with_capacity(scp_arr.len());
    for item in scp_arr {
        let s = item.as_str().ok_or(TransportError::AuthenticationFailed {
            reason: "synthetic token scp entries must be strings",
        })?;
        scope_strs.push(s);
    }

    let provider_id =
        ProviderId::new(pvd_raw).map_err(|_| TransportError::AuthenticationFailed {
            reason: "synthetic token contains invalid provider_id",
        })?;
    let tenant_id = TenantId::new(tnt_raw).map_err(|_| TransportError::AuthenticationFailed {
        reason: "synthetic token contains invalid tenant_id",
    })?;
    let call_id = CallId::new(cll_raw).map_err(|_| TransportError::AuthenticationFailed {
        reason: "synthetic token contains invalid call_id",
    })?;
    let allowed_scopes = ScopeSet::from_strs(scope_strs, "allowed_scopes").map_err(|_| {
        TransportError::AuthenticationFailed {
            reason: "synthetic token contains invalid allowed_scopes",
        }
    })?;

    let provider_call_ref = match obj.get("ref") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            Some(
                ProviderCallRef::new(s).map_err(|_| TransportError::AuthenticationFailed {
                    reason: "synthetic token contains invalid provider_call_ref",
                })?,
            )
        }
        Some(_) => {
            return Err(TransportError::AuthenticationFailed {
                reason: "synthetic token ref field must be a string or null",
            });
        }
    };

    // Token ID semantics (matches Python): non-empty `jti` string, else `sig_b64` fallback.
    let token_id = match obj.get("jti") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(Value::Null | Value::String(_)) | None => sig_b64.to_owned(),
        Some(_) => {
            return Err(TransportError::AuthenticationFailed {
                reason: "synthetic token jti field must be a string",
            });
        }
    };

    Ok(VerifiedSyntheticToken {
        provider_id,
        tenant_id,
        call_id,
        allowed_scopes,
        provider_call_ref,
        issued_at,
        expires_at,
        token_id,
    })
}

fn extract_finite_timestamp(val: Option<&Value>) -> Result<f64, TransportError> {
    let Some(Value::Number(num)) = val else {
        return Err(TransportError::AuthenticationFailed {
            reason: "synthetic token temporal claim must be a finite number",
        });
    };
    let ts = num.as_f64().ok_or(TransportError::AuthenticationFailed {
        reason: "synthetic token temporal claim must be a finite number",
    })?;
    if !ts.is_finite() {
        return Err(TransportError::AuthenticationFailed {
            reason: "synthetic token temporal claim must be finite",
        });
    }
    Ok(ts)
}

impl fmt::Debug for SyntheticTokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Secret-safe: never expose secret_key bytes.
        f.debug_struct("SyntheticTokenVerifier")
            .field("key_length", &self.secret_key.len())
            .field("replay_protection", &self.replay_cache.is_some())
            .finish_non_exhaustive()
    }
}

//! `G02` Resource-Server Authentication: OIDC/JWT/JWKS Validation, API Keys & Revocation.
//!
//! - External `IdP` owns login, passwords, and MFA (zero embedded user/password DB).
//! - Enforces strict algorithm allowlist (rejects `alg=none` and algorithm confusion).
//! - Rejects OIDC ID tokens (`typ == "id+jwt"` / `"application/id+jwt"` / `"id_token"`, or
//!   `nonce`, `token_use: "id"`, `at_hash`, `c_hash`, `s_hash` claims).
//! - Bounded JWKS cache with explicit TTL refresh & key rotation by `kid`.
//! - Scoped API keys hashed with SHA-256 and compared in constant time with instant revocation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use kaiwen_core::identity::{PrincipalId, ScopeSet, TenantId};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::IngressError;

type HmacSha256 = Hmac<Sha256>;

/// Maximum accepted JWT wire length in bytes (`8,192`).
pub const MAX_JWT_BYTES: usize = 8_192;
/// Maximum permitted clock skew in seconds (`30`).
pub const MAX_CLOCK_SKEW_SECS: u64 = 30;
/// Maximum number of keys retained in [`JwksCache`] (`64`).
pub const MAX_JWKS_KEYS: usize = 64;

/// Supported JWT signature algorithms (explicit allowlist — `none` is always forbidden).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedJwtAlg {
    /// HMAC-SHA256 (verified in-crate with constant-time `hmac::Mac::verify_slice`).
    Hs256,
    /// RSASSA-PKCS1-v1_5 SHA-256 (delegated to host [`SignatureVerifierPort`]).
    Rs256,
    /// ECDSA P-256 SHA-256 (delegated to host [`SignatureVerifierPort`]).
    Es256,
}

impl AllowedJwtAlg {
    fn parse(raw: &str) -> Result<Self, IngressError> {
        match raw {
            "HS256" => Ok(Self::Hs256),
            "RS256" => Ok(Self::Rs256),
            "ES256" => Ok(Self::Es256),
            "none" | "NONE" | "None" => Err(IngressError::AuthFailed {
                reason: "JWT alg=none is strictly forbidden",
            }),
            _ => Err(IngressError::AuthFailed {
                reason: "unsupported JWT signing algorithm",
            }),
        }
    }
}

/// Optional host-supplied asymmetric signature verifier port (keeps unapproved crypto crates out).
pub trait SignatureVerifierPort: Send + Sync {
    /// Verify `signature` over `signing_input` using key `key_id` and expected `alg`.
    ///
    /// # Errors
    /// Returns [`IngressError::AuthFailed`] if verification fails.
    fn verify(
        &self,
        alg: AllowedJwtAlg,
        key_id: &str,
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), IngressError>;
}

/// Resource-server validation policy for JWT access tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtValidationPolicy {
    /// Exact required `iss` (issuer) claim.
    pub expected_issuer: String,
    /// Exact required `aud` (audience) claim.
    pub expected_audience: String,
    /// Explicitly allowed algorithms (never empty).
    pub allowed_algs: Vec<AllowedJwtAlg>,
    /// Allowed clock skew in seconds (`<= MAX_CLOCK_SKEW_SECS`).
    pub clock_skew_secs: u64,
    /// Maximum accepted token lifetime (`exp - iat`) in seconds.
    pub max_token_lifetime_secs: u64,
}

/// Verified, immutable JWT access-token claims (`Debug` redacts `jti`).
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedJwtAccessToken {
    /// Verified issuer.
    pub issuer: String,
    /// Verified audience.
    pub audience: String,
    /// Verified principal (`sub` claim).
    pub principal_id: PrincipalId,
    /// Verified tenant (`tenant_id` / `tid` claim).
    pub tenant_id: TenantId,
    /// Verified scopes extracted from `scope` or `scp`.
    pub scopes: ScopeSet,
    /// Token expiration UNIX epoch seconds.
    pub exp: u64,
    /// Token identifier (`jti`) for revocation checking (redacted in `Debug`).
    jti: String,
}

impl VerifiedJwtAccessToken {
    /// Token identifier (`jti`).
    #[must_use]
    pub fn jti(&self) -> &str {
        &self.jti
    }
}

impl std::fmt::Debug for VerifiedJwtAccessToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedJwtAccessToken")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("principal_id", &"<redacted>")
            .field("tenant_id", &"<redacted>")
            .field("scope_count", &self.scopes.len())
            .field("exp", &self.exp)
            .field("jti", &"<redacted>")
            .finish()
    }
}

/// Bounded JWKS key entry holding either a zeroized HMAC secret or asymmetric key ID.
#[derive(Clone)]
pub struct JwkEntry {
    /// Key identifier (`kid`).
    pub kid: String,
    /// Algorithm pinned to this key (prevents alg-confusion attacks).
    pub alg: AllowedJwtAlg,
    /// Optional HS256 shared secret (zeroized on drop; redacted in `Debug`).
    hs256_secret: Option<Zeroizing<Vec<u8>>>,
}

impl std::fmt::Debug for JwkEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwkEntry")
            .field("kid", &self.kid)
            .field("alg", &self.alg)
            .field("has_hs256_secret", &self.hs256_secret.is_some())
            .finish()
    }
}

impl JwkEntry {
    /// Construct an HS256 key entry with a pinned algorithm and zeroized secret.
    ///
    /// Requires `secret.len() >= 32` per RFC 7518 §3.2.
    ///
    /// # Errors
    /// Returns [`IngressError::InvalidConfig`] if `kid` is empty or secret < 32 bytes.
    pub fn hs256(kid: impl Into<String>, secret: Vec<u8>) -> Result<Self, IngressError> {
        let kid = kid.into();
        if kid.is_empty() || secret.len() < 32 {
            return Err(IngressError::InvalidConfig {
                reason: "HS256 JWK requires non-empty kid and secret >= 32 bytes",
            });
        }
        Ok(Self {
            kid,
            alg: AllowedJwtAlg::Hs256,
            hs256_secret: Some(Zeroizing::new(secret)),
        })
    }

    /// Construct an asymmetric (`RS256` / `ES256`) key entry delegated to [`SignatureVerifierPort`].
    ///
    /// # Errors
    /// Returns [`IngressError::InvalidConfig`] if `kid` is empty or `alg == Hs256`.
    pub fn asymmetric(kid: impl Into<String>, alg: AllowedJwtAlg) -> Result<Self, IngressError> {
        let kid = kid.into();
        if kid.is_empty() || alg == AllowedJwtAlg::Hs256 {
            return Err(IngressError::InvalidConfig {
                reason: "asymmetric JWK requires non-empty kid and RS256/ES256 alg",
            });
        }
        Ok(Self {
            kid,
            alg,
            hs256_secret: None,
        })
    }
}

struct JwksState {
    keys: BTreeMap<String, JwkEntry>,
    loaded_at_secs: u64,
    ttl_secs: u64,
}

/// Bounded JWKS key cache with explicit TTL expiration and rotation support (`G02`).
pub struct JwksCache {
    state: Mutex<JwksState>,
}

impl JwksCache {
    /// Create a new [`JwksCache`] with explicit TTL (`1..=86_400` seconds).
    ///
    /// # Errors
    /// Returns [`IngressError::InvalidConfig`] if `ttl_secs` is out of bounds.
    pub fn new(ttl_secs: u64) -> Result<Self, IngressError> {
        if ttl_secs == 0 || ttl_secs > 86_400 {
            return Err(IngressError::InvalidConfig {
                reason: "JWKS TTL must be within 1..=86400 seconds",
            });
        }
        Ok(Self {
            state: Mutex::new(JwksState {
                keys: BTreeMap::new(),
                loaded_at_secs: 0,
                ttl_secs,
            }),
        })
    }

    /// Atomically rotate the cached keyset (bounded to [`MAX_JWKS_KEYS`], unique `kid`s).
    ///
    /// # Errors
    /// Returns [`IngressError`] if empty, oversized, duplicate `kid`, or lock poisoned.
    pub fn replace_keys(&self, entries: Vec<JwkEntry>, now_secs: u64) -> Result<(), IngressError> {
        if entries.is_empty() || entries.len() > MAX_JWKS_KEYS {
            return Err(IngressError::InvalidConfig {
                reason: "JWKS keyset must contain 1..=64 keys",
            });
        }
        let mut next = BTreeMap::new();
        for entry in entries {
            if next.contains_key(&entry.kid) {
                return Err(IngressError::InvalidConfig {
                    reason: "JWKS keyset contains duplicate kid",
                });
            }
            next.insert(entry.kid.clone(), entry);
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| IngressError::InternalStatePoisoned)?;
        st.keys = next;
        st.loaded_at_secs = now_secs;
        Ok(())
    }

    /// Look up a fresh key by `kid`, failing closed if cache is empty, expired, or clock regressed.
    ///
    /// # Errors
    /// Returns [`IngressError::AuthFailed`] if expired, clock regressed, or `kid` unknown.
    pub fn get_fresh_key(&self, kid: &str, now_secs: u64) -> Result<JwkEntry, IngressError> {
        let st = self
            .state
            .lock()
            .map_err(|_| IngressError::InternalStatePoisoned)?;
        if st.keys.is_empty()
            || now_secs < st.loaded_at_secs
            || now_secs.saturating_sub(st.loaded_at_secs) > st.ttl_secs
        {
            return Err(IngressError::AuthFailed {
                reason: "JWKS cache empty or expired",
            });
        }
        st.keys.get(kid).cloned().ok_or(IngressError::AuthFailed {
            reason: "unknown JWT kid",
        })
    }
}

/// Bounded revocation set for revoked JWT `jti` values (`G02`).
pub struct TokenRevocationList {
    max_entries: usize,
    revoked: Mutex<BTreeMap<String, u64>>, // jti -> expires_at_secs
}

impl TokenRevocationList {
    /// Construct a bounded revocation list.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            revoked: Mutex::new(BTreeMap::new()),
        }
    }

    /// Revoke `jti` until `expires_at_secs`, pruning strictly expired entries when full.
    ///
    /// # Errors
    /// Returns [`IngressError`] if full of unexpired revocations or lock poisoned.
    pub fn revoke(
        &self,
        jti: impl Into<String>,
        expires_at_secs: u64,
        now_secs: u64,
    ) -> Result<(), IngressError> {
        let jti = jti.into();
        if jti.is_empty() || jti.len() > 128 {
            return Err(IngressError::InvalidConfig {
                reason: "revocation jti must be 1..=128 bytes",
            });
        }
        let mut guard = self
            .revoked
            .lock()
            .map_err(|_| IngressError::InternalStatePoisoned)?;
        if guard.len() >= self.max_entries {
            guard.retain(|_, &mut exp| exp >= now_secs);
        }
        if guard.len() >= self.max_entries && !guard.contains_key(&jti) {
            return Err(IngressError::InvalidConfig {
                reason: "token revocation list capacity exhausted",
            });
        }
        let existing = guard.get(&jti).copied().unwrap_or(0);
        guard.insert(jti, existing.max(expires_at_secs));
        Ok(())
    }

    /// Return `true` if `jti` is currently revoked.
    ///
    /// # Errors
    /// Returns [`IngressError::InternalStatePoisoned`] if lock is poisoned.
    pub fn is_revoked(&self, jti: &str, now_secs: u64) -> Result<bool, IngressError> {
        let guard = self
            .revoked
            .lock()
            .map_err(|_| IngressError::InternalStatePoisoned)?;
        Ok(guard.get(jti).is_some_and(|&exp| exp >= now_secs))
    }
}

/// Validate an OIDC/JWT **access token** against `policy`, `jwks`, `revocation`, and `now_secs`.
///
/// Explicitly rejects:
/// - `alg=none` or algorithm mismatch against pinned JWK algorithm
/// - OIDC ID tokens (`typ == "id+jwt"`, or presence of `nonce` claim)
/// - Expired, not-yet-valid, or overly long-lived tokens
/// - Missing/mismatched `iss`, `aud`, `tenant_id`/`tid`, `sub`, or `jti`
/// - Revoked `jti`
///
/// # Errors
/// Returns [`IngressError`] on any validation, signature, or revocation failure.
#[allow(clippy::too_many_lines)]
pub fn verify_jwt_access_token(
    token: &str,
    policy: &JwtValidationPolicy,
    jwks: &JwksCache,
    revocation: Option<&TokenRevocationList>,
    asymmetric_verifier: Option<&dyn SignatureVerifierPort>,
    now_secs: u64,
) -> Result<VerifiedJwtAccessToken, IngressError> {
    if token.len() > MAX_JWT_BYTES {
        return Err(IngressError::AuthFailed {
            reason: "JWT exceeds maximum byte length",
        });
    }
    if policy.expected_issuer.is_empty()
        || policy.expected_audience.is_empty()
        || policy.allowed_algs.is_empty()
        || policy.clock_skew_secs > MAX_CLOCK_SKEW_SECS
        || policy.max_token_lifetime_secs == 0
    {
        return Err(IngressError::InvalidConfig {
            reason: "invalid JWT validation policy",
        });
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(IngressError::AuthFailed {
            reason: "malformed JWT structure",
        });
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| IngressError::AuthFailed {
            reason: "invalid JWT header base64",
        })?;
    let header: Value =
        serde_json::from_slice(&header_bytes).map_err(|_| IngressError::AuthFailed {
            reason: "invalid JWT header JSON",
        })?;
    let alg_str = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(IngressError::AuthFailed {
            reason: "missing JWT alg header",
        })?;
    let alg = AllowedJwtAlg::parse(alg_str)?;
    if !policy.allowed_algs.contains(&alg) {
        return Err(IngressError::AuthFailed {
            reason: "JWT algorithm not allowed by policy",
        });
    }

    // Reject unsupported critical headers (RFC 7515 §4.1.11)
    if header.get("crit").is_some() {
        return Err(IngressError::AuthFailed {
            reason: "unsupported JWT crit header",
        });
    }

    // Reject OIDC ID tokens used as access tokens
    if let Some(typ) = header.get("typ").and_then(Value::as_str) {
        let lower = typ.to_ascii_lowercase();
        if matches!(lower.as_str(), "id+jwt" | "application/id+jwt" | "id_token") {
            return Err(IngressError::AuthFailed {
                reason: "OIDC ID token rejected as access token",
            });
        }
    }

    let kid = header
        .get("kid")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(IngressError::AuthFailed {
            reason: "missing JWT kid header",
        })?;
    let jwk = jwks.get_fresh_key(kid, now_secs)?;
    // Pin algorithm to JWK entry to block HS256/RS256 algorithm confusion
    if jwk.alg != alg {
        return Err(IngressError::AuthFailed {
            reason: "JWT alg does not match pinned JWK alg",
        });
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| IngressError::AuthFailed {
            reason: "invalid JWT signature base64",
        })?;

    match alg {
        AllowedJwtAlg::Hs256 => {
            let secret = jwk.hs256_secret.as_ref().ok_or(IngressError::AuthFailed {
                reason: "missing HS256 key material",
            })?;
            let mut mac = HmacSha256::new_from_slice(secret.as_slice()).map_err(|_| {
                IngressError::AuthFailed {
                    reason: "invalid HS256 key length",
                }
            })?;
            mac.update(signing_input.as_bytes());
            mac.verify_slice(&sig_bytes)
                .map_err(|_| IngressError::AuthFailed {
                    reason: "JWT signature verification failed",
                })?;
        }
        AllowedJwtAlg::Rs256 | AllowedJwtAlg::Es256 => {
            let verifier = asymmetric_verifier.ok_or(IngressError::AuthFailed {
                reason: "no asymmetric signature verifier configured",
            })?;
            verifier.verify(alg, kid, signing_input.as_bytes(), &sig_bytes)?;
        }
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| IngressError::AuthFailed {
            reason: "invalid JWT payload base64",
        })?;
    let claims: Value =
        serde_json::from_slice(&payload_bytes).map_err(|_| IngressError::AuthFailed {
            reason: "invalid JWT payload JSON",
        })?;
    let obj = claims.as_object().ok_or(IngressError::AuthFailed {
        reason: "JWT payload must be JSON object",
    })?;

    // OIDC ID tokens carry `nonce`, `token_use: id`, or ID-token hash claims
    if obj.contains_key("nonce")
        || obj.contains_key("at_hash")
        || obj.contains_key("c_hash")
        || obj.contains_key("s_hash")
        || obj
            .get("token_use")
            .and_then(Value::as_str)
            .is_some_and(|u| u.eq_ignore_ascii_case("id"))
    {
        return Err(IngressError::AuthFailed {
            reason: "OIDC ID token rejected as access token",
        });
    }

    let iss = obj
        .get("iss")
        .and_then(Value::as_str)
        .ok_or(IngressError::AuthFailed {
            reason: "missing JWT iss claim",
        })?;
    if iss != policy.expected_issuer {
        return Err(IngressError::AuthFailed {
            reason: "JWT iss mismatch",
        });
    }
    let aud_ok = match obj.get("aud") {
        Some(Value::String(s)) => s == &policy.expected_audience,
        Some(Value::Array(arr)) => arr
            .iter()
            .any(|v| v.as_str() == Some(policy.expected_audience.as_str())),
        _ => false,
    };
    if !aud_ok {
        return Err(IngressError::AuthFailed {
            reason: "JWT aud mismatch",
        });
    }

    let iat = obj
        .get("iat")
        .and_then(Value::as_u64)
        .ok_or(IngressError::AuthFailed {
            reason: "missing JWT iat claim",
        })?;
    let exp = obj
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or(IngressError::AuthFailed {
            reason: "missing JWT exp claim",
        })?;
    if exp <= iat || exp.saturating_sub(iat) > policy.max_token_lifetime_secs {
        return Err(IngressError::AuthFailed {
            reason: "JWT lifetime invalid or exceeds maximum",
        });
    }
    if now_secs > exp.saturating_add(policy.clock_skew_secs) {
        return Err(IngressError::AuthFailed {
            reason: "JWT expired",
        });
    }
    if let Some(nbf_val) = obj.get("nbf") {
        let nbf = nbf_val.as_u64().ok_or(IngressError::AuthFailed {
            reason: "invalid JWT nbf claim type",
        })?;
        if nbf > exp {
            return Err(IngressError::AuthFailed {
                reason: "JWT nbf exceeds exp",
            });
        }
        if now_secs.saturating_add(policy.clock_skew_secs) < nbf {
            return Err(IngressError::AuthFailed {
                reason: "JWT not yet valid",
            });
        }
    }
    if iat > now_secs.saturating_add(policy.clock_skew_secs) {
        return Err(IngressError::AuthFailed {
            reason: "JWT issued in the future",
        });
    }

    let jti = obj
        .get("jti")
        .and_then(Value::as_str)
        .filter(|s| {
            !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
        })
        .ok_or(IngressError::AuthFailed {
            reason: "missing or invalid JWT jti claim",
        })?;
    if let Some(rl) = revocation {
        if rl.is_revoked(jti, now_secs)? {
            return Err(IngressError::AccessDenied {
                reason: "JWT has been revoked",
            });
        }
    }

    let sub = obj
        .get("sub")
        .and_then(Value::as_str)
        .ok_or(IngressError::AuthFailed {
            reason: "missing JWT sub claim",
        })?;
    let principal_id = PrincipalId::new(sub).map_err(|_| IngressError::AuthFailed {
        reason: "invalid JWT sub identifier",
    })?;
    let tid = obj
        .get("tenant_id")
        .or_else(|| obj.get("tid"))
        .and_then(Value::as_str)
        .ok_or(IngressError::AuthFailed {
            reason: "missing JWT tenant_id claim",
        })?;
    let tenant_id = TenantId::new(tid).map_err(|_| IngressError::AuthFailed {
        reason: "invalid JWT tenant_id identifier",
    })?;

    let scope_strings: Vec<String> = match (obj.get("scope"), obj.get("scp")) {
        (Some(Value::String(s)), _) => s.split_whitespace().map(ToOwned::to_owned).collect(),
        (_, Some(Value::Array(arr))) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect(),
        _ => Vec::new(),
    };
    let scopes =
        ScopeSet::from_strs(scope_strings.iter().map(String::as_str), "scope").map_err(|_| {
            IngressError::AuthFailed {
                reason: "invalid JWT scopes",
            }
        })?;

    Ok(VerifiedJwtAccessToken {
        issuer: iss.to_owned(),
        audience: policy.expected_audience.clone(),
        principal_id,
        tenant_id,
        scopes,
        exp,
        jti: jti.to_owned(),
    })
}

/// Constant-time 32-byte digest comparison (no early exit on mismatch).
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn sha256_digest(input: &[u8]) -> [u8; 32] {
    let out = Sha256::digest(input);
    let mut arr = [0_u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Immutable API key record stored solely by SHA-256 digest (never plaintext).
#[derive(Clone)]
pub struct ApiKeyRecord {
    /// Non-secret key identifier (`key_id`).
    pub key_id: String,
    /// SHA-256 digest of the raw API key secret.
    secret_digest: [u8; 32],
    /// Owning verified tenant.
    pub tenant_id: TenantId,
    /// Scoped permissions granted to this key.
    pub scopes: ScopeSet,
    /// Optional expiration UNIX epoch seconds.
    pub expires_at_secs: Option<u64>,
}

/// Scoped, constant-time API key registry with instant revocation (`G02`).
#[derive(Default)]
pub struct ApiKeyRegistry {
    records: Mutex<(BTreeMap<String, ApiKeyRecord>, BTreeSet<String>)>,
}

impl ApiKeyRegistry {
    /// Register a new API key by storing ONLY its SHA-256 digest.
    ///
    /// # Errors
    /// Returns [`IngressError`] if `key_id` is empty, `raw_key` < 24 bytes, or lock poisoned.
    pub fn register(
        &self,
        key_id: impl Into<String>,
        raw_key: &[u8],
        tenant_id: TenantId,
        scopes: ScopeSet,
        expires_at_secs: Option<u64>,
    ) -> Result<(), IngressError> {
        let key_id = key_id.into();
        if key_id.is_empty() || raw_key.len() < 24 {
            return Err(IngressError::InvalidConfig {
                reason: "API key requires non-empty key_id and raw key >= 24 bytes",
            });
        }
        let rec = ApiKeyRecord {
            key_id: key_id.clone(),
            secret_digest: sha256_digest(raw_key),
            tenant_id,
            scopes,
            expires_at_secs,
        };
        let mut guard = self
            .records
            .lock()
            .map_err(|_| IngressError::InternalStatePoisoned)?;
        guard.0.insert(key_id, rec);
        Ok(())
    }

    /// Instantly revoke an API key by `key_id`.
    ///
    /// # Errors
    /// Returns [`IngressError::InternalStatePoisoned`] if lock is poisoned.
    pub fn revoke(&self, key_id: &str) -> Result<bool, IngressError> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| IngressError::InternalStatePoisoned)?;
        Ok(guard.1.insert(key_id.to_owned()))
    }

    /// Verify `(key_id, presented_secret)` in constant time, enforcing expiration & revocation.
    ///
    /// # Errors
    /// Returns [`IngressError`] on unknown, mismatched, expired, or revoked key.
    pub fn verify(
        &self,
        key_id: &str,
        presented_secret: &[u8],
        now_secs: u64,
    ) -> Result<ApiKeyRecord, IngressError> {
        if presented_secret.len() > 1024 {
            return Err(IngressError::AuthFailed {
                reason: "API key exceeds maximum length",
            });
        }
        let candidate = sha256_digest(presented_secret);
        let guard = self
            .records
            .lock()
            .map_err(|_| IngressError::InternalStatePoisoned)?;
        if guard.1.contains(key_id) {
            return Err(IngressError::AccessDenied {
                reason: "API key revoked",
            });
        }
        let rec = guard.0.get(key_id).ok_or(IngressError::AuthFailed {
            reason: "unknown API key",
        })?;
        if !ct_eq_32(&rec.secret_digest, &candidate) {
            return Err(IngressError::AuthFailed {
                reason: "API key verification failed",
            });
        }
        if rec.expires_at_secs.is_some_and(|exp| now_secs > exp) {
            return Err(IngressError::AuthFailed {
                reason: "API key expired",
            });
        }
        Ok(rec.clone())
    }
}

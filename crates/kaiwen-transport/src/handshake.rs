//! Pure RFC 6455 opening-handshake validator and `Sec-WebSocket-Accept` derivation (`GW2.2-A`).
//!
//! Validates HTTP opening-handshake syntax, header hygiene, bounded header/credential limits,
//! forbidden query-parameter credential carriers, and route/policy enablement **BEFORE** any
//! bearer token is consumed or Core admission capacity is acquired.
//!
//! **GW2.2-A Boundary:** Live HTTP server routes still reject all WebSocket upgrades with `403`;
//! this module does not emit HTTP `101 Switching Protocols` responses on the live server yet.

use std::fmt;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use http::{header, HeaderMap, Method, Request, Version};
use sha1::{Digest, Sha1};

use crate::error::TransportError;
use crate::limits::TransportResourceLimits;

/// Canonical synthetic WebSocket endpoint path (matches Python `SYNTHETIC_WS_ENDPOINT_PATH`).
pub const SYNTHETIC_WS_PATH: &str = "/ws/synthetic/v1";

/// RFC 6455 §1.3 globally unique identifier concatenated with `Sec-WebSocket-Key`.
const RFC6455_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Forbidden query-parameter credential carrier names (intentional security hardening).
const FORBIDDEN_QUERY_CREDENTIAL_KEYS: &[&str] = &["token", "access_token", "authorization"];

/// Policy controlling which WebSocket route is permitted during handshake validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakePolicy {
    /// Whether `/ws/synthetic/v1` ingress validation is enabled.
    pub synthetic_ingress_enabled: bool,
    /// Whether active-call exclusivity is enforced (must be `true` for synthetic ingress).
    pub enforce_call_exclusivity: bool,
    /// Whether single-use replay protection is enabled (must be `true` for synthetic ingress).
    pub enforce_replay_protection: bool,
    /// Bounded header/credential limits.
    pub limits: TransportResourceLimits,
}

impl Default for HandshakePolicy {
    fn default() -> Self {
        Self {
            synthetic_ingress_enabled: false,
            enforce_call_exclusivity: true,
            enforce_replay_protection: true,
            limits: TransportResourceLimits::default(),
        }
    }
}

/// Validated RFC 6455 opening-handshake summary carrying the canonical key and redacted bearer
/// token slice reference.
///
/// `Debug` redacts the raw bearer token so credentials can never leak into logs or traces.
pub struct ValidatedHandshake<'a> {
    path: &'a str,
    sec_websocket_key: &'a str,
    bearer_token: &'a str,
}

impl<'a> ValidatedHandshake<'a> {
    /// Validated request path (excluding query string).
    #[must_use]
    pub const fn path(&self) -> &'a str {
        self.path
    }

    /// Validated canonical `Sec-WebSocket-Key` (guaranteed to decode to 16 raw bytes).
    #[must_use]
    pub const fn sec_websocket_key(&self) -> &'a str {
        self.sec_websocket_key
    }

    /// Extracted trimmed bearer token (bounded by `limits.max_credential_bytes`).
    #[must_use]
    pub const fn bearer_token(&self) -> &'a str {
        self.bearer_token
    }

    /// Compute the RFC 6455 §1.3 `Sec-WebSocket-Accept` header value for this validated key.
    #[must_use]
    pub fn compute_accept_key(&self) -> String {
        compute_sec_websocket_accept(self.sec_websocket_key)
    }
}

impl fmt::Debug for ValidatedHandshake<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedHandshake")
            .field("path", &self.path)
            .field("sec_websocket_key", &"[REDACTED]")
            .field("bearer_token", &"[REDACTED]")
            .finish()
    }
}

/// Compute RFC 6455 §1.3 `Sec-WebSocket-Accept = Base64(SHA-1(key + RFC6455_GUID))`.
///
/// Uses maintained `sha1` + `base64` libraries; `SHA-1` is strictly isolated to this RFC 6455
/// handshake derivation and is never used for authentication or signatures.
#[must_use]
pub fn compute_sec_websocket_accept(sec_websocket_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(sec_websocket_key.as_bytes());
    hasher.update(RFC6455_GUID.as_bytes());
    let digest = hasher.finalize();
    STANDARD.encode(digest)
}

/// Validate a candidate HTTP opening handshake against RFC 6455, route/ingress policy, bounded
/// header/credential limits, duplicate/conflicting security headers, and forbidden query-parameter
/// credential carriers.
///
/// Always execute this **BEFORE** verifying or consuming any bearer token or acquiring admission
/// capacity. Never logs or echoes raw URLs, query strings, or `Authorization` headers.
///
/// # Errors
/// - [`TransportError::IngressDisabled`] if the route is disabled, unsupported, or misconfigured.
/// - [`TransportError::ForbiddenQueryCredential`] if query parameters carry credential keys.
/// - [`TransportError::HandshakeRejected`] on invalid method, HTTP version, missing/malformed
///   RFC 6455 headers, duplicate/conflicting headers, or exceeded header/credential bounds.
pub fn validate_synthetic_opening_handshake<'a, B>(
    request: &'a Request<B>,
    policy: &HandshakePolicy,
) -> Result<ValidatedHandshake<'a>, TransportError> {
    policy.limits.validate()?;

    // 1. Route & ingress security policy verification (deferred routes fail closed).
    let path = request.uri().path();
    if path != SYNTHETIC_WS_PATH || !policy.synthetic_ingress_enabled {
        return Err(TransportError::IngressDisabled {
            reason: "synthetic WebSocket ingress is not enabled for this route",
        });
    }
    if !policy.enforce_call_exclusivity || !policy.enforce_replay_protection {
        return Err(TransportError::IngressDisabled {
            reason: "synthetic ingress security policy is misconfigured",
        });
    }

    // 2. Method & HTTP version check (RFC 6455 §4.1 requires GET over HTTP/1.1).
    if *request.method() != Method::GET {
        return Err(TransportError::HandshakeRejected {
            status_code: 405,
            reason: "WebSocket opening handshake requires HTTP GET",
        });
    }
    if request.version() != Version::HTTP_11 {
        return Err(TransportError::HandshakeRejected {
            status_code: 400,
            reason: "WebSocket opening handshake requires HTTP/1.1",
        });
    }

    // 3. Reject forbidden query-parameter credential carriers (bounded, including percent-encoded
    //    and `+`-padded form keys).
    if let Some(raw_query) = request.uri().query() {
        check_forbidden_query_credentials(raw_query, policy.limits.max_handshake_header_bytes)?;
    }

    // 4. Bounded header count and total byte size inspection.
    let headers = request.headers();
    validate_header_bounds(headers, &policy.limits)?;

    // 5. Reject duplicate or conflicting security-sensitive headers.
    let upgrade_val = single_header_str(headers, &header::UPGRADE)?;
    let version_val = single_header_str(headers, &header::SEC_WEBSOCKET_VERSION)?;
    let key_val = single_header_str(headers, &header::SEC_WEBSOCKET_KEY)?;
    let auth_val = single_header_str(headers, &header::AUTHORIZATION)?;

    // 6. Validate RFC 6455 Upgrade, Connection, Version, and canonical 16-byte Sec-WebSocket-Key.
    if !header_contains_token(upgrade_val, "websocket") {
        return Err(TransportError::HandshakeRejected {
            status_code: 426,
            reason: "missing required Upgrade: websocket header token",
        });
    }

    let has_connection_upgrade = headers.get_all(header::CONNECTION).iter().any(|val| {
        val.to_str()
            .is_ok_and(|s| header_contains_token(s, "upgrade"))
    });
    if !has_connection_upgrade {
        return Err(TransportError::HandshakeRejected {
            status_code: 426,
            reason: "missing required Connection: upgrade header token",
        });
    }

    if version_val.trim() != "13" {
        return Err(TransportError::HandshakeRejected {
            status_code: 400,
            reason: "Sec-WebSocket-Version must be 13",
        });
    }

    let trimmed_key = key_val.trim();
    validate_rfc6455_key(trimmed_key)?;

    // 7. Extract and bound Authorization: Bearer <token> (without consuming or echoing it).
    let bearer_token = extract_bearer_token(auth_val, policy.limits.max_credential_bytes)?;

    Ok(ValidatedHandshake {
        path,
        sec_websocket_key: trimmed_key,
        bearer_token,
    })
}

fn validate_header_bounds(
    headers: &HeaderMap,
    limits: &TransportResourceLimits,
) -> Result<(), TransportError> {
    if headers.len() > limits.max_handshake_headers {
        return Err(TransportError::HandshakeRejected {
            status_code: 431,
            reason: "HTTP handshake header count exceeds configured limit",
        });
    }
    let mut total_bytes = 0usize;
    for (name, value) in headers {
        total_bytes = total_bytes
            .saturating_add(name.as_str().len())
            .saturating_add(value.as_bytes().len())
            .saturating_add(4); // ": " + "\r\n"
        if total_bytes > limits.max_handshake_header_bytes {
            return Err(TransportError::HandshakeRejected {
                status_code: 431,
                reason: "HTTP handshake headers exceed configured byte limit",
            });
        }
    }
    Ok(())
}

fn single_header_str<'a>(
    headers: &'a HeaderMap,
    name: &header::HeaderName,
) -> Result<&'a str, TransportError> {
    let mut iter = headers.get_all(name).iter();
    let Some(first) = iter.next() else {
        return Err(TransportError::HandshakeRejected {
            status_code: if *name == header::AUTHORIZATION {
                403
            } else {
                400
            },
            reason: "missing required opening handshake header",
        });
    };
    if iter.next().is_some() {
        return Err(TransportError::HandshakeRejected {
            status_code: 400,
            reason: "duplicate or conflicting security-sensitive handshake header",
        });
    }
    first
        .to_str()
        .map_err(|_| TransportError::HandshakeRejected {
            status_code: 400,
            reason: "handshake header contains invalid ASCII/UTF-8 bytes",
        })
}

fn header_contains_token(raw: &str, expected_ascii_lower: &str) -> bool {
    raw.split(',')
        .any(|token| token.trim().eq_ignore_ascii_case(expected_ascii_lower))
}

fn validate_rfc6455_key(key: &str) -> Result<(), TransportError> {
    // RFC 6455 §4.1: base64-encoded value that, when decoded, is 16 bytes in length.
    // Canonical standard Base64 of 16 bytes is strictly 24 ASCII characters ending in "==".
    if key.len() != 24 {
        return Err(TransportError::HandshakeRejected {
            status_code: 400,
            reason: "Sec-WebSocket-Key must be canonical 24-character Base64 of 16 bytes",
        });
    }
    let decoded =
        STANDARD
            .decode(key.as_bytes())
            .map_err(|_| TransportError::HandshakeRejected {
                status_code: 400,
                reason: "Sec-WebSocket-Key is not valid canonical Base64",
            })?;
    if decoded.len() != 16 {
        return Err(TransportError::HandshakeRejected {
            status_code: 400,
            reason: "Sec-WebSocket-Key must decode to exactly 16 bytes",
        });
    }
    Ok(())
}

fn extract_bearer_token(auth_header: &str, max_bytes: usize) -> Result<&str, TransportError> {
    let Some(rest) = auth_header.strip_prefix("Bearer ") else {
        return Err(TransportError::HandshakeRejected {
            status_code: 403,
            reason: "Authorization header must use Bearer scheme",
        });
    };
    let token = rest.trim();
    if token.is_empty() {
        return Err(TransportError::HandshakeRejected {
            status_code: 403,
            reason: "Authorization Bearer token must not be empty",
        });
    }
    if token.len() > max_bytes {
        return Err(TransportError::HandshakeRejected {
            status_code: 403,
            reason: "Authorization Bearer token exceeds maximum permitted length",
        });
    }
    if token
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(TransportError::HandshakeRejected {
            status_code: 403,
            reason: "Authorization Bearer token contains forbidden whitespace or control bytes",
        });
    }
    Ok(token)
}

fn check_forbidden_query_credentials(
    raw_query: &str,
    max_query_bytes: usize,
) -> Result<(), TransportError> {
    if raw_query.len() > max_query_bytes {
        return Err(TransportError::HandshakeRejected {
            status_code: 414,
            reason: "request query string exceeds configured byte limit",
        });
    }
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let raw_key = pair.split('=').next().unwrap_or("");
        let decoded_key = percent_decode_ascii_lossy(raw_key);
        let normalized = decoded_key.trim().to_ascii_lowercase();
        if FORBIDDEN_QUERY_CREDENTIAL_KEYS
            .iter()
            .any(|forbidden| normalized == *forbidden)
        {
            return Err(TransportError::ForbiddenQueryCredential);
        }
    }
    Ok(())
}

fn percent_decode_ascii_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

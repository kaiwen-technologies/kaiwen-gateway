//! `G09` Signed Webhooks (Standard Webhooks HMAC-SHA256), Replay Protection,
//! SSRF Egress Guard, Bounded Retry Backoff, and Dead-Letter Queue.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::IngressError;

type HmacSha256 = Hmac<Sha256>;

/// Default Standard Webhooks timestamp tolerance window (`±300` seconds).
pub const DEFAULT_WEBHOOK_TOLERANCE_SECS: u64 = 300;
/// Maximum webhook payload size (`1 MiB`).
pub const MAX_WEBHOOK_PAYLOAD_BYTES: usize = 1_048_576;
/// Maximum number of active rotation secrets in [`StandardWebhookVerifier`].
pub const MAX_WEBHOOK_SECRETS: usize = 16;
/// Maximum byte length of `webhook-signature` header.
pub const MAX_SIGNATURE_HEADER_BYTES: usize = 2_048;
/// Maximum number of `v1,` candidate signatures inspected per request.
pub const MAX_SIGNATURES_PER_REQUEST: usize = 8;

fn is_valid_webhook_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Bounded replay cache preventing duplicate `webhook-id` acceptance (`G09`).
pub struct WebhookReplayCache {
    max_entries: usize,
    seen: Mutex<BTreeMap<String, u64>>, // webhook_id -> expires_at_secs
}

impl WebhookReplayCache {
    /// Construct a new bounded [`WebhookReplayCache`].
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            seen: Mutex::new(BTreeMap::new()),
        }
    }

    /// Atomically check and record `webhook_id`, rejecting duplicates or saturated caches.
    ///
    /// Restricts `webhook_id` to `[A-Za-z0-9_-]` (`1..=128` bytes) to prevent signed-message
    /// delimiter ambiguity.
    ///
    /// # Errors
    /// Returns [`IngressError::WebhookRejected`] on invalid ID, replay, or saturation.
    pub fn check_and_record(
        &self,
        webhook_id: &str,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<(), IngressError> {
        if !is_valid_webhook_id(webhook_id) {
            return Err(IngressError::WebhookRejected {
                reason: "invalid webhook-id",
            });
        }
        let mut guard = self
            .seen
            .lock()
            .map_err(|_| IngressError::InternalStatePoisoned)?;
        if guard.len() >= self.max_entries {
            guard.retain(|_, &mut exp| exp >= now_secs);
        }
        if guard.contains_key(webhook_id) {
            return Err(IngressError::WebhookRejected {
                reason: "webhook-id replay detected",
            });
        }
        if guard.len() >= self.max_entries {
            return Err(IngressError::WebhookRejected {
                reason: "webhook replay cache exhausted",
            });
        }
        guard.insert(webhook_id.to_owned(), now_secs.saturating_add(ttl_secs));
        Ok(())
    }
}

/// Constant-time Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature`)
/// verifier supporting up to 16 active signing secrets for zero-downtime key rotation.
pub struct StandardWebhookVerifier {
    secrets: Vec<Zeroizing<Vec<u8>>>,
    tolerance_secs: u64,
}

impl StandardWebhookVerifier {
    /// Construct a verifier with `1..=16` signing secrets (each `>= 16` bytes).
    ///
    /// # Errors
    /// Returns [`IngressError::InvalidConfig`] if empty, oversized, or any secret < 16 bytes.
    pub fn new(secrets: Vec<Vec<u8>>, tolerance_secs: u64) -> Result<Self, IngressError> {
        if secrets.is_empty()
            || secrets.len() > MAX_WEBHOOK_SECRETS
            || secrets.iter().any(|s| s.len() < 16)
        {
            return Err(IngressError::InvalidConfig {
                reason: "webhook verifier requires 1..=16 secrets of at least 16 bytes",
            });
        }
        Ok(Self {
            secrets: secrets.into_iter().map(Zeroizing::new).collect(),
            tolerance_secs: tolerance_secs.max(1),
        })
    }

    /// Verify a Standard Webhooks delivery over `"{webhook_id}.{timestamp}.{body}"`.
    ///
    /// Bounds header size and candidate count and computes HMAC-SHA256 **at most once per secret**
    /// to prevent unauthenticated CPU amplification.
    ///
    /// # Errors
    /// Returns [`IngressError::WebhookRejected`] on oversized body/header, invalid ID/timestamp,
    /// timestamp skew, invalid HMAC, or replayed `webhook-id`.
    pub fn verify(
        &self,
        webhook_id: &str,
        timestamp_header: &str,
        signature_header: &str,
        body: &[u8],
        now_secs: u64,
        replay: &WebhookReplayCache,
    ) -> Result<(), IngressError> {
        if !is_valid_webhook_id(webhook_id) {
            return Err(IngressError::WebhookRejected {
                reason: "invalid webhook-id",
            });
        }
        if body.len() > MAX_WEBHOOK_PAYLOAD_BYTES {
            return Err(IngressError::WebhookRejected {
                reason: "webhook payload exceeds 1 MiB",
            });
        }
        if signature_header.len() > MAX_SIGNATURE_HEADER_BYTES {
            return Err(IngressError::WebhookRejected {
                reason: "webhook-signature header exceeds limit",
            });
        }
        let ts_valid_digits = !timestamp_header.is_empty()
            && timestamp_header.bytes().all(|b| b.is_ascii_digit())
            && (timestamp_header == "0" || !timestamp_header.starts_with('0'));
        if !ts_valid_digits {
            return Err(IngressError::WebhookRejected {
                reason: "invalid webhook-timestamp",
            });
        }
        let ts: u64 = timestamp_header
            .parse()
            .map_err(|_| IngressError::WebhookRejected {
                reason: "invalid webhook-timestamp",
            })?;
        let skew = now_secs.abs_diff(ts);
        if skew > self.tolerance_secs {
            return Err(IngressError::WebhookRejected {
                reason: "webhook-timestamp outside tolerance window",
            });
        }

        // Decode up to MAX_SIGNATURES_PER_REQUEST valid 32-byte v1 signatures BEFORE hashing.
        let mut candidates: Vec<[u8; 32]> = Vec::new();
        for token in signature_header
            .split_whitespace()
            .take(MAX_SIGNATURES_PER_REQUEST * 2)
        {
            let Some(sig_b64) = token.strip_prefix("v1,") else {
                continue;
            };
            if candidates.len() >= MAX_SIGNATURES_PER_REQUEST {
                break;
            }
            if let Ok(sig_bytes) = STANDARD.decode(sig_b64) {
                if let Ok(arr) = <[u8; 32]>::try_from(sig_bytes.as_slice()) {
                    candidates.push(arr);
                }
            }
        }
        if candidates.is_empty() {
            return Err(IngressError::WebhookRejected {
                reason: "no valid v1 webhook signature candidate",
            });
        }

        let mut signed =
            Vec::with_capacity(webhook_id.len() + timestamp_header.len() + body.len() + 2);
        signed.extend_from_slice(webhook_id.as_bytes());
        signed.push(b'.');
        signed.extend_from_slice(timestamp_header.as_bytes());
        signed.push(b'.');
        signed.extend_from_slice(body);

        // Compute HMAC-SHA256 at most ONCE per configured secret, then compare in constant time.
        let mut verified = false;
        for secret in &self.secrets {
            if let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_slice()) {
                mac.update(&signed);
                let out = mac.finalize().into_bytes();
                let mut expected = [0_u8; 32];
                expected.copy_from_slice(&out);
                for cand in &candidates {
                    if ct_eq_32(&expected, cand) {
                        verified = true;
                    }
                }
            }
            if verified {
                break;
            }
        }
        if !verified {
            return Err(IngressError::WebhookRejected {
                reason: "webhook HMAC signature verification failed",
            });
        }

        replay.check_and_record(webhook_id, now_secs, self.tolerance_secs.saturating_mul(2))
    }
}

/// Outbound webhook SSRF & egress allowlist policy (`G09` / `G22`).
#[derive(Debug, Clone)]
pub struct SsrfEgressPolicy {
    /// Explicit allowed destination hostnames (lowercase exact match).
    pub allowed_hosts: BTreeSet<String>,
}

impl SsrfEgressPolicy {
    /// Validate an outbound webhook URL and its resolved IP addresses (DNS-rebinding safe).
    ///
    /// Host callers own DNS resolution, IP pinning (to avoid TOCTOU rebinding after validation),
    /// TLS/SNI verification, and disabling or re-validating HTTP redirects.
    ///
    /// # Errors
    /// Returns [`IngressError::SsrfBlocked`] if any rule fails.
    pub fn validate_target(&self, url: &str, resolved_ips: &[IpAddr]) -> Result<(), IngressError> {
        if !url.is_ascii() || url.bytes().any(|b| b == b'\\' || b <= 0x20 || b == 0x7f) {
            return Err(IngressError::SsrfBlocked {
                reason: "URL contains non-ASCII, backslash, whitespace, or control characters",
            });
        }
        let rest = url
            .strip_prefix("https://")
            .ok_or(IngressError::SsrfBlocked {
                reason: "only https:// egress URLs are allowed",
            })?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty()
            || authority.contains('@')
            || authority.contains('%')
            || authority.starts_with('[')
        {
            return Err(IngressError::SsrfBlocked {
                reason: "embedded credentials, percent-encoding, IPv6 literal, or empty authority forbidden",
            });
        }
        let host = if let Some((h, port_str)) = authority.split_once(':') {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(IngressError::SsrfBlocked {
                    reason: "invalid egress URL port",
                });
            }
            let port: u16 = port_str.parse().map_err(|_| IngressError::SsrfBlocked {
                reason: "egress URL port out of range",
            })?;
            if port == 0 {
                return Err(IngressError::SsrfBlocked {
                    reason: "egress URL port must be 1..=65535",
                });
            }
            h.to_ascii_lowercase()
        } else {
            authority.to_ascii_lowercase()
        };
        if host.is_empty() || !self.allowed_hosts.contains(&host) {
            return Err(IngressError::SsrfBlocked {
                reason: "destination host not in egress allowlist",
            });
        }
        if resolved_ips.is_empty() {
            return Err(IngressError::SsrfBlocked {
                reason: "no resolved destination IPs provided",
            });
        }
        for ip in resolved_ips {
            if is_forbidden_egress_ip(*ip) {
                return Err(IngressError::SsrfBlocked {
                    reason: "resolved IP falls in forbidden internal/metadata range",
                });
            }
        }
        Ok(())
    }
}

fn is_forbidden_egress_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(mapped);
            }
            let s = v6.segments();
            // IPv4-compatible (::/96), IPv4-translated (::ffff:0:0:0/96)
            let is_v4_compat = s[0..6] == [0, 0, 0, 0, 0, 0];
            let is_v4_translated = s[0..6] == [0, 0, 0, 0, 0xffff, 0];
            // NAT64 (64:ff9b::/96, 64:ff9b:1::/48)
            let is_nat64 = s[0] == 0x0064 && s[1] == 0xff9b && (s[2] <= 1);
            // Discard (100::/64)
            let is_discard = s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0;
            // Teredo (2001::/32), Benchmarking (2001:2::/48), Documentation (2001:db8::/32)
            let is_special_2001 = s[0] == 0x2001
                && (s[1] == 0x0000 || (s[1] == 0x0002 && s[2] == 0) || s[1] == 0x0db8);
            // 6to4 (2002::/16)
            let is_6to4 = s[0] == 0x2002;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_v4_compat
                || is_v4_translated
                || is_nat64
                || is_discard
                || is_special_2001
                || is_6to4
                || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
        }
    }
}

fn is_forbidden_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    let is_this_net = o[0] == 0; // 0.0.0.0/8
    let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64; // 100.64.0.0/10
    let is_ietf_proto = o[0] == 192 && o[1] == 0 && o[2] == 0; // 192.0.0.0/24
    let is_test_net_1 = o[0] == 192 && o[1] == 0 && o[2] == 2; // 192.0.2.0/24
    let is_6to4_relay = o[0] == 192 && o[1] == 88 && o[2] == 99; // 192.88.99.0/24
    let is_benchmark = o[0] == 198 && (o[1] & 0xfe) == 18; // 198.18.0.0/15
    let is_test_net_2 = o[0] == 198 && o[1] == 51 && o[2] == 100; // 198.51.100.0/24
    let is_test_net_3 = o[0] == 203 && o[1] == 0 && o[2] == 113; // 203.0.113.0/24
    let is_reserved = o[0] >= 240; // 240.0.0.0/4
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || is_this_net
        || is_cgnat
        || is_ietf_proto
        || is_test_net_1
        || is_6to4_relay
        || is_benchmark
        || is_test_net_2
        || is_test_net_3
        || is_reserved
}

/// Bounded outbound webhook delivery record & DLQ entry (`G09`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookDeliveryAttempt {
    /// Stable webhook event identifier (preserved across retries for idempotency).
    pub event_id: String,
    /// Target URL.
    pub target_url: String,
    /// Number of attempts executed so far.
    pub attempts: u32,
    /// Static last failure reason.
    pub last_error: &'static str,
}

/// Bounded outbound webhook retry queue with exponential backoff & DLQ quarantine (`G09`).
pub struct BoundedWebhookDlq {
    max_attempts: u32,
    max_dlq_entries: usize,
    dlq: Mutex<VecDeque<WebhookDeliveryAttempt>>,
}

impl BoundedWebhookDlq {
    /// Create a new bounded webhook retry/DLQ controller.
    #[must_use]
    pub fn new(max_attempts: u32, max_dlq_entries: usize) -> Self {
        Self {
            max_attempts: max_attempts.max(1),
            max_dlq_entries: max_dlq_entries.max(1),
            dlq: Mutex::new(VecDeque::new()),
        }
    }

    /// Record a failed outbound delivery attempt. Returns `Some(backoff_secs)` if retryable,
    /// or `None` once quarantined into the bounded DLQ.
    ///
    /// # Errors
    /// Returns [`IngressError::InternalStatePoisoned`] if lock is poisoned.
    pub fn record_failure(
        &self,
        mut attempt: WebhookDeliveryAttempt,
        reason: &'static str,
    ) -> Result<Option<u64>, IngressError> {
        attempt.attempts = attempt.attempts.saturating_add(1);
        attempt.last_error = reason;
        if attempt.attempts >= self.max_attempts {
            let mut guard = self
                .dlq
                .lock()
                .map_err(|_| IngressError::InternalStatePoisoned)?;
            guard.push_back(attempt);
            while guard.len() > self.max_dlq_entries {
                guard.pop_front();
            }
            return Ok(None);
        }
        let backoff_secs = 1_u64
            .saturating_mul(1_u64 << attempt.attempts.min(10))
            .min(300);
        Ok(Some(backoff_secs))
    }

    /// Current quarantined DLQ entry count.
    ///
    /// # Errors
    /// Returns [`IngressError::InternalStatePoisoned`] if lock is poisoned.
    pub fn dlq_len(&self) -> Result<usize, IngressError> {
        let guard = self
            .dlq
            .lock()
            .map_err(|_| IngressError::InternalStatePoisoned)?;
        Ok(guard.len())
    }
}

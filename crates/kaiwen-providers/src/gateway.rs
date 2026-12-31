//! `G13` AI Provider Transport Gateway: capability negotiation, zeroized server secrets,
//! per-tenant/provider usage quotas, pre-commit failover, and explicit stream cancellation.
//!
//! - Gateway owns transport normalization, server secrets, and route/provider quotas.
//! - **Agent** owns reasoning, task-level model choice, and tool execution.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Mutex;

use kaiwen_core::identity::{ProviderId, TenantId};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::ProviderError;

/// Shared strict HTTPS URL + authority/port validator matching `GW5` (`G13`, `G14`, `G22`).
///
/// Host callers remain responsible for DNS resolution, resolved-IP SSRF checks (e.g., against
/// `kaiwen-ingress::webhooks::SsrfEgressPolicy`), IP pinning, TLS/SNI verification, and disabling
/// or re-validating HTTP redirects.
///
/// # Errors
/// Returns `err` with a static reason when validation fails.
pub(crate) fn validate_https_authority(
    url: &str,
    forbid_query_frag: bool,
    err_fn: impl Fn(&'static str) -> ProviderError,
) -> Result<&str, ProviderError> {
    if !url.is_ascii()
        || url.bytes().any(|b| {
            b == b'\\' || b <= 0x20 || b == 0x7f || (forbid_query_frag && matches!(b, b'?' | b'#'))
        })
    {
        return Err(err_fn("URL contains forbidden characters"));
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(err_fn("URL must use https://"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('%')
        || authority.contains('[')
        || authority.contains(']')
    {
        return Err(err_fn(
            "URL authority invalid, percent-encoded, bracketed, or contains credentials",
        ));
    }
    let host = if let Some((h, port_str)) = authority.split_once(':') {
        if port_str.is_empty()
            || port_str.starts_with('0')
            || !port_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(err_fn("URL port is invalid"));
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| err_fn("URL port out of range"))?;
        if port == 0 {
            return Err(err_fn("URL port must be 1..=65535"));
        }
        h
    } else {
        authority
    };
    if host.is_empty() {
        return Err(err_fn("URL host must not be empty"));
    }
    Ok(host)
}

/// Normalized request kind supported by the provider transport gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NormalizedRequestKind {
    /// Non-streaming text generation request.
    Text,
    /// Server-streamed text generation request.
    Stream,
    /// Vector embedding request.
    Embedding,
    /// Full-duplex realtime session request.
    Realtime,
}

impl NormalizedRequestKind {
    /// Static capability label for diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Stream => "stream",
            Self::Embedding => "embedding",
            Self::Realtime => "realtime",
        }
    }
}

/// Declared capabilities for a registered provider endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ProviderCapabilities {
    /// Supports non-streaming text generation.
    pub text: bool,
    /// Supports streaming output.
    pub stream: bool,
    /// Supports embeddings.
    pub embedding: bool,
    /// Supports realtime sessions.
    pub realtime: bool,
}

impl ProviderCapabilities {
    /// Return `true` if `kind` is supported.
    #[must_use]
    pub const fn supports(self, kind: NormalizedRequestKind) -> bool {
        match kind {
            NormalizedRequestKind::Text => self.text,
            NormalizedRequestKind::Stream => self.stream,
            NormalizedRequestKind::Embedding => self.embedding,
            NormalizedRequestKind::Realtime => self.realtime,
        }
    }
}

/// Zeroized server-side API secret whose `Debug` output never reveals key bytes.
#[derive(Clone)]
pub struct ProviderSecret(Zeroizing<Vec<u8>>);

impl ProviderSecret {
    /// Wrap a non-empty server-side secret (`>= 8` bytes).
    ///
    /// Wraps input in [`Zeroizing`] immediately so even rejected short secrets are cleared.
    ///
    /// # Errors
    /// Returns [`ProviderError::InvalidConfig`] if shorter than 8 bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, ProviderError> {
        let wrapped = Zeroizing::new(bytes);
        if wrapped.len() < 8 {
            return Err(ProviderError::InvalidConfig {
                reason: "provider secret must be at least 8 bytes",
            });
        }
        Ok(Self(wrapped))
    }

    /// Borrow raw secret bytes solely for outbound provider authentication.
    #[must_use]
    pub fn expose_for_auth(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for ProviderSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProviderSecret(<redacted>)")
    }
}

/// Validated upstream AI provider endpoint definition.
#[derive(Debug, Clone)]
pub struct ProviderEndpoint {
    /// Unique endpoint identifier (e.g., `primary-eu`).
    pub endpoint_id: String,
    /// Canonical provider identifier.
    pub provider_id: ProviderId,
    /// HTTPS base URL (validated syntax; DNS/SSRF/IP-pinning owned by caller).
    pub base_url: String,
    /// Capabilities advertised by this endpoint.
    pub capabilities: ProviderCapabilities,
    /// Whether this endpoint is approved for automatic pre-commit failover.
    pub approved_for_failover: bool,
    /// Zeroized server-side authentication secret (redacted in `Debug`).
    pub secret: ProviderSecret,
}

impl ProviderEndpoint {
    /// Validate endpoint configuration invariants.
    ///
    /// # Errors
    /// Returns [`ProviderError::InvalidConfig`] if fields or URL syntax are invalid.
    pub fn validate(&self) -> Result<(), ProviderError> {
        if self.endpoint_id.is_empty()
            || self.endpoint_id.len() > 128
            || !self.endpoint_id.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(ProviderError::InvalidConfig {
                reason: "endpoint_id must be 1..=128 printable ASCII bytes",
            });
        }
        validate_https_authority(&self.base_url, true, |reason| {
            ProviderError::InvalidConfig { reason }
        })?;
        Ok(())
    }
}

/// Normalized provider-neutral request envelope (`G13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedRequest {
    /// Tenant owning this request (for quota isolation).
    pub tenant_id: String,
    /// Requested logical capability kind.
    pub kind: NormalizedRequestKind,
    /// Caller-selected model name (Gateway does not choose models for Agent).
    pub model: String,
    /// Bounded prompt/input token estimate used for pre-flight quota enforcement.
    pub estimated_tokens: u64,
    /// Explicit caller-supplied request identifier.
    pub request_id: String,
}

/// Normalized usage accounting record (`G13`).
///
/// Note: [`UsageQuotaTracker`] currently enforces pre-flight reservation estimates only;
/// post-flight reconciliation against reported `UsageRecord` is host-owned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageRecord {
    /// Input/prompt tokens consumed.
    pub prompt_tokens: u64,
    /// Output/completion tokens consumed.
    pub completion_tokens: u64,
}

impl UsageRecord {
    /// Total tokens (`prompt_tokens + completion_tokens`, saturating).
    #[must_use]
    pub const fn total_tokens(self) -> u64 {
        self.prompt_tokens.saturating_add(self.completion_tokens)
    }
}

/// Per-tenant and per-provider quota limits (`G13` / `G22`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaLimit {
    /// Maximum cumulative requests allowed.
    pub max_requests: u64,
    /// Maximum cumulative tokens allowed.
    pub max_tokens: u64,
}

#[derive(Debug, Default, Clone, Copy)]
struct QuotaUsage {
    requests: u64,
    tokens: u64,
}

/// Tenant- and provider-isolated pre-flight request/token quota tracker (`G13`).
pub struct UsageQuotaTracker {
    tenant_limits: BTreeMap<String, QuotaLimit>,
    provider_limits: BTreeMap<String, QuotaLimit>,
    usage: Mutex<(BTreeMap<String, QuotaUsage>, BTreeMap<String, QuotaUsage>)>,
}

impl UsageQuotaTracker {
    /// Construct a new quota tracker with explicit per-tenant and per-provider limits.
    #[must_use]
    pub fn new(
        tenant_limits: BTreeMap<String, QuotaLimit>,
        provider_limits: BTreeMap<String, QuotaLimit>,
    ) -> Self {
        Self {
            tenant_limits,
            provider_limits,
            usage: Mutex::new((BTreeMap::new(), BTreeMap::new())),
        }
    }

    /// Atomically reserve 1 request and `estimated_tokens` for `(tenant_id, provider_id)`.
    ///
    /// Uses checked arithmetic so `u64::MAX` overflow fails closed with
    /// [`ProviderError::QuotaExceeded`]. Fails closed if either limit is unconfigured.
    ///
    /// # Errors
    /// Returns [`ProviderError::QuotaExceeded`] or [`ProviderError::InternalStatePoisoned`].
    pub fn check_and_reserve(
        &self,
        tenant_id: &str,
        provider_id: &str,
        estimated_tokens: u64,
    ) -> Result<(), ProviderError> {
        let tenant_lim = self
            .tenant_limits
            .get(tenant_id)
            .ok_or(ProviderError::QuotaExceeded {
                dimension: "tenant_unconfigured",
            })?;
        let provider_lim =
            self.provider_limits
                .get(provider_id)
                .ok_or(ProviderError::QuotaExceeded {
                    dimension: "provider_unconfigured",
                })?;

        let mut guard = self
            .usage
            .lock()
            .map_err(|_| ProviderError::InternalStatePoisoned)?;
        let tenant_use = guard.0.get(tenant_id).copied().unwrap_or_default();
        let provider_use = guard.1.get(provider_id).copied().unwrap_or_default();

        let next_tenant_req = tenant_use
            .requests
            .checked_add(1)
            .filter(|&v| v <= tenant_lim.max_requests)
            .ok_or(ProviderError::QuotaExceeded {
                dimension: "tenant",
            })?;
        let next_tenant_tok = tenant_use
            .tokens
            .checked_add(estimated_tokens)
            .filter(|&v| v <= tenant_lim.max_tokens)
            .ok_or(ProviderError::QuotaExceeded {
                dimension: "tenant",
            })?;
        let next_provider_req = provider_use
            .requests
            .checked_add(1)
            .filter(|&v| v <= provider_lim.max_requests)
            .ok_or(ProviderError::QuotaExceeded {
                dimension: "provider",
            })?;
        let next_provider_tok = provider_use
            .tokens
            .checked_add(estimated_tokens)
            .filter(|&v| v <= provider_lim.max_tokens)
            .ok_or(ProviderError::QuotaExceeded {
                dimension: "provider",
            })?;

        guard.0.insert(
            tenant_id.to_owned(),
            QuotaUsage {
                requests: next_tenant_req,
                tokens: next_tenant_tok,
            },
        );
        guard.1.insert(
            provider_id.to_owned(),
            QuotaUsage {
                requests: next_provider_req,
                tokens: next_provider_tok,
            },
        );
        Ok(())
    }

    /// Current recorded `(requests, tokens)` for `tenant_id`.
    ///
    /// # Errors
    /// Returns [`ProviderError::InternalStatePoisoned`] if lock is poisoned.
    pub fn tenant_usage(&self, tenant_id: &str) -> Result<(u64, u64), ProviderError> {
        let guard = self
            .usage
            .lock()
            .map_err(|_| ProviderError::InternalStatePoisoned)?;
        let u = guard.0.get(tenant_id).copied().unwrap_or_default();
        Ok((u.requests, u.tokens))
    }
}

/// Honest cancellation outcome for a streaming provider session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamCancelStatus {
    /// Local cancel request was recorded and no further chunks will be dispatched.
    pub cancel_requested: bool,
    /// `true` only after an explicit upstream provider cancel acknowledgment is received.
    pub provider_cancelled: bool,
}

/// Monotonic streaming session preserving endpoint pinning and honest cancellation (`G13`).
///
/// State fields are intentionally private so external callers cannot un-commit a stream,
/// un-cancel a session, fabricate `provider_cancelled`, or swap `pinned_endpoint_id`.
///
/// Intentionally does **not** implement `Clone`: cloning a live mutable session would create
/// two independent owners capable of duplicating cancellation authority and diverging commit or
/// failover state (`WP-123`).
///
/// ```compile_fail
/// use kaiwen_core::identity::TenantId;
/// use kaiwen_providers::gateway::StreamSession;
/// let session = StreamSession::new(TenantId::new("tenant-a").unwrap(), 1, "ep-1");
/// let _dup = session.clone();
/// ```
#[derive(Debug)]
pub struct StreamSession {
    tenant_id: TenantId,
    turn_id: u64,
    pinned_endpoint_id: String,
    tried_endpoints: BTreeSet<String>,
    committed: bool,
    cancel_requested: bool,
    provider_cancelled: bool,
}

impl StreamSession {
    /// Create a new uncommitted streaming session pinned to `endpoint_id`.
    #[must_use]
    pub fn new(tenant_id: TenantId, turn_id: u64, endpoint_id: impl Into<String>) -> Self {
        let ep = endpoint_id.into();
        let mut tried_endpoints = BTreeSet::new();
        tried_endpoints.insert(ep.clone());
        Self {
            tenant_id,
            turn_id,
            pinned_endpoint_id: ep,
            tried_endpoints,
            committed: false,
            cancel_requested: false,
            provider_cancelled: false,
        }
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Logical turn identifier.
    #[must_use]
    pub const fn turn_id(&self) -> u64 {
        self.turn_id
    }

    /// Currently pinned endpoint ID.
    #[must_use]
    pub fn pinned_endpoint_id(&self) -> &str {
        &self.pinned_endpoint_id
    }

    /// Whether the first upstream response chunk/state has committed.
    #[must_use]
    pub const fn is_committed(&self) -> bool {
        self.committed
    }

    /// Whether local cancellation has been requested.
    #[must_use]
    pub const fn is_cancel_requested(&self) -> bool {
        self.cancel_requested
    }

    /// Whether upstream provider explicitly acknowledged cancellation.
    #[must_use]
    pub const fn is_provider_cancelled(&self) -> bool {
        self.provider_cancelled
    }

    /// Mark the stream as committed once the first upstream output has been observed.
    ///
    /// Monotonic: once committed, endpoint failover is strictly forbidden.
    pub fn mark_committed(&mut self) {
        self.committed = true;
    }

    /// Request local stream cancellation. Does **not** fabricate `provider_cancelled`.
    pub fn request_cancel(&mut self) -> StreamCancelStatus {
        self.cancel_requested = true;
        StreamCancelStatus {
            cancel_requested: self.cancel_requested,
            provider_cancelled: self.provider_cancelled,
        }
    }

    /// Record explicit upstream provider cancellation acknowledgment.
    pub fn ack_provider_cancel(&mut self) {
        if self.cancel_requested {
            self.provider_cancelled = true;
        }
    }
}

/// Capability-negotiating, failover-safe AI provider transport router (`G13`).
pub struct ProviderGatewayRouter {
    endpoints: Vec<ProviderEndpoint>,
}

impl ProviderGatewayRouter {
    /// Construct a router from validated endpoints with unique `endpoint_id`s.
    ///
    /// # Errors
    /// Returns [`ProviderError::InvalidConfig`] if empty, duplicate IDs, or validation fails.
    pub fn new(endpoints: Vec<ProviderEndpoint>) -> Result<Self, ProviderError> {
        if endpoints.is_empty() {
            return Err(ProviderError::InvalidConfig {
                reason: "provider router requires at least one endpoint",
            });
        }
        let mut seen = BTreeSet::new();
        for ep in &endpoints {
            ep.validate()?;
            if !seen.insert(ep.endpoint_id.as_str()) {
                return Err(ProviderError::InvalidConfig {
                    reason: "provider router contains duplicate endpoint_id",
                });
            }
        }
        Ok(Self { endpoints })
    }

    /// Select the first endpoint supporting `kind`.
    ///
    /// # Errors
    /// Returns [`ProviderError::CapabilityUnsupported`] if none match.
    pub fn negotiate_endpoint(
        &self,
        kind: NormalizedRequestKind,
    ) -> Result<&ProviderEndpoint, ProviderError> {
        self.endpoints
            .iter()
            .find(|ep| ep.capabilities.supports(kind))
            .ok_or(ProviderError::CapabilityUnsupported {
                capability: kind.as_str(),
            })
    }

    /// Fail over an **uncommitted** streaming session to an untried approved capable endpoint.
    ///
    /// Prevents `A -> B -> A` oscillation by recording every tried endpoint on `session`.
    ///
    /// # Errors
    /// - Returns [`ProviderError::SessionClosed`] if already cancelled.
    /// - Returns [`ProviderError::FailoverAfterCommitDenied`] if output has already committed.
    /// - Returns [`ProviderError::CapabilityUnsupported`] if no untried approved endpoint exists.
    pub fn failover_pre_commit<'a>(
        &'a self,
        session: &mut StreamSession,
        kind: NormalizedRequestKind,
    ) -> Result<&'a ProviderEndpoint, ProviderError> {
        if session.cancel_requested {
            return Err(ProviderError::SessionClosed);
        }
        if session.committed {
            return Err(ProviderError::FailoverAfterCommitDenied);
        }
        let next = self
            .endpoints
            .iter()
            .find(|ep| {
                !session.tried_endpoints.contains(&ep.endpoint_id)
                    && ep.approved_for_failover
                    && ep.capabilities.supports(kind)
            })
            .ok_or(ProviderError::CapabilityUnsupported {
                capability: kind.as_str(),
            })?;
        session.pinned_endpoint_id.clone_from(&next.endpoint_id);
        session.tried_endpoints.insert(next.endpoint_id.clone());
        Ok(next)
    }
}

//! `G05` Opt-In Declarative Ingress/Routing: Immutable Snapshot Reload & Rollback,
//! Weighted Upstream Pools, Circuit Breaker, Safe/Idempotent-Only Retries, and Request IDs.

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::error::IngressError;

/// HTTP method classification for routing & safe/idempotent retry gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethodKind {
    /// Safe and idempotent.
    Get,
    /// Safe and idempotent.
    Head,
    /// Safe and idempotent.
    Options,
    /// Idempotent (not safe).
    Put,
    /// Idempotent (not safe).
    Delete,
    /// Non-idempotent unless accompanied by an explicit `Idempotency-Key`.
    Post,
    /// Non-idempotent unless accompanied by an explicit `Idempotency-Key`.
    Patch,
}

impl HttpMethodKind {
    /// Return `true` if automatic retry is safe with `has_idempotency_key`.
    #[must_use]
    pub const fn is_retry_safe(self, has_idempotency_key: bool) -> bool {
        match self {
            Self::Get | Self::Head | Self::Options | Self::Put | Self::Delete => true,
            Self::Post | Self::Patch => has_idempotency_key,
        }
    }
}

/// Weighted upstream target definition.
///
/// Host callers must additionally validate resolved destination IPs against
/// [`crate::webhooks::SsrfEgressPolicy`] before opening outbound connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamTarget {
    /// Logical upstream identifier.
    pub upstream_id: String,
    /// HTTPS upstream base URL (validated syntax; DNS/IP SSRF check owned by caller).
    pub base_url: String,
    /// Relative routing weight (`>= 1`).
    pub weight: u32,
}

/// Declarative route rule matching a canonical path prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRule {
    /// Unique route identifier.
    pub route_id: String,
    /// Canonical path prefix (must start with `/`).
    pub path_prefix: String,
    /// Allowed upstream pool targets (non-empty).
    pub upstreams: Vec<UpstreamTarget>,
    /// Maximum automatic retry attempts for safe/idempotent requests (`<= 3`).
    pub max_idempotent_retries: u8,
}

/// Immutable versioned routing table snapshot supporting atomic reload & rollback (`G05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSnapshot {
    /// Monotonic configuration version.
    pub version: u64,
    /// Validated route rules.
    pub routes: Vec<RouteRule>,
}

/// Manages validated routing configuration reloads with instant rollback to the prior version.
pub struct VersionedRouteTable {
    state: Mutex<(RouteSnapshot, Option<RouteSnapshot>, usize)>,
}

impl VersionedRouteTable {
    /// Initialize route table with a validated initial snapshot.
    ///
    /// # Errors
    /// Returns [`IngressError::InvalidConfig`] if validation fails.
    pub fn new(initial: RouteSnapshot) -> Result<Self, IngressError> {
        validate_route_snapshot(&initial)?;
        Ok(Self {
            state: Mutex::new((initial, None, 0)),
        })
    }

    /// Atomically reload a validated snapshot while retaining the prior snapshot for rollback.
    ///
    /// # Errors
    /// Returns [`IngressError::InvalidConfig`] if `next` fails validation or version regresses.
    pub fn reload(&self, next: RouteSnapshot) -> Result<u64, IngressError> {
        validate_route_snapshot(&next)?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| IngressError::InternalStatePoisoned)?;
        if next.version <= guard.0.version {
            return Err(IngressError::InvalidConfig {
                reason: "route snapshot version must strictly increase",
            });
        }
        let prev = std::mem::replace(&mut guard.0, next);
        let new_ver = guard.0.version;
        guard.1 = Some(prev);
        Ok(new_ver)
    }

    /// Roll back to the immediately preceding validated snapshot.
    ///
    /// # Errors
    /// Returns [`IngressError::InvalidConfig`] if no prior snapshot exists.
    pub fn rollback(&self) -> Result<u64, IngressError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| IngressError::InternalStatePoisoned)?;
        let Some(prev) = guard.1.take() else {
            return Err(IngressError::InvalidConfig {
                reason: "no previous route snapshot available for rollback",
            });
        };
        guard.0 = prev;
        Ok(guard.0.version)
    }

    /// Match longest `path_prefix` and select an upstream target via deterministic weighted order.
    ///
    /// # Errors
    /// Returns [`IngressError::InternalStatePoisoned`] if lock is poisoned.
    pub fn select_upstream(
        &self,
        path: &str,
    ) -> Result<Option<(String, UpstreamTarget, u8)>, IngressError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| IngressError::InternalStatePoisoned)?;
        let best = guard
            .0
            .routes
            .iter()
            .filter(|r| path_matches_prefix(path, &r.path_prefix))
            .max_by_key(|r| r.path_prefix.len())
            .cloned();
        let Some(route) = best else {
            return Ok(None);
        };
        let total_weight: u64 = route.upstreams.iter().map(|u| u64::from(u.weight)).sum();
        if total_weight == 0 {
            return Ok(None);
        }
        let cursor = (guard.2 as u64) % total_weight;
        guard.2 = guard.2.wrapping_add(1);
        let mut acc: u64 = 0;
        for u in &route.upstreams {
            acc += u64::from(u.weight);
            if cursor < acc {
                return Ok(Some((
                    route.route_id,
                    u.clone(),
                    route.max_idempotent_retries,
                )));
            }
        }
        Ok(None)
    }

    /// Return current active snapshot version.
    ///
    /// # Errors
    /// Returns [`IngressError::InternalStatePoisoned`] if lock is poisoned.
    pub fn active_version(&self) -> Result<u64, IngressError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| IngressError::InternalStatePoisoned)?;
        Ok(guard.0.version)
    }
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" || prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.starts_with('/') || rest.starts_with('?')
}

fn validate_upstream_base_url(url: &str) -> Result<(), IngressError> {
    if !url.is_ascii()
        || url
            .bytes()
            .any(|b| b == b'\\' || b == b'?' || b == b'#' || b <= 0x20 || b == 0x7f)
    {
        return Err(IngressError::InvalidConfig {
            reason: "upstream base_url contains forbidden characters",
        });
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(IngressError::InvalidConfig {
            reason: "upstream base_url must use https://",
        });
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('%')
        || authority.starts_with('[')
    {
        return Err(IngressError::InvalidConfig {
            reason: "upstream base_url authority is invalid or contains credentials",
        });
    }
    let host = if let Some((h, port_str)) = authority.split_once(':') {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(IngressError::InvalidConfig {
                reason: "upstream base_url port is invalid",
            });
        }
        let port: u16 = port_str.parse().map_err(|_| IngressError::InvalidConfig {
            reason: "upstream base_url port out of range",
        })?;
        if port == 0 {
            return Err(IngressError::InvalidConfig {
                reason: "upstream base_url port must be 1..=65535",
            });
        }
        h
    } else {
        authority
    };
    if host.is_empty() {
        return Err(IngressError::InvalidConfig {
            reason: "upstream base_url host must not be empty",
        });
    }
    Ok(())
}

fn validate_route_snapshot(snap: &RouteSnapshot) -> Result<(), IngressError> {
    if snap.routes.is_empty() {
        return Err(IngressError::InvalidConfig {
            reason: "route snapshot must contain at least one route",
        });
    }
    let mut route_ids = std::collections::BTreeSet::new();
    let mut prefixes = std::collections::BTreeSet::new();
    for r in &snap.routes {
        if r.route_id.is_empty() || !r.path_prefix.starts_with('/') {
            return Err(IngressError::InvalidConfig {
                reason: "route requires non-empty route_id and path_prefix starting with '/'",
            });
        }
        if !route_ids.insert(r.route_id.as_str()) || !prefixes.insert(r.path_prefix.as_str()) {
            return Err(IngressError::InvalidConfig {
                reason: "route snapshot contains duplicate route_id or path_prefix",
            });
        }
        if r.upstreams.is_empty() || r.max_idempotent_retries > 3 {
            return Err(IngressError::InvalidConfig {
                reason: "route requires non-empty upstreams and max_idempotent_retries <= 3",
            });
        }
        let mut upstream_ids = std::collections::BTreeSet::new();
        for u in &r.upstreams {
            if u.upstream_id.is_empty()
                || u.weight == 0
                || !upstream_ids.insert(u.upstream_id.as_str())
            {
                return Err(IngressError::InvalidConfig {
                    reason: "upstream requires unique non-empty id and weight >= 1",
                });
            }
            validate_upstream_base_url(&u.base_url)?;
        }
    }
    Ok(())
}

/// Circuit-breaker state for an upstream target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    /// Normal traffic allowed.
    Closed,
    /// Failing fast until `open_until_ms`.
    Open {
        /// Epoch ms when a single half-open probe is permitted.
        open_until_ms: u64,
    },
    /// Allowing a single recovery probe.
    HalfOpen,
}

#[derive(Debug, Clone, Copy)]
struct CircuitEntry {
    state: CircuitState,
    failures: u32,
    half_open_deadline_ms: Option<u64>,
}

const MAX_CIRCUIT_UPSTREAMS: usize = 1_024;

/// Per-upstream fail-fast circuit breaker (`G05`).
pub struct CircuitBreaker {
    failure_threshold: u32,
    cooldown_ms: u64,
    states: Mutex<BTreeMap<String, CircuitEntry>>,
}

impl CircuitBreaker {
    /// Create a new [`CircuitBreaker`].
    #[must_use]
    pub fn new(failure_threshold: u32, cooldown_ms: u64) -> Self {
        Self {
            failure_threshold: failure_threshold.max(1),
            cooldown_ms: cooldown_ms.max(1),
            states: Mutex::new(BTreeMap::new()),
        }
    }

    /// Check whether a request to `upstream_id` is allowed at `now_ms`.
    ///
    /// Permits at most one active probe while [`CircuitState::HalfOpen`]; if an abandoned probe
    /// exceeds `cooldown_ms`, a replacement probe is permitted to prevent permanent wedging.
    ///
    /// # Errors
    /// Returns [`IngressError::CircuitOpen`] while circuit is open or a probe is in flight.
    pub fn allow(&self, upstream_id: &str, now_ms: u64) -> Result<CircuitState, IngressError> {
        let mut guard = self
            .states
            .lock()
            .map_err(|_| IngressError::InternalStatePoisoned)?;
        if !guard.contains_key(upstream_id) && guard.len() >= MAX_CIRCUIT_UPSTREAMS {
            return Err(IngressError::CircuitOpen);
        }
        let entry = guard.entry(upstream_id.to_owned()).or_insert(CircuitEntry {
            state: CircuitState::Closed,
            failures: 0,
            half_open_deadline_ms: None,
        });
        match entry.state {
            CircuitState::Closed => Ok(CircuitState::Closed),
            CircuitState::Open { open_until_ms } => {
                if now_ms >= open_until_ms {
                    entry.state = CircuitState::HalfOpen;
                    entry.half_open_deadline_ms = Some(now_ms.saturating_add(self.cooldown_ms));
                    Ok(CircuitState::HalfOpen)
                } else {
                    Err(IngressError::CircuitOpen)
                }
            }
            CircuitState::HalfOpen => {
                if entry
                    .half_open_deadline_ms
                    .is_some_and(|deadline| now_ms < deadline)
                {
                    Err(IngressError::CircuitOpen)
                } else {
                    // Abandoned probe lease expired; allow a single replacement probe.
                    entry.half_open_deadline_ms = Some(now_ms.saturating_add(self.cooldown_ms));
                    Ok(CircuitState::HalfOpen)
                }
            }
        }
    }

    /// Record a successful upstream call, closing the circuit.
    ///
    /// # Errors
    /// Returns [`IngressError::InternalStatePoisoned`] if lock is poisoned.
    pub fn record_success(&self, upstream_id: &str) -> Result<(), IngressError> {
        let mut guard = self
            .states
            .lock()
            .map_err(|_| IngressError::InternalStatePoisoned)?;
        if !guard.contains_key(upstream_id) && guard.len() >= MAX_CIRCUIT_UPSTREAMS {
            return Ok(());
        }
        guard.insert(
            upstream_id.to_owned(),
            CircuitEntry {
                state: CircuitState::Closed,
                failures: 0,
                half_open_deadline_ms: None,
            },
        );
        Ok(())
    }

    /// Record an upstream failure, opening the circuit once `failure_threshold` is reached.
    ///
    /// Stale failures observed while already [`CircuitState::Open`] are ignored so they cannot
    /// indefinitely extend the cooldown window.
    ///
    /// # Errors
    /// Returns [`IngressError::InternalStatePoisoned`] if lock is poisoned.
    pub fn record_failure(
        &self,
        upstream_id: &str,
        now_ms: u64,
    ) -> Result<CircuitState, IngressError> {
        let mut guard = self
            .states
            .lock()
            .map_err(|_| IngressError::InternalStatePoisoned)?;
        if !guard.contains_key(upstream_id) && guard.len() >= MAX_CIRCUIT_UPSTREAMS {
            return Err(IngressError::CircuitOpen);
        }
        let entry = guard.entry(upstream_id.to_owned()).or_insert(CircuitEntry {
            state: CircuitState::Closed,
            failures: 0,
            half_open_deadline_ms: None,
        });
        if matches!(entry.state, CircuitState::Open { .. }) {
            return Ok(entry.state);
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= self.failure_threshold || matches!(entry.state, CircuitState::HalfOpen)
        {
            entry.state = CircuitState::Open {
                open_until_ms: now_ms.saturating_add(self.cooldown_ms),
            };
            entry.half_open_deadline_ms = None;
        }
        Ok(entry.state)
    }
}

/// Gate automatic retry attempts strictly to safe/idempotent requests (`G05`).
///
/// Caps effective `max_retries` at `3`.
///
/// # Errors
/// Returns [`IngressError::NonIdempotentRetryDenied`] for non-idempotent requests without
/// an explicit `Idempotency-Key`.
pub fn allow_retry(
    method: HttpMethodKind,
    has_idempotency_key: bool,
    attempt: u8,
    max_retries: u8,
) -> Result<bool, IngressError> {
    if !method.is_retry_safe(has_idempotency_key) {
        return Err(IngressError::NonIdempotentRetryDenied);
    }
    Ok(attempt < max_retries.min(3))
}

/// Validate a caller-supplied `X-Request-Id` (`1..=128` ASCII `[A-Za-z0-9._:-]`).
#[must_use]
pub fn is_valid_request_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

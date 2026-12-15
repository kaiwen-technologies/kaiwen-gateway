//! Process-local, bounded, temporally linearized single-use token replay cache (`GW2.2-A`).
//!
//! ## Trust & Scope Boundary
//! - **Process-local only:** This replay cache protects a single Gateway instance in memory.
//!   It does **not** provide distributed or persistent replay protection across multi-instance
//!   clusters (multi-instance replay requires a shared store in `GW3`+).
//! - **Temporal Linearization (`GW2.2-A R1 P1-A`):** Both [`ReplayCache::check_and_consume_with_clock`]
//!   and [`ReplayCache::prune_expired`] advance a process-local monotonic `high_water_now` inside
//!   the single cache mutex and reject any token with `effective_now > expires_at` under that
//!   same mutex. Because any prune removing an entry with `expires_at = E` permanently advances
//!   `high_water_now > E`, a delayed verifier with a stale timestamp (or a minor backward clock
//!   jump within the process lifetime) can **never** re-consume a pruned expired token.
//! - **Fail-closed capacity:** When full, only strictly expired entries (`effective_now > expires_at`)
//!   are pruned. An unexpired consumed token is **never** evicted to admit a new token; if capacity
//!   remains full after pruning, check-and-consume fails closed.
//! - **No automatic reset:** Once a valid token is consumed, subsequent hook or admission failures
//!   do **not** unconsume it.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use crate::error::TransportError;
use crate::limits::{DEFAULT_MAX_REPLAY_CACHE_ENTRIES, MAX_CONFIGURED_REPLAY_CACHE_ENTRIES};
use crate::tokens::{Clock, MAX_FUTURE_SKEW_SECONDS};

struct ReplayCacheState {
    entries: HashMap<String, f64>,
    high_water_now: f64,
}

/// Bounded, instance-scoped atomic replay cache mapping `token_id -> expires_at` with
/// monotonic high-water temporal linearization.
pub struct ReplayCache {
    max_entries: usize,
    state: Mutex<ReplayCacheState>,
}

impl ReplayCache {
    /// Construct a new bounded replay cache with explicit capacity (`1..=1_000_000`).
    ///
    /// # Errors
    /// Returns [`TransportError::InvalidSecurityConfig`] if `max_entries` is out of range.
    pub fn new(max_entries: usize) -> Result<Self, TransportError> {
        if max_entries == 0 || max_entries > MAX_CONFIGURED_REPLAY_CACHE_ENTRIES {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "max_replay_entries must be between 1 and 1,000,000",
            });
        }
        Ok(Self {
            max_entries,
            state: Mutex::new(ReplayCacheState {
                entries: HashMap::new(),
                high_water_now: f64::NEG_INFINITY,
            }),
        })
    }

    /// Construct a replay cache using Python's default capacity (`10_000`).
    #[must_use]
    pub fn with_default_capacity() -> Self {
        Self {
            max_entries: DEFAULT_MAX_REPLAY_CACHE_ENTRIES,
            state: Mutex::new(ReplayCacheState {
                entries: HashMap::new(),
                high_water_now: f64::NEG_INFINITY,
            }),
        }
    }

    /// Atomically sample `clock` **under the replay cache mutex**, validate temporal bounds
    /// (`effective_now <= expires_at` and `effective_now >= issued_at - 30s`) against the
    /// monotonic `high_water_now`, verify `token_id` has not been consumed, and record it.
    ///
    /// # Errors
    /// - [`TransportError::AuthenticationFailed`] if the token is expired, future-issued, or
    ///   carries non-finite timestamps.
    /// - [`TransportError::TokenReplayed`] if `token_id` was already consumed.
    /// - [`TransportError::ReplayCacheExhausted`] if capacity is full after pruning expired entries.
    /// - [`TransportError::InternalSecurityStatePoisoned`] if the cache lock is poisoned.
    pub fn check_and_consume_with_clock(
        &self,
        token_id: &str,
        issued_at: f64,
        expires_at: f64,
        clock: &dyn Clock,
    ) -> Result<(), TransportError> {
        if token_id.is_empty() || !issued_at.is_finite() || !expires_at.is_finite() {
            return Err(TransportError::AuthenticationFailed {
                reason: "invalid replay token metadata",
            });
        }

        let mut guard =
            self.state
                .lock()
                .map_err(|_| TransportError::InternalSecurityStatePoisoned {
                    reason: "replay cache lock is poisoned",
                })?;

        let raw_now = clock.now_unix_seconds();
        if !raw_now.is_finite() {
            return Err(TransportError::AuthenticationFailed {
                reason: "verifier clock returned non-finite timestamp",
            });
        }

        let effective_now = raw_now.max(guard.high_water_now);
        guard.high_water_now = effective_now;

        if effective_now < issued_at - MAX_FUTURE_SKEW_SECONDS {
            return Err(TransportError::AuthenticationFailed {
                reason: "synthetic token issued in the future beyond clock skew",
            });
        }
        if effective_now > expires_at {
            return Err(TransportError::AuthenticationFailed {
                reason: "synthetic token has expired",
            });
        }

        Self::insert_checked(
            &mut guard,
            self.max_entries,
            token_id,
            expires_at,
            effective_now,
        )
    }

    /// Atomically verify that `token_id` is not expired (against `max(now, high_water_now)`)
    /// and has not been consumed, then record it with `expires_at`.
    ///
    /// Exactly one concurrent caller presenting the same `token_id` can succeed.
    ///
    /// # Errors
    /// - [`TransportError::AuthenticationFailed`] if `effective_now > expires_at` or inputs are invalid.
    /// - [`TransportError::TokenReplayed`] if `token_id` was already consumed.
    /// - [`TransportError::ReplayCacheExhausted`] if capacity is full after pruning expired entries.
    /// - [`TransportError::InternalSecurityStatePoisoned`] if the cache lock is poisoned.
    pub fn check_and_consume(
        &self,
        token_id: &str,
        expires_at: f64,
        now: f64,
    ) -> Result<(), TransportError> {
        if token_id.is_empty() || !expires_at.is_finite() || !now.is_finite() {
            return Err(TransportError::AuthenticationFailed {
                reason: "invalid replay token metadata",
            });
        }

        let mut guard =
            self.state
                .lock()
                .map_err(|_| TransportError::InternalSecurityStatePoisoned {
                    reason: "replay cache lock is poisoned",
                })?;

        let effective_now = now.max(guard.high_water_now);
        guard.high_water_now = effective_now;

        if effective_now > expires_at {
            return Err(TransportError::AuthenticationFailed {
                reason: "synthetic token has expired",
            });
        }

        Self::insert_checked(
            &mut guard,
            self.max_entries,
            token_id,
            expires_at,
            effective_now,
        )
    }

    fn insert_checked(
        guard: &mut ReplayCacheState,
        max_entries: usize,
        token_id: &str,
        expires_at: f64,
        effective_now: f64,
    ) -> Result<(), TransportError> {
        if guard.entries.contains_key(token_id) {
            return Err(TransportError::TokenReplayed);
        }

        if guard.entries.len() >= max_entries {
            // Safe pruning: ONLY remove strictly expired entries (effective_now > exp).
            // Never evict an unexpired consumed token to admit a new token.
            guard.entries.retain(|_, exp| effective_now <= *exp);
            if guard.entries.len() >= max_entries {
                return Err(TransportError::ReplayCacheExhausted);
            }
        }

        guard.entries.insert(token_id.to_owned(), expires_at);
        Ok(())
    }

    /// Explicitly advance the monotonic high-water mark to at least `now`, prune expired entries
    /// (`effective_now > expires_at`), and return the number removed.
    ///
    /// # Errors
    /// Returns [`TransportError::InternalSecurityStatePoisoned`] if the cache lock is poisoned.
    pub fn prune_expired(&self, now: f64) -> Result<usize, TransportError> {
        if !now.is_finite() {
            return Ok(0);
        }
        let mut guard =
            self.state
                .lock()
                .map_err(|_| TransportError::InternalSecurityStatePoisoned {
                    reason: "replay cache lock is poisoned",
                })?;
        let effective_now = now.max(guard.high_water_now);
        guard.high_water_now = effective_now;
        let before = guard.entries.len();
        guard.entries.retain(|_, exp| effective_now <= *exp);
        Ok(before.saturating_sub(guard.entries.len()))
    }

    /// Return current number of retained consumed token entries.
    ///
    /// # Errors
    /// Returns [`TransportError::InternalSecurityStatePoisoned`] if the cache lock is poisoned.
    pub fn len(&self) -> Result<usize, TransportError> {
        let guard =
            self.state
                .lock()
                .map_err(|_| TransportError::InternalSecurityStatePoisoned {
                    reason: "replay cache lock is poisoned",
                })?;
        Ok(guard.entries.len())
    }

    /// Return `true` if no entries are currently stored.
    ///
    /// # Errors
    /// Returns [`TransportError::InternalSecurityStatePoisoned`] if the cache lock is poisoned.
    pub fn is_empty(&self) -> Result<bool, TransportError> {
        Ok(self.len()? == 0)
    }

    /// Configured maximum capacity.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }
}

impl fmt::Debug for ReplayCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Secret-safe: never print token_ids stored in the cache.
        let count = self.state.lock().map(|g| g.entries.len()).ok();
        f.debug_struct("ReplayCache")
            .field("max_entries", &self.max_entries)
            .field("current_entries", &count)
            .finish_non_exhaustive()
    }
}

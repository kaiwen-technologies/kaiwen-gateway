//! Process-local, bounded, atomic single-use token replay cache (`GW2.2-A`).
//!
//! ## Trust & Scope Boundary
//! - **Process-local only:** This replay cache protects a single Gateway instance in memory.
//!   It does **not** provide distributed or persistent replay protection across multi-instance
//!   clusters (multi-instance replay requires a shared store in `GW3`+).
//! - **Fail-closed capacity:** When full, only strictly expired entries (`now > expires_at`) are
//!   pruned. An unexpired consumed token is **never** evicted to admit a new token; if capacity
//!   remains full after pruning, check-and-consume fails closed.
//! - **No automatic reset:** Once a valid token is consumed, subsequent admission or hook
//!   failures do **not** unconsume it.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use crate::error::TransportError;
use crate::limits::{DEFAULT_MAX_REPLAY_CACHE_ENTRIES, MAX_CONFIGURED_REPLAY_CACHE_ENTRIES};

/// Bounded, instance-scoped atomic replay cache mapping `token_id -> expires_at`.
pub struct ReplayCache {
    max_entries: usize,
    entries: Mutex<HashMap<String, f64>>,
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
            entries: Mutex::new(HashMap::new()),
        })
    }

    /// Construct a replay cache using Python's default capacity (`10_000`).
    #[must_use]
    pub fn with_default_capacity() -> Self {
        Self {
            max_entries: DEFAULT_MAX_REPLAY_CACHE_ENTRIES,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Atomically verify that `token_id` has not been consumed and record it with `expires_at`.
    ///
    /// Exactly one concurrent caller presenting the same `token_id` can succeed.
    ///
    /// # Errors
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
            self.entries
                .lock()
                .map_err(|_| TransportError::InternalSecurityStatePoisoned {
                    reason: "replay cache lock is poisoned",
                })?;

        if guard.contains_key(token_id) {
            return Err(TransportError::TokenReplayed);
        }

        if guard.len() >= self.max_entries {
            // Safe pruning: ONLY remove strictly expired entries (now > exp).
            // Never evict an unexpired consumed token to admit a new token.
            guard.retain(|_, exp| now <= *exp);
            if guard.len() >= self.max_entries {
                return Err(TransportError::ReplayCacheExhausted);
            }
        }

        guard.insert(token_id.to_owned(), expires_at);
        Ok(())
    }

    /// Explicitly prune expired entries (`now > expires_at`) and return the number removed.
    ///
    /// # Errors
    /// Returns [`TransportError::InternalSecurityStatePoisoned`] if the cache lock is poisoned.
    pub fn prune_expired(&self, now: f64) -> Result<usize, TransportError> {
        if !now.is_finite() {
            return Ok(0);
        }
        let mut guard =
            self.entries
                .lock()
                .map_err(|_| TransportError::InternalSecurityStatePoisoned {
                    reason: "replay cache lock is poisoned",
                })?;
        let before = guard.len();
        guard.retain(|_, exp| now <= *exp);
        Ok(before.saturating_sub(guard.len()))
    }

    /// Return current number of retained consumed token entries.
    ///
    /// # Errors
    /// Returns [`TransportError::InternalSecurityStatePoisoned`] if the cache lock is poisoned.
    pub fn len(&self) -> Result<usize, TransportError> {
        let guard =
            self.entries
                .lock()
                .map_err(|_| TransportError::InternalSecurityStatePoisoned {
                    reason: "replay cache lock is poisoned",
                })?;
        Ok(guard.len())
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
        let count = self.entries.lock().map(|g| g.len()).ok();
        f.debug_struct("ReplayCache")
            .field("max_entries", &self.max_entries)
            .field("current_entries", &count)
            .finish()
    }
}

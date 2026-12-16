//! Instance-local active-call exclusivity registry (`GW2.2-A`).
//!
//! Enforces exclusive ownership of `(TenantId, CallId)` across concurrent connection attempts:
//! - Atomic collision rejection under a single mutex.
//! - Bounded reservation capacity (fails closed when full).
//! - Exact `(ConnectionId, generation)` binding so stale cleanup can NEVER remove a newer
//!   reservation for the same `(TenantId, CallId)`.
//! - Cross-tenant isolation: identical `call_id` values in distinct tenants are independent.
//! - Conservative retention: active-call ownership is released ONLY when verified termination
//!   or an authorized isolation handoff invokes [`ActiveCallRegistry::release`] — NEVER merely
//!   because a cancellation request was issued.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use kaiwen_core::identity::{CallId, ConnectionId, TenantId};

use crate::error::TransportError;
use crate::limits::{DEFAULT_MAX_ACTIVE_CALL_RESERVATIONS, MAX_CONFIGURED_REPLAY_CACHE_ENTRIES};

/// Process-local monotonic instance identifier tag so reservations issued by one
/// [`ActiveCallRegistry`] can never release reservations owned by a distinct registry instance.
static NEXT_REGISTRY_ID: AtomicU64 = AtomicU64::new(1);

/// Immutable proof of an active `(TenantId, CallId)` ownership reservation bound to an exact
/// issuing [`ActiveCallRegistry`] instance, owner [`ConnectionId`], and monotonic `generation`.
///
/// Intentionally does **not** auto-release on `Drop`: in `GW2.2-B`, active-call ownership MUST
/// remain retained if cleanup fails with `CleanupOutcome::FailedResourceUnresolved` so a new
/// connection cannot hijack an unresolved active call. Callers release ownership explicitly via
/// [`ActiveCallRegistry::release`] only inside verified cleanup or authorized isolation handoff.
#[derive(Clone, PartialEq, Eq)]
pub struct ActiveCallReservation {
    registry_id: u64,
    tenant_id: TenantId,
    call_id: CallId,
    owner_connection_id: ConnectionId,
    generation: u64,
}

impl ActiveCallReservation {
    /// Reserved tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Reserved call identifier.
    #[must_use]
    pub const fn call_id(&self) -> &CallId {
        &self.call_id
    }

    /// Owning connection identifier.
    #[must_use]
    pub const fn owner_connection_id(&self) -> &ConnectionId {
        &self.owner_connection_id
    }

    /// Monotonic generation token preventing stale-cleanup removal of newer reservations.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }
}

impl fmt::Debug for ActiveCallReservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveCallReservation")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

struct ActiveCallState {
    next_generation: u64,
    active: HashMap<(TenantId, CallId), (ConnectionId, u64)>,
}

/// Process-local, bounded active-call exclusivity registry keyed by `(TenantId, CallId)`.
pub struct ActiveCallRegistry {
    registry_id: u64,
    max_reservations: usize,
    state: Mutex<ActiveCallState>,
}

impl ActiveCallRegistry {
    /// Construct a bounded active-call registry (`1..=1_000_000`).
    ///
    /// # Errors
    /// Returns [`TransportError::InvalidSecurityConfig`] if `max_reservations` is out of range.
    pub fn new(max_reservations: usize) -> Result<Self, TransportError> {
        if max_reservations == 0 || max_reservations > MAX_CONFIGURED_REPLAY_CACHE_ENTRIES {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "max_active_call_reservations must be between 1 and 1,000,000",
            });
        }
        Ok(Self {
            registry_id: NEXT_REGISTRY_ID.fetch_add(1, Ordering::Relaxed),
            max_reservations,
            state: Mutex::new(ActiveCallState {
                next_generation: 1,
                active: HashMap::new(),
            }),
        })
    }

    /// Construct a registry with default capacity (`10_000`).
    #[must_use]
    pub fn with_default_capacity() -> Self {
        Self {
            registry_id: NEXT_REGISTRY_ID.fetch_add(1, Ordering::Relaxed),
            max_reservations: DEFAULT_MAX_ACTIVE_CALL_RESERVATIONS,
            state: Mutex::new(ActiveCallState {
                next_generation: 1,
                active: HashMap::new(),
            }),
        }
    }

    /// Configured maximum number of active call reservations retained in this registry.
    #[must_use]
    pub const fn max_reservations(&self) -> usize {
        self.max_reservations
    }

    /// Atomically acquire exclusive ownership of `(tenant_id, call_id)` for `connection_id`.
    ///
    /// # Errors
    /// - [`TransportError::ActiveCallConflict`] if `(tenant_id, call_id)` is already active.
    /// - [`TransportError::ActiveCallCapacityExceeded`] if the registry is at capacity.
    /// - [`TransportError::InternalSecurityStatePoisoned`] if the internal lock is poisoned.
    pub fn acquire(
        &self,
        tenant_id: TenantId,
        call_id: CallId,
        connection_id: ConnectionId,
    ) -> Result<ActiveCallReservation, TransportError> {
        let mut guard =
            self.state
                .lock()
                .map_err(|_| TransportError::InternalSecurityStatePoisoned {
                    reason: "active-call registry lock is poisoned",
                })?;

        let key = (tenant_id.clone(), call_id.clone());
        if guard.active.contains_key(&key) {
            return Err(TransportError::ActiveCallConflict);
        }
        if guard.active.len() >= self.max_reservations {
            return Err(TransportError::ActiveCallCapacityExceeded);
        }

        let generation = guard.next_generation;
        guard.next_generation = guard.next_generation.checked_add(1).ok_or(
            TransportError::InternalSecurityStatePoisoned {
                reason: "active-call generation counter exhausted",
            },
        )?;
        guard
            .active
            .insert(key, (connection_id.clone(), generation));

        Ok(ActiveCallReservation {
            registry_id: self.registry_id,
            tenant_id,
            call_id,
            owner_connection_id: connection_id,
            generation,
        })
    }

    /// Release an active-call reservation ONLY if `registry_id`, `owner_connection_id`, and
    /// `generation` all match this registry's currently registered reservation.
    ///
    /// Returns `Ok(true)` if the exact matching reservation was removed, or `Ok(false)` if the
    /// reservation belongs to a foreign registry, was already released, or was superseded by a
    /// newer generation (stale cleanup).
    ///
    /// # Errors
    /// Returns [`TransportError::InternalSecurityStatePoisoned`] if the internal lock is poisoned.
    pub fn release(&self, reservation: &ActiveCallReservation) -> Result<bool, TransportError> {
        if reservation.registry_id != self.registry_id {
            return Ok(false);
        }
        let mut guard =
            self.state
                .lock()
                .map_err(|_| TransportError::InternalSecurityStatePoisoned {
                    reason: "active-call registry lock is poisoned",
                })?;

        let key = (reservation.tenant_id.clone(), reservation.call_id.clone());
        let matches_exact = guard.active.get(&key).is_some_and(|(owner, gen_num)| {
            *owner == reservation.owner_connection_id && *gen_num == reservation.generation
        });
        if matches_exact {
            guard.active.remove(&key);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Current number of active call reservations.
    ///
    /// # Errors
    /// Returns [`TransportError::InternalSecurityStatePoisoned`] if the internal lock is poisoned.
    pub fn len(&self) -> Result<usize, TransportError> {
        let guard =
            self.state
                .lock()
                .map_err(|_| TransportError::InternalSecurityStatePoisoned {
                    reason: "active-call registry lock is poisoned",
                })?;
        Ok(guard.active.len())
    }

    /// Return `true` if no active call reservations are currently held.
    ///
    /// # Errors
    /// Returns [`TransportError::InternalSecurityStatePoisoned`] if the internal lock is poisoned.
    pub fn is_empty(&self) -> Result<bool, TransportError> {
        Ok(self.len()? == 0)
    }
}

impl fmt::Debug for ActiveCallRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.state.lock().map(|g| g.active.len()).ok();
        f.debug_struct("ActiveCallRegistry")
            .field("registry_id", &self.registry_id)
            .field("max_reservations", &self.max_reservations)
            .field("active_count", &count)
            .finish()
    }
}

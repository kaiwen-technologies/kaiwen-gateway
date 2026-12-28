//! Framework-independent, process-local connection admission control and capacity leases (`GW1.3-A`).
//!
//! Mirrors Python `kaiwen_gateway.core.admission` with pure `std` primitives (`Arc`, `Mutex`,
//! `AtomicBool`, `HashMap`) and zero external runtime dependencies (`D10` Option 1).
//!
//! # Invariants
//! - **Instance-scoped:** Zero process-global or static mutable registries.
//! - **Shared capacity pool:** Both call-scoped (`VerifiedConnectionContext`) and non-call
//!   principal (`VerifiedPrincipalContext`) connections share the same global and per-tenant
//!   ceilings.
//! - **Atomic check-and-reserve order (Python parity):**
//!   1. Duplicate active `connection_id` -> [`CoreError::DuplicateConnectionAdmission`]
//!   2. Global capacity ceiling -> [`CoreError::GlobalCapacityExceeded`]
//!   3. Per-tenant capacity ceiling -> [`CoreError::TenantCapacityExceeded`]
//!   4. Atomic reservation with monotonic generation token.
//! - **Stale-lease isolation:** Every lease carries a monotonic generation token so a stale lease
//!   cannot release a newly admitted connection that reuses the same `connection_id`.
//! - **No cross-controller authority:** A lease issued by controller A cannot be released through
//!   controller B ([`CoreError::InvalidLease`]).
//! - **Bounded memory:** Tenant count entries are pruned when their active count reaches zero.
//! - **Fail-closed poison handling:** If the internal mutex is poisoned by a panic, the controller
//!   never silently resets accounting state; all fallible operations fail closed with
//!   [`CoreError::AdmissionStatePoisoned`].
//! - **Secret-safe diagnostics:** `Debug` and error formatting omit raw `connection_id`,
//!   `tenant_id`, `call_id`, and `principal_id` values.
//!
//! # GW1.3-B Ownership Caveat (RAII `Drop`)
//! In `GW1.3-A`, no supervised worker tasks or external resources exist yet, so [`AdmissionLease`]
//! and [`PrincipalAdmissionLease`] release their capacity reservation in `Drop` as an RAII safety
//! net if not explicitly released first. When `GW1.3-B` introduces supervised worker lifetimes,
//! this ownership model MUST be reconsidered: an active worker must never lose its capacity
//! reservation merely because a supervisor handle was dropped before worker termination was
//! verified.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::config::{
    CoreConfig, DEFAULT_MAX_CONCURRENT_CONNECTIONS, DEFAULT_MAX_CONNECTIONS_PER_TENANT,
    MAX_CONFIGURED_CONNECTIONS,
};
use crate::error::CoreError;
use crate::identity::{
    CallId, ConnectionId, PrincipalId, ProviderId, TenantId, VerifiedConnectionContext,
    VerifiedPrincipalContext,
};

static NEXT_CONTROLLER_ID: AtomicU64 = AtomicU64::new(1);

/// Monotonic generation token distinguishing distinct reservations for the same `ConnectionId`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct LeaseToken(u64);

/// Opaque monotonic reservation identity bound to a single issuing controller instance and
/// admitted lease generation (`P2`).
///
/// Used to bind [`crate::supervisor::ExternalIsolationDecision`] approvals to one exact lease
/// reservation so stale or cross-controller approvals cannot authorize a different reservation
/// reusing the same `ConnectionId`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LeaseReservationId {
    controller_id: u64,
    token: u64,
}

impl LeaseReservationId {
    const fn new(controller_id: u64, token: LeaseToken) -> Self {
        Self {
            controller_id,
            token: token.0,
        }
    }

    pub(crate) const fn token_raw(self) -> u64 {
        self.token
    }

    pub(crate) const fn controller_id(self) -> u64 {
        self.controller_id
    }
}

impl fmt::Debug for LeaseReservationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseReservationId")
            .field("controller_id", &self.controller_id)
            .field("token", &self.token)
            .finish()
    }
}

struct ActiveLeaseRecord {
    token: LeaseToken,
    tenant_id: TenantId,
    /// When `true`, RAII `Drop` MUST NOT release this slot because a supervisor dropped while
    /// unresolved worker or cleanup obligations remained.
    quarantined: bool,
}

struct AdmissionState {
    active_leases: HashMap<ConnectionId, ActiveLeaseRecord>,
    tenant_counts: HashMap<TenantId, usize>,
    next_token: u64,
}

impl AdmissionState {
    fn new() -> Self {
        Self {
            active_leases: HashMap::new(),
            tenant_counts: HashMap::new(),
            next_token: 1,
        }
    }
}

struct AdmissionInner {
    controller_id: u64,
    max_concurrent_connections: usize,
    max_connections_per_tenant: usize,
    state: Mutex<AdmissionState>,
}

impl AdmissionInner {
    fn try_acquire(
        &self,
        connection_id: &ConnectionId,
        tenant_id: &TenantId,
    ) -> Result<LeaseToken, CoreError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::AdmissionStatePoisoned)?;

        // 1. Duplicate connection_id check (must precede global and tenant checks).
        if guard.active_leases.contains_key(connection_id) {
            return Err(CoreError::DuplicateConnectionAdmission);
        }

        // 2. Global capacity ceiling check.
        let current_global = guard.active_leases.len();
        if current_global >= self.max_concurrent_connections {
            return Err(CoreError::GlobalCapacityExceeded {
                limit: self.max_concurrent_connections,
                current: current_global,
            });
        }

        // 3. Per-tenant capacity ceiling check.
        let current_tenant = guard.tenant_counts.get(tenant_id).copied().unwrap_or(0);
        if current_tenant >= self.max_connections_per_tenant {
            return Err(CoreError::TenantCapacityExceeded {
                limit: self.max_connections_per_tenant,
                current: current_tenant,
            });
        }

        // 4. Atomic reservation with monotonic generation token.
        let token = LeaseToken(guard.next_token);
        guard.next_token = guard
            .next_token
            .checked_add(1)
            .ok_or(CoreError::InvalidLease {
                reason: "admission lease generation counter exhausted",
            })?;

        guard.active_leases.insert(
            connection_id.clone(),
            ActiveLeaseRecord {
                token,
                tenant_id: tenant_id.clone(),
                quarantined: false,
            },
        );
        guard
            .tenant_counts
            .insert(tenant_id.clone(), current_tenant + 1);

        Ok(token)
    }

    fn release_by_token(
        &self,
        connection_id: &ConnectionId,
        token: LeaseToken,
        released_flag: &AtomicBool,
    ) -> Result<bool, CoreError> {
        // Acquire the controller lock before flipping `released_flag` so a poisoned lock
        // fails closed without falsely marking the lease as released.
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::AdmissionStatePoisoned)?;

        if released_flag.load(Ordering::Acquire) {
            return Ok(false);
        }

        let matches_active = guard
            .active_leases
            .get(connection_id)
            .is_some_and(|record| record.token == token);

        if !matches_active {
            released_flag.store(true, Ordering::Release);
            return Ok(false);
        }

        if let Some(removed) = guard.active_leases.remove(connection_id) {
            let current_tenant = guard
                .tenant_counts
                .get(&removed.tenant_id)
                .copied()
                .unwrap_or(0);
            if current_tenant <= 1 {
                guard.tenant_counts.remove(&removed.tenant_id);
            } else {
                guard
                    .tenant_counts
                    .insert(removed.tenant_id, current_tenant - 1);
            }
        }

        released_flag.store(true, Ordering::Release);
        Ok(true)
    }

    fn release_on_drop(
        &self,
        connection_id: &ConnectionId,
        token: LeaseToken,
        released_flag: &AtomicBool,
    ) {
        if released_flag.load(Ordering::Acquire) {
            return;
        }
        // Never panic inside Drop and never reset a poisoned mutex.
        if let Ok(mut guard) = self.state.lock() {
            if released_flag.load(Ordering::Acquire) {
                return;
            }
            let record_state = guard
                .active_leases
                .get(connection_id)
                .filter(|record| record.token == token)
                .map(|record| record.quarantined);
            match record_state {
                // P1-A: Unresolved quarantined leases MUST remain retained on Drop!
                Some(true) => return,
                Some(false) => {
                    if let Some(removed) = guard.active_leases.remove(connection_id) {
                        let current_tenant = guard
                            .tenant_counts
                            .get(&removed.tenant_id)
                            .copied()
                            .unwrap_or(0);
                        if current_tenant <= 1 {
                            guard.tenant_counts.remove(&removed.tenant_id);
                        } else {
                            guard
                                .tenant_counts
                                .insert(removed.tenant_id, current_tenant - 1);
                        }
                    }
                }
                None => {}
            }
            released_flag.store(true, Ordering::Release);
        }
    }

    fn quarantine_by_token(&self, connection_id: &ConnectionId, token: LeaseToken) {
        if let Ok(mut guard) = self.state.lock() {
            if let Some(record) = guard.active_leases.get_mut(connection_id) {
                if record.token == token {
                    record.quarantined = true;
                }
            }
        }
    }

    fn release_quarantined_by_token(
        &self,
        connection_id: &ConnectionId,
        expected_token: u64,
    ) -> Result<bool, CoreError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::AdmissionStatePoisoned)?;
        let matches_quarantined = guard
            .active_leases
            .get(connection_id)
            .is_some_and(|record| record.quarantined && record.token.0 == expected_token);
        if !matches_quarantined {
            return Ok(false);
        }
        if let Some(removed) = guard.active_leases.remove(connection_id) {
            let current_tenant = guard
                .tenant_counts
                .get(&removed.tenant_id)
                .copied()
                .unwrap_or(0);
            if current_tenant <= 1 {
                guard.tenant_counts.remove(&removed.tenant_id);
            } else {
                guard
                    .tenant_counts
                    .insert(removed.tenant_id, current_tenant - 1);
            }
        }
        Ok(true)
    }

    fn is_token_active(
        &self,
        connection_id: &ConnectionId,
        token: LeaseToken,
    ) -> Result<bool, CoreError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::AdmissionStatePoisoned)?;
        Ok(guard
            .active_leases
            .get(connection_id)
            .is_some_and(|record| record.token == token))
    }
}

/// Immutable snapshot of an [`AdmissionController`]'s process-local capacity state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionSnapshot {
    /// Currently active admitted connections (call + principal combined).
    pub active_connections: usize,
    /// Remaining global capacity (`max_concurrent_connections.saturating_sub(active_connections)`).
    pub available_capacity: usize,
    /// Configured global concurrent connection ceiling.
    pub max_concurrent_connections: usize,
    /// Configured per-tenant concurrent connection ceiling.
    pub max_connections_per_tenant: usize,
    /// Number of distinct tenants with at least one active connection.
    pub active_tenants: usize,
}

/// Active capacity reservation for a verified call-scoped connection (`VerifiedConnectionContext`).
///
/// Intentionally does **not** implement `Clone` to preserve single lease ownership.
///
/// # GW1.3-B Caveat
/// Dropping this lease releases its reservation immediately when no worker supervision exists
/// (`GW1.3-A`). In `GW1.3-B`, active workers must retain their capacity reservation until worker
/// termination is verified rather than releasing capacity merely because a handle was dropped.
pub struct AdmissionLease {
    inner: Arc<AdmissionInner>,
    context: VerifiedConnectionContext,
    token: LeaseToken,
    released: AtomicBool,
}

impl AdmissionLease {
    /// Return the canonical connection identifier bound to this lease.
    #[must_use]
    pub fn connection_id(&self) -> &ConnectionId {
        self.context.connection_id()
    }

    /// Return the canonical tenant identifier bound to this lease.
    #[must_use]
    pub fn tenant_id(&self) -> &TenantId {
        self.context.tenant_id()
    }

    /// Return the canonical provider identifier bound to this lease.
    #[must_use]
    pub fn provider_id(&self) -> &ProviderId {
        self.context.provider_id()
    }

    /// Return the canonical call identifier bound to this lease.
    #[must_use]
    pub fn call_id(&self) -> &CallId {
        self.context.call_id()
    }

    /// Return the verified connection context bound to this lease.
    #[must_use]
    pub fn context(&self) -> &VerifiedConnectionContext {
        &self.context
    }

    /// Return `true` if this lease has not yet been released.
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.released.load(Ordering::Acquire)
    }

    /// Explicitly release this capacity reservation.
    ///
    /// Exactly-once and idempotent: returns `Ok(true)` on the first release and `Ok(false)` on
    /// all subsequent calls.
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if the issuing controller's lock is poisoned.
    pub fn release(&self) -> Result<bool, CoreError> {
        self.inner
            .release_by_token(self.context.connection_id(), self.token, &self.released)
    }

    /// Mark this lease as quarantined so `Drop` will NOT release its capacity slot while
    /// unresolved obligations remain (`P1-A`).
    pub(crate) fn quarantine_unresolved(&self) {
        self.inner
            .quarantine_by_token(self.context.connection_id(), self.token);
    }

    /// Verify against the issuing controller (`L2`) that this lease's exact generation token is
    /// still active (`P1-D`), not merely checking the local `AtomicBool`.
    pub(crate) fn verify_active_in_controller(&self) -> Result<bool, CoreError> {
        if !self.is_active() {
            return Ok(false);
        }
        self.inner
            .is_token_active(self.context.connection_id(), self.token)
    }

    /// Return the opaque monotonic reservation identity for this lease generation (`P2`).
    #[must_use]
    pub fn reservation_id(&self) -> LeaseReservationId {
        LeaseReservationId::new(self.inner.controller_id, self.token)
    }
}

impl Drop for AdmissionLease {
    fn drop(&mut self) {
        self.inner
            .release_on_drop(self.context.connection_id(), self.token, &self.released);
    }
}

impl fmt::Debug for AdmissionLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = if self.is_active() {
            "active"
        } else {
            "released"
        };
        f.debug_struct("AdmissionLease")
            .field("status", &status)
            .finish()
    }
}

/// Active capacity reservation for a verified non-call principal connection
/// (`VerifiedPrincipalContext`).
///
/// Intentionally does **not** implement `Clone` to preserve single lease ownership.
///
/// # GW1.3-B Caveat
/// Dropping this lease releases its reservation immediately when no worker supervision exists
/// (`GW1.3-A`). In `GW1.3-B`, active workers must retain their capacity reservation until worker
/// termination is verified.
pub struct PrincipalAdmissionLease {
    inner: Arc<AdmissionInner>,
    context: VerifiedPrincipalContext,
    token: LeaseToken,
    released: AtomicBool,
}

impl PrincipalAdmissionLease {
    /// Return the canonical connection identifier bound to this lease.
    #[must_use]
    pub fn connection_id(&self) -> &ConnectionId {
        self.context.connection_id()
    }

    /// Return the canonical tenant identifier bound to this lease.
    #[must_use]
    pub fn tenant_id(&self) -> &TenantId {
        self.context.tenant_id()
    }

    /// Return the canonical provider identifier bound to this lease.
    #[must_use]
    pub fn provider_id(&self) -> &ProviderId {
        self.context.provider_id()
    }

    /// Return the canonical principal identifier bound to this lease.
    #[must_use]
    pub fn principal_id(&self) -> &PrincipalId {
        self.context.principal_id()
    }

    /// Return the verified principal context bound to this lease.
    #[must_use]
    pub fn context(&self) -> &VerifiedPrincipalContext {
        &self.context
    }

    /// Return `true` if this lease has not yet been released.
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.released.load(Ordering::Acquire)
    }

    /// Explicitly release this capacity reservation (exactly-once and idempotent).
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if the issuing controller's lock is poisoned.
    pub fn release(&self) -> Result<bool, CoreError> {
        self.inner
            .release_by_token(self.context.connection_id(), self.token, &self.released)
    }

    /// Mark this principal lease as quarantined so `Drop` will NOT release its capacity slot
    /// while unresolved obligations remain (`P1-A`).
    pub(crate) fn quarantine_unresolved(&self) {
        self.inner
            .quarantine_by_token(self.context.connection_id(), self.token);
    }

    /// Verify against the issuing controller (`L2`) that this principal lease's exact generation
    /// token is still active (`P1-D`).
    pub(crate) fn verify_active_in_controller(&self) -> Result<bool, CoreError> {
        if !self.is_active() {
            return Ok(false);
        }
        self.inner
            .is_token_active(self.context.connection_id(), self.token)
    }

    /// Return the opaque monotonic reservation identity for this lease generation (`P2`).
    #[must_use]
    pub fn reservation_id(&self) -> LeaseReservationId {
        LeaseReservationId::new(self.inner.controller_id, self.token)
    }
}

impl Drop for PrincipalAdmissionLease {
    fn drop(&mut self) {
        self.inner
            .release_on_drop(self.context.connection_id(), self.token, &self.released);
    }
}

impl fmt::Debug for PrincipalAdmissionLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = if self.is_active() {
            "active"
        } else {
            "released"
        };
        f.debug_struct("PrincipalAdmissionLease")
            .field("status", &status)
            .finish()
    }
}

#[cfg(feature = "experimental-ffi-admission")]
/// Opaque capacity lease handle strictly for the isolated experimental FFI admission pilot.
///
/// # Security Authority Invariant
/// This type intentionally does **not** hold, construct, or expose
/// [`VerifiedConnectionContext`] or [`VerifiedPrincipalContext`], ensuring that
/// enabling `experimental-ffi-admission` (including under Cargo workspace feature
/// unification) can never forge verified identity authority.
#[doc(hidden)]
pub struct FfiPilotLease {
    inner: Arc<AdmissionInner>,
    connection_id: ConnectionId,
    token: LeaseToken,
    released: AtomicBool,
}

#[cfg(feature = "experimental-ffi-admission")]
impl FfiPilotLease {
    /// Return the monotonic reservation identity bound to the issuing controller and lease token.
    #[must_use]
    pub fn reservation_id(&self) -> LeaseReservationId {
        LeaseReservationId::new(self.inner.controller_id, self.token)
    }

    /// Return the raw monotonic per-controller lease token.
    #[must_use]
    pub fn token_raw(&self) -> u64 {
        self.token.0
    }

    /// Return whether this lease reservation is currently active in the issuing controller.
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if the controller mutex is poisoned.
    pub fn is_active(&self) -> Result<bool, CoreError> {
        if self.released.load(Ordering::Acquire) {
            return Ok(false);
        }
        self.inner.is_token_active(&self.connection_id, self.token)
    }

    /// Explicitly release this pilot lease once (idempotent).
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if the controller mutex is poisoned.
    pub fn release(&self) -> Result<bool, CoreError> {
        self.inner
            .release_by_token(&self.connection_id, self.token, &self.released)
    }

    /// Mark this pilot lease as quarantined so `Drop` will NOT release its capacity slot while
    /// unresolved obligations remain (`P1-A`).
    #[cfg(feature = "experimental-ffi-supervisor")]
    pub(crate) fn quarantine_unresolved(&self) {
        self.inner
            .quarantine_by_token(&self.connection_id, self.token);
    }

    /// Verify against the issuing controller (`L2`) that this pilot lease's exact generation token
    /// is still active (`P1-D`).
    #[cfg(feature = "experimental-ffi-supervisor")]
    pub(crate) fn verify_active_in_controller(&self) -> Result<bool, CoreError> {
        self.is_active()
    }

    /// Return the canonical connection identifier bound to this pilot lease (crate-internal only).
    #[cfg(feature = "experimental-ffi-supervisor")]
    pub(crate) fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }
}

#[cfg(feature = "experimental-ffi-admission")]
impl Drop for FfiPilotLease {
    fn drop(&mut self) {
        self.inner
            .release_on_drop(&self.connection_id, self.token, &self.released);
    }
}

#[cfg(feature = "experimental-ffi-admission")]
impl fmt::Debug for FfiPilotLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPilotLease")
            .field("released", &self.released.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

/// Process-local, tenant-scoped, thread-safe connection admission controller (`GW1.3-A`).
///
/// Shares a single capacity pool across call-scoped (`VerifiedConnectionContext`) and
/// principal-scoped (`VerifiedPrincipalContext`) connections with zero global state.
pub struct AdmissionController {
    inner: Arc<AdmissionInner>,
}

impl AdmissionController {
    /// Create an `AdmissionController` from a validated [`CoreConfig`].
    #[must_use]
    pub fn from_config(config: &CoreConfig) -> Self {
        Self {
            inner: Arc::new(AdmissionInner {
                controller_id: NEXT_CONTROLLER_ID.fetch_add(1, Ordering::Relaxed),
                max_concurrent_connections: config.max_concurrent_connections() as usize,
                max_connections_per_tenant: config.max_connections_per_tenant() as usize,
                state: Mutex::new(AdmissionState::new()),
            }),
        }
    }

    /// Create an `AdmissionController` with explicit validated global and per-tenant limits.
    ///
    /// # Errors
    /// Returns [`CoreError::Configuration`] if either limit is zero, exceeds
    /// [`MAX_CONFIGURED_CONNECTIONS`], or if `max_connections_per_tenant > max_concurrent_connections`.
    pub fn with_limits(
        max_concurrent_connections: usize,
        max_connections_per_tenant: usize,
    ) -> Result<Self, CoreError> {
        let max_allowed = MAX_CONFIGURED_CONNECTIONS as usize;
        if max_concurrent_connections == 0 || max_concurrent_connections > max_allowed {
            return Err(CoreError::config_field(
                "max_concurrent_connections",
                format!("must be between 1 and {MAX_CONFIGURED_CONNECTIONS}"),
            ));
        }
        if max_connections_per_tenant == 0 || max_connections_per_tenant > max_allowed {
            return Err(CoreError::config_field(
                "max_connections_per_tenant",
                format!("must be between 1 and {MAX_CONFIGURED_CONNECTIONS}"),
            ));
        }
        if max_connections_per_tenant > max_concurrent_connections {
            return Err(CoreError::config_field(
                "max_connections_per_tenant",
                "cannot exceed max_concurrent_connections",
            ));
        }
        Ok(Self {
            inner: Arc::new(AdmissionInner {
                controller_id: NEXT_CONTROLLER_ID.fetch_add(1, Ordering::Relaxed),
                max_concurrent_connections,
                max_connections_per_tenant,
                state: Mutex::new(AdmissionState::new()),
            }),
        })
    }

    /// Return the configured global concurrent connection ceiling.
    #[must_use]
    pub fn max_concurrent_connections(&self) -> usize {
        self.inner.max_concurrent_connections
    }

    /// Return the configured per-tenant concurrent connection ceiling.
    #[must_use]
    pub fn max_connections_per_tenant(&self) -> usize {
        self.inner.max_connections_per_tenant
    }

    /// Atomically admit a verified call-scoped connection or return a typed secret-safe error.
    ///
    /// # Errors
    /// Returns [`CoreError::DuplicateConnectionAdmission`], [`CoreError::GlobalCapacityExceeded`],
    /// [`CoreError::TenantCapacityExceeded`], [`CoreError::InvalidLease`], or
    /// [`CoreError::AdmissionStatePoisoned`].
    pub fn acquire(&self, context: VerifiedConnectionContext) -> Result<AdmissionLease, CoreError> {
        let token = self
            .inner
            .try_acquire(context.connection_id(), context.tenant_id())?;
        Ok(AdmissionLease {
            inner: Arc::clone(&self.inner),
            context,
            token,
            released: AtomicBool::new(false),
        })
    }

    /// Atomically admit a verified non-call principal connection using the shared capacity pool.
    ///
    /// # Errors
    /// Returns [`CoreError::DuplicateConnectionAdmission`], [`CoreError::GlobalCapacityExceeded`],
    /// [`CoreError::TenantCapacityExceeded`], [`CoreError::InvalidLease`], or
    /// [`CoreError::AdmissionStatePoisoned`].
    pub fn acquire_principal(
        &self,
        context: VerifiedPrincipalContext,
    ) -> Result<PrincipalAdmissionLease, CoreError> {
        let token = self
            .inner
            .try_acquire(context.connection_id(), context.tenant_id())?;
        Ok(PrincipalAdmissionLease {
            inner: Arc::clone(&self.inner),
            context,
            token,
            released: AtomicBool::new(false),
        })
    }

    /// Explicitly release a call lease through this controller, rejecting leases issued by any
    /// other `AdmissionController` instance.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidLease`] if the lease belongs to a different controller, or
    /// [`CoreError::AdmissionStatePoisoned`] if the controller lock is poisoned.
    pub fn release_lease(&self, lease: &AdmissionLease) -> Result<bool, CoreError> {
        if !Arc::ptr_eq(&self.inner, &lease.inner) {
            return Err(CoreError::InvalidLease {
                reason: "cannot release a lease issued by a different AdmissionController",
            });
        }
        lease.release()
    }

    /// Explicitly release a principal lease through this controller, rejecting leases issued by
    /// any other `AdmissionController` instance.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidLease`] if the lease belongs to a different controller, or
    /// [`CoreError::AdmissionStatePoisoned`] if the controller lock is poisoned.
    pub fn release_principal_lease(
        &self,
        lease: &PrincipalAdmissionLease,
    ) -> Result<bool, CoreError> {
        if !Arc::ptr_eq(&self.inner, &lease.inner) {
            return Err(CoreError::InvalidLease {
                reason: "cannot release a lease issued by a different AdmissionController",
            });
        }
        lease.release()
    }

    /// Narrowly scoped experimental FFI admission acquisition returning an opaque [`FfiPilotLease`]
    /// without constructing or exposing [`VerifiedConnectionContext`].
    ///
    /// # Errors
    /// Returns [`CoreError::DuplicateConnectionAdmission`], [`CoreError::GlobalCapacityExceeded`],
    /// [`CoreError::TenantCapacityExceeded`], [`CoreError::InvalidLease`], or
    /// [`CoreError::AdmissionStatePoisoned`].
    #[cfg(feature = "experimental-ffi-admission")]
    #[doc(hidden)]
    pub fn acquire_for_ffi_pilot(
        &self,
        connection_id: ConnectionId,
        tenant_id: &TenantId,
    ) -> Result<FfiPilotLease, CoreError> {
        let token = self.inner.try_acquire(&connection_id, tenant_id)?;
        Ok(FfiPilotLease {
            inner: Arc::clone(&self.inner),
            connection_id,
            token,
            released: AtomicBool::new(false),
        })
    }

    /// Explicitly release an [`FfiPilotLease`] through its issuing controller.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidLease`] if the lease belongs to a different controller, or
    /// [`CoreError::AdmissionStatePoisoned`] if the controller lock is poisoned.
    #[cfg(feature = "experimental-ffi-admission")]
    #[doc(hidden)]
    pub fn release_ffi_pilot_lease(&self, lease: &FfiPilotLease) -> Result<bool, CoreError> {
        if !Arc::ptr_eq(&self.inner, &lease.inner) {
            return Err(CoreError::InvalidLease {
                reason: "cannot release a lease issued by a different AdmissionController",
            });
        }
        lease.release()
    }

    /// Check whether an [`FfiPilotLease`] is currently active in this controller.
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if the controller lock is poisoned.
    #[cfg(feature = "experimental-ffi-admission")]
    #[doc(hidden)]
    pub fn is_active_ffi_pilot_lease(&self, lease: &FfiPilotLease) -> Result<bool, CoreError> {
        if !Arc::ptr_eq(&self.inner, &lease.inner) {
            return Ok(false);
        }
        lease.is_active()
    }

    /// Return an immutable snapshot of current capacity accounting.
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if the controller lock is poisoned.
    pub fn snapshot(&self) -> Result<AdmissionSnapshot, CoreError> {
        let guard = self
            .inner
            .state
            .lock()
            .map_err(|_| CoreError::AdmissionStatePoisoned)?;
        let active_connections = guard.active_leases.len();
        Ok(AdmissionSnapshot {
            active_connections,
            available_capacity: self
                .inner
                .max_concurrent_connections
                .saturating_sub(active_connections),
            max_concurrent_connections: self.inner.max_concurrent_connections,
            max_connections_per_tenant: self.inner.max_connections_per_tenant,
            active_tenants: guard.tenant_counts.len(),
        })
    }

    /// Return both [`AdmissionSnapshot`] and quarantined connection count under a single `L2`
    /// mutex acquisition (eliminates redundant lock acquisition and torn reads).
    pub(crate) fn snapshot_with_quarantined(
        &self,
    ) -> Result<(AdmissionSnapshot, usize), CoreError> {
        let guard = self
            .inner
            .state
            .lock()
            .map_err(|_| CoreError::AdmissionStatePoisoned)?;
        let active_connections = guard.active_leases.len();
        let quarantined = guard
            .active_leases
            .values()
            .filter(|entry| entry.quarantined)
            .count();
        let snapshot = AdmissionSnapshot {
            active_connections,
            available_capacity: self
                .inner
                .max_concurrent_connections
                .saturating_sub(active_connections),
            max_concurrent_connections: self.inner.max_concurrent_connections,
            max_connections_per_tenant: self.inner.max_connections_per_tenant,
            active_tenants: guard.tenant_counts.len(),
        };
        Ok((snapshot, quarantined))
    }

    /// Return the active connection count for a specific canonical `TenantId`.
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if the controller lock is poisoned.
    pub fn active_connections_for_tenant(&self, tenant_id: &TenantId) -> Result<usize, CoreError> {
        let guard = self
            .inner
            .state
            .lock()
            .map_err(|_| CoreError::AdmissionStatePoisoned)?;
        Ok(guard.tenant_counts.get(tenant_id).copied().unwrap_or(0))
    }

    /// Return `true` if `connection_id` currently holds an active lease in this controller.
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if the controller lock is poisoned.
    pub fn has_active_connection(&self, connection_id: &ConnectionId) -> Result<bool, CoreError> {
        let guard = self
            .inner
            .state
            .lock()
            .map_err(|_| CoreError::AdmissionStatePoisoned)?;
        Ok(guard.active_leases.contains_key(connection_id))
    }

    /// Return the number of active leases quarantined in this controller instance due to
    /// unresolved worker or cleanup obligations (`P1-A` observability).
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if the controller lock is poisoned.
    pub fn quarantined_connections(&self) -> Result<usize, CoreError> {
        let guard = self
            .inner
            .state
            .lock()
            .map_err(|_| CoreError::AdmissionStatePoisoned)?;
        Ok(guard
            .active_leases
            .values()
            .filter(|record| record.quarantined)
            .count())
    }

    /// Return `true` if `connection_id` is currently quarantined in this controller instance.
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if the controller lock is poisoned.
    pub fn is_quarantined_connection(
        &self,
        connection_id: &ConnectionId,
    ) -> Result<bool, CoreError> {
        let guard = self
            .inner
            .state
            .lock()
            .map_err(|_| CoreError::AdmissionStatePoisoned)?;
        Ok(guard
            .active_leases
            .get(connection_id)
            .is_some_and(|record| record.quarantined))
    }

    pub(crate) fn quarantined_entry(
        &self,
        connection_id: &ConnectionId,
    ) -> Result<Option<(LeaseReservationId, TenantId)>, CoreError> {
        let guard = self
            .inner
            .state
            .lock()
            .map_err(|_| CoreError::AdmissionStatePoisoned)?;
        Ok(guard
            .active_leases
            .get(connection_id)
            .filter(|record| record.quarantined)
            .map(|record| {
                (
                    LeaseReservationId::new(self.inner.controller_id, record.token),
                    record.tenant_id.clone(),
                )
            }))
    }

    pub(crate) fn release_quarantined_connection_by_token(
        &self,
        connection_id: &ConnectionId,
        expected_reservation: LeaseReservationId,
    ) -> Result<bool, CoreError> {
        if expected_reservation.controller_id() != self.inner.controller_id {
            return Ok(false);
        }
        self.inner
            .release_quarantined_by_token(connection_id, expected_reservation.token_raw())
    }

    #[cfg(test)]
    pub(crate) fn poison_lock_for_test(&self) {
        let inner = Arc::clone(&self.inner);
        let handle = std::thread::spawn(move || {
            let _guard = inner.state.lock().expect("unpoisoned");
            panic!("intentional test panic to poison AdmissionController lock");
        });
        let _ = handle.join();
    }

    /// Return `true` if `lease` was issued by this controller and still matches the active
    /// generation token for its `connection_id`.
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if the controller lock is poisoned.
    pub fn is_active_lease(&self, lease: &AdmissionLease) -> Result<bool, CoreError> {
        if !Arc::ptr_eq(&self.inner, &lease.inner) || !lease.is_active() {
            return Ok(false);
        }
        self.inner
            .is_token_active(lease.connection_id(), lease.token)
    }

    /// Return `true` if `lease` was issued by this controller and still matches the active
    /// generation token for its `connection_id`.
    ///
    /// # Errors
    /// Returns [`CoreError::AdmissionStatePoisoned`] if the controller lock is poisoned.
    pub fn is_active_principal_lease(
        &self,
        lease: &PrincipalAdmissionLease,
    ) -> Result<bool, CoreError> {
        if !Arc::ptr_eq(&self.inner, &lease.inner) || !lease.is_active() {
            return Ok(false);
        }
        self.inner
            .is_token_active(lease.connection_id(), lease.token)
    }
}

impl Default for AdmissionController {
    fn default() -> Self {
        Self {
            inner: Arc::new(AdmissionInner {
                controller_id: NEXT_CONTROLLER_ID.fetch_add(1, Ordering::Relaxed),
                max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS as usize,
                max_connections_per_tenant: DEFAULT_MAX_CONNECTIONS_PER_TENANT as usize,
                state: Mutex::new(AdmissionState::new()),
            }),
        }
    }
}

impl fmt::Debug for AdmissionController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.inner.state.lock() {
            Ok(guard) => f
                .debug_struct("AdmissionController")
                .field("active", &guard.active_leases.len())
                .field("max_global", &self.inner.max_concurrent_connections)
                .field("max_per_tenant", &self.inner.max_connections_per_tenant)
                .finish(),
            Err(_) => f
                .debug_struct("AdmissionController")
                .field("poisoned", &true)
                .field("max_global", &self.inner.max_concurrent_connections)
                .field("max_per_tenant", &self.inner.max_connections_per_tenant)
                .finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{
        resolve_verified_connection_context, CallAuthorizationPort, CallId, ConnectionId,
        ProviderAuthenticatorPort, ProviderId, ProviderPrincipal, ScopeSet, TenantCallBinding,
        TenantId, UntrustedConnectionClaims,
    };

    struct StaticAuth;

    impl ProviderAuthenticatorPort for StaticAuth {
        fn authenticate_provider(
            &self,
            _connection_id: &ConnectionId,
            _claims: &UntrustedConnectionClaims,
        ) -> Result<ProviderPrincipal, CoreError> {
            Ok(ProviderPrincipal::new(ProviderId::new("provider-test")?))
        }
    }

    struct StaticAuthorizer {
        tenant_id: String,
    }

    impl CallAuthorizationPort for StaticAuthorizer {
        fn authorize_call(
            &self,
            principal: &ProviderPrincipal,
            _connection_id: &ConnectionId,
            _claims: &UntrustedConnectionClaims,
        ) -> Result<TenantCallBinding, CoreError> {
            Ok(TenantCallBinding::new(
                principal.provider_id().clone(),
                TenantId::new(&self.tenant_id)?,
                CallId::new("call-1")?,
                ScopeSet::from_strs(["voice:connect"], "allowed_scopes")?,
                None,
            ))
        }
    }

    fn make_context(conn_id: &str, tenant_id: &str) -> VerifiedConnectionContext {
        let claims = UntrustedConnectionClaims::default();
        let authorizer = StaticAuthorizer {
            tenant_id: tenant_id.to_owned(),
        };
        resolve_verified_connection_context(
            &StaticAuth,
            &authorizer,
            ConnectionId::new(conn_id).expect("valid conn id"),
            Some(&claims),
        )
        .expect("verified context")
    }

    #[test]
    fn poisoned_mutex_fails_closed_without_resetting_accounting_state() {
        let controller = Arc::new(AdmissionController::with_limits(5, 2).expect("valid limits"));
        let lease = controller
            .acquire(make_context("conn-poison-1", "tenant-a"))
            .expect("initial acquire succeeds");

        // Deterministically poison the controller's internal mutex from another thread.
        let inner_clone = Arc::clone(&controller.inner);
        let handle = std::thread::spawn(move || {
            let _guard = inner_clone.state.lock().expect("lock unpoisoned");
            panic!("intentional panic while holding admission lock");
        });
        assert!(handle.join().is_err());

        // Every fallible operation must fail closed with AdmissionStatePoisoned.
        assert_eq!(
            controller.snapshot(),
            Err(CoreError::AdmissionStatePoisoned)
        );
        assert_eq!(
            controller
                .acquire(make_context("conn-poison-2", "tenant-a"))
                .unwrap_err(),
            CoreError::AdmissionStatePoisoned
        );
        assert_eq!(
            controller.has_active_connection(lease.connection_id()),
            Err(CoreError::AdmissionStatePoisoned)
        );
        assert_eq!(
            controller.active_connections_for_tenant(lease.tenant_id()),
            Err(CoreError::AdmissionStatePoisoned)
        );
        assert_eq!(
            controller.is_active_lease(&lease),
            Err(CoreError::AdmissionStatePoisoned)
        );
        assert_eq!(lease.release(), Err(CoreError::AdmissionStatePoisoned));

        // Lease must NOT be falsely marked released when release failed due to poison.
        assert!(lease.is_active());

        // Debug representation reports poisoned status without panicking or leaking IDs.
        let debug_str = format!("{controller:?}");
        assert!(debug_str.contains("poisoned: true"));
        assert!(!debug_str.contains("conn-poison-1"));
        assert!(!debug_str.contains("tenant-a"));

        // Dropping the lease on a poisoned controller must not double-panic.
        drop(lease);
    }
}

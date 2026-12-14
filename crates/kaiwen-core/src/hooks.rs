//! Bounded, instance-local, veto-only connection lifecycle hooks (`G15`, `G16`, `GW1.4`).
//!
//! Built strictly on pure `std` with zero external runtime dependencies (`D10` Option 1) and
//! `#![forbid(unsafe_code)]`.
//!
//! # Design Gate H — Veto-Only Hook Authority
//!
//! This module introduces a new Rust Core extension boundary (no equivalent Python Core hook API
//! exists in `v0.1.0b2`; this is explicitly classified as new `GW1.4` Rust Core functionality,
//! not Python parity).
//!
//! Every hook stage obeys strict least-privilege authority boundaries:
//!
//! | Stage | Invocation Point | Input | Return | Failure / Panic Policy |
//! | :--- | :--- | :--- | :--- | :--- |
//! | `before_connect` | Before provider auth & admission | [`PreConnectView`] (sanitized metadata only; zero raw secrets/tokens) | [`HookDecision`] (`Continue` / `Veto`) | Fail closed; zero capacity allocated |
//! | `after_authorize` | After authoritative auth + authz, before admission | [`AuthorizedConnectionView`] (read-only borrow of verified context) | [`HookDecision`] (`Continue` / `Veto`) | Fail closed; zero capacity allocated |
//! | `on_connected` | After coordinator admission, before worker startup | [`AuthorizedConnectionView`] (read-only borrow of verified context) | [`HookDecision`] (`Continue` / `Veto`) | Fail closed; caller MUST roll back admitted supervisor & release/quarantine lease before starting workers |
//! | `on_disconnect` | After terminal outcome & cleanup/lease accounting | [`DisconnectEvent`] (read-only terminal summary) | `()` (observational only) | Panic isolated; never vetoes cleanup or alters lease accounting |
//!
//! # Security & Concurrency Constraints
//! - **Veto-only:** No hook can construct [`VerifiedConnectionContext`],
//!   [`VerifiedPrincipalContext`], grant scopes, alter tenant bindings, override a failed
//!   authenticator/authorizer, or bypass [`crate::draining::InstanceDrainCoordinator`] limits.
//! - **Zero locks during callbacks:** [`HookRegistry`] clones `Arc<dyn ConnectionHook>` handles
//!   under its internal mutex, drops the lock immediately, and invokes callbacks strictly outside
//!   all Core locks (`L1`, `L2`, `L3`, and the registry lock itself).
//! - **Honest execution bounds:** `MAX_REGISTERED_HOOKS` bounds the number of registered hooks,
//!   NOT synchronous callback execution time. A synchronous hook may block indefinitely.
//! - **Honest panic isolation:** `std::panic::catch_unwind` isolates Rust `panic=unwind` panics
//!   only; it cannot intercept `panic=abort`, process termination, or native crashes.

use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};

use crate::error::CoreError;
use crate::identity::{
    ConnectionId, UntrustedConnectionClaims, VerifiedConnectionContext, VerifiedPrincipalContext,
};
use crate::lifecycle::ConnectionOutcome;

/// Maximum number of hooks permitted in a single [`HookRegistry`] instance.
pub const MAX_REGISTERED_HOOKS: usize = 32;

/// Maximum length of a canonical [`HookName`].
pub const MAX_HOOK_NAME_LENGTH: usize = 64;

/// Discriminant distinguishing call-scoped and principal-scoped connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnectionKind {
    /// Call-scoped connection (e.g. Voice telephony/media session).
    Call,
    /// Principal-scoped connection (e.g. Events/Notifications session).
    Principal,
}

impl ConnectionKind {
    /// Canonical diagnostic string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::Principal => "principal",
        }
    }
}

/// Canonical hook lifecycle stages (`Gate H`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HookStage {
    /// Pre-authentication, pre-admission veto stage.
    BeforeConnect,
    /// Post-authentication/authorization, pre-admission veto stage.
    AfterAuthorize,
    /// Post-admission, pre-worker-startup veto stage (requires rollback on veto/panic).
    OnConnected,
    /// Post-termination observational notification stage (cannot veto).
    OnDisconnect,
}

impl HookStage {
    /// Canonical diagnostic stage name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeforeConnect => "before_connect",
            Self::AfterAuthorize => "after_authorize",
            Self::OnConnected => "on_connected",
            Self::OnDisconnect => "on_disconnect",
        }
    }
}

/// Finite, secret-safe reason why a veto-only hook rejected a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HookVetoReason {
    /// Rejected by host policy.
    PolicyDenied,
    /// Rejected by host-level rate or burst control.
    RateLimited,
    /// Rejected because the tenant or target is suspended by host policy.
    TenantSuspended,
    /// Rejected due to host maintenance window.
    MaintenanceMode,
    /// Synthesized fail-closed reason when a hook panicked (`panic=unwind`).
    HookPanicked,
}

impl HookVetoReason {
    /// Canonical secret-safe diagnostic label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyDenied => "policy_denied",
            Self::RateLimited => "rate_limited",
            Self::TenantSuspended => "tenant_suspended",
            Self::MaintenanceMode => "maintenance_mode",
            Self::HookPanicked => "hook_panicked",
        }
    }
}

impl fmt::Display for HookVetoReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Veto-only return type for acceptance-influencing hook stages (`before_connect`,
/// `after_authorize`, `on_connected`).
///
/// Carries zero authority-bearing fields: a hook can only allow the pipeline to continue or
/// veto it with a finite [`HookVetoReason`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HookDecision {
    /// Allow the Core pipeline to proceed to the next mandatory gate.
    Continue,
    /// Reject/veto the connection with a sanitized finite reason.
    Veto(HookVetoReason),
}

/// Validated canonical ASCII hook identifier (`1..=64` lowercase `[a-z0-9._-]`).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct HookName(String);

impl HookName {
    /// Construct a validated [`HookName`].
    ///
    /// # Errors
    /// Returns [`CoreError::HookRegistration`] if `name` is empty, exceeds
    /// [`MAX_HOOK_NAME_LENGTH`], or contains characters outside lowercase ASCII `[a-z0-9._-]`.
    pub fn new(name: &str) -> Result<Self, CoreError> {
        if name.is_empty() || name.len() > MAX_HOOK_NAME_LENGTH {
            return Err(CoreError::HookRegistration {
                reason: "hook name must be 1..=64 lowercase ASCII characters",
            });
        }
        let first = name.as_bytes()[0];
        if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
            return Err(CoreError::HookRegistration {
                reason: "hook name must start with a lowercase ASCII letter or digit",
            });
        }
        if !name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        }) {
            return Err(CoreError::HookRegistration {
                reason: "hook name contains invalid characters",
            });
        }
        Ok(Self(name.to_owned()))
    }

    /// Return the canonical hook name string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for HookName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("HookName").field(&self.0).finish()
    }
}

impl fmt::Display for HookName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Minimal, sanitized pre-authentication view passed to [`ConnectionHook::before_connect`].
///
/// Intentionally excludes raw secret tokens, credentials, raw claim strings, and any
/// authenticated/verified context so pre-auth hooks cannot treat untrusted input as trusted.
///
/// ```compile_fail
/// use kaiwen_core::hooks::{ConnectionHook, HookDecision, PreConnectView};
/// use kaiwen_core::identity::{
///     bind_verified_connection_context, CallId, ProviderId, ProviderPrincipal, ScopeSet,
///     TenantCallBinding, TenantId,
/// };
///
/// struct ForgingHook;
/// impl ConnectionHook for ForgingHook {
///     fn before_connect(&self, view: &PreConnectView<'_>) -> HookDecision {
///         let p = ProviderPrincipal::new(ProviderId::new("forged").unwrap());
///         let b = TenantCallBinding::new(
///             ProviderId::new("forged").unwrap(),
///             TenantId::new("tenant-victim").unwrap(),
///             CallId::new("call-1").unwrap(),
///             ScopeSet::from_strs(["voice:connect"], "allowed_scopes").unwrap(),
///             None,
///         );
///         let _forged = bind_verified_connection_context(view.connection_id().clone(), &p, &b);
///         HookDecision::Continue
///     }
/// }
/// ```
#[derive(Clone, Copy)]
pub struct PreConnectView<'a> {
    connection_id: &'a ConnectionId,
    kind: ConnectionKind,
    claimed_provider_present: bool,
    claimed_tenant_present: bool,
    claimed_target_present: bool,
    claimed_scope_count: usize,
}

impl<'a> PreConnectView<'a> {
    /// Construct a sanitized pre-authentication view from a validated `connection_id` and
    /// optional untrusted claims.
    #[must_use]
    pub fn from_untrusted(
        connection_id: &'a ConnectionId,
        kind: ConnectionKind,
        claims: Option<&UntrustedConnectionClaims>,
    ) -> Self {
        match claims {
            Some(c) => Self {
                connection_id,
                kind,
                claimed_provider_present: c.claimed_provider_id().is_some(),
                claimed_tenant_present: c.claimed_tenant_id().is_some(),
                claimed_target_present: c.claimed_call_id().is_some(),
                claimed_scope_count: c.claimed_scopes().len(),
            },
            None => Self {
                connection_id,
                kind,
                claimed_provider_present: false,
                claimed_tenant_present: false,
                claimed_target_present: false,
                claimed_scope_count: 0,
            },
        }
    }

    /// Syntactically validated connection identifier.
    #[must_use]
    pub const fn connection_id(&self) -> &'a ConnectionId {
        self.connection_id
    }

    /// Connection kind (`Call` or `Principal`).
    #[must_use]
    pub const fn kind(&self) -> ConnectionKind {
        self.kind
    }

    /// Whether the untrusted request included a provider claim (presence only; unauthenticated).
    #[must_use]
    pub const fn claimed_provider_present(&self) -> bool {
        self.claimed_provider_present
    }

    /// Whether the untrusted request included a tenant claim (presence only; unauthenticated).
    #[must_use]
    pub const fn claimed_tenant_present(&self) -> bool {
        self.claimed_tenant_present
    }

    /// Whether the untrusted request included a call/principal target claim (presence only).
    #[must_use]
    pub const fn claimed_target_present(&self) -> bool {
        self.claimed_target_present
    }

    /// Number of requested scopes in the untrusted request (count only; unauthenticated).
    #[must_use]
    pub const fn claimed_scope_count(&self) -> usize {
        self.claimed_scope_count
    }
}

impl fmt::Debug for PreConnectView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Secret-safe: omit raw connection_id from Debug formatting.
        f.debug_struct("PreConnectView")
            .field("kind", &self.kind)
            .field("claimed_provider_present", &self.claimed_provider_present)
            .field("claimed_tenant_present", &self.claimed_tenant_present)
            .field("claimed_target_present", &self.claimed_target_present)
            .field("claimed_scope_count", &self.claimed_scope_count)
            .finish_non_exhaustive()
    }
}

/// Read-only view of an already-authenticated and authorized connection context passed to
/// [`ConnectionHook::after_authorize`] and [`ConnectionHook::on_connected`].
///
/// Holds an immutable reference only; hooks cannot mutate tenant bindings, scopes, or provider
/// identity.
#[derive(Clone, Copy)]
pub enum AuthorizedConnectionView<'a> {
    /// Verified call-scoped connection context.
    Call(&'a VerifiedConnectionContext),
    /// Verified principal-scoped connection context.
    Principal(&'a VerifiedPrincipalContext),
}

impl<'a> AuthorizedConnectionView<'a> {
    /// Connection kind (`Call` or `Principal`).
    #[must_use]
    pub const fn kind(&self) -> ConnectionKind {
        match self {
            Self::Call(_) => ConnectionKind::Call,
            Self::Principal(_) => ConnectionKind::Principal,
        }
    }

    /// Verified connection identifier.
    #[must_use]
    pub fn connection_id(&self) -> &'a ConnectionId {
        match self {
            Self::Call(ctx) => ctx.connection_id(),
            Self::Principal(ctx) => ctx.connection_id(),
        }
    }

    /// Return `true` if the verified context carries the requested canonical scope.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidScope`] if `scope` is syntactically invalid.
    pub fn has_scope(&self, scope: &str) -> Result<bool, CoreError> {
        match self {
            Self::Call(ctx) => ctx.has_scope(scope),
            Self::Principal(ctx) => ctx.has_scope(scope),
        }
    }

    /// Return the underlying verified call context if this is a call connection.
    #[must_use]
    pub const fn as_call(&self) -> Option<&'a VerifiedConnectionContext> {
        match self {
            Self::Call(ctx) => Some(ctx),
            Self::Principal(_) => None,
        }
    }

    /// Return the underlying verified principal context if this is a principal connection.
    #[must_use]
    pub const fn as_principal(&self) -> Option<&'a VerifiedPrincipalContext> {
        match self {
            Self::Call(_) => None,
            Self::Principal(ctx) => Some(ctx),
        }
    }
}

impl fmt::Debug for AuthorizedConnectionView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Call(ctx) => f
                .debug_tuple("AuthorizedConnectionView::Call")
                .field(ctx)
                .finish(),
            Self::Principal(ctx) => f
                .debug_tuple("AuthorizedConnectionView::Principal")
                .field(ctx)
                .finish(),
        }
    }
}

/// Read-only observational event passed to [`ConnectionHook::on_disconnect`].
#[derive(Clone, Copy)]
pub struct DisconnectEvent<'a> {
    connection_id: &'a ConnectionId,
    kind: ConnectionKind,
    outcome: &'a ConnectionOutcome,
}

impl<'a> DisconnectEvent<'a> {
    /// Construct a read-only disconnect notification for a terminated connection.
    #[must_use]
    pub const fn new(
        connection_id: &'a ConnectionId,
        kind: ConnectionKind,
        outcome: &'a ConnectionOutcome,
    ) -> Self {
        Self {
            connection_id,
            kind,
            outcome,
        }
    }

    /// Connection identifier of the terminated connection.
    #[must_use]
    pub const fn connection_id(&self) -> &'a ConnectionId {
        self.connection_id
    }

    /// Connection kind (`Call` or `Principal`).
    #[must_use]
    pub const fn kind(&self) -> ConnectionKind {
        self.kind
    }

    /// Immutable terminal [`ConnectionOutcome`].
    #[must_use]
    pub const fn outcome(&self) -> &'a ConnectionOutcome {
        self.outcome
    }
}

impl fmt::Debug for DisconnectEvent<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Secret-safe: omit raw connection_id from Debug formatting.
        f.debug_struct("DisconnectEvent")
            .field("kind", &self.kind)
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

/// Pure-`std` veto-only connection lifecycle hook trait (`G15`, `Gate H`).
///
/// Implementations MUST NOT rely on timeout preemption: synchronous callbacks may block
/// indefinitely if they perform blocking I/O or spin.
pub trait ConnectionHook: Send + Sync {
    /// Pre-authentication, pre-admission veto check. Defaults to [`HookDecision::Continue`].
    fn before_connect(&self, _view: &PreConnectView<'_>) -> HookDecision {
        HookDecision::Continue
    }

    /// Post-authorization, pre-admission veto check. Defaults to [`HookDecision::Continue`].
    fn after_authorize(&self, _view: &AuthorizedConnectionView<'_>) -> HookDecision {
        HookDecision::Continue
    }

    /// Post-admission, pre-worker-startup veto check. Defaults to [`HookDecision::Continue`].
    ///
    /// Returning [`HookDecision::Veto`] or panicking triggers mandatory admission rollback.
    fn on_connected(&self, _view: &AuthorizedConnectionView<'_>) -> HookDecision {
        HookDecision::Continue
    }

    /// Post-termination observational notification. Cannot veto cleanup or lease release.
    fn on_disconnect(&self, _event: &DisconnectEvent<'_>) {}
}

struct RegisteredHook {
    name: HookName,
    hook: Arc<dyn ConnectionHook>,
}

/// Bounded, instance-local registry of veto-only [`ConnectionHook`]s (`G15`, `Gate H`).
///
/// Guarantees:
/// - Deterministic FIFO execution for `before_connect`, `after_authorize`, and `on_connected`.
/// - Deterministic LIFO (reverse registration) execution for `on_disconnect`.
/// - Zero internal locks held while invoking any user hook callback (re-entrancy safe).
/// - Fail-closed on hook veto, hook panic (`panic=unwind`), or poisoned registry lock.
pub struct HookRegistry {
    max_hooks: usize,
    entries: Mutex<Vec<RegisteredHook>>,
}

impl Default for HookRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl HookRegistry {
    /// Construct an empty [`HookRegistry`] with the default ceiling ([`MAX_REGISTERED_HOOKS`]).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_hooks: MAX_REGISTERED_HOOKS,
            entries: Mutex::new(Vec::new()),
        }
    }

    /// Construct an empty [`HookRegistry`] with a validated custom hook ceiling
    /// (`1..=MAX_REGISTERED_HOOKS`).
    ///
    /// # Errors
    /// Returns [`CoreError::HookRegistration`] if `max_hooks == 0` or exceeds
    /// [`MAX_REGISTERED_HOOKS`].
    pub fn with_max_hooks(max_hooks: usize) -> Result<Self, CoreError> {
        if max_hooks == 0 || max_hooks > MAX_REGISTERED_HOOKS {
            return Err(CoreError::HookRegistration {
                reason: "max_hooks must be within 1..=32",
            });
        }
        Ok(Self {
            max_hooks,
            entries: Mutex::new(Vec::new()),
        })
    }

    /// Configured maximum number of hooks permitted in this registry.
    #[must_use]
    pub const fn max_hooks(&self) -> usize {
        self.max_hooks
    }

    /// Register a named [`ConnectionHook`] in deterministic append order.
    ///
    /// # Errors
    /// Returns [`CoreError::HookRegistration`] if the registry is full or `name` is already
    /// registered, or [`CoreError::HookRegistryPoisoned`] if the registry lock is poisoned.
    pub fn register(&self, name: HookName, hook: Arc<dyn ConnectionHook>) -> Result<(), CoreError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| CoreError::HookRegistryPoisoned)?;
        if guard.len() >= self.max_hooks {
            return Err(CoreError::HookRegistration {
                reason: "hook registry capacity exceeded",
            });
        }
        if guard.iter().any(|entry| entry.name == name) {
            return Err(CoreError::HookRegistration {
                reason: "duplicate hook name in registry",
            });
        }
        guard.push(RegisteredHook { name, hook });
        Ok(())
    }

    /// Return the current number of registered hooks.
    ///
    /// # Errors
    /// Returns [`CoreError::HookRegistryPoisoned`] if the registry lock is poisoned.
    pub fn len(&self) -> Result<usize, CoreError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| CoreError::HookRegistryPoisoned)?;
        Ok(guard.len())
    }

    /// Return `true` if no hooks are registered.
    ///
    /// # Errors
    /// Returns [`CoreError::HookRegistryPoisoned`] if the registry lock is poisoned.
    pub fn is_empty(&self) -> Result<bool, CoreError> {
        Ok(self.len()? == 0)
    }

    /// Return registered hook names in deterministic registration order.
    ///
    /// # Errors
    /// Returns [`CoreError::HookRegistryPoisoned`] if the registry lock is poisoned.
    pub fn hook_names(&self) -> Result<Vec<HookName>, CoreError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| CoreError::HookRegistryPoisoned)?;
        Ok(guard.iter().map(|entry| entry.name.clone()).collect())
    }

    fn snapshot_hooks(&self) -> Result<Vec<Arc<dyn ConnectionHook>>, CoreError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| CoreError::HookRegistryPoisoned)?;
        Ok(guard.iter().map(|entry| Arc::clone(&entry.hook)).collect())
    }

    /// Run all `before_connect` hooks in FIFO registration order strictly outside the registry lock.
    ///
    /// Short-circuits and fails closed on the first `Veto` or `panic=unwind`.
    ///
    /// # Errors
    /// Returns [`CoreError::HookVetoed`] or [`CoreError::HookRegistryPoisoned`].
    pub fn run_before_connect(&self, view: &PreConnectView<'_>) -> Result<(), CoreError> {
        let hooks = self.snapshot_hooks()?;
        for hook in hooks {
            let decision = match catch_unwind(AssertUnwindSafe(|| hook.before_connect(view))) {
                Ok(d) => d,
                Err(_) => HookDecision::Veto(HookVetoReason::HookPanicked),
            };
            if let HookDecision::Veto(reason) = decision {
                return Err(CoreError::HookVetoed {
                    stage: HookStage::BeforeConnect.as_str(),
                    reason: reason.as_str(),
                });
            }
        }
        Ok(())
    }

    /// Run all `after_authorize` hooks in FIFO registration order strictly outside the registry lock.
    ///
    /// Short-circuits and fails closed on the first `Veto` or `panic=unwind`.
    ///
    /// # Errors
    /// Returns [`CoreError::HookVetoed`] or [`CoreError::HookRegistryPoisoned`].
    pub fn run_after_authorize(
        &self,
        view: &AuthorizedConnectionView<'_>,
    ) -> Result<(), CoreError> {
        let hooks = self.snapshot_hooks()?;
        for hook in hooks {
            let decision = match catch_unwind(AssertUnwindSafe(|| hook.after_authorize(view))) {
                Ok(d) => d,
                Err(_) => HookDecision::Veto(HookVetoReason::HookPanicked),
            };
            if let HookDecision::Veto(reason) = decision {
                return Err(CoreError::HookVetoed {
                    stage: HookStage::AfterAuthorize.as_str(),
                    reason: reason.as_str(),
                });
            }
        }
        Ok(())
    }

    /// Run all `on_connected` hooks in FIFO registration order strictly outside the registry lock.
    ///
    /// Short-circuits and fails closed on the first `Veto` or `panic=unwind`. Callers MUST roll
    /// back the admitted supervisor and release/quarantine capacity whenever this returns `Err(_)`.
    ///
    /// # Errors
    /// Returns [`CoreError::HookVetoed`] or [`CoreError::HookRegistryPoisoned`].
    pub fn run_on_connected(&self, view: &AuthorizedConnectionView<'_>) -> Result<(), CoreError> {
        let hooks = self.snapshot_hooks()?;
        for hook in hooks {
            let decision = match catch_unwind(AssertUnwindSafe(|| hook.on_connected(view))) {
                Ok(d) => d,
                Err(_) => HookDecision::Veto(HookVetoReason::HookPanicked),
            };
            if let HookDecision::Veto(reason) = decision {
                return Err(CoreError::HookVetoed {
                    stage: HookStage::OnConnected.as_str(),
                    reason: reason.as_str(),
                });
            }
        }
        Ok(())
    }

    /// Run all `on_disconnect` observational hooks in LIFO (reverse registration) order strictly
    /// outside the registry lock.
    ///
    /// Returns the number of hooks that panicked (isolated via `catch_unwind`), or `0` if all
    /// hooks completed normally. Never vetoes cleanup or alters lease accounting.
    ///
    /// # Errors
    /// Returns [`CoreError::HookRegistryPoisoned`] if the registry lock is poisoned.
    pub fn run_on_disconnect(&self, event: &DisconnectEvent<'_>) -> Result<usize, CoreError> {
        let hooks = self.snapshot_hooks()?;
        let mut panics = 0usize;
        for hook in hooks.into_iter().rev() {
            if catch_unwind(AssertUnwindSafe(|| hook.on_disconnect(event))).is_err() {
                panics += 1;
            }
        }
        Ok(panics)
    }
}

impl fmt::Debug for HookRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.entries.lock() {
            Ok(guard) => f
                .debug_struct("HookRegistry")
                .field("registered", &guard.len())
                .field("max_hooks", &self.max_hooks)
                .finish_non_exhaustive(),
            Err(_) => f
                .debug_struct("HookRegistry")
                .field("poisoned", &true)
                .field("max_hooks", &self.max_hooks)
                .finish_non_exhaustive(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoopHook;
    impl ConnectionHook for NoopHook {}

    #[test]
    fn hook_name_validation_and_registry_bounds() {
        assert!(HookName::new("").is_err());
        assert!(HookName::new("Upper").is_err());
        assert!(HookName::new("-bad").is_err());
        assert!(HookName::new("bad space").is_err());
        assert!(HookName::new(&"a".repeat(MAX_HOOK_NAME_LENGTH + 1)).is_err());
        assert!(HookName::new("policy.v1_hook-0").is_ok());

        assert!(HookRegistry::with_max_hooks(0).is_err());
        assert!(HookRegistry::with_max_hooks(MAX_REGISTERED_HOOKS + 1).is_err());

        let reg = HookRegistry::with_max_hooks(2).expect("valid");
        reg.register(HookName::new("h1").unwrap(), Arc::new(NoopHook))
            .expect("h1");
        assert!(matches!(
            reg.register(HookName::new("h1").unwrap(), Arc::new(NoopHook)),
            Err(CoreError::HookRegistration { .. })
        ));
        reg.register(HookName::new("h2").unwrap(), Arc::new(NoopHook))
            .expect("h2");
        assert!(matches!(
            reg.register(HookName::new("h3").unwrap(), Arc::new(NoopHook)),
            Err(CoreError::HookRegistration { .. })
        ));
        assert_eq!(reg.len(), Ok(2));
    }

    #[test]
    fn poisoned_hook_registry_fails_closed() {
        let reg = Arc::new(HookRegistry::new());
        let r_clone = Arc::clone(&reg);
        let handle = std::thread::spawn(move || {
            let _guard = r_clone.entries.lock().expect("unpoisoned");
            panic!("intentional panic while holding hook registry lock");
        });
        assert!(handle.join().is_err());

        assert_eq!(reg.len(), Err(CoreError::HookRegistryPoisoned));
        let conn = ConnectionId::new("conn-poison").unwrap();
        let view = PreConnectView::from_untrusted(&conn, ConnectionKind::Call, None);
        assert_eq!(
            reg.run_before_connect(&view),
            Err(CoreError::HookRegistryPoisoned)
        );
        assert!(format!("{reg:?}").contains("poisoned: true"));
    }
}

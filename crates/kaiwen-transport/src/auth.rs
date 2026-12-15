//! Request-scoped synthetic authentication, Core hook, admission, and active-call pipeline (`GW2.2-A`).
//!
//! Integrates [`validate_synthetic_opening_handshake`], [`SyntheticTokenVerifier`], Core
//! [`ProviderAuthenticatorPort`] / [`CallAuthorizationPort`] / [`resolve_verified_connection_context`],
//! veto-only [`HookRegistry`] (`before_connect` -> `after_authorize`),
//! [`InstanceDrainCoordinator::admit_connection`], and [`ActiveCallRegistry::acquire`].
//!
//! ## Security Invariants
//! - Handshake validation and `before_connect` run **BEFORE** any bearer token is verified or
//!   consumed (a malformed handshake or pre-connect veto never consumes a single-use token).
//! - Authoritative token verification + replay consumption executes **exactly once** per request.
//! - Both [`ProviderPrincipal`] and [`TenantCallBinding`] are derived from that single verified
//!   token result through Core's [`resolve_verified_connection_context`] — never minting a
//!   `VerifiedConnectionContext` directly.
//! - Raw bearer credentials are **never** placed in [`UntrustedConnectionClaims`], [`PreConnectView`],
//!   logs, `Debug`, or `Display`.

use std::sync::Arc;

use http::Request;
use kaiwen_core::draining::{InstanceDrainCoordinator, InstanceDrainState};
use kaiwen_core::error::CoreError;
use kaiwen_core::hooks::{AuthorizedConnectionView, ConnectionKind, HookRegistry, PreConnectView};
use kaiwen_core::identity::{
    resolve_verified_connection_context, CallAuthorizationPort, ConnectionId,
    ProviderAuthenticatorPort, ProviderPrincipal, TenantCallBinding, UntrustedConnectionClaims,
    VerifiedConnectionContext,
};
use kaiwen_core::lifecycle::TerminalReason;
use kaiwen_core::supervisor::ConnectionSupervisor;

use crate::active_calls::{ActiveCallRegistry, ActiveCallReservation};
use crate::error::TransportError;
use crate::handshake::{validate_synthetic_opening_handshake, HandshakePolicy};
use crate::tokens::{SyntheticTokenVerifier, VerifiedSyntheticToken, REQUIRED_SYNTHETIC_SCOPE};

/// Request-scoped Core port adapter backed by a single already-verified [`VerifiedSyntheticToken`].
///
/// Guarantees that cryptographic verification and replay consumption cannot execute twice, and
/// that both [`ProviderPrincipal`] and [`TenantCallBinding`] originate from the exact same
/// verified token result.
struct RequestScopedSyntheticPorts<'a> {
    expected_connection_id: &'a ConnectionId,
    verified: &'a VerifiedSyntheticToken,
}

impl ProviderAuthenticatorPort for RequestScopedSyntheticPorts<'_> {
    fn authenticate_provider(
        &self,
        connection_id: &ConnectionId,
        claims: &UntrustedConnectionClaims,
    ) -> Result<ProviderPrincipal, CoreError> {
        if connection_id != self.expected_connection_id {
            return Err(CoreError::IdentityAuthorization {
                reason: "connection_id mismatch in request-scoped synthetic authenticator",
            });
        }
        if let Some(claimed_provider) = claims.claimed_provider_id() {
            if claimed_provider != self.verified.provider_id().as_str() {
                return Err(CoreError::IdentityAuthorization {
                    reason: "untrusted claimed_provider_id conflicts with verified synthetic token",
                });
            }
        }
        Ok(ProviderPrincipal::new(self.verified.provider_id().clone()))
    }
}

impl CallAuthorizationPort for RequestScopedSyntheticPorts<'_> {
    fn authorize_call(
        &self,
        principal: &ProviderPrincipal,
        connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<TenantCallBinding, CoreError> {
        if connection_id != self.expected_connection_id {
            return Err(CoreError::IdentityAuthorization {
                reason: "connection_id mismatch in request-scoped synthetic authorizer",
            });
        }
        if principal.provider_id() != self.verified.provider_id() {
            return Err(CoreError::IdentityAuthorization {
                reason: "authenticated principal does not match verified synthetic token provider",
            });
        }
        Ok(TenantCallBinding::new(
            self.verified.provider_id().clone(),
            self.verified.tenant_id().clone(),
            self.verified.call_id().clone(),
            self.verified.allowed_scopes().clone(),
            self.verified.provider_call_ref().cloned(),
        ))
    }
}

/// Output of a fully authenticated, hook-checked, admitted, and call-exclusive synthetic
/// pre-upgrade authorization (`GW2.2-A`).
///
/// Ready for `GW2.2-B` to run `on_connected` + `WorkerGuard` + HTTP `101` upgrade handoff.
pub struct AdmittedSyntheticHandshake {
    /// Immutable Core verified connection context.
    pub verified_context: VerifiedConnectionContext,
    /// Admitted Core connection supervisor holding the capacity lease.
    pub supervisor: Arc<ConnectionSupervisor>,
    /// Exclusive instance-local `(TenantId, CallId)` reservation bound to owner & generation.
    pub active_call: ActiveCallReservation,
    /// Computed RFC 6455 `Sec-WebSocket-Accept` value (not yet sent on live `GW2.2-A` server).
    pub sec_websocket_accept: String,
}

/// Composed pre-upgrade security pipeline for `/ws/synthetic/v1` (`GW2.2-A`).
pub struct SyntheticPreUpgradeAuthenticator {
    policy: HandshakePolicy,
    verifier: Arc<SyntheticTokenVerifier>,
    active_calls: Arc<ActiveCallRegistry>,
    hooks: Arc<HookRegistry>,
}

impl SyntheticPreUpgradeAuthenticator {
    /// Construct a new pre-upgrade security pipeline.
    ///
    /// # Errors
    /// Returns [`TransportError::InvalidSecurityConfig`] if `policy.limits` is invalid or if
    /// `policy.enforce_replay_protection` is `true` while `verifier` has no replay cache.
    pub fn new(
        policy: HandshakePolicy,
        verifier: Arc<SyntheticTokenVerifier>,
        active_calls: Arc<ActiveCallRegistry>,
        hooks: Arc<HookRegistry>,
    ) -> Result<Self, TransportError> {
        policy.limits.validate()?;
        if policy.enforce_replay_protection && !verifier.replay_protection_enabled() {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "policy requires replay protection but verifier has no ReplayCache",
            });
        }
        Ok(Self {
            policy,
            verifier,
            active_calls,
            hooks,
        })
    }

    /// Execute the complete fail-closed pre-upgrade security sequence:
    /// 1. RFC 6455 opening-handshake validation (BEFORE token consumption or admission).
    /// 2. Coordinator viability pre-check (`Accepting`).
    /// 3. Veto-only `before_connect` hook (sanitized [`PreConnectView`], zero raw secrets).
    /// 4. Single constant-time HMAC-SHA256 verification + atomic replay consumption.
    /// 5. Core [`resolve_verified_connection_context`] through request-scoped ports.
    /// 6. Required `voice.stream` scope enforcement.
    /// 7. Veto-only `after_authorize` hook (read-only [`AuthorizedConnectionView`]).
    /// 8. Atomic Core [`InstanceDrainCoordinator::admit_connection`].
    /// 9. Atomic [`ActiveCallRegistry::acquire`] (rolls back supervisor cleanly on collision).
    ///
    /// **Note:** Callers on Tokio async runtimes should run this via `tokio::task::spawn_blocking`
    /// if host hooks in `HookRegistry` may block synchronously; an async timeout on awaiting
    /// this call does **not** forcibly preempt a blocking callback.
    ///
    /// # Errors
    /// Returns typed, secret-safe [`TransportError`] on any failed security gate.
    pub fn authenticate_and_admit<B>(
        &self,
        request: &Request<B>,
        connection_id: ConnectionId,
        coordinator: &InstanceDrainCoordinator,
    ) -> Result<AdmittedSyntheticHandshake, TransportError> {
        // 1. Validate RFC 6455 opening handshake BEFORE consuming any token or capacity.
        let handshake = validate_synthetic_opening_handshake(request, &self.policy)?;
        let sec_websocket_accept = handshake.compute_accept_key();

        // 2. Fast fail-closed coordinator viability pre-check (before consuming single-use token).
        if coordinator.state()? != InstanceDrainState::Accepting {
            return Err(TransportError::Core(CoreError::InstanceDraining));
        }

        // 3. Veto-only `before_connect` hook with sanitized PreConnectView (zero raw credentials).
        let empty_claims = UntrustedConnectionClaims::default();
        let pre_view = PreConnectView::from_untrusted(
            &connection_id,
            ConnectionKind::Call,
            Some(&empty_claims),
        );
        self.hooks.run_before_connect(&pre_view)?;

        // 4. Authoritative single-execution cryptographic verification + atomic replay consumption.
        let verified_token = self.verifier.verify_token(handshake.bearer_token(), true)?;

        // 5. Resolve immutable VerifiedConnectionContext through Core ports (no direct minting).
        let ports = RequestScopedSyntheticPorts {
            expected_connection_id: &connection_id,
            verified: &verified_token,
        };
        let verified_context = resolve_verified_connection_context(
            &ports,
            &ports,
            connection_id.clone(),
            Some(&empty_claims),
        )?;

        // 6. Enforce required `voice.stream` scope for `/ws/synthetic/v1`.
        verified_context.require_scope(REQUIRED_SYNTHETIC_SCOPE)?;

        // 7. Veto-only `after_authorize` hook with read-only AuthorizedConnectionView.
        let auth_view = AuthorizedConnectionView::Call(&verified_context);
        self.hooks.run_after_authorize(&auth_view)?;

        // 8. Atomic Core admission (enforces Accepting, duplicate connection_id, global/tenant limits).
        let supervisor = coordinator.admit_connection(verified_context.clone(), None)?;

        // 9. Atomic instance-local active-call exclusivity `(tenant_id, call_id)`.
        let active_call = match self.active_calls.acquire(
            verified_context.tenant_id().clone(),
            verified_context.call_id().clone(),
            connection_id,
        ) {
            Ok(res) => res,
            Err(err) => {
                // Roll back admitted supervisor cleanly so collision never leaks capacity lease.
                let _ = supervisor.close(TerminalReason::StartupFailed);
                return Err(err);
            }
        };

        Ok(AdmittedSyntheticHandshake {
            verified_context,
            supervisor,
            active_call,
            sec_websocket_accept,
        })
    }
}

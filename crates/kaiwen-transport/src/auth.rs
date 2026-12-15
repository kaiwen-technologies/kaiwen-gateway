//! Request-scoped synthetic pre-upgrade authentication & Core authorization pipeline (`GW2.2-A`).
//!
//! ## Selected Ownership Contract (`GW2.2-A R1 P1-B` — Option A)
//!
//! `GW2.2-A` cleanly separates **verified pre-upgrade authorization** from **resource acquisition**:
//! - [`SyntheticPreUpgradeAuthenticator::authorize_pre_upgrade`] validates the RFC 6455 opening
//!   handshake, checks coordinator viability, invokes `before_connect`, verifies & atomically
//!   consumes the synthetic bearer token once, resolves [`VerifiedConnectionContext`] through Core
//!   ports (`ProviderAuthenticatorPort` + `CallAuthorizationPort`), enforces `voice.stream`, and
//!   invokes `after_authorize`.
//! - It returns [`AuthorizedSyntheticUpgrade`] carrying **zero** Core capacity leases and **zero**
//!   active-call reservations, so no public `GW2.2-A` result can silently drop or lose resource
//!   ownership obligations.
//! - Transactional resource acquisition (`InstanceDrainCoordinator::admit_connection`,
//!   `ActiveCallRegistry::acquire`, supervisor cleanup callback registration, `on_connected`
//!   rollback, `WorkerGuard` acquisition, and HTTP `101` upgrade handoff) belongs to `GW2.2-B`
//!   where the supervised WebSocket session task exists to own those resources end-to-end.
//!
//! ## Security Invariants
//! - Handshake validation and `before_connect` run **BEFORE** any bearer token is verified or
//!   consumed (a malformed handshake or pre-connect veto never consumes a single-use token).
//! - Authoritative token verification + linearized replay consumption executes **exactly once**
//!   per request; once consumed, a subsequent `after_authorize` veto or later admission failure
//!   never unconsumes the token.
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

/// Verified, hook-approved pre-upgrade authorization result (`GW2.2-A` Option A).
///
/// Holds **no** Core capacity lease and **no** active-call reservation; dropping this value
/// cannot leak or orphan any admission or call-exclusivity resource. In `GW2.2-B`, the live
/// WebSocket upgrade owner consumes this value to perform transactional Core admission,
/// active-call registration, cleanup-callback binding, `on_connected`, and HTTP `101` handoff.
#[derive(Debug, Clone)]
pub struct AuthorizedSyntheticUpgrade {
    /// Immutable Core verified connection context.
    pub verified_context: VerifiedConnectionContext,
    /// Computed RFC 6455 `Sec-WebSocket-Accept` value (not yet sent on live `GW2.2-A` server).
    pub sec_websocket_accept: String,
}

/// Composed pre-upgrade security pipeline for `/ws/synthetic/v1` (`GW2.2-A`).
pub struct SyntheticPreUpgradeAuthenticator {
    policy: HandshakePolicy,
    verifier: Arc<SyntheticTokenVerifier>,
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
            hooks,
        })
    }

    /// Configured handshake policy enforced by this authenticator.
    #[must_use]
    pub const fn policy(&self) -> &HandshakePolicy {
        &self.policy
    }

    /// Underlying synthetic token verifier.
    #[must_use]
    pub const fn verifier(&self) -> &Arc<SyntheticTokenVerifier> {
        &self.verifier
    }

    /// Underlying hook registry used for `before_connect` and `after_authorize`.
    #[must_use]
    pub const fn hooks(&self) -> &Arc<HookRegistry> {
        &self.hooks
    }

    /// Execute the fail-closed pre-upgrade authentication and authorization sequence without
    /// acquiring unowned capacity leases or active-call reservations:
    /// 1. RFC 6455 opening-handshake validation (BEFORE token consumption).
    /// 2. Fast coordinator viability pre-check (`Accepting`).
    /// 3. Veto-only `before_connect` hook (sanitized [`PreConnectView`], zero raw secrets).
    /// 4. Single constant-time HMAC-SHA256 verification + linearized atomic replay consumption.
    /// 5. Core [`resolve_verified_connection_context`] through request-scoped ports.
    /// 6. Required `voice.stream` scope enforcement.
    /// 7. Veto-only `after_authorize` hook (read-only [`AuthorizedConnectionView`]).
    ///
    /// **Note:** Callers on Tokio async runtimes should run this via `tokio::task::spawn_blocking`
    /// if host hooks in `HookRegistry` may block synchronously; an async timeout on awaiting
    /// this call does **not** forcibly preempt a blocking callback.
    ///
    /// # Errors
    /// Returns typed, secret-safe [`TransportError`] on any failed security gate.
    pub fn authorize_pre_upgrade<B>(
        &self,
        request: &Request<B>,
        connection_id: &ConnectionId,
        coordinator: &InstanceDrainCoordinator,
    ) -> Result<AuthorizedSyntheticUpgrade, TransportError> {
        // 1. Validate RFC 6455 opening handshake BEFORE consuming any token.
        let handshake = validate_synthetic_opening_handshake(request, &self.policy)?;
        let sec_websocket_accept = handshake.compute_accept_key();

        // 2. Fast fail-closed coordinator viability pre-check (before consuming single-use token).
        if coordinator.state()? != InstanceDrainState::Accepting {
            return Err(TransportError::Core(CoreError::InstanceDraining));
        }

        // 3. Veto-only `before_connect` hook with sanitized PreConnectView (zero raw credentials).
        let empty_claims = UntrustedConnectionClaims::default();
        let pre_view = PreConnectView::from_untrusted(
            connection_id,
            ConnectionKind::Call,
            Some(&empty_claims),
        );
        self.hooks.run_before_connect(&pre_view)?;

        // 4. Authoritative single-execution cryptographic verification + linearized replay consume.
        let verified_token = self.verifier.verify_token(handshake.bearer_token(), true)?;

        // 5. Resolve immutable VerifiedConnectionContext through Core ports (no direct minting).
        let ports = RequestScopedSyntheticPorts {
            expected_connection_id: connection_id,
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

        Ok(AuthorizedSyntheticUpgrade {
            verified_context,
            sec_websocket_accept,
        })
    }
}

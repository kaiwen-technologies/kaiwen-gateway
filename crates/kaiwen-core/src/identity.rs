//! Immutable identity value objects, bounded scope sets, and trust-boundary resolution (`G02`).
//!
//! ## Three-Tier Trust Model
//! 1. **Structurally valid identifiers & untrusted claims** ([`ProviderId`], [`TenantId`],
//!    [`ConnectionId`], [`CallId`], [`PrincipalId`], [`UntrustedConnectionClaims`]):
//!    Enforce canonical ASCII/length/character syntax only; carry **zero** authority.
//! 2. **Trusted host adapter outputs** ([`ProviderPrincipal`] from [`ProviderAuthenticatorPort`],
//!    [`TenantCallBinding`] / [`TenantPrincipalBinding`] from [`CallAuthorizationPort`] /
//!    [`PrincipalAuthorizationPort`]):
//!    Represent server-side authentication and authorization decisions produced by outer
//!    adapters. The adapter/host owns actual cryptographic and policy verification.
//! 3. **Verified contexts** ([`VerifiedConnectionContext`], [`VerifiedPrincipalContext`]):
//!    Have private fields and **no public direct constructor or public direct `bind_*` function**.
//!    External callers must obtain them via [`resolve_verified_connection_context`] or
//!    [`resolve_verified_principal_context`], which enforce authenticate-before-authorize
//!    ordering, provider-to-binding correspondence, and untrusted-claim conflict/escalation checks.
//!
//! ## Honest Trust-Boundary Caveat
//! Restricting direct construction prevents *accidental* authority laundering in consuming code.
//! It does **not** perform cryptographic authentication on its own and cannot prevent malicious
//! trusted in-process Rust code from supplying a permissive port implementation. Real security
//! depends on wiring real transport authenticators and authorization policies in outer adapters.
//!
//! ## Telemetry & Debug Redaction Policy
//! - [`UntrustedConnectionClaims`] and [`CoreError`] never echo raw untrusted strings.
//! - [`VerifiedConnectionContext`] and [`VerifiedPrincipalContext`] `Debug` output emits
//!   minimized structural metadata (`provider_id`, `connection_id`, `scope_count`) and redacts
//!   `tenant_id`, `call_id`, `principal_id`, and `provider_call_ref` to reduce accidental
//!   exposure in unredacted debug logs; explicit typed getters remain available for authorized
//!   programmatic inspection. This is defense-in-depth, not a standalone privacy guarantee.

use std::collections::BTreeSet;
use std::fmt;

use crate::error::CoreError;

/// Maximum canonical length for identity fields (`64`).
pub const MAX_IDENTITY_LENGTH: usize = 64;
/// Maximum canonical length for optional `provider_call_ref` metadata (`128`).
pub const MAX_PROVIDER_CALL_REF_LENGTH: usize = 128;
/// Maximum canonical length for a permission scope slug (`64`).
pub const MAX_SCOPE_LENGTH: usize = 64;
/// Maximum number of scopes allowed in a [`ScopeSet`] (`64`).
pub const MAX_ALLOWED_SCOPES: usize = 64;

fn has_control_whitespace_or_non_ascii(value: &str) -> bool {
    value.bytes().any(|b| !(33..=126).contains(&b))
}

fn validate_canonical_id(value: &str, field_name: &'static str) -> Result<(), CoreError> {
    if value.is_empty() {
        return Err(CoreError::InvalidIdentity {
            field_name,
            reason: "must not be empty",
        });
    }
    if value.len() > MAX_IDENTITY_LENGTH {
        return Err(CoreError::InvalidIdentity {
            field_name,
            reason: "exceeds maximum length of 64 characters",
        });
    }
    if has_control_whitespace_or_non_ascii(value) {
        return Err(CoreError::InvalidIdentity {
            field_name,
            reason: "must contain only printable ASCII characters without whitespace or control characters",
        });
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(CoreError::InvalidIdentity {
            field_name,
            reason: "must match ^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,63}$",
        });
    }
    Ok(())
}

fn validate_provider_call_ref_str(value: &str) -> Result<(), CoreError> {
    if value.is_empty() {
        return Err(CoreError::InvalidIdentity {
            field_name: "provider_call_ref",
            reason: "must not be an empty string",
        });
    }
    if value.len() > MAX_PROVIDER_CALL_REF_LENGTH {
        return Err(CoreError::InvalidIdentity {
            field_name: "provider_call_ref",
            reason: "exceeds maximum length of 128 characters",
        });
    }
    if has_control_whitespace_or_non_ascii(value) {
        return Err(CoreError::InvalidIdentity {
            field_name: "provider_call_ref",
            reason: "must contain only printable ASCII characters without whitespace or control characters",
        });
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
    {
        return Err(CoreError::InvalidIdentity {
            field_name: "provider_call_ref",
            reason: "must match ^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$",
        });
    }
    Ok(())
}

fn validate_scope_str(value: &str, field_name: &'static str) -> Result<(), CoreError> {
    if value.is_empty() {
        return Err(CoreError::InvalidScope {
            field_name,
            reason: "scope must not be empty",
        });
    }
    if value.len() > MAX_SCOPE_LENGTH {
        return Err(CoreError::InvalidScope {
            field_name,
            reason: "scope exceeds maximum length of 64 characters",
        });
    }
    if has_control_whitespace_or_non_ascii(value) {
        return Err(CoreError::InvalidScope {
            field_name,
            reason: "scope must contain only printable ASCII characters without whitespace or control characters",
        });
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_lowercase()
        || !bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b':' | b'-')
        })
    {
        return Err(CoreError::InvalidScope {
            field_name,
            reason: "scope must match ^[a-z][a-z0-9_.:-]{0,63}$ (lowercase ASCII slug)",
        });
    }
    Ok(())
}

fn validate_untrusted_claim_str(
    value: Option<&str>,
    field_name: &'static str,
    max_length: usize,
) -> Result<Option<String>, CoreError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Err(CoreError::InvalidIdentity {
            field_name,
            reason: "must not be empty when supplied",
        });
    }
    if raw.len() > max_length {
        return Err(CoreError::InvalidIdentity {
            field_name,
            reason: if max_length == MAX_PROVIDER_CALL_REF_LENGTH {
                "exceeds maximum length of 128 characters"
            } else {
                "exceeds maximum length of 64 characters"
            },
        });
    }
    if has_control_whitespace_or_non_ascii(raw) {
        return Err(CoreError::InvalidIdentity {
            field_name,
            reason: "must contain only printable ASCII characters without whitespace or control characters",
        });
    }
    Ok(Some(raw.to_owned()))
}

macro_rules! define_canonical_id {
    ($(#[$meta:meta])* $name:ident, $field:literal) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Validate and construct a canonical identifier without normalizing input.
            ///
            /// # Errors
            /// Returns [`CoreError::InvalidIdentity`] if validation fails.
            pub fn new(value: impl Into<String>) -> Result<Self, CoreError> {
                let raw = value.into();
                validate_canonical_id(&raw, $field)?;
                Ok(Self(raw))
            }

            /// Borrow the validated canonical string slice.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({:?})"), self.0)
            }
        }
    };
}

define_canonical_id!(
    /// Immutable canonical provider identifier.
    ProviderId,
    "provider_id"
);
define_canonical_id!(
    /// Immutable canonical tenant identifier.
    TenantId,
    "tenant_id"
);
define_canonical_id!(
    /// Immutable canonical single-connection attempt identifier.
    ConnectionId,
    "connection_id"
);
define_canonical_id!(
    /// Immutable canonical Gateway-trusted call/session identifier.
    CallId,
    "call_id"
);
define_canonical_id!(
    /// Immutable canonical Gateway-trusted principal identifier.
    PrincipalId,
    "principal_id"
);

/// Optional non-authoritative external provider call correlation reference.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProviderCallRef(String);

impl ProviderCallRef {
    /// Validate and construct a [`ProviderCallRef`].
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidIdentity`] if validation fails.
    pub fn new(value: impl Into<String>) -> Result<Self, CoreError> {
        let raw = value.into();
        validate_provider_call_ref_str(&raw)?;
        Ok(Self(raw))
    }

    /// Borrow the validated reference string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProviderCallRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for ProviderCallRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProviderCallRef({:?})", self.0)
    }
}

/// Immutable canonical lowercase ASCII permission scope slug.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PermissionScope(String);

impl PermissionScope {
    /// Validate and construct a [`PermissionScope`].
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidScope`] if validation fails.
    pub fn new(value: impl Into<String>) -> Result<Self, CoreError> {
        let raw = value.into();
        validate_scope_str(&raw, "allowed_scopes")?;
        Ok(Self(raw))
    }

    /// Borrow the validated scope string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PermissionScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for PermissionScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PermissionScope({:?})", self.0)
    }
}

/// Immutable, bounded collection of canonical [`PermissionScope`] values (`<= 64` items).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ScopeSet {
    scopes: BTreeSet<PermissionScope>,
}

impl ScopeSet {
    /// Construct an empty [`ScopeSet`].
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            scopes: BTreeSet::new(),
        }
    }

    /// Validate and materialize at most [`MAX_ALLOWED_SCOPES`] items from `iter`.
    ///
    /// Inspects at most `MAX_ALLOWED_SCOPES + 1` raw items before failing closed,
    /// matching Python `validate_scopes` bounded iteration semantics.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidScope`] if the input exceeds 64 items or any scope is invalid.
    pub fn from_strs<I, S>(iter: I, field_name: &'static str) -> Result<Self, CoreError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut scopes = BTreeSet::new();
        for (idx, item) in iter.into_iter().take(MAX_ALLOWED_SCOPES + 1).enumerate() {
            if idx >= MAX_ALLOWED_SCOPES {
                return Err(CoreError::InvalidScope {
                    field_name,
                    reason: "scope count exceeds maximum supported limit of 64",
                });
            }
            let raw = item.as_ref();
            validate_scope_str(raw, field_name)?;
            scopes.insert(PermissionScope(raw.to_owned()));
        }
        Ok(Self { scopes })
    }

    /// Number of unique scopes in this set.
    #[must_use]
    pub fn len(&self) -> usize {
        self.scopes.len()
    }

    /// Returns `true` if no scopes are granted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }

    /// Returns `true` if `scope` is present.
    #[must_use]
    pub fn contains(&self, scope: &PermissionScope) -> bool {
        self.scopes.contains(scope)
    }

    /// Returns `true` if every scope in `self` is also present in `other`.
    #[must_use]
    pub fn is_subset_of(&self, other: &Self) -> bool {
        self.scopes.is_subset(&other.scopes)
    }

    /// Iterate over scopes in deterministic lexicographical order.
    pub fn iter(&self) -> impl Iterator<Item = &PermissionScope> {
        self.scopes.iter()
    }
}

impl fmt::Debug for ScopeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.scopes.iter()).finish()
    }
}

/// Unverified external metadata presented by an inbound connection or payload.
///
/// Carries **zero** authorization authority. `Debug` intentionally redacts all
/// claim values so unverified strings cannot leak into logs or tracebacks.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct UntrustedConnectionClaims {
    claimed_provider_id: Option<String>,
    claimed_tenant_id: Option<String>,
    claimed_call_id: Option<String>,
    provider_call_ref: Option<String>,
    claimed_scopes: ScopeSet,
}

impl UntrustedConnectionClaims {
    /// Validate bounds and printable-ASCII constraints on untrusted claim metadata.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidIdentity`] or [`CoreError::InvalidScope`] on malformed claims.
    pub fn new<I, S>(
        claimed_provider_id: Option<&str>,
        claimed_tenant_id: Option<&str>,
        claimed_call_id: Option<&str>,
        provider_call_ref: Option<&str>,
        claimed_scopes: I,
    ) -> Result<Self, CoreError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Ok(Self {
            claimed_provider_id: validate_untrusted_claim_str(
                claimed_provider_id,
                "claimed_provider_id",
                MAX_IDENTITY_LENGTH,
            )?,
            claimed_tenant_id: validate_untrusted_claim_str(
                claimed_tenant_id,
                "claimed_tenant_id",
                MAX_IDENTITY_LENGTH,
            )?,
            claimed_call_id: validate_untrusted_claim_str(
                claimed_call_id,
                "claimed_call_id",
                MAX_IDENTITY_LENGTH,
            )?,
            provider_call_ref: validate_untrusted_claim_str(
                provider_call_ref,
                "provider_call_ref",
                MAX_PROVIDER_CALL_REF_LENGTH,
            )?,
            claimed_scopes: ScopeSet::from_strs(claimed_scopes, "claimed_scopes")?,
        })
    }

    /// Optional unverified provider identifier claim.
    #[must_use]
    pub fn claimed_provider_id(&self) -> Option<&str> {
        self.claimed_provider_id.as_deref()
    }

    /// Optional unverified tenant identifier claim.
    #[must_use]
    pub fn claimed_tenant_id(&self) -> Option<&str> {
        self.claimed_tenant_id.as_deref()
    }

    /// Optional unverified call identifier claim.
    #[must_use]
    pub fn claimed_call_id(&self) -> Option<&str> {
        self.claimed_call_id.as_deref()
    }

    /// Optional unverified external provider call reference.
    #[must_use]
    pub fn provider_call_ref(&self) -> Option<&str> {
        self.provider_call_ref.as_deref()
    }

    /// Bounded set of unverified requested scopes.
    #[must_use]
    pub const fn claimed_scopes(&self) -> &ScopeSet {
        &self.claimed_scopes
    }
}

impl fmt::Debug for UntrustedConnectionClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UntrustedConnectionClaims(<redacted-untrusted-claims>)")
    }
}

/// Authenticated provider identity produced by a server-side [`ProviderAuthenticatorPort`].
///
/// Authenticating a provider does **not** grant access to arbitrary tenants or calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderPrincipal {
    provider_id: ProviderId,
}

impl ProviderPrincipal {
    /// Construct a [`ProviderPrincipal`] from a validated [`ProviderId`].
    #[must_use]
    pub const fn new(provider_id: ProviderId) -> Self {
        Self { provider_id }
    }

    /// Authenticated canonical provider identifier.
    #[must_use]
    pub const fn provider_id(&self) -> &ProviderId {
        &self.provider_id
    }
}

/// Server-owned authorization decision binding a provider to a tenant, call, and scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantCallBinding {
    authorized_provider_id: ProviderId,
    tenant_id: TenantId,
    call_id: CallId,
    allowed_scopes: ScopeSet,
    provider_call_ref: Option<ProviderCallRef>,
}

impl TenantCallBinding {
    /// Construct a validated [`TenantCallBinding`].
    #[must_use]
    pub const fn new(
        authorized_provider_id: ProviderId,
        tenant_id: TenantId,
        call_id: CallId,
        allowed_scopes: ScopeSet,
        provider_call_ref: Option<ProviderCallRef>,
    ) -> Self {
        Self {
            authorized_provider_id,
            tenant_id,
            call_id,
            allowed_scopes,
            provider_call_ref,
        }
    }

    /// Authorized provider identifier for this binding.
    #[must_use]
    pub const fn authorized_provider_id(&self) -> &ProviderId {
        &self.authorized_provider_id
    }

    /// Server-authorized tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Server-authorized call identifier.
    #[must_use]
    pub const fn call_id(&self) -> &CallId {
        &self.call_id
    }

    /// Server-authorized immutable scope set.
    #[must_use]
    pub const fn allowed_scopes(&self) -> &ScopeSet {
        &self.allowed_scopes
    }

    /// Optional non-authoritative provider call reference.
    #[must_use]
    pub const fn provider_call_ref(&self) -> Option<&ProviderCallRef> {
        self.provider_call_ref.as_ref()
    }
}

/// Server-owned authorization decision binding a provider to a tenant, principal, and scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantPrincipalBinding {
    authorized_provider_id: ProviderId,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    allowed_scopes: ScopeSet,
}

impl TenantPrincipalBinding {
    /// Construct a validated [`TenantPrincipalBinding`].
    #[must_use]
    pub const fn new(
        authorized_provider_id: ProviderId,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        allowed_scopes: ScopeSet,
    ) -> Self {
        Self {
            authorized_provider_id,
            tenant_id,
            principal_id,
            allowed_scopes,
        }
    }

    /// Authorized provider identifier for this binding.
    #[must_use]
    pub const fn authorized_provider_id(&self) -> &ProviderId {
        &self.authorized_provider_id
    }

    /// Server-authorized tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Server-authorized principal identifier.
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Server-authorized immutable scope set.
    #[must_use]
    pub const fn allowed_scopes(&self) -> &ScopeSet {
        &self.allowed_scopes
    }
}

/// Immutable, server-verified connection and call security context.
///
/// **Trust boundary:** Fields are private and direct construction / direct binding are not part
/// of the public API; external callers must mint instances via
/// [`resolve_verified_connection_context`].
///
/// ```compile_fail
/// use kaiwen_core::identity::{
///     bind_verified_connection_context, CallId, ConnectionId, ProviderId, ProviderPrincipal,
///     ScopeSet, TenantCallBinding, TenantId,
/// };
///
/// let principal = ProviderPrincipal::new(ProviderId::new("synthetic").unwrap());
/// let binding = TenantCallBinding::new(
///     ProviderId::new("synthetic").unwrap(),
///     TenantId::new("tenant-a").unwrap(),
///     CallId::new("call-1").unwrap(),
///     ScopeSet::empty(),
///     None,
/// );
/// let _ = bind_verified_connection_context(
///     &principal,
///     &binding,
///     ConnectionId::new("conn-1").unwrap(),
///     None,
/// );
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedConnectionContext {
    provider_id: ProviderId,
    tenant_id: TenantId,
    connection_id: ConnectionId,
    call_id: CallId,
    allowed_scopes: ScopeSet,
    provider_call_ref: Option<ProviderCallRef>,
}

impl VerifiedConnectionContext {
    /// Verified provider identifier.
    #[must_use]
    pub const fn provider_id(&self) -> &ProviderId {
        &self.provider_id
    }

    /// Verified tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Verified transport connection identifier.
    #[must_use]
    pub const fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// Verified call identifier.
    #[must_use]
    pub const fn call_id(&self) -> &CallId {
        &self.call_id
    }

    /// Verified immutable scope set.
    #[must_use]
    pub const fn allowed_scopes(&self) -> &ScopeSet {
        &self.allowed_scopes
    }

    /// Optional non-authoritative provider call reference.
    #[must_use]
    pub const fn provider_call_ref(&self) -> Option<&ProviderCallRef> {
        self.provider_call_ref.as_ref()
    }

    /// Returns `true` if `scope` is granted in `allowed_scopes`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidScope`] if `scope` is not a valid canonical scope slug.
    pub fn has_scope(&self, scope: &str) -> Result<bool, CoreError> {
        validate_scope_str(scope, "scope")?;
        Ok(self
            .allowed_scopes
            .contains(&PermissionScope(scope.to_owned())))
    }

    /// Enforce that `scope` is granted in `allowed_scopes`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidScope`] for malformed scope strings or
    /// [`CoreError::IdentityAuthorization`] if the scope is not granted.
    pub fn require_scope(&self, scope: &str) -> Result<(), CoreError> {
        if !self.has_scope(scope)? {
            return Err(CoreError::IdentityAuthorization {
                reason:
                    "Required permission scope is not granted in this VerifiedConnectionContext",
            });
        }
        Ok(())
    }

    /// Enforce that a target operation matches this context's verified tenant (and optional call).
    ///
    /// # Errors
    /// Returns [`CoreError::IdentityAuthorization`] on cross-tenant or cross-call mismatch.
    pub fn require_tenant_and_call(
        &self,
        tenant_id: &TenantId,
        call_id: Option<&CallId>,
    ) -> Result<(), CoreError> {
        if tenant_id != &self.tenant_id {
            return Err(CoreError::IdentityAuthorization {
                reason:
                    "Cross-tenant access denied: target tenant_id does not match verified context",
            });
        }
        if let Some(target_call) = call_id {
            if target_call != &self.call_id {
                return Err(CoreError::IdentityAuthorization {
                    reason:
                        "Cross-call access denied: target call_id does not match verified context",
                });
            }
        }
        Ok(())
    }
}

impl fmt::Debug for VerifiedConnectionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedConnectionContext")
            .field("provider_id", &self.provider_id)
            .field("connection_id", &self.connection_id)
            .field("tenant_id", &"<redacted-tenant-id>")
            .field("call_id", &"<redacted-call-id>")
            .field("scope_count", &self.allowed_scopes.len())
            .finish_non_exhaustive()
    }
}

/// Immutable, server-verified connection and principal security context (no `call_id`).
///
/// **Trust boundary:** Fields are private and direct construction / direct binding are not part
/// of the public API; external callers must mint instances via
/// [`resolve_verified_principal_context`].
///
/// ```compile_fail
/// use kaiwen_core::identity::{
///     bind_verified_principal_context, ConnectionId, PrincipalId, ProviderId, ProviderPrincipal,
///     ScopeSet, TenantId, TenantPrincipalBinding,
/// };
///
/// let principal = ProviderPrincipal::new(ProviderId::new("events").unwrap());
/// let binding = TenantPrincipalBinding::new(
///     ProviderId::new("events").unwrap(),
///     TenantId::new("tenant-a").unwrap(),
///     PrincipalId::new("user-1").unwrap(),
///     ScopeSet::empty(),
/// );
/// let _ = bind_verified_principal_context(
///     &principal,
///     &binding,
///     ConnectionId::new("conn-1").unwrap(),
///     None,
/// );
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedPrincipalContext {
    provider_id: ProviderId,
    tenant_id: TenantId,
    connection_id: ConnectionId,
    principal_id: PrincipalId,
    allowed_scopes: ScopeSet,
}

impl VerifiedPrincipalContext {
    /// Verified provider identifier.
    #[must_use]
    pub const fn provider_id(&self) -> &ProviderId {
        &self.provider_id
    }

    /// Verified tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Verified transport connection identifier.
    #[must_use]
    pub const fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// Verified principal identifier.
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Verified immutable scope set.
    #[must_use]
    pub const fn allowed_scopes(&self) -> &ScopeSet {
        &self.allowed_scopes
    }

    /// Returns `true` if `scope` is granted in `allowed_scopes`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidScope`] if `scope` is not a valid canonical scope slug.
    pub fn has_scope(&self, scope: &str) -> Result<bool, CoreError> {
        validate_scope_str(scope, "scope")?;
        Ok(self
            .allowed_scopes
            .contains(&PermissionScope(scope.to_owned())))
    }

    /// Enforce that `scope` is granted in `allowed_scopes`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidScope`] for malformed scope strings or
    /// [`CoreError::IdentityAuthorization`] if the scope is not granted.
    pub fn require_scope(&self, scope: &str) -> Result<(), CoreError> {
        if !self.has_scope(scope)? {
            return Err(CoreError::IdentityAuthorization {
                reason: "Required permission scope is not granted in this VerifiedPrincipalContext",
            });
        }
        Ok(())
    }

    /// Enforce that a target operation matches this context's verified tenant (and optional principal).
    ///
    /// # Errors
    /// Returns [`CoreError::IdentityAuthorization`] on cross-tenant or cross-principal mismatch.
    pub fn require_tenant_and_principal(
        &self,
        tenant_id: &TenantId,
        principal_id: Option<&PrincipalId>,
    ) -> Result<(), CoreError> {
        if tenant_id != &self.tenant_id {
            return Err(CoreError::IdentityAuthorization {
                reason:
                    "Cross-tenant access denied: target tenant_id does not match verified context",
            });
        }
        if let Some(target_principal) = principal_id {
            if target_principal != &self.principal_id {
                return Err(CoreError::IdentityAuthorization {
                    reason: "Cross-principal access denied: target principal_id does not match verified context",
                });
            }
        }
        Ok(())
    }
}

impl fmt::Debug for VerifiedPrincipalContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedPrincipalContext")
            .field("provider_id", &self.provider_id)
            .field("connection_id", &self.connection_id)
            .field("tenant_id", &"<redacted-tenant-id>")
            .field("principal_id", &"<redacted-principal-id>")
            .field("scope_count", &self.allowed_scopes.len())
            .finish_non_exhaustive()
    }
}

/// Inbound port that authenticates an external transport connection's provider principal.
pub trait ProviderAuthenticatorPort {
    /// Authenticate the provider for `connection_id` or return [`CoreError::IdentityAuthorization`].
    ///
    /// # Errors
    /// Returns [`CoreError`] when provider authentication fails.
    fn authenticate_provider(
        &self,
        connection_id: &ConnectionId,
        claims: &UntrustedConnectionClaims,
    ) -> Result<ProviderPrincipal, CoreError>;
}

/// Application/policy port that authorizes a tenant, call, and scopes for an authenticated provider.
pub trait CallAuthorizationPort {
    /// Authorize a tenant/call binding for `principal` or return [`CoreError::IdentityAuthorization`].
    ///
    /// # Errors
    /// Returns [`CoreError`] when call authorization fails.
    fn authorize_call(
        &self,
        principal: &ProviderPrincipal,
        connection_id: &ConnectionId,
        claims: &UntrustedConnectionClaims,
    ) -> Result<TenantCallBinding, CoreError>;
}

/// Application/policy port that authorizes a tenant, principal, and scopes for an authenticated provider.
pub trait PrincipalAuthorizationPort {
    /// Authorize a tenant/principal binding for `principal` or return [`CoreError::IdentityAuthorization`].
    ///
    /// # Errors
    /// Returns [`CoreError`] when principal authorization fails.
    fn authorize_principal(
        &self,
        principal: &ProviderPrincipal,
        connection_id: &ConnectionId,
        claims: &UntrustedConnectionClaims,
    ) -> Result<TenantPrincipalBinding, CoreError>;
}

/// Internal binding step invoked exclusively by [`resolve_verified_connection_context`].
pub(crate) fn bind_verified_connection_context(
    principal: &ProviderPrincipal,
    binding: &TenantCallBinding,
    connection_id: ConnectionId,
    untrusted_claims: Option<&UntrustedConnectionClaims>,
) -> Result<VerifiedConnectionContext, CoreError> {
    if principal.provider_id() != binding.authorized_provider_id() {
        return Err(CoreError::IdentityAuthorization {
            reason: "Authenticated provider_id does not match binding.authorized_provider_id",
        });
    }

    if let Some(claims) = untrusted_claims {
        if let Some(claimed_provider) = claims.claimed_provider_id() {
            if claimed_provider != principal.provider_id().as_str() {
                return Err(CoreError::IdentityAuthorization {
                    reason: "Untrusted claimed_provider_id conflicts with authenticated provider principal",
                });
            }
        }
        if let Some(claimed_tenant) = claims.claimed_tenant_id() {
            if claimed_tenant != binding.tenant_id().as_str() {
                return Err(CoreError::IdentityAuthorization {
                    reason:
                        "Untrusted claimed_tenant_id conflicts with server-authorized tenant_id",
                });
            }
        }
        if let Some(claimed_call) = claims.claimed_call_id() {
            if claimed_call != binding.call_id().as_str() {
                return Err(CoreError::IdentityAuthorization {
                    reason: "Untrusted claimed_call_id conflicts with server-authorized call_id",
                });
            }
        }
        if !claims
            .claimed_scopes()
            .is_subset_of(binding.allowed_scopes())
        {
            return Err(CoreError::IdentityAuthorization {
                reason: "Untrusted claimed_scopes attempt to escalate beyond server-authorized allowed_scopes",
            });
        }
        if let (Some(claimed_ref), Some(bound_ref)) =
            (claims.provider_call_ref(), binding.provider_call_ref())
        {
            if claimed_ref != bound_ref.as_str() {
                return Err(CoreError::IdentityAuthorization {
                    reason: "Untrusted provider_call_ref conflicts with server-authorized provider_call_ref",
                });
            }
        }
    }

    Ok(VerifiedConnectionContext {
        provider_id: principal.provider_id().clone(),
        tenant_id: binding.tenant_id().clone(),
        connection_id,
        call_id: binding.call_id().clone(),
        allowed_scopes: binding.allowed_scopes().clone(),
        provider_call_ref: binding.provider_call_ref().cloned(),
    })
}

/// Internal binding step invoked exclusively by [`resolve_verified_principal_context`].
pub(crate) fn bind_verified_principal_context(
    principal: &ProviderPrincipal,
    binding: &TenantPrincipalBinding,
    connection_id: ConnectionId,
    untrusted_claims: Option<&UntrustedConnectionClaims>,
) -> Result<VerifiedPrincipalContext, CoreError> {
    if principal.provider_id() != binding.authorized_provider_id() {
        return Err(CoreError::IdentityAuthorization {
            reason: "Authenticated provider_id does not match binding.authorized_provider_id",
        });
    }

    if let Some(claims) = untrusted_claims {
        if let Some(claimed_provider) = claims.claimed_provider_id() {
            if claimed_provider != principal.provider_id().as_str() {
                return Err(CoreError::IdentityAuthorization {
                    reason: "Untrusted claimed_provider_id conflicts with authenticated provider principal",
                });
            }
        }
        if let Some(claimed_tenant) = claims.claimed_tenant_id() {
            if claimed_tenant != binding.tenant_id().as_str() {
                return Err(CoreError::IdentityAuthorization {
                    reason:
                        "Untrusted claimed_tenant_id conflicts with server-authorized tenant_id",
                });
            }
        }
        if !claims
            .claimed_scopes()
            .is_subset_of(binding.allowed_scopes())
        {
            return Err(CoreError::IdentityAuthorization {
                reason: "Untrusted claimed_scopes attempt to escalate beyond server-authorized allowed_scopes",
            });
        }
    }

    Ok(VerifiedPrincipalContext {
        provider_id: principal.provider_id().clone(),
        tenant_id: binding.tenant_id().clone(),
        connection_id,
        principal_id: binding.principal_id().clone(),
        allowed_scopes: binding.allowed_scopes().clone(),
    })
}

/// Authenticate provider first, authorize tenant/call second, and bind immutable context.
///
/// If `authenticate_provider` fails, `authorize_call` is never invoked.
///
/// # Errors
/// Returns [`CoreError`] if authentication, authorization, or binding fails.
pub fn resolve_verified_connection_context(
    authenticator: &dyn ProviderAuthenticatorPort,
    authorizer: &dyn CallAuthorizationPort,
    connection_id: ConnectionId,
    untrusted_claims: Option<&UntrustedConnectionClaims>,
) -> Result<VerifiedConnectionContext, CoreError> {
    let default_claims = UntrustedConnectionClaims::default();
    let claims = untrusted_claims.unwrap_or(&default_claims);
    let principal = authenticator.authenticate_provider(&connection_id, claims)?;
    let binding = authorizer.authorize_call(&principal, &connection_id, claims)?;
    bind_verified_connection_context(&principal, &binding, connection_id, Some(claims))
}

/// Authenticate provider first, authorize tenant/principal second, and bind immutable context.
///
/// If `authenticate_provider` fails, `authorize_principal` is never invoked.
///
/// # Errors
/// Returns [`CoreError`] if authentication, authorization, or binding fails.
pub fn resolve_verified_principal_context(
    authenticator: &dyn ProviderAuthenticatorPort,
    authorizer: &dyn PrincipalAuthorizationPort,
    connection_id: ConnectionId,
    untrusted_claims: Option<&UntrustedConnectionClaims>,
) -> Result<VerifiedPrincipalContext, CoreError> {
    let default_claims = UntrustedConnectionClaims::default();
    let claims = untrusted_claims.unwrap_or(&default_claims);
    let principal = authenticator.authenticate_provider(&connection_id, claims)?;
    let binding = authorizer.authorize_principal(&principal, &connection_id, claims)?;
    bind_verified_principal_context(&principal, &binding, connection_id, Some(claims))
}

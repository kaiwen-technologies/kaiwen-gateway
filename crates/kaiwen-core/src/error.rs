//! Secret-safe typed error taxonomy for `kaiwen-core` (`GW1.2`).
//!
//! Raw invalid identity values, scope inputs, and untrusted claims are
//! intentionally omitted from formatted error messages so accidentally supplied
//! tokens, credentials, or PII are never echoed into logs or test failures.

use std::error::Error;
use std::fmt;

/// Unified error type for `kaiwen-core` configuration, identity, and module registry operations.
#[derive(Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Configuration is malformed, out of range, or violates fail-closed policy.
    Configuration {
        /// Optional configuration field name that failed validation.
        field_name: Option<&'static str>,
        /// Sanitized explanation without raw secret values.
        message: String,
    },
    /// Module identifier violates canonical lowercase ASCII naming rules.
    InvalidModuleId {
        /// Sanitized explanation of the naming violation.
        reason: &'static str,
    },
    /// Module descriptor is malformed, out of bounds, or contains control characters.
    InvalidModuleDescriptor {
        /// Sanitized explanation of the descriptor violation.
        reason: String,
    },
    /// Module targets an unsupported Core contract version.
    UnsupportedContractVersion {
        /// Optional canonical module ID associated with the descriptor.
        module_id: Option<String>,
        /// Supported Core contract versions.
        supported_versions: &'static [&'static str],
    },
    /// Module ID is already registered in this `ModuleRegistry` instance.
    DuplicateModule {
        /// Canonical module ID that collided.
        module_id: String,
    },
    /// Module ID is not registered in this `ModuleRegistry` instance.
    ModuleNotRegistered {
        /// Canonical module ID that was not found.
        module_id: String,
    },
    /// Identity or external reference field is malformed or out of bounds.
    InvalidIdentity {
        /// Name of the identity field that failed validation.
        field_name: &'static str,
        /// Sanitized reason omitting raw input bytes/strings.
        reason: &'static str,
    },
    /// Permission scope or scope collection is malformed or exceeds bounds.
    InvalidScope {
        /// Name of the scope field that failed validation.
        field_name: &'static str,
        /// Sanitized reason omitting raw scope input.
        reason: &'static str,
    },
    /// Provider/tenant/call/principal binding or scope authorization failed.
    IdentityAuthorization {
        /// Sanitized authorization failure reason.
        reason: &'static str,
    },
    /// Connection ID already holds an active lease in this `AdmissionController`.
    /// Raw connection identifiers are intentionally omitted from formatted errors.
    DuplicateConnectionAdmission,
    /// Process-local global concurrent connection ceiling has been reached.
    GlobalCapacityExceeded {
        /// Configured global ceiling.
        limit: usize,
        /// Current active connection count.
        current: usize,
    },
    /// Process-local per-tenant concurrent connection ceiling has been reached.
    /// Raw tenant identifiers are intentionally omitted from formatted errors.
    TenantCapacityExceeded {
        /// Configured per-tenant ceiling.
        limit: usize,
        /// Current active connection count for the tenant.
        current: usize,
    },
    /// Capacity lease operation is invalid (for example, cross-controller lease misuse).
    InvalidLease {
        /// Sanitized reason omitting raw identifiers.
        reason: &'static str,
    },
    /// Internal admission lock was poisoned by a panic; controller fails closed without
    /// silently resetting accounting state.
    AdmissionStatePoisoned,
    /// Attempted an invalid state transition in the connection lifecycle state machine.
    InvalidConnectionTransition {
        /// Current canonical state name.
        from: &'static str,
        /// Requested canonical target state name.
        to: &'static str,
    },
    /// Connection lifecycle contract violation (for example, non-terminal outcome or
    /// claiming `CLOSED` with unverified termination).
    ConnectionLifecycle {
        /// Sanitized static reason omitting raw identifiers or exception text.
        reason: &'static str,
    },
    /// Operation rejected because the gateway instance is `DRAINING` or `STOPPED`.
    InstanceDraining,
    /// Attempted an invalid state transition in [`crate::draining::InstanceDrainState`].
    InvalidDrainTransition {
        /// Current canonical drain state name.
        from: &'static str,
        /// Requested canonical target drain state name.
        to: &'static str,
    },
    /// Internal drain orchestration failure (distinct from unresolved connection outcomes).
    DrainFailed {
        /// Sanitized static failure reason omitting raw identifiers.
        reason: &'static str,
    },
    /// Hook registration failed (invalid hook name, duplicate name, or registry capacity exceeded).
    HookRegistration {
        /// Sanitized static failure reason omitting raw identifiers.
        reason: &'static str,
    },
    /// Connection lifecycle was vetoed or aborted by a veto-only hook.
    HookVetoed {
        /// Canonical hook stage (`before_connect`, `after_authorize`, or `on_connected`).
        stage: &'static str,
        /// Sanitized finite veto reason omitting raw claims or identifiers.
        reason: &'static str,
    },
    /// Hook registry lock was poisoned by a panic; fails closed without bypassing policy.
    HookRegistryPoisoned,
}

impl CoreError {
    /// Construct a field-specific configuration error.
    #[must_use]
    pub fn config_field(field_name: &'static str, message: impl Into<String>) -> Self {
        Self::Configuration {
            field_name: Some(field_name),
            message: message.into(),
        }
    }

    /// Construct a general configuration error.
    #[must_use]
    pub fn config(message: impl Into<String>) -> Self {
        Self::Configuration {
            field_name: None,
            message: message.into(),
        }
    }
}

impl fmt::Display for CoreError {
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration {
                field_name: Some(field),
                message,
            } => write!(f, "Invalid CoreConfig.{field}: {message}"),
            Self::Configuration {
                field_name: None,
                message,
            } => write!(f, "Invalid CoreConfig: {message}"),
            Self::InvalidModuleId { reason } => write!(f, "Invalid module_id: {reason}"),
            Self::InvalidModuleDescriptor { reason } => {
                write!(f, "Invalid ModuleDescriptor: {reason}")
            }
            Self::UnsupportedContractVersion {
                module_id: Some(id),
                supported_versions,
            } => write!(
                f,
                "Unsupported Core contract version for module '{id}'; supported versions: {supported_versions:?}"
            ),
            Self::UnsupportedContractVersion {
                module_id: None,
                supported_versions,
            } => write!(
                f,
                "Unsupported Core contract version; supported versions: {supported_versions:?}"
            ),
            Self::DuplicateModule { module_id } => {
                write!(
                    f,
                    "Module '{module_id}' is already registered in this ModuleRegistry"
                )
            }
            Self::ModuleNotRegistered { module_id } => {
                write!(
                    f,
                    "Module '{module_id}' is not registered in this ModuleRegistry"
                )
            }
            Self::InvalidIdentity { field_name, reason } => {
                write!(f, "Invalid identity field '{field_name}': {reason}")
            }
            Self::InvalidScope { field_name, reason } => {
                write!(f, "Invalid scope in '{field_name}': {reason}")
            }
            Self::IdentityAuthorization { reason } => {
                write!(f, "Identity authorization failed: {reason}")
            }
            Self::DuplicateConnectionAdmission => {
                write!(
                    f,
                    "Connection admission rejected: duplicate active connection_id"
                )
            }
            Self::GlobalCapacityExceeded { limit, current } => {
                write!(
                    f,
                    "Connection admission rejected: global capacity exceeded ({current}/{limit})"
                )
            }
            Self::TenantCapacityExceeded { limit, current } => {
                write!(
                    f,
                    "Connection admission rejected: per-tenant capacity exceeded ({current}/{limit})"
                )
            }
            Self::InvalidLease { reason } => {
                write!(f, "Invalid admission lease: {reason}")
            }
            Self::AdmissionStatePoisoned => {
                write!(
                    f,
                    "Admission controller state is poisoned; failing closed without resetting accounting"
                )
            }
            Self::InvalidConnectionTransition { from, to } => {
                write!(
                    f,
                    "Invalid connection lifecycle transition from {from} to {to}"
                )
            }
            Self::ConnectionLifecycle { reason } => {
                write!(f, "Connection lifecycle error: {reason}")
            }
            Self::InstanceDraining => {
                write!(
                    f,
                    "Operation rejected: gateway instance is draining or stopped"
                )
            }
            Self::InvalidDrainTransition { from, to } => {
                write!(f, "Invalid instance drain transition from {from} to {to}")
            }
            Self::DrainFailed { reason } => {
                write!(f, "Instance drain orchestration failed: {reason}")
            }
            Self::HookRegistration { reason } => {
                write!(f, "Hook registration rejected: {reason}")
            }
            Self::HookVetoed { stage, reason } => {
                write!(f, "Connection vetoed at hook stage '{stage}': {reason}")
            }
            Self::HookRegistryPoisoned => {
                write!(f, "Hook registry state is poisoned; failing closed")
            }
        }
    }
}

impl fmt::Debug for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Delegate Debug to Display so error formatting stays secret-safe.
        write!(f, "CoreError({self})")
    }
}

impl Error for CoreError {}

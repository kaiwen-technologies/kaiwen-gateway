//! Provider-neutral module descriptors and instance-scoped [`ModuleRegistry`] (`G01`).
//!
//! Mirrors the authoritative Python contracts in `kaiwen_gateway.core.contracts` and
//! `kaiwen_gateway.core.registry`.
//!
//! **Parity note (`MAX_COMPOSED_MODULES = 64`):**
//! In Python, `MAX_COMPOSED_MODULES = 64` is enforced by `GatewayCore` composition
//! (`kaiwen_gateway.core.composition`), **not** by `ModuleRegistry.register()`.
//! This Rust `ModuleRegistry` preserves that exact separation; runtime module startup/shutdown
//! orchestration is intentionally deferred to subsequent `GW1` slices.

use std::collections::BTreeMap;
use std::fmt;

use crate::error::CoreError;
use crate::{is_supported_contract_version, CORE_CONTRACT_VERSION, SUPPORTED_CONTRACT_VERSIONS};

/// Maximum permitted `ModuleDescriptor::description` length in characters (`256`).
pub const MAX_DESCRIPTION_LENGTH: usize = 256;
/// Maximum modules accepted during `GatewayCore` composition (`64`), documented here for
/// parity traceability — **not** enforced inside [`ModuleRegistry::register`].
pub const MAX_COMPOSED_MODULES: usize = 64;

fn validate_module_id_str(value: &str) -> Result<(), CoreError> {
    if value.is_empty() {
        return Err(CoreError::InvalidModuleId {
            reason: "module_id must not be empty",
        });
    }
    if value.len() > 64 {
        return Err(CoreError::InvalidModuleId {
            reason: "module_id must match ^[a-z][a-z0-9_]{0,63}$ (up to 64 characters)",
        });
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_lowercase()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(CoreError::InvalidModuleId {
            reason: "module_id must match ^[a-z][a-z0-9_]{0,63}$ (lowercase ASCII letters, digits, or underscores, starting with a letter)",
        });
    }
    Ok(())
}

/// Canonical lowercase ASCII module identifier (`^[a-z][a-z0-9_]{0,63}$`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModuleId(String);

impl ModuleId {
    /// Validate and construct a canonical [`ModuleId`].
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidModuleId`] if `value` violates canonical naming rules.
    pub fn new(value: impl Into<String>) -> Result<Self, CoreError> {
        let raw = value.into();
        validate_module_id_str(&raw)?;
        Ok(Self(raw))
    }

    /// Borrow the canonical module identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ModuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for ModuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ModuleId({:?})", self.0)
    }
}

/// Validate a Core contract version string against [`SUPPORTED_CONTRACT_VERSIONS`].
///
/// # Errors
/// Returns [`CoreError::InvalidModuleDescriptor`] for empty/whitespace-padded strings or
/// [`CoreError::UnsupportedContractVersion`] for unknown contract versions.
pub fn validate_contract_version(
    contract_version: &str,
    module_id: Option<&ModuleId>,
) -> Result<(), CoreError> {
    if contract_version.trim().is_empty() {
        return Err(CoreError::InvalidModuleDescriptor {
            reason: "contract_version must be a non-empty str".to_owned(),
        });
    }
    if contract_version != contract_version.trim() {
        return Err(CoreError::InvalidModuleDescriptor {
            reason: "contract_version must not have leading or trailing whitespace".to_owned(),
        });
    }
    if !is_supported_contract_version(contract_version) {
        return Err(CoreError::UnsupportedContractVersion {
            module_id: module_id.map(|id| id.as_str().to_owned()),
            supported_versions: SUPPORTED_CONTRACT_VERSIONS,
        });
    }
    Ok(())
}

/// Immutable, validated metadata describing a Gateway module and its Core contract version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleDescriptor {
    module_id: ModuleId,
    contract_version: String,
    description: String,
}

impl ModuleDescriptor {
    /// Validate and construct a [`ModuleDescriptor`].
    ///
    /// # Errors
    /// Returns [`CoreError`] if `module_id`, `contract_version`, or `description` is invalid.
    pub fn new(
        module_id: impl Into<String>,
        contract_version: impl Into<String>,
        description: impl Into<String>,
    ) -> Result<Self, CoreError> {
        let id = ModuleId::new(module_id)?;
        let version = contract_version.into();
        validate_contract_version(&version, Some(&id))?;

        let desc = description.into();
        let char_count = desc.chars().count();
        if char_count > MAX_DESCRIPTION_LENGTH {
            return Err(CoreError::InvalidModuleDescriptor {
                reason: format!(
                    "ModuleDescriptor.description for '{}' exceeds {MAX_DESCRIPTION_LENGTH} characters ({char_count})",
                    id.as_str()
                ),
            });
        }
        if desc
            .chars()
            .any(|ch| (ch as u32) < 32 || (ch as u32) == 127)
        {
            return Err(CoreError::InvalidModuleDescriptor {
                reason: format!(
                    "ModuleDescriptor.description for '{}' must not contain control characters",
                    id.as_str()
                ),
            });
        }

        Ok(Self {
            module_id: id,
            contract_version: version,
            description: desc,
        })
    }

    /// Convenience constructor using the default [`CORE_CONTRACT_VERSION`].
    ///
    /// # Errors
    /// Returns [`CoreError`] if `module_id` or `description` is invalid.
    pub fn with_default_contract(
        module_id: impl Into<String>,
        description: impl Into<String>,
    ) -> Result<Self, CoreError> {
        Self::new(module_id, CORE_CONTRACT_VERSION, description)
    }

    /// Validated canonical module identifier.
    #[must_use]
    pub const fn module_id(&self) -> &ModuleId {
        &self.module_id
    }

    /// Validated Core contract version string.
    #[must_use]
    pub fn contract_version(&self) -> &str {
        &self.contract_version
    }

    /// Validated module description.
    #[must_use]
    pub fn description(&self) -> &str {
        &self.description
    }
}

/// Explicit, instance-scoped registry of validated [`ModuleDescriptor`]s preserving
/// deterministic registration order and atomic rejection on duplicate IDs.
#[derive(Debug, Clone, Default)]
pub struct ModuleRegistry {
    ordered: Vec<ModuleDescriptor>,
    index: BTreeMap<ModuleId, usize>,
}

impl ModuleRegistry {
    /// Construct an empty, instance-scoped [`ModuleRegistry`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ordered: Vec::new(),
            index: BTreeMap::new(),
        }
    }

    /// Register a validated [`ModuleDescriptor`] under its canonical `module_id`.
    ///
    /// Failed registrations never mutate existing entries.
    ///
    /// # Errors
    /// Returns [`CoreError::DuplicateModule`] if `descriptor.module_id()` is already registered.
    pub fn register(
        &mut self,
        descriptor: ModuleDescriptor,
    ) -> Result<&ModuleDescriptor, CoreError> {
        let id = descriptor.module_id().clone();
        if self.index.contains_key(&id) {
            return Err(CoreError::DuplicateModule {
                module_id: id.as_str().to_owned(),
            });
        }
        let pos = self.ordered.len();
        self.ordered.push(descriptor);
        self.index.insert(id, pos);
        Ok(&self.ordered[pos])
    }

    /// Return the registered descriptor for `module_id` or [`CoreError::ModuleNotRegistered`].
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidModuleId`] if `module_id` is malformed or
    /// [`CoreError::ModuleNotRegistered`] if not registered.
    pub fn get(&self, module_id: &str) -> Result<&ModuleDescriptor, CoreError> {
        let id = ModuleId::new(module_id)?;
        let Some(&pos) = self.index.get(&id) else {
            return Err(CoreError::ModuleNotRegistered {
                module_id: id.as_str().to_owned(),
            });
        };
        Ok(&self.ordered[pos])
    }

    /// Return the registered descriptor for `module_id`, or `None` if not registered.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidModuleId`] if `module_id` is malformed.
    pub fn find(&self, module_id: &str) -> Result<Option<&ModuleDescriptor>, CoreError> {
        let id = ModuleId::new(module_id)?;
        Ok(self.index.get(&id).map(|&pos| &self.ordered[pos]))
    }

    /// Return `true` if a valid `module_id` is registered in this instance.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidModuleId`] if `module_id` is malformed.
    pub fn contains(&self, module_id: &str) -> Result<bool, CoreError> {
        let id = ModuleId::new(module_id)?;
        Ok(self.index.contains_key(&id))
    }

    /// Registered module IDs in deterministic registration order.
    #[must_use]
    pub fn module_ids(&self) -> Vec<&ModuleId> {
        self.ordered
            .iter()
            .map(ModuleDescriptor::module_id)
            .collect()
    }

    /// Registered module descriptors in deterministic registration order.
    #[must_use]
    pub fn descriptors(&self) -> &[ModuleDescriptor] {
        &self.ordered
    }

    /// Number of registered modules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ordered.len()
    }

    /// Returns `true` if no modules are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ordered.is_empty()
    }
}

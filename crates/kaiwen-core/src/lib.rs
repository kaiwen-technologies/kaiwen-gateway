//! Framework-independent Rust core contracts for Kaiwen Gateway (`GW1.1` + `GW1.2` + `GW1.3-A` + `GW1.3-B1`).
//!
//! Enforces `#![forbid(unsafe_code)]` and zero external runtime dependencies (`D10` Option 1).
//! `InstanceDrainCoordinator`, `DrainReport`, bounded-cardinality telemetry/readiness (`GW1.3-B2`),
//! hooks, and fake transport harnesses (`GW1.4`) are deferred to separately authorized slices.

#![forbid(unsafe_code)]

pub mod admission;
pub mod config;
pub mod error;
pub mod identity;
pub mod lifecycle;
pub mod registry;
pub mod security;
pub mod supervisor;

/// Core module contract version aligned with Python `kaiwen_gateway.core.CORE_CONTRACT_VERSION`.
pub const CORE_CONTRACT_VERSION: &str = "1.0";

/// Supported Core module contract versions aligned with Python `SUPPORTED_CONTRACT_VERSIONS`.
pub const SUPPORTED_CONTRACT_VERSIONS: &[&str] = &[CORE_CONTRACT_VERSION];

/// Rust `kaiwen-core` crate version (independent of Python package and wire protocol versions).
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns `true` if `version` is supported by this Core contract implementation.
#[must_use]
pub fn is_supported_contract_version(version: &str) -> bool {
    SUPPORTED_CONTRACT_VERSIONS.contains(&version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_contract_version_matches_v1_baseline() {
        assert_eq!(CORE_CONTRACT_VERSION, "1.0");
        assert_eq!(SUPPORTED_CONTRACT_VERSIONS, &["1.0"]);
        assert!(is_supported_contract_version("1.0"));
    }

    #[test]
    fn rejects_unsupported_contract_versions() {
        assert!(!is_supported_contract_version(""));
        assert!(!is_supported_contract_version("0.9"));
        assert!(!is_supported_contract_version("2.0"));
        assert!(!is_supported_contract_version("1.0 "));
    }

    #[test]
    fn crate_version_is_non_empty() {
        assert_ne!(CRATE_VERSION, "");
    }
}

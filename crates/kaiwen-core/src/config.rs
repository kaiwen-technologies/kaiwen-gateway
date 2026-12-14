//! Framework-independent, immutable, and fail-closed Core configuration model (`G01`).
//!
//! Mirrors the authoritative Python implementation in `kaiwen_gateway.core.config`
//! with zero environment, filesystem, or network side effects.

use std::collections::BTreeMap;

use crate::error::CoreError;

/// Default instance name (`"default"`).
pub const DEFAULT_INSTANCE_NAME: &str = "default";
/// Default process-local global concurrent connection ceiling (`25`).
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: u32 = 25;
/// Default process-local per-tenant concurrent connection ceiling (`10`).
pub const DEFAULT_MAX_CONNECTIONS_PER_TENANT: u32 = 10;
/// Maximum permitted configured connection limit (`10_000`).
pub const MAX_CONFIGURED_CONNECTIONS: u32 = 10_000;
/// Maximum permitted `instance_name` length in ASCII bytes (`64`).
pub const MAX_INSTANCE_NAME_LENGTH: usize = 64;

/// Fail-closed default Voice ingress mode (`"disabled"`).
pub const INGRESS_MODE_DISABLED: &str = "disabled";
/// Synthetic local Voice ingress mode (`"synthetic"`).
pub const INGRESS_MODE_SYNTHETIC: &str = "synthetic";
/// Supported Voice ingress mode strings.
pub const SUPPORTED_INGRESS_MODES: &[&str] = &[INGRESS_MODE_DISABLED, INGRESS_MODE_SYNTHETIC];

/// Fail-closed default Events ingress mode (`"disabled"`).
pub const EVENTS_INGRESS_MODE_DISABLED: &str = "disabled";
/// Authenticated Events ingress mode (`"authenticated"`).
pub const EVENTS_INGRESS_MODE_AUTHENTICATED: &str = "authenticated";
/// Supported Events ingress mode strings.
pub const SUPPORTED_EVENTS_INGRESS_MODES: &[&str] = &[
    EVENTS_INGRESS_MODE_DISABLED,
    EVENTS_INGRESS_MODE_AUTHENTICATED,
];

/// Supported Voice ingress policy modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IngressMode {
    /// Fail-closed default: inbound Voice ingress disabled.
    #[default]
    Disabled,
    /// Explicit synthetic test/local Voice ingress.
    Synthetic,
}

impl IngressMode {
    /// Canonical wire/config string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => INGRESS_MODE_DISABLED,
            Self::Synthetic => INGRESS_MODE_SYNTHETIC,
        }
    }

    /// Parse a canonical Voice ingress mode string (fail-closed on unknown values).
    ///
    /// # Errors
    /// Returns [`CoreError::Configuration`] when `value` is not `"disabled"` or `"synthetic"`.
    pub fn parse(value: &str) -> Result<Self, CoreError> {
        match value {
            INGRESS_MODE_DISABLED => Ok(Self::Disabled),
            INGRESS_MODE_SYNTHETIC => Ok(Self::Synthetic),
            _ => Err(CoreError::config_field(
                "ingress_mode",
                "Unsupported ingress_mode; external/public ingress fails closed in Gateway Core \
                 until an authenticated transport and TLS boundary are configured \
                 (allowed: [\"disabled\", \"synthetic\"])",
            )),
        }
    }
}

/// Supported Events ingress policy modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EventsIngressMode {
    /// Fail-closed default: inbound Events ingress disabled.
    #[default]
    Disabled,
    /// Explicit authenticated Events ingress (`/ws/events/v1`).
    Authenticated,
}

impl EventsIngressMode {
    /// Canonical wire/config string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => EVENTS_INGRESS_MODE_DISABLED,
            Self::Authenticated => EVENTS_INGRESS_MODE_AUTHENTICATED,
        }
    }

    /// Parse a canonical Events ingress mode string (fail-closed on unknown values).
    ///
    /// # Errors
    /// Returns [`CoreError::Configuration`] when `value` is not `"disabled"` or `"authenticated"`.
    pub fn parse(value: &str) -> Result<Self, CoreError> {
        match value {
            EVENTS_INGRESS_MODE_DISABLED => Ok(Self::Disabled),
            EVENTS_INGRESS_MODE_AUTHENTICATED => Ok(Self::Authenticated),
            _ => Err(CoreError::config_field(
                "events_ingress_mode",
                "Unsupported events_ingress_mode (allowed: [\"authenticated\", \"disabled\"])",
            )),
        }
    }
}

/// Untyped configuration input value used by [`CoreConfig::from_mapping`] to enforce
/// strict type checking (including rejecting booleans passed as integers) without
/// echoing caller-controlled labels into error messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigValue {
    /// String value.
    Str(String),
    /// Signed 64-bit integer value.
    Int(i64),
    /// Boolean value (explicitly rejected for integer connection-limit fields).
    Bool(bool),
    /// Any unsupported value type (null, float, array, object, etc.).
    Unsupported,
}

/// Immutable, validated configuration for a single Gateway Core instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreConfig {
    instance_name: String,
    max_concurrent_connections: u32,
    max_connections_per_tenant: u32,
    ingress_mode: IngressMode,
    events_ingress_mode: EventsIngressMode,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            instance_name: DEFAULT_INSTANCE_NAME.to_owned(),
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
            max_connections_per_tenant: DEFAULT_MAX_CONNECTIONS_PER_TENANT,
            ingress_mode: IngressMode::Disabled,
            events_ingress_mode: EventsIngressMode::Disabled,
        }
    }
}

impl CoreConfig {
    /// Construct and validate an immutable [`CoreConfig`].
    ///
    /// # Errors
    /// Returns [`CoreError::Configuration`] if any field violates canonical format,
    /// bounds, or `max_connections_per_tenant <= max_concurrent_connections`.
    pub fn new(
        instance_name: impl Into<String>,
        max_concurrent_connections: u32,
        max_connections_per_tenant: u32,
        ingress_mode: IngressMode,
        events_ingress_mode: EventsIngressMode,
    ) -> Result<Self, CoreError> {
        let candidate = Self {
            instance_name: instance_name.into(),
            max_concurrent_connections,
            max_connections_per_tenant,
            ingress_mode,
            events_ingress_mode,
        };
        validate_core_config(&candidate)?;
        Ok(candidate)
    }

    /// Construct and validate a [`CoreConfig`] from an explicit key-value map.
    ///
    /// Unknown keys, invalid value types, and booleans passed as integers fail closed
    /// with [`CoreError::Configuration`].
    ///
    /// # Errors
    /// Returns [`CoreError::Configuration`] on any unknown key, type mismatch, or invalid value.
    pub fn from_mapping(entries: &BTreeMap<String, ConfigValue>) -> Result<Self, CoreError> {
        const ALLOWED_KEYS: &[&str] = &[
            "instance_name",
            "max_concurrent_connections",
            "max_connections_per_tenant",
            "ingress_mode",
            "events_ingress_mode",
        ];

        let unknown_count = entries
            .keys()
            .map(String::as_str)
            .filter(|k| !ALLOWED_KEYS.contains(k))
            .count();
        if unknown_count > 0 {
            return Err(CoreError::config(format!(
                "Unknown or unsupported configuration key(s) rejected (fail-closed; count: {unknown_count})"
            )));
        }

        let instance_name = match entries.get("instance_name") {
            None => DEFAULT_INSTANCE_NAME.to_owned(),
            Some(ConfigValue::Str(s)) => s.clone(),
            Some(other) => {
                return Err(CoreError::config_field(
                    "instance_name",
                    format!("instance_name must be a str, got {}", value_kind(other)),
                ));
            }
        };

        let max_concurrent_connections = parse_limit_entry(
            entries.get("max_concurrent_connections"),
            "max_concurrent_connections",
            DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        )?;

        let max_connections_per_tenant = parse_limit_entry(
            entries.get("max_connections_per_tenant"),
            "max_connections_per_tenant",
            DEFAULT_MAX_CONNECTIONS_PER_TENANT,
        )?;

        let ingress_mode = match entries.get("ingress_mode") {
            None => IngressMode::Disabled,
            Some(ConfigValue::Str(s)) => IngressMode::parse(s)?,
            Some(other) => {
                return Err(CoreError::config_field(
                    "ingress_mode",
                    format!("ingress_mode must be a str, got {}", value_kind(other)),
                ));
            }
        };

        let events_ingress_mode = match entries.get("events_ingress_mode") {
            None => EventsIngressMode::Disabled,
            Some(ConfigValue::Str(s)) => EventsIngressMode::parse(s)?,
            Some(other) => {
                return Err(CoreError::config_field(
                    "events_ingress_mode",
                    format!(
                        "events_ingress_mode must be a str, got {}",
                        value_kind(other)
                    ),
                ));
            }
        };

        Self::new(
            instance_name,
            max_concurrent_connections,
            max_connections_per_tenant,
            ingress_mode,
            events_ingress_mode,
        )
    }

    /// Configured instance name.
    #[must_use]
    pub fn instance_name(&self) -> &str {
        &self.instance_name
    }

    /// Configured process-local global concurrent connection ceiling.
    #[must_use]
    pub const fn max_concurrent_connections(&self) -> u32 {
        self.max_concurrent_connections
    }

    /// Configured process-local per-tenant concurrent connection ceiling.
    #[must_use]
    pub const fn max_connections_per_tenant(&self) -> u32 {
        self.max_connections_per_tenant
    }

    /// Configured Voice ingress mode.
    #[must_use]
    pub const fn ingress_mode(&self) -> IngressMode {
        self.ingress_mode
    }

    /// Configured Events ingress mode.
    #[must_use]
    pub const fn events_ingress_mode(&self) -> EventsIngressMode {
        self.events_ingress_mode
    }
}

/// Validate that `config` satisfies all canonical [`CoreConfig`] invariants.
///
/// # Errors
/// Returns [`CoreError::Configuration`] on any validation failure.
pub fn validate_core_config(config: &CoreConfig) -> Result<(), CoreError> {
    validate_instance_name(&config.instance_name)?;
    validate_connection_limit(
        config.max_concurrent_connections,
        "max_concurrent_connections",
    )?;
    validate_connection_limit(
        config.max_connections_per_tenant,
        "max_connections_per_tenant",
    )?;
    if config.max_connections_per_tenant > config.max_concurrent_connections {
        return Err(CoreError::config_field(
            "max_connections_per_tenant",
            format!(
                "max_connections_per_tenant ({}) must not exceed max_concurrent_connections ({})",
                config.max_connections_per_tenant, config.max_concurrent_connections
            ),
        ));
    }
    Ok(())
}

fn validate_instance_name(value: &str) -> Result<(), CoreError> {
    if value.is_empty() || value.trim() != value {
        return Err(CoreError::config_field(
            "instance_name",
            "instance_name must be a non-empty string without leading or trailing whitespace",
        ));
    }
    if value.len() > MAX_INSTANCE_NAME_LENGTH {
        return Err(CoreError::config_field(
            "instance_name",
            format!(
                "instance_name exceeds {MAX_INSTANCE_NAME_LENGTH} characters ({})",
                value.len()
            ),
        ));
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CoreError::config_field(
            "instance_name",
            "instance_name must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$",
        ));
    }
    Ok(())
}

fn validate_connection_limit(value: u32, field_name: &'static str) -> Result<(), CoreError> {
    if !(1..=MAX_CONFIGURED_CONNECTIONS).contains(&value) {
        return Err(CoreError::config_field(
            field_name,
            format!("{field_name} must be between 1 and {MAX_CONFIGURED_CONNECTIONS}, got {value}"),
        ));
    }
    Ok(())
}

fn parse_limit_entry(
    entry: Option<&ConfigValue>,
    field_name: &'static str,
    default_value: u32,
) -> Result<u32, CoreError> {
    match entry {
        None => Ok(default_value),
        Some(ConfigValue::Int(raw)) => {
            if *raw < 1 || *raw > i64::from(MAX_CONFIGURED_CONNECTIONS) {
                return Err(CoreError::config_field(
                    field_name,
                    format!(
                        "{field_name} must be between 1 and {MAX_CONFIGURED_CONNECTIONS}, got {raw}"
                    ),
                ));
            }
            u32::try_from(*raw).map_err(|_| {
                CoreError::config_field(field_name, format!("{field_name} is out of range for u32"))
            })
        }
        Some(other) => Err(CoreError::config_field(
            field_name,
            format!(
                "{field_name} must be an int (not bool), got {}",
                value_kind(other)
            ),
        )),
    }
}

const fn value_kind(value: &ConfigValue) -> &'static str {
    match value {
        ConfigValue::Str(_) => "str",
        ConfigValue::Int(_) => "int",
        ConfigValue::Bool(_) => "bool",
        ConfigValue::Unsupported => "unsupported",
    }
}

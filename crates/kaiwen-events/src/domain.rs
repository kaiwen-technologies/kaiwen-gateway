//! Canonical `G06` Events domain contracts, validators, and bounded limits.
//!
//! Preserves exact wire/schema parity with `src/kaiwen_gateway/modules/events/domain.py`.

use kaiwen_core::identity::{PrincipalId, TenantId};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::EventsError;

/// Canonical Events wire protocol version (`"v1"`).
pub const EVENTS_PROTOCOL_VERSION: &str = "v1";
/// Maximum serialized UTF-8 event frame size (`65,536` bytes = 64 KiB).
pub const DEFAULT_MAX_EVENT_BYTES: usize = 65_536;
/// Maximum JSON nesting depth (`16`, with root payload object at depth 1).
pub const DEFAULT_MAX_JSON_DEPTH: usize = 16;
/// Maximum subscriptions permitted per subscriber connection (`32`).
pub const DEFAULT_MAX_SUBSCRIPTIONS_PER_CONNECTION: usize = 32;
/// Maximum queued outbound events per subscriber connection (`128`).
pub const DEFAULT_MAX_QUEUED_EVENTS_PER_CONNECTION: usize = 128;
/// Maximum queued outbound bytes per subscriber connection (`1,048,576` bytes = 1 MiB).
pub const DEFAULT_MAX_QUEUED_BYTES_PER_CONNECTION: usize = 1_048_576;
/// Global queued outbound byte budget across all connections (`33,554,432` bytes = 32 MiB).
pub const DEFAULT_GLOBAL_QUEUED_BYTES_BUDGET: usize = 33_554_432;

/// Maximum length of `event_id` (`128`).
pub const DEFAULT_MAX_EVENT_ID_LENGTH: usize = 128;
/// Maximum length of `event_type` (`96`).
pub const DEFAULT_MAX_EVENT_TYPE_LENGTH: usize = 96;
/// Maximum length of `topic` and `topic_pattern` (`128`).
pub const DEFAULT_MAX_TOPIC_LENGTH: usize = 128;
/// Maximum length of `correlation_id` (`128`).
pub const DEFAULT_MAX_CORRELATION_ID_LENGTH: usize = 128;

/// Policy applied when a subscriber connection's bounded outbound queue overflows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlowConsumerPolicy {
    /// Close the slow subscriber connection and release all queued bytes.
    DisconnectSlowConsumer,
    /// Evict oldest queued envelopes until the new envelope fits (or drop if oversized).
    DropOldest,
}

/// Outcome of attempting to enqueue an event to a single subscriber connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventDeliveryOutcome {
    /// Event was enqueued cleanly.
    Delivered,
    /// Oldest or incoming event was dropped under `DropOldest` policy.
    DroppedSlowConsumer,
    /// Slow subscriber was disconnected under `DisconnectSlowConsumer` policy.
    DisconnectedSlowConsumer,
}

/// Validate canonical `event_id` (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`).
///
/// # Errors
/// Returns [`EventsError::InvalidEvent`] if `value` violates syntax or length bounds.
pub fn validate_event_id(value: &str) -> Result<(), EventsError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > DEFAULT_MAX_EVENT_ID_LENGTH {
        return Err(EventsError::InvalidEvent {
            reason: "event_id must be 1-128 characters",
        });
    }
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(EventsError::InvalidEvent {
            reason: "event_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$",
        });
    }
    Ok(())
}

/// Validate canonical dot-delimited lowercase `event_type`
/// (`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,4}$`, <= 96 chars).
///
/// # Errors
/// Returns [`EventsError::InvalidEvent`] if `value` violates syntax or length bounds.
pub fn validate_event_type(value: &str) -> Result<(), EventsError> {
    if value.is_empty() || value.len() > DEFAULT_MAX_EVENT_TYPE_LENGTH {
        return Err(EventsError::InvalidEvent {
            reason: "event_type must be 1-96 characters",
        });
    }
    let segments: Vec<&str> = value.split('.').collect();
    if segments.len() < 2 || segments.len() > 5 {
        return Err(EventsError::InvalidEvent {
            reason: "event_type must have 2-5 dot-delimited lowercase segments",
        });
    }
    for seg in segments {
        let bytes = seg.as_bytes();
        if bytes.is_empty()
            || !bytes[0].is_ascii_lowercase()
            || !bytes[1..]
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
        {
            return Err(EventsError::InvalidEvent {
                reason: "event_type segment must match ^[a-z][a-z0-9_]*$",
            });
        }
    }
    Ok(())
}

/// Validate an exact publish/subscription topic (`^[a-z0-9][a-z0-9._-]{0,127}$`, wildcards forbidden).
///
/// # Errors
/// Returns [`EventsError::InvalidEvent`] if `value` violates syntax or length bounds.
pub fn validate_topic(value: &str) -> Result<(), EventsError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > DEFAULT_MAX_TOPIC_LENGTH {
        return Err(EventsError::InvalidEvent {
            reason: "topic must be 1-128 characters",
        });
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    {
        return Err(EventsError::InvalidEvent {
            reason: "topic must match ^[a-z0-9][a-z0-9._-]{0,127}$",
        });
    }
    Ok(())
}

/// Validate a subscription topic pattern (exact topic or `<prefix>.*`).
///
/// Bare `*` and mid-string wildcards are strictly rejected.
///
/// # Errors
/// Returns [`EventsError::InvalidEvent`] if `value` is not a valid exact topic or `<prefix>.*`.
pub fn validate_topic_pattern(value: &str) -> Result<(), EventsError> {
    if value.is_empty() || value.len() > DEFAULT_MAX_TOPIC_LENGTH {
        return Err(EventsError::InvalidEvent {
            reason: "topic_pattern must be 1-128 characters",
        });
    }
    if let Some(prefix) = value.strip_suffix(".*") {
        let bytes = prefix.as_bytes();
        if bytes.is_empty() || bytes.len() > DEFAULT_MAX_TOPIC_LENGTH - 2 {
            return Err(EventsError::InvalidEvent {
                reason: "wildcard topic_pattern must have a non-empty prefix before '.*'",
            });
        }
        if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
            || !bytes[1..].iter().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
        {
            return Err(EventsError::InvalidEvent {
                reason: "wildcard prefix must match ^[a-z0-9][a-z0-9._-]{0,125}$",
            });
        }
        return Ok(());
    }
    if value.contains('*') {
        return Err(EventsError::InvalidEvent {
            reason: "topic_pattern only supports a single trailing '.*' wildcard",
        });
    }
    validate_topic(value)
}

/// Return `true` if a validated exact `topic` matches a validated `topic_pattern`.
#[must_use]
pub fn topic_matches_pattern(topic: &str, topic_pattern: &str) -> bool {
    if let Some(prefix) = topic_pattern.strip_suffix('*') {
        // `prefix` retains the trailing '.' from `<prefix>.*`.
        topic.starts_with(prefix)
    } else {
        topic == topic_pattern
    }
}

/// Validate optional `correlation_id` (`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`).
///
/// # Errors
/// Returns [`EventsError::InvalidEvent`] if `value` violates syntax or length bounds.
pub fn validate_correlation_id(value: &str) -> Result<(), EventsError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > DEFAULT_MAX_CORRELATION_ID_LENGTH {
        return Err(EventsError::InvalidEvent {
            reason: "correlation_id must be 1-128 characters",
        });
    }
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
    {
        return Err(EventsError::InvalidEvent {
            reason: "correlation_id must match ^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$",
        });
    }
    Ok(())
}

/// Parsed UTC timestamp components for strict calendar validation and monotonic comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ParsedUtcTimestamp {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    nanos: u32,
}

fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn parse_utc_timestamp(value: &str) -> Result<ParsedUtcTimestamp, EventsError> {
    let core = value
        .strip_suffix('Z')
        .or_else(|| value.strip_suffix("+00:00"))
        .ok_or(EventsError::InvalidEvent {
            reason: "timestamp must explicitly specify UTC ('Z' or '+00:00')",
        })?;
    let (date_part, time_part) = core
        .split_once('T')
        .or_else(|| core.split_once('t'))
        .ok_or(EventsError::InvalidEvent {
            reason: "timestamp must contain ISO-8601 'T' separator",
        })?;
    if date_part.len() != 10 {
        return Err(EventsError::InvalidEvent {
            reason: "timestamp date must be YYYY-MM-DD",
        });
    }
    let db = date_part.as_bytes();
    if db[4] != b'-'
        || db[7] != b'-'
        || !db[0..4].iter().all(u8::is_ascii_digit)
        || !db[5..7].iter().all(u8::is_ascii_digit)
        || !db[8..10].iter().all(u8::is_ascii_digit)
    {
        return Err(EventsError::InvalidEvent {
            reason: "timestamp date must be ASCII digits YYYY-MM-DD",
        });
    }
    let year: u16 = date_part[0..4]
        .parse()
        .map_err(|_| EventsError::InvalidEvent {
            reason: "timestamp year invalid",
        })?;
    let month: u8 = date_part[5..7]
        .parse()
        .map_err(|_| EventsError::InvalidEvent {
            reason: "timestamp month invalid",
        })?;
    let day: u8 = date_part[8..10]
        .parse()
        .map_err(|_| EventsError::InvalidEvent {
            reason: "timestamp day invalid",
        })?;
    if year < 1970 || !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return Err(EventsError::InvalidEvent {
            reason: "timestamp calendar date out of range",
        });
    }
    let (hms, frac) = match time_part.split_once('.') {
        Some((h, f)) => (h, Some(f)),
        None => (time_part, None),
    };
    if hms.len() != 8 {
        return Err(EventsError::InvalidEvent {
            reason: "timestamp time must be HH:MM:SS",
        });
    }
    let tb = hms.as_bytes();
    if tb[2] != b':'
        || tb[5] != b':'
        || !tb[0..2].iter().all(u8::is_ascii_digit)
        || !tb[3..5].iter().all(u8::is_ascii_digit)
        || !tb[6..8].iter().all(u8::is_ascii_digit)
    {
        return Err(EventsError::InvalidEvent {
            reason: "timestamp time must be ASCII digits HH:MM:SS",
        });
    }
    let hour: u8 = hms[0..2].parse().map_err(|_| EventsError::InvalidEvent {
        reason: "timestamp hour invalid",
    })?;
    let minute: u8 = hms[3..5].parse().map_err(|_| EventsError::InvalidEvent {
        reason: "timestamp minute invalid",
    })?;
    let second: u8 = hms[6..8].parse().map_err(|_| EventsError::InvalidEvent {
        reason: "timestamp second invalid",
    })?;
    if hour > 23 || minute > 59 || second > 59 {
        return Err(EventsError::InvalidEvent {
            reason: "timestamp time out of range",
        });
    }
    let mut nanos: u32 = 0;
    if let Some(f) = frac {
        if f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit()) {
            return Err(EventsError::InvalidEvent {
                reason: "timestamp fractional seconds invalid",
            });
        }
        let mut mul = 100_000_000_u32;
        for b in f.bytes() {
            nanos = nanos.saturating_add(u32::from(b - b'0').saturating_mul(mul));
            mul /= 10;
        }
    }
    Ok(ParsedUtcTimestamp {
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanos,
    })
}

/// Validate an explicit UTC ISO-8601 timestamp string (`YYYY-MM-DDTHH:MM:SS[.frac](Z|+00:00)`).
///
/// # Errors
/// Returns [`EventsError::InvalidEvent`] if the timestamp is malformed or not explicit UTC.
pub fn validate_utc_timestamp(value: &str) -> Result<(), EventsError> {
    parse_utc_timestamp(value).map(|_| ())
}

/// Recursively validate JSON nesting depth (root payload object starts at `depth = 1`).
///
/// # Errors
/// Returns [`EventsError::InvalidEvent`] if depth exceeds `max_depth` or a number is non-finite.
pub(crate) fn validate_json_depth(
    value: &Value,
    depth: usize,
    max_depth: usize,
) -> Result<(), EventsError> {
    if depth > max_depth {
        return Err(EventsError::InvalidEvent {
            reason: "payload exceeds maximum JSON nesting depth",
        });
    }
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(EventsError::InvalidEvent {
                        reason: "payload contains non-finite float",
                    });
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_json_depth(item, depth + 1, max_depth)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for v in map.values() {
                validate_json_depth(v, depth + 1, max_depth)?;
            }
            Ok(())
        }
    }
}

/// Immutable, size- and depth-validated canonical gateway event envelope (`v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventEnvelope {
    protocol_version: String,
    event_id: String,
    event_type: String,
    topic: String,
    timestamp: String,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    payload: Map<String, Value>,
    correlation_id: Option<String>,
    serialized_bytes: usize,
    serialized_json: String,
}

/// Input arguments for constructing a validated [`EventEnvelope`].
#[derive(Debug, Clone)]
pub struct EventEnvelopeInput {
    /// Wire protocol version (must be `"v1"`).
    pub protocol_version: String,
    /// Unique event identifier.
    pub event_id: String,
    /// Dot-delimited lowercase event type.
    pub event_type: String,
    /// Exact destination topic (wildcards forbidden).
    pub topic: String,
    /// Explicit UTC ISO-8601 timestamp.
    pub timestamp: String,
    /// Verified tenant identifier.
    pub tenant_id: TenantId,
    /// Verified producer principal identifier.
    pub principal_id: PrincipalId,
    /// JSON object payload.
    pub payload: Map<String, Value>,
    /// Optional correlation identifier.
    pub correlation_id: Option<String>,
}

impl EventEnvelope {
    /// Construct and validate an [`EventEnvelope`] using canonical `v1` limits
    /// (`65,536` bytes, JSON depth `16`).
    ///
    /// # Errors
    /// Returns [`EventsError`] if any field, depth, or serialized UTF-8 byte length is invalid.
    pub fn new(input: EventEnvelopeInput) -> Result<Self, EventsError> {
        Self::with_limits(input, DEFAULT_MAX_EVENT_BYTES, DEFAULT_MAX_JSON_DEPTH)
    }

    /// Construct and validate an [`EventEnvelope`] with stricter caller-supplied bounds.
    ///
    /// # Errors
    /// Returns [`EventsError`] if limits exceed canonical `v1` caps or any field fails validation.
    pub fn with_limits(
        input: EventEnvelopeInput,
        max_event_bytes: usize,
        max_json_depth: usize,
    ) -> Result<Self, EventsError> {
        if input.protocol_version != EVENTS_PROTOCOL_VERSION {
            return Err(EventsError::UnsupportedVersion);
        }
        if max_event_bytes == 0 || max_event_bytes > DEFAULT_MAX_EVENT_BYTES {
            return Err(EventsError::InvalidEvent {
                reason: "max_event_bytes must be within 1..=65536",
            });
        }
        if max_json_depth == 0 || max_json_depth > DEFAULT_MAX_JSON_DEPTH {
            return Err(EventsError::InvalidEvent {
                reason: "max_json_depth must be within 1..=16",
            });
        }
        validate_event_id(&input.event_id)?;
        validate_event_type(&input.event_type)?;
        validate_topic(&input.topic)?;
        validate_utc_timestamp(&input.timestamp)?;
        if let Some(ref cid) = input.correlation_id {
            validate_correlation_id(cid)?;
        }
        let payload_val = Value::Object(input.payload.clone());
        validate_json_depth(&payload_val, 1, max_json_depth)?;

        let mut wire = Map::with_capacity(9);
        wire.insert(
            "protocol_version".to_owned(),
            Value::String(input.protocol_version.clone()),
        );
        wire.insert("event_id".to_owned(), Value::String(input.event_id.clone()));
        wire.insert(
            "event_type".to_owned(),
            Value::String(input.event_type.clone()),
        );
        wire.insert("topic".to_owned(), Value::String(input.topic.clone()));
        wire.insert(
            "timestamp".to_owned(),
            Value::String(input.timestamp.clone()),
        );
        wire.insert(
            "tenant_id".to_owned(),
            Value::String(input.tenant_id.as_str().to_owned()),
        );
        wire.insert(
            "principal_id".to_owned(),
            Value::String(input.principal_id.as_str().to_owned()),
        );
        wire.insert("payload".to_owned(), payload_val);
        if let Some(ref cid) = input.correlation_id {
            wire.insert("correlation_id".to_owned(), Value::String(cid.clone()));
        }

        let serialized_json =
            serde_json::to_string(&Value::Object(wire)).map_err(|_| EventsError::InvalidEvent {
                reason: "EventEnvelope is not JSON serializable",
            })?;
        let serialized_bytes = serialized_json.len();
        if serialized_bytes > max_event_bytes {
            return Err(EventsError::OversizedEvent {
                actual_bytes: serialized_bytes,
                max_bytes: max_event_bytes,
            });
        }

        Ok(Self {
            protocol_version: input.protocol_version,
            event_id: input.event_id,
            event_type: input.event_type,
            topic: input.topic,
            timestamp: input.timestamp,
            tenant_id: input.tenant_id,
            principal_id: input.principal_id,
            payload: input.payload,
            correlation_id: input.correlation_id,
            serialized_bytes,
            serialized_json,
        })
    }

    /// Wire protocol version (`"v1"`).
    #[must_use]
    pub fn protocol_version(&self) -> &str {
        &self.protocol_version
    }

    /// Event identifier.
    #[must_use]
    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    /// Canonical event type.
    #[must_use]
    pub fn event_type(&self) -> &str {
        &self.event_type
    }

    /// Exact destination topic.
    #[must_use]
    pub fn topic(&self) -> &str {
        &self.topic
    }

    /// Explicit UTC ISO-8601 timestamp.
    #[must_use]
    pub fn timestamp(&self) -> &str {
        &self.timestamp
    }

    /// Verified tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Verified producer principal identifier.
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Validated JSON object payload.
    #[must_use]
    pub const fn payload(&self) -> &Map<String, Value> {
        &self.payload
    }

    /// Optional correlation identifier.
    #[must_use]
    pub fn correlation_id(&self) -> Option<&str> {
        self.correlation_id.as_deref()
    }

    /// Exact UTF-8 serialized wire byte length.
    #[must_use]
    pub const fn serialized_bytes(&self) -> usize {
        self.serialized_bytes
    }

    /// Pre-serialized compact UTF-8 JSON representation.
    #[must_use]
    pub fn serialized_json(&self) -> &str {
        &self.serialized_json
    }
}

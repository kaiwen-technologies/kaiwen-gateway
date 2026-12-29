//! Frozen `G10` Notifications contracts: canonical SHA-256 recipient-topic derivation,
//! fail-closed `NotificationsTopicAuthorizer`, 6-stage honest lifecycle, preferences/quiet hours,
//! and Gateway-side `AgentEventBridge`.
//!
//! Preserves byte-exact parity with `src/kaiwen_gateway/modules/notifications/` and
//! `tests/fixtures/gw0_golden_v1.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use kaiwen_core::identity::{PrincipalId, TenantId, VerifiedPrincipalContext};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::broker::EventTopicAuthorizerPort;
use crate::domain::{
    parse_utc_timestamp, topic_matches_pattern, validate_correlation_id, validate_json_depth,
    validate_topic_pattern, EventEnvelope,
};
use crate::error::{EventsError, NotificationsError};

/// Canonical Notifications schema version (`"notifications.v1"`).
pub const NOTIFICATIONS_SCHEMA_VERSION: &str = "notifications.v1";
/// Maximum serialized UTF-8 notification byte length (`49,152` bytes = 48 KiB).
pub const DEFAULT_MAX_NOTIFICATION_BYTES: usize = 49_152;
/// Maximum JSON nesting depth (`15`, leaving headroom inside outer 16-depth `EventEnvelope`).
pub const DEFAULT_MAX_NOTIFICATION_JSON_DEPTH: usize = 15;
/// Canonical recipient topic prefix (`"notifications.r."`).
pub const RECIPIENT_TOPIC_PREFIX: &str = "notifications.r.";
/// Canonical SHA-256 lowercase hex prefix length (`24` hex chars = 96 bits).
pub const RECIPIENT_TOPIC_HASH_HEX_LENGTH: usize = 24;

const PROBE_RECIPIENT_TOPIC: &str = "notifications.r.000000000000000000000000";
const ADMIN_NOTIFICATION_SCOPES: &[&str] = &["events:admin", "notifications:subscribe:tenant"];

/// Ordered notification priority levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationPriority {
    /// Low priority.
    Low = 0,
    /// Normal priority.
    Normal = 1,
    /// High priority.
    High = 2,
    /// Urgent priority (bypasses quiet hours).
    Urgent = 3,
}

/// Explicit 6-stage notification delivery lifecycle (`ADR-0007`).
///
/// Broker dispatch (`DispatchedToBroker`) NEVER advances status to `ClientAcknowledged`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationStatus {
    /// Validated envelope created.
    Created,
    /// Accepted into durable ingestion stream.
    DurableAccepted,
    /// Published to live broker path.
    PublishedLive,
    /// Dispatched to subscriber broker queue (NOT client receipt).
    DispatchedToBroker,
    /// Explicitly acknowledged by authenticated recipient client.
    ClientAcknowledged,
    /// Expired prior to delivery.
    Expired,
    /// Suppressed by recipient preference or quiet-hours policy.
    FilteredByPreference,
    /// Quarantined to dead-letter queue after max delivery attempts.
    DeadLettered,
}

/// Derive canonical, tenant-separated Events topic for a recipient (`notifications.r.<24-hex>`).
///
/// Uses length-prefixed UTF-8 encoding `"{len(tenant)}:{tenant}:{len(recipient)}:{recipient}"`
/// hashed with SHA-256 (first 24 lowercase hex characters), matching Python
/// `derive_recipient_topic()` and `tests/fixtures/gw0_golden_v1.json` verbatim.
///
/// This provides Events `TOPIC_PATTERN` naming compatibility only and is NEVER a secret.
#[must_use]
pub fn derive_recipient_topic(tenant_id: &TenantId, recipient_id: &PrincipalId) -> String {
    let tb = tenant_id.as_str().as_bytes();
    let rb = recipient_id.as_str().as_bytes();
    let mut hasher = Sha256::new();
    hasher.update(format!("{}:", tb.len()).as_bytes());
    hasher.update(tb);
    hasher.update(b":");
    hasher.update(format!("{}:", rb.len()).as_bytes());
    hasher.update(rb);
    let digest = hasher.finalize();

    let mut hex = String::with_capacity(RECIPIENT_TOPIC_HASH_HEX_LENGTH);
    for byte in digest.iter().take(RECIPIENT_TOPIC_HASH_HEX_LENGTH / 2) {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    format!("{RECIPIENT_TOPIC_PREFIX}{hex}")
}

/// Return `true` if `topic_pattern` targets or can match `notifications.r.*`.
#[must_use]
pub fn is_protected_notification_pattern(topic_pattern: &str) -> bool {
    if topic_pattern.is_empty() || topic_pattern == "*" {
        return true;
    }
    if topic_pattern.starts_with(RECIPIENT_TOPIC_PREFIX) {
        return true;
    }
    if topic_pattern.ends_with(".*") {
        return topic_matches_pattern(PROBE_RECIPIENT_TOPIC, topic_pattern);
    }
    topic_pattern.contains('*')
}

/// Mandatory fail-closed `EventTopicAuthorizerPort` protecting `notifications.r.*` (`G10`).
#[derive(Debug, Default, Clone, Copy)]
pub struct NotificationsTopicAuthorizer;

impl EventTopicAuthorizerPort for NotificationsTopicAuthorizer {
    fn authorize_subscribe(
        &self,
        context: &VerifiedPrincipalContext,
        topic_pattern: &str,
    ) -> Result<(), EventsError> {
        if topic_pattern.is_empty() {
            return Err(EventsError::AuthorizationDenied {
                reason: "topic_pattern must be non-empty",
            });
        }
        if topic_pattern == "*" {
            return Err(EventsError::AuthorizationDenied {
                reason:
                    "broad wildcard '*' subscription to protected notification namespace is denied",
            });
        }
        validate_topic_pattern(topic_pattern)?;

        if !is_protected_notification_pattern(topic_pattern) {
            return Ok(());
        }

        if context
            .allowed_scopes()
            .iter()
            .any(|s| ADMIN_NOTIFICATION_SCOPES.contains(&s.as_str()))
        {
            return Ok(());
        }

        if topic_pattern.ends_with(".*") {
            return Err(EventsError::AuthorizationDenied {
                reason: "wildcard subscription to protected notification namespace is denied",
            });
        }

        let expected_self = derive_recipient_topic(context.tenant_id(), context.principal_id());
        if topic_pattern != expected_self {
            return Err(EventsError::AuthorizationDenied {
                reason: "cross-recipient notification subscription is denied",
            });
        }

        let exact_scope = format!("events:subscribe:{expected_self}");
        let has_self_scope = context.allowed_scopes().iter().any(|s| {
            matches!(
                s.as_str(),
                "events:subscribe" | "notifications:subscribe" | "notifications:subscribe:self"
            ) || s.as_str() == exact_scope
        });
        if !has_self_scope {
            return Err(EventsError::AuthorizationDenied {
                reason: "principal lacks required scope for self notification subscription",
            });
        }
        Ok(())
    }
}

/// Enforces mandatory [`NotificationsTopicAuthorizer`] first, then an optional host policy.
///
/// An additional host policy can only restrict subscriptions further; it can NEVER bypass
/// mandatory recipient isolation.
pub struct ChainedNotificationsTopicAuthorizer {
    mandatory: NotificationsTopicAuthorizer,
    additional: Option<Arc<dyn EventTopicAuthorizerPort>>,
}

impl ChainedNotificationsTopicAuthorizer {
    /// Construct a chained authorizer wrapping an optional additional host policy.
    #[must_use]
    pub fn new(additional: Option<Arc<dyn EventTopicAuthorizerPort>>) -> Self {
        Self {
            mandatory: NotificationsTopicAuthorizer,
            additional,
        }
    }
}

impl EventTopicAuthorizerPort for ChainedNotificationsTopicAuthorizer {
    fn authorize_subscribe(
        &self,
        context: &VerifiedPrincipalContext,
        topic_pattern: &str,
    ) -> Result<(), EventsError> {
        self.mandatory.authorize_subscribe(context, topic_pattern)?;
        if let Some(ref extra) = self.additional {
            extra.authorize_subscribe(context, topic_pattern)?;
        }
        Ok(())
    }
}

fn validate_notification_id(value: &str) -> Result<(), NotificationsError> {
    let b = value.as_bytes();
    if b.is_empty()
        || b.len() > 128
        || !b[0].is_ascii_alphanumeric()
        || !b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    {
        return Err(NotificationsError::InvalidNotification {
            reason: "notification_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$",
        });
    }
    Ok(())
}

/// Validate lowercase notification category slug (`^[a-z0-9][a-z0-9._-]{0,63}$`).
///
/// # Errors
/// Returns [`NotificationsError::InvalidNotification`] if invalid.
pub fn validate_category(value: &str) -> Result<(), NotificationsError> {
    let b = value.as_bytes();
    if b.is_empty()
        || b.len() > 64
        || !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        || !b[1..].iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
    {
        return Err(NotificationsError::InvalidNotification {
            reason: "category must match ^[a-z0-9][a-z0-9._-]{0,63}$",
        });
    }
    Ok(())
}

fn validate_notification_type(value: &str) -> Result<(), NotificationsError> {
    let b = value.as_bytes();
    if b.is_empty()
        || b.len() > 96
        || !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        || !b[1..].iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
    {
        return Err(NotificationsError::InvalidNotification {
            reason: "notification_type must match ^[a-z0-9][a-z0-9._-]{0,95}$",
        });
    }
    Ok(())
}

fn validate_idempotency_key(value: &str) -> Result<(), NotificationsError> {
    let b = value.as_bytes();
    if b.is_empty()
        || b.len() > 128
        || !b[0].is_ascii_alphanumeric()
        || !b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
    {
        return Err(NotificationsError::InvalidNotification {
            reason: "idempotency_key must match ^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
        });
    }
    Ok(())
}

/// Input arguments for constructing a validated [`NotificationEnvelope`].
#[derive(Debug, Clone)]
pub struct NotificationEnvelopeInput {
    /// Unique notification identifier.
    pub notification_id: String,
    /// Schema version (must be `"notifications.v1"`).
    pub schema_version: String,
    /// Verified tenant identifier.
    pub tenant_id: TenantId,
    /// Verified recipient principal identifier.
    pub recipient_id: PrincipalId,
    /// Lowercase category slug.
    pub category: String,
    /// Lowercase notification type.
    pub notification_type: String,
    /// Ordered priority level.
    pub priority: NotificationPriority,
    /// JSON object payload.
    pub payload: Map<String, Value>,
    /// Explicit UTC ISO-8601 creation timestamp.
    pub created_at: String,
    /// Optional explicit UTC ISO-8601 expiration timestamp.
    pub expires_at: Option<String>,
    /// Producer-declared promotional flag (overridden by host authoritative categories).
    pub is_promotional: bool,
    /// Optional producer idempotency key.
    pub idempotency_key: Option<String>,
    /// Optional correlation identifier.
    pub correlation_id: Option<String>,
}

/// Immutable, size- and depth-validated canonical notification envelope (`notifications.v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationEnvelope {
    notification_id: String,
    schema_version: String,
    tenant_id: TenantId,
    recipient_id: PrincipalId,
    category: String,
    notification_type: String,
    priority: NotificationPriority,
    payload: Map<String, Value>,
    created_at: String,
    expires_at: Option<String>,
    is_promotional: bool,
    idempotency_key: Option<String>,
    correlation_id: Option<String>,
    serialized_bytes: usize,
    serialized_json: String,
}

impl NotificationEnvelope {
    /// Construct and validate a [`NotificationEnvelope`] under canonical `notifications.v1` limits
    /// (`49,152` bytes, JSON depth `15`).
    ///
    /// # Errors
    /// Returns [`NotificationsError`] if any field, depth, or serialized UTF-8 byte length is invalid.
    #[allow(clippy::too_many_lines)]
    pub fn new(input: NotificationEnvelopeInput) -> Result<Self, NotificationsError> {
        if input.schema_version != NOTIFICATIONS_SCHEMA_VERSION {
            return Err(NotificationsError::UnsupportedVersion);
        }
        validate_notification_id(&input.notification_id)?;
        validate_category(&input.category)?;
        validate_notification_type(&input.notification_type)?;
        let parsed_created = parse_utc_timestamp(&input.created_at).map_err(|_| {
            NotificationsError::InvalidNotification {
                reason: "created_at must be a valid UTC ISO-8601 timestamp",
            }
        })?;
        if let Some(ref exp) = input.expires_at {
            let parsed_exp =
                parse_utc_timestamp(exp).map_err(|_| NotificationsError::InvalidNotification {
                    reason: "expires_at must be a valid UTC ISO-8601 timestamp",
                })?;
            if parsed_exp <= parsed_created {
                return Err(NotificationsError::InvalidNotification {
                    reason: "expires_at must be strictly greater than created_at",
                });
            }
        }
        if let Some(ref idem) = input.idempotency_key {
            validate_idempotency_key(idem)?;
        }
        if let Some(ref cid) = input.correlation_id {
            validate_correlation_id(cid).map_err(|_| NotificationsError::InvalidNotification {
                reason: "correlation_id invalid",
            })?;
        }

        let payload_val = Value::Object(input.payload.clone());
        validate_json_depth(&payload_val, 1, DEFAULT_MAX_NOTIFICATION_JSON_DEPTH).map_err(
            |_| NotificationsError::InvalidNotification {
                reason: "payload exceeds maximum notification JSON depth (15)",
            },
        )?;

        let mut wire = Map::with_capacity(13);
        wire.insert(
            "notification_id".to_owned(),
            Value::String(input.notification_id.clone()),
        );
        wire.insert(
            "schema_version".to_owned(),
            Value::String(input.schema_version.clone()),
        );
        wire.insert(
            "tenant_id".to_owned(),
            Value::String(input.tenant_id.as_str().to_owned()),
        );
        wire.insert(
            "recipient_id".to_owned(),
            Value::String(input.recipient_id.as_str().to_owned()),
        );
        wire.insert("category".to_owned(), Value::String(input.category.clone()));
        wire.insert(
            "notification_type".to_owned(),
            Value::String(input.notification_type.clone()),
        );
        wire.insert(
            "priority".to_owned(),
            serde_json::to_value(input.priority).map_err(|_| {
                NotificationsError::InvalidNotification {
                    reason: "priority serialization failed",
                }
            })?,
        );
        wire.insert("payload".to_owned(), payload_val);
        wire.insert(
            "created_at".to_owned(),
            Value::String(input.created_at.clone()),
        );
        if let Some(ref exp) = input.expires_at {
            wire.insert("expires_at".to_owned(), Value::String(exp.clone()));
        }
        wire.insert(
            "is_promotional".to_owned(),
            Value::Bool(input.is_promotional),
        );
        if let Some(ref idem) = input.idempotency_key {
            wire.insert("idempotency_key".to_owned(), Value::String(idem.clone()));
        }
        if let Some(ref cid) = input.correlation_id {
            wire.insert("correlation_id".to_owned(), Value::String(cid.clone()));
        }

        let serialized_json = serde_json::to_string(&Value::Object(wire)).map_err(|_| {
            NotificationsError::InvalidNotification {
                reason: "NotificationEnvelope is not JSON serializable",
            }
        })?;
        let serialized_bytes = serialized_json.len();
        if serialized_bytes > DEFAULT_MAX_NOTIFICATION_BYTES {
            return Err(NotificationsError::OversizedNotification {
                actual_bytes: serialized_bytes,
                max_bytes: DEFAULT_MAX_NOTIFICATION_BYTES,
            });
        }

        Ok(Self {
            notification_id: input.notification_id,
            schema_version: input.schema_version,
            tenant_id: input.tenant_id,
            recipient_id: input.recipient_id,
            category: input.category,
            notification_type: input.notification_type,
            priority: input.priority,
            payload: input.payload,
            created_at: input.created_at,
            expires_at: input.expires_at,
            is_promotional: input.is_promotional,
            idempotency_key: input.idempotency_key,
            correlation_id: input.correlation_id,
            serialized_bytes,
            serialized_json,
        })
    }

    /// Derive the canonical Events recipient topic for this notification.
    #[must_use]
    pub fn recipient_topic(&self) -> String {
        derive_recipient_topic(&self.tenant_id, &self.recipient_id)
    }

    /// Notification identifier.
    #[must_use]
    pub fn notification_id(&self) -> &str {
        &self.notification_id
    }

    /// Verified tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Verified recipient principal identifier.
    #[must_use]
    pub const fn recipient_id(&self) -> &PrincipalId {
        &self.recipient_id
    }

    /// Category slug.
    #[must_use]
    pub fn category(&self) -> &str {
        &self.category
    }

    /// Notification type.
    #[must_use]
    pub fn notification_type(&self) -> &str {
        &self.notification_type
    }

    /// Priority level.
    #[must_use]
    pub const fn priority(&self) -> NotificationPriority {
        self.priority
    }

    /// Producer-declared promotional flag.
    #[must_use]
    pub const fn is_promotional(&self) -> bool {
        self.is_promotional
    }

    /// Serialized UTF-8 byte length.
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

/// Optional UTC quiet-hours window (`0..=1439` minutes since UTC midnight).
/// Supports overnight wrap-around (e.g., `start=1320` 22:00 UTC, `end=420` 07:00 UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuietHours {
    /// Window start minute in UTC (`0..1440`).
    pub start_minute_utc: u16,
    /// Window end minute in UTC (`0..1440`).
    pub end_minute_utc: u16,
}

impl QuietHours {
    /// Construct validated [`QuietHours`].
    ///
    /// # Errors
    /// Returns [`NotificationsError::InvalidNotification`] if minutes >= 1440 or equal.
    pub fn new(start_minute_utc: u16, end_minute_utc: u16) -> Result<Self, NotificationsError> {
        if start_minute_utc >= 1440 || end_minute_utc >= 1440 || start_minute_utc == end_minute_utc
        {
            return Err(NotificationsError::InvalidNotification {
                reason: "quiet hours must use distinct minutes in 0..1440",
            });
        }
        Ok(Self {
            start_minute_utc,
            end_minute_utc,
        })
    }

    /// Return `true` if `minute_of_day_utc` (`0..1440`) falls inside the quiet-hours window.
    #[must_use]
    pub const fn is_active(&self, minute_of_day_utc: u16) -> bool {
        if self.start_minute_utc < self.end_minute_utc {
            minute_of_day_utc >= self.start_minute_utc && minute_of_day_utc < self.end_minute_utc
        } else {
            minute_of_day_utc >= self.start_minute_utc || minute_of_day_utc < self.end_minute_utc
        }
    }
}

/// Per-recipient notification preference record (`G10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationPreference {
    /// Verified tenant identifier.
    pub tenant_id: TenantId,
    /// Verified recipient identifier.
    pub recipient_id: PrincipalId,
    /// Muted category slugs.
    pub muted_categories: BTreeSet<String>,
    /// Minimum priority accepted.
    pub min_priority: NotificationPriority,
    /// Disabled delivery channels (e.g., `"in_app"`, `"email"`).
    pub disabled_channels: BTreeSet<String>,
    /// Explicit opt-in for promotional notifications (default `false`).
    pub allow_promotional: bool,
    /// Optional UTC quiet hours (suppressed for non-`Urgent` notifications).
    pub quiet_hours: Option<QuietHours>,
}

/// Outcome of evaluating a notification against recipient preferences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreferenceEvaluationResult {
    /// Whether delivery is permitted.
    pub allowed: bool,
    /// Static machine-readable reason code.
    pub reason: &'static str,
}

/// Evaluate delivery eligibility preserving `ADR-0007` preference & promotional policy.
///
/// # Errors
/// Returns [`NotificationsError::PreferenceError`] if `preference` belongs to a different
/// tenant or recipient, or [`NotificationsError::InvalidNotification`] if an authoritative
/// promotional category slug is invalid.
pub fn evaluate_notification_preference(
    notification: &NotificationEnvelope,
    preference: Option<&NotificationPreference>,
    authoritative_promotional_categories: &[&str],
    channel_id: &str,
    current_minute_utc: Option<u16>,
) -> Result<PreferenceEvaluationResult, NotificationsError> {
    let mut promo_cats = BTreeSet::new();
    for cat in authoritative_promotional_categories {
        validate_category(cat)?;
        promo_cats.insert(*cat);
    }
    let effective_promotional =
        notification.is_promotional() || promo_cats.contains(notification.category());

    let Some(pref) = preference else {
        if effective_promotional {
            return Ok(PreferenceEvaluationResult {
                allowed: false,
                reason: "promotional_opt_in_required",
            });
        }
        if channel_id != "in_app" {
            return Ok(PreferenceEvaluationResult {
                allowed: false,
                reason: "non_in_app_requires_explicit_preference",
            });
        }
        return Ok(PreferenceEvaluationResult {
            allowed: true,
            reason: "default_non_promotional_in_app",
        });
    };

    if pref.tenant_id != *notification.tenant_id()
        || pref.recipient_id != *notification.recipient_id()
    {
        return Err(NotificationsError::PreferenceError {
            reason: "preference record tenant_id/recipient_id mismatch",
        });
    }
    if pref.disabled_channels.contains(channel_id) {
        return Ok(PreferenceEvaluationResult {
            allowed: false,
            reason: "channel_disabled",
        });
    }
    if effective_promotional && !pref.allow_promotional {
        return Ok(PreferenceEvaluationResult {
            allowed: false,
            reason: "promotional_opt_in_required",
        });
    }
    if pref.muted_categories.contains(notification.category()) {
        return Ok(PreferenceEvaluationResult {
            allowed: false,
            reason: "category_muted",
        });
    }
    if notification.priority() < pref.min_priority {
        return Ok(PreferenceEvaluationResult {
            allowed: false,
            reason: "below_min_priority",
        });
    }
    if let Some(min_utc) = current_minute_utc {
        if min_utc >= 1440 {
            return Err(NotificationsError::InvalidNotification {
                reason: "current_minute_utc must be within 0..1440",
            });
        }
        if let Some(qh) = pref.quiet_hours {
            if qh.is_active(min_utc) && notification.priority() != NotificationPriority::Urgent {
                return Ok(PreferenceEvaluationResult {
                    allowed: false,
                    reason: "quiet_hours_active",
                });
            }
        }
    }
    Ok(PreferenceEvaluationResult {
        allowed: true,
        reason: "allowed_by_preference",
    })
}

/// Port for looking up recipient preferences.
pub trait NotificationPreferencePort: Send + Sync {
    /// Retrieve stored preference for `(tenant_id, recipient_id)`, or `None` if unset.
    ///
    /// # Errors
    /// Returns [`NotificationsError::PreferenceError`] on backend unavailability (never `Ok(None)`).
    fn get_preferences(
        &self,
        tenant_id: &TenantId,
        recipient_id: &PrincipalId,
    ) -> Result<Option<NotificationPreference>, NotificationsError>;
}

#[derive(Default)]
struct PreferenceStoreState {
    records: BTreeMap<(String, String), NotificationPreference>,
    fail_lookups: bool,
}

/// In-memory [`NotificationPreferencePort`] for unit/integration qualification.
#[derive(Default)]
pub struct InMemoryNotificationPreferenceStore {
    inner: Mutex<PreferenceStoreState>,
}

impl InMemoryNotificationPreferenceStore {
    /// Store or replace a recipient preference record.
    ///
    /// # Errors
    /// Returns [`NotificationsError::PreferenceError`] if lock is poisoned.
    pub fn set_preference(&self, pref: NotificationPreference) -> Result<(), NotificationsError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NotificationsError::PreferenceError {
                reason: "preference store lock poisoned",
            })?;
        guard.records.insert(
            (
                pref.tenant_id.as_str().to_owned(),
                pref.recipient_id.as_str().to_owned(),
            ),
            pref,
        );
        Ok(())
    }

    /// Inject backend lookup failure (fail-closed testing).
    ///
    /// # Errors
    /// Returns [`NotificationsError::PreferenceError`] if lock is poisoned.
    pub fn set_fail_lookups(&self, fail: bool) -> Result<(), NotificationsError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NotificationsError::PreferenceError {
                reason: "preference store lock poisoned",
            })?;
        guard.fail_lookups = fail;
        Ok(())
    }
}

impl NotificationPreferencePort for InMemoryNotificationPreferenceStore {
    fn get_preferences(
        &self,
        tenant_id: &TenantId,
        recipient_id: &PrincipalId,
    ) -> Result<Option<NotificationPreference>, NotificationsError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NotificationsError::PreferenceError {
                reason: "preference store lock poisoned",
            })?;
        if guard.fail_lookups {
            return Err(NotificationsError::PreferenceError {
                reason: "notification preference backend unavailable",
            });
        }
        Ok(guard
            .records
            .get(&(
                tenant_id.as_str().to_owned(),
                recipient_id.as_str().to_owned(),
            ))
            .cloned())
    }
}

/// Honest 6-stage lifecycle state machine preventing false `ClientAcknowledged` transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotificationLifecycle {
    status: NotificationStatus,
}

impl NotificationLifecycle {
    /// Start lifecycle at `Created`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            status: NotificationStatus::Created,
        }
    }

    /// Current status.
    #[must_use]
    pub const fn status(&self) -> NotificationStatus {
        self.status
    }

    /// Advance lifecycle status enforcing honest-receipt invariants.
    ///
    /// # Errors
    /// Returns [`NotificationsError::InvalidStatusTransition`] if attempting to mark
    /// `ClientAcknowledged` without prior broker dispatch or transitioning out of a terminal state.
    pub fn transition(
        &mut self,
        next: NotificationStatus,
        explicit_client_ack: bool,
    ) -> Result<(), NotificationsError> {
        if matches!(
            self.status,
            NotificationStatus::ClientAcknowledged
                | NotificationStatus::Expired
                | NotificationStatus::FilteredByPreference
                | NotificationStatus::DeadLettered
        ) {
            return Err(NotificationsError::InvalidStatusTransition {
                reason: "cannot transition out of terminal notification status",
            });
        }
        if next == NotificationStatus::ClientAcknowledged
            && (!explicit_client_ack || self.status != NotificationStatus::DispatchedToBroker)
        {
            return Err(NotificationsError::InvalidStatusTransition {
                reason:
                    "ClientAcknowledged requires DispatchedToBroker and explicit client receipt",
            });
        }
        self.status = next;
        Ok(())
    }
}

impl Default for NotificationLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

/// Gateway-side Agent event bridge (`G10` / `ADR-0007`).
///
/// Translates validated Gateway Agent lifecycle [`EventEnvelope`]s into tenant-scoped
/// [`NotificationEnvelope`]s without duplicating Agent execution or planning logic.
pub struct AgentEventBridge;

impl AgentEventBridge {
    /// Map a supported Agent lifecycle event to a [`NotificationEnvelope`] for `recipient_id`.
    ///
    /// Returns `Ok(None)` for non-bridged event types.
    ///
    /// # Errors
    /// Returns [`NotificationsError`] if the resulting notification fails validation.
    pub fn bridge_agent_event(
        event: &EventEnvelope,
        recipient_id: PrincipalId,
    ) -> Result<Option<NotificationEnvelope>, NotificationsError> {
        let (notif_type, priority) = match event.event_type() {
            "agent.approval.requested" => {
                ("agent.approval_requested", NotificationPriority::Urgent)
            }
            "agent.run.failed" => ("agent.run_failed", NotificationPriority::High),
            "agent.task.completed" => ("agent.task_completed", NotificationPriority::Normal),
            _ => return Ok(None),
        };

        let mut payload = Map::new();
        payload.insert(
            "source_event_id".to_owned(),
            Value::String(event.event_id().to_owned()),
        );
        payload.insert(
            "source_event_type".to_owned(),
            Value::String(event.event_type().to_owned()),
        );
        payload.insert(
            "event_payload".to_owned(),
            Value::Object(event.payload().clone()),
        );

        let env = NotificationEnvelope::new(NotificationEnvelopeInput {
            notification_id: format!("notif_{}", event.event_id()),
            schema_version: NOTIFICATIONS_SCHEMA_VERSION.to_owned(),
            tenant_id: event.tenant_id().clone(),
            recipient_id,
            category: "agent".to_owned(),
            notification_type: notif_type.to_owned(),
            priority,
            payload,
            created_at: event.timestamp().to_owned(),
            expires_at: None,
            is_promotional: false,
            idempotency_key: Some(format!("agent-bridge:{}", event.event_id())),
            correlation_id: event.correlation_id().map(ToOwned::to_owned),
        })?;
        Ok(Some(env))
    }
}

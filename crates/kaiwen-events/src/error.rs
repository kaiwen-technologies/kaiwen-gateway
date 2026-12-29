//! Typed, secret-safe error definitions for Events (`G06`/`G07`/`G08`) and Notifications (`G10`).

use std::fmt;

/// Typed error returned by Kaiwen Gateway Events operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventsError {
    /// Input envelope, topic, pattern, timestamp, or configuration failed validation.
    InvalidEvent {
        /// Static, caller-safe reason string.
        reason: &'static str,
    },
    /// Serialized event exceeded configured byte limit.
    OversizedEvent {
        /// Actual UTF-8 byte length.
        actual_bytes: usize,
        /// Configured maximum byte length.
        max_bytes: usize,
    },
    /// Event envelope specified an unsupported `protocol_version`.
    UnsupportedVersion,
    /// Principal lacked required authorization or violated tenant/recipient isolation.
    AuthorizationDenied {
        /// Static, caller-safe reason string.
        reason: &'static str,
    },
    /// Bounded subscription or memory budget exhausted.
    Backpressure {
        /// Static, caller-safe reason string.
        reason: &'static str,
    },
    /// Operation attempted on an unstarted or shut-down Events broker/store.
    ModuleClosed,
    /// Internal synchronization lock was poisoned (fail-closed).
    InternalStatePoisoned,
}

impl fmt::Display for EventsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEvent { reason } => write!(f, "invalid event: {reason}"),
            Self::OversizedEvent {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "serialized event size {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::UnsupportedVersion => write!(f, "unsupported events protocol_version"),
            Self::AuthorizationDenied { reason } => {
                write!(f, "event authorization denied: {reason}")
            }
            Self::Backpressure { reason } => write!(f, "event backpressure: {reason}"),
            Self::ModuleClosed => write!(f, "events module is closed or not started"),
            Self::InternalStatePoisoned => write!(f, "events internal state lock poisoned"),
        }
    }
}

impl std::error::Error for EventsError {}

/// Typed error returned by Kaiwen Gateway Notifications (`G10`) operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationsError {
    /// Notification envelope or field failed validation.
    InvalidNotification {
        /// Static, caller-safe reason string.
        reason: &'static str,
    },
    /// Serialized notification exceeded configured byte limit.
    OversizedNotification {
        /// Actual UTF-8 byte length.
        actual_bytes: usize,
        /// Configured maximum byte length.
        max_bytes: usize,
    },
    /// Notification specified an unsupported `schema_version`.
    UnsupportedVersion,
    /// Notification already expired before dispatch.
    Expired,
    /// Recipient subscription or producer targeting denied.
    AuthorizationDenied {
        /// Static, caller-safe reason string.
        reason: &'static str,
    },
    /// Preference lookup or evaluation failed closed.
    PreferenceError {
        /// Static, caller-safe reason string.
        reason: &'static str,
    },
    /// Invalid lifecycle state transition (e.g., claiming client ack without client receipt).
    InvalidStatusTransition {
        /// Static, caller-safe reason string.
        reason: &'static str,
    },
    /// Underlying Events error.
    Events(EventsError),
}

impl From<EventsError> for NotificationsError {
    fn from(value: EventsError) -> Self {
        Self::Events(value)
    }
}

impl fmt::Display for NotificationsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidNotification { reason } => write!(f, "invalid notification: {reason}"),
            Self::OversizedNotification {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "serialized notification size {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::UnsupportedVersion => write!(f, "unsupported notifications schema_version"),
            Self::Expired => write!(f, "notification has expired"),
            Self::AuthorizationDenied { reason } => {
                write!(f, "notification authorization denied: {reason}")
            }
            Self::PreferenceError { reason } => write!(f, "notification preference error: {reason}"),
            Self::InvalidStatusTransition { reason } => {
                write!(f, "invalid notification status transition: {reason}")
            }
            Self::Events(err) => write!(f, "events error: {err}"),
        }
    }
}

impl std::error::Error for NotificationsError {}

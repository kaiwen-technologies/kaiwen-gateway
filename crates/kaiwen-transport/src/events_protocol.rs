//! Frozen `/ws/events/v1` WebSocket protocol state machine & tenant-isolated queue (`WP-25`–`WP-31`).
//!
//! Mirrors the exact wire contract of Python `kaiwen_gateway.transports.events.{endpoint,protocol}`:
//! - Path: `/ws/events/v1`, `"protocol_version": "v1"` required on all frames.
//! - Rejects forbidden query params (`token`, `access_token`, `authorization`) with `1008`.
//! - Rejects top-level forged `tenant_id` / `principal_id` (`1008` `FORBIDDEN_IDENTITY_CLAIM`).
//! - Disables `events.publish` (`1008` `FORBIDDEN_PUBLISH`).
//! - Enforces `<= 65,536` UTF-8 bytes (`1009`), JSON depth `<= 16` (`1007`), `<= 32` subscriptions,
//!   bounded outbound event queue (`<= 128` events, `<= 1 MiB`/conn, `<= 32 MiB` global), and
//!   token-bucket control rate limiting (`20 req/s`, burst `40`, `3` consecutive violations -> `1008`).

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};

/// Frozen Events WebSocket path.
pub const EVENTS_WS_PATH: &str = "/ws/events/v1";
/// Frozen Events wire protocol version.
pub const EVENTS_PROTOCOL_VERSION: &str = "v1";
/// Maximum incoming/outgoing Events JSON frame size in UTF-8 bytes (`64 KiB`).
pub const MAX_EVENTS_FRAME_BYTES: usize = 65_536;
/// Maximum allowed JSON nesting depth (`16`).
pub const MAX_EVENTS_JSON_DEPTH: usize = 16;
/// Maximum active subscriptions per connection (`32`).
pub const MAX_SUBSCRIPTIONS_PER_CONN: usize = 32;
/// Maximum queued outbound events per connection (`128`).
pub const MAX_QUEUED_EVENTS_PER_CONN: usize = 128;
/// Maximum queued outbound bytes per connection (`1 MiB`).
pub const MAX_QUEUED_BYTES_PER_CONN: usize = 1_048_576;
/// Maximum global queued outbound bytes across all Events connections (`32 MiB`).
pub const MAX_GLOBAL_QUEUED_BYTES: usize = 33_554_432;
/// Maximum `request_id` string length (`128` chars).
pub const MAX_REQUEST_ID_LEN: usize = 128;
/// Consecutive rate-limit violations before fail-closed `1008`.
pub const MAX_CONSECUTIVE_RATE_LIMIT_VIOLATIONS: u32 = 3;

/// Forbidden query-parameter names carrying raw credentials in URLs.
const FORBIDDEN_QUERY_KEYS: &[&str] = &["token", "access_token", "authorization"];

/// Validate that a request query string contains no forbidden credential query parameters.
///
/// # Errors
/// Returns `(1008, reason)` if any forbidden key (`token`, `access_token`, `authorization`) is present.
pub fn validate_events_query_params(query: Option<&str>) -> Result<(), (u16, &'static str)> {
    let Some(q) = query else {
        return Ok(());
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
        if FORBIDDEN_QUERY_KEYS.contains(&key.as_str()) {
            return Err((1008, "Credential query parameters are forbidden"));
        }
    }
    Ok(())
}

/// Validate an exact Events topic (`^[a-z0-9][a-z0-9._-]{0,127}$`, no wildcards).
#[must_use]
pub fn is_valid_topic(topic: &str) -> bool {
    let bytes = topic.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }
    bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

/// Validate an Events topic pattern: exact topic OR `<prefix>.*` where prefix is `1..=126` valid chars.
#[must_use]
pub fn is_valid_topic_pattern(pattern: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix(".*") {
        let bytes = prefix.as_bytes();
        if bytes.is_empty() || bytes.len() > 126 {
            return false;
        }
        if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
            return false;
        }
        bytes
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    } else {
        is_valid_topic(pattern)
    }
}

/// Check if an exact `topic` matches a validated `topic_pattern`.
#[must_use]
pub fn topic_matches_pattern(topic: &str, pattern: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix(".*") {
        topic
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('.') && rest.len() > 1)
    } else {
        topic == pattern
    }
}

/// Compute maximum JSON nesting depth (scalars = 0, object/array = 1 + max child).
fn json_depth(v: &Value, limit: usize) -> usize {
    match v {
        Value::Array(items) => {
            if limit == 0 {
                return 1;
            }
            1 + items
                .iter()
                .map(|c| json_depth(c, limit - 1))
                .max()
                .unwrap_or(0)
        }
        Value::Object(map) => {
            if limit == 0 {
                return 1;
            }
            1 + map
                .values()
                .map(|c| json_depth(c, limit - 1))
                .max()
                .unwrap_or(0)
        }
        _ => 0,
    }
}

/// Parsed client command on `/ws/events/v1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventsClientCommand {
    /// `events.subscribe`
    Subscribe {
        /// Validated or raw topic pattern to authorize & register.
        topic_pattern: String,
        /// Optional correlation `request_id`.
        request_id: Option<String>,
    },
    /// `events.unsubscribe`
    Unsubscribe {
        /// Optional owned `subscription_id`.
        subscription_id: Option<String>,
        /// Optional `topic` / `topic_pattern`.
        topic: Option<String>,
        /// Optional correlation `request_id`.
        request_id: Option<String>,
    },
    /// `session.ping`
    Ping {
        /// Optional `seq` (int or string, never bool).
        seq: Option<Value>,
        /// Optional correlation `request_id`.
        request_id: Option<String>,
    },
}

/// Action produced by [`EventsSessionStateMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventsAction {
    /// Send a serialized JSON text frame to the client.
    SendJson(String),
    /// Close the WebSocket with `(close_code, reason)` (and optional preceding `events.error` frame).
    Close {
        /// RFC 6455 close code (`1000`, `1007`, `1008`, `1009`, `1011`).
        code: u16,
        /// Static close reason.
        reason: &'static str,
        /// Optional fatal `events.error` JSON frame to transmit prior to close.
        preceding_error: Option<String>,
    },
}

/// Parse and validate an incoming raw UTF-8 client frame for `/ws/events/v1`.
///
/// # Errors
/// Returns [`EventsAction::Close`] with exact frozen close codes (`1007`, `1008`, `1009`).
#[allow(clippy::too_many_lines)]
pub fn parse_events_client_frame(raw: &[u8]) -> Result<EventsClientCommand, EventsAction> {
    if raw.len() > MAX_EVENTS_FRAME_BYTES {
        return Err(EventsAction::Close {
            code: 1009,
            reason: "Frame exceeds maximum size of 65536 bytes",
            preceding_error: None,
        });
    }
    let text = std::str::from_utf8(raw).map_err(|_| EventsAction::Close {
        code: 1007,
        reason: "Frame payload is not valid UTF-8",
        preceding_error: None,
    })?;
    let val: Value = serde_json::from_str(text).map_err(|_| EventsAction::Close {
        code: 1007,
        reason: "Malformed JSON payload",
        preceding_error: None,
    })?;
    if json_depth(&val, MAX_EVENTS_JSON_DEPTH + 1) > MAX_EVENTS_JSON_DEPTH {
        return Err(EventsAction::Close {
            code: 1007,
            reason: "JSON nesting depth exceeds maximum of 16",
            preceding_error: None,
        });
    }
    let obj = val.as_object().ok_or(EventsAction::Close {
        code: 1007,
        reason: "JSON payload must be an object",
        preceding_error: None,
    })?;

    // Mandatory protocol_version == "v1"
    if obj.get("protocol_version").and_then(Value::as_str) != Some(EVENTS_PROTOCOL_VERSION) {
        return Err(EventsAction::Close {
            code: 1008,
            reason: "Missing or unsupported protocol_version",
            preceding_error: None,
        });
    }

    // Reject forged top-level identity claims
    if obj.contains_key("tenant_id") || obj.contains_key("principal_id") {
        return Err(EventsAction::Close {
            code: 1008,
            reason: "FORBIDDEN_IDENTITY_CLAIM",
            preceding_error: None,
        });
    }

    // Optional request_id validation (<= 128 chars, string only)
    let request_id = match obj.get("request_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.len() <= MAX_REQUEST_ID_LEN => Some(s.clone()),
        _ => {
            return Err(EventsAction::Close {
                code: 1007,
                reason: "Invalid request_id field",
                preceding_error: None,
            });
        }
    };

    let msg_type = obj
        .get("type")
        .and_then(Value::as_str)
        .ok_or(EventsAction::Close {
            code: 1007,
            reason: "Missing or invalid message type",
            preceding_error: None,
        })?;

    match msg_type {
        "events.publish" => Err(EventsAction::Close {
            code: 1008,
            reason: "FORBIDDEN_PUBLISH",
            preceding_error: None,
        }),
        "events.subscribe" => {
            let pat = obj
                .get("topic_pattern")
                .or_else(|| obj.get("topic"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or(EventsAction::Close {
                    code: 1007,
                    reason: "events.subscribe requires non-empty string topic_pattern or topic",
                    preceding_error: None,
                })?;
            Ok(EventsClientCommand::Subscribe {
                topic_pattern: pat.to_owned(),
                request_id,
            })
        }
        "events.unsubscribe" => {
            let subscription_id = match obj.get("subscription_id") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
                _ => {
                    return Err(EventsAction::Close {
                        code: 1007,
                        reason: "subscription_id must be a non-empty string",
                        preceding_error: None,
                    });
                }
            };
            let topic = match obj.get("topic").or_else(|| obj.get("topic_pattern")) {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
                _ => {
                    return Err(EventsAction::Close {
                        code: 1007,
                        reason: "topic must be a non-empty string",
                        preceding_error: None,
                    });
                }
            };
            if subscription_id.is_none() && topic.is_none() {
                return Err(EventsAction::Close {
                    code: 1007,
                    reason: "events.unsubscribe requires subscription_id or topic",
                    preceding_error: None,
                });
            }
            Ok(EventsClientCommand::Unsubscribe {
                subscription_id,
                topic,
                request_id,
            })
        }
        "session.ping" => {
            let seq = match obj.get("seq") {
                None | Some(Value::Null) => None,
                Some(v @ Value::String(_)) => Some(v.clone()),
                Some(Value::Number(n)) if n.is_i64() || n.is_u64() => {
                    Some(Value::Number(n.clone()))
                }
                _ => {
                    return Err(EventsAction::Close {
                        code: 1007,
                        reason: "session.ping seq must be an integer or string",
                        preceding_error: None,
                    });
                }
            };
            Ok(EventsClientCommand::Ping { seq, request_id })
        }
        _ => Err(EventsAction::Close {
            code: 1007,
            reason: "Unknown events command type",
            preceding_error: None,
        }),
    }
}

/// Shared global byte budget tracker across Events WebSocket sessions.
#[derive(Debug)]
pub struct GlobalEventsQueueBudget {
    max_bytes: usize,
    used_bytes: AtomicUsize,
}

impl Default for GlobalEventsQueueBudget {
    fn default() -> Self {
        Self::new(MAX_GLOBAL_QUEUED_BYTES)
    }
}

impl GlobalEventsQueueBudget {
    /// Construct a new global byte budget with an explicit cap (`max_bytes`).
    #[must_use]
    pub const fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            used_bytes: AtomicUsize::new(0),
        }
    }

    /// Configured global byte budget cap.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Current queued bytes across all active Events sessions.
    #[must_use]
    pub fn used_bytes(&self) -> usize {
        self.used_bytes.load(Ordering::Acquire)
    }

    /// Try to reserve `bytes` within [`Self::max_bytes`].
    #[must_use]
    pub fn try_reserve(&self, bytes: usize) -> bool {
        let mut cur = self.used_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                return false;
            };
            if next > self.max_bytes {
                return false;
            }
            match self.used_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Release `bytes` back to the global budget.
    pub fn release(&self, bytes: usize) {
        self.used_bytes.fetch_sub(bytes, Ordering::AcqRel);
    }
}

/// Per-connection `/ws/events/v1` state machine with tenant isolation, bounded subscriptions,
/// token-bucket rate limiting, and bounded outbound delivery queue.
pub struct EventsSessionStateMachine {
    connection_id: String,
    tenant_id: String,
    principal_id: String,
    allowed_scopes: Vec<String>,
    subscriptions: BTreeMap<String, String>,
    next_sub_seq: u64,
    tokens: f64,
    last_refill_secs: f64,
    consecutive_rl_violations: u32,
    outbound_queue: VecDeque<String>,
    queued_bytes: usize,
    global_budget: Arc<GlobalEventsQueueBudget>,
}

impl EventsSessionStateMachine {
    /// Create a new authenticated `/ws/events/v1` session state machine.
    #[must_use]
    pub fn new(
        connection_id: impl Into<String>,
        tenant_id: impl Into<String>,
        principal_id: impl Into<String>,
        mut allowed_scopes: Vec<String>,
        now_secs: f64,
        global_budget: Arc<GlobalEventsQueueBudget>,
    ) -> Self {
        allowed_scopes.sort();
        allowed_scopes.dedup();
        Self {
            connection_id: connection_id.into(),
            tenant_id: tenant_id.into(),
            principal_id: principal_id.into(),
            allowed_scopes,
            subscriptions: BTreeMap::new(),
            next_sub_seq: 0,
            tokens: 40.0,
            last_refill_secs: now_secs,
            consecutive_rl_violations: 0,
            outbound_queue: VecDeque::new(),
            queued_bytes: 0,
            global_budget,
        }
    }

    /// Verified tenant ID owning this session.
    #[must_use]
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// Current owned subscription count.
    #[must_use]
    pub fn subscription_count(&self) -> usize {
        self.subscriptions.len()
    }

    /// Current queued outbound event count.
    #[must_use]
    pub fn queued_events(&self) -> usize {
        self.outbound_queue.len()
    }

    /// Build the mandatory initial `session.ready` server frame.
    #[must_use]
    pub fn session_ready_frame(&self) -> String {
        json!({
            "protocol_version": EVENTS_PROTOCOL_VERSION,
            "type": "session.ready",
            "connection_id": self.connection_id,
            "tenant_id": self.tenant_id,
            "principal_id": self.principal_id,
            "allowed_scopes": self.allowed_scopes,
        })
        .to_string()
    }

    fn consume_rate_limit_token(&mut self, now_secs: f64) -> bool {
        let elapsed = (now_secs - self.last_refill_secs).max(0.0);
        self.last_refill_secs = now_secs;
        self.tokens = (self.tokens + elapsed * 20.0).min(40.0);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            self.consecutive_rl_violations = 0;
            true
        } else {
            self.consecutive_rl_violations = self.consecutive_rl_violations.saturating_add(1);
            false
        }
    }

    /// Process a raw client frame with an injectable topic-authorization predicate.
    #[allow(clippy::too_many_lines)]
    pub fn handle_client_frame<F>(
        &mut self,
        raw: &[u8],
        now_secs: f64,
        authorize_topic: F,
    ) -> EventsAction
    where
        F: FnOnce(&str, &str, &str) -> bool,
    {
        let cmd = match parse_events_client_frame(raw) {
            Ok(c) => c,
            Err(close_action) => return close_action,
        };

        if !self.consume_rate_limit_token(now_secs) {
            let req_id = match &cmd {
                EventsClientCommand::Subscribe { request_id, .. }
                | EventsClientCommand::Unsubscribe { request_id, .. }
                | EventsClientCommand::Ping { request_id, .. } => request_id.as_deref(),
            };
            if self.consecutive_rl_violations >= MAX_CONSECUTIVE_RATE_LIMIT_VIOLATIONS {
                return EventsAction::Close {
                    code: 1008,
                    reason: "Control message rate limit abuse",
                    preceding_error: Some(events_error_frame(
                        "RATE_LIMITED",
                        "Control message rate limit exceeded",
                        req_id,
                    )),
                };
            }
            return EventsAction::SendJson(events_error_frame(
                "RATE_LIMITED",
                "Control message rate limit exceeded",
                req_id,
            ));
        }

        match cmd {
            EventsClientCommand::Ping { seq, request_id } => {
                let mut m = serde_json::Map::new();
                m.insert(
                    "protocol_version".to_owned(),
                    json!(EVENTS_PROTOCOL_VERSION),
                );
                m.insert("type".to_owned(), json!("session.pong"));
                if let Some(s) = seq {
                    m.insert("seq".to_owned(), s);
                }
                if let Some(r) = request_id {
                    m.insert("request_id".to_owned(), json!(r));
                }
                EventsAction::SendJson(Value::Object(m).to_string())
            }
            EventsClientCommand::Subscribe {
                topic_pattern,
                request_id,
            } => {
                if !is_valid_topic_pattern(&topic_pattern) {
                    return EventsAction::SendJson(events_error_frame(
                        "INVALID_TOPIC",
                        "Invalid topic_pattern syntax",
                        request_id.as_deref(),
                    ));
                }
                if self.subscriptions.len() >= MAX_SUBSCRIPTIONS_PER_CONN {
                    return EventsAction::SendJson(events_error_frame(
                        "SUBSCRIPTION_LIMIT_EXCEEDED",
                        "Subscription limit of 32 reached",
                        request_id.as_deref(),
                    ));
                }
                if !authorize_topic(&self.tenant_id, &self.principal_id, &topic_pattern) {
                    return EventsAction::SendJson(events_error_frame(
                        "FORBIDDEN_SUBSCRIPTION",
                        "Subscription denied by topic authorizer",
                        request_id.as_deref(),
                    ));
                }
                self.next_sub_seq += 1;
                let sub_id = format!("sub_{}_{}", self.connection_id, self.next_sub_seq);
                self.subscriptions
                    .insert(sub_id.clone(), topic_pattern.clone());
                let mut m = serde_json::Map::new();
                m.insert(
                    "protocol_version".to_owned(),
                    json!(EVENTS_PROTOCOL_VERSION),
                );
                m.insert("type".to_owned(), json!("events.subscribed"));
                m.insert("subscription_id".to_owned(), json!(sub_id));
                m.insert("topic_pattern".to_owned(), json!(topic_pattern));
                if let Some(r) = request_id {
                    m.insert("request_id".to_owned(), json!(r));
                }
                EventsAction::SendJson(Value::Object(m).to_string())
            }
            EventsClientCommand::Unsubscribe {
                subscription_id,
                topic,
                request_id,
            } => {
                let removed = if let Some(ref sid) = subscription_id {
                    self.subscriptions.remove(sid).is_some()
                } else if let Some(ref pat) = topic {
                    let matching: Vec<String> = self
                        .subscriptions
                        .iter()
                        .filter(|(_, p)| *p == pat)
                        .map(|(k, _)| k.clone())
                        .collect();
                    let any = !matching.is_empty();
                    for k in matching {
                        self.subscriptions.remove(&k);
                    }
                    any
                } else {
                    false
                };
                let mut m = serde_json::Map::new();
                m.insert(
                    "protocol_version".to_owned(),
                    json!(EVENTS_PROTOCOL_VERSION),
                );
                m.insert("type".to_owned(), json!("events.unsubscribed"));
                m.insert("removed".to_owned(), json!(removed));
                if let Some(sid) = subscription_id {
                    m.insert("subscription_id".to_owned(), json!(sid));
                }
                if let Some(t) = topic {
                    m.insert("topic".to_owned(), json!(t));
                }
                if let Some(r) = request_id {
                    m.insert("request_id".to_owned(), json!(r));
                }
                EventsAction::SendJson(Value::Object(m).to_string())
            }
        }
    }

    /// Enqueue a tenant-isolated event delivery if `event_tenant_id == self.tenant_id` and at
    /// least one owned subscription matches `event_topic`.
    ///
    /// Returns:
    /// - `Ok(None)` if enqueued or not matched / different tenant (strictly isolated)
    /// - `Ok(Some(error_frame))` if skipped via non-fatal `FRAME_TOO_LARGE`
    /// - `Err(EventsAction::Close { code: 1008, .. })` on slow-consumer / global-budget overflow.
    /// # Errors
    /// Returns [`EventsAction::Close`] (`1008`) on slow-consumer or global-budget overflow.
    pub fn enqueue_delivery(
        &mut self,
        event_tenant_id: &str,
        event_topic: &str,
        event_envelope: &Value,
    ) -> Result<Option<String>, EventsAction> {
        if event_tenant_id != self.tenant_id {
            return Ok(None);
        }
        if !self
            .subscriptions
            .values()
            .any(|pat| topic_matches_pattern(event_topic, pat))
        {
            return Ok(None);
        }
        let frame = json!({
            "protocol_version": EVENTS_PROTOCOL_VERSION,
            "type": "events.delivery",
            "event": event_envelope,
        })
        .to_string();
        let len = frame.len();
        if len > MAX_EVENTS_FRAME_BYTES {
            return Ok(Some(events_error_frame(
                "FRAME_TOO_LARGE",
                "Event delivery frame exceeds 65536 bytes",
                None,
            )));
        }
        if self.outbound_queue.len() >= MAX_QUEUED_EVENTS_PER_CONN
            || self.queued_bytes.saturating_add(len) > MAX_QUEUED_BYTES_PER_CONN
        {
            return Err(EventsAction::Close {
                code: 1008,
                reason: "Slow consumer outbound queue overflow",
                preceding_error: None,
            });
        }
        // Enforce global byte budget independently so one tenant saturating global memory
        // never disconnects a healthy subscriber in another tenant (matches Python broker.py).
        if !self.global_budget.try_reserve(len) {
            return Ok(Some(events_error_frame(
                "BACKPRESSURE_DROPPED",
                "Global events queue byte budget exhausted",
                None,
            )));
        }
        self.queued_bytes += len;
        self.outbound_queue.push_back(frame);
        Ok(None)
    }

    /// Pop the next queued outbound delivery frame and release its byte budget.
    pub fn pop_delivery(&mut self) -> Option<String> {
        let frame = self.outbound_queue.pop_front()?;
        let len = frame.len();
        self.queued_bytes = self.queued_bytes.saturating_sub(len);
        self.global_budget.release(len);
        Some(frame)
    }
}

impl Drop for EventsSessionStateMachine {
    fn drop(&mut self) {
        if self.queued_bytes > 0 {
            self.global_budget.release(self.queued_bytes);
            self.queued_bytes = 0;
        }
    }
}

/// Construct a frozen `events.error` frame.
#[must_use]
pub fn events_error_frame(code: &str, message: &str, request_id: Option<&str>) -> String {
    let mut m = serde_json::Map::new();
    m.insert(
        "protocol_version".to_owned(),
        json!(EVENTS_PROTOCOL_VERSION),
    );
    m.insert("type".to_owned(), json!("events.error"));
    m.insert("code".to_owned(), json!(code));
    m.insert("message".to_owned(), json!(message));
    if let Some(r) = request_id {
        m.insert("request_id".to_owned(), json!(r));
    }
    Value::Object(m).to_string()
}

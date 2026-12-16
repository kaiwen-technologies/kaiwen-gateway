//! Typed `/ws/synthetic/v1` application control protocol and explicit call state machine (`GW2.2-C`).
//!
//! Pure, transport-agnostic protocol parsing and state transitions separated from WebSocket
//! framing, socket ownership, and Core admission/supervision (`ws.rs`).
//!
//! ## Python Parity & Intentional Rust Hardening
//! - Matches Python `src/kaiwen_gateway/transports/synthetic/{protocol,adapter,endpoint}.py` (`v1`):
//!   - Flat top-level JSON object with `"event"` discriminator.
//!   - Client events: `session.ping`, `session.end`, `call.start`, `call.end`.
//!   - Server events: `session.ready`, `session.pong`, `call.started`, `call.ended`.
//!   - Zero JSON error frames; all protocol/schema/identity/state errors close the WebSocket with
//!     exact RFC 6455 close codes (`1000`, `1003`, `1007`, `1008`, `1009`, `1011`) and `<= 123`
//!     UTF-8 byte close reasons.
//!   - Logical `call.end` transitions `Connected -> Disconnected` (idempotent on repeat) while
//!     keeping the WebSocket session open; physical Core capacity leases and `ActiveCallReservation`
//!     ownership remain bound strictly to verified transport termination (`ws.rs`).
//! - Intentional Rust security hardening (documented in `docs/planning/GW2_2_WEBSOCKET_DESIGN.md`):
//!   1. Rejects duplicate JSON object keys at any nesting level (`1007`) to prevent ambiguous
//!      authority-bearing fields.
//!   2. Enforces explicit JSON nesting depth cap (`MAX_JSON_NESTING_DEPTH = 16`, `1007`).
//!   3. Validates identity-spoofing claims (`call_id`, `tenant_id`, `provider_id`, `connection_id`,
//!      `allowed_scopes`) across **all four** client events, not only `call.*`.

use std::collections::BTreeMap;
use std::fmt;

use kaiwen_core::identity::VerifiedConnectionContext;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Serialize;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

/// Authoritative synthetic control protocol version string (`"v1"`).
pub const SYNTHETIC_PROTOCOL_VERSION: &str = "v1";
/// Maximum allowed UTF-8 byte length of an inbound text control frame (`64 KiB`, matches Python).
pub const MAX_SYNTHETIC_FRAME_BYTES: usize = 65_536;
/// Maximum allowed `seq` integer on `session.ping` (matches Python `MAX_PING_SEQ`).
pub const MAX_PING_SEQ: i64 = 2_147_483_647;
/// Maximum allowed `code` integer on `call.end` (`0..=65535`).
pub const MAX_CALL_END_CODE: i64 = 65_535;
/// Maximum Unicode scalar character count for `stream_id` and `reason` (matches Python `len(str)`).
pub const MAX_TEXT_FIELD_CHARS: usize = 128;
/// Maximum number of entries in `call.start` `metadata`.
pub const MAX_METADATA_ENTRIES: usize = 32;
/// Maximum Unicode scalar character count for a `metadata` key.
pub const MAX_METADATA_KEY_CHARS: usize = 64;
/// Maximum Unicode scalar character count for a `metadata` string value.
pub const MAX_METADATA_STR_VALUE_CHARS: usize = 256;
/// Explicit JSON nesting depth ceiling (intentional Rust `DoS` hardening).
pub const MAX_JSON_NESTING_DEPTH: usize = 16;
/// RFC 6455 §5.5 maximum close-frame reason length in UTF-8 bytes.
pub const MAX_CLOSE_REASON_BYTES: usize = 123;

/// Truncate a UTF-8 close reason safely to at most [`MAX_CLOSE_REASON_BYTES`] bytes without
/// splitting a multi-byte scalar value.
#[must_use]
pub fn truncate_close_reason(reason: &str) -> String {
    if reason.len() <= MAX_CLOSE_REASON_BYTES {
        return reason.to_owned();
    }
    let mut end = 0;
    for (idx, ch) in reason.char_indices() {
        let next = idx + ch.len_utf8();
        if next > MAX_CLOSE_REASON_BYTES {
            break;
        }
        end = next;
    }
    reason[..end].to_owned()
}

/// Sanitized protocol error carrying an exact RFC 6455 close code and bounded static/safe reason.
///
/// Never echoes raw tokens, secrets, or arbitrary client-supplied payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError {
    close_code: CloseCode,
    close_reason: String,
}

impl ProtocolError {
    fn new(close_code: CloseCode, reason: impl AsRef<str>) -> Self {
        Self {
            close_code,
            close_reason: truncate_close_reason(reason.as_ref()),
        }
    }

    /// Exact RFC 6455 close code (`1007`, `1008`, `1009`, `1011`).
    #[must_use]
    pub const fn close_code(&self) -> CloseCode {
        self.close_code
    }

    /// Secret-safe close reason guaranteed `<= 123` UTF-8 bytes.
    #[must_use]
    pub fn close_reason(&self) -> &str {
        &self.close_reason
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Synthetic protocol error ({}): {}",
            u16::from(self.close_code),
            self.close_reason
        )
    }
}

impl std::error::Error for ProtocolError {}

/// Validated scalar value permitted inside `call.start` `metadata` (matches Python).
#[derive(Debug, Clone, PartialEq)]
pub enum MetadataScalar {
    /// Boolean value.
    Bool(bool),
    /// Signed 64-bit integer value.
    Int(i64),
    /// Unsigned 64-bit integer value.
    Uint(u64),
    /// Finite IEEE-754 floating-point value.
    Float(f64),
    /// UTF-8 string value (`<= 256` Unicode scalar values).
    String(String),
}

/// Parsed and authority-validated inbound `/ws/synthetic/v1` client frame.
#[derive(Debug, Clone, PartialEq)]
pub enum SyntheticClientFrame {
    /// `{"event":"session.ping","seq":<optional 0..=2147483647>}`
    SessionPing {
        /// Optional sequence number echoed verbatim in `session.pong`.
        seq: Option<u32>,
    },
    /// `{"event":"session.end"}`
    SessionEnd,
    /// `{"event":"call.start","stream_id":<optional>,"metadata":<optional>}`
    CallStart {
        /// Optional logical stream identifier (`1..=128` chars).
        stream_id: Option<String>,
        /// Optional validated flat scalar metadata (`<= 32` entries).
        metadata: BTreeMap<String, MetadataScalar>,
    },
    /// `{"event":"call.end","reason":<optional>,"code":<optional 0..=65535>}`
    CallEnd {
        /// Logical end reason (defaults to `"caller_hangup"`).
        reason: String,
        /// Optional numeric cause code (`0..=65535`).
        code: Option<u16>,
    },
}

/// Logical telephony call state inside a live `/ws/synthetic/v1` session.
///
/// Distinct from physical transport/socket ownership: transitioning to `Disconnected` via
/// `call.end` does **not** release Core capacity leases or `ActiveCallReservation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyntheticCallState {
    /// Session accepted and `session.ready` emitted; no call started yet.
    Idle,
    /// `call.start` succeeded; logical call is active.
    Connected,
    /// Logical call ended (`call.end`, `session.end`, or transport close).
    Disconnected {
        /// Initial reason recorded on first transition to `Disconnected`.
        reason: String,
        /// Initial code recorded on first transition to `Disconnected`.
        code: Option<u16>,
    },
}

impl SyntheticCallState {
    /// Canonical lowercase state name matching Python `TelephonyCallState.value`.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Connected => "connected",
            Self::Disconnected { .. } => "disconnected",
        }
    }
}

/// Action returned by [`SyntheticSessionStateMachine::handle_client_frame`] for `ws.rs` to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolAction {
    /// Send a single serialized compact JSON text frame (`session.pong`, `call.started`, `call.ended`).
    SendText(String),
    /// Close the WebSocket cleanly with `code` and bounded `reason` (e.g. `session.end` -> `1000`).
    CloseSession {
        /// RFC 6455 close code.
        code: CloseCode,
        /// Static secret-safe close reason.
        reason: &'static str,
    },
}

/// Explicit per-session `/ws/synthetic/v1` application state machine.
#[derive(Debug, Clone)]
pub struct SyntheticSessionStateMachine {
    ready_emitted: bool,
    call_state: SyntheticCallState,
}

impl Default for SyntheticSessionStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl SyntheticSessionStateMachine {
    /// Construct initial post-upgrade state machine (`ready_emitted = false`, `call_state = Idle`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ready_emitted: false,
            call_state: SyntheticCallState::Idle,
        }
    }

    /// Return `true` iff `session.ready` has been emitted.
    #[must_use]
    pub const fn is_ready_emitted(&self) -> bool {
        self.ready_emitted
    }

    /// Current logical call state.
    #[must_use]
    pub const fn call_state(&self) -> &SyntheticCallState {
        &self.call_state
    }

    /// Emit the single authoritative `session.ready` JSON frame immediately after authentication,
    /// admission, and live WebSocket upgrade.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] (`1011`) if `session.ready` was already emitted or serialization fails.
    pub fn emit_session_ready(
        &mut self,
        verified: &VerifiedConnectionContext,
    ) -> Result<String, ProtocolError> {
        if self.ready_emitted {
            return Err(ProtocolError::new(
                CloseCode::Error,
                "session.ready already emitted",
            ));
        }
        let mut allowed_scopes: Vec<&str> = verified
            .allowed_scopes()
            .iter()
            .map(kaiwen_core::identity::PermissionScope::as_str)
            .collect();
        allowed_scopes.sort_unstable();

        let msg = SessionReadyFrame {
            event: "session.ready",
            protocol_version: SYNTHETIC_PROTOCOL_VERSION,
            connection_id: verified.connection_id().as_str(),
            tenant_id: verified.tenant_id().as_str(),
            call_id: verified.call_id().as_str(),
            allowed_scopes,
        };
        let json = serialize_compact(&msg)?;
        self.ready_emitted = true;
        Ok(json)
    }

    /// Apply a validated [`SyntheticClientFrame`] to the session state machine and return the
    /// exact transport action (`SendText` or `CloseSession`).
    ///
    /// # Errors
    /// Returns [`ProtocolError`] (`1008` on invalid call transition, `1011` if called before
    /// `session.ready` or on serialization error).
    pub fn handle_client_frame(
        &mut self,
        frame: SyntheticClientFrame,
        verified: &VerifiedConnectionContext,
    ) -> Result<ProtocolAction, ProtocolError> {
        if !self.ready_emitted {
            return Err(ProtocolError::new(
                CloseCode::Error,
                "Protocol message received before session.ready",
            ));
        }

        match frame {
            SyntheticClientFrame::SessionPing { seq } => {
                let msg = SessionPongFrame {
                    event: "session.pong",
                    seq,
                };
                Ok(ProtocolAction::SendText(serialize_compact(&msg)?))
            }
            SyntheticClientFrame::SessionEnd => {
                if matches!(self.call_state, SyntheticCallState::Connected) {
                    self.call_state = SyntheticCallState::Disconnected {
                        reason: "session_ended".to_owned(),
                        code: None,
                    };
                }
                Ok(ProtocolAction::CloseSession {
                    code: CloseCode::Normal,
                    reason: "Session ended by client",
                })
            }
            SyntheticClientFrame::CallStart { stream_id, .. } => match &self.call_state {
                SyntheticCallState::Idle => {
                    self.call_state = SyntheticCallState::Connected;
                    let msg = CallStartedFrame {
                        event: "call.started",
                        call_id: verified.call_id().as_str(),
                        state: "connected",
                        stream_id: stream_id.as_deref(),
                    };
                    Ok(ProtocolAction::SendText(serialize_compact(&msg)?))
                }
                other => Err(ProtocolError::new(
                    CloseCode::Policy,
                    format!(
                        "Invalid telephony call transition: cannot perform 'call.start' from state '{}'",
                        other.as_str()
                    ),
                )),
            },
            SyntheticClientFrame::CallEnd { reason, code } => match &self.call_state {
                SyntheticCallState::Idle => Err(ProtocolError::new(
                    CloseCode::Policy,
                    "Invalid telephony call transition: cannot perform 'call.end' from state 'idle'",
                )),
                SyntheticCallState::Connected => {
                    let msg = CallEndedFrame {
                        event: "call.ended",
                        call_id: verified.call_id().as_str(),
                        state: "disconnected",
                        reason: &reason,
                        idempotent: None,
                        code,
                    };
                    let json = serialize_compact(&msg)?;
                    self.call_state = SyntheticCallState::Disconnected { reason, code };
                    Ok(ProtocolAction::SendText(json))
                }
                SyntheticCallState::Disconnected {
                    reason: initial_reason,
                    code: initial_code,
                } => {
                    // Idempotent duplicate `call.end`: preserves initial `reason` and `code`.
                    let msg = CallEndedFrame {
                        event: "call.ended",
                        call_id: verified.call_id().as_str(),
                        state: "disconnected",
                        reason: initial_reason,
                        idempotent: Some(true),
                        code: *initial_code,
                    };
                    Ok(ProtocolAction::SendText(serialize_compact(&msg)?))
                }
            },
        }
    }

    /// Record transport closure (transitions `Connected -> Disconnected("transport_closed")`).
    pub fn on_transport_closed(&mut self) {
        if matches!(self.call_state, SyntheticCallState::Connected) {
            self.call_state = SyntheticCallState::Disconnected {
                reason: "transport_closed".to_owned(),
                code: None,
            };
        }
    }
}

/// Parse, strictly validate, and authority-check an inbound `/ws/synthetic/v1` text frame.
///
/// Enforces:
/// 1. `raw_text.len() <= MAX_SYNTHETIC_FRAME_BYTES` (`1009`).
/// 2. Strict JSON with finite numbers, no duplicate object keys, and nesting depth `<= 16` (`1007`).
/// 3. Root JSON object with non-empty string `"event"` (`1007`) in supported allowlist (`1008`).
/// 4. Authority-bearing identity validation (`call_id`, `tenant_id`, `provider_id`, `connection_id`,
///    `allowed_scopes`) against `verified` (`1007`).
/// 5. Exact per-event schema validation matching Python `synthetic/protocol.py` (`1007`).
///
/// # Errors
/// Returns a sanitized [`ProtocolError`] carrying the exact RFC 6455 close code and bounded reason.
pub fn parse_client_frame(
    raw_text: &str,
    verified: &VerifiedConnectionContext,
) -> Result<SyntheticClientFrame, ProtocolError> {
    if raw_text.len() > MAX_SYNTHETIC_FRAME_BYTES {
        return Err(ProtocolError::new(
            CloseCode::Size,
            format!(
                "Message size ({} bytes) exceeds maximum limit of {MAX_SYNTHETIC_FRAME_BYTES} bytes",
                raw_text.len()
            ),
        ));
    }

    let root = parse_strict_json(raw_text)?;
    let StrictJson::Object(map) = root else {
        return Err(ProtocolError::new(
            CloseCode::Invalid,
            "Malformed control message: root payload must be a JSON object",
        ));
    };

    let event = match map.get("event") {
        Some(StrictJson::String(s)) if !s.is_empty() => s.as_str(),
        _ => {
            return Err(ProtocolError::new(
                CloseCode::Invalid,
                "Malformed control message: missing or invalid 'event' string",
            ));
        }
    };

    if !matches!(
        event,
        "session.ping" | "session.end" | "call.start" | "call.end"
    ) {
        // Fixed reason string — never reflects client-controlled event name.
        return Err(ProtocolError::new(
            CloseCode::Policy,
            "Unsupported event type",
        ));
    }

    // Validate authority-bearing identity claims against verified context on ALL client events.
    verify_untrusted_identity_claims(&map, verified)?;

    match event {
        "session.ping" => parse_session_ping(&map),
        "session.end" => Ok(SyntheticClientFrame::SessionEnd),
        "call.start" => parse_call_start(&map),
        "call.end" => parse_call_end(&map),
        _ => Err(ProtocolError::new(
            CloseCode::Policy,
            "Unsupported event type",
        )),
    }
}

fn verify_untrusted_identity_claims(
    map: &BTreeMap<String, StrictJson>,
    verified: &VerifiedConnectionContext,
) -> Result<(), ProtocolError> {
    if let Some(val) = map.get("call_id") {
        if !matches!(val, StrictJson::String(s) if s == verified.call_id().as_str()) {
            return Err(ProtocolError::new(
                CloseCode::Invalid,
                "Malformed control message: Client-supplied call_id cannot override verified call context",
            ));
        }
    }
    if let Some(val) = map.get("tenant_id") {
        if !matches!(val, StrictJson::String(s) if s == verified.tenant_id().as_str()) {
            return Err(ProtocolError::new(
                CloseCode::Invalid,
                "Malformed control message: Client-supplied tenant_id cannot override verified tenant context",
            ));
        }
    }
    if let Some(val) = map.get("provider_id") {
        if !matches!(val, StrictJson::String(s) if s == verified.provider_id().as_str()) {
            return Err(ProtocolError::new(
                CloseCode::Invalid,
                "Malformed control message: Client-supplied provider_id cannot override verified provider context",
            ));
        }
    }
    if let Some(val) = map.get("connection_id") {
        if !matches!(val, StrictJson::String(s) if s == verified.connection_id().as_str()) {
            return Err(ProtocolError::new(
                CloseCode::Invalid,
                "Malformed control message: Client-supplied connection_id cannot override verified connection context",
            ));
        }
    }
    if map.contains_key("allowed_scopes") {
        return Err(ProtocolError::new(
            CloseCode::Invalid,
            "Malformed control message: Client-supplied allowed_scopes cannot override verified context",
        ));
    }
    Ok(())
}

fn parse_session_ping(
    map: &BTreeMap<String, StrictJson>,
) -> Result<SyntheticClientFrame, ProtocolError> {
    let seq = match map.get("seq") {
        None => None,
        Some(StrictJson::Int(n)) if (0..=MAX_PING_SEQ).contains(n) => u32::try_from(*n).ok(),
        Some(StrictJson::Uint(n)) if *n <= u64::try_from(MAX_PING_SEQ).unwrap_or(0) => {
            u32::try_from(*n).ok()
        }
        Some(_) => {
            return Err(ProtocolError::new(
                CloseCode::Invalid,
                "Malformed control message: 'seq' must be a non-negative integer <= 2147483647",
            ));
        }
    };
    Ok(SyntheticClientFrame::SessionPing { seq })
}

fn parse_call_start(
    map: &BTreeMap<String, StrictJson>,
) -> Result<SyntheticClientFrame, ProtocolError> {
    let stream_id = match map.get("stream_id") {
        None => None,
        Some(StrictJson::String(s))
            if !s.is_empty() && s.chars().count() <= MAX_TEXT_FIELD_CHARS =>
        {
            Some(s.clone())
        }
        Some(_) => {
            return Err(ProtocolError::new(
                CloseCode::Invalid,
                "Malformed control message: 'stream_id' must be a non-empty string <= 128 chars",
            ));
        }
    };

    let mut metadata = BTreeMap::new();
    if let Some(meta_val) = map.get("metadata") {
        let StrictJson::Object(meta_obj) = meta_val else {
            return Err(ProtocolError::new(
                CloseCode::Invalid,
                "Malformed control message: 'metadata' must be a JSON object",
            ));
        };
        if meta_obj.len() > MAX_METADATA_ENTRIES {
            return Err(ProtocolError::new(
                CloseCode::Invalid,
                "Malformed control message: 'metadata' exceeds maximum 32 entries",
            ));
        }
        for (k, v) in meta_obj {
            if k.is_empty() || k.chars().count() > MAX_METADATA_KEY_CHARS {
                return Err(ProtocolError::new(
                    CloseCode::Invalid,
                    "Malformed control message: metadata key must be 1..=64 chars",
                ));
            }
            let scalar = match v {
                StrictJson::Bool(b) => MetadataScalar::Bool(*b),
                StrictJson::Int(i) => MetadataScalar::Int(*i),
                StrictJson::Uint(u) => MetadataScalar::Uint(*u),
                StrictJson::Float(f) if f.is_finite() => MetadataScalar::Float(*f),
                StrictJson::String(s) if s.chars().count() <= MAX_METADATA_STR_VALUE_CHARS => {
                    MetadataScalar::String(s.clone())
                }
                _ => {
                    return Err(ProtocolError::new(
                        CloseCode::Invalid,
                        "Malformed control message: metadata value must be bool, finite number, or string <= 256 chars",
                    ));
                }
            };
            metadata.insert(k.clone(), scalar);
        }
    }

    Ok(SyntheticClientFrame::CallStart {
        stream_id,
        metadata,
    })
}

fn parse_call_end(
    map: &BTreeMap<String, StrictJson>,
) -> Result<SyntheticClientFrame, ProtocolError> {
    let reason = match map.get("reason") {
        None => "caller_hangup".to_owned(),
        Some(StrictJson::String(s))
            if !s.is_empty() && s.chars().count() <= MAX_TEXT_FIELD_CHARS =>
        {
            s.clone()
        }
        Some(_) => {
            return Err(ProtocolError::new(
                CloseCode::Invalid,
                "Malformed control message: 'reason' must be a non-empty string <= 128 chars",
            ));
        }
    };

    let code = match map.get("code") {
        None => None,
        Some(StrictJson::Int(n)) if (0..=MAX_CALL_END_CODE).contains(n) => u16::try_from(*n).ok(),
        Some(StrictJson::Uint(n)) if *n <= u64::try_from(MAX_CALL_END_CODE).unwrap_or(0) => {
            u16::try_from(*n).ok()
        }
        Some(_) => {
            return Err(ProtocolError::new(
                CloseCode::Invalid,
                "Malformed control message: 'code' must be an integer between 0 and 65535",
            ));
        }
    };

    Ok(SyntheticClientFrame::CallEnd { reason, code })
}

// ---------------------------------------------------------------------------
// Outbound Server Event Serialization (Compact JSON, Exact Python Field Names)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct SessionReadyFrame<'a> {
    event: &'static str,
    protocol_version: &'static str,
    connection_id: &'a str,
    tenant_id: &'a str,
    call_id: &'a str,
    allowed_scopes: Vec<&'a str>,
}

#[derive(Serialize)]
struct SessionPongFrame {
    event: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    seq: Option<u32>,
}

#[derive(Serialize)]
struct CallStartedFrame<'a> {
    event: &'static str,
    call_id: &'a str,
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_id: Option<&'a str>,
}

#[derive(Serialize)]
struct CallEndedFrame<'a> {
    event: &'static str,
    call_id: &'a str,
    state: &'static str,
    reason: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    idempotent: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<u16>,
}

fn serialize_compact<T: Serialize>(value: &T) -> Result<String, ProtocolError> {
    serde_json::to_string(value)
        .map_err(|_| ProtocolError::new(CloseCode::Error, "Internal server error"))
}

// ---------------------------------------------------------------------------
// Strict Bounded JSON Deserializer (Duplicate-Key & Nesting-Depth Rejection)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum StrictJson {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    String(String),
    Array,
    Object(BTreeMap<String, Self>),
}

struct StrictJsonSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictJsonSeed {
    type Value = StrictJson;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > MAX_JSON_NESTING_DEPTH {
            return Err(de::Error::custom(
                "JSON nesting depth exceeds maximum limit",
            ));
        }
        deserializer.deserialize_any(StrictJsonVisitor { depth: self.depth })
    }
}

struct StrictJsonVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for StrictJsonVisitor {
    type Value = StrictJson;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a valid strict JSON value")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(StrictJson::Null)
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(StrictJson::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(StrictJson::Int(v))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(StrictJson::Uint(v))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if !v.is_finite() {
            return Err(E::custom("non-finite floating-point value not permitted"));
        }
        Ok(StrictJson::Float(v))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(StrictJson::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(StrictJson::String(v))
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let next_depth = self.depth.saturating_add(1);
        if next_depth > MAX_JSON_NESTING_DEPTH {
            return Err(de::Error::custom(
                "JSON nesting depth exceeds maximum limit",
            ));
        }
        while seq
            .next_element_seed(StrictJsonSeed { depth: next_depth })?
            .is_some()
        {}
        Ok(StrictJson::Array)
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let next_depth = self.depth.saturating_add(1);
        if next_depth > MAX_JSON_NESTING_DEPTH {
            return Err(de::Error::custom(
                "JSON nesting depth exceeds maximum limit",
            ));
        }
        let mut out = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            let val = map.next_value_seed(StrictJsonSeed { depth: next_depth })?;
            if out.insert(key, val).is_some() {
                return Err(de::Error::custom("duplicate JSON object key not permitted"));
            }
        }
        Ok(StrictJson::Object(out))
    }
}

fn parse_strict_json(raw_text: &str) -> Result<StrictJson, ProtocolError> {
    let mut de = serde_json::Deserializer::from_str(raw_text);
    let val = StrictJsonSeed { depth: 0 }
        .deserialize(&mut de)
        .map_err(|err| {
            let msg = err.to_string();
            if msg.contains("duplicate JSON object key") {
                ProtocolError::new(
                    CloseCode::Invalid,
                    "Invalid JSON payload: duplicate object key not permitted",
                )
            } else if msg.contains("nesting depth") {
                ProtocolError::new(
                    CloseCode::Invalid,
                    "Invalid JSON payload: nesting depth exceeds maximum limit",
                )
            } else {
                ProtocolError::new(CloseCode::Invalid, "Invalid JSON payload")
            }
        })?;
    de.end()
        .map_err(|_| ProtocolError::new(CloseCode::Invalid, "Invalid JSON payload"))?;
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaiwen_core::error::CoreError;
    use kaiwen_core::identity::{
        resolve_verified_connection_context, CallAuthorizationPort, CallId, ConnectionId,
        ProviderAuthenticatorPort, ProviderId, ProviderPrincipal, ScopeSet, TenantCallBinding,
        TenantId, UntrustedConnectionClaims,
    };

    struct DummyPorts;

    impl ProviderAuthenticatorPort for DummyPorts {
        fn authenticate_provider(
            &self,
            _connection_id: &ConnectionId,
            _claims: &UntrustedConnectionClaims,
        ) -> Result<ProviderPrincipal, CoreError> {
            Ok(ProviderPrincipal::new(
                ProviderId::new("synthetic").expect("provider"),
            ))
        }
    }

    impl CallAuthorizationPort for DummyPorts {
        fn authorize_call(
            &self,
            principal: &ProviderPrincipal,
            _connection_id: &ConnectionId,
            _claims: &UntrustedConnectionClaims,
        ) -> Result<TenantCallBinding, CoreError> {
            Ok(TenantCallBinding::new(
                principal.provider_id().clone(),
                TenantId::new("tenant_proto").expect("tenant"),
                CallId::new("call_proto").expect("call"),
                ScopeSet::from_strs(["voice.stream"], "allowed_scopes").expect("scope"),
                None,
            ))
        }
    }

    fn sample_verified_context() -> VerifiedConnectionContext {
        let ports = DummyPorts;
        let conn_id = ConnectionId::new("conn_syn_unit01").expect("conn_id");
        resolve_verified_connection_context(&ports, &ports, conn_id, None)
            .expect("verified context")
    }

    #[test]
    fn truncate_close_reason_respects_utf8_char_boundaries() {
        // 31 four-byte emojis = 124 bytes; must truncate cleanly to 30 emojis (120 bytes <= 123).
        let emojis = "🦀".repeat(31);
        assert_eq!(emojis.len(), 124);
        let truncated = truncate_close_reason(&emojis);
        assert!(truncated.len() <= MAX_CLOSE_REASON_BYTES);
        assert_eq!(truncated.len(), 120);
        assert_eq!(truncated.chars().count(), 30);

        // Exact boundary 123 ASCII bytes passes unchanged.
        let exact = "a".repeat(123);
        assert_eq!(truncate_close_reason(&exact), exact);
    }

    #[test]
    fn parser_rejects_trailing_garbage_and_nested_duplicate_keys() {
        let verified = sample_verified_context();

        let trailing = parse_client_frame(r#"{"event":"session.ping"} trailing"#, &verified);
        let err = trailing.expect_err("trailing tokens must fail");
        assert_eq!(err.close_code(), CloseCode::Invalid);

        let nested_dup = parse_client_frame(
            r#"{"event":"call.start","metadata":{"a":"1","a":"2"}}"#,
            &verified,
        );
        let err = nested_dup.expect_err("nested duplicate keys must fail");
        assert_eq!(err.close_code(), CloseCode::Invalid);
        assert!(err.close_reason().contains("duplicate object key"));
    }

    #[test]
    fn call_end_defaults_to_caller_hangup_and_preserves_on_duplicate() {
        let verified = sample_verified_context();
        let mut sm = SyntheticSessionStateMachine::new();
        let _ = sm.emit_session_ready(&verified).expect("session.ready");

        let start = parse_client_frame(r#"{"event":"call.start"}"#, &verified).expect("start");
        let _ = sm
            .handle_client_frame(start, &verified)
            .expect("call.started");
        assert_eq!(sm.call_state(), &SyntheticCallState::Connected);

        let end1 = parse_client_frame(r#"{"event":"call.end"}"#, &verified).expect("end1");
        let action1 = sm
            .handle_client_frame(end1, &verified)
            .expect("call.ended 1");
        let ProtocolAction::SendText(json1) = action1 else {
            panic!("expected SendText");
        };
        let v1: serde_json::Value = serde_json::from_str(&json1).expect("valid json");
        assert_eq!(v1["event"], "call.ended");
        assert_eq!(v1["reason"], "caller_hangup");
        assert!(v1.get("idempotent").is_none());

        let end2 = parse_client_frame(
            r#"{"event":"call.end","reason":"override","code":99}"#,
            &verified,
        )
        .expect("end2");
        let action2 = sm
            .handle_client_frame(end2, &verified)
            .expect("call.ended 2");
        let ProtocolAction::SendText(json2) = action2 else {
            panic!("expected SendText");
        };
        let v2: serde_json::Value = serde_json::from_str(&json2).expect("valid json");
        assert_eq!(v2["event"], "call.ended");
        assert_eq!(v2["reason"], "caller_hangup");
        assert!(v2.get("code").is_none());
        assert_eq!(v2["idempotent"], true);
    }

    fn json_keys(raw: &str) -> Vec<String> {
        let val: serde_json::Value = serde_json::from_str(raw).expect("valid server json");
        let mut keys: Vec<String> = val
            .as_object()
            .expect("server event must be JSON object")
            .keys()
            .cloned()
            .collect();
        keys.sort();
        keys
    }

    #[test]
    fn exact_server_event_json_key_sets_and_optional_field_omission() {
        let verified = sample_verified_context();

        // 1. session.ready: exact 6 keys (includes connection_id).
        let mut sm = SyntheticSessionStateMachine::new();
        let ready = sm.emit_session_ready(&verified).expect("ready");
        assert_eq!(
            json_keys(&ready),
            vec![
                "allowed_scopes",
                "call_id",
                "connection_id",
                "event",
                "protocol_version",
                "tenant_id",
            ]
        );

        // 2. session.pong: NO connection_id; seq omitted when absent, present when supplied.
        let req_no_seq = parse_client_frame(r#"{"event":"session.ping"}"#, &verified).unwrap();
        let ProtocolAction::SendText(resp_no_seq) =
            sm.handle_client_frame(req_no_seq, &verified).unwrap()
        else {
            panic!("expected SendText");
        };
        assert_eq!(json_keys(&resp_no_seq), vec!["event"]);

        let req_with_seq =
            parse_client_frame(r#"{"event":"session.ping","seq":42}"#, &verified).unwrap();
        let ProtocolAction::SendText(resp_with_seq) =
            sm.handle_client_frame(req_with_seq, &verified).unwrap()
        else {
            panic!("expected SendText");
        };
        assert_eq!(json_keys(&resp_with_seq), vec!["event", "seq"]);

        // 3. call.started: NO connection_id; stream_id omitted when absent, present when supplied.
        let start_min = parse_client_frame(r#"{"event":"call.start"}"#, &verified).unwrap();
        let ProtocolAction::SendText(started_min) =
            sm.handle_client_frame(start_min, &verified).unwrap()
        else {
            panic!("expected SendText");
        };
        assert_eq!(json_keys(&started_min), vec!["call_id", "event", "state"]);

        let mut sm2 = SyntheticSessionStateMachine::new();
        let _ = sm2.emit_session_ready(&verified).unwrap();
        let start_stream =
            parse_client_frame(r#"{"event":"call.start","stream_id":"st-1"}"#, &verified).unwrap();
        let ProtocolAction::SendText(started_stream) =
            sm2.handle_client_frame(start_stream, &verified).unwrap()
        else {
            panic!("expected SendText");
        };
        assert_eq!(
            json_keys(&started_stream),
            vec!["call_id", "event", "state", "stream_id"]
        );

        // 4. call.ended: NO connection_id; code & idempotent omitted on first default call.end.
        let end_min = parse_client_frame(r#"{"event":"call.end"}"#, &verified).unwrap();
        let ProtocolAction::SendText(ended_min) =
            sm.handle_client_frame(end_min, &verified).unwrap()
        else {
            panic!("expected SendText");
        };
        assert_eq!(
            json_keys(&ended_min),
            vec!["call_id", "event", "reason", "state"]
        );

        // Duplicate call.end without initial code -> adds only "idempotent".
        let end_dup_no_code =
            parse_client_frame(r#"{"event":"call.end","code":500}"#, &verified).unwrap();
        let ProtocolAction::SendText(ended_dup_no_code) =
            sm.handle_client_frame(end_dup_no_code, &verified).unwrap()
        else {
            panic!("expected SendText");
        };
        assert_eq!(
            json_keys(&ended_dup_no_code),
            vec!["call_id", "event", "idempotent", "reason", "state"]
        );

        // call.end with explicit code -> includes "code", omits "idempotent"; duplicate adds "idempotent".
        let end_code = parse_client_frame(
            r#"{"event":"call.end","reason":"done","code":200}"#,
            &verified,
        )
        .unwrap();
        let ProtocolAction::SendText(ended_code) =
            sm2.handle_client_frame(end_code, &verified).unwrap()
        else {
            panic!("expected SendText");
        };
        assert_eq!(
            json_keys(&ended_code),
            vec!["call_id", "code", "event", "reason", "state"]
        );

        let end_dup_code = parse_client_frame(r#"{"event":"call.end"}"#, &verified).unwrap();
        let ProtocolAction::SendText(ended_dup_code) =
            sm2.handle_client_frame(end_dup_code, &verified).unwrap()
        else {
            panic!("expected SendText");
        };
        assert_eq!(
            json_keys(&ended_dup_code),
            vec!["call_id", "code", "event", "idempotent", "reason", "state"]
        );
    }

    #[test]
    fn numeric_representation_compatibility_matrix() {
        let verified = sample_verified_context();

        // Exact i64::MIN, i64::MAX, u64::MAX preserved without precision loss in metadata.
        let exact_meta = format!(
            r#"{{"event":"call.start","metadata":{{"min":{},"imax":{},"umax":{}}}}}"#,
            i64::MIN,
            i64::MAX,
            u64::MAX
        );
        let SyntheticClientFrame::CallStart { metadata, .. } =
            parse_client_frame(&exact_meta, &verified).expect("i64/u64 boundaries accepted")
        else {
            panic!("expected CallStart");
        };
        assert_eq!(metadata.get("min"), Some(&MetadataScalar::Int(i64::MIN)));
        assert_eq!(
            metadata.get("imax"),
            Some(&MetadataScalar::Uint(u64::try_from(i64::MAX).unwrap()))
        );
        assert_eq!(metadata.get("umax"), Some(&MetadataScalar::Uint(u64::MAX)));

        // Immediately outside [i64::MIN, u64::MAX] and 10^50 fall back to finite f64 in serde_json.
        let large_50 = format!("1{}", "0".repeat(50));
        let outside_meta = format!(
            r#"{{"event":"call.start","metadata":{{"below":-9223372036854775809,"above":18446744073709551616,"e50":{large_50},"exp":1.5e10,"nz":-0,"nzf":-0.0}}}}"#
        );
        let SyntheticClientFrame::CallStart { metadata, .. } =
            parse_client_frame(&outside_meta, &verified)
                .expect("finite f64-representable metadata numbers accepted")
        else {
            panic!("expected CallStart");
        };
        assert!(matches!(
            metadata.get("below"),
            Some(MetadataScalar::Float(_))
        ));
        assert!(matches!(
            metadata.get("above"),
            Some(MetadataScalar::Float(_))
        ));
        assert!(matches!(
            metadata.get("e50"),
            Some(MetadataScalar::Float(_))
        ));
        assert!(matches!(
            metadata.get("exp"),
            Some(MetadataScalar::Float(_))
        ));
        assert!(matches!(metadata.get("nz"), Some(MetadataScalar::Float(_))));
        assert!(matches!(
            metadata.get("nzf"),
            Some(MetadataScalar::Float(_))
        ));

        // Integer literal overflowing f64 (10^400) and overflowing exponent (1e999) rejected (1007).
        let huge_400 = format!("1{}", "0".repeat(400));
        for payload in [
            format!(r#"{{"event":"call.start","metadata":{{"n":{huge_400}}}}}"#),
            format!(r#"{{"event":"session.ping","extra":{huge_400}}}"#),
            r#"{"event":"call.start","metadata":{"n":1e999}}"#.to_owned(),
            r#"{"event":"session.ping","extra":1e999}"#.to_owned(),
        ] {
            let err = parse_client_frame(&payload, &verified).expect_err("overflow must fail");
            assert_eq!(err.close_code(), CloseCode::Invalid);
        }

        // Integer-only fields (`seq`, `code`) reject floats, exponent notation, bools, out-of-range,
        // and `-0` (documented serde_json f64(-0.0) representation difference vs Python int(-0)==0).
        for payload in [
            r#"{"event":"session.ping","seq":-0}"#,
            r#"{"event":"session.ping","seq":-0.0}"#,
            r#"{"event":"session.ping","seq":1e2}"#,
            r#"{"event":"session.ping","seq":1e0}"#,
            r#"{"event":"session.ping","seq":-9223372036854775808}"#,
            r#"{"event":"session.ping","seq":18446744073709551615}"#,
            r#"{"event":"call.end","code":-0}"#,
            r#"{"event":"call.end","code":1e2}"#,
            r#"{"event":"call.end","code":65536}"#,
        ] {
            let err = parse_client_frame(payload, &verified).expect_err("must reject");
            assert_eq!(err.close_code(), CloseCode::Invalid);
        }
    }
}

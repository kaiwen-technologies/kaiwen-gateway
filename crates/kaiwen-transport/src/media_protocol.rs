//! Frozen `/ws/synthetic-media/v1` WebSocket protocol & bounded PCM16LE engine (`WP-32`–`WP-38`).
//!
//! Mirrors the exact wire contract of Python `kaiwen_gateway.transports.synthetic.media_*`:
//! - Path: `/ws/synthetic-media/v1`, `"protocol_version": "v1"`.
//! - Binary frames: exact `640`-byte PCM16LE mono `16,000 Hz` `20 ms` frames (`1003` on wrong size,
//!   `1008` before `call.start` or after `call.end`), buffered in a bounded `8`-frame inbound queue.
//! - Text control frames (`<= 65,536` bytes, `1009` if oversized): `session.ping`, `session.end`,
//!   `call.start`, `call.interrupt` (strict schema + turn fencing + stale-turn idempotency +
//!   future-turn `1008`), and `call.end` (`call.ended` emitted only on clean drain; `1011` on failure).

use kaiwen_voice::domain::{AudioFrame, PCM16LE_20MS_16KHZ_BYTES};
use kaiwen_voice::hotpath::BoundedMediaQueue;
use serde_json::{json, Value};

/// Frozen synthetic-media WebSocket path.
pub const SYNTHETIC_MEDIA_WS_PATH: &str = "/ws/synthetic-media/v1";
/// Frozen synthetic-media protocol version.
pub const MEDIA_PROTOCOL_VERSION: &str = "v1";
/// Exact binary PCM16LE audio frame size (`16,000 Hz * 1 ch * 2 bytes * 0.020 s = 640` bytes).
/// Sourced directly from `kaiwen_voice::domain::PCM16LE_20MS_16KHZ_BYTES` (single source of truth).
pub const PCM16LE_FRAME_BYTES: usize = PCM16LE_20MS_16KHZ_BYTES;
/// Maximum control text frame size in UTF-8 bytes (`64 KiB`).
pub const MAX_MEDIA_CONTROL_FRAME_BYTES: usize = 65_536;
/// Bounded inbound audio frame queue capacity (`8` frames, matches `asyncio.Queue(maxsize=8)`).
pub const MEDIA_INBOUND_QUEUE_CAPACITY: usize = 8;
/// Maximum `session.ping` sequence integer (`2^31 - 1`).
pub const MAX_MEDIA_PING_SEQ: i64 = 2_147_483_647;

/// Validated inbound PCM16LE audio frame stored in the bounded queue.
#[derive(Debug, Clone, PartialEq)]
pub struct InboundAudioFrame {
    /// Monotonically increasing inbound sequence number (`0, 1, 2, ...`).
    pub sequence: u64,
    /// Frame timestamp in milliseconds (`sequence * 20.0`).
    pub timestamp_ms: f64,
    /// Active turn ID at ingress time.
    pub turn_id: u64,
    /// Exact 640-byte PCM16LE payload.
    pub payload: Vec<u8>,
}

/// Lifecycle phase of a `/ws/synthetic-media/v1` session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaCallPhase {
    /// Connected and `session.ready` sent; `call.start` not yet received.
    Ready,
    /// `call.start` accepted; binary PCM16LE frames and `call.interrupt` permitted.
    Active,
    /// `call.end` completed; no further binary or call-control frames accepted.
    Ended,
}

/// Action produced by [`SyntheticMediaSessionStateMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaAction {
    /// Send a serialized JSON text control frame to the client.
    SendText(String),
    /// Binary frame accepted into the bounded inbound queue.
    AudioQueued {
        /// Current inbound queue depth after enqueue (`1..=8`).
        queue_depth: usize,
        /// Turn ID tagged onto the frame.
        turn_id: u64,
    },
    /// Inbound queue is at capacity (`8` frames); caller must apply `backpressure_timeout`.
    BackpressureFull,
    /// Send `call.ended` (on clean drain) and close normally (`1000`).
    SendTextAndClose {
        /// Final JSON text frame (e.g., `call.ended`).
        text: String,
        /// Close code (`1000`).
        code: u16,
        /// Static close reason.
        reason: &'static str,
    },
    /// Fail-closed WebSocket close with `(code, reason)`.
    Close {
        /// RFC 6455 close code (`1000`, `1003`, `1007`, `1008`, `1009`, `1011`).
        code: u16,
        /// Static close reason.
        reason: &'static str,
    },
}

fn is_valid_request_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Per-connection `/ws/synthetic-media/v1` state machine backed directly by
/// `kaiwen_voice::hotpath::BoundedMediaQueue` (eliminating duplicate audio queue ownership).
pub struct SyntheticMediaSessionStateMachine {
    connection_id: String,
    tenant_id: String,
    call_id: String,
    allowed_scopes: Vec<String>,
    phase: MediaCallPhase,
    current_turn_id: u64,
    inbound_seq: u64,
    inbound_queue: BoundedMediaQueue,
}

impl SyntheticMediaSessionStateMachine {
    /// Construct a new verified `/ws/synthetic-media/v1` session state machine.
    #[must_use]
    pub fn new(
        connection_id: impl Into<String>,
        tenant_id: impl Into<String>,
        call_id: impl Into<String>,
        mut allowed_scopes: Vec<String>,
    ) -> Self {
        allowed_scopes.sort();
        allowed_scopes.dedup();
        Self {
            connection_id: connection_id.into(),
            tenant_id: tenant_id.into(),
            call_id: call_id.into(),
            allowed_scopes,
            phase: MediaCallPhase::Ready,
            current_turn_id: 1,
            inbound_seq: 0,
            inbound_queue: BoundedMediaQueue::new(MEDIA_INBOUND_QUEUE_CAPACITY, true)
                .unwrap_or_else(|_| unreachable!("MEDIA_INBOUND_QUEUE_CAPACITY is non-zero")),
        }
    }

    /// Current session phase.
    #[must_use]
    pub const fn phase(&self) -> MediaCallPhase {
        self.phase
    }

    /// Current turn identifier (starts at `1`).
    #[must_use]
    pub const fn current_turn_id(&self) -> u64 {
        self.current_turn_id
    }

    /// Current number of frames buffered in the bounded inbound queue (`0..=8`).
    #[must_use]
    pub fn inbound_queue_len(&self) -> usize {
        self.inbound_queue.len()
    }

    /// Pop the next queued inbound PCM16LE audio frame for downstream bridge consumption.
    pub fn pop_inbound_audio(&mut self) -> Option<InboundAudioFrame> {
        let frame = self.inbound_queue.pop()?;
        Some(InboundAudioFrame {
            sequence: frame.sequence(),
            timestamp_ms: frame.timestamp_ms(),
            turn_id: frame.turn_id().unwrap_or(self.current_turn_id),
            payload: frame.payload().to_vec(),
        })
    }

    /// Build the mandatory initial `session.ready` server frame.
    #[must_use]
    pub fn session_ready_frame(&self) -> String {
        json!({
            "event": "session.ready",
            "protocol_version": MEDIA_PROTOCOL_VERSION,
            "connection_id": self.connection_id,
            "tenant_id": self.tenant_id,
            "call_id": self.call_id,
            "allowed_scopes": self.allowed_scopes,
        })
        .to_string()
    }

    /// Handle an incoming binary WebSocket frame (hot path — zero JSON/Base64).
    pub fn handle_binary_frame(&mut self, payload: &[u8]) -> MediaAction {
        match self.phase {
            MediaCallPhase::Ready => {
                return MediaAction::Close {
                    code: 1008,
                    reason: "Binary media received before call.start",
                };
            }
            MediaCallPhase::Ended => {
                return MediaAction::Close {
                    code: 1008,
                    reason: "Binary media received after call.end",
                };
            }
            MediaCallPhase::Active => {}
        }

        if payload.len() != PCM16LE_FRAME_BYTES {
            return MediaAction::Close {
                code: 1003,
                reason: "InvalidAudioFrameSizeError: expected exact 640-byte PCM16LE frame",
            };
        }

        if self.inbound_queue.len() >= MEDIA_INBOUND_QUEUE_CAPACITY {
            return MediaAction::BackpressureFull;
        }

        let seq = self.inbound_seq;
        #[allow(clippy::cast_precision_loss)]
        let timestamp_ms = (seq as f64) * 20.0;
        let Ok(frame) = AudioFrame::new_pcm16le_20ms_16khz(
            payload.to_vec(),
            seq,
            timestamp_ms,
            Some(self.current_turn_id),
        ) else {
            return MediaAction::Close {
                code: 1003,
                reason: "InvalidAudioFrameSizeError: expected exact 640-byte PCM16LE frame",
            };
        };
        if self.inbound_queue.push(frame).is_err() {
            return MediaAction::BackpressureFull;
        }
        self.inbound_seq = self.inbound_seq.saturating_add(1);

        MediaAction::AudioQueued {
            queue_depth: self.inbound_queue.len(),
            turn_id: self.current_turn_id,
        }
    }

    /// Handle an incoming UTF-8 text control frame.
    ///
    /// `clean_drain_ok` controls whether `call.end` drain succeeded (`true` -> emits `call.ended`
    /// + close `1000`; `false` -> omits `call.ended` + close `1011`).
    #[allow(clippy::too_many_lines)]
    pub fn handle_text_frame(&mut self, raw: &str, clean_drain_ok: bool) -> MediaAction {
        if raw.len() > MAX_MEDIA_CONTROL_FRAME_BYTES {
            return MediaAction::Close {
                code: 1009,
                reason: "Control frame exceeds maximum size of 65536 bytes",
            };
        }

        let Ok(val) = serde_json::from_str::<Value>(raw) else {
            return MediaAction::Close {
                code: 1007,
                reason: "Malformed JSON control frame",
            };
        };
        let Some(obj) = val.as_object() else {
            return MediaAction::Close {
                code: 1007,
                reason: "Control frame must be a JSON object",
            };
        };
        let Some(event) = obj.get("event").and_then(Value::as_str) else {
            return MediaAction::Close {
                code: 1007,
                reason: "Control frame missing string event field",
            };
        };

        match event {
            "session.ping" => {
                let seq = match obj.get("seq") {
                    None => None,
                    Some(v) => {
                        if v.is_boolean() || v.is_null() {
                            return MediaAction::Close {
                                code: 1007,
                                reason: "session.ping seq must be integer 0..=2147483647",
                            };
                        }
                        match v.as_i64() {
                            Some(n) if (0..=MAX_MEDIA_PING_SEQ).contains(&n) => Some(n),
                            _ => {
                                return MediaAction::Close {
                                    code: 1007,
                                    reason: "session.ping seq out of bounds",
                                };
                            }
                        }
                    }
                };
                let mut m = serde_json::Map::new();
                m.insert("event".to_owned(), json!("session.pong"));
                if let Some(n) = seq {
                    m.insert("seq".to_owned(), json!(n));
                }
                MediaAction::SendText(Value::Object(m).to_string())
            }
            "session.end" => {
                self.phase = MediaCallPhase::Ended;
                MediaAction::Close {
                    code: 1000,
                    reason: "Session ended by client",
                }
            }
            "call.start" => {
                if let Some(sid) = obj.get("stream_id") {
                    if sid.as_str().is_none_or(|s| s.is_empty() || s.len() > 128) {
                        return MediaAction::Close {
                            code: 1007,
                            reason: "call.start stream_id must be a non-empty string <= 128 chars",
                        };
                    }
                }
                if let Some(meta) = obj.get("metadata") {
                    if !meta.is_object() {
                        return MediaAction::Close {
                            code: 1007,
                            reason: "call.start metadata must be a JSON object",
                        };
                    }
                }
                if self.phase != MediaCallPhase::Ready {
                    return MediaAction::Close {
                        code: 1008,
                        reason: "Duplicate or invalid call.start",
                    };
                }
                if let Some(cid_val) = obj.get("call_id") {
                    if cid_val.as_str() != Some(self.call_id.as_str()) {
                        return MediaAction::Close {
                            code: 1008,
                            reason: "call_id mismatch with verified context",
                        };
                    }
                }
                self.phase = MediaCallPhase::Active;
                MediaAction::SendText(
                    json!({
                        "event": "call.started",
                        "call_id": self.call_id,
                    })
                    .to_string(),
                )
            }
            "call.interrupt" => self.handle_call_interrupt(obj),
            "call.end" => {
                if let Some(reason_v) = obj.get("reason") {
                    if reason_v.as_str().is_none_or(|s| s.len() > 128) {
                        return MediaAction::Close {
                            code: 1007,
                            reason: "call.end reason must be a string <= 128 chars",
                        };
                    }
                }
                if let Some(code_v) = obj.get("code") {
                    if code_v.is_boolean() || code_v.as_i64().is_none() {
                        return MediaAction::Close {
                            code: 1007,
                            reason: "call.end code must be an integer",
                        };
                    }
                }
                if self.phase != MediaCallPhase::Active {
                    return MediaAction::Close {
                        code: 1008,
                        reason: "call.end received while call is not active",
                    };
                }
                if let Some(cid_val) = obj.get("call_id") {
                    if cid_val.as_str() != Some(self.call_id.as_str()) {
                        return MediaAction::Close {
                            code: 1008,
                            reason: "call_id mismatch with verified context",
                        };
                    }
                }
                self.phase = MediaCallPhase::Ended;
                if clean_drain_ok {
                    MediaAction::SendTextAndClose {
                        text: json!({
                            "event": "call.ended",
                            "call_id": self.call_id,
                        })
                        .to_string(),
                        code: 1000,
                        reason: "Call ended cleanly",
                    }
                } else {
                    MediaAction::Close {
                        code: 1011,
                        reason: "Call end drain failed or timed out",
                    }
                }
            }
            _ => MediaAction::Close {
                code: 1008,
                reason: "Unsupported control event",
            },
        }
    }

    fn handle_call_interrupt(&mut self, obj: &serde_json::Map<String, Value>) -> MediaAction {
        // Strict allowed field set: {event, call_id, turn_id, request_id?}
        for key in obj.keys() {
            if !matches!(key.as_str(), "event" | "call_id" | "turn_id" | "request_id") {
                return MediaAction::Close {
                    code: 1007,
                    reason: "Unknown field in call.interrupt",
                };
            }
        }
        let Some(cid) = obj.get("call_id").and_then(Value::as_str) else {
            return MediaAction::Close {
                code: 1007,
                reason: "call.interrupt requires string call_id",
            };
        };
        if cid.is_empty() || cid.len() > 128 {
            return MediaAction::Close {
                code: 1007,
                reason: "call.interrupt call_id length out of bounds",
            };
        }
        let Some(turn_val) = obj.get("turn_id") else {
            return MediaAction::Close {
                code: 1007,
                reason: "call.interrupt requires integer turn_id >= 1",
            };
        };
        if turn_val.is_boolean() {
            return MediaAction::Close {
                code: 1007,
                reason: "call.interrupt turn_id must not be boolean",
            };
        }
        let Some(turn_id) = turn_val.as_u64().filter(|&t| t >= 1) else {
            return MediaAction::Close {
                code: 1007,
                reason: "call.interrupt turn_id must be integer >= 1",
            };
        };
        let request_id = match obj.get("request_id") {
            None => None,
            Some(Value::String(s)) if is_valid_request_id(s) => Some(s.clone()),
            _ => {
                return MediaAction::Close {
                    code: 1007,
                    reason: "Invalid call.interrupt request_id format",
                };
            }
        };

        if self.phase != MediaCallPhase::Active {
            return MediaAction::Close {
                code: 1008,
                reason: "call.interrupt received while call is not active",
            };
        }
        if cid != self.call_id {
            return MediaAction::Close {
                code: 1008,
                reason: "call_id mismatch with verified context",
            };
        }
        if turn_id > self.current_turn_id {
            return MediaAction::Close {
                code: 1008,
                reason: "Cannot interrupt future turn_id",
            };
        }

        let (locally_discarded, new_turn, is_stale) = if turn_id < self.current_turn_id {
            // Stale turn: idempotent response without advancing turn or claiming cancellation
            (0_usize, self.current_turn_id, true)
        } else {
            let next_turn = self.current_turn_id.saturating_add(1);
            let (discarded, _) = self.inbound_queue.purge_stale_turns(next_turn);
            self.current_turn_id = next_turn;
            (discarded, self.current_turn_id, false)
        };

        let mut m = serde_json::Map::new();
        m.insert("event".to_owned(), json!("call.interrupted"));
        m.insert("call_id".to_owned(), json!(self.call_id));
        m.insert("interrupted_turn_id".to_owned(), json!(turn_id));
        m.insert("new_turn_id".to_owned(), json!(new_turn));
        m.insert(
            "locally_discarded_frames".to_owned(),
            json!(locally_discarded),
        );
        m.insert("stale_frames_suppressed".to_owned(), json!(0));
        m.insert("future_generation_cancelled".to_owned(), json!(!is_stale));
        m.insert("transport_pending_cancelled".to_owned(), json!(!is_stale));
        m.insert("provider_playback_cleared".to_owned(), json!(false));
        m.insert("playback_confirmed".to_owned(), json!(false));
        if let Some(r) = request_id {
            m.insert("request_id".to_owned(), json!(r));
        }
        MediaAction::SendText(Value::Object(m).to_string())
    }
}

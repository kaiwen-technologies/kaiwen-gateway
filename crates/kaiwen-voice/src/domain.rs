//! Provider-neutral voice audio frame domain contracts (`G11`, `SEC-006`).
//!
//! Matches `src/kaiwen_gateway/modules/voice/domain.py` invariants:
//! - Immutable validated `AudioFrame` (`1..=65_536` bytes, `8_000..=192_000` Hz, `1..=8` channels,
//!   finite non-negative `timestamp_ms`).
//! - Canonical 20 ms 16 kHz mono PCM16LE frame size (`640` bytes, `tests/fixtures/gw0_golden_v1.json`).
//! - `Debug` redacts raw audio bytes to uphold `SEC-006` (zero raw-audio leakage into logs).

use std::fmt;

/// Maximum permitted raw audio frame payload size (`65,536` bytes = 64 KiB).
pub const DEFAULT_MAX_PAYLOAD_SIZE: usize = 65_536;
/// Canonical 20 ms PCM16LE frame size at 16 kHz mono (`16000 * 0.020 * 2 = 640` bytes).
pub const PCM16LE_20MS_16KHZ_BYTES: usize = 640;
/// Minimum supported audio sample rate (`8,000` Hz).
pub const MIN_SAMPLE_RATE_HZ: u32 = 8_000;
/// Maximum supported audio sample rate (`192,000` Hz).
pub const MAX_SAMPLE_RATE_HZ: u32 = 192_000;
/// Minimum supported channel count (`1`).
pub const MIN_CHANNELS: u8 = 1;
/// Maximum supported channel count (`8`).
pub const MAX_CHANNELS: u8 = 8;

/// Known audio format identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioFormat {
    /// Linear 16-bit signed little-endian PCM (`"pcm16le"`).
    Pcm16Le,
}

impl AudioFormat {
    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pcm16Le => "pcm16le",
        }
    }
}

/// Typed, secret- and audio-safe error definitions for Voice domain and hot-path operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoiceError {
    /// Frame violated format, rate, channel, timing, or non-empty invariants.
    InvalidAudioFrame {
        /// Static diagnostic reason.
        reason: &'static str,
    },
    /// Frame payload exceeded `DEFAULT_MAX_PAYLOAD_SIZE`.
    OversizedAudioFrame {
        /// Actual byte length.
        actual_bytes: usize,
        /// Configured maximum byte length.
        max_bytes: usize,
    },
    /// Frame sequence number violated strict monotonic ordering.
    OutOfOrderAudioFrame {
        /// Expected minimum sequence number.
        expected: u64,
        /// Observed sequence number.
        actual: u64,
    },
    /// Bounded media queue reached capacity (explicit backpressure; zero silent drops).
    MediaBackpressureOverflow {
        /// Configured queue frame capacity.
        capacity: usize,
    },
    /// Outbound frame referenced an unreached future turn ID.
    FutureTurnAudioFrame {
        /// Current active turn ID.
        active_turn_id: u64,
        /// Frame's future turn ID.
        frame_turn_id: u64,
    },
    /// Operation attempted on a closed voice bridge session.
    SessionClosed,
}

impl fmt::Display for VoiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAudioFrame { reason } => write!(f, "invalid audio frame: {reason}"),
            Self::OversizedAudioFrame {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "audio frame payload size {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::OutOfOrderAudioFrame { expected, actual } => {
                write!(f, "out-of-order audio frame: expected >= {expected}, got {actual}")
            }
            Self::MediaBackpressureOverflow { capacity } => {
                write!(f, "bounded media queue overflow (capacity={capacity})")
            }
            Self::FutureTurnAudioFrame {
                active_turn_id,
                frame_turn_id,
            } => write!(
                f,
                "future turn audio frame rejected: active_turn_id={active_turn_id}, frame_turn_id={frame_turn_id}"
            ),
            Self::SessionClosed => write!(f, "voice bridge session is closed"),
        }
    }
}

impl std::error::Error for VoiceError {}

/// Immutable provider-neutral raw audio frame envelope (`G11`).
///
/// `Debug` intentionally redacts `payload` bytes (`<redacted N bytes>`) per `SEC-006`.
#[derive(Clone, PartialEq)]
pub struct AudioFrame {
    payload: Vec<u8>,
    format: AudioFormat,
    sample_rate: u32,
    channels: u8,
    sequence: u64,
    timestamp_ms: f64,
    turn_id: Option<u64>,
}

impl fmt::Debug for AudioFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AudioFrame")
            .field(
                "payload",
                &format_args!("<redacted {} bytes>", self.payload.len()),
            )
            .field("format", &self.format)
            .field("sample_rate", &self.sample_rate)
            .field("channels", &self.channels)
            .field("sequence", &self.sequence)
            .field("timestamp_ms", &self.timestamp_ms)
            .field("turn_id", &self.turn_id)
            .finish()
    }
}

impl AudioFrame {
    /// Construct and validate a new [`AudioFrame`].
    ///
    /// # Errors
    /// Returns [`VoiceError`] if payload, sample rate, channels, or timestamp invariants fail.
    pub fn new(
        payload: Vec<u8>,
        format: AudioFormat,
        sample_rate: u32,
        channels: u8,
        sequence: u64,
        timestamp_ms: f64,
        turn_id: Option<u64>,
    ) -> Result<Self, VoiceError> {
        if payload.is_empty() {
            return Err(VoiceError::InvalidAudioFrame {
                reason: "audio frame payload must not be empty",
            });
        }
        if payload.len() > DEFAULT_MAX_PAYLOAD_SIZE {
            return Err(VoiceError::OversizedAudioFrame {
                actual_bytes: payload.len(),
                max_bytes: DEFAULT_MAX_PAYLOAD_SIZE,
            });
        }
        if !(MIN_SAMPLE_RATE_HZ..=MAX_SAMPLE_RATE_HZ).contains(&sample_rate) {
            return Err(VoiceError::InvalidAudioFrame {
                reason: "sample_rate must be between 8000 and 192000 Hz",
            });
        }
        if !(MIN_CHANNELS..=MAX_CHANNELS).contains(&channels) {
            return Err(VoiceError::InvalidAudioFrame {
                reason: "channels must be between 1 and 8",
            });
        }
        if !timestamp_ms.is_finite() || timestamp_ms < 0.0 {
            return Err(VoiceError::InvalidAudioFrame {
                reason: "timestamp_ms must be finite and non-negative",
            });
        }
        Ok(Self {
            payload,
            format,
            sample_rate,
            channels,
            sequence,
            timestamp_ms,
            turn_id,
        })
    }

    /// Construct a validated 20 ms 16 kHz mono PCM16LE frame (`640` bytes exact).
    ///
    /// # Errors
    /// Returns [`VoiceError::InvalidAudioFrame`] if `payload.len() != 640` or `timestamp_ms` invalid.
    pub fn new_pcm16le_20ms_16khz(
        payload: Vec<u8>,
        sequence: u64,
        timestamp_ms: f64,
        turn_id: Option<u64>,
    ) -> Result<Self, VoiceError> {
        if payload.len() != PCM16LE_20MS_16KHZ_BYTES {
            return Err(VoiceError::InvalidAudioFrame {
                reason: "20ms 16kHz mono PCM16LE frame must be exactly 640 bytes",
            });
        }
        Self::new(
            payload,
            AudioFormat::Pcm16Le,
            16_000,
            1,
            sequence,
            timestamp_ms,
            turn_id,
        )
    }

    /// Raw audio payload bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Audio format.
    #[must_use]
    pub const fn format(&self) -> AudioFormat {
        self.format
    }

    /// Sample rate in Hz.
    #[must_use]
    pub const fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    /// Channel count.
    #[must_use]
    pub const fn channels(&self) -> u8 {
        self.channels
    }

    /// Monotonic frame sequence number.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Relative timing offset in milliseconds.
    #[must_use]
    pub const fn timestamp_ms(&self) -> f64 {
        self.timestamp_ms
    }

    /// Optional monotonic turn identifier for barge-in turn fencing.
    #[must_use]
    pub const fn turn_id(&self) -> Option<u64> {
        self.turn_id
    }
}

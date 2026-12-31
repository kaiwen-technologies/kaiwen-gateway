//! Hexagonal voice provider port and deterministic local test double (`G11`, `WP-43`–`WP-45`).
//!
//! Keeps model/provider inference strictly outside `kaiwen-core` and introduces zero commercial
//! provider dependencies or raw-audio persistence (`SEC-006`).
//!
//! ## Honest Interruption Semantics (`WP-48`)
//! [`CancellationAck`] explicitly separates:
//! - `cancel_requested`: Gateway issued cancellation request for `turn_id`.
//! - `provider_cancelled`: provider acknowledged ceasing generation for `turn_id`.
//! - `provider_playback_cleared`: provider confirmed clearing its own playback buffer.
//! - `playback_confirmed`: downstream telephony endpoint confirmed silence.
//!
//! Setting a local cancellation flag never claims `provider_playback_cleared` or
//! `playback_confirmed`.

use std::collections::VecDeque;

use crate::domain::{AudioFrame, VoiceError};

/// Capability flags declared by a [`VoiceRealtimeProviderPort`] implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct VoiceProviderCapabilities {
    /// Supports incremental streaming PCM16LE input.
    pub streaming_input: bool,
    /// Supports incremental streaming PCM16LE output.
    pub streaming_output: bool,
    /// Supports turn-scoped barge-in cancellation.
    pub barge_in_cancellation: bool,
    /// Supports explicit provider playback-buffer clear confirmation.
    pub playback_clear_ack: bool,
}

/// Explicit multi-stage cancellation outcome returned by a voice provider (`WP-48`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct CancellationAck {
    /// Turn identifier targeted by the cancellation request.
    pub turn_id: u64,
    /// `true` once cancellation request was accepted for dispatch.
    pub cancel_requested: bool,
    /// `true` only if the provider explicitly acknowledged cancelling generation.
    pub provider_cancelled: bool,
    /// `true` only if the provider explicitly confirmed clearing buffered playback audio.
    pub provider_playback_cleared: bool,
    /// `true` only if downstream telephony playback confirmed silence.
    pub playback_confirmed: bool,
}

/// Error returned by a [`VoiceRealtimeProviderPort`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoiceProviderError {
    /// Provider rejected an invalid or oversized audio frame.
    InvalidFrame(VoiceError),
    /// Provider session is already closed.
    Closed,
    /// Provider does not advertise the requested capability.
    UnsupportedCapability {
        /// Static capability name.
        capability: &'static str,
    },
    /// Provider encountered a bounded transient or injected failure.
    ProviderFailure {
        /// Static, audio-safe diagnostic reason (zero raw audio or secrets).
        reason: &'static str,
    },
    /// Provider input queue is saturated.
    Backpressure,
}

impl From<VoiceError> for VoiceProviderError {
    fn from(value: VoiceError) -> Self {
        Self::InvalidFrame(value)
    }
}

/// Hexagonal provider-neutral streaming voice adapter port (`G11`).
pub trait VoiceRealtimeProviderPort: Send {
    /// Return immutable capability declaration.
    fn capabilities(&self) -> VoiceProviderCapabilities;

    /// Stream an inbound PCM16LE [`AudioFrame`] to the provider.
    ///
    /// # Errors
    /// Returns [`VoiceProviderError`] on closed session, backpressure, or failure.
    fn send_audio(&mut self, frame: AudioFrame) -> Result<(), VoiceProviderError>;

    /// Request turn-scoped cancellation for `turn_id`.
    ///
    /// # Errors
    /// Returns [`VoiceProviderError`] if closed, unsupported, or failed.
    fn request_cancel_turn(&mut self, turn_id: u64) -> Result<CancellationAck, VoiceProviderError>;

    /// Poll the next available outbound [`AudioFrame`] from the provider.
    ///
    /// # Errors
    /// Returns [`VoiceProviderError`] on closed session or injected failure.
    fn poll_output(&mut self) -> Result<Option<AudioFrame>, VoiceProviderError>;

    /// Close the provider session idempotently and clear all buffered audio (`SEC-006`).
    fn close(&mut self);
}

/// Deterministic, zero-dependency local test double implementing [`VoiceRealtimeProviderPort`].
///
/// Clearly labeled as a **local test double** — never represents real STT/TTS/inference.
#[derive(Debug)]
pub struct DeterministicLocalVoiceProvider {
    capabilities: VoiceProviderCapabilities,
    input_capacity: usize,
    pending_outputs: VecDeque<AudioFrame>,
    cancelled_turns: Vec<u64>,
    inbound_frames_received: u64,
    fail_next_send: bool,
    fail_next_poll: bool,
    closed: bool,
}

impl DeterministicLocalVoiceProvider {
    /// Construct a new local test double with explicit capabilities and bounded input capacity.
    #[must_use]
    pub fn new(capabilities: VoiceProviderCapabilities, input_capacity: usize) -> Self {
        Self {
            capabilities,
            input_capacity: input_capacity.max(1),
            pending_outputs: VecDeque::new(),
            cancelled_turns: Vec::new(),
            inbound_frames_received: 0,
            fail_next_send: false,
            fail_next_poll: false,
            closed: false,
        }
    }

    /// Stage a deterministic outbound [`AudioFrame`] to be returned by subsequent `poll_output()`.
    pub fn stage_output(&mut self, frame: AudioFrame) {
        if !self.closed {
            self.pending_outputs.push_back(frame);
        }
    }

    /// Inject a single transient failure on the next `send_audio()` call.
    pub fn inject_send_failure(&mut self) {
        self.fail_next_send = true;
    }

    /// Inject a single transient failure on the next `poll_output()` call.
    pub fn inject_poll_failure(&mut self) {
        self.fail_next_poll = true;
    }

    /// Total inbound frames accepted by this test double.
    #[must_use]
    pub const fn inbound_frames_received(&self) -> u64 {
        self.inbound_frames_received
    }

    /// Number of queued outbound frames remaining.
    #[must_use]
    pub fn pending_output_len(&self) -> usize {
        self.pending_outputs.len()
    }
}

impl VoiceRealtimeProviderPort for DeterministicLocalVoiceProvider {
    fn capabilities(&self) -> VoiceProviderCapabilities {
        self.capabilities
    }

    fn send_audio(&mut self, _frame: AudioFrame) -> Result<(), VoiceProviderError> {
        if self.closed {
            return Err(VoiceProviderError::Closed);
        }
        if !self.capabilities.streaming_input {
            return Err(VoiceProviderError::UnsupportedCapability {
                capability: "streaming_input",
            });
        }
        if self.fail_next_send {
            self.fail_next_send = false;
            return Err(VoiceProviderError::ProviderFailure {
                reason: "injected send failure",
            });
        }
        if self.pending_outputs.len() >= self.input_capacity * 4 {
            return Err(VoiceProviderError::Backpressure);
        }
        self.inbound_frames_received = self.inbound_frames_received.saturating_add(1);
        Ok(())
    }

    fn request_cancel_turn(&mut self, turn_id: u64) -> Result<CancellationAck, VoiceProviderError> {
        if self.closed {
            return Err(VoiceProviderError::Closed);
        }
        if !self.capabilities.barge_in_cancellation {
            return Err(VoiceProviderError::UnsupportedCapability {
                capability: "barge_in_cancellation",
            });
        }
        self.cancelled_turns.push(turn_id);
        self.pending_outputs
            .retain(|f| f.turn_id().is_some_and(|tid| tid > turn_id));
        Ok(CancellationAck {
            turn_id,
            cancel_requested: true,
            provider_cancelled: true,
            provider_playback_cleared: self.capabilities.playback_clear_ack,
            // Downstream telephony endpoint has not confirmed silence at the provider boundary.
            playback_confirmed: false,
        })
    }

    fn poll_output(&mut self) -> Result<Option<AudioFrame>, VoiceProviderError> {
        if self.closed {
            return Err(VoiceProviderError::Closed);
        }
        if !self.capabilities.streaming_output {
            return Err(VoiceProviderError::UnsupportedCapability {
                capability: "streaming_output",
            });
        }
        if self.fail_next_poll {
            self.fail_next_poll = false;
            return Err(VoiceProviderError::ProviderFailure {
                reason: "injected poll failure",
            });
        }
        Ok(self.pending_outputs.pop_front())
    }

    fn close(&mut self) {
        self.closed = true;
        self.pending_outputs.clear();
    }
}

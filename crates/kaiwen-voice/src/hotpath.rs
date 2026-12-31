//! Bounded binary media hot-path, barge-in cancellation, and strict turn fencing (`G11`).
//!
//! Zero JSON serialization, zero event-bus involvement, zero raw-audio persistence (`SEC-006`),
//! and zero raw-audio hooks (`G15`).

use std::collections::VecDeque;

use kaiwen_core::identity::{CallId, TenantId};

use crate::domain::{AudioFrame, VoiceError};

/// Outcome of submitting an outbound audio frame to a turn-fenced voice bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundEnqueueOutcome {
    /// Frame belonged to the active turn (or was untagged while `active_turn_id == 0`)
    /// and was queued for playback.
    Enqueued,
    /// Frame belonged to a superseded pre-barge-in turn (or was untagged after barge-in)
    /// and was fenced (dropped safely).
    DroppedStaleTurn {
        /// Superseded turn ID on the dropped frame (`None` for untagged frames post-barge-in).
        stale_turn_id: Option<u64>,
        /// Current active turn ID.
        active_turn_id: u64,
    },
}

/// Summary returned when a barge-in interruption advances the turn fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BargeInReport {
    /// Previous active turn ID.
    pub previous_turn_id: u64,
    /// Newly active turn ID after barge-in.
    pub new_turn_id: u64,
    /// Number of in-flight outbound frames purged from the bounded outbound queue.
    pub purged_outbound_frames: usize,
    /// Total raw audio bytes purged from the bounded outbound queue.
    pub purged_outbound_bytes: usize,
}

/// Secret- and audio-safe telemetry snapshot (`G15` / `SEC-006`: counters only, zero raw audio).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceHotPathMetrics {
    /// Current active turn ID.
    pub active_turn_id: u64,
    /// Total inbound frames accepted.
    pub inbound_frames_enqueued: u64,
    /// Total inbound bytes accepted.
    pub inbound_bytes_enqueued: u64,
    /// Total outbound frames accepted for the active turn.
    pub outbound_frames_enqueued: u64,
    /// Total outbound bytes accepted for the active turn.
    pub outbound_bytes_enqueued: u64,
    /// Total stale-turn outbound frames fenced/dropped.
    pub stale_turn_frames_dropped: u64,
    /// Total barge-in interruptions executed.
    pub barge_in_count: u64,
    /// Total queued frames purged by barge-in interruptions.
    pub barge_in_frames_purged: u64,
    /// Current queued inbound frame count.
    pub inbound_queue_depth: usize,
    /// Current queued outbound frame count.
    pub outbound_queue_depth: usize,
    /// Current queued total bytes across both directions.
    pub queued_bytes: usize,
}

/// Strictly bounded binary media queue with exact byte accounting and zero silent drops.
#[derive(Debug)]
pub struct BoundedMediaQueue {
    capacity: usize,
    queue: VecDeque<AudioFrame>,
    queued_bytes: usize,
    last_sequence: Option<u64>,
    strict_sequence: bool,
}

impl BoundedMediaQueue {
    /// Create a bounded media queue (`capacity >= 1`).
    ///
    /// # Errors
    /// Returns [`VoiceError::InvalidAudioFrame`] if `capacity == 0`.
    pub fn new(capacity: usize, strict_sequence: bool) -> Result<Self, VoiceError> {
        if capacity == 0 {
            return Err(VoiceError::InvalidAudioFrame {
                reason: "queue capacity must be >= 1",
            });
        }
        Ok(Self {
            capacity,
            queue: VecDeque::with_capacity(capacity),
            queued_bytes: 0,
            last_sequence: None,
            strict_sequence,
        })
    }

    /// Push a validated [`AudioFrame`], failing closed with [`VoiceError::MediaBackpressureOverflow`]
    /// if the queue is full (never silently drops).
    ///
    /// # Errors
    /// Returns [`VoiceError::OutOfOrderAudioFrame`] or [`VoiceError::MediaBackpressureOverflow`].
    pub fn push(&mut self, frame: AudioFrame) -> Result<(), VoiceError> {
        if self.strict_sequence {
            if let Some(last) = self.last_sequence {
                if frame.sequence() <= last {
                    return Err(VoiceError::OutOfOrderAudioFrame {
                        expected: last.saturating_add(1),
                        actual: frame.sequence(),
                    });
                }
            }
        }
        if self.queue.len() >= self.capacity {
            return Err(VoiceError::MediaBackpressureOverflow {
                capacity: self.capacity,
            });
        }
        self.last_sequence = Some(frame.sequence());
        self.queued_bytes = self.queued_bytes.saturating_add(frame.payload().len());
        self.queue.push_back(frame);
        Ok(())
    }

    /// Pop the oldest queued [`AudioFrame`] and release its accounted bytes.
    pub fn pop(&mut self) -> Option<AudioFrame> {
        let frame = self.queue.pop_front()?;
        self.queued_bytes = self.queued_bytes.saturating_sub(frame.payload().len());
        Some(frame)
    }

    /// Purge all queued frames whose `turn_id` is strictly less than `active_turn_id`,
    /// or untagged (`turn_id == None`) once `active_turn_id > 0` (matching Python `bridge.py`).
    /// Returns `(purged_frames, purged_bytes)`.
    pub fn purge_stale_turns(&mut self, active_turn_id: u64) -> (usize, usize) {
        let mut kept = VecDeque::with_capacity(self.queue.len());
        let mut purged_frames = 0_usize;
        let mut purged_bytes = 0_usize;
        while let Some(frame) = self.queue.pop_front() {
            let is_stale =
                active_turn_id > 0 && frame.turn_id().is_none_or(|tid| tid < active_turn_id);
            if is_stale {
                purged_frames += 1;
                purged_bytes = purged_bytes.saturating_add(frame.payload().len());
            } else {
                kept.push_back(frame);
            }
        }
        self.queued_bytes = self.queued_bytes.saturating_sub(purged_bytes);
        self.queue = kept;
        (purged_frames, purged_bytes)
    }

    /// Clear all queued frames and reset byte counter to zero.
    pub fn clear(&mut self) {
        self.queue.clear();
        self.queued_bytes = 0;
    }

    /// Configured frame capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Number of frames currently queued.
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Return `true` if no frames are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Total payload bytes currently queued.
    #[must_use]
    pub const fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }
}

/// Isolated per-call bidirectional voice hot-path session with strict barge-in turn fencing (`G11`).
#[derive(Debug)]
pub struct VoiceHotPathSession {
    tenant_id: TenantId,
    call_id: CallId,
    inbound: BoundedMediaQueue,
    outbound: BoundedMediaQueue,
    active_turn_id: u64,
    closed: bool,
    inbound_frames_enqueued: u64,
    inbound_bytes_enqueued: u64,
    outbound_frames_enqueued: u64,
    outbound_bytes_enqueued: u64,
    stale_turn_frames_dropped: u64,
    barge_in_count: u64,
    barge_in_frames_purged: u64,
}

impl VoiceHotPathSession {
    /// Construct a new isolated per-call [`VoiceHotPathSession`] starting at `active_turn_id = 0`.
    ///
    /// # Errors
    /// Returns [`VoiceError::InvalidAudioFrame`] if `queue_capacity == 0`.
    pub fn new(
        tenant_id: TenantId,
        call_id: CallId,
        queue_capacity: usize,
        strict_sequence: bool,
    ) -> Result<Self, VoiceError> {
        Self::with_initial_turn_id(tenant_id, call_id, queue_capacity, strict_sequence, 0)
    }

    /// Construct a new isolated per-call [`VoiceHotPathSession`] with an explicit initial
    /// `active_turn_id` (e.g., `1` for parity with Python `VoiceBridgeSession`).
    ///
    /// # Errors
    /// Returns [`VoiceError::InvalidAudioFrame`] if `queue_capacity == 0`.
    pub fn with_initial_turn_id(
        tenant_id: TenantId,
        call_id: CallId,
        queue_capacity: usize,
        strict_sequence: bool,
        initial_turn_id: u64,
    ) -> Result<Self, VoiceError> {
        Ok(Self {
            tenant_id,
            call_id,
            inbound: BoundedMediaQueue::new(queue_capacity, strict_sequence)?,
            outbound: BoundedMediaQueue::new(queue_capacity, strict_sequence)?,
            active_turn_id: initial_turn_id,
            closed: false,
            inbound_frames_enqueued: 0,
            inbound_bytes_enqueued: 0,
            outbound_frames_enqueued: 0,
            outbound_bytes_enqueued: 0,
            stale_turn_frames_dropped: 0,
            barge_in_count: 0,
            barge_in_frames_purged: 0,
        })
    }

    /// Verified tenant identifier bound to this session.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Verified call identifier bound to this session.
    #[must_use]
    pub const fn call_id(&self) -> &CallId {
        &self.call_id
    }

    /// Enqueue an inbound telephony -> AI audio frame.
    ///
    /// # Errors
    /// Returns [`VoiceError`] on closed session, out-of-order frame, or bounded queue overflow.
    pub fn push_inbound(&mut self, frame: AudioFrame) -> Result<(), VoiceError> {
        if self.closed {
            return Err(VoiceError::SessionClosed);
        }
        let n = frame.payload().len() as u64;
        self.inbound.push(frame)?;
        self.inbound_frames_enqueued = self.inbound_frames_enqueued.saturating_add(1);
        self.inbound_bytes_enqueued = self.inbound_bytes_enqueued.saturating_add(n);
        Ok(())
    }

    /// Dequeue the next inbound audio frame.
    pub fn pop_inbound(&mut self) -> Option<AudioFrame> {
        self.inbound.pop()
    }

    /// Enqueue an outbound AI -> telephony audio frame with strict monotonic turn fencing:
    /// - `turn_id < active_turn_id`: safely dropped as stale (`OutboundEnqueueOutcome::DroppedStaleTurn`).
    /// - `turn_id > active_turn_id`: rejected with [`VoiceError::FutureTurnAudioFrame`].
    /// - `turn_id == Some(active_turn_id)` or (`None` while `active_turn_id == 0`): enqueued onto bounded outbound queue.
    /// - `None` while `active_turn_id > 0`: fenced and dropped as stale.
    ///
    /// # Errors
    /// Returns [`VoiceError`] on closed session, future turn ID, out-of-order frame, or overflow.
    pub fn push_outbound(
        &mut self,
        frame: AudioFrame,
    ) -> Result<OutboundEnqueueOutcome, VoiceError> {
        if self.closed {
            return Err(VoiceError::SessionClosed);
        }
        match frame.turn_id() {
            Some(tid) if tid < self.active_turn_id => {
                self.stale_turn_frames_dropped = self.stale_turn_frames_dropped.saturating_add(1);
                return Ok(OutboundEnqueueOutcome::DroppedStaleTurn {
                    stale_turn_id: Some(tid),
                    active_turn_id: self.active_turn_id,
                });
            }
            Some(tid) if tid > self.active_turn_id => {
                return Err(VoiceError::FutureTurnAudioFrame {
                    active_turn_id: self.active_turn_id,
                    frame_turn_id: tid,
                });
            }
            None if self.active_turn_id > 0 => {
                self.stale_turn_frames_dropped = self.stale_turn_frames_dropped.saturating_add(1);
                return Ok(OutboundEnqueueOutcome::DroppedStaleTurn {
                    stale_turn_id: None,
                    active_turn_id: self.active_turn_id,
                });
            }
            _ => {}
        }
        let n = frame.payload().len() as u64;
        self.outbound.push(frame)?;
        self.outbound_frames_enqueued = self.outbound_frames_enqueued.saturating_add(1);
        self.outbound_bytes_enqueued = self.outbound_bytes_enqueued.saturating_add(n);
        Ok(OutboundEnqueueOutcome::Enqueued)
    }

    /// Dequeue the next outbound audio frame.
    pub fn pop_outbound(&mut self) -> Option<AudioFrame> {
        self.outbound.pop()
    }

    /// Execute a barge-in interruption: monotonically advance `active_turn_id` and immediately
    /// purge all queued outbound frames belonging to superseded turns.
    ///
    /// # Errors
    /// Returns [`VoiceError::SessionClosed`] if the session is closed.
    pub fn trigger_barge_in(&mut self) -> Result<BargeInReport, VoiceError> {
        if self.closed {
            return Err(VoiceError::SessionClosed);
        }
        let previous_turn_id = self.active_turn_id;
        self.active_turn_id = self.active_turn_id.saturating_add(1);
        let (purged_frames, purged_bytes) = self.outbound.purge_stale_turns(self.active_turn_id);
        self.barge_in_count = self.barge_in_count.saturating_add(1);
        self.barge_in_frames_purged = self
            .barge_in_frames_purged
            .saturating_add(purged_frames as u64);
        Ok(BargeInReport {
            previous_turn_id,
            new_turn_id: self.active_turn_id,
            purged_outbound_frames: purged_frames,
            purged_outbound_bytes: purged_bytes,
        })
    }

    /// Close the session idempotently and release all queued audio buffers (`SEC-006`).
    pub fn close(&mut self) {
        self.closed = true;
        self.inbound.clear();
        self.outbound.clear();
    }

    /// Return secret- and audio-safe hot-path metrics snapshot.
    #[must_use]
    pub fn metrics(&self) -> VoiceHotPathMetrics {
        VoiceHotPathMetrics {
            active_turn_id: self.active_turn_id,
            inbound_frames_enqueued: self.inbound_frames_enqueued,
            inbound_bytes_enqueued: self.inbound_bytes_enqueued,
            outbound_frames_enqueued: self.outbound_frames_enqueued,
            outbound_bytes_enqueued: self.outbound_bytes_enqueued,
            stale_turn_frames_dropped: self.stale_turn_frames_dropped,
            barge_in_count: self.barge_in_count,
            barge_in_frames_purged: self.barge_in_frames_purged,
            inbound_queue_depth: self.inbound.len(),
            outbound_queue_depth: self.outbound.len(),
            queued_bytes: self
                .inbound
                .queued_bytes()
                .saturating_add(self.outbound.queued_bytes()),
        }
    }
}

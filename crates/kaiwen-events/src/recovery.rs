//! Deterministic realtime recovery state machine (`G08`): heartbeat, jittered reconnect,
//! resubscribe cursor tracking, and explicit gap/resync signaling.

use std::collections::BTreeMap;

use crate::domain::validate_topic;
use crate::durable::{DurableEventRecord, DurableEventStorePort, ReplayOutcome, StreamId};
use crate::error::EventsError;

/// Heartbeat liveness policy (clock-injected, millisecond resolution).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeartbeatPolicy {
    /// Expected interval between heartbeats in milliseconds.
    pub interval_ms: u64,
    /// Maximum time after an outbound ping without inbound activity before reconnect is required.
    pub pong_timeout_ms: u64,
}

impl Default for HeartbeatPolicy {
    fn default() -> Self {
        Self {
            interval_ms: 15_000,
            pong_timeout_ms: 5_000,
        }
    }
}

/// Jittered exponential backoff policy for reconnect attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackoffPolicy {
    /// Initial backoff delay in milliseconds (`>= 1`).
    pub initial_ms: u64,
    /// Maximum capped backoff delay in milliseconds (`>= initial_ms`).
    pub max_ms: u64,
    /// Maximum consecutive reconnect attempts before reporting exhausted (`>= 1`).
    pub max_attempts: u32,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            initial_ms: 250,
            max_ms: 30_000,
            max_attempts: 10,
        }
    }
}

/// Current liveness state of a realtime recovery session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryHealth {
    /// Connection is active and within heartbeat bounds.
    Healthy,
    /// Heartbeat interval elapsed; caller should transmit a ping frame.
    PingDue,
    /// Pong deadline missed; caller must reconnect and run cursor recovery.
    ReconnectRequired,
}

/// Per-topic recovery instruction returned after reconnect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryAction {
    /// Replay missed records cleanly from the durable store.
    Replay {
        /// Exact topic name.
        topic: String,
        /// Missed records strictly after the last acknowledged cursor.
        records: Vec<DurableEventRecord>,
        /// Updated cursor after applying `records`.
        next_cursor: StreamId,
    },
    /// Stream retention trimmed past the client's last cursor; caller must perform full resync.
    ResyncRequired {
        /// Exact topic name.
        topic: String,
        /// Last cursor held by the client prior to disconnect.
        requested_cursor: StreamId,
        /// Earliest stream ID still retained on the server.
        earliest_retained_id: StreamId,
    },
}

/// Deterministic splitmix64 PRNG for reproducible full-jitter backoff without external crates.
fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Clock-injected realtime recovery coordinator (`G08`).
#[derive(Debug, Clone)]
pub struct RealtimeRecoverySession {
    tenant_id: String,
    heartbeat: HeartbeatPolicy,
    backoff: BackoffPolicy,
    rng_state: u64,
    last_inbound_ms: u64,
    pending_ping_sent_ms: Option<u64>,
    reconnect_attempts: u32,
    topic_cursors: BTreeMap<String, StreamId>,
}

impl RealtimeRecoverySession {
    /// Create a new [`RealtimeRecoverySession`] seeded for deterministic jitter.
    ///
    /// # Errors
    /// Returns [`EventsError::InvalidEvent`] if policy bounds or `tenant_id` are invalid.
    pub fn new(
        tenant_id: impl Into<String>,
        heartbeat: HeartbeatPolicy,
        backoff: BackoffPolicy,
        rng_seed: u64,
        now_ms: u64,
    ) -> Result<Self, EventsError> {
        let tenant_id = tenant_id.into();
        if tenant_id.is_empty() {
            return Err(EventsError::InvalidEvent {
                reason: "tenant_id must not be empty",
            });
        }
        if heartbeat.interval_ms == 0 || heartbeat.pong_timeout_ms == 0 {
            return Err(EventsError::InvalidEvent {
                reason: "heartbeat intervals must be positive",
            });
        }
        if backoff.initial_ms == 0
            || backoff.max_ms < backoff.initial_ms
            || backoff.max_attempts == 0
        {
            return Err(EventsError::InvalidEvent {
                reason: "backoff policy bounds invalid",
            });
        }
        Ok(Self {
            tenant_id,
            heartbeat,
            backoff,
            rng_state: rng_seed,
            last_inbound_ms: now_ms,
            pending_ping_sent_ms: None,
            reconnect_attempts: 0,
            topic_cursors: BTreeMap::new(),
        })
    }

    /// Track a subscribed exact topic and its initial cursor.
    ///
    /// # Errors
    /// Returns [`EventsError::InvalidEvent`] if `topic` fails validation.
    pub fn track_topic(&mut self, topic: &str, cursor: StreamId) -> Result<(), EventsError> {
        validate_topic(topic)?;
        self.topic_cursors.insert(topic.to_owned(), cursor);
        Ok(())
    }

    /// Advance the tracked cursor for `topic` monotonically.
    pub fn advance_cursor(&mut self, topic: &str, cursor: StreamId) {
        if let Some(current) = self.topic_cursors.get_mut(topic) {
            if cursor > *current {
                *current = cursor;
            }
        }
    }

    /// Record inbound activity (event delivery or pong), resetting heartbeat timeout and backoff.
    pub fn record_inbound(&mut self, now_ms: u64) {
        self.last_inbound_ms = now_ms;
        self.pending_ping_sent_ms = None;
        self.reconnect_attempts = 0;
    }

    /// Record that an outbound ping frame was transmitted at `now_ms`.
    pub fn record_ping_sent(&mut self, now_ms: u64) {
        if self.pending_ping_sent_ms.is_none() {
            self.pending_ping_sent_ms = Some(now_ms);
        }
    }

    /// Evaluate heartbeat health at `now_ms`.
    #[must_use]
    pub fn evaluate_health(&self, now_ms: u64) -> RecoveryHealth {
        if let Some(ping_ms) = self.pending_ping_sent_ms {
            if now_ms.saturating_sub(ping_ms) >= self.heartbeat.pong_timeout_ms {
                return RecoveryHealth::ReconnectRequired;
            }
            return RecoveryHealth::Healthy;
        }
        if now_ms.saturating_sub(self.last_inbound_ms) >= self.heartbeat.interval_ms {
            return RecoveryHealth::PingDue;
        }
        RecoveryHealth::Healthy
    }

    /// Compute the next full-jitter exponential backoff delay in milliseconds, or `None` if exhausted.
    pub fn next_reconnect_delay_ms(&mut self) -> Option<u64> {
        if self.reconnect_attempts >= self.backoff.max_attempts {
            return None;
        }
        let shift = self.reconnect_attempts.min(30);
        let ceiling = self
            .backoff
            .initial_ms
            .saturating_mul(1_u64 << shift)
            .min(self.backoff.max_ms);
        self.reconnect_attempts = self.reconnect_attempts.saturating_add(1);
        let jitter = splitmix64_next(&mut self.rng_state) % ceiling.max(1);
        // Bound delay within [initial_ms / 2, ceiling] while remaining >= 1ms.
        let floor = (self.backoff.initial_ms / 2).max(1).min(ceiling);
        Some(floor.max(jitter))
    }

    /// Plan resubscribe cursor recovery for all tracked topics against `store`.
    ///
    /// Never silently skips retention gaps: any trimmed cursor emits
    /// [`RecoveryAction::ResyncRequired`].
    ///
    /// # Errors
    /// Returns [`EventsError`] if the durable store returns an error.
    pub fn plan_recovery<S: DurableEventStorePort>(
        &mut self,
        store: &S,
        per_topic_limit: usize,
    ) -> Result<Vec<RecoveryAction>, EventsError> {
        let mut actions = Vec::with_capacity(self.topic_cursors.len());
        let snapshot: Vec<(String, StreamId)> = self
            .topic_cursors
            .iter()
            .map(|(t, c)| (t.clone(), *c))
            .collect();

        for (topic, cursor) in snapshot {
            match store.replay(&self.tenant_id, &topic, cursor, per_topic_limit)? {
                ReplayOutcome::Events {
                    records,
                    next_cursor,
                } => {
                    self.advance_cursor(&topic, next_cursor);
                    actions.push(RecoveryAction::Replay {
                        topic,
                        records,
                        next_cursor,
                    });
                }
                ReplayOutcome::GapDetected {
                    earliest_retained_id,
                } => {
                    actions.push(RecoveryAction::ResyncRequired {
                        topic,
                        requested_cursor: cursor,
                        earliest_retained_id,
                    });
                }
            }
        }
        Ok(actions)
    }

    /// Return current tracked cursor map.
    #[must_use]
    pub const fn topic_cursors(&self) -> &BTreeMap<String, StreamId> {
        &self.topic_cursors
    }
}

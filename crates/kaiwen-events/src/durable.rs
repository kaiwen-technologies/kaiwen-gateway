//! Bounded durable event store port & `InMemoryDurableEventStore` (`G07`).
//!
//! Models Redis Streams at-least-once consumer-group semantics (`append`, `read_group`,
//! `ack`, `reclaim_pending`, bounded DLQ quarantine, idempotent producer deduplication,
//! and cursor-based `replay` with explicit retention-gap signaling) with zero external
//! infrastructure dependencies.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::str::FromStr;
use std::sync::Mutex;

use crate::domain::{validate_topic, EventEnvelope};
use crate::error::EventsError;

/// Monotonic Redis-Streams-compatible stream entry identifier (`<ms>-<seq>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId {
    /// Millisecond epoch component.
    pub ms: u64,
    /// Monotonic sequence within the same millisecond.
    pub seq: u64,
}

impl StreamId {
    /// Earliest cursor (`0-0`).
    pub const ZERO: Self = Self { ms: 0, seq: 0 };

    /// Construct a new [`StreamId`].
    #[must_use]
    pub const fn new(ms: u64, seq: u64) -> Self {
        Self { ms, seq }
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.ms, self.seq)
    }
}

impl FromStr for StreamId {
    type Err = EventsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (ms_s, seq_s) = s.split_once('-').ok_or(EventsError::InvalidEvent {
            reason: "stream_id must be '<ms>-<seq>'",
        })?;
        let ms = ms_s.parse::<u64>().map_err(|_| EventsError::InvalidEvent {
            reason: "stream_id ms component invalid",
        })?;
        let seq = seq_s
            .parse::<u64>()
            .map_err(|_| EventsError::InvalidEvent {
                reason: "stream_id seq component invalid",
            })?;
        Ok(Self { ms, seq })
    }
}

/// Durable event record delivered from a stream or consumer group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableEventRecord {
    /// Monotonic stream identifier.
    pub stream_id: StreamId,
    /// Validated event envelope.
    pub envelope: EventEnvelope,
    /// Number of delivery attempts observed for this record (`>= 1` for group reads, `0` for replay).
    pub delivery_attempts: u32,
}

/// Bounded dead-letter record quarantined after exceeding `max_delivery_attempts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadLetterRecord {
    /// Original stream identifier.
    pub stream_id: StreamId,
    /// Original event envelope.
    pub envelope: EventEnvelope,
    /// Consumer group name that dead-lettered the record.
    pub group: String,
    /// Observed delivery attempt count at quarantine time.
    pub delivery_attempts: u32,
    /// Static diagnostic reason.
    pub reason: &'static str,
}

/// Outcome of replaying retained records strictly after a client cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayOutcome {
    /// Replay succeeded within stream retention bounds.
    Events {
        /// Retained records strictly newer than `from_id`, up to `limit`.
        records: Vec<DurableEventRecord>,
        /// Next cursor the caller should persist (the last returned ID, or `from_id` if empty).
        next_cursor: StreamId,
    },
    /// Requested `from_id` fell behind retention trimming; caller must explicitly resync.
    GapDetected {
        /// Earliest stream ID still retained in the stream.
        earliest_retained_id: StreamId,
    },
}

/// Summary of reclaimed and dead-lettered pending entries during recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReclaimResult {
    /// Entries reclaimed for redelivery to the target consumer.
    pub reclaimed: Vec<DurableEventRecord>,
    /// Entries moved to the bounded dead-letter queue after exceeding max attempts.
    pub dead_lettered: Vec<DeadLetterRecord>,
}

/// Configuration bounds for [`InMemoryDurableEventStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurableStoreConfig {
    /// Maximum retained entries per `(tenant_id, topic)` stream (`default: 10,000`).
    pub max_stream_len: usize,
    /// Maximum remembered producer idempotency keys per `(tenant_id, topic)` (`default: 4,096`).
    pub max_dedup_entries: usize,
    /// Maximum retained dead-letter entries per `(tenant_id, topic)` (`default: 1,024`).
    pub max_dlq_entries: usize,
    /// Maximum records returned by a single `read_group` or `replay` call (`default: 256`).
    pub max_batch_size: usize,
}

impl Default for DurableStoreConfig {
    fn default() -> Self {
        Self {
            max_stream_len: 10_000,
            max_dedup_entries: 4_096,
            max_dlq_entries: 1_024,
            max_batch_size: 256,
        }
    }
}

impl DurableStoreConfig {
    /// Validate store configuration bounds.
    ///
    /// # Errors
    /// Returns [`EventsError::InvalidEvent`] if any bound is zero.
    pub fn validate(&self) -> Result<(), EventsError> {
        if self.max_stream_len == 0
            || self.max_dedup_entries == 0
            || self.max_dlq_entries == 0
            || self.max_batch_size == 0
        {
            return Err(EventsError::InvalidEvent {
                reason: "durable store limits must be positive",
            });
        }
        Ok(())
    }
}

/// Hexagonal durable event store port (`G07`).
pub trait DurableEventStorePort: Send + Sync {
    /// Append an event envelope with optional producer `idempotency_key` at logical `now_ms`.
    ///
    /// # Errors
    /// Returns [`EventsError`] if the store is poisoned or inputs are invalid.
    fn append(
        &self,
        envelope: &EventEnvelope,
        idempotency_key: Option<&str>,
        now_ms: u64,
    ) -> Result<StreamId, EventsError>;

    /// Ensure a consumer group exists on `(tenant_id, topic)`.
    ///
    /// # Errors
    /// Returns [`EventsError`] if parameters are invalid or lock is poisoned.
    fn ensure_group(&self, tenant_id: &str, topic: &str, group: &str) -> Result<(), EventsError>;

    /// Read up to `count` new undelivered records for `consumer` in `group`.
    ///
    /// # Errors
    /// Returns [`EventsError`] if parameters are invalid or lock is poisoned.
    fn read_group(
        &self,
        tenant_id: &str,
        topic: &str,
        group: &str,
        consumer: &str,
        count: usize,
        now_ms: u64,
    ) -> Result<Vec<DurableEventRecord>, EventsError>;

    /// Acknowledge processed stream IDs in `group`. Returns count actually acknowledged.
    ///
    /// # Errors
    /// Returns [`EventsError`] if lock is poisoned.
    fn ack(
        &self,
        tenant_id: &str,
        topic: &str,
        group: &str,
        record_ids: &[StreamId],
    ) -> Result<usize, EventsError>;

    /// Reclaim idle pending entries (`now_ms - last_delivered_ms >= min_idle_ms`) for `consumer`,
    /// moving entries with `delivery_attempts >= max_delivery_attempts` to bounded DLQ.
    ///
    /// # Errors
    /// Returns [`EventsError`] if parameters are invalid or lock is poisoned.
    #[allow(clippy::too_many_arguments)]
    fn reclaim_pending(
        &self,
        tenant_id: &str,
        topic: &str,
        group: &str,
        consumer: &str,
        now_ms: u64,
        min_idle_ms: u64,
        max_delivery_attempts: u32,
        count: usize,
    ) -> Result<ReclaimResult, EventsError>;

    /// Replay retained records strictly newer than `from_id`, returning `GapDetected` if trimmed.
    ///
    /// # Errors
    /// Returns [`EventsError`] if parameters are invalid or lock is poisoned.
    fn replay(
        &self,
        tenant_id: &str,
        topic: &str,
        from_id: StreamId,
        limit: usize,
    ) -> Result<ReplayOutcome, EventsError>;
}

struct PendingEntry {
    consumer: String,
    last_delivered_ms: u64,
    delivery_attempts: u32,
}

struct GroupState {
    last_delivered_id: StreamId,
    pending: BTreeMap<StreamId, PendingEntry>,
}

struct TopicStream {
    last_id: StreamId,
    trimmed_through: Option<StreamId>,
    entries: VecDeque<(StreamId, EventEnvelope)>,
    dedup_order: VecDeque<String>,
    dedup_map: BTreeMap<String, StreamId>,
    groups: BTreeMap<String, GroupState>,
    dlq: VecDeque<DeadLetterRecord>,
}

impl TopicStream {
    fn new() -> Self {
        Self {
            last_id: StreamId::ZERO,
            trimmed_through: None,
            entries: VecDeque::new(),
            dedup_order: VecDeque::new(),
            dedup_map: BTreeMap::new(),
            groups: BTreeMap::new(),
            dlq: VecDeque::new(),
        }
    }

    fn next_id(&mut self, now_ms: u64) -> StreamId {
        let id = if now_ms > self.last_id.ms {
            StreamId::new(now_ms, 0)
        } else {
            StreamId::new(self.last_id.ms, self.last_id.seq.saturating_add(1))
        };
        self.last_id = id;
        id
    }

    fn find_envelope(&self, id: StreamId) -> Option<&EventEnvelope> {
        self.entries
            .binary_search_by_key(&id, |(eid, _)| *eid)
            .ok()
            .map(|idx| &self.entries[idx].1)
    }
}

/// Thread-safe, bounded, zero-dependency in-memory [`DurableEventStorePort`] (`G07`).
pub struct InMemoryDurableEventStore {
    config: DurableStoreConfig,
    streams: Mutex<BTreeMap<(String, String), TopicStream>>,
}

impl InMemoryDurableEventStore {
    /// Construct a new [`InMemoryDurableEventStore`].
    ///
    /// # Errors
    /// Returns [`EventsError::InvalidEvent`] if `config` fails validation.
    pub fn new(config: DurableStoreConfig) -> Result<Self, EventsError> {
        config.validate()?;
        Ok(Self {
            config,
            streams: Mutex::new(BTreeMap::new()),
        })
    }

    /// Return current pending entry count for `(tenant_id, topic, group)`.
    ///
    /// # Errors
    /// Returns [`EventsError::InternalStatePoisoned`] if lock is poisoned.
    pub fn pending_count(
        &self,
        tenant_id: &str,
        topic: &str,
        group: &str,
    ) -> Result<usize, EventsError> {
        let streams = self
            .streams
            .lock()
            .map_err(|_| EventsError::InternalStatePoisoned)?;
        Ok(streams
            .get(&(tenant_id.to_owned(), topic.to_owned()))
            .and_then(|s| s.groups.get(group))
            .map_or(0, |g| g.pending.len()))
    }

    /// Return snapshot of dead-lettered records for `(tenant_id, topic)`.
    ///
    /// # Errors
    /// Returns [`EventsError::InternalStatePoisoned`] if lock is poisoned.
    pub fn dead_letters(
        &self,
        tenant_id: &str,
        topic: &str,
    ) -> Result<Vec<DeadLetterRecord>, EventsError> {
        let streams = self
            .streams
            .lock()
            .map_err(|_| EventsError::InternalStatePoisoned)?;
        Ok(streams
            .get(&(tenant_id.to_owned(), topic.to_owned()))
            .map(|s| s.dlq.iter().cloned().collect())
            .unwrap_or_default())
    }
}

impl DurableEventStorePort for InMemoryDurableEventStore {
    fn append(
        &self,
        envelope: &EventEnvelope,
        idempotency_key: Option<&str>,
        now_ms: u64,
    ) -> Result<StreamId, EventsError> {
        let key = (
            envelope.tenant_id().as_str().to_owned(),
            envelope.topic().to_owned(),
        );
        let mut streams = self
            .streams
            .lock()
            .map_err(|_| EventsError::InternalStatePoisoned)?;
        let stream = streams.entry(key).or_insert_with(TopicStream::new);

        if let Some(idem) = idempotency_key {
            if idem.is_empty() || idem.len() > 128 {
                return Err(EventsError::InvalidEvent {
                    reason: "idempotency_key must be 1-128 bytes",
                });
            }
            if let Some(&existing_id) = stream.dedup_map.get(idem) {
                return Ok(existing_id);
            }
        }

        let id = stream.next_id(now_ms);
        stream.entries.push_back((id, envelope.clone()));
        while stream.entries.len() > self.config.max_stream_len {
            if let Some((evicted_id, _)) = stream.entries.pop_front() {
                stream.trimmed_through = Some(evicted_id);
            }
        }

        if let Some(idem) = idempotency_key {
            stream.dedup_map.insert(idem.to_owned(), id);
            stream.dedup_order.push_back(idem.to_owned());
            while stream.dedup_order.len() > self.config.max_dedup_entries {
                if let Some(old_key) = stream.dedup_order.pop_front() {
                    stream.dedup_map.remove(&old_key);
                }
            }
        }

        Ok(id)
    }

    fn ensure_group(&self, tenant_id: &str, topic: &str, group: &str) -> Result<(), EventsError> {
        if tenant_id.is_empty() || group.is_empty() {
            return Err(EventsError::InvalidEvent {
                reason: "tenant_id and group must be non-empty",
            });
        }
        validate_topic(topic)?;
        let mut streams = self
            .streams
            .lock()
            .map_err(|_| EventsError::InternalStatePoisoned)?;
        let stream = streams
            .entry((tenant_id.to_owned(), topic.to_owned()))
            .or_insert_with(TopicStream::new);
        stream.groups.entry(group.to_owned()).or_insert(GroupState {
            last_delivered_id: StreamId::ZERO,
            pending: BTreeMap::new(),
        });
        Ok(())
    }

    fn read_group(
        &self,
        tenant_id: &str,
        topic: &str,
        group: &str,
        consumer: &str,
        count: usize,
        now_ms: u64,
    ) -> Result<Vec<DurableEventRecord>, EventsError> {
        if consumer.is_empty() || count == 0 {
            return Err(EventsError::InvalidEvent {
                reason: "consumer must be non-empty and count must be > 0",
            });
        }
        let capped = count.min(self.config.max_batch_size);
        let mut streams = self
            .streams
            .lock()
            .map_err(|_| EventsError::InternalStatePoisoned)?;
        let Some(stream) = streams.get_mut(&(tenant_id.to_owned(), topic.to_owned())) else {
            return Ok(Vec::new());
        };
        let Some(grp) = stream.groups.get_mut(group) else {
            return Err(EventsError::InvalidEvent {
                reason: "consumer group does not exist",
            });
        };

        let mut out = Vec::new();
        for (id, env) in &stream.entries {
            if *id > grp.last_delivered_id {
                grp.last_delivered_id = *id;
                grp.pending.insert(
                    *id,
                    PendingEntry {
                        consumer: consumer.to_owned(),
                        last_delivered_ms: now_ms,
                        delivery_attempts: 1,
                    },
                );
                out.push(DurableEventRecord {
                    stream_id: *id,
                    envelope: env.clone(),
                    delivery_attempts: 1,
                });
                if out.len() >= capped {
                    break;
                }
            }
        }
        Ok(out)
    }

    fn ack(
        &self,
        tenant_id: &str,
        topic: &str,
        group: &str,
        record_ids: &[StreamId],
    ) -> Result<usize, EventsError> {
        let mut streams = self
            .streams
            .lock()
            .map_err(|_| EventsError::InternalStatePoisoned)?;
        let Some(stream) = streams.get_mut(&(tenant_id.to_owned(), topic.to_owned())) else {
            return Ok(0);
        };
        let Some(grp) = stream.groups.get_mut(group) else {
            return Ok(0);
        };
        let mut acked = 0_usize;
        for id in record_ids {
            if grp.pending.remove(id).is_some() {
                acked += 1;
            }
        }
        Ok(acked)
    }

    fn reclaim_pending(
        &self,
        tenant_id: &str,
        topic: &str,
        group: &str,
        consumer: &str,
        now_ms: u64,
        min_idle_ms: u64,
        max_delivery_attempts: u32,
        count: usize,
    ) -> Result<ReclaimResult, EventsError> {
        if consumer.is_empty() || count == 0 || max_delivery_attempts == 0 {
            return Err(EventsError::InvalidEvent {
                reason: "invalid reclaim_pending arguments",
            });
        }
        let capped = count.min(self.config.max_batch_size);
        let mut streams = self
            .streams
            .lock()
            .map_err(|_| EventsError::InternalStatePoisoned)?;
        let Some(stream) = streams.get_mut(&(tenant_id.to_owned(), topic.to_owned())) else {
            return Ok(ReclaimResult {
                reclaimed: Vec::new(),
                dead_lettered: Vec::new(),
            });
        };

        let eligible: Vec<StreamId> = stream
            .groups
            .get(group)
            .map(|grp| {
                grp.pending
                    .iter()
                    .filter(|(_, p)| now_ms.saturating_sub(p.last_delivered_ms) >= min_idle_ms)
                    .map(|(id, _)| *id)
                    .take(capped)
                    .collect()
            })
            .unwrap_or_default();

        let mut reclaimed = Vec::new();
        let mut dead_lettered = Vec::new();

        for id in eligible {
            let env_opt = stream.find_envelope(id).cloned();
            let Some(grp) = stream.groups.get_mut(group) else {
                break;
            };
            let Some(entry) = grp.pending.get_mut(&id) else {
                continue;
            };
            let Some(envelope) = env_opt else {
                // Underlying stream entry was trimmed out of retention; remove orphaned pending entry.
                grp.pending.remove(&id);
                continue;
            };

            if entry.delivery_attempts >= max_delivery_attempts {
                let attempts = entry.delivery_attempts;
                grp.pending.remove(&id);
                let dlq_rec = DeadLetterRecord {
                    stream_id: id,
                    envelope,
                    group: group.to_owned(),
                    delivery_attempts: attempts,
                    reason: "max_delivery_attempts_exceeded",
                };
                dead_lettered.push(dlq_rec.clone());
                stream.dlq.push_back(dlq_rec);
                while stream.dlq.len() > self.config.max_dlq_entries {
                    stream.dlq.pop_front();
                }
            } else {
                consumer.clone_into(&mut entry.consumer);
                entry.last_delivered_ms = now_ms;
                entry.delivery_attempts = entry.delivery_attempts.saturating_add(1);
                reclaimed.push(DurableEventRecord {
                    stream_id: id,
                    envelope,
                    delivery_attempts: entry.delivery_attempts,
                });
            }
        }

        Ok(ReclaimResult {
            reclaimed,
            dead_lettered,
        })
    }

    fn replay(
        &self,
        tenant_id: &str,
        topic: &str,
        from_id: StreamId,
        limit: usize,
    ) -> Result<ReplayOutcome, EventsError> {
        if limit == 0 {
            return Err(EventsError::InvalidEvent {
                reason: "replay limit must be > 0",
            });
        }
        let capped = limit.min(self.config.max_batch_size);
        let streams = self
            .streams
            .lock()
            .map_err(|_| EventsError::InternalStatePoisoned)?;
        let Some(stream) = streams.get(&(tenant_id.to_owned(), topic.to_owned())) else {
            return Ok(ReplayOutcome::Events {
                records: Vec::new(),
                next_cursor: from_id,
            });
        };

        if let Some(trimmed) = stream.trimmed_through {
            if from_id != StreamId::ZERO && from_id < trimmed {
                if let Some((earliest, _)) = stream.entries.front() {
                    return Ok(ReplayOutcome::GapDetected {
                        earliest_retained_id: *earliest,
                    });
                }
            }
        }

        let mut records = Vec::new();
        let mut next_cursor = from_id;
        for (id, env) in &stream.entries {
            if *id > from_id {
                next_cursor = *id;
                records.push(DurableEventRecord {
                    stream_id: *id,
                    envelope: env.clone(),
                    delivery_attempts: 0,
                });
                if records.len() >= capped {
                    break;
                }
            }
        }

        Ok(ReplayOutcome::Events {
            records,
            next_cursor,
        })
    }
}

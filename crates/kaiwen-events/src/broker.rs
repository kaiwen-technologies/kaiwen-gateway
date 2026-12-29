//! Bounded-memory, tenant-isolated live `EventBrokerPort` and `InMemoryEventBroker` (`G07`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

use kaiwen_core::identity::{ConnectionId, PrincipalId, TenantId, VerifiedPrincipalContext};

use crate::domain::{
    topic_matches_pattern, validate_topic_pattern, EventDeliveryOutcome, EventEnvelope,
    SlowConsumerPolicy, DEFAULT_GLOBAL_QUEUED_BYTES_BUDGET,
    DEFAULT_MAX_QUEUED_BYTES_PER_CONNECTION, DEFAULT_MAX_QUEUED_EVENTS_PER_CONNECTION,
    DEFAULT_MAX_SUBSCRIPTIONS_PER_CONNECTION,
};
use crate::error::EventsError;

/// Optional per-subscription topic authorizer hook (used by `NotificationsTopicAuthorizer`).
pub trait EventTopicAuthorizerPort: Send + Sync {
    /// Validate whether `context` is authorized to subscribe to `topic_pattern`.
    ///
    /// # Errors
    /// Returns [`EventsError::AuthorizationDenied`] or [`EventsError::InvalidEvent`] if denied.
    fn authorize_subscribe(
        &self,
        context: &VerifiedPrincipalContext,
        topic_pattern: &str,
    ) -> Result<(), EventsError>;
}

/// Fail-closed scope authorization matching Python `events/broker.py::_is_subscription_authorized`.
#[must_use]
pub fn is_subscription_authorized(
    context: &VerifiedPrincipalContext,
    canonical_pattern: &str,
) -> bool {
    let scopes = context.allowed_scopes();
    if scopes.iter().any(|s| s.as_str() == "events:admin") {
        return true;
    }
    if scopes
        .iter()
        .any(|s| s.as_str() == "notifications:subscribe:tenant")
        && (canonical_pattern == "notifications.r.*"
            || canonical_pattern.starts_with("notifications.r."))
    {
        return true;
    }
    if let Some(req_prefix) = canonical_pattern.strip_suffix(".*") {
        if scopes
            .iter()
            .any(|s| s.as_str() == "events:subscribe:wildcard")
        {
            return true;
        }
        for scope in scopes
            .iter()
            .map(kaiwen_core::identity::PermissionScope::as_str)
        {
            if let Some(rest) = scope.strip_prefix("events:subscribe:") {
                if let Some(scope_prefix) = rest.strip_suffix(".wildcard") {
                    if !scope_prefix.is_empty()
                        && (req_prefix == scope_prefix
                            || req_prefix
                                .strip_prefix(scope_prefix)
                                .is_some_and(|tail| tail.starts_with('.')))
                    {
                        return true;
                    }
                }
            }
        }
        return false;
    }
    let exact_scope = format!("events:subscribe:{canonical_pattern}");
    scopes
        .iter()
        .any(|s| s.as_str() == "events:subscribe" || s.as_str() == exact_scope)
}

/// Validated bounded limits and slow-consumer policy for [`InMemoryEventBroker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventBrokerConfig {
    /// Maximum active topic subscriptions per connection (`default: 32`).
    pub max_subscriptions_per_connection: usize,
    /// Maximum queued outbound events per connection (`default: 128`).
    pub max_queued_events_per_connection: usize,
    /// Maximum queued outbound bytes per connection (`default: 1 MiB`).
    pub max_queued_bytes_per_connection: usize,
    /// Global queued outbound byte budget across all connections (`default: 32 MiB`).
    pub global_queued_bytes_budget: usize,
    /// Slow-consumer overflow handling policy.
    pub slow_consumer_policy: SlowConsumerPolicy,
}

impl Default for EventBrokerConfig {
    fn default() -> Self {
        Self {
            max_subscriptions_per_connection: DEFAULT_MAX_SUBSCRIPTIONS_PER_CONNECTION,
            max_queued_events_per_connection: DEFAULT_MAX_QUEUED_EVENTS_PER_CONNECTION,
            max_queued_bytes_per_connection: DEFAULT_MAX_QUEUED_BYTES_PER_CONNECTION,
            global_queued_bytes_budget: DEFAULT_GLOBAL_QUEUED_BYTES_BUDGET,
            slow_consumer_policy: SlowConsumerPolicy::DisconnectSlowConsumer,
        }
    }
}

impl EventBrokerConfig {
    /// Validate broker configuration bounds.
    ///
    /// # Errors
    /// Returns [`EventsError::InvalidEvent`] if any limit is zero or inconsistent.
    pub fn validate(&self) -> Result<(), EventsError> {
        if self.max_subscriptions_per_connection == 0
            || self.max_queued_events_per_connection == 0
            || self.max_queued_bytes_per_connection == 0
            || self.global_queued_bytes_budget == 0
        {
            return Err(EventsError::InvalidEvent {
                reason: "broker capacity limits must be positive",
            });
        }
        if self.max_queued_bytes_per_connection > self.global_queued_bytes_budget {
            return Err(EventsError::InvalidEvent {
                reason: "max_queued_bytes_per_connection cannot exceed global_queued_bytes_budget",
            });
        }
        Ok(())
    }
}

/// Bounded operational statistics snapshot for an event broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventBrokerStats {
    /// Number of currently open subscriber connections.
    pub active_connections: usize,
    /// Number of currently active subscriptions across all connections.
    pub active_subscriptions: usize,
    /// Number of tenants with at least one active connection (zero empty-tenant retention).
    pub active_tenants: usize,
    /// Total queued outbound events across all connections.
    pub queued_events: usize,
    /// Total queued outbound bytes across all connections.
    pub queued_bytes: usize,
    /// Configured global queued byte budget.
    pub global_queued_bytes_budget: usize,
}

/// Summary returned by [`EventBrokerPort::publish`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishResult {
    /// Number of subscriber connections in the same tenant whose patterns matched.
    pub matched_connections: usize,
    /// Number of connections where the envelope was delivered to the outbound queue.
    pub delivered: usize,
    /// Number of slow-consumer drops (`DropOldest` policy).
    pub dropped_slow_consumers: usize,
    /// Number of slow consumers disconnected (`DisconnectSlowConsumer` policy).
    pub disconnected_slow_consumers: usize,
}

/// Registration metadata for an active subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventSubscriptionHandle {
    /// Unique synthetic subscription identifier.
    pub subscription_id: String,
    /// Owning verified connection identifier.
    pub connection_id: ConnectionId,
    /// Owning verified tenant identifier.
    pub tenant_id: TenantId,
    /// Validated topic pattern.
    pub topic_pattern: String,
}

/// Hexagonal live event broker port (`G07`).
pub trait EventBrokerPort: Send + Sync {
    /// Start the broker so subscriptions and publishes are accepted.
    ///
    /// # Errors
    /// Returns [`EventsError`] if the broker was already closed or poisoned.
    fn startup(&self) -> Result<(), EventsError>;

    /// Shut down the broker and release all connections, subscriptions, and queued bytes.
    ///
    /// # Errors
    /// Returns [`EventsError::InternalStatePoisoned`] if the lock is poisoned.
    fn shutdown(&self) -> Result<(), EventsError>;

    /// Register a validated subscription for a verified principal connection.
    ///
    /// # Errors
    /// Returns [`EventsError`] on invalid pattern, authorization failure, capacity limit, or closed state.
    fn subscribe(
        &self,
        context: &VerifiedPrincipalContext,
        topic_pattern: &str,
    ) -> Result<EventSubscriptionHandle, EventsError>;

    /// Remove an active subscription by identifier. Returns `true` if it was active.
    ///
    /// # Errors
    /// Returns [`EventsError::InternalStatePoisoned`] if the lock is poisoned.
    fn unsubscribe(&self, subscription_id: &str) -> Result<bool, EventsError>;

    /// Publish an immutable [`EventEnvelope`] to matching subscribers in the same tenant.
    ///
    /// # Errors
    /// Returns [`EventsError`] if the broker is closed or poisoned.
    fn publish(&self, envelope: &EventEnvelope) -> Result<PublishResult, EventsError>;

    /// Pop the next multiplexed event for `connection_id`, releasing its queued bytes.
    ///
    /// # Errors
    /// Returns [`EventsError::InternalStatePoisoned`] if the lock is poisoned.
    fn receive(&self, connection_id: &str) -> Result<Option<EventEnvelope>, EventsError>;

    /// Close a subscriber connection, removing all subscriptions and releasing all queued bytes.
    /// Returns the number of subscriptions removed.
    ///
    /// # Errors
    /// Returns [`EventsError::InternalStatePoisoned`] if the lock is poisoned.
    fn close_connection(&self, connection_id: &str) -> Result<usize, EventsError>;

    /// Return current bounded broker statistics.
    ///
    /// # Errors
    /// Returns [`EventsError::InternalStatePoisoned`] if the lock is poisoned.
    fn stats(&self) -> Result<EventBrokerStats, EventsError>;
}

struct ConnectionQueueState {
    tenant_id: TenantId,
    principal_id: PrincipalId,
    queue: VecDeque<EventEnvelope>,
    queued_bytes: usize,
    subscriptions: BTreeMap<String, String>, // subscription_id -> topic_pattern
}

struct BrokerState {
    started: bool,
    closed: bool,
    next_sub_seq: u64,
    connections: BTreeMap<String, ConnectionQueueState>,
    sub_to_conn: BTreeMap<String, String>,
    tenant_connections: BTreeMap<String, BTreeSet<String>>,
    global_queued_bytes: usize,
    global_queued_events: usize,
}

impl BrokerState {
    fn remove_connection(&mut self, connection_id: &str) -> usize {
        let Some(conn) = self.connections.remove(connection_id) else {
            return 0;
        };
        let sub_count = conn.subscriptions.len();
        for sub_id in conn.subscriptions.keys() {
            self.sub_to_conn.remove(sub_id);
        }
        self.global_queued_bytes = self.global_queued_bytes.saturating_sub(conn.queued_bytes);
        self.global_queued_events = self.global_queued_events.saturating_sub(conn.queue.len());

        let tenant_key = conn.tenant_id.as_str();
        if let Some(set) = self.tenant_connections.get_mut(tenant_key) {
            set.remove(connection_id);
            if set.is_empty() {
                self.tenant_connections.remove(tenant_key);
            }
        }
        sub_count
    }

    fn enqueue_for_connection(
        &mut self,
        connection_id: &str,
        envelope: &EventEnvelope,
        cfg: &EventBrokerConfig,
    ) -> EventDeliveryOutcome {
        let size = envelope.serialized_bytes();
        let Some(conn) = self.connections.get_mut(connection_id) else {
            return EventDeliveryOutcome::DisconnectedSlowConsumer;
        };

        // 1. Enforce per-connection limits first (matches Python broker.py:534-568).
        let per_conn_overflow = conn.queue.len() >= cfg.max_queued_events_per_connection
            || conn.queued_bytes.saturating_add(size) > cfg.max_queued_bytes_per_connection;

        if per_conn_overflow {
            match cfg.slow_consumer_policy {
                SlowConsumerPolicy::DisconnectSlowConsumer => {
                    self.remove_connection(connection_id);
                    return EventDeliveryOutcome::DisconnectedSlowConsumer;
                }
                SlowConsumerPolicy::DropOldest => {
                    if size > cfg.max_queued_bytes_per_connection {
                        return EventDeliveryOutcome::DroppedSlowConsumer;
                    }
                    while let Some(oldest) = conn.queue.front() {
                        let fits_count = conn.queue.len() < cfg.max_queued_events_per_connection;
                        let fits_conn = conn.queued_bytes.saturating_add(size)
                            <= cfg.max_queued_bytes_per_connection;
                        if fits_count && fits_conn {
                            break;
                        }
                        let evicted_size = oldest.serialized_bytes();
                        conn.queue.pop_front();
                        conn.queued_bytes = conn.queued_bytes.saturating_sub(evicted_size);
                        self.global_queued_bytes =
                            self.global_queued_bytes.saturating_sub(evicted_size);
                        self.global_queued_events = self.global_queued_events.saturating_sub(1);
                    }
                    if conn.queue.len() >= cfg.max_queued_events_per_connection
                        || conn.queued_bytes.saturating_add(size)
                            > cfg.max_queued_bytes_per_connection
                    {
                        return EventDeliveryOutcome::DroppedSlowConsumer;
                    }
                }
            }
        }

        // 2. Enforce global queued-byte budget independently so one tenant saturating the
        //    global budget can NEVER disconnect or evict a healthy subscriber in another tenant.
        if self.global_queued_bytes.saturating_add(size) > cfg.global_queued_bytes_budget {
            return EventDeliveryOutcome::DroppedSlowConsumer;
        }

        conn.queue.push_back(envelope.clone());
        conn.queued_bytes = conn.queued_bytes.saturating_add(size);
        self.global_queued_bytes = self.global_queued_bytes.saturating_add(size);
        self.global_queued_events = self.global_queued_events.saturating_add(1);
        if per_conn_overflow {
            EventDeliveryOutcome::DroppedSlowConsumer
        } else {
            EventDeliveryOutcome::Delivered
        }
    }
}

/// Thread-safe, zero-dependency, tenant-isolated in-memory event broker (`G07`).
pub struct InMemoryEventBroker {
    config: EventBrokerConfig,
    topic_authorizer: Option<Arc<dyn EventTopicAuthorizerPort>>,
    state: Mutex<BrokerState>,
}

impl InMemoryEventBroker {
    /// Construct a new [`InMemoryEventBroker`] with validated configuration and optional authorizer.
    ///
    /// # Errors
    /// Returns [`EventsError::InvalidEvent`] if `config` fails validation.
    pub fn new(
        config: EventBrokerConfig,
        topic_authorizer: Option<Arc<dyn EventTopicAuthorizerPort>>,
    ) -> Result<Self, EventsError> {
        config.validate()?;
        Ok(Self {
            config,
            topic_authorizer,
            state: Mutex::new(BrokerState {
                started: false,
                closed: false,
                next_sub_seq: 0,
                connections: BTreeMap::new(),
                sub_to_conn: BTreeMap::new(),
                tenant_connections: BTreeMap::new(),
                global_queued_bytes: 0,
                global_queued_events: 0,
            }),
        })
    }

    /// Return broker configuration.
    #[must_use]
    pub const fn config(&self) -> EventBrokerConfig {
        self.config
    }
}

impl EventBrokerPort for InMemoryEventBroker {
    fn startup(&self) -> Result<(), EventsError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| EventsError::InternalStatePoisoned)?;
        if st.closed {
            return Err(EventsError::ModuleClosed);
        }
        st.started = true;
        Ok(())
    }

    fn shutdown(&self) -> Result<(), EventsError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| EventsError::InternalStatePoisoned)?;
        st.closed = true;
        st.started = false;
        st.connections.clear();
        st.sub_to_conn.clear();
        st.tenant_connections.clear();
        st.global_queued_bytes = 0;
        st.global_queued_events = 0;
        Ok(())
    }

    fn subscribe(
        &self,
        context: &VerifiedPrincipalContext,
        topic_pattern: &str,
    ) -> Result<EventSubscriptionHandle, EventsError> {
        validate_topic_pattern(topic_pattern)?;

        if !is_subscription_authorized(context, topic_pattern) {
            return Err(EventsError::AuthorizationDenied {
                reason: "principal lacks required subscription scope",
            });
        }
        if let Some(ref auth) = self.topic_authorizer {
            auth.authorize_subscribe(context, topic_pattern)?;
        }

        let mut st = self
            .state
            .lock()
            .map_err(|_| EventsError::InternalStatePoisoned)?;
        if !st.started || st.closed {
            return Err(EventsError::ModuleClosed);
        }

        let conn_key = context.connection_id().as_str().to_owned();
        if let Some(existing) = st.connections.get(&conn_key) {
            if existing.tenant_id != *context.tenant_id()
                || existing.principal_id != *context.principal_id()
            {
                return Err(EventsError::AuthorizationDenied {
                    reason: "connection_id already bound to a different tenant or principal",
                });
            }
            if existing.subscriptions.len() >= self.config.max_subscriptions_per_connection {
                return Err(EventsError::Backpressure {
                    reason: "max_subscriptions_per_connection exceeded",
                });
            }
        }

        st.next_sub_seq = st.next_sub_seq.saturating_add(1);
        let sub_id = format!("sub_{}", st.next_sub_seq);

        let entry =
            st.connections
                .entry(conn_key.clone())
                .or_insert_with(|| ConnectionQueueState {
                    tenant_id: context.tenant_id().clone(),
                    principal_id: context.principal_id().clone(),
                    queue: VecDeque::new(),
                    queued_bytes: 0,
                    subscriptions: BTreeMap::new(),
                });
        entry
            .subscriptions
            .insert(sub_id.clone(), topic_pattern.to_owned());
        st.sub_to_conn.insert(sub_id.clone(), conn_key.clone());
        st.tenant_connections
            .entry(context.tenant_id().as_str().to_owned())
            .or_default()
            .insert(conn_key);

        Ok(EventSubscriptionHandle {
            subscription_id: sub_id,
            connection_id: context.connection_id().clone(),
            tenant_id: context.tenant_id().clone(),
            topic_pattern: topic_pattern.to_owned(),
        })
    }

    fn unsubscribe(&self, subscription_id: &str) -> Result<bool, EventsError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| EventsError::InternalStatePoisoned)?;
        let Some(conn_key) = st.sub_to_conn.remove(subscription_id) else {
            return Ok(false);
        };
        let should_evict_empty = if let Some(conn) = st.connections.get_mut(&conn_key) {
            conn.subscriptions.remove(subscription_id);
            conn.subscriptions.is_empty() && conn.queue.is_empty()
        } else {
            false
        };
        if should_evict_empty {
            st.remove_connection(&conn_key);
        }
        Ok(true)
    }

    fn publish(&self, envelope: &EventEnvelope) -> Result<PublishResult, EventsError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| EventsError::InternalStatePoisoned)?;
        if !st.started || st.closed {
            return Err(EventsError::ModuleClosed);
        }

        let matched_conns: Vec<String> = st
            .tenant_connections
            .get(envelope.tenant_id().as_str())
            .map(|conn_ids| {
                conn_ids
                    .iter()
                    .filter(|cid| {
                        st.connections.get(*cid).is_some_and(|c| {
                            c.subscriptions
                                .values()
                                .any(|pat| topic_matches_pattern(envelope.topic(), pat))
                        })
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        let mut delivered = 0_usize;
        let mut dropped = 0_usize;
        let mut disconnected = 0_usize;
        for cid in &matched_conns {
            match st.enqueue_for_connection(cid, envelope, &self.config) {
                EventDeliveryOutcome::Delivered => delivered += 1,
                EventDeliveryOutcome::DroppedSlowConsumer => dropped += 1,
                EventDeliveryOutcome::DisconnectedSlowConsumer => disconnected += 1,
            }
        }

        Ok(PublishResult {
            matched_connections: matched_conns.len(),
            delivered,
            dropped_slow_consumers: dropped,
            disconnected_slow_consumers: disconnected,
        })
    }

    fn receive(&self, connection_id: &str) -> Result<Option<EventEnvelope>, EventsError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| EventsError::InternalStatePoisoned)?;
        let Some(conn) = st.connections.get_mut(connection_id) else {
            return Ok(None);
        };
        let Some(env) = conn.queue.pop_front() else {
            return Ok(None);
        };
        let size = env.serialized_bytes();
        conn.queued_bytes = conn.queued_bytes.saturating_sub(size);
        let should_evict = conn.subscriptions.is_empty() && conn.queue.is_empty();
        st.global_queued_bytes = st.global_queued_bytes.saturating_sub(size);
        st.global_queued_events = st.global_queued_events.saturating_sub(1);
        if should_evict {
            st.remove_connection(connection_id);
        }
        Ok(Some(env))
    }

    fn close_connection(&self, connection_id: &str) -> Result<usize, EventsError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| EventsError::InternalStatePoisoned)?;
        Ok(st.remove_connection(connection_id))
    }

    fn stats(&self) -> Result<EventBrokerStats, EventsError> {
        let st = self
            .state
            .lock()
            .map_err(|_| EventsError::InternalStatePoisoned)?;
        Ok(EventBrokerStats {
            active_connections: st.connections.len(),
            active_subscriptions: st.sub_to_conn.len(),
            active_tenants: st.tenant_connections.len(),
            queued_events: st.global_queued_events,
            queued_bytes: st.global_queued_bytes,
            global_queued_bytes_budget: self.config.global_queued_bytes_budget,
        })
    }
}

//! GW3 golden fixture parity (`tests/fixtures/gw0_golden_v1.json`) and security/contract tests
//! covering `G06`, `G07`, `G08`, and `G10`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use kaiwen_core::error::CoreError;
use kaiwen_core::identity::{
    resolve_verified_principal_context, ConnectionId, PrincipalAuthorizationPort, PrincipalId,
    ProviderAuthenticatorPort, ProviderId, ProviderPrincipal, ScopeSet, TenantId,
    TenantPrincipalBinding, UntrustedConnectionClaims, VerifiedPrincipalContext,
};
use kaiwen_events::broker::{
    EventBrokerConfig, EventBrokerPort, EventTopicAuthorizerPort, InMemoryEventBroker,
};
use kaiwen_events::domain::{
    EventEnvelope, EventEnvelopeInput, SlowConsumerPolicy, DEFAULT_MAX_EVENT_BYTES,
    DEFAULT_MAX_JSON_DEPTH, EVENTS_PROTOCOL_VERSION,
};
use kaiwen_events::durable::{
    DurableEventStorePort, DurableStoreConfig, InMemoryDurableEventStore, ReplayOutcome, StreamId,
};
use kaiwen_events::error::{EventsError, NotificationsError};
use kaiwen_events::notifications::{
    derive_recipient_topic, evaluate_notification_preference, is_protected_notification_pattern,
    AgentEventBridge, ChainedNotificationsTopicAuthorizer, InMemoryNotificationPreferenceStore,
    NotificationEnvelope, NotificationEnvelopeInput, NotificationLifecycle, NotificationPreference,
    NotificationPreferencePort, NotificationPriority, NotificationStatus,
    NotificationsTopicAuthorizer, QuietHours, DEFAULT_MAX_NOTIFICATION_BYTES,
    DEFAULT_MAX_NOTIFICATION_JSON_DEPTH, NOTIFICATIONS_SCHEMA_VERSION,
};
use kaiwen_events::recovery::{
    BackoffPolicy, HeartbeatPolicy, RealtimeRecoverySession, RecoveryAction, RecoveryHealth,
};
use serde_json::{Map, Value};

struct StaticAuth {
    provider: ProviderId,
}

impl ProviderAuthenticatorPort for StaticAuth {
    fn authenticate_provider(
        &self,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<ProviderPrincipal, CoreError> {
        Ok(ProviderPrincipal::new(self.provider.clone()))
    }
}

struct StaticPrincipalAuthz {
    tenant: TenantId,
    principal: PrincipalId,
    scopes: ScopeSet,
}

impl PrincipalAuthorizationPort for StaticPrincipalAuthz {
    fn authorize_principal(
        &self,
        principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<TenantPrincipalBinding, CoreError> {
        Ok(TenantPrincipalBinding::new(
            principal.provider_id().clone(),
            self.tenant.clone(),
            self.principal.clone(),
            self.scopes.clone(),
        ))
    }
}

fn make_verified_principal(
    tenant: &str,
    principal: &str,
    conn_id: &str,
    scopes: &[&str],
) -> VerifiedPrincipalContext {
    let provider = ProviderId::new("synthetic").expect("provider");
    let tenant_id = TenantId::new(tenant).expect("tenant");
    let principal_id = PrincipalId::new(principal).expect("principal");
    let connection_id = ConnectionId::new(conn_id).expect("conn");
    let scope_set = ScopeSet::from_strs(scopes.iter().copied(), "allowed_scopes").expect("scopes");

    let auth = StaticAuth { provider };
    let authz = StaticPrincipalAuthz {
        tenant: tenant_id,
        principal: principal_id,
        scopes: scope_set,
    };
    resolve_verified_principal_context(&auth, &authz, connection_id, None)
        .expect("verified principal")
}

struct PermissiveAllowAllAuthorizer;
impl EventTopicAuthorizerPort for PermissiveAllowAllAuthorizer {
    fn authorize_subscribe(
        &self,
        _context: &VerifiedPrincipalContext,
        _topic_pattern: &str,
    ) -> Result<(), EventsError> {
        Ok(())
    }
}

fn sample_event(tenant: &str, principal: &str, topic: &str, event_id: &str) -> EventEnvelope {
    let mut payload = Map::new();
    payload.insert("ok".to_owned(), Value::Bool(true));
    EventEnvelope::new(EventEnvelopeInput {
        protocol_version: EVENTS_PROTOCOL_VERSION.to_owned(),
        event_id: event_id.to_owned(),
        event_type: "calls.started".to_owned(),
        topic: topic.to_owned(),
        timestamp: "2026-12-29T00:00:00Z".to_owned(),
        tenant_id: TenantId::new(tenant).expect("t"),
        principal_id: PrincipalId::new(principal).expect("p"),
        payload,
        correlation_id: Some("corr-1".to_owned()),
    })
    .expect("valid event")
}

#[test]
fn golden_fixture_v1_recipient_topics_limits_and_protected_wildcards() {
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
        .join("gw0_golden_v1.json");
    let raw = std::fs::read_to_string(&fixture_path).expect("read gw0_golden_v1.json");
    let golden: Value = serde_json::from_str(&raw).expect("parse golden json");

    // 1. Canonical limits parity
    let limits = &golden["limits"];
    assert_eq!(
        limits["events_max_frame_bytes"].as_u64(),
        Some(DEFAULT_MAX_EVENT_BYTES as u64)
    );
    assert_eq!(
        limits["events_max_json_depth"].as_u64(),
        Some(DEFAULT_MAX_JSON_DEPTH as u64)
    );
    assert_eq!(
        limits["notifications_max_bytes"].as_u64(),
        Some(DEFAULT_MAX_NOTIFICATION_BYTES as u64)
    );
    assert_eq!(
        limits["notifications_max_json_depth"].as_u64(),
        Some(DEFAULT_MAX_NOTIFICATION_JSON_DEPTH as u64)
    );

    // 2. Exact SHA-256 derive_recipient_topic golden vectors
    let vectors = golden["notifications_recipient_topic_vectors"]
        .as_array()
        .expect("vectors array");
    assert_eq!(vectors.len(), 3);
    for vec in vectors {
        let t = TenantId::new(vec["tenant_id"].as_str().expect("t")).expect("valid t");
        let r = PrincipalId::new(vec["recipient_id"].as_str().expect("r")).expect("valid r");
        let expected = vec["expected_topic"].as_str().expect("expected");
        assert_eq!(derive_recipient_topic(&t, &r), expected);
    }

    // 3. Protected notification wildcards strictly rejected even with permissive chained host policy
    let chained =
        ChainedNotificationsTopicAuthorizer::new(Some(Arc::new(PermissiveAllowAllAuthorizer)));
    let user_ctx = make_verified_principal(
        "tenant-alpha",
        "user-001",
        "conn-1",
        &["events:subscribe", "events:subscribe:wildcard"],
    );
    for pat in golden["negative_vectors"]["protected_notification_wildcards"]
        .as_array()
        .expect("wildcards")
    {
        let pat_str = pat.as_str().expect("pat");
        assert!(is_protected_notification_pattern(pat_str));
        assert!(
            chained.authorize_subscribe(&user_ctx, pat_str).is_err(),
            "wildcard {pat_str} must be denied"
        );
    }
}

#[test]
fn mandatory_recipient_isolation_cannot_be_bypassed_by_permissive_host_policy() {
    let chained = Arc::new(ChainedNotificationsTopicAuthorizer::new(Some(Arc::new(
        PermissiveAllowAllAuthorizer,
    ))));
    let broker =
        InMemoryEventBroker::new(EventBrokerConfig::default(), Some(chained)).expect("broker");
    broker.startup().expect("startup");

    let user1 = make_verified_principal(
        "tenant-alpha",
        "user-001",
        "conn-u1",
        &["events:subscribe", "events:subscribe:wildcard"],
    );
    let user2_topic = derive_recipient_topic(
        &TenantId::new("tenant-alpha").expect("t"),
        &PrincipalId::new("user-002").expect("r"),
    );
    let user1_topic = derive_recipient_topic(
        &TenantId::new("tenant-alpha").expect("t"),
        &PrincipalId::new("user-001").expect("r"),
    );

    // Cross-recipient denied even with wildcard scope and permissive host authorizer
    assert!(matches!(
        broker.subscribe(&user1, &user2_topic),
        Err(EventsError::AuthorizationDenied { .. })
    ));
    // Self-subscription allowed
    let sub = broker.subscribe(&user1, &user1_topic).expect("self sub");
    assert_eq!(sub.topic_pattern, user1_topic);

    // Tenant admin scope permitted for notifications.r.*
    let admin = make_verified_principal(
        "tenant-alpha",
        "admin-1",
        "conn-adm",
        &["notifications:subscribe:tenant"],
    );
    assert!(broker.subscribe(&admin, "notifications.r.*").is_ok());
    broker.shutdown().expect("shutdown");
}

#[test]
fn broker_enforces_tenant_isolation_slow_consumer_and_zero_empty_tenant_retention() {
    let cfg = EventBrokerConfig {
        max_subscriptions_per_connection: 4,
        max_queued_events_per_connection: 2,
        max_queued_bytes_per_connection: 4096,
        global_queued_bytes_budget: 8192,
        slow_consumer_policy: SlowConsumerPolicy::DisconnectSlowConsumer,
    };
    let broker = InMemoryEventBroker::new(cfg, Some(Arc::new(NotificationsTopicAuthorizer)))
        .expect("broker");
    broker.startup().expect("startup");

    let t1 = make_verified_principal("tenant-a", "u1", "c-a", &["events:subscribe:wildcard"]);
    let t2 = make_verified_principal("tenant-b", "u2", "c-b", &["events:subscribe:wildcard"]);
    broker.subscribe(&t1, "calls.*").expect("sub t1");
    broker.subscribe(&t2, "calls.*").expect("sub t2");

    let e1 = sample_event("tenant-a", "u1", "calls.started", "ev-1");
    let e2 = sample_event("tenant-a", "u1", "calls.started", "ev-2");
    let e3 = sample_event("tenant-a", "u1", "calls.started", "ev-3");

    assert_eq!(broker.publish(&e1).expect("p1").delivered, 1);
    assert!(broker.receive("c-b").expect("rx b").is_none()); // strict tenant isolation
    assert_eq!(broker.publish(&e2).expect("p2").delivered, 1);
    // 3rd event overflows max_queued_events_per_connection=2 -> disconnect slow consumer & free bytes
    let res3 = broker.publish(&e3).expect("p3");
    assert_eq!(res3.disconnected_slow_consumers, 1);

    let st = broker.stats().expect("stats");
    assert_eq!(st.active_connections, 1); // only c-b remains
    assert_eq!(st.active_tenants, 1); // tenant-a evicted immediately
    assert_eq!(st.queued_bytes, 0);
    assert_eq!(st.queued_events, 0);

    broker.close_connection("c-b").expect("close b");
    let st2 = broker.stats().expect("stats2");
    assert_eq!(st2.active_connections, 0);
    assert_eq!(st2.active_tenants, 0);
    assert_eq!(st2.active_subscriptions, 0);
}

#[test]
#[allow(clippy::too_many_lines)]
fn durable_store_dedup_reclaim_dlq_and_recovery_gap_resync() {
    let store = InMemoryDurableEventStore::new(DurableStoreConfig {
        max_stream_len: 3,
        max_dedup_entries: 16,
        max_dlq_entries: 8,
        max_batch_size: 16,
    })
    .expect("store");
    store
        .ensure_group("tenant-a", "calls.events", "workers")
        .expect("group");

    let e1 = sample_event("tenant-a", "p1", "calls.events", "e1");
    let id1 = store.append(&e1, Some("idem-1"), 1000).expect("a1");
    // Duplicate idempotency key returns identical StreamId
    let id1_dup = store.append(&e1, Some("idem-1"), 1001).expect("a1 dup");
    assert_eq!(id1, id1_dup);

    let batch = store
        .read_group("tenant-a", "calls.events", "workers", "w1", 10, 1000)
        .expect("read");
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].delivery_attempts, 1);

    // Reclaim idle pending entry after 500ms -> attempt 2
    let r1 = store
        .reclaim_pending(
            "tenant-a",
            "calls.events",
            "workers",
            "w2",
            1600,
            500,
            2,
            10,
        )
        .expect("reclaim 1");
    assert_eq!(r1.reclaimed.len(), 1);
    assert_eq!(r1.reclaimed[0].delivery_attempts, 2);
    assert_eq!(r1.dead_lettered.len(), 0);

    // Reclaim again at attempt == max_delivery_attempts (2) -> quarantined to DLQ
    let r2 = store
        .reclaim_pending(
            "tenant-a",
            "calls.events",
            "workers",
            "w2",
            2200,
            500,
            2,
            10,
        )
        .expect("reclaim 2");
    assert_eq!(r2.reclaimed.len(), 0);
    assert_eq!(r2.dead_lettered.len(), 1);
    assert_eq!(r2.dead_lettered[0].stream_id, id1);
    assert_eq!(
        store
            .pending_count("tenant-a", "calls.events", "workers")
            .expect("pending"),
        0
    );
    assert_eq!(
        store
            .dead_letters("tenant-a", "calls.events")
            .expect("dlq")
            .len(),
        1
    );

    // Append 4 more events so retention (max_stream_len=3) trims past id1
    for i in 2..=5 {
        let ev = sample_event("tenant-a", "p1", "calls.events", &format!("e{i}"));
        store.append(&ev, None, 2000 + i * 10).expect("append trim");
    }
    assert!(matches!(
        store
            .replay("tenant-a", "calls.events", id1, 10)
            .expect("replay"),
        ReplayOutcome::GapDetected { .. }
    ));

    // G08 RealtimeRecoverySession detects heartbeat timeout, backoff, and explicit ResyncRequired
    let mut rec = RealtimeRecoverySession::new(
        "tenant-a",
        HeartbeatPolicy {
            interval_ms: 1000,
            pong_timeout_ms: 500,
        },
        BackoffPolicy {
            initial_ms: 100,
            max_ms: 1000,
            max_attempts: 3,
        },
        42,
        10_000,
    )
    .expect("rec");
    rec.track_topic("calls.events", id1).expect("track");
    assert_eq!(rec.evaluate_health(11_000), RecoveryHealth::PingDue);
    rec.record_ping_sent(11_000);
    assert_eq!(
        rec.evaluate_health(11_600),
        RecoveryHealth::ReconnectRequired
    );
    assert!(rec.next_reconnect_delay_ms().is_some());

    let actions = rec.plan_recovery(&store, 10).expect("plan");
    assert_eq!(actions.len(), 1);
    assert!(matches!(
        actions[0],
        RecoveryAction::ResyncRequired {
            requested_cursor,
            ..
        } if requested_cursor == id1
    ));

    // Tracking from StreamId::ZERO replays retained 3 records cleanly
    let mut rec2 = RealtimeRecoverySession::new(
        "tenant-a",
        HeartbeatPolicy::default(),
        BackoffPolicy::default(),
        99,
        0,
    )
    .expect("rec2");
    rec2.track_topic("calls.events", StreamId::ZERO)
        .expect("track");
    let actions2 = rec2.plan_recovery(&store, 10).expect("plan2");
    assert!(matches!(
        &actions2[0],
        RecoveryAction::Replay { records, .. } if records.len() == 3
    ));
}

#[test]
fn notifications_preferences_quiet_hours_honest_receipt_and_agent_bridge() {
    let t = TenantId::new("tenant-alpha").expect("t");
    let r = PrincipalId::new("user-001").expect("r");

    let notif = NotificationEnvelope::new(NotificationEnvelopeInput {
        notification_id: "notif_1".to_owned(),
        schema_version: NOTIFICATIONS_SCHEMA_VERSION.to_owned(),
        tenant_id: t.clone(),
        recipient_id: r.clone(),
        category: "marketing".to_owned(),
        notification_type: "promo.offer".to_owned(),
        priority: NotificationPriority::Normal,
        payload: Map::new(),
        created_at: "2026-12-29T00:00:00Z".to_owned(),
        expires_at: None,
        is_promotional: false, // producer claims non-promotional
        idempotency_key: Some("idem-notif-1".to_owned()),
        correlation_id: None,
    })
    .expect("notif");

    // Authoritative promotional category overrides producer is_promotional=false
    let eval = evaluate_notification_preference(&notif, None, &["marketing"], "in_app", None)
        .expect("eval");
    assert!(!eval.allowed);
    assert_eq!(eval.reason, "promotional_opt_in_required");

    // Quiet hours suppress Normal but allow Urgent
    let pref = NotificationPreference {
        tenant_id: t.clone(),
        recipient_id: r.clone(),
        muted_categories: BTreeSet::new(),
        min_priority: NotificationPriority::Low,
        disabled_channels: BTreeSet::new(),
        allow_promotional: true,
        quiet_hours: Some(QuietHours::new(22 * 60, 7 * 60).expect("qh")),
    };
    let qh_eval = evaluate_notification_preference(
        &notif,
        Some(&pref),
        &["marketing"],
        "in_app",
        Some(23 * 60),
    )
    .expect("qh eval");
    assert!(!qh_eval.allowed);
    assert_eq!(qh_eval.reason, "quiet_hours_active");

    // Fail-closed preference store
    let pref_store = InMemoryNotificationPreferenceStore::default();
    pref_store.set_preference(pref.clone()).expect("set");
    pref_store.set_fail_lookups(true).expect("fail");
    assert!(matches!(
        pref_store.get_preferences(&t, &r),
        Err(NotificationsError::PreferenceError { .. })
    ));

    // Honest 6-stage receipt: cannot jump directly to ClientAcknowledged or without explicit ack
    let mut lc = NotificationLifecycle::new();
    assert!(lc
        .transition(NotificationStatus::ClientAcknowledged, true)
        .is_err());
    lc.transition(NotificationStatus::DispatchedToBroker, false)
        .expect("dispatch");
    assert!(lc
        .transition(NotificationStatus::ClientAcknowledged, false)
        .is_err());
    lc.transition(NotificationStatus::ClientAcknowledged, true)
        .expect("explicit ack");
    assert_eq!(lc.status(), NotificationStatus::ClientAcknowledged);

    // Gateway-side AgentEventBridge maps agent.approval.requested -> Urgent (bypasses quiet hours!)
    let mut agent_payload = Map::new();
    agent_payload.insert("tool".to_owned(), Value::String("deploy".to_owned()));
    let agent_ev = EventEnvelope::new(EventEnvelopeInput {
        protocol_version: EVENTS_PROTOCOL_VERSION.to_owned(),
        event_id: "ag-42".to_owned(),
        event_type: "agent.approval.requested".to_owned(),
        topic: "agent.approvals".to_owned(),
        timestamp: "2026-12-29T01:00:00Z".to_owned(),
        tenant_id: t.clone(),
        principal_id: PrincipalId::new("agent-runtime").expect("ag"),
        payload: agent_payload,
        correlation_id: Some("run-42".to_owned()),
    })
    .expect("agent ev");
    let bridged = AgentEventBridge::bridge_agent_event(&agent_ev, r.clone())
        .expect("bridge")
        .expect("some notif");
    assert_eq!(bridged.priority(), NotificationPriority::Urgent);
    assert_eq!(bridged.recipient_topic(), derive_recipient_topic(&t, &r));
    let urgent_qh =
        evaluate_notification_preference(&bridged, Some(&pref), &[], "in_app", Some(23 * 60))
            .expect("urgent qh");
    assert!(urgent_qh.allowed);

    // P2-5: out-of-range current_minute_utc (>= 1440) fails closed
    assert!(matches!(
        evaluate_notification_preference(&notif, Some(&pref), &[], "in_app", Some(1440)),
        Err(NotificationsError::InvalidNotification { .. })
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn wp75_p1_regressions_principal_binding_global_budget_and_timestamp_calendar_bounds() {
    // P1-1: Same connection_id cannot be shared across two principals in the same tenant
    let broker = InMemoryEventBroker::new(
        EventBrokerConfig::default(),
        Some(Arc::new(NotificationsTopicAuthorizer)),
    )
    .expect("broker");
    broker.startup().expect("startup");
    let u1 = make_verified_principal(
        "tenant-alpha",
        "user-001",
        "shared-conn",
        &["events:subscribe"],
    );
    let u2 = make_verified_principal(
        "tenant-alpha",
        "user-002",
        "shared-conn",
        &["events:subscribe"],
    );
    let t1 = derive_recipient_topic(u1.tenant_id(), u1.principal_id());
    let t2 = derive_recipient_topic(u2.tenant_id(), u2.principal_id());
    broker.subscribe(&u1, &t1).expect("u1 self sub");
    assert!(matches!(
        broker.subscribe(&u2, &t2),
        Err(EventsError::AuthorizationDenied { .. })
    ));

    // P1-2: Global queued-byte budget exhaustion must NOT disconnect or evict healthy Tenant B
    for policy in [
        SlowConsumerPolicy::DisconnectSlowConsumer,
        SlowConsumerPolicy::DropOldest,
    ] {
        let ev_a = sample_event("tenant-a", "u1", "calls.started", "ev-a");
        let sz = ev_a.serialized_bytes();
        let b = InMemoryEventBroker::new(
            EventBrokerConfig {
                max_subscriptions_per_connection: 4,
                max_queued_events_per_connection: 8,
                max_queued_bytes_per_connection: sz * 4,
                global_queued_bytes_budget: sz * 4 + 10, // room for 4 events total
                slow_consumer_policy: policy,
            },
            None,
        )
        .expect("b");
        b.startup().expect("startup");
        let ca =
            make_verified_principal("tenant-a", "u1", "conn-a", &["events:subscribe:wildcard"]);
        let cb =
            make_verified_principal("tenant-b", "u2", "conn-b", &["events:subscribe:wildcard"]);
        b.subscribe(&ca, "calls.*").expect("sub a");
        b.subscribe(&cb, "calls.*").expect("sub b");

        // Tenant B queues 1 healthy event; Tenant A fills remaining 3 slots of global budget
        assert_eq!(
            b.publish(&sample_event("tenant-b", "u2", "calls.started", "b1"))
                .expect("b1")
                .delivered,
            1
        );
        for i in 0..3 {
            assert_eq!(
                b.publish(&sample_event(
                    "tenant-a",
                    "u1",
                    "calls.started",
                    &format!("a{i}")
                ))
                .expect("a")
                .delivered,
                1
            );
        }
        // Global budget is now saturated; publishing another event to healthy Tenant B drops ONLY
        // the incoming event — Tenant B is NOT disconnected and its existing queued event is intact!
        let overflow_res = b
            .publish(&sample_event("tenant-b", "u2", "calls.started", "b2"))
            .expect("b2");
        assert_eq!(overflow_res.disconnected_slow_consumers, 0);
        assert_eq!(overflow_res.dropped_slow_consumers, 1);
        assert_eq!(b.stats().expect("st").active_connections, 2);
        let preserved = b.receive("conn-b").expect("rx").expect("b1 preserved");
        assert_eq!(preserved.event_id(), "b1");
    }

    // P2-3: Strict ASCII digits & calendar day validation (no leading '+', no Feb 31)
    assert!(kaiwen_events::domain::validate_utc_timestamp("2026-+1-+1T+0:+0:+0Z").is_err());
    assert!(kaiwen_events::domain::validate_utc_timestamp("2026-02-31T00:00:00Z").is_err());
    assert!(kaiwen_events::domain::validate_utc_timestamp("2026-04-31T00:00:00Z").is_err());
    assert!(kaiwen_events::domain::validate_utc_timestamp("2024-02-29T00:00:00Z").is_ok()); // leap year
    assert!(kaiwen_events::domain::validate_utc_timestamp("2026-02-29T00:00:00Z").is_err()); // non-leap

    // P2-4: expires_at <= created_at rejected
    let t = TenantId::new("tenant-alpha").expect("t");
    let r = PrincipalId::new("user-001").expect("r");
    assert!(NotificationEnvelope::new(NotificationEnvelopeInput {
        notification_id: "notif_exp".to_owned(),
        schema_version: NOTIFICATIONS_SCHEMA_VERSION.to_owned(),
        tenant_id: t,
        recipient_id: r,
        category: "alerts".to_owned(),
        notification_type: "alert.test".to_owned(),
        priority: NotificationPriority::Normal,
        payload: Map::new(),
        created_at: "2026-12-29T01:00:00Z".to_owned(),
        expires_at: Some("2026-12-29T01:00:00Z".to_owned()),
        is_promotional: false,
        idempotency_key: None,
        correlation_id: None,
    })
    .is_err());

    // P2-5: oversized durable idempotency_key (> 128 bytes) rejected
    let store = InMemoryDurableEventStore::new(DurableStoreConfig::default()).expect("store");
    let ev = sample_event("tenant-a", "u1", "calls.events", "e-idem");
    let long_key = "k".repeat(129);
    assert!(store.append(&ev, Some(&long_key), 1000).is_err());
}

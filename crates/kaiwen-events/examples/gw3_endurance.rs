//! Continuous stateful GW3 endurance runner (`WP-71`) for `kaiwen-events`.
//!
//! Usage:
//!   `cargo run --release --package kaiwen-events --example gw3_endurance -- --duration-secs 1800 --output-json <path>`

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use kaiwen_core::error::CoreError;
use kaiwen_core::identity::{
    resolve_verified_principal_context, ConnectionId, PrincipalAuthorizationPort, PrincipalId,
    ProviderAuthenticatorPort, ProviderId, ProviderPrincipal, ScopeSet, TenantId,
    TenantPrincipalBinding, UntrustedConnectionClaims, VerifiedPrincipalContext,
};
use kaiwen_events::broker::{EventBrokerConfig, EventBrokerPort, InMemoryEventBroker};
use kaiwen_events::domain::{EventEnvelope, EventEnvelopeInput, EVENTS_PROTOCOL_VERSION};
use kaiwen_events::durable::{
    DurableEventStorePort, DurableStoreConfig, InMemoryDurableEventStore, StreamId,
};
use kaiwen_events::notifications::{
    derive_recipient_topic, evaluate_notification_preference, AgentEventBridge,
    ChainedNotificationsTopicAuthorizer, NotificationLifecycle, NotificationStatus,
};
use kaiwen_events::recovery::{BackoffPolicy, HeartbeatPolicy, RealtimeRecoverySession};
use serde_json::{json, Map, Value};

struct StaticAuth(ProviderId);
impl ProviderAuthenticatorPort for StaticAuth {
    fn authenticate_provider(
        &self,
        _: &ConnectionId,
        _: &UntrustedConnectionClaims,
    ) -> Result<ProviderPrincipal, CoreError> {
        Ok(ProviderPrincipal::new(self.0.clone()))
    }
}

struct StaticAuthz(TenantId, PrincipalId, ScopeSet);
impl PrincipalAuthorizationPort for StaticAuthz {
    fn authorize_principal(
        &self,
        principal: &ProviderPrincipal,
        _: &ConnectionId,
        _: &UntrustedConnectionClaims,
    ) -> Result<TenantPrincipalBinding, CoreError> {
        Ok(TenantPrincipalBinding::new(
            principal.provider_id().clone(),
            self.0.clone(),
            self.1.clone(),
            self.2.clone(),
        ))
    }
}

fn verified(
    tenant: &str,
    principal: &str,
    conn: &str,
    scopes: &[&str],
) -> VerifiedPrincipalContext {
    let p = ProviderId::new("synthetic").expect("p");
    let t = TenantId::new(tenant).expect("t");
    let pr = PrincipalId::new(principal).expect("pr");
    let c = ConnectionId::new(conn).expect("c");
    let s = ScopeSet::from_strs(scopes.iter().copied(), "allowed_scopes").expect("s");
    resolve_verified_principal_context(&StaticAuth(p), &StaticAuthz(t, pr, s), c, None)
        .expect("verified")
}

#[allow(clippy::too_many_lines, clippy::cast_precision_loss)]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut duration_secs: u64 = 10;
    let mut output_json: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--duration-secs" if i + 1 < args.len() => {
                duration_secs = args[i + 1].parse().expect("duration-secs");
                i += 2;
            }
            "--output-json" if i + 1 < args.len() => {
                output_json = Some(args[i + 1].clone());
                i += 2;
            }
            other => panic!("unknown arg: {other}"),
        }
    }

    let authz = Arc::new(ChainedNotificationsTopicAuthorizer::new(None));
    let broker =
        InMemoryEventBroker::new(EventBrokerConfig::default(), Some(authz)).expect("broker");
    broker.startup().expect("startup");

    let store = InMemoryDurableEventStore::new(DurableStoreConfig {
        max_stream_len: 512,
        max_dedup_entries: 512,
        max_dlq_entries: 128,
        max_batch_size: 64,
    })
    .expect("store");
    store
        .ensure_group("tenant-shared", "agent.approvals", "notif-workers")
        .expect("group");

    let start = Instant::now();
    let deadline = start + Duration::from_secs(duration_secs);
    let mut seq: u64 = 0;
    let mut expected_success: u64 = 0;
    let mut expected_rejection: u64 = 0;
    let mut unexpected_failure: u64 = 0;
    let mut samples: Vec<Value> = Vec::new();
    let mut next_sample = start + Duration::from_secs(30);

    while Instant::now() < deadline {
        seq += 1;
        let uniq_tenant = format!("t-{}", seq % 64);
        let conn_id = format!("conn-{seq}");
        let u1 = verified(&uniq_tenant, "user-001", &conn_id, &["events:subscribe"]);
        let self_topic = derive_recipient_topic(u1.tenant_id(), u1.principal_id());
        let other_topic =
            derive_recipient_topic(u1.tenant_id(), &PrincipalId::new("user-002").expect("u2"));

        // 1. Mandatory recipient isolation negative check
        if broker.subscribe(&u1, &other_topic).is_err() {
            expected_rejection += 1;
        } else {
            unexpected_failure += 1;
        }

        // 2. Self-subscription + AgentEventBridge + preference eval + broker publish/receive + honest lifecycle
        if broker.subscribe(&u1, &self_topic).is_ok() {
            let mut payload = Map::new();
            payload.insert("seq".to_owned(), Value::from(seq));
            let agent_ev = EventEnvelope::new(EventEnvelopeInput {
                protocol_version: EVENTS_PROTOCOL_VERSION.to_owned(),
                event_id: format!("ev-{seq}"),
                event_type: "agent.approval.requested".to_owned(),
                topic: "agent.approvals".to_owned(),
                timestamp: "2026-12-29T00:00:00Z".to_owned(),
                tenant_id: TenantId::new("tenant-shared").expect("ts"),
                principal_id: PrincipalId::new("agent-1").expect("ag"),
                payload: payload.clone(),
                correlation_id: None,
            })
            .expect("agent ev");

            let _sid = store
                .append(&agent_ev, Some(&format!("idem-{seq}")), seq * 10)
                .expect("append");
            if let Ok(recs) = store.read_group(
                "tenant-shared",
                "agent.approvals",
                "notif-workers",
                "w1",
                8,
                seq * 10,
            ) {
                let ids: Vec<StreamId> = recs.iter().map(|r| r.stream_id).collect();
                let _ = store.ack("tenant-shared", "agent.approvals", "notif-workers", &ids);
            }

            let bridged = AgentEventBridge::bridge_agent_event(
                &agent_ev,
                PrincipalId::new("user-001").expect("u1"),
            )
            .ok()
            .flatten();
            if let Some(notif) = bridged {
                let pref_ok =
                    evaluate_notification_preference(&notif, None, &["marketing"], "in_app", None)
                        .is_ok_and(|r| r.allowed);
                let live_ev = EventEnvelope::new(EventEnvelopeInput {
                    protocol_version: EVENTS_PROTOCOL_VERSION.to_owned(),
                    event_id: format!("live-{seq}"),
                    event_type: "notifications.dispatched".to_owned(),
                    topic: self_topic.clone(),
                    timestamp: "2026-12-29T00:00:00Z".to_owned(),
                    tenant_id: u1.tenant_id().clone(),
                    principal_id: PrincipalId::new("dispatcher").expect("d"),
                    payload,
                    correlation_id: None,
                })
                .expect("live ev");
                let pub_ok = broker.publish(&live_ev).is_ok_and(|r| r.delivered == 1);
                let rx_ok = broker.receive(&conn_id).ok().flatten().is_some();
                let mut lc = NotificationLifecycle::new();
                let lc_ok = lc
                    .transition(NotificationStatus::DispatchedToBroker, false)
                    .is_ok()
                    && lc
                        .transition(NotificationStatus::ClientAcknowledged, false)
                        .is_err()
                    && lc
                        .transition(NotificationStatus::ClientAcknowledged, true)
                        .is_ok();
                if pref_ok && pub_ok && rx_ok && lc_ok {
                    expected_success += 1;
                } else {
                    unexpected_failure += 1;
                }
            } else {
                unexpected_failure += 1;
            }
            let _ = broker.close_connection(&conn_id);
        } else {
            unexpected_failure += 1;
        }

        // 3. Periodic G08 recovery check
        if seq.is_multiple_of(500) {
            let mut rec = RealtimeRecoverySession::new(
                "tenant-shared",
                HeartbeatPolicy::default(),
                BackoffPolicy::default(),
                seq,
                seq * 10,
            )
            .expect("rec");
            let _ = rec.track_topic("agent.approvals", StreamId::ZERO);
            if rec.plan_recovery(&store, 16).is_ok() {
                expected_success += 1;
            } else {
                unexpected_failure += 1;
            }
        }

        if Instant::now() >= next_sample {
            let st = broker.stats().expect("stats");
            samples.push(json!({
                "elapsed_s": (start.elapsed().as_secs_f64() * 10.0).round() / 10.0,
                "expected_success": expected_success,
                "expected_rejection": expected_rejection,
                "unexpected_failure": unexpected_failure,
                "active_connections": st.active_connections,
                "active_tenants": st.active_tenants,
                "queued_bytes": st.queued_bytes,
                "pending_durable": store.pending_count("tenant-shared", "agent.approvals", "notif-workers").unwrap_or(999),
            }));
            next_sample += Duration::from_secs(30);
        }
    }

    let elapsed_s = start.elapsed().as_secs_f64();
    let final_st = broker.stats().expect("final stats");
    let final_pending = store
        .pending_count("tenant-shared", "agent.approvals", "notif-workers")
        .unwrap_or(999);
    let clean_shutdown = broker.shutdown().is_ok();
    let pass = elapsed_s + 0.05 >= duration_secs as f64
        && expected_success > 0
        && expected_rejection > 0
        && unexpected_failure == 0
        && clean_shutdown
        && final_st.active_connections == 0
        && final_st.active_tenants == 0
        && final_st.queued_bytes == 0
        && final_pending == 0;

    let report = json!({
        "mode": "gw3-stateful-endurance",
        "required_duration_s": duration_secs,
        "actual_duration_s": (elapsed_s * 100.0).round() / 100.0,
        "expected_success": expected_success,
        "expected_rejection": expected_rejection,
        "unexpected_failure": unexpected_failure,
        "clean_shutdown": clean_shutdown,
        "final_active_connections": final_st.active_connections,
        "final_active_tenants": final_st.active_tenants,
        "final_queued_bytes": final_st.queued_bytes,
        "final_pending_durable": final_pending,
        "samples_count": samples.len(),
        "samples": samples,
        "pass": pass,
    });
    let pretty = serde_json::to_string_pretty(&report).expect("json");
    if let Some(path) = output_json {
        std::fs::write(path, &pretty).expect("write json");
    }
    println!("{pretty}");
    if !pass {
        std::process::exit(1);
    }
}

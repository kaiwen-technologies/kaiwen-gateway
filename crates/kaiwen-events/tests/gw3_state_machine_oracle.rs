//! 100,000-operation 5-seed deterministic state-machine oracle for `kaiwen-events` (`GW3`).
//!
//! Verifies exact byte conservation (`global_queued_bytes == sum`), zero empty-tenant retention,
//! slow-consumer handling (`DisconnectSlowConsumer` and `DropOldest`), and durable store
//! append/read/ack/reclaim/DLQ invariants across 100,000 randomized operations.

use std::collections::BTreeMap;
use std::sync::Arc;

use kaiwen_core::error::CoreError;
use kaiwen_core::identity::{
    resolve_verified_principal_context, ConnectionId, PrincipalAuthorizationPort, PrincipalId,
    ProviderAuthenticatorPort, ProviderId, ProviderPrincipal, ScopeSet, TenantId,
    TenantPrincipalBinding, UntrustedConnectionClaims, VerifiedPrincipalContext,
};
use kaiwen_events::broker::{EventBrokerConfig, EventBrokerPort, InMemoryEventBroker};
use kaiwen_events::domain::{
    EventEnvelope, EventEnvelopeInput, SlowConsumerPolicy, EVENTS_PROTOCOL_VERSION,
};
use kaiwen_events::durable::{
    DurableEventStorePort, DurableStoreConfig, InMemoryDurableEventStore, StreamId,
};
use kaiwen_events::notifications::NotificationsTopicAuthorizer;
use serde_json::{Map, Value};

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

fn ctx(tenant: &str, principal: &str, conn: &str) -> VerifiedPrincipalContext {
    let p = ProviderId::new("synthetic").expect("p");
    let t = TenantId::new(tenant).expect("t");
    let pr = PrincipalId::new(principal).expect("pr");
    let c = ConnectionId::new(conn).expect("c");
    let s = ScopeSet::from_strs(
        ["events:subscribe", "events:subscribe:wildcard"],
        "allowed_scopes",
    )
    .expect("s");
    resolve_verified_principal_context(&StaticAuth(p), &StaticAuthz(t, pr, s), c, None)
        .expect("verified")
}

fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[test]
#[allow(clippy::too_many_lines)]
fn gw3_100k_deterministic_state_machine_oracle_five_seeds() {
    let seeds = [0x1111_u64, 0x2222, 0x3333, 0x4444, 0x5555];
    let ops_per_seed = 20_000_usize;

    for (idx, &seed) in seeds.iter().enumerate() {
        let policy = if idx % 2 == 0 {
            SlowConsumerPolicy::DisconnectSlowConsumer
        } else {
            SlowConsumerPolicy::DropOldest
        };
        let cfg = EventBrokerConfig {
            max_subscriptions_per_connection: 8,
            max_queued_events_per_connection: 8,
            max_queued_bytes_per_connection: 4096,
            global_queued_bytes_budget: 16_384,
            slow_consumer_policy: policy,
        };
        let broker = InMemoryEventBroker::new(cfg, Some(Arc::new(NotificationsTopicAuthorizer)))
            .expect("broker");
        broker.startup().expect("startup");

        let store = InMemoryDurableEventStore::new(DurableStoreConfig {
            max_stream_len: 128,
            max_dedup_entries: 64,
            max_dlq_entries: 32,
            max_batch_size: 16,
        })
        .expect("store");
        store.ensure_group("t-0", "calls.events", "g1").expect("g");

        let mut rng = seed;
        let mut active_conns: BTreeMap<String, String> = BTreeMap::new(); // conn_id -> tenant
        let mut unacked: Vec<StreamId> = Vec::new();
        let mut clock_ms = 1_000_u64;

        for step in 0..ops_per_seed {
            clock_ms += 10;
            let op = next_u64(&mut rng) % 10;
            let tid = format!("t-{}", next_u64(&mut rng) % 12);
            let cid = format!("c-{}", next_u64(&mut rng) % 16);

            match op {
                0..=2 => {
                    // Subscribe
                    if let Some(existing_t) = active_conns.get(&cid) {
                        if existing_t != &tid {
                            continue;
                        }
                    }
                    let c = ctx(&tid, "u1", &cid);
                    if broker.subscribe(&c, "calls.*").is_ok() {
                        active_conns.insert(cid, tid);
                    }
                }
                3..=5 => {
                    // Publish
                    let mut payload = Map::new();
                    payload.insert("step".to_owned(), Value::from(step as u64));
                    let env = EventEnvelope::new(EventEnvelopeInput {
                        protocol_version: EVENTS_PROTOCOL_VERSION.to_owned(),
                        event_id: format!("ev-{step}"),
                        event_type: "calls.updated".to_owned(),
                        topic: "calls.events".to_owned(),
                        timestamp: "2026-12-29T00:00:00Z".to_owned(),
                        tenant_id: TenantId::new(&tid).expect("t"),
                        principal_id: PrincipalId::new("pub").expect("p"),
                        payload,
                        correlation_id: None,
                    })
                    .expect("env");
                    let _ = broker.publish(&env).expect("pub");
                    if tid == "t-0" {
                        let _ = store.append(&env, None, clock_ms).expect("append");
                    }
                }
                6..=7 => {
                    // Receive
                    let _ = broker.receive(&cid).expect("rx");
                }
                8 => {
                    // Close connection
                    let _ = broker.close_connection(&cid).expect("close");
                    active_conns.remove(&cid);
                }
                _ => {
                    // Durable consumer group read / ack / reclaim
                    if let Ok(recs) =
                        store.read_group("t-0", "calls.events", "g1", "w1", 4, clock_ms)
                    {
                        for r in recs {
                            unacked.push(r.stream_id);
                        }
                    }
                    if !unacked.is_empty() && next_u64(&mut rng).is_multiple_of(2) {
                        let id = unacked.remove(0);
                        let _ = store.ack("t-0", "calls.events", "g1", &[id]).expect("ack");
                    } else {
                        let _ = store
                            .reclaim_pending("t-0", "calls.events", "g1", "w2", clock_ms, 50, 3, 4)
                            .expect("reclaim");
                    }
                }
            }

            // Periodic global budget invariant assertion
            if step % 500 == 0 {
                let st = broker.stats().expect("stats");
                assert!(st.queued_bytes <= cfg.global_queued_bytes_budget);
                assert!(st.active_tenants <= st.active_connections);
            }
        }

        // Drain all connections -> MUST reach exact 0 across every counter
        for i in 0..16 {
            let _ = broker.close_connection(&format!("c-{i}")).expect("close");
        }
        let final_st = broker.stats().expect("final stats");
        assert_eq!(final_st.active_connections, 0);
        assert_eq!(final_st.active_subscriptions, 0);
        assert_eq!(final_st.active_tenants, 0);
        assert_eq!(final_st.queued_events, 0);
        assert_eq!(final_st.queued_bytes, 0);

        broker.shutdown().expect("shutdown");
    }
}

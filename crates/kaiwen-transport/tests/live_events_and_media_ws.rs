//! Live loopback socket integration tests for `/ws/events/v1` (`WP-31`–`WP-35`)
//! and `/ws/synthetic-media/v1` (`WP-39`–`WP-43`).

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, KeyInit, Mac};
use http::Request;
use kaiwen_core::config::{CoreConfig, EventsIngressMode, IngressMode};
use kaiwen_core::draining::{DrainPolicy, InstanceDrainCoordinator};
use kaiwen_core::lifecycle::LifecyclePolicy;
use kaiwen_transport::active_calls::ActiveCallRegistry;
use kaiwen_transport::bind::LoopbackBindTarget;
use kaiwen_transport::events_ws::{EventsWebSocketIngress, InMemoryEventsBroker};
use kaiwen_transport::http::GatewayHttpState;
use kaiwen_transport::media_protocol::PCM16LE_FRAME_BYTES;
use kaiwen_transport::media_ws::SyntheticMediaWebSocketIngress;
use kaiwen_transport::replay::ReplayCache;
use kaiwen_transport::server::{LoopbackHttpServer, ShutdownHandle, ShutdownOutcome};
use kaiwen_transport::tokens::{SyntheticTokenVerifier, SystemClock};
use serde_json::{json, Value};
use sha2::Sha256;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::Message;

type HmacSha256 = Hmac<Sha256>;

fn mint_token(
    secret: &[u8],
    tenant: &str,
    call_or_principal: &str,
    scopes: &[&str],
    jti: &str,
) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs_f64();
    let payload = json!({
        "pvd": "synthetic",
        "tnt": tenant,
        "cll": call_or_principal,
        "scp": scopes,
        "iat": now,
        "exp": now + 120.0,
        "jti": jti,
    });
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("json"));
    let mut mac = HmacSha256::new_from_slice(secret).expect("hmac");
    mac.update(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{payload_b64}.{sig_b64}")
}

fn ws_request(
    addr: std::net::SocketAddr,
    path_and_query: &str,
    token: Option<&str>,
) -> Request<()> {
    let mut b = Request::builder()
        .uri(format!("ws://{addr}{path_and_query}"))
        .header("Host", addr.to_string())
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==");
    if let Some(t) = token {
        b = b.header("Authorization", format!("Bearer {t}"));
    }
    b.body(()).expect("req")
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_events_ws_enforces_auth_tenant_isolation_close_codes_and_clean_drain() {
    let secret = b"live-events-ws-test-signing-key-32bytes!";
    let cfg = CoreConfig::new(
        "live-events",
        16,
        8,
        IngressMode::Disabled,
        EventsIngressMode::Disabled,
    )
    .expect("cfg");
    let coordinator = Arc::new(InstanceDrainCoordinator::from_config(
        &cfg,
        DrainPolicy::from_seconds(0.2, 1.0).expect("dp"),
        LifecyclePolicy::from_seconds(1.0, 0.5).expect("lp"),
    ));
    let verifier = Arc::new(
        SyntheticTokenVerifier::new(
            secret,
            Some(Arc::new(ReplayCache::with_default_capacity())),
            Arc::new(SystemClock),
        )
        .expect("verifier"),
    );
    let broker = InMemoryEventsBroker::default();
    let events_ingress = Arc::new(EventsWebSocketIngress::new(verifier, broker.clone()));
    let state = Arc::new(
        GatewayHttpState::new(cfg, Arc::clone(&coordinator))
            .with_events_ws_ingress(Arc::clone(&events_ingress)),
    );

    let server = LoopbackHttpServer::bind(
        LoopbackBindTarget::parse_allow_ephemeral("127.0.0.1", 0).expect("target"),
        state,
    )
    .await
    .expect("bind");
    let addr = server.local_addr();
    let shutdown = ShutdownHandle::new();
    let srv_shut = shutdown.clone();
    let srv_task = tokio::spawn(async move { server.serve_until_shutdown(srv_shut).await });
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 1. Forbidden query param -> HTTP 403 rejection
    let bad_req = ws_request(addr, "/ws/events/v1?token=leak", None);
    let tcp_bad = TcpStream::connect(addr).await.expect("tcp");
    assert!(tokio_tungstenite::client_async(bad_req, tcp_bad)
        .await
        .is_err());

    // 2. Connect tenant-a and tenant-b subscribers over real loopback sockets
    let tok_a = mint_token(
        secret,
        "tenant-a",
        "user-a",
        &["events:subscribe:wildcard"],
        "jti-ev-a1",
    );
    let (mut ws_a, _) = tokio_tungstenite::client_async(
        ws_request(addr, "/ws/events/v1", Some(&tok_a)),
        TcpStream::connect(addr).await.expect("tcp a"),
    )
    .await
    .expect("ws a upgrade");

    let ready_a: Value = serde_json::from_str(
        &ws_a
            .next()
            .await
            .expect("ready a")
            .expect("ok")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(ready_a["type"], "session.ready");
    assert_eq!(ready_a["tenant_id"], "tenant-a");

    ws_a.send(Message::Text(
        r#"{"protocol_version":"v1","type":"events.subscribe","topic_pattern":"calls.*","request_id":"r1"}"#.into(),
    ))
    .await
    .expect("sub a");
    let sub_a: Value = serde_json::from_str(
        &ws_a
            .next()
            .await
            .expect("sub a")
            .expect("ok")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(sub_a["type"], "events.subscribed");

    // Tenant B subscribes to same pattern
    let tok_b = mint_token(
        secret,
        "tenant-b",
        "user-b",
        &["events:subscribe:wildcard"],
        "jti-ev-b1",
    );
    let (mut ws_b, _) = tokio_tungstenite::client_async(
        ws_request(addr, "/ws/events/v1", Some(&tok_b)),
        TcpStream::connect(addr).await.expect("tcp b"),
    )
    .await
    .expect("ws b upgrade");
    let _ = ws_b.next().await; // session.ready
    ws_b.send(Message::Text(
        r#"{"protocol_version":"v1","type":"events.subscribe","topic_pattern":"calls.*"}"#.into(),
    ))
    .await
    .expect("sub b");
    let _ = ws_b.next().await; // events.subscribed

    // Publish event for tenant-a -> ONLY ws_a receives it; ws_b receives NOTHING
    let _ = broker.publish("tenant-a", "calls.started", json!({"call_id": "c-100"}));
    let deliv_a: Value = serde_json::from_str(
        &ws_a
            .next()
            .await
            .expect("deliv a")
            .expect("ok")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(deliv_a["type"], "events.delivery");
    assert_eq!(deliv_a["event"]["call_id"], "c-100");
    assert!(
        tokio::time::timeout(Duration::from_millis(80), ws_b.next())
            .await
            .is_err(),
        "tenant-b must NOT receive tenant-a events"
    );

    // Forged tenant_id on ws_b -> server closes with 1008
    ws_b.send(Message::Text(
        r#"{"protocol_version":"v1","type":"session.ping","tenant_id":"tenant-a"}"#.into(),
    ))
    .await
    .expect("spoof b");
    let close_b = ws_b.next().await.expect("close b").expect("frame");
    assert!(matches!(
        close_b,
        Message::Close(Some(ref cf)) if cf.code == CloseCode::Policy
    ));

    // Close ws_a and verify graceful Clean shutdown with 0 leases & 0 queued bytes
    let _ = ws_a.close(None).await;
    drop(ws_a);
    drop(ws_b);
    shutdown.trigger();
    let outcome = srv_task.await.expect("join").expect("serve ok");
    assert!(
        matches!(outcome, ShutdownOutcome::Clean { ref report, .. } if report.active_leases_remaining == 0),
        "expected Clean shutdown, got {outcome:?}"
    );
    assert_eq!(events_ingress.global_budget().used_bytes(), 0);
    assert_eq!(events_ingress.broker().active_tenant_channels(), 0);
}

#[test]
fn wp13_events_broker_evicts_unique_tenant_channels_on_drop() {
    let broker = InMemoryEventsBroker::default();
    for i in 0..200 {
        let tid = format!("ephemeral-tenant-{i}");
        let sub = broker.subscribe_tenant(&tid);
        assert_eq!(broker.active_tenant_channels(), 1);
        drop(sub);
        assert_eq!(broker.active_tenant_channels(), 0);
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_synthetic_media_ws_enforces_pcm16le_exclusivity_turn_fencing_and_clean_drain() {
    let secret = b"live-media-ws-test-signing-key-32bytes!!";
    let cfg = CoreConfig::new(
        "live-media",
        16,
        8,
        IngressMode::Disabled,
        EventsIngressMode::Disabled,
    )
    .expect("cfg");
    let coordinator = Arc::new(InstanceDrainCoordinator::from_config(
        &cfg,
        DrainPolicy::from_seconds(0.2, 1.0).expect("dp"),
        LifecyclePolicy::from_seconds(1.0, 0.5).expect("lp"),
    ));
    let verifier = Arc::new(
        SyntheticTokenVerifier::new(
            secret,
            Some(Arc::new(ReplayCache::with_default_capacity())),
            Arc::new(SystemClock),
        )
        .expect("verifier"),
    );
    let active_calls = Arc::new(ActiveCallRegistry::with_default_capacity());
    let media_ingress = Arc::new(SyntheticMediaWebSocketIngress::new(
        verifier,
        Arc::clone(&active_calls),
    ));
    let state = Arc::new(
        GatewayHttpState::new(cfg, Arc::clone(&coordinator))
            .with_media_ws_ingress(Arc::clone(&media_ingress)),
    );

    let server = LoopbackHttpServer::bind(
        LoopbackBindTarget::parse_allow_ephemeral("127.0.0.1", 0).expect("target"),
        state,
    )
    .await
    .expect("bind");
    let addr = server.local_addr();
    let shutdown = ShutdownHandle::new();
    let srv_shut = shutdown.clone();
    let srv_task = tokio::spawn(async move { server.serve_until_shutdown(srv_shut).await });
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 1. Connect valid media session for (tenant-m, call-1)
    let tok1 = mint_token(secret, "tenant-m", "call-1", &["voice.stream"], "jti-m1");
    let (mut ws1, _) = tokio_tungstenite::client_async(
        ws_request(addr, "/ws/synthetic-media/v1", Some(&tok1)),
        TcpStream::connect(addr).await.expect("tcp1"),
    )
    .await
    .expect("ws1 upgrade");

    let ready1: Value = serde_json::from_str(
        &ws1.next()
            .await
            .expect("ready1")
            .expect("ok")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(ready1["event"], "session.ready");
    assert_eq!(ready1["call_id"], "call-1");

    // 2. Duplicate active call (same tenant-m, call-1) -> HTTP 409 rejected!
    let tok_dup = mint_token(secret, "tenant-m", "call-1", &["voice.stream"], "jti-m-dup");
    assert!(
        tokio_tungstenite::client_async(
            ws_request(addr, "/ws/synthetic-media/v1", Some(&tok_dup)),
            TcpStream::connect(addr).await.expect("tcp dup"),
        )
        .await
        .is_err(),
        "duplicate active call must be rejected"
    );

    // 3. call.start -> call.started, send exact 640-byte PCM16LE frame -> echoed binary frame
    ws1.send(Message::Text(
        r#"{"event":"call.start","call_id":"call-1"}"#.into(),
    ))
    .await
    .expect("start");
    let started: Value = serde_json::from_str(
        &ws1.next()
            .await
            .expect("started")
            .expect("ok")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(started["event"], "call.started");

    let pcm = vec![0x2A_u8; PCM16LE_FRAME_BYTES];
    ws1.send(Message::Binary(pcm.clone().into()))
        .await
        .expect("send pcm");
    let echoed = ws1.next().await.expect("echo").expect("ok");
    assert_eq!(echoed, Message::Binary(pcm.into()));

    // 4. call.interrupt turn 1 -> turn 2, then stale turn 1 -> false cancellation flags
    ws1.send(Message::Text(
        r#"{"event":"call.interrupt","call_id":"call-1","turn_id":1,"request_id":"req1"}"#.into(),
    ))
    .await
    .expect("int1");
    let int1: Value = serde_json::from_str(
        &ws1.next()
            .await
            .expect("int1")
            .expect("ok")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(int1["new_turn_id"], 2);
    assert_eq!(int1["future_generation_cancelled"], true);

    ws1.send(Message::Text(
        r#"{"event":"call.interrupt","call_id":"call-1","turn_id":1}"#.into(),
    ))
    .await
    .expect("int stale");
    let int_stale: Value = serde_json::from_str(
        &ws1.next()
            .await
            .expect("stale")
            .expect("ok")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(int_stale["new_turn_id"], 2);
    assert_eq!(int_stale["future_generation_cancelled"], false);
    assert_eq!(int_stale["transport_pending_cancelled"], false);

    // 5. call.end -> call.ended + Close 1000
    ws1.send(Message::Text(
        r#"{"event":"call.end","call_id":"call-1"}"#.into(),
    ))
    .await
    .expect("end");
    let ended: Value = serde_json::from_str(
        &ws1.next()
            .await
            .expect("ended")
            .expect("ok")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(ended["event"], "call.ended");
    drop(ws1);

    // 6. Wrong binary frame size (320 bytes) on fresh call -> Close 1003
    let tok2 = mint_token(secret, "tenant-m", "call-2", &["voice.stream"], "jti-m2");
    let (mut ws2, _) = tokio_tungstenite::client_async(
        ws_request(addr, "/ws/synthetic-media/v1", Some(&tok2)),
        TcpStream::connect(addr).await.expect("tcp2"),
    )
    .await
    .expect("ws2 upgrade");
    let _ = ws2.next().await; // session.ready
    ws2.send(Message::Text(
        r#"{"event":"call.start","call_id":"call-2"}"#.into(),
    ))
    .await
    .expect("start2");
    let _ = ws2.next().await; // call.started
    ws2.send(Message::Binary(vec![0_u8; 320].into()))
        .await
        .expect("bad pcm");
    let close2 = ws2.next().await.expect("close2").expect("ok");
    assert!(matches!(
        close2,
        Message::Close(Some(ref cf)) if cf.code == CloseCode::Unsupported
    ));
    drop(ws2);

    // 7. Clean server drain -> 0 leases, 0 active calls
    shutdown.trigger();
    let outcome = srv_task.await.expect("join").expect("serve ok");
    assert!(
        matches!(outcome, ShutdownOutcome::Clean { ref report, .. } if report.active_leases_remaining == 0),
        "expected Clean shutdown, got {outcome:?}"
    );
    assert_eq!(active_calls.len().unwrap_or(1), 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_events_ws_enforces_mandatory_recipient_isolation_and_colon_scopes() {
    use kaiwen_core::identity::{PrincipalId, TenantId, VerifiedPrincipalContext};
    use kaiwen_events::broker::EventTopicAuthorizerPort;
    use kaiwen_events::error::EventsError;
    use kaiwen_events::notifications::derive_recipient_topic;
    use kaiwen_transport::events_protocol::{EventsSessionStateMachine, GlobalEventsQueueBudget};

    struct AllowAllHostAuthorizer;
    impl EventTopicAuthorizerPort for AllowAllHostAuthorizer {
        fn authorize_subscribe(
            &self,
            _context: &VerifiedPrincipalContext,
            _topic_pattern: &str,
        ) -> Result<(), EventsError> {
            Ok(())
        }
    }

    let secret = b"live-events-notif-isolation-key-32bytes!";
    let cfg = CoreConfig::new(
        "live-events-authz",
        16,
        8,
        IngressMode::Disabled,
        EventsIngressMode::Disabled,
    )
    .expect("cfg");
    let coordinator = Arc::new(InstanceDrainCoordinator::from_config(
        &cfg,
        DrainPolicy::from_seconds(0.2, 1.0).expect("dp"),
        LifecyclePolicy::from_seconds(1.0, 0.5).expect("lp"),
    ));
    let verifier = Arc::new(
        SyntheticTokenVerifier::new(
            secret,
            Some(Arc::new(ReplayCache::with_default_capacity())),
            Arc::new(SystemClock),
        )
        .expect("verifier"),
    );
    let broker = InMemoryEventsBroker::default();
    let events_ingress = Arc::new(EventsWebSocketIngress::with_topic_authorizer(
        verifier,
        broker.clone(),
        Some(Arc::new(AllowAllHostAuthorizer)),
    ));
    let state = Arc::new(
        GatewayHttpState::new(cfg, Arc::clone(&coordinator))
            .with_events_ws_ingress(Arc::clone(&events_ingress)),
    );

    let server = LoopbackHttpServer::bind(
        LoopbackBindTarget::parse_allow_ephemeral("127.0.0.1", 0).expect("target"),
        state,
    )
    .await
    .expect("bind");
    let addr = server.local_addr();
    let shutdown = ShutdownHandle::new();
    let srv_shut = shutdown.clone();
    let srv_task = tokio::spawn(async move { server.serve_until_shutdown(srv_shut).await });
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 1. Legacy dot-delimited "events.subscribe" MUST be rejected at upgrade (HTTP 403)
    let dot_tok = mint_token(
        secret,
        "tenant-a",
        "user-1",
        &["events.subscribe"],
        "jti-dot",
    );
    assert!(tokio_tungstenite::client_async(
        ws_request(addr, "/ws/events/v1", Some(&dot_tok)),
        TcpStream::connect(addr).await.expect("tcp"),
    )
    .await
    .is_err());

    let tenant_a = TenantId::new("tenant-a").expect("ta");
    let self_topic = derive_recipient_topic(&tenant_a, &PrincipalId::new("user-1").expect("u1"));
    let other_topic = derive_recipient_topic(&tenant_a, &PrincipalId::new("user-2").expect("u2"));

    // 2. Principal with events:subscribe + permissive host authorizer
    let u1_tok = mint_token(
        secret,
        "tenant-a",
        "user-1",
        &["events:subscribe"],
        "jti-u1-exact",
    );
    let (mut ws1, _) = tokio_tungstenite::client_async(
        ws_request(addr, "/ws/events/v1", Some(&u1_tok)),
        TcpStream::connect(addr).await.expect("tcp1"),
    )
    .await
    .expect("ws1");
    let _ = ws1.next().await; // session.ready

    // Exact non-protected topic allowed
    ws1.send(Message::Text(
        r#"{"protocol_version":"v1","type":"events.subscribe","topic_pattern":"calls.started"}"#
            .into(),
    ))
    .await
    .expect("send");
    let r: Value = serde_json::from_str(
        &ws1.next()
            .await
            .expect("r")
            .expect("ok")
            .into_text()
            .expect("t"),
    )
    .expect("j");
    assert_eq!(r["type"], "events.subscribed");

    // Wildcard denied without wildcard scope
    ws1.send(Message::Text(
        r#"{"protocol_version":"v1","type":"events.subscribe","topic_pattern":"calls.*"}"#.into(),
    ))
    .await
    .expect("send");
    let r: Value = serde_json::from_str(
        &ws1.next()
            .await
            .expect("r")
            .expect("ok")
            .into_text()
            .expect("t"),
    )
    .expect("j");
    assert_eq!(r["type"], "events.error");
    assert_eq!(r["code"], "FORBIDDEN_SUBSCRIPTION");

    // Self notification topic allowed
    ws1.send(Message::Text(
        format!(r#"{{"protocol_version":"v1","type":"events.subscribe","topic_pattern":"{self_topic}"}}"#).into(),
    ))
    .await
    .expect("send");
    let r: Value = serde_json::from_str(
        &ws1.next()
            .await
            .expect("r")
            .expect("ok")
            .into_text()
            .expect("t"),
    )
    .expect("j");
    assert_eq!(r["type"], "events.subscribed");

    // Cross-recipient & wildcard notification topics DENIED despite permissive host authorizer
    for forbidden in [other_topic.as_str(), "notifications.r.*", "notifications.*"] {
        ws1.send(Message::Text(
            format!(r#"{{"protocol_version":"v1","type":"events.subscribe","topic_pattern":"{forbidden}"}}"#).into(),
        ))
        .await
        .expect("send");
        let r: Value = serde_json::from_str(
            &ws1.next()
                .await
                .expect("r")
                .expect("ok")
                .into_text()
                .expect("t"),
        )
        .expect("j");
        assert_eq!(r["type"], "events.error", "expected denial for {forbidden}");
    }
    let _ = ws1.close(None).await;
    drop(ws1);

    // 3. Even with events:subscribe:wildcard, cross-recipient notifications MUST stay denied
    let wc_tok = mint_token(
        secret,
        "tenant-a",
        "user-1",
        &["events:subscribe:wildcard"],
        "jti-u1-wc",
    );
    let (mut ws2, _) = tokio_tungstenite::client_async(
        ws_request(addr, "/ws/events/v1", Some(&wc_tok)),
        TcpStream::connect(addr).await.expect("tcp2"),
    )
    .await
    .expect("ws2");
    let _ = ws2.next().await; // session.ready
    ws2.send(Message::Text(
        format!(r#"{{"protocol_version":"v1","type":"events.subscribe","topic_pattern":"{other_topic}"}}"#).into(),
    ))
    .await
    .expect("send");
    let r: Value = serde_json::from_str(
        &ws2.next()
            .await
            .expect("r")
            .expect("ok")
            .into_text()
            .expect("t"),
    )
    .expect("j");
    assert_eq!(r["type"], "events.error");
    assert_eq!(r["code"], "FORBIDDEN_SUBSCRIPTION");
    ws2.send(Message::Text(
        r#"{"protocol_version":"v1","type":"events.subscribe","topic_pattern":"notifications.r.*"}"#.into(),
    ))
    .await
    .expect("send");
    let r: Value = serde_json::from_str(
        &ws2.next()
            .await
            .expect("r")
            .expect("ok")
            .into_text()
            .expect("t"),
    )
    .expect("j");
    assert_eq!(r["type"], "events.error");
    assert_eq!(r["code"], "FORBIDDEN_SUBSCRIPTION");
    let _ = ws2.close(None).await;
    drop(ws2);

    // 4. Tenant notification admin scope MAY subscribe to notifications.r.*
    let adm_tok = mint_token(
        secret,
        "tenant-a",
        "notifier-svc",
        &["notifications:subscribe:tenant"],
        "jti-adm",
    );
    let (mut ws3, _) = tokio_tungstenite::client_async(
        ws_request(addr, "/ws/events/v1", Some(&adm_tok)),
        TcpStream::connect(addr).await.expect("tcp3"),
    )
    .await
    .expect("ws3");
    let _ = ws3.next().await; // session.ready
    ws3.send(Message::Text(
        r#"{"protocol_version":"v1","type":"events.subscribe","topic_pattern":"notifications.r.*"}"#.into(),
    ))
    .await
    .expect("send");
    let r: Value = serde_json::from_str(
        &ws3.next()
            .await
            .expect("r")
            .expect("ok")
            .into_text()
            .expect("t"),
    )
    .expect("j");
    assert_eq!(r["type"], "events.subscribed");
    let _ = ws3.close(None).await;
    drop(ws3);

    // 5. WP-17 global byte-budget exhaustion drops incoming delivery (non-fatal) instead of closing
    let tiny_budget = Arc::new(GlobalEventsQueueBudget::new(10));
    let mut sm = EventsSessionStateMachine::new(
        "c-gb",
        "tenant-b",
        "u-b",
        vec!["events:subscribe:wildcard".to_owned()],
        1.0,
        tiny_budget,
    );
    let _ = sm.handle_client_frame(
        br#"{"protocol_version":"v1","type":"events.subscribe","topic_pattern":"calls.*"}"#,
        1.0,
        |_, _, _| true,
    );
    let res = sm.enqueue_delivery("tenant-b", "calls.started", &json!({"ok": true}));
    match res {
        Ok(Some(err_json)) => {
            let v: Value = serde_json::from_str(&err_json).expect("j");
            assert_eq!(v["code"], "BACKPRESSURE_DROPPED");
        }
        other => panic!("expected non-fatal BACKPRESSURE_DROPPED, got {other:?}"),
    }

    shutdown.trigger();
    let outcome = srv_task.await.expect("join").expect("serve ok");
    assert!(matches!(outcome, ShutdownOutcome::Clean { .. }));
    assert_eq!(events_ingress.broker().active_tenant_channels(), 0);
}

//! `GW2.2-C` real loopback TCP/WebSocket integration tests for the typed `/ws/synthetic/v1`
//! application control protocol, state transitions, identity spoofing rejection, strict JSON
//! parsing (duplicate keys, depth cap, non-finite numbers), and transport-ownership isolation.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, KeyInit, Mac};
use http::{header, Request};
use kaiwen_core::admission::AdmissionController;
use kaiwen_core::config::CoreConfig;
use kaiwen_core::draining::{DrainPolicy, InstanceDrainCoordinator};
use kaiwen_core::hooks::HookRegistry;
use kaiwen_core::lifecycle::LifecyclePolicy;
use kaiwen_transport::active_calls::ActiveCallRegistry;
use kaiwen_transport::auth::SyntheticPreUpgradeAuthenticator;
use kaiwen_transport::bind::LoopbackBindTarget;
use kaiwen_transport::handshake::HandshakePolicy;
use kaiwen_transport::http::GatewayHttpState;
use kaiwen_transport::limits::TransportResourceLimits;
use kaiwen_transport::replay::ReplayCache;
use kaiwen_transport::server::{
    AcceptErrorPolicy, LoopbackHttpServer, ShutdownHandle, ShutdownOutcome,
};
use kaiwen_transport::tokens::{Clock, SyntheticTokenVerifier};
use kaiwen_transport::ws::{SyntheticWebSocketIngress, WebSocketSessionLimits};
use serde_json::Value;
use sha2::Sha256;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{client_async, WebSocketStream};

type HmacSha256 = Hmac<Sha256>;

const PROTO_SECRET: &[u8] = b"gw22c-synthetic-protocol-test-secret-0123456";
const FIXED_NOW: f64 = 1_700_000_050.0;

struct FixedClock;
impl Clock for FixedClock {
    fn now_unix_seconds(&self) -> f64 {
        FIXED_NOW
    }
}

fn sign_token(tenant: &str, call: &str, jti: &str) -> String {
    let payload = format!(
        r#"{{"pvd":"prov-c","tnt":"{tenant}","cll":"{call}","scp":["voice.stream","audio.rx"],"iat":1700000000,"exp":1700000300,"jti":"{jti}"}}"#
    );
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
    let mut mac = HmacSha256::new_from_slice(PROTO_SECRET).unwrap();
    mac.update(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{payload_b64}.{sig_b64}")
}

struct ProtoServer {
    addr: SocketAddr,
    coord: Arc<InstanceDrainCoordinator>,
    ingress: Arc<SyntheticWebSocketIngress>,
    shutdown: ShutdownHandle,
    join: tokio::task::JoinHandle<Result<ShutdownOutcome, kaiwen_transport::error::TransportError>>,
}

async fn spawn_proto_server(ws_limits: WebSocketSessionLimits) -> ProtoServer {
    let ctrl = AdmissionController::with_limits(8, 4).unwrap();
    let coord = Arc::new(
        InstanceDrainCoordinator::with_controller(
            ctrl,
            DrainPolicy::from_seconds(0.15, 2.0).unwrap(),
            LifecyclePolicy::default(),
        )
        .unwrap(),
    );
    let limits = TransportResourceLimits::default();
    let policy = HandshakePolicy {
        synthetic_ingress_enabled: true,
        enforce_call_exclusivity: true,
        enforce_replay_protection: true,
        limits,
    };
    let replay = Arc::new(ReplayCache::new(limits.max_replay_cache_entries).unwrap());
    let verifier = Arc::new(
        SyntheticTokenVerifier::new(PROTO_SECRET.to_vec(), Some(replay), Arc::new(FixedClock))
            .unwrap(),
    );
    let hooks = Arc::new(HookRegistry::new());
    let auth = Arc::new(
        SyntheticPreUpgradeAuthenticator::new(policy, verifier, Arc::clone(&hooks)).unwrap(),
    );
    let active_calls =
        Arc::new(ActiveCallRegistry::new(limits.max_active_call_reservations).unwrap());
    let ingress = Arc::new(
        SyntheticWebSocketIngress::new(policy, auth, active_calls, hooks, ws_limits).unwrap(),
    );
    let state = Arc::new(GatewayHttpState::with_synthetic_ws_ingress(
        CoreConfig::default(),
        Arc::clone(&coord),
        Arc::clone(&ingress),
    ));
    let server = LoopbackHttpServer::bind(LoopbackBindTarget::ephemeral_ipv4(), state)
        .await
        .unwrap();
    let addr = server.local_addr();
    let shutdown = ShutdownHandle::new();
    let sh = shutdown.clone();
    let join = tokio::spawn(async move {
        server
            .serve_with_policies(
                sh,
                Duration::from_millis(500),
                Duration::from_millis(500),
                AcceptErrorPolicy::default(),
            )
            .await
    });
    ProtoServer {
        addr,
        coord,
        ingress,
        shutdown,
        join,
    }
}

async fn connect_and_read_ready(
    addr: SocketAddr,
    tenant: &str,
    call: &str,
    jti: &str,
) -> (WebSocketStream<TcpStream>, Value) {
    let tok = sign_token(tenant, call, jti);
    let stream = TcpStream::connect(addr).await.unwrap();
    let req = Request::builder()
        .method("GET")
        .uri(format!("ws://{addr}/ws/synthetic/v1"))
        .header(header::HOST, addr.to_string())
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
        .body(())
        .unwrap();
    let (mut ws, _resp) = client_async(req, stream).await.unwrap();
    let first = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("ready timeout")
        .expect("ready frame")
        .expect("ready ok");
    let Message::Text(text) = first else {
        panic!("expected Text(session.ready), got {first:?}");
    };
    let json: Value = serde_json::from_str(&text).unwrap();
    (ws, json)
}

async fn recv_json(ws: &mut WebSocketStream<TcpStream>) -> Value {
    let frame = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("recv timeout")
        .expect("frame")
        .expect("ok");
    let Message::Text(text) = frame else {
        panic!("expected Text frame, got {frame:?}");
    };
    serde_json::from_str(&text).unwrap()
}

async fn recv_close(ws: &mut WebSocketStream<TcpStream>) -> (CloseCode, String) {
    let frame = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("close timeout")
        .expect("close frame")
        .expect("ok");
    match frame {
        Message::Close(Some(cf)) => (cf.code, cf.reason.to_string()),
        other => panic!("expected Close frame, got {other:?}"),
    }
}

async fn wait_zero(srv: &ProtoServer) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let leases = srv.coord.admission_snapshot().unwrap().active_connections;
        let calls = srv.ingress.active_calls().len().unwrap();
        let tasks = srv.ingress.active_ws_tasks();
        if leases == 0 && calls == 0 && tasks == 0 {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22c_session_ready_ping_pong_call_lifecycle_idempotent_end_and_session_end() {
    let srv = spawn_proto_server(WebSocketSessionLimits::default()).await;
    let (mut ws, ready) = connect_and_read_ready(srv.addr, "tenant-1", "call-1", "jti-c-1").await;

    // 1. Exact `session.ready` parity (sorted `allowed_scopes`, host-assigned `connection_id`).
    assert_eq!(ready["event"], "session.ready");
    assert_eq!(ready["protocol_version"], "v1");
    assert!(ready["connection_id"]
        .as_str()
        .unwrap()
        .starts_with("conn_syn_"));
    assert_eq!(ready["tenant_id"], "tenant-1");
    assert_eq!(ready["call_id"], "call-1");
    assert_eq!(
        ready["allowed_scopes"],
        serde_json::json!(["audio.rx", "voice.stream"])
    );

    // 2. Application `session.ping`/`session.pong` (with & without `seq`, extra field ignored),
    //    distinct from RFC 6455 Ping/Pong control frames.
    ws.send(Message::Text(
        r#"{"event":"session.ping","seq":42,"data":"extra-ignored"}"#.into(),
    ))
    .await
    .unwrap();
    let pong1 = recv_json(&mut ws).await;
    assert_eq!(pong1, serde_json::json!({"event":"session.pong","seq":42}));

    ws.send(Message::Text(r#"{"event":"session.ping"}"#.into()))
        .await
        .unwrap();
    let pong2 = recv_json(&mut ws).await;
    assert_eq!(pong2, serde_json::json!({"event":"session.pong"}));

    ws.send(Message::Ping(b"rfc6455-ctrl".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Pong(b"rfc6455-ctrl".to_vec().into())
    );

    // 3. `call.start` -> `call.started`.
    ws.send(Message::Text(
        r#"{"event":"call.start","stream_id":"strm-1","metadata":{"lang":"en","rate":16000,"hd":true,"gain":1.25}}"#.into(),
    ))
    .await
    .unwrap();
    let started = recv_json(&mut ws).await;
    assert_eq!(
        started,
        serde_json::json!({
            "event":"call.started",
            "call_id":"call-1",
            "state":"connected",
            "stream_id":"strm-1"
        })
    );

    // 4. `call.end` -> `call.ended` (no `idempotent` key); physical lease & active-call MUST
    //    NOT be released prematurely while the WebSocket session stays open!
    ws.send(Message::Text(
        r#"{"event":"call.end","reason":"user_hangup","code":16}"#.into(),
    ))
    .await
    .unwrap();
    let ended1 = recv_json(&mut ws).await;
    assert_eq!(
        ended1,
        serde_json::json!({
            "event":"call.ended",
            "call_id":"call-1",
            "state":"disconnected",
            "reason":"user_hangup",
            "code":16
        })
    );
    assert_eq!(
        srv.coord.admission_snapshot().unwrap().active_connections,
        1
    );
    assert_eq!(srv.ingress.active_calls().len().unwrap(), 1);

    // 5. Duplicate `call.end` -> idempotent `call.ended` preserving initial `reason` & `code`.
    ws.send(Message::Text(
        r#"{"event":"call.end","reason":"different_reason","code":99}"#.into(),
    ))
    .await
    .unwrap();
    let ended2 = recv_json(&mut ws).await;
    assert_eq!(
        ended2,
        serde_json::json!({
            "event":"call.ended",
            "call_id":"call-1",
            "state":"disconnected",
            "reason":"user_hangup",
            "idempotent":true,
            "code":16
        })
    );

    // 6. `session.end` -> Close 1000 ("Session ended by client"), no JSON response, clean release.
    ws.send(Message::Text(r#"{"event":"session.end"}"#.into()))
        .await
        .unwrap();
    let (code, reason) = recv_close(&mut ws).await;
    assert_eq!(code, CloseCode::Normal);
    assert_eq!(reason, "Session ended by client");
    drop(ws);

    wait_zero(&srv).await;
    srv.shutdown.trigger();
    assert!(matches!(
        srv.join.await.unwrap().unwrap(),
        ShutdownOutcome::Clean { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22c_invalid_call_transitions_close_with_1008() {
    let srv = spawn_proto_server(WebSocketSessionLimits::default()).await;

    // 1. `call.end` from `Idle` -> Close 1008.
    let (mut ws1, _) = connect_and_read_ready(srv.addr, "t1", "c-tr-1", "jti-tr-1").await;
    ws1.send(Message::Text(r#"{"event":"call.end"}"#.into()))
        .await
        .unwrap();
    let (c1, _) = recv_close(&mut ws1).await;
    assert_eq!(c1, CloseCode::Policy);
    drop(ws1);

    // 2. Duplicate `call.start` from `Connected` -> Close 1008.
    let (mut ws2, _) = connect_and_read_ready(srv.addr, "t1", "c-tr-2", "jti-tr-2").await;
    ws2.send(Message::Text(r#"{"event":"call.start"}"#.into()))
        .await
        .unwrap();
    assert_eq!(recv_json(&mut ws2).await["event"], "call.started");
    ws2.send(Message::Text(r#"{"event":"call.start"}"#.into()))
        .await
        .unwrap();
    let (c2, _) = recv_close(&mut ws2).await;
    assert_eq!(c2, CloseCode::Policy);
    drop(ws2);

    // 3. `call.start` after `call.end` (`Disconnected`) -> Close 1008.
    let (mut ws3, _) = connect_and_read_ready(srv.addr, "t1", "c-tr-3", "jti-tr-3").await;
    ws3.send(Message::Text(r#"{"event":"call.start"}"#.into()))
        .await
        .unwrap();
    assert_eq!(recv_json(&mut ws3).await["event"], "call.started");
    ws3.send(Message::Text(r#"{"event":"call.end"}"#.into()))
        .await
        .unwrap();
    assert_eq!(recv_json(&mut ws3).await["event"], "call.ended");
    ws3.send(Message::Text(r#"{"event":"call.start"}"#.into()))
        .await
        .unwrap();
    let (c3, _) = recv_close(&mut ws3).await;
    assert_eq!(c3, CloseCode::Policy);
    drop(ws3);

    wait_zero(&srv).await;
    srv.shutdown.trigger();
    assert!(matches!(
        srv.join.await.unwrap().unwrap(),
        ShutdownOutcome::Clean { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22c_malformed_duplicate_keys_deep_nesting_unsupported_and_oversized() {
    let srv = spawn_proto_server(WebSocketSessionLimits::default()).await;

    let deep_nested = format!(
        "{{\"event\":\"session.ping\",\"x\":{}0{}}}",
        "[".repeat(20),
        "]".repeat(20)
    );
    let cases: [(&str, CloseCode); 11] = [
        ("{not valid json", CloseCode::Invalid),
        (r#"{"event":"session.ping","seq":NaN}"#, CloseCode::Invalid),
        (r#"{"event":"session.ping","x":1e999}"#, CloseCode::Invalid),
        (
            r#"{"event":"call.start","call_id":"c-m-3","call_id":"spoof"}"#,
            CloseCode::Invalid,
        ),
        (&deep_nested, CloseCode::Invalid),
        (r#"{"event":"call.transfer"}"#, CloseCode::Policy),
        (r#"{"event":"session.ping","seq":true}"#, CloseCode::Invalid),
        (r#"{"event":"session.ping","seq":1.5}"#, CloseCode::Invalid),
        (
            r#"{"event":"call.start","metadata":{"nested":{"a":1}}}"#,
            CloseCode::Invalid,
        ),
        (
            r#"{"event":"call.start","metadata":{"nil":null}}"#,
            CloseCode::Invalid,
        ),
        (r#"{"event":"call.end","code":70000}"#, CloseCode::Invalid),
    ];

    for (idx, (payload, expected_code)) in cases.iter().enumerate() {
        let (mut ws, _) = connect_and_read_ready(
            srv.addr,
            "t-mal",
            &format!("c-m-{idx}"),
            &format!("jti-m-{idx}"),
        )
        .await;
        ws.send(Message::Text((*payload).into())).await.unwrap();
        let (code, reason) = recv_close(&mut ws).await;
        assert_eq!(code, *expected_code, "payload={payload}");
        assert!(reason.len() <= 123);
        if *expected_code == CloseCode::Policy {
            assert_eq!(reason, "Unsupported event type");
        }
        drop(ws);
    }

    // Oversized text frame (> 64 KiB) -> Close 1009 Size.
    let (mut ws_big, _) =
        connect_and_read_ready(srv.addr, "t-mal", "c-m-oversized", "jti-m-oversized").await;
    let oversized_payload = format!(
        "{{\"event\":\"session.ping\",\"data\":\"{}\"}}",
        "a".repeat(70_000)
    );
    ws_big
        .send(Message::Text(oversized_payload.into()))
        .await
        .unwrap();
    let big_res = tokio::time::timeout(Duration::from_secs(2), ws_big.next())
        .await
        .expect("oversized response timeout");
    assert!(
        matches!(big_res, Some(Ok(Message::Close(Some(ref cf)))) if cf.code == CloseCode::Size)
            || matches!(big_res, Some(Err(_)) | None),
        "oversized text frame must close with 1009 or drop, got {big_res:?}"
    );
    drop(ws_big);

    wait_zero(&srv).await;
    srv.shutdown.trigger();
    assert!(matches!(
        srv.join.await.unwrap().unwrap(),
        ShutdownOutcome::Clean { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22c_identity_spoofing_rejected_and_matching_claims_accepted() {
    let srv = spawn_proto_server(WebSocketSessionLimits::default()).await;

    // 1. Matching `call_id`, `tenant_id`, `provider_id` accepted (Python parity).
    let (mut ws_ok, _) = connect_and_read_ready(srv.addr, "t-id", "c-id-ok", "jti-id-ok").await;
    ws_ok
        .send(Message::Text(
            r#"{"event":"call.start","tenant_id":"t-id","call_id":"c-id-ok","provider_id":"prov-c"}"#
                .into(),
        ))
        .await
        .unwrap();
    let started = recv_json(&mut ws_ok).await;
    assert_eq!(started["event"], "call.started");
    assert_eq!(started["call_id"], "c-id-ok");
    ws_ok
        .send(Message::Text(r#"{"event":"session.end"}"#.into()))
        .await
        .unwrap();
    let _ = recv_close(&mut ws_ok).await;
    drop(ws_ok);

    // 2. Spoofed tenant, call, provider, connection_id, or any `allowed_scopes` -> Close 1007.
    let spoofs = [
        r#"{"event":"call.start","tenant_id":"other-tenant"}"#,
        r#"{"event":"call.start","call_id":"other-call"}"#,
        r#"{"event":"call.start","provider_id":"other-prov"}"#,
        r#"{"event":"session.ping","connection_id":"conn_syn_forged"}"#,
        r#"{"event":"call.start","allowed_scopes":["voice.stream"]}"#,
    ];
    for (idx, payload) in spoofs.iter().enumerate() {
        let (mut ws, _) = connect_and_read_ready(
            srv.addr,
            "t-id",
            &format!("c-sp-{idx}"),
            &format!("jti-sp-{idx}"),
        )
        .await;
        ws.send(Message::Text((*payload).into())).await.unwrap();
        let (code, _) = recv_close(&mut ws).await;
        assert_eq!(code, CloseCode::Invalid, "spoof={payload}");
        drop(ws);
    }

    wait_zero(&srv).await;
    srv.shutdown.trigger();
    assert!(matches!(
        srv.join.await.unwrap().unwrap(),
        ShutdownOutcome::Clean { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22c_abrupt_disconnect_and_concurrent_drain_during_active_synthetic_calls() {
    let srv = spawn_proto_server(WebSocketSessionLimits::default()).await;

    // 1. Abrupt TCP disconnect during an active synthetic call releases everything cleanly.
    let (mut ws_drop, _) = connect_and_read_ready(srv.addr, "t-d", "c-drop", "jti-drop").await;
    ws_drop
        .send(Message::Text(r#"{"event":"call.start"}"#.into()))
        .await
        .unwrap();
    assert_eq!(recv_json(&mut ws_drop).await["event"], "call.started");
    drop(ws_drop);
    wait_zero(&srv).await;

    // 2. Concurrent drain with two active synthetic calls closes both cleanly with 1000.
    let (mut ws1, _) = connect_and_read_ready(srv.addr, "t-dr1", "c-dr1", "jti-dr1").await;
    let (mut ws2, _) = connect_and_read_ready(srv.addr, "t-dr2", "c-dr2", "jti-dr2").await;
    for ws in [&mut ws1, &mut ws2] {
        ws.send(Message::Text(r#"{"event":"call.start"}"#.into()))
            .await
            .unwrap();
        assert_eq!(recv_json(ws).await["event"], "call.started");
    }
    assert_eq!(
        srv.coord.admission_snapshot().unwrap().active_connections,
        2
    );
    assert_eq!(srv.ingress.active_calls().len().unwrap(), 2);

    srv.shutdown.trigger();
    for ws in [&mut ws1, &mut ws2] {
        let (code, reason) = recv_close(ws).await;
        assert_eq!(code, CloseCode::Normal);
        assert_eq!(reason, "Server shutting down");
    }
    drop(ws1);
    drop(ws2);

    let outcome = srv.join.await.unwrap().unwrap();
    match outcome {
        ShutdownOutcome::Clean { report, .. } => {
            assert_eq!(report.unresolved_connections, 0);
            assert_eq!(report.active_leases_remaining, 0);
            assert!(report.initial_connections >= 2);
        }
        other => panic!("expected ShutdownOutcome::Clean, got {other:?}"),
    }
    assert_eq!(srv.ingress.active_calls().len().unwrap(), 0);
    assert_eq!(srv.ingress.active_ws_tasks(), 0);
}

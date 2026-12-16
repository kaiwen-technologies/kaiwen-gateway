//! `GW2.2-B` real loopback TCP/WebSocket integration, runtime resource-bound saturation,
//! transactional admission/rollback, `SocketDropTracker` unresolved invariant, graceful drain,
//! and real Linux OS-process `SIGTERM` verification suite.

use std::net::SocketAddr;
use std::sync::{Arc, Barrier};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, KeyInit, Mac};
use http::{header, Request, StatusCode};
use kaiwen_core::admission::AdmissionController;
use kaiwen_core::config::CoreConfig;
use kaiwen_core::draining::{DrainPolicy, InstanceDrainCoordinator};
use kaiwen_core::hooks::{
    AuthorizedConnectionView, ConnectionHook, HookDecision, HookName, HookRegistry, PreConnectView,
};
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
use kaiwen_transport::ws::{SocketDropTracker, SyntheticWebSocketIngress, WebSocketSessionLimits};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{client_async, WebSocketStream};

type HmacSha256 = Hmac<Sha256>;

const TEST_SECRET: &[u8] = b"gw22b-live-websocket-test-secret-0123456789";
const FIXED_NOW: f64 = 1_700_000_050.0;

struct FixedClock;
impl Clock for FixedClock {
    fn now_unix_seconds(&self) -> f64 {
        FIXED_NOW
    }
}

fn sign_token(secret: &[u8], payload_json: &str) -> String {
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
    let mut mac = HmacSha256::new_from_slice(secret).expect("valid HMAC key");
    mac.update(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{payload_b64}.{sig_b64}")
}

fn valid_token(tenant: &str, call: &str, jti: &str) -> String {
    let json = format!(
        r#"{{"pvd":"prov-ws","tnt":"{tenant}","cll":"{call}","scp":["voice.stream"],"iat":1700000000,"exp":1700000300,"jti":"{jti}"}}"#
    );
    sign_token(TEST_SECRET, &json)
}

fn ws_request(addr: SocketAddr, path: &str, token: Option<&str>) -> Request<()> {
    let mut builder = Request::builder()
        .method("GET")
        .uri(format!("ws://{addr}{path}"))
        .header(header::HOST, addr.to_string())
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==");
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    builder.body(()).expect("valid ws request")
}

async fn connect_ws(
    addr: SocketAddr,
    path: &str,
    token: Option<&str>,
) -> Result<WebSocketStream<TcpStream>, WsError> {
    let stream = TcpStream::connect(addr).await.expect("tcp connect");
    let req = ws_request(addr, path, token);
    let (mut ws, _resp) = client_async(req, stream).await?;
    // GW2.2-C emits `session.ready` immediately after upgrade.
    let ready = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("session.ready before timeout")
        .expect("session.ready frame")?;
    match ready {
        Message::Text(txt) => assert!(
            txt.contains("\"event\":\"session.ready\""),
            "expected session.ready first frame, got {txt}"
        ),
        other => panic!("expected Text(session.ready), got {other:?}"),
    }
    Ok(ws)
}

async fn http_get_raw(addr: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    String::from_utf8_lossy(&buf).into_owned()
}

struct TestServer {
    addr: SocketAddr,
    coord: Arc<InstanceDrainCoordinator>,
    ingress: Arc<SyntheticWebSocketIngress>,
    shutdown: ShutdownHandle,
    join: tokio::task::JoinHandle<Result<ShutdownOutcome, kaiwen_transport::error::TransportError>>,
}

async fn spawn_live_server(
    max_global: usize,
    max_per_tenant: usize,
    limits: TransportResourceLimits,
    ws_limits: WebSocketSessionLimits,
    hooks: Arc<HookRegistry>,
) -> TestServer {
    let ctrl = AdmissionController::with_limits(max_global, max_per_tenant).unwrap();
    let coord = Arc::new(
        InstanceDrainCoordinator::with_controller(
            ctrl,
            DrainPolicy::from_seconds(0.15, 2.0).unwrap(),
            LifecyclePolicy::default(),
        )
        .unwrap(),
    );
    let policy = HandshakePolicy {
        synthetic_ingress_enabled: true,
        enforce_call_exclusivity: true,
        enforce_replay_protection: true,
        limits,
    };
    let replay = Arc::new(ReplayCache::new(limits.max_replay_cache_entries).unwrap());
    let verifier = Arc::new(
        SyntheticTokenVerifier::new(TEST_SECRET.to_vec(), Some(replay), Arc::new(FixedClock))
            .unwrap(),
    );
    let authenticator = Arc::new(
        SyntheticPreUpgradeAuthenticator::new(policy, verifier, Arc::clone(&hooks)).unwrap(),
    );
    let active_calls =
        Arc::new(ActiveCallRegistry::new(limits.max_active_call_reservations).unwrap());
    let ingress = Arc::new(
        SyntheticWebSocketIngress::new(policy, authenticator, active_calls, hooks, ws_limits)
            .unwrap(),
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
    TestServer {
        addr,
        coord,
        ingress,
        shutdown,
        join,
    }
}

async fn wait_until_zero_leases(
    coord: &InstanceDrainCoordinator,
    ingress: &SyntheticWebSocketIngress,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let active = coord.admission_snapshot().unwrap().active_connections;
        let calls = ingress.active_calls().len().unwrap();
        let tasks = ingress.active_ws_tasks();
        if active == 0 && calls == 0 && tasks == 0 {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "resources did not settle to zero: active={active}, calls={calls}, tasks={tasks}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22b_live_ws_authenticated_101_ping_pong_close_and_reconnect() {
    let srv = spawn_live_server(
        5,
        2,
        TransportResourceLimits::default(),
        WebSocketSessionLimits::default(),
        Arc::new(HookRegistry::new()),
    )
    .await;

    let ready = http_get_raw(srv.addr, "/ready").await;
    assert!(ready.starts_with("HTTP/1.1 200"));
    assert!(ready.contains("\"status\":\"ready\""));
    assert!(ready.contains("\"ingress_mode\":\"synthetic\""));

    // 1. Authenticated WebSocket 101 + RFC 6455 Ping -> Pong.
    let tok1 = valid_token("tenant-a", "call-1", "jti-live-1");
    let mut ws = connect_ws(srv.addr, "/ws/synthetic/v1", Some(&tok1))
        .await
        .expect("authenticated 101");

    ws.send(Message::Ping(b"gw22b-ping".to_vec().into()))
        .await
        .unwrap();
    let pong = ws.next().await.expect("pong frame").expect("ok frame");
    assert_eq!(pong, Message::Pong(b"gw22b-ping".to_vec().into()));

    assert_eq!(
        srv.coord.admission_snapshot().unwrap().active_connections,
        1
    );
    assert_eq!(srv.ingress.active_calls().len().unwrap(), 1);
    assert_eq!(srv.ingress.active_ws_tasks(), 1);
    assert_eq!(
        srv.ingress.available_pending_handshake_permits(),
        srv.ingress.policy().limits.max_pending_handshakes
    );

    // 2. Clean RFC 6455 Close releases Core lease, active call, WS task, and HTTP conn permit.
    ws.close(None).await.unwrap();
    while let Some(Ok(_)) = ws.next().await {}
    drop(ws);

    wait_until_zero_leases(&srv.coord, &srv.ingress).await;
    assert_eq!(
        srv.ingress.available_http_connection_permits(),
        srv.ingress.policy().limits.max_concurrent_http_connections
    );

    // 3. Reconnect same (tenant, call) with fresh single-use token succeeds!
    let tok2 = valid_token("tenant-a", "call-1", "jti-live-2");
    let mut ws2 = connect_ws(srv.addr, "/ws/synthetic/v1", Some(&tok2))
        .await
        .expect("reconnect 101");
    ws2.close(None).await.unwrap();
    drop(ws2);
    wait_until_zero_leases(&srv.coord, &srv.ingress).await;

    srv.shutdown.trigger();
    let outcome = srv.join.await.unwrap().unwrap();
    assert!(matches!(outcome, ShutdownOutcome::Clean { .. }));
    assert_eq!(outcome.exit_code(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22b_disabled_ingress_stays_fail_closed() {
    let disabled_coord = Arc::new(InstanceDrainCoordinator::from_config(
        &CoreConfig::default(),
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::default(),
    ));
    let disabled_state = Arc::new(GatewayHttpState::new(CoreConfig::default(), disabled_coord));
    let disabled_srv =
        LoopbackHttpServer::bind(LoopbackBindTarget::ephemeral_ipv4(), disabled_state)
            .await
            .unwrap();
    let d_addr = disabled_srv.local_addr();
    let d_sh = ShutdownHandle::new();
    let d_sh2 = d_sh.clone();
    let d_join = tokio::spawn(async move { disabled_srv.serve_until_shutdown(d_sh2).await });

    assert!(http_get_raw(d_addr, "/ready")
        .await
        .contains("\"ingress_disabled\""));
    let tok_dis = valid_token("t1", "c1", "jti-dis-1");
    let err = connect_ws(d_addr, "/ws/synthetic/v1", Some(&tok_dis))
        .await
        .expect_err("disabled ingress must reject");
    assert!(matches!(err, WsError::Http(r) if r.status() == StatusCode::FORBIDDEN));
    d_sh.trigger();
    assert!(matches!(
        d_join.await.unwrap().unwrap(),
        ShutdownOutcome::Clean { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22b_live_ws_rejects_deferred_malformed_forged_expired_replayed_and_scope() {
    let srv = spawn_live_server(
        5,
        2,
        TransportResourceLimits::default(),
        WebSocketSessionLimits::default(),
        Arc::new(HookRegistry::new()),
    )
    .await;

    // Deferred routes fail closed with 403.
    for path in ["/ws/events/v1", "/ws/synthetic-media/v1"] {
        let tok = valid_token("t1", "c-def", "jti-def-unused");
        let err = connect_ws(srv.addr, path, Some(&tok))
            .await
            .expect_err("deferred route must fail closed");
        assert!(matches!(err, WsError::Http(r) if r.status() == StatusCode::FORBIDDEN));
    }

    // Malformed handshake (bad Sec-WebSocket-Key) -> 400 and does NOT consume valid token!
    let reusable_tok = valid_token("t1", "c-mal", "jti-mal-1");
    let mut raw = TcpStream::connect(srv.addr).await.unwrap();
    let bad_req = format!(
        "GET /ws/synthetic/v1 HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: not-valid-16-bytes\r\nAuthorization: Bearer {reusable_tok}\r\n\r\n",
        srv.addr
    );
    raw.write_all(bad_req.as_bytes()).await.unwrap();
    let mut resp_buf = [0u8; 512];
    let n = raw.read(&mut resp_buf).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(resp_str.starts_with("HTTP/1.1 400"), "got {resp_str}");
    drop(raw);

    // Same token STILL works after malformed handshake, then replay fails with 403!
    let mut ws = connect_ws(srv.addr, "/ws/synthetic/v1", Some(&reusable_tok))
        .await
        .expect("token was not consumed by malformed handshake");
    let replay_err = connect_ws(srv.addr, "/ws/synthetic/v1", Some(&reusable_tok))
        .await
        .expect_err("replayed token must fail");
    assert!(matches!(replay_err, WsError::Http(r) if r.status() == StatusCode::FORBIDDEN));
    ws.close(None).await.unwrap();
    drop(ws);
    wait_until_zero_leases(&srv.coord, &srv.ingress).await;

    // Query credential carrier, forged signature, expired token, missing scope -> all 403.
    let q_tok = valid_token("t1", "c-q", "jti-q");
    let forged = sign_token(
        b"wrong-secret-01234567890123456789",
        r#"{"pvd":"p","tnt":"t1","cll":"c-f","scp":["voice.stream"],"iat":1700000000,"exp":1700000300,"jti":"j-f"}"#,
    );
    let expired = sign_token(
        TEST_SECRET,
        r#"{"pvd":"p","tnt":"t1","cll":"c-e","scp":["voice.stream"],"iat":1699999000,"exp":1700000000,"jti":"j-e"}"#,
    );
    let no_scope = sign_token(
        TEST_SECRET,
        r#"{"pvd":"p","tnt":"t1","cll":"c-s","scp":["events:read"],"iat":1700000000,"exp":1700000300,"jti":"j-s"}"#,
    );
    for (path, tok) in [
        (
            format!("/ws/synthetic/v1?token={q_tok}"),
            Some(q_tok.as_str()),
        ),
        ("/ws/synthetic/v1".to_owned(), Some(forged.as_str())),
        ("/ws/synthetic/v1".to_owned(), Some(expired.as_str())),
        ("/ws/synthetic/v1".to_owned(), Some(no_scope.as_str())),
    ] {
        let err = connect_ws(srv.addr, &path, tok)
            .await
            .expect_err("invalid credential must fail");
        assert!(matches!(err, WsError::Http(r) if r.status() == StatusCode::FORBIDDEN));
    }

    assert_eq!(
        srv.coord.admission_snapshot().unwrap().active_connections,
        0
    );
    assert_eq!(srv.ingress.active_calls().len().unwrap(), 0);
    srv.shutdown.trigger();
    let outcome = srv.join.await.unwrap().unwrap();
    assert!(
        matches!(outcome, ShutdownOutcome::Clean { .. }),
        "expected Clean, got {outcome:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22b_live_ws_active_call_exclusivity_cross_tenant_and_capacity_readiness() {
    // Global capacity = 2, per-tenant capacity = 1.
    let srv = spawn_live_server(
        2,
        1,
        TransportResourceLimits::default(),
        WebSocketSessionLimits::default(),
        Arc::new(HookRegistry::new()),
    )
    .await;

    let mut ws_a1 = connect_ws(
        srv.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("tenant-a", "call-shared", "jti-a1")),
    )
    .await
    .expect("tenant-a call-1");

    // Per-tenant exhaustion MUST NOT mark global /ready unavailable (available_capacity == 1).
    let ready_mid = http_get_raw(srv.addr, "/ready").await;
    assert!(ready_mid.starts_with("HTTP/1.1 200"));

    // Tenant A second connection hits per-tenant limit (503).
    let err_tenant = connect_ws(
        srv.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("tenant-a", "call-2", "jti-a2")),
    )
    .await
    .expect_err("tenant limit");
    assert!(
        matches!(err_tenant, WsError::Http(r) if r.status() == StatusCode::SERVICE_UNAVAILABLE)
    );

    // Tenant B connects with SAME call ID -> allowed (cross-tenant isolation)!
    let mut tenant_b_ws = connect_ws(
        srv.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("tenant-b", "call-shared", "jti-b1")),
    )
    .await
    .expect("tenant-b same call_id");

    // Now global capacity is full (2/2): /ready reports 503 capacity_exceeded, tenant C -> 503.
    let ready_full = http_get_raw(srv.addr, "/ready").await;
    assert!(ready_full.starts_with("HTTP/1.1 503"));
    assert!(ready_full.contains("\"capacity_exceeded\""));

    let err_global = connect_ws(
        srv.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("tenant-c", "call-c", "jti-c1")),
    )
    .await
    .expect_err("global limit");
    assert!(
        matches!(err_global, WsError::Http(r) if r.status() == StatusCode::SERVICE_UNAVAILABLE)
    );

    ws_a1.close(None).await.unwrap();
    tenant_b_ws.close(None).await.unwrap();
    drop(ws_a1);
    drop(tenant_b_ws);
    wait_until_zero_leases(&srv.coord, &srv.ingress).await;

    // Duplicate active-call collision on a higher-per-tenant server returns 403 and rolls back Core.
    srv.shutdown.trigger();
    let outcome = srv.join.await.unwrap().unwrap();
    assert!(
        matches!(outcome, ShutdownOutcome::Clean { .. }),
        "expected Clean, got {outcome:?}"
    );

    let srv2 = spawn_live_server(
        5,
        5,
        TransportResourceLimits::default(),
        WebSocketSessionLimits::default(),
        Arc::new(HookRegistry::new()),
    )
    .await;
    let mut ws_owner = connect_ws(
        srv2.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("tenant-dup", "call-dup", "jti-dup-1")),
    )
    .await
    .expect("owner");
    let dup_err = connect_ws(
        srv2.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("tenant-dup", "call-dup", "jti-dup-2")),
    )
    .await
    .expect_err("duplicate active call must fail");
    assert!(matches!(dup_err, WsError::Http(r) if r.status() == StatusCode::FORBIDDEN));
    assert_eq!(
        srv2.coord.admission_snapshot().unwrap().active_connections,
        1
    );
    assert_eq!(srv2.ingress.active_calls().len().unwrap(), 1);

    ws_owner.close(None).await.unwrap();
    drop(ws_owner);
    wait_until_zero_leases(&srv2.coord, &srv2.ingress).await;
    srv2.shutdown.trigger();
    assert!(matches!(
        srv2.join.await.unwrap().unwrap(),
        ShutdownOutcome::Clean { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22b_live_ws_frames_binary_text_deferred_oversized_and_idle_timeout() {
    let ws_limits = WebSocketSessionLimits {
        max_frame_size: 256,
        max_message_size: 256,
        idle_timeout: Duration::from_millis(150),
        ..WebSocketSessionLimits::default()
    };
    let srv = spawn_live_server(
        5,
        5,
        TransportResourceLimits::default(),
        ws_limits,
        Arc::new(HookRegistry::new()),
    )
    .await;

    // 1. Binary frame -> Close 1003 Unsupported.
    let mut ws_bin = connect_ws(
        srv.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("t1", "c-bin", "jti-bin")),
    )
    .await
    .unwrap();
    ws_bin
        .send(Message::Binary(vec![1, 2, 3].into()))
        .await
        .unwrap();
    let msg = ws_bin.next().await.unwrap().unwrap();
    assert!(matches!(msg, Message::Close(Some(cf)) if cf.code == CloseCode::Unsupported));
    drop(ws_bin);

    // 2. Unsupported event text frame -> Close 1008 Policy.
    let mut ws_txt = connect_ws(
        srv.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("t1", "c-txt", "jti-txt")),
    )
    .await
    .unwrap();
    ws_txt
        .send(Message::Text("{\"event\":\"unsupported.event\"}".into()))
        .await
        .unwrap();
    let msg = ws_txt.next().await.unwrap().unwrap();
    assert!(matches!(msg, Message::Close(Some(cf)) if cf.code == CloseCode::Policy));
    drop(ws_txt);

    // 3. Oversized frame (> 256 bytes) -> Close 1009 Size.
    let mut oversized_ws = connect_ws(
        srv.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("t1", "c-big", "jti-big")),
    )
    .await
    .unwrap();
    oversized_ws
        .send(Message::Ping(vec![b'x'; 512].into()))
        .await
        .unwrap();
    let big_res = oversized_ws.next().await;
    assert!(
        matches!(big_res, Some(Ok(Message::Close(Some(ref cf)))) if cf.code == CloseCode::Size)
            || matches!(big_res, Some(Err(_)) | None),
        "oversized frame must close with 1009 or drop, got {big_res:?}"
    );
    drop(oversized_ws);

    // 4. Idle timeout (150ms) -> Close 1000 Normal.
    let mut ws_idle = connect_ws(
        srv.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("t1", "c-idle", "jti-idle")),
    )
    .await
    .unwrap();
    let idle_msg = tokio::time::timeout(Duration::from_secs(2), ws_idle.next())
        .await
        .expect("idle close before watchdog")
        .unwrap()
        .unwrap();
    assert!(matches!(idle_msg, Message::Close(Some(cf)) if cf.code == CloseCode::Normal));
    drop(ws_idle);

    wait_until_zero_leases(&srv.coord, &srv.ingress).await;
    srv.shutdown.trigger();
    let outcome = srv.join.await.unwrap().unwrap();
    assert!(
        matches!(outcome, ShutdownOutcome::Clean { .. }),
        "expected Clean, got {outcome:?}"
    );
}

struct VetoOnConnectedHook;
impl ConnectionHook for VetoOnConnectedHook {
    fn on_connected(&self, _view: &AuthorizedConnectionView<'_>) -> HookDecision {
        HookDecision::Veto(kaiwen_core::hooks::HookVetoReason::PolicyDenied)
    }
}

struct PanicOnConnectedHook;
impl ConnectionHook for PanicOnConnectedHook {
    fn on_connected(&self, _view: &AuthorizedConnectionView<'_>) -> HookDecision {
        panic!("intentional on_connected panic")
    }
}

struct BarrierBeforeConnectHook {
    entered: Arc<Barrier>,
    release: Arc<Barrier>,
}
impl ConnectionHook for BarrierBeforeConnectHook {
    fn before_connect(&self, _view: &PreConnectView<'_>) -> HookDecision {
        self.entered.wait();
        self.release.wait();
        HookDecision::Continue
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22b_live_ws_hooks_veto_panic_and_drain_race_rollback() {
    // 1. on_connected veto -> 403 with zero leaked leases or active calls.
    let veto_hooks = Arc::new(HookRegistry::new());
    veto_hooks
        .register(
            HookName::new("veto-conn").unwrap(),
            Arc::new(VetoOnConnectedHook),
        )
        .unwrap();
    let srv1 = spawn_live_server(
        4,
        4,
        TransportResourceLimits::default(),
        WebSocketSessionLimits::default(),
        veto_hooks,
    )
    .await;
    let err1 = connect_ws(
        srv1.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("t1", "c-v1", "jti-v1")),
    )
    .await
    .expect_err("veto must reject");
    assert!(matches!(err1, WsError::Http(r) if r.status() == StatusCode::FORBIDDEN));
    assert_eq!(
        srv1.coord.admission_snapshot().unwrap().active_connections,
        0
    );
    assert_eq!(srv1.ingress.active_calls().len().unwrap(), 0);
    srv1.shutdown.trigger();
    assert!(matches!(
        srv1.join.await.unwrap().unwrap(),
        ShutdownOutcome::Clean { .. }
    ));

    // 2. on_connected panic -> 503 with zero leaked leases or active calls.
    let panic_hooks = Arc::new(HookRegistry::new());
    panic_hooks
        .register(
            HookName::new("panic-conn").unwrap(),
            Arc::new(PanicOnConnectedHook),
        )
        .unwrap();
    let srv2 = spawn_live_server(
        4,
        4,
        TransportResourceLimits::default(),
        WebSocketSessionLimits::default(),
        panic_hooks,
    )
    .await;
    let err2 = connect_ws(
        srv2.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("t1", "c-p1", "jti-p1")),
    )
    .await
    .expect_err("panic must reject");
    assert!(matches!(err2, WsError::Http(r) if r.status() == StatusCode::SERVICE_UNAVAILABLE));
    assert_eq!(
        srv2.coord.admission_snapshot().unwrap().active_connections,
        0
    );
    assert_eq!(srv2.ingress.active_calls().len().unwrap(), 0);
    srv2.shutdown.trigger();
    assert!(matches!(
        srv2.join.await.unwrap().unwrap(),
        ShutdownOutcome::Clean { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22b_live_ws_runtime_bounds_tcp_auth_saturation_and_blocking_auth_deadline() {
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let hooks = Arc::new(HookRegistry::new());
    hooks
        .register(
            HookName::new("blocking-auth").unwrap(),
            Arc::new(BarrierBeforeConnectHook {
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
            }),
        )
        .unwrap();

    let limits = TransportResourceLimits {
        max_concurrent_http_connections: 4,
        max_pending_handshakes: 4,
        max_concurrent_auth_operations: 1,
        auth_deadline: Duration::from_millis(80),
        ..TransportResourceLimits::default()
    };
    let srv = spawn_live_server(4, 4, limits, WebSocketSessionLimits::default(), hooks).await;

    // Request 1 enters blocking `before_connect` and hits `auth_deadline` (80ms) -> 503.
    let addr = srv.addr;
    let first_task = tokio::spawn(async move {
        connect_ws(
            addr,
            "/ws/synthetic/v1",
            Some(&valid_token("t1", "c-blk1", "jti-blk1")),
        )
        .await
    });

    // Wait deterministically until Request 1 is inside the blocking callback.
    tokio::task::spawn_blocking(move || entered.wait())
        .await
        .unwrap();

    // While blocking callback is still running, Request 1 times out with 503.
    let first_outcome = first_task.await.unwrap();
    assert!(
        matches!(first_outcome, Err(WsError::Http(r)) if r.status() == StatusCode::SERVICE_UNAVAILABLE)
    );

    // Permit MUST remain held and `in_flight_auth_operations == 1`!
    assert_eq!(srv.ingress.in_flight_auth_operations(), 1);
    assert_eq!(srv.ingress.available_auth_operation_permits(), 0);

    // Request 2 fails closed immediately because `max_concurrent_auth_operations == 1` is saturated!
    let second_outcome = connect_ws(
        srv.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("t1", "c-blk2", "jti-blk2")),
    )
    .await;
    assert!(
        matches!(second_outcome, Err(WsError::Http(r)) if r.status() == StatusCode::SERVICE_UNAVAILABLE)
    );

    // Release the blocking hook: late auth result MUST NOT acquire Core admission, and permit returns!
    tokio::task::spawn_blocking(move || release.wait())
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while srv.ingress.in_flight_auth_operations() != 0 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(srv.ingress.available_auth_operation_permits(), 1);
    assert_eq!(
        srv.coord.admission_snapshot().unwrap().active_connections,
        0
    );
    assert_eq!(srv.ingress.active_calls().len().unwrap(), 0);

    srv.shutdown.trigger();
    let outcome = srv.join.await.unwrap().unwrap();
    assert!(
        matches!(outcome, ShutdownOutcome::Clean { .. }),
        "expected Clean, got {outcome:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22b_live_ws_tcp_connection_permit_follows_upgrade() {
    let tight_limits = TransportResourceLimits {
        max_concurrent_http_connections: 1,
        ..TransportResourceLimits::default()
    };
    let srv_tcp = spawn_live_server(
        4,
        4,
        tight_limits,
        WebSocketSessionLimits::default(),
        Arc::new(HookRegistry::new()),
    )
    .await;
    let mut ws1 = connect_ws(
        srv_tcp.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("t1", "c-tcp1", "jti-tcp1")),
    )
    .await
    .expect("first connection takes the sole TCP permit");
    assert_eq!(srv_tcp.ingress.available_http_connection_permits(), 0);
    // Second connection is dropped fail-closed on accept because TCP permit is held by live WS!
    let res_extra = connect_ws(
        srv_tcp.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("t1", "c-tcp2", "jti-tcp2")),
    )
    .await;
    assert!(res_extra.is_err());

    ws1.close(None).await.unwrap();
    drop(ws1);
    wait_until_zero_leases(&srv_tcp.coord, &srv_tcp.ingress).await;
    assert_eq!(srv_tcp.ingress.available_http_connection_permits(), 1);
    srv_tcp.shutdown.trigger();
    assert!(matches!(
        srv_tcp.join.await.unwrap().unwrap(),
        ShutdownOutcome::Clean { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22b_live_ws_socket_drop_invariant_retains_unresolved_until_socket_dropped() {
    use kaiwen_core::identity::{ConnectionId, VerifiedConnectionContext};
    use kaiwen_core::supervisor::CleanupOutcome;

    // Prove directly that an undropped `SocketDropTracker` causes cleanup to return
    // `FailedResourceUnresolved`, retaining BOTH Core lease AND `ActiveCallReservation` and
    // producing `ShutdownOutcome::Unresolved` (exit code 1).
    let coord = Arc::new(InstanceDrainCoordinator::from_config(
        &CoreConfig::default(),
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::default(),
    ));
    let active_calls = Arc::new(ActiveCallRegistry::with_default_capacity());
    let policy = HandshakePolicy {
        synthetic_ingress_enabled: true,
        enforce_call_exclusivity: true,
        enforce_replay_protection: true,
        limits: TransportResourceLimits::default(),
    };
    let verifier = Arc::new(
        SyntheticTokenVerifier::new(
            TEST_SECRET.to_vec(),
            Some(Arc::new(ReplayCache::with_default_capacity())),
            Arc::new(FixedClock),
        )
        .unwrap(),
    );
    let auth_pipe =
        SyntheticPreUpgradeAuthenticator::new(policy, verifier, Arc::new(HookRegistry::new()))
            .unwrap();
    let tok = valid_token("t-unres", "c-unres", "jti-unres-sock");
    let req = Request::builder()
        .method("GET")
        .uri("/ws/synthetic/v1")
        .version(http::Version::HTTP_11)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
        .body(())
        .unwrap();
    let auth = auth_pipe
        .authorize_pre_upgrade(&req, &ConnectionId::new("conn-unres-sock").unwrap(), &coord)
        .unwrap();
    let ctx: VerifiedConnectionContext = auth.verified_context;
    let sup = coord.admit_connection(ctx.clone(), None).unwrap();
    let call_res = active_calls
        .acquire(
            ctx.tenant_id().clone(),
            ctx.call_id().clone(),
            ctx.connection_id().clone(),
        )
        .unwrap();
    let tracker = Arc::new(SocketDropTracker::new());
    let tracker_c = Arc::clone(&tracker);
    let calls_c = Arc::clone(&active_calls);
    sup.register_cleanup(move || {
        if !tracker_c.is_dropped() {
            return CleanupOutcome::FailedResourceUnresolved;
        }
        match calls_c.release(&call_res) {
            Ok(_) => CleanupOutcome::ConfirmedClean,
            Err(_) => CleanupOutcome::FailedResourceUnresolved,
        }
    })
    .unwrap();

    // Closing supervisor while `tracker.is_dropped() == false` retains BOTH lease & active call!
    let outcome = sup
        .close(kaiwen_core::lifecycle::TerminalReason::Timeout)
        .unwrap();
    assert_eq!(
        outcome.state(),
        kaiwen_core::lifecycle::ConnectionState::Failed
    );
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 1);
    assert_eq!(active_calls.len().unwrap(), 1);
    assert_eq!(
        active_calls.acquire(
            ctx.tenant_id().clone(),
            ctx.call_id().clone(),
            ConnectionId::new("conn-hijack-ws").unwrap(),
        ),
        Err(kaiwen_transport::error::TransportError::ActiveCallConflict)
    );

    // Server shutdown surfaces `ShutdownOutcome::Unresolved` with exit_code() == 1!
    let state = Arc::new(GatewayHttpState::new(
        CoreConfig::default(),
        Arc::clone(&coord),
    ));
    let srv = LoopbackHttpServer::bind(LoopbackBindTarget::ephemeral_ipv4(), state)
        .await
        .unwrap();
    let sh = ShutdownHandle::new();
    sh.trigger();
    let shut_out = srv.serve_until_shutdown(sh).await.unwrap();
    assert!(matches!(shut_out, ShutdownOutcome::Unresolved { .. }));
    assert_eq!(shut_out.exit_code(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22b_live_ws_graceful_drain_closes_active_sessions_cleanly() {
    let srv = spawn_live_server(
        5,
        5,
        TransportResourceLimits::default(),
        WebSocketSessionLimits::default(),
        Arc::new(HookRegistry::new()),
    )
    .await;

    let mut ws1 = connect_ws(
        srv.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("t1", "c-drain-1", "jti-dr-1")),
    )
    .await
    .unwrap();
    let mut ws2 = connect_ws(
        srv.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("t2", "c-drain-2", "jti-dr-2")),
    )
    .await
    .unwrap();

    // Synchronize both server session tasks into `drive_ws_control_loop` before triggering drain.
    for (ws, label) in [
        (&mut ws1, b"drain-1".as_slice()),
        (&mut ws2, b"drain-2".as_slice()),
    ] {
        ws.send(Message::Ping(label.to_vec().into())).await.unwrap();
        assert_eq!(
            ws.next().await.unwrap().unwrap(),
            Message::Pong(label.to_vec().into())
        );
    }

    assert_eq!(
        srv.coord.admission_snapshot().unwrap().active_connections,
        2
    );
    assert_eq!(srv.ingress.active_calls().len().unwrap(), 2);

    srv.shutdown.trigger();

    // Both clients observe WebSocket Close 1000 ("server draining").
    for ws in [&mut ws1, &mut ws2] {
        let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("close before watchdog")
            .unwrap()
            .unwrap();
        assert!(matches!(msg, Message::Close(Some(cf)) if cf.code == CloseCode::Normal));
    }
    drop(ws1);
    drop(ws2);

    let outcome = srv.join.await.unwrap().unwrap();
    match outcome {
        ShutdownOutcome::Clean { report, .. } => {
            assert_eq!(report.initial_connections, 2);
            assert_eq!(report.unresolved_connections, 0);
            assert_eq!(report.active_leases_remaining, 0);
        }
        other => panic!("expected ShutdownOutcome::Clean, got {other:?}"),
    }
    assert_eq!(srv.ingress.active_calls().len().unwrap(), 0);
    assert_eq!(srv.ingress.active_ws_tasks(), 0);
}

/// Real Linux/Unix independent OS process test: launches `examples/gw2_2b_ws_test_server`,
/// establishes two real authenticated WebSocket sessions over loopback TCP, verifies RFC 6455
/// Ping/Pong and `/ready` 200, delivers real POSIX `SIGTERM` via `/bin/kill -TERM <pid>`, and
/// verifies graceful Close 1000, zero leaked leases/calls, and exit code 0.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22b_unix_real_os_process_sigterm_with_active_ws_sessions() {
    use std::io::{BufRead, BufReader};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    const PROC_SECRET: &[u8] = b"gw22b-process-sigterm-test-only-secret-0123456";

    let build = Command::new(env!("CARGO"))
        .args([
            "build",
            "--package",
            "kaiwen-transport",
            "--example",
            "gw2_2b_ws_test_server",
            "--locked",
        ])
        .status()
        .expect("cargo build example");
    assert!(build.success(), "gw2_2b_ws_test_server must compile");

    let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("debug")
        .join("examples")
        .join("gw2_2b_ws_test_server");

    let mut child = Command::new(&bin)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn gw2_2b_ws_test_server");

    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read LISTENING");
    let addr: SocketAddr = line
        .trim()
        .strip_prefix("LISTENING ")
        .expect("LISTENING prefix")
        .parse()
        .expect("valid loopback addr");

    // Verify /ready returns 200 synthetic ready.
    let ready = http_get_raw(addr, "/ready").await;
    assert!(ready.starts_with("HTTP/1.1 200"));
    assert!(ready.contains("\"ingress_mode\":\"synthetic\""));

    // Connect two real authenticated WebSocket sessions.
    let tok1 = sign_token(
        PROC_SECRET,
        r#"{"pvd":"p","tnt":"t1","cll":"c1","scp":["voice.stream"],"iat":1700000000,"exp":1700000300,"jti":"j-proc-1"}"#,
    );
    let tok2 = sign_token(
        PROC_SECRET,
        r#"{"pvd":"p","tnt":"t2","cll":"c2","scp":["voice.stream"],"iat":1700000000,"exp":1700000300,"jti":"j-proc-2"}"#,
    );
    let mut ws1 = connect_ws(addr, "/ws/synthetic/v1", Some(&tok1))
        .await
        .expect("proc ws1");
    let mut ws2 = connect_ws(addr, "/ws/synthetic/v1", Some(&tok2))
        .await
        .expect("proc ws2");

    for (ws, label) in [
        (&mut ws1, b"sigterm-1".as_slice()),
        (&mut ws2, b"sigterm-2".as_slice()),
    ] {
        ws.send(Message::Ping(label.to_vec().into())).await.unwrap();
        assert_eq!(
            ws.next().await.unwrap().unwrap(),
            Message::Pong(label.to_vec().into())
        );
    }

    // Deliver real POSIX SIGTERM to the independent OS process.
    let kill_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success());

    for ws in [&mut ws1, &mut ws2] {
        let msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .expect("close before timeout")
            .unwrap()
            .unwrap();
        assert!(matches!(msg, Message::Close(Some(cf)) if cf.code == CloseCode::Normal));
    }
    drop(ws1);
    drop(ws2);

    let mut shut_line = String::new();
    reader.read_line(&mut shut_line).expect("read SHUTDOWN");
    let exit = child.wait().expect("wait child");
    assert_eq!(exit.code(), Some(0), "stdout={shut_line}");
    assert!(
        shut_line.contains("SHUTDOWN clean initial=2")
            && shut_line.contains("unresolved=0 active_calls=0 active_leases=0"),
        "unexpected shutdown output: {shut_line}"
    );
}

struct BarrierOnConnectedHook {
    entered: Arc<Barrier>,
    release: Arc<Barrier>,
}
impl ConnectionHook for BarrierOnConnectedHook {
    fn on_connected(&self, _view: &AuthorizedConnectionView<'_>) -> HookDecision {
        self.entered.wait();
        self.release.wait();
        HookDecision::Continue
    }
}

/// P0 regression: client disconnects while `admit_and_prepare_session` is paused inside
/// `on_connected` (cancelling `handle_upgrade_request`). `PreparedSession::drop` must roll back
/// BOTH the Core capacity lease and `ActiveCallReservation` cleanly with zero leaks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22b_p0_client_disconnect_during_on_connected_does_not_leak_lease_or_call() {
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let hooks = Arc::new(HookRegistry::new());
    hooks
        .register(
            HookName::new("barrier-on-conn").unwrap(),
            Arc::new(BarrierOnConnectedHook {
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
            }),
        )
        .unwrap();

    let srv = spawn_live_server(
        4,
        4,
        TransportResourceLimits::default(),
        WebSocketSessionLimits::default(),
        hooks,
    )
    .await;

    // Send a valid upgrade request over raw TCP and drop the client socket while `on_connected`
    // is blocked on `entered` barrier.
    let tok = valid_token("t-p0", "c-p0", "jti-p0-cancel");
    let mut raw = TcpStream::connect(srv.addr).await.unwrap();
    let req = format!(
        "GET /ws/synthetic/v1 HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: Bearer {tok}\r\n\r\n",
        srv.addr
    );
    raw.write_all(req.as_bytes()).await.unwrap();

    tokio::task::spawn_blocking(move || entered.wait())
        .await
        .unwrap();

    // Client disconnects mid-`on_connected`; wait briefly for Hyper to observe EOF/cancel, then
    // release the barrier so `admit_and_prepare_session` completes and drops `PreparedSession`.
    drop(raw);
    tokio::time::sleep(Duration::from_millis(50)).await;
    tokio::task::spawn_blocking(move || release.wait())
        .await
        .unwrap();

    wait_until_zero_leases(&srv.coord, &srv.ingress).await;
    assert_eq!(srv.ingress.in_flight_auth_operations(), 0);
    srv.shutdown.trigger();
    let outcome = srv.join.await.unwrap().unwrap();
    assert!(
        matches!(outcome, ShutdownOutcome::Clean { .. }),
        "expected Clean, got {outcome:?}"
    );
}

/// P1 regression: concurrent `begin_drain()` during `on_connected` (before HTTP 101 is ever sent)
/// must release the pre-101 `ActiveCallReservation` and Core lease cleanly (`ShutdownOutcome::Clean`),
/// never stranding an un-upgraded connection as `Unresolved`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22b_p1_concurrent_drain_during_on_connected_returns_clean_not_unresolved() {
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let hooks = Arc::new(HookRegistry::new());
    hooks
        .register(
            HookName::new("barrier-drain-conn").unwrap(),
            Arc::new(BarrierOnConnectedHook {
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
            }),
        )
        .unwrap();

    let srv = spawn_live_server(
        4,
        4,
        TransportResourceLimits::default(),
        WebSocketSessionLimits::default(),
        hooks,
    )
    .await;

    let addr = srv.addr;
    let client_task = tokio::spawn(async move {
        connect_ws(
            addr,
            "/ws/synthetic/v1",
            Some(&valid_token("t-p1", "c-p1", "jti-p1-drain")),
        )
        .await
    });

    tokio::task::spawn_blocking(move || entered.wait())
        .await
        .unwrap();

    // Trigger server shutdown while `on_connected` is still running (pre-101!).
    srv.shutdown.trigger();
    tokio::time::sleep(Duration::from_millis(40)).await;
    tokio::task::spawn_blocking(move || release.wait())
        .await
        .unwrap();

    assert!(client_task.await.unwrap().is_err());
    let outcome = srv.join.await.unwrap().unwrap();
    assert!(
        matches!(outcome, ShutdownOutcome::Clean { .. }),
        "pre-101 drain race must end Clean, got {outcome:?}"
    );
    assert_eq!(
        srv.coord.admission_snapshot().unwrap().active_connections,
        0
    );
    assert_eq!(srv.ingress.active_calls().len().unwrap(), 0);
}

#[test]
fn gw22b_r1_p1c_rejects_inconsistent_config_and_equal_ws_write_buffers() {
    // 1. Equal write_buffer_size == max_write_buffer_size must be rejected before live WS panic.
    let equal_bufs = WebSocketSessionLimits {
        write_buffer_size: 16 * 1024,
        max_write_buffer_size: 16 * 1024,
        ..WebSocketSessionLimits::default()
    };
    assert!(equal_bufs.validate().is_err());

    // 2. Weak authenticator (replay disabled) rejected by strict ingress policy.
    let weak_policy = HandshakePolicy {
        synthetic_ingress_enabled: true,
        enforce_call_exclusivity: true,
        enforce_replay_protection: false,
        limits: TransportResourceLimits::default(),
    };
    let hooks_a = Arc::new(HookRegistry::new());
    let weak_auth = Arc::new(
        SyntheticPreUpgradeAuthenticator::new(
            weak_policy,
            Arc::new(
                SyntheticTokenVerifier::new(TEST_SECRET.to_vec(), None, Arc::new(FixedClock))
                    .unwrap(),
            ),
            Arc::clone(&hooks_a),
        )
        .unwrap(),
    );
    let strict_policy = HandshakePolicy {
        synthetic_ingress_enabled: true,
        enforce_call_exclusivity: true,
        enforce_replay_protection: true,
        limits: TransportResourceLimits::default(),
    };
    assert!(SyntheticWebSocketIngress::new(
        strict_policy,
        weak_auth,
        Arc::new(ActiveCallRegistry::with_default_capacity()),
        Arc::clone(&hooks_a),
        WebSocketSessionLimits::default(),
    )
    .is_err());

    // 3. Mismatched ReplayCache capacity, ActiveCallRegistry capacity, and HookRegistry rejected.
    let wrong_replay_verifier = Arc::new(
        SyntheticTokenVerifier::new(
            TEST_SECRET.to_vec(),
            Some(Arc::new(ReplayCache::new(42).unwrap())),
            Arc::new(FixedClock),
        )
        .unwrap(),
    );
    let auth_wrong_replay = Arc::new(
        SyntheticPreUpgradeAuthenticator::new(
            strict_policy,
            wrong_replay_verifier,
            Arc::clone(&hooks_a),
        )
        .unwrap(),
    );
    assert!(SyntheticWebSocketIngress::new(
        strict_policy,
        auth_wrong_replay,
        Arc::new(ActiveCallRegistry::with_default_capacity()),
        Arc::clone(&hooks_a),
        WebSocketSessionLimits::default(),
    )
    .is_err());

    let valid_verifier = Arc::new(
        SyntheticTokenVerifier::new(
            TEST_SECRET.to_vec(),
            Some(Arc::new(ReplayCache::with_default_capacity())),
            Arc::new(FixedClock),
        )
        .unwrap(),
    );
    let valid_auth = Arc::new(
        SyntheticPreUpgradeAuthenticator::new(strict_policy, valid_verifier, Arc::clone(&hooks_a))
            .unwrap(),
    );
    // Mismatched ActiveCallRegistry capacity.
    assert!(SyntheticWebSocketIngress::new(
        strict_policy,
        Arc::clone(&valid_auth),
        Arc::new(ActiveCallRegistry::new(7).unwrap()),
        Arc::clone(&hooks_a),
        WebSocketSessionLimits::default(),
    )
    .is_err());
    // Mismatched HookRegistry instance.
    assert!(SyntheticWebSocketIngress::new(
        strict_policy,
        valid_auth,
        Arc::new(ActiveCallRegistry::with_default_capacity()),
        Arc::new(HookRegistry::new()),
        WebSocketSessionLimits::default(),
    )
    .is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22b_r1_p1a_bounds_blocking_admission_work_to_configured_limit() {
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let hooks = Arc::new(HookRegistry::new());
    hooks
        .register(
            HookName::new("p1a-block-on-conn").unwrap(),
            Arc::new(BarrierOnConnectedHook {
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
            }),
        )
        .unwrap();

    let limits = TransportResourceLimits {
        max_concurrent_http_connections: 4,
        max_pending_handshakes: 4,
        max_concurrent_auth_operations: 1,
        ..TransportResourceLimits::default()
    };
    let srv = spawn_live_server(4, 4, limits, WebSocketSessionLimits::default(), hooks).await;

    // Request 1 enters blocking `on_connected` (retains the sole auth/admission permit).
    let addr = srv.addr;
    let tok1 = valid_token("t-p1a", "c-p1a-1", "jti-p1a-1");
    let mut raw1 = TcpStream::connect(addr).await.unwrap();
    let req1_bytes = format!(
        "GET /ws/synthetic/v1 HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: Bearer {tok1}\r\n\r\n"
    );
    raw1.write_all(req1_bytes.as_bytes()).await.unwrap();
    tokio::task::spawn_blocking(move || entered.wait())
        .await
        .unwrap();

    // While Request 1 is blocked inside `on_connected`, auth_op_semaphore == 0 and peak == 1.
    assert_eq!(srv.ingress.available_auth_operation_permits(), 0);
    assert_eq!(srv.ingress.in_flight_auth_operations(), 1);
    let res2 = connect_ws(
        addr,
        "/ws/synthetic/v1",
        Some(&valid_token("t-p1a", "c-p1a-2", "jti-p1a-2")),
    )
    .await;
    assert!(matches!(res2, Err(WsError::Http(r)) if r.status() == StatusCode::SERVICE_UNAVAILABLE));

    drop(raw1);
    tokio::task::spawn_blocking(move || release.wait())
        .await
        .unwrap();
    wait_until_zero_leases(&srv.coord, &srv.ingress).await;
    // Wait briefly for the `spawn_blocking` auth/admission guard to drop on loaded CI runners.
    let auth_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while srv.ingress.in_flight_auth_operations() > 0 && tokio::time::Instant::now() < auth_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(srv.ingress.available_auth_operation_permits(), 1);
    assert_eq!(srv.ingress.in_flight_auth_operations(), 0);
    srv.shutdown.trigger();
    let outcome = srv.join.await.unwrap().unwrap();
    assert!(
        matches!(outcome, ShutdownOutcome::Clean { .. }),
        "expected Clean, got {outcome:?}"
    );
}

struct BarrierOnDisconnectHook {
    entered: Arc<Barrier>,
    release: Arc<Barrier>,
}
impl ConnectionHook for BarrierOnDisconnectHook {
    fn on_disconnect(&self, _event: &kaiwen_core::hooks::DisconnectEvent<'_>) {
        self.entered.wait();
        self.release.wait();
    }
}

/// P1-A + P1-B: Blocking `on_disconnect` retains its pre-reserved `teardown_permit` and
/// `in_flight_teardown_ops == 1` even after Core lease & `ActiveCallReservation` are released,
/// bounding repeated connections with `503` and preventing premature `ShutdownOutcome::Clean`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22b_r1_p1a_p1b_bounds_blocking_disconnect_work_and_blocks_clean_shutdown() {
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let hooks = Arc::new(HookRegistry::new());
    hooks
        .register(
            HookName::new("p1a-block-disc").unwrap(),
            Arc::new(BarrierOnDisconnectHook {
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
            }),
        )
        .unwrap();

    let limits = TransportResourceLimits {
        max_concurrent_http_connections: 4,
        max_pending_handshakes: 4,
        max_concurrent_auth_operations: 1,
        ..TransportResourceLimits::default()
    };
    let srv = spawn_live_server(4, 4, limits, WebSocketSessionLimits::default(), hooks).await;

    let mut ws1 = connect_ws(
        srv.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("t-disc", "c-disc-1", "jti-disc-1")),
    )
    .await
    .unwrap();
    ws1.send(Message::Ping(b"disc-sync".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(
        ws1.next().await.unwrap().unwrap(),
        Message::Pong(b"disc-sync".to_vec().into())
    );
    ws1.close(None).await.unwrap();
    drop(ws1);

    // Wait deterministically until `on_disconnect` is blocked on the blocking pool.
    tokio::task::spawn_blocking(move || entered.wait())
        .await
        .unwrap();

    // Even though Core lease & active call are already 0, teardown permit is STILL 0 and
    // `in_flight_teardown_operations() == 1` — next connection MUST fail closed with 503!
    assert_eq!(srv.ingress.in_flight_teardown_operations(), 1);
    assert_eq!(srv.ingress.available_teardown_operation_permits(), 0);
    let res2 = connect_ws(
        srv.addr,
        "/ws/synthetic/v1",
        Some(&valid_token("t-disc", "c-disc-2", "jti-disc-2")),
    )
    .await;
    assert!(matches!(res2, Err(WsError::Http(r)) if r.status() == StatusCode::SERVICE_UNAVAILABLE));

    // Trigger shutdown while `on_disconnect` is STILL blocked: MUST NOT report Clean!
    srv.shutdown.trigger();
    let shut_outcome = srv.join.await.unwrap().unwrap();
    assert!(
        matches!(shut_outcome, ShutdownOutcome::DrainFailed { .. }),
        "shutdown must not report Clean while on_disconnect is blocked, got {shut_outcome:?}"
    );

    // Release `on_disconnect`: counters and permits settle cleanly to 0 / 1.
    tokio::task::spawn_blocking(move || release.wait())
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while srv.ingress.in_flight_teardown_operations() != 0 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(srv.ingress.available_teardown_operation_permits(), 1);
}

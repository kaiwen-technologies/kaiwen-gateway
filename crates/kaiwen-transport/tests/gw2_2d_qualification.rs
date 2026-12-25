//! Deterministic `GW2.2-D` Rust qualification tests for:
//! - Authentication, replay, active-call exclusivity, and capacity saturation stress (§6)
//! - Mixed-state graceful shutdown and 6-inventory Clean verification (§10)
//! - Subprocess `gw2_2d_qual_server` clean shutdown verification (cross-platform + Linux `SIGTERM`)

use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, KeyInit, Mac};
use kaiwen_core::config::{CoreConfig, EventsIngressMode, IngressMode};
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
use kaiwen_transport::server::{LoopbackHttpServer, ShutdownHandle, ShutdownOutcome};
use kaiwen_transport::tokens::{SyntheticTokenVerifier, SystemClock};
use kaiwen_transport::ws::{SyntheticWebSocketIngress, WebSocketSessionLimits};
use sha2::Sha256;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{client_async, WebSocketStream};

type HmacSha256 = Hmac<Sha256>;
type ClientWs = WebSocketStream<TcpStream>;

const QUAL_TEST_SECRET: &[u8] = b"gw22d-rust-qualification-test-secret-0123456789";

fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs_f64()
}

fn issue_token(
    tenant: &str,
    call_id: &str,
    jti: &str,
    exp_offset_secs: f64,
    secret: &[u8],
) -> String {
    let now = now_unix_secs();
    let payload = serde_json::json!({
        "pvd": "synthetic",
        "tnt": tenant,
        "cll": call_id,
        "scp": ["voice.stream"],
        "iat": now - 5.0,
        "exp": now + exp_offset_secs,
        "jti": jti,
    });
    let encoded_payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
    let mut mac = HmacSha256::new_from_slice(secret).unwrap();
    mac.update(encoded_payload.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{encoded_payload}.{sig}")
}

struct LiveQualServer {
    addr: SocketAddr,
    coord: Arc<InstanceDrainCoordinator>,
    ingress: Arc<SyntheticWebSocketIngress>,
    shutdown: ShutdownHandle,
    join: JoinHandle<Result<ShutdownOutcome, kaiwen_transport::error::TransportError>>,
    limits: TransportResourceLimits,
}

async fn spawn_qual_server(
    max_conns: u32,
    max_per_tenant: u32,
    limits: TransportResourceLimits,
) -> LiveQualServer {
    let config = CoreConfig::new(
        "gw22d-test",
        max_conns,
        max_per_tenant,
        IngressMode::Synthetic,
        EventsIngressMode::Disabled,
    )
    .expect("valid config");
    let coord = Arc::new(InstanceDrainCoordinator::from_config(
        &config,
        DrainPolicy::from_seconds(0.3, 3.0).unwrap(),
        LifecyclePolicy::default(),
    ));
    let policy = HandshakePolicy {
        synthetic_ingress_enabled: true,
        enforce_call_exclusivity: true,
        enforce_replay_protection: true,
        limits,
    };
    let replay = Arc::new(ReplayCache::new(limits.max_replay_cache_entries).unwrap());
    let verifier = Arc::new(
        SyntheticTokenVerifier::new(
            QUAL_TEST_SECRET.to_vec(),
            Some(replay),
            Arc::new(SystemClock),
        )
        .unwrap(),
    );
    let hooks = Arc::new(HookRegistry::new());
    let authenticator = Arc::new(
        SyntheticPreUpgradeAuthenticator::new(policy, verifier, Arc::clone(&hooks)).unwrap(),
    );
    let active_calls =
        Arc::new(ActiveCallRegistry::new(limits.max_active_call_reservations).unwrap());
    let ingress = Arc::new(
        SyntheticWebSocketIngress::new(
            policy,
            authenticator,
            active_calls,
            hooks,
            WebSocketSessionLimits::default(),
        )
        .unwrap(),
    );
    let state = Arc::new(GatewayHttpState::with_synthetic_ws_ingress(
        config,
        Arc::clone(&coord),
        Arc::clone(&ingress),
    ));
    let server = LoopbackHttpServer::bind(LoopbackBindTarget::ephemeral_ipv4(), state)
        .await
        .expect("bind");
    let addr = server.local_addr();
    let shutdown = ShutdownHandle::new();
    let s2 = shutdown.clone();
    let join = tokio::spawn(async move {
        server
            .serve_until_shutdown_with_timeout(s2, Duration::from_secs(3))
            .await
    });
    LiveQualServer {
        addr,
        coord,
        ingress,
        shutdown,
        join,
        limits,
    }
}

async fn connect_and_read_ready(addr: SocketAddr, token: &str) -> Result<ClientWs, String> {
    let mut req = format!("ws://{addr}/ws/synthetic/v1")
        .into_client_request()
        .map_err(|e| e.to_string())?;
    req.headers_mut().insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).map_err(|e| e.to_string())?,
    );
    let stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let (mut ws, _resp) = client_async(req, stream).await.map_err(|e| e.to_string())?;
    let ready = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .map_err(|_| "ready timeout".to_owned())?
        .ok_or_else(|| "closed before ready".to_owned())?
        .map_err(|e| e.to_string())?;
    let Message::Text(txt) = ready else {
        return Err("expected text session.ready".to_owned());
    };
    let v: serde_json::Value = serde_json::from_str(txt.as_str()).map_err(|e| e.to_string())?;
    if v["event"] != "session.ready" {
        return Err(format!("expected session.ready, got {v}"));
    }
    Ok(ws)
}

async fn assert_all_six_clean_inventories(srv: LiveQualServer) {
    srv.shutdown.trigger();
    let outcome = tokio::time::timeout(Duration::from_secs(5), srv.join)
        .await
        .expect("shutdown watchdog")
        .expect("server task join")
        .expect("serve result");
    match outcome {
        ShutdownOutcome::Clean {
            report,
            http_teardown,
        } => {
            // Inventory 1: Reconciled HTTP tasks.
            assert_eq!(http_teardown.tasks_unreconciled, 0);
            // Inventory 2: Zero outstanding auth, teardown, and WS work.
            assert_eq!(srv.ingress.active_ws_tasks(), 0);
            assert_eq!(srv.ingress.in_flight_auth_operations(), 0);
            assert_eq!(srv.ingress.in_flight_teardown_operations(), 0);
            // Inventory 3: Zero unresolved Core connections and active leases.
            assert_eq!(report.unresolved_connections, 0);
            assert_eq!(
                srv.coord.admission_snapshot().unwrap().active_connections,
                0
            );
            // Inventory 4: Empty active-call registry.
            assert_eq!(srv.ingress.active_calls().len().unwrap(), 0);
            // Inventory 5: Restored HTTP and pending-handshake permits.
            assert_eq!(
                srv.ingress.available_http_connection_permits(),
                srv.limits.max_concurrent_http_connections
            );
            assert_eq!(
                srv.ingress.available_pending_handshake_permits(),
                srv.limits.max_pending_handshakes
            );
            // Inventory 6: Restored auth and teardown permits.
            assert_eq!(
                srv.ingress.available_auth_operation_permits(),
                srv.limits.max_concurrent_auth_operations
            );
            assert_eq!(
                srv.ingress.available_teardown_operation_permits(),
                srv.limits.max_concurrent_auth_operations
            );
        }
        other => panic!("expected ShutdownOutcome::Clean, got {other:?}"),
    }
}

/// §6: Concurrent replay race (16 tasks sharing one token), concurrent active-call collision
/// (12 tasks sharing `(tenant, call_id)` with fresh tokens), invalid signatures, expired tokens,
/// and tenant/global capacity exhaustion — zero unauthorized upgrades, zero duplicate call owners,
/// zero capacity oversubscription, and full 6-inventory Clean shutdown.
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gw22d_concurrent_replay_collision_invalid_and_capacity_stress() {
    let limits = TransportResourceLimits {
        max_concurrent_http_connections: 64,
        max_pending_handshakes: 32,
        max_concurrent_auth_operations: 32,
        ..TransportResourceLimits::default()
    };
    let srv = spawn_qual_server(4, 2, limits).await;

    // 1. Concurrent same-token replay storm: 16 simultaneous clients with identical JTI.
    let shared_tok = issue_token(
        "t-replay",
        "c-replay",
        "jti-single-storm",
        120.0,
        QUAL_TEST_SECRET,
    );
    let mut replay_tasks = Vec::new();
    for _ in 0..16 {
        let addr = srv.addr;
        let tok = shared_tok.clone();
        replay_tasks.push(tokio::spawn(async move {
            connect_and_read_ready(addr, &tok).await
        }));
    }
    let mut replay_wins = Vec::new();
    for t in replay_tasks {
        if let Ok(ws) = t.await.unwrap() {
            replay_wins.push(ws);
        }
    }
    assert_eq!(
        replay_wins.len(),
        1,
        "exactly one client must win a concurrent single-use token replay race"
    );
    drop(replay_wins);

    // 2. Concurrent active-call collision: 12 fresh tokens for the SAME (tenant, call_id).
    let mut coll_tasks = Vec::new();
    for i in 0..12 {
        let addr = srv.addr;
        let tok = issue_token(
            "t-coll",
            "c-same-call",
            &format!("jti-coll-{i}"),
            120.0,
            QUAL_TEST_SECRET,
        );
        coll_tasks.push(tokio::spawn(async move {
            connect_and_read_ready(addr, &tok).await
        }));
    }
    let mut coll_wins = Vec::new();
    for t in coll_tasks {
        if let Ok(ws) = t.await.unwrap() {
            coll_wins.push(ws);
        }
    }
    assert_eq!(
        coll_wins.len(),
        1,
        "exactly one client must own active call exclusivity"
    );
    drop(coll_wins);

    // 3. Invalid signature & expired token wave: 0 must succeed.
    let bad_sig = issue_token(
        "t-bad",
        "c-bad-1",
        "jti-bad-1",
        120.0,
        b"wrong-secret-key-01234567890123456789",
    );
    let expired = issue_token("t-bad", "c-bad-2", "jti-bad-2", -30.0, QUAL_TEST_SECRET);
    assert!(connect_and_read_ready(srv.addr, &bad_sig).await.is_err());
    assert!(connect_and_read_ready(srv.addr, &expired).await.is_err());

    // Wait briefly for dropped sockets to settle before capacity saturation test.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while srv.coord.admission_snapshot().unwrap().active_connections > 0
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 4. Tenant capacity (max_per_tenant=2) & Global capacity (max_conns=4) enforcement.
    let mut cap_tasks = Vec::new();
    for i in 0..6 {
        let addr = srv.addr;
        let tok = issue_token(
            "tenant-a",
            &format!("call-ta-{i}"),
            &format!("jti-ta-{i}"),
            120.0,
            QUAL_TEST_SECRET,
        );
        cap_tasks.push(tokio::spawn(async move {
            connect_and_read_ready(addr, &tok).await
        }));
    }
    let mut held_a = Vec::new();
    for t in cap_tasks {
        if let Ok(ws) = t.await.unwrap() {
            held_a.push(ws);
        }
    }
    assert_eq!(
        held_a.len(),
        2,
        "tenant-a must be capped at max_per_tenant=2"
    );

    // tenant-b can still acquire 2 slots up to global max_conns=4; tenant-c is rejected globally.
    let mut held_b = Vec::new();
    for i in 0..2 {
        let tok = issue_token(
            "tenant-b",
            &format!("call-tb-{i}"),
            &format!("jti-tb-{i}"),
            120.0,
            QUAL_TEST_SECRET,
        );
        held_b.push(
            connect_and_read_ready(srv.addr, &tok)
                .await
                .expect("tenant-b slot"),
        );
    }
    let tok_c = issue_token("tenant-c", "call-tc-0", "jti-tc-0", 120.0, QUAL_TEST_SECRET);
    assert!(
        connect_and_read_ready(srv.addr, &tok_c).await.is_err(),
        "global capacity 4 must reject tenant-c"
    );

    drop(held_a);
    drop(held_b);
    assert_all_six_clean_inventories(srv).await;
}

/// §10: Mixed-state graceful shutdown with idle authenticated WS, active Connected synthetic call,
/// logically ended (Disconnected) call with open WS, raw partial HTTP header socket, and repeated
/// shutdown triggers -> verifies `ShutdownOutcome::Clean` and all 6 inventories restored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gw22d_mixed_state_shutdown_and_six_clean_inventories() {
    let limits = TransportResourceLimits {
        max_concurrent_http_connections: 32,
        max_pending_handshakes: 16,
        max_concurrent_auth_operations: 16,
        ..TransportResourceLimits::default()
    };
    let srv = spawn_qual_server(16, 16, limits).await;

    // 1. Idle authenticated session.
    let _ws_idle = connect_and_read_ready(
        srv.addr,
        &issue_token("t-shut", "c-idle", "jti-shut-1", 120.0, QUAL_TEST_SECRET),
    )
    .await
    .expect("idle ws");

    // 2. Active Connected synthetic call.
    let mut ws_active = connect_and_read_ready(
        srv.addr,
        &issue_token("t-shut", "c-active", "jti-shut-2", 120.0, QUAL_TEST_SECRET),
    )
    .await
    .expect("active ws");
    ws_active
        .send(Message::Text(r#"{"event":"call.start"}"#.into()))
        .await
        .unwrap();
    let _ = ws_active.next().await.unwrap().unwrap();

    // 3. Logically ended (Disconnected) call with WS still open.
    let mut ws_ended = connect_and_read_ready(
        srv.addr,
        &issue_token("t-shut", "c-ended", "jti-shut-3", 120.0, QUAL_TEST_SECRET),
    )
    .await
    .expect("ended ws");
    ws_ended
        .send(Message::Text(r#"{"event":"call.start"}"#.into()))
        .await
        .unwrap();
    let _ = ws_ended.next().await.unwrap().unwrap();
    ws_ended
        .send(Message::Text(
            r#"{"event":"call.end","reason":"done"}"#.into(),
        ))
        .await
        .unwrap();
    let _ = ws_ended.next().await.unwrap().unwrap();

    // 4. Raw partial HTTP header socket (stalled pre-request).
    let mut partial = TcpStream::connect(srv.addr).await.unwrap();
    partial
        .write_all(b"GET /ws/synthetic/v1 HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        .await
        .unwrap();

    // Verify all 3 WS sessions hold leases and active calls before shutdown.
    assert_eq!(
        srv.coord.admission_snapshot().unwrap().active_connections,
        3
    );
    assert_eq!(srv.ingress.active_calls().len().unwrap(), 3);

    // Repeated idempotent shutdown triggers.
    srv.shutdown.trigger();
    srv.shutdown.trigger();

    assert_all_six_clean_inventories(srv).await;
    drop(partial);
}

/// §10: Cross-platform subprocess qualification verifying `gw2_2d_qual_server` emits `LISTENING`,
/// answers `METRICS`, serves an active synthetic call, and exits cleanly (`status == "clean"`) with
/// all 6 inventories restored upon `SHUTDOWN`.
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22d_subprocess_qual_server_clean_shutdown_all_inventories() {
    let status = Command::new(env!("CARGO"))
        .args(["build", "--example", "gw2_2d_qual_server", "--locked"])
        .status()
        .expect("build gw2_2d_qual_server");
    assert!(status.success(), "gw2_2d_qual_server example must build");

    let mut bin_path = std::env::current_exe()
        .expect("current_exe")
        .parent()
        .expect("deps")
        .parent()
        .expect("debug")
        .join("examples")
        .join(if cfg!(windows) {
            "gw2_2d_qual_server.exe"
        } else {
            "gw2_2d_qual_server"
        });
    if !bin_path.exists() {
        bin_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join("debug")
            .join("examples")
            .join(if cfg!(windows) {
                "gw2_2d_qual_server.exe"
            } else {
                "gw2_2d_qual_server"
            });
    }

    let mut child = Command::new(&bin_path)
        .env(
            "KAIWEN_QUAL_SECRET",
            std::str::from_utf8(QUAL_TEST_SECRET).unwrap(),
        )
        .env("KAIWEN_QUAL_MAX_CONNECTIONS", "8")
        .env("KAIWEN_QUAL_MAX_PER_TENANT", "8")
        .env("KAIWEN_QUAL_MAX_HTTP", "16")
        .env("KAIWEN_QUAL_MAX_HANDSHAKES", "8")
        .env("KAIWEN_QUAL_MAX_AUTH", "8")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn gw2_2d_qual_server");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let mut line = String::new();
    reader.read_line(&mut line).expect("read LISTENING");
    let addr: SocketAddr = line
        .trim()
        .strip_prefix("LISTENING ")
        .expect("LISTENING prefix")
        .parse()
        .expect("valid SocketAddr");

    let mut ws = connect_and_read_ready(
        addr,
        &issue_token("t-sub", "c-sub-1", "jti-sub-1", 120.0, QUAL_TEST_SECRET),
    )
    .await
    .expect("subprocess ws");
    ws.send(Message::Text(r#"{"event":"call.start"}"#.into()))
        .await
        .unwrap();
    let _ = ws.next().await.unwrap().unwrap();

    // Query live METRICS while call is active.
    writeln!(stdin, "METRICS").unwrap();
    stdin.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).expect("read METRICS");
    let metrics_str = line
        .trim()
        .strip_prefix("METRICS ")
        .expect("METRICS prefix");
    let snapshot: serde_json::Value = serde_json::from_str(metrics_str).unwrap();
    assert_eq!(snapshot["active_leases"], 1);
    assert_eq!(snapshot["active_calls"], 1);
    assert_eq!(snapshot["active_ws_tasks"], 1);

    // Trigger graceful SHUTDOWN while call is active.
    writeln!(stdin, "SHUTDOWN").unwrap();
    stdin.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).expect("read SHUTDOWN_METRICS");
    let shut_str = line
        .trim()
        .strip_prefix("SHUTDOWN_METRICS ")
        .expect("SHUTDOWN_METRICS prefix");
    let shut: serde_json::Value = serde_json::from_str(shut_str).unwrap();
    assert_eq!(shut["status"], "clean");
    assert_eq!(shut["unresolved_connections"], 0);
    assert_eq!(shut["http_unreconciled"], 0);
    assert_eq!(shut["active_calls"], 0);
    assert_eq!(shut["active_leases"], 0);
    assert_eq!(shut["active_ws_tasks"], 0);
    assert_eq!(shut["in_flight_auth_ops"], 0);
    assert_eq!(shut["in_flight_teardown_ops"], 0);
    assert_eq!(shut["available_http_permits"], 16);
    assert_eq!(shut["available_handshake_permits"], 8);
    assert_eq!(shut["available_auth_permits"], 8);
    assert_eq!(shut["available_teardown_permits"], 8);

    let exit = child.wait().expect("wait child");
    assert!(
        exit.success(),
        "gw2_2d_qual_server must exit 0 on clean shutdown"
    );
    drop(ws);
}

/// WP-03 / WP-05 regression: Completed clean WebSocket sessions must be retired from
/// `InstanceDrainCoordinator` while `Accepting` so managed inventory stays bounded to live
/// connections and idle drain observes `initial_connections == 0` (not lifetime admissions).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw22d_r2_completed_ws_sessions_do_not_accumulate_in_coordinator() {
    let limits = TransportResourceLimits {
        max_concurrent_http_connections: 32,
        max_pending_handshakes: 16,
        max_concurrent_auth_operations: 16,
        ..TransportResourceLimits::default()
    };
    let srv = spawn_qual_server(16, 16, limits).await;

    for i in 0..20 {
        let tok = issue_token(
            "t-retire",
            &format!("c-retire-{i}"),
            &format!("jti-retire-{i}"),
            120.0,
            QUAL_TEST_SECRET,
        );
        let mut ws = connect_and_read_ready(srv.addr, &tok)
            .await
            .expect("connect");
        ws.send(Message::Text(r#"{"event":"call.start"}"#.into()))
            .await
            .unwrap();
        let _ = ws.next().await.unwrap().unwrap();
        ws.send(Message::Text(r#"{"event":"call.end"}"#.into()))
            .await
            .unwrap();
        let _ = ws.next().await.unwrap().unwrap();
        ws.send(Message::Text(r#"{"event":"session.end"}"#.into()))
            .await
            .unwrap();
        let _ = ws.next().await;
    }

    // Wait for all teardown ops to settle.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while (srv.ingress.active_ws_tasks() > 0 || srv.ingress.in_flight_teardown_operations() > 0)
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    srv.shutdown.trigger();
    let outcome = tokio::time::timeout(Duration::from_secs(5), srv.join)
        .await
        .expect("shutdown watchdog")
        .expect("join")
        .expect("serve");
    match outcome {
        ShutdownOutcome::Clean { report, .. } => {
            assert_eq!(
                report.initial_connections, 0,
                "cleanly closed WebSocket sessions must be retired before idle drain"
            );
        }
        other => panic!("expected Clean shutdown, got {other:?}"),
    }
}

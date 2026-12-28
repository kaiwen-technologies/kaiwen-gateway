//! Self-contained ephemeral loopback end-to-end demo for `kaiwen-gateway-rs demo` (`GW2-REQ-05`).
//!
//! Spins up a real `LoopbackHttpServer` + `SyntheticWebSocketIngress` on `127.0.0.1:<port>`,
//! executes a full 7-step lifecycle (`/health`, `/ready`, `/ws/synthetic/v1` `session.ready`,
//! `session.ping`/`session.pong`, `call.start`/`call.started`, `call.end`/`call.ended`),
//! triggers graceful `ShutdownHandle`, and asserts zero residual connections/leases.

use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, KeyInit, Mac};
use http::Request;
use kaiwen_core::config::{CoreConfig, EventsIngressMode, IngressMode};
use kaiwen_core::draining::{DrainPolicy, InstanceDrainCoordinator};
use kaiwen_core::hooks::HookRegistry;
use kaiwen_core::lifecycle::LifecyclePolicy;
use kaiwen_transport::active_calls::ActiveCallRegistry;
use kaiwen_transport::auth::SyntheticPreUpgradeAuthenticator;
use kaiwen_transport::bind::LoopbackBindTarget;
use kaiwen_transport::handshake::HandshakePolicy;
use kaiwen_transport::http::GatewayHttpState;
use kaiwen_transport::replay::ReplayCache;
use kaiwen_transport::server::{LoopbackHttpServer, ShutdownHandle, ShutdownOutcome};
use kaiwen_transport::tokens::{SyntheticTokenVerifier, SystemClock};
use kaiwen_transport::ws::{SyntheticWebSocketIngress, WebSocketSessionLimits};
use serde_json::Value;
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Options for `kaiwen-gateway-rs demo`.
#[derive(Debug, Clone, PartialEq)]
pub struct DemoOptions {
    /// Loopback TCP port (`0` = ephemeral OS-assigned port).
    pub port: u16,
    /// End-to-end bounded timeout in seconds (default `10.0`).
    pub timeout_seconds: f64,
    /// Log level label (default `"warning"`).
    pub log_level: String,
}

impl Default for DemoOptions {
    fn default() -> Self {
        Self {
            port: 0,
            timeout_seconds: 10.0,
            log_level: "warning".to_owned(),
        }
    }
}

/// Run the ephemeral loopback demo and return `0` on full PASS or `1` on FAIL.
pub fn run_demo<W1: Write, W2: Write>(opts: &DemoOptions, stdout: &mut W1, stderr: &mut W2) -> i32 {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            let _ = writeln!(stderr, "Demo runtime error: {err}");
            let _ = writeln!(stdout, "Result: FAIL");
            return 1;
        }
    };

    let timeout = Duration::from_secs_f64(opts.timeout_seconds);
    match rt
        .block_on(async { tokio::time::timeout(timeout, execute_demo(opts.port, stdout)).await })
    {
        Ok(Ok(())) => {
            let _ = writeln!(stdout, "Result: PASS");
            0
        }
        Ok(Err(reason)) => {
            let _ = writeln!(stderr, "Demo failed: {reason}");
            let _ = writeln!(stdout, "Result: FAIL");
            1
        }
        Err(_) => {
            let _ = writeln!(
                stderr,
                "Demo failed: timed out after {:.1}s",
                opts.timeout_seconds
            );
            let _ = writeln!(stdout, "Result: FAIL");
            1
        }
    }
}

fn mint_ephemeral_demo_token(secret: &[u8]) -> Result<Zeroizing<String>, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock error".to_owned())?
        .as_secs_f64();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock error".to_owned())?
        .as_nanos();
    let payload = serde_json::json!({
        "pvd": "synthetic",
        "tnt": "demo-tenant",
        "cll": "demo-call-001",
        "scp": ["voice.stream"],
        "iat": now,
        "exp": now + 120.0,
        "jti": format!("demo-jti-{nanos}"),
    });
    let payload_bytes = serde_json::to_vec(&payload).map_err(|_| "payload serialize error")?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_bytes);
    let mut mac =
        HmacSha256::new_from_slice(secret).map_err(|_| "hmac key initialization error")?;
    mac.update(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(Zeroizing::new(format!("{payload_b64}.{sig_b64}")))
}

async fn http_get_status(addr: std::net::SocketAddr, path: &str) -> Result<(u16, String), String> {
    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|_| format!("connect failed for {path}"))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|_| format!("write failed for {path}"))?;
    let mut buf = Vec::with_capacity(512);
    stream
        .read_to_end(&mut buf)
        .await
        .map_err(|_| format!("read failed for {path}"))?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP response for {path}"))?;
    Ok((status, text))
}

#[allow(clippy::too_many_lines)]
async fn execute_demo<W: Write>(port: u16, stdout: &mut W) -> Result<(), String> {
    let cfg = CoreConfig::new(
        "rust-demo",
        10,
        5,
        IngressMode::Synthetic,
        EventsIngressMode::Disabled,
    )
    .map_err(|e| format!("config error: {e}"))?;

    let coordinator = Arc::new(InstanceDrainCoordinator::from_config(
        &cfg,
        DrainPolicy::from_seconds(0.2, 1.0).map_err(|e| e.to_string())?,
        LifecyclePolicy::from_seconds(1.0, 0.5).map_err(|e| e.to_string())?,
    ));

    // Ephemeral process-local demo key (never logged or printed).
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u128, |d| d.as_nanos());
    let secret = Zeroizing::new(format!("kaiwen-demo-ephemeral-key-{nanos:032x}").into_bytes());
    let replay = Arc::new(ReplayCache::with_default_capacity());
    let verifier = Arc::new(
        SyntheticTokenVerifier::new(secret.as_slice(), Some(replay), Arc::new(SystemClock))
            .map_err(|e| e.to_string())?,
    );
    let policy = HandshakePolicy {
        synthetic_ingress_enabled: true,
        ..HandshakePolicy::default()
    };
    let hooks = Arc::new(HookRegistry::new());
    let auth = Arc::new(
        SyntheticPreUpgradeAuthenticator::new(policy, verifier, Arc::clone(&hooks))
            .map_err(|e| e.to_string())?,
    );
    let active_calls = Arc::new(ActiveCallRegistry::with_default_capacity());
    let ingress = Arc::new(
        SyntheticWebSocketIngress::new(
            policy,
            auth,
            Arc::clone(&active_calls),
            hooks,
            WebSocketSessionLimits::default(),
        )
        .map_err(|e| e.to_string())?,
    );

    let state = Arc::new(GatewayHttpState::with_synthetic_ws_ingress(
        cfg,
        Arc::clone(&coordinator),
        ingress,
    ));
    let target =
        LoopbackBindTarget::parse_allow_ephemeral("127.0.0.1", port).map_err(|e| e.to_string())?;
    let server = LoopbackHttpServer::bind(target, Arc::clone(&state))
        .await
        .map_err(|e| e.to_string())?;
    let addr = server.local_addr();
    let shutdown = ShutdownHandle::new();
    let srv_shutdown = shutdown.clone();
    let server_task = tokio::spawn(async move { server.serve_until_shutdown(srv_shutdown).await });

    // Wait briefly for mark_started()
    tokio::time::sleep(Duration::from_millis(20)).await;

    let (health_status, _) = http_get_status(addr, "/health").await?;
    if health_status != 200 {
        shutdown.trigger();
        let _ = server_task.await;
        return Err(format!("expected /health 200, got {health_status}"));
    }
    let _ = writeln!(stdout, "[1/7] GET /health -> 200 OK");

    let (ready_status, _) = http_get_status(addr, "/ready").await?;
    if ready_status != 200 {
        shutdown.trigger();
        let _ = server_task.await;
        return Err(format!("expected /ready 200, got {ready_status}"));
    }
    let _ = writeln!(stdout, "[2/7] GET /ready -> 200 OK");

    let ws_res = run_demo_ws_steps(addr, secret.as_slice(), stdout).await;
    if let Err(err) = ws_res {
        shutdown.trigger();
        let _ = server_task.await;
        return Err(err);
    }

    // Step 7: Graceful shutdown + zero residual leases/calls verification
    shutdown.trigger();
    let outcome = server_task
        .await
        .map_err(|_| "server task panicked".to_owned())?
        .map_err(|e| format!("server error: {e}"))?;

    match outcome {
        ShutdownOutcome::Clean { report, .. } => {
            if report.active_leases_remaining != 0
                || report.unresolved_connections != 0
                || active_calls.len().unwrap_or(1) != 0
            {
                return Err("residual active leases or calls after clean shutdown".to_owned());
            }
            let _ = writeln!(
                stdout,
                "[7/7] Graceful shutdown -> Clean (active_leases=0, active_calls=0)"
            );
            Ok(())
        }
        ShutdownOutcome::Unresolved { .. } => {
            Err("shutdown ended with unresolved resources".to_owned())
        }
        ShutdownOutcome::DrainFailed { reason } => Err(format!("drain failed: {reason}")),
    }
}

async fn run_demo_ws_steps<W: Write>(
    addr: std::net::SocketAddr,
    secret: &[u8],
    stdout: &mut W,
) -> Result<(), String> {
    let token = mint_ephemeral_demo_token(secret)?;
    let ws_url = format!("ws://{addr}/ws/synthetic/v1");
    let req = Request::builder()
        .uri(&ws_url)
        .header("Host", addr.to_string())
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Authorization", format!("Bearer {}", token.as_str()))
        .body(())
        .map_err(|_| "failed to build WS upgrade request".to_owned())?;

    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|_| "WebSocket TCP connect failed".to_owned())?;
    let (mut ws, _) = tokio_tungstenite::client_async(req, tcp)
        .await
        .map_err(|_| "WebSocket handshake failed".to_owned())?;

    // Step 3: session.ready
    let ready_msg = recv_json(&mut ws).await?;
    if ready_msg.get("event").and_then(Value::as_str) != Some("session.ready") {
        return Err("expected session.ready event".to_owned());
    }
    let _ = writeln!(stdout, "[3/7] WS /ws/synthetic/v1 -> session.ready");

    // Step 4: session.ping -> session.pong
    ws.send(Message::Text(r#"{"event":"session.ping","seq":42}"#.into()))
        .await
        .map_err(|_| "failed sending session.ping".to_owned())?;
    let pong_msg = recv_json(&mut ws).await?;
    if pong_msg.get("event").and_then(Value::as_str) != Some("session.pong")
        || pong_msg.get("seq").and_then(Value::as_i64) != Some(42)
    {
        return Err("expected matching session.pong(seq=42)".to_owned());
    }
    let _ = writeln!(stdout, "[4/7] session.ping -> session.pong");

    // Step 5: call.start -> call.started
    ws.send(Message::Text(
        r#"{"event":"call.start","call_id":"demo-call-001"}"#.into(),
    ))
    .await
    .map_err(|_| "failed sending call.start".to_owned())?;
    let started_msg = recv_json(&mut ws).await?;
    if started_msg.get("event").and_then(Value::as_str) != Some("call.started") {
        return Err("expected call.started event".to_owned());
    }
    let _ = writeln!(stdout, "[5/7] call.start -> call.started");

    // Step 6: call.end -> call.ended + clean close
    ws.send(Message::Text(
        r#"{"event":"call.end","call_id":"demo-call-001"}"#.into(),
    ))
    .await
    .map_err(|_| "failed sending call.end".to_owned())?;
    let ended_msg = recv_json(&mut ws).await?;
    if ended_msg.get("event").and_then(Value::as_str) != Some("call.ended") {
        return Err("expected call.ended event".to_owned());
    }
    let _ = ws.close(None).await;
    drop(ws);
    let _ = writeln!(stdout, "[6/7] call.end -> call.ended");
    Ok(())
}

async fn recv_json<S>(ws: &mut tokio_tungstenite::WebSocketStream<S>) -> Result<Value, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    while let Some(frame) = ws.next().await {
        match frame.map_err(|_| "WebSocket read error".to_owned())? {
            Message::Text(txt) => {
                return serde_json::from_str::<Value>(&txt)
                    .map_err(|_| "invalid JSON text frame".to_owned());
            }
            Message::Ping(_) | Message::Pong(_) => {}
            _ => return Err("unexpected non-text WebSocket frame".to_owned()),
        }
    }
    Err("WebSocket closed before expected server event".to_owned())
}

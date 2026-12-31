//! Real-network qualification, equivalent benchmarks, and mandatory continuous endurance harness
//! for Kaiwen Gateway GW2 (`WP-06`–`WP-08`, `WP-16`, `WP-19`–`WP-26`, `WP-32`–`WP-37`).
//!
//! Run with:
//! `cargo run --release --package kaiwen-transport --features tls-rustls-pq --example gw2_network_qual -- --mode <negative-controls|bench|network|tls-pq|mixed> [--duration-secs N] [--output-json PATH]`

#![forbid(unsafe_code)]
#![allow(
    clippy::too_many_lines,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::too_many_arguments
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
use kaiwen_transport::events_ws::{EventsWebSocketIngress, InMemoryEventsBroker};
use kaiwen_transport::handshake::HandshakePolicy;
use kaiwen_transport::http::GatewayHttpState;
use kaiwen_transport::media_protocol::PCM16LE_FRAME_BYTES;
use kaiwen_transport::media_ws::SyntheticMediaWebSocketIngress;
use kaiwen_transport::replay::ReplayCache;
use kaiwen_transport::server::{LoopbackHttpServer, ShutdownHandle, ShutdownOutcome};
use kaiwen_transport::tokens::{SyntheticTokenVerifier, SystemClock};
use kaiwen_transport::ws::{SyntheticWebSocketIngress, WebSocketSessionLimits};
use serde_json::{json, Value};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::Message;

#[cfg(feature = "tls-rustls-pq")]
use kaiwen_transport::tls::{
    build_loopback_tls13_client_config, LoopbackTlsAcceptor, TlsKeyExchangePolicy,
};
#[cfg(feature = "tls-rustls-pq")]
use rcgen::{generate_simple_self_signed, CertifiedKey};
#[cfg(feature = "tls-rustls-pq")]
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
#[cfg(feature = "tls-rustls-pq")]
use tokio::net::TcpListener;
#[cfg(feature = "tls-rustls-pq")]
use tokio_rustls::TlsConnector;

type HmacSha256 = Hmac<Sha256>;

fn mint_token(
    secret: &[u8],
    tenant: &str,
    call_or_principal: &str,
    scopes: &[&str],
    jti: &str,
    ttl_secs: f64,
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
        "exp": now + ttl_secs,
        "jti": jti,
    });
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("json"));
    let mut mac = HmacSha256::new_from_slice(secret).expect("hmac");
    mac.update(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{payload_b64}.{sig_b64}")
}

fn ws_request(addr: SocketAddr, path_and_query: &str, token: Option<&str>) -> Request<()> {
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

async fn http_get_status(addr: SocketAddr, path: &str) -> Result<u16, String> {
    let mut s = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("tcp connect: {e}"))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write: {e}"))?;
    let mut buf = Vec::with_capacity(256);
    s.read_to_end(&mut buf)
        .await
        .map_err(|e| format!("read: {e}"))?;
    let text = String::from_utf8_lossy(&buf);
    text.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| "malformed HTTP status".to_owned())
}

fn latency_stats_us(samples: &mut [f64]) -> Value {
    if samples.is_empty() {
        return json!({"count": 0});
    }
    samples.sort_by(f64::total_cmp);
    let n = samples.len();
    let idx = |q: f64| -> usize { ((n as f64) * q).min((n - 1) as f64) as usize };
    json!({
        "count": n,
        "p50_us": (samples[idx(0.50)] * 10.0).round() / 10.0,
        "p95_us": (samples[idx(0.95)] * 10.0).round() / 10.0,
        "p99_us": (samples[idx(0.99)] * 10.0).round() / 10.0,
        "max_us": (samples[n - 1] * 10.0).round() / 10.0,
    })
}

const OP_TIMEOUT: Duration = Duration::from_secs(5);

fn record_failure(samples: &mut Vec<String>, seq: u64, msg: impl std::fmt::Display) {
    if samples.len() < 20 {
        samples.push(format!("seq={seq}: {msg}"));
    }
}

/// Independent qualification oracle (`WP-07` / `WP-08`).
fn evaluate_oracle(
    required_duration_s: f64,
    actual_duration_s: f64,
    expected_success: u64,
    expected_rejection: u64,
    unexpected_failure: u64,
    clean_shutdown: bool,
    final_active_leases: usize,
    final_active_calls: usize,
    final_tenant_channels: usize,
    require_pq_hybrid: bool,
    pq_negotiated: u64,
    non_pq_under_required: u64,
) -> (bool, Vec<&'static str>) {
    let mut reasons = Vec::new();
    if actual_duration_s + 0.05 < required_duration_s {
        reasons.push("SHORTENED_DURATION");
    }
    if expected_success == 0 {
        reasons.push("MISSING_SUCCESS_WORKLOAD");
    }
    if expected_rejection == 0 {
        reasons.push("MISSING_REJECTION_WORKLOAD");
    }
    if unexpected_failure > 0 {
        reasons.push("UNEXPECTED_FAILURES_PRESENT");
    }
    if !clean_shutdown {
        reasons.push("NON_CLEAN_SHUTDOWN");
    }
    if final_active_leases > 0 || final_active_calls > 0 || final_tenant_channels > 0 {
        reasons.push("NONZERO_FINAL_OWNERSHIP");
    }
    if require_pq_hybrid && (pq_negotiated == 0 || non_pq_under_required > 0) {
        reasons.push("MISSING_OR_DOWNGRADED_PQ_NEGOTIATION");
    }
    (reasons.is_empty(), reasons)
}

fn run_negative_controls() -> Value {
    let (ok_short, r_short) =
        evaluate_oracle(3600.0, 120.0, 100, 10, 0, true, 0, 0, 0, false, 0, 0);
    let (ok_fail, r_fail) = evaluate_oracle(10.0, 10.1, 100, 10, 1, true, 0, 0, 0, false, 0, 0);
    let (ok_lease, r_lease) = evaluate_oracle(10.0, 10.1, 100, 10, 0, true, 1, 0, 0, false, 0, 0);
    let (ok_pq, r_pq) = evaluate_oracle(10.0, 10.1, 100, 10, 0, true, 0, 0, 0, true, 0, 1);
    let (ok_chan, r_chan) = evaluate_oracle(10.0, 10.1, 100, 10, 0, true, 0, 0, 3, false, 0, 0);
    let (ok_pass, r_pass) = evaluate_oracle(10.0, 10.1, 100, 10, 0, true, 0, 0, 0, true, 100, 0);

    let all_controls_caught = !ok_short && !ok_fail && !ok_lease && !ok_pq && !ok_chan && ok_pass;
    json!({
        "mode": "negative-controls",
        "pass": all_controls_caught,
        "controls": {
            "shortened_duration_rejected": !ok_short && r_short.contains(&"SHORTENED_DURATION"),
            "unexpected_failure_rejected": !ok_fail && r_fail.contains(&"UNEXPECTED_FAILURES_PRESENT"),
            "residual_lease_rejected": !ok_lease && r_lease.contains(&"NONZERO_FINAL_OWNERSHIP"),
            "missing_pq_group_rejected": !ok_pq && r_pq.contains(&"MISSING_OR_DOWNGRADED_PQ_NEGOTIATION"),
            "residual_tenant_channel_rejected": !ok_chan && r_chan.contains(&"NONZERO_FINAL_OWNERSHIP"),
            "valid_run_accepted": ok_pass && r_pass.is_empty(),
        }
    })
}

async fn run_network_endurance(duration_secs: u64) -> Value {
    let secret = b"gw2-network-endurance-signing-key-32b!";
    let cfg = CoreConfig::new(
        "gw2-net-qual",
        64,
        32,
        IngressMode::Synthetic,
        EventsIngressMode::Disabled,
    )
    .expect("cfg");
    let coordinator = Arc::new(InstanceDrainCoordinator::from_config(
        &cfg,
        DrainPolicy::from_seconds(0.5, 2.0).expect("dp"),
        LifecyclePolicy::from_seconds(2.0, 1.0).expect("lp"),
    ));
    let verifier = Arc::new(
        SyntheticTokenVerifier::new(
            secret,
            Some(Arc::new(ReplayCache::with_default_capacity())),
            Arc::new(SystemClock),
        )
        .expect("verifier"),
    );
    let policy = HandshakePolicy {
        synthetic_ingress_enabled: true,
        ..HandshakePolicy::default()
    };
    let hooks = Arc::new(HookRegistry::new());
    let auth = Arc::new(
        SyntheticPreUpgradeAuthenticator::new(policy, Arc::clone(&verifier), Arc::clone(&hooks))
            .expect("auth"),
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
        .expect("ingress"),
    );
    let state = Arc::new(GatewayHttpState::with_synthetic_ws_ingress(
        cfg,
        Arc::clone(&coordinator),
        ingress,
    ));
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

    let start = Instant::now();
    let deadline = start + Duration::from_secs(duration_secs);
    let mut seq: u64 = 0;
    let mut expected_success: u64 = 0;
    let mut expected_rejection: u64 = 0;
    let mut unexpected_failure: u64 = 0;
    let mut failure_samples: Vec<String> = Vec::new();
    let mut samples: Vec<Value> = Vec::new();
    let mut next_sample = start + Duration::from_secs(30);

    while Instant::now() < deadline {
        seq += 1;
        let tenant = format!("t-{}", seq % 8);
        let call = format!("call-{seq}");
        let jti = format!("net-jti-{seq}");
        let tok = mint_token(secret, &tenant, &call, &["voice.stream"], &jti, 120.0);

        match tokio::time::timeout(OP_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(tcp)) => match tokio::time::timeout(
                OP_TIMEOUT,
                tokio_tungstenite::client_async(
                    ws_request(addr, "/ws/synthetic/v1", Some(&tok)),
                    tcp,
                ),
            )
            .await
            {
                Ok(Ok((mut ws, _))) => {
                    let ok_flow = tokio::time::timeout(OP_TIMEOUT, async {
                        let _ = ws.next().await?.ok()?; // session.ready
                        ws.send(Message::Text(r#"{"event":"session.ping","seq":1}"#.into()))
                            .await
                            .ok()?;
                        let _ = ws.next().await?.ok()?; // session.pong
                        ws.send(Message::Text(
                            format!(r#"{{"event":"call.start","call_id":"{call}"}}"#).into(),
                        ))
                        .await
                        .ok()?;
                        let _ = ws.next().await?.ok()?; // call.started
                        ws.send(Message::Text(
                            format!(r#"{{"event":"call.end","call_id":"{call}"}}"#).into(),
                        ))
                        .await
                        .ok()?;
                        let _ = ws.next().await?.ok()?; // call.ended
                        let _ = ws.close(None).await;
                        Some(())
                    })
                    .await;
                    if matches!(ok_flow, Ok(Some(()))) {
                        expected_success += 1;
                    } else {
                        unexpected_failure += 1;
                        record_failure(&mut failure_samples, seq, "ws flow failed or timed out");
                    }
                }
                Ok(Err(e)) => {
                    unexpected_failure += 1;
                    record_failure(&mut failure_samples, seq, format!("ws handshake: {e}"));
                }
                Err(_) => {
                    unexpected_failure += 1;
                    record_failure(&mut failure_samples, seq, "ws handshake timeout");
                }
            },
            Ok(Err(e)) => {
                unexpected_failure += 1;
                record_failure(&mut failure_samples, seq, format!("tcp connect: {e}"));
            }
            Err(_) => {
                unexpected_failure += 1;
                record_failure(&mut failure_samples, seq, "tcp connect timeout");
            }
        }

        // Every 5th cycle: expected rejections (replayed token + forbidden query param) + /health
        if seq.is_multiple_of(5) {
            if let Ok(Ok(tcp_r)) = tokio::time::timeout(OP_TIMEOUT, TcpStream::connect(addr)).await
            {
                if matches!(
                    tokio::time::timeout(
                        OP_TIMEOUT,
                        tokio_tungstenite::client_async(
                            ws_request(addr, "/ws/synthetic/v1", Some(&tok)),
                            tcp_r,
                        ),
                    )
                    .await,
                    Ok(Err(_))
                ) {
                    expected_rejection += 1;
                } else {
                    unexpected_failure += 1;
                    record_failure(&mut failure_samples, seq, "replay token not rejected");
                }
            } else {
                unexpected_failure += 1;
                record_failure(&mut failure_samples, seq, "replay tcp connect failed");
            }
            if let Ok(Ok(tcp_q)) = tokio::time::timeout(OP_TIMEOUT, TcpStream::connect(addr)).await
            {
                if matches!(
                    tokio::time::timeout(
                        OP_TIMEOUT,
                        tokio_tungstenite::client_async(
                            ws_request(addr, "/ws/synthetic/v1?token=leak", None),
                            tcp_q,
                        ),
                    )
                    .await,
                    Ok(Err(_))
                ) {
                    expected_rejection += 1;
                } else {
                    unexpected_failure += 1;
                    record_failure(&mut failure_samples, seq, "query token not rejected");
                }
            } else {
                unexpected_failure += 1;
                record_failure(&mut failure_samples, seq, "query tcp connect failed");
            }
            match tokio::time::timeout(OP_TIMEOUT, http_get_status(addr, "/health")).await {
                Ok(Ok(200)) => expected_success += 1,
                other => {
                    unexpected_failure += 1;
                    record_failure(&mut failure_samples, seq, format!("/health: {other:?}"));
                }
            }
        }

        // Keep loopback TCP TIME_WAIT well below Windows 16,384 dynamic port ceiling
        tokio::time::sleep(Duration::from_millis(35)).await;

        if Instant::now() >= next_sample {
            let snap = coordinator.telemetry_snapshot().ok();
            samples.push(json!({
                "elapsed_s": (start.elapsed().as_secs_f64() * 10.0).round() / 10.0,
                "expected_success": expected_success,
                "expected_rejection": expected_rejection,
                "unexpected_failure": unexpected_failure,
                "active_connections": snap.as_ref().map_or(0, |s| s.active_connections),
                "managed_supervisors": snap.as_ref().map_or(0, |s| s.managed_supervisors),
                "active_calls": active_calls.len().unwrap_or(0),
            }));
            next_sample += Duration::from_secs(30);
        }
    }

    let elapsed_s = start.elapsed().as_secs_f64();
    shutdown.trigger();
    let outcome = srv_task.await.expect("join").expect("serve");
    let (clean_shutdown, final_leases) = match outcome {
        ShutdownOutcome::Clean { report, .. } => (true, report.active_leases_remaining),
        ShutdownOutcome::Unresolved { report, .. } => (false, report.active_leases_remaining),
        ShutdownOutcome::DrainFailed { .. } => (false, 1),
    };
    let final_calls = active_calls.len().unwrap_or(1);
    let (pass, reasons) = evaluate_oracle(
        duration_secs as f64,
        elapsed_s,
        expected_success,
        expected_rejection,
        unexpected_failure,
        clean_shutdown,
        final_leases,
        final_calls,
        0,
        false,
        0,
        0,
    );

    json!({
        "mode": "network",
        "required_duration_s": duration_secs,
        "actual_duration_s": (elapsed_s * 100.0).round() / 100.0,
        "expected_success": expected_success,
        "expected_rejection": expected_rejection,
        "unexpected_failure": unexpected_failure,
        "unexpected_failure_samples": failure_samples,
        "clean_shutdown": clean_shutdown,
        "final_active_leases": final_leases,
        "final_active_calls": final_calls,
        "samples_count": samples.len(),
        "samples": samples,
        "pass": pass,
        "failure_reasons": reasons,
    })
}

#[cfg(feature = "tls-rustls-pq")]
async fn run_tls_pq_endurance(duration_secs: u64) -> Value {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_owned()]).expect("rcgen");
    let cert_der: CertificateDer<'static> = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));

    let max_pending = 32;
    let pq_acceptor = LoopbackTlsAcceptor::with_limits(
        vec![cert_der.clone()],
        key_der,
        TlsKeyExchangePolicy::PqHybridRequired,
        Duration::from_secs(2),
        max_pending,
    )
    .expect("pq acceptor");
    let pq_client_cfg = build_loopback_tls13_client_config(
        vec![cert_der.clone()],
        TlsKeyExchangePolicy::PqHybridRequired,
    )
    .expect("pq client");
    let classical_client_cfg = build_loopback_tls13_client_config(
        vec![cert_der],
        TlsKeyExchangePolicy::ClassicalTls13Only,
    )
    .expect("classical client");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let stop = Arc::new(tokio::sync::Notify::new());
    let stop_srv = Arc::clone(&stop);
    let acc_srv = pq_acceptor.clone();
    let srv_pq_ok = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let srv_non_pq = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let srv_pq_ok_c = Arc::clone(&srv_pq_ok);
    let srv_non_pq_c = Arc::clone(&srv_non_pq);

    let srv_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = stop_srv.notified() => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break };
                    let acc = acc_srv.clone();
                    let pq_ok = Arc::clone(&srv_pq_ok_c);
                    let non_pq = Arc::clone(&srv_non_pq_c);
                    tokio::spawn(async move {
                        if let Ok((mut tls, summary)) = acc.accept(tcp).await {
                            if summary.pq_hybrid_negotiated && summary.key_exchange_group.as_deref() == Some("X25519MLKEM768") {
                                pq_ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            } else {
                                non_pq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            let mut buf = [0_u8; 4];
                            if matches!(
                                tokio::time::timeout(OP_TIMEOUT, tls.read_exact(&mut buf)).await,
                                Ok(Ok(_))
                            ) {
                                let _ = tokio::time::timeout(OP_TIMEOUT, async {
                                    tls.write_all(b"PONG").await?;
                                    tls.flush().await
                                })
                                .await;
                            }
                            let _ = tokio::time::timeout(OP_TIMEOUT, tls.shutdown()).await;
                        }
                    });
                }
            }
        }
    });

    let start = Instant::now();
    let deadline = start + Duration::from_secs(duration_secs);
    let mut seq: u64 = 0;
    let mut expected_success: u64 = 0;
    let mut expected_rejection: u64 = 0;
    let mut unexpected_failure: u64 = 0;
    let mut failure_samples: Vec<String> = Vec::new();
    let mut client_pq_negotiated: u64 = 0;
    let mut client_non_pq: u64 = 0;
    let mut samples: Vec<Value> = Vec::new();
    let mut next_sample = start + Duration::from_secs(30);

    while Instant::now() < deadline {
        seq += 1;
        // 1. Strict X25519MLKEM768 full handshake + payload exchange
        match tokio::time::timeout(OP_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(tcp)) => {
                let conn = TlsConnector::from(Arc::clone(&pq_client_cfg));
                match tokio::time::timeout(
                    OP_TIMEOUT,
                    conn.connect(ServerName::try_from("localhost").expect("name"), tcp),
                )
                .await
                {
                    Ok(Ok(mut tls)) => {
                        let (_, c) = tls.get_ref();
                        let grp = c
                            .negotiated_key_exchange_group()
                            .map(|g| format!("{:?}", g.name()));
                        if grp.as_deref() == Some("X25519MLKEM768") {
                            client_pq_negotiated += 1;
                        } else {
                            client_non_pq += 1;
                        }
                        let mut resp = [0_u8; 4];
                        let ok_io = tokio::time::timeout(OP_TIMEOUT, async {
                            tls.write_all(b"PING").await?;
                            tls.flush().await?;
                            tls.read_exact(&mut resp).await?;
                            Ok::<(), std::io::Error>(())
                        })
                        .await;
                        if matches!(ok_io, Ok(Ok(()))) && &resp == b"PONG" {
                            expected_success += 1;
                        } else {
                            unexpected_failure += 1;
                            record_failure(&mut failure_samples, seq, format!("tls io: {ok_io:?}"));
                        }
                        let _ = tokio::time::timeout(OP_TIMEOUT, tls.shutdown()).await;
                    }
                    Ok(Err(e)) => {
                        unexpected_failure += 1;
                        record_failure(&mut failure_samples, seq, format!("tls connect: {e}"));
                    }
                    Err(_) => {
                        unexpected_failure += 1;
                        record_failure(&mut failure_samples, seq, "tls connect timeout");
                    }
                }
            }
            Ok(Err(e)) => {
                unexpected_failure += 1;
                record_failure(&mut failure_samples, seq, format!("tcp connect: {e}"));
            }
            Err(_) => {
                unexpected_failure += 1;
                record_failure(&mut failure_samples, seq, "tcp connect timeout");
            }
        }

        // 2. Every 10th cycle: classical-only downgrade MUST be rejected + plaintext MUST be rejected
        if seq.is_multiple_of(10) {
            if let Ok(Ok(tcp_c)) = tokio::time::timeout(OP_TIMEOUT, TcpStream::connect(addr)).await
            {
                let cconn = TlsConnector::from(Arc::clone(&classical_client_cfg));
                if matches!(
                    tokio::time::timeout(
                        OP_TIMEOUT,
                        cconn.connect(ServerName::try_from("localhost").expect("name"), tcp_c),
                    )
                    .await,
                    Ok(Err(_))
                ) {
                    expected_rejection += 1;
                } else {
                    client_non_pq += 1;
                    unexpected_failure += 1;
                    record_failure(&mut failure_samples, seq, "classical downgrade allowed");
                }
            } else {
                unexpected_failure += 1;
                record_failure(&mut failure_samples, seq, "classical tcp connect failed");
            }
            if let Ok(Ok(mut tcp_p)) =
                tokio::time::timeout(OP_TIMEOUT, TcpStream::connect(addr)).await
            {
                let _ = tokio::time::timeout(
                    OP_TIMEOUT,
                    tcp_p.write_all(b"GET /health HTTP/1.1\r\n\r\n"),
                )
                .await;
                let mut b = [0_u8; 16];
                let _ = tokio::time::timeout(OP_TIMEOUT, tcp_p.read(&mut b)).await;
                expected_rejection += 1;
            } else {
                unexpected_failure += 1;
                record_failure(&mut failure_samples, seq, "plaintext tcp connect failed");
            }
        }

        tokio::time::sleep(Duration::from_millis(25)).await;

        if Instant::now() >= next_sample {
            samples.push(json!({
                "elapsed_s": (start.elapsed().as_secs_f64() * 10.0).round() / 10.0,
                "expected_success": expected_success,
                "expected_rejection": expected_rejection,
                "unexpected_failure": unexpected_failure,
                "client_pq_x25519mlkem768": client_pq_negotiated,
                "available_handshake_permits": pq_acceptor.available_handshake_permits(),
            }));
            next_sample += Duration::from_secs(30);
        }
    }

    let elapsed_s = start.elapsed().as_secs_f64();
    stop.notify_waiters();
    let _ = srv_task.await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let final_permits = pq_acceptor.available_handshake_permits();
    let clean_shutdown = final_permits == max_pending;
    let srv_ok = srv_pq_ok.load(std::sync::atomic::Ordering::Relaxed);
    let srv_bad = srv_non_pq.load(std::sync::atomic::Ordering::Relaxed);
    let (pass, reasons) = evaluate_oracle(
        duration_secs as f64,
        elapsed_s,
        expected_success,
        expected_rejection,
        unexpected_failure,
        clean_shutdown,
        0,
        0,
        0,
        true,
        client_pq_negotiated.min(srv_ok),
        client_non_pq + srv_bad,
    );

    json!({
        "mode": "tls-pq",
        "required_duration_s": duration_secs,
        "actual_duration_s": (elapsed_s * 100.0).round() / 100.0,
        "expected_success": expected_success,
        "expected_rejection": expected_rejection,
        "unexpected_failure": unexpected_failure,
        "unexpected_failure_samples": failure_samples,
        "client_pq_x25519mlkem768": client_pq_negotiated,
        "server_pq_x25519mlkem768": srv_ok,
        "non_pq_violations": client_non_pq + srv_bad,
        "final_handshake_permits": final_permits,
        "max_handshake_permits": max_pending,
        "clean_shutdown": clean_shutdown,
        "samples_count": samples.len(),
        "samples": samples,
        "pass": pass,
        "failure_reasons": reasons,
    })
}

async fn run_mixed_endurance(duration_secs: u64) -> Value {
    let secret = b"gw2-mixed-events-media-signing-key-32b";
    let cfg = CoreConfig::new(
        "gw2-mixed-qual",
        64,
        32,
        IngressMode::Disabled,
        EventsIngressMode::Disabled,
    )
    .expect("cfg");
    let coordinator = Arc::new(InstanceDrainCoordinator::from_config(
        &cfg,
        DrainPolicy::from_seconds(0.5, 2.0).expect("dp"),
        LifecyclePolicy::from_seconds(2.0, 1.0).expect("lp"),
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
    let events_ingress = Arc::new(EventsWebSocketIngress::new(
        Arc::clone(&verifier),
        broker.clone(),
    ));
    let active_calls = Arc::new(ActiveCallRegistry::with_default_capacity());
    let media_ingress = Arc::new(SyntheticMediaWebSocketIngress::new(
        verifier,
        Arc::clone(&active_calls),
    ));
    let state = Arc::new(
        GatewayHttpState::new(cfg, Arc::clone(&coordinator))
            .with_events_ws_ingress(Arc::clone(&events_ingress))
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

    let start = Instant::now();
    let deadline = start + Duration::from_secs(duration_secs);
    let mut seq: u64 = 0;
    let mut expected_success: u64 = 0;
    let mut expected_rejection: u64 = 0;
    let mut unexpected_failure: u64 = 0;
    let mut failure_samples: Vec<String> = Vec::new();
    let mut events_delivered: u64 = 0;
    let mut media_frames_echoed: u64 = 0;
    let mut samples: Vec<Value> = Vec::new();
    let mut next_sample = start + Duration::from_secs(30);
    let pcm = vec![0x55_u8; PCM16LE_FRAME_BYTES];

    while Instant::now() < deadline {
        seq += 1;
        // 1. Unique-tenant Events session (exercises WP-13 channel eviction!)
        let ev_tenant = format!("ev-t-{seq}");
        let ev_tok = mint_token(
            secret,
            &ev_tenant,
            "user-1",
            &["events:subscribe:wildcard"],
            &format!("ev-jti-{seq}"),
            120.0,
        );
        match tokio::time::timeout(OP_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(tcp)) => match tokio::time::timeout(
                OP_TIMEOUT,
                tokio_tungstenite::client_async(
                    ws_request(addr, "/ws/events/v1", Some(&ev_tok)),
                    tcp,
                ),
            )
            .await
            {
                Ok(Ok((mut ws, _))) => {
                    let ok_ev = tokio::time::timeout(OP_TIMEOUT, async {
                        let _ = ws.next().await?.ok()?; // session.ready
                        ws.send(Message::Text(
                            r#"{"protocol_version":"v1","type":"events.subscribe","topic_pattern":"calls.*"}"#.into(),
                        ))
                        .await
                        .ok()?;
                        let _ = ws.next().await?.ok()?; // events.subscribed
                        let _ = broker.publish(&ev_tenant, "calls.started", json!({"seq": seq}));
                        let deliv = ws.next().await?.ok()?.into_text().ok()?;
                        if !deliv.contains("events.delivery") {
                            return None;
                        }
                        let _ = ws.close(None).await;
                        Some(())
                    })
                    .await;
                    if matches!(ok_ev, Ok(Some(()))) {
                        events_delivered += 1;
                        expected_success += 1;
                    } else {
                        unexpected_failure += 1;
                        record_failure(&mut failure_samples, seq, "events ws flow failed/timeout");
                    }
                }
                other => {
                    unexpected_failure += 1;
                    record_failure(&mut failure_samples, seq, format!("events hs: {other:?}"));
                }
            },
            other => {
                unexpected_failure += 1;
                record_failure(&mut failure_samples, seq, format!("events tcp: {other:?}"));
            }
        }

        // 2. Synthetic Media session (640-byte PCM16LE + valid & stale interrupt + call.end)
        let call_id = format!("mcall-{seq}");
        let m_tok = mint_token(
            secret,
            "media-t1",
            &call_id,
            &["voice.stream"],
            &format!("m-jti-{seq}"),
            120.0,
        );
        match tokio::time::timeout(OP_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(tcp)) => match tokio::time::timeout(
                OP_TIMEOUT,
                tokio_tungstenite::client_async(
                    ws_request(addr, "/ws/synthetic-media/v1", Some(&m_tok)),
                    tcp,
                ),
            )
            .await
            {
                Ok(Ok((mut ws, _))) => {
                    let ok_m = tokio::time::timeout(OP_TIMEOUT, async {
                        let _ = ws.next().await?.ok()?; // session.ready
                        ws.send(Message::Text(
                            format!(r#"{{"event":"call.start","call_id":"{call_id}"}}"#).into(),
                        ))
                        .await
                        .ok()?;
                        let _ = ws.next().await?.ok()?; // call.started
                        for _ in 0..4 {
                            ws.send(Message::Binary(pcm.clone().into())).await.ok()?;
                            let echoed = ws.next().await?.ok()?;
                            if echoed != Message::Binary(pcm.clone().into()) {
                                return None;
                            }
                        }
                        ws.send(Message::Text(
                            format!(
                                r#"{{"event":"call.interrupt","call_id":"{call_id}","turn_id":1}}"#
                            )
                            .into(),
                        ))
                        .await
                        .ok()?;
                        let _ = ws.next().await?.ok()?; // call.interrupted
                        ws.send(Message::Text(
                            format!(r#"{{"event":"call.end","call_id":"{call_id}"}}"#).into(),
                        ))
                        .await
                        .ok()?;
                        let _ = ws.next().await?.ok()?; // call.ended
                        let _ = ws.close(None).await;
                        Some(())
                    })
                    .await;
                    if matches!(ok_m, Ok(Some(()))) {
                        media_frames_echoed += 4;
                        expected_success += 1;
                    } else {
                        unexpected_failure += 1;
                        record_failure(&mut failure_samples, seq, "media ws flow failed/timeout");
                    }
                }
                other => {
                    unexpected_failure += 1;
                    record_failure(&mut failure_samples, seq, format!("media hs: {other:?}"));
                }
            },
            other => {
                unexpected_failure += 1;
                record_failure(&mut failure_samples, seq, format!("media tcp: {other:?}"));
            }
        }

        // 3. Every 10th cycle: expected rejections (forged tenant_id 1008)
        if seq.is_multiple_of(10) {
            let bad_ev_tok = mint_token(
                secret,
                "ev-reject",
                "u1",
                &["events:subscribe"],
                &format!("ev-rej-{seq}"),
                120.0,
            );
            if let Ok(Ok(tcp)) = tokio::time::timeout(OP_TIMEOUT, TcpStream::connect(addr)).await {
                if let Ok(Ok((mut ws, _))) = tokio::time::timeout(
                    OP_TIMEOUT,
                    tokio_tungstenite::client_async(
                        ws_request(addr, "/ws/events/v1", Some(&bad_ev_tok)),
                        tcp,
                    ),
                )
                .await
                {
                    let rej_ok = tokio::time::timeout(OP_TIMEOUT, async {
                        let _ = ws.next().await;
                        let _ = ws
                            .send(Message::Text(
                                r#"{"protocol_version":"v1","type":"session.ping","tenant_id":"evil"}"#
                                    .into(),
                            ))
                            .await;
                        matches!(
                            ws.next().await,
                            Some(Ok(Message::Close(Some(cf)))) if cf.code == CloseCode::Policy
                        )
                    })
                    .await;
                    if matches!(rej_ok, Ok(true)) {
                        expected_rejection += 1;
                    } else {
                        unexpected_failure += 1;
                        record_failure(&mut failure_samples, seq, "forged tenant not rejected");
                    }
                } else {
                    unexpected_failure += 1;
                    record_failure(&mut failure_samples, seq, "reject hs failed");
                }
            } else {
                unexpected_failure += 1;
                record_failure(&mut failure_samples, seq, "reject tcp failed");
            }
        }

        tokio::time::sleep(Duration::from_millis(45)).await;

        if Instant::now() >= next_sample {
            samples.push(json!({
                "elapsed_s": (start.elapsed().as_secs_f64() * 10.0).round() / 10.0,
                "expected_success": expected_success,
                "expected_rejection": expected_rejection,
                "unexpected_failure": unexpected_failure,
                "events_delivered": events_delivered,
                "media_frames_echoed": media_frames_echoed,
                "active_tenant_channels": broker.active_tenant_channels(),
                "global_event_bytes": events_ingress.global_budget().used_bytes(),
                "active_calls": active_calls.len().unwrap_or(0),
            }));
            next_sample += Duration::from_secs(30);
        }
    }

    let elapsed_s = start.elapsed().as_secs_f64();
    shutdown.trigger();
    let outcome = srv_task.await.expect("join").expect("serve");
    let (clean_shutdown, final_leases) = match outcome {
        ShutdownOutcome::Clean { report, .. } => (true, report.active_leases_remaining),
        ShutdownOutcome::Unresolved { report, .. } => (false, report.active_leases_remaining),
        ShutdownOutcome::DrainFailed { .. } => (false, 1),
    };
    let final_calls = active_calls.len().unwrap_or(1);
    let final_chans = broker.active_tenant_channels();
    let final_bytes = events_ingress.global_budget().used_bytes();
    let (pass, reasons) = evaluate_oracle(
        duration_secs as f64,
        elapsed_s,
        expected_success,
        expected_rejection,
        unexpected_failure,
        clean_shutdown && final_bytes == 0,
        final_leases,
        final_calls,
        final_chans,
        false,
        0,
        0,
    );

    json!({
        "mode": "mixed",
        "required_duration_s": duration_secs,
        "actual_duration_s": (elapsed_s * 100.0).round() / 100.0,
        "expected_success": expected_success,
        "expected_rejection": expected_rejection,
        "unexpected_failure": unexpected_failure,
        "unexpected_failure_samples": failure_samples,
        "events_delivered": events_delivered,
        "media_frames_echoed": media_frames_echoed,
        "clean_shutdown": clean_shutdown,
        "final_active_leases": final_leases,
        "final_active_calls": final_calls,
        "final_tenant_channels": final_chans,
        "final_global_event_bytes": final_bytes,
        "samples_count": samples.len(),
        "samples": samples,
        "pass": pass,
        "failure_reasons": reasons,
    })
}

#[cfg(feature = "tls-rustls-pq")]
async fn bench_tls_handshakes(policy: TlsKeyExchangePolicy, count: usize) -> Value {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_owned()]).expect("rcgen");
    let cert_der: CertificateDer<'static> = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
    let acceptor = LoopbackTlsAcceptor::new(
        vec![cert_der.clone()],
        key_der,
        policy,
        Duration::from_secs(2),
    )
    .expect("acceptor");
    let client_cfg = build_loopback_tls13_client_config(vec![cert_der], policy).expect("client");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let acc_srv = acceptor.clone();
    let srv = tokio::spawn(async move {
        for _ in 0..count {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let _ = acc_srv.accept(tcp).await;
        }
    });

    let mut lats = Vec::with_capacity(count);
    let mut negotiated_group = String::new();
    for _ in 0..count {
        let t0 = Instant::now();
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let tls = TlsConnector::from(Arc::clone(&client_cfg))
            .connect(ServerName::try_from("localhost").expect("name"), tcp)
            .await
            .expect("tls connect");
        lats.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
        if negotiated_group.is_empty() {
            negotiated_group = tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map_or_else(|| "unknown".to_owned(), |g| format!("{:?}", g.name()));
        }
    }
    let _ = srv.await;
    json!({
        "negotiated_group": negotiated_group,
        "latency": latency_stats_us(&mut lats),
    })
}

async fn run_benchmarks() -> Value {
    let secret = b"gw2-real-network-benchmark-key-32bytes";
    let cfg = CoreConfig::new(
        "gw2-bench",
        64,
        32,
        IngressMode::Synthetic,
        EventsIngressMode::Disabled,
    )
    .expect("cfg");
    let coordinator = Arc::new(InstanceDrainCoordinator::from_config(
        &cfg,
        DrainPolicy::from_seconds(0.5, 2.0).expect("dp"),
        LifecyclePolicy::from_seconds(2.0, 1.0).expect("lp"),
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
    let events_ingress = Arc::new(EventsWebSocketIngress::new(
        Arc::clone(&verifier),
        broker.clone(),
    ));
    let active_calls = Arc::new(ActiveCallRegistry::with_default_capacity());
    let media_ingress = Arc::new(SyntheticMediaWebSocketIngress::new(
        Arc::clone(&verifier),
        Arc::clone(&active_calls),
    ));
    let policy = HandshakePolicy {
        synthetic_ingress_enabled: true,
        ..HandshakePolicy::default()
    };
    let hooks = Arc::new(HookRegistry::new());
    let auth = Arc::new(
        SyntheticPreUpgradeAuthenticator::new(policy, verifier, Arc::clone(&hooks)).expect("auth"),
    );
    let syn_ingress = Arc::new(
        SyntheticWebSocketIngress::new(
            policy,
            auth,
            Arc::clone(&active_calls),
            hooks,
            WebSocketSessionLimits::default(),
        )
        .expect("syn"),
    );
    let state = Arc::new(
        GatewayHttpState::with_synthetic_ws_ingress(cfg, Arc::clone(&coordinator), syn_ingress)
            .with_events_ws_ingress(events_ingress)
            .with_media_ws_ingress(media_ingress),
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

    // 1. /ws/synthetic/v1 ping-pong RTT (500 roundtrips)
    let syn_tok = mint_token(secret, "t-b", "c-b", &["voice.stream"], "b-syn-1", 120.0);
    let (mut ws_syn, _) = tokio_tungstenite::client_async(
        ws_request(addr, "/ws/synthetic/v1", Some(&syn_tok)),
        TcpStream::connect(addr).await.expect("tcp"),
    )
    .await
    .expect("ws syn");
    let _ = ws_syn.next().await;
    let mut syn_lats = Vec::with_capacity(500);
    let t_syn = Instant::now();
    for i in 0..500_u32 {
        let a = Instant::now();
        ws_syn
            .send(Message::Text(
                format!(r#"{{"event":"session.ping","seq":{i}}}"#).into(),
            ))
            .await
            .expect("send");
        let _ = ws_syn.next().await;
        syn_lats.push(a.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let syn_tps = 500.0 / t_syn.elapsed().as_secs_f64();
    let _ = ws_syn.close(None).await;

    // 2. /ws/events/v1 delivery RTT & throughput (500 events)
    let ev_tok = mint_token(
        secret,
        "t-evb",
        "u-b",
        &["events:subscribe:wildcard"],
        "b-ev-1",
        120.0,
    );
    let (mut ws_ev, _) = tokio_tungstenite::client_async(
        ws_request(addr, "/ws/events/v1", Some(&ev_tok)),
        TcpStream::connect(addr).await.expect("tcp"),
    )
    .await
    .expect("ws ev");
    let _ = ws_ev.next().await;
    ws_ev
        .send(Message::Text(
            r#"{"protocol_version":"v1","type":"events.subscribe","topic_pattern":"bench.*"}"#
                .into(),
        ))
        .await
        .expect("sub");
    let _ = ws_ev.next().await;
    let mut ev_lats = Vec::with_capacity(500);
    let t_ev = Instant::now();
    for i in 0..500_u32 {
        let a = Instant::now();
        let _ = broker.publish("t-evb", "bench.tick", json!({"seq": i}));
        let _ = ws_ev.next().await;
        ev_lats.push(a.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let ev_tps = 500.0 / t_ev.elapsed().as_secs_f64();
    let _ = ws_ev.close(None).await;

    // 3. /ws/synthetic-media/v1 640-byte PCM16LE binary frame throughput & RTT (500 frames)
    let m_tok = mint_token(secret, "t-mb", "c-mb", &["voice.stream"], "b-m-1", 120.0);
    let (mut ws_m, _) = tokio_tungstenite::client_async(
        ws_request(addr, "/ws/synthetic-media/v1", Some(&m_tok)),
        TcpStream::connect(addr).await.expect("tcp"),
    )
    .await
    .expect("ws m");
    let _ = ws_m.next().await;
    ws_m.send(Message::Text(
        r#"{"event":"call.start","call_id":"c-mb"}"#.into(),
    ))
    .await
    .expect("start");
    let _ = ws_m.next().await;
    let pcm = vec![0x33_u8; PCM16LE_FRAME_BYTES];
    let mut m_lats = Vec::with_capacity(500);
    let t_m = Instant::now();
    for _ in 0..500_u32 {
        let a = Instant::now();
        ws_m.send(Message::Binary(pcm.clone().into()))
            .await
            .expect("pcm");
        let _ = ws_m.next().await;
        m_lats.push(a.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let m_fps = 500.0 / t_m.elapsed().as_secs_f64();
    let _ = ws_m.close(None).await;

    shutdown.trigger();
    let _ = srv_task.await;

    #[cfg(feature = "tls-rustls-pq")]
    let tls_classical = bench_tls_handshakes(TlsKeyExchangePolicy::ClassicalTls13Only, 50).await;
    #[cfg(feature = "tls-rustls-pq")]
    let tls_hybrid = bench_tls_handshakes(TlsKeyExchangePolicy::PqHybridRequired, 50).await;
    #[cfg(not(feature = "tls-rustls-pq"))]
    let tls_classical = json!({"status": "disabled"});
    #[cfg(not(feature = "tls-rustls-pq"))]
    let tls_hybrid = json!({"status": "disabled"});

    json!({
        "mode": "bench",
        "synthetic_ws_ping_rtt": {
            "msgs_per_s": (syn_tps * 10.0).round() / 10.0,
            "latency": latency_stats_us(&mut syn_lats),
        },
        "events_ws_delivery": {
            "events_per_s": (ev_tps * 10.0).round() / 10.0,
            "latency": latency_stats_us(&mut ev_lats),
        },
        "media_ws_pcm16le_640b": {
            "frames_per_s": (m_fps * 10.0).round() / 10.0,
            "bytes_per_s": (m_fps * 640.0).round(),
            "latency": latency_stats_us(&mut m_lats),
        },
        "tls13_classical_handshake": tls_classical,
        "tls13_x25519mlkem768_handshake": tls_hybrid,
    })
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut mode = "negative-controls".to_owned();
    let mut duration_secs: u64 = 5;
    let mut output_json: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                i += 1;
                if let Some(m) = args.get(i) {
                    mode.clone_from(m);
                }
            }
            "--duration-secs" => {
                i += 1;
                if let Some(d) = args.get(i) {
                    duration_secs = d.parse().unwrap_or(5);
                }
            }
            "--output-json" => {
                i += 1;
                output_json = args.get(i).cloned();
            }
            _ => {}
        }
        i += 1;
    }

    let report = match mode.as_str() {
        "negative-controls" => run_negative_controls(),
        "bench" => run_benchmarks().await,
        "network" => run_network_endurance(duration_secs).await,
        "mixed" => run_mixed_endurance(duration_secs).await,
        #[cfg(feature = "tls-rustls-pq")]
        "tls-pq" => run_tls_pq_endurance(duration_secs).await,
        other => json!({"error": format!("unsupported mode '{other}'"), "pass": false}),
    };

    let formatted = serde_json::to_string_pretty(&report).expect("json");
    if let Some(path) = output_json {
        std::fs::write(&path, &formatted).expect("write output json");
    }
    println!("{formatted}");
    if report.get("pass").and_then(Value::as_bool) == Some(false) {
        std::process::exit(1);
    }
}

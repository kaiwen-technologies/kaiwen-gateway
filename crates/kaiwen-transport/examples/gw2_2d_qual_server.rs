//! Reproducible `GW2.2-D` qualification loopback server for differential conformance,
//! resource-bound observation, performance benchmarking, stress, and shutdown measurement.
//!
//! Strictly loopback-only (`127.0.0.1:0`), configured via explicit environment variables
//! (no silent limit raising), using `SystemClock` and the real `LoopbackHttpServer` +
//! `SyntheticWebSocketIngress` + `InstanceDrainCoordinator` pipeline.
//!
//! Control protocol on STDIN (line-delimited):
//! - `METRICS` -> emits one `METRICS {...}` JSON snapshot of live Core & transport inventories.
//! - `SHUTDOWN` (or OS `SIGTERM`/`SIGINT` / STDIN EOF) -> triggers graceful shutdown and emits
//!   `SHUTDOWN_METRICS {...}` with stage timings and all 6 Clean-shutdown inventories before exit.

use std::env;
use std::io::{BufRead, Write};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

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
use kaiwen_transport::server::{
    LoopbackHttpServer, OsShutdownSignal, ShutdownHandle, ShutdownOutcome,
};
use kaiwen_transport::tokens::{SyntheticTokenVerifier, SystemClock};
use kaiwen_transport::ws::{SyntheticWebSocketIngress, WebSocketSessionLimits};

fn env_u32(name: &str, default: u32) -> u32 {
    env::var(name)
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(default)
}

fn env_usize(name: &str, default: usize) -> usize {
    env::var(name)
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(default)
}

fn env_u64(name: &str, default: u64) -> u64 {
    env::var(name)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default)
}

fn main() -> ExitCode {
    let worker_threads = env_usize("KAIWEN_QUAL_WORKER_THREADS", 2).clamp(1, 16);
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .enable_all()
        .build()
    else {
        eprintln!("ERROR runtime_init_failed");
        return ExitCode::from(1);
    };
    rt.block_on(run_server())
}

#[allow(clippy::too_many_lines)]
async fn run_server() -> ExitCode {
    let secret = env::var("KAIWEN_QUAL_SECRET")
        .unwrap_or_else(|_| "gw22d-qualification-loopback-secret-0123456789".to_owned());
    let max_conns = env_u32("KAIWEN_QUAL_MAX_CONNECTIONS", 64);
    let max_per_tenant = env_u32("KAIWEN_QUAL_MAX_PER_TENANT", 64);
    let max_http = env_usize("KAIWEN_QUAL_MAX_HTTP", 256);
    let max_handshakes = env_usize("KAIWEN_QUAL_MAX_HANDSHAKES", 64);
    let max_auth = env_usize("KAIWEN_QUAL_MAX_AUTH", 64);
    let replay_cap = env_usize("KAIWEN_QUAL_REPLAY_CAP", 100_000);
    let active_call_cap = env_usize("KAIWEN_QUAL_ACTIVE_CALL_CAP", 10_000);
    let idle_timeout_ms = env_u64("KAIWEN_QUAL_IDLE_TIMEOUT_MS", 30_000);
    let drain_grace_ms = env_u64("KAIWEN_QUAL_DRAIN_GRACE_MS", 500);
    let drain_timeout_ms = env_u64("KAIWEN_QUAL_DRAIN_TIMEOUT_MS", 5_000);
    let http_shutdown_ms = env_u64("KAIWEN_QUAL_HTTP_SHUTDOWN_MS", 3_000);

    let Ok(config) = CoreConfig::new(
        "gw22d-qual",
        max_conns,
        max_per_tenant,
        IngressMode::Synthetic,
        EventsIngressMode::Disabled,
    ) else {
        eprintln!("ERROR invalid_core_config");
        return ExitCode::from(1);
    };

    #[allow(clippy::cast_precision_loss)]
    let Ok(drain_policy) = DrainPolicy::from_seconds(
        (drain_grace_ms as f64) / 1000.0,
        (drain_timeout_ms as f64) / 1000.0,
    ) else {
        eprintln!("ERROR invalid_drain_policy");
        return ExitCode::from(1);
    };

    let coord = Arc::new(InstanceDrainCoordinator::from_config(
        &config,
        drain_policy,
        LifecyclePolicy::default(),
    ));
    let limits = TransportResourceLimits {
        max_concurrent_http_connections: max_http,
        max_pending_handshakes: max_handshakes,
        max_concurrent_auth_operations: max_auth,
        max_replay_cache_entries: replay_cap,
        max_active_call_reservations: active_call_cap,
        ..TransportResourceLimits::default()
    };
    let policy = HandshakePolicy {
        synthetic_ingress_enabled: true,
        enforce_call_exclusivity: true,
        enforce_replay_protection: true,
        limits,
    };
    let Ok(replay) = ReplayCache::new(replay_cap) else {
        eprintln!("ERROR invalid_replay_cache");
        return ExitCode::from(1);
    };
    let Ok(verifier) = SyntheticTokenVerifier::new(
        secret.into_bytes(),
        Some(Arc::new(replay)),
        Arc::new(SystemClock),
    ) else {
        eprintln!("ERROR invalid_verifier");
        return ExitCode::from(1);
    };
    let hooks = Arc::new(HookRegistry::new());
    let Ok(authenticator) =
        SyntheticPreUpgradeAuthenticator::new(policy, Arc::new(verifier), Arc::clone(&hooks))
    else {
        eprintln!("ERROR invalid_authenticator");
        return ExitCode::from(1);
    };
    let Ok(active_calls) = ActiveCallRegistry::new(active_call_cap) else {
        eprintln!("ERROR invalid_active_calls");
        return ExitCode::from(1);
    };
    let active_calls = Arc::new(active_calls);
    let ws_limits = WebSocketSessionLimits {
        idle_timeout: Duration::from_millis(idle_timeout_ms),
        ..WebSocketSessionLimits::default()
    };
    let Ok(ingress) = SyntheticWebSocketIngress::new(
        policy,
        Arc::new(authenticator),
        Arc::clone(&active_calls),
        hooks,
        ws_limits,
    ) else {
        eprintln!("ERROR invalid_ingress");
        return ExitCode::from(1);
    };
    let ingress = Arc::new(ingress);
    let state = Arc::new(GatewayHttpState::with_synthetic_ws_ingress(
        config,
        Arc::clone(&coord),
        Arc::clone(&ingress),
    ));

    let Ok(os_signal) = OsShutdownSignal::install() else {
        eprintln!("ERROR signal_install_failed");
        return ExitCode::from(1);
    };
    let Ok(server) =
        LoopbackHttpServer::bind(LoopbackBindTarget::ephemeral_ipv4(), Arc::clone(&state)).await
    else {
        eprintln!("ERROR bind_failed");
        return ExitCode::from(1);
    };
    let addr = server.local_addr();
    let shutdown = ShutdownHandle::new();

    let shutdown_triggered_at = Arc::new(std::sync::Mutex::new(None::<Instant>));

    let sig_shutdown = shutdown.clone();
    let sig_ts = Arc::clone(&shutdown_triggered_at);
    tokio::spawn(async move {
        os_signal.wait_and_trigger(sig_shutdown).await;
        if let Ok(mut guard) = sig_ts.lock() {
            guard.get_or_insert_with(Instant::now);
        }
    });

    // Dedicated OS thread for STDIN commands (`METRICS` and `SHUTDOWN`) so benchmarks/harnesses
    // work identically on both Windows and Linux without blocking Tokio workers.
    let stdin_shutdown = shutdown.clone();
    let stdin_coord = Arc::clone(&coord);
    let stdin_ingress = Arc::clone(&ingress);
    let stdin_calls = Arc::clone(&active_calls);
    let stdin_ts = Arc::clone(&shutdown_triggered_at);
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let Ok(cmd) = line else {
                break;
            };
            let trimmed = cmd.trim();
            if trimmed == "METRICS" {
                let snap = stdin_coord.admission_snapshot().ok();
                let active_leases = snap.as_ref().map(|s| s.active_connections);
                let active_calls_len = stdin_calls.len().ok();
                let telem = stdin_coord.telemetry_snapshot().ok();
                let managed_supervisors = stdin_coord.managed_connection_count().ok();
                let retired_supervisors = stdin_coord.retired_connection_count().ok();
                let payload = serde_json::json!({
                    "active_leases": active_leases,
                    "active_calls": active_calls_len,
                    "active_ws_tasks": stdin_ingress.active_ws_tasks(),
                    "managed_supervisors": managed_supervisors,
                    "lifetime_admissions": telem.as_ref().map(|t| t.admissions_accepted),
                    "retired_supervisors": retired_supervisors,
                    "unresolved_connections": telem.as_ref().map(|t| t.unresolved_connections),
                    "in_flight_auth_ops": stdin_ingress.in_flight_auth_operations(),
                    "in_flight_teardown_ops": stdin_ingress.in_flight_teardown_operations(),
                    "available_http_permits": stdin_ingress.available_http_connection_permits(),
                    "available_handshake_permits": stdin_ingress.available_pending_handshake_permits(),
                    "available_auth_permits": stdin_ingress.available_auth_operation_permits(),
                    "available_teardown_permits": stdin_ingress.available_teardown_operation_permits(),
                });
                println!("METRICS {payload}");
                let _ = std::io::stdout().flush();
            } else if trimmed == "SHUTDOWN" {
                if let Ok(mut guard) = stdin_ts.lock() {
                    guard.get_or_insert_with(Instant::now);
                }
                stdin_shutdown.trigger();
                break;
            }
        }
    });

    println!("LISTENING {addr}");
    let _ = std::io::stdout().flush();

    let Ok(outcome) = server
        .serve_until_shutdown_with_timeout(shutdown, Duration::from_millis(http_shutdown_ms))
        .await
    else {
        println!("SHUTDOWN_METRICS {{\"status\":\"failed\",\"reason\":\"serve_error\"}}");
        let _ = std::io::stdout().flush();
        return ExitCode::from(1);
    };
    let finished_at = Instant::now();
    let total_shutdown_ms = shutdown_triggered_at
        .lock()
        .ok()
        .and_then(|g| *g)
        .map_or(0.0, |t0| {
            finished_at.duration_since(t0).as_secs_f64() * 1000.0
        });

    let remaining_calls = active_calls.len().ok();
    let remaining_leases = coord
        .admission_snapshot()
        .ok()
        .map(|s| s.active_connections);
    let managed_supervisors = coord.managed_connection_count().ok();
    let retired_supervisors = coord.retired_connection_count().ok();
    let lifetime_admissions = coord
        .telemetry_snapshot()
        .ok()
        .map(|t| t.admissions_accepted);

    let status_json = match &outcome {
        ShutdownOutcome::Clean {
            report,
            http_teardown,
        } => serde_json::json!({
            "status": "clean",
            "total_shutdown_ms": total_shutdown_ms,
            "initial_connections": report.initial_connections,
            "managed_supervisors": managed_supervisors,
            "lifetime_admissions": lifetime_admissions,
            "retired_supervisors": retired_supervisors,
            "force_closed": report.force_closed,
            "unresolved_connections": report.unresolved_connections,
            "http_unreconciled": http_teardown.tasks_unreconciled,
            "active_calls": remaining_calls,
            "active_leases": remaining_leases,
            "active_ws_tasks": ingress.active_ws_tasks(),
            "in_flight_auth_ops": ingress.in_flight_auth_operations(),
            "in_flight_teardown_ops": ingress.in_flight_teardown_operations(),
            "available_http_permits": ingress.available_http_connection_permits(),
            "available_handshake_permits": ingress.available_pending_handshake_permits(),
            "available_auth_permits": ingress.available_auth_operation_permits(),
            "available_teardown_permits": ingress.available_teardown_operation_permits(),
        }),
        ShutdownOutcome::Unresolved {
            report,
            http_teardown,
        } => serde_json::json!({
            "status": "unresolved",
            "total_shutdown_ms": total_shutdown_ms,
            "initial_connections": report.initial_connections,
            "managed_supervisors": managed_supervisors,
            "lifetime_admissions": lifetime_admissions,
            "retired_supervisors": retired_supervisors,
            "force_closed": report.force_closed,
            "unresolved_connections": report.unresolved_connections,
            "http_unreconciled": http_teardown.tasks_unreconciled,
            "active_calls": remaining_calls,
            "active_leases": remaining_leases,
            "active_ws_tasks": ingress.active_ws_tasks(),
            "in_flight_auth_ops": ingress.in_flight_auth_operations(),
            "in_flight_teardown_ops": ingress.in_flight_teardown_operations(),
            "available_http_permits": ingress.available_http_connection_permits(),
            "available_handshake_permits": ingress.available_pending_handshake_permits(),
            "available_auth_permits": ingress.available_auth_operation_permits(),
            "available_teardown_permits": ingress.available_teardown_operation_permits(),
        }),
        ShutdownOutcome::DrainFailed { reason } => serde_json::json!({
            "status": "failed",
            "total_shutdown_ms": total_shutdown_ms,
            "reason": reason,
        }),
    };
    println!("SHUTDOWN_METRICS {status_json}");
    let _ = std::io::stdout().flush();

    if outcome.exit_code() == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

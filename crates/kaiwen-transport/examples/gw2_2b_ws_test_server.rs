//! Experimental `GW2.2-B` real-OS-process test server binary for live WebSocket `SIGTERM` tests.
//!
//! Spawns a loopback-only `LoopbackHttpServer` with opt-in `SyntheticWebSocketIngress` enabled
//! on `127.0.0.1:0`, installs `OsShutdownSignal::install()` BEFORE announcing `LISTENING`,
//! serves `/health`, `/ready`, and `/ws/synthetic/v1` until `SIGTERM`/`SIGINT`, and prints a
//! deterministic `SHUTDOWN ...` summary line before exiting `0` (clean) or `1` (unresolved/failed).

use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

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
    LoopbackHttpServer, OsShutdownSignal, ShutdownHandle, ShutdownOutcome,
};
use kaiwen_transport::tokens::{Clock, SyntheticTokenVerifier};
use kaiwen_transport::ws::{SyntheticWebSocketIngress, WebSocketSessionLimits};

const TEST_ONLY_SECRET: &[u8] = b"gw22b-process-sigterm-test-only-secret-0123456";
const FIXED_TEST_CLOCK_NOW: f64 = 1_700_000_050.0;

struct FixedTestClock;
impl Clock for FixedTestClock {
    fn now_unix_seconds(&self) -> f64 {
        FIXED_TEST_CLOCK_NOW
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    let config = CoreConfig::default();
    let coord = Arc::new(InstanceDrainCoordinator::from_config(
        &config,
        DrainPolicy::from_seconds(0.2, 2.0).expect("valid drain policy"),
        LifecyclePolicy::default(),
    ));
    let policy = HandshakePolicy {
        synthetic_ingress_enabled: true,
        enforce_call_exclusivity: true,
        enforce_replay_protection: true,
        limits: TransportResourceLimits::default(),
    };
    let replay = Arc::new(ReplayCache::with_default_capacity());
    let verifier = Arc::new(
        SyntheticTokenVerifier::new(
            TEST_ONLY_SECRET.to_vec(),
            Some(replay),
            Arc::new(FixedTestClock),
        )
        .expect("valid verifier"),
    );
    let hooks = Arc::new(HookRegistry::new());
    let authenticator = Arc::new(
        SyntheticPreUpgradeAuthenticator::new(policy, verifier, Arc::clone(&hooks))
            .expect("valid authenticator"),
    );
    let active_calls = Arc::new(ActiveCallRegistry::with_default_capacity());
    let ingress = Arc::new(
        SyntheticWebSocketIngress::new(
            policy,
            authenticator,
            Arc::clone(&active_calls),
            hooks,
            WebSocketSessionLimits::default(),
        )
        .expect("valid ingress"),
    );
    let state = Arc::new(GatewayHttpState::with_synthetic_ws_ingress(
        config,
        Arc::clone(&coord),
        Arc::clone(&ingress),
    ));

    let Ok(os_signal) = OsShutdownSignal::install() else {
        eprintln!("ERROR signal_install_failed");
        return ExitCode::from(1);
    };

    let target = LoopbackBindTarget::ephemeral_ipv4();
    let Ok(server) = LoopbackHttpServer::bind(target, Arc::clone(&state)).await else {
        eprintln!("ERROR bind_failed");
        return ExitCode::from(1);
    };
    let addr = server.local_addr();
    let shutdown = ShutdownHandle::new();
    let sig_shutdown = shutdown.clone();
    tokio::spawn(async move {
        os_signal.wait_and_trigger(sig_shutdown).await;
    });

    println!("LISTENING {addr}");
    let _ = std::io::stdout().flush();

    let Ok(outcome) = server
        .serve_until_shutdown_with_timeout(shutdown, Duration::from_secs(2))
        .await
    else {
        println!("SHUTDOWN failed reason=serve_error");
        let _ = std::io::stdout().flush();
        return ExitCode::from(1);
    };

    let remaining_calls = active_calls.len().unwrap_or(usize::MAX);
    let remaining_leases = coord
        .admission_snapshot()
        .map_or(usize::MAX, |s| s.active_connections);
    print_shutdown_summary(&outcome, remaining_calls, remaining_leases);

    if outcome.exit_code() == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn print_shutdown_summary(
    outcome: &ShutdownOutcome,
    remaining_calls: usize,
    remaining_leases: usize,
) {
    match outcome {
        ShutdownOutcome::Clean { report, .. } => {
            println!(
                "SHUTDOWN clean initial={} force_closed={} unresolved={} active_calls={} active_leases={}",
                report.initial_connections,
                report.force_closed,
                report.unresolved_connections,
                remaining_calls,
                remaining_leases
            );
        }
        ShutdownOutcome::Unresolved { report, .. } => {
            println!(
                "SHUTDOWN unresolved initial={} force_closed={} unresolved={} active_calls={} active_leases={}",
                report.initial_connections,
                report.force_closed,
                report.unresolved_connections,
                remaining_calls,
                remaining_leases
            );
        }
        ShutdownOutcome::DrainFailed { reason } => {
            println!("SHUTDOWN failed reason={reason}");
        }
    }
    let _ = std::io::stdout().flush();
}

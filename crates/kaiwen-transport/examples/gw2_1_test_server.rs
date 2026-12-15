//! Disposable test-only loopback HTTP server binary for `GW2.1` process-level `SIGTERM` tests.
//!
//! Not a production server entrypoint; Python `kaiwen-gateway==0.1.0b2` remains authoritative.

#![forbid(unsafe_code)]

use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;

use kaiwen_core::config::CoreConfig;
use kaiwen_core::draining::{DrainPolicy, InstanceDrainCoordinator};
use kaiwen_core::error::CoreError;
use kaiwen_core::identity::{
    resolve_verified_connection_context, CallAuthorizationPort, CallId, ConnectionId,
    ProviderAuthenticatorPort, ProviderId, ProviderPrincipal, ScopeSet, TenantCallBinding,
    TenantId, UntrustedConnectionClaims,
};
use kaiwen_core::lifecycle::LifecyclePolicy;
use kaiwen_core::supervisor::{CleanupOutcome, WorkerExitStatus};
use kaiwen_transport::bind::LoopbackBindTarget;
use kaiwen_transport::http::GatewayHttpState;
use kaiwen_transport::server::{
    LoopbackHttpServer, OsShutdownSignal, ShutdownHandle, ShutdownOutcome,
};

struct TestAuth;
impl ProviderAuthenticatorPort for TestAuth {
    fn authenticate_provider(
        &self,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<ProviderPrincipal, CoreError> {
        Ok(ProviderPrincipal::new(ProviderId::new("test-provider")?))
    }
}

struct TestCallAuth;
impl CallAuthorizationPort for TestCallAuth {
    fn authorize_call(
        &self,
        principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<TenantCallBinding, CoreError> {
        Ok(TenantCallBinding::new(
            principal.provider_id().clone(),
            TenantId::new("tenant-sigterm")?,
            CallId::new("call-sigterm")?,
            ScopeSet::from_strs(["voice:connect"], "allowed_scopes")?,
            None,
        ))
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let scenario = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "default".to_owned());

    if scenario == "non-loopback" {
        return match LoopbackBindTarget::parse("0.0.0.0", 8000) {
            Ok(_) => ExitCode::from(0),
            Err(err) => {
                eprintln!("BIND_REJECTED {err}");
                ExitCode::from(1)
            }
        };
    }

    let config = CoreConfig::default();
    let drain_policy = DrainPolicy::from_seconds(0.0, 2.0).expect("valid policy");
    let coordinator = Arc::new(InstanceDrainCoordinator::from_config(
        &config,
        drain_policy,
        LifecyclePolicy::default(),
    ));
    let state = Arc::new(GatewayHttpState::new(config, Arc::clone(&coordinator)));

    if scenario == "startup-failure" {
        state.mark_startup_failed();
        eprintln!("STARTUP_FAILED");
        return ExitCode::from(1);
    }

    let mut worker_handle = None;
    if scenario == "active-worker" || scenario == "unresolved-cleanup" {
        let claims = UntrustedConnectionClaims::default();
        let ctx = resolve_verified_connection_context(
            &TestAuth,
            &TestCallAuth,
            ConnectionId::new("conn-proc-1").expect("conn"),
            Some(&claims),
        )
        .expect("verified ctx");
        let sup = coordinator.admit_connection(ctx, None).expect("admit");
        if scenario == "unresolved-cleanup" {
            sup.register_cleanup(|| CleanupOutcome::FailedResourceUnresolved)
                .expect("register cleanup");
        } else {
            let guard = coordinator
                .start_workers_for_call(&sup, 1)
                .expect("start worker")
                .pop()
                .expect("guard");
            worker_handle = Some(std::thread::spawn(move || {
                guard.cancellation_token().wait_cancelled();
                let _ = guard.finish(WorkerExitStatus::Cancelled);
            }));
        }
    }

    // Synchronously install OS shutdown signal handler BEFORE printing LISTENING so an
    // immediate SIGTERM cannot race against signal registration.
    let os_signal = match OsShutdownSignal::install() {
        Ok(sig) => sig,
        Err(err) => {
            eprintln!("SIGNAL_INSTALL_ERROR {err}");
            return ExitCode::from(1);
        }
    };

    let server = match LoopbackHttpServer::bind(LoopbackBindTarget::ephemeral_ipv4(), state).await {
        Ok(s) => s,
        Err(err) => {
            eprintln!("BIND_ERROR {err}");
            return ExitCode::from(1);
        }
    };

    let shutdown = ShutdownHandle::new();
    let signal_task = tokio::spawn(os_signal.wait_and_trigger(shutdown.clone()));

    println!("LISTENING {}", server.local_addr());
    let _ = std::io::stdout().flush();

    let outcome = server.serve_until_shutdown(shutdown).await;
    signal_task.abort();

    if let Some(handle) = worker_handle {
        let _ = handle.join();
    }

    report_shutdown_outcome(outcome)
}

fn report_shutdown_outcome(
    outcome: Result<ShutdownOutcome, kaiwen_transport::error::TransportError>,
) -> ExitCode {
    match outcome {
        Ok(ShutdownOutcome::Clean { report, .. }) => {
            println!(
                "SHUTDOWN clean initial={} force_closed={} unresolved={} active_leases={}",
                report.initial_connections,
                report.force_closed,
                report.unresolved_connections,
                report.active_leases_remaining
            );
            ExitCode::from(0)
        }
        Ok(ShutdownOutcome::Unresolved { report, .. }) => {
            println!(
                "SHUTDOWN unresolved initial={} force_closed={} unresolved={} active_leases={}",
                report.initial_connections,
                report.force_closed,
                report.unresolved_connections,
                report.active_leases_remaining
            );
            ExitCode::from(1)
        }
        Ok(ShutdownOutcome::DrainFailed { reason }) => {
            eprintln!("SHUTDOWN drain_failed {reason}");
            ExitCode::from(1)
        }
        Err(err) => {
            eprintln!("SHUTDOWN serve_error {err}");
            ExitCode::from(1)
        }
    }
}

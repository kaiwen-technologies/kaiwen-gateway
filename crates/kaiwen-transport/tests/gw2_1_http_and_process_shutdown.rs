//! `GW2.1` HTTP contract parity, loopback bind security, drain safety, and real process `SIGTERM`
//! integration tests (`WP-02`–`WP-04`).

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::time::Duration;

use http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use kaiwen_core::admission::AdmissionController;
use kaiwen_core::config::CoreConfig;
use kaiwen_core::draining::{DrainPolicy, InstanceDrainCoordinator, InstanceDrainState};
use kaiwen_core::error::CoreError;
use kaiwen_core::identity::{
    resolve_verified_connection_context, resolve_verified_principal_context, CallAuthorizationPort,
    CallId, ConnectionId, PrincipalAuthorizationPort, PrincipalId, ProviderAuthenticatorPort,
    ProviderId, ProviderPrincipal, ScopeSet, TenantCallBinding, TenantId, TenantPrincipalBinding,
    UntrustedConnectionClaims, VerifiedPrincipalContext,
};
use kaiwen_core::lifecycle::LifecyclePolicy;
use kaiwen_core::supervisor::{CleanupOutcome, WorkerExitStatus};
use kaiwen_transport::bind::LoopbackBindTarget;
use kaiwen_transport::error::TransportError;
use kaiwen_transport::http::{handle_http_request, GatewayHttpState};
use kaiwen_transport::server::{
    reconcile_http_tasks, AcceptErrorDecision, AcceptErrorPolicy, AcceptErrorTracker,
    LoopbackHttpServer, ShutdownHandle, ShutdownOutcome,
};
use serde_json::Value;

struct TestAuth;
impl ProviderAuthenticatorPort for TestAuth {
    fn authenticate_provider(
        &self,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<ProviderPrincipal, CoreError> {
        Ok(ProviderPrincipal::new(ProviderId::new("prov-gw21")?))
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
            TenantId::new("tenant-gw21")?,
            CallId::new("call-gw21")?,
            ScopeSet::from_strs(["voice:connect"], "allowed_scopes")?,
            None,
        ))
    }
}

struct TestPrincipalAuth;
impl PrincipalAuthorizationPort for TestPrincipalAuth {
    fn authorize_principal(
        &self,
        principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<TenantPrincipalBinding, CoreError> {
        Ok(TenantPrincipalBinding::new(
            principal.provider_id().clone(),
            TenantId::new("tenant-gw21")?,
            PrincipalId::new("user-gw21")?,
            ScopeSet::from_strs(["events:subscribe"], "allowed_scopes")?,
        ))
    }
}

fn verified_call(conn_id: &str) -> kaiwen_core::identity::VerifiedConnectionContext {
    let claims = UntrustedConnectionClaims::default();
    resolve_verified_connection_context(
        &TestAuth,
        &TestCallAuth,
        ConnectionId::new(conn_id).unwrap(),
        Some(&claims),
    )
    .unwrap()
}

fn verified_principal(conn_id: &str) -> VerifiedPrincipalContext {
    let claims = UntrustedConnectionClaims::default();
    resolve_verified_principal_context(
        &TestAuth,
        &TestPrincipalAuth,
        ConnectionId::new(conn_id).unwrap(),
        Some(&claims),
    )
    .unwrap()
}

fn load_gw21_fixture() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
        .join("gw2_1_http_contract_v1.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("valid gw2_1_http_contract_v1.json")
}

async fn send_router_json(state: Arc<GatewayHttpState>, path: &str) -> (StatusCode, Value) {
    let req = Request::builder().uri(path).body(()).unwrap();
    let resp = handle_http_request(&state, &req);
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).expect("JSON body");
    (status, json)
}

#[tokio::test]
async fn gw21_http_contract_fixture_replay_health_ready_upgrade_and_404() {
    let fixture = load_gw21_fixture();
    assert_eq!(
        fixture["fixture_schema_version"].as_str(),
        Some("gw2.1.http.contract.v1")
    );

    let config = CoreConfig::default();
    let coord = Arc::new(InstanceDrainCoordinator::from_config(
        &config,
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::default(),
    ));
    let state = Arc::new(GatewayHttpState::new(config, Arc::clone(&coord)));

    // 1. Before startup: /health -> 503 starting, /ready -> 503 not_started.
    let (h_st, h_body) = send_router_json(Arc::clone(&state), "/health").await;
    assert_eq!(
        h_st.as_u16(),
        u16::try_from(
            fixture["health"]["before_startup"]["status_code"]
                .as_u64()
                .unwrap()
        )
        .unwrap()
    );
    assert_eq!(h_body, fixture["health"]["before_startup"]["body"]);

    let (r_st, r_body) = send_router_json(Arc::clone(&state), "/ready").await;
    assert_eq!(r_st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r_body, fixture["ready_gw2_1_implemented"][1]["body"]);

    // 2. After startup (no ingress enabled): /health -> 200 ok, /ready -> 503 ingress_disabled!
    state.mark_started();
    let (h_st2, h_body2) = send_router_json(Arc::clone(&state), "/health").await;
    assert_eq!(h_st2, StatusCode::OK);
    assert_eq!(h_body2, fixture["health"]["after_startup"]["body"]);

    let (r_st2, r_body2) = send_router_json(Arc::clone(&state), "/ready").await;
    assert_eq!(r_st2, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r_body2, fixture["ready_gw2_1_implemented"][6]["body"]);

    // 3. Upgrade: websocket rejected with 403 text/plain (including comma-separated & repeated headers).
    for req in [
        Request::builder()
            .uri("/ws/synthetic/v1")
            .header(header::UPGRADE, "websocket")
            .body(())
            .unwrap(),
        Request::builder()
            .uri("/ws/events/v1")
            .header(header::UPGRADE, "h2c, websocket")
            .body(())
            .unwrap(),
        Request::builder()
            .uri("/health")
            .header(header::UPGRADE, "h2c")
            .header(header::UPGRADE, "WebSocket")
            .body(())
            .unwrap(),
    ] {
        let up_resp = handle_http_request(&state, &req);
        assert_eq!(up_resp.status(), StatusCode::FORBIDDEN);
        assert!(up_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with(
                fixture["upgrade_rejection"]["content_type_prefix"]
                    .as_str()
                    .unwrap()
            ));
        let up_body = up_resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            std::str::from_utf8(&up_body).unwrap(),
            fixture["upgrade_rejection"]["body"].as_str().unwrap()
        );
    }

    // 4. Unknown route -> 404.
    let req404 = Request::builder()
        .uri(fixture["unknown_route"]["path"].as_str().unwrap())
        .body(())
        .unwrap();
    let r404 = handle_http_request(&state, &req404);
    assert_eq!(r404.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn gw21_http_contract_ready_precedence_and_states() {
    let fixture = load_gw21_fixture();
    // Startup failed / stopped / shutdown_failed / draining / capacity_exceeded branches.
    let s_fail = Arc::new(GatewayHttpState::new(
        CoreConfig::default(),
        Arc::new(InstanceDrainCoordinator::from_config(
            &CoreConfig::default(),
            DrainPolicy::default(),
            LifecyclePolicy::default(),
        )),
    ));
    s_fail.mark_startup_failed();
    let (_, body_startup_failed) = send_router_json(s_fail, "/ready").await;
    assert_eq!(
        body_startup_failed,
        fixture["ready_gw2_1_implemented"][0]["body"]
    );

    // Capacity exhausted -> 503 capacity_exceeded.
    let ctrl_cap = AdmissionController::with_limits(1, 1).unwrap();
    let coord_cap = Arc::new(
        InstanceDrainCoordinator::with_controller(
            ctrl_cap,
            DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
            LifecyclePolicy::default(),
        )
        .unwrap(),
    );
    let _sup = coord_cap
        .admit_connection(verified_call("conn-cap-full"), None)
        .unwrap();
    let s_cap = Arc::new(GatewayHttpState::new(
        CoreConfig::default(),
        Arc::clone(&coord_cap),
    ));
    s_cap.mark_started();
    let (_, b_cap) = send_router_json(Arc::clone(&s_cap), "/ready").await;
    assert_eq!(b_cap, fixture["ready_gw2_1_implemented"][5]["body"]);

    // Draining & stopped transitions.
    s_cap.mark_shutting_down();
    let (_, b_dr) = send_router_json(Arc::clone(&s_cap), "/ready").await;
    assert_eq!(b_dr, fixture["ready_gw2_1_implemented"][4]["body"]);

    s_cap.mark_stopped();
    let (_, body_stopped) = send_router_json(Arc::clone(&s_cap), "/ready").await;
    assert_eq!(body_stopped, fixture["ready_gw2_1_implemented"][2]["body"]);

    s_cap.mark_shutdown_failed();
    let (_, body_shutdown_failed) = send_router_json(s_cap, "/ready").await;
    assert_eq!(
        body_shutdown_failed,
        fixture["ready_gw2_1_implemented"][3]["body"]
    );
}

#[test]
fn gw21_loopback_bind_validation_rejects_wildcards_lan_and_zero_port() {
    let fixture = load_gw21_fixture();
    for valid in fixture["loopback_bind_vectors"]["valid_hosts"]
        .as_array()
        .unwrap()
    {
        let host = valid.as_str().unwrap();
        let target = LoopbackBindTarget::parse(host, 8000)
            .unwrap_or_else(|e| panic!("expected valid loopback host '{host}': {e}"));
        assert!(target.socket_addr().ip().is_loopback());
        assert_eq!(target.socket_addr().port(), 8000);
    }

    assert!(matches!(
        LoopbackBindTarget::parse("127.0.0.1", 0),
        Err(TransportError::InvalidPort { .. })
    ));

    for rejected in fixture["loopback_bind_vectors"]["rejected_hosts"]
        .as_array()
        .unwrap()
    {
        let host = rejected.as_str().unwrap();
        let err = LoopbackBindTarget::parse(host, 8000)
            .err()
            .unwrap_or_else(|| panic!("expected host '{host}' to be rejected"));
        assert!(matches!(err, TransportError::NonLoopbackBind { .. }));
        // Secret-safe: raw rejected host must not be echoed in Display/Debug.
        if !host.trim().is_empty() {
            assert!(!format!("{err}").contains(host));
            assert!(!format!("{err:?}").contains(host));
        }
    }
}

async fn raw_http_get(addr: std::net::SocketAddr, path: &str, extra_hdr: Option<&str>) -> String {
    let hdr = extra_hdr.unwrap_or("").to_owned();
    let path_owned = path.to_owned();
    tokio::task::spawn_blocking(move || raw_http_get_sync(addr, &path_owned, &hdr))
        .await
        .expect("spawn_blocking http get")
}

fn raw_http_get_sync(addr: std::net::SocketAddr, path: &str, extra_hdr: &str) -> String {
    let mut stream = std::net::TcpStream::connect(addr).expect("connect loopback");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    let req =
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{extra_hdr}\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn gw21_live_tcp_server_double_shutdown_occupied_port_and_active_worker_drain() {
    let config = CoreConfig::default();
    let coord = Arc::new(InstanceDrainCoordinator::from_config(
        &config,
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::default(),
    ));
    let state = Arc::new(GatewayHttpState::new(config, Arc::clone(&coord)));

    // Admit a test-only Core connection with a cooperative WorkerGuard.
    let sup = coord
        .admit_connection(verified_call("conn-live-w"), None)
        .unwrap();
    let guard = coord
        .start_workers_for_call(&sup, 1)
        .unwrap()
        .pop()
        .unwrap();
    let worker_thread = std::thread::spawn(move || {
        guard.cancellation_token().wait_cancelled();
        let _ = guard.finish(WorkerExitStatus::Cancelled);
    });

    let server = LoopbackHttpServer::bind(LoopbackBindTarget::ephemeral_ipv4(), Arc::clone(&state))
        .await
        .expect("bind");
    let addr = server.local_addr();

    // Port already occupied must fail closed with BindFailed.
    let dup_target = LoopbackBindTarget::parse(&addr.ip().to_string(), addr.port()).unwrap();
    let dup_state = Arc::new(GatewayHttpState::new(
        CoreConfig::default(),
        Arc::new(InstanceDrainCoordinator::from_config(
            &CoreConfig::default(),
            DrainPolicy::default(),
            LifecyclePolicy::default(),
        )),
    ));
    assert!(matches!(
        LoopbackHttpServer::bind(dup_target, dup_state).await,
        Err(TransportError::BindFailed { .. })
    ));

    let shutdown = ShutdownHandle::new();
    let sh_clone = shutdown.clone();
    let srv_task = tokio::spawn(async move { server.serve_until_shutdown(sh_clone).await });

    // Exercise live loopback HTTP /health, /ready, and Upgrade: websocket.
    let h_raw = raw_http_get(addr, "/health", None).await;
    assert!(h_raw.starts_with("HTTP/1.1 200 OK"));
    assert!(h_raw.contains(r#""status":"ok""#));

    let r_raw = raw_http_get(addr, "/ready", None).await;
    assert!(r_raw.starts_with("HTTP/1.1 503 Service Unavailable"));
    assert!(r_raw.contains(r#""reason":"ingress_disabled""#));

    let ws_raw = raw_http_get(addr, "/ws/synthetic/v1", Some("Upgrade: websocket\r\n")).await;
    assert!(ws_raw.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(ws_raw.contains("WebSocket ingress not enabled"));

    // Double shutdown trigger is idempotent.
    shutdown.trigger();
    shutdown.trigger();

    let outcome = srv_task.await.unwrap().expect("serve ok");
    worker_thread.join().expect("worker joined");
    let ShutdownOutcome::Clean { report, .. } = outcome else {
        panic!("expected clean shutdown, got {outcome:?}");
    };
    assert_eq!(report.initial_connections, 1);
    assert_eq!(report.force_closed, 1);
    assert_eq!(report.unresolved_connections, 0);
    assert_eq!(report.active_leases_remaining, 0);
    assert_eq!(coord.state(), Ok(InstanceDrainState::Stopped));

    // Rebinding an already-terminated state/coordinator fails closed.
    assert!(matches!(
        LoopbackHttpServer::bind(LoopbackBindTarget::ephemeral_ipv4(), state).await,
        Err(TransportError::AlreadyTerminated)
    ));
}

#[tokio::test]
async fn gw21_blocked_cleanup_and_unresolved_shutdown_do_not_starve_tokio_or_report_clean() {
    // 1. Blocked cleanup runs on spawn_blocking (Tokio timer still ticks!) and bounded observation works.
    let config = CoreConfig::default();
    let coord = Arc::new(InstanceDrainCoordinator::from_config(
        &config,
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::default(),
    ));
    let sup = coord
        .admit_connection(verified_call("conn-blk-21"), None)
        .unwrap();
    let cb_enter = Arc::new(Barrier::new(2));
    let cb_release = Arc::new(Barrier::new(2));
    let (ce, cr) = (Arc::clone(&cb_enter), Arc::clone(&cb_release));
    sup.register_cleanup(move || {
        ce.wait();
        cr.wait();
        CleanupOutcome::FailedResourceUnresolved
    })
    .unwrap();

    let state = Arc::new(GatewayHttpState::new(config, Arc::clone(&coord)));
    let server = LoopbackHttpServer::bind(LoopbackBindTarget::ephemeral_ipv4(), Arc::clone(&state))
        .await
        .unwrap();
    let shutdown = ShutdownHandle::new();
    let sh_clone = shutdown.clone();
    let srv_task = tokio::spawn(async move { server.serve_until_shutdown(sh_clone).await });
    shutdown.trigger();

    // Synchronize inside blocking cleanup on a blocking thread so async runtime stays responsive!
    tokio::task::spawn_blocking(move || cb_enter.wait())
        .await
        .unwrap();
    assert_eq!(
        coord.wait_stopped_timeout(Duration::from_millis(15)),
        Ok(None)
    );
    assert_eq!(coord.state(), Ok(InstanceDrainState::Draining));

    // Release cleanup -> returns Unresolved (exit_code == 1), NEVER Clean!
    tokio::task::spawn_blocking(move || cb_release.wait())
        .await
        .unwrap();
    let outcome = srv_task.await.unwrap().expect("serve ok");
    assert_eq!(outcome.exit_code(), 1);
    let ShutdownOutcome::Unresolved { report, .. } = outcome else {
        panic!("expected Unresolved shutdown outcome, got {outcome:?}");
    };
    assert_eq!(report.unresolved_connections, 1);
    assert_eq!(report.active_leases_remaining, 1);
}

#[tokio::test]
async fn gw21_stalled_partial_http_client_does_not_hang_shutdown_or_block_core_drain() {
    let config = CoreConfig::default();
    let coord = Arc::new(InstanceDrainCoordinator::from_config(
        &config,
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::default(),
    ));
    let state = Arc::new(GatewayHttpState::new(config, Arc::clone(&coord)));
    let server = LoopbackHttpServer::bind(LoopbackBindTarget::ephemeral_ipv4(), Arc::clone(&state))
        .await
        .unwrap();
    let addr = server.local_addr();

    let shutdown = ShutdownHandle::new();
    let sh_clone = shutdown.clone();
    let srv_task = tokio::spawn(async move {
        server
            .serve_until_shutdown_with_timeout(sh_clone, Duration::from_millis(150))
            .await
    });

    // Open a raw TCP client sending ONLY an incomplete first HTTP request, and synchronize
    // deterministically via `wait_for_registered_http_connections(1)` (zero sleeps, zero warmup).
    let stalled_client = tokio::task::spawn_blocking(move || {
        let mut s = std::net::TcpStream::connect(addr).expect("connect loopback");
        s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n")
            .expect("write partial headers");
        s
    })
    .await
    .unwrap();
    tokio::time::timeout(
        Duration::from_secs(2),
        state.wait_for_registered_http_connections(1),
    )
    .await
    .expect("stalled HTTP connection must register in managed task inventory");

    // Trigger shutdown while stalled client stays open.
    shutdown.trigger();

    // Server must NOT hang waiting for the stalled client; it must bound HTTP teardown and
    // still run coordinator.drain() cleanly.
    let outcome = tokio::time::timeout(Duration::from_secs(2), srv_task)
        .await
        .expect("shutdown must not hang on stalled partial HTTP request")
        .unwrap()
        .expect("serve ok");

    drop(stalled_client.shutdown(std::net::Shutdown::Both));
    let ShutdownOutcome::Clean {
        report,
        http_teardown,
    } = outcome
    else {
        panic!("expected clean core drain after bounded HTTP teardown, got {outcome:?}");
    };
    assert_eq!(report.unresolved_connections, 0);
    assert_eq!(coord.state(), Ok(InstanceDrainState::Stopped));
    assert!(http_teardown.graceful_timed_out);
    assert!(http_teardown.tasks_aborted >= 1);
    assert_eq!(http_teardown.tasks_reconciled, http_teardown.tasks_aborted);
    assert_eq!(http_teardown.tasks_unreconciled, 0);
}

#[tokio::test]
async fn gw21_r1_p1_core_admission_closes_before_http_teardown_finishes() {
    let config = CoreConfig::default();
    let coord = Arc::new(InstanceDrainCoordinator::from_config(
        &config,
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::default(),
    ));
    // Admit an existing connection before shutdown so we also verify Gate G worker-startup
    // prohibition during HTTP teardown.
    let existing_sup = coord
        .admit_connection(verified_call("conn-existing-before-teardown"), None)
        .unwrap();
    let worker_guard = coord
        .start_workers_for_call(&existing_sup, 1)
        .unwrap()
        .pop()
        .unwrap();
    let worker_thread = std::thread::spawn(move || {
        worker_guard.cancellation_token().wait_cancelled();
        let _ = worker_guard.finish(WorkerExitStatus::Cancelled);
    });

    let state = Arc::new(GatewayHttpState::new(config, Arc::clone(&coord)));
    let server = LoopbackHttpServer::bind(LoopbackBindTarget::ephemeral_ipv4(), Arc::clone(&state))
        .await
        .unwrap();
    let addr = server.local_addr();

    let shutdown = ShutdownHandle::new();
    let sh_clone = shutdown.clone();
    // Long HTTP teardown timeout so HTTP teardown stays open until we explicitly close the socket.
    let srv_task = tokio::spawn(async move {
        server
            .serve_until_shutdown_with_timeout(sh_clone, Duration::from_secs(5))
            .await
    });

    // Open a raw TCP connection sending ONLY an incomplete first HTTP request, and synchronize
    // deterministically via `wait_for_registered_http_connections(1)` (zero sleeps, zero warmup).
    let stalled_client = tokio::task::spawn_blocking(move || {
        let mut s = std::net::TcpStream::connect(addr).expect("connect loopback");
        s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n")
            .expect("write incomplete first request headers");
        s
    })
    .await
    .unwrap();
    tokio::time::timeout(
        Duration::from_secs(2),
        state.wait_for_registered_http_connections(1),
    )
    .await
    .expect("stalled HTTP connection must register in server task inventory");
    assert_eq!(state.registered_http_connections(), 1);

    // Trigger shutdown and synchronize deterministically on HTTP teardown entry.
    shutdown.trigger();
    tokio::time::timeout(
        Duration::from_secs(2),
        state.wait_for_http_teardown_started(),
    )
    .await
    .expect("server must enter HTTP teardown after synchronous begin_drain");

    // Confirm HTTP teardown is still pending (incomplete client socket is open).
    assert!(
        !srv_task.is_finished(),
        "server task must still be inside HTTP teardown while incomplete client is open"
    );

    // Authoritative P1 & Gate G invariants: Core coordinator has ALREADY left Accepting,
    // Call admission fails with InstanceDraining/Stopped, Principal admission fails with
    // InstanceDraining/Stopped, and Gate G worker startup is prohibited!
    let state_during_http_teardown = coord.state().expect("coord state readable");
    assert_ne!(
        state_during_http_teardown,
        InstanceDrainState::Accepting,
        "coordinator must not remain Accepting during HTTP teardown"
    );
    assert!(matches!(
        coord.admit_connection(verified_call("conn-call-during-teardown"), None),
        Err(CoreError::InstanceDraining)
    ));
    assert!(matches!(
        coord
            .admit_principal_connection(verified_principal("conn-principal-during-teardown"), None),
        Err(CoreError::InstanceDraining)
    ));
    assert!(matches!(
        coord.start_workers_for_call(&existing_sup, 1),
        Err(CoreError::InstanceDraining)
    ));

    // Release the stalled client so HTTP teardown finishes cleanly.
    drop(stalled_client.shutdown(std::net::Shutdown::Both));
    drop(stalled_client);

    let outcome = tokio::time::timeout(Duration::from_secs(2), srv_task)
        .await
        .expect("server must finish cleanly once client closes")
        .unwrap()
        .expect("serve ok");
    worker_thread.join().expect("worker joined");
    let ShutdownOutcome::Clean { report, .. } = outcome else {
        panic!("expected Clean shutdown outcome, got {outcome:?}");
    };
    assert_eq!(report.initial_connections, 1);
    assert_eq!(report.force_closed, 1);
    assert_eq!(report.unresolved_connections, 0);
    assert_eq!(report.active_leases_remaining, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gw21_r1_p2a_reconcile_http_tasks_reports_aborted_reconciled_and_unreconciled_honestly() {
    use tokio::task::JoinSet;

    struct SlowDrop {
        tx: Option<std::sync::mpsc::Sender<()>>,
        release: Arc<std::sync::atomic::AtomicBool>,
    }
    impl Drop for SlowDrop {
        fn drop(&mut self) {
            if let Some(tx) = self.tx.take() {
                let _ = tx.send(());
            }
            while !self.release.load(std::sync::atomic::Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    // 1. Cooperative cancellable task: graceful future times out -> abort_all -> confirmed reconciled.
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        std::future::pending::<()>().await;
    });
    let report = reconcile_http_tasks(
        std::future::pending::<()>(),
        &mut tasks,
        Duration::from_millis(20),
        Duration::from_millis(250),
    )
    .await;
    assert!(report.graceful_timed_out);
    assert_eq!(report.tasks_aborted, 1);
    assert_eq!(report.tasks_reconciled, 1);
    assert_eq!(report.tasks_unreconciled, 0);

    // 2. Short reconciliation timeout with a task whose drop blocks past the reconcile window:
    //    must report tasks_unreconciled honestly rather than fabricating confirmed completion.
    let mut tasks2 = JoinSet::new();
    let (tx_drop_enter, rx_drop_enter) = std::sync::mpsc::channel::<()>();
    let release_drop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let release_clone = Arc::clone(&release_drop);
    let guard = SlowDrop {
        tx: Some(tx_drop_enter),
        release: release_clone,
    };
    tasks2.spawn(async move {
        let _keep = guard;
        std::future::pending::<()>().await;
    });
    tokio::task::yield_now().await;
    let report2 = reconcile_http_tasks(
        std::future::pending::<()>(),
        &mut tasks2,
        Duration::from_millis(10),
        Duration::from_millis(20),
    )
    .await;
    // Allow SlowDrop to finish cleanly so no test thread leaks.
    let _ = rx_drop_enter.recv_timeout(Duration::from_millis(200));
    release_drop.store(true, std::sync::atomic::Ordering::Release);
    while tasks2.join_next().await.is_some() {}

    assert!(report2.graceful_timed_out);
    assert_eq!(report2.tasks_aborted, 1);
    assert_eq!(report2.tasks_reconciled, 0);
    assert_eq!(report2.tasks_unreconciled, 1);
}

#[test]
fn gw21_r1_p2b_accept_error_policy_transient_backoff_reset_and_fail_closed() {
    use std::io;

    let policy = AcceptErrorPolicy {
        initial_backoff: Duration::from_millis(10),
        max_backoff: Duration::from_millis(25),
        max_consecutive_persistent_errors: 4,
    };
    let mut tracker = AcceptErrorTracker::new(policy);

    // Transient per-connection errors retry immediately and never trip the persistent limit.
    for kind in [
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::Interrupted,
        io::ErrorKind::WouldBlock,
    ] {
        for _ in 0..10 {
            assert_eq!(
                tracker.on_error(&io::Error::new(kind, "transient")),
                AcceptErrorDecision::ContinueImmediate
            );
            assert_eq!(tracker.consecutive_persistent_errors(), 0);
        }
    }

    // Persistent errors back off exponentially up to max_backoff and reset on success.
    let persistent = io::Error::new(io::ErrorKind::OutOfMemory, "simulated EMFILE/ENOMEM");
    assert_eq!(
        tracker.on_error(&persistent),
        AcceptErrorDecision::Backoff(Duration::from_millis(10))
    );
    assert_eq!(
        tracker.on_error(&persistent),
        AcceptErrorDecision::Backoff(Duration::from_millis(20))
    );
    assert_eq!(
        tracker.on_error(&persistent),
        AcceptErrorDecision::Backoff(Duration::from_millis(25))
    );
    tracker.on_success();
    assert_eq!(tracker.consecutive_persistent_errors(), 0);

    // Exceeding max_consecutive_persistent_errors fails closed deterministically.
    assert_eq!(
        tracker.on_error(&persistent),
        AcceptErrorDecision::Backoff(Duration::from_millis(10))
    );
    assert_eq!(
        tracker.on_error(&persistent),
        AcceptErrorDecision::Backoff(Duration::from_millis(20))
    );
    assert_eq!(
        tracker.on_error(&persistent),
        AcceptErrorDecision::Backoff(Duration::from_millis(25))
    );
    assert_eq!(
        tracker.on_error(&persistent),
        AcceptErrorDecision::FailClosed
    );
}

/// RAII subprocess wrapper with finite stdout/exit watchdogs and guaranteed kill+reap on Drop
/// (`GW2.1-R1 P2-C`) so test failures or timeouts can never leak orphaned child processes.
struct WatchedChild {
    child: std::process::Child,
    reaped: bool,
    #[cfg(unix)]
    stdout_rx: Option<std::sync::mpsc::Receiver<String>>,
}

impl WatchedChild {
    fn spawn(bin: &std::path::Path, arg: &str, capture_stdout: bool) -> Self {
        use std::process::{Command, Stdio};

        let mut cmd = Command::new(bin);
        cmd.arg(arg).stderr(Stdio::piped());
        if capture_stdout {
            cmd.stdout(Stdio::piped());
        } else {
            cmd.stdout(Stdio::null());
        }
        #[cfg(unix)]
        let mut child = cmd.spawn().expect("spawn gw2_1_test_server");
        #[cfg(not(unix))]
        let child = cmd.spawn().expect("spawn gw2_1_test_server");

        #[cfg(unix)]
        let stdout_rx = if capture_stdout {
            use std::io::{BufRead, BufReader};
            let stdout = child.stdout.take().expect("piped stdout");
            let (tx, rx) = std::sync::mpsc::channel::<String>();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut buf = String::new();
                while let Ok(n) = reader.read_line(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if tx.send(std::mem::take(&mut buf)).is_err() {
                        break;
                    }
                }
            });
            Some(rx)
        } else {
            None
        };
        Self {
            child,
            reaped: false,
            #[cfg(unix)]
            stdout_rx,
        }
    }

    #[cfg(unix)]
    fn id(&self) -> u32 {
        self.child.id()
    }

    #[cfg(unix)]
    fn read_line_with_timeout(&self, timeout: Duration) -> Result<String, String> {
        let rx = self
            .stdout_rx
            .as_ref()
            .ok_or_else(|| "stdout not captured".to_owned())?;
        rx.recv_timeout(timeout)
            .map_err(|e| format!("timed out or closed waiting for subprocess stdout line: {e}"))
    }

    fn wait_with_timeout(&mut self, timeout: Duration) -> Result<std::process::ExitStatus, String> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    self.reaped = true;
                    return Ok(status);
                }
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        self.reaped = true;
                        return Err(format!(
                            "subprocess exceeded watchdog timeout of {timeout:?} and was killed"
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => return Err(format!("try_wait failed: {err}")),
            }
        }
    }
}

impl Drop for WatchedChild {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.reaped = true;
        }
    }
}

#[cfg(unix)]
#[test]
fn gw21_linux_real_subprocess_sigterm_clean_active_worker_and_unresolved_exit_codes() {
    use std::process::Command;

    let build = Command::new(env!("CARGO"))
        .args([
            "build",
            "--package",
            "kaiwen-transport",
            "--example",
            "gw2_1_test_server",
            "--locked",
        ])
        .status()
        .expect("cargo build example");
    assert!(build.success(), "example binary must compile");

    let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("debug")
        .join("examples")
        .join("gw2_1_test_server");

    let watchdog = Duration::from_secs(10);

    // 1. Non-loopback bind rejected immediately with exit code 1.
    let mut non_lb = WatchedChild::spawn(&bin, "non-loopback", false);
    assert_eq!(
        non_lb
            .wait_with_timeout(watchdog)
            .expect("non-loopback exit")
            .code(),
        Some(1)
    );

    // 2. Startup failure exits immediately with exit code 1.
    let mut sf = WatchedChild::spawn(&bin, "startup-failure", false);
    assert_eq!(
        sf.wait_with_timeout(watchdog)
            .expect("startup-failure exit")
            .code(),
        Some(1)
    );

    // 3. Real POSIX SIGTERM on default (0 active), active-worker (clean exit 0), and unresolved (exit 1).
    for (scenario, expected_code, expected_marker) in [
        ("default", 0, "SHUTDOWN clean"),
        (
            "active-worker",
            0,
            "SHUTDOWN clean initial=1 force_closed=1 unresolved=0",
        ),
        (
            "unresolved-cleanup",
            1,
            "SHUTDOWN unresolved initial=1 force_closed=0 unresolved=1",
        ),
    ] {
        let mut child = WatchedChild::spawn(&bin, scenario, true);

        let line = child
            .read_line_with_timeout(watchdog)
            .unwrap_or_else(|e| panic!("scenario={scenario} LISTENING watchdog: {e}"));
        assert!(
            line.starts_with("LISTENING 127.0.0.1:"),
            "unexpected stdout for {scenario}: {line}"
        );
        let addr: std::net::SocketAddr = line
            .trim()
            .strip_prefix("LISTENING ")
            .expect("LISTENING prefix")
            .parse()
            .expect("valid loopback addr");

        // Probe live HTTP /health and /ready before sending POSIX SIGTERM.
        let health_resp = raw_http_get_sync(addr, "/health", "");
        assert!(health_resp.starts_with("HTTP/1.1 200"));
        let ready_resp = raw_http_get_sync(addr, "/ready", "");
        assert!(ready_resp.starts_with("HTTP/1.1 503"));
        assert!(ready_resp.contains("\"ingress_disabled\""));

        // Send real POSIX SIGTERM via `/bin/kill -TERM <pid>`.
        let kill_status = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .expect("send SIGTERM");
        assert!(kill_status.success(), "kill -TERM must succeed");

        let shutdown_line = child
            .read_line_with_timeout(watchdog)
            .unwrap_or_else(|e| panic!("scenario={scenario} SHUTDOWN watchdog: {e}"));
        let status = child
            .wait_with_timeout(watchdog)
            .unwrap_or_else(|e| panic!("scenario={scenario} wait watchdog: {e}"));
        assert_eq!(
            status.code(),
            Some(expected_code),
            "scenario={scenario} stdout={shutdown_line}"
        );
        assert!(
            shutdown_line.contains(expected_marker),
            "scenario={scenario} got={shutdown_line}"
        );
    }
}

/// Cross-platform real subprocess test (runs on both Windows and Linux): verifies that the
/// example binary rejects non-loopback binds and fails fast on startup failure with exit code 1,
/// bounded by finite watchdogs and RAII child cleanup.
#[test]
fn gw21_cross_platform_subprocess_rejects_non_loopback_and_startup_failure() {
    use std::process::Command;

    let build = Command::new(env!("CARGO"))
        .args([
            "build",
            "--package",
            "kaiwen-transport",
            "--example",
            "gw2_1_test_server",
            "--locked",
        ])
        .status()
        .expect("cargo build example");
    assert!(build.success(), "example binary must compile");

    let exe_name = if cfg!(windows) {
        "gw2_1_test_server.exe"
    } else {
        "gw2_1_test_server"
    };
    let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("debug")
        .join("examples")
        .join(exe_name);

    let watchdog = Duration::from_secs(10);

    let mut non_lb = WatchedChild::spawn(&bin, "non-loopback", false);
    assert_eq!(
        non_lb
            .wait_with_timeout(watchdog)
            .expect("non-loopback exit")
            .code(),
        Some(1)
    );

    let mut sf = WatchedChild::spawn(&bin, "startup-failure", false);
    assert_eq!(
        sf.wait_with_timeout(watchdog)
            .expect("startup-failure exit")
            .code(),
        Some(1)
    );
}

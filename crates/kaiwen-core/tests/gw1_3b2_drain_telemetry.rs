//! Deterministic GW1.3-B2 integration tests for `InstanceDrainCoordinator`, `DrainPolicy`,
//! `DrainReport`, Gates E/F/G, bounded-cardinality `CoreTelemetrySnapshot`, and `ReadinessStatus`.
//!
//! Uses `std::sync::Barrier`, `Condvar`, and finite watchdogs rather than timing-sensitive sleeps.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use kaiwen_core::admission::AdmissionController;
use kaiwen_core::config::CoreConfig;
use kaiwen_core::draining::{
    DrainPolicy, InstanceDrainCoordinator, InstanceDrainState, DEFAULT_FORCE_CLOSE_TIMEOUT_SECONDS,
    DEFAULT_GRACE_PERIOD_SECONDS,
};
use kaiwen_core::error::CoreError;
use kaiwen_core::identity::{
    resolve_verified_connection_context, resolve_verified_principal_context, CallAuthorizationPort,
    CallId, ConnectionId, PrincipalAuthorizationPort, PrincipalId, ProviderAuthenticatorPort,
    ProviderId, ProviderPrincipal, ScopeSet, TenantCallBinding, TenantId, TenantPrincipalBinding,
    UntrustedConnectionClaims, VerifiedConnectionContext, VerifiedPrincipalContext,
};
use kaiwen_core::lifecycle::{ConnectionState, LifecyclePolicy, TerminalReason};
use kaiwen_core::supervisor::{
    CleanupOutcome, ConnectionSupervisor, ExternalIsolationAuthorizer, ExternalIsolationBoundary,
    ExternalIsolationDecision, IsolationHandoffRequest, WorkerExitStatus,
};
use kaiwen_core::telemetry::{ReadinessReason, ReadinessStatus, TelemetryEvent, TelemetrySink};

const WATCHDOG: Duration = Duration::from_secs(5);

struct TestAuth;
impl ProviderAuthenticatorPort for TestAuth {
    fn authenticate_provider(
        &self,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<ProviderPrincipal, CoreError> {
        Ok(ProviderPrincipal::new(ProviderId::new("provider-b2")?))
    }
}

struct TestCallAuth {
    tenant_id: String,
    call_id: String,
}
impl CallAuthorizationPort for TestCallAuth {
    fn authorize_call(
        &self,
        principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<TenantCallBinding, CoreError> {
        Ok(TenantCallBinding::new(
            principal.provider_id().clone(),
            TenantId::new(&self.tenant_id)?,
            CallId::new(&self.call_id)?,
            ScopeSet::from_strs(["voice:connect"], "allowed_scopes")?,
            None,
        ))
    }
}

struct TestPrincipalAuth {
    tenant_id: String,
    principal_id: String,
}
impl PrincipalAuthorizationPort for TestPrincipalAuth {
    fn authorize_principal(
        &self,
        principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<TenantPrincipalBinding, CoreError> {
        Ok(TenantPrincipalBinding::new(
            principal.provider_id().clone(),
            TenantId::new(&self.tenant_id)?,
            PrincipalId::new(&self.principal_id)?,
            ScopeSet::from_strs(["events:subscribe"], "allowed_scopes")?,
        ))
    }
}

fn call_ctx(conn: &str, tenant: &str, call: &str) -> VerifiedConnectionContext {
    let claims = UntrustedConnectionClaims::default();
    let auth = TestCallAuth {
        tenant_id: tenant.to_owned(),
        call_id: call.to_owned(),
    };
    resolve_verified_connection_context(
        &TestAuth,
        &auth,
        ConnectionId::new(conn).expect("conn"),
        Some(&claims),
    )
    .expect("verified call ctx")
}

fn principal_ctx(conn: &str, tenant: &str, principal: &str) -> VerifiedPrincipalContext {
    let claims = UntrustedConnectionClaims::default();
    let auth = TestPrincipalAuth {
        tenant_id: tenant.to_owned(),
        principal_id: principal.to_owned(),
    };
    resolve_verified_principal_context(
        &TestAuth,
        &auth,
        ConnectionId::new(conn).expect("conn"),
        Some(&claims),
    )
    .expect("verified principal ctx")
}

struct RecordingSink {
    events: Mutex<Vec<TelemetryEvent>>,
}
impl RecordingSink {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }
    fn snapshot(&self) -> Vec<TelemetryEvent> {
        self.events.lock().unwrap().clone()
    }
}
impl TelemetrySink for RecordingSink {
    fn record(&self, event: TelemetryEvent) {
        self.events.lock().unwrap().push(event);
    }
}

struct ApprovingAuthorizer(&'static str);
impl ExternalIsolationAuthorizer for ApprovingAuthorizer {
    fn authorize_isolation_handoff(
        &self,
        request: &IsolationHandoffRequest<'_>,
    ) -> Result<ExternalIsolationDecision, CoreError> {
        if request.boundary().as_str() != self.0 {
            return Err(CoreError::IdentityAuthorization {
                reason: "boundary mismatch",
            });
        }
        Ok(ExternalIsolationDecision::approve(
            request.boundary().clone(),
            request.connection_id().clone(),
            request.reservation_id(),
        ))
    }
}

struct DenyingAuthorizer;
impl ExternalIsolationAuthorizer for DenyingAuthorizer {
    fn authorize_isolation_handoff(
        &self,
        _request: &IsolationHandoffRequest<'_>,
    ) -> Result<ExternalIsolationDecision, CoreError> {
        Err(CoreError::IdentityAuthorization {
            reason: "denied by host policy",
        })
    }
}

#[test]
fn gate_e_pre_populated_and_quarantined_controllers_rejected_by_with_controller() {
    // 1. Pre-populated with active call lease -> rejected.
    let ctrl_call = AdmissionController::with_limits(4, 2).expect("limits");
    let _call_lease = ctrl_call
        .acquire(call_ctx("conn-ext-call", "tenant-a", "call-1"))
        .expect("acquire");
    assert!(matches!(
        InstanceDrainCoordinator::with_controller(
            ctrl_call,
            DrainPolicy::default(),
            LifecyclePolicy::default(),
        ),
        Err(CoreError::Configuration {
            field_name: Some("controller"),
            ..
        })
    ));

    // 2. Pre-populated with active principal lease -> rejected.
    let ctrl_principal = AdmissionController::with_limits(4, 2).expect("limits");
    let _p_lease = ctrl_principal
        .acquire_principal(principal_ctx("conn-ext-p", "tenant-a", "user-1"))
        .expect("acquire principal");
    assert!(matches!(
        InstanceDrainCoordinator::with_controller(
            ctrl_principal,
            DrainPolicy::default(),
            LifecyclePolicy::default(),
        ),
        Err(CoreError::Configuration {
            field_name: Some("controller"),
            ..
        })
    ));

    // 3. Quarantined lease left from dropped unresolved supervisor -> rejected.
    let ctrl_q = AdmissionController::with_limits(4, 2).expect("limits");
    let sup = ConnectionSupervisor::new(
        call_ctx("conn-ext-q", "tenant-a", "call-q"),
        LifecyclePolicy::default(),
    );
    assert_eq!(sup.admit(&ctrl_q), Ok(true));
    sup.register_cleanup(|| CleanupOutcome::FailedResourceUnresolved)
        .unwrap();
    let _ = sup.close(TerminalReason::Normal).expect("close");
    drop(sup);
    assert_eq!(ctrl_q.quarantined_connections(), Ok(1));

    assert!(matches!(
        InstanceDrainCoordinator::with_controller(
            ctrl_q,
            DrainPolicy::default(),
            LifecyclePolicy::default(),
        ),
        Err(CoreError::Configuration {
            field_name: Some("controller"),
            ..
        })
    ));

    // 4. Empty clean controller -> accepted.
    let ctrl_clean = AdmissionController::with_limits(4, 2).expect("limits");
    let coord = InstanceDrainCoordinator::with_controller(
        ctrl_clean,
        DrainPolicy::default(),
        LifecyclePolicy::default(),
    )
    .expect("clean controller accepted");
    assert_eq!(coord.state(), Ok(InstanceDrainState::Accepting));
}

#[test]
fn race_1_2_3_admission_wins_drain_wins_and_admission_failure_rollback() {
    let ctrl = AdmissionController::with_limits(2, 1).expect("limits");
    let coord = InstanceDrainCoordinator::with_controller(
        ctrl,
        DrainPolicy::from_seconds(0.0, 2.0).expect("policy"),
        LifecyclePolicy::default(),
    )
    .expect("coord");

    // Race 1: Admission wins before drain -> included in cohort.
    let sup1 = coord
        .admit_connection(call_ctx("conn-win-1", "tenant-a", "call-1"), None)
        .expect("admit 1");
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 1);

    // Race 3: Admission failure (per-tenant ceiling 1/1 & duplicate) -> zero leaked leases.
    assert_eq!(
        coord
            .admit_connection(call_ctx("conn-win-1", "tenant-a", "call-dup"), None)
            .unwrap_err(),
        CoreError::DuplicateConnectionAdmission
    );
    assert_eq!(
        coord
            .admit_connection(call_ctx("conn-tenant-full", "tenant-a", "call-2"), None)
            .unwrap_err(),
        CoreError::TenantCapacityExceeded {
            limit: 1,
            current: 1
        }
    );
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 1);

    // Drain closes sup1 and transitions to STOPPED.
    let report = coord.drain(None).expect("drain");
    assert_eq!(report.initial_connections, 1);
    assert_eq!(report.graceful_completions, 0);
    assert_eq!(report.force_closed, 1);
    assert_eq!(report.unresolved_connections, 0);
    assert_eq!(report.active_leases_remaining, 0);
    assert_eq!(
        report.initial_connections,
        report.graceful_completions + report.force_closed + report.unresolved_connections
    );
    assert_eq!(sup1.state(), Ok(ConnectionState::Closed));

    // Race 2: Drain wins -> subsequent admission allocates zero capacity.
    assert_eq!(
        coord
            .admit_connection(call_ctx("conn-after-drain", "tenant-b", "call-b"), None)
            .unwrap_err(),
        CoreError::InstanceDraining
    );
    assert_eq!(
        coord
            .admit_principal_connection(
                principal_ctx("conn-p-after-drain", "tenant-b", "user-b"),
                None,
            )
            .unwrap_err(),
        CoreError::InstanceDraining
    );
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 0);
}

#[test]
fn race_4_concurrent_n_thread_admission_racing_with_drain_zero_post_draining_leases() {
    let ctrl = AdmissionController::with_limits(32, 32).expect("limits");
    let coord = Arc::new(
        InstanceDrainCoordinator::with_controller(
            ctrl,
            DrainPolicy::from_seconds(0.0, 2.0).expect("policy"),
            LifecyclePolicy::default(),
        )
        .expect("coord"),
    );

    let admit_threads = 16usize;
    let barrier = Arc::new(Barrier::new(admit_threads + 1));

    let mut handles = Vec::with_capacity(admit_threads);
    for idx in 0..admit_threads {
        let c = Arc::clone(&coord);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let conn = format!("conn-race4-{idx}");
            if idx % 2 == 0 {
                c.admit_connection(call_ctx(&conn, "tenant-race", &format!("call-{idx}")), None)
                    .is_ok()
            } else {
                c.admit_principal_connection(
                    principal_ctx(&conn, "tenant-race", &format!("user-{idx}")),
                    None,
                )
                .is_ok()
            }
        }));
    }

    let c_drain = Arc::clone(&coord);
    let b_drain = Arc::clone(&barrier);
    let drain_handle = thread::spawn(move || {
        b_drain.wait();
        c_drain.drain(None).expect("drain ok")
    });

    let admitted_count = handles
        .into_iter()
        .map(|h| h.join().expect("admit thread joined"))
        .filter(|admitted| *admitted)
        .count();
    let report = drain_handle.join().expect("drain thread joined");

    // Every admitted connection MUST be in the drain cohort; zero post-Draining leases!
    assert_eq!(report.initial_connections, admitted_count);
    assert_eq!(
        report.initial_connections,
        report.graceful_completions + report.force_closed + report.unresolved_connections
    );
    assert_eq!(report.unresolved_connections, 0);
    assert_eq!(report.active_leases_remaining, 0);
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 0);
}

#[test]
fn gate_g_worker_startup_concurrent_with_drain_never_starts_unmanaged_work() {
    let ctrl = AdmissionController::with_limits(4, 4).expect("limits");
    let coord = Arc::new(
        InstanceDrainCoordinator::with_controller(
            ctrl,
            DrainPolicy::from_seconds(0.0, 2.0).expect("policy"),
            LifecyclePolicy::default(),
        )
        .expect("coord"),
    );

    let sup = coord
        .admit_connection(call_ctx("conn-gate-g", "tenant-g", "call-g"), None)
        .expect("admit");

    let barrier = Arc::new(Barrier::new(2));
    let c_start = Arc::clone(&coord);
    let s_start = Arc::clone(&sup);
    let b_start = Arc::clone(&barrier);

    let start_thread = thread::spawn(move || {
        b_start.wait();
        match c_start.start_workers_for_call(&s_start, 1) {
            Ok(mut guards) => {
                // If worker startup won L1 before drain, it MUST observe cooperative cancellation
                // from drain and finish cleanly!
                let g = guards.pop().unwrap();
                assert!(g.cancellation_token().wait_cancelled_timeout(WATCHDOG));
                g.finish(WorkerExitStatus::Cancelled).expect("exit");
                true
            }
            Err(CoreError::InstanceDraining) => false,
            Err(other) => panic!("unexpected start_workers_for_call error: {other}"),
        }
    });

    barrier.wait();
    let report = coord.drain(None).expect("drain");
    let _started = start_thread.join().expect("start thread joined");

    assert_eq!(report.initial_connections, 1);
    assert_eq!(report.force_closed, 1);
    assert_eq!(report.unresolved_connections, 0);
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 0);

    // After STOPPED, starting workers via coordinator or supervisor MUST fail closed.
    assert_eq!(
        coord.start_workers_for_call(&sup, 1).unwrap_err(),
        CoreError::InstanceDraining
    );
    assert!(sup.start_workers(1).is_err());
}

#[test]
fn gate_f_one_blocked_cleanup_allows_other_connections_to_close_and_bounded_observation() {
    let ctrl = AdmissionController::with_limits(6, 6).expect("limits");
    let coord = Arc::new(
        InstanceDrainCoordinator::with_controller(
            ctrl,
            DrainPolicy::from_seconds(0.0, 2.0).expect("policy"),
            LifecyclePolicy::default(),
        )
        .expect("coord"),
    );

    // Supervisor A blocks in a synchronous cleanup callback on a barrier.
    let sup_a = coord
        .admit_connection(call_ctx("conn-blocked-a", "tenant-f", "call-a"), None)
        .expect("admit A");
    let cb_entered = Arc::new(Barrier::new(2));
    let cb_release = Arc::new(Barrier::new(2));
    let ce = Arc::clone(&cb_entered);
    let cr = Arc::clone(&cb_release);
    sup_a
        .register_cleanup(move || {
            ce.wait();
            cr.wait();
            CleanupOutcome::ConfirmedClean
        })
        .unwrap();

    // Supervisors B and C have fast cooperative cleanup.
    let sup_b = coord
        .admit_connection(call_ctx("conn-fast-b", "tenant-f", "call-b"), None)
        .expect("admit B");
    let sup_c = coord
        .admit_principal_connection(principal_ctx("conn-fast-c", "tenant-f", "user-c"), None)
        .expect("admit C");

    let c_drain = Arc::clone(&coord);
    let drain_thread = thread::spawn(move || c_drain.drain(None).expect("drain ok"));

    // Wait until Supervisor A is blocked inside its synchronous cleanup callback.
    cb_entered.wait();

    // While A is blocked, B and C MUST progress and close via the other bounded scoped lanes!
    assert!(sup_b.wait_closed_timeout(WATCHDOG).unwrap().is_some());
    assert!(sup_c.wait_closed_timeout(WATCHDOG).unwrap().is_some());
    assert_eq!(sup_b.state(), Ok(ConnectionState::Closed));
    assert_eq!(sup_c.state(), Ok(ConnectionState::Closed));

    // Only A's lease remains active; coordinator is still DRAINING (truthful bounded observation).
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 1);
    assert_eq!(coord.state(), Ok(InstanceDrainState::Draining));
    assert_eq!(
        coord.wait_stopped_timeout(Duration::from_millis(15)),
        Ok(None)
    );

    // Unblock A -> drain completes cleanly with zero detached threads.
    cb_release.wait();
    let report = drain_thread.join().expect("drain thread joined");
    assert_eq!(report.initial_connections, 3);
    assert_eq!(report.force_closed, 3);
    assert_eq!(report.unresolved_connections, 0);
    assert_eq!(report.active_leases_remaining, 0);
    assert_eq!(coord.state(), Ok(InstanceDrainState::Stopped));
}

#[test]
fn concurrent_drain_callers_share_single_flight_and_identical_report() {
    let coord = Arc::new(InstanceDrainCoordinator::from_config(
        &CoreConfig::default(),
        DrainPolicy::from_seconds(0.0, 2.0).expect("policy"),
        LifecyclePolicy::default(),
    ));
    let _sup = coord
        .admit_connection(call_ctx("conn-sf-drain", "tenant-sf", "call-sf"), None)
        .expect("admit");

    let callers = 6usize;
    let barrier = Arc::new(Barrier::new(callers));
    let mut handles = Vec::with_capacity(callers);
    for _ in 0..callers {
        let c = Arc::clone(&coord);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            c.drain(None).expect("drain ok")
        }));
    }

    let reports: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("joined"))
        .collect();
    for r in &reports {
        assert_eq!(*r, reports[0]);
        assert_eq!(r.initial_connections, 1);
        assert_eq!(r.force_closed, 1);
    }

    // Repeated drain after STOPPED returns the identical immutable report without double counting.
    assert_eq!(coord.drain(None).expect("idempotent drain"), reports[0]);
    let snap = coord.telemetry_snapshot().expect("telemetry");
    assert_eq!(snap.closed_total, 1);
}

#[test]
fn late_worker_exit_updates_live_accounting_without_mutating_historical_drain_report() {
    let coord = InstanceDrainCoordinator::from_config(
        &CoreConfig::default(),
        DrainPolicy::from_seconds(0.0, 1.0).expect("policy"),
        LifecyclePolicy::from_seconds(1.0, 0.03).expect("short cleanup timeout"),
    );

    let sup = coord
        .admit_connection(call_ctx("conn-late-b2", "tenant-late", "call-late"), None)
        .expect("admit");
    let mut guards = coord.start_workers_for_call(&sup, 1).expect("start worker");
    let worker = guards.pop().unwrap();

    // Drain times out waiting for worker -> unresolved_connections == 1, active_leases == 1.
    let report = coord.drain(None).expect("drain");
    assert_eq!(report.initial_connections, 1);
    assert_eq!(report.unresolved_connections, 1);
    assert_eq!(report.failed_outcomes, 1);
    assert_eq!(report.active_leases_remaining, 1);
    assert_eq!(coord.current_unresolved_connections(), Ok(1));

    // Late worker finally exits -> live accounting updates, historical report stays immutable!
    worker.finish(WorkerExitStatus::Cancelled).expect("exit");
    assert_eq!(coord.report().unwrap(), Some(report));
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 0);
    // Outcome remains Failed (immutable), so current_unresolved_connections reflects Failed state,
    // while active_connections dropped to 0.
    assert_eq!(
        sup.outcome().unwrap().unwrap().state(),
        ConnectionState::Failed
    );
}

#[test]
fn callbacks_never_hold_coordinator_or_admission_locks() {
    let coord = Arc::new(InstanceDrainCoordinator::from_config(
        &CoreConfig::default(),
        DrainPolicy::from_seconds(0.0, 2.0).expect("policy"),
        LifecyclePolicy::default(),
    ));
    let sup = coord
        .admit_connection(call_ctx("conn-nolock", "tenant-nl", "call-nl"), None)
        .expect("admit");

    let c_cb = Arc::clone(&coord);
    sup.register_cleanup(move || {
        // Calling coordinator/admission methods inside user cleanup MUST NOT deadlock!
        assert_eq!(c_cb.state(), Ok(InstanceDrainState::Draining));
        assert_eq!(c_cb.admission_snapshot().unwrap().active_connections, 1);
        assert_eq!(
            c_cb.readiness(),
            ReadinessStatus::NotReady(ReadinessReason::Draining)
        );
        assert_eq!(
            c_cb.admit_connection(call_ctx("conn-in-cb", "tenant-nl", "call-2"), None)
                .unwrap_err(),
            CoreError::InstanceDraining
        );
        CleanupOutcome::ConfirmedClean
    })
    .unwrap();

    let report = coord.drain(None).expect("drain without deadlock");
    assert_eq!(report.force_closed, 1);
    assert_eq!(report.unresolved_connections, 0);
}

#[test]
fn call_and_principal_shared_capacity_cohort_accounting_and_telemetry_accuracy() {
    let sink = Arc::new(RecordingSink::new());
    let ctrl = AdmissionController::with_limits(4, 4).expect("limits");
    let coord = InstanceDrainCoordinator::with_controller(
        ctrl,
        DrainPolicy::from_seconds(0.2, 2.0).expect("policy"),
        LifecyclePolicy::default(),
    )
    .expect("coord")
    .with_telemetry_sink(Arc::clone(&sink) as Arc<dyn TelemetrySink>);

    // 1. Graceful call connection (already closed before drain).
    let sup_graceful = coord
        .admit_connection(call_ctx("conn-c-grace", "tenant-mix", "call-g"), None)
        .expect("admit graceful");
    let _ = sup_graceful.close(TerminalReason::Normal).expect("close");

    // 2. Force-closed principal connection.
    let _sup_force = coord
        .admit_principal_connection(principal_ctx("conn-p-force", "tenant-mix", "user-f"), None)
        .expect("admit force");

    // 3. Failed/unresolved call connection (cleanup returns FailedResourceUnresolved).
    let sup_unresolved = coord
        .admit_connection(call_ctx("conn-c-unres", "tenant-mix", "call-u"), None)
        .expect("admit unres");
    sup_unresolved
        .register_cleanup(|| CleanupOutcome::FailedResourceUnresolved)
        .unwrap();

    let report = coord.drain(None).expect("drain");
    assert_eq!(report.initial_connections, 3);
    assert_eq!(report.graceful_completions, 1);
    assert_eq!(report.force_closed, 1);
    assert_eq!(report.unresolved_connections, 1);
    assert_eq!(report.failed_outcomes, 1);
    assert_eq!(report.active_leases_remaining, 1);
    assert_eq!(
        report.initial_connections,
        report.graceful_completions + report.force_closed + report.unresolved_connections
    );

    // Telemetry snapshot & repeated calls MUST NOT double-count!
    let t1 = coord.telemetry_snapshot().expect("t1");
    let t2 = coord.telemetry_snapshot().expect("t2");
    assert_eq!(t1, t2);
    assert_eq!(t1.admissions_accepted, 3);
    assert_eq!(t1.closed_total, 2);
    assert_eq!(t1.failed_total, 1);
    assert_eq!(t1.confirmed_clean_total, 2);
    assert_eq!(t1.unverified_termination_total, 1);
    assert_eq!(t1.active_connections, 1);
    assert_eq!(t1.drain_state, InstanceDrainState::Stopped);

    // Verify TelemetrySink recorded exactly 3 AdmissionAccepted and 3 ConnectionTerminated events.
    let events = sink.snapshot();
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, TelemetryEvent::AdmissionAccepted))
            .count(),
        3
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, TelemetryEvent::ConnectionTerminated { .. }))
            .count(),
        3
    );

    // Authorized external isolation handoff releases the unresolved lease cleanly.
    let boundary = ExternalIsolationBoundary::new("reaper-mix").expect("valid");
    assert!(matches!(
        sup_unresolved.request_external_isolation_handoff(&DenyingAuthorizer, &boundary),
        Err(CoreError::IdentityAuthorization { .. })
    ));
    assert_eq!(
        sup_unresolved
            .request_external_isolation_handoff(&ApprovingAuthorizer("reaper-mix"), &boundary),
        Ok(true)
    );
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 0);
}

#[test]
fn readiness_transitions_drain_policy_validation_and_secret_safe_diagnostics() {
    // DrainPolicy defaults match Python (10.0s grace, 5.0s force_close).
    let def = DrainPolicy::default();
    assert_eq!(
        def.grace_period(),
        Duration::from_secs_f64(DEFAULT_GRACE_PERIOD_SECONDS)
    );
    assert_eq!(
        def.force_close_timeout(),
        Duration::from_secs_f64(DEFAULT_FORCE_CLOSE_TIMEOUT_SECONDS)
    );
    assert!(DrainPolicy::from_seconds(-0.1, 5.0).is_err());
    assert!(DrainPolicy::from_seconds(f64::NAN, 5.0).is_err());
    assert!(DrainPolicy::from_seconds(0.0, 0.0).is_err());
    assert!(DrainPolicy::from_seconds(0.0, -1.0).is_err());
    assert!(DrainPolicy::from_seconds(0.0, f64::INFINITY).is_err());

    let ctrl = AdmissionController::with_limits(1, 1).expect("limits");
    let coord = InstanceDrainCoordinator::with_controller(
        ctrl,
        DrainPolicy::from_seconds(0.0, 2.0).expect("policy"),
        LifecyclePolicy::default(),
    )
    .expect("coord");

    assert_eq!(coord.readiness(), ReadinessStatus::Ready);

    let secret_conn = "conn-secret-b2-999";
    let secret_tenant = "tenant-secret-b2-888";
    let sup = coord
        .admit_connection(
            call_ctx(secret_conn, secret_tenant, "call-secret-777"),
            None,
        )
        .expect("admit");

    // Global capacity exhausted -> NotReady(GlobalCapacityExhausted).
    assert_eq!(
        coord.readiness(),
        ReadinessStatus::NotReady(ReadinessReason::GlobalCapacityExhausted)
    );

    // Close and prune -> Ready again!
    let _ = sup.close(TerminalReason::Normal).expect("close");
    assert_eq!(coord.prune_closed_connections(), Ok(1));
    assert_eq!(coord.readiness(), ReadinessStatus::Ready);

    // Drain -> Stopped -> NotReady(Stopped).
    let report = coord.drain(None).expect("drain");
    assert_eq!(
        coord.readiness(),
        ReadinessStatus::NotReady(ReadinessReason::Stopped)
    );

    // Secret-safe Debug / Display check.
    let outputs = [
        format!("{coord:?}"),
        format!("{report}"),
        format!("{report:?}"),
        format!("{:?}", coord.telemetry_snapshot().unwrap()),
    ];
    for out in &outputs {
        assert!(!out.contains(secret_conn), "leaked conn_id in {out}");
        assert!(!out.contains(secret_tenant), "leaked tenant_id in {out}");
    }
}

#[test]
fn p1_1_panicking_telemetry_sink_during_drain_fails_closed_and_wakes_waiters() {
    struct PanickingDrainSink {
        entered: Arc<Barrier>,
    }
    impl TelemetrySink for PanickingDrainSink {
        fn record(&self, event: TelemetryEvent) {
            if matches!(
                event,
                TelemetryEvent::DrainStateChanged {
                    state: InstanceDrainState::Draining
                }
            ) {
                self.entered.wait();
                panic!("simulated panic in TelemetrySink during drain");
            }
        }
    }

    let entered = Arc::new(Barrier::new(2));
    let sink = Arc::new(PanickingDrainSink {
        entered: Arc::clone(&entered),
    });
    let coord = Arc::new(
        InstanceDrainCoordinator::from_config(
            &CoreConfig::default(),
            DrainPolicy::from_seconds(0.0, 2.0).expect("policy"),
            LifecyclePolicy::default(),
        )
        .with_telemetry_sink(sink),
    );

    let c_drain = Arc::clone(&coord);
    let drain_thread = thread::spawn(move || c_drain.drain(None));

    // Synchronize so drain_thread is in Draining inside TelemetrySink, then start a waiter.
    entered.wait();
    assert!(drain_thread.join().is_err());

    // Coordinator MUST NOT be wedged in Draining: it transitioned to Stopped with DrainFailed!
    assert_eq!(coord.state(), Ok(InstanceDrainState::Stopped));
    assert!(matches!(
        coord.wait_stopped(),
        Err(CoreError::DrainFailed { .. })
    ));
    assert!(matches!(
        coord.drain(None),
        Err(CoreError::DrainFailed { .. })
    ));
}

#[test]
fn p1_2_direct_start_workers_rejected_immediately_during_grace_period() {
    let coord = Arc::new(InstanceDrainCoordinator::from_config(
        &CoreConfig::default(),
        // Long grace_period (5s) so Phase 2a cancellation has NOT run yet!
        DrainPolicy::from_seconds(5.0, 2.0).expect("policy"),
        LifecyclePolicy::default(),
    ));

    // Connection 1 is already active and will close gracefully after we test Connection 2.
    let sup1 = coord
        .admit_connection(call_ctx("conn-grace-1", "tenant-g2", "call-1"), None)
        .expect("admit 1");
    let mut guards1 = coord
        .start_workers_for_call(&sup1, 1)
        .expect("start worker 1");
    let worker1 = guards1.pop().unwrap();

    // Connection 2 is admitted BEFORE drain, with 0 workers started yet.
    let sup2 = coord
        .admit_connection(call_ctx("conn-grace-2", "tenant-g2", "call-2"), None)
        .expect("admit 2");

    // Start drain() in background; it enters Draining and waits in Phase 1 grace_period.
    let c_drain = Arc::clone(&coord);
    let drain_thread = thread::spawn(move || c_drain.drain(None).expect("drain ok"));

    // Spin briefly on state check until coordinator is in Draining (bounded by watchdog).
    let deadline = std::time::Instant::now() + WATCHDOG;
    while coord.state() != Ok(InstanceDrainState::Draining) {
        assert!(
            std::time::Instant::now() < deadline,
            "watchdog waiting for Draining"
        );
        thread::yield_now();
    }

    // Even BEFORE Phase 2a cancellation, direct `sup2.start_workers(1)` MUST be rejected!
    assert!(!sup2.cancellation_token().is_cancelled());
    assert_eq!(
        sup2.start_workers(1).unwrap_err(),
        CoreError::InstanceDraining
    );

    // Meanwhile worker1 was NOT prematurely cancelled during grace_period and closes gracefully.
    assert!(!worker1.cancellation_token().is_cancelled());
    worker1.finish(WorkerExitStatus::Normal).expect("exit 1");
    let _ = sup1.close(TerminalReason::Normal).expect("close 1");
    let _ = sup2.close(TerminalReason::Normal).expect("close 2");

    let report = drain_thread.join().expect("drain joined");
    assert_eq!(report.initial_connections, 2);
    assert_eq!(report.graceful_completions, 2);
    assert_eq!(report.unresolved_connections, 0);
}

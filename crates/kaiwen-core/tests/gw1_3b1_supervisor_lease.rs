//! Deterministic GW1.3-B1 tests for `ConnectionSupervisor`, `PrincipalConnectionSupervisor`,
//! cooperative cancellation, LIFO cleanup, and termination-gated lease ownership.
//!
//! Uses `std::sync::Barrier`, `Condvar`, and finite watchdogs so CI cannot hang indefinitely.
//! These tests verify deterministic cooperative-worker and callback observations without claiming
//! forced preemption of arbitrary non-cooperative OS threads.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use kaiwen_core::admission::AdmissionController;
use kaiwen_core::error::CoreError;
use kaiwen_core::identity::{
    resolve_verified_connection_context, resolve_verified_principal_context, CallAuthorizationPort,
    CallId, ConnectionId, PrincipalAuthorizationPort, PrincipalId, ProviderAuthenticatorPort,
    ProviderId, ProviderPrincipal, ScopeSet, TenantCallBinding, TenantId, TenantPrincipalBinding,
    UntrustedConnectionClaims, VerifiedConnectionContext, VerifiedPrincipalContext,
};
use kaiwen_core::lifecycle::{
    ConnectionState, LifecyclePolicy, TerminalReason, TerminationConfirmation,
};
use kaiwen_core::supervisor::{
    CleanupOutcome, CleanupPhase, ConnectionSupervisor, ExternalIsolationBoundary,
    PrincipalConnectionSupervisor, WorkerExitStatus,
};

const WATCHDOG: Duration = Duration::from_secs(5);

struct TestAuth;
impl ProviderAuthenticatorPort for TestAuth {
    fn authenticate_provider(
        &self,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<ProviderPrincipal, CoreError> {
        Ok(ProviderPrincipal::new(ProviderId::new("provider-b1")?))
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

#[test]
fn normal_worker_completion_and_principal_supervisor_release_once() {
    let controller = AdmissionController::with_limits(4, 2).expect("limits");

    // Call supervisor
    let sup = ConnectionSupervisor::new(
        call_ctx("conn-normal-1", "tenant-a", "call-1"),
        LifecyclePolicy::default(),
    );
    assert_eq!(sup.admit(&controller), Ok(true));
    assert_eq!(sup.state(), Ok(ConnectionState::Admitted));
    assert_eq!(controller.snapshot().unwrap().active_connections, 1);

    let mut guards = sup.start_workers(2).expect("start 2 workers");
    assert_eq!(sup.state(), Ok(ConnectionState::Active));

    guards
        .pop()
        .unwrap()
        .finish(WorkerExitStatus::Normal)
        .expect("worker 1 done");
    guards
        .pop()
        .unwrap()
        .finish(WorkerExitStatus::Normal)
        .expect("worker 0 done");

    let outcome = sup.close(TerminalReason::Normal).expect("close");
    assert_eq!(outcome.state(), ConnectionState::Closed);
    assert_eq!(outcome.reason(), TerminalReason::Normal);
    assert_eq!(
        outcome.termination_confirmation(),
        TerminationConfirmation::ConfirmedClean
    );
    let acc = sup.accounting().expect("accounting");
    assert_eq!(acc.completed_workers, 2);
    assert_eq!(acc.outstanding_workers, 0);
    assert!(!acc.lease_active);
    assert!(acc.lease_released);
    assert_eq!(controller.snapshot().unwrap().active_connections, 0);

    // Principal supervisor via from_admitted_lease
    let p_lease = controller
        .acquire_principal(principal_ctx("conn-p-normal", "tenant-a", "user-1"))
        .expect("principal lease");
    let p_sup =
        PrincipalConnectionSupervisor::from_admitted_lease(p_lease, LifecyclePolicy::default());
    assert_eq!(p_sup.state(), Ok(ConnectionState::Admitted));
    let mut p_guards = p_sup.start_workers(1).expect("start principal worker");
    p_guards
        .pop()
        .unwrap()
        .finish(WorkerExitStatus::Normal)
        .expect("done");
    let p_outcome = p_sup.close(TerminalReason::Normal).expect("close");
    assert_eq!(p_outcome.state(), ConnectionState::Closed);
    assert_eq!(controller.snapshot().unwrap().active_connections, 0);
}

#[test]
fn cooperative_cancellation_and_worker_failure_cancels_siblings() {
    let controller = AdmissionController::with_limits(4, 2).expect("limits");
    let sup = Arc::new(ConnectionSupervisor::new(
        call_ctx("conn-sib-1", "tenant-a", "call-sib"),
        LifecyclePolicy::default(),
    ));
    assert_eq!(sup.admit(&controller), Ok(true));

    let mut guards = sup.start_workers(2).expect("start 2 workers");
    let worker1_guard = guards.pop().unwrap();
    let worker0_guard = guards.pop().unwrap();

    let started_barrier = Arc::new(Barrier::new(2));
    let b_clone = Arc::clone(&started_barrier);

    // Sibling worker 1 waits for cooperative cancellation triggered by worker 0 failure.
    let t1 = thread::spawn(move || {
        let token = worker1_guard.cancellation_token();
        b_clone.wait();
        let saw_cancel = token.wait_cancelled_timeout(WATCHDOG);
        assert!(
            saw_cancel,
            "sibling must observe cancellation within watchdog"
        );
        worker1_guard
            .finish(WorkerExitStatus::Cancelled)
            .expect("worker 1 exit");
    });

    started_barrier.wait();
    assert!(!sup.cancellation_token().is_cancelled());

    // Worker 0 fails -> must immediately cancel sibling token!
    worker0_guard
        .finish(WorkerExitStatus::Failed)
        .expect("worker 0 fail");
    assert!(sup.cancellation_token().is_cancelled());

    t1.join().expect("sibling thread exited cleanly");

    let outcome = sup.close(TerminalReason::Normal).expect("close");
    assert_eq!(outcome.state(), ConnectionState::Failed);
    assert_eq!(outcome.reason(), TerminalReason::WorkerFailed);
    assert_eq!(
        outcome.termination_confirmation(),
        TerminationConfirmation::ConfirmedClean
    );
    assert_eq!(controller.snapshot().unwrap().active_connections, 0);
}

#[test]
fn last_worker_exits_while_cleanup_is_blocked_retains_lease_until_cleanup_finishes() {
    let controller = Arc::new(AdmissionController::with_limits(4, 2).expect("limits"));
    let sup = Arc::new(ConnectionSupervisor::new(
        call_ctx("conn-blk-clean", "tenant-a", "call-blk"),
        LifecyclePolicy::from_seconds(5.0, 5.0).expect("policy"),
    ));
    assert_eq!(sup.admit(&controller), Ok(true));

    let cleanup_entered = Arc::new(Barrier::new(2));
    let cleanup_release = Arc::new(Barrier::new(2));

    let ce = Arc::clone(&cleanup_entered);
    let cr = Arc::clone(&cleanup_release);
    let ctrl_in_cb = Arc::clone(&controller);

    sup.register_cleanup(move || {
        // Proves neither L2 nor L3 is held while executing cleanup callback.
        let snap = ctrl_in_cb.snapshot().expect("snapshot inside callback");
        assert_eq!(snap.active_connections, 1);
        ce.wait();
        cr.wait();
        CleanupOutcome::ConfirmedClean
    })
    .expect("register cleanup");

    let mut guards = sup.start_workers(1).expect("start worker");
    let worker_guard = guards.pop().unwrap();

    // Start close() in a background thread.
    let sup_close = Arc::clone(&sup);
    let close_thread = thread::spawn(move || sup_close.close(TerminalReason::Normal));

    // Worker waits for cancellation and exits immediately so cleanup starts and blocks on barrier.
    assert!(worker_guard
        .cancellation_token()
        .wait_cancelled_timeout(WATCHDOG));
    worker_guard
        .finish(WorkerExitStatus::Cancelled)
        .expect("worker exited");

    // Wait until teardown has entered the blocking cleanup callback.
    cleanup_entered.wait();

    // Even though outstanding_workers == 0, cleanup is still running -> lease MUST remain active!
    let acc_during = sup.accounting().expect("accounting");
    assert_eq!(acc_during.outstanding_workers, 0);
    assert_eq!(acc_during.cleanup_phase, CleanupPhase::InProgress);
    assert_eq!(acc_during.outstanding_cleanups, 1);
    assert!(acc_during.lease_active);
    assert!(!acc_during.lease_released);
    assert_eq!(controller.snapshot().unwrap().active_connections, 1);

    // Bounded observation wait returns Ok(None) while cleanup remains blocked.
    assert_eq!(sup.wait_closed_timeout(Duration::from_millis(15)), Ok(None));

    // Unblock cleanup callback -> lease is now released exactly once.
    cleanup_release.wait();
    let outcome = close_thread
        .join()
        .expect("close thread joined")
        .expect("close ok");
    assert_eq!(outcome.state(), ConnectionState::Closed);
    assert_eq!(
        outcome.termination_confirmation(),
        TerminationConfirmation::ConfirmedClean
    );
    assert_eq!(controller.snapshot().unwrap().active_connections, 0);
    assert!(sup.accounting().unwrap().lease_released);
}

#[test]
fn cleanup_completes_while_worker_live_retains_lease_and_late_exit_preserves_immutable_outcome() {
    let controller = AdmissionController::with_limits(4, 2).expect("limits");
    let sup = Arc::new(ConnectionSupervisor::new(
        call_ctx("conn-late-worker", "tenant-a", "call-late"),
        // Short cleanup_timeout (30ms) so worker wait times out deterministically.
        LifecyclePolicy::from_seconds(1.0, 0.03).expect("policy"),
    ));
    assert_eq!(sup.admit(&controller), Ok(true));

    // Register a fast cleanup that succeeds before the deadline? No: worker wait consumes the
    // 30ms deadline, so to test cleanup completing while worker stays live we register 0 cleanups
    // (or a cleanup verified separately). Here 0 pending cleanups means cleanup phase completes
    // with 0 unresolved cleanups while worker 0 is still live!
    let mut guards = sup.start_workers(1).expect("start worker");
    let worker_guard = guards.pop().unwrap();

    // close() observes worker timeout while worker_guard is still held.
    let outcome = sup.close(TerminalReason::Normal).expect("close timed out");
    assert_eq!(outcome.state(), ConnectionState::Failed);
    assert_eq!(outcome.reason(), TerminalReason::Timeout);
    assert_eq!(
        outcome.termination_confirmation(),
        TerminationConfirmation::UnverifiedOrUnresolved
    );

    // Capacity lease MUST remain retained while worker is still live!
    let acc_after_timeout = sup.accounting().expect("accounting");
    assert_eq!(acc_after_timeout.outstanding_workers, 1);
    assert_eq!(acc_after_timeout.cleanup_phase, CleanupPhase::Completed);
    assert!(acc_after_timeout.lease_active);
    assert!(!acc_after_timeout.lease_released);
    assert_eq!(controller.snapshot().unwrap().active_connections, 1);

    // Late worker finally exits -> historical outcome MUST NOT change, while live accounting
    // updates and releases the lease exactly once!
    worker_guard
        .finish(WorkerExitStatus::Cancelled)
        .expect("late exit");

    assert_eq!(sup.outcome().expect("outcome"), Some(outcome));
    assert_eq!(sup.state(), Ok(ConnectionState::Failed));
    let acc_after_late = sup.accounting().expect("accounting");
    assert_eq!(acc_after_late.outstanding_workers, 0);
    assert!(!acc_after_late.lease_active);
    assert!(acc_after_late.lease_released);
    assert_eq!(controller.snapshot().unwrap().active_connections, 0);
}

#[test]
fn cleanup_lifo_order_panic_unresolved_and_external_isolation_handoff() {
    let controller = AdmissionController::with_limits(4, 2).expect("limits");
    let sup = ConnectionSupervisor::new(
        call_ctx("conn-lifo-1", "tenant-a", "call-lifo"),
        LifecyclePolicy::default(),
    );
    assert_eq!(sup.admit(&controller), Ok(true));

    let order = Arc::new(Mutex::new(Vec::<usize>::new()));

    // Register 3 cleanups: 1 (ConfirmedClean), 2 (panic), 3 (FailedResourceUnresolved).
    // Execution order MUST be LIFO: 3, 2, 1.
    let o1 = Arc::clone(&order);
    sup.register_cleanup(move || {
        o1.lock().unwrap().push(1);
        CleanupOutcome::ConfirmedClean
    })
    .unwrap();

    let o2 = Arc::clone(&order);
    sup.register_cleanup(move || {
        o2.lock().unwrap().push(2);
        panic!("simulated cleanup panic");
    })
    .unwrap();

    let o3 = Arc::clone(&order);
    sup.register_cleanup(move || {
        o3.lock().unwrap().push(3);
        CleanupOutcome::FailedResourceUnresolved
    })
    .unwrap();

    let outcome = sup.close(TerminalReason::Normal).expect("close");
    assert_eq!(*order.lock().unwrap(), vec![3, 2, 1]);
    assert_eq!(outcome.state(), ConnectionState::Failed);
    assert_eq!(outcome.reason(), TerminalReason::CleanupFailed);
    assert_eq!(
        outcome.termination_confirmation(),
        TerminationConfirmation::UnverifiedOrUnresolved
    );

    // Unresolved cleanups (2: callback #3 + panicking callback #2) retain the capacity lease!
    let acc = sup.accounting().unwrap();
    assert_eq!(acc.completed_cleanups, 3);
    assert_eq!(acc.unresolved_cleanups, 2);
    assert!(acc.lease_active);
    assert!(!acc.lease_released);
    assert_eq!(controller.snapshot().unwrap().active_connections, 1);

    // Explicit external isolation boundary handoff discharges unresolved obligation and releases
    // the lease at most once without rewriting historical outcome.
    assert!(ExternalIsolationBoundary::new("").is_err());
    assert!(ExternalIsolationBoundary::new("bad\nboundary").is_err());
    let boundary =
        ExternalIsolationBoundary::new("external-process-reaper-v1").expect("valid boundary");
    assert_eq!(sup.confirm_external_isolation_handoff(&boundary), Ok(true));
    assert_eq!(sup.confirm_external_isolation_handoff(&boundary), Ok(false));

    assert_eq!(sup.outcome().unwrap(), Some(outcome));
    assert_eq!(controller.snapshot().unwrap().active_connections, 0);
    assert!(sup.accounting().unwrap().external_isolation_confirmed);
    assert!(sup.accounting().unwrap().lease_released);
}

#[test]
fn cleanup_failed_but_resource_verified_records_failed_and_releases_lease() {
    let controller = AdmissionController::with_limits(4, 2).expect("limits");
    let sup = ConnectionSupervisor::new(
        call_ctx("conn-verified-err", "tenant-a", "call-ver"),
        LifecyclePolicy::default(),
    );
    assert_eq!(sup.admit(&controller), Ok(true));
    sup.register_cleanup(|| CleanupOutcome::FailedButResourceVerified)
        .unwrap();

    let outcome = sup.close(TerminalReason::Normal).expect("close");
    assert_eq!(outcome.state(), ConnectionState::Failed);
    assert_eq!(outcome.reason(), TerminalReason::CleanupFailed);
    assert_eq!(
        outcome.termination_confirmation(),
        TerminationConfirmation::ConfirmedClean
    );
    assert_eq!(controller.snapshot().unwrap().active_connections, 0);
    assert!(sup.accounting().unwrap().lease_released);
}

#[test]
fn concurrent_single_flight_close_runs_cleanup_once_and_returns_identical_outcome() {
    let controller = AdmissionController::with_limits(4, 2).expect("limits");
    let sup = Arc::new(ConnectionSupervisor::new(
        call_ctx("conn-sf-close", "tenant-a", "call-sf"),
        LifecyclePolicy::default(),
    ));
    assert_eq!(sup.admit(&controller), Ok(true));

    let cleanup_runs = Arc::new(Mutex::new(0usize));
    let runs_clone = Arc::clone(&cleanup_runs);
    sup.register_cleanup(move || {
        *runs_clone.lock().unwrap() += 1;
        CleanupOutcome::ConfirmedClean
    })
    .unwrap();

    let caller_count = 6;
    let barrier = Arc::new(Barrier::new(caller_count));
    let mut handles = Vec::with_capacity(caller_count);
    for _ in 0..caller_count {
        let s = Arc::clone(&sup);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            s.close(TerminalReason::Normal).expect("close ok")
        }));
    }

    let outcomes: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("thread joined"))
        .collect();
    assert_eq!(*cleanup_runs.lock().unwrap(), 1);
    for o in &outcomes {
        assert_eq!(o, &outcomes[0]);
        assert_eq!(o.state(), ConnectionState::Closed);
    }
    assert_eq!(controller.snapshot().unwrap().active_connections, 0);
}

#[test]
fn dropping_supervisor_handle_while_worker_live_does_not_prematurely_release_lease() {
    let controller = AdmissionController::with_limits(4, 2).expect("limits");
    let sup = ConnectionSupervisor::new(
        call_ctx("conn-drop-sup", "tenant-a", "call-drop"),
        LifecyclePolicy::default(),
    );
    assert_eq!(sup.admit(&controller), Ok(true));
    let mut guards = sup.start_workers(1).expect("start worker");
    let worker_guard = guards.pop().unwrap();

    // Drop the external supervisor handle while worker_guard is still live.
    drop(sup);

    // Capacity MUST still be reserved because WorkerGuard keeps SupervisorInner alive!
    assert_eq!(controller.snapshot().unwrap().active_connections, 1);

    // Once the worker exits (dropping the last Arc<SupervisorInner>), no cycle exists so
    // resources are reclaimed cleanly.
    worker_guard
        .finish(WorkerExitStatus::Normal)
        .expect("worker done");
    assert_eq!(controller.snapshot().unwrap().active_connections, 0);
}

#[test]
fn supervisor_diagnostics_and_errors_are_secret_safe() {
    let controller = AdmissionController::with_limits(1, 1).expect("limits");
    let secret_conn = "conn-secret-b1-999";
    let secret_tenant = "tenant-secret-b1-888";
    let secret_call = "call-secret-b1-777";

    let sup = ConnectionSupervisor::new(
        call_ctx(secret_conn, secret_tenant, secret_call),
        LifecyclePolicy::default(),
    );
    assert_eq!(sup.admit(&controller), Ok(true));
    let guards = sup.start_workers(1).expect("start");
    let token = sup.cancellation_token();
    let invalid_transition = sup.admit(&controller).unwrap_err();

    let outputs = [
        format!("{sup:?}"),
        format!("{:?}", guards[0]),
        format!("{token:?}"),
        format!("{invalid_transition}"),
        format!("{invalid_transition:?}"),
    ];

    for out in &outputs {
        assert!(!out.contains(secret_conn), "leaked conn_id in {out}");
        assert!(!out.contains(secret_tenant), "leaked tenant_id in {out}");
        assert!(!out.contains(secret_call), "leaked call_id in {out}");
    }
}

#[test]
fn external_isolation_handoff_during_closing_releases_lease_without_claiming_confirmed_clean() {
    let controller = AdmissionController::with_limits(4, 2).expect("limits");
    let sup = Arc::new(ConnectionSupervisor::new(
        call_ctx("conn-handoff-closing", "tenant-a", "call-hc"),
        LifecyclePolicy::default(),
    ));
    assert_eq!(sup.admit(&controller), Ok(true));

    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let e_cb = Arc::clone(&entered);
    let r_cb = Arc::clone(&release);

    sup.register_cleanup(move || {
        e_cb.wait();
        r_cb.wait();
        CleanupOutcome::FailedResourceUnresolved
    })
    .unwrap();

    let sup_close = Arc::clone(&sup);
    let close_thread = thread::spawn(move || sup_close.close(TerminalReason::Normal));

    // Wait until teardown is in Closing inside the cleanup callback.
    entered.wait();
    assert_eq!(sup.state(), Ok(ConnectionState::Closing));

    // Perform external isolation handoff WHILE Closing -> releases lease immediately.
    let boundary = ExternalIsolationBoundary::new("reaper-closing-handoff").expect("valid");
    assert_eq!(sup.confirm_external_isolation_handoff(&boundary), Ok(true));
    assert_eq!(controller.snapshot().unwrap().active_connections, 0);

    // Let cleanup finish with FailedResourceUnresolved -> outcome MUST be Failed +
    // UnverifiedOrUnresolved (NEVER ConfirmedClean!).
    release.wait();
    let outcome = close_thread.join().expect("join").expect("close ok");
    assert_eq!(outcome.state(), ConnectionState::Failed);
    assert_eq!(outcome.reason(), TerminalReason::CleanupFailed);
    assert_eq!(
        outcome.termination_confirmation(),
        TerminationConfirmation::UnverifiedOrUnresolved
    );
    assert_eq!(controller.snapshot().unwrap().active_connections, 0);
}

#[test]
fn large_duration_waits_do_not_overflow_panic() {
    let controller = AdmissionController::with_limits(2, 2).expect("limits");
    let sup = ConnectionSupervisor::new(
        call_ctx("conn-max-dur", "tenant-a", "call-md"),
        LifecyclePolicy::default(),
    );
    assert_eq!(sup.admit(&controller), Ok(true));
    let _ = sup.close(TerminalReason::Normal).expect("close");

    // Duration::MAX must not panic on Instant::now().checked_add(Duration::MAX).
    assert!(sup
        .cancellation_token()
        .wait_cancelled_timeout(Duration::MAX));
    assert!(sup
        .wait_closed_timeout(Duration::MAX)
        .expect("ok")
        .is_some());
}

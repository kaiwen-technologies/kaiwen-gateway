//! Deterministic GW1.3-A parity, concurrency, stale-lease, and lifecycle transition tests.
//!
//! Directly replays `tests/fixtures/gw0_golden_v1.json` defaults and uses `std::sync::Barrier`
//! synchronization rather than timing-sensitive sleeps.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use kaiwen_core::admission::{AdmissionController, AdmissionSnapshot};
use kaiwen_core::config::CoreConfig;
use kaiwen_core::error::CoreError;
use kaiwen_core::identity::{
    resolve_verified_connection_context, resolve_verified_principal_context, CallAuthorizationPort,
    CallId, ConnectionId, PrincipalAuthorizationPort, PrincipalId, ProviderAuthenticatorPort,
    ProviderId, ProviderPrincipal, ScopeSet, TenantCallBinding, TenantId, TenantPrincipalBinding,
    UntrustedConnectionClaims, VerifiedConnectionContext, VerifiedPrincipalContext,
};
use kaiwen_core::lifecycle::{
    ConnectionLifecycleStateMachine, ConnectionOutcome, ConnectionState, LifecyclePolicy,
    TerminalReason, TerminationConfirmation, DEFAULT_CLEANUP_TIMEOUT_SECONDS,
    DEFAULT_STARTUP_TIMEOUT_SECONDS,
};
use serde_json::Value;

fn load_golden_fixture() -> Value {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixture_path = manifest_dir
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
        .join("gw0_golden_v1.json");
    let raw = std::fs::read_to_string(&fixture_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", fixture_path.display()));
    serde_json::from_str(&raw).expect("valid gw0_golden_v1.json")
}

struct TestAuthenticator;

impl ProviderAuthenticatorPort for TestAuthenticator {
    fn authenticate_provider(
        &self,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<ProviderPrincipal, CoreError> {
        Ok(ProviderPrincipal::new(ProviderId::new("provider-gw13a")?))
    }
}

struct TestCallAuthorizer {
    tenant_id: String,
    call_id: String,
}

impl CallAuthorizationPort for TestCallAuthorizer {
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

struct TestPrincipalAuthorizer {
    tenant_id: String,
    principal_id: String,
}

impl PrincipalAuthorizationPort for TestPrincipalAuthorizer {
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

fn make_call_context(conn_id: &str, tenant_id: &str, call_id: &str) -> VerifiedConnectionContext {
    let claims = UntrustedConnectionClaims::default();
    let authorizer = TestCallAuthorizer {
        tenant_id: tenant_id.to_owned(),
        call_id: call_id.to_owned(),
    };
    resolve_verified_connection_context(
        &TestAuthenticator,
        &authorizer,
        ConnectionId::new(conn_id).expect("valid connection_id"),
        Some(&claims),
    )
    .expect("verified connection context")
}

fn make_principal_context(
    conn_id: &str,
    tenant_id: &str,
    principal_id: &str,
) -> VerifiedPrincipalContext {
    let claims = UntrustedConnectionClaims::default();
    let authorizer = TestPrincipalAuthorizer {
        tenant_id: tenant_id.to_owned(),
        principal_id: principal_id.to_owned(),
    };
    resolve_verified_principal_context(
        &TestAuthenticator,
        &authorizer,
        ConnectionId::new(conn_id).expect("valid connection_id"),
        Some(&claims),
    )
    .expect("verified principal context")
}

#[test]
fn admission_defaults_match_golden_fixture_and_validate_limits() {
    let fixture = load_golden_fixture();
    let defaults = &fixture["core_defaults"];
    let expected_global = usize::try_from(
        defaults["max_concurrent_connections"]
            .as_u64()
            .expect("u64 global"),
    )
    .expect("fits usize");
    let expected_tenant = usize::try_from(
        defaults["max_connections_per_tenant"]
            .as_u64()
            .expect("u64 per_tenant"),
    )
    .expect("fits usize");

    let ctrl_default = AdmissionController::default();
    let ctrl_from_config = AdmissionController::from_config(&CoreConfig::default());

    for ctrl in [&ctrl_default, &ctrl_from_config] {
        assert_eq!(ctrl.max_concurrent_connections(), expected_global);
        assert_eq!(ctrl.max_connections_per_tenant(), expected_tenant);
        assert_eq!(
            ctrl.snapshot().expect("snapshot"),
            AdmissionSnapshot {
                active_connections: 0,
                available_capacity: expected_global,
                max_concurrent_connections: expected_global,
                max_connections_per_tenant: expected_tenant,
                active_tenants: 0,
            }
        );
    }

    assert!(AdmissionController::with_limits(0, 1).is_err());
    assert!(AdmissionController::with_limits(10, 0).is_err());
    assert!(AdmissionController::with_limits(5, 6).is_err());
    assert!(AdmissionController::with_limits(10_001, 10).is_err());
}

#[test]
fn admission_enforces_exact_check_order_shared_pool_and_tenant_pruning() {
    let controller = AdmissionController::with_limits(3, 2).expect("valid limits");
    let tenant_a = TenantId::new("tenant-alpha").expect("valid tenant");
    let tenant_b = TenantId::new("tenant-beta").expect("valid tenant");

    // 1. Call + Principal connections share the same global and per-tenant capacity pool.
    let call_lease_1 = controller
        .acquire(make_call_context("conn-1", "tenant-alpha", "call-1"))
        .expect("admit call 1");
    let principal_lease_1 = controller
        .acquire_principal(make_principal_context(
            "conn-2",
            "tenant-alpha",
            "user-alpha",
        ))
        .expect("admit principal 1");

    assert_eq!(
        controller
            .active_connections_for_tenant(&tenant_a)
            .expect("tenant count"),
        2
    );

    // 2. Per-tenant ceiling hit on tenant-alpha (2/2), while global is 2/3.
    assert_eq!(
        controller
            .acquire(make_call_context("conn-3", "tenant-alpha", "call-3"))
            .unwrap_err(),
        CoreError::TenantCapacityExceeded {
            limit: 2,
            current: 2
        }
    );

    // 3. Duplicate check MUST fire before tenant capacity check when conn-1 is already active.
    assert_eq!(
        controller
            .acquire(make_call_context("conn-1", "tenant-alpha", "call-dup"))
            .unwrap_err(),
        CoreError::DuplicateConnectionAdmission
    );

    // 4. Another tenant fills the remaining global slot (3/3).
    let call_lease_b = controller
        .acquire(make_call_context("conn-3", "tenant-beta", "call-b1"))
        .expect("admit tenant-beta");

    assert_eq!(
        controller.snapshot().expect("snapshot"),
        AdmissionSnapshot {
            active_connections: 3,
            available_capacity: 0,
            max_concurrent_connections: 3,
            max_connections_per_tenant: 2,
            active_tenants: 2,
        }
    );

    // 5. Duplicate check MUST fire before global capacity check when global is 3/3.
    assert_eq!(
        controller
            .acquire_principal(make_principal_context(
                "conn-2",
                "tenant-gamma",
                "user-gamma",
            ))
            .unwrap_err(),
        CoreError::DuplicateConnectionAdmission
    );

    // 6. Global capacity check fires for a new connection_id (3/3).
    assert_eq!(
        controller
            .acquire(make_call_context("conn-4", "tenant-gamma", "call-g1"))
            .unwrap_err(),
        CoreError::GlobalCapacityExceeded {
            limit: 3,
            current: 3
        }
    );

    // 7. Release and verify tenant-count pruning to zero.
    assert_eq!(call_lease_b.release(), Ok(true));
    assert_eq!(
        controller
            .active_connections_for_tenant(&tenant_b)
            .expect("pruned"),
        0
    );
    assert_eq!(controller.snapshot().expect("snapshot").active_tenants, 1);

    assert_eq!(call_lease_1.release(), Ok(true));
    assert_eq!(principal_lease_1.release(), Ok(true));

    assert_eq!(
        controller.snapshot().expect("snapshot"),
        AdmissionSnapshot {
            active_connections: 0,
            available_capacity: 3,
            max_concurrent_connections: 3,
            max_connections_per_tenant: 2,
            active_tenants: 0,
        }
    );
}

#[test]
fn double_release_stale_generation_token_and_cross_controller_isolation() {
    let ctrl_a = AdmissionController::with_limits(4, 4).expect("ctrl a");
    let ctrl_b = AdmissionController::with_limits(4, 4).expect("ctrl b");

    let lease_gen1 = ctrl_a
        .acquire(make_call_context("conn-reuse", "tenant-a", "call-1"))
        .expect("gen1 acquire");

    // Cross-controller misuse must fail with InvalidLease and leave lease active in ctrl_a.
    assert!(matches!(
        ctrl_b.release_lease(&lease_gen1),
        Err(CoreError::InvalidLease { .. })
    ));
    assert_eq!(ctrl_b.is_active_lease(&lease_gen1), Ok(false));
    assert_eq!(ctrl_a.is_active_lease(&lease_gen1), Ok(true));

    // Principal lease cross-controller check.
    let principal_a = ctrl_a
        .acquire_principal(make_principal_context("conn-p1", "tenant-a", "user-1"))
        .expect("principal acquire");
    assert!(matches!(
        ctrl_b.release_principal_lease(&principal_a),
        Err(CoreError::InvalidLease { .. })
    ));
    assert_eq!(ctrl_b.is_active_principal_lease(&principal_a), Ok(false));
    assert_eq!(ctrl_a.release_principal_lease(&principal_a), Ok(true));
    assert_eq!(principal_a.release(), Ok(false));

    // Explicit release is exactly-once and idempotent.
    assert_eq!(ctrl_a.release_lease(&lease_gen1), Ok(true));
    assert_eq!(lease_gen1.release(), Ok(false));
    assert!(!lease_gen1.is_active());

    // Re-admit the same connection_id under a new generation token.
    let lease_gen2 = ctrl_a
        .acquire(make_call_context("conn-reuse", "tenant-a", "call-2"))
        .expect("gen2 acquire");
    assert_eq!(ctrl_a.is_active_lease(&lease_gen1), Ok(false));
    assert_eq!(ctrl_a.is_active_lease(&lease_gen2), Ok(true));

    // Releasing or dropping stale gen1 lease MUST NOT affect gen2!
    assert_eq!(lease_gen1.release(), Ok(false));
    drop(lease_gen1);
    assert_eq!(ctrl_a.is_active_lease(&lease_gen2), Ok(true));
    assert_eq!(ctrl_a.snapshot().expect("snapshot").active_connections, 1);

    // Dropping gen2 releases capacity cleanly in GW1.3-A.
    drop(lease_gen2);
    assert_eq!(ctrl_a.snapshot().expect("snapshot").active_connections, 0);
    assert_eq!(ctrl_a.snapshot().expect("snapshot").active_tenants, 0);
}

#[test]
fn concurrent_acquisition_barrier_never_exceeds_global_or_tenant_limits() {
    let global_limit = 8;
    let tenant_limit = 3;
    let thread_count = 24;
    let controller =
        Arc::new(AdmissionController::with_limits(global_limit, tenant_limit).expect("limits"));
    let start_barrier = Arc::new(Barrier::new(thread_count));
    let release_barrier = Arc::new(Barrier::new(thread_count));

    let mut handles = Vec::with_capacity(thread_count);
    for idx in 0..thread_count {
        let ctrl = Arc::clone(&controller);
        let b_start = Arc::clone(&start_barrier);
        let b_release = Arc::clone(&release_barrier);
        handles.push(thread::spawn(move || {
            // Distribute across 4 tenants (6 threads per tenant).
            let tenant = format!("tenant-{}", idx % 4);
            let conn = format!("conn-race-{idx}");
            b_start.wait();
            let result = if idx % 2 == 0 {
                ctrl.acquire(make_call_context(&conn, &tenant, &format!("call-{idx}")))
                    .map(|lease| (tenant.clone(), Some(lease), None))
            } else {
                ctrl.acquire_principal(make_principal_context(
                    &conn,
                    &tenant,
                    &format!("principal-{idx}"),
                ))
                .map(|lease| (tenant.clone(), None, Some(lease)))
            };

            // Hold leases until all threads have attempted acquisition so we can assert
            // exact peak concurrency without sleeps.
            b_release.wait();

            let admitted = result.is_ok();
            let tenant_key = TenantId::new(&tenant).expect("valid tenant");
            let snap = ctrl.snapshot().expect("snapshot");
            assert!(snap.active_connections <= global_limit);
            assert!(
                ctrl.active_connections_for_tenant(&tenant_key)
                    .expect("tenant count")
                    <= tenant_limit
            );

            if let Ok((_t, call_lease, principal_lease)) = result {
                if let Some(l) = call_lease {
                    assert_eq!(l.release(), Ok(true));
                    assert_eq!(l.release(), Ok(false));
                }
                if let Some(l) = principal_lease {
                    assert_eq!(l.release(), Ok(true));
                    assert_eq!(l.release(), Ok(false));
                }
            }
            (tenant, admitted)
        }));
    }

    let mut total_admitted = 0usize;
    let mut per_tenant_admitted: BTreeMap<String, usize> = BTreeMap::new();
    for handle in handles {
        let (tenant, admitted) = handle.join().expect("thread did not panic");
        if admitted {
            total_admitted += 1;
            *per_tenant_admitted.entry(tenant).or_insert(0) += 1;
        }
    }

    assert_eq!(total_admitted, global_limit);
    for count in per_tenant_admitted.values() {
        assert!(*count <= tenant_limit);
    }

    // All leases released and all tenant entries pruned.
    assert_eq!(
        controller.snapshot().expect("final snapshot"),
        AdmissionSnapshot {
            active_connections: 0,
            available_capacity: global_limit,
            max_concurrent_connections: global_limit,
            max_connections_per_tenant: tenant_limit,
            active_tenants: 0,
        }
    );
}

#[test]
fn admission_and_lifecycle_outputs_are_secret_safe() {
    let controller = AdmissionController::with_limits(2, 1).expect("limits");
    let secret_conn = "conn-secret-tok-999";
    let secret_tenant = "tenant-secret-pii-888";
    let secret_call = "call-secret-777";
    let secret_principal = "principal-secret-666";

    let lease = controller
        .acquire(make_call_context(secret_conn, secret_tenant, secret_call))
        .expect("admit call");

    let dup_err = controller
        .acquire(make_call_context(secret_conn, secret_tenant, secret_call))
        .unwrap_err();
    let tenant_err = controller
        .acquire_principal(make_principal_context(
            "conn-other",
            secret_tenant,
            secret_principal,
        ))
        .unwrap_err();

    let formatted_outputs = [
        format!("{controller:?}"),
        format!("{lease:?}"),
        format!("{dup_err}"),
        format!("{dup_err:?}"),
        format!("{tenant_err}"),
        format!("{tenant_err:?}"),
    ];

    for output in &formatted_outputs {
        assert!(!output.contains(secret_conn), "leaked conn_id in {output}");
        assert!(
            !output.contains(secret_tenant),
            "leaked tenant_id in {output}"
        );
        assert!(!output.contains(secret_call), "leaked call_id in {output}");
        assert!(
            !output.contains(secret_principal),
            "leaked principal_id in {output}"
        );
    }
}

#[test]
fn lifecycle_transition_matrix_matches_exact_python_contract() {
    use ConnectionState::*;

    let expected_allowed: &[(ConnectionState, &[ConnectionState])] = &[
        (New, &[Authenticating, Rejected]),
        (Authenticating, &[Admitted, Rejected]),
        (Admitted, &[Active, Closing]),
        (Active, &[Closing]),
        (Closing, &[Closed, Failed]),
        (Closed, &[]),
        (Failed, &[]),
        (Rejected, &[]),
    ];

    assert_eq!(ConnectionState::ALL.len(), 8);
    assert_eq!(expected_allowed.len(), 8);

    for (from, allowed) in expected_allowed {
        assert_eq!(from.allowed_transitions(), *allowed);
        for target in ConnectionState::ALL {
            let should_allow = allowed.contains(target);
            assert_eq!(
                from.can_transition_to(*target),
                should_allow,
                "transition mismatch for {from} -> {target}"
            );
        }
    }

    assert!(Closed.is_terminal());
    assert!(Failed.is_terminal());
    assert!(Rejected.is_terminal());
    assert!(!New.is_terminal());
    assert!(!Authenticating.is_terminal());
    assert!(!Admitted.is_terminal());
    assert!(!Active.is_terminal());
    assert!(!Closing.is_terminal());
    assert!(Active.is_active());
    assert!(!Admitted.is_active());
}

#[test]
fn lifecycle_state_machine_enforces_terminal_immutability_and_termination_confirmation() {
    // 1. Clean normal lifecycle: NEW -> AUTHENTICATING -> ADMITTED -> ACTIVE -> CLOSING -> CLOSED.
    let mut sm = ConnectionLifecycleStateMachine::new();
    assert_eq!(sm.state(), ConnectionState::New);
    assert!(sm.outcome().is_none());

    sm.transition(ConnectionState::Authenticating)
        .expect("NEW -> AUTHENTICATING");
    sm.transition(ConnectionState::Admitted)
        .expect("AUTHENTICATING -> ADMITTED");
    sm.transition(ConnectionState::Active)
        .expect("ADMITTED -> ACTIVE");
    sm.transition(ConnectionState::Closing)
        .expect("ACTIVE -> CLOSING");

    // Direct transition() to terminal state is forbidden without terminate().
    assert!(matches!(
        sm.transition(ConnectionState::Closed),
        Err(CoreError::ConnectionLifecycle { .. })
    ));

    // CLOSED with UnverifiedOrUnresolved MUST be rejected!
    assert!(matches!(
        sm.terminate(
            ConnectionState::Closed,
            TerminalReason::Timeout,
            TerminationConfirmation::UnverifiedOrUnresolved,
        ),
        Err(CoreError::ConnectionLifecycle { .. })
    ));
    // State remains CLOSING after rejected terminate().
    assert_eq!(sm.state(), ConnectionState::Closing);

    // CLOSED with ConfirmedClean succeeds.
    let outcome = sm
        .terminate(
            ConnectionState::Closed,
            TerminalReason::Normal,
            TerminationConfirmation::ConfirmedClean,
        )
        .expect("CLOSING -> CLOSED")
        .clone();
    assert_eq!(outcome.state(), ConnectionState::Closed);
    assert_eq!(outcome.reason(), TerminalReason::Normal);
    assert_eq!(outcome.error_summary(), "Normal connection closure");
    assert_eq!(
        outcome.termination_confirmation(),
        TerminationConfirmation::ConfirmedClean
    );
    assert!(sm.is_terminal());

    // Terminal-state immutability: no further transitions or terminations allowed.
    for target in ConnectionState::ALL {
        assert!(matches!(
            sm.transition(*target),
            Err(CoreError::InvalidConnectionTransition { .. })
        ));
        assert!(matches!(
            sm.terminate(
                *target,
                TerminalReason::Cancelled,
                TerminationConfirmation::UnverifiedOrUnresolved,
            ),
            Err(CoreError::InvalidConnectionTransition { .. })
        ));
    }

    // 2. Unverified timeout MUST terminate as FAILED with UnverifiedOrUnresolved.
    let mut sm_timeout = ConnectionLifecycleStateMachine::new();
    sm_timeout
        .transition(ConnectionState::Authenticating)
        .unwrap();
    sm_timeout.transition(ConnectionState::Admitted).unwrap();
    sm_timeout.transition(ConnectionState::Closing).unwrap();
    let failed = sm_timeout
        .terminate(
            ConnectionState::Failed,
            TerminalReason::Timeout,
            TerminationConfirmation::UnverifiedOrUnresolved,
        )
        .expect("CLOSING -> FAILED");
    assert_eq!(failed.state(), ConnectionState::Failed);
    assert_eq!(failed.error_summary(), "Lifecycle deadline expired");
    assert!(!failed.termination_confirmation().is_confirmed_terminated());

    // 3. Rejection before admission uses NotApplicable.
    let mut sm_rej = ConnectionLifecycleStateMachine::new();
    let rejected = sm_rej
        .terminate(
            ConnectionState::Rejected,
            TerminalReason::AdmissionRejected,
            TerminationConfirmation::NotApplicable,
        )
        .expect("NEW -> REJECTED");
    assert_eq!(rejected.state(), ConnectionState::Rejected);
    assert_eq!(rejected.error_summary(), "Admission capacity rejected");
    assert!(rejected
        .termination_confirmation()
        .is_confirmed_terminated());

    // 4. Non-terminal ConnectionOutcome is forbidden.
    assert!(matches!(
        ConnectionOutcome::new(
            ConnectionState::Active,
            TerminalReason::Normal,
            TerminationConfirmation::ConfirmedClean,
        ),
        Err(CoreError::ConnectionLifecycle { .. })
    ));
}

#[test]
fn terminal_reason_safe_summaries_and_lifecycle_policy_match_python() {
    let expected_summaries = [
        (
            TerminalReason::Normal,
            "normal",
            "Normal connection closure",
        ),
        (
            TerminalReason::Cancelled,
            "cancelled",
            "Connection was cancelled",
        ),
        (
            TerminalReason::AdmissionRejected,
            "admission_rejected",
            "Admission capacity rejected",
        ),
        (
            TerminalReason::StartupFailed,
            "startup_failed",
            "Connection startup failed",
        ),
        (
            TerminalReason::WorkerFailed,
            "worker_failed",
            "Worker task execution failed",
        ),
        (
            TerminalReason::Timeout,
            "timeout",
            "Lifecycle deadline expired",
        ),
        (
            TerminalReason::CleanupFailed,
            "cleanup_failed",
            "Teardown cleanup failed",
        ),
    ];

    assert_eq!(TerminalReason::ALL.len(), expected_summaries.len());
    for (reason, wire, summary) in expected_summaries {
        assert_eq!(reason.as_str(), wire);
        assert_eq!(reason.safe_summary(), summary);
    }

    let default_policy = LifecyclePolicy::default();
    assert_eq!(
        default_policy.startup_timeout(),
        Duration::from_secs_f64(DEFAULT_STARTUP_TIMEOUT_SECONDS)
    );
    assert_eq!(
        default_policy.cleanup_timeout(),
        Duration::from_secs_f64(DEFAULT_CLEANUP_TIMEOUT_SECONDS)
    );

    assert!(LifecyclePolicy::new(Duration::ZERO, Duration::from_secs(1)).is_err());
    assert!(LifecyclePolicy::new(Duration::from_secs(1), Duration::ZERO).is_err());
    assert!(LifecyclePolicy::from_seconds(0.0, 5.0).is_err());
    assert!(LifecyclePolicy::from_seconds(-1.0, 5.0).is_err());
    assert!(LifecyclePolicy::from_seconds(f64::NAN, 5.0).is_err());
    assert!(LifecyclePolicy::from_seconds(f64::INFINITY, 5.0).is_err());
    assert!(LifecyclePolicy::from_seconds(5.0, f64::NEG_INFINITY).is_err());
    assert!(LifecyclePolicy::from_seconds(f64::MAX, 5.0).is_err());

    let custom = LifecyclePolicy::from_seconds(1.5, 2.5).expect("valid custom policy");
    assert_eq!(custom.startup_timeout(), Duration::from_millis(1500));
    assert_eq!(custom.cleanup_timeout(), Duration::from_millis(2500));
}

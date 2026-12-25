//! Deterministic `GW2.2-D R2` concurrency, ownership, telemetry, and bounded-inventory
//! regression tests for targeted `O(1)` supervisor retirement (`WP-05` & §10).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use kaiwen_core::config::CoreConfig;
use kaiwen_core::draining::{DrainPolicy, InstanceDrainCoordinator};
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
    CleanupOutcome, ExternalIsolationAuthorizer, ExternalIsolationBoundary,
    ExternalIsolationDecision, IsolationHandoffRequest,
};
use kaiwen_core::telemetry::{TelemetryEvent, TelemetrySink};

struct StaticPorts {
    tenant: String,
    call: String,
    principal: String,
}

impl ProviderAuthenticatorPort for StaticPorts {
    fn authenticate_provider(
        &self,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<ProviderPrincipal, CoreError> {
        Ok(ProviderPrincipal::new(
            ProviderId::new("synthetic").unwrap(),
        ))
    }
}

impl CallAuthorizationPort for StaticPorts {
    fn authorize_call(
        &self,
        principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<TenantCallBinding, CoreError> {
        Ok(TenantCallBinding::new(
            principal.provider_id().clone(),
            TenantId::new(self.tenant.clone()).unwrap(),
            CallId::new(self.call.clone()).unwrap(),
            ScopeSet::from_strs(["voice.stream"], "allowed_scopes").unwrap(),
            None,
        ))
    }
}

impl PrincipalAuthorizationPort for StaticPorts {
    fn authorize_principal(
        &self,
        principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<TenantPrincipalBinding, CoreError> {
        Ok(TenantPrincipalBinding::new(
            principal.provider_id().clone(),
            TenantId::new(self.tenant.clone()).unwrap(),
            PrincipalId::new(self.principal.clone()).unwrap(),
            ScopeSet::from_strs(["events.subscribe"], "allowed_scopes").unwrap(),
        ))
    }
}

fn call_ctx(conn_id: &str, tenant: &str, call: &str) -> VerifiedConnectionContext {
    let ports = StaticPorts {
        tenant: tenant.to_owned(),
        call: call.to_owned(),
        principal: "p-unused".to_owned(),
    };
    resolve_verified_connection_context(&ports, &ports, ConnectionId::new(conn_id).unwrap(), None)
        .unwrap()
}

fn principal_ctx(conn_id: &str, tenant: &str, principal: &str) -> VerifiedPrincipalContext {
    let ports = StaticPorts {
        tenant: tenant.to_owned(),
        call: "c-unused".to_owned(),
        principal: principal.to_owned(),
    };
    resolve_verified_principal_context(&ports, &ports, ConnectionId::new(conn_id).unwrap(), None)
        .unwrap()
}

struct CountingSink {
    terminated_events: AtomicU64,
    reentrant_coord: std::sync::Mutex<Option<Arc<InstanceDrainCoordinator>>>,
}

impl CountingSink {
    fn new() -> Self {
        Self {
            terminated_events: AtomicU64::new(0),
            reentrant_coord: std::sync::Mutex::new(None),
        }
    }
}

impl TelemetrySink for CountingSink {
    fn record(&self, event: TelemetryEvent) {
        if matches!(event, TelemetryEvent::ConnectionTerminated { .. }) {
            self.terminated_events.fetch_add(1, Ordering::AcqRel);
            // Prove coordinator L1 lock is NEVER held when emitting telemetry (no deadlock).
            if let Ok(guard) = self.reentrant_coord.lock() {
                if let Some(coord) = guard.as_ref() {
                    let _ = coord.managed_connection_count().unwrap();
                }
            }
        }
    }
}

struct AllowAllIsolation;
impl ExternalIsolationAuthorizer for AllowAllIsolation {
    fn authorize_isolation_handoff(
        &self,
        request: &IsolationHandoffRequest<'_>,
    ) -> Result<ExternalIsolationDecision, CoreError> {
        Ok(ExternalIsolationDecision::approve(
            request.boundary().clone(),
            request.connection_id().clone(),
            request.reservation_id(),
        ))
    }
}

/// §10: 1,000 sequential Call + Principal lifecycles retire cleanly, destroy `Weak` references,
/// keep managed inventory bounded to 0, emit `ConnectionTerminated` strictly once per connection,
/// and leave idle drain with `initial_connections == 0`.
#[test]
fn r2_retirement_weak_destruction_1000_sequential_and_telemetry_at_most_once() {
    let sink = Arc::new(CountingSink::new());
    let config = CoreConfig::default();
    let coord = Arc::new(
        InstanceDrainCoordinator::from_config(
            &config,
            DrainPolicy::from_seconds(0.1, 1.0).unwrap(),
            LifecyclePolicy::default(),
        )
        .with_telemetry_sink(Arc::clone(&sink) as Arc<dyn TelemetrySink>),
    );
    *sink.reentrant_coord.lock().unwrap() = Some(Arc::clone(&coord));

    for i in 0..500 {
        let sup = coord
            .admit_connection(
                call_ctx(&format!("call-seq-{i}"), "t-seq", &format!("c-{i}")),
                None,
            )
            .unwrap();
        let weak = Arc::downgrade(&sup);
        assert_eq!(coord.managed_connection_count().unwrap(), 1);
        let _ = sup.close(TerminalReason::Normal).unwrap();
        assert!(coord.retire_closed_connection(&sup).unwrap());
        // Idempotent second call must return false and not duplicate telemetry.
        assert!(!coord.retire_closed_connection(&sup).unwrap());
        drop(sup);
        assert_eq!(
            weak.strong_count(),
            0,
            "retired Call supervisor Arc must be destroyed"
        );
        assert_eq!(coord.managed_connection_count().unwrap(), 0);
    }

    for i in 0..500 {
        let sup = coord
            .admit_principal_connection(
                principal_ctx(&format!("prin-seq-{i}"), "t-seq", &format!("p-{i}")),
                None,
            )
            .unwrap();
        let weak = Arc::downgrade(&sup);
        assert_eq!(coord.managed_connection_count().unwrap(), 1);
        let _ = sup.close(TerminalReason::Normal).unwrap();
        assert!(coord.retire_closed_principal_connection(&sup).unwrap());
        assert!(!coord.retire_closed_principal_connection(&sup).unwrap());
        drop(sup);
        assert_eq!(
            weak.strong_count(),
            0,
            "retired Principal supervisor Arc must be destroyed"
        );
        assert_eq!(coord.managed_connection_count().unwrap(), 0);
    }

    assert_eq!(coord.managed_connection_count().unwrap(), 0);
    assert_eq!(coord.retired_connection_count().unwrap(), 1000);
    let snap = coord.telemetry_snapshot().unwrap();
    assert_eq!(snap.admissions_accepted, 1000);
    assert_eq!(snap.closed_total, 1000);
    assert_eq!(snap.confirmed_clean_total, 1000);
    assert_eq!(sink.terminated_events.load(Ordering::Acquire), 1000);

    let report = coord.drain(None).unwrap();
    assert_eq!(report.initial_connections, 0);
    assert_eq!(report.unresolved_connections, 0);
    // Drain must not re-emit telemetry for already retired connections.
    assert_eq!(sink.terminated_events.load(Ordering::Acquire), 1000);
}

/// §9: Stale handles from an earlier connection sharing the same `ConnectionId`, and foreign
/// supervisors belonging to a different coordinator, MUST NEVER retire a newer managed supervisor.
#[test]
fn r2_stale_and_foreign_handles_cannot_retire_newer_or_other_supervisors() {
    let config = CoreConfig::default();
    let coord_a = InstanceDrainCoordinator::from_config(
        &config,
        DrainPolicy::from_seconds(0.1, 1.0).unwrap(),
        LifecyclePolicy::default(),
    );
    let coord_b = InstanceDrainCoordinator::from_config(
        &config,
        DrainPolicy::from_seconds(0.1, 1.0).unwrap(),
        LifecyclePolicy::default(),
    );

    let sup1 = coord_a
        .admit_connection(call_ctx("conn-reused", "t1", "c1"), None)
        .unwrap();
    let _ = sup1.close(TerminalReason::Normal).unwrap();
    assert!(coord_a.retire_closed_connection(&sup1).unwrap());

    // Re-admit a NEW supervisor under the exact same ConnectionId.
    let sup2 = coord_a
        .admit_connection(call_ctx("conn-reused", "t1", "c2"), None)
        .unwrap();
    // Stale handle `sup1` must NOT retire active `sup2`.
    assert!(!coord_a.retire_closed_connection(&sup1).unwrap());
    assert_eq!(coord_a.managed_connection_count().unwrap(), 1);

    // Even after `sup2` is cleanly closed, stale `sup1` must NOT retire `sup2` (Arc::ptr_eq).
    let _ = sup2.close(TerminalReason::Normal).unwrap();
    assert!(!coord_a.retire_closed_connection(&sup1).unwrap());
    assert_eq!(coord_a.managed_connection_count().unwrap(), 1);

    // Foreign supervisor on `coord_b` with identical `conn-reused` must NOT retire `sup2` on `coord_a`.
    let foreign = coord_b
        .admit_connection(call_ctx("conn-reused", "t1", "c3"), None)
        .unwrap();
    let _ = foreign.close(TerminalReason::Normal).unwrap();
    assert!(!coord_a.retire_closed_connection(&foreign).unwrap());
    assert_eq!(coord_a.managed_connection_count().unwrap(), 1);

    // Real owner `sup2` succeeds.
    assert!(coord_a.retire_closed_connection(&sup2).unwrap());
    assert_eq!(coord_a.managed_connection_count().unwrap(), 0);
}

/// §8 & §9: Active, Failed/ConfirmedClean, Failed/Unverified (unresolved), and externally isolated
/// supervisors MUST NOT be retired; unresolved capacity and recovery paths stay intact.
#[test]
fn r2_unresolved_failed_and_active_supervisors_never_retired_and_isolation_preserved() {
    let config = CoreConfig::default();
    let coord = InstanceDrainCoordinator::from_config(
        &config,
        DrainPolicy::from_seconds(0.1, 1.0).unwrap(),
        LifecyclePolicy::default(),
    );

    // 1. Active supervisor cannot be retired.
    let sup_active = coord
        .admit_connection(call_ctx("c-act", "t1", "call-act"), None)
        .unwrap();
    assert!(!coord.retire_closed_connection(&sup_active).unwrap());
    assert_eq!(coord.managed_connection_count().unwrap(), 1);

    // 2. Cleanup returning FailedButResourceVerified -> Failed / ConfirmedClean -> NOT retired.
    let sup_failed_verified = coord
        .admit_connection(call_ctx("c-fail-ver", "t1", "call-fv"), None)
        .unwrap();
    sup_failed_verified
        .register_cleanup(|| CleanupOutcome::FailedButResourceVerified)
        .unwrap();
    let _ = sup_failed_verified.close(TerminalReason::Normal).unwrap();
    assert!(!coord
        .retire_closed_connection(&sup_failed_verified)
        .unwrap());

    // 3. Cleanup returning FailedResourceUnresolved -> Failed / Unverified -> NOT retired, lease retained.
    let sup_unresolved = coord
        .admit_connection(call_ctx("c-unres", "t1", "call-unres"), None)
        .unwrap();
    sup_unresolved
        .register_cleanup(|| CleanupOutcome::FailedResourceUnresolved)
        .unwrap();
    let _ = sup_unresolved.close(TerminalReason::Normal).unwrap();
    assert!(!coord.retire_closed_connection(&sup_unresolved).unwrap());
    // Both Failed supervisors (`sup_failed_verified` and `sup_unresolved`) count as unresolved;
    // `sup_active` + `sup_unresolved` hold active leases (2 total).
    assert_eq!(
        coord.telemetry_snapshot().unwrap().unresolved_connections,
        2
    );
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 2);

    // External isolation recovery releases `sup_unresolved`'s lease (active_connections: 2 -> 1),
    // but supervisor is still NOT Closed/ConfirmedClean so retirement must return false.
    let boundary = ExternalIsolationBoundary::new("test-boundary").unwrap();
    assert!(coord
        .request_external_isolation_handoff(
            sup_unresolved.connection_id(),
            &AllowAllIsolation,
            &boundary,
        )
        .unwrap());
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 1);
    assert!(!coord.retire_closed_connection(&sup_unresolved).unwrap());

    // Cleanly close and retire `sup_active`; the two non-Closed entries remain managed.
    let _ = sup_active.close(TerminalReason::Normal).unwrap();
    assert!(coord.retire_closed_connection(&sup_active).unwrap());
    assert_eq!(coord.managed_connection_count().unwrap(), 2);
    assert_eq!(coord.retired_connection_count().unwrap(), 1);
}

/// §9: Concurrent retirement racing with `begin_drain()` preserves exact conservation:
/// `retired_connection_count + drain_report.initial_connections == admissions_accepted`,
/// and every admitted connection emits `ConnectionTerminated` strictly once.
#[test]
fn r2_retirement_racing_with_begin_drain_preserves_exact_conservation_and_telemetry() {
    let sink = Arc::new(CountingSink::new());
    let config = CoreConfig::default();
    let coord = Arc::new(
        InstanceDrainCoordinator::from_config(
            &config,
            DrainPolicy::from_seconds(0.1, 1.0).unwrap(),
            LifecyclePolicy::default(),
        )
        .with_telemetry_sink(Arc::clone(&sink) as Arc<dyn TelemetrySink>),
    );
    *sink.reentrant_coord.lock().unwrap() = Some(Arc::clone(&coord));

    let workers = 6;
    let barrier = Arc::new(Barrier::new(workers + 1));
    let mut handles = Vec::new();

    for w in 0..workers {
        let c = Arc::clone(&coord);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..40 {
                let ctx = call_ctx(
                    &format!("race-w{w}-i{i}"),
                    &format!("t-{}", w % 3),
                    &format!("call-w{w}-i{i}"),
                );
                let Ok(sup) = c.admit_connection(ctx, None) else {
                    // Expected once drain begins or if capacity transiently full.
                    continue;
                };
                let _ = sup.close(TerminalReason::Normal);
                let _ = c.retire_closed_connection(&sup);
            }
        }));
    }

    barrier.wait();
    // Let workers complete a few cycles before triggering concurrent drain.
    thread::sleep(std::time::Duration::from_millis(5));
    let pending = coord.begin_drain(None).unwrap();
    let report = pending.finish().unwrap();

    for h in handles {
        h.join().unwrap();
    }

    let snap = coord.telemetry_snapshot().unwrap();
    let retired = coord.retired_connection_count().unwrap();
    let drain_initial = u64::try_from(report.initial_connections).unwrap();

    assert_eq!(
        retired + drain_initial,
        snap.admissions_accepted,
        "exact conservation: every admitted connection is either retired while Accepting or captured in drain snapshot"
    );
    assert_eq!(report.unresolved_connections, 0);
    assert_eq!(
        sink.terminated_events.load(Ordering::Acquire),
        snap.admissions_accepted,
        "at-most-once and exact terminal telemetry across retirement + drain"
    );
}

/// §4 (Failed-but-resource-verified retention): Repeated `Failed/ConfirmedClean` outcomes
/// (`CleanupOutcome::FailedButResourceVerified`) release their capacity leases immediately,
/// while remaining intentionally retained in `guard.supervisors` per the accepted GW1.3-B2
/// Core contract (`is_live_unresolved`, `DrainReport.failed_outcomes`, and
/// `DrainReport.unresolved_connections`). Clean `Closed/ConfirmedClean` connections continue
/// to retire in `O(1)`.
#[test]
fn r2_repeated_failed_but_resource_verified_retains_entries_per_core_contract_while_releasing_leases(
) {
    const N_FAILED: usize = 25;
    const N_CLEAN: usize = 25;

    let config = CoreConfig::default();
    let coord = InstanceDrainCoordinator::from_config(
        &config,
        DrainPolicy::from_seconds(0.1, 1.0).unwrap(),
        LifecyclePolicy::default(),
    );

    for i in 0..N_FAILED {
        let sup = coord
            .admit_connection(
                call_ctx(&format!("fvr-{i}"), "tenant-a", &format!("call-fvr-{i}")),
                None,
            )
            .unwrap();
        sup.register_cleanup(Box::new(|| CleanupOutcome::FailedButResourceVerified))
            .unwrap();
        let outcome = sup.close(TerminalReason::Normal).unwrap();
        assert_eq!(outcome.state(), ConnectionState::Failed);
        assert_eq!(
            outcome.termination_confirmation(),
            TerminationConfirmation::ConfirmedClean
        );
        let acc = sup.accounting().unwrap();
        assert!(
            !acc.lease_active,
            "lease must be released once resource is verified"
        );
        assert!(
            !coord.retire_closed_connection(&sup).unwrap(),
            "Failed/ConfirmedClean must not be retired under accepted GW1.3-B2 Core contract"
        );
    }

    for i in 0..N_CLEAN {
        let sup = coord
            .admit_connection(
                call_ctx(
                    &format!("clean-{i}"),
                    "tenant-a",
                    &format!("call-clean-{i}"),
                ),
                None,
            )
            .unwrap();
        let outcome = sup.close(TerminalReason::Normal).unwrap();
        assert_eq!(outcome.state(), ConnectionState::Closed);
        assert!(coord.retire_closed_connection(&sup).unwrap());
    }

    // Physical capacity is completely free (0 active, 0 quarantined).
    let adm = coord.admission_snapshot().unwrap();
    assert_eq!(adm.active_connections, 0);

    // Managed inventory retains only the 25 Failed/ConfirmedClean entries; all 25 Clean retired.
    assert_eq!(coord.managed_connection_count().unwrap(), N_FAILED);
    assert_eq!(coord.retired_connection_count().unwrap(), N_CLEAN as u64);
    let snap = coord.telemetry_snapshot().unwrap();
    assert_eq!(snap.admissions_accepted, (N_FAILED + N_CLEAN) as u64);
    assert_eq!(snap.quarantined_connections, 0);
    assert_eq!(snap.unresolved_connections, N_FAILED);

    // Drain truthfully reports all 25 failed/unresolved entries and preserves exact conservation.
    let report = coord.drain(None).unwrap();
    assert_eq!(report.initial_connections, N_FAILED);
    assert_eq!(report.failed_outcomes, N_FAILED);
    assert_eq!(report.unresolved_connections, N_FAILED);
    assert_eq!(report.active_leases_remaining, 0);
    assert_eq!(report.quarantined_leases_remaining, 0);
    assert_eq!(
        coord.retired_connection_count().unwrap() + report.initial_connections as u64,
        snap.admissions_accepted
    );
}

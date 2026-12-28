//! WP-08 Red-First Regression Suite for Bounded Failure Accounting (ADR-0014 Option A).
//!
//! Verifies:
//! 1. High-volume (2,000-cycle) `Failed/ConfirmedClean` churn compacts in O(1) memory:
//!    `managed_connection_count() == 0`, `Weak::strong_count() == 0`, Tier 2 counter exact,
//!    Tier 3 ring strictly capped at `MAX_HISTORICAL_FAILURE_SUMMARIES` (256) with exact
//!    `dropped_historical_failure_summaries` eviction accounting, and `DrainReport` preserves
//!    `failed_reconciled_before_drain` (never silently converting into clean shutdown).
//! 2. Physically unresolved supervisors (`Failed/Unverified`, active lease, active workers,
//!    unresolved cleanup) are NEVER retired by `retire_reconciled_*` or `prune_reconciled_*`.
//! 3. Exact-once idempotence & telemetry across double-retire, `retire + prune`, `retire + drain`.
//! 4. Stale & foreign handle rejection on reused `ConnectionId`.
//! 5. Concurrent barrier stress racing `admit -> fail(ConfirmedClean) -> retire_reconciled`
//!    against `begin_drain()`, proving exact lifetime & cohort conservation.
//! 6. Readiness preservation (`Ready` while `Accepting` and capacity > 0; `NotReady` on Draining/Stopped).
//! 7. Principal supervisor reconciled compaction and immutable `DrainReport`.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use kaiwen_core::config::{CoreConfig, EventsIngressMode, IngressMode};
use kaiwen_core::draining::{
    DrainPolicy, InstanceDrainCoordinator, InstanceDrainState, MAX_HISTORICAL_FAILURE_SUMMARIES,
};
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
use kaiwen_core::supervisor::CleanupOutcome;
use kaiwen_core::telemetry::{ReadinessReason, ReadinessStatus, TelemetryEvent, TelemetrySink};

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
            ProviderId::new("synthetic").expect("provider"),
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
            TenantId::new(self.tenant.clone()).expect("tenant"),
            CallId::new(self.call.clone()).expect("call"),
            ScopeSet::from_strs(["voice.stream"], "allowed_scopes").expect("scopes"),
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
            TenantId::new(self.tenant.clone()).expect("tenant"),
            PrincipalId::new(self.principal.clone()).expect("principal"),
            ScopeSet::from_strs(["events.subscribe"], "allowed_scopes").expect("scopes"),
        ))
    }
}

struct CountingSink {
    terminated_events: Mutex<Vec<TelemetryEvent>>,
}

impl CountingSink {
    fn new() -> Self {
        Self {
            terminated_events: Mutex::new(Vec::new()),
        }
    }
    fn terminated_count(&self) -> usize {
        self.terminated_events.lock().expect("sink lock").len()
    }
}

impl TelemetrySink for CountingSink {
    fn record(&self, event: TelemetryEvent) {
        if matches!(event, TelemetryEvent::ConnectionTerminated { .. }) {
            self.terminated_events
                .lock()
                .expect("sink lock")
                .push(event);
        }
    }
}

fn verified_call(conn_id: &str, tenant_id: &str) -> VerifiedConnectionContext {
    let ports = StaticPorts {
        tenant: tenant_id.to_owned(),
        call: format!("call-{conn_id}"),
        principal: format!("p-{conn_id}"),
    };
    resolve_verified_connection_context(
        &ports,
        &ports,
        ConnectionId::new(conn_id).expect("conn_id"),
        Some(&UntrustedConnectionClaims::default()),
    )
    .expect("verified call")
}

fn verified_principal(conn_id: &str, tenant_id: &str) -> VerifiedPrincipalContext {
    let ports = StaticPorts {
        tenant: tenant_id.to_owned(),
        call: format!("call-{conn_id}"),
        principal: format!("p-{conn_id}"),
    };
    resolve_verified_principal_context(
        &ports,
        &ports,
        ConnectionId::new(conn_id).expect("conn_id"),
        Some(&UntrustedConnectionClaims::default()),
    )
    .expect("verified principal")
}

fn make_coordinator(
    max_global: u32,
    max_per_tenant: u32,
    sink: Arc<CountingSink>,
) -> InstanceDrainCoordinator {
    let config = CoreConfig::new(
        "gw27-test",
        max_global,
        max_per_tenant,
        IngressMode::default(),
        EventsIngressMode::default(),
    )
    .expect("config");
    InstanceDrainCoordinator::from_config(
        &config,
        DrainPolicy::from_seconds(0.02, 0.05).expect("policy"),
        LifecyclePolicy::default(),
    )
    .with_telemetry_sink(sink)
}

#[test]
fn wp08_high_volume_failed_confirmed_clean_compacts_in_bounded_memory_and_preserves_drain_signal() {
    let sink = Arc::new(CountingSink::new());
    let coord = make_coordinator(8, 8, Arc::clone(&sink));

    let mut weak_refs = Vec::new();
    let total_failures: u64 = 2_000;

    for i in 0..total_failures {
        let sup = coord
            .admit_connection(verified_call(&format!("fail-clean-{i}"), "tenant-a"), None)
            .expect("admit");
        weak_refs.push(Arc::downgrade(&sup));
        sup.register_cleanup(|| CleanupOutcome::FailedButResourceVerified)
            .expect("cleanup");
        let outcome = sup.close(TerminalReason::Normal).expect("close");
        assert_eq!(outcome.state(), ConnectionState::Failed);
        assert_eq!(
            outcome.termination_confirmation(),
            TerminationConfirmation::ConfirmedClean
        );
        // Targeted reconciled compaction frees the Arc from coordinator inventory.
        assert!(coord.retire_reconciled_connection(&sup).expect("retire"));
        // Double-retire is strictly idempotent.
        assert!(!coord.retire_reconciled_connection(&sup).expect("retire2"));
        drop(sup);
    }

    // Tier 1 live inventory is 0 and every Arc has been dropped.
    assert_eq!(coord.managed_connection_count().expect("managed"), 0);
    assert!(weak_refs.iter().all(|w| w.strong_count() == 0));
    assert_eq!(
        coord.admission_snapshot().expect("snap").active_connections,
        0
    );
    assert_eq!(coord.readiness(), ReadinessStatus::Ready);

    // Tier 2 exact aggregate accounting & Tier 3 bounded 256-entry ring with exact eviction count.
    assert_eq!(
        coord.failed_reconciled_retired_count().expect("tier2"),
        total_failures
    );
    let summaries = coord.historical_failure_summaries().expect("tier3");
    assert_eq!(summaries.len(), MAX_HISTORICAL_FAILURE_SUMMARIES);
    assert_eq!(
        coord
            .dropped_historical_failure_summaries()
            .expect("dropped"),
        total_failures - MAX_HISTORICAL_FAILURE_SUMMARIES as u64
    );
    assert_eq!(sink.terminated_count() as u64, total_failures);

    let snap = coord.telemetry_snapshot().expect("telemetry");
    assert_eq!(snap.admissions_accepted, total_failures);
    assert_eq!(snap.failed_total, total_failures);
    assert_eq!(snap.confirmed_clean_total, total_failures);
    assert_eq!(snap.failed_reconciled_retired_total, total_failures);
    assert_eq!(
        snap.dropped_historical_failure_summaries,
        total_failures - MAX_HISTORICAL_FAILURE_SUMMARIES as u64
    );
    assert_eq!(snap.managed_supervisors, 0);
    assert_eq!(snap.unresolved_connections, 0);

    // Drain preserves `failed_reconciled_before_drain == 2000` so Option A never claims Clean!
    let report = coord.drain(None).expect("drain");
    assert_eq!(report.final_state, InstanceDrainState::Stopped);
    assert_eq!(report.initial_connections, 0);
    assert_eq!(report.unresolved_connections, 0);
    assert_eq!(report.failed_reconciled_before_drain, total_failures);
    assert_eq!(
        coord.readiness(),
        ReadinessStatus::NotReady(ReadinessReason::Stopped)
    );
    // Repeated drain returns identical immutable report.
    assert_eq!(coord.drain(None).expect("drain2"), report);
}

#[test]
fn wp08_physically_unresolved_supervisors_are_never_retired_by_reconciled_compaction() {
    let sink = Arc::new(CountingSink::new());
    let coord = make_coordinator(8, 8, sink);

    // 1. Active (non-terminal) supervisor
    let sup_active = coord
        .admit_connection(verified_call("unres-active", "tenant-a"), None)
        .expect("admit active");
    assert!(!coord
        .retire_reconciled_connection(&sup_active)
        .expect("retire active"));

    // 2. Failed/Unverified supervisor (unresolved cleanup)
    let sup_unres = coord
        .admit_connection(verified_call("unres-cleanup", "tenant-a"), None)
        .expect("admit unres");
    sup_unres
        .register_cleanup(|| CleanupOutcome::FailedResourceUnresolved)
        .expect("cleanup");
    let out_unres = sup_unres
        .close(TerminalReason::Normal)
        .expect("close unres");
    assert_eq!(out_unres.state(), ConnectionState::Failed);
    assert_eq!(
        out_unres.termination_confirmation(),
        TerminationConfirmation::UnverifiedOrUnresolved
    );
    assert!(!coord
        .retire_reconciled_connection(&sup_unres)
        .expect("retire unres"));

    // 3. Principal Failed/ConfirmedClean IS retired cleanly.
    let sup_p = coord
        .admit_principal_connection(verified_principal("p-fail-clean", "tenant-a"), None)
        .expect("admit principal");
    let out_p = sup_p.close(TerminalReason::StartupFailed).expect("close p");
    assert_eq!(out_p.state(), ConnectionState::Failed);
    assert_eq!(
        out_p.termination_confirmation(),
        TerminationConfirmation::ConfirmedClean
    );
    assert!(coord
        .retire_reconciled_principal_connection(&sup_p)
        .expect("retire p"));

    // Prune reconciled must leave both active and physically unresolved supervisors intact.
    assert_eq!(coord.prune_reconciled_connections().expect("prune"), 0);
    assert_eq!(coord.managed_connection_count().expect("managed"), 2);
    assert_eq!(coord.failed_reconciled_retired_count().expect("tier2"), 1);

    // Cleanly close the active one so drain sees 1 unresolved (sup_unres) and 1 compacted failure.
    let _ = sup_active
        .close(TerminalReason::Normal)
        .expect("close active");
    assert_eq!(coord.prune_reconciled_connections().expect("prune2"), 1);
    assert_eq!(coord.managed_connection_count().expect("managed2"), 1);
    assert_eq!(coord.retired_connection_count().expect("closed_retired"), 1);

    let report = coord.drain(None).expect("drain");
    assert_eq!(report.initial_connections, 1);
    assert_eq!(report.unresolved_connections, 1);
    assert_eq!(report.failed_reconciled_before_drain, 1);
}

#[test]
fn wp08_stale_and_foreign_handles_rejected_on_connection_id_reuse() {
    let sink = Arc::new(CountingSink::new());
    let coord_a = make_coordinator(4, 4, Arc::clone(&sink));
    let coord_b = make_coordinator(4, 4, sink);

    // Gen 1 fails ConfirmedClean and compacts out.
    let sup_g1 = coord_a
        .admit_connection(verified_call("reuse-id", "tenant-a"), None)
        .expect("admit g1");
    let _ = sup_g1
        .close(TerminalReason::StartupFailed)
        .expect("close g1");
    assert!(coord_a
        .retire_reconciled_connection(&sup_g1)
        .expect("retire g1"));

    // Gen 2 reuses the same ConnectionId.
    let sup_g2 = coord_a
        .admit_connection(verified_call("reuse-id", "tenant-a"), None)
        .expect("admit g2");
    // Stale gen-1 handle cannot retire gen-2; foreign coord_b cannot retire gen-2.
    assert!(!coord_a
        .retire_reconciled_connection(&sup_g1)
        .expect("stale"));
    assert!(!coord_b
        .retire_reconciled_connection(&sup_g2)
        .expect("foreign"));
    assert_eq!(coord_a.managed_connection_count().expect("managed"), 1);

    let _ = sup_g2.close(TerminalReason::Normal).expect("close g2");
    assert!(coord_a
        .retire_reconciled_connection(&sup_g2)
        .expect("retire g2"));
    assert_eq!(coord_a.managed_connection_count().expect("managed0"), 0);
}

#[test]
fn wp08_concurrent_reconciled_retirement_vs_begin_drain_preserves_exact_conservation() {
    let sink = Arc::new(CountingSink::new());
    let coord = Arc::new(make_coordinator(64, 64, Arc::clone(&sink)));

    let n_workers = 4;
    let barrier = Arc::new(Barrier::new(n_workers + 1));
    let mut handles = Vec::new();

    for w in 0..n_workers {
        let c = Arc::clone(&coord);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..50 {
                let cid = format!("race-w{w}-{i}");
                let Ok(sup) = c.admit_connection(verified_call(&cid, "tenant-race"), None) else {
                    break; // Drain started -> fail-closed InstanceDraining
                };
                if i % 2 == 0 {
                    let _ = sup.close(TerminalReason::StartupFailed);
                } else {
                    let _ = sup.close(TerminalReason::Normal);
                }
                let _ = c.retire_reconciled_connection(&sup);
            }
        }));
    }

    let c_drain = Arc::clone(&coord);
    let b_drain = Arc::clone(&barrier);
    let drain_handle = thread::spawn(move || {
        b_drain.wait();
        thread::sleep(Duration::from_millis(2));
        c_drain.drain(None).expect("drain")
    });

    for h in handles {
        h.join().expect("worker join");
    }
    let report = drain_handle.join().expect("drain join");
    let snap = coord.telemetry_snapshot().expect("snap");

    let retired_closed = coord.retired_connection_count().expect("closed");
    let retired_failed = coord.failed_reconciled_retired_count().expect("failed");

    // Exact lifetime conservation law: every admitted connection is accounted for exactly once.
    assert_eq!(
        retired_closed + retired_failed + report.initial_connections as u64,
        snap.admissions_accepted
    );
    assert_eq!(report.failed_reconciled_before_drain, retired_failed);
    assert_eq!(
        report.graceful_completions + report.force_closed + report.unresolved_connections,
        report.initial_connections
    );
    assert_eq!(sink.terminated_count() as u64, snap.admissions_accepted);
}

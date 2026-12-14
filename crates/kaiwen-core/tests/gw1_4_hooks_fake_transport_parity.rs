//! Deterministic GW1.4 security, concurrency, fake transport, and golden parity tests
//! (`G15`, `G16`, Gates H, I, J, K).
//!
//! Zero real HTTP, WebSocket, Tokio, or external broker dependencies.

#![forbid(unsafe_code)]

mod common;

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use common::fake_transport::{
    FakeTransportHarness, RollbackStatus, SimulatedConnectRequest, WorkerCommand, WATCHDOG,
};
use kaiwen_core::admission::AdmissionController;
use kaiwen_core::config::CoreConfig;
use kaiwen_core::draining::{DrainPolicy, InstanceDrainCoordinator, InstanceDrainState};
use kaiwen_core::error::CoreError;
use kaiwen_core::hooks::{
    AuthorizedConnectionView, ConnectionHook, DisconnectEvent, HookDecision, HookName,
    HookRegistry, HookVetoReason, PreConnectView, MAX_REGISTERED_HOOKS,
};
use kaiwen_core::identity::{
    CallAuthorizationPort, CallId, ConnectionId, PrincipalAuthorizationPort, PrincipalId,
    ProviderAuthenticatorPort, ProviderId, ProviderPrincipal, ScopeSet, TenantCallBinding,
    TenantId, TenantPrincipalBinding, UntrustedConnectionClaims,
};
use kaiwen_core::lifecycle::{
    ConnectionState, LifecyclePolicy, TerminalReason, TerminationConfirmation,
};
use kaiwen_core::supervisor::{
    CleanupOutcome, ExternalIsolationAuthorizer, ExternalIsolationBoundary,
    ExternalIsolationDecision, IsolationHandoffRequest,
};
use kaiwen_core::telemetry::{ReadinessReason, ReadinessStatus, TelemetryEvent, TelemetrySink};
use serde_json::Value;

struct StaticAuth {
    provider: &'static str,
    fail: bool,
}
impl ProviderAuthenticatorPort for StaticAuth {
    fn authenticate_provider(
        &self,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<ProviderPrincipal, CoreError> {
        if self.fail {
            return Err(CoreError::IdentityAuthorization {
                reason: "provider authentication failed",
            });
        }
        Ok(ProviderPrincipal::new(ProviderId::new(self.provider)?))
    }
}

struct StrictCallAuth {
    provider: &'static str,
    tenant: &'static str,
    call: &'static str,
    scopes: &'static [&'static str],
}
impl CallAuthorizationPort for StrictCallAuth {
    fn authorize_call(
        &self,
        _principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        claims: &UntrustedConnectionClaims,
    ) -> Result<TenantCallBinding, CoreError> {
        if let Some(claimed_tenant) = claims.claimed_tenant_id() {
            if claimed_tenant != self.tenant {
                return Err(CoreError::IdentityAuthorization {
                    reason: "cross-tenant claim rejected",
                });
            }
        }
        for req_scope in claims.claimed_scopes().iter() {
            if !self.scopes.contains(&req_scope.as_str()) {
                return Err(CoreError::IdentityAuthorization {
                    reason: "requested scope exceeds authorized policy",
                });
            }
        }
        Ok(TenantCallBinding::new(
            ProviderId::new(self.provider)?,
            TenantId::new(self.tenant)?,
            CallId::new(self.call)?,
            ScopeSet::from_strs(self.scopes.iter().copied(), "allowed_scopes")?,
            None,
        ))
    }
}

struct StrictPrincipalAuth {
    provider: &'static str,
    tenant: &'static str,
    principal: &'static str,
    scopes: &'static [&'static str],
}
impl PrincipalAuthorizationPort for StrictPrincipalAuth {
    fn authorize_principal(
        &self,
        _principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        claims: &UntrustedConnectionClaims,
    ) -> Result<TenantPrincipalBinding, CoreError> {
        if let Some(claimed_tenant) = claims.claimed_tenant_id() {
            if claimed_tenant != self.tenant {
                return Err(CoreError::IdentityAuthorization {
                    reason: "cross-tenant principal claim rejected",
                });
            }
        }
        for req_scope in claims.claimed_scopes().iter() {
            if !self.scopes.contains(&req_scope.as_str()) {
                return Err(CoreError::IdentityAuthorization {
                    reason: "requested principal scope exceeds policy",
                });
            }
        }
        Ok(TenantPrincipalBinding::new(
            ProviderId::new(self.provider)?,
            TenantId::new(self.tenant)?,
            PrincipalId::new(self.principal)?,
            ScopeSet::from_strs(self.scopes.iter().copied(), "allowed_scopes")?,
        ))
    }
}

fn build_harness(
    max_global: usize,
    max_tenant: usize,
    drain_policy: DrainPolicy,
    lifecycle_policy: LifecyclePolicy,
    hooks: Arc<HookRegistry>,
    fail_auth: bool,
) -> FakeTransportHarness {
    let ctrl = AdmissionController::with_limits(max_global, max_tenant).expect("limits");
    let coord = Arc::new(
        InstanceDrainCoordinator::with_controller(ctrl, drain_policy, lifecycle_policy)
            .expect("coord"),
    );
    FakeTransportHarness::new(
        coord,
        hooks,
        Arc::new(StaticAuth {
            provider: "provider-gw14",
            fail: fail_auth,
        }),
        Arc::new(StrictCallAuth {
            provider: "provider-gw14",
            tenant: "tenant-alpha",
            call: "call-alpha",
            scopes: &["voice:connect"],
        }),
        Arc::new(StrictPrincipalAuth {
            provider: "provider-gw14",
            tenant: "tenant-alpha",
            principal: "user-alpha",
            scopes: &["events:subscribe"],
        }),
    )
}

#[test]
fn t01_t14_t21_valid_call_and_principal_lifecycle_exchange_and_normal_completion() {
    let hooks = Arc::new(HookRegistry::new());
    let harness = build_harness(
        4,
        4,
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::default(),
        hooks,
        false,
    );

    let call_sess = harness
        .connect(SimulatedConnectRequest::call("conn-call-1", None))
        .expect("call connected");
    let prin_sess = harness
        .connect(SimulatedConnectRequest::principal("conn-prin-1", None))
        .expect("principal connected");

    assert_eq!(call_sess.send_exchange("hello-voice"), "echo:hello-voice");
    assert_eq!(prin_sess.send_exchange("hello-events"), "echo:hello-events");
    assert_eq!(
        harness
            .coordinator()
            .admission_snapshot()
            .unwrap()
            .active_connections,
        2
    );

    // Normal completion of call worker + cooperative cancellation of principal worker via drain.
    call_sess.command(WorkerCommand::CompleteNormal);
    call_sess.join_worker();
    let call_outcome = call_sess.close(TerminalReason::Normal).expect("close call");
    assert_eq!(call_outcome.state(), ConnectionState::Closed);
    assert_eq!(
        call_outcome.termination_confirmation(),
        TerminationConfirmation::ConfirmedClean
    );

    let report = harness.drain().expect("drain");
    harness.join_all_workers();
    assert_eq!(report.initial_connections, 2);
    assert_eq!(report.graceful_completions, 1);
    assert_eq!(report.force_closed, 1);
    assert_eq!(report.unresolved_connections, 0);
    assert_eq!(
        harness
            .coordinator()
            .admission_snapshot()
            .unwrap()
            .active_connections,
        0
    );
}

#[test]
fn t02_t03_t04_unauthenticated_cross_tenant_and_scope_escalation_rejected_despite_continue_hooks() {
    struct AlwaysContinueHook {
        after_auth_calls: AtomicUsize,
    }
    impl ConnectionHook for AlwaysContinueHook {
        fn before_connect(&self, _view: &PreConnectView<'_>) -> HookDecision {
            HookDecision::Continue
        }
        fn after_authorize(&self, _view: &AuthorizedConnectionView<'_>) -> HookDecision {
            self.after_auth_calls.fetch_add(1, Ordering::AcqRel);
            HookDecision::Continue
        }
    }

    let hook = Arc::new(AlwaysContinueHook {
        after_auth_calls: AtomicUsize::new(0),
    });
    let hooks = Arc::new(HookRegistry::new());
    hooks
        .register(
            HookName::new("allow-all").unwrap(),
            Arc::clone(&hook) as Arc<dyn ConnectionHook>,
        )
        .unwrap();

    // T02: Unauthenticated provider rejected even if hooks return Continue.
    let unauth_harness = build_harness(
        4,
        4,
        DrainPolicy::default(),
        LifecyclePolicy::default(),
        Arc::clone(&hooks),
        true,
    );
    assert!(matches!(
        unauth_harness.connect(SimulatedConnectRequest::call("conn-unauth-c", None)),
        Err(CoreError::IdentityAuthorization { .. })
    ));
    assert!(matches!(
        unauth_harness.connect(SimulatedConnectRequest::principal("conn-unauth-p", None)),
        Err(CoreError::IdentityAuthorization { .. })
    ));
    assert_eq!(hook.after_auth_calls.load(Ordering::Acquire), 0);
    assert_eq!(
        unauth_harness
            .coordinator()
            .admission_snapshot()
            .unwrap()
            .active_connections,
        0
    );

    // T03 & T04: Cross-tenant binding & scope escalation rejected for both Call and Principal.
    let harness = build_harness(
        4,
        4,
        DrainPolicy::default(),
        LifecyclePolicy::default(),
        hooks,
        false,
    );
    let xt = UntrustedConnectionClaims::new(
        None,
        Some("tenant-evil"),
        None,
        None,
        std::iter::empty::<&str>(),
    )
    .unwrap();
    let esc = UntrustedConnectionClaims::new(None, None, None, None, ["events:admin"]).unwrap();
    for req in [
        SimulatedConnectRequest::call("conn-xt-c", Some(xt.clone())),
        SimulatedConnectRequest::principal("conn-xt-p", Some(xt)),
        SimulatedConnectRequest::call("conn-esc-c", Some(esc.clone())),
        SimulatedConnectRequest::principal("conn-esc-p", Some(esc)),
    ] {
        assert!(matches!(
            harness.connect(req),
            Err(CoreError::IdentityAuthorization { .. })
        ));
    }
    assert_eq!(hook.after_auth_calls.load(Ordering::Acquire), 0);
    assert_eq!(
        harness
            .coordinator()
            .admission_snapshot()
            .unwrap()
            .active_connections,
        0
    );
}

#[test]
fn t05_t06_t07_pre_admission_veto_allocates_zero_capacity_and_preserves_immutability() {
    struct PreVetoHook;
    impl ConnectionHook for PreVetoHook {
        fn before_connect(&self, view: &PreConnectView<'_>) -> HookDecision {
            if view.claimed_scope_count() > 0 {
                HookDecision::Veto(HookVetoReason::PolicyDenied)
            } else {
                HookDecision::Continue
            }
        }
        fn after_authorize(&self, view: &AuthorizedConnectionView<'_>) -> HookDecision {
            // Read-only borrow: can inspect scopes/tenant, cannot mutate them.
            assert!(
                view.has_scope("voice:connect").unwrap()
                    || view.has_scope("events:subscribe").unwrap()
            );
            HookDecision::Veto(HookVetoReason::TenantSuspended)
        }
    }

    let hooks = Arc::new(HookRegistry::new());
    hooks
        .register(HookName::new("pre-veto").unwrap(), Arc::new(PreVetoHook))
        .unwrap();
    let harness = build_harness(
        4,
        4,
        DrainPolicy::default(),
        LifecyclePolicy::default(),
        hooks,
        false,
    );

    let with_scope =
        UntrustedConnectionClaims::new(None, None, None, None, ["voice:connect"]).unwrap();
    assert_eq!(
        harness
            .connect(SimulatedConnectRequest::call(
                "conn-bc-veto",
                Some(with_scope)
            ))
            .err(),
        Some(CoreError::HookVetoed {
            stage: "before_connect",
            reason: "policy_denied",
        })
    );
    assert_eq!(
        harness
            .connect(SimulatedConnectRequest::principal("conn-aa-veto", None))
            .err(),
        Some(CoreError::HookVetoed {
            stage: "after_authorize",
            reason: "tenant_suspended",
        })
    );
    assert_eq!(
        harness
            .coordinator()
            .admission_snapshot()
            .unwrap()
            .active_connections,
        0
    );
}

#[test]
fn t09_pre_admission_hook_panics_fail_closed_with_zero_capacity_allocated() {
    struct PanicBeforeConnect;
    impl ConnectionHook for PanicBeforeConnect {
        fn before_connect(&self, _view: &PreConnectView<'_>) -> HookDecision {
            panic!("simulated before_connect panic");
        }
    }
    struct PanicAfterAuthorize;
    impl ConnectionHook for PanicAfterAuthorize {
        fn after_authorize(&self, _view: &AuthorizedConnectionView<'_>) -> HookDecision {
            panic!("simulated after_authorize panic");
        }
    }

    let h_bc = Arc::new(HookRegistry::new());
    h_bc.register(HookName::new("pbc").unwrap(), Arc::new(PanicBeforeConnect))
        .unwrap();
    let har_bc = build_harness(
        4,
        4,
        DrainPolicy::default(),
        LifecyclePolicy::default(),
        h_bc,
        false,
    );
    assert_eq!(
        har_bc
            .connect(SimulatedConnectRequest::call("conn-pbc", None))
            .err(),
        Some(CoreError::HookVetoed {
            stage: "before_connect",
            reason: "hook_panicked",
        })
    );
    assert_eq!(
        har_bc
            .coordinator()
            .admission_snapshot()
            .unwrap()
            .active_connections,
        0
    );

    let h_aa = Arc::new(HookRegistry::new());
    h_aa.register(HookName::new("paa").unwrap(), Arc::new(PanicAfterAuthorize))
        .unwrap();
    let har_aa = build_harness(
        4,
        4,
        DrainPolicy::default(),
        LifecyclePolicy::default(),
        h_aa,
        false,
    );
    assert_eq!(
        har_aa
            .connect(SimulatedConnectRequest::principal("conn-paa", None))
            .err(),
        Some(CoreError::HookVetoed {
            stage: "after_authorize",
            reason: "hook_panicked",
        })
    );
    assert_eq!(
        har_aa
            .coordinator()
            .admission_snapshot()
            .unwrap()
            .active_connections,
        0
    );
}

#[test]
fn t08_t10_post_admission_hook_veto_and_panic_rollback_and_disconnect_panic_isolation() {
    struct OnConnectedVetoAndDisconnectCounter {
        panic_on_connected: bool,
        disconnects: AtomicUsize,
    }
    impl ConnectionHook for OnConnectedVetoAndDisconnectCounter {
        fn on_connected(&self, _view: &AuthorizedConnectionView<'_>) -> HookDecision {
            assert!(!self.panic_on_connected, "simulated on_connected panic");
            HookDecision::Veto(HookVetoReason::MaintenanceMode)
        }
        fn on_disconnect(&self, _event: &DisconnectEvent<'_>) {
            self.disconnects.fetch_add(1, Ordering::AcqRel);
        }
    }
    struct PanickingDisconnectHook;
    impl ConnectionHook for PanickingDisconnectHook {
        fn on_disconnect(&self, _event: &DisconnectEvent<'_>) {
            panic!("simulated on_disconnect panic");
        }
    }

    // Veto on on_connected -> rollback releases lease & fires disconnect hooks (even if one panics).
    let tracker = Arc::new(OnConnectedVetoAndDisconnectCounter {
        panic_on_connected: false,
        disconnects: AtomicUsize::new(0),
    });
    let hooks = Arc::new(HookRegistry::new());
    hooks
        .register(
            HookName::new("tracker").unwrap(),
            Arc::clone(&tracker) as Arc<dyn ConnectionHook>,
        )
        .unwrap();
    hooks
        .register(
            HookName::new("panic-disc").unwrap(),
            Arc::new(PanickingDisconnectHook),
        )
        .unwrap();

    let harness = build_harness(
        4,
        4,
        DrainPolicy::default(),
        LifecyclePolicy::default(),
        hooks,
        false,
    );
    assert_eq!(
        harness
            .connect(SimulatedConnectRequest::call("conn-oc-veto", None))
            .err(),
        Some(CoreError::HookVetoed {
            stage: "on_connected",
            reason: "maintenance_mode",
        })
    );
    assert_eq!(
        harness
            .coordinator()
            .admission_snapshot()
            .unwrap()
            .active_connections,
        0
    );
    assert_eq!(tracker.disconnects.load(Ordering::Acquire), 1);

    // Panic on on_connected -> rollback releases lease cleanly (Principal variant too).
    let tracker2 = Arc::new(OnConnectedVetoAndDisconnectCounter {
        panic_on_connected: true,
        disconnects: AtomicUsize::new(0),
    });
    let hooks2 = Arc::new(HookRegistry::new());
    hooks2
        .register(
            HookName::new("tracker2").unwrap(),
            Arc::clone(&tracker2) as Arc<dyn ConnectionHook>,
        )
        .unwrap();
    let harness2 = build_harness(
        4,
        4,
        DrainPolicy::default(),
        LifecyclePolicy::default(),
        hooks2,
        false,
    );
    assert_eq!(
        harness2
            .connect(SimulatedConnectRequest::principal("conn-oc-panic", None))
            .err(),
        Some(CoreError::HookVetoed {
            stage: "on_connected",
            reason: "hook_panicked",
        })
    );
    assert_eq!(
        harness2
            .coordinator()
            .admission_snapshot()
            .unwrap()
            .active_connections,
        0
    );
    assert_eq!(tracker2.disconnects.load(Ordering::Acquire), 1);
}

#[test]
fn t11a_duplicate_and_tenant_capacity_rejection_via_fake_transport() {
    let har_ten = build_harness(
        4,
        1,
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::default(),
        Arc::new(HookRegistry::new()),
        false,
    );
    let _s1 = har_ten
        .connect(SimulatedConnectRequest::call("conn-cap-1", None))
        .expect("s1");
    assert_eq!(
        har_ten
            .connect(SimulatedConnectRequest::call("conn-cap-1", None))
            .err(),
        Some(CoreError::DuplicateConnectionAdmission)
    );
    assert_eq!(
        har_ten
            .connect(SimulatedConnectRequest::principal("conn-cap-2", None))
            .err(),
        Some(CoreError::TenantCapacityExceeded {
            limit: 1,
            current: 1,
        })
    );
    let snap_ten = har_ten.coordinator().telemetry_snapshot().unwrap();
    assert_eq!(snap_ten.active_connections, 1);
    assert_eq!(snap_ten.admissions_rejected_duplicate, 1);
    assert_eq!(snap_ten.admissions_rejected_tenant_limit, 1);
    assert_eq!(snap_ten.admissions_rejected_global_limit, 0);
    let _ = har_ten.drain().expect("drain ten");
    har_ten.join_all_workers();
    assert_eq!(
        har_ten
            .coordinator()
            .admission_snapshot()
            .unwrap()
            .active_connections,
        0
    );
}

struct MultiTenantCallAuth;
impl CallAuthorizationPort for MultiTenantCallAuth {
    fn authorize_call(
        &self,
        principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        claims: &UntrustedConnectionClaims,
    ) -> Result<TenantCallBinding, CoreError> {
        let tenant = claims.claimed_tenant_id().unwrap_or("tenant-default");
        Ok(TenantCallBinding::new(
            principal.provider_id().clone(),
            TenantId::new(tenant)?,
            CallId::new("call-global")?,
            ScopeSet::from_strs(["voice:connect"], "allowed_scopes")?,
            None,
        ))
    }
}

struct MultiTenantPrinAuth;
impl PrincipalAuthorizationPort for MultiTenantPrinAuth {
    fn authorize_principal(
        &self,
        principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        claims: &UntrustedConnectionClaims,
    ) -> Result<TenantPrincipalBinding, CoreError> {
        let tenant = claims.claimed_tenant_id().unwrap_or("tenant-default");
        Ok(TenantPrincipalBinding::new(
            principal.provider_id().clone(),
            TenantId::new(tenant)?,
            PrincipalId::new("user-global")?,
            ScopeSet::from_strs(["events:subscribe"], "allowed_scopes")?,
        ))
    }
}

#[test]
fn t11b_global_capacity_rejection_across_distinct_tenants_via_fake_transport() {
    let ctrl_g = AdmissionController::with_limits(2, 2).unwrap();
    let coord_g = Arc::new(
        InstanceDrainCoordinator::with_controller(
            ctrl_g,
            DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
            LifecyclePolicy::default(),
        )
        .unwrap(),
    );
    let har_g = FakeTransportHarness::new(
        coord_g,
        Arc::new(HookRegistry::new()),
        Arc::new(StaticAuth {
            provider: "provider-gw14",
            fail: false,
        }),
        Arc::new(MultiTenantCallAuth),
        Arc::new(MultiTenantPrinAuth),
    );
    let claims_for = |t: &str| {
        Some(
            UntrustedConnectionClaims::new(None, Some(t), None, None, std::iter::empty::<&str>())
                .unwrap(),
        )
    };
    let _g1 = har_g
        .connect(SimulatedConnectRequest::call(
            "conn-g1",
            claims_for("tenant-a"),
        ))
        .expect("g1");
    let _g2 = har_g
        .connect(SimulatedConnectRequest::principal(
            "conn-g2",
            claims_for("tenant-b"),
        ))
        .expect("g2");
    assert_eq!(
        har_g
            .connect(SimulatedConnectRequest::call(
                "conn-g3",
                claims_for("tenant-c")
            ))
            .err(),
        Some(CoreError::GlobalCapacityExceeded {
            limit: 2,
            current: 2,
        })
    );
    assert_eq!(
        har_g
            .connect(SimulatedConnectRequest::principal(
                "conn-g4",
                claims_for("tenant-c"),
            ))
            .err(),
        Some(CoreError::GlobalCapacityExceeded {
            limit: 2,
            current: 2,
        })
    );
    let snap_g = har_g.coordinator().telemetry_snapshot().unwrap();
    assert_eq!(snap_g.active_connections, 2);
    assert_eq!(snap_g.admissions_rejected_global_limit, 2);
    assert_eq!(snap_g.admissions_rejected_tenant_limit, 0);
    let _ = har_g.drain().expect("drain global");
    har_g.join_all_workers();
    assert_eq!(
        har_g
            .coordinator()
            .admission_snapshot()
            .unwrap()
            .active_connections,
        0
    );
}

struct VetoOnConnectedHook;
impl ConnectionHook for VetoOnConnectedHook {
    fn on_connected(&self, _view: &AuthorizedConnectionView<'_>) -> HookDecision {
        HookDecision::Veto(HookVetoReason::MaintenanceMode)
    }
}

struct DenyingIsoAuthorizer;
impl ExternalIsolationAuthorizer for DenyingIsoAuthorizer {
    fn authorize_isolation_handoff(
        &self,
        _request: &IsolationHandoffRequest<'_>,
    ) -> Result<ExternalIsolationDecision, CoreError> {
        Err(CoreError::IdentityAuthorization {
            reason: "isolation denied",
        })
    }
}

struct ApprovingIsoAuthorizer(&'static str);
impl ExternalIsolationAuthorizer for ApprovingIsoAuthorizer {
    fn authorize_isolation_handoff(
        &self,
        request: &IsolationHandoffRequest<'_>,
    ) -> Result<ExternalIsolationDecision, CoreError> {
        assert_eq!(request.boundary().as_str(), self.0);
        Ok(ExternalIsolationDecision::approve(
            request.boundary().clone(),
            request.connection_id().clone(),
            request.reservation_id(),
        ))
    }
}

struct RecordingTelemetrySink {
    events: Mutex<Vec<TelemetryEvent>>,
}
impl RecordingTelemetrySink {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }
    fn snapshot(&self) -> Vec<TelemetryEvent> {
        self.events.lock().unwrap().clone()
    }
}
impl TelemetrySink for RecordingTelemetrySink {
    fn record(&self, event: TelemetryEvent) {
        self.events.lock().unwrap().push(event);
    }
}

fn build_harness_with_sink(
    hooks: Arc<HookRegistry>,
    sink: Arc<RecordingTelemetrySink>,
) -> FakeTransportHarness {
    let ctrl = AdmissionController::with_limits(4, 4).unwrap();
    let coord = Arc::new(
        InstanceDrainCoordinator::with_controller(
            ctrl,
            DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
            LifecyclePolicy::default(),
        )
        .unwrap()
        .with_telemetry_sink(sink as Arc<dyn TelemetrySink>),
    );
    FakeTransportHarness::new(
        coord,
        hooks,
        Arc::new(StaticAuth {
            provider: "provider-gw14",
            fail: false,
        }),
        Arc::new(StrictCallAuth {
            provider: "provider-gw14",
            tenant: "tenant-alpha",
            call: "call-alpha",
            scopes: &["voice:connect"],
        }),
        Arc::new(StrictPrincipalAuth {
            provider: "provider-gw14",
            tenant: "tenant-alpha",
            principal: "user-alpha",
            scopes: &["events:subscribe"],
        }),
    )
}

#[test]
fn p1_unresolved_rollback_after_on_connected_veto_retains_lease_and_recovers_via_coordinator() {
    for (conn_name, is_call) in [("conn-p1-call", true), ("conn-p1-prin", false)] {
        let sink = Arc::new(RecordingTelemetrySink::new());
        let hooks = Arc::new(HookRegistry::new());
        hooks
            .register(
                HookName::new("veto-oc").unwrap(),
                Arc::new(VetoOnConnectedHook),
            )
            .unwrap();
        let harness = build_harness_with_sink(hooks, Arc::clone(&sink));
        let mut req = if is_call {
            SimulatedConnectRequest::call(conn_name, None)
        } else {
            SimulatedConnectRequest::principal(conn_name, None)
        };
        req.pre_registered_cleanups
            .push(Box::new(|| CleanupOutcome::FailedResourceUnresolved));

        let failure = harness
            .connect_detailed(req)
            .err()
            .expect("on_connected veto must fail connect");
        assert_eq!(
            failure.error,
            CoreError::HookVetoed {
                stage: "on_connected",
                reason: "maintenance_mode",
            }
        );
        let RollbackStatus::UnresolvedRetained {
            outcome,
            supervisor,
        } = failure.rollback.expect("rollback status present")
        else {
            panic!("expected UnresolvedRetained rollback status");
        };
        assert_eq!(outcome.state(), ConnectionState::Failed);
        assert_eq!(outcome.reason(), TerminalReason::CleanupFailed);
        assert_eq!(
            outcome.termination_confirmation(),
            TerminationConfirmation::UnverifiedOrUnresolved
        );
        // Drop local supervisor handle to prove coordinator-only recovery works without orphans!
        drop(supervisor);

        let coord = harness.coordinator();
        assert_eq!(coord.admission_snapshot().unwrap().active_connections, 1);
        assert_eq!(coord.quarantined_connections(), Ok(0));
        assert_eq!(coord.current_unresolved_connections(), Ok(1));

        let conn_id = ConnectionId::new(conn_name).unwrap();
        let boundary = ExternalIsolationBoundary::new("reaper-gw14").unwrap();
        assert!(matches!(
            coord.request_external_isolation_handoff(&conn_id, &DenyingIsoAuthorizer, &boundary),
            Err(CoreError::IdentityAuthorization { .. })
        ));
        assert_eq!(coord.admission_snapshot().unwrap().active_connections, 1);

        assert_eq!(
            coord.request_external_isolation_handoff(
                &conn_id,
                &ApprovingIsoAuthorizer("reaper-gw14"),
                &boundary,
            ),
            Ok(true)
        );
        assert_eq!(
            coord.request_external_isolation_handoff(
                &conn_id,
                &ApprovingIsoAuthorizer("reaper-gw14"),
                &boundary,
            ),
            Ok(false)
        );
        // P2-B: Managed supervisor recovery increments managed_isolation_recovered_total, NOT
        // quarantined_recovered_total (quarantined_connections was 0).
        let snap = coord.telemetry_snapshot().unwrap();
        assert_eq!(snap.active_connections, 0);
        assert_eq!(snap.unresolved_connections, 0);
        assert_eq!(snap.quarantined_recovered_total, 0);
        assert_eq!(snap.managed_isolation_recovered_total, 1);
        assert_eq!(snap.failed_total, 1);
        assert_eq!(snap.closed_total, 0);
        assert_eq!(snap.terminal_outcomes.total(), 1);
        let events = sink.snapshot();
        assert_eq!(
            events
                .iter()
                .filter(|e| **e == TelemetryEvent::ManagedIsolationRecovered)
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| **e == TelemetryEvent::QuarantinedConnectionRecovered)
                .count(),
            0
        );
    }
}

#[test]
fn p2_a_rollback_failed_but_resource_verified_classifies_as_released_with_failed_outcome() {
    for (conn_name, is_call) in [("conn-p2a-call", true), ("conn-p2a-prin", false)] {
        let hooks = Arc::new(HookRegistry::new());
        hooks
            .register(
                HookName::new("veto-oc").unwrap(),
                Arc::new(VetoOnConnectedHook),
            )
            .unwrap();
        let harness = build_harness(
            4,
            4,
            DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
            LifecyclePolicy::default(),
            hooks,
            false,
        );
        let mut req = if is_call {
            SimulatedConnectRequest::call(conn_name, None)
        } else {
            SimulatedConnectRequest::principal(conn_name, None)
        };
        req.pre_registered_cleanups
            .push(Box::new(|| CleanupOutcome::FailedButResourceVerified));

        let failure = harness
            .connect_detailed(req)
            .err()
            .expect("on_connected veto must fail connect");
        assert_eq!(
            failure.error,
            CoreError::HookVetoed {
                stage: "on_connected",
                reason: "maintenance_mode",
            }
        );
        let RollbackStatus::ReleasedWithFailedOutcome(outcome) =
            failure.rollback.expect("rollback status present")
        else {
            panic!("expected ReleasedWithFailedOutcome, not UnresolvedRetained");
        };
        assert_eq!(outcome.state(), ConnectionState::Failed);
        assert_eq!(outcome.reason(), TerminalReason::CleanupFailed);
        assert_eq!(
            outcome.termination_confirmation(),
            TerminationConfirmation::ConfirmedClean
        );
        assert_eq!(
            harness
                .coordinator()
                .admission_snapshot()
                .unwrap()
                .active_connections,
            0
        );
    }
}

#[test]
fn p2_c_connect_drain_registration_race_delivers_on_disconnect_once_for_call_and_principal() {
    struct CountingDisconnectHook {
        count: AtomicUsize,
    }
    impl ConnectionHook for CountingDisconnectHook {
        fn on_disconnect(&self, _event: &DisconnectEvent<'_>) {
            self.count.fetch_add(1, Ordering::AcqRel);
        }
    }

    for (conn_name, is_call) in [("conn-p2c-call", true), ("conn-p2c-prin", false)] {
        let disc_hook = Arc::new(CountingDisconnectHook {
            count: AtomicUsize::new(0),
        });
        let hooks = Arc::new(HookRegistry::new());
        hooks
            .register(
                HookName::new("count-disc").unwrap(),
                Arc::clone(&disc_hook) as Arc<dyn ConnectionHook>,
            )
            .unwrap();
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let harness = Arc::new(
            build_harness(
                4,
                4,
                DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
                LifecyclePolicy::default(),
                hooks,
                false,
            )
            .with_before_session_register_pause(Arc::clone(&entered), Arc::clone(&release)),
        );

        let h_conn = Arc::clone(&harness);
        let conn_t = thread::spawn(move || {
            let req = if is_call {
                SimulatedConnectRequest::call(conn_name, None)
            } else {
                SimulatedConnectRequest::principal(conn_name, None)
            };
            h_conn.connect(req).expect("connected before drain")
        });

        // 1. Pause right after worker started, BEFORE session enters `harness.sessions`.
        entered.wait();
        // 2. Drain completes and terminates the coordinator-managed supervisor while `sessions` is empty!
        let report = harness.drain().expect("drain ok");
        assert_eq!(report.initial_connections, 1);
        assert_eq!(report.force_closed, 1);
        assert_eq!(disc_hook.count.load(Ordering::Acquire), 0);

        // 3. Release connect -> post-registration reconciliation fires on_disconnect ONCE!
        release.wait();
        let sess = conn_t.join().expect("connect joined");
        assert_eq!(disc_hook.count.load(Ordering::Acquire), 1);

        // 4. Repeated drain / notify checks never fire on_disconnect a second time.
        let _ = sess.notify_disconnect_if_terminated();
        let _ = harness.drain().expect("idempotent drain");
        assert_eq!(disc_hook.count.load(Ordering::Acquire), 1);
        harness.join_all_workers();
    }
}

#[test]
fn t12_t13_admission_and_worker_startup_racing_with_drain_during_hooks() {
    struct BarrierHook {
        on_after_auth: Option<(Arc<Barrier>, Arc<Barrier>)>,
        on_connected: Option<(Arc<Barrier>, Arc<Barrier>)>,
    }
    impl ConnectionHook for BarrierHook {
        fn after_authorize(&self, _view: &AuthorizedConnectionView<'_>) -> HookDecision {
            if let Some((enter, release)) = &self.on_after_auth {
                enter.wait();
                release.wait();
            }
            HookDecision::Continue
        }
        fn on_connected(&self, _view: &AuthorizedConnectionView<'_>) -> HookDecision {
            if let Some((enter, release)) = &self.on_connected {
                enter.wait();
                release.wait();
            }
            HookDecision::Continue
        }
    }

    // T12: Drain begins while connection is paused in after_authorize -> coordinator rejects admission!
    let (e1, r1) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    let h1 = Arc::new(HookRegistry::new());
    h1.register(
        HookName::new("pause-aa").unwrap(),
        Arc::new(BarrierHook {
            on_after_auth: Some((Arc::clone(&e1), Arc::clone(&r1))),
            on_connected: None,
        }),
    )
    .unwrap();
    let har1 = Arc::new(build_harness(
        4,
        4,
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::default(),
        h1,
        false,
    ));
    let har1_c = Arc::clone(&har1);
    let t1 = thread::spawn(move || har1_c.connect(SimulatedConnectRequest::call("conn-t12", None)));
    e1.wait();
    let rep1 = har1.drain().expect("drain");
    r1.wait();
    assert_eq!(t1.join().unwrap().err(), Some(CoreError::InstanceDraining));
    assert_eq!(rep1.initial_connections, 0);
    assert_eq!(
        har1.coordinator()
            .admission_snapshot()
            .unwrap()
            .active_connections,
        0
    );

    // T13: Drain begins while connection is paused in on_connected -> worker startup rejected & rolled back!
    let (e2, r2) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    let h2 = Arc::new(HookRegistry::new());
    h2.register(
        HookName::new("pause-oc").unwrap(),
        Arc::new(BarrierHook {
            on_after_auth: None,
            on_connected: Some((Arc::clone(&e2), Arc::clone(&r2))),
        }),
    )
    .unwrap();
    let har2 = Arc::new(build_harness(
        4,
        4,
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::default(),
        h2,
        false,
    ));
    let har2_c = Arc::clone(&har2);
    let t2 =
        thread::spawn(move || har2_c.connect(SimulatedConnectRequest::principal("conn-t13", None)));
    e2.wait();
    let har2_d = Arc::clone(&har2);
    let drain_t = thread::spawn(move || har2_d.drain().expect("drain"));
    let dl = std::time::Instant::now() + WATCHDOG;
    while har2.coordinator().state() == Ok(InstanceDrainState::Accepting) {
        assert!(
            std::time::Instant::now() < dl,
            "watchdog waiting for Draining"
        );
        thread::yield_now();
    }
    r2.wait();
    assert_eq!(t2.join().unwrap().err(), Some(CoreError::InstanceDraining));
    let rep2 = drain_t.join().unwrap();
    assert_eq!(rep2.initial_connections, 1);
    assert_eq!(rep2.unresolved_connections, 0);
    assert_eq!(
        har2.coordinator()
            .admission_snapshot()
            .unwrap()
            .active_connections,
        0
    );
}

#[test]
fn t15_t16_late_worker_exit_and_blocked_cleanup_with_bounded_observation() {
    let hooks = Arc::new(HookRegistry::new());
    let harness = Arc::new(build_harness(
        6,
        6,
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::from_seconds(1.0, 0.03).unwrap(),
        hooks,
        false,
    ));

    // T15: Worker ignores cancellation until late-exit barrier is released (deterministic entry).
    let late_entered = Arc::new(Barrier::new(2));
    let late_bar = Arc::new(Barrier::new(2));
    let s_late = harness
        .connect(SimulatedConnectRequest::call("conn-late-15", None))
        .expect("late");
    s_late.command(WorkerCommand::BlockUntilBarrier {
        entered: Arc::clone(&late_entered),
        release: Arc::clone(&late_bar),
    });
    late_entered.wait();
    let s_clean = harness
        .connect(SimulatedConnectRequest::principal("conn-clean-16", None))
        .expect("clean");
    assert_eq!(s_clean.send_exchange("ping"), "echo:ping");

    // T16: Blocked cleanup on a third session.
    let cb_enter = Arc::new(Barrier::new(2));
    let cb_release = Arc::new(Barrier::new(2));
    let (ce, cr) = (Arc::clone(&cb_enter), Arc::clone(&cb_release));
    let mut req_blk = SimulatedConnectRequest::call("conn-blk-16", None);
    req_blk.pre_registered_cleanups.push(Box::new(move || {
        ce.wait();
        cr.wait();
        CleanupOutcome::ConfirmedClean
    }));
    let _s_blk = harness.connect(req_blk).expect("blk");

    let h_d = Arc::clone(&harness);
    let d_thread = thread::spawn(move || h_d.drain().expect("drain"));

    // Wait for blocked cleanup -> coordinator is still Draining & bounded wait returns Ok(None).
    cb_enter.wait();
    assert_eq!(
        harness
            .coordinator()
            .wait_stopped_timeout(Duration::from_millis(15)),
        Ok(None)
    );
    assert_eq!(
        harness.coordinator().state(),
        Ok(InstanceDrainState::Draining)
    );

    // Release blocked cleanup -> drain finishes while s_late times out and retains its lease!
    cb_release.wait();
    let report = d_thread.join().expect("drain joined");
    assert_eq!(report.initial_connections, 3);
    assert_eq!(report.unresolved_connections, 1);
    assert_eq!(report.active_leases_remaining, 1);

    // Release late worker -> WorkerGuard finishes and drops active_connections to 0!
    late_bar.wait();
    harness.join_all_workers();
    assert_eq!(
        harness
            .coordinator()
            .admission_snapshot()
            .unwrap()
            .active_connections,
        0
    );
    assert_eq!(harness.coordinator().report(), Ok(Some(report)));
}

#[test]
fn t17_t18_t19_t20_ordering_reentrancy_no_locks_held_disconnect_once_and_g17_secret_safety() {
    struct InspectingHook {
        tag: &'static str,
        order: Arc<Mutex<Vec<String>>>,
        disconnect_count: Arc<AtomicUsize>,
        registry: Arc<HookRegistry>,
        coord: Arc<InstanceDrainCoordinator>,
    }
    impl ConnectionHook for InspectingHook {
        fn before_connect(&self, _view: &PreConnectView<'_>) -> HookDecision {
            // Prove zero locks held (re-entrant registry & coordinator reads do not deadlock).
            assert!(self.registry.len().unwrap() >= 2);
            assert!(self.coord.admission_snapshot().is_ok());
            self.order.lock().unwrap().push(format!("bc:{}", self.tag));
            HookDecision::Continue
        }
        fn after_authorize(&self, _view: &AuthorizedConnectionView<'_>) -> HookDecision {
            assert!(self.registry.hook_names().unwrap().len() >= 2);
            assert_eq!(self.coord.readiness(), ReadinessStatus::Ready);
            self.order.lock().unwrap().push(format!("aa:{}", self.tag));
            HookDecision::Continue
        }
        fn on_connected(&self, _view: &AuthorizedConnectionView<'_>) -> HookDecision {
            assert!(self.coord.admission_snapshot().unwrap().active_connections >= 1);
            self.order.lock().unwrap().push(format!("oc:{}", self.tag));
            HookDecision::Continue
        }
        fn on_disconnect(&self, _event: &DisconnectEvent<'_>) {
            assert!(self.registry.len().unwrap() >= 2);
            self.order.lock().unwrap().push(format!("od:{}", self.tag));
            self.disconnect_count.fetch_add(1, Ordering::AcqRel);
        }
    }

    let order = Arc::new(Mutex::new(Vec::<String>::new()));
    let disconnect_count = Arc::new(AtomicUsize::new(0));

    let hooks = Arc::new(HookRegistry::with_max_hooks(MAX_REGISTERED_HOOKS).unwrap());
    let harness = Arc::new(build_harness(
        4,
        4,
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::default(),
        Arc::clone(&hooks),
        false,
    ));
    for tag in ["first", "second"] {
        hooks
            .register(
                HookName::new(tag).unwrap(),
                Arc::new(InspectingHook {
                    tag,
                    order: Arc::clone(&order),
                    disconnect_count: Arc::clone(&disconnect_count),
                    registry: Arc::clone(&hooks),
                    coord: Arc::clone(harness.coordinator()),
                }),
            )
            .unwrap();
    }

    let secret_conn = "conn-secret-gw14-999";
    let sess = harness
        .connect(SimulatedConnectRequest::call(secret_conn, None))
        .expect("connected");

    // T17: Concurrent close() and drain() via Barrier -> exactly-once disconnect notification!
    let bar = Arc::new(Barrier::new(2));
    let (b_c, s_c) = (Arc::clone(&bar), Arc::clone(&sess));
    let t_close = thread::spawn(move || {
        b_c.wait();
        let _ = s_c.close(TerminalReason::Normal);
    });
    bar.wait();
    let _report = harness.drain().expect("drain");
    t_close.join().expect("close joined");
    harness.join_all_workers();

    // Exact FIFO on connect/auth/connected, exact LIFO on disconnect, exactly once per hook!
    assert_eq!(
        *order.lock().unwrap(),
        vec![
            "bc:first",
            "bc:second",
            "aa:first",
            "aa:second",
            "oc:first",
            "oc:second",
            "od:second",
            "od:first",
        ]
    );
    assert_eq!(disconnect_count.load(Ordering::Acquire), 2);

    // T20: G17 terminal breakdown accuracy, no double count, and zero identity leakage.
    let snap = harness.coordinator().telemetry_snapshot().expect("snap");
    assert_eq!(snap.terminal_outcomes.total(), 1);
    assert_eq!(
        snap.terminal_outcomes
            .count_by_state(ConnectionState::Closed),
        1
    );
    assert_eq!(snap, harness.coordinator().telemetry_snapshot().unwrap());
    assert_eq!(
        harness.coordinator().readiness(),
        ReadinessStatus::NotReady(ReadinessReason::Stopped)
    );
    let dbg = format!("{snap:?} {hooks:?}");
    assert!(!dbg.contains(secret_conn));
    assert!(!dbg.contains("tenant-alpha"));
}

#[test]
fn gate_k_golden_fixture_inventory_classification_and_gw14_replay() {
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
        .join("gw0_golden_v1.json");
    let raw = std::fs::read_to_string(&fixture_path).expect("read gw0_golden_v1.json");
    let v: Value = serde_json::from_str(&raw).expect("valid JSON");

    // 1. Frozen schema & Core version parity (including supported_contract_versions).
    assert_eq!(v["fixture_schema_version"].as_str(), Some("gw0.golden.v1"));
    assert_eq!(
        v["versions"]["core_contract_version"].as_str(),
        Some(kaiwen_core::CORE_CONTRACT_VERSION)
    );
    let supported: Vec<&str> = v["versions"]["supported_contract_versions"]
        .as_array()
        .expect("supported_contract_versions array")
        .iter()
        .map(|item| item.as_str().expect("string version"))
        .collect();
    assert_eq!(supported, kaiwen_core::SUPPORTED_CONTRACT_VERSIONS);

    // 2. Core defaults parity (5 fields).
    let defaults = CoreConfig::default();
    assert_eq!(
        v["core_defaults"]["instance_name"].as_str(),
        Some(defaults.instance_name())
    );
    assert_eq!(
        v["core_defaults"]["max_concurrent_connections"].as_u64(),
        Some(u64::from(defaults.max_concurrent_connections()))
    );
    assert_eq!(
        v["core_defaults"]["max_connections_per_tenant"].as_u64(),
        Some(u64::from(defaults.max_connections_per_tenant()))
    );
    assert_eq!(
        v["core_defaults"]["ingress_mode"].as_str(),
        Some(defaults.ingress_mode().as_str())
    );
    assert_eq!(
        v["core_defaults"]["events_ingress_mode"].as_str(),
        Some(defaults.events_ingress_mode().as_str())
    );

    // 3. Replay all 4 frozen invalid_identities negative vectors through FakeTransportHarness!
    let hooks = Arc::new(HookRegistry::new());
    let harness = build_harness(
        4,
        4,
        DrainPolicy::default(),
        LifecyclePolicy::default(),
        hooks,
        false,
    );
    let invalid_ids = v["negative_vectors"]["invalid_identities"]
        .as_array()
        .expect("invalid_identities array");
    assert_eq!(invalid_ids.len(), 4);
    for raw_id in invalid_ids {
        let s = raw_id.as_str().expect("string");
        let err = harness
            .connect(SimulatedConnectRequest::call(s, None))
            .err()
            .expect("invalid identity must be rejected");
        assert!(matches!(err, CoreError::InvalidIdentity { .. }));
        // Secret-safe: raw malformed input must not leak into error Display/Debug.
        if !s.trim().is_empty() {
            assert!(!format!("{err}").contains(s));
        }
    }
    assert_eq!(
        harness
            .coordinator()
            .admission_snapshot()
            .unwrap()
            .active_connections,
        0
    );

    // 4. Verify excluded GW2-GW4 fixture sections remain untouched and accounted for.
    assert_eq!(v["endpoints"].as_object().unwrap().len(), 5);
    assert_eq!(v["cli"]["subcommands"].as_array().unwrap().len(), 3);
    assert_eq!(v["limits"].as_object().unwrap().len(), 5);
    assert_eq!(
        v["notifications_recipient_topic_vectors"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        v["negative_vectors"]["protected_notification_wildcards"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        v["negative_vectors"]["rejected_events_client_commands"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

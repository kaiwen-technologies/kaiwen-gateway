//! Integration, adversarial, and deterministic concurrency tests for `GW6`:
//! - `G13` AI provider transport gateway
//! - `G14` Agent streaming bridge, proposal binding, composite replay isolation, audit integrity
//! - `WP-120` turn-counter exhaustion (`u64::MAX`)
//! - `WP-121` multi-tenant composite replay key `(tenant_id, call_id, proposal_id)`
//! - `WP-122` bounded audit saturation, eviction counter, secret redaction, lock-poison atomicity
//! - `WP-123` `StreamSession` non-cloneable monotonic ownership & honest cancellation
//! - `WP-124` strict HTTPS authority validation & printable-ASCII `endpoint_id`
//! - `WP-125` deterministic `Barrier`-synchronized concurrency tests

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Barrier};
use std::thread;

use kaiwen_core::identity::{CallId, PermissionScope, ProviderId, ScopeSet, TenantId};
use kaiwen_providers::agent_bridge::{
    AgUiEventFrame, AgentBridgeSession, DataEgressFilter, McpA2aProxyPolicy,
    ToolAuthorizationDecision, ToolProposal, MAX_AUDIT_ENTRIES, MAX_CONSUMED_PROPOSALS_PER_TURN,
};
use kaiwen_providers::error::ProviderError;
use kaiwen_providers::gateway::{
    NormalizedRequestKind, ProviderCapabilities, ProviderEndpoint, ProviderGatewayRouter,
    ProviderSecret, QuotaLimit, StreamSession, UsageQuotaTracker,
};

fn make_endpoint(
    id: &str,
    provider: &str,
    caps: ProviderCapabilities,
    failover: bool,
) -> ProviderEndpoint {
    ProviderEndpoint {
        endpoint_id: id.to_owned(),
        provider_id: ProviderId::new(provider).unwrap(),
        base_url: format!("https://{id}.api.example"),
        capabilities: caps,
        approved_for_failover: failover,
        secret: ProviderSecret::new(b"sk-live-secret-do-not-log-12345".to_vec()).unwrap(),
    }
}

fn make_proposal_scoped(
    tenant: &str,
    call: &str,
    id: &str,
    turn_id: u64,
    tool: &str,
    args: &str,
) -> ToolProposal {
    ToolProposal {
        proposal_id: id.to_owned(),
        tenant_id: TenantId::new(tenant).unwrap(),
        call_id: CallId::new(call).unwrap(),
        turn_id,
        tool_name: tool.to_owned(),
        arguments_json: args.to_owned(),
    }
}

fn make_proposal(id: &str, turn_id: u64, tool: &str, args: &str) -> ToolProposal {
    make_proposal_scoped("tenant-a", "call-1", id, turn_id, tool, args)
}

fn approve_for(prop: &ToolProposal, authorizer_id: &str) -> ToolAuthorizationDecision {
    ToolAuthorizationDecision::Approved {
        proposal_id: prop.proposal_id.clone(),
        tenant_id: prop.tenant_id.clone(),
        call_id: prop.call_id.clone(),
        turn_id: prop.turn_id,
        tool_name: prop.tool_name.clone(),
        arguments_json: prop.arguments_json.clone(),
        authorizer_id: authorizer_id.to_owned(),
    }
}

#[test]
fn g13_capability_negotiation_secret_redaction_and_pre_commit_failover() {
    let ep_embed = make_endpoint(
        "embed-1",
        "provider-a",
        ProviderCapabilities {
            text: false,
            stream: false,
            embedding: true,
            realtime: false,
        },
        true,
    );
    let ep_primary = make_endpoint(
        "stream-primary",
        "provider-a",
        ProviderCapabilities {
            text: true,
            stream: true,
            embedding: false,
            realtime: false,
        },
        true,
    );
    let ep_backup = make_endpoint(
        "stream-backup",
        "provider-b",
        ProviderCapabilities {
            text: true,
            stream: true,
            embedding: false,
            realtime: false,
        },
        true,
    );

    let dbg = format!("{ep_primary:?}");
    assert!(!dbg.contains("sk-live-secret"));
    assert!(dbg.contains("<redacted>"));

    assert!(ProviderGatewayRouter::new(vec![ep_embed.clone(), ep_embed.clone()]).is_err());

    let router = ProviderGatewayRouter::new(vec![ep_embed, ep_primary, ep_backup]).unwrap();
    assert_eq!(
        router
            .negotiate_endpoint(NormalizedRequestKind::Embedding)
            .unwrap()
            .endpoint_id,
        "embed-1"
    );
    assert!(matches!(
        router.negotiate_endpoint(NormalizedRequestKind::Realtime),
        Err(ProviderError::CapabilityUnsupported {
            capability: "realtime"
        })
    ));

    let tenant = TenantId::new("tenant-a").unwrap();
    let mut session = StreamSession::new(tenant, 1, "stream-primary");
    let next = router
        .failover_pre_commit(&mut session, NormalizedRequestKind::Stream)
        .unwrap();
    assert_eq!(next.endpoint_id, "stream-backup");
    assert_eq!(session.pinned_endpoint_id(), "stream-backup");
    assert!(matches!(
        router.failover_pre_commit(&mut session, NormalizedRequestKind::Stream),
        Err(ProviderError::CapabilityUnsupported { .. })
    ));

    session.mark_committed();
    assert!(session.is_committed());
    assert_eq!(
        router
            .failover_pre_commit(&mut session, NormalizedRequestKind::Stream)
            .unwrap_err(),
        ProviderError::FailoverAfterCommitDenied
    );

    // Repeated cancellation stays honest and idempotent
    let st1 = session.request_cancel();
    assert!(st1.cancel_requested && !st1.provider_cancelled);
    let st2 = session.request_cancel();
    assert!(st2.cancel_requested && !st2.provider_cancelled);
    assert_eq!(
        router
            .failover_pre_commit(&mut session, NormalizedRequestKind::Stream)
            .unwrap_err(),
        ProviderError::SessionClosed
    );
    session.ack_provider_cancel();
    assert!(session.is_provider_cancelled());
}

#[test]
fn g13_tenant_provider_quota_isolation_and_checked_overflow() {
    let mut t_lims = BTreeMap::new();
    t_lims.insert(
        "tenant-a".to_owned(),
        QuotaLimit {
            max_requests: 2,
            max_tokens: 100,
        },
    );
    t_lims.insert(
        "tenant-b".to_owned(),
        QuotaLimit {
            max_requests: 2,
            max_tokens: u64::MAX,
        },
    );
    let mut p_lims = BTreeMap::new();
    p_lims.insert(
        "prov-x".to_owned(),
        QuotaLimit {
            max_requests: 10,
            max_tokens: u64::MAX,
        },
    );
    let tracker = UsageQuotaTracker::new(t_lims, p_lims);

    tracker.check_and_reserve("tenant-a", "prov-x", 60).unwrap();
    assert_eq!(
        tracker.check_and_reserve("tenant-a", "prov-x", 50),
        Err(ProviderError::QuotaExceeded {
            dimension: "tenant"
        })
    );
    tracker
        .check_and_reserve("tenant-b", "prov-x", 100)
        .unwrap();
    assert_eq!(
        tracker.check_and_reserve("tenant-b", "prov-x", u64::MAX),
        Err(ProviderError::QuotaExceeded {
            dimension: "tenant"
        })
    );
    assert!(matches!(
        tracker.check_and_reserve("tenant-unknown", "prov-x", 1),
        Err(ProviderError::QuotaExceeded {
            dimension: "tenant_unconfigured"
        })
    ));
}

#[test]
fn wp115_wp124_strict_url_and_endpoint_id_validation() {
    let caps = ProviderCapabilities {
        text: true,
        stream: false,
        embedding: false,
        realtime: false,
    };
    let bad_urls = [
        "http://api.example",
        "https://:443",
        "https://api.example:0",
        "https://api.example:00443",
        "https://api.example:0443",
        "https://api.example:99999",
        "https://api.example:abc",
        "https://api.example:",
        "https://api.example:443:8080",
        "https://api.example%2f/",
        "https://api.example\\evil",
        "https://api.example?x=1",
        "https://api.example#frag",
        "https://user@api.example",
    ];
    for url in bad_urls {
        let ep = ProviderEndpoint {
            endpoint_id: "e1".to_owned(),
            provider_id: ProviderId::new("prov-a").unwrap(),
            base_url: url.to_owned(),
            capabilities: caps,
            approved_for_failover: false,
            secret: ProviderSecret::new(b"valid-secret-12345".to_vec()).unwrap(),
        };
        assert!(ep.validate().is_err(), "expected invalid URL: {url}");
    }

    // Invalid endpoint_id (whitespace / control) rejected (WP-124)
    for bad_id in ["", "bad id", "bad\nid", "ü"] {
        let ep = ProviderEndpoint {
            endpoint_id: bad_id.to_owned(),
            provider_id: ProviderId::new("prov-a").unwrap(),
            base_url: "https://api.example".to_owned(),
            capabilities: caps,
            approved_for_failover: false,
            secret: ProviderSecret::new(b"valid-secret-12345".to_vec()).unwrap(),
        };
        assert!(ep.validate().is_err(), "expected invalid id: {bad_id:?}");
    }

    let mut allowed_hosts = BTreeSet::new();
    allowed_hosts.insert("mcp.internal.example".to_owned());
    let policy = McpA2aProxyPolicy {
        allowed_hosts,
        required_scope: PermissionScope::new("mcp:invoke").unwrap(),
    };
    let ok_scopes = ScopeSet::from_strs(["mcp:invoke"], "scope").unwrap();
    let no_scopes = ScopeSet::from_strs(["events:read"], "scope").unwrap();

    assert!(policy
        .authorize("https://mcp.internal.example/tools", &ok_scopes)
        .is_ok());
    assert!(policy
        .authorize("https://mcp.internal.example:8443/tools", &ok_scopes)
        .is_ok());
    assert!(policy
        .authorize("https://mcp.internal.example/tools", &no_scopes)
        .is_err());
    for bad in [
        "http://mcp.internal.example/tools",
        "https://evil.example/tools",
        "https://user@mcp.internal.example/tools",
        "https://mcp.internal.example:0/tools",
        "https://mcp.internal.example:00443/tools",
        "https://mcp.internal.example:99999/tools",
        "https://mcp.internal.example:abc/tools",
        "https://mcp.internal.example:/tools",
        "https://mcp.internal.example:%34%34%33/tools",
        "https://mcp.internal.example:443%23/tools",
    ] {
        assert!(policy.authorize(bad, &ok_scopes).is_err(), "{bad}");
    }
}

fn make_bridge(tenant: &str, initial_turn_id: u64, filter: DataEgressFilter) -> AgentBridgeSession {
    AgentBridgeSession::new(TenantId::new(tenant).unwrap(), initial_turn_id, filter)
}

#[test]
fn g14_proposal_binding_replay_prevention_stale_turn_egress_and_audit() {
    let filter = DataEgressFilter::new(1024, vec!["sk-secret-".to_owned()]);
    assert!(!format!("{filter:?}").contains("sk-secret-"));
    let bridge = make_bridge("tenant-a", 1, filter);
    assert_eq!(bridge.tenant_id().as_str(), "tenant-a");

    let prop = make_proposal("p-1", 1, "lookup_order", r#"{"order_id":"ORD-9"}"#);

    // 1. Proposal alone NEVER authorizes dispatch
    assert!(matches!(
        bridge.validate_tool_dispatch(&prop, None),
        Err(ProviderError::ToolAuthorizationDenied { .. })
    ));

    // 2. Explicit denial respected
    let denied = ToolAuthorizationDecision::Denied {
        proposal_id: "p-1".to_owned(),
        reason: "user declined",
    };
    assert!(matches!(
        bridge.validate_tool_dispatch(&prop, Some(&denied)),
        Err(ProviderError::ToolAuthorizationDenied {
            reason: "user declined"
        })
    ));

    // 3. Cross-tenant, cross-call, tool_name, arguments_json, and bad authorizer substitutions rejected
    let ok_dec = approve_for(&prop, "host-policy");
    // Cross-tenant proposal rejected immediately with TenantMismatch (WP-129)
    let mut swapped_tenant = prop.clone();
    swapped_tenant.tenant_id = TenantId::new("tenant-b").unwrap();
    assert_eq!(
        bridge.validate_tool_dispatch(&swapped_tenant, Some(&ok_dec)),
        Err(ProviderError::TenantMismatch)
    );
    // Cross-tenant Approved decision targeting owning-tenant proposal is also denied
    let mut forged_dec_tenant = prop.clone();
    forged_dec_tenant.tenant_id = TenantId::new("tenant-b").unwrap();
    assert!(bridge
        .validate_tool_dispatch(&prop, Some(&approve_for(&forged_dec_tenant, "host-policy")))
        .is_err());

    let mut swapped_call = prop.clone();
    swapped_call.call_id = CallId::new("call-2").unwrap();
    assert!(bridge
        .validate_tool_dispatch(&swapped_call, Some(&ok_dec))
        .is_err());

    let mut swapped_tool = prop.clone();
    swapped_tool.tool_name = "delete_account".to_owned();
    assert!(bridge
        .validate_tool_dispatch(&swapped_tool, Some(&ok_dec))
        .is_err());

    let mut swapped_args = prop.clone();
    swapped_args.arguments_json = r#"{"order_id":"ORD-EVIL"}"#.to_owned();
    assert!(bridge
        .validate_tool_dispatch(&swapped_args, Some(&ok_dec))
        .is_err());

    let bad_auth = approve_for(&prop, "bad auth\nid");
    assert!(bridge
        .validate_tool_dispatch(&prop, Some(&bad_auth))
        .is_err());

    // Invalid proposal_id rejected
    let bad_prop = make_proposal("bad id", 1, "lookup_order", "{}");
    let bad_prop_dec = approve_for(&bad_prop, "host-policy");
    assert!(matches!(
        bridge.validate_tool_dispatch(&bad_prop, Some(&bad_prop_dec)),
        Err(ProviderError::InvalidConfig { .. })
    ));

    // 4. Case-insensitive egress filter blocks secret markers in args, proposal_id, and authorizer_id
    let leaky = make_proposal("p-leak", 1, "lookup_order", r#"{"key":"SK-SECRET-abcdef"}"#);
    assert!(matches!(
        bridge.validate_tool_dispatch(&leaky, Some(&approve_for(&leaky, "host-policy"))),
        Err(ProviderError::EgressBlocked { .. })
    ));
    let leaky_id = make_proposal("sk-secret-prop", 1, "lookup_order", "{}");
    assert!(matches!(
        bridge.validate_tool_dispatch(&leaky_id, Some(&approve_for(&leaky_id, "sk-secret-auth"))),
        Err(ProviderError::EgressBlocked { .. })
    ));
    // Even stale-turn/denied paths must redact secret-bearing proposal_id!
    let leaky_stale = make_proposal("sk-secret-stale", 99, "lookup_order", "{}");
    assert!(bridge.validate_tool_dispatch(&leaky_stale, None).is_err());

    // 5. Valid exact-binding approval succeeds ONCE
    assert_eq!(
        bridge.validate_tool_dispatch(&prop, Some(&ok_dec)).unwrap(),
        AgUiEventFrame::ToolCallDecision {
            proposal_id: "p-1".to_owned(),
            approved: true
        }
    );

    // 6. Intra-turn replay rejected
    assert!(matches!(
        bridge.validate_tool_dispatch(&prop, Some(&ok_dec)),
        Err(ProviderError::ToolAuthorizationDenied {
            reason: "proposal_id already consumed in active turn"
        })
    ));

    // 7. Advancing turn invalidates stale proposals
    assert_eq!(bridge.advance_turn().unwrap(), 2);
    assert!(matches!(
        bridge.validate_tool_dispatch(&prop, Some(&ok_dec)),
        Err(ProviderError::StaleTurnToolCall {
            proposed_turn: 1,
            active_turn: 2
        })
    ));

    // Audit records never contain raw arguments, secret markers, or cleartext tenant_id in Debug
    let audit = bridge.audit_snapshot().unwrap();
    let audit_dbg = format!("{audit:?}");
    assert!(!audit_dbg.contains("sk-secret-"));
    assert!(!audit_dbg.contains("SK-SECRET-"));
    assert!(!audit_dbg.contains("ORD-9"));
    assert!(!audit_dbg.contains("tenant-a"));
    assert!(!audit_dbg.contains("tenant-b"));
    assert!(audit_dbg.contains("<redacted>"));
}

#[test]
fn wp120_turn_counter_exhaustion_fails_closed_without_clearing_replays() {
    let bridge = make_bridge(
        "tenant-a",
        u64::MAX - 1,
        DataEgressFilter::new(1024, vec![]),
    );
    assert_eq!(bridge.active_turn_id().unwrap(), u64::MAX - 1);

    // Advancing from u64::MAX - 1 reaches u64::MAX cleanly
    assert_eq!(bridge.advance_turn().unwrap(), u64::MAX);
    assert_eq!(bridge.active_turn_id().unwrap(), u64::MAX);

    let prop = make_proposal("p-max", u64::MAX, "lookup_order", "{}");
    let dec = approve_for(&prop, "host-policy");
    assert_eq!(
        bridge.validate_tool_dispatch(&prop, Some(&dec)).unwrap(),
        AgUiEventFrame::ToolCallDecision {
            proposal_id: "p-max".to_owned(),
            approved: true
        }
    );
    let audit_len_before = bridge.audit_snapshot().unwrap().len();

    // Advancing from u64::MAX MUST fail without clearing consumed proposals or mutating state
    assert_eq!(
        bridge.advance_turn(),
        Err(ProviderError::TurnCounterExhausted)
    );
    assert_eq!(bridge.active_turn_id().unwrap(), u64::MAX);
    assert_eq!(bridge.audit_snapshot().unwrap().len(), audit_len_before);

    // Previously consumed proposal MUST still be rejected as replayed
    assert!(matches!(
        bridge.validate_tool_dispatch(&prop, Some(&dec)),
        Err(ProviderError::ToolAuthorizationDenied {
            reason: "proposal_id already consumed in active turn"
        })
    ));
}

#[test]
fn wp121_wp129_single_tenant_ownership_and_call_isolation() {
    let tenant_alpha = make_bridge("tenant-a", 1, DataEgressFilter::new(1024, vec![]));
    let tenant_beta = make_bridge("tenant-b", 1, DataEgressFilter::new(1024, vec![]));

    let alpha_call1 = make_proposal_scoped("tenant-a", "call-1", "shared-id", 1, "tool", "{}");
    let alpha_call2 = make_proposal_scoped("tenant-a", "call-2", "shared-id", 1, "tool", "{}");
    let beta_call1 = make_proposal_scoped("tenant-b", "call-1", "shared-id", 1, "tool", "{}");

    // 1. Cross-tenant submission fails closed BEFORE touching alpha state or audit
    assert_eq!(
        tenant_alpha.validate_tool_dispatch(&beta_call1, Some(&approve_for(&beta_call1, "auth"))),
        Err(ProviderError::TenantMismatch)
    );
    assert_eq!(tenant_alpha.audit_snapshot().unwrap().len(), 0);
    assert_eq!(tenant_alpha.audit_evicted_count().unwrap(), 0);

    // 2. Same proposal_id works independently across distinct calls inside owning tenant
    assert!(tenant_alpha
        .validate_tool_dispatch(&alpha_call1, Some(&approve_for(&alpha_call1, "auth")))
        .is_ok());
    assert!(tenant_alpha
        .validate_tool_dispatch(&alpha_call2, Some(&approve_for(&alpha_call2, "auth")))
        .is_ok());

    // 3. Same proposal_id works independently on Tenant B's own session
    assert!(tenant_beta
        .validate_tool_dispatch(&beta_call1, Some(&approve_for(&beta_call1, "auth")))
        .is_ok());

    // 4. Duplicate inside the SAME (tenant, call, proposal_id) is rejected
    assert!(matches!(
        tenant_alpha.validate_tool_dispatch(&alpha_call1, Some(&approve_for(&alpha_call1, "auth"))),
        Err(ProviderError::ToolAuthorizationDenied {
            reason: "proposal_id already consumed in active turn"
        })
    ));

    // 5. Cross-tenant flood cannot exhaust proposal capacity or evict audit entries
    let audit_before_flood = tenant_alpha.audit_snapshot().unwrap();
    for i in 0..1_100 {
        let evil = make_proposal_scoped("tenant-b", "call-x", &format!("flood-{i}"), 1, "t", "{}");
        assert_eq!(
            tenant_alpha.validate_tool_dispatch(&evil, Some(&approve_for(&evil, "auth"))),
            Err(ProviderError::TenantMismatch)
        );
    }
    assert_eq!(tenant_alpha.audit_snapshot().unwrap(), audit_before_flood);
    assert_eq!(tenant_alpha.audit_evicted_count().unwrap(), 0);

    // Tenant A's remaining replay capacity is untouched
    let alpha_ok = make_proposal_scoped("tenant-a", "call-3", "after-flood", 1, "tool", "{}");
    assert!(tenant_alpha
        .validate_tool_dispatch(&alpha_ok, Some(&approve_for(&alpha_ok, "auth")))
        .is_ok());

    // 6. Advancing Tenant B's turn does NOT affect Tenant A's active turn
    assert_eq!(tenant_beta.advance_turn().unwrap(), 2);
    assert_eq!(tenant_alpha.active_turn_id().unwrap(), 1);
    assert_eq!(tenant_beta.active_turn_id().unwrap(), 2);

    // 7. Advancing Tenant A's turn allows fresh authorization of the same key on turn 2
    assert_eq!(tenant_alpha.advance_turn().unwrap(), 2);
    let alpha_next_turn = make_proposal_scoped("tenant-a", "call-1", "shared-id", 2, "tool", "{}");
    assert!(tenant_alpha
        .validate_tool_dispatch(
            &alpha_next_turn,
            Some(&approve_for(&alpha_next_turn, "auth"))
        )
        .is_ok());
}

#[test]
fn wp129_concurrent_cross_tenant_isolation_barrier() {
    let alpha = Arc::new(make_bridge(
        "tenant-a",
        1,
        DataEgressFilter::new(1024, vec![]),
    ));
    let beta = Arc::new(make_bridge(
        "tenant-b",
        1,
        DataEgressFilter::new(1024, vec![]),
    ));
    let barrier = Arc::new(Barrier::new(4));

    let mut workers = Vec::new();
    for tid in 0..4 {
        let a = Arc::clone(&alpha);
        let b = Arc::clone(&beta);
        let bar = Arc::clone(&barrier);
        workers.push(thread::spawn(move || {
            bar.wait();
            match tid {
                0 => {
                    for i in 0..32 {
                        let p =
                            make_proposal_scoped("tenant-a", "c1", &format!("a-{i}"), 1, "t", "{}");
                        assert!(a
                            .validate_tool_dispatch(&p, Some(&approve_for(&p, "auth")))
                            .is_ok());
                    }
                }
                1 => {
                    for i in 0..300 {
                        let p = make_proposal_scoped(
                            "tenant-b",
                            "c1",
                            &format!("b-atk-{i}"),
                            1,
                            "t",
                            "{}",
                        );
                        assert_eq!(
                            a.validate_tool_dispatch(&p, Some(&approve_for(&p, "auth"))),
                            Err(ProviderError::TenantMismatch)
                        );
                    }
                }
                2 => {
                    assert_eq!(b.advance_turn().unwrap(), 2);
                }
                _ => {
                    let snap = a.audit_snapshot().unwrap();
                    assert!(snap.iter().all(|e| e.tenant_id.as_str() == "tenant-a"));
                    assert!(snap.len() <= MAX_AUDIT_ENTRIES);
                }
            }
        }));
    }
    for w in workers {
        w.join().unwrap();
    }

    assert_eq!(alpha.active_turn_id().unwrap(), 1);
    assert_eq!(beta.active_turn_id().unwrap(), 2);
    assert_eq!(alpha.audit_evicted_count().unwrap(), 0);
    let final_snap = alpha.audit_snapshot().unwrap();
    assert_eq!(final_snap.len(), 32);
    assert!(final_snap
        .iter()
        .all(|e| e.tenant_id.as_str() == "tenant-a"));
}

#[test]
fn wp122_audit_saturation_eviction_counter_and_consumed_quota_audit() {
    let bridge = make_bridge("tenant-a", 1, DataEgressFilter::new(1024, vec![]));

    // Saturate consumed_proposals (1024 entries) -> also triggers audit eviction (> 256)
    for i in 0..MAX_CONSUMED_PROPOSALS_PER_TURN {
        let p = make_proposal(&format!("p-{i}"), 1, "tool", "{}");
        assert!(bridge
            .validate_tool_dispatch(&p, Some(&approve_for(&p, "auth")))
            .is_ok());
    }
    let audit_before = bridge.audit_snapshot().unwrap();
    assert_eq!(audit_before.len(), MAX_AUDIT_ENTRIES);
    let expected_evictions = (MAX_CONSUMED_PROPOSALS_PER_TURN - MAX_AUDIT_ENTRIES) as u64;
    assert_eq!(bridge.audit_evicted_count().unwrap(), expected_evictions);
    // Oldest entry evicted; newest entry retained
    assert_eq!(audit_before.last().unwrap().proposal_id, "p-1023");

    // 1025th proposal fails with QuotaExceeded AND records a "quota_exceeded" audit entry
    let overflow = make_proposal("p-overflow", 1, "tool", "{}");
    assert_eq!(
        bridge.validate_tool_dispatch(&overflow, Some(&approve_for(&overflow, "auth"))),
        Err(ProviderError::QuotaExceeded {
            dimension: "consumed_proposals"
        })
    );
    let audit_after = bridge.audit_snapshot().unwrap();
    assert_eq!(audit_after.last().unwrap().outcome, "quota_exceeded");
    assert_eq!(audit_after.last().unwrap().proposal_id, "p-overflow");
    assert_eq!(
        bridge.audit_evicted_count().unwrap(),
        expected_evictions + 1
    );
}

#[test]
fn wp125_deterministic_concurrent_duplicate_dispatch_turn_advance_and_snapshot() {
    // 1. Exactly one of 8 synchronized threads may consume the same (tenant, call, proposal_id)
    let bridge = Arc::new(make_bridge(
        "tenant-a",
        1,
        DataEgressFilter::new(1024, vec![]),
    ));
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let b = Arc::clone(&bridge);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let p = make_proposal("race-1", 1, "tool", "{}");
            let d = approve_for(&p, "auth");
            bar.wait();
            b.validate_tool_dispatch(&p, Some(&d)).is_ok()
        }));
    }
    let wins: usize = handles
        .into_iter()
        .filter_map(|h| h.join().unwrap().then_some(()))
        .count();
    assert_eq!(wins, 1);

    // 2. Concurrent advance_turn + dispatch + audit_snapshot never deadlock or panic
    let b2 = Arc::new(make_bridge(
        "tenant-a",
        1,
        DataEgressFilter::new(1024, vec![]),
    ));
    let bar2 = Arc::new(Barrier::new(4));
    let mut workers = Vec::new();
    for t in 0..4 {
        let b = Arc::clone(&b2);
        let bar = Arc::clone(&bar2);
        workers.push(thread::spawn(move || {
            bar.wait();
            match t {
                0 => {
                    let _ = b.advance_turn();
                }
                1 => {
                    let p = make_proposal("p-t1", 1, "tool", "{}");
                    let _ = b.validate_tool_dispatch(&p, Some(&approve_for(&p, "auth")));
                }
                2 => {
                    let p = make_proposal("p-t2", 2, "tool", "{}");
                    let _ = b.validate_tool_dispatch(&p, Some(&approve_for(&p, "auth")));
                }
                _ => {
                    let snap = b.audit_snapshot().unwrap();
                    assert!(snap.len() <= MAX_AUDIT_ENTRIES);
                }
            }
        }));
    }
    for w in workers {
        w.join().unwrap();
    }
}

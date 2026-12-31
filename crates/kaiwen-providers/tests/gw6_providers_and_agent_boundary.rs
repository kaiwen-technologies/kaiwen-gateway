//! Integration & adversarial regression tests for `GW6`: `G13` AI provider transport gateway
//! and `G14` Agent streaming bridge / tool-proposal boundary / egress filtering / MCP-A2A policy.

use std::collections::{BTreeMap, BTreeSet};

use kaiwen_core::identity::{CallId, PermissionScope, ProviderId, ScopeSet, TenantId};
use kaiwen_providers::agent_bridge::{
    AgUiEventFrame, AgentBridgeSession, DataEgressFilter, McpA2aProxyPolicy,
    ToolAuthorizationDecision, ToolProposal,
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

    // Secret redaction check
    let dbg = format!("{ep_primary:?}");
    assert!(!dbg.contains("sk-live-secret"));
    assert!(dbg.contains("<redacted>"));

    // Duplicate endpoint_id rejected (WP-115 P2-3)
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

    // Pre-commit failover succeeds once and never oscillates back to primary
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

    // Once committed, failover is strictly denied
    session.mark_committed();
    assert!(session.is_committed());
    assert_eq!(
        router
            .failover_pre_commit(&mut session, NormalizedRequestKind::Stream)
            .unwrap_err(),
        ProviderError::FailoverAfterCommitDenied
    );

    // Honest cancellation never fabricates provider_cancelled
    let st = session.request_cancel();
    assert!(st.cancel_requested);
    assert!(!st.provider_cancelled);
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
    // u64::MAX overflow must fail closed (WP-115 P1-4)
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
fn wp115_regression_strict_url_validation_on_endpoints_and_mcp_policy() {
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
        "https://mcp.internal.example:99999/tools",
        "https://mcp.internal.example:abc/tools",
        "https://mcp.internal.example:/tools",
        "https://mcp.internal.example:%34%34%33/tools",
        "https://mcp.internal.example:443%23/tools",
    ] {
        assert!(policy.authorize(bad, &ok_scopes).is_err(), "{bad}");
    }
}

fn make_proposal(id: &str, turn_id: u64, tool: &str, args: &str) -> ToolProposal {
    ToolProposal {
        proposal_id: id.to_owned(),
        tenant_id: TenantId::new("tenant-a").unwrap(),
        call_id: CallId::new("call-1").unwrap(),
        turn_id,
        tool_name: tool.to_owned(),
        arguments_json: args.to_owned(),
    }
}

#[test]
fn g14_proposal_binding_replay_prevention_stale_turn_egress_and_audit() {
    let filter = DataEgressFilter::new(1024, vec!["sk-secret-".to_owned()]);
    assert!(!format!("{filter:?}").contains("sk-secret-"));
    let bridge = AgentBridgeSession::new(1, filter);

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

    // 3. Substituted tool_name or arguments_json rejected (WP-115 P1-5)
    let mut swapped_tool = prop.clone();
    swapped_tool.tool_name = "delete_account".to_owned();
    let ok_dec = approve_for(&prop, "host-policy");
    assert!(bridge
        .validate_tool_dispatch(&swapped_tool, Some(&ok_dec))
        .is_err());

    let mut swapped_args = prop.clone();
    swapped_args.arguments_json = r#"{"order_id":"ORD-EVIL"}"#.to_owned();
    assert!(bridge
        .validate_tool_dispatch(&swapped_args, Some(&ok_dec))
        .is_err());

    // 4. Case-insensitive egress filter blocks secret markers
    let leaky = make_proposal("p-leak", 1, "lookup_order", r#"{"key":"SK-SECRET-abcdef"}"#);
    let approve_leak = approve_for(&leaky, "host-policy");
    assert!(matches!(
        bridge.validate_tool_dispatch(&leaky, Some(&approve_leak)),
        Err(ProviderError::EgressBlocked { .. })
    ));

    // 5. Valid exact-binding approval succeeds ONCE
    assert_eq!(
        bridge.validate_tool_dispatch(&prop, Some(&ok_dec)).unwrap(),
        AgUiEventFrame::ToolCallDecision {
            proposal_id: "p-1".to_owned(),
            approved: true
        }
    );

    // 6. Intra-turn replay rejected (WP-115 P1-6)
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

    // Audit records never contain raw arguments or secrets
    let audit = bridge.audit_snapshot().unwrap();
    let audit_dbg = format!("{audit:?}");
    assert!(!audit_dbg.contains("sk-secret-"));
    assert!(!audit_dbg.contains("SK-SECRET-"));
    assert!(!audit_dbg.contains("ORD-9"));
}

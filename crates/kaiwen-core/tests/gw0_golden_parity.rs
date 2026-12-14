//! Golden compatibility and security parity tests for `kaiwen-core` (`GW1.2`).
//!
//! Directly replays `tests/fixtures/gw0_golden_v1.json` via dev-only `serde_json`
//! (zero external runtime dependencies in `kaiwen-core`) and verifies positive
//! and negative invariants across configuration, identity, trust-boundary binding,
//! secret-safe error formatting, module descriptors, and registry atomicity.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use kaiwen_core::config::{
    validate_core_config, ConfigValue, CoreConfig, EventsIngressMode, IngressMode,
    DEFAULT_INSTANCE_NAME, DEFAULT_MAX_CONCURRENT_CONNECTIONS, DEFAULT_MAX_CONNECTIONS_PER_TENANT,
    MAX_CONFIGURED_CONNECTIONS, MAX_INSTANCE_NAME_LENGTH,
};
use kaiwen_core::error::CoreError;
use kaiwen_core::identity::{
    bind_verified_connection_context, bind_verified_principal_context,
    resolve_verified_connection_context, resolve_verified_principal_context, CallAuthorizationPort,
    CallId, ConnectionId, PermissionScope, PrincipalAuthorizationPort, PrincipalId,
    ProviderAuthenticatorPort, ProviderCallRef, ProviderId, ProviderPrincipal, ScopeSet,
    TenantCallBinding, TenantId, TenantPrincipalBinding, UntrustedConnectionClaims,
    MAX_ALLOWED_SCOPES, MAX_IDENTITY_LENGTH, MAX_PROVIDER_CALL_REF_LENGTH, MAX_SCOPE_LENGTH,
};
use kaiwen_core::registry::{
    ModuleDescriptor, ModuleId, ModuleRegistry, MAX_COMPOSED_MODULES, MAX_DESCRIPTION_LENGTH,
};
use kaiwen_core::security::{CryptoPolicyPort, SecretProviderPort, SecretRef, TlsPolicyProfile};
use kaiwen_core::{CORE_CONTRACT_VERSION, SUPPORTED_CONTRACT_VERSIONS};
use serde_json::Value;

fn load_gw0_golden() -> Value {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixture_path = manifest_dir
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
        .join("gw0_golden_v1.json");
    let raw = std::fs::read_to_string(&fixture_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", fixture_path.display()));
    serde_json::from_str(&raw).expect("gw0_golden_v1.json must be valid JSON")
}

#[test]
fn golden_fixture_versions_and_core_defaults_match() {
    let golden = load_gw0_golden();
    assert_eq!(golden["fixture_schema_version"], "gw0.golden.v1");

    let versions = &golden["versions"];
    assert_eq!(versions["core_contract_version"], CORE_CONTRACT_VERSION);
    let supported: Vec<&str> = versions["supported_contract_versions"]
        .as_array()
        .expect("supported_contract_versions array")
        .iter()
        .map(|v| v.as_str().expect("version str"))
        .collect();
    assert_eq!(supported, SUPPORTED_CONTRACT_VERSIONS);

    let defaults = &golden["core_defaults"];
    let cfg = CoreConfig::default();
    validate_core_config(&cfg).expect("default CoreConfig must be valid");
    assert_eq!(
        cfg.instance_name(),
        defaults["instance_name"].as_str().unwrap()
    );
    assert_eq!(
        u64::from(cfg.max_concurrent_connections()),
        defaults["max_concurrent_connections"].as_u64().unwrap()
    );
    assert_eq!(
        u64::from(cfg.max_connections_per_tenant()),
        defaults["max_connections_per_tenant"].as_u64().unwrap()
    );
    assert_eq!(
        cfg.ingress_mode().as_str(),
        defaults["ingress_mode"].as_str().unwrap()
    );
    assert_eq!(
        cfg.events_ingress_mode().as_str(),
        defaults["events_ingress_mode"].as_str().unwrap()
    );
    assert_eq!(DEFAULT_INSTANCE_NAME, "default");
    assert_eq!(DEFAULT_MAX_CONCURRENT_CONNECTIONS, 25);
    assert_eq!(DEFAULT_MAX_CONNECTIONS_PER_TENANT, 10);
}

#[test]
fn config_rejects_unknown_fields_invalid_types_bool_as_int_and_bounds() {
    // Unknown field rejected fail-closed
    let mut map = BTreeMap::new();
    map.insert("disable_auth".to_owned(), ConfigValue::Bool(true));
    assert!(matches!(
        CoreConfig::from_mapping(&map),
        Err(CoreError::Configuration {
            field_name: None,
            ..
        })
    ));

    // Boolean-as-integer confusion rejected
    let mut bool_limit = BTreeMap::new();
    bool_limit.insert(
        "max_concurrent_connections".to_owned(),
        ConfigValue::Bool(true),
    );
    assert!(matches!(
        CoreConfig::from_mapping(&bool_limit),
        Err(CoreError::Configuration {
            field_name: Some("max_concurrent_connections"),
            ..
        })
    ));

    // Unsupported type rejected
    let mut float_limit = BTreeMap::new();
    float_limit.insert(
        "max_connections_per_tenant".to_owned(),
        ConfigValue::Unsupported("float"),
    );
    assert!(matches!(
        CoreConfig::from_mapping(&float_limit),
        Err(CoreError::Configuration {
            field_name: Some("max_connections_per_tenant"),
            ..
        })
    ));

    // Out-of-range limits and per-tenant > global rejected
    assert!(CoreConfig::new(
        "default",
        0,
        1,
        IngressMode::Disabled,
        EventsIngressMode::Disabled
    )
    .is_err());
    assert!(CoreConfig::new(
        "default",
        MAX_CONFIGURED_CONNECTIONS + 1,
        10,
        IngressMode::Disabled,
        EventsIngressMode::Disabled
    )
    .is_err());
    assert!(CoreConfig::new(
        "default",
        10,
        11,
        IngressMode::Disabled,
        EventsIngressMode::Disabled
    )
    .is_err());

    // Instance name ASCII / length / whitespace rules
    let max_valid_name = "a".repeat(MAX_INSTANCE_NAME_LENGTH);
    assert!(CoreConfig::new(
        max_valid_name,
        25,
        10,
        IngressMode::Synthetic,
        EventsIngressMode::Authenticated
    )
    .is_ok());
    let too_long_name = "a".repeat(MAX_INSTANCE_NAME_LENGTH + 1);
    for bad_name in [
        "",
        " default",
        "default ",
        "-leading-dash",
        "bad/slash",
        "ünicode",
        too_long_name.as_str(),
    ] {
        assert!(
            CoreConfig::new(
                bad_name,
                25,
                10,
                IngressMode::Disabled,
                EventsIngressMode::Disabled
            )
            .is_err(),
            "expected bad instance_name to fail"
        );
    }

    // Fail-closed ingress modes
    assert!(IngressMode::parse("public").is_err());
    assert!(EventsIngressMode::parse("public").is_err());
}

#[test]
fn golden_identity_negative_vectors_and_secret_safe_errors() {
    let golden = load_gw0_golden();
    let invalid_ids = golden["negative_vectors"]["invalid_identities"]
        .as_array()
        .expect("invalid_identities array");

    for item in invalid_ids {
        let bad = item.as_str().expect("invalid identity str");
        assert!(TenantId::new(bad).is_err());
        assert!(ProviderId::new(bad).is_err());
        assert!(ConnectionId::new(bad).is_err());
        assert!(CallId::new(bad).is_err());
        assert!(PrincipalId::new(bad).is_err());
    }

    // Non-ASCII, whitespace, control-char, normalization-requiring, and oversized inputs
    let too_long_id = "x".repeat(MAX_IDENTITY_LENGTH + 1);
    let too_long_ref = "r".repeat(MAX_PROVIDER_CALL_REF_LENGTH + 1);
    let too_long_scope = "a".repeat(MAX_SCOPE_LENGTH + 1);

    for bad in [
        " leading",
        "trailing ",
        "has space",
        "bad\r\ninjection",
        "bad\x7fdel",
        "café",
        "-starts-dash",
        too_long_id.as_str(),
    ] {
        assert!(TenantId::new(bad).is_err());
    }

    // Secret-safe error formatting: raw secret input must NEVER appear in Display or Debug
    let secret_sentinel = "SUPER_SECRET_BEARER_TOKEN_9999\n";
    let err = TenantId::new(secret_sentinel).unwrap_err();
    let display_msg = format!("{err}");
    let debug_msg = format!("{err:?}");
    assert!(!display_msg.contains("SUPER_SECRET_BEARER_TOKEN_9999"));
    assert!(!debug_msg.contains("SUPER_SECRET_BEARER_TOKEN_9999"));

    let scope_err = PermissionScope::new("UPPER_SECRET_SCOPE_8888").unwrap_err();
    assert!(!format!("{scope_err}").contains("UPPER_SECRET_SCOPE_8888"));
    assert!(!format!("{scope_err:?}").contains("UPPER_SECRET_SCOPE_8888"));

    assert!(ProviderCallRef::new("").is_err());
    assert!(ProviderCallRef::new(too_long_ref).is_err());
    assert!(ProviderCallRef::new("provider/call:ref-1_2.3").is_ok());

    assert!(PermissionScope::new(too_long_scope).is_err());
    assert!(PermissionScope::new("voice.stream").is_ok());
    assert!(PermissionScope::new("notifications:subscribe:self").is_ok());

    // Bounded scope set (> 64 rejected)
    let too_many_scopes: Vec<String> = (0..=MAX_ALLOWED_SCOPES)
        .map(|i| format!("scope.{i}"))
        .collect();
    assert!(matches!(
        ScopeSet::from_strs(&too_many_scopes, "allowed_scopes"),
        Err(CoreError::InvalidScope { .. })
    ));

    // UntrustedConnectionClaims redacts Debug completely
    let claims = UntrustedConnectionClaims::new(
        Some("synthetic"),
        Some("tenant-secret-claim"),
        Some("call-secret-claim"),
        Some("ref-secret-claim"),
        ["voice.stream"],
    )
    .expect("valid untrusted claims");
    let claims_dbg = format!("{claims:?}");
    assert_eq!(
        claims_dbg,
        "UntrustedConnectionClaims(<redacted-untrusted-claims>)"
    );
    assert!(!claims_dbg.contains("tenant-secret-claim"));
}

#[test]
fn trust_boundary_binding_rejects_mismatches_and_escalations() {
    let principal = ProviderPrincipal::new(ProviderId::new("synthetic").unwrap());
    let scopes = ScopeSet::from_strs(["voice.stream"], "allowed_scopes").unwrap();
    let binding = TenantCallBinding::new(
        ProviderId::new("synthetic").unwrap(),
        TenantId::new("tenant-alpha").unwrap(),
        CallId::new("call-1").unwrap(),
        scopes,
        Some(ProviderCallRef::new("ext/ref-1").unwrap()),
    );

    // Valid binding
    let matching_claims = UntrustedConnectionClaims::new(
        Some("synthetic"),
        Some("tenant-alpha"),
        Some("call-1"),
        Some("ext/ref-1"),
        ["voice.stream"],
    )
    .unwrap();
    let ctx = bind_verified_connection_context(
        &principal,
        &binding,
        ConnectionId::new("conn-1").unwrap(),
        Some(&matching_claims),
    )
    .expect("matching binding must succeed");
    assert!(ctx.has_scope("voice.stream").unwrap());
    assert!(ctx.require_scope("voice.stream").is_ok());
    assert!(ctx
        .require_tenant_and_call(
            &TenantId::new("tenant-alpha").unwrap(),
            Some(&CallId::new("call-1").unwrap())
        )
        .is_ok());

    // Cross-scope, cross-tenant, cross-call enforcement
    assert!(matches!(
        ctx.require_scope("voice.admin"),
        Err(CoreError::IdentityAuthorization { .. })
    ));
    assert!(matches!(
        ctx.require_tenant_and_call(&TenantId::new("tenant-beta").unwrap(), None),
        Err(CoreError::IdentityAuthorization { .. })
    ));
    assert!(matches!(
        ctx.require_tenant_and_call(
            &TenantId::new("tenant-alpha").unwrap(),
            Some(&CallId::new("call-2").unwrap())
        ),
        Err(CoreError::IdentityAuthorization { .. })
    ));

    // Provider-to-binding mismatch rejected
    let other_provider = ProviderPrincipal::new(ProviderId::new("other-provider").unwrap());
    assert!(matches!(
        bind_verified_connection_context(
            &other_provider,
            &binding,
            ConnectionId::new("conn-2").unwrap(),
            None
        ),
        Err(CoreError::IdentityAuthorization { .. })
    ));

    // Untrusted claim escalation (scope, tenant, call, provider_call_ref) rejected
    let escalated_scope_claims = UntrustedConnectionClaims::new(
        Some("synthetic"),
        Some("tenant-alpha"),
        Some("call-1"),
        None,
        ["voice.stream", "voice.admin"],
    )
    .unwrap();
    assert!(matches!(
        bind_verified_connection_context(
            &principal,
            &binding,
            ConnectionId::new("conn-3").unwrap(),
            Some(&escalated_scope_claims)
        ),
        Err(CoreError::IdentityAuthorization { .. })
    ));

    let forged_tenant_claims = UntrustedConnectionClaims::new(
        Some("synthetic"),
        Some("tenant-evil"),
        Some("call-1"),
        None,
        ["voice.stream"],
    )
    .unwrap();
    assert!(matches!(
        bind_verified_connection_context(
            &principal,
            &binding,
            ConnectionId::new("conn-4").unwrap(),
            Some(&forged_tenant_claims)
        ),
        Err(CoreError::IdentityAuthorization { .. })
    ));
}

#[test]
fn trust_boundary_call_binding_rejects_claim_field_conflicts() {
    let principal = ProviderPrincipal::new(ProviderId::new("synthetic").unwrap());
    let binding = TenantCallBinding::new(
        ProviderId::new("synthetic").unwrap(),
        TenantId::new("tenant-alpha").unwrap(),
        CallId::new("call-1").unwrap(),
        ScopeSet::from_strs(["voice.stream"], "allowed_scopes").unwrap(),
        Some(ProviderCallRef::new("ext/ref-1").unwrap()),
    );

    for bad_claims in [
        UntrustedConnectionClaims::new(Some("other"), None, None, None, ["voice.stream"]).unwrap(),
        UntrustedConnectionClaims::new(None, None, Some("call-evil"), None, ["voice.stream"])
            .unwrap(),
        UntrustedConnectionClaims::new(None, None, None, Some("ext/ref-evil"), ["voice.stream"])
            .unwrap(),
    ] {
        assert!(matches!(
            bind_verified_connection_context(
                &principal,
                &binding,
                ConnectionId::new("conn-bad-claim").unwrap(),
                Some(&bad_claims)
            ),
            Err(CoreError::IdentityAuthorization { .. })
        ));
    }
}

#[test]
fn trust_boundary_principal_binding_enforces_isolation() {
    // Principal binding & cross-principal isolation
    let prin_binding = TenantPrincipalBinding::new(
        ProviderId::new("events").unwrap(),
        TenantId::new("tenant-alpha").unwrap(),
        PrincipalId::new("user-001").unwrap(),
        ScopeSet::from_strs(
            ["events:subscribe", "notifications:subscribe:self"],
            "allowed_scopes",
        )
        .unwrap(),
    );
    let events_provider = ProviderPrincipal::new(ProviderId::new("events").unwrap());
    let wrong_provider = ProviderPrincipal::new(ProviderId::new("other").unwrap());
    assert!(matches!(
        bind_verified_principal_context(
            &wrong_provider,
            &prin_binding,
            ConnectionId::new("conn-p0").unwrap(),
            None
        ),
        Err(CoreError::IdentityAuthorization { .. })
    ));

    let escalated = UntrustedConnectionClaims::new(
        Some("events"),
        Some("tenant-alpha"),
        None,
        None,
        ["events:admin"],
    )
    .unwrap();
    assert!(matches!(
        bind_verified_principal_context(
            &events_provider,
            &prin_binding,
            ConnectionId::new("conn-p0b").unwrap(),
            Some(&escalated)
        ),
        Err(CoreError::IdentityAuthorization { .. })
    ));
    let pctx = bind_verified_principal_context(
        &events_provider,
        &prin_binding,
        ConnectionId::new("conn-p1").unwrap(),
        None,
    )
    .unwrap();
    assert!(pctx
        .require_tenant_and_principal(
            &TenantId::new("tenant-alpha").unwrap(),
            Some(&PrincipalId::new("user-001").unwrap())
        )
        .is_ok());
    assert!(matches!(
        pctx.require_tenant_and_principal(
            &TenantId::new("tenant-alpha").unwrap(),
            Some(&PrincipalId::new("user-002").unwrap())
        ),
        Err(CoreError::IdentityAuthorization { .. })
    ));
}

struct FailingAuth;
impl ProviderAuthenticatorPort for FailingAuth {
    fn authenticate_provider(
        &self,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<ProviderPrincipal, CoreError> {
        Err(CoreError::IdentityAuthorization {
            reason: "provider authentication rejected",
        })
    }
}

struct PanicIfCalledAuthorizer;
impl CallAuthorizationPort for PanicIfCalledAuthorizer {
    fn authorize_call(
        &self,
        _principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<TenantCallBinding, CoreError> {
        panic!("authorize_call must not run when authentication fails")
    }
}
impl PrincipalAuthorizationPort for PanicIfCalledAuthorizer {
    fn authorize_principal(
        &self,
        _principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<TenantPrincipalBinding, CoreError> {
        panic!("authorize_principal must not run when authentication fails")
    }
}

struct OkAuth;
impl ProviderAuthenticatorPort for OkAuth {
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

struct OkAuthorizer;
impl CallAuthorizationPort for OkAuthorizer {
    fn authorize_call(
        &self,
        principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<TenantCallBinding, CoreError> {
        Ok(TenantCallBinding::new(
            principal.provider_id().clone(),
            TenantId::new("tenant-ok").unwrap(),
            CallId::new("call-ok").unwrap(),
            ScopeSet::from_strs(["voice.stream"], "allowed_scopes").unwrap(),
            None,
        ))
    }
}
impl PrincipalAuthorizationPort for OkAuthorizer {
    fn authorize_principal(
        &self,
        principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<TenantPrincipalBinding, CoreError> {
        Ok(TenantPrincipalBinding::new(
            principal.provider_id().clone(),
            TenantId::new("tenant-ok").unwrap(),
            PrincipalId::new("user-ok").unwrap(),
            ScopeSet::from_strs(["events:subscribe"], "allowed_scopes").unwrap(),
        ))
    }
}

#[test]
fn resolve_ports_authenticate_before_authorizing() {
    let conn_id = ConnectionId::new("conn-auth-first").unwrap();
    assert!(matches!(
        resolve_verified_connection_context(
            &FailingAuth,
            &PanicIfCalledAuthorizer,
            conn_id.clone(),
            None
        ),
        Err(CoreError::IdentityAuthorization { .. })
    ));
    assert!(matches!(
        resolve_verified_principal_context(
            &FailingAuth,
            &PanicIfCalledAuthorizer,
            conn_id.clone(),
            None
        ),
        Err(CoreError::IdentityAuthorization { .. })
    ));

    let call_ctx =
        resolve_verified_connection_context(&OkAuth, &OkAuthorizer, conn_id.clone(), None).unwrap();
    assert_eq!(call_ctx.tenant_id().as_str(), "tenant-ok");
    let prin_ctx =
        resolve_verified_principal_context(&OkAuth, &OkAuthorizer, conn_id, None).unwrap();
    assert_eq!(prin_ctx.principal_id().as_str(), "user-ok");
}

#[test]
fn registry_deterministic_order_atomic_rejection_and_unrestricted_parity() {
    // ModuleId & Descriptor validation
    assert!(ModuleId::new("").is_err());
    assert!(ModuleId::new("Voice").is_err());
    assert!(ModuleId::new("1voice").is_err());
    assert!(ModuleId::new("voice-dash").is_err());
    assert!(ModuleDescriptor::new("voice", "2.0", "unsupported").is_err());
    assert!(ModuleDescriptor::new("voice", " 1.0", "whitespace").is_err());
    assert!(ModuleDescriptor::with_default_contract("voice", "bad\nctrl").is_err());
    assert!(ModuleDescriptor::with_default_contract(
        "voice",
        "d".repeat(MAX_DESCRIPTION_LENGTH + 1)
    )
    .is_err());

    let mut reg = ModuleRegistry::new();
    let voice = ModuleDescriptor::with_default_contract("voice", "Voice module").unwrap();
    let events = ModuleDescriptor::with_default_contract("events", "Events module").unwrap();
    let notifs =
        ModuleDescriptor::with_default_contract("notifications", "Notifications module").unwrap();

    reg.register(voice).unwrap();
    reg.register(events).unwrap();
    reg.register(notifs).unwrap();

    // Deterministic registration order preserved
    let ids: Vec<&str> = reg.module_ids().into_iter().map(ModuleId::as_str).collect();
    assert_eq!(ids, vec!["voice", "events", "notifications"]);

    // Duplicate registration rejected without mutating existing state
    let dup = ModuleDescriptor::with_default_contract("events", "Duplicate").unwrap();
    assert!(matches!(
        reg.register(dup),
        Err(CoreError::DuplicateModule { .. })
    ));
    assert_eq!(reg.len(), 3);
    assert_eq!(reg.get("events").unwrap().description(), "Events module");
    assert!(matches!(
        reg.get("unknown_mod"),
        Err(CoreError::ModuleNotRegistered { .. })
    ));

    // Parity rule: MAX_COMPOSED_MODULES (64) is a GatewayCore composition ceiling,
    // NOT an artificial cap inside ModuleRegistry::register().
    assert_eq!(MAX_COMPOSED_MODULES, 64);
    let mut large_reg = ModuleRegistry::new();
    for i in 0..=MAX_COMPOSED_MODULES {
        let desc = ModuleDescriptor::with_default_contract(format!("mod_{i}"), "ok").unwrap();
        large_reg.register(desc).unwrap();
    }
    assert_eq!(large_reg.len(), MAX_COMPOSED_MODULES + 1);
}

struct StubSecurityAdapter;
impl SecretProviderPort for StubSecurityAdapter {
    fn has_secret(&self, _secret_ref: &SecretRef) -> Result<bool, CoreError> {
        Ok(false)
    }
}
impl CryptoPolicyPort for StubSecurityAdapter {
    fn tls_policy_profile(&self) -> TlsPolicyProfile {
        TlsPolicyProfile::Tls13HybridPqRequired
    }
}

#[test]
fn security_ports_redact_secret_refs_and_report_policy() {
    let secret_ref = SecretRef::new("openai/realtime_api_key").unwrap();
    assert_eq!(
        format!("{secret_ref:?}"),
        "SecretRef(<redacted-secret-ref>)"
    );
    assert!(!format!("{secret_ref:?}").contains("openai/realtime_api_key"));
    assert!(SecretRef::new("").is_err());

    let adapter = StubSecurityAdapter;
    assert!(!adapter.has_secret(&secret_ref).unwrap());
    assert_eq!(
        adapter.tls_policy_profile(),
        TlsPolicyProfile::Tls13HybridPqRequired
    );
    assert!(adapter.fail_closed_on_downgrade());
}

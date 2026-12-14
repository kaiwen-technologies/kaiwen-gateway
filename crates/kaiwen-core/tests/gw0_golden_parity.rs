//! Golden compatibility and security parity tests for `kaiwen-core` (`GW1.2-R1`).
//!
//! Directly replays `tests/fixtures/gw0_golden_v1.json` via dev-only `serde_json`
//! (zero external runtime dependencies in `kaiwen-core`) and verifies positive
//! and negative invariants across configuration, identity, trust-boundary resolution,
//! secret-safe error & Debug formatting, module descriptors, and registry atomicity.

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

struct FixedAuth(&'static str);
impl ProviderAuthenticatorPort for FixedAuth {
    fn authenticate_provider(
        &self,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<ProviderPrincipal, CoreError> {
        Ok(ProviderPrincipal::new(ProviderId::new(self.0).unwrap()))
    }
}

struct FixedCallAuth {
    authorized_provider: &'static str,
    tenant: &'static str,
    call: &'static str,
    scopes: &'static [&'static str],
    provider_call_ref: Option<&'static str>,
}
impl CallAuthorizationPort for FixedCallAuth {
    fn authorize_call(
        &self,
        _principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<TenantCallBinding, CoreError> {
        Ok(TenantCallBinding::new(
            ProviderId::new(self.authorized_provider).unwrap(),
            TenantId::new(self.tenant).unwrap(),
            CallId::new(self.call).unwrap(),
            ScopeSet::from_strs(self.scopes.iter().copied(), "allowed_scopes").unwrap(),
            self.provider_call_ref
                .map(|r| ProviderCallRef::new(r).unwrap()),
        ))
    }
}

struct FixedPrincipalAuth {
    authorized_provider: &'static str,
    tenant: &'static str,
    principal: &'static str,
    scopes: &'static [&'static str],
}
impl PrincipalAuthorizationPort for FixedPrincipalAuth {
    fn authorize_principal(
        &self,
        _principal: &ProviderPrincipal,
        _connection_id: &ConnectionId,
        _claims: &UntrustedConnectionClaims,
    ) -> Result<TenantPrincipalBinding, CoreError> {
        Ok(TenantPrincipalBinding::new(
            ProviderId::new(self.authorized_provider).unwrap(),
            TenantId::new(self.tenant).unwrap(),
            PrincipalId::new(self.principal).unwrap(),
            ScopeSet::from_strs(self.scopes.iter().copied(), "allowed_scopes").unwrap(),
        ))
    }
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
fn config_rejects_unknown_keys_without_secret_leakage_and_enforces_bounds() {
    // P1-B: Unknown key with sentinel secret must NEVER appear in Display or Debug
    let mut map = BTreeMap::new();
    map.insert(
        "OPENAI_API_KEY=sk-live-sentinel-987654".to_owned(),
        ConfigValue::Bool(true),
    );
    let unknown_err = CoreConfig::from_mapping(&map).unwrap_err();
    assert!(matches!(
        unknown_err,
        CoreError::Configuration {
            field_name: None,
            ..
        }
    ));
    let display_msg = format!("{unknown_err}");
    let debug_msg = format!("{unknown_err:?}");
    assert!(!display_msg.contains("OPENAI_API_KEY"));
    assert!(!display_msg.contains("sk-live-sentinel-987654"));
    assert!(!debug_msg.contains("OPENAI_API_KEY"));
    assert!(!debug_msg.contains("sk-live-sentinel-987654"));
    assert!(display_msg.contains("count: 1"));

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

    // Closed ConfigValue::Unsupported rejected with static kind label (no caller string)
    let mut unsupported_limit = BTreeMap::new();
    unsupported_limit.insert(
        "max_connections_per_tenant".to_owned(),
        ConfigValue::Unsupported,
    );
    let unsupported_err = CoreConfig::from_mapping(&unsupported_limit).unwrap_err();
    assert!(matches!(
        unsupported_err,
        CoreError::Configuration {
            field_name: Some("max_connections_per_tenant"),
            ..
        }
    ));
    assert!(format!("{unsupported_err}").contains("got unsupported"));

    // Bounds & per-tenant > global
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
    let max_valid = "a".repeat(MAX_INSTANCE_NAME_LENGTH);
    assert!(CoreConfig::new(
        max_valid,
        25,
        10,
        IngressMode::Synthetic,
        EventsIngressMode::Authenticated
    )
    .is_ok());
    let too_long = "a".repeat(MAX_INSTANCE_NAME_LENGTH + 1);
    for bad_name in [
        "",
        " default",
        "default ",
        "-leading-dash",
        "bad/slash",
        "ünicode",
        too_long.as_str(),
    ] {
        assert!(CoreConfig::new(
            bad_name,
            25,
            10,
            IngressMode::Disabled,
            EventsIngressMode::Disabled
        )
        .is_err());
    }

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

    let secret_sentinel = "SUPER_SECRET_BEARER_TOKEN_9999\n";
    let err = TenantId::new(secret_sentinel).unwrap_err();
    assert!(!format!("{err}").contains("SUPER_SECRET_BEARER_TOKEN_9999"));
    assert!(!format!("{err:?}").contains("SUPER_SECRET_BEARER_TOKEN_9999"));

    let scope_err = PermissionScope::new("UPPER_SECRET_SCOPE_8888").unwrap_err();
    assert!(!format!("{scope_err}").contains("UPPER_SECRET_SCOPE_8888"));
    assert!(!format!("{scope_err:?}").contains("UPPER_SECRET_SCOPE_8888"));

    assert!(ProviderCallRef::new("").is_err());
    assert!(ProviderCallRef::new(too_long_ref).is_err());
    assert!(ProviderCallRef::new("provider/call:ref-1_2.3").is_ok());

    assert!(PermissionScope::new(too_long_scope).is_err());
    assert!(PermissionScope::new("voice.stream").is_ok());
    assert!(PermissionScope::new("notifications:subscribe:self").is_ok());

    let too_many_scopes: Vec<String> = (0..=MAX_ALLOWED_SCOPES)
        .map(|i| format!("scope.{i}"))
        .collect();
    assert!(matches!(
        ScopeSet::from_strs(&too_many_scopes, "allowed_scopes"),
        Err(CoreError::InvalidScope { .. })
    ));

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
fn resolve_connection_context_enforces_provenance_isolation_and_redacted_debug() {
    let auth = FixedAuth("synthetic");
    let call_auth = FixedCallAuth {
        authorized_provider: "synthetic",
        tenant: "tenant-alpha",
        call: "call-1",
        scopes: &["voice.stream"],
        provider_call_ref: Some("ext/ref-1"),
    };
    let matching_claims = UntrustedConnectionClaims::new(
        Some("synthetic"),
        Some("tenant-alpha"),
        Some("call-1"),
        Some("ext/ref-1"),
        ["voice.stream"],
    )
    .unwrap();

    let ctx = resolve_verified_connection_context(
        &auth,
        &call_auth,
        ConnectionId::new("conn-1").unwrap(),
        Some(&matching_claims),
    )
    .expect("valid resolve must succeed");

    assert!(ctx.has_scope("voice.stream").unwrap());
    assert!(ctx.require_scope("voice.stream").is_ok());
    assert!(ctx
        .require_tenant_and_call(
            &TenantId::new("tenant-alpha").unwrap(),
            Some(&CallId::new("call-1").unwrap())
        )
        .is_ok());

    // P2: VerifiedConnectionContext Debug redacts tenant_id and call_id
    let ctx_dbg = format!("{ctx:?}");
    assert!(!ctx_dbg.contains("tenant-alpha"));
    assert!(!ctx_dbg.contains("call-1"));
    assert!(!ctx_dbg.contains("ext/ref-1"));
    assert!(ctx_dbg.contains("<redacted-tenant-id>"));
    assert!(ctx_dbg.contains("<redacted-call-id>"));

    // Cross-scope, cross-tenant, cross-call denied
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
    let mismatched_auth = FixedAuth("other-provider");
    assert!(matches!(
        resolve_verified_connection_context(
            &mismatched_auth,
            &call_auth,
            ConnectionId::new("conn-2").unwrap(),
            None
        ),
        Err(CoreError::IdentityAuthorization { .. })
    ));
}

#[test]
fn resolve_connection_context_rejects_forged_claims_and_scope_escalation() {
    let auth = FixedAuth("synthetic");
    let call_auth = FixedCallAuth {
        authorized_provider: "synthetic",
        tenant: "tenant-alpha",
        call: "call-1",
        scopes: &["voice.stream"],
        provider_call_ref: Some("ext/ref-1"),
    };

    for bad_claims in [
        UntrustedConnectionClaims::new(
            Some("synthetic"),
            Some("tenant-alpha"),
            Some("call-1"),
            None,
            ["voice.stream", "voice.admin"],
        )
        .unwrap(),
        UntrustedConnectionClaims::new(Some("other"), None, None, None, ["voice.stream"]).unwrap(),
        UntrustedConnectionClaims::new(None, Some("tenant-evil"), None, None, ["voice.stream"])
            .unwrap(),
        UntrustedConnectionClaims::new(None, None, Some("call-evil"), None, ["voice.stream"])
            .unwrap(),
        UntrustedConnectionClaims::new(None, None, None, Some("ext/ref-evil"), ["voice.stream"])
            .unwrap(),
    ] {
        assert!(matches!(
            resolve_verified_connection_context(
                &auth,
                &call_auth,
                ConnectionId::new("conn-bad-claim").unwrap(),
                Some(&bad_claims)
            ),
            Err(CoreError::IdentityAuthorization { .. })
        ));
    }
}

#[test]
fn resolve_principal_context_enforces_provenance_isolation_and_redacted_debug() {
    let auth = FixedAuth("events");
    let prin_auth = FixedPrincipalAuth {
        authorized_provider: "events",
        tenant: "tenant-alpha",
        principal: "user-001",
        scopes: &["events:subscribe", "notifications:subscribe:self"],
    };

    let pctx = resolve_verified_principal_context(
        &auth,
        &prin_auth,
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

    // P2: VerifiedPrincipalContext Debug redacts tenant_id and principal_id
    let pctx_dbg = format!("{pctx:?}");
    assert!(!pctx_dbg.contains("tenant-alpha"));
    assert!(!pctx_dbg.contains("user-001"));
    assert!(pctx_dbg.contains("<redacted-tenant-id>"));
    assert!(pctx_dbg.contains("<redacted-principal-id>"));

    // Provider mismatch & untrusted scope escalation rejected
    let wrong_auth = FixedAuth("other");
    assert!(matches!(
        resolve_verified_principal_context(
            &wrong_auth,
            &prin_auth,
            ConnectionId::new("conn-p2").unwrap(),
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
        resolve_verified_principal_context(
            &auth,
            &prin_auth,
            ConnectionId::new("conn-p3").unwrap(),
            Some(&escalated)
        ),
        Err(CoreError::IdentityAuthorization { .. })
    ));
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
        resolve_verified_principal_context(&FailingAuth, &PanicIfCalledAuthorizer, conn_id, None),
        Err(CoreError::IdentityAuthorization { .. })
    ));
}

#[test]
fn registry_deterministic_order_atomic_rejection_and_unrestricted_parity() {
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
    reg.register(ModuleDescriptor::with_default_contract("voice", "Voice module").unwrap())
        .unwrap();
    reg.register(ModuleDescriptor::with_default_contract("events", "Events module").unwrap())
        .unwrap();
    reg.register(
        ModuleDescriptor::with_default_contract("notifications", "Notifications module").unwrap(),
    )
    .unwrap();

    let ids: Vec<&str> = reg.module_ids().into_iter().map(ModuleId::as_str).collect();
    assert_eq!(ids, vec!["voice", "events", "notifications"]);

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

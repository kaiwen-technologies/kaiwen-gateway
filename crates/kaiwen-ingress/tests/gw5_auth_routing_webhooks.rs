//! Comprehensive `GW5` integration tests covering `G02` (JWT/OIDC/JWKS/API keys/revocation),
//! `G05` (versioned route reload/rollback, weighted pools, circuit breaker, idempotent retries,
//! request-ID validation), and `G09` (Standard Webhooks HMAC rotation, replay protection,
//! SSRF egress allowlist + DNS-rebinding IP checks, bounded backoff & DLQ quarantine).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use kaiwen_core::identity::{ScopeSet, TenantId};
use kaiwen_ingress::auth::{
    verify_jwt_access_token, AllowedJwtAlg, ApiKeyRegistry, JwkEntry, JwksCache,
    JwtValidationPolicy, SignatureVerifierPort, TokenRevocationList,
};
use kaiwen_ingress::error::IngressError;
use kaiwen_ingress::routing::{
    allow_retry, is_valid_request_id, CircuitBreaker, CircuitState, HttpMethodKind, RouteRule,
    RouteSnapshot, UpstreamTarget, VersionedRouteTable,
};
use kaiwen_ingress::webhooks::{
    BoundedWebhookDlq, SsrfEgressPolicy, StandardWebhookVerifier, WebhookDeliveryAttempt,
    WebhookReplayCache,
};
use serde_json::json;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

fn sign_hs256_jwt(header: &serde_json::Value, claims: &serde_json::Value, secret: &[u8]) -> String {
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let signing_input = format!("{h}.{p}");
    let mut mac = HmacSha256::new_from_slice(secret).unwrap();
    mac.update(signing_input.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{signing_input}.{sig}")
}

struct StubVerifier(bool);

impl SignatureVerifierPort for StubVerifier {
    fn verify(
        &self,
        alg: AllowedJwtAlg,
        key_id: &str,
        _signing_input: &[u8],
        _signature: &[u8],
    ) -> Result<(), IngressError> {
        assert_eq!(alg, AllowedJwtAlg::Rs256);
        assert_eq!(key_id, "rs-k1");
        if self.0 {
            Ok(())
        } else {
            Err(IngressError::AuthFailed {
                reason: "stub reject",
            })
        }
    }
}

fn default_policy() -> JwtValidationPolicy {
    JwtValidationPolicy {
        expected_issuer: "https://idp.example.com".to_owned(),
        expected_audience: "kaiwen-gateway".to_owned(),
        allowed_algs: vec![AllowedJwtAlg::Hs256],
        clock_skew_secs: 10,
        max_token_lifetime_secs: 3600,
    }
}

fn base_claims(now: u64) -> serde_json::Value {
    json!({
        "iss": "https://idp.example.com",
        "aud": "kaiwen-gateway",
        "sub": "user-42",
        "tenant_id": "tenant-a",
        "scope": "events:read voice:connect",
        "iat": now,
        "exp": now + 600,
        "jti": "jti-001"
    })
}

#[test]
fn g02_jwt_hs256_valid_and_debug_redaction() {
    let secret = b"super-secret-hs256-key-at-least-32-bytes!!".to_vec();
    let jwks = JwksCache::new(300).unwrap();
    let entry = JwkEntry::hs256("k1", secret.clone()).unwrap();
    assert!(!format!("{entry:?}").contains("super-secret"));
    jwks.replace_keys(vec![entry], 1_000).unwrap();

    let token = sign_hs256_jwt(
        &json!({"alg": "HS256", "typ": "at+jwt", "kid": "k1"}),
        &base_claims(1_000),
        &secret,
    );
    let verified =
        verify_jwt_access_token(&token, &default_policy(), &jwks, None, None, 1_100).unwrap();
    assert_eq!(verified.principal_id.as_str(), "user-42");
    assert_eq!(verified.tenant_id.as_str(), "tenant-a");
    assert_eq!(verified.scopes.len(), 2);
    assert_eq!(verified.jti(), "jti-001");
    assert!(!format!("{verified:?}").contains("jti-001"));
    assert!(!format!("{verified:?}").contains("user-42"));
    assert!(!format!("{verified:?}").contains("tenant-a"));
    assert!(format!("{verified:?}").contains("<redacted>"));
}

#[test]
fn wp102_regression_nbf_and_clock_rollback_and_crit() {
    let secret = b"super-secret-hs256-key-at-least-32-bytes!!".to_vec();
    let jwks = JwksCache::new(60).unwrap();
    jwks.replace_keys(vec![JwkEntry::hs256("k1", secret.clone()).unwrap()], 1_000)
        .unwrap();
    let policy = default_policy();

    // Non-u64 nbf must fail closed (never silently skipped)
    for bad_nbf in [json!(9999.5), json!("9999999999"), json!(-5), json!(null)] {
        let mut claims = base_claims(1_000);
        claims["nbf"] = bad_nbf;
        let tok = sign_hs256_jwt(&json!({"alg": "HS256", "kid": "k1"}), &claims, &secret);
        assert!(verify_jwt_access_token(&tok, &policy, &jwks, None, None, 1_010).is_err());
    }

    // crit header rejected
    let crit_tok = sign_hs256_jwt(
        &json!({"alg": "HS256", "kid": "k1", "crit": ["exp"]}),
        &base_claims(1_000),
        &secret,
    );
    assert!(verify_jwt_access_token(&crit_tok, &policy, &jwks, None, None, 1_010).is_err());

    // Backward clock jump invalidates JWKS cache freshness
    assert!(jwks.get_fresh_key("k1", 999).is_err());

    // Duplicate kid rejected on rotation
    assert!(jwks
        .replace_keys(
            vec![
                JwkEntry::hs256("dup", secret.clone()).unwrap(),
                JwkEntry::hs256("dup", secret).unwrap(),
            ],
            1_000
        )
        .is_err());
}

#[test]
fn wp102_regression_circuit_breaker_and_webhook_hardening() {
    // CircuitBreaker ignores stale failures while Open and recovers from abandoned HalfOpen probe
    let cb = CircuitBreaker::new(1, 100);
    assert!(matches!(
        cb.record_failure("u1", 10).unwrap(),
        CircuitState::Open { open_until_ms: 110 }
    ));
    assert!(matches!(
        cb.record_failure("u1", 90).unwrap(),
        CircuitState::Open { open_until_ms: 110 }
    ));
    assert_eq!(cb.allow("u1", 110).unwrap(), CircuitState::HalfOpen);
    assert!(matches!(
        cb.allow("u1", 150),
        Err(IngressError::CircuitOpen)
    ));
    // After cooldown expires without completion, a replacement probe is allowed
    assert_eq!(cb.allow("u1", 210).unwrap(), CircuitState::HalfOpen);

    // Webhook dot-in-id framing ambiguity rejected & oversized header rejected
    let secret = b"whsec_signing_secret_0123456789ab".to_vec();
    let verifier = StandardWebhookVerifier::new(vec![secret.clone()], 300).unwrap();
    let replay = WebhookReplayCache::new(8);
    let body = b"{}";
    let sig_dot = sign_webhook("evt.1000", "1001", body, &secret);
    assert!(verifier
        .verify("evt.1000", "1001", &sig_dot, body, 1001, &replay)
        .is_err());
    let sig_lead_zero = sign_webhook("evt_1", "01000", body, &secret);
    assert!(verifier
        .verify("evt_1", "01000", &sig_lead_zero, body, 1000, &replay)
        .is_err());
    let huge_hdr = "v1,AAAA ".repeat(400);
    assert!(verifier
        .verify("evt_1", "1000", &huge_hdr, body, 1000, &replay)
        .is_err());

    // SSRF port/percent/non-global IPv4/IPv6 bypasses blocked
    let mut allowed = BTreeSet::new();
    allowed.insert("hooks.partner.example".to_owned());
    let ssrf = SsrfEgressPolicy {
        allowed_hosts: allowed,
    };
    let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    for bad_url in [
        "https://hooks.partner.example:443%40evil.com/cb",
        "https://hooks.partner.example:notaport/cb",
        "https://hooks.partner.example:0/cb",
        "https://hooks.partner.example:/cb",
        "https://hooks.partner.example:443:8080/cb",
    ] {
        assert!(
            ssrf.validate_target(bad_url, &[pub_ip]).is_err(),
            "{bad_url}"
        );
    }
    for bad_ip in [
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),
        IpAddr::V6("::127.0.0.1".parse().unwrap()),
        IpAddr::V6("64:ff9b::169.254.169.254".parse().unwrap()),
        IpAddr::V6("2002:7f00:0001::".parse().unwrap()),
        IpAddr::V6("2001:db8::1".parse().unwrap()),
        IpAddr::V6("fec0::1".parse().unwrap()),
    ] {
        assert!(
            ssrf.validate_target("https://hooks.partner.example/cb", &[bad_ip])
                .is_err(),
            "{bad_ip}"
        );
    }
}

#[test]
fn g02_jwt_rejects_alg_none_alg_confusion_and_id_tokens() {
    let secret = b"super-secret-hs256-key-at-least-32-bytes!!".to_vec();
    let jwks = JwksCache::new(300).unwrap();
    jwks.replace_keys(
        vec![
            JwkEntry::hs256("hs-k1", secret.clone()).unwrap(),
            JwkEntry::asymmetric("rs-k1", AllowedJwtAlg::Rs256).unwrap(),
        ],
        1_000,
    )
    .unwrap();

    let mut policy = default_policy();
    policy.allowed_algs.push(AllowedJwtAlg::Rs256);

    let none_tok = sign_hs256_jwt(
        &json!({"alg": "none", "kid": "hs-k1"}),
        &base_claims(1_000),
        &secret,
    );
    assert!(matches!(
        verify_jwt_access_token(&none_tok, &policy, &jwks, None, None, 1_000),
        Err(IngressError::AuthFailed { .. })
    ));

    let confusion = sign_hs256_jwt(
        &json!({"alg": "HS256", "kid": "rs-k1"}),
        &base_claims(1_000),
        &secret,
    );
    assert!(matches!(
        verify_jwt_access_token(&confusion, &policy, &jwks, None, None, 1_000),
        Err(IngressError::AuthFailed {
            reason: "JWT alg does not match pinned JWK alg"
        })
    ));

    let id_typ = sign_hs256_jwt(
        &json!({"alg": "HS256", "typ": "id+jwt", "kid": "hs-k1"}),
        &base_claims(1_000),
        &secret,
    );
    assert!(matches!(
        verify_jwt_access_token(&id_typ, &policy, &jwks, None, None, 1_000),
        Err(IngressError::AuthFailed {
            reason: "OIDC ID token rejected as access token"
        })
    ));

    let mut nonce_claims = base_claims(1_000);
    nonce_claims["nonce"] = json!("n-123");
    let id_nonce = sign_hs256_jwt(
        &json!({"alg": "HS256", "typ": "JWT", "kid": "hs-k1"}),
        &nonce_claims,
        &secret,
    );
    assert!(matches!(
        verify_jwt_access_token(&id_nonce, &policy, &jwks, None, None, 1_000),
        Err(IngressError::AuthFailed {
            reason: "OIDC ID token rejected as access token"
        })
    ));

    let mut tu_claims = base_claims(1_000);
    tu_claims["token_use"] = json!("id");
    let id_use = sign_hs256_jwt(
        &json!({"alg": "HS256", "kid": "hs-k1"}),
        &tu_claims,
        &secret,
    );
    assert!(matches!(
        verify_jwt_access_token(&id_use, &policy, &jwks, None, None, 1_000),
        Err(IngressError::AuthFailed {
            reason: "OIDC ID token rejected as access token"
        })
    ));

    let rs_tok = sign_hs256_jwt(
        &json!({"alg": "RS256", "kid": "rs-k1"}),
        &base_claims(1_000),
        &secret,
    );
    assert!(verify_jwt_access_token(&rs_tok, &policy, &jwks, None, None, 1_000).is_err());
    assert!(verify_jwt_access_token(
        &rs_tok,
        &policy,
        &jwks,
        None,
        Some(&StubVerifier(false)),
        1_000
    )
    .is_err());
    assert!(verify_jwt_access_token(
        &rs_tok,
        &policy,
        &jwks,
        None,
        Some(&StubVerifier(true)),
        1_000
    )
    .is_ok());
}

#[test]
fn g02_jwt_expiry_claims_revocation_and_jwks_rotation() {
    let old_secret = b"old-secret-hs256-key-at-least-32-bytes!!!!".to_vec();
    let new_secret = b"new-secret-hs256-key-at-least-32-bytes!!!!".to_vec();
    let jwks = JwksCache::new(60).unwrap();
    jwks.replace_keys(
        vec![JwkEntry::hs256("k1", old_secret.clone()).unwrap()],
        1_000,
    )
    .unwrap();

    let policy = default_policy();
    let rl = TokenRevocationList::new(2);

    // Wrong issuer & audience
    let mut bad_iss = base_claims(1_000);
    bad_iss["iss"] = json!("https://evil.example.com");
    let tok_bad_iss = sign_hs256_jwt(&json!({"alg": "HS256", "kid": "k1"}), &bad_iss, &old_secret);
    assert!(verify_jwt_access_token(&tok_bad_iss, &policy, &jwks, Some(&rl), None, 1_010).is_err());

    let mut bad_aud = base_claims(1_000);
    bad_aud["aud"] = json!("other-service");
    let tok_bad_aud = sign_hs256_jwt(&json!({"alg": "HS256", "kid": "k1"}), &bad_aud, &old_secret);
    assert!(verify_jwt_access_token(&tok_bad_aud, &policy, &jwks, Some(&rl), None, 1_010).is_err());

    // Future iat beyond clock skew
    let tok_future = sign_hs256_jwt(
        &json!({"alg": "HS256", "kid": "k1"}),
        &base_claims(2_000),
        &old_secret,
    );
    assert!(verify_jwt_access_token(&tok_future, &policy, &jwks, Some(&rl), None, 1_010).is_err());

    // Expired token (beyond 10s skew)
    let expired_tok = sign_hs256_jwt(
        &json!({"alg": "HS256", "kid": "k1"}),
        &json!({
            "iss": "https://idp.example.com",
            "aud": "kaiwen-gateway",
            "sub": "user-42",
            "tenant_id": "tenant-a",
            "iat": 900,
            "exp": 1_000,
            "jti": "jti-exp"
        }),
        &old_secret,
    );
    assert!(verify_jwt_access_token(&expired_tok, &policy, &jwks, Some(&rl), None, 1_011).is_err());

    // Valid then revoked
    let good = sign_hs256_jwt(
        &json!({"alg": "HS256", "kid": "k1"}),
        &base_claims(1_000),
        &old_secret,
    );
    assert!(verify_jwt_access_token(&good, &policy, &jwks, Some(&rl), None, 1_010).is_ok());
    rl.revoke("jti-001", 1_600, 1_010).unwrap();
    assert!(matches!(
        verify_jwt_access_token(&good, &policy, &jwks, Some(&rl), None, 1_010),
        Err(IngressError::AccessDenied {
            reason: "JWT has been revoked"
        })
    ));

    // JWKS TTL expiry fails closed
    assert!(matches!(
        verify_jwt_access_token(&good, &policy, &jwks, None, None, 1_061),
        Err(IngressError::AuthFailed {
            reason: "JWKS cache empty or expired"
        })
    ));

    // Key rotation to k2 invalidates k1 and accepts k2
    jwks.replace_keys(
        vec![JwkEntry::hs256("k2", new_secret.clone()).unwrap()],
        1_100,
    )
    .unwrap();
    assert!(verify_jwt_access_token(&good, &policy, &jwks, None, None, 1_110).is_err());
    let rotated = sign_hs256_jwt(
        &json!({"alg": "HS256", "kid": "k2"}),
        &base_claims(1_100),
        &new_secret,
    );
    assert!(verify_jwt_access_token(&rotated, &policy, &jwks, None, None, 1_110).is_ok());

    // Zero max_token_lifetime_secs rejected
    let mut bad_policy = default_policy();
    bad_policy.max_token_lifetime_secs = 0;
    assert!(matches!(
        verify_jwt_access_token(&rotated, &bad_policy, &jwks, None, None, 1_110),
        Err(IngressError::InvalidConfig { .. })
    ));
}

#[test]
fn g02_api_key_registry_constant_time_expiry_and_revocation() {
    let reg = ApiKeyRegistry::default();
    let raw = b"kw_live_0123456789abcdef0123456789";
    let tenant = TenantId::new("tenant-b").unwrap();
    let scopes = ScopeSet::from_strs(["events:publish"], "scope").unwrap();
    reg.register("key-1", raw, tenant, scopes, Some(2_000))
        .unwrap();

    // Valid
    let rec = reg.verify("key-1", raw, 1_500).unwrap();
    assert_eq!(rec.tenant_id.as_str(), "tenant-b");
    // Wrong secret
    assert!(matches!(
        reg.verify("key-1", b"kw_live_wrong_0123456789abcdef01234", 1_500),
        Err(IngressError::AuthFailed { .. })
    ));
    // Expired
    assert!(matches!(
        reg.verify("key-1", raw, 2_001),
        Err(IngressError::AuthFailed {
            reason: "API key expired"
        })
    ));
    // Revoked
    assert!(reg.revoke("key-1").unwrap());
    assert!(matches!(
        reg.verify("key-1", raw, 1_500),
        Err(IngressError::AccessDenied {
            reason: "API key revoked"
        })
    ));
}

#[test]
fn g05_route_reload_rollback_prefix_boundary_and_weighted_selection() {
    let v1 = RouteSnapshot {
        version: 1,
        routes: vec![RouteRule {
            route_id: "api-v1".to_owned(),
            path_prefix: "/api".to_owned(),
            upstreams: vec![
                UpstreamTarget {
                    upstream_id: "u1".to_owned(),
                    base_url: "https://u1.internal.example".to_owned(),
                    weight: 2,
                },
                UpstreamTarget {
                    upstream_id: "u2".to_owned(),
                    base_url: "https://u2.internal.example".to_owned(),
                    weight: 1,
                },
            ],
            max_idempotent_retries: 2,
        }],
    };
    let table = VersionedRouteTable::new(v1).unwrap();
    assert_eq!(table.active_version().unwrap(), 1);

    // Prefix boundary check: /api2 must NOT match /api
    assert!(table.select_upstream("/api2/items").unwrap().is_none());
    assert!(table.select_upstream("/api/items").unwrap().is_some());

    // Weighted selection over 3 calls: u1, u1, u2
    let mut picks = Vec::new();
    for _ in 0..3 {
        picks.push(
            table
                .select_upstream("/api")
                .unwrap()
                .unwrap()
                .1
                .upstream_id,
        );
    }
    assert_eq!(picks.iter().filter(|id| *id == "u1").count(), 2);
    assert_eq!(picks.iter().filter(|id| *id == "u2").count(), 1);

    // Invalid reload (http:// or non-increasing version or credentials) fails closed
    let bad_http = RouteSnapshot {
        version: 2,
        routes: vec![RouteRule {
            route_id: "bad".to_owned(),
            path_prefix: "/api".to_owned(),
            upstreams: vec![UpstreamTarget {
                upstream_id: "u".to_owned(),
                base_url: "http://insecure.example".to_owned(),
                weight: 1,
            }],
            max_idempotent_retries: 1,
        }],
    };
    assert!(table.reload(bad_http).is_err());
    assert_eq!(table.active_version().unwrap(), 1);

    // Valid reload to v2 then rollback to v1
    let v2 = RouteSnapshot {
        version: 2,
        routes: vec![RouteRule {
            route_id: "api-v2".to_owned(),
            path_prefix: "/api".to_owned(),
            upstreams: vec![UpstreamTarget {
                upstream_id: "u3".to_owned(),
                base_url: "https://u3.internal.example".to_owned(),
                weight: 1,
            }],
            max_idempotent_retries: 3,
        }],
    };
    assert_eq!(table.reload(v2).unwrap(), 2);
    assert_eq!(
        table.select_upstream("/api/x").unwrap().unwrap().0,
        "api-v2"
    );
    assert_eq!(table.rollback().unwrap(), 1);
    assert_eq!(
        table.select_upstream("/api/x").unwrap().unwrap().0,
        "api-v1"
    );
    // Double rollback fails
    assert!(table.rollback().is_err());
}

#[test]
fn g05_circuit_breaker_half_open_single_probe_retries_and_request_ids() {
    let cb = CircuitBreaker::new(2, 100);
    assert_eq!(cb.allow("u1", 0).unwrap(), CircuitState::Closed);
    assert_eq!(cb.record_failure("u1", 10).unwrap(), CircuitState::Closed);
    assert!(matches!(
        cb.record_failure("u1", 20).unwrap(),
        CircuitState::Open { open_until_ms: 120 }
    ));
    assert!(matches!(
        cb.allow("u1", 119),
        Err(IngressError::CircuitOpen)
    ));
    // Exactly one probe permitted in HalfOpen
    assert_eq!(cb.allow("u1", 120).unwrap(), CircuitState::HalfOpen);
    assert!(matches!(
        cb.allow("u1", 121),
        Err(IngressError::CircuitOpen)
    ));
    // Success closes circuit
    cb.record_success("u1").unwrap();
    assert_eq!(cb.allow("u1", 122).unwrap(), CircuitState::Closed);

    // Non-idempotent retry gating
    assert_eq!(
        allow_retry(HttpMethodKind::Post, false, 0, 2),
        Err(IngressError::NonIdempotentRetryDenied)
    );
    assert_eq!(
        allow_retry(HttpMethodKind::Patch, false, 0, 2),
        Err(IngressError::NonIdempotentRetryDenied)
    );
    assert_eq!(allow_retry(HttpMethodKind::Post, true, 0, 2), Ok(true));
    assert_eq!(allow_retry(HttpMethodKind::Post, true, 2, 2), Ok(false));
    assert_eq!(allow_retry(HttpMethodKind::Get, false, 1, 2), Ok(true));

    // Request ID validation
    assert!(is_valid_request_id("req_01-abc.def:123"));
    assert!(!is_valid_request_id(""));
    assert!(!is_valid_request_id("bad id\nheader"));
    assert!(!is_valid_request_id(&"a".repeat(129)));
}

fn sign_webhook(id: &str, ts: &str, body: &[u8], secret: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).unwrap();
    mac.update(id.as_bytes());
    mac.update(b".");
    mac.update(ts.as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
}

#[test]
fn g09_standard_webhooks_hmac_rotation_skew_and_replay() {
    let old_secret = b"whsec_old_signing_secret_01234567".to_vec();
    let new_secret = b"whsec_new_signing_secret_89abcdef".to_vec();
    let verifier =
        StandardWebhookVerifier::new(vec![old_secret.clone(), new_secret.clone()], 300).unwrap();
    let replay = WebhookReplayCache::new(16);
    let body = br#"{"event":"call.ended"}"#;

    // Valid signature using rotated new secret
    let sig_new = sign_webhook("msg_1", "1000", body, &new_secret);
    verifier
        .verify("msg_1", "1000", &sig_new, body, 1100, &replay)
        .unwrap();

    // Replay rejected
    assert!(matches!(
        verifier.verify("msg_1", "1000", &sig_new, body, 1105, &replay),
        Err(IngressError::WebhookRejected {
            reason: "webhook-id replay detected"
        })
    ));

    // Old secret still valid during rotation window
    let sig_old = sign_webhook("msg_2", "1000", body, &old_secret);
    verifier
        .verify("msg_2", "1000", &sig_old, body, 1200, &replay)
        .unwrap();

    // Leading '+' timestamp rejected
    let sig_plus = sign_webhook("msg_3", "+1000", body, &new_secret);
    assert!(verifier
        .verify("msg_3", "+1000", &sig_plus, body, 1000, &replay)
        .is_err());

    // Timestamp outside tolerance rejected
    let sig_skew = sign_webhook("msg_4", "1000", body, &new_secret);
    assert!(verifier
        .verify("msg_4", "1000", &sig_skew, body, 1301, &replay)
        .is_err());

    // Tampered body rejected
    assert!(verifier
        .verify(
            "msg_5",
            "1000",
            &sig_old,
            br#"{"tampered":true}"#,
            1000,
            &replay
        )
        .is_err());
}

#[test]
fn g09_ssrf_egress_policy_blocks_all_internal_and_malformed_targets() {
    let mut allowed_hosts = BTreeSet::new();
    allowed_hosts.insert("hooks.partner.example".to_owned());
    let policy = SsrfEgressPolicy { allowed_hosts };
    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

    assert!(policy
        .validate_target("https://hooks.partner.example/cb", &[public_ip])
        .is_ok());

    let bad_urls = [
        "http://hooks.partner.example/cb",
        "https://user:pass@hooks.partner.example/cb",
        "https://evil.example/cb",
        "https://hooks.partner.example@evil.example/cb",
        "https://hooks.partner.example\\@evil.example/cb",
        "https://[::1]:8443/cb",
    ];
    for url in bad_urls {
        assert!(
            matches!(
                policy.validate_target(url, &[public_ip]),
                Err(IngressError::SsrfBlocked { .. })
            ),
            "expected SSRF block for {url}"
        );
    }

    let bad_ips = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6("fc00::1".parse().unwrap()),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
        IpAddr::V6("::ffff:169.254.169.254".parse().unwrap()),
    ];
    for ip in bad_ips {
        assert!(
            matches!(
                policy.validate_target("https://hooks.partner.example/cb", &[ip]),
                Err(IngressError::SsrfBlocked { .. })
            ),
            "expected SSRF block for IP {ip}"
        );
    }
}

#[test]
fn g09_bounded_webhook_dlq_backoff_and_quarantine() {
    let dlq = BoundedWebhookDlq::new(3, 2);
    let mut attempt = WebhookDeliveryAttempt {
        event_id: "evt-1".to_owned(),
        target_url: "https://hooks.partner.example/cb".to_owned(),
        attempts: 0,
        last_error: "",
    };
    assert_eq!(
        dlq.record_failure(attempt.clone(), "timeout").unwrap(),
        Some(2)
    );
    attempt.attempts = 1;
    assert_eq!(
        dlq.record_failure(attempt.clone(), "timeout").unwrap(),
        Some(4)
    );
    attempt.attempts = 2;
    assert_eq!(dlq.record_failure(attempt, "timeout").unwrap(), None);
    assert_eq!(dlq.dlq_len().unwrap(), 1);

    // Bounded eviction keeps only latest 2 entries
    for id in ["evt-2", "evt-3"] {
        dlq.record_failure(
            WebhookDeliveryAttempt {
                event_id: id.to_owned(),
                target_url: "https://hooks.partner.example/cb".to_owned(),
                attempts: 2,
                last_error: "",
            },
            "5xx",
        )
        .unwrap();
    }
    assert_eq!(dlq.dlq_len().unwrap(), 2);
}

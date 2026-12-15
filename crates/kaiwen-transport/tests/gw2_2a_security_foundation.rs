//! Comprehensive `GW2.2-A` authentication, replay protection, active-call exclusivity,
//! RFC 6455 handshake validation, and Core hook/admission non-bypass security tests.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::{Arc, Barrier};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use http::{header, Method, Request, Version};
use kaiwen_core::config::CoreConfig;
use kaiwen_core::draining::{DrainPolicy, InstanceDrainCoordinator};
use kaiwen_core::error::CoreError;
use kaiwen_core::hooks::{
    AuthorizedConnectionView, ConnectionHook, HookDecision, HookName, HookRegistry, HookVetoReason,
    PreConnectView,
};
use kaiwen_core::identity::{CallId, ConnectionId, TenantId};
use kaiwen_core::lifecycle::LifecyclePolicy;
use kaiwen_transport::active_calls::ActiveCallRegistry;
use kaiwen_transport::auth::SyntheticPreUpgradeAuthenticator;
use kaiwen_transport::error::TransportError;
use kaiwen_transport::handshake::{
    compute_sec_websocket_accept, validate_synthetic_opening_handshake, HandshakePolicy,
    SYNTHETIC_WS_PATH,
};
use kaiwen_transport::limits::TransportResourceLimits;
use kaiwen_transport::replay::ReplayCache;
use kaiwen_transport::tokens::{FixedClock, SyntheticTokenVerifier, MAX_TOKEN_LENGTH_BYTES};
use serde_json::Value;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

fn load_token_fixture() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
        .join("gw2_2a_synthetic_tokens_v1.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("valid gw2_2a_synthetic_tokens_v1.json")
}

fn sign_test_token(secret: &[u8], payload_json: &str) -> String {
    let pb64 = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
    let mut mac = HmacSha256::new_from_slice(secret).expect("valid hmac key");
    mac.update(pb64.as_bytes());
    let sb64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{pb64}.{sb64}")
}

fn build_valid_ws_request(token: &str) -> Request<()> {
    Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .uri(SYNTHETIC_WS_PATH)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(())
        .expect("valid request")
}

fn enabled_policy() -> HandshakePolicy {
    HandshakePolicy {
        synthetic_ingress_enabled: true,
        enforce_call_exclusivity: true,
        enforce_replay_protection: true,
        limits: TransportResourceLimits::default(),
    }
}

#[test]
fn gw22a_python_issued_valid_and_rejected_tokens_and_secret_safe_diagnostics() {
    let fixture = load_token_fixture();
    assert_eq!(
        fixture["fixture_schema_version"].as_str(),
        Some("gw2.2a.synthetic.tokens.v1")
    );
    let secret = fixture["test_only_secret"].as_str().unwrap();
    let now = fixture["clock_now"].as_f64().unwrap();

    // Short secret key (< 16 bytes) must fail closed.
    assert!(matches!(
        SyntheticTokenVerifier::new(b"short-key-15b!!".to_vec(), None, Arc::new(FixedClock(now))),
        Err(TransportError::InvalidSecurityConfig { .. })
    ));

    let cache = Arc::new(ReplayCache::with_default_capacity());
    let verifier = SyntheticTokenVerifier::new(
        secret.as_bytes().to_vec(),
        Some(Arc::clone(&cache)),
        Arc::new(FixedClock(now)),
    )
    .expect("valid verifier");

    // Verify all Python-issued valid tokens (including ref, no-ref, and sig fallback jti).
    for item in fixture["valid_tokens"].as_array().unwrap() {
        let tok = item["token"].as_str().unwrap();
        let exp = &item["expected"];
        let claims = verifier
            .verify_token(tok, true)
            .unwrap_or_else(|e| panic!("expected valid token {}: {e}", item["name"]));
        assert_eq!(
            claims.provider_id().as_str(),
            exp["provider_id"].as_str().unwrap()
        );
        assert_eq!(
            claims.tenant_id().as_str(),
            exp["tenant_id"].as_str().unwrap()
        );
        assert_eq!(claims.call_id().as_str(), exp["call_id"].as_str().unwrap());
        assert_eq!(claims.token_id(), exp["token_id"].as_str().unwrap());
        assert_eq!(
            claims
                .provider_call_ref()
                .map(kaiwen_core::identity::ProviderCallRef::as_str),
            exp["provider_call_ref"].as_str()
        );

        // Secret-safe Debug on verifier & verified token: never leaks secret or token_id/raw token.
        let v_dbg = format!("{verifier:?}");
        assert!(!v_dbg.contains(secret));
        let t_dbg = format!("{claims:?}");
        assert!(!t_dbg.contains(tok));
        assert!(!t_dbg.contains(claims.token_id()));
    }

    // Verify all Python-issued negative tokens are rejected without leaking raw token or secret.
    let entries_before = cache.len().unwrap();
    for item in fixture["rejected_tokens"].as_array().unwrap() {
        let name = item["name"].as_str().unwrap();
        let tok = item["token"].as_str().unwrap();
        let err = verifier
            .verify_token(tok, true)
            .err()
            .unwrap_or_else(|| panic!("expected rejected token {name}"));
        assert!(
            matches!(err, TransportError::AuthenticationFailed { .. }),
            "token {name} returned unexpected error {err:?}"
        );
        let disp = format!("{err}");
        let dbg = format!("{err:?}");
        assert!(!disp.contains(tok) && !dbg.contains(tok));
        assert!(!disp.contains(secret) && !dbg.contains(secret));
    }
    // Invalid/forged tokens MUST NOT consume replay entries.
    assert_eq!(cache.len().unwrap(), entries_before);

    // P0 regression: trailing `=` padding on sig_b64 of a no-jti token MUST be rejected and
    // MUST NEVER bypass single-use replay protection or consume additional replay entries.
    let no_jti_tok = fixture["valid_tokens"][2]["token"].as_str().unwrap();
    for padded in [format!("{no_jti_tok}="), format!("{no_jti_tok}==")] {
        assert!(matches!(
            verifier.verify_token(&padded, true),
            Err(TransportError::AuthenticationFailed { .. })
        ));
    }
    assert_eq!(cache.len().unwrap(), entries_before);
}

#[test]
fn gw22a_exact_4096_byte_token_boundary_and_non_finite_or_boolean_timestamps() {
    let secret = b"gw22a-boundary-test-secret-key-0123456789";
    let now = 1_700_000_000.0;
    let verifier =
        SyntheticTokenVerifier::new(secret.to_vec(), None, Arc::new(FixedClock(now))).unwrap();

    // Non-finite / boolean temporal payloads rejected.
    for bad_payload in [
        r#"{"pvd":"p1","tnt":"t1","cll":"c1","scp":["voice.stream"],"iat":true,"exp":1700000100}"#,
        r#"{"pvd":"p1","tnt":"t1","cll":"c1","scp":["voice.stream"],"iat":1700000000,"exp":false}"#,
        r#"{"pvd":"p1","tnt":"t1","cll":"c1","scp":["voice.stream"],"iat":1e309,"exp":1700000100}"#,
        r#"{"pvd":"p1","tnt":"t1","cll":"c1","scp":["voice.stream"],"iat":1700000000,"exp":1e309}"#,
    ] {
        let tok = sign_test_token(secret, bad_payload);
        assert!(matches!(
            verifier.verify_token(&tok, false),
            Err(TransportError::AuthenticationFailed { .. })
        ));
    }

    // Exact 4096-byte boundary: pad `jti` so encoded token length == 4096 (accepted) and 4097+ (rejected).
    // Signature is 43 chars + '.' = 44 chars -> payload_b64 must be 4052 chars (3039 raw bytes).
    let prefix = r#"{"cll":"c1","exp":1700000100,"iat":1700000000,"jti":""#;
    let suffix = r#"","pvd":"p1","scp":["voice.stream"],"tnt":"t1"}"#;
    let target_raw_len = 3039;
    let pad_len = target_raw_len - prefix.len() - suffix.len();
    let exact_payload = format!("{prefix}{}{suffix}", "a".repeat(pad_len));
    let exact_tok = sign_test_token(secret, &exact_payload);
    assert_eq!(exact_tok.len(), MAX_TOKEN_LENGTH_BYTES);
    assert!(verifier.verify_token(&exact_tok, false).is_ok());

    let over_payload = format!("{prefix}{}{suffix}", "a".repeat(pad_len + 1));
    let over_tok = sign_test_token(secret, &over_payload);
    assert!(over_tok.len() > MAX_TOKEN_LENGTH_BYTES);
    assert!(matches!(
        verifier.verify_token(&over_tok, false),
        Err(TransportError::AuthenticationFailed { .. })
    ));
}

#[test]
fn gw22a_replay_cache_atomic_concurrent_race_pruning_and_fail_closed_exhaustion() {
    let secret = b"gw22a-replay-test-secret-key-0123456789ab";
    let now = 1_700_000_000.0;

    // 1. Concurrent replay race: 8 threads synchronized at Barrier -> EXACTLY ONE succeeds.
    let cache = Arc::new(ReplayCache::new(16).unwrap());
    let verifier = Arc::new(
        SyntheticTokenVerifier::new(
            secret.to_vec(),
            Some(Arc::clone(&cache)),
            Arc::new(FixedClock(now)),
        )
        .unwrap(),
    );
    let tok = sign_test_token(
        secret,
        r#"{"pvd":"p1","tnt":"t1","cll":"c1","scp":["voice.stream"],"iat":1700000000,"exp":1700000100,"jti":"race-jti-1"}"#,
    );

    let threads = 8;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let v = Arc::clone(&verifier);
        let b = Arc::clone(&barrier);
        let t = tok.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            v.verify_token(&t, true)
        }));
    }
    let mut successes = 0usize;
    let mut replays = 0usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(_) => successes += 1,
            Err(TransportError::TokenReplayed) => replays += 1,
            Err(other) => panic!("unexpected error in replay race: {other:?}"),
        }
    }
    assert_eq!(successes, 1, "exactly one concurrent use must succeed");
    assert_eq!(replays, threads - 1);

    // 2. Bounded exhaustion fails closed and NEVER evicts unexpired consumed tokens.
    let tiny = ReplayCache::new(2).unwrap();
    assert!(tiny.check_and_consume("t1", 100.0, 50.0).is_ok());
    assert!(tiny.check_and_consume("t2", 200.0, 50.0).is_ok());
    assert_eq!(
        tiny.check_and_consume("t3", 300.0, 50.0),
        Err(TransportError::ReplayCacheExhausted)
    );
    // Unexpired t1 must still be retained (not evicted!).
    assert_eq!(
        tiny.check_and_consume("t1", 100.0, 50.0),
        Err(TransportError::TokenReplayed)
    );

    // 3. Advancing time past t1's expiry prunes t1 safely while preserving unexpired t2.
    assert!(tiny.check_and_consume("t3", 300.0, 150.0).is_ok());
    assert_eq!(
        tiny.check_and_consume("t2", 200.0, 150.0),
        Err(TransportError::TokenReplayed)
    );
    assert_eq!(tiny.len().unwrap(), 2);
}

#[test]
fn gw22a_active_call_exclusivity_cross_tenant_stale_cleanup_and_concurrent_race() {
    let reg = Arc::new(ActiveCallRegistry::new(10).unwrap());
    let t1 = TenantId::new("tenant-a").unwrap();
    let t2 = TenantId::new("tenant-b").unwrap();
    let call = CallId::new("call-shared-id").unwrap();
    let c1 = ConnectionId::new("conn-1").unwrap();
    let c2 = ConnectionId::new("conn-2").unwrap();
    let c3 = ConnectionId::new("conn-3").unwrap();

    // Acquire call in tenant-a -> duplicate in tenant-a rejected, same call in tenant-b permitted.
    let res1 = reg.acquire(t1.clone(), call.clone(), c1.clone()).unwrap();
    assert_eq!(
        reg.acquire(t1.clone(), call.clone(), c2.clone()),
        Err(TransportError::ActiveCallConflict)
    );
    let res_t2 = reg.acquire(t2.clone(), call.clone(), c2.clone()).unwrap();
    assert_eq!(reg.len().unwrap(), 2);

    // Release res1, acquire new generation res3, then attempt STALE release of res1 -> MUST return false!
    assert_eq!(reg.release(&res1), Ok(true));
    let res3 = reg.acquire(t1.clone(), call.clone(), c3).unwrap();
    assert!(res3.generation() > res1.generation());
    assert_eq!(
        reg.release(&res1),
        Ok(false),
        "stale cleanup must never remove a newer reservation"
    );
    assert_eq!(reg.len().unwrap(), 2);

    // Concurrent acquire race on same (tenant, call) -> exactly one winner.
    assert_eq!(reg.release(&res3), Ok(true));
    let threads = 6;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for i in 0..threads {
        let r = Arc::clone(&reg);
        let b = Arc::clone(&barrier);
        let tn = t1.clone();
        let cl = call.clone();
        handles.push(std::thread::spawn(move || {
            let cid = ConnectionId::new(format!("conn-race-{i}")).unwrap();
            b.wait();
            r.acquire(tn, cl, cid)
        }));
    }
    let mut winners = Vec::new();
    let mut conflicts = 0usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(res) => winners.push(res),
            Err(TransportError::ActiveCallConflict) => conflicts += 1,
            Err(e) => panic!("unexpected error: {e:?}"),
        }
    }
    assert_eq!(winners.len(), 1);
    assert_eq!(conflicts, threads - 1);
    assert_eq!(reg.release(&winners[0]), Ok(true));
    assert_eq!(reg.release(&res_t2), Ok(true));
    assert_eq!(reg.len().unwrap(), 0);
}

#[test]
fn gw22a_rfc6455_handshake_validation_header_hygiene_and_forbidden_query_credentials() {
    let fixture = load_token_fixture();
    let rfc = &fixture["rfc6455_accept_vector"];
    assert_eq!(
        compute_sec_websocket_accept(rfc["sec_websocket_key"].as_str().unwrap()),
        rfc["expected_sec_websocket_accept"].as_str().unwrap()
    );

    let policy = enabled_policy();
    let valid_tok = fixture["valid_tokens"][0]["token"].as_str().unwrap();

    // 1. Valid request succeeds and redacts Debug.
    let req = build_valid_ws_request(valid_tok);
    let ok = validate_synthetic_opening_handshake(&req, &policy).expect("valid handshake");
    assert_eq!(
        ok.compute_accept_key(),
        rfc["expected_sec_websocket_accept"].as_str().unwrap()
    );
    let dbg = format!("{ok:?}");
    assert!(!dbg.contains(valid_tok));

    // 2. Disabled ingress or deferred route fails closed.
    let disabled = HandshakePolicy::default();
    assert!(matches!(
        validate_synthetic_opening_handshake(&req, &disabled),
        Err(TransportError::IngressDisabled { .. })
    ));
    let deferred_req = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .uri("/ws/events/v1")
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .header(header::AUTHORIZATION, format!("Bearer {valid_tok}"))
        .body(())
        .unwrap();
    assert!(matches!(
        validate_synthetic_opening_handshake(&deferred_req, &policy),
        Err(TransportError::IngressDisabled { .. })
    ));

    // 3. Repeated/conflicting Authorization header rejected.
    let dup_auth = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .uri(SYNTHETIC_WS_PATH)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .header(header::AUTHORIZATION, format!("Bearer {valid_tok}"))
        .header(header::AUTHORIZATION, "Bearer second-token")
        .body(())
        .unwrap();
    assert!(matches!(
        validate_synthetic_opening_handshake(&dup_auth, &policy),
        Err(TransportError::HandshakeRejected {
            status_code: 400,
            ..
        })
    ));

    // 4. Forbidden query-parameter credential carriers (including percent-encoded & `+`-padded keys) rejected.
    for bad_uri in [
        "/ws/synthetic/v1?token=abc",
        "/ws/synthetic/v1?ACCESS_TOKEN=abc",
        "/ws/synthetic/v1?foo=1&authorization=Bearer+x",
        "/ws/synthetic/v1?%74oken=encoded",
        "/ws/synthetic/v1?+token=plus_padded",
        "/ws/synthetic/v1?+access_token+=plus_padded",
    ] {
        let qreq = Request::builder()
            .method(Method::GET)
            .version(Version::HTTP_11)
            .uri(bad_uri)
            .header(header::UPGRADE, "websocket")
            .header(header::CONNECTION, "Upgrade")
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
            .header(header::AUTHORIZATION, format!("Bearer {valid_tok}"))
            .body(())
            .unwrap();
        assert_eq!(
            validate_synthetic_opening_handshake(&qreq, &policy).err(),
            Some(TransportError::ForbiddenQueryCredential)
        );
    }

    // 5. Invalid Sec-WebSocket-Key (not 16 decoded bytes) rejected.
    let bad_key = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .uri(SYNTHETIC_WS_PATH)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_KEY, "shortkey")
        .header(header::AUTHORIZATION, format!("Bearer {valid_tok}"))
        .body(())
        .unwrap();
    assert!(matches!(
        validate_synthetic_opening_handshake(&bad_key, &policy),
        Err(TransportError::HandshakeRejected {
            status_code: 400,
            ..
        })
    ));
}

struct VetoAfterAuthorizeHook;
impl ConnectionHook for VetoAfterAuthorizeHook {
    fn after_authorize(&self, _view: &AuthorizedConnectionView<'_>) -> HookDecision {
        HookDecision::Veto(HookVetoReason::PolicyDenied)
    }
}

struct VetoBeforeConnectHook;
impl ConnectionHook for VetoBeforeConnectHook {
    fn before_connect(&self, _view: &PreConnectView<'_>) -> HookDecision {
        HookDecision::Veto(HookVetoReason::RateLimited)
    }
}

#[test]
fn gw22a_pipeline_handshake_before_token_consumption_scope_and_zero_unowned_leases() {
    let fixture = load_token_fixture();
    let secret = fixture["test_only_secret"].as_str().unwrap();
    let now = fixture["clock_now"].as_f64().unwrap();
    let valid_tok = fixture["valid_tokens"][0]["token"].as_str().unwrap();
    let missing_scope_tok = fixture["missing_voice_stream_token"].as_str().unwrap();

    let cache = Arc::new(ReplayCache::with_default_capacity());
    let verifier = Arc::new(
        SyntheticTokenVerifier::new(
            secret.as_bytes().to_vec(),
            Some(Arc::clone(&cache)),
            Arc::new(FixedClock(now)),
        )
        .unwrap(),
    );
    let hooks = Arc::new(HookRegistry::new());
    let coord = InstanceDrainCoordinator::from_config(
        &CoreConfig::default(),
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::default(),
    );
    let pipeline = SyntheticPreUpgradeAuthenticator::new(
        enabled_policy(),
        Arc::clone(&verifier),
        Arc::clone(&hooks),
    )
    .unwrap();

    // 1. Malformed handshake (wrong method POST) MUST NOT consume valid single-use token!
    let mut bad_method = build_valid_ws_request(valid_tok);
    *bad_method.method_mut() = Method::POST;
    assert!(matches!(
        pipeline.authorize_pre_upgrade(
            &bad_method,
            &ConnectionId::new("conn-bad-m").unwrap(),
            &coord
        ),
        Err(TransportError::HandshakeRejected {
            status_code: 405,
            ..
        })
    ));
    assert_eq!(
        cache.len().unwrap(),
        0,
        "malformed handshake must not consume token"
    );

    // 2. Missing required `voice.stream` scope rejected with zero capacity allocated.
    let no_scope_req = build_valid_ws_request(missing_scope_tok);
    assert!(matches!(
        pipeline.authorize_pre_upgrade(
            &no_scope_req,
            &ConnectionId::new("conn-no-scope").unwrap(),
            &coord
        ),
        Err(TransportError::Core(
            CoreError::IdentityAuthorization { .. }
        ))
    ));
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 0);

    // 3. Valid token succeeds once under Option A (returns VerifiedConnectionContext + accept key
    //    with ZERO unowned capacity leases or active-call reservations). Dropping the result
    //    cannot leak any capacity lease; replaying the consumed token still fails closed!
    let req = build_valid_ws_request(valid_tok);
    let authorized = pipeline
        .authorize_pre_upgrade(&req, &ConnectionId::new("conn-ok-1").unwrap(), &coord)
        .expect("valid pre-upgrade auth");
    assert_eq!(
        authorized.verified_context.tenant_id().as_str(),
        "tenant-py-1"
    );
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 0);
    drop(authorized);
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 0);

    assert!(matches!(
        pipeline.authorize_pre_upgrade(&req, &ConnectionId::new("conn-replay").unwrap(), &coord),
        Err(TransportError::TokenReplayed)
    ));
}

#[test]
fn gw22a_pipeline_veto_hooks_before_connect_and_after_authorize() {
    let fixture = load_token_fixture();
    let secret = fixture["test_only_secret"].as_str().unwrap();
    let now = fixture["clock_now"].as_f64().unwrap();

    let cache = Arc::new(ReplayCache::with_default_capacity());
    let verifier = Arc::new(
        SyntheticTokenVerifier::new(
            secret.as_bytes().to_vec(),
            Some(Arc::clone(&cache)),
            Arc::new(FixedClock(now)),
        )
        .unwrap(),
    );
    let coord = InstanceDrainCoordinator::from_config(
        &CoreConfig::default(),
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::default(),
    );

    // Veto hooks: `before_connect` does NOT consume token; `after_authorize` allocates 0 capacity
    // and does NOT unconsume the already-verified single-use token.
    let before_hooks = Arc::new(HookRegistry::new());
    before_hooks
        .register(
            HookName::new("veto-before").unwrap(),
            Arc::new(VetoBeforeConnectHook),
        )
        .unwrap();
    let before_pipeline = SyntheticPreUpgradeAuthenticator::new(
        enabled_policy(),
        Arc::clone(&verifier),
        before_hooks,
    )
    .unwrap();
    let hook_tok = sign_test_token(
        secret.as_bytes(),
        r#"{"pvd":"prov-py-1","tnt":"tenant-py-1","cll":"call-hook-1","scp":["voice.stream"],"iat":1700000000,"exp":1700000300,"jti":"jti-hook-1"}"#,
    );
    let hook_req = build_valid_ws_request(&hook_tok);
    assert!(matches!(
        before_pipeline.authorize_pre_upgrade(
            &hook_req,
            &ConnectionId::new("conn-veto-before").unwrap(),
            &coord
        ),
        Err(TransportError::Core(CoreError::HookVetoed {
            stage: "before_connect",
            ..
        }))
    ));
    assert_eq!(cache.len().unwrap(), 0);

    let after_hooks = Arc::new(HookRegistry::new());
    after_hooks
        .register(
            HookName::new("veto-after").unwrap(),
            Arc::new(VetoAfterAuthorizeHook),
        )
        .unwrap();
    let after_pipeline =
        SyntheticPreUpgradeAuthenticator::new(enabled_policy(), Arc::clone(&verifier), after_hooks)
            .unwrap();
    // Same token still usable because before_connect did NOT consume it; now after_authorize vetoes.
    assert!(matches!(
        after_pipeline.authorize_pre_upgrade(
            &hook_req,
            &ConnectionId::new("conn-veto-after").unwrap(),
            &coord
        ),
        Err(TransportError::Core(CoreError::HookVetoed {
            stage: "after_authorize",
            ..
        }))
    ));
    // Consumed token MUST NOT be reset after `after_authorize` veto!
    assert_eq!(cache.len().unwrap(), 1);
    assert!(matches!(
        after_pipeline.authorize_pre_upgrade(
            &hook_req,
            &ConnectionId::new("conn-veto-after-replay").unwrap(),
            &coord
        ),
        Err(TransportError::TokenReplayed)
    ));
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 0);
}

#[test]
fn gw22a_r1_p1a_linearized_replay_expiry_pruning_capacity_and_clock_rollback() {
    use std::sync::Mutex;

    struct MutableClock(Mutex<f64>);
    impl kaiwen_transport::tokens::Clock for MutableClock {
        fn now_unix_seconds(&self) -> f64 {
            *self.0.lock().unwrap()
        }
    }

    let secret = b"gw22a-r1-p1a-linearization-secret-0123456";
    let clock = Arc::new(MutableClock(Mutex::new(1000.0)));
    let cache = Arc::new(ReplayCache::new(2).unwrap());
    let verifier = SyntheticTokenVerifier::new(
        secret.to_vec(),
        Some(Arc::clone(&cache)),
        Arc::clone(&clock) as Arc<dyn kaiwen_transport::tokens::Clock>,
    )
    .unwrap();

    // 1. Exact expiry boundary: now == exp (1060.0) succeeds once; replay fails.
    let tok_boundary = sign_test_token(
        secret,
        r#"{"pvd":"p1","tnt":"t1","cll":"c1","scp":["voice.stream"],"iat":1000,"exp":1060,"jti":"jti-b"}"#,
    );
    *clock.0.lock().unwrap() = 1060.0;
    assert!(verifier.verify_token(&tok_boundary, true).is_ok());
    assert!(matches!(
        verifier.verify_token(&tok_boundary, true),
        Err(TransportError::TokenReplayed)
    ));

    // 2. Explicit prune after advancing clock past exp (1061.0), followed by simulated clock
    //    rollback to 1059.0: monotonic high_water_now MUST reject re-consumption!
    *clock.0.lock().unwrap() = 1061.0;
    assert_eq!(cache.prune_expired(1061.0).unwrap(), 1);
    assert_eq!(cache.len().unwrap(), 0);
    *clock.0.lock().unwrap() = 1059.0;
    assert!(matches!(
        verifier.verify_token(&tok_boundary, true),
        Err(TransportError::AuthenticationFailed { .. })
    ));

    // 3. Direct stale-timestamp check_and_consume after capacity-triggered prune MUST fail closed.
    let tiny = ReplayCache::new(1).unwrap();
    assert!(tiny.check_and_consume("t-old", 200.0, 150.0).is_ok());
    // Capacity-triggered prune at t=205 evicts expired t-old and advances high_water_now=205.
    assert!(tiny.check_and_consume("t-new", 300.0, 205.0).is_ok());
    // Delayed caller resuming with stale t=199 for t-old MUST be rejected as expired!
    assert!(matches!(
        tiny.check_and_consume("t-old", 200.0, 199.0),
        Err(TransportError::AuthenticationFailed { .. })
    ));

    // 4. Multi-threaded Barrier interleaving: concurrent verifier vs. expiry pruner never
    //    permits double consumption regardless of which thread enters the mutex first.
    let race_clock = Arc::new(MutableClock(Mutex::new(2050.0)));
    let race_cache = Arc::new(ReplayCache::new(8).unwrap());
    let race_verifier = Arc::new(
        SyntheticTokenVerifier::new(
            secret.to_vec(),
            Some(Arc::clone(&race_cache)),
            Arc::clone(&race_clock) as Arc<dyn kaiwen_transport::tokens::Clock>,
        )
        .unwrap(),
    );
    let race_tok = sign_test_token(
        secret,
        r#"{"pvd":"p1","tnt":"t1","cll":"c-race","scp":["voice.stream"],"iat":2000,"exp":2060,"jti":"jti-race"}"#,
    );
    assert!(race_verifier.verify_token(&race_tok, true).is_ok());

    let barrier = Arc::new(std::sync::Barrier::new(2));
    let v_clone = Arc::clone(&race_verifier);
    let tok_clone = race_tok.clone();
    let b1 = Arc::clone(&barrier);
    let t_verify = std::thread::spawn(move || {
        b1.wait();
        v_clone.verify_token(&tok_clone, true)
    });
    let c_clone = Arc::clone(&race_cache);
    let b2 = Arc::clone(&barrier);
    let t_prune = std::thread::spawn(move || {
        b2.wait();
        c_clone.prune_expired(2061.0)
    });
    let verify_res = t_verify.join().unwrap();
    let _ = t_prune.join().unwrap();
    assert!(
        matches!(
            verify_res,
            Err(TransportError::TokenReplayed | TransportError::AuthenticationFailed { .. })
        ),
        "concurrent replay vs. prune must reject with TokenReplayed or expired AuthenticationFailed, got {verify_res:?}"
    );
}

struct VerifiedBoundaryAuthorizer;

impl kaiwen_core::supervisor::ExternalIsolationAuthorizer for VerifiedBoundaryAuthorizer {
    fn authorize_isolation_handoff(
        &self,
        request: &kaiwen_core::supervisor::IsolationHandoffRequest<'_>,
    ) -> Result<kaiwen_core::supervisor::ExternalIsolationDecision, CoreError> {
        Ok(kaiwen_core::supervisor::ExternalIsolationDecision::approve(
            request.boundary().clone(),
            request.connection_id().clone(),
            request.reservation_id(),
        ))
    }
}

#[test]
fn gw22a_r1_p1b_verified_termination_releases_call_while_unresolved_retains_both() {
    use kaiwen_core::supervisor::{CleanupOutcome, ExternalIsolationBoundary};

    let fixture = load_token_fixture();
    let secret = fixture["test_only_secret"].as_str().unwrap();
    let now = fixture["clock_now"].as_f64().unwrap();

    let cache = Arc::new(ReplayCache::with_default_capacity());
    let verifier = Arc::new(
        SyntheticTokenVerifier::new(
            secret.as_bytes().to_vec(),
            Some(Arc::clone(&cache)),
            Arc::new(FixedClock(now)),
        )
        .unwrap(),
    );
    let pipeline = SyntheticPreUpgradeAuthenticator::new(
        enabled_policy(),
        Arc::clone(&verifier),
        Arc::new(HookRegistry::new()),
    )
    .unwrap();
    let coord = InstanceDrainCoordinator::from_config(
        &CoreConfig::default(),
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::default(),
    );
    let active_calls = Arc::new(ActiveCallRegistry::with_default_capacity());

    // 1. Authorize -> admit -> acquire active call -> register unresolved cleanup.
    let req = build_valid_ws_request(fixture["valid_tokens"][0]["token"].as_str().unwrap());
    let auth = pipeline
        .authorize_pre_upgrade(&req, &ConnectionId::new("conn-unres-1").unwrap(), &coord)
        .unwrap();
    let sup = coord
        .admit_connection(auth.verified_context.clone(), None)
        .unwrap();
    let res = active_calls
        .acquire(
            auth.verified_context.tenant_id().clone(),
            auth.verified_context.call_id().clone(),
            auth.verified_context.connection_id().clone(),
        )
        .unwrap();
    // Cleanup fails with FailedResourceUnresolved and intentionally does NOT release active_call.
    sup.register_cleanup(|| CleanupOutcome::FailedResourceUnresolved)
        .unwrap();
    let outcome = sup
        .close(kaiwen_core::lifecycle::TerminalReason::Cancelled)
        .unwrap();
    assert_eq!(
        outcome.state(),
        kaiwen_core::lifecycle::ConnectionState::Failed
    );

    // BOTH Core capacity lease AND active-call reservation remain retained!
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 1);
    assert_eq!(active_calls.len().unwrap(), 1);
    assert_eq!(
        active_calls.acquire(
            auth.verified_context.tenant_id().clone(),
            auth.verified_context.call_id().clone(),
            ConnectionId::new("conn-hijack").unwrap(),
        ),
        Err(TransportError::ActiveCallConflict)
    );

    // Exercise actual Core ExternalIsolationAuthorizer handoff before releasing active_call.
    let boundary = ExternalIsolationBoundary::new("test-isolation-boundary-1").unwrap();
    assert!(coord
        .request_external_isolation_handoff(
            auth.verified_context.connection_id(),
            &VerifiedBoundaryAuthorizer,
            &boundary,
        )
        .unwrap());
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 0);
    assert_eq!(active_calls.release(&res), Ok(true));
    assert_eq!(active_calls.len().unwrap(), 0);
}

#[test]
fn gw22a_r1_p1b_clean_termination_releases_call_and_lease() {
    use kaiwen_core::supervisor::CleanupOutcome;

    let fixture = load_token_fixture();
    let secret = fixture["test_only_secret"].as_str().unwrap();
    let now = fixture["clock_now"].as_f64().unwrap();
    let verifier = Arc::new(
        SyntheticTokenVerifier::new(
            secret.as_bytes().to_vec(),
            Some(Arc::new(ReplayCache::with_default_capacity())),
            Arc::new(FixedClock(now)),
        )
        .unwrap(),
    );
    let pipeline = SyntheticPreUpgradeAuthenticator::new(
        enabled_policy(),
        verifier,
        Arc::new(HookRegistry::new()),
    )
    .unwrap();
    let coord = InstanceDrainCoordinator::from_config(
        &CoreConfig::default(),
        DrainPolicy::from_seconds(0.0, 2.0).unwrap(),
        LifecyclePolicy::default(),
    );
    let active_calls = Arc::new(ActiveCallRegistry::with_default_capacity());
    let clean_tok = sign_test_token(
        secret.as_bytes(),
        r#"{"pvd":"prov-py-1","tnt":"tenant-py-1","cll":"call-clean-1","scp":["voice.stream"],"iat":1700000000,"exp":1700000300,"jti":"jti-clean-1"}"#,
    );
    let clean_auth = pipeline
        .authorize_pre_upgrade(
            &build_valid_ws_request(&clean_tok),
            &ConnectionId::new("conn-clean-1").unwrap(),
            &coord,
        )
        .unwrap();
    let clean_sup = coord
        .admit_connection(clean_auth.verified_context.clone(), None)
        .unwrap();
    let clean_call_handle = active_calls
        .acquire(
            clean_auth.verified_context.tenant_id().clone(),
            clean_auth.verified_context.call_id().clone(),
            clean_auth.verified_context.connection_id().clone(),
        )
        .unwrap();
    let calls_for_cleanup = Arc::clone(&active_calls);
    clean_sup
        .register_cleanup(move || {
            let _ = calls_for_cleanup.release(&clean_call_handle);
            CleanupOutcome::ConfirmedClean
        })
        .unwrap();
    assert_eq!(
        clean_sup
            .close(kaiwen_core::lifecycle::TerminalReason::Normal)
            .unwrap()
            .state(),
        kaiwen_core::lifecycle::ConnectionState::Closed
    );
    assert_eq!(coord.admission_snapshot().unwrap().active_connections, 0);
    assert_eq!(active_calls.len().unwrap(), 0);
}

#[test]
fn gw22a_r1_p2_foreign_registry_reservation_cannot_release_another_registry() {
    let registry_a = ActiveCallRegistry::new(10).unwrap();
    let registry_b = ActiveCallRegistry::new(10).unwrap();

    let tenant = TenantId::new("tenant-iso").unwrap();
    let call = CallId::new("call-iso").unwrap();
    let conn = ConnectionId::new("conn-iso").unwrap();

    let handle_a = registry_a
        .acquire(tenant.clone(), call.clone(), conn.clone())
        .unwrap();
    let handle_b = registry_b.acquire(tenant, call, conn).unwrap();
    assert_eq!(handle_a.generation(), handle_b.generation());

    // Foreign handle from registry_a MUST NOT release registry_b's reservation!
    assert_eq!(registry_b.release(&handle_a), Ok(false));
    assert_eq!(registry_b.len().unwrap(), 1);

    // Valid same-registry release succeeds once; repeated release returns false.
    assert_eq!(registry_a.release(&handle_a), Ok(true));
    assert_eq!(registry_a.release(&handle_a), Ok(false));
    assert_eq!(registry_b.release(&handle_b), Ok(true));
    assert_eq!(registry_b.release(&handle_b), Ok(false));
}

//! Integration qualification tests for `kaiwen-gateway-rs` (`GW2-REQ-05` / `WP-09`–`WP-14`).

#![forbid(unsafe_code)]

use std::collections::HashMap;

use kaiwen_server::cli::{
    parse_args, run_cli_with_io, Command, ENV_INGRESS_MODE, ENV_INSTANCE_NAME,
    ENV_MAX_CONCURRENT_CONNECTIONS, ENV_MAX_CONNECTIONS_PER_TENANT, ENV_SYNTHETIC_KEY,
};

fn run_with_env(args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let owned_args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let map: HashMap<String, String> = env
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli_with_io(&owned_args, |k| map.get(k).cloned(), &mut out, &mut err);
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

#[test]
fn version_and_help_exit_zero() {
    let (code_v, out_v, err_v) = run_with_env(&["--version"], &[]);
    assert_eq!(code_v, 0);
    assert!(out_v.contains("kaiwen-gateway-rs"));
    assert_eq!(err_v, "");

    let (code_h, out_h, err_h) = run_with_env(&["--help"], &[]);
    assert_eq!(code_h, 0);
    assert!(out_h.contains("check-config"));
    assert!(out_h.contains("serve"));
    assert!(out_h.contains("demo"));
    assert!(out_h.contains("doctor"));
    assert_eq!(err_h, "");
}

#[test]
fn no_args_defaults_to_serve_command() {
    let cmd = parse_args(&[]).expect("empty args must parse as serve");
    assert!(matches!(cmd, Command::Serve(_)));
}

#[test]
fn check_config_precedence_and_validation() {
    // Defaults
    let (code, out, err) = run_with_env(&["check-config"], &[]);
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Configuration valid:"));
    assert!(out.contains("instance_name: default"));
    assert!(out.contains("max_concurrent_connections: 25"));
    assert!(out.contains("max_connections_per_tenant: 10"));
    assert!(out.contains("ingress_mode: disabled"));

    // Env overrides defaults, CLI overrides env
    let (code2, out2, err2) = run_with_env(
        &[
            "check-config",
            "--instance-name",
            "cli-node",
            "--max-connections-per-tenant",
            "8",
        ],
        &[
            (ENV_INSTANCE_NAME, "env-node"),
            (ENV_MAX_CONCURRENT_CONNECTIONS, "32"),
            (ENV_MAX_CONNECTIONS_PER_TENANT, "4"),
            (ENV_INGRESS_MODE, "synthetic"),
        ],
    );
    assert_eq!(code2, 0, "stderr: {err2}");
    assert!(out2.contains("instance_name: cli-node"));
    assert!(out2.contains("max_concurrent_connections: 32"));
    assert!(out2.contains("max_connections_per_tenant: 8"));
    assert!(out2.contains("ingress_mode: synthetic"));

    // Invalid config (per-tenant > global) fails closed with exit 1
    let (code3, _, err3) = run_with_env(
        &[
            "check-config",
            "--max-concurrent-connections",
            "5",
            "--max-connections-per-tenant",
            "10",
        ],
        &[],
    );
    assert_eq!(code3, 1);
    assert!(err3.contains("Configuration error:"));
}

#[test]
fn serve_rejects_non_loopback_and_missing_or_short_synthetic_key() {
    let (code_wild, _, err_wild) =
        run_with_env(&["serve", "--host", "0.0.0.0", "--port", "8080"], &[]);
    assert_eq!(code_wild, 1);
    assert!(err_wild.contains("Bind validation error:"));

    let (code_pub, _, _) = run_with_env(&["serve", "--host", "8.8.8.8", "--port", "8080"], &[]);
    assert_eq!(code_pub, 1);

    let (code_port, _, _) = run_with_env(&["serve", "--port", "0"], &[]);
    assert_eq!(code_port, 1);

    let (code_wt0, _, _) = run_with_env(&["serve", "--worker-threads", "0"], &[]);
    assert_eq!(code_wt0, 1);

    let (code_wt99, _, _) = run_with_env(&["serve", "--worker-threads", "99"], &[]);
    assert_eq!(code_wt99, 1);

    // Missing key for synthetic ingress fails closed
    let (code_nokey, _, err_nokey) = run_with_env(&["serve", "--ingress-mode", "synthetic"], &[]);
    assert_eq!(code_nokey, 1);
    assert!(err_nokey.contains(ENV_SYNTHETIC_KEY));

    // Short key fails closed and never echoes the secret value
    let secret = "too-short-key";
    let (code_short, out_short, err_short) = run_with_env(
        &["serve", "--ingress-mode", "synthetic"],
        &[(ENV_SYNTHETIC_KEY, secret)],
    );
    assert_eq!(code_short, 1);
    assert!(!out_short.contains(secret));
    assert!(!err_short.contains(secret));
}

#[test]
fn doctor_reports_read_only_diagnostics_without_leaking_secrets() {
    let secret = "super-secret-synthetic-signing-key-value-999";
    let (code, out, err) = run_with_env(&["doctor", "--json"], &[(ENV_SYNTHETIC_KEY, secret)]);
    assert_eq!(code, 0, "stderr: {err}");
    assert!(!out.contains(secret));
    assert!(!err.contains(secret));
    let v: serde_json::Value = serde_json::from_str(out.trim()).expect("valid doctor json");
    assert_eq!(v["status"], "ok");
    assert_eq!(v["unsafe_code_forbidden"], true);
    assert_eq!(v["config_valid"], true);
    assert_eq!(v["loopback_bind_ok"], true);
    assert_eq!(v["synthetic_key_configured"], true);
}

#[test]
fn unknown_subcommand_exits_two() {
    let (code, _, err) = run_with_env(&["nonexistent-cmd"], &[]);
    assert_eq!(code, 2);
    assert!(err.contains("unknown subcommand"));
}

#[test]
fn demo_runs_live_loopback_e2e_and_passes_cleanly() {
    let (code, out, err) = run_with_env(&["demo", "--port", "0", "--timeout", "10.0"], &[]);
    assert_eq!(code, 0, "stdout:\n{out}\nstderr:\n{err}");
    assert!(out.contains("[1/7] GET /health -> 200 OK"));
    assert!(out.contains("[2/7] GET /ready -> 200 OK"));
    assert!(out.contains("[3/7] WS /ws/synthetic/v1 -> session.ready"));
    assert!(out.contains("[4/7] session.ping -> session.pong"));
    assert!(out.contains("[5/7] call.start -> call.started"));
    assert!(out.contains("[6/7] call.end -> call.ended"));
    assert!(out.contains("[7/7] Graceful shutdown -> Clean"));
    assert!(out.contains("Result: PASS"));
}

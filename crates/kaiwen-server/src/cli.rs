//! Command-line parser and command handlers for `kaiwen-gateway-rs` (`GW2-REQ-05`).
//!
//! Preserves exact subcommand, flag, environment-variable precedence, loopback-only bind,
//! and exit-code parity with Python `kaiwen_gateway.server.cli` (`v0.1.0b2`), plus a
//! read-only `doctor` diagnostic subcommand.

use std::env;
use std::io::Write;
use std::net::TcpListener as StdTcpListener;
use std::sync::Arc;
use std::time::Duration;

use kaiwen_core::config::{CoreConfig, EventsIngressMode, IngressMode};
use kaiwen_core::draining::{DrainPolicy, InstanceDrainCoordinator};
use kaiwen_core::hooks::HookRegistry;
use kaiwen_core::lifecycle::LifecyclePolicy;
use kaiwen_transport::active_calls::ActiveCallRegistry;
use kaiwen_transport::auth::SyntheticPreUpgradeAuthenticator;
use kaiwen_transport::bind::LoopbackBindTarget;
use kaiwen_transport::handshake::HandshakePolicy;
use kaiwen_transport::http::GatewayHttpState;
use kaiwen_transport::replay::ReplayCache;
use kaiwen_transport::server::{LoopbackHttpServer, ShutdownHandle, ShutdownOutcome};
use kaiwen_transport::tokens::{SyntheticTokenVerifier, SystemClock, MIN_SECRET_KEY_BYTES};
use kaiwen_transport::ws::{SyntheticWebSocketIngress, WebSocketSessionLimits};
use zeroize::Zeroizing;

use crate::demo::{run_demo, DemoOptions};

/// Crate version printed by `--version`.
pub const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Program name printed in help/version output.
pub const CLI_PROG: &str = "kaiwen-gateway-rs";

/// Environment variable names matching Python `kaiwen_gateway.server.cli`.
pub const ENV_INSTANCE_NAME: &str = "KAIWEN_GATEWAY_INSTANCE_NAME";
/// Max concurrent connections environment variable.
pub const ENV_MAX_CONCURRENT_CONNECTIONS: &str = "KAIWEN_GATEWAY_MAX_CONCURRENT_CONNECTIONS";
/// Max connections per tenant environment variable.
pub const ENV_MAX_CONNECTIONS_PER_TENANT: &str = "KAIWEN_GATEWAY_MAX_CONNECTIONS_PER_TENANT";
/// Ingress mode environment variable (`disabled` or `synthetic`).
pub const ENV_INGRESS_MODE: &str = "KAIWEN_GATEWAY_INGRESS_MODE";
/// Synthetic HMAC-SHA256 signing key environment variable (never logged/echoed).
pub const ENV_SYNTHETIC_KEY: &str = "KAIWEN_GATEWAY_SYNTHETIC_KEY";
/// Optional Tokio worker thread count override (`1..=64`).
pub const ENV_WORKER_THREADS: &str = "KAIWEN_GATEWAY_WORKER_THREADS";

const VALID_LOG_LEVELS: &[&str] = &["critical", "error", "warning", "info", "debug", "trace"];
const MIN_WS_MAX_SIZE: usize = 1024;
const MAX_WS_MAX_SIZE: usize = 1_048_576;
const MAX_WORKER_THREADS: usize = 64;

/// Parsed CLI command.
#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    /// Print program version and exit `0`.
    Version,
    /// Print usage text and exit `0`.
    Help,
    /// Validate `CoreConfig` without starting any network listener.
    CheckConfig(CheckConfigOptions),
    /// Start the experimental loopback-only HTTP + optional synthetic WebSocket server.
    Serve(ServeOptions),
    /// Run a self-contained ephemeral loopback end-to-end synthetic demo.
    Demo(DemoOptions),
    /// Run read-only local diagnostics without echoing secrets.
    Doctor {
        /// Emit structured JSON output.
        json: bool,
    },
}

/// Options for `check-config`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CheckConfigOptions {
    /// Optional `--instance-name` override.
    pub instance_name: Option<String>,
    /// Optional `--max-concurrent-connections` override.
    pub max_concurrent_connections: Option<String>,
    /// Optional `--max-connections-per-tenant` override.
    pub max_connections_per_tenant: Option<String>,
    /// Optional `--ingress-mode` override.
    pub ingress_mode: Option<String>,
}

/// Options for `serve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeOptions {
    /// Loopback host (default `127.0.0.1`).
    pub host: String,
    /// Loopback TCP port (`1..=65535`, default `8000`).
    pub port: u16,
    /// Core config overrides.
    pub config: CheckConfigOptions,
    /// Log level label (default `"info"`).
    pub log_level: String,
    /// Maximum WebSocket frame/message payload bytes (`1024..=1_048_576`, default `65536`).
    pub ws_max_size: usize,
    /// Optional explicit Tokio worker thread count (`1..=64`; `None` preserves Tokio default).
    pub worker_threads: Option<usize>,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_owned(),
            port: 8000,
            config: CheckConfigOptions::default(),
            log_level: "info".to_owned(),
            ws_max_size: 65_536,
            worker_threads: None,
        }
    }
}

/// CLI parse error with exit code (`1` for value/policy error, `2` for syntax error).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliParseError {
    /// Sanitized human-readable message.
    pub message: String,
    /// Process exit code (`1` or `2`).
    pub exit_code: i32,
}

impl CliParseError {
    fn usage(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            exit_code: 2,
        }
    }

    fn value(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            exit_code: 1,
        }
    }
}

/// Parse command-line arguments (excluding argv[0]).
///
/// # Errors
/// Returns [`CliParseError`] for unknown flags, missing flag values, or out-of-range values.
pub fn parse_args(args: &[String]) -> Result<Command, CliParseError> {
    if args.is_empty() {
        return Ok(Command::Serve(ServeOptions::default()));
    }

    match args[0].as_str() {
        "-v" | "--version" => {
            if args.len() > 1 {
                return Err(CliParseError::usage(
                    "unexpected extra arguments after --version",
                ));
            }
            Ok(Command::Version)
        }
        "-h" | "--help" => Ok(Command::Help),
        "check-config" => parse_check_config(&args[1..]).map(Command::CheckConfig),
        "serve" => parse_serve(&args[1..]).map(Command::Serve),
        "demo" => parse_demo(&args[1..]).map(Command::Demo),
        "doctor" => parse_doctor(&args[1..]),
        other if other.starts_with('-') => {
            // Backward compatibility: allow `kaiwen-gateway-rs --port 8001` as implicit `serve`.
            parse_serve(args).map(Command::Serve)
        }
        other => Err(CliParseError::usage(format!(
            "unknown subcommand '{other}'. Expected one of: check-config, serve, demo, doctor"
        ))),
    }
}

fn take_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, CliParseError> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| CliParseError::usage(format!("flag '{flag}' requires a value")))
}

fn parse_check_config(args: &[String]) -> Result<CheckConfigOptions, CliParseError> {
    let mut opts = CheckConfigOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--instance-name" => {
                opts.instance_name = Some(take_value(args, &mut i, "--instance-name")?);
            }
            "--max-concurrent-connections" => {
                opts.max_concurrent_connections =
                    Some(take_value(args, &mut i, "--max-concurrent-connections")?);
            }
            "--max-connections-per-tenant" => {
                opts.max_connections_per_tenant =
                    Some(take_value(args, &mut i, "--max-connections-per-tenant")?);
            }
            "--ingress-mode" => {
                opts.ingress_mode = Some(take_value(args, &mut i, "--ingress-mode")?);
            }
            "-h" | "--help" => {
                return Err(CliParseError {
                    message: usage_text().to_owned(),
                    exit_code: 0,
                });
            }
            other => {
                return Err(CliParseError::usage(format!(
                    "unknown argument for check-config: '{other}'"
                )));
            }
        }
        i += 1;
    }
    Ok(opts)
}

fn parse_serve(args: &[String]) -> Result<ServeOptions, CliParseError> {
    let mut opts = ServeOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => opts.host = take_value(args, &mut i, "--host")?,
            "--port" => {
                let raw = take_value(args, &mut i, "--port")?;
                let parsed: i64 = raw.parse().map_err(|_| {
                    CliParseError::value(format!("invalid --port value '{raw}': must be 1..=65535"))
                })?;
                if !(1..=65535).contains(&parsed) {
                    return Err(CliParseError::value(
                        "invalid --port: must be within 1..=65535",
                    ));
                }
                opts.port = u16::try_from(parsed).map_err(|_| {
                    CliParseError::value("invalid --port: must be within 1..=65535")
                })?;
            }
            "--instance-name" => {
                opts.config.instance_name = Some(take_value(args, &mut i, "--instance-name")?);
            }
            "--max-concurrent-connections" => {
                opts.config.max_concurrent_connections =
                    Some(take_value(args, &mut i, "--max-concurrent-connections")?);
            }
            "--max-connections-per-tenant" => {
                opts.config.max_connections_per_tenant =
                    Some(take_value(args, &mut i, "--max-connections-per-tenant")?);
            }
            "--ingress-mode" => {
                opts.config.ingress_mode = Some(take_value(args, &mut i, "--ingress-mode")?);
            }
            "--log-level" => {
                let level = take_value(args, &mut i, "--log-level")?.to_ascii_lowercase();
                if !VALID_LOG_LEVELS.contains(&level.as_str()) {
                    return Err(CliParseError::value(format!(
                        "invalid --log-level '{level}': expected one of critical, error, warning, info, debug, trace"
                    )));
                }
                opts.log_level = level;
            }
            "--ws-max-size" => {
                let raw = take_value(args, &mut i, "--ws-max-size")?;
                let parsed: usize = raw.parse().map_err(|_| {
                    CliParseError::value(format!(
                        "invalid --ws-max-size '{raw}': must be within {MIN_WS_MAX_SIZE}..={MAX_WS_MAX_SIZE}"
                    ))
                })?;
                if !(MIN_WS_MAX_SIZE..=MAX_WS_MAX_SIZE).contains(&parsed) {
                    return Err(CliParseError::value(format!(
                        "invalid --ws-max-size: must be within {MIN_WS_MAX_SIZE}..={MAX_WS_MAX_SIZE}"
                    )));
                }
                opts.ws_max_size = parsed;
            }
            "--worker-threads" => {
                let raw = take_value(args, &mut i, "--worker-threads")?;
                let parsed: usize = raw.parse().map_err(|_| {
                    CliParseError::value(format!(
                        "invalid --worker-threads '{raw}': must be within 1..={MAX_WORKER_THREADS}"
                    ))
                })?;
                if !(1..=MAX_WORKER_THREADS).contains(&parsed) {
                    return Err(CliParseError::value(format!(
                        "invalid --worker-threads: must be within 1..={MAX_WORKER_THREADS}"
                    )));
                }
                opts.worker_threads = Some(parsed);
            }
            "-h" | "--help" => {
                return Err(CliParseError {
                    message: usage_text().to_owned(),
                    exit_code: 0,
                });
            }
            other => {
                return Err(CliParseError::usage(format!(
                    "unknown argument for serve: '{other}'"
                )));
            }
        }
        i += 1;
    }
    Ok(opts)
}

fn parse_demo(args: &[String]) -> Result<DemoOptions, CliParseError> {
    let mut opts = DemoOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                let raw = take_value(args, &mut i, "--port")?;
                let parsed: u16 = raw.parse().map_err(|_| {
                    CliParseError::value(format!("invalid --port value '{raw}': must be 0..=65535"))
                })?;
                opts.port = parsed;
            }
            "--timeout" => {
                let raw = take_value(args, &mut i, "--timeout")?;
                let parsed: f64 = raw.parse().map_err(|_| {
                    CliParseError::value(format!(
                        "invalid --timeout value '{raw}': must be finite > 0.0 and <= 3600.0"
                    ))
                })?;
                if !parsed.is_finite() || parsed <= 0.0 || parsed > 3600.0 {
                    return Err(CliParseError::value(
                        "invalid --timeout: must be finite > 0.0 and <= 3600.0",
                    ));
                }
                opts.timeout_seconds = parsed;
            }
            "--log-level" => {
                let level = take_value(args, &mut i, "--log-level")?.to_ascii_lowercase();
                if !VALID_LOG_LEVELS.contains(&level.as_str()) {
                    return Err(CliParseError::value(format!(
                        "invalid --log-level '{level}': expected one of critical, error, warning, info, debug, trace"
                    )));
                }
                opts.log_level = level;
            }
            "-h" | "--help" => {
                return Err(CliParseError {
                    message: usage_text().to_owned(),
                    exit_code: 0,
                });
            }
            other => {
                return Err(CliParseError::usage(format!(
                    "unknown argument for demo: '{other}'"
                )));
            }
        }
        i += 1;
    }
    Ok(opts)
}

fn parse_doctor(args: &[String]) -> Result<Command, CliParseError> {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            "-h" | "--help" => {
                return Err(CliParseError {
                    message: usage_text().to_owned(),
                    exit_code: 0,
                });
            }
            other => {
                return Err(CliParseError::usage(format!(
                    "unknown argument for doctor: '{other}'"
                )));
            }
        }
    }
    Ok(Command::Doctor { json })
}

/// Resolve [`CoreConfig`] using precedence: CLI flag > `KAIWEN_GATEWAY_*` env > Core defaults.
///
/// # Errors
/// Returns a sanitized error string if any field fails validation.
pub fn resolve_core_config<F>(
    opts: &CheckConfigOptions,
    env_lookup: F,
) -> Result<CoreConfig, String>
where
    F: Fn(&str) -> Option<String>,
{
    let instance_name = opts
        .instance_name
        .clone()
        .or_else(|| env_lookup(ENV_INSTANCE_NAME))
        .unwrap_or_else(|| "default".to_owned());

    let max_concurrent_raw = opts
        .max_concurrent_connections
        .clone()
        .or_else(|| env_lookup(ENV_MAX_CONCURRENT_CONNECTIONS));
    let max_concurrent = match max_concurrent_raw {
        Some(raw) => raw
            .trim()
            .parse::<u32>()
            .map_err(|_| "max_concurrent_connections must be a positive integer".to_owned())?,
        None => 25,
    };

    let max_per_tenant_raw = opts
        .max_connections_per_tenant
        .clone()
        .or_else(|| env_lookup(ENV_MAX_CONNECTIONS_PER_TENANT));
    let max_per_tenant = match max_per_tenant_raw {
        Some(raw) => raw
            .trim()
            .parse::<u32>()
            .map_err(|_| "max_connections_per_tenant must be a positive integer".to_owned())?,
        None => 10,
    };

    let ingress_raw = opts
        .ingress_mode
        .clone()
        .or_else(|| env_lookup(ENV_INGRESS_MODE))
        .unwrap_or_else(|| "disabled".to_owned());
    let ingress_mode = match ingress_raw.trim() {
        "disabled" => IngressMode::Disabled,
        "synthetic" => IngressMode::Synthetic,
        _ => {
            return Err("ingress_mode must be 'disabled' or 'synthetic'".to_owned());
        }
    };

    CoreConfig::new(
        instance_name,
        max_concurrent,
        max_per_tenant,
        ingress_mode,
        EventsIngressMode::Disabled,
    )
    .map_err(|e| e.to_string())
}

/// Usage string for `--help`.
#[must_use]
pub const fn usage_text() -> &'static str {
    "Usage: kaiwen-gateway-rs [COMMAND] [OPTIONS]\n\
     \n\
     Experimental standalone loopback-only Rust CLI for Kaiwen Gateway (GW2-REQ-05).\n\
     Python kaiwen-gateway==0.1.0b2 remains the authoritative default runtime.\n\
     \n\
     Commands:\n\
       check-config   Validate CoreConfig from CLI flags / KAIWEN_GATEWAY_* env vars\n\
       serve          Start loopback-only HTTP + optional synthetic WebSocket server (default)\n\
       demo           Run self-contained ephemeral loopback E2E synthetic lifecycle demo\n\
       doctor         Run read-only local configuration and loopback diagnostics\n\
     \n\
     Global Options:\n\
       -v, --version  Print version and exit 0\n\
       -h, --help     Print this help message and exit 0"
}

/// Execute the CLI end-to-end and return its deterministic exit code.
#[must_use]
pub fn run_cli(args: &[String]) -> i32 {
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    run_cli_with_io(args, |k| env::var(k).ok(), &mut stdout, &mut stderr)
}

/// Testable CLI entry point with injectable environment lookup and I/O writers.
pub fn run_cli_with_io<F, W1, W2>(
    args: &[String],
    env_lookup: F,
    stdout: &mut W1,
    stderr: &mut W2,
) -> i32
where
    F: Fn(&str) -> Option<String>,
    W1: Write,
    W2: Write,
{
    let cmd = match parse_args(args) {
        Ok(c) => c,
        Err(err) => {
            if err.exit_code == 0 {
                let _ = writeln!(stdout, "{}", err.message);
            } else {
                let _ = writeln!(stderr, "Error: {}", err.message);
            }
            return err.exit_code;
        }
    };

    match cmd {
        Command::Version => {
            let _ = writeln!(stdout, "{CLI_PROG} {CLI_VERSION}");
            0
        }
        Command::Help => {
            let _ = writeln!(stdout, "{}", usage_text());
            0
        }
        Command::CheckConfig(opts) => match resolve_core_config(&opts, env_lookup) {
            Ok(cfg) => {
                let _ = writeln!(stdout, "Configuration valid:");
                let _ = writeln!(stdout, "  instance_name: {}", cfg.instance_name());
                let _ = writeln!(
                    stdout,
                    "  max_concurrent_connections: {}",
                    cfg.max_concurrent_connections()
                );
                let _ = writeln!(
                    stdout,
                    "  max_connections_per_tenant: {}",
                    cfg.max_connections_per_tenant()
                );
                let _ = writeln!(stdout, "  ingress_mode: {}", cfg.ingress_mode().as_str());
                0
            }
            Err(err) => {
                let _ = writeln!(stderr, "Configuration error: {err}");
                1
            }
        },
        Command::Doctor { json } => run_doctor(json, env_lookup, stdout, stderr),
        Command::Demo(opts) => run_demo(&opts, stdout, stderr),
        Command::Serve(opts) => run_serve(&opts, env_lookup, stdout, stderr),
    }
}

fn run_doctor<F, W1, W2>(json: bool, env_lookup: F, stdout: &mut W1, stderr: &mut W2) -> i32
where
    F: Fn(&str) -> Option<String>,
    W1: Write,
    W2: Write,
{
    let cfg_res = resolve_core_config(&CheckConfigOptions::default(), &env_lookup);
    let loopback_ok = StdTcpListener::bind("127.0.0.1:0").is_ok();
    let synthetic_key_configured = env_lookup(ENV_SYNTHETIC_KEY)
        .map(Zeroizing::new)
        .is_some_and(|k| k.len() >= MIN_SECRET_KEY_BYTES);

    let ok = cfg_res.is_ok() && loopback_ok;
    if json {
        let payload = serde_json::json!({
            "program": CLI_PROG,
            "version": CLI_VERSION,
            "experimental": true,
            "unsafe_code_forbidden": true,
            "config_valid": cfg_res.is_ok(),
            "loopback_bind_ok": loopback_ok,
            "synthetic_key_configured": synthetic_key_configured,
            "tls_1_3_available": false,
            "pq_hybrid_kex_available": false,
            "status": if ok { "ok" } else { "error" },
        });
        let _ = writeln!(stdout, "{payload}");
    } else {
        let _ = writeln!(stdout, "{CLI_PROG} doctor ({CLI_VERSION}):");
        let _ = writeln!(
            stdout,
            "  config_valid: {}",
            if cfg_res.is_ok() { "ok" } else { "error" }
        );
        let _ = writeln!(
            stdout,
            "  loopback_bind_127_0_0_1: {}",
            if loopback_ok { "ok" } else { "error" }
        );
        let _ = writeln!(
            stdout,
            "  synthetic_key_configured: {synthetic_key_configured}"
        );
        let _ = writeln!(stdout, "  tls_1_3_available: false");
        let _ = writeln!(stdout, "  pq_hybrid_kex_available: false");
        if let Err(err) = &cfg_res {
            let _ = writeln!(stderr, "Configuration error: {err}");
        }
    }

    i32::from(!ok)
}

#[allow(clippy::too_many_lines)]
fn run_serve<F, W1, W2>(opts: &ServeOptions, env_lookup: F, stdout: &mut W1, stderr: &mut W2) -> i32
where
    F: Fn(&str) -> Option<String>,
    W1: Write,
    W2: Write,
{
    let target = match LoopbackBindTarget::parse(&opts.host, opts.port) {
        Ok(t) => t,
        Err(err) => {
            let _ = writeln!(stderr, "Bind validation error: {err}");
            return 1;
        }
    };

    let cfg = match resolve_core_config(&opts.config, &env_lookup) {
        Ok(c) => c,
        Err(err) => {
            let _ = writeln!(stderr, "Configuration error: {err}");
            return 1;
        }
    };

    let synthetic_secret: Option<Zeroizing<Vec<u8>>> = match cfg.ingress_mode() {
        IngressMode::Disabled => None,
        IngressMode::Synthetic => {
            let raw = env_lookup(ENV_SYNTHETIC_KEY).map(Zeroizing::new);
            match raw {
                Some(key) if key.len() >= MIN_SECRET_KEY_BYTES => {
                    Some(Zeroizing::new(key.as_bytes().to_vec()))
                }
                _ => {
                    let _ = writeln!(
                        stderr,
                        "Configuration error: {ENV_SYNTHETIC_KEY} must be set and at least {MIN_SECRET_KEY_BYTES} bytes when ingress_mode='synthetic'"
                    );
                    return 1;
                }
            }
        }
    };

    let effective_workers = match opts.worker_threads {
        Some(n) => Some(n),
        None => match env_lookup(ENV_WORKER_THREADS) {
            Some(raw) => match raw.trim().parse::<usize>() {
                Ok(n) if (1..=MAX_WORKER_THREADS).contains(&n) => Some(n),
                _ => {
                    let _ = writeln!(
                        stderr,
                        "Configuration error: {ENV_WORKER_THREADS} must be within 1..={MAX_WORKER_THREADS}"
                    );
                    return 1;
                }
            },
            None => None,
        },
    };

    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.enable_all();
    if let Some(n) = effective_workers {
        rt_builder.worker_threads(n);
    }
    let rt = match rt_builder.build() {
        Ok(r) => r,
        Err(err) => {
            let _ = writeln!(stderr, "Runtime initialization error: {err}");
            return 1;
        }
    };

    rt.block_on(async move {
        let coordinator = Arc::new(InstanceDrainCoordinator::from_config(
            &cfg,
            DrainPolicy::default(),
            LifecyclePolicy::default(),
        ));

        let state = if let Some(secret) = synthetic_secret {
            let replay = Arc::new(ReplayCache::with_default_capacity());
            let verifier = match SyntheticTokenVerifier::new(
                secret.as_slice(),
                Some(replay),
                Arc::new(SystemClock),
            ) {
                Ok(v) => Arc::new(v),
                Err(err) => {
                    let _ = writeln!(stderr, "Verifier initialization error: {err}");
                    return 1;
                }
            };
            let policy = HandshakePolicy {
                synthetic_ingress_enabled: true,
                ..HandshakePolicy::default()
            };
            let hooks = Arc::new(HookRegistry::new());
            let auth = match SyntheticPreUpgradeAuthenticator::new(
                policy,
                verifier,
                Arc::clone(&hooks),
            ) {
                Ok(a) => Arc::new(a),
                Err(err) => {
                    let _ = writeln!(stderr, "Authenticator initialization error: {err}");
                    return 1;
                }
            };
            let active_calls = Arc::new(ActiveCallRegistry::with_default_capacity());
            let ws_limits = WebSocketSessionLimits {
                max_frame_size: opts.ws_max_size,
                max_message_size: opts.ws_max_size,
                ..WebSocketSessionLimits::default()
            };
            let ingress = match SyntheticWebSocketIngress::new(
                policy,
                auth,
                active_calls,
                hooks,
                ws_limits,
            ) {
                Ok(i) => Arc::new(i),
                Err(err) => {
                    let _ = writeln!(stderr, "Ingress initialization error: {err}");
                    return 1;
                }
            };
            Arc::new(GatewayHttpState::with_synthetic_ws_ingress(
                cfg,
                coordinator,
                ingress,
            ))
        } else {
            Arc::new(GatewayHttpState::new(cfg, coordinator))
        };

        let server = match LoopbackHttpServer::bind(target, Arc::clone(&state)).await {
            Ok(s) => s,
            Err(err) => {
                let _ = writeln!(stderr, "Bind error: {err}");
                return 1;
            }
        };
        let bound_addr = server.local_addr();
        let _ = writeln!(
            stdout,
            "{CLI_PROG} listening on http://{bound_addr} (ingress_mode={}, log_level={})",
            state.config().ingress_mode().as_str(),
            opts.log_level
        );
        let _ = stdout.flush();

        let shutdown = ShutdownHandle::new();
        let sig_shutdown = shutdown.clone();
        let sig_task = tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            sig_shutdown.trigger();
        });

        let res = server.serve_until_shutdown(shutdown).await;
        sig_task.abort();

        match res {
            Ok(outcome) => {
                let code = outcome.exit_code();
                match &outcome {
                    ShutdownOutcome::Clean { .. } => {
                        let _ = writeln!(stdout, "{CLI_PROG} stopped cleanly (exit=0)");
                    }
                    ShutdownOutcome::Unresolved { report, .. } => {
                        let _ = writeln!(
                            stderr,
                            "{CLI_PROG} stopped with unresolved resources (unresolved={}, active_leases={})",
                            report.unresolved_connections, report.active_leases_remaining
                        );
                    }
                    ShutdownOutcome::DrainFailed { reason } => {
                        let _ = writeln!(stderr, "{CLI_PROG} drain failed: {reason}");
                    }
                }
                code
            }
            Err(err) => {
                let _ = writeln!(stderr, "Server error: {err}");
                1
            }
        }
    })
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    let _ = Duration::ZERO;
}

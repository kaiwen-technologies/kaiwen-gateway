//! Standalone experimental Rust CLI entry point (`kaiwen-gateway-rs`).

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = kaiwen_server::cli::run_cli(&args);
    ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1))
}

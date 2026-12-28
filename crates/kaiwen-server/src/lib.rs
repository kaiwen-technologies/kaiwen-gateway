//! Experimental standalone loopback-only Rust CLI for Kaiwen Gateway (`GW2-REQ-05`).
//!
//! Enforces `#![forbid(unsafe_code)]`, loopback-only binding, zero secret echoing,
//! deterministic exit codes, and truthful `kaiwen-core` drain outcomes.
//!
//! **Experimental Boundary:** Python `kaiwen-gateway==0.1.0b2` remains the authoritative
//! default runtime.

#![forbid(unsafe_code)]

pub mod cli;
pub mod demo;

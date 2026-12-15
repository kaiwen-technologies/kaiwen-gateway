//! Experimental `GW2.1` loopback-only Rust HTTP transport and process shutdown harness.
//!
//! Enforces `#![forbid(unsafe_code)]`, strict `kaiwen-transport -> kaiwen-core` acyclic
//! dependency direction, loopback-only listener binding, and fail-closed `/ready` semantics
//! (`503 ingress_disabled` until an authorized ingress is implemented in `GW2.2`+).
//!
//! **Experimental Boundary:** This crate is a `GW2.1` pilot spike; Python
//! `kaiwen-gateway==0.1.0b2` remains the authoritative default runtime.

#![forbid(unsafe_code)]

pub mod bind;
pub mod error;
pub mod http;
pub mod server;

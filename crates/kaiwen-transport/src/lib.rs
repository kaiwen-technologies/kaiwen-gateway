//! Experimental `GW2.1` / `GW2.2-A` loopback-only Rust HTTP transport, process shutdown
//! harness, and WebSocket authentication/handshake security foundation.
//!
//! Enforces `#![forbid(unsafe_code)]`, strict `kaiwen-transport -> kaiwen-core` acyclic
//! dependency direction, loopback-only listener binding, and fail-closed `/ready` (`503
//! ingress_disabled`) and WebSocket upgrade (`403`) semantics until `GW2.2-B`+ is authorized.
//!
//! **Experimental Boundary:** Python `kaiwen-gateway==0.1.0b2` remains the authoritative
//! default runtime.

#![forbid(unsafe_code)]

pub mod active_calls;
pub mod auth;
pub mod bind;
pub mod error;
pub mod events_protocol;
pub mod events_ws;
pub mod handshake;
pub mod http;
pub mod limits;
pub mod media_protocol;
pub mod media_ws;
pub mod protocol;
pub mod replay;
pub mod server;
#[cfg(feature = "tls-rustls")]
pub mod tls;
pub mod tokens;
pub mod ws;

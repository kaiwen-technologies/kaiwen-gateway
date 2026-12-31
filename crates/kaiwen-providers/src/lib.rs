//! Kaiwen Gateway `GW6` — AI Provider Transport Gateway (`G13`) and Agent Streaming Bridge /
//! Tool-Proposal Boundary (`G14`).
//!
//! - Zero new external third-party crates (reuses `kaiwen-core`, `serde`, `zeroize`).
//! - `#![forbid(unsafe_code)]`.
//! - Server secrets are zeroized on drop and redacted in `Debug`.
//! - Streaming failover is strictly **pre-commit only** (once committed, session stays pinned).
//! - Gateway transports inert [`agent_bridge::ToolProposal`] envelopes only; it never executes
//!   tools and never accepts a proposal as its own authorization.
//! - Zero Agent reasoning loop, prompt orchestration, or durable task-state duplication.
//!
//! ## Honest Substrate Scope
//! This crate provides synchronous in-process policy, quota, failover, and boundary-validation
//! primitives only. It contains **no** live HTTP/TLS client, **no** commercial AI SDK or inference
//! engine, **no** DNS/SSRF resolver or IP pinner (callers own DNS resolution and SSRF checks via
//! `kaiwen-ingress::webhooks::SsrfEgressPolicy`), **no** live MCP/A2A transport server, and **no**
//! post-flight provider usage reconciliation loop.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod agent_bridge;
pub mod error;
pub mod gateway;

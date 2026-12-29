//! Kaiwen Gateway `GW3` Events, Brokers, Realtime Recovery & Notifications (`G06`, `G07`, `G08`, `G10`).
//!
//! Zero external infrastructure dependencies, `#![forbid(unsafe_code)]`, and exact schema/digest
//! parity with Python `kaiwen-gateway==0.1.0b2` (`tests/fixtures/gw0_golden_v1.json`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod broker;
pub mod domain;
pub mod durable;
pub mod error;
pub mod notifications;
pub mod recovery;

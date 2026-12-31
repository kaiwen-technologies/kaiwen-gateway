//! Kaiwen Gateway `GW4` Voice & Media Hot-Path substrate (`G11`, `SEC-006`, `G15`).
//!
//! - Pure `std` + `kaiwen-core` (zero external runtime dependencies, zero JSON/event-bus on hot path).
//! - `#![forbid(unsafe_code)]`.
//! - Zero raw-audio persistence (`SEC-006`): `AudioFrame` `Debug` output redacts payload bytes.
//! - Zero raw-audio hooks (`G15`): telemetry and control surfaces expose counts/bytes/turn IDs only.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod domain;
pub mod hotpath;
pub mod provider;

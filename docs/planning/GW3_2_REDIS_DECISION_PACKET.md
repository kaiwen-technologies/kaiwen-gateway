# Kaiwen Gateway — GW3.2 Optional Distributed Redis Adapter Decision Packet

> **Work Packages:** `WP-20`–`WP-28`  
> **Decision Status:** **`DEFERRED — OPTIONAL ADAPTER (DOES NOT BLOCK GW3.1 OR GW4/GW5/GW6)`**  
> **Date:** 2026-12-31

---

## 1. Frozen Scope Classification (`WP-20`)

Per `docs/planning/FEATURE_GROUPS_G01_G24.md` (`G07`) and `docs/decisions/0006-events-module-architecture.md`:
- `InMemoryEventBroker` (zero external infrastructure dependencies) is the **mandatory default** local broker for single-instance Core/Events/Voice operation.
- Redis Pub/Sub & Streams are **optional, feature-flagged distributed broker adapters** for multi-instance deployments (already implemented and qualified on the authoritative Python runtime under `kaiwen-gateway[redis]`).
- Pure Python `kaiwen-gateway==0.1.0b2` (`dependencies = []`) remains unaffected.

---

## 2. Eligibility & Environment Audit (`WP-21`, `WP-24`)

| Gate | Status | Evidence |
| --- | :---: | --- |
| Required by frozen single-instance Rust Core/Transport/Voice/GW5 | **NO** | Optional distributed adapter (`G07`) |
| Approved Rust Redis client crate in `Cargo.lock` / `deny.toml` | **NO** | No Redis crate currently in `Cargo.lock`; requires separate D10 SPDX/advisory/transitive-tree audit |
| Safe isolated local Redis test instance on this host | **UNAVAILABLE** | No `redis-server` / `redis-cli` installed; Docker Desktop engine pipe (`//./pipe/dockerDesktopLinuxEngine`) not running |
| Handwritten Redis RESP wire protocol permitted | **FORBIDDEN** | Explicit rule: do not write a custom Redis wire protocol to avoid an approved dependency |

---

## 3. Decision & Resume Criteria (`WP-23`, `WP-27`, `WP-28`)

1. **Defer `GW3.2` Rust Redis adapter** cleanly behind a future optional `redis` feature flag in `crates/kaiwen-events`.
2. **Preserve zero-dependency default** in `crates/kaiwen-events` and `crates/kaiwen-core` — no automatic distributed fallback, no hidden local replay after possible distributed commitment.
3. **Resume trigger:** When a maintainer enables a live isolated Redis test service in CI/local dev AND approves a D10 dependency review for a maintained Redis client crate (e.g., `redis` with TLS/SPDX audit).
4. **Honest durability statement (`WP-12`):** `InMemoryDurableEventStore` provides **in-process retention, bounded replay, consumer-group pending/reclaim, DLQ quarantine, and idempotent dedup** — it does **not** provide durability across OS process restarts. Process-restart durability requires either Python `kaiwen-gateway[redis]` or future `GW3.2`.

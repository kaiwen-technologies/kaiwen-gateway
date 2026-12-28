# GW2.17 Standalone Rust Runtime Resource Optimization Report (`WP-45`–`WP-50`)

> **Date:** 2026-12-28  
> **Release Binary:** `target/release/kaiwen-gateway-rs.exe` (`2,742,784` bytes = `2.62 MiB`)  
> **SHA-256:** `FD3B0C7DE3BB756299A11E9F429BC1A77B7AB3CB5A6119270989EAC195B759E8`  
> **Authoritative Runtime:** Pure Python `kaiwen-gateway==0.1.0b2` (`backend="python"` default; untouched).

---

## 1. Tokio Thread Inventory (`WP-46`)

Default `tokio::runtime::Builder::new_multi_thread()` sizes its worker pool to `std::thread::available_parallelism()` (on this 16-logical-core Windows host, spawning 16 total OS threads at idle: Tokio workers + main + Windows IOCP/signal support threads).

Adding opt-in `--worker-threads <1..=64>` (and `KAIWEN_GATEWAY_WORKER_THREADS` env var, preserving Tokio's default when unset) enables bounded low-resource deployments without altering existing defaults or weakening shutdown/admission guarantees.

---

## 2. Measured Worker-Count Resource Matrix (`WP-47`, Windows 11 `AMD64`, Release Binary)

| `--worker-threads` | Time to `/health` 200 (incl. PS spawn) | Idle RSS (MB) | Private Memory (MB) | OS Threads | OS Handles |
|---|---:|---:|---:|---:|---:|
| **`1`** *(low-resource)* | `282 ms` | `5.39` | **`0.91`** *(-37.7%)* | **`5`** *(-68.8%)* | **`73`** *(-20.7%)* |
| `2` | `533 ms` | `7.19` | `0.96` | `6` | `79` |
| **`4`** *(balanced)* | `526 ms` | `5.93` | `1.05` | `7` | `82` |
| `8` | `528 ms` | `5.57` | `1.28` | `12` | `89` |
| `default` *(16 logical cores)* | `523 ms` | `5.64` | `1.46` | `16` | `92` |

---

## 3. Conclusion (`WP-48`–`WP-50`)

- A single minimal configurable `--worker-threads` flag (`1..=64`) captures the full memory/thread-count reduction (`0.91 MB` private memory, `5` threads, `73` handles at `1` worker) without introducing speculative profile abstractions or changing default behavior.
- All 7 `kaiwen-server` qualification tests (including `--worker-threads 0` and `--worker-threads 99` fail-closed validation) and `cargo clippy -- -D warnings` pass.

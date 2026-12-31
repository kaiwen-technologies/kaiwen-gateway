# Kaiwen Gateway — GW4 Closure & Phase F Benchmark Report

> **Status:** `GW4 Experimental Voice Substrate & Mixed Loopback Transport Complete` (`G11` complete; `G12` external LiveKit/WebRTC/SIP/Verimor explicitly deferred)
> **Verified `main` Baseline:** `322a811edb4fca054f70a93fee7fdf946cafcd5f` (`PR #132`, `PR #133`, `PR #134`)
> **Authoritative Default Runtime:** Pure Python `kaiwen-gateway==0.1.0b2` (`dependencies = []`, `backend="python"`, `"auto"` forbidden, zero silent fallback)

---

## 1. Completed Scope & Merged PRs

| PR | Scope | Merge SHA | Independent Review |
| --- | --- | --- | --- |
| `#132` | `crates/kaiwen-voice` isolated `G11` substrate (640B PCM16LE, turn fencing, barge-in, `SEC-006` redaction) | `2285b7f27e9b48de4e96735399cf6a381ac201c3` | `WP-87` + `WP-36` `APPROVE` |
| `#133` | `GW3` transport integration (`events_ws.rs` mandatory `ChainedNotificationsTopicAuthorizer`, colon scopes, non-fatal `BACKPRESSURE_DROPPED`, `GW3_2_REDIS_DECISION_PACKET.md`) | `7061ba6135d5e232277c838a2ea279e2b986f322` | `WP-19` `APPROVE` |
| `#134` | `GW4` transport integration (`media_protocol.rs` delegating directly to `kaiwen_voice::BoundedMediaQueue`, pinned idle timer in `media_ws.rs`, hexagonal `VoiceRealtimeProviderPort` + honest `CancellationAck`, 100k 5-seed oracle) | `322a811edb4fca054f70a93fee7fdf946cafcd5f` | `WP-76` `APPROVE` |

Zero new external third-party crates were added to `Cargo.lock` across `#132`–`#134`.

---

## 2. Phase F Real-Network & Binary Measurements (`main` @ `322a811`)

Measured on Windows loopback using release binaries built from `322a811edb4fca054f70a93fee7fdf946cafcd5f` (raw JSON SHA-256 `AC2B9B972E3C3593FE361D22020536E465A9BE5D12055BD9AF6A3A0B12427645`):

### Binary Sizes & SHA-256
| Binary | Size | SHA-256 |
| --- | ---: | --- |
| `kaiwen-gateway-rs.exe` (plaintext) | `2,754,560 B` (`2.63 MiB`) | `D2769BD75F840286178ADEC19986B1041C1B969B9E84A093BE579C1E559059B5` |
| `gw2_network_qual.exe` (`tls-rustls-pq`) | `6,373,376 B` (`6.08 MiB`) | `D434CA125E4CABD27DF6E72AB8F1C7D6F43BC5CDD6A492A0E7C169C41B4DE95F` |

### Live Loopback Latency & Throughput
| Workload | Samples | `p50` | `p95` | `p99` | `max` | Throughput |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `/ws/synthetic/v1` ping-pong | 500 | `112.7 us` | `257.5 us` | `473.2 us` | `1,451.6 us` | `7,108.8 msgs/s` |
| `/ws/events/v1` (with `ChainedNotificationsTopicAuthorizer` + colon scopes) | 500 | `64.7 us` | `124.6 us` | `210.0 us` | `288.3 us` | `13,517.6 events/s` |
| `/ws/synthetic-media/v1` 640B PCM16LE (`kaiwen-voice::BoundedMediaQueue`) | 500 | `96.0 us` | `196.7 us` | `300.8 us` | `901.1 us` | `8,810.8 frames/s` (`5.64 MB/s`, ~176× 50 fps streams) |
| TLS 1.3 Classical handshake (`secp384r1`) | 50 | `6.78 ms` | `8.88 ms` | — | `9.68 ms` | — |
| TLS 1.3 Hybrid PQ handshake (`X25519MLKEM768`) | 50 | `8.56 ms` | `15.46 ms` | — | `51.37 ms` | Outlier spike recorded |

> **Comparison note:** Against the earlier Python `v0.1.0b2` `/ws/synthetic/v1` baseline (`p50=462.0 us`, `2,107.0 msgs/s`), the Rust binary measured `4.10x` lower p50 latency and `3.37x` higher throughput on the same loopback class. These are single-host loopback pilot measurements, **not** WAN/internet production SLA claims.

---

## 3. Integrated GW4 Mixed Voice+Events Qualification (`WP-68` & `WP-71`)

### Short Integrated Qualification (`WP-68`)
- Binary: `gw4_mixed_qual_frozen.exe` (SHA-256 `D434CA125E4CABD27DF6E72AB8F1C7D6F43BC5CDD6A492A0E7C169C41B4DE95F`)
- Negative controls: `6/6 PASS`
- `15.06s` `mixed`: `480` succ (`240` Events, `960` PCM16LE frames), `24` rej, `0` unexpected, `0` residuals, `clean_shutdown: true`.

### 1,800s Integrated GW4 Mixed Endurance (`WP-71`) — **PASS**
- Binary: `gw4_mixed_qual_frozen.exe` (SHA-256 `D434CA125E4CABD27DF6E72AB8F1C7D6F43BC5CDD6A492A0E7C169C41B4DE95F`)
- Raw JSON SHA-256: `D44AA1A864E3986355D5794B6142BCF723DC51B6B1A445EFB9E499E514C6ED06`
- OS Telemetry JSONL SHA-256: `CC4C29A7310D0C461313B419A6616C531CF6D1018BACA8C7AB1F14466F58CDF6`
- Duration: **`1,800.05s`** (`60` workload samples, `30` OS resource samples at `60s` interval)
- Workload totals: **`56,382` expected successes** (`28,191` Events delivered + `112,764` 640B PCM16LE frames echoed), **`2,819` expected rejections**, **`0` unexpected failures**, `clean_shutdown: true`
- Residual check: `final_active_calls = 0`, `final_active_leases = 0`, `final_global_event_bytes = 0`, `final_tenant_channels = 0`
- **OS Resource Trajectory (honest reporting):**
  - `PrivateMemorySize64`: `1.33 MB` (`t=0s`) → `2.78 MB` (`t=60s`) → `3.77 MB` (`t=300s`) → **`3.77–3.89 MB` steady plateau** for the final 24 minutes (`t=300.5s..1741.2s`).
  - `WorkingSet64`: `5.40 MB` (`t=0s`) → `8.27 MB` (`t=60s`) → `8.35–8.75 MB` (`t=300s..1381s`), then stepped `8.66 → 12.94 MB` between `t=1381s` and `t=1441s` (ending at `13.09 MB` at `t=1741.2s`) while `PrivateMemorySize64` stayed flat (`3.79 → 3.77 MB`) and `Handles` stayed flat at `115` — consistent with OS resident page-set fluctuation rather than private heap growth.
  - `Threads`: `15` (`t=0s`) → `18–19` steady → `18` (`t=1741.2s`).
  - `Handles`: `89` (`t=0s`) → `113–117` steady → `115` (`t=1741.2s`).

---

## 4. Historical Endurance Caveats (`WP-05` Honesty Standard)

All prior endurance runs are preserved accurately without overclaiming:

| Workload | Scope | Duration | Result | Memory / Resource Caveat |
| --- | --- | ---: | --- | --- |
| `WP-34 v3` (`tls-pq`) | Real loopback TLS 1.3 `X25519MLKEM768` | `1,800.01s` | `48,690/48,690` PQ, `0` unexp, `clean_shutdown: true` | WS `9.28 -> 8.68 MB`, Priv `2.51 -> 2.65 MB`, Threads `14->14`, Handles `110->110` (flat) |
| `WP-32 v3` (`network`) | Real loopback HTTP/WS | `3,600.01s` | `90,990` succ, `30,330` rej, `0` unexp, `clean_shutdown: true` | WS `8.31 -> 9.53 MB`, Priv `2.74 -> 4.32 MB` (`+1.57 MB`), one late step-shift `3.69 -> 4.32 MB` at `3242–3542s` without post-step plateau observed; **not** claimed zero-drift |
| `WP-36 v3` (`mixed`) | Real loopback Events + PCM16LE | `3,600.06s` | `114,908` succ (`57,454` Events + `229,816` PCM16LE), `0` unexp, `clean_shutdown: true` | WS `8.39 -> 9.95 MB`, Priv `3.01 -> 4.40 MB`, mid-run step `3.82 -> 4.30 MB` then 24-min bounded plateau `4.01–4.49 MB`; **not** claimed zero-drift |
| `WP-71 v2` (`gw3-stateful-endurance`) | **Strictly in-process** (`0` sockets/TLS/WS) | `1,800.0s` | `129,036,641` ops (`71,687 ops/s`), `0` unexp, `clean_shutdown: true` | WS `5.92 -> 6.07 MB`, Priv `1.89 -> 2.00 MB`, Handles `57` (not comparable to network throughput) |

Earlier failed attempts (`WP-32 v1`: 13 Windows `TIME_WAIT` port-churn errors; `WP-34 v2`: 2 missing-flush timeouts) remain documented as historical evidence of root-cause fixes (`PR #128`, `PR #129`). JSON outputs from earlier runs do not embed git/binary SHA-256 directly (mtime provenance only).

---

## 5. Deferred Scope & Non-Blocking P2 Notes

### Explicitly Deferred
- **`G12` External Media / Telephony:** LiveKit/WebRTC/SIP adapters and Verimor integration (`OPEN-001`/`OPEN-002`) remain **deferred** until official provider specifications and sandboxes are available.
- **`GW3.2` Distributed Redis Adapter:** Deferred per [`GW3_2_REDIS_DECISION_PACKET.md`](./GW3_2_REDIS_DECISION_PACKET.md) (no local Docker/Redis daemon; separate D10 review required).
- **Commercial Live Voice Providers:** `DeterministicLocalVoiceProvider` is strictly a local test double; live OpenAI Realtime/GPT-Live parity remains in Python `v0.1.0b2` (`LIVE_VERIFIED`).

### Tracked Non-Blocking P2 Notes
- `WP-76` (`kaiwen-voice`): `DeterministicLocalVoiceProvider::cancelled_turns` should be bounded/cleared on `close()`; `InboundAudioFrame` derives plain `Debug` (payload bytes visible if debug-logged directly).
- `WP-19` (`events_protocol.rs`): Doc comment on `enqueue_delivery` should note non-fatal `BACKPRESSURE_DROPPED`.

---

## 6. Exit Gate Assessment

`GW4` is **closed for experimental Rust substrate & loopback transport integration (`G11`)**, with `G12` explicitly deferred and Python `v0.1.0b2` remaining the authoritative default runtime. This is **not** production certification (`GW8`).

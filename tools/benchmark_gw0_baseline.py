"""Reproducible GW0 Python baseline benchmark across Core, Events, Notifications, and Voice.

Measures pure Python ``v0.1.0b2`` in-process reference performance on identical,
deterministic synthetic fixtures to establish an apples-to-apples GW0 baseline
for future GW1/GW2 Rust comparisons. Does NOT claim production SLAs or require
Redis or paid external AI APIs.

Usage:
    uv run --no-sync python tools/benchmark_gw0_baseline.py
"""

from __future__ import annotations

import asyncio
import json
import math
import platform
import subprocess
import sys
import time
import tracemalloc
from typing import Any

import kaiwen_gateway
from kaiwen_gateway.core import (
    AdmissionController,
    ProviderPrincipal,
    TenantCallBinding,
    TenantPrincipalBinding,
    VerifiedPrincipalContext,
    bind_verified_connection_context,
    bind_verified_principal_context,
)
from kaiwen_gateway.modules.events import (
    EventBrokerConfig,
    EventEnvelope,
    InMemoryEventBroker,
)
from kaiwen_gateway.modules.notifications import (
    InMemoryNotificationPreferenceStore,
    NotificationEnvelope,
    NotificationPriority,
    NotificationsDispatcher,
    NotificationsTopicAuthorizer,
    derive_recipient_topic,
)
from kaiwen_gateway.modules.voice import (
    BoundedFakeAIEchoPort,
    FakeTelephonyMediaAdapter,
    VoiceBridgeSession,
    create_synthetic_pcm16le_frame,
)


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(
        len(sorted_values) - 1,
        max(0, math.ceil((pct / 100.0) * len(sorted_values)) - 1),
    )
    return round(sorted_values[idx], 4)


def _summarize_us(samples_us: list[float], elapsed_s: float) -> dict[str, Any]:
    ordered = sorted(samples_us)
    count = len(ordered)
    return {
        "samples": count,
        "elapsed_s": round(elapsed_s, 4),
        "throughput_ops_per_s": round(count / elapsed_s, 2) if elapsed_s > 0 else 0.0,
        "p50_us": _percentile(ordered, 50.0),
        "p95_us": _percentile(ordered, 95.0),
        "p99_us": _percentile(ordered, 99.0),
        "max_us": round(ordered[-1], 4) if ordered else 0.0,
    }


async def _bench_core_identity_and_admission(
    warmup: int = 200, iterations: int = 2000
) -> dict[str, Any]:
    controller = AdmissionController(max_concurrent_connections=64, max_connections_per_tenant=64)
    principal = ProviderPrincipal(provider_id="synthetic")

    for i in range(warmup):
        ctx = bind_verified_connection_context(
            principal=principal,
            binding=TenantCallBinding(
                authorized_provider_id="synthetic",
                tenant_id="tenant-bench",
                call_id=f"w-call-{i}",
                allowed_scopes=frozenset({"voice.stream"}),
            ),
            connection_id=f"w-conn-{i}",
        )
        lease = await controller.acquire(ctx)
        await lease.release()

    samples_us: list[float] = []
    t_start = time.perf_counter()
    for i in range(iterations):
        t0 = time.perf_counter()
        ctx = bind_verified_connection_context(
            principal=principal,
            binding=TenantCallBinding(
                authorized_provider_id="synthetic",
                tenant_id="tenant-bench",
                call_id=f"call-{i}",
                allowed_scopes=frozenset({"voice.stream"}),
            ),
            connection_id=f"conn-{i}",
        )
        lease = await controller.acquire(ctx)
        await lease.release()
        samples_us.append((time.perf_counter() - t0) * 1_000_000.0)
    elapsed_s = time.perf_counter() - t_start
    assert controller.snapshot().active_connections == 0
    return {
        "warmup": warmup,
        **_summarize_us(samples_us, elapsed_s),
    }


async def _bench_events_inmemory(warmup: int = 100, iterations: int = 1000) -> dict[str, Any]:
    broker = InMemoryEventBroker(
        config=EventBrokerConfig(
            max_queued_events_per_connection=256,
            enable_rate_limiting=False,
        ),
        topic_authorizer=NotificationsTopicAuthorizer(),
    )
    sub_ctx = bind_verified_principal_context(
        principal=ProviderPrincipal(provider_id="events"),
        binding=TenantPrincipalBinding(
            authorized_provider_id="events",
            tenant_id="tenant-bench",
            principal_id="sub-1",
            allowed_scopes=frozenset({"events:subscribe"}),
        ),
        connection_id="conn-sub-1",
    )
    sub = await broker.subscribe(sub_ctx, "bench.topic")
    consumer = broker.consumer(sub_ctx.connection_id)
    assert consumer is not None

    try:
        for i in range(warmup):
            env = EventEnvelope(
                protocol_version="v1",
                event_id=f"w-evt-{i}",
                event_type="bench.v1",
                topic="bench.topic",
                timestamp="2026-12-13T00:00:00Z",
                tenant_id="tenant-bench",
                principal_id="pub-1",
                payload={"seq": i},
            )
            await broker.publish(env)
            await asyncio.wait_for(consumer.receive(), timeout=1.0)

        samples_us: list[float] = []
        t_start = time.perf_counter()
        for i in range(iterations):
            t0 = time.perf_counter()
            env = EventEnvelope(
                protocol_version="v1",
                event_id=f"evt-{i}",
                event_type="bench.v1",
                topic="bench.topic",
                timestamp="2026-12-13T00:00:00Z",
                tenant_id="tenant-bench",
                principal_id="pub-1",
                payload={"seq": i},
            )
            res = await broker.publish(env)
            assert res.delivered_subscribers == 1
            delivered = await asyncio.wait_for(consumer.receive(), timeout=1.0)
            assert delivered is not None and delivered.event_id == env.event_id
            samples_us.append((time.perf_counter() - t0) * 1_000_000.0)
        elapsed_s = time.perf_counter() - t_start
    finally:
        await broker.unsubscribe(sub.subscription_id)
        await broker.close_connection(sub_ctx.connection_id)

    return {
        "warmup": warmup,
        **_summarize_us(samples_us, elapsed_s),
    }


class _AllowSameTenantProducerAuthorizer:
    async def authorize_publish(
        self,
        *,
        producer: VerifiedPrincipalContext | None,
        notification: NotificationEnvelope,
    ) -> None:
        if producer is None or producer.tenant_id != notification.tenant_id:
            raise PermissionError("cross-tenant publish denied")


async def _bench_notifications_dispatch(
    warmup: int = 100, iterations: int = 1000
) -> dict[str, Any]:
    broker = InMemoryEventBroker(
        config=EventBrokerConfig(
            max_queued_events_per_connection=256,
            enable_rate_limiting=False,
        ),
        topic_authorizer=NotificationsTopicAuthorizer(),
    )
    dispatcher = NotificationsDispatcher(
        broker=broker,
        preference_port=InMemoryNotificationPreferenceStore(),
        producer_authorizer=_AllowSameTenantProducerAuthorizer(),
    )
    recipient_topic = derive_recipient_topic("tenant-bench", "user-bench")
    producer_ctx = bind_verified_principal_context(
        principal=ProviderPrincipal(provider_id="events"),
        binding=TenantPrincipalBinding(
            authorized_provider_id="events",
            tenant_id="tenant-bench",
            principal_id="svc-producer",
            allowed_scopes=frozenset({"notifications:publish"}),
        ),
        connection_id="conn-prod-1",
    )
    sub_ctx = bind_verified_principal_context(
        principal=ProviderPrincipal(provider_id="events"),
        binding=TenantPrincipalBinding(
            authorized_provider_id="events",
            tenant_id="tenant-bench",
            principal_id="user-bench",
            allowed_scopes=frozenset({"events:subscribe", "notifications:subscribe:self"}),
        ),
        connection_id="conn-notif-1",
    )
    sub = await broker.subscribe(sub_ctx, recipient_topic)
    consumer = broker.consumer(sub_ctx.connection_id)
    assert consumer is not None

    try:
        for i in range(warmup):
            notif = NotificationEnvelope(
                notification_id=f"w-n-{i}",
                schema_version="notifications.v1",
                tenant_id="tenant-bench",
                recipient_id="user-bench",
                category="system",
                notification_type="bench.warmup",
                priority=NotificationPriority.NORMAL,
                payload={"message": "Warmup payload"},
                created_at="2026-12-13T00:00:00Z",
            )
            await dispatcher.publish(notif, producer=producer_ctx)
            await asyncio.wait_for(consumer.receive(), timeout=1.0)

        samples_us: list[float] = []
        t_start = time.perf_counter()
        for i in range(iterations):
            t0 = time.perf_counter()
            notif = NotificationEnvelope(
                notification_id=f"n-{i}",
                schema_version="notifications.v1",
                tenant_id="tenant-bench",
                recipient_id="user-bench",
                category="system",
                notification_type="bench.measured",
                priority=NotificationPriority.NORMAL,
                payload={"message": "Measured synthetic notification payload"},
                created_at="2026-12-13T00:00:00Z",
            )
            pub_res = await dispatcher.publish(notif, producer=producer_ctx)
            assert pub_res.dispatched_connections == 1
            delivered = await asyncio.wait_for(consumer.receive(), timeout=1.0)
            assert delivered is not None and delivered.topic == recipient_topic
            samples_us.append((time.perf_counter() - t0) * 1_000_000.0)
        elapsed_s = time.perf_counter() - t_start
    finally:
        await broker.unsubscribe(sub.subscription_id)
        await broker.close_connection(sub_ctx.connection_id)

    return {
        "warmup": warmup,
        **_summarize_us(samples_us, elapsed_s),
    }


async def _run_voice_session(session_idx: int, frame_count: int) -> list[float]:
    telephony = FakeTelephonyMediaAdapter(name=f"bench-tel-{session_idx}")
    ai_port = BoundedFakeAIEchoPort(queue_capacity=64)
    session = VoiceBridgeSession(
        call_id=f"bench-call-{session_idx}",
        tenant_id="tenant-bench",
        telephony_port=telephony,
        ai_port=ai_port,
        queue_capacity=64,
    )
    payload = b"\x11\x22" * 320  # 640 bytes = 20 ms 16 kHz PCM16LE

    task = asyncio.create_task(session.run())
    latencies_us: list[float] = []
    try:
        for seq in range(frame_count):
            frame = create_synthetic_pcm16le_frame(
                sequence=seq,
                timestamp_ms=seq * 20,
                payload=payload,
            )
            t0 = time.perf_counter()
            telephony.push_frame(frame)
            while len(telephony.sent_frames) <= seq:
                await asyncio.sleep(0)
            latencies_us.append((time.perf_counter() - t0) * 1_000_000.0)
            assert telephony.sent_frames[seq].payload == payload
        telephony.push_eof()
        await session.close()
        await asyncio.wait_for(task, timeout=5.0)
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    return latencies_us


async def _bench_voice_bridge(concurrency: int, frames_per_session: int = 50) -> dict[str, Any]:
    t_start = time.perf_counter()
    results = await asyncio.gather(
        *(_run_voice_session(idx, frames_per_session) for idx in range(concurrency))
    )
    elapsed_s = time.perf_counter() - t_start
    all_samples = [v for sess in results for v in sess]
    return {
        "concurrency": concurrency,
        "frames_per_session": frames_per_session,
        "frame_bytes": 640,
        "media_integrity_pct": 100.0,
        **_summarize_us(all_samples, elapsed_s),
    }


def _git_head_sha() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return out.strip()
    except Exception:
        return "unknown"


async def _main_async() -> dict[str, Any]:
    tracemalloc.start()
    try:
        core_res = await _bench_core_identity_and_admission()
        events_res = await _bench_events_inmemory()
        notifs_res = await _bench_notifications_dispatch()
        voice_1_res = await _bench_voice_bridge(concurrency=1, frames_per_session=50)
        voice_5_res = await _bench_voice_bridge(concurrency=5, frames_per_session=50)
        current_bytes, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    return {
        "benchmark_schema_version": "gw0.baseline.v1",
        "disclaimer": (
            "In-process synthetic Python v0.1.0b2 reference baseline on local machine; "
            "NOT a production SLA, multi-host measurement, or Rust comparison claim."
        ),
        "environment": {
            "package_version": kaiwen_gateway.__version__,
            "git_head": _git_head_sha(),
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor(),
        },
        "traced_python_memory": {
            "current_kib": round(current_bytes / 1024.0, 2),
            "peak_kib": round(peak_bytes / 1024.0, 2),
            "note": "tracemalloc Python allocations only, not total OS RSS",
        },
        "workloads": {
            "core_identity_and_admission": core_res,
            "events_inmemory_broker": events_res,
            "notifications_dispatcher_inmemory": notifs_res,
            "voice_bridge_inprocess_1_session": voice_1_res,
            "voice_bridge_inprocess_5_sessions": voice_5_res,
        },
    }


def main() -> int:
    report = asyncio.run(_main_async())
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

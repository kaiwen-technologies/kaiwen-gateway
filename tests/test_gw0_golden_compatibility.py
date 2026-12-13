"""GW0 versioned golden compatibility tests for Python v0.1.0b2 contracts.

Replays ``tests/fixtures/gw0_golden_v1.json`` against the live Python
implementation to lock public exports, version constants, CLI/ASGI contracts,
state transitions, error semantics, wire limits, and negative security vectors
prior to any future Rust parity work (GW1+).
"""

from __future__ import annotations

import asyncio
import importlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

import kaiwen_gateway
import kaiwen_gateway.core as core
import kaiwen_gateway.modules.events as events
import kaiwen_gateway.modules.notifications as notifs
import kaiwen_gateway.modules.voice as voice
import kaiwen_gateway.transports.events as ev_ws
from kaiwen_gateway.core import (
    AdmissionController,
    ConnectionState,
    ConnectionSupervisor,
    CoreConfig,
    CoreConfigurationError,
    DuplicateConnectionAdmissionError,
    GlobalCapacityExceededError,
    InstanceDrainCoordinator,
    InvalidIdentityError,
    ProviderPrincipal,
    TenantCallBinding,
    TenantPrincipalBinding,
    VerifiedPrincipalContext,
    bind_verified_connection_context,
    bind_verified_principal_context,
    validate_core_config,
)
from kaiwen_gateway.modules.events import (
    EventAuthorizationError,
    EventEnvelope,
    InMemoryEventBroker,
)
from kaiwen_gateway.modules.notifications import (
    NotificationEnvelope,
    NotificationPriority,
    NotificationsTopicAuthorizer,
    derive_recipient_topic,
    is_protected_notification_pattern,
)
from kaiwen_gateway.modules.voice import create_synthetic_pcm16le_frame
from kaiwen_gateway.server.cli import build_parser
from kaiwen_gateway.transports.events import (
    EventsProtocolError,
    build_delivery_frame,
    parse_and_validate_events_client_frame,
)
from kaiwen_gateway.transports.synthetic.media_protocol import (
    SYNTHETIC_MEDIA_PROTOCOL_VERSION,
    SYNTHETIC_MEDIA_WS_ENDPOINT_PATH,
)
from kaiwen_gateway.transports.synthetic.protocol import (
    SYNTHETIC_PROTOCOL_VERSION,
    SYNTHETIC_WS_ENDPOINT_PATH,
)

GOLDEN_FIXTURE_PATH = Path(__file__).parent / "fixtures" / "gw0_golden_v1.json"
SCOPE_CONCORDANCE_PATH = Path(__file__).parent / "fixtures" / "gw0_scope_concordance_v1.json"
REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_golden() -> dict[str, Any]:
    raw = json.loads(GOLDEN_FIXTURE_PATH.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    return raw


def test_gw0_golden_versions_and_endpoints() -> None:
    golden = _load_golden()
    assert golden["fixture_schema_version"] == "gw0.golden.v1"

    versions = golden["versions"]
    assert kaiwen_gateway.__version__ == versions["package_version"]
    assert core.CORE_CONTRACT_VERSION == versions["core_contract_version"]
    assert core.SUPPORTED_CONTRACT_VERSIONS == frozenset(versions["supported_contract_versions"])
    assert voice.SEMANTIC_CONTRACT_VERSION == versions["semantic_contract_version"]
    assert SYNTHETIC_PROTOCOL_VERSION == versions["synthetic_protocol_version"]
    assert SYNTHETIC_MEDIA_PROTOCOL_VERSION == versions["synthetic_media_protocol_version"]
    assert events.EVENTS_PROTOCOL_VERSION == versions["events_protocol_version"]
    assert ev_ws.EVENTS_WS_PROTOCOL_VERSION == versions["events_ws_protocol_version"]
    assert notifs.NOTIFICATIONS_SCHEMA_VERSION == versions["notifications_schema_version"]

    endpoints = golden["endpoints"]
    assert endpoints["health"] == "/health"
    assert endpoints["ready"] == "/ready"
    assert endpoints["synthetic_control_ws"] == SYNTHETIC_WS_ENDPOINT_PATH == "/ws/synthetic/v1"
    assert (
        endpoints["synthetic_media_ws"]
        == SYNTHETIC_MEDIA_WS_ENDPOINT_PATH
        == "/ws/synthetic-media/v1"
    )
    assert endpoints["events_ws"] == ev_ws.EVENTS_WS_ENDPOINT_PATH == "/ws/events/v1"


def test_gw0_golden_public_exports_exact_parity() -> None:
    golden = _load_golden()
    expected_exports: dict[str, list[str]] = golden["public_exports"]
    total = 0
    for module_name, expected_symbols in expected_exports.items():
        mod = importlib.import_module(module_name)
        actual_symbols = sorted(getattr(mod, "__all__", []))
        assert actual_symbols == expected_symbols, f"Public __all__ drift in {module_name}"
        total += len(actual_symbols)
    assert total == 432


def test_gw0_golden_cli_and_core_defaults() -> None:
    golden = _load_golden()
    parser = build_parser()
    subparsers_actions = [a for a in parser._actions if hasattr(a, "choices") and a.choices]
    assert len(subparsers_actions) == 1
    choices = list(subparsers_actions[0].choices.keys())  # type: ignore[union-attr]
    assert choices == golden["cli"]["subcommands"]
    assert f"kaiwen-gateway {kaiwen_gateway.__version__}" == golden["cli"]["version_output"]

    cfg = CoreConfig()
    validate_core_config(cfg)
    defaults = golden["core_defaults"]
    assert cfg.instance_name == defaults["instance_name"]
    assert cfg.max_concurrent_connections == defaults["max_concurrent_connections"]
    assert cfg.max_connections_per_tenant == defaults["max_connections_per_tenant"]
    assert cfg.ingress_mode == defaults["ingress_mode"]
    assert cfg.events_ingress_mode == defaults["events_ingress_mode"]

    with pytest.raises(CoreConfigurationError):
        validate_core_config(CoreConfig(max_concurrent_connections=0))


def test_gw0_golden_identity_negative_vectors() -> None:
    golden = _load_golden()
    principal = ProviderPrincipal(provider_id="synthetic")
    valid_ctx = bind_verified_connection_context(
        principal=principal,
        binding=TenantCallBinding(
            authorized_provider_id="synthetic",
            tenant_id="tenant-alpha",
            call_id="call-1",
            allowed_scopes=frozenset({"voice.stream"}),
        ),
        connection_id="conn-1",
    )
    assert valid_ctx.tenant_id == "tenant-alpha"
    assert valid_ctx.call_id == "call-1"

    for bad_id in golden["negative_vectors"]["invalid_identities"]:
        with pytest.raises(InvalidIdentityError):
            TenantCallBinding(
                authorized_provider_id="synthetic",
                tenant_id=bad_id,
                call_id="call-1",
                allowed_scopes=frozenset({"voice.stream"}),
            )


def test_gw0_golden_admission_lifecycle_and_drain() -> None:
    async def _run_all() -> None:
        controller = AdmissionController(max_concurrent_connections=1, max_connections_per_tenant=1)
        principal = ProviderPrincipal(provider_id="synthetic")
        ctx1 = bind_verified_connection_context(
            principal=principal,
            binding=TenantCallBinding(
                authorized_provider_id="synthetic",
                tenant_id="tenant-alpha",
                call_id="call-1",
                allowed_scopes=frozenset({"voice.stream"}),
            ),
            connection_id="conn-1",
        )
        lease1 = await controller.acquire(ctx1)
        with pytest.raises(DuplicateConnectionAdmissionError):
            await controller.acquire(ctx1)

        ctx2 = bind_verified_connection_context(
            principal=principal,
            binding=TenantCallBinding(
                authorized_provider_id="synthetic",
                tenant_id="tenant-beta",
                call_id="call-2",
                allowed_scopes=frozenset({"voice.stream"}),
            ),
            connection_id="conn-2",
        )
        with pytest.raises(GlobalCapacityExceededError):
            await controller.acquire(ctx2)

        # Idempotent lease release
        await lease1.release()
        await lease1.release()
        assert controller.snapshot().active_connections == 0

        supervisor = ConnectionSupervisor(context=ctx1, controller=controller)
        await supervisor.admit()

        async def _noop_worker() -> None:
            await asyncio.sleep(0)

        await supervisor.start(_noop_worker)
        outcome = await supervisor.wait()
        assert outcome.state == ConnectionState.CLOSED

        drain = InstanceDrainCoordinator(controller=controller)
        report = await drain.drain()
        assert report.unresolved_connections == 0
        assert report.active_leases_remaining == 0

    asyncio.run(_run_all())


def test_gw0_golden_voice_events_and_notifications_contracts() -> None:
    golden = _load_golden()
    limits = golden["limits"]

    # Voice 20 ms 16 kHz PCM16LE frame invariant
    frame = create_synthetic_pcm16le_frame(
        sequence=0,
        timestamp_ms=0,
        payload=b"\x00" * limits["pcm16le_20ms_16khz_bytes"],
    )
    assert len(frame.payload) == limits["pcm16le_20ms_16khz_bytes"] == 640

    # Events wire limits and rejected client commands
    assert ev_ws.EVENTS_MAX_FRAME_BYTES == limits["events_max_frame_bytes"] == 65_536
    assert ev_ws.EVENTS_MAX_JSON_DEPTH == limits["events_max_json_depth"] == 16
    for rejected_cmd in golden["negative_vectors"]["rejected_events_client_commands"]:
        raw = json.dumps({"protocol_version": "v1", "type": rejected_cmd}).encode("utf-8")
        with pytest.raises(EventsProtocolError):
            parse_and_validate_events_client_frame(raw)

    # Events delivery frame serialization & InMemoryEventBroker sanity
    envelope = EventEnvelope(
        protocol_version="v1",
        event_id="evt-gw0-1",
        event_type="notifications.v1",
        topic="notifications.r.test",
        timestamp="2026-12-13T00:00:00Z",
        tenant_id="tenant-alpha",
        principal_id="user-001",
        payload={"ok": True},
    )
    delivery = build_delivery_frame(envelope)
    encoded = json.dumps(delivery, separators=(",", ":")).encode("utf-8")
    assert len(encoded) <= limits["events_max_frame_bytes"]
    assert InMemoryEventBroker() is not None

    # Notifications topic derivation & mandatory recipient isolation
    assert notifs.DEFAULT_MAX_NOTIFICATION_BYTES == limits["notifications_max_bytes"] == 49_152
    assert notifs.DEFAULT_MAX_JSON_DEPTH == limits["notifications_max_json_depth"] == 15
    for vec in golden["notifications_recipient_topic_vectors"]:
        assert (
            derive_recipient_topic(vec["tenant_id"], vec["recipient_id"]) == vec["expected_topic"]
        )

    for wildcard in golden["negative_vectors"]["protected_notification_wildcards"]:
        assert is_protected_notification_pattern(wildcard)

    authorizer = NotificationsTopicAuthorizer()
    principal_ctx: VerifiedPrincipalContext = bind_verified_principal_context(
        principal=ProviderPrincipal(provider_id="events"),
        binding=TenantPrincipalBinding(
            authorized_provider_id="events",
            tenant_id="tenant-alpha",
            principal_id="user-001",
            allowed_scopes=frozenset({"notifications:subscribe:self"}),
        ),
        connection_id="conn-n1",
    )
    own_topic = derive_recipient_topic("tenant-alpha", "user-001")
    other_topic = derive_recipient_topic("tenant-alpha", "user-002")

    async def _check_recipient_isolation() -> None:
        await authorizer.authorize_subscribe(context=principal_ctx, topic_pattern=own_topic)
        with pytest.raises(EventAuthorizationError):
            await authorizer.authorize_subscribe(context=principal_ctx, topic_pattern=other_topic)

    asyncio.run(_check_recipient_isolation())

    notif = NotificationEnvelope(
        notification_id="notif-gw0-1",
        schema_version="notifications.v1",
        tenant_id="tenant-alpha",
        recipient_id="user-001",
        category="system",
        notification_type="gw0.golden",
        priority=NotificationPriority.NORMAL,
        payload={"message": "Sanitized golden fixture"},
        created_at="2026-12-13T00:00:00Z",
    )
    assert notif.schema_version == "notifications.v1"


def test_gw0_frozen_scope_concordance_fidelity() -> None:
    """Verify 24/24 G01-G24 identities, 9/9 GW0-GW8 phases, and 22 external-ref counts."""
    concordance = json.loads(SCOPE_CONCORDANCE_PATH.read_text(encoding="utf-8"))
    assert concordance["concordance_schema_version"] == "gw0.scope_concordance.v1"
    assert (
        concordance["original_notebook_sha256"]
        == "12b0305be2ce27ae22b141646f621b3984ac919065f41d050cc4f362450f8af6"
    )

    features_md = (REPO_ROOT / "docs" / "planning" / "FEATURE_GROUPS_G01_G24.md").read_text(
        encoding="utf-8"
    )
    feature_rows = re.findall(r"^\|\s*\*\*(G\d{2})\*\*\s*\|(.+)$", features_md, flags=re.MULTILINE)
    expected_features: list[dict[str, Any]] = concordance["features"]
    assert [gid for gid, _ in feature_rows] == [f["id"] for f in expected_features]
    assert len(feature_rows) == 24

    for (gid, row_rest), expected in zip(feature_rows, expected_features, strict=True):
        assert f"`{expected['priority']}`" in row_rest, f"Priority drift in {gid}"
        for term in expected["anchor_terms"]:
            assert term in row_rest, f"Missing frozen anchor term {term!r} in {gid}"

    roadmap_md = (REPO_ROOT / "docs" / "planning" / "ROADMAP_GW0_GW8.md").read_text(
        encoding="utf-8"
    )
    phase_section = roadmap_md.split("## 2. Cross-Cutting Security Rollout")[0]
    phase_rows = re.findall(r"^\|\s*\*\*(GW\d)\*\*\s*\|(.+)$", phase_section, flags=re.MULTILINE)
    expected_phases: list[dict[str, Any]] = concordance["phases"]
    assert [pid for pid, _ in phase_rows] == [p["id"] for p in expected_phases]
    assert len(phase_rows) == 9

    for (pid, row_rest), expected in zip(phase_rows, expected_phases, strict=True):
        for term in expected["anchor_terms"]:
            assert term in row_rest, f"Missing frozen phase anchor {term!r} in {pid}"

    ext_md = (REPO_ROOT / "docs" / "planning" / "EXTERNAL_REFERENCE_REGISTER.md").read_text(
        encoding="utf-8"
    )
    ext_rows = re.findall(
        r"^\|\s*\*\*[^|]+\*\*\s*\|\s*`[^`]+`\s*\|[^|]+\|[^|]+\|[^|]+\|\s*`([^`]+)`\s*\|([^|]+)\|[^|]+\|\s*\*\*([A-Z]+)\*\*\s*\|$",
        ext_md,
        flags=re.MULTILINE,
    )
    counts = concordance["external_reference_counts"]
    assert len(ext_rows) == counts["total"] == 22

    observed_classes: dict[str, int] = {}
    valid_gids = {f["id"] for f in expected_features}
    for classification, groups_cell, authorized in ext_rows:
        observed_classes[classification] = observed_classes.get(classification, 0) + 1
        assert authorized == "NO", "External reuse must remain unauthorized in GW0"
        referenced_gids = re.findall(r"G\d{2}", groups_cell)
        assert referenced_gids, f"Missing frozen Gxx mapping in row: {groups_cell}"
        assert set(referenced_gids).issubset(valid_gids)

    for cls_name in (
        "Architectural inspiration",
        "Dependency candidate",
        "Service adapter",
        "Deferred technology",
    ):
        assert observed_classes.get(cls_name, 0) == counts[cls_name]

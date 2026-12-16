"""Cross-implementation differential conformance harness for GW2.2-D.

Exercises the authoritative Python ``v0.1.0b2`` ``/ws/synthetic/v1`` ASGI endpoint
(via ``uvicorn`` on loopback) and the Rust ``kaiwen-transport`` ``gw2_2d_qual_server``
(on loopback) with identical HMAC secrets, replay protection, active-call exclusivity,
and fresh single-use credentials per case.

Normalizes only legitimately non-deterministic fields (``connection_id`` value).
Never normalizes away missing/extra wire keys, state transitions, close codes,
authorization differences, or resource ownership failures.

Usage:
    uv run --no-sync python tools/qualify_gw2_2d_differential.py
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import websockets
from websockets.exceptions import ConnectionClosed

from kaiwen_gateway.transports.synthetic.tokens import SyntheticTokenVerifier

REPO_ROOT = Path(__file__).resolve().parent.parent
QUAL_SECRET = "gw22d-differential-loopback-secret-0123456789abcdef"
DEFAULT_OUTPUT = REPO_ROOT / "docs" / "planning" / "artifacts" / "gw2_2d_differential_results.json"

# Pre-declared expected non-parity cases (matching docs/planning/GW2_2_D_QUALIFICATION_PLAN.md §3).
EXPECTED_INTENTIONAL_HARDENING: set[str] = {
    "sec_duplicate_root_keys",
    "sec_duplicate_nested_keys",
    "sec_excessive_nesting_depth_20",
    "sec_spoof_tenant_on_session_ping",
    "sec_spoof_call_on_session_ping",
    "sec_spoof_provider_on_session_ping",
    "sec_spoof_conn_id_on_session_ping",
    "sec_spoof_scopes_on_session_ping",
    "sec_spoof_tenant_on_session_end",
    "sec_spoof_provider_on_call_start",
    "sec_spoof_conn_id_on_call_start",
    "sec_spoof_scopes_on_call_start",
    "sec_spoof_provider_on_call_end",
}

EXPECTED_TRANSPORT_DIFFERENCE: set[str] = {
    "num_seq_neg_zero",
    "num_code_neg_zero",
    "num_meta_1e400_int",
    "num_ignored_1e400_int",
    "inv_raw_invalid_utf8",
    "inv_oversized_65537_bytes",
}


@dataclass
class EndpointOutcome:
    """Structured capture from one endpoint for one test case."""

    upgraded: bool
    http_status: int | None
    messages: list[Any]
    close_code: int | None
    close_reason: str | None
    error: str | None = None
    extra: dict[str, Any] | None = None


@dataclass
class DifferentialResult:
    """Comparison record for one differential corpus case."""

    case_id: str
    category: str
    description: str
    classification: str
    python: dict[str, Any]
    rust: dict[str, Any]
    close_code_match: bool
    close_reason_match: bool
    notes: str


def _find_rust_qual_binary() -> Path:
    suffix = ".exe" if os.name == "nt" else ""
    release_bin = REPO_ROOT / "target" / "release" / "examples" / f"gw2_2d_qual_server{suffix}"
    if release_bin.exists():
        return release_bin
    debug_bin = REPO_ROOT / "target" / "debug" / "examples" / f"gw2_2d_qual_server{suffix}"
    if debug_bin.exists():
        return debug_bin
    raise FileNotFoundError(
        "gw2_2d_qual_server binary not found; run: "
        "cargo build --release --example gw2_2d_qual_server --locked"
    )


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _start_python_server(port: int) -> subprocess.Popen[str]:
    code = f"""
import uvicorn
from kaiwen_gateway.core.config import CoreConfig
from kaiwen_gateway.server.app import create_gateway_app
from kaiwen_gateway.transports.synthetic.auth import SyntheticAuthBridge
from kaiwen_gateway.transports.synthetic.tokens import SyntheticTokenVerifier

verifier = SyntheticTokenVerifier(
    {QUAL_SECRET!r},
    enable_replay_protection=True,
    max_replay_entries=100_000,
)
bridge = SyntheticAuthBridge(verifier=verifier, enforce_call_exclusivity=True)
cfg = CoreConfig(
    instance_name="gw22d-py",
    max_concurrent_connections=64,
    max_connections_per_tenant=64,
    ingress_mode="synthetic",
)
app = create_gateway_app(config=cfg, synthetic_auth_bridge=bridge)
uvicorn.run(app, host="127.0.0.1", port={port}, log_level="error", ws="websockets")
"""
    return subprocess.Popen(
        [sys.executable, "-c", code],
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def _start_rust_server() -> tuple[subprocess.Popen[str], str]:
    binary = _find_rust_qual_binary()
    env = os.environ.copy()
    env.update(
        {
            "KAIWEN_QUAL_SECRET": QUAL_SECRET,
            "KAIWEN_QUAL_MAX_CONNECTIONS": "64",
            "KAIWEN_QUAL_MAX_PER_TENANT": "64",
            "KAIWEN_QUAL_MAX_HTTP": "256",
            "KAIWEN_QUAL_MAX_HANDSHAKES": "64",
            "KAIWEN_QUAL_MAX_AUTH": "64",
            "KAIWEN_QUAL_REPLAY_CAP": "100000",
            "KAIWEN_QUAL_IDLE_TIMEOUT_MS": "15000",
            "KAIWEN_QUAL_WORKER_THREADS": "2",
        }
    )
    proc = subprocess.Popen(
        [str(binary)],
        cwd=str(REPO_ROOT),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    assert proc.stdout is not None
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if line.startswith("LISTENING "):
            return proc, line.strip().split(" ", 1)[1]
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"Rust qual server exited prematurely: {err}")
    raise TimeoutError("Rust qual server did not print LISTENING")


async def _wait_http_ready(addr: str, timeout_s: float = 10.0) -> None:
    host, port_s = addr.rsplit(":", 1)
    port = int(port_s)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            reader, writer = await asyncio.open_connection(host, port)
            writer.write(
                f"GET /ready HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n".encode()
            )
            await writer.drain()
            data = await asyncio.wait_for(reader.read(4096), timeout=1.0)
            writer.close()
            await writer.wait_closed()
            if b"200 OK" in data:
                return
        except OSError:
            pass
        await asyncio.sleep(0.05)
    raise TimeoutError(f"Server at {addr} did not become /ready")


def _normalize_message(msg: Any) -> Any:
    if isinstance(msg, dict) and msg.get("event") == "session.ready":
        cloned = dict(msg)
        cid = cloned.get("connection_id")
        if isinstance(cid, str) and cid.startswith("conn_syn_"):
            cloned["connection_id"] = "<normalized:conn_syn_*>"
        return cloned
    return msg


async def _run_standard_sequence(
    addr: str,
    token: str,
    frames: list[tuple[str, str | bytes]],
    *,
    expect_responses: list[bool],
    clean_close_after: bool = True,
) -> EndpointOutcome:
    uri = f"ws://{addr}/ws/synthetic/v1"
    headers = {"Authorization": f"Bearer {token}"}
    messages: list[Any] = []
    try:
        async with websockets.connect(
            uri,
            additional_headers=headers,
            open_timeout=5.0,
            close_timeout=2.0,
            max_size=2 * 1024 * 1024,
        ) as ws:
            ready_raw = await asyncio.wait_for(ws.recv(), timeout=3.0)
            assert isinstance(ready_raw, str)
            messages.append(json.loads(ready_raw))

            for (kind, payload), expect_resp in zip(frames, expect_responses, strict=True):
                if kind == "text":
                    assert isinstance(payload, str)
                    await ws.send(payload)
                elif kind == "binary":
                    assert isinstance(payload, bytes)
                    await ws.send(payload)
                elif kind == "fragmented_text":
                    assert isinstance(payload, str)
                    mid = max(1, len(payload) // 2)
                    await ws.send([payload[:mid], payload[mid:]])
                else:
                    raise ValueError(f"Unknown frame kind: {kind}")

                if expect_resp:
                    resp = await asyncio.wait_for(ws.recv(), timeout=3.0)
                    assert isinstance(resp, str)
                    messages.append(json.loads(resp))
                else:
                    # Expect server-initiated close.
                    try:
                        extra = await asyncio.wait_for(ws.recv(), timeout=3.0)
                        messages.append(
                            json.loads(extra) if isinstance(extra, str) else repr(extra)
                        )
                    except ConnectionClosed as cc:
                        return EndpointOutcome(
                            upgraded=True,
                            http_status=101,
                            messages=messages,
                            close_code=cc.rcvd.code if cc.rcvd else None,
                            close_reason=cc.rcvd.reason if cc.rcvd else None,
                        )
            if clean_close_after:
                await ws.close(code=1000, reason="client_done")
            return EndpointOutcome(
                upgraded=True,
                http_status=101,
                messages=messages,
                close_code=1000 if clean_close_after else None,
                close_reason="client_done" if clean_close_after else None,
            )
    except ConnectionClosed as cc:
        return EndpointOutcome(
            upgraded=True,
            http_status=101,
            messages=messages,
            close_code=cc.rcvd.code if cc.rcvd else None,
            close_reason=cc.rcvd.reason if cc.rcvd else None,
        )
    except Exception as exc:
        status = getattr(getattr(exc, "response", None), "status_code", None)
        return EndpointOutcome(
            upgraded=False,
            http_status=status,
            messages=messages,
            close_code=None,
            close_reason=None,
            error=type(exc).__name__,
        )


def _encode_masked_ws_frame(opcode: int, payload: bytes) -> bytes:
    mask = secrets.token_bytes(4)
    first = 0x80 | (opcode & 0x0F)
    length = len(payload)
    if length < 126:
        header = struct.pack("!BB", first, 0x80 | length)
    elif length < 65536:
        header = struct.pack("!BBH", first, 0x80 | 126, length)
    else:
        header = struct.pack("!BBQ", first, 0x80 | 127, length)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return header + mask + masked


async def _run_raw_invalid_utf8(addr: str, token: str) -> EndpointOutcome:
    """Inject a raw masked RFC 6455 text frame containing invalid UTF-8 bytes."""
    host, port_s = addr.rsplit(":", 1)
    reader, writer = await asyncio.open_connection(host, int(port_s))
    try:
        ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        req = (
            f"GET /ws/synthetic/v1 HTTP/1.1\r\n"
            f"Host: {addr}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Authorization: Bearer {token}\r\n\r\n"
        )
        writer.write(req.encode("ascii"))
        await writer.drain()

        resp_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=3.0)
        if b"101 " not in resp_head.splitlines()[0]:
            return EndpointOutcome(
                upgraded=False,
                http_status=None,
                messages=[],
                close_code=None,
                close_reason=None,
                error="non_101",
            )
        # Drain initial session.ready frame header+payload.
        first_two = await asyncio.wait_for(reader.readexactly(2), timeout=3.0)
        plen = first_two[1] & 0x7F
        if plen == 126:
            plen = struct.unpack("!H", await reader.readexactly(2))[0]
        elif plen == 127:
            plen = struct.unpack("!Q", await reader.readexactly(8))[0]
        ready_bytes = await asyncio.wait_for(reader.readexactly(plen), timeout=3.0)
        ready_msg = json.loads(ready_bytes.decode("utf-8"))

        # Send masked text frame (opcode 0x1) with invalid UTF-8 bytes 0xFF 0xFE.
        writer.write(_encode_masked_ws_frame(0x1, b"\xff\xfe\xfd"))
        await writer.drain()

        # Read server close frame.
        try:
            fh = await asyncio.wait_for(reader.readexactly(2), timeout=3.0)
            opcode = fh[0] & 0x0F
            clen = fh[1] & 0x7F
            if clen == 126:
                clen = struct.unpack("!H", await reader.readexactly(2))[0]
            body = await asyncio.wait_for(reader.readexactly(clen), timeout=3.0)
            if opcode == 0x8 and len(body) >= 2:
                code = struct.unpack("!H", body[:2])[0]
                reason = body[2:].decode("utf-8", errors="replace")
                return EndpointOutcome(
                    upgraded=True,
                    http_status=101,
                    messages=[ready_msg],
                    close_code=code,
                    close_reason=reason,
                )
            return EndpointOutcome(
                upgraded=True,
                http_status=101,
                messages=[ready_msg],
                close_code=None,
                close_reason=f"unexpected_opcode_{opcode}",
            )
        except asyncio.IncompleteReadError:
            return EndpointOutcome(
                upgraded=True,
                http_status=101,
                messages=[ready_msg],
                close_code=None,
                close_reason="eof_without_close_frame",
            )
    finally:
        writer.close()
        await writer.wait_closed()


async def _run_logical_call_end_retains_exclusivity(
    addr: str, issuer: SyntheticTokenVerifier, tenant: str, call_id: str
) -> EndpointOutcome:
    """Verify logical call.end keeps active-call exclusivity until WS closes, then allows reconnect."""
    tok1 = issuer.issue_token(
        provider_id="synthetic",
        tenant_id=tenant,
        call_id=call_id,
        allowed_scopes=["voice.stream"],
    )
    tok2 = issuer.issue_token(
        provider_id="synthetic",
        tenant_id=tenant,
        call_id=call_id,
        allowed_scopes=["voice.stream"],
    )
    tok3 = issuer.issue_token(
        provider_id="synthetic",
        tenant_id=tenant,
        call_id=call_id,
        allowed_scopes=["voice.stream"],
    )
    uri = f"ws://{addr}/ws/synthetic/v1"
    msgs: list[Any] = []
    collision_rejected = False
    reconnect_succeeded = False

    async with websockets.connect(
        uri, additional_headers={"Authorization": f"Bearer {tok1}"}, open_timeout=5.0
    ) as ws1:
        msgs.append(json.loads(await asyncio.wait_for(ws1.recv(), timeout=3.0)))
        await ws1.send(json.dumps({"event": "call.start"}))
        msgs.append(json.loads(await asyncio.wait_for(ws1.recv(), timeout=3.0)))
        await ws1.send(json.dumps({"event": "call.end", "reason": "done"}))
        msgs.append(json.loads(await asyncio.wait_for(ws1.recv(), timeout=3.0)))

        # Second connection for the SAME (tenant, call_id) while ws1 is still open must be rejected.
        try:
            async with websockets.connect(
                uri, additional_headers={"Authorization": f"Bearer {tok2}"}, open_timeout=3.0
            ):
                collision_rejected = False
        except Exception:
            collision_rejected = True

        await ws1.send(json.dumps({"event": "session.end"}))
        try:
            await asyncio.wait_for(ws1.recv(), timeout=2.0)
        except ConnectionClosed:
            pass

    # Brief settle for transport teardown, then reconnect with tok3 must succeed.
    for _ in range(20):
        try:
            async with websockets.connect(
                uri, additional_headers={"Authorization": f"Bearer {tok3}"}, open_timeout=3.0
            ) as ws3:
                _ = await asyncio.wait_for(ws3.recv(), timeout=3.0)
                reconnect_succeeded = True
                break
        except Exception:
            await asyncio.sleep(0.05)

    return EndpointOutcome(
        upgraded=True,
        http_status=101,
        messages=msgs,
        close_code=1000,
        close_reason="Session ended by client",
        extra={
            "collision_rejected_after_logical_call_end": collision_rejected,
            "reconnect_succeeded_after_transport_close": reconnect_succeeded,
        },
    )


def _classify(
    case_id: str,
    py: EndpointOutcome,
    rs: EndpointOutcome,
) -> tuple[str, bool, bool, str]:
    py_msgs = [_normalize_message(m) for m in py.messages]
    rs_msgs = [_normalize_message(m) for m in rs.messages]
    code_match = py.close_code == rs.close_code
    reason_match = py.close_reason == rs.close_reason

    # Secret-safety check: never echo QUAL_SECRET in close reasons.
    for label, out in (("python", py), ("rust", rs)):
        if out.close_reason and QUAL_SECRET in out.close_reason:
            return (
                "UNEXPECTED_DIVERGENCE",
                code_match,
                reason_match,
                f"CRITICAL: {label} leaked secret in close reason",
            )

    if py.upgraded == rs.upgraded and py_msgs == rs_msgs and code_match and py.extra == rs.extra:
        if reason_match:
            return (
                "EXACT_PARITY",
                True,
                True,
                "Exact wire-message, close-code, and close-reason parity",
            )
        return (
            "SEMANTIC_PARITY",
            True,
            False,
            f"Exact wire-message & close-code parity; reason differs (py={py.close_reason!r}, rs={rs.close_reason!r})",
        )

    if case_id in EXPECTED_INTENTIONAL_HARDENING:
        if rs.close_code == 1007:
            return (
                "INTENTIONAL_HARDENING",
                code_match,
                reason_match,
                f"Pre-declared Rust hardening (py_code={py.close_code}, rs_code={rs.close_code})",
            )
        return (
            "UNEXPECTED_DIVERGENCE",
            code_match,
            reason_match,
            f"Expected Rust hardening close 1007, got rs_code={rs.close_code}",
        )

    if case_id in EXPECTED_TRANSPORT_DIFFERENCE:
        if rs.close_code in (1007, 1009, 1002):
            return (
                "DOCUMENTED_TRANSPORT_DIFFERENCE",
                code_match,
                reason_match,
                f"Pre-declared parser/transport boundary difference (py_code={py.close_code}, rs_code={rs.close_code})",
            )
        return (
            "UNEXPECTED_DIVERGENCE",
            code_match,
            reason_match,
            f"Expected documented transport close code (1007/1009/1002), got rs_code={rs.close_code}",
        )

    return (
        "UNEXPECTED_DIVERGENCE",
        code_match,
        reason_match,
        f"Unexpected difference: py=(msgs={len(py_msgs)}, code={py.close_code}, extra={py.extra}) vs "
        f"rs=(msgs={len(rs_msgs)}, code={rs.close_code}, extra={rs.extra})",
    )


def _build_corpus() -> list[dict[str, Any]]:
    u128 = "é" * 128
    u129 = "é" * 129
    u256 = "ü" * 256
    u257 = "ü" * 257
    meta_32 = {f"k{i}": i for i in range(32)}
    meta_33 = {f"k{i}": i for i in range(33)}
    huge_400 = "1" + ("0" * 400)
    large_50 = "1" + ("0" * 50)
    deep_20 = '{"a":' * 20 + "1" + ("}" * 20)
    oversized_65537 = '{"event":"session.ping","pad":"' + ("x" * 65504) + '"}'
    assert len(oversized_65537.encode("utf-8")) == 65537

    return [
        # --- Valid protocol cases ---
        {
            "id": "valid_session_ready_and_ping_no_seq",
            "category": "valid",
            "desc": "session.ready exact key set + session.ping without seq -> session.pong",
            "frames": [("text", '{"event":"session.ping"}')],
            "expect": [True],
        },
        {
            "id": "valid_ping_seq_min_and_max",
            "category": "valid",
            "desc": "session.ping with seq=0 and seq=2147483647",
            "frames": [
                ("text", '{"event":"session.ping","seq":0}'),
                ("text", '{"event":"session.ping","seq":2147483647}'),
            ],
            "expect": [True, True],
        },
        {
            "id": "valid_call_start_minimal_and_end_default",
            "category": "valid",
            "desc": "call.start minimal -> call.started; call.end default -> caller_hangup",
            "frames": [
                ("text", '{"event":"call.start"}'),
                ("text", '{"event":"call.end"}'),
            ],
            "expect": [True, True],
        },
        {
            "id": "valid_call_start_stream_and_metadata_32",
            "category": "valid",
            "desc": "call.start with stream_id and 32 scalar metadata entries including i64/u64/f64",
            "frames": [
                (
                    "text",
                    json.dumps(
                        {
                            "event": "call.start",
                            "stream_id": "st-alpha-01",
                            "metadata": meta_32,
                        }
                    ),
                )
            ],
            "expect": [True],
        },
        {
            "id": "valid_unicode_char_count_boundaries",
            "category": "valid",
            "desc": "128-char multi-byte stream_id/reason and 256-char multi-byte metadata value accepted",
            "frames": [
                (
                    "text",
                    json.dumps(
                        {
                            "event": "call.start",
                            "stream_id": u128,
                            "metadata": {"u": u256},
                        },
                        ensure_ascii=False,
                    ),
                ),
                (
                    "text",
                    json.dumps(
                        {"event": "call.end", "reason": u128, "code": 0}, ensure_ascii=False
                    ),
                ),
            ],
            "expect": [True, True],
        },
        {
            "id": "valid_call_end_explicit_max_code_and_duplicate_idempotent",
            "category": "valid",
            "desc": "call.end code=65535 + duplicate call.end preserves initial reason & code with idempotent=true",
            "frames": [
                ("text", '{"event":"call.start"}'),
                ("text", '{"event":"call.end","reason":"hangup_ok","code":65535}'),
                ("text", '{"event":"call.end","reason":"override_ignored","code":1}'),
            ],
            "expect": [True, True, True],
        },
        {
            "id": "valid_session_end_from_idle",
            "category": "valid",
            "desc": "session.end from Idle closes cleanly with 1000",
            "frames": [("text", '{"event":"session.end"}')],
            "expect": [False],
        },
        {
            "id": "valid_session_end_from_connected",
            "category": "valid",
            "desc": "session.end from Connected closes cleanly with 1000",
            "frames": [
                ("text", '{"event":"call.start"}'),
                ("text", '{"event":"session.end"}'),
            ],
            "expect": [True, False],
        },
        {
            "id": "valid_session_end_from_disconnected",
            "category": "valid",
            "desc": "session.end from Disconnected closes cleanly with 1000",
            "frames": [
                ("text", '{"event":"call.start"}'),
                ("text", '{"event":"call.end"}'),
                ("text", '{"event":"session.end"}'),
            ],
            "expect": [True, True, False],
        },
        {
            "id": "valid_unknown_non_authority_fields_ignored",
            "category": "valid",
            "desc": "Unknown non-authority fields on session.ping are ignored",
            "frames": [("text", '{"event":"session.ping","seq":7,"data":{"nested":true}}')],
            "expect": [True],
        },
        {
            "id": "valid_fragmented_text_frame",
            "category": "valid",
            "desc": "Valid JSON text message split across 2 RFC 6455 fragments is reassembled",
            "frames": [("fragmented_text", '{"event":"session.ping","seq":9}')],
            "expect": [True],
        },
        {
            "id": "valid_matching_identity_claims_accepted",
            "category": "valid",
            "desc": "Matching verified call_id/tenant_id/provider_id claims accepted",
            "frames": [
                (
                    "text",
                    '{"event":"call.start","call_id":"__CALL__","tenant_id":"__TENANT__","provider_id":"synthetic"}',
                )
            ],
            "expect": [True],
        },
        # --- Numeric representation cases ---
        {
            "id": "num_meta_i64_u64_exact_and_large_50",
            "category": "numeric",
            "desc": "i64::MIN, i64::MAX, u64::MAX, i64::MIN-1, u64::MAX+1, 10^50, -0.0, 1.5e10 in metadata",
            "frames": [
                (
                    "text",
                    '{"event":"call.start","metadata":{"a":-9223372036854775808,'
                    '"b":9223372036854775807,"c":18446744073709551615,'
                    '"d":-9223372036854775809,"e":18446744073709551616,'
                    f'"f":{large_50},"g":-0.0,"h":1.5e10}}}}',
                )
            ],
            "expect": [True],
        },
        {
            "id": "num_seq_neg_zero",
            "category": "numeric",
            "desc": "seq=-0: Python int(0) accepted vs serde_json f64(-0.0) rejected 1007",
            "frames": [("text", '{"event":"session.ping","seq":-0}')],
            "expect": [False],
        },
        {
            "id": "num_code_neg_zero",
            "category": "numeric",
            "desc": "code=-0: Python int(0) accepted vs serde_json f64(-0.0) rejected 1007",
            "frames": [
                ("text", '{"event":"call.start"}'),
                ("text", '{"event":"call.end","code":-0}'),
            ],
            "expect": [True, False],
        },
        {
            "id": "num_meta_1e400_int",
            "category": "numeric",
            "desc": "10^400 integer in metadata: Python arbitrary int vs serde_json >f64::MAX 1007",
            "frames": [("text", f'{{"event":"call.start","metadata":{{"n":{huge_400}}}}}')],
            "expect": [False],
        },
        {
            "id": "num_ignored_1e400_int",
            "category": "numeric",
            "desc": "10^400 integer in ignored field: Python arbitrary int vs serde_json 1007",
            "frames": [("text", f'{{"event":"session.ping","extra":{huge_400}}}')],
            "expect": [False],
        },
        {
            "id": "num_seq_exp_and_float_rejected",
            "category": "numeric",
            "desc": "seq=1e2 rejected as non-int (1007)",
            "frames": [("text", '{"event":"session.ping","seq":1e2}')],
            "expect": [False],
        },
        {
            "id": "num_seq_bool_rejected",
            "category": "numeric",
            "desc": "seq=true rejected (1007)",
            "frames": [("text", '{"event":"session.ping","seq":true}')],
            "expect": [False],
        },
        {
            "id": "num_seq_overflow_rejected",
            "category": "numeric",
            "desc": "seq=2147483648 rejected (1007)",
            "frames": [("text", '{"event":"session.ping","seq":2147483648}')],
            "expect": [False],
        },
        {
            "id": "num_code_overflow_rejected",
            "category": "numeric",
            "desc": "code=65536 rejected (1007)",
            "frames": [
                ("text", '{"event":"call.start"}'),
                ("text", '{"event":"call.end","code":65536}'),
            ],
            "expect": [True, False],
        },
        {
            "id": "num_non_finite_1e999_rejected",
            "category": "numeric",
            "desc": "Overflowing exponent 1e999 rejected (1007)",
            "frames": [("text", '{"event":"call.start","metadata":{"x":1e999}}')],
            "expect": [False],
        },
        {
            "id": "num_nan_rejected",
            "category": "numeric",
            "desc": "JSON NaN literal rejected (1007)",
            "frames": [("text", '{"event":"call.start","metadata":{"x":NaN}}')],
            "expect": [False],
        },
        # --- Invalid protocol cases ---
        {
            "id": "inv_malformed_json",
            "category": "invalid",
            "desc": "Malformed JSON closes 1007",
            "frames": [("text", "{not-json")],
            "expect": [False],
        },
        {
            "id": "inv_trailing_tokens",
            "category": "invalid",
            "desc": "Trailing tokens after valid JSON close 1007",
            "frames": [("text", '{"event":"session.ping"} trailing')],
            "expect": [False],
        },
        {
            "id": "inv_unsupported_event",
            "category": "invalid",
            "desc": "Unsupported event closes 1008",
            "frames": [("text", '{"event":"audio.chunk"}')],
            "expect": [False],
        },
        {
            "id": "inv_missing_event",
            "category": "invalid",
            "desc": "Missing event discriminator closes 1007",
            "frames": [("text", '{"seq":1}')],
            "expect": [False],
        },
        {
            "id": "inv_non_object_root",
            "category": "invalid",
            "desc": "JSON array root closes 1007",
            "frames": [("text", '["session.ping"]')],
            "expect": [False],
        },
        {
            "id": "inv_null_seq",
            "category": "invalid",
            "desc": "Explicit null optional seq closes 1007",
            "frames": [("text", '{"event":"session.ping","seq":null}')],
            "expect": [False],
        },
        {
            "id": "inv_null_stream_id",
            "category": "invalid",
            "desc": "Explicit null optional stream_id closes 1007",
            "frames": [("text", '{"event":"call.start","stream_id":null}')],
            "expect": [False],
        },
        {
            "id": "inv_unicode_stream_id_129_rejected",
            "category": "invalid",
            "desc": "129-char stream_id closes 1007",
            "frames": [
                ("text", json.dumps({"event": "call.start", "stream_id": u129}, ensure_ascii=False))
            ],
            "expect": [False],
        },
        {
            "id": "inv_metadata_33_entries_rejected",
            "category": "invalid",
            "desc": "33 metadata entries closes 1007",
            "frames": [("text", json.dumps({"event": "call.start", "metadata": meta_33}))],
            "expect": [False],
        },
        {
            "id": "inv_metadata_value_257_chars_rejected",
            "category": "invalid",
            "desc": "257-char metadata string closes 1007",
            "frames": [
                (
                    "text",
                    json.dumps(
                        {"event": "call.start", "metadata": {"u": u257}}, ensure_ascii=False
                    ),
                )
            ],
            "expect": [False],
        },
        {
            "id": "inv_metadata_nested_object_rejected",
            "category": "invalid",
            "desc": "Non-scalar metadata value closes 1007",
            "frames": [("text", '{"event":"call.start","metadata":{"a":{"nested":1}}}')],
            "expect": [False],
        },
        {
            "id": "inv_call_end_from_idle",
            "category": "invalid",
            "desc": "call.end from Idle closes 1008",
            "frames": [("text", '{"event":"call.end"}')],
            "expect": [False],
        },
        {
            "id": "inv_duplicate_call_start",
            "category": "invalid",
            "desc": "Duplicate call.start closes 1008",
            "frames": [
                ("text", '{"event":"call.start"}'),
                ("text", '{"event":"call.start"}'),
            ],
            "expect": [True, False],
        },
        {
            "id": "inv_call_start_after_call_end",
            "category": "invalid",
            "desc": "call.start after call.end closes 1008",
            "frames": [
                ("text", '{"event":"call.start"}'),
                ("text", '{"event":"call.end"}'),
                ("text", '{"event":"call.start"}'),
            ],
            "expect": [True, True, False],
        },
        {
            "id": "inv_binary_frame",
            "category": "invalid",
            "desc": "Binary frame closes 1003",
            "frames": [("binary", b"\x00\x01\x02\x03")],
            "expect": [False],
        },
        {
            "id": "inv_oversized_65537_bytes",
            "category": "invalid",
            "desc": "65537-byte text frame closes 1009",
            "frames": [("text", oversized_65537)],
            "expect": [False],
        },
        # --- Security hardening cases ---
        {
            "id": "sec_duplicate_root_keys",
            "category": "security",
            "desc": "Duplicate root JSON keys rejected by Rust (1007)",
            "frames": [("text", '{"event":"session.ping","seq":1,"seq":2}')],
            "expect": [False],
        },
        {
            "id": "sec_duplicate_nested_keys",
            "category": "security",
            "desc": "Duplicate nested JSON keys in metadata rejected by Rust (1007)",
            "frames": [("text", '{"event":"call.start","metadata":{"a":"1","a":"2"}}')],
            "expect": [False],
        },
        {
            "id": "sec_excessive_nesting_depth_20",
            "category": "security",
            "desc": "JSON nesting depth 20 (>16) rejected by Rust (1007)",
            "frames": [("text", f'{{"event":"session.ping","extra":{deep_20}}}')],
            "expect": [False],
        },
        {
            "id": "sec_spoof_tenant_on_call_start",
            "category": "security",
            "desc": "Cross-tenant tenant_id on call.start rejected (1007)",
            "frames": [("text", '{"event":"call.start","tenant_id":"evil-tenant"}')],
            "expect": [False],
        },
        {
            "id": "sec_spoof_call_on_call_start",
            "category": "security",
            "desc": "Cross-call call_id on call.start rejected (1007)",
            "frames": [("text", '{"event":"call.start","call_id":"evil-call"}')],
            "expect": [False],
        },
        {
            "id": "sec_spoof_tenant_on_session_ping",
            "category": "security",
            "desc": "Cross-tenant tenant_id on session.ping rejected by Rust hardening (1007)",
            "frames": [("text", '{"event":"session.ping","tenant_id":"evil-tenant"}')],
            "expect": [False],
        },
        {
            "id": "sec_spoof_call_on_session_ping",
            "category": "security",
            "desc": "Cross-call call_id on session.ping rejected by Rust hardening (1007)",
            "frames": [("text", '{"event":"session.ping","call_id":"evil-call"}')],
            "expect": [False],
        },
        {
            "id": "sec_spoof_provider_on_session_ping",
            "category": "security",
            "desc": "Forged provider_id on session.ping rejected by Rust hardening (1007)",
            "frames": [("text", '{"event":"session.ping","provider_id":"evil-provider"}')],
            "expect": [False],
        },
        {
            "id": "sec_spoof_conn_id_on_session_ping",
            "category": "security",
            "desc": "Forged connection_id on session.ping rejected by Rust hardening (1007)",
            "frames": [("text", '{"event":"session.ping","connection_id":"conn_syn_forged"}')],
            "expect": [False],
        },
        {
            "id": "sec_spoof_scopes_on_session_ping",
            "category": "security",
            "desc": "allowed_scopes override on session.ping rejected by Rust hardening (1007)",
            "frames": [("text", '{"event":"session.ping","allowed_scopes":["admin:*"]}')],
            "expect": [False],
        },
        {
            "id": "sec_spoof_tenant_on_session_end",
            "category": "security",
            "desc": "Cross-tenant tenant_id on session.end rejected by Rust hardening (1007)",
            "frames": [("text", '{"event":"session.end","tenant_id":"evil-tenant"}')],
            "expect": [False],
        },
        {
            "id": "sec_spoof_provider_on_call_start",
            "category": "security",
            "desc": "Forged provider_id on call.start rejected by Rust hardening (1007)",
            "frames": [("text", '{"event":"call.start","provider_id":"evil-provider"}')],
            "expect": [False],
        },
        {
            "id": "sec_spoof_scopes_on_call_start",
            "category": "security",
            "desc": "allowed_scopes override on call.start rejected by Rust hardening (1007)",
            "frames": [("text", '{"event":"call.start","allowed_scopes":["voice.stream"]}')],
            "expect": [False],
        },
    ]


async def run_differential(output_path: Path) -> dict[str, Any]:
    py_port = _pick_free_port()
    py_addr = f"127.0.0.1:{py_port}"
    py_proc = _start_python_server(py_port)
    rs_proc, rs_addr = _start_rust_server()
    issuer = SyntheticTokenVerifier(QUAL_SECRET, enable_replay_protection=False)

    try:
        await asyncio.gather(_wait_http_ready(py_addr), _wait_http_ready(rs_addr))

        results: list[DifferentialResult] = []
        corpus = _build_corpus()

        for idx, case in enumerate(corpus):
            case_id = case["id"]
            tenant = f"tenant-diff-{idx % 4}"
            call_id = f"call-diff-{idx}"

            frames: list[tuple[str, str | bytes]] = []
            for kind, payload in case["frames"]:
                if isinstance(payload, str):
                    payload = payload.replace("__CALL__", call_id).replace("__TENANT__", tenant)
                frames.append((kind, payload))

            tok_py = issuer.issue_token(
                provider_id="synthetic",
                tenant_id=tenant,
                call_id=call_id,
                allowed_scopes=["voice.stream"],
            )
            tok_rs = issuer.issue_token(
                provider_id="synthetic",
                tenant_id=tenant,
                call_id=call_id,
                allowed_scopes=["voice.stream"],
            )

            py_out = await _run_standard_sequence(
                py_addr, tok_py, frames, expect_responses=case["expect"]
            )
            rs_out = await _run_standard_sequence(
                rs_addr, tok_rs, frames, expect_responses=case["expect"]
            )
            cls, code_match, reason_match, notes = _classify(case_id, py_out, rs_out)
            results.append(
                DifferentialResult(
                    case_id=case_id,
                    category=case["category"],
                    description=case["desc"],
                    classification=cls,
                    python=asdict(py_out),
                    rust=asdict(rs_out),
                    close_code_match=code_match,
                    close_reason_match=reason_match,
                    notes=notes,
                )
            )

        # Special Case 1: Logical call.end retains physical transport ownership & active-call exclusivity.
        py_excl = await _run_logical_call_end_retains_exclusivity(
            py_addr, issuer, "tenant-excl", "call-excl-1"
        )
        rs_excl = await _run_logical_call_end_retains_exclusivity(
            rs_addr, issuer, "tenant-excl", "call-excl-1"
        )
        cls, cm, rm, notes = _classify(
            "valid_logical_call_end_retains_exclusivity", py_excl, rs_excl
        )
        results.append(
            DifferentialResult(
                case_id="valid_logical_call_end_retains_exclusivity",
                category="valid",
                description="Logical call.end retains active-call exclusivity until transport close",
                classification=cls,
                python=asdict(py_excl),
                rust=asdict(rs_excl),
                close_code_match=cm,
                close_reason_match=rm,
                notes=notes,
            )
        )

        # Special Case 2: Raw invalid UTF-8 text frame injection.
        tok_py_utf8 = issuer.issue_token(
            provider_id="synthetic",
            tenant_id="tenant-utf8",
            call_id="call-utf8",
            allowed_scopes=["voice.stream"],
        )
        tok_rs_utf8 = issuer.issue_token(
            provider_id="synthetic",
            tenant_id="tenant-utf8",
            call_id="call-utf8",
            allowed_scopes=["voice.stream"],
        )
        py_utf8 = await _run_raw_invalid_utf8(py_addr, tok_py_utf8)
        rs_utf8 = await _run_raw_invalid_utf8(rs_addr, tok_rs_utf8)
        cls, cm, rm, notes = _classify("inv_raw_invalid_utf8", py_utf8, rs_utf8)
        results.append(
            DifferentialResult(
                case_id="inv_raw_invalid_utf8",
                category="invalid",
                description="Raw RFC 6455 text frame containing invalid UTF-8 bytes",
                classification=cls,
                python=asdict(py_utf8),
                rust=asdict(rs_utf8),
                close_code_match=cm,
                close_reason_match=rm,
                notes=notes,
            )
        )

        counts: dict[str, int] = {
            "EXACT_PARITY": 0,
            "SEMANTIC_PARITY": 0,
            "INTENTIONAL_HARDENING": 0,
            "DOCUMENTED_TRANSPORT_DIFFERENCE": 0,
            "UNEXPECTED_DIVERGENCE": 0,
            "UNVERIFIED": 0,
        }
        for r in results:
            counts[r.classification] = counts.get(r.classification, 0) + 1

        report = {
            "total_cases": len(results),
            "counts": counts,
            "results": [asdict(r) for r in results],
        }
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        return report
    finally:
        if rs_proc.stdin and not rs_proc.stdin.closed:
            try:
                rs_proc.stdin.write("SHUTDOWN\n")
                rs_proc.stdin.flush()
            except OSError:
                pass
        try:
            rs_proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            rs_proc.kill()
        py_proc.terminate()
        try:
            py_proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            py_proc.kill()


def main() -> int:
    report = asyncio.run(run_differential(DEFAULT_OUTPUT))
    print(f"Total differential cases: {report['total_cases']}")
    for k, v in report["counts"].items():
        print(f"  {k}: {v}")
    unexpected = [r for r in report["results"] if r["classification"] == "UNEXPECTED_DIVERGENCE"]
    if unexpected:
        print("\nUNEXPECTED DIVERGENCES:")
        for r in unexpected:
            print(f"  - {r['case_id']}: {r['notes']}")
            print(
                f"      PY: code={r['python']['close_code']} reason={r['python']['close_reason']} msgs={r['python']['messages']}"
            )
            print(
                f"      RS: code={r['rust']['close_code']} reason={r['rust']['close_reason']} msgs={r['rust']['messages']}"
            )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

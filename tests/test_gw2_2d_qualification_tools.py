"""Deterministic negative-control and oracle-correctness tests for GW2.2-D qualification tools.

Verifies P1-A (differential oracle cannot classify matching failures as parity),
P1-B (benchmark/soak strict response validation and fail-closed qualification status),
and P1-C (active-call exclusivity rejection causality and fresh-token reconnects).
"""

from __future__ import annotations

from typing import Any

import pytest
from tools import benchmark_gw2_2d as bench
from tools import qualify_gw2_2d_differential as diff


def _valid_ready(call_id: str = "call-1", tenant_id: str = "tenant-1") -> dict[str, Any]:
    return {
        "event": "session.ready",
        "protocol_version": "v1",
        "connection_id": "conn_syn_abc123",
        "tenant_id": tenant_id,
        "call_id": call_id,
        "allowed_scopes": ["voice.stream"],
    }


# ---------------------------------------------------------------------------
# P1-A: Differential Oracle Negative Controls
# ---------------------------------------------------------------------------


def test_p1a_matching_timeouts_never_classify_as_parity() -> None:
    expected = diff.ExpectedEndpointOutcome(
        expect_upgrade=True,
        expected_http_status=101,
        expected_events=["session.ready", "session.pong"],
        close_initiator="client",
    )
    timeout_out = diff.EndpointOutcome(
        upgraded=True,
        http_status=101,
        messages=[_valid_ready()],
        close_initiator="none",
        server_close_code=None,
        server_close_reason=None,
        error="TimeoutError",
    )
    cls, _, _, _ = diff.classify_with_oracle(
        "valid_session_ready_and_ping_no_seq",
        expected,
        expected,
        timeout_out,
        timeout_out,
    )
    assert cls not in ("EXACT_PARITY", "SEMANTIC_PARITY")
    assert cls == "ORACLE_FAILURE"


def test_p1a_matching_unexpected_upgrade_failure_and_wrong_http_status_fail_oracle() -> None:
    expected = diff.ExpectedEndpointOutcome(
        expect_upgrade=True,
        expected_http_status=101,
        expected_events=["session.ready", "session.pong"],
        close_initiator="client",
    )
    for bad_status in (403, 500, None):
        failed = diff.EndpointOutcome(
            upgraded=False,
            http_status=bad_status,
            messages=[],
            close_initiator="none",
            server_close_code=None,
            server_close_reason=None,
            error="InvalidStatus" if bad_status else "ConnectionRefusedError",
        )
        cls, _, _, _ = diff.classify_with_oracle(
            "valid_session_ready_and_ping_no_seq", expected, expected, failed, failed
        )
        assert cls == "ORACLE_FAILURE"


def test_p1a_matching_wrong_message_or_missing_response_fail_oracle() -> None:
    expected = diff.ExpectedEndpointOutcome(
        expect_upgrade=True,
        expected_http_status=101,
        expected_events=["session.ready", "session.pong"],
        expected_key_sets=[
            {
                "event",
                "protocol_version",
                "connection_id",
                "tenant_id",
                "call_id",
                "allowed_scopes",
            },
            {"event"},
        ],
        close_initiator="client",
    )
    # Wrong event name on both endpoints.
    wrong_msg = diff.EndpointOutcome(
        upgraded=True,
        http_status=101,
        messages=[_valid_ready(), {"event": "call.started"}],
        close_initiator="client",
        server_close_code=None,
        server_close_reason=None,
    )
    cls1, _, _, _ = diff.classify_with_oracle(
        "valid_session_ready_and_ping_no_seq", expected, expected, wrong_msg, wrong_msg
    )
    assert cls1 == "ORACLE_FAILURE"

    # Extra redundant connection_id key on session.pong on both endpoints.
    extra_key = diff.EndpointOutcome(
        upgraded=True,
        http_status=101,
        messages=[_valid_ready(), {"event": "session.pong", "connection_id": "conn_syn_abc123"}],
        close_initiator="client",
        server_close_code=None,
        server_close_reason=None,
    )
    cls2, _, _, _ = diff.classify_with_oracle(
        "valid_session_ready_and_ping_no_seq", expected, expected, extra_key, extra_key
    )
    assert cls2 == "ORACLE_FAILURE"

    # Omitted required session.pong on both endpoints.
    omitted = diff.EndpointOutcome(
        upgraded=True,
        http_status=101,
        messages=[_valid_ready()],
        close_initiator="client",
        server_close_code=None,
        server_close_reason=None,
    )
    cls3, _, _, _ = diff.classify_with_oracle(
        "valid_session_ready_and_ping_no_seq", expected, expected, omitted, omitted
    )
    assert cls3 == "ORACLE_FAILURE"


def test_p1a_matching_wrong_close_code_and_security_violation_fail_oracle() -> None:
    expected_1008 = diff.ExpectedEndpointOutcome(
        expect_upgrade=True,
        expected_http_status=101,
        expected_events=["session.ready"],
        close_initiator="server",
        expected_server_close_code=1008,
    )
    wrong_close = diff.EndpointOutcome(
        upgraded=True,
        http_status=101,
        messages=[_valid_ready()],
        close_initiator="server",
        server_close_code=1000,
        server_close_reason="normal",
    )
    cls1, _, _, _ = diff.classify_with_oracle(
        "inv_unsupported_event", expected_1008, expected_1008, wrong_close, wrong_close
    )
    assert cls1 == "ORACLE_FAILURE"

    # Both endpoints violate security invariant by accepting spoofed tenant_id on call.start.
    expected_1007 = diff.ExpectedEndpointOutcome(
        expect_upgrade=True,
        expected_http_status=101,
        expected_events=["session.ready"],
        close_initiator="server",
        expected_server_close_code=1007,
    )
    both_accepted = diff.EndpointOutcome(
        upgraded=True,
        http_status=101,
        messages=[
            _valid_ready(),
            {"event": "call.started", "call_id": "call-1", "state": "connected"},
        ],
        close_initiator="client",
        server_close_code=None,
        server_close_reason=None,
    )
    cls2, _, _, _ = diff.classify_with_oracle(
        "sec_spoof_tenant_on_call_start", expected_1007, expected_1007, both_accepted, both_accepted
    )
    assert cls2 == "ORACLE_FAILURE"


def test_p1a_matching_false_exclusivity_and_wrong_expected_diff_fail_oracle() -> None:
    expected_excl = diff.ExpectedEndpointOutcome(
        expect_upgrade=True,
        expected_http_status=101,
        expected_events=["session.ready", "call.started", "call.ended"],
        close_initiator="server",
        expected_server_close_code=1000,
        expected_extra={
            "collision_rejected_http_403": True,
            "reconnect_succeeded_after_transport_close": True,
        },
    )
    both_false = diff.EndpointOutcome(
        upgraded=True,
        http_status=101,
        messages=[
            _valid_ready(),
            {"event": "call.started", "call_id": "call-1", "state": "connected"},
            {"event": "call.ended", "call_id": "call-1", "state": "disconnected", "reason": "done"},
        ],
        close_initiator="server",
        server_close_code=1000,
        server_close_reason="Session ended by client",
        extra={
            "collision_rejected_http_403": False,
            "reconnect_succeeded_after_transport_close": False,
        },
    )
    cls1, _, _, _ = diff.classify_with_oracle(
        "valid_logical_call_end_retains_exclusivity",
        expected_excl,
        expected_excl,
        both_false,
        both_false,
    )
    assert cls1 == "ORACLE_FAILURE"

    # Intentional hardening case where Rust returns wrong close code (1008 instead of 1007).
    exp_py = diff.ExpectedEndpointOutcome(
        expect_upgrade=True,
        expected_http_status=101,
        expected_events=["session.ready", "session.pong"],
        close_initiator="client",
    )
    exp_rs = diff.ExpectedEndpointOutcome(
        expect_upgrade=True,
        expected_http_status=101,
        expected_events=["session.ready"],
        close_initiator="server",
        expected_server_close_code=1007,
    )
    obs_py = diff.EndpointOutcome(
        upgraded=True,
        http_status=101,
        messages=[_valid_ready(), {"event": "session.pong", "seq": 2}],
        close_initiator="client",
        server_close_code=None,
        server_close_reason=None,
    )
    obs_rs_wrong = diff.EndpointOutcome(
        upgraded=True,
        http_status=101,
        messages=[_valid_ready()],
        close_initiator="server",
        server_close_code=1008,
        server_close_reason="wrong",
    )
    cls2, _, _, _ = diff.classify_with_oracle(
        "sec_duplicate_root_keys", exp_py, exp_rs, obs_py, obs_rs_wrong
    )
    assert cls2 == "ORACLE_FAILURE"


# ---------------------------------------------------------------------------
# P1-C: Active-Call Exclusivity Rejection Causality
# ---------------------------------------------------------------------------


def test_p1c_collision_rejection_classifier_rejects_arbitrary_exceptions() -> None:
    class _FakeResp:
        def __init__(self, status_code: int) -> None:
            self.status_code = status_code

    class _FakeInvalidStatus(Exception):
        def __init__(self, status_code: int) -> None:
            self.response = _FakeResp(status_code)

    ok_403, kind_403 = diff.classify_collision_exception(_FakeInvalidStatus(403))
    assert ok_403 is True
    assert kind_403 == "http_403"

    for exc in (
        _FakeInvalidStatus(500),
        _FakeInvalidStatus(503),
        TimeoutError("timed out"),
        ConnectionRefusedError("refused"),
        RuntimeError("unexpected"),
    ):
        ok, _ = diff.classify_collision_exception(exc)
        assert ok is False, f"{type(exc).__name__} must never count as expected 403 collision"


# ---------------------------------------------------------------------------
# P1-B: Benchmark & Soak Strict Response Validation & Qualification Status
# ---------------------------------------------------------------------------


def test_p1b_strict_response_validators_reject_invalid_frames() -> None:
    # Valid frames pass.
    bench.validate_session_ready(_valid_ready("c1", "t1"), expected_tenant="t1", expected_call="c1")
    bench.validate_session_pong({"event": "session.pong", "seq": 7}, expected_seq=7)
    bench.validate_call_started(
        {"event": "call.started", "call_id": "c1", "state": "connected", "stream_id": "st-1"},
        expected_call="c1",
        expected_stream_id="st-1",
    )
    bench.validate_call_ended(
        {
            "event": "call.ended",
            "call_id": "c1",
            "state": "disconnected",
            "reason": "done",
            "code": 200,
        },
        expected_call="c1",
        expected_reason="done",
        expected_code=200,
    )

    # Wrong event, wrong seq, extra key, wrong call_id, wrong reason all fail.
    with pytest.raises(ValueError):
        bench.validate_session_ready({"event": "wrong"}, expected_tenant="t1", expected_call="c1")
    with pytest.raises(ValueError):
        bench.validate_session_pong({"event": "session.pong", "seq": 99}, expected_seq=7)
    with pytest.raises(ValueError):
        bench.validate_session_pong(
            {"event": "session.pong", "seq": 7, "connection_id": "extra"}, expected_seq=7
        )
    with pytest.raises(ValueError):
        bench.validate_call_started(
            {"event": "call.started", "call_id": "other", "state": "connected"},
            expected_call="c1",
        )
    with pytest.raises(ValueError):
        bench.validate_call_ended(
            {"event": "call.ended", "call_id": "c1", "state": "disconnected", "reason": "wrong"},
            expected_call="c1",
            expected_reason="done",
        )


def test_p1b_qualification_evaluator_fails_on_errors_leaks_and_marks_short_soak_partial() -> None:
    clean_internal = {
        "active_calls": 0,
        "active_leases": 0,
        "active_ws_tasks": 0,
        "in_flight_auth_ops": 0,
        "in_flight_teardown_ops": 0,
        "available_http_permits": 128,
        "available_handshake_permits": 64,
        "available_auth_permits": 64,
        "available_teardown_permits": 64,
    }
    clean_shutdown = {
        **clean_internal,
        "status": "clean",
        "unresolved_connections": 0,
        "http_unreconciled": 0,
        "exit_code": 0,
    }
    base_report: dict[str, Any] = {
        "resource_bounds": {
            "rust": {
                "levels": [
                    {
                        "concurrency": 64,
                        "post_cleanup_internal": clean_internal,
                        "saturation_65th_rejected": True,
                    }
                ],
                "shutdown": clean_shutdown,
            }
        },
        "stress_and_soak": {
            "lifecycle_stress": {
                "target_cycles": 1000,
                "completed_cycles": 1000,
                "failed_cycles": 0,
                "post_cycles_internal": clean_internal,
            },
            "bounded_soak": {
                "requested_target_minutes": 30,
                "actual_completed_seconds": 1800.0,
                "unexpected_errors": 0,
                "post_soak_internal": clean_internal,
            },
            "shutdown": clean_shutdown,
        },
    }

    status, reasons = bench.evaluate_qualification_status(
        base_report, expected_limits=(128, 64, 64, 64)
    )
    assert status == "QUALIFIED", reasons

    # Short soak -> PARTIALLY_QUALIFIED (never QUALIFIED).
    short_soak = {
        **base_report,
        "stress_and_soak": {
            **base_report["stress_and_soak"],
            "bounded_soak": {
                **base_report["stress_and_soak"]["bounded_soak"],
                "actual_completed_seconds": 60.0,
            },
        },
    }
    st_short, _ = bench.evaluate_qualification_status(short_soak, expected_limits=(128, 64, 64, 64))
    assert st_short == "PARTIALLY_QUALIFIED"

    # Unexpected soak error -> FAILED.
    bad_err = {
        **base_report,
        "stress_and_soak": {
            **base_report["stress_and_soak"],
            "bounded_soak": {
                **base_report["stress_and_soak"]["bounded_soak"],
                "unexpected_errors": 1,
            },
        },
    }
    st_err, _ = bench.evaluate_qualification_status(bad_err, expected_limits=(128, 64, 64, 64))
    assert st_err == "FAILED"

    # Leaked lease in post-soak inventory -> FAILED.
    leaked = {
        **base_report,
        "stress_and_soak": {
            **base_report["stress_and_soak"],
            "bounded_soak": {
                **base_report["stress_and_soak"]["bounded_soak"],
                "post_soak_internal": {**clean_internal, "active_leases": 1},
            },
        },
    }
    st_leak, _ = bench.evaluate_qualification_status(leaked, expected_limits=(128, 64, 64, 64))
    assert st_leak == "FAILED"

    # Non-Clean shutdown -> FAILED.
    bad_shut = {
        **base_report,
        "stress_and_soak": {
            **base_report["stress_and_soak"],
            "shutdown": {**clean_shutdown, "status": "unresolved", "exit_code": 1},
        },
    }
    st_shut, _ = bench.evaluate_qualification_status(bad_shut, expected_limits=(128, 64, 64, 64))
    assert st_shut == "FAILED"


def test_p2_2_conservation_invariant_negative_controls_and_r1_compat() -> None:
    """P2-2: Broken conservation, unavailable metrics, or retained idle supervisors fail qualification."""
    clean_internal = {
        "active_calls": 0,
        "active_leases": 0,
        "active_ws_tasks": 0,
        "in_flight_auth_ops": 0,
        "in_flight_teardown_ops": 0,
        "available_http_permits": 128,
        "available_handshake_permits": 64,
        "available_auth_permits": 64,
        "available_teardown_permits": 64,
        "managed_supervisors": 0,
    }
    r2_shutdown_ok = {
        **clean_internal,
        "status": "clean",
        "unresolved_connections": 0,
        "http_unreconciled": 0,
        "exit_code": 0,
        "initial_connections": 8,
        "managed_supervisors": 8,
        "retired_supervisors": 61,
        "lifetime_admissions": 69,
    }
    ok_report = {
        "stress_and_soak": {
            "shutdown": r2_shutdown_ok,
        }
    }
    st_ok, notes_ok = bench.evaluate_qualification_status(
        ok_report, expected_limits=(128, 64, 64, 64)
    )
    assert st_ok == "QUALIFIED", notes_ok

    # 1. Conservation violation: retired + initial != lifetime -> FAILED.
    bad_conservation = {
        "stress_and_soak": {
            "shutdown": {**r2_shutdown_ok, "retired_supervisors": 60},
        }
    }
    st_bc, notes_bc = bench.evaluate_qualification_status(
        bad_conservation, expected_limits=(128, 64, 64, 64)
    )
    assert st_bc == "FAILED"
    assert any("conservation violation" in n for n in notes_bc)

    # 2. Unavailable (None) conservation metric -> FAILED (never silently ignored).
    unavailable_metric = {
        "stress_and_soak": {
            "shutdown": {**r2_shutdown_ok, "lifetime_admissions": None},
        }
    }
    st_unav, notes_unav = bench.evaluate_qualification_status(
        unavailable_metric, expected_limits=(128, 64, 64, 64)
    )
    assert st_unav == "FAILED"
    assert any("unavailable/non-integer" in n for n in notes_unav)

    # 3. managed_supervisors != initial_connections on shutdown -> FAILED.
    bad_managed = {
        "stress_and_soak": {
            "shutdown": {**r2_shutdown_ok, "managed_supervisors": 9},
        }
    }
    st_bm, _ = bench.evaluate_qualification_status(bad_managed, expected_limits=(128, 64, 64, 64))
    assert st_bm == "FAILED"

    # 4. Non-zero managed_supervisors at idle post-cleanup -> FAILED.
    leaked_idle = {
        "resource_bounds": {
            "rust": {
                "levels": [
                    {
                        "concurrency": 1,
                        "post_cleanup_internal": {**clean_internal, "managed_supervisors": 1},
                    }
                ],
                "shutdown": {
                    **r2_shutdown_ok,
                    "initial_connections": 0,
                    "managed_supervisors": 0,
                    "retired_supervisors": 1,
                    "lifetime_admissions": 1,
                },
            }
        }
    }
    st_li, _ = bench.evaluate_qualification_status(leaked_idle, expected_limits=(128, 64, 64, 64))
    assert st_li == "FAILED"

    # 5. Historical R1 shutdown dict (omitting R2 conservation keys) remains QUALIFIED.
    r1_shutdown = {
        k: v
        for k, v in r2_shutdown_ok.items()
        if k not in ("managed_supervisors", "retired_supervisors", "lifetime_admissions")
    }
    st_r1, notes_r1 = bench.evaluate_qualification_status(
        {"stress_and_soak": {"shutdown": r1_shutdown}}, expected_limits=(128, 64, 64, 64)
    )
    assert st_r1 == "QUALIFIED", notes_r1

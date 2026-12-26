"""GW2.4 bounded conformance harness, evidence-integrity checks, and negative controls.

Verifies:
1. Authoritative 17-area conformance traceability matrix completeness and file provenance.
2. Committed GW2.3-C R1 qualification and 1,800-second soak artifacts against the strict
   fail-closed evaluator (reconciliation, duration, subprocess exits, measured OS resources).
3. Executable Core conformance contracts (lifecycle transition matrix, admission/drain
   reconciliation, and fail-closed backend selection without silent fallback).
4. Nine mandatory negative-control classes proving that defective implementations
   (matching wrong results, missing ops, illegal state transitions, wrong exception
   classification, unexpected fallback, incomplete cleanup, missing reconciliation,
   wrong shutdown classification, and missing evidence) fail conformance.
"""

from __future__ import annotations

import asyncio
import json
import pathlib
import re
from dataclasses import dataclass

import pytest
from tools.qualify_gw2_3c_ffi import (
    ExpectedOutcome,
    ObservedOutcome,
    classify_differential,
    evaluate_qualification_result,
)

from kaiwen_gateway.core.admission import AdmissionController
from kaiwen_gateway.core.backend import (
    NativeBackendUnavailableError,
    get_backend_info,
    get_validation_backend,
)
from kaiwen_gateway.core.draining import DrainPolicy, InstanceDrainCoordinator, InstanceDrainState
from kaiwen_gateway.core.identity import VerifiedConnectionContext
from kaiwen_gateway.core.lifecycle import (
    ConnectionState,
    ConnectionSupervisor,
    TerminalReason,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]

VALID_TRACEABILITY_STATUSES = {"PASS", "PARTIAL", "NOT_APPLICABLE", "NOT_RUN", "FAIL"}
LEGAL_TRANSITIONS: set[tuple[ConnectionState, ConnectionState]] = {
    (ConnectionState.NEW, ConnectionState.AUTHENTICATING),
    (ConnectionState.NEW, ConnectionState.REJECTED),
    (ConnectionState.AUTHENTICATING, ConnectionState.ADMITTED),
    (ConnectionState.AUTHENTICATING, ConnectionState.REJECTED),
    (ConnectionState.ADMITTED, ConnectionState.ACTIVE),
    (ConnectionState.ADMITTED, ConnectionState.CLOSING),
    (ConnectionState.ACTIVE, ConnectionState.CLOSING),
    (ConnectionState.CLOSING, ConnectionState.CLOSED),
    (ConnectionState.CLOSING, ConnectionState.FAILED),
}


@dataclass(frozen=True)
class ConformanceBundle:
    """Structured input to the GW2.4 conformance gate evaluator."""

    transition_log: list[tuple[ConnectionState, ConnectionState]]
    final_state: ConnectionState
    termination_confirmed_clean: bool
    outstanding_cleanups: int
    lease_active: bool
    initial_connections: int
    graceful_completions: int
    force_closed: int
    unresolved_connections: int
    active_leases_remaining: int
    transport_clean: bool
    claimed_shutdown_outcome: str
    native_requested: bool
    native_executed: bool
    evidence_paths: list[pathlib.Path]


def evaluate_conformance_gate(bundle: ConformanceBundle) -> tuple[bool, list[str]]:
    """Fail-closed GW2.4 conformance evaluator covering all structural invariants."""
    errors: list[str] = []

    # 1. State transition legality.
    for src, dst in bundle.transition_log:
        if (src, dst) not in LEGAL_TRANSITIONS:
            errors.append(f"illegal_transition: {src.value} -> {dst.value}")

    # 2. Cleanup & lease ownership invariant for Closed / ConfirmedClean.
    if bundle.final_state == ConnectionState.CLOSED or bundle.termination_confirmed_clean:
        if bundle.outstanding_cleanups != 0:
            errors.append(
                f"incomplete_cleanup: outstanding_cleanups={bundle.outstanding_cleanups} != 0"
            )
        if bundle.lease_active:
            errors.append("incomplete_cleanup: lease_active=True on closed/clean connection")

    # 3. Drain conservation / reconciliation invariant.
    accounted = bundle.graceful_completions + bundle.force_closed + bundle.unresolved_connections
    if accounted != bundle.initial_connections:
        errors.append(
            f"missing_reconciliation: {bundle.graceful_completions}+"
            f"{bundle.force_closed}+{bundle.unresolved_connections} != {bundle.initial_connections}"
        )

    # 4. Shutdown classification truthfulness.
    if bundle.claimed_shutdown_outcome == "Clean":
        if (
            bundle.unresolved_connections != 0
            or bundle.active_leases_remaining != 0
            or not bundle.transport_clean
        ):
            errors.append(
                "wrong_shutdown_classification: Clean claimed with "
                f"unresolved={bundle.unresolved_connections}, "
                f"leases={bundle.active_leases_remaining}, "
                f"transport_clean={bundle.transport_clean}"
            )

    # 5. No silent fallback when native execution is requested.
    if bundle.native_requested and not bundle.native_executed:
        errors.append("unexpected_fallback: native backend requested but not executed")

    # 6. Evidence existence.
    if not bundle.evidence_paths:
        errors.append("missing_evidence: no evidence paths supplied")
    for p in bundle.evidence_paths:
        if not p.is_file():
            errors.append(f"missing_evidence: artifact does not exist ({p.name})")

    return len(errors) == 0, errors


def _valid_bundle() -> ConformanceBundle:
    return ConformanceBundle(
        transition_log=[
            (ConnectionState.NEW, ConnectionState.AUTHENTICATING),
            (ConnectionState.AUTHENTICATING, ConnectionState.ADMITTED),
            (ConnectionState.ADMITTED, ConnectionState.ACTIVE),
            (ConnectionState.ACTIVE, ConnectionState.CLOSING),
            (ConnectionState.CLOSING, ConnectionState.CLOSED),
        ],
        final_state=ConnectionState.CLOSED,
        termination_confirmed_clean=True,
        outstanding_cleanups=0,
        lease_active=False,
        initial_connections=3,
        graceful_completions=2,
        force_closed=1,
        unresolved_connections=0,
        active_leases_remaining=0,
        transport_clean=True,
        claimed_shutdown_outcome="Clean",
        native_requested=True,
        native_executed=True,
        evidence_paths=[
            REPO_ROOT / "docs/planning/artifacts/gw2_3c_r1_qualification.json",
            REPO_ROOT / "docs/planning/artifacts/gw2_3c_r1_soak_1800s.json",
        ],
    )


# ---------------------------------------------------------------------------
# 1. Traceability Matrix & Committed Evidence Integrity
# ---------------------------------------------------------------------------


def test_gw2_4_traceability_matrix_completeness_and_statuses() -> None:
    """All 17 GW2.4 contract areas must be explicitly classified with valid statuses."""
    matrix_path = REPO_ROOT / "docs/planning/GW2_4_CONFORMANCE_TRACEABILITY.md"
    assert matrix_path.is_file()
    content = matrix_path.read_text(encoding="utf-8")

    rows = re.findall(
        r"^\|\s*\*\*(\d+)\*\*\s*\|.*\|\s*\*\*([A-Z_]+)\*\*\s*\|$",
        content,
        flags=re.MULTILINE,
    )
    area_numbers = [int(num) for num, _ in rows]
    assert area_numbers == list(range(1, 18)), f"Expected areas 1..17, found {area_numbers}"
    for num, status in rows:
        assert status in VALID_TRACEABILITY_STATUSES, f"Area {num} invalid status {status!r}"
        assert status != "FAIL", f"Area {num} unexpectedly classified as FAIL"


def test_gw2_4_committed_r1_qualification_and_soak_artifacts_verify_cleanly() -> None:
    """Committed GW2.3-C R1 differential and 1,800s soak artifacts must satisfy strict gates."""
    qual_path = REPO_ROOT / "docs/planning/artifacts/gw2_3c_r1_qualification.json"
    soak_path = REPO_ROOT / "docs/planning/artifacts/gw2_3c_r1_soak_1800s.json"
    assert qual_path.is_file() and soak_path.is_file()

    qual_data = json.loads(qual_path.read_text(encoding="utf-8"))
    st_q, fails_q, partial_q = evaluate_qualification_result(
        qual_data, min_expected_cases=71, min_stress_ops=160_000, min_soak_seconds=1800.0
    )
    assert fails_q == []
    assert st_q == "PARTIAL"
    assert partial_q == ["soak: continuous 1800s soak not executed in this mode"]

    soak_data = json.loads(soak_path.read_text(encoding="utf-8"))
    st_s, fails_s, partial_s = evaluate_qualification_result(
        soak_data, min_stress_ops=0, min_soak_seconds=1800.0
    )
    assert st_s == "PASS"
    assert fails_s == []
    assert partial_s == []
    assert soak_data["soak"]["actual_duration_s"] >= 1800.0
    assert soak_data["soak"]["unexpected_failures"] == 0
    assert soak_data["soak"]["samples_collected"] == 180


def test_gw2_4_decision_packets_exist_and_stay_read_only() -> None:
    """WP-09 and WP-10 decision packets must exist and explicitly disclaim runtime redesign."""
    p_fail = REPO_ROOT / "docs/planning/GW2_4_DEFERRED_CORE_FAILURE_ACCOUNTING.md"
    p_ffi = REPO_ROOT / "docs/planning/GW2_4_STATEFUL_FFI_DECISION_PACKET.md"
    assert p_fail.is_file() and p_ffi.is_file()
    assert "NO CORE REDESIGN IMPLEMENTED" in p_fail.read_text(encoding="utf-8")
    assert "NO STATEFUL FFI IMPLEMENTED" in p_ffi.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 2. Executable Core Conformance Verification
# ---------------------------------------------------------------------------


def test_gw2_4_supervisor_lifecycle_and_drain_reconciliation() -> None:
    """Verify Core supervisor lifecycle, idempotent lease release, and drain conservation."""

    async def _run() -> None:
        controller = AdmissionController(max_concurrent_connections=2, max_connections_per_tenant=2)
        coordinator = InstanceDrainCoordinator(
            controller=controller,
            policy=DrainPolicy(grace_period=0.2, force_close_timeout=0.2),
        )
        ctx = VerifiedConnectionContext(
            provider_id="synthetic",
            tenant_id="tenant-a",
            connection_id="conn-gw24-drain-1",
            call_id="call-1",
            allowed_scopes=("synthetic:connect",),
        )
        sup: ConnectionSupervisor = await coordinator.admit_connection(ctx)
        assert sup.state == ConnectionState.ADMITTED
        assert controller.snapshot().active_connections == 1

        outcome = await sup.close(reason=TerminalReason.NORMAL)
        assert outcome.state == ConnectionState.CLOSED
        assert outcome.reason == TerminalReason.NORMAL
        assert sup.state.is_terminal
        assert controller.snapshot().active_connections == 0

        report = await coordinator.drain()
        assert coordinator.state == InstanceDrainState.STOPPED
        assert (
            report.graceful_completions + report.force_closed + report.unresolved_connections
            == report.initial_connections
        )
        assert report.unresolved_connections == 0
        assert report.active_leases_remaining == 0

    asyncio.run(_run())


def test_gw2_4_backend_selection_and_no_silent_fallback() -> None:
    """Default backend must remain 'python', 'auto' must be rejected, and no silent fallback."""
    py_be = get_validation_backend()
    assert py_be.backend_name == "python"

    with pytest.raises(ValueError, match="Unsupported validation backend"):
        get_validation_backend("auto")  # type: ignore[arg-type]

    info = get_backend_info("native")
    if not info.native_available:
        with pytest.raises(NativeBackendUnavailableError):
            get_validation_backend("native")
    else:
        nat_be = get_validation_backend("native")
        assert nat_be.backend_name == "native"


# ---------------------------------------------------------------------------
# 3. Nine Mandatory GW2.4 Conformance Negative Controls
# ---------------------------------------------------------------------------


def test_gw2_4_positive_baseline_bundle_passes() -> None:
    ok, errs = evaluate_conformance_gate(_valid_bundle())
    assert ok and errs == []


def test_gw2_4_neg1_matching_wrong_results_fail() -> None:
    """Negative control 1: Both implementations returning the same wrong result must FAIL."""
    exp = ExpectedOutcome(expect_ok=True, expected_value="tenant-a")
    py_wrong = ObservedOutcome(ok=True, value="tenant-wrong", executed_backend="python")
    nat_wrong = ObservedOutcome(ok=True, value="tenant-wrong", executed_backend="native")
    cls, errs = classify_differential(exp, py_wrong, nat_wrong)
    assert cls == "EXECUTION_FAILURE"
    assert len(errs) == 2


def test_gw2_4_neg2_missing_operations_fail() -> None:
    """Negative control 2: Missing corpus cases or insufficient stress ops must FAIL."""
    qual_data = json.loads(
        (REPO_ROOT / "docs/planning/artifacts/gw2_3c_r1_qualification.json").read_text(
            encoding="utf-8"
        )
    )
    qual_data["differential"]["total_cases"] = 40
    st, fails, _ = evaluate_qualification_result(qual_data, min_expected_cases=71)
    assert st == "FAIL" and any("total_cases" in f for f in fails)


def test_gw2_4_neg3_wrong_state_transitions_fail() -> None:
    """Negative control 3: Illegal lifecycle state transition must FAIL."""
    bad = ConformanceBundle(
        **{
            **_valid_bundle().__dict__,
            "transition_log": [
                (ConnectionState.NEW, ConnectionState.ACTIVE),
                (ConnectionState.CLOSED, ConnectionState.ACTIVE),
            ],
        }
    )
    ok, errs = evaluate_conformance_gate(bad)
    assert not ok and len(errs) == 2 and all("illegal_transition" in e for e in errs)


def test_gw2_4_neg4_wrong_exception_classification_fails() -> None:
    """Negative control 4: Wrong exception class or non-None __cause__ must FAIL."""
    exp = ExpectedOutcome(
        expect_ok=False, expected_exc_type="InvalidIdentityError", expected_field_name="tenant_id"
    )
    py_obs = ObservedOutcome(
        ok=False,
        exc_type="InvalidIdentityError",
        field_name="tenant_id",
        cause_is_none=True,
        executed_backend="python",
    )
    nat_wrong = ObservedOutcome(
        ok=False,
        exc_type="ValueError",
        field_name=None,
        cause_is_none=False,
        executed_backend="native",
    )
    cls, errs = classify_differential(exp, py_obs, nat_wrong)
    assert cls == "EXECUTION_FAILURE"
    assert errs


def test_gw2_4_neg5_unexpected_fallback_fails() -> None:
    """Negative control 5: Silent fallback when native execution was requested must FAIL."""
    bad = ConformanceBundle(**{**_valid_bundle().__dict__, "native_executed": False})
    ok, errs = evaluate_conformance_gate(bad)
    assert not ok and any("unexpected_fallback" in e for e in errs)


def test_gw2_4_neg6_incomplete_cleanup_fails() -> None:
    """Negative control 6: Closed/ConfirmedClean with active cleanup or lease must FAIL."""
    bad = ConformanceBundle(
        **{**_valid_bundle().__dict__, "outstanding_cleanups": 1, "lease_active": True}
    )
    ok, errs = evaluate_conformance_gate(bad)
    assert not ok and len(errs) == 2 and all("incomplete_cleanup" in e for e in errs)


def test_gw2_4_neg7_missing_reconciliation_fails() -> None:
    """Negative control 7: Unreconciled drain counters must FAIL."""
    bad = ConformanceBundle(
        **{**_valid_bundle().__dict__, "initial_connections": 5, "graceful_completions": 2}
    )
    ok, errs = evaluate_conformance_gate(bad)
    assert not ok and any("missing_reconciliation" in e for e in errs)


def test_gw2_4_neg8_wrong_shutdown_classification_fails() -> None:
    """Negative control 8: Claiming Clean shutdown with unresolved/dirty inventories must FAIL."""
    bad = ConformanceBundle(
        **{
            **_valid_bundle().__dict__,
            "initial_connections": 4,
            "unresolved_connections": 1,
            "claimed_shutdown_outcome": "Clean",
        }
    )
    ok, errs = evaluate_conformance_gate(bad)
    assert not ok and any("wrong_shutdown_classification" in e for e in errs)


def test_gw2_4_neg9_missing_evidence_fails() -> None:
    """Negative control 9: Missing artifact file or unavailable provenance must FAIL."""
    bad = ConformanceBundle(
        **{
            **_valid_bundle().__dict__,
            "evidence_paths": [REPO_ROOT / "docs/planning/artifacts/nonexistent_evidence.json"],
        }
    )
    ok, errs = evaluate_conformance_gate(bad)
    assert not ok and any("missing_evidence" in e for e in errs)

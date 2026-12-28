"""GW2.4-R1 bounded conformance harness, evidence-integrity checks, and negative controls.

Verifies:
1. Authoritative 17-area conformance traceability matrix completeness, valid statuses,
   and exact 1:1 reconciliation between the 17-row table and Section 3 summary counts.
2. Committed GW2.3-C R1 qualification and 1,800-second soak artifacts against the strict
   fail-closed evaluator (schema, provenance, SHA-256 digest format, case inventory,
   reconciliation, duration, subprocess exits, and per-metric OS resource status).
3. Non-vacuous Python Core contract tests (explicitly Python-only, NOT cross-language
   differential): active connections at drain initiation, graceful completion, forced
   closure, unresolved non-cooperative worker timeout, lease reconciliation, cleanup
   failure outcome, and fail-closed backend selection without silent fallback.
4. Comprehensive red-first negative controls proving that defective implementations
   fail conformance (disconnected transitions, empty history, wrong initial/final state,
   repeated terminal transitions, mixed connection IDs, negative/bool/mutually-compensating
   or out-of-bounds counters, unknown shutdown outcomes, Clean claimed with dirty/unresolved
   or missing observations, malformed/unrelated/stale/incomplete evidence, per-metric
   resource failure, matching wrong results, missing ops, wrong exception class, and
   unexpected fallback).
"""

from __future__ import annotations

import asyncio
import json
import pathlib
import re
from dataclasses import dataclass
from typing import Any, Literal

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
    LifecyclePolicy,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]

VALID_TRACEABILITY_STATUSES = {"PASS", "PARTIAL", "NOT_APPLICABLE", "NOT_RUN", "FAIL"}
VALID_SHUTDOWN_OUTCOMES = {"Clean", "Unresolved", "TimedOut", "Failed"}
EXPECTED_HARNESS_REVISIONS = {"gw2.3c-r1-integrity"}
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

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


def _require_non_neg_int(value: Any, name: str, errors: list[str]) -> int | None:
    """Reject bool (subclass of int), non-int, or negative integers."""
    if isinstance(value, bool) or not isinstance(value, int):
        errors.append(f"invalid_counter_type: {name}={value!r} (type={type(value).__name__})")
        return None
    if value < 0:
        errors.append(f"negative_counter: {name}={value} < 0")
        return None
    return int(value)


def _validate_evidence_artifact(path: pathlib.Path, errors: list[str]) -> None:
    """Validate artifact existence, JSON schema, provenance, digests, and qualification status."""
    if not path.is_file():
        errors.append(f"missing_evidence: artifact does not exist ({path.name})")
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"malformed_evidence: {path.name} ({type(exc).__name__})")
        return
    if not isinstance(data, dict):
        errors.append(f"malformed_evidence: {path.name} root is not a JSON object")
        return

    harness_rev = data.get("harness_revision")
    if harness_rev not in EXPECTED_HARNESS_REVISIONS:
        errors.append(
            f"stale_or_incompatible_evidence: {path.name} harness_revision={harness_rev!r}"
        )
        return

    mode = data.get("mode")
    if mode not in {"ci", "full", "soak"}:
        errors.append(f"incompatible_evidence: {path.name} unsupported mode={mode!r}")
        return

    prov = data.get("provenance")
    if not isinstance(prov, dict):
        errors.append(f"incomplete_evidence: {path.name} missing provenance object")
        return
    for req_prov in ("os", "python_version", "native_package_version", "imported_native_path"):
        if not prov.get(req_prov):
            errors.append(f"incomplete_evidence: {path.name} missing provenance.{req_prov}")
    if prov.get("binding_contract_version") != "1.0" or prov.get("core_contract_version") != "1.0":
        errors.append(f"incompatible_evidence: {path.name} contract version mismatch")
    for digest_key in ("base_wheel_sha256", "native_wheel_sha256"):
        digest_val = prov.get(digest_key)
        if not isinstance(digest_val, str) or not SHA256_HEX_RE.match(digest_val):
            errors.append(f"invalid_evidence_digest: {path.name} {digest_key}={digest_val!r}")

    if mode == "soak":
        st, fails, partials = evaluate_qualification_result(
            data, min_stress_ops=0, min_soak_seconds=1800.0
        )
        if st != "PASS" or fails or partials:
            errors.append(
                f"invalid_soak_evidence: {path.name} status={st} fails={fails} partials={partials}"
            )
    else:
        min_stress = 10_000 if mode == "ci" else 160_000
        st, fails, partials = evaluate_qualification_result(
            data, min_expected_cases=71, min_stress_ops=min_stress, min_soak_seconds=1800.0
        )
        unexpected_partials = [
            p for p in partials if p != "soak: continuous 1800s soak not executed in this mode"
        ]
        if st == "FAIL" or fails or unexpected_partials:
            errors.append(
                f"invalid_qualification_evidence: {path.name} status={st} "
                f"fails={fails} unexpected_partials={unexpected_partials}"
            )


@dataclass(frozen=True)
class ConformanceBundle:
    """Structured input to the GW2.4-R1 conformance gate evaluator."""

    transition_log: list[tuple[str, ConnectionState, ConnectionState]]
    final_state: ConnectionState
    termination_confirmed_clean: bool
    outstanding_cleanups: Any
    lease_active: bool
    max_concurrent_connections: Any
    initial_connections: Any
    graceful_completions: Any
    force_closed: Any
    unresolved_connections: Any
    failed_outcomes: Any
    active_leases_remaining: Any
    transport_clean: bool
    drain_report_observed: bool
    transport_inventory_observed: bool
    claimed_shutdown_outcome: str
    native_requested: bool
    native_executed: bool
    evidence_paths: list[pathlib.Path]
    history_kind: Literal["complete", "partial"] = "complete"


def evaluate_conformance_gate(bundle: ConformanceBundle) -> tuple[bool, list[str]]:
    """Fail-closed GW2.4-R1 conformance evaluator covering continuity, accounting, shutdown, and evidence."""
    errors: list[str] = []

    # 1. Lifecycle continuity & identity consistency.
    if bundle.history_kind not in ("complete", "partial"):
        errors.append(f"invalid_history_kind: {bundle.history_kind!r}")
    if not bundle.transition_log:
        if bundle.history_kind == "complete":
            errors.append("empty_transition_history: complete lifecycle cannot have empty history")
    else:
        seen_conn_ids = {cid for cid, _, _ in bundle.transition_log}
        if len(seen_conn_ids) != 1 or "" in seen_conn_ids:
            errors.append(f"mixed_or_empty_connection_ids: {sorted(seen_conn_ids)!r}")

        first_src = bundle.transition_log[0][1]
        if bundle.history_kind == "complete" and first_src != ConnectionState.NEW:
            errors.append(f"invalid_initial_state: expected NEW, got {first_src.value}")

        prev_dst: ConnectionState | None = None
        seen_terminal = False
        visited_states: set[ConnectionState] = set()
        for idx, (_, src, dst) in enumerate(bundle.transition_log):
            if seen_terminal:
                errors.append(
                    f"post_terminal_transition: index={idx} {src.value} -> {dst.value} after terminal state"
                )
            if prev_dst is not None and src != prev_dst:
                errors.append(
                    f"disconnected_transition: index={idx} expected src={prev_dst.value}, got {src.value}"
                )
            if (src, dst) not in LEGAL_TRANSITIONS:
                errors.append(f"illegal_transition: {src.value} -> {dst.value}")
            visited_states.add(src)
            visited_states.add(dst)
            if dst.is_terminal:
                seen_terminal = True
            prev_dst = dst

        last_dst = bundle.transition_log[-1][2]
        if last_dst != bundle.final_state:
            errors.append(
                f"final_state_mismatch: last_dst={last_dst.value} != final_state={bundle.final_state.value}"
            )
        if bundle.history_kind == "complete":
            if not bundle.final_state.is_terminal:
                errors.append(
                    f"incomplete_final_state: complete lifecycle ended in non-terminal {bundle.final_state.value}"
                )
            if bundle.final_state == ConnectionState.CLOSED and (
                ConnectionState.CLOSING not in visited_states
                or ConnectionState.ADMITTED not in visited_states
            ):
                errors.append(
                    "missing_mandatory_transitions: CLOSED requires ADMITTED and CLOSING states"
                )

    # 2. Strict accounting integrity (reject bools, negatives, compensating invalid values, out-of-bounds).
    max_conn = _require_non_neg_int(
        bundle.max_concurrent_connections, "max_concurrent_connections", errors
    )
    out_cleanups = _require_non_neg_int(bundle.outstanding_cleanups, "outstanding_cleanups", errors)
    init_c = _require_non_neg_int(bundle.initial_connections, "initial_connections", errors)
    graceful_c = _require_non_neg_int(bundle.graceful_completions, "graceful_completions", errors)
    force_c = _require_non_neg_int(bundle.force_closed, "force_closed", errors)
    unresolved_c = _require_non_neg_int(
        bundle.unresolved_connections, "unresolved_connections", errors
    )
    failed_c = _require_non_neg_int(bundle.failed_outcomes, "failed_outcomes", errors)
    leases_c = _require_non_neg_int(
        bundle.active_leases_remaining, "active_leases_remaining", errors
    )

    # 3. Cleanup & lease ownership invariant for Closed / ConfirmedClean.
    if bundle.final_state == ConnectionState.CLOSED or bundle.termination_confirmed_clean:
        if out_cleanups is not None and out_cleanups != 0:
            errors.append(f"incomplete_cleanup: outstanding_cleanups={out_cleanups} != 0")
        if bundle.lease_active:
            errors.append("incomplete_cleanup: lease_active=True on closed/clean connection")

    # 4. Semantic conservation & authoritative inventory bounds.
    if None not in (init_c, graceful_c, force_c, unresolved_c):
        assert init_c is not None and graceful_c is not None
        assert force_c is not None and unresolved_c is not None
        if graceful_c + force_c + unresolved_c != init_c:
            errors.append(
                f"missing_reconciliation: {graceful_c}+{force_c}+{unresolved_c} != {init_c}"
            )
    if max_conn is not None:
        if max_conn == 0:
            errors.append("invalid_inventory_bound: max_concurrent_connections must be >= 1")
        if init_c is not None and init_c > max_conn:
            errors.append(
                f"inventory_bound_exceeded: initial_connections={init_c} > max={max_conn}"
            )
        if leases_c is not None and leases_c > max_conn:
            errors.append(
                f"inventory_bound_exceeded: active_leases_remaining={leases_c} > max={max_conn}"
            )
    if failed_c is not None and init_c is not None and failed_c > init_c:
        errors.append(
            f"impossible_inventory: failed_outcomes={failed_c} > initial_connections={init_c}"
        )

    # 5. Shutdown classification truthfulness (preserves existing Failed/ConfirmedClean semantics).
    if bundle.claimed_shutdown_outcome not in VALID_SHUTDOWN_OUTCOMES:
        errors.append(f"unknown_shutdown_classification: {bundle.claimed_shutdown_outcome!r}")
    elif bundle.claimed_shutdown_outcome == "Clean":
        if not bundle.drain_report_observed or not bundle.transport_inventory_observed:
            errors.append(
                "missing_mandatory_observations: Clean requires drain_report_observed and transport_inventory_observed"
            )
        if (
            (unresolved_c is not None and unresolved_c != 0)
            or (leases_c is not None and leases_c != 0)
            or (out_cleanups is not None and out_cleanups != 0)
            or (failed_c is not None and failed_c != 0)
            or not bundle.transport_clean
        ):
            errors.append(
                "wrong_shutdown_classification: Clean claimed with "
                f"unresolved={unresolved_c}, leases={leases_c}, "
                f"cleanups={out_cleanups}, failed={failed_c}, "
                f"transport_clean={bundle.transport_clean}"
            )

    # 6. No silent fallback when native execution is requested.
    if bundle.native_requested and not bundle.native_executed:
        errors.append("unexpected_fallback: native backend requested but not executed")

    # 7. Real artifact schema, provenance, digest, and qualification status validation.
    if not bundle.evidence_paths:
        errors.append("missing_evidence: no evidence paths supplied")
    for p in bundle.evidence_paths:
        _validate_evidence_artifact(p, errors)

    return len(errors) == 0, errors


def _valid_bundle() -> ConformanceBundle:
    cid = "conn-gw24-valid-1"
    return ConformanceBundle(
        transition_log=[
            (cid, ConnectionState.NEW, ConnectionState.AUTHENTICATING),
            (cid, ConnectionState.AUTHENTICATING, ConnectionState.ADMITTED),
            (cid, ConnectionState.ADMITTED, ConnectionState.ACTIVE),
            (cid, ConnectionState.ACTIVE, ConnectionState.CLOSING),
            (cid, ConnectionState.CLOSING, ConnectionState.CLOSED),
        ],
        final_state=ConnectionState.CLOSED,
        termination_confirmed_clean=True,
        outstanding_cleanups=0,
        lease_active=False,
        max_concurrent_connections=10,
        initial_connections=3,
        graceful_completions=2,
        force_closed=1,
        unresolved_connections=0,
        failed_outcomes=0,
        active_leases_remaining=0,
        transport_clean=True,
        drain_report_observed=True,
        transport_inventory_observed=True,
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


def test_gw2_4_traceability_matrix_completeness_and_summary_reconciliation() -> None:
    """All 17 GW2.4 contract areas must have valid statuses and match Section 3 summary counts 1:1."""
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
    counts: dict[str, int] = {}
    for num, status in rows:
        assert status in VALID_TRACEABILITY_STATUSES, f"Area {num} invalid status {status!r}"
        assert status != "FAIL", f"Area {num} unexpectedly classified as FAIL"
        counts[status] = counts.get(status, 0) + 1

    # Programmatically verify Section 3 summary counts match the 17-row table 1:1.
    assert f"**`PASS` (`{counts.get('PASS', 0)} / 17`):**" in content
    assert f"**`PARTIAL` (`{counts.get('PARTIAL', 0)} / 17`):**" in content
    assert f"**`NOT_APPLICABLE` (`{counts.get('NOT_APPLICABLE', 0)} / 17`):**" in content


def test_gw2_4_committed_r1_qualification_and_soak_artifacts_verify_cleanly() -> None:
    """Committed GW2.3-C R1 differential and 1,800s soak artifacts must satisfy strict gates."""
    qual_path = REPO_ROOT / "docs/planning/artifacts/gw2_3c_r1_qualification.json"
    soak_path = REPO_ROOT / "docs/planning/artifacts/gw2_3c_r1_soak_1800s.json"
    errors: list[str] = []
    _validate_evidence_artifact(qual_path, errors)
    _validate_evidence_artifact(soak_path, errors)
    assert errors == []

    soak_data = json.loads(soak_path.read_text(encoding="utf-8"))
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
# 2. Non-Vacuous Python Core Contract Tests (Explicitly Python-Only, NOT Cross-Language Diff)
# ---------------------------------------------------------------------------


def test_python_core_drain_active_graceful_and_forced_closure_reconciliation() -> None:
    """Python Core contract: active connections at drain initiation, graceful + forced closure, lease reconciliation."""

    async def _run() -> None:
        controller = AdmissionController(max_concurrent_connections=4, max_connections_per_tenant=4)
        coordinator = InstanceDrainCoordinator(
            controller=controller,
            policy=DrainPolicy(grace_period=0.08, force_close_timeout=0.3),
            supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.2),
        )

        # Connection 1: Active at drain initiation; finishes gracefully within grace_period.
        ctx1 = VerifiedConnectionContext(
            provider_id="synthetic",
            tenant_id="tenant-a",
            connection_id="conn-graceful-1",
            call_id="call-g1",
            allowed_scopes=("synthetic:connect",),
        )
        sup1: ConnectionSupervisor = await coordinator.admit_connection(ctx1)
        graceful_release = asyncio.Event()

        async def _graceful_worker() -> None:
            await graceful_release.wait()

        await sup1.start(_graceful_worker)
        assert sup1.state == ConnectionState.ACTIVE

        # Connection 2: Active at drain initiation; stays open past grace_period and is force-closed cleanly.
        ctx2 = VerifiedConnectionContext(
            provider_id="synthetic",
            tenant_id="tenant-a",
            connection_id="conn-forced-2",
            call_id="call-f2",
            allowed_scopes=("synthetic:connect",),
        )
        sup2: ConnectionSupervisor = await coordinator.admit_connection(ctx2)

        async def _cooperative_waiter() -> None:
            await asyncio.sleep(10.0)

        await sup2.start(_cooperative_waiter)
        assert sup2.state == ConnectionState.ACTIVE
        assert controller.snapshot().active_connections == 2

        async def _trigger_graceful() -> None:
            await asyncio.sleep(0.02)
            graceful_release.set()

        helper = asyncio.create_task(_trigger_graceful())
        report = await coordinator.drain()
        await helper

        assert coordinator.state == InstanceDrainState.STOPPED
        assert report.initial_connections == 2
        assert report.graceful_completions == 1
        assert report.force_closed == 1
        assert report.unresolved_connections == 0
        assert report.active_leases_remaining == 0
        assert controller.snapshot().active_connections == 0
        assert (
            report.graceful_completions + report.force_closed + report.unresolved_connections
            == report.initial_connections
        )

    asyncio.run(_run())


def test_python_core_drain_unresolved_cleanup_failure_outcome() -> None:
    """Python Core contract: cleanup failure produces FAILED outcome and is counted unresolved at drain."""

    async def _run() -> None:
        controller = AdmissionController(max_concurrent_connections=2, max_connections_per_tenant=2)
        coordinator = InstanceDrainCoordinator(
            controller=controller,
            policy=DrainPolicy(grace_period=0.05, force_close_timeout=0.2),
            supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.15),
        )
        ctx = VerifiedConnectionContext(
            provider_id="synthetic",
            tenant_id="tenant-b",
            connection_id="conn-fail-cleanup-1",
            call_id="call-fc1",
            allowed_scopes=("synthetic:connect",),
        )
        sup: ConnectionSupervisor = await coordinator.admit_connection(ctx)

        async def _failing_cleanup() -> None:
            raise RuntimeError("simulated cleanup error")

        async def _idle_worker() -> None:
            await asyncio.sleep(10.0)

        sup.register_resource(_failing_cleanup)
        await sup.start(_idle_worker)

        report = await coordinator.drain()
        assert coordinator.state == InstanceDrainState.STOPPED
        assert report.initial_connections == 1
        assert report.failed_outcomes == 1
        assert report.unresolved_connections == 1
        assert report.graceful_completions == 0
        assert report.force_closed == 0
        assert report.active_leases_remaining == 0
        assert controller.snapshot().active_connections == 0

    asyncio.run(_run())


def test_python_core_backend_selection_and_no_silent_fallback() -> None:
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
# 3. GW2.4-R1 Red-First Conformance Negative Controls
# ---------------------------------------------------------------------------


def test_gw2_4_positive_baseline_bundle_passes() -> None:
    ok, errs = evaluate_conformance_gate(_valid_bundle())
    assert ok and errs == []


def test_gw2_4_neg_disconnected_lifecycle_transitions_fail() -> None:
    """Individually legal transitions that skip required intermediate states must FAIL."""
    cid = "conn-disc"
    bad = ConformanceBundle(
        **{
            **_valid_bundle().__dict__,
            "transition_log": [
                (cid, ConnectionState.NEW, ConnectionState.AUTHENTICATING),
                (cid, ConnectionState.ACTIVE, ConnectionState.CLOSING),
                (cid, ConnectionState.CLOSING, ConnectionState.CLOSED),
            ],
        }
    )
    ok, errs = evaluate_conformance_gate(bad)
    assert not ok and any("disconnected_transition" in e for e in errs)


def test_gw2_4_neg_empty_history_and_wrong_initial_final_state_fail() -> None:
    """Empty history, wrong initial state, and final-state mismatch must all FAIL."""
    b = _valid_bundle()
    ok_e, errs_e = evaluate_conformance_gate(
        ConformanceBundle(**{**b.__dict__, "transition_log": []})
    )
    assert not ok_e and any("empty_transition_history" in e for e in errs_e)

    cid = "conn-init"
    ok_i, errs_i = evaluate_conformance_gate(
        ConformanceBundle(
            **{
                **b.__dict__,
                "transition_log": [
                    (cid, ConnectionState.ADMITTED, ConnectionState.ACTIVE),
                    (cid, ConnectionState.ACTIVE, ConnectionState.CLOSING),
                    (cid, ConnectionState.CLOSING, ConnectionState.CLOSED),
                ],
            }
        )
    )
    assert not ok_i and any("invalid_initial_state" in e for e in errs_i)

    ok_f, errs_f = evaluate_conformance_gate(
        ConformanceBundle(**{**b.__dict__, "final_state": ConnectionState.FAILED})
    )
    assert not ok_f and any("final_state_mismatch" in e for e in errs_f)


def test_gw2_4_neg_mixed_connection_ids_and_post_terminal_transition_fail() -> None:
    """Histories combining multiple connection IDs or transitioning after terminal state must FAIL."""
    b = _valid_bundle()
    mixed = ConformanceBundle(
        **{
            **b.__dict__,
            "transition_log": [
                ("conn-1", ConnectionState.NEW, ConnectionState.AUTHENTICATING),
                ("conn-2", ConnectionState.AUTHENTICATING, ConnectionState.ADMITTED),
                ("conn-2", ConnectionState.ADMITTED, ConnectionState.CLOSING),
                ("conn-2", ConnectionState.CLOSING, ConnectionState.CLOSED),
            ],
        }
    )
    ok_m, errs_m = evaluate_conformance_gate(mixed)
    assert not ok_m and any("mixed_or_empty_connection_ids" in e for e in errs_m)

    cid = "conn-term"
    repeated = ConformanceBundle(
        **{
            **b.__dict__,
            "transition_log": [
                (cid, ConnectionState.NEW, ConnectionState.REJECTED),
                (cid, ConnectionState.REJECTED, ConnectionState.CLOSED),
            ],
        }
    )
    ok_r, errs_r = evaluate_conformance_gate(repeated)
    assert not ok_r and any("post_terminal_transition" in e for e in errs_r)


def test_gw2_4_neg_negative_bool_compensating_and_out_of_bounds_counters_fail() -> None:
    """Negative counters, bool-as-int, mutually compensating counters, and bound violations must FAIL."""
    b = _valid_bundle()
    # Mutually compensating negative counter: 4 + (-1) + 0 == 3
    ok_n, errs_n = evaluate_conformance_gate(
        ConformanceBundle(**{**b.__dict__, "graceful_completions": 4, "force_closed": -1})
    )
    assert not ok_n and any("negative_counter" in e for e in errs_n)

    # Boolean masquerading as int: True + True + False == 2
    ok_b, errs_b = evaluate_conformance_gate(
        ConformanceBundle(
            **{
                **b.__dict__,
                "initial_connections": 2,
                "graceful_completions": True,
                "force_closed": True,
                "unresolved_connections": False,
            }
        )
    )
    assert not ok_b and any("invalid_counter_type" in e for e in errs_b)

    # Exceeding authoritative max_concurrent_connections
    ok_o, errs_o = evaluate_conformance_gate(
        ConformanceBundle(
            **{
                **b.__dict__,
                "max_concurrent_connections": 2,
                "initial_connections": 3,
            }
        )
    )
    assert not ok_o and any("inventory_bound_exceeded" in e for e in errs_o)


def test_gw2_4_neg_unknown_and_dirty_clean_shutdown_classifications_fail() -> None:
    """Unknown shutdown outcomes and Clean with unresolved/failed/missing observations must FAIL."""
    b = _valid_bundle()
    ok_u, errs_u = evaluate_conformance_gate(
        ConformanceBundle(**{**b.__dict__, "claimed_shutdown_outcome": "OK"})
    )
    assert not ok_u and any("unknown_shutdown_classification" in e for e in errs_u)

    ok_f, errs_f = evaluate_conformance_gate(
        ConformanceBundle(
            **{**b.__dict__, "failed_outcomes": 1, "claimed_shutdown_outcome": "Clean"}
        )
    )
    assert not ok_f and any("wrong_shutdown_classification" in e for e in errs_f)

    ok_m, errs_m = evaluate_conformance_gate(
        ConformanceBundle(**{**b.__dict__, "transport_inventory_observed": False})
    )
    assert not ok_m and any("missing_mandatory_observations" in e for e in errs_m)


def test_gw2_4_neg_malformed_unrelated_and_stale_evidence_files_fail(
    tmp_path: pathlib.Path,
) -> None:
    """Existing but malformed, unrelated, or stale evidence JSON files must FAIL."""
    b = _valid_bundle()

    malformed = tmp_path / "malformed.json"
    malformed.write_text("{bad json", encoding="utf-8")
    ok1, errs1 = evaluate_conformance_gate(
        ConformanceBundle(**{**b.__dict__, "evidence_paths": [malformed]})
    )
    assert not ok1 and any("malformed_evidence" in e for e in errs1)

    unrelated = tmp_path / "unrelated.json"
    unrelated.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    ok2, errs2 = evaluate_conformance_gate(
        ConformanceBundle(**{**b.__dict__, "evidence_paths": [unrelated]})
    )
    assert not ok2 and any("stale_or_incompatible_evidence" in e for e in errs2)

    stale = tmp_path / "stale.json"
    stale.write_text(
        json.dumps({"harness_revision": "gw2.3c-old", "mode": "full", "provenance": {}}),
        encoding="utf-8",
    )
    ok3, errs3 = evaluate_conformance_gate(
        ConformanceBundle(**{**b.__dict__, "evidence_paths": [stale]})
    )
    assert not ok3 and any("stale_or_incompatible_evidence" in e for e in errs3)


def test_gw2_4_neg_per_metric_resource_failure_and_core_controls_fail() -> None:
    """Individual failed/missing resource metrics, matching wrong results, wrong exc, fallback, and cleanup fail."""
    # Per-metric resource failure: status='measured' with os_threads=None must FAIL.
    qual_data = json.loads(
        (REPO_ROOT / "docs/planning/artifacts/gw2_3c_r1_qualification.json").read_text(
            encoding="utf-8"
        )
    )
    qual_data["stress"]["end_resources"]["os_threads"] = None
    st, fails, _ = evaluate_qualification_result(qual_data)
    assert st == "FAIL" and any("os_threads is None" in f for f in fails)

    # Matching wrong results must FAIL.
    exp_ok = ExpectedOutcome(expect_ok=True, expected_value="tenant-a")
    cls1, errs1 = classify_differential(
        exp_ok,
        ObservedOutcome(ok=True, value="WRONG", executed_backend="python"),
        ObservedOutcome(ok=True, value="WRONG", executed_backend="native"),
    )
    assert cls1 == "EXECUTION_FAILURE" and len(errs1) == 2

    # Wrong exception class must FAIL.
    exp_err = ExpectedOutcome(
        expect_ok=False, expected_exc_type="InvalidIdentityError", expected_field_name="tenant_id"
    )
    cls2, errs2 = classify_differential(
        exp_err,
        ObservedOutcome(
            ok=False,
            exc_type="InvalidIdentityError",
            field_name="tenant_id",
            executed_backend="python",
        ),
        ObservedOutcome(
            ok=False,
            exc_type="ValueError",
            field_name=None,
            cause_is_none=False,
            executed_backend="native",
        ),
    )
    assert cls2 == "EXECUTION_FAILURE" and errs2

    # Unexpected fallback & incomplete cleanup must FAIL.
    b = _valid_bundle()
    ok_fb, errs_fb = evaluate_conformance_gate(
        ConformanceBundle(**{**b.__dict__, "native_executed": False})
    )
    assert not ok_fb and any("unexpected_fallback" in e for e in errs_fb)

    ok_cl, errs_cl = evaluate_conformance_gate(
        ConformanceBundle(**{**b.__dict__, "outstanding_cleanups": 1, "lease_active": True})
    )
    assert (
        not ok_cl
        and sum("incomplete_cleanup" in e for e in errs_cl) == 2
        and any("wrong_shutdown_classification" in e for e in errs_cl)
    )

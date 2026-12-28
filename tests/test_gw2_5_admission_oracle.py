"""WP-09 Negative-Control Tests for the Independent Stateful Admission Qualification Oracle."""

from __future__ import annotations

from typing import Any

from tools.qualify_gw2_5_stateful_admission import (
    AdmissionExpected,
    AdmissionObserved,
    classify_admission_differential,
    evaluate_stateful_qualification,
)


def _measured_res() -> dict[str, Any]:
    return {
        "status": "measured",
        "current_rss_mb": 34.0,
        "peak_rss_mb": 36.0,
        "os_threads": 5,
        "python_threads": 1,
        "handles_or_fds": 180,
        "cpu_seconds": 1.5,
        "metric_statuses": {
            "current_rss_mb": "measured",
            "peak_rss_mb": "measured",
            "os_threads": "measured",
            "python_threads": "measured",
            "handles_or_fds": "measured",
            "cpu_seconds": "measured",
        },
    }


def _valid_stateful_payload() -> dict[str, Any]:
    m = _measured_res()
    return {
        "mode": "full",
        "provenance": {
            "native_available": True,
            "experimental_admission_contract_version": "0.1-experimental",
            "imported_native_path": "/venv/lib/python3.12/site-packages/_kaiwen_gateway_native.so",
        },
        "differential": {
            "total_cases": 14,
            "passed": True,
            "counts": {
                "EXACT_PARITY": 14,
                "SEMANTIC_PARITY": 0,
                "DOCUMENTED_INTENTIONAL_DIFFERENCE": 0,
                "UNEXPECTED_DIFFERENCE": 0,
                "EXECUTION_FAILURE": 0,
                "UNVERIFIED": 0,
            },
        },
        "stress": {
            "attempted_operations": 120_000,
            "expected_successes": 90_000,
            "expected_rejections": 30_000,
            "unexpected_failures": 0,
            "final_active_reservations": 0,
            "final_owned_leases": 0,
            "subprocess_attempted": 6,
            "subprocess_clean_exits": 6,
            "start_resources": m,
            "end_resources": m,
        },
        "performance": {"unexpected_exceptions": 0, "workloads": {"snapshot": {}}},
        "soak": {
            "actual_duration_s": 1800.2,
            "attempted_operations": 5_000_000,
            "expected_successes": 4_500_000,
            "expected_rejections": 500_000,
            "unexpected_failures": 0,
            "final_active_reservations": 0,
            "final_owned_leases": 0,
            "subprocess_attempted": 30,
            "subprocess_clean_exits": 30,
            "start_resources": m,
            "end_resources": m,
            "time_series": [{"elapsed_s": 10.0, "resources": m}],
        },
    }


def test_stateful_oracle_neg_matching_wrong_results_and_premature_release_fail() -> None:
    # Matching wrong results
    exp = AdmissionExpected(expect_ok=True, expected_value=(True, False), expected_active_after=0)
    cls, errs = classify_admission_differential(
        exp,
        AdmissionObserved(True, (True, True), None, "python", 0, 0),
        AdmissionObserved(True, (True, True), None, "native", 0, 0),
    )
    assert cls == "EXECUTION_FAILURE" and len(errs) == 2

    # Premature release / wrong remaining capacity
    exp_active = AdmissionExpected(
        expect_ok=True, expected_value=True, expected_active_after=1, expected_owned_after=1
    )
    cls_p, errs_p = classify_admission_differential(
        exp_active,
        AdmissionObserved(True, True, None, "python", 1, 1),
        AdmissionObserved(True, True, None, "native", 0, 0),
    )
    assert cls_p == "EXECUTION_FAILURE" and any("active_after" in e for e in errs_p)


def test_stateful_oracle_neg_fallback_missing_native_and_wrong_exception_fail() -> None:
    exp = AdmissionExpected(expect_ok=False, expected_exc_type="InvalidLeaseError")
    # Missing native execution -> UNVERIFIED
    cls_m, _ = classify_admission_differential(
        exp, AdmissionObserved(False, None, "InvalidLeaseError", "python", 0, 0), None
    )
    assert cls_m == "UNVERIFIED"

    # Silent fallback -> EXECUTION_FAILURE
    cls_fb, errs_fb = classify_admission_differential(
        exp,
        AdmissionObserved(False, None, "InvalidLeaseError", "python", 0, 0),
        AdmissionObserved(False, None, "InvalidLeaseError", "python", 0, 0),
    )
    assert cls_fb == "EXECUTION_FAILURE" and any("silent fallback" in e for e in errs_fb)

    # Wrong exception class -> EXECUTION_FAILURE
    cls_ex, errs_ex = classify_admission_differential(
        exp,
        AdmissionObserved(False, None, "InvalidLeaseError", "python", 0, 0),
        AdmissionObserved(False, None, "RuntimeError", "native", 0, 0),
    )
    assert cls_ex == "EXECUTION_FAILURE" and errs_ex


def test_stateful_evaluator_negative_controls_fail_closed() -> None:
    valid = _valid_stateful_payload()
    st, fails, partials = evaluate_stateful_qualification(valid)
    assert st == "PASS" and not fails and not partials

    # Unexplained active reservation after stress -> FAIL
    leaked = {**valid, "stress": {**valid["stress"], "final_active_reservations": 1}}
    st_l, fails_l, _ = evaluate_stateful_qualification(leaked)
    assert st_l == "FAIL" and any("final_active_reservations" in f for f in fails_l)

    # Incomplete reconciliation -> FAIL
    bad_rec = {**valid, "stress": {**valid["stress"], "expected_rejections": 1}}
    st_r, fails_r, _ = evaluate_stateful_qualification(bad_rec)
    assert st_r == "FAIL" and any("reconciliation mismatch" in f for f in fails_r)

    # Truncated soak -> FAIL
    trunc = {**valid, "soak": {**valid["soak"], "actual_duration_s": 60.0}}
    st_t, fails_t, _ = evaluate_stateful_qualification(trunc)
    assert st_t == "FAIL" and any("truncated duration" in f for f in fails_t)

    # Repo-checkout provenance -> FAIL
    bad_prov = {
        **valid,
        "provenance": {
            **valid["provenance"],
            "imported_native_path": "C:/repo/target/release/_kaiwen_gateway_native.pyd",
        },
    }
    st_p, fails_p, _ = evaluate_stateful_qualification(bad_prov)
    assert st_p == "FAIL" and any("site-packages" in f for f in fails_p)

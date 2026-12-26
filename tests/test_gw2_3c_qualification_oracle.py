"""GW2.3-C Negative-Control Tests for the Independent FFI Qualification Oracle (§17).

Proves that matching failures, incorrect values, wrong exception classes, missing
native execution, silent fallback, truncation, invalid type coercion, incorrect
normalization, and partial outputs NEVER classify as successful parity.
"""

from __future__ import annotations

from typing import Any

from tools.qualify_gw2_3c_ffi import (
    ExpectedOutcome,
    ObservedOutcome,
    classify_differential,
    evaluate_qualification_result,
)


def test_negative_control_matching_exceptions_when_success_expected_fails() -> None:
    exp = ExpectedOutcome(expect_ok=True, expected_value="tenant-1")
    both_err = ObservedOutcome(
        ok=False, exc_type="InvalidIdentityError", exc_msg="boom", executed_backend="python"
    )
    nat_err = ObservedOutcome(
        ok=False, exc_type="InvalidIdentityError", exc_msg="boom", executed_backend="native"
    )
    cls, errs = classify_differential(exp, both_err, nat_err)
    assert cls == "EXECUTION_FAILURE"
    assert len(errs) == 2


def test_negative_control_matching_incorrect_values_fails() -> None:
    exp = ExpectedOutcome(expect_ok=True, expected_value="tenant-1")
    py_wrong = ObservedOutcome(ok=True, value="WRONG", executed_backend="python")
    nat_wrong = ObservedOutcome(ok=True, value="WRONG", executed_backend="native")
    cls, errs = classify_differential(exp, py_wrong, nat_wrong)
    assert cls == "EXECUTION_FAILURE"
    assert len(errs) == 2


def test_negative_control_incorrect_exception_class_fails() -> None:
    exp = ExpectedOutcome(
        expect_ok=False, expected_exc_type="InvalidIdentityError", expected_field_name="tenant_id"
    )
    py_ok_err = ObservedOutcome(
        ok=False, exc_type="InvalidIdentityError", field_name="tenant_id", executed_backend="python"
    )
    nat_wrong_cls = ObservedOutcome(
        ok=False, exc_type="RuntimeError", field_name=None, executed_backend="native"
    )
    cls, errs = classify_differential(exp, py_ok_err, nat_wrong_cls)
    assert cls == "EXECUTION_FAILURE"
    assert errs


def test_negative_control_missing_native_execution_is_unverified() -> None:
    exp = ExpectedOutcome(expect_ok=True, expected_value="t-1")
    py_ok = ObservedOutcome(ok=True, value="t-1", executed_backend="python")
    cls, _ = classify_differential(exp, py_ok, None)
    assert cls == "UNVERIFIED"


def test_negative_control_unexpected_silent_fallback_fails() -> None:
    exp = ExpectedOutcome(expect_ok=True, expected_value="t-1")
    py_ok = ObservedOutcome(ok=True, value="t-1", executed_backend="python")
    nat_fell_back = ObservedOutcome(ok=True, value="t-1", executed_backend="python")
    cls, errs = classify_differential(exp, py_ok, nat_fell_back)
    assert cls == "EXECUTION_FAILURE"
    assert any("silent fallback" in e for e in errs)


def test_negative_control_truncated_input_or_output_fails() -> None:
    exp = ExpectedOutcome(expect_ok=True, expected_value="tenant-12345")
    py_ok = ObservedOutcome(ok=True, value="tenant-12345", executed_backend="python")
    nat_trunc = ObservedOutcome(ok=True, value="tenant-", executed_backend="native")
    cls, _ = classify_differential(exp, py_ok, nat_trunc)
    assert cls == "EXECUTION_FAILURE"


def test_negative_control_invalid_bool_type_coercion_fails() -> None:
    exp = ExpectedOutcome(
        expect_ok=False,
        expected_exc_type="CoreConfigurationError",
        expected_field_name="max_concurrent_connections",
    )
    py_rej = ObservedOutcome(
        ok=False,
        exc_type="CoreConfigurationError",
        field_name="max_concurrent_connections",
        executed_backend="python",
    )
    nat_coerced = ObservedOutcome(ok=True, value=1, executed_backend="native")
    cls, _ = classify_differential(exp, py_rej, nat_coerced)
    assert cls == "EXECUTION_FAILURE"


def test_negative_control_incorrect_normalization_fails() -> None:
    exp = ExpectedOutcome(
        expect_ok=False, expected_exc_type="InvalidIdentityError", expected_field_name="tenant_id"
    )
    py_rej = ObservedOutcome(
        ok=False, exc_type="InvalidIdentityError", field_name="tenant_id", executed_backend="python"
    )
    nat_stripped = ObservedOutcome(ok=True, value="tenant-1", executed_backend="native")
    cls, _ = classify_differential(exp, py_rej, nat_stripped)
    assert cls == "EXECUTION_FAILURE"


def test_negative_control_partial_scope_output_fails() -> None:
    exp = ExpectedOutcome(expect_ok=True, expected_value=frozenset({"a.s", "b.s"}))
    py_ok = ObservedOutcome(ok=True, value=frozenset({"a.s", "b.s"}), executed_backend="python")
    nat_partial = ObservedOutcome(ok=True, value=frozenset({"a.s"}), executed_backend="native")
    cls, _ = classify_differential(exp, py_ok, nat_partial)
    assert cls == "EXECUTION_FAILURE"


def test_negative_control_secret_leak_and_non_none_cause_fail() -> None:
    exp = ExpectedOutcome(
        expect_ok=False,
        expected_exc_type="InvalidIdentityError",
        expected_field_name="tenant_id",
        forbid_substrings=("topsecret123",),
    )
    py_ok = ObservedOutcome(
        ok=False,
        exc_type="InvalidIdentityError",
        exc_msg="bad",
        field_name="tenant_id",
        executed_backend="python",
    )
    nat_leak = ObservedOutcome(
        ok=False,
        exc_type="InvalidIdentityError",
        exc_msg="bad topsecret123",
        field_name="tenant_id",
        cause_is_none=False,
        executed_backend="native",
    )
    cls, errs = classify_differential(exp, py_ok, nat_leak)
    assert cls == "EXECUTION_FAILURE"
    assert len(errs) == 2


def test_r1a_r1b_qualification_evaluator_negative_controls() -> None:
    """R1-A & R1-B: Verify FAIL/PARTIAL/PASS semantics for resources, provenance, cases, stress, soak."""
    measured = {
        "status": "measured",
        "current_rss_mb": 28.5,
        "peak_rss_mb": 29.0,
        "os_threads": 4,
        "python_threads": 1,
        "handles_or_fds": 80,
        "cpu_seconds": 1.2,
    }
    valid_payload: dict[str, Any] = {
        "mode": "full",
        "provenance": {
            "native_available": True,
            "imported_native_path": "/venv/lib/python3.12/site-packages/_kaiwen_gateway_native.so",
        },
        "differential": {
            "total_cases": 71,
            "gw0_negative_vectors_replayed": 4,
            "case_ids": [f"c{i}" for i in range(71)],
            "passed": True,
            "counts": {
                "EXACT_PARITY": 56,
                "SEMANTIC_PARITY": 13,
                "DOCUMENTED_INTENTIONAL_DIFFERENCE": 2,
                "UNEXPECTED_DIFFERENCE": 0,
                "EXECUTION_FAILURE": 0,
                "UNVERIFIED": 0,
            },
        },
        "stress": {
            "attempted_operations": 160_000,
            "expected_successes": 92_000,
            "expected_rejections": 68_000,
            "unexpected_failures": 0,
            "subprocess_attempted": 10,
            "subprocess_clean_exits": 10,
            "start_resources": measured,
            "end_resources": measured,
        },
        "performance": {
            "unexpected_exceptions": 0,
            "workloads": {"validate_tenant_id_small_valid": {}},
        },
        "soak": {
            "actual_duration_s": 1800.1,
            "attempted_operations": 500_000,
            "expected_successes": 300_000,
            "expected_rejections": 200_000,
            "unexpected_failures": 0,
            "subprocess_attempted": 30,
            "subprocess_clean_exits": 30,
            "start_resources": measured,
            "end_resources": measured,
            "time_series": [{"elapsed_s": 10.0, "resources": measured}],
        },
    }

    # Complete valid payload -> PASS.
    st, fails, partials = evaluate_qualification_result(valid_payload)
    assert st == "PASS" and not fails and not partials

    # Omitted soak -> PARTIAL (never PASS).
    no_soak = {k: v for k, v in valid_payload.items() if k != "soak"}
    st_ns, fails_ns, partials_ns = evaluate_qualification_result(no_soak)
    assert st_ns == "PARTIAL" and not fails_ns and partials_ns

    # Failed resource measurement -> FAIL (never fabricated 0.0).
    failed_res = {
        **valid_payload,
        "stress": {
            **valid_payload["stress"],
            "end_resources": {**measured, "status": "failed", "current_rss_mb": None},
        },
    }
    st_fr, fails_fr, _ = evaluate_qualification_result(failed_res)
    assert st_fr == "FAIL" and any("stress.end_resources" in f for f in fails_fr)

    # Unknown / unavailable resource status -> FAIL (fail-closed, never silently passes).
    unavail_res = {
        **valid_payload,
        "stress": {
            **valid_payload["stress"],
            "end_resources": {**measured, "status": "unavailable", "current_rss_mb": None},
        },
    }
    st_ua, fails_ua, _ = evaluate_qualification_result(unavail_res)
    assert st_ua == "FAIL" and any("non-measured resource status" in f for f in fails_ua)

    # Truncated soak duration (< 1800s) -> FAIL (never PASS or PARTIAL).
    trunc_soak = {
        **valid_payload,
        "soak": {**valid_payload["soak"], "actual_duration_s": 10.0},
    }
    st_ts, fails_ts, _ = evaluate_qualification_result(trunc_soak)
    assert st_ts == "FAIL" and any("truncated duration" in f for f in fails_ts)

    # Soak subprocess exit mismatch -> FAIL.
    bad_soak_sub = {
        **valid_payload,
        "soak": {**valid_payload["soak"], "subprocess_clean_exits": 29},
    }
    st_bs, fails_bs, _ = evaluate_qualification_result(bad_soak_sub)
    assert st_bs == "FAIL" and any("subprocess exit count mismatch" in f for f in fails_bs)

    # Soak non-zero unexpected_failures -> FAIL.
    bad_soak_unexp = {
        **valid_payload,
        "soak": {**valid_payload["soak"], "unexpected_failures": 1},
    }
    st_bu, fails_bu, _ = evaluate_qualification_result(bad_soak_unexp)
    assert st_bu == "FAIL" and any("unexpected_failures" in f for f in fails_bu)

    # Soak time-series sample resource failure -> FAIL.
    bad_soak_ts = {
        **valid_payload,
        "soak": {
            **valid_payload["soak"],
            "time_series": [{"elapsed_s": 10.0, "resources": {**measured, "status": "failed"}}],
        },
    }
    st_bts, fails_bts, _ = evaluate_qualification_result(bad_soak_ts)
    assert st_bts == "FAIL" and any("time_series[0].resources" in f for f in fails_bts)

    # Unsupported resource measurement -> PARTIAL (never PASS).
    unsup_res = {
        **valid_payload,
        "stress": {
            **valid_payload["stress"],
            "end_resources": {**measured, "status": "unsupported", "current_rss_mb": None},
        },
    }
    st_ur, fails_ur, partials_ur = evaluate_qualification_result(unsup_res)
    assert st_ur == "PARTIAL" and not fails_ur and partials_ur

    # Repo-checkout provenance (not site-packages) -> FAIL.
    bad_prov = {
        **valid_payload,
        "provenance": {
            "native_available": True,
            "imported_native_path": "C:/repo/target/release/_kaiwen_gateway_native.pyd",
        },
    }
    st_bp, _, _ = evaluate_qualification_result(bad_prov)
    assert st_bp == "FAIL"

    # Duplicate case IDs -> FAIL.
    dup_cases = {
        **valid_payload,
        "differential": {
            **valid_payload["differential"],
            "case_ids": ["dup", "dup"] + [f"c{i}" for i in range(69)],
        },
    }
    st_dc, _, _ = evaluate_qualification_result(dup_cases)
    assert st_dc == "FAIL"

    # Missing stress operations -> FAIL.
    low_stress = {
        **valid_payload,
        "stress": {
            **valid_payload["stress"],
            "attempted_operations": 1000,
            "expected_successes": 500,
            "expected_rejections": 500,
        },
    }
    st_ls, _, _ = evaluate_qualification_result(low_stress)
    assert st_ls == "FAIL"

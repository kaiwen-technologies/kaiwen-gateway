"""GW2.3-C Negative-Control Tests for the Independent FFI Qualification Oracle (§17).

Proves that matching failures, incorrect values, wrong exception classes, missing
native execution, silent fallback, truncation, invalid type coercion, incorrect
normalization, and partial outputs NEVER classify as successful parity.
"""

from __future__ import annotations

from tools.qualify_gw2_3c_ffi import (
    ExpectedOutcome,
    ObservedOutcome,
    classify_differential,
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

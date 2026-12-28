"""WP-02 Negative Controls for the GW2.10 Long-Soak Qualification Oracle.

Proves that `validate_soak_artifact()` fails closed on all 10 required negative controls
instead of reporting PASS merely because no exception escaped.
"""

from __future__ import annotations

import copy
from typing import Any

from tools.qualify_gw2_10_long_soak import (
    REQUIRED_CATEGORIES_BY_MODE,
    validate_soak_artifact,
)

from kaiwen_gateway.core.experimental_runtime import EXPERIMENTAL_RUNTIME_CONTRACT_VERSION


def _valid_artifact(mode: str = "lifecycle", duration: float = 1800.0) -> dict[str, Any]:
    return {
        "mode": mode,
        "requested_duration_seconds": duration,
        "elapsed_monotonic_seconds": duration + 0.5,
        "iterations": 100,
        "provenance": {
            "git_sha": "0987b84632b62880319efd582eb835a30b1f5aad",
            "backend": "native",
            "python_version": "3.12.13",
            "platform": "Windows-11",
            "machine": "AMD64",
            "package_version": "0.1.0b2",
            "runtime_contract_version": EXPERIMENTAL_RUNTIME_CONTRACT_VERSION,
            "python_package_path": "C:\\venv\\Lib\\site-packages\\kaiwen_gateway\\__init__.py",
            "native_module_path": "C:\\venv\\Lib\\site-packages\\_kaiwen_gateway_native.pyd",
            "source_tree_shadowed": False,
            "wheels": [
                {"filename": "kaiwen_gateway-0.1.0b2-py3-none-any.whl", "sha256": "a" * 64},
                {
                    "filename": "kaiwen_gateway_native-0.1.0b2-cp311-abi3-win_amd64.whl",
                    "sha256": "b" * 64,
                },
            ],
        },
        "workload_categories": {k: 10 for k in REQUIRED_CATEGORIES_BY_MODE[mode]},
        "outcomes": {
            "expected_successes": 400,
            "observed_successes": 400,
            "expected_rejections": 300,
            "observed_rejections": 300,
            "unexpected_failures": 0,
        },
        "final_ownership": {
            "unexpected_active_leases": 0,
            "false_termination_events": 0,
            "max_observed_ring_len": 256,
            "subprocess_failures": 0,
        },
        "resource_samples": [
            {
                "timestamp_mono_s": 1.0,
                "rss_bytes": {"status": "MEASURED", "value": 40_000_000},
                "peak_rss_bytes": {"status": "MEASURED", "value": 45_000_000},
                "cpu_time_s": {"status": "MEASURED", "value": 0.5},
            },
            {
                "timestamp_mono_s": 1801.0,
                "rss_bytes": {"status": "MEASURED", "value": 41_000_000},
                "peak_rss_bytes": {"status": "MEASURED", "value": 46_000_000},
                "cpu_time_s": {"status": "MEASURED", "value": 120.0},
            },
        ],
    }


def test_wp02_oracle_accepts_valid_artifact() -> None:
    ok, errs = validate_soak_artifact(
        _valid_artifact(), min_duration_seconds=1800.0, expected_mode="lifecycle"
    )
    assert ok is True and errs == []


def test_wp02_negative_control_rejects_all_10_invalid_conditions() -> None:
    base = _valid_artifact()

    # 1. Missing workload category
    a1 = copy.deepcopy(base)
    a1["workload_categories"]["duplicate_rejection"] = 0
    ok, errs = validate_soak_artifact(a1, min_duration_seconds=1800.0, expected_mode="lifecycle")
    assert not ok and any("duplicate_rejection" in e for e in errs)

    # 2. Incorrect operation count
    a2 = copy.deepcopy(base)
    a2["outcomes"]["observed_successes"] = 399
    ok, errs = validate_soak_artifact(a2, min_duration_seconds=1800.0, expected_mode="lifecycle")
    assert not ok and any("success count mismatch" in e for e in errs)

    # 3. Shortened duration
    a3 = copy.deepcopy(base)
    a3["elapsed_monotonic_seconds"] = 1799.0
    ok, errs = validate_soak_artifact(a3, min_duration_seconds=1800.0, expected_mode="lifecycle")
    assert not ok and any("shortened duration" in e for e in errs)

    # 4. Missing resource samples
    a4 = copy.deepcopy(base)
    a4["resource_samples"] = [a4["resource_samples"][0]]
    ok, errs = validate_soak_artifact(a4, min_duration_seconds=1800.0, expected_mode="lifecycle")
    assert not ok and any("insufficient OS resource samples" in e for e in errs)

    # 5. Incorrect final ownership
    a5 = copy.deepcopy(base)
    a5["final_ownership"]["unexpected_active_leases"] = 1
    ok, errs = validate_soak_artifact(a5, min_duration_seconds=1800.0, expected_mode="lifecycle")
    assert not ok and any("unexpected_active_leases" in e for e in errs)

    # 6. False termination evidence
    a6 = copy.deepcopy(base)
    a6["final_ownership"]["false_termination_events"] = 1
    ok, errs = validate_soak_artifact(a6, min_duration_seconds=1800.0, expected_mode="lifecycle")
    assert not ok and any("false termination" in e for e in errs)

    # 7. Invalid / source-tree-shadowed artifact provenance
    a7 = copy.deepcopy(base)
    a7["provenance"]["source_tree_shadowed"] = True
    ok, errs = validate_soak_artifact(a7, min_duration_seconds=1800.0, expected_mode="lifecycle")
    assert not ok and any("source_tree_shadowed" in e for e in errs)

    # 8. Unexpected fallback
    a8 = copy.deepcopy(base)
    a8["provenance"]["backend"] = "python"
    ok, errs = validate_soak_artifact(a8, min_duration_seconds=1800.0, expected_mode="lifecycle")
    assert not ok and any("unexpected backend" in e for e in errs)

    # 9. Unsupported metric falsely represented as measured zero
    a9 = copy.deepcopy(base)
    a9["resource_samples"][0]["rss_bytes"] = {"status": "UNSUPPORTED", "value": 0}
    ok, errs = validate_soak_artifact(a9, min_duration_seconds=1800.0, expected_mode="lifecycle")
    assert not ok and any("UNSUPPORTED metric has non-None value" in e for e in errs)

    # 10. Missing native execution
    a10 = copy.deepcopy(base)
    a10["provenance"]["native_module_path"] = ""
    ok, errs = validate_soak_artifact(a10, min_duration_seconds=1800.0, expected_mode="lifecycle")
    assert not ok and any("missing native_module_path" in e for e in errs)

"""GW2.3-C Independent FFI Compatibility, 100k+ Stress & Performance Qualification.

Executes against an actual installed `kaiwen-gateway-native` (`_kaiwen_gateway_native`)
extension — never mocks. Every differential test validates BOTH `python` and `native`
independently against an explicit `ExpectedOutcome` oracle so matching failures NEVER
count as successful parity.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import ctypes.wintypes
import json
import os
import pathlib
import platform
import random
import statistics
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from kaiwen_gateway.core import (
    CallId,
    ConnectionId,
    CoreConfig,
    CoreConfigurationError,
    InvalidIdentityError,
    InvalidScopeError,
    PermissionScope,
    PrincipalId,
    ProviderId,
    TenantId,
    UnsupportedContractVersionError,
)
from kaiwen_gateway.core.backend import (
    CoreValidationBackend,
    get_backend_info,
    get_validation_backend,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
GW0_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "gw0_golden_v1.json"


class _LyingMapping(Mapping[str, Any]):
    """Custom Mapping whose __len__ lies (returns 1) while yielding N keys."""

    def __init__(self, count: int) -> None:
        self._data = {f"k{i}": i for i in range(count)}

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __iter__(self) -> Any:
        return iter(self._data)

    def __len__(self) -> int:
        return 1


@dataclass(frozen=True)
class ObservedOutcome:
    ok: bool
    value: Any = None
    exc_type: str | None = None
    exc_msg: str | None = None
    field_name: str | None = None
    module_id: Any = None
    cause_is_none: bool = True
    executed_backend: str = ""


@dataclass(frozen=True)
class ExpectedOutcome:
    expect_ok: bool
    expected_value: Any = None
    expected_exc_type: str | None = None
    expected_field_name: str | None = None
    expected_module_id: Any = None
    forbid_substrings: tuple[str, ...] = ()
    allow_intentional_msg_diff: bool = False


def evaluate_endpoint(
    obs: ObservedOutcome | None, exp: ExpectedOutcome, *, expected_backend: str
) -> list[str]:
    """Validate a single backend's outcome independently against `exp`."""
    if obs is None:
        return [f"{expected_backend}: missing outcome (unverified)"]
    if obs.executed_backend != expected_backend:
        return [
            f"{expected_backend}: unexpected backend {obs.executed_backend!r} "
            f"(possible silent fallback)"
        ]
    errs: list[str] = []
    if exp.expect_ok:
        if not obs.ok:
            errs.append(
                f"{expected_backend}: expected success but raised {obs.exc_type}({obs.exc_msg!r})"
            )
        elif type(obs.value) is not type(exp.expected_value) or obs.value != exp.expected_value:
            errs.append(
                f"{expected_backend}: expected value {exp.expected_value!r} "
                f"({type(exp.expected_value).__name__}), got {obs.value!r} "
                f"({type(obs.value).__name__})"
            )
    else:
        if obs.ok:
            errs.append(
                f"{expected_backend}: expected {exp.expected_exc_type} but succeeded with {obs.value!r}"
            )
        else:
            if exp.expected_exc_type is not None and obs.exc_type != exp.expected_exc_type:
                errs.append(
                    f"{expected_backend}: expected exc {exp.expected_exc_type}, got {obs.exc_type}"
                )
            if exp.expected_field_name is not None and obs.field_name != exp.expected_field_name:
                errs.append(
                    f"{expected_backend}: expected field_name={exp.expected_field_name!r}, "
                    f"got {obs.field_name!r}"
                )
            if exp.expected_module_id is not None and obs.module_id != exp.expected_module_id:
                errs.append(
                    f"{expected_backend}: expected module_id={exp.expected_module_id!r}, "
                    f"got {obs.module_id!r}"
                )
            if not obs.cause_is_none:
                errs.append(f"{expected_backend}: exception leaked non-None __cause__")
            for forbidden in exp.forbid_substrings:
                if obs.exc_msg and forbidden in obs.exc_msg:
                    errs.append(
                        f"{expected_backend}: error message leaked forbidden secret {forbidden!r}"
                    )
    return errs


def classify_differential(
    exp: ExpectedOutcome,
    py_obs: ObservedOutcome | None,
    nat_obs: ObservedOutcome | None,
) -> tuple[str, list[str]]:
    """Classify Python vs Native strictly AFTER independent expected-outcome validation.

    Matching failures NEVER classify as parity.
    """
    if py_obs is None or nat_obs is None:
        return "UNVERIFIED", ["missing backend observation"]

    py_errs = evaluate_endpoint(py_obs, exp, expected_backend="python")
    nat_errs = evaluate_endpoint(nat_obs, exp, expected_backend="native")
    if py_errs or nat_errs:
        return "EXECUTION_FAILURE", py_errs + nat_errs

    if exp.expect_ok:
        if py_obs.value == nat_obs.value:
            return "EXACT_PARITY", []
        return "UNEXPECTED_DIFFERENCE", [
            f"value mismatch: py={py_obs.value!r} nat={nat_obs.value!r}"
        ]

    # Both raised the independently expected exception class & attributes.
    if py_obs.exc_type != nat_obs.exc_type or py_obs.field_name != nat_obs.field_name:
        return "UNEXPECTED_DIFFERENCE", ["exception class/field mismatch"]
    if py_obs.exc_msg == nat_obs.exc_msg:
        return "EXACT_PARITY", []
    if exp.allow_intentional_msg_diff:
        return "DOCUMENTED_INTENTIONAL_DIFFERENCE", []
    return "SEMANTIC_PARITY", []


def _make_tenant_call(v: Any) -> Callable[[CoreValidationBackend], Any]:
    def _call(b: CoreValidationBackend) -> Any:
        return b.validate_tenant_id(v)

    return _call


def _bind_be(
    fn: Callable[[CoreValidationBackend], Any], be: CoreValidationBackend
) -> Callable[[], Any]:
    def _call() -> Any:
        return fn(be)

    return _call


def _observe(
    be: CoreValidationBackend, fn: Callable[[CoreValidationBackend], Any]
) -> ObservedOutcome:
    try:
        val = fn(be)
        return ObservedOutcome(ok=True, value=val, executed_backend=be.backend_name)
    except Exception as exc:
        return ObservedOutcome(
            ok=False,
            exc_type=type(exc).__name__,
            exc_msg=str(exc),
            field_name=getattr(exc, "field_name", None),
            module_id=getattr(exc, "module_id", None),
            cause_is_none=exc.__cause__ is None,
            executed_backend=be.backend_name,
        )


def build_differential_corpus() -> list[
    tuple[str, Callable[[CoreValidationBackend], Any], ExpectedOutcome]
]:
    """Build deterministic corpus reusing GW0 golden vectors + FFI edge cases."""
    gw0 = json.loads(GW0_FIXTURE.read_text(encoding="utf-8"))
    cases: list[tuple[str, Callable[[CoreValidationBackend], Any], ExpectedOutcome]] = []

    # 1. Valid canonical IDs + wrapper dataclasses + exact 64/128 boundaries.
    id_64 = "a" + "Z0._:-" * 10 + "xyz"
    ref_128 = "r" + "0123456789._:/-a" * 7 + "0123456789abcde"
    assert len(id_64) == 64
    assert len(ref_128) == 128

    cases.extend(
        [
            (
                "valid_tenant_simple",
                lambda b: b.validate_tenant_id("tenant-1"),
                ExpectedOutcome(True, "tenant-1"),
            ),
            (
                "valid_tenant_64",
                lambda b: b.validate_tenant_id(id_64),
                ExpectedOutcome(True, id_64),
            ),
            (
                "valid_tenant_dataclass",
                lambda b: b.validate_tenant_id(TenantId("t_wrap")),
                ExpectedOutcome(True, "t_wrap"),
            ),
            (
                "valid_conn_dataclass",
                lambda b: b.validate_connection_id(ConnectionId("c_wrap")),
                ExpectedOutcome(True, "c_wrap"),
            ),
            (
                "valid_call_dataclass",
                lambda b: b.validate_call_id(CallId("call:1")),
                ExpectedOutcome(True, "call:1"),
            ),
            (
                "valid_principal_dataclass",
                lambda b: b.validate_principal_id(PrincipalId("usr.1")),
                ExpectedOutcome(True, "usr.1"),
            ),
            (
                "valid_provider_dataclass",
                lambda b: b.validate_provider_id(ProviderId("prov-1")),
                ExpectedOutcome(True, "prov-1"),
            ),
            (
                "valid_provider_ref_none",
                lambda b: b.validate_provider_call_ref(None),
                ExpectedOutcome(True, None),
            ),
            (
                "valid_provider_ref_128",
                lambda b: b.validate_provider_call_ref(ref_128),
                ExpectedOutcome(True, ref_128),
            ),
            (
                "valid_module_id_64",
                lambda b: b.validate_module_id("m" + "a1_" * 21),
                ExpectedOutcome(True, "m" + "a1_" * 21),
            ),
            (
                "valid_scope_dataclass",
                lambda b: b.validate_scope(PermissionScope("voice.stream")),
                ExpectedOutcome(True, "voice.stream"),
            ),
            (
                "valid_scopes_64_boundary",
                lambda b: b.validate_scopes([f"s.{i}" for i in range(64)]),
                ExpectedOutcome(True, frozenset(f"s.{i}" for i in range(64))),
            ),
            (
                "valid_scopes_dedup",
                lambda b: b.validate_scopes(["b.x", "a.y", "b.x"]),
                ExpectedOutcome(True, frozenset({"a.y", "b.x"})),
            ),
            (
                "valid_contract_version",
                lambda b: b.validate_contract_version("1.0"),
                ExpectedOutcome(True, "1.0"),
            ),
            (
                "valid_config_defaults",
                lambda b: b.core_config_from_mapping({}),
                ExpectedOutcome(True, CoreConfig()),
            ),
            (
                "valid_config_max_bounds",
                lambda b: b.core_config_from_mapping(
                    {
                        "instance_name": "a" * 64,
                        "max_concurrent_connections": 10_000,
                        "max_connections_per_tenant": 10_000,
                        "ingress_mode": "synthetic",
                        "events_ingress_mode": "authenticated",
                    }
                ),
                ExpectedOutcome(
                    True,
                    CoreConfig(
                        instance_name="a" * 64,
                        max_concurrent_connections=10_000,
                        max_connections_per_tenant=10_000,
                        ingress_mode="synthetic",
                        events_ingress_mode="authenticated",
                    ),
                ),
            ),
        ]
    )

    # 2. Replay frozen GW0 negative identity vectors (fail closed if schema missing/empty).
    neg_vectors = gw0["negative_vectors"]["invalid_identities"]
    assert isinstance(neg_vectors, list) and len(neg_vectors) > 0, (
        "GW0 fixture missing non-empty negative_vectors.invalid_identities"
    )
    for idx, val in enumerate(neg_vectors):
        cases.append(
            (
                f"gw0_invalid_identity_{idx}",
                _make_tenant_call(val),
                ExpectedOutcome(
                    False,
                    expected_exc_type="InvalidIdentityError",
                    expected_field_name="tenant_id",
                    forbid_substrings=(val,) if isinstance(val, str) and len(val) >= 4 else (),
                ),
            )
        )

    # 3. FFI-specific boundary, Unicode, lone surrogate, NUL, oversized, bool/int, and lying-mapping cases.
    cases.extend(
        [
            (
                "inv_tenant_65",
                lambda b: b.validate_tenant_id("a" * 65),
                ExpectedOutcome(
                    False, expected_exc_type="InvalidIdentityError", expected_field_name="tenant_id"
                ),
            ),
            (
                "inv_tenant_100k",
                lambda b: b.validate_tenant_id("s" * 100_000),
                ExpectedOutcome(
                    False, expected_exc_type="InvalidIdentityError", expected_field_name="tenant_id"
                ),
            ),
            (
                "inv_tenant_lone_surrogate",
                lambda b: b.validate_tenant_id("abc\ud800secret"),
                ExpectedOutcome(
                    False,
                    expected_exc_type="InvalidIdentityError",
                    expected_field_name="tenant_id",
                    forbid_substrings=("secret",),
                ),
            ),
            (
                "inv_tenant_embedded_nul",
                lambda b: b.validate_tenant_id("abc\x00secret"),
                ExpectedOutcome(
                    False,
                    expected_exc_type="InvalidIdentityError",
                    expected_field_name="tenant_id",
                    forbid_substrings=("secret",),
                ),
            ),
            (
                "inv_tenant_trailing_newline",
                lambda b: b.validate_tenant_id("tenant1\n"),
                ExpectedOutcome(
                    False, expected_exc_type="InvalidIdentityError", expected_field_name="tenant_id"
                ),
            ),
            (
                "inv_tenant_unicode",
                lambda b: b.validate_tenant_id("ténant_secret"),
                ExpectedOutcome(
                    False,
                    expected_exc_type="InvalidIdentityError",
                    expected_field_name="tenant_id",
                    forbid_substrings=("secret",),
                ),
            ),
            (
                "inv_tenant_non_str",
                lambda b: b.validate_tenant_id(12345),
                ExpectedOutcome(
                    False, expected_exc_type="InvalidIdentityError", expected_field_name="tenant_id"
                ),
            ),
            (
                "inv_provider_ref_129",
                lambda b: b.validate_provider_call_ref("r" * 129),
                ExpectedOutcome(
                    False,
                    expected_exc_type="InvalidIdentityError",
                    expected_field_name="provider_call_ref",
                ),
            ),
            (
                "inv_module_id_upper",
                lambda b: b.validate_module_id("BadMod"),
                ExpectedOutcome(
                    False, expected_exc_type="InvalidModuleIdError", expected_module_id="BadMod"
                ),
            ),
            (
                "inv_scope_custom_field",
                lambda b: b.validate_scope("BAD", field_name="my_scopes"),
                ExpectedOutcome(
                    False, expected_exc_type="InvalidScopeError", expected_field_name="my_scopes"
                ),
            ),
            (
                "inv_scopes_65_dups",
                lambda b: b.validate_scopes(["a.s"] * 65),
                ExpectedOutcome(
                    False,
                    expected_exc_type="InvalidScopeError",
                    expected_field_name="allowed_scopes",
                ),
            ),
            (
                "inv_scopes_str",
                lambda b: b.validate_scopes("a.s"),
                ExpectedOutcome(
                    False,
                    expected_exc_type="InvalidScopeError",
                    expected_field_name="allowed_scopes",
                ),
            ),
            (
                "inv_scopes_dict",
                lambda b: b.validate_scopes({"a.s": 1}),
                ExpectedOutcome(
                    False,
                    expected_exc_type="InvalidScopeError",
                    expected_field_name="allowed_scopes",
                ),
            ),
            (
                "inv_contract_empty",
                lambda b: b.validate_contract_version("   "),
                ExpectedOutcome(False, expected_exc_type="InvalidModuleDescriptorError"),
            ),
            (
                "inv_contract_whitespace",
                lambda b: b.validate_contract_version(" 1.0 "),
                ExpectedOutcome(False, expected_exc_type="InvalidModuleDescriptorError"),
            ),
            (
                "inv_contract_unsupported",
                lambda b: b.validate_contract_version("2.0", module_id="voice"),
                ExpectedOutcome(
                    False,
                    expected_exc_type="UnsupportedContractVersionError",
                    expected_module_id="voice",
                ),
            ),
            (
                "inv_contract_oversized",
                lambda b: b.validate_contract_version("x" * 5000, module_id="m1"),
                ExpectedOutcome(
                    False,
                    expected_exc_type="UnsupportedContractVersionError",
                    expected_module_id="m1",
                ),
            ),
            (
                "inv_contract_surrogate",
                lambda b: b.validate_contract_version("a\ud800b", module_id="m2"),
                ExpectedOutcome(
                    False,
                    expected_exc_type="UnsupportedContractVersionError",
                    expected_module_id="m2",
                ),
            ),
            (
                "inv_config_bool_as_int",
                lambda b: b.core_config_from_mapping({"max_concurrent_connections": True}),
                ExpectedOutcome(
                    False,
                    expected_exc_type="CoreConfigurationError",
                    expected_field_name="max_concurrent_connections",
                ),
            ),
            (
                "inv_config_huge_int_pos",
                lambda b: b.core_config_from_mapping({"max_concurrent_connections": 10**40}),
                ExpectedOutcome(
                    False,
                    expected_exc_type="CoreConfigurationError",
                    expected_field_name="max_concurrent_connections",
                ),
            ),
            (
                "inv_config_huge_int_neg",
                lambda b: b.core_config_from_mapping({"max_concurrent_connections": -(10**40)}),
                ExpectedOutcome(
                    False,
                    expected_exc_type="CoreConfigurationError",
                    expected_field_name="max_concurrent_connections",
                ),
            ),
            (
                "inv_config_tenant_gt_global",
                lambda b: b.core_config_from_mapping(
                    {"max_concurrent_connections": 5, "max_connections_per_tenant": 6}
                ),
                ExpectedOutcome(
                    False,
                    expected_exc_type="CoreConfigurationError",
                    expected_field_name="max_connections_per_tenant",
                ),
            ),
            (
                "inv_config_unknown_key",
                lambda b: b.core_config_from_mapping({"secret_unknown_key": 1}),
                ExpectedOutcome(
                    False,
                    expected_exc_type="CoreConfigurationError",
                    allow_intentional_msg_diff=True,
                ),
            ),
            (
                "inv_config_lying_mapping",
                lambda b: b.core_config_from_mapping(_LyingMapping(70)),
                ExpectedOutcome(
                    False,
                    expected_exc_type="CoreConfigurationError",
                    allow_intentional_msg_diff=True,
                ),
            ),
            (
                "inv_config_not_mapping",
                lambda b: b.core_config_from_mapping(["not", "a", "map"]),
                ExpectedOutcome(False, expected_exc_type="CoreConfigurationError"),
            ),
            (
                "inv_validate_core_config_type",
                lambda b: b.validate_core_config("not-a-config"),
                ExpectedOutcome(False, expected_exc_type="CoreConfigurationError"),
            ),
        ]
    )

    # 4. Seeded deterministic valid/invalid generated IDs & scopes (seed=20261225).
    rng = random.Random(20261225)
    alphabet_id = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-"
    for i in range(15):
        length = rng.randint(1, 64)
        s = rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") + "".join(
            rng.choice(alphabet_id) for _ in range(length - 1)
        )
        cases.append((f"gen_valid_id_{i}", _make_tenant_call(s), ExpectedOutcome(True, s)))
    for i in range(10):
        s = " " + "".join(rng.choice(alphabet_id) for _ in range(rng.randint(1, 20)))
        cases.append(
            (
                f"gen_inv_leading_ws_{i}",
                _make_tenant_call(s),
                ExpectedOutcome(
                    False, expected_exc_type="InvalidIdentityError", expected_field_name="tenant_id"
                ),
            )
        )

    return cases


def _rss_mb() -> tuple[float, float]:
    """Return (rss_mb, peak_rss_mb) for current process."""
    if sys.platform == "win32":

        class _PMC(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.wintypes.DWORD),
                ("PageFaultCount", ctypes.wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        pmc = _PMC()
        pmc.cb = ctypes.sizeof(_PMC)
        k32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi
        k32.GetCurrentProcess.restype = ctypes.c_void_p
        psapi.GetProcessMemoryInfo.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_PMC),
            ctypes.wintypes.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = ctypes.wintypes.BOOL
        handle = k32.GetCurrentProcess()
        if psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
            return round(pmc.WorkingSetSize / (1024 * 1024), 3), round(
                pmc.PeakWorkingSetSize / (1024 * 1024), 3
            )
        return 0.0, 0.0
    else:
        import resource

        ru = resource.getrusage(resource.RUSAGE_SELF)
        # macOS reports ru_maxrss in bytes; Linux reports KiB.
        divisor = (1024 * 1024) if sys.platform == "darwin" else 1024
        rss = round(ru.ru_maxrss / divisor, 3)
        return rss, rss


def run_stress(nat_be: CoreValidationBackend) -> dict[str, Any]:
    """§18: >= 100,000 repeated calls + 8-thread concurrency + 10 subprocess lifecycles."""
    start_rss, start_peak = _rss_mb()
    t0 = time.perf_counter()

    attempted = 0
    expected_ok = 0
    expected_rej = 0
    unexpected = 0

    # 120,000 sequential mixed valid/invalid/boundary calls.
    id_64 = "t" + "a" * 63
    scopes_8 = [f"s.{i}" for i in range(8)]
    valid_map = {"instance_name": "stress-1", "max_concurrent_connections": 50}
    for i in range(120_000):
        attempted += 1
        mod = i % 6
        try:
            if mod == 0:
                assert nat_be.validate_tenant_id(id_64) == id_64
                expected_ok += 1
            elif mod == 1:
                assert nat_be.validate_scopes(scopes_8) == frozenset(scopes_8)
                expected_ok += 1
            elif mod == 2:
                cfg = nat_be.core_config_from_mapping(valid_map)
                assert cfg.instance_name == "stress-1"
                expected_ok += 1
            elif mod == 3:
                try:
                    nat_be.validate_tenant_id("bad\x00id")
                    unexpected += 1
                except InvalidIdentityError:
                    expected_rej += 1
            elif mod == 4:
                try:
                    nat_be.core_config_from_mapping({"max_concurrent_connections": True})
                    unexpected += 1
                except CoreConfigurationError:
                    expected_rej += 1
            else:
                try:
                    nat_be.validate_contract_version("9.9", module_id="m")
                    unexpected += 1
                except UnsupportedContractVersionError:
                    expected_rej += 1
        except Exception:
            unexpected += 1

    # 40,000 concurrent calls across 8 threads (5,000 each).
    def _worker(tid: int) -> tuple[int, int, int]:
        ok_c = rej_c = unexp_c = 0
        for j in range(5_000):
            if j % 5 == 0:
                try:
                    nat_be.validate_scope("BAD_SCOPE")
                    unexp_c += 1
                except InvalidScopeError:
                    rej_c += 1
            else:
                if nat_be.validate_connection_id(f"c-{tid}-{j}") == f"c-{tid}-{j}":
                    ok_c += 1
                else:
                    unexp_c += 1
        return ok_c, rej_c, unexp_c

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for ok_c, rej_c, unexp_c in pool.map(_worker, range(8)):
            attempted += ok_c + rej_c + unexp_c
            expected_ok += ok_c
            expected_rej += rej_c
            unexpected += unexp_c

    # 10 repeated isolated subprocess startup/validate/exit cycles.
    sub_script = (
        "from kaiwen_gateway.core.backend import get_validation_backend; "
        "be = get_validation_backend('native'); "
        "assert be.validate_tenant_id('sub-1') == 'sub-1'"
    )
    sub_ok = 0
    for _ in range(10):
        proc = subprocess.run(
            [sys.executable, "-c", sub_script],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0:
            sub_ok += 1
        else:
            unexpected += 1

    elapsed = time.perf_counter() - t0
    end_rss, end_peak = _rss_mb()
    return {
        "attempted_operations": attempted,
        "expected_successes": expected_ok,
        "expected_rejections": expected_rej,
        "unexpected_failures": unexpected,
        "subprocess_clean_exits": f"{sub_ok}/10",
        "elapsed_s": round(elapsed, 3),
        "ops_per_s": round(attempted / elapsed, 1),
        "threads_active": threading.active_count(),
        "start_rss_mb": start_rss,
        "end_rss_mb": end_rss,
        "peak_rss_mb": max(start_peak, end_peak),
    }


def _bench_fn(fn: Callable[[], Any], *, iters: int = 2000, reps: int = 5) -> dict[str, float]:
    # Warm-up
    for _ in range(200):
        try:
            fn()
        except Exception:
            pass
    samples_us: list[float] = []
    rep_ops: list[float] = []
    for _ in range(reps):
        t_start = time.perf_counter()
        for _ in range(iters):
            t0 = time.perf_counter_ns()
            try:
                fn()
            except Exception:
                pass
            samples_us.append((time.perf_counter_ns() - t0) / 1000.0)
        rep_ops.append(iters / (time.perf_counter() - t_start))
    samples_us.sort()
    n = len(samples_us)
    return {
        "p50_us": round(samples_us[int(0.50 * n)], 3),
        "p95_us": round(samples_us[int(0.95 * n)], 3),
        "p99_us": round(samples_us[int(0.99 * n)], 3),
        "max_us": round(samples_us[-1], 3),
        "ops_per_s": round(statistics.median(rep_ops), 1),
    }


def run_perf(py_be: CoreValidationBackend, nat_be: CoreValidationBackend) -> dict[str, Any]:
    """§19: Objective Python vs Native PyO3 microbenchmarks (reporting negative speedups honestly)."""
    id_64 = "t" + "a" * 63
    scopes_32 = [f"scope.item.{i}" for i in range(32)]
    scopes_64 = [f"scope.item.{i}" for i in range(64)]
    cfg_map = {
        "instance_name": "edge-prod-01",
        "max_concurrent_connections": 500,
        "max_connections_per_tenant": 50,
        "ingress_mode": "synthetic",
        "events_ingress_mode": "authenticated",
    }
    cfg_obj = CoreConfig.from_mapping(cfg_map)

    workloads: dict[str, Callable[[CoreValidationBackend], Any]] = {
        "validate_tenant_id_small_valid": lambda b: b.validate_tenant_id("tenant-1"),
        "validate_tenant_id_64_valid": lambda b: b.validate_tenant_id(id_64),
        "validate_tenant_id_invalid_oversized": lambda b: b.validate_tenant_id("a" * 5000),
        "validate_scopes_32_valid": lambda b: b.validate_scopes(scopes_32),
        "validate_scopes_64_valid": lambda b: b.validate_scopes(scopes_64),
        "core_config_from_mapping_full_valid": lambda b: b.core_config_from_mapping(cfg_map),
        "core_config_from_mapping_invalid_bool": lambda b: b.core_config_from_mapping(
            {"max_concurrent_connections": True}
        ),
        "validate_core_config_instance": lambda b: b.validate_core_config(cfg_obj),
    }

    results: dict[str, Any] = {}
    for name, fn in workloads.items():
        py_m = _bench_fn(_bind_be(fn, py_be))
        nat_m = _bench_fn(_bind_be(fn, nat_be))
        ratio = round(py_m["p50_us"] / nat_m["p50_us"], 3) if nat_m["p50_us"] > 0 else 0.0
        results[name] = {
            "python": py_m,
            "native": nat_m,
            "native_vs_python_p50_ratio": ratio,
        }
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="GW2.3-C independent FFI qualification suite")
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()

    info = get_backend_info("native")
    if not info.native_available:
        raise RuntimeError(
            f"GW2.3-C requires an installed native extension; got availability_status={info.availability_status!r}"
        )

    py_be = get_validation_backend("python")
    nat_be = get_validation_backend("native")

    corpus = build_differential_corpus()
    counts: dict[str, int] = {
        "EXACT_PARITY": 0,
        "SEMANTIC_PARITY": 0,
        "DOCUMENTED_INTENTIONAL_DIFFERENCE": 0,
        "UNEXPECTED_DIFFERENCE": 0,
        "EXECUTION_FAILURE": 0,
        "UNVERIFIED": 0,
    }
    diff_rows: list[dict[str, Any]] = []
    for case_id, fn, exp in corpus:
        py_obs = _observe(py_be, fn)
        nat_obs = _observe(nat_be, fn)
        cls, errs = classify_differential(exp, py_obs, nat_obs)
        counts[cls] += 1
        diff_rows.append(
            {
                "case_id": case_id,
                "classification": cls,
                "errors": errs,
                "python_ok": py_obs.ok,
                "native_ok": nat_obs.ok,
                "python_exc": py_obs.exc_type,
                "native_exc": nat_obs.exc_type,
            }
        )

    diff_passed = (
        counts["UNEXPECTED_DIFFERENCE"] == 0
        and counts["EXECUTION_FAILURE"] == 0
        and counts["UNVERIFIED"] == 0
    )

    stress = run_stress(nat_be)
    perf = run_perf(py_be, nat_be)

    payload = {
        "environment": {
            "os": platform.platform(),
            "python_version": platform.python_version(),
            "cpu_logical_cores": os.cpu_count(),
            "native_package_version": info.native_package_version,
            "native_crate_version": info.native_crate_version,
            "binding_contract_version": info.binding_contract_version,
            "core_contract_version": info.core_contract_version,
        },
        "differential": {
            "total_cases": len(corpus),
            "passed": diff_passed,
            "counts": counts,
            "failures": [r for r in diff_rows if r["errors"]],
        },
        "stress": stress,
        "performance": perf,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(
        f"DIFF_PASSED={diff_passed} TOTAL={len(corpus)} COUNTS={counts} "
        f"STRESS_OPS={stress['attempted_operations']} STRESS_UNEXP={stress['unexpected_failures']}"
    )
    return 0 if (diff_passed and stress["unexpected_failures"] == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())

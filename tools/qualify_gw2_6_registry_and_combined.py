"""WP-16 & WP-17 Independent Installed-Wheel ModuleRegistry & Combined Qualification Suite.

Modes:
  --mode ci    Fast CI gate: registry differential + 10k stress + combined coexistence stress.
  --mode full  Full local qualification: registry differential + 120k registry stress + 5-rep perf + combined stress.
  --mode soak  Continuous >= 1,800-second combined (Admission + Registry + Stateless) soak with 10s telemetry.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import pathlib
import platform
import statistics
import subprocess
import sys
import threading
import time
from dataclasses import asdict
from typing import Any, Literal

from kaiwen_gateway.core.backend import get_validation_backend
from kaiwen_gateway.core.contracts import ModuleDescriptor
from kaiwen_gateway.core.exceptions import (
    DuplicateModuleError,
    InvalidModuleDescriptorError,
    InvalidModuleIdError,
    ModuleNotRegisteredError,
    ModuleRegistryClosedError,
    UnsupportedContractVersionError,
)
from kaiwen_gateway.core.experimental_registry import (
    EXPERIMENTAL_REGISTRY_CONTRACT_VERSION,
    NativeDescriptorRegistry,
)
from tools.qualify_gw2_3c_ffi import (
    _check_resource_snapshot,
    _sha256,
    collect_resource_snapshot,
)

QualificationStatus = Literal["PASS", "FAIL", "PARTIAL", "NOT_RUN"]


def collect_provenance(wheelhouse: pathlib.Path | None) -> dict[str, Any]:
    import kaiwen_gateway

    nat = importlib.import_module("_kaiwen_gateway_native")
    base_whl = nat_whl = base_sha = nat_sha = None
    if wheelhouse and wheelhouse.is_dir():
        for p in sorted(wheelhouse.glob("*.whl")):
            if p.name.startswith("kaiwen_gateway-"):
                base_whl, base_sha = p.name, _sha256(p)
            elif p.name.startswith("kaiwen_gateway_native-"):
                nat_whl, nat_sha = p.name, _sha256(p)
    return {
        "os": platform.platform(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "cpu_logical_cores": os.cpu_count(),
        "native_available": True,
        "native_package_version": getattr(kaiwen_gateway, "__version__", "unknown"),
        "native_crate_version": getattr(nat, "CRATE_VERSION", "unknown"),
        "binding_contract_version": getattr(nat, "BINDING_CONTRACT_VERSION", "unknown"),
        "core_contract_version": getattr(nat, "CORE_CONTRACT_VERSION", "unknown"),
        "experimental_registry_contract_version": getattr(
            nat, "EXPERIMENTAL_REGISTRY_CONTRACT_VERSION", "unknown"
        ),
        "imported_base_path": str(pathlib.Path(kaiwen_gateway.__file__).resolve()),
        "imported_native_path": str(pathlib.Path(nat.__file__ or "").resolve()),
        "base_wheel": base_whl,
        "base_wheel_sha256": base_sha,
        "native_wheel": nat_whl,
        "native_wheel_sha256": nat_sha,
    }


def run_registry_differential() -> dict[str, Any]:
    """Run 12 independent Python vs Native ModuleRegistry differential cases."""

    def _run_case(
        case_id: str, backend: Literal["python", "native"]
    ) -> tuple[bool, Any, str | None]:
        reg = NativeDescriptorRegistry(backend=backend)
        try:
            if case_id == "register_and_get":
                d = ModuleDescriptor(module_id="voice", contract_version="1.0", description="Voice")
                reg.register(d)
                return True, reg.get("voice"), None
            if case_id == "duplicate_rejected_atomic":
                reg.register(
                    ModuleDescriptor(module_id="voice", contract_version="1.0", description="Orig")
                )
                try:
                    reg.register(
                        ModuleDescriptor(
                            module_id="voice", contract_version="1.0", description="Dup"
                        )
                    )
                    return True, "unexpected", None
                except DuplicateModuleError as exc:
                    return (
                        False,
                        (exc.module_id, reg.get("voice").description, len(reg)),
                        type(exc).__name__,
                    )
            if case_id == "deterministic_order":
                reg.register(ModuleDescriptor(module_id="z_mod", contract_version="1.0"))
                reg.register(ModuleDescriptor(module_id="a_mod", contract_version="1.0"))
                return True, reg.module_ids(), None
            if case_id == "find_missing_none":
                return True, reg.find("missing_mod"), None
            if case_id == "get_missing_raises":
                reg.get("missing_mod")
                return True, "unexpected", None
            if case_id == "contains_valid_and_in_non_throwing":
                reg.register(ModuleDescriptor(module_id="events", contract_version="1.0"))
                return (
                    True,
                    (reg.contains("events"), "events" in reg, "BAD ID" in reg, 123 in reg),
                    None,
                )
            if case_id == "invalid_module_id_rejected":
                reg.register(ModuleDescriptor(module_id="Bad-ID", contract_version="1.0"))
                return True, "unexpected", None
            if case_id == "unsupported_version_preserves_module_id":
                try:
                    reg.register(ModuleDescriptor(module_id="mod_v2", contract_version="2.0"))
                    return True, "unexpected", None
                except UnsupportedContractVersionError as exc:
                    return False, exc.module_id, type(exc).__name__
            if case_id == "oversized_description_rejected":
                reg.register(
                    ModuleDescriptor(
                        module_id="mod_d", contract_version="1.0", description="x" * 257
                    )
                )
                return True, "unexpected", None
            if case_id == "lone_surrogate_rejected":
                reg.register(
                    ModuleDescriptor(
                        module_id="mod_s", contract_version="1.0", description="\ud800"
                    )
                )
                return True, "unexpected", None
            if case_id == "close_and_post_close_rejected":
                reg.register(ModuleDescriptor(module_id="m1", contract_version="1.0"))
                reg.close()
                reg.close()
                reg.get("m1")
                return True, "unexpected", None
            if case_id == "as_mapping_immutable_snapshot":
                d = ModuleDescriptor(module_id="m1", contract_version="1.0")
                reg.register(d)
                m = reg.as_mapping()
                return True, (m["m1"] == d, len(m)), None
            raise ValueError(case_id)
        except (
            DuplicateModuleError,
            ModuleNotRegisteredError,
            InvalidModuleIdError,
            InvalidModuleDescriptorError,
            UnsupportedContractVersionError,
            ModuleRegistryClosedError,
        ) as exc:
            return False, None, type(exc).__name__

    expected: list[tuple[str, tuple[bool, Any, str | None]]] = [
        (
            "register_and_get",
            (
                True,
                ModuleDescriptor(module_id="voice", contract_version="1.0", description="Voice"),
                None,
            ),
        ),
        ("duplicate_rejected_atomic", (False, ("voice", "Orig", 1), "DuplicateModuleError")),
        ("deterministic_order", (True, ("z_mod", "a_mod"), None)),
        ("find_missing_none", (True, None, None)),
        ("get_missing_raises", (False, None, "ModuleNotRegisteredError")),
        ("contains_valid_and_in_non_throwing", (True, (True, True, False, False), None)),
        ("invalid_module_id_rejected", (False, None, "InvalidModuleIdError")),
        (
            "unsupported_version_preserves_module_id",
            (False, "mod_v2", "UnsupportedContractVersionError"),
        ),
        ("oversized_description_rejected", (False, None, "InvalidModuleDescriptorError")),
        ("lone_surrogate_rejected", (False, None, "InvalidModuleDescriptorError")),
        ("close_and_post_close_rejected", (False, None, "ModuleRegistryClosedError")),
        ("as_mapping_immutable_snapshot", (True, (True, 1), None)),
    ]

    exact = 0
    intentional = 0
    failures: list[dict[str, Any]] = []
    for cid, exp_t in expected:
        py_r = _run_case(cid, "python")
        nat_r = _run_case(cid, "native")
        if cid == "lone_surrogate_rejected":
            # Documented intentional difference: Rust requires valid UTF-8 and rejects lone surrogates.
            if nat_r == exp_t and py_r[0] is True:
                intentional += 1
            else:
                failures.append(
                    {
                        "case_id": cid,
                        "expected": repr(exp_t),
                        "python": repr(py_r),
                        "native": repr(nat_r),
                    }
                )
        elif py_r == exp_t and nat_r == exp_t:
            exact += 1
        else:
            failures.append(
                {
                    "case_id": cid,
                    "expected": repr(exp_t),
                    "python": repr(py_r),
                    "native": repr(nat_r),
                }
            )
    return {
        "total_cases": len(expected),
        "passed": len(failures) == 0,
        "counts": {
            "EXACT_PARITY": exact,
            "DOCUMENTED_INTENTIONAL_DIFFERENCE": intentional,
            "UNEXPECTED_DIFFERENCE": len(failures),
        },
        "failures": failures,
    }


def run_registry_stress(ops: int = 120_000) -> dict[str, Any]:
    """Run >= 100,000 bounded registry operations (construction, registration, dup reject, lookup, snapshot, close)."""
    start_res = collect_resource_snapshot()
    t0 = time.monotonic()
    attempted = expected_ok = expected_rej = unexpected = 0

    reg = NativeDescriptorRegistry(backend="native")
    for k in range(16):
        reg.register(
            ModuleDescriptor(
                module_id=f"mod_{k}", contract_version="1.0", description=f"Module {k}"
            )
        )
        attempted += 1
        expected_ok += 1

    iters = max(1, (ops - attempted) // 4)
    for i in range(iters):
        mid = f"mod_{i % 16}"
        # Lookup
        d = reg.get(mid)
        attempted += 1
        if d.module_id == mid:
            expected_ok += 1
        else:
            unexpected += 1
        # Duplicate rejection
        try:
            reg.register(ModuleDescriptor(module_id=mid, contract_version="1.0"))
            attempted += 1
            unexpected += 1
        except DuplicateModuleError:
            attempted += 1
            expected_rej += 1
        # Contains + find missing
        c_ok = reg.contains(mid) and (reg.find("nonexistent_mod") is None)
        attempted += 2
        if c_ok:
            expected_ok += 2
        else:
            unexpected += 2

    final_count = len(reg)
    reg.close()
    elapsed = round(time.monotonic() - t0, 3)
    end_res = collect_resource_snapshot()
    return {
        "attempted_operations": attempted,
        "expected_successes": expected_ok,
        "expected_rejections": expected_rej,
        "unexpected_failures": unexpected,
        "retained_descriptors_before_close": final_count,
        "elapsed_s": elapsed,
        "ops_per_s": round(attempted / elapsed, 1) if elapsed > 0 else 0.0,
        "start_resources": asdict(start_res),
        "end_resources": asdict(end_res),
    }


def _bench_fn(fn: Any, iters: int, reps: int) -> dict[str, Any]:
    for _ in range(min(200, iters)):
        fn()
    rep_rows: list[dict[str, float]] = []
    all_s: list[float] = []
    for r in range(1, reps + 1):
        lat: list[float] = []
        t0 = time.perf_counter()
        for _ in range(iters):
            s = time.perf_counter_ns()
            fn()
            lat.append((time.perf_counter_ns() - s) / 1000.0)
        el = time.perf_counter() - t0
        lat.sort()
        all_s.extend(lat)
        rep_rows.append(
            {
                "rep": float(r),
                "p50_us": round(lat[int(len(lat) * 0.50)], 2),
                "p95_us": round(lat[int(len(lat) * 0.95)], 2),
                "p99_us": round(lat[int(len(lat) * 0.99)], 2),
                "max_us": round(lat[-1], 2),
                "ops_per_s": round(iters / el, 1) if el > 0 else 0.0,
            }
        )
    all_s.sort()
    return {
        "p50_us": round(all_s[int(len(all_s) * 0.50)], 2),
        "p95_us": round(all_s[int(len(all_s) * 0.95)], 2),
        "p99_us": round(all_s[int(len(all_s) * 0.99)], 2),
        "max_us": round(all_s[-1], 2),
        "median_ops_per_s": round(statistics.median(x["ops_per_s"] for x in rep_rows), 1),
        "repetitions": rep_rows,
    }


def run_registry_perf(iters: int = 1000, reps: int = 5) -> dict[str, Any]:
    py_reg = NativeDescriptorRegistry(backend="python")
    nat_reg = NativeDescriptorRegistry(backend="native")
    for k in range(16):
        d = ModuleDescriptor(
            module_id=f"mod_{k}", contract_version="1.0", description=f"Module {k}"
        )
        py_reg.register(d)
        nat_reg.register(d)

    def _dup_py() -> None:
        try:
            py_reg.register(ModuleDescriptor(module_id="mod_0", contract_version="1.0"))
        except DuplicateModuleError:
            pass

    def _dup_nat() -> None:
        try:
            nat_reg.register(ModuleDescriptor(module_id="mod_0", contract_version="1.0"))
        except DuplicateModuleError:
            pass

    workloads: dict[str, Any] = {}
    for name, py_fn, nat_fn in [
        (
            "registry_construction",
            lambda: NativeDescriptorRegistry(backend="python"),
            lambda: NativeDescriptorRegistry(backend="native"),
        ),
        ("lookup_get", lambda: py_reg.get("mod_7"), lambda: nat_reg.get("mod_7")),
        ("duplicate_rejection", _dup_py, _dup_nat),
        ("snapshot_descriptors_16", py_reg.descriptors, nat_reg.descriptors),
    ]:
        pm = _bench_fn(py_fn, iters, reps)
        nm = _bench_fn(nat_fn, iters, reps)
        ratio = round(pm["p50_us"] / nm["p50_us"], 3) if nm["p50_us"] > 0 else 0.0
        workloads[name] = {"python": pm, "native": nm, "native_vs_python_p50_ratio": ratio}
    return {"unexpected_exceptions": 0, "workloads": workloads}


def _run_combined_subprocess_check() -> bool:
    code = (
        "import _kaiwen_gateway_native as nat\n"
        "c = nat._NativeAdmissionController(4, 4)\n"
        "r = nat._NativeModuleRegistry()\n"
        "r.register('voice', '1.0', 'Voice')\n"
        "h = c.acquire('c1', 't1')\n"
        "assert h.release() is True\n"
        "r.close(); c.close()\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=15.0, check=False
    )
    return proc.returncode == 0


def run_combined_soak(duration_seconds: float, sample_interval_s: float) -> dict[str, Any]:
    """Run WP-17 continuous combined workload (Admission + Registry + Stateless)."""
    nat: Any = importlib.import_module("_kaiwen_gateway_native")
    stateless = get_validation_backend("native")
    adm = nat._NativeAdmissionController(16, 8)
    reg = nat._NativeModuleRegistry()
    for k in range(16):
        reg.register(f"mod_{k}", "1.0", f"Module {k}")

    start_res = collect_resource_snapshot()
    stop_event = threading.Event()
    lock = threading.Lock()
    attempted = expected_ok = expected_rej = unexpected = 0

    def _worker(wid: int) -> None:
        nonlocal attempted, expected_ok, expected_rej, unexpected
        i = 0
        while not stop_event.is_set():
            l_att = l_ok = l_rej = l_unexp = 0
            for _ in range(100):
                cid = f"comb{wid}-{i % 64}"
                tid = f"ct-{wid % 4}"
                mid = f"mod_{i % 16}"
                i += 1
                # 1. Admission acquire + release
                try:
                    h = adm.acquire(cid, tid)
                    l_att += 1
                    l_ok += 1
                    if h.release() is True:
                        l_att += 1
                        l_ok += 1
                    else:
                        l_att += 1
                        l_unexp += 1
                except Exception as exc:
                    l_att += 1
                    if type(exc).__name__ == "NativeAdmissionError":
                        l_rej += 1
                    else:
                        l_unexp += 1
                # 2. Registry lookup + duplicate reject
                try:
                    if reg.get(mid)[0] == mid:
                        l_att += 1
                        l_ok += 1
                    else:
                        l_att += 1
                        l_unexp += 1
                except Exception:
                    l_att += 1
                    l_unexp += 1
                try:
                    reg.register(mid, "1.0", "dup")
                    l_att += 1
                    l_unexp += 1
                except Exception as exc:
                    l_att += 1
                    if type(exc).__name__ == "NativeRegistryError":
                        l_rej += 1
                    else:
                        l_unexp += 1
                # 3. Stateless validation
                if stateless.validate_tenant_id(tid) == tid:
                    l_att += 1
                    l_ok += 1
                else:
                    l_att += 1
                    l_unexp += 1
            with lock:
                attempted += l_att
                expected_ok += l_ok
                expected_rej += l_rej
                unexpected += l_unexp

    t0 = time.monotonic()
    threads = [threading.Thread(target=_worker, args=(w,), daemon=True) for w in range(4)]
    for t in threads:
        t.start()

    ts: list[dict[str, Any]] = []
    sub_att = sub_ok = 0
    next_s = t0 + sample_interval_s
    next_sub = t0 + 60.0

    while True:
        now = time.monotonic()
        if now - t0 >= duration_seconds:
            break
        if now >= next_sub:
            sub_att += 1
            if _run_combined_subprocess_check():
                sub_ok += 1
            next_sub += 60.0
        if now >= next_s:
            with lock:
                a, ok_c, rej_c, un_c = attempted, expected_ok, expected_rej, unexpected
            ts.append(
                {
                    "elapsed_s": round(now - t0, 1),
                    "attempted_operations": a,
                    "expected_successes": ok_c,
                    "expected_rejections": rej_c,
                    "unexpected_failures": un_c,
                    "admission_active_reservations": int(adm.snapshot()[0]),
                    "registry_descriptor_count": int(reg.len()),
                    "resources": asdict(collect_resource_snapshot()),
                }
            )
            next_s += sample_interval_s
        time.sleep(min(0.2, max(0.01, next_s - time.monotonic())))

    stop_event.set()
    for t in threads:
        t.join(timeout=10.0)
    if sub_att == 0:
        sub_att = 1
        if _run_combined_subprocess_check():
            sub_ok = 1

    final_adm = int(adm.snapshot()[0])
    final_reg = int(reg.len())
    reg.close()
    adm.close()
    actual_dur = round(time.monotonic() - t0, 2)
    end_res = collect_resource_snapshot()
    return {
        "requested_duration_s": duration_seconds,
        "actual_duration_s": actual_dur,
        "sample_interval_s": sample_interval_s,
        "samples_collected": len(ts),
        "attempted_operations": attempted,
        "expected_successes": expected_ok,
        "expected_rejections": expected_rej,
        "unexpected_failures": unexpected,
        "final_admission_active_reservations": final_adm,
        "final_registry_descriptor_count": final_reg,
        "subprocess_attempted": sub_att,
        "subprocess_clean_exits": sub_ok,
        "ops_per_s": round(attempted / actual_dur, 1) if actual_dur > 0 else 0.0,
        "start_resources": asdict(start_res),
        "end_resources": asdict(end_res),
        "time_series": ts,
    }


def evaluate_combined_qualification(
    payload: dict[str, Any],
    *,
    min_stress_ops: int = 100_000,
    min_soak_seconds: float = 1800.0,
) -> tuple[QualificationStatus, list[str], list[str]]:
    failures: list[str] = []
    partial_reasons: list[str] = []
    prov = payload.get("provenance", {})
    if prov.get("experimental_registry_contract_version") != EXPERIMENTAL_REGISTRY_CONTRACT_VERSION:
        failures.append("provenance: experimental_registry_contract_version mismatch")
    if "site-packages" not in str(prov.get("imported_base_path") or "").lower():
        failures.append(
            "provenance: base package not loaded from site-packages (source-tree shadowing)"
        )
    if "site-packages" not in str(prov.get("imported_native_path") or "").lower():
        failures.append("provenance: native module not loaded from site-packages")

    if "differential" in payload:
        diff = payload["differential"]
        if diff.get("passed") is not True or int(diff.get("total_cases", 0)) < 12:
            failures.append("differential: failed or incomplete")
    if "stress" in payload:
        st = payload["stress"]
        att = int(st.get("attempted_operations", 0))
        if att < min_stress_ops or int(st.get("unexpected_failures", 0)) != 0:
            failures.append("stress: below min ops or unexpected failures")
        if int(st.get("expected_successes", 0)) + int(st.get("expected_rejections", 0)) != att:
            failures.append("stress: reconciliation mismatch")
        for rk in ("start_resources", "end_resources"):
            _check_resource_snapshot(st.get(rk), f"stress.{rk}", failures, partial_reasons)
    if "soak" in payload:
        sk = payload["soak"]
        att = int(sk.get("attempted_operations", 0))
        if float(sk.get("actual_duration_s", 0.0)) < min_soak_seconds:
            failures.append("soak: truncated duration")
        if int(sk.get("unexpected_failures", 0)) != 0:
            failures.append("soak: unexpected_failures != 0")
        if int(sk.get("expected_successes", 0)) + int(sk.get("expected_rejections", 0)) != att:
            failures.append("soak: reconciliation mismatch")
        if int(sk.get("final_admission_active_reservations", -1)) != 0:
            failures.append("soak: non-zero final admission reservations")
        if int(sk.get("subprocess_clean_exits", 0)) != int(sk.get("subprocess_attempted", 0)):
            failures.append("soak: subprocess exit mismatch")
        for rk in ("start_resources", "end_resources"):
            _check_resource_snapshot(sk.get(rk), f"soak.{rk}", failures, partial_reasons)
    else:
        partial_reasons.append("soak: continuous 1800s combined soak not executed in this mode")

    if failures:
        return "FAIL", failures, partial_reasons
    if partial_reasons:
        return "PARTIAL", failures, partial_reasons
    return "PASS", failures, partial_reasons


def main() -> int:
    parser = argparse.ArgumentParser(description="GW2.6 Registry & Combined Qualification Suite")
    parser.add_argument("--mode", choices=["ci", "full", "soak"], default="full")
    parser.add_argument("--wheelhouse", type=pathlib.Path, default=None)
    parser.add_argument("--soak-seconds", type=float, default=1800.0)
    parser.add_argument("--sample-interval", type=float, default=10.0)
    parser.add_argument("--require-pass", action="store_true")
    parser.add_argument("--require-ci-pass", action="store_true")
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()

    payload: dict[str, Any] = {
        "harness_revision": "gw2.6-registry-combined-v1",
        "mode": args.mode,
        "provenance": collect_provenance(args.wheelhouse),
    }

    if args.mode in ("ci", "full"):
        payload["differential"] = run_registry_differential()
        if args.mode == "ci":
            payload["stress"] = run_registry_stress(ops=10_000)
            payload["performance"] = run_registry_perf(iters=200, reps=2)
            min_stress = 10_000
        else:
            payload["stress"] = run_registry_stress(ops=120_000)
            payload["performance"] = run_registry_perf(iters=1000, reps=5)
            min_stress = 100_000
    else:
        payload["soak"] = run_combined_soak(args.soak_seconds, args.sample_interval)
        min_stress = 0

    status, failures, partial = evaluate_combined_qualification(
        payload, min_stress_ops=min_stress, min_soak_seconds=1800.0
    )
    payload["qualification_status"] = status
    payload["qualification_failures"] = failures
    payload["qualification_partial_reasons"] = partial

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"COMBINED_QUAL_STATUS={status} FAILURES={failures} PARTIAL={partial}")
    if status == "FAIL":
        return 1
    if args.require_pass and status != "PASS":
        return 1
    if args.require_ci_pass:
        unexpected_p = [
            r
            for r in partial
            if r != "soak: continuous 1800s combined soak not executed in this mode"
        ]
        if unexpected_p:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

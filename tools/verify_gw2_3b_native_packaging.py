"""Clean-environment wheel inspection and installation qualification for GW2.3-B.

Verifies:
1. Base `kaiwen-gateway` wheel is pure Python (`py3-none-any`) with zero
   unconditional runtime `Requires-Dist` dependencies in `METADATA`.
2. Companion `kaiwen-gateway-native` wheel has `cp311-abi3` tag, exports
   `_kaiwen_gateway_native`, does not shadow `kaiwen_gateway/`, does not ship
   `_test_trigger_panic`, and pins `kaiwen-gateway==0.1.0b2`.
3. Isolated virtualenv offline wheelhouse installation scenarios:
   - Base package only (Python backend works; `native` fails with Unavailable).
   - Base + native companion (zero threads spawned on import; default remains
     `python`; explicit `native` works across representative validators).
   - Native uninstall followed by pure-Python usage.
   (Full 10-validator, version-mismatch, and missing-symbol suites execute via
   `KAIWEN_REQUIRE_NATIVE=1 pytest tests/test_gw2_3a_native_backend.py`.)
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import zipfile
from typing import Any


def _run(
    cmd: list[str], *, cwd: pathlib.Path | None = None, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def _venv_python(venv_dir: pathlib.Path) -> pathlib.Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def inspect_wheels(wheelhouse: pathlib.Path) -> dict[str, Any]:
    base_wheels = sorted(wheelhouse.glob("kaiwen_gateway-0.1.0b2-*.whl"))
    native_wheels = sorted(wheelhouse.glob("kaiwen_gateway_native-0.1.0b2-*.whl"))
    if len(base_wheels) != 1:
        raise RuntimeError(f"Expected 1 base wheel, found: {[w.name for w in base_wheels]}")
    if len(native_wheels) != 1:
        raise RuntimeError(f"Expected 1 native wheel, found: {[w.name for w in native_wheels]}")

    base_whl = base_wheels[0]
    native_whl = native_wheels[0]

    assert base_whl.name.endswith("-py3-none-any.whl"), (
        f"Base wheel must remain pure Python py3-none-any, got {base_whl.name}"
    )
    with zipfile.ZipFile(base_whl) as bzf:
        base_meta_files = [n for n in bzf.namelist() if n.endswith(".dist-info/METADATA")]
        assert len(base_meta_files) == 1, f"Expected 1 METADATA in base wheel: {base_meta_files}"
        base_meta = bzf.read(base_meta_files[0]).decode("utf-8")
        unconditional_deps = [
            line
            for line in base_meta.splitlines()
            if line.startswith("Requires-Dist:") and "; extra ==" not in line
        ]
        assert not unconditional_deps, (
            f"Base wheel must have zero unconditional runtime deps: {unconditional_deps}"
        )

    assert "-cp311-abi3-" in native_whl.name, (
        f"Native wheel must carry cp311-abi3 tag, got {native_whl.name}"
    )

    with zipfile.ZipFile(native_whl) as zf:
        names = zf.namelist()
        meta_files = [n for n in names if n.endswith(".dist-info/METADATA")]
        assert len(meta_files) == 1, f"Expected 1 METADATA in native wheel: {meta_files}"
        metadata_text = zf.read(meta_files[0]).decode("utf-8")
        wheel_files = [n for n in names if n.endswith(".dist-info/WHEEL")]
        assert len(wheel_files) == 1
        wheel_text = zf.read(wheel_files[0]).decode("utf-8")

    # Verify minimal contents, no shadowing of `kaiwen_gateway/`, and no leaked paths.
    assert not any(n.startswith("kaiwen_gateway/") for n in names), (
        f"Native wheel must not shadow kaiwen_gateway/: {names}"
    )
    assert any(n.startswith("_kaiwen_gateway_native") for n in names), (
        f"Native wheel missing _kaiwen_gateway_native extension: {names}"
    )
    assert "Requires-Dist: kaiwen-gateway==0.1.0b2" in metadata_text, (
        f"Native wheel missing exact base version pin:\n{metadata_text}"
    )
    assert "Tag: cp311-abi3-" in wheel_text, f"Missing cp311-abi3 tag in WHEEL:\n{wheel_text}"

    return {
        "base_wheel": base_whl.name,
        "base_size_bytes": base_whl.stat().st_size,
        "native_wheel": native_whl.name,
        "native_size_bytes": native_whl.stat().st_size,
        "native_entries": names,
    }


def run_clean_install_matrix(wheelhouse: pathlib.Path, python_exe: str) -> dict[str, Any]:
    results: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="kw_gw23b_") as tmp:
        tmp_path = pathlib.Path(tmp)
        venv_dir = tmp_path / "venv"
        _run(["uv", "venv", "--python", python_exe, str(venv_dir)])
        vpy = _venv_python(venv_dir)

        # Scenario 1 & 3: Base package only (offline wheelhouse).
        _run(
            [
                "uv",
                "pip",
                "install",
                "--python",
                str(vpy),
                "--no-index",
                "--find-links",
                str(wheelhouse),
                "kaiwen-gateway==0.1.0b2",
            ]
        )
        base_only_script = "\n".join(
            [
                "from kaiwen_gateway.core.backend import (",
                "    NativeBackendUnavailableError, get_backend_info, get_validation_backend",
                ")",
                "be = get_validation_backend()",
                "assert be.backend_name == 'python'",
                "assert be.validate_tenant_id('t-base') == 't-base'",
                "info = get_backend_info('native')",
                "assert info.availability_status == 'unavailable'",
                "try:",
                "    get_validation_backend('native')",
                "    raise AssertionError('expected NativeBackendUnavailableError')",
                "except NativeBackendUnavailableError:",
                "    pass",
                "print('BASE_ONLY_OK')",
            ]
        )
        _run([str(vpy), "-c", base_only_script], cwd=tmp_path)
        results["base_only_and_unavailable"] = "PASS"

        # Scenario 2, 6, 7, 9: Offline install of compatible native companion.
        _run(
            [
                "uv",
                "pip",
                "install",
                "--python",
                str(vpy),
                "--no-index",
                "--find-links",
                str(wheelhouse),
                "kaiwen-gateway-native==0.1.0b2",
            ]
        )
        with_native_script = (
            "import threading;"
            "before = threading.active_count();"
            "import _kaiwen_gateway_native as nat;"
            "from kaiwen_gateway.core.backend import get_backend_info, get_validation_backend;"
            "assert threading.active_count() == before;"
            "assert not hasattr(nat, '_test_trigger_panic');"
            "py_be = get_validation_backend();"
            "assert py_be.backend_name == 'python';"
            "nat_be = get_validation_backend('native');"
            "assert nat_be.backend_name == 'native';"
            "assert nat_be.validate_tenant_id('t-nat') == 't-nat';"
            "assert nat_be.validate_scopes(['b.s', 'a.s']) == frozenset({'a.s', 'b.s'});"
            "cfg = nat_be.core_config_from_mapping({'instance_name': 'edge-1'});"
            "assert nat_be.validate_core_config(cfg) == cfg;"
            "info = get_backend_info('native');"
            "assert info.native_available is True;"
            "assert info.native_package_version == '0.1.0b2';"
            "assert info.availability_status == 'available';"
            "print('WITH_NATIVE_OK')"
        )
        _run([str(vpy), "-c", with_native_script], cwd=tmp_path)
        results["offline_native_install_and_default_python"] = "PASS"

        # Scenario 8: Uninstall native companion -> pure Python still works cleanly.
        _run(["uv", "pip", "uninstall", "--python", str(vpy), "kaiwen-gateway-native"])
        _run([str(vpy), "-c", base_only_script], cwd=tmp_path)
        results["uninstall_native_fallback_to_python"] = "PASS"

    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify GW2.3-B native companion wheels")
    parser.add_argument("--wheelhouse", type=pathlib.Path, required=True)
    parser.add_argument("--python", type=str, default=sys.executable)
    args = parser.parse_args()

    wheel_info = inspect_wheels(args.wheelhouse)
    install_results = run_clean_install_matrix(args.wheelhouse, args.python)
    print(json.dumps({"wheels": wheel_info, "install_matrix": install_results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""GW2.3-A stateless native backend selection, error mapping, and FFI boundary tests.

Runs in two modes:
- Pure-Python mode (default CI without native wheel): verifies backend selection,
  fail-closed error contracts, fault-injected load/incompatibility paths, and
  zero regressions in existing Python Core validators.
- Native-required mode (`KAIWEN_REQUIRE_NATIVE=1` or when `_kaiwen_gateway_native`
  is installed): executes all real FFI boundary, Unicode, bounds, concurrency,
  and subprocess interpreter-exit tests against the actual compiled extension.
  When `KAIWEN_REQUIRE_NATIVE=1` is set, missing native extension FAILS rather
  than silently skipping.
"""

from __future__ import annotations

import concurrent.futures
import importlib
import os
import subprocess
import sys
import types
from typing import Any

import pytest

from kaiwen_gateway.core import (
    CORE_CONTRACT_VERSION,
    CallId,
    ConnectionId,
    CoreConfigurationError,
    InvalidIdentityError,
    InvalidModuleDescriptorError,
    InvalidModuleIdError,
    InvalidScopeError,
    PermissionScope,
    PrincipalId,
    ProviderId,
    TenantId,
    UnsupportedContractVersionError,
)
from kaiwen_gateway.core.backend import (
    BACKEND_NATIVE,
    BACKEND_PYTHON,
    EXPECTED_BINDING_CONTRACT_VERSION,
    NATIVE_MODULE_NAME,
    SUPPORTED_BACKENDS,
    BackendInfo,
    NativeBackendIncompatibleError,
    NativeBackendLoadError,
    NativeBackendUnavailableError,
    get_backend_info,
    get_validation_backend,
)


def _has_real_native_extension() -> bool:
    try:
        importlib.import_module(NATIVE_MODULE_NAME)
        return True
    except ImportError:
        return False


REQUIRE_NATIVE = os.environ.get("KAIWEN_REQUIRE_NATIVE", "0") == "1"
HAS_NATIVE = _has_real_native_extension()


def _require_or_skip_native() -> Any:
    if HAS_NATIVE:
        return importlib.import_module(NATIVE_MODULE_NAME)
    if REQUIRE_NATIVE:
        pytest.fail(
            f"KAIWEN_REQUIRE_NATIVE=1 is set but {NATIVE_MODULE_NAME!r} is not importable; "
            "native-required test jobs must never silently skip"
        )
    pytest.skip(f"{NATIVE_MODULE_NAME!r} not installed in pure-Python environment")


# ---------------------------------------------------------------------------
# Backend Selection, Diagnostics & Fault-Injection Contracts (Pure-Python Safe)
# ---------------------------------------------------------------------------


def test_supported_backends_excludes_auto_and_defaults_to_python() -> None:
    assert SUPPORTED_BACKENDS == frozenset({BACKEND_PYTHON, BACKEND_NATIVE})
    assert "auto" not in SUPPORTED_BACKENDS

    default_backend = get_validation_backend()
    assert default_backend.backend_name == "python"
    assert default_backend.validate_tenant_id("tenant-1") == "tenant-1"

    with pytest.raises(CoreConfigurationError) as exc_info:
        get_validation_backend("auto")  # type: ignore[arg-type]
    assert exc_info.value.field_name == "backend"

    with pytest.raises(CoreConfigurationError):
        get_validation_backend("rust")  # type: ignore[arg-type]


def test_explicit_native_selection_fails_closed_when_unavailable() -> None:
    def _missing_loader() -> Any:
        err = ModuleNotFoundError("No module named '_kaiwen_gateway_native'")
        err.name = NATIVE_MODULE_NAME
        raise err

    with pytest.raises(NativeBackendUnavailableError):
        get_validation_backend("native", _module_loader=_missing_loader)

    info = get_backend_info("native", _module_loader=_missing_loader)
    assert isinstance(info, BackendInfo)
    assert info.requested_backend == "native"
    assert info.selected_backend == "unavailable"
    assert info.native_available is False
    assert info.availability_status == "unavailable"
    assert info.core_contract_version == CORE_CONTRACT_VERSION


def test_native_loader_distinguishes_import_init_missing_symbols_and_version_mismatch() -> None:
    # 1. Transitive ModuleNotFoundError -> NativeBackendLoadError (not Unavailable).
    def _transitive_missing() -> Any:
        err = ModuleNotFoundError("No module named 'some_transitive_dep'")
        err.name = "some_transitive_dep"
        raise err

    with pytest.raises(NativeBackendLoadError):
        get_validation_backend("native", _module_loader=_transitive_missing)
    assert get_backend_info("python", _module_loader=_transitive_missing).availability_status == (
        "load_error"
    )

    # 2. Generic ImportError / DLL load failure -> NativeBackendLoadError.
    def _dll_load_fail() -> Any:
        raise ImportError("DLL load failed")

    with pytest.raises(NativeBackendLoadError):
        get_validation_backend("native", _module_loader=_dll_load_fail)

    # 3. Runtime initialization exception -> NativeBackendLoadError.
    def _init_boom() -> Any:
        raise RuntimeError("init failed")

    with pytest.raises(NativeBackendLoadError):
        get_validation_backend("native", _module_loader=_init_boom)

    # 4. Missing required exported symbols -> NativeBackendLoadError.
    incomplete = types.SimpleNamespace(
        BINDING_CONTRACT_VERSION=EXPECTED_BINDING_CONTRACT_VERSION,
        CORE_CONTRACT_VERSION=CORE_CONTRACT_VERSION,
        CRATE_VERSION="0.1.0-alpha.0",
    )
    with pytest.raises(NativeBackendLoadError):
        get_validation_backend("native", _module_loader=lambda: incomplete)

    # 5. Binding contract version mismatch -> NativeBackendIncompatibleError.
    def _full_stub(**overrides: Any) -> Any:
        ns = types.SimpleNamespace(
            BINDING_CONTRACT_VERSION=EXPECTED_BINDING_CONTRACT_VERSION,
            CORE_CONTRACT_VERSION=CORE_CONTRACT_VERSION,
            CRATE_VERSION="0.1.0-alpha.0",
            NATIVE_ABI_TARGET="abi3-py311",
            NativeValidationError=type("NativeValidationError", (Exception,), {}),
            validate_tenant_id=lambda v: v,
            validate_connection_id=lambda v: v,
            validate_call_id=lambda v: v,
            validate_principal_id=lambda v: v,
            validate_provider_id=lambda v: v,
            validate_provider_call_ref=lambda v: v,
            validate_module_id=lambda v: v,
            validate_scope=lambda v: v,
            validate_scopes=lambda v: frozenset(v),
            validate_contract_version=lambda v: v,
            validate_core_config_fields=lambda *a: a,
            validate_core_config_mapping=lambda d: ("default", 25, 10, "disabled", "disabled"),
        )
        for k, val in overrides.items():
            setattr(ns, k, val)
        return ns

    with pytest.raises(NativeBackendIncompatibleError):
        get_validation_backend(
            "native", _module_loader=lambda: _full_stub(BINDING_CONTRACT_VERSION="2.0")
        )
    assert (
        get_backend_info(
            "native", _module_loader=lambda: _full_stub(BINDING_CONTRACT_VERSION="2.0")
        ).availability_status
        == "incompatible"
    )

    with pytest.raises(NativeBackendIncompatibleError):
        get_validation_backend(
            "native", _module_loader=lambda: _full_stub(CORE_CONTRACT_VERSION="9.9")
        )
    with pytest.raises(NativeBackendIncompatibleError):
        get_validation_backend(
            "native", _module_loader=lambda: _full_stub(NATIVE_ABI_TARGET="cp312-only")
        )
    with pytest.raises(NativeBackendLoadError):
        get_validation_backend(
            "native", _module_loader=lambda: _full_stub(NativeValidationError="not-a-type")
        )

    # 6. Native execution failure MUST propagate directly without silent Python retry.
    def _boom_validator(_v: object) -> str:
        raise RuntimeError("kaiwen native backend internal panic")

    native_backend = get_validation_backend(
        "native", _module_loader=lambda: _full_stub(validate_tenant_id=_boom_validator)
    )
    with pytest.raises(RuntimeError, match="internal panic"):
        native_backend.validate_tenant_id("valid-tenant-id")


def test_python_backend_matches_core_validators_end_to_end() -> None:
    py_be = get_validation_backend("python")
    assert py_be.validate_tenant_id(TenantId("t-1")) == "t-1"
    assert py_be.validate_connection_id(ConnectionId("c-1")) == "c-1"
    assert py_be.validate_call_id(CallId("call-1")) == "call-1"
    assert py_be.validate_principal_id(PrincipalId("p-1")) == "p-1"
    assert py_be.validate_provider_id(ProviderId("prov-1")) == "prov-1"
    assert py_be.validate_provider_call_ref(None) is None
    assert py_be.validate_provider_call_ref("ref/1:2") == "ref/1:2"
    assert py_be.validate_module_id("voice_mod_1") == "voice_mod_1"
    assert py_be.validate_scope(PermissionScope("voice.stream")) == "voice.stream"
    assert py_be.validate_scopes(["b.scope", PermissionScope("a.scope")]) == frozenset(
        {"a.scope", "b.scope"}
    )
    assert py_be.validate_contract_version("1.0") == "1.0"
    cfg = py_be.core_config_from_mapping(
        {"instance_name": "gw-1", "max_concurrent_connections": 20, "max_connections_per_tenant": 5}
    )
    assert py_be.validate_core_config(cfg) == cfg


# ---------------------------------------------------------------------------
# Real Compiled Native Extension Tests (NEVER silently skipped if KAIWEN_REQUIRE_NATIVE=1)
# ---------------------------------------------------------------------------


def test_native_extension_metadata_and_no_production_panic_hook() -> None:
    mod = _require_or_skip_native()
    assert mod.BINDING_CONTRACT_VERSION == EXPECTED_BINDING_CONTRACT_VERSION
    assert mod.CORE_CONTRACT_VERSION == CORE_CONTRACT_VERSION
    assert mod.NATIVE_ABI_TARGET == "abi3-py311"
    assert isinstance(mod.CRATE_VERSION, str) and len(mod.CRATE_VERSION) > 0
    assert not hasattr(mod, "_test_trigger_panic"), (
        "Production/default native extension must NEVER export _test_trigger_panic"
    )

    info = get_backend_info("native")
    assert info.native_available is True
    assert info.selected_backend == "native"
    assert info.availability_status == "available"


def test_native_all_ten_validators_valid_invalid_boundaries_and_exceptions() -> None:
    _require_or_skip_native()
    be = get_validation_backend("native")

    # Valid + wrapper dataclass unwrapping + exact boundary lengths (64 & 128).
    id_64 = "a" + "b" * 63
    ref_128 = "r" + "x" * 127
    assert be.validate_tenant_id(id_64) == id_64
    assert be.validate_tenant_id(TenantId("tenant_1")) == "tenant_1"
    assert be.validate_connection_id(ConnectionId("conn-1")) == "conn-1"
    assert be.validate_call_id(CallId("call:1")) == "call:1"
    assert be.validate_principal_id(PrincipalId("usr.1")) == "usr.1"
    assert be.validate_provider_id(ProviderId("prov-1")) == "prov-1"
    assert be.validate_provider_call_ref(None) is None
    assert be.validate_provider_call_ref(ref_128) == ref_128
    assert be.validate_module_id("m" + "0" * 63) == "m" + "0" * 63
    assert be.validate_scope("a" + "b" * 63) == "a" + "b" * 63
    assert be.validate_scope(PermissionScope("events.read")) == "events.read"
    assert be.validate_scopes(["z.one", "a.two", "z.one"]) == frozenset({"a.two", "z.one"})
    assert be.validate_contract_version("1.0") == "1.0"

    # Exact boundary failures (+1 char, oversized 100k, NUL, trailing newline, lone surrogate, non-ASCII).
    for bad in ("", "a" * 65, "a" * 100_000, "abc\x00def", "abc\n", "abc\ud800def", "ténant", 123):
        with pytest.raises(InvalidIdentityError) as ie:
            be.validate_tenant_id(bad)
        assert ie.value.field_name == "tenant_id"
        assert ie.value.__cause__ is None

    with pytest.raises(InvalidIdentityError) as ref_err:
        be.validate_provider_call_ref("r" + "x" * 128)
    assert ref_err.value.field_name == "provider_call_ref"

    with pytest.raises(InvalidModuleIdError) as mod_err:
        be.validate_module_id("BadMod")
    assert mod_err.value.module_id == "BadMod"

    with pytest.raises(InvalidScopeError) as sc_err:
        be.validate_scope("UPPER", field_name="custom_scopes")
    assert sc_err.value.field_name == "custom_scopes"

    # Scopes collection edge cases: 65 duplicates, str/bytes/dict rejected, failing iterator sanitized.
    with pytest.raises(InvalidScopeError):
        be.validate_scopes(["a.scope"] * 65)
    for bad_col in ("a.scope", b"a.scope", bytearray(b"a.scope"), {"a.scope": 1}, 42):
        with pytest.raises(InvalidScopeError):
            be.validate_scopes(bad_col)

    def _exploding_iter() -> Any:
        yield "a.scope"
        raise RuntimeError("secret-iterator-boom")

    with pytest.raises(InvalidScopeError) as iter_err:
        be.validate_scopes(_exploding_iter())
    assert iter_err.value.__cause__ is None
    assert "secret-iterator-boom" not in str(iter_err.value)

    # Contract version distinguishes InvalidModuleDescriptorError vs UnsupportedContractVersionError.
    with pytest.raises(InvalidModuleDescriptorError):
        be.validate_contract_version("   ")
    with pytest.raises(InvalidModuleDescriptorError):
        be.validate_contract_version(" 1.0 ")
    with pytest.raises(UnsupportedContractVersionError) as ver_err:
        be.validate_contract_version("2.0", module_id="my_mod")
    assert ver_err.value.module_id == "my_mod"

    # CoreConfig: valid, bool-as-int rejected, huge int rejected as CoreConfigurationError (not OverflowError),
    # unknown key rejected, oversized mapping (>64 keys) rejected.
    cfg = be.core_config_from_mapping(
        {
            "instance_name": "edge-01",
            "max_concurrent_connections": 100,
            "max_connections_per_tenant": 20,
            "ingress_mode": "synthetic",
            "events_ingress_mode": "authenticated",
        }
    )
    assert be.validate_core_config(cfg) == cfg

    with pytest.raises(CoreConfigurationError):
        be.core_config_from_mapping({"max_concurrent_connections": True})
    with pytest.raises(CoreConfigurationError):
        be.core_config_from_mapping({"max_concurrent_connections": 10**40})
    with pytest.raises(CoreConfigurationError):
        be.core_config_from_mapping({"max_concurrent_connections": -(10**40)})
    with pytest.raises(CoreConfigurationError):
        be.core_config_from_mapping({"unknown_secret_key": "x"})
    with pytest.raises(CoreConfigurationError):
        be.core_config_from_mapping({f"k{i}": i for i in range(65)})


def test_native_concurrent_stateless_calls_and_subprocess_lifecycle() -> None:
    _require_or_skip_native()
    be = get_validation_backend("native")

    def _worker(tid: int) -> int:
        ok = 0
        for i in range(250):
            assert be.validate_tenant_id(f"tenant-{tid}-{i}") == f"tenant-{tid}-{i}"
            cfg = be.core_config_from_mapping({"instance_name": f"inst-{tid}"})
            assert cfg.instance_name == f"inst-{tid}"
            ok += 1
        return ok

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_worker, range(8)))
    assert results == [250] * 8

    # Subprocess import side-effect check + clean Py_FinalizeEx exit.
    script = (
        "import sys, threading; "
        "before = threading.active_count(); "
        "import _kaiwen_gateway_native as m; "
        "from kaiwen_gateway.core.backend import get_validation_backend; "
        "after = threading.active_count(); "
        "assert after == before, f'unexpected threads: {before} -> {after}'; "
        "be = get_validation_backend('native'); "
        "assert be.validate_tenant_id('subproc-ok') == 'subproc-ok'; "
    )
    for _ in range(3):
        proc = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, f"stderr={proc.stderr!r}"

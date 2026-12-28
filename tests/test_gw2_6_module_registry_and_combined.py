"""WP-14 & WP-17 Red-First Acceptance & Combined Coexistence Tests for NativeDescriptorRegistry.

Covers:
- Default 'python' backend, 'auto' rejection, fail-closed native unavailability.
- Descriptor registration, validation, atomic duplicate rejection, lookup (get/find/contains/__contains__),
  deterministic registration ordering, snapshot independence (input/output mutation isolation),
  no invented removal methods, explicit/double close, post-close errors, cross-registry isolation,
  oversized/invalid-Unicode/lone-surrogate rejection, concurrent barrier races, subprocess exit.
- WP-17 Combined Coexistence: NativeAdmissionController + NativeDescriptorRegistry + stateless
  validators coexisting in one process with independent lifecycles and zero contamination.
"""

from __future__ import annotations

import asyncio
import importlib
import os
import subprocess
import sys
import threading

import pytest

from kaiwen_gateway.core.backend import NativeBackendUnavailableError, get_validation_backend
from kaiwen_gateway.core.contracts import ModuleDescriptor
from kaiwen_gateway.core.exceptions import (
    DuplicateModuleError,
    InvalidModuleDescriptorError,
    InvalidModuleIdError,
    ModuleNotRegisteredError,
    ModuleRegistryClosedError,
    UnsupportedContractVersionError,
)
from kaiwen_gateway.core.experimental_admission import NativeAdmissionController
from kaiwen_gateway.core.experimental_registry import (
    NativeDescriptorRegistry,
    create_experimental_descriptor_registry,
)
from kaiwen_gateway.core.identity import VerifiedConnectionContext

REQUIRE_NATIVE = os.environ.get("KAIWEN_REQUIRE_NATIVE") == "1"


def _native_registry_available() -> bool:
    try:
        mod = importlib.import_module("_kaiwen_gateway_native")
        return hasattr(mod, "_NativeModuleRegistry")
    except ImportError:
        return False


def _skip_unless_native() -> None:
    if not _native_registry_available():
        if REQUIRE_NATIVE:
            pytest.fail(
                "KAIWEN_REQUIRE_NATIVE=1 set, but _kaiwen_gateway_native._NativeModuleRegistry is missing"
            )
        pytest.skip("experimental native registry extension not installed in pure-Python venv")


# ---------------------------------------------------------------------------
# 1. Pure-Python Default & Fail-Closed Selection (Always Runs)
# ---------------------------------------------------------------------------


def test_experimental_registry_default_is_python_and_auto_forbidden() -> None:
    reg = create_experimental_descriptor_registry()
    assert reg.backend_name == "python"
    assert len(reg) == 0

    with pytest.raises(ValueError, match="Unsupported experimental registry backend"):
        create_experimental_descriptor_registry(backend="auto")  # type: ignore[arg-type]


def test_experimental_registry_native_fails_closed_when_unavailable() -> None:
    if _native_registry_available():
        reg = create_experimental_descriptor_registry(backend="native")
        assert reg.backend_name == "native"
    else:
        with pytest.raises(NativeBackendUnavailableError):
            create_experimental_descriptor_registry(backend="native")


@pytest.mark.parametrize("backend", ["python", "native"])
def test_descriptor_registry_contract_parity_and_isolation(backend: str) -> None:
    if backend == "native":
        _skip_unless_native()
    reg_a = NativeDescriptorRegistry(backend=backend)  # type: ignore[arg-type]
    reg_b = NativeDescriptorRegistry(backend=backend)  # type: ignore[arg-type]

    # Append-only invariant: no invented unregister/remove/clear methods.
    for forbidden in ("unregister", "remove", "pop", "clear", "replace", "update"):
        assert not hasattr(reg_a, forbidden)

    d1 = ModuleDescriptor(module_id="voice", contract_version="1.0", description="Voice module")
    d2 = ModuleDescriptor(module_id="events", contract_version="1.0", description="Events module")
    out1 = reg_a.register(d1)
    assert out1 == d1
    reg_a.register(d2)

    # Atomic duplicate rejection preserves existing entry and count.
    with pytest.raises(DuplicateModuleError) as dup:
        reg_a.register(
            ModuleDescriptor(module_id="voice", contract_version="1.0", description="Dup")
        )
    assert dup.value.module_id == "voice"
    assert len(reg_a) == 2
    assert reg_a.get("voice").description == "Voice module"

    # Lookup & ordering & snapshot independence.
    assert reg_a.module_ids() == ("voice", "events")
    assert list(reg_a) == ["voice", "events"]
    assert reg_a.descriptors() == (d1, d2)
    mapping = reg_a.as_mapping()
    with pytest.raises(TypeError):
        mapping["hack"] = d1  # type: ignore[index]

    assert reg_a.find("events") == d2
    assert reg_a.find("missing_mod") is None
    with pytest.raises(ModuleNotRegisteredError):
        reg_a.get("missing_mod")

    # contains() validates; __contains__ (`in`) is non-throwing on malformed IDs.
    assert reg_a.contains("voice") is True
    assert reg_a.contains("missing_mod") is False
    with pytest.raises(InvalidModuleIdError):
        reg_a.contains("INVALID UPPER!")
    assert ("INVALID UPPER!" in reg_a) is False
    assert (123 in reg_a) is False

    # Cross-registry isolation.
    assert len(reg_b) == 0
    assert reg_b.find("voice") is None

    # Invalid inputs (non-descriptor, bad ID, unsupported version, oversized description, lone surrogate).
    with pytest.raises(InvalidModuleDescriptorError):
        reg_a.register("not-a-descriptor")  # type: ignore[arg-type]
    with pytest.raises(InvalidModuleIdError):
        reg_a.register(ModuleDescriptor(module_id="Bad-ID", contract_version="1.0"))
    with pytest.raises(UnsupportedContractVersionError) as ver_exc:
        reg_a.register(ModuleDescriptor(module_id="mod_v2", contract_version="2.0"))
    assert ver_exc.value.module_id == "mod_v2"
    with pytest.raises(InvalidModuleDescriptorError):
        reg_a.register(
            ModuleDescriptor(module_id="mod_big", contract_version="1.0", description="a" * 257)
        )
    # Documented intentional UTF-8 hardening: native rejects lone surrogates in description.
    if backend == "native":
        with pytest.raises(InvalidModuleDescriptorError):
            reg_a.register(
                ModuleDescriptor(module_id="mod_sur", contract_version="1.0", description="\ud800")
            )

    # Explicit close + double close + post-close operations fail closed (closed takes precedence over input validation).
    assert "closed=False" in repr(reg_a)
    reg_a.close()
    reg_a.close()
    assert reg_a.is_closed is True
    assert "closed=True" in repr(reg_a)
    with pytest.raises(ModuleRegistryClosedError):
        reg_a.register(ModuleDescriptor(module_id="after_close", contract_version="1.0"))
    with pytest.raises(ModuleRegistryClosedError):
        reg_a.register(ModuleDescriptor(module_id="BAD-ID-AFTER-CLOSE", contract_version="1.0"))
    with pytest.raises(ModuleRegistryClosedError):
        reg_a.get("voice")
    with pytest.raises(ModuleRegistryClosedError):
        reg_a.get(123)  # type: ignore[arg-type]
    with pytest.raises(ModuleRegistryClosedError):
        reg_a.find("BAD-ID!")
    with pytest.raises(ModuleRegistryClosedError):
        _ = "voice" in reg_a


def test_native_registry_concurrent_registration_lookup_and_snapshot_barrier() -> None:
    _skip_unless_native()
    reg = NativeDescriptorRegistry(backend="native")
    n_threads = 8
    barrier = threading.Barrier(n_threads)
    results: list[str] = []
    lock = threading.Lock()

    def _worker(idx: int) -> None:
        barrier.wait(timeout=5.0)
        # All threads race to register 'shared_mod' AND their own unique module.
        try:
            reg.register(ModuleDescriptor(module_id="shared_mod", contract_version="1.0"))
            with lock:
                results.append("shared_ok")
        except DuplicateModuleError:
            with lock:
                results.append("shared_dup")
        reg.register(ModuleDescriptor(module_id=f"worker_{idx}", contract_version="1.0"))
        _ = reg.descriptors()
        _ = reg.find(f"worker_{idx}")

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)
        assert not t.is_alive()

    assert results.count("shared_ok") == 1
    assert results.count("shared_dup") == n_threads - 1
    assert len(reg) == n_threads + 1


# ---------------------------------------------------------------------------
# 2. WP-17 Combined Stateful Native Coexistence & Subprocess Exit
# ---------------------------------------------------------------------------


def test_wp17_combined_admission_registry_and_stateless_coexistence() -> None:
    """NativeAdmissionController, NativeDescriptorRegistry, and stateless validators coexist cleanly."""
    _skip_unless_native()

    async def _run() -> None:
        stateless = get_validation_backend("native")
        adm = NativeAdmissionController(max_concurrent_connections=4, max_connections_per_tenant=2)
        reg = NativeDescriptorRegistry(backend="native")

        assert stateless.validate_tenant_id("tenant-coexist") == "tenant-coexist"
        reg.register(ModuleDescriptor(module_id="voice", contract_version="1.0"))
        lease = await adm.acquire(
            VerifiedConnectionContext(
                provider_id="synthetic",
                tenant_id="tenant-coexist",
                connection_id="conn-coexist-1",
                call_id="call-1",
                allowed_scopes=("synthetic:connect",),
            )
        )

        # Closing registry MUST NOT affect admission controller or stateless validators.
        reg.close()
        assert reg.is_closed is True
        assert adm.is_closed is False
        assert adm.snapshot().active_connections == 1
        assert stateless.validate_module_id("voice") == "voice"

        # Closing admission controller keeps active lease releasable.
        adm.close()
        assert await lease.release() is True
        assert adm.snapshot().active_connections == 0

    asyncio.run(_run())


def test_wp17_combined_interpreter_subprocess_exit() -> None:
    _skip_unless_native()
    code = (
        "import asyncio\n"
        "from kaiwen_gateway.core.contracts import ModuleDescriptor\n"
        "from kaiwen_gateway.core.experimental_admission import NativeAdmissionController\n"
        "from kaiwen_gateway.core.experimental_registry import NativeDescriptorRegistry\n"
        "from kaiwen_gateway.core.identity import VerifiedConnectionContext\n"
        "async def main():\n"
        "    adm = NativeAdmissionController(max_concurrent_connections=4, max_connections_per_tenant=4)\n"
        "    reg = NativeDescriptorRegistry(backend='native')\n"
        "    reg.register(ModuleDescriptor(module_id='mod_a', contract_version='1.0'))\n"
        "    _lease = await adm.acquire(VerifiedConnectionContext(provider_id='s', tenant_id='t', connection_id='c1', call_id='k1', allowed_scopes=('a:b',)))\n"
        "asyncio.run(main())\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert proc.returncode == 0, (
        f"Combined subprocess failed: rc={proc.returncode} stderr={proc.stderr}"
    )

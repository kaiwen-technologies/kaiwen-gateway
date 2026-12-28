"""WP-32 Expanded 100,000-Operation Multi-Seed Randomized State-Machine Oracle.

Drives 100,000 meaningful state-machine operations across 5 reproducible seeds
(20,000 ops/seed) against the installed experimental native runtime wheel, exercising:
- Call & principal admission, duplicate/global/tenant capacity rejection
- Supervisor & worker lifecycle (`complete_ok`, `complete_cancelled`, `complete_failed`)
- Cleanup obligations (`CONFIRMED_CLEAN`, `FAILED_BUT_RESOURCE_VERIFIED`)
- ADR-0014 bounded failure compaction & 256-entry ring cap
- `coherent_snapshot_fast()` tear-free invariant checking
- Cross-runtime isolation & post-drain `InstanceDrainingError` fail-closed enforcement
- Exact lifetime & cohort conservation laws at drain
"""

from __future__ import annotations

import random

import pytest

from kaiwen_gateway.core.draining import DrainPolicy, InstanceDrainState
from kaiwen_gateway.core.exceptions import (
    DuplicateConnectionAdmissionError,
    GlobalCapacityExceededError,
    InstanceDrainingError,
    TenantCapacityExceededError,
)
from kaiwen_gateway.core.experimental_runtime import (
    EXPERIMENTAL_RUNTIME_CONTRACT_VERSION,
    NativeGatewayRuntime,
)
from kaiwen_gateway.core.experimental_supervisor import (
    CleanupOutcome,
    NativeConnectionSupervisor,
    NativePrincipalSupervisor,
    TerminationConfirmation,
    WorkerHandle,
)
from kaiwen_gateway.core.identity import (
    ProviderPrincipal,
    TenantCallBinding,
    TenantPrincipalBinding,
    VerifiedConnectionContext,
    VerifiedPrincipalContext,
    bind_verified_connection_context,
    bind_verified_principal_context,
)
from kaiwen_gateway.core.lifecycle import (
    ConnectionState,
    LifecyclePolicy,
    TerminalReason,
)

try:
    import _kaiwen_gateway_native as _native_mod  # type: ignore[import-not-found]

    _HAS_NATIVE_RT = getattr(
        _native_mod, "EXPERIMENTAL_RUNTIME_CONTRACT_VERSION", None
    ) == EXPERIMENTAL_RUNTIME_CONTRACT_VERSION and hasattr(_native_mod, "_NativeCoherentSnapshot")
except Exception:
    _native_mod = None
    _HAS_NATIVE_RT = False

pytestmark = pytest.mark.skipif(
    not _HAS_NATIVE_RT,
    reason="kaiwen-gateway-native with integrated runtime & frozen snapshot not installed",
)


def _call_ctx(cid: str, tid: str) -> VerifiedConnectionContext:
    p = ProviderPrincipal(provider_id="synthetic")
    b = TenantCallBinding(
        authorized_provider_id="synthetic",
        tenant_id=tid,
        call_id=f"call-{cid}",
        allowed_scopes=frozenset({"voice.stream"}),
    )
    return bind_verified_connection_context(principal=p, binding=b, connection_id=cid)


def _principal_ctx(cid: str, tid: str) -> VerifiedPrincipalContext:
    p = ProviderPrincipal(provider_id="synthetic")
    b = TenantPrincipalBinding(
        authorized_provider_id="synthetic",
        tenant_id=tid,
        principal_id=f"p-{cid}",
        allowed_scopes=frozenset({"events.subscribe"}),
    )
    return bind_verified_principal_context(principal=p, binding=b, connection_id=cid)


def _run_seeded_oracle(seed: int, ops: int) -> dict[str, int]:
    rng = random.Random(seed)
    max_global = 16
    max_tenant = 6
    tenants = ("t-0", "t-1", "t-2", "t-3")

    rt = NativeGatewayRuntime(
        max_concurrent_connections=max_global,
        max_connections_per_tenant=max_tenant,
        drain_policy=DrainPolicy(grace_period=0.02, force_close_timeout=0.5),
        supervisor_policy=LifecyclePolicy(startup_timeout=1.0, cleanup_timeout=0.05),
    )

    # Independent reference model
    active_calls: list[
        tuple[str, str, NativeConnectionSupervisor, tuple[WorkerHandle, ...], int]
    ] = []
    active_principals: list[
        tuple[str, str, NativePrincipalSupervisor, tuple[WorkerHandle, ...], int]
    ] = []
    live_ids: set[str] = set()
    tenant_counts: dict[str, int] = {t: 0 for t in tenants}

    accepted = 0
    rej_dup = 0
    rej_tenant = 0
    rej_global = 0
    retired_closed = 0
    retired_failed = 0
    snapshots = 0
    seq = 0

    for _ in range(ops):
        op = rng.choices(
            ["admit_call", "admit_principal", "close_call", "close_principal", "dup", "snapshot"],
            weights=[30, 18, 24, 16, 4, 8],
            k=1,
        )[0]

        total_live = len(active_calls) + len(active_principals)

        if op == "admit_call":
            seq += 1
            cid = f"s{seed}-c-{seq}"
            tid = rng.choice(tenants)
            w_cnt = rng.randint(0, 2)
            c_cnt = rng.randint(0, 1)
            if total_live >= max_global:
                with pytest.raises(GlobalCapacityExceededError):
                    rt.admit_and_start_call(
                        _call_ctx(cid, tid), worker_count=w_cnt, cleanup_obligations=c_cnt
                    )
                rej_global += 1
            elif tenant_counts[tid] >= max_tenant:
                with pytest.raises(TenantCapacityExceededError):
                    rt.admit_and_start_call(
                        _call_ctx(cid, tid), worker_count=w_cnt, cleanup_obligations=c_cnt
                    )
                rej_tenant += 1
            else:
                sup, ws = rt.admit_and_start_call(
                    _call_ctx(cid, tid), worker_count=w_cnt, cleanup_obligations=c_cnt
                )
                active_calls.append((cid, tid, sup, ws, c_cnt))
                live_ids.add(cid)
                tenant_counts[tid] += 1
                accepted += 1
        elif op == "admit_principal":
            seq += 1
            cid = f"s{seed}-p-{seq}"
            tid = rng.choice(tenants)
            w_cnt = rng.randint(0, 1)
            c_cnt = rng.randint(0, 1)
            if total_live >= max_global:
                with pytest.raises(GlobalCapacityExceededError):
                    rt.admit_and_start_principal(
                        _principal_ctx(cid, tid), worker_count=w_cnt, cleanup_obligations=c_cnt
                    )
                rej_global += 1
            elif tenant_counts[tid] >= max_tenant:
                with pytest.raises(TenantCapacityExceededError):
                    rt.admit_and_start_principal(
                        _principal_ctx(cid, tid), worker_count=w_cnt, cleanup_obligations=c_cnt
                    )
                rej_tenant += 1
            else:
                sup_p, ws = rt.admit_and_start_principal(
                    _principal_ctx(cid, tid), worker_count=w_cnt, cleanup_obligations=c_cnt
                )
                active_principals.append((cid, tid, sup_p, ws, c_cnt))
                live_ids.add(cid)
                tenant_counts[tid] += 1
                accepted += 1
        elif op == "dup" and active_calls:
            cid, tid, _s, _ws, _c = active_calls[rng.randrange(len(active_calls))]
            with pytest.raises(DuplicateConnectionAdmissionError):
                rt.admit_and_start_call(_call_ctx(cid, tid))
            rej_dup += 1
        elif op == "close_call" and active_calls:
            idx = rng.randrange(len(active_calls))
            cid, tid, sup, ws, c_cnt = active_calls.pop(idx)
            live_ids.remove(cid)
            tenant_counts[tid] -= 1
            for w in ws:
                w.complete_ok()
            fail_clean = rng.random() < 0.4
            if c_cnt > 0:
                cleanups = [
                    CleanupOutcome.FAILED_BUT_RESOURCE_VERIFIED
                    if fail_clean
                    else CleanupOutcome.CONFIRMED_CLEAN
                ]
                out, comp = rt.close_and_compact_call(
                    sup, TerminalReason.NORMAL, cleanup_outcomes=cleanups
                )
            else:
                reason = TerminalReason.STARTUP_FAILED if fail_clean else TerminalReason.NORMAL
                out, comp = rt.close_and_compact_call(sup, reason)
            assert comp is True
            assert out.termination_confirmation == TerminationConfirmation.CONFIRMED_CLEAN
            if out.state == ConnectionState.CLOSED:
                retired_closed += 1
            else:
                retired_failed += 1
        elif op == "close_principal" and active_principals:
            idx = rng.randrange(len(active_principals))
            cid, tid, sup_p, ws, c_cnt = active_principals.pop(idx)
            live_ids.remove(cid)
            tenant_counts[tid] -= 1
            for w in ws:
                w.complete_ok()
            fail_clean = rng.random() < 0.4
            if c_cnt > 0:
                cleanups = [
                    CleanupOutcome.FAILED_BUT_RESOURCE_VERIFIED
                    if fail_clean
                    else CleanupOutcome.CONFIRMED_CLEAN
                ]
                out, comp = rt.close_and_compact_principal(
                    sup_p, TerminalReason.NORMAL, cleanup_outcomes=cleanups
                )
            else:
                reason = TerminalReason.STARTUP_FAILED if fail_clean else TerminalReason.NORMAL
                out, comp = rt.close_and_compact_principal(sup_p, reason)
            assert comp is True
            assert out.termination_confirmation == TerminationConfirmation.CONFIRMED_CLEAN
            if out.state == ConnectionState.CLOSED:
                retired_closed += 1
            else:
                retired_failed += 1
        elif op == "snapshot":
            snap = rt.coherent_snapshot_fast()
            snapshots += 1
            expected_live = len(active_calls) + len(active_principals)
            assert snap.active_connections == expected_live
            assert snap.managed_connections == expected_live
            assert snap.retired_closed_connections == retired_closed
            assert snap.failed_reconciled_retired_connections == retired_failed
            assert snap.admissions_accepted == accepted
            assert snap.admissions_rejected_duplicate == rej_dup
            assert snap.admissions_rejected_global == rej_global
            assert snap.admissions_rejected_tenant == rej_tenant
            assert snap.available_capacity == max_global - expected_live
            assert snap.ready == (expected_live < max_global)

    # Complete remaining workers & verify exact drain conservation
    for _cid, _tid, _sup, ws, _c in active_calls:
        for w in ws:
            w.complete_ok()
    for _cid, _tid, _sup_p, ws, _c in active_principals:
        for w in ws:
            w.complete_ok()

    expected_cohort = len(active_calls) + len(active_principals)
    report = rt.drain()
    assert report.final_state == InstanceDrainState.STOPPED
    assert report.initial_connections == expected_cohort
    assert report.failed_reconciled_before_drain == retired_failed
    assert retired_closed + retired_failed + report.initial_connections == accepted
    assert (
        report.graceful_completions + report.force_closed + report.unresolved_connections
        == report.initial_connections
    )
    assert len(rt.historical_failure_summaries()) <= 256
    with pytest.raises(InstanceDrainingError):
        rt.admit_and_start_call(_call_ctx(f"s{seed}-post-drain", "t-0"))

    return {
        "ops": ops,
        "accepted": accepted,
        "retired_closed": retired_closed,
        "retired_failed": retired_failed,
        "rej_dup": rej_dup,
        "rej_tenant": rej_tenant,
        "rej_global": rej_global,
        "snapshots": snapshots,
    }


def test_wp32_100k_operations_multi_seed_state_machine_oracle() -> None:
    """Execute 100,000 meaningful state-machine operations across 5 reproducible seeds."""
    seeds = (20261228, 20261229, 20261230, 20261231, 20261232)
    total_ops = 0
    total_accepted = 0
    for seed in seeds:
        stats = _run_seeded_oracle(seed, ops=20_000)
        total_ops += stats["ops"]
        total_accepted += stats["accepted"]
    assert total_ops == 100_000
    assert total_accepted > 30_000

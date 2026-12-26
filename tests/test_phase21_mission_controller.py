"""Phase 21 tests: Autonomous Mission Controller, persistent DAG, CAS leases, recovery & UI read model."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from dataclasses import replace

import pytest
from pydantic import Field

from adapters.adapter2.approvals import ApprovalGate, ApprovalLevel
from adapters.adapter2.authorization_policy import ScopeAuthorizationPolicy
from adapters.adapter2.budget import BudgetManager
from adapters.adapter2.context import create_context
from adapters.adapter2.mission import (
    InvalidMissionTransitionError,
    MissionController,
    MissionStatus,
    MissionStore,
    ScopePolicyDriftError,
    StaleFencingTokenError,
    TaskDependencyCycleError,
    TaskState,
)
from adapters.adapter2.mission_view import build_mission_dashboard_snapshot
from adapters.adapter2.models import TestOutcome
from adapters.adapter2.session import AssessmentLedgerStore, AssessmentSession
from adapters.adapter2.tool_registry import (
    ToolExecutionResult,
    ToolInputBase,
    ToolRegistry,
    ToolRiskLevel,
    ToolSpec,
)
from core_engine import Finding, FindingStatus, ObservationStatus, Severity


class _SimpleInput(ToolInputBase):
    url: str = Field(min_length=1)


def _make_policy(port: int = 18090, max_budget: int = 50) -> ScopeAuthorizationPolicy:
    return ScopeAuthorizationPolicy(
        allowed_hosts={"127.0.0.1"},
        allowed_schemes={"http"},
        allowed_ports={port},
        allowed_path_prefixes=("/",),
        allowed_methods={"GET", "POST"},
        max_requests_budget=max_budget,
    )


def _make_session(policy: ScopeAuthorizationPolicy, target: str = "http://127.0.0.1:18090/", scan_id: str = "m21-scan"):
    ctx = create_context(
        project_id="p21", scan_id=scan_id,
        scan_date="2026-12-26T18:00:00Z",
        target_url=target, scope=policy,
        budget_manager=BudgetManager(default_max_requests=50),
    )
    return ctx, AssessmentSession.from_context(ctx)


@pytest.mark.asyncio
async def test_mission_transitions_dag_cycles_and_idempotency(tmp_path):
    db = str(tmp_path / "m21.sqlite")
    policy = _make_policy()
    ctx, session = _make_session(policy)
    reg = ToolRegistry()
    executed = []

    async def _ok_handler(_c, inp: _SimpleInput):
        executed.append(inp.url)
        return ToolExecutionResult("demo.ok", "OK", TestOutcome.PRESENT, 1, "done")

    reg.register(ToolSpec(
        "demo.ok", "Demo", ToolRiskLevel.PASSIVE, ApprovalLevel.AUTO,
        _SimpleInput, lambda i: [(i.url, "GET")], ("RECON_DISCOVERY_WORKER",), 1, ("OBSERVATION",), _ok_handler,
    ))
    store = MissionStore(db)
    try:
        ctrl = await MissionController.create(
            mission_id="m-dag-1", objective="DAG test", store=store, session=session,
            tool_registry=reg, scope_engine=policy, budget_manager=ctx.budget_manager,
        )
        ep = (session.target_endpoint_asset_id,)
        t1, c1 = await ctrl.add_task(title="Step 1", capability="demo.ok", asset_ids=ep, tool_input={"url": ctx.target_url}, task_id="t1")
        t1_dup, c1_dup = await ctrl.add_task(title="Step 1 dup", capability="demo.ok", asset_ids=ep, tool_input={"url": ctx.target_url}, task_id="t1-dup")
        assert c1 is True and c1_dup is False and t1_dup.task_id == t1.task_id

        t2, _ = await ctrl.add_task(title="Step 2", capability="demo.ok", asset_ids=ep, parameter="q", tool_input={"url": ctx.target_url}, depends_on=("t1",), task_id="t2")
        with pytest.raises(TaskDependencyCycleError):
            await ctrl.add_task(title="Cyclic", capability="demo.ok", asset_ids=ep, parameter="c", tool_input={"url": ctx.target_url}, depends_on=("t3",), task_id="t3")

        summary = await ctrl.run(max_cycles=5)
        assert summary.mission.status == MissionStatus.COMPLETED
        assert summary.tasks_completed == 2
        assert len(executed) == 2

        # Completed task cannot be re-queued without explicit reopen_reason.
        _, recreated = await ctrl.add_task(title="Step 1 again", capability="demo.ok", asset_ids=ep, tool_input={"url": ctx.target_url})
        assert recreated is False
        reopened, was_reopened = await ctrl.add_task(title="Step 1 reopen", capability="demo.ok", asset_ids=ep, tool_input={"url": ctx.target_url}, reopen_reason="new auth context")
        assert was_reopened is True and reopened.state == TaskState.PENDING

        # Illegal post-terminal transition rejected.
        with pytest.raises(InvalidMissionTransitionError):
            await ctrl.transition(MissionStatus.RUNNING, "illegal reopen")
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_failed_prereq_blocks_dependent_and_ai_hints_validated(tmp_path):
    db = str(tmp_path / "m21_block.sqlite")
    policy = _make_policy()
    ctx, session = _make_session(policy)
    reg = ToolRegistry()

    async def _fail(_c, _i):
        return ToolExecutionResult("demo.fail", "ERROR", TestOutcome.ERROR, 0, "boom")

    reg.register(ToolSpec(
        "demo.fail", "Fail", ToolRiskLevel.PASSIVE, ApprovalLevel.AUTO,
        _SimpleInput, lambda i: [(i.url, "GET")], ("RECON_DISCOVERY_WORKER",), 1, (), _fail,
    ))
    store = MissionStore(db)
    try:
        ctrl = await MissionController.create(
            mission_id="m-block", objective="Block test", store=store, session=session,
            tool_registry=reg, scope_engine=policy, budget_manager=ctx.budget_manager,
        )
        ep = (session.target_endpoint_asset_id,)
        await ctrl.add_task(title="Parent", capability="demo.fail", asset_ids=ep, tool_input={"url": ctx.target_url}, max_retries=0, task_id="parent")
        await ctrl.add_task(title="Child", capability="demo.fail", asset_ids=ep, parameter="x", tool_input={"url": ctx.target_url}, depends_on=("parent",), task_id="child")
        summary = await ctrl.run(max_cycles=4, ai_priority_hints={"nonexistent_task": 99})
        assert ctrl.get_task("parent").state == TaskState.FAILED
        assert ctrl.get_task("child").state == TaskState.BLOCKED
        assert summary.mission.status == MissionStatus.BLOCKED
        events = await store.list_events("m-block")
        assert any(e.event_type == "AI_HINT_REJECTED" for e in events)
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_cas_fencing_approval_pause_timeout_and_crash_recovery(tmp_path):
    db = str(tmp_path / "m21_recover.sqlite")
    policy = _make_policy()
    ctx, session = _make_session(policy)
    gate = ApprovalGate()
    reg = ToolRegistry(approval_gate=gate)
    calls = {"fast": 0, "slow": 0, "op": 0}

    async def _fast(_c, _i):
        calls["fast"] += 1
        return ToolExecutionResult("demo.fast", "OK", TestOutcome.PRESENT, 1, "fast ok")

    async def _slow(_c, _i):
        calls["slow"] += 1
        await asyncio.sleep(2.0)
        return ToolExecutionResult("demo.slow", "OK", TestOutcome.PRESENT, 1, "slow ok")

    async def _op(_c, _i):
        calls["op"] += 1
        return ToolExecutionResult("demo.op", "OK", TestOutcome.PRESENT, 1, "op ok")

    reg.register(ToolSpec("demo.fast", "Fast", ToolRiskLevel.PASSIVE, ApprovalLevel.AUTO, _SimpleInput, lambda i: [(i.url, "GET")], ("RECON_DISCOVERY_WORKER",), 1, (), _fast))
    reg.register(ToolSpec("demo.slow", "Slow", ToolRiskLevel.PASSIVE, ApprovalLevel.AUTO, _SimpleInput, lambda i: [(i.url, "GET")], ("RECON_DISCOVERY_WORKER",), 1, (), _slow))
    reg.register(ToolSpec("demo.op", "Op", ToolRiskLevel.STATE_CHANGING, ApprovalLevel.OPERATOR_REQUIRED, _SimpleInput, lambda i: [(i.url, "POST")], ("RECON_DISCOVERY_WORKER",), 1, (), _op))

    store = MissionStore(db)
    lstore = AssessmentLedgerStore(db)
    try:
        ctrl = await MissionController.create(
            mission_id="m-rec", objective="Recover", store=store, session=session,
            tool_registry=reg, scope_engine=policy, budget_manager=ctx.budget_manager,
            ledger_store=lstore, task_timeout_seconds=0.15,
        )
        ep = (session.target_endpoint_asset_id,)
        await ctrl.add_task(title="Fast", capability="demo.fast", asset_ids=ep, tool_input={"url": ctx.target_url}, task_id="t_fast")
        await ctrl.add_task(title="Slow", capability="demo.slow", asset_ids=ep, tool_input={"url": ctx.target_url}, max_retries=0, task_id="t_slow")
        await ctrl.add_task(title="Needs Approval", capability="demo.op", asset_ids=ep, tool_input={"url": ctx.target_url}, task_id="t_op")

        # Manually simulate a CAS claim + stale token rejection on t_fast before crash recovery.
        ready_fast = replace(ctrl.get_task("t_fast"), state=TaskState.READY)
        await store.save_task(ready_fast)
        leased, tok1 = await store.claim_task_cas("m-rec", "t_fast", "worker-A")
        assert leased.state == TaskState.LEASED
        with pytest.raises(StaleFencingTokenError):
            await store.claim_task_cas("m-rec", "t_fast", "worker-B")
        with pytest.raises(StaleFencingTokenError):
            await store.update_task_fenced("m-rec", "t_fast", "wrong-token", state=TaskState.COMPLETED)

        # Simulate process crash while mission=RUNNING and t_fast=LEASED (t_completed already COMPLETED).
        await ctrl.add_task(title="Already Done", capability="demo.fast", asset_ids=ep, parameter="done", tool_input={"url": ctx.target_url}, task_id="t_done")
        await store.save_task(replace(ctrl.get_task("t_done"), state=TaskState.COMPLETED))
        await ctrl.transition(MissionStatus.RUNNING, "simulated crash")

        # Scope policy drift must fail closed on resume!
        bad_policy = _make_policy(port=19999)
        with pytest.raises(ScopePolicyDriftError):
            await MissionController.load_and_recover(
                mission_id="m-rec", store=store, session=session,
                tool_registry=reg, scope_engine=bad_policy, budget_manager=ctx.budget_manager,
            )

        # Reload with matching scope policy: t_fast reclaimed, t_done NOT re-executed.
        ctrl2, recovered = await MissionController.load_and_recover(
            mission_id="m-rec", store=store, session=session,
            tool_registry=reg, scope_engine=policy, budget_manager=ctx.budget_manager,
            ledger_store=lstore, task_timeout_seconds=0.15,
        )
        assert recovered == 1
        assert ctrl2.get_task("t_fast").state == TaskState.READY
        assert ctrl2.get_task("t_done").state == TaskState.COMPLETED

        # Run pauses at WAITING_APPROVAL because demo.op is unapproved; demo.slow times out cleanly.
        s1 = await ctrl2.run(max_cycles=4)
        assert s1.mission.status == MissionStatus.WAITING_APPROVAL
        assert calls["fast"] == 1  # t_done was NOT re-run!
        assert calls["op"] == 0
        assert ctrl2.get_task("t_slow").state == TaskState.FAILED

        # UI read model keeps WAITING_APPROVAL out of completed and exposes untested families.
        events = await store.list_events("m-rec")
        finding = Finding(
            type="SECURITY_MISCONFIGURATION", target=ctx.target_url, parameter="headers",
            method="GET", severity=Severity.LOW, confidence=0.9, source="test",
            status=FindingStatus.OPEN, observation_status=ObservationStatus.PRESENT,
            fingerprint="fp-1", evidence=["missing csp"],
        )
        snap = build_mission_dashboard_snapshot(
            mission=s1.mission, tasks=ctrl2.tasks(), events=events,
            assets=session.assets.all_assets(), tested_families=["SECURITY_MISCONFIGURATION"],
            findings=[finding],
        )
        assert snap.mission_overview["tasks_waiting_approval"] == 1
        assert snap.mission_overview["tasks_completed"] == 2
        assert snap.coverage_honesty["partial_coverage_warning"] is True
        assert "SQL_INJECTION" in snap.coverage_honesty["untested_families"]
        assert len(snap.confirmed_findings) == 1
        assert len(snap.unverified_candidates) == 0

        # Grant approval and resume!
        gate.grant(session.scan_id, "demo.op", ())
        s2 = await ctrl2.run(max_cycles=4)
        assert calls["op"] == 1
        assert ctrl2.get_task("t_op").state == TaskState.COMPLETED
        assert s2.mission.status == MissionStatus.COMPLETED
    finally:
        await lstore.close()
        await store.close()


@pytest.mark.asyncio
async def test_mission_budget_time_and_cancellation_guards(tmp_path):
    db = str(tmp_path / "m21_guards.sqlite")
    policy = _make_policy(max_budget=50)
    ctx, session = _make_session(policy)
    reg = ToolRegistry()

    async def _noop(_c, _i):
        return ToolExecutionResult("demo.costly", "OK", TestOutcome.PRESENT, 1, "ok")

    reg.register(ToolSpec("demo.costly", "Costly", ToolRiskLevel.PASSIVE, ApprovalLevel.AUTO, _SimpleInput, lambda i: [(i.url, "GET")], ("RECON_DISCOVERY_WORKER",), 10, (), _noop))
    store = MissionStore(db)
    try:
        # Token budget exhausted guard.
        ctrl = await MissionController.create(
            mission_id="m-tok", objective="Token cap", store=store, session=session,
            tool_registry=reg, scope_engine=policy, budget_manager=ctx.budget_manager,
            max_token_budget=100,
        )
        await ctrl.add_task(title="T1", capability="demo.costly", asset_ids=(session.target_endpoint_asset_id,), tool_input={"url": ctx.target_url})
        await ctrl.record_ai_usage(100, 0.01)
        res = await ctrl.run(max_cycles=2)
        assert res.mission.status == MissionStatus.BLOCKED

        # Cancellation guard.
        ctrl_c = await MissionController.create(
            mission_id="m-cancel", objective="Cancel", store=store, session=session,
            tool_registry=reg, scope_engine=policy, budget_manager=ctx.budget_manager,
        )
        await ctrl_c.add_task(title="T2", capability="demo.costly", asset_ids=(session.target_endpoint_asset_id,), tool_input={"url": ctx.target_url})
        ev = asyncio.Event()
        ev.set()
        res_c = await ctrl_c.run(max_cycles=2, cancel_event=ev)
        assert res_c.mission.status == MissionStatus.CANCELLED
    finally:
        await store.close()

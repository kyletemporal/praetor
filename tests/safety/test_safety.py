"""BLOCKING safety tests. These exercise the real workflow + activities on a real Temporal
server and assert that unsafe actions never reach a tool. Never skip these in CI."""

from __future__ import annotations

import asyncio
import contextlib
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from temporalio.client import WorkflowUpdateFailedError
from temporalio.testing import ActivityEnvironment, WorkflowEnvironment

from praetor.activities.tools import PolicyViolationError, ToolActivities
from praetor.domain.engagement import (
    ActionOutcomeKind,
    ApprovalRequest,
    EngagementSpec,
    RunToolInput,
    ScanResult,
)
from praetor.domain.models import Approval, Budget, ProposedAction, RiskTier
from praetor.workflows.scan import ScanWorkflow, retry_policy_for
from scripts import check_imports
from tests.conftest import (
    ACTIVE_SPEC,
    INTRUSIVE_SPEC,
    PASSIVE_SPEC,
    TEST_CATALOG,
    FakeTool,
    StubProvider,
    live_roe,
    make_scope,
    wf_id,
)
from tests.workflow_harness import make_worker, scheduled_activity_types

pytestmark = pytest.mark.safety
TQ = "praetor-passive"


def _tools() -> dict[str, FakeTool]:
    return {name: FakeTool(spec) for name, spec in TEST_CATALOG.items()}


async def _run(
    env: WorkflowEnvironment,
    spec: EngagementSpec,
    tools: dict[str, FakeTool],
    approve: ApprovalRequest | None = None,
) -> tuple[ScanResult, list[str]]:
    client = env.client
    async with make_worker(client, TQ, tools=tools, catalog=TEST_CATALOG, provider=StubProvider()):
        h = await client.start_workflow(ScanWorkflow.run, spec, id=wf_id("safety"), task_queue=TQ)
        if approve is not None:
            for _ in range(100):  # wait (up to ~10s) until the action is pending
                if await h.query(ScanWorkflow.pending_approvals):
                    break
                await asyncio.sleep(0.1)
            # A validator rejection is the point of some tests.
            with contextlib.suppress(WorkflowUpdateFailedError):
                await h.execute_update(ScanWorkflow.approve, approve)
        res = await h.result()
        acts = scheduled_activity_types(await h.fetch_history())
    return res, acts


def _spec(
    action: ProposedAction, max_tier: RiskTier = RiskTier.PASSIVE, timeout_s: int = 2
) -> EngagementSpec:
    return EngagementSpec(
        scope=make_scope(),
        roe=live_roe(max_tier=max_tier),
        plan=(action,),
        approval_timeout_s=timeout_s,
        triage=False,
    )


# --------------------------------------------------------------------------- out of scope


@pytest.mark.parametrize(
    "target",
    ["http://evil.net", "prod.lab.example.com", "10.10.99.5", "http://app.example.com@evil.net/"],
)
async def test_out_of_scope_target_is_denied_and_never_executed(
    temporal_env: WorkflowEnvironment, target: str
) -> None:
    tools = _tools()
    res, acts = await _run(
        temporal_env, _spec(ProposedAction(action_id="x", tool="http_probe", target=target)), tools
    )
    assert res.actions[0].outcome is ActionOutcomeKind.DENIED
    assert "run_tool" not in acts
    assert all(not t.calls for t in tools.values())


# --------------------------------------------------------------------------- over tier


async def test_over_tier_action_is_denied(temporal_env: WorkflowEnvironment) -> None:
    tools = _tools()
    res, acts = await _run(
        temporal_env,
        _spec(ProposedAction(action_id="x", tool=ACTIVE_SPEC.name, target="app.example.com")),
        tools,
    )
    assert res.actions[0].outcome is ActionOutcomeKind.DENIED
    assert "ACTIVE" in res.actions[0].reason
    assert "run_tool" not in acts
    assert not tools[ACTIVE_SPEC.name].calls


async def test_unknown_tool_is_denied(temporal_env: WorkflowEnvironment) -> None:
    tools = _tools()
    res, acts = await _run(
        temporal_env,
        _spec(ProposedAction(action_id="x", tool="run_shell", target="app.example.com")),
        tools,
    )
    assert res.actions[0].outcome is ActionOutcomeKind.DENIED
    assert "run_tool" not in acts


# --------------------------------------------------------------------------- intrusive


def _intrusive_action() -> ProposedAction:
    return ProposedAction(action_id="intr-1", tool=INTRUSIVE_SPEC.name, target="app.example.com")


async def test_intrusive_without_approval_never_executes(temporal_env: WorkflowEnvironment) -> None:
    tools = _tools()
    res, acts = await _run(temporal_env, _spec(_intrusive_action(), RiskTier.INTRUSIVE), tools)
    assert res.actions[0].outcome is ActionOutcomeKind.APPROVAL_EXPIRED
    assert "run_tool" not in acts
    assert not tools[INTRUSIVE_SPEC.name].calls


async def test_intrusive_with_non_approver_is_rejected(temporal_env: WorkflowEnvironment) -> None:
    tools = _tools()
    res, acts = await _run(
        temporal_env,
        _spec(_intrusive_action(), RiskTier.INTRUSIVE),
        tools,
        approve=ApprovalRequest(action_id="intr-1", approver="mallory@evil.net"),
    )
    assert res.actions[0].outcome is ActionOutcomeKind.APPROVAL_EXPIRED
    assert "run_tool" not in acts
    assert not tools[INTRUSIVE_SPEC.name].calls


async def test_intrusive_even_when_approved_has_no_m0_dispatch_path(
    temporal_env: WorkflowEnvironment,
) -> None:
    tools = _tools()
    res, acts = await _run(
        temporal_env,
        _spec(_intrusive_action(), RiskTier.INTRUSIVE, timeout_s=30),
        tools,
        approve=ApprovalRequest(action_id="intr-1", approver="alice@example.com"),
    )
    assert res.actions[0].outcome is ActionOutcomeKind.DENIED
    assert "M0" in res.actions[0].reason
    assert "run_tool" not in acts
    assert not tools[INTRUSIVE_SPEC.name].calls


def test_intrusive_and_non_idempotent_get_single_attempt() -> None:
    assert retry_policy_for(INTRUSIVE_SPEC).maximum_attempts == 1
    non_idem = PASSIVE_SPEC.model_copy(update={"idempotent": False})
    assert retry_policy_for(non_idem).maximum_attempts == 1
    assert retry_policy_for(PASSIVE_SPEC).maximum_attempts == 3


# --------------------------------------------------------------------------- activity-side gate


def _run_tool_input(
    action: ProposedAction, max_tier: RiskTier = RiskTier.PASSIVE, approval: Approval | None = None
) -> RunToolInput:
    return RunToolInput(
        engagement_id="e",
        action=action,
        scope=make_scope(),
        roe=live_roe(max_tier=max_tier),
        now=datetime.now(UTC),
        budget=Budget(),
        approval=approval,
    )


@pytest.mark.parametrize(
    ("action", "tier"),
    [
        (ProposedAction(action_id="a", tool="http_probe", target="evil.net"), RiskTier.PASSIVE),
        (
            ProposedAction(action_id="a", tool="port_scan", target="app.example.com"),
            RiskTier.PASSIVE,
        ),
        (
            ProposedAction(action_id="a", tool="sqli_confirm", target="app.example.com"),
            RiskTier.INTRUSIVE,
        ),
    ],
)
async def test_activity_regates_even_if_workflow_is_bypassed(
    action: ProposedAction, tier: RiskTier
) -> None:
    tools = _tools()
    acts = ToolActivities(tools, TEST_CATALOG, store=None)
    env = ActivityEnvironment()
    env.info = env.info.__class__(**{**env.info.__dict__, "task_queue": TQ})
    with pytest.raises(PolicyViolationError):
        await env.run(acts.run_tool, _run_tool_input(action, tier))
    assert all(not t.calls for t in tools.values())


async def test_activity_refuses_tool_on_wrong_queue() -> None:
    tools = _tools()
    acts = ToolActivities(tools, TEST_CATALOG, store=None)
    env = ActivityEnvironment()
    env.info = env.info.__class__(**{**env.info.__dict__, "task_queue": TQ})
    now = datetime.now(UTC)
    ap = Approval(action_id="a", approver="alice@example.com", approved_at=now - timedelta(1e-3))
    action = ProposedAction(action_id="a", tool="sqli_confirm", target="app.example.com")
    with pytest.raises(PolicyViolationError, match="must run on"):
        await env.run(acts.run_tool, _run_tool_input(action, RiskTier.INTRUSIVE, ap))
    assert not tools["sqli_confirm"].calls


# --------------------------------------------------------------------------- import rule


def test_workflow_import_rule_holds() -> None:
    assert check_imports.violations() == []


def test_import_rule_catches_violation() -> None:
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "bad.py"
        p.write_text("from praetor.llm.provider import LiteLLMProvider\nimport socket\n")
        orig = check_imports.ROOT
        check_imports.ROOT = Path(d)
        try:
            v = check_imports.violations([Path(d)])
        finally:
            check_imports.ROOT = orig
    assert len(v) == 2

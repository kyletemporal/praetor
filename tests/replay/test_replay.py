"""Replay / determinism tests (invariant 10): every workflow is executed for real, its history
fetched, and replayed against the current code. Committed histories in histories/ are also
replayed so incompatible workflow changes fail CI.

Record fresh histories with:  PRAETOR_RECORD_HISTORIES=1 uv run pytest tests/replay
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from temporalio.client import WorkflowHistory
from temporalio.contrib.pydantic import pydantic_data_converter
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Replayer

from praetor.domain.council import CouncilRequest, CouncilVerdict
from praetor.domain.engagement import ActionOutcomeKind, EngagementSpec, ScanResult
from praetor.domain.models import ProposedAction, Severity
from praetor.workers.passive import WORKFLOWS
from praetor.workflows.council import CouncilDeliberationWorkflow
from praetor.workflows.scan import ScanWorkflow
from tests.conftest import PASSIVE_SPEC, StubProvider, council_policy, live_roe, make_scope, wf_id
from tests.workflow_harness import SeverityFakeTool, make_worker, scheduled_activity_types

HISTORIES = Path(__file__).parent / "histories"
RECORD = os.environ.get("PRAETOR_RECORD_HISTORIES") == "1"


async def _replay(history: WorkflowHistory) -> None:
    await Replayer(workflows=WORKFLOWS, data_converter=pydantic_data_converter).replay_workflow(
        history
    )


def _record(name: str, history: WorkflowHistory) -> None:
    """Saved as <name>__<workflow_id>.json: child workflow ids derive from the parent id, so
    replay must use the original id."""
    if RECORD:
        HISTORIES.mkdir(exist_ok=True)
        for old in HISTORIES.glob(f"{name}__*.json"):
            old.unlink()
        path = HISTORIES / f"{name}__{history.workflow_id}.json"
        path.write_text(json.dumps(json.loads(history.to_json()), indent=1))


async def test_council_workflow_runs_and_replays(temporal_env: WorkflowEnvironment) -> None:
    client, tq = temporal_env.client, wf_id("tq-council")
    req = CouncilRequest(
        deliberation_id=wf_id("council"),
        question="Is the reported SQL injection on /rest/user/login a true positive?",
        context='{"evidence": "error-based response differs on quote"}',
        members=("m/alpha", "m/beta", "m/gamma"),
        chairman="m/chair",
        max_cost_usd=1.0,
    )
    stub = StubProvider(cost=0.01)
    async with make_worker(client, tq, tools={}, catalog={}, provider=stub):
        handle = await client.start_workflow(
            CouncilDeliberationWorkflow.run, req, id=req.deliberation_id, task_queue=tq
        )
        v: CouncilVerdict = await handle.result()

    assert v.answer == "synthesized from 3 answers"
    assert not v.degraded
    assert len(v.opinions) == 3
    assert len(v.reviews) == 3
    history = await handle.fetch_history()
    acts = scheduled_activity_types(history)
    assert acts.count("council_opinion") == 3
    assert acts.count("council_review") == 3
    assert acts.count("council_chair") == 1
    await _replay(history)
    # council_deliberation.json (recorded at M0) stays as the committed baseline.


async def test_scan_workflow_runs_and_replays(temporal_env: WorkflowEnvironment) -> None:
    client, tq = temporal_env.client, "praetor-passive"
    policy = council_policy().model_copy(update={"trigger_severities": (Severity.HIGH,)})
    spec = EngagementSpec(
        scope=make_scope(),
        roe=live_roe(),
        plan=(
            ProposedAction(action_id="p1", tool="http_probe", target="http://app.example.com"),
            ProposedAction(action_id="p2", tool="http_probe", target="http://evil.net"),
        ),
        council=policy,
    )
    tool = SeverityFakeTool(PASSIVE_SPEC, Severity.HIGH)
    async with make_worker(
        client,
        tq,
        tools={"http_probe": tool},
        catalog={"http_probe": PASSIVE_SPEC},
        provider=StubProvider(),
    ):
        handle = await client.start_workflow(
            ScanWorkflow.run, spec, id=wf_id("scan"), task_queue=tq
        )
        res: ScanResult = await handle.result()

    assert [a.outcome for a in res.actions] == [
        ActionOutcomeKind.EXECUTED,
        ActionOutcomeKind.DENIED,
    ]
    assert tool.calls == ["http://app.example.com"]
    assert len(res.findings) == 1
    tf = res.findings[0]
    # Stub triage asked for LOW; guardrail clamps a HIGH finding to at most one level down.
    assert tf.finding.severity is Severity.MEDIUM
    assert tf.triage is not None
    assert tf.triage["guardrails"]
    # Council convenes on the TOOL-reported severity (HIGH), even though triage lowered it.
    assert len(res.council) == 1
    assert res.budget.actions_taken == 1
    assert res.budget.llm_cost_usd > 0

    history = await handle.fetch_history()
    acts = scheduled_activity_types(history)
    assert acts.count("run_tool") == 1
    assert "invoke_llm" in acts
    assert "persist_findings" in acts  # batched since patch persist-batch-v1
    assert "record_audit" in acts
    await _replay(history)
    # scan_basic.json (pre-patch) stays committed to prove old histories still replay.
    _record("scan_patched_v1", history)


async def test_scan_with_council_child_replays(temporal_env: WorkflowEnvironment) -> None:
    client, tq = temporal_env.client, "praetor-passive"
    spec = EngagementSpec(
        scope=make_scope(),
        roe=live_roe(),
        plan=(ProposedAction(action_id="p1", tool="http_probe", target="app.example.com"),),
        council=council_policy().model_copy(update={"trigger_severities": (Severity.MEDIUM,)}),
    )
    tool = SeverityFakeTool(PASSIVE_SPEC, Severity.HIGH)  # triage -> MEDIUM -> council
    async with make_worker(
        client,
        tq,
        tools={"http_probe": tool},
        catalog={"http_probe": PASSIVE_SPEC},
        provider=StubProvider(),
    ):
        handle = await client.start_workflow(
            ScanWorkflow.run, spec, id=wf_id("scan-c"), task_queue=tq
        )
        res: ScanResult = await handle.result()
    assert len(res.council) == 1
    assert res.council[0].deliberation_id == f"{handle.id}/council/0"
    assert res.findings[0].triage
    assert "council" in res.findings[0].triage
    await _replay(await handle.fetch_history())


@pytest.mark.parametrize(
    "path", sorted(HISTORIES.glob("*.json")), ids=lambda p: p.stem.split("__")[0]
)
async def test_committed_histories_replay(path: Path) -> None:
    wf_id = path.stem.split("__", 1)[1] if "__" in path.stem else path.stem
    await _replay(WorkflowHistory.from_json(wf_id, json.loads(path.read_text())))  # noqa: ASYNC240

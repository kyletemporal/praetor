"""Tool activities: the only code path that touches a target.

run_tool re-runs policy_gate with the worker's own catalog before executing (defense in
depth: a tampered or buggy workflow input can't get past the gate here either).
"""

from __future__ import annotations

from collections.abc import Mapping

from temporalio import activity
from temporalio.exceptions import ApplicationError

from praetor.domain.engagement import RunToolInput, RunToolOutput
from praetor.domain.models import ToolSpec
from praetor.persistence.object_store import ObjectStore, evidence_key
from praetor.policy.gate import Decision, PolicyContext, policy_gate
from praetor.tools.base import Tool, ToolExecutionError


class PolicyViolationError(ApplicationError):
    def __init__(self, message: str) -> None:
        super().__init__(message, type="PolicyViolation", non_retryable=True)


class ToolActivities:
    def __init__(
        self,
        tools: Mapping[str, Tool],
        catalog: Mapping[str, ToolSpec],
        store: ObjectStore | None,
    ) -> None:
        self.tools = tools
        self.catalog = catalog
        self.store = store

    @activity.defn(name="load_catalog")
    async def load_catalog(self) -> list[ToolSpec]:
        return list(self.catalog.values())

    @activity.defn(name="run_tool")
    async def run_tool(self, inp: RunToolInput) -> RunToolOutput:
        a = inp.action
        ctx = PolicyContext(
            scope=inp.scope,
            roe=inp.roe,
            catalog=self.catalog,
            now=inp.now,
            budget=inp.budget,
            approval=inp.approval,
        )
        gate = policy_gate(a, ctx)
        if gate.decision is not Decision.ALLOW:
            raise PolicyViolationError(f"activity-side gate {gate.decision.value}: {gate.reason}")

        tool = self.tools.get(a.tool)
        if tool is None:
            raise PolicyViolationError(f"tool {a.tool!r} is not hosted on this worker")
        expected_queue = activity.info().task_queue
        if tool.spec.task_queue != expected_queue:
            raise PolicyViolationError(
                f"tool {a.tool!r} must run on {tool.spec.task_queue!r}, not {expected_queue!r}"
            )

        activity.logger.info("running %s against %s", a.tool, a.target)
        try:
            result = await tool.run(a.target, dict(a.params), inp.scope)
        except ToolExecutionError as e:
            raise ApplicationError(str(e), type="ToolExecutionError", non_retryable=True) from e

        ref: str | None = None
        if self.store is not None and result.evidence:
            ref = await self.store.put(
                evidence_key(inp.engagement_id, a.action_id, result.evidence),
                result.evidence,
                result.evidence_content_type,
            )
        findings = tuple(f.model_copy(update={"evidence_ref": ref}) for f in result.findings)
        return RunToolOutput(
            action_id=a.action_id,
            tool=a.tool,
            findings=findings,
            evidence_ref=ref,
            observations=result.observations,
        )

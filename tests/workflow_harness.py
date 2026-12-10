"""Helpers to run PRAETOR workflows against a local dev server with fakes."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from temporalio.api.enums.v1 import EventType
from temporalio.client import Client, WorkflowHistory
from temporalio.worker import Worker

from praetor.activities.llm import LLMActivities
from praetor.activities.persistence import PersistenceActivities
from praetor.activities.tools import ToolActivities
from praetor.domain.models import Finding, Scope, Severity, ToolSpec
from praetor.llm.provider import LLMProvider
from praetor.observability.audit import AuditSink
from praetor.tools.base import Tool, ToolResult
from praetor.workers.passive import WORKFLOWS
from tests.conftest import FakeTool


class SeverityFakeTool(FakeTool):
    def __init__(self, spec: ToolSpec, severity: Severity) -> None:
        super().__init__(spec)
        self.severity = severity

    async def run(self, target: str, params: dict[str, Any], scope: Scope) -> ToolResult:
        res = await super().run(target, params, scope)
        return ToolResult(
            findings=[f.model_copy(update={"severity": self.severity}) for f in res.findings],
            evidence=res.evidence,
        )


def make_worker(
    client: Client,
    task_queue: str,
    *,
    tools: Mapping[str, Tool],
    catalog: Mapping[str, ToolSpec],
    provider: LLMProvider,
    audit_path: str | None = None,
) -> Worker:
    t = ToolActivities(tools, catalog, store=None)
    llm = LLMActivities(provider)
    p = PersistenceActivities(repo=None, sink=AuditSink(audit_path))
    return Worker(
        client,
        task_queue=task_queue,
        workflows=WORKFLOWS,
        activities=[
            t.load_catalog,
            t.run_tool,
            llm.invoke_llm,
            llm.council_opinion,
            llm.council_review,
            llm.council_chair,
            p.persist_finding,
            p.persist_findings,
            p.record_audit,
        ],
    )


def scheduled_activity_types(history: WorkflowHistory) -> list[str]:
    return [
        e.activity_task_scheduled_event_attributes.activity_type.name
        for e in history.events
        if e.event_type == EventType.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED
    ]


def finding_titles(findings: list[Finding]) -> list[str]:
    return [f.title for f in findings]

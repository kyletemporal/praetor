"""Engagement construction + start helpers shared by the API and scripts."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from temporalio.client import Client, WorkflowHandle

from praetor.config.settings import Settings
from praetor.domain.engagement import EngagementSpec, ScanResult
from praetor.domain.models import (
    Authorization,
    ProposedAction,
    RiskTier,
    Scope,
    TimeWindow,
)
from praetor.workflows.scan import ScanWorkflow

# The lab is scope-locked to its own targets. Infrastructure is explicitly excluded.
LAB_TARGET = "http://juice-shop:3000"
LAB_SCOPE = Scope(
    domains=("juice-shop",),
    cidrs=("172.30.99.0/24",),  # the internal praetor-lab-targets network
    excludes=("temporal", "postgres", "minio", "worker", "ollama", "172.30.99.1"),
)


def lab_spec(settings: Settings, engagement_id: str, now: datetime | None = None) -> EngagementSpec:
    now = now or datetime.now(UTC)
    roe = Authorization(
        engagement_id=engagement_id,
        authorizer="lab-owner@localhost",
        window=TimeWindow(start=now - timedelta(minutes=1), end=now + timedelta(hours=4)),
        max_tier=RiskTier.PASSIVE,
        signature="lab-self-authorized",  # real engagements: signed RoE document
        max_actions=10,
        max_llm_cost_usd=1.0,
    )
    return EngagementSpec(
        scope=LAB_SCOPE,
        roe=roe,
        plan=(
            ProposedAction(
                action_id="probe-1",
                tool="http_probe",
                target=LAB_TARGET,
                rationale="M0 walking skeleton: passive HTTP fingerprint of the lab target",
            ),
        ),
        council=settings.council_policy(),
        passive_task_queue=settings.PASSIVE_TASK_QUEUE,
    )


async def start_engagement(
    client: Client, settings: Settings, spec: EngagementSpec
) -> WorkflowHandle[ScanWorkflow, ScanResult]:
    return await client.start_workflow(
        ScanWorkflow.run,
        spec,
        id=f"engagement-{spec.roe.engagement_id}",
        task_queue=settings.PASSIVE_TASK_QUEUE,
    )

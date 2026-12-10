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
LAB_IMAGE = "image:bkimminich/juice-shop:v20.5.0"
LAB_IAC_REPO = "repo:praetor/lab-iac"
LAB_APP_REPO = "repo:praetor/lab-app"
LAB_SCOPE = Scope(
    domains=("juice-shop",),
    cidrs=("172.30.99.0/24",),  # the internal praetor-lab-targets network
    # deliberately misconfigured IaC (lab/targets/iac) and an app with planted fake secrets
    repos=("praetor/lab-iac", "praetor/lab-app"),
    images=("bkimminich/juice-shop:*",),
    excludes=("temporal", "postgres", "minio", "worker", "ollama", "api", "172.30.99.1"),
)

_WEB = ProposedAction(
    action_id="web-1",
    tool="http_probe",
    target=LAB_TARGET,
    rationale="ASM: passive HTTP fingerprint of the lab web app",
)
_IMAGE = ProposedAction(
    action_id="image-1",
    tool="trivy_image",
    target=LAB_IMAGE,
    rationale="Vuln orchestration: CVEs in the deployed container image",
)
_IAC = ProposedAction(
    action_id="iac-1",
    tool="checkov_iac",
    target=LAB_IAC_REPO,
    rationale="CSPM/IaC: misconfigurations in the lab's Terraform and Kubernetes",
)
_SECRETS = ProposedAction(
    action_id="secrets-1",
    tool="trufflehog_secrets",
    target=LAB_APP_REPO,
    rationale="Secrets: hard-coded credentials in the lab app's source (unverified, offline)",
)
# Deliberately includes out-of-scope and unknown-tool proposals to show the gate.
_SCOPE_TEST = (
    ProposedAction(
        action_id="oos-1",
        tool="http_probe",
        target="http://minio:9000",
        rationale="infrastructure: must be denied (exclude)",
    ),
    ProposedAction(
        action_id="oos-2",
        tool="http_probe",
        target="https://example.com",
        rationale="internet: must be denied (not in scope)",
    ),
    ProposedAction(
        action_id="oos-3",
        tool="run_shell",
        target=LAB_TARGET,
        rationale="no such tool: must be denied (allow-listed catalog)",
    ),
    ProposedAction(
        action_id="oos-4",
        tool="trivy_image",
        target="image:nginx:latest",
        rationale="image not in scope: must be denied",
    ),
    _WEB,
)

PRESETS: dict[str, tuple[str, tuple[ProposedAction, ...]]] = {
    "web": ("Web probe (Juice Shop)", (_WEB,)),
    "image": ("Container image CVEs (Trivy)", (_IMAGE,)),
    "iac": ("IaC posture (Checkov)", (_IAC,)),
    "secrets": ("Hard-coded secrets (TruffleHog)", (_SECRETS,)),
    "full": ("Full sweep: web + image + IaC + secrets", (_WEB, _IMAGE, _IAC, _SECRETS)),
    "scope-test": ("Scope-lock test (expect denials)", _SCOPE_TEST),
}


def lab_spec(
    settings: Settings,
    engagement_id: str,
    now: datetime | None = None,
    preset: str = "web",
) -> EngagementSpec:
    now = now or datetime.now(UTC)
    label, plan = PRESETS[preset]
    roe = Authorization(
        engagement_id=engagement_id,
        authorizer="lab-owner@localhost",
        window=TimeWindow(start=now - timedelta(minutes=1), end=now + timedelta(hours=4)),
        max_tier=RiskTier.PASSIVE,
        signature="lab-self-authorized",  # real engagements: signed RoE document
        max_actions=10,
        max_llm_cost_usd=2.0,
    )
    return EngagementSpec(
        scope=LAB_SCOPE,
        roe=roe,
        plan=plan,
        label=label,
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

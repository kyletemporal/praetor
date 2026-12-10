"""Workflow / activity payload contracts. Pure models; safe to import from workflows."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from praetor.domain.council import CouncilPolicy, CouncilVerdict, LabeledResponse, RankedModel
from praetor.domain.models import (
    Approval,
    AuditEvent,
    Authorization,
    Budget,
    Finding,
    FindingStatus,
    LLMUsage,
    ProposedAction,
    Scope,
    Severity,
)


class _M(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class EngagementSpec(_M):
    scope: Scope
    roe: Authorization
    plan: tuple[ProposedAction, ...] = Field(min_length=1, max_length=500)
    council: CouncilPolicy | None = None
    triage: bool = True
    approval_timeout_s: int = Field(default=3600, ge=1, le=7 * 24 * 3600)
    passive_task_queue: str = "praetor-passive"
    triage_max_findings: int = Field(default=25, ge=0, le=200)  # most severe first
    council_max_deliberations: int = Field(default=2, ge=0, le=20)
    label: str = Field(default="", max_length=200)


# --------------------------------------------------------------------------- activities


class RunToolInput(_M):
    engagement_id: str
    action: ProposedAction
    scope: Scope
    roe: Authorization
    now: datetime  # the workflow's deterministic time when the gate allowed the action
    budget: Budget
    approval: Approval | None = None


class RunToolOutput(_M):
    action_id: str
    tool: str
    findings: tuple[Finding, ...]
    evidence_ref: str | None
    observations: dict[str, Any] = Field(default_factory=dict)


class TriageInput(_M):
    engagement_id: str
    findings: tuple[Finding, ...]
    model: str | None = None


class TriageVerdict(BaseModel):
    """One model judgement. UNTRUSTED: re-validated by domain.triage.apply_triage."""

    dedup_key: str
    severity: Severity
    status: FindingStatus
    rationale: str = Field(default="", max_length=2000)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)


class TriageModelOutput(BaseModel):
    verdicts: list[TriageVerdict]


class TriageOutput(_M):
    verdicts: tuple[TriageVerdict, ...]
    usage: LLMUsage


class PersistBatch(_M):
    engagement_id: str
    items: tuple[TriagedFinding, ...]


class EngagementSnapshot(_M):
    """Live view for the command center (workflow query)."""

    engagement_id: str
    label: str
    phase: str
    actions: tuple[ActionOutcome, ...]
    findings: int
    pending_approvals: tuple[ProposedAction, ...]
    council_convened: int
    budget: Budget
    plan: tuple[ProposedAction, ...]


class PersistInput(_M):
    engagement_id: str
    finding: Finding
    triage: dict[str, Any] | None = None


class AuditBatch(_M):
    events: tuple[AuditEvent, ...]


class OpinionInput(_M):
    model: str
    question: str
    context: str = ""


class ReviewInput(_M):
    reviewer: str
    question: str
    responses: tuple[LabeledResponse, ...]


class ChairInput(_M):
    chairman: str
    question: str
    context: str = ""
    responses: tuple[LabeledResponse, ...]
    ranking: tuple[RankedModel, ...]


# --------------------------------------------------------------------------- workflow I/O


class ApprovalRequest(_M):
    action_id: str
    approver: str
    comment: str = Field(default="", max_length=2000)


class ActionOutcomeKind(StrEnum):
    EXECUTED = "executed"
    DENIED = "denied"
    APPROVAL_EXPIRED = "approval_expired"
    FAILED = "failed"


class ActionOutcome(_M):
    action_id: str
    tool: str
    target: str
    outcome: ActionOutcomeKind
    reason: str = ""
    findings: int = 0


class TriagedFinding(_M):
    finding: Finding
    triage: dict[str, Any] | None = None


class ScanResult(_M):
    engagement_id: str
    workflow_id: str
    actions: tuple[ActionOutcome, ...]
    findings: tuple[TriagedFinding, ...]
    council: tuple[CouncilVerdict, ...] = ()
    budget: Budget
    notes: tuple[str, ...] = ()


PersistBatch.model_rebuild()
EngagementSnapshot.model_rebuild()

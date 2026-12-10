"""Domain contracts for PRAETOR.

Pure Pydantic v2 models. No I/O, no clocks, no randomness: this module is imported by
workflow code and must stay sandbox-safe and deterministic.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import datetime
from enum import IntEnum, StrEnum
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# --------------------------------------------------------------------------- enums


class RiskTier(IntEnum):
    """Ordered: a higher value is more dangerous. Compare with <, >=, etc."""

    PASSIVE = 0  # read-only, no meaningful load on the target
    ACTIVE = 1  # sends crafted traffic (scanners, fuzzers at low rate)
    INTRUSIVE = 2  # may change target state or cause disruption
    EXPLOIT = 3  # attempts exploitation


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self)


_SEVERITY_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


class FindingStatus(StrEnum):
    NEW = "new"
    TRIAGED = "triaged"
    NEEDS_CONFIRMATION = "needs_confirmation"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    FIXED = "fixed"


class AssetType(StrEnum):
    DOMAIN = "domain"
    HOST = "host"
    IP = "ip"
    URL = "url"
    SERVICE = "service"
    REPOSITORY = "repository"
    CLOUD_ACCOUNT = "cloud_account"
    CONTAINER_IMAGE = "container_image"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


# --------------------------------------------------------------------------- assets / findings


class Asset(_Frozen):
    type: AssetType
    identifier: str = Field(min_length=1, max_length=2048)
    attributes: dict[str, str] = Field(default_factory=dict)


_EVIDENCE_KEY = re.compile(r"^[A-Za-z0-9!_.*'()/-]{1,1024}$")


class Finding(_Frozen):
    """A tool-agnostic finding. Tools normalize their raw output into this shape."""

    title: str = Field(min_length=1, max_length=512)
    description: str = Field(default="", max_length=16_384)
    severity: Severity
    status: FindingStatus = FindingStatus.NEW
    asset: Asset
    tool: str = Field(min_length=1, max_length=128)
    rule_id: str = Field(min_length=1, max_length=256, description="Stable check identifier")
    cve: str | None = Field(default=None, pattern=r"^CVE-\d{4}-\d{4,}$")
    cwe: str | None = Field(default=None, pattern=r"^CWE-\d+$")
    epss: float | None = Field(default=None, ge=0.0, le=1.0)
    kev: bool = False
    evidence_ref: str | None = Field(
        default=None, description="Object-store key for raw evidence, never the evidence itself"
    )
    tags: tuple[str, ...] = ()

    @field_validator("evidence_ref")
    @classmethod
    def _evidence_is_key(cls, v: str | None) -> str | None:
        if v is not None and (not _EVIDENCE_KEY.match(v) or ".." in v or v.startswith("/")):
            raise ValueError("evidence_ref must be a relative object-store key")
        return v

    @property
    def dedup_key(self) -> str:
        """Stable identity across runs/tools: same check on same asset => same key."""
        raw = "|".join(
            [self.asset.type.value, self.asset.identifier.lower(), self.rule_id, self.cve or ""]
        )
        return hashlib.sha256(raw.encode()).hexdigest()[:32]


# --------------------------------------------------------------------------- scope / authorization

_DOMAIN_RE = re.compile(
    r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def _validate_scope_entry(entry: str) -> str:
    e = entry.strip().lower()
    if not e:
        raise ValueError("empty scope entry")
    try:
        ipaddress.ip_network(e, strict=False)
        return e
    except ValueError:
        pass
    if not _DOMAIN_RE.match(e):
        raise ValueError(f"invalid domain/wildcard/CIDR scope entry: {entry!r}")
    return e


class Scope(_Frozen):
    """What MAY be touched. Deny by default; `excludes` always wins."""

    domains: tuple[str, ...] = ()  # exact ("app.example.com") or wildcard ("*.example.com")
    cidrs: tuple[str, ...] = ()
    account_ids: tuple[str, ...] = ()
    repos: tuple[str, ...] = ()  # "org/repo"
    images: tuple[str, ...] = ()  # "registry/repo:tag", or "registry/repo:*" for any tag
    excludes: tuple[str, ...] = ()  # any of: domain, wildcard, IP, CIDR, account id, repo

    @field_validator("domains")
    @classmethod
    def _domains(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        out = []
        for d in v:
            d = d.strip().lower().rstrip(".")
            if not _DOMAIN_RE.match(d):
                raise ValueError(f"invalid domain {d!r}")
            out.append(d)
        return tuple(out)

    @field_validator("cidrs")
    @classmethod
    def _cidrs(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(str(ipaddress.ip_network(c.strip(), strict=False)) for c in v)

    @field_validator("excludes")
    @classmethod
    def _excludes(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        out = []
        for e in v:
            e = e.strip()
            if "/" in e and not _looks_like_cidr(e):  # org/repo style
                out.append(e.lower())
            elif e.isdigit():  # cloud account id
                out.append(e)
            else:
                out.append(_validate_scope_entry(e.rstrip(".")))
        return tuple(out)

    @field_validator("images")
    @classmethod
    def _images(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        out = []
        for i in v:
            i = i.strip().lower()
            if not IMAGE_PATTERN_RE.match(i):
                raise ValueError(f"invalid image scope entry {i!r}")
            out.append(i)
        return tuple(out)

    @model_validator(mode="after")
    def _non_empty(self) -> Self:
        if not (self.domains or self.cidrs or self.account_ids or self.repos or self.images):
            raise ValueError("scope must allow at least one target")
        return self


# registry/path[:tag|:*][@sha256:digest], lowercase, no shell metacharacters
IMAGE_REF_RE = re.compile(
    r"^[a-z0-9]([a-z0-9._-]*[a-z0-9])?(:[0-9]+)?(/[a-z0-9]([a-z0-9._-]*[a-z0-9])?)*"
    r"(:[a-z0-9_][a-z0-9_.-]{0,127})?(@sha256:[a-f0-9]{64})?$"
)
IMAGE_PATTERN_RE = re.compile(
    r"^[a-z0-9]([a-z0-9._-]*[a-z0-9])?(:[0-9]+)?(/[a-z0-9]([a-z0-9._-]*[a-z0-9])?)*"
    r"(:(\*|[a-z0-9_][a-z0-9_.-]{0,127}))?$"
)


def _looks_like_cidr(s: str) -> bool:
    try:
        ipaddress.ip_network(s, strict=False)
        return True
    except ValueError:
        return False


class TimeWindow(_Frozen):
    start: datetime
    end: datetime

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("window bounds must be timezone-aware")
        if self.end <= self.start:
            raise ValueError("window end must be after start")
        return self

    def contains(self, t: datetime) -> bool:
        return self.start <= t < self.end


class Authorization(_Frozen):
    """Rules of engagement (RoE): who authorized what, when, and how far."""

    engagement_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")
    authorizer: str = Field(min_length=1)
    window: TimeWindow
    max_tier: RiskTier = RiskTier.PASSIVE
    approvers: tuple[str, ...] = ()
    signature: str = Field(min_length=1, description="Signature over the RoE document")
    max_actions: int = Field(default=100, ge=0)
    max_llm_cost_usd: float = Field(default=5.0, ge=0.0)

    @model_validator(mode="after")
    def _approvers_for_intrusive(self) -> Self:
        if self.max_tier >= RiskTier.INTRUSIVE and not self.approvers:
            raise ValueError("an RoE allowing INTRUSIVE+ tiers must name approvers")
        return self


# --------------------------------------------------------------------------- tools / actions

_TOOL_NAME = r"^[a-z][a-z0-9_]{1,63}$"


class ToolSpec(_Frozen):
    name: str = Field(pattern=_TOOL_NAME)
    description: str = ""
    tier: RiskTier
    task_queue: str = Field(min_length=1)
    params_schema: dict[str, Any] = Field(
        default_factory=lambda: {"type": "object", "properties": {}, "additionalProperties": False}
    )
    idempotent: bool

    @model_validator(mode="after")
    def _intrusive_isolated_queue(self) -> Self:
        if self.tier >= RiskTier.INTRUSIVE and self.task_queue == "praetor-passive":
            raise ValueError("INTRUSIVE+ tools must run on the isolated intrusive task queue")
        return self


class ProposedAction(_Frozen):
    """What a planner (LLM or fixed plan) wants to do. Untrusted until policy_gate says so."""

    action_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    tool: str = Field(min_length=1, max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)
    target: str = Field(min_length=1, max_length=2048)
    rationale: str = Field(default="", max_length=4096)


class Approval(_Frozen):
    action_id: str
    approver: str
    approved_at: datetime
    comment: str = ""


# --------------------------------------------------------------------------- audit


class AuditEventType(StrEnum):
    ENGAGEMENT_STARTED = "engagement_started"
    ACTION_PROPOSED = "action_proposed"
    POLICY_DECISION = "policy_decision"
    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_GRANTED = "approval_granted"
    APPROVAL_EXPIRED = "approval_expired"
    TOOL_EXECUTED = "tool_executed"
    LLM_INVOKED = "llm_invoked"
    COUNCIL_CONVENED = "council_convened"
    FINDING_PERSISTED = "finding_persisted"
    ENGAGEMENT_COMPLETED = "engagement_completed"


class AuditEvent(_Frozen):
    """Mirror of a Temporal history fact, shipped to SIEM. History stays authoritative."""

    event_id: str
    engagement_id: str
    workflow_id: str
    type: AuditEventType
    at: datetime
    actor: str = Field(description="'workflow', 'llm:<model>', or a human principal")
    action_id: str | None = None
    detail: dict[str, Any] = Field(default_factory=dict)


# --------------------------------------------------------------------------- LLM usage / budget


class LLMUsage(_Frozen):
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


class Budget(BaseModel):
    """Mutable running totals held in workflow state (deterministic arithmetic only)."""

    model_config = ConfigDict(extra="forbid")

    actions_taken: int = 0
    llm_cost_usd: float = 0.0
    llm_tokens: int = 0

    def charge(self, usage: LLMUsage) -> None:
        self.llm_cost_usd += usage.cost_usd
        self.llm_tokens += usage.total_tokens

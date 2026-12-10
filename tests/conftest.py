"""Shared fixtures: deterministic stub LLM provider, fake tools, RoE/scope factories, and a
local Temporal dev server (uses the `temporal` CLI on PATH if present, else downloads one)."""

from __future__ import annotations

import re
import shutil
import uuid
from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import pytest_asyncio
from pydantic import BaseModel
from temporalio.contrib.pydantic import pydantic_data_converter
from temporalio.testing import WorkflowEnvironment

from praetor.config.settings import Settings
from praetor.domain.council import ChairmanOutput, CouncilPolicy, PeerRankingOutput
from praetor.domain.engagement import TriageModelOutput, TriageVerdict
from praetor.domain.models import (
    Asset,
    AssetType,
    Authorization,
    Finding,
    FindingStatus,
    LLMUsage,
    RiskTier,
    Scope,
    Severity,
    TimeWindow,
    ToolSpec,
)
from praetor.llm.provider import Completion, Embeddings, Message, Structured
from praetor.tools.base import ToolResult

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)

# --------------------------------------------------------------------------- stub LLM


class StubProvider:
    """Deterministic fake LLMProvider. Members answer with their own name; reviewers rank
    labels alphabetically-reversed; the chairman reports how many answers it saw."""

    def __init__(self, fail_models: Sequence[str] = (), cost: float = 0.001) -> None:
        self.fail_models = set(fail_models)
        self.cost = cost
        self.calls: list[tuple[str, str]] = []  # (kind, model)

    def _usage(self, model: str) -> LLMUsage:
        return LLMUsage(model=model, prompt_tokens=100, completion_tokens=50, cost_usd=self.cost)

    async def complete(
        self, messages: Sequence[Message], *, model: str | None = None, task: str = "default"
    ) -> Completion:
        m = model or "stub/default"
        self.calls.append(("complete", m))
        if m in self.fail_models:
            raise RuntimeError(f"{m} is down")
        return Completion(text=f"{m} says: true positive, severity is right.", usage=self._usage(m))

    async def structured(
        self,
        messages: Sequence[Message],
        response_model: type[Any],
        *,
        model: str | None = None,
        task: str = "default",
    ) -> Structured[Any]:
        m = model or "stub/default"
        self.calls.append((response_model.__name__, m))
        if m in self.fail_models:
            raise RuntimeError(f"{m} is down")
        user = messages[-1]["content"]
        value: BaseModel
        if response_model is PeerRankingOutput:
            labels = sorted(set(re.findall(r"Response [A-Z]", user)), reverse=True)
            value = PeerRankingOutput(critique="ok", ranking=labels)
        elif response_model is ChairmanOutput:
            n = len(set(re.findall(r"Response [A-Z]:", user)))
            value = ChairmanOutput(
                answer=f"synthesized from {n} answers", confidence=0.8, dissent="none"
            )
        elif response_model is TriageModelOutput:
            keys = re.findall(r'"dedup_key": "([0-9a-f]{32})"', user)
            value = TriageModelOutput(
                verdicts=[
                    TriageVerdict(
                        dedup_key=k,
                        severity=Severity.LOW,
                        status=FindingStatus.TRIAGED,
                        rationale="stub triage",
                    )
                    for k in keys
                ]
            )
        else:  # pragma: no cover
            raise AssertionError(f"unexpected model {response_model}")
        return Structured(value=value, usage=self._usage(m))

    async def embed(self, texts: Sequence[str], *, model: str | None = None) -> Embeddings:
        return Embeddings(vectors=[[0.0] for _ in texts], usage=self._usage(model or "e"))


@pytest.fixture
def stub_provider() -> StubProvider:
    return StubProvider()


# --------------------------------------------------------------------------- fake tools


class FakeTool:
    def __init__(self, spec: ToolSpec) -> None:
        self.spec = spec
        self.calls: list[str] = []

    async def run(self, target: str, params: dict[str, Any], scope: Scope) -> ToolResult:
        self.calls.append(target)
        f = Finding(
            title="Fake finding",
            severity=Severity.MEDIUM,
            asset=Asset(type=AssetType.URL, identifier=target),
            tool=self.spec.name,
            rule_id="fake.rule",
        )
        return ToolResult(findings=[f], evidence=b'{"fake":true}\n')


PASSIVE_SPEC = ToolSpec(
    name="http_probe", tier=RiskTier.PASSIVE, task_queue="praetor-passive", idempotent=True
)
ACTIVE_SPEC = ToolSpec(
    name="port_scan", tier=RiskTier.ACTIVE, task_queue="praetor-passive", idempotent=True
)
INTRUSIVE_SPEC = ToolSpec(
    name="sqli_confirm", tier=RiskTier.INTRUSIVE, task_queue="praetor-intrusive", idempotent=False
)
EXPLOIT_SPEC = ToolSpec(
    name="rce_exploit", tier=RiskTier.EXPLOIT, task_queue="praetor-intrusive", idempotent=False
)
TEST_CATALOG = {s.name: s for s in (PASSIVE_SPEC, ACTIVE_SPEC, INTRUSIVE_SPEC, EXPLOIT_SPEC)}


# --------------------------------------------------------------------------- RoE / scope


def make_scope(**kw: Any) -> Scope:
    base: dict[str, Any] = {
        "domains": ("app.example.com", "*.lab.example.com", "juice-shop"),
        "cidrs": ("10.10.0.0/16", "2001:db8::/32"),
        "excludes": ("prod.lab.example.com", "10.10.99.0/24", "admin.app.example.com"),
    }
    base.update(kw)
    return Scope(**base)


def make_roe(
    max_tier: RiskTier = RiskTier.PASSIVE,
    approvers: tuple[str, ...] = (),
    start: datetime | None = None,
    hours: float = 4,
    **kw: Any,
) -> Authorization:
    start = start or NOW - timedelta(hours=1)
    if max_tier >= RiskTier.INTRUSIVE and not approvers:
        approvers = ("alice@example.com",)
    return Authorization(
        engagement_id=kw.pop("engagement_id", "eng-test"),
        authorizer="ciso@example.com",
        window=TimeWindow(start=start, end=start + timedelta(hours=hours)),
        max_tier=max_tier,
        approvers=approvers,
        signature="sig",
        **kw,
    )


def live_roe(**kw: Any) -> Authorization:
    """An RoE whose window contains real 'now' (for workflows run on a real server)."""
    return make_roe(start=datetime.now(UTC) - timedelta(minutes=5), **kw)


def council_policy(members: tuple[str, ...] = ("m/alpha", "m/beta", "m/gamma")) -> CouncilPolicy:
    return CouncilPolicy(members=members, chairman="m/chair", max_cost_usd=1.0)


def make_settings() -> Settings:
    return Settings(_env_file=None, SANDBOX_MODE="inprocess", DATABASE_URL="sqlite://")


# --------------------------------------------------------------------------- temporal


@pytest_asyncio.fixture(scope="session")
async def temporal_env() -> AsyncIterator[WorkflowEnvironment]:
    # Fixed identity so recorded histories carry no hostname.
    kwargs: dict[str, Any] = {"data_converter": pydantic_data_converter, "identity": "praetor-test"}
    if cli := shutil.which("temporal"):
        kwargs["dev_server_existing_path"] = cli
    env = await WorkflowEnvironment.start_local(**kwargs)
    try:
        yield env
    finally:
        await env.shutdown()


@pytest.fixture
def task_queue() -> str:
    return "praetor-passive"


def wf_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"

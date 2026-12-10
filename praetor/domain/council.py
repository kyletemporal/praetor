"""LLM Council contracts + pure deliberation logic (anonymization, ranking aggregation).

Adapted from github.com/karpathy/llm-council. Lives in domain/ (not llm/) because the
CouncilDeliberationWorkflow needs these functions and workflows may only import domain/
and policy/. No I/O, no clocks, no randomness here.
"""

from __future__ import annotations

import hashlib
import string
from collections.abc import Iterable, Sequence

from pydantic import BaseModel, ConfigDict, Field, field_validator

from praetor.domain.models import Finding, FindingStatus, LLMUsage, RiskTier, Severity


class _M(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


def _unique_members(v: tuple[str, ...]) -> tuple[str, ...]:
    # Members are identified by model string (labels, self-exclusion in peer review).
    if len(set(v)) != len(v):
        raise ValueError("council members must be distinct models")
    return v


# --------------------------------------------------------------------------- policy / trigger


class CouncilPolicy(_M):
    members: tuple[str, ...] = Field(min_length=1)
    chairman: str
    trigger_tiers: tuple[RiskTier, ...] = (RiskTier.INTRUSIVE, RiskTier.EXPLOIT)
    trigger_severities: tuple[Severity, ...] = (Severity.CRITICAL,)
    trigger_statuses: tuple[FindingStatus, ...] = (FindingStatus.NEEDS_CONFIRMATION,)
    max_cost_usd: float = Field(default=1.0, ge=0.0)
    enabled: bool = True

    _members = field_validator("members")(classmethod(lambda cls, v: _unique_members(v)))


def should_convene(
    policy: CouncilPolicy | None,
    *,
    tier: RiskTier | None = None,
    finding: Finding | None = None,
) -> bool:
    if policy is None or not policy.enabled:
        return False
    if tier is not None and tier in policy.trigger_tiers:
        return True
    if finding is None:
        return False
    return (
        finding.severity in policy.trigger_severities or finding.status in policy.trigger_statuses
    )


# --------------------------------------------------------------------------- stage payloads


class CouncilRequest(_M):
    deliberation_id: str
    question: str = Field(min_length=1, max_length=8000)
    context: str = Field(default="", max_length=32_000)
    members: tuple[str, ...] = Field(min_length=1)
    chairman: str
    max_cost_usd: float = 1.0

    _members = field_validator("members")(classmethod(lambda cls, v: _unique_members(v)))


class Opinion(_M):
    """Stage 1 output from one member."""

    model: str
    content: str
    usage: LLMUsage
    ok: bool = True
    error: str | None = None


class LabeledResponse(_M):
    label: str  # "Response A"
    content: str


class PeerRankingOutput(_M):
    """What a reviewer model must return (structured output) in stage 2."""

    critique: str = Field(default="", max_length=8000)
    ranking: list[str] = Field(description="Labels best-first, e.g. ['Response B','Response A']")


class PeerReview(_M):
    reviewer: str
    ranking: tuple[str, ...]  # normalized, valid labels only, best-first
    critique: str
    usage: LLMUsage
    ok: bool = True


class ChairmanOutput(_M):
    """What the chairman must return (structured output) in stage 3."""

    answer: str
    confidence: float = Field(ge=0.0, le=1.0)
    dissent: str = Field(default="", description="Short summary of material disagreement")


class Synthesis(_M):
    output: ChairmanOutput
    usage: LLMUsage


class RankedModel(_M):
    model: str
    label: str
    average_rank: float
    votes: int


class CouncilVerdict(_M):
    deliberation_id: str
    question: str
    answer: str
    confidence: float
    dissent: str
    agreement: float = Field(ge=0.0, le=1.0, description="Share of reviewers agreeing on #1")
    aggregate_ranking: tuple[RankedModel, ...]
    opinions: tuple[Opinion, ...]
    reviews: tuple[PeerReview, ...]
    chairman: str
    total_cost_usd: float
    degraded: bool = False
    notes: tuple[str, ...] = ()


# --------------------------------------------------------------------------- pure logic


def assign_labels(opinions: Sequence[Opinion], seed: str) -> dict[str, str]:
    """Map model -> 'Response X'. Order is a deterministic hash shuffle keyed on `seed`, so
    labels don't leak the configured member order, yet replay produces identical labels."""
    ok = [o for o in opinions if o.ok]
    order = sorted(ok, key=lambda o: hashlib.sha256(f"{seed}|{o.model}".encode()).hexdigest())
    letters = string.ascii_uppercase
    if len(order) > len(letters):
        raise ValueError("too many council members")
    return {o.model: f"Response {letters[i]}" for i, o in enumerate(order)}


def anonymized_for(
    reviewer: str, opinions: Sequence[Opinion], labels: dict[str, str]
) -> list[LabeledResponse]:
    """The set a reviewer sees: everyone else's responses, labels only, sorted by label.
    The reviewer's own response is withheld to prevent self-preference."""
    out = [
        LabeledResponse(label=labels[o.model], content=o.content)
        for o in opinions
        if o.ok and o.model != reviewer and o.model in labels
    ]
    return sorted(out, key=lambda r: r.label)


def normalize_ranking(raw: Iterable[str], valid: Iterable[str]) -> tuple[str, ...]:
    """Keep only valid labels, first occurrence wins. Accepts 'B', 'Response B', 'response b'."""
    valid_set = set(valid)
    seen: list[str] = []
    for item in raw:
        s = item.strip().rstrip(".").strip()
        cand = s if s.lower().startswith("response ") else f"Response {s}"
        cand = "Response " + cand[len("Response ") :].strip().upper()
        if cand in valid_set and cand not in seen:
            seen.append(cand)
    return tuple(seen)


def aggregate_rankings(
    reviews: Sequence[PeerReview], labels: dict[str, str]
) -> tuple[RankedModel, ...]:
    """Average 1-based position per response across reviewers (lower is better)."""
    by_label = {v: k for k, v in labels.items()}
    positions: dict[str, list[int]] = {lbl: [] for lbl in by_label}
    for r in reviews:
        if not r.ok:
            continue
        for pos, lbl in enumerate(r.ranking, start=1):
            if lbl in positions:
                positions[lbl].append(pos)
    ranked = [
        RankedModel(
            model=by_label[lbl],
            label=lbl,
            average_rank=round(sum(p) / len(p), 4) if p else float(len(by_label)),
            votes=len(p),
        )
        for lbl, p in positions.items()
    ]
    return tuple(sorted(ranked, key=lambda m: (m.average_rank, -m.votes, m.label)))


def agreement_score(
    reviews: Sequence[PeerReview], top_label: str | None, labels: dict[str, str]
) -> float:
    """Share of eligible reviewers whose #1 is the aggregate #1. A reviewer is ineligible
    when the aggregate #1 is its own (withheld) response."""
    valid = [r for r in reviews if r.ok and r.ranking and labels.get(r.reviewer) != top_label]
    if not valid or top_label is None:
        return 0.0
    return round(sum(1 for r in valid if r.ranking[0] == top_label) / len(valid), 4)


def assemble_verdict(
    request: CouncilRequest,
    opinions: Sequence[Opinion],
    labels: dict[str, str],
    reviews: Sequence[PeerReview],
    synthesis: Synthesis | None,
    notes: Sequence[str] = (),
) -> CouncilVerdict:
    """Combine stage outputs into the final verdict. Degrades rather than fails: if the
    chairman could not run, fall back to the top-ranked member's answer at low confidence."""
    ranking = aggregate_rankings(reviews, labels)
    top = ranking[0] if ranking else None
    agreement = agreement_score(reviews, top.label if top else None, labels)
    cost = sum(o.usage.cost_usd for o in opinions) + sum(r.usage.cost_usd for r in reviews)
    degraded = bool(notes) or any(not o.ok for o in opinions) or any(not r.ok for r in reviews)
    if synthesis is not None:
        cost += synthesis.usage.cost_usd
        answer = synthesis.output.answer
        confidence = synthesis.output.confidence
        dissent = synthesis.output.dissent
    else:
        degraded = True
        by_model = {o.model: o for o in opinions if o.ok}
        fallback = by_model.get(top.model) if top else next(iter(by_model.values()), None)
        answer = fallback.content if fallback else "Council could not reach a verdict."
        confidence = 0.0 if fallback is None else min(0.5, agreement)
        dissent = "Chairman synthesis unavailable; answer is the top-ranked member response."
    return CouncilVerdict(
        deliberation_id=request.deliberation_id,
        question=request.question,
        answer=answer,
        confidence=confidence,
        dissent=dissent,
        agreement=agreement,
        aggregate_ranking=ranking,
        opinions=tuple(opinions),
        reviews=tuple(reviews),
        chairman=request.chairman,
        total_cost_usd=round(cost, 6),
        degraded=degraded,
        notes=tuple(notes),
    )

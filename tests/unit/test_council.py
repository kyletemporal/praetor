"""Council: pure aggregation logic + end-to-end in-process run with a stub provider."""

from __future__ import annotations

from praetor.domain.council import (
    CouncilPolicy,
    Opinion,
    PeerReview,
    aggregate_rankings,
    agreement_score,
    anonymized_for,
    assign_labels,
    normalize_ranking,
    should_convene,
)
from praetor.domain.models import (
    Asset,
    AssetType,
    Finding,
    FindingStatus,
    LLMUsage,
    RiskTier,
    Severity,
)
from praetor.llm.council import Council
from tests.conftest import StubProvider

MEMBERS = ("m/alpha", "m/beta", "m/gamma")


def _op(model: str, ok: bool = True) -> Opinion:
    return Opinion(model=model, content=f"answer from {model}", usage=LLMUsage(model=model), ok=ok)


def _rv(reviewer: str, ranking: tuple[str, ...], ok: bool = True) -> PeerReview:
    return PeerReview(
        reviewer=reviewer, ranking=ranking, critique="", usage=LLMUsage(model="x"), ok=ok
    )


# --------------------------------------------------------------------------- anonymization


def test_labels_deterministic_and_seeded() -> None:
    ops = [_op(m) for m in MEMBERS]
    a = assign_labels(ops, "seed-1")
    assert a == assign_labels(list(reversed(ops)), "seed-1")  # input order irrelevant
    assert sorted(a.values()) == ["Response A", "Response B", "Response C"]
    # Different seeds generally permute; at least one of a few seeds must differ.
    assert any(assign_labels(ops, f"seed-{i}") != a for i in range(2, 10))


def test_failed_members_get_no_label() -> None:
    labels = assign_labels([_op("m/alpha"), _op("m/beta", ok=False)], "s")
    assert set(labels) == {"m/alpha"}


def test_reviewer_never_sees_own_response_or_model_names() -> None:
    ops = [_op(m) for m in MEMBERS]
    labels = assign_labels(ops, "s")
    for reviewer in MEMBERS:
        seen = anonymized_for(reviewer, ops, labels)
        assert len(seen) == 2
        assert labels[reviewer] not in {r.label for r in seen}
        for r in seen:
            assert r.label.startswith("Response ")
            assert reviewer not in r.content


def test_normalize_ranking() -> None:
    valid = ["Response A", "Response B", "Response C"]
    assert normalize_ranking(["b", "Response A", "response c."], valid) == (
        "Response B",
        "Response A",
        "Response C",
    )
    assert normalize_ranking(["Response Z", "A", "A"], valid) == ("Response A",)
    assert normalize_ranking([], valid) == ()


def test_aggregate_rankings_average_position() -> None:
    labels = {"m/alpha": "Response A", "m/beta": "Response B", "m/gamma": "Response C"}
    reviews = [
        _rv("m/alpha", ("Response B", "Response C")),
        _rv("m/beta", ("Response A", "Response C")),
        _rv("m/gamma", ("Response B", "Response A")),
        _rv("broken", ("Response C",), ok=False),  # ignored
    ]
    agg = aggregate_rankings(reviews, labels)
    assert [m.model for m in agg] == ["m/beta", "m/alpha", "m/gamma"]
    assert agg[0].average_rank == 1.0
    assert agg[0].votes == 2
    assert agg[1].average_rank == 1.5
    assert agg[2].average_rank == 2.0
    # m/beta is #1; m/beta can't vote for itself, so 2 eligible reviewers, both picked B.
    assert agreement_score(reviews, agg[0].label, labels) == 1.0


def test_aggregate_with_no_reviews() -> None:
    labels = {"m/alpha": "Response A"}
    agg = aggregate_rankings([], labels)
    assert agg[0].votes == 0
    assert agreement_score([], "Response A", labels) == 0.0


# --------------------------------------------------------------------------- trigger policy


def _finding(sev: Severity, status: FindingStatus = FindingStatus.NEW) -> Finding:
    return Finding(
        title="t",
        severity=sev,
        status=status,
        tool="t",
        rule_id="r",
        asset=Asset(type=AssetType.HOST, identifier="h"),
    )


def test_should_convene() -> None:
    p = CouncilPolicy(members=MEMBERS, chairman="m/chair")
    assert should_convene(p, tier=RiskTier.INTRUSIVE)
    assert not should_convene(p, tier=RiskTier.PASSIVE)
    assert should_convene(p, finding=_finding(Severity.CRITICAL))
    assert should_convene(p, finding=_finding(Severity.LOW, FindingStatus.NEEDS_CONFIRMATION))
    assert not should_convene(p, finding=_finding(Severity.HIGH))
    assert not should_convene(None, tier=RiskTier.EXPLOIT)
    assert not should_convene(p.model_copy(update={"enabled": False}), tier=RiskTier.EXPLOIT)


# --------------------------------------------------------------------------- end to end


async def test_council_end_to_end_with_stub_provider() -> None:
    """3 fake members + chairman through all three stages."""
    stub = StubProvider(cost=0.01)
    council = Council(stub, MEMBERS, chairman="m/chair", max_cost_usd=1.0)
    v = await council.deliberate("Is SQLi on /login a true positive?", "evidence...", "d-1")

    assert [o.model for o in v.opinions] == list(MEMBERS)
    assert all(o.ok for o in v.opinions)
    assert len(v.reviews) == 3
    assert all(len(r.ranking) == 2 for r in v.reviews)
    assert v.answer == "synthesized from 3 answers"
    assert v.confidence == 0.8
    assert not v.degraded
    assert {m.model for m in v.aggregate_ranking} == set(MEMBERS)
    assert v.total_cost_usd == round(0.01 * 7, 6)  # 3 opinions + 3 reviews + 1 chair
    kinds = [k for k, _ in stub.calls]
    assert kinds.count("complete") == 3
    assert kinds.count("PeerRankingOutput") == 3
    assert kinds.count("ChairmanOutput") == 1


async def test_council_degrades_when_member_fails() -> None:
    stub = StubProvider(fail_models=["m/beta"])
    v = await Council(stub, MEMBERS, "m/chair").deliberate("q?", "", "d-2")
    assert v.degraded
    assert [o.ok for o in v.opinions] == [True, False, True]
    assert len(v.reviews) == 2  # failed member doesn't review
    assert v.answer == "synthesized from 2 answers"


async def test_council_falls_back_when_chairman_fails() -> None:
    stub = StubProvider(fail_models=["m/chair"])
    v = await Council(stub, MEMBERS, "m/chair").deliberate("q?", "", "d-3")
    assert v.degraded
    assert v.confidence <= 0.5
    assert v.answer.startswith("m/")
    assert "says" in v.answer


async def test_council_respects_budget() -> None:
    stub = StubProvider(cost=0.5)
    v = await Council(stub, MEMBERS, "m/chair", max_cost_usd=1.0).deliberate("q?", "", "d-4")
    assert v.reviews == ()
    assert any("budget" in n for n in v.notes)
    assert v.total_cost_usd == 1.5  # stage 1 only; no further spend


def test_council_rejects_duplicate_members() -> None:
    import pytest

    from praetor.domain.council import CouncilPolicy

    with pytest.raises(ValueError, match="distinct"):
        CouncilPolicy(members=("m", "m"), chairman="c")


def test_settings_dedupe_council_members() -> None:
    from praetor.config.settings import Settings

    s = Settings(_env_file=None, COUNCIL_MODELS="a,b,a")
    assert s.council_policy().members == ("a", "b")

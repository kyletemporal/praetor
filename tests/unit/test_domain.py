from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from praetor.domain.models import (
    Asset,
    AssetType,
    Authorization,
    Finding,
    ProposedAction,
    RiskTier,
    Scope,
    Severity,
    TimeWindow,
    ToolSpec,
)
from tests.conftest import NOW


def _finding(**kw: object) -> Finding:
    base: dict[str, object] = {
        "title": "t",
        "severity": Severity.LOW,
        "asset": Asset(type=AssetType.URL, identifier="http://x.example"),
        "tool": "http_probe",
        "rule_id": "r1",
    }
    base.update(kw)
    return Finding(**base)


def test_risk_tiers_are_ordered() -> None:
    assert RiskTier.PASSIVE < RiskTier.ACTIVE < RiskTier.INTRUSIVE < RiskTier.EXPLOIT


def test_severity_rank() -> None:
    assert Severity.INFO.rank < Severity.LOW.rank < Severity.CRITICAL.rank


def test_dedup_key_stable_and_tool_agnostic() -> None:
    a = _finding(tool="http_probe", title="A")
    b = _finding(tool="other_tool", title="B", severity=Severity.HIGH)
    assert a.dedup_key == b.dedup_key  # same check, same asset
    c = _finding(asset=Asset(type=AssetType.URL, identifier="HTTP://X.EXAMPLE"))
    assert c.dedup_key == a.dedup_key  # case-insensitive asset identity
    assert _finding(rule_id="r2").dedup_key != a.dedup_key
    assert _finding(cve="CVE-2024-12345").dedup_key != a.dedup_key


@pytest.mark.parametrize("bad", ["CVE-24-1", "cve-2024-1234", "CVE-2024-12"])
def test_cve_format(bad: str) -> None:
    with pytest.raises(ValidationError):
        _finding(cve=bad)


@pytest.mark.parametrize("epss", [-0.1, 1.1])
def test_epss_bounds(epss: float) -> None:
    with pytest.raises(ValidationError):
        _finding(epss=epss)


@pytest.mark.parametrize("ref", ["/abs/key", "../escape", "a/../../b", "has space", "x" * 2000])
def test_evidence_ref_must_be_relative_key(ref: str) -> None:
    with pytest.raises(ValidationError):
        _finding(evidence_ref=ref)


def test_evidence_ref_ok() -> None:
    assert _finding(evidence_ref="eng-1/probe-1/abc.jsonl").evidence_ref


def test_findings_are_immutable() -> None:
    f = _finding()
    with pytest.raises(ValidationError):
        f.title = "changed"  # type: ignore[misc]


def test_scope_requires_some_allow() -> None:
    with pytest.raises(ValidationError):
        Scope(excludes=("x.example",))


@pytest.mark.parametrize("bad", ["*.*.example.com", "exa mple.com", "*example.com", "http://x"])
def test_scope_rejects_bad_domains(bad: str) -> None:
    with pytest.raises(ValidationError):
        Scope(domains=(bad,))


def test_scope_normalizes() -> None:
    s = Scope(domains=("App.Example.COM.",), cidrs=("10.0.0.5/8",))
    assert s.domains == ("app.example.com",)
    assert s.cidrs == ("10.0.0.0/8",)


def test_scope_rejects_bad_cidr() -> None:
    with pytest.raises(ValidationError):
        Scope(cidrs=("10.0.0.0/33",))


def test_window_validation() -> None:
    with pytest.raises(ValidationError):
        TimeWindow(start=NOW, end=NOW)
    with pytest.raises(ValidationError):
        TimeWindow(start=datetime(2026, 1, 1), end=datetime(2026, 1, 2))  # naive
    w = TimeWindow(start=NOW, end=NOW + timedelta(hours=1))
    assert w.contains(NOW)
    assert not w.contains(NOW + timedelta(hours=1))


def test_intrusive_roe_requires_approvers() -> None:
    with pytest.raises(ValidationError):
        Authorization(
            engagement_id="e",
            authorizer="a",
            window=TimeWindow(start=NOW, end=NOW + timedelta(hours=1)),
            max_tier=RiskTier.INTRUSIVE,
            signature="s",
        )


def test_engagement_id_charset() -> None:
    with pytest.raises(ValidationError):
        Authorization(
            engagement_id="../../etc",
            authorizer="a",
            window=TimeWindow(start=NOW, end=NOW + timedelta(hours=1)),
            signature="s",
        )


def test_intrusive_tool_cannot_live_on_passive_queue() -> None:
    with pytest.raises(ValidationError):
        ToolSpec(
            name="bad", tier=RiskTier.INTRUSIVE, task_queue="praetor-passive", idempotent=False
        )


@pytest.mark.parametrize("name", ["Shell", "x", "run shell", "1abc"])
def test_tool_name_pattern(name: str) -> None:
    with pytest.raises(ValidationError):
        ToolSpec(name=name, tier=RiskTier.PASSIVE, task_queue="q", idempotent=True)


def test_action_id_charset() -> None:
    with pytest.raises(ValidationError):
        ProposedAction(action_id="a b", tool="t", target="x")


def test_extra_fields_forbidden() -> None:
    with pytest.raises(ValidationError):
        ProposedAction(action_id="a", tool="t", target="x", shell="id")  # type: ignore[call-arg]


def test_utc_helper_sanity() -> None:
    assert NOW.tzinfo is UTC

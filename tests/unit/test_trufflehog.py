"""TruffleHog secrets tool: normalization, secret withholding, passive-only invocation.

Records are synthetic and built in code: no secret-shaped strings are committed."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from praetor.config.settings import Settings
from praetor.control_plane.engagements import LAB_SCOPE, PRESETS, lab_spec
from praetor.domain.models import ProposedAction, RiskTier, Severity
from praetor.policy.gate import Decision, PolicyContext, policy_gate
from praetor.tools import trufflehog_tool as th
from praetor.tools.base import ToolExecutionError
from praetor.tools.catalog import CATALOG
from praetor.tools.sandbox import SandboxResult

REPO = "praetor/lab-app"


def rec(
    detector: str,
    raw: str,
    file: str,
    line: int,
    *,
    decoder: str = "PLAIN",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "DetectorName": detector,
        "DecoderName": decoder,
        "Verified": True,  # must be ignored: PASSIVE never verifies
        "Raw": raw,
        "RawV2": raw + "-v2",
        "Redacted": raw[:12],
        "StructuredData": {"raw": raw},
        "ExtraData": extra or {},
        "SourceMetadata": {"Data": {"Filesystem": {"file": f"/src/{file}", "line": line}}},
    }


RAW_AWS = "TESTONLY-raw-value-aws-0001"
RAW_SLACK = "TESTONLY-raw-value-slack-0002"
RECORDS = [
    rec(
        "AWS",
        RAW_AWS,
        "config/production.env",
        3,
        extra={"account": "123456789012", "resource_type": "Access key"},
    ),
    rec("AWS", RAW_AWS, "config/production.env", 3, decoder="BASE64"),  # same secret, 2 decoders
    rec("Slack", RAW_SLACK, "src/integrations.py", 4, extra={"token_type": "Slack Bot Token"}),
]


def test_normalizes_and_dedups() -> None:
    findings, scrubbed = th.findings_from_records(RECORDS, REPO)
    assert [f.rule_id for f in findings] == ["trufflehog:AWS", "trufflehog:Slack"]
    aws, slack = findings
    assert aws.severity is Severity.CRITICAL  # broad cloud access
    assert slack.severity is Severity.HIGH
    assert aws.asset.identifier == f"{REPO}:config/production.env:3"
    assert aws.cwe == "CWE-798"
    assert "unverified" in aws.tags
    assert all(s["verified"] is False for s in scrubbed)
    assert all(f.asset.attributes["verified"] == "false" for f in findings)
    assert "slack bot token" in slack.title.lower()


def test_secret_material_never_survives() -> None:
    findings, scrubbed = th.findings_from_records(RECORDS, REPO)
    blob = json.dumps(scrubbed) + "".join(f.model_dump_json() for f in findings)
    for raw in (RAW_AWS, RAW_SLACK, RAW_AWS + "-v2", RAW_AWS[:12]):
        assert raw not in blob
    assert "123456789012" not in blob  # derived AWS account id is dropped too
    for s in scrubbed:
        assert set(s) == {"detector", "decoder", "verified", "file", "line", "fingerprint", "extra"}
        assert set(s["extra"]) <= {"rotation_guide", "resource_type", "token_type", "version"}


def test_fingerprint_is_stable_and_distinguishes_secrets() -> None:
    a = th.fingerprint(rec("AWS", RAW_AWS, "f", 1))
    assert a == th.fingerprint(rec("AWS", RAW_AWS, "g", 9))
    assert a != th.fingerprint(rec("AWS", RAW_SLACK, "f", 1))
    assert len(a) == 16


def test_leak_guard_discards_result_when_raw_value_reaches_output() -> None:
    # A file *named* after the secret would put it in the finding: refuse the whole result.
    leaky = [rec("AWS", RAW_AWS, f"{RAW_AWS}.env", 1)]
    with pytest.raises(ToolExecutionError, match="secret material"):
        th.findings_from_records(leaky, REPO)


def test_parse_ndjson_skips_noise() -> None:
    lines = b'not json\n{"DetectorName":"AWS","Raw":"x"}\n{"level":"info"}\n{broken\n'
    assert [r["DetectorName"] for r in th.parse_ndjson(lines)] == ["AWS"]


def test_spec_is_passive_and_takes_no_params() -> None:
    assert th.SPEC.tier is RiskTier.PASSIVE
    assert th.SPEC.params_schema["additionalProperties"] is False
    ctx = PolicyContext(
        scope=LAB_SCOPE,
        roe=lab_spec(Settings(_env_file=None), "t").roe,
        catalog=CATALOG,
        now=datetime.now(UTC),
    )
    a = ProposedAction(
        action_id="x",
        tool=th.TOOL_NAME,
        target="repo:praetor/lab-app",
        params={"verify": True},
        rationale="model tries to switch verification on",
    )
    assert policy_gate(a, ctx).decision is Decision.DENY


class _FakeSandbox:
    def __init__(self, result: SandboxResult) -> None:
        self.result = result
        self.calls: list[dict[str, Any]] = []

    async def run(self, image: str, args: list[str], **kw: Any) -> SandboxResult:
        self.calls.append({"image": image, "args": args, **kw})
        return self.result


async def test_runs_offline_and_unverified_and_stores_scrubbed_evidence() -> None:
    stdout = "\n".join(json.dumps(r) for r in RECORDS).encode()
    sb = _FakeSandbox(SandboxResult(0, stdout, b""))
    tool = th.TrufflehogTool(sb, {REPO: "praetor-lab-app"})  # type: ignore[arg-type]
    res = await tool.run("repo:praetor/lab-app", {}, LAB_SCOPE)
    call = sb.calls[0]
    assert call["network"] == "none"
    assert "--no-verification" in call["args"]
    assert "--no-update" in call["args"]
    assert len(res.findings) == 2
    assert RAW_AWS.encode() not in res.evidence
    assert res.observations == {"secrets": 2, "verified": 0}


async def test_failure_message_never_echoes_output() -> None:
    sb = _FakeSandbox(SandboxResult(2, RAW_AWS.encode(), RAW_SLACK.encode()))
    tool = th.TrufflehogTool(sb, {REPO: "praetor-lab-app"})  # type: ignore[arg-type]
    with pytest.raises(RuntimeError) as ei:
        await tool.run("repo:praetor/lab-app", {}, LAB_SCOPE)
    assert RAW_AWS not in str(ei.value)
    assert RAW_SLACK not in str(ei.value)


async def test_rejects_unregistered_or_non_repo_targets() -> None:
    tool = th.TrufflehogTool(_FakeSandbox(SandboxResult(0, b"", b"")), {})  # type: ignore[arg-type]
    with pytest.raises(ToolExecutionError, match="no source registered"):
        await tool.run("repo:praetor/lab-app", {}, LAB_SCOPE)
    with pytest.raises(ToolExecutionError, match="repo:"):
        await tool.run("http://juice-shop:3000", {}, LAB_SCOPE)


def test_secrets_preset_and_full_sweep_include_trufflehog() -> None:
    assert any(a.tool == th.TOOL_NAME for a in PRESETS["secrets"][1])
    assert any(a.tool == th.TOOL_NAME for a in PRESETS["full"][1])
    assert "praetor/lab-app" in Settings(_env_file=None).REPO_VOLUMES

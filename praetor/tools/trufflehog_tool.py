"""PASSIVE secrets scan (TruffleHog, filesystem mode) of a registered repository -> Findings.

PASSIVE means **no verification**. TruffleHog verifies a candidate secret by authenticating to the
provider with it, which would be an active action against a third party using a credential we
don't own. Here it runs with `--no-verification --no-update` and `--network none`, so it cannot.
Verified scanning belongs in M1 as a separate ACTIVE tool behind human approval.

Secret values never leave this module. `scrub_record` keeps an allow-list of non-secret fields
plus a short SHA-256 fingerprint (for dedup/rotation tracking); the raw match, the redacted
form, and structured data are dropped. `assert_no_leak` checks the findings and stored evidence
against every raw value before anything is returned.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from praetor.domain.models import Asset, AssetType, Finding, RiskTier, Scope, Severity, ToolSpec
from praetor.policy.sanitize import sanitize_text
from praetor.policy.scope import InvalidTargetError, TargetKind, parse_target
from praetor.tools.base import ToolExecutionError, ToolResult
from praetor.tools.sandbox import DockerSandbox, Mount

TOOL_NAME = "trufflehog_secrets"
MAX_FINDINGS = 200
SRC = "/src"

SPEC = ToolSpec(
    name=TOOL_NAME,
    description=(
        "Hard-coded secrets scan (API keys, tokens, cloud credentials) of a registered "
        "repository's files. Offline and unverified: never tests a secret against its provider."
    ),
    tier=RiskTier.PASSIVE,
    task_queue="praetor-passive",
    idempotent=True,
    params_schema={"type": "object", "properties": {}, "additionalProperties": False},
)

# Credentials that grant broad cloud/infra or payment access are CRITICAL even unverified;
# every other detector is HIGH. Triage/council may then argue it down (e.g. test fixtures).
CRITICAL_DETECTORS = frozenset(
    {"AWS", "GCP", "Azure", "AzureBatch", "PrivateKey", "Stripe", "Github", "GitLab"}
)

# Non-secret ExtraData keys worth keeping. Everything else is dropped: e.g. TruffleHog derives
# the AWS account id from the key id, which is sensitive enough to leave out.
_SAFE_EXTRA = frozenset({"rotation_guide", "resource_type", "token_type", "version"})


def _raw_values(rec: dict[str, Any]) -> list[str]:
    return [v for k in ("Raw", "RawV2", "Redacted") if isinstance(v := rec.get(k), str) and v]


def fingerprint(rec: dict[str, Any]) -> str:
    raw = "\x00".join(str(rec.get(k) or "") for k in ("Raw", "RawV2"))
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _location(rec: dict[str, Any]) -> tuple[str, int | None]:
    fs = ((rec.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {}
    path = str(fs.get("file") or "")
    if path.startswith(SRC + "/"):
        path = path[len(SRC) + 1 :]
    line = fs.get("line")
    return sanitize_text(path, 300), line if isinstance(line, int) and line >= 0 else None


def scrub_record(rec: dict[str, Any]) -> dict[str, Any]:
    """Allow-list projection of one TruffleHog result: no secret material survives."""
    path, line = _location(rec)
    extra = rec.get("ExtraData") if isinstance(rec.get("ExtraData"), dict) else {}
    return {
        "detector": sanitize_text(str(rec.get("DetectorName") or "unknown"), 64),
        "decoder": sanitize_text(str(rec.get("DecoderName") or ""), 32),
        "verified": False,  # never verified in PASSIVE mode, whatever the record claims
        "file": path,
        "line": line,
        "fingerprint": fingerprint(rec),
        "extra": {
            k: sanitize_text(str(v), 200) for k, v in (extra or {}).items() if k in _SAFE_EXTRA
        },
    }


def assert_no_leak(raw_values: list[str], *blobs: str) -> None:
    """Defence in depth: refuse to return anything that contains a raw secret value."""
    for v in raw_values:
        probe = v.strip()
        if len(probe) < 8:  # too short to search for meaningfully
            continue
        if any(probe in b for b in blobs):
            raise ToolExecutionError("secret material reached tool output; result discarded")


def parse_ndjson(stdout: bytes) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for line in stdout.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict) and rec.get("DetectorName"):
            out.append(rec)
    return out


def findings_from_records(
    records: list[dict[str, Any]], repo: str
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Pure: raw TruffleHog records -> (findings, scrubbed evidence records)."""
    findings: list[Finding] = []
    scrubbed: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int | None, str]] = set()
    for rec in records:
        s = scrub_record(rec)
        key = (s["detector"], s["file"], s["line"], s["fingerprint"])
        if key in seen:  # TruffleHog can report one secret via several decoders
            continue
        seen.add(key)
        scrubbed.append(s)
        det, path, line = s["detector"], s["file"], s["line"]
        loc = f"{path}:{line}" if line is not None else path
        rotation = s["extra"].get("rotation_guide", "")
        kind = s["extra"].get("token_type") or s["extra"].get("resource_type") or "credential"
        findings.append(
            Finding(
                title=f"Hard-coded {det} {kind.lower()} in {path}",
                description=(
                    f"TruffleHog matched {det} {kind.lower()} at {loc} "
                    f"(fingerprint sha256:{s['fingerprint']}). UNVERIFIED: PASSIVE mode never "
                    "tests secrets against the provider, and the value is withheld from "
                    "findings and evidence. Treat as live until proven otherwise: rotate it "
                    "and remove it from source and history."
                    + (f" Rotation guide: {rotation}" if rotation else "")
                ),
                severity=Severity.CRITICAL if det in CRITICAL_DETECTORS else Severity.HIGH,
                asset=Asset(
                    type=AssetType.REPOSITORY,
                    identifier=f"{repo}:{loc}",
                    attributes={
                        "repo": repo,
                        "file": path,
                        "line": "" if line is None else str(line),
                        "detector": det,
                        "fingerprint": s["fingerprint"],
                        "verified": "false",
                    },
                ),
                tool=TOOL_NAME,
                rule_id=f"trufflehog:{det}",
                cwe="CWE-798",
                tags=("passive", "secrets", "unverified"),
            )
        )
    order = sorted(
        range(len(findings)),
        key=lambda i: (-findings[i].severity.rank, findings[i].asset.identifier),
    )
    findings = [findings[i] for i in order][:MAX_FINDINGS]
    scrubbed = [scrubbed[i] for i in order][:MAX_FINDINGS]
    raws = [v for rec in records for v in _raw_values(rec)]
    assert_no_leak(raws, json.dumps(scrubbed), *(f.model_dump_json() for f in findings))
    return findings, scrubbed


class TrufflehogTool:
    spec = SPEC

    def __init__(
        self,
        sandbox: DockerSandbox | None,
        repo_volumes: dict[str, str],
        image: str = "trufflesecurity/trufflehog:3.88.0",
    ) -> None:
        self.sandbox = sandbox
        self.repo_volumes = repo_volumes
        self.image = image

    async def run(self, target: str, params: dict[str, Any], scope: Scope) -> ToolResult:
        try:
            parsed = parse_target(target)
        except InvalidTargetError as e:
            raise ToolExecutionError(str(e)) from e
        if parsed.kind is not TargetKind.REPO:
            raise ToolExecutionError("trufflehog_secrets needs a repo:<org>/<name> target")
        volume = self.repo_volumes.get(parsed.value)
        if volume is None:
            raise ToolExecutionError(f"no source registered for repo {parsed.value!r}")
        if self.sandbox is None:
            raise ToolExecutionError("trufflehog_secrets requires the docker sandbox")
        args = ["filesystem", SRC, "--json", "--no-verification", "--no-update", "--log-level=-1"]
        res = await self.sandbox.run(
            self.image, args, network="none", mounts=(Mount(volume, SRC),), tmpfs_size="128m"
        )
        if res.exit_code != 0:
            # stdout/stderr may carry secret material: report the exit code only.
            raise RuntimeError(f"trufflehog exited {res.exit_code}")
        findings, scrubbed = findings_from_records(parse_ndjson(res.stdout), parsed.value)
        evidence = "\n".join(json.dumps(r, sort_keys=True) for r in scrubbed).encode()
        return ToolResult(
            findings=findings,
            evidence=evidence,
            evidence_content_type="application/x-ndjson",
            observations={"secrets": len(findings), "verified": 0},
        )

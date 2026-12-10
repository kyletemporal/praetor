"""PASSIVE infrastructure-as-code posture scan (Checkov) -> Findings. The CSPM/IaC pillar.

Scans IaC source (Terraform, Kubernetes, ...) for a repo target. Runs fully offline:
`--network none`, read-only source mounted from a named volume, read-only rootfs.

Checkov's open-source output has no severities (those need a Prisma Cloud key), so
severity comes from a transparent mapping by check category, documented below.
"""

from __future__ import annotations

import json
from typing import Any

from praetor.domain.models import Asset, AssetType, Finding, RiskTier, Scope, Severity, ToolSpec
from praetor.policy.sanitize import sanitize_text
from praetor.policy.scope import InvalidTargetError, TargetKind, parse_target
from praetor.tools.base import ToolExecutionError, ToolResult
from praetor.tools.sandbox import DockerSandbox, Mount

TOOL_NAME = "checkov_iac"
MAX_FINDINGS = 200

SPEC = ToolSpec(
    name=TOOL_NAME,
    description=(
        "Infrastructure-as-code misconfiguration scan (Terraform, Kubernetes, Dockerfile) of a "
        "registered repository. Offline; reads source only."
    ),
    tier=RiskTier.PASSIVE,
    task_queue="praetor-passive",
    idempotent=True,
    params_schema={
        "type": "object",
        "properties": {
            "framework": {
                "type": "string",
                "enum": ["all", "terraform", "kubernetes", "dockerfile", "secrets"],
            }
        },
        "additionalProperties": False,
    },
)

# Keyword -> severity, first match wins (matched against the lowercased check name).
SEVERITY_RULES: tuple[tuple[tuple[str, ...], Severity], ...] = (
    (
        (
            "privileged",
            "0.0.0.0",  # noqa: S104 - keyword match, not a bind
            "public",
            "admin privileges",
            "full administrative",
            "hard coded",
            "hardcoded",
            "secret",
            "root containers",
            "host network",
            "statement's actions",
            '"*"',
        ),
        Severity.HIGH,
    ),
    (
        (
            "encrypt",
            "kms",
            "iam authentication",
            "privilege escalation",
            "capabilit",
            "security group",
            "deletion protection",
            "network policy",
        ),
        Severity.MEDIUM,
    ),
    (
        (
            "logging",
            "log ",
            "versioning",
            "monitoring",
            "backup",
            "tag",
            "probe",
            "limits",
            "requests",
            "image pull policy",
            "digest",
            "seccomp",
            "namespace",
            "replication",
            "notification",
            "lifecycle",
        ),
        Severity.LOW,
    ),
)


def severity_for(check_name: str, reported: str | None = None) -> Severity:
    if reported:
        try:
            return Severity(reported.lower())
        except ValueError:
            pass
    name = check_name.lower()
    for keywords, sev in SEVERITY_RULES:
        if any(k in name for k in keywords):
            return sev
    return Severity.LOW


def findings_from_report(report: Any, repo: str) -> list[Finding]:
    """Pure: Checkov JSON (object or list of per-framework objects) -> findings."""
    blocks = report if isinstance(report, list) else [report]
    out: list[Finding] = []
    for block in blocks:
        if not isinstance(block, dict):
            continue
        framework = sanitize_text(str(block.get("check_type", "")), 32)
        for c in (block.get("results") or {}).get("failed_checks") or []:
            check_id = sanitize_text(str(c.get("check_id", "")), 64)
            name = sanitize_text(str(c.get("check_name", "")), 300)
            if not check_id or not name:
                continue
            path = sanitize_text(str(c.get("file_path", "")), 300)
            resource = sanitize_text(str(c.get("resource", "")), 300)
            lines = c.get("file_line_range") or []
            loc = f"{path}:{lines[0]}-{lines[1]}" if len(lines) == 2 else path
            guideline = sanitize_text(str(c.get("guideline") or ""), 300)
            out.append(
                Finding(
                    title=name,
                    description=(
                        f"{check_id} failed for {resource} at {loc} ({framework})."
                        + (f" Guidance: {guideline}" if guideline else "")
                    ),
                    severity=severity_for(name, c.get("severity")),
                    asset=Asset(
                        type=AssetType.REPOSITORY,
                        identifier=f"{repo}:{path}#{resource}",
                        attributes={
                            "repo": repo,
                            "file": path,
                            "resource": resource,
                            "framework": framework,
                        },
                    ),
                    tool=TOOL_NAME,
                    rule_id=check_id,
                    tags=("passive", "iac", framework),
                )
            )
    out.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.asset.identifier))
    return out[:MAX_FINDINGS]


class CheckovTool:
    spec = SPEC

    def __init__(
        self,
        sandbox: DockerSandbox | None,
        repo_volumes: dict[str, str],
        image: str = "bridgecrew/checkov:latest",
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
            raise ToolExecutionError("checkov_iac needs a repo:<org>/<name> target")
        volume = self.repo_volumes.get(parsed.value)
        if volume is None:
            raise ToolExecutionError(f"no source registered for repo {parsed.value!r}")
        if self.sandbox is None:
            raise ToolExecutionError("checkov_iac requires the docker sandbox")
        args = ["-d", "/src", "-o", "json", "--quiet", "--compact", "--skip-download"]
        fw = params.get("framework", "all")
        if fw != "all":
            args += ["--framework", str(fw)]
        res = await self.sandbox.run(
            self.image, args, network="none", mounts=(Mount(volume, "/src"),), tmpfs_size="256m"
        )
        # Checkov exits 1 when checks fail; that is a successful scan for us.
        if res.exit_code not in (0, 1):
            raise RuntimeError(f"checkov exited {res.exit_code}: {res.stderr[-500:]!r}")
        report = json.loads(res.stdout or b"[]")
        findings = findings_from_report(report, parsed.value)
        return ToolResult(
            findings=findings,
            evidence=res.stdout,
            evidence_content_type="application/json",
            observations={"failed_checks": len(findings)},
        )

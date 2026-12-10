"""PASSIVE container-image vulnerability scan (Aqua Trivy) -> Findings.

Scans an image *artifact*; it never connects to a running target. Runs in a hardened
ephemeral container on a dedicated egress-only network (vuln DB + registry pulls), with a
named cache volume. It is never attached to the target network or given the Docker socket.
"""

from __future__ import annotations

import json
import re
from typing import Any

from praetor.domain.models import Asset, AssetType, Finding, RiskTier, Scope, Severity, ToolSpec
from praetor.policy.sanitize import sanitize_text
from praetor.policy.scope import InvalidTargetError, TargetKind, parse_target
from praetor.tools.base import ToolExecutionError, ToolResult
from praetor.tools.sandbox import DockerSandbox, Mount

TOOL_NAME = "trivy_image"
MAX_FINDINGS = 150

SPEC = ToolSpec(
    name=TOOL_NAME,
    description=(
        "Vulnerability scan of a pinned container image (OS packages and app dependencies). "
        "Reads the image artifact only; never touches a running system."
    ),
    tier=RiskTier.PASSIVE,
    task_queue="praetor-passive",
    idempotent=True,
    params_schema={
        "type": "object",
        "properties": {"ignore_unfixed": {"type": "boolean"}},
        "additionalProperties": False,
    },
)

_SEV = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CWE = re.compile(r"^CWE-\d+$")


def _cvss(v: dict[str, Any]) -> float | None:
    scores: list[float] = [
        float(s["V3Score"])
        for s in (v.get("CVSS") or {}).values()
        if isinstance(s, dict) and isinstance(s.get("V3Score"), int | float)
    ]
    return max(scores) if scores else None


def findings_from_report(report: dict[str, Any], image: str) -> list[Finding]:
    """Pure: Trivy JSON report -> findings (one per vuln+package), most severe first."""
    out: list[Finding] = []
    for result in report.get("Results") or []:
        target = sanitize_text(str(result.get("Target", "")), 200)
        for v in result.get("Vulnerabilities") or []:
            vid = sanitize_text(str(v.get("VulnerabilityID", "")), 64)
            pkg = sanitize_text(str(v.get("PkgName", "")), 128)
            if not vid or not pkg:
                continue
            installed = sanitize_text(str(v.get("InstalledVersion", "")), 64)
            fixed = sanitize_text(str(v.get("FixedVersion", "") or ""), 128)
            cwes = [c for c in v.get("CweIDs") or [] if isinstance(c, str) and _CWE.match(c)]
            score = _cvss(v)
            title = sanitize_text(str(v.get("Title") or ""), 160)
            desc = (
                f"{vid} in {pkg} {installed} ({target}). "
                + (f"Fixed in {fixed}. " if fixed else "No fix available. ")
                + (f"CVSS v3 {score}. " if score is not None else "")
                + sanitize_text(str(v.get("Description") or ""), 600)
            )
            out.append(
                Finding(
                    title=f"{vid} in {pkg}" + (f": {title}" if title else ""),
                    description=desc,
                    severity=_SEV.get(str(v.get("Severity", "")).upper(), Severity.INFO),
                    asset=Asset(
                        type=AssetType.CONTAINER_IMAGE,
                        identifier=image,
                        attributes={"package": pkg, "installed": installed, "fixed": fixed},
                    ),
                    tool=TOOL_NAME,
                    rule_id=f"trivy:{vid}:{pkg}",
                    cve=vid if _CVE.match(vid) else None,
                    cwe=cwes[0] if cwes else None,
                    tags=("passive", "container", "sca") + (("fixable",) if fixed else ()),
                )
            )
    out.sort(key=lambda f: (-f.severity.rank, f.rule_id))
    return out[:MAX_FINDINGS]


class TrivyTool:
    spec = SPEC

    def __init__(
        self,
        sandbox: DockerSandbox | None,
        image: str = "aquasec/trivy:0.58.1",
        egress_network: str = "praetor-scanner-egress",
        cache_volume: str = "praetor-scan-cache",
    ) -> None:
        self.sandbox = sandbox
        self.image = image
        self.egress_network = egress_network
        self.cache_volume = cache_volume

    async def run(self, target: str, params: dict[str, Any], scope: Scope) -> ToolResult:
        try:
            parsed = parse_target(target)
        except InvalidTargetError as e:
            raise ToolExecutionError(str(e)) from e
        if parsed.kind is not TargetKind.IMAGE:
            raise ToolExecutionError("trivy_image needs an image:<ref> target")
        if self.sandbox is None:
            raise ToolExecutionError("trivy_image requires the docker sandbox")
        args = [
            "image",
            "--cache-dir",
            "/cache/trivy",
            "--scanners",
            "vuln",
            "--format",
            "json",
            "--quiet",
            "--timeout",
            "10m",
        ]
        if params.get("ignore_unfixed"):
            args.append("--ignore-unfixed")
        res = await self.sandbox.run(
            self.image,
            [*args, parsed.value],
            network=self.egress_network,
            mounts=(Mount(self.cache_volume, "/cache", read_only=False),),
            tmpfs_size="512m",
        )
        if res.exit_code != 0:
            raise RuntimeError(f"trivy exited {res.exit_code}: {res.stderr[-500:]!r}")
        report = json.loads(res.stdout or b"{}")
        findings = findings_from_report(report, parsed.value)
        total = sum(len(r.get("Vulnerabilities") or []) for r in report.get("Results") or [])
        return ToolResult(
            findings=findings,
            evidence=res.stdout,
            evidence_content_type="application/json",
            observations={"vulnerabilities": total, "reported": len(findings)},
        )

"""PASSIVE HTTP probe (ProjectDiscovery httpx) -> tool-agnostic Findings.

One GET of the given URL: status, title, server, response headers. No crawling, no
fuzzing, no payloads. Runs in an ephemeral hardened container attached only to the
target network (SANDBOX_MODE=docker), or in-process for dev (SANDBOX_MODE=inprocess).
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

from praetor.domain.models import Asset, AssetType, Finding, RiskTier, Scope, Severity, ToolSpec
from praetor.policy.sanitize import sanitize_text
from praetor.policy.scope import ip_in
from praetor.tools.base import ToolExecutionError, ToolResult
from praetor.tools.sandbox import DockerSandbox

TOOL_NAME = "http_probe"

SPEC = ToolSpec(
    name=TOOL_NAME,
    description=(
        "Passive HTTP fingerprint of one URL: status, title, server and security headers. "
        "Single request, no crawling or payloads."
    ),
    tier=RiskTier.PASSIVE,
    task_queue="praetor-passive",
    idempotent=True,
    params_schema={
        "type": "object",
        "properties": {"follow_redirects": {"type": "boolean"}},
        "additionalProperties": False,
    },
)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_VERSIONISH = re.compile(r"\d+\.\d+")


def target_url(target: str) -> str:
    return target if "://" in target else f"http://{target}"


# --------------------------------------------------------------------------- normalization


def _finding(
    url: str, rule: str, title: str, sev: Severity, desc: str, cwe: str | None = None
) -> Finding:
    return Finding(
        title=title,
        description=desc,
        severity=sev,
        asset=Asset(type=AssetType.URL, identifier=url),
        tool=TOOL_NAME,
        rule_id=rule,
        cwe=cwe,
        tags=("passive", "http"),
    )


def findings_from_record(record: dict[str, Any]) -> list[Finding]:
    """Pure: one httpx JSON record -> findings. All target-controlled strings sanitized."""
    if record.get("failed"):
        return []
    url = sanitize_text(str(record.get("url", "")), 2048)
    if not url:
        return []
    status = int(record.get("status_code") or 0)
    title = sanitize_text(str(record.get("title", "")), 200)
    headers = {
        str(k).lower().replace("-", "_"): str(v) for k, v in (record.get("header") or {}).items()
    }
    ctype = headers.get("content_type", str(record.get("content_type", "")))
    server = sanitize_text(headers.get("server", str(record.get("webserver", ""))), 200)
    scheme = str(record.get("scheme", url.split("://", 1)[0])).lower()
    tech = [sanitize_text(str(t), 64) for t in record.get("tech") or []]

    out = [
        _finding(
            url,
            "http.service",
            f"HTTP service: {title or url} ({status})",
            Severity.INFO,
            f"Status {status}; server={server or 'n/a'}; content-type={ctype or 'n/a'}; "
            f"tech={', '.join(tech) or 'n/a'}.",
        )
    ]
    if headers.get("access_control_allow_origin", "").strip() == "*":
        out.append(
            _finding(
                url,
                "http.cors.wildcard",
                "Permissive CORS policy (Access-Control-Allow-Origin: *)",
                Severity.LOW,
                "Any origin may read responses. Harmful if authenticated or sensitive data is "
                "served without credentials-based protection.",
                "CWE-942",
            )
        )
    if "text/html" in ctype.lower() and "content_security_policy" not in headers:
        out.append(
            _finding(
                url,
                "http.headers.csp_missing",
                "Missing Content-Security-Policy header",
                Severity.LOW,
                "No CSP reduces defense-in-depth against XSS and content injection.",
                "CWE-693",
            )
        )
    if scheme == "http":
        out.append(
            _finding(
                url,
                "http.cleartext",
                "Service offered over cleartext HTTP",
                Severity.LOW,
                "Traffic, including credentials or session tokens, is not encrypted in transit.",
                "CWE-319",
            )
        )
    elif scheme == "https" and "strict_transport_security" not in headers:
        out.append(
            _finding(
                url,
                "http.headers.hsts_missing",
                "Missing Strict-Transport-Security header",
                Severity.LOW,
                "Clients may be downgraded to HTTP on first visit.",
                "CWE-319",
            )
        )
    disclosed = {
        k: sanitize_text(v, 120)
        for k, v in headers.items()
        if k in ("x_powered_by", "x_aspnet_version", "x_aspnetmvc_version")
        or (k == "server" and _VERSIONISH.search(v))
    }
    if disclosed:
        out.append(
            _finding(
                url,
                "http.headers.version_disclosure",
                "Software version disclosed in headers",
                Severity.INFO,
                "Headers: " + "; ".join(f"{k}={v}" for k, v in sorted(disclosed.items())),
                "CWE-200",
            )
        )
    return out


def resolved_ips(record: dict[str, Any]) -> list[str]:
    ips = [str(x) for x in record.get("a") or []]
    if record.get("host_ip"):
        ips.append(str(record["host_ip"]))
    return ips


def assert_resolved_not_excluded(record: dict[str, Any], scope: Scope) -> None:
    """Post-execution check: refuse output if the host resolved into an excluded range."""
    for raw in resolved_ips(record):
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            continue
        for ex in scope.excludes:
            if ip_in(ip, ex):
                raise ToolExecutionError(f"target resolved to excluded address {ip} ({ex})")


# --------------------------------------------------------------------------- runners


class HttpxTool:
    spec = SPEC

    def __init__(
        self,
        mode: str = "docker",
        sandbox: DockerSandbox | None = None,
        image: str = "projectdiscovery/httpx:v1.13.1",
    ) -> None:
        self.mode = mode
        self.sandbox = sandbox
        self.image = image

    async def _probe_docker(self, url: str, follow: bool) -> bytes:
        if self.sandbox is None:
            raise ToolExecutionError("docker sandbox not configured")
        args = [
            "-u",
            url,
            "-json",
            "-silent",
            "-title",
            "-sc",
            "-server",
            "-td",
            "-irh",
            "-duc",
            "-nc",
            "-timeout",
            "10",
            "-retries",
            "0",
            "-rl",
            "5",
        ]
        if follow:
            args.append("-fr")
        res = await self.sandbox.run(self.image, args)
        if res.exit_code != 0:
            raise RuntimeError(f"httpx exited {res.exit_code}: {res.stderr[-500:]!r}")
        return res.stdout

    async def _probe_inprocess(self, url: str, follow: bool) -> bytes:
        import httpx

        async with httpx.AsyncClient(timeout=10.0, follow_redirects=follow) as client:
            r = await client.get(url, headers={"User-Agent": "praetor-http-probe/0.1"})
        m = _TITLE_RE.search(r.text[:65536])
        rec = {
            "url": url,
            "scheme": r.url.scheme,
            "status_code": r.status_code,
            "title": (m.group(1).strip() if m else ""),
            "header": {k.lower().replace("-", "_"): v for k, v in r.headers.items()},
            "content_type": r.headers.get("content-type", ""),
        }
        return (json.dumps(rec) + "\n").encode()

    async def run(self, target: str, params: dict[str, Any], scope: Scope) -> ToolResult:
        url = target_url(target)
        follow = bool(params.get("follow_redirects", False))
        raw = (
            await self._probe_docker(url, follow)
            if self.mode == "docker"
            else await self._probe_inprocess(url, follow)
        )
        findings: list[Finding] = []
        records = 0
        for line in raw.decode(errors="replace").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            rec = json.loads(line)
            rec.pop("body", None)
            assert_resolved_not_excluded(rec, scope)
            findings.extend(findings_from_record(rec))
            records += 1
        return ToolResult(findings=findings, evidence=raw, observations={"records": records})

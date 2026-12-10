"""The allow-listed tool catalog. If a tool is not here, it does not exist.

`CATALOG` holds the specs (what the planner and policy_gate see). `build_tools()` binds
each spec to its implementation for a worker. `as_mcp_tools()` publishes the catalog to
MCP-speaking planners as tool definitions; execution still goes through Temporal and
policy_gate, never through the MCP client directly.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from praetor.domain.models import ToolSpec
from praetor.tools import checkov_tool, httpx_tool, trivy_tool, trufflehog_tool
from praetor.tools.base import Tool
from praetor.tools.sandbox import DockerSandbox

if TYPE_CHECKING:
    import mcp.types

    from praetor.config.settings import Settings

CATALOG: dict[str, ToolSpec] = {
    httpx_tool.SPEC.name: httpx_tool.SPEC,
    trivy_tool.SPEC.name: trivy_tool.SPEC,
    checkov_tool.SPEC.name: checkov_tool.SPEC,
    trufflehog_tool.SPEC.name: trufflehog_tool.SPEC,
}


def build_tools(settings: Settings, *, max_tier_queue: str | None = None) -> dict[str, Tool]:
    """Instantiate the tools a worker may run. A worker only gets the tools whose
    task_queue it serves (passive workers never hold intrusive implementations)."""
    sandbox = DockerSandbox(network=settings.SANDBOX_NETWORK, runtime=settings.SANDBOX_RUNTIME)
    impls: dict[str, Tool] = {
        httpx_tool.TOOL_NAME: httpx_tool.HttpxTool(
            mode=settings.SANDBOX_MODE, sandbox=sandbox, image=settings.HTTPX_IMAGE
        ),
        trivy_tool.TOOL_NAME: trivy_tool.TrivyTool(
            sandbox=sandbox if settings.SANDBOX_MODE == "docker" else None,
            image=settings.TRIVY_IMAGE,
            egress_network=settings.SCANNER_EGRESS_NETWORK,
            cache_volume=settings.SCAN_CACHE_VOLUME,
        ),
        checkov_tool.TOOL_NAME: checkov_tool.CheckovTool(
            sandbox=sandbox if settings.SANDBOX_MODE == "docker" else None,
            repo_volumes=settings.REPO_VOLUMES,
            image=settings.CHECKOV_IMAGE,
        ),
        trufflehog_tool.TOOL_NAME: trufflehog_tool.TrufflehogTool(
            sandbox=sandbox if settings.SANDBOX_MODE == "docker" else None,
            repo_volumes=settings.REPO_VOLUMES,
            image=settings.TRUFFLEHOG_IMAGE,
        ),
    }
    assert set(impls) == set(CATALOG), "every catalog spec needs exactly one implementation"
    if max_tier_queue is None:
        return impls
    return {n: t for n, t in impls.items() if t.spec.task_queue == max_tier_queue}


def as_mcp_tools() -> list[mcp.types.Tool]:
    import mcp.types

    return [
        mcp.types.Tool(
            name=spec.name,
            description=f"[{spec.tier.name}] {spec.description}",
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "In-scope host, IP or URL"},
                    "params": spec.params_schema,
                    "rationale": {"type": "string"},
                },
                "required": ["target"],
                "additionalProperties": False,
            },
        )
        for spec in CATALOG.values()
    ]

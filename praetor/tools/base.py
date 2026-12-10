"""Tool contract. A tool is a typed, allow-listed capability with a ToolSpec; the model can
only *name* a tool and supply schema-checked params. There is no shell tool, ever."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from praetor.domain.models import Finding, Scope, ToolSpec


@dataclass(frozen=True, slots=True)
class ToolResult:
    findings: list[Finding]
    evidence: bytes = b""  # raw output; stored in the object store, referenced by key
    evidence_content_type: str = "application/x-ndjson"
    observations: dict[str, Any] = field(default_factory=dict)  # sanitized, small summary


class Tool(Protocol):
    spec: ToolSpec

    async def run(self, target: str, params: dict[str, Any], scope: Scope) -> ToolResult:
        """`scope` is passed so tools can re-check what they actually touched (e.g. the
        resolved IP) and refuse results from excluded addresses."""
        ...


class ToolExecutionError(RuntimeError):
    """Tool failed in a way that must not be retried (e.g. scope violation detected)."""

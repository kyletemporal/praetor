#!/usr/bin/env python
"""Import-rule lint: praetor/workflows/ (and, transitively, praetor/domain/ and
praetor/policy/, which workflows import) may import only praetor.domain, praetor.policy,
praetor.workflows, temporalio, pydantic, and an allow-list of side-effect-free stdlib.

Exit code 1 on violation. Run: uv run python scripts/check_imports.py
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PURE_DIRS = [ROOT / "praetor" / d for d in ("workflows", "domain", "policy")]

ALLOWED_PREFIXES = (
    "praetor.domain",
    "praetor.policy",
    "praetor.workflows",
    "temporalio",
    "pydantic",
)
ALLOWED_STDLIB = {
    "__future__",
    "asyncio",
    "dataclasses",
    "datetime",
    "enum",
    "typing",
    "collections",
    "collections.abc",
    "functools",
    "itertools",
    "hashlib",
    "string",
    "re",
    "ipaddress",
    "urllib.parse",
    "math",
    "decimal",
    "unicodedata",
}
# Explicitly forbidden, with the reason shown to the developer.
FORBIDDEN = {
    "praetor.llm": "model calls belong in activities",
    "praetor.tools": "tool execution belongs in activities",
    "praetor.persistence": "I/O belongs in activities",
    "praetor.activities": "reference activities by name, don't import them",
    "praetor.config": "settings read the environment; pass values as workflow input",
    "praetor.integrations": "I/O belongs in activities",
    "praetor.observability": "I/O belongs in activities",
    "praetor.control_plane": "workflows must not depend on the API",
    "praetor.workers": "workflows must not depend on workers",
}


def _check(module: str) -> str | None:
    for bad, why in FORBIDDEN.items():
        if module == bad or module.startswith(bad + "."):
            return why
    if module.startswith(ALLOWED_PREFIXES) or module in ALLOWED_STDLIB:
        return None
    return "not on the workflow import allow-list"


def violations(roots: list[Path] = PURE_DIRS) -> list[str]:
    out = []
    for path in sorted(p for r in roots for p in r.rglob("*.py")):
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            mods: list[str] = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                mods = [f"<relative:{node.module}>"] if node.level else [node.module or ""]
            lineno = getattr(node, "lineno", 0)
            for m in mods:
                if m.startswith("<relative"):
                    why: str | None = "relative imports are banned"
                else:
                    why = _check(m)
                if why:
                    out.append(f"{path.relative_to(ROOT)}:{lineno}: import {m!r} - {why}")
    return out


if __name__ == "__main__":
    v = violations()
    for line in v:
        print(line)
    print("workflow import rule: " + ("FAIL" if v else "ok"))
    sys.exit(1 if v else 0)

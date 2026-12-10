#!/usr/bin/env python
"""Launch a PASSIVE ScanWorkflow against the lab's Juice Shop target and print Findings.

    uv run python scripts/run_engagement.py [--engagement-id lab-001] [--no-wait]

The scope is hard-locked to the lab (praetor.control_plane.engagements.LAB_SCOPE).
"""

from __future__ import annotations

import argparse
import asyncio
from datetime import UTC, datetime

from praetor.config.settings import get_settings
from praetor.control_plane.engagements import PRESETS, lab_spec, start_engagement
from praetor.domain.engagement import ScanResult
from praetor.workers.passive import connect

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def render(res: ScanResult) -> str:
    lines = [f"Engagement {res.engagement_id}  (workflow {res.workflow_id})", ""]
    lines.append("Actions:")
    for a in res.actions:
        extra = f" - {a.reason}" if a.reason else ""
        lines.append(
            f"  [{a.outcome.value:>16}] {a.tool} -> {a.target} ({a.findings} findings){extra}"
        )
    lines += ["", f"Findings ({len(res.findings)}):"]
    for tf in sorted(res.findings, key=lambda t: SEV_ORDER[t.finding.severity.value]):
        f = tf.finding
        cwe = f" {f.cwe}" if f.cwe else ""
        lines.append(f"  {f.severity.value.upper():<8} {f.status.value:<18} {f.title}{cwe}")
        lines.append(
            f"           asset={f.asset.identifier}  rule={f.rule_id}  key={f.dedup_key[:12]}"
        )
        if f.evidence_ref:
            lines.append(f"           evidence=s3://{get_settings().S3_BUCKET}/{f.evidence_ref}")
        if tf.triage:
            lines.append(
                f"           triage[{tf.triage.get('model')}]: "
                f"{str(tf.triage.get('rationale', ''))[:140]}"
            )
    lines += [
        "",
        f"Budget: actions={res.budget.actions_taken} llm_tokens={res.budget.llm_tokens} "
        f"llm_cost=${res.budget.llm_cost_usd:.4f}",
    ]
    for n in res.notes:
        lines.append(f"Note: {n}")
    for v in res.council:
        lines.append(
            f"Council {v.deliberation_id}: "
            f"confidence={v.confidence:.2f} agreement={v.agreement:.2f}"
        )
    return "\n".join(lines)


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--engagement-id", default=f"lab-{datetime.now(UTC):%Y%m%d-%H%M%S}")
    ap.add_argument("--no-wait", action="store_true")
    ap.add_argument("--preset", default="web", choices=sorted(PRESETS))
    args = ap.parse_args()

    s = get_settings()
    client = await connect(s)
    handle = await start_engagement(client, s, lab_spec(s, args.engagement_id, preset=args.preset))
    print(
        f"started {handle.id}  (Temporal UI: http://localhost:8233/namespaces/"
        f"{s.TEMPORAL_NAMESPACE}/workflows/{handle.id})"
    )
    if args.no_wait:
        return
    print(render(await handle.result()))


if __name__ == "__main__":
    asyncio.run(main())

"""Re-validation of model triage output (invariant 9: model output is untrusted).

Rules
- Verdicts for unknown dedup_keys are dropped (the model cannot invent findings).
- The model may only set status to TRIAGED, NEEDS_CONFIRMATION or FALSE_POSITIVE.
- Severity may move at most MAX_SEVERITY_SHIFT levels from the tool's rating.
- The model can never dismiss a HIGH/CRITICAL finding on its own: a FALSE_POSITIVE on those
  becomes NEEDS_CONFIRMATION (human or council).
- First verdict per key wins.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from praetor.domain.engagement import TriagedFinding, TriageVerdict
from praetor.domain.models import Finding, FindingStatus, Severity

MAX_SEVERITY_SHIFT = 1
_ALLOWED_STATUS = {
    FindingStatus.TRIAGED,
    FindingStatus.NEEDS_CONFIRMATION,
    FindingStatus.FALSE_POSITIVE,
}
_SEV = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def _clamp_severity(orig: Severity, proposed: Severity) -> Severity:
    lo = max(0, orig.rank - MAX_SEVERITY_SHIFT)
    hi = min(len(_SEV) - 1, orig.rank + MAX_SEVERITY_SHIFT)
    return _SEV[min(max(proposed.rank, lo), hi)]


def apply_triage(
    findings: Sequence[Finding], verdicts: Sequence[TriageVerdict], model: str
) -> list[TriagedFinding]:
    by_key: dict[str, TriageVerdict] = {}
    for v in verdicts:
        by_key.setdefault(v.dedup_key, v)

    out: list[TriagedFinding] = []
    for f in findings:
        found = by_key.get(f.dedup_key)
        if found is None:
            out.append(TriagedFinding(finding=f, triage=None))
            continue
        v = found
        notes: list[str] = []
        sev = _clamp_severity(f.severity, v.severity)
        if sev != v.severity:
            notes.append(f"severity change clamped to {sev.value}")
        status = v.status if v.status in _ALLOWED_STATUS else FindingStatus.TRIAGED
        if status is not v.status:
            notes.append(f"status {v.status.value} not allowed for model; set to triaged")
        if status is FindingStatus.FALSE_POSITIVE and f.severity.rank >= Severity.HIGH.rank:
            status = FindingStatus.NEEDS_CONFIRMATION
            notes.append("model cannot dismiss HIGH/CRITICAL; needs confirmation")
        triage: dict[str, Any] = {
            "model": model,
            "original_severity": f.severity.value,
            "proposed_severity": v.severity.value,
            "proposed_status": v.status.value,
            "rationale": v.rationale[:2000],
            "confidence": v.confidence,
            "guardrails": notes,
        }
        out.append(
            TriagedFinding(
                finding=f.model_copy(update={"severity": sev, "status": status}), triage=triage
            )
        )
    return out

"""End-to-end against the running lab (docker compose -f lab/docker-compose.yml up -d).

uv run pytest -m integration
"""

from __future__ import annotations

import uuid

import pytest

from praetor.config.settings import Settings
from praetor.control_plane.engagements import lab_spec, start_engagement
from praetor.domain.engagement import ActionOutcomeKind
from praetor.persistence.db import FindingRepository
from praetor.workers.passive import connect

pytestmark = pytest.mark.integration


async def test_lab_engagement_end_to_end() -> None:
    s = Settings()
    client = await connect(s)
    eid = f"it-{uuid.uuid4().hex[:8]}"
    handle = await start_engagement(client, s, lab_spec(s, eid))
    res = await handle.result()

    assert res.actions[0].outcome is ActionOutcomeKind.EXECUTED
    rules = {tf.finding.rule_id for tf in res.findings}
    assert {"http.service", "http.cors.wildcard", "http.cleartext"} <= rules
    assert all(tf.finding.evidence_ref for tf in res.findings)

    rows = await FindingRepository.from_url(s.DATABASE_URL).list_findings(eid)
    assert {r.dedup_key for r in rows} == {tf.finding.dedup_key for tf in res.findings}

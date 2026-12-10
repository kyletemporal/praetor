"""Persistence + audit-mirror activities."""

from __future__ import annotations

from temporalio import activity

from praetor.domain.engagement import AuditBatch, PersistBatch, PersistInput
from praetor.observability.audit import AuditSink
from praetor.persistence.db import FindingRepository


class PersistenceActivities:
    def __init__(self, repo: FindingRepository | None, sink: AuditSink) -> None:
        self.repo = repo
        self.sink = sink

    @activity.defn(name="persist_finding")
    async def persist_finding(self, inp: PersistInput) -> str:
        if self.repo is None:
            activity.logger.warning("no database configured; finding not persisted")
            return inp.finding.dedup_key
        return await self.repo.upsert_finding(inp.engagement_id, inp.finding, inp.triage)

    @activity.defn(name="persist_findings")
    async def persist_findings(self, batch: PersistBatch) -> int:
        if self.repo is None:
            activity.logger.warning("no database configured; findings not persisted")
            return 0
        for tf in batch.items:
            await self.repo.upsert_finding(batch.engagement_id, tf.finding, tf.triage)
        return len(batch.items)

    @activity.defn(name="record_audit")
    async def record_audit(self, batch: AuditBatch) -> int:
        for ev in batch.events:
            self.sink.emit(ev)
            if self.repo is not None:
                await self.repo.record_audit(ev)  # idempotent on event_id
        return len(batch.events)

"""Postgres persistence (SQLAlchemy 2 async + asyncpg). Used only from Activities."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
    select,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from praetor.domain.models import AuditEvent, Finding

JSONType = JSON().with_variant(JSONB(), "postgresql")


class Base(DeclarativeBase):
    pass


class FindingRow(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("engagement_id", "dedup_key", name="uq_findings_engagement_dedup"),
        Index("ix_findings_engagement_severity", "engagement_id", "severity"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    engagement_id: Mapped[str] = mapped_column(String(128))
    dedup_key: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(512))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(32))
    asset_type: Mapped[str] = mapped_column(String(32))
    asset_identifier: Mapped[str] = mapped_column(String(2048))
    tool: Mapped[str] = mapped_column(String(128))
    rule_id: Mapped[str] = mapped_column(String(256))
    cve: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cwe: Mapped[str | None] = mapped_column(String(32), nullable=True)
    epss: Mapped[float | None] = mapped_column(Float, nullable=True)
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    evidence_ref: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    tags: Mapped[list[str]] = mapped_column(JSONType, default=list)
    triage: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AuditRow(Base):
    __tablename__ = "audit_events"

    event_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    engagement_id: Mapped[str] = mapped_column(String(128), index=True)
    workflow_id: Mapped[str] = mapped_column(String(256))
    type: Mapped[str] = mapped_column(String(64))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    actor: Mapped[str] = mapped_column(String(256))
    action_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    detail: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)


class FindingRepository:
    def __init__(self, engine: AsyncEngine) -> None:
        self.engine = engine
        self.sessions = async_sessionmaker(engine, expire_on_commit=False)

    @classmethod
    def from_url(cls, url: str) -> FindingRepository:
        return cls(create_async_engine(url, pool_pre_ping=True))

    async def upsert_finding(
        self, engagement_id: str, f: Finding, triage: dict[str, Any] | None
    ) -> str:
        values = {
            "engagement_id": engagement_id,
            "dedup_key": f.dedup_key,
            "title": f.title,
            "description": f.description,
            "severity": f.severity.value,
            "status": f.status.value,
            "asset_type": f.asset.type.value,
            "asset_identifier": f.asset.identifier,
            "tool": f.tool,
            "rule_id": f.rule_id,
            "cve": f.cve,
            "cwe": f.cwe,
            "epss": f.epss,
            "kev": f.kev,
            "evidence_ref": f.evidence_ref,
            "tags": list(f.tags),
            "triage": triage,
        }
        stmt = pg_insert(FindingRow).values(**values)
        stmt = stmt.on_conflict_do_update(
            constraint="uq_findings_engagement_dedup",
            set_={
                "severity": stmt.excluded.severity,
                "status": stmt.excluded.status,
                "description": stmt.excluded.description,
                "evidence_ref": stmt.excluded.evidence_ref,
                "triage": stmt.excluded.triage,
                "last_seen": func.now(),
            },
        )
        async with self.sessions.begin() as s:
            await s.execute(stmt)
        return f.dedup_key

    async def record_audit(self, ev: AuditEvent) -> None:
        stmt = (
            pg_insert(AuditRow)
            .values(
                event_id=ev.event_id,
                engagement_id=ev.engagement_id,
                workflow_id=ev.workflow_id,
                type=ev.type.value,
                at=ev.at,
                actor=ev.actor,
                action_id=ev.action_id,
                detail=ev.detail,
            )
            .on_conflict_do_nothing(index_elements=["event_id"])
        )  # idempotent on retry
        async with self.sessions.begin() as s:
            await s.execute(stmt)

    async def list_findings(self, engagement_id: str) -> list[FindingRow]:
        async with self.sessions() as s:
            res = await s.execute(
                select(FindingRow)
                .where(FindingRow.engagement_id == engagement_id)
                .order_by(FindingRow.severity, FindingRow.title)
            )
            return list(res.scalars())

    async def list_audit(self, workflow_id: str) -> list[AuditRow]:
        async with self.sessions() as s:
            res = await s.execute(
                select(AuditRow)
                .where(AuditRow.workflow_id == workflow_id)
                .order_by(AuditRow.at, AuditRow.event_id)
            )
            return list(res.scalars())

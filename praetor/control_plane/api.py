"""PRAETOR control plane + Agent Command Center.

    uv run uvicorn praetor.control_plane.api:app --port 8080     # http://localhost:8080

Read-mostly API over Temporal (live state, authoritative history) and Postgres (persisted
findings, audit mirror). Every write goes through a workflow: starting an engagement,
approving an action (Temporal Update + validator), or convening the council.

NOTE (M0): no authentication. The approver identity is taken from the request body, which
is only acceptable in the local lab. M2 adds SSO and derives the approver from the session.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from temporalio.client import Client, WorkflowExecutionStatus, WorkflowUpdateFailedError
from temporalio.service import RPCError

from praetor.config.settings import Settings, get_settings
from praetor.control_plane.engagements import PRESETS, lab_spec, start_engagement
from praetor.domain.council import CouncilRequest, CouncilVerdict
from praetor.domain.engagement import (
    ApprovalRequest,
    EngagementSnapshot,
    EngagementSpec,
    ScanResult,
)
from praetor.persistence.db import FindingRepository
from praetor.tools.catalog import CATALOG
from praetor.workers.passive import connect
from praetor.workflows.council import CouncilDeliberationWorkflow
from praetor.workflows.scan import ScanWorkflow

STATIC = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    s = get_settings()
    app.state.client = await connect(s)
    app.state.repo = FindingRepository.from_url(s.DATABASE_URL)
    yield
    await app.state.repo.engine.dispose()


app = FastAPI(title="PRAETOR control plane", version="0.2.0", lifespan=lifespan)


def _client(request: Request) -> Client:
    c: Client = request.app.state.client
    return c


def _repo(request: Request) -> FindingRepository:
    r: FindingRepository = request.app.state.repo
    return r


def _ts(d: datetime | None) -> str | None:
    return d.isoformat() if d else None


# --------------------------------------------------------------------------- UI + meta


@app.get("/", include_in_schema=False)
async def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/config")
async def config() -> dict[str, Any]:
    s: Settings = get_settings()
    policy = s.council_policy()
    return {
        "namespace": s.TEMPORAL_NAMESPACE,
        "temporal_ui": s.TEMPORAL_UI_URL,
        "default_model": s.DEFAULT_MODEL,
        "routes": s.MODEL_ROUTES,
        "council": {
            "members": list(policy.members),
            "chairman": policy.chairman,
            "triggers": s.COUNCIL_TRIGGER,
            "max_cost_usd": policy.max_cost_usd,
        },
        "presets": {k: v[0] for k, v in PRESETS.items()},
        "catalog": [
            {
                "name": t.name,
                "tier": t.tier.name,
                "description": t.description,
                "task_queue": t.task_queue,
                "idempotent": t.idempotent,
                "params_schema": t.params_schema,
            }
            for t in CATALOG.values()
        ],
    }


# --------------------------------------------------------------------------- engagements


class LabLaunch(BaseModel):
    preset: str = Field(default="full")


@app.get("/api/engagements")
async def list_engagements(request: Request) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    async for wf in _client(request).list_workflows('WorkflowType = "ScanWorkflow"', limit=30):
        out.append(
            {
                "workflow_id": wf.id,
                "status": wf.status.name if wf.status else None,
                "started": _ts(wf.start_time),
                "closed": _ts(wf.close_time),
            }
        )
    return out


@app.post("/api/engagements/lab", status_code=201)
async def launch_lab(body: LabLaunch, request: Request) -> dict[str, str]:
    if body.preset not in PRESETS:
        raise HTTPException(400, f"unknown preset {body.preset!r}")
    s = get_settings()
    eid = f"lab-{body.preset}-{datetime.now(UTC):%m%d-%H%M%S}"
    handle = await start_engagement(_client(request), s, lab_spec(s, eid, preset=body.preset))
    return {"workflow_id": handle.id}


@app.post("/api/engagements", status_code=201)
async def create_engagement(spec: EngagementSpec, request: Request) -> dict[str, str]:
    handle = await start_engagement(_client(request), get_settings(), spec)
    return {"workflow_id": handle.id}


@app.get("/api/engagements/{workflow_id}")
async def get_engagement(workflow_id: str, request: Request) -> dict[str, Any]:
    h = _client(request).get_workflow_handle_for(ScanWorkflow.run, workflow_id)
    try:
        desc = await h.describe()
    except RPCError as e:
        raise HTTPException(404, str(e)) from e
    status = desc.status.name if desc.status else "UNKNOWN"
    out: dict[str, Any] = {
        "workflow_id": workflow_id,
        "run_id": desc.run_id,
        "status": status,
        "started": _ts(desc.start_time),
        "closed": _ts(desc.close_time),
    }
    if desc.status == WorkflowExecutionStatus.RUNNING:
        snap: EngagementSnapshot = await h.query(ScanWorkflow.snapshot)
        out["snapshot"] = snap.model_dump(mode="json")
    elif desc.status == WorkflowExecutionStatus.COMPLETED:
        res: ScanResult = await h.result()
        out["result"] = res.model_dump(mode="json")
    return out


@app.post("/api/engagements/{workflow_id}/approvals")
async def approve(workflow_id: str, req: ApprovalRequest, request: Request) -> dict[str, str]:
    h = _client(request).get_workflow_handle_for(ScanWorkflow.run, workflow_id)
    try:
        msg = await h.execute_update(ScanWorkflow.approve, req)
    except WorkflowUpdateFailedError as e:
        raise HTTPException(409, str(e.cause or e)) from e
    return {"result": msg}


@app.get("/api/engagements/{workflow_id}/audit")
async def audit(workflow_id: str, request: Request) -> list[dict[str, Any]]:
    rows = await _repo(request).list_audit(workflow_id)
    return [
        {
            "at": _ts(r.at),
            "type": r.type,
            "actor": r.actor,
            "action_id": r.action_id,
            "detail": r.detail,
        }
        for r in rows
    ]


# --------------------------------------------------------------------------- council


class CouncilAsk(BaseModel):
    question: str = Field(min_length=5, max_length=8000)
    context: str = Field(default="", max_length=32_000)


@app.post("/api/council", status_code=201)
async def convene(body: CouncilAsk, request: Request) -> dict[str, str]:
    s = get_settings()
    policy = s.council_policy()
    did = f"council-adhoc-{datetime.now(UTC):%m%d-%H%M%S-%f}"
    req = CouncilRequest(
        deliberation_id=did,
        question=body.question,
        context=body.context,
        members=policy.members,
        chairman=policy.chairman,
        max_cost_usd=policy.max_cost_usd,
    )
    await _client(request).start_workflow(
        CouncilDeliberationWorkflow.run, req, id=did, task_queue=s.PASSIVE_TASK_QUEUE
    )
    return {"workflow_id": did}


@app.get("/api/council")
async def list_councils(request: Request) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    query = 'WorkflowType = "CouncilDeliberationWorkflow"'
    async for wf in _client(request).list_workflows(query, limit=30):
        out.append(
            {
                "workflow_id": wf.id,
                "status": wf.status.name if wf.status else None,
                "started": _ts(wf.start_time),
            }
        )
    return out


@app.get("/api/council/{workflow_id:path}")
async def get_council(workflow_id: str, request: Request) -> dict[str, Any]:
    h = _client(request).get_workflow_handle_for(CouncilDeliberationWorkflow.run, workflow_id)
    try:
        desc = await h.describe()
    except RPCError as e:
        raise HTTPException(404, str(e)) from e
    out: dict[str, Any] = {
        "workflow_id": workflow_id,
        "status": desc.status.name if desc.status else "UNKNOWN",
    }
    if desc.status == WorkflowExecutionStatus.RUNNING:
        out["stage"] = await h.query(CouncilDeliberationWorkflow.stage)
    elif desc.status == WorkflowExecutionStatus.COMPLETED:
        v: CouncilVerdict = await h.result()
        out["verdict"] = v.model_dump(mode="json")
    return out

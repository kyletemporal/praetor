"""Minimal control-plane API (FastAPI). Run: uv run uvicorn praetor.control_plane.api:app

M0 surface: start an engagement from a full EngagementSpec, read status/result, and
submit human approvals (Temporal Update; the workflow's validator decides).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from temporalio.client import Client, WorkflowUpdateFailedError
from temporalio.service import RPCError

from praetor.config.settings import get_settings
from praetor.control_plane.engagements import start_engagement
from praetor.domain.engagement import ApprovalRequest, EngagementSpec, ScanResult
from praetor.workers.passive import connect
from praetor.workflows.scan import ScanWorkflow


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.client = await connect(get_settings())
    yield


app = FastAPI(title="PRAETOR control plane", version="0.1.0", lifespan=lifespan)


def _client(request: Request) -> Client:
    c: Client = request.app.state.client
    return c


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/engagements", status_code=201)
async def create_engagement(spec: EngagementSpec, request: Request) -> dict[str, str]:
    handle = await start_engagement(_client(request), get_settings(), spec)
    return {"workflow_id": handle.id}


@app.get("/engagements/{workflow_id}")
async def get_engagement(workflow_id: str, request: Request) -> dict[str, Any]:
    h = _client(request).get_workflow_handle_for(ScanWorkflow.run, workflow_id)
    try:
        desc = await h.describe()
    except RPCError as e:
        raise HTTPException(404, str(e)) from e
    out: dict[str, Any] = {
        "workflow_id": workflow_id,
        "status": desc.status.name if desc.status else None,
    }
    if desc.status and desc.status.name == "RUNNING":
        out["phase"] = await h.query(ScanWorkflow.phase)
        out["pending_approvals"] = [
            a.model_dump() for a in await h.query(ScanWorkflow.pending_approvals)
        ]
    elif desc.status and desc.status.name == "COMPLETED":
        res: ScanResult = await h.result()
        out["result"] = res.model_dump(mode="json")
    return out


@app.post("/engagements/{workflow_id}/approvals")
async def approve(workflow_id: str, req: ApprovalRequest, request: Request) -> dict[str, str]:
    # The approver identity must come from authenticated SSO in production (M2).
    h = _client(request).get_workflow_handle_for(ScanWorkflow.run, workflow_id)
    try:
        msg = await h.execute_update(ScanWorkflow.approve, req)
    except WorkflowUpdateFailedError as e:
        raise HTTPException(409, str(e.cause or e)) from e
    return {"result": msg}

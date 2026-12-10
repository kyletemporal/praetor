"""Worker for the praetor-passive task queue: workflows + PASSIVE tools + LLM + persistence.

Run:  uv run python -m praetor.workers.passive
"""

from __future__ import annotations

import asyncio
import logging

from temporalio.client import Client
from temporalio.contrib.pydantic import pydantic_data_converter
from temporalio.worker import Worker

from praetor.activities.llm import LLMActivities
from praetor.activities.persistence import PersistenceActivities
from praetor.activities.tools import ToolActivities
from praetor.config.settings import Settings, get_settings
from praetor.llm.provider import LiteLLMProvider, LLMProvider
from praetor.observability.audit import AuditSink
from praetor.observability.logging import setup_logging
from praetor.persistence.db import FindingRepository
from praetor.persistence.object_store import ObjectStore
from praetor.tools.base import Tool
from praetor.tools.catalog import CATALOG, build_tools
from praetor.workflows.council import CouncilDeliberationWorkflow
from praetor.workflows.scan import ScanWorkflow

log = logging.getLogger("praetor.worker")

WORKFLOWS = [ScanWorkflow, CouncilDeliberationWorkflow]


async def connect(settings: Settings, namespace: str | None = None) -> Client:
    return await Client.connect(
        settings.TEMPORAL_ADDRESS,
        namespace=namespace or settings.TEMPORAL_NAMESPACE,
        data_converter=pydantic_data_converter,
    )


def build_worker(
    client: Client,
    settings: Settings,
    *,
    provider: LLMProvider | None = None,
    tools: dict[str, Tool] | None = None,
    repo: FindingRepository | None = None,
    store: ObjectStore | None = None,
    task_queue: str | None = None,
) -> Worker:
    queue = task_queue or settings.PASSIVE_TASK_QUEUE
    passive_tools = tools if tools is not None else build_tools(settings, max_tier_queue=queue)
    tool_acts = ToolActivities(passive_tools, CATALOG, store)
    llm_acts = LLMActivities(provider or LiteLLMProvider.from_settings())
    persist_acts = PersistenceActivities(repo, AuditSink(settings.AUDIT_LOG_PATH))
    return Worker(
        client,
        task_queue=queue,
        workflows=WORKFLOWS,
        activities=[
            tool_acts.load_catalog,
            tool_acts.run_tool,
            llm_acts.invoke_llm,
            llm_acts.council_opinion,
            llm_acts.council_review,
            llm_acts.council_chair,
            persist_acts.persist_finding,
            persist_acts.persist_findings,
            persist_acts.record_audit,
        ],
    )


async def main() -> None:
    setup_logging()
    s = get_settings()
    client = await connect(s)
    worker = build_worker(
        client,
        s,
        repo=FindingRepository.from_url(s.DATABASE_URL),
        store=ObjectStore.from_settings(s),
    )
    log.info(
        "worker polling %s on %s/%s", s.PASSIVE_TASK_QUEUE, s.TEMPORAL_ADDRESS, s.TEMPORAL_NAMESPACE
    )
    await worker.run()


def cli() -> None:
    asyncio.run(main())


if __name__ == "__main__":
    cli()

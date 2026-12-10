"""CouncilDeliberationWorkflow: durable 3-stage multi-model deliberation.

Deterministic orchestration only. Every model call is an Activity, fanned out with
asyncio.gather over activity handles. Labels for anonymization are derived from a hash of
the deliberation id (no randomness), so replay is exact.

Import rule: this module may import only praetor.domain / praetor.policy (+ temporalio, stdlib).
"""

from __future__ import annotations

import asyncio
from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ActivityError

with workflow.unsafe.imports_passed_through():
    from praetor.domain.council import (
        CouncilPolicy,
        CouncilRequest,
        CouncilVerdict,
        Opinion,
        PeerReview,
        Synthesis,
        aggregate_rankings,
        anonymized_for,
        assemble_verdict,
        assign_labels,
    )
    from praetor.domain.engagement import ChairInput, OpinionInput, ReviewInput
    from praetor.domain.models import LLMUsage

LLM_TIMEOUT = timedelta(minutes=5)
LLM_RETRY = RetryPolicy(
    initial_interval=timedelta(seconds=2),
    backoff_coefficient=2.0,
    maximum_attempts=3,  # model calls are read-only and safe to retry
)


@workflow.defn
class CouncilDeliberationWorkflow:
    def __init__(self) -> None:
        self._stage = "pending"

    @workflow.query
    def stage(self) -> str:
        return self._stage

    async def _opinion(self, model: str, req: CouncilRequest) -> Opinion:
        try:
            op: Opinion = await workflow.execute_activity(
                "council_opinion",
                OpinionInput(model=model, question=req.question, context=req.context),
                result_type=Opinion,
                start_to_close_timeout=LLM_TIMEOUT,
                retry_policy=LLM_RETRY,
            )
            return op
        except ActivityError as e:
            return Opinion(
                model=model,
                content="",
                usage=LLMUsage(model=model),
                ok=False,
                error=str(e.cause or e),
            )

    async def _review(
        self, reviewer: str, req: CouncilRequest, opinions: list[Opinion], labels: dict[str, str]
    ) -> PeerReview:
        try:
            rv: PeerReview = await workflow.execute_activity(
                "council_review",
                ReviewInput(
                    reviewer=reviewer,
                    question=req.question,
                    responses=tuple(anonymized_for(reviewer, opinions, labels)),
                ),
                result_type=PeerReview,
                start_to_close_timeout=LLM_TIMEOUT,
                retry_policy=LLM_RETRY,
            )
            return rv
        except ActivityError as e:
            return PeerReview(
                reviewer=reviewer,
                ranking=(),
                critique=f"failed: {e.cause or e}",
                usage=LLMUsage(model=reviewer),
                ok=False,
            )

    @workflow.run
    async def run(self, req: CouncilRequest) -> CouncilVerdict:
        notes: list[str] = []

        # Stage 1: first opinions (parallel)
        self._stage = "first_opinions"
        opinions = list(await asyncio.gather(*(self._opinion(m, req) for m in req.members)))
        labels = assign_labels(opinions, req.deliberation_id)
        spent = sum(o.usage.cost_usd for o in opinions)

        # Stage 2: anonymized peer review (parallel)
        reviews: list[PeerReview] = []
        if spent >= req.max_cost_usd:
            notes.append("budget reached after stage 1; peer review skipped")
        elif len(labels) < 2:
            notes.append("fewer than two answers; peer review skipped")
        else:
            self._stage = "peer_review"
            reviewers = [o.model for o in opinions if o.ok]
            reviews = list(
                await asyncio.gather(*(self._review(r, req, opinions, labels) for r in reviewers))
            )
            spent += sum(r.usage.cost_usd for r in reviews)

        # Stage 3: chairman synthesis
        synthesis: Synthesis | None = None
        labeled = anonymized_for("", opinions, labels)
        if not labeled:
            notes.append("no member produced an answer")
        elif spent >= req.max_cost_usd:
            notes.append("budget reached before chairman; synthesis skipped")
        else:
            self._stage = "chairman"
            try:
                synthesis = await workflow.execute_activity(
                    "council_chair",
                    ChairInput(
                        chairman=req.chairman,
                        question=req.question,
                        context=req.context,
                        responses=tuple(labeled),
                        ranking=aggregate_rankings(reviews, labels),
                    ),
                    result_type=Synthesis,
                    start_to_close_timeout=LLM_TIMEOUT,
                    retry_policy=LLM_RETRY,
                )
            except ActivityError as e:
                notes.append(f"chairman failed: {e.cause or e}")

        self._stage = "done"
        return assemble_verdict(req, opinions, labels, reviews, synthesis, notes)


async def deliberate(
    question: str, context: str, policy: CouncilPolicy, *, key: str
) -> CouncilVerdict:
    """Call from inside a workflow (the agent loop) when the council policy triggers.
    Runs the deliberation as a child workflow so it has its own durable, auditable history."""
    parent = workflow.info().workflow_id
    req = CouncilRequest(
        deliberation_id=f"{parent}/council/{key}",
        question=question,
        context=context,
        members=policy.members,
        chairman=policy.chairman,
        max_cost_usd=policy.max_cost_usd,
    )
    return await workflow.execute_child_workflow(
        CouncilDeliberationWorkflow.run,
        req,
        id=req.deliberation_id,
    )

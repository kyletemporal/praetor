"""ScanWorkflow (M0): for each planned action -> policy_gate -> run tool -> triage -> persist.

Deterministic orchestration only: no I/O, no model calls, no wall clock, no randomness.
Time comes from workflow.now(); IDs are derived from workflow id/run id + a counter.

Import rule: this module may import only praetor.domain / praetor.policy (+ temporalio, stdlib).
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ActivityError, ApplicationError

with workflow.unsafe.imports_passed_through():
    from praetor.domain.council import CouncilVerdict, should_convene
    from praetor.domain.engagement import (
        ActionOutcome,
        ActionOutcomeKind,
        ApprovalRequest,
        AuditBatch,
        EngagementSnapshot,
        EngagementSpec,
        PersistBatch,
        PersistInput,
        RunToolInput,
        RunToolOutput,
        ScanResult,
        TriagedFinding,
        TriageInput,
        TriageOutput,
    )
    from praetor.domain.models import (
        Approval,
        AuditEvent,
        AuditEventType,
        Budget,
        Finding,
        ProposedAction,
        RiskTier,
        ToolSpec,
    )
    from praetor.domain.triage import apply_triage
    from praetor.policy.gate import Decision, GateResult, PolicyContext, policy_gate
    from praetor.workflows.council import deliberate

SHORT = timedelta(seconds=30)
TOOL_TIMEOUT = timedelta(minutes=10)
LLM_TIMEOUT = timedelta(minutes=5)
NON_RETRYABLE = ["PolicyViolation", "ToolExecutionError"]


def retry_policy_for(spec: ToolSpec) -> RetryPolicy:
    """Invariant 5: intrusive or non-idempotent tools get exactly one attempt."""
    if spec.tier >= RiskTier.INTRUSIVE or not spec.idempotent:
        return RetryPolicy(maximum_attempts=1)
    return RetryPolicy(
        initial_interval=timedelta(seconds=2),
        maximum_attempts=3,
        non_retryable_error_types=NON_RETRYABLE,
    )


@workflow.defn
class ScanWorkflow:
    @workflow.init
    def __init__(self, spec: EngagementSpec) -> None:
        self._spec = spec
        self._budget = Budget()
        self._pending: dict[str, ProposedAction] = {}
        self._approvals: dict[str, Approval] = {}
        self._audit: list[AuditEvent] = []
        self._seq = 0
        self._phase = "starting"
        self._outcomes: list[ActionOutcome] = []
        self._n_findings = 0
        self._council_convened = 0

    # ------------------------------------------------------------------ handlers

    @workflow.query
    def phase(self) -> str:
        return self._phase

    @workflow.query
    def pending_approvals(self) -> list[ProposedAction]:
        return list(self._pending.values())

    @workflow.query
    def snapshot(self) -> EngagementSnapshot:
        return EngagementSnapshot(
            engagement_id=self._spec.roe.engagement_id,
            label=self._spec.label,
            phase=self._phase,
            actions=tuple(self._outcomes),
            findings=self._n_findings,
            pending_approvals=tuple(self._pending.values()),
            council_convened=self._council_convened,
            budget=self._budget,
            plan=self._spec.plan,
        )

    @workflow.update
    async def approve(self, req: ApprovalRequest) -> str:
        approval = Approval(
            action_id=req.action_id,
            approver=req.approver,
            approved_at=workflow.now(),
            comment=req.comment,
        )
        self._approvals[req.action_id] = approval
        self._emit(
            AuditEventType.APPROVAL_GRANTED,
            actor=req.approver,
            action_id=req.action_id,
            detail={"comment": req.comment},
        )
        return f"approved {req.action_id}"

    @approve.validator
    def _validate_approve(self, req: ApprovalRequest) -> None:
        # Rejected updates never enter history; only real approvers on real pending actions.
        if req.action_id not in self._pending:
            raise ValueError(f"no pending approval for action {req.action_id!r}")
        if req.action_id in self._approvals:
            raise ValueError(f"action {req.action_id!r} already approved")
        if req.approver not in self._spec.roe.approvers:
            raise ValueError(f"{req.approver!r} is not an approver on this RoE")
        if not self._spec.roe.window.contains(workflow.now()):
            raise ValueError("RoE window is closed")

    # ------------------------------------------------------------------ helpers

    def _emit(
        self,
        type_: AuditEventType,
        *,
        actor: str = "workflow",
        action_id: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> None:
        info = workflow.info()
        self._seq += 1
        self._audit.append(
            AuditEvent(
                event_id=f"{info.workflow_id}/{info.run_id}/{self._seq:06d}",
                engagement_id=self._spec.roe.engagement_id,
                workflow_id=info.workflow_id,
                type=type_,
                at=workflow.now(),
                actor=actor,
                action_id=action_id,
                detail=detail or {},
            )
        )

    async def _flush_audit(self) -> None:
        if not self._audit:
            return
        batch, self._audit = AuditBatch(events=tuple(self._audit)), []
        await workflow.execute_activity(
            "record_audit",
            batch,
            start_to_close_timeout=SHORT,
            task_queue=self._spec.passive_task_queue,
            retry_policy=RetryPolicy(maximum_attempts=5),
        )

    def _gate(
        self, action: ProposedAction, catalog: dict[str, ToolSpec], approval: Approval | None
    ) -> GateResult:
        ctx = PolicyContext(
            scope=self._spec.scope,
            roe=self._spec.roe,
            catalog=catalog,
            now=workflow.now(),
            budget=self._budget,
            approval=approval,
        )
        return policy_gate(action, ctx)

    # ------------------------------------------------------------------ main

    async def _execute(
        self, action: ProposedAction, catalog: dict[str, ToolSpec]
    ) -> tuple[ActionOutcome, list[Finding]]:
        def outcome(kind: ActionOutcomeKind, reason: str = "", n: int = 0) -> ActionOutcome:
            return ActionOutcome(
                action_id=action.action_id,
                tool=action.tool,
                target=action.target,
                outcome=kind,
                reason=reason,
                findings=n,
            )

        self._emit(
            AuditEventType.ACTION_PROPOSED,
            action_id=action.action_id,
            detail={"tool": action.tool, "target": action.target, "rationale": action.rationale},
        )
        gate = self._gate(action, catalog, approval=None)
        self._emit(
            AuditEventType.POLICY_DECISION,
            action_id=action.action_id,
            detail={
                "decision": gate.decision.value,
                "rule": gate.rule.value,
                "reason": gate.reason,
            },
        )
        if gate.decision is Decision.DENY:
            return outcome(ActionOutcomeKind.DENIED, gate.reason), []

        approval: Approval | None = None
        if gate.decision is Decision.NEEDS_APPROVAL:
            self._pending[action.action_id] = action
            self._emit(
                AuditEventType.APPROVAL_REQUESTED,
                action_id=action.action_id,
                detail={"reason": gate.reason},
            )
            self._phase = f"awaiting_approval:{action.action_id}"
            await self._flush_audit()
            try:
                await workflow.wait_condition(
                    lambda: action.action_id in self._approvals,
                    timeout=timedelta(seconds=self._spec.approval_timeout_s),
                )
            except TimeoutError:
                self._pending.pop(action.action_id, None)
                self._emit(AuditEventType.APPROVAL_EXPIRED, action_id=action.action_id)
                return outcome(ActionOutcomeKind.APPROVAL_EXPIRED, "no approval in time"), []
            self._pending.pop(action.action_id, None)
            approval = self._approvals[action.action_id]
            gate = self._gate(action, catalog, approval=approval)  # re-validate
            if gate.decision is not Decision.ALLOW:
                return outcome(ActionOutcomeKind.DENIED, gate.reason), []

        spec = catalog[action.tool]
        if spec.task_queue != self._spec.passive_task_queue:
            # Invariant 6: intrusive tools run in an isolated namespace/network. That path
            # (Nexus -> praetor-intrusive namespace) lands in M1; until then, never dispatch.
            reason = f"no dispatch path to {spec.task_queue!r} in M0"
            self._emit(
                AuditEventType.POLICY_DECISION,
                action_id=action.action_id,
                detail={"decision": "deny", "rule": "isolation", "reason": reason},
            )
            return outcome(ActionOutcomeKind.DENIED, reason), []

        self._budget.actions_taken += 1
        self._phase = f"running:{action.action_id}"
        try:
            res = await workflow.execute_activity(
                "run_tool",
                RunToolInput(
                    engagement_id=self._spec.roe.engagement_id,
                    action=action,
                    scope=self._spec.scope,
                    roe=self._spec.roe,
                    now=workflow.now(),
                    budget=self._budget,
                    approval=approval,
                ),
                result_type=RunToolOutput,
                task_queue=spec.task_queue,
                start_to_close_timeout=TOOL_TIMEOUT,
                retry_policy=retry_policy_for(spec),
            )
        except ActivityError as e:
            cause = e.cause
            msg = cause.message if isinstance(cause, ApplicationError) else str(cause or e)
            self._emit(
                AuditEventType.TOOL_EXECUTED,
                action_id=action.action_id,
                detail={"ok": False, "error": msg},
            )
            return outcome(ActionOutcomeKind.FAILED, msg), []
        self._emit(
            AuditEventType.TOOL_EXECUTED,
            action_id=action.action_id,
            detail={"ok": True, "findings": len(res.findings), "evidence_ref": res.evidence_ref},
        )
        return outcome(ActionOutcomeKind.EXECUTED, n=len(res.findings)), list(res.findings)

    async def _triage(self, findings: list[Finding], notes: list[str]) -> list[TriagedFinding]:
        untriaged = [TriagedFinding(finding=f) for f in findings]
        if not self._spec.triage or not findings:
            return untriaged
        if self._budget.llm_cost_usd >= self._spec.roe.max_llm_cost_usd:
            notes.append("LLM budget exhausted; triage skipped")
            return untriaged
        self._phase = "triage"
        # Bound tokens: triage only the most severe N findings; the rest stay untriaged.
        to_triage = sorted(findings, key=lambda f: -f.severity.rank)[
            : self._spec.triage_max_findings
        ]
        if not to_triage:
            return untriaged
        if len(to_triage) < len(findings):
            notes.append(f"triaged the {len(to_triage)} most severe of {len(findings)} findings")
        try:
            out = await workflow.execute_activity(
                "invoke_llm",
                TriageInput(engagement_id=self._spec.roe.engagement_id, findings=tuple(to_triage)),
                result_type=TriageOutput,
                task_queue=self._spec.passive_task_queue,
                start_to_close_timeout=LLM_TIMEOUT,
                retry_policy=RetryPolicy(initial_interval=timedelta(seconds=2), maximum_attempts=3),
            )
        except ActivityError as e:
            # Keep the note short: the full error lives in the event history.
            reason = str(e.cause or e).strip().splitlines()[0][:160]
            notes.append(f"triage unavailable (findings kept at tool severity): {reason}")
            return untriaged
        self._budget.charge(out.usage)
        self._emit(
            AuditEventType.LLM_INVOKED,
            actor=f"llm:{out.usage.model}",
            detail={
                "task": "triage",
                "tokens": out.usage.total_tokens,
                "cost_usd": out.usage.cost_usd,
                "verdicts": len(out.verdicts),
            },
        )
        return apply_triage(findings, out.verdicts, out.usage.model)

    @workflow.run
    async def run(self, spec: EngagementSpec) -> ScanResult:
        notes: list[str] = []
        self._emit(
            AuditEventType.ENGAGEMENT_STARTED,
            actor=spec.roe.authorizer,
            detail={"max_tier": spec.roe.max_tier.name, "actions": len(spec.plan)},
        )

        specs = await workflow.execute_activity(
            "load_catalog",
            start_to_close_timeout=SHORT,
            result_type=list[ToolSpec],
            task_queue=spec.passive_task_queue,
        )
        catalog = {s.name: s for s in specs}

        outcomes = self._outcomes
        findings: dict[str, Finding] = {}
        for action in spec.plan:
            o, fs = await self._execute(action, catalog)
            outcomes.append(o)
            for f in fs:
                findings.setdefault(f.dedup_key, f)
            self._n_findings = len(findings)
            await self._flush_audit()

        triaged = await self._triage(list(findings.values()), notes)

        verdicts: list[CouncilVerdict] = []
        if workflow.patched("council-on-tool-severity-v1"):
            # Convene on what the TOOL reported (triage may not downgrade its way out of
            # review), most severe first, capped per engagement.
            candidates = sorted(
                (
                    i
                    for i, tf in enumerate(triaged)
                    if should_convene(spec.council, finding=findings[tf.finding.dedup_key])
                    or should_convene(spec.council, finding=tf.finding)
                ),
                key=lambda i: -findings[triaged[i].finding.dedup_key].severity.rank,
            )[: spec.council_max_deliberations]
        else:
            candidates = [
                i
                for i, tf in enumerate(triaged)
                if should_convene(spec.council, finding=tf.finding)
            ]
        for i in candidates:
            tf = triaged[i]
            if self._budget.llm_cost_usd >= spec.roe.max_llm_cost_usd:
                notes.append("LLM budget exhausted; council skipped")
                break
            assert spec.council is not None
            self._phase = f"council:{tf.finding.dedup_key}"
            self._council_convened += 1
            self._emit(AuditEventType.COUNCIL_CONVENED, detail={"finding": tf.finding.dedup_key})
            reported = findings[tf.finding.dedup_key].severity.value
            v = await deliberate(
                question=(
                    f"Is this finding a true positive, and is '{reported}' (tool-reported) the "
                    "right severity? Recommend next steps within a PASSIVE scope."
                ),
                context=tf.finding.model_dump_json(),
                policy=spec.council,
                key=str(i),
            )
            self._budget.llm_cost_usd += v.total_cost_usd
            verdicts.append(v)
            triaged[i] = TriagedFinding(
                finding=tf.finding,
                triage={
                    **(tf.triage or {}),
                    "council": {
                        "deliberation_id": v.deliberation_id,
                        "confidence": v.confidence,
                        "answer": v.answer[:2000],
                        "dissent": v.dissent,
                    },
                },
            )

        self._phase = "persisting"
        batched = workflow.patched("persist-batch-v1")
        if batched:
            for start in range(0, len(triaged), 50):
                chunk = tuple(triaged[start : start + 50])
                await workflow.execute_activity(
                    "persist_findings",
                    PersistBatch(engagement_id=spec.roe.engagement_id, items=chunk),
                    start_to_close_timeout=SHORT,
                    task_queue=spec.passive_task_queue,
                    retry_policy=RetryPolicy(maximum_attempts=5),  # upsert: idempotent
                )
                for tf in chunk:
                    self._emit(
                        AuditEventType.FINDING_PERSISTED,
                        detail={"dedup_key": tf.finding.dedup_key},
                    )
        for tf in () if batched else triaged:  # pre-v1 histories: one activity per finding
            await workflow.execute_activity(
                "persist_finding",
                PersistInput(
                    engagement_id=spec.roe.engagement_id, finding=tf.finding, triage=tf.triage
                ),
                start_to_close_timeout=SHORT,
                task_queue=spec.passive_task_queue,
                retry_policy=RetryPolicy(maximum_attempts=5),  # upsert: idempotent
            )
            self._emit(AuditEventType.FINDING_PERSISTED, detail={"dedup_key": tf.finding.dedup_key})

        self._emit(
            AuditEventType.ENGAGEMENT_COMPLETED,
            detail={"findings": len(triaged), "llm_cost_usd": self._budget.llm_cost_usd},
        )
        await self._flush_audit()
        self._phase = "done"
        info = workflow.info()
        return ScanResult(
            engagement_id=spec.roe.engagement_id,
            workflow_id=info.workflow_id,
            actions=tuple(outcomes),
            findings=tuple(triaged),
            council=tuple(verdicts),
            budget=self._budget,
            notes=tuple(notes),
        )

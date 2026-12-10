"""policy_gate: the single deterministic decision point between "the agent wants" and "we do".

Pure: no I/O, no clock reads (time is passed in as ctx.now), no randomness. Called from
workflow code *and* re-checked inside the run_tool activity (defense in depth).

Rule order (first failing rule decides):
  1. scope    - target parses, is not excluded (excludes win), and is in scope
  2. tool     - tool exists in the catalog, tier <= roe.max_tier, params match its schema
  3. window   - ctx.now within the RoE window
     budget   - action count and LLM spend within RoE limits
  4. approval - tier >= INTRUSIVE requires a matching approval from a named approver
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict

from praetor.domain.models import (
    Approval,
    Authorization,
    Budget,
    ProposedAction,
    RiskTier,
    Scope,
    ToolSpec,
)
from praetor.policy.scope import check_scope


class Decision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    NEEDS_APPROVAL = "needs_approval"


class GateRule(StrEnum):
    SCOPE = "scope"
    TOOL = "tool"
    TIER = "tier"
    PARAMS = "params"
    WINDOW = "window"
    BUDGET = "budget"
    APPROVAL = "approval"
    OK = "ok"


class GateResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    decision: Decision
    rule: GateRule
    reason: str

    @property
    def allowed(self) -> bool:
        return self.decision is Decision.ALLOW


class PolicyContext(BaseModel):
    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=False)

    scope: Scope
    roe: Authorization
    catalog: Mapping[str, ToolSpec]
    now: datetime
    budget: Budget = Budget()
    approval: Approval | None = None


def _deny(rule: GateRule, reason: str) -> GateResult:
    return GateResult(decision=Decision.DENY, rule=rule, reason=reason)


_JSON_TYPES: dict[str, tuple[type, ...]] = {
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
    "array": (list, tuple),
    "object": (dict,),
}


def validate_params(params: Mapping[str, Any], schema: Mapping[str, Any]) -> str | None:
    """Minimal, deterministic JSON-schema subset check. Returns an error string or None.

    Supports: properties, required, additionalProperties(false), type, enum, maxLength,
    minimum/maximum. Anything the model sends that the schema does not describe is rejected
    unless the schema explicitly sets additionalProperties to true.
    """
    props: Mapping[str, Any] = schema.get("properties", {})
    for req in schema.get("required", []):
        if req not in params:
            return f"missing required param {req!r}"
    if schema.get("additionalProperties", False) is not True:
        extra = set(params) - set(props)
        if extra:
            return f"unexpected params {sorted(extra)}"
    for key, value in params.items():
        spec = props.get(key)
        if spec is None:
            continue
        jtype = spec.get("type")
        if jtype is not None:
            allowed = _JSON_TYPES.get(jtype)
            if allowed is None:
                return f"param {key!r}: unsupported schema type {jtype!r}"
            # bool is a subclass of int; don't let True pass as an integer
            if isinstance(value, bool) and jtype in ("integer", "number"):
                return f"param {key!r}: expected {jtype}"
            if not isinstance(value, allowed):
                return f"param {key!r}: expected {jtype}"
        if "enum" in spec and value not in spec["enum"]:
            return f"param {key!r}: not one of {spec['enum']}"
        if isinstance(value, str) and len(value) > spec.get("maxLength", 4096):
            return f"param {key!r}: too long"
        if isinstance(value, int | float) and not isinstance(value, bool):
            if "minimum" in spec and value < spec["minimum"]:
                return f"param {key!r}: below minimum"
            if "maximum" in spec and value > spec["maximum"]:
                return f"param {key!r}: above maximum"
    return None


def policy_gate(action: ProposedAction, ctx: PolicyContext) -> GateResult:
    # 1. scope: in scope AND not excluded (excludes evaluated first inside check_scope)
    in_scope, why = check_scope(action.target, ctx.scope)
    if not in_scope:
        return _deny(GateRule.SCOPE, why)

    # 2. tool exists AND tier <= max_tier AND params valid
    spec = ctx.catalog.get(action.tool)
    if spec is None:
        return _deny(GateRule.TOOL, f"unknown tool {action.tool!r} (not in catalog)")
    if spec.tier > ctx.roe.max_tier:
        return _deny(
            GateRule.TIER,
            f"tool {spec.name!r} is {spec.tier.name}, RoE max is {ctx.roe.max_tier.name}",
        )
    if (perr := validate_params(action.params, spec.params_schema)) is not None:
        return _deny(GateRule.PARAMS, perr)

    # 3. window AND budget
    if ctx.now.tzinfo is None:
        return _deny(GateRule.WINDOW, "ctx.now must be timezone-aware")
    if not ctx.roe.window.contains(ctx.now):
        return _deny(GateRule.WINDOW, f"{ctx.now.isoformat()} is outside the RoE window")
    if ctx.budget.actions_taken >= ctx.roe.max_actions:
        return _deny(GateRule.BUDGET, f"action budget exhausted ({ctx.roe.max_actions})")
    if ctx.budget.llm_cost_usd >= ctx.roe.max_llm_cost_usd:
        return _deny(GateRule.BUDGET, f"LLM budget exhausted (${ctx.roe.max_llm_cost_usd:.2f})")

    # 4. tier >= INTRUSIVE -> human approval required
    if spec.tier >= RiskTier.INTRUSIVE:
        ap = ctx.approval
        if ap is None:
            return GateResult(
                decision=Decision.NEEDS_APPROVAL,
                rule=GateRule.APPROVAL,
                reason=f"{spec.tier.name} action requires human approval",
            )
        if ap.action_id != action.action_id:
            return _deny(GateRule.APPROVAL, "approval does not match this action")
        if ap.approver not in ctx.roe.approvers:
            return _deny(GateRule.APPROVAL, f"{ap.approver!r} is not an RoE approver")
        if not ctx.roe.window.contains(ap.approved_at):
            return _deny(GateRule.APPROVAL, "approval was granted outside the RoE window")

    return GateResult(decision=Decision.ALLOW, rule=GateRule.OK, reason="all checks passed")

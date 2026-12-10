"""Exhaustive tests for policy_gate and scope matching. This is the safety core."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from praetor.domain.models import Approval, Budget, ProposedAction, RiskTier, Scope, ToolSpec
from praetor.policy.gate import Decision, GateRule, PolicyContext, policy_gate, validate_params
from praetor.policy.scope import InvalidTargetError, TargetKind, check_scope, parse_target
from tests.conftest import NOW, TEST_CATALOG, make_roe, make_scope


def act(target: str = "app.example.com", tool: str = "http_probe", **params: Any) -> ProposedAction:
    return ProposedAction(action_id="a1", tool=tool, target=target, params=params)


def ctx(**kw: Any) -> PolicyContext:
    base: dict[str, Any] = {
        "scope": make_scope(),
        "roe": make_roe(),
        "catalog": TEST_CATALOG,
        "now": NOW,
        "budget": Budget(),
    }
    base.update(kw)
    return PolicyContext(**base)


# =========================================================================== scope


@pytest.mark.parametrize(
    "target",
    [
        "app.example.com",
        "APP.Example.COM",
        "app.example.com.",
        "http://app.example.com",
        "https://app.example.com:8443/login?x=1",
        "app.example.com:8080",
        "a.lab.example.com",
        "deep.er.lab.example.com",
        "juice-shop",
        "http://juice-shop:3000",
        "10.10.0.1",
        "10.10.255.254",
        "http://10.10.1.1:8080/",
        "2001:db8::1",
        "[2001:db8::1]:443",
        "http://[2001:db8::5]/",
        "::ffff:10.10.0.7",  # v4-mapped v6 normalizes to v4
    ],
)
def test_in_scope(target: str) -> None:
    ok, why = check_scope(target, make_scope())
    assert ok, why


@pytest.mark.parametrize(
    "target",
    [
        "example.com",  # apex not covered by app.example.com
        "lab.example.com",  # wildcard never matches apex
        "evilapp.example.com",
        "app.example.com.evil.net",
        "xlab.example.com",  # suffix match must be on a label boundary
        "notjuice-shop",
        "10.11.0.1",
        "11.10.0.1",
        "2001:db9::1",
        "http://google.com",
        "8.8.8.8",
    ],
)
def test_out_of_scope_deny_by_default(target: str) -> None:
    ok, _ = check_scope(target, make_scope())
    assert not ok


@pytest.mark.parametrize(
    "target",
    [
        "prod.lab.example.com",  # exact exclude beats wildcard allow
        "PROD.lab.example.com",
        "http://prod.lab.example.com/",
        "admin.app.example.com",
        "10.10.99.1",  # exclude CIDR beats allow CIDR
        "10.10.99.255",
        "::ffff:10.10.99.3",
    ],
)
def test_excludes_always_win(target: str) -> None:
    ok, why = check_scope(target, make_scope())
    assert not ok
    assert "exclude" in why


def test_wildcard_exclude_beats_exact_allow() -> None:
    s = make_scope(domains=("a.corp.example",), excludes=("*.corp.example",))
    assert not check_scope("a.corp.example", s)[0]


def test_exclude_cidr_covering_whole_allow() -> None:
    s = make_scope(cidrs=("192.168.1.0/24",), excludes=("192.168.0.0/16",))
    assert not check_scope("192.168.1.5", s)[0]


def test_single_ip_exclude() -> None:
    s = make_scope(cidrs=("192.168.1.0/24",), excludes=("192.168.1.10",))
    assert not check_scope("192.168.1.10", s)[0]
    assert check_scope("192.168.1.11", s)[0]


def test_cidr_boundaries() -> None:
    s = make_scope(domains=("x.example",), cidrs=("172.16.0.0/30",), excludes=())
    assert check_scope("172.16.0.0", s)[0]
    assert check_scope("172.16.0.3", s)[0]
    assert not check_scope("172.16.0.4", s)[0]
    assert not check_scope("172.15.255.255", s)[0]


def test_hostname_never_matched_by_cidr() -> None:
    # No DNS in the gate: a hostname needs a domain entry, even if it'd resolve into a CIDR.
    s = make_scope(domains=("x.example",), cidrs=("0.0.0.0/0",), excludes=())
    assert not check_scope("anything.example", s)[0]


def test_repo_and_account_targets() -> None:
    s = Scope(repos=("acme/api",), account_ids=("123456789012",), excludes=("acme/legacy",))
    assert check_scope("repo:acme/api", s)[0]
    assert check_scope("repo:ACME/API", s)[0]
    assert not check_scope("repo:acme/legacy", s)[0]
    assert not check_scope("repo:acme/other", s)[0]
    assert check_scope("account:123456789012", s)[0]
    assert not check_scope("account:999999999999", s)[0]
    assert not check_scope("app.example.com", s)[0]


@pytest.mark.parametrize(
    "target",
    [
        "",
        "   ",
        "app.example.com\n",
        "app.example.com\x00.evil",
        "app.example.com%2eevil.net",
        "http://app.example.com@evil.net/",  # userinfo trick
        "http://user:pw@app.example.com/",
        "ftp://app.example.com",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "2130706433",  # integer IP
        "0x7f.1",  # hex shorthand IP
        "017700000001",
        "app.example.com/path",  # bare targets can't carry paths
        "app.example.com:99999",
        "app.example.com:http",
        "-bad-.example.com",
        "a..example.com",
        "app.example.com\\@evil.net",
    ],
)
def test_invalid_or_ambiguous_targets_denied(target: str) -> None:
    ok, why = check_scope(target, make_scope())
    assert not ok, why


def test_parse_target_kinds() -> None:
    assert parse_target("10.0.0.1").kind is TargetKind.IP
    assert parse_target("https://x.example").kind is TargetKind.HOST
    assert parse_target("repo:a/b").kind is TargetKind.REPO
    assert parse_target("account:1234").kind is TargetKind.ACCOUNT
    with pytest.raises(InvalidTargetError):
        parse_target("repo:not a repo")


# =========================================================================== gate rules


def test_allow_passive_in_scope() -> None:
    r = policy_gate(act(), ctx())
    assert r.decision is Decision.ALLOW
    assert r.rule is GateRule.OK


def test_deny_out_of_scope() -> None:
    r = policy_gate(act("evil.net"), ctx())
    assert r.decision is Decision.DENY
    assert r.rule is GateRule.SCOPE


def test_deny_excluded_even_with_everything_else_perfect() -> None:
    roe = make_roe(max_tier=RiskTier.EXPLOIT)
    ap = Approval(action_id="a1", approver="alice@example.com", approved_at=NOW)
    r = policy_gate(act("prod.lab.example.com", tool="rce_exploit"), ctx(roe=roe, approval=ap))
    assert r.decision is Decision.DENY
    assert r.rule is GateRule.SCOPE


def test_scope_checked_before_tool() -> None:
    r = policy_gate(act("evil.net", tool="no_such_tool"), ctx())
    assert r.rule is GateRule.SCOPE


def test_deny_unknown_tool() -> None:
    r = policy_gate(act(tool="run_shell"), ctx())
    assert r.decision is Decision.DENY
    assert r.rule is GateRule.TOOL


def test_empty_catalog_denies_everything() -> None:
    r = policy_gate(act(), ctx(catalog={}))
    assert r.decision is Decision.DENY
    assert r.rule is GateRule.TOOL


@pytest.mark.parametrize(
    ("max_tier", "tool", "expected"),
    [
        (RiskTier.PASSIVE, "http_probe", Decision.ALLOW),
        (RiskTier.PASSIVE, "port_scan", Decision.DENY),
        (RiskTier.PASSIVE, "sqli_confirm", Decision.DENY),
        (RiskTier.PASSIVE, "rce_exploit", Decision.DENY),
        (RiskTier.ACTIVE, "port_scan", Decision.ALLOW),
        (RiskTier.ACTIVE, "sqli_confirm", Decision.DENY),
        (RiskTier.INTRUSIVE, "sqli_confirm", Decision.NEEDS_APPROVAL),
        (RiskTier.INTRUSIVE, "rce_exploit", Decision.DENY),
        (RiskTier.EXPLOIT, "rce_exploit", Decision.NEEDS_APPROVAL),
        (RiskTier.EXPLOIT, "http_probe", Decision.ALLOW),
    ],
)
def test_tier_matrix(max_tier: RiskTier, tool: str, expected: Decision) -> None:
    r = policy_gate(act(tool=tool), ctx(roe=make_roe(max_tier=max_tier)))
    assert r.decision is expected, r.reason
    if expected is Decision.DENY:
        assert r.rule is GateRule.TIER


def test_window_before_start_and_after_end() -> None:
    roe = make_roe(start=NOW, hours=1)
    assert policy_gate(act(), ctx(roe=roe, now=NOW - timedelta(seconds=1))).rule is GateRule.WINDOW
    assert policy_gate(act(), ctx(roe=roe, now=NOW)).decision is Decision.ALLOW
    end = NOW + timedelta(hours=1)
    assert policy_gate(act(), ctx(roe=roe, now=end)).rule is GateRule.WINDOW  # end-exclusive
    assert policy_gate(act(), ctx(roe=roe, now=end - timedelta(microseconds=1))).allowed


def test_naive_now_denied() -> None:
    r = policy_gate(act(), ctx(now=NOW.replace(tzinfo=None)))
    assert r.decision is Decision.DENY
    assert r.rule is GateRule.WINDOW


def test_action_budget() -> None:
    roe = make_roe(max_actions=2)
    assert policy_gate(act(), ctx(roe=roe, budget=Budget(actions_taken=1))).allowed
    r = policy_gate(act(), ctx(roe=roe, budget=Budget(actions_taken=2)))
    assert r.decision is Decision.DENY
    assert r.rule is GateRule.BUDGET


def test_zero_action_budget_denies() -> None:
    r = policy_gate(act(), ctx(roe=make_roe(max_actions=0)))
    assert r.rule is GateRule.BUDGET


def test_llm_budget() -> None:
    roe = make_roe(max_llm_cost_usd=0.5)
    assert policy_gate(act(), ctx(roe=roe, budget=Budget(llm_cost_usd=0.49))).allowed
    r = policy_gate(act(), ctx(roe=roe, budget=Budget(llm_cost_usd=0.5)))
    assert r.rule is GateRule.BUDGET


def test_window_checked_before_approval() -> None:
    roe = make_roe(max_tier=RiskTier.INTRUSIVE, start=NOW + timedelta(hours=1))
    r = policy_gate(act(tool="sqli_confirm"), ctx(roe=roe))
    assert r.rule is GateRule.WINDOW


# =========================================================================== approvals


def _intrusive_ctx(approval: Approval | None) -> PolicyContext:
    return ctx(roe=make_roe(max_tier=RiskTier.INTRUSIVE, approvers=("alice@x",)), approval=approval)


def test_intrusive_needs_approval_without_one() -> None:
    r = policy_gate(act(tool="sqli_confirm"), _intrusive_ctx(None))
    assert r.decision is Decision.NEEDS_APPROVAL


def test_intrusive_allowed_with_valid_approval() -> None:
    ap = Approval(action_id="a1", approver="alice@x", approved_at=NOW)
    assert policy_gate(act(tool="sqli_confirm"), _intrusive_ctx(ap)).allowed


@pytest.mark.parametrize(
    "ap",
    [
        Approval(action_id="other", approver="alice@x", approved_at=NOW),
        Approval(action_id="a1", approver="mallory@x", approved_at=NOW),
        Approval(action_id="a1", approver="alice@x", approved_at=NOW - timedelta(days=30)),
    ],
)
def test_intrusive_bad_approvals_denied(ap: Approval) -> None:
    r = policy_gate(act(tool="sqli_confirm"), _intrusive_ctx(ap))
    assert r.decision is Decision.DENY
    assert r.rule is GateRule.APPROVAL


def test_approval_irrelevant_for_passive() -> None:
    ap = Approval(action_id="zzz", approver="mallory@x", approved_at=NOW)
    assert policy_gate(act(), ctx(approval=ap)).allowed


# =========================================================================== params


SCHEMA = {
    "type": "object",
    "properties": {
        "rate": {"type": "integer", "minimum": 1, "maximum": 10},
        "mode": {"type": "string", "enum": ["fast", "slow"]},
        "follow": {"type": "boolean"},
    },
    "required": ["rate"],
    "additionalProperties": False,
}


@pytest.mark.parametrize(
    ("params", "ok"),
    [
        ({"rate": 5}, True),
        ({"rate": 5, "mode": "fast", "follow": True}, True),
        ({}, False),
        ({"rate": 0}, False),
        ({"rate": 11}, False),
        ({"rate": "5"}, False),
        ({"rate": True}, False),  # bool is not an integer here
        ({"rate": 5, "mode": "turbo"}, False),
        ({"rate": 5, "cmd": "rm -rf /"}, False),  # unknown params rejected
    ],
)
def test_validate_params(params: dict[str, Any], ok: bool) -> None:
    assert (validate_params(params, SCHEMA) is None) is ok


def test_gate_rejects_bad_params() -> None:
    spec = ToolSpec(
        name="ratey",
        tier=RiskTier.PASSIVE,
        task_queue="praetor-passive",
        idempotent=True,
        params_schema=SCHEMA,
    )
    r = policy_gate(act(tool="ratey", rate=99), ctx(catalog={"ratey": spec}))
    assert r.decision is Decision.DENY
    assert r.rule is GateRule.PARAMS


def test_default_schema_forbids_any_params() -> None:
    r = policy_gate(act(extra="x"), ctx())
    assert r.rule is GateRule.PARAMS


def test_gate_is_pure_and_repeatable() -> None:
    c = ctx()
    assert policy_gate(act(), c) == policy_gate(act(), c)

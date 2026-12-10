# PRAETOR — instructions for Claude Code

PRAETOR is a durable, model-agnostic AI-agent platform for **AUTHORIZED** offensive-security /
DevSecOps automation, built on Temporal (Python SDK). Only ever point it at targets covered by
a signed rules-of-engagement (RoE). The lab is scope-locked to its own targets.

## PRIME DIRECTIVE

The agent PLANS; deterministic, scope-checked Temporal Activities ACT. The LLM only ever
selects from a typed, allow-listed tool catalog — it never executes raw commands and never
decides what is in scope.

## NON-NEGOTIABLE INVARIANTS

1. LLM calls happen ONLY inside Activities. Workflows are deterministic: no I/O, no model
   calls, no datetime.now()/random — use workflow.now() and deterministic IDs.
2. No free-form execution from the model. There is no "run shell" tool, ever.
3. Scope is checked in deterministic Python (policy_gate), never in a prompt. Deny by
   default; the exclude list always wins.
4. Intrusive/exploit actions require human approval via a Temporal Update + validator.
5. Intrusive/non-idempotent Activities use RetryPolicy(maximum_attempts=1).
6. The intrusive worker pool is isolated: its own task queue, Temporal namespace, and network.
7. Secrets never enter workflow state; fetch them inside Activities.
8. The Temporal event history is the authoritative audit trail; mirror AuditEvents for SIEM.
9. All tool output is untrusted; sanitize observations and re-validate every proposed action.
10. Every workflow has a replay/determinism test.

## Where each invariant is enforced

| # | Enforcement | Test |
|---|---|---|
| 1 | `praetor/workflows/*` imports only `domain/` + `policy/` (`scripts/check_imports.py`); model calls live in `activities/llm.py` | `tests/safety::test_workflow_import_rule_holds` |
| 2 | `tools/catalog.py` CATALOG is the only tool registry; `tools/sandbox.py` takes argv lists and rejects shell metacharacters | `test_catalog_is_passive_only_in_m0`, `test_sandbox_rejects_shell_metachar_args` |
| 3 | `policy/gate.py` + `policy/scope.py` (pure), called in the workflow **and** again in `run_tool` | `tests/unit/test_policy_gate.py`, `tests/safety/*` |
| 4 | `ScanWorkflow.approve` Update + `_validate_approve`; gate re-checks approver/action/window | `test_intrusive_without_approval_never_executes`, `test_intrusive_with_non_approver_is_rejected` |
| 5 | `workflows/scan.py: retry_policy_for()` | `test_intrusive_and_non_idempotent_get_single_attempt` |
| 6 | `ToolSpec` forbids INTRUSIVE+ on `praetor-passive`; ScanWorkflow never dispatches off the passive queue in M0; `run_tool` checks its own queue | `test_intrusive_even_when_approved_has_no_m0_dispatch_path`, `test_activity_refuses_tool_on_wrong_queue` |
| 7 | Settings/keys are read in activities and workers only (`config/` is banned from workflows) | import-rule test |
| 8 | Workflow emits deterministic `AuditEvent`s, flushed via `record_audit` to JSONL + Postgres | replay tests assert `record_audit` |
| 9 | `policy/sanitize.py`; httpx output sanitized; `domain/triage.py: apply_triage` re-validates model output | `test_httpx_sanitizes_hostile_title`, `test_triage_*` |
| 10 | `tests/replay/` runs each workflow live, replays it, and replays committed histories | `tests/replay/test_replay.py` |

## Build order

- **M0 (done):** domain contracts, safety core (`policy_gate`), LiteLLM gateway, PASSIVE tools
  (`http_probe`, `trivy_image`, `checkov_iac`, `trufflehog_secrets` — unverified/offline), ScanWorkflow (run tool → triage → council →
  persist; behaviour changes gated by `workflow.patched("council-on-tool-severity-v1")` and
  `"persist-batch-v1"`), passive worker, Agent Command Center (`control_plane/`), lab
  (Temporal, Postgres, MinIO, Ollama, Juice Shop, lab IaC), LLM Council workflow, tests.
- **M1:** ACTIVE tooling (nuclei/naabu/subfinder, verified TruffleHog) behind the gate; isolated intrusive pool
  (own namespace `praetor-intrusive`, task queue, network, gVisor/Firecracker), reached
  from the engagement namespace via **Nexus**; resolved-IP scope re-check before execution;
  replace the M0 docker-socket sandbox with a dedicated sandbox service.
- **M2:** LLM planner loop (ReAct over the MCP catalog, every proposal through `policy_gate`),
  council wired to intrusive-action adjudication, SSO-authenticated approvals in the control plane.
- **M3:** CI/CD gating (PR/pipeline policy decisions, SARIF out), council for borderline gates.
- **M4:** CSPM / IaC posture (cloud account + repo targets, Terraform/K8s scanners).
- **M5:** ASM continuous discovery (scheduled workflows), EPSS/KEV enrichment, SIEM/ticket integrations.

## Working rules

- Never add a tool that takes a command string, a script, or arbitrary URLs/flags from the model.
- New tools: add a `ToolSpec` with a strict `params_schema` (`additionalProperties: false`),
  register it in `tools/catalog.py`, and normalize output into `Finding`s with sanitized text.
- Changing a workflow? Keep it replay-safe (use `workflow.patched()` for behaviour changes),
  then re-record histories: `PRAETOR_RECORD_HISTORIES=1 uv run pytest tests/replay`.
- Do not build active/intrusive tooling until M1 is reviewed and approved. Secret *verification*
  (authenticating to a provider with a found credential) is ACTIVE, not passive.
- Secrets tools must never return secret values: allow-list fields, fingerprint, and
  `assert_no_leak` (see `tools/trufflehog_tool.py`).

## Commands

```bash
uv sync                                   # install
uv run pytest                             # unit + replay + safety (needs `temporal` CLI or downloads one)
uv run pytest -m integration              # against the running lab
uv run ruff check . && uv run ruff format --check . && uv run mypy
uv run python scripts/check_imports.py    # workflow import rule
docker compose -f lab/docker-compose.yml up -d --build
uv run python scripts/run_engagement.py
```

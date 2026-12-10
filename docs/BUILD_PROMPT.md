# PRAETOR: Build Prompt (stub)

> Condensed version of the build instructions used to scaffold this repo. Canonical design
> docs are linked from [PRD.md](PRD.md).

**Goal:** a Temporal (Python SDK) harness in which an LLM agent plans security work across the
four pillars (**ASM**, **vulnerability-scan orchestration**, **CI/CD gating**, **CSPM/IaC**) and
deterministic, scope-checked Activities carry it out.

**Prime directive:** the agent PLANS; deterministic, scope-checked Temporal Activities ACT. The
LLM only selects from a typed, allow-listed tool catalog. It never executes raw commands and
never decides scope.

**Stack:** Python 3.12, uv, ruff, mypy, pytest · temporalio · FastAPI · Pydantic v2 ·
LiteLLM + instructor (BYO model) · MCP (tool catalog) · Postgres + SQLAlchemy 2 + asyncpg +
Alembic · MinIO/S3 · Docker (gVisor/Firecracker for the intrusive tier).

**Build order:**

| Milestone | Scope |
|---|---|
| M0 | Domain contracts, `policy_gate`, LiteLLM gateway, PASSIVE `http_probe`, ScanWorkflow, passive worker, lab, LLM Council, unit/replay/safety tests |
| M1 | ACTIVE tools; isolated intrusive pool (namespace + queue + network + microVM) via Nexus; resolved-IP re-check |
| M2 | Planner loop over the MCP catalog; council-assisted approvals; SSO approvals in control plane |
| M3 | CI/CD gating |
| M4 | CSPM / IaC |
| M5 | Continuous ASM, EPSS/KEV enrichment, SIEM/ticketing integrations |

**Rules:** see the invariants in [`CLAUDE.md`](../CLAUDE.md). Stop at each milestone for review.
Do not build active/intrusive tooling before M1 is approved.

# PRAETOR

A durable, model-agnostic AI-agent platform for **authorized** offensive-security and
DevSecOps automation, built on a [Temporal](https://temporal.io) (Python SDK) harness.

> **AUTHORIZED USE ONLY.** PRAETOR may only be pointed at systems you own or have explicit,
> written permission to test, under a rules-of-engagement (RoE) that defines scope, time
> window, maximum risk tier and approvers. Unauthorized scanning is illegal in most
> jurisdictions. The bundled lab is scope-locked to its own deliberately vulnerable targets.

**Prime directive:** the agent *plans*; deterministic, scope-checked Temporal Activities *act*.
The LLM only ever selects from a typed, allow-listed tool catalog. It never runs raw commands
and never decides what is in scope. See [CLAUDE.md](CLAUDE.md) for the ten invariants.

## Architecture

![PRAETOR architecture](docs/img/01-architecture.png)

More: [engagement lifecycle](docs/img/02-engagement-lifecycle.png) ·
[policy gate](docs/img/03-policy-gate.png) · [LLM Council](docs/img/04-council.png) ·
[sandbox isolation](docs/img/05-isolation.png). Sources in `docs/diagrams/` (Mermaid).

## Status: M0 walking skeleton

- Domain contracts (`Finding`, `Scope`, `Authorization`, `ToolSpec`, `ProposedAction`, `AuditEvent`, …)
- **Safety core:** `policy_gate` (pure, exhaustively tested): scope → tool/tier/params →
  window/budget → approval. Deny by default; excludes always win. Re-checked inside the tool activity.
- **LLM gateway:** `LLMProvider` protocol + `LiteLLMProvider` (BYO: Anthropic, OpenAI, Google,
  Bedrock, Azure, OpenRouter, vLLM, Ollama), structured output via instructor, per-call token/cost usage.
- **Four PASSIVE tools**, each in a hardened, ephemeral container (read-only rootfs, no caps,
  non-root, resource limits, per-tool network):
  - `http_probe`: ProjectDiscovery httpx against in-scope URLs (lab-internal network only)
  - `trivy_image`: Aqua Trivy CVE scan of a pinned container image (egress for the vuln DB only)
  - `checkov_iac`: Checkov posture scan of Terraform/Kubernetes in a repo volume (`--network none`)
  - `trufflehog_secrets`: TruffleHog hard-coded-secrets scan of a repo volume, **unverified**
    (`--no-verification`, `--network none`); secret values are withheld from findings and evidence
- **Agent Command Center** at <http://localhost:8080>: launch engagements, watch the plan go
  through `policy_gate`, approve actions, browse triaged findings and council verdicts, ask the
  council ad-hoc questions. See [docs/DEMO.md](docs/DEMO.md).
- **ScanWorkflow:** gate → run tool → LLM triage (re-validated) → council (if triggered) → persist.
- **LLM Council:** `CouncilDeliberationWorkflow`, 3-stage multi-model deliberation ([docs/COUNCIL.md](docs/COUNCIL.md)).
- **Lab:** Temporal, Postgres, MinIO, Ollama, worker, OWASP Juice Shop on an internal-only network.

No active or intrusive tooling exists yet (M1). Integration roadmap: [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).

## Quickstart

Prereqs: Docker, [uv](https://docs.astral.sh/uv/), optionally the `temporal` CLI (tests use it
if present, otherwise they download a dev server).

```bash
uv sync
uv run pytest                                   # unit + replay + safety tests

docker compose -f lab/docker-compose.yml up -d --build    # first run pulls a ~1 GB local model
uv run python scripts/run_engagement.py         # passive scan of the lab's Juice Shop
```

Then open the Temporal UI at <http://localhost:8233> to see the workflow history (the
authoritative audit trail).

### Bring your own model

The lab defaults to a local Ollama model (`ollama/qwen2.5:1.5b`), so it runs with no API keys.
That model is fine for the 4-finding web preset but too small to triage the image/IaC presets
(triage degrades gracefully: findings keep their tool severity). For real triage, copy
`.env.example` to `.env`, set a key, and pick LiteLLM model strings. The worker and API read
`.env` from the repo root:

```bash
ANTHROPIC_API_KEY=...
DEFAULT_MODEL=anthropic/claude-opus-5-5
COUNCIL_MODELS=anthropic/claude-opus-5-5,ollama/qwen2.5:1.5b   # members must be distinct
CHAIRMAN_MODEL=anthropic/claude-opus-5-5
docker compose -f lab/docker-compose.yml up -d worker api       # pick up the new .env
```

### Agent Command Center (control plane)

The lab serves it at <http://localhost:8080> (FastAPI + a static UI). JSON API:

```
GET  /api/config                       models, council, presets, tool catalog
GET  /api/engagements                  list ScanWorkflows
POST /api/engagements/lab {preset}     web | image | iac | secrets | full | scope-test
POST /api/engagements                  arbitrary EngagementSpec
GET  /api/engagements/{id}             live snapshot (query) or final result
POST /api/engagements/{id}/approvals   approve a pending action (Temporal Update)
GET  /api/engagements/{id}/audit       mirrored audit events
POST /api/council {question, context}  ad-hoc council deliberation
GET  /api/council[/{id}]
```

M0 has **no authentication** on the control plane; keep it on localhost.

## Repo map

```
praetor/
  domain/         Pydantic contracts + pure logic (council aggregation, triage guardrails)
  policy/         policy_gate, scope matching, sanitization: pure, workflow-safe
  llm/            LLMProvider / LiteLLMProvider, council prompts + stage calls
  tools/          ToolSpec catalog, hardened docker sandbox, http_probe, trivy_image, checkov_iac,
                  trufflehog_secrets
  activities/     run_tool, invoke_llm (triage), council stages, persist_finding, record_audit
  workflows/      ScanWorkflow, CouncilDeliberationWorkflow (import only domain/ + policy/)
  workers/        passive worker (praetor-passive); intrusive pool placeholder (M1)
  control_plane/  FastAPI app + Agent Command Center UI (static/), lab presets
  persistence/    SQLAlchemy models, repository, object store, Alembic migrations
  observability/  logging, SIEM audit mirror
  config/         Settings (env / .env)
  integrations/   (M5) SIEM, ticketing, SCM
lab/              docker-compose lab + worker Dockerfile; targets/ (incl. deliberately bad IaC)
deploy/           terraform/ and helm/ (placeholders)
tests/            unit/ replay/ safety/ integration/
scripts/          run_engagement.py, check_imports.py
docs/             PRD.md, BUILD_PROMPT.md, COUNCIL.md, DEMO.md, INTEGRATIONS.md
```

## Development

```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy
uv run python scripts/check_imports.py           # workflows may import only domain/ + policy/
uv run pytest -m integration                     # needs the lab running
PRAETOR_RECORD_HISTORIES=1 uv run pytest tests/replay   # re-record replay fixtures
```

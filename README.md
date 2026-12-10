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

## Status: M0 walking skeleton

- Domain contracts (`Finding`, `Scope`, `Authorization`, `ToolSpec`, `ProposedAction`, `AuditEvent`, …)
- **Safety core:** `policy_gate` (pure, exhaustively tested): scope → tool/tier/params →
  window/budget → approval. Deny by default; excludes always win. Re-checked inside the tool activity.
- **LLM gateway:** `LLMProvider` protocol + `LiteLLMProvider` (BYO: Anthropic, OpenAI, Google,
  Bedrock, Azure, OpenRouter, vLLM, Ollama), structured output via instructor, per-call token/cost usage.
- **One PASSIVE tool:** `http_probe` (ProjectDiscovery httpx in a hardened, ephemeral container).
- **ScanWorkflow:** gate → run tool → LLM triage (re-validated) → council (if triggered) → persist.
- **LLM Council:** `CouncilDeliberationWorkflow`, 3-stage multi-model deliberation ([docs/COUNCIL.md](docs/COUNCIL.md)).
- **Lab:** Temporal, Postgres, MinIO, Ollama, worker, OWASP Juice Shop on an internal-only network.

No active or intrusive tooling exists yet (M1).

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
To use a hosted provider, copy `.env.example` to `.env`, set a key, and pick LiteLLM model strings:

```bash
DEFAULT_MODEL=anthropic/claude-sonnet-5-5
COUNCIL_MODELS=anthropic/claude-sonnet-5-5,openai/gpt-5,gemini/gemini-2.5-pro
CHAIRMAN_MODEL=anthropic/claude-opus-5-5
docker compose -f lab/docker-compose.yml up -d
```

### Control plane

```bash
uv run uvicorn praetor.control_plane.api:app --reload
# POST /engagements (EngagementSpec) · GET /engagements/{id} · POST /engagements/{id}/approvals
```

## Repo map

```
praetor/
  domain/         Pydantic contracts + pure logic (council aggregation, triage guardrails)
  policy/         policy_gate, scope matching, sanitization: pure, workflow-safe
  llm/            LLMProvider / LiteLLMProvider, council prompts + stage calls
  tools/          ToolSpec catalog, hardened docker sandbox, http_probe (httpx)
  activities/     run_tool, invoke_llm (triage), council stages, persist_finding, record_audit
  workflows/      ScanWorkflow, CouncilDeliberationWorkflow (import only domain/ + policy/)
  workers/        passive worker (praetor-passive); intrusive pool placeholder (M1)
  control_plane/  FastAPI app, engagement builders
  persistence/    SQLAlchemy models, repository, object store, Alembic migrations
  observability/  logging, SIEM audit mirror
  config/         Settings (env / .env)
  integrations/   (M5) SIEM, ticketing, SCM
lab/              docker-compose lab + worker Dockerfile; targets/ documents in-scope targets
deploy/           terraform/ and helm/ (placeholders)
tests/            unit/ replay/ safety/ integration/
scripts/          run_engagement.py, check_imports.py
docs/             PRD.md, BUILD_PROMPT.md, COUNCIL.md
```

## Development

```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy
uv run python scripts/check_imports.py           # workflows may import only domain/ + policy/
uv run pytest -m integration                     # needs the lab running
PRAETOR_RECORD_HISTORIES=1 uv run pytest tests/replay   # re-record replay fixtures
```
